//! Persistent [`KeyCustody`] implementation backed by [`SqliteStorage`].
//!
//! Uses the same software cryptography as
//! [`InMemoryKeyCustody`](crate::testing::InMemoryKeyCustody) but persists all
//! key material to an encrypted `SQLite` database via [`SqliteStorage`]. Keys
//! survive process restarts — encryption-at-rest is provided by `SQLCipher`.
//!
//! Requires both `sqlite` and `software_platform` features.
//!
//! See spec section 17.6 (`SQLite` storage) and ADR-006 (platform adapters).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey;
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::SqliteStorage;
use crate::error::PlatformError;
use crate::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyRole, KeyType, Pseudonym, PublicKey, Signature, Storage,
    composite_public_key, composite_seed, sign_with_composite_seed,
};
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::pseudonym::{PseudonymVersion, derive_pseudonym};

/// Storage key prefix for persisted key material.
const KEY_PREFIX: &str = "custody/keys/";

/// Storage key for the next handle counter.
const COUNTER_KEY: &str = "custody/next_id";

/// Length of a persisted key row: `[key_type, role, private_key(32)]`. The
/// type byte is [`KeyType::storage_code`], the table the custody record
/// store shares (spec §17.3).
const ROW_LEN: usize = 34;

/// The error for using a key of type `actual` where `expected` is required.
const fn wrong_type(actual: KeyType, expected: KeyType) -> PlatformError {
    PlatformError::WrongKeyType { expected, actual }
}

/// A handle's key type, which says which operations it permits, and its role.
#[derive(Debug, Clone, Copy)]
struct KeyRecord {
    key_type: KeyType,
    role: KeyRole,
}

/// Consolidated in-memory key store protected by a single mutex.
///
/// Eliminates TOCTOU gaps and lock-ordering deadlock risks that arise from
/// independent mutexes (`records` and the key maps).
struct SqliteKeyStore {
    /// Key type and role, indexed by handle ID.
    records: HashMap<u64, KeyRecord>,
    /// In-memory cache of Ed25519 keys, indexed by handle ID.
    ed25519_keys: HashMap<u64, SigningKey>,
    /// MLKEM1024-P384 keys expanded from their stored seeds, indexed by
    /// handle ID.
    mlkem_keys: HashMap<u64, MlKem1024P384PrivateKey>,
    /// Composite signing keys' seeds, indexed by handle ID (§17.8: the seed
    /// is stored under the database key and expanded for each signature).
    composite_seeds: HashMap<u64, CompositeSeed>,
}

/// A key [`SqliteKeyCustody::generate`] minted, before it is cached.
enum Minted {
    Ed25519(Zeroizing<[u8; 32]>),
    MlKem(MlKem1024P384PrivateKey),
    Composite(CompositeSeed),
}

impl SqliteKeyStore {
    /// The Ed25519 seed of a pseudonym-derivation source, after the role and
    /// type check (§9.10.4.A).
    fn derive_source(&self, key_id: u64) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        let KeyRecord { key_type, role } = self
            .records
            .get(&key_id)
            .copied()
            .ok_or(PlatformError::KeyNotFound)?;
        crate::traits::require_derive_source(role, key_type)?;
        let signing_key = self
            .ed25519_keys
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)?;
        Ok(Zeroizing::new(signing_key.to_bytes()))
    }

    /// The stored composite signing seed behind `key_id`.
    fn composite_seed(&self, key_id: u64) -> Result<&CompositeSeed, PlatformError> {
        self.composite_seeds
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)
    }

    /// The stored MLKEM1024-P384 key behind `key_id`.
    fn mlkem_key(&self, key_id: u64) -> Result<&MlKem1024P384PrivateKey, PlatformError> {
        self.mlkem_keys
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)
    }
}

/// Persistent [`KeyCustody`] backed by [`SqliteStorage`] with `SQLCipher` encryption.
///
/// On construction, loads all previously persisted keys into an in-memory cache
/// for fast access. New keys are written through to `SQLite` immediately. The
/// `SQLCipher` layer provides encryption at rest — private key material is never
/// stored in plaintext on disk.
///
/// # Key Storage Format
///
/// Each key is stored under `custody/keys/{handle_id}` as a 34-byte blob:
/// `[key_type_byte || role_byte || 32_bytes_private_key]`, where the type
/// byte is 0 (Ed25519), 5 (MLKEM1024-P384, whose 32 bytes are the KEM's
/// seed) or 6 (composite signing, whose 32 bytes are the seed, §17.8) and the
/// role byte is 0 (operational) or 1 (identity, the only
/// pseudonym-derivation source). An all-zero composite seed, the retired
/// codes 1 to 4, and any other length, type or role, fail the load; the
/// composite key-event code 7 does
/// too, because this custody holds no key-event key yet
/// ([`KEY_EVENT_REFUSAL`]). The
/// handle counter is persisted
/// at `custody/next_id` as an 8-byte little-endian u64 to ensure handle
/// uniqueness across restarts.
pub struct SqliteKeyCustody {
    /// The underlying encrypted `SQLite` storage.
    storage: SqliteStorage,
    /// Consolidated in-memory key store. A single mutex protects all key maps
    /// to eliminate TOCTOU gaps between type lookup and key access, and to
    /// prevent lock-ordering deadlocks.
    store: Mutex<SqliteKeyStore>,
    /// Monotonically increasing handle counter.
    next_id: AtomicU64,
}

impl SqliteKeyCustody {
    /// Opens or creates a persistent key custody backed by the given
    /// [`SqliteStorage`].
    ///
    /// Loads all previously persisted keys into memory. The `storage` parameter
    /// should be an already-opened, encrypted `SQLite` database (the same one
    /// used for general node storage, or a dedicated one for keys).
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::StorageError`] if the storage cannot be read
    /// or if persisted key data is corrupted.
    pub async fn new(storage: SqliteStorage) -> Result<Self, PlatformError> {
        let mut ed25519_keys = HashMap::new();
        let mut mlkem_keys = HashMap::new();
        let mut composite_seeds = HashMap::new();
        let mut records = HashMap::new();
        let mut max_id: u64 = 0;

        // Load the persisted handle counter. An absent counter means no key was
        // ever allocated. A counter of any length but 8 is corruption: reading
        // it as 0 would let the counter fall back to the highest surviving ID,
        // reissuing the handle of a key destroyed after it, so it fails closed
        // like every other corrupt record below.
        let persisted_next_id = match storage.retrieve(COUNTER_KEY).await? {
            None => 0,
            Some(data) => {
                let buf: [u8; 8] = data.as_slice().try_into().map_err(|_| {
                    PlatformError::StorageError(format!(
                        "handle counter has invalid length {} (expected 8)",
                        data.len()
                    ))
                })?;
                u64::from_le_bytes(buf)
            }
        };

        // Load all persisted keys.
        let keys = storage.list_keys(KEY_PREFIX).await?;
        for key_path in &keys {
            let id_str = key_path
                .strip_prefix(KEY_PREFIX)
                .ok_or_else(|| PlatformError::StorageError("invalid key path".to_owned()))?;
            let id: u64 = id_str.parse().map_err(|e| {
                PlatformError::StorageError(format!("invalid key handle ID '{id_str}': {e}"))
            })?;

            if id > max_id {
                max_id = id;
            }

            // The row holds the private key: wrap it before anything else so
            // every exit path (including the length and type errors below)
            // wipes it.
            let data = Zeroizing::new(storage.retrieve(key_path).await?.ok_or_else(|| {
                PlatformError::StorageError(format!("key {id} listed but not found"))
            })?);

            if data.len() != ROW_LEN {
                return Err(PlatformError::StorageError(format!(
                    "key {id} has invalid length {} (expected {ROW_LEN})",
                    data.len()
                )));
            }

            let role = KeyRole::from_byte(data[1]).ok_or_else(|| {
                PlatformError::StorageError(format!("key {id} has unknown role {}", data[1]))
            })?;
            // An unknown type byte fails the load; it never maps to a default
            // type. key_bytes is Zeroizing, so it is wiped on that exit too.
            let key_type = KeyType::from_storage_code(data[0]).ok_or_else(|| {
                PlatformError::StorageError(format!("key {id} has unknown type {}", data[0]))
            })?;
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            key_bytes.copy_from_slice(&data[2..ROW_LEN]);

            match key_type {
                KeyType::Ed25519 => {
                    let signing_key = SigningKey::from_bytes(&key_bytes);
                    ed25519_keys.insert(id, signing_key);
                }
                KeyType::CompositeSigning => {
                    let seed = composite_seed(&key_bytes)
                        .map_err(|e| PlatformError::StorageError(format!("key {id}: {e}")))?;
                    composite_seeds.insert(id, seed);
                }
                KeyType::HpkeMlKem1024P384 => {
                    let key = crate::traits::mlkem1024p384_key_from_seed(&key_bytes)
                        .map_err(|e| PlatformError::StorageError(format!("key {id}: {e}")))?;
                    mlkem_keys.insert(id, key);
                }
                // Stub — see PQ-012
                KeyType::CompositeKeyEvent => {
                    return Err(PlatformError::StorageError(format!(
                        "key {id} is a key-event key, which this custody does not hold"
                    )));
                }
            }
            records.insert(id, KeyRecord { key_type, role });
            // key_bytes automatically zeroed on drop via Zeroizing
        }

        // Start counter from the greater of: persisted counter or max observed ID + 1.
        let next_id = persisted_next_id.max(max_id + 1).max(1);

        Ok(Self {
            storage,
            store: Mutex::new(SqliteKeyStore {
                records,
                ed25519_keys,
                mlkem_keys,
                composite_seeds,
            }),
            next_id: AtomicU64::new(next_id),
        })
    }

    /// Allocates the next key handle ID and persists the counter.
    async fn next_handle(&self) -> Result<KeyHandle, PlatformError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let counter_bytes = (id + 1).to_le_bytes();
        self.storage.store(COUNTER_KEY, &counter_bytes).await?;
        Ok(KeyHandle::new(id))
    }

    /// Persists a key to `SQLite` storage as `[key_type || role ||
    /// private_key]`.
    async fn persist_key(
        &self,
        id: u64,
        private_key: &[u8; 32],
        key_type: u8,
        role: KeyRole,
    ) -> Result<(), PlatformError> {
        let mut blob = Zeroizing::new([0u8; ROW_LEN]);
        blob[0] = key_type;
        blob[1] = role.to_byte();
        blob[2..ROW_LEN].copy_from_slice(private_key);
        let key_path = format!("{KEY_PREFIX}{id}");
        self.storage.store(&key_path, blob.as_ref()).await
        // blob automatically zeroed on drop via Zeroizing
    }

    /// Removes a key from `SQLite` storage.
    async fn remove_persisted_key(&self, id: u64) -> Result<(), PlatformError> {
        let key_path = format!("{KEY_PREFIX}{id}");
        self.storage.delete(&key_path).await
    }

    /// Mints and persists a key of `key_type` in `role`.
    async fn generate(&self, key_type: KeyType, role: KeyRole) -> Result<KeyHandle, PlatformError> {
        let minted = match key_type {
            KeyType::CompositeSigning => Minted::Composite(
                CompositeSeed::generate()
                    .map_err(|e| PlatformError::CustodyError(format!("composite seed: {e}")))?,
            ),
            // Stub — see PQ-012
            KeyType::CompositeKeyEvent => {
                return Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL));
            }
            KeyType::Ed25519 => {
                let mut key_bytes = Zeroizing::new([0u8; 32]);
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, key_bytes.as_mut());
                Minted::Ed25519(key_bytes)
            }
            KeyType::HpkeMlKem1024P384 => {
                Minted::MlKem(MlKem1024P384PrivateKey::generate().map_err(|e| {
                    PlatformError::CustodyError(format!("MLKEM1024-P384 generation: {e}"))
                })?)
            }
        };
        let key_bytes = match &minted {
            Minted::Ed25519(key_bytes) => key_bytes.clone(),
            Minted::MlKem(key) => {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(key.seed());
                seed
            }
            Minted::Composite(seed) => Zeroizing::new(*seed.as_bytes()),
        };
        let handle = self.next_handle().await?;

        // Persist to storage before adding to cache.
        self.persist_key(handle.id(), &key_bytes, key_type.storage_code(), role)
            .await?;

        let mut store = self.store.lock().await;
        match minted {
            Minted::Ed25519(key_bytes) => {
                let signing_key = SigningKey::from_bytes(&key_bytes);
                store.ed25519_keys.insert(handle.id(), signing_key);
            }
            Minted::MlKem(key) => {
                store.mlkem_keys.insert(handle.id(), key);
            }
            Minted::Composite(seed) => {
                store.composite_seeds.insert(handle.id(), seed);
            }
        }
        store
            .records
            .insert(handle.id(), KeyRecord { key_type, role });
        drop(store);

        Ok(handle)
    }

    /// Returns the stored key type for a handle, or an error if not found.
    fn lookup_type(store: &SqliteKeyStore, handle: KeyHandle) -> Result<KeyType, PlatformError> {
        store
            .records
            .get(&handle.id())
            .map(|record| record.key_type)
            .ok_or(PlatformError::KeyNotFound)
    }

    /// The §9.10.4 P-256 pseudonym of identity `key_id` in `context_id` under
    /// `version`. A pseudonym has no private key, so this reads the identity
    /// seed under the store lock, derives the point, and stores nothing; a
    /// destroyed identity fails with `KeyNotFound` (§9.10.4.A).
    async fn derive_p256_pseudonym(
        &self,
        key_id: u64,
        context_id: &[u8],
        version: PseudonymVersion,
    ) -> Result<Pseudonym, PlatformError> {
        let store = self.store.lock().await;
        // Software custody (§9.10.4.A): the ikm is the identity private
        // seed, never the public key. Only an identity key derives, and it is
        // Ed25519, so its 32-byte seed is the ikm.
        let ikm = store.derive_source(key_id)?;
        drop(store);
        Ok(Pseudonym::new(derive_pseudonym(&ikm, context_id, version)))
    }
}

/// What `SqliteKeyCustody` names when it refuses a key-event key. A SQLite
/// custody stores a key-event key as an envelope, not a seed
/// (`17-persistence-and-storage.md` §17.8), and holds none until that
/// envelope exists.
const KEY_EVENT_REFUSAL: &str = "the SQLite custody holds no key-event key";

/// Both methods refuse every member until the custody holds key-event keys.
impl scp_kel::KeyEventSigner for SqliteKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        _member: &KeyHandle,
        _change: &scp_kel::SigningChange,
        _context: scp_crypto::SignatureContext,
    ) -> Result<scp_kel::IndexedSignature, scp_kel::KeyEventSignError> {
        // Stub — see PQ-012
        Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
    }

    async fn sign_probe(
        &self,
        _member: &KeyHandle,
        _probe: &scp_kel::CustodyProbe,
    ) -> Result<scp_kel::ProbeSignature, scp_kel::KeyEventSignError> {
        // Stub — see PQ-012
        Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
    }
}

// Trait uses RPITIT with explicit `+ Send` bound; async fn in trait
// does not guarantee Send futures, so manual impl Future is required.
#[allow(clippy::manual_async_fn, clippy::significant_drop_tightening)]
impl KeyCustody for SqliteKeyCustody {
    fn generate_keypair(
        &self,
        key_type: KeyType,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        async move {
            crate::traits::refuse_key_event_mint(key_type)?;
            self.generate(key_type, KeyRole::Operational).await
        }
    }

    fn generate_key_event_keypair(
        &self,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        // Stub — see PQ-012
        std::future::ready(Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL)))
    }

    fn generate_identity_keypair(
        &self,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        self.generate(KeyType::Ed25519, KeyRole::Identity)
    }

    fn sign(
        &self,
        key: &KeyHandle,
        data: &[u8],
    ) -> impl Future<Output = Result<Signature, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let store = self.store.lock().await;
            let kt = Self::lookup_type(&store, KeyHandle::new(key_id))?;
            if kt != KeyType::Ed25519 {
                return Err(wrong_type(kt, KeyType::Ed25519));
            }
            let signing_key = store
                .ed25519_keys
                .get(&key_id)
                .ok_or(PlatformError::KeyNotFound)?;
            let signature = signing_key.sign(data);
            drop(store);
            Ok(Signature::new(signature.to_bytes().to_vec()))
        }
    }

    fn sign_composite(
        &self,
        key: &KeyHandle,
        preimage: &[u8],
        context: scp_crypto::SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let store = self.store.lock().await;
            let kt = Self::lookup_type(&store, KeyHandle::new(key_id))?;
            if kt != KeyType::CompositeSigning {
                return Err(wrong_type(kt, KeyType::CompositeSigning));
            }
            sign_with_composite_seed(store.composite_seed(key_id)?, preimage, context)
        }
    }

    fn public_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<PublicKey, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let store = self.store.lock().await;
            let kt = Self::lookup_type(&store, KeyHandle::new(key_id))?;

            match kt {
                KeyType::Ed25519 => {
                    let signing_key = store
                        .ed25519_keys
                        .get(&key_id)
                        .ok_or(PlatformError::KeyNotFound)?;
                    let verifying_key: VerifyingKey = signing_key.verifying_key();
                    Ok(PublicKey::new(verifying_key.to_bytes().to_vec()))
                }
                KeyType::CompositeKeyEvent => Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL)),
                KeyType::CompositeSigning => composite_public_key(store.composite_seed(key_id)?),
                KeyType::HpkeMlKem1024P384 => Ok(PublicKey::new(
                    store.mlkem_key(key_id)?.public_key().as_bytes().to_vec(),
                )),
            }
        }
    }

    fn destroy_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let mut store = self.store.lock().await;
            let kt = Self::lookup_type(&store, KeyHandle::new(key_id))?;
            match kt {
                KeyType::Ed25519 => {
                    store.ed25519_keys.remove(&key_id);
                }
                KeyType::CompositeSigning => {
                    store.composite_seeds.remove(&key_id);
                }
                // A key-event key never loads (`KEY_EVENT_REFUSAL`), so no
                // handle names one.
                KeyType::CompositeKeyEvent => {}
                KeyType::HpkeMlKem1024P384 => {
                    store.mlkem_keys.remove(&key_id);
                }
            }
            store.records.remove(&key_id);
            drop(store);

            // Remove from persistent storage.
            self.remove_persisted_key(key_id).await?;

            Ok(())
        }
    }

    fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> impl Future<Output = Result<KemSharedSecret, PlatformError>> + Send {
        let key_id = key.id();
        // The enc is checked before any key is read (§9.5).
        let enc = crate::traits::mlkem1024p384_enc(enc);
        async move {
            let enc = enc?;
            let store = self.store.lock().await;
            let kt = Self::lookup_type(&store, KeyHandle::new(key_id))?;
            match kt {
                KeyType::HpkeMlKem1024P384 => Ok(crate::traits::mlkem1024p384_decapsulate(
                    store.mlkem_key(key_id)?,
                    &enc,
                )),
                KeyType::Ed25519 | KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
                    Err(wrong_type(kt, KeyType::HpkeMlKem1024P384))
                }
            }
        }
    }

    fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> impl Future<Output = Result<Pseudonym, PlatformError>> + Send {
        let key_id = key.id();
        let context_id = context_id.to_vec();
        async move {
            self.derive_p256_pseudonym(key_id, &context_id, PseudonymVersion::Static)
                .await
        }
    }

    fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> impl Future<Output = Result<Pseudonym, PlatformError>> + Send {
        let key_id = key.id();
        let context_id = context_id.to_vec();
        async move {
            self.derive_p256_pseudonym(
                key_id,
                &context_id,
                PseudonymVersion::Rotatable {
                    epoch: pseudonym_epoch,
                },
            )
            .await
        }
    }

    fn custody_type(&self, _key: &KeyHandle) -> CustodyType {
        CustodyType::Software
    }

    fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> impl Future<Output = Result<Zeroizing<[u8; 32]>, PlatformError>> + Send {
        async move {
            // Software custody: draw 32 bytes from OsRng. The bytes are
            // returned to the caller in a Zeroizing wrapper and never
            // persisted in this custody — the caller hands them to a
            // `PreRotationCustody` per spec §9.7.4.1 §1, §5(f).
            let mut seed = Zeroizing::new([0u8; 32]);
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
            Ok(seed)
        }
    }

    fn import_ed25519_signing_key(
        &self,
        seed: &Zeroizing<[u8; 32]>,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        async move {
            let handle = self.next_handle().await?;
            let key_bytes = Zeroizing::new(**seed);
            // The imported key is the migrated identity's new `#0`.
            self.persist_key(
                handle.id(),
                &key_bytes,
                KeyType::Ed25519.storage_code(),
                KeyRole::Identity,
            )
            .await?;

            let mut store = self.store.lock().await;
            let signing_key = SigningKey::from_bytes(&key_bytes);
            store.ed25519_keys.insert(handle.id(), signing_key);
            store.records.insert(
                handle.id(),
                KeyRecord {
                    key_type: KeyType::Ed25519,
                    role: KeyRole::Identity,
                },
            );

            Ok(handle)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_crypto::SignatureContext;
    use std::path::Path;

    /// A fence for one store; each registers its own exit handler.
    fn test_fence() -> scp_sqlite_pools::ConnectionFence {
        scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct")
    }

    const KEY_TYPE_ED25519: u8 = KeyType::Ed25519.storage_code();
    const KEY_TYPE_COMPOSITE_SIGNING: u8 = KeyType::CompositeSigning.storage_code();

    /// Creates a temporary `SqliteKeyCustody` for testing.
    async fn temp_custody(dir: &Path) -> SqliteKeyCustody {
        let key = [0x42u8; 32];
        let storage = SqliteStorage::new(&test_fence(), dir, &key).unwrap();
        SqliteKeyCustody::new(storage).await.unwrap()
    }

    #[tokio::test]
    async fn generate_and_retrieve_ed25519_key() {
        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;

        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();
        assert_eq!(pubkey.as_bytes().len(), 32);
    }

    #[tokio::test]
    async fn keys_survive_reload() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];

        // Generate keys with first instance.
        let handle_ed;
        let handle_x;
        let pubkey_ed;
        let pubkey_x;
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            handle_ed = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            handle_x = custody
                .generate_keypair(KeyType::HpkeMlKem1024P384)
                .await
                .unwrap();
            pubkey_ed = custody.public_key(&handle_ed).await.unwrap();
            pubkey_x = custody.public_key(&handle_x).await.unwrap();
        }

        // Reload from the same database.
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            let reloaded_ed = custody.public_key(&handle_ed).await.unwrap();
            let reloaded_x = custody.public_key(&handle_x).await.unwrap();
            assert_eq!(pubkey_ed.as_bytes(), reloaded_ed.as_bytes());
            assert_eq!(pubkey_x.as_bytes(), reloaded_x.as_bytes());
        }
    }

    #[tokio::test]
    async fn sign_produces_valid_signature() {
        use ed25519_dalek::Verifier;

        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;

        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let data = b"test message";
        let sig = custody.sign(&handle, data).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();

        let pk_bytes: [u8; 32] = pubkey.as_bytes().try_into().unwrap();
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: [u8; 64] = sig.as_bytes().try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(verifying_key.verify(data, &signature).is_ok());
    }

    /// A composite signing key signs a 4,732-byte field that verifies over
    /// the message under the context given and under no other; each sign
    /// method refuses the other's key type.
    #[tokio::test]
    async fn sign_composite_produces_valid_signature() {
        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;

        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let data = b"test message";
        let sig = custody
            .sign_composite(&handle, data, SignatureContext::Host)
            .await
            .unwrap();
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        let pubkey = custody.public_key(&handle).await.unwrap();
        let key = scp_crypto::composite::CompositePublicKey::from_bytes(pubkey.as_bytes()).unwrap();
        scp_crypto::composite::verify(&key, data, SignatureContext::Host, sig.signature()).unwrap();
        assert!(
            scp_crypto::composite::verify(&key, data, SignatureContext::Active, sig.signature())
                .is_err()
        );

        let ed = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert!(matches!(
            custody
                .sign_composite(&ed, data, SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::Ed25519,
            })
        ));
        assert!(matches!(
            custody.sign(&handle, data).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::CompositeSigning,
            })
        ));
    }

    /// The role is persisted. After a reopen the identity key and the
    /// imported key derive, and the operational Ed25519 key is refused by its
    /// role (it still signs). A row with an unknown role, or of the old
    /// 33-byte shape, and a handle counter of the wrong length fail the load.
    #[tokio::test]
    async fn identity_role_persists_and_bad_rows_fail() {
        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;
        let identity = custody.generate_identity_keypair().await.unwrap();
        let operational = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let imported = custody
            .import_ed25519_signing_key(&Zeroizing::new([6u8; 32]))
            .await
            .unwrap();
        drop(custody);

        let custody = temp_custody(dir.path()).await;
        custody.derive_pseudonym(&identity, b"ctx").await.unwrap();
        custody
            .derive_rotatable_pseudonym(&imported, b"ctx", 4)
            .await
            .unwrap();
        assert!(matches!(
            custody.derive_pseudonym(&operational, b"ctx").await,
            Err(PlatformError::NotIdentityKey)
        ));
        custody.sign(&operational, b"data").await.unwrap();

        let row = format!("{KEY_PREFIX}{}", operational.id());
        let mut blob = custody.storage.retrieve(&row).await.unwrap().unwrap();
        assert_eq!(
            (blob.len(), blob[1]),
            (ROW_LEN, KeyRole::Operational.to_byte())
        );
        drop(custody);
        let open = || SqliteStorage::new(&test_fence(), dir.path(), &[0x42u8; 32]).unwrap();
        blob[1] = 7;
        // An unknown role byte, then a short row.
        for bad in [blob.clone(), blob[..33].to_vec()] {
            let storage = open();
            storage.store(&row, &bad).await.unwrap();
            match SqliteKeyCustody::new(storage).await {
                Err(PlatformError::StorageError(_)) => {}
                Err(other) => panic!("{other:?}"),
                Ok(_) => panic!("a bad row must fail the load"),
            }
        }
        let storage = open();
        storage.delete(&row).await.unwrap();
        storage.store(COUNTER_KEY, &[1u8; 7]).await.unwrap();
        assert!(matches!(
            SqliteKeyCustody::new(storage).await,
            Err(PlatformError::StorageError(_))
        ));
    }

    /// Pseudonyms are P-256 (§9.10.4): the 33-byte point from the shared
    /// `scp_crypto` recipe over the identity seed, a handle that signs only a
    /// 32-byte digest, and misuse that fails closed. Never persisted.
    #[tokio::test]
    async fn derive_pseudonym_is_the_shared_recipe_over_the_identity_seed() {
        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;
        let seed = Zeroizing::new([0x24u8; 32]);
        let identity = custody.import_ed25519_signing_key(&seed).await.unwrap();

        for version in [
            PseudonymVersion::Static,
            PseudonymVersion::Rotatable { epoch: 3 },
        ] {
            let pseudo = match version {
                PseudonymVersion::Static => custody.derive_pseudonym(&identity, b"ctx").await,
                PseudonymVersion::Rotatable { epoch } => {
                    custody
                        .derive_rotatable_pseudonym(&identity, b"ctx", epoch)
                        .await
                }
            }
            .unwrap();
            let point = derive_pseudonym(&seed, b"ctx", version);
            assert_eq!(pseudo.public_key(), &point);
            assert_eq!(
                pseudo.routing_id(),
                &scp_crypto::pseudonym::pseudonym_routing_id(&point)
            );
        }
    }

    #[tokio::test]
    async fn destroy_key_removes_from_storage() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];

        let handle;
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            custody.destroy_key(&handle).await.unwrap();
        }

        // Reload — destroyed key should not be present.
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            assert!(custody.public_key(&handle).await.is_err());
        }
    }

    /// Destroying a composite signing key or an MLKEM1024-P384 key deletes
    /// its row, so it is gone after a reload while a sibling key survives.
    #[tokio::test]
    async fn destroyed_keys_are_gone_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];
        let (sign_handle, hpke_handle, kept, kept_pub);
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            sign_handle = custody
                .generate_keypair(KeyType::CompositeSigning)
                .await
                .unwrap();
            hpke_handle = custody
                .generate_keypair(KeyType::HpkeMlKem1024P384)
                .await
                .unwrap();
            kept = custody
                .generate_keypair(KeyType::CompositeSigning)
                .await
                .unwrap();
            kept_pub = custody.public_key(&kept).await.unwrap();
            custody.destroy_key(&sign_handle).await.unwrap();
            custody.destroy_key(&hpke_handle).await.unwrap();
            assert!(matches!(
                custody
                    .sign_composite(&sign_handle, &[0u8; 32], SignatureContext::Active)
                    .await,
                Err(PlatformError::KeyNotFound)
            ));
        }
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            for handle in [sign_handle, hpke_handle] {
                assert!(
                    storage
                        .retrieve(&format!("{KEY_PREFIX}{}", handle.id()))
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            assert!(matches!(
                custody.public_key(&sign_handle).await,
                Err(PlatformError::KeyNotFound)
            ));
            assert!(matches!(
                custody.public_key(&hpke_handle).await,
                Err(PlatformError::KeyNotFound)
            ));
            assert_eq!(custody.public_key(&kept).await.unwrap(), kept_pub);
        }
    }

    #[tokio::test]
    async fn handle_counter_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];

        let first_handle;
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            first_handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        }

        // Reload and generate a new key — handle should be higher.
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            let second_handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
            assert!(second_handle.id() > first_handle.id());
        }
    }

    // Construction fails closed on a corrupt persisted record (§17.17.1
    // SCP-CAPSEL-8001 of `.docs/specs/17-persistence-and-storage.md`):
    // `SqliteKeyCustody::new` returns `PlatformError::StorageError` and no
    // custody object.

    /// Opens storage in `dir`, writes `value` at `key`, and returns what
    /// `SqliteKeyCustody::new` makes of the store afterwards.
    async fn open_after_writing(
        dir: &Path,
        key: &str,
        value: &[u8],
    ) -> Result<SqliteKeyCustody, PlatformError> {
        let db_key = [0x42u8; 32];
        {
            let storage = SqliteStorage::new(&test_fence(), dir, &db_key).unwrap();
            storage.store(key, value).await.unwrap();
        }
        let storage = SqliteStorage::new(&test_fence(), dir, &db_key).unwrap();
        SqliteKeyCustody::new(storage).await
    }

    fn expect_storage_error(result: Result<SqliteKeyCustody, PlatformError>, needle: &str) {
        match result {
            Err(PlatformError::StorageError(msg)) => assert!(
                msg.contains(needle),
                "the error must contain {needle:?}: {msg}"
            ),
            Err(other) => panic!("expected PlatformError::StorageError, got {other:?}"),
            Ok(_) => panic!(
                "SqliteKeyCustody::new must fail closed on a corrupt record \
                 (spec §17.17.1 SCP-CAPSEL-8001)"
            ),
        }
    }

    #[tokio::test]
    async fn new_on_a_key_record_of_wrong_length_fails_closed_with_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let record = format!("{KEY_PREFIX}1");
        let result = open_after_writing(dir.path(), &record, &[KEY_TYPE_ED25519; 12]).await;
        expect_storage_error(result, "invalid length");
    }

    #[tokio::test]
    async fn new_on_a_key_record_of_unknown_type_fails_closed_with_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let record = format!("{KEY_PREFIX}1");
        // A full-length row with a valid role byte, so the type byte is what
        // the load refuses.
        let mut value = vec![0xEEu8, KeyRole::Operational.to_byte()];
        value.extend_from_slice(&[0x07u8; 32]);
        assert_eq!(value.len(), ROW_LEN);
        let result = open_after_writing(dir.path(), &record, &value).await;
        expect_storage_error(result, "unknown type");
    }

    /// §17.3 retires codes 1, 2, 3 and 4 (X25519, P-256 signing, HPKE P-256,
    /// P-256 key event). No key type takes them, so a row carrying one fails
    /// the load like any other unknown type.
    #[tokio::test]
    async fn new_on_a_key_record_of_a_retired_type_byte_fails_closed() {
        for code in [1u8, 2, 3, 4] {
            let dir = tempfile::tempdir().unwrap();
            let record = format!("{KEY_PREFIX}1");
            let mut value = vec![code, KeyRole::Operational.to_byte()];
            value.extend_from_slice(&[0x07u8; 32]);
            let result = open_after_writing(dir.path(), &record, &value).await;
            expect_storage_error(result, &format!("unknown type {code}"));
        }
    }

    /// A handle counter of the wrong length is refused rather than read as 0.
    /// Read as 0, the counter would restart above the highest surviving key
    /// and reissue the handle of any key destroyed after it.
    #[tokio::test]
    async fn new_on_a_handle_counter_of_wrong_length_fails_closed_with_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let result = open_after_writing(dir.path(), COUNTER_KEY, &[0x05u8; 3]).await;
        expect_storage_error(result, "handle counter has invalid length 3");
    }

    #[tokio::test]
    async fn custody_type_returns_software() {
        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert_eq!(custody.custody_type(&handle), CustodyType::Software);
    }

    /// The SQLite custody holds no key-event key yet: the mint, `sign_change`
    /// and `sign_probe` each return the typed refusal and the mint writes no
    /// row, and a row carrying the composite key-event code 7 fails the load
    /// rather than reaching any key map.
    #[tokio::test]
    async fn key_events_are_refused() {
        use scp_kel::KeyEventSigner as _;

        let dir = tempfile::tempdir().unwrap();
        let custody = temp_custody(dir.path()).await;
        assert!(matches!(
            custody.generate_key_event_keypair().await,
            Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        assert!(matches!(
            custody.generate_keypair(KeyType::CompositeKeyEvent).await,
            Err(PlatformError::WrongKeyType {
                actual: KeyType::CompositeKeyEvent,
                ..
            })
        ));
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        assert_eq!(
            handle.id(),
            1,
            "the refused mints drew no handle and wrote no row"
        );
        let change = scp_testing::conformance::key_custody::inception_change().unwrap();
        assert!(matches!(
            custody
                .sign_change(&handle, &change, scp_crypto::SignatureContext::Root)
                .await,
            Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        let probe = scp_kel::CustodyProbe::fresh().unwrap();
        assert!(matches!(
            custody.sign_probe(&handle, &probe).await,
            Err(scp_kel::KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        drop(custody);

        let other = tempfile::tempdir().unwrap();
        let record = format!("{KEY_PREFIX}1");
        let mut value = vec![
            KeyType::CompositeKeyEvent.storage_code(),
            KeyRole::Operational.to_byte(),
        ];
        value.extend_from_slice(&[0x07u8; 32]);
        let result = open_after_writing(other.path(), &record, &value).await;
        expect_storage_error(result, "is a key-event key");
    }

    /// An MLKEM1024-P384 key persists as storage code 5 holding its seed and,
    /// after a reopen, decapsulates an encapsulation to its public key to the
    /// sender's shared secret. Fails if the reload maps code 5 elsewhere or
    /// rebuilds another key from the seed.
    #[tokio::test]
    async fn mlkem1024p384_key_round_trips_through_reopen_and_decapsulates() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];
        let (handle, public);
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            handle = custody
                .generate_keypair(KeyType::HpkeMlKem1024P384)
                .await
                .unwrap();
            public = custody.public_key(&handle).await.unwrap();
            assert_eq!(
                public.as_bytes().len(),
                scp_crypto::mlkem1024p384::PUBLIC_KEY_LEN
            );
        }
        let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
        let row = storage
            .retrieve(&format!("{KEY_PREFIX}{}", handle.id()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row[0], 5);
        let custody = SqliteKeyCustody::new(storage).await.unwrap();
        assert_eq!(custody.public_key(&handle).await.unwrap(), public);
        let recipient =
            scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(public.as_bytes())
                .unwrap();
        let (enc, sent) = scp_crypto::mlkem1024p384::encapsulate(&recipient).unwrap();
        let opened = custody.decapsulate(&handle, enc.as_bytes()).await.unwrap();
        assert_eq!(opened.as_bytes(), sent.as_bytes());
        assert!(matches!(
            custody.sign(&handle, &[0u8; 32]).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::HpkeMlKem1024P384,
            })
        ));
    }

    /// A composite signing key survives a reload under storage code 6
    /// (§17.3), and the reloaded key's signatures verify under the public key
    /// reported before the reload.
    #[tokio::test]
    async fn composite_key_survives_reload_with_code_6() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];
        let (sign_handle, sign_pub);
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            sign_handle = custody
                .generate_keypair(KeyType::CompositeSigning)
                .await
                .unwrap();
            sign_pub = custody.public_key(&sign_handle).await.unwrap();
            assert_eq!(
                sign_pub.as_bytes().len(),
                scp_crypto::composite::PUBLIC_KEY_LEN
            );
        }
        {
            let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
            let sign_row = storage
                .retrieve(&format!("{KEY_PREFIX}{}", sign_handle.id()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(sign_row[0], 6);

            let custody = SqliteKeyCustody::new(storage).await.unwrap();
            assert_eq!(custody.public_key(&sign_handle).await.unwrap(), sign_pub);

            let composite =
                scp_crypto::composite::CompositePublicKey::from_bytes(sign_pub.as_bytes()).unwrap();
            for i in 0..4u8 {
                let message = [i; 40];
                let sig = custody
                    .sign_composite(&sign_handle, &message, SignatureContext::Active)
                    .await
                    .unwrap();
                scp_crypto::composite::verify(
                    &composite,
                    &message,
                    SignatureContext::Active,
                    sig.signature(),
                )
                .unwrap();
            }
        }
    }

    /// A full-length row whose stored key decodes to no key fails the load:
    /// the all-zero composite seed (`scp_crypto::seed`).
    #[tokio::test]
    async fn load_rejects_an_invalid_stored_seed() {
        let dir = tempfile::tempdir().unwrap();
        let key = [0x42u8; 32];
        let storage = SqliteStorage::new(&test_fence(), dir.path(), &key).unwrap();
        let mut blob = vec![KEY_TYPE_COMPOSITE_SIGNING, KeyRole::Operational.to_byte()];
        blob.extend_from_slice(&[0u8; 32]);
        assert_eq!(blob.len(), ROW_LEN);
        storage
            .store(&format!("{KEY_PREFIX}7"), &blob)
            .await
            .unwrap();
        assert!(matches!(
            SqliteKeyCustody::new(storage).await,
            Err(PlatformError::StorageError(_))
        ));
    }
}
