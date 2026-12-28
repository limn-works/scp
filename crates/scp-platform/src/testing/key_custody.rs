//! In-memory [`KeyCustody`] implementation for testing.
//!
//! Stores Ed25519 and P-256 keypairs, MLKEM1024-P384 keys and composite seeds in
//! `HashMap`s indexed by opaque integer handles. Supports optional seeded RNG for deterministic key generation.
//! See ADR-006 in `.docs/adrs/phase-1.md`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::{CryptoRng, RngCore, SeedableRng};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use scp_crypto::SignatureContext;
use scp_crypto::seed::CompositeSeed;
use scp_kel::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, ProbeSignature,
    SigningChange,
};

use crate::error::PlatformError;
use crate::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyRole, KeyType, Pseudonym, PublicKey, Signature,
    composite_public_key, composite_seed, mlkem1024p384_decapsulate, mlkem1024p384_enc,
    mlkem1024p384_key_from_seed, refuse_key_event_mint, sign_with_composite_seed,
};
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::signature_field::ScpSignature;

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

/// Signs `message` with the composite key `seed` derives, under `context`:
/// the key-event signature of a root member, a K′ member or an `#active`
/// key-event key (`09-security-model.md` §9.5 "Keys from seeds", §9.7.4.2
/// R10). The expanded key lives only for this call and drops before it
/// returns.
///
/// # Errors
///
/// [`KeyEventSignError::WrongKeyType`](scp_kel::KeyEventSignError::WrongKeyType)
/// for [`SignatureContext::Recovery`](scp_crypto::SignatureContext::Recovery),
/// the one context a composite key does not take, and a
/// [`Substrate`](scp_kel::KeyEventSignError::Substrate) failure when the
/// derivation, the signature or its field encoding fails.
fn sign_composite_key_event(
    seed: &CompositeSeed,
    message: &[u8],
    context: SignatureContext,
) -> Result<ScpSignature, KeyEventSignError> {
    if matches!(context, SignatureContext::Recovery) {
        return Err(KeyEventSignError::WrongKeyType);
    }
    sign_with_composite_seed(seed, message, context).map_err(KeyEventSignError::from)
}

/// Internal key storage. MLKEM1024-P384 keys sit in `mlkem_keys`, and
/// composite signing and key-event keys in
/// `composite_seeds` as their seeds (§9.5 "Keys from seeds"); the handle's
/// entry in `records` says which operations it permits and whether it may
/// derive.
struct KeyStore {
    ed25519_keys: HashMap<u64, SigningKey>,
    mlkem_keys: HashMap<u64, MlKem1024P384PrivateKey>,
    composite_seeds: HashMap<u64, CompositeSeed>,
    records: HashMap<u64, KeyRecord>,
}

impl KeyStore {
    fn new() -> Self {
        Self {
            ed25519_keys: HashMap::new(),
            mlkem_keys: HashMap::new(),
            composite_seeds: HashMap::new(),
            records: HashMap::new(),
        }
    }

    /// Returns the stored record for a handle, or an error if not found.
    fn lookup(&self, handle: KeyHandle) -> Result<KeyRecord, PlatformError> {
        self.records
            .get(&handle.id())
            .copied()
            .ok_or(PlatformError::KeyNotFound)
    }

    /// Returns the stored key type for a handle, or an error if not found.
    fn lookup_type(&self, handle: KeyHandle) -> Result<KeyType, PlatformError> {
        self.lookup(handle).map(|record| record.key_type)
    }

    /// Records `key_type` and `role` for `handle`.
    fn record(&mut self, handle: KeyHandle, key_type: KeyType, role: KeyRole) {
        self.records
            .insert(handle.id(), KeyRecord { key_type, role });
    }

    /// The Ed25519 seed of a pseudonym-derivation source, after the role and
    /// type check (§9.10.4.A).
    fn derive_source(&self, key_id: u64) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        let KeyRecord { key_type, role } = self.lookup(KeyHandle::new(key_id))?;
        crate::traits::require_derive_source(role, key_type)?;
        let signing_key = self
            .ed25519_keys
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)?;
        Ok(Zeroizing::new(signing_key.to_bytes()))
    }

    /// The seed under `key_id` when its key is of `expected` type, one of
    /// the two composite types. Any other key type is `WrongKeyType`; an
    /// unknown or destroyed handle is `KeyNotFound`.
    fn composite_seed_of(
        &self,
        key_id: u64,
        expected: KeyType,
    ) -> Result<&CompositeSeed, PlatformError> {
        let key_type = self.lookup_type(KeyHandle::new(key_id))?;
        if key_type != expected {
            return Err(wrong_type(key_type, expected));
        }
        self.composite_seeds
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)
    }

    /// The generated MLKEM1024-P384 key behind `key_id`.
    fn mlkem_key(&self, key_id: u64) -> Result<&MlKem1024P384PrivateKey, PlatformError> {
        self.mlkem_keys
            .get(&key_id)
            .ok_or(PlatformError::KeyNotFound)
    }
}

/// In-memory implementation of [`KeyCustody`] for testing.
///
/// Stores cryptographic key material in memory using `HashMap`s. Keys are
/// identified by opaque integer handles allocated by an atomic counter. This
/// implementation provides the same API surface as production hardware-backed
/// adapters (Secure Enclave, Android Keystore) but requires no platform
/// dependencies.
///
/// # Deterministic Testing
///
/// Use [`InMemoryKeyCustody::from_seed_bytes`] to create an instance with a
/// seedable RNG for reproducible test scenarios.
///
/// # Thread Safety
///
/// All mutable state is protected by a `tokio::sync::Mutex`, making this type
/// safe to share across async tasks.
///
/// See ADR-006 in `.docs/adrs/phase-1.md`.
pub struct InMemoryKeyCustody {
    store: Mutex<KeyStore>,
    // Trait-object RNG that preserves the `CryptoRng` marker across the
    // `Box<dyn ...>` boundary. Both constructors (`new` from `OsRng`,
    // `from_seed_bytes` from `StdRng::from_seed`) only accept RNGs that
    // are `CryptoRng + RngCore + Send`, so the marker is upheld at
    // every call site.
    rng: Mutex<Box<dyn SecureRng>>,
    next_id: AtomicU64,
}

/// Composite trait combining [`RngCore`], [`CryptoRng`], and [`Send`].
///
/// The `Box<dyn SecureRng>` held by [`InMemoryKeyCustody`] is a
/// trait-object RNG. A bare `Box<dyn RngCore + Send>` would lose the
/// [`CryptoRng`] marker at the trait-object boundary — consumers of
/// the boxed RNG would see only [`RngCore`]. This composite trait
/// keeps both markers observable through erasure, and the blanket
/// impl covers every concrete RNG that already satisfies the bound.
trait SecureRng: RngCore + CryptoRng + Send {}

impl<R: RngCore + CryptoRng + Send + ?Sized> SecureRng for R {}

impl InMemoryKeyCustody {
    /// Creates a new in-memory key custody with a cryptographically secure RNG.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: Mutex::new(KeyStore::new()),
            rng: Mutex::new(Box::new(rand::rngs::OsRng)),
            next_id: AtomicU64::new(1),
        }
    }

    /// Creates a new in-memory key custody with a deterministic RNG seeded by
    /// the full 32-byte `seed`.
    ///
    /// This is the byte-level seed API used by cross-bridge parity testing
    /// (ADR-046): bridges that accept a 32-byte seed from the harness feed it
    /// directly into this constructor so that every bridge's
    /// `generate_keypair` call sequence yields byte-identical keys. Callers with a narrower source of entropy (e.g. a u64
    /// determinism fixture) must zero-pad into a full `[u8; 32]` at the
    /// call site — the library no longer does this implicitly.
    ///
    /// # Determinism contract
    ///
    /// Given a fixed `seed`, `rand::rngs::StdRng::from_seed(seed)` produces a
    /// deterministic byte stream. `KeyCustody::generate_keypair` consumes
    /// exactly 32 bytes from the RNG per call (via `fill_bytes`), whatever the
    /// key type, and feeds them into `ed25519_dalek::SigningKey::from_bytes`
    /// (Ed25519), the MLKEM1024-P384 seed expansion, or
    /// `CompositeSeed::from_bytes` (a
    /// composite signing or key-event key's seed). The first
    /// handle therefore has private key `seed_stream[0..32]`, the second has
    /// `seed_stream[32..64]`, and so on. This contract is the basis of the
    /// cross-bridge byte-exact identity parity test.
    ///
    /// An all-zero composite seed (probability 2^-256), or an MLKEM1024-P384
    /// seed that names no key (probability below 2^-190), fails the call with
    /// [`PlatformError::CustodyError`] rather than
    /// drawing again, so the stream position never depends on the key
    /// material.
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        let rng = rand::rngs::StdRng::from_seed(seed);
        Self {
            store: Mutex::new(KeyStore::new()),
            rng: Mutex::new(Box::new(rng)),
            next_id: AtomicU64::new(1),
        }
    }

    /// Allocates the next key handle ID.
    fn next_handle(&self) -> KeyHandle {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        KeyHandle::new(id)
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
        // seed, never the public key. Only an identity key derives, and it
        // is Ed25519, so its 32-byte seed is the ikm.
        let ikm = store.derive_source(key_id)?;
        drop(store);
        Ok(Pseudonym::new(derive_pseudonym(&ikm, context_id, version)))
    }

    /// Imports an existing Ed25519 private key and returns a handle to it.
    ///
    /// This is used in tests where the signing key must match an externally
    /// provided key, such as a fixed-seed identity key whose verifying key a
    /// test's key resolver returns.
    pub async fn import_ed25519_key(&self, private_key_bytes: &[u8; 32]) -> KeyHandle {
        let handle = self.next_handle();
        let signing_key = SigningKey::from_bytes(private_key_bytes);
        let mut store = self.store.lock().await;
        store.ed25519_keys.insert(handle.id(), signing_key);
        store.record(handle, KeyType::Ed25519, KeyRole::Operational);
        handle
    }

    /// Imports `seed` as a [`KeyType::CompositeSigning`] key in `role` and
    /// returns a handle to it.
    ///
    /// A test uses this where a composite signing key must match a fixed seed,
    /// such as a key whose public key a test's key resolver returns.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] for the all-zero seed.
    pub async fn import_composite_seed(
        &self,
        seed: &Zeroizing<[u8; 32]>,
        role: KeyRole,
    ) -> Result<KeyHandle, PlatformError> {
        let seed = composite_seed(seed)?;
        let handle = self.next_handle();
        let mut store = self.store.lock().await;
        store.composite_seeds.insert(handle.id(), seed);
        store.record(handle, KeyType::CompositeSigning, role);
        drop(store);
        Ok(handle)
    }

    /// Mints a key of `key_type` in `role`. Consumes exactly 32 RNG bytes
    /// in either role (ADR-046).
    async fn generate(&self, key_type: KeyType, role: KeyRole) -> Result<KeyHandle, PlatformError> {
        let handle = self.next_handle();
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        self.rng.lock().await.fill_bytes(key_bytes.as_mut());

        let mut store = self.store.lock().await;
        match key_type {
            KeyType::Ed25519 => {
                let signing_key = SigningKey::from_bytes(&key_bytes);
                store.ed25519_keys.insert(handle.id(), signing_key);
            }
            KeyType::HpkeMlKem1024P384 => {
                // The 32 RNG bytes are the key's seed (§9.5, "Keys from
                // seeds"), so the stream position never depends on the key.
                let key = mlkem1024p384_key_from_seed(&key_bytes)?;
                store.mlkem_keys.insert(handle.id(), key);
            }
            KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
                store
                    .composite_seeds
                    .insert(handle.id(), composite_seed(&key_bytes)?);
            }
        }
        store.record(handle, key_type, role);
        drop(store);

        Ok(handle)
    }
}

impl Default for InMemoryKeyCustody {
    fn default() -> Self {
        Self::new()
    }
}

use scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey;
use scp_crypto::pseudonym::{PseudonymVersion, derive_pseudonym};

// Trait uses RPITIT with explicit `+ Send` bound; async fn in trait
// does not guarantee Send futures, so manual impl Future is required.
#[allow(clippy::manual_async_fn)]
impl KeyCustody for InMemoryKeyCustody {
    fn generate_keypair(
        &self,
        key_type: KeyType,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        async move {
            refuse_key_event_mint(key_type)?;
            self.generate(key_type, KeyRole::Operational).await
        }
    }

    fn generate_key_event_keypair(
        &self,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        self.generate(KeyType::CompositeKeyEvent, KeyRole::Operational)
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
            let key_type = store.lookup_type(KeyHandle::new(key_id))?;
            if key_type != KeyType::Ed25519 {
                return Err(wrong_type(key_type, KeyType::Ed25519));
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
        context: SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let store = self.store.lock().await;
            let signature = sign_with_composite_seed(
                store.composite_seed_of(key_id, KeyType::CompositeSigning)?,
                preimage,
                context,
            );
            drop(store);
            signature
        }
    }

    fn public_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<PublicKey, PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let store = self.store.lock().await;
            let key_type = store.lookup_type(KeyHandle::new(key_id))?;

            let result = match key_type {
                KeyType::Ed25519 => {
                    let signing_key = store
                        .ed25519_keys
                        .get(&key_id)
                        .ok_or(PlatformError::KeyNotFound)?;
                    let verifying_key: VerifyingKey = signing_key.verifying_key();
                    Ok(PublicKey::new(verifying_key.to_bytes().to_vec()))
                }
                KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
                    composite_public_key(store.composite_seed_of(key_id, key_type)?)
                }
                KeyType::HpkeMlKem1024P384 => Ok(PublicKey::new(
                    store.mlkem_key(key_id)?.public_key().as_bytes().to_vec(),
                )),
            };
            drop(store);
            result
        }
    }

    fn destroy_key(
        &self,
        key: &KeyHandle,
    ) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let key_id = key.id();
        async move {
            let mut store = self.store.lock().await;
            let key_type = store.lookup_type(KeyHandle::new(key_id))?;
            match key_type {
                KeyType::Ed25519 => {
                    store.ed25519_keys.remove(&key_id);
                }
                KeyType::HpkeMlKem1024P384 => {
                    store.mlkem_keys.remove(&key_id);
                }
                KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
                    store.composite_seeds.remove(&key_id);
                }
            }
            store.records.remove(&key_id);
            drop(store);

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
        let enc = mlkem1024p384_enc(enc);
        async move {
            let enc = enc?;
            let store = self.store.lock().await;
            let key_type = store.lookup_type(KeyHandle::new(key_id))?;
            match key_type {
                KeyType::HpkeMlKem1024P384 => {
                    Ok(mlkem1024p384_decapsulate(store.mlkem_key(key_id)?, &enc))
                }
                KeyType::Ed25519 | KeyType::CompositeSigning | KeyType::CompositeKeyEvent => {
                    Err(wrong_type(key_type, KeyType::HpkeMlKem1024P384))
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
        CustodyType::InMemory
    }

    fn import_ed25519_signing_key(
        &self,
        seed: &Zeroizing<[u8; 32]>,
    ) -> impl Future<Output = Result<KeyHandle, PlatformError>> + Send {
        // Wrap the local copy in `Zeroizing` immediately so the bytes
        // are wiped when this function returns. `[u8; 32]` is `Copy`,
        // so dereferencing the borrow performs a stack copy; capturing
        // it directly into a `Zeroizing` ensures the wrapper owns the
        // only stack residue (the original `seed` is owned by the
        // caller and stays in their `Zeroizing`).
        let seed_copy: Zeroizing<[u8; 32]> = Zeroizing::new(**seed);
        async move {
            let handle = self.next_handle();
            let signing_key = SigningKey::from_bytes(&seed_copy);

            let mut store = self.store.lock().await;
            store.ed25519_keys.insert(handle.id(), signing_key);
            // The imported key is the migrated identity's new `#0`.
            store.record(handle, KeyType::Ed25519, KeyRole::Identity);
            drop(store);

            // `seed_copy: Zeroizing<[u8; 32]>` drops here → bytes wiped.
            Ok(handle)
        }
    }

    fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> impl Future<Output = Result<Zeroizing<[u8; 32]>, PlatformError>> + Send {
        async move {
            // Draw 32 bytes from the SAME RNG used by `generate_keypair`. This
            // preserves the ADR-046 byte-parity invariant: the seeded
            // bridge-parity tests expect `seed[0..32]` → identity_key,
            // `seed[32..64]` → active_signing_key, `seed[64..96]` →
            // pre-rotation key. Calling this method between identity and
            // active generations would break parity; the dht::create flow
            // is responsible for the correct ordering.
            let mut seed = Zeroizing::new([0u8; 32]);
            self.rng.lock().await.fill_bytes(seed.as_mut());
            Ok(seed)
        }
    }
}

impl KeyEventSigner for InMemoryKeyCustody {
    type Member = KeyHandle;

    /// Signs the change's signed preimage under `context` with a key-event
    /// key's composite key (§9.7.4.2 R10).
    async fn sign_change(
        &self,
        member: &KeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        let store = self.store.lock().await;
        let signature = sign_composite_key_event(
            store.composite_seed_of(member.id(), KeyType::CompositeKeyEvent)?,
            change.signed_preimage(),
            context,
        );
        drop(store);
        Ok(IndexedSignature::Composite(signature?))
    }

    /// Signs the probe's message under `SignatureContext::Root` with a
    /// key-event key's composite key (§9.7.4.1 item 5, step d).
    async fn sign_probe(
        &self,
        member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        let store = self.store.lock().await;
        let signature = sign_composite_key_event(
            store.composite_seed_of(member.id(), KeyType::CompositeKeyEvent)?,
            &probe.message(),
            SignatureContext::Root,
        );
        drop(store);
        Ok(ProbeSignature::composite(signature?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    /// Converts a `u64` into a 32-byte seed (low 8 bytes little-endian,
    /// remaining 24 bytes zero) for determinism tests that only need a
    /// small-integer handle. Callers that actually want full 32-byte
    /// entropy should pass a `[u8; 32]` to `from_seed_bytes` directly.
    #[must_use]
    fn seed_from_u64(v: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&v.to_le_bytes());
        out
    }

    use super::*;
    use hmac::{Hmac, Mac};
    use scp_crypto::composite::{CompositePublicKey, verify};
    use scp_crypto::pseudonym::{derive_pseudonym_secret, pseudonym_from_context_seed};
    use scp_crypto::signature_field::SCP_SIGNATURE_BYTES;
    use sha2::Sha256;

    /// The identity key draws the same 32 RNG bytes as an Ed25519
    /// `generate_keypair` (ADR-046), so a seeded custody mints the same key
    /// whichever role it asks for. Role refusal is in the shared
    /// `key_custody_conformance!` suite.
    #[tokio::test]
    async fn identity_generation_draws_the_ed25519_rng_bytes() {
        let custody = InMemoryKeyCustody::from_seed_bytes([7u8; 32]);
        let identity = custody.generate_identity_keypair().await.unwrap();
        let parity = InMemoryKeyCustody::from_seed_bytes([7u8; 32]);
        let minted = parity.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert_eq!(
            custody.public_key(&identity).await.unwrap().as_bytes(),
            parity.public_key(&minted).await.unwrap().as_bytes()
        );
    }

    #[tokio::test]
    async fn generate_ed25519_keypair_returns_handle() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert!(handle.id() > 0);
    }

    #[tokio::test]
    async fn sign_with_ed25519_key_succeeds() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let data = b"hello world";
        let sig = custody.sign(&handle, data).await.unwrap();
        assert_eq!(sig.as_bytes().len(), 64);
    }

    #[tokio::test]
    async fn public_key_ed25519_returns_32_bytes() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();
        assert_eq!(pubkey.as_bytes().len(), 32);
    }

    #[tokio::test]
    async fn destroy_key_makes_subsequent_operations_fail() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        // Key works before destruction.
        custody.sign(&handle, b"test").await.unwrap();

        // Destroy the key.
        custody.destroy_key(&handle).await.unwrap();

        // All operations should now fail.
        assert!(custody.sign(&handle, b"test").await.is_err());
        assert!(custody.public_key(&handle).await.is_err());
        assert!(custody.destroy_key(&handle).await.is_err());
    }

    #[tokio::test]
    async fn derive_pseudonym_is_deterministic() {
        let custody = InMemoryKeyCustody::from_seed_bytes(seed_from_u64(42));
        let handle = custody.generate_identity_keypair().await.unwrap();
        let context_id = b"test-context";

        let first = custody.derive_pseudonym(&handle, context_id).await.unwrap();
        let second = custody.derive_pseudonym(&handle, context_id).await.unwrap();

        // Same identity key + same context_id = same pseudonym public key.
        assert_eq!(
            first.public_key().to_compressed(),
            second.public_key().to_compressed()
        );
    }

    #[tokio::test]
    async fn derive_pseudonym_different_contexts_produce_different_keys() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_identity_keypair().await.unwrap();

        let first = custody
            .derive_pseudonym(&handle, b"context-a")
            .await
            .unwrap();
        let second = custody
            .derive_pseudonym(&handle, b"context-b")
            .await
            .unwrap();

        // Different contexts produce different pseudonyms.
        assert_ne!(
            first.public_key().to_compressed(),
            second.public_key().to_compressed()
        );
    }

    #[tokio::test]
    async fn derive_pseudonym_with_hpke_key_fails() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let result = custody.derive_pseudonym(&handle, b"ctx").await;
        assert!(
            matches!(result, Err(PlatformError::NotIdentityKey)),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn from_seed_bytes_is_deterministic_across_instances() {
        // Two custodies created with the same 32-byte seed must produce
        // byte-identical Ed25519 key sequences. This is the invariant the
        // cross-bridge parity harness relies on (ADR-046).
        let seed = [0xA5u8; 32];
        let c1 = InMemoryKeyCustody::from_seed_bytes(seed);
        let c2 = InMemoryKeyCustody::from_seed_bytes(seed);

        for _ in 0..3 {
            let h1 = c1.generate_keypair(KeyType::Ed25519).await.unwrap();
            let h2 = c2.generate_keypair(KeyType::Ed25519).await.unwrap();
            let p1 = c1.public_key(&h1).await.unwrap();
            let p2 = c2.public_key(&h2).await.unwrap();
            assert_eq!(p1.as_bytes(), p2.as_bytes());
        }
    }

    #[tokio::test]
    async fn from_seed_bytes_different_seeds_diverge() {
        let c1 = InMemoryKeyCustody::from_seed_bytes([0u8; 32]);
        let c2 = InMemoryKeyCustody::from_seed_bytes([1u8; 32]);
        let h1 = c1.generate_keypair(KeyType::Ed25519).await.unwrap();
        let h2 = c2.generate_keypair(KeyType::Ed25519).await.unwrap();
        let p1 = c1.public_key(&h1).await.unwrap();
        let p2 = c2.public_key(&h2).await.unwrap();
        assert_ne!(p1.as_bytes(), p2.as_bytes());
    }

    #[tokio::test]
    async fn custody_type_always_returns_in_memory() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert_eq!(custody.custody_type(&handle), CustodyType::InMemory);
    }

    #[tokio::test]
    async fn sign_with_destroyed_key_returns_key_not_found() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        custody.destroy_key(&handle).await.unwrap();
        match custody.sign(&handle, b"data").await.unwrap_err() {
            PlatformError::KeyNotFound => {}
            other => panic!("expected KeyNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sign_with_invalid_handle_returns_key_not_found() {
        let custody = InMemoryKeyCustody::new();
        let bogus = KeyHandle::new(9999);
        match custody.sign(&bogus, b"data").await.unwrap_err() {
            PlatformError::KeyNotFound => {}
            other => panic!("expected KeyNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn seeded_custody_produces_deterministic_keys() {
        let first = InMemoryKeyCustody::from_seed_bytes(seed_from_u64(12345));
        let second = InMemoryKeyCustody::from_seed_bytes(seed_from_u64(12345));

        let handle_first = first.generate_keypair(KeyType::Ed25519).await.unwrap();
        let handle_second = second.generate_keypair(KeyType::Ed25519).await.unwrap();

        let pk_first = first.public_key(&handle_first).await.unwrap();
        let pk_second = second.public_key(&handle_second).await.unwrap();

        assert_eq!(pk_first.as_bytes(), pk_second.as_bytes());
    }

    #[tokio::test]
    async fn ed25519_signature_verifies_correctly() {
        use ed25519_dalek::Verifier;

        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let data = b"important message";

        let sig = custody.sign(&handle, data).await.unwrap();
        let pubkey = custody.public_key(&handle).await.unwrap();

        let pk_bytes: [u8; 32] = pubkey.as_bytes().try_into().unwrap();
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig_bytes: [u8; 64] = sig.as_bytes().try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        assert!(verifying_key.verify(data, &signature).is_ok());
    }

    /// `sign_composite` returns the 4,732-byte field, which verifies over the message
    /// and context given and under no other context or message (§9.5).
    #[tokio::test]
    async fn composite_signature_verifies_over_message_and_context() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let data = b"important message";

        let sig = custody
            .sign_composite(&handle, data, SignatureContext::Active)
            .await
            .unwrap();
        assert_eq!(sig.as_bytes().len(), SCP_SIGNATURE_BYTES);
        let public =
            CompositePublicKey::from_bytes(custody.public_key(&handle).await.unwrap().as_bytes())
                .unwrap();
        verify(&public, data, SignatureContext::Active, sig.signature()).unwrap();
        assert!(verify(&public, data, SignatureContext::Host, sig.signature()).is_err());
        assert!(
            verify(
                &public,
                b"other message",
                SignatureContext::Active,
                sig.signature()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn handles_are_unique_across_key_types() {
        let custody = InMemoryKeyCustody::new();
        let h1 = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let h2 = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let h3 = custody.generate_keypair(KeyType::Ed25519).await.unwrap();

        assert_ne!(h1.id(), h2.id());
        assert_ne!(h2.id(), h3.id());
        assert_ne!(h1.id(), h3.id());
    }

    // -----------------------------------------------------------------------
    // derive_rotatable_pseudonym tests — BLACK-001 mitigation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn derive_rotatable_pseudonym_is_deterministic() {
        let custody = InMemoryKeyCustody::from_seed_bytes(seed_from_u64(42));
        let handle = custody.generate_identity_keypair().await.unwrap();
        let context_id = b"test-context";

        let first = custody
            .derive_rotatable_pseudonym(&handle, context_id, 5)
            .await
            .unwrap();
        let second = custody
            .derive_rotatable_pseudonym(&handle, context_id, 5)
            .await
            .unwrap();

        assert_eq!(
            first.public_key().to_compressed(),
            second.public_key().to_compressed(),
            "same identity + context + epoch = same pseudonym"
        );
    }

    #[tokio::test]
    async fn derive_rotatable_pseudonym_different_epochs_produce_different_keys() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_identity_keypair().await.unwrap();
        let context_id = b"test-context";

        let epoch0 = custody
            .derive_rotatable_pseudonym(&handle, context_id, 0)
            .await
            .unwrap();
        let epoch1 = custody
            .derive_rotatable_pseudonym(&handle, context_id, 1)
            .await
            .unwrap();

        assert_ne!(
            epoch0.public_key().to_compressed(),
            epoch1.public_key().to_compressed(),
            "different epochs must produce different pseudonyms (BLACK-001)"
        );
    }

    #[tokio::test]
    async fn derive_rotatable_pseudonym_differs_from_v1() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody.generate_identity_keypair().await.unwrap();
        let context_id = b"test-context";

        let v1 = custody.derive_pseudonym(&handle, context_id).await.unwrap();
        let v2_epoch0 = custody
            .derive_rotatable_pseudonym(&handle, context_id, 0)
            .await
            .unwrap();

        assert_ne!(
            v1.public_key().to_compressed(),
            v2_epoch0.public_key().to_compressed(),
            "v2 epoch 0 must differ from v1 (different domain separator)"
        );
    }

    #[tokio::test]
    async fn derive_rotatable_pseudonym_with_hpke_key_fails() {
        let custody = InMemoryKeyCustody::new();
        let handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();
        let result = custody.derive_rotatable_pseudonym(&handle, b"ctx", 0).await;
        assert!(
            matches!(result, Err(PlatformError::NotIdentityKey)),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn derive_rotatable_pseudonym_golden_vector() {
        // Known identity key seed: 0x00...01 (31 zeros, then 0x01).
        let seed_bytes: [u8; 32] = {
            let mut s = [0u8; 32];
            s[31] = 1;
            s
        };
        let context_id = b"test";
        let epoch: u64 = 7;

        // Compute expected pseudonym seed using the v2 reference algorithm:
        // seed = HMAC-SHA256(pseudonym_secret, context_id || epoch_BE || "scp-pseudonym-v2")
        // Native software custody: the ikm is the Ed25519 identity seed until the
        // identity key moves to P-256 (SCP-315).
        let pseudonym_secret = derive_pseudonym_secret(&Zeroizing::new(seed_bytes));
        let mut mac = Hmac::<Sha256>::new_from_slice(pseudonym_secret.as_slice()).unwrap();
        mac.update(context_id);
        mac.update(&epoch.to_be_bytes());
        mac.update(b"scp-pseudonym-v2");
        let expected_seed: [u8; 32] = mac.finalize().into_bytes().into();

        let expected_pubkey = pseudonym_from_context_seed(&expected_seed).to_compressed();

        let custody = InMemoryKeyCustody::new();
        let handle = custody
            .import_ed25519_signing_key(&Zeroizing::new(seed_bytes))
            .await
            .unwrap();

        let pseudo = custody
            .derive_rotatable_pseudonym(&handle, context_id, epoch)
            .await
            .unwrap();

        assert_eq!(
            pseudo.public_key().to_compressed(),
            expected_pubkey.as_slice(),
            "v2 pseudonym must match reference HMAC-SHA256 algorithm output"
        );
    }

    /// Cross-platform golden-value test for pseudonym derivation.
    ///
    /// Verifies that `derive_pseudonym` is deterministic and that different
    /// context IDs produce different pseudonyms. The `expected_seed` value is
    /// computed from the reference HMAC-SHA256 algorithm using an HKDF-derived
    /// pseudonym secret from the private key (§9.10.4.A). This golden vector is
    /// authoritative for cross-language (Swift, Kotlin, TypeScript) verification.
    #[tokio::test]
    async fn derive_pseudonym_cross_platform_golden_vector() {
        // Known identity key seed: 0x00...01 (31 zeros, then 0x01).
        // This is a deterministic test key; never use in production.
        let seed_bytes: [u8; 32] = {
            let mut s = [0u8; 32];
            s[31] = 1;
            s
        };
        let context_id = b"test";

        // Compute expected pseudonym seed using the reference algorithm directly:
        // seed = HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym")
        // §9.10.4.A: HMAC key is a secret derived from the private key via HKDF,
        // NOT the public key, to prevent membership enumeration attacks.
        // Native software custody: the ikm is the Ed25519 identity seed until the
        // identity key moves to P-256 (SCP-315).
        let pseudonym_secret = derive_pseudonym_secret(&Zeroizing::new(seed_bytes));
        let mut mac = Hmac::<Sha256>::new_from_slice(pseudonym_secret.as_slice()).unwrap();
        mac.update(context_id);
        mac.update(b"scp-pseudonym");
        let expected_seed: [u8; 32] = mac.finalize().into_bytes().into();

        // Import the known seed as an Ed25519 signing key so derivation is
        // deterministic regardless of the RNG state.
        let custody = InMemoryKeyCustody::new();
        let handle = custody
            .import_ed25519_signing_key(&Zeroizing::new(seed_bytes))
            .await
            .unwrap();

        // Verify determinism across two calls with same inputs.
        let pseudo1 = custody.derive_pseudonym(&handle, context_id).await.unwrap();
        let pseudo2 = custody.derive_pseudonym(&handle, context_id).await.unwrap();
        assert_eq!(
            pseudo1.public_key().to_compressed(),
            pseudo2.public_key().to_compressed(),
            "pseudonym derivation must be deterministic for identical inputs"
        );

        let pseudo_other = custody
            .derive_pseudonym(&handle, b"other_context")
            .await
            .unwrap();
        assert_ne!(
            pseudo1.public_key().to_compressed(),
            pseudo_other.public_key().to_compressed(),
            "different context_id must produce different pseudonym"
        );

        // Assert that the implementation matches the reference algorithm.
        // expected_seed is HMAC-SHA256(pseudonym_secret, context_id || "scp-pseudonym"),
        // so the expected public key is the P-256 key from that seed by the
        // FIPS 186-5 A.2.1 step under "SCP-PSEUDONYM-P256-V1" (§9.10.4).
        let expected_pubkey = pseudonym_from_context_seed(&expected_seed).to_compressed();
        assert_eq!(
            pseudo1.public_key().to_compressed(),
            expected_pubkey.as_slice(),
            "pseudonym public key must match reference HMAC-SHA256 algorithm output"
        );
    }

    /// ADR-046: every `generate_keypair` consumes exactly 32 RNG bytes,
    /// whatever the key type, so a composite key takes `seed_stream[32k..32k+32]`
    /// as its seed and never shifts the handles generated after it.
    #[tokio::test]
    async fn composite_generation_consumes_exactly_32_rng_bytes() {
        let seed = [7u8; 32];
        let mut stream = rand::rngs::StdRng::from_seed(seed);
        let mut draws = [[0u8; 32]; 3];
        for draw in &mut draws {
            stream.fill_bytes(draw);
        }

        let custody = InMemoryKeyCustody::from_seed_bytes(seed);
        let composite = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        let ed = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let hpke = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .unwrap();

        let expect_composite =
            composite_public_key(&composite_seed(&Zeroizing::new(draws[0])).unwrap()).unwrap();
        assert_eq!(
            custody.public_key(&composite).await.unwrap(),
            expect_composite
        );
        assert_eq!(
            custody.public_key(&ed).await.unwrap().as_bytes(),
            SigningKey::from_bytes(&draws[1]).verifying_key().as_bytes()
        );
        let expect_hpke = mlkem1024p384_key_from_seed(&draws[2]).unwrap();
        assert_eq!(
            custody.public_key(&hpke).await.unwrap().as_bytes(),
            expect_hpke.public_key().as_bytes()
        );
    }

    /// `sign_composite` refuses a key-event handle and an Ed25519 handle with
    /// the wrong-key-type error, and the recovery context, which only an
    /// SLH-DSA key takes (§9.5); `sign` refuses a composite handle.
    #[tokio::test]
    async fn each_sign_refuses_the_other_key_types_and_the_recovery_context() {
        let custody = InMemoryKeyCustody::new();
        let key_event = custody.generate_key_event_keypair().await.unwrap();
        assert!(matches!(
            custody
                .sign_composite(&key_event, b"m", SignatureContext::Root)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::CompositeKeyEvent
            })
        ));
        let ed = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        assert!(matches!(
            custody
                .sign_composite(&ed, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::Ed25519
            })
        ));
        let signing = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .unwrap();
        assert!(matches!(
            custody
                .sign_composite(&signing, b"m", SignatureContext::Recovery)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        for refused in [signing, key_event] {
            let actual = if refused == signing {
                KeyType::CompositeSigning
            } else {
                KeyType::CompositeKeyEvent
            };
            let result = custody.sign(&refused, b"m").await;
            assert!(
                matches!(
                    result,
                    Err(PlatformError::WrongKeyType { expected: KeyType::Ed25519, actual: a })
                        if a == actual
                ),
                "{result:?}"
            );
        }
    }
}
