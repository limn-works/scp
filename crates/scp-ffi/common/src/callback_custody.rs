//! Shared key cache, custody records, host-answer validation and adapter
//! flows for the callback-custody bridges.
//!
//! The `PyO3`, napi-rs, and `UniFFI` bridges adapt a host `KeyCustodyProvider`
//! to [`KeyCustody`](scp_platform::KeyCustody). The host returns raw bytes, so
//! this module holds every rule for trusting what it returns, once, and the
//! three bridges only supply one closure per host call:
//!
//! - The host's `get_public_key` answers with a typed [`HostPublicKey`]: the
//!   key's [`KeyType`], its public key, and the [`KeyRole`] the host minted it
//!   in. [`registered_key`] requires the exact length for the stated type
//!   (Ed25519 32, composite signing 2,689, MLKEM1024-P384 1,665) and a valid
//!   key. The bridge never infers a type from a length.
//! - A [`CustodyRecordStore`] fixes the type and role each key was minted
//!   with (ADR-021, spec §17.3 `custody/record/{namespace}/{key_id}`). Every
//!   mint writes its record before it returns. An unrecorded handle is
//!   [`PlatformError::KeyNotFound`] with no host call, in every entry point,
//!   and a host answer that disagrees with the record is refused, so the host
//!   never decides a key's type or role. A production registry always has a
//!   store ([`CustodyRecords`]), opened over the namespace its identity entry
//!   keeps ([`crate::callback_identity`]).
//! - [`CallbackKeyRegistry`] caches the public key of each recorded handle
//!   this adapter minted or resolved. A destroy drops the cache entry and the
//!   record when the host confirms the key is gone or reports it absent.
//! - Only a [`KeyType::CompositeSigning`] key signs. The host's `sign`
//!   receives the full preimage and the §9.5 context string, and returns the
//!   4,732-byte signature field, which must verify under the cached
//!   composite public key over that preimage and context
//!   ([`composite_host_signature`]). A host whose platform has no composite
//!   signer stores the 32-byte seed encrypted (`17-persistence-and-storage.md`
//!   §17.8) and answers through [`composite_public_key_for_host`] and
//!   [`composite_sign_for_host`], which each bridge exports.
//! - A host-callback custody holds no key-event key yet: the mint,
//!   [`sign_change`] and [`sign_probe`] are refused with no host call, and a
//!   key-event record refuses every other operation (spec 09 §9.7.4.2 R10).
//! - Pseudonym derivation requires a composite [`KeyRole::Identity`] source
//!   ([`scp_platform::require_derive_source`], §9.10.4.A). A pseudonym has no private key
//!   (§9.10.4): the host returns only the 33-byte compressed point, which
//!   becomes a [`Pseudonym`], and the cache records nothing for it.
//!
//! See ADR-006, ADR-021 and the per-bridge `CallbackKeyCustody` adapters.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{SIGNATURE_LENGTH as SIGNATURE_LEN, VerifyingKey};
use rand_core::RngCore;
use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_platform::error::PlatformError;
use scp_platform::traits::{KeyHandle, KeyRole, KeyType, Pseudonym, PublicKey, Signature, Storage};
use scp_platform::{
    CustodyProbe, CustodyRecord, CustodyRecordStore, IndexedSignature, KeyEventSignError,
    ProbeSignature, SigningChange, refuse_key_event_mint,
};
use zeroize::Zeroizing;

use crate::custody_namespace::{CustodyNamespace, CustodyNamespaces, NamespaceLive};

/// A host's `get_public_key` answer: the key's type, its public key, and the
/// role the host recorded when it minted the key.
///
/// A recorded handle's answer must state the type and role its custody
/// record holds, so a host that reports another type or role for a key is
/// refused rather than believed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPublicKey {
    /// The key's type.
    pub key_type: KeyType,
    /// The public key: 32 bytes (Ed25519), the 2,689-byte composite key
    /// ([`KeyType::CompositeSigning`]), or the 1,665-byte encoding
    /// ([`KeyType::HpkeMlKem1024P384`]).
    pub public_key: Vec<u8>,
    /// The role the key was minted in.
    pub role: KeyRole,
}

impl HostPublicKey {
    /// Builds an answer from a host that names the type and role as strings
    /// ([`KeyType::as_str`], [`KeyRole::as_str`]), as the Python host does.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] for a type or role name the host
    /// contract does not define.
    pub fn from_names(
        method: &str,
        key_type: &str,
        public_key: Vec<u8>,
        role: &str,
    ) -> Result<Self, PlatformError> {
        let key_type = KeyType::parse(key_type).ok_or_else(|| {
            PlatformError::CustodyError(format!(
                "KeyCustodyProvider.{method} returned unknown key type {key_type:?}"
            ))
        })?;
        let role = KeyRole::parse(role).ok_or_else(|| {
            PlatformError::CustodyError(format!(
                "KeyCustodyProvider.{method} returned unknown key role {role:?}"
            ))
        })?;
        Ok(Self {
            key_type,
            public_key,
            role,
        })
    }
}

/// A key the adapter holds, with its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisteredKey {
    /// An Ed25519 key and its verifying key.
    Ed25519(VerifyingKey),
    /// A composite signing key and its public key.
    CompositeSigning(CompositePublicKey),
    /// An MLKEM1024-P384 HPKE key and its public key.
    HpkeMlKem1024P384(MlKem1024P384PublicKey),
}

impl RegisteredKey {
    /// The key's [`KeyType`].
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::Ed25519(_) => KeyType::Ed25519,
            Self::CompositeSigning(_) => KeyType::CompositeSigning,
            Self::HpkeMlKem1024P384(_) => KeyType::HpkeMlKem1024P384,
        }
    }

    /// The public key in the form [`KeyCustody::public_key`] returns.
    ///
    /// [`KeyCustody::public_key`]: scp_platform::KeyCustody::public_key
    #[must_use]
    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(vk) => vk.to_bytes().to_vec(),
            Self::CompositeSigning(pk) => pk.as_bytes().to_vec(),
            Self::HpkeMlKem1024P384(pk) => pk.as_bytes().to_vec(),
        }
    }

    /// The typed error for using this key where `expected` is required.
    #[must_use]
    pub const fn wrong_type(&self, expected: KeyType) -> PlatformError {
        PlatformError::WrongKeyType {
            expected,
            actual: self.key_type(),
        }
    }
}

/// A cached key: its type and public key, and its role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredEntry {
    /// The key and its public key.
    pub key: RegisteredKey,
    /// What it is for.
    pub role: KeyRole,
}

/// Why a callback adapter's custody records could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyLoadError {
    /// Another live callback adapter of this instance holds the identity's
    /// custody namespace. Two adapters over one namespace would each check
    /// and write its records under their own lock, so the second is refused
    /// until the first drops.
    NamespaceLive,
    /// The operating system's random source failed while drawing a new
    /// namespace; no namespace is drawn from a fallback.
    RandomSource(String),
}

impl fmt::Display for CustodyLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NamespaceLive => f.write_str(
                "another live callback custody adapter holds this identity's custody namespace",
            ),
            Self::RandomSource(detail) => write!(
                f,
                "the operating system's random source failed drawing a custody namespace: {detail}"
            ),
        }
    }
}

impl std::error::Error for CustodyLoadError {}

impl From<CustodyLoadError> for PlatformError {
    fn from(e: CustodyLoadError) -> Self {
        Self::CustodyError(e.to_string())
    }
}

impl From<NamespaceLive> for CustodyLoadError {
    fn from(NamespaceLive: NamespaceLive) -> Self {
        Self::NamespaceLive
    }
}

/// One callback adapter's custody records (spec §17.3).
///
/// The store is scoped to its identity's namespace and opened through the
/// instance's [`CustodyNamespaces`] table, which holds the namespace live
/// until the records drop.
pub struct CustodyRecords {
    store: Arc<dyn CustodyRecordStore>,
    namespace: [u8; 16],
}

impl fmt::Debug for CustodyRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustodyRecords")
            .field("namespace", &CustodyNamespace::from_bytes(self.namespace))
            .finish_non_exhaustive()
    }
}

impl CustodyRecords {
    /// Opens the records of `namespace` over `storage`, the instance
    /// storage the operator selected (spec §17.6), through `table`.
    ///
    /// # Errors
    ///
    /// [`CustodyLoadError::NamespaceLive`] while another adapter opened from
    /// `table` holds `namespace`.
    pub(crate) fn open<S>(
        table: &CustodyNamespaces,
        storage: S,
        namespace: CustodyNamespace,
    ) -> Result<Self, CustodyLoadError>
    where
        S: Storage + Send + Sync + 'static,
    {
        let namespace_bytes = *namespace.as_bytes();
        let store = table.open(storage, namespace)?;
        Ok(Self {
            store: Arc::new(store),
            namespace: namespace_bytes,
        })
    }

    /// Opens the records of a new identity under a namespace drawn from the
    /// operating system's random source. Only the create path of an
    /// identity draws a namespace; every later adapter reopens the one its
    /// identity entry stores ([`crate::callback_identity`]).
    ///
    /// # Errors
    ///
    /// [`CustodyLoadError::RandomSource`] when the random source fails, and
    /// [`CustodyLoadError::NamespaceLive`] as in [`open`](Self::open).
    pub(crate) fn create<S>(table: &CustodyNamespaces, storage: S) -> Result<Self, CustodyLoadError>
    where
        S: Storage + Send + Sync + 'static,
    {
        let mut bytes = [0u8; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|e| CustodyLoadError::RandomSource(e.to_string()))?;
        Self::open(table, storage, CustodyNamespace::from_bytes(bytes))
    }

    /// The namespace these records live under.
    #[must_use]
    pub const fn namespace(&self) -> [u8; 16] {
        self.namespace
    }

    /// A new namespace table and the records of `namespace` over `storage`
    /// it holds, for a test adapter that needs records but no instance; see
    /// [`CustodyNamespaces::open_alone`].
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn open_alone<S>(storage: S, namespace: [u8; 16]) -> (CustodyNamespaces, Self)
    where
        S: Storage + Send + Sync + 'static,
    {
        let namespace_bytes = namespace;
        let (table, store) =
            CustodyNamespaces::open_alone(storage, CustodyNamespace::from_bytes(namespace));
        (
            table,
            Self {
                store: Arc::new(store),
                namespace: namespace_bytes,
            },
        )
    }

    /// Reopens `namespace` over `storage` through `table`, for a test
    /// fixture that drops an adapter and rebuilds it over the table
    /// [`open_alone`](Self::open_alone) returned, as a restarted process
    /// reopens its identity's records.
    ///
    /// # Errors
    ///
    /// [`CustodyLoadError::NamespaceLive`] while a live adapter from `table`
    /// holds `namespace`.
    #[cfg(any(test, feature = "testing"))]
    pub fn reopen<S>(
        table: &CustodyNamespaces,
        storage: S,
        namespace: [u8; 16],
    ) -> Result<Self, CustodyLoadError>
    where
        S: Storage + Send + Sync + 'static,
    {
        Self::open(table, storage, CustodyNamespace::from_bytes(namespace))
    }

    /// Records over a store a unit test built and keeps a handle to, with no
    /// namespace table: a store that fails on demand, or one the test reads
    /// beside the adapter.
    #[cfg(test)]
    pub(crate) fn unleased(store: Arc<dyn CustodyRecordStore>) -> Self {
        Self {
            store,
            namespace: [0; 16],
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Where a [`CallbackKeyRegistry`] reads the records of its keys.
///
/// Sealed: [`CustodyRecords`] is the one source a production adapter has,
/// and it always holds a store; the record-less source is a unit-test type.
pub trait RecordSource: sealed::Sealed + fmt::Debug + Send + Sync {
    /// The record store, or `None` for a source whose records are the
    /// entries its registry minted.
    fn store(&self) -> Option<&dyn CustodyRecordStore>;
}

impl sealed::Sealed for CustodyRecords {}

impl RecordSource for CustodyRecords {
    fn store(&self) -> Option<&dyn CustodyRecordStore> {
        Some(self.store.as_ref())
    }
}

/// The record source of a unit-test registry with no record store: only the
/// keys its registry minted are usable, and it mints no key-event key.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct NoRecords;

#[cfg(test)]
impl sealed::Sealed for NoRecords {}

#[cfg(test)]
impl RecordSource for NoRecords {
    fn store(&self) -> Option<&dyn CustodyRecordStore> {
        None
    }
}

/// The custody records and public-key cache of one callback adapter.
///
/// A handle is usable only when it has a record in the adapter's
/// [`CustodyRecordStore`]. [`resolve`] refuses a handle with no record
/// before any host call. (A unit-test registry with no store treats the
/// entries it minted as its records.)
///
/// The cache is not the authority on whether a key exists; the host is. A
/// recorded handle the cache lacks is resolved through the host, and a
/// destroy removes the entry and the record when the host confirms the key
/// is gone. The map holds at most one entry per key the caller minted or
/// used.
pub struct CallbackKeyRegistry<R: RecordSource = CustodyRecords> {
    entries: Mutex<HashMap<u64, RegisteredEntry>>,
    records: R,
}

impl<R: RecordSource> fmt::Debug for CallbackKeyRegistry<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackKeyRegistry")
            .field("records", &self.records)
            .finish_non_exhaustive()
    }
}

impl CallbackKeyRegistry {
    /// A registry whose keys' types and roles live in `records`.
    #[must_use]
    pub fn recorded(records: CustodyRecords) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            records,
        }
    }

    /// The custody namespace this registry's records live under, which the
    /// identity's callback custody entry stores (spec §17.3).
    #[must_use]
    pub const fn namespace(&self) -> [u8; 16] {
        self.records.namespace()
    }

    /// A registry over a fresh in-memory record store with its own namespace
    /// table, for a test adapter that needs records but no instance storage.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn recorded_in_memory() -> Self {
        Self::recorded(Self::in_memory_records())
    }

    /// Records over fresh in-memory storage and a table of their own.
    #[cfg(any(test, feature = "testing"))]
    fn in_memory_records() -> CustodyRecords {
        CustodyRecords::open_alone(scp_platform::in_memory::InMemoryStorage::new(), [0; 16]).1
    }

    /// [`recorded_in_memory`](Self::recorded_in_memory) already holding a
    /// record for each `(handle, key type, role)` in `records`, for a test
    /// that installs an adapter over keys another custody minted.
    ///
    /// # Errors
    ///
    /// Any record-store error.
    #[cfg(any(test, feature = "testing"))]
    pub async fn recorded_in_memory_holding(
        records: &[(KeyHandle, KeyType, KeyRole)],
    ) -> Result<Self, PlatformError> {
        let opened = Self::in_memory_records();
        for &(handle, key_type, role) in records {
            opened.store.put(handle, key_type, role).await?;
        }
        Ok(Self::recorded(opened))
    }
}

#[cfg(test)]
impl CallbackKeyRegistry<NoRecords> {
    /// A registry with no record store. It mints no key-event key, and only
    /// the keys it minted itself are usable; every other handle is
    /// [`PlatformError::KeyNotFound`] with no host call.
    pub(crate) fn unrecorded() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            records: NoRecords,
        }
    }
}

impl<R: RecordSource> CallbackKeyRegistry<R> {
    fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<u64, RegisteredEntry>>, PlatformError> {
        self.entries.lock().map_err(|_| {
            PlatformError::CustodyError("callback custody key registry lock poisoned".into())
        })
    }

    /// Caches a key `generate_keypair` minted.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] if the id is already cached (the host
    /// contract forbids reusing a key id), or the registry lock is poisoned.
    pub fn register(&self, handle: KeyHandle, entry: RegisteredEntry) -> Result<(), PlatformError> {
        let mut entries = self.lock()?;
        if entries.contains_key(&handle.id()) {
            return Err(PlatformError::CustodyError(format!(
                "KeyCustodyProvider.generate_keypair returned key_id {} that names a key \
                 this adapter already holds",
                handle.id()
            )));
        }
        entries.insert(handle.id(), entry);
        drop(entries);
        Ok(())
    }

    /// Caches a recorded host key resolved through `get_public_key`, in its
    /// recorded role. Resolution is a lookup a host may answer twice (two
    /// concurrent resolutions), so an id already cached with the same key
    /// returns the cached entry.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] if the id is cached with another key,
    /// or the registry lock is poisoned.
    pub fn bind_resolved(
        &self,
        handle: KeyHandle,
        key: RegisteredKey,
        role: KeyRole,
    ) -> Result<RegisteredEntry, PlatformError> {
        let mut entries = self.lock()?;
        let bound = match entries.get(&handle.id()) {
            Some(existing) if existing.key == key => Ok(existing.clone()),
            Some(_) => Err(PlatformError::CustodyError(format!(
                "KeyCustodyProvider.get_public_key: key_id {} is already bound to another key",
                handle.id()
            ))),
            None => {
                let entry = RegisteredEntry { key, role };
                entries.insert(handle.id(), entry.clone());
                Ok(entry)
            }
        };
        drop(entries);
        bound
    }

    /// The cached entry for a handle, or `None` if the cache lacks it.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] if the registry lock is poisoned.
    pub fn get(&self, handle: &KeyHandle) -> Result<Option<RegisteredEntry>, PlatformError> {
        Ok(self.lock()?.get(&handle.id()).cloned())
    }

    /// Drops a handle's entry.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] if the registry lock is poisoned.
    fn remove(&self, handle: KeyHandle) -> Result<(), PlatformError> {
        self.lock()?.remove(&handle.id());
        Ok(())
    }

    /// Whether host key id `key_id` names a cached key. An id
    /// [`parse_handle`](crate::custody_parse::parse_handle) refuses
    /// (non-numeric, or a non-canonical form such as `"07"`) names none: the
    /// cache holds only ids that parse, each under its one canonical spelling.
    fn names_cached(&self, key_id: &str) -> Result<bool, PlatformError> {
        let Ok(handle) = crate::custody_parse::parse_handle("generate_keypair", key_id) else {
            return Ok(false);
        };
        Ok(self.lock()?.contains_key(&handle.id()))
    }

    /// The record store, when this registry's source has one.
    fn store(&self) -> Option<&dyn CustodyRecordStore> {
        self.records.store()
    }
}

/// The record of `key`: the type and role it was minted with.
///
/// A [`recorded`](CallbackKeyRegistry::recorded) registry reads its store,
/// a local storage read and never a host call. An
/// unrecorded registry (one with no record store) reads only the entries
/// it minted.
///
/// # Errors
///
/// Any store error, including an undecodable record; a poisoned registry.
pub async fn record_of<R: RecordSource>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
) -> Result<Option<CustodyRecord>, PlatformError> {
    match registry.store() {
        Some(store) => store.get(*key).await,
        None => Ok(registry.get(key)?.map(|entry| CustodyRecord {
            key_type: entry.key.key_type(),
            role: entry.role,
        })),
    }
}

/// The record of `key`, or [`PlatformError::KeyNotFound`] when it has none.
async fn required_record<R: RecordSource>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
) -> Result<CustodyRecord, PlatformError> {
    record_of(registry, key)
        .await?
        .ok_or(PlatformError::KeyNotFound)
}

/// Validates a host's `get_public_key` answer.
///
/// The public key must have exactly the stated type's length (Ed25519 32,
/// composite signing 2,689, MLKEM1024-P384 1,665) and be a
/// valid key: a non-weak Ed25519 point, a composite key that passes
/// `CompositePublicKey::from_bytes`, or an MLKEM1024-P384 key that passes
/// `MlKem1024P384PublicKey::from_bytes` (`09-security-model.md` §9.5). A
/// key-event key is refused: this custody holds none.
///
/// # Errors
///
/// [`PlatformError::CustodyError`] for a wrong length or an invalid key;
/// [`PlatformError::Unsupported`] for [`KeyType::CompositeKeyEvent`].
pub fn registered_key(
    method: &str,
    answer: &HostPublicKey,
) -> Result<RegisteredKey, PlatformError> {
    let key_type = answer.key_type;
    let bytes = answer.public_key.as_slice();
    match key_type {
        KeyType::CompositeSigning => {
            if bytes.len() != scp_crypto::composite::PUBLIC_KEY_LEN {
                return Err(PlatformError::CustodyError(format!(
                    "KeyCustodyProvider.{method} returned {} bytes for a {} key, expected {}",
                    bytes.len(),
                    key_type.as_str(),
                    scp_crypto::composite::PUBLIC_KEY_LEN
                )));
            }
            CompositePublicKey::from_bytes(bytes)
                .map(RegisteredKey::CompositeSigning)
                .map_err(|e| {
                    PlatformError::CustodyError(format!(
                        "KeyCustodyProvider.{method} returned an invalid composite public key: {e}"
                    ))
                })
        }
        // Stub — see PQ-012: a host-callback custody stores no key-event seed yet.
        KeyType::CompositeKeyEvent => Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL)),
        KeyType::HpkeMlKem1024P384 => MlKem1024P384PublicKey::from_bytes(bytes)
            .map(RegisteredKey::HpkeMlKem1024P384)
            .map_err(|e| {
                PlatformError::CustodyError(format!(
                    "KeyCustodyProvider.{method} returned an invalid MLKEM1024-P384 public key: {e}"
                ))
            }),
        KeyType::Ed25519 => {
            let raw: [u8; 32] = bytes.try_into().map_err(|_| {
                PlatformError::CustodyError(format!(
                    "KeyCustodyProvider.{method} returned {} bytes for a {} key, expected 32",
                    bytes.len(),
                    key_type.as_str()
                ))
            })?;
            match VerifyingKey::from_bytes(&raw) {
                Ok(vk) if !vk.is_weak() => Ok(RegisteredKey::Ed25519(vk)),
                _ => Err(PlatformError::CustodyError(format!(
                    "KeyCustodyProvider.{method} returned an invalid Ed25519 public key"
                ))),
            }
        }
    }
}

/// The refusal a host-callback custody returns for every key-event operation.
// Stub — see PQ-012: a host-callback custody stores no key-event seed until
// seed envelopes land.
pub const KEY_EVENT_REFUSAL: &str =
    "callback custody holds no key-event key until key-event seed envelopes are stored";

/// The §9.5 context whose registered string is `name`.
///
/// # Errors
///
/// [`PlatformError::CustodyError`] for a string §9.5 does not register.
pub fn signature_context(name: &str) -> Result<SignatureContext, PlatformError> {
    SignatureContext::ALL
        .into_iter()
        .find(|context| context.as_bytes() == name.as_bytes())
        .ok_or_else(|| {
            PlatformError::CustodyError(format!(
                "{name:?} is not a signature context string 09-security-model.md §9.5 registers"
            ))
        })
}

/// The §9.5 context string a host's `sign_composite` receives for `context`.
#[must_use]
pub fn signature_context_name(context: SignatureContext) -> String {
    // Every registered context string is ASCII.
    String::from_utf8_lossy(context.as_bytes()).into_owned()
}

/// The composite seed a host passed, after the length and all-zero checks
/// of `scp_crypto::seed`.
fn host_seed(seed: &[u8]) -> Result<scp_crypto::seed::CompositeSeed, PlatformError> {
    let mut owned = Zeroizing::new([0u8; 32]);
    if seed.len() != owned.len() {
        return Err(PlatformError::CustodyError(format!(
            "a composite seed is 32 bytes, got {}",
            seed.len()
        )));
    }
    owned.copy_from_slice(seed);
    scp_platform::composite_seed(&owned)
}

/// The 2,689-byte public key of the composite signing key whose 32-byte seed
/// is `seed`.
///
/// `09-security-model.md` §9.5 "Keys from seeds" derives it; a host that
/// stores the seed answers `get_public_key` with it (§17.8).
///
/// # Errors
///
/// [`PlatformError::CustodyError`] when `seed` is not 32 bytes or is all
/// zero.
pub fn composite_public_key_for_host(seed: &[u8]) -> Result<Vec<u8>, PlatformError> {
    Ok(scp_platform::composite_public_key(&host_seed(seed)?)?
        .as_bytes()
        .to_vec())
}

/// The 4,732-byte signature field of the composite key whose seed is `seed`
/// over `message` under the §9.5 context string `context`.
///
/// A host with no composite signer answers `sign_composite` with it. The
/// expanded key lives only for this call.
///
/// # Errors
///
/// [`PlatformError::CustodyError`] for a malformed seed, a context string
/// §9.5 does not register, or the recovery context, which belongs to
/// SLH-DSA.
pub fn composite_sign_for_host(
    seed: &[u8],
    message: &[u8],
    context: &str,
) -> Result<Vec<u8>, PlatformError> {
    let context = signature_context(context)?;
    let seed = host_seed(seed)?;
    Ok(
        scp_platform::sign_with_composite_seed(&seed, message, context)?
            .as_bytes()
            .to_vec(),
    )
}

/// Accepts a host Ed25519 signature only when it is 64 bytes and verifies
/// strictly over `data` under `verifying_key`.
///
/// # Errors
///
/// [`PlatformError::CustodyError`] otherwise.
pub fn ed25519_host_signature(
    verifying_key: &VerifyingKey,
    data: &[u8],
    host_signature: Vec<u8>,
) -> Result<Signature, PlatformError> {
    let bytes: [u8; SIGNATURE_LEN] = host_signature.as_slice().try_into().map_err(|_| {
        PlatformError::CustodyError(format!(
            "KeyCustodyProvider.sign returned {} bytes, expected {SIGNATURE_LEN}",
            host_signature.len()
        ))
    })?;
    verifying_key
        .verify_strict(data, &ed25519_dalek::Signature::from_bytes(&bytes))
        .map_err(|_| {
            PlatformError::CustodyError(
                "KeyCustodyProvider.sign returned an Ed25519 signature that does not verify \
                 over the data under the key's public key"
                    .into(),
            )
        })?;
    Ok(Signature::new(host_signature))
}

/// Accepts a host's composite signature only when it is a 4,732-byte
/// signature field that verifies over `message` under `context` and
/// `public_key` (§9.5).
///
/// # Errors
///
/// [`PlatformError::CustodyError`] otherwise.
pub fn composite_host_signature(
    public_key: &CompositePublicKey,
    message: &[u8],
    context: SignatureContext,
    host_signature: &[u8],
) -> Result<ScpSignature, PlatformError> {
    let field = ScpSignature::decode(host_signature).map_err(|e| {
        PlatformError::CustodyError(format!(
            "KeyCustodyProvider.sign_composite returned {} bytes that are not a composite \
             signature field: {e}",
            host_signature.len()
        ))
    })?;
    scp_crypto::composite::verify(public_key, message, context, field.signature()).map_err(
        |_| {
            PlatformError::CustodyError(
                "KeyCustodyProvider.sign_composite returned a composite signature that does \
                 not verify over the message and context under the key's public key"
                    .into(),
            )
        },
    )?;
    Ok(field)
}

/// The kind of key-event seed a [`TestingKeyEventSeed`] holds.
#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestingKeyEventKind {
    /// A composite ML-DSA-87 + ECDSA P-384 key of the current signing set
    /// (`"composite"`), signing under every context but recovery.
    Composite,
    /// An SLH-DSA-SHA2-192s key of the next set (`"recovery"`), signing
    /// under the recovery context only (§9.5).
    Recovery,
}

#[cfg(feature = "testing")]
impl TestingKeyEventKind {
    /// The kind a bridge argument names: `"composite"` or `"recovery"`.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] for any other name.
    pub fn parse(name: &str) -> Result<Self, PlatformError> {
        match name {
            "composite" => Ok(Self::Composite),
            "recovery" => Ok(Self::Recovery),
            other => Err(PlatformError::CustodyError(format!(
                "{other:?} is not a key-event seed kind (\"composite\" or \"recovery\")"
            ))),
        }
    }

    /// The kind's bridge name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Composite => "composite",
            Self::Recovery => "recovery",
        }
    }
}

/// The seed a key event is signed with.
#[cfg(feature = "testing")]
enum TestingSeed {
    Composite(scp_crypto::seed::CompositeSeed),
    Recovery(scp_crypto::seed::RecoverySeed),
}

/// A key-event seed an SDK test harness signs with, held in Rust memory
/// for the object's lifetime and wiped on drop; no host sees its bytes.
///
/// A test facility, compiled only under the bridges' `testing` features: a
/// production host-callback custody holds no key-event key until seed
/// envelopes are stored (`17-persistence-and-storage.md` §17.8).
#[cfg(feature = "testing")]
pub struct TestingKeyEventSeed {
    seed: TestingSeed,
    public_key: Vec<u8>,
}

#[cfg(feature = "testing")]
impl fmt::Debug for TestingKeyEventSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestingKeyEventSeed")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "testing")]
impl TestingKeyEventSeed {
    /// Draws a fresh seed of `kind` from the operating system's random
    /// source and derives its public key (§9.5 "Keys from seeds").
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] for an unknown kind or a failed
    /// random source.
    pub fn generate(kind: &str) -> Result<Self, PlatformError> {
        let random = |e: scp_crypto::seed::SeedError| {
            PlatformError::CustodyError(format!("key-event seed: {e}"))
        };
        Ok(match TestingKeyEventKind::parse(kind)? {
            TestingKeyEventKind::Composite => {
                let seed = scp_crypto::seed::CompositeSeed::generate().map_err(random)?;
                let public_key = scp_platform::composite_public_key(&seed)?.into_bytes();
                Self {
                    seed: TestingSeed::Composite(seed),
                    public_key,
                }
            }
            TestingKeyEventKind::Recovery => {
                let seed = scp_crypto::seed::RecoverySeed::generate().map_err(random)?;
                let public_key = seed.signing_key().public_key().as_bytes().to_vec();
                Self {
                    seed: TestingSeed::Recovery(seed),
                    public_key,
                }
            }
        })
    }

    /// The seed's kind.
    #[must_use]
    pub const fn kind(&self) -> TestingKeyEventKind {
        match self.seed {
            TestingSeed::Composite(_) => TestingKeyEventKind::Composite,
            TestingSeed::Recovery(_) => TestingKeyEventKind::Recovery,
        }
    }

    /// The public key: 2,689 bytes for a composite seed, 48 for a recovery
    /// seed.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Signs the whole §9.5.1 `preimage` under the §9.5 context string
    /// `context`: a composite seed returns the 4,732-byte signature field,
    /// and a recovery seed the 16,224-byte SLH-DSA signature.
    ///
    /// # Errors
    ///
    /// [`PlatformError::CustodyError`] for a context string §9.5 does not
    /// register, the recovery context on a composite seed, any other context
    /// on a recovery seed, or a failed random source.
    pub fn sign(&self, preimage: &[u8], context: &str) -> Result<Vec<u8>, PlatformError> {
        let context = signature_context(context)?;
        match &self.seed {
            TestingSeed::Composite(seed) => Ok(scp_platform::sign_with_composite_seed(
                seed, preimage, context,
            )?
            .as_bytes()
            .to_vec()),
            TestingSeed::Recovery(seed) => seed
                .signing_key()
                .sign(preimage, context)
                .map(|signature| signature.as_bytes().to_vec())
                .map_err(|e| PlatformError::CustodyError(format!("recovery signature: {e}"))),
        }
    }
}

/// Refuses a key-event key's record where `expected` is required, before
/// any host call (spec 09 §9.7.4.2 R10).
const fn refuse_key_event_record(
    record: CustodyRecord,
    expected: KeyType,
) -> Result<(), PlatformError> {
    if matches!(record.key_type, KeyType::CompositeKeyEvent) {
        return Err(PlatformError::WrongKeyType {
            expected,
            actual: KeyType::CompositeKeyEvent,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Adapter flows
//
// Each bridge supplies its host calls as closures; these functions hold every
// decision (key types, roles, records, cache, lengths, signature and seed
// checks) so the bridges cannot drift. The closures take the key id as the
// host's string.
// ---------------------------------------------------------------------------

/// `KeyCustody::generate_keypair` over a host: mints a key of `key_type` in
/// [`KeyRole::Operational`].
///
/// See [`generate_identity`] for the identity key and [`generate_key_event`]
/// for the key-event key, which this refuses.
///
/// # Errors
///
/// [`PlatformError::WrongKeyType`] for [`KeyType::CompositeKeyEvent`], with
/// no host call ([`refuse_key_event_mint`]); otherwise as in
/// [`generate_identity`].
pub async fn generate_operational<R: RecordSource, G, GF, P, PF, D, DF>(
    registry: &CallbackKeyRegistry<R>,
    key_type: KeyType,
    host_generate: G,
    host_get_public_key: P,
    host_destroy: D,
) -> Result<KeyHandle, PlatformError>
where
    G: FnOnce(KeyType, KeyRole) -> GF,
    GF: Future<Output = Result<String, PlatformError>>,
    P: FnOnce(String) -> PF,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
    D: FnOnce(String) -> DF,
    DF: Future<Output = Result<(), PlatformError>>,
{
    refuse_key_event_mint(key_type)?;
    generate(
        registry,
        key_type,
        KeyRole::Operational,
        host_generate,
        host_get_public_key,
        host_destroy,
    )
    .await
}

/// `KeyCustody::generate_key_event_keypair` over a host: refused with no
/// host call, because a host-callback custody holds no key-event seed yet.
///
/// # Errors
///
/// [`PlatformError::Unsupported`] with [`KEY_EVENT_REFUSAL`], always.
// Stub — see PQ-012: mint once the host stores key-event seed envelopes.
pub const fn generate_key_event() -> Result<KeyHandle, PlatformError> {
    Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))
}

/// `KeyCustody::generate_identity_keypair` over a host: mints a composite
/// signing key in [`KeyRole::Identity`] (role byte `0x01`), the only
/// pseudonym-derivation source (§9.10.4.A).
///
/// Asks the host for the key and for its public key, which must state the
/// requested type and role and pass [`registered_key`], caches it, and
/// writes its custody record before it returns. When the key id is not
/// numeric, the host's `get_public_key` fails, the host's answer is refused,
/// or the record write fails, the flow destroys the new host key before it
/// returns the error, and appends a destroy failure other than key-not-found
/// to the error. The flow leaves the host key in place in three cases. When
/// the cache already holds the id, the id names a key this adapter holds, so
/// the flow returns the refusal alone. When the registry lock is poisoned, the
/// cache cannot say whether the id names a held key, so the flow appends that
/// the key was not destroyed. When the host's `generate_keypair` fails, no key
/// id exists and nothing is destroyed.
///
/// A caller that drops this future between the host's mint and the record
/// write leaves the minted key on the host with no record. No SCP operation
/// reads, signs with or destroys an unrecorded key (spec §17.3).
///
/// # Errors
///
/// Any host or record-store error; [`PlatformError::CustodyError`] for a
/// non-numeric key id, a refused public key, another stated type or role, a
/// cached key id, or a different record already stored under the id.
pub async fn generate_identity<R: RecordSource, G, GF, P, PF, D, DF>(
    registry: &CallbackKeyRegistry<R>,
    host_generate: G,
    host_get_public_key: P,
    host_destroy: D,
) -> Result<KeyHandle, PlatformError>
where
    G: FnOnce(KeyType, KeyRole) -> GF,
    GF: Future<Output = Result<String, PlatformError>>,
    P: FnOnce(String) -> PF,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
    D: FnOnce(String) -> DF,
    DF: Future<Output = Result<(), PlatformError>>,
{
    generate(
        registry,
        KeyType::Ed25519,
        KeyRole::Identity,
        host_generate,
        host_get_public_key,
        host_destroy,
    )
    .await
}

/// The one generation flow; [`generate_operational`] and
/// [`generate_identity`] fix the type and role.
async fn generate<R: RecordSource, G, GF, P, PF, D, DF>(
    registry: &CallbackKeyRegistry<R>,
    key_type: KeyType,
    role: KeyRole,
    host_generate: G,
    host_get_public_key: P,
    host_destroy: D,
) -> Result<KeyHandle, PlatformError>
where
    G: FnOnce(KeyType, KeyRole) -> GF,
    GF: Future<Output = Result<String, PlatformError>>,
    P: FnOnce(String) -> PF,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
    D: FnOnce(String) -> DF,
    DF: Future<Output = Result<(), PlatformError>>,
{
    let key_id = host_generate(key_type, role).await?;
    let registered = async {
        let handle = crate::custody_parse::parse_handle("generate_keypair", &key_id)?;
        let answer = host_get_public_key(key_id.clone()).await?;
        let key = registered_key("get_public_key", &answer)?;
        if key.key_type() != key_type {
            return Err(PlatformError::CustodyError(format!(
                "KeyCustodyProvider.generate_keypair({}) produced a {} key",
                key_type.as_str(),
                key.key_type().as_str()
            )));
        }
        if answer.role != role {
            return Err(PlatformError::CustodyError(format!(
                "KeyCustodyProvider.generate_keypair asked for a {} key, and get_public_key \
                 reports it as {}",
                role.as_str(),
                answer.role.as_str()
            )));
        }
        registry.register(handle, RegisteredEntry { key, role })?;
        if let Some(store) = registry.store()
            && let Err(refused) = store.put(handle, key_type, role).await
        {
            // The key is unrecorded, so this adapter does not hold it: drop
            // the cache entry so the refusal below destroys the host key.
            registry.remove(handle)?;
            return Err(refused);
        }
        Ok(handle)
    }
    .await;
    let Err(refused) = registered else {
        return registered;
    };
    match registry.names_cached(&key_id) {
        // The id names a key this adapter holds: destroy nothing.
        Ok(true) => Err(refused),
        Err(poisoned) => Err(PlatformError::CustodyError(format!(
            "{refused}; the rejected host key {key_id} was not destroyed: {poisoned}"
        ))),
        Ok(false) => match host_destroy(key_id.clone()).await {
            Ok(()) | Err(PlatformError::KeyNotFound) => Err(refused),
            Err(destroy_err) => Err(PlatformError::CustodyError(format!(
                "{refused}; destroying the rejected host key {key_id} also failed: {destroy_err}"
            ))),
        },
    }
}

/// The cached entry for `key`, resolving a recorded handle the cache lacks
/// through the host's `get_public_key`. Every entry point calls this, so no
/// result depends on which ran first.
///
/// A handle with no record ([`record_of`]) is
/// [`PlatformError::KeyNotFound`] with no host call: the host never decides
/// a key's type or role. A recorded handle's host answer must pass
/// [`registered_key`] and state the recorded type and role, and binds the
/// handle in that role ([`CallbackKeyRegistry::bind_resolved`]). Returns the
/// entry and whether this call asked the host.
///
/// # Errors
///
/// [`PlatformError::KeyNotFound`] for an unrecorded handle; the host's own
/// error for a key it lacks; [`PlatformError::CustodyError`] for an answer
/// that disagrees with the custody record; as in [`registered_key`] and
/// [`CallbackKeyRegistry::bind_resolved`].
pub async fn resolve<R: RecordSource, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    host_get_public_key: &P,
) -> Result<(RegisteredEntry, bool), PlatformError>
where
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let record = required_record(registry, key).await?;
    resolve_recorded(registry, key, record, host_get_public_key).await
}

/// [`resolve`] for a handle whose `record` the caller already read.
async fn resolve_recorded<R: RecordSource, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    record: CustodyRecord,
    host_get_public_key: &P,
) -> Result<(RegisteredEntry, bool), PlatformError>
where
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    if let Some(entry) = registry.get(key)? {
        return Ok((entry, false));
    }
    let answer = host_get_public_key(key.id().to_string()).await?;
    let found = registered_key("get_public_key", &answer)?;
    if found.key_type() != record.key_type || answer.role != record.role {
        return Err(PlatformError::CustodyError(format!(
            "KeyCustodyProvider.get_public_key reports key_id {} as a {} {} key, which \
             disagrees with the custody record ({} {})",
            key.id(),
            found.key_type().as_str(),
            answer.role.as_str(),
            record.key_type.as_str(),
            record.role.as_str()
        )));
    }
    Ok((registry.bind_resolved(*key, found, record.role)?, true))
}

/// `KeyCustody::sign` over a host provider: the Ed25519 signature of the
/// identity's did:dht path (spec 09 §9.5; the composite replaces it at the
/// identity flip).
///
/// The record is read first: an unrecorded handle is
/// [`PlatformError::KeyNotFound`] and a key-event key
/// [`PlatformError::WrongKeyType`], each with no host call of any kind
/// (spec 09 §9.7.4.2 R10). An Ed25519 key's host signs `data` through its
/// `sign(key_id, message)` callback and its answer passes
/// [`ed25519_host_signature`]. Any other key type is
/// [`PlatformError::WrongKeyType`] without a host sign call; a composite key
/// signs through [`sign_composite`] and the host's
/// `sign_composite(key_id, message, context)` callback.
///
/// # Errors
///
/// Any host or record-store error; [`PlatformError::KeyNotFound`],
/// [`PlatformError::WrongKeyType`] or [`PlatformError::CustodyError`] as
/// above and in [`resolve`].
pub async fn sign<R: RecordSource, S, SF, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    data: &[u8],
    host_sign: S,
    host_get_public_key: P,
) -> Result<Signature, PlatformError>
where
    S: FnOnce(String, Vec<u8>) -> SF,
    SF: Future<Output = Result<Vec<u8>, PlatformError>>,
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let record = required_record(registry, key).await?;
    refuse_key_event_record(record, KeyType::Ed25519)?;
    match resolve_recorded(registry, key, record, &host_get_public_key)
        .await?
        .0
        .key
    {
        RegisteredKey::Ed25519(vk) => ed25519_host_signature(
            &vk,
            data,
            host_sign(key.id().to_string(), data.to_vec()).await?,
        ),
        k @ (RegisteredKey::CompositeSigning(_) | RegisteredKey::HpkeMlKem1024P384(_)) => {
            Err(k.wrong_type(KeyType::Ed25519))
        }
    }
}

/// `KeyCustody::sign_composite` over a host provider.
///
/// The record is read first: an unrecorded handle is
/// [`PlatformError::KeyNotFound`] and a key-event key
/// [`PlatformError::WrongKeyType`], each with no host call of any kind
/// (spec 09 §9.7.4.2 R10). The recovery context, which belongs to SLH-DSA, is
/// refused before any host call. A composite signing key's host then signs
/// the full `message` under the context string through its own
/// `sign_composite` callback, and its answer passes
/// [`composite_host_signature`]. Any other key type is
/// [`PlatformError::WrongKeyType`] without a host sign call.
///
/// # Errors
///
/// Any host or record-store error; [`PlatformError::KeyNotFound`],
/// [`PlatformError::WrongKeyType`] or [`PlatformError::CustodyError`] as
/// above and in [`resolve`].
pub async fn sign_composite<R: RecordSource, S, SF, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    message: &[u8],
    context: SignatureContext,
    host_sign: S,
    host_get_public_key: P,
) -> Result<ScpSignature, PlatformError>
where
    S: FnOnce(String, Vec<u8>, String) -> SF,
    SF: Future<Output = Result<Vec<u8>, PlatformError>>,
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let record = required_record(registry, key).await?;
    refuse_key_event_record(record, KeyType::CompositeSigning)?;
    if context == SignatureContext::Recovery {
        return Err(PlatformError::CustodyError(
            "a composite key does not sign under the recovery context, which belongs to \
             SLH-DSA (09-security-model.md §9.5)"
                .into(),
        ));
    }
    match resolve_recorded(registry, key, record, &host_get_public_key)
        .await?
        .0
        .key
    {
        RegisteredKey::CompositeSigning(pk) => {
            let host_sig = host_sign(
                key.id().to_string(),
                message.to_vec(),
                signature_context_name(context),
            )
            .await?;
            composite_host_signature(&pk, message, context, &host_sig)
        }
        k @ (RegisteredKey::Ed25519(_) | RegisteredKey::HpkeMlKem1024P384(_)) => {
            Err(k.wrong_type(KeyType::CompositeSigning))
        }
    }
}

/// `KeyEventSigner::sign_change` over a host provider: refused with no host
/// call, because a host-callback custody holds no key-event seed yet.
///
/// # Errors
///
/// [`KeyEventSignError::Unsupported`] with [`KEY_EVENT_REFUSAL`], always.
// Stub — see PQ-012: sign from the stored key-event seed envelope.
pub const fn sign_change(_change: &SigningChange) -> Result<IndexedSignature, KeyEventSignError> {
    Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
}

/// `KeyEventSigner::sign_probe` over a host provider: refused with no host
/// call, as [`sign_change`] is.
///
/// # Errors
///
/// [`KeyEventSignError::Unsupported`] with [`KEY_EVENT_REFUSAL`], always.
// Stub — see PQ-012: sign from the stored key-event seed envelope.
pub const fn sign_probe(_probe: &CustodyProbe) -> Result<ProbeSignature, KeyEventSignError> {
    Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
}

/// `KeyCustody::public_key` over a host provider.
///
/// Returns the cached public key. For a handle already cached, the host's
/// current answer must still pass [`registered_key`] and name the same key in
/// the same role; a resolution asks the host once.
///
/// # Errors
///
/// Any host error; [`PlatformError::CustodyError`] for a refused or changed
/// key or role, and as in [`resolve`].
pub async fn public_key<R: RecordSource, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    host_get_public_key: P,
) -> Result<PublicKey, PlatformError>
where
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let (entry, asked) = resolve(registry, key, &host_get_public_key).await?;
    if !asked {
        let answer = host_get_public_key(key.id().to_string()).await?;
        let current = registered_key("get_public_key", &answer)?;
        if answer.role != entry.role {
            return Err(PlatformError::CustodyError(
                "KeyCustodyProvider.get_public_key reports another role than the one \
                 registered for this key_id"
                    .into(),
            ));
        }
        if current != entry.key {
            return Err(PlatformError::CustodyError(
                "KeyCustodyProvider.get_public_key returned a different key than the one \
                 registered for this key_id"
                    .into(),
            ));
        }
    }
    Ok(PublicKey::new(entry.key.public_bytes()))
}

/// `KeyCustody::decapsulate` over a host provider (ADR-073 decision 7).
///
/// `enc` must pass [`scp_platform::mlkem1024p384_enc`] (1,665 bytes, a valid
/// P-384 part) first, before the key's record is read or the host is called,
/// as in every custody (§9.5), so a host receives exactly a well-formed
/// `enc`. A key-event key's record is [`PlatformError::WrongKeyType`] with no
/// host call, and so is every key type but MLKEM1024-P384. The host must return exactly 32 bytes, which are
/// zeroized once copied.
///
/// # Errors
///
/// Any host error; [`PlatformError::WrongKeyType`],
/// [`PlatformError::InvalidEnc`] or [`PlatformError::CustodyError`] as above
/// and in [`resolve`].
pub async fn decapsulate<R: RecordSource, H, HF, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    enc: &[u8],
    host_decapsulate: H,
    host_get_public_key: P,
) -> Result<KemSharedSecret, PlatformError>
where
    H: FnOnce(String, Vec<u8>) -> HF,
    HF: Future<Output = Result<Vec<u8>, PlatformError>>,
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let enc = scp_platform::mlkem1024p384_enc(enc)?;
    let record = required_record(registry, key).await?;
    refuse_key_event_record(record, KeyType::HpkeMlKem1024P384)?;
    match resolve_recorded(registry, key, record, &host_get_public_key)
        .await?
        .0
        .key
    {
        RegisteredKey::HpkeMlKem1024P384(_) => {}
        k @ (RegisteredKey::Ed25519(_) | RegisteredKey::CompositeSigning(_)) => {
            return Err(k.wrong_type(KeyType::HpkeMlKem1024P384));
        }
    }
    let shared = zeroize::Zeroizing::new(
        host_decapsulate(key.id().to_string(), enc.as_bytes().to_vec()).await?,
    );
    if shared.len() != 32 {
        return Err(PlatformError::CustodyError(format!(
            "KeyCustodyProvider.decapsulate returned {} bytes, expected 32",
            shared.len()
        )));
    }
    // Copied straight into the wiped array, so no unwiped copy of the
    // secret is left on the stack.
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&shared);
    Ok(KemSharedSecret::from_bytes(secret))
}

/// `KeyCustody::destroy_key` over a host provider.
///
/// An unrecorded handle is [`PlatformError::KeyNotFound`] with no host call.
/// Otherwise the host destroys the key, and the cache entry and the custody
/// record are dropped when the host confirms the key is gone, by success or
/// by key-not-found. A host failure leaves both, so the handle still names
/// the key the host still holds.
///
/// # Errors
///
/// [`PlatformError::KeyNotFound`] for an unrecorded handle or a key the host
/// does not hold; any other host error; [`PlatformError::CustodyError`] when
/// the record could not be removed after the host's destroy; a poisoned
/// registry.
pub async fn destroy_key<R: RecordSource, D, DF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    host_destroy: D,
) -> Result<(), PlatformError>
where
    D: FnOnce(String) -> DF,
    DF: Future<Output = Result<(), PlatformError>>,
{
    required_record(registry, key).await?;
    match host_destroy(key.id().to_string()).await {
        Ok(()) => forget(registry, key).await,
        Err(PlatformError::KeyNotFound) => {
            forget(registry, key).await?;
            Err(PlatformError::KeyNotFound)
        }
        Err(e) => Err(e),
    }
}

/// Drops `key`'s cache entry and custody record once the host no longer
/// holds it.
async fn forget<R: RecordSource>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
) -> Result<(), PlatformError> {
    registry.remove(*key)?;
    if let Some(store) = registry.store() {
        store.remove(*key).await.map_err(|e| {
            PlatformError::CustodyError(format!(
                "the host no longer holds key_id {}, and its custody record was not \
                 removed: {e}",
                key.id()
            ))
        })?;
    }
    Ok(())
}

/// `KeyCustody::derive_pseudonym` (`epoch` `None`) and
/// `derive_rotatable_pseudonym` over a host provider.
///
/// `key`'s record must be an Ed25519 [`KeyRole::Identity`] key
/// ([`scp_platform::require_derive_source`]): an operational key, the
/// key-event key included, is [`PlatformError::NotIdentityKey`] and an
/// identity of another type [`PlatformError::WrongKeyType`], each with no
/// host call. A key the host no longer holds is the host's key-not-found
/// (§9.10.4.A). A pseudonym has no private key, so the host returns only the
/// point; [`parse_pseudonym`] requires a 33-byte compressed P-256 point, and
/// nothing is cached.
///
/// [`parse_pseudonym`]: crate::custody_parse::parse_pseudonym
///
/// # Errors
///
/// As above and in [`resolve`]; any `host_derive` error;
/// [`PlatformError::PseudonymRejected`] (reported as `SCP-IDENT-1055`) for
/// bytes that are not a compressed P-256 point.
pub async fn derive_pseudonym<R: RecordSource, H, HF, P, PF>(
    registry: &CallbackKeyRegistry<R>,
    key: &KeyHandle,
    epoch: Option<u64>,
    host_derive: H,
    host_get_public_key: P,
) -> Result<Pseudonym, PlatformError>
where
    H: FnOnce(String) -> HF,
    HF: Future<Output = Result<Vec<u8>, PlatformError>>,
    P: Fn(String) -> PF + Sync,
    PF: Future<Output = Result<HostPublicKey, PlatformError>>,
{
    let method = if epoch.is_some() {
        "derive_rotatable_pseudonym"
    } else {
        "derive_pseudonym"
    };
    let record = required_record(registry, key).await?;
    scp_platform::require_derive_source(record.role, record.key_type)?;
    resolve_recorded(registry, key, record, &host_get_public_key).await?;
    let point = host_derive(key.id().to_string()).await?;
    crate::custody_parse::parse_pseudonym(method, &point)
}

/// The host contract's key-id rule, run against a host (spec §17.3): a host
/// never reuses a key id within one namespace, so a destroyed key's id is
/// never handed out again.
///
/// Mints `rounds` keys of every [`KeyType`] the host serves, destroying each
/// before the next mint, and requires every id to differ.
///
/// # Errors
///
/// A description of the first id the host handed out twice, or of a host
/// call that failed.
#[cfg(any(test, feature = "testing"))]
pub async fn check_host_never_reuses_key_ids<G, GF, D, DF>(
    rounds: usize,
    host_generate: G,
    host_destroy: D,
) -> Result<(), String>
where
    G: Fn(KeyType, KeyRole) -> GF,
    GF: Future<Output = Result<String, PlatformError>>,
    D: Fn(String) -> DF,
    DF: Future<Output = Result<(), PlatformError>>,
{
    let mints = [
        (KeyType::Ed25519, KeyRole::Identity),
        (KeyType::Ed25519, KeyRole::Operational),
        (KeyType::CompositeSigning, KeyRole::Operational),
        (KeyType::HpkeMlKem1024P384, KeyRole::Operational),
    ];
    let mut seen = std::collections::HashSet::new();
    for _ in 0..rounds {
        for (key_type, role) in mints {
            let id = host_generate(key_type, role)
                .await
                .map_err(|e| format!("generate_keypair({}) failed: {e}", key_type.as_str()))?;
            if !seen.insert(id.clone()) {
                return Err(format!(
                    "the host handed out key id {id} again after destroying the key it named"
                ));
            }
            host_destroy(id.clone())
                .await
                .map_err(|e| format!("destroy_key({id}) failed: {e}"))?;
        }
    }
    Ok(())
}

/// Why a test fixture's `reopen` left its adapter as it was.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReopenRefusal {
    /// An earlier `reopen` already closed the adapter.
    Closed,
    /// A call still holds the adapter, and with it the namespace, so a new
    /// adapter could not open the records; the adapter stays open.
    InFlight,
}

#[cfg(any(test, feature = "testing"))]
impl fmt::Display for ReopenRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "this testing adapter was closed by reopen",
            Self::InFlight => {
                "a call on this testing adapter is still in flight and holds its custody \
                 records; the adapter stays open, so reopen it after the call settles"
            }
        })
    }
}

/// Closes the adapter in a test fixture's `slot` for a reopen over the same
/// records, only when no call holds it.
///
/// The namespace is released when the adapter drops, so an adapter a call
/// still holds would make the reopen's open refuse the namespace while the
/// fixture had already given its adapter up. A refused close leaves `slot`
/// as it was.
///
/// # Errors
///
/// [`ReopenRefusal::Closed`] for an empty slot, and
/// [`ReopenRefusal::InFlight`] while another reference to the adapter lives.
#[cfg(any(test, feature = "testing"))]
pub fn close_for_reopen<T>(slot: &mut Option<Arc<T>>) -> Result<(), ReopenRefusal> {
    let adapter = slot.take().ok_or(ReopenRefusal::Closed)?;
    match Arc::try_unwrap(adapter) {
        Ok(adapter) => {
            drop(adapter);
            Ok(())
        }
        Err(shared) => {
            *slot = Some(shared);
            Err(ReopenRefusal::InFlight)
        }
    }
}

/// A software host for bridge tests: Ed25519, composite signing and
/// MLKEM1024-P384 keys, answering the host callbacks the way a
/// conforming platform keystore does.
///
/// It stores each composite and MLKEM1024-P384 key as its seed and answers
/// through the Rust helpers a host with no signer or KEM of its own calls
/// ([`super::composite_sign_for_host`]); reports an unknown key id
/// as [`PlatformError::KeyNotFound`], which each bridge's test provider turns
/// into that bridge's typed not-found; and counts every call by method.
#[cfg(any(test, feature = "testing"))]
pub mod fake_host {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard};

    use scp_crypto::pseudonym::{PseudonymVersion, derive_pseudonym};
    use scp_platform::error::PlatformError;

    use scp_platform::traits::{KeyRole, KeyType};

    use super::HostPublicKey;

    /// Locks `m`, reporting a poisoned lock as a custody error.
    fn locked<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, PlatformError> {
        m.lock()
            .map_err(|_| PlatformError::CustodyError("fake host lock poisoned".into()))
    }

    /// A key the host holds.
    enum HostKey {
        Ed25519(ed25519_dalek::SigningKey),
        /// A composite signing key's seed, signed with through the Rust
        /// helper a host without a composite signer calls (§17.8).
        Composite(zeroize::Zeroizing<[u8; 32]>),
        /// A seed the host stores, decapsulated through the Rust helper a
        /// host without a KEM of its own calls (ADR-073 decision 7).
        MlKem(scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey),
    }

    /// Host state: every key by id, call counts, and the last `enc` it was
    /// sent.
    #[derive(Default)]
    pub struct FakeHost {
        keys: Mutex<HashMap<String, HostKey>>,
        /// The role each key id was minted in.
        roles: Mutex<HashMap<String, KeyRole>>,
        /// The type `get_public_key` reports for each key id: the minted
        /// type, unless a test replaced it ([`FakeHost::report_as`]).
        types: Mutex<HashMap<String, KeyType>>,
        next: AtomicUsize,
        calls: Mutex<HashMap<&'static str, usize>>,
        /// The `enc` bytes of the most recent `decapsulate` call.
        pub last_enc: Mutex<Option<Vec<u8>>>,
    }

    /// The secret scalar the fake host mints for key id `id`: one byte
    /// repeated, so a test recomputes a key's seed from its handle id instead
    /// of asking the host to export it.
    #[must_use]
    pub fn scalar_for(id: u64) -> [u8; 32] {
        [u8::try_from(id % 64).unwrap_or(0) + 0x40; 32]
    }

    impl FakeHost {
        /// Whether the host still holds `key_id`.
        pub fn holds(&self, key_id: &str) -> bool {
            locked(&self.keys).is_ok_and(|keys| keys.contains_key(key_id))
        }

        /// Makes `get_public_key` report `key_id` as `key_type`, as a host
        /// that misreports a key would.
        ///
        /// # Errors
        ///
        /// A poisoned type map.
        pub fn report_as(&self, key_id: &str, key_type: KeyType) -> Result<(), PlatformError> {
            locked(&self.types)?.insert(key_id.to_owned(), key_type);
            Ok(())
        }

        /// How many calls to `method` reached the host.
        pub fn calls(&self, method: &str) -> usize {
            locked(&self.calls).map_or(0, |calls| calls.get(method).copied().unwrap_or(0))
        }

        fn count(&self, method: &'static str) {
            if let Ok(mut calls) = locked(&self.calls) {
                *calls.entry(method).or_default() += 1;
            }
        }

        fn next_id(&self) -> usize {
            // Ids never repeat, even after a destroy.
            self.next.fetch_add(1, Ordering::Relaxed) + 1
        }

        fn with_key<T>(
            &self,
            key_id: &str,
            f: impl FnOnce(&HostKey) -> Result<T, PlatformError>,
        ) -> Result<T, PlatformError> {
            f(locked(&self.keys)?
                .get(key_id)
                .ok_or(PlatformError::KeyNotFound)?)
        }

        /// `generate_keypair`: Ed25519, composite signing or
        /// MLKEM1024-P384, recording `role` and the type for
        /// `get_public_key`; numeric ids from 1, never reused.
        ///
        /// # Errors
        ///
        /// A poisoned key or role map, or a key-event key, which no
        /// host-callback custody holds.
        pub fn generate_keypair(
            &self,
            key_type: KeyType,
            role: KeyRole,
        ) -> Result<String, PlatformError> {
            self.count("generate_keypair");
            let id = self.next_id();
            let scalar = scalar_for(id as u64);
            let key = match key_type {
                KeyType::Ed25519 => {
                    HostKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&scalar))
                }
                KeyType::CompositeSigning => HostKey::Composite(zeroize::Zeroizing::new(scalar)),
                KeyType::CompositeKeyEvent => {
                    return Err(PlatformError::Unsupported(super::KEY_EVENT_REFUSAL));
                }
                KeyType::HpkeMlKem1024P384 => {
                    HostKey::MlKem(scp_platform::mlkem1024p384_key_from_seed(&scalar)?)
                }
            };
            locked(&self.roles)?.insert(id.to_string(), role);
            locked(&self.types)?.insert(id.to_string(), key_type);
            locked(&self.keys)?.insert(id.to_string(), key);
            Ok(id.to_string())
        }

        /// `get_public_key`: the structured answer the host contract names.
        ///
        /// # Errors
        ///
        /// An unknown key id.
        pub fn get_public_key(&self, key_id: &str) -> Result<HostPublicKey, PlatformError> {
            self.count("get_public_key");
            let role = locked(&self.roles)?.get(key_id).copied();
            let reported = locked(&self.types)?.get(key_id).copied();
            self.with_key(key_id, |key| {
                // Every key this host holds has a recorded role; a held key
                // without one is a fake-host defect, reported, never defaulted.
                let role = role.ok_or_else(|| {
                    PlatformError::CustodyError(format!(
                        "fake host recorded no role for key {key_id}"
                    ))
                })?;
                let key_type = reported.ok_or_else(|| {
                    PlatformError::CustodyError(format!(
                        "fake host recorded no type for key {key_id}"
                    ))
                })?;
                let public_key = match key {
                    HostKey::Ed25519(sk) => sk.verifying_key().to_bytes().to_vec(),
                    HostKey::Composite(seed) => super::composite_public_key_for_host(&seed[..])?,
                    HostKey::MlKem(sk) => sk.public_key().as_bytes().to_vec(),
                };
                Ok(HostPublicKey {
                    key_type,
                    public_key,
                    role,
                })
            })
        }

        /// `sign`: the Ed25519 signature over `message`.
        ///
        /// # Errors
        ///
        /// An unknown key id, or a key that is not an Ed25519 key.
        pub fn sign(&self, key_id: &str, message: &[u8]) -> Result<Vec<u8>, PlatformError> {
            use ed25519_dalek::Signer;
            self.count("sign");
            self.with_key(key_id, |key| match key {
                HostKey::Ed25519(sk) => Ok(sk.sign(message).to_bytes().to_vec()),
                HostKey::Composite(_) | HostKey::MlKem(_) => Err(PlatformError::CustodyError(
                    "fake host signs with Ed25519 keys only".into(),
                )),
            })
        }

        /// `sign_composite`: the composite signature field over `message`
        /// under the §9.5 context string `context`, through
        /// [`super::composite_sign_for_host`].
        ///
        /// # Errors
        ///
        /// An unknown key id, a key that is not a composite key, or what
        /// the helper refuses.
        pub fn sign_composite(
            &self,
            key_id: &str,
            message: &[u8],
            context: &str,
        ) -> Result<Vec<u8>, PlatformError> {
            self.count("sign_composite");
            self.with_key(key_id, |key| match key {
                HostKey::Composite(seed) => {
                    super::composite_sign_for_host(&seed[..], message, context)
                }
                HostKey::Ed25519(_) | HostKey::MlKem(_) => Err(PlatformError::CustodyError(
                    "fake host signs a composite signature with composite keys only".into(),
                )),
            })
        }

        /// `decapsulate`: the KEM shared secret of `enc` under an
        /// MLKEM1024-P384 key, through the helper a bridge exports to hosts.
        ///
        /// # Errors
        ///
        /// An unknown key id, a key that is not MLKEM1024-P384, or an `enc`
        /// the helper refuses.
        pub fn decapsulate(&self, key_id: &str, enc: &[u8]) -> Result<Vec<u8>, PlatformError> {
            self.count("decapsulate");
            *locked(&self.last_enc)? = Some(enc.to_vec());
            self.with_key(key_id, |key| match key {
                HostKey::MlKem(sk) => Ok(scp_platform::mlkem1024p384_decapsulate(
                    sk,
                    &scp_platform::mlkem1024p384_enc(enc)?,
                )
                .as_bytes()
                .to_vec()),
                _ => Err(PlatformError::CustodyError(
                    "fake host decapsulates with MLKEM1024-P384 keys only".into(),
                )),
            })
        }

        /// `derive_pseudonym` / `derive_rotatable_pseudonym`: the §9.10.4.A
        /// compressed P-256 pseudonym point of an Ed25519 key's seed. The
        /// host stores nothing for it.
        ///
        /// # Errors
        ///
        /// An unknown key id, or a key that is not an Ed25519 key.
        pub fn derive_pseudonym(
            &self,
            key_id: &str,
            context_id: &[u8],
            epoch: Option<u64>,
        ) -> Result<Vec<u8>, PlatformError> {
            self.count(if epoch.is_some() {
                "derive_rotatable_pseudonym"
            } else {
                "derive_pseudonym"
            });
            let seed = self.with_key(key_id, |key| match key {
                HostKey::Ed25519(sk) => Ok(zeroize::Zeroizing::new(sk.to_bytes())),
                _ => Err(PlatformError::CustodyError(
                    "a pseudonym derives from an Ed25519 identity key's seed".into(),
                )),
            })?;
            let version = epoch.map_or(PseudonymVersion::Static, |epoch| {
                PseudonymVersion::Rotatable { epoch }
            });
            Ok(derive_pseudonym(&seed, context_id, version)
                .to_compressed()
                .to_vec())
        }

        /// `destroy_key`.
        ///
        /// # Errors
        ///
        /// An unknown key id.
        pub fn destroy_key(&self, key_id: &str) -> Result<(), PlatformError> {
            self.count("destroy_key");
            locked(&self.roles)?.remove(key_id);
            locked(&self.types)?.remove(key_id);
            locked(&self.keys)?
                .remove(key_id)
                .map(|_| ())
                .ok_or(PlatformError::KeyNotFound)
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use ed25519_dalek::Signer;
    use scp_crypto::p256::P256SecretKey;
    use scp_crypto::seed::CompositeSeed;

    fn p256(seed: u8) -> P256SecretKey {
        P256SecretKey::from_scalar_bytes(&[seed; 32]).unwrap()
    }

    fn ed(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    /// The composite seed of `seed` repeated, and its public key.
    fn composite(seed: u8) -> (CompositeSeed, CompositePublicKey) {
        let seed = scp_platform::composite_seed(&Zeroizing::new([seed; 32])).unwrap();
        let public = scp_platform::composite_public_key(&seed).unwrap();
        let public = CompositePublicKey::from_bytes(public.as_bytes()).unwrap();
        (seed, public)
    }

    /// The signature field `seed` makes over `message` under `context`.
    fn composite_sig(seed: &CompositeSeed, message: &[u8], context: SignatureContext) -> Vec<u8> {
        scp_platform::sign_with_composite_seed(seed, message, context)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn answer(key_type: KeyType, public_key: &[u8]) -> HostPublicKey {
        HostPublicKey {
            key_type,
            public_key: public_key.to_vec(),
            role: KeyRole::Operational,
        }
    }

    fn as_identity(mut a: HostPublicKey) -> HostPublicKey {
        a.role = KeyRole::Identity;
        a
    }

    fn ed_answer(key: &ed25519_dalek::SigningKey) -> HostPublicKey {
        answer(KeyType::Ed25519, &key.verifying_key().to_bytes())
    }

    fn composite_answer(key: &CompositePublicKey) -> HostPublicKey {
        answer(KeyType::CompositeSigning, key.as_bytes())
    }

    /// The MLKEM1024-P384 key whose seed is `seed` repeated.
    fn kem(seed: u8) -> scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey {
        scp_platform::mlkem1024p384_key_from_seed(&[seed; 32]).unwrap()
    }

    fn kem_answer(key: &scp_crypto::mlkem1024p384::MlKem1024P384PrivateKey) -> HostPublicKey {
        answer(KeyType::HpkeMlKem1024P384, key.public_key().as_bytes())
    }

    /// A well-formed 1,665-byte `enc`, so only the key type can refuse it.
    fn valid_enc() -> Vec<u8> {
        let (enc, _) = scp_crypto::mlkem1024p384::encapsulate(&kem(0x0E).public_key()).unwrap();
        enc.as_bytes().to_vec()
    }

    /// A `get_public_key` closure that answers `a` for every id and counts
    /// its calls.
    fn lookup<'a>(
        a: &HostPublicKey,
        calls: &'a AtomicUsize,
    ) -> impl Fn(String) -> std::future::Ready<Result<HostPublicKey, PlatformError>> + Sync + 'a
    {
        let a = a.clone();
        move |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(Ok(a.clone()))
        }
    }

    /// A lookup a test expects never to happen.
    fn no_lookup(_: String) -> std::future::Ready<Result<HostPublicKey, PlatformError>> {
        panic!("no get_public_key lookup expected")
    }

    fn live<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
        id: u64,
        key: RegisteredKey,
        role: KeyRole,
    ) {
        registry
            .register(KeyHandle::new(id), RegisteredEntry { key, role })
            .unwrap();
    }

    fn cached<R: RecordSource>(registry: &CallbackKeyRegistry<R>) -> usize {
        registry.entries.lock().expect("registry lock").len()
    }

    /// A record store over fresh in-memory storage, in namespace `ns`.
    fn store_in(ns: u8) -> Arc<dyn CustodyRecordStore> {
        Arc::new(
            CustodyNamespaces::new()
                .open(
                    scp_platform::in_memory::InMemoryStorage::new(),
                    CustodyNamespace::from_bytes([ns; 16]),
                )
                .unwrap(),
        )
    }

    /// A recorded registry over `store`.
    fn over(store: &Arc<dyn CustodyRecordStore>) -> CallbackKeyRegistry {
        CallbackKeyRegistry::recorded(CustodyRecords::unleased(Arc::clone(store)))
    }

    /// A recorded registry whose store holds `records`, and the store.
    async fn seeded(
        records: &[(u64, KeyType, KeyRole)],
    ) -> (CallbackKeyRegistry, Arc<dyn CustodyRecordStore>) {
        let store = store_in(7);
        for &(id, key_type, role) in records {
            store.put(KeyHandle::new(id), key_type, role).await.unwrap();
        }
        (over(&store), store)
    }

    /// A host call a test expects never to happen.
    fn no_host<A, T>(_: A) -> std::future::Ready<Result<T, PlatformError>> {
        panic!("no host call expected")
    }

    /// A two-argument host call a test expects never to happen.
    fn no_host2<A, B, T>(_: A, _: B) -> std::future::Ready<Result<T, PlatformError>> {
        panic!("no host call expected")
    }

    /// A three-argument host call a test expects never to happen.
    fn no_host3<A, B, C, T>(_: A, _: B, _: C) -> std::future::Ready<Result<T, PlatformError>> {
        panic!("no host call expected")
    }

    /// A host that names a type or role outside the contract is refused;
    /// every contract name builds the typed answer, the composite signing
    /// name included.
    #[test]
    fn host_names_outside_the_contract_are_refused() {
        let ok =
            HostPublicKey::from_names("m", "hpke-mlkem1024-p384", vec![4; 65], "identity").unwrap();
        assert_eq!(
            (ok.key_type, ok.role),
            (KeyType::HpkeMlKem1024P384, KeyRole::Identity)
        );
        let composite =
            HostPublicKey::from_names("m", "composite-signing", vec![1; 3], "identity").unwrap();
        assert_eq!(composite.key_type, KeyType::CompositeSigning);
        for (key_type, role) in [
            ("P256", "operational"),
            ("p256", "operational"),
            ("p256-key-event", "operational"),
            // The retired HPKE P-256 type (ADR-073 decision 3).
            ("hpke-p256", "operational"),
            ("", "operational"),
            ("secp256k1", "operational"),
            ("ed25519", "admin"),
            ("ed25519", "Identity"),
            ("ed25519", ""),
        ] {
            assert!(
                matches!(
                    HostPublicKey::from_names("m", key_type, vec![1; 32], role),
                    Err(PlatformError::CustodyError(_))
                ),
                "{key_type:?} {role:?}"
            );
        }
    }

    /// Every §9.5 context string maps back to its context, and any other
    /// string is refused.
    #[test]
    fn signature_context_strings_round_trip() {
        for context in SignatureContext::ALL {
            assert_eq!(
                signature_context(&signature_context_name(context)).unwrap(),
                context
            );
        }
        for bad in ["SCP-ACTIVE-SIGNATURE-V2", "scp-active-signature-v1", " "] {
            assert!(matches!(
                signature_context(bad),
                Err(PlatformError::CustodyError(_))
            ));
        }
    }

    /// The host helpers a host with no composite signer calls: the public
    /// key and signature field of the seed it stores, which verify over the
    /// message under the context string given and under no other. A seed
    /// of the wrong length, the all-zero seed, an unregistered context
    /// string and the recovery context are refused.
    #[test]
    fn composite_host_helpers_sign_with_the_seed_given() {
        let (seed, public) = composite(0x21);
        assert_eq!(
            composite_public_key_for_host(seed.as_bytes()).unwrap(),
            public.as_bytes().to_vec()
        );
        let field =
            composite_sign_for_host(seed.as_bytes(), b"msg", "SCP-HOST-SIGNATURE-V1").unwrap();
        assert_eq!(
            field.len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        assert!(composite_host_signature(&public, b"msg", SignatureContext::Host, &field).is_ok());
        assert!(
            composite_host_signature(&public, b"msg", SignatureContext::Active, &field).is_err()
        );
        for bad in [&[0x21u8; 31][..], &[0x21u8; 33][..], &[0u8; 32][..]] {
            assert!(matches!(
                composite_public_key_for_host(bad),
                Err(PlatformError::CustodyError(_))
            ));
            assert!(matches!(
                composite_sign_for_host(bad, b"msg", "SCP-HOST-SIGNATURE-V1"),
                Err(PlatformError::CustodyError(_))
            ));
        }
        for context in ["SCP-NOT-A-CONTEXT", "SCP-RECOVERY-SIGNATURE-V1"] {
            assert!(matches!(
                composite_sign_for_host(seed.as_bytes(), b"msg", context),
                Err(PlatformError::CustodyError(_))
            ));
        }
    }

    /// An Ed25519 host signature is accepted only when it verifies
    /// strictly over the data; 64 junk bytes, a signature over other data and
    /// a wrong length are refused.
    #[test]
    fn ed25519_host_signatures_verify_strictly() {
        let key = ed(0x41);
        let vk = key.verifying_key();
        let sig = key.sign(b"message").to_bytes().to_vec();
        assert_eq!(
            ed25519_host_signature(&vk, b"message", sig.clone())
                .unwrap()
                .as_bytes(),
            sig.as_slice()
        );
        for (data, bad) in [
            (&b"message"[..], vec![0x11u8; 64]),
            (&b"another"[..], sig.clone()),
            (&b"message"[..], sig[..63].to_vec()),
            (&b"message"[..], [sig.as_slice(), &[0]].concat()),
        ] {
            assert!(matches!(
                ed25519_host_signature(&vk, data, bad),
                Err(PlatformError::CustodyError(_))
            ));
        }
    }

    /// A host's composite signature is accepted only as a 4,732-byte field
    /// that verifies over the message under the context and the key: a
    /// signature by another key, over other data, under another context, a
    /// truncated field and junk are refused.
    #[test]
    fn composite_host_signatures_verify_over_message_and_context() {
        let (seed, public) = composite(0x31);
        let (other_seed, _) = composite(0x32);
        let sig = composite_sig(&seed, b"message", SignatureContext::Active);
        assert_eq!(
            composite_host_signature(&public, b"message", SignatureContext::Active, &sig)
                .unwrap()
                .as_bytes()
                .as_slice(),
            sig.as_slice()
        );
        for (data, context, bad) in [
            (
                &b"message"[..],
                SignatureContext::Active,
                composite_sig(&other_seed, b"message", SignatureContext::Active),
            ),
            (&b"another"[..], SignatureContext::Active, sig.clone()),
            (
                &b"message"[..],
                SignatureContext::Participation,
                sig.clone(),
            ),
            (
                &b"message"[..],
                SignatureContext::Active,
                sig[..4731].to_vec(),
            ),
            (
                &b"message"[..],
                SignatureContext::Active,
                vec![0x11u8; 4732],
            ),
            (&b"message"[..], SignatureContext::Active, vec![]),
        ] {
            assert!(matches!(
                composite_host_signature(&public, data, context, &bad),
                Err(PlatformError::CustodyError(_))
            ));
        }
    }

    /// The host's stated type decides the key, and the key must have
    /// exactly that type's length and be valid. Every other answer is a
    /// custody error: a length that fits another type, an invalid or weak
    /// Ed25519 point, an MLKEM1024-P384 key one byte short, a composite key
    /// one byte short. A key-event key is refused as unsupported.
    #[test]
    fn host_answers_bind_by_stated_type_and_exact_length() {
        let p = p256(0x21).public_key();
        let k = kem(0x21).public_key();
        let e = ed(0x31).verifying_key();
        let (_, c) = composite(0x41);
        assert_eq!(
            registered_key("m", &answer(KeyType::Ed25519, &e.to_bytes())).unwrap(),
            RegisteredKey::Ed25519(e)
        );
        assert_eq!(
            registered_key("m", &composite_answer(&c)).unwrap(),
            RegisteredKey::CompositeSigning(c.clone())
        );
        assert_eq!(
            registered_key("m", &answer(KeyType::HpkeMlKem1024P384, k.as_bytes())).unwrap(),
            RegisteredKey::HpkeMlKem1024P384(k.clone())
        );

        // The Ed25519 identity point: a weak (small-order) key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let refused: Vec<HostPublicKey> = vec![
            answer(KeyType::Ed25519, &p.to_compressed()),
            answer(KeyType::CompositeSigning, &e.to_bytes()),
            answer(KeyType::CompositeSigning, &p.to_compressed()),
            answer(KeyType::CompositeSigning, &c.as_bytes()[1..]),
            answer(KeyType::HpkeMlKem1024P384, &k.as_bytes()[1..]),
            answer(KeyType::HpkeMlKem1024P384, c.as_bytes()),
            answer(KeyType::HpkeMlKem1024P384, &p.to_uncompressed()),
            answer(KeyType::Ed25519, &[0u8; 31]),
            answer(KeyType::Ed25519, &[0u8; 33]),
            answer(KeyType::Ed25519, &identity),
        ];
        for a in refused {
            assert!(
                matches!(registered_key("m", &a), Err(PlatformError::CustodyError(_))),
                "{a:?}"
            );
        }
        assert!(matches!(
            registered_key("m", &answer(KeyType::CompositeKeyEvent, c.as_bytes())),
            Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))
        ));
    }

    /// Handle 5 of `registry`, an Ed25519 `key`, refuses a host's 64 junk
    /// bytes and accepts its real signature.
    async fn junk_then_real<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
        key: &ed25519_dalek::SigningKey,
        calls: &AtomicUsize,
    ) {
        let h = KeyHandle::new(5);
        assert!(matches!(
            sign(
                registry,
                &h,
                b"data",
                |_, _| async { Ok(vec![0x11u8; 64]) },
                lookup(&ed_answer(key), calls)
            )
            .await,
            Err(PlatformError::CustodyError(_))
        ));
        let good = key.sign(b"data").to_bytes().to_vec();
        let expected = good.clone();
        let sig = sign(
            registry,
            &h,
            b"data",
            |id, data| async move {
                assert_eq!((id.as_str(), data.as_slice()), ("5", &b"data"[..]));
                Ok(good)
            },
            no_lookup,
        )
        .await
        .unwrap();
        assert_eq!(sig.as_bytes(), expected.as_slice());
    }

    /// An Ed25519 handle, minted or resolved, rejects a host that returns
    /// 64 junk bytes, and accepts its real signature.
    #[tokio::test]
    async fn ed25519_sign_rejects_junk_from_the_host() {
        let key = ed(0x51);
        let calls = AtomicUsize::new(0);
        let minted = CallbackKeyRegistry::unrecorded();
        live(
            &minted,
            5,
            RegisteredKey::Ed25519(key.verifying_key()),
            KeyRole::Operational,
        );
        junk_then_real(&minted, &key, &calls).await;
        let (resolving, _store) = seeded(&[(5, KeyType::Ed25519, KeyRole::Operational)]).await;
        junk_then_real(&resolving, &key, &calls).await;
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "only the recorded registry with an empty cache resolves"
        );
    }

    /// Handle 5 of `registry`, a composite key of `seed`, refuses a host's
    /// 4,732 junk bytes and accepts its real signature, which the host made
    /// over the full message under the context string it was handed.
    async fn composite_junk_then_real<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
        seed: &CompositeSeed,
        public: &CompositePublicKey,
        calls: &AtomicUsize,
    ) {
        let h = KeyHandle::new(5);
        assert!(matches!(
            sign_composite(
                registry,
                &h,
                b"data",
                SignatureContext::Active,
                |_, _, _| async { Ok(vec![0x11u8; 4732]) },
                lookup(&composite_answer(public), calls)
            )
            .await,
            Err(PlatformError::CustodyError(_))
        ));
        let good = composite_sig(seed, b"data", SignatureContext::Active);
        let expected = good.clone();
        let sig = sign_composite(
            registry,
            &h,
            b"data",
            SignatureContext::Active,
            |id, data, context| async move {
                assert_eq!(
                    (id.as_str(), data.as_slice(), context.as_str()),
                    ("5", &b"data"[..], "SCP-ACTIVE-SIGNATURE-V1")
                );
                Ok(good)
            },
            no_lookup,
        )
        .await
        .unwrap();
        assert_eq!(sig.as_bytes().as_slice(), expected.as_slice());
    }

    /// A composite handle, minted or resolved, rejects a host that returns
    /// junk, and accepts its real signature.
    #[tokio::test]
    async fn composite_sign_rejects_junk_from_the_host() {
        let (seed, public) = composite(0x51);
        let calls = AtomicUsize::new(0);
        let minted = CallbackKeyRegistry::unrecorded();
        live(
            &minted,
            5,
            RegisteredKey::CompositeSigning(public.clone()),
            KeyRole::Operational,
        );
        composite_junk_then_real(&minted, &seed, &public, &calls).await;
        let (resolving, _store) =
            seeded(&[(5, KeyType::CompositeSigning, KeyRole::Operational)]).await;
        composite_junk_then_real(&resolving, &seed, &public, &calls).await;
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "only the recorded registry with an empty cache resolves"
        );
    }

    /// A registry holding identity key 1 (composite) and operational
    /// composite signing key 7 (`key`).
    fn registry_with_composite(
        identity: &CompositePublicKey,
        key: &CompositePublicKey,
    ) -> CallbackKeyRegistry<NoRecords> {
        let registry = CallbackKeyRegistry::unrecorded();
        live(
            &registry,
            1,
            RegisteredKey::CompositeSigning(identity.clone()),
            KeyRole::Identity,
        );
        live(
            &registry,
            7,
            RegisteredKey::CompositeSigning(key.clone()),
            KeyRole::Operational,
        );
        registry
    }

    /// A registered composite signing key. Its host's signature over the
    /// full message comes out as the field it returned; a signature under
    /// another context is refused; the recovery context never reaches the
    /// host; an Ed25519 key signs nothing; `decapsulate` is `WrongKeyType`; a
    /// registered handle never asks the host for its public key to sign.
    #[tokio::test]
    async fn composite_signing_handles_use_the_registry_path() {
        let (_, identity) = composite(0x61);
        let (seed, key) = composite(0x21);
        let registry = registry_with_composite(&identity, &key);
        live(
            &registry,
            9,
            RegisteredKey::Ed25519(ed(0x62).verifying_key()),
            KeyRole::Operational,
        );
        let handle = KeyHandle::new(7);
        let message = vec![0x5au8; 300];

        let field = composite_sig(&seed, &message, SignatureContext::Host);
        let expected = field.clone();
        let sent = message.clone();
        let sig = sign_composite(
            &registry,
            &handle,
            &message,
            SignatureContext::Host,
            |id, data, context| async move {
                assert_eq!(
                    (id.as_str(), data.as_slice(), context.as_str()),
                    ("7", sent.as_slice(), "SCP-HOST-SIGNATURE-V1")
                );
                Ok(field)
            },
            no_lookup,
        )
        .await
        .expect("the host's composite signature is accepted");
        assert_eq!(sig.as_bytes().as_slice(), expected.as_slice());

        let other_context = composite_sig(&seed, &message, SignatureContext::Active);
        assert!(matches!(
            sign_composite(
                &registry,
                &handle,
                &message,
                SignatureContext::Host,
                |_, _, _| async { Ok(other_context) },
                no_lookup
            )
            .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert!(matches!(
            sign_composite(
                &registry,
                &handle,
                &message,
                SignatureContext::Recovery,
                no_host3,
                no_lookup
            )
            .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert!(matches!(
            sign_composite(
                &registry,
                &KeyHandle::new(9),
                &message,
                SignatureContext::Active,
                no_host3,
                no_lookup
            )
            .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::Ed25519
            })
        ));
        assert!(matches!(
            decapsulate(
                &registry,
                &handle,
                &valid_enc(),
                |_, _| async { panic!("no host call for a signing key") },
                no_lookup
            )
            .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning
            })
        ));
        let calls = AtomicUsize::new(0);
        assert_eq!(
            public_key(&registry, &handle, lookup(&composite_answer(&key), &calls))
                .await
                .unwrap()
                .as_bytes(),
            key.as_bytes().as_slice()
        );
    }

    /// An MLKEM1024-P384 decapsulation hands the host exactly the 1,665-byte
    /// `enc` and returns the host's 32 bytes; a malformed `enc` and a signing
    /// key never reach the host, and a host answer of another length is
    /// refused. Fails if the adapter forwards an unchecked `enc`, skips the
    /// type check, or trusts a short host answer.
    #[tokio::test]
    async fn mlkem1024p384_decapsulate_passes_exactly_the_checked_enc_to_the_host() {
        let host = super::fake_host::FakeHost::default();
        let key_id = host
            .generate_keypair(KeyType::HpkeMlKem1024P384, KeyRole::Operational)
            .unwrap();
        let handle = KeyHandle::new(key_id.parse().unwrap());
        let signing_id = host
            .generate_keypair(KeyType::CompositeSigning, KeyRole::Operational)
            .unwrap();
        let signing = KeyHandle::new(signing_id.parse().unwrap());
        let (registry, _store) = seeded(&[
            (
                handle.id(),
                KeyType::HpkeMlKem1024P384,
                KeyRole::Operational,
            ),
            (
                signing.id(),
                KeyType::CompositeSigning,
                KeyRole::Operational,
            ),
        ])
        .await;
        let host_dec = |id: String, enc: Vec<u8>| {
            let answer = host.decapsulate(&id, &enc);
            async move { answer }
        };
        let host_lookup = |id: String| {
            let answer = host.get_public_key(&id);
            async move { answer }
        };

        let public = scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(
            &host.get_public_key(&key_id).unwrap().public_key,
        )
        .unwrap();
        let (enc, sent) = scp_crypto::mlkem1024p384::encapsulate(&public).unwrap();
        let shared = decapsulate(&registry, &handle, enc.as_bytes(), host_dec, &host_lookup)
            .await
            .unwrap();
        assert_eq!(shared.as_bytes(), sent.as_bytes());
        assert_eq!(host.calls("decapsulate"), 1);
        assert_eq!(
            host.last_enc.lock().unwrap().as_deref(),
            Some(enc.as_bytes().as_slice()),
            "the host saw exactly the 1,665-byte enc"
        );

        assert!(matches!(
            decapsulate(
                &registry,
                &handle,
                &enc.as_bytes()[..1664],
                no_host2,
                &host_lookup
            )
            .await,
            Err(PlatformError::InvalidEnc(_))
        ));
        assert!(matches!(
            decapsulate(&registry, &signing, enc.as_bytes(), no_host2, &host_lookup).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning,
            })
        ));
        assert_eq!(
            host.calls("decapsulate"),
            1,
            "no refused call reached the host"
        );

        let short = |_: String, _: Vec<u8>| std::future::ready(Ok(vec![7u8; 31]));
        assert!(matches!(
            decapsulate(&registry, &handle, enc.as_bytes(), short, &host_lookup).await,
            Err(PlatformError::CustodyError(_))
        ));
    }

    /// Every entry point resolves a recorded handle the cache lacks the same
    /// way, with one host lookup, and binds the same operational entry,
    /// whichever runs first.
    #[tokio::test]
    async fn every_entry_point_resolves_an_unregistered_handle() {
        let (seed, c) = composite(0x71);
        let k = kem(0x72);
        let h = KeyHandle::new(42);
        let enc = valid_enc();

        // (answer, the entry point run first); each must resolve and bind.
        let comp_a = composite_answer(&c);
        let kem_a = kem_answer(&k);
        let cases: Vec<(&HostPublicKey, &str)> = vec![
            (&comp_a, "sign"),
            (&comp_a, "public_key"),
            (&comp_a, "decapsulate"),
            (&kem_a, "public_key"),
            (&kem_a, "decapsulate"),
            (&kem_a, "sign"),
        ];
        for (host_answer, first) in cases {
            let (registry, _store) =
                seeded(&[(42, host_answer.key_type, KeyRole::Operational)]).await;
            let calls = AtomicUsize::new(0);
            let l = lookup(host_answer, &calls);
            let expected = registered_key("m", host_answer).unwrap();
            let result = match first {
                "sign" => sign_composite(
                    &registry,
                    &h,
                    b"data",
                    SignatureContext::Active,
                    |_, data, _| {
                        let sig = composite_sig(&seed, &data, SignatureContext::Active);
                        async move { Ok(sig) }
                    },
                    &l,
                )
                .await
                .map(|_| ()),
                "public_key" => public_key(&registry, &h, &l).await.map(|pk| {
                    assert_eq!(pk.as_bytes(), expected.public_bytes().as_slice());
                }),
                "decapsulate" => {
                    decapsulate(&registry, &h, &enc, |_, _| async { Ok(vec![1u8; 32]) }, &l)
                        .await
                        .map(|_| ())
                }
                other => unreachable!("{other}"),
            };
            // The type decides the outcome, never the order: signing needs
            // a composite key, decapsulation needs a KEM key.
            let fits = !matches!(
                (host_answer.key_type.as_str(), first),
                ("composite-signing", "decapsulate") | ("hpke-mlkem1024-p384", "sign")
            );
            assert_eq!(
                result.is_ok(),
                fits,
                "{:?} {first}: {result:?}",
                host_answer.key_type
            );
            if !fits {
                assert!(
                    matches!(result, Err(PlatformError::WrongKeyType { .. })),
                    "{result:?}"
                );
            }
            assert_eq!(
                calls.load(Ordering::Relaxed),
                1,
                "{:?} {first}",
                host_answer.key_type
            );
            let entry = registry.get(&h).unwrap().expect("bound");
            assert_eq!(entry.key, expected);
            assert_eq!(entry.role, KeyRole::Operational);
        }
    }

    /// A host without a recorded key answers its not-found to every entry
    /// point, with no other host call and nothing bound.
    #[tokio::test]
    async fn every_entry_point_reports_a_key_the_host_lacks() {
        let h = KeyHandle::new(42);
        let enc = valid_enc();
        let (registry, _store) =
            seeded(&[(42, KeyType::CompositeSigning, KeyRole::Operational)]).await;
        let missing = |_: String| async { Err::<HostPublicKey, _>(PlatformError::KeyNotFound) };
        assert!(matches!(
            sign_composite(
                &registry,
                &h,
                b"data",
                SignatureContext::Active,
                |_, _, _| async { panic!("no sign call for a key the host lacks") },
                missing
            )
            .await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            decapsulate(
                &registry,
                &h,
                &enc,
                |_, _| async { panic!("no decapsulate call for a key the host lacks") },
                missing
            )
            .await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            public_key(&registry, &h, missing).await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(registry.get(&h).unwrap().is_none());
    }

    /// A resolution whose answer has the wrong length for its stated
    /// type is a custody error and binds nothing, with
    /// no host sign call.
    #[tokio::test]
    async fn a_refused_resolution_binds_nothing() {
        let p = p256(0x81);
        let (_, c) = composite(0x82);
        let h = KeyHandle::new(8);
        for a in [
            answer(KeyType::Ed25519, &p.public_key().to_compressed()),
            answer(KeyType::CompositeSigning, &p.public_key().to_uncompressed()),
            answer(KeyType::CompositeSigning, &c.as_bytes()[..2688]),
            answer(
                KeyType::HpkeMlKem1024P384,
                &p.public_key().to_uncompressed(),
            ),
            answer(KeyType::HpkeMlKem1024P384, &[4u8; 1664]),
        ] {
            let (registry, _store) = seeded(&[(8, a.key_type, KeyRole::Operational)]).await;
            let calls = AtomicUsize::new(0);
            let result = sign_composite(
                &registry,
                &h,
                &[0u8; 32],
                SignatureContext::Active,
                |_, _, _| async { panic!("no sign call after a refused answer") },
                lookup(&a, &calls),
            )
            .await;
            assert!(
                matches!(result, Err(PlatformError::CustodyError(_))),
                "{a:?}"
            );
            assert!(registry.get(&h).unwrap().is_none(), "{a:?}");
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }
    }

    /// Two resolutions of one handle that both asked the host (the
    /// second completes inside the first's host call) both succeed and bind
    /// one entry; a handle already bound resolves to its entry, role kept.
    #[tokio::test]
    async fn concurrent_and_repeated_resolutions_agree() {
        let (_, c) = composite(0x91);
        let a = composite_answer(&c);
        let (registry, _store) =
            seeded(&[(9, KeyType::CompositeSigning, KeyRole::Operational)]).await;
        let h = KeyHandle::new(9);
        let inner_calls = AtomicUsize::new(0);
        let outer = |_: String| {
            let a = a.clone();
            let registry = &registry;
            let inner_calls = &inner_calls;
            async move {
                // Another entry point resolves the same handle while this
                // host call is in flight.
                let (entry, asked) = resolve(registry, &h, &lookup(&a, inner_calls))
                    .await
                    .expect("the inner resolution binds");
                assert!(asked);
                assert_eq!(entry.role, KeyRole::Operational);
                Ok(a)
            }
        };
        let (entry, asked) = resolve(&registry, &h, &outer)
            .await
            .expect("the outer resolution finds the same key bound");
        assert!(asked);
        assert_eq!(entry.key, RegisteredKey::CompositeSigning(c));
        assert_eq!(inner_calls.load(Ordering::Relaxed), 1);

        assert_eq!(cached(&registry), 1);

        // Resolving again asks nothing and writes nothing: the one entry holds
        // the same entry.
        assert_eq!(
            resolve(&registry, &h, &no_lookup).await.unwrap(),
            (entry.clone(), false)
        );
        assert_eq!(cached(&registry), 1);
        assert_eq!(registry.get(&h).unwrap(), Some(entry));
    }

    /// A registered MLKEM1024-P384 key whose host key changes after generation
    /// is a custody error from `public_key`; so is one whose host now states
    /// another type for the same bytes, or another role for the same key.
    #[tokio::test]
    async fn public_key_refuses_a_changed_host_key() {
        let registry = CallbackKeyRegistry::unrecorded();
        let host = std::sync::Mutex::new(kem_answer(&kem(0xB1)));
        let h = generate_operational(
            &registry,
            KeyType::HpkeMlKem1024P384,
            |_, _| async { Ok("11".to_owned()) },
            |_| {
                let a = host.lock().unwrap().clone();
                async move { Ok(a) }
            },
            |_| async { panic!("an accepted key is not destroyed") },
        )
        .await
        .unwrap();
        let current = |_: String| {
            let a = host.lock().unwrap().clone();
            async move { Ok(a) }
        };
        assert_eq!(
            public_key(&registry, &h, current).await.unwrap().as_bytes(),
            kem(0xB1).public_key().as_bytes().as_slice()
        );
        *host.lock().unwrap() = kem_answer(&kem(0xB2));
        assert!(matches!(
            public_key(&registry, &h, current).await,
            Err(PlatformError::CustodyError(_))
        ));
        *host.lock().unwrap() = answer(KeyType::Ed25519, &kem(0xB1).public_key().as_bytes()[..32]);
        assert!(matches!(
            public_key(&registry, &h, current).await,
            Err(PlatformError::CustodyError(_))
        ));
        // The same key, now reported as an identity.
        *host.lock().unwrap() = as_identity(kem_answer(&kem(0xB1)));
        assert!(matches!(
            public_key(&registry, &h, current).await,
            Err(PlatformError::CustodyError(_))
        ));
        // The registration is unchanged.
        assert_eq!(
            registry.get(&h).unwrap().unwrap().key,
            RegisteredKey::HpkeMlKem1024P384(kem(0xB1).public_key())
        );
    }

    /// Runs `derive_pseudonym` from `source` with a host that returns
    /// `point`, counting derive calls.
    async fn derive_from<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
        source: u64,
        epoch: Option<u64>,
        point: Vec<u8>,
        derives: &AtomicUsize,
    ) -> Result<Pseudonym, PlatformError> {
        derive_pseudonym(
            registry,
            &KeyHandle::new(source),
            epoch,
            |_| {
                derives.fetch_add(1, Ordering::Relaxed);
                async move { Ok(point) }
            },
            no_lookup,
        )
        .await
    }

    /// A derive source must be a composite identity key (§9.10.4.A). An
    /// operational composite key (minted by `generate_operational`, or
    /// recorded as operational) is `NotIdentityKey`: its type alone would
    /// pass it. An Ed25519 identity key is `WrongKeyType`. None reaches the
    /// host's derive, and a derive caches nothing.
    #[tokio::test]
    async fn derivation_needs_an_identity_source() {
        let point = p256(0xC1).public_key().to_compressed().to_vec();
        let registry = CallbackKeyRegistry::unrecorded();
        let (_, c) = composite(0xC2);
        live(
            &registry,
            1,
            RegisteredKey::CompositeSigning(c.clone()),
            KeyRole::Identity,
        );
        live(
            &registry,
            2,
            RegisteredKey::CompositeSigning(c),
            KeyRole::Operational,
        );
        live(
            &registry,
            4,
            RegisteredKey::Ed25519(ed(0xC1).verifying_key()),
            KeyRole::Identity,
        );
        let host_derives = AtomicUsize::new(0);
        let operational = derive_from(&registry, 2, Some(0), point.clone(), &host_derives).await;
        assert!(
            matches!(operational, Err(PlatformError::NotIdentityKey)),
            "{operational:?}"
        );
        let ed_identity = derive_from(&registry, 4, Some(0), point.clone(), &host_derives).await;
        assert!(
            matches!(
                ed_identity,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::Ed25519
                })
            ),
            "{ed_identity:?}"
        );
        // A key recorded as operational never derives, and its record
        // refuses it before any host call; so does a key-event record.
        let (recorded, _store) = seeded(&[
            (5, KeyType::CompositeSigning, KeyRole::Operational),
            (6, KeyType::CompositeKeyEvent, KeyRole::Operational),
        ])
        .await;
        let key_event = derive_pseudonym(
            &recorded,
            &KeyHandle::new(6),
            None,
            |_| async { panic!("no derivation from a key-event key") },
            no_lookup,
        )
        .await;
        assert!(
            matches!(key_event, Err(PlatformError::NotIdentityKey)),
            "{key_event:?}"
        );
        let resolved = derive_pseudonym(
            &recorded,
            &KeyHandle::new(5),
            None,
            |_| async { panic!("no derivation from an operational key") },
            no_lookup,
        )
        .await;
        assert!(
            matches!(resolved, Err(PlatformError::NotIdentityKey)),
            "{resolved:?}"
        );
        assert_eq!(host_derives.load(Ordering::Relaxed), 0);

        let before = cached(&registry);
        let derived = derive_from(&registry, 1, Some(0), point.clone(), &host_derives)
            .await
            .expect("an identity source derives");
        assert_eq!(
            derived.public_key().to_compressed().as_slice(),
            point.as_slice()
        );
        assert_eq!(host_derives.load(Ordering::Relaxed), 1);
        assert_eq!(cached(&registry), before, "a pseudonym caches nothing");
    }

    /// The host's derive answer must be a 33-byte compressed P-256 point: an
    /// uncompressed point, a 32-byte (Ed25519-era) value and an off-curve
    /// prefix are each `PseudonymRejected`.
    #[tokio::test]
    async fn a_derive_answer_must_be_a_compressed_point() {
        let registry = CallbackKeyRegistry::unrecorded();
        live(
            &registry,
            1,
            RegisteredKey::CompositeSigning(composite(0xC3).1),
            KeyRole::Identity,
        );
        let key = p256(0xC4).public_key();
        let mut bad_prefix = key.to_compressed().to_vec();
        bad_prefix[0] = 0x05;
        let derives = AtomicUsize::new(0);
        for point in [key.to_uncompressed().to_vec(), vec![2u8; 32], bad_prefix] {
            let result = derive_from(&registry, 1, None, point, &derives).await;
            assert!(
                matches!(result, Err(PlatformError::PseudonymRejected(_))),
                "{result:?}"
            );
        }
    }

    /// An identity the host has destroyed derives nothing: the cache entry
    /// and the custody record are gone once the host confirmed the destroy,
    /// so the handle is key-not-found with no host call of any kind.
    #[tokio::test]
    async fn destroyed_identity_derive_is_key_not_found() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let (registry, store) = seeded(&[]).await;
        let identity = generate_identity(
            &registry,
            |t, r| async move { host.generate_keypair(t, r) },
            |id: String| async move { host.get_public_key(&id) },
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        destroy_key(
            &registry,
            &identity,
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        assert_eq!(registry.get(&identity).unwrap(), None);
        assert_eq!(store.get(identity).await.unwrap(), None);
        let lookups = host.calls("get_public_key");
        let result = derive_pseudonym(
            &registry,
            &identity,
            None,
            |id| async move { host.derive_pseudonym(&id, b"ctx", None) },
            |id: String| async move { host.get_public_key(&id) },
        )
        .await;
        assert!(
            matches!(result, Err(PlatformError::KeyNotFound)),
            "{result:?}"
        );
        assert_eq!(host.calls("derive_pseudonym"), 0);
        assert_eq!(host.calls("get_public_key"), lookups);
    }

    type Log = std::sync::Mutex<Vec<String>>;

    async fn generate_with<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
        key_type: KeyType,
        key_id: &str,
        public_key: Result<HostPublicKey, PlatformError>,
        destroyed: &Log,
    ) -> Result<KeyHandle, PlatformError> {
        let key_id = key_id.to_owned();
        generate_operational(
            registry,
            key_type,
            |_, _| async move { Ok(key_id) },
            |_| async move { public_key },
            |id| async move {
                destroyed.lock().unwrap().push(id);
                Ok(())
            },
        )
        .await
    }

    /// Every generation the adapter refuses destroys the host key it was
    /// handed: a non-numeric or non-canonical id, a malformed public key, a
    /// failing fetch, an answer stating another type or role.
    #[tokio::test]
    async fn refused_generation_destroys_the_host_key() {
        type Case = (KeyType, &'static str, Result<HostPublicKey, PlatformError>);
        let valid = kem(5);
        let (_, c) = composite(5);
        let e = ed(6);
        // A composite key whose P-384 part is no curve point.
        let off_curve = [&c.as_bytes()[..2592], &[0x04u8; 97][..]].concat();
        let cases: Vec<Case> = vec![
            (KeyType::Ed25519, "not-a-number", Ok(ed_answer(&e))),
            (KeyType::HpkeMlKem1024P384, "", Ok(kem_answer(&valid))),
            (KeyType::CompositeSigning, "-1", Ok(composite_answer(&c))),
            (KeyType::HpkeMlKem1024P384, "0x10", Ok(kem_answer(&valid))),
            (KeyType::CompositeSigning, "07", Ok(composite_answer(&c))),
            (
                KeyType::CompositeSigning,
                "11",
                Ok(answer(
                    KeyType::CompositeSigning,
                    valid.public_key().as_bytes(),
                )),
            ),
            (
                KeyType::HpkeMlKem1024P384,
                "12",
                Ok(answer(
                    KeyType::HpkeMlKem1024P384,
                    &valid.public_key().as_bytes()[1..],
                )),
            ),
            (
                KeyType::CompositeSigning,
                "13",
                Ok(answer(KeyType::CompositeSigning, &off_curve)),
            ),
            (
                KeyType::HpkeMlKem1024P384,
                "14",
                Err(PlatformError::CustodyError("host get failed".into())),
            ),
            // The host states another type than the one requested.
            (KeyType::CompositeSigning, "15", Ok(kem_answer(&valid))),
            (KeyType::Ed25519, "16", Ok(composite_answer(&c))),
            (KeyType::HpkeMlKem1024P384, "17", Ok(ed_answer(&e))),
            // The host reports another role than the one requested.
            (KeyType::Ed25519, "18", Ok(as_identity(ed_answer(&e)))),
            (
                KeyType::CompositeSigning,
                "19",
                Ok(as_identity(composite_answer(&c))),
            ),
        ];
        for (key_type, key_id, public_key) in cases {
            let registry = CallbackKeyRegistry::unrecorded();
            let destroyed = Log::default();
            let result = generate_with(&registry, key_type, key_id, public_key, &destroyed).await;
            assert!(
                matches!(result, Err(PlatformError::CustodyError(_))),
                "{key_type:?} {key_id:?}: {result:?}"
            );
            assert_eq!(*destroyed.lock().unwrap(), vec![key_id.to_owned()]);
            assert_eq!(cached(&registry), 0, "{key_id}");
        }
    }

    /// A refused key whose host destroy also fails reports both failures,
    /// and a host that no longer holds the key counts as destroyed.
    #[tokio::test]
    async fn a_refused_generation_reports_a_failed_destroy() {
        let registry = CallbackKeyRegistry::unrecorded();
        let refused = generate_operational(
            &registry,
            KeyType::HpkeMlKem1024P384,
            |_, _| async { Ok("x".to_owned()) },
            |_| async { Ok(kem_answer(&kem(5))) },
            |_| async { Err(PlatformError::CustodyError("host destroy failed".into())) },
        )
        .await;
        let Err(PlatformError::CustodyError(msg)) = refused else {
            panic!("{refused:?}");
        };
        assert!(msg.contains("host destroy failed"), "{msg}");
        let gone = generate_operational(
            &registry,
            KeyType::HpkeMlKem1024P384,
            |_, _| async { Ok("x".to_owned()) },
            |_| async { Ok(kem_answer(&kem(5))) },
            |_| async { Err(PlatformError::KeyNotFound) },
        )
        .await;
        let Err(PlatformError::CustodyError(msg)) = gone else {
            panic!("{gone:?}");
        };
        assert!(!msg.contains("destroy"), "{msg}");
    }

    /// A generation handed an id the cache holds is refused, and the host
    /// key that id names is not destroyed: it is the key this adapter holds.
    /// The non-canonical spelling `"07"` of a cached 7 names no cached key,
    /// so that refused key is destroyed.
    #[tokio::test]
    async fn a_refused_generation_spares_a_cached_id() {
        let (_, valid) = composite(5);
        let e = ed(6);
        let registry = CallbackKeyRegistry::unrecorded();
        let destroyed = Log::default();
        let handle = generate_with(
            &registry,
            KeyType::CompositeSigning,
            "7",
            Ok(composite_answer(&valid)),
            &destroyed,
        )
        .await
        .unwrap();
        assert_eq!(handle.id(), 7);

        let again = generate_with(
            &registry,
            KeyType::Ed25519,
            "7",
            Ok(ed_answer(&e)),
            &destroyed,
        )
        .await;
        assert!(matches!(again, Err(PlatformError::CustodyError(_))));
        assert!(destroyed.lock().unwrap().is_empty(), "the held key is kept");
        assert_eq!(
            registry.get(&handle).unwrap().unwrap().key,
            RegisteredKey::CompositeSigning(valid.clone())
        );

        let padded = generate_with(
            &registry,
            KeyType::Ed25519,
            "07",
            Ok(ed_answer(&e)),
            &destroyed,
        )
        .await;
        assert!(matches!(padded, Err(PlatformError::CustodyError(_))));
        assert_eq!(*destroyed.lock().unwrap(), vec!["07".to_owned()]);
        assert_eq!(
            registry.get(&handle).unwrap().unwrap().key,
            RegisteredKey::CompositeSigning(valid)
        );
    }

    /// `register` refuses an id the cache holds and keeps the cached entry.
    #[test]
    fn register_refuses_a_cached_id() {
        let registry = CallbackKeyRegistry::unrecorded();
        let held = RegisteredKey::CompositeSigning(composite(0x31).1);
        live(&registry, 9, held.clone(), KeyRole::Operational);
        let other = RegisteredEntry {
            key: RegisteredKey::Ed25519(ed(0x32).verifying_key()),
            role: KeyRole::Identity,
        };
        assert!(matches!(
            registry.register(KeyHandle::new(9), other),
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(
            registry.get(&KeyHandle::new(9)).unwrap(),
            Some(RegisteredEntry {
                key: held,
                role: KeyRole::Operational
            })
        );
    }

    /// A destroy the host fails keeps the cache entry, so the handle still
    /// names the key the host still holds; a host destroy that succeeds or
    /// reports key-not-found drops it.
    #[tokio::test]
    async fn a_failed_host_destroy_keeps_the_entry() {
        let registry = CallbackKeyRegistry::unrecorded();
        let h = KeyHandle::new(3);
        let entry = RegisteredEntry {
            key: RegisteredKey::Ed25519(ed(0x33).verifying_key()),
            role: KeyRole::Identity,
        };
        registry.register(h, entry.clone()).unwrap();
        let failed = destroy_key(&registry, &h, |_| async {
            Err(PlatformError::CustodyError("host destroy failed".into()))
        })
        .await;
        assert!(matches!(failed, Err(PlatformError::CustodyError(_))));
        assert_eq!(registry.get(&h).unwrap(), Some(entry.clone()));

        let missing =
            destroy_key(&registry, &h, |_| async { Err(PlatformError::KeyNotFound) }).await;
        assert!(matches!(missing, Err(PlatformError::KeyNotFound)));
        assert_eq!(registry.get(&h).unwrap(), None);

        registry.register(h, entry).unwrap();
        destroy_key(&registry, &h, |_| async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(registry.get(&h).unwrap(), None);
    }

    /// `generate_operational` asks the host for an operational key and
    /// `generate_identity` for a composite identity (role byte `0x01`), and
    /// each caches the requested role.
    #[tokio::test]
    async fn generate_operational_asks_the_host_for_operational() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let registry = CallbackKeyRegistry::unrecorded();
        let asked = std::sync::Mutex::new(Vec::new());
        let asked = &asked;
        let gpk = |id: String| async move { host.get_public_key(&id) };
        let operational = generate_operational(
            &registry,
            KeyType::Ed25519,
            |t, r| {
                asked.lock().unwrap().push((t, r));
                async move { host.generate_keypair(t, r) }
            },
            gpk,
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        let identity = generate_identity(
            &registry,
            |t, r| {
                asked.lock().unwrap().push((t, r));
                async move { host.generate_keypair(t, r) }
            },
            gpk,
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            vec![
                (KeyType::Ed25519, KeyRole::Operational),
                (KeyType::Ed25519, KeyRole::Identity)
            ]
        );
        assert_eq!(
            registry.get(&operational).unwrap().unwrap().role,
            KeyRole::Operational
        );
        assert_eq!(
            registry.get(&identity).unwrap().unwrap().role,
            KeyRole::Identity
        );
    }

    /// The software host through the flows: an identity generates, signs,
    /// derives a pseudonym that is the §9.10.4.A derivation of its seed, and
    /// once destroyed is gone on both sides.
    #[tokio::test]
    async fn fake_host_round_trip() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let registry = CallbackKeyRegistry::unrecorded();
        let gpk = |id: String| async move { host.get_public_key(&id) };
        let identity = generate_identity(
            &registry,
            |t, r| async move { host.generate_keypair(t, r) },
            gpk,
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        let sig = sign(
            &registry,
            &identity,
            b"hello",
            |id, data| async move { host.sign(&id, &data) },
            gpk,
        )
        .await
        .unwrap();
        let public = public_key(&registry, &identity, gpk).await.unwrap();
        let vk = VerifyingKey::from_bytes(&public.as_bytes().try_into().unwrap()).unwrap();
        vk.verify_strict(
            b"hello",
            &ed25519_dalek::Signature::from_bytes(&sig.as_bytes().try_into().unwrap()),
        )
        .unwrap();
        let pseudonym = derive_pseudonym(
            &registry,
            &identity,
            Some(2),
            |id| async move { host.derive_pseudonym(&id, b"ctx", Some(2)) },
            gpk,
        )
        .await
        .unwrap();
        // The seed is recomputed from the handle id and pinned to the key the
        // host reports, so the derivation check below reads the host's key.
        let seed = fake_host::scalar_for(identity.id());
        assert_eq!(
            public_key(&registry, &identity, gpk)
                .await
                .unwrap()
                .as_bytes(),
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .as_bytes()
                .as_slice()
        );
        assert_eq!(
            pseudonym.public_key(),
            &scp_crypto::pseudonym::derive_pseudonym(
                &seed,
                b"ctx",
                scp_crypto::pseudonym::PseudonymVersion::Rotatable { epoch: 2 }
            ),
            "the host's point is the §9.10.4.A derivation"
        );
        assert_eq!(host.calls("derive_rotatable_pseudonym"), 1);
        assert_eq!(host.calls("derive_pseudonym"), 0);

        destroy_key(
            &registry,
            &identity,
            |id| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();
        assert!(matches!(
            host.get_public_key(&identity.id().to_string()),
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            public_key(&registry, &identity, gpk).await,
            Err(PlatformError::KeyNotFound)
        ));
    }

    /// Mints a composite key in `role` on `host` through a first registry
    /// over `store`.
    async fn mint_on(
        host: &fake_host::FakeHost,
        role: KeyRole,
        store: &Arc<dyn CustodyRecordStore>,
    ) -> KeyHandle {
        let first = over(store);
        let gpk = |id: String| async move { host.get_public_key(&id) };
        let destroy = |id: String| async move { host.destroy_key(&id) };
        let mint = |t, r| async move { host.generate_keypair(t, r) };
        match role {
            KeyRole::Identity => generate_identity(&first, mint, gpk, destroy).await,
            KeyRole::Operational => {
                generate_operational(&first, KeyType::CompositeSigning, mint, gpk, destroy).await
            }
        }
        .unwrap()
    }

    /// An identity a host minted in an earlier session resolves as an
    /// identity in a new registry over the same records, and derives a
    /// pseudonym there.
    #[tokio::test]
    async fn an_earlier_sessions_identity_derives_in_a_new_registry() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let store = store_in(9);
        let identity = mint_on(host, KeyRole::Identity, &store).await;

        let registry = over(&store);
        let gpk = |id: String| async move { host.get_public_key(&id) };
        derive_pseudonym(
            &registry,
            &identity,
            None,
            |id| async move { host.derive_pseudonym(&id, b"ctx", None) },
            gpk,
        )
        .await
        .unwrap();
        assert_eq!(
            registry.get(&identity).unwrap().unwrap().role,
            KeyRole::Identity
        );
        assert_eq!(host.calls("derive_pseudonym"), 1);
    }

    /// An operational key a host minted in an earlier session is recorded
    /// as operational, so its derive in a new registry over the same records
    /// is `NotIdentityKey` before any host call.
    #[tokio::test]
    async fn an_earlier_sessions_operational_key_cannot_derive() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let store = store_in(9);
        let operational = mint_on(host, KeyRole::Operational, &store).await;
        let lookups = host.calls("get_public_key");

        let registry = over(&store);
        let result = derive_pseudonym(
            &registry,
            &operational,
            None,
            |id| async move { host.derive_pseudonym(&id, b"ctx", None) },
            |id: String| async move { host.get_public_key(&id) },
        )
        .await;
        assert!(
            matches!(result, Err(PlatformError::NotIdentityKey)),
            "{result:?}"
        );
        assert_eq!(registry.get(&operational).unwrap(), None);
        assert_eq!(host.calls("derive_pseudonym"), 0);
        assert_eq!(host.calls("get_public_key"), lookups);
    }

    /// A record store whose `get` answers `record` and whose writes fail on
    /// request.
    struct FaultyStore {
        record: Option<CustodyRecord>,
        fail_put: bool,
        fail_remove: bool,
    }

    type StoreFuture<'a, T> =
        std::pin::Pin<Box<dyn Future<Output = Result<T, PlatformError>> + Send + 'a>>;

    impl CustodyRecordStore for FaultyStore {
        fn put(&self, _: KeyHandle, _: KeyType, _: KeyRole) -> StoreFuture<'_, ()> {
            let fail = self.fail_put;
            Box::pin(async move {
                if fail {
                    Err(PlatformError::StorageError("record write failed".into()))
                } else {
                    Ok(())
                }
            })
        }

        fn get(&self, _: KeyHandle) -> StoreFuture<'_, Option<CustodyRecord>> {
            let record = self.record;
            Box::pin(async move { Ok(record) })
        }

        fn remove(&self, _: KeyHandle) -> StoreFuture<'_, ()> {
            let fail = self.fail_remove;
            Box::pin(async move {
                if fail {
                    Err(PlatformError::StorageError("record remove failed".into()))
                } else {
                    Ok(())
                }
            })
        }
    }

    fn faulty(store: FaultyStore) -> CallbackKeyRegistry {
        CallbackKeyRegistry::recorded(CustodyRecords::unleased(Arc::new(store)))
    }

    const KEY_EVENT: CustodyRecord = CustodyRecord {
        key_type: KeyType::CompositeKeyEvent,
        role: KeyRole::Operational,
    };

    /// A host-callback custody mints no key-event key: the refusal needs no
    /// registry and asks the host nothing.
    #[tokio::test]
    async fn unrecorded_registry_refuses_key_event_mint() {
        let registry = CallbackKeyRegistry::unrecorded();
        let result = generate_key_event();
        assert!(
            matches!(result, Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))),
            "{result:?}"
        );
        assert_eq!(cached(&registry), 0);
    }

    /// `generate_operational` refuses the key-event type with no host call,
    /// in a recorded registry too: the key-event key's one mint is
    /// `generate_key_event`.
    #[tokio::test]
    async fn generate_operational_refuses_the_key_event_type() {
        let (registry, store) = seeded(&[]).await;
        let result = generate_operational(
            &registry,
            KeyType::CompositeKeyEvent,
            no_host2,
            no_host,
            no_host,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent
                })
            ),
            "{result:?}"
        );
        assert_eq!(cached(&registry), 0);
        assert_eq!(store.get(KeyHandle::new(1)).await.unwrap(), None);
    }

    /// A handle with no record is key-not-found from every entry point with
    /// no host call, in an unrecorded registry and in a recorded one whose
    /// store lacks it: the host never decides that a key exists, or its type
    /// or role.
    #[tokio::test]
    async fn unrecorded_registry_refuses_sign_of_unminted_handle() {
        let (recorded, _store) =
            seeded(&[(41, KeyType::CompositeSigning, KeyRole::Identity)]).await;
        refuses_every_entry_point_for_an_unminted_handle(&CallbackKeyRegistry::unrecorded()).await;
        refuses_every_entry_point_for_an_unminted_handle(&recorded).await;
    }

    async fn refuses_every_entry_point_for_an_unminted_handle<R: RecordSource>(
        registry: &CallbackKeyRegistry<R>,
    ) {
        let change = scp_testing::conformance::key_custody::inception_change().unwrap();
        let probe = CustodyProbe::fresh().unwrap();
        let h = KeyHandle::new(42);
        {
            let signed = sign_composite(
                registry,
                &h,
                &[0u8; 32],
                SignatureContext::Active,
                no_host3,
                no_host,
            )
            .await;
            assert!(
                matches!(signed, Err(PlatformError::KeyNotFound)),
                "{signed:?}"
            );
            let public = public_key(registry, &h, no_host).await;
            assert!(
                matches!(public, Err(PlatformError::KeyNotFound)),
                "{public:?}"
            );
            let opened = decapsulate(registry, &h, &valid_enc(), no_host2, no_host).await;
            assert!(
                matches!(opened, Err(PlatformError::KeyNotFound)),
                "{:?}",
                opened.map(|_| ())
            );
            let derived = derive_pseudonym(registry, &h, None, no_host, no_host).await;
            assert!(
                matches!(derived, Err(PlatformError::KeyNotFound)),
                "{derived:?}"
            );
            let destroyed = destroy_key(registry, &h, no_host).await;
            assert!(
                matches!(destroyed, Err(PlatformError::KeyNotFound)),
                "{destroyed:?}"
            );
            // Stub — see PQ-012: key-event signing is refused before any
            // handle is read, so an unminted handle gets the same refusal.
            let changed = sign_change(&change);
            assert_eq!(
                changed,
                Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
            );
            let probed = sign_probe(&probe);
            assert!(
                matches!(
                    probed,
                    Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
                ),
                "{probed:?}"
            );
            assert_eq!(cached(registry), 0);
        }
    }

    /// A host-callback custody refuses the key-event mint, `sign_change`
    /// and `sign_probe` with the unsupported refusal and no host call, and
    /// writes no record (`17-persistence-and-storage.md` §17.8). A key-event
    /// record that an earlier store holds still refuses raw signing with no
    /// host call, even when the host reports that key as a composite signing
    /// key.
    #[tokio::test]
    async fn key_events_are_refused_without_host_call() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let store = store_in(3);
        let registry = over(&store);
        assert!(matches!(
            generate_key_event(),
            Err(PlatformError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        let change = scp_testing::conformance::key_custody::inception_change().unwrap();
        assert_eq!(
            sign_change(&change),
            Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        );
        assert!(matches!(
            sign_probe(&CustodyProbe::fresh().unwrap()),
            Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
        ));
        assert_eq!(host.calls("generate_keypair"), 0);
        assert_eq!(store.get(KeyHandle::new(1)).await.unwrap(), None);

        let key_id = host
            .generate_keypair(KeyType::CompositeSigning, KeyRole::Operational)
            .unwrap();
        let handle = KeyHandle::new(key_id.parse().unwrap());
        store
            .put(handle, KeyType::CompositeKeyEvent, KeyRole::Operational)
            .await
            .unwrap();
        let gpk = |id: String| async move { host.get_public_key(&id) };
        let (signs, lookups) = (host.calls("sign_composite"), host.calls("get_public_key"));
        let refused = sign_composite(
            &registry,
            &handle,
            &[0x5a; 32],
            SignatureContext::Root,
            |id, data, context| async move { host.sign_composite(&id, &data, &context) },
            gpk,
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            (host.calls("sign_composite"), host.calls("get_public_key")),
            (signs, lookups)
        );
        assert_eq!(cached(&registry), 0);
    }

    /// A key whose record write fails is destroyed on the host and not
    /// cached, so no unrecorded key stays usable or held.
    #[tokio::test]
    async fn a_failed_record_write_destroys_the_minted_key() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        let registry = faulty(FaultyStore {
            record: None,
            fail_put: true,
            fail_remove: false,
        });
        let result = generate_identity(
            &registry,
            |t, r| async move { host.generate_keypair(t, r) },
            |id: String| async move { host.get_public_key(&id) },
            |id| async move { host.destroy_key(&id) },
        )
        .await;
        assert!(
            matches!(result, Err(PlatformError::StorageError(_))),
            "{result:?}"
        );
        assert_eq!(host.calls("destroy_key"), 1);
        assert!(!host.holds("1"));
        assert_eq!(cached(&registry), 0);
    }

    /// A host answer whose type or role differs from the custody record is
    /// refused and binds nothing; an agreeing answer binds in the recorded
    /// role.
    #[tokio::test]
    async fn resolve_refuses_host_answer_disagreeing_with_record() {
        let k = kem(0x95);
        let (_, c) = composite(0x96);
        let (registry, _store) = seeded(&[
            (5, KeyType::CompositeSigning, KeyRole::Operational),
            (6, KeyType::CompositeSigning, KeyRole::Identity),
            (7, KeyType::HpkeMlKem1024P384, KeyRole::Operational),
        ])
        .await;
        for (id, a) in [
            (5, kem_answer(&k)),
            (6, composite_answer(&c)),
            (7, as_identity(kem_answer(&k))),
        ] {
            let calls = AtomicUsize::new(0);
            let h = KeyHandle::new(id);
            let result = public_key(&registry, &h, lookup(&a, &calls)).await;
            assert!(
                matches!(&result, Err(PlatformError::CustodyError(m)) if m.contains("custody record")),
                "{id}: {result:?}"
            );
            assert_eq!(calls.load(Ordering::Relaxed), 1, "{id}");
            assert_eq!(registry.get(&h).unwrap(), None, "{id}");
        }
        let calls = AtomicUsize::new(0);
        let h = KeyHandle::new(6);
        public_key(
            &registry,
            &h,
            lookup(&as_identity(composite_answer(&c)), &calls),
        )
        .await
        .unwrap();
        assert_eq!(registry.get(&h).unwrap().unwrap().role, KeyRole::Identity);
    }

    /// `sign` is the Ed25519 signature: a composite or HPKE key is
    /// `WrongKeyType` with no host sign call, and an Ed25519 key's host answer
    /// that does not verify over the data is refused.
    #[tokio::test]
    async fn ed25519_sign_refuses_other_key_types_and_bad_answers() {
        let (_, c) = composite(0x97);
        let (registry, _store) = seeded(&[
            (5, KeyType::CompositeSigning, KeyRole::Operational),
            (6, KeyType::Ed25519, KeyRole::Identity),
        ])
        .await;
        let calls = AtomicUsize::new(0);
        let refused = sign(
            &registry,
            &KeyHandle::new(5),
            b"data",
            |_, _| async { panic!("no sign call for a composite key") },
            lookup(&composite_answer(&c), &calls),
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::Ed25519,
                    actual: KeyType::CompositeSigning
                })
            ),
            "{refused:?}"
        );
        let key = ed(0x42);
        let answer = HostPublicKey {
            key_type: KeyType::Ed25519,
            public_key: key.verifying_key().to_bytes().to_vec(),
            role: KeyRole::Identity,
        };
        let calls = AtomicUsize::new(0);
        let bad = sign(
            &registry,
            &KeyHandle::new(6),
            b"data",
            |_, data| async move { Ok(ed(0x43).sign(&data).to_bytes().to_vec()) },
            lookup(&answer, &calls),
        )
        .await;
        assert!(
            matches!(bad, Err(PlatformError::CustodyError(_))),
            "{bad:?}"
        );
    }

    /// A key-event record refuses `sign`, `decapsulate` and both derivations
    /// before any host call (spec 09 §9.7.4.2 R10).
    #[tokio::test]
    async fn sign_refuses_key_event_record_without_host_call() {
        let (registry, _store) =
            seeded(&[(5, KeyType::CompositeKeyEvent, KeyRole::Operational)]).await;
        let h = KeyHandle::new(5);
        let signed = sign_composite(
            &registry,
            &h,
            &[0u8; 32],
            SignatureContext::Root,
            no_host3,
            no_host,
        )
        .await;
        assert!(
            matches!(
                signed,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent
                })
            ),
            "{signed:?}"
        );
        let opened = decapsulate(&registry, &h, &valid_enc(), no_host2, no_host).await;
        assert!(
            matches!(
                opened,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::HpkeMlKem1024P384,
                    actual: KeyType::CompositeKeyEvent
                })
            ),
            "{:?}",
            opened.map(|_| ())
        );
        for epoch in [None, Some(3)] {
            let derived = derive_pseudonym(&registry, &h, epoch, no_host, no_host).await;
            assert!(
                matches!(derived, Err(PlatformError::NotIdentityKey)),
                "{derived:?}"
            );
        }
        assert_eq!(cached(&registry), 0);
    }

    /// Every record, a composite signing key, an identity and an HPKE key
    /// included, gets the key-event refusal with no host call: a
    /// host-callback custody signs no change or probe.
    #[tokio::test]
    async fn key_event_signing_refuses_other_records_without_host_call() {
        let (registry, _store) = seeded(&[
            (5, KeyType::CompositeSigning, KeyRole::Operational),
            (6, KeyType::CompositeSigning, KeyRole::Identity),
            (7, KeyType::HpkeMlKem1024P384, KeyRole::Operational),
        ])
        .await;
        let change = scp_testing::conformance::key_custody::inception_change().unwrap();
        let probe = CustodyProbe::fresh().unwrap();
        for id in [5, 6, 7] {
            let changed = sign_change(&change);
            assert_eq!(
                changed,
                Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL)),
                "{id}"
            );
            let probed = sign_probe(&probe);
            assert!(
                matches!(
                    probed,
                    Err(KeyEventSignError::Unsupported(KEY_EVENT_REFUSAL))
                ),
                "{id}: {probed:?}"
            );
        }
        assert_eq!(cached(&registry), 0);
    }

    /// Two providers that hand out the same key id keep separate records
    /// in one storage: destroying one provider's key leaves the other's
    /// record.
    #[tokio::test]
    async fn providers_with_one_key_id_keep_separate_records() {
        let storage = Arc::new(scp_platform::in_memory::InMemoryStorage::new());
        let table = CustodyNamespaces::new();
        let a = CallbackKeyRegistry::recorded(
            CustodyRecords::create(&table, Arc::clone(&storage)).unwrap(),
        );
        let b = CallbackKeyRegistry::recorded(
            CustodyRecords::create(&table, Arc::clone(&storage)).unwrap(),
        );
        let h = KeyHandle::new(5);
        a.store()
            .unwrap()
            .put(h, KeyType::CompositeKeyEvent, KeyRole::Operational)
            .await
            .unwrap();
        b.store()
            .unwrap()
            .put(h, KeyType::CompositeSigning, KeyRole::Identity)
            .await
            .unwrap();
        destroy_key(&b, &h, |_| async { Ok(()) }).await.unwrap();
        assert_eq!(record_of(&b, &h).await.unwrap(), None);
        assert_eq!(record_of(&a, &h).await.unwrap(), Some(KEY_EVENT));
    }

    /// A destroy the host reports as key-not-found drops the record, as a
    /// confirmed destroy does; a failed host destroy keeps it; a recorded
    /// key that is gone is key-not-found with no host call.
    #[tokio::test]
    async fn host_absent_destroy_drops_the_record() {
        let (registry, store) = seeded(&[
            (5, KeyType::Ed25519, KeyRole::Operational),
            (6, KeyType::CompositeKeyEvent, KeyRole::Operational),
            (7, KeyType::Ed25519, KeyRole::Operational),
        ])
        .await;
        let failed = destroy_key(&registry, &KeyHandle::new(5), |_| async {
            Err(PlatformError::CustodyError("host destroy failed".into()))
        })
        .await;
        assert!(matches!(failed, Err(PlatformError::CustodyError(_))));
        assert!(store.get(KeyHandle::new(5)).await.unwrap().is_some());

        let absent = destroy_key(&registry, &KeyHandle::new(5), |_| async {
            Err(PlatformError::KeyNotFound)
        })
        .await;
        assert!(matches!(absent, Err(PlatformError::KeyNotFound)));
        assert_eq!(store.get(KeyHandle::new(5)).await.unwrap(), None);

        destroy_key(&registry, &KeyHandle::new(6), |_| async { Ok(()) })
            .await
            .unwrap();
        assert_eq!(store.get(KeyHandle::new(6)).await.unwrap(), None);
        let again = destroy_key(&registry, &KeyHandle::new(6), no_host).await;
        assert!(matches!(again, Err(PlatformError::KeyNotFound)));
        assert!(store.get(KeyHandle::new(7)).await.unwrap().is_some());
    }

    /// A record the store fails to remove after the host's destroy is
    /// reported, whether the host confirmed the destroy or reported the key
    /// absent.
    #[tokio::test]
    async fn a_failed_record_removal_is_reported() {
        for host_answer in [Ok(()), Err(PlatformError::KeyNotFound)] {
            let registry = faulty(FaultyStore {
                record: Some(KEY_EVENT),
                fail_put: false,
                fail_remove: true,
            });
            let result = destroy_key(
                &registry,
                &KeyHandle::new(5),
                |_| async move { host_answer },
            )
            .await;
            assert!(
                matches!(&result, Err(PlatformError::CustodyError(m)) if m.contains("not removed")),
                "{result:?}"
            );
        }
    }

    /// One instance's table refuses a second live adapter for one namespace
    /// while the first lives, and opens it again, over the same records, once
    /// the first drops.
    #[tokio::test]
    async fn a_second_live_adapter_for_one_namespace_is_refused() {
        let storage = Arc::new(scp_platform::in_memory::InMemoryStorage::new());
        let table = CustodyNamespaces::new();
        let h = KeyHandle::new(3);
        let first = CallbackKeyRegistry::recorded(
            CustodyRecords::create(&table, Arc::clone(&storage)).expect("the first open"),
        );
        let namespace = first.records.namespace();
        first
            .store()
            .unwrap()
            .put(h, KeyType::CompositeKeyEvent, KeyRole::Operational)
            .await
            .unwrap();

        let second = CustodyRecords::open(
            &table.clone(),
            Arc::clone(&storage),
            CustodyNamespace::from_bytes(namespace),
        );
        assert!(
            matches!(second, Err(CustodyLoadError::NamespaceLive)),
            "{second:?}"
        );
        assert!(matches!(
            PlatformError::from(CustodyLoadError::NamespaceLive),
            PlatformError::CustodyError(_)
        ));

        drop(first);
        let third = CallbackKeyRegistry::recorded(
            CustodyRecords::open(
                &table,
                Arc::clone(&storage),
                CustodyNamespace::from_bytes(namespace),
            )
            .expect("the namespace is free again"),
        );
        assert_eq!(record_of(&third, &h).await.unwrap(), Some(KEY_EVENT));
    }

    /// A reopen closes the fixture's adapter only when no call holds it; a
    /// held adapter stays in the slot, and the namespace it holds stays
    /// live until the holder drops, after which the close succeeds and the
    /// namespace opens again. An empty slot is `Closed`.
    #[tokio::test]
    async fn close_for_reopen_waits_for_the_last_holder() {
        let storage = Arc::new(scp_platform::in_memory::InMemoryStorage::new());
        let (table, records) = CustodyRecords::open_alone(Arc::clone(&storage), [0x7e; 16]);
        let mut slot = Some(Arc::new(CallbackKeyRegistry::recorded(records)));
        let in_flight = slot.as_ref().map(Arc::clone);

        assert_eq!(close_for_reopen(&mut slot), Err(ReopenRefusal::InFlight));
        assert!(slot.is_some(), "a refused close leaves the adapter open");
        assert!(matches!(
            CustodyRecords::reopen(&table, Arc::clone(&storage), [0x7e; 16]),
            Err(CustodyLoadError::NamespaceLive)
        ));

        drop(in_flight);
        assert_eq!(close_for_reopen(&mut slot), Ok(()));
        assert!(slot.is_none());
        CustodyRecords::reopen(&table, Arc::clone(&storage), [0x7e; 16])
            .expect("the namespace is free once the adapter dropped");
        assert_eq!(close_for_reopen(&mut slot), Err(ReopenRefusal::Closed));
        assert!(ReopenRefusal::InFlight.to_string().contains("in flight"));
    }

    /// A composite testing seed signs the whole preimage under the context
    /// it is given, and the signature verifies there and nowhere else; it
    /// refuses the recovery context. A recovery seed signs under the
    /// recovery context alone. An unknown kind or context string is refused,
    /// and the `Debug` form names the kind only.
    #[cfg(feature = "testing")]
    #[test]
    fn testing_key_event_seeds_sign_under_their_context() {
        let preimage = b"a whole key-event preimage";
        let composite = TestingKeyEventSeed::generate("composite").unwrap();
        assert_eq!(composite.kind(), TestingKeyEventKind::Composite);
        assert_eq!(
            composite.public_key().len(),
            scp_crypto::composite::PUBLIC_KEY_LEN
        );
        let field = composite.sign(preimage, "SCP-ROOT-SIGNATURE-V1").unwrap();
        let field = ScpSignature::decode(&field).unwrap();
        let key = CompositePublicKey::from_bytes(composite.public_key()).unwrap();
        scp_crypto::composite::verify(&key, preimage, SignatureContext::Root, field.signature())
            .unwrap();
        assert!(
            scp_crypto::composite::verify(
                &key,
                preimage,
                SignatureContext::Active,
                field.signature()
            )
            .is_err()
        );
        assert!(matches!(
            composite.sign(preimage, "SCP-RECOVERY-SIGNATURE-V1"),
            Err(PlatformError::CustodyError(_))
        ));

        let recovery = TestingKeyEventSeed::generate("recovery").unwrap();
        assert_eq!(recovery.kind().as_str(), "recovery");
        let public =
            scp_crypto::slh_dsa::SlhDsaPublicKey::from_bytes(recovery.public_key()).unwrap();
        let signature = recovery
            .sign(
                preimage,
                signature_context_name(SignatureContext::Recovery).as_str(),
            )
            .unwrap();
        assert_eq!(signature.len(), scp_crypto::slh_dsa::SIGNATURE_LEN);
        scp_crypto::slh_dsa::verify(&public, preimage, SignatureContext::Recovery, &signature)
            .unwrap();
        assert!(matches!(
            recovery.sign(preimage, "SCP-ROOT-SIGNATURE-V1"),
            Err(PlatformError::CustodyError(_))
        ));

        assert!(matches!(
            TestingKeyEventSeed::generate("p256"),
            Err(PlatformError::CustodyError(_))
        ));
        assert!(matches!(
            composite.sign(preimage, "SCP-NOT-A-CONTEXT"),
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(
            format!("{composite:?}"),
            "TestingKeyEventSeed { kind: Composite, .. }"
        );
    }

    /// The fake host meets the host contract's key-id rule, and the check
    /// fails a host that hands out a destroyed key's id again.
    #[tokio::test]
    async fn fake_host_never_reuses_key_ids() {
        let host = fake_host::FakeHost::default();
        let host = &host;
        check_host_never_reuses_key_ids(
            3,
            |t, r| async move { host.generate_keypair(t, r) },
            |id: String| async move { host.destroy_key(&id) },
        )
        .await
        .unwrap();

        let next = std::sync::Mutex::new(0u64);
        let recycling = check_host_never_reuses_key_ids(
            2,
            |_, _| {
                let id = {
                    let mut n = next.lock().unwrap();
                    *n = (*n % 3) + 1;
                    *n
                };
                async move { Ok(id.to_string()) }
            },
            |_: String| async { Ok(()) },
        )
        .await;
        assert!(
            recycling.as_ref().is_err_and(|e| e.contains("again")),
            "{recycling:?}"
        );
    }
}
