//! A running context's sealed store (`05-contexts.md` §5.16.2 items 8 and 9).
//!
//! One SQLite file, opened with no key statement, holds two tables:
//!
//! ```text
//! wraps(state_key_seq PRIMARY KEY, enc (65), ct (48))
//! objects(state_key_seq, object_kind, object_id (32), nonce (12), ciphertext,
//!         PRIMARY KEY(state_key_seq, object_kind, object_id))
//! ```
//!
//! A random 32-byte storage key derives every key the store uses, each by
//! HKDF-Expand alone, which RFC 5869 §3.3 allows because the storage key is
//! already uniformly random and 32 bytes long. For L = 32, HKDF-Expand is one
//! HMAC-SHA-256 over `info ‖ 0x01`:
//!
//! ```text
//! object_key = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-V1:" ‖ BE8(object_kind) ‖ object_id, 32)
//! id_key     = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-ID-V1", 32)
//! object_id  = HMAC-SHA-256(id_key, name)
//! ```
//!
//! Each row is AES-256-GCM under its `object_key`, with a fresh random nonce
//! and `aad = genesis_hash ‖ BE64(state_key_seq) ‖ BE8(object_kind) ‖
//! object_id`. A row's plaintext is `BE16(len(name)) ‖ name ‖ value`, so the
//! disk holds no name. The storage key reaches the disk only as a wrap that
//! this crate stores and never opens: a [`WrapOpener`] opens it through the
//! host custody that holds the host wrapping key.
//!
//! The meta object, kind `0x00`, under the id of the fixed name `"meta"`,
//! holds `BE64(count)`: the number of AES-256-GCM seals under the current
//! storage key, its own seals included. Every write transaction rewrites it.
//! A write that would make the count reach 2^32 is refused, so fewer than 2^32
//! writes go to any one `object_key`, whether or not a name is deleted and
//! written again.
//!
//! Rotation re-seals every row under the next storage key and inserts that
//! key's wrap in one transaction, deletes every row and the wrap of the old
//! key in a second, and then truncates the write-ahead log. [`open`] opens
//! only the highest wrap and deletes nothing until that wrap and every row
//! under it open.
//!
//! What a reader of the file without the host wrapping key learns: the
//! number of rows of each kind, their sizes, and when they change.
//!
//! [`open`]: ContextSealedStorage::open

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac_zeroize::Mac;
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::{Zeroize, Zeroizing};

/// HMAC-SHA-256 whose inner and outer hash states and block buffer wipe on
/// drop (`hmac` 0.13 and `sha2` 0.11 with their `zeroize` features).
type HmacSha256 = hmac_zeroize::Hmac<sha2_zeroize::Sha256>;

/// The `info` prefix of an object key (`09-security-model.md` §9.18.3).
const OBJECT_KEY_INFO_PREFIX: &[u8; 21] = b"SCP-CONTEXT-STORE-V1:";

/// The `info` of the id key (`09-security-model.md` §9.18.3).
const ID_KEY_INFO: &[u8; 23] = b"SCP-CONTEXT-STORE-ID-V1";

/// The object kind of the meta object, which no caller writes.
const META_KIND: u8 = 0x00;

/// The name whose `object_id` the meta object takes.
const META_NAME: &[u8] = b"meta";

/// The highest seal count the store allows under one storage key: a write
/// that would make the count reach 2^32 is refused.
pub const WRITE_BOUND: u64 = (1 << 32) - 1;

/// Length of a storage key wrap's `enc`, bytes.
pub const WRAP_ENC_LEN: usize = 65;

/// Length of a storage key wrap's `ct`, bytes.
pub const WRAP_CT_LEN: usize = 48;

/// AES-256-GCM nonce length, bytes.
const NONCE_LEN: usize = 12;

// Every HMAC state this module creates is keyed by a storage key or a key it
// derives. With the `zeroize` features of `hmac` 0.13 and `sha2` 0.11, each
// part of `Hmac<Sha256>` wipes on drop: the inner and outer SHA-256 cores, the
// block buffer, and the finalized output. `hmac` 0.13 marks none of those as a
// `ZeroizeOnDrop` on `Hmac` itself, so these assertions name each part; a
// dependency change that drops a wipe fails to compile here.
const _: () = {
    const fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wipes_on_drop::<<sha2_zeroize::Sha256 as hmac_zeroize::EagerHash>::Core>();
    wipes_on_drop::<
        hmac_zeroize::digest::block_api::Buffer<
            hmac_zeroize::block_api::HmacCore<sha2_zeroize::Sha256>,
        >,
    >();
    wipes_on_drop::<hmac_zeroize::digest::CtOutput<HmacSha256>>();
};

/// A running context's 32-byte storage key.
///
/// It implements no `Clone`, `Copy` or `Serialize`, its `Debug` prints
/// `StorageKey(..)`, and its bytes are wiped when it drops.
///
/// ```compile_fail,E0599
/// use scp_platform::context_store::StorageKey;
/// let key = StorageKey::from_bytes(zeroize::Zeroizing::new([7u8; 32]));
/// let copy = key.clone();
/// ```
///
/// Moving it compiles:
///
/// ```
/// use scp_platform::context_store::StorageKey;
/// let key = StorageKey::from_bytes(zeroize::Zeroizing::new([7u8; 32]));
/// let moved = key;
/// assert_eq!(format!("{moved:?}"), "StorageKey(..)");
/// ```
pub struct StorageKey(Zeroizing<[u8; 32]>);

impl StorageKey {
    /// A storage key holding `bytes`: 32 bytes from the operating system's
    /// random source for a new key, or the plaintext of an opened wrap.
    #[must_use]
    pub const fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// The key bytes, for the wrap seal and the key derivations.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageKey(..)")
    }
}

/// A storage key wrap as the store keeps it: the HPKE `enc` and `ct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredWrap {
    /// The HPKE `enc`, a 65-byte uncompressed P-256 point.
    pub enc: [u8; WRAP_ENC_LEN],
    /// The sealed storage key and its tag.
    pub ct: [u8; WRAP_CT_LEN],
}

/// The kind of a stored object, its one-byte `object_kind`.
///
/// `0x00` is the meta object, which only the store writes; `0x05` and `0x06`
/// are unassigned. A row whose kind byte is none of these is refused at open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    /// The `OpenMLS` group state.
    MlsState = 0x01,
    /// Chain entries and chain items.
    Chain = 0x02,
    /// Event-log leaves and the log's tree.
    EventLog = 0x03,
    /// The running context's state snapshot.
    Snapshot = 0x04,
    /// The join-time key (`05-contexts.md` §5.16.7).
    JoinKey = 0x07,
    /// Host state: the address-record sequence and a pending rotation.
    HostState = 0x08,
    /// Submissions the running context holds.
    HeldSubmissions = 0x09,
    /// Members' block-list records (`05-contexts.md` §5.16.2 item 12).
    BlockLists = 0x0A,
}

impl ObjectKind {
    /// The `object_kind` byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The kind whose byte is `byte`, or `None` for the meta kind and every
    /// unassigned byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::MlsState),
            0x02 => Some(Self::Chain),
            0x03 => Some(Self::EventLog),
            0x04 => Some(Self::Snapshot),
            0x07 => Some(Self::JoinKey),
            0x08 => Some(Self::HostState),
            0x09 => Some(Self::HeldSubmissions),
            0x0A => Some(Self::BlockLists),
            _ => None,
        }
    }
}

/// Opens a storage key wrap through the host custody that holds the host
/// wrapping key (`05-contexts.md` §5.16.2 item 8).
///
/// [`ContextSealedStorage::open`] calls it once, on the wrap of the highest
/// `state_key_seq`.
pub trait WrapOpener {
    /// Why the wrap did not open.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Opens `wrap`, the wrap of `state_key_seq`, and returns its storage
    /// key.
    ///
    /// # Errors
    ///
    /// Any reason the wrap does not open: a custody refusal or timeout, or an
    /// AEAD failure.
    fn open_wrap(
        &self,
        state_key_seq: u64,
        wrap: &StoredWrap,
    ) -> impl Future<Output = Result<StorageKey, Self::Error>> + Send;
}

/// Where to create a store and what to seal it under.
#[derive(Debug)]
pub struct CreateStoreConfig<'a> {
    /// The store file.
    pub path: &'a Path,
    /// The context's genesis hash, bound into every row's `aad`.
    pub genesis_hash: [u8; 32],
    /// The storage key of `state_key_seq` 0.
    pub storage_key: StorageKey,
    /// `storage_key`'s wrap, already opened through custody by its caller.
    pub wrap: StoredWrap,
}

/// Which store to open.
#[derive(Clone, Copy, Debug)]
pub struct OpenStoreConfig<'a> {
    /// The store file.
    pub path: &'a Path,
    /// The context's genesis hash, bound into every row's `aad`.
    pub genesis_hash: [u8; 32],
}

/// The next storage key and its wrap, for [`ContextSealedStorage::rotate`].
#[derive(Debug)]
pub struct RotationInput {
    /// The next storage key, 32 bytes from the operating system's random
    /// source.
    pub new_key: StorageKey,
    /// The store's current `state_key_seq` plus one.
    pub new_seq: u64,
    /// `new_key`'s wrap to the host wrapping key, already opened through
    /// custody by its caller.
    pub new_wrap: StoredWrap,
}

/// Proof that a rotation re-sealed the store under a new storage key.
///
/// It carries no key bytes, and only [`ContextSealedStorage::rotate`]
/// constructs one, so a caller that writes a new context leaf's private keys
/// after a rotation can require it (`05-contexts.md` §5.16.2 item 9).
///
/// ```compile_fail,E0451
/// let fresh = scp_platform::context_store::FreshStorageKey { state_key_seq: 1 };
/// ```
///
/// The value a rotation returns compiles:
///
/// ```no_run
/// # use scp_platform::context_store::{ContextSealedStorage, FreshStorageKey, RotationInput};
/// # fn f(store: &mut ContextSealedStorage, input: RotationInput) -> Result<(), Box<dyn std::error::Error>> {
/// let fresh: FreshStorageKey = store.rotate(input)?;
/// assert_eq!(fresh.state_key_seq(), store.state_key_seq());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct FreshStorageKey {
    state_key_seq: u64,
}

impl FreshStorageKey {
    /// The `state_key_seq` the rotation moved to.
    #[must_use]
    pub const fn state_key_seq(&self) -> u64 {
        self.state_key_seq
    }
}

/// Why the store refused an operation.
///
/// No variant carries a key or a decrypted value; a variant names a row only
/// by its `state_key_seq`, `object_kind` and `object_id`, which the file
/// already shows.
#[derive(Debug, thiserror::Error)]
pub enum ContextStoreError {
    /// The file did not open as an `SQLCipher` connection with memory
    /// security on.
    #[error("context store did not open: {0}")]
    Connection(#[source] scp_sqlite_pools::PoolsError),

    /// An `SQLite` statement failed.
    #[error("context store {operation} failed: {source}")]
    Sqlite {
        /// What the store was doing.
        operation: &'static str,
        /// The `SQLite` error.
        #[source]
        source: rusqlite::Error,
    },

    /// [`ContextSealedStorage::open`] found no wrap.
    #[error("context store holds no storage key wrap")]
    NoStorageKeyWrap,

    /// [`ContextSealedStorage::create`] found a wrap already stored.
    #[error("context store already holds the wrap of state_key_seq {state_key_seq}")]
    StoreExists {
        /// The highest stored `state_key_seq`.
        state_key_seq: u64,
    },

    /// The wrap of the highest `state_key_seq` did not open. The store
    /// deleted nothing and tried no lower `state_key_seq`.
    #[error("storage key wrap of state_key_seq {state_key_seq} did not open: {source}")]
    WrapOpenFailed {
        /// The highest stored `state_key_seq`.
        state_key_seq: u64,
        /// The opener's reason.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A row did not open under its object key.
    #[error(
        "object of kind {object_kind:#04x} id {} under state_key_seq {state_key_seq} did not open",
        hex::encode(object_id)
    )]
    ObjectOpenFailed {
        /// The row's `state_key_seq`.
        state_key_seq: u64,
        /// The row's `object_kind`.
        object_kind: u8,
        /// The row's `object_id`.
        object_id: [u8; 32],
    },

    /// A row opened, but its name's keyed id is not the row's `object_id`.
    #[error(
        "object of kind {object_kind:#04x} id {} under state_key_seq {state_key_seq} holds a name of another id",
        hex::encode(object_id)
    )]
    ObjectIdMismatch {
        /// The row's `state_key_seq`.
        state_key_seq: u64,
        /// The row's `object_kind`.
        object_kind: u8,
        /// The row's `object_id`.
        object_id: [u8; 32],
    },

    /// A row's column has the wrong length, or its opened plaintext does not
    /// parse.
    #[error(
        "object of kind {object_kind:#04x} under state_key_seq {state_key_seq} is malformed: {detail}"
    )]
    MalformedObject {
        /// The row's `state_key_seq`.
        state_key_seq: u64,
        /// The row's `object_kind`.
        object_kind: u8,
        /// Which column or field is malformed.
        detail: &'static str,
    },

    /// A row carries an `object_kind` the store does not assign.
    #[error(
        "object of kind {object_kind:#04x} under state_key_seq {state_key_seq} has no registered kind"
    )]
    UnregisteredObjectKind {
        /// The row's `state_key_seq`.
        state_key_seq: u64,
        /// The unassigned kind byte.
        object_kind: u8,
    },

    /// The current `state_key_seq` holds no meta object.
    #[error("state_key_seq {state_key_seq} holds no meta object")]
    MetaMissing {
        /// The `state_key_seq` opened.
        state_key_seq: u64,
    },

    /// A name is longer than 65,535 bytes.
    #[error("object name of {len} bytes exceeds 65535")]
    NameTooLong {
        /// The name's length.
        len: usize,
    },

    /// The write would make the seal count under the current storage key
    /// reach 2^32; the running context rotates its storage key.
    #[error("state_key_seq {state_key_seq} reached its write bound")]
    WriteBoundReached {
        /// The current `state_key_seq`.
        state_key_seq: u64,
    },

    /// [`ContextSealedStorage::rotate`] got a `new_seq` other than the
    /// current `state_key_seq` plus one.
    #[error("rotation to state_key_seq {given} refused: current is {current}")]
    RotationSeqNotNext {
        /// The current `state_key_seq`.
        current: u64,
        /// The `new_seq` given.
        given: u64,
    },

    /// AES-256-GCM refused to seal (unreachable with a 32-byte key and a
    /// 12-byte nonce).
    #[error("object of kind {object_kind:#04x} under state_key_seq {state_key_seq} was not sealed")]
    SealFailed {
        /// The `state_key_seq` being written.
        state_key_seq: u64,
        /// The kind being written.
        object_kind: u8,
    },
}

/// Maps an `SQLite` error to [`ContextStoreError::Sqlite`].
fn sql(operation: &'static str) -> impl Fn(rusqlite::Error) -> ContextStoreError {
    move |source| ContextStoreError::Sqlite { operation, source }
}

/// One HMAC-SHA-256 under `key` over the concatenation of `parts`.
fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    // RFC 2104 pads a key shorter than SHA-256's 64-byte block with zeros, so
    // the 64-byte key `key ‖ 0^32` gives the HMAC of `key`, and `KeyInit::new`
    // on a block-sized key cannot fail. The tests check the result against
    // HMAC-SHA-256 of the 32-byte key computed outside this crate.
    let mut block_key = hmac_zeroize::digest::Key::<HmacSha256>::default();
    block_key[..32].copy_from_slice(key);
    let mut mac = <HmacSha256 as hmac_zeroize::KeyInit>::new(&block_key);
    block_key.as_mut_slice().zeroize();
    for part in parts {
        mac.update(part);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// The keys one storage key derives that the store keeps beside it.
struct Keys {
    storage_key: StorageKey,
    id_key: Zeroizing<[u8; 32]>,
}

impl Keys {
    fn new(storage_key: StorageKey) -> Self {
        let id_key = ContextSealedStorage::id_key(&storage_key);
        Self {
            storage_key,
            id_key,
        }
    }
}

/// A row sealed for writing.
struct SealedRow {
    object_id: [u8; 32],
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// A row as `SQLite` returns it.
struct RawRow {
    object_kind: u8,
    object_id: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// A running context's sealed store (module documentation above).
///
/// Every write takes `&mut self`, so no write runs under the old storage key
/// while a rotation runs.
pub struct ContextSealedStorage {
    conn: Connection,
    genesis_hash: [u8; 32],
    state_key_seq: u64,
    keys: Keys,
    write_count: u64,
    /// Every stored object's id, by kind and name.
    index: BTreeMap<(ObjectKind, String), [u8; 32]>,
}

impl std::fmt::Debug for ContextSealedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSealedStorage")
            .field("state_key_seq", &self.state_key_seq)
            .field("objects", &self.index.len())
            .finish_non_exhaustive()
    }
}

impl ContextSealedStorage {
    /// `object_key = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-V1:" ‖
    /// BE8(object_kind) ‖ object_id, 32)`, computed as
    /// `HMAC-SHA-256(storage_key, info ‖ 0x01)`.
    fn object_key(
        storage_key: &StorageKey,
        object_kind: u8,
        object_id: &[u8; 32],
    ) -> Zeroizing<[u8; 32]> {
        hmac_sha256(
            storage_key.as_bytes(),
            &[OBJECT_KEY_INFO_PREFIX, &[object_kind], object_id, &[0x01]],
        )
    }

    /// `id_key = HKDF-Expand(storage_key, "SCP-CONTEXT-STORE-ID-V1", 32)`,
    /// computed as `HMAC-SHA-256(storage_key, info ‖ 0x01)`.
    fn id_key(storage_key: &StorageKey) -> Zeroizing<[u8; 32]> {
        hmac_sha256(storage_key.as_bytes(), &[ID_KEY_INFO, &[0x01]])
    }

    /// `object_id = HMAC-SHA-256(id_key, name)`.
    fn object_id(id_key: &[u8; 32], name: &[u8]) -> [u8; 32] {
        *hmac_sha256(id_key, &[name])
    }

    /// `genesis_hash ‖ BE64(state_key_seq) ‖ BE8(object_kind) ‖ object_id`.
    fn aad(&self, state_key_seq: u64, object_kind: u8, object_id: &[u8; 32]) -> [u8; 73] {
        let mut aad = [0u8; 73];
        aad[..32].copy_from_slice(&self.genesis_hash);
        aad[32..40].copy_from_slice(&state_key_seq.to_be_bytes());
        aad[40] = object_kind;
        aad[41..].copy_from_slice(object_id);
        aad
    }

    /// Seals `plaintext` under `storage_key`'s object key for
    /// `(object_kind, object_id)` with a fresh random nonce.
    fn seal(
        &self,
        storage_key: &StorageKey,
        state_key_seq: u64,
        object_kind: u8,
        object_id: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<SealedRow, ContextStoreError> {
        let key = Self::object_key(storage_key, object_kind, object_id);
        let cipher =
            Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| ContextStoreError::SealFailed {
                state_key_seq,
                object_kind,
            })?;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let aad = self.aad(state_key_seq, object_kind, object_id);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ContextStoreError::SealFailed {
                state_key_seq,
                object_kind,
            })?;
        Ok(SealedRow {
            object_id: *object_id,
            nonce,
            ciphertext,
        })
    }

    /// Opens `row`, stored under `state_key_seq`, with `storage_key`.
    fn open_row(
        &self,
        storage_key: &StorageKey,
        state_key_seq: u64,
        row: &RawRow,
    ) -> Result<([u8; 32], Zeroizing<Vec<u8>>), ContextStoreError> {
        let malformed = |detail| ContextStoreError::MalformedObject {
            state_key_seq,
            object_kind: row.object_kind,
            detail,
        };
        let object_id: [u8; 32] = row
            .object_id
            .as_slice()
            .try_into()
            .map_err(|_| malformed("object_id is not 32 bytes"))?;
        let nonce: [u8; NONCE_LEN] = row
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| malformed("nonce is not 12 bytes"))?;
        let failed = || ContextStoreError::ObjectOpenFailed {
            state_key_seq,
            object_kind: row.object_kind,
            object_id,
        };
        let key = Self::object_key(storage_key, row.object_kind, &object_id);
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| failed())?;
        let aad = self.aad(state_key_seq, row.object_kind, &object_id);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &row.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| failed())?;
        Ok((object_id, Zeroizing::new(plaintext)))
    }

    /// Splits an object's plaintext `BE16(len(name)) ‖ name ‖ value`.
    fn split_object(
        state_key_seq: u64,
        object_kind: u8,
        plaintext: &[u8],
    ) -> Result<(&[u8], &[u8]), ContextStoreError> {
        let malformed = ContextStoreError::MalformedObject {
            state_key_seq,
            object_kind,
            detail: "plaintext is shorter than its name length",
        };
        let (len, rest) = plaintext.split_first_chunk::<2>().ok_or(malformed)?;
        let len = usize::from(u16::from_be_bytes(*len));
        if rest.len() < len {
            return Err(ContextStoreError::MalformedObject {
                state_key_seq,
                object_kind,
                detail: "plaintext is shorter than its name length",
            });
        }
        Ok(rest.split_at(len))
    }

    /// `BE16(len(name)) ‖ name ‖ value`.
    fn object_plaintext(name: &str, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, ContextStoreError> {
        let len = u16::try_from(name.len())
            .map_err(|_| ContextStoreError::NameTooLong { len: name.len() })?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(2 + name.len() + value.len()));
        plaintext.extend_from_slice(&len.to_be_bytes());
        plaintext.extend_from_slice(name.as_bytes());
        plaintext.extend_from_slice(value);
        Ok(plaintext)
    }

    /// Opens `path` as an unkeyed `SQLCipher` connection with memory security
    /// on, `secure_delete` on and the write-ahead log, and creates the two
    /// tables when they are absent.
    fn connect(path: &Path) -> Result<Connection, ContextStoreError> {
        let conn = scp_sqlite_pools::open(path).map_err(ContextStoreError::Connection)?;
        // Memory security is set and read back before any statement reads a
        // page (spec 17 §17.6), as every SQLCipher connection in this crate
        // does; this connection runs no key statement.
        conn.execute_batch("PRAGMA cipher_memory_security = ON;")
            .map_err(sql("memory security pragma"))?;
        scp_sqlite_pools::require_memory_security(&conn).map_err(ContextStoreError::Connection)?;
        // `secure_delete` overwrites deleted cells and freed pages with zeros,
        // so a deleted wrap or row leaves no bytes in the database file.
        conn.execute_batch("PRAGMA secure_delete = ON;")
            .map_err(sql("secure_delete pragma"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(sql("journal_mode pragma"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS wraps (\
                state_key_seq INTEGER PRIMARY KEY, \
                enc BLOB NOT NULL, \
                ct BLOB NOT NULL\
             );\
             CREATE TABLE IF NOT EXISTS objects (\
                state_key_seq INTEGER NOT NULL, \
                object_kind INTEGER NOT NULL, \
                object_id BLOB NOT NULL, \
                nonce BLOB NOT NULL, \
                ciphertext BLOB NOT NULL, \
                PRIMARY KEY (state_key_seq, object_kind, object_id)\
             ) WITHOUT ROWID;",
        )
        .map_err(sql("schema"))?;
        Ok(conn)
    }

    /// The highest stored `state_key_seq` and its wrap.
    fn highest_wrap(conn: &Connection) -> Result<Option<(u64, StoredWrap)>, ContextStoreError> {
        let row: Option<(u64, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT state_key_seq, enc, ct FROM wraps ORDER BY state_key_seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql("read highest wrap"))?;
        let Some((state_key_seq, enc, ct)) = row else {
            return Ok(None);
        };
        let malformed = |detail| ContextStoreError::MalformedObject {
            state_key_seq,
            object_kind: META_KIND,
            detail,
        };
        let enc = enc
            .as_slice()
            .try_into()
            .map_err(|_| malformed("wrap enc is not 65 bytes"))?;
        let ct = ct
            .as_slice()
            .try_into()
            .map_err(|_| malformed("wrap ct is not 48 bytes"))?;
        Ok(Some((state_key_seq, StoredWrap { enc, ct })))
    }

    /// Truncates the write-ahead log, so no earlier page image of a deleted
    /// row or wrap stays in the `-wal` file.
    fn truncate_wal(&self) -> Result<(), ContextStoreError> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(sql("wal checkpoint"))
    }

    /// Creates a store at `state_key_seq` 0 in a file that holds no wrap.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreExists`] when the file already holds a wrap;
    /// [`ContextStoreError::Connection`] or [`ContextStoreError::Sqlite`] when
    /// the file does not open or a statement fails.
    pub fn create(config: CreateStoreConfig<'_>) -> Result<Self, ContextStoreError> {
        let conn = Self::connect(config.path)?;
        if let Some((state_key_seq, _)) = Self::highest_wrap(&conn)? {
            return Err(ContextStoreError::StoreExists { state_key_seq });
        }
        let mut store = Self {
            conn,
            genesis_hash: config.genesis_hash,
            state_key_seq: 0,
            keys: Keys::new(config.storage_key),
            write_count: 0,
            index: BTreeMap::new(),
        };
        let meta_row = store.sealed_meta(&store.keys, 0, 1)?;
        let tx = store
            .conn
            .unchecked_transaction()
            .map_err(sql("begin create"))?;
        tx.execute(
            "INSERT INTO wraps (state_key_seq, enc, ct) VALUES (0, ?1, ?2)",
            params![config.wrap.enc.as_slice(), config.wrap.ct.as_slice()],
        )
        .map_err(sql("insert wrap"))?;
        Self::insert_row(&tx, 0, META_KIND, &meta_row)?;
        tx.commit().map_err(sql("commit create"))?;
        store.write_count = 1;
        Ok(store)
    }

    /// Opens the store at `config.path`.
    ///
    /// It opens only the wrap of the highest `state_key_seq`, through
    /// `opener`. When that wrap does not open, it refuses with
    /// [`ContextStoreError::WrapOpenFailed`], deletes nothing and tries no
    /// lower `state_key_seq`. It then opens every row of that
    /// `state_key_seq`, and refuses on the first row that does not open,
    /// whose name does not map to its `object_id`, or whose kind is not
    /// registered. Only then does it delete the rows and wraps of every other
    /// `state_key_seq`: the leftovers of a rotation that crashed before its
    /// delete, or of one that crashed before its wrap committed.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::NoStorageKeyWrap`],
    /// [`ContextStoreError::WrapOpenFailed`],
    /// [`ContextStoreError::ObjectOpenFailed`],
    /// [`ContextStoreError::ObjectIdMismatch`],
    /// [`ContextStoreError::UnregisteredObjectKind`],
    /// [`ContextStoreError::MalformedObject`],
    /// [`ContextStoreError::MetaMissing`], and the connection and `SQLite`
    /// errors.
    pub async fn open<O: WrapOpener + Sync>(
        config: OpenStoreConfig<'_>,
        opener: &O,
    ) -> Result<Self, ContextStoreError> {
        let conn = Self::connect(config.path)?;
        let (state_key_seq, wrap) =
            Self::highest_wrap(&conn)?.ok_or(ContextStoreError::NoStorageKeyWrap)?;
        let storage_key = opener.open_wrap(state_key_seq, &wrap).await.map_err(|e| {
            ContextStoreError::WrapOpenFailed {
                state_key_seq,
                source: Box::new(e),
            }
        })?;
        let mut store = Self {
            conn,
            genesis_hash: config.genesis_hash,
            state_key_seq,
            keys: Keys::new(storage_key),
            write_count: 0,
            index: BTreeMap::new(),
        };
        store.load_current_rows()?;
        store.delete_other_seqs()?;
        Ok(store)
    }

    /// Reads every row of rows of `self.state_key_seq`, opens it, and fills
    /// the index and the write count.
    fn load_current_rows(&mut self) -> Result<(), ContextStoreError> {
        let state_key_seq = self.state_key_seq;
        let rows = self.rows_of(state_key_seq)?;
        let meta_id = Self::object_id(&self.keys.id_key, META_NAME);
        let mut write_count = None;
        let mut index = BTreeMap::new();
        for row in &rows {
            // The kind is checked before the row opens, so a row under an
            // unassigned kind byte is refused as that, whatever its bytes.
            let kind = if row.object_kind == META_KIND {
                None
            } else {
                Some(ObjectKind::from_byte(row.object_kind).ok_or(
                    ContextStoreError::UnregisteredObjectKind {
                        state_key_seq,
                        object_kind: row.object_kind,
                    },
                )?)
            };
            let (object_id, plaintext) =
                self.open_row(&self.keys.storage_key, state_key_seq, row)?;
            let Some(kind) = kind else {
                if object_id != meta_id {
                    return Err(ContextStoreError::ObjectIdMismatch {
                        state_key_seq,
                        object_kind: META_KIND,
                        object_id,
                    });
                }
                let count: [u8; 8] = plaintext.as_slice().try_into().map_err(|_| {
                    ContextStoreError::MalformedObject {
                        state_key_seq,
                        object_kind: META_KIND,
                        detail: "meta object is not 8 bytes",
                    }
                })?;
                write_count = Some(u64::from_be_bytes(count));
                continue;
            };
            let (name, _) = Self::split_object(state_key_seq, row.object_kind, &plaintext)?;
            if Self::object_id(&self.keys.id_key, name) != object_id {
                return Err(ContextStoreError::ObjectIdMismatch {
                    state_key_seq,
                    object_kind: row.object_kind,
                    object_id,
                });
            }
            let name = String::from_utf8(name.to_vec()).map_err(|_| {
                ContextStoreError::MalformedObject {
                    state_key_seq,
                    object_kind: row.object_kind,
                    detail: "name is not UTF-8",
                }
            })?;
            index.insert((kind, name), object_id);
        }
        self.write_count = write_count.ok_or(ContextStoreError::MetaMissing { state_key_seq })?;
        self.index = index;
        Ok(())
    }

    /// Every row stored under `state_key_seq`.
    fn rows_of(&self, state_key_seq: u64) -> Result<Vec<RawRow>, ContextStoreError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT object_kind, object_id, nonce, ciphertext FROM objects \
                 WHERE state_key_seq = ?1",
            )
            .map_err(sql("prepare row scan"))?;
        let rows = stmt
            .query_map(params![state_key_seq], |row| {
                Ok(RawRow {
                    object_kind: row.get(0)?,
                    object_id: row.get(1)?,
                    nonce: row.get(2)?,
                    ciphertext: row.get(3)?,
                })
            })
            .map_err(sql("scan rows"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(sql("scan rows"))
    }

    /// Deletes every row and wrap whose `state_key_seq` is not the current
    /// one, in one transaction, and truncates the write-ahead log when it
    /// deleted anything.
    fn delete_other_seqs(&self) -> Result<(), ContextStoreError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(sql("begin delete of other seqs"))?;
        let rows = tx
            .execute(
                "DELETE FROM objects WHERE state_key_seq != ?1",
                params![self.state_key_seq],
            )
            .map_err(sql("delete rows of other seqs"))?;
        let wraps = tx
            .execute(
                "DELETE FROM wraps WHERE state_key_seq != ?1",
                params![self.state_key_seq],
            )
            .map_err(sql("delete wraps of other seqs"))?;
        tx.commit().map_err(sql("commit delete of other seqs"))?;
        if rows + wraps > 0 {
            self.truncate_wal()?;
        }
        Ok(())
    }

    /// The meta row for `count` under `keys` at `state_key_seq`.
    fn sealed_meta(
        &self,
        keys: &Keys,
        state_key_seq: u64,
        count: u64,
    ) -> Result<SealedRow, ContextStoreError> {
        let meta_id = Self::object_id(&keys.id_key, META_NAME);
        self.seal(
            &keys.storage_key,
            state_key_seq,
            META_KIND,
            &meta_id,
            &count.to_be_bytes(),
        )
    }

    /// Inserts or replaces one sealed row.
    fn insert_row(
        conn: &Connection,
        state_key_seq: u64,
        object_kind: u8,
        row: &SealedRow,
    ) -> Result<(), ContextStoreError> {
        conn.execute(
            "INSERT OR REPLACE INTO objects \
             (state_key_seq, object_kind, object_id, nonce, ciphertext) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                state_key_seq,
                object_kind,
                row.object_id.as_slice(),
                row.nonce.as_slice(),
                row.ciphertext
            ],
        )
        .map_err(sql("write row"))?;
        Ok(())
    }

    /// The current `state_key_seq`.
    #[must_use]
    pub const fn state_key_seq(&self) -> u64 {
        self.state_key_seq
    }

    /// The genesis hash every row's `aad` binds, which a rotation's wrap
    /// also binds.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The number of AES-256-GCM seals under the current storage key.
    #[must_use]
    pub const fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Closes the store: truncates the write-ahead log into the database file
    /// and closes the connection. The storage key and the id key are wiped as
    /// the store drops.
    ///
    /// Every write already committed in its own transaction, so a close
    /// loses no write. When this was the file's last connection, `SQLite`
    /// removes the `-wal` and `-shm` files.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::Sqlite`] when the checkpoint or the close fails.
    /// A store whose close fails still drops its connection and its keys.
    pub fn close(self) -> Result<(), ContextStoreError> {
        self.truncate_wal()?;
        let Self { conn, .. } = self;
        conn.close()
            .map_err(|(_unclosed, source)| ContextStoreError::Sqlite {
                operation: "close",
                source,
            })
    }

    /// The count after `seals` more seals, or
    /// [`ContextStoreError::WriteBoundReached`] when it would reach 2^32.
    fn count_after(&self, seals: u64) -> Result<u64, ContextStoreError> {
        self.write_count
            .checked_add(seals)
            .filter(|count| *count <= WRITE_BOUND)
            .ok_or(ContextStoreError::WriteBoundReached {
                state_key_seq: self.state_key_seq,
            })
    }

    /// Seals `value` under `name` of `kind` and replaces any earlier value of
    /// that name, in one transaction with the meta object's rewrite.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::NameTooLong`] for a name over 65,535 bytes,
    /// [`ContextStoreError::WriteBoundReached`] when the write's two seals
    /// would make the count reach 2^32, and the `SQLite` errors.
    pub fn put(
        &mut self,
        kind: ObjectKind,
        name: &str,
        value: &[u8],
    ) -> Result<(), ContextStoreError> {
        let plaintext = Self::object_plaintext(name, value)?;
        let count = self.count_after(2)?;
        let object_id = Self::object_id(&self.keys.id_key, name.as_bytes());
        let row = self.seal(
            &self.keys.storage_key,
            self.state_key_seq,
            kind.byte(),
            &object_id,
            &plaintext,
        )?;
        let meta_row = self.sealed_meta(&self.keys, self.state_key_seq, count)?;
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(sql("begin write"))?;
        Self::insert_row(&tx, self.state_key_seq, kind.byte(), &row)?;
        Self::insert_row(&tx, self.state_key_seq, META_KIND, &meta_row)?;
        tx.commit().map_err(sql("commit write"))?;
        self.write_count = count;
        self.index.insert((kind, name.to_owned()), object_id);
        Ok(())
    }

    /// The value stored under `name` of `kind`, or `None`.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::ObjectOpenFailed`] when the row does not open,
    /// [`ContextStoreError::ObjectIdMismatch`] when it holds another name,
    /// and the `SQLite` errors.
    pub fn get(
        &self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ContextStoreError> {
        let object_id = Self::object_id(&self.keys.id_key, name.as_bytes());
        let row = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM objects \
                 WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
                params![self.state_key_seq, kind.byte(), object_id.as_slice()],
                |row| {
                    Ok(RawRow {
                        object_kind: kind.byte(),
                        object_id: object_id.to_vec(),
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(sql("read row"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (_, plaintext) = self.open_row(&self.keys.storage_key, self.state_key_seq, &row)?;
        let (stored_name, value) = Self::split_object(self.state_key_seq, kind.byte(), &plaintext)?;
        if stored_name != name.as_bytes() {
            return Err(ContextStoreError::ObjectIdMismatch {
                state_key_seq: self.state_key_seq,
                object_kind: kind.byte(),
                object_id,
            });
        }
        Ok(Some(Zeroizing::new(value.to_vec())))
    }

    /// Deletes `name` of `kind`, and returns whether it was stored. A delete
    /// of an `OpenMLS` state object truncates the write-ahead log.
    ///
    /// # Errors
    ///
    /// The `SQLite` errors.
    pub fn delete(&mut self, kind: ObjectKind, name: &str) -> Result<bool, ContextStoreError> {
        let object_id = Self::object_id(&self.keys.id_key, name.as_bytes());
        let deleted = self
            .conn
            .execute(
                "DELETE FROM objects \
                 WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
                params![self.state_key_seq, kind.byte(), object_id.as_slice()],
            )
            .map_err(sql("delete row"))?;
        self.index.remove(&(kind, name.to_owned()));
        if deleted > 0 && kind == ObjectKind::MlsState {
            self.truncate_wal()?;
        }
        Ok(deleted > 0)
    }

    /// Every stored name of `kind` that starts with `prefix`, in byte order.
    #[must_use]
    pub fn list_names(&self, kind: ObjectKind, prefix: &str) -> Vec<String> {
        self.index
            .range((kind, prefix.to_owned())..)
            .take_while(|((k, name), _)| *k == kind && name.starts_with(prefix))
            .map(|((_, name), _)| name.clone())
            .collect()
    }

    /// Deletes every name of `kind` that starts with `prefix`, in one
    /// transaction, and returns how many it deleted.
    ///
    /// # Errors
    ///
    /// The `SQLite` errors.
    pub fn delete_prefix(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<u64, ContextStoreError> {
        let doomed: Vec<(String, [u8; 32])> = self
            .index
            .range((kind, prefix.to_owned())..)
            .take_while(|((k, name), _)| *k == kind && name.starts_with(prefix))
            .map(|((_, name), id)| (name.clone(), *id))
            .collect();
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(sql("begin prefix delete"))?;
        for (_, object_id) in &doomed {
            tx.execute(
                "DELETE FROM objects \
                 WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
                params![self.state_key_seq, kind.byte(), object_id.as_slice()],
            )
            .map_err(sql("delete row"))?;
        }
        tx.commit().map_err(sql("commit prefix delete"))?;
        for (name, _) in &doomed {
            self.index.remove(&(kind, name.clone()));
        }
        if !doomed.is_empty() && kind == ObjectKind::MlsState {
            self.truncate_wal()?;
        }
        Ok(doomed.len() as u64)
    }

    /// Re-seals every object under `input.new_key` at `input.new_seq`,
    /// commits `input.new_wrap` in the same transaction as the last re-sealed
    /// row, then deletes every row and the wrap of the old `state_key_seq`,
    /// truncates the write-ahead log, and drops the old storage key, which
    /// wipes it.
    ///
    /// A crash before the first transaction commits leaves the store at the
    /// old `state_key_seq`; a crash after it leaves two wraps, and
    /// [`open`](Self::open) then opens the new one and deletes the old.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::RotationSeqNotNext`] when `input.new_seq` is not
    /// the current `state_key_seq` plus one, the errors of opening a stored
    /// row, and the `SQLite` errors. On an error the store stays at its
    /// current `state_key_seq`.
    pub fn rotate(&mut self, input: RotationInput) -> Result<FreshStorageKey, ContextStoreError> {
        let old_seq = self.state_key_seq;
        let new_keys = self.reseal_under(input)?;
        self.delete_seq(old_seq)?;
        self.truncate_wal()?;
        self.adopt(new_keys);
        Ok(FreshStorageKey {
            state_key_seq: self.state_key_seq,
        })
    }

    /// Rotation's first transaction: every row re-sealed at `new_seq`, the
    /// new meta object, and the new wrap, inserted with a plain `INSERT` so
    /// it never replaces a stored wrap. Returns the new keys, the new ids and
    /// the new count, which [`Self::adopt`] installs.
    fn reseal_under(&self, input: RotationInput) -> Result<Resealed, ContextStoreError> {
        let current = self.state_key_seq;
        if current.checked_add(1) != Some(input.new_seq) {
            return Err(ContextStoreError::RotationSeqNotNext {
                current,
                given: input.new_seq,
            });
        }
        let new_seq = input.new_seq;
        let new_keys = Keys::new(input.new_key);
        let count = (self.index.len() as u64).saturating_add(1);
        if count > WRITE_BOUND {
            return Err(ContextStoreError::WriteBoundReached {
                state_key_seq: new_seq,
            });
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(sql("begin re-seal"))?;
        let mut new_index = BTreeMap::new();
        for ((kind, name), old_id) in &self.index {
            let row = self.read_raw(current, kind.byte(), old_id)?;
            let (_, plaintext) = self.open_row(&self.keys.storage_key, current, &row)?;
            let new_id = Self::object_id(&new_keys.id_key, name.as_bytes());
            let row = self.seal(
                &new_keys.storage_key,
                new_seq,
                kind.byte(),
                &new_id,
                &plaintext,
            )?;
            Self::insert_row(&tx, new_seq, kind.byte(), &row)?;
            new_index.insert((*kind, name.clone()), new_id);
        }
        let meta_row = self.sealed_meta(&new_keys, new_seq, count)?;
        Self::insert_row(&tx, new_seq, META_KIND, &meta_row)?;
        tx.execute(
            "INSERT INTO wraps (state_key_seq, enc, ct) VALUES (?1, ?2, ?3)",
            params![
                new_seq,
                input.new_wrap.enc.as_slice(),
                input.new_wrap.ct.as_slice()
            ],
        )
        .map_err(sql("insert wrap"))?;
        tx.commit().map_err(sql("commit re-seal"))?;
        Ok(Resealed {
            keys: new_keys,
            state_key_seq: new_seq,
            index: new_index,
            write_count: count,
        })
    }

    /// One stored row of `state_key_seq`.
    fn read_raw(
        &self,
        state_key_seq: u64,
        object_kind: u8,
        object_id: &[u8; 32],
    ) -> Result<RawRow, ContextStoreError> {
        self.conn
            .query_row(
                "SELECT nonce, ciphertext FROM objects \
                 WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
                params![state_key_seq, object_kind, object_id.as_slice()],
                |row| {
                    Ok(RawRow {
                        object_kind,
                        object_id: object_id.to_vec(),
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .map_err(sql("read row for re-seal"))
    }

    /// Rotation's second transaction: every row and the wrap of
    /// `state_key_seq`.
    fn delete_seq(&self, state_key_seq: u64) -> Result<(), ContextStoreError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(sql("begin delete of old seq"))?;
        tx.execute(
            "DELETE FROM objects WHERE state_key_seq = ?1",
            params![state_key_seq],
        )
        .map_err(sql("delete rows of old seq"))?;
        tx.execute(
            "DELETE FROM wraps WHERE state_key_seq = ?1",
            params![state_key_seq],
        )
        .map_err(sql("delete wrap of old seq"))?;
        tx.commit().map_err(sql("commit delete of old seq"))
    }

    /// Installs a completed re-seal; the old keys drop here and wipe.
    fn adopt(&mut self, resealed: Resealed) {
        self.keys = resealed.keys;
        self.state_key_seq = resealed.state_key_seq;
        self.index = resealed.index;
        self.write_count = resealed.write_count;
    }
}

/// What [`ContextSealedStorage::reseal_under`] committed.
struct Resealed {
    keys: Keys,
    state_key_seq: u64,
    index: BTreeMap<(ObjectKind, String), [u8; 32]>,
    write_count: u64,
}

#[cfg(test)]
#[path = "context_store_tests.rs"]
mod tests;
