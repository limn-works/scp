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
//! this module stores and never opens: the parent module opens it through the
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
//! key's wrap in one transaction, and at that commit the store takes the new
//! key, seq and rows as its own. It then deletes every row and wrap of every
//! other seq in a second transaction and truncates the write-ahead log; a
//! failure there is [`ContextStoreError::OldSeqNotDeleted`], after which the
//! store keeps working at the new seq. The parent module's open opens only
//! the highest wrap, and [`SealedStore::load`] deletes nothing until
//! that wrap and every row under it open; it then runs the same cleanup on
//! every open.
//!
//! One connection holds the file: it runs in `EXCLUSIVE` locking mode and
//! takes the write lock when it opens, so a second open of the same file
//! returns [`ContextStoreError::StoreInUse`] instead of reading rows a
//! rotation is replacing. The connection opens through
//! `scp_sqlite_pools::open` under the connection fence its caller passes,
//! and every statement runs through the connection's guard, so once the
//! process begins to exit every operation is refused with
//! [`ContextStoreError::StoreClosed`] and runs no `SQLCipher` code
//! (`17-persistence-and-storage.md` §17.6, Connections at Process Exit).
//!
//! What a reader of the file without the host wrapping key learns: the
//! number of rows of each kind, their sizes, when they change, and, through
//! `state_key_seq`, which every table keeps in clear, how many times the
//! store replaced its storage key (`05-contexts.md` §5.16.2 item 8).

use std::collections::BTreeMap;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac_zeroize::Mac;
use rand::RngCore;
use rand::rngs::OsRng;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::hpke::HpkeError;
use scp_sqlite_pools::{
    AtRest, Connection, ConnectionEnd, ConnectionFence, ConnectionGuard, ErrorCode,
    GuardedConnection, Location, OpenConfig, OptionalExtension, PoolsError, SqliteError, ToSql,
    Transaction, params,
};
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
const WRAP_ENC_LEN: usize = 65;

/// Length of a storage key wrap's `ct`, bytes.
const WRAP_CT_LEN: usize = scp_protocol::context::state_wrap::WRAP_CT_LEN;

/// AES-256-GCM nonce length, bytes.
const NONCE_LEN: usize = 12;

// Every HMAC state this module creates is keyed by a storage key or a key it
// derives. With the `zeroize` features of `hmac` 0.13 and `sha2` 0.11, the
// parts of `Hmac<Sha256>` this module holds wipe on drop: the inner and outer
// SHA-256 cores, the block buffer, and the finalized output, which
// `hmac_sha256` reads through a reference into a `Zeroizing` buffer and never
// copies out by value. `hmac` 0.13 marks none of those as a `ZeroizeOnDrop`
// on `Hmac` itself, so these assertions name each part; a dependency change
// that drops a wipe fails to compile here. Two copies stay on the stack
// unwiped, inside `hmac` 0.13 and out of this module's reach: the padded key
// block `KeyInit::new` builds (`storage_key ‖ 0^32` XOR the pads), and the
// inner hash `finalize` computes. Rust gives no stack-wiping guarantee.
const _: () = {
    const fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wipes_on_drop::<<sha2_zeroize::Sha256 as hmac_zeroize::EagerHash>::Core>();
    wipes_on_drop::<
        hmac_zeroize::digest::block_api::Buffer<
            hmac_zeroize::block_api::HmacCore<sha2_zeroize::Sha256>,
        >,
    >();
    wipes_on_drop::<hmac_zeroize::digest::CtOutput<HmacSha256>>();
    // Each row's cipher holds its object key as AES round keys, which wipe on
    // drop only under `aes/zeroize`.
    wipes_on_drop::<aes::Aes256>();
};

/// A running context's 32-byte storage key.
///
/// It is private to the store module, implements no `Clone`, `Copy` or
/// `Serialize`, its `Debug` prints `StorageKey(..)`, and its bytes are wiped
/// when it drops.
pub(super) struct StorageKey(Zeroizing<[u8; 32]>);

impl StorageKey {
    /// A new storage key: 32 bytes from the operating system's random source.
    pub(super) fn random() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    /// The storage key an opened wrap holds.
    pub(super) const fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// The key bytes, for the wrap seal and the key derivations.
    pub(super) fn as_bytes(&self) -> &[u8; 32] {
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
pub(super) struct StoredWrap {
    /// The HPKE `enc`, a 65-byte uncompressed P-256 point.
    pub(super) enc: [u8; WRAP_ENC_LEN],
    /// The sealed storage key and its tag.
    pub(super) ct: [u8; WRAP_CT_LEN],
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

/// Proof that a rotation re-sealed the store under a new storage key.
///
/// It carries no key bytes, and only a rotation constructs one, after it drew
/// a new storage key from the operating system's random source, so a caller
/// that writes a new context leaf's private keys after a rotation can require
/// it (`05-contexts.md` §5.16.2 item 9). The module documentation holds the
/// `compile_fail` doctest that refuses a struct literal.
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
    /// security on, or `SQLite` refused to close it.
    #[error("context store connection failed: {0}")]
    Connection(#[source] PoolsError),

    /// An `SQLite` statement failed.
    #[error("context store {operation} failed: {source}")]
    Sqlite {
        /// What the store was doing.
        operation: &'static str,
        /// The `SQLite` error.
        #[source]
        source: SqliteError,
    },

    /// `SQLite` kept the journal mode `mode` instead of switching the file
    /// to its write-ahead log.
    #[error("context store file stayed in journal mode {mode}, not WAL")]
    WalUnavailable {
        /// The journal mode `SQLite` reported.
        mode: String,
    },

    /// Another connection holds the store file's lock: the file is open as
    /// a store elsewhere.
    #[error("context store file is open elsewhere")]
    StoreInUse,

    /// `PRAGMA wal_checkpoint(TRUNCATE)` did not empty the write-ahead log,
    /// so earlier page images of deleted rows or wraps may remain in the
    /// `-wal` file. The rows in the database are unchanged.
    #[error(
        "write-ahead log not truncated: busy {busy}, log frames {log}, checkpointed {checkpointed}"
    )]
    WalNotTruncated {
        /// The checkpoint's `busy` column: 1 when a lock blocked it.
        busy: i64,
        /// The checkpoint's `log` column: frames in the log, or −1.
        log: i64,
        /// The checkpoint's `checkpointed` column, or −1.
        checkpointed: i64,
    },

    /// A rotation committed its new storage key at `state_key_seq` and the
    /// store works at that seq, but the rows and wraps of other seqs were not
    /// deleted or the write-ahead log was not truncated. The next rotation
    /// or open deletes them again. No [`FreshStorageKey`] is returned,
    /// because the old key's ciphertexts may still be on disk.
    #[error(
        "rotation to state_key_seq {state_key_seq} committed, but older seqs were not deleted: {source}"
    )]
    OldSeqNotDeleted {
        /// The seq the store now works at.
        state_key_seq: u64,
        /// The cleanup's failure.
        #[source]
        source: Box<Self>,
    },

    /// The store is closed: its connection was closed by the store's own
    /// close, or its connection fence refused the operation because the
    /// process has begun to exit, or the store's body and connection dropped
    /// with an operation's blocking task, which reported that task's failure
    /// once as [`Self::BlockingTaskFailed`]. It is the store's one
    /// closed-store error, and it runs no `SQLCipher` code
    /// (`17-persistence-and-storage.md` §17.6, Connections at Process Exit).
    #[error("context store is closed")]
    StoreClosed,

    /// A blocking task that ran the store's file work did not complete: it
    /// panicked, or the runtime shut down under it.
    #[error("context store task did not complete: {0}")]
    BlockingTaskFailed(#[source] tokio::task::JoinError),

    /// The store file holds no wrap.
    #[error("context store holds no storage key wrap")]
    NoStorageKeyWrap,

    /// A create found a wrap already stored.
    #[error("context store already holds the wrap of state_key_seq {state_key_seq}")]
    StoreExists {
        /// The highest stored `state_key_seq`.
        state_key_seq: u64,
    },

    /// Host custody refused a call or did not answer within the custody
    /// budget; a timeout is `ContextError::Custody` of kind `TimedOut`
    /// (`SCP-CRYPTO-4062`), the same on create, open and rotate.
    #[error("host custody: {0}")]
    Custody(#[source] ContextError),

    /// Host custody reported a public key that is not a valid P-256 point.
    #[error("host custody reported an invalid host wrapping key")]
    InvalidCustodyKey,

    /// The HPKE seal of a new wrap failed.
    #[error("storage key wrap for state_key_seq {state_key_seq} was not sealed: {source}")]
    WrapSealFailed {
        /// The `state_key_seq` the wrap was for.
        state_key_seq: u64,
        /// The HPKE failure.
        #[source]
        source: HpkeError,
    },

    /// A wrap did not open through custody in Auth mode with the host
    /// wrapping key as sender: on open, the wrap of the highest
    /// `state_key_seq`, after which the store deleted nothing and tried no
    /// lower `state_key_seq`; on create or rotate, the new wrap, which the
    /// store then did not keep.
    #[error("storage key wrap of state_key_seq {state_key_seq} did not open")]
    WrapOpenFailed {
        /// The `state_key_seq` of the wrap.
        state_key_seq: u64,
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

    /// The highest wrap's `enc` or `ct` column has the wrong length.
    #[error("storage key wrap of state_key_seq {state_key_seq} is malformed: {detail}")]
    MalformedWrap {
        /// The wrap's `state_key_seq`.
        state_key_seq: u64,
        /// Which column.
        detail: &'static str,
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

    /// AES-256-GCM refused to seal: the plaintext exceeds the GCM length
    /// limit.
    #[error("object of kind {object_kind:#04x} under state_key_seq {state_key_seq} was not sealed")]
    SealFailed {
        /// The `state_key_seq` being written.
        state_key_seq: u64,
        /// The kind being written.
        object_kind: u8,
    },
}

/// Runs one statement of `sql` with `values` bound in order, and returns
/// the number of rows it changed. It refuses a statement whose parameter
/// count is not `values.len()`, so no parameter is left bound to NULL.
///
/// The store's statements go through this one function, named for what it
/// returns: `pipeline_wiring.rs`'s actor-turn scan resolves calls by name,
/// and a direct `execute` call there reads as a call of the runtime's
/// governance `execute`.
fn changes(conn: &Connection, sql: &str, values: &[&dyn ToSql]) -> Result<usize, SqliteError> {
    let mut statement = conn.prepare_cached(sql)?;
    let expected = statement.parameter_count();
    if expected != values.len() {
        return Err(SqliteError::InvalidParameterCount(values.len(), expected));
    }
    for (index, value) in values.iter().enumerate() {
        statement.raw_bind_parameter(index + 1, value)?;
    }
    statement.raw_execute()
}

/// Maps an `SQLite` error to [`ContextStoreError::Sqlite`].
fn sql(operation: &'static str) -> impl Fn(SqliteError) -> ContextStoreError {
    move |source| ContextStoreError::Sqlite { operation, source }
}

/// Maps an `SQLite` error met while taking the file's lock: a busy or
/// locked file is [`ContextStoreError::StoreInUse`], anything else
/// [`ContextStoreError::Sqlite`].
fn lock(operation: &'static str) -> impl Fn(SqliteError) -> ContextStoreError {
    move |source| match source.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => ContextStoreError::StoreInUse,
        _ => ContextStoreError::Sqlite { operation, source },
    }
}

/// Maps an error of the fenced connection: the fence's refusal at process
/// exit and a closed connection are the store's one closed-store error,
/// [`ContextStoreError::StoreClosed`], and every other error is
/// [`ContextStoreError::Connection`] (`17-persistence-and-storage.md` §17.6,
/// Connections at Process Exit).
fn pools(error: PoolsError) -> ContextStoreError {
    match error {
        PoolsError::ProcessExiting | PoolsError::Closed => ContextStoreError::StoreClosed,
        other => ContextStoreError::Connection(other),
    }
}

/// The verdict on a `wal_checkpoint(TRUNCATE)` result row: a truncate that
/// completed reports `(0, 0, 0)`.
const fn checkpoint_verdict(
    busy: i64,
    log: i64,
    checkpointed: i64,
) -> Result<(), ContextStoreError> {
    if busy == 0 && log == 0 && checkpointed == 0 {
        Ok(())
    } else {
        Err(ContextStoreError::WalNotTruncated {
            busy,
            log,
            checkpointed,
        })
    }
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
    out.copy_from_slice(mac.finalize().as_bytes());
    out
}

/// The keys one storage key derives that the store keeps beside it.
struct Keys {
    storage_key: StorageKey,
    id_key: Zeroizing<[u8; 32]>,
}

impl Keys {
    fn new(storage_key: StorageKey) -> Self {
        let id_key = SealedStore::id_key(&storage_key);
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

/// How [`SealedStore::close`] ended a store.
pub(super) enum Closing {
    /// The connection closed; the body dropped with its keys.
    Closed,
    /// The close failed before the connection's end, which stays open with
    /// the body.
    Kept(Box<SealedStore>, ContextStoreError),
    /// The connection was leaked with its file lock; the body dropped with
    /// its keys.
    Leaked(ContextStoreError),
}

/// The synchronous body of a running context's sealed store (module
/// documentation above). Every method blocks on `SQLite` file work, so only
/// the parent module calls it, and only from `spawn_blocking`.
///
/// Every write takes `&mut self`, so no write runs under the old storage key
/// while a rotation runs.
pub(super) struct SealedStore {
    /// The one connection, tracked by the fence it opened under, which it
    /// keeps; every statement runs through its guard.
    conn: GuardedConnection,
    genesis_hash: [u8; 32],
    state_key_seq: u64,
    keys: Keys,
    write_count: u64,
    /// Every stored object's id, by kind and name.
    index: BTreeMap<(ObjectKind, String), [u8; 32]>,
    /// Reports the thread this body drops on to a test's probe
    /// (`ContextSealedStorage::probe_for_test`).
    #[cfg(feature = "testing")]
    pub(super) drop_probe: Option<DropProbe>,
}

/// Sends the thread it drops on, when the body that holds it drops.
#[cfg(feature = "testing")]
pub(super) struct DropProbe(pub(super) Option<tokio::sync::oneshot::Sender<std::thread::ThreadId>>);

#[cfg(feature = "testing")]
impl Drop for DropProbe {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            // A probe whose test stopped listening has no reader.
            let _no_reader = sender.send(std::thread::current().id());
        }
    }
}

impl std::fmt::Debug for SealedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedStore")
            .field("state_key_seq", &self.state_key_seq)
            .field("objects", &self.index.len())
            .finish_non_exhaustive()
    }
}

impl SealedStore {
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
        let cipher = Aes256Gcm::new((&*key).into());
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
        let cipher = Aes256Gcm::new((&*key).into());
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
        let malformed = || ContextStoreError::MalformedObject {
            state_key_seq,
            object_kind,
            detail: "plaintext is shorter than its name length",
        };
        let (len, rest) = plaintext.split_first_chunk::<2>().ok_or_else(malformed)?;
        rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
            .ok_or_else(malformed)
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

    /// Opens `path` under `fence` as an unkeyed `SQLCipher` connection, which
    /// `scp_sqlite_pools::open` opens with memory security set and read back
    /// before any statement reads a page, then sets `secure_delete`,
    /// `EXCLUSIVE` locking and the write-ahead log, creates the two tables
    /// when they are absent, and takes the file's write lock, which the
    /// connection holds until it closes. The connection runs no key
    /// statement: the store seals every row itself.
    fn connect(
        fence: &ConnectionFence,
        path: &Path,
    ) -> Result<GuardedConnection, ContextStoreError> {
        let guarded = scp_sqlite_pools::open(OpenConfig {
            fence,
            location: Location::File(path),
            at_rest: AtRest::Unkeyed,
        })
        .map_err(pools)?;
        let conn = guarded.lock().map_err(pools)?;
        // A held lock is refused at once, not after rusqlite's default wait.
        conn.busy_timeout(std::time::Duration::ZERO)
            .map_err(sql("busy timeout"))?;
        // `secure_delete` overwrites deleted cells and freed pages with zeros,
        // so a deleted wrap or row leaves no bytes in the database file.
        conn.execute_batch("PRAGMA secure_delete = ON;")
            .map_err(sql("secure_delete pragma"))?;
        // Set before WAL mode, so the WAL index lives in this connection's
        // memory and no other connection reads the file while it is open.
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .map_err(sql("locking_mode pragma"))?;
        // SQLite answers a journal mode it cannot set with the mode it kept,
        // not an error, so the answer is read and anything but WAL refused.
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(lock("journal_mode pragma"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(ContextStoreError::WalUnavailable { mode });
        }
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
        .map_err(lock("schema"))?;
        // In `EXCLUSIVE` mode the first write transaction's lock is never
        // released, so this empty one takes the write lock for the
        // connection's life.
        conn.execute_batch("BEGIN EXCLUSIVE; COMMIT;")
            .map_err(lock("take write lock"))?;
        drop(conn);
        Ok(guarded)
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
        let malformed = |detail| ContextStoreError::MalformedWrap {
            state_key_seq,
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
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::WalNotTruncated`] when the checkpoint reports a
    /// lock or frames it did not remove, and the `SQLite` errors.
    fn truncate_wal(conn: &Connection) -> Result<(), ContextStoreError> {
        let (busy, log, checkpointed) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(sql("wal checkpoint"))?;
        checkpoint_verdict(busy, log, checkpointed)
    }

    /// The connection's guard, under which every statement runs.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`] after [`Self::close`] or once the
    /// process has begun to exit, and [`ContextStoreError::Connection`] when
    /// the connection's lock was poisoned.
    fn guard(&self) -> Result<ConnectionGuard<'_>, ContextStoreError> {
        self.conn.lock().map_err(pools)
    }

    /// Runs `body` in one transaction on the connection's guard and commits
    /// it; the guard is released at the commit. A `body` error rolls the
    /// transaction back.
    fn in_transaction<T>(
        &self,
        begin: &'static str,
        commit: &'static str,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, ContextStoreError>,
    ) -> Result<T, ContextStoreError> {
        let conn = self.guard()?;
        let tx = conn.unchecked_transaction().map_err(sql(begin))?;
        let out = body(&tx)?;
        tx.commit().map_err(sql(commit))?;
        drop(conn);
        Ok(out)
    }

    /// Refuses with [`ContextStoreError::StoreClosed`] when the store is
    /// closed or its fence has begun the process's exit, as every operation
    /// on the file does; it runs no statement.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`], and
    /// [`ContextStoreError::Connection`] when the connection's lock was
    /// poisoned.
    pub(super) fn ensure_open(&self) -> Result<(), ContextStoreError> {
        self.guard().map(drop)
    }

    /// Ends the body's connection through
    /// [`GuardedConnection::close_or_leak`] and drops the body, so its keys
    /// wipe here, and reports whether the connection closed or leaked with
    /// its file lock.
    pub(super) fn end_connection(self) -> ConnectionEnd {
        let Self { conn, .. } = self;
        conn.close_or_leak()
    }

    /// Truncates the write-ahead log, then ends the connection through
    /// [`GuardedConnection::close_or_leak`], so the fence stops tracking it,
    /// and drops the body with its keys. It never fences the fence. A store
    /// already closed, or whose fence has begun, skips the truncate and runs
    /// no `SQLCipher` code; after the fence has begun, `close_or_leak` leaks
    /// the connection with its lock and this reports the leak
    /// (`17-persistence-and-storage.md` §17.6).
    ///
    /// It returns [`Closing::Kept`] with the body when the truncate failed or
    /// the connection's lock was poisoned, so the connection stays open, and
    /// [`Closing::Leaked`] with [`ContextStoreError::Connection`] when
    /// `SQLite` refused the close or the fence had begun.
    pub(super) fn close(self: Box<Self>) -> Closing {
        let truncated = match self.conn.lock() {
            Ok(conn) => Self::truncate_wal(&conn),
            // A closed connection has nothing to truncate, and after the
            // fence `close_or_leak` reports the leak.
            Err(PoolsError::Closed | PoolsError::ProcessExiting) => Ok(()),
            Err(other) => Err(pools(other)),
        };
        if let Err(error) = truncated {
            return Closing::Kept(self, error);
        }
        match (*self).end_connection() {
            ConnectionEnd::Closed => Closing::Closed,
            ConnectionEnd::Leaked(error) => Closing::Leaked(ContextStoreError::Connection(error)),
        }
    }

    /// Opens the file at `path` under `fence` for a new store and refuses a
    /// file that already holds a wrap. The caller seals the new store's wrap
    /// through custody only after this succeeds, so a file that will refuse
    /// costs no custody call; [`Self::create`] then writes the store.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`] once the fence has begun the
    /// process's exit; [`ContextStoreError::StoreExists`] when the file
    /// already holds a wrap; [`ContextStoreError::StoreInUse`] when the file
    /// is open as a store elsewhere; [`ContextStoreError::Connection`] or
    /// [`ContextStoreError::Sqlite`] when the file does not open or a
    /// statement fails.
    pub(super) fn create_file(
        fence: &ConnectionFence,
        path: &Path,
    ) -> Result<EmptyStoreFile, ContextStoreError> {
        let conn = Self::connect(fence, path)?;
        let highest = Self::highest_wrap(&*conn.lock().map_err(pools)?)?;
        if let Some((state_key_seq, _)) = highest {
            return Err(ContextStoreError::StoreExists { state_key_seq });
        }
        Ok(EmptyStoreFile { conn })
    }

    /// Creates a store at `state_key_seq` 0 in `file`, under `storage_key`,
    /// whose wrap `wrap` the caller opened through custody.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`] once the fence has begun the
    /// process's exit, and [`ContextStoreError::Sqlite`] when a statement
    /// fails.
    pub(super) fn create(
        file: EmptyStoreFile,
        genesis_hash: [u8; 32],
        storage_key: StorageKey,
        wrap: StoredWrap,
    ) -> Result<Self, ContextStoreError> {
        let mut store = Self {
            conn: file.conn,
            genesis_hash,
            state_key_seq: 0,
            keys: Keys::new(storage_key),
            write_count: 0,
            index: BTreeMap::new(),
            #[cfg(feature = "testing")]
            drop_probe: None,
        };
        let meta_row = store.sealed_meta(&store.keys, 0, 1)?;
        store.in_transaction("begin create", "commit create", |tx| {
            changes(
                tx,
                "INSERT INTO wraps (state_key_seq, enc, ct) VALUES (0, ?1, ?2)",
                params![wrap.enc.as_slice(), wrap.ct.as_slice()],
            )
            .map_err(sql("insert wrap"))?;
            Self::insert_row(tx, 0, META_KIND, &meta_row)
        })?;
        store.write_count = 1;
        Ok(store)
    }

    /// Opens the file at `path` and reads its highest `state_key_seq` and
    /// that seq's wrap, which the caller opens through custody before
    /// [`Self::load`]. It deletes nothing.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreInUse`] when the file is open as a store
    /// elsewhere, [`ContextStoreError::NoStorageKeyWrap`] when the file holds
    /// no wrap, [`ContextStoreError::MalformedWrap`] when the wrap's columns
    /// have the wrong length, and the connection and `SQLite` errors.
    pub(super) fn open_file(
        fence: &ConnectionFence,
        path: &Path,
    ) -> Result<StoreFile, ContextStoreError> {
        let conn = Self::connect(fence, path)?;
        let (state_key_seq, wrap) = Self::highest_wrap(&*conn.lock().map_err(pools)?)?
            .ok_or(ContextStoreError::NoStorageKeyWrap)?;
        Ok(StoreFile {
            conn,
            state_key_seq,
            wrap,
        })
    }

    /// Loads `file` under `storage_key`, the key its highest wrap opened to.
    ///
    /// It opens every row of that `state_key_seq`, and refuses on the first
    /// row that does not open or whose kind is not registered. A row's `aad`
    /// binds its kind and `object_id` and its key derives from the storage
    /// key, so a row that opens was written for that id by this store. Only
    /// then does it delete the rows and wraps of every other `state_key_seq`
    /// and truncate the write-ahead log, which it does on every open. Those
    /// rows are the leftovers of a rotation that committed and stopped
    /// before its cleanup, or rows of a higher `state_key_seq` with no wrap,
    /// which only a party that writes the disk leaves: a rotation commits its
    /// rows and its wrap in one transaction.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::WalNotTruncated`] when the write-ahead log does
    /// not truncate,
    /// [`ContextStoreError::ObjectOpenFailed`],
    /// [`ContextStoreError::UnregisteredObjectKind`],
    /// [`ContextStoreError::MalformedObject`],
    /// [`ContextStoreError::MetaMissing`], and the `SQLite` errors.
    pub(super) fn load(
        file: StoreFile,
        genesis_hash: [u8; 32],
        storage_key: StorageKey,
    ) -> Result<Self, ContextStoreError> {
        let mut store = Self {
            conn: file.conn,
            genesis_hash,
            state_key_seq: file.state_key_seq,
            keys: Keys::new(storage_key),
            write_count: 0,
            index: BTreeMap::new(),
            #[cfg(feature = "testing")]
            drop_probe: None,
        };
        store.load_current_rows()?;
        store.delete_other_seqs()?;
        Ok(store)
    }

    /// Reads every row of rows of `self.state_key_seq`, opens it, and fills
    /// the index and the write count.
    fn load_current_rows(&mut self) -> Result<(), ContextStoreError> {
        let state_key_seq = self.state_key_seq;
        let rows = Self::rows_of(&*self.guard()?, state_key_seq)?;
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
    fn rows_of(conn: &Connection, state_key_seq: u64) -> Result<Vec<RawRow>, ContextStoreError> {
        let mut stmt = conn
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
    /// one, in one transaction, then truncates the write-ahead log. Running
    /// it again after a failure, or when nothing is left to delete, is safe.
    fn delete_other_seqs(&self) -> Result<(), ContextStoreError> {
        self.in_transaction(
            "begin delete of other seqs",
            "commit delete of other seqs",
            |tx| {
                changes(
                    tx,
                    "DELETE FROM objects WHERE state_key_seq != ?1",
                    params![self.state_key_seq],
                )
                .map_err(sql("delete rows of other seqs"))?;
                changes(
                    tx,
                    "DELETE FROM wraps WHERE state_key_seq != ?1",
                    params![self.state_key_seq],
                )
                .map_err(sql("delete wraps of other seqs"))
            },
        )?;
        Self::truncate_wal(&*self.guard()?)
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
        changes(
            conn,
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
    pub(super) const fn state_key_seq(&self) -> u64 {
        self.state_key_seq
    }

    /// The genesis hash every row's `aad` binds, which a rotation's wrap
    /// also binds.
    #[must_use]
    pub(super) const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The number of AES-256-GCM seals under the current storage key.
    #[must_use]
    pub(super) const fn write_count(&self) -> u64 {
        self.write_count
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
    pub(super) fn put(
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
        self.in_transaction("begin write", "commit write", |tx| {
            Self::insert_row(tx, self.state_key_seq, kind.byte(), &row)?;
            Self::insert_row(tx, self.state_key_seq, META_KIND, &meta_row)
        })?;
        self.write_count = count;
        self.index.insert((kind, name.to_owned()), object_id);
        Ok(())
    }

    /// The value stored under `name` of `kind`, or `None`.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::ObjectOpenFailed`] when the row does not open,
    /// [`ContextStoreError::MalformedObject`] when its plaintext does not
    /// parse, and the `SQLite` errors.
    pub(super) fn get(
        &self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ContextStoreError> {
        let object_id = Self::object_id(&self.keys.id_key, name.as_bytes());
        let row = Self::read_raw(&*self.guard()?, self.state_key_seq, kind.byte(), &object_id)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (_, plaintext) = self.open_row(&self.keys.storage_key, self.state_key_seq, &row)?;
        let (_, value) = Self::split_object(self.state_key_seq, kind.byte(), &plaintext)?;
        Ok(Some(Zeroizing::new(value.to_vec())))
    }

    /// Deletes `name` of `kind`, and returns whether it was stored. A delete
    /// of an `OpenMLS` state object truncates the write-ahead log.
    ///
    /// # Errors
    ///
    /// The `SQLite` errors.
    pub(super) fn delete(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<bool, ContextStoreError> {
        let object_id = Self::object_id(&self.keys.id_key, name.as_bytes());
        let deleted = changes(
            &*self.guard()?,
            "DELETE FROM objects \
             WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
            params![self.state_key_seq, kind.byte(), object_id.as_slice()],
        )
        .map_err(sql("delete row"))?;
        self.index.remove(&(kind, name.to_owned()));
        if deleted > 0 && kind == ObjectKind::MlsState {
            Self::truncate_wal(&*self.guard()?)?;
        }
        Ok(deleted > 0)
    }

    /// Every stored name of `kind` that starts with `prefix`, in byte order,
    /// from the index; a closed store refuses as every operation does.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`] when the store is closed.
    pub(super) fn list_names(
        &self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<Vec<String>, ContextStoreError> {
        self.ensure_open()?;
        Ok(self
            .with_prefix(kind, prefix)
            .map(|(name, _)| name.clone())
            .collect())
    }

    /// Every indexed name of `kind` that starts with `prefix`, with its
    /// `object_id`, in byte order.
    fn with_prefix<'a>(
        &'a self,
        kind: ObjectKind,
        prefix: &'a str,
    ) -> impl Iterator<Item = (&'a String, &'a [u8; 32])> {
        self.index
            .range((kind, prefix.to_owned())..)
            .take_while(move |((k, name), _)| *k == kind && name.starts_with(prefix))
            .map(|((_, name), id)| (name, id))
    }

    /// Deletes every name of `kind` that starts with `prefix`, in one
    /// transaction, and returns how many it deleted.
    ///
    /// # Errors
    ///
    /// The `SQLite` errors.
    pub(super) fn delete_prefix(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<u64, ContextStoreError> {
        let doomed: Vec<(String, [u8; 32])> = self
            .with_prefix(kind, prefix)
            .map(|(name, id)| (name.clone(), *id))
            .collect();
        self.in_transaction("begin prefix delete", "commit prefix delete", |tx| {
            for (_, object_id) in &doomed {
                changes(
                    tx,
                    "DELETE FROM objects \
                     WHERE state_key_seq = ?1 AND object_kind = ?2 AND object_id = ?3",
                    params![self.state_key_seq, kind.byte(), object_id.as_slice()],
                )
                .map_err(sql("delete row"))?;
            }
            Ok(())
        })?;
        for (name, _) in &doomed {
            self.index.remove(&(kind, name.clone()));
        }
        if !doomed.is_empty() && kind == ObjectKind::MlsState {
            Self::truncate_wal(&*self.guard()?)?;
        }
        Ok(doomed.len() as u64)
    }

    /// The `state_key_seq` the next rotation moves to: the current one plus
    /// one. A stored `state_key_seq` is an `SQLite` `INTEGER`, at most
    /// 2^63 − 1, so the addition never saturates; 2^63 does not bind as an
    /// `INTEGER`, so a rotation from 2^63 − 1 fails with
    /// [`ContextStoreError::Sqlite`] and commits nothing.
    pub(super) const fn next_seq(&self) -> u64 {
        self.state_key_seq.saturating_add(1)
    }

    /// Re-seals every object under `new_key` at [`Self::next_seq`] and
    /// commits `new_wrap`, which the caller opened through custody, in the
    /// same transaction. At that commit the store adopts the new key, seq and
    /// rows, and the old storage key drops and wipes. It then deletes every
    /// row and wrap of every other seq and truncates the write-ahead log.
    ///
    /// A crash before the first transaction commits leaves the store at the
    /// old `state_key_seq`; a crash after it leaves two wraps, and an open
    /// then opens the new one and deletes the old.
    ///
    /// # Errors
    ///
    /// Before the commit: the errors of opening a stored row,
    /// [`ContextStoreError::WriteBoundReached`], and the `SQLite` errors; the
    /// store then stays at its old `state_key_seq` and nothing changed on
    /// disk. After the commit: [`ContextStoreError::OldSeqNotDeleted`], with
    /// the store at the new seq.
    pub(super) fn rotate(
        &mut self,
        new_key: StorageKey,
        new_wrap: StoredWrap,
    ) -> Result<FreshStorageKey, ContextStoreError> {
        let resealed = self.reseal_under(new_key, &new_wrap)?;
        self.adopt(resealed);
        self.delete_other_seqs()
            .map_err(|source| ContextStoreError::OldSeqNotDeleted {
                state_key_seq: self.state_key_seq,
                source: Box::new(source),
            })?;
        Ok(FreshStorageKey {
            state_key_seq: self.state_key_seq,
        })
    }

    /// Rotation's first transaction: every row re-sealed at
    /// [`Self::next_seq`], the new meta object, and the new wrap, inserted
    /// with a plain `INSERT` so it never replaces a stored wrap. Returns the
    /// new keys, the new ids and the new count, which [`Self::adopt`]
    /// installs.
    fn reseal_under(
        &self,
        new_key: StorageKey,
        new_wrap: &StoredWrap,
    ) -> Result<Resealed, ContextStoreError> {
        let current = self.state_key_seq;
        let new_seq = self.next_seq();
        let new_keys = Keys::new(new_key);
        let count = (self.index.len() as u64).saturating_add(1);
        if count > WRITE_BOUND {
            return Err(ContextStoreError::WriteBoundReached {
                state_key_seq: new_seq,
            });
        }
        let new_index = self.in_transaction("begin re-seal", "commit re-seal", |tx| {
            let mut new_index = BTreeMap::new();
            for ((kind, name), old_id) in &self.index {
                // The index names only stored rows, so a row it names and the
                // disk lacks was deleted by a party that writes the disk.
                let row = Self::read_raw(tx, current, kind.byte(), old_id)?.ok_or(
                    ContextStoreError::ObjectOpenFailed {
                        state_key_seq: current,
                        object_kind: kind.byte(),
                        object_id: *old_id,
                    },
                )?;
                let (_, plaintext) = self.open_row(&self.keys.storage_key, current, &row)?;
                let new_id = Self::object_id(&new_keys.id_key, name.as_bytes());
                let row = self.seal(
                    &new_keys.storage_key,
                    new_seq,
                    kind.byte(),
                    &new_id,
                    &plaintext,
                )?;
                Self::insert_row(tx, new_seq, kind.byte(), &row)?;
                new_index.insert((*kind, name.clone()), new_id);
            }
            let meta_row = self.sealed_meta(&new_keys, new_seq, count)?;
            Self::insert_row(tx, new_seq, META_KIND, &meta_row)?;
            changes(
                tx,
                "INSERT INTO wraps (state_key_seq, enc, ct) VALUES (?1, ?2, ?3)",
                params![new_seq, new_wrap.enc.as_slice(), new_wrap.ct.as_slice()],
            )
            .map_err(sql("insert wrap"))?;
            Ok(new_index)
        })?;
        Ok(Resealed {
            keys: new_keys,
            state_key_seq: new_seq,
            index: new_index,
            write_count: count,
        })
    }

    /// One stored row of `state_key_seq`, or `None`.
    fn read_raw(
        conn: &Connection,
        state_key_seq: u64,
        object_kind: u8,
        object_id: &[u8; 32],
    ) -> Result<Option<RawRow>, ContextStoreError> {
        conn.query_row(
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
        .optional()
        .map_err(sql("read row"))
    }

    /// Installs a completed re-seal; the old keys drop here and wipe.
    fn adopt(&mut self, resealed: Resealed) {
        self.keys = resealed.keys;
        self.state_key_seq = resealed.state_key_seq;
        self.index = resealed.index;
        self.write_count = resealed.write_count;
    }
}

/// A file opened for a new store, holding no wrap, before its wrap is
/// sealed.
pub(super) struct EmptyStoreFile {
    conn: GuardedConnection,
}

/// A store file opened and its highest wrap read, before that wrap opens.
pub(super) struct StoreFile {
    conn: GuardedConnection,
    /// The highest stored `state_key_seq`.
    pub(super) state_key_seq: u64,
    /// That seq's wrap.
    pub(super) wrap: StoredWrap,
}

/// What [`SealedStore::reseal_under`] committed.
struct Resealed {
    keys: Keys,
    state_key_seq: u64,
    index: BTreeMap<(ObjectKind, String), [u8; 32]>,
    write_count: u64,
}

#[cfg(test)]
#[path = "sealed_tests.rs"]
mod tests;
