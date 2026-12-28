//! A running context's sealed store and its storage key, wrapped through host
//! custody (`05-contexts.md` §5.16.2 items 8 and 9).
//!
//! The store draws every storage key from the operating system's random
//! source itself, seals it to the leaf operator's host wrapping key in
//! MLKEM1024-P384 Base mode, and has the host key sign the seal under the
//! host signature context (`09-security-model.md` §9.5), so only the custody
//! that holds the host wrapping key opens the wrap, and the store opens only
//! a wrap its own host key signed. Custody never exports either key: it
//! answers the decapsulation the open needs through [`DecapsulationCustody`],
//! the host key signs through a [`CompositeCommandSigner`], and
//! `scp_protocol::context::state_wrap` does the rest. The store verifies and
//! opens every wrap it seals before it keeps it, so it never keeps a wrap its
//! custody cannot open.
//!
//! [`create_context_store`], [`open_context_store`] and
//! [`rotate_context_store`] are the only ways to create, open and rotate a
//! store. Each takes a [`HostWrapping`], which reads its host wrapping key
//! from custody for its handle, so the key a wrap is sealed to and opened
//! with is always the handle's own. No public item takes or returns a storage
//! key or a wrap.
//!
//! These uses do not compile, each for the reason its error code names:
//!
//! ```compile_fail,E0603
//! // The storage key type is not public.
//! use scp_runtime_core::context::store::StorageKey;
//! ```
//!
//! ```compile_fail,E0451
//! // A `FreshStorageKey` comes only from a rotation.
//! let fresh = scp_runtime_core::context::store::FreshStorageKey { state_key_seq: 1 };
//! ```
//!
//! ```compile_fail,E0451
//! // A `HostWrapping` comes only from `HostWrapping::new`, which reads its
//! // key from custody.
//! # use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
//! # use scp_platform::traits::KeyHandle;
//! # use scp_runtime_core::context::actor::composite_signer::CompositeCommandSigner;
//! # use scp_runtime_core::crypto::wrapping::DecapsulationCustody;
//! # fn f<'a>(custody: &'a dyn DecapsulationCustody, handle: &'a KeyHandle, host_key: &'a CompositeCommandSigner, key: MlKem1024P384PublicKey) {
//! let host = scp_runtime_core::context::store::HostWrapping {
//!     custody,
//!     handle,
//!     host_key,
//!     host_wrap_key: key,
//! };
//! # }
//! ```
//!
//! ```compile_fail,E0603
//! // The synchronous body, whose create and rotate take a storage key and a
//! // wrap and whose every method blocks on file work, is private.
//! use scp_runtime_core::context::store::SealedStore;
//! ```
//!
//! ```compile_fail,E0308
//! // A store operation is async and runs on the blocking pool; no
//! // synchronous call returns its result.
//! # use scp_runtime_core::context::store::{ContextSealedStorage, ContextStoreError, ObjectKind};
//! # fn f(store: &mut ContextSealedStorage) {
//! let written: Result<(), ContextStoreError> = store.put(ObjectKind::Chain, "entry/0", b"zero");
//! # }
//! ```
//!
//! The one path compiles (`tests/context_store_types.rs` runs it):
//!
//! ```no_run
//! # use scp_platform::traits::KeyHandle;
//! # use scp_runtime_core::context::actor::composite_signer::CompositeCommandSigner;
//! # use scp_runtime_core::crypto::wrapping::DecapsulationCustody;
//! # use scp_sqlite_pools::ConnectionFence;
//! use scp_runtime_core::context::store::{
//!     ContextStoreConfig, HostWrapping, ObjectKind, create_context_store, open_context_store,
//!     rotate_context_store,
//! };
//! # async fn f(custody: &dyn DecapsulationCustody, handle: &KeyHandle, host_key: &CompositeCommandSigner, fence: ConnectionFence) -> Result<(), Box<dyn std::error::Error>> {
//! let host = HostWrapping::new(custody, handle, host_key).await?;
//! let config = ContextStoreConfig {
//!     path: "context.db".into(),
//!     genesis_hash: [0x47; 32],
//!     fence,
//! };
//! let mut store = create_context_store(&host, config.clone()).await?;
//! store.put(ObjectKind::Chain, "entry/0", b"zero").await?;
//! let fresh = rotate_context_store(&mut store, &host).await?;
//! assert_eq!(fresh.state_key_seq(), 1);
//! store.close().await?;
//! let store = open_context_store(&host, config).await?;
//! assert_eq!(store.state_key_seq(), 1);
//! # Ok(())
//! # }
//! ```

use std::path::PathBuf;

use scp_crypto::SignatureContext;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_platform::traits::KeyHandle;
use scp_protocol::context::state_wrap::{
    self, STORAGE_KEY_WRAP_LEN, StateWrapError, StorageKeyWrap,
};
use scp_sqlite_pools::{ConnectionEnd, ConnectionFence};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use self::sealed::{Closing, SealedStore, StorageKey, StoredWrap};
pub use self::sealed::{ContextStoreError, FreshStorageKey, ObjectKind, WRITE_BOUND};
use crate::context::actor::composite_signer::CompositeCommandSigner;
use crate::crypto::wrapping::{DecapsulationCustody, custody_bounded};

mod sealed;

/// Which store to create or open, and the connection fence it opens under.
#[derive(Clone, Debug)]
pub struct ContextStoreConfig {
    /// The store file.
    pub path: PathBuf,
    /// The context's genesis hash, bound into every row's `aad` and every
    /// wrap's `info`.
    pub genesis_hash: [u8; 32],
    /// The connection fence of the process's SDK instance or node, which
    /// tracks the store's connection. The store keeps it for as long as the
    /// connection is open; once the process begins to exit, every open and
    /// operation returns [`ContextStoreError::StoreClosed`] without running
    /// `SQLCipher` code (`17-persistence-and-storage.md` §17.6, Connections at
    /// Process Exit).
    pub fence: ConnectionFence,
}

/// The host keys that seal, sign and open a store's wraps.
///
/// They are the custody of the host wrapping key and its handle, the key's public key, which
/// [`HostWrapping::new`] reads from that custody for that handle, and the
/// signer of the host key, which signs each seal and whose public key each
/// open verifies the seal's signature under (`05-contexts.md` §5.16.2 item 8).
pub struct HostWrapping<'a> {
    custody: &'a dyn DecapsulationCustody,
    handle: &'a KeyHandle,
    host_key: &'a CompositeCommandSigner,
    host_wrap_key: MlKem1024P384PublicKey,
}

impl std::fmt::Debug for HostWrapping<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostWrapping")
            .field("host_key", self.host_key)
            .field("host_wrap_key", &self.host_wrap_key)
            .finish_non_exhaustive()
    }
}

impl<'a> HostWrapping<'a> {
    /// The host wrapping key that `handle` holds in `custody`, with
    /// `host_key`, the signer of the host key listed beside it.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::Custody`] when custody refuses or does not answer
    /// within the custody budget, and [`ContextStoreError::InvalidCustodyKey`]
    /// when it reports a public key that is not a valid MLKEM1024-P384 key
    /// (`09-security-model.md` §9.5).
    pub async fn new(
        custody: &'a dyn DecapsulationCustody,
        handle: &'a KeyHandle,
        host_key: &'a CompositeCommandSigner,
    ) -> Result<Self, ContextStoreError> {
        let public = custody_bounded(custody.public_key(handle), "public_key")
            .await
            .map_err(ContextStoreError::Custody)?;
        let host_wrap_key = MlKem1024P384PublicKey::from_bytes(public.as_bytes())
            .map_err(|_| ContextStoreError::InvalidCustodyKey)?;
        Ok(Self {
            custody,
            handle,
            host_key,
            host_wrap_key,
        })
    }

    /// The host wrapping key's public key.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &MlKem1024P384PublicKey {
        &self.host_wrap_key
    }

    /// Seals `storage_key` for `state_key_seq` of the context `genesis_hash`
    /// to the host wrapping key and has the host key sign the seal under the
    /// host context, then verifies and opens the wrap through custody and
    /// returns it only if it opens.
    async fn wrap(
        &self,
        genesis_hash: &[u8; 32],
        state_key_seq: u64,
        storage_key: &StorageKey,
    ) -> Result<StoredWrap, ContextStoreError> {
        let seal = state_wrap::seal_wrap(
            &self.host_wrap_key,
            genesis_hash,
            state_key_seq,
            storage_key.as_bytes(),
        )
        .map_err(wrap_error(state_key_seq))?;
        let signature = self
            .host_key
            .sign_bounded_message(
                &seal.signed_bytes(genesis_hash, state_key_seq),
                SignatureContext::Host,
            )
            .await
            .map_err(ContextStoreError::Custody)?;
        let bytes: Box<[u8; STORAGE_KEY_WRAP_LEN]> = StorageKeyWrap { seal, signature }
            .to_bytes()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| ContextStoreError::WrapOpenFailed { state_key_seq })?;
        let stored = StoredWrap(bytes);
        // An open that succeeds verified the host key's signature and
        // returned the sealed storage key, so it alone shows that custody
        // opens this wrap.
        self.open(genesis_hash, state_key_seq, &stored).await?;
        Ok(stored)
    }

    /// Verifies `wrap`, the wrap of `state_key_seq` of the context
    /// `genesis_hash`, under the host key, then opens it through one custody
    /// `decapsulate`.
    async fn open(
        &self,
        genesis_hash: &[u8; 32],
        state_key_seq: u64,
        wrap: &StoredWrap,
    ) -> Result<StorageKey, ContextStoreError> {
        let wrap =
            StorageKeyWrap::from_bytes(wrap.as_bytes()).map_err(wrap_error(state_key_seq))?;
        let verified = wrap
            .verify(self.host_key.public_key(), genesis_hash, state_key_seq)
            .map_err(wrap_error(state_key_seq))?;
        let shared = custody_bounded(
            self.custody.decapsulate(self.handle, verified.enc()),
            "decapsulate",
        )
        .await
        .map_err(ContextStoreError::Custody)?;
        let key = state_wrap::open_wrap(&shared, &verified).map_err(wrap_error(state_key_seq))?;
        Ok(StorageKey::from_bytes(key))
    }
}

/// A wrap failure of the wrap of `state_key_seq` as the store reports it:
/// a seal failure as itself, and a wrap that does not decode, verify or open
/// as [`ContextStoreError::WrapOpenFailed`].
fn wrap_error(state_key_seq: u64) -> impl Fn(StateWrapError) -> ContextStoreError {
    move |error| match error {
        StateWrapError::Seal {
            state_key_seq,
            source,
        } => ContextStoreError::WrapSealFailed {
            state_key_seq,
            source,
        },
        StateWrapError::Length(_)
        | StateWrapError::Enc
        | StateWrapError::SignatureField
        | StateWrapError::Signature { .. }
        | StateWrapError::OpenFailed { .. } => ContextStoreError::WrapOpenFailed { state_key_seq },
    }
}

/// A running context's sealed store, open on its file.
///
/// Every operation that touches the file or derives a key runs on tokio's
/// blocking pool and is awaited, so no async caller blocks a worker thread
/// on `SQLite` or AES work (`.docs/standards/rust.md`, blocking file work);
/// the synchronous body is private to this module. Every operation takes
/// `&mut self`: the store has one owner, which awaits one operation at a
/// time, so no operation runs while a rotation runs and no lock is needed.
///
/// A running context's actor owns its store and calls
/// `store.put(..).await`, `store.get(..).await`, `store.delete(..).await`
/// and `store.delete_prefix(..).await` from its handlers; no synchronous
/// call exists. An operation whose future is dropped before its file work
/// finishes loses only its own result: the work runs to its end and commits
/// or rolls back its own transaction, the store keeps that work's task, and
/// the next operation awaits the task and takes the body back before it
/// starts. The accessors report the state the last completed operation
/// left, so after a dropped rotation they report the old seq until the next
/// operation takes the body back.
///
/// The body, which holds the storage key and the id key inline, is boxed, so
/// a move to or from the blocking pool copies a pointer and leaves no key
/// bytes on a stack. A successful [`Self::close`] drops the body, so both
/// keys wipe at the close and not when the owner drops the handle.
pub struct ContextSealedStorage {
    body: Body,
    /// A test's probe of this handle's close (`probe_for_test`).
    #[cfg(feature = "testing")]
    probe: Option<CloseProbe>,
    /// The blocking task of an operation whose future was dropped; it
    /// returns the handle's next state when its work ends: the body, or
    /// [`Body::Closed`] after a close that succeeded.
    in_flight: Option<JoinHandle<Body>>,
    genesis_hash: [u8; 32],
    state_key_seq: u64,
    write_count: u64,
}

/// What a [`ContextSealedStorage`] holds.
enum Body {
    /// Open, with the store's body, which holds its keys and connection.
    Open(Box<SealedStore>),
    /// Closed by [`ContextSealedStorage::close`]; the body, with its keys,
    /// dropped on the blocking pool when the close succeeded, whether or not
    /// the close's future was still awaited.
    Closed,
    /// The body is on a blocking task, or was lost with one that panicked
    /// or was cancelled, which reported [`ContextStoreError::BlockingTaskFailed`]
    /// once, or dropped after a close that leaked its connection with its
    /// file lock.
    Lost,
}

impl Body {
    /// The state's name, for `Debug`.
    const fn name(&self) -> &'static str {
        match self {
            Self::Open(_) => "open",
            Self::Closed => "closed",
            Self::Lost => "lost",
        }
    }
}

impl std::fmt::Debug for ContextSealedStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSealedStorage")
            .field("body", &self.body.name())
            .field("in_flight", &self.in_flight.is_some())
            .field("state_key_seq", &self.state_key_seq)
            .field("write_count", &self.write_count)
            .finish_non_exhaustive()
    }
}

/// Runs `work` on the blocking pool and maps a task that did not complete.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ContextStoreError> + Send + 'static,
) -> Result<T, ContextStoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(ContextStoreError::BlockingTaskFailed)?
}

impl ContextSealedStorage {
    fn new(body: Box<SealedStore>) -> Self {
        Self {
            genesis_hash: *body.genesis_hash(),
            state_key_seq: body.state_key_seq(),
            write_count: body.write_count(),
            body: Body::Open(body),
            #[cfg(feature = "testing")]
            probe: None,
            in_flight: None,
        }
    }

    /// Keeps `body`, and the seq and count an open body holds.
    fn adopt(&mut self, body: Body) {
        if let Body::Open(open) = &body {
            self.state_key_seq = open.state_key_seq();
            self.write_count = open.write_count();
        }
        self.body = body;
    }

    /// Takes the handle's state back from the task of an operation whose
    /// future was dropped. Dropping this future while it awaits that task
    /// keeps the task, so a later call awaits it again.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::BlockingTaskFailed`] when that task panicked or
    /// was cancelled, which leaves the handle [`Body::Lost`].
    async fn take_back(&mut self) -> Result<(), ContextStoreError> {
        if let Some(task) = self.in_flight.as_mut() {
            let joined = task.await;
            self.in_flight = None;
            self.adopt(joined.map_err(ContextStoreError::BlockingTaskFailed)?);
        }
        Ok(())
    }

    /// The body, after [`Self::take_back`].
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::BlockingTaskFailed`] as [`Self::take_back`]
    /// reports it, and [`ContextStoreError::StoreClosed`] on a closed or lost
    /// handle.
    async fn settle(&mut self) -> Result<&mut SealedStore, ContextStoreError> {
        self.take_back().await?;
        match &mut self.body {
            Body::Open(body) => Ok(body),
            Body::Closed | Body::Lost => Err(ContextStoreError::StoreClosed),
        }
    }

    /// Moves the body onto the blocking pool, runs `work` on it there, and
    /// takes it back with the seq and count it left. The store keeps the
    /// task until it returns the body, and `work`'s result comes back over a
    /// oneshot, so a dropped future loses only that result. Named apart from
    /// the runtime's actor `run`, because `pipeline_wiring.rs`'s actor-turn
    /// scan resolves calls by name.
    async fn on_blocking_pool<T: Send + 'static>(
        &mut self,
        work: impl FnOnce(&mut SealedStore) -> Result<T, ContextStoreError> + Send + 'static,
    ) -> Result<T, ContextStoreError> {
        self.hand_off(move |mut body| {
            let result = work(&mut body);
            (Body::Open(body), result)
        })
        .await
    }

    /// Moves the body onto the blocking pool and runs `work` there, which
    /// consumes it and returns the handle's next state with its result; the
    /// handle adopts that state when the task ends, whether or not this
    /// future is still awaited.
    async fn hand_off<T: Send + 'static>(
        &mut self,
        work: impl FnOnce(Box<SealedStore>) -> (Body, Result<T, ContextStoreError>) + Send + 'static,
    ) -> Result<T, ContextStoreError> {
        self.settle().await?;
        // Until the task returns the body, the handle holds none.
        let body = match std::mem::replace(&mut self.body, Body::Lost) {
            Body::Open(body) => body,
            other => {
                self.body = other;
                return Err(ContextStoreError::StoreClosed);
            }
        };
        let (sender, mut receiver) = oneshot::channel();
        let task = self.in_flight.insert(tokio::task::spawn_blocking(move || {
            // A send fails only when the operation's future was dropped, and
            // that operation's result then has no reader.
            let (next, result) = work(body);
            if sender.send(result).is_err() {
                tracing::debug!("context store operation finished after its caller dropped it");
            }
            next
        }));
        let joined = task.await;
        self.in_flight = None;
        self.adopt(joined.map_err(ContextStoreError::BlockingTaskFailed)?);
        // The task sends before it returns the body, and this future holds
        // the receiver, so a task that returned the body has sent. A task
        // that did not send panicked, which the join above already reported.
        receiver
            .try_recv()
            .map_err(|_| ContextStoreError::StoreClosed)?
    }

    /// The current `state_key_seq`.
    #[must_use]
    pub const fn state_key_seq(&self) -> u64 {
        self.state_key_seq
    }

    /// The genesis hash every row's `aad` and every wrap's `info` binds.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The number of AES-256-GCM seals under the current storage key.
    #[must_use]
    pub const fn write_count(&self) -> u64 {
        self.write_count
    }

    /// Seals `value` under `name` of `kind` and replaces any earlier value of
    /// that name, in one transaction with the meta object's rewrite.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::NameTooLong`] for a name over 65,535 bytes,
    /// [`ContextStoreError::WriteBoundReached`] when the write's two seals
    /// would make the count reach 2^32, [`ContextStoreError::StoreClosed`],
    /// [`ContextStoreError::BlockingTaskFailed`], and the `SQLite` errors.
    pub async fn put(
        &mut self,
        kind: ObjectKind,
        name: &str,
        value: &[u8],
    ) -> Result<(), ContextStoreError> {
        let name = name.to_owned();
        let value = Zeroizing::new(value.to_vec());
        self.on_blocking_pool(move |body| body.put(kind, &name, &value))
            .await
    }

    /// The value stored under `name` of `kind`, or `None`.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::ObjectOpenFailed`] when the row does not open,
    /// [`ContextStoreError::MalformedObject`] when its plaintext does not
    /// parse, [`ContextStoreError::StoreClosed`],
    /// [`ContextStoreError::BlockingTaskFailed`], and the `SQLite` errors.
    pub async fn get(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ContextStoreError> {
        let name = name.to_owned();
        self.on_blocking_pool(move |body| body.get(kind, &name))
            .await
    }

    /// Deletes `name` of `kind`, and returns whether it was stored. A delete
    /// of an `OpenMLS` state object truncates the write-ahead log.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::WalNotTruncated`],
    /// [`ContextStoreError::StoreClosed`],
    /// [`ContextStoreError::BlockingTaskFailed`], and the `SQLite` errors.
    pub async fn delete(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<bool, ContextStoreError> {
        let name = name.to_owned();
        self.on_blocking_pool(move |body| body.delete(kind, &name))
            .await
    }

    /// Every stored name of `kind` that starts with `prefix`, in byte order.
    /// It reads the in-memory index and runs no statement; it is async only
    /// to take the body back first from an operation whose future was
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::StoreClosed`] after [`Self::close`], once the
    /// process has begun to exit, and after a panicked operation;
    /// [`ContextStoreError::BlockingTaskFailed`]; and
    /// [`ContextStoreError::Connection`] when the connection's lock was
    /// poisoned.
    pub async fn list_names(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<Vec<String>, ContextStoreError> {
        self.settle().await?.list_names(kind, prefix)
    }

    /// Truncates the write-ahead log and closes the store's connection, so
    /// its connection fence stops tracking it, then drops the store's body,
    /// so its storage key and id key wipe here. Every later operation
    /// returns [`ContextStoreError::StoreClosed`]. It never fences the
    /// fence: only process exit does (`17-persistence-and-storage.md`
    /// §17.6). A close of a closed store returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::WalNotTruncated`] and the `SQLite` errors of the
    /// truncate, after each of which the store stays open with its body;
    /// [`ContextStoreError::Connection`] when `SQLite` refuses the close or
    /// the connection fence has begun the process's exit, after which the
    /// connection is leaked with its file lock and the body has dropped;
    /// [`ContextStoreError::StoreClosed`] on a handle a panicked or
    /// cancelled operation lost, or a close leaked; and
    /// [`ContextStoreError::BlockingTaskFailed`].
    pub async fn close(&mut self) -> Result<(), ContextStoreError> {
        #[cfg(feature = "testing")]
        if let Some(probe) = self.probe.as_mut()
            && probe.note_close()
        {
            return self
                .close_with(|body| Closing::Kept(body, CloseProbe::armed_failure()))
                .await;
        }
        self.close_with(SealedStore::close).await
    }

    /// Ends the store: runs [`Self::close`], and when that close fails, ends
    /// the body's connection on the blocking pool with
    /// `GuardedConnection::close_or_leak` and drops the body, so the storage
    /// key and id key wipe and no connection outlives the handle. Every path
    /// that ends a running context's store calls it.
    ///
    /// The report says whether the store's file lock is released.
    pub async fn end(mut self) -> StoreEnd {
        match self.close().await {
            Ok(()) => StoreEnd::Closed,
            Err(error) => {
                let lock = self.end_body().await;
                StoreEnd::NotClosed { error, lock }
            }
        }
    }

    /// Ends the body after a close that failed, and reports the lock.
    async fn end_body(&mut self) -> StoreLock {
        match std::mem::replace(&mut self.body, Body::Closed) {
            Body::Open(body) => {
                match tokio::task::spawn_blocking(move || body.end_connection()).await {
                    Ok(ConnectionEnd::Closed) => StoreLock::Released,
                    // A task that did not return dropped the body without a
                    // report of how its connection ended.
                    Ok(ConnectionEnd::Leaked(_)) | Err(_) => StoreLock::HeldUntilProcessExit,
                }
            }
            Body::Closed => StoreLock::Released,
            // The close leaked the connection with its lock, or the body
            // dropped with a panicked or cancelled operation, which reported
            // nothing of how its connection ended.
            Body::Lost => StoreLock::HeldUntilProcessExit,
        }
    }

    /// [`Self::close`], with `close` ending the body on the blocking pool.
    /// A close that ended the connection leaves the handle [`Body::Closed`];
    /// one that kept it leaves the body; one that leaked it leaves
    /// [`Body::Lost`], which [`Self::end`] reports as a held lock.
    async fn close_with(
        &mut self,
        close: impl FnOnce(Box<SealedStore>) -> Closing + Send + 'static,
    ) -> Result<(), ContextStoreError> {
        self.take_back().await?;
        if matches!(self.body, Body::Closed) {
            return Ok(());
        }
        self.hand_off(move |body| match close(body) {
            Closing::Closed => (Body::Closed, Ok(())),
            Closing::Kept(body, error) => (Body::Open(body), Err(error)),
            Closing::Leaked(error) => (Body::Lost, Err(error)),
        })
        .await
    }

    /// Deletes every name of `kind` that starts with `prefix`, in one
    /// transaction, and returns how many it deleted. A delete of `OpenMLS`
    /// state objects truncates the write-ahead log.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::WalNotTruncated`],
    /// [`ContextStoreError::StoreClosed`],
    /// [`ContextStoreError::BlockingTaskFailed`], and the `SQLite` errors.
    pub async fn delete_prefix(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<u64, ContextStoreError> {
        let prefix = prefix.to_owned();
        self.on_blocking_pool(move |body| body.delete_prefix(kind, &prefix))
            .await
    }
}

impl Drop for ContextSealedStorage {
    /// Drops an open body, and the body an operation's task holds, on the
    /// blocking pool when a tokio runtime is current, because a
    /// connection's close runs `SQLite` file work (a write-ahead-log
    /// checkpoint), which no async worker thread runs. A dropped
    /// `JoinHandle` of a finished task drops the task's output on the
    /// dropping thread, so a spawned task awaits an operation's task and
    /// drops the body it returns on the blocking pool. With no runtime
    /// current, the open body drops here and the operation's task keeps its
    /// output. This covers a handle dropped open: a panic that unwinds its
    /// owner, or a future dropped before it ended the store, with or without
    /// an operation in flight.
    fn drop(&mut self) {
        let open = match std::mem::replace(&mut self.body, Body::Closed) {
            Body::Open(body) => Some(body),
            Body::Closed | Body::Lost => None,
        };
        let in_flight = self.in_flight.take();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            drop(open);
            drop(in_flight);
            return;
        };
        if let Some(body) = open {
            drop(runtime.spawn_blocking(move || drop(body)));
        }
        if let Some(task) = in_flight {
            drop(runtime.spawn(async move {
                // A task that panicked or was cancelled has no body to drop.
                if let Ok(body) = task.await {
                    drop(tokio::task::spawn_blocking(move || drop(body)));
                }
            }));
        }
    }
}

/// How [`ContextSealedStorage::end`] ended a store.
#[derive(Debug)]
pub enum StoreEnd {
    /// The store closed: its write-ahead log was truncated and its connection
    /// closed, and its file lock is released.
    Closed,
    /// The close failed; the store's body has dropped, with its keys.
    NotClosed {
        /// Why the close failed.
        error: ContextStoreError,
        /// Whether the store's file lock is released.
        lock: StoreLock,
    },
}

/// Whether a store that did not close holds its file's lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreLock {
    /// The connection closed, so the file opens again.
    Released,
    /// The store cannot show the lock released: `SQLite` refused the close,
    /// or the fence had begun, and the connection was leaked with its lock
    /// (`17-persistence-and-storage.md` §17.6, "A refused close keeps the
    /// lock"); or an operation that panicked dropped the connection and
    /// reported nothing of how it ended. Treat the file as locked until the
    /// process exits.
    HeldUntilProcessExit,
}

/// A test's probe of one store handle, from
/// [`ContextSealedStorage::probe_for_test`] (`testing` only; no production
/// build compiles it).
#[cfg(feature = "testing")]
#[derive(Debug)]
pub struct StoreProbe {
    close_ran: Option<oneshot::Receiver<()>>,
    closed: Option<bool>,
    dropped_on: Option<oneshot::Receiver<std::thread::ThreadId>>,
    /// The thread the body dropped on, once heard.
    dropped: Option<std::thread::ThreadId>,
}

/// Whether a probed store's next close runs or fails.
#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeClose {
    /// The next close runs as it would.
    Real,
    /// The next close returns `ContextStoreError::WalNotTruncated`, built
    /// without `SQLite`, and leaves the connection untouched.
    Fail,
}

/// The handle's side of a [`StoreProbe`].
#[cfg(feature = "testing")]
struct CloseProbe {
    armed: bool,
    close_ran: Option<oneshot::Sender<()>>,
}

#[cfg(feature = "testing")]
impl CloseProbe {
    /// Records that a close ran, and returns whether this close is armed to
    /// fail; only the first close after the probe is.
    fn note_close(&mut self) -> bool {
        if let Some(sender) = self.close_ran.take() {
            let _no_reader = sender.send(());
        }
        std::mem::take(&mut self.armed)
    }

    /// The error an armed close returns.
    const fn armed_failure() -> ContextStoreError {
        ContextStoreError::WalNotTruncated {
            busy: 1,
            log: 2,
            checkpointed: 0,
        }
    }
}

#[cfg(feature = "testing")]
impl StoreProbe {
    /// Waits until the store's close ran, `true`, or the handle dropped with
    /// no close, `false`. A wait dropped before it ends loses nothing: the
    /// next call waits on.
    pub async fn close_ran(&mut self) -> bool {
        if let Some(receiver) = self.close_ran.as_mut() {
            self.closed = Some(receiver.await.is_ok());
            self.close_ran = None;
        }
        self.closed.unwrap_or(false)
    }

    /// Waits until the store's body dropped, and returns the thread it
    /// dropped on; `None` when the handle held no open body at the probe. A
    /// wait dropped before it ends loses nothing.
    pub async fn dropped_on(&mut self) -> Option<std::thread::ThreadId> {
        if let Some(receiver) = self.dropped_on.as_mut() {
            self.dropped = receiver.await.ok();
            self.dropped_on = None;
        }
        self.dropped
    }
}

#[cfg(feature = "testing")]
impl ContextSealedStorage {
    /// Probes this handle: the probe reports whether a close ran and on which
    /// thread the body dropped, and with [`ProbeClose::Fail`] the next close
    /// returns `ContextStoreError::WalNotTruncated` through the private
    /// `close_with`, without touching the connection.
    pub fn probe_for_test(&mut self, close: ProbeClose) -> StoreProbe {
        let (close_tx, close_rx) = oneshot::channel();
        let (drop_tx, drop_rx) = oneshot::channel();
        if let Body::Open(body) = &mut self.body {
            body.drop_probe = Some(sealed::DropProbe(Some(drop_tx)));
        }
        self.probe = Some(CloseProbe {
            armed: close == ProbeClose::Fail,
            close_ran: Some(close_tx),
        });
        StoreProbe {
            close_ran: Some(close_rx),
            closed: None,
            dropped_on: Some(drop_rx),
            dropped: None,
        }
    }
}

/// Creates the store of `config.genesis_hash` at `config.path`, under a new
/// storage key wrapped to `host`'s host wrapping key at `state_key_seq` 0.
///
/// The file opens before custody seals the wrap, so a fence that has begun
/// exit, a file that holds a store, and a file open elsewhere each refuse
/// with no custody call. A wrap that fails, or a future dropped before the
/// store is written, leaves the file with no wrap, which a later create
/// takes. If the returned future is dropped while the last file work runs,
/// that work finishes: the file then holds a store whose wrap opens through
/// `host`, which [`open_context_store`] opens.
///
/// # Errors
///
/// [`ContextStoreError::Custody`] when custody refuses or does not answer
/// within the custody budget; [`ContextStoreError::WrapOpenFailed`] when the
/// new wrap does not open through custody;
/// [`ContextStoreError::StoreExists`] when the file already holds a store;
/// [`ContextStoreError::StoreInUse`] when the file is open as a store
/// elsewhere; [`ContextStoreError::WalUnavailable`] when the file does not
/// take the write-ahead log; [`ContextStoreError::StoreClosed`] once the
/// process has begun to exit; [`ContextStoreError::BlockingTaskFailed`]; and
/// the connection and `SQLite` errors.
pub async fn create_context_store(
    host: &HostWrapping<'_>,
    config: ContextStoreConfig,
) -> Result<ContextSealedStorage, ContextStoreError> {
    let ContextStoreConfig {
        path,
        genesis_hash,
        fence,
    } = config;
    // The file opens, and a fence that has begun exit or a file that holds a
    // store refuses, before custody seals a wrap.
    let file = blocking(move || SealedStore::create_file(&fence, &path)).await?;
    let storage_key = StorageKey::random();
    let wrap = host.wrap(&genesis_hash, 0, &storage_key).await?;
    let store =
        blocking(move || SealedStore::create(file, genesis_hash, storage_key, &wrap).map(Box::new))
            .await?;
    Ok(ContextSealedStorage::new(store))
}

/// Opens the store of `config.genesis_hash` at `config.path`, opening its
/// highest wrap through `host`.
///
/// # Errors
///
/// [`ContextStoreError::Custody`] when custody refuses or does not answer
/// within the custody budget; [`ContextStoreError::WrapOpenFailed`] when the
/// highest wrap does not open through `host`, in which case the store deleted
/// nothing and tried no lower `state_key_seq`;
/// [`ContextStoreError::StoreInUse`] when the file is open as a store
/// elsewhere; [`ContextStoreError::WalUnavailable`] when the file does not
/// take the write-ahead log; [`ContextStoreError::WalNotTruncated`] when the
/// open's write-ahead log truncate does not complete;
/// [`ContextStoreError::StoreClosed`] once the process has begun to exit;
/// [`ContextStoreError::BlockingTaskFailed`]; and every refusal of the
/// store's open.
pub async fn open_context_store(
    host: &HostWrapping<'_>,
    config: ContextStoreConfig,
) -> Result<ContextSealedStorage, ContextStoreError> {
    let ContextStoreConfig {
        path,
        genesis_hash,
        fence,
    } = config;
    let file = blocking(move || SealedStore::open_file(&fence, &path)).await?;
    let storage_key = host
        .open(&genesis_hash, file.state_key_seq, &file.wrap)
        .await?;
    let store =
        blocking(move || SealedStore::load(file, genesis_hash, storage_key).map(Box::new)).await?;
    Ok(ContextSealedStorage::new(store))
}

/// Rotates `store` to a new storage key at its next `state_key_seq`, wrapped
/// to `host`'s host wrapping key, which may be a host wrapping key other than
/// the one the current key is wrapped to.
///
/// # Errors
///
/// [`ContextStoreError::Custody`] when custody refuses or does not answer
/// within the custody budget; [`ContextStoreError::WrapOpenFailed`] when the
/// new wrap does not open through custody; the re-seal's refusals, after
/// which the store is unchanged; [`ContextStoreError::OldSeqNotDeleted`]
/// when the rotation committed but the cleanup of older seqs failed, after
/// which the store works at the new seq and returns no [`FreshStorageKey`];
/// [`ContextStoreError::StoreClosed`] on a closed, lost or fenced store,
/// before any custody call; and [`ContextStoreError::BlockingTaskFailed`].
pub async fn rotate_context_store(
    store: &mut ContextSealedStorage,
    host: &HostWrapping<'_>,
) -> Result<FreshStorageKey, ContextStoreError> {
    // A closed, lost or fenced store refuses before custody seals a wrap.
    let body = store.settle().await?;
    body.ensure_open()?;
    let new_seq = body.next_seq();
    let new_key = StorageKey::random();
    let new_wrap = host.wrap(&store.genesis_hash, new_seq, &new_key).await?;
    // `&mut store` is held from reading the next seq to the rotation's end,
    // so the wrap is sealed for the seq the rotation commits.
    store
        .on_blocking_pool(move |body| body.rotate(new_key, &new_wrap))
        .await
}

#[cfg(all(test, feature = "testing"))]
#[path = "store/tests.rs"]
mod tests;
