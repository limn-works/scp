//! A running context's sealed store and its storage key, wrapped through host
//! custody (`05-contexts.md` §5.16.2 items 8 and 9).
//!
//! The store draws every storage key from the operating system's random
//! source itself and wraps it to the leaf operator's host wrapping key in
//! HPKE Auth mode, with that key as both sender and recipient, so only the
//! custody that holds the key opens the wrap. Custody never exports the key:
//! it answers the DH agreements the wrap needs through
//! [`KeyAgreementCustody`], and `scp_protocol::context::state_wrap` does the
//! rest over the DH outputs. The store opens every wrap it seals through
//! custody before it keeps it, so it never keeps a wrap its custody cannot
//! open.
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
//! # use scp_platform::traits::KeyHandle;
//! # use scp_protocol::crypto::hpke::p256::P256Point;
//! # use scp_runtime_core::crypto::wrapping::KeyAgreementCustody;
//! # fn f<'a>(custody: &'a dyn KeyAgreementCustody, handle: &'a KeyHandle, key: P256Point) {
//! let host = scp_runtime_core::context::store::HostWrapping {
//!     custody,
//!     handle,
//!     host_wrap_key: key,
//! };
//! # }
//! ```
//!
//! ```compile_fail,E0624
//! // The store's own create takes a storage key and a wrap and is private;
//! // `create_context_store` is the only way to create a store.
//! let create = scp_runtime_core::context::store::ContextSealedStorage::create;
//! ```
//!
//! ```compile_fail,E0624
//! // The store's own rotation takes a storage key and a wrap and is private;
//! // `rotate_context_store` is the only rotation.
//! let rotate = scp_runtime_core::context::store::ContextSealedStorage::rotate;
//! ```
//!
//! The one path compiles (`tests/context_store_types.rs` runs it):
//!
//! ```no_run
//! # use scp_platform::traits::KeyHandle;
//! # use scp_runtime_core::crypto::wrapping::KeyAgreementCustody;
//! use scp_runtime_core::context::store::{
//!     ContextStoreConfig, HostWrapping, ObjectKind, create_context_store, open_context_store,
//!     rotate_context_store,
//! };
//! # async fn f(custody: &dyn KeyAgreementCustody, handle: &KeyHandle) -> Result<(), Box<dyn std::error::Error>> {
//! let host = HostWrapping::new(custody, handle).await?;
//! let config = ContextStoreConfig {
//!     path: "context.db".into(),
//!     genesis_hash: [0x47; 32],
//! };
//! let mut store = create_context_store(&host, config.clone()).await?;
//! store.put(ObjectKind::Chain, "entry/0", b"zero")?;
//! let fresh = rotate_context_store(&mut store, &host).await?;
//! assert_eq!(fresh.state_key_seq(), 1);
//! drop(store);
//! let store = open_context_store(&host, config).await?;
//! assert_eq!(store.state_key_seq(), 1);
//! # Ok(())
//! # }
//! ```

use std::path::PathBuf;

use scp_platform::traits::KeyHandle;
use scp_protocol::context::state_wrap::{self, StateWrapError, StorageKeyWrap};
use scp_protocol::crypto::hpke::p256::auth::AuthDh;
use scp_protocol::crypto::hpke::p256::{P256Point, ValidatedEnc};
use zeroize::Zeroizing;

pub use self::sealed::{
    ContextSealedStorage, ContextStoreError, FreshStorageKey, ObjectKind, WRITE_BOUND,
};
use self::sealed::{StorageKey, StoredWrap};
use crate::crypto::wrapping::{KeyAgreementCustody, custody_bounded};

mod sealed;

/// Which store to create or open.
#[derive(Clone, Debug)]
pub struct ContextStoreConfig {
    /// The store file.
    pub path: PathBuf,
    /// The context's genesis hash, bound into every row's `aad` and every
    /// wrap's `info`.
    pub genesis_hash: [u8; 32],
}

/// The host wrapping key that seals and opens a store's wraps: its custody,
/// the custody's handle, and the key's public point, which
/// [`HostWrapping::new`] reads from that custody for that handle.
pub struct HostWrapping<'a> {
    custody: &'a dyn KeyAgreementCustody,
    handle: &'a KeyHandle,
    host_wrap_key: P256Point,
}

impl std::fmt::Debug for HostWrapping<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostWrapping")
            .field("host_wrap_key", &self.host_wrap_key)
            .finish_non_exhaustive()
    }
}

impl<'a> HostWrapping<'a> {
    /// The host wrapping key that `handle` holds in `custody`.
    ///
    /// # Errors
    ///
    /// [`ContextStoreError::Custody`] when custody refuses or does not answer
    /// within the custody budget, and [`ContextStoreError::InvalidCustodyKey`]
    /// when it reports a public key that is not a valid P-256 point.
    pub async fn new(
        custody: &'a dyn KeyAgreementCustody,
        handle: &'a KeyHandle,
    ) -> Result<Self, ContextStoreError> {
        let public = custody_bounded(custody.public_key(handle), "public_key")
            .await
            .map_err(ContextStoreError::Custody)?;
        let host_wrap_key = P256Point::try_from(public.as_bytes())
            .map_err(|_| ContextStoreError::InvalidCustodyKey)?;
        Ok(Self {
            custody,
            handle,
            host_wrap_key,
        })
    }

    /// The host wrapping key's public point.
    #[must_use]
    pub const fn host_wrap_key(&self) -> &P256Point {
        &self.host_wrap_key
    }

    /// One DH agreement of the host wrapping key with `peer`, under the
    /// custody budget.
    async fn agree(&self, peer: &P256Point) -> Result<Zeroizing<[u8; 32]>, ContextStoreError> {
        let peer = ValidatedEnc::from(*peer);
        custody_bounded(self.custody.dh_agree(self.handle, &peer), "dh_agree")
            .await
            .map_err(ContextStoreError::Custody)
    }

    /// Wraps `storage_key` for `state_key_seq` of the context `genesis_hash`
    /// with the DH of the host wrapping key with itself, then opens the wrap
    /// through custody and returns it only if it opens.
    async fn wrap(
        &self,
        genesis_hash: &[u8; 32],
        state_key_seq: u64,
        storage_key: &StorageKey,
    ) -> Result<StoredWrap, ContextStoreError> {
        let dh_self = self.agree(&self.host_wrap_key).await?;
        let wrap = state_wrap::seal_wrap(
            &dh_self,
            &self.host_wrap_key,
            genesis_hash,
            state_key_seq,
            storage_key.as_bytes(),
        )
        .map_err(wrap_error)?;
        let stored = StoredWrap {
            enc: *wrap.enc.as_bytes(),
            ct: wrap.ct,
        };
        // An HPKE Auth open that succeeds returns the sealed storage key, so
        // the open alone shows that custody opens this wrap.
        self.open(genesis_hash, state_key_seq, &stored).await?;
        Ok(stored)
    }

    /// Opens `wrap`, the wrap of `state_key_seq` of the context
    /// `genesis_hash`.
    async fn open(
        &self,
        genesis_hash: &[u8; 32],
        state_key_seq: u64,
        wrap: &StoredWrap,
    ) -> Result<StorageKey, ContextStoreError> {
        let enc = P256Point::try_from(wrap.enc)
            .map_err(|_| ContextStoreError::WrapOpenFailed { state_key_seq })?;
        let ephemeral = self.agree(&enc).await?;
        let sender = self.agree(&self.host_wrap_key).await?;
        let key = state_wrap::open_wrap(
            AuthDh {
                ephemeral: &ephemeral,
                sender: &sender,
            },
            &self.host_wrap_key,
            genesis_hash,
            state_key_seq,
            &StorageKeyWrap { enc, ct: wrap.ct },
        )
        .map_err(wrap_error)?;
        Ok(StorageKey::from_bytes(key))
    }
}

/// A wrap failure as the store reports it.
fn wrap_error(error: StateWrapError) -> ContextStoreError {
    match error {
        StateWrapError::Seal {
            state_key_seq,
            source,
        } => ContextStoreError::WrapSealFailed {
            state_key_seq,
            source,
        },
        StateWrapError::OpenFailed { state_key_seq } => {
            ContextStoreError::WrapOpenFailed { state_key_seq }
        }
    }
}

/// Creates the store of `config.genesis_hash` at `config.path`, under a new
/// storage key wrapped to `host`'s host wrapping key at `state_key_seq` 0.
///
/// # Errors
///
/// [`ContextStoreError::Custody`] when custody refuses or does not answer
/// within the custody budget; [`ContextStoreError::WrapOpenFailed`] when the
/// new wrap does not open through custody;
/// [`ContextStoreError::StoreExists`] when the file already holds a store;
/// [`ContextStoreError::StoreInUse`] when the file is open as a store
/// elsewhere; and the connection and `SQLite` errors.
pub async fn create_context_store(
    host: &HostWrapping<'_>,
    config: ContextStoreConfig,
) -> Result<ContextSealedStorage, ContextStoreError> {
    let storage_key = StorageKey::random();
    let wrap = host.wrap(&config.genesis_hash, 0, &storage_key).await?;
    ContextSealedStorage::create(&config.path, config.genesis_hash, storage_key, wrap)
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
/// elsewhere; [`ContextStoreError::WalNotTruncated`] when the open's
/// write-ahead log truncate does not complete; and every refusal of the
/// store's open.
pub async fn open_context_store(
    host: &HostWrapping<'_>,
    config: ContextStoreConfig,
) -> Result<ContextSealedStorage, ContextStoreError> {
    let file = ContextSealedStorage::open_file(&config.path)?;
    let storage_key = host
        .open(&config.genesis_hash, file.state_key_seq, &file.wrap)
        .await?;
    ContextSealedStorage::load(file, config.genesis_hash, storage_key)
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
/// which the store is unchanged; and [`ContextStoreError::OldSeqNotDeleted`]
/// when the rotation committed but the cleanup of older seqs failed, after
/// which the store works at the new seq and returns no [`FreshStorageKey`].
pub async fn rotate_context_store(
    store: &mut ContextSealedStorage,
    host: &HostWrapping<'_>,
) -> Result<FreshStorageKey, ContextStoreError> {
    let new_seq = store.next_seq();
    let new_key = StorageKey::random();
    let new_wrap = host.wrap(store.genesis_hash(), new_seq, &new_key).await?;
    store.rotate(new_key, new_wrap)
}

#[cfg(all(test, feature = "testing"))]
#[path = "store/tests.rs"]
mod tests;
