//! A running context's storage key through host custody (`05-contexts.md`
//! §5.16.2 items 8 and 9).
//!
//! The storage key is wrapped to the leaf operator's host wrapping key in
//! HPKE Auth mode, with that key as both sender and recipient, so only the
//! custody that holds it opens the wrap. Custody never exports the key: it
//! answers the two DH agreements the wrap needs through
//! [`KeyAgreementCustody`], and `scp_protocol::context::state_wrap` does the
//! rest over the DH outputs. [`wrap_storage_key`] opens every wrap it seals
//! before returning it, so no wrap that its custody cannot open is ever
//! stored.
//!
//! [`create_context_store`], [`open_context_store`] and
//! [`rotate_context_store`] drive [`ContextSealedStorage`] with these
//! wraps; each new storage key is 32 bytes from the operating system's random
//! source.

use std::path::Path;

use rand::RngCore;
use rand::rngs::OsRng;
mod sealed;

pub use self::sealed::{
    ContextSealedStorage, ContextStoreError, CreateStoreConfig, FreshStorageKey, ObjectKind,
    OpenStoreConfig, RotationInput, StorageKey, StoredWrap, WRAP_CT_LEN, WRAP_ENC_LEN, WRITE_BOUND,
    WrapOpener,
};
use scp_platform::traits::KeyHandle;
use scp_protocol::context::ContextError;
use scp_protocol::context::state_wrap::{self, StateWrapError, StorageKeyWrap};
use scp_protocol::crypto::hpke::p256::auth::AuthDh;
use scp_protocol::crypto::hpke::p256::{P256Point, ValidatedEnc};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::wrapping::{KeyAgreementCustody, custody_bounded};

/// Why a storage key was not wrapped or opened, or a store not created,
/// opened or rotated.
///
/// No variant carries a key, a DH output or a decrypted value.
#[derive(Debug, thiserror::Error)]
pub enum StorageKeyError {
    /// Custody refused a call or did not answer within the custody budget.
    #[error("host custody: {0}")]
    Custody(#[source] ContextError),

    /// Custody reported a public key that is not a valid P-256 point.
    #[error("host custody reported an invalid host wrapping key")]
    InvalidCustodyKey,

    /// The handle's public key is not the host wrapping key the wrap is
    /// addressed to.
    #[error("the custody handle does not hold the target host wrapping key")]
    HandleNotTarget,

    /// The HPKE seal or open failed.
    #[error(transparent)]
    Wrap(#[from] StateWrapError),

    /// A newly sealed wrap opened to another storage key.
    #[error("storage key wrap for state_key_seq {state_key_seq} opened to another key")]
    WrapSelfCheckFailed {
        /// The `state_key_seq` the wrap was for.
        state_key_seq: u64,
    },

    /// The store has no `state_key_seq` after its current one.
    #[error("state_key_seq is at its maximum")]
    SeqExhausted,

    /// The sealed store refused.
    #[error(transparent)]
    Store(#[from] ContextStoreError),
}

/// One DH agreement of `handle` with `peer`, under the custody budget.
async fn agree(
    custody: &dyn KeyAgreementCustody,
    handle: &KeyHandle,
    peer: &ValidatedEnc,
) -> Result<Zeroizing<[u8; 32]>, StorageKeyError> {
    custody_bounded(custody.dh_agree(handle, peer), "dh_agree")
        .await
        .map_err(StorageKeyError::Custody)
}

/// The public point of `handle`, under the custody budget.
async fn public_point(
    custody: &dyn KeyAgreementCustody,
    handle: &KeyHandle,
) -> Result<P256Point, StorageKeyError> {
    let public = custody_bounded(custody.public_key(handle), "public_key")
        .await
        .map_err(StorageKeyError::Custody)?;
    P256Point::try_from(public.as_bytes()).map_err(|_| StorageKeyError::InvalidCustodyKey)
}

/// Wraps `storage_key` for `state_key_seq` of the context `genesis_hash` to
/// `target`, the host wrapping key `handle` holds in `custody`.
///
/// It reads `handle`'s public key and refuses unless it is `target`, seals
/// with the DH of that key with itself, then opens the wrap through custody
/// and refuses unless it yields `storage_key`.
///
/// # Errors
///
/// [`StorageKeyError::HandleNotTarget`] when `handle` does not hold `target`;
/// [`StorageKeyError::WrapSelfCheckFailed`] or [`StorageKeyError::Wrap`] when
/// the new wrap does not open to `storage_key`; [`StorageKeyError::Custody`]
/// and [`StorageKeyError::InvalidCustodyKey`] when custody refuses, times
/// out, or reports an invalid key.
pub async fn wrap_storage_key(
    custody: &dyn KeyAgreementCustody,
    handle: &KeyHandle,
    target: &P256Point,
    genesis_hash: &[u8; 32],
    state_key_seq: u64,
    storage_key: &StorageKey,
) -> Result<StoredWrap, StorageKeyError> {
    if public_point(custody, handle).await? != *target {
        return Err(StorageKeyError::HandleNotTarget);
    }
    let dh_self = agree(custody, handle, &ValidatedEnc::from(*target)).await?;
    let wrap = state_wrap::seal_wrap(
        &dh_self,
        target,
        genesis_hash,
        state_key_seq,
        storage_key.as_bytes(),
    )?;
    let stored = StoredWrap {
        enc: *wrap.enc.as_bytes(),
        ct: wrap.ct,
    };
    let reopened = open_storage_key(
        custody,
        handle,
        target,
        genesis_hash,
        state_key_seq,
        &stored,
    )
    .await?;
    if !bool::from(reopened.as_bytes().ct_eq(storage_key.as_bytes())) {
        return Err(StorageKeyError::WrapSelfCheckFailed { state_key_seq });
    }
    Ok(stored)
}

/// Opens `wrap`, the wrap of `state_key_seq` of the context `genesis_hash`,
/// through the host wrapping key `host_wrap_key` that `handle` holds in
/// `custody`.
///
/// # Errors
///
/// [`StorageKeyError::Wrap`] when the wrap does not open or its `enc` is not
/// a valid point; [`StorageKeyError::Custody`] when custody refuses or times
/// out.
pub async fn open_storage_key(
    custody: &dyn KeyAgreementCustody,
    handle: &KeyHandle,
    host_wrap_key: &P256Point,
    genesis_hash: &[u8; 32],
    state_key_seq: u64,
    wrap: &StoredWrap,
) -> Result<StorageKey, StorageKeyError> {
    let enc = P256Point::try_from(wrap.enc)
        .map_err(|_| StorageKeyError::Wrap(StateWrapError::OpenFailed { state_key_seq }))?;
    let ephemeral = agree(custody, handle, &ValidatedEnc::from(enc)).await?;
    let sender = agree(custody, handle, &ValidatedEnc::from(*host_wrap_key)).await?;
    let key = state_wrap::open_wrap(
        AuthDh {
            ephemeral: &ephemeral,
            sender: &sender,
        },
        host_wrap_key,
        genesis_hash,
        state_key_seq,
        &StorageKeyWrap { enc, ct: wrap.ct },
    )?;
    Ok(StorageKey::from_bytes(key))
}

/// The host wrapping key, its custody and its handle: what opens and seals a
/// context store's wraps.
#[derive(Clone, Copy)]
pub struct HostWrapping<'a> {
    /// The custody that holds the host wrapping key.
    pub custody: &'a dyn KeyAgreementCustody,
    /// The custody's handle of the host wrapping key.
    pub handle: &'a KeyHandle,
    /// The host wrapping key's public point.
    pub host_wrap_key: &'a P256Point,
}

impl std::fmt::Debug for HostWrapping<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostWrapping")
            .field("host_wrap_key", self.host_wrap_key)
            .finish_non_exhaustive()
    }
}

/// Opens a store's wraps through [`HostWrapping`].
struct CustodyWrapOpener<'a> {
    host: HostWrapping<'a>,
    genesis_hash: [u8; 32],
}

impl WrapOpener for CustodyWrapOpener<'_> {
    type Error = StorageKeyError;

    async fn open_wrap(
        &self,
        state_key_seq: u64,
        wrap: &StoredWrap,
    ) -> Result<StorageKey, StorageKeyError> {
        open_storage_key(
            self.host.custody,
            self.host.handle,
            self.host.host_wrap_key,
            &self.genesis_hash,
            state_key_seq,
            wrap,
        )
        .await
    }
}

/// A new storage key: 32 bytes from the operating system's random source.
fn new_storage_key() -> StorageKey {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    StorageKey::from_bytes(bytes)
}

/// Creates the store of the context `genesis_hash` at `path`, under a new
/// storage key wrapped to `host.host_wrap_key` at `state_key_seq` 0.
///
/// # Errors
///
/// The errors of [`wrap_storage_key`], and [`StorageKeyError::Store`] when
/// the file already holds a store or does not open.
pub async fn create_context_store(
    host: HostWrapping<'_>,
    path: &Path,
    genesis_hash: [u8; 32],
) -> Result<ContextSealedStorage, StorageKeyError> {
    let storage_key = new_storage_key();
    let wrap = wrap_storage_key(
        host.custody,
        host.handle,
        host.host_wrap_key,
        &genesis_hash,
        0,
        &storage_key,
    )
    .await?;
    Ok(ContextSealedStorage::create(CreateStoreConfig {
        path,
        genesis_hash,
        storage_key,
        wrap,
    })?)
}

/// Opens the store of the context `genesis_hash` at `path`, opening its
/// highest wrap through `host`.
///
/// # Errors
///
/// [`StorageKeyError::Store`] with the store's refusal, among them
/// `ContextStoreError::WrapOpenFailed` when the highest wrap does not open
/// through `host`.
pub async fn open_context_store(
    host: HostWrapping<'_>,
    path: &Path,
    genesis_hash: [u8; 32],
) -> Result<ContextSealedStorage, StorageKeyError> {
    let opener = CustodyWrapOpener { host, genesis_hash };
    Ok(ContextSealedStorage::open(OpenStoreConfig { path, genesis_hash }, &opener).await?)
}

/// Rotates `store` to a new storage key at its next `state_key_seq`, wrapped
/// to `host.host_wrap_key`, which may be a host wrapping key other than the
/// one the current key is wrapped to.
///
/// # Errors
///
/// [`StorageKeyError::SeqExhausted`] at the last `state_key_seq`, the errors
/// of [`wrap_storage_key`], and [`StorageKeyError::Store`] when the store
/// refuses the rotation.
pub async fn rotate_context_store(
    store: &mut ContextSealedStorage,
    host: HostWrapping<'_>,
) -> Result<FreshStorageKey, StorageKeyError> {
    let new_seq = store
        .state_key_seq()
        .checked_add(1)
        .ok_or(StorageKeyError::SeqExhausted)?;
    let new_key = new_storage_key();
    let new_wrap = wrap_storage_key(
        host.custody,
        host.handle,
        host.host_wrap_key,
        store.genesis_hash(),
        new_seq,
        &new_key,
    )
    .await?;
    Ok(store.rotate(RotationInput {
        new_key,
        new_seq,
        new_wrap,
    })?)
}

#[cfg(all(test, feature = "testing"))]
#[path = "store/tests.rs"]
mod tests;
