//! The identity's MLKEM1024-P384 wrapping key (spec 09 §9.16.1, ADR-073).
//!
//! One identity has one wrapping key, published as the `0xFF01` leaf
//! extension in every context the identity joins. The runtime uses it to
//! open the HPKE-sealed sender keys addressed to the identity (§9.16.2) and,
//! at the Welcome join, the invitation bundle spec 05 §5.12.3.1 seals to it
//! (§9.16.2 Open). The supervisor holds it as an [`IdentityWrappingKey`]: a
//! custody, the custody's opaque handle, and the 1,665-byte public key.
//!
//! `KeyCustody` uses return-position `impl Trait`, so it is not object safe.
//! [`WrappingCustody`] is the object-safe slice of it the wrapping key needs.
//! The trait is sealed, so [`ErasedCustody`] is its only implementation and
//! any `KeyCustody` (test fakes included) reaches the supervisor through that
//! adapter. A bridge hands the supervisor a [`WrappingCustodySource`] that
//! finds an identity's custody by DID.
//!
//! [`DecapsulationCustody`] is the narrower slice a running context's storage
//! key wrap needs: a key's public key and its KEM decapsulation (ADR-073
//! decision 7), and no way to generate or destroy a key. It is a supertrait
//! of [`WrappingCustody`], so a `&dyn WrappingCustody` coerces to
//! `&dyn DecapsulationCustody`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use scp_crypto::CustodyFailure;
use scp_crypto::mlkem1024p384::{KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PublicKey};
use scp_did::DID;
use scp_platform::PlatformError;
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType, PublicKey};
use scp_protocol::context::ContextError;

use crate::context::actor::SIGN_TIMEOUT;
use crate::context::actor::signer::custody_timed_out;

/// A boxed custody future, the shape an object-safe async method returns.
pub type WrappingCustodyFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

mod sealed {
    /// Seals [`super::DecapsulationCustody`] and its subtrait
    /// [`super::WrappingCustody`]: only this module implements them.
    pub trait Sealed {}
}

/// The object-safe slice of `KeyCustody` that opens to a key it holds: the
/// key's public key and its MLKEM1024-P384 decapsulation.
///
/// Sealed: [`ErasedCustody`] is the only implementation.
pub trait DecapsulationCustody: sealed::Sealed + Send + Sync {
    /// The public key of `handle`.
    fn public_key<'a>(
        &'a self,
        handle: &'a KeyHandle,
    ) -> WrappingCustodyFuture<'a, Result<PublicKey, PlatformError>>;

    /// The KEM shared secret of `handle`'s private key and `enc`.
    fn decapsulate<'a>(
        &'a self,
        handle: &'a KeyHandle,
        enc: &'a MlKem1024P384Enc,
    ) -> WrappingCustodyFuture<'a, Result<KemSharedSecret, PlatformError>>;
}

/// The object-safe slice of `KeyCustody` the identity wrapping key uses.
///
/// Sealed: [`ErasedCustody`] is the only implementation, so every wrapping
/// key the supervisor holds goes through that adapter over some `KeyCustody`.
/// The seal says nothing about which `KeyCustody`: the adapter's field is
/// public and accepts any implementation, test custodies included.
pub trait WrappingCustody: DecapsulationCustody {
    /// Generates a [`KeyType::HpkeMlKem1024P384`] key in the operational role.
    fn generate_hpke_mlkem1024p384(
        &self,
    ) -> WrappingCustodyFuture<'_, Result<KeyHandle, PlatformError>>;

    /// Destroys `handle`'s key.
    fn destroy_key<'a>(
        &'a self,
        handle: &'a KeyHandle,
    ) -> WrappingCustodyFuture<'a, Result<(), PlatformError>>;
}

/// A `KeyCustody` seen through [`WrappingCustody`].
pub struct ErasedCustody<C: KeyCustody + 'static>(pub Arc<C>);

impl<C: KeyCustody + 'static> sealed::Sealed for ErasedCustody<C> {}

impl<C: KeyCustody + 'static> DecapsulationCustody for ErasedCustody<C> {
    fn public_key<'a>(
        &'a self,
        handle: &'a KeyHandle,
    ) -> WrappingCustodyFuture<'a, Result<PublicKey, PlatformError>> {
        Box::pin(self.0.public_key(handle))
    }

    fn decapsulate<'a>(
        &'a self,
        handle: &'a KeyHandle,
        enc: &'a MlKem1024P384Enc,
    ) -> WrappingCustodyFuture<'a, Result<KemSharedSecret, PlatformError>> {
        Box::pin(self.0.decapsulate(handle, enc.as_bytes()))
    }
}

impl<C: KeyCustody + 'static> WrappingCustody for ErasedCustody<C> {
    fn generate_hpke_mlkem1024p384(
        &self,
    ) -> WrappingCustodyFuture<'_, Result<KeyHandle, PlatformError>> {
        Box::pin(self.0.generate_keypair(KeyType::HpkeMlKem1024P384))
    }

    fn destroy_key<'a>(
        &'a self,
        handle: &'a KeyHandle,
    ) -> WrappingCustodyFuture<'a, Result<(), PlatformError>> {
        Box::pin(self.0.destroy_key(handle))
    }
}

/// Finds the custody that holds an identity's wrapping key. `None` means no
/// custody is registered for that identity, and the supervisor refuses to
/// build its actors.
pub type WrappingCustodySource =
    Arc<dyn Fn(&DID) -> Option<Arc<dyn WrappingCustody>> + Send + Sync>;

/// A source that answers every identity with `custody`.
#[must_use]
pub fn single_custody_source<C: KeyCustody + 'static>(custody: Arc<C>) -> WrappingCustodySource {
    let erased: Arc<dyn WrappingCustody> = Arc::new(ErasedCustody(custody));
    Arc::new(move |_owner: &DID| Some(Arc::clone(&erased)))
}

/// Awaits one custody call for at most [`SIGN_TIMEOUT`], the custody budget of
/// ADR-049 Decision 7a.
///
/// A timeout drops `call`; the host may still finish it. Only `generate`
/// creates anything, so only the wrapping-key create sequence (generate, read
/// the public key, store the record, and on a failed store remove the
/// record and destroy the key) can orphan a key: leave one in custody that no
/// record names and no live code holds a handle to, so nothing destroys it.
/// Each orphan is the cost of bounding a custody that does not answer or of a
/// store that fails, and none leaves a record naming a missing key. The
/// sequence orphans a key in exactly these cases:
///
/// - `generate` times out here and the host finishes it later.
/// - Runtime shutdown cancels the spawned create task after `generate`
///   returned a handle and before the record is stored, or before a failed
///   store's cleanup destroys the key: the task is dropped at an `.await`
///   and runs no cleanup.
/// - The destroy of an unrecorded key fails or times out (after a public
///   key that cannot be read, or after a failed store whose record was
///   removed); the destroy is best effort and only logs.
/// - The record write reports an error, its removal reports an error too,
///   and no record ends up stored (the write did not commit, or the removal
///   did): the key is kept, because the write may have committed and a
///   committed record must name a live key.
///
/// # Errors
///
/// [`ContextError::Custody`] with the custody's own kind when custody refuses,
/// and with kind [`scp_crypto::CustodyFailureKind::TimedOut`] (`SCP-CRYPTO-4062`) when it
/// does not answer in time.
pub(crate) async fn custody_bounded<T>(
    call: WrappingCustodyFuture<'_, Result<T, PlatformError>>,
    operation: &'static str,
) -> Result<T, ContextError> {
    match tokio::time::timeout(SIGN_TIMEOUT, call).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(ContextError::Custody(CustodyFailure::from(&e))),
        Err(_) => Err(custody_timed_out(operation)),
    }
}

/// Reads `handle`'s public key from `custody`, under the custody budget.
///
/// # Errors
///
/// [`ContextError::Custody`] if custody refuses or times out, and
/// [`ContextError::CryptoFailed`] if the key is not a valid 1,665-byte
/// MLKEM1024-P384 public key (§9.5).
async fn read_public_key(
    custody: &dyn WrappingCustody,
    handle: &KeyHandle,
) -> Result<MlKem1024P384PublicKey, ContextError> {
    let public = custody_bounded(custody.public_key(handle), "public_key").await?;
    MlKem1024P384PublicKey::from_bytes(public.as_bytes())
        .map_err(|e| ContextError::CryptoFailed(format!("custody wrapping public key: {e}")))
}

/// Destroys `handle`'s key in `custody`, best effort: the caller is already
/// failing, so a failure here is logged and not returned.
async fn destroy_handle(custody: &dyn WrappingCustody, handle: &KeyHandle) {
    if let Err(e) = custody_bounded(custody.destroy_key(handle), "destroy_key").await {
        tracing::warn!(error = %e, "destroying an unrecorded wrapping key failed");
    }
}

/// An identity's wrapping key: its custody, the custody's handle, and the
/// 1,665-byte MLKEM1024-P384 public key read from custody when the key was
/// loaded.
///
/// `Debug` prints only the public key's wrapping key id; the handle stays
/// out of logs.
pub struct IdentityWrappingKey {
    custody: Arc<dyn WrappingCustody>,
    handle: KeyHandle,
    public: MlKem1024P384PublicKey,
}

impl IdentityWrappingKey {
    /// A key whose public key `public` the caller has read from `custody`
    /// for `handle`.
    pub(crate) const fn new(
        custody: Arc<dyn WrappingCustody>,
        handle: KeyHandle,
        public: MlKem1024P384PublicKey,
    ) -> Self {
        Self {
            custody,
            handle,
            public,
        }
    }

    /// Generates a fresh `HpkeMlKem1024P384` key in `custody` and reads its
    /// public key, each under the custody budget.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::read_public`], and [`ContextError::Custody`] if
    /// the generation fails. A key whose public key cannot be read is
    /// destroyed (best effort) before the error returns.
    pub(crate) async fn generate(custody: Arc<dyn WrappingCustody>) -> Result<Self, ContextError> {
        let handle = custody_bounded(custody.generate_hpke_mlkem1024p384(), "generate").await?;
        match read_public_key(custody.as_ref(), &handle).await {
            Ok(public) => Ok(Self::new(custody, handle, public)),
            Err(e) => {
                destroy_handle(custody.as_ref(), &handle).await;
                Err(e)
            }
        }
    }

    /// The 1,665-byte public key published in `0xFF01`.
    #[must_use]
    pub const fn public(&self) -> &MlKem1024P384PublicKey {
        &self.public
    }

    /// Test-only reach into [`Self::handle`] for tests outside this crate.
    /// Compiled only under `testing`, so no production or bridge build
    /// reaches it (ADR-070 §4).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn handle_for_test(&self) -> &KeyHandle {
        Self::handle(self)
    }

    /// The custody handle of the private key.
    #[must_use]
    pub(crate) const fn handle(&self) -> &KeyHandle {
        &self.handle
    }

    /// Reads the public key from custody, under the custody budget.
    ///
    /// # Errors
    ///
    /// [`ContextError::Custody`] if custody refuses or times out, and
    /// [`ContextError::CryptoFailed`] if the key is not a valid 1,665-byte
    /// MLKEM1024-P384 public key (§9.5).
    pub(crate) async fn read_public(&self) -> Result<MlKem1024P384PublicKey, ContextError> {
        read_public_key(self.custody.as_ref(), &self.handle).await
    }

    scp_runtime_types::pub_under_testing! {
        /// The KEM shared secret of the private key and `enc`, decapsulated
        /// inside custody under the custody budget (ADR-073 decision 7).
        ///
        /// # Errors
        ///
        /// [`ContextError::Custody`] if custody refuses (key-not-found is
        /// `SCP-CRYPTO-4006`) or times out (`SCP-CRYPTO-4062`).
        ///
        /// `pub(crate)`; `pub` under `testing`, because `scp-runtime`'s actor-state tests run the decapsulation directly.
        pub(crate) async fn decapsulate(&self, enc: &MlKem1024P384Enc) -> Result<KemSharedSecret, ContextError> {
            custody_bounded(self.custody.decapsulate(&self.handle, enc), "decapsulate").await
        }
    }

    /// Destroys the key in custody, best effort: the caller is already
    /// failing, so a failure here is logged and not returned.
    pub(crate) async fn destroy(&self) {
        destroy_handle(self.custody.as_ref(), &self.handle).await;
    }
}

impl std::fmt::Debug for IdentityWrappingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityWrappingKey")
            .field(
                "wrapping_key_id",
                &hex::encode(
                    scp_protocol::crypto::hpke::mlkem1024p384::wrapping_key_id(&self.public)
                        .as_bytes(),
                ),
            )
            .finish_non_exhaustive()
    }
}

/// A custody-backed wrapping key generated in `custody`, for tests.
///
/// # Errors
///
/// The errors of `IdentityWrappingKey::generate`.
#[cfg(any(test, feature = "testing"))]
pub async fn test_wrapping_key<C: KeyCustody + 'static>(
    custody: &Arc<C>,
) -> Result<Arc<IdentityWrappingKey>, ContextError> {
    IdentityWrappingKey::generate(Arc::new(ErasedCustody(Arc::clone(custody))))
        .await
        .map(Arc::new)
}
