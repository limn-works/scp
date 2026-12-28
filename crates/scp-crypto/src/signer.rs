//! The signer abstractions (ADR-049 Decision 7a, signing through an erased
//! signer; ADR-073 decision 12).
//!
//! [`ScpSigner`] signs a 32-byte digest with Ed25519: the identity key of
//! main's production path, which SCP-406 replaces with the key-event
//! identity. [`CompositeSigner`] signs the full message, the §9.5.1 preimage
//! or an MLS `SignContent`, with a composite `id-MLDSA87-ECDSA-P384-SHA512`
//! key under the [`SignatureContext`] the caller names, never a digest of it,
//! and returns the 4,732-byte signature field (`09-security-model.md` §9.5).
//! [`DynScpSigner`] and [`DynCompositeSigner`] are their object-safe forms:
//! ADR-049 Decision 7a has the runtime carry a signer in actor commands as an
//! `Arc<dyn ...>`, and a blanket implementation makes every signer its
//! erased form.
//!
//! [`CompositeSigningKey`] implements [`CompositeSigner`] for a key held in
//! process. `scp_platform::CustodySigner` and
//! `scp_platform::CompositeCustodySigner` implement the two over a
//! `KeyCustody` handle and are the production signers. `LocalEd25519Signer`
//! signs with an in-process Ed25519 key and compiles only for tests and the
//! `testing` feature.

use core::future::Future;
use core::pin::Pin;

use crate::SignatureContext;
use crate::composite::{CompositePublicKey, CompositeSigningKey};
use crate::custody::CustodyFailure;
use crate::signature_field::ScpSignature;

/// The signature algorithm an [`ScpSigner`] produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigAlg {
    /// Ed25519 (RFC 8032): the 32-byte digest is the message RFC 8032 signs,
    /// the public key is 32 bytes, and the signature is the 64-byte `R ‖ S`.
    Ed25519,
}

/// Why a signer could not produce a signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignError {
    /// The key behind the signer is gone (destroyed, or its custody handle is
    /// no longer valid).
    #[error("signing key unavailable: {0}")]
    KeyUnavailable(String),
    /// The backend (software, keystore, secure enclave) failed to sign.
    #[error("signing backend failed: {0}")]
    Backend(String),
    /// The key custody refused to sign. The [`CustodyFailure`] keeps the
    /// custody's failure kind, which decides the error code a bridge reports.
    #[error("custody refused to sign: {0}")]
    Custody(CustodyFailure),
}

/// An Ed25519 signer whose key material stays with its owner.
///
/// Implementations must return exactly the signature form [`SigAlg`] documents
/// for [`ScpSigner::algorithm`], and must fail with a typed [`SignError`]
/// rather than return a placeholder signature.
pub trait ScpSigner: Send + Sync {
    /// The algorithm every signature from this signer uses.
    fn algorithm(&self) -> SigAlg;

    /// The public key, in the encoding [`SigAlg`] documents (32 bytes for
    /// Ed25519).
    fn public_key(&self) -> Vec<u8>;

    /// Signs the 32-byte `digest` and returns the 64-byte signature.
    ///
    /// # Errors
    ///
    /// [`SignError::Custody`] when the key custody refuses or fails;
    /// [`SignError::KeyUnavailable`] or [`SignError::Backend`] when another
    /// key owner cannot sign.
    fn sign(&self, digest: &[u8; 32]) -> impl Future<Output = Result<[u8; 64], SignError>> + Send;
}

/// The boxed future [`DynScpSigner::sign_boxed`] returns.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<[u8; 64], SignError>> + Send + 'a>>;

/// The object-safe form of [`ScpSigner`], for `Arc<dyn DynScpSigner>`.
///
/// [`ScpSigner::sign`] returns an `impl Future`, which makes [`ScpSigner`]
/// unusable as a trait object. This trait boxes that future by hand, because
/// scp-crypto stays a wasm-safe leaf with no `async-trait` dependency. Every
/// [`ScpSigner`] implements it through the blanket implementation below, so
/// implement [`ScpSigner`], never this trait.
pub trait DynScpSigner: Send + Sync {
    /// [`ScpSigner::algorithm`].
    fn algorithm(&self) -> SigAlg;

    /// [`ScpSigner::public_key`].
    fn public_key(&self) -> Vec<u8>;

    /// [`ScpSigner::sign`], with the future boxed.
    fn sign_boxed<'a>(&'a self, digest: &'a [u8; 32]) -> SignFuture<'a>;
}

impl<T: ScpSigner> DynScpSigner for T {
    fn algorithm(&self) -> SigAlg {
        ScpSigner::algorithm(self)
    }

    fn public_key(&self) -> Vec<u8> {
        ScpSigner::public_key(self)
    }

    fn sign_boxed<'a>(&'a self, digest: &'a [u8; 32]) -> SignFuture<'a> {
        Box::pin(ScpSigner::sign(self, digest))
    }
}

/// An Ed25519 signer over an in-process `ed25519_dalek::SigningKey`.
///
/// Tests use it where a raw key stood before ADR-049 Decision 7a. It compiles
/// only under `cfg(test)` and the `testing` feature, so no shipped build holds
/// an in-process signing key behind a signer. Its `Debug` output names the
/// public key and never the private key.
#[cfg(any(test, feature = "testing"))]
pub struct LocalEd25519Signer(ed25519_dalek::SigningKey);

#[cfg(any(test, feature = "testing"))]
impl LocalEd25519Signer {
    /// Wraps `key`.
    #[must_use]
    pub const fn new(key: ed25519_dalek::SigningKey) -> Self {
        Self(key)
    }

    /// Builds the signer whose RFC 8032 secret key is `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }
}

#[cfg(any(test, feature = "testing"))]
impl core::fmt::Debug for LocalEd25519Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalEd25519Signer")
            .field("public_key", self.0.verifying_key().as_bytes())
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "testing"))]
impl ScpSigner for LocalEd25519Signer {
    fn algorithm(&self) -> SigAlg {
        SigAlg::Ed25519
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }

    async fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
        use ed25519_dalek::Signer as _;
        Ok(self.0.sign(digest).to_bytes())
    }
}

/// A composite signer whose key material stays with its owner.
///
/// Implementations return the signature field of a composite signature over
/// exactly the `preimage` given, under `context`, or a typed [`SignError`];
/// never a placeholder.
pub trait CompositeSigner: Send + Sync {
    /// The composite public key every signature from this signer verifies
    /// under.
    fn public_key(&self) -> &CompositePublicKey;

    /// Signs `preimage` under `context` (§9.5) and returns the 4,732-byte
    /// signature field.
    ///
    /// # Errors
    ///
    /// [`SignError::Custody`] when the key custody refuses or fails;
    /// [`SignError::KeyUnavailable`] or [`SignError::Backend`] when another
    /// key owner cannot sign, a context the key does not take included.
    fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> impl Future<Output = Result<ScpSignature, SignError>> + Send;
}

/// The boxed future [`DynCompositeSigner::sign_boxed`] returns.
pub type CompositeSignFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ScpSignature, SignError>> + Send + 'a>>;

/// The object-safe form of [`CompositeSigner`], for `Arc<dyn DynCompositeSigner>`.
///
/// [`CompositeSigner::sign`] returns an `impl Future`, which makes [`CompositeSigner`]
/// unusable as a trait object. This trait boxes that future by hand, because
/// scp-crypto stays a wasm-safe leaf with no `async-trait` dependency. Every
/// [`CompositeSigner`] implements it through the blanket implementation below, so
/// implement [`CompositeSigner`], never this trait.
pub trait DynCompositeSigner: Send + Sync {
    /// [`CompositeSigner::public_key`].
    fn public_key(&self) -> &CompositePublicKey;

    /// [`CompositeSigner::sign`], with the future boxed.
    fn sign_boxed<'a>(
        &'a self,
        preimage: &'a [u8],
        context: SignatureContext,
    ) -> CompositeSignFuture<'a>;
}

impl<T: CompositeSigner> DynCompositeSigner for T {
    fn public_key(&self) -> &CompositePublicKey {
        CompositeSigner::public_key(self)
    }

    fn sign_boxed<'a>(
        &'a self,
        preimage: &'a [u8],
        context: SignatureContext,
    ) -> CompositeSignFuture<'a> {
        Box::pin(CompositeSigner::sign(self, preimage, context))
    }
}

/// The in-process signer: a [`CompositeSigningKey`] held in memory, which
/// only `CompositeSeed::signing_key` builds in a shipped build.
impl CompositeSigner for CompositeSigningKey {
    fn public_key(&self) -> &CompositePublicKey {
        self.public_key_ref()
    }

    async fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, SignError> {
        let signature = Self::sign(self, preimage, context)
            .map_err(|error| SignError::Backend(error.to_string()))?;
        ScpSignature::from_composite(&signature)
            .map_err(|error| SignError::Backend(error.to_string()))
    }
}

#[cfg(test)]
mod tests;
