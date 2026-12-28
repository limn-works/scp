//! SLH-DSA-SHA2-192s (FIPS 205), the recovery-key signature
//! (`09-security-model.md` §9.5 "Recovery signature"; ADR-073 decision 2).
//!
//! A pre-rotation key signs with the pure form of FIPS 205 `slh_sign`, in its
//! hedged mode, under the context string `SCP-RECOVERY-SIGNATURE-V1`. Its
//! security rests on SHA-2 alone, so a break of ML-DSA and P-384 together
//! leaves an owner able to install new keys.
//!
//! - A public key is [`PUBLIC_KEY_LEN`] (48) bytes, `PK.seed ‖ PK.root`.
//! - A signature is [`SIGNATURE_LEN`] (16,224) bytes. Both lengths are fixed,
//!   so neither carries a length prefix.
//! - A private key is built from `SK.seed`, `SK.prf` and `PK.seed`, 24 bytes
//!   each, which §9.5 "Keys from seeds" derives from a 32-byte
//!   [`crate::seed::RecoverySeed`]. This module defines no serialized private
//!   key: a custody stores the seed.
//!
//! [`SlhDsaSigningKey`] implements neither `Debug` nor `Serialize`:
//!
//! ```compile_fail,E0277
//! # fn f(key: &scp_crypto::slh_dsa::SlhDsaSigningKey) {
//! let _ = format!("{key:?}");
//! # }
//! ```
//!
//! A public key implements `Debug`, so the failure above comes from the
//! private key type alone:
//!
//! ```
//! # fn f(key: &scp_crypto::slh_dsa::SlhDsaSigningKey) {
//! let _ = format!("{:?}", key.public_key());
//! # }
//! ```

use rand_core::{OsRng, RngCore};
use slh_dsa::{Sha2_192s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::signature_context::SignatureContext;

/// Length of an SLH-DSA-SHA2-192s public key (§9.5).
pub const PUBLIC_KEY_LEN: usize = 48;

/// Length of an SLH-DSA-SHA2-192s signature (§9.5).
pub const SIGNATURE_LEN: usize = 16_224;

/// Length of each of `SK.seed`, `SK.prf` and `PK.seed`, the security
/// parameter `n` of SLH-DSA-SHA2-192s (FIPS 205 Table 2).
pub const SEED_PART_LEN: usize = 24;

/// The longest context string: FIPS 205 encodes its length in one byte.
const MAX_CONTEXT_LEN: usize = 255;

/// Errors from SLH-DSA-SHA2-192s. Each variant names one rejected input or
/// one failed check, and no variant carries secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SlhDsaError {
    /// A public key was not [`PUBLIC_KEY_LEN`] bytes.
    #[error("SLH-DSA-SHA2-192s public key must be {PUBLIC_KEY_LEN} bytes, got {0}")]
    PublicKeyLength(usize),
    /// A signature was not [`SIGNATURE_LEN`] bytes.
    #[error("SLH-DSA-SHA2-192s signature must be {SIGNATURE_LEN} bytes, got {0}")]
    SignatureLength(usize),
    /// The context was not [`SignatureContext::Recovery`], the one context a
    /// pre-rotation key signs under (§9.5 "Recovery signature").
    #[error("SLH-DSA-SHA2-192s signs only under the recovery context, not {0:?}")]
    NotRecoveryContext(SignatureContext),
    /// A context string was longer than 255 bytes.
    #[error("SLH-DSA context string must be at most 255 bytes, got {0}")]
    ContextTooLong(usize),
    /// The signature does not verify.
    #[error("SLH-DSA-SHA2-192s signature does not verify")]
    Rejected,
    /// The operating system's random source failed.
    #[error("operating system random source failed")]
    Randomness,
}

/// An SLH-DSA-SHA2-192s public key: `PK.seed ‖ PK.root`.
///
/// Every 48-byte string is a public key, so its length is its only check
/// (§9.5 "Key validation": a verifier MUST reject a recovery public key that is
/// not 48 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlhDsaPublicKey([u8; PUBLIC_KEY_LEN]);

impl core::fmt::Debug for SlhDsaPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SlhDsaPublicKey(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

impl SlhDsaPublicKey {
    /// Decodes a public key.
    ///
    /// # Errors
    ///
    /// [`SlhDsaError::PublicKeyLength`] for any length but 48.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SlhDsaError> {
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| SlhDsaError::PublicKeyLength(bytes.len()))
    }

    /// The 48-byte encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// The library's verifying key. Every 48-byte string decodes.
    fn verifying_key(&self) -> Result<VerifyingKey<Sha2_192s>, SlhDsaError> {
        VerifyingKey::<Sha2_192s>::try_from(self.0.as_slice())
            .map_err(|_| SlhDsaError::PublicKeyLength(PUBLIC_KEY_LEN))
    }
}

/// An SLH-DSA-SHA2-192s private key and its public key.
///
/// `slh_dsa::SigningKey` wipes `SK.seed` and `SK.prf` in its own `Drop` (its
/// `zeroize` feature), and the key is boxed, so moving this value copies a
/// pointer. Building the key leaves stack copies of the seeds that no `Drop`
/// reaches, and so does signing: the library holds the WOTS+ and FORS chain
/// secrets it derives from `SK.seed` on the stack, and the HMAC-SHA-512 state
/// keyed by `SK.prf` that computes the message randomizer, and wipes none of
/// them. The type implements neither `Debug`, `Clone` nor `Serialize`, and
/// no method returns its secret bytes.
pub struct SlhDsaSigningKey {
    key: Box<SigningKey<Sha2_192s>>,
    public: SlhDsaPublicKey,
}

impl SlhDsaSigningKey {
    /// Builds a key from `SK.seed`, `SK.prf` and `PK.seed` under FIPS 205
    /// `slh_keygen_internal`, the three values §9.5 "Keys from seeds" derives.
    pub(crate) fn from_fips205_seeds(
        sk_seed: &Zeroizing<[u8; SEED_PART_LEN]>,
        sk_prf: &Zeroizing<[u8; SEED_PART_LEN]>,
        pk_seed: &[u8; SEED_PART_LEN],
    ) -> Self {
        let key = Box::new(SigningKey::<Sha2_192s>::slh_keygen_internal(
            sk_seed.as_ref(),
            sk_prf.as_ref(),
            pk_seed,
        ));
        let verifying: &VerifyingKey<Sha2_192s> = (*key).as_ref();
        let mut public = [0u8; PUBLIC_KEY_LEN];
        public.copy_from_slice(&verifying.to_bytes());
        Self {
            key,
            public: SlhDsaPublicKey(public),
        }
    }

    /// The public key.
    #[must_use]
    pub const fn public_key(&self) -> SlhDsaPublicKey {
        self.public
    }

    /// Signs `message` under `context` in FIPS 205's hedged mode, drawing the
    /// 24-byte `addrnd` from the operating system's random source (§9.5).
    /// `context` must be [`SignatureContext::Recovery`].
    ///
    /// # Errors
    ///
    /// [`SlhDsaError::NotRecoveryContext`] for any other context, and
    /// [`SlhDsaError::Randomness`] when the random source fails.
    pub fn sign(
        &self,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<SlhDsaSignature, SlhDsaError> {
        let context = recovery_context(context)?;
        let mut addrnd = Zeroizing::new([0u8; SEED_PART_LEN]);
        OsRng
            .try_fill_bytes(addrnd.as_mut())
            .map_err(|_| SlhDsaError::Randomness)?;
        self.sign_under(message, context, &addrnd)
    }

    /// FIPS 205 `slh_sign` (pure) under context bytes and a given `addrnd`.
    fn sign_under(
        &self,
        message: &[u8],
        context: &[u8],
        addrnd: &[u8; SEED_PART_LEN],
    ) -> Result<SlhDsaSignature, SlhDsaError> {
        let signature = self
            .key
            .try_sign_with_context(message, context, Some(addrnd))
            .map_err(|_| SlhDsaError::ContextTooLong(context.len()))?;
        let mut out = Box::new([0u8; SIGNATURE_LEN]);
        out.copy_from_slice(&signature.to_bytes());
        Ok(SlhDsaSignature(out))
    }
}

/// An SLH-DSA-SHA2-192s signature, 16,224 bytes. Every 16,224-byte string
/// is one, because the algorithm has one signature length; [`verify`] decides
/// whether it verifies.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SlhDsaSignature(Box<[u8; SIGNATURE_LEN]>);

impl core::fmt::Debug for SlhDsaSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SlhDsaSignature(16224 bytes)")
    }
}

impl SlhDsaSignature {
    /// The signature a record carries as `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        let mut out = Box::new([0u8; SIGNATURE_LEN]);
        out.copy_from_slice(bytes);
        Self(out)
    }

    /// The encoded signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

/// Verifies an SLH-DSA-SHA2-192s signature over `message` under `context`
/// (§9.5 "Recovery signature"). A verifier passes
/// [`SignatureContext::Recovery`], the context of a pre-rotation key.
///
/// # Errors
///
/// [`SlhDsaError::NotRecoveryContext`] for any other context,
/// [`SlhDsaError::SignatureLength`] for a signature that is not 16,224 bytes,
/// and [`SlhDsaError::Rejected`] when the signature does not verify.
pub fn verify(
    key: &SlhDsaPublicKey,
    message: &[u8],
    context: SignatureContext,
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    verify_under(key, message, recovery_context(context)?, signature)
}

/// The context bytes of an SLH-DSA signature: the recovery context alone.
const fn recovery_context(context: SignatureContext) -> Result<&'static [u8], SlhDsaError> {
    match context {
        SignatureContext::Recovery => Ok(context.as_bytes()),
        SignatureContext::MlsSignContent
        | SignatureContext::Leaf
        | SignatureContext::Root
        | SignatureContext::Active
        | SignatureContext::Host
        | SignatureContext::Participation => Err(SlhDsaError::NotRecoveryContext(context)),
    }
}

/// FIPS 205 `slh_verify` (pure) under context bytes.
fn verify_under(
    key: &SlhDsaPublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), SlhDsaError> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(SlhDsaError::ContextTooLong(context.len()));
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(SlhDsaError::SignatureLength(signature.len()));
    }
    let parsed = Signature::<Sha2_192s>::try_from(signature)
        .map_err(|_| SlhDsaError::SignatureLength(signature.len()))?;
    key.verifying_key()?
        .try_verify_with_context(message, context, &parsed)
        .map_err(|_| SlhDsaError::Rejected)
}

#[cfg(test)]
mod tests;
