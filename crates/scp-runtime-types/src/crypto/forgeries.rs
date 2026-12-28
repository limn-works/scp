//! Test support for composite signatures (`09-security-model.md` §9.5,
//! "Composite signature").
//!
//! It holds composite keys from fixed seeds, an `#active` composite
//! signature over a §9.5.1 preimage, and the three signatures PQ-014
//! criterion 1 has every family's verifier refuse.
//!
//! - [`Forgery::OverDigest`]: the key signs `SHA-256(preimage)`, the P-256
//!   construction §9.5 retired ("the signature adds no SHA-256 step of its
//!   own").
//! - [`Forgery::OtherContext`]: the key signs the preimage under another
//!   context string ("a signature made in one role fails in every other").
//! - [`Forgery::P384Only`]: the ML-DSA-87 part of a signature over another
//!   message, then the P-384 part of a signature over this preimage, so the
//!   P-384 part alone verifies ("A verifier accepts a signature only when
//!   both parts verify").
//!
//! Compiled only under `cfg(test)` or the `testing` feature, so no shipped
//! path reaches it.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeSignature, CompositeSigningKey, MLDSA87_SIGNATURE_LEN};
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The error these helpers return.
pub type ForgeryError = Box<dyn std::error::Error + Send + Sync>;

/// The composite key of the seed of 32 bytes `byte` (`byte` must not be 0,
/// whose all-zero seed `CompositeSeed::from_bytes` refuses).
///
/// # Errors
///
/// The seed's or the key derivation's error.
pub fn seeded_key(byte: u8) -> Result<CompositeSigningKey, ForgeryError> {
    Ok(CompositeSeed::from_bytes(&Zeroizing::new([byte; 32]))?.signing_key()?)
}

/// One of the three signatures every family's verifier refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forgery {
    /// A signature over the preimage's SHA-256.
    OverDigest,
    /// A signature over the preimage under another context string.
    OtherContext,
    /// A signature whose P-384 part alone verifies over the preimage.
    P384Only,
}

impl Forgery {
    /// The three forgeries.
    pub const ALL: [Self; 3] = [Self::OverDigest, Self::OtherContext, Self::P384Only];

    /// This forgery of `key`'s signature over `message`, signed under
    /// `context` where it signs at all.
    ///
    /// # Errors
    ///
    /// A signing or field error.
    pub fn sign(
        self,
        key: &CompositeSigningKey,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, ForgeryError> {
        let signature = match self {
            Self::OverDigest => key.sign(&Sha256::digest(message), context)?,
            Self::OtherContext => {
                let other = if context == SignatureContext::Host {
                    SignatureContext::Active
                } else {
                    SignatureContext::Host
                };
                key.sign(message, other)?
            }
            Self::P384Only => {
                let genuine = key.sign(message, context)?;
                let other = key.sign(b"another message", context)?;
                let mut spliced = other.as_bytes()[..MLDSA87_SIGNATURE_LEN].to_vec();
                spliced.extend_from_slice(&genuine.as_bytes()[MLDSA87_SIGNATURE_LEN..]);
                CompositeSignature::from_published_bytes(spliced)
            }
        };
        Ok(ScpSignature::from_composite(&signature)?)
    }
}

/// `key`'s signature over `message` under `context`, in its 4,732-byte field.
///
/// # Errors
///
/// A signing or field error.
pub fn sign(
    key: &CompositeSigningKey,
    message: &[u8],
    context: SignatureContext,
) -> Result<ScpSignature, ForgeryError> {
    Ok(ScpSignature::from_composite(&key.sign(message, context)?)?)
}

/// `key`'s `#active` signature over `message`.
///
/// # Errors
///
/// A signing or field error.
pub fn sign_active(
    key: &CompositeSigningKey,
    message: &[u8],
) -> Result<ScpSignature, ForgeryError> {
    sign(key, message, SignatureContext::Active)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each forgery fails verification over the preimage under the context,
    /// and the genuine signature passes.
    #[test]
    fn each_forgery_fails_and_the_genuine_signature_verifies() -> Result<(), ForgeryError> {
        let key = seeded_key(7)?;
        let public_key = key.public_key();
        let message = b"preimage";
        let genuine = sign_active(&key, message)?;
        scp_crypto::composite::verify(
            &public_key,
            message,
            SignatureContext::Active,
            genuine.signature(),
        )?;
        for forgery in Forgery::ALL {
            let forged = forgery.sign(&key, message, SignatureContext::Active)?;
            assert!(
                scp_crypto::composite::verify(
                    &public_key,
                    message,
                    SignatureContext::Active,
                    forged.signature()
                )
                .is_err(),
                "{forgery:?} verified"
            );
        }
        Ok(())
    }
}
