//! Test support: composite signatures and the three forgeries.
//!
//! It signs a §9.5.1 preimage under `#active`, and it makes the three
//! signatures PQ-014 criterion 1 has every family's verifier refuse
//! (`09-security-model.md` §9.5, "Composite signature"):
//!
//! - [`Forgery::OverDigest`]: the key signs `SHA-256(preimage)`, the P-256
//!   construction §9.5 retired ("the signature adds no SHA-256 step of its
//!   own").
//! - [`Forgery::OtherContext`]: the key signs the preimage under
//!   `SCP-HOST-SIGNATURE-V1` ("a signature made in one role fails in every
//!   other").
//! - [`Forgery::P384Only`]: the ML-DSA-87 part of a signature over another
//!   message, then the P-384 part of a signature over this preimage, so the
//!   P-384 part alone verifies ("A verifier accepts a signature only when
//!   both parts verify").

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeSignature, CompositeSigningKey, MLDSA87_SIGNATURE_LEN};
use scp_crypto::signature_field::ScpSignature;
use sha2::{Digest, Sha256};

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
    ) -> Result<ScpSignature, Box<dyn std::error::Error>> {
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
) -> Result<ScpSignature, Box<dyn std::error::Error>> {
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
) -> Result<ScpSignature, Box<dyn std::error::Error>> {
    sign(key, message, SignatureContext::Active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scp_crypto::composite::verify;

    /// Each forgery fails `composite::verify` over the preimage under
    /// `#active`, and its P-384-only form does so only because of the
    /// ML-DSA-87 part: the genuine signature verifies.
    #[test]
    fn each_forgery_fails_and_the_genuine_signature_verifies()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = CompositeSigningKey::generate()?;
        let message = b"preimage";
        let public = key.public_key();
        let genuine = sign_active(&key, message)?;
        assert!(
            verify(
                &public,
                message,
                SignatureContext::Active,
                genuine.signature()
            )
            .is_ok()
        );
        for forgery in Forgery::ALL {
            let forged = forgery.sign(&key, message, SignatureContext::Active)?;
            assert!(
                verify(
                    &public,
                    message,
                    SignatureContext::Active,
                    forged.signature()
                )
                .is_err(),
                "{forgery:?}"
            );
        }
        Ok(())
    }
}
