//! Test support: composite signatures in their 4,732-byte field, and the
//! three signatures PQ-014 criterion 1 has every verifier refuse
//! (`09-security-model.md` §9.5, "Composite signature").
//!
//! - [`Forgery::OverDigest`]: the key signs `SHA-256(preimage)`, the
//!   construction §9.5 retired ("the signature adds no SHA-256 step of its
//!   own").
//! - [`Forgery::OtherContext`]: the key signs the preimage under another
//!   role's context string ("a signature made in one role fails in every
//!   other").
//! - [`Forgery::P384Only`]: the ML-DSA-87 part of the key's signature over
//!   other bytes, then the P-384 part of its signature over the preimage, so
//!   the P-384 part alone verifies ("A verifier accepts a signature only when
//!   both parts verify").

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeSignature, CompositeSigningKey, MLDSA87_SIGNATURE_LEN};
use scp_crypto::signature_field::ScpSignature;
use sha2::{Digest as _, Sha256};

type TestError = Box<dyn std::error::Error>;

/// A fresh composite key from the operating system's random source.
pub fn composite_key() -> Result<CompositeSigningKey, TestError> {
    Ok(CompositeSigningKey::generate()?)
}

/// `key`'s signature over `message` under `context`, in its field.
pub fn sign(
    key: &CompositeSigningKey,
    message: &[u8],
    context: SignatureContext,
) -> Result<ScpSignature, TestError> {
    Ok(ScpSignature::from_composite(&key.sign(message, context)?)?)
}

/// One of the three signatures every verifier refuses.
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
    /// This forgery of `key`'s signature over `message`, made under
    /// `context` where it is made under `context` at all.
    pub fn sign(
        self,
        key: &CompositeSigningKey,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, TestError> {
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
                let other = key.sign(b"other bytes", context)?;
                let mut spliced = other.as_bytes()[..MLDSA87_SIGNATURE_LEN].to_vec();
                spliced.extend_from_slice(&genuine.as_bytes()[MLDSA87_SIGNATURE_LEN..]);
                CompositeSignature::from_published_bytes(spliced)
            }
        };
        Ok(ScpSignature::from_composite(&signature)?)
    }
}
