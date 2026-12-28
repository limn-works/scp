//! Indexed signatures and their verification (`09-security-model.md`
//! §9.7.4.2, "A root signature is an indexed signature group"; §9.5).
//!
//! An indexed signature is one entry of a key event's signature field: the
//! signature one named index contributes, of the algorithm field 7 names for
//! it. Each algorithm has one length, so [`IndexedSignature::read`] reads
//! one entry off the front of a signature field by the algorithm alone and
//! [`IndexedSignature::as_bytes`] writes it back (§9.10.12). [`verify_indexed`]
//! checks one entry against the key at its index and the event's whole signed
//! preimage, separator included.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositeError};
use scp_crypto::key_id::{SigningAlgorithm, SigningPublicKey};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_crypto::slh_dsa::{
    self, SIGNATURE_LEN as SLH_DSA_SIGNATURE_LEN, SlhDsaError, SlhDsaSignature,
};

/// One indexed signature: the signature a named index contributes to its
/// group, of the algorithm the preimage names for that index (§9.7.4.2
/// field 7).
///
/// The index itself is not part of the value: field 6 of the signed
/// preimage names it, and the signature field carries the entries in that
/// order with no index of its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IndexedSignature {
    /// `MlDsa87EcdsaP384Sha512`: a composite signature in its 4,732-byte
    /// field, `BE16(len) ‖ signature ‖ zero fill` (§9.5).
    Composite(ScpSignature),
    /// `SlhDsaSha2_192s`: a 16,224-byte SLH-DSA-SHA2-192s signature.
    SlhDsa(SlhDsaSignature),
}

/// Why an indexed signature cannot be read off a signature field (§9.7.4.2,
/// "The signature layout is closed"). Each variant names one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IndexedSignatureReadError {
    /// The field ends inside an indexed signature of `algorithm`.
    #[error(
        "the signature field ends inside a {algorithm:?} signature, with {remaining} bytes left"
    )]
    Truncated {
        /// The algorithm field 7 names for the index.
        algorithm: SigningAlgorithm,
        /// The bytes left when it was read.
        remaining: usize,
    },
    /// A composite signature field whose `len` or zero fill breaks §9.5.
    #[error("the composite signature field is malformed: {0}")]
    CompositeField(SignatureFieldError),
}

/// Why an indexed signature does not verify (§9.7.4.2; §9.5). Each variant
/// names one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IndexedSignatureError {
    /// The signature is of an algorithm other than the one field 7 names
    /// for its index.
    #[error("field 7 names {declared:?}, and the signature is {carried:?}")]
    AlgorithmMismatch {
        /// The algorithm field 7 names.
        declared: SigningAlgorithm,
        /// The algorithm of the signature.
        carried: SigningAlgorithm,
    },
    /// The key at the signature's index is of an algorithm other than the
    /// one field 7 names for that index.
    #[error("field 7 names {declared:?}, and the key at the index is {key:?}")]
    KeyAlgorithmMismatch {
        /// The algorithm field 7 names.
        declared: SigningAlgorithm,
        /// The algorithm of the key.
        key: SigningAlgorithm,
    },
    /// The composite signature fails §9.5's checks under
    /// `SCP-ROOT-SIGNATURE-V1`.
    #[error("the composite signature does not verify: {0}")]
    Composite(CompositeError),
    /// The SLH-DSA signature fails under `SCP-RECOVERY-SIGNATURE-V1`.
    #[error("the SLH-DSA signature does not verify: {0}")]
    SlhDsa(SlhDsaError),
}

/// The bytes one indexed signature of `algorithm` takes in a signature field
/// (§9.18.17 `MAX_EVENT_BYTES`): 4,732 for the composite field and 16,224
/// for SLH-DSA-SHA2-192s.
#[must_use]
pub const fn signature_len(algorithm: SigningAlgorithm) -> usize {
    match algorithm {
        SigningAlgorithm::MlDsa87EcdsaP384Sha512 => SCP_SIGNATURE_BYTES,
        SigningAlgorithm::SlhDsaSha2_192s => SLH_DSA_SIGNATURE_LEN,
    }
}

/// The context string an index of `algorithm` signs a key event under: a
/// root member's composite key under `SCP-ROOT-SIGNATURE-V1`, and a
/// pre-rotation key under `SCP-RECOVERY-SIGNATURE-V1` (§9.5).
#[must_use]
pub const fn key_event_context(algorithm: SigningAlgorithm) -> SignatureContext {
    match algorithm {
        SigningAlgorithm::MlDsa87EcdsaP384Sha512 => SignatureContext::Root,
        SigningAlgorithm::SlhDsaSha2_192s => SignatureContext::Recovery,
    }
}

impl From<ScpSignature> for IndexedSignature {
    fn from(signature: ScpSignature) -> Self {
        Self::Composite(signature)
    }
}

impl From<&SlhDsaSignature> for IndexedSignature {
    fn from(signature: &SlhDsaSignature) -> Self {
        Self::SlhDsa(signature.clone())
    }
}

impl IndexedSignature {
    /// The algorithm this signature is of.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Composite(_) => SigningAlgorithm::MlDsa87EcdsaP384Sha512,
            Self::SlhDsa(_) => SigningAlgorithm::SlhDsaSha2_192s,
        }
    }

    /// Reads one indexed signature of `algorithm` off the front of `field`
    /// and returns it with the bytes it took (§9.10.12, the signature-field
    /// walk). A composite field is decoded under §9.5's `len` and fill
    /// rules.
    ///
    /// # Errors
    ///
    /// [`IndexedSignatureReadError::Truncated`] when the signature runs past
    /// `field`; [`IndexedSignatureReadError::CompositeField`] for a composite
    /// field whose `len` or fill breaks §9.5.
    pub fn read(
        algorithm: SigningAlgorithm,
        field: &[u8],
    ) -> Result<(Self, usize), IndexedSignatureReadError> {
        let (signature, _) = Self::read_front(algorithm, field)?;
        Ok((signature, signature_len(algorithm)))
    }

    /// [`read`](Self::read), returning the bytes of `field` after the
    /// signature in place of the count it took.
    pub(crate) fn read_front(
        algorithm: SigningAlgorithm,
        field: &[u8],
    ) -> Result<(Self, &[u8]), IndexedSignatureReadError> {
        let len = signature_len(algorithm);
        let (bytes, rest) =
            field
                .split_at_checked(len)
                .ok_or(IndexedSignatureReadError::Truncated {
                    algorithm,
                    remaining: field.len(),
                })?;
        let signature = match algorithm {
            SigningAlgorithm::MlDsa87EcdsaP384Sha512 => Self::Composite(
                ScpSignature::decode(bytes).map_err(IndexedSignatureReadError::CompositeField)?,
            ),
            SigningAlgorithm::SlhDsaSha2_192s => {
                let array: &[u8; SLH_DSA_SIGNATURE_LEN] =
                    bytes
                        .try_into()
                        .map_err(|_| IndexedSignatureReadError::Truncated {
                            algorithm,
                            remaining: field.len(),
                        })?;
                Self::SlhDsa(SlhDsaSignature::from_bytes(array))
            }
        };
        Ok((signature, rest))
    }

    /// The signature-field bytes of this indexed signature, which
    /// [`read`](Self::read) of its algorithm reads back whole.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Composite(signature) => signature.as_bytes(),
            Self::SlhDsa(signature) => signature.as_bytes(),
        }
    }
}

/// Verifies one indexed signature over a key event's signed preimage
/// (§9.7.4.2; §9.5).
///
/// `key` is the validated key at the signature's index, `signed_preimage` is
/// the event's whole signed preimage, `"SCP-KEL-EVENT-V1:"` included, and
/// `declared` is the algorithm field 7 names for the index. A signature or a
/// key of another algorithm is rejected first, so a value built by hand
/// cannot verify under an algorithm the event does not name. A composite
/// signature is checked under `SCP-ROOT-SIGNATURE-V1` and an SLH-DSA
/// signature under `SCP-RECOVERY-SIGNATURE-V1` ([`key_event_context`]).
///
/// # Errors
///
/// The [`IndexedSignatureError`] naming the first check that fails.
pub fn verify_indexed(
    key: &SigningPublicKey,
    signed_preimage: &[u8],
    declared: SigningAlgorithm,
    signature: &IndexedSignature,
) -> Result<(), IndexedSignatureError> {
    verify_under(key, signed_preimage, declared, signature)
}

/// [`verify_indexed`] over any message: the key-event signed preimage, or a
/// custody probe's message (`09-security-model.md` §9.7.4.1 item 5d), each
/// under the context [`key_event_context`] gives the algorithm.
pub fn verify_under(
    key: &SigningPublicKey,
    message: &[u8],
    declared: SigningAlgorithm,
    signature: &IndexedSignature,
) -> Result<(), IndexedSignatureError> {
    let carried = signature.algorithm();
    if carried != declared {
        return Err(IndexedSignatureError::AlgorithmMismatch { declared, carried });
    }
    let context = key_event_context(declared);
    match (key, signature) {
        (SigningPublicKey::MlDsa87EcdsaP384Sha512(key), IndexedSignature::Composite(signature)) => {
            composite::verify(key, message, context, signature.signature())
                .map_err(IndexedSignatureError::Composite)
        }
        (SigningPublicKey::SlhDsaSha2_192s(key), IndexedSignature::SlhDsa(signature)) => {
            slh_dsa::verify(key, message, context, signature.as_bytes())
                .map_err(IndexedSignatureError::SlhDsa)
        }
        (key, _) => Err(IndexedSignatureError::KeyAlgorithmMismatch {
            declared,
            key: key.algorithm(),
        }),
    }
}
