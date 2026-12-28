//! The composite signature `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073
//! (`09-security-model.md` §9.5 "Composite signature"; ADR-073 decisions 12
//! and 13).
//!
//! A composite signature combines ML-DSA-87 (FIPS 204) with ECDSA on P-384, and
//! a verifier accepts it only when both parts verify, so a forger must break
//! both. Every byte layout below is RFC 10073's:
//!
//! - A public key is [`PUBLIC_KEY_LEN`] (2,689) bytes: the 2,592-byte ML-DSA-87
//!   public key, then the 97-byte uncompressed SEC1 P-384 point.
//! - A signature is the 4,627-byte ML-DSA-87 signature, then the DER
//!   `ECDSA-Sig-Value` of the P-384 part with no length prefix, at most
//!   [`MAX_SIGNATURE_LEN`] (4,730) bytes in low-`s` form.
//! - A private key is built from two values: the 32-byte ML-DSA-87 seed `ξ`
//!   of FIPS 204 `ML-DSA.KeyGen_internal` and the 48-byte P-384 scalar `d`,
//!   which §9.5 "Keys from seeds" derives from one identity seed. This module
//!   defines no serialized private key: a custody stores the seed.
//! - Both parts sign the message representative
//!   `M' = Prefix ‖ Label ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(M)` (RFC 10073 §3.2).
//!   ML-DSA-87 signs `M'` under the context string `Label`, drawing the 32
//!   bytes of FIPS 204's hedged signing from the operating system; ECDSA signs
//!   `SHA-384(M')` with an RFC 6979 (SHA-384) nonce.
//!
//! SCP is stricter than RFC 10073 in one place: a signer returns only the
//! low-`s` form of the ECDSA part, and a verifier refuses a high `s`, a DER
//! that is not the one DER encoding of its `(r, s)`, and any byte after it
//! (§9.5, ADR-073 decision 13). No function here accepts a high `s`.
//!
//! [`CompositeSigningKey`] implements neither `Debug` nor `Serialize`, so a
//! private key cannot reach a log or a wire by accident:
//!
//! ```compile_fail,E0277
//! # fn f(key: &scp_crypto::composite::CompositeSigningKey) {
//! let _ = format!("{key:?}");
//! # }
//! ```
//!
//! ```compile_fail,E0277
//! # fn f(key: &scp_crypto::composite::CompositeSigningKey) {
//! let _ = serde_json::to_vec(key);
//! # }
//! ```
//!
//! A public key implements `Debug`, so the first failure comes from the
//! private key type and nothing else; the second fails because no type here
//! implements `Serialize`:
//!
//! ```
//! # fn f(key: &scp_crypto::composite::CompositeSigningKey) {
//! let _ = format!("{:?}", key.public_key());
//! # }
//! ```

use ml_dsa::{B32, EncodedVerifyingKey, MlDsa87, SigningKey, VerifyingKey};
#[cfg(any(test, feature = "testing"))]
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::p384::{
    P384Error, P384PublicKey, P384Scalar, SCALAR_LEN, UNCOMPRESSED_POINT_LEN, sign_low_s_der,
    verify_low_s_strict_der,
};
use crate::signature_context::SignatureContext;

/// Length of the ML-DSA-87 part of a public key.
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;

/// Length of the P-384 part of a public key: an uncompressed SEC1 point.
pub const P384_POINT_LEN: usize = UNCOMPRESSED_POINT_LEN;

/// Length of a composite public key (§9.5).
pub const PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_KEY_LEN + P384_POINT_LEN;

/// Length of the ML-DSA-87 part of a signature.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;

/// The longest composite signature a signer returns: the ML-DSA-87 part and a
/// 103-byte low-`s` DER (§9.5).
pub const MAX_SIGNATURE_LEN: usize = MLDSA87_SIGNATURE_LEN + 103;

/// The shortest composite signature a verifier reads: the ML-DSA-87 part and
/// the shortest strict DER, 8 bytes (§9.5).
pub const MIN_SIGNATURE_LEN: usize = MLDSA87_SIGNATURE_LEN + MIN_DER_LEN;

/// Length of the ML-DSA-87 seed `ξ` a private key is built from.
pub const MLDSA87_SEED_LEN: usize = 32;

/// Length of the P-384 scalar a private key is built from.
pub const P384_SCALAR_LEN: usize = SCALAR_LEN;

// §9.5 fixes these sizes; the types carry them, so a changed constant fails
// the build here.
const _: () = assert!(PUBLIC_KEY_LEN == 2689);
const _: () = assert!(MAX_SIGNATURE_LEN == 4730);

/// The longest context string: FIPS 204 and RFC 10073 encode its length in
/// one byte.
pub const MAX_CONTEXT_LEN: usize = 255;

/// RFC 10073 §2.2 `Prefix`.
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 §6 `Label` of `id-MLDSA87-ECDSA-P384-SHA512`.
const LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// The shortest strict DER `ECDSA-Sig-Value`: `30 06 02 01 rr 02 01 ss`.
const MIN_DER_LEN: usize = 8;

/// The longest DER a verifier reads before its strict-DER and low-`s` checks:
/// a high `s` whose `r` and `s` both carry a sign pad takes 104 bytes. A
/// verifier admits that length so that it reports such a signature as
/// [`CompositeError::HighS`].
const MAX_PARSED_DER_LEN: usize = 104;

/// How many times [`CompositeSigningKey::generate`] draws a P-384 scalar before
/// it gives up. One draw falls outside `[1, n − 1]` with probability below
/// 2^-190, so a second failure means the random source is broken.
#[cfg(any(test, feature = "testing"))]
const SCALAR_DRAWS: usize = 4;

/// Errors from the composite signature. Each variant names one rejected input
/// or one failed check, so a caller maps it without parsing text, and no
/// variant carries secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CompositeError {
    /// A public key was not [`PUBLIC_KEY_LEN`] bytes.
    #[error("composite public key must be {PUBLIC_KEY_LEN} bytes, got {0}")]
    PublicKeyLength(usize),
    /// The P-384 part of a public key failed point validation (§9.5 "Key
    /// validation"), a private key's scalar was zero or not below `n`, or a
    /// DER integer was zero or not below `n`.
    #[error("composite P-384 part: {0}")]
    P384(P384Error),
    /// A context string was longer than [`MAX_CONTEXT_LEN`] bytes.
    #[error("composite context string must be at most {MAX_CONTEXT_LEN} bytes, got {0}")]
    ContextTooLong(usize),
    /// The context was [`SignatureContext::Recovery`], which only an
    /// SLH-DSA-SHA2-192s key signs under (§9.5 "Recovery signature").
    #[error("the recovery context belongs to SLH-DSA-SHA2-192s, not the composite")]
    RecoveryContext,
    /// A signature's length leaves no room for a DER of 8 to 104 bytes after
    /// the ML-DSA-87 part.
    #[error("composite signature length {0} is outside the accepted range")]
    SignatureLength(usize),
    /// The DER of the P-384 part is not the one DER encoding of its `(r, s)`,
    /// or a byte follows it.
    #[error("composite signature P-384 DER is malformed: {0}")]
    MalformedDer(&'static str),
    /// The P-384 part's `s` is above n/2 (§9.5, ADR-073 decision 13).
    #[error("composite signature P-384 s is above n/2")]
    HighS,
    /// The ML-DSA-87 part does not verify.
    #[error("composite signature ML-DSA-87 part does not verify")]
    MlDsaRejected,
    /// The P-384 part does not verify.
    #[error("composite signature P-384 part does not verify")]
    P384Rejected,
    /// The operating system's random source failed.
    #[error("operating system random source failed")]
    Randomness,
    /// A signing algorithm failed (the ML-DSA-87 randomness draw or rejection
    /// loop, or an ECDSA nonce that yielded `r = 0` or `s = 0`).
    #[error("composite signing failed")]
    SigningFailed,
}

/// A validated composite public key: 2,689 bytes whose P-384 part is an
/// uncompressed point on the curve and not the point at infinity.
///
/// [`CompositePublicKey::from_bytes`] is the only constructor besides
/// [`CompositeSigningKey::public_key`], so every key that reaches [`verify`]
/// passed §9.5 key validation. Every 2,592-byte string decodes as an ML-DSA-87
/// public key (`ρ` then 10-bit `t1` coefficients), so its length is its only
/// check.
#[derive(Clone)]
pub struct CompositePublicKey {
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
    mldsa: Box<VerifyingKey<MlDsa87>>,
    p384: P384PublicKey,
}

impl PartialEq for CompositePublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for CompositePublicKey {}

/// Hashes the encoding, which determines the key, so equal keys hash equally.
impl core::hash::Hash for CompositePublicKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl core::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositePublicKey(")?;
        self.bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

impl CompositePublicKey {
    /// Decodes and validates a composite public key (§9.5 "Key validation").
    ///
    /// # Errors
    ///
    /// - [`CompositeError::PublicKeyLength`] for any length but 2,689.
    /// - [`CompositeError::P384`] when the last 97 bytes do not lead with
    ///   `0x04`, are off the curve, or encode the point at infinity.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CompositeError> {
        let bytes: &[u8; PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CompositeError::PublicKeyLength(bytes.len()))?;
        let (mldsa_bytes, p384_bytes) = bytes.split_at(MLDSA87_PUBLIC_KEY_LEN);
        // A 97-byte slice passes `from_sec1` only when it leads with `0x04`.
        let p384 = P384PublicKey::from_sec1(p384_bytes).map_err(CompositeError::P384)?;
        let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(mldsa_bytes)
            .map_err(|_| CompositeError::PublicKeyLength(bytes.len()))?;
        Ok(Self {
            bytes: Box::new(*bytes),
            mldsa: Box::new(VerifyingKey::<MlDsa87>::decode(&encoded)),
            p384,
        })
    }

    /// The 2,689-byte encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Builds the key from its two validated parts.
    fn from_parts(mldsa: VerifyingKey<MlDsa87>, p384: P384PublicKey) -> Self {
        let mut bytes = Box::new([0u8; PUBLIC_KEY_LEN]);
        bytes[..MLDSA87_PUBLIC_KEY_LEN].copy_from_slice(&mldsa.encode());
        bytes[MLDSA87_PUBLIC_KEY_LEN..].copy_from_slice(&p384.to_uncompressed());
        Self {
            bytes,
            mldsa: Box::new(mldsa),
            p384,
        }
    }
}

/// A composite private key: the ML-DSA-87 signing key, the P-384 scalar, and
/// the public key.
///
/// Each secret field's type wipes it in its own `Drop`: `ml_dsa::SigningKey`
/// (its `zeroize` feature) keeps its seed and expanded key in boxes, and the
/// P-384 scalar, `p384`'s signing key, is boxed here, so moving the key copies
/// pointers and public bytes. Building a key can still leave copies on the
/// stack that no `Drop` reaches: `ml-dsa` assembles the expanded key there
/// before boxing it, and `p384` builds the scalar there. The type implements
/// neither `Debug`, `Clone` nor `Serialize`, and no method returns its secret
/// bytes.
///
/// A shipped key comes from a seed alone, `CompositeSeed::signing_key`
/// (§9.5 "Keys from seeds"), because a custody stores only the seed; no
/// caller builds one from a chosen `ξ` and `d`:
///
/// ```compile_fail,E0624
/// # fn f(xi: &zeroize::Zeroizing<[u8; 32]>, d: &zeroize::Zeroizing<[u8; 48]>) {
/// let _ = scp_crypto::composite::CompositeSigningKey::from_parts(xi, d);
/// # }
/// ```
pub struct CompositeSigningKey {
    mldsa: SigningKey<MlDsa87>,
    p384: Box<P384Scalar>,
    public: CompositePublicKey,
}

impl CompositeSigningKey {
    /// Generates a key with no seed, for tests: a 32-byte ML-DSA-87 seed and
    /// a P-384 scalar, drawn independently from the operating system's random
    /// source. A shipped key comes from `CompositeSeed::signing_key` (§9.5).
    ///
    /// # Errors
    ///
    /// [`CompositeError::Randomness`] when the random source fails, or when
    /// [`SCALAR_DRAWS`] draws in a row give no scalar in `[1, n − 1]`.
    #[cfg(any(test, feature = "testing"))]
    pub fn generate() -> Result<Self, CompositeError> {
        let mut seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
        OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| CompositeError::Randomness)?;
        for _ in 0..SCALAR_DRAWS {
            let mut scalar = Zeroizing::new([0u8; P384_SCALAR_LEN]);
            OsRng
                .try_fill_bytes(scalar.as_mut())
                .map_err(|_| CompositeError::Randomness)?;
            match Self::from_parts(&seed, &scalar) {
                Err(CompositeError::P384(P384Error::InvalidScalar)) => {}
                built => return built,
            }
        }
        Err(CompositeError::Randomness)
    }

    /// Builds a key from its ML-DSA-87 seed `ξ` and its P-384 scalar `d`
    /// (big-endian), the two values §9.5 "Keys from seeds" derives. Every key
    /// is built here, `CompositeSeed::signing_key`'s included.
    ///
    /// # Errors
    ///
    /// [`CompositeError::P384`] with [`P384Error::InvalidScalar`] when `d` is
    /// zero or not below `n`.
    pub(crate) fn from_parts(
        mldsa_seed: &Zeroizing<[u8; MLDSA87_SEED_LEN]>,
        p384_scalar: &Zeroizing<[u8; P384_SCALAR_LEN]>,
    ) -> Result<Self, CompositeError> {
        let p384 = Box::new(P384Scalar::from_bytes(p384_scalar).map_err(CompositeError::P384)?);
        let mut xi = Zeroizing::new(B32::default());
        xi.copy_from_slice(mldsa_seed.as_ref());
        let mldsa = SigningKey::<MlDsa87>::from_seed(&xi);
        let verifying: &VerifyingKey<MlDsa87> = mldsa.as_ref();
        let public = CompositePublicKey::from_parts(verifying.clone(), p384.public_key());
        Ok(Self {
            mldsa,
            p384,
            public,
        })
    }

    /// [`from_parts`](Self::from_parts) for a published vector, whose `ξ`
    /// and `d` its source prints (RFC 10073 Appendix E, spec 25 Vector 153).
    ///
    /// # Errors
    ///
    /// As [`from_parts`](Self::from_parts).
    #[cfg(any(test, feature = "testing"))]
    pub fn from_published_parts(
        mldsa_seed: &Zeroizing<[u8; MLDSA87_SEED_LEN]>,
        p384_scalar: &Zeroizing<[u8; P384_SCALAR_LEN]>,
    ) -> Result<Self, CompositeError> {
        Self::from_parts(mldsa_seed, p384_scalar)
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> CompositePublicKey {
        self.public.clone()
    }

    /// The public key, borrowed.
    #[must_use]
    pub const fn public_key_ref(&self) -> &CompositePublicKey {
        &self.public
    }

    /// Signs `message` under `context` (RFC 10073 §3.2). An MLS-layer
    /// signature passes [`SignatureContext::MlsSignContent`], and a signature
    /// over a §9.5.1 preimage the context of the signing key's role (§9.5).
    /// The P-384 part carries the low `s`.
    ///
    /// # Errors
    ///
    /// [`CompositeError::RecoveryContext`] for [`SignatureContext::Recovery`],
    /// and [`CompositeError::SigningFailed`] when either algorithm fails.
    pub fn sign(
        &self,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<CompositeSignature, CompositeError> {
        let m_prime = message_representative(message, composite_context(context)?)?;
        // `expanded_key` is the boxed FIPS 204 key `SigningKey` signs with;
        // only it takes a context string and a caller's random source.
        let mldsa = self
            .mldsa
            .expanded_key()
            .sign_randomized(&m_prime, LABEL, &mut getrandom_04::SysRng)
            .map_err(|_| CompositeError::SigningFailed)?;
        let der = sign_low_s_der(&self.p384, &sha384(&m_prime))
            .map_err(|_| CompositeError::SigningFailed)?;
        let mut out = Vec::with_capacity(MLDSA87_SIGNATURE_LEN + der.len());
        out.extend_from_slice(&mldsa.encode());
        out.extend_from_slice(&der);
        Ok(CompositeSignature(out))
    }
}

/// A composite signature as a signer returned it: the ML-DSA-87 part, then the
/// low-`s` strict DER of the P-384 part.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CompositeSignature(Vec<u8>);

impl CompositeSignature {
    /// The encoded signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The encoded signature, consumed.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// A published vector's signature bytes, for a test that fills a
    /// signature field from them (spec 25 Vector 161). A shipped signature
    /// comes from [`CompositeSigningKey::sign`].
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn from_published_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Verifies a composite signature over `message` under `context`, the context
/// of the role the verifier resolved `key` in (§9.5).
///
/// It accepts the signature only when the ML-DSA-87 part verifies, the DER of
/// the P-384 part is the one DER encoding of its `(r, s)` with no byte after
/// it, `s` is at most n/2, and the P-384 part verifies.
///
/// # Errors
///
/// [`CompositeError::RecoveryContext`], [`CompositeError::SignatureLength`],
/// [`CompositeError::MlDsaRejected`], [`CompositeError::MalformedDer`],
/// [`CompositeError::HighS`], [`CompositeError::P384Rejected`], or
/// [`CompositeError::P384`] when a DER integer is zero or not below `n`.
pub fn verify(
    key: &CompositePublicKey,
    message: &[u8],
    context: SignatureContext,
    signature: &[u8],
) -> Result<(), CompositeError> {
    verify_under(key, message, composite_context(context)?, signature)
}

/// Verifies a composite signature under a context string given as bytes.
///
/// It serves a published vector whose context §9.5 does not register (RFC
/// 10073 Appendix E). Test support only: every SCP verifier calls [`verify`].
///
/// # Errors
///
/// As [`verify`], with [`CompositeError::ContextTooLong`] in place of
/// [`CompositeError::RecoveryContext`].
#[cfg(any(test, feature = "testing"))]
pub fn verify_with_context_bytes(
    key: &CompositePublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CompositeError> {
    verify_under(key, message, context, signature)
}

/// The context bytes of a composite signature: every registered context but
/// the recovery one.
const fn composite_context(context: SignatureContext) -> Result<&'static [u8], CompositeError> {
    match context {
        SignatureContext::Recovery => Err(CompositeError::RecoveryContext),
        SignatureContext::MlsSignContent
        | SignatureContext::Leaf
        | SignatureContext::Root
        | SignatureContext::Active
        | SignatureContext::Host
        | SignatureContext::Participation => Ok(context.as_bytes()),
    }
}

/// [`verify`] under context bytes.
fn verify_under(
    key: &CompositePublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CompositeError> {
    let max = MLDSA87_SIGNATURE_LEN + MAX_PARSED_DER_LEN;
    if !(MIN_SIGNATURE_LEN..=max).contains(&signature.len()) {
        return Err(CompositeError::SignatureLength(signature.len()));
    }
    let m_prime = message_representative(message, context)?;
    let (mldsa_part, der) = signature.split_at(MLDSA87_SIGNATURE_LEN);
    let mldsa = ml_dsa::Signature::<MlDsa87>::try_from(mldsa_part)
        .map_err(|_| CompositeError::MlDsaRejected)?;
    if !key.mldsa.verify_with_context(&m_prime, LABEL, &mldsa) {
        return Err(CompositeError::MlDsaRejected);
    }
    verify_low_s_strict_der(&key.p384, &sha384(&m_prime), der).map_err(|e| match e {
        P384Error::MalformedDer(what) => CompositeError::MalformedDer(what),
        P384Error::HighS => CompositeError::HighS,
        P384Error::VerificationFailed => CompositeError::P384Rejected,
        other => CompositeError::P384(other),
    })
}

/// RFC 10073 §3.2 step 1: `M' = Prefix ‖ Label ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(M)`.
fn message_representative(message: &[u8], context: &[u8]) -> Result<Vec<u8>, CompositeError> {
    let context_len =
        u8::try_from(context.len()).map_err(|_| CompositeError::ContextTooLong(context.len()))?;
    let mut m_prime = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + context.len() + 64);
    m_prime.extend_from_slice(PREFIX);
    m_prime.extend_from_slice(LABEL);
    m_prime.push(context_len);
    m_prime.extend_from_slice(context);
    m_prime.extend_from_slice(&Sha512::digest(message));
    Ok(m_prime)
}

/// SHA-384 of `data`, the digest the ECDSA part signs.
fn sha384(data: &[u8]) -> [u8; SCALAR_LEN] {
    let mut out = [0u8; SCALAR_LEN];
    out.copy_from_slice(&Sha384::digest(data));
    out
}

#[cfg(test)]
mod tests {
    use ::p384::ecdsa::Signature;
    use ::p384::elliptic_curve::scalar::IsHigh;

    use super::*;
    use crate::p384::{der_to_signature, encode_signature_der};

    type BoxError = Box<dyn std::error::Error>;
    type TestResult = Result<(), BoxError>;

    /// The context of an MLS-layer signature: empty (§9.5).
    const MLS_CONTEXT: SignatureContext = SignatureContext::MlsSignContent;

    /// The context of an MLS leaf key's §9.5.1 signature (§9.5).
    const LEAF_CONTEXT: SignatureContext = SignatureContext::Leaf;

    /// Vector 153's message `m` (RFC 10073 Appendix E).
    const VECTOR_153_M: &[u8] = b"The quick brown fox jumps over the lazy dog.";

    /// Vector 153's context string `ctx` (RFC 10073 Appendix E).
    const VECTOR_153_CTX: &[u8] =
        b"The lethargic, colorless dog sat beneath the energetic, stationary fox.";

    /// Vector 153's `M'`, 201 bytes, as spec 25 §25.43 prints it.
    const VECTOR_153_M_PRIME: &str = concat!(
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
        "434f4d505349472d4d4c44534138372d45434453412d503338342d5348413531",
        "3247546865206c65746861726769632c20636f6c6f726c65737320646f672073",
        "61742062656e656174682074686520656e657267657469632c2073746174696f",
        "6e61727920666f782e91ea1245f20d46ae9a037a989f54f1f790f0a47607eeb8",
        "a14d12890cea77a1bbc6c7ed9cf205e67b7f2b8fd4c7dfd3a7a8617e45f3c463",
        "d481c7e586c39ac1ed",
    );

    /// The DER part of a signature.
    fn der_part(signature: &[u8]) -> Result<&[u8], BoxError> {
        Ok(signature
            .get(MLDSA87_SIGNATURE_LEN..)
            .ok_or("short signature")?)
    }

    /// `signature` with its DER part replaced by `der`.
    fn with_der(signature: &[u8], der: &[u8]) -> Result<Vec<u8>, BoxError> {
        let head = signature
            .get(..MLDSA87_SIGNATURE_LEN)
            .ok_or("short signature")?;
        Ok([head, der].concat())
    }

    /// The DER of `(r, n − s)` for a strict DER `(r, s)`.
    fn negate_s(der: &[u8]) -> Result<Vec<u8>, BoxError> {
        let (r, s) = der_to_signature(der)?.split_scalars();
        let negated = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())?;
        let (r, s) = negated.split_bytes();
        Ok(encode_signature_der(r.as_slice(), s.as_slice())?)
    }

    /// The `r` and `s` INTEGER contents of a strict DER, sign pads kept.
    fn integers(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BoxError> {
        let body = der.get(2..).ok_or("short")?;
        let r_len = usize::from(*body.get(1).ok_or("short")?);
        let r = body.get(2..2 + r_len).ok_or("short")?.to_vec();
        let rest = body.get(2 + r_len..).ok_or("short")?;
        let s_len = usize::from(*rest.get(1).ok_or("short")?);
        let s = rest.get(2..2 + s_len).ok_or("short")?.to_vec();
        Ok((r, s))
    }

    /// A DER `SEQUENCE { INTEGER r, INTEGER s }` from INTEGER contents as
    /// given, with no minimality applied.
    fn sequence(r: &[u8], s: &[u8]) -> Result<Vec<u8>, BoxError> {
        let mut body = vec![0x02, u8::try_from(r.len())?];
        body.extend_from_slice(r);
        body.extend_from_slice(&[0x02, u8::try_from(s.len())?]);
        body.extend_from_slice(s);
        let mut out = vec![0x30, u8::try_from(body.len())?];
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// PQ-003 criteria 1 and 4: over 1,000 signatures from ten keys, every
    /// public key is 2,689 bytes (its type and the compile-time check above
    /// fix that), every signature is between 4,635 and 4,730
    /// bytes, and every P-384 part carries the low `s`. One signature per key
    /// verifies, so the lengths belong to working signatures.
    #[test]
    fn sizes_hold_over_1000_signatures() -> TestResult {
        let check_key = |key_index: u8| -> Result<(), String> {
            let key = CompositeSigningKey::generate().map_err(|e| e.to_string())?;
            let public = key.public_key();
            for message_index in 0..100u8 {
                let message = [key_index, message_index, 0x5a];
                let signature = key
                    .sign(&message, LEAF_CONTEXT)
                    .map_err(|e| e.to_string())?;
                let len = signature.as_bytes().len();
                assert!(
                    (MIN_SIGNATURE_LEN..=MAX_SIGNATURE_LEN).contains(&len),
                    "signature length {len}"
                );
                let der = der_part(signature.as_bytes()).map_err(|e| e.to_string())?;
                let parsed = der_to_signature(der).map_err(|e| e.to_string())?;
                assert!(!bool::from(parsed.s().is_high()), "high s returned");
                if message_index == 0 {
                    verify(&public, &message, LEAF_CONTEXT, signature.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        };
        // One thread per key: signing takes about 12 s of one core in a debug build.
        std::thread::scope(|s| {
            let mut keys = Vec::new();
            for key_index in 0..10u8 {
                keys.push(s.spawn(move || check_key(key_index)));
            }
            keys.into_iter()
                .try_for_each(|key| key.join().map_err(|_| "a signing thread panicked")?)
        })?;
        assert_eq!(MAX_SIGNATURE_LEN, 4730);
        Ok(())
    }

    /// PQ-003 criterion 3: a signature whose ML-DSA-87 part alone is wrong
    /// fails with the ML-DSA error, though its P-384 part still verifies.
    #[test]
    fn verify_rejects_mldsa_part_alone() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let signature = key.sign(b"message", MLS_CONTEXT)?.into_bytes();
        verify(&public, b"message", MLS_CONTEXT, &signature)?;
        let mut tampered = signature;
        *tampered.get_mut(100).ok_or("short")? ^= 0x01;
        assert_eq!(
            verify(&public, b"message", MLS_CONTEXT, &tampered),
            Err(CompositeError::MlDsaRejected)
        );
        Ok(())
    }

    /// PQ-003 criterion 3: a signature whose ML-DSA-87 part verifies and whose
    /// P-384 part is a valid low-`s` signature by the same key over another
    /// message fails with the P-384 error.
    #[test]
    fn verify_rejects_p384_part_alone() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let signature = key.sign(b"message", MLS_CONTEXT)?.into_bytes();
        let other = key.sign(b"other message", MLS_CONTEXT)?.into_bytes();
        let spliced = with_der(&signature, der_part(&other)?)?;
        assert_eq!(
            verify(&public, b"message", MLS_CONTEXT, &spliced),
            Err(CompositeError::P384Rejected)
        );
        Ok(())
    }

    /// PQ-003 criterion 3: the high-`s` form `(r, n − s)` of a valid signature
    /// fails with the high-`s` error. The loop signs until it holds a case
    /// whose `r` and `n − s` both carry a sign pad, the 4,731-byte form, so a
    /// verifier whose length cap stopped at 4,730 would report a length error
    /// here instead.
    #[test]
    fn verify_rejects_high_s() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let mut longest_seen = false;
        for i in 0..64u8 {
            let message = [i];
            let signature = key.sign(&message, MLS_CONTEXT)?.into_bytes();
            let high = with_der(&signature, &negate_s(der_part(&signature)?)?)?;
            assert_eq!(
                verify(&public, &message, MLS_CONTEXT, &high),
                Err(CompositeError::HighS)
            );
            if high.len() == MAX_SIGNATURE_LEN + 1 {
                longest_seen = true;
                break;
            }
        }
        assert!(longest_seen, "no 4,731-byte high-s signature in 64 draws");
        Ok(())
    }

    /// PQ-003 criterion 3: a DER that is not the one DER encoding fails with
    /// the malformed-DER error: a redundant `0x00` before `r`, a long-form
    /// SEQUENCE length, and a negative `r`.
    #[test]
    fn verify_rejects_noncanonical_der() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        // A signature whose `r` has its high bit clear, so a 0x00 before it is
        // redundant and its own leading byte is a valid first byte.
        let (message, signature, r, s) = (0..64u8)
            .find_map(|i| {
                let signature = key.sign(&[i], MLS_CONTEXT).ok()?.into_bytes();
                let (r, s) = integers(der_part(&signature).ok()?).ok()?;
                (r.len() == SCALAR_LEN).then_some(([i], signature, r, s))
            })
            .ok_or("no unpadded r in 64 draws")?;
        verify(&public, &message, MLS_CONTEXT, &signature)?;
        let der = der_part(&signature)?;
        let redundant_zero = sequence(&[&[0x00], r.as_slice()].concat(), &s)?;
        let long_form = [&[0x30, 0x81], der.get(1..).ok_or("short")?].concat();
        let negative = sequence(&[&[0x80], r.get(1..).ok_or("short")?].concat(), &s)?;
        for (what, bad, reason) in [
            (
                "redundant zero",
                redundant_zero,
                "INTEGER has a redundant leading zero",
            ),
            (
                "long-form length",
                long_form,
                "SEQUENCE length does not match the input",
            ),
            ("negative r", negative, "negative INTEGER"),
        ] {
            assert_eq!(
                verify(&public, &message, MLS_CONTEXT, &with_der(&signature, &bad)?),
                Err(CompositeError::MalformedDer(reason)),
                "{what}"
            );
        }
        Ok(())
    }

    /// PQ-003 criterion 3: a byte after the DER fails with the malformed-DER
    /// error.
    #[test]
    fn verify_rejects_trailing_byte() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let mut signature = key.sign(b"message", MLS_CONTEXT)?.into_bytes();
        verify(&public, b"message", MLS_CONTEXT, &signature)?;
        signature.push(0x00);
        assert_eq!(
            verify(&public, b"message", MLS_CONTEXT, &signature),
            Err(CompositeError::MalformedDer(
                "SEQUENCE length does not match the input"
            ))
        );
        Ok(())
    }

    /// PQ-003 criterion 3 and PQ-010 criterion 6: a signature under each
    /// composite context verifies under that context alone. Under each other
    /// composite context its ML-DSA-87 part fails, and the recovery context is
    /// refused before any check, so an MLS signature does not verify as a leaf
    /// signature and a root signature not as an `#active` one.
    #[test]
    fn verify_rejects_every_other_context() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let composite_contexts = SignatureContext::ALL
            .into_iter()
            .filter(|context| *context != SignatureContext::Recovery);
        for signed_under in composite_contexts {
            let signature = key.sign(b"message", signed_under)?.into_bytes();
            verify(&public, b"message", signed_under, &signature)?;
            for other in SignatureContext::ALL {
                let expected = match other {
                    _ if other == signed_under => continue,
                    SignatureContext::Recovery => CompositeError::RecoveryContext,
                    _ => CompositeError::MlDsaRejected,
                };
                assert_eq!(
                    verify(&public, b"message", other, &signature),
                    Err(expected),
                    "signed under {signed_under:?}, verified under {other:?}"
                );
            }
        }
        // A context one byte away from a registered one fails too.
        let signature = key.sign(b"message", LEAF_CONTEXT)?.into_bytes();
        assert_eq!(
            verify_with_context_bytes(&public, b"message", b"SCP-LEAF-SIGNATURE-V2", &signature),
            Err(CompositeError::MlDsaRejected)
        );
        Ok(())
    }

    /// The composite signs under no recovery context (§9.5 "Recovery
    /// signature": only an SLH-DSA-SHA2-192s key signs under it).
    #[test]
    fn sign_refuses_recovery_context() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        assert_eq!(
            key.sign(b"message", SignatureContext::Recovery),
            Err(CompositeError::RecoveryContext)
        );
        Ok(())
    }

    /// A signature of a length no DER fits is refused before any parse, and a
    /// context string over 255 bytes is refused by the verifier.
    #[test]
    fn verify_rejects_lengths_and_long_contexts() -> TestResult {
        let key = CompositeSigningKey::generate()?;
        let public = key.public_key();
        let signature = key.sign(b"message", MLS_CONTEXT)?.into_bytes();
        for len in [0, MLDSA87_SIGNATURE_LEN, MLDSA87_SIGNATURE_LEN + 7] {
            let short = signature.get(..len).ok_or("short")?;
            assert_eq!(
                verify(&public, b"message", MLS_CONTEXT, short),
                Err(CompositeError::SignatureLength(len))
            );
        }
        let long = [signature.as_slice(), &[0u8; 200]].concat();
        assert_eq!(
            verify(&public, b"message", MLS_CONTEXT, &long),
            Err(CompositeError::SignatureLength(long.len()))
        );
        let context = [0u8; MAX_CONTEXT_LEN + 1];
        assert_eq!(
            verify_with_context_bytes(&public, b"message", &context, &signature),
            Err(CompositeError::ContextTooLong(256))
        );
        assert_eq!(
            verify_with_context_bytes(&public, b"message", &context[..MAX_CONTEXT_LEN], &signature),
            Err(CompositeError::MlDsaRejected)
        );
        Ok(())
    }

    /// PQ-003 criterion 5: public-key decoding refuses every length but 2,689.
    #[test]
    fn pk_rejects_length() -> TestResult {
        let public = CompositeSigningKey::generate()?.public_key();
        let bytes = public.as_bytes();
        assert_eq!(CompositePublicKey::from_bytes(bytes)?, public);
        for len in [0, PUBLIC_KEY_LEN - 1] {
            assert_eq!(
                CompositePublicKey::from_bytes(bytes.get(..len).ok_or("short")?),
                Err(CompositeError::PublicKeyLength(len))
            );
        }
        let long = [bytes.as_slice(), &[0x00]].concat();
        assert_eq!(
            CompositePublicKey::from_bytes(&long),
            Err(CompositeError::PublicKeyLength(PUBLIC_KEY_LEN + 1))
        );
        Ok(())
    }

    /// PQ-003 criterion 5: a P-384 part not led by `0x04` is refused.
    #[test]
    fn pk_rejects_prefix() -> TestResult {
        let public = CompositeSigningKey::generate()?.public_key();
        for prefix in [0x02, 0x03, 0x00] {
            let mut bytes = *public.as_bytes();
            bytes[MLDSA87_PUBLIC_KEY_LEN] = prefix;
            assert_eq!(
                CompositePublicKey::from_bytes(&bytes),
                Err(CompositeError::P384(P384Error::InvalidPointPrefix {
                    len: P384_POINT_LEN,
                    prefix
                }))
            );
        }
        Ok(())
    }

    /// PQ-003 criterion 5: a P-384 part off the curve is refused.
    #[test]
    fn pk_rejects_off_curve() -> TestResult {
        let public = CompositeSigningKey::generate()?.public_key();
        let mut bytes = *public.as_bytes();
        bytes[PUBLIC_KEY_LEN - 1] ^= 0x01;
        assert_eq!(
            CompositePublicKey::from_bytes(&bytes),
            Err(CompositeError::P384(P384Error::PointNotOnCurve))
        );
        Ok(())
    }

    /// PQ-003 criterion 5: the P-384 part `0x04 ‖ 96 × 0x00`, the encoding
    /// some decoders map to the point at infinity, is refused. SEC1's own
    /// encoding of infinity is one byte and cannot fill the 97-byte slot.
    #[test]
    fn pk_rejects_infinity() -> TestResult {
        let public = CompositeSigningKey::generate()?.public_key();
        let mut bytes = *public.as_bytes();
        bytes[MLDSA87_PUBLIC_KEY_LEN] = 0x04;
        bytes[MLDSA87_PUBLIC_KEY_LEN + 1..].fill(0x00);
        assert_eq!(
            CompositePublicKey::from_bytes(&bytes),
            Err(CompositeError::P384(P384Error::PointNotOnCurve))
        );
        Ok(())
    }

    /// `from_parts` refuses a scalar of zero or not below `n` with the typed
    /// P-384 error, and two keys built from the same two values are one key.
    #[test]
    fn from_parts_refuses_out_of_range_scalars() -> TestResult {
        let seed = Zeroizing::new([0x11; MLDSA87_SEED_LEN]);
        let scalar = Zeroizing::new([0x22; P384_SCALAR_LEN]);
        let key = CompositeSigningKey::from_parts(&seed, &scalar)?;
        assert_eq!(
            CompositeSigningKey::from_parts(&seed, &scalar)?.public_key(),
            key.public_key()
        );
        let signature = key.sign(b"message", MLS_CONTEXT)?;
        verify(
            &key.public_key(),
            b"message",
            MLS_CONTEXT,
            signature.as_bytes(),
        )?;
        for bad in [[0x00; P384_SCALAR_LEN], [0xff; P384_SCALAR_LEN]] {
            assert_eq!(
                CompositeSigningKey::from_parts(&seed, &Zeroizing::new(bad)).err(),
                Some(CompositeError::P384(P384Error::InvalidScalar))
            );
        }
        Ok(())
    }

    /// The message representative of Vector 153 (spec 25 §25.43), which
    /// `scripts/gen-test-vectors-p256.py` recomputes from the vector's `m` and
    /// `ctx`: the bytes both parts sign (PQ-003 criterion 2).
    #[test]
    fn vector_153_message_representative() -> TestResult {
        let m_prime = message_representative(VECTOR_153_M, VECTOR_153_CTX)?;
        assert_eq!(hex::encode(m_prime), VECTOR_153_M_PRIME);
        Ok(())
    }

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    /// PQ-003 criterion 6: each secret field's own type wipes it on drop. No
    /// local type claims the marker, so each line names the library type a
    /// field holds; the crate docs hold the `compile_fail` tests for `Debug`
    /// and `Serialize`.
    #[test]
    fn signing_key_field_types_zeroize_on_drop() {
        // The `mldsa` field: fails if `ml-dsa`'s `zeroize` feature is dropped
        // from the workspace manifest or the field changes to a type without
        // the wipe.
        assert_zeroize_on_drop::<SigningKey<MlDsa87>>();
        // `P384Scalar`'s one field, under the boxed `p384` field: fails if
        // `p384` drops `ZeroizeOnDrop` from its signing key or the scalar
        // moves to a type without it.
        assert_zeroize_on_drop::<::p384::ecdsa::SigningKey>();
    }
}
