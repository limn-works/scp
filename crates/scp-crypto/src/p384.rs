//! P-384 for SCP (`09-security-model.md` §9.3.1, §9.5).
//!
//! This module is the single home of SCP's P-384 arithmetic. It has three
//! uses: reading Apple's App Attest certificate chain, whose two issuers, the
//! App Attestation Root CA and its intermediate, hold P-384 keys (§9.3.1 App
//! Attest check 3); the ECDSA part of the composite signature
//! ([`crate::composite`], §9.5 "Composite signature"); and the ECDH part of the
//! MLKEM1024-P384 KEM ([`crate::mlkem1024p384`], §9.5 "HPKE"). It is pure: no
//! custody, no I/O, no async. Every function returns its result or a typed
//! [`P384Error`].
//!
//! - [`P384PublicKey::from_sec1`] is the only parser of a P-384 point. It
//!   accepts a 49-byte compressed or 97-byte uncompressed SEC1 point on the
//!   curve, and rejects the point at infinity.
//! - [`verify_prehash_der_lenient`] verifies a strict-DER `ECDSA-Sig-Value`
//!   over a 32-byte (SHA-256) or 48-byte (SHA-384) digest and accepts either
//!   value of `s`: Apple's certificate signatures follow no low-`s` rule, and
//!   §9.3.1 check 3 accepts both. It is the one verifier that accepts a high
//!   `s`, and nothing but the App Attest chain check calls it.
//! - Crate-private, for the composite signature and the KEM: `P384Scalar`, a
//!   secret scalar in `[1, n − 1]`; `ecdh_p384`; `sign_low_s_der`, which signs
//!   a SHA-384 digest under RFC 6979 and returns the low-`s` strict DER; and
//!   `verify_low_s_strict_der`, which refuses a high `s` (§9.5, ADR-073
//!   decision 13).
//!
//! Test support, compiled only under `cfg(test)` or the `testing` feature that
//! only dev-dependencies enable: [`P384SecretKey::from_seed`] and
//! [`sign_prehash_der`], which a test certificate authority uses to issue a
//! chain shaped like Apple's.

use ::p384::PublicKey;
use ::p384::ecdsa::signature::hazmat::PrehashVerifier;
use ::p384::ecdsa::{Signature, VerifyingKey};
use ::p384::elliptic_curve::sec1::ToSec1Point;

/// Length of a SEC1 compressed P-384 point.
pub const COMPRESSED_POINT_LEN: usize = 49;

/// Length of a SEC1 uncompressed P-384 point, the form X.509 certificates
/// carry in `subjectPublicKey`.
pub const UNCOMPRESSED_POINT_LEN: usize = 97;

/// Length of one P-384 scalar, `r` or `s`, as a big-endian field element.
pub const SCALAR_LEN: usize = 48;

/// Errors from the P-384 primitives. Each variant names one rejected input or
/// one failed check, so a caller can map it without parsing text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum P384Error {
    /// A SEC1 point encoding was neither 49 nor 97 bytes long.
    #[error("P-384 point encoding must be 49 or 97 bytes, got {0}")]
    InvalidPointLength(usize),
    /// A SEC1 point encoding carried a leading byte its length does not allow
    /// (49 bytes need `0x02`/`0x03`, 97 bytes need `0x04`).
    #[error("P-384 point encoding of {len} bytes has invalid leading byte {prefix:#04x}")]
    InvalidPointPrefix {
        /// Length of the rejected encoding.
        len: usize,
        /// The rejected leading byte.
        prefix: u8,
    },
    /// The decoded point is not on the P-384 curve, or is the point at
    /// infinity.
    #[error("P-384 point is not on the curve or is the point at infinity")]
    PointNotOnCurve,
    /// The digest was neither 32 bytes (SHA-256) nor 48 bytes (SHA-384).
    #[error("P-384 prehash must be 32 or 48 bytes, got {0}")]
    InvalidDigestLength(usize),
    /// A DER `ECDSA-Sig-Value` was not strict DER.
    #[error("ECDSA DER signature is malformed: {0}")]
    MalformedDer(&'static str),
    /// A signature's `r` or `s` was zero or not below the group order.
    #[error("P-384 signature r or s is zero or not below the group order")]
    SignatureScalarOutOfRange,
    /// The signature does not verify under the key and digest.
    #[error("P-384 signature does not verify")]
    VerificationFailed,
    /// A test seed did not reduce to a valid private scalar.
    #[error("P-384 private scalar is zero or not below the group order")]
    InvalidScalar,
    /// ECDSA signing failed (the RFC 6979 nonce yielded `r = 0` or `s = 0`).
    #[error("P-384 signing failed")]
    SigningFailed,
    /// A signature's `s` is above n/2, which §9.5 refuses for every signature
    /// but an App Attest issuer's.
    #[error("P-384 signature s is above n/2")]
    HighS,
}

/// A validated P-384 public key: on the curve and not the point at infinity.
///
/// [`P384PublicKey::from_sec1`] is the only constructor outside test support,
/// so every key reaching [`verify_prehash_der_lenient`] has passed point
/// validation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct P384PublicKey(PublicKey);

impl core::fmt::Debug for P384PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("P384PublicKey(")?;
        self.to_uncompressed()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

impl P384PublicKey {
    /// Parses and validates a SEC1 point.
    ///
    /// Accepts exactly a 49-byte compressed point led by `0x02` or `0x03`, or a
    /// 97-byte uncompressed point led by `0x04`.
    ///
    /// # Errors
    ///
    /// - [`P384Error::InvalidPointLength`] for any other length (including the
    ///   1-byte SEC1 encoding of the point at infinity).
    /// - [`P384Error::InvalidPointPrefix`] for a wrong leading byte.
    /// - [`P384Error::PointNotOnCurve`] when the coordinates fail the curve
    ///   equation or no `y` exists for a compressed `x`.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, P384Error> {
        match (bytes.len(), bytes.first().copied()) {
            (COMPRESSED_POINT_LEN, Some(0x02 | 0x03)) | (UNCOMPRESSED_POINT_LEN, Some(0x04)) => {}
            (len @ (COMPRESSED_POINT_LEN | UNCOMPRESSED_POINT_LEN), Some(prefix)) => {
                return Err(P384Error::InvalidPointPrefix { len, prefix });
            }
            (len, _) => return Err(P384Error::InvalidPointLength(len)),
        }
        // `from_sec1_bytes` checks the curve equation for the uncompressed form
        // (decompression yields only on-curve points) and rejects the identity.
        PublicKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| P384Error::PointNotOnCurve)
    }

    /// The 97-byte SEC1 uncompressed form.
    #[must_use]
    pub fn to_uncompressed(&self) -> [u8; UNCOMPRESSED_POINT_LEN] {
        let encoded = self.0.to_sec1_point(false);
        let mut out = [0u8; UNCOMPRESSED_POINT_LEN];
        out.copy_from_slice(encoded.as_bytes());
        out
    }

    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.0)
    }

    /// The validated point, for the ECDH in [`ecdh_p384`].
    pub(crate) const fn as_public_key(&self) -> &PublicKey {
        &self.0
    }
}

/// A P-384 private scalar in `[1, n − 1]`, for the composite signature's ECDSA
/// part and the KEM's group part. Its one field, `p384`'s signing key, wipes
/// the scalar in its own `Drop`; the type implements neither `Debug` nor
/// `Clone`.
pub(crate) struct P384Scalar(::p384::ecdsa::SigningKey);

impl P384Scalar {
    /// Reads a 48-byte big-endian scalar.
    ///
    /// # Errors
    ///
    /// [`P384Error::InvalidScalar`] when the scalar is zero or not below `n`.
    pub(crate) fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Result<Self, P384Error> {
        ::p384::ecdsa::SigningKey::from_slice(bytes)
            .map(Self)
            .map_err(|_| P384Error::InvalidScalar)
    }

    /// The public point `scalar · G`, which is never the point at infinity
    /// because the scalar is not zero.
    pub(crate) fn public_key(&self) -> P384PublicKey {
        P384PublicKey(PublicKey::from(self.0.verifying_key()))
    }
}

/// Length of the HKDF output the composite key's P-384 scalar reduces from
/// (§9.5 "Keys from seeds": `p384_input`, 56 bytes).
pub(crate) const WIDE_SCALAR_INPUT_LEN: usize = 56;

/// The P-384 group order minus one, `n − 1`, as a 448-bit integer: the
/// modulus of the FIPS 186-5 A.2.1 reduction in [`reduce_wide_scalar`].
///
/// `n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF
/// 581A0DB248B0A77AECEC196ACCC52973` (SEC 2 §2.5.1).
const N_MINUS_ONE_448: ::p384::elliptic_curve::bigint::NonZero<
    ::p384::elliptic_curve::bigint::U448,
> = ::p384::elliptic_curve::bigint::NonZero::<::p384::elliptic_curve::bigint::U448>::from_be_hex(
    "0000000000000000\
     FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF\
     581A0DB248B0A77AECEC196ACCC52972",
);

/// The FIPS 186-5 A.2.1 reduction of §9.5 "Keys from seeds":
/// `d = (int(p384_input) mod (n − 1)) + 1`, where `int` reads the 56 bytes
/// big-endian. The input carries 64 bits more than `n`, so the bias from
/// uniform is below 2^-64, and `d` lies in `[1, n − 1]` for every input.
///
/// Returns `d` as 48 big-endian bytes. Wiped: the `U448` and `U384`
/// intermediates and the encoded result; the stack copies the bigint
/// arithmetic makes are not.
pub(crate) fn reduce_wide_scalar(
    input: &zeroize::Zeroizing<[u8; WIDE_SCALAR_INPUT_LEN]>,
) -> zeroize::Zeroizing<[u8; SCALAR_LEN]> {
    use ::p384::elliptic_curve::bigint::{U384, U448};
    use zeroize::Zeroize;

    let mut wide = U448::from_be_slice(input.as_ref());
    let mut reduced = wide.rem(&N_MINUS_ONE_448);
    wide.zeroize();
    // `reduced < n − 1 < 2^384`, so truncating to 384 bits is exact.
    let mut narrow: U384 = reduced.resize();
    reduced.zeroize();
    let mut d = narrow.wrapping_add(&U384::ONE);
    narrow.zeroize();
    let mut encoded = d.to_be_bytes();
    d.zeroize();
    let mut out = zeroize::Zeroizing::new([0u8; SCALAR_LEN]);
    out.copy_from_slice(encoded.as_ref());
    encoded.zeroize();
    out
}

/// `ECDH(scalar, peer)`: the 48-byte x-coordinate of `scalar · peer`
/// (`ElementToSharedSecret` of draft-irtf-cfrg-concrete-hybrid-kems-04 §3.1.1).
/// `peer` is a [`P384PublicKey`], so it passed point validation (§9.5 "Key
/// validation") before this scalar multiplication.
pub(crate) fn ecdh_p384(
    scalar: &P384Scalar,
    peer: &P384PublicKey,
) -> zeroize::Zeroizing<[u8; SCALAR_LEN]> {
    let shared = ::p384::ecdh::diffie_hellman(
        scalar.0.as_nonzero_scalar(),
        peer.as_public_key().as_affine(),
    );
    let mut out = zeroize::Zeroizing::new([0u8; SCALAR_LEN]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

/// Signs a SHA-384 digest with an RFC 6979 (SHA-384) nonce and returns the
/// strict-DER `ECDSA-Sig-Value` of the low-`s` form: when `s > n/2` the
/// signature carries `n − s` (§9.5, ADR-073 decision 13).
///
/// # Errors
///
/// [`P384Error::SigningFailed`] when the nonce yields `r = 0` or `s = 0`.
pub(crate) fn sign_low_s_der(
    scalar: &P384Scalar,
    digest: &[u8; SCALAR_LEN],
) -> Result<Vec<u8>, P384Error> {
    use ::p384::ecdsa::signature::hazmat::PrehashSigner;

    let signature: Signature = scalar
        .0
        .sign_prehash(digest)
        .map_err(|_| P384Error::SigningFailed)?;
    let (r, s) = signature.normalize_s().split_bytes();
    encode_signature_der(r.as_slice(), s.as_slice())
}

/// Verifies a strict-DER `ECDSA-Sig-Value` over a SHA-384 digest and refuses a
/// high `s` (§9.5: "the DER is the one DER encoding of its `(r, s)`, no byte
/// follows it, and `s` is at most n/2").
///
/// # Errors
///
/// [`P384Error::MalformedDer`] or [`P384Error::SignatureScalarOutOfRange`]
/// when the DER is not strict, [`P384Error::HighS`] when `s > n/2`, and
/// [`P384Error::VerificationFailed`] when the signature does not verify.
pub(crate) fn verify_low_s_strict_der(
    key: &P384PublicKey,
    digest: &[u8; SCALAR_LEN],
    der_signature: &[u8],
) -> Result<(), P384Error> {
    use ::p384::elliptic_curve::scalar::IsHigh;

    let signature = der_to_signature(der_signature)?;
    if bool::from(signature.s().is_high()) {
        return Err(P384Error::HighS);
    }
    key.verifying_key()
        .verify_prehash(digest, &signature)
        .map_err(|_| P384Error::VerificationFailed)
}

/// Verifies a strict-DER `ECDSA-Sig-Value` over a 32-byte or 48-byte digest
/// under a P-384 key, accepting either value of `s`.
///
/// The digest is the SHA-256 or SHA-384 of the signed bytes; the caller hashes
/// with the algorithm the signature names. A 32-byte digest is the whole of
/// the ECDSA integer `e`, as FIPS 186-5 §6.4.2 takes a hash shorter than the
/// group order.
///
/// # Errors
///
/// [`P384Error::InvalidDigestLength`], [`P384Error::MalformedDer`],
/// [`P384Error::SignatureScalarOutOfRange`], or
/// [`P384Error::VerificationFailed`].
pub fn verify_prehash_der_lenient(
    key: &P384PublicKey,
    digest: &[u8],
    der_signature: &[u8],
) -> Result<(), P384Error> {
    if digest.len() != 32 && digest.len() != 48 {
        return Err(P384Error::InvalidDigestLength(digest.len()));
    }
    let signature = der_to_signature(der_signature)?;
    key.verifying_key()
        .verify_prehash(digest, &signature)
        .map_err(|_| P384Error::VerificationFailed)
}

/// Parses a strict-DER `ECDSA-Sig-Value` (RFC 3279 §2.2.3): a SEQUENCE with a
/// short-form length that covers the input exactly, holding exactly two
/// INTEGERs, each minimally encoded, non-negative, and at most 48 bytes of
/// magnitude. A P-384 `ECDSA-Sig-Value` is at most 2 + 2·(2 + 49) = 104 bytes,
/// so its lengths are all short form. A first length byte of 0x80 or more is
/// read as a short-form length of 128 or more: the SEQUENCE then holds more
/// bytes than two 48-byte INTEGERs fill, and an INTEGER then runs past the
/// SEQUENCE or exceeds 48 bytes, so a long-form length fails without a check
/// of its own.
pub(crate) fn der_to_signature(der: &[u8]) -> Result<Signature, P384Error> {
    let [tag, len, body @ ..] = der else {
        return Err(P384Error::MalformedDer("truncated SEQUENCE header"));
    };
    if *tag != 0x30 {
        return Err(P384Error::MalformedDer("expected SEQUENCE tag"));
    }
    if usize::from(*len) != body.len() {
        return Err(P384Error::MalformedDer(
            "SEQUENCE length does not match the input",
        ));
    }
    let (r, rest) = parse_der_integer(body)?;
    let (s, rest) = parse_der_integer(rest)?;
    if !rest.is_empty() {
        return Err(P384Error::MalformedDer("trailing bytes inside SEQUENCE"));
    }
    let mut r_bytes = [0u8; SCALAR_LEN];
    r_bytes[SCALAR_LEN - r.len()..].copy_from_slice(r);
    let mut s_bytes = [0u8; SCALAR_LEN];
    s_bytes[SCALAR_LEN - s.len()..].copy_from_slice(s);
    Signature::from_scalars(r_bytes, s_bytes).map_err(|_| P384Error::SignatureScalarOutOfRange)
}

/// Reads one strict-DER INTEGER and returns its magnitude without the sign
/// pad, plus the bytes after it.
fn parse_der_integer(input: &[u8]) -> Result<(&[u8], &[u8]), P384Error> {
    let [tag, len, rest @ ..] = input else {
        return Err(P384Error::MalformedDer("truncated INTEGER header"));
    };
    if *tag != 0x02 {
        return Err(P384Error::MalformedDer("expected INTEGER tag"));
    }
    let len = usize::from(*len);
    let (value, rest) = rest
        .split_at_checked(len)
        .ok_or(P384Error::MalformedDer("INTEGER runs past the SEQUENCE"))?;
    let magnitude = match value {
        [] => return Err(P384Error::MalformedDer("empty INTEGER")),
        [first, ..] if first & 0x80 != 0 => {
            return Err(P384Error::MalformedDer("negative INTEGER"));
        }
        [0x00, second, ..] if second & 0x80 == 0 => {
            return Err(P384Error::MalformedDer(
                "INTEGER has a redundant leading zero",
            ));
        }
        [0x00, tail @ ..] if !tail.is_empty() => tail,
        other => other,
    };
    if magnitude.len() > SCALAR_LEN {
        return Err(P384Error::SignatureScalarOutOfRange);
    }
    Ok((magnitude, rest))
}

/// A P-384 private key, for tests that issue a certificate chain shaped like
/// Apple's. `Debug` never prints the scalar.
#[cfg(any(test, feature = "testing"))]
pub struct P384SecretKey(::p384::ecdsa::SigningKey);

#[cfg(any(test, feature = "testing"))]
impl core::fmt::Debug for P384SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("P384SecretKey(..)")
    }
}

#[cfg(any(test, feature = "testing"))]
impl P384SecretKey {
    /// Derives a key from a 32-byte test seed: the scalar is
    /// `SHA-384("SCP-TEST-P384-KEY-V1:" ‖ seed)` read big-endian.
    ///
    /// # Errors
    ///
    /// [`P384Error::InvalidScalar`] when that digest is zero or not below the
    /// group order (probability about 2^-190).
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, P384Error> {
        use sha2::Digest as _;

        let mut hasher = sha2::Sha384::new();
        hasher.update(b"SCP-TEST-P384-KEY-V1:");
        hasher.update(seed);
        let mut scalar = zeroize::Zeroizing::new([0u8; SCALAR_LEN]);
        scalar.copy_from_slice(&hasher.finalize());
        ::p384::ecdsa::SigningKey::from_slice(scalar.as_ref())
            .map(Self)
            .map_err(|_| P384Error::InvalidScalar)
    }

    /// The key's public point.
    ///
    /// # Errors
    ///
    /// [`P384Error::PointNotOnCurve`] if the signing key's point fails
    /// validation, which a valid scalar never produces.
    pub fn public_key(&self) -> Result<P384PublicKey, P384Error> {
        PublicKey::from_affine(*self.0.verifying_key().as_affine())
            .map(P384PublicKey)
            .map_err(|_| P384Error::PointNotOnCurve)
    }
}

/// Signs a 32-byte or 48-byte digest and returns the strict-DER
/// `ECDSA-Sig-Value`.
///
/// The nonce is RFC 6979 deterministic. With `high_s` false the signature
/// carries the low `s`; with `high_s` true it carries `n − s`, the other value
/// a verifier that accepts either must take.
///
/// # Errors
///
/// [`P384Error::InvalidDigestLength`] or [`P384Error::SigningFailed`].
#[cfg(any(test, feature = "testing"))]
pub fn sign_prehash_der(
    key: &P384SecretKey,
    digest: &[u8],
    high_s: bool,
) -> Result<Vec<u8>, P384Error> {
    use ::p384::ecdsa::signature::hazmat::PrehashSigner;

    if digest.len() != 32 && digest.len() != 48 {
        return Err(P384Error::InvalidDigestLength(digest.len()));
    }
    let signature: Signature = key
        .0
        .sign_prehash(digest)
        .map_err(|_| P384Error::SigningFailed)?;
    let low = signature.normalize_s();
    let chosen = if high_s {
        let (r, s) = low.split_scalars();
        let negated = -*s;
        Signature::from_scalars(r.to_bytes(), negated.to_bytes())
            .map_err(|_| P384Error::SigningFailed)?
    } else {
        low
    };
    let (r, s) = chosen.split_bytes();
    encode_signature_der(r.as_slice(), s.as_slice())
}

/// The strict-DER `ECDSA-Sig-Value` of two big-endian scalars of at most
/// [`SCALAR_LEN`] bytes each.
pub(crate) fn encode_signature_der(r: &[u8], s: &[u8]) -> Result<Vec<u8>, P384Error> {
    fn short_len(len: usize) -> Result<u8, P384Error> {
        u8::try_from(len)
            .ok()
            .filter(|len| *len < 0x80)
            .ok_or(P384Error::SigningFailed)
    }
    fn integer(out: &mut Vec<u8>, value: &[u8]) -> Result<(), P384Error> {
        let start = value.iter().position(|b| *b != 0).unwrap_or(value.len());
        let magnitude = value.get(start..).ok_or(P384Error::SigningFailed)?;
        // Zero encodes as one 0x00 byte; a set high bit needs a sign pad.
        let pad = magnitude.first().is_none_or(|b| b & 0x80 != 0);
        out.push(0x02);
        out.push(short_len(magnitude.len() + usize::from(pad))?);
        if pad {
            out.push(0x00);
        }
        out.extend_from_slice(magnitude);
        Ok(())
    }
    let mut body = Vec::with_capacity(2 * (2 + SCALAR_LEN + 1));
    integer(&mut body, r)?;
    integer(&mut body, s)?;
    let mut der = Vec::with_capacity(body.len() + 2);
    der.push(0x30);
    der.push(short_len(body.len())?);
    der.extend_from_slice(&body);
    Ok(der)
}

#[cfg(test)]
mod tests {
    use ::p384::elliptic_curve::scalar::IsHigh;
    use sha2::{Digest, Sha256, Sha384};

    use super::*;

    type BoxError = Box<dyn std::error::Error>;
    type TestResult = Result<(), BoxError>;

    fn key(seed: u8) -> Result<P384SecretKey, P384Error> {
        P384SecretKey::from_seed(&[seed; 32])
    }

    fn s_is_high(der: &[u8]) -> Result<bool, P384Error> {
        Ok(bool::from(der_to_signature(der)?.s().is_high()))
    }

    /// A DER TLV with a short-form length.
    fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, BoxError> {
        let mut out = vec![tag, u8::try_from(content.len())?];
        out.extend_from_slice(content);
        Ok(out)
    }

    /// The `r` and `s` INTEGER contents of a strict-DER signature, sign pads
    /// kept.
    fn integers(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BoxError> {
        let body = der.get(2..).ok_or("short")?;
        let r_len = usize::from(*body.get(1).ok_or("short")?);
        let r = body.get(2..2 + r_len).ok_or("short")?.to_vec();
        let rest = body.get(2 + r_len..).ok_or("short")?;
        let s_len = usize::from(*rest.get(1).ok_or("short")?);
        let s = rest.get(2..2 + s_len).ok_or("short")?.to_vec();
        Ok((r, s))
    }

    /// The first deterministic signature, over `SHA-384([i])`, whose `r`
    /// content satisfies `wanted`.
    fn signature_where(
        key: &P384SecretKey,
        wanted: fn(&[u8]) -> bool,
    ) -> Result<(Vec<u8>, Vec<u8>), BoxError> {
        for i in 0..=u8::MAX {
            let digest = Sha384::digest([i]).to_vec();
            let signature = sign_prehash_der(key, &digest, false)?;
            if wanted(&integers(&signature)?.0) {
                return Ok((digest, signature));
            }
        }
        Err("no signature found".into())
    }

    fn sequence(r: &[u8], tail: &[u8]) -> Result<Vec<u8>, BoxError> {
        tlv(0x30, &[r, tail].concat())
    }

    #[test]
    fn sha384_digest_low_and_high_s_both_verify() -> TestResult {
        let key = key(1)?;
        let public = key.public_key()?;
        let digest = Sha384::digest(b"tbs");
        let low = sign_prehash_der(&key, &digest, false)?;
        let high = sign_prehash_der(&key, &digest, true)?;
        assert!(!s_is_high(&low)?);
        assert!(s_is_high(&high)?);
        assert_ne!(low, high);
        assert_eq!(verify_prehash_der_lenient(&public, &digest, &low), Ok(()));
        assert_eq!(verify_prehash_der_lenient(&public, &digest, &high), Ok(()));
        Ok(())
    }

    #[test]
    fn sha256_digest_verifies_under_p384_key() -> TestResult {
        let key = key(2)?;
        let public = key.public_key()?;
        let digest = Sha256::digest(b"tbs");
        let sig = sign_prehash_der(&key, &digest, false)?;
        assert_eq!(verify_prehash_der_lenient(&public, &digest, &sig), Ok(()));
        Ok(())
    }

    #[test]
    fn wrong_digest_key_or_bit_fails() -> TestResult {
        let key1 = key(3)?;
        let public = key1.public_key()?;
        let other = key(4)?.public_key()?;
        let digest = Sha384::digest(b"tbs");
        let sig = sign_prehash_der(&key1, &digest, false)?;
        assert_eq!(verify_prehash_der_lenient(&public, &digest, &sig), Ok(()));
        let other_digest = Sha384::digest(b"other");
        assert_eq!(
            verify_prehash_der_lenient(&public, &other_digest, &sig),
            Err(P384Error::VerificationFailed)
        );
        assert_eq!(
            verify_prehash_der_lenient(&other, &digest, &sig),
            Err(P384Error::VerificationFailed)
        );
        let mut flipped = sig;
        let last = flipped.last_mut().ok_or("empty signature")?;
        *last ^= 1;
        assert_eq!(
            verify_prehash_der_lenient(&public, &digest, &flipped),
            Err(P384Error::VerificationFailed)
        );
        Ok(())
    }

    #[test]
    fn digest_length_other_than_32_or_48_rejected() -> TestResult {
        let key = key(5)?;
        let public = key.public_key()?;
        let digest = Sha384::digest(b"tbs");
        let sig = sign_prehash_der(&key, &digest, false)?;
        assert_eq!(verify_prehash_der_lenient(&public, &digest, &sig), Ok(()));
        for len in [0, 31, 33, 47, 49, 64] {
            assert_eq!(
                verify_prehash_der_lenient(&public, &vec![0u8; len], &sig),
                Err(P384Error::InvalidDigestLength(len))
            );
        }
        Ok(())
    }

    /// One row per rule of the strict-DER parser, each with the exact reason
    /// that rule gives. Every row fails while parsing, before any
    /// verification, so one digest serves every row.
    #[test]
    fn non_strict_der_rejected() -> TestResult {
        use P384Error::{MalformedDer as M, SignatureScalarOutOfRange as Range};

        let key = key(6)?;
        let public = key.public_key()?;
        // `r` with its high bit set, so DER writes a sign pad.
        let (padded_digest, padded) = signature_where(&key, |r| r.len() == 49)?;
        // `r` of 48 bytes whose high bit is clear.
        let (digest, plain) = signature_where(&key, |r| {
            r.len() == 48 && r.first().is_some_and(|b| *b != 0)
        })?;
        for (signed, signature) in [(&padded_digest, &padded), (&digest, &plain)] {
            assert_eq!(
                verify_prehash_der_lenient(&public, signed, signature),
                Ok(())
            );
        }
        let (padded_r, padded_s) = integers(&padded)?;
        let (r, s) = integers(&plain)?;
        let s = tlv(0x02, &s)?;
        let mut appended = plain.clone();
        appended.push(0x00);
        let mut wrong_tag = plain;
        *wrong_tag.first_mut().ok_or("empty")? = 0x31;

        let rows: [(&str, Vec<u8>, P384Error); 12] = [
            ("empty input", vec![], M("truncated SEQUENCE header")),
            ("SET tag", wrong_tag, M("expected SEQUENCE tag")),
            (
                "byte after the SEQUENCE",
                appended,
                M("SEQUENCE length does not match the input"),
            ),
            (
                "byte inside the SEQUENCE after s",
                sequence(&tlv(0x02, &r)?, &[s.as_slice(), &[0x00]].concat())?,
                M("trailing bytes inside SEQUENCE"),
            ),
            (
                "BIT STRING for r",
                sequence(&tlv(0x03, &r)?, &s)?,
                M("expected INTEGER tag"),
            ),
            (
                "truncated INTEGER header",
                vec![0x30, 0x01, 0x02],
                M("truncated INTEGER header"),
            ),
            (
                "INTEGER past the SEQUENCE",
                vec![0x30, 0x03, 0x02, 0x05, 0x01],
                M("INTEGER runs past the SEQUENCE"),
            ),
            (
                "empty INTEGER",
                vec![0x30, 0x02, 0x02, 0x00],
                M("empty INTEGER"),
            ),
            (
                "r with its sign pad removed",
                sequence(
                    &tlv(0x02, padded_r.get(1..).ok_or("pad")?)?,
                    &tlv(0x02, &padded_s)?,
                )?,
                M("negative INTEGER"),
            ),
            (
                "redundant leading zero",
                sequence(&tlv(0x02, &[&[0x00], r.as_slice()].concat())?, &s)?,
                M("INTEGER has a redundant leading zero"),
            ),
            (
                "49-byte magnitude",
                sequence(&tlv(0x02, &[&[0x01], r.as_slice()].concat())?, &s)?,
                Range,
            ),
            (
                "r above the group order",
                sequence(&tlv(0x02, &[&[0x00][..], &[0xff; 48]].concat())?, &s)?,
                Range,
            ),
        ];
        for (what, signature, reason) in rows {
            assert_eq!(
                verify_prehash_der_lenient(&public, &digest, &signature),
                Err(reason),
                "{what}"
            );
        }
        Ok(())
    }

    /// `sign_low_s_der` returns the low `s` for every digest, its signatures
    /// verify under `verify_low_s_strict_der`, and the high form of each is
    /// refused there with the high-`s` error while the App Attest verifier
    /// still takes it.
    #[test]
    fn low_s_signer_and_strict_verifier() -> TestResult {
        let scalar = P384Scalar::from_bytes(&[0x42; SCALAR_LEN])?;
        let public = scalar.public_key();
        for i in 0..32u8 {
            let mut digest = [0u8; SCALAR_LEN];
            digest.copy_from_slice(&Sha384::digest([i]));
            let der = sign_low_s_der(&scalar, &digest)?;
            assert!(!s_is_high(&der)?);
            assert_eq!(verify_low_s_strict_der(&public, &digest, &der), Ok(()));
            let (r, s) = der_to_signature(&der)?.split_scalars();
            let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes())?;
            let (r, s) = high.split_bytes();
            let high_der = encode_signature_der(r.as_slice(), s.as_slice())?;
            assert_eq!(
                verify_low_s_strict_der(&public, &digest, &high_der),
                Err(P384Error::HighS)
            );
            assert_eq!(
                verify_prehash_der_lenient(&public, &digest, &high_der),
                Ok(())
            );
            let mut other = digest;
            other[0] ^= 1;
            assert_eq!(
                verify_low_s_strict_der(&public, &other, &der),
                Err(P384Error::VerificationFailed)
            );
        }
        Ok(())
    }

    /// The RFC 6979 A.2.6 key derives its published public point, and its
    /// SHA-384 signatures of "sample" and "test" are the published `r` with
    /// `n - s` for the published `s`, which is above n/2 in both.
    #[test]
    fn rfc6979_a26_p384_sha384() -> TestResult {
        const X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba\
                         9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
        const PUBLIC: &str = "04\
             ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e\
             06aae5286b300c64def8f0ea9055866064a254515480bc13\
             8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9\
             f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";
        const SAMPLE: &str = "3065023100\
             94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa7\
             3d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46\
             0230\
             6610b514ea0e87315e01bf24d9fcec70ecf18bf5e69dbad9\
             a727ea302393848fb4f04c6cd0423fdc7169525094629eab";
        const TEST: &str = "3065023100\
             8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36\
             ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db\
             0230\
             222f89fbb72bd275bc50ba507c9031b21741f94b7a1649e4\
             44e71e6edcfe09feeda66eae426701132db096e8860a83ce";

        let mut x = [0u8; SCALAR_LEN];
        hex::decode_to_slice(X, &mut x)?;
        let scalar = P384Scalar::from_bytes(&x)?;
        assert_eq!(hex::encode(scalar.public_key().to_uncompressed()), PUBLIC);
        for (message, expected) in [("sample", SAMPLE), ("test", TEST)] {
            let mut digest = [0u8; SCALAR_LEN];
            digest.copy_from_slice(&Sha384::digest(message));
            assert_eq!(hex::encode(sign_low_s_der(&scalar, &digest)?), expected);
        }
        Ok(())
    }

    /// `ecdh_p384` agrees in both directions and differs for another peer;
    /// `P384Scalar` refuses zero and `n` or more.
    #[test]
    fn ecdh_agrees_and_scalars_validate() -> TestResult {
        let a = P384Scalar::from_bytes(&[0x01; SCALAR_LEN])?;
        let b = P384Scalar::from_bytes(&[0x02; SCALAR_LEN])?;
        let c = P384Scalar::from_bytes(&[0x03; SCALAR_LEN])?;
        let ab = ecdh_p384(&a, &b.public_key());
        let ba = ecdh_p384(&b, &a.public_key());
        let ac = ecdh_p384(&a, &c.public_key());
        assert!(ab.as_ref() == ba.as_ref(), "ECDH disagrees");
        assert!(ab.as_ref() != ac.as_ref(), "ECDH ignores the peer");
        for bad in [[0x00; SCALAR_LEN], [0xff; SCALAR_LEN]] {
            assert!(matches!(
                P384Scalar::from_bytes(&bad),
                Err(P384Error::InvalidScalar)
            ));
        }
        Ok(())
    }

    #[test]
    fn point_validation() -> TestResult {
        let public = key(7)?.public_key()?;
        let point = public.to_uncompressed();
        assert_eq!(P384PublicKey::from_sec1(&point), Ok(public));
        let compressed = public.0.to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), COMPRESSED_POINT_LEN);
        assert_eq!(P384PublicKey::from_sec1(compressed.as_bytes()), Ok(public));
        let mut off_curve = point;
        *off_curve.last_mut().ok_or("empty point")? ^= 1;
        assert_eq!(
            P384PublicKey::from_sec1(&off_curve),
            Err(P384Error::PointNotOnCurve)
        );
        let mut bad_prefix = point;
        *bad_prefix.first_mut().ok_or("empty point")? = 0x06;
        assert_eq!(
            P384PublicKey::from_sec1(&bad_prefix),
            Err(P384Error::InvalidPointPrefix {
                len: 97,
                prefix: 0x06
            })
        );
        let mut uncompressed_prefix = compressed.as_bytes().to_vec();
        *uncompressed_prefix.first_mut().ok_or("empty point")? = 0x04;
        assert_eq!(
            P384PublicKey::from_sec1(&uncompressed_prefix),
            Err(P384Error::InvalidPointPrefix {
                len: 49,
                prefix: 0x04
            })
        );
        assert_eq!(
            P384PublicKey::from_sec1(point.get(..65).ok_or("short")?),
            Err(P384Error::InvalidPointLength(65))
        );
        assert_eq!(
            P384PublicKey::from_sec1(&[0x00]),
            Err(P384Error::InvalidPointLength(1))
        );
        Ok(())
    }
}
