//! P-256 primitives for the uses outside standards fix (spec §9.5, §9.10.4.A).
//!
//! SCP's own signatures are the composite of ML-DSA-87 and ECDSA on P-384
//! (§9.5, [`crate::composite`]); no SCP identity signs with P-256. This module
//! keeps the P-256 arithmetic that the remaining uses need, and nothing else:
//!
//! - ES256 (RFC 7518 §3.4) push provider tokens: the Web Push VAPID token
//!   (RFC 8292) and the APNs provider JWT, which Apple requires to be ES256.
//!   [`jose`] signs and verifies them; it is the only ECDSA code here.
//! - Web Push message encryption (RFC 8291): the P-256 ECDH of
//!   [`crate::webpush`], through [`ecdh_p256`].
//! - The pseudonym derivation's fixed seed-to-point step (§9.10.4.A):
//!   [`P256SecretKey::from_seed`] under [`SeedLabel::Pseudonym`].
//! - Validation of a P-256 point another standard hands SCP, such as an App
//!   Attest leaf key (§9.3.1).
//!
//! It is pure: no custody, no I/O, no async. Every function either returns its
//! result or a typed [`P256Error`]; nothing falls back.
//!
//! Point validation (§9.5): [`P256PublicKey::from_sec1`] accepts only a 33-byte
//! point led by `0x02`/`0x03` or a 65-byte point led by `0x04`, checks the curve
//! equation, and rejects the point at infinity. It is the only parser of
//! [`P256PublicKey`], so every point reaching [`jose`] or [`ecdh_p256`] has
//! passed it.
//!
//! Seed to scalar (§9.10.4, §25.2): [`P256SecretKey::from_seed`] runs the FIPS 186-5
//! Appendix A.2.1 extra-random-bits method: HKDF-Expand-SHA256 the 32-byte seed
//! to 48 bytes under a label, reduce modulo `n − 1`, add one.

use ::p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use ::p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use ::p256::elliptic_curve::bigint::{NonZero, U256, U384};
use ::p256::elliptic_curve::scalar::IsHigh;
use ::p256::elliptic_curve::sec1::ToSec1Point;
use ::p256::{NonZeroScalar, PublicKey};
use zeroize::{Zeroize, Zeroizing};

/// Length of a SEC1 compressed P-256 point (the pseudonym point form,
/// §9.10.4).
pub const COMPRESSED_POINT_LEN: usize = 33;

/// Length of a SEC1 uncompressed P-256 point (the Web Push `p256dh` form,
/// RFC 8291 §3.1, and the HPKE key form, RFC 9180 §7.1).
pub const UNCOMPRESSED_POINT_LEN: usize = 65;

/// Length of a raw `r ‖ s` ES256 signature (RFC 7518 §3.4).
pub const SIGNATURE_LEN: usize = 64;

/// The P-256 group order minus one, `n − 1`, as a 384-bit integer: the modulus
/// of the FIPS 186-5 A.2.1 reduction in [`seed_to_scalar`].
///
/// `n = FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`
/// (RFC 6979 A.2.5 prints the same `q`).
const N_MINUS_ONE: NonZero<U384> = NonZero::<U384>::from_be_hex(
    "00000000000000000000000000000000\
     FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550",
);

/// Errors from the P-256 primitives. Each variant names one rejected input or
/// one failed check, so a caller can map it without parsing text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum P256Error {
    /// A SEC1 point encoding was neither 33 nor 65 bytes long.
    #[error("P-256 point encoding must be 33 or 65 bytes, got {0}")]
    InvalidPointLength(usize),
    /// An uncompressed SEC1 point encoding (the Web Push and HPKE wire key
    /// form) was not exactly 65 bytes long.
    #[error("P-256 uncompressed point must be 65 bytes, got {0} bytes")]
    InvalidUncompressedLength(usize),
    /// A SEC1 point encoding carried a leading byte its length does not allow
    /// (33 bytes need `0x02`/`0x03`, 65 bytes need `0x04`).
    #[error("P-256 point encoding of {len} bytes has invalid leading byte {prefix:#04x}")]
    InvalidPointPrefix {
        /// Length of the rejected encoding.
        len: usize,
        /// The rejected leading byte.
        prefix: u8,
    },
    /// The decoded point is not on the P-256 curve, or is the point at
    /// infinity.
    #[error("P-256 point is not on the curve or is the point at infinity")]
    PointNotOnCurve,
    /// A private scalar was zero or not below the group order.
    #[error("P-256 private scalar is zero or not below the group order")]
    InvalidScalar,
    /// A raw signature was not exactly 64 bytes.
    #[error("P-256 signature must be 64 bytes, got {0}")]
    InvalidSignatureLength(usize),
    /// A signature's `r` or `s` was zero or not below the group order.
    #[error("P-256 signature r or s is zero or not below the group order")]
    SignatureScalarOutOfRange,
    /// A signature's `s` exceeds `n/2`, which [`jose::es256_verify_strict`]
    /// rejects.
    #[error("P-256 signature s exceeds n/2 (the strict ES256 verifier rejects high s)")]
    HighS,
    /// The signature does not verify under the key and message.
    #[error("P-256 signature does not verify")]
    VerificationFailed,
    /// ECDSA signing failed (RFC 6979 produced a nonce yielding `r = 0` or
    /// `s = 0`, probability about 2^-256).
    #[error("P-256 signing failed")]
    SigningFailed,
}

/// The HKDF-Expand `info` label of a [`P256SecretKey::from_seed`] derivation. Each label
/// is a separate domain, so the same seed yields unrelated scalars under two
/// labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeedLabel {
    /// `"SCP-PSEUDONYM-P256-V1"`: the per-context pseudonym scalar (§9.10.4).
    Pseudonym,
    /// `"SCP-TEST-VECTOR-KEY-V1"`: the §25.2 reference key material.
    TestVectorKey,
}

impl SeedLabel {
    /// The label's bytes, as §9.10.4 and §25.2 print them.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Pseudonym => b"SCP-PSEUDONYM-P256-V1",
            Self::TestVectorKey => b"SCP-TEST-VECTOR-KEY-V1",
        }
    }
}

/// A validated P-256 public key: on the curve and not the point at infinity.
///
/// The only constructors are [`P256PublicKey::from_sec1`] and
/// [`P256SecretKey::public_key`], so holding one proves §9.5 point validation
/// has run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct P256PublicKey(PublicKey);

impl core::fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("P256PublicKey")
            .field(&Hex(&self.to_compressed()))
            .finish()
    }
}

impl P256PublicKey {
    /// Parses and validates a SEC1 point (§9.5 point validation).
    ///
    /// Accepts exactly a 33-byte compressed point led by `0x02` or `0x03`, or a
    /// 65-byte uncompressed point led by `0x04`.
    ///
    /// # Errors
    ///
    /// - [`P256Error::InvalidPointLength`] for any other length (including the
    ///   1-byte SEC1 encoding of the point at infinity).
    /// - [`P256Error::InvalidPointPrefix`] for a wrong leading byte (hybrid
    ///   `0x06`/`0x07` encodings included).
    /// - [`P256Error::PointNotOnCurve`] when the coordinates fail the curve
    ///   equation or no `y` exists for a compressed `x`.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self, P256Error> {
        match (bytes.len(), bytes.first().copied()) {
            (COMPRESSED_POINT_LEN, Some(0x02 | 0x03)) | (UNCOMPRESSED_POINT_LEN, Some(0x04)) => {}
            (len @ (COMPRESSED_POINT_LEN | UNCOMPRESSED_POINT_LEN), Some(prefix)) => {
                return Err(P256Error::InvalidPointPrefix { len, prefix });
            }
            (len, _) => return Err(P256Error::InvalidPointLength(len)),
        }
        // `from_sec1_bytes` decodes the point, checks y² = x³ − 3x + b for the
        // uncompressed form (decompression can only yield an on-curve point for
        // the compressed form, or fails), and rejects the identity.
        PublicKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| P256Error::PointNotOnCurve)
    }

    /// Parses and validates a 65-byte uncompressed SEC1 point, the wire form of
    /// a Web Push `p256dh` key (RFC 8291 §3.1) and of every DHKEM(P-256) key
    /// (RFC 9180 §7.1.1): `0x04 ‖ x ‖ y`, on the curve, not the point at
    /// infinity (§9.5 point validation).
    ///
    /// This is SCP's one parser of a peer-supplied uncompressed P-256 point;
    /// every wire-key check calls it and maps the error into its own type.
    ///
    /// # Errors
    ///
    /// - [`P256Error::InvalidUncompressedLength`] for any length other than 65.
    /// - [`P256Error::InvalidPointPrefix`] for a 65-byte value not led by `0x04`.
    /// - [`P256Error::PointNotOnCurve`] when the coordinates fail the curve
    ///   equation.
    pub fn from_uncompressed(bytes: &[u8]) -> Result<Self, P256Error> {
        if bytes.len() != UNCOMPRESSED_POINT_LEN {
            return Err(P256Error::InvalidUncompressedLength(bytes.len()));
        }
        // At 65 bytes `from_sec1` admits only the `0x04` prefix, so the length
        // check above is the whole difference from the general SEC1 parser.
        Self::from_sec1(bytes)
    }

    /// The 33-byte SEC1 compressed form: the §9.10.4 pseudonym point encoding.
    #[must_use]
    pub fn to_compressed(&self) -> [u8; COMPRESSED_POINT_LEN] {
        let encoded = self.0.to_sec1_point(true);
        let mut out = [0u8; COMPRESSED_POINT_LEN];
        out.copy_from_slice(encoded.as_bytes());
        out
    }

    /// The 65-byte SEC1 uncompressed form: the Web Push (RFC 8291 §3.1) and
    /// HPKE (RFC 9180 §7.1) key encoding.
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
}

/// A P-256 private key. It signs ES256 tokens ([`jose`]) and agrees keys
/// ([`ecdh_p256`]); §25.2 uses one key in both roles.
///
/// The inner scalar is zeroized on drop by `p256`. `Debug` never prints it.
#[derive(Clone)]
pub struct P256SecretKey(SigningKey);

impl core::fmt::Debug for P256SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("P256SecretKey")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl P256SecretKey {
    /// Builds a key from a 32-byte big-endian scalar.
    ///
    /// # Errors
    ///
    /// [`P256Error::InvalidScalar`] when the scalar is zero or not below `n`.
    pub fn from_scalar_bytes(scalar: &[u8; 32]) -> Result<Self, P256Error> {
        SigningKey::from_slice(scalar)
            .map(Self)
            .map_err(|_| P256Error::InvalidScalar)
    }

    /// Draws a fresh key from `rng`, uniform over `[1, n − 1]`.
    ///
    /// Infallible: it draws 32 bytes at a time and keeps the first draw that
    /// [`from_scalar_bytes`](Self::from_scalar_bytes) accepts (non-zero and
    /// below `n`). A draw is rejected with probability about `2^-32`. Each
    /// rejected draw is wiped. Callers pass `rand::rngs::OsRng`.
    #[must_use]
    pub fn random(rng: &mut impl rand_core::CryptoRngCore) -> Self {
        let mut draw = Zeroizing::new([0u8; 32]);
        loop {
            rng.fill_bytes(draw.as_mut());
            if let Ok(key) = Self::from_scalar_bytes(&draw) {
                return key;
            }
        }
    }

    /// Derives a key from a 32-byte seed by the FIPS 186-5 A.2.1
    /// seed-to-scalar reduction under `label` (§9.10.4, §25.2).
    #[must_use]
    pub fn from_seed(label: SeedLabel, seed: &[u8; 32]) -> Self {
        Self(SigningKey::from(seed_to_scalar(label, seed)))
    }

    /// The public key `d·G`.
    #[must_use]
    pub fn public_key(&self) -> P256PublicKey {
        P256PublicKey(PublicKey::from(self.0.verifying_key()))
    }

    /// The 32-byte big-endian private scalar, zeroized on drop.
    #[must_use]
    pub fn to_scalar_bytes(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        let mut bytes = self.0.to_bytes();
        out.copy_from_slice(&bytes);
        bytes.as_mut_slice().zeroize();
        out
    }
}

/// FIPS 186-5 Appendix A.2.1 (extra random bits) seed-to-scalar, as §9.10.4
/// and §25.2 state it:
///
/// ```text
/// scalar_input = HKDF-Expand-SHA256(prk = seed, info = label, L = 48)
/// d            = (int(scalar_input) mod (n − 1)) + 1
/// ```
///
/// The 48-byte input carries 128 bits more than `n`, so the bias from uniform
/// is below 2^-128. There is no reject-and-retry and no direct reduction of the
/// 32-byte seed, both of which §9.10.4 forbids.
///
/// Wiped: the 48-byte `scalar_input` (`Zeroizing`), the `U384` and `U256`
/// reduction intermediates, and the HMAC states and Expand blocks
/// ([`crate::kdf`]). Not wiped: the stack copies [`crate::kdf`] names, and
/// those of the returned `NonZeroScalar` left on the stack when it moves by
/// value.
fn seed_to_scalar(label: SeedLabel, seed: &[u8; 32]) -> NonZeroScalar {
    // A 32-byte PRK is `HashLen`, and 48 ≤ 255 · HashLen, so the call cannot
    // fail.
    let mut okm = Zeroizing::new([0u8; 48]);
    let Ok(()) = crate::kdf::hkdf_sha256_expand(seed, &[label.as_bytes()], okm.as_mut()) else {
        unreachable!("a 32-byte PRK is HashLen, and 48 bytes is within 255 * HashLen")
    };
    let mut wide = U384::from_be_slice(okm.as_ref());
    let mut reduced = wide.rem(&N_MINUS_ONE);
    wide.zeroize();
    // `reduced < n − 1 < 2^256`, so truncating to 256 bits is exact.
    let mut narrow: U256 = reduced.resize();
    reduced.zeroize();
    let mut d = narrow.wrapping_add(&U256::ONE);
    narrow.zeroize();
    let scalar = Option::<NonZeroScalar>::from(NonZeroScalar::from_uint(d));
    d.zeroize();
    // `d = (x mod (n − 1)) + 1` lies in `[1, n − 1]` for every `x`, so
    // `from_uint` accepts it for every seed.
    let Some(scalar) = scalar else {
        unreachable!("(x mod (n - 1)) + 1 is always in [1, n - 1]")
    };
    scalar
}

/// P-256 ECDH: returns the 32-byte x-coordinate of `d·Q` (SEC1 §3.3.1), the
/// shared secret of RFC 8291 §3.1 and the DHKEM(P-256) `DH` output of
/// RFC 9180 §7.1.1.
///
/// `peer` has already passed §9.5 point validation by construction, which is
/// what closes the invalid-curve attack §9.5 names.
#[must_use]
pub fn ecdh_p256(key: &P256SecretKey, peer: &P256PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = ::p256::ecdh::diffie_hellman(key.0.as_nonzero_scalar(), peer.0.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

/// JOSE ES256 (RFC 7518 §3.4): ECDSA P-256 over SHA-256 of the JWS signing
/// input, with the signature as the fixed 64-byte `r ‖ s`.
///
/// The push provider tokens use it: the relay's APNs sender signs its provider
/// JWT (Apple requires ES256), and its Web Push sender signs the VAPID token
/// (RFC 8292 §2). No SCP identity signs or verifies with it (§9.5).
pub mod jose {
    use sha2::{Digest, Sha256};

    use super::{
        IsHigh, P256Error, P256PublicKey, P256SecretKey, PrehashSigner, PrehashVerifier,
        SIGNATURE_LEN, Signature,
    };

    /// The JOSE `alg` header value for ECDSA P-256 / SHA-256.
    pub const ES256_ALG: &str = "ES256";

    /// Signs a JWS signing input and returns the 64-byte ES256 signature.
    ///
    /// The input is `BASE64URL(header) '.' BASE64URL(payload)`. The nonce is
    /// RFC 6979's with SHA-256 over `SHA-256(signing_input)`, and the output is
    /// low-`s`, so it passes both [`es256_verify_strict`] and
    /// [`es256_verify_lenient`].
    ///
    /// # Errors
    ///
    /// [`P256Error::SigningFailed`] if the nonce yields `r = 0` or `s = 0`.
    pub fn es256_sign(
        key: &P256SecretKey,
        signing_input: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], P256Error> {
        let signature: Signature = key
            .0
            .sign_prehash(&Sha256::digest(signing_input))
            .map_err(|_| P256Error::SigningFailed)?;
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(&signature.normalize_s().to_bytes());
        Ok(out)
    }

    /// Verifies an ES256 signature SCP itself issued: 64 bytes, `r` and `s` in
    /// `[1, n − 1]`, `s ≤ n/2`, and a valid ECDSA equation over
    /// `SHA-256(signing_input)`.
    ///
    /// # Errors
    ///
    /// [`P256Error::InvalidSignatureLength`] (a DER-encoded signature, a
    /// common ES256 interop bug, lands here), [`P256Error::SignatureScalarOutOfRange`],
    /// [`P256Error::HighS`], or [`P256Error::VerificationFailed`].
    pub fn es256_verify_strict(
        key: &P256PublicKey,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), P256Error> {
        let signature = parse(signature)?;
        if bool::from(signature.s().is_high()) {
            return Err(P256Error::HighS);
        }
        verify(key, signing_input, &signature)
    }

    /// Verifies an ES256 signature an outside party issued, accepting high `s`:
    /// RFC 7518 imposes no low-`s` rule.
    ///
    /// # Errors
    ///
    /// [`P256Error::InvalidSignatureLength`], [`P256Error::SignatureScalarOutOfRange`],
    /// or [`P256Error::VerificationFailed`].
    pub fn es256_verify_lenient(
        key: &P256PublicKey,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), P256Error> {
        verify(key, signing_input, &parse(signature)?)
    }

    fn verify(
        key: &P256PublicKey,
        signing_input: &[u8],
        signature: &Signature,
    ) -> Result<(), P256Error> {
        key.verifying_key()
            .verify_prehash(&Sha256::digest(signing_input), signature)
            .map_err(|_| P256Error::VerificationFailed)
    }

    fn parse(signature: &[u8]) -> Result<Signature, P256Error> {
        if signature.len() != SIGNATURE_LEN {
            return Err(P256Error::InvalidSignatureLength(signature.len()));
        }
        // `from_slice` splits into r and s and rejects zero or ≥ n for either.
        Signature::from_slice(signature).map_err(|_| P256Error::SignatureScalarOutOfRange)
    }
}

struct Hex<'a>(&'a [u8]);

impl core::fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Test fixtures shared by every crate that needs a valid P-256 wire point.
///
/// Compiled only under `cfg(test)` or the `testing` feature, which only
/// dev-dependencies enable, so no shipped build carries it.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::{P256SecretKey, SeedLabel, UNCOMPRESSED_POINT_LEN};
    use sha2::{Digest as _, Sha256};

    /// A valid 65-byte uncompressed P-256 point (`0x04 ‖ x ‖ y`, on the
    /// curve), distinct per `seed`, for fixtures that need a wire key but not
    /// its scalar.
    #[must_use]
    pub fn valid_uncompressed_point(seed: u8) -> [u8; UNCOMPRESSED_POINT_LEN] {
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
            .public_key()
            .to_uncompressed()
    }

    /// A valid 65-byte uncompressed P-256 point derived from `label`, so each
    /// test identity (a DID) gets its own stable wire key and two fixtures
    /// naming the same identity get the same one.
    #[must_use]
    pub fn uncompressed_point_for(label: &str) -> [u8; UNCOMPRESSED_POINT_LEN] {
        let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &seed)
            .public_key()
            .to_uncompressed()
    }

    /// The initiator scalar `i` of the pinned RFC 5903 §8.1 P-256 ECDH vector.
    ///
    /// Every P-256 ECDH implementation compares against this vector (256-bit
    /// random ECP group): the scalars `i` and `r` and the x-coordinate of
    /// `i·r·G`, all big-endian hex.
    ///
    /// The key-custody tests of each bridge and host fake build the two keys
    /// from these scalars (or their public points) and assert that both sides
    /// of the agreement produce [`ECDH_VECTOR_SHARED_X`].
    pub const ECDH_VECTOR_SCALAR_I: &str =
        "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
    /// The responder's scalar `r` of [`ECDH_VECTOR_SCALAR_I`]'s vector.
    pub const ECDH_VECTOR_SCALAR_R: &str =
        "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
    /// The 65-byte uncompressed point `i·G` of the vector.
    pub const ECDH_VECTOR_PUBLIC_I: &str = "04\
        dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180\
        5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
    /// The 65-byte uncompressed point `r·G` of the vector.
    pub const ECDH_VECTOR_PUBLIC_R: &str = "04\
        d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63\
        56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
    /// The 32-byte x-coordinate of `i·r·G`: the DHKEM(P-256) `DH` output both
    /// sides of the vector compute.
    pub const ECDH_VECTOR_SHARED_X: &str =
        "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    use super::jose::{es256_sign, es256_verify_lenient, es256_verify_strict};
    use super::*;

    /// The pinned ECDH vector ([`testing::ECDH_VECTOR_SHARED_X`]) holds for
    /// [`ecdh_p256`] from both sides, and each scalar's public point is the
    /// vector's: the constant every other P-256 ECDH test compares against is
    /// the RFC 5903 §8.1 answer, not a value this crate computed.
    #[test]
    fn ecdh_p256_fixed_vector() {
        let scalar = |h: &str| -> [u8; 32] { hex::decode(h).unwrap().try_into().unwrap() };
        let i = P256SecretKey::from_scalar_bytes(&scalar(testing::ECDH_VECTOR_SCALAR_I)).unwrap();
        let r = P256SecretKey::from_scalar_bytes(&scalar(testing::ECDH_VECTOR_SCALAR_R)).unwrap();
        assert_eq!(
            hex::encode(i.public_key().to_uncompressed()),
            testing::ECDH_VECTOR_PUBLIC_I
        );
        assert_eq!(
            hex::encode(r.public_key().to_uncompressed()),
            testing::ECDH_VECTOR_PUBLIC_R
        );
        let ir = ecdh_p256(&i, &r.public_key());
        let ri = ecdh_p256(&r, &i.public_key());
        assert_eq!(hex::encode(*ir), testing::ECDH_VECTOR_SHARED_X);
        assert_eq!(*ir, *ri);
    }

    /// §9.5 point validation of the uncompressed wire form: one row per
    /// rejection class, with the valid point as the positive control. The
    /// length error names the received length.
    #[test]
    fn from_uncompressed_accepts_only_a_65_byte_on_curve_0x04_point() {
        let valid = testing::valid_uncompressed_point(1);
        let parsed = P256PublicKey::from_uncompressed(&valid).unwrap();
        assert_eq!(parsed.to_uncompressed(), valid);

        let mut compressed_prefix = valid;
        compressed_prefix[0] = 0x02;
        let mut off_curve = valid;
        off_curve[64] ^= 0x01;
        let rows: [(&str, Vec<u8>, P256Error); 5] = [
            (
                "64 bytes",
                valid[..64].to_vec(),
                P256Error::InvalidUncompressedLength(64),
            ),
            (
                "66 bytes",
                [&valid[..], &[0][..]].concat(),
                P256Error::InvalidUncompressedLength(66),
            ),
            (
                "0x02 prefix",
                compressed_prefix.to_vec(),
                P256Error::InvalidPointPrefix {
                    len: 65,
                    prefix: 0x02,
                },
            ),
            ("off curve", off_curve.to_vec(), P256Error::PointNotOnCurve),
            (
                "all zeros",
                vec![0u8; 65],
                P256Error::InvalidPointPrefix {
                    len: 65,
                    prefix: 0x00,
                },
            ),
        ];
        for (name, bytes, expected) in rows {
            assert_eq!(
                P256PublicKey::from_uncompressed(&bytes),
                Err(expected),
                "{name}"
            );
        }
        assert!(
            P256Error::InvalidUncompressedLength(32)
                .to_string()
                .contains("got 32 bytes")
        );
        // A 33-byte compressed point is valid SEC1 but not the wire form.
        let compressed = parsed.to_compressed();
        assert_eq!(
            P256PublicKey::from_uncompressed(&compressed),
            Err(P256Error::InvalidUncompressedLength(33))
        );
    }

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// `n` from RFC 6979 A.2.5 (`q`), for test-side arithmetic independent of
    /// the code under test.
    const N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

    /// `n − s` on 32-byte big-endian integers, by schoolbook subtraction.
    fn n_minus(s: &[u8; 32]) -> [u8; 32] {
        let n: [u8; 32] = h(N_HEX);
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut d = i16::from(n[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(d < 0);
            if d < 0 {
                d += 256;
            }
            out[i] = u8::try_from(d).unwrap();
        }
        assert_eq!(borrow, 0);
        out
    }

    /// `(n − 1)/2`, the largest `s` §9.5 admits.
    const HALF_N_HEX: &str = "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8";
    /// `(n + 1)/2`, the smallest high `s`.
    const HALF_N_PLUS_ONE_HEX: &str =
        "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a9";

    /// Builds a key and a VALID signature over `digest` whose `s` is exactly
    /// `s_hex`: with nonce `k = 1`, `R = G` and `r = G.x mod n`, so choosing
    /// `d = (s − z) / r` makes `s = k⁻¹(z + r·d)` hold.
    fn key_with_signature_s(digest: &[u8; 32], s_hex: &str) -> (P256PublicKey, [u8; 64]) {
        use p256::elliptic_curve::PrimeField;
        use p256::elliptic_curve::ops::Reduce;
        use p256::elliptic_curve::point::AffineCoordinates;
        use p256::{AffinePoint, FieldBytes, Scalar};

        let s_bytes: [u8; 32] = h(s_hex);
        let s = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(s_bytes))).unwrap();
        let z = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(*digest));
        let r = <Scalar as Reduce<FieldBytes>>::reduce(&AffinePoint::GENERATOR.x());
        let d = (s - z) * Option::<Scalar>::from(r.invert()).unwrap();
        let key = P256SecretKey::from_scalar_bytes(&d.to_repr().into()).unwrap();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r.to_repr());
        sig[32..].copy_from_slice(&s_bytes);
        (key.public_key(), sig)
    }

    /// The strict ES256 boundary: `s = (n − 1)/2` is low and passes strict
    /// verification; `s = (n + 1)/2` is high, so strict returns `HighS` while
    /// lenient accepts the same valid signature, and its low form
    /// `n − s = (n − 1)/2` passes strict.
    #[test]
    fn strict_low_s_boundary_is_exact() {
        let message = b"low-s boundary";
        let digest: [u8; 32] = Sha256::digest(message).into();

        let (pk, sig) = key_with_signature_s(&digest, HALF_N_HEX);
        es256_verify_lenient(&pk, message, &sig).unwrap();
        assert_eq!(es256_verify_strict(&pk, message, &sig), Ok(()));

        let (pk, sig) = key_with_signature_s(&digest, HALF_N_PLUS_ONE_HEX);
        es256_verify_lenient(&pk, message, &sig).unwrap();
        assert_eq!(
            es256_verify_strict(&pk, message, &sig),
            Err(P256Error::HighS)
        );
        let mut low = sig;
        low[32..].copy_from_slice(&n_minus(&h(HALF_N_PLUS_ONE_HEX)));
        assert_eq!(low[32..], h::<32>(HALF_N_HEX));
        assert_eq!(es256_verify_strict(&pk, message, &low), Ok(()));
    }

    /// RFC 6979 Appendix A.2.5, P-256 with SHA-256: ES256 over the message is
    /// exactly the RFC's computation, so the RFC's `r` must reproduce, and `s`
    /// must reproduce up to the low-`s` form [`es256_sign`] emits.
    #[test]
    fn rfc6979_a25_p256_sha256() {
        let x: [u8; 32] = h("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let ux = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
        let uy = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
        let key = P256SecretKey::from_scalar_bytes(&x).unwrap();
        let pk = key.public_key();
        assert_eq!(hex::encode(pk.to_uncompressed()), format!("04{ux}{uy}"));

        for (msg, r_hex, s_hex) in [
            (
                &b"sample"[..],
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
            ),
            (
                &b"test"[..],
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
                "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
            ),
        ] {
            let r: [u8; 32] = h(r_hex);
            let s: [u8; 32] = h(s_hex);
            let mut rfc_sig = [0u8; 64];
            rfc_sig[..32].copy_from_slice(&r);
            rfc_sig[32..].copy_from_slice(&s);

            // The RFC's own signature verifies under the lenient verifier.
            es256_verify_lenient(&pk, msg, &rfc_sig).unwrap();

            let ours = es256_sign(&key, msg).unwrap();
            assert_eq!(&ours[..32], &r, "RFC 6979 r mismatch for {msg:?}");
            let s_high = s[0] >= 0x80; // n/2 = 7fffffff80000000…, so s ≥ 0x80… is high
            let expected_s = if s_high { n_minus(&s) } else { s };
            assert_eq!(
                &ours[32..],
                &expected_s,
                "RFC 6979 s (low-s) mismatch for {msg:?}"
            );
            es256_verify_strict(&pk, msg, &ours).unwrap();

            if s_high {
                assert_eq!(
                    es256_verify_strict(&pk, msg, &rfc_sig),
                    Err(P256Error::HighS)
                );
            } else {
                assert_eq!(ours, rfc_sig);
            }
        }
    }

    /// §25.2 reference key material: seed → scalar under
    /// `"SCP-TEST-VECTOR-KEY-V1"`, then compressed and uncompressed points.
    #[test]
    fn spec_25_2_fixture_keys() {
        for (seed, scalar, compressed, uncompressed) in [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b",
                "033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
                "043b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f30\
                 27471695574e78728df503a0c21dd1da9f7b77252d8398527a1b2177c78224f051",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "0fed5549df222a5cf0b537e423fbd60875c6fb2b334b381a0c0a6c89eae9ac6a",
                "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea",
                "0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20a\
                 ead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da6",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f",
                "026fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a670",
                "046fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6\
                 700192d543b6d5d6b3d7990f4463d2f0692bcb7bdbaf3b1ee8f4465dd888323df0",
            ),
        ] {
            let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &h(seed));
            assert_eq!(
                hex::encode(*key.to_scalar_bytes()),
                scalar,
                "scalar for seed {seed}"
            );
            let pk = key.public_key();
            assert_eq!(hex::encode(pk.to_compressed()), compressed);
            assert_eq!(hex::encode(pk.to_uncompressed()), uncompressed);
            // Both encodings parse back to the same key.
            assert_eq!(P256PublicKey::from_sec1(&pk.to_compressed()).unwrap(), pk);
            assert_eq!(P256PublicKey::from_sec1(&pk.to_uncompressed()).unwrap(), pk);
        }
    }

    #[test]
    fn from_sec1_rejects_identity_and_off_curve() {
        // The 1-byte SEC1 identity encoding.
        assert_eq!(
            P256PublicKey::from_sec1(&[0x00]),
            Err(P256Error::InvalidPointLength(1))
        );
        // (0, 0) uncompressed is not on the curve (b ≠ 0).
        let mut zero = [0u8; 65];
        zero[0] = 0x04;
        assert_eq!(
            P256PublicKey::from_sec1(&zero),
            Err(P256Error::PointNotOnCurve)
        );
        // Flip one bit of a valid y.
        let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[7u8; 32]);
        let mut bad = key.public_key().to_uncompressed();
        bad[64] ^= 1;
        assert_eq!(
            P256PublicKey::from_sec1(&bad),
            Err(P256Error::PointNotOnCurve)
        );
        assert_eq!(
            P256PublicKey::from_sec1(&[]),
            Err(P256Error::InvalidPointLength(0))
        );
    }

    #[test]
    fn scalar_bounds_are_enforced() {
        assert_eq!(
            P256SecretKey::from_scalar_bytes(&[0u8; 32]).unwrap_err(),
            P256Error::InvalidScalar
        );
        assert_eq!(
            P256SecretKey::from_scalar_bytes(&h(N_HEX)).unwrap_err(),
            P256Error::InvalidScalar
        );
        assert_eq!(
            P256SecretKey::from_scalar_bytes(&[0xff; 32]).unwrap_err(),
            P256Error::InvalidScalar
        );
    }

    #[test]
    fn strict_verify_rejects_malformed_signatures() {
        let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[9u8; 32]);
        let pk = key.public_key();
        let message = b"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJtYWxmb3JtZWQifQ";
        let sig = es256_sign(&key, message).unwrap();
        es256_verify_strict(&pk, message, &sig).unwrap();

        assert_eq!(
            es256_verify_strict(&pk, message, &sig[..63]),
            Err(P256Error::InvalidSignatureLength(63))
        );
        let mut long = sig.to_vec();
        long.push(0);
        assert_eq!(
            es256_verify_strict(&pk, message, &long),
            Err(P256Error::InvalidSignatureLength(65))
        );
        let mut r_zero = sig;
        r_zero[..32].fill(0);
        assert_eq!(
            es256_verify_strict(&pk, message, &r_zero),
            Err(P256Error::SignatureScalarOutOfRange)
        );
        let mut s_n = sig;
        s_n[32..].copy_from_slice(&h::<32>(N_HEX));
        assert_eq!(
            es256_verify_strict(&pk, message, &s_n),
            Err(P256Error::SignatureScalarOutOfRange)
        );
        let mut high = sig;
        let s: [u8; 32] = sig[32..].try_into().unwrap();
        high[32..].copy_from_slice(&n_minus(&s));
        assert_eq!(
            es256_verify_strict(&pk, message, &high),
            Err(P256Error::HighS)
        );
        es256_verify_lenient(&pk, message, &high).unwrap();
        assert_eq!(
            es256_verify_strict(&pk, b"other", &sig),
            Err(P256Error::VerificationFailed)
        );
        assert_eq!(
            es256_verify_lenient(&pk, b"other", &sig),
            Err(P256Error::VerificationFailed)
        );
    }

    /// `Debug` on a private key prints the public key and never the scalar
    /// (§9.5 secret handling).
    #[test]
    fn secret_key_debug_hides_the_scalar() {
        let key = P256SecretKey::from_seed(
            SeedLabel::TestVectorKey,
            &h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        );
        let printed = format!("{key:?}");
        assert!(
            !printed.contains("6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b")
        );
        assert!(
            printed.contains("033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027")
        );
    }

    /// RFC 7515 Appendix A.3: the JWS ES256 example. Its `s` begins `0xc5`,
    /// above `n/2`, so the strict verifier returns `HighS` and the lenient
    /// verifier accepts it (§9.5 carve-out for outside ES256 tokens).
    #[test]
    fn rfc7515_a3_es256_high_s_is_lenient_only() {
        let signing_input = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let pk = P256PublicKey::from_sec1(&h::<65>(
            "047fcdce2770f6c45d4183cbee6fdb4b7b580733357be9ef13bacf6e3c7bd15445\
             c7f144cd1bbd9b7e872cdfedb9eeb9f4b3695d6ea90b24ad8a4623288588e5ad",
        ))
        .unwrap();
        let sig: [u8; 64] = h(
            "0ed1215379636c483c2f7f155807d402a3b228033af97c7e17819ac3169ea665\
             c50a07d38c3c70e5d8f12daf084a5480a66590c5f293509a8f3f7f8a83a354d5",
        );
        assert_eq!(
            jose::es256_verify_strict(&pk, signing_input, &sig),
            Err(P256Error::HighS)
        );
        assert_eq!(jose::es256_verify_lenient(&pk, signing_input, &sig), Ok(()));
        let mut low = sig;
        low[32..].copy_from_slice(&n_minus(&h(
            "c50a07d38c3c70e5d8f12daf084a5480a66590c5f293509a8f3f7f8a83a354d5",
        )));
        assert_eq!(jose::es256_verify_strict(&pk, signing_input, &low), Ok(()));
    }

    /// `p` is the field prime. `02‖p` and `03‖p` carry an `x` outside the
    /// field; `02‖(p + 1)` likewise. None may decode (§9.5 point validation).
    #[test]
    fn from_sec1_rejects_x_at_or_above_field_prime() {
        const P_HEX: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
        const P_PLUS_ONE_HEX: &str =
            "ffffffff00000001000000000000000000000001000000000000000000000000";
        for encoded in [
            format!("02{P_HEX}"),
            format!("03{P_HEX}"),
            format!("02{P_PLUS_ONE_HEX}"),
        ] {
            assert_eq!(
                P256PublicKey::from_sec1(&h::<33>(&encoded)),
                Err(P256Error::PointNotOnCurve),
                "{encoded}"
            );
        }
    }

    /// A valid leading byte at a length that byte does not allow is a length
    /// error for lengths other than 33 and 65, and a prefix error at the other
    /// of the two.
    #[test]
    fn from_sec1_rejects_valid_prefix_at_wrong_length() {
        for (prefix, len) in [
            (0x02u8, 32usize),
            (0x03, 34),
            (0x02, 65),
            (0x04, 33),
            (0x04, 64),
            (0x04, 66),
        ] {
            let mut encoded = vec![0x11u8; len];
            encoded[0] = prefix;
            let expected = if len == 33 || len == 65 {
                P256Error::InvalidPointPrefix { len, prefix }
            } else {
                P256Error::InvalidPointLength(len)
            };
            assert_eq!(
                P256PublicKey::from_sec1(&encoded),
                Err(expected),
                "{prefix:#04x} at {len}"
            );
        }
    }

    #[test]
    fn jose_es256_round_trip() {
        let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[3u8; 32]);
        let input = b"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0";
        let sig = jose::es256_sign(&key, input).unwrap();
        jose::es256_verify_strict(&key.public_key(), input, &sig).unwrap();
        jose::es256_verify_lenient(&key.public_key(), input, &sig).unwrap();
        assert_eq!(
            jose::es256_verify_strict(&key.public_key(), b"other", &sig),
            Err(P256Error::VerificationFailed)
        );
    }

    /// `random` draws differ, and each key round-trips through its scalar.
    #[test]
    fn random_draws_differ_and_round_trip_through_scalar() {
        let a = P256SecretKey::random(&mut rand::rngs::OsRng);
        let b = P256SecretKey::random(&mut rand::rngs::OsRng);
        assert_ne!(a.to_scalar_bytes(), b.to_scalar_bytes());
        let back = P256SecretKey::from_scalar_bytes(&a.to_scalar_bytes()).unwrap();
        assert_eq!(back.public_key(), a.public_key());
    }

    proptest! {
        /// Every ES256 signature this module emits is low-`s` and verifies
        /// strictly over its signing input.
        #[test]
        fn every_signature_is_low_s(
            seed in any::<[u8; 32]>(),
            signing_input in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &seed);
            let sig = es256_sign(&key, &signing_input).unwrap();
            // Equal-length big-endian byte strings compare as integers.
            let half_n: [u8; 32] = h(HALF_N_HEX);
            prop_assert!(sig[32..] <= half_n[..]);
            prop_assert!(es256_verify_strict(&key.public_key(), &signing_input, &sig).is_ok());
        }

        /// `from_sec1` rejects every leading byte outside {02, 03} at 33 bytes
        /// and outside {04} at 65 bytes, and every length other than 33 or 65.
        #[test]
        fn from_sec1_rejects_bad_prefixes_and_lengths(
            body in proptest::collection::vec(any::<u8>(), 65),
            prefix in prop::sample::select(vec![0x00u8, 0x05, 0x06, 0x07]),
            len in prop::sample::select(vec![0usize, 1, 32, 64, 66, 97]),
        ) {
            let mut c = body[..33].to_vec();
            c[0] = prefix;
            prop_assert_eq!(
                P256PublicKey::from_sec1(&c),
                Err(P256Error::InvalidPointPrefix { len: 33, prefix })
            );
            let mut u = body;
            u[0] = prefix;
            prop_assert_eq!(
                P256PublicKey::from_sec1(&u),
                Err(P256Error::InvalidPointPrefix { len: 65, prefix })
            );
            let wrong = vec![0x04u8; len];
            prop_assert_eq!(P256PublicKey::from_sec1(&wrong), Err(P256Error::InvalidPointLength(len)));
        }

        /// A 33-byte `02`/`03` point parses only to a key whose compressed
        /// encoding is the input (no second encoding of one key).
        #[test]
        fn compressed_parse_is_canonical(body in any::<[u8; 32]>(), odd in any::<bool>()) {
            let mut c = [0u8; 33];
            c[0] = if odd { 0x03 } else { 0x02 };
            c[1..].copy_from_slice(&body);
            if let Ok(pk) = P256PublicKey::from_sec1(&c) {
                prop_assert_eq!(pk.to_compressed(), c);
            }
        }
    }
}
