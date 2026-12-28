//! RFC 9180 HPKE under the suite §9.5 mandates: `DHKEM(P-256, HKDF-SHA256)`,
//! `HKDF-SHA256`, `AES-128-GCM`, single-shot, in Base mode and, through
//! [`auth`], in Auth mode.
//!
//! - KEM:  `DHKEM(P-256, HKDF-SHA256)` — suite id `0x0010`
//! - KDF:  `HKDF-SHA256`               — suite id `0x0001`
//! - AEAD: `AES-128-GCM`               — suite id `0x0001`
//!
//! The encapsulated key `enc` and every recipient public key are the 65-byte
//! uncompressed SEC1 point (RFC 9180 §7.1, `SerializePublicKey`); a private key
//! is the 32-byte big-endian scalar (`SerializePrivateKey`). The DH output is
//! the 32-byte x-coordinate of the shared point (RFC 9180 §7.1.1).
//!
//! Point validation (§9.5): every recipient key passed to [`seal`] and every
//! `enc` that [`open`] or [`validate_enc`] receives goes through
//! [`P256PublicKey::from_sec1`] before any scalar multiplication. That rejects
//! a length other than 65, a leading byte other than `0x04`, a point off the
//! curve, and the point at infinity, which closes the invalid-curve attack
//! §9.5 names. [`open`] validates `enc` itself, before
//! its key agreement. The custody open takes only a [`ValidatedEnc`], whose one
//! constructor is [`validate_enc`], so the type guarantees that `enc` was
//! validated before the open. It does not guarantee that `enc` was validated
//! before the custody key agreement: `KeyCustody::dh_agree` takes bytes, so a
//! caller can run it on the raw wire `enc` first. That order rests on the
//! caller contract in [`custody::open_with_external_dh`] and on every
//! `dh_agree` backend for P-256 HPKE keys validating its peer point.
//!
//! Each [`seal`] draws a fresh ephemeral key as `DeriveKeyPair(random(Nsk))`,
//! which RFC 9180 §4 names as an implementation of `GenerateKeyPair`, so the one
//! `derive_key_pair` routine serves both the RFC 9180 A.3 known-answer tests
//! and production. The HPKE context performs exactly one `Seal` at sequence
//! number 0; nothing here exports secrets or supplies an external nonce.

use rand::RngCore;
use rand::rngs::OsRng;
use scp_crypto::p256::{P256PublicKey, P256SecretKey, ecdh_p256};
use zeroize::Zeroizing;

use super::{
    HPKE_TAG_LEN, HkdfSha256, HpkeError, HpkeMode, HpkeSuite, KeyScheduleOutput, aead_open,
    aead_seal, dhkem_extract_and_expand, hpke_suite_id_for, kem_suite_id_for, key_schedule,
    labeled_expand, labeled_extract,
};

/// KEM id for `DHKEM(P-256, HKDF-SHA256)` — RFC 9180 §7.1.
pub const KEM_ID: u16 = 0x0010;

/// KDF id for `HKDF-SHA256` — RFC 9180 §7.2.
pub const KDF_ID: u16 = 0x0001;

/// AEAD id for `AES-128-GCM` — RFC 9180 §7.3.
pub const AEAD_ID: u16 = 0x0001;

/// Length of the encapsulated key `enc` (`Nenc`), bytes: an uncompressed SEC1
/// point.
pub const ENC_LEN: usize = 65;

/// Length of a serialized public key (`Npk`), bytes: an uncompressed SEC1
/// point.
pub const PUBLIC_KEY_LEN: usize = 65;

/// Length of a serialized private key (`Nsk`), bytes: a big-endian scalar.
pub const PRIVATE_KEY_LEN: usize = 32;

/// AEAD tag length: `ct.len() == pt.len() + TAG_LEN`.
pub const TAG_LEN: usize = HPKE_TAG_LEN;

/// `"KEM" || I2OSP(0x0010, 2)` (RFC 9180 §4.1).
const KEM_SUITE_ID: [u8; 5] = kem_suite_id_for(KEM_ID);

/// `"HPKE" || I2OSP(0x0010, 2) || I2OSP(0x0001, 2) || I2OSP(0x0001, 2)`
/// (RFC 9180 §5.1).
const HPKE_SUITE_ID: [u8; 10] = hpke_suite_id_for(KEM_ID, KDF_ID, AEAD_ID);

/// The suite's KDF and AEAD for the shared key schedule: `HKDF-SHA256` and
/// the 16-byte `AES-128-GCM` key.
struct P256Suite;

impl HpkeSuite for P256Suite {
    const HPKE_SUITE_ID: [u8; 10] = HPKE_SUITE_ID;
    type Kdf = HkdfSha256;
    type AeadKey = [u8; 16];
}

/// RFC 9180 §7.1.3 `DeriveKeyPair(ikm)` for DHKEM(P-256, HKDF-SHA256):
///
/// ```text
/// dkp_prk = LabeledExtract("", "dkp_prk", ikm)
/// for counter in 0..=255:
///     bytes = LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), 32)
///     bytes[0] &= 0xff
///     sk = OS2IP(bytes); if 0 < sk < n: return sk
/// ```
///
/// The P-256 bitmask is `0xff`, so the masking step leaves `bytes` unchanged
/// and is not written out. The labels use the KEM suite id.
///
/// # Errors
///
/// [`HpkeError::InvalidKey`] when `ikm` is shorter than `Nsk` (32 bytes), or
/// when all 256 candidates fall outside `[1, n − 1]` (probability about
/// 2^-8192). RFC 9180 §7.1.3 says `ikm` SHOULD be at least `Nsk` bytes; SCP
/// rejects a shorter one.
pub(crate) fn derive_key_pair(ikm: &[u8]) -> Result<P256SecretKey, HpkeError> {
    if ikm.len() < PRIVATE_KEY_LEN {
        return Err(HpkeError::InvalidKey(format!(
            "DeriveKeyPair ikm must be at least {PRIVATE_KEY_LEN} bytes, got {}",
            ikm.len()
        )));
    }
    let mut source = DkpPrk(labeled_extract::<HkdfSha256>(
        b"",
        &KEM_SUITE_ID,
        b"dkp_prk",
        ikm,
    ));
    select_candidate(&mut source)
}

/// Where the `DeriveKeyPair` rejection loop gets the candidate for each
/// counter.
///
/// The loop passes the counter to [`CandidateSource::candidate`] itself, so a
/// caller of [`select_candidate`] hands over a source and never touches the
/// counter. No impl exists for closures, so a call site cannot wrap a source
/// in one that drops or replaces the counter.
trait CandidateSource {
    /// Writes the candidate for `counter` into `out`.
    fn candidate(&mut self, counter: u8, out: &mut [u8; PRIVATE_KEY_LEN]) -> Result<(), HpkeError>;
}

/// The production candidate source: `dkp_prk` from `DeriveKeyPair`.
struct DkpPrk(Zeroizing<Vec<u8>>);

impl CandidateSource for DkpPrk {
    /// RFC 9180 §7.1.3:
    /// `LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), Nsk)`.
    fn candidate(&mut self, counter: u8, out: &mut [u8; PRIVATE_KEY_LEN]) -> Result<(), HpkeError> {
        labeled_expand::<HkdfSha256>(&self.0, &KEM_SUITE_ID, b"candidate", &[counter], out)
    }
}

/// The `DeriveKeyPair` rejection loop: for `counter` in `0..=255`, `source`
/// writes the candidate for that counter, and the first candidate in
/// `[1, n − 1]` becomes the key.
///
/// Private, so the only production source is the [`DkpPrk`] in
/// [`derive_key_pair`]; the tests pass fixed candidates to reach the
/// rejection branch, which the real expansion reaches with probability
/// about 2^-32.
fn select_candidate(source: &mut impl CandidateSource) -> Result<P256SecretKey, HpkeError> {
    for counter in 0..=u8::MAX {
        let mut candidate = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        source.candidate(counter, &mut candidate)?;
        if let Ok(sk) = P256SecretKey::from_scalar_bytes(&candidate) {
            return Ok(sk);
        }
    }
    Err(HpkeError::InvalidKey(
        "DeriveKeyPair found no valid P-256 scalar in 256 candidates".to_owned(),
    ))
}

/// Single-shot Base-mode HPKE seal to a P-256 recipient.
///
/// `recipient_pk` is a [`P256Point`], so §9.5 point validation ran when it was
/// decoded or constructed. Draws a fresh ephemeral key, performs DHKEM Encap,
/// runs `KeySchedule_base`, and AEAD-seals `pt` at sequence 0.
///
/// Returns `(enc, ct)`: `enc` is the ephemeral public key and `ct` is
/// `ciphertext || tag` (`pt.len() + 16` bytes).
///
/// # Errors
///
/// [`HpkeError::SealFailed`] if KDF or AEAD encryption fails (operationally
/// unreachable with valid inputs).
pub fn seal(
    recipient_pk: &P256Point,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(P256Point, Vec<u8>), HpkeError> {
    let mut ikm = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
    OsRng.fill_bytes(ikm.as_mut());
    let ephemeral = derive_key_pair(ikm.as_ref())?;
    let (enc, ct) = seal_with_ephemeral(&ephemeral, recipient_pk.as_bytes(), info, aad, pt)?;
    // `enc` is the encoding of `ephemeral`'s public key; the point is taken
    // from the key itself, so no parse runs.
    debug_assert_eq!(enc, ephemeral.public_key().to_uncompressed());
    Ok((P256Point::from(&ephemeral.public_key()), ct))
}

/// Single-shot Base-mode HPKE open with a **software-held** recipient scalar.
///
/// `pkRm` is derived from `recipient_sk`. `enc` is taken as a slice because it
/// arrives from the wire; its length and point are validated here. For
/// custody-held keys use [`custody::open_with_external_dh`]. The plaintext is
/// returned in [`Zeroizing`], so it is wiped when dropped.
///
/// # Errors
///
/// [`HpkeError::InvalidKey`] if `recipient_sk` is zero or not below the group
/// order, or if `enc` is not 65 bytes, is not led by `0x04`, or is not on the
/// curve; [`HpkeError::OpenFailed`] if AEAD verification fails (wrong key,
/// wrong `info`/`aad`, tampered `enc`/`ct`).
pub fn open(
    recipient_sk: &[u8; PRIVATE_KEY_LEN],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let enc = validate_enc(enc)?;
    let sk = P256SecretKey::from_scalar_bytes(recipient_sk)
        .map_err(|e| HpkeError::InvalidKey(format!("recipient scalar: {e}")))?;
    let pk_rm = sk.public_key().to_uncompressed();
    let dh = ecdh_p256(&sk, enc.point());
    decap_and_open(&dh, &pk_rm, enc.as_bytes(), info, aad, ct)
}

/// A P-256 HPKE encapsulated key that has passed §9.5 point validation:
/// exactly 65 bytes, led by `0x04`, on the curve, and not the point at
/// infinity.
///
/// [`validate_enc`] is the only constructor. [`custody::open_with_external_dh`]
/// takes this type rather than bytes, so the type guarantees that `enc` was
/// validated before the open.
///
/// The type does not guarantee the order §9.5 requires, validate and then
/// agree: `KeyCustody::dh_agree` takes bytes, so a caller can run it on the
/// raw wire `enc` before validating. That order rests on the caller contract
/// (validate the wire `enc`, pass [`ValidatedEnc::as_bytes`] to `dh_agree`,
/// pass the same value to the open) and on every `dh_agree` backend for P-256
/// HPKE keys validating its peer point.
///
/// Raw bytes do not satisfy the custody open:
///
/// ```compile_fail
/// use scp_protocol::crypto::hpke::p256::custody::open_with_external_dh;
/// let enc = [0x04u8; 65];
/// let _ = open_with_external_dh(&[0u8; 32], &[0x04u8; 65], &enc[..], b"", b"", b"");
/// ```
///
/// A [`ValidatedEnc`] does:
///
/// ```no_run
/// use scp_protocol::crypto::hpke::p256::{custody::open_with_external_dh, validate_enc};
/// # fn f(wire_enc: &[u8], dh: &[u8; 32], pk_rm: &[u8; 65]) -> Result<(), Box<dyn std::error::Error>> {
/// let enc = validate_enc(wire_enc)?;
/// let _ = open_with_external_dh(dh, pk_rm, &enc, b"", b"", b"");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedEnc {
    bytes: [u8; ENC_LEN],
    point: P256PublicKey,
}

impl ValidatedEnc {
    /// The 65-byte uncompressed SEC1 encoding: the bytes to pass to
    /// `KeyCustody::dh_agree` and the `enc` bound into `kem_context`.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ENC_LEN] {
        &self.bytes
    }

    /// The validated point.
    #[must_use]
    pub const fn point(&self) -> &P256PublicKey {
        &self.point
    }
}

/// §9.5 point validation of a wire-read `enc`.
///
/// # Errors
///
/// [`HpkeError::InvalidKey`] if `enc` is not 65 bytes, is not led by `0x04`,
/// is not on the curve, or is the point at infinity.
pub fn validate_enc(enc: &[u8]) -> Result<ValidatedEnc, HpkeError> {
    let point = P256PublicKey::from_uncompressed(enc)
        .map_err(|e| HpkeError::InvalidKey(format!("P-256 HPKE enc: {e}")))?;
    Ok(ValidatedEnc {
        bytes: point.to_uncompressed(),
        point,
    })
}

/// A peer's DHKEM(P-256) public key read from the wire, validated (§9.5).
///
/// It serves every role: an MLS leaf key, a 0xFF01 wrapping key, a sender-,
/// access- or broadcast-key wrapping public key, or an HPKE `enc`. It is a
/// 65-byte uncompressed SEC1 point led by `0x04`, on the curve, and not the
/// point at infinity.
///
/// Every wire field that carries a peer wrapping key or an HPKE `enc` holds
/// this type, so decoding is validation: a 64-byte, compressed, or off-curve
/// key fails at deserialization and never reaches a hash, a signature check,
/// or a key agreement. Every constructor validates: [`TryFrom<&[u8]>`],
/// [`TryFrom<[u8; 65]>`] and `Deserialize` call [`validate_enc`], the one
/// P-256 wire-point parser; `From<ValidatedEnc>` and `From<&P256PublicKey>`
/// take an already validated point; [`seal`] returns its ephemeral public key.
/// It holds the [`ValidatedEnc`] it was built from, so an open path converts
/// it with `ValidatedEnc::from` and never parses the point twice.
///
/// The serde encoding is the 65 raw bytes through `serde_bytes`: a binary
/// string in `MessagePack` and an array of numbers in JSON, the same bytes the
/// earlier `[u8; 65]` and `Vec<u8>` fields produced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct P256Point(ValidatedEnc);

impl P256Point {
    /// The 65-byte uncompressed SEC1 encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        self.0.as_bytes()
    }
}

/// Hashes the encoding, which determines the point, so equal points hash
/// equally.
impl core::hash::Hash for P256Point {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl core::fmt::Debug for P256Point {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "P256Point({})", hex::encode(self.as_bytes()))
    }
}

impl TryFrom<&[u8]> for P256Point {
    type Error = HpkeError;

    /// §9.5 point validation.
    ///
    /// # Errors
    ///
    /// [`HpkeError::InvalidKey`] if `bytes` is not 65 bytes, is not led by
    /// `0x04`, is not on the curve, or is the point at infinity.
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        validate_enc(bytes).map(Self)
    }
}

impl TryFrom<[u8; PUBLIC_KEY_LEN]> for P256Point {
    type Error = HpkeError;

    /// §9.5 point validation.
    ///
    /// # Errors
    ///
    /// [`HpkeError::InvalidKey`] if `bytes` is not led by `0x04`, is not on
    /// the curve, or is the point at infinity.
    fn try_from(bytes: [u8; PUBLIC_KEY_LEN]) -> Result<Self, Self::Error> {
        Self::try_from(bytes.as_slice())
    }
}

/// Infallible: a [`P256PublicKey`] is already a validated, non-identity point.
impl From<&P256PublicKey> for P256Point {
    fn from(key: &P256PublicKey) -> Self {
        Self(ValidatedEnc {
            bytes: key.to_uncompressed(),
            point: *key,
        })
    }
}

impl From<ValidatedEnc> for P256Point {
    fn from(enc: ValidatedEnc) -> Self {
        Self(enc)
    }
}

/// Infallible: a [`P256Point`] was validated when it was built, so an open
/// path takes its `enc` without a second parse.
impl From<P256Point> for ValidatedEnc {
    fn from(point: P256Point) -> Self {
        point.0
    }
}

impl serde::Serialize for P256Point {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(self.as_bytes().as_slice(), serializer)
    }
}

impl<'de> serde::Deserialize<'de> for P256Point {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        Self::try_from(bytes.as_slice()).map_err(|e| {
            serde::de::Error::custom(format!(
                "expected a 65-byte uncompressed P-256 point, got {} bytes: {e}",
                bytes.len()
            ))
        })
    }
}

impl serde::Serialize for ValidatedEnc {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(self.bytes.as_slice(), serializer)
    }
}

impl<'de> serde::Deserialize<'de> for ValidatedEnc {
    /// Decoding runs [`validate_enc`], so a decoded `ValidatedEnc` carries the
    /// same guarantee as one built by [`validate_enc`].
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        validate_enc(bytes.as_slice()).map_err(|e| {
            serde::de::Error::custom(format!(
                "expected a 65-byte uncompressed P-256 enc, got {} bytes: {e}",
                bytes.len()
            ))
        })
    }
}

/// HPKE open paths for P-256 recipient keys held inside a `KeyCustody`
/// boundary.
pub mod custody {
    use super::{HpkeError, PUBLIC_KEY_LEN, ValidatedEnc, Zeroizing, decap_and_open};

    /// Single-shot Base-mode HPKE open where `DH(skR, enc)` was computed inside
    /// a `KeyCustody` boundary.
    ///
    /// # Caller contract (load-bearing — read this)
    ///
    /// In this order, for one and the same custody key handle `h`:
    ///
    /// 1. `enc` = `validate_enc(wire_enc)?` ([`validate_enc`](super::validate_enc)). §9.5
    ///    requires this before any key agreement. The type makes it the only
    ///    way to call this function, but only this step order keeps the key
    ///    agreement off an unvalidated point.
    /// 2. `dh` = `KeyCustody::dh_agree(h, enc.as_bytes())`: the 32-byte
    ///    x-coordinate of `skR · enc`.
    /// 3. `recipient_pk` (`pkRm`) = the 65-byte uncompressed public key of `h`.
    ///
    /// The plaintext is returned in [`Zeroizing`], so it is wiped when dropped.
    ///
    /// A mismatched `dh`, `pkRm`, or `enc` fails closed as an AEAD tag
    /// mismatch, indistinguishable from a wrong-key error. `enc || pkRm` is
    /// bound into the shared secret, so a ciphertext sealed to one recipient
    /// cannot be reinterpreted as sealed to another.
    ///
    /// # Errors
    ///
    /// [`HpkeError::OpenFailed`] if AEAD verification fails.
    pub fn open_with_external_dh(
        dh: &[u8; 32],
        recipient_pk: &[u8; PUBLIC_KEY_LEN],
        enc: &ValidatedEnc,
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        decap_and_open(dh, recipient_pk, enc.as_bytes(), info, aad, ct)
    }
}

/// [`seal`] with a caller-fixed ephemeral key, so a known-answer test of a
/// construction built on [`seal`] reproduces its `enc` and ciphertext (spec 25
/// §25.32 Vector 67 fixes the ephemeral to the §25.2 secondary scalar).
///
/// Compiled only under `cfg(test)`, so no production path can seal with a
/// reused ephemeral key.
#[cfg(test)]
pub(crate) fn seal_with_fixed_ephemeral(
    ephemeral: &P256SecretKey,
    recipient_pk: &P256Point,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(P256Point, Vec<u8>), HpkeError> {
    let (_, ct) = seal_with_ephemeral(ephemeral, recipient_pk.as_bytes(), info, aad, pt)?;
    Ok((P256Point::from(&ephemeral.public_key()), ct))
}

/// Encap from a given ephemeral key + `KeySchedule` + AEAD seal at sequence 0.
///
/// Private: the only production caller is [`seal`], which passes a fresh
/// random ephemeral. The known-answer tests pass the RFC 9180 A.3 `skEm`, and
/// `seal_with_fixed_ephemeral` (test-only) passes the §25.32 Vector 67 one.
fn seal_with_ephemeral(
    ephemeral: &P256SecretKey,
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<([u8; ENC_LEN], Vec<u8>), HpkeError> {
    let recipient = P256PublicKey::from_sec1(recipient_pk)
        .map_err(|e| HpkeError::InvalidKey(format!("P-256 HPKE recipient key: {e}")))?;
    let enc = ephemeral.public_key().to_uncompressed();
    let dh = ecdh_p256(ephemeral, &recipient);
    let ks = encap_key_schedule(&dh, &enc, recipient_pk, info)?;
    let ct = aead_seal(&ks, aad, pt)?;
    Ok((enc, ct))
}

/// Decap tail: `KeySchedule` from `dh`, then AEAD open at sequence 0.
fn decap_and_open(
    dh: &[u8; 32],
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
    enc: &[u8; ENC_LEN],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let ks = encap_key_schedule(dh, enc, recipient_pk, info)?;
    aead_open(&ks, aad, ct).map(Zeroizing::new)
}

/// `kem_context = enc || pkRm`, DHKEM `ExtractAndExpand`, then
/// `KeySchedule_base`, all under the P-256 suite ids.
fn encap_key_schedule(
    dh: &[u8; 32],
    enc: &[u8; ENC_LEN],
    recipient_pk: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
) -> Result<KeyScheduleOutput<[u8; 16]>, HpkeError> {
    let mut kem_context = [0u8; ENC_LEN + PUBLIC_KEY_LEN];
    kem_context[..ENC_LEN].copy_from_slice(enc);
    kem_context[ENC_LEN..].copy_from_slice(recipient_pk);
    let shared_secret = dhkem_extract_and_expand(KEM_SUITE_ID, dh, &kem_context)?;
    key_schedule::<P256Suite>(HpkeMode::Base, shared_secret.as_ref(), info)
}

/// Single-shot Auth-mode HPKE (RFC 9180 §5.1.3) whose sender key, recipient
/// key, or both are held in custody.
///
/// RFC 9180 §4.1 `AuthEncap` sets `dh = DH(skE, pkR) || DH(skS, pkR)` and
/// `kem_context = enc || pkRm || pkSm`, and `KeySchedule` runs with
/// `mode_auth` (`0x02`). A custody key never leaves its custody, so these
/// functions take each DH output that needs a custody key from the caller and
/// compute only the ephemeral DH of a seal in software.
///
/// A DH output that does not belong to the public keys passed beside it
/// produces a ciphertext that no holder of the named keys opens, or an open
/// that fails as an AEAD tag mismatch. A caller that seals to keep a secret
/// therefore opens its own output before it relies on it, as
/// `05-contexts.md` §5.16.2 item 8's storage key wrap does.
pub mod auth {
    use rand::RngCore;
    use rand::rngs::OsRng;
    use scp_crypto::p256::{P256SecretKey, ecdh_p256};
    use zeroize::Zeroizing;

    use super::{
        ENC_LEN, HpkeError, HpkeMode, KEM_SUITE_ID, KeyScheduleOutput, P256Point, P256Suite,
        PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, ValidatedEnc, aead_open, aead_seal, derive_key_pair,
        dhkem_extract_and_expand, key_schedule,
    };

    /// The two recipient-side DH outputs of RFC 9180 §4.1 `AuthDecap`, each
    /// the 32-byte P-256 x-coordinate.
    ///
    /// `Debug` prints neither output.
    #[derive(Clone, Copy)]
    pub struct AuthDh<'a> {
        /// `DH(skR, pkE)`: the recipient key with the validated `enc`.
        pub ephemeral: &'a [u8; 32],
        /// `DH(skR, pkS)`: the recipient key with the sender's public key.
        pub sender: &'a [u8; 32],
    }

    impl core::fmt::Debug for AuthDh<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("AuthDh(..)")
        }
    }

    /// The two public keys of an Auth-mode seal or open: `pkS` and `pkR`.
    ///
    /// Seal and open take the pair by name, so neither call can swap the two
    /// keys by position.
    #[derive(Clone, Copy, Debug)]
    pub struct AuthParties<'a> {
        /// `pkS`, the sender's public key.
        pub sender: &'a P256Point,
        /// `pkR`, the recipient's public key.
        pub recipient: &'a P256Point,
    }

    /// Single-shot Auth-mode seal from `parties.sender` to
    /// `parties.recipient`.
    ///
    /// `dh_static` is `DH(skS, pkR)`: the sender's private key, inside its
    /// custody, agreed with `parties.recipient`. This function draws a fresh
    /// ephemeral key as `DeriveKeyPair(random(Nsk))` and computes
    /// `DH(skE, pkR)` itself.
    ///
    /// Returns `(enc, ct)`, where `ct` is `ciphertext || tag`
    /// (`pt.len() + 16` bytes).
    ///
    /// # Errors
    ///
    /// [`HpkeError::SealFailed`] if KDF or AEAD encryption fails (operationally
    /// unreachable with valid inputs).
    pub fn seal_with_external_dh(
        dh_static: &[u8; 32],
        parties: AuthParties<'_>,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<(P256Point, Vec<u8>), HpkeError> {
        let mut ikm = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        OsRng.fill_bytes(ikm.as_mut());
        let ephemeral = derive_key_pair(ikm.as_ref())?;
        seal_with_ephemeral(&ephemeral, dh_static, parties, info, aad, pt)
    }

    /// [`seal_with_external_dh`] with a caller-fixed ephemeral key, so the
    /// RFC 9180 Appendix A.3.3 known-answer test reproduces `enc` and the
    /// ciphertext.
    ///
    /// Compiled only under `cfg(test)`, so no production path can seal with a
    /// reused ephemeral key.
    #[cfg(test)]
    pub(crate) fn seal_with_external_dh_and_ephemeral(
        ephemeral: &P256SecretKey,
        dh_static: &[u8; 32],
        parties: AuthParties<'_>,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<(P256Point, Vec<u8>), HpkeError> {
        seal_with_ephemeral(ephemeral, dh_static, parties, info, aad, pt)
    }

    /// Single-shot Auth-mode open of `ct` sealed by `parties.sender` to
    /// `parties.recipient`.
    ///
    /// # Caller contract
    ///
    /// For one and the same recipient custody handle `h`, in this order:
    ///
    /// 1. `enc` = `validate_enc(wire_enc)?`, so §9.5 point validation runs
    ///    before any key agreement.
    /// 2. `dh.ephemeral` = `KeyCustody::dh_agree(h, enc.as_bytes())`.
    /// 3. `dh.sender` = `KeyCustody::dh_agree(h, parties.sender.as_bytes())`.
    /// 4. `parties.recipient` = the public key of `h`.
    ///
    /// The plaintext is returned in [`Zeroizing`], so it is wiped when
    /// dropped. A Base-mode ciphertext, a ciphertext from another sender, and
    /// a mismatched `dh` all fail as an AEAD tag mismatch, because the mode
    /// byte, `pkSm` and `dh` all enter the key schedule.
    ///
    /// # Errors
    ///
    /// [`HpkeError::OpenFailed`] if AEAD verification fails.
    pub fn open_with_external_dh(
        dh: AuthDh<'_>,
        parties: AuthParties<'_>,
        enc: &ValidatedEnc,
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        let ks = auth_key_schedule(dh, enc.as_bytes(), parties, info)?;
        aead_open(&ks, aad, ct).map(Zeroizing::new)
    }

    /// `AuthEncap` from a given ephemeral key, then `KeySchedule(mode_auth)`
    /// and an AEAD seal at sequence 0.
    fn seal_with_ephemeral(
        ephemeral: &P256SecretKey,
        dh_static: &[u8; 32],
        parties: AuthParties<'_>,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<(P256Point, Vec<u8>), HpkeError> {
        let enc = P256Point::from(&ephemeral.public_key());
        let recipient = ValidatedEnc::from(*parties.recipient);
        let dh_ephemeral = ecdh_p256(ephemeral, recipient.point());
        let ks = auth_key_schedule(
            AuthDh {
                ephemeral: &dh_ephemeral,
                sender: dh_static,
            },
            enc.as_bytes(),
            parties,
            info,
        )?;
        let ct = aead_seal(&ks, aad, pt)?;
        Ok((enc, ct))
    }

    /// `dh = DH(·, pkE) || DH(·, pkS)`, `kem_context = enc || pkRm || pkSm`,
    /// DHKEM `ExtractAndExpand`, then `KeySchedule(mode_auth)`, all under the
    /// P-256 suite ids.
    pub(super) fn auth_key_schedule(
        dh: AuthDh<'_>,
        enc: &[u8; ENC_LEN],
        parties: AuthParties<'_>,
        info: &[u8],
    ) -> Result<KeyScheduleOutput<[u8; 16]>, HpkeError> {
        let mut dh_both = Zeroizing::new([0u8; 64]);
        dh_both[..32].copy_from_slice(dh.ephemeral);
        dh_both[32..].copy_from_slice(dh.sender);
        let mut kem_context = [0u8; ENC_LEN + 2 * PUBLIC_KEY_LEN];
        kem_context[..ENC_LEN].copy_from_slice(enc);
        kem_context[ENC_LEN..ENC_LEN + PUBLIC_KEY_LEN]
            .copy_from_slice(parties.recipient.as_bytes());
        kem_context[ENC_LEN + PUBLIC_KEY_LEN..].copy_from_slice(parties.sender.as_bytes());
        let shared_secret = dhkem_extract_and_expand(KEM_SUITE_ID, dh_both.as_ref(), &kem_context)?;
        key_schedule::<P256Suite>(HpkeMode::Auth, shared_secret.as_ref(), info)
    }
}

// ---------------------------------------------------------------------------
// Tests — RFC 9180 Appendix A.3.1 KAT, roundtrips, negatives
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::{key_schedule_context, key_schedule_secret};
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    // RFC 9180 Appendix A.3.1 — DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    // AES-128-GCM, Base mode. Values transcribed from
    // https://www.rfc-editor.org/rfc/rfc9180#appendix-A.3.1, with the RFC's
    // line-wrapped hex joined.
    const MODE: u8 = 0;
    const A3_KEM_ID: u16 = 16;
    const A3_KDF_ID: u16 = 1;
    const A3_AEAD_ID: u16 = 1;
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e";
    const PK_EM: &str = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b32\
                         5ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
    const SK_EM: &str = "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb";
    const IKM_R: &str = "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550";
    const PK_RM: &str = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f70\
                         6a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0";
    const SK_RM: &str = "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2";
    const ENC: &str = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325\
                       ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
    const SHARED_SECRET: &str = "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8";
    const KEY_SCHEDULE_CONTEXT: &str = "00b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ce\
                                        efc1e088c82e6980500798e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed1\
                                        1d493ae1c1d9ac85";
    const SECRET: &str = "2eb7b6bf138f6b5aff857414a058a3f1750054a9ba1f72c2cf0684a6f20b10e1";
    const KEY: &str = "868c066ef58aae6dc589b6cfdd18f97e";
    const BASE_NONCE: &str = "4e0bc5018beba4bf004cca59";
    const EXPORTER_SECRET: &str =
        "14ad94af484a7ad3ef40e9f3be99ecc6fa9036df9d4920548424df127ee0d99f";

    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";

    /// A.3.1.1: `(sequence number, aad, nonce, ct)`.
    const ENCRYPTIONS: [(u64, &str, &str, &str); 6] = [
        (
            0,
            "436f756e742d30",
            "4e0bc5018beba4bf004cca59",
            "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f\
             9076ac232e3ab2523f39513434",
        ),
        (
            1,
            "436f756e742d31",
            "4e0bc5018beba4bf004cca58",
            "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06\
             646e0329cbdf3c3cd655b28e82",
        ),
        (
            2,
            "436f756e742d32",
            "4e0bc5018beba4bf004cca5b",
            "895cabfac50ce6c6eb02ffe6c048bf53b7f7be9a91fc559402cbc5b8dcaeb52b\
             2ccc93e466c28fb55fed7a7fec",
        ),
        (
            4,
            "436f756e742d34",
            "4e0bc5018beba4bf004cca5d",
            "8787491ee8df99bc99a246c4b3216d3d57ab5076e18fa27133f520703bc70ec9\
             99dd36ce042e44f0c3169a6a8f",
        ),
        (
            255,
            "436f756e742d323535",
            "4e0bc5018beba4bf004ccaa6",
            "2ad71c85bf3f45c6eca301426289854b31448bcf8a8ccb1deef3ebd87f60848a\
             a53c538c30a4dac71d619ee2cd",
        ),
        (
            256,
            "436f756e742d323536",
            "4e0bc5018beba4bf004ccb59",
            "10f179686aa2caec1758c8e554513f16472bd0a11e2a907dde0b212cbe87d74f\
             367f8ffe5e41cd3e9962a6afb2",
        ),
    ];

    /// A.3.1.2: `(exporter_context, L, exported_value)`.
    const EXPORTS: [(&str, usize, &str); 3] = [
        (
            "",
            32,
            "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d",
        ),
        (
            "00",
            32,
            "6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796",
        ),
        (
            "54657374436f6e74657874",
            32,
            "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a",
        ),
    ];

    fn unhex(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
        hex::decode(s)
    }

    fn arr<const N: usize>(s: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
        unhex(s)?
            .try_into()
            .map_err(|v: Vec<u8>| format!("expected {N} bytes, got {}", v.len()).into())
    }

    /// The A.3.1 recipient key and the Encap intermediates (`dh`, `enc`).
    fn a3_encap() -> Result<(P256SecretKey, [u8; 32]), Box<dyn std::error::Error>> {
        let sk_e = derive_key_pair(&unhex(IKM_E)?)?;
        let pk_r = P256PublicKey::from_sec1(&unhex(PK_RM)?)?;
        let dh = ecdh_p256(&sk_e, &pk_r);
        Ok((sk_e, *dh))
    }

    /// RFC 9180 §5.2 `ComputeNonce(seq)`: `base_nonce XOR I2OSP(seq, Nn)`.
    fn compute_nonce(base_nonce: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut nonce = *base_nonce;
        for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    /// A.3.1 header: mode, `kem_id`, `kdf_id`, `aead_id` equal the suite ids
    /// this module seals under, and the suite-id byte strings follow them.
    #[test]
    fn suite_ids_match_rfc9180_a3_1() {
        assert_eq!(MODE, 0x00, "Base mode byte");
        assert_eq!(KEM_ID, A3_KEM_ID);
        assert_eq!(KDF_ID, A3_KDF_ID);
        assert_eq!(AEAD_ID, A3_AEAD_ID);
        assert_eq!(KEM_SUITE_ID, *b"KEM\x00\x10");
        assert_eq!(HPKE_SUITE_ID, *b"HPKE\x00\x10\x00\x01\x00\x01");
        assert_eq!(ENC_LEN, 65);
    }

    /// A.3.1: `DeriveKeyPair(ikmE)` yields `skEm`/`pkEm`, and
    /// `DeriveKeyPair(ikmR)` yields `skRm`/`pkRm`.
    #[test]
    fn derive_key_pair_matches_rfc9180_a3_1() -> TestResult {
        let sk_e = derive_key_pair(&unhex(IKM_E)?)?;
        assert_eq!(hex::encode(sk_e.to_scalar_bytes().as_ref()), SK_EM, "skEm");
        assert_eq!(
            hex::encode(sk_e.public_key().to_uncompressed()),
            PK_EM,
            "pkEm"
        );

        let sk_r = derive_key_pair(&unhex(IKM_R)?)?;
        assert_eq!(hex::encode(sk_r.to_scalar_bytes().as_ref()), SK_RM, "skRm");
        assert_eq!(
            hex::encode(sk_r.public_key().to_uncompressed()),
            PK_RM,
            "pkRm"
        );
        Ok(())
    }

    /// A.3.1: DHKEM `ExtractAndExpand` over `DH(skEm, pkRm)` and
    /// `enc || pkRm` reproduces `shared_secret`, and the recipient's
    /// `DH(skRm, enc)` agrees.
    #[test]
    fn shared_secret_matches_rfc9180_a3_1() -> TestResult {
        let (_, dh) = a3_encap()?;
        let mut kem_context = unhex(ENC)?;
        kem_context.extend_from_slice(&unhex(PK_RM)?);
        let ss = dhkem_extract_and_expand(KEM_SUITE_ID, &dh, &kem_context)?;
        assert_eq!(hex::encode(ss.as_ref()), SHARED_SECRET, "shared_secret");

        let sk_r = P256SecretKey::from_scalar_bytes(&arr::<32>(SK_RM)?)?;
        let enc = P256PublicKey::from_sec1(&unhex(ENC)?)?;
        assert_eq!(*ecdh_p256(&sk_r, &enc), dh, "Decap DH equals Encap DH");
        Ok(())
    }

    /// A.3.1: `KeySchedule_base` reproduces `key_schedule_context`, `secret`,
    /// `key`, `base_nonce`, and `exporter_secret`; A.3.1.2 exported values
    /// follow from `exporter_secret`.
    ///
    /// SCP never exports, so the exporter is computed here from the
    /// production context and secret with the production `LabeledExpand`
    /// (`exporter_secret = LabeledExpand(secret, "exp", ctx, Nh)`,
    /// `Export = LabeledExpand(exporter_secret, "sec", exporter_context, L)`).
    #[test]
    fn key_schedule_matches_rfc9180_a3_1() -> TestResult {
        let info = unhex(INFO)?;
        let shared_secret = arr::<32>(SHARED_SECRET)?;

        let ctx = key_schedule_context::<P256Suite>(HpkeMode::Base, &info);
        assert_eq!(
            hex::encode(&ctx),
            KEY_SCHEDULE_CONTEXT,
            "key_schedule_context"
        );

        let secret = key_schedule_secret::<P256Suite>(&shared_secret);
        assert_eq!(hex::encode(secret.as_slice()), SECRET, "secret");

        let ks = key_schedule::<P256Suite>(HpkeMode::Base, &shared_secret, &info)?;
        assert_eq!(hex::encode(ks.key.as_ref()), KEY, "key");
        assert_eq!(
            hex::encode(ks.base_nonce.as_ref()),
            BASE_NONCE,
            "base_nonce"
        );

        let mut exporter_secret = [0u8; 32];
        labeled_expand::<HkdfSha256>(&secret, &HPKE_SUITE_ID, b"exp", &ctx, &mut exporter_secret)?;
        assert_eq!(
            hex::encode(exporter_secret),
            EXPORTER_SECRET,
            "exporter_secret"
        );

        for (exporter_context, len, expected) in EXPORTS {
            let mut out = vec![0u8; len];
            labeled_expand::<HkdfSha256>(
                &exporter_secret,
                &HPKE_SUITE_ID,
                b"sec",
                &unhex(exporter_context)?,
                &mut out,
            )?;
            assert_eq!(hex::encode(&out), expected, "export {exporter_context:?}");
        }
        Ok(())
    }

    /// A.3.1: the full deterministic Encap + seal from `ikmE` reproduces `enc`
    /// and the sequence-0 ciphertext byte for byte, and `open` with `skRm`
    /// recovers `pt`.
    #[test]
    fn seal_seq0_matches_rfc9180_a3_1() -> TestResult {
        let (sk_e, _) = a3_encap()?;
        let (_, aad, _, ct_expected) = ENCRYPTIONS[0];
        let (enc, ct) = seal_with_ephemeral(
            &sk_e,
            &arr::<65>(PK_RM)?,
            &unhex(INFO)?,
            &unhex(aad)?,
            &unhex(PT)?,
        )?;
        assert_eq!(hex::encode(enc), ENC, "enc");
        assert_eq!(hex::encode(&ct), ct_expected, "seq 0 ct");

        let pt = open(&arr::<32>(SK_RM)?, &enc, &unhex(INFO)?, &unhex(aad)?, &ct)?;
        assert_eq!(hex::encode(pt), PT, "seq 0 open");
        Ok(())
    }

    /// A.3.1.1: every listed encryption. The single-shot API seals only at
    /// sequence 0, so each later sequence number runs the production AEAD
    /// over the production `key` with `ComputeNonce(seq)` in place of
    /// `base_nonce`.
    #[test]
    fn encryptions_match_rfc9180_a3_1_1() -> TestResult {
        let ks =
            key_schedule::<P256Suite>(HpkeMode::Base, &arr::<32>(SHARED_SECRET)?, &unhex(INFO)?)?;
        let pt = unhex(PT)?;
        for (seq, aad, nonce, ct_expected) in ENCRYPTIONS {
            let seq_nonce = compute_nonce(&ks.base_nonce, seq);
            assert_eq!(hex::encode(seq_nonce), nonce, "seq {seq} nonce");
            let seq_ks = KeyScheduleOutput {
                key: Zeroizing::new(*ks.key),
                base_nonce: Zeroizing::new(seq_nonce),
            };
            let ct = aead_seal(&seq_ks, &unhex(aad)?, &pt)?;
            assert_eq!(hex::encode(&ct), ct_expected, "seq {seq} ct");
            assert_eq!(aead_open(&seq_ks, &unhex(aad)?, &ct)?, pt, "seq {seq} open");
        }
        Ok(())
    }

    /// A.3.1: the custody open path, given `DH(skRm, enc)` from outside,
    /// recovers the sequence-0 plaintext.
    #[test]
    fn custody_open_recovers_rfc9180_a3_1_pt() -> TestResult {
        let (_, aad, _, ct) = ENCRYPTIONS[0];
        let sk_r = P256SecretKey::from_scalar_bytes(&arr::<32>(SK_RM)?)?;
        let enc = validate_enc(&unhex(ENC)?)?;
        let dh = ecdh_p256(&sk_r, enc.point());
        let pt = custody::open_with_external_dh(
            &dh,
            &arr::<65>(PK_RM)?,
            &enc,
            &unhex(INFO)?,
            &unhex(aad)?,
            &unhex(ct)?,
        )?;
        assert_eq!(hex::encode(pt), PT);
        Ok(())
    }

    // RFC 9180 Appendix A.3.3: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
    // AES-128-GCM, Auth mode. Values copied from
    // https://www.rfc-editor.org/rfc/rfc9180.txt, Appendix A.3.3, with the
    // RFC's line-wrapped hex joined.
    const A33_MODE: u8 = 2;
    const A33_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const A33_SK_EM: &str = "6b8de0873aed0c1b2d09b8c7ed54cbf24fdf1dfc7a47fa501f918810642d7b91";
    const A33_PK_EM: &str = "042224f3ea800f7ec55c03f29fc9865f6ee27004f818fcbdc6dc68932c1e52\
                             e15b79e264a98f2c535ef06745f3d308624414153b22c7332bc1e691cb4af4d53454";
    const A33_SK_RM: &str = "d929ab4be2e59f6954d6bedd93e638f02d4046cef21115b00cdda2acb2a4440e";
    const A33_PK_RM: &str = "04423e363e1cd54ce7b7573110ac121399acbc9ed815fae03b72ffbd4c18b0\
                             1836835c5a09513f28fc971b7266cfde2e96afe84bb0f266920e82c4f53b36e1a78d";
    const A33_SK_SM: &str = "1120ac99fb1fccc1e8230502d245719d1b217fe20505c7648795139d177f0de9";
    const A33_PK_SM: &str = "04a817a0902bf28e036d66add5d544cc3a0457eab150f104285df1e293b5c1\
                             0eef8651213e43d9cd9086c80b309df22cf37609f58c1127f7607e85f210b2804f73";
    const A33_ENC: &str = "042224f3ea800f7ec55c03f29fc9865f6ee27004f818fcbdc6dc68932c1e52e\
                           15b79e264a98f2c535ef06745f3d308624414153b22c7332bc1e691cb4af4d53454";
    const A33_SHARED_SECRET: &str =
        "d4aea336439aadf68f9348880aa358086f1480e7c167b6ef15453ba69b94b44f";
    const A33_KEY_SCHEDULE_CONTEXT: &str = "02b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ce\
                                            efc1e088c82e6980500798e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed1\
                                            1d493ae1c1d9ac85";
    const A33_SECRET: &str = "fd0a93c7c6f6b1b0dd6a822d7b16f6c61c83d98ad88426df4613c3581a2319f1";
    const A33_KEY: &str = "19aa8472b3fdc530392b0e54ca17c0f5";
    const A33_BASE_NONCE: &str = "b390052d26b67a5b8a8fcaa4";
    const A33_PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    /// A.3.3.1: `(sequence number, aad, nonce, ct)` for sequence numbers 0
    /// and 1.
    const A33_ENCRYPTIONS: [(u64, &str, &str, &str); 2] = [
        (
            0,
            "436f756e742d30",
            "b390052d26b67a5b8a8fcaa4",
            "82ffc8c44760db691a07c5627e5fc2c08e7a86979ee79b494a17cc3405446ac2\
             bdb8f265db4a099ed3289ffe19",
        ),
        (
            1,
            "436f756e742d31",
            "b390052d26b67a5b8a8fcaa5",
            "b0a705a54532c7b4f5907de51c13dffe1e08d55ee9ba59686114b05945494d96\
             725b239468f1229e3966aa1250",
        ),
    ];
    // The RFC prints no DH outputs. These two were computed outside this
    // crate with Python `cryptography` from the A.3.3 private keys and checked
    // by recomputing the RFC's `shared_secret` from them through RFC 9180 §4.1
    // `ExtractAndExpand` (`ctx-pr-7.2-plan.md`, "7.2-1 coder sheet").
    /// `DH(skEm, pkRm)` = `DH(skRm, pkEm)`.
    const A33_DH_EPHEMERAL: &str =
        "e1ebe65684e166f75b3a291812e4cedeed0a1704b5695029e65b0c3eb3338b4b";
    /// `DH(skSm, pkRm)` = `DH(skRm, pkSm)`.
    const A33_DH_SENDER: &str = "8e6240455f73a6879fcd4eb5e1d39e91518ab32318866f6dda24b483548f539a";

    /// A.3.3 intermediates: DHKEM `ExtractAndExpand` over
    /// `DH(skRm, pkEm) || DH(skRm, pkSm)` and `enc || pkRm || pkSm` gives
    /// `shared_secret`, and the Auth-mode key schedule gives
    /// `key_schedule_context` and `secret`.
    fn assert_a33_intermediates(
        dh_ephemeral: &[u8; 32],
        dh_sender: &[u8; 32],
        pk_r: &P256Point,
        pk_s: &P256Point,
        info: &[u8],
    ) -> TestResult {
        let mut dh_both = dh_ephemeral.to_vec();
        dh_both.extend_from_slice(dh_sender.as_ref());
        let mut kem_context = unhex(A33_ENC)?;
        kem_context.extend_from_slice(pk_r.as_bytes());
        kem_context.extend_from_slice(pk_s.as_bytes());
        let shared_secret = dhkem_extract_and_expand(KEM_SUITE_ID, &dh_both, &kem_context)?;
        assert_eq!(
            hex::encode(shared_secret.as_ref()),
            A33_SHARED_SECRET,
            "shared_secret"
        );
        let ks_context = key_schedule_context::<P256Suite>(HpkeMode::Auth, info);
        assert_eq!(
            hex::encode(&ks_context),
            A33_KEY_SCHEDULE_CONTEXT,
            "key_schedule_context"
        );
        let secret = key_schedule_secret::<P256Suite>(shared_secret.as_ref());
        assert_eq!(hex::encode(secret.as_slice()), A33_SECRET, "secret");
        Ok(())
    }

    /// RFC 9180 Appendix A.3.3, Auth mode: both external-DH functions
    /// reproduce the vector. The sender-side DH `DH(skSm, pkRm)` and the
    /// recipient-side DHs `DH(skRm, pkEm)` and `DH(skRm, pkSm)` enter from
    /// outside, as custody would supply them, and `auth_key_schedule` derives
    /// `shared_secret`, `key_schedule_context`, `secret`, `key` and
    /// `base_nonce`. The seal with the vector's `skEm` reproduces `enc` and the
    /// sequence-0 `ct`, and the open recovers `pt`. Sequence 1 checks
    /// `ComputeNonce` over the same key schedule.
    #[test]
    fn hpke_auth_p256_rfc9180_a3_3_kat() -> TestResult {
        assert_eq!(A33_MODE, HpkeMode::Auth.byte(), "Auth mode byte");
        let info = unhex(A33_INFO)?;
        let pt = unhex(A33_PT)?;
        let sk_e = P256SecretKey::from_scalar_bytes(&arr::<32>(A33_SK_EM)?)?;
        let sk_r = P256SecretKey::from_scalar_bytes(&arr::<32>(A33_SK_RM)?)?;
        let sk_s = P256SecretKey::from_scalar_bytes(&arr::<32>(A33_SK_SM)?)?;
        let pk_e = P256Point::try_from(arr::<65>(A33_PK_EM)?)?;
        let pk_r = P256Point::try_from(arr::<65>(A33_PK_RM)?)?;
        let pk_s = P256Point::try_from(arr::<65>(A33_PK_SM)?)?;
        assert_eq!(
            sk_e.public_key().to_uncompressed(),
            *pk_e.as_bytes(),
            "pkEm"
        );
        assert_eq!(
            sk_r.public_key().to_uncompressed(),
            *pk_r.as_bytes(),
            "pkRm"
        );
        assert_eq!(
            sk_s.public_key().to_uncompressed(),
            *pk_s.as_bytes(),
            "pkSm"
        );

        // Sender side: custody would return DH(skS, pkR).
        let dh_static = ecdh_p256(&sk_s, ValidatedEnc::from(pk_r).point());
        assert_eq!(
            hex::encode(dh_static.as_ref()),
            A33_DH_SENDER,
            "DH(skSm, pkRm)"
        );
        // Recipient side: custody would return DH(skR, enc) and DH(skR, pkS).
        let enc = validate_enc(&unhex(A33_ENC)?)?;
        let dh_ephemeral = ecdh_p256(&sk_r, enc.point());
        let dh_sender = ecdh_p256(&sk_r, ValidatedEnc::from(pk_s).point());
        assert_eq!(
            hex::encode(dh_ephemeral.as_ref()),
            A33_DH_EPHEMERAL,
            "DH(skRm, pkEm)"
        );
        assert_eq!(
            hex::encode(dh_sender.as_ref()),
            A33_DH_SENDER,
            "DH(skRm, pkSm)"
        );
        let dh = auth::AuthDh {
            ephemeral: &dh_ephemeral,
            sender: &dh_sender,
        };
        let parties = auth::AuthParties {
            sender: &pk_s,
            recipient: &pk_r,
        };

        assert_a33_intermediates(&dh_ephemeral, &dh_sender, &pk_r, &pk_s, &info)?;
        let ks = auth::auth_key_schedule(dh, enc.as_bytes(), parties, &info)?;
        assert_eq!(hex::encode(ks.key.as_ref()), A33_KEY, "key");
        assert_eq!(
            hex::encode(ks.base_nonce.as_ref()),
            A33_BASE_NONCE,
            "base_nonce"
        );

        let (_, aad0, nonce0, ct0) = A33_ENCRYPTIONS[0];
        assert_eq!(nonce0, A33_BASE_NONCE, "sequence 0 nonce is base_nonce");
        let (sealed_enc, ct) = auth::seal_with_external_dh_and_ephemeral(
            &sk_e,
            &dh_static,
            parties,
            &info,
            &unhex(aad0)?,
            &pt,
        )?;
        assert_eq!(hex::encode(sealed_enc.as_bytes()), A33_ENC, "enc");
        assert_eq!(hex::encode(&ct), ct0, "seq 0 ct");
        let opened =
            auth::open_with_external_dh(dh, parties, &enc, &info, &unhex(aad0)?, &unhex(ct0)?)?;
        assert_eq!(hex::encode(opened), A33_PT, "seq 0 open");

        let (seq1, aad1, nonce1, ct1) = A33_ENCRYPTIONS[1];
        let seq1_nonce = compute_nonce(&ks.base_nonce, seq1);
        assert_eq!(hex::encode(seq1_nonce), nonce1, "seq 1 nonce");
        let seq1_ks = KeyScheduleOutput {
            key: Zeroizing::new(*ks.key),
            base_nonce: Zeroizing::new(seq1_nonce),
        };
        assert_eq!(
            hex::encode(aead_seal(&seq1_ks, &unhex(aad1)?, &pt)?),
            ct1,
            "seq 1 ct"
        );
        Ok(())
    }

    /// [`seal`] over raw bytes, for tests that compare and slice wire bytes.
    /// An invalid recipient fails here at [`P256Point::try_from`], the only way
    /// raw bytes reach [`seal`].
    fn seal_bytes(
        recipient: &[u8; 65],
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<([u8; 65], Vec<u8>), HpkeError> {
        let (enc, ct) = seal(&P256Point::try_from(*recipient)?, info, aad, pt)?;
        Ok((*enc.as_bytes(), ct))
    }

    fn fresh_recipient() -> Result<([u8; 32], [u8; 65]), HpkeError> {
        let mut ikm = [0u8; 32];
        OsRng.fill_bytes(&mut ikm);
        let sk = derive_key_pair(&ikm)?;
        Ok((*sk.to_scalar_bytes(), sk.public_key().to_uncompressed()))
    }

    /// Random round trips across plaintext lengths, through both open paths.
    #[test]
    fn seal_then_open_round_trips() -> TestResult {
        let (sk, pk) = fresh_recipient()?;
        for len in [0usize, 1, 16, 32, 64, 1000] {
            let pt = vec![0xA5u8; len];
            let (enc, ct) = seal_bytes(&pk, b"info", b"aad", &pt)?;
            assert_eq!(ct.len(), pt.len() + TAG_LEN);
            let opened: Zeroizing<Vec<u8>> = open(&sk, &enc, b"info", b"aad", &ct)?;
            assert_eq!(*opened, pt, "len {len}");

            let sk_key = P256SecretKey::from_scalar_bytes(&sk)?;
            let valid = validate_enc(&enc)?;
            assert_eq!(valid.as_bytes(), &enc, "ValidatedEnc keeps the wire bytes");
            let dh = ecdh_p256(&sk_key, valid.point());
            let got: Zeroizing<Vec<u8>> =
                custody::open_with_external_dh(&dh, &pk, &valid, b"info", b"aad", &ct)?;
            assert_eq!(*got, pt, "custody len {len}");
        }
        Ok(())
    }

    /// Negative: an `enc` that is not 65 bytes is rejected as an invalid key
    /// before any DH: by `open`, and by `validate_enc`, the only way to reach
    /// the custody open. Covers the 33-byte compressed form
    /// of a valid point, a 64-byte truncation, a 66-byte extension, and
    /// empty.
    #[test]
    fn open_rejects_enc_not_65_bytes() -> TestResult {
        let (sk, pk) = fresh_recipient()?;
        let (enc, ct) = seal_bytes(&pk, b"i", b"a", b"secret")?;
        assert!(validate_enc(&enc).is_ok(), "a sealed enc must validate");
        let compressed = P256PublicKey::from_sec1(&enc)?.to_compressed();
        let mut long = enc.to_vec();
        long.push(0);
        let bad: [&[u8]; 4] = [&compressed, &enc[..64], &long, &[]];
        for enc_bad in bad {
            let len = enc_bad.len();
            assert!(
                matches!(
                    open(&sk, enc_bad, b"i", b"a", &ct),
                    Err(HpkeError::InvalidKey(_))
                ),
                "open accepted a {len}-byte enc"
            );
            assert!(
                matches!(validate_enc(enc_bad), Err(HpkeError::InvalidKey(_))),
                "validate_enc accepted a {len}-byte enc"
            );
        }
        Ok(())
    }

    /// Negative: a 65-byte `enc` led by `0x04` whose coordinates are off the
    /// curve is rejected as an invalid key before any DH: by `open`, by
    /// `validate_enc` (the only way to reach the custody open), and as a seal
    /// recipient. The off-curve point is the RFC's valid `enc`
    /// with its last `y` byte flipped, which breaks `y² = x³ − 3x + b`.
    #[test]
    fn open_rejects_enc_off_curve() -> TestResult {
        let (sk, pk) = fresh_recipient()?;
        let (_, ct) = seal_bytes(&pk, b"i", b"a", b"secret")?;

        let mut off_curve = arr::<65>(ENC)?;
        off_curve[64] ^= 0x01;
        assert!(
            P256PublicKey::from_sec1(&off_curve).is_err(),
            "test point must be off curve"
        );

        let mut bad_prefix = arr::<65>(ENC)?;
        bad_prefix[0] = 0x06;

        let all_zero_x = {
            let mut p = [0u8; 65];
            p[0] = 0x04;
            p
        };

        for bad in [off_curve, bad_prefix, all_zero_x] {
            assert!(
                matches!(
                    open(&sk, &bad, b"i", b"a", &ct),
                    Err(HpkeError::InvalidKey(_))
                ),
                "open accepted invalid enc {}",
                hex::encode(bad)
            );
            assert!(
                matches!(validate_enc(&bad), Err(HpkeError::InvalidKey(_))),
                "validate_enc accepted invalid enc {}",
                hex::encode(bad)
            );
            assert!(
                matches!(
                    seal_bytes(&bad, b"i", b"a", b"x"),
                    Err(HpkeError::InvalidKey(_))
                ),
                "an invalid recipient reached seal {}",
                hex::encode(bad)
            );
        }
        Ok(())
    }

    /// Negative: a tampered `ct`, a valid `enc` from a different seal, the
    /// wrong recipient, the wrong `info`, the wrong `aad`, and the wrong `pkRm`
    /// on the custody path each fail as an AEAD open failure.
    #[test]
    fn open_fails_on_any_mismatch() -> TestResult {
        let (sk, pk) = fresh_recipient()?;
        let (enc, ct) = seal_bytes(&pk, b"info", b"aad", b"secret")?;

        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert!(matches!(
            open(&sk, &enc, b"info", b"aad", &tampered),
            Err(HpkeError::OpenFailed(_))
        ));

        let (other_enc, _) = seal_bytes(&pk, b"info", b"aad", b"secret")?;
        assert!(matches!(
            open(&sk, &other_enc, b"info", b"aad", &ct),
            Err(HpkeError::OpenFailed(_))
        ));

        let (wrong_scalar, wrong_public) = fresh_recipient()?;
        assert!(matches!(
            open(&wrong_scalar, &enc, b"info", b"aad", &ct),
            Err(HpkeError::OpenFailed(_))
        ));
        assert!(matches!(
            open(&sk, &enc, b"other", b"aad", &ct),
            Err(HpkeError::OpenFailed(_))
        ));
        assert!(matches!(
            open(&sk, &enc, b"info", b"other", &ct),
            Err(HpkeError::OpenFailed(_))
        ));

        let sk_key = P256SecretKey::from_scalar_bytes(&sk)?;
        let valid = validate_enc(&enc)?;
        let dh = ecdh_p256(&sk_key, valid.point());
        assert!(matches!(
            custody::open_with_external_dh(&dh, &wrong_public, &valid, b"info", b"aad", &ct),
            Err(HpkeError::OpenFailed(_))
        ));
        Ok(())
    }

    /// The P-256 group order `n`.
    const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

    /// `DeriveKeyPair`'s loop rejects a candidate equal to `n` (counter 0) and
    /// one equal to `0` (counter 1), and takes the counter-2 candidate.
    #[test]
    fn select_candidate_skips_n_and_zero() -> TestResult {
        let order = arr::<32>(ORDER)?;
        let chosen = arr::<32>(SK_RM)?;
        let mut source = Scripted {
            by_counter: vec![order, [0u8; 32]],
            rest: chosen,
            seen: Vec::new(),
        };
        let sk = select_candidate(&mut source)?;
        assert_eq!(source.seen, [0, 1, 2], "counters tried");
        assert_eq!(*sk.to_scalar_bytes(), chosen, "counter-2 candidate chosen");
        Ok(())
    }

    /// A test candidate source: `by_counter[counter]` when present, otherwise
    /// `rest`. It records every counter it is asked for.
    struct Scripted {
        by_counter: Vec<[u8; 32]>,
        rest: [u8; 32],
        seen: Vec<u8>,
    }

    impl CandidateSource for Scripted {
        fn candidate(&mut self, counter: u8, out: &mut [u8; 32]) -> Result<(), HpkeError> {
            self.seen.push(counter);
            *out = self
                .by_counter
                .get(usize::from(counter))
                .copied()
                .unwrap_or(self.rest);
            Ok(())
        }
    }

    /// The production source, [`DkpPrk`], at counters 0, 1 and 255 equals an independent
    /// HKDF-Expand of `I2OSP(32, 2) || "HPKE-v1" || "KEM" || 0x0010 ||
    /// "candidate" || counter`, and counters 1 and 255 differ from counter 0.
    #[test]
    fn dkp_prk_candidate_binds_the_counter() -> TestResult {
        let prk = arr::<32>(SK_RM)?;
        let independent = |counter: u8| -> Result<[u8; 32], String> {
            let mut info = Vec::new();
            info.extend_from_slice(&[0x00, 0x20]);
            info.extend_from_slice(b"HPKE-v1");
            info.extend_from_slice(b"KEM\x00\x10");
            info.extend_from_slice(b"candidate");
            info.push(counter);
            let mut out = [0u8; 32];
            hkdf::Hkdf::<sha2::Sha256>::from_prk(&prk)
                .map_err(|e| e.to_string())?
                .expand(&info, &mut out)
                .map_err(|e| e.to_string())?;
            Ok(out)
        };
        let mut at = [[0u8; 32]; 3];
        let mut source = DkpPrk(Zeroizing::new(prk.to_vec()));
        for (slot, counter) in at.iter_mut().zip([0u8, 1, 255]) {
            source.candidate(counter, slot)?;
            assert_eq!(*slot, independent(counter)?, "counter {counter}");
        }
        assert_ne!(at[1], at[0], "counter 1 differs from counter 0");
        assert_ne!(at[2], at[0], "counter 255 differs from counter 0");
        Ok(())
    }

    /// `DeriveKeyPair`'s loop tries all 256 counters, 0 through 255, before it
    /// fails with `InvalidKey`.
    #[test]
    fn select_candidate_fails_after_256_invalid_candidates() -> TestResult {
        let mut source = Scripted {
            by_counter: Vec::new(),
            rest: arr::<32>(ORDER)?,
            seen: Vec::new(),
        };
        let result = select_candidate(&mut source);
        assert!(matches!(result, Err(HpkeError::InvalidKey(_))));
        assert_eq!(
            source.seen,
            (0..=u8::MAX).collect::<Vec<_>>(),
            "counters tried"
        );
        Ok(())
    }

    /// A wire point encodes as one msgpack `bin 8` of 65 bytes (`0xc4 0x41`),
    /// the encoding the `serde_bytes` `Vec<u8>` fields it replaced
    /// produced, so the type change moves no byte on the wire. A sequence
    /// encoding would emit an array of 65 integers instead.
    #[test]
    fn wire_points_encode_as_msgpack_bin() -> TestResult {
        let (_, pk) = fresh_recipient()?;
        let point = P256Point::try_from(pk.as_slice())?;
        let mut expected = vec![0xc4, 0x41];
        expected.extend_from_slice(point.as_bytes());
        assert_eq!(rmp_serde::to_vec(&point)?, expected, "P256Point");
        let enc = ValidatedEnc::from(point);
        assert_eq!(rmp_serde::to_vec(&enc)?, expected, "ValidatedEnc");
        assert_eq!(rmp_serde::from_slice::<P256Point>(&expected)?, point);
        Ok(())
    }

    /// Negative: a recipient scalar of zero or of the group order is rejected,
    /// and `DeriveKeyPair` rejects `ikm` shorter than `Nsk`.
    #[test]
    fn rejects_invalid_scalars_and_short_ikm() -> TestResult {
        let (_, pk) = fresh_recipient()?;
        let (enc, ct) = seal_bytes(&pk, b"i", b"a", b"x")?;
        let order = arr::<32>(ORDER)?;
        for sk in [[0u8; 32], order] {
            assert!(matches!(
                open(&sk, &enc, b"i", b"a", &ct),
                Err(HpkeError::InvalidKey(_))
            ));
        }
        assert!(matches!(
            derive_key_pair(&[0u8; 31]),
            Err(HpkeError::InvalidKey(_))
        ));
        Ok(())
    }

    /// Our `DeriveKeyPair(random ikm)` against the `hpke-rs` reference
    /// `DeriveKeyPair` on the same `ikm`. `hpke-rs` is a dev-dependency gated
    /// off wasm32, as in `tests/hpke_oracle.rs`.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn derive_key_pair_matches_reference() -> TestResult {
        use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
        use hpke_rs::{Hpke, Mode};
        use hpke_rs_rust_crypto::HpkeRustCrypto;

        let mut ikm = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut ikm);
        let ours = derive_key_pair(&ikm)?;
        let pk = ours.public_key().to_uncompressed();

        // `HpkePrivateKey` exposes its bytes only under hpke-rs's `hazmat`
        // feature. `d ↦ d·G` is injective on [1, n − 1], so equal public keys
        // prove equal scalars.
        let reference = Hpke::<HpkeRustCrypto>::new(
            Mode::Base,
            KemAlgorithm::DhKemP256,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::Aes128Gcm,
        )
        .derive_key_pair(&ikm)
        .map_err(|e| format!("reference derive_key_pair: {e:?}"))?;
        assert_eq!(
            reference.public_key().as_slice(),
            pk.as_slice(),
            "DeriveKeyPair pkR"
        );
        Ok(())
    }
}
