//! RFC 9180 HPKE under the suite `09-security-model.md` §9.5 mandates.
//!
//! The suite is the KEM MLKEM1024-P384 of draft-ietf-hpke-pq-05,
//! `HKDF-SHA384` and `AES-256-GCM`, single-shot, in Base mode only (ADR-073
//! decisions 3 and 6).
//!
//! - KEM:  MLKEM1024-P384 — id `0x0051`
//! - KDF:  `HKDF-SHA384`   — id `0x0002`
//! - AEAD: `AES-256-GCM`   — id `0x0002`
//!
//! The KEM lives in [`scp_crypto::mlkem1024p384`], where its arithmetic stays.
//! Its 32-byte shared secret enters the RFC 9180 §5.1 key schedule unchanged:
//! the KEM is no DHKEM, so no `ExtractAndExpand` runs over it (§9.5). A
//! recipient public key is a [`MlKem1024P384PublicKey`], validated when it was
//! decoded, and [`open`] validates `enc` before the KEM runs (§9.5: "A party
//! that decapsulates first checks the length of `enc` and its last 97 bytes as
//! a P-384 point").
//!
//! The KEM defines no authenticated encapsulation, so this module has no Auth
//! mode (§9.5 "Every seal uses Base mode"). Its exporter (RFC 9180 §5.3) is
//! Base mode too, through [`setup_sender_and_export`] and
//! [`setup_receiver_and_export`]:
//!
//! ```compile_fail,E0432
//! use scp_protocol::crypto::hpke::mlkem1024p384::auth;
//! ```
//!
//! ```compile_fail,E0425
//! let _ = scp_protocol::crypto::hpke::mlkem1024p384::seal_auth;
//! ```
//!
//! The Base-mode seal of the same module resolves, so the two failures above
//! come from the missing Auth names alone:
//!
//! ```
//! let _ = scp_protocol::crypto::hpke::mlkem1024p384::seal;
//! ```
//!
//! [`wrapping_key_id`] is the digest by which a key-event log names a public
//! key of this suite (§9.5 "`wrapping_key_id`", ADR-073 decision 5), and
//! [`accept_public_key`] is the check a party runs on a key it receives beside
//! such a log.

use scp_crypto::mlkem1024p384::{
    self as kem, KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PrivateKey, MlKem1024P384PublicKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    HPKE_TAG_LEN, HkdfSha384, HpkeError, HpkeMode, HpkeSuite, KeyScheduleOutput, aead_open,
    aead_seal, hpke_suite_id_for, key_schedule, key_schedule_export,
};

/// KEM id of MLKEM1024-P384 (draft-ietf-hpke-pq-05).
pub const KEM_ID: u16 = kem::KEM_ID;

/// KDF id for `HKDF-SHA384` — RFC 9180 §7.2.
pub const KDF_ID: u16 = 0x0002;

/// AEAD id for `AES-256-GCM` — RFC 9180 §7.3.
pub const AEAD_ID: u16 = 0x0002;

/// Length of the encapsulated key `enc` (§9.5).
pub const ENC_LEN: usize = kem::ENC_LEN;

/// Length of a public key (§9.5).
pub const PUBLIC_KEY_LEN: usize = kem::PUBLIC_KEY_LEN;

/// Length of a private key, the KEM seed (§9.5).
pub const PRIVATE_KEY_LEN: usize = kem::SEED_LEN;

/// AEAD tag length: `ct.len() == pt.len() + TAG_LEN`.
pub const TAG_LEN: usize = HPKE_TAG_LEN;

/// The bytes a seal adds to its plaintext: `enc` and the tag, so one seal of
/// `n` bytes is `1,665 + n + 16` bytes (§9.5).
pub const SEAL_OVERHEAD: usize = ENC_LEN + TAG_LEN;

/// `"HPKE" || I2OSP(0x0051, 2) || I2OSP(0x0002, 2) || I2OSP(0x0002, 2)`
/// (RFC 9180 §5.1).
const HPKE_SUITE_ID: [u8; 10] = hpke_suite_id_for(KEM_ID, KDF_ID, AEAD_ID);

/// The hash domain of [`wrapping_key_id`] (§9.5).
const WRAPPING_KEY_ID_SEPARATOR: &[u8; 23] = b"SCP-WRAPPING-KEY-ID-V1:";

/// The suite's KDF and AEAD for the shared key schedule: `HKDF-SHA384` and
/// the 32-byte `AES-256-GCM` key.
struct MlKem1024P384Suite;

impl HpkeSuite for MlKem1024P384Suite {
    const HPKE_SUITE_ID: [u8; 10] = HPKE_SUITE_ID;
    type Kdf = HkdfSha384;
    type AeadKey = [u8; 32];
}

/// Single-shot Base-mode HPKE seal to an MLKEM1024-P384 recipient.
///
/// `recipient` is a [`MlKem1024P384PublicKey`], so §9.5 key validation (its
/// length, the FIPS 203 §7.2 modulus check, its P-384 point) ran when it was
/// decoded. Encapsulates with fresh operating-system randomness, runs
/// `KeySchedule_base`, and AEAD-seals `pt` at sequence 0.
///
/// Returns `(enc, ct)`, `ct` being `ciphertext || tag` (`pt.len() + 16`
/// bytes).
///
/// # Errors
///
/// [`HpkeError::Kem`] when the random source fails, and
/// [`HpkeError::SealFailed`] if the KDF or the AEAD fails (operationally
/// unreachable with valid inputs).
pub fn seal(
    recipient: &MlKem1024P384PublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(MlKem1024P384Enc, Vec<u8>), HpkeError> {
    let (enc, shared) = kem::encapsulate(recipient)?;
    let ct = aead_seal(&key_schedule_base(&shared, info)?, aad, pt)?;
    Ok((enc, ct))
}

/// Single-shot Base-mode HPKE open with a software-held recipient key.
///
/// `enc` arrives from the wire, so its length and its P-384 part are validated
/// here before the KEM runs. The plaintext is returned in [`Zeroizing`], so it
/// is wiped when dropped. For a key held in custody, decapsulate there and
/// call [`custody::open_with_shared_secret`].
///
/// # Errors
///
/// [`HpkeError::Kem`] when `enc` is not 1,665 bytes or its P-384 part fails
/// validation; [`HpkeError::OpenFailed`] when the AEAD tag does not verify
/// (wrong key, wrong `info` or `aad`, tampered `enc` or `ct`).
pub fn open(
    recipient: &MlKem1024P384PrivateKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let enc = MlKem1024P384Enc::from_bytes(enc)?;
    let shared = kem::decapsulate(recipient, &enc);
    custody::open_with_shared_secret(&shared, info, aad, ct)
}

/// Base-mode `SetupS` to `recipient`, then `Export(exporter_context, L)`.
///
/// RFC 9180 §5.3, `L = exporter_length`. Returns the `enc` to send and the
/// exported secret. The MLS provider's `hpke_setup_sender_and_export` calls
/// it.
///
/// # Errors
///
/// [`HpkeError::Kem`] when the random source fails, and
/// [`HpkeError::SealFailed`] when `exporter_length` exceeds `255 · 48` bytes.
pub fn setup_sender_and_export(
    recipient: &MlKem1024P384PublicKey,
    info: &[u8],
    exporter_context: &[u8],
    exporter_length: usize,
) -> Result<(MlKem1024P384Enc, Zeroizing<Vec<u8>>), HpkeError> {
    let (enc, shared) = kem::encapsulate(recipient)?;
    let secret = export(&shared, info, exporter_context, exporter_length)?;
    Ok((enc, secret))
}

/// Base-mode `SetupR` from `enc`, then `Export(exporter_context, L)`.
///
/// RFC 9180 §5.3. `enc` arrives from the wire, so its length and its P-384
/// part are validated before the KEM runs.
///
/// # Errors
///
/// [`HpkeError::Kem`] when `enc` fails validation, and
/// [`HpkeError::SealFailed`] when `exporter_length` exceeds `255 · 48` bytes.
pub fn setup_receiver_and_export(
    recipient: &MlKem1024P384PrivateKey,
    enc: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    exporter_length: usize,
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let enc = MlKem1024P384Enc::from_bytes(enc)?;
    let shared = kem::decapsulate(recipient, &enc);
    export(&shared, info, exporter_context, exporter_length)
}

/// The Base-mode export of `shared` under this suite's ids.
fn export(
    shared: &KemSharedSecret,
    info: &[u8],
    exporter_context: &[u8],
    exporter_length: usize,
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let mut out = Zeroizing::new(vec![0u8; exporter_length]);
    key_schedule_export::<MlKem1024P384Suite>(
        HpkeMode::Base,
        shared.as_bytes(),
        info,
        exporter_context,
        out.as_mut_slice(),
    )?;
    Ok(out)
}

/// HPKE open paths for recipient keys held inside a `KeyCustody` boundary.
pub mod custody {
    use super::{HpkeError, KemSharedSecret, Zeroizing, aead_open, key_schedule_base};

    /// Single-shot Base-mode HPKE open from the KEM shared secret that
    /// custody's decapsulation returned (ADR-073 decision 7).
    ///
    /// The caller validated the wire `enc` with
    /// `scp_crypto::mlkem1024p384::MlKem1024P384Enc::from_bytes` before custody
    /// decapsulated it (§9.5). A shared secret from another key or another
    /// `enc` fails closed as an AEAD tag mismatch.
    ///
    /// # Errors
    ///
    /// [`HpkeError::OpenFailed`] if AEAD verification fails.
    pub fn open_with_shared_secret(
        shared: &KemSharedSecret,
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
        aead_open(&key_schedule_base(shared, info)?, aad, ct).map(Zeroizing::new)
    }
}

/// `KeySchedule_base` over the KEM shared secret, under this suite's ids.
fn key_schedule_base(
    shared: &KemSharedSecret,
    info: &[u8],
) -> Result<KeyScheduleOutput<[u8; 32]>, HpkeError> {
    key_schedule::<MlKem1024P384Suite>(HpkeMode::Base, shared.as_bytes(), info)
}

/// [`seal`] with caller-fixed encapsulation randomness, for the
/// draft-ietf-hpke-pq-05 A.6.1 known-answer test (spec 25 §25.43 Vector 154).
///
/// Compiled only under `cfg(test)`, so no production path seals with chosen
/// randomness.
#[cfg(test)]
pub(crate) fn seal_with_randomness(
    recipient: &MlKem1024P384PublicKey,
    randomness: &Zeroizing<[u8; 80]>,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(MlKem1024P384Enc, Vec<u8>), HpkeError> {
    let (enc, shared) = kem::encapsulate_derand(recipient, randomness)?;
    let ct = aead_seal(&key_schedule_base(&shared, info)?, aad, pt)?;
    Ok((enc, ct))
}

/// The 32-byte digest by which a key-event log names an HPKE public key:
/// `SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(kem_id) ‖ public_key)` (§9.5).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WrappingKeyId([u8; 32]);

impl core::fmt::Debug for WrappingKeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "WrappingKeyId({})", hex::encode(self.0))
    }
}

impl WrappingKeyId {
    /// The value a log carries.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// `wrapping_key_id` of a public key of this suite (§9.5):
/// `SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(0x0051) ‖ public_key)` over the
/// 1,665-byte encoding.
#[must_use]
pub fn wrapping_key_id(public_key: &MlKem1024P384PublicKey) -> WrappingKeyId {
    let mut hasher = Sha256::new();
    hasher.update(WRAPPING_KEY_ID_SEPARATOR);
    hasher.update(KEM_ID.to_be_bytes());
    hasher.update(public_key.as_bytes());
    WrappingKeyId(hasher.finalize().into())
}

/// The check §9.5 requires of a party that receives a public key beside a
/// key-event log.
///
/// It validates the key, computes its `wrapping_key_id`, and refuses the key
/// when the value differs from the one the log names, before any use of it.
///
/// # Errors
///
/// [`HpkeError::Kem`] when the key fails validation (checked first, so an
/// invalid key is never compared), and [`HpkeError::WrappingKeyIdMismatch`]
/// when its `wrapping_key_id` is not `expected`.
pub fn accept_public_key(
    bytes: &[u8],
    expected: &WrappingKeyId,
) -> Result<MlKem1024P384PublicKey, HpkeError> {
    let key = MlKem1024P384PublicKey::from_bytes(bytes)?;
    if wrapping_key_id(&key) != *expected {
        return Err(HpkeError::WrappingKeyIdMismatch);
    }
    Ok(key)
}

/// `#[serde(with = ...)]` for a field holding a [`MlKem1024P384PublicKey`].
///
/// The field is the 1,665 raw bytes through `serde_bytes` (a binary string in
/// `MessagePack`). Decoding runs §9.5 key validation, so a field of any other
/// length, a failing ML-KEM-1024 modulus check or an invalid P-384 point is
/// refused at the decoder.
pub mod serde_public_key {
    use super::MlKem1024P384PublicKey;

    /// Writes the 1,665-byte encoding.
    ///
    /// # Errors
    ///
    /// The serializer's own error.
    pub fn serialize<S: serde::Serializer>(
        key: &MlKem1024P384PublicKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(key.as_bytes().as_slice(), serializer)
    }

    /// Reads and validates a 1,665-byte public key.
    ///
    /// # Errors
    ///
    /// A custom error naming the length read when §9.5 validation fails.
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<MlKem1024P384PublicKey, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        MlKem1024P384PublicKey::from_bytes(&bytes).map_err(|e| {
            serde::de::Error::custom(format!(
                "expected a 1,665-byte MLKEM1024-P384 public key, got {} bytes: {e}",
                bytes.len()
            ))
        })
    }
}

/// `#[serde(with = ...)]` for a field holding a [`MlKem1024P384Enc`].
///
/// The field is the 1,665 raw bytes through `serde_bytes`. Decoding checks the length and the
/// P-384 part (§9.5), so a malformed `enc` never reaches a decapsulation.
pub mod serde_enc {
    use super::MlKem1024P384Enc;

    /// Writes the 1,665-byte `enc`.
    ///
    /// # Errors
    ///
    /// The serializer's own error.
    pub fn serialize<S: serde::Serializer>(
        enc: &MlKem1024P384Enc,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(enc.as_bytes().as_slice(), serializer)
    }

    /// Reads and checks a 1,665-byte `enc`.
    ///
    /// # Errors
    ///
    /// A custom error naming the length read when §9.5 validation fails.
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<MlKem1024P384Enc, D::Error> {
        let bytes: serde_bytes::ByteBuf = serde_bytes::deserialize(deserializer)?;
        MlKem1024P384Enc::from_bytes(&bytes).map_err(|e| {
            serde::de::Error::custom(format!(
                "expected a 1,665-byte MLKEM1024-P384 enc, got {} bytes: {e}",
                bytes.len()
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use scp_crypto::mlkem1024p384::KemError;
    use scp_crypto::mlkem1024p384::testing::{self as a61, hex_array, hex_bytes};
    use scp_crypto::p384::P384Error;

    use super::super::{key_schedule_context, key_schedule_secret};
    use super::*;

    type BoxError = Box<dyn std::error::Error>;
    type TestResult = Result<(), BoxError>;

    /// Compares two secrets without printing either.
    fn same(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }

    fn recipient() -> Result<MlKem1024P384PrivateKey, BoxError> {
        Ok(MlKem1024P384PrivateKey::from_seed(&Zeroizing::new(
            hex_array(a61::SK_RM)?,
        ))?)
    }

    /// draft-ietf-hpke-pq-05 A.6.1: the suite id is the published one.
    #[test]
    fn a61_suite_id() -> TestResult {
        assert_eq!(HPKE_SUITE_ID.as_slice(), hex_bytes("48504b45005100020002")?);
        Ok(())
    }

    /// A.6.1: `KeySchedule_base` over the published `shared_secret` and `info`
    /// gives the published `key` and `base_nonce`. HKDF-SHA256, AES-128 key
    /// lengths or a DHKEM `ExtractAndExpand` over the KEM secret would not.
    #[test]
    fn a61_key_schedule() -> TestResult {
        let shared = hex_array::<32>(a61::SHARED_SECRET)?;
        let info = hex_bytes(a61::INFO)?;
        let ks = key_schedule::<MlKem1024P384Suite>(HpkeMode::Base, &shared, &info)?;
        assert!(same(ks.key.as_ref(), &hex_bytes(a61::KEY)?), "key differs");
        assert!(
            same(ks.base_nonce.as_ref(), &hex_bytes(a61::BASE_NONCE)?),
            "base_nonce differs"
        );
        // The context and secret each have the HKDF-SHA384 length.
        assert_eq!(
            key_schedule_context::<MlKem1024P384Suite>(HpkeMode::Base, &info).len(),
            97
        );
        assert_eq!(key_schedule_secret::<MlKem1024P384Suite>(&shared).len(), 48);
        Ok(())
    }

    /// A.6.1 encryption 0: the seal from `ikmE` reproduces the published `enc`
    /// and ciphertext byte for byte.
    #[test]
    fn a61_seal_encryption_0() -> TestResult {
        let public = MlKem1024P384PublicKey::from_bytes(&hex_bytes(a61::PK_RM)?)?;
        let (enc, ct) = seal_with_randomness(
            &public,
            &Zeroizing::new(hex_array(a61::IKM_E)?),
            &hex_bytes(a61::INFO)?,
            &hex_bytes(a61::AAD_0)?,
            &hex_bytes(a61::PT_0)?,
        )?;
        assert_eq!(enc.as_bytes().as_slice(), hex_bytes(a61::ENC)?);
        assert_eq!(ct, hex_bytes(a61::CT_0)?);
        Ok(())
    }

    /// A.6.1 encryption 0: `open` with the recipient derived from `ikmR`
    /// recovers the published plaintext from the published `enc` and `ct`.
    #[test]
    fn a61_open_encryption_0() -> TestResult {
        let key = kem::derive_key_pair(&hex_bytes(a61::IKM_R)?)?;
        let pt = open(
            &key,
            &hex_bytes(a61::ENC)?,
            &hex_bytes(a61::INFO)?,
            &hex_bytes(a61::AAD_0)?,
            &hex_bytes(a61::CT_0)?,
        )?;
        assert_eq!(pt.as_slice(), hex_bytes(a61::PT_0)?);
        Ok(())
    }

    /// A fresh seal opens, a seal is `SEAL_OVERHEAD` bytes longer than its
    /// plaintext, and a change to `info`, `aad`, `ct` or the key fails the
    /// AEAD.
    #[test]
    fn seal_then_open_round_trips() -> TestResult {
        let key = MlKem1024P384PrivateKey::generate()?;
        let (enc, ct) = seal(&key.public_key(), b"info", b"aad", b"plaintext")?;
        assert_eq!(enc.as_bytes().len() + ct.len(), SEAL_OVERHEAD + 9);
        let pt = open(&key, enc.as_bytes(), b"info", b"aad", &ct)?;
        assert_eq!(pt.as_slice(), b"plaintext");
        let other = MlKem1024P384PrivateKey::generate()?;
        let mut tampered = ct.clone();
        *tampered.first_mut().ok_or("empty")? ^= 1;
        for (what, result) in [
            ("info", open(&key, enc.as_bytes(), b"other", b"aad", &ct)),
            ("aad", open(&key, enc.as_bytes(), b"info", b"other", &ct)),
            ("ct", open(&key, enc.as_bytes(), b"info", b"aad", &tampered)),
            ("key", open(&other, enc.as_bytes(), b"info", b"aad", &ct)),
        ] {
            assert!(matches!(result, Err(HpkeError::OpenFailed(_))), "{what}");
        }
        Ok(())
    }

    /// A host custody that decapsulates outside `scp-crypto` hands its shared
    /// secret over through `KemSharedSecret::from_bytes`, and the custody open
    /// path opens the A.6.1 encryption 0 with it; a different secret fails
    /// the AEAD.
    #[test]
    fn custody_open_with_host_shared_secret() -> TestResult {
        let shared = KemSharedSecret::from_bytes(Zeroizing::new(hex_array(a61::SHARED_SECRET)?));
        let pt = custody::open_with_shared_secret(
            &shared,
            &hex_bytes(a61::INFO)?,
            &hex_bytes(a61::AAD_0)?,
            &hex_bytes(a61::CT_0)?,
        )?;
        assert_eq!(pt.as_slice(), hex_bytes(a61::PT_0)?);
        let wrong = KemSharedSecret::from_bytes(Zeroizing::new([0x11; 32]));
        assert!(matches!(
            custody::open_with_shared_secret(
                &wrong,
                &hex_bytes(a61::INFO)?,
                &hex_bytes(a61::AAD_0)?,
                &hex_bytes(a61::CT_0)?,
            ),
            Err(HpkeError::OpenFailed(_))
        ));
        Ok(())
    }

    /// PQ-004 criterion 4: an `enc` of another length is refused with the KEM's
    /// length error, before the KEM or the AEAD runs.
    #[test]
    fn open_rejects_enc_length() -> TestResult {
        let key = recipient()?;
        let enc = hex_bytes(a61::ENC)?;
        for len in [ENC_LEN - 1, ENC_LEN + 1] {
            let mut resized = enc.clone();
            resized.resize(len, 0x00);
            let result = open(&key, &resized, b"", b"", &hex_bytes(a61::CT_0)?);
            assert!(
                matches!(result, Err(HpkeError::Kem(KemError::EncLength(l))) if l == len),
                "length {len}"
            );
        }
        Ok(())
    }

    /// PQ-004 criterion 4: an `enc` whose P-384 part is off the curve or not
    /// led by `0x04` is refused with the KEM's point error, not as an AEAD
    /// failure.
    #[test]
    fn open_rejects_enc_p384_part() -> TestResult {
        let key = recipient()?;
        let ct = hex_bytes(a61::CT_0)?;
        let mut off_curve = hex_bytes(a61::ENC)?;
        *off_curve.last_mut().ok_or("empty")? ^= 0x01;
        assert!(matches!(
            open(&key, &off_curve, b"", b"", &ct),
            Err(HpkeError::Kem(KemError::P384(P384Error::PointNotOnCurve)))
        ));
        let mut prefix = hex_bytes(a61::ENC)?;
        *prefix.get_mut(ENC_LEN - 97).ok_or("short")? = 0x02;
        assert!(matches!(
            open(&key, &prefix, b"", b"", &ct),
            Err(HpkeError::Kem(KemError::P384(
                P384Error::InvalidPointPrefix { .. }
            )))
        ));
        Ok(())
    }

    /// PQ-004 criterion 6: `accept_public_key` returns the key whose
    /// `wrapping_key_id` the log names.
    #[test]
    fn accept_public_key_accepts_its_own_id() -> TestResult {
        let bytes = hex_bytes(a61::PK_RM)?;
        let key = MlKem1024P384PublicKey::from_bytes(&bytes)?;
        assert_eq!(accept_public_key(&bytes, &wrapping_key_id(&key))?, key);
        Ok(())
    }

    /// PQ-004 criterion 6: a key whose `wrapping_key_id` differs from the one
    /// the log names is refused with the typed mismatch error.
    #[test]
    fn accept_public_key_rejects_mismatch() -> TestResult {
        let bytes = hex_bytes(a61::PK_RM)?;
        let other = MlKem1024P384PrivateKey::generate()?.public_key();
        assert!(matches!(
            accept_public_key(&bytes, &wrapping_key_id(&other)),
            Err(HpkeError::WrappingKeyIdMismatch)
        ));
        Ok(())
    }

    /// PQ-004 criterion 6: an invalid key is refused with its validation error
    /// even when the expected value is the digest of those very bytes, so the
    /// check validates before it compares.
    #[test]
    fn accept_public_key_validates_first() -> TestResult {
        let mut bytes = hex_bytes(a61::PK_RM)?;
        *bytes.last_mut().ok_or("empty")? ^= 0x01;
        let mut hasher = Sha256::new();
        hasher.update(WRAPPING_KEY_ID_SEPARATOR);
        hasher.update(KEM_ID.to_be_bytes());
        hasher.update(&bytes);
        let matching = WrappingKeyId::from_bytes(hasher.finalize().into());
        assert!(matches!(
            accept_public_key(&bytes, &matching),
            Err(HpkeError::Kem(KemError::P384(P384Error::PointNotOnCurve)))
        ));
        Ok(())
    }

    /// RFC 9180 §5.3: the sender's and the receiver's `Export` agree for one
    /// `enc`, `info` and exporter context; another exporter context, another
    /// `info` or another recipient gives another secret; a length past
    /// `255 · 48` is refused.
    /// A.6.1's five exports (`25-test-vectors.md` Vector 154): from the
    /// published `shared_secret`, and through the receiver's setup on the
    /// published `enc` under `skRm`. A swapped `exp`/`sec` label, another
    /// `Nh` or another key-schedule context gives other bytes.
    #[test]
    fn a61_exports() -> TestResult {
        const EXPORTS: [(&str, &str); 5] = [
            (
                "70736575646f72616e646f6d30",
                "29c8d4342d91ac6b7be5167cd58db0d6f0db21356c4dda73964e0d1bcca575fb",
            ),
            (
                "70736575646f72616e646f6d31",
                "8218e9f4d94056911a6e0b46446ea36b02f16ed7b8f2d7333a153dd7d914c422",
            ),
            (
                "70736575646f72616e646f6d32",
                "9470d784dddfa4c994942dbbc6466d7bf557253f1055018a7c0e7c11d1f91b19",
            ),
            (
                "70736575646f72616e646f6d33",
                "d3e89c0a3ae9836c5de623e4470de1cafab694f2fa17ebb144aa2f93d9ad7491",
            ),
            (
                "70736575646f72616e646f6d34",
                "1909e2bc8d6d98ca41f88f000c0cb0722160a4263cee5e1bd5817f276248db54",
            ),
        ];
        let info = hex_bytes(a61::INFO)?;
        let shared = KemSharedSecret::from_bytes(Zeroizing::new(hex_array(a61::SHARED_SECRET)?));
        let enc = hex_bytes(a61::ENC)?;
        let recipient = recipient()?;
        for (index, (context, value)) in EXPORTS.iter().enumerate() {
            let context = hex_bytes(context)?;
            let value = hex_bytes(value)?;
            let direct = export(&shared, &info, &context, 32)?;
            assert!(same(&direct, &value), "export {index} differs");
            let received = setup_receiver_and_export(&recipient, &enc, &info, &context, 32)?;
            assert!(same(&received, &value), "receiver export {index} differs");
        }
        Ok(())
    }

    #[test]
    fn sender_and_receiver_export_one_secret() -> TestResult {
        let recipient = recipient()?;
        let (enc, sent) = setup_sender_and_export(&recipient.public_key(), b"info", b"ctx", 32)?;
        assert_eq!(sent.len(), 32);
        let received = setup_receiver_and_export(&recipient, enc.as_bytes(), b"info", b"ctx", 32)?;
        assert!(same(&sent, &received), "the two exports differ");
        let other_context =
            setup_receiver_and_export(&recipient, enc.as_bytes(), b"info", b"other", 32)?;
        assert!(
            !same(&sent, &other_context),
            "the exporter context is not bound"
        );
        let other_info =
            setup_receiver_and_export(&recipient, enc.as_bytes(), b"other", b"ctx", 32)?;
        assert!(!same(&sent, &other_info), "info is not bound");
        let stranger = MlKem1024P384PrivateKey::from_seed(&Zeroizing::new([0x5c; 32]))?;
        let theirs = setup_receiver_and_export(&stranger, enc.as_bytes(), b"info", b"ctx", 32)?;
        assert!(
            !same(&sent, &theirs),
            "another recipient exports the secret"
        );
        assert!(matches!(
            setup_sender_and_export(&recipient.public_key(), b"info", b"ctx", 255 * 48 + 1),
            Err(HpkeError::SealFailed(_))
        ));
        assert!(
            setup_receiver_and_export(&recipient, &enc.as_bytes()[1..], b"info", b"ctx", 32)
                .is_err()
        );
        Ok(())
    }
}
