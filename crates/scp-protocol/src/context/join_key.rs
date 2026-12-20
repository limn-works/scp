//! The join-time key of a running context, its hash, the six seals under it,
//! and the head route it names.
//!
//! Source: `05-contexts.md` §5.16.7, "Join-time key". A running context draws
//! a random 32-byte `join_key` at founding, and no Commit rotates it. Its group
//! context commits `join_key_hash`, and members post sealed records at
//! `head_route`:
//!
//! ```text
//! join_key_hash = SHA-256("SCP-CONTEXT-JOIN-KEY-V1:" ‖ join_key)
//! head_route    = SHA-256("SCP-CONTEXT-HEADS-V1:" ‖ join_key ‖ genesis_hash)
//! k             = HKDF(salt = salt, ikm = join_key, info = label, 32)
//! sealed        = salt ‖ AES-256-GCM(k, nonce = 0^96, aad = genesis_hash, plaintext)
//! ```
//!
//! HKDF is RFC 5869 extract-then-expand over SHA-256, because §5.16 fixes
//! SHA-256 for every hash in the section. Every seal draws its own 32-byte
//! random salt, so every seal derives its own `k`, and the all-zero nonce is
//! never used twice under one key.

use std::fmt;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Length of a join-time key.
pub const JOIN_KEY_LEN: usize = 32;

/// Length of the random salt that begins every seal.
pub const SEAL_SALT_LEN: usize = 32;

/// Length of the AES-256-GCM tag that ends every seal.
const SEAL_TAG_LEN: usize = 16;

/// Bytes a seal adds to its plaintext: the salt and the AES-256-GCM tag.
/// `09-security-model.md` §9.18.11 counts these 48 bytes in the room
/// `MAX_RECORD_CHUNK_BYTES` leaves for a seal.
pub const SEAL_OVERHEAD: usize = SEAL_SALT_LEN + SEAL_TAG_LEN;

/// Domain separator of `join_key_hash`.
const JOIN_KEY_HASH_SEPARATOR: &[u8] = b"SCP-CONTEXT-JOIN-KEY-V1:";

/// Domain separator of `head_route`.
const HEAD_ROUTE_SEPARATOR: &[u8] = b"SCP-CONTEXT-HEADS-V1:";

/// A running context's join-time key.
///
/// The key bytes live in a [`Zeroizing`] buffer, so dropping a `JoinKey`
/// wipes them. The type is not `Clone`, its `Debug` prints no key byte, and no
/// method returns the key bytes.
pub struct JoinKey(Zeroizing<[u8; JOIN_KEY_LEN]>);

impl JoinKey {
    /// Draws a fresh join-time key from the operating system's random number
    /// generator, as a running context does at founding.
    ///
    /// # Errors
    ///
    /// [`JoinKeyError::Randomness`] when the operating system's generator
    /// fails.
    pub fn generate() -> Result<Self, JoinKeyError> {
        let mut bytes = Zeroizing::new([0u8; JOIN_KEY_LEN]);
        OsRng
            .try_fill_bytes(bytes.as_mut())
            .map_err(|_| JoinKeyError::Randomness)?;
        Ok(Self(bytes))
    }

    /// Wraps key bytes a test holds, such as spec 25's fixture join key.
    #[cfg(test)]
    pub(crate) const fn from_secret(bytes: Zeroizing<[u8; JOIN_KEY_LEN]>) -> Self {
        Self(bytes)
    }

    /// `join_key_hash = SHA-256("SCP-CONTEXT-JOIN-KEY-V1:" ‖ join_key)`, the
    /// value a context's group context commits.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(JOIN_KEY_HASH_SEPARATOR);
        hasher.update(self.0.as_ref());
        hasher.finalize().into()
    }
}

impl fmt::Debug for JoinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinKey(<redacted>)")
    }
}

/// `head_route = SHA-256("SCP-CONTEXT-HEADS-V1:" ‖ join_key ‖ genesis_hash)`,
/// the route at which members post and read sealed records.
#[must_use]
pub fn head_route(key: &JoinKey, genesis_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HEAD_ROUTE_SEPARATOR);
    hasher.update(key.0.as_ref());
    hasher.update(genesis_hash);
    hasher.finalize().into()
}

/// The record a seal under a join-time key carries. Each label is the HKDF
/// `info` of its seal, so a record sealed for one purpose never opens as
/// another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealLabel {
    /// A head record (§5.16.7, "Heads").
    Head,
    /// A divergence post (§5.16.7, "Divergence post").
    Divergence,
    /// A resubmission (§5.16.7, "Resubmission").
    Resubmit,
    /// A context misconduct attestation (`09-security-model.md` §9.9.3 step 1).
    Evidence,
    /// A founding confirmation (§5.16.7, "Founding confirmation").
    Founding,
    /// A close notice (§5.16.7, "Close notice").
    Close,
}

impl SealLabel {
    /// Every label, in the order §5.16.7 lists them.
    pub const ALL: [Self; 6] = [
        Self::Head,
        Self::Divergence,
        Self::Resubmit,
        Self::Evidence,
        Self::Founding,
        Self::Close,
    ];

    /// The label bytes §5.16.7 fixes; none ends in a colon.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Head => b"SCP-CONTEXT-HEAD-SEAL-V1",
            Self::Divergence => b"SCP-CONTEXT-DIVERGENCE-SEAL-V1",
            Self::Resubmit => b"SCP-CONTEXT-RESUBMIT-SEAL-V1",
            Self::Evidence => b"SCP-CONTEXT-EVIDENCE-SEAL-V1",
            Self::Founding => b"SCP-CONTEXT-FOUNDING-SEAL-V1",
            Self::Close => b"SCP-CONTEXT-CLOSE-SEAL-V1",
        }
    }
}

/// Why a join-time key operation failed.
///
/// No variant carries key material or plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JoinKeyError {
    /// The operating system's random number generator failed.
    #[error("the operating system's random number generator failed")]
    Randomness,
    /// HKDF refused the output length; 32 bytes never trigger this.
    #[error("HKDF refused the seal key length")]
    Derive,
    /// AES-256-GCM refused to encrypt the plaintext.
    #[error("AES-256-GCM refused to encrypt the plaintext")]
    Encrypt,
    /// The sealed bytes are shorter than a salt and a tag.
    #[error("sealed record is {0} bytes, shorter than the 48-byte salt and tag")]
    SealTooShort(usize),
    /// The AES-256-GCM tag did not verify: another key, another label,
    /// another genesis hash, or altered bytes.
    #[error("sealed record does not open under this key, label and genesis hash")]
    Open,
}

/// Seals `plaintext` under `key` with `label`, binding `genesis_hash` as the
/// AEAD additional data, with a fresh 32-byte salt.
///
/// # Errors
///
/// [`JoinKeyError::Randomness`] when the salt cannot be drawn, and
/// [`JoinKeyError::Encrypt`] when AES-256-GCM refuses the plaintext.
pub fn seal(
    key: &JoinKey,
    label: SealLabel,
    genesis_hash: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, JoinKeyError> {
    let mut salt = [0u8; SEAL_SALT_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| JoinKeyError::Randomness)?;
    seal_with_salt(key, label, genesis_hash, &salt, plaintext)
}

/// The seal under a given salt. [`seal`] calls it with a fresh random salt.
fn seal_with_salt(
    key: &JoinKey,
    label: SealLabel,
    genesis_hash: &[u8; 32],
    salt: &[u8; SEAL_SALT_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, JoinKeyError> {
    let cipher = seal_cipher(key, label, salt)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: plaintext,
                aad: genesis_hash,
            },
        )
        .map_err(|_| JoinKeyError::Encrypt)?;
    let mut sealed = Vec::with_capacity(SEAL_SALT_LEN + ciphertext.len());
    sealed.extend_from_slice(salt);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// The seal of one record kind under a join-time key.
///
/// It holds the key, the record's label and its context's genesis hash. The
/// record carrier
/// (`context::record_carrier`) seals and opens every blob of a record under
/// one such value.
#[derive(Debug, Clone, Copy)]
pub struct JoinKeySeal<'a> {
    /// The context's join-time key.
    pub key: &'a JoinKey,
    /// The label of the record kind.
    pub label: SealLabel,
    /// The context's genesis hash, bound as the AEAD additional data.
    pub genesis_hash: [u8; 32],
}

/// Opens a record [`seal`] produced under the same key, label and genesis
/// hash.
///
/// # Errors
///
/// [`JoinKeyError::SealTooShort`] when `sealed` holds fewer than 48 bytes, and
/// [`JoinKeyError::Open`] when the AES-256-GCM tag does not verify.
pub fn open(
    key: &JoinKey,
    label: SealLabel,
    genesis_hash: &[u8; 32],
    sealed: &[u8],
) -> Result<Vec<u8>, JoinKeyError> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(JoinKeyError::SealTooShort(sealed.len()));
    }
    let (salt, ciphertext) = sealed.split_at(SEAL_SALT_LEN);
    let mut salt_bytes = [0u8; SEAL_SALT_LEN];
    salt_bytes.copy_from_slice(salt);
    let cipher = seal_cipher(key, label, &salt_bytes)?;
    cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: ciphertext,
                aad: genesis_hash,
            },
        )
        .map_err(|_| JoinKeyError::Open)
}

/// `k = HKDF(salt, ikm = join_key, info = label, 32)`. The derived key lives
/// in a `Zeroizing` buffer until the cipher holds it.
fn seal_key(
    key: &JoinKey,
    label: SealLabel,
    salt: &[u8; SEAL_SALT_LEN],
) -> Result<Zeroizing<[u8; 32]>, JoinKeyError> {
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), key.0.as_ref())
        .expand(label.as_bytes(), k.as_mut())
        .map_err(|_| JoinKeyError::Derive)?;
    Ok(k)
}

fn seal_cipher(
    key: &JoinKey,
    label: SealLabel,
    salt: &[u8; SEAL_SALT_LEN],
) -> Result<Aes256Gcm, JoinKeyError> {
    let k = seal_key(key, label, salt)?;
    Aes256Gcm::new_from_slice(k.as_ref()).map_err(|_| JoinKeyError::Derive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_kel::TestResult;

    /// Spec 25 §25.37's fixture "join key": SHA-256("SCP test vector join key").
    fn fixture_key() -> JoinKey {
        JoinKey::from_secret(Zeroizing::new(
            Sha256::digest(b"SCP test vector join key").into(),
        ))
    }

    fn fixture(label: &str) -> [u8; 32] {
        Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
    }

    /// Spec 25 Vector 112: the CLOSE seal key under the fixture join key and
    /// the fixture "close notice seal salt".
    #[test]
    fn close_seal_key_matches_vector_112() -> TestResult {
        let k = seal_key(
            &fixture_key(),
            SealLabel::Close,
            &fixture("close notice seal salt"),
        )?;
        assert_eq!(
            hex::encode(k.as_ref()),
            "c9647da5d8394e33a8a24f86346978596cba87393925ae47f11b14fb3c9eb195"
        );
        Ok(())
    }

    #[test]
    fn open_rejects_wrong_label() -> TestResult {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        let sealed = seal(&key, SealLabel::Head, &genesis_hash, b"head record")?;
        assert_eq!(
            open(&key, SealLabel::Head, &genesis_hash, &sealed)?,
            b"head record"
        );
        for other in SealLabel::ALL.into_iter().filter(|l| *l != SealLabel::Head) {
            assert_eq!(
                open(&key, other, &genesis_hash, &sealed),
                Err(JoinKeyError::Open)
            );
        }
        Ok(())
    }

    #[test]
    fn open_rejects_wrong_genesis_hash() -> TestResult {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        let sealed = seal(&key, SealLabel::Founding, &genesis_hash, b"confirmation")?;
        let mut other = genesis_hash;
        other[31] ^= 0x01;
        assert_eq!(
            open(&key, SealLabel::Founding, &other, &sealed),
            Err(JoinKeyError::Open)
        );
        assert_eq!(
            open(&key, SealLabel::Founding, &genesis_hash, &sealed)?,
            b"confirmation"
        );
        Ok(())
    }

    #[test]
    fn open_rejects_another_join_key() -> TestResult {
        let genesis_hash = fixture("open rejects genesis");
        let sealed = seal(&fixture_key(), SealLabel::Close, &genesis_hash, b"notice")?;
        let other = JoinKey::from_secret(Zeroizing::new(fixture("another join key")));
        assert_eq!(
            open(&other, SealLabel::Close, &genesis_hash, &sealed),
            Err(JoinKeyError::Open)
        );
        Ok(())
    }

    #[test]
    fn open_rejects_a_seal_shorter_than_salt_and_tag() {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        assert_eq!(
            open(&key, SealLabel::Head, &genesis_hash, &[0u8; 47]),
            Err(JoinKeyError::SealTooShort(47))
        );
    }

    /// RCTX-014 criterion 6: two seals of one plaintext under the RESUBMIT
    /// label draw different salts, and both open.
    /// Every label draws a fresh 32-byte salt for each seal, so two seals of
    /// one record under one label differ in salt and both open.
    #[test]
    fn every_label_seals_under_a_fresh_salt() -> TestResult {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        let record = b"sealed record";
        for label in SealLabel::ALL {
            let first = seal(&key, label, &genesis_hash, record)?;
            let second = seal(&key, label, &genesis_hash, record)?;
            assert_ne!(first[..SEAL_SALT_LEN], second[..SEAL_SALT_LEN], "{label:?}");
            assert_eq!(
                open(&key, label, &genesis_hash, &first)?,
                record,
                "{label:?}"
            );
            assert_eq!(
                open(&key, label, &genesis_hash, &second)?,
                record,
                "{label:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn resubmission_seal_salt_unique() -> TestResult {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        let record = b"resubmission record";
        let first = seal(&key, SealLabel::Resubmit, &genesis_hash, record)?;
        let second = seal(&key, SealLabel::Resubmit, &genesis_hash, record)?;
        assert_eq!(first.len(), SEAL_OVERHEAD + record.len());
        assert_ne!(first[..SEAL_SALT_LEN], second[..SEAL_SALT_LEN]);
        assert_eq!(
            open(&key, SealLabel::Resubmit, &genesis_hash, &first)?,
            record
        );
        assert_eq!(
            open(&key, SealLabel::Resubmit, &genesis_hash, &second)?,
            record
        );
        Ok(())
    }

    #[test]
    fn join_key_debug_prints_no_key_byte() {
        let key = JoinKey::from_secret(Zeroizing::new([0xab; JOIN_KEY_LEN]));
        let printed = format!("{key:?}");
        assert_eq!(printed, "JoinKey(<redacted>)");
    }
}
