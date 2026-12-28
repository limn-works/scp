//! The join-time key of a running context, its hash, the seals under it
//! (eight head-route labels and two chunk labels), and the head route it
//! names.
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
//! A running context grants the key to each joiner as `join_key_seal =
//! enc (1,665) ‖ ct (48)`, 1,713 bytes, the single-shot RFC 9180 HPKE Base output to the
//! `0xFF01` key of the leaf the Add at `p_add` places for that joiner, under
//! `09-security-model.md` §9.5's suite, with
//! `info = "SCP-CONTEXT-JOIN-KEY-GRANT-V1:" ‖ genesis_hash ‖ BE64(p_add) ‖ joiner`
//! and an empty `aad`. Base mode authenticates no sender; the joiner's
//! §5.16.6 check 8 compares the opened key's hash with `join_key_hash`.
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
use scp_did::Identifier;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use scp_crypto::mlkem1024p384::{
    KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PrivateKey, MlKem1024P384PublicKey,
};

use crate::crypto::hpke::HpkeError;
use crate::crypto::hpke::mlkem1024p384::{self as hpke_kem, custody};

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

/// Domain separator of the join-key grant's HPKE `info`.
const GRANT_INFO_SEPARATOR: &[u8] = b"SCP-CONTEXT-JOIN-KEY-GRANT-V1:";

/// Length of the grant's HPKE `info`: separator (30), `genesis_hash` (32),
/// `BE64(p_add)` (8), `joiner` (32).
const GRANT_INFO_LEN: usize = 102;

/// Length of `join_key_seal`, 1,713 bytes: `enc` (1,665) and `ct` (the
/// 32-byte key and the 16-byte tag), `05-contexts.md` §5.16.7 "Join-time
/// key".
pub const JOIN_KEY_GRANT_LEN: usize = hpke_kem::ENC_LEN + JOIN_KEY_LEN + hpke_kem::TAG_LEN;

/// Domain separator of `head_route`.
const HEAD_ROUTE_SEPARATOR: &[u8] = b"SCP-CONTEXT-HEADS-V1:";

/// A running context's join-time key.
///
/// The key bytes live in a [`Zeroizing`] buffer, so dropping a `JoinKey`
/// wipes them. The type is not `Clone`, its `Debug` prints no key byte, and
/// one method, [`JoinKey::to_stored_bytes`], returns the key bytes, in a
/// wiping buffer, for the holder's encrypted store; [`JoinKey::restore`]
/// rebuilds the key from them (`05-contexts.md` §5.16.7, "What it keeps").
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

    /// Rebuilds a kept join-time key from its bytes, only when their
    /// `join_key_hash` equals `join_key_hash`, compared in constant time.
    ///
    /// # Errors
    ///
    /// [`JoinKeyError::KeyHashMismatch`] when the bytes hash to another
    /// `join_key_hash`; the bytes are wiped.
    pub fn restore(
        bytes: Zeroizing<[u8; JOIN_KEY_LEN]>,
        join_key_hash: &[u8; 32],
    ) -> Result<Self, JoinKeyError> {
        let key = Self(bytes);
        if bool::from(key.hash().ct_eq(join_key_hash)) {
            Ok(key)
        } else {
            Err(JoinKeyError::KeyHashMismatch)
        }
    }

    /// The key bytes in a wiping buffer, for the holder to keep in its
    /// encrypted store and pass back to [`JoinKey::restore`] after a restart.
    #[must_use]
    pub fn to_stored_bytes(&self) -> Zeroizing<[u8; JOIN_KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; JOIN_KEY_LEN]);
        out.copy_from_slice(self.0.as_ref());
        out
    }

    /// Wraps key bytes this crate holds: a test's fixture key.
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

    /// `head_route = SHA-256("SCP-CONTEXT-HEADS-V1:" ‖ join_key ‖ genesis_hash)`,
    /// the route at which members post and read sealed records.
    #[must_use]
    pub fn head_route(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HEAD_ROUTE_SEPARATOR);
        hasher.update(self.0.as_ref());
        hasher.update(genesis_hash);
        hasher.finalize().into()
    }
}

impl fmt::Debug for JoinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinKey(<redacted>)")
    }
}

/// The record a seal under a join-time key carries. Each label is the HKDF
/// `info` of its seal, so a record sealed for one purpose never opens as
/// another.
///
/// Crate-private, because no public operation takes a label: each record
/// kind's posting entry fixes its label, so no caller pairs a record with
/// another kind's label. A caller outside the crate cannot name it:
///
/// ```compile_fail,E0603
/// use scp_protocol::context::join_key::SealLabel;
/// ```
///
/// ```
/// use scp_protocol::context::join_key::JoinKey;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SealLabel {
    /// A head record (§5.16.7, "Heads").
    Head,
    /// A divergence post (§5.16.7, "Divergence post").
    Divergence,
    /// A resubmission (§5.16.7, "Resubmission").
    Resubmit,
    /// Evidence (`09-security-model.md` §9.9.3 step 1), or the first blob of
    /// evidence larger than one blob.
    Evidence,
    /// A context misconduct attestation (`07-trust-validation-and-capabilities.md`
    /// §7.4.2).
    Misconduct,
    /// A chunk of founding evidence larger than one blob (§5.16.7, "Records
    /// larger than one blob"), so a chunk opens under no head-route label.
    EvidenceChunk,
    /// A founding confirmation (§5.16.7, "Founding confirmation").
    Founding,
    /// A close notice (§5.16.7, "Close notice"), or the first blob of one
    /// larger than one blob.
    Close,
    /// A chunk of a close notice larger than one blob (§5.16.7, "Records
    /// larger than one blob"), so a chunk opens under no head-route label.
    CloseChunk,
    /// An operator's head re-attestation signature (§5.16.5, "Head
    /// re-attestation").
    Reattest,
}

/// The eight head-route labels, in the order §5.16.7 "Join-time key" lists
/// them. The two chunk labels are not among them, because a chunk travels
/// at a chunk route.
pub(crate) const HEAD_ROUTE_LABELS: [SealLabel; 8] = [
    SealLabel::Head,
    SealLabel::Divergence,
    SealLabel::Resubmit,
    SealLabel::Evidence,
    SealLabel::Misconduct,
    SealLabel::Founding,
    SealLabel::Close,
    SealLabel::Reattest,
];

impl SealLabel {
    /// The label bytes §5.16.7 fixes; none ends in a colon.
    #[must_use]
    pub(crate) const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Head => b"SCP-CONTEXT-HEAD-SEAL-V1",
            Self::Divergence => b"SCP-CONTEXT-DIVERGENCE-SEAL-V1",
            Self::Resubmit => b"SCP-CONTEXT-RESUBMIT-SEAL-V1",
            Self::Evidence => b"SCP-CONTEXT-EVIDENCE-SEAL-V1",
            Self::Misconduct => b"SCP-CONTEXT-MISCONDUCT-SEAL-V1",
            Self::EvidenceChunk => b"SCP-CONTEXT-EVIDENCE-CHUNK-SEAL-V1",
            Self::Founding => b"SCP-CONTEXT-FOUNDING-SEAL-V1",
            Self::Close => b"SCP-CONTEXT-CLOSE-SEAL-V1",
            Self::CloseChunk => b"SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1",
            Self::Reattest => b"SCP-CONTEXT-REATTEST-SEAL-V1",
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
    /// HPKE refused to seal the grant.
    #[error("HPKE refused to seal the join-key grant")]
    GrantSeal,
    /// A `join_key_seal` of a length other than 1,713 bytes.
    #[error("join-key grant is {0} bytes, not 1,713")]
    GrantLength(usize),
    /// The grant's `enc` fails §9.5 validation: its last 97 bytes are no
    /// valid P-384 point.
    #[error("join-key grant enc is not a valid MLKEM1024-P384 enc")]
    GrantKey,
    /// The grant did not open: another recipient, `genesis_hash`, `p_add`
    /// or `joiner`, or altered bytes.
    #[error("join-key grant does not open for this joiner, context and position")]
    GrantOpen,
    /// The key's hash differs from the `join_key_hash` it was given: a grant
    /// that opened to another key (§5.16.6 check 8), or stored bytes of
    /// another key.
    #[error("join-time key's hash is not join_key_hash")]
    KeyHashMismatch,
}

/// What a join-key grant binds: the context, the Add that placed the joiner,
/// and the joiner (`05-contexts.md` §5.16.6, "Join-time key").
///
/// `joiner` is an [`Identifier`], so it cannot take `genesis_hash`'s place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::join_key::JoinKeyGrantInfo;
/// fn swapped(genesis_hash: [u8; 32], joiner: [u8; 32]) -> JoinKeyGrantInfo {
///     JoinKeyGrantInfo { genesis_hash: joiner, p_add: 3, joiner: genesis_hash }
/// }
/// ```
///
/// ```
/// use scp_did::Identifier;
/// use scp_protocol::context::join_key::JoinKeyGrantInfo;
/// fn info(genesis_hash: [u8; 32], joiner: Identifier) -> JoinKeyGrantInfo {
///     JoinKeyGrantInfo { genesis_hash, p_add: 3, joiner }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinKeyGrantInfo {
    /// The context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The chain position of the Add that placed the joiner's leaf.
    pub p_add: u64,
    /// The joiner's identifier.
    pub joiner: Identifier,
}

impl JoinKeyGrantInfo {
    /// `info = "SCP-CONTEXT-JOIN-KEY-GRANT-V1:" ‖ genesis_hash ‖ BE64(p_add) ‖ joiner`.
    const fn hpke_info(&self) -> [u8; GRANT_INFO_LEN] {
        let mut info = [0u8; GRANT_INFO_LEN];
        let (separator, rest) = info.split_at_mut(GRANT_INFO_SEPARATOR.len());
        separator.copy_from_slice(GRANT_INFO_SEPARATOR);
        let (hash, rest) = rest.split_at_mut(32);
        hash.copy_from_slice(&self.genesis_hash);
        let (position, identifier) = rest.split_at_mut(8);
        position.copy_from_slice(&self.p_add.to_be_bytes());
        identifier.copy_from_slice(self.joiner.as_bytes());
        info
    }
}

/// Seals `key` to a joiner as `join_key_seal = enc (1,665) ‖ ct (48)`.
///
/// The seal is HPKE Base under MLKEM1024-P384 (`09-security-model.md` §9.5)
/// to `recipient`, the `0xFF01` key of the leaf the Add at `p_add` places for
/// `joiner`, with an empty `aad`.
///
/// # Errors
///
/// [`JoinKeyError::GrantSeal`] when HPKE refuses to seal.
pub fn seal_join_key_grant(
    recipient: &MlKem1024P384PublicKey,
    info: &JoinKeyGrantInfo,
    key: &JoinKey,
) -> Result<[u8; JOIN_KEY_GRANT_LEN], JoinKeyError> {
    seal_grant_with(recipient, info, key, hpke_kem::seal)
}

/// The grant under a given HPKE seal: [`hpke_kem::seal`] in production, a
/// fixed-randomness seal in the vector test.
fn seal_grant_with(
    recipient: &MlKem1024P384PublicKey,
    info: &JoinKeyGrantInfo,
    key: &JoinKey,
    hpke_seal: impl FnOnce(
        &MlKem1024P384PublicKey,
        &[u8],
        &[u8],
        &[u8],
    ) -> Result<(MlKem1024P384Enc, Vec<u8>), HpkeError>,
) -> Result<[u8; JOIN_KEY_GRANT_LEN], JoinKeyError> {
    let info = info.hpke_info();
    let (enc, ct) =
        hpke_seal(recipient, &info, b"", key.0.as_ref()).map_err(|_| JoinKeyError::GrantSeal)?;
    let mut grant = [0u8; JOIN_KEY_GRANT_LEN];
    let (enc_out, ct_out) = grant.split_at_mut(hpke_kem::ENC_LEN);
    enc_out.copy_from_slice(enc.as_bytes());
    if ct.len() != ct_out.len() {
        return Err(JoinKeyError::GrantSeal);
    }
    ct_out.copy_from_slice(&ct);
    Ok(grant)
}

/// The private half of the joiner's `0xFF01` key that opens a grant.
#[derive(Clone, Copy)]
pub enum GrantRecipient<'a> {
    /// A software-held MLKEM1024-P384 private key.
    Software(&'a MlKem1024P384PrivateKey),
    /// A key inside a `KeyCustody` boundary: the shared secret
    /// `KeyCustody::decapsulate` returned for the `enc` that
    /// [`join_key_grant_enc`] checked (ADR-073 decision 7).
    Custody(&'a KemSharedSecret),
}

impl fmt::Debug for GrantRecipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Software(_) => f.write_str("GrantRecipient::Software(<redacted>)"),
            Self::Custody(_) => f.write_str("GrantRecipient::Custody(<redacted>)"),
        }
    }
}

/// Checks a grant's length (1,713 bytes) and validates its `enc`.
///
/// The `enc` is 1,665 bytes whose last 97 are a P-384 point
/// (`09-security-model.md` §9.5); a custody holder checks it so before it
/// calls `decapsulate` on it.
///
/// # Errors
///
/// [`JoinKeyError::GrantLength`] for a grant of another length, and
/// [`JoinKeyError::GrantKey`] when `enc` fails validation.
pub fn join_key_grant_enc(grant: &[u8]) -> Result<MlKem1024P384Enc, JoinKeyError> {
    if grant.len() != JOIN_KEY_GRANT_LEN {
        return Err(JoinKeyError::GrantLength(grant.len()));
    }
    MlKem1024P384Enc::from_bytes(&grant[..hpke_kem::ENC_LEN]).map_err(|_| JoinKeyError::GrantKey)
}

/// Opens a joiner's `join_key_seal` and runs §5.16.6 check 8: the opened
/// key's `join_key_hash` must equal the one the joiner's group context
/// commits.
///
/// # Errors
///
/// [`JoinKeyError::GrantLength`] for a seal of another length,
/// [`JoinKeyError::GrantKey`] for an invalid `enc`,
/// [`JoinKeyError::GrantOpen`] for a seal that does not open under this
/// recipient and `info`, and
/// [`JoinKeyError::KeyHashMismatch`] for a key that fails check 8.
pub fn open_join_key_grant(
    grant: &[u8],
    recipient: GrantRecipient<'_>,
    info: &JoinKeyGrantInfo,
    join_key_hash: &[u8; 32],
) -> Result<JoinKey, JoinKeyError> {
    let enc = join_key_grant_enc(grant)?;
    let ct = &grant[hpke_kem::ENC_LEN..];
    let info = info.hpke_info();
    let decapsulated;
    let shared = match recipient {
        GrantRecipient::Software(key) => {
            decapsulated = scp_crypto::mlkem1024p384::decapsulate(key, &enc);
            &decapsulated
        }
        GrantRecipient::Custody(shared) => shared,
    };
    let opened = custody::open_with_shared_secret(shared, &info, b"", ct)
        .map_err(|_| JoinKeyError::GrantOpen)?;
    let mut bytes = Zeroizing::new([0u8; JOIN_KEY_LEN]);
    if opened.len() != JOIN_KEY_LEN {
        return Err(JoinKeyError::GrantOpen);
    }
    bytes.copy_from_slice(&opened);
    JoinKey::restore(bytes, join_key_hash)
}

/// A context's join-time key with its genesis hash: every input of a seal
/// under the key except the label, which each record kind's seal fixes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JoinKeySeal<'a> {
    key: &'a JoinKey,
    genesis_hash: [u8; 32],
}

impl<'a> JoinKeySeal<'a> {
    /// The seal of `key` for the context whose genesis hash is
    /// `genesis_hash`, which every seal binds as the AEAD additional data.
    pub(crate) const fn new(key: &'a JoinKey, genesis_hash: [u8; 32]) -> Self {
        Self { key, genesis_hash }
    }

    /// The genesis hash every seal binds.
    pub(crate) const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// Seals `plaintext` under `label` with a fresh 32-byte salt.
    ///
    /// # Errors
    ///
    /// [`JoinKeyError::Randomness`] when the salt cannot be drawn, and
    /// [`JoinKeyError::Encrypt`] when AES-256-GCM refuses the plaintext.
    pub(crate) fn seal(&self, label: SealLabel, plaintext: &[u8]) -> Result<Vec<u8>, JoinKeyError> {
        let mut salt = [0u8; SEAL_SALT_LEN];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| JoinKeyError::Randomness)?;
        self.seal_with_salt(label, &salt, plaintext)
    }

    /// [`Self::seal`] under a caller-fixed salt, so a known-answer test
    /// reproduces spec 25's sealed bytes. Compiled only under `cfg(test)`, so
    /// no production path seals twice under one salt.
    #[cfg(test)]
    pub(crate) fn seal_with_fixed_salt(
        &self,
        label: SealLabel,
        salt: &[u8; SEAL_SALT_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JoinKeyError> {
        self.seal_with_salt(label, salt, plaintext)
    }

    /// The seal under a given salt.
    fn seal_with_salt(
        &self,
        label: SealLabel,
        salt: &[u8; SEAL_SALT_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JoinKeyError> {
        let ciphertext = seal_cipher(self.key, label, salt)?
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: plaintext,
                    aad: &self.genesis_hash,
                },
            )
            .map_err(|_| JoinKeyError::Encrypt)?;
        let mut sealed = Vec::with_capacity(SEAL_SALT_LEN + ciphertext.len());
        sealed.extend_from_slice(salt);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// Opens a value [`Self::seal`] produced under the same key, label and
    /// genesis hash.
    ///
    /// # Errors
    ///
    /// [`JoinKeyError::SealTooShort`] when `sealed` holds fewer than 48
    /// bytes, and [`JoinKeyError::Open`] when the AES-256-GCM tag does not
    /// verify.
    pub(crate) fn open(&self, label: SealLabel, sealed: &[u8]) -> Result<Vec<u8>, JoinKeyError> {
        let Some((salt, ciphertext)) = sealed
            .split_first_chunk::<SEAL_SALT_LEN>()
            .filter(|(_, rest)| rest.len() >= SEAL_TAG_LEN)
        else {
            return Err(JoinKeyError::SealTooShort(sealed.len()));
        };
        seal_cipher(self.key, label, salt)?
            .decrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: ciphertext,
                    aad: &self.genesis_hash,
                },
            )
            .map_err(|_| JoinKeyError::Open)
    }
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
    Ok(Aes256Gcm::new(k.as_ref().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::test_fixtures::{fixture, fixture_key, vector_101_genesis_hash};
    use crate::test_kel::TestResult;

    /// The eight head-route labels in the order spec 25 Vector 119 seals
    /// them: the six it first held, then REATTEST and MISCONDUCT.
    const LABELS: [SealLabel; 8] = [
        SealLabel::Head,
        SealLabel::Divergence,
        SealLabel::Resubmit,
        SealLabel::Evidence,
        SealLabel::Founding,
        SealLabel::Close,
        SealLabel::Reattest,
        SealLabel::Misconduct,
    ];

    /// Vector 119's labels are the head-route labels: every one of them,
    /// and neither chunk label.
    #[test]
    fn vector_119_labels_are_the_head_route_labels() {
        assert!(LABELS.iter().all(|label| HEAD_ROUTE_LABELS.contains(label)));
        assert!(HEAD_ROUTE_LABELS.iter().all(|label| LABELS.contains(label)));
        assert!(!HEAD_ROUTE_LABELS.contains(&SealLabel::EvidenceChunk));
        assert!(!HEAD_ROUTE_LABELS.contains(&SealLabel::CloseChunk));
        let mut bytes: Vec<&[u8]> = HEAD_ROUTE_LABELS.iter().map(|l| l.as_bytes()).collect();
        bytes.extend([
            SealLabel::EvidenceChunk.as_bytes(),
            SealLabel::CloseChunk.as_bytes(),
        ]);
        bytes.sort_unstable();
        bytes.dedup();
        assert_eq!(bytes.len(), 10, "two labels share their bytes");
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

    /// Spec 25 Vector 112's CLOSE-CHUNK seal key: the label a close notice
    /// past one blob seals each chunk under, `SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1`.
    #[test]
    fn close_chunk_seal_key_matches_vector_112() -> TestResult {
        let k = seal_key(
            &fixture_key(),
            SealLabel::CloseChunk,
            &fixture("close notice chunk seal salt"),
        )?;
        assert_eq!(
            hex::encode(k.as_ref()),
            "a5b4383147abe0ba3379d0239028edb734f1627bb5359039d7074b780d7501e2"
        );
        Ok(())
    }

    #[test]
    fn open_rejects_wrong_label() -> TestResult {
        let key = fixture_key();
        let seal = JoinKeySeal::new(&key, fixture("open rejects genesis"));
        let sealed = seal.seal(SealLabel::Head, b"head record")?;
        assert_eq!(seal.open(SealLabel::Head, &sealed)?, b"head record");
        for other in LABELS.into_iter().filter(|l| *l != SealLabel::Head) {
            assert_eq!(seal.open(other, &sealed), Err(JoinKeyError::Open));
        }
        Ok(())
    }

    #[test]
    fn open_rejects_wrong_genesis_hash() -> TestResult {
        let key = fixture_key();
        let genesis_hash = fixture("open rejects genesis");
        let seal = JoinKeySeal::new(&key, genesis_hash);
        let sealed = seal.seal(SealLabel::Founding, b"confirmation")?;
        let mut other = genesis_hash;
        other[31] ^= 0x01;
        assert_eq!(
            JoinKeySeal::new(&key, other).open(SealLabel::Founding, &sealed),
            Err(JoinKeyError::Open)
        );
        assert_eq!(seal.open(SealLabel::Founding, &sealed)?, b"confirmation");
        Ok(())
    }

    #[test]
    fn open_rejects_another_join_key() -> TestResult {
        let genesis_hash = fixture("open rejects genesis");
        let key = fixture_key();
        let sealed = JoinKeySeal::new(&key, genesis_hash).seal(SealLabel::Close, b"notice")?;
        let other = JoinKey::from_secret(Zeroizing::new(fixture("another join key")));
        assert_eq!(
            JoinKeySeal::new(&other, genesis_hash).open(SealLabel::Close, &sealed),
            Err(JoinKeyError::Open)
        );
        Ok(())
    }

    #[test]
    fn open_rejects_a_seal_shorter_than_salt_and_tag() {
        let key = fixture_key();
        let seal = JoinKeySeal::new(&key, fixture("open rejects genesis"));
        assert_eq!(
            seal.open(SealLabel::Head, &[0u8; 47]),
            Err(JoinKeyError::SealTooShort(47))
        );
        // 48 bytes hold a salt and a tag, so the open reaches the tag check.
        assert_eq!(
            seal.open(SealLabel::Head, &[0u8; 48]),
            Err(JoinKeyError::Open)
        );
    }

    /// RCTX-014 criterion 6: two seals of one plaintext under the RESUBMIT
    /// label draw different salts, and both open.
    #[test]
    fn resubmission_seal_salt_unique() -> TestResult {
        let key = fixture_key();
        let seal = JoinKeySeal::new(&key, fixture("open rejects genesis"));
        let record = b"resubmission record";
        let first = seal.seal(SealLabel::Resubmit, record)?;
        let second = seal.seal(SealLabel::Resubmit, record)?;
        assert_eq!(first.len(), SEAL_OVERHEAD + record.len());
        assert_ne!(first[..SEAL_SALT_LEN], second[..SEAL_SALT_LEN]);
        assert_eq!(seal.open(SealLabel::Resubmit, &first)?, record);
        assert_eq!(seal.open(SealLabel::Resubmit, &second)?, record);
        Ok(())
    }

    struct Joiner {
        secret: MlKem1024P384PrivateKey,
        point: MlKem1024P384PublicKey,
    }

    /// The joiner's `0xFF01` key: the MLKEM1024-P384 key whose 32-byte seed
    /// is the fixture "joiner wrap key" (Vector 119).
    fn joiner_key() -> TestResult<Joiner> {
        let secret =
            MlKem1024P384PrivateKey::from_seed(&Zeroizing::new(fixture("joiner wrap key")))?;
        let point = secret.public_key();
        Ok(Joiner { secret, point })
    }

    const P_ADD: u64 = 3;

    fn grant_inputs() -> JoinKeyGrantInfo {
        JoinKeyGrantInfo {
            genesis_hash: fixture("grant genesis"),
            p_add: P_ADD,
            joiner: Identifier::from_bytes(fixture("grant joiner")),
        }
    }

    /// PQ-007 criterion 5: a `join_key_seal` is 1,713 bytes (§5.16.7).
    #[test]
    fn grant_is_1713_bytes() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        assert_eq!(grant.len(), 1713);
        assert_eq!(JOIN_KEY_GRANT_LEN, 1713);
        let opened = open_join_key_grant(
            &grant,
            GrantRecipient::Software(&joiner.secret),
            &info,
            &key.hash(),
        )?;
        assert_eq!(*opened.0, *key.0);
        Ok(())
    }

    /// PQ-007 criterion 4: the grant seals to a generated MLKEM1024-P384 key
    /// and opens through the shared secret a custody's `decapsulate` returns.
    #[test]
    fn join_key_hpke_round_trips_mlkem1024p384() -> TestResult {
        let joiner = MlKem1024P384PrivateKey::generate()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.public_key(), &info, &key)?;
        let enc = join_key_grant_enc(&grant)?;
        let shared = scp_crypto::mlkem1024p384::decapsulate(&joiner, &enc);
        let opened =
            open_join_key_grant(&grant, GrantRecipient::Custody(&shared), &info, &key.hash())?;
        assert_eq!(*opened.0, *key.0);
        Ok(())
    }

    /// PQ-007 criterion 3: the grant is `enc` (1,665) ‖ `ct` (48), so 1,712
    /// and 1,714 bytes put `enc` at 1,664 and 1,666 bytes and are refused;
    /// the positive control reads the 1,713-byte grant's `enc`.
    #[test]
    fn grant_rejects_other_length() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        assert_eq!(
            join_key_grant_enc(&grant)?.as_bytes().as_slice(),
            &grant[..hpke_kem::ENC_LEN]
        );
        let mut longer = grant.to_vec();
        longer.push(0);
        for (bytes, len) in [
            (&grant[..1712], 1712),
            (&longer[..], 1714),
            (&grant[..113], 113),
        ] {
            assert_eq!(
                open_join_key_grant(
                    bytes,
                    GrantRecipient::Software(&joiner.secret),
                    &info,
                    &key.hash()
                )
                .map(|_| ()),
                Err(JoinKeyError::GrantLength(len))
            );
        }
        Ok(())
    }

    /// Opens a grant sealed under `grant_inputs` with `opened` in place of
    /// them, and returns the open's result.
    fn open_changed(opened: &JoinKeyGrantInfo) -> TestResult<Result<(), JoinKeyError>> {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let grant = seal_join_key_grant(&joiner.point, &grant_inputs(), &key)?;
        Ok(open_join_key_grant(
            &grant,
            GrantRecipient::Software(&joiner.secret),
            opened,
            &key.hash(),
        )
        .map(|_| ()))
    }

    #[test]
    fn grant_rejects_other_genesis_hash() -> TestResult {
        assert_eq!(
            open_changed(&JoinKeyGrantInfo {
                genesis_hash: fixture("another genesis"),
                ..grant_inputs()
            })?,
            Err(JoinKeyError::GrantOpen)
        );
        Ok(())
    }

    #[test]
    fn grant_rejects_other_p_add() -> TestResult {
        assert_eq!(
            open_changed(&JoinKeyGrantInfo {
                p_add: P_ADD + 1,
                ..grant_inputs()
            })?,
            Err(JoinKeyError::GrantOpen)
        );
        Ok(())
    }

    #[test]
    fn grant_rejects_other_joiner() -> TestResult {
        assert_eq!(
            open_changed(&JoinKeyGrantInfo {
                joiner: Identifier::from_bytes(fixture("another joiner")),
                ..grant_inputs()
            })?,
            Err(JoinKeyError::GrantOpen)
        );
        Ok(())
    }

    /// An `enc` whose P-384 part is off the curve fails §9.5 validation
    /// before any decapsulation.
    #[test]
    fn grant_rejects_an_enc_whose_p384_part_is_invalid() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let mut grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        grant[hpke_kem::ENC_LEN - 1] ^= 0x01;
        assert_eq!(
            join_key_grant_enc(&grant).map(|_| ()),
            Err(JoinKeyError::GrantKey)
        );
        assert_eq!(
            open_join_key_grant(
                &grant,
                GrantRecipient::Software(&joiner.secret),
                &info,
                &key.hash()
            )
            .map(|_| ()),
            Err(JoinKeyError::GrantKey)
        );
        Ok(())
    }

    /// Base mode authenticates no sender, so anyone can seal some key to a
    /// joiner; check 8 refuses a key whose hash is not `join_key_hash`.
    #[test]
    fn grant_rejects_key_failing_join_key_hash() -> TestResult {
        let joiner = joiner_key()?;
        let real = fixture_key();
        let forged = JoinKey::from_secret(Zeroizing::new(fixture("forged join key")));
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &forged)?;
        assert_eq!(
            open_join_key_grant(
                &grant,
                GrantRecipient::Software(&joiner.secret),
                &info,
                &real.hash()
            )
            .map(|_| ()),
            Err(JoinKeyError::KeyHashMismatch)
        );
        Ok(())
    }

    #[test]
    fn join_key_hash_and_head_route_match_vector_119() -> TestResult {
        let key = fixture_key();
        assert_eq!(
            hex::encode(key.hash()),
            "4750d291653b408c99b4756f40259f135136235180855a9ddfa181252f734b0c"
        );
        assert_eq!(
            hex::encode(key.head_route(&vector_101_genesis_hash()?)),
            "14d6452005143f1513cfe2dde3da7cc1676b577167360fa266e3231b28779033"
        );
        Ok(())
    }

    /// Spec 25 Vector 119: each label's seal key and sealed bytes under the
    /// salt fixture "seal salt <label>".
    #[test]
    fn each_label_seals_to_vector_119() -> TestResult {
        let key = fixture_key();
        let seal = JoinKeySeal::new(&key, vector_101_genesis_hash()?);
        let plaintext = b"SCP test vector sealed record";
        let expected = [
            (
                SealLabel::Head,
                "head",
                "06138b730d4f3fc38337ce3dd3a74a484c621ca6499067fd0c60252254a1886b",
                "6c2b0c25be1497968669f010247d891bd07e84fe1260e35646a6f70be463b64d701fdc13970d277d7fba64d12ee19d387e3f7c3f2e37622ab550fc1cbc9cd1f91112d848d8076e700e255888f6",
            ),
            (
                SealLabel::Divergence,
                "divergence",
                "469fcf431e32b3d275292c343733a32b54eb03e7836e56f1f80b5b0b541be57c",
                "6ff8e3caaeda0a33c42385077d73951770d5cc7d4bdf323c269a7193d7eabcda53fe1d8dddac25367b5beffb0a81ee67ab6dd7f0bb4662d54806a93013506875fa4827597a53fa2c38f83914bc",
            ),
            (
                SealLabel::Resubmit,
                "resubmit",
                "8f5a267f6317a396f0c025e3147292f053291f3b65eee1fc3e37f5790b871290",
                "f7a5a2dcaae768941a8d089f2fab05825d1d3d5096656085956dc67cecc547f170c05cd98a2de92d2cc22c5773c15998d930a1bf163da53a2ebc8bb4785dadce5cfb337a5a165fbfc7eacd4f31",
            ),
            (
                SealLabel::Evidence,
                "evidence",
                "5c841a42617a68ee75282dcf6b8382aac04a0d56d9bd8c68530e43c561c1b88c",
                "57ddfa9b1870c8a14b60d0a7e6f07e0d3163edc5bb04da68a62b07c17c43b6d2fc264f01c0fe2a162693fca9d504476b27964b21ea0c3387fa52f7f141b9a26b63d9c075ffc652decf7b0280af",
            ),
            (
                SealLabel::Founding,
                "founding",
                "e059a7ef194b24c94c296be49095bc726694d80edc81d1a77edbd50d9e2f7161",
                "ee06afe91446aa39001da645028b480582f13aef07570a493a15eb12ca3edaf0b28326d8c83392a43a7d1ba6d8b0c8bc19c60bcf1b3b3b8eae6a6b90250a6ce40307786f7dbab2703b524542bd",
            ),
            (
                SealLabel::Close,
                "close",
                "88c1f4c1a06c5b6367a31d76e9a3b9fdebc71e1da7677a9582903013979d8ff6",
                "456cb8d548295b12a6573af22381f7d504f7bf0c44be01dcbf98dab11b0ab3fc1734b1e5f9ceaa278e5e26e500b06de36afa73bf0f244ebe1da33f6868cb727b440dfc6af574f7d9096e0bd2ab",
            ),
            (
                SealLabel::Reattest,
                "reattest",
                "d7df77070d9afd296f9d01a598b10d50ccdcd7879b42b8960e885c9dea4c8420",
                "e8556d575c1eb2eb447b265601359c36aa4840988a081a81e49ef659ef1c4967d179095afd3fa89b0b0b7de6fd7ed88500c1547e415947e32957650bb74c96d5b822ecbd1100be1d5a141f6fd1",
            ),
            (
                SealLabel::Misconduct,
                "misconduct",
                "7cac410acd27d0e366905a7cf96774e9a046999e6575fe2923aba156944437cb",
                "9ad7e09756a81ac23293857c8f48cb1c4a500896fd02b424cfbce75ea1e564bde18f281b45f885b9cf6519beaf62f592762309f8e588e636dcac3ec968767d2a8ba52141ca407bf01151973083",
            ),
        ];
        assert_eq!(expected.map(|(label, ..)| label), LABELS);
        for (label, name, seal_key_hex, sealed_hex) in expected {
            let salt = fixture(&format!("seal salt {name}"));
            assert_eq!(
                hex::encode(seal_key(&key, label, &salt)?.as_ref()),
                seal_key_hex,
                "{name} seal key"
            );
            let sealed = seal.seal_with_fixed_salt(label, &salt, plaintext)?;
            assert_eq!(hex::encode(&sealed), sealed_hex, "{name} sealed bytes");
            assert_eq!(seal.open(label, &sealed)?, plaintext);
        }
        Ok(())
    }

    /// Spec 25 Vector 119's grant: the recipient key, `info` and fixed
    /// 80-byte encapsulation randomness the vector prints, and a grant under
    /// them whose `enc`, `ct` and bytes are the printed ones and which opens
    /// to the key.
    #[test]
    fn grant_matches_vector_119() -> TestResult {
        let joiner = joiner_key()?;
        let genesis_hash = vector_101_genesis_hash()?;
        let joiner_id: [u8; 32] =
            hex::decode("142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40")?
                .try_into()
                .map_err(|_| "joiner is not 32 bytes")?;
        let info = JoinKeyGrantInfo {
            genesis_hash,
            p_add: 3,
            joiner: Identifier::from_bytes(joiner_id),
        };
        assert_eq!(
            hex::encode(info.hpke_info()),
            "5343502d434f4e544558542d4a4f494e2d4b45592d4752414e542d56313ab846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce90000000000000003142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40"
        );
        assert_eq!(
            hex::encode(Sha256::digest(joiner.point.as_bytes())),
            "e4d2f045c6d0b1fce649c9d9b9a3b93798e2cc34b594d200f57221b721511fa9"
        );
        assert_eq!(
            hex::encode(
                crate::crypto::hpke::mlkem1024p384::wrapping_key_id(&joiner.point).as_bytes()
            ),
            "e8d8296e64e2633b1b9a7637d068c9724d5de3fd10c5f959598ca8cca850a72a"
        );
        // ML-KEM-1024's `m` ‖ the P-384 scalar input, each a hash of the
        // seal's label (spec 25 Vector 119).
        let randomness = || -> TestResult<Zeroizing<[u8; 80]>> {
            let mut bytes = Zeroizing::new([0u8; 80]);
            let (m, e) = bytes.split_at_mut(32);
            m.copy_from_slice(&Sha256::digest(b"SCP test vector kem m vector_119.grant"));
            e.copy_from_slice(&sha2::Sha384::digest(
                b"SCP test vector kem e vector_119.grant",
            ));
            Ok(bytes)
        };
        assert_eq!(
            hex::encode(*randomness()?),
            "4b09a3e815cdb9daab1bcc6151c993d093b7d594e1785a65c7feeddcfd2a710f33cc5b755652c13798cc8d1a328869bd2690894b5c970912dc2b1abf01251434b919c6e6205a2d8fe4136e7ce748b145"
        );
        let fixed = randomness()?;
        let key = fixture_key();
        let seal = || {
            seal_grant_with(&joiner.point, &info, &key, |pk, info, aad, pt| {
                hpke_kem::seal_with_randomness(pk, &fixed, info, aad, pt)
            })
        };
        let grant = seal()?;
        assert_eq!(grant, seal()?);
        assert_eq!(grant.len(), 1713);
        let (enc, ct) = grant.split_at(1665);
        assert_eq!(
            hex::encode(Sha256::digest(enc)),
            "3417076194dd8f6e22c42fc23d51821d2b66b6a0475d56c3a4dab2a0853a416d"
        );
        assert_eq!(
            hex::encode(ct),
            "c07a404923f323a3c29f4ad60a41f84f9d81746fd64389c618021a8d04aac12ee8f52934a06856dc722d28c9590e362a"
        );
        assert_eq!(
            hex::encode(Sha256::digest(grant)),
            "3ae1057dba18dd40acab4ea6a971d1faa24c9e05573886ff1669ee74242e38e6"
        );
        let opened = open_join_key_grant(
            &grant,
            GrantRecipient::Software(&joiner.secret),
            &info,
            &key.hash(),
        )?;
        assert_eq!(*opened.0, *key.0);
        Ok(())
    }

    /// Two generated keys differ, and neither is the all-zero key.
    #[test]
    fn generate_draws_a_fresh_key() -> TestResult {
        let (first, second) = (JoinKey::generate()?, JoinKey::generate()?);
        assert_ne!(first.hash(), second.hash());
        let zero = JoinKey::from_secret(Zeroizing::new([0u8; JOIN_KEY_LEN]));
        assert_ne!(first.hash(), zero.hash());
        assert_ne!(second.hash(), zero.hash());
        Ok(())
    }

    /// Another recipient's key decapsulates another secret, so the grant
    /// does not open (ML-KEM rejects implicitly, FIPS 203 §7.3).
    #[test]
    fn grant_refuses_another_recipient() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        let other = MlKem1024P384PrivateKey::generate()?;
        assert_eq!(
            open_join_key_grant(&grant, GrantRecipient::Software(&other), &info, &key.hash())
                .map(|_| ()),
            Err(JoinKeyError::GrantOpen)
        );
        Ok(())
    }

    /// The grant refuses an HPKE seal that fails, and one whose ciphertext is
    /// not the 48 bytes a 32-byte key seals to.
    #[test]
    fn grant_seal_refuses_a_failed_or_short_hpke_seal() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        assert_eq!(
            seal_grant_with(&joiner.point, &info, &key, |_, _, _, _| {
                Err(HpkeError::SealFailed("refused".to_owned()))
            }),
            Err(JoinKeyError::GrantSeal)
        );
        for ct_len in [47, 49] {
            assert_eq!(
                seal_grant_with(&joiner.point, &info, &key, |pk, _, _, _| {
                    Ok((
                        scp_crypto::mlkem1024p384::encapsulate(pk)?.0,
                        vec![0u8; ct_len],
                    ))
                }),
                Err(JoinKeyError::GrantSeal),
                "{ct_len}-byte ct"
            );
        }
        Ok(())
    }

    #[test]
    fn stored_key_restores_and_opens_its_seals() -> TestResult {
        let key = JoinKey::generate()?;
        let genesis_hash = fixture("restore genesis");
        let sealed = JoinKeySeal::new(&key, genesis_hash).seal(SealLabel::Head, b"head")?;
        let restored = JoinKey::restore(key.to_stored_bytes(), &key.hash())?;
        assert_eq!(restored.hash(), key.hash());
        assert_eq!(
            JoinKeySeal::new(&restored, genesis_hash).open(SealLabel::Head, &sealed)?,
            b"head"
        );
        assert_eq!(
            restored.head_route(&genesis_hash),
            key.head_route(&genesis_hash)
        );
        Ok(())
    }

    #[test]
    fn restore_refuses_bytes_of_another_key() -> TestResult {
        let key = fixture_key();
        let mut flipped = key.to_stored_bytes();
        flipped[31] ^= 0x01;
        assert_eq!(
            JoinKey::restore(flipped, &key.hash()).map(|_| ()),
            Err(JoinKeyError::KeyHashMismatch)
        );
        let other = JoinKey::generate()?;
        assert_eq!(
            JoinKey::restore(key.to_stored_bytes(), &other.hash()).map(|_| ()),
            Err(JoinKeyError::KeyHashMismatch)
        );
        // A hash that differs only in its last byte: the comparison reads all
        // 32 bytes.
        let mut last_byte = key.hash();
        last_byte[31] ^= 0x01;
        assert_eq!(
            JoinKey::restore(key.to_stored_bytes(), &last_byte).map(|_| ()),
            Err(JoinKeyError::KeyHashMismatch)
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
