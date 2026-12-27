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
//! enc (65) ‖ ct (48)`, the single-shot RFC 9180 HPKE Base output to the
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

use crate::crypto::hpke::HpkeError;
use crate::crypto::hpke::p256::{self as hpke_p256, P256Point, ValidatedEnc, custody};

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

/// Length of `join_key_seal`: `enc` (65) and `ct` (32-byte key and 16-byte
/// tag).
pub const JOIN_KEY_GRANT_LEN: usize = hpke_p256::ENC_LEN + JOIN_KEY_LEN + 16;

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
    /// A `join_key_seal` of a length other than 113 bytes.
    #[error("join-key grant is {0} bytes, not 113")]
    GrantLength(usize),
    /// The grant's `enc` is not a P-256 point, or the recipient secret is
    /// not a P-256 scalar.
    #[error("join-key grant enc or recipient key is not valid P-256")]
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

/// Seals `key` to a joiner: `join_key_seal = enc (65) ‖ ct (48)`, HPKE Base
/// to `recipient`, the `0xFF01` key of the leaf the Add at `p_add` places for
/// `joiner`, with an empty `aad`.
///
/// # Errors
///
/// [`JoinKeyError::GrantSeal`] when HPKE refuses to seal.
pub fn seal_join_key_grant(
    recipient: &P256Point,
    info: &JoinKeyGrantInfo,
    key: &JoinKey,
) -> Result<[u8; JOIN_KEY_GRANT_LEN], JoinKeyError> {
    seal_grant_with(recipient, info, key, hpke_p256::seal)
}

/// The grant under a given HPKE seal: [`hpke_p256::seal`] in production, a
/// fixed-ephemeral seal in the vector test.
fn seal_grant_with(
    recipient: &P256Point,
    info: &JoinKeyGrantInfo,
    key: &JoinKey,
    hpke_seal: impl FnOnce(&P256Point, &[u8], &[u8], &[u8]) -> Result<(P256Point, Vec<u8>), HpkeError>,
) -> Result<[u8; JOIN_KEY_GRANT_LEN], JoinKeyError> {
    let info = info.hpke_info();
    let (enc, ct) =
        hpke_seal(recipient, &info, b"", key.0.as_ref()).map_err(|_| JoinKeyError::GrantSeal)?;
    let mut grant = [0u8; JOIN_KEY_GRANT_LEN];
    let (enc_out, ct_out) = grant.split_at_mut(hpke_p256::ENC_LEN);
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
    /// A software-held P-256 scalar.
    Software(&'a [u8; 32]),
    /// A key inside a `KeyCustody` boundary: `dh` is `KeyCustody::dh_agree`
    /// over the bytes [`join_key_grant_enc`] returns, and `public_key` the
    /// 65-byte uncompressed public half of that same key.
    Custody {
        /// The 32-byte x-coordinate of the custody key times `enc`.
        dh: &'a [u8; 32],
        /// The custody key's uncompressed public key.
        public_key: &'a [u8; 65],
    },
}

impl fmt::Debug for GrantRecipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Software(_) => f.write_str("GrantRecipient::Software(<redacted>)"),
            Self::Custody { .. } => f.write_str("GrantRecipient::Custody(<redacted>)"),
        }
    }
}

/// Checks a grant's length and validates its `enc` as a P-256 point
/// (`09-security-model.md` §9.5), as a custody holder does before it runs
/// `dh_agree` on `enc`.
///
/// # Errors
///
/// [`JoinKeyError::GrantLength`] for a grant of another length, and
/// [`JoinKeyError::GrantKey`] when `enc` is not a P-256 point.
pub fn join_key_grant_enc(grant: &[u8]) -> Result<ValidatedEnc, JoinKeyError> {
    if grant.len() != JOIN_KEY_GRANT_LEN {
        return Err(JoinKeyError::GrantLength(grant.len()));
    }
    hpke_p256::validate_enc(&grant[..hpke_p256::ENC_LEN]).map_err(|_| JoinKeyError::GrantKey)
}

/// Opens a joiner's `join_key_seal` and runs §5.16.6 check 8: the opened
/// key's `join_key_hash` must equal the one the joiner's group context
/// commits.
///
/// # Errors
///
/// [`JoinKeyError::GrantLength`] for a seal of another length,
/// [`JoinKeyError::GrantKey`] for an invalid `enc` or scalar,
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
    let ct = &grant[hpke_p256::ENC_LEN..];
    let info = info.hpke_info();
    let opened = match recipient {
        GrantRecipient::Software(secret) => hpke_p256::open(secret, enc.as_bytes(), &info, b"", ct)
            .map_err(|e| match e {
                HpkeError::InvalidKey(_) => JoinKeyError::GrantKey,
                _ => JoinKeyError::GrantOpen,
            })?,
        GrantRecipient::Custody { dh, public_key } => {
            custody::open_with_external_dh(dh, public_key, &enc, &info, b"", ct)
                .map_err(|_| JoinKeyError::GrantOpen)?
        }
    };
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
    use crate::context::test_fixtures::{
        REFERENCE_SCALAR, SECONDARY_SCALAR, fixture, fixture_key, vector_101_genesis_hash,
    };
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
        secret: [u8; 32],
        point: P256Point,
    }

    fn joiner_key() -> TestResult<Joiner> {
        let secret: [u8; 32] = hex::decode(REFERENCE_SCALAR)?
            .try_into()
            .map_err(|_| "scalar is not 32 bytes")?;
        let sk = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&secret)?;
        Ok(Joiner {
            secret,
            point: P256Point::from(&sk.public_key()),
        })
    }

    const P_ADD: u64 = 3;

    fn grant_inputs() -> JoinKeyGrantInfo {
        JoinKeyGrantInfo {
            genesis_hash: fixture("grant genesis"),
            p_add: P_ADD,
            joiner: Identifier::from_bytes(fixture("grant joiner")),
        }
    }

    #[test]
    fn grant_is_113_bytes() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        assert_eq!(grant.len(), 113);
        assert_eq!(grant[0], 0x04);
        let opened = open_join_key_grant(
            &grant,
            GrantRecipient::Software(&joiner.secret),
            &info,
            &key.hash(),
        )?;
        assert_eq!(*opened.0, *key.0);
        Ok(())
    }

    #[test]
    fn grant_opens_through_a_custody_dh() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        let enc = join_key_grant_enc(&grant)?;
        let sk = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&joiner.secret)?;
        let dh = scp_crypto::p256::ecdh_p256(&sk, enc.point());
        let opened = open_join_key_grant(
            &grant,
            GrantRecipient::Custody {
                dh: &dh,
                public_key: joiner.point.as_bytes(),
            },
            &info,
            &key.hash(),
        )?;
        assert_eq!(*opened.0, *key.0);
        Ok(())
    }

    #[test]
    fn grant_rejects_other_length() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        let mut longer = grant.to_vec();
        longer.push(0);
        for (bytes, len) in [(&grant[..112], 112), (&longer[..], 114)] {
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

    #[test]
    fn grant_rejects_an_enc_that_is_not_a_p256_point() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let mut grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        grant[1..65].fill(0);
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
            "5c3cd7cc8752fd00daa970d71232927254a21834b3ded078bcbe952e7575e7bf"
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
                "6c2b0c25be1497968669f010247d891bd07e84fe1260e35646a6f70be463b64d701fdc13970d277d7fba64d12ee19d387e3f7c3f2e37622ab550fc1cbcc78daf2218a23da1dddd85b83c2bcb16",
            ),
            (
                SealLabel::Divergence,
                "divergence",
                "469fcf431e32b3d275292c343733a32b54eb03e7836e56f1f80b5b0b541be57c",
                "6ff8e3caaeda0a33c42385077d73951770d5cc7d4bdf323c269a7193d7eabcda53fe1d8dddac25367b5beffb0a81ee67ab6dd7f0bb4662d54806a93013971d0b63223e28feef16e223ea92bfe9",
            ),
            (
                SealLabel::Resubmit,
                "resubmit",
                "8f5a267f6317a396f0c025e3147292f053291f3b65eee1fc3e37f5790b871290",
                "f7a5a2dcaae768941a8d089f2fab05825d1d3d5096656085956dc67cecc547f170c05cd98a2de92d2cc22c5773c15998d930a1bf163da53a2ebc8bb478eb2e366b49362a0567adb240662292f5",
            ),
            (
                SealLabel::Evidence,
                "evidence",
                "5c841a42617a68ee75282dcf6b8382aac04a0d56d9bd8c68530e43c561c1b88c",
                "57ddfa9b1870c8a14b60d0a7e6f07e0d3163edc5bb04da68a62b07c17c43b6d2fc264f01c0fe2a162693fca9d504476b27964b21ea0c3387fa52f7f141a62696a1030cfd031978c1f29179464d",
            ),
            (
                SealLabel::Founding,
                "founding",
                "e059a7ef194b24c94c296be49095bc726694d80edc81d1a77edbd50d9e2f7161",
                "ee06afe91446aa39001da645028b480582f13aef07570a493a15eb12ca3edaf0b28326d8c83392a43a7d1ba6d8b0c8bc19c60bcf1b3b3b8eae6a6b90252babec74b054c394df202f6e08e70088",
            ),
            (
                SealLabel::Close,
                "close",
                "88c1f4c1a06c5b6367a31d76e9a3b9fdebc71e1da7677a9582903013979d8ff6",
                "456cb8d548295b12a6573af22381f7d504f7bf0c44be01dcbf98dab11b0ab3fc1734b1e5f9ceaa278e5e26e500b06de36afa73bf0f244ebe1da33f68686bb0c59cba9d2946b11ba2741cab7987",
            ),
            (
                SealLabel::Reattest,
                "reattest",
                "d7df77070d9afd296f9d01a598b10d50ccdcd7879b42b8960e885c9dea4c8420",
                "e8556d575c1eb2eb447b265601359c36aa4840988a081a81e49ef659ef1c4967d179095afd3fa89b0b0b7de6fd7ed88500c1547e415947e32957650bb7c1599a7aa5ca58cde5077dae77fc6b93",
            ),
            (
                SealLabel::Misconduct,
                "misconduct",
                "7cac410acd27d0e366905a7cf96774e9a046999e6575fe2923aba156944437cb",
                "9ad7e09756a81ac23293857c8f48cb1c4a500896fd02b424cfbce75ea1e564bde18f281b45f885b9cf6519beaf62f592762309f8e588e636dcac3ec968d3ec6bdea70344b6b841e5879e90ae07",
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

    /// Spec 25 Vector 119's grant, whose bytes the generator computes from
    /// RFC 9180's key schedule after reproducing RFC 9180 Appendix A.3.1.
    #[test]
    fn grant_matches_vector_119() -> TestResult {
        let joiner = joiner_key()?;
        let ephemeral_bytes: [u8; 32] = hex::decode(SECONDARY_SCALAR)?
            .try_into()
            .map_err(|_| "scalar is not 32 bytes")?;
        let ephemeral = scp_crypto::p256::P256SecretKey::from_scalar_bytes(&ephemeral_bytes)?;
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
            "5343502d434f4e544558542d4a4f494e2d4b45592d4752414e542d56313a36fdc5571e7567818d59a3dec5de6ba1465f22322c24af575034b61fd04be9cd0000000000000003142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40"
        );
        let key = fixture_key();
        let grant = seal_grant_with(&joiner.point, &info, &key, |pk, info, aad, pt| {
            hpke_p256::seal_with_fixed_ephemeral(&ephemeral, pk, info, aad, pt)
        })?;
        assert_eq!(
            hex::encode(grant),
            "0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da6\
             3ce8084b4791d2c05ea5857aa1bf89e29fabb779c343f6d4cba3db14c834409149efc7b2424d71f67ed85ec280aa6e38"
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

    /// A recipient secret that is not a P-256 scalar is refused as a key, not
    /// as a grant that fails to open.
    #[test]
    fn grant_refuses_a_recipient_secret_that_is_not_a_scalar() -> TestResult {
        let joiner = joiner_key()?;
        let key = fixture_key();
        let info = grant_inputs();
        let grant = seal_join_key_grant(&joiner.point, &info, &key)?;
        assert_eq!(
            open_join_key_grant(
                &grant,
                GrantRecipient::Software(&[0u8; 32]),
                &info,
                &key.hash()
            )
            .map(|_| ()),
            Err(JoinKeyError::GrantKey)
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
                    Ok((*pk, vec![0u8; ct_len]))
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
