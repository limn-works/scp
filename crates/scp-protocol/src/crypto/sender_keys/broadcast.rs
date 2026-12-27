//! Broadcast key lifecycle and `BroadcastEnvelope` seal/open for broadcast contexts.
//!
//! Broadcast contexts (spec section 5.14) use per-author AES-256-GCM broadcast
//! keys instead of MLS group encryption. Each author holds a broadcast key with
//! a monotonic epoch counter. Key rotation generates a fresh random key (not
//! HKDF-derived) to provide key independence — compromise of one epoch reveals
//! nothing about other epochs. See ADR-007 for the sender-side key layer design
//! and §5.14.2 for the broadcast-specific key lifecycle.
//!
//! # Key Lifecycle
//!
//! 1. Author generates initial broadcast key (epoch 0) via [`generate_broadcast_key`].
//! 2. Normal operation: seal content with [`seal_broadcast`].
//! 3. On block: rotate via [`rotate_broadcast_key`], which increments epoch and
//!    emits a [`BroadcastKeyEpochAdvance`] event.
//! 4. Subscribers request new key via the pull-based protocol (SCP-227).
//!
//! # `BroadcastEnvelope`
//!
//! [`seal_broadcast`] encrypts a payload with the author's current broadcast key
//! (AES-256-GCM) and packages it into a [`BroadcastEnvelope`].
//! [`open_broadcast`] decrypts using the author's broadcast key at the specified
//! epoch.
//!
//! # AAD Binding (Security)
//!
//! The `context_id`, `author_did`, `key_epoch`, and `sequence` fields in
//! [`BroadcastEnvelope`] are cleartext metadata that must be authenticated by
//! the AEAD tag. Both [`seal_broadcast`] and [`open_broadcast`] bind these
//! fields as Additional Authenticated Data (AAD) in the AES-256-GCM
//! construction using a length-prefixed binary format:
//! `[4-byte context_id len (BE)][context_id bytes][4-byte DID len (BE)][DID bytes][8-byte epoch (BE)][8-byte sequence (BE)]`.
//! This prevents attribution forgery by context members who possess the
//! broadcast key.

use aes_gcm::aead::Payload;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{SenderKey, SenderKeyError};
use crate::crypto::hpke::p256::P256Point;

/// AES-256-GCM nonce size in bytes.
const NONCE_SIZE: usize = 12;

// ---------------------------------------------------------------------------
// BroadcastKey
// ---------------------------------------------------------------------------

/// Per-author AES-256-GCM broadcast key with epoch counter.
///
/// Each author in a broadcast context holds one of these. The key material is
/// a random 32-byte AES-256 key. The epoch is a monotonic counter incremented
/// on each rotation (triggered by blocking). Key material is freshly generated
/// on rotation -- not HKDF-derived -- to provide key independence per section 5.14.2.
///
/// Key material is zeroized on drop via the inner [`SenderKey`]. Clone is
/// retained for production use in `BroadcastAuthorState`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BroadcastKey {
    /// The underlying 32-byte AES-256 key (reuses [`SenderKey`] for consistency).
    key: SenderKey,
    /// Monotonic epoch counter. Starts at 0, increments on each rotation.
    epoch: u64,
    /// The DID of the author who owns this broadcast key.
    author_did: String,
}

impl BroadcastKey {
    /// Constructs a `BroadcastKey` from its component parts.
    ///
    /// Used by [`crate::context::broadcast::BroadcastContext::publish`] to
    /// bridge from the context-layer `AuthorState` (which stores a `SenderKey`
    /// and epoch) to the crypto-layer `BroadcastKey` required by
    /// [`seal_broadcast`].
    #[must_use]
    pub const fn from_parts(key: SenderKey, epoch: u64, author_did: String) -> Self {
        Self {
            key,
            epoch,
            author_did,
        }
    }

    /// Returns a reference to the underlying AES-256 key material.
    #[must_use]
    pub const fn key(&self) -> &SenderKey {
        &self.key
    }

    /// Returns the current epoch of this broadcast key.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the DID of the author who owns this broadcast key.
    #[must_use]
    pub fn author_did(&self) -> &str {
        &self.author_did
    }
}

impl std::fmt::Debug for BroadcastKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastKey")
            .field("key", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .field("author_did", &self.author_did)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// BroadcastKeyEpochAdvance
// ---------------------------------------------------------------------------

/// Event emitted when an author rotates their broadcast key to a new epoch.
///
/// This is the broadcast-mode equivalent of [`SenderKeyEpochAdvance`] from
/// `key_protocol.rs`. In broadcast contexts, this travels as a relay message
/// (not an MLS application message). Maps to `EventType::KeyEpochAdvance` in
/// the event log per §5.14.10.
///
/// [`SenderKeyEpochAdvance`]: super::SenderKeyEpochAdvance
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastKeyEpochAdvance {
    /// The DID of the author who rotated their broadcast key.
    pub author_did: String,
    /// The new epoch number after rotation.
    pub new_epoch: u64,
    /// Millisecond timestamp of the key rotation. Currently unconsumed — no
    /// production wire message or event-log leaf reads this field.
    pub timestamp: u64,
}

// ---------------------------------------------------------------------------
// BroadcastEnvelope
// ---------------------------------------------------------------------------

/// Encrypted broadcast message envelope per §5.14.5.
///
/// Contains AES-256-GCM encrypted content along with all 8 spec-defined fields
/// (minus `content_hash` per ADR-038). The `nonce` field holds the 12-byte
/// AES-256-GCM nonce separately from `encrypted_content` (which contains only
/// `ciphertext || tag`), per §5.14.5.
///
/// The `context_id`, `author_did`, `key_epoch`, and `sequence` fields are
/// authenticated via AES-256-GCM AAD binding (length-prefixed binary format).
/// Tampering with any of these fields causes AEAD tag verification to fail on
/// decryption. See issue #228, #396.
///
/// The `signature` field is the author's signature over the ten-field
/// `"SCP-BROADCAST-ENVELOPE-V1:"` preimage of `09-security-model.md` §9.5.2
/// that [`build_broadcast_signing_payload`] hashes: `version`, `context_id`,
/// `author_did`, `signing_key_id` (`#active`), `sequence`, `key_epoch`,
/// `timestamp`, `nonce`, `content_hash = SHA-256(encrypted_content)` and
/// `provenance_hash`. `content_hash` covers the carried ciphertext, so a
/// broadcast-key holder cannot re-encrypt chosen plaintext under the
/// author's signature, and a subscriber still verifies before decrypting
/// (§5.14.5). [`open_broadcast`] verifies it as an `Ed25519` signature until
/// SCP-406 moves its call sites, and
/// [`verify_broadcast_envelope`](super::broadcast_arm::verify_broadcast_envelope)
/// as the author's `#active` P-256 signature over [`broadcast_envelope_digest`].
///
/// [`encrypt_sender_layer`]: super::encrypt::encrypt_sender_layer
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastEnvelope {
    /// Protocol version (§13.2.2). SCP/1.0 = `0x0100`.
    /// Part of the signature commitment.
    pub version: u16,
    /// The context ID this envelope belongs to.
    pub context_id: String,
    /// The DID of the author who sealed this envelope.
    pub author_did: String,
    /// Monotonically increasing per-author sequence number within this context.
    /// Used for replay detection: receivers reject `sequence <= last_seen`.
    pub sequence: u64,
    /// Unix timestamp in milliseconds when the message was sealed.
    pub timestamp: u64,
    /// The broadcast key epoch used to encrypt the content.
    pub key_epoch: u64,
    /// Optional provenance metadata for cross-context data flows (§7.7.1).
    pub provenance: Option<crate::provenance::DataProvenance>,
    /// The author's signature over the ten §9.5.2 fields
    /// [`build_broadcast_signing_payload`] hashes: `Ed25519` under
    /// [`open_broadcast`], raw `r || s` P-256 under the broadcast arm.
    #[serde(with = "crate::serde_util::serde_signature_64")]
    pub signature: [u8; 64],
    /// AES-256-GCM nonce (12 bytes), stored as a top-level field per §5.14.5.
    #[serde(with = "serde_nonce")]
    pub nonce: [u8; 12],
    /// AES-256-GCM encrypted payload: `ciphertext || auth_tag`.
    /// Bounded to 512 KiB on deserialization to prevent OOM (#347).
    #[serde(with = "crate::serde_util::serde_bounded_bytes")]
    pub encrypted_content: Vec<u8>,
}

/// Serde module for `[u8; 12]` nonce fields.
mod serde_nonce {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8; 12], serializer: S) -> Result<S::Ok, S::Error> {
        data.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 12], D::Error> {
        let bytes: Vec<u8> = Deserialize::deserialize(deserializer)?;
        bytes.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected 12-byte nonce, got {} bytes", v.len()))
        })
    }
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/// Generates a new per-author broadcast key at epoch 0.
///
/// Creates a fresh random 32-byte AES-256 key using the platform's
/// cryptographically secure RNG. Called when an author is granted the
/// `messagesWrite` role in a broadcast context per §5.14.2 step 1.
///
/// # Arguments
///
/// * `author_did` — The DID of the author who will own this broadcast key.
#[must_use]
pub fn generate_broadcast_key(author_did: &str) -> BroadcastKey {
    let key = super::generate_sender_key();
    BroadcastKey {
        key,
        epoch: 0,
        author_did: author_did.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

/// Rotates a broadcast key: increments epoch, generates a new key, and emits
/// a [`BroadcastKeyEpochAdvance`] event.
///
/// Called when an author blocks a subscriber per §5.14.2 step 3 and §5.14.8.
/// The new key is freshly generated (not HKDF-derived) per §5.14.2 to provide
/// key independence across epochs.
///
/// # Arguments
///
/// * `current_key` — The author's current broadcast key to rotate.
/// * `timestamp` — Unix timestamp in milliseconds for the epoch advance event.
///
/// # Errors
///
/// Returns [`SenderKeyError::EpochOverflow`] if the epoch counter is at
/// `u64::MAX` and cannot be incremented.
pub fn rotate_broadcast_key(
    current_key: &BroadcastKey,
    timestamp: u64,
) -> Result<(BroadcastKey, BroadcastKeyEpochAdvance), SenderKeyError> {
    let new_epoch = current_key
        .epoch
        .checked_add(1)
        .ok_or(SenderKeyError::EpochOverflow)?;

    let new_key_material = super::generate_sender_key();

    let new_key = BroadcastKey {
        key: new_key_material,
        epoch: new_epoch,
        author_did: current_key.author_did.clone(),
    };

    let advance = BroadcastKeyEpochAdvance {
        author_did: current_key.author_did.clone(),
        new_epoch,
        timestamp,
    };

    Ok((new_key, advance))
}

// ---------------------------------------------------------------------------
// AAD construction
// ---------------------------------------------------------------------------

/// Constructs the Additional Authenticated Data (AAD) for `BroadcastEnvelope`
/// AES-256-GCM operations.
///
/// Format: length-prefixed binary —
/// `[4-byte context_id len (BE)][context_id bytes][4-byte DID len (BE)][DID bytes][8-byte epoch (BE)][8-byte sequence (BE)]`.
///
/// This binds all cleartext metadata fields to the AEAD tag, preventing
/// attribution forgery, epoch substitution, context confusion, and sequence
/// manipulation by context members who possess the broadcast key. Both
/// [`seal_broadcast`] and [`open_broadcast`] use this identical construction.
///
/// The binary format is canonically parseable by construction — a
/// colon-delimited string format would be ambiguous because DIDs
/// themselves contain colons (e.g., `did:dht:abc`, `did:web:host:path`).
#[allow(clippy::cast_possible_truncation)] // String lengths are always < 4 GiB
fn build_broadcast_aad(
    context_id: &str,
    author_did: &str,
    key_epoch: u64,
    sequence: u64,
) -> Vec<u8> {
    let ctx_bytes = context_id.as_bytes();
    let did_bytes = author_did.as_bytes();
    let mut aad = Vec::with_capacity(4 + ctx_bytes.len() + 4 + did_bytes.len() + 8 + 8);
    aad.extend_from_slice(&(ctx_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(ctx_bytes);
    aad.extend_from_slice(&(did_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(did_bytes);
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

// ---------------------------------------------------------------------------
// Seal / Open
// ---------------------------------------------------------------------------

/// Parameters for [`seal_broadcast`] beyond the broadcast key and payload.
///
/// Groups the metadata fields required by the expanded `BroadcastEnvelope`
/// (issue #352, §5.14.5).
pub struct SealBroadcastParams<'a> {
    /// The context ID for this broadcast message.
    pub context_id: &'a str,
    /// The per-author monotonic sequence number for this message.
    pub sequence: u64,
    /// Unix timestamp in milliseconds when the message is sealed.
    pub timestamp: u64,
    /// Optional provenance metadata (§7.7.1).
    pub provenance: Option<crate::provenance::DataProvenance>,
    /// The author's 64-byte signature over [`build_broadcast_signing_payload`]
    /// of the sealed fields, the ciphertext included.
    pub signature: [u8; 64],
}

/// Computes `SHA-256(serialize(provenance))` if present, or `SHA-256(0x00)` if
/// absent. Returns a fixed-size 32-byte array (SHA-256 output).
///
/// This mirrors [`compute_provenance_hash`](crate::envelope::inner) and uses
/// the same serialization format (`MessagePack` via `rmp_serde::to_vec`) to ensure
/// cross-site consistency.
///
/// **Serialization format**: `SHA-256(rmp_serde::to_vec(&provenance))` over the
/// [`crate::provenance::DataProvenance`] struct (positional `MessagePack`,
/// struct-declaration field order), or `SHA-256(0x00)` when absent. This is the
/// one protocol-wide provenance-hash encoding: the FFI event-log provenance-hash
/// sites (`ProvenanceAttached` / `ProvenanceReceived`) serialize the same
/// `DataProvenance` with the same call, so the FFI-logged hash equals this
/// signed-path hash for identical input. No JSON is used on any provenance-hash
/// path. See the doc comment on
/// [`crate::envelope::inner::compute_provenance_hash`] for the full rationale,
/// `.docs/specs/24-provenance-system.md` §24.3.3 for the normative rule, and
/// `.docs/specs/25-test-vectors.md` Vector 35 for the KAT.
///
/// [`build_broadcast_signing_payload`] calls it on
/// [`SigningPayloadFields::provenance`]; the absent case is the bare
/// sentinel.
///
/// # Errors
///
/// Returns [`SenderKeyError::EncryptionFailed`] if provenance serialization
/// fails.
pub fn compute_provenance_hash(
    provenance: Option<&crate::provenance::DataProvenance>,
) -> Result<[u8; 32], SenderKeyError> {
    use sha2::{Digest, Sha256};
    match provenance {
        Some(p) => {
            let serialized = rmp_serde::to_vec(p).map_err(|e| {
                SenderKeyError::EncryptionFailed(format!("provenance serialization failed: {e}"))
            })?;
            Ok(Sha256::digest(&serialized).into())
        }
        None => Ok(Sha256::digest([0x00]).into()),
    }
}

/// The signed fields of a `BroadcastEnvelope` (`09-security-model.md`
/// §9.5.2), borrowed from the envelope a verifier holds or from the values a
/// sender seals.
///
/// `signing_key_id` is not a field: it is in the preimage only, and a
/// verifier recomputes the preimage with `#active` alone (§9.5.2;
/// `05-contexts.md` §5.14.5).
#[derive(Debug, Clone, Copy)]
pub struct SigningPayloadFields<'a> {
    /// Protocol version (§13.2.2). SCP/1.0 = `0x0100`.
    pub version: u16,
    /// The context ID for this broadcast message.
    pub context_id: &'a str,
    /// The DID of the author who is signing.
    pub author_did: &'a str,
    /// Per-author monotonic sequence number.
    pub sequence: u64,
    /// Broadcast key epoch.
    pub key_epoch: u64,
    /// Unix timestamp in milliseconds.
    pub timestamp: u64,
    /// AES-256-GCM nonce (12 bytes).
    pub nonce: &'a [u8; 12],
    /// The envelope's `encrypted_content` exactly as carried
    /// (`ciphertext || auth_tag`); the preimage binds its SHA-256.
    pub encrypted_content: &'a [u8],
    /// The provenance metadata, hashed into `provenance_hash`; `None` is the
    /// absent sentinel.
    pub provenance: Option<&'a crate::provenance::DataProvenance>,
}

impl<'a> SigningPayloadFields<'a> {
    /// The signed fields of `envelope`, as a verifier recomputes them.
    #[must_use]
    pub fn of(envelope: &'a BroadcastEnvelope) -> Self {
        Self {
            version: envelope.version,
            context_id: &envelope.context_id,
            author_did: &envelope.author_did,
            sequence: envelope.sequence,
            key_epoch: envelope.key_epoch,
            timestamp: envelope.timestamp,
            nonce: &envelope.nonce,
            encrypted_content: &envelope.encrypted_content,
            provenance: envelope.provenance.as_ref(),
        }
    }
}

/// The `"SCP-BROADCAST-ENVELOPE-V1:"` preimage hash of `09-security-model.md`
/// §9.5.2, the one function every broadcast sign and verify site calls.
///
/// Field order: `version`, `context_id`, `author_did`, `signing_key_id`
/// (`#active`), `sequence`, `key_epoch`, `timestamp`, `nonce`,
/// `content_hash = SHA-256(encrypted_content)`, `provenance_hash` (the absent
/// sentinel `SHA-256(0x00)` bare when the envelope carries no provenance).
/// `content_hash` binds the signature to the ciphertext: every subscriber
/// holds the symmetric broadcast key, so without it a key holder re-encrypts
/// chosen plaintext under the same nonce and AAD and keeps the author's
/// signature. The hash covers the carried ciphertext, never the plaintext
/// (ADR-038), so a receiver still verifies before decrypting.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when provenance cannot be
/// serialized or a field exceeds the canonical length-prefix ceiling.
pub fn build_broadcast_signing_payload(
    fields: &SigningPayloadFields<'_>,
) -> Result<[u8; 32], super::SenderKeyError> {
    use crate::crypto::canonical::{CanonicalField, canonical_hash};
    use sha2::{Digest, Sha256};

    let content_hash: [u8; 32] = Sha256::digest(fields.encrypted_content).into();
    let provenance_hash = fields
        .provenance
        .map(|provenance| compute_provenance_hash(Some(provenance)))
        .transpose()
        .map_err(|e| {
            super::SenderKeyError::VerificationFailed(format!("provenance hash failed: {e}"))
        })?;
    let provenance_field = provenance_hash
        .as_ref()
        .map_or(CanonicalField::Absent, CanonicalField::Fixed32);
    canonical_hash(
        "SCP-BROADCAST-ENVELOPE-V1:",
        &[
            CanonicalField::U16(fields.version),
            CanonicalField::VarBytes(fields.context_id.as_bytes()),
            CanonicalField::VarBytes(fields.author_did.as_bytes()),
            CanonicalField::VarBytes(scp_did::SigningKeyId::Active.as_bytes()),
            CanonicalField::U64(fields.sequence),
            CanonicalField::U64(fields.key_epoch),
            CanonicalField::U64(fields.timestamp),
            CanonicalField::RawBytes(fields.nonce),
            CanonicalField::Fixed32(&content_hash),
            provenance_field,
        ],
    )
    .map_err(|e| super::SenderKeyError::VerificationFailed(format!("canonical hash failed: {e}")))
}

/// [`build_broadcast_signing_payload`] as the [`PreimageDigest`] a P-256
/// signer signs and the broadcast arm verifies.
///
/// # Errors
///
/// As [`build_broadcast_signing_payload`].
///
/// [`PreimageDigest`]: crate::crypto::canonical::PreimageDigest
pub fn broadcast_envelope_digest(
    fields: &SigningPayloadFields<'_>,
) -> Result<crate::crypto::canonical::PreimageDigest, super::SenderKeyError> {
    build_broadcast_signing_payload(fields)
        .map(crate::crypto::canonical::PreimageDigest::from_canonical_hash)
}

/// Encrypts `payload` under `key` with `nonce` into the envelope's
/// `encrypted_content` (`ciphertext || auth_tag`).
///
/// The AAD binds `context_id`, the key's author and epoch, and `sequence`.
/// The author hashes the result into the signature before [`seal_broadcast`]
/// packs it.
///
/// # Errors
///
/// [`SenderKeyError::EncryptionFailed`] if AES-256-GCM fails.
pub fn encrypt_broadcast(
    key: &BroadcastKey,
    payload: &[u8],
    nonce_bytes: &[u8; NONCE_SIZE],
    context_id: &str,
    sequence: u64,
) -> Result<Vec<u8>, SenderKeyError> {
    let cipher = Aes256Gcm::new_from_slice(key.key.as_bytes())
        .map_err(|e| SenderKeyError::EncryptionFailed(e.to_string()))?;
    let aad = build_broadcast_aad(context_id, &key.author_did, key.epoch, sequence);
    cipher
        .encrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .map_err(|e| SenderKeyError::EncryptionFailed(e.to_string()))
}

/// Packages `encrypted_content`, which [`encrypt_broadcast`] produced, into
/// a [`BroadcastEnvelope`] under the author's signature.
///
/// The send path (`05-contexts.md` §5.14.5): reserve the sequence, generate
/// the nonce ([`generate_broadcast_nonce`]), encrypt ([`encrypt_broadcast`]),
/// sign [`build_broadcast_signing_payload`] over the ciphertext, then seal.
/// `params.sequence` and `params.context_id` must be the values the content
/// was encrypted under: the AAD binds them, so a mismatch fails decryption.
///
/// # Errors
///
/// None today; the `Result` keeps the seal's error type for the callers.
pub fn seal_broadcast(
    key: &BroadcastKey,
    encrypted_content: Vec<u8>,
    nonce_bytes: &[u8; NONCE_SIZE],
    params: &SealBroadcastParams<'_>,
) -> Result<BroadcastEnvelope, SenderKeyError> {
    Ok(BroadcastEnvelope {
        version: crate::envelope::SCP_PROTOCOL_VERSION,
        context_id: params.context_id.to_owned(),
        author_did: key.author_did.clone(),
        sequence: params.sequence,
        timestamp: params.timestamp,
        key_epoch: key.epoch,
        provenance: params.provenance.clone(),
        signature: params.signature,
        nonce: *nonce_bytes,
        encrypted_content,
    })
}

/// Generates a random 12-byte AES-256-GCM nonce for use with [`seal_broadcast`].
///
/// Uses the platform's cryptographically secure RNG. The nonce is included
/// in the signing payload (via [`build_broadcast_signing_payload`]) to bind
/// the signature to the specific ciphertext operation.
#[must_use]
pub fn generate_broadcast_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);
    nonce_bytes
}

/// Internal: decrypts a `BroadcastEnvelope` without signature verification.
///
/// Used by both [`open_broadcast`] (after signature check) and
/// [`open_broadcast_trusted`] (for projection layer which already holds
/// the decryption key).
fn decrypt_envelope(
    key: &BroadcastKey,
    envelope: &BroadcastEnvelope,
) -> Result<Vec<u8>, SenderKeyError> {
    if key.epoch != envelope.key_epoch {
        return Err(SenderKeyError::EpochMismatch {
            expected: key.epoch,
            actual: envelope.key_epoch,
        });
    }

    let nonce = Nonce::from_slice(&envelope.nonce);

    let cipher = Aes256Gcm::new_from_slice(key.key.as_bytes())
        .map_err(|e| SenderKeyError::EncryptionFailed(e.to_string()))?;

    let aad = build_broadcast_aad(
        &envelope.context_id,
        &envelope.author_did,
        envelope.key_epoch,
        envelope.sequence,
    );
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope.encrypted_content,
                aad: &aad,
            },
        )
        .map_err(|_| SenderKeyError::AuthenticationFailed)
}

/// Decrypts a [`BroadcastEnvelope`] using the author's broadcast key, with
/// `Ed25519` signature verification.
///
/// Verification order (issue #352):
/// 1. Verify `Ed25519` signature over canonical metadata BEFORE decryption.
/// 2. Check epoch match.
/// 3. Decrypt AES-256-GCM with AAD binding.
///
/// This ordering rejects forgeries cheaply (signature check is ~10x cheaper
/// than AES-GCM decrypt) and prevents chosen-ciphertext probing.
///
/// # Arguments
///
/// * `key` — The author's broadcast key at the epoch specified in the envelope.
/// * `envelope` — The sealed broadcast envelope to decrypt.
/// * `verifying_key` — The author's `Ed25519` verifying key for signature check.
///
/// # Errors
///
/// - [`SenderKeyError::VerificationFailed`] if the `Ed25519` signature is invalid.
/// - [`SenderKeyError::EpochMismatch`] if the key epoch does not match the envelope epoch.
/// - [`SenderKeyError::CiphertextTooShort`] if the encrypted content is too short.
/// - [`SenderKeyError::AuthenticationFailed`] if the AEAD tag verification fails
///   (including AAD mismatch from tampered `author_did` or `key_epoch`).
pub fn open_broadcast(
    key: &BroadcastKey,
    envelope: &BroadcastEnvelope,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<Vec<u8>, SenderKeyError> {
    // Step 0: Reject incompatible major versions early (§13.5, #628).
    validate_broadcast_version(envelope)?;

    // Step 1: Verify signature BEFORE decryption (issue #352).
    // Use the envelope's version (not the constant) so that tampering with
    // the version field causes verification to fail (§13.2.2).
    let signing_payload = build_broadcast_signing_payload(&SigningPayloadFields::of(envelope))?;
    let signature = ed25519_dalek::Signature::from_bytes(&envelope.signature);
    verifying_key
        .verify_strict(&signing_payload, &signature)
        .map_err(|e| {
            SenderKeyError::VerificationFailed(format!("signature verification failed: {e}"))
        })?;

    // Steps 2-3: Epoch check + decrypt.
    decrypt_envelope(key, envelope)
}

/// Decrypts a [`BroadcastEnvelope`] without signature verification.
///
/// This is for trusted contexts where the caller already possesses the
/// decryption key (e.g., the projection layer which holds all broadcast keys
/// for contexts it projects). The AEAD tag still provides integrity over both
/// the ciphertext and the AAD-bound metadata fields.
///
/// **Security note:** Only use when the caller is already trusted (holds the
/// broadcast key). Peer-to-peer consumers MUST use [`open_broadcast`] which
/// verifies the `Ed25519` signature before decryption.
///
/// # Errors
///
/// - [`SenderKeyError::EpochMismatch`] if the key epoch does not match the envelope epoch.
/// - [`SenderKeyError::CiphertextTooShort`] if the encrypted content is too short.
/// - [`SenderKeyError::AuthenticationFailed`] if the AEAD tag verification fails.
pub fn open_broadcast_trusted(
    key: &BroadcastKey,
    envelope: &BroadcastEnvelope,
) -> Result<Vec<u8>, SenderKeyError> {
    // Reject incompatible major versions early (§13.5, #628).
    validate_broadcast_version(envelope)?;

    decrypt_envelope(key, envelope)
}

/// Decrypts a [`BroadcastEnvelope`] and deserializes the inner payload as a
/// [`BroadcastContent`](crate::context::broadcast_content::BroadcastContent).
///
/// Chains [`open_broadcast_trusted`] (AES-256-GCM decryption, no signature
/// verification) with
/// [`deserialize_broadcast_content`](crate::context::broadcast_content::deserialize_broadcast_content)
/// (magic prefix + `MessagePack` deserialization).
///
/// Does NOT change the signature of `open_broadcast_trusted()`.
///
/// # Errors
///
/// Returns [`SenderKeyError`] if decryption fails, or wraps
/// [`BroadcastContentError`](crate::context::broadcast_content::BroadcastContentError)
/// as a [`SenderKeyError::SerializationFailed`] if content deserialization fails.
pub fn open_broadcast_content(
    key: &BroadcastKey,
    envelope: &BroadcastEnvelope,
) -> Result<crate::context::broadcast_content::BroadcastContent, SenderKeyError> {
    let bytes = open_broadcast_trusted(key, envelope)?;
    crate::context::broadcast_content::deserialize_broadcast_content(&bytes).map_err(|e| {
        SenderKeyError::SerializationFailed(format!("broadcast content deserialization: {e}"))
    })
}

/// Validates that a broadcast envelope's version field is compatible (§13.5).
///
/// Accepts envelopes with the same major version. When minor versions differ,
/// the implementation operates in degraded mode (§13.6) and a `tracing::warn!`
/// is emitted.
///
/// # Errors
///
/// Returns [`SenderKeyError::UnsupportedVersion`] if the major version differs
/// from this implementation's major version.
pub fn validate_broadcast_version(
    envelope: &BroadcastEnvelope,
) -> Result<crate::envelope::VersionCompatibility, SenderKeyError> {
    use crate::envelope::{
        SCP_PROTOCOL_VERSION, VersionCompatibility, check_version_compatibility,
    };

    let compat = check_version_compatibility(envelope.version).map_err(|_| {
        SenderKeyError::UnsupportedVersion {
            version: envelope.version,
        }
    })?;

    if let VersionCompatibility::DegradedMode {
        local_minor,
        remote_minor,
    } = compat
    {
        tracing::warn!(
            wire_version = format_args!("{:#06x}", envelope.version),
            local_version = format_args!("{:#06x}", SCP_PROTOCOL_VERSION),
            local_minor,
            remote_minor,
            context_id = %envelope.context_id,
            author_did = %envelope.author_did,
            "broadcast envelope minor version mismatch — operating in degraded mode (§13.6)"
        );
    }

    Ok(compat)
}

// ---------------------------------------------------------------------------
// Replay detection
// ---------------------------------------------------------------------------

/// Maximum number of distinct authors tracked by [`BroadcastReplayDetector`].
///
/// When this limit is reached, the entry with the oldest (lowest) timestamp
/// is evicted to make room for the new author. This prevents unbounded memory
/// growth from a flood of distinct author DIDs.
const REPLAY_DETECTOR_MAX_AUTHORS: usize = 10_000;

/// Per-author sequence tracker for broadcast replay detection.
///
/// Maintains the last-seen sequence number per author DID. Messages with
/// `sequence <= last_seen` are rejected as replays (§5.14.5).
///
/// Bounded to `REPLAY_DETECTOR_MAX_AUTHORS` entries. When full, the entry
/// with the lowest timestamp is evicted (oldest-first).
#[derive(Debug, Default)]
pub struct BroadcastReplayDetector {
    /// Map of author DID to (last-seen sequence number, last-seen timestamp).
    last_seen: std::collections::HashMap<String, (u64, u64)>,
}

impl BroadcastReplayDetector {
    /// Creates a new empty replay detector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether a message should be accepted (not a replay).
    ///
    /// Returns `true` and updates the tracker if `sequence > last_seen` for
    /// the given author. Returns `false` if `sequence <= last_seen` (replay).
    ///
    /// When the detector is at capacity and a new author is seen, the entry
    /// with the oldest timestamp is evicted.
    pub fn check_and_advance(&mut self, author_did: &str, sequence: u64, timestamp: u64) -> bool {
        if let Some(entry) = self.last_seen.get_mut(author_did) {
            if sequence > entry.0 {
                *entry = (sequence, timestamp);
                return true;
            }
            return false;
        }

        // New author — evict oldest if at capacity.
        if self.last_seen.len() >= REPLAY_DETECTOR_MAX_AUTHORS
            && let Some(oldest_key) = self
                .last_seen
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.last_seen.remove(&oldest_key);
        }

        self.last_seen
            .insert(author_did.to_owned(), (sequence, timestamp));
        true
    }

    /// Returns the last-seen sequence for an author, or `None` if never seen.
    #[must_use]
    pub fn last_seen(&self, author_did: &str) -> Option<u64> {
        self.last_seen.get(author_did).map(|(seq, _)| *seq)
    }
}

// ---------------------------------------------------------------------------
// Broadcast key distribution (RFC 9180 HPKE, §5.14.2)
// ---------------------------------------------------------------------------

/// HPKE `info` domain separator for broadcast-key distribution (§5.14.2).
const BROADCAST_KEY_HPKE_INFO_PREFIX: &[u8] = b"scp-broadcast-key-v1";

/// Builds the HPKE `info` for broadcast-key distribution (spec §5.14.2).
///
/// Format: `"scp-broadcast-key-v1" || BE32(len(context_id)) || context_id || BE32(len(author_did)) || author_did || epoch_BE`.
/// Variable-length fields carry 4-byte big-endian length prefixes (§9.5.1) to
/// prevent boundary-shift ambiguity, matching the sender-key (§9.16.2) and
/// access-key (§9.17.1) `info` constructions. Distinct from those domain
/// separators to prevent cross-protocol key confusion.
#[must_use]
pub fn build_broadcast_key_hpke_info(context_id: &str, author_did: &str, epoch: u64) -> Vec<u8> {
    let ctx = context_id.as_bytes();
    let did = author_did.as_bytes();
    let mut info = Vec::with_capacity(
        BROADCAST_KEY_HPKE_INFO_PREFIX.len() + 4 + ctx.len() + 4 + did.len() + 8,
    );
    info.extend_from_slice(BROADCAST_KEY_HPKE_INFO_PREFIX);
    #[allow(clippy::cast_possible_truncation)] // context_id/DID lengths << u32::MAX
    let ctx_len = ctx.len() as u32;
    info.extend_from_slice(&ctx_len.to_be_bytes());
    info.extend_from_slice(ctx);
    #[allow(clippy::cast_possible_truncation)]
    let did_len = did.len() as u32;
    info.extend_from_slice(&did_len.to_be_bytes());
    info.extend_from_slice(did);
    info.extend_from_slice(&epoch.to_be_bytes());
    info
}

/// Builds the HPKE `aad` for broadcast-key distribution (spec §5.14.2).
///
/// Format: `BE32(len(context_id)) || context_id || BE32(len(author_did)) || author_did || epoch_BE`
/// — the same encoding as the `info`, without the domain-separator prefix.
#[must_use]
pub fn build_broadcast_key_hpke_aad(context_id: &str, author_did: &str, epoch: u64) -> Vec<u8> {
    let ctx = context_id.as_bytes();
    let did = author_did.as_bytes();
    let mut aad = Vec::with_capacity(4 + ctx.len() + 4 + did.len() + 8);
    #[allow(clippy::cast_possible_truncation)] // context_id/DID lengths << u32::MAX
    let ctx_len = ctx.len() as u32;
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(ctx);
    #[allow(clippy::cast_possible_truncation)]
    let did_len = did.len() as u32;
    aad.extend_from_slice(&did_len.to_be_bytes());
    aad.extend_from_slice(did);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

/// HPKE-seals a 32-byte broadcast key to a subscriber's DHKEM(P-256) wrapping
/// pubkey (RFC 9180 Base mode, §5.14.2, 09 §9.5).
///
/// Returns `(ct, enc)` where `ct` is the HPKE ciphertext (`ciphertext || tag`,
/// 48 bytes) and `enc` is the 65-byte HPKE encapsulated key. The AEAD nonce is
/// internal per RFC 9180. `context_id`/`author_did`/`epoch` are bound into both
/// `info` and `aad` to prevent cross-context/cross-author/cross-epoch replay.
///
/// # Errors
///
/// Returns [`SenderKeyError::HpkeEncryptionFailed`] if HPKE sealing fails.
pub fn seal_broadcast_key_to_subscriber(
    broadcast_key: &SenderKey,
    subscriber_wrapping_pub: &P256Point,
    context_id: &str,
    author_did: &str,
    epoch: u64,
) -> Result<(Vec<u8>, P256Point), SenderKeyError> {
    let info = build_broadcast_key_hpke_info(context_id, author_did, epoch);
    let aad = build_broadcast_key_hpke_aad(context_id, author_did, epoch);

    let (enc, ct) = crate::crypto::hpke::p256::seal(
        subscriber_wrapping_pub,
        &info,
        &aad,
        broadcast_key.as_bytes(),
    )
    .map_err(|e| SenderKeyError::HpkeEncryptionFailed(e.to_string()))?;

    Ok((ct, enc))
}

/// HPKE-opens a sealed broadcast key using a software-held P-256 wrapping
/// scalar (RFC 9180 Base mode, §5.14.2, 09 §9.5).
///
/// `enc` is the 65-byte HPKE encapsulated key from
/// [`seal_broadcast_key_to_subscriber`]; it is point-validated before key
/// agreement. Custody-held wrapping keys must use
/// [`crate::crypto::hpke::p256::custody::open_with_external_dh`].
///
/// # Errors
///
/// Returns [`SenderKeyError::HpkeDecryptionFailed`] if `enc` is not a valid
/// P-256 point, the scalar is invalid, HPKE open fails, or the recovered
/// plaintext is not exactly 32 bytes.
pub fn open_broadcast_key(
    sealed: &[u8],
    enc: &P256Point,
    wrapping_secret: &[u8; 32],
    context_id: &str,
    author_did: &str,
    epoch: u64,
) -> Result<SenderKey, SenderKeyError> {
    // Tight, fail-fast length gate: a legitimate sealed broadcast key ciphertext
    // is always exactly 48 bytes (32-byte sealed AES-256 key + 16-byte
    // AES-128-GCM tag). Reject any other length BEFORE the HPKE DH so hostile
    // input cannot drive a wasted key agreement, and so a wrong-length `ct` that
    // slipped past the serde-level bound is caught here as well (defense in
    // depth alongside `SealedBroadcastKey`'s `serde_bounded_bytes`).
    const SEALED_BROADCAST_KEY_CT_LEN: usize = 48;
    if sealed.len() != SEALED_BROADCAST_KEY_CT_LEN {
        return Err(SenderKeyError::HpkeDecryptionFailed(format!(
            "sealed broadcast key ciphertext must be {SEALED_BROADCAST_KEY_CT_LEN} bytes, got {}",
            sealed.len()
        )));
    }

    let info = build_broadcast_key_hpke_info(context_id, author_did, epoch);
    let aad = build_broadcast_key_hpke_aad(context_id, author_did, epoch);

    let plaintext =
        crate::crypto::hpke::p256::open(wrapping_secret, enc.as_bytes(), &info, &aad, sealed)
            .map_err(|e| SenderKeyError::HpkeDecryptionFailed(e.to_string()))?;

    let key_bytes: [u8; 32] = plaintext.as_slice().try_into().map_err(|_| {
        SenderKeyError::HpkeDecryptionFailed(format!(
            "decrypted broadcast key must be 32 bytes, got {}",
            plaintext.len()
        ))
    })?;

    Ok(SenderKey::from_bytes(key_bytes))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use proptest::prelude::*;

    /// Test signing key (deterministic for reproducible tests).
    fn test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0xAA; 32])
    }

    /// Computes a signature over the broadcast signing payload using a test
    /// signing key. This is the test equivalent of calling `KeyCustody::sign`.
    fn test_sign_with_fields(
        sk: &ed25519_dalek::SigningKey,
        fields: &SigningPayloadFields<'_>,
    ) -> ed25519_dalek::Signature {
        let payload = build_broadcast_signing_payload(fields).unwrap();
        sk.sign(&payload)
    }

    /// Encrypts, signs over the ciphertext and seals, as the send path of
    /// `05-contexts.md` §5.14.5 orders it.
    fn seal_signed(
        key: &BroadcastKey,
        sk: &ed25519_dalek::SigningKey,
        payload: &[u8],
        provenance: Option<crate::provenance::DataProvenance>,
    ) -> BroadcastEnvelope {
        let nonce = generate_broadcast_nonce();
        let encrypted_content = encrypt_broadcast(key, payload, &nonce, "test-ctx", 1).unwrap();
        let signature = test_sign_with_fields(
            sk,
            &SigningPayloadFields {
                version: crate::envelope::SCP_PROTOCOL_VERSION,
                context_id: "test-ctx",
                author_did: &key.author_did,
                sequence: 1,
                key_epoch: key.epoch,
                timestamp: 1_700_000_000_000,
                nonce: &nonce,
                encrypted_content: &encrypted_content,
                provenance: provenance.as_ref(),
            },
        );
        let params = SealBroadcastParams {
            context_id: "test-ctx",
            sequence: 1,
            timestamp: 1_700_000_000_000,
            provenance,
            signature: signature.to_bytes(),
        };
        seal_broadcast(key, encrypted_content, &nonce, &params).unwrap()
    }

    /// Seals a broadcast envelope with test defaults.
    fn test_seal(key: &BroadcastKey, payload: &[u8]) -> BroadcastEnvelope {
        seal_signed(key, &test_signing_key(), payload, None)
    }

    /// Opens a broadcast envelope using the trusted (no signature check) path.
    /// Used in tests that focus on AEAD behavior rather than signatures.
    fn test_open(
        key: &BroadcastKey,
        envelope: &BroadcastEnvelope,
    ) -> Result<Vec<u8>, SenderKeyError> {
        open_broadcast_trusted(key, envelope)
    }

    // -----------------------------------------------------------------------
    // Key generation tests
    // -----------------------------------------------------------------------

    #[test]
    fn generate_broadcast_key_produces_32_byte_key() {
        let key = generate_broadcast_key("did:dht:alice");
        assert_eq!(key.key().as_bytes().len(), 32);
    }

    #[test]
    fn generate_broadcast_key_starts_at_epoch_zero() {
        let key = generate_broadcast_key("did:dht:alice");
        assert_eq!(key.epoch(), 0);
    }

    #[test]
    fn generate_broadcast_key_stores_author_did() {
        let key = generate_broadcast_key("did:dht:alice");
        assert_eq!(key.author_did(), "did:dht:alice");
    }

    #[test]
    fn generate_broadcast_key_produces_distinct_keys() {
        let key1 = generate_broadcast_key("did:dht:alice");
        let key2 = generate_broadcast_key("did:dht:alice");
        assert_ne!(key1.key().as_bytes(), key2.key().as_bytes());
    }

    #[test]
    fn broadcast_key_debug_redacts_material() {
        let key = generate_broadcast_key("did:dht:alice");
        let debug = format!("{key:?}");
        assert!(debug.contains("REDACTED"));
        assert!(debug.contains("did:dht:alice"));
        assert!(debug.contains("epoch: 0"));
    }

    // -----------------------------------------------------------------------
    // Key rotation tests
    // -----------------------------------------------------------------------

    #[test]
    fn rotate_broadcast_key_increments_epoch() {
        let key = generate_broadcast_key("did:dht:alice");
        let (rotated, _advance) = rotate_broadcast_key(&key, 1_000_000).unwrap();
        assert_eq!(rotated.epoch(), 1);
    }

    #[test]
    fn rotate_broadcast_key_generates_new_key_material() {
        let key = generate_broadcast_key("did:dht:alice");
        let (rotated, _advance) = rotate_broadcast_key(&key, 1_000_000).unwrap();
        assert_ne!(key.key().as_bytes(), rotated.key().as_bytes());
    }

    #[test]
    fn rotate_broadcast_key_preserves_author_did() {
        let key = generate_broadcast_key("did:dht:alice");
        let (rotated, _advance) = rotate_broadcast_key(&key, 1_000_000).unwrap();
        assert_eq!(rotated.author_did(), "did:dht:alice");
    }

    #[test]
    fn rotate_broadcast_key_emits_epoch_advance_event() {
        let key = generate_broadcast_key("did:dht:alice");
        let (_rotated, advance) = rotate_broadcast_key(&key, 1_000_000).unwrap();
        assert_eq!(advance.author_did, "did:dht:alice");
        assert_eq!(advance.new_epoch, 1);
        assert_eq!(advance.timestamp, 1_000_000);
    }

    #[test]
    fn rotate_broadcast_key_successive_rotations() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let (key1, adv1) = rotate_broadcast_key(&key0, 1_000).unwrap();
        let (key2, adv2) = rotate_broadcast_key(&key1, 2_000).unwrap();
        let (key3, adv3) = rotate_broadcast_key(&key2, 3_000).unwrap();

        assert_eq!(key1.epoch(), 1);
        assert_eq!(key2.epoch(), 2);
        assert_eq!(key3.epoch(), 3);

        assert_eq!(adv1.new_epoch, 1);
        assert_eq!(adv2.new_epoch, 2);
        assert_eq!(adv3.new_epoch, 3);

        assert_ne!(key0.key().as_bytes(), key1.key().as_bytes());
        assert_ne!(key1.key().as_bytes(), key2.key().as_bytes());
        assert_ne!(key2.key().as_bytes(), key3.key().as_bytes());
    }

    #[test]
    fn rotate_broadcast_key_rejects_epoch_overflow() {
        let key = BroadcastKey {
            key: super::super::generate_sender_key(),
            epoch: u64::MAX,
            author_did: "did:dht:alice".to_owned(),
        };
        let result = rotate_broadcast_key(&key, 1_000_000);
        assert!(matches!(result, Err(SenderKeyError::EpochOverflow)));
    }

    // -----------------------------------------------------------------------
    // BroadcastKeyEpochAdvance serialization tests
    // -----------------------------------------------------------------------

    #[test]
    fn epoch_advance_serialization_roundtrip() {
        let advance = BroadcastKeyEpochAdvance {
            author_did: "did:dht:alice".to_owned(),
            new_epoch: 42,
            timestamp: 1_700_000_000_000,
        };
        let json = serde_json::to_string(&advance).unwrap();
        let deserialized: BroadcastKeyEpochAdvance = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, advance);
    }

    #[test]
    fn epoch_advance_msgpack_serialization_roundtrip() {
        let advance = BroadcastKeyEpochAdvance {
            author_did: "did:dht:bob".to_owned(),
            new_epoch: 7,
            timestamp: 1_700_000_000_000,
        };
        let bytes = rmp_serde::to_vec(&advance).unwrap();
        let deserialized: BroadcastKeyEpochAdvance = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(deserialized, advance);
    }

    // -----------------------------------------------------------------------
    // Seal / open roundtrip tests
    // -----------------------------------------------------------------------

    #[test]
    fn seal_open_roundtrip_succeeds() {
        let key = generate_broadcast_key("did:dht:alice");
        let plaintext = b"hello broadcast world";
        let envelope = test_seal(&key, plaintext);

        assert_eq!(envelope.author_did, "did:dht:alice");
        assert_eq!(envelope.key_epoch, 0);

        let decrypted = test_open(&key, &envelope).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn seal_open_empty_payload() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"");
        let decrypted = test_open(&key, &envelope).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn open_with_wrong_epoch_fails() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key0, b"secret");

        let (key1, _advance) = rotate_broadcast_key(&key0, 1_000).unwrap();

        let result = test_open(&key1, &envelope);
        assert!(matches!(
            result,
            Err(SenderKeyError::EpochMismatch {
                expected: 1,
                actual: 0
            })
        ));
    }

    #[test]
    fn open_with_wrong_key_fails() {
        let key_alice = generate_broadcast_key("did:dht:alice");
        let key_bob = generate_broadcast_key("did:dht:bob");
        let envelope = test_seal(&key_alice, b"alice only");

        let wrong_key = BroadcastKey {
            key: key_bob.key.clone(),
            epoch: 0,
            author_did: key_alice.author_did.clone(),
        };
        let result = test_open(&wrong_key, &envelope);
        assert!(matches!(result, Err(SenderKeyError::AuthenticationFailed)));
    }

    #[test]
    fn open_with_tampered_ciphertext_fails() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut envelope = test_seal(&key, b"tamper test");

        if !envelope.encrypted_content.is_empty() {
            envelope.encrypted_content[0] ^= 0xFF;
        }

        let result = test_open(&key, &envelope);
        assert!(matches!(result, Err(SenderKeyError::AuthenticationFailed)));
    }

    #[test]
    fn open_with_empty_ciphertext_fails() {
        // With nonce as a separate field, encrypted_content can be empty
        // but decryption will still fail due to AEAD tag verification.
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = BroadcastEnvelope {
            version: crate::envelope::SCP_PROTOCOL_VERSION,
            context_id: "test-ctx".to_owned(),
            author_did: "did:dht:alice".to_owned(),
            sequence: 1,
            timestamp: 1_700_000_000_000,
            key_epoch: 0,
            provenance: None,
            signature: [0u8; 64],
            nonce: [0u8; 12],
            encrypted_content: vec![],
        };
        let result = test_open(&key, &envelope);
        assert!(matches!(result, Err(SenderKeyError::AuthenticationFailed)));
    }

    #[test]
    fn seal_produces_ciphertext_plus_tag() {
        let key = generate_broadcast_key("did:dht:alice");
        let plaintext = b"size check";
        let envelope = test_seal(&key, plaintext);
        // Nonce is now a separate field; encrypted_content = ciphertext + 16-byte tag.
        assert_eq!(envelope.nonce.len(), NONCE_SIZE);
        assert_eq!(envelope.encrypted_content.len(), plaintext.len() + 16);
    }

    #[test]
    fn seal_open_after_rotation_with_correct_key() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let (key1, _advance) = rotate_broadcast_key(&key0, 1_000).unwrap();

        let envelope = seal_signed(&key1, &test_signing_key(), b"post-rotation", None);
        assert_eq!(envelope.key_epoch, 1);

        let decrypted = test_open(&key1, &envelope).unwrap();
        assert_eq!(decrypted, b"post-rotation");
    }

    #[test]
    fn broadcast_envelope_serialization_roundtrip() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"serde test");

        let json = serde_json::to_string(&envelope).unwrap();
        let deserialized: BroadcastEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, envelope);
    }

    // -----------------------------------------------------------------------
    // AAD tampering detection tests (issue #228)
    // -----------------------------------------------------------------------

    #[test]
    fn open_with_tampered_author_did_fails() {
        // Seal with Alice's key, then forge the envelope's author_did to Bob.
        // The AAD mismatch must cause AEAD tag verification to fail.
        let key_alice = generate_broadcast_key("did:dht:alice");
        let mut forged_envelope = test_seal(&key_alice, b"alice's message");

        // Forge: change author_did in the envelope but keep everything else.
        forged_envelope.author_did = "did:dht:bob".to_owned();

        // Open with a key that has the forged author_did (same key material,
        // same epoch) to match the envelope's metadata. The AAD will differ
        // because the DID bytes are different (bob vs alice).
        let forged_key = BroadcastKey {
            key: key_alice.key.clone(),
            epoch: 0,
            author_did: "did:dht:bob".to_owned(),
        };
        let result = test_open(&forged_key, &forged_envelope);
        assert!(
            matches!(result, Err(SenderKeyError::AuthenticationFailed)),
            "tampered author_did must cause AEAD failure, got {result:?}"
        );
    }

    #[test]
    fn open_with_tampered_key_epoch_fails() {
        // Seal at epoch 0, then forge the envelope to claim epoch 5.
        // Create a key at epoch 5 with the same key material.
        // The AAD mismatch must cause AEAD tag verification to fail.
        let key = generate_broadcast_key("did:dht:alice");
        let mut forged_envelope = test_seal(&key, b"epoch zero content");

        // Forge: change key_epoch in the envelope.
        forged_envelope.key_epoch = 5;

        // Create a key with epoch 5 but same key material (simulating an
        // attacker who has the key bytes and wants to replay at a different
        // epoch).
        let forged_key = BroadcastKey {
            key: key.key.clone(),
            epoch: 5,
            author_did: "did:dht:alice".to_owned(),
        };
        let result = test_open(&forged_key, &forged_envelope);
        assert!(
            matches!(result, Err(SenderKeyError::AuthenticationFailed)),
            "tampered key_epoch must cause AEAD failure, got {result:?}"
        );
    }

    #[test]
    fn open_with_tampered_context_id_fails() {
        // Seal with context "test-ctx", then forge the envelope's context_id.
        // The AAD mismatch must cause AEAD tag verification to fail.
        let key = generate_broadcast_key("did:dht:alice");
        let mut forged_envelope = test_seal(&key, b"context check");

        // Forge: change context_id in the envelope.
        forged_envelope.context_id = "wrong-ctx".to_owned();

        let result = test_open(&key, &forged_envelope);
        assert!(
            matches!(result, Err(SenderKeyError::AuthenticationFailed)),
            "tampered context_id must cause AEAD failure, got {result:?}"
        );
    }

    #[test]
    fn open_with_tampered_sequence_fails() {
        // Seal with sequence 1, then forge the envelope's sequence.
        // The AAD mismatch must cause AEAD tag verification to fail.
        let key = generate_broadcast_key("did:dht:alice");
        let mut forged_envelope = test_seal(&key, b"sequence check");

        // Forge: change sequence in the envelope.
        forged_envelope.sequence = 999;

        let result = test_open(&key, &forged_envelope);
        assert!(
            matches!(result, Err(SenderKeyError::AuthenticationFailed)),
            "tampered sequence must cause AEAD failure, got {result:?}"
        );
    }

    #[test]
    fn open_with_both_author_and_epoch_tampered_fails() {
        // Seal as Alice at epoch 0, forge to Bob at epoch 3.
        let key_alice = generate_broadcast_key("did:dht:alice");
        let mut forged_envelope = test_seal(&key_alice, b"double forge test");

        forged_envelope.author_did = "did:dht:mallory".to_owned();
        forged_envelope.key_epoch = 3;

        let forged_key = BroadcastKey {
            key: key_alice.key.clone(),
            epoch: 3,
            author_did: "did:dht:mallory".to_owned(),
        };
        let result = test_open(&forged_key, &forged_envelope);
        assert!(
            matches!(result, Err(SenderKeyError::AuthenticationFailed)),
            "tampered author_did + key_epoch must cause AEAD failure, got {result:?}"
        );
    }

    #[test]
    fn aad_binding_verified_on_build_broadcast_aad() {
        // Verify the AAD construction is deterministic and uses the
        // length-prefixed binary format:
        //   [4-byte ctx_id len (BE)][ctx_id bytes][4-byte DID len (BE)][DID bytes][8-byte epoch (BE)][8-byte sequence (BE)]
        let aad = build_broadcast_aad("test-ctx", "did:dht:alice", 42, 7);
        let ctx_bytes = b"test-ctx";
        let did_bytes = b"did:dht:alice";
        let mut expected = Vec::new();
        expected.extend_from_slice(&(ctx_bytes.len() as u32).to_be_bytes());
        expected.extend_from_slice(ctx_bytes);
        expected.extend_from_slice(&(did_bytes.len() as u32).to_be_bytes());
        expected.extend_from_slice(did_bytes);
        expected.extend_from_slice(&42_u64.to_be_bytes());
        expected.extend_from_slice(&7_u64.to_be_bytes());
        assert_eq!(aad, expected);

        let aad_zero = build_broadcast_aad("ctx-0", "did:dht:bob", 0, 0);
        let ctx_bytes_0 = b"ctx-0";
        let did_bytes_bob = b"did:dht:bob";
        let mut expected_zero = Vec::new();
        expected_zero.extend_from_slice(&(ctx_bytes_0.len() as u32).to_be_bytes());
        expected_zero.extend_from_slice(ctx_bytes_0);
        expected_zero.extend_from_slice(&(did_bytes_bob.len() as u32).to_be_bytes());
        expected_zero.extend_from_slice(did_bytes_bob);
        expected_zero.extend_from_slice(&0_u64.to_be_bytes());
        expected_zero.extend_from_slice(&0_u64.to_be_bytes());
        assert_eq!(aad_zero, expected_zero);

        let aad_max = build_broadcast_aad("ctx-max", "did:dht:charlie", u64::MAX, u64::MAX);
        let ctx_bytes_max = b"ctx-max";
        let did_bytes_charlie = b"did:dht:charlie";
        let mut expected_max = Vec::new();
        expected_max.extend_from_slice(&(ctx_bytes_max.len() as u32).to_be_bytes());
        expected_max.extend_from_slice(ctx_bytes_max);
        expected_max.extend_from_slice(&(did_bytes_charlie.len() as u32).to_be_bytes());
        expected_max.extend_from_slice(did_bytes_charlie);
        expected_max.extend_from_slice(&u64::MAX.to_be_bytes());
        expected_max.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(aad_max, expected_max);
    }

    #[test]
    fn aad_empty_fields_produces_correct_binary_layout() {
        // Empty context_id and DID: 4-byte zero length + 4-byte zero length + 8-byte epoch + 8-byte sequence.
        let aad = build_broadcast_aad("", "", 42, 1);
        let mut expected = Vec::new();
        expected.extend_from_slice(&0_u32.to_be_bytes()); // context_id len
        expected.extend_from_slice(&0_u32.to_be_bytes()); // did len
        expected.extend_from_slice(&42_u64.to_be_bytes()); // epoch
        expected.extend_from_slice(&1_u64.to_be_bytes()); // sequence
        assert_eq!(
            aad, expected,
            "empty context_id + DID must produce [4-byte zero len][4-byte zero len][8-byte epoch BE][8-byte sequence BE]"
        );
    }

    #[test]
    fn seal_open_roundtrip_with_colons_in_did() {
        // DIDs naturally contain colons (did:web:example.com:path:sub).
        // The length-prefixed binary AAD format must handle this without
        // ambiguity. This was the original bug: colon-delimited string
        // AAD was unparseable for DIDs containing colons.
        let key = generate_broadcast_key("did:web:example.com:path:sub");
        let plaintext = b"colon-heavy DID roundtrip";
        let envelope = test_seal(&key, plaintext);
        let decrypted = test_open(&key, &envelope).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn seal_open_with_signature_verification() {
        // Full roundtrip with `Ed25519` signature verification via open_broadcast.
        let key = generate_broadcast_key("did:dht:alice");
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let envelope = seal_signed(&key, &sk, b"signed message", None);
        let decrypted = open_broadcast(&key, &envelope, &vk).unwrap();
        assert_eq!(decrypted, b"signed message");
    }

    /// The eight-field preimage main signed before the content binding:
    /// `version`, `context_id`, `author_did`, `sequence`, `key_epoch`,
    /// `timestamp`, `nonce`, `provenance_hash`.
    fn old_field_list_payload(envelope: &BroadcastEnvelope) -> [u8; 32] {
        use crate::crypto::canonical::{CanonicalField, canonical_hash};
        let provenance_hash = compute_provenance_hash(envelope.provenance.as_ref()).unwrap();
        canonical_hash(
            "SCP-BROADCAST-ENVELOPE-V1:",
            &[
                CanonicalField::U16(envelope.version),
                CanonicalField::VarBytes(envelope.context_id.as_bytes()),
                CanonicalField::VarBytes(envelope.author_did.as_bytes()),
                CanonicalField::U64(envelope.sequence),
                CanonicalField::U64(envelope.key_epoch),
                CanonicalField::U64(envelope.timestamp),
                CanonicalField::RawBytes(&envelope.nonce),
                CanonicalField::Fixed32(&provenance_hash),
            ],
        )
        .unwrap()
    }

    #[test]
    fn a_signature_over_the_old_field_list_fails() {
        let key = generate_broadcast_key("did:dht:alice");
        let sk = test_signing_key();
        let mut envelope = test_seal(&key, b"old list");
        envelope.signature = sk.sign(&old_field_list_payload(&envelope)).to_bytes();
        assert!(matches!(
            open_broadcast(&key, &envelope, &sk.verifying_key()),
            Err(SenderKeyError::VerificationFailed(_))
        ));
    }

    /// A broadcast-key holder re-encrypts chosen plaintext under the
    /// author's nonce, AAD and epoch, so the AEAD tag verifies, and keeps
    /// every other field and the author's signature: the signature fails.
    #[test]
    fn swapping_encrypted_content_under_a_valid_signature_fails() {
        let key = generate_broadcast_key("did:dht:alice");
        let sk = test_signing_key();
        let mut envelope = test_seal(&key, b"author's words");
        envelope.encrypted_content = encrypt_broadcast(
            &key,
            b"holder's words",
            &envelope.nonce,
            &envelope.context_id,
            envelope.sequence,
        )
        .unwrap();
        assert_eq!(
            test_open(&key, &envelope).unwrap(),
            b"holder's words",
            "the swapped ciphertext passes the AEAD"
        );
        assert!(matches!(
            open_broadcast(&key, &envelope, &sk.verifying_key()),
            Err(SenderKeyError::VerificationFailed(_))
        ));
    }

    /// The preimage takes `SHA-256(0x00)` bare for absent provenance and the
    /// provenance hash when present, and the two differ.
    #[test]
    fn the_preimage_binds_provenance_presence() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"provenance");
        let absent = build_broadcast_signing_payload(&SigningPayloadFields::of(&envelope)).unwrap();
        let provenance = crate::provenance::DataProvenance {
            source_context: "ctx:origin".to_owned(),
            source_type: crate::provenance::SourceType::Persistent,
            counterparties: Vec::new(),
            purpose: None,
            discovery_method: crate::provenance::DiscoveryMethod::SharedContext(
                "ctx:shared".to_owned(),
            ),
            age: std::time::Duration::from_mins(1),
            memory_scope: crate::context::params::MemoryScope::Full,
            chain_depth: 0,
            chain_path: None,
            payment_amount: None,
            payment_adapter: None,
            payment_receipt_id: None,
        };
        let mut with = envelope.clone();
        with.provenance = Some(provenance);
        let present = build_broadcast_signing_payload(&SigningPayloadFields::of(&with)).unwrap();
        assert_ne!(absent, present);
        assert_eq!(
            broadcast_envelope_digest(&SigningPayloadFields::of(&envelope))
                .unwrap()
                .as_bytes(),
            &absent
        );
    }

    #[test]
    fn open_with_wrong_verifying_key_fails() {
        // Seal with one key, try to verify with a different key.
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"wrong key test");

        let wrong_signing = ed25519_dalek::SigningKey::from_bytes(&[0xBB; 32]);
        let wrong_verifying = wrong_signing.verifying_key();

        let result = open_broadcast(&key, &envelope, &wrong_verifying);
        assert!(
            matches!(result, Err(SenderKeyError::VerificationFailed(_))),
            "wrong verifying key must fail, got {result:?}"
        );
    }

    #[test]
    fn replay_detector_accepts_increasing_sequences() {
        let mut detector = BroadcastReplayDetector::new();
        assert!(detector.check_and_advance("did:dht:alice", 1, 1000));
        assert!(detector.check_and_advance("did:dht:alice", 2, 2000));
        assert!(detector.check_and_advance("did:dht:alice", 5, 5000));
        assert_eq!(detector.last_seen("did:dht:alice"), Some(5));
    }

    #[test]
    fn replay_detector_rejects_duplicate_and_old_sequences() {
        let mut detector = BroadcastReplayDetector::new();
        assert!(detector.check_and_advance("did:dht:alice", 3, 3000));
        assert!(!detector.check_and_advance("did:dht:alice", 3, 3000)); // duplicate
        assert!(!detector.check_and_advance("did:dht:alice", 1, 1000)); // old
        assert!(detector.check_and_advance("did:dht:alice", 4, 4000)); // new
    }

    #[test]
    fn replay_detector_tracks_authors_independently() {
        let mut detector = BroadcastReplayDetector::new();
        assert!(detector.check_and_advance("did:dht:alice", 1, 1000));
        assert!(detector.check_and_advance("did:dht:bob", 1, 1000));
        assert!(!detector.check_and_advance("did:dht:alice", 1, 1000));
        assert!(detector.check_and_advance("did:dht:bob", 2, 2000));
    }

    #[test]
    fn replay_detector_evicts_oldest_when_full() {
        let mut detector = BroadcastReplayDetector::new();
        // Fill to capacity.
        for i in 0..super::REPLAY_DETECTOR_MAX_AUTHORS {
            assert!(detector.check_and_advance(&format!("did:dht:author-{i}"), 1, i as u64));
        }
        // The oldest entry (timestamp 0 = "did:dht:author-0") should be evicted.
        assert!(detector.check_and_advance("did:dht:new-author", 1, 20_000));
        assert_eq!(detector.last_seen("did:dht:author-0"), None);
        assert_eq!(detector.last_seen("did:dht:new-author"), Some(1));
    }

    // -----------------------------------------------------------------------
    // Deserialization size limit tests (#347)
    // -----------------------------------------------------------------------

    #[test]
    fn oversized_broadcast_envelope_rejected_on_deser() {
        // A BroadcastEnvelope with >512 KiB encrypted_content must be rejected
        // during deserialization to prevent OOM from untrusted input (#347).
        //
        // We construct a valid-shaped envelope with 1 MiB of encrypted_content,
        // serialize it to `MessagePack` (which is the wire format), then verify
        // that deserialization fails with the bounded-bytes error.
        use crate::serde_util::BOUNDED_BYTES_MAX;

        // Build a helper struct that serializes the same field names but uses
        // raw serde_bytes (no bound) so we can create the oversized payload.
        #[derive(serde::Serialize)]
        struct UnboundedEnvelope {
            context_id: String,
            author_did: String,
            sequence: u64,
            timestamp: u64,
            key_epoch: u64,
            provenance: Option<()>,
            #[serde(with = "crate::serde_util::serde_signature_64")]
            signature: [u8; 64],
            #[serde(with = "super::serde_nonce")]
            nonce: [u8; 12],
            #[serde(with = "serde_bytes")]
            encrypted_content: Vec<u8>,
        }

        let oversized = UnboundedEnvelope {
            context_id: "ctx-test".to_owned(),
            author_did: "did:dht:test".to_owned(),
            sequence: 0,
            timestamp: 0,
            key_epoch: 0,
            provenance: None,
            signature: [0u8; 64],
            nonce: [0u8; 12],
            encrypted_content: vec![0xAB; BOUNDED_BYTES_MAX + 1],
        };

        let serialized = rmp_serde::to_vec_named(&oversized).unwrap();
        let result = rmp_serde::from_slice::<BroadcastEnvelope>(&serialized);
        assert!(result.is_err(), "should reject >512 KiB encrypted_content");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("exceeds"),
            "error should mention size limit: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // Forward compatibility: unknown fields ignored (§13.5.1, #593)
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::unwrap_used)]
    fn broadcast_envelope_ignores_unknown_fields() {
        // Spec §13.5.1 mandates that implementations MUST ignore unknown
        // fields for forward compatibility. Verify that injecting an unknown
        // field into the serialized representation does NOT cause
        // deserialization to fail.
        let key = generate_broadcast_key("did:dht:fwd-compat-test");
        let envelope = test_seal(&key, b"fwd-compat-payload");

        // Serialize to JSON Value (all custom serde modules support JSON).
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&envelope).unwrap()).unwrap();
        map.insert("future_protocol_field".into(), "v2-data".into());

        let result = serde_json::from_value::<BroadcastEnvelope>(serde_json::Value::Object(map));
        assert!(
            result.is_ok(),
            "wire-format types must ignore unknown fields per §13.5.1: {:?}",
            result.unwrap_err()
        );
        let decoded = result.unwrap();
        assert_eq!(decoded.context_id, envelope.context_id);
        assert_eq!(decoded.author_did, envelope.author_did);
        assert_eq!(decoded.sequence, envelope.sequence);
    }

    // -----------------------------------------------------------------------
    // Property-based tests
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // validate_broadcast_version tests (#628 F3)
    // -----------------------------------------------------------------------

    #[test]
    fn validate_broadcast_version_exact_match_returns_exact() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"version test");
        // Default version is SCP_PROTOCOL_VERSION (0x0100) — exact match.
        let result = validate_broadcast_version(&envelope);
        assert!(result.is_ok());
        assert_eq!(
            result.unwrap(),
            crate::envelope::VersionCompatibility::Exact
        );
    }

    #[test]
    fn validate_broadcast_version_degraded_mode_same_major_different_minor() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut envelope = test_seal(&key, b"degraded test");
        // SCP/1.3 — same major (1), different minor (3 vs 0).
        envelope.version = 0x0103;
        let result = validate_broadcast_version(&envelope);
        assert!(result.is_ok());
        match result.unwrap() {
            crate::envelope::VersionCompatibility::DegradedMode {
                local_minor,
                remote_minor,
            } => {
                assert_eq!(local_minor, 0);
                assert_eq!(remote_minor, 3);
            }
            crate::envelope::VersionCompatibility::Exact => {
                panic!("expected DegradedMode, got Exact");
            }
        }
    }

    #[test]
    fn validate_broadcast_version_different_major_rejected() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut envelope = test_seal(&key, b"reject test");
        // SCP/2.0 — different major version.
        envelope.version = 0x0200;
        let result = validate_broadcast_version(&envelope);
        assert!(result.is_err());
        assert!(
            matches!(
                result.unwrap_err(),
                SenderKeyError::UnsupportedVersion { version: 0x0200 }
            ),
            "major version 2 must be rejected"
        );
    }

    #[test]
    fn open_broadcast_rejects_incompatible_major_version() {
        // Verify that open_broadcast rejects major version mismatch
        // via the wired-in validate_broadcast_version call (#628 F0).
        let key = generate_broadcast_key("did:dht:alice");
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let mut envelope = test_seal(&key, b"version gate test");
        envelope.version = 0x0200;
        let result = open_broadcast(&key, &envelope, &vk);
        assert!(
            matches!(
                result,
                Err(SenderKeyError::UnsupportedVersion { version: 0x0200 })
            ),
            "open_broadcast must reject major version 2, got {result:?}"
        );
    }

    #[test]
    fn open_broadcast_trusted_rejects_incompatible_major_version() {
        // Verify that open_broadcast_trusted rejects major version mismatch
        // via the wired-in validate_broadcast_version call (#628 F0).
        let key = generate_broadcast_key("did:dht:alice");
        let mut envelope = test_seal(&key, b"trusted version gate test");
        envelope.version = 0x0200;
        let result = open_broadcast_trusted(&key, &envelope);
        assert!(
            matches!(
                result,
                Err(SenderKeyError::UnsupportedVersion { version: 0x0200 })
            ),
            "open_broadcast_trusted must reject major version 2, got {result:?}"
        );
    }

    proptest! {
        #[test]
        #[allow(clippy::unwrap_used)]
        fn seal_open_roundtrip_arbitrary_payload(
            plaintext in proptest::collection::vec(any::<u8>(), 0..2048)
        ) {
            let key = generate_broadcast_key("did:dht:proptest");
            // test_seal handles nonce generation and signing internally
            let envelope = test_seal(&key, &plaintext);
            let decrypted = test_open(&key, &envelope).unwrap();
            prop_assert_eq!(plaintext, decrypted);
        }
    }

    // -------------------------------------------------------------------
    // Broadcast key distribution (RFC 9180 HPKE, §5.14.2)
    // -------------------------------------------------------------------

    #[test]
    fn broadcast_key_hpke_distribution_roundtrip() {
        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();

        // ct is exactly 48 bytes: 32-byte key + 16-byte AEAD tag.
        assert_eq!(ct.len(), 48);

        let recovered = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();
        assert_eq!(recovered.as_bytes(), key.key().as_bytes());
    }

    #[test]
    fn broadcast_key_hpke_rejects_wrong_context() {
        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-A",
            "did:dht:author",
            0,
        )
        .unwrap();

        // Open under a different context_id — wrong info/aad → AEAD failure.
        let result = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-B",
            "did:dht:author",
            0,
        );
        assert!(result.is_err(), "wrong context should fail HPKE open");
    }

    #[test]
    fn broadcast_key_hpke_info_distinct_from_sender_key() {
        // Domain separation: broadcast-key info prefix must differ from the
        // sender-key prefix so a sender-key ciphertext cannot open as a
        // broadcast key over the same keypair.
        let info = build_broadcast_key_hpke_info("ctx", "did:dht:author", 1);
        assert!(info.starts_with(b"scp-broadcast-key-v1"));
        assert!(!info.starts_with(b"scp-sender-key-v1"));
    }

    #[test]
    fn broadcast_key_hpke_info_length_prefixes_prevent_boundary_shift() {
        // ("ab", "c") and ("a", "bc") must produce distinct info despite the
        // same concatenated bytes — length prefixes disambiguate.
        let a = build_broadcast_key_hpke_info("ab", "c", 0);
        let b = build_broadcast_key_hpke_info("a", "bc", 0);
        assert_ne!(a, b);
    }

    #[test]
    fn broadcast_key_hpke_rejects_tampered_ciphertext() {
        // Flipping a single ciphertext bit must make the AEAD open fail.

        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (mut ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();

        ct[0] ^= 0x01;

        let result = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            0,
        );
        assert!(result.is_err(), "tampered ciphertext must fail HPKE open");
    }

    #[test]
    fn broadcast_key_hpke_rejects_tampered_enc() {
        // Flipping a bit of the encapsulated key changes the recovered DH
        // shared secret, so the AEAD open must fail.

        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();

        // A malformed enc cannot be a `P256Point`; substitute another valid point.
        let tampered =
            P256Point::try_from(scp_crypto::p256::testing::valid_uncompressed_point(7)).unwrap();
        assert_ne!(tampered, enc);

        let result = open_broadcast_key(
            &ct,
            &tampered,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            0,
        );
        assert!(result.is_err(), "tampered enc must fail HPKE open");
    }

    #[test]
    fn broadcast_key_hpke_rejects_wrong_recipient() {
        // Sealing to subscriber A's pubkey and opening with subscriber B's
        // secret must fail: B's DH yields a different shared secret.

        let key = generate_broadcast_key("did:dht:author");

        let recipient_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let recipient_pub = recipient_secret.public_key();
        let intruder_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&recipient_pub),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();

        let result = open_broadcast_key(
            &ct,
            &enc,
            &intruder_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            0,
        );
        assert!(
            result.is_err(),
            "opening with the wrong recipient secret must fail HPKE open"
        );
    }

    #[test]
    fn broadcast_key_hpke_rejects_sender_key_domain_ciphertext() {
        // Real cross-path domain separation: seal a 32-byte payload using the
        // SENDER-KEY info/aad builders, then attempt to open it with the
        // BROADCAST info/aad. The AEAD must reject the mismatched info/aad —
        // this proves enforcement at the ciphertext level, not just that the
        // two info strings differ.

        use super::super::key_protocol_verify::{
            build_hpke_aad as build_sender_key_hpke_aad,
            build_hpke_info as build_sender_key_hpke_info,
        };

        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let payload = [0x42u8; 32];

        // Seal under the SENDER-KEY domain (different info prefix + aad).
        let sender_info = build_sender_key_hpke_info("ctx-broadcast", "did:dht:author", 0);
        let sender_aad = build_sender_key_hpke_aad("ctx-broadcast", "did:dht:author", 0);
        let (enc, ct) = crate::crypto::hpke::p256::seal(
            &P256Point::from(&subscriber_pub),
            &sender_info,
            &sender_aad,
            &payload,
        )
        .unwrap();

        // Attempt to open it as a BROADCAST key (broadcast info/aad) on the
        // same keypair + enc + ct. The AEAD must reject the wrong info/aad.
        let result = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            0,
        );
        assert!(
            result.is_err(),
            "a sender-key-domain ciphertext must not open as a broadcast key"
        );
    }

    #[test]
    fn broadcast_key_hpke_rejects_wrong_length_sealed() {
        // The fail-fast 48-byte length gate must fire BEFORE the HPKE DH for any
        // `sealed` that is not exactly 48 bytes. Both a too-short (47) and a
        // too-long (49) buffer must be rejected with the length-gate message,
        // not the slower AEAD-failure path. A valid 65-byte `enc` point and a
        // dummy wrapping secret are supplied to prove the gate is reached purely
        // on length, independent of any key agreement.
        let enc =
            P256Point::try_from(scp_crypto::p256::testing::valid_uncompressed_point(0)).unwrap();
        let wrapping_secret = [7u8; 32];

        for bad_len in [47usize, 49usize] {
            let sealed = vec![0u8; bad_len];
            let result = open_broadcast_key(
                &sealed,
                &enc,
                &wrapping_secret,
                "ctx-broadcast",
                "did:dht:author",
                0,
            );
            let err = result.expect_err("non-48-byte sealed key must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("48 bytes"),
                "expected length-gate message mentioning \"48 bytes\" for len {bad_len}, got: {msg}"
            );
            assert!(
                msg.contains(&bad_len.to_string()),
                "length-gate message should report the actual length {bad_len}, got: {msg}"
            );
        }
    }

    #[test]
    fn broadcast_key_hpke_rejects_wrong_epoch() {
        // The epoch is bound into the HPKE info/aad. Sealing at epoch N and
        // opening at epoch N+1 (same context/author/keys) must fail the AEAD.

        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-broadcast",
            "did:dht:author",
            0,
        )
        .unwrap();

        // Open under a different epoch — wrong info/aad → AEAD failure.
        let result = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:author",
            1,
        );
        assert!(result.is_err(), "wrong epoch should fail HPKE open");
    }

    #[test]
    fn broadcast_key_hpke_rejects_wrong_author() {
        // The author DID is bound into the HPKE info/aad. Sealing for one author
        // and opening as another (same context/epoch/keys) must fail the AEAD.

        let key = generate_broadcast_key("did:dht:author");
        let subscriber_secret = scp_crypto::p256::P256SecretKey::random(&mut OsRng);
        let subscriber_pub = subscriber_secret.public_key();

        let (ct, enc) = seal_broadcast_key_to_subscriber(
            key.key(),
            &P256Point::from(&subscriber_pub),
            "ctx-broadcast",
            "did:dht:alice",
            0,
        )
        .unwrap();

        // Open under a different author_did — wrong info/aad → AEAD failure.
        let result = open_broadcast_key(
            &ct,
            &enc,
            &subscriber_secret.to_scalar_bytes(),
            "ctx-broadcast",
            "did:dht:bob",
            0,
        );
        assert!(result.is_err(), "wrong author should fail HPKE open");
    }

    /// Spec §25 Vector 35: `DataProvenance` -> `provenance_hash` KAT.
    ///
    /// Pins the canonical provenance-hash encoding
    /// (`SHA-256(rmp_serde::to_vec(DataProvenance))`, §24.3.3) against a fully
    /// populated `DataProvenance` value. This is the same hash the FFI
    /// event-log provenance sites record for `ProvenanceAttached` /
    /// `ProvenanceReceived`, so a byte change here signals a cross-layer
    /// provenance-hash divergence. The counterparties are the §25.1 fixture
    /// identifiers alice and bob. `scripts/gen-test-vectors-p256.py` encodes
    /// the same value with its own `MessagePack` writer and self-gates on the
    /// hash asserted here.
    #[test]
    fn vector_35_data_provenance_hash_kat() {
        use crate::economy::types::Amount;
        use crate::provenance::{DataProvenance, DiscoveryMethod, SourceType};

        let provenance = DataProvenance {
            source_context: "ctx-kat-provenance".to_string(),
            source_type: SourceType::Persistent,
            counterparties: vec![
                "scp:nog6fhpyfhhmerfnq7ggtjk4m7hme7rkfovqrce2jnecf7tdu54q".into(),
                "scp:gnv52mckv7p7qq5zgbetmtpnglpjrtr5nurq66dxczjzqs3f2k2a".into(),
            ],
            purpose: Some("kat".to_string()),
            discovery_method: DiscoveryMethod::SharedContext("ctx-shared".to_string()),
            age: std::time::Duration::from_mins(5),
            memory_scope: crate::context::params::MemoryScope::Full,
            chain_depth: 1,
            chain_path: Some(vec!["ctx-hop-1".to_string()]),
            payment_amount: Some(Amount(1000)),
            payment_adapter: Some("stripe".to_string()),
            payment_receipt_id: Some([0x11; 32]),
        };

        // Present-provenance hash: SHA-256(rmp_serde::to_vec(&provenance)).
        let hash = compute_provenance_hash(Some(&provenance)).unwrap();
        let hex = hex::encode(hash);
        assert_eq!(
            hex, "fa9cbfad74121473e2df010ac3b39f74bc30912d9168bc2efc77a25077ad1c01",
            "provenance_hash KAT drift — see §25 Vector 35 / §24.3.3"
        );

        // Absent-provenance sentinel: SHA-256(0x00) (ADR-002).
        let absent = compute_provenance_hash(None).unwrap();
        let absent_hex = hex::encode(absent);
        assert_eq!(
            absent_hex, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "absent-provenance sentinel is SHA-256(0x00)"
        );
    }
}
