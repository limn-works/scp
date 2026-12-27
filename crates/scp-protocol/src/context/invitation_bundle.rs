//! Signed `ActorInvitationBundle` / `JoinResponse` wire types (spec §5.12.3.1, §5.12.3.2).
//!
//! The invitation bundle is the single-delivery package that enables
//! zero-roundtrip context joining: it carries the MLS Welcome, the invitee's
//! context-specific key material, the **full genesis [`ContextParams`](super::params::ContextParams)** the
//! joiner installs authority from, and a visibility-filtered
//! [`ActorMetadataSnapshot`] view — all under one creator signature.
//!
//! This module is the **pure protocol layer** for that flow, mirroring the
//! §5.13.3 `0xFF02` extension precedent in
//! [`group_context_extension`](super::group_context_extension):
//!
//! - the wire structs ([`ActorInvitationBundle`], [`InvitationKeyMaterial`],
//!   [`JoinResponse`]),
//! - the canonical **signing-hash** construction
//!   ([`ActorInvitationBundle::invitation_bundle_signing_hash`] /
//!   [`JoinResponse::join_response_signing_hash`]),
//!   Ed25519 [`sign`](ActorInvitationBundle::sign) /
//!   [`verify`](ActorInvitationBundle::verify) over that hash, and
//! - the in-bundle **structural-consistency** predicate
//!   ([`ActorInvitationBundle::verify_structural_consistency`]).
//!
//! The HPKE seal/open of the serialized bundle (§5.12.3.1 "HPKE encryption"),
//! the DID `#active` key **resolution**, the routing-id derivation, and the
//! `0xFF02` cross-check against the joined MLS group are the **runtime layer**
//! (`scp-runtime` / `scp-mls`) — this layer takes an already-resolved key and
//! never touches the network.
//!
//! # Signing preimage vs. wire encoding (spec §5.12.3.1 "Canonicalization")
//!
//! The two encodings are deliberately independent and MUST NOT be conflated:
//!
//! - **Wire / transport envelope** — the whole struct is serialized with the
//!   codebase `MessagePack` convention ([`to_wire_bytes`](ActorInvitationBundle::to_wire_bytes),
//!   `rmp_serde::to_vec_named`). `MessagePack` has no canonical form, so it never
//!   enters the signature.
//! - **Signature preimage** — built from **per-field RFC 8785 (JCS) hashes**:
//!   each `_hash = SHA-256(JCS(field))`, computed over the individual field
//!   **value** (not the enclosing struct), so a wire-only attribute such as
//!   `#[serde(with = "serde_bytes")]` on a byte field cannot perturb the signed
//!   bytes. JCS gives byte-identical output across independent SDK
//!   implementations; SHA-256 over those bytes is reproducible everywhere.
//!
//! See spec §5.12.3.1 and `.docs/specs/05-contexts.md`.

use std::fmt;

use ed25519_dalek::VerifyingKey;
#[cfg(any(test, feature = "testing"))]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use scp_did::DID;

use super::metadata::{ActorMetadataSnapshot, Ed25519Signature};
use super::params::{ContextParams, GenesisParams, GovernedParams, PublicGovernanceModel};
use super::roles::CapabilityCeiling;
use crate::crypto::canonical::{CanonicalField, canonical_hash};

/// Domain separator for the [`ActorInvitationBundle`] signature preimage (§5.12.3.1).
const INVITATION_BUNDLE_DOMAIN: &str = "SCP-INVITATION-BUNDLE-V1:";

/// Domain separator for the [`JoinResponse`] signature preimage (§5.12.3.2).
const JOIN_RESPONSE_DOMAIN: &str = "SCP-JOIN-RESPONSE-V1:";

// ---------------------------------------------------------------------------
// InvitationBundleError
// ---------------------------------------------------------------------------

/// Failure kinds for [`ActorInvitationBundle`] / [`JoinResponse`] verification and
/// (de)serialization.
///
/// [`SignatureInvalid`] is fail-closed: it covers both a well-formed signature
/// that does not verify and a malformed one (wrong length / bad point), so a
/// caller can never mistake a structurally broken signature for a valid one.
///
/// [`SignatureInvalid`]: InvitationBundleError::SignatureInvalid
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvitationBundleError {
    /// The Ed25519 signature does not verify against the provided key, or the
    /// signature bytes are malformed (not exactly 64 bytes / invalid point).
    #[error("invitation signature is invalid")]
    SignatureInvalid,

    /// A `metadata_snapshot.structural` field diverges from the corresponding
    /// signed `context_params` field (spec §5.12.3.1 validation step 2). Both
    /// are inside the same creator signature, so a divergence is a signed
    /// self-contradiction — reject.
    #[error("metadata snapshot field '{field}' is inconsistent with the signed context_params")]
    StructuralInconsistency {
        /// Name of the structural field that diverged.
        field: String,
    },

    /// Canonical (JCS) serialization of a signed field failed, or the canonical
    /// hash construction rejected an over-length field. Kept distinct from the
    /// semantic failures because it signals an internal / wire-format fault, and
    /// must never be discarded with an `unwrap` (§ "No shortcuts").
    #[error("canonical serialization failed: {0}")]
    Canonicalization(String),

    /// `MessagePack` (de)serialization of the transport envelope failed.
    #[error("wire (de)serialization failed: {0}")]
    Wire(String),
}

// ---------------------------------------------------------------------------
// InvitationKeyMaterial
// ---------------------------------------------------------------------------

/// Context-specific key material handed to the invitee inside an
/// [`ActorInvitationBundle`] (spec §5.12.3.1).
///
/// Both fields are **raw secret key material**, so this type zeroizes on drop
/// ([`ZeroizeOnDrop`]) and its [`Debug`] impl redacts the bytes — mirroring the
/// [`SenderKey`](crate::crypto::sender_keys::SenderKey) handling. The bytes are
/// exposed to the wire only through the enclosing bundle's HPKE-encrypted
/// envelope (runtime layer); they are never logged.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct InvitationKeyMaterial {
    /// Symmetric key for metadata routing-ID derivation (§9.10.4.B).
    pub context_metadata_key: [u8; 32],
    /// Initial sender-key seed material (Broadcast contexts only; `None`
    /// otherwise).
    pub sender_key_seed: Option<Vec<u8>>,
}

impl InvitationKeyMaterial {
    /// `SHA-256(RFC-8785-JCS(self))`, streamed into the hasher.
    ///
    /// Both fields are secret, and a JCS encoder builds the canonical text in
    /// a heap buffer that is freed without a wipe. This writes the same text,
    /// `{"context_metadata_key":[d,…],"sender_key_seed":null|[d,…]}`, straight
    /// into SHA-256, so no copy of the key material is left behind; the
    /// hasher's partial block of at most 63 bytes stays on the stack. Keys
    /// appear in JCS order, and each byte is an integer in its shortest
    /// decimal form, as RFC 8785 serializes it.
    fn jcs_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"{\"context_metadata_key\":");
        hash_jcs_byte_array(&mut hasher, &self.context_metadata_key);
        hasher.update(b",\"sender_key_seed\":");
        match &self.sender_key_seed {
            None => hasher.update(b"null"),
            Some(seed) => hash_jcs_byte_array(&mut hasher, seed),
        }
        hasher.update(b"}");
        hasher.finalize().into()
    }
}

/// Writes `bytes` into `hasher` as a JCS array of integers, `[d,d,…]`.
fn hash_jcs_byte_array(hasher: &mut Sha256, bytes: &[u8]) {
    let mut digits = Zeroizing::new([0u8; 3]);
    hasher.update(b"[");
    for (i, &byte) in bytes.iter().enumerate() {
        if i > 0 {
            hasher.update(b",");
        }
        let mut n = byte;
        let mut start = digits.len();
        loop {
            start -= 1;
            digits[start] = b'0' + n % 10;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        hasher.update(&digits[start..]);
    }
    hasher.update(b"]");
}

impl fmt::Debug for InvitationKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationKeyMaterial")
            .field("context_metadata_key", &"<redacted>")
            .field(
                "sender_key_seed",
                &self.sender_key_seed.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// ActorInvitationBundle
// ---------------------------------------------------------------------------

/// The single-delivery package that enables zero-roundtrip context joining
/// (spec §5.12.3.1).
///
/// `context_params` is the **authenticated authority source** the joiner
/// enforces from; `metadata_snapshot` is a lossy display / auto-accept VIEW
/// whose structural fields MUST agree with `context_params` (checked by
/// [`Self::verify_structural_consistency`]). The creator signs a hash that
/// binds every field (see [`Self::invitation_bundle_signing_hash`]).
///
/// `Debug` is derived: `key_material` self-redacts, `welcome_message` /
/// `signature` are transport ciphertext / a public signature, so no raw secret
/// is printed.
// Stub — see RCTX-043: the shipped actor path's signed bundle; the §5.12.3.1 type is [`InvitationBundle`](super::join_bundle::InvitationBundle), and RCTX-043 deletes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorInvitationBundle {
    /// The context being invited to.
    pub context_id: String,
    /// The DID of the context creator / inviter.
    pub creator_did: DID,
    /// Relay endpoints where the context is hosted.
    pub relay_urls: Vec<String>,
    /// MLS Welcome message (RFC 9420 §12.4.3.1). Empty for Broadcast contexts.
    #[serde(with = "serde_bytes")]
    pub welcome_message: Vec<u8>,
    /// Context-specific key material for the invitee.
    pub key_material: InvitationKeyMaterial,
    /// The **full genesis** parameters the joiner installs authority from —
    /// the authenticated authority source — as the bytes `c` the creator
    /// wrote (spec 05 §5.12.3.5). A joiner reads them with
    /// [`GenesisParams::from_wire`] and hashes the bytes it received.
    pub context_params: GenesisParams,
    /// The values governance changed since genesis, in effect when the
    /// inviter built the bundle: `c` never changes, so these travel beside
    /// it (spec 05 §5.12.3.1) and the joiner applies them to the parameters
    /// `c` holds ([`Self::params`]).
    pub governed: GovernedParams,
    /// Visibility-filtered VIEW for auto-accept policy evaluation and display.
    /// Its structural fields MUST agree with `context_params`.
    pub metadata_snapshot: ActorMetadataSnapshot,
    /// Creator's Ed25519 signature over [`Self::invitation_bundle_signing_hash`],
    /// produced with the creator's Active Signing Key (`#active`).
    #[serde(with = "serde_bytes")]
    pub signature: Ed25519Signature,
}

impl ActorInvitationBundle {
    /// Computes the §5.12.3.1 signature preimage hash:
    ///
    /// ```text
    /// SHA-256(
    ///   "SCP-INVITATION-BUNDLE-V1:"
    ///   || len(context_id) || context_id          // §9.5.1 length-prefixed
    ///   || len(creator_did) || creator_did         // §9.5.1 length-prefixed
    ///   || relay_urls_hash                          // SHA-256(JCS(relay_urls))
    ///   || welcome_message_hash                     // SHA-256(JCS(welcome_message))
    ///   || key_material_hash                        // SHA-256(JCS(key_material))
    ///   || genesis_params_hash                      // SHA-256(c), params_hash
    ///   || governed_hash                            // SHA-256(JCS(governed))
    ///   || metadata_snapshot_hash                   // SHA-256(JCS(metadata_snapshot))
    /// )
    /// ```
    ///
    /// The domain separator is written raw (no length prefix); `context_id` /
    /// `creator_did` are length-prefixed per §9.5.1 (4-byte big-endian length +
    /// UTF-8 bytes); each `_hash` is a fixed 32-byte SHA-256 of the field's JCS
    /// encoding, inserted raw (a fixed-width value carries no length prefix,
    /// §9.5.1). `genesis_params_hash` is `params_hash`, SHA-256 of the bundle's
    /// bytes `c` (spec 05 §5.16.6 check 1), so it binds the complete genesis
    /// parameters without re-encoding them. `governed_hash` binds the
    /// governed values the joiner applies to them.
    ///
    /// Returns a [`Result`] because JCS serialization is fallible; the pure-hash
    /// signature the spec writes (`SHA-256(...)`) is recovered on the `Ok` path.
    /// This layer never panics on a serialization fault (§ "No shortcuts").
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Canonicalization`] if any field cannot
    /// be canonically (JCS) serialized or the canonical hash construction
    /// rejects an over-length field.
    pub fn invitation_bundle_signing_hash(&self) -> Result<[u8; 32], InvitationBundleError> {
        let relay_urls_hash = jcs_sha256(&self.relay_urls)?;
        let welcome_message_hash = jcs_sha256(&self.welcome_message)?;
        let key_material_hash = self.key_material.jcs_sha256();
        let genesis_params_hash = self.context_params.params_hash();
        let governed_hash = jcs_sha256(&self.governed)?;
        let metadata_snapshot_hash = jcs_sha256(&self.metadata_snapshot)?;

        let creator_did: &str = &self.creator_did;
        canonical_hash(
            INVITATION_BUNDLE_DOMAIN,
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::VarBytes(creator_did.as_bytes()),
                CanonicalField::Fixed32(&relay_urls_hash),
                CanonicalField::Fixed32(&welcome_message_hash),
                CanonicalField::Fixed32(&key_material_hash),
                CanonicalField::Fixed32(&genesis_params_hash),
                CanonicalField::Fixed32(&governed_hash),
                CanonicalField::Fixed32(&metadata_snapshot_hash),
            ],
        )
        .map_err(|e| InvitationBundleError::Canonicalization(e.to_string()))
    }

    /// The context's parameters in effect when the bundle was built: the
    /// genesis parameters `c` holds with [`Self::governed`] applied. The
    /// joiner enforces these, and [`Self::verify_structural_consistency`]
    /// compares the snapshot's structural view with them.
    #[must_use]
    pub fn params(&self) -> ContextParams {
        let mut params = self.context_params.params().clone();
        self.governed.apply_to(&mut params);
        params
    }

    /// Stores the creator's Ed25519 signature over
    /// [`Self::invitation_bundle_signing_hash`] in [`Self::signature`].
    ///
    /// Production signs the hash through the creator's custody signer (ADR-049
    /// Decision 7a), outside this crate, and passes the 64 signature bytes in.
    /// [`Self::verify`] is the check that the bytes cover this bundle.
    pub fn set_signature(&mut self, signature: [u8; 64]) {
        self.signature = signature.to_vec();
    }

    /// Signs the bundle in place with a raw key: computes
    /// [`Self::invitation_bundle_signing_hash`] and stores the creator's
    /// Ed25519 signature over it in [`Self::signature`]. Test-only; production
    /// signs through custody and calls [`Self::set_signature`].
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Canonicalization`] if the signing hash
    /// cannot be computed.
    #[cfg(any(test, feature = "testing"))]
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), InvitationBundleError> {
        let hash = self.invitation_bundle_signing_hash()?;
        self.signature = signing_key.sign(&hash).to_bytes().to_vec();
        Ok(())
    }

    /// Verifies [`Self::signature`] against `verifying_key` over
    /// [`Self::invitation_bundle_signing_hash`] using strict Ed25519
    /// verification (rejects small-order points).
    ///
    /// The caller supplies the already-resolved creator `#active` verifying key.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::SignatureInvalid`] if the signature does
    /// not verify or is malformed, or
    /// [`InvitationBundleError::Canonicalization`] if the signing hash cannot be
    /// computed.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), InvitationBundleError> {
        let hash = self.invitation_bundle_signing_hash()?;
        scp_crypto::verify_ed25519_signature(verifying_key.as_bytes(), &hash, &self.signature)
            .map_err(|_| InvitationBundleError::SignatureInvalid)
    }

    /// In-bundle **structural-consistency** check (spec §5.12.3.1 validation
    /// step 2): every field of `metadata_snapshot.structural` must agree with
    /// the corresponding field of [`Self::params`], the signed genesis
    /// parameters with the signed governed values applied.
    ///
    /// Both are inside the same creator signature, so a divergence is a signed
    /// self-contradiction — it lets a creator display benign structural values
    /// for the auto-accept check (§5.12.2) while enforcing hostile authority.
    /// This predicate is pure (both operands are in the bundle) and blocks that
    /// show-benign / enforce-hostile split.
    ///
    /// Set-valued fields (`ceiling`, `roles`) are compared **order-independently**
    /// (as content sets), matching the capability-ceiling semantics; scalar
    /// fields are compared for exact equality. The `0xFF02` cross-check against
    /// the joined MLS group (§5.13.3) is a separate, runtime-layer step.
    ///
    /// The key material's `context_metadata_key` must equal the one `c`
    /// holds.
    ///
    /// Note: fields that exist only in `context_params` and have no
    /// `structural` counterpart — notably `consequence_rules`,
    /// `allow_automatic_access_revocation`, `economic_policy` detail, `outlets` — cannot diverge
    /// in this VIEW and are therefore not checked here; they are authenticated
    /// solely by the bundle signature over `genesis_params_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::StructuralInconsistency`] naming the
    /// first field that diverges.
    pub fn verify_structural_consistency(&self) -> Result<(), InvitationBundleError> {
        let s = &self.metadata_snapshot.structural;
        let params = self.params();
        let p = &params;

        let inconsistent = |field: &str| {
            Err(InvitationBundleError::StructuralInconsistency {
                field: field.to_owned(),
            })
        };

        if s.template_id != p.template_id {
            return inconsistent("template_id");
        }
        // Order-independent set comparison for the capability ceiling.
        if CapabilityCeiling::new(s.ceiling.iter().cloned())
            != CapabilityCeiling::new(p.ceiling.iter().cloned())
        {
            return inconsistent("ceiling");
        }
        if s.ceiling_policy != p.ceiling_policy {
            return inconsistent("ceiling_policy");
        }
        // Order-independent multiset comparison for role definitions.
        if roles_key(&s.roles) != roles_key(&p.roles) {
            return inconsistent("roles");
        }
        if s.governance != PublicGovernanceModel::from(&p.governance) {
            return inconsistent("governance");
        }
        // `structural.ttl` is seconds; `params.ttl` is a `Duration`.
        if s.ttl != p.ttl.map(|d| d.as_secs()) {
            return inconsistent("ttl");
        }
        if s.promotion_policy != p.promotion_policy {
            return inconsistent("promotion_policy");
        }
        if s.memory_scope != p.memory_scope {
            return inconsistent("memory_scope");
        }
        if s.mode != p.mode {
            return inconsistent("mode");
        }
        if s.visibility_policy != p.metadata_visibility {
            return inconsistent("visibility_policy");
        }
        // The key material's metadata key is a second copy of the key `c`
        // holds (spec 05 §5.12.3.5 `context_metadata_key`): a bundle whose two
        // copies differ would route the joiner's metadata under a key no other
        // member holds.
        let same_key: bool = subtle::ConstantTimeEq::ct_eq(
            self.key_material.context_metadata_key.as_slice(),
            p.context_metadata_key.as_bytes().as_slice(),
        )
        .into();
        if !same_key {
            return inconsistent("context_metadata_key");
        }
        Ok(())
    }

    /// Serializes the bundle to its `MessagePack` transport envelope
    /// (`rmp_serde::to_vec_named`, spec §17.5). This is the wire form the
    /// runtime layer HPKE-encrypts; it never enters the signature.
    ///
    /// The encoding holds the plaintext key material, so it is written into
    /// one [`Zeroizing`] buffer sized by a counting pass first: a growing
    /// `Vec` would free each outgrown buffer, holding part of the key
    /// material, without a wipe.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Wire`] on serialization failure, or if
    /// the encoding outgrew the buffer the counting pass sized.
    pub fn to_wire_bytes(&self) -> Result<Zeroizing<Vec<u8>>, InvitationBundleError> {
        let wire = |e: rmp_serde::encode::Error| InvitationBundleError::Wire(e.to_string());
        let mut counter = ByteCounter(0);
        rmp_serde::encode::write_named(&mut counter, self).map_err(wire)?;
        let capacity = counter.0;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        rmp_serde::encode::write_named(&mut *out, self).map_err(wire)?;
        if out.capacity() != capacity {
            // The buffer reallocated, so an unwiped fragment may already be in
            // freed memory; refuse rather than return it.
            return Err(InvitationBundleError::Wire(format!(
                "invitation bundle encoding outgrew its {capacity}-byte buffer"
            )));
        }
        Ok(out)
    }

    /// Deserializes a bundle from its `MessagePack` transport envelope.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Wire`] if the bytes are not a valid
    /// `MessagePack` encoding of an [`ActorInvitationBundle`].
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, InvitationBundleError> {
        rmp_serde::from_slice(bytes).map_err(|e| InvitationBundleError::Wire(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// JoinResponse
// ---------------------------------------------------------------------------

/// The invitee's signed reply confirming a join (spec §5.12.3.2).
///
/// `mls_commit` / `sender_key` are transport payloads (the sender key is
/// encrypted to the context's sender-key distribution mechanism per §5.12.3.2),
/// so `Debug` is derived without redaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinResponse {
    /// The context being joined.
    pub context_id: String,
    /// The DID of the joining member.
    pub joiner_did: DID,
    /// MLS Commit confirming group join (Encrypted contexts only; empty for
    /// Broadcast).
    #[serde(with = "serde_bytes")]
    pub mls_commit: Vec<u8>,
    /// The joiner's initial sender key for this context (§9.16), encrypted to
    /// the context's current sender-key distribution mechanism.
    #[serde(with = "serde_bytes")]
    pub sender_key: Vec<u8>,
    /// Unix timestamp (seconds) of the join.
    pub timestamp: u64,
    /// Joiner's Ed25519 signature over [`Self::join_response_signing_hash`],
    /// produced with the joiner's `#active` key.
    #[serde(with = "serde_bytes")]
    pub signature: Ed25519Signature,
}

impl JoinResponse {
    /// Computes the §5.12.3.2 signature preimage hash:
    ///
    /// ```text
    /// SHA-256(
    ///   "SCP-JOIN-RESPONSE-V1:"
    ///   || len(context_id) || context_id     // §9.5.1 length-prefixed
    ///   || len(joiner_did) || joiner_did      // §9.5.1 length-prefixed
    ///   || mls_commit_hash                    // SHA-256(JCS(mls_commit))
    ///   || sender_key_hash                    // SHA-256(JCS(sender_key))
    ///   || timestamp                          // 8-byte big-endian (§9.5.1)
    /// )
    /// ```
    ///
    /// The per-field JCS hashing and length-prefix rules mirror
    /// [`ActorInvitationBundle::invitation_bundle_signing_hash`]; `timestamp` is
    /// encoded as a fixed 8-byte big-endian `u64` per §9.5.1.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Canonicalization`] if a field cannot be
    /// canonically (JCS) serialized or the hash construction rejects an
    /// over-length field.
    pub fn join_response_signing_hash(&self) -> Result<[u8; 32], InvitationBundleError> {
        let mls_commit_hash = jcs_sha256(&self.mls_commit)?;
        let sender_key_hash = jcs_sha256(&self.sender_key)?;

        let joiner_did: &str = &self.joiner_did;
        canonical_hash(
            JOIN_RESPONSE_DOMAIN,
            &[
                CanonicalField::VarBytes(self.context_id.as_bytes()),
                CanonicalField::VarBytes(joiner_did.as_bytes()),
                CanonicalField::Fixed32(&mls_commit_hash),
                CanonicalField::Fixed32(&sender_key_hash),
                CanonicalField::U64(self.timestamp),
            ],
        )
        .map_err(|e| InvitationBundleError::Canonicalization(e.to_string()))
    }

    /// Stores the joiner's Ed25519 signature over
    /// [`Self::join_response_signing_hash`] in [`Self::signature`].
    ///
    /// Production signs the hash through the joiner's custody signer (ADR-049
    /// Decision 7a) and passes the 64 signature bytes in. [`Self::verify`] is
    /// the check that the bytes cover this response.
    pub fn set_signature(&mut self, signature: [u8; 64]) {
        self.signature = signature.to_vec();
    }

    /// Signs the response in place with a raw key over
    /// [`Self::join_response_signing_hash`]. Test-only; production signs
    /// through custody and calls [`Self::set_signature`].
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Canonicalization`] if the signing hash
    /// cannot be computed.
    #[cfg(any(test, feature = "testing"))]
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), InvitationBundleError> {
        let hash = self.join_response_signing_hash()?;
        self.signature = signing_key.sign(&hash).to_bytes().to_vec();
        Ok(())
    }

    /// Verifies [`Self::signature`] against `verifying_key` over
    /// [`Self::join_response_signing_hash`] using strict Ed25519 verification.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::SignatureInvalid`] if the signature does
    /// not verify or is malformed, or
    /// [`InvitationBundleError::Canonicalization`] if the signing hash cannot be
    /// computed.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), InvitationBundleError> {
        let hash = self.join_response_signing_hash()?;
        scp_crypto::verify_ed25519_signature(verifying_key.as_bytes(), &hash, &self.signature)
            .map_err(|_| InvitationBundleError::SignatureInvalid)
    }

    /// Serializes the response to its `MessagePack` transport envelope.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Wire`] on serialization failure.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, InvitationBundleError> {
        rmp_serde::to_vec_named(self).map_err(|e| InvitationBundleError::Wire(e.to_string()))
    }

    /// Deserializes a response from its `MessagePack` transport envelope.
    ///
    /// # Errors
    ///
    /// Returns [`InvitationBundleError::Wire`] if the bytes are not a valid
    /// `MessagePack` encoding of a [`JoinResponse`].
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, InvitationBundleError> {
        rmp_serde::from_slice(bytes).map_err(|e| InvitationBundleError::Wire(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A writer that only counts the bytes written to it, to size a buffer before
/// the real encoding.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.checked_add(buf.len()).ok_or_else(|| {
            std::io::Error::other("invitation bundle encoding length overflows usize")
        })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Computes `SHA-256(RFC-8785-JCS(value))` — the per-field hash used in the
/// signature preimage. Mirrors the §5.13.3 `0xFF02` extension's `jcs_sha256`.
///
/// Every field it hashes is held to the `Exact` integer range, because their
/// rows name no narrower bound; the genesis parameters enter the preimage as
/// SHA-256 of their bytes `c`, which `from_wire` holds to general rule 3.
fn jcs_sha256<T: Serialize>(value: &T) -> Result<[u8; 32], InvitationBundleError> {
    let bytes = crate::jcs::to_vec(value, crate::jcs::IntegerBound::Exact)
        .map_err(InvitationBundleError::Canonicalization)?;
    Ok(Sha256::digest(&bytes).into())
}

/// Builds an order-independent key for a list of role definitions: the set of
/// `(role_name, sorted-capability-name-set)` pairs. Two role lists that differ
/// only in ordering (of roles or of capabilities within a role) produce equal
/// keys, so reordering is not treated as a structural divergence.
fn roles_key(
    roles: &[super::roles::RoleDefinition],
) -> std::collections::BTreeSet<(String, Vec<String>)> {
    roles
        .iter()
        .map(|r| {
            let mut caps: Vec<String> = r
                .capabilities
                .iter()
                .map(|c| c.name().into_owned())
                .collect();
            caps.sort();
            (r.name.clone(), caps)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::time::Duration;

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::context::metadata::{ActorStructuralMetadata, OperationalMetadata};
    use crate::context::params::ContextParams;
    use crate::context::params::{
        CeilingPolicy, ContextMode, MemoryScope, MetadataVisibilityPolicy, PromotionPolicy,
        TemplateId,
    };
    use crate::context::roles::Capability;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Deterministic genesis params for the fixtures.
    fn fixture_params() -> ContextParams {
        ContextParams {
            mode: ContextMode::Encrypted,
            ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
            ceiling_policy: CeilingPolicy::Immutable,
            promotion_policy: PromotionPolicy::NoPromotion,
            roles: Vec::new(),
            ttl: Some(Duration::from_mins(5)),
            memory_scope: MemoryScope::Ephemeral,
            governance: crate::context::governance::GovernanceModelConfig::SingleAdmin {
                admin_did: DID::from("did:dht:z6MkAdmin"),
            },
            template_id: Some(TemplateId::BilateralEphemeral),
            context_metadata_key: crate::context::params::ContextMetadataKey::from_bytes([7u8; 32]),
            ..ContextParams::for_test()
        }
    }

    /// Structural view that agrees with [`fixture_params`].
    fn fixture_structural() -> ActorStructuralMetadata {
        ActorStructuralMetadata {
            template_id: Some(TemplateId::BilateralEphemeral),
            ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
            ceiling_policy: CeilingPolicy::Immutable,
            roles: Vec::new(),
            governance: PublicGovernanceModel::SingleAdmin,
            ttl: Some(300),
            promotion_policy: PromotionPolicy::NoPromotion,
            memory_scope: MemoryScope::Ephemeral,
            mode: ContextMode::Encrypted,
            visibility_policy: MetadataVisibilityPolicy::default(),
        }
    }

    fn fixture_snapshot() -> ActorMetadataSnapshot {
        ActorMetadataSnapshot {
            structural: fixture_structural(),
            operational: OperationalMetadata {
                member_count: Some(1),
                context_age_secs: Some(0),
                creator_did: Some(DID::from("did:dht:z6MkCreator")),
                name: Some("invite".to_owned()),
                ..OperationalMetadata::default()
            },
        }
    }

    fn fixture_bundle() -> ActorInvitationBundle {
        ActorInvitationBundle {
            context_id: "ctx:invite".to_owned(),
            creator_did: DID::from("did:dht:z6MkCreator"),
            relay_urls: vec![
                "wss://relay.example/1".to_owned(),
                "wss://relay.example/2".to_owned(),
            ],
            welcome_message: b"welcome-message".to_vec(),
            key_material: InvitationKeyMaterial {
                context_metadata_key: [7u8; 32],
                sender_key_seed: Some(vec![9, 9, 9, 9]),
            },
            context_params: GenesisParams::encode(&fixture_params()).unwrap(),
            governed: GovernedParams::of(&fixture_params()),
            metadata_snapshot: fixture_snapshot(),
            signature: vec![0u8; 64],
        }
    }

    fn fixture_join() -> JoinResponse {
        JoinResponse {
            context_id: "ctx:invite".to_owned(),
            joiner_did: DID::from("did:dht:z6MkJoiner"),
            mls_commit: b"mls-commit".to_vec(),
            sender_key: b"sender-key-ciphertext".to_vec(),
            timestamp: 1_700_000_000,
            signature: vec![0u8; 64],
        }
    }

    // -- KAT: pinned signing-hash digests (cross-implementation anchor) --------

    /// The bundle's `genesis_params_hash` is `params_hash`, SHA-256 of the
    /// bytes `c` it stores, and its wire form carries `c` byte for byte, so
    /// a joiner hashes what the creator wrote (spec 05 §5.16.6 check 1).
    #[test]
    fn invitation_bundle_params_hash_is_sha256_of_stored_c() {
        let bundle = fixture_bundle();
        let c = fixture_params().to_wire().unwrap();
        assert_eq!(bundle.context_params.c(), c.as_slice());
        let expected: [u8; 32] = Sha256::digest(&c).into();
        assert_eq!(bundle.context_params.params_hash(), expected);
        let back =
            ActorInvitationBundle::from_wire_bytes(&bundle.to_wire_bytes().unwrap()).unwrap();
        assert_eq!(back.context_params.c(), c.as_slice());
        assert_eq!(
            back.invitation_bundle_signing_hash().unwrap(),
            bundle.invitation_bundle_signing_hash().unwrap()
        );
        // A bundle whose `c` fails `from_wire` does not decode: one byte of
        // `c` changed inside the wire form is refused, never re-encoded.
        let mut corrupted = bundle.to_wire_bytes().unwrap().to_vec();
        let at = corrupted
            .windows(c.len())
            .position(|w| w == c.as_slice())
            .unwrap();
        corrupted[at + 1] = b' ';
        assert!(ActorInvitationBundle::from_wire_bytes(&corrupted).is_err());
    }

    /// A joiner reads the bundle's `c` with `GenesisParams::from_wire`, so a
    /// bundle whose `c` carries a `Threshold` policy that breaks the signer
    /// rule (spec 05 §5.13.3) does not decode: no join builds authority from
    /// it.
    #[test]
    fn bundle_whose_c_breaks_the_signer_rule_does_not_decode() {
        let (low, high) = ("did:dht:z6MkSignerA", "did:dht:z6MkSignerB");
        let params = ContextParams {
            governance: crate::context::governance::GovernanceModelConfig::Threshold {
                signers: vec![DID::from(low), DID::from(high)],
                threshold: 1,
                voting_window_secs: 86_400,
            },
            ..fixture_params()
        };
        let mut bundle = fixture_bundle();
        bundle.context_params = GenesisParams::encode(&params).unwrap();
        let c = String::from_utf8(bundle.context_params.c().to_vec()).unwrap();
        let wire = bundle.to_wire_bytes().unwrap().to_vec();
        let pair = format!(r#""{low}","{high}""#);
        assert!(c.contains(&pair), "{c}");
        for (bad, says) in [
            (format!(r#""{high}","{low}""#), "ascending"),
            (format!(r#""{low}","{low}""#), "more than once"),
        ] {
            let bad_c = c.replace(&pair, &bad);
            let at = wire
                .windows(c.len())
                .position(|w| w == c.as_bytes())
                .unwrap();
            let mut spliced = wire.clone();
            spliced[at..at + c.len()].copy_from_slice(bad_c.as_bytes());
            let err = ActorInvitationBundle::from_wire_bytes(&spliced).unwrap_err();
            assert!(err.to_string().contains(says), "{says}: {err}");
        }
    }

    #[test]
    fn kat_invitation_bundle_signing_hash() {
        let bundle = fixture_bundle();
        let hash = bundle.invitation_bundle_signing_hash().unwrap();
        // Regenerated when `ContextParams` gained the `capability_requirements`
        // field (SCP-ACR-008, spec §7.3.4.4 / ADR-041 AC6). The bundle signs the
        // full genesis `ContextParams` via `genesis_params_hash`, so the
        // additional (default-empty) field is folded into the JCS canonical form
        // and thus into this digest — an intended encoding change, not a
        // regression.
        // Regenerated again by the ADR-049 outlet rename: the `ContextParams`
        // outlet-registration field's JCS key changed `tools` -> `outlets`,
        // which is folded into the genesis params hash.
        // Regenerated again when `ContextParams` gained the §5.4.5 progressive-
        // output streaming config fields (SCP-OUT-034, spec §9.18.B):
        // `stream_window_default`, `stream_credit_stall_secs`,
        // `stream_cancel_ack_secs`, `stream_ucan_recheck_secs`, and the three
        // `max_concurrent_inbound_streams_per_*` caps. These (default-valued)
        // fields are folded into the genesis `ContextParams` JCS canonical form
        // and thus into this digest — an intended encoding change, not a
        // regression.
        // Regenerated again when `ContextParams` gained `pseudonym_rotation`
        // (spec 09 §9.10.4.1): the absent policy serializes as `null` under
        // its JCS key and is folded into the genesis params hash.
        // Regenerated again when `ContextParams` lost `discoverable`,
        // `incomplete_verification_policy`, `migration_source`,
        // `consequence_config` and `sybil_policy` and carried
        // `allow_automatic_access_revocation` as its own member (spec 05
        // §5.12.3.5).
        // Regenerated again when `ContextParams` gained
        // `outlet_registration_policy`, `extensions`, `stream_seal_idle_secs`,
        // `stream_max_duration_secs`, `epoch_retention`,
        // `context_metadata_key`, `predecessor_root` and `parents` (spec 05
        // §5.12.3.5).
        // Regenerated again when `genesis_params_hash` became `params_hash`,
        // SHA-256 of the stored bytes `c` (spec 05 §5.16.6 check 1), in place
        // of the hash of a re-encoded value, and the fixture's `c` took the
        // key-material key so the two copies agree.
        // Regenerated again when the bundle gained `governed`, the values
        // governance changed since genesis, bound by `governed_hash` (spec 05
        // §5.12.3.1).
        // Regenerated again when `ContextParams` gained `node_list` (spec 05
        // §5.12.3.5), `null` in this fixture's `c`.
        assert_eq!(
            hex::encode(hash),
            "b8eb100f380c39976e0e6271705d30c949fd07c8d18bcf4b331cf8cedcdc492b",
            "invitation bundle signing-hash KAT"
        );
    }

    /// The signing hash binds `governed`: a bundle whose governed values
    /// change after signing fails its signature check, so an inviter's relay
    /// cannot hand a joiner a TTL or memory scope the inviter did not sign.
    #[test]
    fn bundle_verify_rejects_governed_values_changed_after_signing() {
        let sk = signing_key(5);
        let vk = sk.verifying_key();
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        assert!(bundle.verify(&vk).is_ok());
        let tampered = [
            GovernedParams {
                ttl: None,
                ..bundle.governed
            },
            GovernedParams {
                memory_scope: MemoryScope::Full,
                ..bundle.governed
            },
            GovernedParams {
                pseudonym_rotation: Some(crate::context::params::PseudonymRotationPolicy {
                    interval_secs: Some(3600),
                    on_membership_change: false,
                }),
                ..bundle.governed
            },
        ];
        for governed in tampered {
            assert_ne!(governed, bundle.governed);
            let mut changed = bundle.clone();
            changed.governed = governed;
            assert_eq!(
                changed.verify(&vk),
                Err(InvitationBundleError::SignatureInvalid),
                "{governed:?}"
            );
        }
    }

    /// `params` is the genesis parameters with the governed values applied,
    /// and the structural check compares the snapshot with that value: a
    /// promoted context's snapshot, with no TTL and full memory, is
    /// consistent, and the genesis TTL in its place is not.
    #[test]
    fn bundle_params_apply_the_governed_values_the_snapshot_reads() {
        let mut bundle = fixture_bundle();
        let genesis = bundle.context_params.params().clone();
        assert!(genesis.ttl.is_some(), "the fixture is created with a TTL");
        bundle.governed = GovernedParams {
            memory_scope: MemoryScope::Full,
            ttl: None,
            ..bundle.governed
        };
        bundle.metadata_snapshot.structural.ttl = None;
        bundle.metadata_snapshot.structural.memory_scope = MemoryScope::Full;
        let params = bundle.params();
        assert_eq!(params.ttl, None);
        assert_eq!(params.memory_scope, MemoryScope::Full);
        assert_eq!(params.ceiling, genesis.ceiling);
        assert!(bundle.verify_structural_consistency().is_ok());

        bundle.metadata_snapshot.structural.ttl = genesis.ttl.map(|d| d.as_secs());
        assert_eq!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency {
                field: "ttl".to_owned()
            })
        );
    }

    #[test]
    fn kat_join_response_signing_hash() {
        let join = fixture_join();
        let hash = join.join_response_signing_hash().unwrap();
        assert_eq!(
            hex::encode(hash),
            "1fa626af9d1d94604aab196b7abfca4b057ae7742b04b9e3302a0fe2ea8cab77",
            "join response signing-hash KAT"
        );
    }

    // -- Sign / verify round trips ---------------------------------------------

    #[test]
    fn bundle_sign_verify_round_trip() {
        let sk = signing_key(1);
        let vk = sk.verifying_key();
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        assert_eq!(bundle.signature.len(), 64);
        assert!(bundle.verify(&vk).is_ok());
    }

    #[test]
    fn join_sign_verify_round_trip() {
        let sk = signing_key(2);
        let vk = sk.verifying_key();
        let mut join = fixture_join();
        join.sign(&sk).unwrap();
        assert!(join.verify(&vk).is_ok());
    }

    #[test]
    fn bundle_verify_rejects_tampered_signature() {
        let sk = signing_key(3);
        let vk = sk.verifying_key();
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        bundle.signature[0] ^= 0xFF;
        assert!(matches!(
            bundle.verify(&vk),
            Err(InvitationBundleError::SignatureInvalid)
        ));
    }

    #[test]
    fn bundle_verify_rejects_wrong_key() {
        let sk = signing_key(4);
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        let other_vk = signing_key(5).verifying_key();
        assert!(matches!(
            bundle.verify(&other_vk),
            Err(InvitationBundleError::SignatureInvalid)
        ));
    }

    #[test]
    fn bundle_verify_rejects_malformed_signature_length() {
        let sk = signing_key(6);
        let vk = sk.verifying_key();
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        bundle.signature.truncate(63);
        assert!(matches!(
            bundle.verify(&vk),
            Err(InvitationBundleError::SignatureInvalid)
        ));
    }

    #[test]
    fn bundle_verify_rejects_tampered_params() {
        // Mutating a signed field after signing must invalidate the signature.
        let sk = signing_key(7);
        let vk = sk.verifying_key();
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        let mut tampered = bundle.context_params.params().clone();
        tampered.governance = crate::context::governance::GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        };
        bundle.context_params = GenesisParams::encode(&tampered).unwrap();
        assert!(matches!(
            bundle.verify(&vk),
            Err(InvitationBundleError::SignatureInvalid)
        ));
    }

    #[test]
    fn signing_hash_excludes_signature_field() {
        let mut bundle = fixture_bundle();
        let before = bundle.invitation_bundle_signing_hash().unwrap();
        bundle.signature = vec![0xAB; 64];
        let after = bundle.invitation_bundle_signing_hash().unwrap();
        assert_eq!(before, after, "signature must not be part of the preimage");
    }

    // -- Structural consistency ------------------------------------------------

    #[test]
    fn structural_consistency_accepts_matching() {
        assert!(fixture_bundle().verify_structural_consistency().is_ok());
    }

    #[test]
    fn structural_consistency_ceiling_order_independent() {
        let mut bundle = fixture_bundle();
        // Reverse the structural ceiling ordering; same set ⇒ still consistent.
        bundle.metadata_snapshot.structural.ceiling =
            vec![Capability::MessagesWrite, Capability::MessagesRead];
        assert!(bundle.verify_structural_consistency().is_ok());
    }

    #[test]
    fn structural_consistency_rejects_governance() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.governance = PublicGovernanceModel::Unanimity {
            voting_window_secs: 172_800,
        };
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "governance"
        ));
    }

    #[test]
    fn structural_consistency_rejects_ceiling() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.ceiling = vec![Capability::MessagesRead];
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "ceiling"
        ));
    }

    #[test]
    fn structural_consistency_rejects_ceiling_policy() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.ceiling_policy = CeilingPolicy::Governed;
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "ceiling_policy"
        ));
    }

    #[test]
    fn structural_consistency_rejects_a_key_material_key_other_than_cs() {
        let mut bundle = fixture_bundle();
        bundle.key_material.context_metadata_key = [8u8; 32];
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field })
                if field == "context_metadata_key"
        ));
    }

    #[test]
    fn structural_consistency_rejects_mode() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.mode = ContextMode::Broadcast;
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "mode"
        ));
    }

    #[test]
    fn structural_consistency_rejects_ttl() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.ttl = Some(999);
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "ttl"
        ));
    }

    #[test]
    fn structural_consistency_rejects_memory_scope() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.memory_scope = MemoryScope::Full;
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "memory_scope"
        ));
    }

    #[test]
    fn structural_consistency_rejects_template_id() {
        let mut bundle = fixture_bundle();
        bundle.metadata_snapshot.structural.template_id = Some(TemplateId::Coordination);
        assert!(matches!(
            bundle.verify_structural_consistency(),
            Err(InvitationBundleError::StructuralInconsistency { field }) if field == "template_id"
        ));
    }

    // -- Wire (MessagePack) round trips ----------------------------------------

    #[test]
    fn bundle_wire_round_trip() {
        let sk = signing_key(8);
        let mut bundle = fixture_bundle();
        bundle.sign(&sk).unwrap();
        let bytes = bundle.to_wire_bytes().unwrap();
        let decoded = ActorInvitationBundle::from_wire_bytes(&bytes).unwrap();
        assert_eq!(decoded, bundle);
        // Decoded bundle still verifies (wire round-trip preserved the preimage).
        assert!(decoded.verify(&sk.verifying_key()).is_ok());
    }

    #[test]
    fn join_wire_round_trip() {
        let sk = signing_key(9);
        let mut join = fixture_join();
        join.sign(&sk).unwrap();
        let bytes = join.to_wire_bytes().unwrap();
        let decoded = JoinResponse::from_wire_bytes(&bytes).unwrap();
        assert_eq!(decoded, join);
        assert!(decoded.verify(&sk.verifying_key()).is_ok());
    }

    #[test]
    fn from_wire_bytes_rejects_garbage() {
        assert!(matches!(
            ActorInvitationBundle::from_wire_bytes(b"not messagepack"),
            Err(InvitationBundleError::Wire(_))
        ));
    }

    /// The wire encoding round-trips, and its buffer was sized once: its
    /// capacity equals its length, so no outgrown buffer holding key material
    /// was freed. Covers an empty and a large Welcome, with and without a
    /// sender-key seed.
    #[test]
    fn to_wire_bytes_round_trips_and_never_reallocates() {
        for (welcome_len, seed) in [
            (0usize, None),
            (15, Some(vec![9u8; 4])),
            (100_000, Some(vec![0xA5u8; 300])),
        ] {
            let mut bundle = fixture_bundle();
            bundle.welcome_message = vec![0x42; welcome_len];
            bundle.key_material.sender_key_seed = seed;
            let bytes = bundle.to_wire_bytes().unwrap();
            assert_eq!(bytes.capacity(), bytes.len(), "welcome {welcome_len}");
            assert_eq!(
                bytes.as_slice(),
                rmp_serde::to_vec_named(&bundle).unwrap().as_slice(),
                "the counted encoding equals the library encoding"
            );
            assert_eq!(
                ActorInvitationBundle::from_wire_bytes(&bytes).unwrap(),
                bundle
            );
        }
    }

    /// The streamed key-material hash equals SHA-256 over the library JCS
    /// encoding, across seed shapes and the byte values whose decimal forms
    /// change length (0, 9, 10, 99, 100, 255).
    #[test]
    fn key_material_jcs_hash_equals_library_jcs() {
        const EDGE_BYTES: [u8; 6] = [0, 9, 10, 99, 100, 255];
        let seeds: Vec<Option<Vec<u8>>> = vec![
            None,
            Some(vec![]),
            Some(vec![EDGE_BYTES[1]]),
            Some(EDGE_BYTES.iter().copied().cycle().take(32).collect()),
            Some(EDGE_BYTES.iter().copied().cycle().take(100).collect()),
        ];
        for edge in EDGE_BYTES {
            for seed in &seeds {
                let mut key = [edge; 32];
                key[31] = EDGE_BYTES[usize::from(edge) % EDGE_BYTES.len()];
                let km = InvitationKeyMaterial {
                    context_metadata_key: key,
                    sender_key_seed: seed.clone(),
                };
                assert_eq!(
                    km.jcs_sha256(),
                    jcs_sha256(&km).unwrap(),
                    "key byte {edge}, seed {:?}",
                    seed.as_ref().map(Vec::len)
                );
            }
        }
    }

    /// The bundle's signing hash, computed with the streamed key-material
    /// hash, equals the same construction over the library JCS encoding.
    #[test]
    fn bundle_signing_hash_is_unchanged_by_the_streamed_key_material_hash() {
        for seed in [None, Some(vec![9u8, 9, 9, 9])] {
            let mut bundle = fixture_bundle();
            bundle.key_material.sender_key_seed = seed;
            let creator_did: &str = &bundle.creator_did;
            let library = canonical_hash(
                INVITATION_BUNDLE_DOMAIN,
                &[
                    CanonicalField::VarBytes(bundle.context_id.as_bytes()),
                    CanonicalField::VarBytes(creator_did.as_bytes()),
                    CanonicalField::Fixed32(&jcs_sha256(&bundle.relay_urls).unwrap()),
                    CanonicalField::Fixed32(&jcs_sha256(&bundle.welcome_message).unwrap()),
                    CanonicalField::Fixed32(&jcs_sha256(&bundle.key_material).unwrap()),
                    CanonicalField::Fixed32(&Sha256::digest(bundle.context_params.c()).into()),
                    CanonicalField::Fixed32(&jcs_sha256(&bundle.governed).unwrap()),
                    CanonicalField::Fixed32(&jcs_sha256(&bundle.metadata_snapshot).unwrap()),
                ],
            )
            .unwrap();
            assert_eq!(bundle.invitation_bundle_signing_hash().unwrap(), library);
        }
    }

    // -- Secret hygiene --------------------------------------------------------

    #[test]
    fn key_material_debug_redacts_secrets() {
        let km = InvitationKeyMaterial {
            context_metadata_key: [0x42; 32],
            sender_key_seed: Some(vec![1, 2, 3]),
        };
        let rendered = format!("{km:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("66")); // 0x42 would render as `66` in a byte array
        assert!(!rendered.contains('1'), "raw seed bytes must not appear");
    }

    /// The signature-in path (hash, sign elsewhere, `set_signature`) stores the
    /// same bytes as the raw-key `sign`, and the result verifies.
    #[test]
    fn with_signature_matches_sign() {
        use ed25519_dalek::Signer as _;

        let sk = signing_key(7);

        let mut signed = fixture_bundle();
        signed.sign(&sk).unwrap();
        let mut set = fixture_bundle();
        let hash = set.invitation_bundle_signing_hash().unwrap();
        set.set_signature(sk.sign(&hash).to_bytes());
        assert_eq!(set.signature, signed.signature);
        set.verify(&sk.verifying_key()).unwrap();
        // A signature over another bundle's hash does not verify here.
        let mut other = fixture_bundle();
        other.context_id = "another-context".to_owned();
        let other_hash = other.invitation_bundle_signing_hash().unwrap();
        set.set_signature(sk.sign(&other_hash).to_bytes());
        assert!(set.verify(&sk.verifying_key()).is_err());

        let mut signed = fixture_join();
        signed.sign(&sk).unwrap();
        let mut set = fixture_join();
        let hash = set.join_response_signing_hash().unwrap();
        set.set_signature(sk.sign(&hash).to_bytes());
        assert_eq!(set.signature, signed.signature);
        set.verify(&sk.verifying_key()).unwrap();
    }
}
