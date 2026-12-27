//! SCP Context Parameters MLS `group_context` extension (spec §5.13.3).
//!
//! Every SCP MLS group carries a custom `group_context` extension (IANA
//! private-use type ID `0xFF02`, RFC 9420 §17.3) whose `ExtensionData` is the
//! RFC 8785 (JCS) canonical-JSON encoding of an [`ActorContextExtension`]. Binding
//! the context's parameters into the MLS group identity makes them part of the
//! `group_id` derivation, so they are cryptographically committed and cannot be
//! silently altered after the group is created.
//!
//! This closes finding **FFI-02**: on a Welcome-based join, a joiner must not
//! build authority from parameters it merely received out-of-band from the
//! (untrusted) caller. Instead, the joiner recomputes the parameter hashes from
//! the context's declared parameters and checks them against the values the
//! group creator committed into `group_context` via [`ActorContextExtension`].
//! [`ActorContextExtension::verify_against`] performs that check (spec §5.13.3
//! validation rules 2-6 plus the creator-DID binding, rule 8).
//!
//! # Creator (genesis-admin) binding
//!
//! The extension also commits the group's **genesis `creator_did`** (rule 8).
//! A `Majority` or `Unanimity` governance policy names no identity, so its
//! `governance_policy_hash` carries none, and without a committed creator a
//! joiner has no cryptographic proof that the `creator_did` its (untrusted)
//! inviter supplied is the group's real creator. Committing `creator_did` into the `0xFF02` extension (part of
//! the group's committed cryptographic identity, immutable in `group_context`)
//! lets every joiner prove "this group's genesis creator is X" and refuse a
//! bundle that names any other admin. The committed value pins the **genesis**
//! creator (the initial `SingleAdmin` admin); admin *transfers* are not tracked
//! here — they apply from the authenticated event log AFTER join.
//!
//! This module is the pure protocol layer: the type, its canonical encoding,
//! the hash constructors, and the verification predicate. The MLS glue (writing
//! the extension into / reading it out of the `group_context`) lives in
//! `scp-mls`; the creator/joiner wiring lives in `scp-runtime`.
//!
//! # Canonical hashing
//!
//! All hashes are `SHA-256(RFC-8785-JCS(value))`, mirroring
//! [`ParentGovernanceConfig::content_hash`](super::nesting::ParentGovernanceConfig::content_hash)
//! and the cross-implementation canonical-hashing mandate in §9.5. JCS gives a
//! byte-identical serialization across independent implementations; SHA-256 over
//! those bytes yields a hash any conforming implementation reproduces exactly.
//!
//! See spec §5.13.3 and `.docs/specs/05-contexts.md`.

use std::time::Duration;

use scp_did::DID;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use super::governance::GovernanceModelConfig;
use super::key_positions::KeyPositions;
use super::nesting::ContextId;
use super::params::{
    CeilingPolicy, ContextMode, ContextParams, ContextParamsWireError, GenesisParams,
    GenesisParent, PromotionPolicy, parents_value,
};
use super::roles::CapabilityCeiling;

/// MLS `group_context` extension type ID for SCP context parameters.
///
/// `0xFF02` is in the IANA private-use range for MLS extension types
/// (`0xFF00`-`0xFFFF`, RFC 9420 §17.3). If SCP registers with IANA, an assigned
/// value will be introduced and accepted alongside this one during a transition
/// period (spec §5.13.3, "Extension type ID"). Defining it here gives the
/// `scp-mls` layer a single canonical source for the constant.
pub const SCP_CONTEXT_EXTENSION_TYPE_ID: u16 = 0xFF02;

/// The largest `creation_timestamp_secs` an `0xFF02` extension may carry.
///
/// The value is 2^53 − 1 (spec §5.13.3 "Serialization"). RFC 8785 writes every
/// number as an IEEE 754 double, which holds every integer up to this value
/// exactly.
pub const MAX_CREATION_TIMESTAMP_SECS: u64 = (1 << 53) - 1;

/// The largest `ttl_secs` an `0xFF02` extension may carry, 2^53 − 1 (spec
/// §5.13.3 "Serialization"), for the reason [`MAX_CREATION_TIMESTAMP_SECS`]
/// gives.
pub const MAX_TTL_SECS: u64 = (1 << 53) - 1;

/// How far past a member's own clock a committed `creation_timestamp_secs`
/// may lie.
///
/// This is the 5-minute future bound of `09-security-model.md` §9.8.2, which
/// spec §5.13.3 rule 9 applies to the committed creation timestamp.
pub const CREATION_TIMESTAMP_FUTURE_BOUND_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// ScpContextBindingError
// ---------------------------------------------------------------------------

/// Failure kinds for [`ActorContextExtension::verify_against`] and the canonical
/// encode/decode helpers.
///
/// The mismatch variants correspond to spec §5.13.3 validation rules 2-6 plus
/// the creator-DID binding (rule 8). The runtime maps them onto its own
/// `ContextError` when a Welcome-based join is rejected. The two infrastructural
/// variants ([`SerializationFailed`] / [`DeserializationFailed`]) surface
/// canonical-JSON failures — they are kept distinct from the semantic mismatches
/// because they signal an internal / wire-format fault rather than a
/// parameter-binding violation, and neither may be discarded with an `unwrap`
/// (§ "No shortcuts").
///
/// [`SerializationFailed`]: ScpContextBindingError::SerializationFailed
/// [`DeserializationFailed`]: ScpContextBindingError::DeserializationFailed
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScpContextBindingError {
    /// Rule 2: the extension's `context_id` does not match the context's
    /// declared identity.
    #[error("context_id mismatch: extension binds {expected:?}, context is {actual:?}")]
    ContextIdMismatch {
        /// The `context_id` committed in the extension.
        expected: ContextId,
        /// The context's actual declared identity.
        actual: ContextId,
    },

    /// Rule 8: the extension's committed `creator_did` does not match the
    /// creator/admin DID the joiner presents (the bundle's `creator_did` on a
    /// Welcome-based join; the snapshot's `role_state.creator_did` on
    /// import/restore).
    ///
    /// The committed value pins the group's **genesis** creator/admin. This is
    /// the sole cryptographic anchor of creator identity for governance
    /// policies that name no identity (`Majority`, `Unanimity`): a mismatch means the presented
    /// creator is NOT the party the group committed at creation, so no authority
    /// may be built for them.
    #[error("creator DID mismatch: extension binds {expected}, presented {actual}")]
    CreatorMismatch {
        /// The genesis `creator_did` committed in the extension.
        expected: DID,
        /// The `creator_did` the joiner presented.
        actual: DID,
    },

    /// Rule 3: `governance_policy_hash` does not match
    /// `SHA-256(JCS(params.governance))`.
    #[error("governance policy hash does not match the context's declared governance model")]
    GovernanceHashMismatch,

    /// Rule 4: `ceiling_hash` does not match
    /// `SHA-256(JCS(capability_ceiling))`.
    #[error("ceiling hash does not match the context's declared capability ceiling")]
    CeilingHashMismatch,

    /// Rule 4: `ceiling_policy` does not match `params.ceiling_policy`.
    #[error("ceiling policy mismatch: extension={extension}, params={params}")]
    CeilingPolicyMismatch {
        /// The `ceiling_policy` byte committed in the extension.
        extension: u8,
        /// The `ceiling_policy` byte derived from the context's parameters.
        params: u8,
    },

    /// Rule 4: `context_mode` does not match `params.mode`.
    #[error("context mode mismatch: extension={extension}, params={params}")]
    ModeMismatch {
        /// The `context_mode` byte committed in the extension.
        extension: u8,
        /// The `context_mode` byte derived from the context's parameters.
        params: u8,
    },

    /// Rule 10: `ttl_secs` does not equal the `ttl` of the genesis
    /// parameters, in seconds, or a governed `ttl` that is present differs
    /// from it.
    #[error("ttl mismatch: extension commits {extension:?} s, parameters hold {params:?} s")]
    TtlMismatch {
        /// The `ttl_secs` committed in the extension.
        extension: Option<u64>,
        /// The `ttl` of the parameters checked against it, in seconds.
        params: Option<u64>,
    },

    /// Rule 10: `promotion_policy` does not equal the promotion policy of the
    /// genesis parameters.
    #[error("promotion policy mismatch: extension={extension}, params={params}")]
    PromotionPolicyMismatch {
        /// The `promotion_policy` byte committed in the extension.
        extension: u8,
        /// The promotion policy byte of the genesis parameters.
        params: u8,
    },

    /// Spec §5.13.3 "TTL and promotion policy": a `ttl` with a fractional
    /// second has no `ttl_secs`, so creation refuses it.
    #[error("a ttl of {nanos} ns is not a whole number of seconds")]
    TtlNotWholeSeconds {
        /// The refused `ttl`, in nanoseconds.
        nanos: u128,
    },

    /// Spec §5.13.3 "Serialization": `ttl_secs` is above [`MAX_TTL_SECS`]
    /// (2^53 − 1), a value RFC 8785 cannot write exactly.
    #[error("ttl_secs {value} exceeds 2^53 - 1")]
    TtlOutOfRange {
        /// The out-of-range TTL, in seconds.
        value: u64,
    },

    /// Rule 1: `promotion_policy` is neither 0 (`NoPromotion`) nor 1
    /// (`Promotable`).
    #[error("promotion_policy {value} is neither 0 nor 1")]
    PromotionPolicyOutOfRange {
        /// The decoded value.
        value: u8,
    },

    /// Spec §5.13.3 "Serialization": `binding_epoch` or `governance_epoch`
    /// is above 2^53 − 1, a value RFC 8785 cannot write exactly.
    #[error("{member} {value} exceeds 2^53 - 1")]
    EpochOutOfRange {
        /// The member's name.
        member: &'static str,
        /// The out-of-range value.
        value: u64,
    },

    /// `ceiling_policy` or `context_update_run` is neither 0 nor 1 (§5.13.3,
    /// the members' definitions and "Serialization").
    #[error("{member} {value} is neither 0 nor 1")]
    FlagOutOfRange {
        /// The member's name.
        member: &'static str,
        /// The decoded value.
        value: u8,
    },

    /// Rule 1: `context_mode` is neither 0 (`Encrypted`) nor 1 (`Broadcast`).
    #[error("context_mode {value} is neither 0 nor 1")]
    ContextModeOutOfRange {
        /// The decoded value.
        value: u8,
    },

    /// Rule 10, state check: the SHA-256 of the held genesis
    /// `context_params` bytes differs from the genesis record's
    /// `params_hash`.
    #[error("the held context_params bytes do not hash to the genesis record's params_hash")]
    ParamsHashMismatch,

    /// Rule 10, state check: the held genesis `context_params` bytes are not
    /// a `c` a member accepts (spec §5.12.3.5 "Acceptance").
    #[error("the held context_params bytes are refused: {0}")]
    GenesisParamsRefused(ContextParamsWireError),

    /// Rule 10: a bundle or snapshot carries no governed `ttl` in a context
    /// whose committed `ttl_secs` is present and whose `promotion_policy`
    /// is 1. The context may have been promoted, but no member checks the
    /// promotion record of rule 13 yet, so the member refuses it.
    // Stub — see RCTX-017
    #[error(
        "the governed ttl is absent while the extension commits ttl_secs {ttl_secs}, \
         and no committed governance state records the promotion"
    )]
    PromotionUnverified {
        /// The committed `ttl_secs`.
        ttl_secs: u64,
    },

    /// Rule 1: the MLS group carries no `0xFF02` extension, so it is not an
    /// SCP context.
    #[error("the MLS group carries no scp_context_params (0xFF02) extension")]
    ExtensionAbsent,

    /// Rule 9: the snapshot records a creation timestamp other than the
    /// committed `creation_timestamp_secs`.
    #[error(
        "the snapshot records creation timestamp {recorded}, the extension commits {committed}"
    )]
    RecordedCreationTimestampMismatch {
        /// The creation timestamp the snapshot records.
        recorded: u64,
        /// The committed `creation_timestamp_secs`.
        committed: u64,
    },

    /// Rule 11: a `GroupContextExtensions` proposal changes this genesis field
    /// of the `0xFF02` extension.
    #[error("the proposal changes the genesis field {field}")]
    GenesisFieldChanged {
        /// The name of the changed field.
        field: &'static str,
    },

    /// Rules 5-6: the root/child parent structure is malformed (a root carries
    /// parent data, a child is missing it, or `parent_context_ids` is not
    /// sorted lexicographically without duplicates).
    #[error("parent structure invalid: {reason}")]
    ParentStructureInvalid {
        /// Human-readable description of the structural violation.
        reason: String,
    },

    /// Spec §5.13.3 "Serialization": `member` holds a context identifier
    /// that is not its text form, `"ctx-"` and 64 lowercase hexadecimal
    /// characters (§5.16.6). The error carries no part of the identifier.
    #[error("{member} holds a context identifier that is not its text form")]
    ContextIdNotTextForm {
        /// `context_id` or `parent_context_ids`.
        member: &'static str,
    },

    /// Spec §5.13.3 "Serialization": `creation_timestamp_secs` is above
    /// [`MAX_CREATION_TIMESTAMP_SECS`] (2^53 − 1), a value RFC 8785 cannot
    /// write exactly.
    #[error("creation_timestamp_secs {value} exceeds 2^53 - 1")]
    CreationTimestampOutOfRange {
        /// The out-of-range creation timestamp.
        value: u64,
    },

    /// Spec §5.13.3 rule 9: `creation_timestamp_secs` lies later than the
    /// member's clock plus [`CREATION_TIMESTAMP_FUTURE_BOUND_SECS`].
    #[error(
        "creation_timestamp_secs {value} lies more than {bound_secs} s after the member's clock {now_secs}"
    )]
    CreationTimestampInFuture {
        /// The committed creation timestamp.
        value: u64,
        /// The member's clock, in Unix seconds.
        now_secs: u64,
        /// The future bound, [`CREATION_TIMESTAMP_FUTURE_BOUND_SECS`].
        bound_secs: u64,
    },

    /// Canonical (JCS) serialization of the extension or a hash input failed.
    #[error("canonical serialization failed: {0}")]
    SerializationFailed(String),

    /// Canonical decoding of extension bytes failed.
    #[error("canonical deserialization failed: {0}")]
    DeserializationFailed(String),

    /// The extension bytes decode, but are not the RFC 8785 form of the value
    /// they decode to: an escaped character, whitespace, another key order or
    /// an unknown key (spec §5.13.3, "Serialization": "A member rejects an
    /// extension that writes any member in another form").
    #[error("the extension is not written in its canonical form")]
    NotCanonicalForm,
}

// ---------------------------------------------------------------------------
// ActorContextExtension
// ---------------------------------------------------------------------------

/// The SCP context parameters bound into an MLS group's `group_context`
/// (spec §5.13.3).
///
/// Carried as the `ExtensionData` of the `0xFF02` extension, serialized with
/// RFC 8785 canonical JSON. Field order is fixed by the spec; JCS re-sorts JSON
/// object keys by Unicode code point, so the on-wire byte order is independent
/// of this declaration order (the declaration order is kept aligned with the
/// spec for readability).
///
/// The hashes commit to the context's governance model, capability ceiling, and
/// — for child contexts — parent lineage, so a joiner can verify the parameters
/// it was handed against the ones the creator cryptographically committed. The
/// `creator_did` field commits the group's genesis creator/admin, so a joiner
/// can prove the `creator_did` its untrusted inviter supplied is the real one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorContextExtension {
    /// The SCP context ID this group represents.
    pub context_id: ContextId,
    /// The group's genesis creator/admin DID (spec §5.13.3 rule 8). Committed at
    /// group creation and immutable in `group_context`; pins the INITIAL admin
    /// (e.g. the `SingleAdmin` admin). Admin transfers are NOT tracked here —
    /// they apply from the authenticated event log after join.
    pub creator_did: DID,
    /// `T0`: the Unix-seconds `timestamp` the creator stamped on the context's
    /// `ContextCreated` event-log leaf (spec §5.13.3 "Creation timestamp"). A
    /// genesis fact no Commit changes. Members install it as the base of the
    /// pseudonym rotation schedule (`09-security-model.md` §9.10.4.1) and of
    /// the TTL deadline (§5.10) under rule 9. At most
    /// [`MAX_CREATION_TIMESTAMP_SECS`]; required on the wire, so an extension
    /// that omits it does not decode.
    pub creation_timestamp_secs: u64,
    /// Context processing mode: `0` = Encrypted, `1` = Broadcast
    /// (matches [`ContextMode`] discriminants). A genesis fact (§5.13.3
    /// "Context mode"); decode refuses any other value.
    pub context_mode: u8,
    /// The genesis `ttl` in whole seconds, or `None` for a context created
    /// without one (§5.13.3 "TTL and promotion policy"). A genesis fact no
    /// Commit changes; members install the TTL-deadline base from it (rule
    /// 10). At most [`MAX_TTL_SECS`]. Required on the wire, `null` for
    /// `None`, so an extension that omits it does not decode.
    #[serde(deserialize_with = "required_ttl_secs")]
    pub ttl_secs: Option<u64>,
    /// The genesis promotion policy: `0` = `NoPromotion`, `1` = `Promotable`
    /// (matches [`PromotionPolicy`] discriminants). A genesis fact no Commit
    /// changes; decode refuses any other value.
    pub promotion_policy: u8,
    /// `SHA-256(JCS(governance_policy))` — commits the governance model.
    /// Written as 64 lowercase hexadecimal characters (§5.13.3
    /// "Serialization").
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub governance_policy_hash: [u8; 32],
    /// Ceiling mutability policy: `0` = Immutable, `1` = Governed
    /// (matches [`CeilingPolicy`] discriminants).
    pub ceiling_policy: u8,
    /// `SHA-256` of `capability_ceiling`'s RFC 8785 form — commits the
    /// capability ceiling. Written as 64 lowercase hexadecimal characters
    /// (§5.13.3 "Serialization").
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub ceiling_hash: [u8; 32],
    /// Parent context IDs, sorted lexicographically. Empty for root contexts.
    pub parent_context_ids: Vec<ContextId>,
    /// `SHA-256(JCS(parent_governance_configs))` — commits the parent lineage's
    /// governance configuration. `None` for root contexts. Written as `null`,
    /// or as 64 lowercase hexadecimal characters (§5.13.3 "Serialization").
    #[serde(with = "crate::serde_util::option_lower_hex_32")]
    pub parent_governance_hash: Option<[u8; 32]>,
    /// [`KeyPositions::hash`]: the SHA-256 of the RFC 8785 form of the
    /// group's recorded key positions (spec §5.13.3 "Key positions", rules 11
    /// and 17). Written as 64 lowercase hexadecimal characters
    /// (§5.13.3 "Serialization"); an extension that omits it, or writes it in
    /// another form, does not decode.
    #[serde(with = "crate::serde_util::lower_hex_32")]
    pub key_positions_hash: [u8; 32],
}

/// The genesis facts every [`ActorContextExtension`] constructor commits (spec
/// §5.13.3): the context's identity, its genesis creator, its creation
/// timestamp, and the parameters the hashes bind.
#[derive(Debug, Clone)]
pub struct ScpContextGenesis<'a> {
    /// The SCP context ID (rule 2).
    pub context_id: ContextId,
    /// The group's genesis creator/admin (rule 8).
    pub creator_did: DID,
    /// The `timestamp` of the context's `ContextCreated` leaf, `T0` (rule 9).
    /// At most [`MAX_CREATION_TIMESTAMP_SECS`].
    pub creation_timestamp_secs: u64,
    /// The context mode (rule 4).
    pub mode: ContextMode,
    /// The genesis `ttl` `ttl_secs` commits (rule 10); a whole number of
    /// seconds, at most [`MAX_TTL_SECS`].
    pub ttl: Option<Duration>,
    /// The genesis promotion policy `promotion_policy` commits (rule 10).
    pub promotion_policy: PromotionPolicy,
    /// The governance policy `governance_policy_hash` commits (rule 3,
    /// spec 05 §5.13.3).
    pub governance: &'a GovernanceModelConfig,
    /// The ceiling mutability policy (rule 4).
    pub ceiling_policy: CeilingPolicy,
    /// The capability ceiling `ceiling_hash` commits (rule 4).
    pub ceiling: &'a CapabilityCeiling,
    /// The key positions the group starts with, whose
    /// [`KeyPositions::hash`] the extension commits as `key_positions_hash`
    /// ("Key positions", rule 17).
    pub key_positions: &'a KeyPositions,
}

impl ScpContextGenesis<'_> {
    /// Builds the extension with the given parent data, after rejecting a
    /// creation timestamp above [`MAX_CREATION_TIMESTAMP_SECS`] and a `ttl`
    /// that [`ttl_secs_of`] refuses.
    fn into_extension(
        self,
        parent_context_ids: Vec<ContextId>,
        parent_governance_hash: Option<[u8; 32]>,
    ) -> Result<ActorContextExtension, ScpContextBindingError> {
        check_creation_timestamp_range(self.creation_timestamp_secs)?;
        Ok(ActorContextExtension {
            context_id: self.context_id,
            creator_did: self.creator_did,
            creation_timestamp_secs: self.creation_timestamp_secs,
            context_mode: self.mode as u8,
            ttl_secs: ttl_secs_of(self.ttl)?,
            promotion_policy: promotion_policy_code(self.promotion_policy),
            governance_policy_hash: governance_policy_hash(self.governance)?,
            ceiling_policy: self.ceiling_policy as u8,
            ceiling_hash: ceiling_hash(self.ceiling)?,
            parent_context_ids,
            parent_governance_hash,
            key_positions_hash: self.key_positions.hash(),
        })
    }
}

/// Deserializes `ttl_secs` with no default, so an extension that omits the
/// member does not decode (rule 1); `null` reads as `None`.
fn required_ttl_secs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(deserializer)
}

/// Rejects a creation timestamp above [`MAX_CREATION_TIMESTAMP_SECS`].
pub(crate) const fn check_creation_timestamp_range(
    value: u64,
) -> Result<(), ScpContextBindingError> {
    if value > MAX_CREATION_TIMESTAMP_SECS {
        return Err(ScpContextBindingError::CreationTimestampOutOfRange { value });
    }
    Ok(())
}

impl ActorContextExtension {
    /// Builds the extension for a **root** context (no parents).
    ///
    /// Per validation rule 6, `parent_context_ids` is empty and
    /// `parent_governance_hash` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::CreationTimestampOutOfRange`] if
    /// `genesis.creation_timestamp_secs` exceeds [`MAX_CREATION_TIMESTAMP_SECS`],
    /// or [`ScpContextBindingError::SerializationFailed`] if the governance
    /// model or capability ceiling cannot be canonically serialized.
    pub fn for_root(genesis: ScpContextGenesis<'_>) -> Result<Self, ScpContextBindingError> {
        genesis.into_extension(Vec::new(), None)
    }

    /// Builds the extension for a **child** context from already-computed parent
    /// data: the parent context IDs and the parent-governance hash (see
    /// [`parent_governance_hash`]).
    ///
    /// `parent_context_ids` is normalized (sorted lexicographically, duplicates
    /// removed) so the result always satisfies validation rule 5. A child must
    /// have at least one parent.
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::ParentStructureInvalid`] if
    /// `parent_context_ids` is empty,
    /// [`ScpContextBindingError::CreationTimestampOutOfRange`] if
    /// `genesis.creation_timestamp_secs` exceeds [`MAX_CREATION_TIMESTAMP_SECS`],
    /// or [`ScpContextBindingError::SerializationFailed`] if the governance
    /// model or capability ceiling cannot be canonically serialized.
    pub fn for_child(
        genesis: ScpContextGenesis<'_>,
        mut parent_context_ids: Vec<ContextId>,
        parent_governance_hash: [u8; 32],
    ) -> Result<Self, ScpContextBindingError> {
        parent_context_ids.sort();
        parent_context_ids.dedup();
        if parent_context_ids.is_empty() {
            return Err(ScpContextBindingError::ParentStructureInvalid {
                reason: "child context requires at least one parent context id".to_owned(),
            });
        }
        genesis.into_extension(parent_context_ids, Some(parent_governance_hash))
    }

    /// Convenience constructor for a **child** context that derives the sorted
    /// parent context IDs and the parent-governance hash directly from the
    /// parent references.
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::ParentStructureInvalid`] if `parents`
    /// is empty, [`ScpContextBindingError::CreationTimestampOutOfRange`] if
    /// `genesis.creation_timestamp_secs` exceeds [`MAX_CREATION_TIMESTAMP_SECS`],
    /// or [`ScpContextBindingError::SerializationFailed`] if any hash input
    /// cannot be canonically serialized.
    pub fn for_child_from_parents(
        genesis: ScpContextGenesis<'_>,
        parents: &[GenesisParent],
    ) -> Result<Self, ScpContextBindingError> {
        if parents.is_empty() {
            return Err(ScpContextBindingError::ParentStructureInvalid {
                reason: "child context requires at least one parent context".to_owned(),
            });
        }
        let parent_governance_hash = parent_governance_hash(parents)?;
        let parent_context_ids = parents.iter().map(|p| p.context_id.clone()).collect();
        Self::for_child(genesis, parent_context_ids, parent_governance_hash)
    }

    /// Serializes the extension to its canonical (RFC 8785 JCS) byte
    /// representation — the `ExtensionData` payload for the `0xFF02` extension.
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::SerializationFailed`] on canonical
    /// serialization failure.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ScpContextBindingError> {
        crate::jcs::to_vec(self, crate::jcs::IntegerBound::Safe)
            .map_err(ScpContextBindingError::SerializationFailed)
    }

    /// Deserializes an extension from canonical bytes produced by
    /// [`Self::to_canonical_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::DeserializationFailed`] if the bytes
    /// are not valid canonical JSON for this type, including bytes that omit a
    /// field such as `creation_timestamp_secs` (spec §5.13.3 rule 1), or
    /// [`ScpContextBindingError::CreationTimestampOutOfRange`] if the decoded
    /// `creation_timestamp_secs` exceeds [`MAX_CREATION_TIMESTAMP_SECS`], the
    /// error of [`Self::check_value_ranges`] for a `ttl_secs`,
    /// `promotion_policy` or `context_mode` out of its range, or
    /// [`ScpContextBindingError::NotCanonicalForm`] if the bytes are not
    /// [`Self::to_canonical_bytes`] of the value they decode to, which refuses
    /// every other writing of every member at once. Bytes that omit
    /// `ttl_secs`, `promotion_policy` or `context_mode` fail as
    /// [`ScpContextBindingError::DeserializationFailed`] naming the member.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ScpContextBindingError> {
        let extension: Self = serde_json::from_slice(bytes)
            .map_err(|e| ScpContextBindingError::DeserializationFailed(e.to_string()))?;
        extension.check_value_ranges()?;
        if extension.to_canonical_bytes()? != bytes {
            return Err(ScpContextBindingError::NotCanonicalForm);
        }
        Ok(extension)
    }

    /// Checks every bounded member against its range (spec §5.13.3 rule 1 and
    /// "Serialization"): `creation_timestamp_secs` and `ttl_secs` at most
    /// 2^53 − 1, `context_mode` and `promotion_policy` 0 or 1.
    ///
    /// # Errors
    ///
    /// [`ScpContextBindingError::CreationTimestampOutOfRange`],
    /// [`ScpContextBindingError::TtlOutOfRange`],
    /// [`ScpContextBindingError::ContextModeOutOfRange`] or
    /// [`ScpContextBindingError::PromotionPolicyOutOfRange`] for the first
    /// member out of range, in that order.
    pub fn check_value_ranges(&self) -> Result<(), ScpContextBindingError> {
        check_creation_timestamp_range(self.creation_timestamp_secs)?;
        if let Some(value) = self.ttl_secs
            && value > MAX_TTL_SECS
        {
            return Err(ScpContextBindingError::TtlOutOfRange { value });
        }
        if self.context_mode > 1 {
            return Err(ScpContextBindingError::ContextModeOutOfRange {
                value: self.context_mode,
            });
        }
        if self.promotion_policy > 1 {
            return Err(ScpContextBindingError::PromotionPolicyOutOfRange {
                value: self.promotion_policy,
            });
        }
        Ok(())
    }

    /// The committed `T0` a member installs under spec §5.13.3 rule 9, after
    /// checking it against the member's clock `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ScpContextBindingError::CreationTimestampOutOfRange`] for a
    /// value above [`MAX_CREATION_TIMESTAMP_SECS`], or
    /// [`ScpContextBindingError::CreationTimestampInFuture`] for a value later
    /// than `now_secs` plus [`CREATION_TIMESTAMP_FUTURE_BOUND_SECS`].
    pub fn committed_creation_timestamp(
        &self,
        now_secs: u64,
    ) -> Result<u64, ScpContextBindingError> {
        let value = self.creation_timestamp_secs;
        check_creation_timestamp_range(value)?;
        if value > now_secs.saturating_add(CREATION_TIMESTAMP_FUTURE_BOUND_SECS) {
            return Err(ScpContextBindingError::CreationTimestampInFuture {
                value,
                now_secs,
                bound_secs: CREATION_TIMESTAMP_FUTURE_BOUND_SECS,
            });
        }
        Ok(value)
    }

    /// Verifies the extension against a context's declared identity, genesis
    /// creator, and parameters (spec §5.13.3 validation rules 2-6 plus the
    /// creator-DID binding, rule 8).
    ///
    /// - **Rule 2:** `context_id` matches `context_id`.
    /// - **Rule 8:** `creator_did` matches the presented `creator_did` (the
    ///   bundle's `creator_did` on join; the snapshot's `role_state.creator_did`
    ///   on import/restore). This is the sole cryptographic anchor of admin
    ///   identity for DID-less governance models.
    /// - **Rule 3:** `governance_policy_hash == SHA-256(JCS(params.governance))`.
    /// - **Rule 4:** `ceiling_hash == SHA-256(JCS(capability_ceiling))`,
    ///   `ceiling_policy == params.ceiling_policy`, and
    ///   `context_mode == params.mode`.
    /// - **Rule 10:** `ttl_secs` equals `params.ttl` in whole seconds and is
    ///   `None` exactly when it is, and `promotion_policy` equals
    ///   `params.promotion_policy`. `params` are the genesis parameters `c`
    ///   holds, never governed values.
    /// - **Rule 1 (ranges):** [`Self::check_value_ranges`].
    /// - **Rules 5-6 (structural):** a root has empty parents and no
    ///   parent-governance hash; a child has non-empty, lexicographically-sorted
    ///   parents and a parent-governance hash.
    ///
    /// # Structural-only parent check
    ///
    /// The parent-lineage check here is *structural self-consistency only*. A
    /// full re-verification of `parent_governance_hash` requires the parents'
    /// governance configurations, which a Welcome-based joiner may not hold at
    /// this layer. When those configurations are available, the caller
    /// recomputes the hash via [`parent_governance_hash`] and compares.
    ///
    /// # Errors
    ///
    /// Returns the [`ScpContextBindingError`] variant for the first failing rule,
    /// or [`ScpContextBindingError::SerializationFailed`] if a comparison hash
    /// cannot be computed.
    pub fn verify_against(
        &self,
        context_id: &ContextId,
        creator_did: &DID,
        params: &ContextParams,
    ) -> Result<(), ScpContextBindingError> {
        // Rule 2: context_id binding.
        if &self.context_id != context_id {
            return Err(ScpContextBindingError::ContextIdMismatch {
                expected: self.context_id.clone(),
                actual: context_id.clone(),
            });
        }

        // Rule 8: genesis creator/admin binding. The committed `creator_did`
        // pins the group's real creator; a caller-supplied `creator_did` that
        // diverges is refused BEFORE any authority (governance engine, admin
        // set) is built for it. This closes the DID-less-governance
        // (SingleAdmin) admin-substitution path where `governance_policy_hash`
        // is a constant and therefore commits no identity.
        if &self.creator_did != creator_did {
            return Err(ScpContextBindingError::CreatorMismatch {
                expected: self.creator_did.clone(),
                actual: creator_did.clone(),
            });
        }

        // Rules 3 and 4a: the policy hashes, here against the same parameters.
        self.verify_policy_hashes(
            &params.governance,
            &CapabilityCeiling::new(params.ceiling.iter().cloned()),
        )?;
        self.verify_genesis_facts(params)
    }

    /// Rules 3 and 4a: `governance_policy_hash` and `ceiling_hash` against a
    /// governance policy and a capability ceiling.
    fn verify_policy_hashes(
        &self,
        governance: &GovernanceModelConfig,
        ceiling: &CapabilityCeiling,
    ) -> Result<(), ScpContextBindingError> {
        // Rule 3: governance policy hash.
        if self.governance_policy_hash != governance_policy_hash(governance)? {
            return Err(ScpContextBindingError::GovernanceHashMismatch);
        }

        // Rule 4a: ceiling hash, over `capability_ceiling`'s RFC 8785 form,
        // which sorts the entries, so the hash is independent of the ordering
        // of the parameters' ceiling list.
        if self.ceiling_hash != ceiling_hash(ceiling)? {
            return Err(ScpContextBindingError::CeilingHashMismatch);
        }
        Ok(())
    }

    /// The checks against the genesis parameters `c` holds: the value ranges,
    /// rules 4b and 4c (ceiling policy and mode), rule 10 (TTL and promotion
    /// policy) and rules 5-6 (parent structure).
    fn verify_genesis_facts(&self, params: &ContextParams) -> Result<(), ScpContextBindingError> {
        self.check_value_ranges()?;

        // Rule 4b: ceiling policy.
        let params_ceiling_policy = params.ceiling_policy as u8;
        if self.ceiling_policy != params_ceiling_policy {
            return Err(ScpContextBindingError::CeilingPolicyMismatch {
                extension: self.ceiling_policy,
                params: params_ceiling_policy,
            });
        }

        // Rule 4c: context mode.
        let params_mode = params.mode as u8;
        if self.context_mode != params_mode {
            return Err(ScpContextBindingError::ModeMismatch {
                extension: self.context_mode,
                params: params_mode,
            });
        }

        // Rule 10: the TTL and the promotion policy are the genesis ones.
        let params_ttl = ttl_secs_of(params.ttl)?;
        if self.ttl_secs != params_ttl {
            return Err(ScpContextBindingError::TtlMismatch {
                extension: self.ttl_secs,
                params: params_ttl,
            });
        }
        let params_promotion = promotion_policy_code(params.promotion_policy);
        if self.promotion_policy != params_promotion {
            return Err(ScpContextBindingError::PromotionPolicyMismatch {
                extension: self.promotion_policy,
                params: params_promotion,
            });
        }

        // Rules 5-6: root/child parent structure.
        self.verify_parent_structure()
    }

    /// Rule 10 for a governed `ttl` a bundle or a snapshot carries beside
    /// `c`: a present value equals `ttl_secs`. An absent one while `ttl_secs`
    /// is present is the state a promotion leaves (§5.10), which no context
    /// whose `promotion_policy` is 0 reaches, so there it is refused. In a
    /// context whose `promotion_policy` is 1, `origin` decides: state received
    /// from another party is refused, because the receiver cannot learn from
    /// it whether the promotion happened, and the member's own sealed state,
    /// its record of the promotion it executed, is accepted.
    ///
    /// # Errors
    ///
    /// [`ScpContextBindingError::TtlMismatch`] when `governed_ttl` is present
    /// and differs from `ttl_secs`, or is absent while `ttl_secs` is present
    /// and `promotion_policy` is 0;
    /// [`ScpContextBindingError::PromotionUnverified`] when it is absent while
    /// `ttl_secs` is present, `promotion_policy` is 1 and `origin` is
    /// [`StateOrigin::Received`]; or the error of [`ttl_secs_of`].
    pub fn verify_governed_ttl(
        &self,
        governed_ttl: Option<Duration>,
        origin: StateOrigin,
    ) -> Result<(), ScpContextBindingError> {
        let governed = ttl_secs_of(governed_ttl)?;
        match (governed, self.ttl_secs) {
            (None, Some(ttl_secs)) if self.promotion_policy == 1 => match origin {
                // Stub — see RCTX-017: both arms become the comparison with
                // the promotion record rule 13's `governance_state_hash`
                // commits.
                StateOrigin::Received => {
                    Err(ScpContextBindingError::PromotionUnverified { ttl_secs })
                }
                StateOrigin::OwnSealedStore => Ok(()),
            },
            (governed, committed) if governed != committed => {
                Err(ScpContextBindingError::TtlMismatch {
                    extension: committed,
                    params: governed,
                })
            }
            _ => Ok(()),
        }
    }

    /// Rule 11, genesis half: checks that `proposed`, the `0xFF02` extension
    /// a `GroupContextExtensions` proposal carries, keeps every genesis field
    /// of `self`, the extension the receiver's group context holds.
    ///
    /// # Errors
    ///
    /// [`ScpContextBindingError::GenesisFieldChanged`] naming the first
    /// changed field, in the order rule 11 lists them.
    pub fn verify_genesis_fields_unchanged(
        &self,
        proposed: &Self,
    ) -> Result<(), ScpContextBindingError> {
        let changed = if self.context_id != proposed.context_id {
            Some("context_id")
        } else if self.creator_did != proposed.creator_did {
            Some("creator_did")
        } else if self.creation_timestamp_secs != proposed.creation_timestamp_secs {
            Some("creation_timestamp_secs")
        } else if self.ttl_secs != proposed.ttl_secs {
            Some("ttl_secs")
        } else if self.promotion_policy != proposed.promotion_policy {
            Some("promotion_policy")
        } else if self.context_mode != proposed.context_mode {
            Some("context_mode")
        } else if self.ceiling_policy != proposed.ceiling_policy {
            Some("ceiling_policy")
        } else if self.parent_context_ids != proposed.parent_context_ids {
            Some("parent_context_ids")
        } else if self.parent_governance_hash != proposed.parent_governance_hash {
            Some("parent_governance_hash")
        } else {
            None
        };
        changed.map_or(Ok(()), |field| {
            Err(ScpContextBindingError::GenesisFieldChanged { field })
        })
    }

    /// Structural check for validation rules 5-6: a root context has empty
    /// parents and no parent-governance hash; a child context has non-empty,
    /// lexicographically-sorted (no-duplicate) parents and a parent-governance
    /// hash.
    fn verify_parent_structure(&self) -> Result<(), ScpContextBindingError> {
        check_parent_structure(
            &self.parent_context_ids,
            self.parent_governance_hash.as_ref(),
        )
    }
}

/// Rules 5 and 6 of spec §5.13.3 on the two parent members, for both
/// extension types: a root context has no parent identifiers and no
/// parent-governance hash; a child context has parent identifiers in
/// ascending byte order with no repeat, and a parent-governance hash.
///
/// # Errors
///
/// [`ScpContextBindingError::ParentStructureInvalid`] naming the rule
/// broken.
pub(crate) fn check_parent_structure(
    parent_context_ids: &[ContextId],
    parent_governance_hash: Option<&[u8; 32]>,
) -> Result<(), ScpContextBindingError> {
    match (
        parent_context_ids.is_empty(),
        parent_governance_hash.is_some(),
    ) {
        // Root: no parents, no parent-governance hash.
        (true, false) => Ok(()),
        // Child: parents present with a parent-governance hash.
        (false, true) => {
            let strictly_sorted = parent_context_ids.windows(2).all(|pair| pair[0] < pair[1]);
            if strictly_sorted {
                Ok(())
            } else {
                Err(ScpContextBindingError::ParentStructureInvalid {
                    reason: "parent_context_ids must be sorted lexicographically \
                                 without duplicates"
                        .to_owned(),
                })
            }
        }
        // Empty parents but a parent-governance hash: malformed root.
        (true, true) => Err(ScpContextBindingError::ParentStructureInvalid {
            reason: "root context must not carry a parent_governance_hash".to_owned(),
        }),
        // Parents present but no parent-governance hash: malformed child.
        (false, false) => Err(ScpContextBindingError::ParentStructureInvalid {
            reason: "child context must carry a parent_governance_hash".to_owned(),
        }),
    }
}

// ---------------------------------------------------------------------------
// The §5.13.3 state check
// ---------------------------------------------------------------------------

/// Why a `GroupContextExtensions` proposal fails spec 05 §5.13.3 rule 11.
///
/// It covers rule 11's `RequiredCapabilities` sentence and its rule-set
/// sentence ("The type names the rule set"), against the group context the
/// proposal replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupContextRefusal {
    /// The proposal changes, adds or drops the group's
    /// `RequiredCapabilities` extension.
    #[error("the proposal changes RequiredCapabilities")]
    RequiredCapabilitiesChanged,
    /// The group context carries no context extension type of a known rule
    /// set.
    #[error("the group context carries no context extension type of a known rule set")]
    NoKnownRuleSet,
}

/// Where the state a member checks against its group's `0xFF02` extension
/// came from (spec 05 §5.13.3 rule 10). A required argument of every rule 10
/// check, so no caller chooses by omission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateOrigin {
    /// The member's own sealed store: its restore and an actor respawn.
    OwnSealedStore,
    /// Another party: a Welcome join's invitation bundle or an imported
    /// snapshot.
    Received,
}

/// The state a running context in `Import` or `Resume` mode, or a restarted
/// member client, loads and checks against its group's `0xFF02` extension
/// (spec §5.13.3 rules 2, 3, 4 and 8).
#[derive(Debug, Clone, Copy)]
pub struct LoadedContextState<'a> {
    /// The context the state belongs to (rule 2).
    pub context_id: &'a ContextId,
    /// The `creator` of the context's genesis record (rule 8).
    pub creator_did: &'a DID,
    /// The governance policy in effect, which a Commit may have changed
    /// since genesis (rule 3).
    pub governance: &'a GovernanceModelConfig,
    /// The capability ceiling in effect, which a `ModifyCeiling` Commit may
    /// have changed since genesis (rule 4).
    pub capability_ceiling: &'a CapabilityCeiling,
    /// The governed `ttl` the state carries beside its genesis parameters
    /// (rule 10).
    pub governed_ttl: Option<Duration>,
    /// Where the state came from (rule 10).
    pub origin: StateOrigin,
}

/// The spec §5.13.3 state check of a running context in `Import` or `Resume`
/// mode and of a restarted member client, run before it installs any
/// governance engine, admin set or TTL timer.
///
/// In order: the SHA-256 of `params_bytes`, the genesis `context_params`
/// bytes the member holds, equals `genesis_params_hash`, the genesis
/// record's `params_hash`; the bytes are a `c` a member accepts;
/// `extension_data`, the `0xFF02` extension's data in the group context,
/// decodes (rule 1, with every member required); rules 2 and 8 against
/// `loaded`; rules 4b, 4c, 10 and 5-6 against the genesis parameters `c`
/// holds; and rules 3 and 4a against the governance policy and the ceiling
/// of the loaded current state, which can differ from the genesis ones.
/// Returns the decoded extension, from which the member installs `T0`, the
/// TTL-deadline base and the promotion policy (rules 9 and 10).
///
/// # Errors
///
/// [`ScpContextBindingError::ParamsHashMismatch`],
/// [`ScpContextBindingError::GenesisParamsRefused`], any decoding error of
/// [`ActorContextExtension::from_canonical_bytes`], or the error of the first
/// failing rule.
pub fn verify_state(
    params_bytes: &[u8],
    genesis_params_hash: &[u8; 32],
    extension_data: &[u8],
    loaded: &LoadedContextState<'_>,
) -> Result<ActorContextExtension, ScpContextBindingError> {
    let held_hash: [u8; 32] = Sha256::digest(params_bytes).into();
    if &held_hash != genesis_params_hash {
        return Err(ScpContextBindingError::ParamsHashMismatch);
    }
    let genesis = GenesisParams::from_wire(params_bytes.to_vec())
        .map_err(ScpContextBindingError::GenesisParamsRefused)?;
    let extension = ActorContextExtension::from_canonical_bytes(extension_data)?;
    if &extension.context_id != loaded.context_id {
        return Err(ScpContextBindingError::ContextIdMismatch {
            expected: extension.context_id,
            actual: loaded.context_id.clone(),
        });
    }
    if &extension.creator_did != loaded.creator_did {
        return Err(ScpContextBindingError::CreatorMismatch {
            expected: extension.creator_did,
            actual: loaded.creator_did.clone(),
        });
    }
    extension.verify_genesis_facts(genesis.params())?;
    extension.verify_governed_ttl(loaded.governed_ttl, loaded.origin)?;
    extension.verify_policy_hashes(loaded.governance, loaded.capability_ceiling)?;
    Ok(extension)
}

// ---------------------------------------------------------------------------
// Per-field values
// ---------------------------------------------------------------------------
//
// The value of each `0xFF02` member that both [`ActorContextExtension`] and
// the spec type [`ScpContextExtension`](super::running_extension::ScpContextExtension)
// carry, computed once for both.

/// The `ttl_secs` a `ttl` commits (spec §5.13.3 "TTL and promotion
/// policy"): its whole seconds, or `None` for no TTL. The creator writes
/// the field through this function, and rule 10 compares through it.
///
/// # Errors
///
/// [`ScpContextBindingError::TtlNotWholeSeconds`] for a `ttl` with a
/// fractional second, or [`ScpContextBindingError::TtlOutOfRange`] for one
/// above [`MAX_TTL_SECS`] seconds.
pub const fn ttl_secs_of(ttl: Option<Duration>) -> Result<Option<u64>, ScpContextBindingError> {
    let Some(ttl) = ttl else {
        return Ok(None);
    };
    if ttl.subsec_nanos() != 0 {
        return Err(ScpContextBindingError::TtlNotWholeSeconds {
            nanos: ttl.as_nanos(),
        });
    }
    let value = ttl.as_secs();
    if value > MAX_TTL_SECS {
        return Err(ScpContextBindingError::TtlOutOfRange { value });
    }
    Ok(Some(value))
}

/// The `promotion_policy` byte a promotion policy commits: 0 for
/// `NoPromotion`, 1 for `Promotable`.
#[must_use]
pub const fn promotion_policy_code(policy: PromotionPolicy) -> u8 {
    match policy {
        PromotionPolicy::NoPromotion => 0,
        PromotionPolicy::Promotable => 1,
    }
}

/// `governance_policy_hash`: SHA-256 of the RFC 8785 form of
/// `governance_policy` (§5.13.3 "Governance policy", rule 3).
///
/// # Errors
///
/// [`ScpContextBindingError::SerializationFailed`] when the policy has no
/// RFC 8785 form.
pub fn governance_policy_hash(
    governance: &GovernanceModelConfig,
) -> Result<[u8; 32], ScpContextBindingError> {
    jcs_sha256(governance)
}

/// `ceiling_hash`: SHA-256 of `capability_ceiling`'s RFC 8785 form
/// (§5.13.3 rule 4).
///
/// # Errors
///
/// [`ScpContextBindingError::SerializationFailed`] when the ceiling has no
/// RFC 8785 form.
pub fn ceiling_hash(ceiling: &CapabilityCeiling) -> Result<[u8; 32], ScpContextBindingError> {
    let bytes = ceiling
        .rfc8785_form()
        .map_err(|error| ScpContextBindingError::SerializationFailed(error.to_string()))?;
    Ok(Sha256::digest(&bytes).into())
}

/// `parent_governance_hash` (spec §5.13.3 rule 5).
///
/// It is SHA-256 of the RFC 8785 form of the genesis `c`'s `parents`
/// member, the array of `{"config":g,"context_id":p}` objects the §5.12.3.5
/// `parents` row defines, in the order of its general rule 7. Both
/// extension types take the value from here.
///
/// # Errors
///
/// [`ScpContextBindingError::GenesisParamsRefused`] when `c` could not hold
/// `parents`: a configuration context creation does not accept, or one
/// parent twice; [`ScpContextBindingError::SerializationFailed`] when the
/// member has no RFC 8785 form.
pub fn parent_governance_hash(
    parents: &[GenesisParent],
) -> Result<[u8; 32], ScpContextBindingError> {
    let member = parents_value(parents).map_err(ScpContextBindingError::GenesisParamsRefused)?;
    jcs_sha256(&member)
}

// ---------------------------------------------------------------------------
// Canonical hashing helper
// ---------------------------------------------------------------------------

/// Computes `SHA-256(RFC-8785-JCS(value))`.
///
/// Mirrors [`ParentGovernanceConfig::content_hash`](super::nesting::ParentGovernanceConfig::content_hash):
/// JCS canonicalization for cross-implementation determinism, then SHA-256 over
/// the canonical bytes.
fn jcs_sha256<T: Serialize>(value: &T) -> Result<[u8; 32], ScpContextBindingError> {
    let bytes = crate::jcs::to_vec(value, crate::jcs::IntegerBound::Safe)
        .map_err(ScpContextBindingError::SerializationFailed)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::context::nesting::ParentGovernanceConfig;
    use crate::context::roles::Capability;
    use scp_did::DID;

    /// The creation timestamp the constructor fixtures commit.
    const TEST_T0: u64 = 1_700_000_000;

    fn did(name: &str) -> DID {
        DID::from(format!("did:dht:z6Mk{name}"))
    }

    /// The genesis creator/admin DID used across the `verify_against` fixtures.
    fn creator() -> DID {
        did("Creator")
    }

    fn ceiling(caps: &[Capability]) -> CapabilityCeiling {
        CapabilityCeiling::new(caps.iter().cloned())
    }

    fn governance() -> GovernanceModelConfig {
        GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![did("Alice"), did("Bob")],
            voting_window_secs: 86_400,
        }
    }

    /// A parent as the genesis `c` lists it, with the one configuration
    /// context creation accepts.
    fn genesis_parent(id: &str) -> GenesisParent {
        GenesisParent {
            config: ParentGovernanceConfig::at_creation(),
            context_id: id.to_owned(),
        }
    }

    /// A root fixture with fully-pinned hash fields so the canonical encoding is
    /// deterministic and independent of the runtime hash computation.
    fn root_fixture() -> ActorContextExtension {
        ActorContextExtension {
            context_id: "ctx:root".to_owned(),
            creator_did: DID("did:example:root-creator".to_owned()),
            creation_timestamp_secs: 1_700_000_000,
            context_mode: 0,
            ttl_secs: Some(3600),
            promotion_policy: 1,
            governance_policy_hash: [0x11; 32],
            ceiling_policy: 0,
            ceiling_hash: [0x22; 32],
            parent_context_ids: Vec::new(),
            parent_governance_hash: None,
            key_positions_hash: [0x66; 32],
        }
    }

    /// A child fixture with fully-pinned hash fields.
    fn child_fixture() -> ActorContextExtension {
        ActorContextExtension {
            context_id: "ctx:child".to_owned(),
            creator_did: DID("did:example:child-creator".to_owned()),
            creation_timestamp_secs: 1_700_000_001,
            context_mode: 1,
            ttl_secs: None,
            promotion_policy: 0,
            governance_policy_hash: [0x33; 32],
            ceiling_policy: 1,
            ceiling_hash: [0x44; 32],
            parent_context_ids: vec!["ctx:a".to_owned(), "ctx:b".to_owned()],
            parent_governance_hash: Some([0x55; 32]),
            key_positions_hash: [0x77; 32],
        }
    }

    // -----------------------------------------------------------------------
    // KAT: pinned canonical bytes + round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn kat_root_canonical_bytes() {
        let ext = root_fixture();
        let bytes = ext.to_canonical_bytes().unwrap();
        let json = String::from_utf8(bytes.clone()).unwrap();

        // JCS sorts object keys by Unicode code point. Every 32-byte hash
        // serializes as 64 lowercase hex characters, and an absent
        // `parent_governance_hash` as `null` (§5.13.3 "Serialization");
        // `creator_did` (a `DID`) serializes as a JSON string (its
        // `#[serde(transparent)]` inner `String`).
        let expected = concat!(
            "{",
            "\"ceiling_hash\":\"2222222222222222222222222222222222222222222222222222222222222222\",",
            "\"ceiling_policy\":0,",
            "\"context_id\":\"ctx:root\",",
            "\"context_mode\":0,",
            "\"creation_timestamp_secs\":1700000000,",
            "\"creator_did\":\"did:example:root-creator\",",
            "\"governance_policy_hash\":\"1111111111111111111111111111111111111111111111111111111111111111\",",
            "\"key_positions_hash\":\"6666666666666666666666666666666666666666666666666666666666666666\",",
            "\"parent_context_ids\":[],",
            "\"parent_governance_hash\":null,",
            "\"promotion_policy\":1,",
            "\"ttl_secs\":3600",
            "}"
        );
        assert_eq!(json, expected, "root canonical JSON KAT");

        // Pinned SHA-256 of the canonical bytes (independent-implementation check).
        let digest = {
            let mut h = Sha256::new();
            h.update(&bytes);
            hex::encode(h.finalize())
        };
        assert_eq!(
            digest, "1797f62cc8ed78ce1f62b78c9b2aa11cb88c2c28c1f7de9b701702a1e5ca841b",
            "root canonical-bytes SHA-256 KAT"
        );
    }

    #[test]
    fn kat_child_canonical_bytes() {
        let ext = child_fixture();
        let bytes = ext.to_canonical_bytes().unwrap();
        let json = String::from_utf8(bytes).unwrap();

        let expected = concat!(
            "{",
            "\"ceiling_hash\":\"4444444444444444444444444444444444444444444444444444444444444444\",",
            "\"ceiling_policy\":1,",
            "\"context_id\":\"ctx:child\",",
            "\"context_mode\":1,",
            "\"creation_timestamp_secs\":1700000001,",
            "\"creator_did\":\"did:example:child-creator\",",
            "\"governance_policy_hash\":\"3333333333333333333333333333333333333333333333333333333333333333\",",
            "\"key_positions_hash\":\"7777777777777777777777777777777777777777777777777777777777777777\",",
            "\"parent_context_ids\":[\"ctx:a\",\"ctx:b\"],",
            "\"parent_governance_hash\":\"5555555555555555555555555555555555555555555555555555555555555555\",",
            "\"promotion_policy\":0,",
            "\"ttl_secs\":null",
            "}"
        );
        assert_eq!(json, expected, "child canonical JSON KAT");
    }

    #[test]
    fn canonical_bytes_round_trip_root() {
        let ext = root_fixture();
        let bytes = ext.to_canonical_bytes().unwrap();
        let decoded = ActorContextExtension::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(ext, decoded);
    }

    #[test]
    fn canonical_bytes_round_trip_child() {
        let ext = child_fixture();
        let bytes = ext.to_canonical_bytes().unwrap();
        let decoded = ActorContextExtension::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(ext, decoded);
    }

    /// `key_positions_hash` decodes only from 64 lowercase hexadecimal
    /// characters: bytes that omit it, or write it as an array, in upper
    /// case, short, long or with a non-hex character, are refused
    /// (§5.13.3 "Serialization", rule 1).
    #[test]
    fn key_positions_hash_decodes_only_from_lowercase_hex() {
        let bytes = root_fixture().to_canonical_bytes().unwrap();
        let written: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            ActorContextExtension::from_canonical_bytes(&bytes).unwrap(),
            root_fixture()
        );

        let with = |value: Option<serde_json::Value>| {
            let mut json = written.clone();
            let object = json.as_object_mut().unwrap();
            match value {
                Some(value) => object.insert("key_positions_hash".to_owned(), value),
                None => object.remove("key_positions_hash"),
            };
            ActorContextExtension::from_canonical_bytes(
                &crate::jcs::to_vec(&json, crate::jcs::IntegerBound::Safe).unwrap(),
            )
        };
        let refused = [
            None,
            Some(serde_json::json!(vec![0x66_u8; 32])),
            Some(serde_json::json!("66".repeat(31) + "6A")),
            Some(serde_json::json!("6".repeat(63))),
            Some(serde_json::json!("6".repeat(65))),
            Some(serde_json::json!("66".repeat(31) + "6g")),
            Some(serde_json::json!(null)),
        ];
        for value in refused {
            let shown = format!("{value:?}");
            assert!(
                matches!(
                    with(value),
                    Err(ScpContextBindingError::DeserializationFailed(_))
                ),
                "{shown} must be refused"
            );
        }
        let lower = "66".repeat(31) + "6a";
        let mut expected = root_fixture();
        expected.key_positions_hash[31] = 0x6a;
        assert_eq!(with(Some(serde_json::json!(lower))), Ok(expected));
    }

    /// `governance_policy_hash`, `ceiling_hash` and `parent_governance_hash`
    /// decode only from 64 lowercase hexadecimal characters, the last also
    /// from `null` (§5.13.3 "Serialization"): an array, upper case, a short
    /// string, or an omitted member is refused.
    #[test]
    fn the_policy_hashes_decode_only_from_lowercase_hex() {
        // Bytes whose hexadecimal form holds letters, so the upper-case form
        // differs from the lower-case one.
        let child = ActorContextExtension {
            governance_policy_hash: [0xab; 32],
            ceiling_hash: [0xcd; 32],
            parent_governance_hash: Some([0xef; 32]),
            ..child_fixture()
        };
        assert_eq!(
            ActorContextExtension::from_canonical_bytes(&child.to_canonical_bytes().unwrap()),
            Ok(child.clone())
        );
        let written = serde_json::to_value(&child).unwrap();
        let with = |member: &str, value: Option<serde_json::Value>| {
            let mut json = written.clone();
            let object = json.as_object_mut().unwrap();
            match value {
                Some(value) => object.insert(member.to_owned(), value),
                None => object.remove(member),
            };
            ActorContextExtension::from_canonical_bytes(
                &crate::jcs::to_vec(&json, crate::jcs::IntegerBound::Safe).unwrap(),
            )
        };
        for (member, byte) in [
            ("governance_policy_hash", 0xab_u8),
            ("ceiling_hash", 0xcd),
            ("parent_governance_hash", 0xef),
        ] {
            assert_eq!(
                written[member],
                serde_json::json!(hex::encode([byte; 32])),
                "{member} is written as lowercase hex"
            );
            for value in [
                None,
                Some(serde_json::json!(vec![byte; 32])),
                Some(serde_json::json!(hex::encode_upper([byte; 32]))),
                Some(serde_json::json!(hex::encode([byte; 31]))),
            ] {
                let shown = format!("{member} = {value:?}");
                assert!(
                    matches!(
                        with(member, value),
                        Err(ScpContextBindingError::DeserializationFailed(_))
                    ),
                    "{shown} must be refused"
                );
            }
        }
        for member in ["governance_policy_hash", "ceiling_hash"] {
            assert!(
                matches!(
                    with(member, Some(serde_json::Value::Null)),
                    Err(ScpContextBindingError::DeserializationFailed(_))
                ),
                "{member} = null must be refused"
            );
        }
        let root = root_fixture();
        let root_json = serde_json::to_value(&root).unwrap();
        assert_eq!(root_json["parent_governance_hash"], serde_json::Value::Null);
        assert_eq!(
            ActorContextExtension::from_canonical_bytes(&root.to_canonical_bytes().unwrap()),
            Ok(root)
        );
    }

    /// Spec 25 Vector 111's epoch-1 `0xFF02` extension, read for the members
    /// this extension holds, decodes, and the decoded extension writes those
    /// members byte for byte as the vector prints them: every 32-byte hash as
    /// lowercase hexadecimal and the absent `parent_governance_hash` as
    /// `null` (§5.13.3 "Serialization").
    #[test]
    fn the_vector_111_extension_members_decode_and_write_back() {
        const SPEC_25: &str = include_str!("../../../../.docs/specs/25-test-vectors.md");
        const HEADER: &str = "in RFC 8785 form (1297 bytes):\n\n```\n";
        let start = SPEC_25
            .find(HEADER)
            .expect("Vector 111 prints the extension")
            + HEADER.len();
        let block = &SPEC_25[start..];
        let printed: String = block
            .lines()
            .map_while(|line| line.strip_prefix("  "))
            .collect();
        let digest_line = block
            .lines()
            .find_map(|line| line.strip_prefix("SHA-256: 0x"))
            .expect("the extension's SHA-256");
        assert_eq!(printed.len(), 1297, "the block holds the whole extension");
        assert_eq!(
            hex::encode(Sha256::digest(printed.as_bytes())),
            digest_line,
            "the block read is the extension the vector hashes"
        );
        let vector: serde_json::Value = serde_json::from_str(&printed).unwrap();
        let members = serde_json::to_value(root_fixture()).unwrap();
        let subset: serde_json::Map<String, serde_json::Value> = members
            .as_object()
            .unwrap()
            .keys()
            .map(|member| (member.clone(), vector[member.as_str()].clone()))
            .collect();
        let subset_bytes = crate::jcs::to_vec(
            &serde_json::Value::Object(subset),
            crate::jcs::IntegerBound::Safe,
        )
        .unwrap();
        let decoded = ActorContextExtension::from_canonical_bytes(&subset_bytes).unwrap();
        let hash = |member: &str| -> [u8; 32] {
            hex::decode(vector[member].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        assert_eq!(
            decoded.governance_policy_hash,
            hash("governance_policy_hash")
        );
        assert_eq!(decoded.ceiling_hash, hash("ceiling_hash"));
        assert_eq!(decoded.key_positions_hash, hash("key_positions_hash"));
        assert_eq!(decoded.parent_governance_hash, None);
        assert_eq!(decoded.ttl_secs, Some(3600));
        assert_eq!(decoded.to_canonical_bytes().unwrap(), subset_bytes);
    }

    /// Bytes that decode to an extension but are not its RFC 8785 form are
    /// refused, whichever member they write differently: an escaped hex
    /// digit, added whitespace, an unknown key, or keys out of order
    /// (§5.13.3 "Serialization": "A member rejects an extension that writes
    /// any member in another form").
    #[test]
    fn an_extension_written_in_another_form_is_refused() {
        let canonical = String::from_utf8(root_fixture().to_canonical_bytes().unwrap()).unwrap();
        let member = format!(
            "\"key_positions_hash\":\"{}\"",
            hex::encode(root_fixture().key_positions_hash)
        );
        assert!(canonical.contains(&format!(",{member}")), "{canonical}");
        let escaped = canonical.replacen(
            "\"key_positions_hash\":\"6",
            "\"key_positions_hash\":\"\\u0036",
            1,
        );
        let spaced = canonical.replacen('{', "{ ", 1);
        let unknown = format!("{},\"zz_unknown\":0}}", &canonical[..canonical.len() - 1]);
        let reordered = canonical.replacen(&format!(",{member}"), "", 1).replacen(
            '{',
            &format!("{{{member},"),
            1,
        );
        for (what, bytes) in [
            ("an escaped hex digit", escaped),
            ("added whitespace", spaced),
            ("an unknown key", unknown),
            ("keys out of order", reordered),
        ] {
            assert_ne!(bytes, canonical, "{what}");
            assert_eq!(
                ActorContextExtension::from_canonical_bytes(bytes.as_bytes()),
                Err(ScpContextBindingError::NotCanonicalForm),
                "{what} must be refused"
            );
        }
        assert_eq!(
            ActorContextExtension::from_canonical_bytes(canonical.as_bytes()),
            Ok(root_fixture())
        );
    }

    /// Every constructor commits `genesis.key_positions.hash()`, the
    /// positions the group starts with (§5.13.3 "Key positions").
    #[test]
    fn constructors_write_the_genesis_key_positions_hash() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let positions = KeyPositions::default();
        let expected: [u8; 32] = Sha256::digest(b"[]").into();
        assert_eq!(positions.hash(), expected);
        let root =
            ActorContextExtension::for_root(genesis_at(TEST_T0, &gov, &cap, &positions)).unwrap();
        assert_eq!(root.key_positions_hash, expected);
        let child = ActorContextExtension::for_child_from_parents(
            genesis_at(TEST_T0, &gov, &cap, &positions),
            &two_parents(),
        )
        .unwrap();
        assert_eq!(child.key_positions_hash, expected);
    }

    #[test]
    fn from_canonical_bytes_rejects_garbage() {
        let err = ActorContextExtension::from_canonical_bytes(b"not json").unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::DeserializationFailed(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Hash wiring: constructor hashes equal SHA-256(JCS(fixture))
    // -----------------------------------------------------------------------

    #[test]
    fn governance_hash_equals_jcs_sha256() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let ext = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: &gov,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: &cap,
            key_positions: &KeyPositions::default(),
        })
        .unwrap();

        let bytes = crate::jcs::to_vec(&gov, crate::jcs::IntegerBound::Safe).unwrap();
        let mut h = Sha256::new();
        h.update(&bytes);
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&h.finalize());

        assert_eq!(ext.governance_policy_hash, expected);
    }

    #[test]
    fn ceiling_hash_equals_jcs_sha256() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead, Capability::MessagesWrite]);
        let ext = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: &gov,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: &cap,
            key_positions: &KeyPositions::default(),
        })
        .unwrap();

        // §5.13.3 rule 4: an array of colon-form strings, ascending.
        let expected: [u8; 32] = Sha256::digest(br#"["messages:read","messages:write"]"#).into();

        assert_eq!(ext.ceiling_hash, expected);
    }

    /// A ceiling whose `Custom` entry names a built-in has no
    /// `ceiling_hash`: building the extension is refused with the binding's
    /// serialization refusal, beside the built-in and alone.
    #[test]
    fn ceiling_hash_refuses_custom_sharing_a_built_in_name() {
        let gov = governance();
        for cap in [
            ceiling(&[
                Capability::MessagesRead,
                Capability::Custom("messages:read".to_owned()),
            ]),
            ceiling(&[Capability::Custom("messages:read".to_owned())]),
        ] {
            let built = ActorContextExtension::for_root(ScpContextGenesis {
                context_id: "ctx:r".to_owned(),
                creator_did: creator(),
                creation_timestamp_secs: TEST_T0,
                mode: ContextMode::Encrypted,
                ttl: None,
                promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
                governance: &gov,
                ceiling_policy: CeilingPolicy::Immutable,
                ceiling: &cap,
                key_positions: &KeyPositions::default(),
            });
            assert!(matches!(
                built,
                Err(ScpContextBindingError::SerializationFailed(_))
            ));
        }
    }

    #[test]
    fn ceiling_hash_independent_of_input_order() {
        let gov = governance();
        let cap_ab = ceiling(&[Capability::MessagesRead, Capability::MessagesWrite]);
        let cap_ba = ceiling(&[Capability::MessagesWrite, Capability::MessagesRead]);
        let ext_ab = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: &gov,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: &cap_ab,
            key_positions: &KeyPositions::default(),
        })
        .unwrap();
        let ext_ba = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: &gov,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: &cap_ba,
            key_positions: &KeyPositions::default(),
        })
        .unwrap();
        assert_eq!(ext_ab.ceiling_hash, ext_ba.ceiling_hash);
    }

    // -----------------------------------------------------------------------
    // Constructors: root / child shape
    // -----------------------------------------------------------------------

    #[test]
    fn for_root_has_no_parent_data() {
        let ext = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: ContextMode::Broadcast,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: &governance(),
            ceiling_policy: CeilingPolicy::Governed,
            ceiling: &ceiling(&[Capability::MessagesRead]),
            key_positions: &KeyPositions::default(),
        })
        .unwrap();
        assert_eq!(ext.creator_did, creator());
        assert_eq!(ext.context_mode, 1); // Broadcast
        assert_eq!(ext.ceiling_policy, 1); // Governed
        assert!(ext.parent_context_ids.is_empty());
        assert!(ext.parent_governance_hash.is_none());
    }

    #[test]
    fn for_child_normalizes_parent_ids_and_sets_hash() {
        let ext = ActorContextExtension::for_child(
            ScpContextGenesis {
                context_id: "ctx:c".to_owned(),
                creator_did: creator(),
                creation_timestamp_secs: TEST_T0,
                mode: ContextMode::Encrypted,
                ttl: None,
                promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
                governance: &governance(),
                ceiling_policy: CeilingPolicy::Immutable,
                ceiling: &ceiling(&[Capability::MessagesRead]),
                key_positions: &KeyPositions::default(),
            },
            vec!["ctx:b".to_owned(), "ctx:a".to_owned(), "ctx:b".to_owned()],
            [0x99; 32],
        )
        .unwrap();
        assert_eq!(ext.creator_did, creator());
        assert_eq!(ext.parent_context_ids, vec!["ctx:a", "ctx:b"]);
        assert_eq!(ext.parent_governance_hash, Some([0x99; 32]));
    }

    #[test]
    fn for_child_rejects_empty_parents() {
        let err = ActorContextExtension::for_child(
            ScpContextGenesis {
                context_id: "ctx:c".to_owned(),
                creator_did: creator(),
                creation_timestamp_secs: TEST_T0,
                mode: ContextMode::Encrypted,
                ttl: None,
                promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
                governance: &governance(),
                ceiling_policy: CeilingPolicy::Immutable,
                ceiling: &ceiling(&[Capability::MessagesRead]),
                key_positions: &KeyPositions::default(),
            },
            Vec::new(),
            [0x00; 32],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ParentStructureInvalid { .. }
        ));
    }

    #[test]
    fn for_child_from_parents_matches_manual_hash() {
        let parents = vec![genesis_parent("ctx:b"), genesis_parent("ctx:a")];
        let ext = ActorContextExtension::for_child_from_parents(
            ScpContextGenesis {
                context_id: "ctx:c".to_owned(),
                creator_did: creator(),
                creation_timestamp_secs: TEST_T0,
                mode: ContextMode::Encrypted,
                ttl: None,
                promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
                governance: &governance(),
                ceiling_policy: CeilingPolicy::Immutable,
                ceiling: &ceiling(&[Capability::MessagesRead]),
                key_positions: &KeyPositions::default(),
            },
            &parents,
        )
        .unwrap();

        assert_eq!(ext.parent_context_ids, vec!["ctx:a", "ctx:b"]);
        let expected_hash = parent_governance_hash(&parents).unwrap();
        assert_eq!(ext.parent_governance_hash, Some(expected_hash));
    }

    #[test]
    fn parent_governance_hash_is_order_independent() {
        let ab = vec![genesis_parent("ctx:a"), genesis_parent("ctx:b")];
        let ba = vec![genesis_parent("ctx:b"), genesis_parent("ctx:a")];
        assert_eq!(
            parent_governance_hash(&ab).unwrap(),
            parent_governance_hash(&ba).unwrap()
        );
    }

    #[test]
    fn parent_governance_hash_matches_spec_sha256_jcs() {
        // Spec §5.13.3 rule 5: SHA-256 of the RFC 8785 form of `c`'s
        // `parents` member, each parent `{"config":g,"context_id":p}` in the
        // order of §5.12.3.5 general rule 7.
        let parents = vec![genesis_parent("ctx:b"), genesis_parent("ctx:a")];
        let config = concat!(
            r#"{"can_close_child":false,"can_evict_members":false,"#,
            r#""can_restrict_ceiling":false,"on_sever":"preserve_membership","#,
            r#""requires_approval_for":[]}"#
        );
        let member = format!(
            r#"[{{"config":{config},"context_id":"ctx:a"}},{{"config":{config},"context_id":"ctx:b"}}]"#
        );
        let expected: [u8; 32] = Sha256::digest(member.as_bytes()).into();
        assert_eq!(parent_governance_hash(&parents).unwrap(), expected);
    }

    /// The hash is over a `parents` member `c` can hold, so a parent
    /// configuration creation does not accept, and one parent twice, are
    /// refused rather than hashed.
    #[test]
    fn parent_governance_hash_refuses_parents_c_cannot_hold() {
        let mut powered = genesis_parent("ctx:a");
        powered.config.can_close_child = true;
        assert!(matches!(
            parent_governance_hash(&[powered]),
            Err(ScpContextBindingError::GenesisParamsRefused(
                ContextParamsWireError::InvalidMember {
                    name: "parents",
                    ..
                }
            ))
        ));
        assert_eq!(
            parent_governance_hash(&[genesis_parent("ctx:a"), genesis_parent("ctx:a")]),
            Err(ScpContextBindingError::GenesisParamsRefused(
                ContextParamsWireError::ListNotCanonical { name: "parents" }
            ))
        );
    }

    // -----------------------------------------------------------------------
    // verify_against: success + each failure kind
    // -----------------------------------------------------------------------

    fn params_for(mode: ContextMode, policy: CeilingPolicy) -> ContextParams {
        ContextParams {
            mode,
            ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
            ceiling_policy: policy,
            governance: governance(),
            ..ContextParams::for_test()
        }
    }

    fn extension_for(params: &ContextParams, context_id: &str) -> ActorContextExtension {
        ActorContextExtension::for_root(ScpContextGenesis {
            context_id: context_id.to_owned(),
            creator_did: creator(),
            creation_timestamp_secs: TEST_T0,
            mode: params.mode,
            ttl: params.ttl,
            promotion_policy: params.promotion_policy,
            governance: &params.governance,
            ceiling_policy: params.ceiling_policy,
            ceiling: &CapabilityCeiling::new(params.ceiling.iter().cloned()),
            key_positions: &KeyPositions::default(),
        })
        .unwrap()
    }

    #[test]
    fn verify_against_accepts_matching_root() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        assert!(
            ext.verify_against(&"ctx:r".to_owned(), &creator(), &params)
                .is_ok()
        );
    }

    #[test]
    fn verify_against_rejects_context_id_mismatch() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        let err = ext
            .verify_against(&"ctx:other".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ContextIdMismatch { .. }
        ));
    }

    #[test]
    fn verify_against_rejects_creator_mismatch() {
        // BLACK-2J10-001-R regression (protocol layer): an honest Majority
        // group commits creator = Alice; a joiner presenting creator = Mallory
        // (a valid DID, matching params) is refused with `CreatorMismatch`. A
        // Majority policy names no identity, so NO other rule catches the
        // substitution — this is the sole anchor.
        let mut params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        params.governance = GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        };
        let ext = ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:r".to_owned(),
            creator_did: did("Alice"),
            creation_timestamp_secs: TEST_T0,
            mode: params.mode,
            ttl: params.ttl,
            promotion_policy: params.promotion_policy,
            governance: &params.governance,
            ceiling_policy: params.ceiling_policy,
            ceiling: &CapabilityCeiling::new(params.ceiling.iter().cloned()),
            key_positions: &KeyPositions::default(),
        })
        .unwrap();
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &did("Mallory"), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::CreatorMismatch { .. }
        ));
        // The honest creator still verifies.
        assert!(
            ext.verify_against(&"ctx:r".to_owned(), &did("Alice"), &params)
                .is_ok()
        );
    }

    #[test]
    fn verify_against_rejects_governance_mismatch() {
        let mut params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        // Different governance model than committed.
        params.governance = GovernanceModelConfig::SingleAdmin {
            admin_did: creator(),
        };
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::GovernanceHashMismatch
        ));
    }

    #[test]
    fn verify_against_rejects_ceiling_mismatch() {
        let mut params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        params.ceiling = vec![Capability::MessagesRead]; // narrower than committed
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(err, ScpContextBindingError::CeilingHashMismatch));
    }

    #[test]
    fn verify_against_rejects_ceiling_policy_mismatch() {
        let mut params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        params.ceiling_policy = CeilingPolicy::Governed;
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::CeilingPolicyMismatch {
                extension: 0,
                params: 1
            }
        ));
    }

    #[test]
    fn verify_against_rejects_mode_mismatch() {
        let mut params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = extension_for(&params, "ctx:r");
        params.mode = ContextMode::Broadcast;
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ModeMismatch {
                extension: 0,
                params: 1
            }
        ));
    }

    #[test]
    fn verify_against_rejects_root_carrying_parent_hash() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let mut ext = extension_for(&params, "ctx:r");
        // Structurally corrupt: root with a parent-governance hash.
        ext.parent_governance_hash = Some([0x01; 32]);
        let err = ext
            .verify_against(&"ctx:r".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ParentStructureInvalid { .. }
        ));
    }

    #[test]
    fn verify_against_rejects_child_missing_parent_hash() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let mut ext = extension_for(&params, "ctx:c");
        ext.parent_context_ids = vec!["ctx:a".to_owned()];
        ext.parent_governance_hash = None;
        let err = ext
            .verify_against(&"ctx:c".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ParentStructureInvalid { .. }
        ));
    }

    #[test]
    fn verify_against_rejects_unsorted_parents() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let mut ext = extension_for(&params, "ctx:c");
        // Not sorted (would never be produced by the constructor).
        ext.parent_context_ids = vec!["ctx:b".to_owned(), "ctx:a".to_owned()];
        ext.parent_governance_hash = Some([0x01; 32]);
        let err = ext
            .verify_against(&"ctx:c".to_owned(), &creator(), &params)
            .unwrap_err();
        assert!(matches!(
            err,
            ScpContextBindingError::ParentStructureInvalid { .. }
        ));
    }

    #[test]
    fn verify_against_accepts_well_formed_child() {
        let params = params_for(ContextMode::Encrypted, CeilingPolicy::Immutable);
        let ext = ActorContextExtension::for_child(
            ScpContextGenesis {
                context_id: "ctx:c".to_owned(),
                creator_did: creator(),
                creation_timestamp_secs: TEST_T0,
                mode: params.mode,
                ttl: params.ttl,
                promotion_policy: params.promotion_policy,
                governance: &params.governance,
                ceiling_policy: params.ceiling_policy,
                ceiling: &CapabilityCeiling::new(params.ceiling.iter().cloned()),
                key_positions: &KeyPositions::default(),
            },
            vec!["ctx:a".to_owned(), "ctx:b".to_owned()],
            [0x01; 32],
        )
        .unwrap();
        assert!(
            ext.verify_against(&"ctx:c".to_owned(), &creator(), &params)
                .is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // creation_timestamp_secs (spec §5.13.3 "Creation timestamp", rule 9)
    // -----------------------------------------------------------------------

    /// A genesis whose creation timestamp is `creation_timestamp_secs`.
    fn genesis_at<'a>(
        creation_timestamp_secs: u64,
        gov: &'a GovernanceModelConfig,
        cap: &'a CapabilityCeiling,
        key_positions: &'a KeyPositions,
    ) -> ScpContextGenesis<'a> {
        ScpContextGenesis {
            context_id: "ctx:t".to_owned(),
            creator_did: creator(),
            creation_timestamp_secs,
            mode: ContextMode::Encrypted,
            ttl: None,
            promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
            governance: gov,
            ceiling_policy: CeilingPolicy::Immutable,
            ceiling: cap,
            key_positions,
        }
    }

    /// The parents the child-constructor cases use.
    fn two_parents() -> Vec<GenesisParent> {
        vec![genesis_parent("ctx:a"), genesis_parent("ctx:b")]
    }

    #[test]
    fn every_constructor_commits_the_genesis_creation_timestamp() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let root = ActorContextExtension::for_root(genesis_at(
            TEST_T0,
            &gov,
            &cap,
            &KeyPositions::default(),
        ))
        .unwrap();
        let child = ActorContextExtension::for_child(
            genesis_at(TEST_T0, &gov, &cap, &KeyPositions::default()),
            vec!["ctx:a".to_owned()],
            [0x01; 32],
        )
        .unwrap();
        let from_parents = ActorContextExtension::for_child_from_parents(
            genesis_at(TEST_T0, &gov, &cap, &KeyPositions::default()),
            &two_parents(),
        )
        .unwrap();
        for ext in [root, child, from_parents] {
            assert_eq!(ext.creation_timestamp_secs, TEST_T0);
            let decoded =
                ActorContextExtension::from_canonical_bytes(&ext.to_canonical_bytes().unwrap())
                    .unwrap();
            assert_eq!(decoded.creation_timestamp_secs, TEST_T0);
        }
    }

    #[test]
    fn every_constructor_accepts_two_to_the_53_minus_one() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let max = MAX_CREATION_TIMESTAMP_SECS;
        assert_eq!(max, 9_007_199_254_740_991);
        let ext =
            ActorContextExtension::for_root(genesis_at(max, &gov, &cap, &KeyPositions::default()))
                .unwrap();
        let decoded =
            ActorContextExtension::from_canonical_bytes(&ext.to_canonical_bytes().unwrap())
                .unwrap();
        assert_eq!(decoded.creation_timestamp_secs, max);
        ActorContextExtension::for_child(
            genesis_at(max, &gov, &cap, &KeyPositions::default()),
            vec!["ctx:a".to_owned()],
            [1; 32],
        )
        .unwrap();
        ActorContextExtension::for_child_from_parents(
            genesis_at(max, &gov, &cap, &KeyPositions::default()),
            &two_parents(),
        )
        .unwrap();
    }

    #[test]
    fn every_constructor_rejects_a_creation_timestamp_above_two_to_the_53_minus_one() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let over = MAX_CREATION_TIMESTAMP_SECS + 1;
        let expected = ScpContextBindingError::CreationTimestampOutOfRange { value: over };
        assert_eq!(
            ActorContextExtension::for_root(genesis_at(over, &gov, &cap, &KeyPositions::default()))
                .unwrap_err(),
            expected
        );
        assert_eq!(
            ActorContextExtension::for_child(
                genesis_at(over, &gov, &cap, &KeyPositions::default()),
                vec!["ctx:a".to_owned()],
                [0x01; 32],
            )
            .unwrap_err(),
            expected
        );
        assert_eq!(
            ActorContextExtension::for_child_from_parents(
                genesis_at(over, &gov, &cap, &KeyPositions::default()),
                &two_parents()
            )
            .unwrap_err(),
            expected
        );
        assert_eq!(
            ActorContextExtension::for_root(genesis_at(
                u64::MAX,
                &gov,
                &cap,
                &KeyPositions::default()
            ))
            .unwrap_err(),
            ScpContextBindingError::CreationTimestampOutOfRange { value: u64::MAX }
        );
    }

    #[test]
    fn decoding_rejects_an_extension_without_a_creation_timestamp() {
        let mut json = serde_json::to_value(root_fixture()).unwrap();
        json.as_object_mut()
            .unwrap()
            .remove("creation_timestamp_secs")
            .expect("the fixture carries the field");
        let bytes = crate::jcs::to_vec(&json, crate::jcs::IntegerBound::Safe).unwrap();
        let err = ActorContextExtension::from_canonical_bytes(&bytes).unwrap_err();
        assert!(
            matches!(&err, ScpContextBindingError::DeserializationFailed(reason)
                if reason.contains("creation_timestamp_secs")),
            "{err:?}"
        );
    }

    #[test]
    fn decoding_rejects_a_creation_timestamp_above_two_to_the_53_minus_one() {
        let over = MAX_CREATION_TIMESTAMP_SECS + 1;
        let ext = ActorContextExtension {
            creation_timestamp_secs: over,
            ..root_fixture()
        };
        let bytes = crate::jcs::to_vec(&ext, crate::jcs::IntegerBound::Exact).unwrap();
        assert_eq!(
            ActorContextExtension::from_canonical_bytes(&bytes).unwrap_err(),
            ScpContextBindingError::CreationTimestampOutOfRange { value: over }
        );
    }

    #[test]
    fn the_committed_creation_timestamp_is_bounded_by_the_members_clock() {
        let now = 1_800_000_000;
        let at = |value: u64| ActorContextExtension {
            creation_timestamp_secs: value,
            ..root_fixture()
        };
        assert_eq!(at(now - 1).committed_creation_timestamp(now), Ok(now - 1));
        let edge = now + CREATION_TIMESTAMP_FUTURE_BOUND_SECS;
        assert_eq!(at(edge).committed_creation_timestamp(now), Ok(edge));
        assert_eq!(
            at(edge + 1).committed_creation_timestamp(now),
            Err(ScpContextBindingError::CreationTimestampInFuture {
                value: edge + 1,
                now_secs: now,
                bound_secs: 300,
            })
        );
        let over = MAX_CREATION_TIMESTAMP_SECS + 1;
        assert_eq!(
            at(over).committed_creation_timestamp(u64::MAX),
            Err(ScpContextBindingError::CreationTimestampOutOfRange { value: over })
        );
    }

    // -----------------------------------------------------------------------
    // governance_policy_hash is the SHA-256 of the policy's RFC 8785 form
    // (spec 05 §5.13.3 rule 3; RCTX-003)
    // -----------------------------------------------------------------------

    fn policy_hash(gov: &GovernanceModelConfig) -> [u8; 32] {
        let cap = ceiling(&[Capability::MessagesRead, Capability::GovernanceVote]);
        ActorContextExtension::for_root(genesis_at(TEST_T0, gov, &cap, &KeyPositions::default()))
            .unwrap()
            .governance_policy_hash
    }

    fn single_admin(admin: &str) -> GovernanceModelConfig {
        GovernanceModelConfig::SingleAdmin {
            admin_did: DID::from(admin),
        }
    }

    /// The hash input of a `SingleAdmin` policy is its RFC 8785 form with
    /// the creator's text form as `admin_did`, byte for byte.
    #[test]
    fn single_admin_policy_jcs_bytes() {
        let gov = single_admin("did:dht:z6MkPolicyCreator");
        let bytes = crate::jcs::to_vec(&gov, crate::jcs::IntegerBound::Safe).unwrap();
        assert_eq!(
            bytes,
            br#"{"SingleAdmin":{"admin_did":"did:dht:z6MkPolicyCreator"}}"#.to_vec()
        );
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(policy_hash(&gov), digest);
    }

    /// Two creators' `SingleAdmin` policies commit two hashes, so a joiner
    /// tells their contexts' policies apart.
    #[test]
    fn two_creators_two_hashes() {
        assert_ne!(
            policy_hash(&single_admin("did:dht:z6MkCreatorOne")),
            policy_hash(&single_admin("did:dht:z6MkCreatorTwo"))
        );
    }

    /// Creation sorts a `Threshold` policy's signers, so the order a caller
    /// lists them in does not change the hash.
    #[test]
    fn threshold_signer_order_does_not_change_the_hash() {
        let threshold = |signers: [&str; 3]| {
            let mut gov = GovernanceModelConfig::Threshold {
                signers: signers.iter().map(|s| DID::from(*s)).collect(),
                threshold: 2,
                voting_window_secs: 86_400,
            };
            gov.sort_signers();
            gov
        };
        let sorted = threshold(["did:dht:a", "did:dht:b", "did:dht:c"]);
        let shuffled = threshold(["did:dht:c", "did:dht:a", "did:dht:b"]);
        assert_eq!(sorted, shuffled);
        assert_eq!(policy_hash(&sorted), policy_hash(&shuffled));
    }

    /// A `Majority` policy names no voter, so a member gaining
    /// `GovernanceVote` changes nothing the hash reads.
    #[test]
    fn majority_add_voter_leaves_policy_hash_unchanged() {
        let gov = GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        };
        let before = policy_hash(&gov);
        let mut roles = crate::context::roles::ContextRoleState::from_genesis(
            "ctx:t",
            "did:dht:z6MkPolicyCreator",
            &crate::context::params::ContextParams {
                ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
                governance: gov.clone(),
                ..crate::context::params::ContextParams::for_test()
            },
            &scp_clock::SystemClock,
        )
        .unwrap();
        let holders = roles.governance_roster(0).vote_holders.len();
        roles.members.insert("did:dht:z6MkNewVoter".to_owned());
        roles
            .system_assign_role("did:dht:z6MkNewVoter", "admin", &scp_clock::SystemClock)
            .unwrap();
        assert_eq!(roles.governance_roster(0).vote_holders.len(), holders + 1);
        assert_eq!(policy_hash(&gov), before);
    }

    /// Spec 25 Vector 111: the `governance_policy_hash` of §25.37's epoch-1
    /// `0xFF02` extension is the hash of the `SingleAdmin` policy whose
    /// `admin_did` is the vector's admin, the `governance` member of the
    /// vector's `c`.
    #[test]
    fn vector_111_governance_policy_hash() {
        let gov = single_admin("scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq");
        assert_eq!(
            hex::encode(policy_hash(&gov)),
            "c7c7eb6c74707da2fbac54a4aaed6cffa852e796d455ca7557bf427d2d53feb5"
        );
    }

    // -----------------------------------------------------------------------
    // ttl_secs, promotion_policy and context_mode (spec §5.13.3 "TTL and
    // promotion policy", "Context mode", rules 1 and 10)
    // -----------------------------------------------------------------------

    /// The root fixture's JSON with `member` removed or set to `value`,
    /// written in RFC 8785 form with every integer written exactly.
    fn root_bytes_with(member: &str, value: Option<serde_json::Value>) -> Vec<u8> {
        let mut json = serde_json::to_value(root_fixture()).unwrap();
        let object = json.as_object_mut().unwrap();
        match value {
            Some(value) => object.insert(member.to_owned(), value),
            None => object.remove(member),
        }
        .expect("the fixture carries the member");
        crate::jcs::to_vec(&json, crate::jcs::IntegerBound::Exact).unwrap()
    }

    /// Rule 1: an extension that omits `ttl_secs`, `promotion_policy` or
    /// `context_mode` does not decode, and the error names the member.
    #[test]
    fn decoding_rejects_an_extension_without_ttl_promotion_or_mode() {
        for member in ["ttl_secs", "promotion_policy", "context_mode"] {
            let err = ActorContextExtension::from_canonical_bytes(&root_bytes_with(member, None))
                .unwrap_err();
            assert!(
                matches!(&err, ScpContextBindingError::DeserializationFailed(reason)
                    if reason.contains(member)),
                "{member}: {err:?}"
            );
        }
    }

    /// `ttl_secs` is written as `null` for no TTL and decodes back to `None`
    /// (§5.13.3 "Serialization").
    #[test]
    fn a_null_ttl_secs_decodes_as_no_ttl() {
        let bytes = root_bytes_with("ttl_secs", Some(serde_json::Value::Null));
        assert!(
            String::from_utf8(bytes.clone())
                .unwrap()
                .contains("\"ttl_secs\":null")
        );
        let decoded = ActorContextExtension::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded.ttl_secs, None);
    }

    /// Rule 1 and "Serialization": a `promotion_policy` or `context_mode`
    /// other than 0 or 1, and a `ttl_secs` above 2^53 − 1, do not decode,
    /// each with its own typed error; 2^53 − 1 itself decodes.
    #[test]
    fn decoding_rejects_out_of_range_ttl_promotion_and_mode() {
        let decode = |member: &str, value: serde_json::Value| {
            ActorContextExtension::from_canonical_bytes(&root_bytes_with(member, Some(value)))
        };
        assert_eq!(
            decode("promotion_policy", serde_json::json!(2)),
            Err(ScpContextBindingError::PromotionPolicyOutOfRange { value: 2 })
        );
        assert_eq!(
            decode("context_mode", serde_json::json!(2)),
            Err(ScpContextBindingError::ContextModeOutOfRange { value: 2 })
        );
        assert_eq!(
            decode("ttl_secs", serde_json::json!(MAX_TTL_SECS + 1)),
            Err(ScpContextBindingError::TtlOutOfRange {
                value: MAX_TTL_SECS + 1
            })
        );
        assert_eq!(
            decode("ttl_secs", serde_json::json!(MAX_TTL_SECS)).map(|ext| ext.ttl_secs),
            Ok(Some(MAX_TTL_SECS))
        );
    }

    /// A genesis with the given `ttl` and promotion policy.
    fn genesis_with_ttl<'a>(
        ttl: Option<Duration>,
        promotion_policy: PromotionPolicy,
        gov: &'a GovernanceModelConfig,
        cap: &'a CapabilityCeiling,
        key_positions: &'a KeyPositions,
    ) -> ScpContextGenesis<'a> {
        ScpContextGenesis {
            ttl,
            promotion_policy,
            ..genesis_at(TEST_T0, gov, cap, key_positions)
        }
    }

    /// "TTL and promotion policy": every constructor commits the `ttl` in
    /// whole seconds, or `None`, and the promotion policy as 1 or 0.
    #[test]
    fn constructors_commit_ttl_secs_and_promotion_policy() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let positions = KeyPositions::default();
        let root = ActorContextExtension::for_root(genesis_with_ttl(
            Some(Duration::from_secs(3600)),
            PromotionPolicy::Promotable,
            &gov,
            &cap,
            &positions,
        ))
        .unwrap();
        assert_eq!((root.ttl_secs, root.promotion_policy), (Some(3600), 1));
        let child = ActorContextExtension::for_child_from_parents(
            genesis_with_ttl(None, PromotionPolicy::NoPromotion, &gov, &cap, &positions),
            &two_parents(),
        )
        .unwrap();
        assert_eq!((child.ttl_secs, child.promotion_policy), (None, 0));
        let json = String::from_utf8(root.to_canonical_bytes().unwrap()).unwrap();
        assert!(json.contains("\"ttl_secs\":3600"), "{json}");
        assert!(json.contains("\"promotion_policy\":1"), "{json}");
    }

    /// "TTL and promotion policy" and "Serialization": every constructor
    /// refuses a `ttl` with a fractional second and one above 2^53 − 1 s.
    #[test]
    fn constructors_reject_a_fractional_ttl_and_one_above_two_to_the_53_minus_one() {
        let gov = governance();
        let cap = ceiling(&[Capability::MessagesRead]);
        let positions = KeyPositions::default();
        let fractional = Duration::from_millis(3_600_500);
        let over = Duration::from_secs(MAX_TTL_SECS + 1);
        let at = |ttl| {
            genesis_with_ttl(
                Some(ttl),
                PromotionPolicy::NoPromotion,
                &gov,
                &cap,
                &positions,
            )
        };
        assert_eq!(
            ActorContextExtension::for_root(at(fractional)).unwrap_err(),
            ScpContextBindingError::TtlNotWholeSeconds {
                nanos: 3_600_500_000_000
            }
        );
        assert_eq!(
            ActorContextExtension::for_child(at(fractional), vec!["ctx:a".to_owned()], [1; 32])
                .unwrap_err(),
            ScpContextBindingError::TtlNotWholeSeconds {
                nanos: 3_600_500_000_000
            }
        );
        assert_eq!(
            ActorContextExtension::for_root(at(over)).unwrap_err(),
            ScpContextBindingError::TtlOutOfRange {
                value: MAX_TTL_SECS + 1
            }
        );
        assert_eq!(
            ActorContextExtension::for_child_from_parents(at(over), &two_parents()).unwrap_err(),
            ScpContextBindingError::TtlOutOfRange {
                value: MAX_TTL_SECS + 1
            }
        );
    }

    /// Params with a TTL and a promotion policy, and their extension.
    fn ttl_params(ttl: Option<u64>, promotion_policy: PromotionPolicy) -> ContextParams {
        ContextParams {
            ttl: ttl.map(Duration::from_secs),
            promotion_policy,
            ..params_for(ContextMode::Encrypted, CeilingPolicy::Immutable)
        }
    }

    /// Rule 10: `verify_against` refuses parameters whose `ttl` differs from
    /// `ttl_secs` (7,200 s against 3,600, and a `ttl` against none) with
    /// `TtlMismatch`, and whose promotion policy differs with
    /// `PromotionPolicyMismatch`; equal values pass.
    #[test]
    fn verify_against_rejects_ttl_and_promotion_mismatch() {
        let committed = ttl_params(Some(3600), PromotionPolicy::NoPromotion);
        let ext = extension_for(&committed, "ctx:r");
        let check =
            |params: &ContextParams| ext.verify_against(&"ctx:r".to_owned(), &creator(), params);
        assert_eq!(check(&committed), Ok(()));
        assert_eq!(
            check(&ttl_params(Some(7200), PromotionPolicy::NoPromotion)),
            Err(ScpContextBindingError::TtlMismatch {
                extension: Some(3600),
                params: Some(7200)
            })
        );
        assert_eq!(
            check(&ttl_params(Some(3600), PromotionPolicy::Promotable)),
            Err(ScpContextBindingError::PromotionPolicyMismatch {
                extension: 0,
                params: 1
            })
        );
        let no_ttl = extension_for(&ttl_params(None, PromotionPolicy::NoPromotion), "ctx:r");
        assert_eq!(
            no_ttl.verify_against(
                &"ctx:r".to_owned(),
                &creator(),
                &ttl_params(Some(3600), PromotionPolicy::NoPromotion)
            ),
            Err(ScpContextBindingError::TtlMismatch {
                extension: None,
                params: Some(3600)
            })
        );
    }

    /// Rule 10: a governed `ttl` equal to `ttl_secs` passes from either
    /// origin; one that differs, or that is present while `ttl_secs` is none,
    /// is refused from either origin; an absent one while `ttl_secs` is
    /// present is refused under `NoPromotion` from either origin, and under
    /// `Promotable` is refused when received and accepted from the member's
    /// own sealed store.
    #[test]
    fn verify_governed_ttl_reads_the_committed_ttl_and_the_origin() {
        let ext = extension_for(
            &ttl_params(Some(3600), PromotionPolicy::Promotable),
            "ctx:r",
        );
        assert_eq!(
            ext.verify_governed_ttl(None, StateOrigin::Received),
            Err(ScpContextBindingError::PromotionUnverified { ttl_secs: 3600 })
        );
        assert_eq!(
            ext.verify_governed_ttl(None, StateOrigin::OwnSealedStore),
            Ok(())
        );
        let unpromotable = extension_for(
            &ttl_params(Some(3600), PromotionPolicy::NoPromotion),
            "ctx:r",
        );
        let no_ttl = extension_for(&ttl_params(None, PromotionPolicy::NoPromotion), "ctx:r");
        for origin in [StateOrigin::Received, StateOrigin::OwnSealedStore] {
            assert_eq!(
                ext.verify_governed_ttl(Some(Duration::from_secs(3600)), origin),
                Ok(()),
                "{origin:?}"
            );
            assert_eq!(
                unpromotable.verify_governed_ttl(None, origin),
                Err(ScpContextBindingError::TtlMismatch {
                    extension: Some(3600),
                    params: None
                }),
                "{origin:?}"
            );
            assert_eq!(
                ext.verify_governed_ttl(Some(Duration::from_secs(7200)), origin),
                Err(ScpContextBindingError::TtlMismatch {
                    extension: Some(3600),
                    params: Some(7200)
                }),
                "{origin:?}"
            );
            assert_eq!(
                no_ttl.verify_governed_ttl(None, origin),
                Ok(()),
                "{origin:?}"
            );
            assert_eq!(
                no_ttl.verify_governed_ttl(Some(Duration::from_secs(3600)), origin),
                Err(ScpContextBindingError::TtlMismatch {
                    extension: None,
                    params: Some(3600)
                }),
                "{origin:?}"
            );
        }
    }

    /// Rule 11, genesis half: each genesis field a proposal changes is named;
    /// a proposal that changes only the hashes a Commit may update passes.
    #[test]
    fn verify_genesis_fields_unchanged_names_each_changed_field() {
        let current = root_fixture();
        let changed: [(&str, ActorContextExtension); 9] = [
            (
                "context_id",
                ActorContextExtension {
                    context_id: "ctx:other".to_owned(),
                    ..root_fixture()
                },
            ),
            (
                "creator_did",
                ActorContextExtension {
                    creator_did: did("Mallory"),
                    ..root_fixture()
                },
            ),
            (
                "creation_timestamp_secs",
                ActorContextExtension {
                    creation_timestamp_secs: TEST_T0 + 1,
                    ..root_fixture()
                },
            ),
            (
                "ttl_secs",
                ActorContextExtension {
                    ttl_secs: Some(7200),
                    ..root_fixture()
                },
            ),
            (
                "promotion_policy",
                ActorContextExtension {
                    promotion_policy: 0,
                    ..root_fixture()
                },
            ),
            (
                "context_mode",
                ActorContextExtension {
                    context_mode: 1,
                    ..root_fixture()
                },
            ),
            (
                "ceiling_policy",
                ActorContextExtension {
                    ceiling_policy: 1,
                    ..root_fixture()
                },
            ),
            (
                "parent_context_ids",
                ActorContextExtension {
                    parent_context_ids: vec!["ctx:a".to_owned()],
                    ..root_fixture()
                },
            ),
            (
                "parent_governance_hash",
                ActorContextExtension {
                    parent_governance_hash: Some([1; 32]),
                    ..root_fixture()
                },
            ),
        ];
        for (field, proposed) in changed {
            assert_eq!(
                current.verify_genesis_fields_unchanged(&proposed),
                Err(ScpContextBindingError::GenesisFieldChanged { field }),
                "{field}"
            );
        }
        let updated = ActorContextExtension {
            governance_policy_hash: [0xaa; 32],
            ceiling_hash: [0xbb; 32],
            key_positions_hash: [0xcc; 32],
            ..root_fixture()
        };
        assert_eq!(current.verify_genesis_fields_unchanged(&updated), Ok(()));
    }

    // -----------------------------------------------------------------------
    // verify_state: the §5.13.3 state check (rules 1, 3, 4 and 10)
    // -----------------------------------------------------------------------

    /// Genesis parameters for the state check: a TTL of 3,600 s,
    /// `NoPromotion`, the encrypted mode and a two-capability ceiling.
    fn state_genesis_params() -> ContextParams {
        ContextParams {
            ttl: Some(Duration::from_secs(3600)),
            promotion_policy: PromotionPolicy::NoPromotion,
            ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
            ..ContextParams::for_test_by(&creator())
        }
    }

    /// The governance policy an `AddSigner` Commit set after genesis.
    fn current_governance() -> GovernanceModelConfig {
        GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![creator(), did("AddedSigner")],
            voting_window_secs: 86_400,
        }
    }

    /// The ceiling a `ModifyCeiling` Commit set after genesis.
    fn current_ceiling() -> CapabilityCeiling {
        ceiling(&[Capability::MessagesRead])
    }

    /// The `0xFF02` extension data a group holds after those Commits: the
    /// genesis facts of `genesis`, with the policy hashes of `governance`
    /// and `ceiling`.
    fn state_extension_data(
        genesis: &ContextParams,
        governance: &GovernanceModelConfig,
        ceiling: &CapabilityCeiling,
    ) -> Vec<u8> {
        ActorContextExtension::for_root(ScpContextGenesis {
            context_id: "ctx:state".to_owned(),
            ttl: genesis.ttl,
            promotion_policy: genesis.promotion_policy,
            mode: genesis.mode,
            ceiling_policy: genesis.ceiling_policy,
            ..genesis_at(TEST_T0, governance, ceiling, &KeyPositions::default())
        })
        .unwrap()
        .to_canonical_bytes()
        .unwrap()
    }

    /// Runs the state check over the genesis `c` of `genesis`, the genesis
    /// record's `params_hash` of `recorded`, `extension_data`, and a loaded
    /// state of the current governance and ceiling given.
    fn check_state(
        genesis: &ContextParams,
        recorded: &ContextParams,
        extension_data: &[u8],
        governance: &GovernanceModelConfig,
        ceiling: &CapabilityCeiling,
    ) -> Result<ActorContextExtension, ScpContextBindingError> {
        check_state_governed(
            genesis,
            recorded,
            extension_data,
            governance,
            ceiling,
            genesis.ttl,
            StateOrigin::Received,
        )
    }

    /// [`check_state`] with a loaded governed `ttl` of `governed_ttl` from
    /// `origin`.
    fn check_state_governed(
        genesis: &ContextParams,
        recorded: &ContextParams,
        extension_data: &[u8],
        governance: &GovernanceModelConfig,
        ceiling: &CapabilityCeiling,
        governed_ttl: Option<Duration>,
        origin: StateOrigin,
    ) -> Result<ActorContextExtension, ScpContextBindingError> {
        let held = GenesisParams::encode(genesis).unwrap();
        let record_hash = GenesisParams::encode(recorded).unwrap().params_hash();
        verify_state(
            held.c(),
            &record_hash,
            extension_data,
            &LoadedContextState {
                context_id: &"ctx:state".to_owned(),
                creator_did: &creator(),
                governance,
                capability_ceiling: ceiling,
                governed_ttl,
                origin,
            },
        )
    }

    /// Rule 10 in the state check: the loaded governed `ttl` equals the
    /// committed `ttl_secs`; one that differs is refused; an absent one while
    /// `ttl_secs` is present is refused with `TtlMismatch` under
    /// `NoPromotion`, and under `Promotable` is refused with
    /// `PromotionUnverified` when received and accepted from the member's own
    /// sealed store.
    #[test]
    fn verify_state_compares_the_loaded_governed_ttl() {
        let governance = current_governance();
        let ceiling = current_ceiling();
        for policy in [PromotionPolicy::NoPromotion, PromotionPolicy::Promotable] {
            let genesis = ContextParams {
                promotion_policy: policy,
                ..state_genesis_params()
            };
            let data = state_extension_data(&genesis, &governance, &ceiling);
            for origin in [StateOrigin::Received, StateOrigin::OwnSealedStore] {
                let check = |governed_ttl| {
                    check_state_governed(
                        &genesis,
                        &genesis,
                        &data,
                        &governance,
                        &ceiling,
                        governed_ttl,
                        origin,
                    )
                };
                let case = format!("{policy:?} {origin:?}");
                assert!(check(Some(Duration::from_secs(3600))).is_ok(), "{case}");
                assert_eq!(
                    check(Some(Duration::from_secs(7200))).err(),
                    Some(ScpContextBindingError::TtlMismatch {
                        extension: Some(3600),
                        params: Some(7200),
                    }),
                    "{case}"
                );
                let absent = match (policy, origin) {
                    (PromotionPolicy::NoPromotion, _) => {
                        Some(ScpContextBindingError::TtlMismatch {
                            extension: Some(3600),
                            params: None,
                        })
                    }
                    (PromotionPolicy::Promotable, StateOrigin::Received) => {
                        Some(ScpContextBindingError::PromotionUnverified { ttl_secs: 3600 })
                    }
                    (PromotionPolicy::Promotable, StateOrigin::OwnSealedStore) => None,
                };
                assert_eq!(check(None).err(), absent, "{case}");
            }
        }
    }

    /// Rule 4: loaded state whose governance and ceiling are the ones later
    /// Commits set is accepted while `c` still holds the genesis values, and
    /// the check returns the committed TTL and promotion policy.
    #[test]
    fn verify_state_reads_the_current_governance_and_ceiling() {
        let genesis = state_genesis_params();
        assert_ne!(genesis.governance, current_governance());
        assert_ne!(
            CapabilityCeiling::new(genesis.ceiling.iter().cloned()),
            current_ceiling()
        );
        let data = state_extension_data(&genesis, &current_governance(), &current_ceiling());
        let ext = check_state(
            &genesis,
            &genesis,
            &data,
            &current_governance(),
            &current_ceiling(),
        )
        .unwrap();
        assert_eq!((ext.ttl_secs, ext.promotion_policy), (Some(3600), 0));
    }

    /// Rules 3 and 4: loaded state whose governance, or whose ceiling,
    /// differs from the committed hash is refused with a typed error.
    #[test]
    fn verify_state_rejects_loaded_governance_or_ceiling_differing_from_the_extension() {
        let genesis = state_genesis_params();
        let data = state_extension_data(&genesis, &current_governance(), &current_ceiling());
        assert_eq!(
            check_state(
                &genesis,
                &genesis,
                &data,
                &genesis.governance,
                &current_ceiling()
            ),
            Err(ScpContextBindingError::GovernanceHashMismatch)
        );
        assert_eq!(
            check_state(
                &genesis,
                &genesis,
                &data,
                &current_governance(),
                &CapabilityCeiling::new(genesis.ceiling.iter().cloned())
            ),
            Err(ScpContextBindingError::CeilingHashMismatch)
        );
    }

    /// Rule 10: held bytes whose SHA-256 is not the genesis record's
    /// `params_hash` are refused first; held bytes that match the record but
    /// differ from the extension in `ttl`, or in promotion policy, are
    /// refused with `TtlMismatch` and `PromotionPolicyMismatch`, though the
    /// loaded governance and ceiling match.
    #[test]
    fn verify_state_rejects_forged_genesis_parameters() {
        let genesis = state_genesis_params();
        let data = state_extension_data(&genesis, &current_governance(), &current_ceiling());
        let longer = ContextParams {
            ttl: Some(Duration::from_secs(7200)),
            ..state_genesis_params()
        };
        assert_eq!(
            check_state(
                &longer,
                &genesis,
                &data,
                &current_governance(),
                &current_ceiling()
            ),
            Err(ScpContextBindingError::ParamsHashMismatch)
        );
        assert_eq!(
            check_state(
                &longer,
                &longer,
                &data,
                &current_governance(),
                &current_ceiling()
            ),
            Err(ScpContextBindingError::TtlMismatch {
                extension: Some(3600),
                params: Some(7200)
            })
        );
        let promotable = ContextParams {
            promotion_policy: PromotionPolicy::Promotable,
            ..state_genesis_params()
        };
        assert_eq!(
            check_state(
                &promotable,
                &promotable,
                &data,
                &current_governance(),
                &current_ceiling()
            ),
            Err(ScpContextBindingError::PromotionPolicyMismatch {
                extension: 0,
                params: 1
            })
        );
    }

    /// The state check's extension data with `member` removed or set to
    /// `value`.
    fn state_data_with(member: &str, value: Option<serde_json::Value>) -> Vec<u8> {
        let data = state_extension_data(
            &state_genesis_params(),
            &current_governance(),
            &current_ceiling(),
        );
        let mut json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        let object = json.as_object_mut().unwrap();
        match value {
            Some(value) => object.insert(member.to_owned(), value),
            None => object.remove(member),
        }
        .expect("the extension carries the member");
        crate::jcs::to_vec(&json, crate::jcs::IntegerBound::Exact).unwrap()
    }

    /// Rule 1: the state check refuses an extension that omits `ttl_secs`,
    /// `promotion_policy` or `context_mode`, or carries a `promotion_policy`
    /// or `context_mode` other than 0 or 1, or a `ttl_secs` above
    /// 2^53 − 1, one case each.
    #[test]
    fn verify_state_rejects_a_missing_or_out_of_range_member() {
        let genesis = state_genesis_params();
        let check = |data: Vec<u8>| {
            check_state(
                &genesis,
                &genesis,
                &data,
                &current_governance(),
                &current_ceiling(),
            )
        };
        for member in ["ttl_secs", "promotion_policy", "context_mode"] {
            let err = check(state_data_with(member, None)).unwrap_err();
            assert!(
                matches!(&err, ScpContextBindingError::DeserializationFailed(reason)
                    if reason.contains(member)),
                "{member}: {err:?}"
            );
        }
        assert_eq!(
            check(state_data_with(
                "promotion_policy",
                Some(serde_json::json!(2))
            )),
            Err(ScpContextBindingError::PromotionPolicyOutOfRange { value: 2 })
        );
        assert_eq!(
            check(state_data_with("context_mode", Some(serde_json::json!(2)))),
            Err(ScpContextBindingError::ContextModeOutOfRange { value: 2 })
        );
        assert_eq!(
            check(state_data_with(
                "ttl_secs",
                Some(serde_json::json!(MAX_TTL_SECS + 1))
            )),
            Err(ScpContextBindingError::TtlOutOfRange {
                value: MAX_TTL_SECS + 1
            })
        );
    }

    /// "Context mode", rule 10: the state check refuses held parameters
    /// whose mode is not the committed `context_mode`.
    #[test]
    fn verify_state_rejects_a_mode_other_than_the_committed_one() {
        let genesis = state_genesis_params();
        let data = state_extension_data(&genesis, &current_governance(), &current_ceiling());
        let broadcast = ContextParams {
            mode: ContextMode::Broadcast,
            ..state_genesis_params()
        };
        assert_eq!(
            check_state(
                &broadcast,
                &broadcast,
                &data,
                &current_governance(),
                &current_ceiling()
            ),
            Err(ScpContextBindingError::ModeMismatch {
                extension: 0,
                params: 1
            })
        );
    }
}
