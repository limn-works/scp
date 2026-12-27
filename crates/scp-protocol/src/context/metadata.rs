//! Context metadata record types for SCP.
//!
//! Implements the `MetadataRecord` wire format per spec §5.7.2. Metadata
//! records are signed snapshots of a context's structural and operational
//! parameters, published to a deterministic routing address for pre-join
//! inspection by prospective members.
//!
//! The two-tier visibility model separates **structural** fields (always
//! visible — required for informed consent) from **operational** fields
//! (governed by `MetadataVisibilityPolicy`). See spec §5.7.

use serde::{Deserialize, Serialize};

use scp_did::{DID, Identifier};

use super::baseline::BaselineBody;
use super::genesis::GenesisRecord;
use super::genesis::{GenesisError, OperatorSet};
use super::governance::GovernanceModelConfig;
use super::params::{
    CeilingPolicy, ContextMode, MemoryScope, MetadataVisibilityPolicy, PromotionPolicy,
    PublicGovernanceModel, TemplateId,
};
use super::roles::{Capability, RoleDefinition, read_ceiling};
use crate::economy::EconomicPolicy;
use crate::trust::consequence::ConsequenceRule;

// ---------------------------------------------------------------------------
// Type aliases (match codebase pattern)
// ---------------------------------------------------------------------------

/// A context identifier string.
pub type ContextId = String;

/// An Ed25519 signature (64 bytes).
pub type Ed25519Signature = Vec<u8>;

// ---------------------------------------------------------------------------
// MetadataRecord (§5.7.2)
// ---------------------------------------------------------------------------

/// A signed context metadata record published for pre-join inspection.
///
/// Metadata records are published to the context's metadata routing address
/// (`HMAC-SHA256(context_metadata_key, context_id || "scp-metadata-v2")`, spec §9.10.4.B). They carry both
/// structural fields (always visible) and operational fields (filtered by
/// `MetadataVisibilityPolicy`).
///
/// Records are signed by a current context admin's Active Signing Key
/// (`#active`). Agent Signing Keys (`#agent`) MUST NOT sign metadata records.
///
/// The `sequence` field provides ordering: each metadata update increments the
/// sequence number monotonically from 1. Receivers MUST reject records with a
/// sequence number less than or equal to the last accepted record for the same
/// `context_id` to prevent replay.
///
/// See spec §5.7, §5.7.1, §5.7.2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataRecord {
    /// The context this metadata describes.
    pub context_id: ContextId,
    /// Monotonically increasing sequence number, starting at 1.
    /// Used for ordering and replay protection.
    pub sequence: u64,
    /// DID of the admin who signed this metadata record.
    pub signer_did: DID,
    /// Unix timestamp (milliseconds) when this record was created.
    /// Informational — not used for ordering (sequence is authoritative).
    pub timestamp: u64,
    /// Structural metadata — always visible to prospective members.
    pub structural: ActorStructuralMetadata,
    /// Operational metadata — filtered by `MetadataVisibilityPolicy`.
    /// Fields with `MemberOnly` visibility are omitted from public records.
    pub operational: OperationalMetadata,
    /// Ed25519 signature over all fields above, signed by the signer's
    /// Active Signing Key (`#active`).
    #[serde(with = "serde_bytes")]
    pub signature: Ed25519Signature,
}

// ---------------------------------------------------------------------------
// ActorStructuralMetadata (§5.7 — always visible)
// ---------------------------------------------------------------------------

/// Structural metadata fields — always visible before joining.
///
/// These are the parameters a prospective member needs to evaluate whether
/// to join a context. Hiding them would undermine informed consent.
///
/// See spec §5.7.
// Stub — see RCTX-043: the shipped actor path's structural metadata, which
// `MetadataRecord` carries; the §5.12.3.1 type is `StructuralMetadata`, and
// RCTX-043 deletes this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorStructuralMetadata {
    /// Template ID, if created from a well-known template (§5.12).
    pub template_id: Option<TemplateId>,
    /// Capability ceiling — the maximum set of things that can happen in
    /// this context (§5.3).
    pub ceiling: Vec<Capability>,
    /// Ceiling mutability policy: `Immutable` or `Governed` (§5.3).
    pub ceiling_policy: CeilingPolicy,
    /// Available roles and their permission sets (§5.5).
    pub roles: Vec<RoleDefinition>,
    /// Governance model for the context, without the `SingleAdmin` admin
    /// (§5.7, §5.13.3).
    pub governance: PublicGovernanceModel,
    /// Time-to-live, if set (§5.10). `None` for contexts without TTL.
    pub ttl: Option<u64>,
    /// Promotion policy — whether an ephemeral context can become
    /// persistent (§5.10). Only meaningful when `ttl` is `Some`.
    pub promotion_policy: PromotionPolicy,
    /// Memory scope — what happens to data on context close (§5.11).
    pub memory_scope: MemoryScope,
    /// Context mode: `Encrypted` or `Broadcast` (§5.14).
    pub mode: ContextMode,
    /// Per-field metadata visibility policy — tells prospective members
    /// which operational fields are hidden (§5.7).
    pub visibility_policy: MetadataVisibilityPolicy,
}

// ---------------------------------------------------------------------------
// OperationalMetadata (§5.7 — governed by visibility policy)
// ---------------------------------------------------------------------------

/// Operational metadata fields — visibility governed by
/// `MetadataVisibilityPolicy`.
///
/// Each field is `Option` because fields with `MemberOnly` visibility are
/// omitted from public metadata records. Members retrieve full operational
/// metadata through internal context state.
///
/// See spec §5.7.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalMetadata {
    /// Current member count. Filtered by `visibility_policy.member_count`.
    pub member_count: Option<u64>,
    /// Context age in seconds since creation.
    /// Filtered by `visibility_policy.context_age`.
    pub context_age_secs: Option<u64>,
    /// DID of the context creator.
    /// Filtered by `visibility_policy.creator_identity`.
    pub creator_did: Option<DID>,
    /// Human-readable context name.
    /// Filtered by `visibility_policy.name`.
    pub name: Option<String>,
    /// Context description.
    /// Filtered by `visibility_policy.description`.
    pub description: Option<String>,
    /// Economic policy summary, if set (§19.3).
    /// Filtered by `visibility_policy.economic_policy`.
    pub economic_policy: Option<String>,
    /// Number of active outlet interfaces (inbound + outbound, §6.2).
    /// Filtered by `visibility_policy.outlet_interface_count`.
    pub outlet_count: Option<u64>,
    /// Child context IDs, if this is a parent context (§5.13).
    /// Filtered by `visibility_policy.child_context_info`.
    pub child_contexts: Option<Vec<ContextId>>,
}

// Default derived — all fields are `Option<_>` and default to `None`.

// ---------------------------------------------------------------------------
// ActorMetadataSnapshot (§5.12.3.1 — invitation bundle metadata view)
// ---------------------------------------------------------------------------

/// A point-in-time, visibility-filtered VIEW of a context's metadata carried
/// inside an [`ActorInvitationBundle`](super::invitation_bundle::ActorInvitationBundle)
/// (spec §5.12.3.1).
///
/// Unlike [`MetadataRecord`], a snapshot carries no signature or sequence of
/// its own — it is authenticated as part of the enclosing bundle's creator
/// signature over `metadata_snapshot_hash`. Its `structural` fields are derived
/// from the bundle's `context_params` and MUST agree with them (verified by
/// [`ActorInvitationBundle::verify_structural_consistency`](super::invitation_bundle::ActorInvitationBundle::verify_structural_consistency));
/// its `operational` fields carry runtime state (member count, age, name) not
/// present in `context_params`.
///
/// See spec §5.12.3.1.
// Stub — see RCTX-043: the shipped actor path's snapshot; the §5.12.3.1
// type is `MetadataSnapshot`, and RCTX-043 deletes this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorMetadataSnapshot {
    /// Structural metadata — derived from `context_params`, always visible.
    pub structural: ActorStructuralMetadata,
    /// Operational metadata — visibility-filtered runtime state.
    pub operational: OperationalMetadata,
}

// ---------------------------------------------------------------------------
// StructuralMetadata (§5.12.3.1 block, the §5.7 structural fields)
// ---------------------------------------------------------------------------

/// The structural metadata of `05-contexts.md` §5.12.3.1: §5.7's structural
/// fields, which every prospective member reads before it joins, in the
/// field order of §5.12.3.1's `StructuralMetadata` block.
///
/// [`StructuralMetadata::derive`] computes every field from the records
/// §5.12.3.1 step 2 names: a field fixed at genesis from `c`, a governed
/// field from the baseline, the genesis operators from the genesis record,
/// and the current operator set from the baseline. A running context builds
/// the snapshot it carries with it, and a joiner's step-2 check compares the
/// carried value with its output, so the two cannot disagree on a rule.
///
/// Its `MessagePack` form is a map of the fields in this order (§17.5), each
/// `Identifier` its text form and `current_operator_set` the map
/// `{operator_threshold, operators, leaf_operator}`. The genesis operators,
/// threshold and leaf operator, and the current set, are held as
/// [`OperatorSet`]s, which only [`OperatorSet::new`] and its readers build,
/// so no value breaks a rule the reader enforces on them; the reader refuses
/// bytes whose operator fields break one. Only [`Self::derive`] and the
/// reader build a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StructuralMetadataWire", into = "StructuralMetadataWire")]
pub struct StructuralMetadata {
    /// `c`'s `template_id` (§5.12.1), fixed at genesis.
    pub template_id: Option<TemplateId>,
    /// The baseline's `capability_ceiling`, in its order (§5.3).
    pub ceiling: Vec<Capability>,
    /// `c`'s `ceiling_policy` (§5.3), fixed at genesis.
    pub ceiling_policy: CeilingPolicy,
    /// `c`'s `roles`, in its order (§5.5.1), fixed at genesis.
    pub roles: Vec<RoleDefinition>,
    /// The baseline's `governance_policy` without an admin (§5.7): a
    /// `SingleAdmin` policy names its admin, and creator identity is an
    /// operational field.
    pub governance: PublicGovernanceModel,
    /// The baseline's `governance_state` `ttl_deadline` (§5.10).
    pub ttl_deadline: Option<u64>,
    /// `c`'s `promotion_policy` (§5.10), fixed at genesis.
    pub promotion_policy: PromotionPolicy,
    /// The baseline's `governance_state` `memory_scope` (§5.11).
    pub memory_scope: MemoryScope,
    /// `c`'s `mode` (§5.14), fixed at genesis.
    pub mode: ContextMode,
    /// `c`'s `metadata_visibility` (§5.7).
    pub metadata_visibility: MetadataVisibilityPolicy,
    /// The baseline's `economic_policy` (§19.3), `None` for `null`.
    pub economic_policy: Option<EconomicPolicy>,
    /// The genesis record's operator set, written as the three fields
    /// `genesis_operators`, `operator_threshold` and `leaf_operator`.
    genesis_operator_set: OperatorSet,
    /// The baseline's `operator_set`.
    current_operator_set: OperatorSet,
    /// `c`'s `consequence_rules` (§7.3.7), fixed at genesis.
    pub consequence_rules: Vec<ConsequenceRule>,
    /// `c`'s `allow_automatic_access_revocation` (§7.3.7), fixed at genesis.
    pub allow_automatic_access_revocation: bool,
}

/// The records [`StructuralMetadata::derive`] reads.
///
/// `c` is the genesis record's own (`GenesisRecord::params`) and comes from
/// nowhere else, so the `c` a field is read from is the one whose
/// `params_hash` the record commits.
#[derive(Debug, Clone, Copy)]
pub struct StructuralSources<'a> {
    /// The context's genesis record, decoded with its `c`.
    pub genesis: &'a GenesisRecord,
    /// The join baseline's body.
    pub baseline: &'a BaselineBody,
}

/// Why [`StructuralMetadata::derive`] refused: a baseline JSON field does
/// not parse into its type. Each variant names the field and where its
/// parse stopped, never its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StructuralMetadataError {
    /// The baseline's `capability_ceiling` is no JSON array of strings.
    #[error("capability_ceiling is no array of strings (line {line}, column {column})")]
    CapabilityCeiling {
        /// The line of the parse failure, from 1.
        line: usize,
        /// The column of the parse failure, from 1.
        column: usize,
    },
    /// Entry `index` of the baseline's `capability_ceiling` is no
    /// capability's colon form.
    #[error("capability_ceiling entry {index} is no capability's colon form")]
    CapabilityName {
        /// The entry's position, from 0.
        index: usize,
    },
    /// The baseline's `governance_policy` is no governance policy.
    #[error("governance_policy is no governance policy (line {line}, column {column})")]
    GovernancePolicy {
        /// The line of the parse failure, from 1.
        line: usize,
        /// The column of the parse failure, from 1.
        column: usize,
    },
    /// The baseline's `economic_policy` is neither `null` nor an economic
    /// policy.
    #[error("economic_policy is no economic policy (line {line}, column {column})")]
    EconomicPolicy {
        /// The line of the parse failure, from 1.
        line: usize,
        /// The column of the parse failure, from 1.
        column: usize,
    },
}

impl StructuralMetadata {
    /// The genesis record's operator set.
    #[must_use]
    pub const fn genesis_operator_set(&self) -> &OperatorSet {
        &self.genesis_operator_set
    }

    /// `genesis_operators`: the genesis record's operators, in its order,
    /// ascending byte order of identifiers.
    #[must_use]
    pub fn genesis_operators(&self) -> &[Identifier] {
        self.genesis_operator_set.operators()
    }

    /// `operator_threshold`: the genesis record's threshold.
    #[must_use]
    pub const fn operator_threshold(&self) -> u32 {
        self.genesis_operator_set.operator_threshold()
    }

    /// `leaf_operator`: the genesis record's leaf operator.
    #[must_use]
    pub const fn leaf_operator(&self) -> Identifier {
        self.genesis_operator_set.leaf_operator()
    }

    /// `current_operator_set`: the baseline's operator set.
    #[must_use]
    pub const fn current_operator_set(&self) -> &OperatorSet {
        &self.current_operator_set
    }

    /// Computes every field from the records `sources` names
    /// (`05-contexts.md` §5.12.3.1 step 2): each field fixed at genesis from
    /// `c`, each governed field from the baseline field its §5.12.3.5 row
    /// names, the genesis operators from the genesis record, and the current
    /// operator set from the baseline.
    ///
    /// # Errors
    ///
    /// [`StructuralMetadataError::CapabilityCeiling`] and
    /// [`StructuralMetadataError::CapabilityName`] when the baseline's
    /// `capability_ceiling` is not an array of capabilities' colon forms;
    /// [`StructuralMetadataError::GovernancePolicy`] and
    /// [`StructuralMetadataError::EconomicPolicy`] when its
    /// `governance_policy` or `economic_policy` does not parse into its type.
    pub fn derive(sources: StructuralSources<'_>) -> Result<Self, StructuralMetadataError> {
        let c = sources.genesis.params().params();
        let fields = sources.baseline.fields();
        let governance: GovernanceModelConfig = serde_json::from_slice(&fields.governance_policy)
            .map_err(|error| {
            StructuralMetadataError::GovernancePolicy {
                line: error.line(),
                column: error.column(),
            }
        })?;
        let economic_policy: Option<EconomicPolicy> =
            serde_json::from_slice(&fields.economic_policy).map_err(|error| {
                StructuralMetadataError::EconomicPolicy {
                    line: error.line(),
                    column: error.column(),
                }
            })?;
        Ok(Self {
            template_id: c.template_id,
            ceiling: ceiling_of(&fields.capability_ceiling)?,
            ceiling_policy: c.ceiling_policy,
            roles: c.roles.clone(),
            governance: PublicGovernanceModel::from(&governance),
            ttl_deadline: fields.governance_state.ttl_deadline(),
            promotion_policy: c.promotion_policy,
            memory_scope: fields.governance_state.memory_scope(),
            mode: c.mode,
            metadata_visibility: c.metadata_visibility.clone(),
            economic_policy,
            genesis_operator_set: *sources.genesis.operator_set(),
            current_operator_set: fields.operator_set,
            consequence_rules: c.consequence_rules.clone(),
            allow_automatic_access_revocation: c.allow_automatic_access_revocation,
        })
    }
}

/// The capabilities of a `capability_ceiling` field, in its order: a JSON
/// array of strings that [`read_ceiling`] reads (§5.12.3.5 rule 4).
fn ceiling_of(bytes: &[u8]) -> Result<Vec<Capability>, StructuralMetadataError> {
    let names: Vec<String> = serde_json::from_slice(bytes).map_err(|error| {
        StructuralMetadataError::CapabilityCeiling {
            line: error.line(),
            column: error.column(),
        }
    })?;
    read_ceiling(names.iter().map(String::as_str))
        .map_err(|index| StructuralMetadataError::CapabilityName { index })
}

/// An [`Identifier`] in its text form (`03-identity.md` §3.1).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct IdentifierText(
    #[serde(with = "crate::serde_util::identifier_text")] pub Identifier,
);

/// An [`OperatorSet`] as the map `{operator_threshold, operators,
/// leaf_operator}`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorSetWire {
    operator_threshold: u32,
    operators: Vec<IdentifierText>,
    leaf_operator: IdentifierText,
}

impl From<OperatorSet> for OperatorSetWire {
    fn from(set: OperatorSet) -> Self {
        Self {
            operator_threshold: set.operator_threshold(),
            operators: set
                .operators()
                .iter()
                .copied()
                .map(IdentifierText)
                .collect(),
            leaf_operator: IdentifierText(set.leaf_operator()),
        }
    }
}

impl TryFrom<OperatorSetWire> for OperatorSet {
    type Error = GenesisError;

    fn try_from(wire: OperatorSetWire) -> Result<Self, GenesisError> {
        let operators: Vec<Identifier> = wire.operators.into_iter().map(|text| text.0).collect();
        Self::new(wire.operator_threshold, &operators, wire.leaf_operator.0)
    }
}

/// [`StructuralMetadata`]'s `MessagePack` form, its fields in §5.12.3.1's
/// order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuralMetadataWire {
    template_id: Option<TemplateId>,
    ceiling: Vec<Capability>,
    ceiling_policy: CeilingPolicy,
    roles: Vec<RoleDefinition>,
    governance: PublicGovernanceModel,
    ttl_deadline: Option<u64>,
    promotion_policy: PromotionPolicy,
    memory_scope: MemoryScope,
    mode: ContextMode,
    metadata_visibility: MetadataVisibilityPolicy,
    economic_policy: Option<EconomicPolicy>,
    genesis_operators: Vec<IdentifierText>,
    operator_threshold: u32,
    leaf_operator: IdentifierText,
    current_operator_set: OperatorSetWire,
    consequence_rules: Vec<ConsequenceRule>,
    allow_automatic_access_revocation: bool,
}

impl From<StructuralMetadata> for StructuralMetadataWire {
    fn from(value: StructuralMetadata) -> Self {
        Self {
            template_id: value.template_id,
            ceiling: value.ceiling,
            ceiling_policy: value.ceiling_policy,
            roles: value.roles,
            governance: value.governance,
            ttl_deadline: value.ttl_deadline,
            promotion_policy: value.promotion_policy,
            memory_scope: value.memory_scope,
            mode: value.mode,
            metadata_visibility: value.metadata_visibility,
            economic_policy: value.economic_policy,
            genesis_operators: value
                .genesis_operator_set
                .operators()
                .iter()
                .copied()
                .map(IdentifierText)
                .collect(),
            operator_threshold: value.genesis_operator_set.operator_threshold(),
            leaf_operator: IdentifierText(value.genesis_operator_set.leaf_operator()),
            current_operator_set: OperatorSetWire::from(value.current_operator_set),
            consequence_rules: value.consequence_rules,
            allow_automatic_access_revocation: value.allow_automatic_access_revocation,
        }
    }
}

impl TryFrom<StructuralMetadataWire> for StructuralMetadata {
    type Error = GenesisError;

    /// Refuses a genesis triple or a current set that is no operator set.
    fn try_from(wire: StructuralMetadataWire) -> Result<Self, GenesisError> {
        let genesis_operators: Vec<Identifier> = wire
            .genesis_operators
            .into_iter()
            .map(|text| text.0)
            .collect();
        let genesis_set = OperatorSet::new(
            wire.operator_threshold,
            &genesis_operators,
            wire.leaf_operator.0,
        )?;
        Ok(Self {
            template_id: wire.template_id,
            ceiling: wire.ceiling,
            ceiling_policy: wire.ceiling_policy,
            roles: wire.roles,
            governance: wire.governance,
            ttl_deadline: wire.ttl_deadline,
            promotion_policy: wire.promotion_policy,
            memory_scope: wire.memory_scope,
            mode: wire.mode,
            metadata_visibility: wire.metadata_visibility,
            economic_policy: wire.economic_policy,
            genesis_operator_set: genesis_set,
            current_operator_set: OperatorSet::try_from(wire.current_operator_set)?,
            consequence_rules: wire.consequence_rules,
            allow_automatic_access_revocation: wire.allow_automatic_access_revocation,
        })
    }
}

// ---------------------------------------------------------------------------
// MetadataSnapshot (§5.12.3.1)
// ---------------------------------------------------------------------------

/// The `metadata_snapshot` of a §5.12.3.1 `InvitationBundle`.
///
/// It holds the structural metadata the joiner's step 2 checks against the
/// records the bundle carries, and the visibility-filtered operational
/// metadata, which is display only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataSnapshot {
    /// §5.7's structural fields, computed by [`StructuralMetadata::derive`].
    pub structural: StructuralMetadata,
    /// Operational metadata, filtered by `MetadataVisibilityPolicy`.
    pub operational: OperationalMetadata,
}

#[cfg(test)]
pub mod tests;
