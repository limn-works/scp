//! Context parameter types for SCP context creation and governance.
//!
//! Defines [`ContextParams`] and its constituent types: [`ContextMode`],
//! [`CeilingPolicy`], [`PromotionPolicy`], [`MemoryScope`],
//! [`TemplateId`], [`PublicGovernanceModel`], [`FieldVisibility`], [`MetadataVisibilityPolicy`],
//! [`ProjectionRule`], [`ProjectionOverride`], [`ProjectionPolicy`],
//! [`PublicMetadata`], and [`RuntimeMetadata`].
//! These types capture the full configuration surface of an SCP context at
//! creation time. [`PublicMetadata`] is the filtered projection returned by
//! [`ContextParams::public_metadata()`] for pre-join observers (spec §5.7).
//! See ADR-008 in `.docs/adrs/phase-2.md`.

use std::num::NonZeroU32;
use std::time::Duration;

use scp_did::DID;
use serde::{Deserialize, Serialize};

use super::governance::GovernanceModelConfig;
use super::outlets::{OutletRegistrationHeader, OutletRegistrationPolicy};
use crate::economy::EconomicPolicy;
use crate::node::governed_list::NodeList;
use crate::provenance::CounterpartyPolicy;
use crate::trust::{CapabilityRequirements, RequireParticipation};

mod wire;
pub(crate) use wire::parents_value;
pub use wire::{
    CONTEXT_PARAMS_MEMBERS, ContextParamsWireError, GenesisParams, MAX_CONTEXT_PARAMS_BYTES,
    MAX_CONTEXT_PARAMS_DEPTH,
};

// ---------------------------------------------------------------------------
// Capability (unified type from roles module)
// ---------------------------------------------------------------------------

/// Re-export of the unified [`Capability`] type.
///
/// This was previously a separate `Capability(String)` newtype. It is now the
/// same enum used in `roles.rs`, supporting well-known variants (e.g.,
/// `MessagesRead`, `MessagesWrite`) plus `Custom(String)`. Use
/// [`Capability::new`] to construct from a string name.
pub use super::roles::Capability;

// ---------------------------------------------------------------------------
// RoleDefinition (re-export from roles module)
// ---------------------------------------------------------------------------

/// Re-export of the full [`RoleDefinition`] type from `roles.rs`,
/// which includes `name` and `capabilities: HashSet<Capability>`.
/// See ADR-009 in `.docs/adrs/phase-2.md`.
pub use super::roles::RoleDefinition;

// ---------------------------------------------------------------------------
// OutletRegistrationTerms (re-export from outlets/registry module)
// ---------------------------------------------------------------------------

/// Re-export of the full [`OutletRegistrationTerms`] type from
/// `outlets/registry.rs`, which includes `outlet_id`, `name`,
/// `description`, `schema`, `implementation_hash`, `test_vectors`,
/// `operator_did`, and `cost`. See ADR-010 in
/// `.docs/adrs/phase-2.md`.
pub use super::outlets::OutletRegistrationTerms;

// ---------------------------------------------------------------------------
// OutletInterfaceDefaults (re-export — spec §6.2.0.2 classification-aware
// rate tiers)
// ---------------------------------------------------------------------------

/// Re-export of [`super::outlets::interface::OutletInterfaceDefaults`] —
/// the §6.2.0.2 classification-aware cross-context rate-tier defaults.
///
/// `OutletInterfaceDefaults::for_kind(OutletKind::Query)` returns
/// `(per_interface = 600, per_caller = 100)`;
/// `OutletInterfaceDefaults::for_kind(OutletKind::Action)` returns
/// `(60, 10)` — the pre-classification baseline preserved for the Action
/// tier per §6.2.0.2. Callers MUST use this helper rather than hardcoding
/// `60` or `600` so a future spec revision that adjusts the tiers updates
/// one helper and every call site follows.
///
/// See [`super::outlets::interface::OutletInterfaceDefaults`] for full
/// rationale.
pub use super::outlets::interface::OutletInterfaceDefaults;

// ---------------------------------------------------------------------------
// ContextMode
// ---------------------------------------------------------------------------

/// Context processing mode. Immutable after creation.
///
/// Determines the encryption strategy for the context:
/// - [`Encrypted`](ContextMode::Encrypted): Full MLS-backed encryption with
///   sender-side keys and forward secrecy. This is the default and recommended
///   mode for private contexts.
/// - [`Broadcast`](ContextMode::Broadcast): Per-author AES-256-GCM broadcast
///   keys without MLS group creation. Designed for one-to-many publishing
///   scenarios with unlimited subscriber count. See spec section 5.14.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextMode {
    /// MLS-backed encryption with sender-side keys and full forward secrecy.
    /// This is the default mode.
    #[default]
    Encrypted,
    /// Per-author AES-256-GCM broadcast keys. No MLS group is created.
    /// Subscriber count is unlimited. See spec section 5.14.
    Broadcast,
}

// ---------------------------------------------------------------------------
// CeilingPolicy
// ---------------------------------------------------------------------------

/// Ceiling mutability policy. Declared at creation, immutable thereafter.
///
/// Determines whether the capability ceiling can be modified after context
/// creation. See ADR-008 and spec section 5.3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CeilingPolicy {
    /// Ceiling is fixed at creation. Any attempt to modify returns
    /// `ContextError::CeilingImmutable`. This is the default and the
    /// security-conservative choice -- members see the ceiling before
    /// joining, and it cannot change (no bait-and-switch).
    #[default]
    Immutable,
    /// Ceiling can be modified through the context's governance model
    /// (admin, multi-sig, consensus). Changes are logged in the event
    /// log and visible to all members before taking effect. Members who
    /// joined under a narrower ceiling are notified and may leave before
    /// an expansion takes effect. See spec section 5.3.
    Governed,
}

// ---------------------------------------------------------------------------
// PromotionPolicy
// ---------------------------------------------------------------------------

/// Context promotion policy. Declared at creation, immutable thereafter.
///
/// Controls whether a context can be promoted (e.g., from ephemeral to
/// persistent, or from child to standalone). See ADR-008.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PromotionPolicy {
    /// Context cannot be promoted. Immutable lifecycle constraints.
    NoPromotion,
    /// Context can be promoted through governance approval. Promotion
    /// conditions and requirements are governed by the context's
    /// governance model.
    Promotable,
}

// ---------------------------------------------------------------------------
// MemoryScope
// ---------------------------------------------------------------------------

/// Memory scope for a context, controlling data retention behavior after
/// context closure.
///
/// - [`Ephemeral`](MemoryScope::Ephemeral): All data is destroyed on close.
///   Keys are destroyed immediately, making content physically unreadable.
/// - [`Summary`](MemoryScope::Summary): A verified summary is generated during
///   the closing window, then keys are destroyed. Only the summary persists.
/// - [`Full`](MemoryScope::Full): All data and keys are retained after close.
///   Content remains readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryScope {
    /// All data is destroyed on context close. Keys are destroyed immediately.
    Ephemeral,
    /// A verified summary is generated during the closing window, then keys
    /// are destroyed. Only the summary persists.
    Summary,
    /// All data and keys are retained after context close.
    Full,
}

impl std::fmt::Display for MemoryScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ephemeral => write!(f, "Ephemeral"),
            Self::Summary => write!(f, "Summary"),
            Self::Full => write!(f, "Full"),
        }
    }
}

// ---------------------------------------------------------------------------
// TemplateId
// ---------------------------------------------------------------------------

/// Well-known context templates (spec section 5.12.1).
///
/// Templates are protocol constants -- not user-extensible. When present, all
/// other [`ContextParams`] fields must match the template definition exactly.
/// Template validation is enforced during context creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemplateId {
    /// Messaging-only, ephemeral memory, TTL required.
    BilateralEphemeral,
    /// Messaging-only, full memory, no TTL.
    BilateralPersistent,
    /// Messaging + outlets, summary memory, TTL required.
    Coordination,
    /// Messaging + invites, full memory, optional TTL.
    GroupDiscussion,
    /// Broadcast mode, open subscriber registration (spec section 5.14).
    PublicBroadcast,
    /// Broadcast mode, UCAN-gated subscriber access (spec section 5.14).
    GatedBroadcast,
    /// Cross-context outlet interface template (spec section 5.12.1, 6.2).
    /// Messaging + outlets + outlet interface exposure, full memory, TTL optional.
    #[serde(rename = "scp:template/outlet-interface")]
    OutletInterfaceTemplate,
    /// Outlet invocation context with per-invoke cost. Extends `outlet-interface`.
    /// Requires `economic_policy` with `per_outlet_call` set at creation.
    ///
    /// See spec section 19.10 and ADR-033.
    #[serde(rename = "scp:template/paid-service")]
    PaidService,
    /// Subscription-based broadcast context. Extends `gated-broadcast`.
    /// Requires `economic_policy` with `per_period` set at creation.
    ///
    /// See spec section 19.10 and ADR-033.
    #[serde(rename = "scp:template/paid-broadcast")]
    PaidBroadcast,
    /// Handle registry template. Encrypted mode with messaging + outlet invocation
    /// ceiling, discoverable by default. Used for human-readable addressing
    /// and agent discovery via standardized outlet schemas (ADR-020, §22).
    #[serde(
        rename = "scp:template/handle-registry",
        alias = "scp:template/discovery-context"
    )]
    HandleRegistry,
}

// ---------------------------------------------------------------------------
// FieldVisibility
// ---------------------------------------------------------------------------

/// Controls whether metadata fields are visible before joining a context.
///
/// Used by [`MetadataVisibilityPolicy`] to declare per-field visibility.
/// Structural fields (ceiling, governance, mode, etc.) are always visible
/// regardless of this setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldVisibility {
    /// Visible to anyone with the `context_id` (pre-join legibility).
    #[default]
    PreJoin,
    /// Visible only to context members.
    MemberOnly,
}

// ---------------------------------------------------------------------------
// MetadataVisibilityPolicy
// ---------------------------------------------------------------------------

/// Per-field metadata visibility policy (spec section 5.7).
///
/// Structural fields (ceiling, governance, mode, etc.) are always visible.
/// This policy governs operational fields only. By default, all operational
/// fields are [`FieldVisibility::PreJoin`] -- visible to anyone with the
/// `context_id`, supporting informed consent before joining.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataVisibilityPolicy {
    /// Visibility of the context's member count.
    pub member_count: FieldVisibility,
    /// Visibility of the context's age (time since creation).
    pub context_age: FieldVisibility,
    /// Visibility of the context creator's identity (DID).
    pub creator_identity: FieldVisibility,
    /// Visibility of the context's human-readable name.
    pub name: FieldVisibility,
    /// Visibility of the context's description.
    pub description: FieldVisibility,
    /// Visibility of the context's economic policy.
    pub economic_policy: FieldVisibility,
    /// Visibility of the count of registered outlet interfaces.
    pub outlet_interface_count: FieldVisibility,
    /// Visibility of child context summary information.
    pub child_context_info: FieldVisibility,
}

// ---------------------------------------------------------------------------
// ProjectionRule / ProjectionPolicy
// ---------------------------------------------------------------------------

/// Rule for HTTP broadcast projection access control (spec section 18.11.2.1).
///
/// Controls whether projected broadcast content requires authentication to access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionRule {
    /// Content served without authentication.
    Public,
    /// Content requires valid `messagesRead` UCAN in Authorization header.
    Gated,
    /// Author chooses their own projection rule.
    AuthorChoice,
}

/// Per-author projection access override.
///
/// Allows individual authors within a broadcast context to have a projection
/// rule that differs from the context's default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionOverride {
    /// The DID of the author this override applies to.
    pub did: DID,
    /// The projection rule for this specific author.
    pub rule: ProjectionRule,
}

/// Per-author projection access policy for broadcast contexts (spec section 18.11.2.1).
///
/// Controls whether projected content requires authentication, with per-author
/// overrides within the bounds of the context's admission mode. Only meaningful
/// for [`ContextMode::Broadcast`] contexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionPolicy {
    /// Default rule for all authors without an explicit override.
    pub default_rule: ProjectionRule,
    /// Per-author overrides.
    pub overrides: Vec<ProjectionOverride>,
}

// ---------------------------------------------------------------------------
// PublicGovernanceModel
// ---------------------------------------------------------------------------

/// The governance model as pre-join metadata shows it (spec 05 §5.7,
/// "Governance model", a structural field): the context's
/// [`GovernanceModelConfig`] without the `SingleAdmin` admin.
///
/// At creation the admin is the creator (§5.13.3), and §5.7 lists creator
/// identity among the operational fields that `MetadataVisibilityPolicy`
/// governs, so the always-visible model names no admin; the policy's
/// `creator_identity` field decides whether an observer sees the creator.
/// The other three models carry their policy unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicGovernanceModel {
    /// One admin decides.
    SingleAdmin,
    /// `threshold` of the named signers decide.
    Threshold {
        /// The signers, in ascending order of their text forms' UTF-8 bytes.
        signers: Vec<DID>,
        /// Approvals required.
        threshold: u32,
        /// Voting window in seconds.
        voting_window_secs: u64,
    },
    /// A majority of the members holding `GovernanceVote` decide.
    Majority {
        /// Voting window in seconds.
        voting_window_secs: u64,
        /// Minimum participation in basis points.
        min_participation_bps: u32,
    },
    /// Every member holding `GovernanceVote` must approve.
    Unanimity {
        /// Voting window in seconds.
        voting_window_secs: u64,
    },
}

impl From<&GovernanceModelConfig> for PublicGovernanceModel {
    fn from(config: &GovernanceModelConfig) -> Self {
        match config {
            GovernanceModelConfig::SingleAdmin { admin_did: _ } => Self::SingleAdmin,
            GovernanceModelConfig::Threshold {
                signers,
                threshold,
                voting_window_secs,
            } => Self::Threshold {
                signers: signers.clone(),
                threshold: *threshold,
                voting_window_secs: *voting_window_secs,
            },
            GovernanceModelConfig::Majority {
                voting_window_secs,
                min_participation_bps,
            } => Self::Majority {
                voting_window_secs: *voting_window_secs,
                min_participation_bps: *min_participation_bps,
            },
            GovernanceModelConfig::Unanimity { voting_window_secs } => Self::Unanimity {
                voting_window_secs: *voting_window_secs,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// PublicMetadata
// ---------------------------------------------------------------------------

/// Metadata visible to pre-join observers (spec section 5.7).
///
/// Structural fields are always included — they are the parameters a
/// prospective member needs to evaluate whether to join. Operational fields
/// are included only when the corresponding [`FieldVisibility`] in the
/// context's [`MetadataVisibilityPolicy`] is [`FieldVisibility::PreJoin`];
/// otherwise they are `None`.
///
/// Constructed via [`ContextParams::public_metadata()`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMetadata {
    // --- Structural fields (always visible) ---
    /// Well-known template identifier, if created from a template.
    pub template_id: Option<TemplateId>,
    /// Capability ceiling.
    pub ceiling: Vec<Capability>,
    /// Ceiling mutability policy.
    pub ceiling_policy: CeilingPolicy,
    /// Role definitions.
    pub roles: Vec<RoleDefinition>,
    /// Governance model, without the `SingleAdmin` admin (spec 05 §5.7).
    pub governance: PublicGovernanceModel,
    /// Context processing mode.
    pub mode: ContextMode,
    /// Time-to-live, if set.
    pub ttl: Option<Duration>,
    /// Promotion policy.
    pub promotion_policy: PromotionPolicy,
    /// Memory scope.
    pub memory_scope: MemoryScope,
    /// The visibility policy itself (so prospective members know what's hidden).
    pub metadata_visibility: MetadataVisibilityPolicy,
    /// Minimum protocol version required to join this context (spec §13.4).
    ///
    /// Encoded as `(major, minor)`, e.g., `(1, 0)` for SCP/1.0. Structural
    /// field — always visible before joining so prospective members can
    /// evaluate SDK compatibility. When `None`, defaults to `(1, 0)`.
    #[serde(default)]
    pub min_protocol_version: Option<(u8, u8)>,

    // --- Operational fields (governed by MetadataVisibilityPolicy) ---
    /// Current member count. `None` when hidden by `MemberOnly` or unavailable.
    pub member_count: Option<u64>,
    /// Context age in seconds since creation. `None` when hidden by `MemberOnly` or unavailable.
    pub context_age: Option<u64>,
    /// Creator's DID. `None` when hidden by `MemberOnly` or unavailable.
    pub creator_identity: Option<DID>,
    /// Human-readable name. `None` when hidden by `MemberOnly` or unavailable.
    pub name: Option<String>,
    /// Human-readable description. `None` when hidden by `MemberOnly` or unavailable.
    pub description: Option<String>,
    /// Economic policy. `None` when hidden by `MemberOnly`, absent, or unavailable.
    pub economic_policy: Option<EconomicPolicy>,
    /// Count of registered outlet interfaces. `None` when hidden by `MemberOnly` or unavailable.
    pub outlet_interface_count: Option<u32>,
    /// Child context summary information. `None` when hidden by `MemberOnly` or unavailable.
    pub child_context_info: Option<Vec<String>>,
}

/// Runtime context state that is not captured in [`ContextParams`] but may
/// be published as operational metadata. Pass to
/// [`ContextParams::public_metadata()`] to populate the corresponding fields.
#[derive(Debug, Clone, Default)]
pub struct RuntimeMetadata {
    /// Current member count.
    pub member_count: Option<u64>,
    /// Context age in seconds since creation.
    pub context_age: Option<u64>,
    /// Creator's DID.
    pub creator_identity: Option<DID>,
    /// Human-readable context name.
    pub name: Option<String>,
    /// Human-readable context description.
    pub description: Option<String>,
    /// Count of registered outlet interfaces.
    pub outlet_interface_count: Option<u32>,
    /// Child context summary information (e.g., parent context IDs, summaries).
    pub child_context_info: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// filter_field helper
// ---------------------------------------------------------------------------

/// Returns `value` when `visibility` is [`FieldVisibility::PreJoin`], or
/// `None` when it is [`FieldVisibility::MemberOnly`].
fn filter_field<T>(visibility: FieldVisibility, value: Option<T>) -> Option<T> {
    match visibility {
        FieldVisibility::PreJoin => value,
        FieldVisibility::MemberOnly => None,
    }
}

// ---------------------------------------------------------------------------
// ContextParams
// ---------------------------------------------------------------------------

/// Shortest [`PseudonymRotationPolicy::interval_secs`], in seconds (spec
/// §9.18.11, §9.10.4.1 "Rotation policy, and where it lives").
///
/// At this interval a member's query-only list reaches about 1,008 entries
/// within `MAX_BLOB_TTL`, under [`PSEUDONYM_QUERY_ONLY_MAX_ENTRIES`].
pub const PSEUDONYM_MIN_ROTATION_INTERVAL_SECS: u64 = 600;

/// Most previous routing IDs a member keeps on its query-only list in one
/// context (spec §9.18.11, §9.10.4.1 "Query-only list"). A rotation past the
/// bound drops the entry with the earliest expiry.
pub const PSEUDONYM_QUERY_ONLY_MAX_ENTRIES: usize = 1_024;

/// When each member of an encrypted context rotates its pseudonymous routing
/// ID (spec §9.10.4.1 "Rotation policy, and where it lives").
///
/// Held in [`ContextParams::pseudonym_rotation`]. The creator sets it at
/// creation, and governance changes it through
/// `GovernanceAction::ModifyPseudonymRotationPolicy` (ADR-031). Both paths
/// call [`PseudonymRotationPolicy::validate`] and reject an invalid policy,
/// and deserialization calls it too, so no decoded value holds an invalid
/// policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PseudonymRotationPolicyWire")]
pub struct PseudonymRotationPolicy {
    /// Interval trigger: members rotate at each boundary
    /// `T0 + j × interval_secs` (`j ≥ 1`). When set, at least
    /// [`PSEUDONYM_MIN_ROTATION_INTERVAL_SECS`].
    pub interval_secs: Option<u64>,
    /// Membership trigger: every member except the added or removed one
    /// rotates once after each committed `AddMember` or `RemoveMember`.
    pub on_membership_change: bool,
}

/// Why a [`PseudonymRotationPolicy`] fails the §9.10.4.1 validity criterion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PseudonymRotationPolicyError {
    /// The policy sets neither trigger: `interval_secs` is `None` and
    /// `on_membership_change` is `false`.
    #[error(
        "pseudonym rotation policy sets no trigger: set interval_secs, or set on_membership_change to true"
    )]
    NoTrigger,
    /// `interval_secs` is shorter than the minimum rotation interval.
    #[error(
        "pseudonym rotation interval_secs {interval_secs} is shorter than the minimum rotation interval of {minimum_secs} s"
    )]
    IntervalBelowMinimum {
        /// The interval the policy carried.
        interval_secs: u64,
        /// [`PSEUDONYM_MIN_ROTATION_INTERVAL_SECS`].
        minimum_secs: u64,
    },
}

/// The serde form of [`PseudonymRotationPolicy`] before
/// [`PseudonymRotationPolicy::validate`] runs.
#[derive(Deserialize)]
struct PseudonymRotationPolicyWire {
    interval_secs: Option<u64>,
    on_membership_change: bool,
}

impl TryFrom<PseudonymRotationPolicyWire> for PseudonymRotationPolicy {
    type Error = PseudonymRotationPolicyError;

    fn try_from(wire: PseudonymRotationPolicyWire) -> Result<Self, Self::Error> {
        let policy = Self {
            interval_secs: wire.interval_secs,
            on_membership_change: wire.on_membership_change,
        };
        policy.validate()?;
        Ok(policy)
    }
}

impl PseudonymRotationPolicy {
    /// Applies the §9.10.4.1 validity criterion: at least one trigger, and a
    /// set `interval_secs` of at least [`PSEUDONYM_MIN_ROTATION_INTERVAL_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`PseudonymRotationPolicyError`] naming the clause the policy
    /// fails.
    pub const fn validate(&self) -> Result<(), PseudonymRotationPolicyError> {
        match self.interval_secs {
            Some(interval_secs) if interval_secs < PSEUDONYM_MIN_ROTATION_INTERVAL_SECS => {
                Err(PseudonymRotationPolicyError::IntervalBelowMinimum {
                    interval_secs,
                    minimum_secs: PSEUDONYM_MIN_ROTATION_INTERVAL_SECS,
                })
            }
            None if !self.on_membership_change => Err(PseudonymRotationPolicyError::NoTrigger),
            _ => Ok(()),
        }
    }
}

/// Full configuration for an SCP context, declared at creation time.
///
/// `ContextParams` captures every parameter that defines a context's behavior:
/// encryption mode, capability ceiling, roles, outlets, time-to-live, memory
/// retention, and governance model. Most fields are immutable after creation.
///
/// For template-based creation, all fields must match the template definition
/// exactly. For explicit creation, the caller specifies all parameters directly.
///
/// See ADR-008 in `.docs/adrs/phase-2.md` for the full specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextParams {
    /// Context processing mode: [`Encrypted`](ContextMode::Encrypted) (default)
    /// or [`Broadcast`](ContextMode::Broadcast). Immutable after creation.
    pub mode: ContextMode,

    /// Capability ceiling -- the maximum set of capabilities any participant
    /// can hold in this context. Individual role capabilities must be subsets
    /// of this ceiling.
    pub ceiling: Vec<Capability>,

    /// Whether the capability ceiling can be modified after creation.
    /// Defaults to [`Immutable`](CeilingPolicy::Immutable).
    pub ceiling_policy: CeilingPolicy,

    /// Whether the context can be promoted (e.g., from ephemeral to persistent).
    ///
    /// Immutable after context creation. No API exists to change this field
    /// post-creation. The value is declared at context creation time and
    /// governs the context's entire lifecycle. See spec §5.10.
    pub promotion_policy: PromotionPolicy,

    /// Role definitions with permission sets. Each role maps to a subset of
    /// the capability ceiling.
    pub roles: Vec<RoleDefinition>,

    /// The genesis outlets' registration headers (spec 05 §5.12.3.5
    /// `outlets`, §5.4.1 "Header and V3"), in ascending `outlet_id` order.
    /// A joiner parses any valid list; creation refuses a non-empty one
    /// until a member can seed its registry from a verified body.
    // Stub — see SCP-342: creation accepts genesis headers once a body that
    // verifies against each header seeds the registry.
    pub outlets: Vec<OutletRegistrationHeader>,

    /// Optional time-to-live. When set, the context automatically expires
    /// after this duration. Extension requires unanimous member consent.
    /// See spec section 5.10.
    pub ttl: Option<Duration>,

    /// Memory scope controlling data retention after context closure.
    pub memory_scope: MemoryScope,

    /// The genesis governance policy (spec 05 §5.12.3.5, §5.13.3), in the
    /// form "Governance policy" gives it.
    pub governance: GovernanceModelConfig,

    /// Well-known template identifier, if this context was created from a
    /// template. When present, all other fields must match the template
    /// definition exactly.
    pub template_id: Option<TemplateId>,

    /// Economic policy for this context. `None` means the context is free
    /// (no economic policy). When present, defines costs, accepted payment
    /// adapters, optional dynamic pricing, and the payee DID.
    ///
    /// See spec section 19.3 and ADR-033.
    #[serde(default)]
    pub economic_policy: Option<EconomicPolicy>,

    /// Per-field metadata visibility policy controlling which operational fields
    /// are visible before joining (spec section 5.7). Structural fields are
    /// always visible regardless. Defaults to all fields [`FieldVisibility::PreJoin`].
    #[serde(default)]
    pub metadata_visibility: MetadataVisibilityPolicy,

    /// Projection access policy for broadcast contexts (spec section 18.11.2.1).
    /// Controls whether projected HTTP content requires authentication, with
    /// per-author overrides. `None` for non-broadcast contexts.
    #[serde(default)]
    pub projection_policy: Option<ProjectionPolicy>,

    /// Maximum cross-context chain depth for provenance enforcement (spec §24.4).
    ///
    /// When `None`, the default of 8 hops applies (ADR-043). The u8 type
    /// naturally bounds the range to [0, 255].
    ///
    /// This bounds the worst-case amplification factor for cross-context outlet
    /// call chains originating from or passing through this context.
    #[serde(default)]
    pub max_chain_depth: Option<u8>,

    /// Maximum nesting depth for child contexts (spec §5.13.8, ADR-043).
    ///
    /// When `None`, nesting depth is unbounded (no limit). When `Some(n)`,
    /// child contexts at depth > n are rejected. Immutable after creation.
    #[serde(default)]
    pub max_nesting_depth: Option<u32>,

    /// Maximum concurrent sessions per calling context (spec §6.2.1, ADR-043).
    ///
    /// When `None`, the default of 1000 applies. When `Some(n)`, at most `n`
    /// concurrent sessions per caller are allowed. Uses `u32` (not `usize`)
    /// for cross-platform serialization compatibility (`wasm32`, `UniFFI`).
    #[serde(default)]
    pub session_cap: Option<u32>,

    /// Counterparty privacy policy for outbound provenance (§7.7.1, §24.3.1).
    ///
    /// Controls how membership DIDs appear in provenance records when data
    /// crosses this context's boundary:
    /// - `Full` — real DIDs included (opt-in for public contexts).
    /// - `Pseudonymized` — context-scoped pseudonyms (§9.10.4).
    /// - `Redacted` — empty list (default, most privacy-preserving).
    ///
    /// Default is `Redacted` per §7.7.1: contexts must opt in to share
    /// counterparty information.
    #[serde(default)]
    pub counterparty_policy: CounterpartyPolicy,

    /// Participation admission requirements (spec §7.3.2.1).
    ///
    /// When non-empty, joining members must present [`crate::trust::participation::ParticipationProfile`]
    /// attestations satisfying every entry. Empty means no participation
    /// requirements (the default).
    ///
    /// SECURITY (issuer legitimacy): a
    /// [`ParticipationFact::AttestationCount`](crate::trust::ParticipationFact::AttestationCount)
    /// requirement gates on a raw count of authentic-but-self-issuable
    /// endorsements with NO issuer-independence / Sybil guarantee — an issuer is
    /// self-certifying, so a joining subject can mint endorsements from DIDs it
    /// controls to clear the threshold.
    #[serde(default)]
    pub participation_requirements: Vec<RequireParticipation>,

    /// Capability requirements a joining agent must satisfy for admission
    /// (spec §7.3.4.4, ADR-041 AC6). Each entry pairs a capability URI with a
    /// required [`VerificationLevel`](crate::trust::VerificationLevel)
    /// (`SelfAttested` or `ChallengeVerified`); admission is checked mechanically
    /// by [`check_capability_requirements`](crate::trust::check_capability_requirements)
    /// against the joining agent's self-attested capabilities and
    /// challenge-verification records. Empty (the default) means no capability
    /// requirements.
    ///
    /// A `ChallengeVerified` requirement counts only records from the
    /// challengers its `trusted_verifiers` names, compared by key, and never a
    /// record whose verifier is its subject. The list is validated on
    /// deserialize and seeds the context's governance-held requirements at
    /// creation; it is never read after (spec 07 §7.3.4.4).
    #[serde(default)]
    pub capability_requirements: CapabilityRequirements,

    /// Minimum protocol version required to join this context (spec §13.4).
    ///
    /// Encoded as `(major, minor)`, e.g., `(1, 0)` for SCP/1.0. When set,
    /// the SDK MUST reject attempts to join a context whose
    /// `min_protocol_version` exceeds the SDK's supported version. The check
    /// is client-side — the SDK compares `min_protocol_version` against
    /// [`SCP_PROTOCOL_VERSION`](crate::envelope::SCP_PROTOCOL_VERSION) and
    /// refuses to join if incompatible.
    ///
    /// When `None`, defaults to `(1, 0)` — SCP/1.0 baseline.
    ///
    /// This field is visible in context structural metadata alongside the
    /// capability ceiling and governance model (§5.7, §13.4).
    #[serde(default)]
    pub min_protocol_version: Option<(u8, u8)>,

    /// Consequence rules declared at context creation (ADR-017, #1531).
    ///
    /// Visible before joining (part of the opt-in contract). Protocol-enforced,
    /// verifiable. No hidden penalties. Empty means no consequence rules.
    #[serde(default)]
    pub consequence_rules: Vec<crate::trust::consequence::ConsequenceRule>,

    /// Whether a consequence rule may name
    /// [`EnforcementSeverity::RevokeAccess`](crate::trust::consequence::EnforcementSeverity::RevokeAccess),
    /// fixed at genesis (spec 05 §5.12.3.5, §7.3.7). `false` keeps
    /// cryptographic revocation a governance action only. A consequence rule
    /// never names `RemoveMember`, whatever this member says.
    #[serde(default)]
    pub allow_automatic_access_revocation: bool,

    /// Default per-stream credit window, in chunks, applied when an
    /// `OutletStreamOpen` does not declare an explicit `credit_window`
    /// (spec §5.4.5, §9.18.B). A stream opens with this many chunks of
    /// headroom; each Data/Progress chunk decrements credit, and a signed
    /// `OutletStreamCredit` grant tops it back up. Default `32`.
    #[serde(default = "default_stream_window_default")]
    pub stream_window_default: u32,

    /// Seconds the streaming framework waits, after credit reaches `0` and
    /// no valid grant arrives, before cancelling the stream with the
    /// `SCP-OUTLET-6133` `execution.credit-stall` terminal error
    /// (spec §5.4.5, §9.18.B). Default `30`.
    #[serde(default = "default_stream_credit_stall_secs")]
    pub stream_credit_stall_secs: u32,

    /// Seconds the framework allows an executor to emit the terminal chunk
    /// after an `OutletCancel` is received before forcing closure with the
    /// `SCP-OUTLET-6135` `execution.cancel-ack-timeout` error
    /// (spec §5.4.5, §9.18.B). Default `5`.
    #[serde(default = "default_stream_cancel_ack_secs")]
    pub stream_cancel_ack_secs: u32,

    /// Period, in seconds, of the receiver-side authoritative UCAN
    /// revocation re-check timer that runs for a stream's entire active
    /// lifetime (spec §5.4.5 "Revocation re-check cadence", §9.18.B).
    /// Range `[1, 60]`. Default `10`.
    #[serde(default = "default_stream_ucan_recheck_secs")]
    pub stream_ucan_recheck_secs: u32,

    /// Maximum concurrent inbound streams a single immediate-previous-hop
    /// invoker DID may hold open against this context (spec §5.4.5 round-5
    /// per-invoker admission tier, §9.18.B). Bounds the `DoS` surface a single
    /// neighbour can mount. Default `8`.
    #[serde(default = "default_max_concurrent_inbound_streams_per_invoker")]
    pub max_concurrent_inbound_streams_per_invoker: u32,

    /// Maximum concurrent inbound streams a single origin invoker (the
    /// outermost UCAN `iss`) may hold open, tracked by the operator across
    /// every interface it hosts (spec §5.4.5 round-5 per-origin-invoker
    /// admission tier, §9.18.B). Bounds fan-out from one origin regardless
    /// of delegation-chain rewriting. Default `16`.
    #[serde(default = "default_max_concurrent_inbound_streams_per_origin_invoker")]
    pub max_concurrent_inbound_streams_per_origin_invoker: u32,

    /// Maximum concurrent inbound streams against any one outlet across all
    /// invokers (spec §5.4.5 round-5 per-outlet admission tier, §9.18.B).
    /// Bounds total fan-in to a single outlet. Default `128`.
    #[serde(default = "default_max_concurrent_inbound_streams_per_outlet")]
    pub max_concurrent_inbound_streams_per_outlet: u32,

    /// When members rotate their pseudonymous routing IDs (spec §9.10.4.1).
    /// `None` means no rotation: each member keeps the routing ID it holds.
    /// Creation rejects a policy that fails
    /// [`PseudonymRotationPolicy::validate`], and governance changes the
    /// field only through `ModifyPseudonymRotationPolicy` (ADR-031).
    #[serde(default)]
    pub pseudonym_rotation: Option<PseudonymRotationPolicy>,

    /// Which outlet changes an `outlet:register` holder commits directly
    /// and which execute only as a governance action (spec 05 §5.4,
    /// "Registration and its policy"; §5.12.3.5). Required, with no
    /// default: a default would choose for the creator which outlets
    /// bypass a vote.
    pub outlet_registration_policy: OutletRegistrationPolicy,

    /// The genesis node list (spec 05 §5.12.3.5 `node_list`, spec 09
    /// §9.6.3 "The list and its change"): `Some` only for a node-list
    /// context, whose running context publishes it as record 1, and `None`
    /// for every other context. [`NodeList`] keeps the URL rules of §9.6.3
    /// "The record", so creation refuses a list that breaks one. The
    /// governance-state field `node_list` starts from it.
    pub node_list: Option<NodeList>,

    /// The protocol extension URIs the context uses (spec 05 §5.12.3.5,
    /// spec 13 §13.7.1), fixed at genesis.
    pub extensions: Vec<String>,

    /// Seconds the streaming seal-phase pump may make no forward progress
    /// before it force-settles (spec 05 §5.4.5, §9.18.B). Default `45`.
    pub stream_seal_idle_secs: u32,

    /// Absolute wall-clock ceiling, in seconds, on a stream's seal phase
    /// (spec 05 §5.4.5, §9.18.B). Default `900`.
    pub stream_max_duration_secs: u32,

    /// How many epochs that Commits other than context-leaf Updates create
    /// a running context and its members keep (spec 05 §5.16.2 item 11).
    /// Required, at least 1, with no default.
    pub epoch_retention: NonZeroU32,

    /// The 32 random bytes the creator draws for the metadata routing ID
    /// (spec 05 §5.12.3, spec 09 §9.10.4.B), committed by `params_hash`.
    pub context_metadata_key: ContextMetadataKey,

    /// A successor context's root over its predecessor's members (spec 05
    /// §5.12.3, spec 09 §9.9.3 step 4); `None` for every other context.
    pub predecessor_root: Option<PredecessorRoot>,

    /// For a child context, each parent and its governance relationship
    /// (spec 05 §5.12.3.5, §5.13.4); empty for a root context.
    pub parents: Vec<GenesisParent>,
}

/// The members of a context's parameters that governance changes after
/// genesis.
///
/// §5.10 promotion sets `memory_scope` to `Full` and clears `ttl`, and an
/// executed `ModifyPseudonymRotationPolicy` replaces `pseudonym_rotation`
/// (ADR-031 amendment of 2026-10-12).
///
/// The genesis bytes `c` never change (spec 05 §5.12.3.5), so these values
/// travel beside `c`: a snapshot stores them and restore applies them, and an
/// invitation bundle carries them under its signature so a joiner holds the
/// values in effect when it was invited (spec 05 §5.12.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernedParams {
    /// The memory scope in effect.
    pub memory_scope: MemoryScope,
    /// The TTL in effect; `None` for a context created without one or
    /// promoted.
    pub ttl: Option<Duration>,
    /// The pseudonym rotation policy in effect.
    pub pseudonym_rotation: Option<PseudonymRotationPolicy>,
}

impl GovernedParams {
    /// The governed values of `params`.
    #[must_use]
    pub const fn of(params: &ContextParams) -> Self {
        Self {
            memory_scope: params.memory_scope,
            ttl: params.ttl,
            pseudonym_rotation: params.pseudonym_rotation,
        }
    }

    /// Writes these values into `params`.
    pub const fn apply_to(&self, params: &mut ContextParams) {
        params.memory_scope = self.memory_scope;
        params.ttl = self.ttl;
        params.pseudonym_rotation = self.pseudonym_rotation;
    }
}

/// The 32-byte `context_metadata_key` of a context's genesis parameters
/// (spec 05 §5.12.3, spec 09 §9.10.4.B).
///
/// It is secret material: its `Debug` form prints no byte, and its bytes
/// are zeroed on drop. Its JSON form is the lowercase hexadecimal of its
/// bytes (spec 05 §5.12.3.5 general rule 2).
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct ContextMetadataKey([u8; 32]);

impl ContextMetadataKey {
    /// A key drawn from the operating system's random source, as a creator
    /// draws one (spec 05 §5.12.3).
    #[must_use]
    pub fn random() -> Self {
        use rand::RngCore as _;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The key holding `bytes`, for a reader that decodes a stored key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for ContextMetadataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ContextMetadataKey(<redacted>)")
    }
}

impl Serialize for ContextMetadataKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for ContextMetadataKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = zeroize::Zeroizing::new(String::deserialize(deserializer)?);
        decode_hex_32(&text)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// One parent of a child context, in the form the `parents` member of
/// `c` gives it (spec 05 §5.12.3.5, §5.13.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisParent {
    /// The parent's governance relationship with the child.
    pub config: crate::context::nesting::ParentGovernanceConfig,
    /// The parent's context identifier.
    pub context_id: crate::context::nesting::ContextId,
}

/// Decodes 64 lowercase hexadecimal characters into 32 bytes (spec 05
/// §5.12.3.5 general rule 2); uppercase is refused, because `c` has one
/// form.
fn decode_hex_32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("expected 64 lowercase hexadecimal characters".to_owned());
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text, &mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// A successor context's 32-byte root over its predecessor's members
/// (spec 05 §5.12.3, spec 09 §9.9.3 step 4), whose JSON form is lowercase
/// hexadecimal (spec 05 §5.12.3.5 general rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredecessorRoot(pub [u8; 32]);

impl Serialize for PredecessorRoot {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for PredecessorRoot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        decode_hex_32(&text)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// §9.18.B default for [`ContextParams::stream_window_default`] (chunks).
#[must_use]
pub const fn default_stream_window_default() -> u32 {
    32
}

/// §9.18.B default for [`ContextParams::stream_credit_stall_secs`] (seconds).
#[must_use]
pub const fn default_stream_credit_stall_secs() -> u32 {
    30
}

/// §9.18.B default for [`ContextParams::stream_cancel_ack_secs`] (seconds).
#[must_use]
pub const fn default_stream_cancel_ack_secs() -> u32 {
    5
}

/// §9.18.B default for [`ContextParams::stream_ucan_recheck_secs`] (seconds).
#[must_use]
pub const fn default_stream_ucan_recheck_secs() -> u32 {
    10
}

/// §9.18.B default for
/// [`ContextParams::max_concurrent_inbound_streams_per_invoker`].
#[must_use]
pub const fn default_max_concurrent_inbound_streams_per_invoker() -> u32 {
    8
}

/// §9.18.B default for
/// [`ContextParams::max_concurrent_inbound_streams_per_origin_invoker`].
#[must_use]
pub const fn default_max_concurrent_inbound_streams_per_origin_invoker() -> u32 {
    16
}

/// §9.18.B default for
/// [`ContextParams::max_concurrent_inbound_streams_per_outlet`].
#[must_use]
pub const fn default_max_concurrent_inbound_streams_per_outlet() -> u32 {
    128
}

/// §9.18.B default for [`ContextParams::stream_seal_idle_secs`] (seconds).
#[must_use]
pub const fn default_stream_seal_idle_secs() -> u32 {
    45
}

/// §9.18.B default for [`ContextParams::stream_max_duration_secs`]
/// (seconds).
#[must_use]
pub const fn default_stream_max_duration_secs() -> u32 {
    900
}

/// The `epoch_retention` every standing pair's genesis `c` carries.
///
/// Spec 09 §9.18.6 and spec 05 §5.15.8: only the instantiating party builds
/// a pair's genesis, so the protocol fixes the value rather than letting one
/// peer set how many epoch secrets the other keeps.
pub const STANDING_PAIR_EPOCH_RETENTION: NonZeroU32 = NonZeroU32::MIN.saturating_add(7);

/// Spec 25 Vector 111's `c`, 2270 bytes, with one genesis outlet, for
/// tests in this crate and in crates that store or carry a `c`. Compiled
/// only under `test` or the `testing` feature.
#[cfg(any(test, feature = "testing"))]
pub const VECTOR_111_C: &str = concat!(
    r#"{"allow_automatic_access_revocation":false,"capability_requirements":[],"ceiling":["govern"#,
    r#"ance:propose","governance:vote","member:invite","member:remove","messages:read","messages:"#,
    r#"write","metadata:edit","outlet:call:*","outlet:query:*","role:assign"],"ceiling_policy":"I"#,
    r#"mmutable","consequence_rules":[],"context_metadata_key":"6163057314473af272271adf55d9ab3f7"#,
    r#"bc984bf470528282e7c1d200ea8eacf","counterparty_policy":"Redacted","economic_policy":null,""#,
    r#"epoch_retention":8,"extensions":[],"governance":{"SingleAdmin":{"admin_did":"scp:iqoocmyai"#,
    r#"5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"}},"max_chain_depth":null,"max_concurrent_inbo"#,
    r#"und_streams_per_invoker":8,"max_concurrent_inbound_streams_per_origin_invoker":16,"max_con"#,
    r#"current_inbound_streams_per_outlet":128,"max_nesting_depth":null,"memory_scope":"Full","me"#,
    r#"tadata_visibility":{"child_context_info":"PreJoin","context_age":"PreJoin","creator_identi"#,
    r#"ty":"PreJoin","description":"PreJoin","economic_policy":"PreJoin","member_count":"PreJoin""#,
    r#","name":"PreJoin","outlet_interface_count":"PreJoin"},"min_protocol_version":null,"mode":""#,
    r#"Encrypted","node_list":null,"outlet_registration_policy":{"rules":[]},"outlets":["9faa6b61"#,
    r#"742d6f75746c6574000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5"#,
    r#"daef9b98eacd3165fd9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75"#,
    r#"626b77357337327568726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f3"#,
    r#"7e95db0188f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c9"#,
    r#"88b8c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246"#,
    r#"b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae4"#,
    r#"6e36190d456fb0e4bd3bb550d50418c4012d6db1c44063b2a1163e0253627a3a5a40c2b0c9fbcc4ed9c4eb1aaf"#,
    r#"a84135034688892a8252f13c2d841beaa53508bcbc8d4e8ae0b99776d6767bc369ccd4002ce2231404"],"pare"#,
    r#"nts":[],"participation_requirements":[],"predecessor_root":null,"projection_policy":null,""#,
    r#"promotion_policy":"NoPromotion","pseudonym_rotation":null,"roles":[],"session_cap":null,"s"#,
    r#"tream_cancel_ack_secs":5,"stream_credit_stall_secs":30,"stream_max_duration_secs":900,"str"#,
    r#"eam_seal_idle_secs":45,"stream_ucan_recheck_secs":10,"stream_window_default":32,"template_"#,
    r#"id":null,"ttl":3600}"#,
);

#[cfg(any(test, feature = "testing"))]
impl ContextParams {
    /// The admin [`Self::for_test`] names: a canonical `scp:` identifier
    /// (spec 25 Vector 111's admin), so the params pass the §5.9.1
    /// identifier check a proposal's child params undergo.
    pub const TEST_ADMIN: &'static str = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq";

    /// The `epoch_retention` [`Self::for_test`] names, spec 25 Vector 111's.
    pub const TEST_EPOCH_RETENTION: NonZeroU32 = STANDING_PAIR_EPOCH_RETENTION;

    /// The `context_metadata_key` [`Self::for_test`] names: fixed bytes, so
    /// two fixtures compare equal. Production draws the key at creation.
    pub const TEST_METADATA_KEY: ContextMetadataKey = ContextMetadataKey::from_bytes([0x5c; 32]);

    /// [`Self::for_test_by`] for the creator [`Self::TEST_ADMIN`], for a
    /// fixture whose creator does not matter. Creation refuses these params
    /// from any other creator (spec 05 §5.13.3: "At creation, `admin_did` is
    /// the `creator_did`"). Compiled only under `test` or the `testing`
    /// feature.
    #[must_use]
    pub fn for_test() -> Self {
        Self::for_test_by(&DID::from(Self::TEST_ADMIN))
    }

    /// Params for a test fixture: an encrypted, ephemeral, single-admin
    /// context with an empty ceiling and every optional member absent, whose
    /// admin is `creator` (spec 05 §5.13.3: "At creation, `admin_did` is the
    /// `creator_did`"). Compiled only under `test` or the `testing` feature;
    /// production names every member, because `ContextParams` has no default
    /// (spec 05 §5.12.3.5).
    #[must_use]
    pub fn for_test_by(creator: &DID) -> Self {
        Self {
            mode: ContextMode::default(),
            ceiling: Vec::new(),
            ceiling_policy: CeilingPolicy::default(),
            promotion_policy: PromotionPolicy::NoPromotion,
            roles: Vec::new(),
            outlets: Vec::new(),
            ttl: None,
            memory_scope: MemoryScope::Ephemeral,
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: creator.clone(),
            },
            template_id: None,
            economic_policy: None,
            metadata_visibility: MetadataVisibilityPolicy::default(),
            projection_policy: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            counterparty_policy: CounterpartyPolicy::default(),
            participation_requirements: Vec::new(),
            capability_requirements: CapabilityRequirements::default(),
            min_protocol_version: None,
            consequence_rules: Vec::new(),
            allow_automatic_access_revocation: false,
            stream_window_default: default_stream_window_default(),
            stream_credit_stall_secs: default_stream_credit_stall_secs(),
            stream_cancel_ack_secs: default_stream_cancel_ack_secs(),
            stream_ucan_recheck_secs: default_stream_ucan_recheck_secs(),
            max_concurrent_inbound_streams_per_invoker:
                default_max_concurrent_inbound_streams_per_invoker(),
            max_concurrent_inbound_streams_per_origin_invoker:
                default_max_concurrent_inbound_streams_per_origin_invoker(),
            max_concurrent_inbound_streams_per_outlet:
                default_max_concurrent_inbound_streams_per_outlet(),
            pseudonym_rotation: None,
            outlet_registration_policy: OutletRegistrationPolicy::empty(),
            extensions: Vec::new(),
            stream_seal_idle_secs: default_stream_seal_idle_secs(),
            stream_max_duration_secs: default_stream_max_duration_secs(),
            epoch_retention: Self::TEST_EPOCH_RETENTION,
            context_metadata_key: Self::TEST_METADATA_KEY,
            predecessor_root: None,
            node_list: None,
            parents: Vec::new(),
        }
    }
}

/// Decodes a packed `u16` protocol version (e.g., `0x0100`) into its
/// `(major, minor)` components.
#[must_use]
pub const fn decode_protocol_version(packed: u16) -> (u8, u8) {
    ((packed >> 8) as u8, (packed & 0xFF) as u8)
}

/// Encodes a `(major, minor)` pair into the packed `u16` wire format
/// used by [`SCP_PROTOCOL_VERSION`](crate::envelope::SCP_PROTOCOL_VERSION).
#[must_use]
pub const fn encode_protocol_version(major: u8, minor: u8) -> u16 {
    ((major as u16) << 8) | (minor as u16)
}

impl ContextParams {
    /// Returns the effective minimum protocol version for this context.
    ///
    /// When `min_protocol_version` is `None`, returns `(1, 0)` — the SCP/1.0
    /// baseline per spec §13.4.
    #[must_use]
    pub const fn effective_min_protocol_version(&self) -> (u8, u8) {
        match self.min_protocol_version {
            Some(v) => v,
            None => (1, 0),
        }
    }

    /// Checks whether the given SDK protocol version satisfies this context's
    /// minimum protocol version requirement (spec §13.4).
    ///
    /// Returns `Ok(())` if the SDK version is >= the context's minimum, or
    /// [`ContextError::VersionIncompatible`](super::ContextError::VersionIncompatible)
    /// if the SDK version is too low.
    ///
    /// # Arguments
    ///
    /// * `sdk_version` — The SDK's protocol version as a packed `u16`
    ///   (e.g., [`SCP_PROTOCOL_VERSION`](crate::envelope::SCP_PROTOCOL_VERSION)).
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::VersionIncompatible`](super::ContextError::VersionIncompatible)
    /// when the SDK version does not meet the context's minimum requirement.
    pub const fn check_version_compatibility(
        &self,
        sdk_version: u16,
    ) -> Result<(), super::ContextError> {
        let (req_major, req_minor) = self.effective_min_protocol_version();
        let (sdk_major, sdk_minor) = decode_protocol_version(sdk_version);

        // Exact major match is intentional: different major versions have
        // incompatible wire formats per §13.1. This rejects both lower AND
        // higher majors. Minor version must be >=.
        if sdk_major != req_major || sdk_minor < req_minor {
            return Err(super::ContextError::VersionIncompatible {
                required_major: req_major,
                required_minor: req_minor,
                supported_major: sdk_major,
                supported_minor: sdk_minor,
            });
        }

        Ok(())
    }

    /// Return metadata filtered by the visibility policy (spec section 5.7).
    ///
    /// Structural fields are always included. Operational fields are included
    /// only when the corresponding [`FieldVisibility`] is
    /// [`FieldVisibility::PreJoin`]; otherwise the field is `None`.
    ///
    /// Fields that live on `ContextParams` (e.g., `economic_policy`) are
    /// filtered directly. Fields that are runtime state (member count, context
    /// age, creator identity, name, description, outlet interface count, child
    /// context info) must be supplied via [`RuntimeMetadata`].
    #[must_use]
    pub fn public_metadata(&self, runtime: &RuntimeMetadata) -> PublicMetadata {
        let vis = &self.metadata_visibility;

        PublicMetadata {
            // Structural fields — always visible.
            template_id: self.template_id,
            ceiling: self.ceiling.clone(),
            ceiling_policy: self.ceiling_policy,
            roles: self.roles.clone(),
            governance: PublicGovernanceModel::from(&self.governance),
            mode: self.mode,
            ttl: self.ttl,
            promotion_policy: self.promotion_policy,
            memory_scope: self.memory_scope,
            metadata_visibility: self.metadata_visibility.clone(),
            min_protocol_version: self.min_protocol_version,

            // Operational fields — filtered by visibility policy.
            member_count: filter_field(vis.member_count, runtime.member_count),
            context_age: filter_field(vis.context_age, runtime.context_age),
            creator_identity: filter_field(vis.creator_identity, runtime.creator_identity.clone()),
            name: filter_field(vis.name, runtime.name.clone()),
            description: filter_field(vis.description, runtime.description.clone()),
            economic_policy: filter_field(vis.economic_policy, self.economic_policy.clone()),
            outlet_interface_count: filter_field(
                vis.outlet_interface_count,
                runtime.outlet_interface_count,
            ),
            child_context_info: filter_field(
                vis.child_context_info,
                runtime.child_context_info.clone(),
            ),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreadable_literal
)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// The creator the template and governance fixtures name.
    fn creator() -> DID {
        DID::from("did:dht:z6MkTemplateCreator")
    }
    use crate::context::outlets::OutletSchema;

    #[test]
    fn context_mode_default_is_encrypted() {
        assert_eq!(ContextMode::default(), ContextMode::Encrypted);
    }

    #[test]
    fn ceiling_policy_default_is_immutable() {
        assert_eq!(CeilingPolicy::default(), CeilingPolicy::Immutable);
    }

    #[test]
    fn context_params_default_has_expected_values() {
        let params = ContextParams::for_test();
        assert_eq!(params.mode, ContextMode::Encrypted);
        assert_eq!(params.ceiling, [] as [Capability; 0]);
        assert_eq!(params.ceiling_policy, CeilingPolicy::Immutable);
        assert_eq!(params.promotion_policy, PromotionPolicy::NoPromotion);
        assert_eq!(params.roles, [] as [RoleDefinition; 0]);
        assert_eq!(params.outlets, [] as [OutletRegistrationHeader; 0]);
        assert!(params.ttl.is_none());
        assert_eq!(params.memory_scope, MemoryScope::Ephemeral);
        assert_eq!(
            params.governance,
            GovernanceModelConfig::SingleAdmin {
                admin_did: DID::from(ContextParams::TEST_ADMIN)
            }
        );
        assert!(params.template_id.is_none());
        assert!(params.economic_policy.is_none());
        assert_eq!(
            params.metadata_visibility,
            MetadataVisibilityPolicy::default()
        );
        assert!(params.projection_policy.is_none());
        assert_eq!(
            params.participation_requirements,
            [] as [RequireParticipation; 0]
        );
        assert!(params.capability_requirements.is_empty());
        // §9.18.B streaming defaults (SCP-OUT-034 AC1).
        assert_eq!(params.stream_window_default, 32);
        assert_eq!(params.stream_credit_stall_secs, 30);
        assert_eq!(params.stream_cancel_ack_secs, 5);
        assert_eq!(params.stream_ucan_recheck_secs, 10);
        assert_eq!(params.max_concurrent_inbound_streams_per_invoker, 8);
        assert_eq!(params.max_concurrent_inbound_streams_per_origin_invoker, 16);
        assert_eq!(params.max_concurrent_inbound_streams_per_outlet, 128);
    }

    #[test]
    fn context_params_construction_with_all_fields() {
        let params = ContextParams {
            mode: ContextMode::Broadcast,
            ceiling: vec![
                Capability::new("messages:read").expect("known capability stem"),
                Capability::new("messages:write").expect("known capability stem"),
            ],
            ceiling_policy: CeilingPolicy::Governed,
            promotion_policy: PromotionPolicy::Promotable,
            roles: vec![
                RoleDefinition {
                    name: "editor".to_owned(),
                    capabilities: HashSet::from([
                        Capability::MessagesRead,
                        Capability::MessagesWrite,
                    ]),
                },
                RoleDefinition {
                    name: "reader".to_owned(),
                    capabilities: HashSet::from([Capability::MessagesRead]),
                },
            ],
            outlets: vec![
                OutletRegistrationTerms {
                    outlet_id: "recipe-search".to_owned(),
                    kind: crate::context::outlets::OutletKind::Action,
                    reads_context: crate::context::outlets::ContextReadAreas::ALL,
                    declared_capabilities: Vec::new(),
                    name: "recipe-search".to_owned(),
                    description: "Search for recipes".to_owned(),
                    schema: OutletSchema {
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: serde_json::json!({"type": "object"}),
                        aggregate_schema: None,
                    },
                    implementation_hash: [0u8; 32],
                    test_vectors: vec![],
                    message_catalog: Vec::new(),
                    operator_did: "did:dht:z6MkTestOperator".into(),
                    cost: None,
                    registered_at: 0,
                }
                .header_for_test(),
            ],
            ttl: Some(Duration::from_hours(1)),
            memory_scope: MemoryScope::Full,
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: creator(),
            },
            template_id: Some(TemplateId::PublicBroadcast),
            economic_policy: None,
            metadata_visibility: MetadataVisibilityPolicy::default(),
            projection_policy: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            counterparty_policy: CounterpartyPolicy::default(),
            participation_requirements: Vec::new(),
            capability_requirements: CapabilityRequirements::default(),
            min_protocol_version: None,
            consequence_rules: Vec::new(),
            allow_automatic_access_revocation: false,
            stream_window_default: 32,
            stream_credit_stall_secs: 30,
            stream_cancel_ack_secs: 5,
            stream_ucan_recheck_secs: 10,
            max_concurrent_inbound_streams_per_invoker: 8,
            max_concurrent_inbound_streams_per_origin_invoker: 16,
            max_concurrent_inbound_streams_per_outlet: 128,
            pseudonym_rotation: Some(PseudonymRotationPolicy {
                interval_secs: Some(86_400),
                on_membership_change: true,
            }),
            outlet_registration_policy: OutletRegistrationPolicy::empty(),
            extensions: vec!["scp:extension/test".to_owned()],
            stream_seal_idle_secs: 45,
            stream_max_duration_secs: 900,
            epoch_retention: NonZeroU32::MIN,
            context_metadata_key: ContextMetadataKey::from_bytes([7; 32]),
            predecessor_root: Some(PredecessorRoot([9; 32])),
            node_list: None,
            parents: Vec::new(),
        };

        assert_eq!(params.mode, ContextMode::Broadcast);
        assert_eq!(params.ceiling.len(), 2);
        assert_eq!(params.ceiling[0].name(), "messages:read");
        assert_eq!(params.ceiling_policy, CeilingPolicy::Governed);
        assert_eq!(params.promotion_policy, PromotionPolicy::Promotable);
        assert_eq!(params.roles.len(), 2);
        assert_eq!(params.outlets.len(), 1);
        assert_eq!(params.ttl, Some(Duration::from_hours(1)));
        assert_eq!(params.memory_scope, MemoryScope::Full);
        assert_eq!(params.template_id, Some(TemplateId::PublicBroadcast));
        assert!(params.economic_policy.is_none());
        assert_eq!(params.epoch_retention.get(), 1);
        assert_eq!(params.predecessor_root, Some(PredecessorRoot([9; 32])));
    }

    #[test]
    fn pseudonym_rotation_policy_accepts_each_trigger_at_and_above_the_minimum() {
        for policy in [
            PseudonymRotationPolicy {
                interval_secs: None,
                on_membership_change: true,
            },
            PseudonymRotationPolicy {
                interval_secs: Some(PSEUDONYM_MIN_ROTATION_INTERVAL_SECS),
                on_membership_change: false,
            },
            PseudonymRotationPolicy {
                interval_secs: Some(86_400),
                on_membership_change: true,
            },
        ] {
            assert_eq!(policy.validate(), Ok(()), "{policy:?}");
        }
    }

    #[test]
    fn pseudonym_rotation_policy_rejects_no_trigger() {
        let policy = PseudonymRotationPolicy {
            interval_secs: None,
            on_membership_change: false,
        };
        assert_eq!(
            policy.validate(),
            Err(PseudonymRotationPolicyError::NoTrigger)
        );
    }

    #[test]
    fn pseudonym_rotation_policy_rejects_interval_below_the_minimum() {
        for interval_secs in [0, 1, PSEUDONYM_MIN_ROTATION_INTERVAL_SECS - 1] {
            for on_membership_change in [false, true] {
                let policy = PseudonymRotationPolicy {
                    interval_secs: Some(interval_secs),
                    on_membership_change,
                };
                assert_eq!(
                    policy.validate(),
                    Err(PseudonymRotationPolicyError::IntervalBelowMinimum {
                        interval_secs,
                        minimum_secs: 600,
                    }),
                );
            }
        }
    }

    #[test]
    fn context_params_without_pseudonym_rotation_key_deserializes_to_none() {
        let mut value = serde_json::to_value(ContextParams::for_test()).expect("serialize");
        let removed = value
            .as_object_mut()
            .expect("params serialize as an object")
            .remove("pseudonym_rotation");
        assert_eq!(removed, Some(serde_json::Value::Null));
        let params: ContextParams = serde_json::from_value(value).expect("deserialize");
        assert_eq!(params.pseudonym_rotation, None);
    }

    #[test]
    fn context_params_pseudonym_rotation_round_trips_through_msgpack() {
        let params = ContextParams {
            pseudonym_rotation: Some(PseudonymRotationPolicy {
                interval_secs: Some(3_600),
                on_membership_change: false,
            }),
            ..ContextParams::for_test()
        };
        let bytes = rmp_serde::to_vec_named(&params).expect("encode");
        let back: ContextParams = rmp_serde::from_slice(&bytes).expect("decode");
        assert_eq!(back.pseudonym_rotation, params.pseudonym_rotation);
    }

    #[test]
    fn capability_new_and_name() {
        let cap = Capability::new("messages:write").expect("known capability stem");
        assert_eq!(cap.name(), "messages:write");
    }

    #[test]
    fn role_definition_clone_eq() {
        let role = RoleDefinition {
            name: "editor".to_owned(),
            capabilities: HashSet::from([Capability::MessagesRead]),
        };
        let cloned = role.clone();
        assert_eq!(role, cloned);
    }

    #[test]
    fn outlet_registration_clone_eq() {
        let outlet = OutletRegistrationTerms {
            outlet_id: "search".to_owned(),
            kind: crate::context::outlets::OutletKind::Action,
            reads_context: crate::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "search".to_owned(),
            description: "Search outlet".to_owned(),
            schema: OutletSchema {
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: serde_json::json!({"type": "object"}),
                aggregate_schema: None,
            },
            implementation_hash: [0u8; 32],
            test_vectors: vec![],
            message_catalog: Vec::new(),
            operator_did: "did:dht:z6MkTestOperator".into(),
            cost: None,
            registered_at: 0,
        };
        let cloned = outlet.clone();
        assert_eq!(outlet, cloned);
    }

    #[test]
    fn context_mode_serialization_roundtrip() {
        let mode = ContextMode::Broadcast;
        let json = serde_json::to_string(&mode).ok();
        assert!(json.is_some());
        let deserialized: Result<ContextMode, _> =
            serde_json::from_str(json.as_deref().unwrap_or(""));
        assert_eq!(deserialized.ok(), Some(ContextMode::Broadcast));
    }

    #[test]
    fn template_id_variants_are_distinct() {
        let variants = [
            TemplateId::BilateralEphemeral,
            TemplateId::BilateralPersistent,
            TemplateId::Coordination,
            TemplateId::GroupDiscussion,
            TemplateId::PublicBroadcast,
            TemplateId::GatedBroadcast,
            TemplateId::PaidService,
            TemplateId::PaidBroadcast,
            TemplateId::HandleRegistry,
        ];
        for (i, a) in variants.iter().enumerate() {
            for (j, b) in variants.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b);
                }
            }
        }
    }

    #[test]
    fn template_id_handle_registry_deserializes_from_old_name() {
        // The HandleRegistry variant was originally serialized as
        // "scp:template/discovery-context". The serde alias ensures
        // existing stored data can still deserialize.
        let json = r#""scp:template/discovery-context""#;
        let deserialized: TemplateId = serde_json::from_str(json).unwrap();
        assert_eq!(deserialized, TemplateId::HandleRegistry);

        // Current canonical name also works.
        let json = r#""scp:template/handle-registry""#;
        let deserialized: TemplateId = serde_json::from_str(json).unwrap();
        assert_eq!(deserialized, TemplateId::HandleRegistry);

        // Serialization always uses the canonical name.
        let serialized = serde_json::to_string(&TemplateId::HandleRegistry).unwrap();
        assert_eq!(serialized, r#""scp:template/handle-registry""#);
    }

    #[test]
    fn memory_scope_variants_are_distinct() {
        assert_ne!(MemoryScope::Ephemeral, MemoryScope::Summary);
        assert_ne!(MemoryScope::Summary, MemoryScope::Full);
        assert_ne!(MemoryScope::Ephemeral, MemoryScope::Full);
    }

    #[test]
    fn context_params_serialization_roundtrip() {
        let params = ContextParams {
            mode: ContextMode::Encrypted,
            ceiling: vec![Capability::new("messages:read").expect("known capability stem")],
            ceiling_policy: CeilingPolicy::Immutable,
            promotion_policy: PromotionPolicy::NoPromotion,
            roles: vec![RoleDefinition {
                name: "reader".to_owned(),
                capabilities: HashSet::from([Capability::MessagesRead]),
            }],
            outlets: vec![],
            ttl: Some(Duration::from_mins(5)),
            memory_scope: MemoryScope::Summary,
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: creator(),
            },
            template_id: Some(TemplateId::BilateralEphemeral),
            economic_policy: None,
            metadata_visibility: MetadataVisibilityPolicy::default(),
            projection_policy: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            counterparty_policy: CounterpartyPolicy::default(),
            participation_requirements: Vec::new(),
            capability_requirements: CapabilityRequirements::default(),
            min_protocol_version: None,
            consequence_rules: Vec::new(),
            allow_automatic_access_revocation: false,
            ..ContextParams::for_test()
        };

        let json = serde_json::to_string(&params).ok();
        assert!(json.is_some());
        let deserialized: Result<ContextParams, _> =
            serde_json::from_str(json.as_deref().unwrap_or(""));
        assert_eq!(deserialized.ok(), Some(params));
    }

    #[test]
    fn context_params_with_economic_policy_serde_roundtrip() {
        use crate::economy::{
            Amount, Coefficient, CostSchedule, CurrencyCode, EconomicPolicy, PricingFormula,
            PricingMetric, PricingVariable,
        };

        let params = ContextParams {
            mode: ContextMode::Encrypted,
            ceiling: vec![Capability::new("messages:read").expect("known capability stem")],
            ceiling_policy: CeilingPolicy::Immutable,
            promotion_policy: PromotionPolicy::NoPromotion,
            roles: vec![],
            outlets: vec![],
            ttl: None,
            memory_scope: MemoryScope::Full,
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: creator(),
            },
            template_id: None,
            economic_policy: Some(EconomicPolicy {
                locked: false,
                cost_schedule: CostSchedule {
                    currency: CurrencyCode::from_code("USD").unwrap(),
                    per_message: Some(Amount(1)),
                    per_outlet_call: None,
                    per_join: Some(Amount(100)),
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: vec!["x402".to_owned()],
                pricing_formula: Some(PricingFormula {
                    base_cost: Amount(10),
                    variables: vec![PricingVariable::Linear {
                        metric: PricingMetric::MemberCount,
                        coefficient: Coefficient(500_000),
                    }],
                    cap: Some(Amount(1000)),
                    floor: None,
                }),
                payee: DID::from("did:dht:z6MkPayee"),
            }),
            metadata_visibility: MetadataVisibilityPolicy::default(),
            projection_policy: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            counterparty_policy: CounterpartyPolicy::default(),
            participation_requirements: Vec::new(),
            capability_requirements: CapabilityRequirements::default(),
            min_protocol_version: None,
            consequence_rules: Vec::new(),
            allow_automatic_access_revocation: false,
            ..ContextParams::for_test()
        };

        let json = serde_json::to_string(&params).unwrap();
        let deserialized: ContextParams = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, params);
        assert!(deserialized.economic_policy.is_some());
    }

    #[test]
    fn context_params_deserialize_without_economic_policy_field() {
        // Verify that JSON without economic_policy field still deserializes
        // (backwards compatibility via #[serde(default)]).
        let json = r#"{
            "mode": "Encrypted",
            "ceiling": [],
            "ceiling_policy": "Immutable",
            "promotion_policy": "NoPromotion",
            "roles": [],
            "outlets": [],
            "ttl": null,
            "memory_scope": "Ephemeral",
            "governance": {"SingleAdmin": {"admin_did": "did:dht:z6MkParamsJsonAdmin"}},
            "outlet_registration_policy": {"rules": []},
            "extensions": [],
            "stream_seal_idle_secs": 45,
            "stream_max_duration_secs": 900,
            "epoch_retention": 8,
            "context_metadata_key": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "predecessor_root": null,
            "parents": [],
            "template_id": null
        }"#;
        let params: ContextParams = serde_json::from_str(json).unwrap();
        assert!(params.economic_policy.is_none());
        // New fields should also get defaults via #[serde(default)].
        assert_eq!(
            params.metadata_visibility,
            MetadataVisibilityPolicy::default()
        );
        assert!(params.projection_policy.is_none());
        assert_eq!(
            params.participation_requirements,
            [] as [RequireParticipation; 0]
        );
        assert!(params.capability_requirements.is_empty());
    }

    /// Params JSON that omits a member no default fills is refused, naming
    /// it: the creator chooses `outlet_registration_policy` and
    /// `epoch_retention` and draws `context_metadata_key` (spec 05 §5.4,
    /// §5.12.3).
    #[test]
    fn context_params_json_without_a_creator_member_is_refused() {
        let full = serde_json::to_value(ContextParams::for_test()).unwrap();
        for member in [
            "outlet_registration_policy",
            "epoch_retention",
            "context_metadata_key",
        ] {
            let mut json = full.clone();
            json.as_object_mut().unwrap().remove(member);
            let refused = serde_json::from_value::<ContextParams>(json).unwrap_err();
            assert!(refused.to_string().contains(member), "{member}: {refused}");
        }
        let mut zero = full;
        zero["epoch_retention"] = serde_json::json!(0);
        assert!(serde_json::from_value::<ContextParams>(zero).is_err());
    }

    // -----------------------------------------------------------------------
    // FieldVisibility
    // -----------------------------------------------------------------------

    #[test]
    fn field_visibility_default_is_pre_join() {
        assert_eq!(FieldVisibility::default(), FieldVisibility::PreJoin);
    }

    #[test]
    fn field_visibility_serialization_roundtrip() {
        for vis in [FieldVisibility::PreJoin, FieldVisibility::MemberOnly] {
            let json = serde_json::to_string(&vis).unwrap();
            let deserialized: FieldVisibility = serde_json::from_str(&json).unwrap();
            assert_eq!(vis, deserialized);
        }
    }

    // -----------------------------------------------------------------------
    // MetadataVisibilityPolicy
    // -----------------------------------------------------------------------

    #[test]
    fn metadata_visibility_policy_default_all_pre_join() {
        let policy = MetadataVisibilityPolicy::default();
        assert_eq!(policy.member_count, FieldVisibility::PreJoin);
        assert_eq!(policy.context_age, FieldVisibility::PreJoin);
        assert_eq!(policy.creator_identity, FieldVisibility::PreJoin);
        assert_eq!(policy.name, FieldVisibility::PreJoin);
        assert_eq!(policy.description, FieldVisibility::PreJoin);
        assert_eq!(policy.economic_policy, FieldVisibility::PreJoin);
        assert_eq!(policy.outlet_interface_count, FieldVisibility::PreJoin);
        assert_eq!(policy.child_context_info, FieldVisibility::PreJoin);
    }

    #[test]
    fn metadata_visibility_policy_serialization_roundtrip() {
        let policy = MetadataVisibilityPolicy {
            member_count: FieldVisibility::MemberOnly,
            context_age: FieldVisibility::PreJoin,
            creator_identity: FieldVisibility::MemberOnly,
            name: FieldVisibility::PreJoin,
            description: FieldVisibility::PreJoin,
            economic_policy: FieldVisibility::MemberOnly,
            outlet_interface_count: FieldVisibility::PreJoin,
            child_context_info: FieldVisibility::MemberOnly,
        };
        let json = serde_json::to_string(&policy).unwrap();
        let deserialized: MetadataVisibilityPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, deserialized);
    }

    // -----------------------------------------------------------------------
    // ProjectionRule / ProjectionPolicy
    // -----------------------------------------------------------------------

    #[test]
    fn projection_rule_serialization_roundtrip() {
        for rule in [
            ProjectionRule::Public,
            ProjectionRule::Gated,
            ProjectionRule::AuthorChoice,
        ] {
            let json = serde_json::to_string(&rule).unwrap();
            let deserialized: ProjectionRule = serde_json::from_str(&json).unwrap();
            assert_eq!(rule, deserialized);
        }
    }

    #[test]
    fn projection_policy_serialization_roundtrip() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:z6MkAuthor1"),
                rule: ProjectionRule::Public,
            }],
        };
        let json = serde_json::to_string(&policy).unwrap();
        let deserialized: ProjectionPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, deserialized);
    }

    #[test]
    fn projection_override_equality() {
        let a = ProjectionOverride {
            did: DID::from("did:dht:z6MkA"),
            rule: ProjectionRule::Public,
        };
        let b = ProjectionOverride {
            did: DID::from("did:dht:z6MkA"),
            rule: ProjectionRule::Public,
        };
        let c = ProjectionOverride {
            did: DID::from("did:dht:z6MkB"),
            rule: ProjectionRule::Gated,
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // -----------------------------------------------------------------------
    // PublicMetadata / public_metadata()
    // -----------------------------------------------------------------------

    /// Helper: build a `RuntimeMetadata` with all fields populated.
    fn full_runtime() -> RuntimeMetadata {
        RuntimeMetadata {
            member_count: Some(42),
            context_age: Some(86400),
            creator_identity: Some(DID::from("did:dht:z6MkCreator")),
            name: Some("Test Context".to_owned()),
            description: Some("A test context".to_owned()),
            outlet_interface_count: Some(3),
            child_context_info: Some(vec!["child-1".to_owned(), "child-2".to_owned()]),
        }
    }

    #[test]
    fn public_metadata_default_policy_returns_all_fields() {
        // Default MetadataVisibilityPolicy has all fields PreJoin,
        // so public_metadata() should return everything.
        let params = ContextParams {
            ceiling: vec![Capability::new("messages:read").expect("known capability stem")],
            mode: ContextMode::Encrypted,
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // Structural fields always present.
        assert_eq!(meta.ceiling, params.ceiling);
        assert_eq!(meta.ceiling_policy, CeilingPolicy::Immutable);
        assert_eq!(meta.mode, ContextMode::Encrypted);
        assert_eq!(meta.promotion_policy, PromotionPolicy::NoPromotion);
        assert_eq!(meta.memory_scope, MemoryScope::Ephemeral);
        assert_eq!(meta.governance, PublicGovernanceModel::SingleAdmin);
        assert!(meta.template_id.is_none());
        assert!(meta.ttl.is_none());
        assert_eq!(meta.roles, [] as [RoleDefinition; 0]);
        assert_eq!(
            meta.metadata_visibility,
            MetadataVisibilityPolicy::default()
        );

        // Operational fields all visible (PreJoin default).
        assert_eq!(meta.member_count, Some(42));
        assert_eq!(meta.context_age, Some(86400));
        assert_eq!(
            meta.creator_identity,
            Some(DID::from("did:dht:z6MkCreator"))
        );
        assert_eq!(meta.name, Some("Test Context".to_owned()));
        assert_eq!(meta.description, Some("A test context".to_owned()));
        assert_eq!(meta.outlet_interface_count, Some(3));
        assert_eq!(
            meta.child_context_info,
            Some(vec!["child-1".to_owned(), "child-2".to_owned()])
        );
    }

    #[test]
    fn public_metadata_member_count_hidden_when_member_only() {
        let params = ContextParams {
            metadata_visibility: MetadataVisibilityPolicy {
                member_count: FieldVisibility::MemberOnly,
                ..MetadataVisibilityPolicy::default()
            },
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // member_count hidden.
        assert!(meta.member_count.is_none());

        // Other operational fields still visible.
        assert_eq!(meta.context_age, Some(86400));
        assert_eq!(
            meta.creator_identity,
            Some(DID::from("did:dht:z6MkCreator"))
        );
        assert_eq!(meta.name, Some("Test Context".to_owned()));
    }

    #[test]
    fn public_metadata_name_hidden_when_member_only() {
        let params = ContextParams {
            metadata_visibility: MetadataVisibilityPolicy {
                name: FieldVisibility::MemberOnly,
                ..MetadataVisibilityPolicy::default()
            },
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        assert!(meta.name.is_none());
        // Description still visible.
        assert_eq!(meta.description, Some("A test context".to_owned()));
    }

    #[test]
    fn public_metadata_structural_fields_always_present_regardless_of_policy() {
        // Even with all operational fields MemberOnly, structural fields persist.
        let params = ContextParams {
            ceiling: vec![
                Capability::new("messages:read").expect("known capability stem"),
                Capability::new("messages:write").expect("known capability stem"),
            ],
            ceiling_policy: CeilingPolicy::Governed,
            mode: ContextMode::Broadcast,
            ttl: Some(Duration::from_hours(2)),
            promotion_policy: PromotionPolicy::Promotable,
            memory_scope: MemoryScope::Full,
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: creator(),
            },
            template_id: Some(TemplateId::PublicBroadcast),
            roles: vec![RoleDefinition {
                name: "editor".to_owned(),
                capabilities: HashSet::from([Capability::MessagesRead, Capability::MessagesWrite]),
            }],
            metadata_visibility: MetadataVisibilityPolicy {
                member_count: FieldVisibility::MemberOnly,
                context_age: FieldVisibility::MemberOnly,
                creator_identity: FieldVisibility::MemberOnly,
                name: FieldVisibility::MemberOnly,
                description: FieldVisibility::MemberOnly,
                economic_policy: FieldVisibility::MemberOnly,
                outlet_interface_count: FieldVisibility::MemberOnly,
                child_context_info: FieldVisibility::MemberOnly,
            },
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // Structural fields present.
        assert_eq!(meta.ceiling.len(), 2);
        assert_eq!(meta.ceiling_policy, CeilingPolicy::Governed);
        assert_eq!(meta.mode, ContextMode::Broadcast);
        assert_eq!(meta.ttl, Some(Duration::from_hours(2)));
        assert_eq!(meta.promotion_policy, PromotionPolicy::Promotable);
        assert_eq!(meta.memory_scope, MemoryScope::Full);
        assert_eq!(meta.governance, PublicGovernanceModel::SingleAdmin);
        assert_eq!(meta.template_id, Some(TemplateId::PublicBroadcast));
        assert_eq!(meta.roles.len(), 1);
        assert_eq!(
            meta.metadata_visibility.member_count,
            FieldVisibility::MemberOnly
        );

        // All operational fields hidden.
        assert!(meta.member_count.is_none());
        assert!(meta.context_age.is_none());
        assert!(meta.creator_identity.is_none());
        assert!(meta.name.is_none());
        assert!(meta.description.is_none());
        assert!(meta.economic_policy.is_none());
        assert!(meta.outlet_interface_count.is_none());
        assert!(meta.child_context_info.is_none());
    }

    #[test]
    fn public_metadata_economic_policy_filtered_from_context_params() {
        // economic_policy is the one operational field that lives on ContextParams,
        // not on RuntimeMetadata.
        use crate::economy::{Amount, CostSchedule, CurrencyCode, EconomicPolicy};

        let policy = EconomicPolicy {
            locked: false,
            cost_schedule: CostSchedule {
                currency: CurrencyCode::from_code("USD").unwrap(),
                per_message: Some(Amount(1)),
                per_outlet_call: None,
                per_join: None,
                per_period: None,
                per_byte_stored: None,
            },
            payment_adapters: vec!["x402".to_owned()],
            pricing_formula: None,
            payee: DID::from("did:dht:z6MkPayee"),
        };

        // Visible when PreJoin.
        let params = ContextParams {
            economic_policy: Some(policy.clone()),
            metadata_visibility: MetadataVisibilityPolicy::default(),
            ..ContextParams::for_test()
        };
        let meta = params.public_metadata(&RuntimeMetadata::default());
        assert_eq!(meta.economic_policy, Some(policy.clone()));

        // Hidden when MemberOnly.
        let params_hidden = ContextParams {
            economic_policy: Some(policy),
            metadata_visibility: MetadataVisibilityPolicy {
                economic_policy: FieldVisibility::MemberOnly,
                ..MetadataVisibilityPolicy::default()
            },
            ..ContextParams::for_test()
        };
        let meta_hidden = params_hidden.public_metadata(&RuntimeMetadata::default());
        assert!(meta_hidden.economic_policy.is_none());
    }

    #[test]
    fn public_metadata_runtime_none_stays_none_even_when_pre_join() {
        // When runtime doesn't supply a value, field is None regardless of policy.
        let params = ContextParams::for_test();
        let runtime = RuntimeMetadata::default();
        let meta = params.public_metadata(&runtime);

        assert!(meta.member_count.is_none());
        assert!(meta.context_age.is_none());
        assert!(meta.creator_identity.is_none());
        assert!(meta.name.is_none());
        assert!(meta.description.is_none());
        assert!(meta.outlet_interface_count.is_none());
        assert!(meta.child_context_info.is_none());
    }

    #[test]
    fn public_metadata_selective_field_hiding() {
        // Hide member_count, context_age, and creator_identity (bilateral-ephemeral style).
        let params = ContextParams {
            metadata_visibility: MetadataVisibilityPolicy {
                member_count: FieldVisibility::MemberOnly,
                context_age: FieldVisibility::MemberOnly,
                creator_identity: FieldVisibility::MemberOnly,
                ..MetadataVisibilityPolicy::default()
            },
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // These three are hidden.
        assert!(meta.member_count.is_none());
        assert!(meta.context_age.is_none());
        assert!(meta.creator_identity.is_none());

        // Remaining operational fields still visible.
        assert_eq!(meta.name, Some("Test Context".to_owned()));
        assert_eq!(meta.description, Some("A test context".to_owned()));
        assert_eq!(meta.outlet_interface_count, Some(3));
        assert_eq!(
            meta.child_context_info,
            Some(vec!["child-1".to_owned(), "child-2".to_owned()])
        );
    }

    #[test]
    fn public_metadata_gated_broadcast_template_hides_member_count() {
        use crate::context::templates::template_params;
        let params = template_params(
            &TemplateId::GatedBroadcast,
            &creator(),
            ContextParams::TEST_EPOCH_RETENTION,
            ContextParams::TEST_METADATA_KEY,
        );
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // Gated-broadcast template: member_count MemberOnly, all others PreJoin.
        assert!(meta.member_count.is_none(), "member_count should be hidden");
        // Other operational fields remain visible.
        assert!(meta.name.is_some());
        assert!(meta.description.is_some());
        assert!(meta.context_age.is_some());
        assert!(meta.creator_identity.is_some());
    }

    #[test]
    fn public_metadata_bilateral_ephemeral_template_hides_private_fields() {
        use crate::context::templates::template_params;
        let params = template_params(
            &TemplateId::BilateralEphemeral,
            &creator(),
            ContextParams::TEST_EPOCH_RETENTION,
            ContextParams::TEST_METADATA_KEY,
        );
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        // Bilateral-ephemeral: member_count, context_age, creator_identity
        // (and description, economic_policy, outlet_interface_count, child_context_info)
        // are all MemberOnly. Only name is PreJoin.
        assert!(meta.member_count.is_none(), "member_count should be hidden");
        assert!(meta.context_age.is_none(), "context_age should be hidden");
        assert!(
            meta.creator_identity.is_none(),
            "creator_identity should be hidden"
        );
        assert!(
            meta.description.is_none(),
            "description should be hidden for bilateral-ephemeral"
        );
        // Name is PreJoin.
        assert!(meta.name.is_some(), "name should be visible");
        // Structural fields always present.
        assert_ne!(meta.ceiling, [] as [Capability; 0]);
    }

    #[test]
    fn public_metadata_serialization_roundtrip() {
        let params = ContextParams {
            ceiling: vec![Capability::new("messages:read").expect("known capability stem")],
            ..ContextParams::for_test()
        };
        let runtime = full_runtime();
        let meta = params.public_metadata(&runtime);

        let json = serde_json::to_string(&meta).unwrap();
        let deserialized: PublicMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(meta, deserialized);
    }

    // -----------------------------------------------------------------------
    // participation_requirements (SCP-BA-002, §7.3.2.1)
    // -----------------------------------------------------------------------

    #[test]
    fn participation_requirements_serde_roundtrip() {
        use crate::trust::{ParticipationFact, ParticipationThreshold, RequireParticipation};

        let params = ContextParams {
            participation_requirements: vec![
                RequireParticipation {
                    fact: ParticipationFact::OutletInvocationCount,
                    threshold: ParticipationThreshold::AtLeast(100),
                    max_age_secs: 86400,
                    min_contexts: 2,
                },
                RequireParticipation {
                    fact: ParticipationFact::ParticipationDuration,
                    threshold: ParticipationThreshold::GreaterThan(3600),
                    max_age_secs: 172800,
                    min_contexts: 1,
                },
            ],
            ..ContextParams::for_test()
        };

        let json = serde_json::to_string(&params).unwrap();
        let deserialized: ContextParams = serde_json::from_str(&json).unwrap();
        assert_eq!(params, deserialized);
        assert_eq!(deserialized.participation_requirements.len(), 2);
    }

    #[test]
    fn participation_requirements_backwards_compat() {
        // JSON without participation_requirements field deserializes to empty vec.
        let json = r#"{
            "mode": "Encrypted",
            "ceiling": [],
            "ceiling_policy": "Immutable",
            "promotion_policy": "NoPromotion",
            "roles": [],
            "outlets": [],
            "ttl": null,
            "memory_scope": "Ephemeral",
            "governance": {"SingleAdmin": {"admin_did": "did:dht:z6MkParamsJsonAdmin"}},
            "outlet_registration_policy": {"rules": []},
            "extensions": [],
            "stream_seal_idle_secs": 45,
            "stream_max_duration_secs": 900,
            "epoch_retention": 8,
            "context_metadata_key": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "predecessor_root": null,
            "parents": [],
            "template_id": null
        }"#;
        let params: ContextParams = serde_json::from_str(json).unwrap();
        assert_eq!(
            params.participation_requirements,
            [] as [RequireParticipation; 0]
        );
        assert!(params.capability_requirements.is_empty());
    }

    // -----------------------------------------------------------------------
    // capability_requirements (SCP-ACR-008, §7.3.4.4 / ADR-041 AC6)
    // -----------------------------------------------------------------------

    #[test]
    fn capability_requirements_serde_roundtrip() {
        use crate::trust::{CapabilityRequirement, RawCapabilityRequirement, VerificationLevel};

        let verifier = scp_did::did_dht_from_public_key(&[1u8; 32]);
        let requirement = |uri: &str, verification_level, trusted_verifiers| {
            CapabilityRequirement::try_from(RawCapabilityRequirement {
                capability: uri.parse().unwrap(),
                verification_level,
                trusted_verifiers,
                retry_cap: None,
            })
            .unwrap()
        };
        let params = ContextParams {
            capability_requirements: vec![
                requirement(
                    "scp:capability:schema-validation/v1",
                    VerificationLevel::SelfAttested,
                    Vec::new(),
                ),
                requirement(
                    "scp:capability:prompt-injection-resistance/v1",
                    VerificationLevel::ChallengeVerified,
                    vec![verifier],
                ),
            ]
            .try_into()
            .unwrap(),
            ..ContextParams::for_test()
        };

        let json = serde_json::to_string(&params).unwrap();
        let deserialized: ContextParams = serde_json::from_str(&json).unwrap();
        assert_eq!(params, deserialized);
        assert_eq!(deserialized.capability_requirements.len(), 2);
    }

    #[test]
    fn capability_requirements_backwards_compat() {
        // JSON without capability_requirements field deserializes to empty vec.
        let json = r#"{
            "mode": "Encrypted",
            "ceiling": [],
            "ceiling_policy": "Immutable",
            "promotion_policy": "NoPromotion",
            "roles": [],
            "outlets": [],
            "ttl": null,
            "memory_scope": "Ephemeral",
            "governance": {"SingleAdmin": {"admin_did": "did:dht:z6MkParamsJsonAdmin"}},
            "outlet_registration_policy": {"rules": []},
            "extensions": [],
            "stream_seal_idle_secs": 45,
            "stream_max_duration_secs": 900,
            "epoch_retention": 8,
            "context_metadata_key": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "predecessor_root": null,
            "parents": [],
            "template_id": null
        }"#;
        let params: ContextParams = serde_json::from_str(json).unwrap();
        assert!(params.capability_requirements.is_empty());
    }

    // -----------------------------------------------------------------------
    // Version negotiation (spec §13.4, issue #607)
    // -----------------------------------------------------------------------

    #[test]
    fn decode_protocol_version_scp_1_0() {
        let (major, minor) = decode_protocol_version(0x0100);
        assert_eq!(major, 1);
        assert_eq!(minor, 0);
    }

    #[test]
    fn decode_protocol_version_scp_1_2() {
        let (major, minor) = decode_protocol_version(0x0102);
        assert_eq!(major, 1);
        assert_eq!(minor, 2);
    }

    #[test]
    fn encode_protocol_version_roundtrip() {
        for major in [0u8, 1, 2, 255] {
            for minor in [0u8, 1, 127, 255] {
                let packed = encode_protocol_version(major, minor);
                let (m, n) = decode_protocol_version(packed);
                assert_eq!((m, n), (major, minor));
            }
        }
    }

    #[test]
    fn context_params_default_min_protocol_version_is_none() {
        let params = ContextParams::for_test();
        assert!(params.min_protocol_version.is_none());
    }

    #[test]
    fn effective_min_protocol_version_defaults_to_1_0() {
        let params = ContextParams::for_test();
        assert_eq!(params.effective_min_protocol_version(), (1, 0));
    }

    #[test]
    fn effective_min_protocol_version_returns_set_value() {
        let params = ContextParams {
            min_protocol_version: Some((1, 2)),
            ..ContextParams::for_test()
        };
        assert_eq!(params.effective_min_protocol_version(), (1, 2));
    }

    #[test]
    fn check_version_compatibility_passes_for_matching_version() {
        let params = ContextParams {
            min_protocol_version: Some((1, 0)),
            ..ContextParams::for_test()
        };
        assert!(params.check_version_compatibility(0x0100).is_ok());
    }

    #[test]
    fn check_version_compatibility_passes_for_higher_minor_version() {
        let params = ContextParams {
            min_protocol_version: Some((1, 0)),
            ..ContextParams::for_test()
        };
        // SDK version 1.2 meets context requirement of 1.0.
        assert!(params.check_version_compatibility(0x0102).is_ok());
    }

    #[test]
    fn check_version_compatibility_fails_for_lower_minor_version() {
        let params = ContextParams {
            min_protocol_version: Some((1, 2)),
            ..ContextParams::for_test()
        };
        // SDK version 1.0 does not meet context requirement of 1.2.
        let result = params.check_version_compatibility(0x0100);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("1.2"),
            "error should mention required 1.2: {msg}"
        );
        assert!(
            msg.contains("1.0"),
            "error should mention supported 1.0: {msg}"
        );
    }

    #[test]
    fn check_version_compatibility_fails_for_different_major_version() {
        let params = ContextParams {
            min_protocol_version: Some((2, 0)),
            ..ContextParams::for_test()
        };
        // SDK version 1.0 does not meet context requirement of 2.0.
        let result = params.check_version_compatibility(0x0100);
        assert!(result.is_err());
    }

    #[test]
    fn check_version_compatibility_none_defaults_to_1_0_and_passes() {
        let params = ContextParams::for_test();
        // SDK version 1.0 (0x0100) meets default requirement of 1.0.
        assert!(params.check_version_compatibility(0x0100).is_ok());
    }

    #[test]
    fn min_protocol_version_serialization_roundtrip() {
        let params = ContextParams {
            min_protocol_version: Some((1, 3)),
            ..ContextParams::for_test()
        };
        let json = serde_json::to_string(&params).unwrap();
        let deserialized: ContextParams = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.min_protocol_version, Some((1, 3)));
    }

    #[test]
    fn min_protocol_version_backwards_compat_deserialization() {
        // JSON without min_protocol_version field deserializes to None.
        let json = r#"{
            "mode": "Encrypted",
            "ceiling": [],
            "ceiling_policy": "Immutable",
            "promotion_policy": "NoPromotion",
            "roles": [],
            "outlets": [],
            "ttl": null,
            "memory_scope": "Ephemeral",
            "governance": {"SingleAdmin": {"admin_did": "did:dht:z6MkParamsJsonAdmin"}},
            "outlet_registration_policy": {"rules": []},
            "extensions": [],
            "stream_seal_idle_secs": 45,
            "stream_max_duration_secs": 900,
            "epoch_retention": 8,
            "context_metadata_key": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "predecessor_root": null,
            "parents": [],
            "template_id": null
        }"#;
        let params: ContextParams = serde_json::from_str(json).unwrap();
        assert!(params.min_protocol_version.is_none());
    }

    #[test]
    fn public_metadata_includes_min_protocol_version() {
        let params = ContextParams {
            min_protocol_version: Some((1, 2)),
            ..ContextParams::for_test()
        };
        let meta = params.public_metadata(&RuntimeMetadata::default());
        assert_eq!(meta.min_protocol_version, Some((1, 2)));
    }

    #[test]
    fn public_metadata_min_protocol_version_none_when_unset() {
        let params = ContextParams::for_test();
        let meta = params.public_metadata(&RuntimeMetadata::default());
        assert!(meta.min_protocol_version.is_none());
    }
}
