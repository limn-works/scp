//! Context lifecycle types for SCP.
//!
//! Pure protocol types: `ContextState`, `ContextError`, `context_id_bytes`, and
//! submodule declarations for moved modules. Async types (`ContextHandle`,
//! builder, manager, providers, ttl, etc.) remain in scp-runtime.

pub mod broadcast;
pub mod broadcast_content;
pub mod builder;
pub mod close;
pub mod export;
pub mod genesis;
pub mod governance;
pub mod group_context_extension;
pub mod invitation;
pub mod invitation_bundle;
pub mod key_positions;
pub mod leaf_owner;
pub mod membership;
pub mod memory_scope;
pub mod metadata;
pub mod nesting;
pub mod node_address;
pub mod outlets;
pub mod params;
pub mod policy;
pub mod promotion;
pub mod pseudonym;
pub mod refusal_reason;
pub mod roles;
pub mod running_extension;
pub mod state_machine;
pub mod state_wrap;
pub mod submission;
pub mod templates;
pub mod tree_key;
// Running-context codecs (05-contexts.md §5.16.5, §5.16.7).
pub mod acceptance;
pub mod address_record;
pub mod answer;
pub mod baseline;
pub mod chain;
pub mod context_record;
pub mod evidence;
pub mod first_seen;
pub mod founding_region;
pub mod head_route;
pub mod host_assignment;
pub mod inclusion_path;
pub mod join_bundle;
pub mod join_key;
pub mod misconduct;
pub mod reattestation;
pub mod record_carrier;
#[cfg(test)]
pub mod test_fixtures;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// `scp-event-log` bounds each list of a `KeyPositionRecorded` payload by its
// own copy of `MAX_RETAINED_SUFFIXES` (`09-security-model.md` §9.18.17),
// because it does not depend on `scp-kel`. This crate depends on both, so
// the build fails when the two copies differ.
const _: () = assert!(
    scp_event_log::payload::MAX_KEY_POSITION_PAIRS
        == scp_kel::constants::MAX_RETAINED_SUFFIXES as usize
);

// Re-exports for backward compatibility — downstream code uses `crate::context::X`.
pub use acceptance::{
    Acceptance, AcceptanceError, AcceptedRecord, AnchoredAcceptanceInput, LastAcceptedHead,
    LiveAcceptanceInput, OperatorStates, SignerAssignments, accept_live, accept_record,
};
pub use address_record::{
    ADDRESS_TAG, AcceptedAddressRecord, AddressAcceptanceInput, AddressField, AddressNodesError,
    AddressRecord, AddressRecordConfig, AddressRecordError, AddressSelectionInput,
    ReceivedAddressRecord, accept_address_record, address_record_nodes, select_address_record,
};
pub use answer::{
    AnswerError, AnswerField, RECEIPT_TAG, REFUSAL_TAG, Receipt, ReceiptFields, ReceivedReceipt,
    ReceivedRefusal, Refusal, RefusalDetail, RefusalFields,
};
pub use baseline::{
    BASELINE_FIELD_COUNT, BASELINE_HASH_FORM_HEAD_LEN, BASELINE_TAG, BaselineBody,
    BaselineBodyConfig, BaselineError, BaselineField, BaselineFields, BaselineFrame,
    BaselineHashForm, HashFormRecord, ReceivedBaselineFrame, baseline_digest,
};
pub use broadcast::{
    AuthorState, BroadcastAdmission, BroadcastContext, BroadcastContextSnapshot, KeyRequestDecision,
};
pub use broadcast_content::{BroadcastContent, BroadcastContentError};
pub use chain::{
    ChainEntry, ChainEntryFields, ChainError, ChainField, ChainItem, CountedRecordSig,
    ENTRY0_PREVIOUS, HostKeyStanding, RECORD_SIG_LEN, ReceivedChainEntry, ReceivedRecordSig,
    RecordSig, RecordSigError, RecordSigRequest, RecordSigRequestConfig, RecordSigRequestError,
    SignedRecord, SignerRule, SigningAssignment, StaleCause, item_hash,
};
pub use context_record::{
    ContextRecord, ContextRecordError, ContextRecordField, MOVE_RECORD_TAG, PHASE_HEADER_LEN,
    PhaseBody, PhasePayload, RecordType, SAGA_PHASE_TAG, SagaPhase, move_record_digest,
};
pub use export::{EXPORT_SCOPE_TAG_FULL, EXPORT_SCOPE_TAG_PUBLIC};
pub use founding_region::{FoundingRegionError, FoundingRegionInput, founding_region_fields};
pub use governance::child_params::{
    CHILD_MATCH_TAG, ChildOperator, ChildParams, ChildParamsConfig, ChildParamsError,
    ChildParamsField,
};
pub use governance::{
    AccessScope, CheckpointAttestationStatus, ConflictResolution, CosignedCheckpoint,
    GovernanceAction, GovernanceContext, GovernanceEngine, GovernanceError, GovernanceEvent,
    GovernanceModelConfig, GovernancePolicyError, GovernanceProposal, GovernanceReconfigAction,
    KeyResolver, ProposalId, ProposalStatus, ProposeIntent, RejectionReason, SignedVote,
    VoteIntent, VoteRule, VoteType, actions_conflict, compute_proposal_id, signed_vote,
    verify_proposal_votes, verify_vote, vote_signing_digest,
};
#[cfg(any(test, feature = "testing"))]
pub use governance::{GovernanceEngineRawKey, sign_vote};
pub use group_context_extension::{
    ActorContextExtension, CREATION_TIMESTAMP_FUTURE_BOUND_SECS, GroupContextRefusal,
    LoadedContextState, MAX_CREATION_TIMESTAMP_SECS, MAX_TTL_SECS, SCP_CONTEXT_EXTENSION_TYPE_ID,
    ScpContextBindingError, ScpContextGenesis, StateOrigin, verify_state,
};
pub use host_assignment::{
    AnchoredAssignment, AssignmentInForce, AssignmentKeyField, AssignmentList, AssignmentListError,
    AssignmentListField, ChainRecordAt, CompressedPoint, CurrentAssignment, HOST_ASSIGN_TAG,
    HOST_ASSIGNMENT_LEN, HostAssignment, HostAssignmentError, InForceError, NoCurrentAssignment,
    NotACompressedPoint, VerifiedAssignment, VoidCause, assignments_in_force_at,
    current_assignment, void_cause,
};
pub use inclusion_path::InclusionPath;
pub use invitation_bundle::{
    ActorInvitationBundle, InvitationBundleError, InvitationKeyMaterial, JoinResponse,
};
pub use join_bundle::{
    AddEntry, CheckpointLeaf, FoundingConfirmations, InvitationBundle, InvitationBundleConfig,
    JoinBundleError, MAX_INVITATION_BUNDLE_BYTES,
};
pub use membership::{MemberInfo, MembershipState};
pub use metadata::{
    ActorMetadataSnapshot, ActorStructuralMetadata, Ed25519Signature, MetadataRecord,
    MetadataSnapshot, OperationalMetadata, StructuralMetadata, StructuralMetadataError,
    StructuralSources,
};
pub use nesting::{
    ChildCreationProposal, compute_ceiling_intersection, validate_child_ttl, validate_nesting_depth,
};
pub use node_address::{NODE_BRIDGE_LEN, NodeAddress, NodeAddressError, NodeBridge};
pub use params::{
    CONTEXT_PARAMS_MEMBERS, Capability, CeilingPolicy, ContextMode, ContextParams,
    ContextParamsWireError, FieldVisibility, GenesisParams, GovernedParams,
    MAX_CONTEXT_PARAMS_BYTES, MAX_CONTEXT_PARAMS_DEPTH, MemoryScope, MetadataVisibilityPolicy,
    OutletRegistrationTerms, PSEUDONYM_MIN_ROTATION_INTERVAL_SECS, PredecessorRoot,
    ProjectionOverride, ProjectionPolicy, ProjectionRule, PromotionPolicy, PseudonymRotationPolicy,
    PseudonymRotationPolicyError, PublicGovernanceModel, PublicMetadata, RoleDefinition,
    RuntimeMetadata, TemplateId, decode_protocol_version, encode_protocol_version,
};
pub use reattestation::{
    CountedReattestation, CoveredEntries, HEAD_REATTEST_TAG, HeadReattestation, ReattestCheck,
    ReattestError, ReattestSig, ReattestTarget, SignRefusal, SignableInput, head_reattest_digest,
    reattestation_signable,
};
pub use refusal_reason::{RefusalReason, UnknownRefusalReason};
pub use roles::{
    CapabilityCeiling, ContextRoleState, RoleAssignment, RoleError, UcanAttestation, UcanToken,
    assign_role, builtin_admin, builtin_author, builtin_member, builtin_moderator,
    builtin_observer, builtin_roles, check_ceiling, validate_role_definition,
};
pub use running_extension::{
    CommitAuthor, ContextLeafCommit, ContextLeafCommitKind, ContextLeafKey, ContextLeafReplacement,
    MAX_EXTENSION_EPOCH, RecordAfterUpdate, RunningField, RunningFieldError, RunningFields,
    RunningFieldsDerivationError, ScpContextExtension, check_running_fields,
    expected_running_fields,
};
pub use state_machine::transition;
pub use submission::{
    AadForm, AdKind, CheckInput, CheckedContextCommit, CheckedKind, CheckedSubmission, CommitClass,
    CommitSide, ContextCommitItem, ContextLeafCommitAad, FirstSeen, GOVERNANCE_LEAF_BLOCK_LEN,
    HeaderField, HeldGenesis, ItemBuf, ItemBytes, ItemKind, ItemTooLong, MAX_ITEM_BYTES,
    MEMBER_COMMIT_AAD_LEN, MemberCommitAad, MessageAad, MlsContentType, MlsFraming, MlsHeaderError,
    MlsMessageHeader, MlsSender, ReceiptSubject, ReseatRequest, SUBMISSION_VERSION, SUBMIT_AD_LEN,
    SUBMIT_AD_TAG, SUBSCRIBER_SUBMIT_TAG, SenderRole, SideError, SideField, Submission,
    SubmissionError, SubmissionField, SubmissionKind, SubmitAd, SubmitAdFields, SubscriberEnvelope,
    SubscriberEnvelopeFields, SubscriberSignatureError, UnsignedSubscriberEnvelope, submission_len,
};
pub use templates::{TemplateError, template_params, validate_against_template};

/// Hashes an arbitrary label to a deterministic 32-byte array using SHA-256.
///
/// This is the **raw routing / synthetic-label primitive ONLY**. It is the
/// correct outlet for hashing non-context labels — broadcast routing ids and
/// synthetic pseudo-contexts (e.g. the `"identity-private-state"` recovery
/// label) that are never a real canonical context id. SHA-256 gives a fixed
/// output size, uniform distribution, and no input-length leakage.
///
/// # CRITICAL: do NOT use this to key a real context.
/// Per ADR-056 a context's canonical identity IS its 32-byte digest, and the
/// id string is `hex(digest)`. Passing a real 64-hex context id here
/// **double-hashes** it (`SHA-256(hex(digest))`), producing a key that diverges
/// from the digest the MLS group, sender keys, and event log all address — a
/// silent fail-open. To resolve a context id to keying bytes, always route
/// through the canonical chokepoint resolver `context_id_to_bytes` (in
/// `scp-runtime`), which DECODES a real 64-hex id to its digest and falls back
/// to this primitive only for genuine non-context labels.
#[must_use]
pub fn context_id_bytes(context_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(context_id.as_bytes());
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    bytes
}

/// Domain separator for context-based routing IDs.
///
/// Routing IDs are the values relays use to route messages to subscribers.
/// Using a domain separator prevents collisions with raw context ID hashes
/// (used internally for MLS groups, sender keys, event logs) and with
/// DID-based routing IDs (`"scp:did:"` prefix — see `scp-identity`).
const CONTEXT_ROUTING_DOMAIN_SEPARATOR: &[u8] = b"scp:context-routing:";

/// Derives a 32-byte routing ID from a context ID string using
/// domain-separated SHA-256.
///
/// The routing ID is `SHA-256("scp:context-routing:" || context_id)`.
/// This is distinct from [`context_id_bytes`] (raw `SHA-256(context_id)`),
/// which is the raw routing / synthetic-label primitive — NOT the crypto
/// keying path for a real context. Per ADR-056, real-context crypto keying
/// (MLS groups, sender keys, event logs) routes through the canonical
/// chokepoint resolver `context_id_to_bytes`, which decodes a 64-hex id to its
/// digest. The domain separator prevents routing-level collisions with other
/// hash domains.
///
/// Both the send path (`ContextManager::send_message`) and the subscribe
/// path (`context_subscribe`) MUST use this function so that the relay
/// routes messages to the correct subscribers.
#[must_use]
pub fn context_routing_id(context_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CONTEXT_ROUTING_DOMAIN_SEPARATOR);
    hasher.update(context_id.as_bytes());
    let result = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    bytes
}

/// Derives a 32-byte routing ID for broadcast contexts using plain SHA-256.
///
/// Broadcast contexts use `SHA-256(context_id)` without the
/// `"scp:context-routing:"` domain separator, per spec §5.14. This matches
/// [`context_id_bytes`] by design — broadcast routing IDs are the raw hash
/// of the context ID string, distinct from the domain-separated
/// [`context_routing_id`] used by encrypted contexts.
#[must_use]
pub fn broadcast_routing_id(context_id: &str) -> [u8; 32] {
    context_id_bytes(context_id)
}

// ---------------------------------------------------------------------------
// ContextState
// ---------------------------------------------------------------------------

/// The seven lifecycle states of an SCP context.
///
/// Valid transitions:
/// - `Creating -> Active` -- MLS group formed, initial parameters committed.
/// - `Active -> Closing` -- Close initiated by admin or governance.
/// - `Active -> Expired` -- TTL elapsed (automatic, no governance override).
/// - `Active -> MigratingOut` -- Migration approved, grace period active (§5.11A).
/// - `Closing -> Closed` -- All members processed final events, keys destroyed.
/// - `MigratingOut -> Tombstoned` -- Grace period expired, context permanently
///   points to destination (§5.11A.5).
/// - `MigratingOut -> Active` -- Migration cancelled before grace period ends.
///
/// `Closed`, `Expired`, and `Tombstoned` are terminal states -- no further
/// transitions are permitted. See ADR-008 and spec §5.11A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextState {
    /// Context is being created. MLS group formation and parameter validation
    /// are in progress. If any step fails, the context is dropped without
    /// reaching `Active`.
    Creating,
    /// Context is fully operational. Messages, outlet invocations, and membership
    /// changes are permitted according to the context's roles and capabilities.
    Active,
    /// Context closure has been initiated. Members have a window to process
    /// final events and verify summaries before keys are destroyed.
    Closing,
    /// Context is permanently closed. All key material has been destroyed.
    /// Content is unreadable for ephemeral and summary memory scopes.
    Closed,
    /// Context has expired due to TTL elapsing. This is a terminal state
    /// distinct from `Closed` -- TTL expiry skips the cooperative closing
    /// window. See spec section 5.10.
    Expired,
    /// Context migration has been approved and the source context is in a
    /// read-only grace period (§5.11A.4). No new messages, outlet invocations,
    /// or governance actions (except migration cancellation) are accepted.
    /// Members can still read existing content.
    MigratingOut,
    /// Context has been permanently tombstoned after migration (§5.11A.5).
    /// Carries a pointer to the destination context. Terminal state.
    Tombstoned,
    /// The context's actor exhausted its respawn budget (ADR-049 §10): it
    /// crashed more than the permitted number of times inside the sliding
    /// crash window, so the supervisor stopped respawning it to avoid an
    /// infinite crash-respawn loop. The context is dormant — no actor is
    /// serving it — and operator intervention (clearing the poison and
    /// triggering a fresh respawn, or a process restart that re-runs the
    /// restore-all-contexts path) is required to recover. Reachable from
    /// `Active`; recovers to `Active` only via the operator-driven respawn.
    Poisoned,
}

impl std::fmt::Display for ContextState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Creating => write!(f, "Creating"),
            Self::Active => write!(f, "Active"),
            Self::Closing => write!(f, "Closing"),
            Self::Closed => write!(f, "Closed"),
            Self::Expired => write!(f, "Expired"),
            Self::MigratingOut => write!(f, "MigratingOut"),
            Self::Tombstoned => write!(f, "Tombstoned"),
            Self::Poisoned => write!(f, "Poisoned"),
        }
    }
}

impl ContextState {
    /// Returns `true` for the PERMANENT-terminal states — the states from which
    /// no further transition is ever permitted and the context id is finished
    /// for good: `Expired`, `Closed`, and `Tombstoned` (see the state-machine
    /// doc above; ADR-008 / spec §5.11A).
    ///
    /// This is the closed-by-construction predicate for "a durable snapshot in
    /// this state must never be resurrected" — used by the actor's TTL-expiry
    /// despawn gate ([`crate::context`] consumers in `scp-runtime`) and the B8
    /// create-time terminal-snapshot precheck. The `match` is EXHAUSTIVE so
    /// adding a future `ContextState` variant is a compile error here until its
    /// terminality is decided, rather than silently falling outside an ad-hoc
    /// `matches!(…)` set.
    ///
    /// Deliberately EXCLUDES the transient/recoverable states:
    /// - `Closing` / `MigratingOut` — in-progress transitions that still resolve
    ///   to a terminal state (or back to `Active`); callers that must also treat
    ///   those as "not live" keep their own `Closing`-inclusive checks.
    /// - `Poisoned` — dormant but RECOVERABLE via operator-driven respawn
    ///   (ADR-049 §10); it is not a permanent tombstone.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        match self {
            Self::Expired | Self::Closed | Self::Tombstoned => true,
            Self::Creating | Self::Active | Self::Closing | Self::MigratingOut | Self::Poisoned => {
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ContextError
// ---------------------------------------------------------------------------

/// What a context create declared in place of a non-empty capability ceiling
/// ([`ContextError::CeilingRequired`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingDeclaration {
    /// The parameters carried no `ceiling` key.
    Absent,
    /// The `ceiling` key held `null` (`None` in Python).
    Null,
    /// The `ceiling` key held an empty list.
    Empty,
}

impl std::fmt::Display for CeilingDeclaration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Absent => "no `ceiling` was declared",
            Self::Null => "`ceiling` is null or None",
            Self::Empty => "`ceiling` is an empty list",
        })
    }
}

/// Errors produced by context lifecycle operations.
///
/// Error codes follow the `SCP-CTX-` prefix (range 2000-2999) as defined in
/// `.docs/standards/sdk-common.md`.
#[derive(Debug, thiserror::Error)]
pub enum ContextError {
    /// A state transition was requested that is not permitted by the context
    /// lifecycle state machine. See [`state_machine::transition`] for valid
    /// transitions.
    #[error("invalid context state transition from {from} to {to}")]
    InvalidTransition {
        /// The current state of the context.
        from: ContextState,
        /// The requested target state.
        to: ContextState,
    },

    /// An attempt was made to modify an immutable capability ceiling.
    ///
    /// This error is returned when [`CeilingPolicy::Immutable`] is set and
    /// a ceiling modification is attempted.
    #[error("capability ceiling is immutable and cannot be modified")]
    CeilingImmutable,

    /// A context create, or a proposal to migrate to a new context, declared
    /// no capability ceiling, a null one, or an empty one
    /// (`.docs/standards/construction.md` M2: the `Explicit` ceiling is
    /// required and non-empty).
    ///
    /// An undeclared ceiling leaves the context's security boundary to a
    /// default nobody chose, and an empty ceiling describes a context no
    /// member can use, so neither is created. Three kinds of site raise this
    /// variant. The runtime's context-creation step raises
    /// [`CeilingDeclaration::Empty`] (wrapped in
    /// [`builder::ContextCreationError::StateTransition`]) for every create
    /// whose [`ContextParams`] ceiling is empty, before any state for the new
    /// context exists; every create path reaches that step:
    /// `Supervisor::create`, `Supervisor::create_context`, the
    /// `CreateContext` lifecycle command, the standing-pair recreate, and the
    /// governance migration. The runtime's governance proposal step raises
    /// [`CeilingDeclaration::Empty`], unwrapped, for a
    /// `ProposeContextMigration` whose destination ceiling is empty; it runs
    /// on the existing `Active` source context, after every check that
    /// refuses the proposer: the `governance:propose` capability check (on the
    /// checked path only; the unchecked path skips it), the presence-only
    /// check, the proposer-eligibility gate (pending removal, participation
    /// threshold, earned-capacity limit), the governance-freeze gate, and the
    /// governance engine's proposer check (`GovernanceEngine::check_proposer`).
    /// It runs before the engine's `propose` call records the proposal, so no
    /// proposal is recorded and none reaches a vote or execution. The NAPI and `PyO3` context-parameter
    /// parsers raise all three declarations before they call the runtime,
    /// because their parameters can omit the ceiling or set it to null. Each
    /// bridge's error translator maps [`CeilingDeclaration::Absent`] and
    /// [`CeilingDeclaration::Null`] to
    /// `SCP-VALID-7004` (missing required field) and
    /// [`CeilingDeclaration::Empty`] to `SCP-VALID-7005` (invalid field
    /// value).
    #[error("context creation requires a non-empty capability ceiling: {0}")]
    CeilingRequired(CeilingDeclaration),

    /// Context creation was given genesis outlets. A genesis outlet's
    /// header carries hashes and no body, so no member could seed its
    /// registry from it, and the founding region would record outlets no
    /// member can invoke. Creation refuses a non-empty
    /// `ContextParams.outlets` until a body that verifies against each
    /// header seeds the registry; a joiner still parses any valid list.
    // Stub — see SCP-342: creation accepts genesis headers once each seeds
    // the registry from a verified body.
    #[error(
        "context creation takes no genesis outlets ({count} given): create the context with \
         none and register each outlet after creation"
    )]
    GenesisOutletsUnsupported {
        /// How many genesis outlets the params listed.
        count: usize,
    },

    /// No outlet can enter the context's registered outlets: a member installs
    /// an outlet only once it holds a body whose operator signature verifies
    /// (`05-contexts.md` §5.4 "Registration and its policy"), and no code
    /// builds the outlet Commit or verifies that signature yet. Proposing or
    /// executing a `RegisterOutlet` action, and importing or restoring a
    /// context that carries registered outlets, refuse with this error and
    /// change no state.
    // Stub — see SCP-342: each refusal goes once the registry installs only a
    // `VerifiedOutletRegistration`.
    #[error(
        "outlet registration unavailable: no outlet Commit can be built and no operator \
         signature verified"
    )]
    OutletRegistrationUnavailable,

    /// A context's genesis parameters have no RFC 8785 form `c`, or bytes
    /// offered as `c` fail its acceptance checks (spec 05 §5.12.3.5).
    #[error("genesis parameters are refused: {0}")]
    GenesisParamsRefused(#[from] params::ContextParamsWireError),

    /// The MLS group a Welcome join, an import or a restore would install
    /// fails the `0xFF02` binding check against the context the caller
    /// presents (spec 05 §5.13.3 rules 1-10), so nothing is installed.
    #[error("{site} refused: the scp_context_params (0xFF02) binding check fails: {reason}")]
    ContextBindingRefused {
        /// The entry point that refused: `"spawn-from-Welcome"`,
        /// `"context import"` or `"context restore"`.
        site: &'static str,
        /// The binding rule the group breaks.
        reason: group_context_extension::ScpContextBindingError,
    },

    /// A Commit's `GroupContextExtensions` proposal changes a genesis field
    /// of the `0xFF02` extension, so the member does not merge it (spec 05
    /// §5.13.3 rule 11).
    #[error("the Commit changes the 0xFF02 genesis facts: {0}")]
    GenesisExtensionChanged(group_context_extension::ScpContextBindingError),

    /// A Commit's `GroupContextExtensions` proposal drops the `0xFF02`
    /// extension, so the member does not merge it (spec 05 §5.13.3 rule
    /// 11).
    #[error("the Commit removes the 0xFF02 extension from the group context")]
    ContextExtensionRemoved,

    /// A received Commit's `GroupContextExtensions` proposal carries, or
    /// replaces, a `0xFF02` extension that does not decode, so the member
    /// does not merge it (spec 05 §5.13.3 rules 1 and 11).
    #[error("the Commit's 0xFF02 extension does not decode: {0}")]
    CommitContextExtensionUndecodable(group_context_extension::ScpContextBindingError),

    /// A received Commit's `GroupContextExtensions` proposal changes the
    /// group's `RequiredCapabilities` or leaves no context extension type of
    /// a known rule set, so the member does not merge it (spec 05 §5.13.3
    /// rule 11).
    #[error("the Commit's group context extensions are refused: {0}")]
    GroupContextExtensionsRefused(group_context_extension::GroupContextRefusal),

    /// A received Commit's `GroupContextExtensions` proposal commits a
    /// running-context member of the `0xFF02` extension other than rule 11
    /// derives, so the member does not merge it (spec 05 §5.13.3 rule 11,
    /// §5.16.3 "Reserved fields").
    #[error("the Commit's running-context fields are refused: {0}")]
    CommitRunningFieldsRefused(running_extension::RunningFieldError),

    /// An operation was attempted that requires the context to be in the
    /// `Active` state, but the context is in a different state.
    #[error("context is not in Active state")]
    ContextNotActive,

    /// An operation was attempted on a context that has been permanently closed.
    /// All key material has been destroyed and the context cannot be used.
    #[error("context is closed")]
    ContextClosed,

    /// An operation was attempted on a context that has expired due to TTL.
    /// The context is in a terminal state and cannot be used.
    #[error("context has expired")]
    ContextExpired,

    /// Template validation failed: the [`ContextParams`] fields do not match
    /// the template definition. See [`templates::validate_against_template`].
    #[error(transparent)]
    TemplateMismatch(#[from] templates::TemplateError),

    /// A membership operation failed (join, leave).
    #[error("membership operation failed: {0}")]
    MembershipFailed(String),

    /// A crypto operation failed during a membership or messaging operation.
    #[error("crypto operation failed: {0}")]
    CryptoFailed(String),

    /// A received inner envelope names a sender other than the sender its MLS
    /// leaf credential authenticates (`09-security-model.md` §9.8.1). A member
    /// holding another member's sender key cannot re-send that member's signed
    /// inner envelope from its own leaf. The error names only the authenticated
    /// MLS sender; the inner `sender_did` is attacker-chosen and is not echoed.
    #[error("inner envelope sender does not match the MLS sender {mls_sender}")]
    SenderMismatch {
        /// The DID in the MLS sender's leaf credential.
        mls_sender: String,
    },

    /// A signature was rejected under a class arm that reads the signer's
    /// key state (`09-security-model.md` §9.7.1: attestation, log-anchored,
    /// content outside the group, or broadcast). The bridges report
    /// `SCP-CRYPTO-4074`.
    #[error(transparent)]
    ClassArm(#[from] crate::crypto::class_arm::ClassArmError),

    /// A key custody call failed (`KeyCustody`). The bridges report the code
    /// `scp_protocol::error_codes::custody_failure_code` assigns to the failure's kind.
    #[error(transparent)]
    Custody(#[from] scp_crypto::CustodyFailure),

    /// No key custody is registered for the identity whose wrapping key
    /// (`09-security-model.md` §9.16.1) an actor build needs, so the actor is
    /// not built. The caller holds the identity, so the error names none.
    #[error("no key custody is registered for the identity's wrapping key")]
    WrappingKeyCustodyUnavailable,

    /// The identity's stored wrapping key record names a custody handle that
    /// the identity's custody does not hold, or whose public key differs from
    /// the record (`09-security-model.md` §9.16.1). Nothing is regenerated over
    /// the record. The caller holds the identity, so the error names none.
    #[error("the stored wrapping key handle is not held by the identity's custody")]
    WrappingKeyHandleInvalid,

    /// A `KeyPackage` attestation (`09-security-model.md` §9.7.1) cannot be
    /// signed because the owner's `#active` verification method does not
    /// resolve, so no `KeyPackage` is minted. The caller holds the identity, so
    /// the error names none.
    #[error("the KeyPackage owner's #active key does not resolve")]
    AttestationSignerActiveKeyUnresolved,

    /// A `KeyPackage` attestation (`09-security-model.md` §9.7.1) cannot be
    /// signed because the custody handle supplied to sign it is not the
    /// owner's resolved `#active` key, so no `KeyPackage` is minted. The caller
    /// holds the identity, so the error names none.
    #[error("the attestation signing handle is not the owner's resolved #active key")]
    AttestationSignerNotActiveKey,

    /// A sealed invitation's HPKE `enc` is not a valid DHKEM(P-256) point
    /// (`09-security-model.md` §9.5, §9.16.2 Open step 1): wrong length, not
    /// uncompressed SEC1, off the curve, or the identity. It is rejected before
    /// any custody call, so nothing is opened or consumed. The payload is the
    /// validator's reason.
    #[error("invitation enc is not a valid P-256 point: {0}")]
    InvitationEncMalformed(String),

    /// A transport operation failed during messaging.
    #[error("transport operation failed: {0}")]
    TransportFailed(String),

    /// An event log operation failed.
    #[error("event log operation failed: {0}")]
    EventLogFailed(String),

    /// An event-log proof or export refused with a typed
    /// [`scp_event_log::EventLogError`], whose class and code every bridge
    /// reports through
    /// [`classify_event_log_error`](crate::error_codes::classify_event_log_error),
    /// so a refusal such as `SCP-CTX-2160` keeps its code on the runtime seam
    /// (`07-trust-validation-and-capabilities.md` §7.3.1).
    #[error("event log refused: {0}")]
    EventLog(scp_event_log::EventLogError),

    /// The sender does not have the required UCAN capability.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// The specified member was not found in the context.
    #[error("member not found: {0}")]
    MemberNotFound(String),

    /// An operation was attempted while the context or subcomponent is in an
    /// unexpected state (e.g., summary window already disputed).
    #[error("invalid state: {0}")]
    InvalidState(String),

    /// A key package validation failed.
    #[error("invalid key package: {0}")]
    InvalidKeyPackage(String),

    /// A peer `KeyPackage` names a ciphersuite other than SCP's, refused
    /// before it is validated: the same refusal `scp_mls` reports as its
    /// `UnsupportedCiphersuite`, with the same two code points.
    #[error("unsupported MLS ciphersuite {got:#06x}, expected {expected:#06x}")]
    UnsupportedKeyPackageSuite {
        /// The ciphersuite SCP requires, as its RFC 9420 code point.
        expected: u16,
        /// The ciphersuite the `KeyPackage` names.
        got: u16,
    },

    /// A governance action would exceed a protocol-level collection size limit
    /// (§5.9). The message includes the limit value for debuggability.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),

    /// An invalid memory scope was requested for a broadcast context.
    ///
    /// Broadcast contexts only support `MemoryScope::Full` because they lack
    /// MLS group management and cannot deliver the key destruction semantics
    /// required by `Ephemeral` and `Summary` scopes.
    #[error("broadcast contexts only support MemoryScope::Full")]
    InvalidMemoryScopeForBroadcast,

    /// Attempted to restore access that was never revoked (§5.9).
    ///
    /// Restoring read or write access for a member whose access was never
    /// revoked is an error — there is nothing to restore.
    #[error("nothing to restore: {0}")]
    NothingToRestore(String),

    /// An action-payment integration error occurred during a paid action.
    ///
    /// Wraps `IntegrationError` to preserve the specific
    /// error variant (authorization failure, cost insufficient, adapter error,
    /// etc.) rather than type-erasing to a string.
    ///
    /// NOTE: This variant embeds `IntegrationError` from the economy module.
    /// Cross-crate type resolution is deferred to compilation fix phase.
    ///
    /// See spec section 19.2.2.
    #[error("payment integration failed: {0}")]
    IntegrationFailed(String),

    /// A persistence operation failed (store or load).
    ///
    /// Returned when the `ContextPersistence` provider reports an error
    /// during context or broadcast state persistence or restoration.
    #[error("persistence failed: {0}")]
    PersistenceFailed(String),

    /// A governance operation failed (proposal, vote, engine error).
    ///
    /// Returned when the [`GovernanceEngine`] reports an error during
    /// proposal creation, voting, or resolution.
    #[error("governance failed: {0}")]
    GovernanceFailed(String),

    /// An approved proposal's action does not hash to its own identifier: the
    /// `"SCP-PROPOSAL-V1:"` identifier recomputed from the context, the
    /// proposer, the action's RFC 8785 bytes, and `created_at` differs from
    /// the stored one. The action is not the one the proposer and the voters
    /// signed, so it is neither executed nor recorded in a leaf, and the
    /// proposal leaves the approved set
    /// ([`GovernanceError::ProposalIdMismatch`](governance::GovernanceError::ProposalIdMismatch)).
    #[error("proposal {id} does not hash to its identifier (recomputed {recomputed})")]
    ProposalIdMismatch {
        /// The stored proposal identifier, hex-encoded.
        id: String,
        /// The identifier recomputed from the action, hex-encoded.
        recomputed: String,
    },

    /// A signer was refused because the context's ceiling in effect does not
    /// contain `GovernanceVote`: an `AddSigner` under such a ceiling, or a
    /// `Threshold` context created with one (ADR-031 §6 amendment). Without
    /// `GovernanceVote` a signer could never vote.
    #[error("the context's ceiling does not contain governance:vote, so no member can be a signer")]
    CeilingExcludesSignerCapability,

    /// A governance action was refused because the context's governance model
    /// is not one the action's row of the model table permits (ADR-031 §6
    /// amendment): `AddSigner`, `RemoveSigner`, `ModifyThreshold` and
    /// `ReconfigureGovernance` need a `Threshold` model.
    #[error("governance action {action} is not valid under the {model} governance model")]
    GovernanceModelForbidsAction {
        /// The refused action's name.
        action: &'static str,
        /// The context's governance model's name.
        model: &'static str,
    },

    /// A proposal decided under the `Majority` model was refused at execution
    /// because its approvals from the eligible voters number fewer than
    /// `floor(eligible / 2) + 1`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, the `Majority`
    /// row). `eligible` counts the members that hold `GovernanceVote` in the
    /// state the action executes against.
    #[error(
        "a Majority proposal needs {required} approvals from its {eligible} eligible voters and holds {approvals}"
    )]
    MajorityFloorNotMet {
        /// Approvals from distinct eligible voters.
        approvals: usize,
        /// `floor(eligible / 2) + 1`.
        required: usize,
        /// Members holding `GovernanceVote`.
        eligible: usize,
    },

    /// A running context refused to execute a `ModifyCeiling` or a
    /// `SetEconomicPolicy` whose proposal no earlier Commit recorded, and sent
    /// no Commit (`05-contexts.md` §5.3.2 item 4,
    /// `19-economic-governance.md` §19.3).
    #[error("proposal {proposal_id} was not recorded by an earlier Commit")]
    ProposalNotRecorded {
        /// Hex-encoded proposal ID.
        proposal_id: String,
    },

    /// A parent refused to record or execute a `CreateChildContext` whose
    /// proposal carries no `child_params`, or `child_params` that do not hash
    /// to the action's `match_hash`, and sent no Commit; a proposal refused
    /// at execution is marked expired (`05-contexts.md` §5.2.1, §5.9.1
    /// item 7, §5.13.2 item 2 (a)).
    #[error("proposal {proposal_id} carries no child_params that hash to its match_hash")]
    ChildParamsUnmatched {
        /// Hex-encoded proposal ID.
        proposal_id: String,
    },

    /// A parent refused to record or execute a `CreateChildContext` whose
    /// `c_child` does not list the parent among `parents`, and sent no
    /// Commit; a proposal refused at execution is marked expired
    /// (`05-contexts.md` §5.2.1, §5.13.2 item 2 (a)).
    #[error("the child's parents do not list context {context_id}")]
    ChildParentNotListed {
        /// The executing parent's context identifier.
        context_id: String,
    },

    /// A parent refused to record or execute a `CreateChildContext` whose
    /// `c_child` ceiling holds capabilities its own ceiling does not cover,
    /// and sent no Commit; a proposal refused at execution is marked expired
    /// (`05-contexts.md` §5.2.1, §5.13.2 item 2 (a), §5.3.1).
    #[error("child ceiling exceeds the parent's: {capabilities:?}")]
    ChildCeilingExceedsParent {
        /// The child capabilities the parent's ceiling does not cover.
        capabilities: Vec<String>,
    },

    /// A snapshot's role state breaks a rule its genesis params and its
    /// governance model set, so import or restore refused it before any
    /// state was built from it (`05-contexts.md` §5.3.2 step 8,
    /// `07-trust-validation-and-capabilities.md` §7.2.2).
    #[error("role state rejected: {0}")]
    RoleStateRejected(crate::context::roles::RoleStateError),

    /// Context creation failed due to invalid parameters or internal error.
    #[error("creation failed: {0}")]
    CreationFailed(String),

    /// An operation was attempted on a context that is not registered with
    /// the `ContextManager`. This typically means the context was never
    /// created, was already closed, or the ID is incorrect.
    #[error("context not registered: {0}")]
    ContextNotRegistered(String),

    /// The local SDK's protocol version does not meet the context's minimum
    /// protocol version requirement (spec §13.4).
    ///
    /// The SDK MUST reject attempts to join a context whose
    /// `min_protocol_version` exceeds the SDK's supported version. This is
    /// enforced client-side during the join flow.
    #[error(
        "protocol version incompatible: context requires {required_major}.{required_minor}, \
         SDK supports {supported_major}.{supported_minor}"
    )]
    VersionIncompatible {
        /// The minimum major version the context requires.
        required_major: u8,
        /// The minimum minor version the context requires.
        required_minor: u8,
        /// The major version the SDK supports.
        supported_major: u8,
        /// The minor version the SDK supports.
        supported_minor: u8,
    },

    /// The operation was rejected by the Matrix Synapse–style hard rate
    /// limit layered on top of the per-DID economic escalation (§19.7).
    ///
    /// Defense-in-depth cap: a burst of operations above the token
    /// bucket capacity is rejected regardless of cost, even when no
    /// economic policy is configured. Applies to the messaging, join,
    /// and outlet invoke paths. Mapped to the canonical `SCP-ECON-12090`
    /// code through the bridge error translators.
    ///
    /// `resource` identifies which path tripped the limit (`"send"`,
    /// `"join"`, or `"outlet_invoke"`) so callers can apply path-specific
    /// back-off strategies. Untyped `PermissionDenied` predated this
    /// variant; the three call sites were migrated as part of D4.
    #[error("SCP-ECON-12090: rate limit exceeded on {resource}: {message}")]
    RateLimited {
        /// The path that tripped the limit (e.g., `"send"`, `"join"`,
        /// `"outlet_invoke"`).
        resource: String,
        /// Human-readable explanation of the bucket state.
        message: String,
        /// Structured back-off hint: milliseconds until the limit admits the
        /// next call, when the tripped limiter can compute it (the §6.2.0.2
        /// sliding-window saga paths populate this from
        /// `RateLimit::retry_after_secs`). `None` for the token-bucket hard
        /// rate limit (`join` / `send` / `outlet_invoke`), which has no exact
        /// refill instant to surface. Carried so a typed caller (e.g. the §6.2.4 saga
        /// boundary that lifts this into
        /// `SagaAbortReason::RateLimited { retry_after_ms }`) reads the hint
        /// structurally rather than parsing it out of `message`.
        retry_after_ms: Option<u64>,
    },

    /// An imported snapshot attempted to regress a per-sender
    /// monotonic floor (sender-key epoch, spending nonce, etc.)
    /// relative to the local state. Rejected atomically per spec
    /// §23.17 invariants 3 and 4 (import max-merge + append-only
    /// dominance).
    ///
    /// `per_sender_deltas` carries every `(sender_did, local_floor,
    /// incoming_floor)` tuple where `incoming_floor < local_floor`
    /// so the caller can report the exact divergence. The import is
    /// rejected WHOLE — no partial merge is applied, matching the
    /// §23.17 Invariant 3 "reject atomically if any member's floor
    /// would regress" clause.
    #[error(
        "SCP-CTX-2091: snapshot floor regression on {resource}: \
         {} sender(s) would regress",
        .per_sender_deltas.len()
    )]
    SnapshotFloorRegression {
        /// Which monotonic resource class the regression applies to:
        /// `"sender_key_epoch"`, `"spending_nonce"`, etc.
        resource: String,
        /// Per-sender `(did, local_floor, incoming_floor)` tuples
        /// where `incoming_floor < local_floor`.
        per_sender_deltas: Vec<(String, u64, u64)>,
    },

    /// An imported snapshot was rejected for carrying authorization or
    /// trust-state fields that failed validation against the importing
    /// node's policy.
    ///
    /// Distinct from [`Self::SnapshotFloorRegression`], which covers
    /// monotonic per-sender floors. `ImportRejected` covers structural
    /// or semantic violations: tampered consequence rules, attacker-
    /// chosen budget grants, forged approved-proposal entries, cooldown
    /// indices that point at nonexistent rules, etc.
    ///
    /// The `reason` string carries a human-readable explanation suitable
    /// for logging and SDK error messages. Mapped to canonical code
    /// `SCP-CTX-2092` through every FFI bridge translator so callers can
    /// switch on `.code` instead of string-matching.
    #[error("SCP-CTX-2092: snapshot import rejected: {reason}")]
    ImportRejected {
        /// Human-readable explanation of why the import was rejected.
        reason: String,
    },
    /// A `ContextExport` was rejected because its format `version` is not the
    /// current signed-export format (spec §23.16.8, §17.5; ADR-050).
    ///
    /// This is the **version gate**: it fires before any signature is checked,
    /// when `version != CURRENT_EXPORT_VERSION`. Pre-signing formats (unsigned
    /// v1, enumerated-subset-signed v2), the pre-scope-binding full-snapshot
    /// format (v3), and any future version are all rejected here.
    ///
    /// Deliberately DISTINCT from [`Self::SnapshotSignatureInvalid`]
    /// (`SCP-CTX-2093`, a *present-but-forged* signature) and from the generic
    /// [`Self::EventLogFailed`]: a caller can tell "the export predates / does
    /// not match the supported signed format" apart from "the signature did not
    /// authenticate the snapshot". Mapped to canonical code `SCP-CTX-2094`
    /// through every FFI bridge translator so callers can switch on `.code`.
    #[error("SCP-CTX-2094: unsupported context export format version: {reason}")]
    ExportVersionUnsupported {
        /// Human-readable explanation including the observed and required
        /// version numbers.
        reason: String,
    },
    /// The Ed25519 signature over an exported context snapshot failed
    /// verification against the exporter DID's resolved verification-method
    /// key (spec §23.16.8).
    ///
    /// Distinct from the event-log Merkle-chain failure (surfaced as
    /// [`Self::EventLogFailed`]) and from the version gate
    /// ([`Self::ExportVersionUnsupported`], `SCP-CTX-2094`): a version error
    /// means the export does not match the current signed format and was
    /// rejected before any signature was checked, whereas this error means the
    /// signature was
    /// present but did not authenticate the embedded snapshot — i.e. the
    /// membership, roles, ceiling, member/suspended capabilities, threshold set
    /// or value, governance model, economic policy, consequence rules,
    /// access-key store, or any other signed snapshot field was forged, or the
    /// exporter key could not be resolved. Mapped to canonical code
    /// `SCP-CTX-2093` through every FFI bridge translator so callers can switch
    /// on `.code`.
    #[error("SCP-CTX-2093: snapshot signature invalid: {reason}")]
    SnapshotSignatureInvalid {
        /// Human-readable explanation of why signature verification failed.
        reason: String,
    },
    /// A previously broadcasted MLS Commit (`RemoveMember`, `RotateContentKeys`,
    /// `ResetMember`, or `LeaveContext`) exceeded the persistent retry budget
    /// and the context is in fail-close state (PR #1606 C6).
    ///
    /// Subsequent context-mutating operations on the affected context return
    /// this error until an operator acknowledges the fault via
    /// `ContextManager::acknowledge_commit_fault`. The local state mutation
    /// already happened, but at least one remote member did not advance
    /// their MLS epoch — preventing further governance from a divergent
    /// epoch is required to avoid silently retaining ejected members.
    #[error(
        "SCP-CTX-2120: commit broadcast fault for operation {operation}: \
         {reason} ({attempts} attempts)"
    )]
    CommitBroadcastFault {
        /// Human-readable label for the operation that failed to broadcast.
        operation: String,
        /// Final transport error or `"max age exceeded"`.
        reason: String,
        /// Total number of send attempts.
        attempts: u32,
    },

    /// An encrypt under the local sender-key epoch was refused because a
    /// distribution of that epoch to a current member has no accepted publish
    /// (spec 09 §9.16.9 "A distribution whose publish fails", step 5).
    ///
    /// The distribution stays queued; the governance timer and a full
    /// reconnection retry it, and the encrypt succeeds once a relay accepts
    /// it. Mapped to canonical code `SCP-CTX-2140` through the bridge error
    /// translators.
    #[error(
        "SCP-CTX-2140: sender-key distribution of epoch {epoch} to {target_did} \
         has no accepted publish"
    )]
    SenderKeyDistributionPending {
        /// The member the pending distribution carries the sender key to.
        target_did: String,
        /// The sender-key epoch the distribution carries.
        epoch: u64,
    },

    /// An encrypt was refused because a rotation of the local sender key that
    /// a membership or access change owes has not landed (spec 09 §9.16.9 "A
    /// rotation that fails"). The current key may be held by the member the
    /// change removed or revoked.
    ///
    /// The governance timer retries the rotation, and the encrypt succeeds
    /// once it lands and its distributions are published. Mapped to canonical
    /// code `SCP-CTX-2141` through the bridge error translators.
    #[error("SCP-CTX-2141: sender-key rotation owed past epoch {epoch} has not landed")]
    SenderKeyRotationPending {
        /// The local sender-key epoch the owed rotation replaces.
        epoch: u64,
    },

    /// An actor or a reservation the call needed gave no answer (ADR-049 §10).
    ///
    /// Producers, and what each means for a retry:
    /// - A per-context actor's mailbox send failed (a closed mailbox whose
    ///   actor task has terminated) or exceeded `SEND_TIMEOUT` (a backed-up
    ///   mailbox), or the per-identity key-package actor's send failed or
    ///   exceeded `KP_SEND_TIMEOUT`. The actor never received the command, so
    ///   a fresh call cannot apply it twice.
    /// - A per-context actor dropped the reply channel or its reply missed
    ///   `REPLY_TIMEOUT`, or the key-package actor did the same or missed
    ///   `KP_REPLY_TIMEOUT`. The actor had already received the command and
    ///   may have run it, so a retry can apply a non-idempotent operation (a
    ///   send, a governance action, a key-package reservation) twice. Check
    ///   whether the first call took effect before retrying one.
    /// - `start_saga`, when the saga's participant context set overlaps an
    ///   in-flight saga, and the checked role read, when an actor registers
    ///   while it classifies a miss. Neither reaches an actor with the
    ///   command, so a fresh call cannot apply it twice.
    ///
    /// A retry after a per-context actor fault or a checked role read reads
    /// the context's current state and can meet a respawning, failed-respawn,
    /// or poisoned context rather than a live actor; a retry after the
    /// key-package actor or `start_saga` reads no context lifecycle state.
    /// Distinct from [`Self::RateLimited`], which rejects pre-mailbox on
    /// capability grounds.
    ///
    /// Mapped to canonical code `SCP-CTX-2130` through the bridge error
    /// translators.
    #[error("SCP-CTX-2130: actor is busy: {0}")]
    ActorBusy(String),

    /// A handler reached a code path that has not yet been migrated off
    /// the legacy `ContextManager` surface (ADR-049 commit ladder — actor
    /// handlers land incrementally in commits 7-11). The actor skeleton
    /// wires every command variant to a concrete return value rather than
    /// `unimplemented!()` / `todo!()` so the dispatch loop compiles and
    /// test fixtures observe a typed error.
    ///
    /// Production callers MUST NOT observe this variant once commit 12 of
    /// ADR-049 lands — by then every handler has migrated to the actor
    /// path. The CI gates fail the build if this variant is reachable
    /// from non-test code after that commit.
    ///
    /// Mapped to canonical code `SCP-CTX-2131` through the bridge error
    /// translators.
    #[error("SCP-CTX-2131: not implemented: {0}")]
    NotImplemented(String),

    /// A subsystem required for this operation has not been wired up yet.
    /// Distinct from `NotImplemented`: the operation itself exists and is
    /// migrated, but a dependency (e.g. the legacy `ContextManager` bridge
    /// during the commits-7-11 migration window) is absent.
    ///
    /// Mapped to canonical code `SCP-CTX-2132` through the bridge error
    /// translators.
    #[error("SCP-CTX-2132: not initialized: {0}")]
    NotInitialized(String),

    /// No recorded participation facts exist for the subject in the context.
    ///
    /// The event log is empty, so there is nothing to summarize. This is a
    /// normal, branchable outcome (not a failure) — a freshly-created or
    /// never-touched context, or a subject with no activity.
    ///
    /// Distinct from genuine failures (`NotInitialized`, provider errors, or the
    /// generic `InvalidState` catch-all) so callers can detect "no facts yet"
    /// without string-matching. Mapped to canonical code `SCP-CTX-2076` through
    /// every FFI bridge translator.
    #[error("SCP-CTX-2076: no recorded participation facts for {subject_did}")]
    NoParticipationFacts {
        /// The subject DID for which no participation facts were found.
        subject_did: String,
    },

    /// A transport operation exceeded its per-call timeout budget while
    /// invoked inside a context actor handler (ADR-049 §7 / plan §"Transport
    /// timeouts inside actor handlers"). Distinct from
    /// [`Self::TransportFailed`]: the transport layer did not return a
    /// typed error — it hung past the deadline and the handler gave up
    /// waiting so other mailbox commands can be drained.
    ///
    /// On timeout, handlers that had not yet committed their in-memory
    /// mutations roll back via RAII (see
    /// [`crate::context::SequenceReservation`](../../context/index.html)
    /// if applicable). Handlers that already mutated state report
    /// [`crate::context::builder::ContextCreationError`]-style partial
    /// success via `Outcome::err_mutated` so the per-context snapshot is
    /// persisted before the timeout error propagates.
    ///
    /// Mapped to canonical code `SCP-CTX-2133` through the bridge error
    /// translators.
    #[error("SCP-CTX-2133: transport timeout: {0}")]
    TransportTimeout(String),

    /// An application-data send into an encrypted multi-member context found
    /// an empty peer pseudonym registry (§9.10.4): no peer has announced its
    /// per-context routing ID yet, so there is nobody to fan the ciphertext
    /// out to.
    ///
    /// Distinct from a transport failure — the send was *aborted before* any
    /// transport call so the economy ticket and sequence reservation are
    /// rolled back, leaving the context unchanged. Raising a typed error
    /// (rather than silently succeeding with zero sends) lets callers
    /// distinguish "peers have not announced yet; retry after the
    /// `PseudonymAnnouncement` bootstrap completes" from a genuine delivery
    /// failure, and prevents the historic silent-drop that masked a
    /// bidirectional bootstrap deadlock.
    ///
    /// Single-member encrypted contexts with an empty registry succeed as a
    /// no-op (nobody to fan out to) — this variant is not raised for them.
    /// Announcements themselves use the shared-RID bootstrap channel and are
    /// never subject to this error.
    ///
    /// Mapped to canonical code `SCP-CTX-2095` through every FFI bridge
    /// translator.
    #[error(
        "SCP-CTX-2095: pseudonym registry empty for context '{context_id}' \
         (member_count={member_count}) — peers have not announced routing IDs; \
         app-data send aborted to avoid silent drop"
    )]
    PseudonymRegistryEmpty {
        /// The affected context ID.
        context_id: String,
        /// Current member count at rejection time.
        member_count: usize,
    },

    /// A per-member pseudonym was requested for a context that does not use
    /// pseudonymous routing — a broadcast context (§5.14). Broadcast contexts
    /// route on the derivable shared `SHA-256(context_id)` RID and carry no
    /// per-member pseudonym state, so there is nothing to return.
    ///
    /// Callers that want to handle both routing strategies should check the
    /// context mode first.
    ///
    /// Mapped to canonical code `SCP-CTX-2096` through every FFI bridge
    /// translator.
    #[error(
        "SCP-CTX-2096: context '{context_id}' is not a pseudonymous context — \
         broadcast contexts have no per-member pseudonym"
    )]
    NotPseudonymousContext {
        /// The affected context ID.
        context_id: String,
    },

    /// The context's actor exceeded its respawn budget (ADR-049 §10): it
    /// crashed more than the permitted number of times inside the sliding
    /// crash window, so the supervisor poisoned the context rather than
    /// respawning it again. No actor is serving the context; every
    /// subsequent per-context dispatch surfaces this error until an
    /// operator clears the poison (which triggers a single fresh respawn)
    /// or the process restarts and re-runs the restore-all-contexts path.
    ///
    /// The payload is the affected context id — never a panic payload (the
    /// supervisor watchdog deliberately discards the panic message, which
    /// could otherwise carry plaintext or key material).
    ///
    /// Mapped to canonical code `SCP-CTX-2134` through a dedicated
    /// translator arm in each FFI bridge (`PyO3`, NAPI, `UniFFI`) — not
    /// the generic `SCP-CTX-2001` fallthrough — so a caller can detect a
    /// poisoned context.
    #[error(
        "SCP-CTX-2134: context is poisoned (exceeded respawn budget); \
         operator intervention required: {0}"
    )]
    ContextPoisoned(String),

    /// The context's actor crashed and the supervisor could not respawn it
    /// from the persisted snapshot (ADR-049 §10) — typically because no
    /// snapshot was found (the actor crashed before its first coalesced
    /// persist, so its in-memory state is unrecoverable), or because the
    /// snapshot failed to rehydrate. Distinct from
    /// [`Self::ContextPoisoned`]: the crash budget was not necessarily
    /// exhausted; the respawn itself was impossible this time.
    ///
    /// The payload is the affected context id — never a panic payload.
    ///
    /// Mapped to canonical code `SCP-CTX-2135` through a dedicated translator
    /// arm in each FFI bridge (`PyO3`, NAPI, `UniFFI`) — not the generic
    /// `SCP-CTX-2001` fallthrough — so a caller can distinguish an
    /// unrecoverable crash from a poisoned context (`SCP-CTX-2134`) and from a
    /// generic context error.
    #[error("SCP-CTX-2135: context actor crashed and could not be respawned: {0}")]
    ActorCrashed(String),

    /// A join was attempted with a `KeyPackage` whose single-use HPKE init key
    /// was already consumed by a prior completed join (ADR-049 §9 two-anchor
    /// single-use model). The crypto-layer consumed-init-key backstop rejected
    /// the replay durably.
    ///
    /// Distinct from the generic [`Self::InvalidState`] (which also means
    /// "unknown reservation" and other transient state mismatches): a caller
    /// can tell a *security-relevant single-use replay* apart from an ordinary
    /// invalid-state error. The `KeyPackageStoreActor` also uses this variant
    /// to recognize its OWN prior already-completed join when a post-join
    /// tombstone write failed and the confirm is retried — turning the retry
    /// into an idempotent success rather than a permanent replay failure.
    ///
    /// Mapped to canonical code `SCP-CTX-2136` through a dedicated translator
    /// arm in each FFI bridge (`PyO3`, NAPI, `UniFFI`) — not the generic
    /// `SCP-CTX-2001` fallthrough — so a caller can detect a single-use replay.
    #[error("SCP-CTX-2136: key package already consumed (init-key replay rejected): {0}")]
    KeyPackageReplay(String),

    /// The Supervisor that owns the context has begun shutting down, or has
    /// already dropped (ADR-049 Decision 16, supervisor task drain).
    ///
    /// Returned when `shutdown_all_contexts` has set the Supervisor's closed
    /// flag and a caller then tries to spawn a task through the Supervisor's
    /// task tracker (an actor respawn, a key-package actor) outside what
    /// ADR-049 Decision 16 item 2 admits, and when an
    /// actor or a supervisor-spawned task finds
    /// that its `Weak<Supervisor>` back-reference no longer upgrades. The
    /// operation did not run. The payload names the refused operation.
    ///
    /// Mapped to canonical code `SCP-CTX-2138` through a dedicated translator
    /// arm in each FFI bridge (`PyO3`, NAPI, `UniFFI`) — not the generic
    /// `SCP-CTX-2001` fallthrough — so a caller can tell an operation refused
    /// by shutdown apart from a failure of the operation itself.
    #[error("SCP-CTX-2138: supervisor is shutting down: {0}")]
    SupervisorShutDown(String),

    /// A structured outlet error surfaced from the runtime with its full
    /// §5.4.4 taxonomy intact (SCP-OUT-031 PR-2a).
    ///
    /// This is the typed replacement for the pre-PR-2a
    /// `PermissionDenied(String)` flattening of outlet **invocation** errors:
    /// the runtime → `ContextError` seam
    /// (`invocation_error_to_context`) now carries the
    /// [`OutletErrorSurface`](outlets::errors::OutletErrorSurface) —
    /// `class` / `code` / `slug` / `retry` / `detail` / `source_chain` — so the
    /// FFI bridges and SDKs can rebuild the typed error hierarchy losslessly
    /// instead of re-parsing a prose string.
    ///
    /// Boxed to keep `ContextError` small: the enum is passed by value across
    /// the actor mailbox on every command reply, and the surface is the
    /// largest variant.
    ///
    /// The `Display` rendering is the faithful, catalog-free
    /// `[<code>] <class>: <slug>` form (the `message` HMAC is not part of this
    /// surface). PR-2b adds the rich per-field render at each FFI bridge.
    #[error("[{code}] {class}: {slug}",
        code = .0.code, class = .0.class.as_wire(), slug = .0.slug)]
    Outlet(Box<outlets::errors::OutletErrorSurface>),

    /// The outlet forward-debit reserve gate observed a non-`Active` context
    /// (SCP-OUT-031 PR-2a; #2196). A **typed internal carrier**: the raw
    /// lifecycle `current_state` is a §5.4.4-untyped operator diagnostic, so it
    /// is carried here ONLY for the in-process streaming reverse-map
    /// (`reserve_error_to_open_rejection` →
    /// `OpenStreamRejection::ContextNotActive { current_state }`), which never
    /// surfaces it to the FFI caller either (the stream-open FFI seam emits only
    /// the `error_code()` + `slug()`).
    ///
    /// The `Display` (and therefore every FFI bridge's `From<ContextError>`
    /// render) is the structured, **state-free** `[SCP-OUTLET-6101] protocol:
    /// protocol.context-closed-mid-stream` — the non-retryable Protocol-session
    /// context-teardown class. This closes the pre-fix leak where the unary
    /// invoke path propagated the raw `SCP-OUTLET-6080: context not active:
    /// {state}` prose to the FFI caller (revealing the exact lifecycle state
    /// BEFORE the authorization gate ran). `current_state` is NEVER part of the
    /// rendered string.
    #[error("[{code}] protocol: {slug}",
        code = outlets::error_codes::CODE_PROTOCOL_SESSION,
        slug = outlets::error_codes::SLUG_PROTOCOL_CONTEXT_CLOSED_MID_STREAM)]
    OutletContextNotActive {
        /// The observed lifecycle state — INTERNAL diagnostic only; read typed
        /// by the streaming reverse-map, NEVER rendered by `Display` / the FFI
        /// bridges.
        current_state: ContextState,
    },
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn context_routing_id_is_deterministic() {
        let id1 = context_routing_id("test-ctx");
        let id2 = context_routing_id("test-ctx");
        assert_eq!(id1, id2);
    }

    #[test]
    fn context_routing_id_differs_from_context_id_bytes() {
        // The routing ID MUST differ from the raw context_id_bytes because
        // it uses a domain separator. If they matched, the domain separator
        // would be meaningless.
        let raw = context_id_bytes("test-ctx");
        let routing = context_routing_id("test-ctx");
        assert_ne!(raw, routing);
    }

    #[test]
    fn context_routing_id_different_inputs_produce_different_outputs() {
        let id_a = context_routing_id("ctx-alpha");
        let id_b = context_routing_id("ctx-beta");
        assert_ne!(id_a, id_b);
    }

    #[test]
    fn context_routing_id_uses_domain_separator() {
        // Manually compute what context_routing_id should produce.
        let mut hasher = Sha256::new();
        hasher.update(b"scp:context-routing:");
        hasher.update(b"test-ctx");
        let expected = hasher.finalize();

        let actual = context_routing_id("test-ctx");
        assert_eq!(&actual[..], &expected[..]);
    }

    #[test]
    fn broadcast_routing_id_equals_context_id_bytes() {
        // Broadcast contexts use plain SHA-256(context_id) per spec §5.14,
        // which is the same as context_id_bytes.
        let broadcast = broadcast_routing_id("test-ctx");
        let raw = context_id_bytes("test-ctx");
        assert_eq!(
            broadcast, raw,
            "broadcast_routing_id must equal context_id_bytes"
        );
    }

    #[test]
    fn broadcast_routing_id_differs_from_context_routing_id() {
        // Broadcast routing ID (no domain separator) must differ from
        // encrypted context routing ID (domain-separated).
        let broadcast = broadcast_routing_id("test-ctx");
        let encrypted = context_routing_id("test-ctx");
        assert_ne!(
            broadcast, encrypted,
            "broadcast and encrypted routing IDs must differ"
        );
    }

    #[test]
    fn broadcast_routing_id_is_deterministic() {
        let id1 = broadcast_routing_id("test-ctx");
        let id2 = broadcast_routing_id("test-ctx");
        assert_eq!(id1, id2);
    }
}
