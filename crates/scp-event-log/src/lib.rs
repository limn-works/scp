#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Verifiable event log (Merkle tree) for SCP contexts.
//!
//! Every context maintains an append-only Merkle tree of all protocol events.
//! The tree uses SHA-256 hashing following the Certificate Transparency
//! (RFC 6962) structure: leaf nodes are SHA-256 hashes of events, and interior
//! nodes are SHA-256 hashes of their children's concatenated hashes.
//!
//! This crate is the standalone extraction of the event log subsystem from
//! `scp-core`. It depends on `scp-did` for the [`DID`] newtype and
//! defines an [`EventLogSigner`] trait to abstract signing, removing the
//! direct dependency on `scp-platform`'s `KeyCustody`/`KeyHandle`.
//!
//! See ADR-011 in `.docs/adrs/phase-2.md` for the full design.
//!
//! # Types
//!
//! - [`EventLog`] -- The append-only Merkle tree per context.
//! - [`Event`] -- The retired `"SCP-EVENT-V1:"` event, which story SCP-336
//!   deletes. New leaves use [`leaf::Event`].
//! - [`leaf::Event`] -- The `"SCP-EVENT-V2:"` leaf of spec 09 §9.5.2, which a
//!   running context appends, and [`leaf::ReceivedLeaf`], which
//!   [`leaf::ReceivedLeaf::decode`] reads from received bytes and a
//!   verification turns into a [`leaf::Event`].
//! - [`EventType`] -- The 79 event type variants.
//! - [`EventPayload`] -- Type-specific event data.
//! - [`EventLogError`] -- Error type for event log operations.
//! - [`EventLogSigner`] -- Trait abstracting signing for checkpoint generation.
//!
//! # Operations
//!
//! - [`tree::append`] -- Append an event to the log.
//! - [`tree::root`] -- Get the current Merkle root (O(1)).
//! - [`tree::event_count`] -- Get the number of events in the log.

pub mod checkpoint;
pub mod leaf;
pub mod metrics;
pub mod payload;
pub mod proof;
pub mod pruning;
pub mod system_actors;
pub mod tiered_storage;
pub mod tree;

#[cfg(any(test, feature = "testing"))]
#[allow(clippy::expect_used)] // Test helper module; panics on invalid setup are intentional.
pub mod test_helpers;

use serde::{Deserialize, Serialize};

use scp_did::DID;

/// A context identifier string.
///
/// Represented as a plain `String` for Phase 2. This matches the pattern used
/// in the context module (`ContextHandle::context_id: String`).
pub type ContextId = String;

/// An Ed25519 signature (64 bytes).
///
/// Stored as a `Vec<u8>` for serde compatibility. This matches the pattern
/// used in the envelope module (`InnerEnvelope::signature: Vec<u8>`).
pub type Ed25519Signature = Vec<u8>;

// ---------------------------------------------------------------------------
// EventLogSigner trait
// ---------------------------------------------------------------------------

/// Trait abstracting signing for event log checkpoint generation.
///
/// This replaces the direct `KeyCustody`/`KeyHandle` dependency from
/// `scp-platform`, allowing `scp-event-log` to remain independent of
/// platform-specific key custody implementations.
///
/// The runtime's `CommandSigner` implements it with the bounded,
/// key-type-checked custody sign of ADR-049 Decision 7a.
#[async_trait::async_trait]
pub trait EventLogSigner: Send + Sync {
    /// Signs the given message bytes and returns the Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns a [`scp_crypto::CustodyFailure`] if the key custody call fails.
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, scp_crypto::CustodyFailure>;
}

// ---------------------------------------------------------------------------
// EventType
// ---------------------------------------------------------------------------

/// The 79 event type variants for SCP context event logs.
///
/// Every protocol action that mutates context state is represented as one of
/// these variants. See ADR-011 for the base enumeration and ADR-031 for
/// the 8 governance-specific event types. The event-log typed-event
/// unification amendment (ADR-011, `.docs/adrs/phase-2.md`) added the 40
/// governance-action-coverage, lifecycle/migration, content-access, economic,
/// consequence-enforcement, commit-broadcast-reconciliation, compromise-recovery,
/// and app-sandbox-binding variants; the cross-context-saga event model
/// (ADR-011 Amendment §6 for `CrossContextOutletInvoked`; spec §6.2.4 for
/// `CrossContextDivergenceMarker`) added the 2 `CrossContext*` variants; the
/// ADR-031 amendment of 2026-10-12 added `PseudonymRotationPolicyModified`
/// (spec 09 §9.10.4.1); ADR-066 decision 24 added `Checkpoint` and decision
/// 40 added `KeyPositionRecorded`. This is a CLOSED set with no catch-all
/// variant: every protocol action that produces a verifiable Merkle-log entry
/// is one of these variants.
///
/// Governance event payloads are serialized into [`EventPayload`]. The
/// payload fields for each governance event type are documented below;
/// producers serialize them as `MessagePack` into `EventPayload::data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventType {
    /// Context was created.
    ContextCreated,
    /// Context closure was initiated.
    ContextClosing,
    /// Context was permanently closed.
    ContextClosed,
    /// Context expired due to TTL.
    ///
    /// Payload (positional `MessagePack`): `deadline_unix: u64`. See
    /// [`crate::payload::ContextExpiredPayload`].
    ContextExpired,
    /// A member joined the context.
    MemberJoined,
    /// A member left the context.
    MemberLeft,
    /// A role was assigned to a member.
    RoleAssigned,
    /// A UCAN token was revoked.
    TokenRevoked,
    /// A message was sent within the context.
    MessageSent,
    /// A outlet was registered in the context.
    OutletRegistered,
    /// A outlet registration was updated.
    OutletUpdated,
    /// A outlet was invoked.
    OutletInvoked,
    /// A outlet invocation result was verified.
    OutletVerified,
    /// A outlet interface was established.
    OutletInterfaceEstablished,
    /// A governance action was executed (legacy variant, see also
    /// `GovernanceActionExecuted`).
    GovernanceAction,
    /// A consistency checkpoint was generated.
    ConsistencyCheckpoint,
    /// A member was blocked (ADR-007).
    MemberBlocked,
    /// Sender key epoch was advanced (ADR-007).
    KeyEpochAdvance,
    /// A media session was started (ADR-024).
    MediaSessionStarted,
    /// A media session ended (ADR-024).
    MediaSessionEnded,
    /// A payment was received and captured (spec section 19.6.1).
    PaymentReceived,
    /// The context's economic policy was changed through governance
    /// (spec section 19.6.1). The tag stays assigned (spec 25 Vector 32); no
    /// code appends it since ADR-066 decision 19 removed the 24-hour delay.
    EconomicPolicyChanged,
    /// A delayed economic policy change took effect. The tag stays assigned
    /// (spec 25 Vector 32); no code appends it since ADR-066 decision 19
    /// removed the delay.
    EconomicPolicyApplied,
    /// A spending UCAN was granted to an agent (spec section 19.6.1).
    SpendingUcanGranted,
    /// A spending UCAN was revoked (spec section 19.6.1).
    SpendingUcanRevoked,

    // -------------------------------------------------------------------
    // Governance event types (ADR-031 §8)
    // -------------------------------------------------------------------
    /// A governance proposal was created (ADR-031 §8).
    ///
    /// Durable leaf payload: EMPTY. Every honest member appends this leaf with
    /// no payload (`EventPayload::default()`) so the leaf preimage is
    /// byte-identical across implementations (§9.9.3
    /// convergence). The associated data (`proposal_id`,
    /// `proposer_did`, `action`, `voting_deadline`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceProposalCreated,
    /// A vote was cast on a governance proposal (ADR-031 §8).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`proposal_id`, `voter_did`, `vote`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceVoteCast,
    /// A vote was withdrawn from a governance proposal (ADR-031 §8).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`proposal_id`, `voter_did`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceVoteWithdrawn,
    /// A governance proposal was resolved (approved, rejected, expired)
    /// (ADR-031 §8).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`proposal_id`, `status`, `executor_did`,
    /// `resulting_epoch`) rides only on the buffer-only `ContextEvent`, never
    /// in the canonical Merkle leaf.
    GovernanceProposalResolved,
    /// A governance conflict was detected (two proposals landed at the
    /// same event log sequence) (ADR-031 §7).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`proposal_a`, `proposal_b`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceConflictDetected,
    /// A governance conflict was resolved (ADR-031 §7).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`winner_id`, `resolution`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceConflictResolved,
    /// A deadlock recovery was performed (ADR-031 §10).
    ///
    /// Durable leaf payload: EMPTY (cross-implementation parity, §9.9.3). The
    /// associated data (`justification`, `changes`) rides only on the
    /// buffer-only `ContextEvent`, never in the canonical Merkle leaf.
    GovernanceDeadlockRecovery,
    /// A governance action was executed from an approved proposal
    /// (ADR-031 §8).
    ///
    /// Payload fields: `proposal_id`, `action`, `executor_did`,
    /// `resulting_epoch`.
    GovernanceActionExecuted,

    // -------------------------------------------------------------------
    // Provenance event types (issue #586)
    // -------------------------------------------------------------------
    /// Provenance metadata was attached to data leaving a source context.
    ///
    /// Payload: SHA-256 hash of positional-MessagePack-serialized provenance record (32 bytes, §24.3.3).
    ProvenanceAttached,
    /// Provenance metadata was received in a target context.
    ///
    /// Payload: SHA-256 hash of positional-MessagePack-serialized provenance record (32 bytes, §24.3.3).
    ProvenanceReceived,

    // -------------------------------------------------------------------
    // Governance-action-coverage event types (typed-event unification;
    // ADR-011 Amendment in `.docs/adrs/phase-2.md`). Each traces to a
    // GovernanceAction (ADR-031 §2) or a §19 / §5.11A / §9.9
    // protocol action. Parameters live in [`EventPayload`], never in the
    // type name.
    // -------------------------------------------------------------------
    /// Admin role was transferred (`TransferAdmin`).
    AdminTransferred,
    /// A spending ceiling modification was applied (`ModifyCeiling`).
    CeilingModified,
    /// A recording Commit recorded a `ModifyCeiling` or `SetEconomicPolicy`
    /// proposal before its execution (`05-contexts.md` §5.3.2 and §5.9
    /// invariant 5, ADR-066 decisions 20 and 21). Tag 38.
    GovernanceProposalRecorded,
    /// A governance threshold was modified (`ModifyThreshold` §4b).
    ThresholdModified,
    /// A governance signer was added (`AddSigner` §4b).
    SignerAdded,
    /// A governance signer was removed (`RemoveSigner` §4b).
    SignerRemoved,
    /// A child context was created (`CreateChildContext` §5.13); consumed
    /// by §7 trust.
    ChildContextCreated,
    /// A context was promoted (`PromoteContext` §5.10).
    ContextPromoted,
    /// Content keys were rotated (`RotateContentKeys` §9.17 / ADR-038).
    ContentKeysRotated,
    /// A member was reset (`ResetMember` ADR-029 Tier-3; §23 reset).
    MemberReset,
    /// A member's capability was suspended (`SuspendCapability`).
    MemberSuspended,
    /// A member's full access was suspended (`SuspendAccess`).
    MemberSuspendedAll,
    /// A member was unblocked (ADR-007 block reversal; pairs with
    /// [`EventType::MemberBlocked`]).
    MemberUnblocked,
    /// Read access was restored (`RestoreAccess` §5 `ReadAccessRestored`).
    AccessRestored,
    /// Governance configuration was changed (`ReconfigureGovernance` §10).
    GovernanceReconfigured,
    /// A §7 conflict-freeze period expired.
    GovernanceFreezeExpired,
    /// A hard rate limit was modified (`ModifyHardRateLimit` §19.7 D4).
    HardRateLimitModified,
    /// The economic policy was locked (`LockEconomicPolicy` §19.3).
    EconomicPolicyLocked,
    /// A context migration started (`ProposeContextMigration` §5.11A grace
    /// start).
    ContextMigrationStarted,
    /// A outlet was removed (`RemoveOutlet`; pairs with
    /// [`EventType::OutletRegistered`]).
    OutletRemoved,
    /// The pruning policy was modified (`ModifyPruningPolicy` ADR-030 §6).
    PruningPolicyModified,
    /// An MLS commit was broadcast (commit broadcast record §9.9
    /// reconciliation).
    CommitBroadcasted,
    /// A commit broadcast was deferred to the queue (deferred-commit queue
    /// record).
    CommitBroadcastPending,
    // PseudonymAnnounced (§9.10.4) is intentionally NOT a variant: a
    // pseudonym announcement is a per-receiver routing-bootstrap signal, not a
    // convergent durable event. It lives only as `ContextEvent::PseudonymAnnounced`
    // (a receive-buffer notification) — see the ADR-011 Amendment exclusion list
    // in `.docs/adrs/phase-2.md`, alongside MessageReceived and EquivocationDetected.

    // -------------------------------------------------------------------
    // Lifecycle / migration event types (ADR-049 §9; §5.11A). Parameters
    // live in [`EventPayload`], never in the type name.
    // -------------------------------------------------------------------
    /// A context was tombstoned at the terminal stage of migration
    /// (§5.11A.5; `actor_did = "system"`).
    ///
    /// Payload (positional `MessagePack`): `destination_id: String`,
    /// `migration_proposal_id: [u8; 32]`. See [`crate::payload`].
    ContextTombstoned,
    /// A context migration was cancelled (§5.11A; pairs with
    /// [`EventType::ContextMigrationStarted`]).
    ///
    /// Payload (positional `MessagePack`): `original_proposal_id: [u8; 32]`.
    /// See [`crate::payload`].
    ContextMigrationCancelled,
    /// A context TTL was extended by an `ExtendTtl` every current member
    /// approved (spec 05 §5.10.1).
    ///
    /// Payload (positional `MessagePack`): `old_deadline_unix: u64`,
    /// `new_deadline_unix: u64`, `proposal_id: [u8; 32]`,
    /// `consenting_members: Vec<String>`. See [`crate::payload`].
    TtlExtended,
    /// No code appends this leaf: spec 05 §5.10.1 step 6
    /// says no Commit carries one (an extension short of an approval never
    /// executes and nothing records it). The variant keeps tag 63 because
    /// spec 25 Vector 32 lists the tag in the closed event-type taxonomy.
    TtlExtensionRejected,

    // -------------------------------------------------------------------
    // Content-access governance event types (ADR-031 §3; §5). Pairs with
    // the existing [`EventType::AccessRestored`] variant.
    // -------------------------------------------------------------------
    /// Read or write access was revoked (`RevokeReadAccess` /
    /// `RevokeWriteAccess`; payload: `target_did`, `scope`).
    AccessRevoked,

    // -------------------------------------------------------------------
    // Economic event types (§19.6.1; ADR-031 §3).
    // -------------------------------------------------------------------
    /// A spend was approved (`ApproveSpend` governance action).
    ///
    /// Payload (positional `MessagePack`): `spender: String`,
    /// `amount: u64`, `purpose: String`. See [`crate::payload`].
    SpendApproved,
    /// A payment capture failed (§19.6.1; payload: cost and capture-failure
    /// detail).
    PaymentCaptureFailed,

    // -------------------------------------------------------------------
    // Consequence-enforcement event types (phase-4 trust engine; §7.3.7).
    // `actor_did` = the consequence-enforcement system actor.
    // -------------------------------------------------------------------
    /// A consequence-enforcement rule trigger fired (§7.3.7; payload:
    /// `member_did`, `rule_index`, `trigger_kind`, `action_type`).
    ConsequenceTriggered,
    /// A consequence action was applied (§7.3.7; payload as above).
    ConsequenceEnforced,
    /// Consequence enforcement failed, e.g. member departed mid-flight
    /// (§7.3.7; payload as above).
    ConsequenceEnforcementFailed,
    /// A consequence-enforcement failure escalated to `SuspendAll`
    /// (§7.3.7; payload as above).
    ConsequenceEscalatedToSuspendAll,

    // -------------------------------------------------------------------
    // MLS commit-broadcast reconciliation outcomes (§9.9.4). Pairs with
    // [`EventType::CommitBroadcasted`] / [`EventType::CommitBroadcastPending`].
    // -------------------------------------------------------------------
    /// A deferred commit broadcast succeeded (§9.9.4; payload: `operation`,
    /// `attempts`).
    CommitBroadcastSucceeded,
    /// A deferred commit broadcast permanently failed (§9.9.4; payload:
    /// `operation`, `reason`, `attempts`).
    CommitBroadcastFailed,

    // -------------------------------------------------------------------
    // Compromise-recovery event type (§9.12 step 2 "MLS Update in all
    // active contexts"). Distinct from the ADR-007 sender-key
    // [`EventType::KeyEpochAdvance`]: this records an MLS *group*-epoch
    // advance (Update + self-Commit, broadcast to members) performed during
    // trust recovery. `actor_did = "system:recovery"`.
    // -------------------------------------------------------------------
    /// An MLS group-epoch advance was performed during trust recovery
    /// (§9.12 step 2).
    ///
    /// Payload (positional `MessagePack`): `old_epoch: u64`,
    /// `new_epoch: u64`. See [`crate::payload`].
    RecoveryEpochAdvanced,

    // -------------------------------------------------------------------
    // App-sandbox binding lifecycle (§8; "App binding and unbinding events
    // are visible in the event log"). Parameters live in [`EventPayload`].
    // -------------------------------------------------------------------
    /// An app was bound to a context (§8).
    ///
    /// Payload (positional `MessagePack`): `app_did: String`,
    /// `app_name: String`, `app_version: String`,
    /// `capabilities: Vec<String>`. See [`crate::payload`].
    AppBound,
    /// An app was unbound from a context (§8).
    ///
    /// Payload (positional `MessagePack`): `app_did: String`. See
    /// [`crate::payload`].
    AppUnbound,

    // -------------------------------------------------------------------
    // Cross-context outlet-call saga event types (ADR-011 Amendment §6
    // carve-out; `.docs/adrs/phase-2.md`). UNLIKE the intra-context,
    // per-author `OutletInvoked` emission (excluded as non-convergent under
    // the §2 per-author exclusion), the cross-context outlet-call saga records
    // these WITHIN the saga's MLS-Commit phase: they are commit-ordered,
    // convergent, durable leaves — every honest member processing the same
    // saga commit produces the byte-identical leaf (committer-assigned
    // timestamp drawn from B's signed `CrossContextOutletReceipt`). The
    // committed-side event id is itself a signed receipt field, so the
    // record is canonical by design. See spec §6.2.4 "Dual event-log
    // recording".
    // -------------------------------------------------------------------
    /// A cross-context outlet call was recorded on the CALLER side (spec
    /// §6.2.4 "Dual event-log recording"; ADR-011 Amendment §6 carve-out).
    ///
    /// A convergent, commit-ordered durable leaf — NOT a per-author-excluded
    /// event. Emitted by the caller-side actor at Commit-A referencing the
    /// target context id and the same `nonce` as the target's
    /// [`EventType::OutletInvoked`] record, so an auditor joins the two into one
    /// provenance edge. The committer-assigned leaf timestamp is the target's
    /// signed-receipt `timestamp_ms` (B's staged Prepare-B instant), so two
    /// honest members reconstruct the identical leaf.
    CrossContextOutletInvoked,
    /// A one-sided cross-context saga commit was made durably auditable (spec
    /// §6.2.4 "Dual event-log recording"; ADR-011 Amendment §6 carve-out).
    ///
    /// A convergent, commit-ordered durable leaf — NOT a per-author-excluded
    /// event. Emitted on a `NeedsRepair` outcome into each available side's
    /// log, recording which side committed, the `SagaId`, the `nonce`, and the
    /// committed-side event id (a signed `CrossContextDivergenceMarker`
    /// payload). The committer-assigned leaf timestamp is the target's staged
    /// `recorded_timestamp_ms` (the same convergent instant the committed-side
    /// [`EventType::OutletInvoked`] leaf carries), so the marker leaf is
    /// byte-identical across honest members.
    CrossContextDivergenceMarker,
    /// The pseudonym rotation policy was set, changed or removed
    /// (`ModifyPseudonymRotationPolicy`, ADR-031 §3; spec 09 §9.10.4.1).
    PseudonymRotationPolicyModified,
    /// A checkpoint Commit recorded a quorum-signed checkpoint (ADR-066
    /// decision 24; `07-trust-validation-and-capabilities.md` §7.3.1.1 step
    /// 1.6, "With a checkpoint"). Tag 79.
    ///
    /// No code builds or reads its payload yet.
    // Stub — see SCP-337
    Checkpoint,
    /// A key-position Commit recorded one identity's key position after the
    /// Commit's last `KeyHistoryAdvance` for it (ADR-066 decision 40;
    /// `09-security-model.md` §9.7.1, "Where advances ride"). Tag 80.
    ///
    /// Payload: [`crate::payload::KeyPositionRecordedPayload`].
    KeyPositionRecorded,
}

// ---------------------------------------------------------------------------
// EventPayload
// ---------------------------------------------------------------------------

/// Type-specific data carried by an event.
///
/// Phase 2 stores the payload as opaque bytes. Future phases will introduce
/// structured payload variants per `EventType`.
///
/// [`Default`] yields an empty payload (`data == []`), the canonical
/// representation for non-parameterized events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPayload {
    /// Opaque payload data. Interpretation depends on the event type.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

/// A protocol event in the context event log.
///
/// Each event records a single protocol action: who did it (`actor_did`), what
/// they did (`event_type` + `payload`), when (`timestamp`), the position in
/// the log (`sequence`), a hash-chain link to the previous event
/// (`prev_hash`), and an Ed25519 signature over the event content.
///
/// See ADR-011 acceptance criterion 1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// The type of protocol action this event represents.
    pub event_type: EventType,
    /// The DID of the actor who produced this event.
    pub actor_did: DID,
    /// Unix timestamp (seconds) when the event was created.
    pub timestamp: u64,
    /// Monotonic event sequence number within this log (0-indexed).
    pub sequence: u64,
    /// Type-specific event data.
    pub payload: EventPayload,
    /// SHA-256 hash of the previous event (hash chain). For the first event,
    /// this is `[0u8; 32]` (the genesis sentinel).
    pub prev_hash: [u8; 32],
    /// Ed25519 signature over the serialized event content (all fields except
    /// `signature` itself).
    #[serde(with = "serde_bytes")]
    pub signature: Ed25519Signature,
}

// ---------------------------------------------------------------------------
// EventLogError
// ---------------------------------------------------------------------------

/// Errors produced by event log operations.
#[derive(Debug, thiserror::Error)]
pub enum EventLogError {
    /// The event's `prev_hash` does not match the hash of the last leaf in
    /// the log.
    #[error("hash chain broken: prev_hash mismatch at sequence {sequence}")]
    PrevHashMismatch {
        /// The sequence number of the event being appended.
        sequence: u64,
    },

    /// The event's Ed25519 signature is invalid.
    #[error("invalid event signature at sequence {sequence}: {reason}")]
    InvalidSignature {
        /// The sequence number of the event being appended.
        sequence: u64,
        /// Human-readable reason for the failure.
        reason: String,
    },

    /// Serialization of the event failed.
    #[error("event serialization failed: {0}")]
    SerializationFailed(String),

    /// The event sequence number does not match the expected next sequence.
    #[error("sequence mismatch: expected {expected}, got {actual}")]
    SequenceMismatch {
        /// The expected next sequence number.
        expected: u64,
        /// The actual sequence number on the event.
        actual: u64,
    },

    /// The requested leaf index is out of bounds.
    #[error("leaf index {index} out of bounds (log has {count} leaves)")]
    LeafIndexOutOfBounds {
        /// The requested leaf index.
        index: u64,
        /// The total number of leaves in the log.
        count: u64,
    },

    /// The event log is empty.
    #[error("event log is empty")]
    EmptyLog,

    /// An absence proof was requested for an event the log holds at its
    /// `sequence` (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of
    /// absence").
    #[error("absence proof requested for an event the log holds at its sequence")]
    AbsenceProofForPresentEvent,

    /// A proof was requested at a tree size larger than the log.
    #[error("tree size {tree_size} exceeds the log's {len} leaves")]
    TreeSizeBeyondLog {
        /// The requested tree size.
        tree_size: u64,
        /// The number of leaves the log holds.
        len: u64,
    },

    /// An absence claim's event bytes are not `rmp_serde` of the `Event` they
    /// decode to (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of
    /// absence").
    #[error("absence claim event bytes are not canonical rmp_serde(Event)")]
    ClaimEventNotCanonical,

    /// An absence claim's event bytes are canonical in the other leaf form
    /// than the one the log holds (`07-trust-validation-and-capabilities.md`
    /// §7.3.1, "The form of E").
    #[error("absence claim event is in the {claim:?} leaf form; the log holds the {log:?} form")]
    ClaimEventWrongLeafForm {
        /// The form the claim's bytes are canonical in.
        claim: LeafForm,
        /// The form the log holds.
        log: LeafForm,
    },

    /// An append offered an event of another leaf form than the log holds.
    #[error("append of a {offered:?}-form leaf to a log of the {log:?} form")]
    LeafFormMismatch {
        /// The form of the offered event.
        offered: LeafForm,
        /// The form the log holds.
        log: LeafForm,
    },

    /// A proof was requested on a log that a prune renumbering the retained
    /// events produced (`07-trust-validation-and-capabilities.md` §7.3.1, "A
    /// log a renumbering prune produced").
    // Stub — see SCP-337
    #[error("the event log was renumbered by a prune, so no proof holds against its heads")]
    LogRenumberedByPrune,

    /// The key custody call that signs a checkpoint failed. The bridges report
    /// the code `scp_protocol::error_codes::custody_failure_code` assigns to the
    /// failure's kind.
    #[error(transparent)]
    Custody(#[from] scp_crypto::CustodyFailure),

    /// An `OutletInvokedEvent` whose recorded `chunks_billed` does not match
    /// the value derivable from the manifest root, the sealed chunk sequence,
    /// and the cancel-ack sequence is a wire-layer rejection — the event is
    /// refused at log-insert time, not accepted-and-flagged (§5.4.5).
    #[error(
        "OutletInvokedEvent.chunks_billed mismatch (§5.4.5): recorded={recorded}, \
         reference={reference}"
    )]
    ChunksBilledMismatch {
        /// Recorded value carried by the rejected event.
        recorded: u32,
        /// Reference count derived from the chunk manifest +
        /// cancel-ack sequence by
        /// `scp_runtime_types::context::outlets::stream::compute_chunks_billed_ref`.
        reference: u32,
    },
}

// ---------------------------------------------------------------------------
// LeafForm
// ---------------------------------------------------------------------------

/// The form of a log's leaves (`07-trust-validation-and-capabilities.md`
/// §7.3.1, "The form of E"). A log holds one form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafForm {
    /// The `"SCP-EVENT-V2:"` leaf [`leaf::Event`], the 9-element array of
    /// §7.3.1.1 "The leaf bound".
    Current,
    /// The retired `"SCP-EVENT-V1:"` crate-root [`Event`], a 7-element array.
    // Stub — see SCP-336
    Retired,
}

/// Whether a prune renumbered a log's retained events
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "A log a renumbering
/// prune produced").
///
/// The prune that renumbers writes [`Self::RenumberedByPrune`] in the stored
/// log's `head` in the put that commits the pruned log, and a load reads it
/// back (`17-persistence-and-storage.md` §17.3, "Merkle event log entries");
/// it is never inferred from the entries.
// Stub — see SCP-337
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum LogNumbering {
    /// No prune renumbered the log: every entry keeps its `sequence`.
    #[default]
    Original,
    /// A prune renumbered and re-chained the retained events, so every
    /// proof on the log is refused with [`EventLogError::LogRenumberedByPrune`].
    RenumberedByPrune,
}

/// The head a verifier checks a proof against: the leaf form, the leaf count
/// and the RFC 6962 root of one log (`07-trust-validation-and-capabilities.md`
/// §7.3.1, "The form of E").
///
/// The root does not commit the form, so the form travels in the head and a
/// verifier never takes it from a separate argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogHead {
    /// The form of the log's leaves.
    pub form: LeafForm,
    /// The number of leaves at the head.
    pub tree_size: u64,
    /// The RFC 6962 Merkle root over those leaves.
    pub root: [u8; 32],
}

// ---------------------------------------------------------------------------
// EventLog
// ---------------------------------------------------------------------------

/// An append-only Merkle tree for a single SCP context.
///
/// The tree follows the Certificate Transparency (RFC 6962) structure:
/// - `leaves` stores SHA-256 hashes of serialized events (layer 0).
/// - `tree` stores interior node layers, where each node is the SHA-256 hash
///   of its two children's concatenated hashes.
/// - The Merkle root is always the single element at the top layer.
///
/// Event payloads are stored alongside hashes for retrieval and provenance
/// verification. See issue #303.
///
/// See ADR-011 acceptance criterion 1.
pub struct EventLog {
    /// The leaf form every leaf of the log takes.
    leaf_form: LeafForm,
    /// Whether a prune renumbered the log's retained events.
    // Stub — see SCP-337
    numbering: LogNumbering,
    /// SHA-256 hashes of serialized events, in append order.
    leaves: Vec<[u8; 32]>,
    /// Interior node layers. `tree[0]` is the first interior layer above
    /// leaves, `tree[1]` is the next level up, etc. The root is at the top.
    tree: Vec<Vec<[u8; 32]>>,
    /// The context this event log belongs to.
    context_id: ContextId,
    /// Full event payloads stored alongside leaf hashes, indexed by sequence.
    /// Enables `get_event` and `query_events` retrieval (#303, #330).
    events: Vec<Event>,
}

impl EventLog {
    /// Creates a new empty event log of the retired [`LeafForm::Retired`]
    /// form, whose leaves are the crate-root [`Event`].
    // Stub — see SCP-336
    #[must_use]
    pub const fn new(context_id: ContextId) -> Self {
        Self {
            leaf_form: LeafForm::Retired,
            numbering: LogNumbering::Original,
            leaves: Vec::new(),
            tree: Vec::new(),
            context_id,
            events: Vec::new(),
        }
    }

    /// Creates a new empty event log of the [`LeafForm::Current`] form, whose
    /// leaves are [`leaf::Event`] and which [`tree::append_leaf`] extends.
    #[must_use]
    pub const fn new_current_form(context_id: ContextId) -> Self {
        Self {
            leaf_form: LeafForm::Current,
            numbering: LogNumbering::Original,
            leaves: Vec::new(),
            tree: Vec::new(),
            context_id,
            events: Vec::new(),
        }
    }

    /// Rebuilds a log from its stored entries, appending each through
    /// [`tree::append_unsigned_event`], with the [`LogNumbering`] the store
    /// recorded beside them, so the refusal of proofs on a renumbered log
    /// survives a restart (`07-trust-validation-and-capabilities.md` §7.3.1,
    /// "A log a renumbering prune produced").
    ///
    /// # Errors
    ///
    /// Returns the first error [`tree::append_unsigned_event`] returns: an
    /// entry whose `sequence` or `prev_hash` breaks the chain.
    pub fn from_stored_entries(
        context_id: ContextId,
        entries: &[Event],
        numbering: LogNumbering,
    ) -> Result<Self, EventLogError> {
        let mut log = Self::new(context_id);
        for event in entries {
            tree::append_unsigned_event(&mut log, event)?;
        }
        log.numbering = numbering;
        Ok(log)
    }

    /// Returns the leaf form every leaf of the log takes.
    #[must_use]
    pub const fn leaf_form(&self) -> LeafForm {
        self.leaf_form
    }

    /// Returns whether a prune renumbered the log's retained events.
    // Stub — see SCP-337
    #[must_use]
    pub const fn numbering(&self) -> LogNumbering {
        self.numbering
    }

    /// Returns whether a prune that renumbered the retained events produced
    /// this log.
    // Stub — see SCP-337
    #[must_use]
    pub const fn renumbered_by_prune(&self) -> bool {
        matches!(self.numbering, LogNumbering::RenumberedByPrune)
    }

    /// Records that a prune renumbering the retained events produced this log,
    /// so every proof on it is refused with
    /// [`EventLogError::LogRenumberedByPrune`].
    // Stub — see SCP-337
    pub const fn mark_renumbered_by_prune(&mut self) {
        self.numbering = LogNumbering::RenumberedByPrune;
    }

    /// Returns the context ID this event log belongs to.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the leaf hashes in append order.
    #[must_use]
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }

    /// Returns the interior node layers.
    #[must_use]
    pub fn tree_layers(&self) -> &[Vec<[u8; 32]>] {
        &self.tree
    }

    /// Returns the stored events.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Returns the full event at the given sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`EventLogError::LeafIndexOutOfBounds`] if `sequence` is
    /// greater than or equal to the number of events.
    /// Returns [`EventLogError::EmptyLog`] if the log has no events.
    pub fn get_event(&self, sequence: u64) -> Result<&Event, EventLogError> {
        if self.events.is_empty() {
            return Err(EventLogError::EmptyLog);
        }
        let idx = usize::try_from(sequence).map_err(|_| EventLogError::LeafIndexOutOfBounds {
            index: sequence,
            count: self.events.len() as u64,
        })?;
        self.events
            .get(idx)
            .ok_or(EventLogError::LeafIndexOutOfBounds {
                index: sequence,
                count: self.events.len() as u64,
            })
    }

    /// Stores a full event payload alongside the leaf hash.
    ///
    /// Called by [`tree::append`] and [`tree::append_unsigned_event`]
    /// after the event passes verification.
    pub(crate) fn push_event(&mut self, event: Event) {
        self.events.push(event);
    }

    /// Pushes a pre-computed leaf hash into the log and rebuilds the tree.
    ///
    /// This is used by [`checkpoint::TruncatedEventLog`] to reconstruct a
    /// tail log from existing leaf hashes without re-verifying events.
    /// It bypasses event verification and signature checking.
    ///
    /// Also used by FFI bridges to populate the UCAN-state `EventLog` from
    /// `ContextManager` event entries, enabling Merkle inclusion proofs
    /// (e.g., `prove_inclusion`) against the same tree that tracks lifecycle
    /// events.
    ///
    /// # Safety (logical)
    ///
    /// The caller is responsible for ensuring the leaf hash was computed
    /// from a verified event. Injecting arbitrary hashes produces Merkle
    /// proofs for events that never occurred. Only call with hashes from
    /// trusted sources (e.g., `ContextManager`'s `MerkleEventLogProvider`).
    #[doc(hidden)]
    pub fn push_leaf_raw(&mut self, leaf_hash: [u8; 32]) {
        self.leaves.push(leaf_hash);
        self.rebuild_tree();
    }

    /// Rebuilds the interior tree from the current leaf layer.
    ///
    /// Called after `push_leaf_raw` to maintain tree invariants.
    /// Delegates to the `tree` module's recompute logic via a full rebuild.
    fn rebuild_tree(&mut self) {
        // Use tree::recompute_raw which handles the full recompute.
        tree::recompute_raw(self);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn event_type_serialization_roundtrip_all_variants() {
        // Round-trips every variant of the closed taxonomy through serde JSON.
        // The 79-variant count and wire-distinctness are pinned separately in
        // `event_type_taxonomy_is_closed_at_79_distinct_variants`.
        for event_type in all_event_types() {
            let json = serde_json::to_string(&event_type).expect("serialize");
            let deserialized: EventType = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(
                event_type, deserialized,
                "round-trip mismatch for {event_type:?}"
            );
        }
    }
    /// Returns the complete closed `EventType` taxonomy in ADR declaration
    /// order. The macro also emits a `match` over the same names with no
    /// wildcard arm, so a variant missing from this list fails to compile.
    fn all_event_types() -> Vec<EventType> {
        macro_rules! exhaustive_list {
            ($($variant:ident),+ $(,)?) => {{
                let _exhaustive = |event_type: EventType| match event_type {
                    $(EventType::$variant => ()),+
                };
                vec![$(EventType::$variant),+]
            }};
        }
        exhaustive_list![
            ContextCreated,
            ContextClosing,
            ContextClosed,
            ContextExpired,
            MemberJoined,
            MemberLeft,
            RoleAssigned,
            TokenRevoked,
            MessageSent,
            OutletRegistered,
            OutletUpdated,
            OutletInvoked,
            OutletVerified,
            OutletInterfaceEstablished,
            GovernanceAction,
            ConsistencyCheckpoint,
            MemberBlocked,
            KeyEpochAdvance,
            MediaSessionStarted,
            MediaSessionEnded,
            PaymentReceived,
            EconomicPolicyChanged,
            EconomicPolicyApplied,
            SpendingUcanGranted,
            SpendingUcanRevoked,
            GovernanceProposalCreated,
            GovernanceVoteCast,
            GovernanceVoteWithdrawn,
            GovernanceProposalResolved,
            GovernanceConflictDetected,
            GovernanceConflictResolved,
            GovernanceDeadlockRecovery,
            GovernanceActionExecuted,
            ProvenanceAttached,
            ProvenanceReceived,
            AdminTransferred,
            CeilingModified,
            GovernanceProposalRecorded,
            ThresholdModified,
            SignerAdded,
            SignerRemoved,
            ChildContextCreated,
            ContextPromoted,
            ContentKeysRotated,
            MemberReset,
            MemberSuspended,
            MemberSuspendedAll,
            MemberUnblocked,
            AccessRestored,
            GovernanceReconfigured,
            GovernanceFreezeExpired,
            HardRateLimitModified,
            EconomicPolicyLocked,
            ContextMigrationStarted,
            OutletRemoved,
            PruningPolicyModified,
            CommitBroadcasted,
            CommitBroadcastPending,
            ContextTombstoned,
            ContextMigrationCancelled,
            TtlExtended,
            TtlExtensionRejected,
            AccessRevoked,
            SpendApproved,
            PaymentCaptureFailed,
            ConsequenceTriggered,
            ConsequenceEnforced,
            ConsequenceEnforcementFailed,
            ConsequenceEscalatedToSuspendAll,
            CommitBroadcastSucceeded,
            CommitBroadcastFailed,
            RecoveryEpochAdvanced,
            AppBound,
            AppUnbound,
            CrossContextOutletInvoked,
            CrossContextDivergenceMarker,
            PseudonymRotationPolicyModified,
            Checkpoint,
            KeyPositionRecorded,
        ]
    }

    /// The repository root.
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("scp-event-log sits at crates/scp-event-log")
            .to_path_buf()
    }

    /// Spec 25, whose Vector 32 carries the normative `EventType` tag table. Read
    /// when the test runs, because CI runs `main`'s compiled tests on a change
    /// that edits only specs.
    fn spec_25() -> String {
        std::fs::read_to_string(workspace_root().join(".docs/specs/25-test-vectors.md"))
            .expect("spec 25 is readable")
    }

    /// Parses the rows of Vector 32's `EventType` tag table into
    /// `(tag, variant name)` pairs; a retired tag maps to `None`.
    fn spec_tag_table(spec: &str) -> Vec<(u16, Option<String>)> {
        let start = spec
            .find("| Tag | `EventType` variant |")
            .expect("spec 25 Vector 32 carries the EventType tag table");
        spec[start..]
            .lines()
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
                let tag = cells[0].parse::<u16>().expect("tag cell is a u16");
                let name = (cells[1] != "retired").then(|| cells[1].trim_matches('`').to_owned());
                (tag, name)
            })
            .collect()
    }

    /// Checks `table` against `event_type_tag` in both directions: the rows
    /// run 0..=max in order, every variant's tag row names that variant, and
    /// every named row is a variant carrying that tag.
    fn check_tag_table(table: &[(u16, Option<String>)]) -> Result<(), String> {
        for (index, (tag, _)) in table.iter().enumerate() {
            if usize::from(*tag) != index {
                return Err(format!("row {index} carries tag {tag}"));
            }
        }
        for event_type in all_event_types() {
            let tag = crate::tree::event_type_tag(&event_type);
            let name = serde_json::to_value(event_type).expect("serialize");
            let row = table.get(usize::from(tag)).and_then(|(_, n)| n.as_deref());
            if row != name.as_str() {
                return Err(format!(
                    "{event_type:?} has tag {tag} but the table row is {row:?}"
                ));
            }
        }
        for (tag, name) in table {
            if let Some(name) = name {
                let event_type: EventType =
                    serde_json::from_value(serde_json::Value::String(name.clone()))
                        .map_err(|_| format!("table row {tag} names unknown variant {name}"))?;
                if crate::tree::event_type_tag(&event_type) != *tag {
                    return Err(format!(
                        "table row {tag} names {name}, which has another tag"
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn spec_25_tag_table_matches_event_type_tag() {
        let table = spec_tag_table(&spec_25());
        assert_eq!(check_tag_table(&table), Ok(()));
    }

    #[test]
    fn spec_25_tag_table_check_rejects_a_missing_or_wrong_row() {
        let table = spec_tag_table(&spec_25());
        let mut missing_last = table.clone();
        missing_last.pop();
        assert!(check_tag_table(&missing_last).is_err());
        let mut wrong_name = table.clone();
        wrong_name[78].1 = Some("CrossContextDivergenceMarker".to_owned());
        assert!(check_tag_table(&wrong_name).is_err());
        let mut retired_live = table.clone();
        retired_live[78].1 = None;
        assert!(check_tag_table(&retired_live).is_err());
        let mut unknown = table;
        unknown[59].1 = Some("PseudonymAnnounced".to_owned());
        assert!(check_tag_table(&unknown).is_err());
    }

    #[test]
    fn event_type_taxonomy_is_closed_at_79_distinct_variants() {
        // Pins the closed-set count and asserts wire-distinctness, independent
        // of the round-trip test (which would otherwise exceed the function
        // line limit).
        let event_types = all_event_types();
        assert_eq!(
            event_types.len(),
            79,
            "closed EventType taxonomy must enumerate exactly 79 variants"
        );

        let mut serialized: Vec<String> = event_types
            .iter()
            .map(|et| serde_json::to_string(et).expect("serialize"))
            .collect();
        serialized.sort();
        serialized.dedup();
        assert_eq!(
            serialized.len(),
            79,
            "all 79 EventType variants must serialize to distinct values"
        );
    }

    #[test]
    fn governance_event_types_are_distinct() {
        // Verify the 8 new governance event types serialize to unique strings.
        let governance_types = [
            EventType::GovernanceProposalCreated,
            EventType::GovernanceVoteCast,
            EventType::GovernanceVoteWithdrawn,
            EventType::GovernanceProposalResolved,
            EventType::GovernanceConflictDetected,
            EventType::GovernanceConflictResolved,
            EventType::GovernanceDeadlockRecovery,
            EventType::GovernanceActionExecuted,
        ];

        let serialized: Vec<String> = governance_types
            .iter()
            .map(|et| serde_json::to_string(et).unwrap())
            .collect();

        // All must be unique.
        let mut unique = serialized.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            serialized.len(),
            unique.len(),
            "governance event types must serialize to unique values"
        );

        // None should equal the legacy GovernanceAction variant.
        let legacy = serde_json::to_string(&EventType::GovernanceAction).unwrap();
        for s in &serialized {
            assert_ne!(
                s, &legacy,
                "governance event type must not collide with legacy GovernanceAction"
            );
        }
    }
}
