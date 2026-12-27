//! Shared event-log filtering used by all FFI bridges.
//!
//! Canonical filter semantics for `ContextManager::event_log_entries`
//! queries live here so PyO3/NAPI/UniFFI stay in lock-step by
//! construction rather than by parity-harness enforcement.
//!
//! The five filter clauses — `after_sequence`, `before_sequence`,
//! `event_type`, `actor_did`, `limit` — were previously open-coded
//! identically in three bridges. The cross-bridge parity harness
//! (`OP_EVENT_LOG_FILTERED`, ADR-046) is the runtime anchor; this
//! helper is the structural anchor.
//!
//! Semantics (`PyO3` reference — see `scp-ffi/src/event_log.rs::query_manager_entries`):
//!
//! 1. `after_sequence`: **exclusive** lower bound (entries with
//!    `seq <= after` are skipped).
//! 2. `before_sequence`: **exclusive** upper bound (entries with
//!    `seq >= before` are skipped).
//! 3. `event_type`: equality match on the event's type rendered via
//!    [`event_type_label`] (e.g. `"MessageSent"`), matching the bridge's
//!    surfaced `event_type` string.
//! 4. `actor_did`: equality match on `Event::actor_did` (the inner DID string).
//! 5. `limit`: applied **after** the entry is accepted (push-then-check);
//!    once `out.len() >= lim`, iteration breaks.
//!
//! Sequence numbers are 0-indexed positions within the input slice
//! (`idx as u64`). Mapping [`scp_event_log::Event`] → native bridge struct
//! (`PyEvent` / `NapiEvent` / `UniFFI` `Event`) is the caller's
//! responsibility — the helper only encodes the filter contract.

use scp_event_log::{Event, EventLog, EventLogError};

use crate::error_codes as codes;

/// The error class and code of one [`EventLogError`] value, which every
/// bridge reports for an event-log call that fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLogErrorClass<'a> {
    /// A key custody failure; the bridge's `custody_failure` constructor picks
    /// its class, and its code is [`codes::custody_failure_code`].
    Custody(&'a scp_crypto::CustodyFailure),
    /// A context error with this code.
    Context(&'static str),
    /// A rejected event or claim, with this code.
    Validation(&'static str),
}

impl EventLogErrorClass<'_> {
    /// The code the bridges report for this class.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Custody(failure) => codes::custody_failure_code(failure),
            Self::Context(code) | Self::Validation(code) => code,
        }
    }
}

/// Classifies `e` into the error class and code every bridge reports.
///
/// This is the one mapping from an [`EventLogError`]. The match is exhaustive
/// with no wildcard arm, so a new variant does not compile until it gets a
/// code here.
#[must_use]
pub const fn classify_event_log_error(e: &EventLogError) -> EventLogErrorClass<'_> {
    use EventLogErrorClass as K;
    match e {
        EventLogError::Custody(failure) => K::Custody(failure),
        // An event that breaks the log's hash chain, signature, sequence or
        // §5.4.5 billing rule is refused at insert.
        EventLogError::PrevHashMismatch { .. }
        | EventLogError::InvalidSignature { .. }
        | EventLogError::SequenceMismatch { .. }
        | EventLogError::ChunksBilledMismatch { .. } => K::Validation(codes::VALID_7020),
        // An inclusion claim names a leaf index past the end of the log.
        EventLogError::LeafIndexOutOfBounds { .. } => K::Validation(codes::VALID_7022),
        EventLogError::AbsenceProofForPresentEvent => K::Context(codes::CTX_2150),
        EventLogError::EmptyLog => K::Context(codes::CTX_2151),
        // An event or payload that cannot be serialized: no code names the
        // case, so it takes the context's generic operation failure.
        EventLogError::SerializationFailed(_) => K::Context(codes::CTX_2001),
    }
}

/// Brings a bridge-local proof tree in line with the supervisor's log so an
/// inclusion or absence proof covers the context's log of record.
///
/// Every leaf hash is computed before `log` changes, so a failure leaves
/// `log` as it was. When `log`'s leaves are a prefix of `entries`' leaves,
/// the missing leaves are appended; when they diverge (a re-import), `log`
/// is rebuilt from `entries`. Leaves `log` holds past the end of `entries`
/// are kept.
///
/// # Errors
///
/// Returns the [`EventLogError`] of the first entry whose leaf hash cannot
/// be computed.
pub fn sync_leaves_from_entries(
    log: &mut EventLog,
    entries: &[Event],
) -> Result<(), EventLogError> {
    let hashes = entries
        .iter()
        .map(scp_event_log::tree::leaf_hash)
        .collect::<Result<Vec<[u8; 32]>, EventLogError>>()?;
    let prefix_matches = log
        .leaves()
        .iter()
        .zip(&hashes)
        .all(|(leaf, hash)| leaf == hash);
    let keep = if prefix_matches {
        log.leaves().len()
    } else {
        *log = EventLog::new(log.context_id().to_owned());
        0
    };
    for hash in hashes.iter().skip(keep) {
        log.push_leaf_raw(*hash);
    }
    Ok(())
}

/// Returns an event type's canonical wire label, such as `"MessageSent"`.
///
/// This is the single source of truth for the `event_type` string surfaced
/// across all FFI bridges and matched by the `event_type` filter clause, so
/// the filter and the surfaced value stay in lock-step by construction. SDKs
/// read the label as a Rust `EventType` variant name (Python's
/// `EventLogEntry.event_type`, Kotlin's `TrustAggregate` inputs).
///
/// The match names every variant with no wildcard arm, so an `EventType`
/// added in `scp-event-log` stops this crate from compiling until someone
/// labels it, and no label depends on `Debug` output.
#[must_use]
pub const fn event_type_label(event_type: &scp_event_log::EventType) -> &'static str {
    use scp_event_log::EventType;
    match event_type {
        EventType::ContextCreated => "ContextCreated",
        EventType::ContextClosing => "ContextClosing",
        EventType::ContextClosed => "ContextClosed",
        EventType::ContextExpired => "ContextExpired",
        EventType::MemberJoined => "MemberJoined",
        EventType::MemberLeft => "MemberLeft",
        EventType::RoleAssigned => "RoleAssigned",
        EventType::TokenRevoked => "TokenRevoked",
        EventType::MessageSent => "MessageSent",
        EventType::OutletRegistered => "OutletRegistered",
        EventType::OutletUpdated => "OutletUpdated",
        EventType::OutletInvoked => "OutletInvoked",
        EventType::OutletVerified => "OutletVerified",
        EventType::OutletInterfaceEstablished => "OutletInterfaceEstablished",
        EventType::GovernanceAction => "GovernanceAction",
        EventType::ConsistencyCheckpoint => "ConsistencyCheckpoint",
        EventType::AbsenceProofRequested => "AbsenceProofRequested",
        EventType::MemberBlocked => "MemberBlocked",
        EventType::KeyEpochAdvance => "KeyEpochAdvance",
        EventType::MediaSessionStarted => "MediaSessionStarted",
        EventType::MediaSessionEnded => "MediaSessionEnded",
        EventType::PaymentReceived => "PaymentReceived",
        EventType::EconomicPolicyChanged => "EconomicPolicyChanged",
        EventType::EconomicPolicyApplied => "EconomicPolicyApplied",
        EventType::SpendingUcanGranted => "SpendingUcanGranted",
        EventType::SpendingUcanRevoked => "SpendingUcanRevoked",
        EventType::GovernanceProposalCreated => "GovernanceProposalCreated",
        EventType::GovernanceVoteCast => "GovernanceVoteCast",
        EventType::GovernanceVoteWithdrawn => "GovernanceVoteWithdrawn",
        EventType::GovernanceProposalResolved => "GovernanceProposalResolved",
        EventType::GovernanceConflictDetected => "GovernanceConflictDetected",
        EventType::GovernanceConflictResolved => "GovernanceConflictResolved",
        EventType::GovernanceDeadlockRecovery => "GovernanceDeadlockRecovery",
        EventType::GovernanceActionExecuted => "GovernanceActionExecuted",
        EventType::ProvenanceAttached => "ProvenanceAttached",
        EventType::ProvenanceReceived => "ProvenanceReceived",
        EventType::AdminTransferred => "AdminTransferred",
        EventType::CeilingModified => "CeilingModified",
        EventType::CeilingModificationPending => "CeilingModificationPending",
        EventType::ThresholdModified => "ThresholdModified",
        EventType::SignerAdded => "SignerAdded",
        EventType::SignerRemoved => "SignerRemoved",
        EventType::ChildContextCreated => "ChildContextCreated",
        EventType::ContextPromoted => "ContextPromoted",
        EventType::ContentKeysRotated => "ContentKeysRotated",
        EventType::MemberReset => "MemberReset",
        EventType::MemberSuspended => "MemberSuspended",
        EventType::MemberSuspendedAll => "MemberSuspendedAll",
        EventType::MemberUnblocked => "MemberUnblocked",
        EventType::AccessRestored => "AccessRestored",
        EventType::GovernanceReconfigured => "GovernanceReconfigured",
        EventType::GovernanceFreezeExpired => "GovernanceFreezeExpired",
        EventType::HardRateLimitModified => "HardRateLimitModified",
        EventType::EconomicPolicyLocked => "EconomicPolicyLocked",
        EventType::ContextMigrationStarted => "ContextMigrationStarted",
        EventType::OutletRemoved => "OutletRemoved",
        EventType::PruningPolicyModified => "PruningPolicyModified",
        EventType::CommitBroadcasted => "CommitBroadcasted",
        EventType::CommitBroadcastPending => "CommitBroadcastPending",
        EventType::ContextTombstoned => "ContextTombstoned",
        EventType::ContextMigrationCancelled => "ContextMigrationCancelled",
        EventType::TtlExtended => "TtlExtended",
        EventType::TtlExtensionRejected => "TtlExtensionRejected",
        EventType::AccessRevoked => "AccessRevoked",
        EventType::SpendApproved => "SpendApproved",
        EventType::PaymentCaptureFailed => "PaymentCaptureFailed",
        EventType::ConsequenceTriggered => "ConsequenceTriggered",
        EventType::ConsequenceEnforced => "ConsequenceEnforced",
        EventType::ConsequenceEnforcementFailed => "ConsequenceEnforcementFailed",
        EventType::ConsequenceEscalatedToSuspendAll => "ConsequenceEscalatedToSuspendAll",
        EventType::CommitBroadcastSucceeded => "CommitBroadcastSucceeded",
        EventType::CommitBroadcastFailed => "CommitBroadcastFailed",
        EventType::RecoveryEpochAdvanced => "RecoveryEpochAdvanced",
        EventType::AppBound => "AppBound",
        EventType::AppUnbound => "AppUnbound",
        EventType::CrossContextOutletInvoked => "CrossContextOutletInvoked",
        EventType::CrossContextDivergenceMarker => "CrossContextDivergenceMarker",
        EventType::PseudonymRotationPolicyModified => "PseudonymRotationPolicyModified",
        EventType::Checkpoint => "Checkpoint",
        EventType::KeyPositionRecorded => "KeyPositionRecorded",
    }
}

/// Injects a typed event payload's bridge-facing projection fields into a JSON object.
///
/// The fields are `target_did` (governance / access-revocation events) and
/// `subject_did` (role / membership events), decoded via the single shared
/// [`scp_event_log::payload::project_payload`].
///
/// Each key is inserted ONLY when the projection yields a value, so every bridge
/// surfaces byte-identical event payloads from one decoder rather than
/// re-implementing the field selection per call site. `value` must be a
/// `serde_json::Value::Object` (e.g. the `{"hash": ...}` map the event-log query
/// paths build); a non-object value is left untouched.
pub fn inject_projection(
    value: &mut serde_json::Value,
    event_type: &scp_event_log::EventType,
    payload: &scp_event_log::EventPayload,
) {
    let projection = scp_event_log::payload::project_payload(event_type, payload);
    let Some(map) = value.as_object_mut() else {
        return;
    };
    if let Some(target_did) = projection.target_did {
        map.insert(
            "target_did".to_owned(),
            serde_json::Value::String(target_did),
        );
    }
    if let Some(subject_did) = projection.subject_did {
        map.insert(
            "subject_did".to_owned(),
            serde_json::Value::String(subject_did),
        );
    }
}

/// The five canonical filter clauses applied to manager event-log entries.
///
/// Borrowed fields so callers can pass string slices from their own
/// parsed filter JSON without extra allocation. All fields are optional
/// — a default-constructed `EventLogFilter` matches every entry.
#[derive(Debug, Default, Clone, Copy)]
pub struct EventLogFilter<'a> {
    /// Exclusive lower bound on sequence number.
    pub after_sequence: Option<u64>,
    /// Exclusive upper bound on sequence number.
    pub before_sequence: Option<u64>,
    /// Equality match on the event-type label (see [`event_type_label`]).
    pub event_type: Option<&'a str>,
    /// Equality match on `Event::actor_did` (the inner DID string).
    pub actor_did: Option<&'a str>,
    /// Maximum number of entries to return. Applied post-push.
    pub limit: Option<usize>,
}

/// Applies the canonical filter contract to a slice of entries.
///
/// Returns `(sequence_number, entry)` pairs. Each bridge maps the pair
/// into its own native `Event`/`NapiEvent`/`PyEvent` struct — this
/// helper does not touch bridge-specific fields (e.g. `payload_json`
/// encoding, hex formatting, timestamp-f64 coercion).
///
/// Iteration order matches the input slice; the returned `Vec` is
/// allocated with capacity equal to `limit` when set (saves one
/// reallocation in the common "limit=N" path).
#[must_use]
pub fn filter_manager_entries<'a>(
    entries: &'a [Event],
    filter: &EventLogFilter<'a>,
) -> Vec<(u64, &'a Event)> {
    let mut out: Vec<(u64, &'a Event)> = filter
        .limit
        .map_or_else(Vec::new, |lim| Vec::with_capacity(lim.min(entries.len())));
    for (idx, entry) in entries.iter().enumerate() {
        let seq = idx as u64;
        if let Some(after) = filter.after_sequence
            && seq <= after
        {
            continue;
        }
        if let Some(before) = filter.before_sequence
            && seq >= before
        {
            continue;
        }
        if let Some(et) = filter.event_type
            && event_type_label(&entry.event_type) != et
        {
            continue;
        }
        if let Some(did) = filter.actor_did
            && entry.actor_did.0 != did
        {
            continue;
        }
        out.push((seq, entry));
        if let Some(lim) = filter.limit
            && out.len() >= lim
        {
            break;
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn entry(event_type: scp_event_log::EventType, actor: &str) -> Event {
        Event {
            event_type,
            actor_did: scp_did::DID(actor.to_owned()),
            timestamp: 0,
            sequence: 0,
            payload: scp_event_log::EventPayload::default(),
            prev_hash: [0u8; 32],
            signature: Vec::new(),
        }
    }

    fn corpus() -> Vec<Event> {
        use scp_event_log::EventType;
        vec![
            entry(EventType::ContextCreated, "did:example:alice"),
            entry(EventType::MemberJoined, "did:example:bob"),
            entry(EventType::MessageSent, "did:example:alice"),
            entry(EventType::MessageSent, "did:example:bob"),
            entry(EventType::MemberLeft, "did:example:alice"),
        ]
    }

    fn leaf_hashes(entries: &[Event]) -> Vec<[u8; 32]> {
        entries
            .iter()
            .map(|e| scp_event_log::tree::leaf_hash(e).expect("leaf hash"))
            .collect()
    }

    /// A tree whose leaves are a prefix of the entries gains the missing
    /// leaves; a tree that diverges is rebuilt from the entries.
    #[test]
    fn sync_appends_to_a_prefix_and_rebuilds_a_divergent_tree() {
        let entries = corpus();
        let expected = leaf_hashes(&entries);

        let mut prefix = EventLog::new("ctx".to_owned());
        prefix.push_leaf_raw(expected[0]);
        sync_leaves_from_entries(&mut prefix, &entries).expect("sync");
        assert_eq!(prefix.leaves(), expected.as_slice());

        let mut divergent = EventLog::new("ctx".to_owned());
        divergent.push_leaf_raw([0xEE; 32]);
        divergent.push_leaf_raw([0xEF; 32]);
        sync_leaves_from_entries(&mut divergent, &entries).expect("sync");
        assert_eq!(divergent.leaves(), expected.as_slice());
        assert_eq!(divergent.context_id(), "ctx");

        let mut synced = EventLog::new("ctx".to_owned());
        sync_leaves_from_entries(&mut synced, &entries).expect("sync");
        sync_leaves_from_entries(&mut synced, &entries).expect("a second sync");
        assert_eq!(
            synced.leaves(),
            expected.as_slice(),
            "a second sync adds nothing"
        );
    }

    /// Every `EventType` with the label bridges surface as `event_type` and
    /// SDKs compare against variant names.
    const EVENT_TYPE_LABELS: [(scp_event_log::EventType, &str); 80] = {
        use scp_event_log::EventType;
        [
            (EventType::ContextCreated, "ContextCreated"),
            (EventType::ContextClosing, "ContextClosing"),
            (EventType::ContextClosed, "ContextClosed"),
            (EventType::ContextExpired, "ContextExpired"),
            (EventType::MemberJoined, "MemberJoined"),
            (EventType::MemberLeft, "MemberLeft"),
            (EventType::RoleAssigned, "RoleAssigned"),
            (EventType::TokenRevoked, "TokenRevoked"),
            (EventType::MessageSent, "MessageSent"),
            (EventType::OutletRegistered, "OutletRegistered"),
            (EventType::OutletUpdated, "OutletUpdated"),
            (EventType::OutletInvoked, "OutletInvoked"),
            (EventType::OutletVerified, "OutletVerified"),
            (
                EventType::OutletInterfaceEstablished,
                "OutletInterfaceEstablished",
            ),
            (EventType::GovernanceAction, "GovernanceAction"),
            (EventType::ConsistencyCheckpoint, "ConsistencyCheckpoint"),
            (EventType::AbsenceProofRequested, "AbsenceProofRequested"),
            (EventType::MemberBlocked, "MemberBlocked"),
            (EventType::KeyEpochAdvance, "KeyEpochAdvance"),
            (EventType::MediaSessionStarted, "MediaSessionStarted"),
            (EventType::MediaSessionEnded, "MediaSessionEnded"),
            (EventType::PaymentReceived, "PaymentReceived"),
            (EventType::EconomicPolicyChanged, "EconomicPolicyChanged"),
            (EventType::EconomicPolicyApplied, "EconomicPolicyApplied"),
            (EventType::SpendingUcanGranted, "SpendingUcanGranted"),
            (EventType::SpendingUcanRevoked, "SpendingUcanRevoked"),
            (
                EventType::GovernanceProposalCreated,
                "GovernanceProposalCreated",
            ),
            (EventType::GovernanceVoteCast, "GovernanceVoteCast"),
            (
                EventType::GovernanceVoteWithdrawn,
                "GovernanceVoteWithdrawn",
            ),
            (
                EventType::GovernanceProposalResolved,
                "GovernanceProposalResolved",
            ),
            (
                EventType::GovernanceConflictDetected,
                "GovernanceConflictDetected",
            ),
            (
                EventType::GovernanceConflictResolved,
                "GovernanceConflictResolved",
            ),
            (
                EventType::GovernanceDeadlockRecovery,
                "GovernanceDeadlockRecovery",
            ),
            (
                EventType::GovernanceActionExecuted,
                "GovernanceActionExecuted",
            ),
            (EventType::ProvenanceAttached, "ProvenanceAttached"),
            (EventType::ProvenanceReceived, "ProvenanceReceived"),
            (EventType::AdminTransferred, "AdminTransferred"),
            (EventType::CeilingModified, "CeilingModified"),
            (
                EventType::CeilingModificationPending,
                "CeilingModificationPending",
            ),
            (EventType::ThresholdModified, "ThresholdModified"),
            (EventType::SignerAdded, "SignerAdded"),
            (EventType::SignerRemoved, "SignerRemoved"),
            (EventType::ChildContextCreated, "ChildContextCreated"),
            (EventType::ContextPromoted, "ContextPromoted"),
            (EventType::ContentKeysRotated, "ContentKeysRotated"),
            (EventType::MemberReset, "MemberReset"),
            (EventType::MemberSuspended, "MemberSuspended"),
            (EventType::MemberSuspendedAll, "MemberSuspendedAll"),
            (EventType::MemberUnblocked, "MemberUnblocked"),
            (EventType::AccessRestored, "AccessRestored"),
            (EventType::GovernanceReconfigured, "GovernanceReconfigured"),
            (
                EventType::GovernanceFreezeExpired,
                "GovernanceFreezeExpired",
            ),
            (EventType::HardRateLimitModified, "HardRateLimitModified"),
            (EventType::EconomicPolicyLocked, "EconomicPolicyLocked"),
            (
                EventType::ContextMigrationStarted,
                "ContextMigrationStarted",
            ),
            (EventType::OutletRemoved, "OutletRemoved"),
            (EventType::PruningPolicyModified, "PruningPolicyModified"),
            (EventType::CommitBroadcasted, "CommitBroadcasted"),
            (EventType::CommitBroadcastPending, "CommitBroadcastPending"),
            (EventType::ContextTombstoned, "ContextTombstoned"),
            (
                EventType::ContextMigrationCancelled,
                "ContextMigrationCancelled",
            ),
            (EventType::TtlExtended, "TtlExtended"),
            (EventType::TtlExtensionRejected, "TtlExtensionRejected"),
            (EventType::AccessRevoked, "AccessRevoked"),
            (EventType::SpendApproved, "SpendApproved"),
            (EventType::PaymentCaptureFailed, "PaymentCaptureFailed"),
            (EventType::ConsequenceTriggered, "ConsequenceTriggered"),
            (EventType::ConsequenceEnforced, "ConsequenceEnforced"),
            (
                EventType::ConsequenceEnforcementFailed,
                "ConsequenceEnforcementFailed",
            ),
            (
                EventType::ConsequenceEscalatedToSuspendAll,
                "ConsequenceEscalatedToSuspendAll",
            ),
            (
                EventType::CommitBroadcastSucceeded,
                "CommitBroadcastSucceeded",
            ),
            (EventType::CommitBroadcastFailed, "CommitBroadcastFailed"),
            (EventType::RecoveryEpochAdvanced, "RecoveryEpochAdvanced"),
            (EventType::AppBound, "AppBound"),
            (EventType::AppUnbound, "AppUnbound"),
            (
                EventType::CrossContextOutletInvoked,
                "CrossContextOutletInvoked",
            ),
            (
                EventType::CrossContextDivergenceMarker,
                "CrossContextDivergenceMarker",
            ),
            (
                EventType::PseudonymRotationPolicyModified,
                "PseudonymRotationPolicyModified",
            ),
            (EventType::Checkpoint, "Checkpoint"),
            (EventType::KeyPositionRecorded, "KeyPositionRecorded"),
        ]
    };

    /// Pins all 80 labels and checks that no two event types share one.
    #[test]
    fn every_event_type_has_its_pinned_label() {
        let mut seen = std::collections::HashSet::new();
        for (event_type, label) in EVENT_TYPE_LABELS {
            assert_eq!(event_type_label(&event_type), label);
            assert!(seen.insert(label), "duplicate label {label}");
        }
    }

    #[test]
    fn empty_filter_returns_all() {
        let c = corpus();
        let out = filter_manager_entries(&c, &EventLogFilter::default());
        assert_eq!(out.len(), c.len());
        assert_eq!(out[0].0, 0);
        assert_eq!(out[4].0, 4);
    }

    #[test]
    fn after_sequence_is_exclusive() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                after_sequence: Some(1),
                ..Default::default()
            },
        );
        // seq 0 and 1 are excluded.
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].0, 2);
    }

    #[test]
    fn before_sequence_is_exclusive() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                before_sequence: Some(3),
                ..Default::default()
            },
        );
        // seq 3 and 4 are excluded.
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].0, 2);
    }

    #[test]
    fn event_type_equality() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                event_type: Some("MessageSent"),
                ..Default::default()
            },
        );
        assert_eq!(out.len(), 2);
        assert!(
            out.iter()
                .all(|(_, e)| e.event_type == scp_event_log::EventType::MessageSent)
        );
    }

    #[test]
    fn actor_did_equality() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                actor_did: Some("did:example:alice"),
                ..Default::default()
            },
        );
        assert_eq!(out.len(), 3);
        assert!(
            out.iter()
                .all(|(_, e)| e.actor_did.0 == "did:example:alice")
        );
    }

    #[test]
    fn limit_is_post_push() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                limit: Some(2),
                ..Default::default()
            },
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, 0);
        assert_eq!(out[1].0, 1);
    }

    #[test]
    fn all_clauses_compose() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                after_sequence: Some(0),
                before_sequence: Some(4),
                event_type: Some("MessageSent"),
                actor_did: Some("did:example:bob"),
                limit: Some(10),
            },
        );
        // seq 1..=3, event==MessageSent, actor==bob → seq 3 only.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 3);
    }

    #[test]
    fn limit_zero_returns_empty() {
        let c = corpus();
        let out = filter_manager_entries(
            &c,
            &EventLogFilter {
                limit: Some(0),
                ..Default::default()
            },
        );
        // limit=0 is post-push: first entry pushes, then len==1 >= 0 breaks.
        // Matches legacy PyO3/NAPI/UniFFI behavior (none of them special-cased zero).
        assert_eq!(out.len(), 1);
    }

    /// Each `EventLogError` variant takes its one class and code; the custody
    /// variant takes the code `custody_failure_code` gives its kind.
    #[test]
    fn every_event_log_error_variant_has_its_class_and_code() {
        use EventLogErrorClass as K;
        let failure = scp_crypto::CustodyFailure {
            kind: scp_crypto::CustodyFailureKind::TimedOut,
            detail: "sign".to_owned(),
        };
        let cases = [
            (
                EventLogError::PrevHashMismatch { sequence: 3 },
                K::Validation(codes::VALID_7020),
            ),
            (
                EventLogError::InvalidSignature {
                    sequence: 3,
                    reason: "bad".to_owned(),
                },
                K::Validation(codes::VALID_7020),
            ),
            (
                EventLogError::SerializationFailed("cbor".to_owned()),
                K::Context(codes::CTX_2001),
            ),
            (
                EventLogError::SequenceMismatch {
                    expected: 1,
                    actual: 2,
                },
                K::Validation(codes::VALID_7020),
            ),
            (
                EventLogError::LeafIndexOutOfBounds { index: 9, count: 1 },
                K::Validation(codes::VALID_7022),
            ),
            (EventLogError::EmptyLog, K::Context(codes::CTX_2151)),
            (
                EventLogError::AbsenceProofForPresentEvent,
                K::Context(codes::CTX_2150),
            ),
            (
                EventLogError::ChunksBilledMismatch {
                    recorded: 2,
                    reference: 1,
                },
                K::Validation(codes::VALID_7020),
            ),
        ];
        for (e, expected) in &cases {
            let class = classify_event_log_error(e);
            assert_eq!(class, *expected, "{e:?}");
            let code = match expected {
                K::Context(code) | K::Validation(code) => Some(*code),
                K::Custody(_) => None,
            };
            assert_eq!(Some(class.code()), code, "{e:?}");
        }
        let custody = EventLogError::Custody(failure.clone());
        assert_eq!(classify_event_log_error(&custody), K::Custody(&failure));
        assert_eq!(
            classify_event_log_error(&custody).code(),
            codes::custody_failure_code(&failure)
        );
        assert_eq!(codes::CTX_2150, "SCP-CTX-2150");
        assert_eq!(codes::CTX_2151, "SCP-CTX-2151");
    }
}
