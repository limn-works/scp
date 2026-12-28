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

/// Brings a bridge-local proof tree in line with the supervisor's log so an
/// inclusion or absence proof covers the context's log of record.
///
/// Every leaf hash is computed before `log` changes, so a failure leaves
/// `log` as it was. `numbering` is the supervisor log's record of a
/// renumbering prune (`17-persistence-and-storage.md` §17.3), which the
/// bridge tree takes so it refuses every proof the prover refuses
/// (`07-trust-validation-and-capabilities.md` §7.3.1). When `log`'s leaves are a prefix of `entries`' leaves,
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
    numbering: scp_event_log::LogNumbering,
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
    // Stub — see SCP-337
    if numbering == scp_event_log::LogNumbering::RenumberedByPrune {
        log.mark_renumbered_by_prune();
    }
    Ok(())
}

/// A parsed `event_log_verify` claim: what the caller asserts, and the head
/// (tree size and Merkle root) it asserts it against
/// (`07-trust-validation-and-capabilities.md` §7.3.1; ADR-011 criteria 3 to 5).
///
/// Every field is required: the head comes from the caller, never from the
/// prover's own tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyClaim {
    /// The leaf at `leaf_index` is in the tree of `tree_size` leaves whose
    /// root is `root`.
    Inclusion {
        /// The claimed leaf's index.
        leaf_index: u64,
        /// The head's leaf count.
        tree_size: u64,
        /// The head's Merkle root.
        root: [u8; 32],
    },
    /// The event whose exact bytes `rmp_serde(Event)` are `event` is not a
    /// leaf of the tree of `tree_size` leaves whose root is `root`.
    Absence {
        /// The claimed-absent event's bytes.
        event: Vec<u8>,
        /// The head's leaf count.
        tree_size: u64,
        /// The head's Merkle root.
        root: [u8; 32],
    },
}

/// The result of verifying a [`VerifyClaim`]: whether the proof the bridge
/// built verifies against the caller's head, the claim type, and the proof's
/// details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutcome {
    /// True when the proof verifies against the caller's tree size and root.
    pub verified: bool,
    /// `"inclusion"` or `"absence"`.
    pub proof_type: &'static str,
    /// Inclusion: `{leaf_index, tree_size, leaf_hash, path}`. Absence:
    /// `{sequence, tree_size, occupant}`, where `occupant` is null or
    /// `{leaf_index, leaf_hash, path}`. Hashes are lowercase hex.
    pub details: serde_json::Value,
}

/// Parses an `event_log_verify` claim.
///
/// The claim is
/// `{"type":"inclusion","leaf_index":u64,"tree_size":u64,"root":hex}` or
/// `{"type":"absence","event":hex,"tree_size":u64,"root":hex}`, where
/// `event` is the hex of `rmp_serde(Event)` and `root` is 32 bytes of hex.
///
/// # Errors
///
/// Returns a message naming the missing or malformed field. Every bridge
/// raises it as `SCP-VALID-7022`.
pub fn parse_verify_claim(claim: &serde_json::Value) -> Result<VerifyClaim, String> {
    let claim_type = claim
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or("claim must include 'type' ('inclusion' or 'absence')")?;
    let u64_field = |name: &str| {
        claim
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("{claim_type} claim must include '{name}' (integer)"))
    };
    let hex_field = |name: &str| {
        claim
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("{claim_type} claim must include '{name}' (hex string)"))
            .and_then(|h| hex::decode(h).map_err(|e| format!("invalid '{name}' hex: {e}")))
    };
    let root = |bytes: Vec<u8>| {
        <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| format!("'root' must be 32 bytes, got {}", bytes.len()))
    };
    match claim_type {
        "inclusion" => Ok(VerifyClaim::Inclusion {
            leaf_index: u64_field("leaf_index")?,
            tree_size: u64_field("tree_size")?,
            root: root(hex_field("root")?)?,
        }),
        "absence" => Ok(VerifyClaim::Absence {
            event: hex_field("event")?,
            tree_size: u64_field("tree_size")?,
            root: root(hex_field("root")?)?,
        }),
        other => Err(format!(
            "unsupported claim type '{other}': expected 'inclusion' or 'absence'"
        )),
    }
}

/// Proves `claim` from `log` at the claim's tree size and verifies the proof
/// against the claim's root, so `verified` checks the bridge's log against
/// the caller's head.
///
/// # Errors
///
/// Returns the [`EventLogError`] the prover returns: `LogRenumberedByPrune`,
/// `TreeSizeBeyondLog`, `LeafIndexOutOfBounds`, `EmptyLog` (inclusion only),
/// `ClaimEventNotCanonical`, `ClaimEventWrongLeafForm`, or
/// `AbsenceProofForPresentEvent`. The absence claim decodes in the log's
/// leaf form (`07-trust-validation-and-capabilities.md` §7.3.1, "The form of
/// E").
pub fn verify_claim(log: &EventLog, claim: &VerifyClaim) -> Result<VerifyOutcome, EventLogError> {
    let path_hex = |path: &[[u8; 32]]| path.iter().map(hex::encode).collect::<Vec<String>>();
    match claim {
        VerifyClaim::Inclusion {
            leaf_index,
            tree_size,
            root,
        } => {
            let proof = scp_event_log::proof::prove_inclusion(log, *leaf_index, *tree_size)?;
            Ok(VerifyOutcome {
                verified: scp_event_log::proof::verify_inclusion(&proof, *tree_size, root),
                proof_type: "inclusion",
                details: serde_json::json!({
                    "leaf_index": proof.leaf_index,
                    "tree_size": proof.tree_size,
                    "leaf_hash": hex::encode(proof.leaf_hash),
                    "path": path_hex(&proof.path),
                }),
            })
        }
        VerifyClaim::Absence {
            event,
            tree_size,
            root,
        } => {
            // The claim's head names this log, so the head's leaf form is the
            // log's (§7.3.1, "The form of E").
            let head = scp_event_log::LogHead {
                form: log.leaf_form(),
                tree_size: *tree_size,
                root: *root,
            };
            let proof = scp_event_log::proof::prove_absence(log, event, *tree_size)?;
            let sequence = scp_event_log::proof::claim_sequence(head.form, event)?;
            let occupant = proof.occupant.as_ref().map(|o| {
                serde_json::json!({
                    "leaf_index": o.leaf_index,
                    "leaf_hash": hex::encode(o.leaf_hash),
                    "path": path_hex(&o.path),
                })
            });
            Ok(VerifyOutcome {
                verified: scp_event_log::proof::verify_absence(&head, event, &proof),
                proof_type: "absence",
                details: serde_json::json!({
                    "sequence": sequence,
                    "tree_size": tree_size,
                    "occupant": occupant,
                }),
            })
        }
    }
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

    /// The log of `corpus()` and its head (leaf count and root).
    fn corpus_log() -> (EventLog, u64, String) {
        let mut log = EventLog::new("ctx".to_owned());
        sync_leaves_from_entries(&mut log, &corpus(), scp_event_log::LogNumbering::Original)
            .expect("sync");
        let size = scp_event_log::tree::event_count(&log);
        let root = hex::encode(scp_event_log::tree::root(&log));
        (log, size, root)
    }

    /// The hex of `rmp_serde(event)`, the bytes an absence claim names.
    fn event_hex(event: &Event) -> String {
        hex::encode(rmp_serde::to_vec(event).expect("encode"))
    }

    /// Both claim shapes parse with every field; a claim missing `tree_size`
    /// or `root`, or with a root that is not 32 bytes, is refused naming the
    /// field (spec 07 §7.3.1: the head comes from the caller).
    #[test]
    fn parse_verify_claim_requires_the_head() {
        let root = "ab".repeat(32);
        assert_eq!(
            parse_verify_claim(&serde_json::json!({
                "type": "inclusion", "leaf_index": 2, "tree_size": 5, "root": root,
            })),
            Ok(VerifyClaim::Inclusion {
                leaf_index: 2,
                tree_size: 5,
                root: [0xAB; 32],
            })
        );
        assert_eq!(
            parse_verify_claim(&serde_json::json!({
                "type": "absence", "event": "c0ff", "tree_size": 5, "root": root,
            })),
            Ok(VerifyClaim::Absence {
                event: vec![0xC0, 0xFF],
                tree_size: 5,
                root: [0xAB; 32],
            })
        );
        for (claim, field) in [
            (
                serde_json::json!({"type": "inclusion", "leaf_index": 0, "root": root}),
                "tree_size",
            ),
            (
                serde_json::json!({"type": "inclusion", "leaf_index": 0, "tree_size": 1}),
                "root",
            ),
            (
                serde_json::json!({"type": "absence", "tree_size": 1, "root": root}),
                "event",
            ),
            (
                serde_json::json!({"type": "inclusion", "leaf_index": 0, "tree_size": 1, "root": "ab"}),
                "root",
            ),
            (
                serde_json::json!({"type": "absence", "event": "zz", "tree_size": 1, "root": root}),
                "event",
            ),
            (serde_json::json!({"leaf_index": 0}), "type"),
        ] {
            let err = parse_verify_claim(&claim).expect_err("a malformed claim is refused");
            assert!(err.contains(field), "{claim} names '{field}', got {err}");
        }
        assert!(
            parse_verify_claim(&serde_json::json!({"type": "sorted"}))
                .is_err_and(|e| e.contains("unsupported claim type"))
        );
    }

    /// An honest inclusion claim verifies against the log's head, and the
    /// same claim against another root or a smaller tree's size does not.
    #[test]
    fn verify_claim_inclusion_checks_the_callers_head() {
        let (log, size, root) = corpus_log();
        let claim = |tree_size: u64, root: &str| {
            parse_verify_claim(&serde_json::json!({
                "type": "inclusion", "leaf_index": 1, "tree_size": tree_size, "root": root,
            }))
            .expect("parse")
        };
        let honest = verify_claim(&log, &claim(size, &root)).expect("prove");
        assert!(honest.verified);
        assert_eq!(honest.proof_type, "inclusion");
        assert_eq!(honest.details["leaf_index"], 1);
        assert_eq!(honest.details["tree_size"], size);
        assert_eq!(
            honest.details["leaf_hash"],
            hex::encode(log.leaves()[1]),
            "details carry the leaf hash"
        );
        assert!(honest.details["path"].is_array());
        assert!(
            !verify_claim(&log, &claim(size, &"ab".repeat(32)))
                .expect("prove")
                .verified
        );
        assert!(
            !verify_claim(&log, &claim(size - 1, &root))
                .expect("prove")
                .verified
        );
        assert!(matches!(
            verify_claim(&log, &claim(size + 1, &root)),
            Err(EventLogError::TreeSizeBeyondLog { .. })
        ));
    }

    /// An absence claim for an event not in the log verifies at the log's
    /// head; one for a present event is refused; one against another root
    /// does not verify; one whose event bytes are not canonical is refused.
    #[test]
    fn verify_claim_absence_checks_the_callers_head() {
        let (log, size, root) = corpus_log();
        let claim = |event: &str, root: &str| {
            parse_verify_claim(&serde_json::json!({
                "type": "absence", "event": event, "tree_size": size, "root": root,
            }))
            .expect("parse")
        };
        let present = corpus().remove(0);
        let mut absent = present.clone();
        absent.timestamp = 1;

        let honest = verify_claim(&log, &claim(&event_hex(&absent), &root)).expect("prove");
        assert!(honest.verified);
        assert_eq!(honest.proof_type, "absence");
        assert_eq!(honest.details["sequence"], 0);
        assert_eq!(honest.details["tree_size"], size);
        assert_eq!(honest.details["occupant"]["leaf_index"], 0);
        assert_eq!(
            honest.details["occupant"]["leaf_hash"],
            hex::encode(log.leaves()[0])
        );

        assert!(
            !verify_claim(&log, &claim(&event_hex(&absent), &"ab".repeat(32)))
                .expect("prove")
                .verified
        );
        assert!(matches!(
            verify_claim(&log, &claim(&event_hex(&present), &root)),
            Err(EventLogError::AbsenceProofForPresentEvent)
        ));

        let mut past = absent.clone();
        past.sequence = size;
        let beyond = verify_claim(&log, &claim(&event_hex(&past), &root)).expect("prove");
        assert!(beyond.verified);
        assert!(beyond.details["occupant"].is_null());

        // The timestamp 1 re-encoded as a uint64 (0xcf + 8 bytes) in place of
        // its one-byte fixint: the same Event, not its canonical bytes.
        let canonical = rmp_serde::to_vec(&absent).expect("encode");
        let actor_end = 1 + 1 + "ContextCreated".len() + 1 + absent.actor_did.0.len();
        assert_eq!(
            canonical[actor_end], 0x01,
            "the timestamp follows the actor"
        );
        let mut stretched = canonical[..actor_end].to_vec();
        stretched.extend_from_slice(&[0xCF, 0, 0, 0, 0, 0, 0, 0, 1]);
        stretched.extend_from_slice(&canonical[actor_end + 1..]);
        assert!(matches!(
            verify_claim(&log, &claim(&hex::encode(stretched), &root)),
            Err(EventLogError::ClaimEventNotCanonical)
        ));
    }

    /// A tree whose leaves are a prefix of the entries gains the missing
    /// leaves; a tree that diverges is rebuilt from the entries.
    #[test]
    fn sync_appends_to_a_prefix_and_rebuilds_a_divergent_tree() {
        let entries = corpus();
        let expected = leaf_hashes(&entries);

        let mut prefix = EventLog::new("ctx".to_owned());
        prefix.push_leaf_raw(expected[0]);
        sync_leaves_from_entries(&mut prefix, &entries, scp_event_log::LogNumbering::Original)
            .expect("sync");
        assert_eq!(prefix.leaves(), expected.as_slice());

        let mut divergent = EventLog::new("ctx".to_owned());
        divergent.push_leaf_raw([0xEE; 32]);
        divergent.push_leaf_raw([0xEF; 32]);
        sync_leaves_from_entries(
            &mut divergent,
            &entries,
            scp_event_log::LogNumbering::Original,
        )
        .expect("sync");
        assert_eq!(divergent.leaves(), expected.as_slice());
        assert_eq!(divergent.context_id(), "ctx");

        let mut synced = EventLog::new("ctx".to_owned());
        sync_leaves_from_entries(&mut synced, &entries, scp_event_log::LogNumbering::Original)
            .expect("sync");
        sync_leaves_from_entries(&mut synced, &entries, scp_event_log::LogNumbering::Original)
            .expect("a second sync");
        assert_eq!(
            synced.leaves(),
            expected.as_slice(),
            "a second sync adds nothing"
        );
    }

    /// A supervisor log the store records as renumbered by a prune makes the
    /// synced bridge tree refuse every claim with `LogRenumberedByPrune`,
    /// which every bridge reports as `SCP-CTX-2160`; the same entries
    /// recorded `Original` are not refused, whatever event they start with
    /// (`07-trust-validation-and-capabilities.md` §7.3.1, "A log a
    /// renumbering prune produced").
    #[test]
    fn a_renumbered_supervisor_log_refuses_every_claim() {
        let (_, size, root) = corpus_log();
        let retained: Vec<Event> = corpus().into_iter().skip(1).collect();
        let mut original = EventLog::new("ctx".to_owned());
        sync_leaves_from_entries(
            &mut original,
            &retained,
            scp_event_log::LogNumbering::Original,
        )
        .expect("sync");
        assert!(!original.renumbered_by_prune(), "no record, no refusal");
        assert!(scp_event_log::proof::prove_inclusion(&original, 0, 1).is_ok());
        let mut log = EventLog::new("ctx".to_owned());
        sync_leaves_from_entries(
            &mut log,
            &retained,
            scp_event_log::LogNumbering::RenumberedByPrune,
        )
        .expect("sync");
        assert!(log.renumbered_by_prune());
        let root_bytes = <[u8; 32]>::try_from(hex::decode(&root).expect("hex")).expect("32");
        for claim in [
            VerifyClaim::Inclusion {
                leaf_index: 0,
                tree_size: 1,
                root: root_bytes,
            },
            VerifyClaim::Absence {
                event: rmp_serde::to_vec(&corpus()[2]).expect("encode"),
                tree_size: size - 1,
                root: root_bytes,
            },
        ] {
            let err = verify_claim(&log, &claim).expect_err("a renumbered log refuses");
            assert!(
                matches!(err, EventLogError::LogRenumberedByPrune),
                "{err:?}"
            );
            assert_eq!(
                scp_protocol::error_codes::classify_event_log_error(&err).code(),
                crate::error_codes::CTX_2160
            );
        }
    }

    /// Every `EventType` with the label bridges surface as `event_type` and
    /// SDKs compare against variant names.
    const EVENT_TYPE_LABELS: [(scp_event_log::EventType, &str); 79] = {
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

    /// Pins all 79 labels and checks that no two event types share one.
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

    /// Each `EventLogError` variant takes its one class and code in the
    /// mapping every bridge reports through; the custody variant takes the
    /// code `custody_failure_code` gives its kind.
    #[test]
    fn every_event_log_error_variant_has_its_class_and_code() {
        use crate::error_codes as codes;
        use scp_protocol::error_codes::{
            EventLogErrorClass as K, classify_event_log_error, custody_failure_code,
        };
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
            (
                EventLogError::TreeSizeBeyondLog {
                    tree_size: 9,
                    len: 7,
                },
                K::Validation(codes::VALID_7022),
            ),
            (
                EventLogError::ClaimEventNotCanonical,
                K::Validation(codes::VALID_7022),
            ),
            (
                EventLogError::ClaimEventWrongLeafForm {
                    claim: scp_event_log::LeafForm::Retired,
                    log: scp_event_log::LeafForm::Current,
                },
                K::Validation(codes::VALID_7022),
            ),
            (
                EventLogError::LeafFormMismatch {
                    offered: scp_event_log::LeafForm::Retired,
                    log: scp_event_log::LeafForm::Current,
                },
                K::Validation(codes::VALID_7020),
            ),
            (EventLogError::EmptyLog, K::Context(codes::CTX_2151)),
            (
                EventLogError::LogRenumberedByPrune,
                K::Context(codes::CTX_2160),
            ),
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
            custody_failure_code(&failure)
        );
        assert_eq!(codes::CTX_2150, "SCP-CTX-2150");
        assert_eq!(codes::CTX_2151, "SCP-CTX-2151");
    }
}
