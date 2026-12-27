//! Governance proposal timeout + deadlock detection (SCP-271, ADR-031 §5/§10).
//!
//! The timeout / deadlock-detection pipeline (`process_pending_proposals`,
//! `detect_deadlock`, `update_detection_state`) is run once every 60 seconds
//! by the ACTOR-OWNED governance-timeout arm
//! (`ContextActor::run`'s
//! `governance_timeout` interval → `evaluate_governance_timeouts`; ADR-049
//! Decision-1 / finding A3). Each tick:
//!
//! 1. **Checks active proposals every 60 seconds.** When a proposal's
//!    `voting_deadline` passes without resolution, `resolve()` transitions
//!    it to `Expired` or `Rejected` per model-specific rules (ADR-031 §4b-4d).
//!
//! 2. **Handles proposer departure.** If the proposer has left the context
//!    while a proposal is `Pending`, the proposal is `Invalidated`.
//!
//! 3. **Handles voter departure.** If an eligible voter departs, their vote
//!    is removed and quorum is recalculated. This may change the resolution.
//!
//! 4. **Handles epoch reset (ADR-029 Tier 3).** When a member undergoes a
//!    group state reset, their votes on pending proposals are invalidated.
//!
//! 5. **Detects deadlock conditions** (ADR-031 §10):
//!    - `Threshold`: fewer than `threshold` signers are active.
//!    - `Majority`: fewer than `ceil(eligible * min_participation / 10000)`
//!      members responsive over 3 consecutive voting windows.
//!    - `Unanimity`: any eligible voter offline beyond 7 days (Tier 3 threshold).
//!
//! 6. **Initiates deadlock recovery.** Any member with `GovernancePropose`
//!    capability can propose `ReconfigureGovernance` with fallback quorum
//!    (majority-of-active, 48-hour window, model TYPE never changes).
//!
//! The actor arms the interval while the context is `Active` and clears it
//! once the context leaves `Active` (close / expiry / tombstone).

use std::collections::HashMap;

use scp_did::DID;

use scp_protocol::context::governance::{
    DeadlockJustification, GovernanceContext, GovernanceEngine, GovernanceEvent,
    GovernanceModelConfig,
};

/// Interval between timeout checks (60 seconds per ADR-031 §5).
pub const TIMEOUT_CHECK_INTERVAL_SECS: u64 = 60;

/// Number of consecutive missed voting windows before a voter is considered
/// unresponsive for majority-model deadlock detection (ADR-031 §10).
const MAJORITY_MISSED_WINDOW_THRESHOLD: u32 = 3;

/// Tier 3 offline threshold in seconds (7 days, ADR-029/ADR-031 §10).
const TIER3_OFFLINE_THRESHOLD_SECS: u64 = 7 * 24 * 60 * 60;

/// Deadlock recovery proposals use 48-hour voting window (double default,
/// ADR-031 §10).
pub const DEADLOCK_RECOVERY_VOTING_WINDOW_SECS: u64 = 48 * 60 * 60;

/// Minimum active voters required for fallback quorum (ADR-031 §10).
const MIN_ACTIVE_VOTERS_FOR_FALLBACK: usize = 2;

// ---------------------------------------------------------------------------
// DeadlockCondition -- detected deadlock states
// ---------------------------------------------------------------------------

/// A detected deadlock condition (ADR-031 §10).
#[derive(Debug, Clone)]
pub enum DeadlockCondition {
    /// Threshold model: fewer than `threshold` signers are active members.
    ThresholdInsufficient {
        /// Required threshold.
        threshold: u32,
        /// Number of active signers remaining.
        active_signers: usize,
        /// DIDs of unavailable signers.
        unavailable: Vec<DID>,
    },
    /// Majority model: fewer than the minimum participation count are
    /// responsive over 3 consecutive voting windows.
    MajorityUnresponsive {
        /// Required minimum participants.
        min_participants: usize,
        /// Number of responsive voters.
        responsive_count: usize,
        /// DIDs and their consecutive missed window counts.
        missed_windows: Vec<(DID, u32)>,
    },
    /// Unanimity model: an eligible voter has been offline beyond the
    /// Tier 3 threshold (7+ days).
    UnanimityOffline {
        /// The DID that has been offline.
        offline_did: DID,
        /// How long they have been offline (seconds).
        offline_duration_secs: u64,
    },
}

// ---------------------------------------------------------------------------
// DeadlockDetectionState -- per-context tracking for deadlock detection
// ---------------------------------------------------------------------------

/// Per-context state for deadlock detection (ADR-031 §10).
///
/// Tracks voter responsiveness across voting windows to detect deadlock
/// in Majority-model contexts.
#[derive(Debug, Clone, Default)]
pub struct DeadlockDetectionState {
    /// For each voter DID, the number of consecutive voting windows where
    /// they did not cast a vote on any pending proposal.
    pub consecutive_missed_windows: HashMap<DID, u32>,
    /// Last time each voter was seen active (cast a vote or was otherwise
    /// confirmed responsive). Unix timestamp in seconds.
    pub last_seen_active: HashMap<DID, u64>,
    /// Whether a deadlock has been detected and a recovery proposal is
    /// already in flight (prevents duplicate recovery proposals).
    pub recovery_in_progress: bool,
}

// ---------------------------------------------------------------------------
// Timeout processing logic (engine-independent)
// ---------------------------------------------------------------------------

/// Result of processing pending proposals for timeout and departures.
#[derive(Debug, Default)]
pub struct TimeoutProcessingResult {
    /// Events generated by timeout processing (resolved proposals, etc.).
    pub events: Vec<GovernanceEvent>,
    /// Detected deadlock conditions, if any.
    pub deadlock_conditions: Vec<DeadlockCondition>,
}

/// Process all pending proposals in a governance engine for timeout,
/// proposer departure, and voter departure.
///
/// This is the core logic called by the background task every 60 seconds.
/// It operates on a mutable reference to the governance engine, which the
/// caller must obtain by acquiring the per-engine Mutex.
///
/// # Arguments
///
/// * `engine` - The governance engine (with per-engine Mutex already held).
/// * `context` - Current governance context snapshot.
/// * `departed_members` - DIDs that have departed since the last check.
/// * `epoch_reset_members` - DIDs that have undergone epoch reset since last check.
///
/// # Returns
///
/// A [`TimeoutProcessingResult`] containing generated events and any
/// detected deadlock conditions.
pub fn process_pending_proposals(
    engine: &mut dyn GovernanceEngine,
    context: &GovernanceContext,
    departed_members: &[DID],
    epoch_reset_members: &[DID],
) -> TimeoutProcessingResult {
    let mut result = TimeoutProcessingResult::default();
    // A departed or epoch-reset member's votes leave every proposal that has
    // not executed, `Approved` as well as `Pending` (ADR-031 §5), through the
    // one method the departure path uses; the loop below then resolves the
    // pending ones against what is left.
    for did in departed_members.iter().chain(epoch_reset_members) {
        engine.discard_votes_of_departed_member(did);
    }
    let pending_ids = engine.pending_proposal_ids();

    for proposal_id in &pending_ids {
        // 1. Check proposer departure (ADR-031 §5).
        let proposer_departed = engine
            .get_proposal(proposal_id)
            .is_some_and(|p| departed_members.contains(&p.proposer_did));
        if proposer_departed
            && let Ok(events) =
                engine.invalidate_proposal(proposal_id, "proposer departed the context".to_owned())
        {
            result.events.extend(events);
            continue; // Proposal invalidated, skip further processing.
        }

        // 2. Handle voter departure — remove votes and recalculate (ADR-031 §5).
        let mut resolved_by_departure = false;
        for departed in departed_members {
            if let Ok((status_change, events)) =
                engine.remove_departed_voter(proposal_id, departed, context)
            {
                result.events.extend(events);
                if status_change.is_some() {
                    resolved_by_departure = true;
                    break;
                }
            }
        }
        if resolved_by_departure {
            continue;
        }

        // 3. Handle epoch reset — invalidate votes from reset members (ADR-031 §5).
        for reset_member in epoch_reset_members {
            // Epoch reset invalidates votes but not the proposal itself; the
            // votes left above, and this recalculates the pending proposal.
            if let Ok((_status_change, events)) =
                engine.remove_departed_voter(proposal_id, reset_member, context)
            {
                result.events.extend(events);
            }
        }

        // 4. Attempt resolution (timeout check, ADR-031 §5).
        if let Ok((_status, events)) = engine.resolve(proposal_id, context) {
            result.events.extend(events);
        }
    }

    result
}

/// Detect deadlock conditions for the current governance model (ADR-031 §10).
///
/// Examines the governance model configuration and current context state
/// to determine if any deadlock condition exists. Does not modify state.
///
/// # Arguments
///
/// * `engine` - The governance engine to check.
/// * `context` - Current governance context snapshot.
/// * `detection_state` - Per-context deadlock detection tracking state.
///
/// # Returns
///
/// A list of detected deadlock conditions (may be empty).
#[must_use]
pub fn detect_deadlock(
    engine: &dyn GovernanceEngine,
    context: &GovernanceContext,
    detection_state: &DeadlockDetectionState,
) -> Vec<DeadlockCondition> {
    let config = engine.model_config(&context.quorum);
    let mut conditions = Vec::new();

    match config {
        // A roster naming no admin under `SingleAdmin` decides nothing.
        None | Some(GovernanceModelConfig::SingleAdmin { .. }) => {
            // SingleAdmin cannot deadlock (single authority).
        }
        Some(GovernanceModelConfig::Threshold { threshold, .. }) => {
            // Deadlock: fewer than threshold signers are members. The quorum
            // is the role state's signer set (ADR-031 §6), which keeps a
            // departed member.
            let quorum = &context.quorum;
            if usize::try_from(threshold).is_ok_and(|t| quorum.voting.len() < t) {
                let unavailable: Vec<DID> = quorum
                    .signers
                    .iter()
                    .filter(|s| !quorum.can_sign(s))
                    .cloned()
                    .collect();
                conditions.push(DeadlockCondition::ThresholdInsufficient {
                    threshold,
                    active_signers: quorum.voting.len(),
                    unavailable,
                });
            }
        }
        Some(GovernanceModelConfig::Majority {
            min_participation_bps,
            ..
        }) => {
            // Deadlock: fewer than ceil(eligible * min_participation_bps / 10000) responsive
            // over 3 consecutive windows.
            let eligible = engine.eligible_voters(context);
            // Convert basis points to integer ceiling count.
            // Voter count * basis points fits comfortably in u64; result fits in usize on 64-bit.
            #[allow(clippy::cast_possible_truncation)]
            let min_participants =
                (eligible.len() as u64 * u64::from(min_participation_bps)).div_ceil(10000) as usize;
            let unresponsive: Vec<(DID, u32)> = eligible
                .iter()
                .filter_map(|did| {
                    let missed = detection_state
                        .consecutive_missed_windows
                        .get(did)
                        .copied()
                        .unwrap_or(0);
                    if missed >= MAJORITY_MISSED_WINDOW_THRESHOLD {
                        Some((did.clone(), missed))
                    } else {
                        None
                    }
                })
                .collect();
            let responsive_count = eligible.len() - unresponsive.len();
            if responsive_count < min_participants {
                conditions.push(DeadlockCondition::MajorityUnresponsive {
                    min_participants,
                    responsive_count,
                    missed_windows: unresponsive,
                });
            }
        }
        Some(GovernanceModelConfig::Unanimity { .. }) => {
            // Deadlock: any eligible voter offline beyond 7 days.
            let eligible = engine.eligible_voters(context);
            for did in &eligible {
                if let Some(&last_seen) = detection_state.last_seen_active.get(did) {
                    let offline_duration = context.now.saturating_sub(last_seen);
                    if offline_duration >= TIER3_OFFLINE_THRESHOLD_SECS {
                        conditions.push(DeadlockCondition::UnanimityOffline {
                            offline_did: did.clone(),
                            offline_duration_secs: offline_duration,
                        });
                    }
                }
            }
        }
    }

    conditions
}

/// Build a [`DeadlockJustification`] from detected deadlock conditions.
///
/// Aggregates all detected conditions into a single justification suitable
/// for a `ReconfigureGovernance` proposal.
#[must_use]
pub fn build_justification(conditions: &[DeadlockCondition], now: u64) -> DeadlockJustification {
    let mut unavailable_dids = Vec::new();
    let mut missed_windows = Vec::new();

    for condition in conditions {
        match condition {
            DeadlockCondition::ThresholdInsufficient { unavailable, .. } => {
                for did in unavailable {
                    if !unavailable_dids.contains(did) {
                        unavailable_dids.push(did.clone());
                    }
                }
            }
            DeadlockCondition::MajorityUnresponsive {
                missed_windows: mw, ..
            } => {
                for (did, count) in mw {
                    if !unavailable_dids.contains(did) {
                        unavailable_dids.push(did.clone());
                    }
                    missed_windows.push((did.clone(), *count));
                }
            }
            DeadlockCondition::UnanimityOffline { offline_did, .. } => {
                if !unavailable_dids.contains(offline_did) {
                    unavailable_dids.push(offline_did.clone());
                }
            }
        }
    }

    DeadlockJustification {
        unavailable_dids,
        missed_windows,
        detected_at: now,
    }
}

/// Update the deadlock detection state after a voting window passes.
///
/// For each eligible voter, checks whether they cast any vote during the
/// current window. Increments the consecutive missed counter for non-voters,
/// resets for active voters.
pub fn update_detection_state(
    detection_state: &mut DeadlockDetectionState,
    engine: &dyn GovernanceEngine,
    context: &GovernanceContext,
    active_voters_this_window: &[DID],
) {
    let eligible = engine.eligible_voters(context);
    for did in &eligible {
        if active_voters_this_window.contains(did) {
            detection_state.consecutive_missed_windows.remove(did);
            detection_state
                .last_seen_active
                .insert(did.clone(), context.now);
        } else {
            let counter = detection_state
                .consecutive_missed_windows
                .entry(did.clone())
                .or_insert(0);
            *counter += 1;
        }
    }
}

/// Collect DIDs that cast votes on currently-pending proposals.
///
/// Iterates all pending proposals and returns the unique set of voter DIDs
/// from both approval and rejection votes. Used to feed
/// [`update_detection_state`] with the active voters for the current window.
#[must_use]
pub fn collect_active_voters(engine: &dyn GovernanceEngine) -> Vec<DID> {
    let mut seen = std::collections::HashSet::new();
    for pid in engine.pending_proposal_ids() {
        if let Some(p) = engine.get_proposal(&pid) {
            seen.extend(p.approvals.iter().map(|v| v.voter_did.clone()));
            seen.extend(p.rejections.iter().map(|v| v.voter_did.clone()));
        }
    }
    seen.into_iter().collect()
}

/// Check whether a fallback quorum (majority-of-active) is achievable.
///
/// Requires at least `MIN_ACTIVE_VOTERS_FOR_FALLBACK` (2) active voters.
/// If only 1 remains, returns `false` and the caller should log single-admin
/// authority (ADR-031 §10).
#[must_use]
pub const fn can_use_fallback_quorum(active_voter_count: usize) -> bool {
    active_voter_count >= MIN_ACTIVE_VOTERS_FOR_FALLBACK
}

/// Compute the fallback quorum threshold: majority of active voters.
///
/// Returns `ceil(active_voter_count / 2)`.
///
/// # Panics
///
/// Panics if `active_voter_count` is 0. Caller must check
/// [`can_use_fallback_quorum`] first.
#[must_use]
pub fn fallback_quorum_threshold(active_voter_count: usize) -> usize {
    assert!(
        active_voter_count > 0,
        "cannot compute fallback quorum for 0 voters"
    );
    active_voter_count.div_ceil(2)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::significant_drop_tightening
)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use scp_protocol::context::governance::GovernanceEngineRawKey as _;
    use scp_protocol::context::governance::majority::MajorityVoteEngine;
    use scp_protocol::context::governance::multisig::ThresholdEngine;
    use scp_protocol::context::governance::unanimity::UnanimityEngine;
    use scp_protocol::context::governance::{
        GovernanceAction, GovernanceEngine, GovernanceRoster, KeyResolver, ProposalStatus,
        SingleAdminEngine,
    };

    fn alice() -> DID {
        DID::from("did:dht:z6MkAlice")
    }

    fn bob() -> DID {
        DID::from("did:dht:z6MkBob")
    }

    fn carol() -> DID {
        DID::from("did:dht:z6MkCarol")
    }

    fn dave() -> DID {
        DID::from("did:dht:z6MkDave")
    }

    fn mock_resolver() -> KeyResolver {
        Arc::new(|did: &DID, _kid: scp_did::SigningKeyId| {
            let did_str: &str = did.as_ref();
            match did_str {
                "did:dht:z6MkAlice" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).verifying_key())
                }
                "did:dht:z6MkBob" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]).verifying_key())
                }
                "did:dht:z6MkCarol" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key())
                }
                "did:dht:z6MkDave" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]).verifying_key())
                }
                _ => None,
            }
        })
    }

    fn test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
    }

    fn test_signing_key_2() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[2u8; 32])
    }

    fn threshold_context(now: u64) -> GovernanceContext {
        // Alice, Bob and Carol are the signers, all members, threshold 2.
        GovernanceContext {
            quorum: GovernanceRoster::all_members(&[alice(), bob(), carol()], 2),
            context_id: "ctx-timeout-test".to_owned(),
            members: vec![
                (alice(), "admin".to_owned()),
                (bob(), "admin".to_owned()),
                (carol(), "admin".to_owned()),
            ],
            current_epoch: Some(1),
            now,
        }
    }

    fn majority_context(now: u64) -> GovernanceContext {
        GovernanceContext {
            quorum: GovernanceRoster::vote_holders(&[alice(), bob(), carol(), dave()]),
            context_id: "ctx-majority-test".to_owned(),
            members: vec![
                (alice(), "member".to_owned()),
                (bob(), "member".to_owned()),
                (carol(), "member".to_owned()),
                (dave(), "member".to_owned()),
            ],
            current_epoch: Some(1),
            now,
        }
    }

    fn unanimity_context(now: u64) -> GovernanceContext {
        GovernanceContext {
            quorum: GovernanceRoster::vote_holders(&[alice(), bob(), carol()]),
            context_id: "ctx-unanimity-test".to_owned(),
            members: vec![
                (alice(), "member".to_owned()),
                (bob(), "member".to_owned()),
                (carol(), "member".to_owned()),
            ],
            current_epoch: Some(1),
            now,
        }
    }

    // -----------------------------------------------------------------------
    // Timeout expiration tests (AC: Tests verify timeout expiration
    // transitions for each governance model)
    // -----------------------------------------------------------------------

    #[test]
    fn threshold_proposal_expires_after_deadline() {
        let mut engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = threshold_context(now);

        // Create proposal. Alice's proposal counts as first approval.
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                }
                .try_into()
                .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Advance time past deadline.
        let expired_ctx = GovernanceContext {
            now: now + 301,
            ..ctx
        };

        let result = process_pending_proposals(&mut engine, &expired_ctx, &[], &[]);

        assert!(
            !result.events.is_empty(),
            "should produce resolution events"
        );
        let resolved = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert_eq!(resolved.status, ProposalStatus::Expired);
    }

    #[test]
    fn majority_proposal_expires_insufficient_participation() {
        let mut engine = MajorityVoteEngine::new(300, 5000, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = majority_context(now);

        // Create proposal (no votes cast beyond creation).
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::CloseContext { reason: None }
                    .try_into()
                    .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Advance time past deadline — no quorum met.
        let expired_ctx = GovernanceContext {
            now: now + 301,
            ..ctx
        };

        let result = process_pending_proposals(&mut engine, &expired_ctx, &[], &[]);

        assert!(!result.events.is_empty());
        let resolved = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert!(
            matches!(
                &resolved.status,
                ProposalStatus::Rejected {
                    reason: scp_protocol::context::governance::RejectionReason::InsufficientParticipation
                }
            ),
            "expected InsufficientParticipation, got {:?}",
            resolved.status
        );
    }

    #[test]
    fn unanimity_proposal_expires_after_deadline() {
        let mut engine = UnanimityEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = unanimity_context(now);

        // Only Alice proposes and approves.
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::CloseContext { reason: None }
                    .try_into()
                    .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Advance time past deadline.
        let expired_ctx = GovernanceContext {
            now: now + 301,
            ..ctx
        };

        let result = process_pending_proposals(&mut engine, &expired_ctx, &[], &[]);

        assert!(!result.events.is_empty());
        let resolved = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert_eq!(resolved.status, ProposalStatus::Expired);
    }

    // -----------------------------------------------------------------------
    // Proposer departure (AC: Tests verify proposer departure invalidation)
    // -----------------------------------------------------------------------

    #[test]
    fn proposer_departure_invalidates_pending_proposal() {
        let mut engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = threshold_context(now);

        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                }
                .try_into()
                .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Alice departs.
        let result = process_pending_proposals(&mut engine, &ctx, &[alice()], &[]);

        assert!(!result.events.is_empty());
        let resolved = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert!(
            matches!(&resolved.status, ProposalStatus::Invalidated { reason } if reason.contains("proposer departed")),
            "expected Invalidated, got {:?}",
            resolved.status
        );
    }

    // -----------------------------------------------------------------------
    // Voter departure (AC: Tests verify voter departure quorum recalculation)
    // -----------------------------------------------------------------------

    #[test]
    fn voter_departure_recalculates_quorum_threshold() {
        let mut engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = threshold_context(now);

        // Alice proposes (auto-approval as first vote).
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                }
                .try_into()
                .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Bob approves — threshold met (2 of 3).
        let (_status, _events) = engine
            .approve(&proposal.proposal_id, &bob(), &ctx, &test_signing_key_2())
            .unwrap();

        let resolved = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert_eq!(resolved.status, ProposalStatus::Approved);

        // Now create a new proposal for departure test.
        let (proposal2, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::CloseContext { reason: None }
                    .try_into()
                    .expect("a plain action"),
                &GovernanceContext {
                    now: now + 1,
                    ..ctx.clone()
                },
                &test_signing_key(),
            )
            .unwrap();

        // Carol departs — her vote is removed. Only alice+bob remain as signers.
        // Alice has 1 approval (auto from propose). Threshold is 2, signers still 3 in engine.
        // Carol departing should remove her potential vote.
        let _result = process_pending_proposals(
            &mut engine,
            &GovernanceContext {
                now: now + 2,
                ..ctx.clone()
            },
            &[carol()],
            &[],
        );

        // Proposal2 should still be pending — only 1 of 2 threshold approvals.
        let p2 = engine.get_proposal(&proposal2.proposal_id).unwrap();
        assert!(
            p2.status.is_pending(),
            "expected Pending, got {:?}",
            p2.status
        );
    }

    // -----------------------------------------------------------------------
    // Deadlock detection (AC: Tests verify deadlock detection for Threshold)
    // -----------------------------------------------------------------------

    #[test]
    fn threshold_deadlock_detected_when_too_few_active_signers() {
        let engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        // Only Alice is an active member (bob and carol departed).
        let ctx = GovernanceContext {
            quorum: GovernanceRoster {
                signers: vec![alice(), bob(), carol()],
                voting: vec![alice()],
                threshold: 2,
                ..GovernanceRoster::default()
            },
            context_id: "ctx-deadlock-test".to_owned(),
            members: vec![(alice(), "admin".to_owned())],
            current_epoch: Some(1),
            now,
        };

        let detection_state = DeadlockDetectionState::default();
        let conditions = detect_deadlock(&engine, &ctx, &detection_state);

        assert_eq!(conditions.len(), 1);
        assert!(
            matches!(
                &conditions[0],
                DeadlockCondition::ThresholdInsufficient {
                    threshold: 2,
                    active_signers: 1,
                    ..
                }
            ),
            "expected ThresholdInsufficient, got {:?}",
            conditions[0]
        );
    }

    #[test]
    fn unanimity_deadlock_detected_when_voter_offline_7_days() {
        let engine = UnanimityEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = unanimity_context(now);

        let mut detection_state = DeadlockDetectionState::default();
        // Bob was last seen 8 days ago.
        detection_state
            .last_seen_active
            .insert(bob(), now - 8 * 24 * 60 * 60);
        detection_state.last_seen_active.insert(alice(), now);
        detection_state.last_seen_active.insert(carol(), now);

        let conditions = detect_deadlock(&engine, &ctx, &detection_state);

        assert_eq!(conditions.len(), 1);
        assert!(
            matches!(&conditions[0], DeadlockCondition::UnanimityOffline { offline_did, .. } if *offline_did == bob()),
            "expected UnanimityOffline for Bob, got {:?}",
            conditions[0]
        );
    }

    #[test]
    fn majority_deadlock_detected_when_insufficient_responsive() {
        let engine = MajorityVoteEngine::new(300, 7500, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = majority_context(now);

        let mut detection_state = DeadlockDetectionState::default();
        // Bob and Carol have missed 3 consecutive windows.
        detection_state.consecutive_missed_windows.insert(bob(), 3);
        detection_state
            .consecutive_missed_windows
            .insert(carol(), 3);

        let conditions = detect_deadlock(&engine, &ctx, &detection_state);

        assert_eq!(conditions.len(), 1);
        assert!(
            matches!(
                &conditions[0],
                DeadlockCondition::MajorityUnresponsive {
                    min_participants: 3,
                    responsive_count: 2,
                    ..
                }
            ),
            "expected MajorityUnresponsive, got {:?}",
            conditions[0]
        );
    }

    // -----------------------------------------------------------------------
    // ReconfigureGovernance fallback quorum
    // (AC: Tests verify ReconfigureGovernance fallback quorum)
    // -----------------------------------------------------------------------

    #[test]
    fn fallback_quorum_requires_at_least_2_voters() {
        assert!(!can_use_fallback_quorum(0));
        assert!(!can_use_fallback_quorum(1));
        assert!(can_use_fallback_quorum(2));
        assert!(can_use_fallback_quorum(3));
    }

    #[test]
    fn fallback_quorum_threshold_is_majority() {
        assert_eq!(fallback_quorum_threshold(2), 1);
        assert_eq!(fallback_quorum_threshold(3), 2);
        assert_eq!(fallback_quorum_threshold(4), 2);
        assert_eq!(fallback_quorum_threshold(5), 3);
    }

    #[test]
    fn deadlock_justification_aggregates_conditions() {
        let conditions = vec![DeadlockCondition::ThresholdInsufficient {
            threshold: 3,
            active_signers: 1,
            unavailable: vec![bob(), carol()],
        }];

        let justification = build_justification(&conditions, 1_000_000);
        assert_eq!(justification.unavailable_dids.len(), 2);
        assert!(justification.unavailable_dids.contains(&bob()));
        assert!(justification.unavailable_dids.contains(&carol()));
        assert_eq!(justification.detected_at, 1_000_000);
    }

    #[test]
    fn update_detection_state_tracks_missed_windows() {
        let engine = MajorityVoteEngine::new(300, 5000, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = majority_context(now);
        let mut state = DeadlockDetectionState::default();

        // Window 1: only Alice voted.
        update_detection_state(&mut state, &engine, &ctx, &[alice()]);
        assert_eq!(state.consecutive_missed_windows.get(&bob()), Some(&1));
        assert_eq!(state.consecutive_missed_windows.get(&carol()), Some(&1));
        assert_eq!(state.consecutive_missed_windows.get(&alice()), None);

        // Window 2: only Alice voted again.
        update_detection_state(&mut state, &engine, &ctx, &[alice()]);
        assert_eq!(state.consecutive_missed_windows.get(&bob()), Some(&2));

        // Window 3: Bob votes.
        update_detection_state(&mut state, &engine, &ctx, &[alice(), bob()]);
        assert_eq!(state.consecutive_missed_windows.get(&bob()), None);
        assert_eq!(state.consecutive_missed_windows.get(&carol()), Some(&3));
    }

    #[test]
    fn collect_active_voters_returns_voters_from_pending_proposals() {
        let mut engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = threshold_context(now);

        // No proposals yet — no active voters.
        let voters = collect_active_voters(&engine);
        assert!(voters.is_empty(), "no proposals means no active voters");

        // Alice proposes (auto-approval counts as a vote).
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                }
                .try_into()
                .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        let voters = collect_active_voters(&engine);
        assert_eq!(voters.len(), 1, "only Alice voted so far");
        assert!(voters.contains(&alice()));

        // Bob approves — now both Alice and Bob are active voters.
        let (_status, _events) = engine
            .approve(&proposal.proposal_id, &bob(), &ctx, &test_signing_key_2())
            .unwrap();

        let voters = collect_active_voters(&engine);
        // Proposal may have resolved (2-of-3 threshold met), so pending_proposal_ids
        // may be empty. Verify the resolved case: no pending proposals → no voters.
        let pending = engine.pending_proposal_ids();
        if pending.is_empty() {
            assert!(
                voters.is_empty(),
                "resolved proposals should not contribute voters"
            );
        } else {
            assert_eq!(voters.len(), 2);
            assert!(voters.contains(&alice()));
            assert!(voters.contains(&bob()));
        }
    }

    #[test]
    fn collect_active_voters_includes_rejections() {
        let mut engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let now = 1_000_000;
        let ctx = threshold_context(now);

        // Alice proposes.
        let (proposal, _events) = engine
            .propose(
                &alice(),
                GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                }
                .try_into()
                .expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .unwrap();

        // Bob rejects.
        let _result = engine.reject(&proposal.proposal_id, &bob(), &ctx, &test_signing_key_2());

        let voters = collect_active_voters(&engine);
        assert!(
            voters.contains(&alice()),
            "proposer approval should be counted"
        );
        assert!(voters.contains(&bob()), "rejection votes should be counted");
    }

    #[test]
    fn single_admin_never_deadlocks() {
        let engine = SingleAdminEngine::new(mock_resolver());
        let ctx = GovernanceContext {
            quorum: GovernanceRoster::single_admin(alice()),
            context_id: "ctx-single-admin".to_owned(),
            members: vec![(alice(), "admin".to_owned())],
            current_epoch: Some(1),
            now: 1_000_000,
        };
        let state = DeadlockDetectionState::default();
        let conditions = detect_deadlock(&engine, &ctx, &state);
        assert!(conditions.is_empty());
    }

    #[test]
    fn no_deadlock_when_sufficient_signers_active() {
        let engine = ThresholdEngine::new(300, mock_resolver()).unwrap();

        let ctx = threshold_context(1_000_000);
        let state = DeadlockDetectionState::default();
        let conditions = detect_deadlock(&engine, &ctx, &state);
        assert!(conditions.is_empty());
    }

    #[test]
    fn recovery_voting_window_is_48_hours() {
        assert_eq!(DEADLOCK_RECOVERY_VOTING_WINDOW_SECS, 48 * 60 * 60);
    }

    // -----------------------------------------------------------------------
    // An epoch reset changes no voter set (spec 07 §7.3.1.1)
    // -----------------------------------------------------------------------

    /// The governance tick's epoch-reset step drops Bob's vote and leaves
    /// him a voter, under `Majority` and `Unanimity` alike: his approval
    /// after the reset is counted, where removing him from the voter set
    /// would refuse it as ineligible.
    #[test]
    fn epoch_reset_leaves_the_reset_member_a_voter_in_every_voting_engine() {
        let now = 1_000_000;
        let engines: Vec<(&str, Box<dyn GovernanceEngine>, GovernanceContext)> = vec![
            (
                "Majority",
                Box::new(MajorityVoteEngine::new(300, 5000, mock_resolver()).unwrap()),
                majority_context(now),
            ),
            (
                "Unanimity",
                Box::new(UnanimityEngine::new(300, mock_resolver()).unwrap()),
                unanimity_context(now),
            ),
        ];
        for (name, mut engine, ctx) in engines {
            let (proposal, _) = engine
                .propose(
                    &alice(),
                    GovernanceAction::CloseContext { reason: None }
                        .try_into()
                        .expect("a plain action"),
                    &ctx,
                    &test_signing_key(),
                )
                .unwrap();
            let pid = proposal.proposal_id;
            engine
                .approve(&pid, &bob(), &ctx, &test_signing_key_2())
                .unwrap();

            process_pending_proposals(engine.as_mut(), &ctx, &[], &[bob()]);

            let after = engine.get_proposal(&pid).unwrap();
            assert!(
                after.approvals.iter().all(|v| v.voter_did != bob()),
                "{name}: the reset drops Bob's vote"
            );
            assert!(engine.eligible_voters(&ctx).contains(&bob()), "{name}");
            engine
                .approve(&pid, &bob(), &ctx, &test_signing_key_2())
                .unwrap_or_else(|e| panic!("{name}: Bob's later vote: {e:?}"));
            let counted = engine.get_proposal(&pid).unwrap();
            assert!(
                counted.approvals.iter().any(|v| v.voter_did == bob()),
                "{name}: Bob's later vote is counted"
            );
        }
    }
}
