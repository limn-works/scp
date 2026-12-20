//! Governance helpers — actor-shape signatures
//! (ADR-049 Phase 2A.8, `governance` domain migration).
//!
//! # Purpose
//!
//! This module hosts governance-domain helpers that operate on
//! actor-owned [`PerContextState`]
//! and capability-reduced [`ActorDeps`].
//! The pre-migration `&Supervisor` lock-and-call bodies have been removed
//! (Phase 2A finalization); this module is the sole home for these helpers.
//!
//! # Migration shape
//!
//! Phase 2A.8 lands as a multi-commit ladder. Each commit migrates a
//! group of related helpers, wiring the actor-shape
//! `handlers::governance::dispatch` arms incrementally. The consequence
//! evaluation and commit-retry bodies run per actor from its governance
//! timer arm (ADR-049 finding A3); no supervisor-scoped sweep drives them.

use scp_clock::Clock;
use scp_did::DID;
use scp_protocol::context::broadcast::AuthorKeyRotation;
use scp_protocol::context::governance::mls_integration::{
    MlsImpact, classify_action, generate_mls_operations,
};
use scp_protocol::context::governance::{
    AccessScope, ApprovalEligibility, GovernanceAction, GovernanceContext, GovernanceEngine as _,
    GovernanceEvent, GovernanceProposal, ProposalId, ProposalStatus, ProposeIntent, PruningPolicy,
    VoteIntent, VoteType, signed_vote,
};
use scp_protocol::context::membership::ContextEvent;
use scp_protocol::context::outlets::interface::OutletInterface;
use scp_protocol::context::params::OutletRegistrationTerms;
use scp_protocol::context::roles::{self, Capability, CapabilityCeiling};
use scp_protocol::context::{ContextError, ContextParams, ContextState};
use scp_protocol::economy::types::EconomicPolicy;
use scp_runtime_core::context::actor::class_s::CommitBroadcastBorrows;
use scp_runtime_core::context::shared::governance::conflicting_approved;
use scp_runtime_core::context::shared::governance::{
    BroadcastFailure, CommitMeta, MigrationBootstrap, MigrationBootstrapParts, check_commit_fault,
    migration_destination_id,
};
use tracing::instrument;

use crate::logic::ConsequenceStateSplit;
use crate::logic::{
    enforce_triggered_consequences, event_log_entries_for_consequences,
    event_log_entries_for_consequences_after_side_effect,
};
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::actor::signer::CommandSigner;
use scp_runtime_core::context::actor::state::PerContextState;
use scp_runtime_core::context::shared::governance::EnforceConsequencesCtx;
use scp_runtime_core::context::state::{
    CEILING_CHANGE_NOTIFICATION_PERIOD_SECS, CommitFaultMarker, CommitOperation,
    ContentKeysRotatedResult, ECONOMIC_POLICY_NOTIFICATION_PERIOD_SECS,
    EXECUTED_PROPOSALS_TTL_SECS, GovernanceActionResult, GovernanceReconfiguredResult,
    MAX_OUTLET_INTERFACES, MAX_PENDING_COMMITS, MAX_REGISTERED_OUTLETS, MigrationProposedResult,
    MigrationState, PendingCeilingModification, PendingCommit, PendingEconomicPolicyChange,
    ProposalOutcome, RestoreAccessResult, RevokeResult, SuspendMemberResult, commit_retry_backoff,
    context_id_to_bytes, require_active, require_migrating_out, strip_event_payload,
};

// ---------------------------------------------------------------------------
// check_commit_fault_marker (transitive helper, already actor-shape)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// emit helpers — re-export for convenience
// ---------------------------------------------------------------------------

/// Emit an event into the actor's receive buffer + optional broadcast
/// channel. Mirrors the legacy `PerContextState::emit_event` body but
/// works on actor-owned state.
fn emit(state: &mut PerContextState, event: ContextEvent, context_id: &str, deps: &ActorDeps) {
    deps.emit_event_into(&mut state.receive_buffer, event, context_id);
}

// ---------------------------------------------------------------------------
// build_governance_context (transitive helper, actor-shape)
// ---------------------------------------------------------------------------

/// Build a [`GovernanceContext`] from actor-owned state + a clock.
///
/// Used by every governance engine call that needs membership + epoch +
/// wall-clock context, and the roster: a `SingleAdmin` engine stores no admin
/// and a `Threshold` engine no signer set or threshold, so each call reads
/// them here, from the role state and the stored threshold
/// ([`PerContextState::governance_roster`], ADR-031 §6). Pure projection; no I/O.
pub fn build_governance_context(state: &PerContextState, clock: &dyn Clock) -> GovernanceContext {
    let members: Vec<(DID, String)> = state
        .membership
        .members()
        .map(|m| (m.did.clone(), m.role_name.clone()))
        .collect();
    GovernanceContext {
        context_id: state.handle.context_id().to_owned(),
        quorum: state.governance_roster(),
        members,
        current_epoch: Some(state.epoch().mls_epoch),
        now: clock.now_secs(),
    }
}

// ---------------------------------------------------------------------------
// governance_event_label (transitive helper, actor-shape — pure)
// ---------------------------------------------------------------------------

/// Governance-freeze auto-resolution timeout (§ SCP-272): a simultaneous-
/// conflict freeze auto-resolves this many seconds after it began. The expiry
/// instant (`freeze_start + FREEZE_TIMEOUT_SECONDS`) is the convergent deadline
/// recorded on the `GovernanceFreezeExpired` leaf (§7.3.1, §9.9.3).
const FREEZE_TIMEOUT_SECONDS: u64 = 48 * 60 * 60; // 48 hours

/// Returns the [`scp_event_log::EventType`] for a [`GovernanceEvent`] variant.
///
/// Pure projection over a borrowed event; no `state`/`deps` needed.
#[must_use]
pub const fn governance_event_label(event: &GovernanceEvent) -> scp_event_log::EventType {
    use scp_event_log::EventType;
    match event {
        GovernanceEvent::ProposalCreated { .. } => EventType::GovernanceProposalCreated,
        GovernanceEvent::VoteCast { .. } => EventType::GovernanceVoteCast,
        GovernanceEvent::VoteWithdrawn { .. } => EventType::GovernanceVoteWithdrawn,
        GovernanceEvent::ProposalResolved { .. } => EventType::GovernanceProposalResolved,
        GovernanceEvent::DeadlockRecovery { .. } => EventType::GovernanceDeadlockRecovery,
        GovernanceEvent::ConflictDetected { .. } => EventType::GovernanceConflictDetected,
        GovernanceEvent::ConflictResolved { .. } => EventType::GovernanceConflictResolved,
        GovernanceEvent::GovernanceActionExecuted { .. } => EventType::GovernanceActionExecuted,
    }
}

// ---------------------------------------------------------------------------
// translate_timeout_events (pure)
// ---------------------------------------------------------------------------

// `translate_timeout_events` (the actor-shape timeout-event translator)
// is defined at the bottom of this module and driven by the per-context
// actor's governance timeout handler.

// ---------------------------------------------------------------------------
// Read entry points
// ---------------------------------------------------------------------------

/// Fetch a single governance proposal by ID.
///
/// # Errors
///
/// - [`ContextError::GovernanceFailed`] if the proposal is not found.
pub fn get_proposal(
    state: &PerContextState,
    proposal_id: &ProposalId,
) -> Result<GovernanceProposal, ContextError> {
    state
        .governance()
        .engine
        .get_proposal(proposal_id)
        .cloned()
        .ok_or_else(|| {
            ContextError::GovernanceFailed(format!(
                "proposal not found: {}",
                hex::encode(proposal_id)
            ))
        })
}

/// Enumerate every governance proposal tracked by the context's engine.
#[must_use]
pub fn list_proposals(state: &PerContextState) -> Vec<GovernanceProposal> {
    state.governance().engine.list_proposals()
}

/// Snapshot the current migration metadata for the context, if any.
#[must_use]
pub fn migration_state(state: &PerContextState) -> Option<MigrationState> {
    state.migration_state.clone()
}

// ---------------------------------------------------------------------------
// tombstone_migrated_context (entry point — mutation)
// ---------------------------------------------------------------------------

/// Tombstone a context after migration grace period expiry (§5.11A.5).
///
/// # Errors
///
/// - [`ContextError::ContextNotActive`] if the context's handle is not
///   readable.
/// - [`ContextError::PermissionDenied`] if the context is not
///   `MigratingOut`, no migration metadata exists, or the grace
///   period has not yet expired.
/// - [`ContextError::NotInitialized`] if the actor has no event-log
///   provider attached.
#[instrument(skip_all, fields(context_id))]
pub async fn tombstone_migrated_context(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
) -> Result<(), ContextError> {
    let context_id_bytes = context_id_to_bytes(context_id);
    let now = deps.clock.now_secs();

    let handle_state = cell.handle.state();
    if handle_state != ContextState::MigratingOut {
        return Err(ContextError::PermissionDenied(
            "context is not in MigratingOut state — cannot tombstone".to_owned(),
        ));
    }

    let migration = cell.migration_state.as_ref().ok_or_else(|| {
        ContextError::PermissionDenied(
            "no migration state found despite MigratingOut state".to_owned(),
        )
    })?;

    if now < migration.grace_period_end {
        return Err(ContextError::PermissionDenied(format!(
            "migration grace period has not expired (ends at {}, now {})",
            migration.grace_period_end, now
        )));
    }

    let destination_id = migration.destination_context_id.clone();
    let migration_pid = migration.proposal_id;
    // Timer-triggered tombstone (grace period elapsed): the convergent leaf
    // timestamp is the pre-computed grace-period deadline (deterministic across
    // members), never local `now()` (§7.3.1, §9.9.3).
    let tombstone_ts = migration.grace_period_end;

    // The handle FSM is an external effect; the `.await` runs BEFORE the fail-
    // closed persist (the combinator closure is sync). A failed transition
    // returns early, before any `state`-field mutation or persist.
    cell.handle
        .transition_to(&ContextState::Tombstoned)
        .map_err(|_| {
            ContextError::PermissionDenied(
                "cannot transition from MigratingOut to Tombstoned".to_owned(),
            )
        })?;

    // ADR-049 §9 Class S: tombstoning is a terminal lifecycle transition (the
    // context is migrated out and must not silently re-open) — route the in-state
    // cleanup through `commit_class_s_keep` so it persists fail-closed (keep-
    // direction: on persist failure the tombstone STAYS — silently re-opening a
    // migrated-out context is the unsafe direction). The emit + timer/broadcast/
    // migration/participation cleanup (Class-C) ride the fail-closed persist via
    // `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        let tombstone_event = ContextEvent::ContextTombstoned {
            destination_context_id: destination_id.clone(),
            migration_proposal_id: migration_pid,
        };
        emit(state, tombstone_event, context_id, deps);
        // §9.10.4.1 "Leave, close and expiry": a terminal
        // context drops its previous routing ID and pending rotation work.
        state
            .class_s_mut()
            .pseudonym_rotation
            .discard_rotation_state();

        // TTL + governance timers are actor-owned arms (ADR-049 finding A3);
        // the tombstone leaves the context non-Active so `reconcile_timers`
        // clears the governance interval and disarms the TTL arm. Clear the
        // recorded TTL deadline HERE (durably, in the fail-closed snapshot) so a
        // stale absolute deadline cannot fire against the tombstoned context on
        // a later restore and despawn it — which would defeat tombstone finality
        // by making the id re-creatable (BUG-1).
        state.ttl_mut().timer.deadline_unix_secs = None;
        state.broadcast_context = None;
        state.migration_state = None;
        // M7: Participation decay on tombstone (#1530).
        state.governance_mut().decay_participation();
        Ok(())
    })
    .await?;

    let tombstone_payload =
        scp_event_log::payload::encode_payload(&scp_event_log::payload::ContextTombstonedPayload {
            destination_id,
            migration_proposal_id: migration_pid,
        })
        .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ContextTombstoned,
            "system",
            tombstone_payload,
            tombstone_ts,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    Ok(())
}

// ---------------------------------------------------------------------------
// acknowledge_commit_fault (entry point — mutation)
// ---------------------------------------------------------------------------

/// Acknowledge a commit broadcast fault and clear the fail-close
/// marker so the context can accept further mutations (PR #1606 C6).
///
/// # Errors
///
/// - [`ContextError::InvalidState`] if no fault marker is set.
#[instrument(skip_all, fields(context_id))]
pub fn acknowledge_commit_fault(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    context_id: &str,
) -> Result<CommitFaultMarker, ContextError> {
    // Clearing the commit-fault marker is a coalesced Class-C mutation (the
    // handler reports `mutated`; the run loop flushes the persist). Take it
    // through the non-persisting Class-C view — no per-site persist injected.
    cell.class_c_view()
        .commit_fault_mut()
        .take()
        .ok_or_else(|| {
            ContextError::InvalidState(format!(
                "context {context_id} has no commit fault to acknowledge"
            ))
        })
}

// ---------------------------------------------------------------------------
// withdraw_governance_vote (entry point — mutation)
// ---------------------------------------------------------------------------

/// Withdraw a previously-cast vote from a proposal.
///
/// # Errors
///
/// - [`ContextError::ContextNotActive`] if the context is not `Active`.
/// - [`ContextError::PermissionDenied`] if the engine rejects the
///   withdrawal (no prior vote, proposal already resolved, etc.).
/// - [`ContextError::NotInitialized`] if no event-log provider is
///   attached.
#[instrument(skip_all, fields(context_id))]
pub async fn withdraw_governance_vote(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_id: &ProposalId,
    voter_did: &DID,
) -> Result<ProposalStatus, ContextError> {
    require_active(&cell.handle)?;

    // `gov_ctx` is a pure projection over `&PerContextState` (cell `Deref`).
    let gov_ctx = build_governance_context(&*cell, &*deps.clock);
    // Committer-assigned convergent leaf timestamp for the withdrawal commit:
    // the same value the engine context observes and the outgoing commit
    // envelope is stamped with; receivers copy it from the inbound envelope.
    // Never a per-member local reading divergent from the commit (§7.3.1,
    // §9.9.3).
    let withdraw_ts = gov_ctx.now;
    let (status, events) = {
        let mut view = cell.class_c_view();
        view.governance_class_c_mut()
            .engine_mut()
            .withdraw_vote(proposal_id, voter_did, &gov_ctx)
            .map_err(|e| ContextError::PermissionDenied(e.to_string()))?
    };

    let context_id_bytes = context_id_to_bytes(context_id);
    let mut event_count: u64 = 0;
    for event in &events {
        deps.event_log
            .append_context_event(
                scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                &context_id_bytes,
                governance_event_label(event),
                voter_did.as_ref(),
                withdraw_ts,
            )
            .await?;
        event_count += 1;
    }

    // Best-effort persist (matches the pre-migration unconditional
    // `persist_state_best_effort`); the checkpoint bump remains conditional on
    // events having been appended.
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        if event_count > 0 {
            *view.checkpoint_events_since_mut() += event_count;
        }
    })
    .await;

    Ok(status)
}

// ---------------------------------------------------------------------------
// apply_pending_ceiling_modification (entry point — conditional mutation)
// ---------------------------------------------------------------------------

/// Apply a pending ceiling modification when its notification period
/// has elapsed (M7, §5.3.2).
///
/// # Errors
///
/// - [`ContextError::ContextNotActive`] if the context is not `Active`.
/// - [`ContextError::NotInitialized`] if no event-log provider is
///   attached.
#[instrument(skip_all, fields(context_id))]
pub async fn apply_pending_ceiling_modification(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    current_timestamp: u64,
) -> Result<bool, ContextError> {
    require_active(&cell.handle)?;

    let pending = match &cell.governance().pending_ceiling_modification {
        Some(p) if p.is_effective(current_timestamp) => p.clone(),
        _ => return Ok(false),
    };

    // ADR-049 §9 Class S: applying a ceiling modification is a downward-
    // authorization transition (the effective capability ceiling lowers) — route
    // the ceiling-lower + pending-clear through `commit_class_s_keep` so it
    // persists fail-closed (keep-direction: on persist failure the lowered
    // ceiling STAYS — restoring the prior, broader ceiling is the unsafe
    // direction). The not-yet-effective early return above ran before any
    // mutation. The `ceiling` set + pending clear (Class-C) ride the fail-closed
    // persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        // ADR-049 §9: downward-auth ceiling WRITE via the named `set_ceiling`
        // mutator, inside this fail-closed-persisting `commit_class_s_keep`.
        // `set_ceiling` re-validates the whole replacement against the
        // ceiling-entry grammar (spec §5.3.1.1) before storing: the
        // construction invariant holds even if a malformed pending modification
        // somehow reached this apply step (it cannot — `execute_modify_ceiling`
        // rejects malformed entries at propose/stage time — but the invariant is
        // enforced by construction at the write, not assumed). On a rejected
        // write the prior ceiling stays and the pending record is NOT cleared.
        state
            .role_state
            .set_ceiling(CapabilityCeiling::new(
                pending.new_capabilities.iter().cloned(),
            ))
            .map_err(|e| match e {
                // A ceiling the signer-ceiling rule refuses keeps its typed
                // error (ADR-031 §6).
                scp_protocol::context::roles::RoleError::Context(err) => err,
                other => ContextError::InvalidState(format!(
                    "pending ceiling modification has a malformed entry: {other}"
                )),
            })?;
        state.governance_mut().pending_ceiling_modification = None;
        Ok(())
    })
    .await?;

    let context_id_bytes = context_id_to_bytes(context_id);
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::CeilingModified,
            "",
            // Timer-triggered deferred application: the convergent leaf timestamp is
            // the pre-computed effective deadline (deterministic across members),
            // never local `now()` (§7.3.1, §9.9.3).
            pending.effective_at,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    Ok(true)
}

// ---------------------------------------------------------------------------
// apply_pending_economic_policy_change (entry point — conditional mutation)
// ---------------------------------------------------------------------------

/// Apply a pending economic-policy change when its notification
/// period has elapsed.
///
/// # Errors
///
/// - [`ContextError::ContextNotActive`] if the context is not `Active`.
/// - [`ContextError::NotInitialized`] if no event-log provider is
///   attached.
#[instrument(skip_all, fields(context_id))]
pub async fn apply_pending_economic_policy_change(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    current_timestamp: u64,
) -> Result<bool, ContextError> {
    // Applying a matured pending economic-policy change is Class-C governance
    // config. The active-state gate + effective-window read go through the
    // cell's `Deref`; the `economic_policy` set + `pending` clear (Class-C) ride
    // `commit_class_c_best_effort`, preserving the prior best-effort persist
    // exactly. The not-yet-effective early return runs before any mutation.
    require_active(&cell.handle)?;

    let pending = match &cell.governance().pending_economic_policy_change {
        Some(p) if p.is_effective(current_timestamp) => p.clone(),
        _ => return Ok(false),
    };

    let effective_at = pending.effective_at;
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        let gov = view.governance_class_c_mut();
        *gov.economic_policy_mut() = Some(pending.new_policy);
        *gov.pending_economic_policy_change_mut() = None;
    })
    .await;

    let context_id_bytes = context_id_to_bytes(context_id);
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::EconomicPolicyApplied,
            "",
            // Timer-triggered deferred application: the convergent leaf timestamp is
            // the pre-computed effective deadline (deterministic across members),
            // never local `now()` (§7.3.1, §9.9.3).
            effective_at,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    Ok(true)
}

// ---------------------------------------------------------------------------
// detect_and_handle_conflicts (transitive helper, actor-shape)
// ---------------------------------------------------------------------------

/// Detects and handles conflicts when a proposal becomes approved
/// (ADR-031 §7).
pub fn detect_and_handle_conflicts(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    new_proposal: &GovernanceProposal,
) -> Vec<GovernanceEvent> {
    let mut events = Vec::new();
    // Wall-clock timestamp — used ONLY for the local audit slot of
    // `approved_proposals`. NOT used for the freeze start time (that is
    // derived convergently from the conflicting proposals' signed
    // `created_at`, below) and never used for sequence comparison (H10).
    let current_timestamp = deps.clock.now_secs();

    // H10: assign the monotonic seq for the new proposal up front, and
    // bump the counter immediately so any nested or concurrent call
    // cannot reuse it.
    let new_seq = {
        let mut view = cell.class_c_view();
        let gov = view.governance_class_c_mut();
        let seq = gov.next_proposal_seq();
        *gov.next_proposal_seq_mut() = seq.saturating_add(1);
        seq
    };

    // Check for conflicts with existing approved proposals (read via the
    // cell's `Deref`).
    let conflicts: Vec<_> = conflicting_approved(cell, new_proposal)
        .map(
            |(existing_id, (existing_proposal, existing_seq, existing_timestamp))| {
                (
                    *existing_id,
                    *existing_seq,
                    *existing_timestamp,
                    existing_proposal.clone(),
                )
            },
        )
        .collect();

    for (conflicting_id, conflicting_seq, _conflicting_timestamp, conflicting_proposal) in conflicts
    {
        match new_seq.cmp(&conflicting_seq) {
            std::cmp::Ordering::Equal => {
                // Convergent freeze start: derive from the conflicting proposals'
                // signed `created_at` values, never local `now()`. Every member
                // observes the same two signed proposals, so
                // `max(created_at_a, created_at_b)` is identical across members and
                // tamper-evident (it is bound into the signed proposals). The
                // `GovernanceFreezeExpired` leaf (`freeze_start + FREEZE_TIMEOUT`)
                // is thus convergent-by-construction (§7.3.1, §9.9.3), matching the
                // committer-assigned-timestamp treatment of other governance leaves.
                //
                // SECURITY (residual, accepted): `created_at` is proposer-chosen
                // and backdatable (signature-bound only against third parties), so
                // `freeze_start` — and thus the auto-resolution deadline — can be
                // pulled earlier than honest wall-clock. Unlike the deferred
                // ceiling / economic-policy windows (whose apply gate is pinned to
                // a local non-backdatable `observed_at + PERIOD` floor in
                // `is_effective`), the freeze is NOT an authorization control: it
                // is a liveness safety valve that auto-resolves a stuck two-proposal
                // deadlock. Backdating only ENDS a deadlock earlier (benign for
                // safety, and never grants capability), and it requires TWO
                // conflicting SIGNED proposals at the same sequence — i.e. two
                // colluding signers, not a unilateral proposer. The
                // local-floor treatment is therefore intentionally not applied
                // here: it would force widening the `governance.freeze` tuple and
                // its expiry/leaf-deadline consumers for no authorization gain.
                let freeze_start = new_proposal.created_at.max(conflicting_proposal.created_at);
                *cell.class_c_view().governance_class_c_mut().freeze_mut() =
                    Some((new_proposal.proposal_id, conflicting_id, freeze_start));
                events.push(GovernanceEvent::ConflictDetected {
                    proposal_a: new_proposal.proposal_id,
                    proposal_b: conflicting_id,
                });
            }
            std::cmp::Ordering::Less => {
                cell.class_c_view()
                    .governance_class_c_mut()
                    .approved_proposals_mut()
                    .remove(&conflicting_id);
                events.push(GovernanceEvent::ConflictResolved {
                    winner_id: new_proposal.proposal_id,
                    loser_id: conflicting_id,
                });
            }
            std::cmp::Ordering::Greater => {
                events.push(GovernanceEvent::ConflictResolved {
                    winner_id: conflicting_id,
                    loser_id: new_proposal.proposal_id,
                });
                return events; // Don't add the new proposal
            }
        }
    }

    if !events.iter().any(|e| matches!(e, GovernanceEvent::ConflictResolved { loser_id, .. } if *loser_id == new_proposal.proposal_id))
    {
        cell.class_c_view()
            .governance_class_c_mut()
            .approved_proposals_mut()
            .insert(
                new_proposal.proposal_id,
                (new_proposal.clone(), new_seq, current_timestamp),
            );
    }

    events
}

// ---------------------------------------------------------------------------
// check_and_resolve_expired_freezes (transitive helper, actor-shape)
// ---------------------------------------------------------------------------

/// Whether the standing governance freeze has passed its timeout at `now`
/// (ADR-031 §7), so [`check_and_resolve_expired_freezes`] at `now` clears it.
fn freeze_has_expired(
    cell: &scp_runtime_core::context::actor::class_s::ClassSCell,
    now: u64,
) -> bool {
    cell.governance()
        .freeze
        .is_some_and(|(_, _, freeze_start)| {
            now.saturating_sub(freeze_start) >= FREEZE_TIMEOUT_SECONDS
        })
}

/// Checks for and resolves the governance freeze expired at `now` (ADR-031
/// §7).
pub fn check_and_resolve_expired_freezes(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    now: u64,
) -> Vec<GovernanceEvent> {
    if freeze_has_expired(cell, now)
        && let Some((proposal_a, proposal_b, _)) = cell.governance().freeze
    {
        let mut view = cell.class_c_view();
        let gov = view.governance_class_c_mut();
        gov.approved_proposals_mut().remove(&proposal_a);
        gov.approved_proposals_mut().remove(&proposal_b);
        *gov.freeze_mut() = None;

        return vec![
            GovernanceEvent::ConflictResolved {
                winner_id: proposal_b,
                loser_id: proposal_a,
            },
            GovernanceEvent::ConflictResolved {
                winner_id: proposal_a,
                loser_id: proposal_b,
            },
        ];
    }

    Vec::new()
}

// ---------------------------------------------------------------------------
// fail_close_remove_member (private transitive helper)
// ---------------------------------------------------------------------------

/// Sender-key step failed after the MLS commit succeeded. Mark the
/// context fail-closed via [`CommitFaultMarker`] and surface a typed
/// `CryptoFailed` error so the operator must `acknowledge_commit_fault`
/// before subsequent sends can resume.
fn fail_close_remove_member(
    state: &mut PerContextState,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    operation: &str,
    error: &str,
) -> Result<(), ContextError> {
    tracing::error!(
        context_id,
        member = %did,
        op = operation,
        error,
        "{operation} failed after MLS removal — fail-closing context"
    );
    state.commit_fault = Some(CommitFaultMarker {
        operation: CommitOperation::RemoveMember {
            target_did: did.clone(),
        },
        reason: format!("{operation} failed: {error}"),
        failed_at: deps.clock.now_secs(),
        retry_count: 0,
    });
    Err(ContextError::CryptoFailed(format!(
        "{operation} failed after MLS removal of {did}: {error}"
    )))
}

// ---------------------------------------------------------------------------
// execute_suspend_member (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes a `SuspendMember` governance action.
pub async fn execute_suspend_member(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    capabilities: &[Capability],
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;

    // ADR-049 §9 Class S: member suspension is a downward-authorization
    // transition — route the `role_state` mutation + emit through
    // `commit_class_s_keep` so it persists fail-closed (keep-direction: on
    // persist failure the suspension STAYS applied — un-suspending a member the
    // caller was told was suspended is the unsafe direction). The
    // reject-before-mutate guards return `Err` from inside the closure (no
    // persist runs); the `role_state` strip + emit (Class-C) ride the SAME
    // fail-closed persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;

        if !view.role_state.ceiling().contains(&Capability::MemberBan) {
            return Err(ContextError::PermissionDenied(
                "member:ban (MemberBan) capability not in ceiling".to_owned(),
            ));
        }
        if !view.membership.contains(did) {
            return Err(ContextError::MemberNotFound(did.to_string()));
        }

        let state = view.rest_mut();
        // The role state refuses a DID it does not hold as a member (a
        // broadcast subscriber is in `membership` only), before any write, so
        // no suspension reaches a record that restore refuses.
        state
            .role_state
            .suspend_capabilities(did.as_ref(), capabilities.iter().cloned())
            .map_err(|_| ContextError::MemberNotFound(did.to_string()))?;

        emit(
            state,
            ContextEvent::CapabilitiesSuspended {
                did: did.clone(),
                capabilities: capabilities.to_vec(),
            },
            context_id,
            deps,
        );
        Ok(())
    })
    .await?;

    let context_id_bytes = context_id_to_bytes(context_id);
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::MemberSuspended,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_revoke (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes a `Revoke` governance action — cryptographic key destruction.
///
/// Returns the number of rotated authors (for broadcast contexts).
///
/// # Errors
///
/// [`ContextError::PermissionDenied`] or [`ContextError::MemberNotFound`] when
/// the revoke is refused, and the MLS, persistence or event-log error of a
/// failed step.
#[allow(clippy::too_many_lines)]
pub async fn execute_revoke(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    access: AccessScope,
    meta: CommitMeta<'_>,
) -> Result<usize, ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // SECURITY-FLAG (ADR-049 §9, FC→FC, no behaviour change): revocation
    // (capability / access / write) is a DOWNWARD-AUTHORIZATION Class-S
    // transition — it MUST persist fail-closed so a crash cannot re-grant
    // authority the caller was told was revoked. The suspension /
    // read-exclusion / access-key writes + their checks are STAGED inside the
    // `commit_class_s_keep` closure (reached via `view.rest_mut()`, which the
    // fail-closed combinator may hand out), and the combinator performs the
    // SAME fail-closed persist the prior inline `persist_state_fail_closed`
    // did (keep-direction: a downward suspension stays applied even if the
    // persist fails — un-applying it would re-grant the revoked authority).
    // A check reject (`Err` from the closure) returns before any persist,
    // exactly as the prior early returns did. Broadcast security state (author
    // block lists + governance-ban key-epoch advance) now rides the Class-S
    // `ContextSnapshot`, so the combinator's fail-closed persist covers it
    // ATOMICALLY with `read_exclusion_list` — the prior trailing best-effort
    // `persist_broadcast_snapshot` (a separate warn-and-continue write) is gone
    // (§5.14.8 block-before-serve). The post-persist external work (event-log
    // append, sender-key rotation, the coalesced `checkpoint_events_since` bump)
    // is UNCHANGED and runs after.
    let (rotated_authors, needs_sender_key_rotation) = cell
        .commit_class_s_keep(deps, context_id, |mut view| {
            let state = view.rest_mut();
            require_active(&state.handle)?;

            if !state.role_state.ceiling().contains(&Capability::MemberBan) {
                return Err(ContextError::PermissionDenied(
                    "member:ban (MemberBan) capability not in ceiling".to_owned(),
                ));
            }
            if !state.membership.contains(did) {
                return Err(ContextError::MemberNotFound(did.to_string()));
            }

            let mut rotated_authors: Vec<AuthorKeyRotation> = Vec::new();

            // Write revocation.
            // A suspension is written only for a DID the role state holds as a
            // member: a broadcast subscriber is in `membership` only, holds no
            // role capability to suspend, and its revocation is the author
            // block, the ban and the read exclusion below. Writing one for it
            // would store an entry that restore refuses.
            let role_member = state.role_state.is_member(did.as_ref());
            if matches!(access, AccessScope::Write | AccessScope::Both) {
                if role_member {
                    state
                        .role_state
                        .suspend_capabilities(did.as_ref(), [Capability::MessagesWrite])
                        .map_err(|_| ContextError::MemberNotFound(did.to_string()))?;
                }

                if let Some(ref mut bc) = state.broadcast_context {
                    match bc.block_author(&did.0) {
                        Ok(_) | Err(ContextError::MemberNotFound(_)) => {}
                        Err(e) => return Err(e),
                    }
                }

                emit(
                    state,
                    ContextEvent::WriteAccessRevoked { did: did.clone() },
                    context_id,
                    deps,
                );
            }

            // Read revocation.
            if matches!(access, AccessScope::Read | AccessScope::Both) {
                if role_member {
                    state
                        .role_state
                        .suspend_capabilities(did.as_ref(), [Capability::MessagesRead])
                        .map_err(|_| ContextError::MemberNotFound(did.to_string()))?;
                }

                state.access_mut().read_exclusion_list.insert(did.clone());

                if let Some(ref mut bc) = state.broadcast_context {
                    // `governance_ban_subscriber` ALWAYS records the durable ban
                    // AND rotates every author's broadcast key (forward secrecy,
                    // §9.5 / #2088), whether or not the DID is a current subscriber
                    // — a non-subscriber returns `Ok` with a NON-empty rotation set.
                    // The `MemberNotFound` arm now covers only the internal
                    // author-not-found safety net (unreachable in practice).
                    match bc.governance_ban_subscriber(&did.0, access) {
                        Ok(r) => {
                            rotated_authors = r.rotated_authors;
                        }
                        Err(ContextError::MemberNotFound(_)) => {}
                        Err(e) => return Err(e),
                    }
                } else {
                    state
                        .access_mut()
                        .access_key_store
                        .remove(context_id, did.as_ref());
                    // No sender key is pushed to a read-revoked member: its
                    // queued distributions go in this persist, and the
                    // exclusion list above keeps later ones from being built
                    // (spec 09 §9.16.10). Its own sender key stays; a Read
                    // revoke leaves it able to write.
                    state.drop_queued_distributions_to(did.as_ref())?;
                }

                emit(
                    state,
                    ContextEvent::ReadAccessRevoked { did: did.clone() },
                    context_id,
                    deps,
                );
                emit(
                    state,
                    ContextEvent::AccessKeyRevoked { did: did.clone() },
                    context_id,
                    deps,
                );
            }

            let needs_sender_key_rotation =
                matches!(access, AccessScope::Write | AccessScope::Both)
                    && state.broadcast_context.is_none();
            // The rotation the revoke owes persists with it, so a rotation
            // that fails stays owed (spec 09 §9.16.9 "A rotation that fails").
            if needs_sender_key_rotation {
                state.mark_sender_key_rotation_pending()?;
            }

            Ok((rotated_authors, needs_sender_key_rotation))
        })
        .await?;

    let access_revoked_payload =
        scp_event_log::payload::encode_payload(&scp_event_log::payload::AccessRevokedPayload {
            target_did: did.as_ref().to_owned(),
        })
        .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::AccessRevoked,
            actor_did,
            access_revoked_payload,
            timestamp_secs,
        )
        .await?;
    // Class-C counter bump for the AccessRevoked leaf, inline immediately after
    // its `?`-append. The counter must track the true durable-leaf count
    // (governance_logic.rs:156-158) to prevent §9.9.3 checkpoint-position drift.
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    // §5.14.10: one KeyEpochAdvance leaf per author whose broadcast key was
    // rotated by the governance ban. Each rotation advances by exactly 1, so
    // old_epoch = new_epoch.saturating_sub(1).
    //
    // THIS LOOP MUST NOT RETURN `Err`. By the time it runs, the ban and every
    // author-key rotation are durably persisted (the fail-closed
    // `commit_class_s_keep` above) and the `AccessRevoked` anchor leaf is
    // appended, so an `Err` here would tell the caller that a revoke which
    // landed did not land. `execute_governance_action` keeps the proposal's
    // replay marker whenever the cell's `mutation_epoch` advanced during
    // dispatch, so the `Err` would not re-arm replay; it would only misreport
    // the outcome and skip the remaining authors' leaves.
    // `governance_ban_subscriber` rotates every author unconditionally (it has
    // no already-banned early return), which is why a replayed RevokeAccess
    // would advance every author's epoch a SECOND time, write a second
    // `AccessRevoked` leaf, and leave this member's log divergent from every
    // member that applied the commit once — a divergence §9.9.3 reads as
    // equivocation. The epoch rule in `execute_governance_action` closes that
    // replay for every helper in this file.
    //
    // The failure still reaches an operator: each miss logs at ERROR with the
    // context, the author DID, and the underlying error. A log line is an
    // honest signal that the log is short a leaf; an `Err` return is a false
    // one, because it reports "the revoke did not happen" about a revoke that
    // did happen.
    //
    // The counter is bumped INLINE in the success arm, never coalesced at the
    // end, so the leaves that did land are still credited when a later one
    // fails.
    for rotation in &rotated_authors {
        let old_epoch = rotation.new_epoch.saturating_sub(1);
        match scp_event_log::payload::encode_payload(
            &scp_event_log::payload::KeyEpochAdvancePayload {
                old_epoch,
                new_epoch: rotation.new_epoch,
            },
        ) {
            Ok(payload) => {
                if let Err(e) = deps
                    .event_log
                    .append_context_event_with_payload(
                        scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                        &context_id_bytes,
                        scp_event_log::EventType::KeyEpochAdvance,
                        rotation.author_did.as_str(),
                        payload,
                        timestamp_secs,
                    )
                    .await
                {
                    tracing::error!(
                        context_id = %context_id,
                        author_did = %rotation.author_did,
                        error = %e,
                        "KeyEpochAdvance event-log append failed after governance ban — \
                         the event log is short one leaf for this author"
                    );
                } else {
                    *cell.class_c_view().checkpoint_events_since_mut() += 1;
                }
            }
            Err(e) => {
                tracing::error!(
                    context_id = %context_id,
                    author_did = %rotation.author_did,
                    error = %e,
                    "KeyEpochAdvance payload encode failed after governance ban — \
                     the event log is short one leaf for this author"
                );
            }
        }
    }

    // H7: rotate the sender key after a write-side revocation. Everything above
    // is durable and the revoke stands: a rotation that fails stays pending,
    // `seal` refuses until the governance timer lands it, and an event
    // reports it (spec 09 §9.16.9 "A rotation that fails").
    if needs_sender_key_rotation {
        deps.domains
            .lifecycle
            .rotate_sender_key_and_distribute(cell, deps, context_id)
            .await;
    }

    Ok(rotated_authors.len())
}

// ---------------------------------------------------------------------------
// execute_restore_access (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes a `RestoreAccess` governance action.
///
/// # Errors
///
/// [`ContextError::PermissionDenied`] or [`ContextError::NothingToRestore`] when
/// the restore is refused, and the persistence or event-log error of a failed
/// step.
pub async fn execute_restore_access(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    capabilities: &[Capability],
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // SECURITY-FLAG (ADR-049 §9, CONSCIOUS SAFE STRENGTHENING best-effort→FC):
    // restoring access (clearing a suspension / read-exclusion, re-minting the
    // access key) was persisted BEST-EFFORT. It is routed here through
    // `commit_class_s_keep`, a FAIL-CLOSED persist. This is strictly safer and
    // shrinks the best-effort allowlist: a coalesce-window rollback of a
    // restore would silently re-suspend a member the caller was told was
    // restored — a liveness regression, not a security one — but failing closed
    // here never re-opens an authorization the caller observed as denied (the
    // direction §9 protects), so the strengthening introduces no new risk and
    // removes one. Keep-direction: a restore that did not durably land stays
    // applied in memory and the persist error surfaces (the member is, if
    // anything, MORE permissioned in memory than on disk — the safe direction).
    // The check rejects (`Err` from the closure) run before any persist exactly
    // as the prior early returns did. Broadcast block-list state now rides the
    // Class-S `ContextSnapshot`, so the combinator's fail-closed persist covers the
    // governance-unban block-list REMOVE atomically — the prior trailing
    // best-effort `persist_broadcast_snapshot` is gone. The post-persist external
    // work (event-log append, coalesced `checkpoint_events_since` bump) is
    // unchanged.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        require_active(&state.handle)?;

        if !state.role_state.ceiling().contains(&Capability::MemberBan) {
            return Err(ContextError::PermissionDenied(
                "member:ban (MemberBan) capability not in ceiling".to_owned(),
            ));
        }

        let nothing_suspended_for_request = !state
            .role_state
            .restores_anything(did.as_ref(), capabilities);
        let read_excluded = state.access().read_exclusion_list.contains(did);
        let read_requested = capabilities.contains(&Capability::MessagesRead);
        // #2088 Finding 2: a durable broadcast ban is a restorable condition too.
        // BOTH `suspended_capabilities` and `read_exclusion_list` are wiped by the
        // banned subject's own self-leave (`leave_context` clears role suspension
        // and the exclusion entry) — but the durable `banned_subscribers` record
        // survives it by design. Without this, `RestoreAccess{MessagesRead}` after
        // a leave would short-circuit `NothingToRestore` and never reach
        // `governance_unban_subscriber`, leaving the DID PERMANENTLY banned with no
        // authority recovery — falsifying the "cleared ONLY by RestoreAccess"
        // invariant. Treat an outstanding durable ban as a read-restorable signal.
        let durably_banned = state
            .broadcast_context
            .as_ref()
            .is_some_and(|bc| bc.is_banned(did.as_ref()));
        if nothing_suspended_for_request && !(read_requested && (read_excluded || durably_banned)) {
            return Err(ContextError::NothingToRestore(format!(
                "no suspended capabilities to restore for {did}"
            )));
        }

        state
            .role_state
            .restore_capabilities(did.as_ref(), capabilities);

        let has_read = capabilities.contains(&Capability::MessagesRead);
        if has_read {
            state.access_mut().read_exclusion_list.remove(did);

            if let Some(bc) = state.broadcast_context.as_mut() {
                bc.governance_unban_subscriber(&did.0);
            }

            if state.broadcast_context.is_none() {
                let restored_key = scp_protocol::crypto::access_keys::generate_access_key(
                    context_id,
                    did.as_ref(),
                );
                state
                    .access_mut()
                    .access_key_store
                    .set(context_id, did.as_ref(), restored_key);
            }

            emit(
                state,
                ContextEvent::ReadAccessRestored { did: did.clone() },
                context_id,
                deps,
            );
            emit(
                state,
                ContextEvent::AccessKeyRestored {
                    did: did.clone(),
                    new_epoch: 1,
                },
                context_id,
                deps,
            );
        }

        if capabilities.contains(&Capability::MessagesWrite) {
            emit(
                state,
                ContextEvent::WriteAccessRestored { did: did.clone() },
                context_id,
                deps,
            );
        }

        Ok(())
    })
    .await?;

    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::AccessRestored,
            actor_did,
            timestamp_secs,
        )
        .await?;
    // Coalesced Class-C counter bump (rides the next run-loop persist).
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    Ok(())
}

// ---------------------------------------------------------------------------
// execute_add_member (per-action leaf helper)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn execute_add_member(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    role: &str,
    // The invitee's TLS-serialized MLS `KeyPackage`, carried on the actor
    // command envelope by the invitation-sealing caller
    // ([`scp_runtime_core::context::supervisor::Supervisor::invite_member`]) and threaded
    // through the governance dispatch to here. `Some(..)` on the real
    // invitation path; `None` on the generic FFI `AddMember` arm, which never
    // carried a real add, where production `add_member` errors and
    // `cfg(test)`/`testing` returns an empty `AddMemberOutput` (preserving the
    // non-crypto pipeline). `execute_reset_member` does not come here: it
    // builds its one remove-and-add Commit itself and refuses a missing key
    // package.
    key_package: Option<&[u8]>,
    meta: CommitMeta<'_>,
) -> Result<scp_protocol::context::builder::AddMemberOutput, ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    require_active(&cell.handle)?;

    // Every precondition of the admission that follows the MLS add is
    // checked here, before it (spec 05 §5.3.2 step 8): the add is irreversible,
    // so a role the context does not define must refuse the admission with no
    // MLS member added. The check returns the `Admission` that the step after
    // the add consumes, and `ContextRoleState::admit` cannot fail.
    let admission = cell
        .role_state
        .check_admission(did.as_ref(), role)
        .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;

    // Bind the supplied KeyPackage to the target DID BEFORE the add: the KP's
    // MLS credential DID MUST equal `did`, or a caller could add a member under
    // one DID using a KeyPackage minted for a different identity. Under
    // `cfg(test)`/`testing` with `None` this is a no-op (matches the mock
    // fixture); in production a mismatched or malformed KP is rejected here.
    //
    // ADR-049 §15 / SCP-CRYPTOMOVE-000c: the stateless validation routes through
    // the stateless `MlsBackend` (`deps.mls`) — the provider `validate_key_package`
    // copy is retired from the production call path (§15 grants no carve-out; the
    // symbol is retained only as a test-exercised copy at `crypto/mls/provider.rs`).
    // `validate_key_package` runs the full validation (signature / hardened-clock
    // lifetime / ciphersuite) ONCE and returns the authenticated `credential_did`
    // extracted from the same validated leaf, so the DID binding is preserved
    // here as a single validate-and-bind under the same hardened clock the MLS
    // add uses — no second parse or re-validation.
    match key_package {
        Some(bytes) => {
            let validated = deps
                .mls
                .validate_key_package(bytes, deps.clock.as_ref())
                .await
                .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;
            let owner_did: &str = did.as_ref();
            if validated.credential_did.as_str() != owner_did {
                return Err(ContextError::MembershipFailed(
                    "key package credential DID does not match target DID".to_string(),
                ));
            }
        }
        None => {
            if !scp_runtime_types::TESTING {
                return Err(ContextError::MembershipFailed(
                    "production add_member requires MLS key package bytes".to_string(),
                ));
            }
        }
    }

    // The invitee's KeyPackage is carried on the command envelope (`Some` on
    // the invitation path). Under `cfg(test)`/`testing` with `None` the actor
    // returns an empty `AddMemberOutput`, preserving the non-crypto pipeline
    // tests. This is what makes `GovernanceAction::AddMember` do a REAL MLS add
    // in production (§5.12.3) rather than erroring on a missing KP.
    //
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): the MLS add runs on the ACTOR-OWNED
    // crypto (`PerContextState::add_member`), not the provider — after the
    // create/welcome take, `deps.crypto.add_member` fails closed
    // ("context state owned by actor"). `add_member` is §9 Class-S (the epoch
    // bump is durably persisted fail-closed before ack), reached only through
    // `rest_mut()` inside `commit_class_s_keep`, mirroring the `join_context`
    // add path. On add failure NO MLS rollback is needed (no member was added),
    // matching the prior provider disposition; the error propagates unchanged.
    //
    // The role-state admission and the membership-list add run in the same
    // fail-closed step, after the MLS add and with no fallible call after
    // them: a member the signer set names holds the signer capabilities from
    // admission (ADR-031 §6), so the insert can grant, and a failed persist
    // leaves neither the role-state member nor the membership-list entry.
    let add_output = cell
        .commit_class_s_keep(deps, context_id, |mut v| {
            let state = v.rest_mut();
            let add_output =
                scp_runtime_core::context::shared::lifecycle::add_member_and_queue_distribution(
                    state,
                    deps,
                    did.as_ref(),
                    key_package,
                )
                .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;
            let tokens = state.role_state.admit(admission, &*deps.clock);
            state
                .membership
                .add_member(did.clone(), role.to_owned(), tokens);
            Ok(add_output)
        })
        .await?;

    // Clone the Welcome + Commit for the return value (the invitation-sealing
    // caller needs the Welcome to seal the bundle; the Commit is surfaced for
    // observability) and for the existing-member broadcast below, BEFORE the
    // originals are moved into the `WelcomeGenerated` emit. The add queued the
    // inviter's CURRENT sender key for the new member in the same Class-S step
    // (the helper the join shares, spec 09 §9.16.2, §9.16.9); the publish pass
    // below delivers it.
    let welcome_bytes_out = add_output.welcome_bytes.clone();
    let commit_bytes_out = add_output.commit_bytes.clone();
    let commit_for_broadcast = add_output.commit_bytes.clone();

    let creator_did = cell.role_state.creator_did.clone();

    // Infallible in-state mutations + the MemberJoined / WelcomeGenerated emits,
    // all riding ONE best-effort persist.
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        let access_key =
            scp_protocol::crypto::access_keys::generate_access_key(context_id, did.as_ref());
        view.access_mut()
            .access_key_store
            .set(context_id, did.as_ref(), access_key);

        view.emit_event(
            ContextEvent::MemberJoined {
                member_did: did.clone(),
                role_name: role.to_owned(),
            },
            context_id,
            deps.event_tx.as_ref(),
        );

        // Emit the WelcomeGenerated event inline against actor-owned state.
        if !add_output.welcome_bytes.is_empty() {
            view.emit_event(
                ContextEvent::WelcomeGenerated {
                    context_id: context_id.to_owned(),
                    creator_did: DID(creator_did),
                    member_did: did.clone(),
                    welcome_bytes: scp_protocol::context::membership::RedactedBytes(
                        add_output.welcome_bytes,
                    ),
                    commit_bytes: scp_protocol::context::membership::RedactedBytes(
                        add_output.commit_bytes,
                    ),
                },
                context_id,
                deps.event_tx.as_ref(),
            );
        }
    })
    .await;

    // ROOT FIX (parity with `execute_remove_member` / `execute_reset_member`):
    // broadcast the MLS Commit to the EXISTING members. An MLS Add advances the
    // group epoch exactly like a Remove, so without this the add's Commit was only
    // buffered into the (broadcast-suppressed) `WelcomeGenerated` event and NEVER
    // reached the group — every existing member desynced from the admin after any
    // add. Routed through the same persistent retry queue (`try_broadcast_commit`
    // + `apply_broadcast_failure`) as the remove/reset commits. A no-op when
    // `commit_for_broadcast` is empty (the `cfg(test)` no-crypto pipeline).
    //
    // Hoisted AFTER the best-effort persist above (ADR-049 Decision 7 — transport
    // is async and cannot be awaited inside the sync closure). The broadcast is
    // async; on failure the retry-queue bookkeeping is applied Class-C (coalesced
    // — picked up by the actor's persist tick), which is this add's correct class
    // (member-add is not a downward-authorization transition — parity with the
    // pre-async `commit_class_c_best_effort` shape).
    if !commit_for_broadcast.is_empty()
        && let Some(failure) = try_broadcast_commit(
            deps,
            context_id,
            commit_for_broadcast,
            &CommitOperation::AddMember {
                target_did: did.clone(),
            },
        )
        .await
    {
        apply_broadcast_failure(
            cell.class_c_view().commit_broadcast_borrows(),
            deps,
            context_id,
            failure,
        );
    }

    // ADR-049 PR-7: deliver the queued join-time sender-key distribution to the
    // newly-added member over the MLS management channel (§9.16.2). Drains the
    // actor-owned `pending_distributions` the `distribute_sender_key` above
    // populated (same crypto state), MLS-wraps each entry, and sends it — the
    // MLS-wrap is mandatory (see `drain_and_deliver_sender_keys`). Runs AFTER the
    // best-effort persist (transport is async — ADR-049 Decision 7), matching the
    // remove/revoke drain call sites. The queued distribution was persisted with
    // the Add, so a failed publish stays queued for the governance timer's
    // retry and is reported by event (spec 09 §9.16.9). No-op on the
    // `cfg(test)` no-crypto pipeline (the queue is empty —
    // `distribute_sender_key` was skipped above).
    {
        deps.domains
            .lifecycle
            .drain_and_deliver_sender_keys(
                deps,
                &mut cell.class_c_view(),
                context_id,
                scp_runtime_core::context::shared::lifecycle::DistributionScope::NeverAttempted,
            )
            .await;
    }

    // Subject-bearing leaf (ADR-011 amendment): carry the *affected member*
    // (`did`) in the payload, not just `actor_did` (which on this admin-driven
    // add is the executing admin). Participation `participation_duration_secs`
    // (§7.3.2) attributes the join interval to this subject.
    deps.event_log
        .append_membership_change_leaf(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::MemberJoined,
            actor_did,
            &scp_event_log::payload::MembershipChangePayload {
                subject_did: did.as_ref().to_owned(),
                role_name: role.to_owned(),
            },
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(scp_protocol::context::builder::AddMemberOutput {
        welcome_bytes: welcome_bytes_out,
        commit_bytes: commit_bytes_out,
    })
}

// ---------------------------------------------------------------------------
// execute_remove_member (per-action leaf helper)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn execute_remove_member(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: member removal is a downward-authorization
    // transition — route the membership/role_state strip (and the MLS commit
    // boundary that precedes it) through `commit_class_s_keep` so the removal
    // persists fail-closed (keep-direction: on persist failure the removal
    // STAYS — re-admitting a removed member is the unsafe direction). The
    // reject-before-mutate guard and the two MLS fail-close arms return `Err`
    // from inside the closure (no persist runs — preserving today's behavior
    // where the fail-close `commit_fault` marker is set but NOT persisted before
    // the early return). All structural mutations + emit + broadcast + sender-
    // key drain ride the SAME fail-closed persist via `view.rest_mut()`.
    let (removed_role_name, remove_commit_bytes) = cell
        .commit_class_s_keep(deps, context_id, |mut view| {
            let state = view.rest_mut();

            require_active(&state.handle)?;

            if !state.membership.contains(did) {
                return Err(ContextError::MemberNotFound(did.to_string()));
            }

            // Role at departure, captured BEFORE the strip below for the
            // subject-bearing MemberLeft leaf (ADR-011 amendment; §7.3.2).
            let removed_role_name = state
                .membership
                .get(did.as_ref())
                .map_or_else(String::new, |info| info.role_name.clone());

            // H9: MLS group removal FIRST (hard security boundary). ADR-049 PR-7:
            // the whole in-closure crypto orchestration (MLS remove, per-member
            // sender-key prune, sender-key rotation) is driven on the actor's
            // `state` — all riding this ONE `commit_class_s_keep` fail-closed
            // persist (Class-S), so the epoch bump is durable. `local_did` is
            // sourced from the retained `deps.crypto.local_did()`.
            let remove_output = state
                .remove_member(deps.crypto.local_did(), did.as_ref(), deps.clock.as_ref())
                .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;

            if let Err(e) = state.remove_member_sender_key(did.as_ref()) {
                return fail_close_remove_member(
                    state,
                    deps,
                    context_id,
                    did,
                    "remove_member_sender_key",
                    &e.to_string(),
                )
                .map(|()| (String::new(), None));
            }
            // ADR-049 PR-6: prune the departed member's Class-M registry floors
            // (member-granular; siblings + the local scalar retained). See
            // `Supervisor::remove_member_floors` for why no membership sweep.
            deps.supervisor
                .remove_member_floors(&context_id_bytes, did.as_ref());

            if let Err(e) = state.rotate_sender_key(deps.crypto.local_did(), deps.event_tx.as_ref())
            {
                return fail_close_remove_member(
                    state,
                    deps,
                    context_id,
                    did,
                    "rotate_sender_key",
                    &e.to_string(),
                )
                .map(|()| (String::new(), None));
            }
            // ADR-049 PR-6/PR-7: rotate succeeded (the Err arm returns above) —
            // advance the durably-bumped local epoch (read from the actor `state`,
            // which the rotate above advanced) in the authoritative floor registry
            // (fail-closed anti-replay backstop). Read-authority follows
            // write-authority.
            scp_runtime_core::context::shared::messaging::mirror_forward_local_sender_epoch(
                deps,
                &context_id_bytes,
                state.local_sender_key_epoch(),
            )?;

            // Clean teardown of every per-DID record (spec §5.6.1): membership,
            // role state, access key, read exclusion and pseudonym routing ID,
            // inside this fail-closed persist (ADR-049 §9).
            state.remove_member_state(context_id, did);
            // §9.10.4.1 membership trigger, persisted with the removal.
            scp_runtime_core::context::actor::pseudonym_rotation::note_member_removed(
                state,
                deps.crypto.local_did(),
                did.as_ref(),
            );

            emit(
                state,
                ContextEvent::MemberLeft {
                    member_did: did.clone(),
                },
                context_id,
                deps,
            );

            // Capture the removal Commit bytes; the ASYNC broadcast + sender-key
            // delivery run AFTER the fail-closed persist, outside this sync
            // `_keep` closure (ADR-049 Decision 7 — transport is async). `None`
            // on the fail-close paths above, which skip the broadcast/drain
            // exactly as the pre-hoist early returns did.
            Ok((removed_role_name, Some(remove_output.commit_bytes)))
        })
        .await?;

    // Async transport ops AFTER the Class-S removal persist (ADR-049 Decision 7:
    // `ContextTransportProvider` is async and cannot be awaited inside the sync
    // `_keep` closure above). The membership removal is already
    // fail-closed-persisted; the sender-key delivery is best-effort.
    // `remove_commit_bytes` is `Some` only on the success path (the fail-close
    // paths return `None` and skip both, matching pre-hoist ordering); it is the
    // removal Commit already produced under the crypto `Arc` (Class-M) inside the
    // closure.
    if let Some(remove_commit_bytes) = remove_commit_bytes {
        // Broadcast async (Decision 7); on FAILURE the retry-queue bookkeeping is
        // persisted FAIL-CLOSED via `keep_broadcast_failure` (removal Commit is a
        // safety-gated site — see that helper's doc for why the second persist).
        if let Some(failure) = try_broadcast_commit(
            deps,
            context_id,
            remove_commit_bytes,
            &CommitOperation::RemoveMember {
                target_did: did.clone(),
            },
        )
        .await
        {
            keep_broadcast_failure(cell, deps, context_id, failure).await?;
        }

        // ADR-049 PR-7: drain through the actor's crypto state (same one the
        // in-closure `rotate_sender_key` above populated). A failed publish
        // stays queued and is reported by event (spec 09 §9.16.9).
        deps.domains
            .lifecycle
            .drain_and_deliver_sender_keys(
                deps,
                &mut cell.class_c_view(),
                context_id,
                scp_runtime_core::context::shared::lifecycle::DistributionScope::NeverAttempted,
            )
            .await;
    }

    // Subject-bearing leaf (ADR-011 amendment): carry the *affected member*
    // (`did`) and the role it held at departure, not just `actor_did` (the
    // executing admin). Participation `participation_duration_secs` (§7.3.2)
    // attributes the leave interval to this subject.
    deps.event_log
        .append_membership_change_leaf(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::MemberLeft,
            actor_did,
            &scp_event_log::payload::MembershipChangePayload {
                subject_did: did.as_ref().to_owned(),
                role_name: removed_role_name.clone(),
            },
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_change_role (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_change_role(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    new_role: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: a role change can be a demotion (downward
    // authorization) — route the role assignment through `commit_class_s_keep`
    // so it persists fail-closed (keep-direction: on persist failure the new
    // role STAYS — restoring authority a demotion removed is the unsafe
    // direction). The reject-before-mutate guards return `Err` from inside the
    // closure (no persist runs); the `role_state` + membership mutation (Class-C)
    // rides the SAME fail-closed persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;

        if !view.membership.contains(did) {
            return Err(ContextError::MemberNotFound(did.to_string()));
        }

        let state = view.rest_mut();
        let tokens = roles::system_assign_role(&mut state.role_state, did, new_role, &*deps.clock)
            .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;

        if let Some(info) = state.membership.get_mut(did) {
            new_role.clone_into(&mut info.role_name);
            info.tokens = tokens;
        }
        Ok(())
    })
    .await?;
    // Subject-bearing leaf (ADR-011 amendment): carry the *affected member*
    // (`did`) and the newly-assigned role, not just `actor_did` (which on this
    // admin-driven change is the executing admin). Participation
    // `role_progression_count` (§7.3.2) attributes the role transition to this
    // subject.
    deps.event_log
        .append_role_assigned_leaf(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            actor_did,
            did.as_ref(),
            new_role,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_register_outlet (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_register_outlet(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    registration: &OutletRegistrationTerms,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Outlet registration is an UPWARD grant (Class-C governance config). The
    // fallible guards read through the cell's `Deref` (no mutation); the
    // `registered_outlets` push (Class-C) rides `commit_class_c_best_effort`,
    // preserving the prior best-effort persist exactly.
    require_active(&cell.handle)?;

    if !cell
        .role_state
        .ceiling()
        .contains(&Capability::OutletRegister)
    {
        return Err(ContextError::PermissionDenied(
            "context ceiling does not include outlet registration capability".into(),
        ));
    }

    if cell.governance().registered_outlets.len() >= MAX_REGISTERED_OUTLETS {
        return Err(ContextError::LimitExceeded(format!(
            "registered outlet limit of {MAX_REGISTERED_OUTLETS} exceeded"
        )));
    }

    // This helper pushes onto `registered_outlets` directly rather than calling
    // `registry::register_outlet`, so it must run that function's registration
    // checks itself or it installs into the live authorization registry a
    // registration `register_outlet` would have refused: a Query outlet
    // declaring a cost (§5.4.2), a malformed JSON Schema, a pair of schemas
    // under the §6.2/§9.2.1 specificity floor, or an operator DID that is not a
    // DID. `state::validate_genesis_outlets` calls the same protocol function on
    // the genesis declaration, so the two install paths admit exactly the same
    // registrations (GitHub #2250).
    registration.validate_registrable().map_err(|e| {
        ContextError::InvalidState(format!(
            "outlet {:?} is not a registrable OutletRegistrationTerms: {e}",
            registration.outlet_id,
        ))
    })?;

    // `registered_outlets` is a `Vec`, so a duplicate id would install a second
    // entry under an id the context already granted, and a later
    // `execute_remove_outlet` would delete one of the two and leave the other
    // answering invocations the context revoked. `registry::register_outlet`
    // rejects a duplicate against its map; reject it against the vec here.
    if cell
        .governance()
        .registered_outlets
        .iter()
        .any(|existing| existing.outlet_id == registration.outlet_id)
    {
        return Err(ContextError::InvalidState(format!(
            "outlet {:?} is already registered in this context",
            registration.outlet_id,
        )));
    }

    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        view.governance_class_c_mut()
            .registered_outlets_mut()
            .push(registration.clone());
    })
    .await;

    // The leaf names the outlet it registered. `EventPayload::default()` would
    // name none, leaving a reader able to count registrations without learning
    // which outlets they registered, and leaving the genesis path (which writes
    // the same payload) and this path emitting indistinguishable leaves for
    // different outlets (GitHub #2250).
    let event = scp_protocol::context::outlets::OutletRegisteredEvent {
        outlet_id: registration.outlet_id.clone(),
        name: registration.name.clone(),
        description: registration.description.clone(),
        implementation_hash: registration.implementation_hash,
        operator_did: registration.operator_did.clone(),
        registrant_did: scp_did::DID(actor_did.to_owned()),
        test_vector_count: registration.test_vectors.len(),
    };
    let payload = scp_event_log::payload::encode_payload(&event).map_err(|e| {
        ContextError::EventLogFailed(format!(
            "failed to encode the OutletRegistered payload for outlet {:?}: {e}",
            registration.outlet_id,
        ))
    })?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::OutletRegistered,
            actor_did,
            payload,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_remove_outlet (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_remove_outlet(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    outlet_id: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: removing a registered outlet revokes the authority to
    // invoke it — a downward-authorization transition (the inverse of
    // `execute_register_outlet`'s upward grant). Route through `commit_class_s_keep`
    // so the removal persists fail-closed (keep-direction: on persist failure the
    // outlet STAYS removed — re-granting invocation of a outlet the caller was told
    // was removed is the unsafe direction). The reject-before-mutate guard
    // returns `Err` from inside the closure (no persist runs); the
    // `registered_outlets` retain (Class-C) rides the SAME fail-closed persist via
    // `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;

        view.rest_mut()
            .governance_mut()
            .registered_outlets
            .retain(|t| t.outlet_id != outlet_id);
        Ok(())
    })
    .await?;

    // The leaf names the outlet whose invocation authority this removal
    // withdrew. `EventPayload::default()` would name none, so a reader holding
    // both the registration leaves and this removal leaf could not tell which
    // registration the removal withdrew (GitHub #2250).
    let event = scp_protocol::context::outlets::OutletRemovedEvent {
        outlet_id: outlet_id.to_owned(),
        remover_did: scp_did::DID(actor_did.to_owned()),
    };
    let payload = scp_event_log::payload::encode_payload(&event).map_err(|e| {
        ContextError::EventLogFailed(format!(
            "failed to encode the OutletRemoved payload for outlet {outlet_id:?}: {e}"
        ))
    })?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::OutletRemoved,
            actor_did,
            payload,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_modify_ceiling (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_modify_ceiling(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_ceiling: &[Capability],
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: proposal_id,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: staging a pending ceiling modification is part of a
    // ceiling-lowering decision chain (downward authorization) — route it
    // through `commit_class_s_keep` so the pending record persists fail-closed
    // (keep-direction: on persist failure the staged modification STAYS — losing
    // a pending downward-authorization record is the unsafe direction). The
    // reject-before-mutate guards return `Err` from inside the closure (no
    // persist runs); the `pending_ceiling_modification` set + emit (Class-C) ride
    // the SAME fail-closed persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        require_active(&state.handle)?;

        // Ceiling-entry grammar enforcement at PROPOSE/STAGE time (spec §5.3.1.1).
        // Validate every proposed ceiling entry BEFORE staging it into
        // `pending_ceiling_modification`, so a malformed proposal fails fast —
        // rather than only at apply time, after the §5.3.2 notification window has
        // elapsed. This is a reject-before-mutate guard: it returns `Err` from
        // inside the `commit_class_s_keep` closure before any state is written, so
        // no persist runs and the prior ceiling/pending state is untouched
        // (fail-closed). The `set_ceiling` invariant at apply time
        // (`apply_pending_ceiling_modification`) is the construction backstop; this
        // is the fast-fail front door.
        for cap in new_ceiling {
            cap.validate_as_ceiling_entry().map_err(|e| {
                ContextError::InvalidState(format!(
                    "proposed ceiling entry is malformed (spec §5.3.1.1): {e}"
                ))
            })?;
        }

        if !matches!(
            state.handle.params().ceiling_policy,
            scp_protocol::context::params::CeilingPolicy::Governed
        ) {
            return Err(ContextError::PermissionDenied(
                "ceiling_policy is not Governed".to_owned(),
            ));
        }

        if state.governance().pending_ceiling_modification.is_some() {
            return Err(ContextError::PermissionDenied(
                "a ceiling modification is already pending notification period".to_owned(),
            ));
        }

        // Convergent notification/activation window: anchor on the committer-
        // assigned proposal timestamp (`CommitMeta::timestamp_secs`, every member
        // copies the same value), never local `now()`. `effective_at =
        // proposal.created_at + NOTIFICATION_PERIOD` is therefore identical across
        // members, so the deferred ceiling change activates at the same instant
        // everywhere (§7.3.1, §9.9.3). This convergent value is also what lands on
        // the `CeilingModified` leaf when the change applies.
        //
        // SECURITY: `proposal.created_at` is proposer-chosen and signature-bound
        // only against third parties — the proposer can backdate it freely. Used
        // alone as the apply gate, a proposer could set `created_at` far in the
        // past so `effective_at <= commit time` and collapse the mandatory
        // notification window to zero. To keep activation convergent yet
        // non-backdatable, also record `observed_at` — THIS member's local clock at
        // commit-processing time (not proposer-controlled). `is_effective` requires
        // `current >= max(effective_at, observed_at + PERIOD)`, so the window can
        // never be shorter than `PERIOD` of locally observed time (§5.3.2).
        let notified_at = timestamp_secs;
        let effective_at = notified_at + CEILING_CHANGE_NOTIFICATION_PERIOD_SECS;
        let observed_at = deps.clock.now_secs();
        state.governance_mut().pending_ceiling_modification = Some(PendingCeilingModification {
            new_capabilities: new_ceiling.to_vec(),
            notified_at,
            effective_at,
            observed_at,
            proposal_id,
        });

        emit(
            state,
            ContextEvent::CeilingChangeNotification {
                new_capabilities: new_ceiling.to_vec(),
                notified_at,
                effective_at,
                proposal_id,
            },
            context_id,
            deps,
        );
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::CeilingModificationPending,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_close_context (per-action leaf helper)
// ---------------------------------------------------------------------------

// ADR-049 §Decision 12: `state`/`transition_to` are now synchronous lock-free
// ArcSwap ops. Async is retained as the ContextManager helper API contract —
// callers await uniformly, and provider-trait calls regain await points under
// ADR-049 Decision 7 (async-provider-trait conversion).
#[allow(clippy::unused_async)]
pub async fn execute_close_context(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    _reason: Option<&str>,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    require_active(&cell.handle)?;
    let handle = cell.handle.clone();

    // Transition to Closing via the state machine. The handle FSM is an external
    // (cloned) effect, so the `.await` runs BEFORE the fail-closed persist (the
    // combinator closure is sync). A failed transition returns early, before any
    // `state`-field mutation or persist.
    handle
        .transition_to(&ContextState::Closing)
        .map_err(|_| ContextError::PermissionDenied("cannot transition to Closing".to_owned()))?;

    // ADR-049 §9 Class S: the lifecycle close transition is security-critical
    // (a closed context must not silently re-open on a crash) — route the in-
    // state cleanup through `commit_class_s_keep` so it persists fail-closed
    // (keep-direction: on persist failure the close STAYS — silently re-opening a
    // closed context is the unsafe direction). The timer/broadcast/participation
    // cleanup (Class-C) rides the fail-closed persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        // TTL + governance timers are actor-owned arms (ADR-049 finding A3):
        // this close leaves the context non-Active so `reconcile_timers`
        // clears the governance interval and disarms the TTL arm. Clear the
        // recorded TTL deadline HERE (durably, in the fail-closed snapshot) so a
        // stale absolute deadline cannot fire against the closed context on a
        // later restore and despawn it (BUG-1) — mirroring
        // `execute_promote_context`.
        state.ttl_mut().timer.deadline_unix_secs = None;
        state.broadcast_context = None;
        state.governance_mut().decay_participation();
        // §9.10.4.1 "Leave, close and expiry": a terminal
        // context drops its previous routing ID and pending rotation work.
        state
            .class_s_mut()
            .pseudonym_rotation
            .discard_rotation_state();
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ContextClosing,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_extend_ttl (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Extends the context's TTL by `additional_secs`.
///
/// `execute_governance_action` runs this helper only for a proposal that
/// carries an approval from every current member, which it re-checks before it
/// writes the replay marker (spec 05 §5.10.1 step 2; ADR-066 decision 15).
/// `consenting_members` is the approvers that are current members, sorted.
///
/// # Errors
///
/// The error of [`require_active`] when the context is not active, and the
/// error of `extend_ttl_deadline_and_record` when it cannot read the event
/// log, derive the deadline, encode the leaf or append it; each leaves the
/// deadline, the log and `checkpoint_events_since` unchanged, so
/// `execute_governance_action` drops the replay marker and the proposal can
/// execute again.
pub async fn execute_extend_ttl(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    additional_secs: u64,
    approvals: &[scp_protocol::context::governance::SignedVote],
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: proposal_id,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    require_active(&cell.handle)?;

    // `consenting_members` is a field of a canonical leaf preimage. §9.9.3 of
    // the security-model spec, the equivocation-detection protocol, requires
    // every field of a canonical leaf to be convergent, so the list is sorted
    // and deduplicated: two honest members that append the same leaf from the
    // same approvals must append the same bytes, or their Merkle roots diverge
    // at equal count. An approval from a member that has since left does not
    // count (spec 07 §7.3.1.1 "When an action is executable").
    let mut consenting: Vec<String> = approvals
        .iter()
        .map(|vote| &vote.voter_did)
        .filter(|did| cell.membership.contains(did.as_ref()))
        .map(ToString::to_string)
        .collect();
    consenting.sort_unstable();
    consenting.dedup();

    // Leaf-atomic TTL extension (ADR-049 §9, B3): the combinator reads the
    // log, derives the current deadline and `old_deadline + additional_secs`
    // from it, appends the matching `TtlExtended` leaf fail-closed, stamped with
    // the committer-assigned `timestamp_secs` (`proposal.created_at`), and only
    // after that append moves the recorded (actor-owned, §A3) timer and credits
    // `checkpoint_events_since`. A context with no TTL has none to extend:
    // no-op, no leaf. A failure changes nothing and is returned before the
    // persist below.
    deps.domains
        .ttl_close
        .extend_ttl_deadline_and_record(
            cell,
            deps.event_log.as_ref(),
            &context_id_bytes,
            actor_did,
            additional_secs,
            scp_runtime_core::context::shared::ttl_close::ExtensionLeaf {
                proposal_id,
                committer_timestamp_secs: timestamp_secs,
                consenting_members: consenting,
            },
        )
        .await?;

    scp_runtime_core::context::snapshot::persist_state_best_effort(&*cell, deps, context_id).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_transfer_admin (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_transfer_admin(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_admin: &DID,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: admin transfer is an authorization transition (the
    // prior admin loses admin authority) — route the role reassignment through
    // `commit_class_s_keep` so it persists fail-closed (keep-direction: on persist
    // failure the transfer STAYS — restoring the prior admin's authority after
    // the transfer was acknowledged is the unsafe direction). The reject-before-
    // mutate guards return `Err` from inside the closure (no persist runs); the
    // `role_state` + membership reassignment (Class-C) rides the SAME fail-closed
    // persist via `view.rest_mut()`.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        require_active(&state.handle)?;

        if !state.membership.contains(new_admin) {
            return Err(ContextError::MemberNotFound(new_admin.to_string()));
        }
        // The role state's admin is the one copy every engine call reads
        // (ADR-031 §6). It refuses a DID outside the role state's members
        // before anything is written.
        state
            .role_state
            .transfer_admin(new_admin.as_ref())
            .map_err(|_| ContextError::MemberNotFound(new_admin.to_string()))?;

        let current_admins: Vec<String> = state
            .role_state
            .assignments()
            .filter(|a| a.role_name == "admin")
            .map(|a| a.member_did.clone())
            .collect();
        for admin_did in &current_admins {
            let tokens =
                roles::system_assign_role(&mut state.role_state, admin_did, "member", &*deps.clock)
                    .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;
            if let Some(info) = state.membership.get_mut(admin_did) {
                "member".clone_into(&mut info.role_name);
                info.tokens = tokens;
            }
        }
        let tokens =
            roles::system_assign_role(&mut state.role_state, new_admin, "admin", &*deps.clock)
                .map_err(|e| ContextError::MembershipFailed(e.to_string()))?;
        if let Some(info) = state.membership.get_mut(new_admin) {
            "admin".clone_into(&mut info.role_name);
            info.tokens = tokens;
        }
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::AdminTransferred,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_create_child_context (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_create_child_context(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    _params: &ContextParams,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Pure read-gate + event-log append; the only state mutation is the
    // coalesced checkpoint counter (no site persist today). Guards read through
    // the cell's `Deref`; the counter bumps via the non-persisting Class-C view.
    require_active(&cell.handle)?;

    if !cell
        .role_state
        .ceiling()
        .contains(&Capability::ChildContextCreate)
    {
        return Err(ContextError::PermissionDenied(
            "context ceiling does not include child context creation capability".into(),
        ));
    }

    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ChildContextCreated,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_modify_pruning_policy (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_modify_pruning_policy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_policy: &PruningPolicy,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    let structural_mul_bp = new_policy
        .event_type_retention
        .structural_retention_multiplier;
    if structural_mul_bp == 0 {
        return Err(ContextError::PermissionDenied(
            "structural_retention_multiplier must be > 0".to_owned(),
        ));
    }
    let operational_mul_bp = new_policy
        .event_type_retention
        .operational_retention_multiplier;
    if operational_mul_bp == 0 {
        return Err(ContextError::PermissionDenied(
            "operational_retention_multiplier must be > 0".to_owned(),
        ));
    }

    if let Some(ref tb) = new_policy.time_based
        && tb.retention_secs < 2_592_000
    {
        return Err(ContextError::PermissionDenied(
            "time_based.retention_secs must be >= 2,592,000 (30 days)".to_owned(),
        ));
    }
    if let Some(ref tb) = new_policy.time_based {
        let effective = tb
            .retention_secs
            .saturating_mul(u64::from(structural_mul_bp))
            / 10_000;
        if effective < 7_776_000 {
            return Err(ContextError::PermissionDenied(
                "effective structural event retention must be >= 7,776,000 seconds (90 days)"
                    .to_owned(),
            ));
        }
    }

    // Validation guards above read only the borrowed `new_policy`. The
    // active-state gate reads through the cell's `Deref`; the `pruning_policy`
    // set (Class-C governance config) rides `commit_class_c_best_effort`,
    // preserving the prior best-effort persist exactly.
    require_active(&cell.handle)?;
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        *view.governance_class_c_mut().pruning_policy_mut() = Some(new_policy.clone());
    })
    .await;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::PruningPolicyModified,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_add_signer (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_add_signer(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: adding a threshold signer is an UPWARD governance
    // grant. `commit_class_s_keep` persists it fail-closed (keep-direction): on
    // persist failure the signer STAYS in the set — un-granting an
    // already-acknowledged signer is the unsafe move. The one write is the
    // role state's signer set (ADR-031 §6), whose `add_signer` refuses a
    // non-member, a present signer, a full set and a ceiling without
    // `GovernanceVote` before writing (no persist on refusal). The model
    // check runs at proposal and at dispatch (`GovernanceAction::check_model`).
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;
        if !view.membership.contains(did) {
            return Err(ContextError::MemberNotFound(did.to_string()));
        }
        view.rest_mut()
            .role_state
            .add_signer(did.as_ref())
            .map_err(roles::RoleError::into_signer_error)
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::SignerAdded,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_remove_signer (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_remove_signer(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: removing a threshold signer TIGHTENS governance
    // authorization. `commit_class_s_keep` is the keep-direction: on persist
    // failure the removal STAYS removed — re-admitting an already-acknowledged
    // removed signer is the unsafe direction. Both guards read before the one
    // write, so a refusal writes nothing (no persist). Leaving the signer set
    // withdraws only the signer capabilities: a governance capability the
    // member's role gives stays held (ADR-031 §6).
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;
        let role_state = &view.rest_mut().role_state;
        if !role_state.is_signer(did.as_ref()) {
            return Err(ContextError::MemberNotFound(did.to_string()));
        }
        let remaining = u32::try_from(role_state.signers().len() - 1).unwrap_or(u32::MAX);
        let threshold_value = view.governance().class_s.threshold_value;
        if threshold_value > remaining {
            return Err(ContextError::PermissionDenied(format!(
                "removing signer would leave {remaining} signers < threshold {threshold_value}"
            )));
        }
        view.rest_mut().role_state.remove_signer(did.as_ref());
        Ok(())
    })
    .await?;
    // The removed signer's votes leave every pending proposal of the model
    // engine (ADR-031 §6). The tally counts only the quorum's voting signers,
    // so they no longer count either way. The signer stays a member, so its
    // approval of an `ExtendTtl` or `PromoteContext` stays (spec 07 §7.3.1.1
    // step 1.4); pending proposals are engine memory, not snapshot
    // state, so this rides the Class-C view.
    cell.class_c_view()
        .governance_class_c_mut()
        .engine_mut()
        .discard_votes_of_departed_signer(did);
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::SignerRemoved,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_modify_threshold (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_modify_threshold(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_threshold: u32,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: changing the governance threshold is an
    // authorization-control transition. The reject-before-mutate guards run
    // inside the closure (returning `Err` skips the persist and drops the
    // snapshot); on persist failure the combinator RESTORES `threshold_value`
    // so the caller never observes success for an undurable change.
    cell.commit_class_s_restore(deps, context_id, |mut view| {
        require_active(&view.handle)?;

        let signer_count =
            u32::try_from(view.rest_mut().role_state.signers().len()).unwrap_or(u32::MAX);
        if new_threshold == 0 || new_threshold > signer_count {
            return Err(ContextError::PermissionDenied(format!(
                "threshold must be 1..={signer_count}, got {new_threshold}"
            )));
        }
        view.governance_class_s_mut().threshold_value = new_threshold;
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ThresholdModified,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_establish_outlet_interface (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_establish_outlet_interface(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    interface: &OutletInterface,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Establishing a outlet interface is Class-C governance config. The fallible
    // guards read through the cell's `Deref`; the `outlet_interfaces` push
    // (Class-C) rides `commit_class_c_best_effort`, preserving the prior
    // best-effort persist exactly.
    require_active(&cell.handle)?;

    if !cell
        .role_state
        .ceiling()
        .contains(&Capability::OutletInterface)
    {
        return Err(ContextError::PermissionDenied(
            "context ceiling does not include outlet interface capability".into(),
        ));
    }

    if cell.governance().outlet_interfaces.len() >= MAX_OUTLET_INTERFACES {
        return Err(ContextError::LimitExceeded(format!(
            "outlet interface limit of {MAX_OUTLET_INTERFACES} exceeded"
        )));
    }
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        view.governance_class_c_mut()
            .outlet_interfaces_mut()
            .push(interface.clone());
    })
    .await;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::OutletInterfaceEstablished,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_reset_member (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes a `ResetMember` action (spec 07 §7.3.1.1 step 1.6).
///
/// One Commit removes `did`'s leaf and adds a fresh leaf from its `KeyPackage`
/// (ADR-066 decision 11); the Commit is then broadcast and the sender key rotated.
///
/// # Errors
///
/// - [`ContextError::MemberNotFound`] when `did` is not a member.
/// - [`ContextError::InvalidKeyPackage`] when no `KeyPackage` is given; every
///   refusal before the Commit merges leaves the epoch and the persisted
///   state unchanged.
/// - The MLS, persistence and event-log errors of the Commit and its leaf.
#[allow(
    clippy::too_many_lines,
    reason = "single-pipeline member-reset orchestration (one remove-and-add Commit, broadcast, rotate, drain)"
)]
pub async fn execute_reset_member(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    did: &DID,
    _reason: &str,
    // The reset member's TLS-serialized MLS `KeyPackage` for its fresh leaf.
    // `None` refuses the reset with `InvalidKeyPackage` before any MLS
    // mutation (ADR-066 decision 7).
    key_package: Option<&[u8]>,
    meta: CommitMeta<'_>,
) -> Result<scp_protocol::context::builder::AddMemberOutput, ContextError> {
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): reset now takes the whole `ClassSCell`
    // (was a `ClassCMut` view) so the sender-key ROTATION can go through
    // `commit_class_s_keep`→`rest_mut` — §9 classifies rotation as Class-S (the
    // epoch bump must be durable), exactly as leave/revoke. The membership
    // remove+add and the broadcast/retry bookkeeping remain the coalesced Class-C
    // work they were (reset is a same-member key REFRESH, net-neutral on authority
    // — see the residual-of-coalescing note below); those reach their fields
    // through short-lived `cell.class_c_view()` borrows.
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Read-only pre-checks through `Deref`. A rejected proposal must reach
    // `execute_governance_action` with the cell's `mutation_epoch` unchanged,
    // so that it drops the replay marker and the proposal can be retried; a
    // `class_c_view()` here would advance the epoch and pin the marker for a
    // proposal that applied nothing.
    require_active(&cell.handle)?;
    if !cell.membership.member_dids().any(|member| member == did) {
        return Err(ContextError::MemberNotFound(did.to_string()));
    }

    // Spec 07 §7.3.1.1 step 1.6: a `ResetMember` for X derives
    // `MemberReset [X, nil, nil, ""]`; the action's own reason travels in the
    // `GovernanceActionExecuted` leaf's `action_bytes`. Encoded here, read-only,
    // so an encoding failure refuses the reset before any MLS mutation.
    let reset_payload =
        scp_event_log::payload::encode_payload(&scp_event_log::payload::MemberResetPayload {
            subject_did: did.as_ref().to_owned(),
            last_known_epoch: None,
            reset_counter: None,
            reason: String::new(),
        })
        .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;

    // Spec 07 §7.3.1.1 step 1.6: a `ResetMember` for X is ONE Commit holding
    // one Remove of X's leaf and one Add of a fresh leaf of X (ADR-066
    // decision 11: no action spans two Commits). A missing KeyPackage is
    // refused here, read-only, so the epoch, the persisted state and the
    // cell's `mutation_epoch` stay unchanged and nothing is broadcast.
    let key_package = key_package.ok_or_else(|| {
        ContextError::InvalidKeyPackage(format!(
            "a reset of {did} needs a key package for its new leaf"
        ))
    })?;
    // The MLS group is actor-owned, so the Commit is built on it through
    // `rest_mut()`, reachable only through a Class-S combinator, and persisted
    // fail-closed. Every refusal inside `reset_member` returns before the
    // merge, and `commit_class_s_keep` returns the closure's error before it
    // bumps the epoch or persists.
    //
    // The same persist drops the reset member's stale sender key and records
    // the rotation the reset owes (spec 09 §9.16.4, §9.16.9 "A rotation that
    // fails"). Both fail only on a broadcast context, which `reset_member`
    // already refused, so neither returns after the Commit merged.
    let local_did = deps.crypto.local_did().to_owned();
    let reset_output = cell
        .commit_class_s_keep(deps, context_id, |mut v| {
            let s = v.rest_mut();
            let output = s.reset_member(
                &local_did,
                did.as_ref(),
                Some(key_package),
                deps.clock.as_ref(),
            )?;
            s.remove_member_sender_key(did.as_ref())?;
            s.mark_sender_key_rotation_pending()?;
            Ok(output)
        })
        .await?;

    // The broadcast is async; on failure the retry-queue bookkeeping is
    // applied through the coalesced Class-C view, as for every
    // epoch-advancing Commit.
    if let Some(failure) = try_broadcast_commit(
        deps,
        context_id,
        reset_output.commit_bytes.clone(),
        &CommitOperation::ResetMember {
            target_did: did.clone(),
        },
    )
    .await
    {
        apply_broadcast_failure(
            cell.class_c_view().commit_broadcast_borrows(),
            deps,
            context_id,
            failure,
        );
    }

    // ADR-049 PR-6: prune the reset member's Class-M registry floors
    // (member-granular; siblings + the local scalar retained).
    deps.supervisor
        .remove_member_floors(&context_id_bytes, did.as_ref());
    // Rotate and publish, as leave and revoke do. The reset stands: a rotation
    // that fails stays pending, `seal` refuses until the governance timer
    // lands it, and an event reports it (spec 09 §9.16.9).
    deps.domains
        .lifecycle
        .rotate_sender_key_and_distribute(cell, deps, context_id)
        .await;

    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::MemberReset,
            actor_did,
            reset_payload,
            timestamp_secs,
        )
        .await?;
    // Coalesced Class-C bookkeeping through a short-lived view (the checkpoint
    // counter + the pending epoch-reset queue are Class-C, ride the next persist).
    {
        let mut view = cell.class_c_view();
        *view.checkpoint_events_since_mut() += 1;
        view.governance_class_c_mut()
            .pending_epoch_resets_mut()
            .push(did.clone());
    }

    Ok(reset_output)
}

// ---------------------------------------------------------------------------
// execute_resolve_conflict (per-action leaf helper)
// ---------------------------------------------------------------------------

#[allow(
    clippy::too_many_lines,
    reason = "single-pipeline conflict-resolution scope"
)]
#[allow(clippy::too_many_arguments)]
pub async fn execute_resolve_conflict(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_a: &ProposalId,
    proposal_b: &ProposalId,
    resolution: &scp_protocol::context::governance::ConflictResolution,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: `executed_proposals` is security-critical replay-
    // protection state that does NOT survive an actor crash (it lives in the
    // actor-owned `GovernanceState`). `commit_class_s_keep` persists fail-closed
    // BEFORE acknowledging the resolution — un-recording an executed-proposal
    // marker re-opens the replay window (the canonical keep criterion), so on
    // persist failure the markers STAY recorded and the persist error is
    // returned. All reject-before-mutate guards return `Err` from inside the
    // closure (no persist runs); `governance.freeze = None` (Class-C) rides the
    // same fail-closed persist.
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        require_active(&view.handle)?;

        let (freeze_a, freeze_b, _) = view.governance().freeze.ok_or_else(|| {
            ContextError::PermissionDenied(
                "context is not in governance freeze state — no conflict to resolve".into(),
            )
        })?;
        let proposals_match = (*proposal_a == freeze_a && *proposal_b == freeze_b)
            || (*proposal_a == freeze_b && *proposal_b == freeze_a);
        if !proposals_match {
            return Err(ContextError::PermissionDenied(
                "ResolveConflict proposals do not match the governance freeze".into(),
            ));
        }

        let action_a = view
            .governance()
            .approved_proposals
            .get(proposal_a)
            .map(|(p, _, _)| &p.action);
        let action_b = view
            .governance()
            .approved_proposals
            .get(proposal_b)
            .map(|(p, _, _)| &p.action);

        let (Some(act_a), Some(act_b)) = (action_a, action_b) else {
            return Err(ContextError::PermissionDenied(
                "one or both conflict proposals are not in the approved set — \
                 cannot verify conflict"
                    .into(),
            ));
        };

        let proposer_a = &view.governance().approved_proposals[proposal_a]
            .0
            .proposer_did;
        let proposer_b = &view.governance().approved_proposals[proposal_b]
            .0
            .proposer_did;
        if !scp_protocol::sync::conflict_resolution::actions_conflict(
            act_a, proposer_a, act_b, proposer_b,
        ) {
            return Err(ContextError::PermissionDenied(
                "the specified proposals do not conflict per \
                 sync::conflict_resolution::actions_conflict"
                    .into(),
            ));
        }

        match resolution {
            scp_protocol::context::governance::ConflictResolution::AcceptProposal { winner_id } => {
                let loser = if *winner_id == *proposal_a {
                    proposal_b
                } else if *winner_id == *proposal_b {
                    proposal_a
                } else {
                    return Err(ContextError::PermissionDenied(format!(
                        "winner_id {winner_id:?} is not one of the conflicting proposals"
                    )));
                };
                let now = deps.clock.now_secs();
                view.governance_class_s_mut()
                    .executed_proposals
                    .insert(*loser, now);
            }
            scp_protocol::context::governance::ConflictResolution::InvalidateBoth => {
                let now = deps.clock.now_secs();
                view.governance_class_s_mut()
                    .executed_proposals
                    .insert(*proposal_a, now);
                view.governance_class_s_mut()
                    .executed_proposals
                    .insert(*proposal_b, now);
            }
        }

        view.rest_mut().governance_mut().freeze = None;
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::GovernanceConflictResolved,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_promote_context (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_promote_context(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Promotion clears the TTL timer + applies the §5.10 params mutation
    // (memory scope → Full AND `params.ttl` → None). Clearing `params.ttl` is the
    // SOLE prune-immune promotion authority for the single-source TTL-deadline
    // invariant (ADR-049 §9): the deadline reader derives "promoted ⇒ no arm" from
    // `params.ttl == None` and does NOT read the `ContextPromoted` leaf for the
    // arm. That makes the params mutation SECURITY-CRITICAL: if a best-effort
    // persist of it silently fails and the actor crashes before a later
    // re-persist, a respawn reads a stale `params.ttl = Some` snapshot, re-arms
    // the TTL, and destroys the keys of a context members unanimously voted
    // permanent (the fail-DANGEROUS direction §9 names). Route the mutation
    // through the FAIL-CLOSED Class-S combinator `commit_class_s_keep` (the same
    // tier `execute_close_context` uses; the two now genuinely mirror each other)
    // so a persist failure surfaces as an error rather than leaving a re-armable
    // stale snapshot. Keep-direction: on persist failure the promotion STAYS
    // (re-arming a context voted permanent is the unsafe direction). The
    // active-state guard reads through the cell's `Deref` before the commit;
    // `execute_governance_action` already re-checked the promotion policy and
    // every current member's approval before the replay marker
    // (`GovernanceAction::check_context_admits`, `check_every_member_approved`).
    // The `ttl` / `handle` mutations ride the
    // fail-closed persist via `view.rest_mut()`. The `ContextPromoted` leaf is
    // appended AFTER the durable persist succeeds, and remains only a RECORD (it
    // is NOT read back to disarm the TTL — re-adding a leaf-fallback read would
    // let a forged/spurious leaf make a finite context never expire, the other
    // fail-dangerous direction pass-4e closed).
    require_active(&cell.handle)?;

    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        // Clear the recorded deadline so the actor-owned TTL arm disarms on the
        // next `reconcile_timers` (ADR-049 finding A3; no task to cancel).
        state.ttl_mut().timer.deadline_unix_secs = None;
        // §5.10 params mutation: memory scope → Full AND `params.ttl` → None (the
        // prune-immune promotion authority the deadline reader consults).
        state.handle.promote_params();
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ContextPromoted,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_rotate_content_keys (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes a `RotateContentKeys` action: rotates the context's content keys
/// and advances the MLS epoch under a fail-closed persist, then enqueues the
/// Commit broadcast.
///
/// # Errors
///
/// The MLS, persistence and event-log errors of the key update and its leaf.
#[allow(clippy::too_many_lines)]
pub async fn execute_rotate_content_keys(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    reason: Option<&str>,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: content-key rotation is a forward-secrecy transition
    // (the prior wrapping/content keys are superseded) — route the rotation
    // through `commit_class_s_keep` so it persists fail-closed (keep-direction:
    // on persist failure the rotation STAYS — reverting to the pre-rotation key
    // state after the rotation was acknowledged is the unsafe direction). The
    // crypto/access-key mutations + emit ride the fail-closed persist via
    // `view.rest_mut()`. The MLS-Commit broadcast ENQUEUE (Class-C) is hoisted to
    // AFTER the persist (ADR-049 Decision 7 — transport is async and cannot be
    // awaited inside the sync closure); it is coalesced, not fail-closed, which is
    // its correct class. Broadcast per-author key epochs still ride the Class-S
    // `ContextSnapshot`, so the all-author key-epoch advance persists fail-closed
    // atomically inside the combinator — the prior trailing best-effort
    // `persist_broadcast_snapshot` is gone (§5.14.8).
    let (rotate_commit_bytes, key_advances) = cell
        .commit_class_s_keep(deps, context_id, |mut view| {
            let state = view.rest_mut();
            require_active(&state.handle)?;

            let (epoch_output, advances) = if let Some(ref mut bc) = state.broadcast_context {
                // `rotate_all_author_keys` now returns per-author advance data so
                // the caller can emit `KeyEpochAdvance` event-log leaves after the
                // fail-closed persist (async appends cannot run inside this sync
                // `commit_class_s_keep` closure — ADR-049 Decision 7). The advance
                // Vec is threaded out of the closure as the second tuple element.
                let advances = bc.rotate_all_author_keys(timestamp_secs.saturating_mul(1_000))?;
                (None, advances)
            } else {
                // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): advance the MLS epoch on the
                // actor state (already inside this fail-closed `commit_class_s_keep`
                // closure — §9 Class-S), keeping the identity's wrapping key in
                // the leaf (spec 09 §9.16.1); with none loaded it fails closed.
                // Behavior otherwise unchanged (content-key rotation does not
                // touch the `mls_epoch` mirror).
                let wrapping_public_key = *deps.my_wrapping_key()?.public();
                let epoch_out = state.advance_epoch(wrapping_public_key, deps.clock.as_ref())?;

                let member_dids: Vec<String> = state
                    .membership
                    .member_dids()
                    .map(|d| d.0.clone())
                    .collect();
                let current_epoch = state
                    .access()
                    .access_key_store
                    .get_all(context_id)
                    .values()
                    .map(scp_protocol::crypto::access_keys::AccessKey::epoch)
                    .max()
                    .unwrap_or(0);
                let did_refs: Vec<&str> = member_dids.iter().map(String::as_str).collect();
                let rotation =
                    scp_runtime_types::crypto::access_keys::lifecycle::rotate_all_access_keys(
                        context_id,
                        &did_refs,
                        current_epoch,
                    )
                    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
                for new_key in rotation.new_keys {
                    let did = new_key.member_did().to_owned();
                    state
                        .access_mut()
                        .access_key_store
                        .set(context_id, &did, new_key);
                }
                // Non-broadcast: no broadcast-key epoch advances.
                (Some(epoch_out), vec![])
            };

            emit(
                state,
                ContextEvent::ContentKeysRotated {
                    reason: reason.map(String::from),
                },
                context_id,
                deps,
            );

            // Capture the epoch-advance Commit bytes (non-broadcast path); the ASYNC
            // Commit broadcast runs AFTER the fail-closed persist, outside this sync
            // `_keep` closure (ADR-049 Decision 7 — transport is async). `None` on
            // the broadcast path (no MLS Commit) or when no epoch advance occurred.
            // The `advances` Vec carries per-author BroadcastKeyEpochAdvance data
            // for KeyEpochAdvance event-log appends AFTER the persist (below).
            Ok((
                epoch_output.map(|epoch_out| epoch_out.commit_bytes),
                advances,
            ))
        })
        .await?;

    // Async transport op AFTER the Class-S rotation persist (ADR-049 Decision 7).
    // The key rotation is fail-closed-persisted; the commit bytes were produced
    // under the crypto `Arc` (Class-M) inside the closure. Broadcast async
    // (Decision 7); on FAILURE the retry-queue bookkeeping is persisted
    // FAIL-CLOSED via `keep_broadcast_failure` (epoch-advance is a safety-gated
    // site — see that helper's doc for why the second persist).
    if let Some(commit_bytes) = rotate_commit_bytes
        && let Some(failure) = try_broadcast_commit(
            deps,
            context_id,
            commit_bytes,
            &CommitOperation::RotateContentKeys {
                reason: reason.map(String::from),
            },
        )
        .await
    {
        keep_broadcast_failure(cell, deps, context_id, failure).await?;
    }

    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ContentKeysRotated,
            actor_did,
            timestamp_secs,
        )
        .await?;

    // Class-C counter bump for the ContentKeysRotated leaf, inline immediately
    // after its `?`-append. The counter must track the true durable-leaf count
    // (governance_logic.rs:156-158) to prevent §9.9.3 checkpoint-position drift.
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    // One `KeyEpochAdvance` leaf per broadcast author whose key was rotated
    // (§5.14.10, #1847). `key_advances` is empty on the non-broadcast path, and
    // arrives in DID-lexicographic order by construction (the `authors`
    // `BTreeMap` in `scp_protocol::context::broadcast`), so the leaf sequence —
    // and therefore the Merkle root — is identical on every member and across
    // replays.
    //
    // THIS LOOP MUST NOT RETURN `Err`, for the reason spelled out at the
    // matching loop in `execute_revoke`: the rotation and the
    // `ContentKeysRotated` anchor leaf are already durable, so an `Err` here
    // would misreport a rotation that landed and skip the remaining authors'
    // leaves. `execute_governance_action` keeps the replay marker on a
    // post-effect error (the cell's `mutation_epoch` advanced), so the `Err`
    // would not re-arm replay of `rotate_all_author_keys`, which advances every
    // author unconditionally and would otherwise advance every epoch a second
    // time and write a second `ContentKeysRotated` leaf (§9.9.3 divergence).
    //
    // The failure still reaches an operator: each miss logs at ERROR with the
    // context, the author DID, and the underlying error.
    //
    // The counter is bumped INLINE in the success arm, never coalesced at the
    // end, so the leaves that did land are still credited when a later one
    // fails.
    //
    // NOTE: `advance.timestamp` (milliseconds) is not used here — the event-log
    // append takes `timestamp_secs` directly. The ms field is carried by
    // `BroadcastKeyEpochAdvance` for the relay-message consumer on the per-author
    // block path; it is dead data in this governance path. `old_epoch` is
    // derived as `new_epoch - 1` because `rotate_all_author_keys` always
    // increments by exactly 1 (pre-validated, sound by construction).
    for advance in &key_advances {
        let old_epoch = advance.new_epoch.saturating_sub(1);
        match scp_event_log::payload::encode_payload(
            &scp_event_log::payload::KeyEpochAdvancePayload {
                old_epoch,
                new_epoch: advance.new_epoch,
            },
        ) {
            Ok(payload) => {
                if let Err(e) = deps
                    .event_log
                    .append_context_event_with_payload(
                        scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                        &context_id_bytes,
                        scp_event_log::EventType::KeyEpochAdvance,
                        advance.author_did.as_str(),
                        payload,
                        timestamp_secs,
                    )
                    .await
                {
                    tracing::error!(
                        context_id = %context_id,
                        author_did = %advance.author_did,
                        error = %e,
                        "KeyEpochAdvance event-log append failed after RotateContentKeys — \
                         the event log is short one leaf for this author"
                    );
                } else {
                    *cell.class_c_view().checkpoint_events_since_mut() += 1;
                }
            }
            Err(e) => {
                tracing::error!(
                    context_id = %context_id,
                    author_did = %advance.author_did,
                    error = %e,
                    "KeyEpochAdvance payload encode failed after RotateContentKeys — \
                     the event log is short one leaf for this author"
                );
            }
        }
    }
    Ok(())
}

/// Applies a `ReconfigureGovernance` change list to a copy of the signer set
/// and threshold: returns the removed signers and the new threshold, or the
/// refusal when a reduced threshold leaves `1..=signers` (ADR-031 §6).
fn reconfigured_signers(
    current: &[String],
    mut threshold_value: u32,
    changes: &[scp_protocol::context::governance::GovernanceReconfigAction],
) -> Result<(Vec<DID>, u32), ContextError> {
    use scp_protocol::context::governance::GovernanceReconfigAction;
    let mut remaining_signers: std::collections::BTreeSet<&str> =
        current.iter().map(String::as_str).collect();
    for change in changes {
        match change {
            GovernanceReconfigAction::RemoveInactiveSigner { did } => {
                remaining_signers.remove(did.as_ref());
            }
            GovernanceReconfigAction::ReduceThreshold { new_threshold } => {
                let signer_count = u32::try_from(remaining_signers.len()).unwrap_or(u32::MAX);
                if *new_threshold == 0 || *new_threshold > signer_count {
                    return Err(ContextError::PermissionDenied(format!(
                        "reconfigured threshold must be 1..={signer_count}, got {new_threshold}"
                    )));
                }
                threshold_value = *new_threshold;
            }
        }
    }
    let remaining = u32::try_from(remaining_signers.len()).unwrap_or(u32::MAX);
    if threshold_value > remaining {
        return Err(ContextError::PermissionDenied(format!(
            "reconfiguration left {remaining} signers < threshold {threshold_value}"
        )));
    }
    let removed = current
        .iter()
        .filter(|did| !remaining_signers.contains(did.as_str()))
        .map(|did| DID::from(did.as_str()))
        .collect();
    Ok((removed, threshold_value))
}

// ---------------------------------------------------------------------------
// execute_reconfigure_governance (per-action leaf helper)
// ---------------------------------------------------------------------------
//
// INVARIANT: This function is exclusively called from the `ReconfigureGovernance`
// deadlock-resolution action. It always emits a `GovernanceDeadlockRecovery`
// companion leaf (the justification evidence) paired with `GovernanceReconfigured`.
// Do NOT reuse this function for non-deadlock governance reconfigurations — it
// would emit a spurious `GovernanceDeadlockRecovery` leaf with no real justification.

#[allow(clippy::too_many_arguments)]
pub async fn execute_reconfigure_governance(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    changes: &[scp_protocol::context::governance::GovernanceReconfigAction],
    justification: &scp_protocol::context::governance::DeadlockJustification,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    if changes.is_empty() {
        return Err(ContextError::PermissionDenied(
            "reconfigure_governance requires at least one change".to_owned(),
        ));
    }
    if justification.unavailable_dids.is_empty() && justification.missed_windows.is_empty() {
        return Err(ContextError::PermissionDenied(
            "deadlock justification must provide evidence (unavailable_dids or missed_windows)"
                .to_owned(),
        ));
    }

    let context_id_bytes = context_id_to_bytes(context_id);

    // ADR-049 §9 Class S: governance reconfiguration (signer/threshold changes)
    // is an authorization-control transition — persist fail-closed so a crash
    // cannot revert to the prior governance configuration after the
    // reconfiguration was acknowledged. Every change is applied to local
    // copies of the signer set and threshold and checked there; the live
    // state is written only once every check has passed, so a refused
    // reconfiguration leaves memory untouched (the combinator returns a
    // closure error without restoring). A persist failure restores both the
    // governance sub-struct and the role state's signer set.
    let removed = cell
        .commit_class_s_restore(deps, context_id, |mut view| {
            require_active(&view.handle)?;

            let current: Vec<String> = view.rest_mut().role_state.signers().cloned().collect();
            let (removed, threshold_value) =
                reconfigured_signers(&current, view.governance().class_s.threshold_value, changes)?;
            for did in &removed {
                view.rest_mut().role_state.remove_signer(did.as_ref());
            }
            view.governance_class_s_mut().threshold_value = threshold_value;
            Ok(removed)
        })
        .await?;
    // Each removed signer's votes leave every pending proposal, as for
    // `RemoveSigner` (ADR-031 §6).
    for did in &removed {
        cell.class_c_view()
            .governance_class_c_mut()
            .engine_mut()
            .discard_votes_of_departed_signer(did);
    }
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::GovernanceReconfigured,
            actor_did,
            timestamp_secs,
        )
        .await?;
    // Inline Class-C counter bump for THIS leaf. This helper appends TWO durable
    // leaves; each needs its own bump immediately after its `?`-append so a
    // failure on the second still credits the first (governance_logic.rs:156-158,
    // §9.9.3 checkpoint-position drift).
    *cell.class_c_view().checkpoint_events_since_mut() += 1;

    // Append the companion GovernanceDeadlockRecovery leaf carrying the
    // structured recovery justification (issue #1847).  The two leaves share
    // the same actor_did and timestamp so verifiers can correlate them.
    // Fail-closed (error-surfaced, not atomically co-present): the signer
    // removal and the GovernanceReconfigured leaf above are already durable
    // by this point, so an append failure here does not roll back the
    // reconfiguration.  Fail-closed is still preferred over best-effort
    // because it surfaces the failure to the caller rather than swallowing
    // it silently, giving operators a concrete error signal to investigate.
    let recovery_payload = scp_event_log::payload::encode_payload(
        &scp_event_log::payload::GovernanceDeadlockRecoveryPayload {
            unavailable_dids: justification
                .unavailable_dids
                .iter()
                .map(|d| d.0.clone())
                .collect(),
            missed_windows: justification
                .missed_windows
                .iter()
                .map(|(d, n)| (d.0.clone(), *n))
                .collect(),
            detected_at: justification.detected_at,
        },
    )
    .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::GovernanceDeadlockRecovery,
            actor_did,
            recovery_payload,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_set_economic_policy (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_set_economic_policy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    policy: &EconomicPolicy,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: proposal_id,
        actor_did,
        timestamp_secs,
    } = meta;
    scp_protocol::economy::policy::validate_economic_policy_metrics(Some(policy))
        .map_err(|e| ContextError::PermissionDenied(format!("invalid economic policy: {e}")))?;

    let context_id_bytes = context_id_to_bytes(context_id);

    // Staging a pending economic-policy change is Class-C governance config. The
    // validation + active-state + locked/already-pending guards read through
    // the cell's `Deref`; the pending-change set + notification emit (Class-C)
    // ride `commit_class_c_best_effort`, preserving the prior best-effort
    // persist exactly. The notification `emit` is inlined as `emit_event_into`
    // over the view's `receive_buffer_mut()` (identical to the free `emit`
    // helper, which the airtight Class-C view cannot be handed whole-state to).
    require_active(&cell.handle)?;

    if let Some(existing) = &cell.governance().economic_policy
        && existing.locked
    {
        return Err(ContextError::PermissionDenied(
            "economic policy is locked and cannot be changed".to_owned(),
        ));
    }

    if cell.governance().pending_economic_policy_change.is_some() {
        return Err(ContextError::PermissionDenied(
            "an economic policy change is already pending notification period".to_owned(),
        ));
    }

    // Convergent notification/activation window: anchor on the committer-
    // assigned proposal timestamp (`CommitMeta::timestamp_secs`, every member
    // copies the same value), never local `now()`. `effective_at =
    // proposal.created_at + NOTIFICATION_PERIOD` is therefore identical across
    // members, so the deferred economic-policy change activates at the same
    // instant everywhere (§7.3.1, §9.9.3). This convergent value is also what
    // lands on the `EconomicPolicyApplied` leaf when the change applies.
    //
    // SECURITY: `proposal.created_at` is proposer-chosen and signature-bound
    // only against third parties — the proposer can backdate it freely. Used
    // alone as the apply gate, a proposer could set `created_at` far in the
    // past so `effective_at <= commit time` and collapse the mandatory 24-hour
    // notification window to zero, violating §19.3 ("MUST NOT take effect
    // sooner than 24 hours after the `EconomicPolicyChanged` event is committed
    // to the event log"). To keep activation convergent yet non-backdatable,
    // also record `observed_at` — THIS member's local clock at commit-
    // processing time (not proposer-controlled). `is_effective` requires
    // `current >= max(effective_at, observed_at + PERIOD)`, so the window can
    // never be shorter than `PERIOD` of locally observed time.
    let notified_at = timestamp_secs;
    let effective_at = notified_at + ECONOMIC_POLICY_NOTIFICATION_PERIOD_SECS;
    let observed_at = deps.clock.now_secs();
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        *view
            .governance_class_c_mut()
            .pending_economic_policy_change_mut() = Some(PendingEconomicPolicyChange {
            new_policy: policy.clone(),
            notified_at,
            effective_at,
            observed_at,
            proposal_id,
        });

        deps.emit_event_into(
            view.receive_buffer_mut(),
            ContextEvent::EconomicPolicyChangeNotification {
                notified_at,
                effective_at,
                proposal_id,
            },
            context_id,
        );
    })
    .await;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::EconomicPolicyChanged,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_approve_spend (per-action leaf helper)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub async fn execute_approve_spend(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    spender: &DID,
    amount: scp_protocol::economy::types::Amount,
    purpose: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Granting spend budget is Class-C governance state. The fallible guards
    // read through the cell's `Deref`; the `budget_tracker.grant` (Class-C)
    // rides `commit_class_c_best_effort`, preserving the prior best-effort
    // persist exactly.
    require_active(&cell.handle)?;

    if !cell.membership.contains(spender.as_ref()) {
        return Err(ContextError::MemberNotFound(spender.to_string()));
    }

    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        view.governance_class_c_mut()
            .budget_tracker_mut()
            .grant(spender, amount);
    })
    .await;
    let spend_payload =
        scp_event_log::payload::encode_payload(&scp_event_log::payload::SpendApprovedPayload {
            spender: spender.as_ref().to_owned(),
            amount: amount.value(),
            purpose: purpose.to_owned(),
        })
        .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::SpendApproved,
            actor_did,
            spend_payload,
            timestamp_secs,
        )
        .await?;
    // Class-C counter bump for the SpendApproved leaf, inline immediately after
    // its `?`-append. The counter must track the true durable-leaf count
    // (governance_logic.rs:156-158): `create_checkpoint_if_due_view`
    // (queries_helpers.rs) gates BOTH §9.9.3 triggers on it — `events_since >=
    // 50` and `events_since > 0 && elapsed >= 600` — so a context whose only
    // governance traffic is ApproveSpend would never mint a checkpoint at all,
    // and a mixed context drifts its checkpoint position by one leaf per grant.
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_lock_economic_policy (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_lock_economic_policy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Locking the economic policy is Class-C governance config. The active-state
    // gate + presence/already-locked checks read through the cell's `Deref`;
    // the `locked = true` set (Class-C) rides `commit_class_c_best_effort`,
    // preserving the prior best-effort persist exactly. The reject checks run
    // BEFORE the commit closure (the closure is infallible) so a rejected lock
    // triggers no persist, matching the prior reject-before-persist behaviour.
    require_active(&cell.handle)?;

    match &cell.governance().economic_policy {
        None => {
            return Err(ContextError::PermissionDenied(
                "cannot lock economic policy: no policy is set".to_owned(),
            ));
        }
        Some(policy) if policy.locked => {
            return Err(ContextError::PermissionDenied(
                "economic policy is already locked".to_owned(),
            ));
        }
        Some(_) => {}
    }

    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        if let Some(policy) = view.governance_class_c_mut().economic_policy_mut() {
            policy.locked = true;
        }
    })
    .await;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::EconomicPolicyLocked,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_modify_hard_rate_limit (per-action leaf helper)
// ---------------------------------------------------------------------------

pub async fn execute_modify_hard_rate_limit(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_config: &scp_protocol::economy::antispam::HardRateLimitConfig,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    new_config.validate().map_err(|e| {
        ContextError::GovernanceFailed(format!(
            "ModifyHardRateLimit: new config failed validation: {e}"
        ))
    })?;

    // The hard rate limiter is Class-C defense-in-depth state. Validation +
    // the preserved-state snapshot read happen BEFORE the commit (reading the
    // limiter through the cell's `Deref`); the limiter REPLACEMENT (Class-C)
    // rides `commit_class_c_best_effort`, preserving the prior best-effort
    // persist exactly. A validation/sanitization reject returns `Err` before
    // the commit closure runs, so no persist fires — matching the prior
    // reject-before-persist behaviour.
    require_active(&cell.handle)?;

    let mut preserved_state = cell.governance().hard_rate_limit.snapshot_entries();
    scp_protocol::economy::antispam::TokenBucketLimiter::validate_and_sanitize_snapshot(
        &mut preserved_state,
        new_config,
        deps.clock.now_secs(),
        scp_protocol::economy::antispam::SNAPSHOT_CLOCK_SKEW_TOLERANCE_SECS,
    )
    .map_err(|e| {
        ContextError::GovernanceFailed(format!(
            "ModifyHardRateLimit: preserved state sanitization failed: {e}"
        ))
    })?;
    cell.commit_class_c_best_effort(deps, context_id, |mut view| {
        *view.governance_class_c_mut().hard_rate_limit_mut() =
            scp_protocol::economy::antispam::TokenBucketLimiter::from_snapshot(
                new_config.clone(),
                preserved_state,
            );
    })
    .await;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::HardRateLimitModified,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_modify_capability_requirements (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Replace the context's live capability requirements (spec 07 §7.3.4.4).
///
/// The list is a Class-S governance field (ADR-049 §9), and the direction a
/// failed persist leaves it in depends on the change:
///
/// - A replacement that only restricts admission
///   ([`CapabilityRequirements::is_tightening_of`](scp_protocol::trust::CapabilityRequirements::is_tightening_of))
///   commits keep-direction: on a persist failure the stricter list stays in
///   force, because restoring the looser one is the unsafe direction.
/// - Any other replacement, a mixed one included, commits restore-direction:
///   on a persist failure the old list comes back, so a loosening never takes
///   effect without being durable.
///
/// The replay marker is persisted fail-closed by the proposal executor around
/// this leaf; the `GovernanceActionExecuted` leaf it appends records the
/// change, so this leaf appends no event of its own.
///
/// # Errors
///
/// [`ContextError::ContextNotActive`] for a context that is not `Active`, or
/// [`ContextError::PersistenceFailed`] when the persist fails.
pub async fn execute_modify_capability_requirements(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    requirements: &scp_protocol::trust::CapabilityRequirements,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did: _,
        timestamp_secs: _,
    } = meta;
    require_active(&cell.handle)?;
    let replace = |mut view: scp_runtime_core::context::actor::class_s::ClassSMut| {
        view.governance_class_s_mut().capability_requirements =
            scp_runtime_core::context::state::Replicated::Live(requirements.clone());
        Ok::<(), ContextError>(())
    };
    // A joiner awaiting the live list has no old list to tighten, so its
    // first replacement commits restore-direction.
    let tightens = match &cell.governance().class_s.capability_requirements {
        scp_runtime_core::context::state::Replicated::Live(old) => {
            requirements.is_tightening_of(old)
        }
        scp_runtime_core::context::state::Replicated::AwaitingReplication => false,
    };
    if tightens {
        cell.commit_class_s_keep(deps, context_id, replace).await
    } else {
        cell.commit_class_s_restore(deps, context_id, replace).await
    }
}

// ---------------------------------------------------------------------------
// execute_modify_pseudonym_rotation_policy (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Executes an approved `ModifyPseudonymRotationPolicy` (ADR-031 amendment of
/// 2026-10-12; spec 09 §9.10.4.1 "Rotation policy, and where it lives").
///
/// # Errors
///
/// - [`ContextError::GovernanceFailed`] when `new_policy` fails the §9.10.4.1
///   validity criterion; nothing is persisted.
/// - The [`require_active`] error when the context is not active.
/// - The persist error of `commit_class_s_keep`, and the event-log append
///   error.
pub async fn execute_modify_pseudonym_rotation_policy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    new_policy: Option<scp_protocol::context::params::PseudonymRotationPolicy>,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    if let Some(policy) = &new_policy {
        policy.validate().map_err(|e| {
            ContextError::GovernanceFailed(format!(
                "ModifyPseudonymRotationPolicy: invalid policy (spec §9.10.4.1): {e}"
            ))
        })?;
    }
    require_active(&cell.handle)?;

    // The policy lives in `ContextParams`, which only the Class-S snapshot
    // persists. Route the change through the fail-closed `commit_class_s_keep`,
    // like `execute_promote_context`: a best-effort persist that failed would
    // let a respawn resume the superseded policy after members were told the
    // change applied.
    //
    // The same commit re-anchors the local member's epoch schedule at the
    // moment the policy applies (spec 09 §9.10.4.1 "First v2 derivation"):
    // interval boundaries that passed before the change trigger nothing, and a
    // pending membership trigger survives only under `on_membership_change`.
    let now_secs = deps.clock.now_secs();
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        let state = view.rest_mut();
        state.handle.set_pseudonym_rotation(new_policy);
        state
            .class_s_mut()
            .pseudonym_rotation
            .anchor_schedule(new_policy.as_ref(), now_secs);
        Ok(())
    })
    .await?;
    deps.event_log
        .append_context_event(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::PseudonymRotationPolicyModified,
            actor_did,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// execute_propose_context_migration (per-action leaf helper)
// ---------------------------------------------------------------------------

/// Execute the `ProposeContextMigration` governance action.
///
/// Returns a hand-boxed `Pin<Box<dyn Future + Send>>` rather than the
/// usual `async fn` opaque-type future. This signature is mechanical
/// (ADR-049 Phase 2A finalization owned-state spawn): the function
/// is reachable from `ContextActor::run()` via the migrated governance
/// dispatch, AND it transitively calls
/// `lifecycle_helpers::create_context` which now spawns a
/// `ContextActor::run()` task through
/// `Supervisor::spawn_actor_with_state`. The recursive Send-inference
/// cycle through opaque async-fn types fails to converge; a named
/// `dyn Future + Send` return type erases the opaque chain and lets the
/// spawned actor's `.run()` future be provably `Send`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn execute_propose_context_migration<'a>(
    cell: &'a mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &'a ActorDeps,
    context_id: &'a str,
    new_context_params: &'a scp_protocol::context::params::ContextParams,
    reason: &'a str,
    grace_period_secs: u64,
    auto_invite: bool,
    meta: CommitMeta<'a>,
    // `bootstrap_spawn_lock` and the destination's first-state claim, which
    // the executing call reserved before its first record. The destination
    // create and its rollback run under that guard.
    bootstrap: MigrationBootstrap,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<MigrationProposedResult, ContextError>> + Send + 'a,
    >,
> {
    let CommitMeta {
        pid: proposal_id,
        actor_did,
        timestamp_secs,
    } = meta;
    Box::pin(async move {
        let context_id_bytes = context_id_to_bytes(context_id);

        let destination_context_id = migration_destination_id(context_id, &proposal_id);
        let MigrationBootstrapParts {
            guard: bootstrap_guard,
            first_state,
            destination_context_id: reserved,
        } = bootstrap.into_parts();
        if reserved != destination_context_id {
            return Err(ContextError::InvalidState(format!(
                "the migration of proposal {} was handed the bootstrap of destination \
                 '{reserved}'",
                hex::encode(proposal_id)
            )));
        }

        let now = deps.clock.now_secs();
        let grace_period_end = now.saturating_add(grace_period_secs);

        let mut dest_params = new_context_params.clone();
        dest_params.migration_source = Some(scp_protocol::context::params::MigrationSource {
            source_context_id: context_id.to_owned(),
            proposal_id,
        });

        // Reads via the cell's `Deref`; `transition_to` takes `&self`.
        require_active(&cell.handle)?;

        if cell.migration_state.is_some() {
            return Err(ContextError::PermissionDenied(
                "context migration is already in progress".to_owned(),
            ));
        }

        let creator = cell
            .membership
            .members()
            .find(|m| m.role_name == "admin")
            .map(|m| m.did.clone())
            .ok_or_else(|| {
                ContextError::PermissionDenied(
                    "no admin found in source context for destination creation".to_owned(),
                )
            })?;

        // The destination create is a bootstrap like every other create: it
        // runs under `bootstrap_spawn_lock`, held here as `bootstrap_guard`,
        // and it fails before any write when the destination id names a
        // running context (ADR-029 Implementation), so it cannot replace that
        // context's snapshot or contact. The executing call reserved the lock
        // and the destination's first-state claim before its first record
        // (`MigrationBootstrap::reserve`), so nothing from here on returns a
        // retryable `ActorBusy`. The destination's post-spawn wiring, which
        // waits on the destination's mailbox, runs after the guard drops.
        if deps.supervisor.lookup(&destination_context_id)?.is_some() {
            return Err(ContextError::CreationFailed(format!(
                "migration destination '{destination_context_id}' is running"
            )));
        }

        cell.handle
            .transition_to(&ContextState::MigratingOut)
            .map_err(|_| {
                ContextError::PermissionDenied("cannot transition to MigratingOut".to_owned())
            })?;

        // The two migration events; buffered and broadcast only after the
        // destination exists.
        let proposed_event = ContextEvent::ContextMigrationProposed {
            destination_context_id: destination_context_id.clone(),
            reason: reason.to_owned(),
            grace_period_secs,
            auto_invite,
            proposal_id,
        };
        let started_event = ContextEvent::ContextMigrationStarted {
            destination_context_id: destination_context_id.clone(),
            grace_period_end,
        };

        // The Class-C staging (migration_state + the two buffered events) runs
        // AFTER `create_context` returns `Ok`, below. A `class_c_view()` here
        // would advance the cell's `mutation_epoch` before the fallible
        // destination creation; `execute_governance_action` reads an advanced
        // epoch as "an effect landed" and keeps the replay marker, and a
        // destination-creation failure applies nothing to this context (the
        // handle returns to `Active`), so the proposal must stay retryable.
        // Nothing reads this cell during the await: the actor holds it `&mut`.

        // The lifecycle domain's `create_context` constructs fresh
        // `PerContextState` and registers it through `SupervisorHandle`.
        //
        // The trait method returns a type-erased `Pin<Box<dyn Future + Send>>`,
        // which breaks the Send-inference auto-trait cycle: this helper is
        // reachable from `ContextActor::run()` via the governance dispatch, AND
        // `create_context` spawns a `ContextActor::run()` task through
        // `Supervisor::spawn_actor_with_state`.
        let create_fut = deps.domains.lifecycle.create_context(
            deps,
            scp_runtime_core::context::domains::CreateContextRequest {
                context_id: destination_context_id.clone(),
                params: dest_params,
                creator_did: creator,
                local_pseudonym: None,
                // The destination is hosted on the source context's relays
                // (§5.12.3.1, PUSH-025).
                relay_urls: cell.relay_urls.clone(),
                first_state: &first_state,
            },
        );
        let spawned = match create_fut.await {
            Ok(spawned) => spawned,
            Err(e) => {
                // Roll back: revert the source handle to Active. No Class-C
                // field was written before the await, so no view is taken here
                // and the cell's `mutation_epoch` is unchanged across the
                // failure.
                if let Err(revert) = cell.handle.transition_to(&ContextState::Active) {
                    tracing::warn!(
                        context_id,
                        error = %revert,
                        "migration source could not return to Active after its \
                         destination's create failed"
                    );
                }
                // Put back the destination's first-state records under the
                // guard this turn still holds, which the rollback releases; a
                // failure to do so is the caller's to see.
                first_state
                    .rollback_with_guard(bootstrap_guard)
                    .await
                    .map_err(|rollback| {
                        scp_runtime_core::context::shared::lifecycle::fold_rollback_failure(
                            &format!("failed to create destination context: {e}"),
                            &rollback,
                        )
                    })?;
                return Err(ContextError::PermissionDenied(format!(
                    "failed to create destination context: {e}"
                )));
            }
        };
        drop(bootstrap_guard);
        // The destination's gauge refresh and TTL timer, after the lock is
        // released. A failure here leaves the destination running, as a
        // failure after its spawn always has, and nothing staged on this
        // context, which returns to `Active`.
        if let Err(e) = spawned.finalize(deps).await {
            if let Err(revert) = cell.handle.transition_to(&ContextState::Active) {
                tracing::warn!(
                    context_id,
                    error = %revert,
                    "migration source could not return to Active after its destination's \
                     post-spawn wiring failed"
                );
            }
            return Err(e);
        }

        // Coalesced Class-C staging (migration_state + buffered events) in a
        // short view borrow, now that the destination exists.
        {
            let mut view = cell.class_c_view();
            *view.migration_state_mut() = Some(MigrationState {
                destination_context_id: destination_context_id.clone(),
                reason: reason.to_owned(),
                grace_period_end,
                auto_invite,
                proposal_id,
            });
            view.receive_buffer_mut().push(proposed_event.clone());
            view.receive_buffer_mut().push(started_event.clone());
        }

        // Broadcast the migration events that were buffered above.
        if let Some(tx) = deps.event_tx.as_ref() {
            let _ = tx.send((context_id.to_owned(), strip_event_payload(&proposed_event)));
            let _ = tx.send((context_id.to_owned(), strip_event_payload(&started_event)));
        }

        scp_runtime_core::context::snapshot::persist_state_best_effort(&*cell, deps, context_id)
            .await;
        deps.event_log
            .append_context_event(
                scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                &context_id_bytes,
                scp_event_log::EventType::ContextMigrationStarted,
                actor_did,
                timestamp_secs,
            )
            .await?;
        *cell.class_c_view().checkpoint_events_since_mut() += 1;

        Ok(MigrationProposedResult {
            destination_context_id,
            grace_period_end,
        })
    })
}

// ---------------------------------------------------------------------------
// execute_cancel_context_migration (per-action leaf helper)
// ---------------------------------------------------------------------------

// ADR-049 §Decision 12: `state`/`transition_to` are now synchronous lock-free
// ArcSwap ops. Async is retained as the ContextManager helper API contract —
// callers await uniformly, and provider-trait calls regain await points under
// ADR-049 Decision 7 (async-provider-trait conversion).
#[allow(clippy::unused_async)]
pub async fn execute_cancel_context_migration(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    meta: CommitMeta<'_>,
) -> Result<(), ContextError> {
    let CommitMeta {
        pid: _,
        actor_did,
        timestamp_secs,
    } = meta;
    let context_id_bytes = context_id_to_bytes(context_id);

    // Reads via the cell's `Deref`; `transition_to` takes `&self`.
    let s = cell.handle.state();
    if s != ContextState::MigratingOut {
        return Err(ContextError::PermissionDenied(
            "context is not in MigratingOut state — cannot cancel migration".to_owned(),
        ));
    }

    cell.handle
        .transition_to(&ContextState::Active)
        .map_err(|_| {
            ContextError::PermissionDenied(
                "cannot transition from MigratingOut to Active".to_owned(),
            )
        })?;

    // Class-C migration-state clear + cancel-event emit run after the
    // transition await, in a short non-persisting view borrow.
    let original_proposal_id = {
        let mut view = cell.class_c_view();
        let migration = view.migration_state_mut().take().ok_or_else(|| {
            ContextError::PermissionDenied(
                "no migration state found despite MigratingOut state".to_owned(),
            )
        })?;
        let original_proposal_id = migration.proposal_id;
        view.emit_event(
            ContextEvent::ContextMigrationCancelled {
                original_proposal_id,
            },
            context_id,
            deps.event_tx.as_ref(),
        );
        original_proposal_id
    };

    scp_runtime_core::context::snapshot::persist_state_best_effort(&*cell, deps, context_id).await;
    let cancel_payload = scp_event_log::payload::encode_payload(
        &scp_event_log::payload::ContextMigrationCancelledPayload {
            original_proposal_id,
        },
    )
    .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            scp_event_log::EventType::ContextMigrationCancelled,
            actor_did,
            cancel_payload,
            timestamp_secs,
        )
        .await?;
    *cell.class_c_view().checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// try_broadcast_commit / apply_broadcast_failure (transitive helpers, actor-shape)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// propose_governance_action_inner (entry point — internal)
// ---------------------------------------------------------------------------

/// Inner implementation of proposal submission with auto-execution.
///
/// Returns the proposal, events, and optional execution result. The
/// execution result is `Some` when the proposal was auto-approved
/// (`SingleAdmin`) and the action was successfully executed.
///
/// When `check_propose_capability` is `true`, the `GovernancePropose`
/// capability is verified under the same path as the proposal
/// submission (actor-owned state — no TOCTOU window).
///
/// # Errors
///
/// [`ContextError::PermissionDenied`] when the proposer may not propose,
/// [`ContextError::GovernanceFailed`] when the proposal is invalid, and the
/// error of a failed auto-execution.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn propose_governance_action_inner(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposer_did: &DID,
    action: GovernanceAction,
    signer: &CommandSigner,
    check_propose_capability: bool,
    // The invitee's MLS `KeyPackage` for an `AddMember` auto-execute, carried on
    // the actor command envelope by `Supervisor::invite_member` and threaded to
    // `execute_add_member`. `None` on every path that is not a real invitation
    // add (governed-context invite is issue #2027).
    key_package: Option<&[u8]>,
) -> Result<
    (
        GovernanceProposal,
        Vec<GovernanceEvent>,
        Option<GovernanceActionResult>,
    ),
    ContextError,
> {
    // ADR-049 §9 Class-S cell seam: the pre-execute body reads through the
    // cell's `Deref` and routes each Class-C mutation through the non-persisting
    // `class_c_view()`; the single best-effort persist is at the tail (preserved
    // from the legacy `state_mut` body). The cell is handed to the auto-execute
    // path once these reads/mutations complete.
    //
    // CancelContextMigration is allowed during MigratingOut (§5.11A);
    // all other actions require Active state.
    if matches!(action, GovernanceAction::CancelContextMigration) {
        require_migrating_out(&cell.handle)?;
    } else {
        require_active(&cell.handle)?;
    }

    if check_propose_capability
        && !cell
            .role_state
            .member_has_capability(proposer_did.as_ref(), &Capability::GovernancePropose)
    {
        return Err(ContextError::PermissionDenied(format!(
            "member {proposer_did} does not have governance:propose capability"
        )));
    }

    // Presence-only members (read + write both suspended or blocked) lose
    // GovernancePropose capability.
    let role_state = &cell.role_state;
    let presence_only = role_state.denies(proposer_did.as_ref(), &Capability::MessagesRead)
        && role_state.denies(proposer_did.as_ref(), &Capability::MessagesWrite);
    if presence_only {
        return Err(ContextError::PermissionDenied(
            "presence-only members cannot propose governance actions".into(),
        ));
    }

    // Eligibility check (#1530). The composite proposer-eligibility gate
    // (pending-removal + participation threshold + earned-capacity rate
    // limit) runs against actor-owned state via `actor_check_proposer_eligibility`.
    actor_check_proposer_eligibility(cell, proposer_did, deps.clock.now_secs(), &*deps.event_log)?;

    // SCP-272 freeze gate, read before anything is recorded: a freeze past its
    // timeout is resolved below, after the migration reservation, so it does
    // not refuse the proposal.
    let freeze_now = deps.clock.now_secs();
    let freeze_expires = freeze_has_expired(cell, freeze_now);
    if cell.governance().freeze.is_some()
        && !freeze_expires
        && !matches!(action, GovernanceAction::ResolveConflict { .. })
    {
        return Err(ContextError::GovernanceFailed(
            "governance is frozen due to simultaneous conflict — only ResolveConflict proposals are accepted".into(),
        ));
    }

    // The destination of a migration and a child context are created with the
    // params the proposal carries, and that create runs
    // `params_validation::validate_params` with `Creation`, so a proposal whose
    // params fail it would fail only when it executes. Run the same validator
    // here and refuse such a proposal with `into_proposal_error`'s typed error
    // (`CeilingRequired(Empty)`, `VersionIncompatible`,
    // `InvalidMemoryScopeForBroadcast`, `TemplateMismatch`, or `CreationFailed`
    // naming the field), before any proposal is recorded and after every check
    // that refuses the proposer: the capability check (when
    // `check_propose_capability` is set) and the presence-only check
    // (`PermissionDenied`), the proposer-eligibility gate (`PermissionDenied`),
    // the freeze gate (`GovernanceFailed`), and the governance engine's own
    // proposer check (`GovernanceFailed`), which `check_proposer` runs here
    // without recording and `propose` runs again below.
    let proposed_params = match &action {
        GovernanceAction::ProposeContextMigration {
            new_context_params, ..
        } => Some(new_context_params.as_ref()),
        GovernanceAction::CreateChildContext { params } => Some(params.as_ref()),
        _ => None,
    };
    // ADR-049 Decision 7a: precheck, sign once, apply, all on this one
    // `gov_ctx`. The engines require the signed vote's timestamp to equal
    // `gov_ctx.now`, and the single-admin proposal id hashes it, so the
    // context is never rebuilt after the sign await.
    let gov_ctx = build_governance_context(&*cell, &*deps.clock);
    if let Some(Err(rejection)) = proposed_params.map(|params| {
        scp_runtime_core::context::params_validation::validate_params(
            params,
            scp_runtime_core::context::params_validation::ParamsOrigin::Creation,
        )
    }) {
        cell.governance()
            .engine
            .check_proposer(proposer_did, &gov_ctx)
            .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
        return Err(rejection.into_proposal_error());
    }
    // The model table (ADR-031 §6), checked when the proposal is created as
    // well as at dispatch, so no voter spends a vote on an action the
    // context's governance model refuses.
    action.check_model(&cell.handle.params().governance)?;
    // An `ExtendTtl` or `PromoteContext` the context's params can never let
    // execute is refused before it is recorded, for the same reason: no
    // member spends an approval on it (spec 07 §7.3.1.1 step 1.6).
    action.check_context_admits(cell.handle.params())?;
    let intent = cell
        .governance()
        .engine
        .precheck_propose(proposer_did, &action, &gov_ctx)
        .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
    let proposer_vote = match intent {
        ProposeIntent::SignApproval {
            timestamp, digest, ..
        } => {
            debug_assert_eq!(timestamp, gov_ctx.now);
            let signature = signer.sign_bounded_ed25519(&digest).await?;
            Some(signed_vote(
                &VoteType::Approve,
                proposer_did,
                timestamp,
                signature,
            ))
        }
        ProposeIntent::NoSignature { .. } => None,
    };
    // ADR-049 Decision 9: a migration this propose executes reserves its
    // bootstrap before the first record, decided on a copy of the engine, so
    // a busy lock or claim fails the propose with a retryable `ActorBusy`
    // that left no freeze resolution, proposal or rate-limit timestamp
    // behind. No await separates the reservation from the records.
    let bootstrap = if matches!(action, GovernanceAction::ProposeContextMigration { .. }) {
        let (previewed, _) = cell
            .governance()
            .engine
            .boxed_clone()
            .propose_signed(
                proposer_did,
                action.clone(),
                &gov_ctx,
                proposer_vote.clone(),
            )
            .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
        MigrationBootstrap::if_executed(cell, deps, context_id, &previewed, freeze_expires)?
    } else {
        None
    };
    // SCP-272: Check and auto-resolve expired governance freezes.
    // Timer-triggered expiry: capture the pre-computed freeze deadline
    // (freeze_start + timeout) BEFORE resolution clears the freeze, so the
    // GovernanceFreezeExpired leaf carries that convergent deadline rather than
    // a per-member local `now()` (§7.3.1, §9.9.3).
    let freeze_expiry_deadline = cell
        .governance()
        .freeze
        .map(|(_, _, freeze_start)| freeze_start.saturating_add(FREEZE_TIMEOUT_SECONDS));
    let freeze_events = check_and_resolve_expired_freezes(cell, freeze_now);
    if !freeze_events.is_empty() {
        let cid_bytes = context_id_to_bytes(context_id);
        // The freeze was present when `freeze_events` is non-empty (expiry just
        // fired), so the deadline is always `Some` here.
        let freeze_ts = freeze_expiry_deadline.unwrap_or(0);
        for event in &freeze_events {
            if let GovernanceEvent::ConflictResolved { .. } = event {
                deps.event_log
                    .append_context_event(
                        scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                        &cid_bytes,
                        scp_event_log::EventType::GovernanceFreezeExpired,
                        proposer_did.as_ref(),
                        freeze_ts,
                    )
                    .await?;
                *cell.class_c_view().checkpoint_events_since_mut() += 1;
            }
        }
    }

    let (proposal, events) = cell
        .class_c_view()
        .governance_class_c_mut()
        .engine_mut()
        .propose_signed(proposer_did, action, &gov_ctx, proposer_vote)
        .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;

    cell.class_c_view()
        .governance_class_c_mut()
        .proposal_timestamps_mut()
        .entry(proposer_did.to_string())
        .or_default()
        .push(deps.clock.now_secs());

    let should_execute = proposal.status == ProposalStatus::Approved;

    let conflict_events = if should_execute {
        detect_and_handle_conflicts(cell, deps, &proposal)
    } else {
        Vec::new()
    };

    let invalidated_by_conflict = conflict_events.iter().any(|e| {
        matches!(e, GovernanceEvent::ConflictResolved { loser_id, .. } if *loser_id == proposal.proposal_id)
    });

    let in_freeze = cell.governance().freeze.is_some();

    // Emit conflict events to the event log.
    if !conflict_events.is_empty() {
        let context_id_bytes = context_id_to_bytes(context_id);
        let mut conflict_event_count: u64 = 0;
        for event in &conflict_events {
            match event {
                GovernanceEvent::ConflictDetected { .. } => {
                    deps.event_log
                        .append_context_event(
                            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                            &context_id_bytes,
                            scp_event_log::EventType::GovernanceConflictDetected,
                            proposer_did.as_ref(),
                            // Conflict detected deterministically while processing
                            // this proposal: the convergent leaf timestamp is the
                            // proposal's signed `created_at` (§7.3.1, §9.9.3).
                            proposal.created_at,
                        )
                        .await?;
                    conflict_event_count += 1;
                }
                GovernanceEvent::ConflictResolved { .. } => {
                    deps.event_log
                        .append_context_event(
                            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                            &context_id_bytes,
                            scp_event_log::EventType::GovernanceConflictResolved,
                            proposer_did.as_ref(),
                            proposal.created_at,
                        )
                        .await?;
                    conflict_event_count += 1;
                }
                _ => {}
            }
        }
        if conflict_event_count > 0 {
            *cell.class_c_view().checkpoint_events_since_mut() += conflict_event_count;
        }
    }

    // If the proposal was auto-approved (SingleAdmin), execute
    // immediately — unless invalidated by conflict or in freeze.
    let execution_result = if should_execute && !invalidated_by_conflict && !in_freeze {
        // The top `state` borrow has ended (NLL); hand the cell to the execute
        // path so the governance leaves it reaches can later migrate.
        //
        // Auto-execute (SingleAdmin / quorum==0): the proposer IS the
        // committing member, so the executor is the proposer. Preserves the
        // existing leaf bytes on this path.
        Some(
            Box::pin(execute_governance_action(
                cell,
                deps,
                context_id,
                &proposal.proposal_id,
                Some(proposer_did),
                key_package,
                bootstrap,
            ))
            .await?,
        )
    } else {
        drop(bootstrap);
        None
    };

    scp_runtime_core::context::snapshot::persist_state_best_effort(&*cell, deps, context_id).await;

    Ok((proposal, events, execution_result))
}

/// Composite proposer-eligibility gate running against actor-owned
/// `PerContextState`: pending-removal defense-in-depth, `SingleAdmin`
/// bypass, participation-threshold gate, and earned-capacity rate limit.
#[allow(clippy::too_many_lines)]
fn actor_check_proposer_eligibility(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    proposer_did: &DID,
    now: u64,
    event_log: &dyn scp_runtime_core::context::builder::ContextEventLogProvider,
) -> Result<(), ContextError> {
    use scp_protocol::context::params::GovernanceModel;
    use scp_protocol::trust::participation::{compute_participation_record, meets_threshold};

    // Pending-removal defense-in-depth (read via the cell's `Deref`).
    for (proposal, _seq, _ts) in cell.governance().approved_proposals.values() {
        if let GovernanceAction::RemoveMember { did, .. } = &proposal.action
            && did == proposer_did
        {
            return Err(ContextError::PermissionDenied(
                "member has a pending ejection — cannot propose governance actions".into(),
            ));
        }
    }

    // SingleAdmin bypass: the sole authority is always eligible.
    if matches!(
        cell.handle.params().governance,
        GovernanceModel::SingleAdmin
    ) {
        return Ok(());
    }

    // Participation refresh + cache + threshold.
    let context_id = cell.handle.context_id().to_owned();
    if !cell
        .governance()
        .participation_cache
        .contains_key(proposer_did.as_ref())
    {
        let context_id_bytes = context_id_to_bytes(&context_id);
        let merkle_root = event_log
            .event_log_merkle_root(&context_id_bytes)
            .unwrap_or([0u8; 32]);
        // Participation-record path consumes only the merged event set;
        // `convergent_now` (the consequence window anchor) is unused here.
        // A gate before the proposal is recorded: an unreadable log fails the
        // proposal (spec section 17.3, "Event log write failures").
        let (events, _convergent_now) =
            event_log_entries_for_consequences(&cell.receive_buffer, &context_id, now, event_log)?;
        if !events.is_empty() {
            match compute_participation_record(
                &events,
                proposer_did.as_ref(),
                &context_id,
                merkle_root,
                now,
                // attestation_count is a credential-layer, verifier-relative
                // fact (§7.3.2); proposer eligibility gates only on
                // participation_count and has no attestation-cache access, so it
                // passes an empty accessible-attestation set (count 0) by
                // design — NOT a stub.
                &[],
            ) {
                Err(e) => {
                    tracing::warn!(
                        proposer = %proposer_did,
                        error = %e,
                        "compute_participation_record failed — denying proposal"
                    );
                    return Err(ContextError::PermissionDenied(
                    "SCP-GOV-11021: participation record computation failed — cannot verify proposer eligibility"
                        .into(),
                ));
                }
                Ok(record) => {
                    if record.participation_count > 0 {
                        cell.class_c_view()
                            .governance_class_c_mut()
                            .participation_cache_mut()
                            .insert(proposer_did.to_string(), record);
                    }
                }
            }
        }
    }

    if let Some(record) = cell
        .governance()
        .participation_cache
        .get(proposer_did.as_ref())
        && !meets_threshold(record)
    {
        return Err(ContextError::PermissionDenied(
            "member participation below threshold — cannot propose governance actions (SCP-GOV-11020)"
                .into(),
        ));
    }

    // Earned capacity enforcement (§9.3).
    if let Some(sybil_policy) = cell.handle.params().sybil_policy.as_ref() {
        let assessment = scp_runtime_core::context::shared::lifecycle::build_identity_assessment(
            proposer_did,
            cell.governance(),
            now,
        );
        let (_level, capacity) =
            scp_protocol::trust::sybil::evaluate_earned_capacity(&assessment, sybil_policy, now);

        let window_secs = capacity.governance_proposal_window_secs;
        let max_proposals = capacity.max_governance_proposals_per_window;
        let window_start = now.saturating_sub(window_secs);

        let mut view = cell.class_c_view();
        let timestamps = view
            .governance_class_c_mut()
            .proposal_timestamps_mut()
            .entry(proposer_did.to_string())
            .or_default();

        timestamps.retain(|&ts| ts > window_start);

        #[allow(clippy::cast_possible_truncation)]
        let recent_count = timestamps.len() as u32;
        if recent_count >= max_proposals {
            return Err(ContextError::PermissionDenied(format!(
                "earned capacity limit reached: {recent_count}/{max_proposals} governance proposals \
                 in {window_secs}s window (SCP-GOV-11030)"
            )));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// propose_governance_action (entry point — unchecked) — NOT MIGRATED
// ---------------------------------------------------------------------------
//
// The unchecked actor-shape twin of `propose_governance_action` is not
// provided here. Production callers always route through
// `propose_governance_action_checked` because spec §5.9 capability
// suspension overlays must apply on the propose path. The unchecked
// variant exists in the legacy module for the supervisor passthrough
// (`Supervisor::propose_governance_action`) which keeps the legacy
// shape until Phase 2A finalization. The actor-shape unchecked twin
// lands here when a non-test caller appears.

// ---------------------------------------------------------------------------
// propose_governance_action_checked (entry point)
// ---------------------------------------------------------------------------

/// Submits a new governance proposal with capability validation.
///
/// Validates the `GovernancePropose` capability under the same atomic
/// path as the proposal submission (no TOCTOU).
#[instrument(skip_all, fields(context_id))]
pub async fn propose_governance_action_checked(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposer_did: &DID,
    action: GovernanceAction,
    signer: &CommandSigner,
    // The invitee's MLS `KeyPackage` for an `AddMember` auto-execute, carried on
    // the actor command envelope by `Supervisor::invite_member`. `None` for the
    // generic FFI governance path (which never invites a member here).
    key_package: Option<&[u8]>,
) -> Result<ProposalOutcome, ContextError> {
    let (proposal, _events, execution_result) = propose_governance_action_inner(
        cell,
        deps,
        context_id,
        proposer_did,
        action,
        signer,
        true,
        key_package,
    )
    .await?;

    let status = proposal.status.clone();
    Ok(ProposalOutcome {
        proposal,
        status,
        execution_result,
    })
}

/// The vote refusals of every action but `ExtendTtl` and `PromoteContext`: a
/// suspension or a block of `GovernanceVote` denies the vote on every path,
/// including the engine-roster path that skips `check_vote_capability`; a
/// presence-only member cannot vote; and on the checked path the voter must
/// hold `GovernanceVote`.
fn check_vote_capability_of(
    cell: &scp_runtime_core::context::actor::class_s::ClassSCell,
    voter_did: &DID,
    check_vote_capability: bool,
) -> Result<(), ContextError> {
    let role_state = &cell.role_state;
    if role_state.denies(voter_did.as_ref(), &Capability::GovernanceVote) {
        return Err(ContextError::PermissionDenied(
            "member does not have governance:vote capability".into(),
        ));
    }
    if role_state.denies(voter_did.as_ref(), &Capability::MessagesRead)
        && role_state.denies(voter_did.as_ref(), &Capability::MessagesWrite)
    {
        return Err(ContextError::PermissionDenied(
            "presence-only members cannot vote on governance proposals".into(),
        ));
    }
    if check_vote_capability
        && !role_state.member_has_capability(voter_did.as_ref(), &Capability::GovernanceVote)
    {
        return Err(ContextError::PermissionDenied(format!(
            "member {voter_did} does not have governance:vote capability"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// vote_on_proposal_inner (entry point — internal)
// ---------------------------------------------------------------------------

/// Inner vote implementation. When `check_vote_capability` is `true`,
/// additionally verifies `GovernanceVote` via `member_has_capability`
/// (actor-owned — no TOCTOU window).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
#[instrument(skip_all, fields(context_id))]
pub async fn vote_on_proposal_inner(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_id: &ProposalId,
    voter_did: &DID,
    approve: bool,
    signer: &CommandSigner,
    check_vote_capability: bool,
) -> Result<(ProposalStatus, Vec<GovernanceEvent>), ContextError> {
    // ADR-049 §9 Class-S cell seam: the pre-execute body reads through the
    // cell's `Deref` and routes each Class-C mutation through the non-persisting
    // `class_c_view()`; the single best-effort persist is at the tail (preserved
    // from the legacy `state_mut` body). The cell is handed to the auto-execute
    // path once these reads/mutations complete.
    require_active(&cell.handle)?;

    // Every current member approves an `ExtendTtl` or `PromoteContext`,
    // whether or not it holds `GovernanceVote` and whether or not that
    // capability is suspended (spec 05 §5.9.1 check 4, spec 07 §7.3.1.1 step
    // 1.4), so for those two actions only membership is checked here, and the
    // capability checks below apply to every other action. An unknown
    // proposal takes the capability checks; the engine then refuses it.
    let eligibility = cell
        .governance()
        .engine
        .get_proposal(proposal_id)
        .map(|p| p.action.approval_eligibility());
    if eligibility == Some(ApprovalEligibility::AnyMember) {
        if !cell.membership.contains(voter_did.as_ref()) {
            return Err(ContextError::PermissionDenied(format!(
                "{voter_did} is not a member of the context"
            )));
        }
    } else {
        check_vote_capability_of(cell, voter_did, check_vote_capability)?;
    }

    // ADR-049 Decision 7a: precheck, sign once, apply, all on this one
    // `gov_ctx` (the engines require `vote.timestamp == gov_ctx.now`). A
    // precheck that resolves the proposal or needs no vote signs nothing and
    // takes the same tail as a recorded vote.
    let gov_ctx = build_governance_context(&*cell, &*deps.clock);
    let vote_type = if approve {
        VoteType::Approve
    } else {
        VoteType::Reject
    };
    // ADR-049 Decision 9: a vote that executes a migration reserves its
    // bootstrap before the first record, so a busy lock or claim fails the
    // vote with a retryable `ActorBusy` that recorded nothing. Whether it
    // executes is decided on a copy of the engine: the precheck itself
    // resolves a majority proposal past its deadline, and only the recorded
    // vote shows whether it crosses quorum. No await separates a
    // reservation from the record it precedes.
    let mut preview = cell
        .governance()
        .engine
        .get_proposal(proposal_id)
        .is_some_and(|p| matches!(p.action, GovernanceAction::ProposeContextMigration { .. }))
        .then(|| cell.governance().engine.boxed_clone());
    let resolved_bootstrap = match preview.as_mut() {
        Some(engine) => match engine.precheck_vote(proposal_id, voter_did, &vote_type, &gov_ctx) {
            Ok(VoteIntent::Resolved(..) | VoteIntent::NoOp(..)) => {
                match engine.get_proposal(proposal_id) {
                    Some(previewed) => {
                        MigrationBootstrap::if_executed(cell, deps, context_id, previewed, false)?
                    }
                    None => None,
                }
            }
            // A refusal is the precheck's own, returned by it below.
            Ok(VoteIntent::Sign { .. }) | Err(_) => None,
        },
        None => None,
    };
    let intent = cell
        .class_c_view()
        .governance_class_c_mut()
        .engine_mut()
        .precheck_vote(proposal_id, voter_did, &vote_type, &gov_ctx)
        .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
    let (status, events, bootstrap) = match intent {
        VoteIntent::Sign { timestamp, digest } => {
            debug_assert_eq!(timestamp, gov_ctx.now);
            let signature = signer.sign_bounded_ed25519(&digest).await?;
            let vote = signed_vote(&vote_type, voter_did, timestamp, signature);
            let bootstrap = match preview.as_mut() {
                Some(engine) => {
                    if approve {
                        engine.approve_signed(proposal_id, voter_did, &gov_ctx, vote.clone())
                    } else {
                        engine.reject_signed(proposal_id, voter_did, &gov_ctx, vote.clone())
                    }
                    .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
                    match engine.get_proposal(proposal_id) {
                        Some(previewed) => MigrationBootstrap::if_executed(
                            cell, deps, context_id, previewed, false,
                        )?,
                        None => None,
                    }
                }
                None => None,
            };
            let mut view = cell.class_c_view();
            let engine = view.governance_class_c_mut().engine_mut();
            let (status, events) = if approve {
                engine.approve_signed(proposal_id, voter_did, &gov_ctx, vote)
            } else {
                engine.reject_signed(proposal_id, voter_did, &gov_ctx, vote)
            }
            .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
            (status, events, bootstrap)
        }
        // The precheck resolved the proposal (a majority vote past its
        // deadline) or the vote changes nothing; the reservation preceded it.
        VoteIntent::Resolved(status, events) => (status, events, resolved_bootstrap),
        VoteIntent::NoOp(status) => (status, Vec::new(), resolved_bootstrap),
    };

    if status == ProposalStatus::Approved
        && Box::pin(clear_approved_proposal(
            cell,
            deps,
            context_id,
            proposal_id,
            voter_did,
        ))
        .await?
        .is_none()
    {
        // Quorum-approval path: the executor is THIS voter — the member whose
        // approval crossed quorum and therefore committed the action (ADR-031
        // §7.3.1 "committing member"). Stamping the proposer here made the
        // leaf diverge whenever proposer != quorum-crossing voter.
        Box::pin(execute_governance_action(
            cell,
            deps,
            context_id,
            proposal_id,
            Some(voter_did),
            // The quorum-approval path never carries an invitee KeyPackage
            // (deferred governed invite is issue #2027).
            None,
            bootstrap,
        ))
        .await?;
    } else {
        drop(bootstrap);
    }

    scp_runtime_core::context::snapshot::persist_state_best_effort(&*cell, deps, context_id).await;

    Ok((status, events))
}

/// Why [`clear_approved_proposal`] holds an `Approved` proposal back from
/// execution. The proposal stays `Approved` in the engine in every case, so
/// a direct execute can run it later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalHold {
    /// A proposal decided under `Majority` holds fewer than
    /// `floor(eligible / 2) + 1` approvals from the members holding
    /// `GovernanceVote` (spec 07 §7.3.1.1); it never enters conflict tracking.
    BelowMajorityFloor {
        /// Approvals from distinct eligible voters.
        approvals: usize,
        /// `floor(eligible / 2) + 1`.
        required: usize,
        /// Members holding `GovernanceVote`.
        eligible: usize,
    },
    /// The conflict detection of ADR-031 §7 made the proposal the loser.
    LostConflict,
    /// A governance freeze (ADR-031 §7) holds every execution back.
    Freeze,
    /// The engine no longer holds the proposal.
    Untracked,
}

impl std::fmt::Display for ApprovalHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BelowMajorityFloor {
                approvals,
                required,
                eligible,
            } => write!(
                f,
                "it holds {approvals} of the {required} approvals the Majority floor needs from {eligible} eligible voters"
            ),
            Self::LostConflict => f.write_str("it lost a governance conflict"),
            Self::Freeze => f.write_str("a governance freeze holds it back"),
            Self::Untracked => f.write_str("the engine no longer holds it"),
        }
    }
}

/// Runs conflict detection on the `Approved` proposal `proposal_id`, appends
/// its conflict leaves, and returns `None` when the proposal may execute, or
/// the [`ApprovalHold`] that holds it back. A `Majority` proposal below the
/// spec 07 §7.3.1.1 floor is held back first, before conflict detection, so
/// it never enters `approved_proposals` and never wins a conflict it cannot
/// execute.
///
/// Every path that leaves a proposal `Approved` runs this step and then
/// `execute_governance_action` when it returns `true`: a vote that completes
/// the approval set (`vote_on_proposal_inner`) and the governance timeout
/// tick, which resolves a proposal when a voter departs
/// (`evaluate_governance_timeouts`). `actor_did` signs the conflict leaves.
///
/// # Errors
///
/// Returns the error of a conflict-leaf append.
pub async fn clear_approved_proposal(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_id: &ProposalId,
    actor_did: &DID,
) -> Result<Option<ApprovalHold>, ContextError> {
    let Some(proposal) = cell.governance().engine.get_proposal(proposal_id).cloned() else {
        return Ok(Some(ApprovalHold::Untracked));
    };
    match check_majority_floor_of(cell, &proposal) {
        Ok(()) => {}
        Err(ContextError::MajorityFloorNotMet {
            approvals,
            required,
            eligible,
        }) => {
            return Ok(Some(ApprovalHold::BelowMajorityFloor {
                approvals,
                required,
                eligible,
            }));
        }
        Err(other) => return Err(other),
    }
    let conflict_events = detect_and_handle_conflicts(cell, deps, &proposal);

    // Conflict detected/resolved deterministically while processing this
    // approved proposal: the convergent leaf timestamp is the proposal's
    // signed `created_at` (§7.3.1, §9.9.3).
    let context_id_bytes = context_id_to_bytes(context_id);
    let mut conflict_event_count: u64 = 0;
    for event in &conflict_events {
        let event_type = match event {
            GovernanceEvent::ConflictDetected { .. } => {
                scp_event_log::EventType::GovernanceConflictDetected
            }
            GovernanceEvent::ConflictResolved { .. } => {
                scp_event_log::EventType::GovernanceConflictResolved
            }
            _ => continue,
        };
        deps.event_log
            .append_context_event(
                scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                &context_id_bytes,
                event_type,
                actor_did.as_ref(),
                proposal.created_at,
            )
            .await?;
        conflict_event_count += 1;
    }
    if conflict_event_count > 0 {
        *cell.class_c_view().checkpoint_events_since_mut() += conflict_event_count;
    }

    if conflict_events.iter().any(|e| {
        matches!(e, GovernanceEvent::ConflictResolved { loser_id, .. } if *loser_id == *proposal_id)
    }) {
        return Ok(Some(ApprovalHold::LostConflict));
    }
    // A freeze, standing or set by the conflict detection above, holds the
    // execution back.
    Ok(cell
        .governance()
        .freeze
        .is_some()
        .then_some(ApprovalHold::Freeze))
}

// The unchecked actor-shape twin of `vote_on_proposal` is not provided
// here. Production callers always route through
// `approve_governance_proposal` / `reject_governance_proposal` because
// spec §5.9 suspension overlays must apply on the vote path. The
// unchecked variant exists in the legacy module for the supervisor
// passthrough (`Supervisor::vote_on_proposal`) which keeps the legacy
// shape until Phase 2A finalization.

// ---------------------------------------------------------------------------
// approve_governance_proposal (entry point — checked)
// ---------------------------------------------------------------------------

/// Casts an approval vote on a pending governance proposal.
///
/// The same atomic path as the vote checks that the voter holds
/// `GovernanceVote`, or, on an `ExtendTtl` or `PromoteContext`, that the
/// voter is a current member (spec 05 §5.9.1 check 4).
///
/// # Errors
///
/// Returns `ContextError::PermissionDenied` when the voter may not vote on
/// the proposal, `ContextError::GovernanceFailed` when the engine refuses the
/// vote, and the persistence or event-log error of a step that fails.
#[instrument(skip_all, fields(context_id))]
pub async fn approve_governance_proposal(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_id: &ProposalId,
    voter_did: &DID,
    signer: &CommandSigner,
) -> Result<ProposalStatus, ContextError> {
    let (status, _events) = vote_on_proposal_inner(
        cell,
        deps,
        context_id,
        proposal_id,
        voter_did,
        true,
        signer,
        true,
    )
    .await?;
    Ok(status)
}

// ---------------------------------------------------------------------------
// reject_governance_proposal (entry point — checked)
// ---------------------------------------------------------------------------

/// Casts a rejection vote on a pending governance proposal.
///
/// The same atomic path as the vote checks that the voter holds
/// `GovernanceVote`, or, on an `ExtendTtl` or `PromoteContext`, that the
/// voter is a current member (spec 05 §5.9.1 check 4).
#[instrument(skip_all, fields(context_id))]
pub async fn reject_governance_proposal(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal_id: &ProposalId,
    voter_did: &DID,
    signer: &CommandSigner,
) -> Result<ProposalStatus, ContextError> {
    let (status, _events) = vote_on_proposal_inner(
        cell,
        deps,
        context_id,
        proposal_id,
        voter_did,
        false,
        signer,
        true,
    )
    .await?;
    Ok(status)
}

// ---------------------------------------------------------------------------
// dispatch_content_governance_action (orchestrator)
// ---------------------------------------------------------------------------

/// Dispatches content access, structural, and reconfiguration governance
/// actions. Companion to [`dispatch_context_governance_action`].
#[allow(clippy::too_many_lines)]
pub async fn dispatch_content_governance_action(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    action: &GovernanceAction,
    // The `KeyPackage` the governance dispatch carries; only `ResetMember`
    // reads it, as the reset member's fresh leaf.
    key_package: Option<&[u8]>,
    meta: CommitMeta<'_>,
) -> Result<GovernanceActionResult, ContextError> {
    let CommitMeta {
        pid,
        actor_did,
        timestamp_secs,
    } = meta;
    match action {
        GovernanceAction::AddSigner { did } => {
            execute_add_signer(
                cell,
                deps,
                context_id,
                did,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::SignerAdded)
        }
        GovernanceAction::RemoveSigner { did } => {
            execute_remove_signer(
                cell,
                deps,
                context_id,
                did,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::SignerRemoved)
        }
        GovernanceAction::ModifyThreshold { new_threshold } => {
            execute_modify_threshold(
                cell,
                deps,
                context_id,
                *new_threshold,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ThresholdModified)
        }
        GovernanceAction::EstablishOutletInterface { interface } => {
            execute_establish_outlet_interface(
                cell,
                deps,
                context_id,
                interface,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::OutletInterfaceEstablished)
        }
        GovernanceAction::ResetMember { did, reason } => {
            let reset_output = execute_reset_member(
                cell,
                deps,
                context_id,
                did,
                reason,
                key_package,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::MemberReset {
                welcome_bytes: scp_protocol::context::membership::RedactedBytes(
                    reset_output.welcome_bytes,
                ),
                commit_bytes: scp_protocol::context::membership::RedactedBytes(
                    reset_output.commit_bytes,
                ),
            })
        }
        GovernanceAction::ResolveConflict {
            proposal_a,
            proposal_b,
            resolution,
        } => {
            execute_resolve_conflict(
                cell,
                deps,
                context_id,
                proposal_a,
                proposal_b,
                resolution,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ConflictResolved)
        }
        GovernanceAction::RotateContentKeys { reason } => {
            execute_rotate_content_keys(
                cell,
                deps,
                context_id,
                reason.as_deref(),
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ContentKeysRotated(
                ContentKeysRotatedResult {
                    reason: reason.clone(),
                },
            ))
        }
        GovernanceAction::ReconfigureGovernance {
            changes,
            justification,
        } => {
            execute_reconfigure_governance(
                cell,
                deps,
                context_id,
                changes,
                justification,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::GovernanceReconfigured(
                GovernanceReconfiguredResult {
                    changes_applied: changes.len(),
                },
            ))
        }
        // Variants handled by dispatch_governance_action or
        // dispatch_context_governance_action.
        GovernanceAction::PromoteContext
        | GovernanceAction::ExtendTtl { .. }
        | GovernanceAction::SuspendCapability { .. }
        | GovernanceAction::SuspendAccess { .. }
        | GovernanceAction::RevokeAccess { .. }
        | GovernanceAction::RestoreAccess { .. }
        | GovernanceAction::SetEconomicPolicy { .. }
        | GovernanceAction::ApproveSpend { .. }
        | GovernanceAction::LockEconomicPolicy
        | GovernanceAction::AddMember { .. }
        | GovernanceAction::RemoveMember { .. }
        | GovernanceAction::ChangeRole { .. }
        | GovernanceAction::RegisterOutlet { .. }
        | GovernanceAction::RemoveOutlet { .. }
        | GovernanceAction::ModifyCeiling { .. }
        | GovernanceAction::CloseContext { .. }
        | GovernanceAction::TransferAdmin { .. }
        | GovernanceAction::CreateChildContext { .. }
        | GovernanceAction::ModifyPruningPolicy { .. }
        | GovernanceAction::ProposeContextMigration { .. }
        | GovernanceAction::CancelContextMigration
        | GovernanceAction::ModifyHardRateLimit { .. }
        | GovernanceAction::ModifyCapabilityRequirements { .. }
        | GovernanceAction::ModifyPseudonymRotationPolicy { .. } => {
            // ADR-049 §10 (round-9): these variants are routed by
            // `dispatch_governance_action` / `dispatch_context_governance_action`
            // and never reach this content-level leaf. A future routing change
            // that mis-delivers one here must surface as a recoverable typed
            // error — NOT a panic. A panic inside a per-context actor handler
            // unwinds the task; the watchdog catches it but discards the payload
            // (it may interpolate key material) and burns respawn budget toward
            // poison (a self-DoS). Return a typed `GovernanceFailed` instead.
            Err(ContextError::GovernanceFailed(format!(
                "governance action {} is not a content-level leaf — it is routed by \
                 dispatch_governance_action / dispatch_context_governance_action",
                action.variant_name()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// dispatch_context_governance_action (orchestrator)
// ---------------------------------------------------------------------------

/// Dispatches context-level governance actions to their implementation
/// methods, returning typed [`GovernanceActionResult`] variants.
#[allow(clippy::too_many_lines)]
pub async fn dispatch_context_governance_action(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    action: &GovernanceAction,
    // The invitee's MLS `KeyPackage`, threaded from the propose/execute entry
    // for the `AddMember` action only (the invitation path carries it on the
    // command envelope). `None` for every other action and for the paths that
    // never carried a real add (issue #2029).
    key_package: Option<&[u8]>,
    meta: CommitMeta<'_>,
    // The migration's bootstrap, which `execute_governance_action` reserved
    // before its first record; `None` for every other action.
    bootstrap: Option<MigrationBootstrap>,
) -> Result<GovernanceActionResult, ContextError> {
    let CommitMeta {
        pid,
        actor_did,
        timestamp_secs,
    } = meta;
    match action {
        GovernanceAction::AddMember { did, role } => {
            let add_output = execute_add_member(
                cell,
                deps,
                context_id,
                did,
                role,
                key_package,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::MemberAdded {
                welcome_bytes: scp_protocol::context::membership::RedactedBytes(
                    add_output.welcome_bytes,
                ),
                commit_bytes: scp_protocol::context::membership::RedactedBytes(
                    add_output.commit_bytes,
                ),
            })
        }
        GovernanceAction::RemoveMember { did, .. } => {
            execute_remove_member(
                cell,
                deps,
                context_id,
                did,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::MemberRemoved)
        }
        GovernanceAction::ChangeRole { did, new_role } => {
            execute_change_role(
                cell,
                deps,
                context_id,
                did,
                new_role,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::RoleChanged)
        }
        GovernanceAction::RegisterOutlet { registration } => {
            execute_register_outlet(
                cell,
                deps,
                context_id,
                registration,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::OutletRegistered)
        }
        GovernanceAction::RemoveOutlet { outlet_id } => {
            execute_remove_outlet(
                cell,
                deps,
                context_id,
                outlet_id,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::OutletRemoved)
        }
        GovernanceAction::ModifyCeiling { new_ceiling } => {
            execute_modify_ceiling(
                cell,
                deps,
                context_id,
                new_ceiling,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::CeilingModified)
        }
        GovernanceAction::CloseContext { reason } => {
            execute_close_context(
                cell,
                deps,
                context_id,
                reason.as_deref(),
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ContextClosed)
        }
        GovernanceAction::TransferAdmin { new_admin } => {
            execute_transfer_admin(
                cell,
                deps,
                context_id,
                new_admin,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::AdminTransferred)
        }
        GovernanceAction::CreateChildContext { params } => {
            execute_create_child_context(
                cell,
                deps,
                context_id,
                params,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ChildContextCreated)
        }
        GovernanceAction::ModifyPruningPolicy { new_policy } => {
            execute_modify_pruning_policy(
                cell,
                deps,
                context_id,
                new_policy,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::PruningPolicyModified)
        }
        GovernanceAction::ProposeContextMigration {
            new_context_params,
            reason,
            grace_period_secs,
            auto_invite,
        } => {
            // `execute_propose_context_migration` returns a hand-boxed
            // `Pin<Box<dyn Future + Send>>` (rather than the usual
            // `async fn` opaque-type future) so that this caller's own
            // future remains provably `Send` — see the function-level
            // doc for ADR-049 Phase 2A finalization rationale.
            let result = execute_propose_context_migration(
                cell,
                deps,
                context_id,
                new_context_params,
                reason,
                *grace_period_secs,
                *auto_invite,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
                bootstrap.ok_or_else(|| {
                    ContextError::InvalidState(
                        "a context migration executes only under the bootstrap its executor \
                         reserved"
                            .to_owned(),
                    )
                })?,
            )
            .await?;
            Ok(GovernanceActionResult::MigrationProposed(result))
        }
        GovernanceAction::CancelContextMigration => {
            execute_cancel_context_migration(
                cell,
                deps,
                context_id,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await?;
            Ok(GovernanceActionResult::MigrationCancelled)
        }
        GovernanceAction::AddSigner { .. }
        | GovernanceAction::RemoveSigner { .. }
        | GovernanceAction::ModifyThreshold { .. }
        | GovernanceAction::EstablishOutletInterface { .. }
        | GovernanceAction::ResetMember { .. }
        | GovernanceAction::ResolveConflict { .. }
        | GovernanceAction::RotateContentKeys { .. }
        | GovernanceAction::ReconfigureGovernance { .. } => {
            dispatch_content_governance_action(
                cell,
                deps,
                context_id,
                action,
                key_package,
                CommitMeta {
                    pid,
                    actor_did,
                    timestamp_secs,
                },
            )
            .await
        }
        GovernanceAction::PromoteContext
        | GovernanceAction::ExtendTtl { .. }
        | GovernanceAction::SuspendCapability { .. }
        | GovernanceAction::SuspendAccess { .. }
        | GovernanceAction::RevokeAccess { .. }
        | GovernanceAction::RestoreAccess { .. }
        | GovernanceAction::SetEconomicPolicy { .. }
        | GovernanceAction::ApproveSpend { .. }
        | GovernanceAction::LockEconomicPolicy
        | GovernanceAction::ModifyHardRateLimit { .. }
        | GovernanceAction::ModifyCapabilityRequirements { .. }
        | GovernanceAction::ModifyPseudonymRotationPolicy { .. } => {
            // ADR-049 §10 (round-9): these variants are handled by the top-level
            // `dispatch_governance_action` and never reach this context-level
            // dispatcher. A future routing change that delivers one here must
            // surface as a recoverable typed error, never an actor-killing panic
            // (see the matching arm in `dispatch_content_governance_action`).
            Err(ContextError::GovernanceFailed(format!(
                "governance action {} is not a context-level leaf — it is handled by \
                 dispatch_governance_action",
                action.variant_name()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// dispatch_governance_action (orchestrator — top-level)
// ---------------------------------------------------------------------------

/// Dispatches an approved governance action to its implementation method.
///
/// Takes the [`ExecutedProposal`], not a bare proposal, so no action reaches
/// its executor unless its RFC 8785 bytes hashed to the proposal's id first.
#[allow(clippy::too_many_lines)]
async fn dispatch_governance_action(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    // The checked proposal and its committing member (quorum-crossing voter,
    // or proposer on auto-execute). Every per-action dispatch leaf
    // (RoleAssigned, CeilingModified, etc.) is stamped with the executor —
    // uniform with the `GovernanceActionExecuted` leaf and spec-correct per
    // ADR-031 §8 / §7.3.1 / ADR-051 §6.
    executed: &ExecutedProposal<'_>,
    // The invitee's MLS `KeyPackage` for an `AddMember` auto-execute — carried
    // on the actor command envelope by `Supervisor::invite_member` and threaded
    // to `execute_add_member`. `None` on every non-invite execute path.
    key_package: Option<&[u8]>,
    // The migration's bootstrap, which `execute_governance_action` reserved
    // before its first record; `None` for every other action.
    bootstrap: Option<MigrationBootstrap>,
) -> Result<GovernanceActionResult, ContextError> {
    let proposal = executed.proposal;
    let executor_did = executed.executor_did;
    let pid = proposal.proposal_id;
    let actor = executor_did.as_ref();
    // Committer-assigned leaf timestamp: the proposal's signed `created_at`.
    // The value is identical and tamper-evident for every member that
    // processes the signed proposal (convergent-by-construction), never local
    // `now()`. The leaf itself is currently committer-appended-only — the
    // receive-side append path is dormant, so cross-member leaf replication is
    // the forward step under ADR-051 (§7.3.1, §9.9.3).
    let ts = proposal.created_at;
    match &proposal.action {
        GovernanceAction::SuspendCapability { did, capabilities } => {
            execute_suspend_member(
                cell,
                deps,
                context_id,
                did,
                capabilities,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::MemberSuspended(
                SuspendMemberResult {
                    did: did.clone(),
                    capabilities: capabilities.clone(),
                },
            ))
        }
        GovernanceAction::SuspendAccess { did } => {
            // Suspend all capabilities for the member. ADR-049 §9 Class S:
            // `suspend_all` strips a member's ENTIRE capability set — a downward-
            // authorization transition, identical in shape to
            // `execute_suspend_member`'s `suspend_capabilities`. Route through
            // `commit_class_s_keep` so it persists fail-closed (keep-direction: on
            // persist failure the ban STAYS — re-granting the suspended member's
            // capabilities after the caller was told the ban applied is the unsafe
            // direction). The reject-before-mutate guards return `Err` from inside
            // the closure (no persist runs); the `suspend_all` + emit (Class-C)
            // ride the SAME fail-closed persist via `view.rest_mut()`.
            cell.commit_class_s_keep(deps, context_id, |mut view| {
                let state = view.rest_mut();
                require_active(&state.handle)?;

                if !state.role_state.ceiling().contains(&Capability::MemberBan) {
                    return Err(ContextError::PermissionDenied(
                        "member:ban (MemberBan) capability not in ceiling".to_owned(),
                    ));
                }
                if !state.membership.contains(did) {
                    return Err(ContextError::MemberNotFound(did.to_string()));
                }

                // The role state refuses a DID it does not hold as a member,
                // before any write (see `execute_suspend_member`).
                state
                    .role_state
                    .suspend_all(did.as_ref())
                    .map_err(|_| ContextError::MemberNotFound(did.to_string()))?;

                emit(
                    state,
                    ContextEvent::CapabilitiesSuspended {
                        did: did.clone(),
                        capabilities: vec![],
                    },
                    context_id,
                    deps,
                );
                Ok(())
            })
            .await?;
            let context_id_bytes = context_id_to_bytes(context_id);
            deps.event_log
                .append_context_event(
                    scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                    &context_id_bytes,
                    scp_event_log::EventType::MemberSuspendedAll,
                    actor,
                    ts,
                )
                .await?;
            *cell.class_c_view().checkpoint_events_since_mut() += 1;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::RevokeAccess { did, access } => {
            let r = execute_revoke(
                cell,
                deps,
                context_id,
                did,
                *access,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::AccessRevoked(RevokeResult {
                did: did.clone(),
                access: *access,
                rotated_author_count: r,
            }))
        }
        GovernanceAction::RestoreAccess { did, capabilities } => {
            execute_restore_access(
                cell,
                deps,
                context_id,
                did,
                capabilities,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::AccessRestored(
                RestoreAccessResult {
                    did: did.clone(),
                    capabilities: capabilities.clone(),
                },
            ))
        }
        GovernanceAction::PromoteContext => {
            execute_promote_context(
                cell,
                deps,
                context_id,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::ContextPromoted)
        }
        GovernanceAction::ExtendTtl { additional_secs } => {
            execute_extend_ttl(
                cell,
                deps,
                context_id,
                *additional_secs,
                &proposal.approvals,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::TtlExtended)
        }
        GovernanceAction::SetEconomicPolicy { policy } => {
            execute_set_economic_policy(
                cell,
                deps,
                context_id,
                policy,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::ApproveSpend {
            spender,
            amount,
            purpose,
        } => {
            execute_approve_spend(
                cell,
                deps,
                context_id,
                spender,
                *amount,
                purpose,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::LockEconomicPolicy => {
            execute_lock_economic_policy(
                cell,
                deps,
                context_id,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::ModifyHardRateLimit { new_config } => {
            execute_modify_hard_rate_limit(
                cell,
                deps,
                context_id,
                new_config,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::ModifyCapabilityRequirements { requirements } => {
            execute_modify_capability_requirements(
                cell,
                deps,
                context_id,
                requirements,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        GovernanceAction::ModifyPseudonymRotationPolicy { new_policy } => {
            execute_modify_pseudonym_rotation_policy(
                cell,
                deps,
                context_id,
                *new_policy,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
            )
            .await?;
            Ok(GovernanceActionResult::Executed)
        }
        // Remaining actions dispatched to context-level handler.
        GovernanceAction::AddMember { .. }
        | GovernanceAction::RemoveMember { .. }
        | GovernanceAction::ChangeRole { .. }
        | GovernanceAction::RegisterOutlet { .. }
        | GovernanceAction::RemoveOutlet { .. }
        | GovernanceAction::ModifyCeiling { .. }
        | GovernanceAction::CloseContext { .. }
        | GovernanceAction::TransferAdmin { .. }
        | GovernanceAction::CreateChildContext { .. }
        | GovernanceAction::ModifyPruningPolicy { .. }
        | GovernanceAction::AddSigner { .. }
        | GovernanceAction::RemoveSigner { .. }
        | GovernanceAction::ModifyThreshold { .. }
        | GovernanceAction::EstablishOutletInterface { .. }
        | GovernanceAction::ResetMember { .. }
        | GovernanceAction::ResolveConflict { .. }
        | GovernanceAction::RotateContentKeys { .. }
        | GovernanceAction::ReconfigureGovernance { .. }
        | GovernanceAction::ProposeContextMigration { .. }
        | GovernanceAction::CancelContextMigration => {
            dispatch_context_governance_action(
                cell,
                deps,
                context_id,
                &proposal.action,
                key_package,
                CommitMeta {
                    pid,
                    actor_did: actor,
                    timestamp_secs: ts,
                },
                bootstrap,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// ExecutedProposal
// ---------------------------------------------------------------------------

/// A proposal being executed, the member that commits it, and the encoded
/// `GovernanceActionExecuted` leaf payload that records it.
///
/// [`ExecutedProposal::new`] is the only constructor, and it builds the
/// payload `[target_did, action_type, proposal_id, action_bytes]` only after
/// the proposal's RFC 8785 action bytes hash to its `proposal_id` (spec 07
/// §7.3.1.1 step 1.6; ADR-031 acceptance criterion 7, as ADR-066 amends it).
/// `dispatch_governance_action` and `finalize_governance_action` take this
/// type, so no action runs and no leaf is appended unless the bytes checked.
pub struct ExecutedProposal<'a> {
    proposal: &'a GovernanceProposal,
    // The committing member — the DID whose approval crossed quorum (or, for
    // auto-execute, the proposer). Stamped as the `GovernanceActionExecuted`
    // leaf `actor_did` and the event's `executor_did` per ADR-031 §8
    // ("executor DID") / §7.3.1 ("committing member") / ADR-051 §6. This is
    // DISTINCT from `proposal.proposer_did`, which remains the consequence
    // SUBJECT in finalize (a different semantic — see the
    // consequence-evaluation block).
    executor_did: &'a DID,
    payload: scp_event_log::EventPayload,
}

impl<'a> ExecutedProposal<'a> {
    /// Checks `proposal`'s action bytes against its id and encodes the leaf
    /// payload. Read-only, so the execute entry calls it before the replay
    /// marker and the dispatch, and a refused proposal leaves no effect other
    /// than its removal from the approved set.
    ///
    /// # Errors
    ///
    /// - [`ContextError::ProposalIdMismatch`] when the action's bytes do not
    ///   hash to the proposal's id.
    /// - [`ContextError::GovernanceFailed`] when the action cannot be
    ///   serialized.
    /// - [`ContextError::EventLogFailed`] when the payload cannot be encoded.
    pub fn new(
        proposal: &'a GovernanceProposal,
        executor_did: &'a DID,
    ) -> Result<Self, ContextError> {
        let payload = proposal.executed_payload().map_err(|e| match e {
            scp_protocol::context::governance::GovernanceError::ProposalIdMismatch {
                id,
                recomputed,
            } => ContextError::ProposalIdMismatch { id, recomputed },
            other => ContextError::GovernanceFailed(other.to_string()),
        })?;
        let payload = scp_event_log::payload::encode_payload(&payload)
            .map_err(|e| ContextError::EventLogFailed(e.to_string()))?;
        Ok(Self {
            proposal,
            executor_did,
            payload,
        })
    }
}

// ---------------------------------------------------------------------------
// finalize_governance_action (post-dispatch)
// ---------------------------------------------------------------------------

/// Post-dispatch finalization for an executed governance action.
///
/// Handles MLS epoch coordination (ADR-031 §8), event emission
/// (PRD SCP-269/SCP-270), checkpoint cosignature triggering (ADR-031 §9),
/// and cleanup of approved proposals (ADR-031 §7).
#[allow(clippy::too_many_lines, clippy::option_if_let_else)]
async fn finalize_governance_action(
    state: &mut PerContextState,
    deps: &ActorDeps,
    context_id: &str,
    // The proposal, its committing member, and its checked leaf payload, built
    // by `ExecutedProposal::new` before dispatch.
    executed: ExecutedProposal<'_>,
) -> Result<(), ContextError> {
    let ExecutedProposal {
        proposal,
        executor_did,
        payload: executed_payload,
    } = executed;
    // For MLS-mutating actions (AddMember, RemoveMember, Revoke,
    // ResetMember), increment the epoch counter, place the old epoch into
    // the grace store (§23.11), record the coordination in the
    // EpochCoordinator (ADR-031 §8). Non-MLS actions leave the epoch
    // unchanged and report None.
    let resulting_epoch = if classify_action(&proposal.action) == MlsImpact::MembershipChange {
        let mls_op = generate_mls_operations(proposal)
            .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;

        let old_epoch = state.epoch().mls_epoch;
        let new_epoch = old_epoch.saturating_add(1);
        state.epoch_mut().mls_epoch = new_epoch;
        let _expired = state.epoch_mut().grace_store.add_epoch(old_epoch);

        if let Some(operation) = mls_op {
            let timestamp = deps.clock.now_secs();
            let _ = state.epoch_mut().coordinator.record_coordination(
                proposal.proposal_id,
                old_epoch,
                new_epoch,
                operation,
                timestamp,
            );
        }

        Some(state.epoch().mls_epoch)
    } else {
        None
    };

    // Construct the structured GovernanceEvent::GovernanceActionExecuted
    // and emit it to both the Merkle event log and the receive buffer
    // (ADR-031 §8, PRD SCP-269/SCP-270).
    let executed_event = GovernanceEvent::GovernanceActionExecuted {
        proposal_id: proposal.proposal_id,
        action: Box::new(proposal.action.clone()),
        executor_did: executor_did.clone(),
        resulting_epoch,
    };

    let context_id_bytes = context_id_to_bytes(context_id);
    deps.event_log
        .append_context_event_with_payload(
            scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
            &context_id_bytes,
            governance_event_label(&executed_event),
            executor_did.as_ref(),
            executed_payload,
            // Committer-assigned timestamp: the proposal's signed `created_at` —
            // identical and tamper-evident for every member that processes the
            // signed proposal (convergent-by-construction), never local `now()`.
            // The leaf is currently committer-appended-only; cross-member leaf
            // replication is the forward step under ADR-051 (§7.3.1, §9.9.3).
            proposal.created_at,
        )
        .await?;

    let action_summary = proposal.action.variant_name().to_owned();
    let target_did = proposal.action.target_did().cloned();
    state.checkpoint_events_since += 1;

    // 1. Push GovernanceActionExecuted to receive buffer.
    let gov_event = ContextEvent::GovernanceActionExecuted {
        proposal_id: proposal.proposal_id,
        action_summary,
        executor_did: executor_did.clone(),
        resulting_epoch,
        target_did,
    };
    emit(state, gov_event, context_id, deps);

    // 2. Trigger checkpoint cosignature collection for multi-admin
    //    contexts (ADR-031 §9).
    let (required_signers, minimum_count) = state
        .governance()
        .engine
        .checkpoint_cosignature_requirements(&state.governance_roster());
    if minimum_count > 0 {
        emit(
            state,
            ContextEvent::CheckpointCosignatureRequired {
                proposal_id: proposal.proposal_id,
                required_signers,
                minimum_count,
                at_epoch: state.epoch().mls_epoch,
            },
            context_id,
            deps,
        );
    }

    // 3. The removal of the consumed proposal from `approved_proposals` is
    //    owned by `discharge_and_order_governance_action`, which runs it on
    //    every path that keeps the replay marker — a finalize error above, or
    //    a post-effect dispatch error that skips this body, must not leave the
    //    entry behind.

    // Evaluate consequence rules after governance action (ADR-017,
    // #1531). Use split-borrow variant so both legacy and actor-shape
    // states feed the same enforcement pipeline.
    {
        let now = deps.clock.now_secs();
        let rules = state.governance().consequence_rules.clone();
        if !rules.is_empty() {
            // Proposer and target share one merged event set and one convergent
            // window anchor so both evaluations are convergent across members.
            let (buf_events, convergent_now) = event_log_entries_for_consequences_after_side_effect(
                &state.receive_buffer,
                context_id,
                now,
                &*deps.event_log,
            );
            let triggered_proposer = scp_protocol::trust::consequence::evaluate_consequence_rules(
                &rules,
                &buf_events,
                proposal.proposer_did.as_ref(),
                now,
                convergent_now,
            );
            let triggered_target = if let Some(target) = proposal.action.target_did()
                && target != &proposal.proposer_did
            {
                Some((
                    target.clone(),
                    scp_protocol::trust::consequence::evaluate_consequence_rules(
                        &rules,
                        &buf_events,
                        target.as_ref(),
                        now,
                        convergent_now,
                    ),
                ))
            } else {
                None
            };

            // ADR-049 §9 (RED-CS3): a consequence here may apply a downward-auth
            // mutation (a capability suspension or an `AssignRole` demotion), which
            // ARMS `downward_auth_sink` via the GROW method. On THIS path the
            // fail-closed persist is already owed by the caller —
            // `execute_governance_action` runs this whole
            // `finalize_governance_action` body inside the deferred
            // `ClassSCommitToken::discharge_with`, which performs a SINGLE
            // FAIL-CLOSED persist of the post-finalize state (keep-direction). So an
            // armed sink here is REDUNDANT — it is subsumed by the caller's
            // discharge (no second persist) below.
            let mut downward_auth_sink: Option<
                scp_runtime_core::context::actor::class_s::ClassSCommitToken,
            > = None;
            let mut split = ConsequenceStateSplit::from_state(state);
            let _ = enforce_triggered_consequences(
                &mut split,
                &EnforceConsequencesCtx {
                    context_id,
                    member_did: &proposal.proposer_did,
                    now,
                    triggered: &triggered_proposer,
                    rules: &rules,
                    clock: &*deps.clock,
                    event_log: &*deps.event_log,
                    event_tx: deps.event_tx.as_ref(),
                },
                &mut downward_auth_sink,
            )
            .await;
            if let Some((target, triggered)) = triggered_target {
                let mut split = ConsequenceStateSplit::from_state(state);
                let _ = enforce_triggered_consequences(
                    &mut split,
                    &EnforceConsequencesCtx {
                        context_id,
                        member_did: &target,
                        now,
                        triggered: &triggered,
                        rules: &rules,
                        clock: &*deps.clock,
                        event_log: &*deps.event_log,
                        event_tx: deps.event_tx.as_ref(),
                    },
                    &mut downward_auth_sink,
                )
                .await;
            }
            // Covered fail-closed by the caller's `discharge_with` commit (above):
            // subsume any armed obligation so EXACTLY ONE persist is owed.
            if let Some(token) = downward_auth_sink.take() {
                token.subsume(context_id);
            }
        }
    }

    // Update participation record after governance action (#1530).
    {
        let now = deps.clock.now_secs();
        // Participation-record path: only the merged event set is consumed.
        let (gov_events, _convergent_now) = event_log_entries_for_consequences_after_side_effect(
            &state.receive_buffer,
            context_id,
            now,
            &*deps.event_log,
        );
        let gov_merkle = deps
            .event_log
            .event_log_merkle_root(&context_id_bytes)
            .unwrap_or([0u8; 32]);
        if !gov_events.is_empty()
            && let Ok(record) = scp_protocol::trust::participation::compute_participation_record(
                &gov_events,
                proposal.proposer_did.as_ref(),
                context_id,
                gov_merkle,
                now,
                // attestation_count is a credential-layer, verifier-relative
                // fact (§7.3.2); proposer eligibility gates only on
                // participation_count and has no attestation-cache access, so it
                // passes an empty accessible-attestation set (count 0) by
                // design — NOT a stub.
                &[],
            )
            && record.participation_count > 0
        {
            state
                .governance_mut()
                .participation_cache
                .insert(proposal.proposer_did.to_string(), record);
        }
    }

    // 4. Persistence is no longer performed here. ADR-049 §9 (authorized
    // strengthening): the caller `execute_governance_action` now persists the
    // whole post-finalize state via the deferred `ClassSCommitToken`'s
    // FAIL-CLOSED `commit` (previously this was a best-effort persist), so the
    // `executed_proposals` replay marker and every other finalize mutation are
    // durable before the governance action is acknowledged. `state`, `deps`, and
    // `context_id` remain used above (MLS-epoch / event-log append / cache).

    Ok(())
}

// ---------------------------------------------------------------------------
// execute_governance_action (entry point — orchestrates dispatch + finalize)
// ---------------------------------------------------------------------------

/// Executes an approved governance action on a broadcast context.
///
/// # Errors
///
/// - [`ContextError::PermissionDenied`] if the proposal is not in
///   `Approved` status.
/// - [`ContextError::PermissionDenied`] if the proposal targets a
///   different context than the one provided.
/// - [`ContextError::ContextNotActive`] if the context is not `Active`.
// The migration reservation is moved into the dispatch; the nursery lint
// misreads that move as a guard held to the end of the function.
#[allow(clippy::significant_drop_tightening)]
#[instrument(skip_all, fields(context_id))]
pub async fn execute_governance_action(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    // Identifier of the proposal to execute. The authoritative proposal is
    // resolved from the context actor's OWN governance engine via
    // `engine.get_proposal(proposal_id)` — never from a caller-supplied
    // proposal/action/status. This is the trust boundary that closes the
    // direct-execute quorum bypass: the engine only sets
    // `ProposalStatus::Approved` after verifying every vote's Ed25519
    // signature at genuine quorum (see the governance engines in
    // `scp_protocol::context::governance`), and only the engine-retained
    // proposal is ever dispatched.
    proposal_id: &ProposalId,
    // The committing member whose DID is stamped on the per-action dispatch
    // leaves and the `GovernanceActionExecuted` leaf/event:
    // - `Some(voter)` on the quorum-approval path (the quorum-crossing voter)
    //   and the auto-execute / `SingleAdmin` path (the proposer), supplied by
    //   the internal callers that already hold that DID.
    // - `None` on the direct-execute FFI path, where there is no
    //   quorum-crossing voter: the executor is resolved from the *tracked*
    //   proposal's `proposer_did` (never a caller-supplied DID), preserving the
    //   convention and the cross-implementation leaf convergence established for the
    //   direct path. Spec: ADR-031 §8 "executor DID" / §7.3.1 "committing
    //   member" / ADR-051 §6.
    executor_did: Option<&DID>,
    // The invitee's MLS `KeyPackage` for an `AddMember` auto-execute, carried on
    // the actor command envelope by `Supervisor::invite_member` and threaded to
    // `execute_add_member`. `None` on the vote-approval and direct-execute
    // paths — those never carry a real KeyPackage (governed-context invite is
    // issue #2027).
    key_package: Option<&[u8]>,
    // The migration's bootstrap, reserved by the propose or vote path before
    // its first record (`MigrationBootstrap::if_executed`). `None` on the
    // direct-execute path and for every other action; a migration executed
    // without one reserves it here, before the replay marker.
    bootstrap: Option<MigrationBootstrap>,
) -> Result<GovernanceActionResult, ContextError> {
    // ADR-049 §9 Class-S cell seam: this entry holds the cell. The pre-dispatch
    // gate is READ-ONLY (commit-fault gate, authoritative-proposal resolution,
    // proposal status/context match, replay-marker presence) — read through the
    // cell's `Deref` (`&*cell`), no mutation. The `executed_proposals`
    // replay-marker WRITE below routes through the deferred-persist
    // `begin_class_s` combinator; the downstream dispatch chain takes the cell
    // directly.

    // PR #1606 C6 fail-close gate + atomically check replay AND mark as
    // executed before dispatch. Actor-owned state — single linear sequence.
    check_commit_fault(cell)?;

    // Resolve the authoritative proposal from the engine. Clone so the engine
    // borrow (taken via the cell's `Deref`) is dropped before the Class-S
    // replay-marker WRITE below. A missing proposal means the caller referenced
    // something the quorum-validated engine never retained — reject rather than
    // trust caller-supplied data.
    let proposal = cell
        .governance()
        .engine
        .get_proposal(proposal_id)
        .cloned()
        .ok_or_else(|| {
            ContextError::PermissionDenied(format!(
                "governance proposal not tracked: {}",
                hex::encode(proposal_id)
            ))
        })?;
    let proposal = &proposal;
    // The model table (ADR-031 §6 amendment), checked before the replay
    // marker and before any per-action handler runs.
    proposal
        .action
        .check_model(&cell.handle.params().governance)?;

    // Resolve the committing member. The direct-execute path (`None`) attributes
    // to the TRACKED proposal's proposer — never a caller-supplied DID — so the
    // `GovernanceActionExecuted` leaf actor_did is convergent across honest
    // members and with the quorum path's own attribution.
    let executor_did: &DID = executor_did.unwrap_or(&proposal.proposer_did);

    // The engine's own status — set to `Approved` only at genuine quorum.
    if !matches!(proposal.status, ProposalStatus::Approved) {
        return Err(ContextError::PermissionDenied(format!(
            "governance proposal is not approved (status: {:?})",
            proposal.status
        )));
    }

    if proposal.context_id != context_id {
        return Err(ContextError::PermissionDenied(format!(
            "governance proposal targets context '{}' but was submitted to '{}'",
            proposal.context_id, context_id
        )));
    }

    // "Already executed" is answered before any check that can write: the
    // refusals below invalidate the proposal, which must never happen to a
    // proposal that already ran. The marker itself is written further down,
    // in the same actor turn (actor-owned state, one linear sequence; the
    // commit-fault gate already ran above).
    if cell
        .governance()
        .class_s
        .executed_proposals
        .contains_key(&proposal.proposal_id)
    {
        return Err(ContextError::PermissionDenied(
            "governance proposal has already been executed".into(),
        ));
    }

    // A `Majority` proposal executes only at `floor(eligible / 2) + 1`
    // approvals (spec 07 §7.3.1.1), whichever path resolved it `Approved`: the
    // refusal reads only, so the proposal stays as the engine resolved it.
    check_majority_floor_of(cell, proposal)?;

    // The `GovernanceActionExecuted` leaf's payload, built before the replay
    // marker and the dispatch: a proposal whose action bytes do not hash to its
    // own id is refused here, so no effect lands for an action the leaf could
    // not record (spec 07 §7.3.1.1 "The action, once").
    let executed = match ExecutedProposal::new(proposal, executor_did) {
        Ok(executed) => executed,
        Err(refused) => {
            return Err(
                refuse_unexecutable_proposal(cell, deps, context_id, proposal, refused).await,
            );
        }
    };

    // The every-member re-check runs before the replay marker, and a proposal
    // that fails it is invalidated (ADR-031 §7), so it never executes on
    // approvals that no longer cover every member.
    if let Err(refused) = check_every_member_still_approves(cell, deps, proposal) {
        return Err(refuse_unexecutable_proposal(cell, deps, context_id, proposal, refused).await);
    }

    // ADR-049 Decision 9: the replay marker below is this call's first
    // record, so a migration's bootstrap is reserved before it and a busy
    // lock or claim leaves the proposal executable by a retry.
    let reserved = MigrationBootstrap::for_migration(bootstrap, deps, context_id, proposal)?;
    let now = deps.clock.now_secs();

    // Governance action costing: no PaidActionType::GovernanceAction
    // variant exists yet. Governance actions are free until the economy
    // spec adds a governance cost tier. Tracked by #1537.

    // ADR-049 §9 Class S: route the `executed_proposals` replay-marker
    // (retain TTL + insert) through the DEFERRED-persist combinator. The mark is
    // applied in memory now; its fail-closed persist is DEFERRED until the
    // dispatch + finalize either succeed (committed below) or abort (the marker
    // is un-marked, then the removal is itself committed fail-closed —
    // keep-direction: the replay window must be closed durably whichever way it
    // resolves). The top `state` borrow has ended (NLL) so the cell is free for
    // the combinator and the downstream dispatch chain.
    let ((), token) = cell.begin_class_s(context_id, |mut view| {
        let class_s = view.governance_class_s_mut();
        class_s
            .executed_proposals
            .retain(|_, ts| now.saturating_sub(*ts) < EXECUTED_PROPOSALS_TTL_SECS);
        class_s.executed_proposals.insert(proposal.proposal_id, now);
        Ok(())
    })?;

    // The replay-marker contract for a dispatch error. Every `execute_*` helper
    // applies its effect through a `ClassSCell` combinator or view, and the
    // cell advances `mutation_epoch` at each such hand-out, so the epoch read
    // here and re-read on `Err` tells the two failure classes apart without a
    // per-helper tag:
    //   - epoch unchanged ⇒ the helper applied nothing (a permission check, an
    //     MLS failure, a pre-commit encode error). Drop the marker, persist the
    //     removal fail-closed, and surface the error: the proposal is retryable.
    //   - epoch advanced ⇒ a mutation or a credited leaf landed before the error
    //     (the canonical case: a fail-closed `commit_class_s_keep` persisted a
    //     ban and the anchor-leaf append that follows it failed). Keep the
    //     marker, persist it fail-closed, and surface the error. The proposal
    //     is consumed, so `discharge_and_order_governance_action` also removes
    //     it from `approved_proposals` (the conflict-tracking set), fail-closed
    //     in the same persist: an entry that stays there makes every later
    //     conflicting proposal lose to a proposal that can never run. Finalize
    //     does NOT run on this path: `finalize_governance_action` appends the
    //     `GovernanceActionExecuted` leaf and emits the executed event, and
    //     each of those asserts a completed action, while the helper reported
    //     failure. The marker stays because dropping it would let the same
    //     proposal id run the helper again and re-apply a non-idempotent effect
    //     (`governance_ban_subscriber` and `rotate_all_author_keys` advance
    //     every author's epoch a second time), which diverges this member's log
    //     from every member that ran the helper once — a divergence §9.9.3 of
    //     the security-model spec reads as equivocation.
    // The marker's own `begin_class_s` above already advanced the epoch, so the
    // baseline is read after it.
    let epoch_before_dispatch = cell.mutation_epoch();
    let dispatched =
        dispatch_governance_action(cell, deps, context_id, &executed, key_package, reserved).await;
    let dispatch_outcome = match dispatched {
        Ok(r) => Ok(r),
        Err(e) if cell.mutation_epoch() == epoch_before_dispatch => {
            // Roll back the executed marker: the dispatch applied no effect, so
            // the proposal can be retried (e.g. after a transient crypto error).
            // The removal is itself a Class-S transition that must be durable
            // fail-closed (keep-direction: a crash must not resurrect the marker
            // and block the retry). It is staged through the deferred-persist
            // token's own ClassSMut flow — `discharge_with` runs the removal
            // closure (`ClassSMut::governance_class_s_mut().executed_proposals
            // .remove`) and then performs the SINGLE fail-closed persist the
            // token already owed, so the removed-marker state is what lands
            // durably (no `state_mut`, exactly one persist — the one the token
            // deferred).
            token
                .discharge_with(cell, deps, context_id, |mut view| {
                    view.governance_class_s_mut()
                        .executed_proposals
                        .remove(&proposal.proposal_id);
                    Ok(())
                })
                .await?;
            return Err(e);
        }
        Err(e) => {
            tracing::error!(
                context_id,
                proposal_id = %hex::encode(proposal.proposal_id),
                error = %e,
                "governance dispatch failed AFTER a mutation or a leaf landed \
                 (the cell's mutation epoch advanced); the executed-proposal \
                 replay marker is kept and persisted so the same id cannot re-run \
                 a non-idempotent action, and finalize is skipped so no \
                 GovernanceActionExecuted leaf asserts an action the helper \
                 reported as failed. The caller sees this error; the effect that \
                 landed is not undone."
            );
            Err(e)
        }
    };

    // STRENGTHENING (ADR-049 §9, authorized): `finalize_governance_action`'s
    // own persist was best-effort; the executed-marker durability now rides the
    // token's FAIL-CLOSED persist instead. On `Ok`, `finalize_governance_action`
    // is a Class-C body reached through the RAII `begin_discharge` guard's
    // ClassSMut view (`rest_mut()`), so it runs and is then persisted FAIL-CLOSED
    // by the SINGLE deferred persist the token owed — no whole-state `state_mut`.
    // On a finalize error the persist STILL runs (keep-direction — the executed
    // marker stays set and must persist) and the finalize error is surfaced
    // after. The guard replaces a synchronous `discharge_with` closure because
    // finalize appends to the async `EventLogPersistence`-backed Merkle log while
    // mutating the state, interleaved (ADR-049 Decision 7). On a post-effect
    // `Err`, the same guard persists the kept marker and the proposal's removal
    // from `approved_proposals`, and finalize does not run (see the
    // replay-marker contract above).
    discharge_and_order_governance_action(token, cell, deps, context_id, executed, dispatch_outcome)
        .await
}

/// Checks the `Majority` row of spec 07 §7.3.1.1 over the state `proposal`
/// executes against: `eligible` is every member holding `GovernanceVote` now,
/// so a voter that left or lost the capability counts for nothing.
///
/// The one computation of the floor: [`clear_approved_proposal`] reads it to
/// hold a proposal below the floor back before conflict tracking, and
/// [`execute_governance_action`] reads it again for a direct execute.
///
/// # Errors
///
/// [`ContextError::MajorityFloorNotMet`] naming the counts.
fn check_majority_floor_of(
    cell: &scp_runtime_core::context::actor::class_s::ClassSCell,
    proposal: &GovernanceProposal,
) -> Result<(), ContextError> {
    let eligible: Vec<DID> = cell
        .membership
        .member_dids()
        .filter(|did| {
            cell.role_state
                .member_has_capability(did.as_ref(), &Capability::GovernanceVote)
        })
        .cloned()
        .collect();
    proposal.action.check_majority_floor(
        &cell.handle.params().governance,
        &eligible,
        &proposal.approvals,
    )
}

/// Checks that an `ExtendTtl` or `PromoteContext` may execute now.
///
/// Either action executes only while every current member holds an approval
/// on it and the context admits it (spec 07 §7.3.1.1, the approvals table and
/// step 1.6). The members are read now, and may differ from the ones the
/// engine approved under. Every other action passes.
fn check_every_member_still_approves(
    cell: &scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    proposal: &GovernanceProposal,
) -> Result<(), ContextError> {
    if !proposal.action.requires_every_member() {
        return Ok(());
    }
    proposal.action.check_context_admits(cell.handle.params())?;
    let members = build_governance_context(cell, &*deps.clock).members;
    proposal
        .action
        .check_every_member_approved(&members, &proposal.approvals)
}

/// Refuses an approved proposal that can never execute and returns the error
/// the caller sees: one that [`ExecutedProposal::new`] rejected, or an
/// `ExtendTtl` or `PromoteContext` that fails the every-member re-check.
///
/// The engine marks the proposal `Invalidated` (ADR-031 §7), so no later
/// execute runs it, and it leaves `approved_proposals`, the conflict-tracking
/// set `detect_and_handle_conflicts` reads on each later approval, because an
/// entry that stays there makes every later conflicting proposal lose to one
/// that cannot run. Both changes commit fail-closed, keep-direction (a crash
/// must not resurrect the entry). No replay marker is written and nothing is
/// dispatched or recorded: the invalidation's `ProposalResolved` event is not
/// appended, because no Commit or leaf records a proposal that never executes
/// (spec 05 §5.10.1 step 6). A persist failure, or an engine that cannot
/// invalidate the proposal, is returned in place of the refusal, because the
/// caller must learn that the refusal is not durable.
async fn refuse_unexecutable_proposal(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    proposal: &GovernanceProposal,
    refused: ContextError,
) -> ContextError {
    tracing::warn!(
        context_id,
        proposal_id = %hex::encode(proposal.proposal_id),
        error = %refused,
        "approved governance proposal refused before dispatch; it is invalidated, \
         leaves the approved set, and is neither executed nor recorded"
    );
    let reason = refused.to_string();
    match cell
        .commit_class_s_keep(deps, context_id, |mut view| {
            let governance = view.rest_mut().governance_mut();
            governance
                .engine
                .invalidate_proposal(&proposal.proposal_id, reason)
                .map_err(|e| ContextError::GovernanceFailed(e.to_string()))?;
            governance.approved_proposals.remove(&proposal.proposal_id);
            Ok(())
        })
        .await
    {
        Ok(()) => refused,
        Err(persist) => persist,
    }
}

/// Runs the discharge tail of `execute_governance_action`.
///
/// Every path that reaches this helper keeps the replay marker, so the proposal
/// is consumed: the same id can never run the dispatch again. This helper
/// therefore removes the proposal from `approved_proposals` on EVERY path,
/// inside the RAII `begin_discharge` guard, so the single fail-closed persist
/// covers the kept marker and the removal together. `approved_proposals` is the
/// conflict-tracking set `detect_and_handle_conflicts` reads on each later
/// approval: an entry that outlives its marker makes every later conflicting
/// proposal lose to a proposal that cannot run, and the marker's own TTL
/// (`EXECUTED_PROPOSALS_TTL_SECS`) never reaches the entry. Removing the entry
/// records consumption, not completion — `finalize_governance_action` used to
/// own this removal, which meant a finalize error before its removal step, or
/// a post-effect dispatch error that skips finalize, left the entry behind.
///
/// On a dispatch `Ok`: finalize inside the guard, then the removal, then the
/// single fail-closed persist that runs REGARDLESS of the finalize result
/// (keep-direction), then the ordering of the two results — a finalize error
/// first, then a persist error.
///
/// On a post-effect dispatch `Err` (the cell's `mutation_epoch` advanced, so
/// the caller kept the replay marker): the removal, then the persist, then the
/// dispatch error is returned. Finalize does NOT run: it appends the
/// `GovernanceActionExecuted` leaf and emits the executed event, and each of
/// those records a completed action, while the helper reported that the action
/// did not complete. A persist error on this path is logged here because the
/// dispatch error is the one returned; `persist_snapshot_fail_closed` logs the
/// same failure at its own site.
async fn discharge_and_order_governance_action(
    token: scp_runtime_core::context::actor::class_s::ClassSCommitToken,
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    executed: ExecutedProposal<'_>,
    dispatch_outcome: Result<GovernanceActionResult, ContextError>,
) -> Result<GovernanceActionResult, ContextError> {
    let proposal = executed.proposal;
    let mut discharge = token.begin_discharge(cell);
    let finalize_result = match &dispatch_outcome {
        Ok(_) => {
            finalize_governance_action(discharge.view().rest_mut(), deps, context_id, executed)
                .await
        }
        Err(_) => Ok(()),
    };
    // The proposal is consumed on every path that reaches here (the replay
    // marker is kept), so it leaves the conflict-tracking set whichever way
    // the dispatch and finalize resolved.
    discharge
        .view()
        .rest_mut()
        .governance_mut()
        .approved_proposals
        .remove(&proposal.proposal_id);
    let persist_result = discharge.commit_fail_closed(deps, context_id).await;
    let result = match dispatch_outcome {
        Ok(result) => result,
        Err(dispatch_err) => {
            if let Err(persist_err) = persist_result {
                tracing::error!(
                    context_id,
                    proposal_id = %hex::encode(proposal.proposal_id),
                    error = %persist_err,
                    "the fail-closed persist of the kept executed-proposal replay \
                     marker and the consumed proposal's removal from \
                     approved_proposals failed after a post-effect dispatch \
                     error; the dispatch error is returned and this one is \
                     logged only"
                );
            }
            return Err(dispatch_err);
        }
    };
    finalize_result?;
    persist_result?;
    Ok(result)
}

// ---------------------------------------------------------------------------
// try_broadcast_commit / apply_broadcast_failure (transitive helpers, actor-shape)
// ---------------------------------------------------------------------------

/// Attempts to broadcast an MLS Commit. Returns `None` on success (or an empty
/// commit — the `cfg(test)` no-crypto pipeline); on a transport failure returns
/// `Some(BroadcastFailure)` describing the retry-queue bookkeeping the caller
/// must persist via [`apply_broadcast_failure`].
///
/// Per the phase-2.md ADR-011-amendment exclusion taxonomy (per-committer
/// broadcast-retry bookkeeping), the commit-broadcast lifecycle events
/// (`CommitBroadcasted` / `CommitBroadcastPending`) are NOT durably appended
/// to the canonical Merkle log: only the broadcasting member holds the notion,
/// so two honest members diverge at equal event count (§9.9.3). They are
/// surfaced as local `ContextEvent`s only (first-attempt success is not
/// surfaced); no durable consumer reads them.
///
/// # No state mutation (ADR-049 §9 / Decision 7)
///
/// This function performs ONLY the async transport send and builds the retry
/// payload; it touches NO `PerContextState` field. Applying that payload —
/// enqueue into `pending_commits`, set the `commit_fault` marker, emit the local
/// event — is deferred to the synchronous [`apply_broadcast_failure`] so the
/// CALLER picks the durability class (fail-closed at the safety-gated Class-S
/// sites, coalesced at the best-effort sites). This is the decoupling that
/// restores fail-closed durability of the `commit_fault` safety gate after the
/// transport became async and the broadcast could no longer live inside the
/// sync `commit_class_s_keep` closure.
pub async fn try_broadcast_commit(
    deps: &ActorDeps,
    context_id: &str,
    commit_bytes: Vec<u8>,
    operation: &CommitOperation,
) -> Option<BroadcastFailure> {
    if commit_bytes.is_empty() {
        return None;
    }
    let routing_id = scp_protocol::context::context_routing_id(context_id);
    // Read before the send: a retry's TTL counts from this instant, so no
    // retried copy outlives a copy this attempt may have stored (spec 09
    // §9.10.2 "Republish rule").
    let now = deps.clock.now_secs();
    let ttl = scp_protocol::envelope::outer::BlobTtl::commit();
    match publish_commit(deps.transport.as_ref(), routing_id, &commit_bytes, ttl).await {
        Ok(()) => None,
        Err(e) => {
            let error_str = e.to_string();
            let backoff = commit_retry_backoff(1);
            let pending = PendingCommit {
                commit_bytes,
                routing_id,
                operation: operation.clone(),
                first_attempt_at: now,
                retry_count: 1,
                last_error: Some(error_str.clone()),
                next_attempt_at: now.saturating_add(backoff),
            };
            Some(BroadcastFailure {
                pending,
                label: operation.label(),
                error: error_str,
            })
        }
    }
}

// Security-model spec §9.18.7 and §9.10.2 "Republish rule": the adder's minimum
// remaining KeyPackage lifetime covers the TTL a Commit requests (every retry
// requests at most what remains of it) plus the lifetime margin, so no relay
// copy of an add-Commit outlives the added KeyPackage under a receiver clock at
// most one hour ahead. `u64::from` is not const, so the widening is `as`.
const _: () = assert!(
    scp_mls::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS
        >= scp_protocol::envelope::outer::BlobTtl::commit().secs() as u64
            + scp_mls::KEY_PACKAGE_LIFETIME_MARGIN_SECS
);
const _: () = assert!(
    scp_mls::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS
        >= scp_relay_client::MAX_BLOB_TTL as u64 + scp_mls::KEY_PACKAGE_LIFETIME_MARGIN_SECS
);

/// Publishes the serialized MLS Commit `commit` to `routing_id` for `ttl`. The
/// transport frames it in the one relay-visible `OuterEnvelope` (ADR-002,
/// spec 23 §23.4.1), as it frames every application and management message.
/// The first broadcast ([`try_broadcast_commit`]) passes the fresh message TTL
/// and the retry of a queued Commit the TTL that remains of the first attempt
/// (spec 09 §9.10.2 "Republish rule"); both publish through here.
///
/// # Errors
///
/// The transport's error when the frame is refused or the send fails. The
/// callers treat it as a failed attempt, so the Commit stays queued and the
/// context fails closed once the retry budget runs out.
pub async fn publish_commit(
    transport: &dyn scp_runtime_core::context::builder::ContextTransportProvider,
    routing_id: [u8; 32],
    commit: &[u8],
    ttl: scp_protocol::envelope::outer::BlobTtl,
) -> Result<(), ContextError> {
    transport.send_message(&routing_id, commit, ttl).await
}

/// Applies the retry-queue bookkeeping from a failed [`try_broadcast_commit`] to
/// the three disjoint Class-C fields it touches (`pending_commits`,
/// `commit_fault`, `receive_buffer`) and emits the surfaced local event.
///
/// SYNCHRONOUS by design: a caller runs it INSIDE a `commit_class_s_keep`
/// closure (via `view.rest_mut()`) to persist the fields FAIL-CLOSED at the
/// safety-gated sites, or against a coalesced `class_c_view()` / `ClassCMut` at
/// the best-effort sites. The durability class is the CALLER's choice; this
/// helper only mutates the borrowed fields.
///
/// # Field-granular borrows (ADR-049 §9)
///
/// Takes a [`CommitBroadcastBorrows`] — the THREE disjoint Class-C `&mut` fields
/// rather than a whole `&mut PerContextState`.
///
/// Preserves the exact `MAX_PENDING_COMMITS` cap semantics: the length check
/// runs HERE, holding the live `&mut pending_commits`, so a full queue converts
/// the enqueue into a fail-close [`CommitFaultMarker`] instead — identical to the
/// pre-async single-function behavior (§9.9.3).
pub fn apply_broadcast_failure(
    borrows: CommitBroadcastBorrows<'_>,
    deps: &ActorDeps,
    context_id: &str,
    failure: BroadcastFailure,
) {
    let CommitBroadcastBorrows {
        pending_commits,
        commit_fault,
        receive_buffer,
    } = borrows;
    let BroadcastFailure {
        pending,
        label,
        error,
    } = failure;

    // N2: Cap the pending commits queue.
    if pending_commits.len() >= MAX_PENDING_COMMITS {
        *commit_fault = Some(CommitFaultMarker {
            operation: pending.operation.clone(),
            reason: format!("pending commit queue full ({MAX_PENDING_COMMITS} entries)"),
            retry_count: 1,
            failed_at: pending.first_attempt_at,
        });
        deps.emit_event_into(
            receive_buffer,
            ContextEvent::CommitBroadcastFailed {
                operation: label,
                reason: format!("queue full ({MAX_PENDING_COMMITS}): {error}"),
                attempts: 1,
            },
            context_id,
        );
        return;
    }
    pending_commits.push_back(pending);
    let label_for_event = label.clone();
    deps.emit_event_into(
        receive_buffer,
        ContextEvent::CommitBroadcastPending {
            operation: label_for_event,
            error: error.clone(),
            attempt: 1,
        },
        context_id,
    );
    tracing::warn!(
        context_id = %context_id,
        operation = %label,
        error = %error,
        "MLS commit broadcast failed; enqueued for persistent retry (PR #1606 C6)"
    );
}

/// Applies a failed MLS-Commit broadcast's retry-queue bookkeeping FAIL-CLOSED,
/// inside a second [`commit_class_s_keep`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_keep)
/// so it survives a crash before the actor's ≤50 ms coalesced persist tick.
///
/// The single call the safety-gated commit-broadcast sites —
/// [`execute_remove_member`], [`execute_rotate_content_keys`] (this module),
/// `recovery_advance_epoch`
/// (§9.12 post-compromise recovery), and
/// `leave_context` —
/// make after [`try_broadcast_commit`] returns `Some(BroadcastFailure)`.
///
/// # Why the second fail-closed persist (ADR-049 §9 / §9.9.3)
///
/// The transport became async under ADR-049 Decision 7, so the broadcast can no
/// longer be awaited inside the primary `commit_class_s_keep` closure that
/// fail-closed-persisted the underlying mutation; it now runs AFTER it. Its
/// failure bookkeeping, however — the `commit_fault` safety-gate marker
/// ([`check_commit_fault`] blocks send/lifecycle/governance) and the
/// `pending_commits` entry that is the ONLY re-delivery of the epoch-advancing
/// Commit — is synchronous ([`apply_broadcast_failure`]) and DOES ride a second
/// `commit_class_s_keep`. If instead it were only coalesced (a plain `ClassCMut`
/// write), a crash between the broadcast failure and the next persist tick would
/// drop BOTH: the context respawns "healthy" while remaining members are stuck on
/// a stale MLS epoch with no retry queued — silent, permanent group desync. The
/// success path persists nothing (there is no `BroadcastFailure` to apply).
///
/// `pub` (not `pub(crate)`) is the private-module convention here —
/// `clippy::redundant_pub_crate` forbids `pub(crate)` in this non-`pub` module;
/// the helper is not FFI-exported (reconciled via the cross-layer PR-body marker,
/// like the sibling async transport helpers).
pub async fn keep_broadcast_failure(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    failure: BroadcastFailure,
) -> Result<(), ContextError> {
    cell.commit_class_s_keep(deps, context_id, |mut view| {
        apply_broadcast_failure(view.commit_broadcast_borrows(), deps, context_id, failure);
        Ok(())
    })
    .await
}

/// Translates governance timeout events into [`ContextEvent`]s for the
/// receive buffer.
///
/// Pure transform over the timeout-processing outputs: it reads only the
/// resolved [`GovernanceEvent`] slice, the MLS epoch, the detected
/// deadlock conditions, and the current recovery flag, and produces the
/// [`ContextEvent`]s to emit. No actor state or supervisor handle is
/// touched, so it is shared verbatim by the actor-shape timeout path.
pub fn translate_timeout_events(
    result_events: &[GovernanceEvent],
    mls_epoch: u64,
    conditions: &[scp_runtime_types::context::governance::timeout::DeadlockCondition],
    recovery_in_progress: bool,
) -> Vec<ContextEvent> {
    let mut ctx_events = Vec::new();
    for event in result_events {
        let ctx_event = match event {
            GovernanceEvent::ProposalResolved {
                proposal_id,
                status,
            } => ContextEvent::ProposalTimedOut {
                proposal_id: *proposal_id,
                resolution_summary: format!("ProposalResolved({status:?})"),
                resulting_epoch: Some(mls_epoch),
            },
            GovernanceEvent::VoteWithdrawn {
                proposal_id,
                voter_did,
            } => ContextEvent::VoteWithdrawn {
                proposal_id: *proposal_id,
                voter_did: voter_did.clone(),
            },
            GovernanceEvent::GovernanceActionExecuted {
                proposal_id,
                action,
                executor_did,
                resulting_epoch,
            } => ContextEvent::GovernanceActionExecuted {
                proposal_id: *proposal_id,
                action_summary: action.variant_name().to_owned(),
                executor_did: executor_did.clone(),
                resulting_epoch: *resulting_epoch,
                target_did: action.target_did().cloned(),
            },
            // These variants are not expected from timeout processing;
            // listed explicitly so the compiler warns on new variants.
            GovernanceEvent::ProposalCreated { .. }
            | GovernanceEvent::VoteCast { .. }
            | GovernanceEvent::DeadlockRecovery { .. }
            | GovernanceEvent::ConflictDetected { .. }
            | GovernanceEvent::ConflictResolved { .. } => continue,
        };
        ctx_events.push(ctx_event);
    }

    if !conditions.is_empty() && !recovery_in_progress {
        for condition in conditions {
            let summary = match condition {
                scp_runtime_types::context::governance::timeout::DeadlockCondition::ThresholdInsufficient {
                    ..
                } => "ThresholdInsufficient",
                scp_runtime_types::context::governance::timeout::DeadlockCondition::MajorityUnresponsive {
                    ..
                } => "MajorityUnresponsive",
                scp_runtime_types::context::governance::timeout::DeadlockCondition::UnanimityOffline {
                    ..
                } => "UnanimityOffline",
            };
            ctx_events.push(ContextEvent::DeadlockDetected {
                condition_summary: summary.to_owned(),
                resulting_epoch: Some(mls_epoch),
            });
        }
    }

    ctx_events
}

#[cfg(test)]
mod class_s_tests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    // Test-only capturing persistence: the `Mutex<Option<ContextSnapshot>>` is
    // never held across `.await` (the write is a synchronous store inside the
    // trait method), so a plain `std::sync::Mutex` is the right outlet. The
    // runtime's actor path bans it (ADR-049); test fixtures are exempt, mirroring
    // the sibling `CapturingPersistence` in `lifecycle_helpers.rs`.
    clippy::disallowed_types
)]
mod commit_broadcast_retry_tests {
    //! ADR-049 Decision 7, PR-3: pins the retry-queue bookkeeping split out of
    //! the (now async) MLS-Commit broadcast.
    //!
    //! [`try_broadcast_commit`] performs ONLY the async transport send and, on
    //! failure, builds a [`BroadcastFailure`] payload (it touches no state); the
    //! synchronous [`apply_broadcast_failure`] applies that payload to the three
    //! disjoint Class-C fields, preserving the `MAX_PENDING_COMMITS` cap →
    //! `commit_fault` fail-close conversion; [`keep_broadcast_failure`] rides a
    //! second `commit_class_s_keep` so the safety-gated call sites persist the
    //! marker + retry entry FAIL-CLOSED (§9 / §9.9.3).
    //!
    //! NOTE (coverage boundary): the full call sites
    //! ([`execute_remove_member`], [`execute_rotate_content_keys`],
    //! [`recovery_advance_epoch`], [`leave_context`]) cannot be driven end-to-end
    //! here — under the `cfg(test)` no-crypto pipeline the MLS Commit serializes
    //! to EMPTY bytes, so `try_broadcast_commit` short-circuits to `None` and
    //! never reaches the fail-closed enqueue. These tests therefore exercise the
    //! extracted helpers directly with a manufactured `BroadcastFailure` (the
    //! payload a real failed broadcast produces) plus a real failing transport,
    //! and drive `keep_broadcast_failure` against a real `ClassSCell` +
    //! failing/succeeding persistence to pin the fail-closed durability.
    //!
    //! This is an ACCEPTED boundary, stated honestly: the surrounding
    //! governance/remove/rotate/leave suites run under the SAME `cfg(test)`
    //! no-crypto pipeline, so their Commits also serialize to empty bytes and
    //! `try_broadcast_commit` short-circuits to `None` — they exercise only the
    //! happy-path invocation of the broadcast helper, NOT the
    //! failure→`keep_broadcast_failure` routing. Consequently the fail-closed
    //! HELPER semantics (enqueue, cap→`commit_fault`, fail-closed persist) are
    //! FULLY pinned by these unit tests, but each safety-gated SITE's CHOICE of
    //! `keep_broadcast_failure` over the coalesced
    //! `apply_broadcast_failure(class_c_view())` on the failure path is guarded
    //! by CODE REVIEW — not structurally by a test — because the no-crypto
    //! pipeline cannot manufacture the non-empty Commit those sites would need to
    //! reach the failure branch.

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use scp_did::DID;
    use scp_protocol::context::builder::ContextCreationError;
    use scp_protocol::context::membership::{ContextEvent, ReceiveBuffer};
    use scp_protocol::context::{ContextError, ContextParams};

    use super::{apply_broadcast_failure, keep_broadcast_failure, try_broadcast_commit};
    use scp_runtime_core::context::actor::class_s::ClassSCell;
    use scp_runtime_core::context::actor::class_s::CommitBroadcastBorrows;
    use scp_runtime_core::context::actor::deps::ActorDeps;
    use scp_runtime_core::context::actor::state::PerContextState;
    use scp_runtime_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
    use scp_runtime_core::context::persistence::ContextPersistence;
    use scp_runtime_core::context::state::{
        CommitFaultMarker, CommitOperation, MAX_PENDING_COMMITS, PendingCommit,
    };

    const ADMIN: &str = "did:dht:z6MkAdminBroadcastRetry";
    const TARGET: &str = "did:dht:z6MkTargetBroadcastRetry";
    const CTX_BYTE: u8 = 0x7d;

    /// 64-hex context id matching `[CTX_BYTE; 32]` (the form the code under test
    /// hashes for the routing id and keys the persisted snapshot under).
    fn ctx_hex() -> String {
        hex::encode([CTX_BYTE; 32])
    }

    /// A transport that records every `send_message` call and either fails or
    /// succeeds it, deterministically. `fail == true` mirrors an unreachable
    /// relay (the case that produces a `BroadcastFailure`).
    struct RecordingTransport {
        sends: Arc<AtomicUsize>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl ContextTransportProvider for RecordingTransport {
        fn is_connected(&self) -> bool {
            !self.fail
        }
        async fn publish_context(
            &self,
            _: &[u8; 32],
            _: &ContextParams,
        ) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn delete_published(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn send_message(
            &self,
            _: &[u8; 32],
            _: &[u8],
            _ttl: scp_protocol::envelope::outer::BlobTtl,
        ) -> Result<(), ContextError> {
            self.sends.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(ContextError::TransportFailed("induced send failure".into()))
            } else {
                Ok(())
            }
        }
    }

    /// Minimal event-log provider whose reads are empty (mirrors the sibling
    /// `TestEventLog` fixtures).
    struct TestEventLog;
    #[async_trait::async_trait]
    impl ContextEventLogProvider for TestEventLog {
        fn event_log_entries(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError>
        {
            Ok(None)
        }

        async fn init_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn append_event(
            &self,
            _: &[u8; 32],
            _event_type: scp_event_log::EventType,
            _actor_did: &str,
            _payload: scp_event_log::EventPayload,
            _timestamp_secs: u64,
        ) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn destroy_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
    }

    /// Persistence whose every `persist_context` SUCCEEDS, counting calls and
    /// capturing the LAST persisted snapshot — lets the fail-closed keep test
    /// assert the marker was actually persisted before `keep_broadcast_failure`
    /// returned `Ok`, and that the retry entry is IN the persisted snapshot (not
    /// merely that a persist happened).
    struct CountingOkPersistence {
        persists: Arc<AtomicUsize>,
        last_snapshot: Arc<Mutex<Option<scp_runtime_core::context::state::ContextSnapshot>>>,
    }
    #[async_trait::async_trait]
    impl ContextPersistence for CountingOkPersistence {
        async fn persist_context(
            &self,
            _: &str,
            snapshot: &scp_runtime_core::context::state::ContextSnapshot,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.persists.fetch_add(1, Ordering::SeqCst);
            *self.last_snapshot.lock().unwrap() = Some(snapshot.clone());
            Ok(())
        }
        async fn load_context(
            &self,
            _: &str,
        ) -> Result<
            Option<scp_runtime_core::context::state::ContextSnapshot>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(None)
        }
        async fn delete_context(
            &self,
            _: &str,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn list_persisted_contexts(
            &self,
        ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Vec::new())
        }
    }

    /// Persistence whose every `persist_context` FAILS — the fail-closed path.
    struct FailPersistence;
    #[async_trait::async_trait]
    impl ContextPersistence for FailPersistence {
        async fn persist_context(
            &self,
            _: &str,
            _: &scp_runtime_core::context::state::ContextSnapshot,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Err("induced persist failure".into())
        }
        async fn load_context(
            &self,
            _: &str,
        ) -> Result<
            Option<scp_runtime_core::context::state::ContextSnapshot>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(None)
        }
        async fn delete_context(
            &self,
            _: &str,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn list_persisted_contexts(
            &self,
        ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Vec::new())
        }
    }

    /// Assemble an `ActorDeps` wired with the supplied transport and persistence
    /// (and the minimal in-memory event log + MLS storage), mirroring the
    /// `class_s`/`governance` fail-closed test fixtures.
    async fn build_deps(
        transport: Box<dyn ContextTransportProvider>,
        persistence: Box<dyn ContextPersistence>,
    ) -> ActorDeps {
        build_deps_with(
            transport,
            persistence,
            Arc::new(scp_clock::TestClock::new(1_700_000_000)),
            Arc::new(|_, _| None),
        )
        .await
    }

    /// [`build_deps`] with a caller-held `TestClock` (so a test can advance
    /// the clock `deps.clock` reads) and a caller-supplied key resolver.
    async fn build_deps_with(
        transport: Box<dyn ContextTransportProvider>,
        persistence: Box<dyn ContextPersistence>,
        clock: Arc<scp_clock::TestClock>,
        key_resolver: scp_protocol::context::governance::KeyResolver,
    ) -> ActorDeps {
        use scp_platform::in_memory::InMemoryStorage;
        use scp_runtime_core::context::supervisor::supervisor::Supervisor;

        let crypto = Arc::new(
            scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                ADMIN.to_owned(),
                Arc::new(scp_clock::SystemClock),
            ),
        );
        let event_log: Box<dyn ContextEventLogProvider> = Box::new(TestEventLog);
        let mls_storage: Arc<
            dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
        > = Arc::new(
            scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                Arc::new(InMemoryStorage::new()),
            ),
        );
        let clock: Arc<dyn scp_clock::Clock> = clock;
        let supervisor = Supervisor::with_providers(
            crypto,
            transport,
            event_log,
            key_resolver,
            Some(persistence),
            None,
            None,
            Some(clock),
            mls_storage,
            crate::test_support::test_domain_handlers(),
        );
        scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
        supervisor
            .build_actor_deps_loaded(&DID(ADMIN.to_owned()))
            .await
            .expect("build_actor_deps")
    }

    /// `execute_approve_spend` appends one durable `SpendApproved` leaf, so
    /// `checkpoint_events_since` must advance by one.
    ///
    /// `create_checkpoint_if_due_view` (`queries_helpers.rs`) gates BOTH §9.9.3
    /// triggers on this counter — `events_since >= 50` and `events_since > 0 &&
    /// elapsed >= 600` — so a context whose only governance traffic is
    /// `ApproveSpend` would never mint a consistency checkpoint at all while its
    /// log kept growing.
    #[tokio::test]
    async fn approve_spend_credits_its_durable_leaf() {
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: false,
            }),
            Box::new(CountingOkPersistence {
                persists: Arc::new(AtomicUsize::new(0)),
                last_snapshot: Arc::new(Mutex::new(None)),
            }),
        )
        .await;
        let mut state = fresh_state();
        state
            .handle
            .transition_to(&scp_protocol::context::ContextState::Active)
            .expect("activate");
        state
            .membership
            .add_member(DID(TARGET.to_owned()), "member".to_owned(), vec![]);
        let mut cell = ClassSCell::new_for_test(state);
        *cell.class_c_view().checkpoint_events_since_mut() = 0;

        super::execute_approve_spend(
            &mut cell,
            &deps,
            &ctx_hex(),
            &DID(TARGET.to_owned()),
            scp_protocol::economy::types::Amount::new(500),
            "test-purpose",
            scp_runtime_core::context::shared::governance::CommitMeta {
                pid: [0x4e; 32],
                actor_did: ADMIN,
                timestamp_secs: 1_700_000_000,
            },
        )
        .await
        .expect("approve spend succeeds");

        assert_eq!(
            cell.checkpoint_events_since, 1,
            "checkpoint_events_since must equal the durable-leaf count: the \
             SpendApproved leaf. Crediting zero freezes both §9.9.3 checkpoint \
             triggers, which read this counter"
        );
    }

    /// `execute_reconfigure_governance` appends TWO durable leaves —
    /// `GovernanceReconfigured` and its `GovernanceDeadlockRecovery` companion
    /// — so `checkpoint_events_since` must advance by TWO. Crediting one drifts
    /// the §9.9.3 checkpoint position by a leaf per deadlock recovery.
    #[tokio::test]
    async fn reconfigure_governance_credits_both_durable_leaves() {
        use scp_protocol::context::governance::{DeadlockJustification, GovernanceReconfigAction};

        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: false,
            }),
            Box::new(CountingOkPersistence {
                persists: Arc::new(AtomicUsize::new(0)),
                last_snapshot: Arc::new(Mutex::new(None)),
            }),
        )
        .await;
        let mut state = fresh_state();
        state
            .handle
            .transition_to(&scp_protocol::context::ContextState::Active)
            .expect("activate");
        state.role_state = scp_protocol::context::roles::ContextRoleState::from_genesis(
            ctx_hex(),
            ADMIN,
            &scp_protocol::context::ContextParams {
                ceiling: vec![scp_protocol::context::roles::Capability::GovernanceVote],
                governance: scp_protocol::context::params::GovernanceModel::Threshold {
                    threshold: 2,
                    signers: vec![
                        DID(ADMIN.to_owned()),
                        DID(TARGET.to_owned()),
                        DID("did:dht:z6MkThirdSigner".to_owned()),
                    ],
                },
                ..scp_protocol::context::ContextParams::default()
            },
            &scp_clock::SystemClock,
        )
        .expect("genesis role state");
        state.governance_mut().class_s.threshold_value = 2;
        let mut cell = ClassSCell::new_for_test(state);
        *cell.class_c_view().checkpoint_events_since_mut() = 0;

        super::execute_reconfigure_governance(
            &mut cell,
            &deps,
            &ctx_hex(),
            &[GovernanceReconfigAction::RemoveInactiveSigner {
                did: DID(TARGET.to_owned()),
            }],
            &DeadlockJustification {
                unavailable_dids: vec![DID(TARGET.to_owned())],
                missed_windows: vec![(DID(TARGET.to_owned()), 3)],
                detected_at: 1_700_000_000,
            },
            scp_runtime_core::context::shared::governance::CommitMeta {
                pid: [0x4d; 32],
                actor_did: ADMIN,
                timestamp_secs: 1_700_000_000,
            },
        )
        .await
        .expect("reconfigure succeeds");

        assert_eq!(
            cell.checkpoint_events_since, 2,
            "checkpoint_events_since must equal the durable-leaf count: \
             GovernanceReconfigured AND its GovernanceDeadlockRecovery companion"
        );
    }

    /// A fresh encrypted test state with an empty pending-commit queue.
    fn fresh_state() -> PerContextState {
        PerContextState::new_for_test_encrypted(
            [CTX_BYTE; 32],
            1_700_000_000,
            DID(ADMIN.to_owned()),
        )
    }

    fn remove_op() -> CommitOperation {
        CommitOperation::RemoveMember {
            target_did: DID(TARGET.to_owned()),
        }
    }

    /// Produce a real `BroadcastFailure` by driving `try_broadcast_commit`
    /// against a failing transport — the exact payload a failed broadcast hands
    /// the caller to apply.
    async fn make_failure(
        deps: &ActorDeps,
        op: &CommitOperation,
    ) -> scp_runtime_core::context::shared::governance::BroadcastFailure {
        try_broadcast_commit(deps, &ctx_hex(), b"commit-bytes".to_vec(), op)
            .await
            .expect("failing transport yields Some(BroadcastFailure)")
    }

    // -- Test 1: normal enqueue -------------------------------------------

    /// At normal capacity `apply_broadcast_failure` pushes exactly one retry
    /// entry, leaves `commit_fault` clear, and surfaces the local
    /// `CommitBroadcastPending` event.
    #[tokio::test]
    async fn apply_broadcast_failure_enqueues_at_normal_capacity() {
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;
        let op = remove_op();
        let failure = make_failure(&deps, &op).await;

        let mut pending: VecDeque<PendingCommit> = VecDeque::new();
        let mut commit_fault: Option<CommitFaultMarker> = None;
        let mut receive_buffer = ReceiveBuffer::new();

        apply_broadcast_failure(
            CommitBroadcastBorrows {
                pending_commits: &mut pending,
                commit_fault: &mut commit_fault,
                receive_buffer: &mut receive_buffer,
            },
            &deps,
            &ctx_hex(),
            failure,
        );

        assert_eq!(pending.len(), 1, "exactly one retry entry enqueued");
        assert_eq!(
            pending[0].operation, op,
            "the enqueued entry carries the source operation"
        );
        assert_eq!(pending[0].retry_count, 1, "first failure ⇒ retry_count 1");
        assert!(
            commit_fault.is_none(),
            "commit_fault stays clear below the queue cap"
        );
        assert!(
            receive_buffer
                .drain()
                .iter()
                .any(|e| matches!(e, ContextEvent::CommitBroadcastPending { .. })),
            "a local CommitBroadcastPending event is surfaced"
        );
    }

    // -- Test 2: queue-full → commit_fault --------------------------------

    /// A full queue converts the enqueue into a fail-close `CommitFaultMarker`
    /// (queue-full reason) WITHOUT growing the queue — pins the cap logic that
    /// moved into `apply_broadcast_failure`.
    #[tokio::test]
    async fn apply_broadcast_failure_full_queue_sets_commit_fault() {
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;
        let failure = make_failure(&deps, &remove_op()).await;

        // Pre-fill the queue to exactly the cap. The fillers carry a DIFFERENT
        // operation variant (`RotateContentKeys`) than the injected failure
        // (`RemoveMember`), so the `commit_fault` marker's `operation` assertion
        // below actually proves provenance — that the marker carries the DROPPED
        // operation, not a filler.
        let filler = PendingCommit {
            commit_bytes: vec![0x01, 0x02, 0x03],
            routing_id: [0u8; 32],
            operation: CommitOperation::RotateContentKeys { reason: None },
            first_attempt_at: 1_700_000_000,
            retry_count: 1,
            last_error: None,
            next_attempt_at: 1_700_000_001,
        };
        let mut pending: VecDeque<PendingCommit> = VecDeque::new();
        for _ in 0..MAX_PENDING_COMMITS {
            pending.push_back(filler.clone());
        }
        assert_eq!(
            pending.len(),
            MAX_PENDING_COMMITS,
            "queue seeded at the cap"
        );

        let mut commit_fault: Option<CommitFaultMarker> = None;
        let mut receive_buffer = ReceiveBuffer::new();

        apply_broadcast_failure(
            CommitBroadcastBorrows {
                pending_commits: &mut pending,
                commit_fault: &mut commit_fault,
                receive_buffer: &mut receive_buffer,
            },
            &deps,
            &ctx_hex(),
            failure,
        );

        assert_eq!(
            pending.len(),
            MAX_PENDING_COMMITS,
            "a full queue must NOT grow past the cap"
        );
        let marker = commit_fault.expect("a full queue converts the enqueue to a commit_fault");
        assert!(
            marker.reason.contains("queue full"),
            "the fault records the queue-full reason; got {:?}",
            marker.reason
        );
        assert_eq!(
            marker.operation,
            remove_op(),
            "the fault carries the DROPPED operation (RemoveMember), not a filler \
             (RotateContentKeys) — proving marker provenance"
        );
        assert!(
            receive_buffer
                .drain()
                .iter()
                .any(|e| matches!(e, ContextEvent::CommitBroadcastFailed { .. })),
            "a local CommitBroadcastFailed event is surfaced on queue-full"
        );
    }

    // -- Test 3: try_broadcast_commit outcomes ----------------------------

    /// A transport-send error yields `Some(BroadcastFailure)` whose label
    /// matches the operation, after exactly one send attempt.
    #[tokio::test]
    async fn try_broadcast_commit_returns_failure_on_transport_error() {
        let sends = Arc::new(AtomicUsize::new(0));
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::clone(&sends),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;
        let op = CommitOperation::RotateContentKeys { reason: None };

        let failure = try_broadcast_commit(&deps, &ctx_hex(), b"bytes".to_vec(), &op)
            .await
            .expect("transport error yields Some(BroadcastFailure)");

        assert_eq!(
            failure.label,
            op.label(),
            "the surfaced label matches operation.label()"
        );
        assert_eq!(
            failure.pending.operation, op,
            "the retry payload carries the source operation"
        );
        assert_eq!(
            sends.load(Ordering::SeqCst),
            1,
            "exactly one send attempted"
        );
    }

    /// A successful send yields `None` after exactly one send attempt.
    #[tokio::test]
    async fn try_broadcast_commit_returns_none_on_success() {
        let sends = Arc::new(AtomicUsize::new(0));
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::clone(&sends),
                fail: false,
            }),
            Box::new(FailPersistence),
        )
        .await;

        let out = try_broadcast_commit(
            &deps,
            &ctx_hex(),
            b"bytes".to_vec(),
            &CommitOperation::RecoveryAdvanceEpoch,
        )
        .await;

        assert!(out.is_none(), "a successful broadcast yields None");
        assert_eq!(
            sends.load(Ordering::SeqCst),
            1,
            "exactly one send attempted"
        );
    }

    /// Empty commit bytes short-circuit to `None` WITHOUT attempting any send
    /// (the `cfg(test)` no-crypto pipeline).
    #[tokio::test]
    async fn try_broadcast_commit_skips_empty_bytes_without_sending() {
        let sends = Arc::new(AtomicUsize::new(0));
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::clone(&sends),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;

        let out = try_broadcast_commit(&deps, &ctx_hex(), Vec::new(), &remove_op()).await;

        assert!(out.is_none(), "empty commit bytes is a no-op");
        assert_eq!(
            sends.load(Ordering::SeqCst),
            0,
            "no send is attempted for empty commit bytes"
        );
    }

    /// Every `send_message` call: the routing ID and the payload.
    type Payloads = Arc<Mutex<Vec<([u8; 32], Vec<u8>)>>>;

    /// A transport that records every `send_message` payload, then fails or
    /// succeeds it.
    struct PayloadTransport {
        payloads: Payloads,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl ContextTransportProvider for PayloadTransport {
        fn is_connected(&self) -> bool {
            !self.fail
        }
        async fn publish_context(
            &self,
            _: &[u8; 32],
            _: &ContextParams,
        ) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn delete_published(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn send_message(
            &self,
            routing_id: &[u8; 32],
            payload: &[u8],
            _ttl: scp_protocol::envelope::outer::BlobTtl,
        ) -> Result<(), ContextError> {
            self.payloads
                .lock()
                .unwrap()
                .push((*routing_id, payload.to_vec()));
            if self.fail {
                Err(ContextError::TransportFailed("induced send failure".into()))
            } else {
                Ok(())
            }
        }
    }

    /// ADR-002, spec 23 §23.4.1: the first broadcast hands the transport the
    /// serialized MLS Commit with no envelope of its own, so the transport's
    /// frame is the only one. On a failed send the retry queue keeps the same
    /// bytes for the retry.
    #[tokio::test]
    async fn try_broadcast_commit_hands_the_transport_the_mls_commit() {
        let commit = b"mls-commit".to_vec();
        let routing_id = scp_protocol::context::context_routing_id(&ctx_hex());
        for fail in [false, true] {
            let payloads = Arc::new(Mutex::new(Vec::new()));
            let deps = build_deps(
                Box::new(PayloadTransport {
                    payloads: Arc::clone(&payloads),
                    fail,
                }),
                Box::new(FailPersistence),
            )
            .await;

            let out = try_broadcast_commit(&deps, &ctx_hex(), commit.clone(), &remove_op()).await;

            let sent = payloads.lock().unwrap().clone();
            assert_eq!(
                sent,
                vec![(routing_id, commit.clone())],
                "fail={fail}: one send of the MLS Commit to the context routing ID"
            );
            match out {
                None => assert!(!fail, "a failed send must yield a BroadcastFailure"),
                Some(failure) => {
                    assert!(fail, "a successful send must yield None");
                    assert_eq!(failure.pending.commit_bytes, commit);
                    assert_eq!(failure.pending.routing_id, routing_id);
                }
            }
        }
    }

    // -- Test 4: keep_broadcast_failure fail-closed durability ------------

    /// `keep_broadcast_failure` persists the retry entry FAIL-CLOSED: when the
    /// persist succeeds it returns `Ok`, the marker is durable (persist ran),
    /// and the entry is enqueued in the cell's `pending_commits`.
    #[tokio::test]
    async fn keep_broadcast_failure_persists_retry_entry_before_ok() {
        let persists = Arc::new(AtomicUsize::new(0));
        let last_snapshot = Arc::new(Mutex::new(None));
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: true,
            }),
            Box::new(CountingOkPersistence {
                persists: Arc::clone(&persists),
                last_snapshot: Arc::clone(&last_snapshot),
            }),
        )
        .await;
        let failure = make_failure(&deps, &remove_op()).await;
        let mut cell = ClassSCell::new_for_test(fresh_state());

        let result = keep_broadcast_failure(&mut cell, &deps, &ctx_hex(), failure).await;

        assert!(
            result.is_ok(),
            "a successful fail-closed persist returns Ok"
        );
        assert_eq!(
            persists.load(Ordering::SeqCst),
            1,
            "the retry entry was persisted (fail-closed) before returning Ok"
        );
        let snapshot = last_snapshot
            .lock()
            .unwrap()
            .clone()
            .expect("a snapshot was captured by the persist");
        assert_eq!(
            snapshot.pending_commits.len(),
            1,
            "the retry entry is actually IN the persisted snapshot, not merely \
             that a persist happened"
        );
        assert_eq!(
            cell.pending_commits.len(),
            1,
            "the retry entry is enqueued in the cell"
        );
        assert!(
            cell.commit_fault.is_none(),
            "a normal enqueue leaves commit_fault clear"
        );
    }

    /// A FAILING persist inside `keep_broadcast_failure` surfaces
    /// `PersistenceFailed` (never a silent `Ok`) AND retains the retry entry in
    /// memory (keep-direction) so the coalesced tick re-attempts the write —
    /// the fail-closed guarantee the async-broadcast split had to restore.
    #[tokio::test]
    async fn keep_broadcast_failure_surfaces_persist_error_and_retains_entry() {
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;
        let failure = make_failure(&deps, &remove_op()).await;
        let mut cell = ClassSCell::new_for_test(fresh_state());

        let result = keep_broadcast_failure(&mut cell, &deps, &ctx_hex(), failure).await;

        assert!(
            matches!(result, Err(ContextError::PersistenceFailed(_))),
            "a failing fail-closed persist must surface PersistenceFailed, not Ok; got {result:?}"
        );
        assert_eq!(
            cell.pending_commits.len(),
            1,
            "the retry entry is RETAINED in memory (keep-direction) after the persist failure"
        );
        assert!(
            cell.commit_fault.is_none(),
            "a persist failure must NOT spuriously trip the safety gate — only a \
             full retry queue or retry exhaustion sets commit_fault (parity with \
             the normal-capacity path)"
        );
    }

    // -- Test 5 (unit-level recovery fail-close) --------------------------

    /// The §9.12 post-compromise recovery epoch-advance commit rides the SAME
    /// retry queue: a failed `RecoveryAdvanceEpoch` broadcast enqueues a pending
    /// entry tagged `RecoveryAdvanceEpoch`. (The full `recovery_advance_epoch`
    /// call site cannot be driven under the `cfg(test)` no-crypto pipeline — the
    /// Commit serializes to empty bytes and short-circuits before the enqueue;
    /// see the module NOTE. This pins the operation-tag invariant on the path
    /// that IS reachable.)
    #[tokio::test]
    async fn recovery_advance_epoch_failure_enqueues_recovery_tagged_entry() {
        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: true,
            }),
            Box::new(FailPersistence),
        )
        .await;
        let failure = try_broadcast_commit(
            &deps,
            &ctx_hex(),
            b"recovery-commit".to_vec(),
            &CommitOperation::RecoveryAdvanceEpoch,
        )
        .await
        .expect("failing transport yields Some(BroadcastFailure)");

        let mut pending: VecDeque<PendingCommit> = VecDeque::new();
        let mut commit_fault: Option<CommitFaultMarker> = None;
        let mut receive_buffer = ReceiveBuffer::new();

        apply_broadcast_failure(
            CommitBroadcastBorrows {
                pending_commits: &mut pending,
                commit_fault: &mut commit_fault,
                receive_buffer: &mut receive_buffer,
            },
            &deps,
            &ctx_hex(),
            failure,
        );

        assert_eq!(
            pending.len(),
            1,
            "the recovery commit is enqueued for retry"
        );
        assert_eq!(
            pending[0].operation,
            CommitOperation::RecoveryAdvanceEpoch,
            "the enqueued retry entry is tagged RecoveryAdvanceEpoch"
        );
        assert!(
            commit_fault.is_none(),
            "commit_fault stays clear below the queue cap"
        );
    }

    // -- F1: promotion persists FAIL-CLOSED, keep-direction -----------------

    /// F1 (promotion persists FAIL-CLOSED): a promotion whose durable persist
    /// FAILS must SURFACE the error to the caller (not swallow it best-effort),
    /// while KEEPING the promotion in memory (keep-direction). The retired
    /// best-effort path returned `Ok` on a silent persist failure, leaving a
    /// stale `params.ttl = Some` snapshot on disk that a crash+restart would
    /// re-arm — destroying the keys of a context members unanimously voted
    /// permanent (ADR-049 §9 fail-DANGEROUS direction). Routing the mutation
    /// through `commit_class_s_keep` makes the failure observable AND retains the
    /// disarmed/promoted in-memory state so a successful re-persist carries it.
    #[tokio::test]
    async fn promote_context_persist_failure_is_fail_closed_and_kept() {
        use scp_protocol::context::ContextState;
        use scp_protocol::context::params::{MemoryScope, PromotionPolicy};

        let deps = build_deps(
            Box::new(RecordingTransport {
                sends: Arc::new(AtomicUsize::new(0)),
                fail: false,
            }),
            Box::new(FailPersistence),
        )
        .await;

        // Active, Promotable, finite ttl with an armed absolute deadline — the
        // exact shape whose promotion, if lost, would re-arm on restart.
        let mut state = fresh_state();
        state.handle = scp_runtime_core::context::ContextHandle::new(
            ctx_hex(),
            ContextParams {
                promotion_policy: PromotionPolicy::Promotable,
                ttl: Some(std::time::Duration::from_secs(500)),
                ..Default::default()
            },
        );
        state
            .handle
            .transition_to(&ContextState::Active)
            .expect("Creating → Active is a valid transition");
        state.ttl_mut().timer.deadline_unix_secs = Some(1_700_000_500);
        let mut cell = ClassSCell::new_for_test(state);

        let meta = scp_runtime_core::context::shared::governance::CommitMeta {
            pid: [0u8; 32],
            actor_did: ADMIN,
            timestamp_secs: 1_700_000_000,
        };
        let result = super::execute_promote_context(&mut cell, &deps, &ctx_hex(), meta).await;

        assert!(
            matches!(result, Err(ContextError::PersistenceFailed(_))),
            "a promotion whose persist fails must surface fail-closed (F1), got {result:?}"
        );
        // Keep-direction: the promotion is RETAINED in memory so a re-persist
        // carries it — it is NOT rolled back to a re-armable `ttl = Some` state.
        assert_eq!(
            cell.handle.params().ttl,
            None,
            "promotion kept: params.ttl cleared (the SOLE prune-immune disarm authority)"
        );
        assert_eq!(
            cell.handle.params().memory_scope,
            MemoryScope::Full,
            "promotion kept: memory_scope → Full"
        );
        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            None,
            "promotion kept: the armed absolute deadline is disarmed in memory"
        );
    }

    /// ADR-031 §6 amendment: every signer rule, driven through the executors.
    mod ceiling_signer_rules {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Mutex};

        use scp_did::DID;
        use scp_protocol::context::params::GovernanceModel;
        use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
        use scp_protocol::context::{ContextError, ContextParams, ContextState};

        use super::{
            ADMIN, CountingOkPersistence, RecordingTransport, TARGET, build_deps, ctx_hex,
            fresh_state,
        };
        use scp_runtime_core::context::ContextHandle;
        use scp_runtime_core::context::actor::class_s::ClassSCell;
        use scp_runtime_core::context::actor::deps::ActorDeps;
        use scp_runtime_core::context::shared::governance::CommitMeta;

        fn full_ceiling() -> Vec<Capability> {
            vec![
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::RoleAssign,
                Capability::GovernancePropose,
                Capability::GovernanceVote,
            ]
        }

        fn threshold() -> GovernanceModel {
            GovernanceModel::Threshold {
                threshold: 1,
                signers: vec![DID(ADMIN.to_owned())],
            }
        }

        fn meta() -> CommitMeta<'static> {
            CommitMeta {
                pid: [0x5a; 32],
                actor_did: ADMIN,
                timestamp_secs: 1_700_000_000,
            }
        }

        async fn deps() -> ActorDeps {
            build_deps(
                Box::new(RecordingTransport {
                    sends: Arc::new(AtomicUsize::new(0)),
                    fail: false,
                }),
                Box::new(CountingOkPersistence {
                    persists: Arc::new(AtomicUsize::new(0)),
                    last_snapshot: Arc::new(Mutex::new(None)),
                }),
            )
            .await
        }

        /// An active context governed by `governance` whose genesis ceiling is
        /// `full_ceiling()` and whose ceiling in effect is `in_effect`; ADMIN is
        /// the sole signer and admin, TARGET a member holding `target_role`.
        fn cell(
            governance: GovernanceModel,
            in_effect: Vec<Capability>,
            target_role: &str,
        ) -> ClassSCell {
            ClassSCell::new_for_test(state(governance, in_effect, target_role))
        }

        fn state(
            governance: GovernanceModel,
            in_effect: Vec<Capability>,
            target_role: &str,
        ) -> scp_runtime_core::context::actor::state::PerContextState {
            let clock = scp_clock::SystemClock;
            let mut state = fresh_state();
            state.handle = ContextHandle::new(
                ctx_hex(),
                ContextParams {
                    ceiling: full_ceiling(),
                    governance,
                    ..ContextParams::default()
                },
            );
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("activate");
            // The genesis role state of the handle's params (ADMIN admin, the
            // model's signer set), then TARGET under `target_role`, then the
            // ceiling in effect.
            let mut role_state =
                ContextRoleState::from_genesis(ctx_hex(), ADMIN, state.handle.params(), &clock)
                    .expect("role state");
            role_state.insert_member_for_test(TARGET.to_owned());
            let tokens = role_state
                .system_assign_role(TARGET, target_role, &clock)
                .expect("target role");
            role_state
                .set_ceiling(CapabilityCeiling::new(in_effect))
                .expect("well-formed ceiling");
            state.role_state = role_state;
            state
                .membership
                .add_member(DID(ADMIN.to_owned()), "admin".to_owned(), vec![]);
            state
                .membership
                .add_member(DID(TARGET.to_owned()), target_role.to_owned(), tokens);
            if let GovernanceModel::Threshold { threshold, .. } = state.handle.params().governance {
                state.governance_mut().class_s.threshold_value = threshold;
            }
            state
        }

        fn target() -> DID {
            DID(TARGET.to_owned())
        }

        const NEWCOMER: &str = "did:dht:z6MkNamedSignerNewcomer";

        /// A pending `ModifyCeiling` to `capabilities`, applied once its
        /// notification period has passed.
        async fn apply_ceiling(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            capabilities: Vec<Capability>,
        ) {
            let pending = scp_runtime_core::context::state::PendingCeilingModification {
                new_capabilities: capabilities,
                notified_at: 1_700_000_000,
                effective_at: 1_700_000_000,
                observed_at: 1_700_000_000,
                proposal_id: [0x5c; 32],
            };
            cell.commit_class_s_keep(deps, &ctx_hex(), |mut view| {
                view.rest_mut()
                    .governance_mut()
                    .pending_ceiling_modification = Some(pending);
                Ok(())
            })
            .await
            .expect("stage the pending ceiling modification");
            let applied = super::super::apply_pending_ceiling_modification(
                cell,
                deps,
                &ctx_hex(),
                1_700_000_000
                    + scp_runtime_core::context::state::CEILING_CHANGE_NOTIFICATION_PERIOD_SECS,
            )
            .await
            .expect("apply");
            assert!(applied);
        }

        /// ADR-031 §6: admission writes nothing for a signer and cannot fail
        /// on a signer rule. A member that genesis `signers` names, invited
        /// under a ceiling in effect without `GovernancePropose`, is admitted
        /// holding `GovernanceVote` and not the proposal right, and holds it
        /// once a `ModifyCeiling` adds it. (A `Threshold` ceiling always holds
        /// `GovernanceVote`.)
        #[tokio::test]
        async fn add_member_admits_named_signer_under_proposeless_ceiling() {
            let deps = deps().await;
            let governance = GovernanceModel::Threshold {
                threshold: 1,
                signers: vec![DID(ADMIN.to_owned()), DID(NEWCOMER.to_owned())],
            };
            let proposeless: Vec<Capability> = full_ceiling()
                .into_iter()
                .filter(|c| *c != Capability::GovernancePropose)
                .collect();
            let mut cell = cell(governance, proposeless, "member");
            super::super::execute_add_member(
                &mut cell,
                &deps,
                &ctx_hex(),
                &DID(NEWCOMER.to_owned()),
                "observer",
                None,
                meta(),
            )
            .await
            .expect("a named signer is admitted under a proposeless ceiling");
            assert!(cell.membership.contains(NEWCOMER));
            assert!(cell.role_state.is_signer(NEWCOMER));
            assert!(
                cell.role_state
                    .member_has_capability(NEWCOMER, &Capability::GovernanceVote)
            );
            assert!(
                !cell
                    .role_state
                    .member_has_capability(NEWCOMER, &Capability::GovernancePropose)
            );

            apply_ceiling(&mut cell, &deps, full_ceiling()).await;
            assert!(
                cell.role_state
                    .member_has_capability(NEWCOMER, &Capability::GovernancePropose),
                "the raise gives the signer governance:propose; the observer role does not"
            );
        }

        /// Spec 05 §5.3.2 step 8: the role assignment's precondition is
        /// checked before the irreversible MLS add, so an undefined role
        /// refuses the admission with nothing written.
        #[tokio::test]
        async fn add_member_with_undefined_role_changes_nothing() {
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "member");
            let epoch_before = cell.epoch().mls_epoch;
            let err = super::super::execute_add_member(
                &mut cell,
                &deps,
                &ctx_hex(),
                &DID(NEWCOMER.to_owned()),
                "ghost",
                None,
                meta(),
            )
            .await
            .expect_err("an undefined role refuses the admission");
            assert!(matches!(err, ContextError::MembershipFailed(_)), "{err:?}");
            assert!(
                !cell.role_state.members().contains(NEWCOMER),
                "no role-state member"
            );
            assert!(!cell.membership.contains(NEWCOMER), "no membership entry");
            assert_eq!(cell.epoch().mls_epoch, epoch_before, "no MLS add ran");
        }

        fn target_tokens(cell: &ClassSCell) -> Vec<scp_protocol::context::roles::UcanToken> {
            cell.membership
                .get(&target())
                .map(|m| m.tokens.clone())
                .unwrap_or_default()
        }

        /// A `Threshold` context holds signers, so its ceiling cannot lose
        /// `governance:vote` (ADR-031 §6): the write is refused and nothing
        /// changes, and `AddSigner` then grants as it does under the full
        /// ceiling. The `AddSigner` refusal of a voteless ceiling is
        /// `add_signer_refuses_before_any_write` in `scp-protocol`, on a state
        /// with no signer, the only state that can hold such a ceiling.
        #[tokio::test]
        async fn threshold_ceiling_keeps_governance_vote_for_add_signer() {
            let deps = deps().await;
            let lowered: Vec<Capability> = full_ceiling()
                .into_iter()
                .filter(|c| *c != Capability::GovernanceVote)
                .collect();
            let mut cell = cell(threshold(), full_ceiling(), "member");
            let role_state_before = cell.role_state.clone();
            let err = cell
                .commit_class_s_keep(&deps, &ctx_hex(), |mut view| {
                    view.rest_mut()
                        .role_state
                        .set_ceiling(CapabilityCeiling::new(lowered))
                        .map_err(scp_protocol::context::roles::RoleError::into_signer_error)
                })
                .await
                .expect_err("a Threshold ceiling keeps governance:vote");
            assert!(
                matches!(err, ContextError::CeilingExcludesSignerCapability),
                "{err:?}"
            );
            assert_eq!(cell.role_state, role_state_before, "nothing was written");

            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner under the ceiling that kept governance:vote");
            assert!(cell.role_state.is_signer(TARGET));
        }

        #[tokio::test]
        async fn add_signer_in_ceiling_grants_both() {
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "observer");
            let tokens_before = target_tokens(&cell);
            assert!(
                !cell
                    .role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote),
                "control: the observer role gives no governance:vote"
            );
            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner");
            assert!(cell.role_state.is_signer(TARGET));
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote)
            );
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernancePropose)
            );
            assert_eq!(
                target_tokens(&cell),
                tokens_before,
                "signer capabilities are derived on read and mint no token"
            );
        }

        #[tokio::test]
        async fn add_signer_holds_vote_only_when_ceiling_lacks_propose() {
            let deps = deps().await;
            let lowered: Vec<Capability> = full_ceiling()
                .into_iter()
                .filter(|c| *c != Capability::GovernancePropose)
                .collect();
            let mut cell = cell(threshold(), lowered, "observer");
            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner");
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote)
            );
            assert!(
                !cell
                    .role_state
                    .member_has_capability(TARGET, &Capability::GovernancePropose),
                "the ceiling in effect masks governance:propose"
            );
        }

        #[tokio::test]
        async fn change_role_keeps_signer_governance_grant() {
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "member");
            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner");
            super::super::execute_change_role(
                &mut cell,
                &deps,
                &ctx_hex(),
                &target(),
                "observer",
                meta(),
            )
            .await
            .expect("ChangeRole");
            assert!(cell.role_state.is_signer(TARGET));
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote),
                "a role change keeps the member's place in the signer set"
            );
        }

        /// Spec 05 §5.3.2 step 8: applying a pending `ModifyCeiling` that drops
        /// `messages:write` denies it to a member whose role gives it, from that
        /// moment.
        #[tokio::test]
        async fn apply_pending_ceiling_modification_denies_out_of_ceiling_capability() {
            let deps = deps().await;
            let mut state = state(threshold(), full_ceiling(), "member");
            assert!(
                state
                    .role_state
                    .member_has_capability(TARGET, &Capability::MessagesWrite)
            );
            let lowered: Vec<Capability> = full_ceiling()
                .into_iter()
                .filter(|c| *c != Capability::MessagesWrite)
                .collect();
            state.governance_mut().pending_ceiling_modification = Some(
                scp_runtime_core::context::state::PendingCeilingModification {
                    new_capabilities: lowered,
                    notified_at: 1_700_000_000,
                    effective_at: 1_700_000_000,
                    observed_at: 1_700_000_000,
                    proposal_id: [0x5b; 32],
                },
            );
            let mut cell = ClassSCell::new_for_test(state);
            let applied = super::super::apply_pending_ceiling_modification(
                &mut cell,
                &deps,
                &ctx_hex(),
                1_700_000_000
                    + scp_runtime_core::context::state::CEILING_CHANGE_NOTIFICATION_PERIOD_SECS,
            )
            .await
            .expect("apply");
            assert!(applied);
            assert!(
                !cell
                    .role_state
                    .member_has_capability(TARGET, &Capability::MessagesWrite),
                "the member's role still lists messages:write, but the ceiling in effect masks it"
            );
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::MessagesRead)
            );
        }

        #[tokio::test]
        async fn remove_signer_keeps_role_governance_capabilities() {
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "admin");
            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner");
            let tokens_before = target_tokens(&cell);
            super::super::execute_remove_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("RemoveSigner");
            assert!(!cell.role_state.is_signer(TARGET));
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote),
                "the admin role still gives governance:vote"
            );
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernancePropose)
            );
            assert_eq!(
                target_tokens(&cell),
                tokens_before,
                "every role token survives"
            );
        }

        /// `RemoveSigner` refuses, with nothing written, a DID outside the set
        /// and a removal that would leave fewer signers than the threshold.
        #[tokio::test]
        async fn remove_signer_refusals_write_nothing() {
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "member");
            let absent = super::super::execute_remove_signer(
                &mut cell,
                &deps,
                &ctx_hex(),
                &target(),
                meta(),
            )
            .await;
            assert!(
                matches!(absent, Err(ContextError::MemberNotFound(_))),
                "{absent:?}"
            );
            let last = super::super::execute_remove_signer(
                &mut cell,
                &deps,
                &ctx_hex(),
                &DID(ADMIN.to_owned()),
                meta(),
            )
            .await;
            assert!(
                matches!(last, Err(ContextError::PermissionDenied(_))),
                "{last:?}"
            );
            assert!(cell.role_state.is_signer(ADMIN), "the last signer stays");
        }

        /// The `RemoveInactiveSigner` change of a `ReconfigureGovernance`
        /// removes the member from the signer set, so it no longer holds the
        /// signer capabilities its role does not give.
        #[tokio::test]
        async fn remove_inactive_signer_withdraws_signer_capabilities() {
            use scp_protocol::context::governance::{
                DeadlockJustification, GovernanceReconfigAction,
            };
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "member");
            super::super::execute_add_signer(&mut cell, &deps, &ctx_hex(), &target(), meta())
                .await
                .expect("AddSigner");
            assert!(
                cell.role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote)
            );
            super::super::execute_reconfigure_governance(
                &mut cell,
                &deps,
                &ctx_hex(),
                &[GovernanceReconfigAction::RemoveInactiveSigner { did: target() }],
                &DeadlockJustification {
                    unavailable_dids: vec![target()],
                    missed_windows: vec![(target(), 3)],
                    detected_at: 1_700_000_000,
                },
                meta(),
            )
            .await
            .expect("reconfigure");
            assert!(!cell.role_state.is_signer(TARGET));
            assert!(
                !cell
                    .role_state
                    .member_has_capability(TARGET, &Capability::GovernanceVote),
                "the member role gives no governance:vote, and the member left the set"
            );
            assert!(cell.role_state.is_signer(ADMIN));
        }

        /// A refused reconfiguration writes nothing: removing every signer
        /// leaves fewer signers than the threshold, so the set and threshold
        /// stay as they were.
        #[tokio::test]
        async fn refused_reconfiguration_leaves_signer_set_and_threshold() {
            use scp_protocol::context::governance::{
                DeadlockJustification, GovernanceReconfigAction,
            };
            let deps = deps().await;
            let mut cell = cell(threshold(), full_ceiling(), "member");
            let err = super::super::execute_reconfigure_governance(
                &mut cell,
                &deps,
                &ctx_hex(),
                &[GovernanceReconfigAction::RemoveInactiveSigner {
                    did: DID(ADMIN.to_owned()),
                }],
                &DeadlockJustification {
                    unavailable_dids: vec![DID(ADMIN.to_owned())],
                    missed_windows: Vec::new(),
                    detected_at: 1_700_000_000,
                },
                meta(),
            )
            .await
            .expect_err("no signer would remain");
            assert!(matches!(err, ContextError::PermissionDenied(_)), "{err:?}");
            assert!(cell.role_state.is_signer(ADMIN), "nothing was written");
            assert_eq!(cell.governance().class_s.threshold_value, 1);
        }
    }

    /// ADR-049 Decision 7a, governance handler sequence: the precheck runs
    /// before any signature, the sign is awaited once, and the signed vote is
    /// applied on the `gov_ctx` built before the sign.
    mod signer_turn {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use scp_crypto::{ScpSigner, SigAlg, SignError};
        use scp_did::DID;
        use scp_protocol::context::governance::majority::MajorityVoteEngine;
        use scp_protocol::context::governance::multisig::ThresholdEngine;
        use scp_protocol::context::governance::{
            GovernanceAction, GovernanceEngine, GovernanceEvent, KeyResolver, ProposalId,
            ProposalStatus,
        };
        use scp_protocol::context::params::GovernanceModel;
        use scp_protocol::context::roles::ContextRoleState;
        use scp_protocol::context::{Capability, ContextParams, ContextState};

        use super::{
            CountingOkPersistence, RecordingTransport, build_deps_with, ctx_hex, fresh_state,
        };
        use scp_runtime_core::context::ContextHandle;
        use scp_runtime_core::context::actor::class_s::ClassSCell;
        use scp_runtime_core::context::actor::deps::ActorDeps;
        use scp_runtime_core::context::actor::signer::CommandSigner;

        const A: &str = "did:dht:z6MkSignerTurnA";
        const B: &str = "did:dht:z6MkSignerTurnB";
        const C: &str = "did:dht:z6MkSignerTurnC";
        const D: &str = "did:dht:z6MkSignerTurnD";
        const OUTSIDER: &str = "did:dht:z6MkSignerTurnOutsider";
        const WINDOW: u64 = 3_600;

        fn did(s: &str) -> DID {
            DID(s.to_owned())
        }

        fn key_for(voter: &str) -> ed25519_dalek::SigningKey {
            let seed = match voter {
                A => 0x11,
                B => 0x12,
                C => 0x13,
                D => 0x14,
                _ => 0x15,
            };
            ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        }

        fn resolver() -> KeyResolver {
            Arc::new(|d: &DID, _| {
                [A, B, C, D]
                    .into_iter()
                    .find(|v| *v == d.as_ref())
                    .map(|v| key_for(v).verifying_key())
            })
        }

        /// Signs with the voter's key, counts every sign, and advances the
        /// clock by `advance` seconds inside the sign.
        struct ProbeSigner {
            key: ed25519_dalek::SigningKey,
            signs: Arc<AtomicUsize>,
            clock: Arc<scp_clock::TestClock>,
            advance: u64,
        }

        impl ScpSigner for ProbeSigner {
            fn algorithm(&self) -> SigAlg {
                SigAlg::Ed25519
            }

            fn public_key(&self) -> Vec<u8> {
                self.key.verifying_key().to_bytes().to_vec()
            }

            async fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
                use ed25519_dalek::Signer as _;
                self.signs.fetch_add(1, Ordering::SeqCst);
                if self.advance > 0 {
                    self.clock.advance(self.advance);
                }
                Ok(self.key.sign(digest).to_bytes())
            }
        }

        fn probe(
            voter: &str,
            clock: &Arc<scp_clock::TestClock>,
            advance: u64,
        ) -> (CommandSigner, Arc<AtomicUsize>) {
            let signs = Arc::new(AtomicUsize::new(0));
            let signer = CommandSigner::new(Arc::new(ProbeSigner {
                key: key_for(voter),
                signs: Arc::clone(&signs),
                clock: Arc::clone(clock),
                advance,
            }));
            (signer, signs)
        }

        fn local(voter: &str) -> CommandSigner {
            CommandSigner::local_ed25519(key_for(voter))
        }

        /// Reports P-256 and counts every sign it is asked for.
        struct P256Probe {
            signs: Arc<AtomicUsize>,
        }

        impl ScpSigner for P256Probe {
            fn algorithm(&self) -> SigAlg {
                SigAlg::EcdsaP256Sha256
            }

            fn public_key(&self) -> Vec<u8> {
                vec![0x04; 65]
            }

            async fn sign(&self, _digest: &[u8; 32]) -> Result<[u8; 64], SignError> {
                self.signs.fetch_add(1, Ordering::SeqCst);
                Ok([0; 64])
            }
        }

        fn ceiling() -> Vec<Capability> {
            [
                "messages:read",
                "messages:write",
                "role:assign",
                "governance:propose",
                "governance:vote",
            ]
            .into_iter()
            .map(|c| Capability::new(c).expect("known capability"))
            .collect()
        }

        /// An active context whose four members A-D are governed by `engine`,
        /// with A the creator (as `admin`); under `Majority`, B and C also
        /// hold `GovernanceVote`.
        fn cell_with(
            governance: GovernanceModel,
            engine: Box<dyn GovernanceEngine>,
            clock: &scp_clock::TestClock,
        ) -> ClassSCell {
            let mut state = fresh_state();
            let params = ContextParams {
                ceiling: ceiling(),
                governance,
                ..ContextParams::default()
            };
            // The role state names the signer set and the stored threshold,
            // which every engine call reads (ADR-031 §6); B, C and D are
            // members, so each signer among them can sign.
            state.role_state =
                ContextRoleState::from_genesis(ctx_hex(), A, &params, clock).expect("role state");
            for member in [B, C, D] {
                state.role_state.insert_member_for_test(member);
            }
            // Under `Majority`, B and C hold `GovernanceVote`, so the
            // execute-time floor of spec 07 §7.3.1.1 counts A, B and C and
            // needs two; D is an engine voter without it, so two approvals of
            // the engine's four reach no early majority and the deadline
            // decides.
            if matches!(params.governance, GovernanceModel::Majority { .. }) {
                for member in [B, C] {
                    state
                        .role_state
                        .assign_fixture_capabilities(
                            member,
                            &[scp_protocol::context::roles::Capability::GovernanceVote],
                            clock,
                        )
                        .expect("grant governance:vote");
                }
            }
            if let GovernanceModel::Threshold { threshold, .. } = &params.governance {
                state.governance_mut().class_s.threshold_value = *threshold;
            }
            state.handle = ContextHandle::new(ctx_hex(), params);
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("activate");
            state
                .membership
                .add_member(did(A), "admin".to_owned(), vec![]);
            for member in [B, C, D] {
                state
                    .membership
                    .add_member(did(member), "member".to_owned(), vec![]);
            }
            state.governance_mut().engine =
                scp_protocol::context::governance::every_member::GovernanceEngines::new(
                    engine,
                    WINDOW,
                    resolver(),
                );
            ClassSCell::new_for_test(state)
        }

        fn change_role() -> GovernanceAction {
            GovernanceAction::ChangeRole {
                did: did(A),
                new_role: "observer".to_owned(),
            }
        }

        async fn deps_and_clock() -> (ActorDeps, Arc<scp_clock::TestClock>, Arc<AtomicUsize>) {
            let clock = Arc::new(scp_clock::TestClock::new(1_700_000_000));
            let persists = Arc::new(AtomicUsize::new(0));
            let deps = build_deps_with(
                Box::new(RecordingTransport {
                    sends: Arc::new(AtomicUsize::new(0)),
                    fail: false,
                }),
                Box::new(CountingOkPersistence {
                    persists: Arc::clone(&persists),
                    last_snapshot: Arc::new(std::sync::Mutex::new(None)),
                }),
                Arc::clone(&clock),
                resolver(),
            )
            .await;
            (deps, clock, persists)
        }

        fn majority_cell(clock: &scp_clock::TestClock) -> ClassSCell {
            let voters = vec![did(A), did(B), did(C), did(D)];
            let engine = MajorityVoteEngine::new(voters.clone(), WINDOW, 2_500, resolver())
                .expect("majority engine");
            cell_with(
                GovernanceModel::Majority {
                    eligible_voters: voters,
                },
                Box::new(engine),
                clock,
            )
        }

        async fn propose(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            proposer: &str,
            signer: &CommandSigner,
        ) -> ProposalId {
            let (proposal, _, _) = crate::helpers::propose_governance_action_inner(
                cell,
                deps,
                &ctx_hex(),
                &did(proposer),
                change_role(),
                signer,
                false,
                None,
            )
            .await
            .expect("propose");
            proposal.proposal_id
        }

        async fn vote(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            proposal_id: &ProposalId,
            voter: &str,
            signer: &CommandSigner,
        ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), scp_protocol::context::ContextError>
        {
            crate::helpers::vote_on_proposal_inner(
                cell,
                deps,
                &ctx_hex(),
                proposal_id,
                &did(voter),
                true,
                signer,
                false,
            )
            .await
        }

        /// Spec section 17.3 ("Event log write failures"): the proposer
        /// eligibility gate reads the event log before the proposal is
        /// recorded, so a log that cannot be read fails the gate with the read
        /// error. The same proposer passes the gate while the log is loaded;
        /// the log is then released and not loaded again.
        #[tokio::test]
        async fn proposer_eligibility_fails_closed_over_an_unreadable_log() {
            use scp_runtime_core::context::builder::ContextEventLogProvider as _;

            let clock = scp_clock::TestClock::new(1_700_000_000);
            let mut cell = majority_cell(&clock);
            let log = scp_runtime_core::context::providers::MerkleEventLogProvider::new();
            let ctx_bytes = scp_runtime_core::context::state::context_id_to_bytes(&ctx_hex());
            log.init_event_log(&ctx_bytes).await.expect("init log");
            let now = 1_700_000_100;

            super::super::actor_check_proposer_eligibility(&mut cell, &did(B), now, &log)
                .expect("a loaded log admits B");

            log.release_event_log(&ctx_bytes);
            let err = super::super::actor_check_proposer_eligibility(&mut cell, &did(B), now, &log)
                .expect_err("an unreadable log fails the gate");
            assert!(
                matches!(
                    err,
                    scp_protocol::context::ContextError::ContextNotRegistered(_)
                ),
                "the gate fails with the read error; got {err:?}"
            );
        }

        /// A vote signature is Ed25519 (spec 07), so a P-256 custody fails the
        /// vote with the key-type error and custody is never asked to sign.
        #[tokio::test]
        async fn p256_signer_fails_vote_before_custody() {
            let (deps, clock, _) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose(&mut cell, &deps, A, &local(A)).await;
            let signs = Arc::new(AtomicUsize::new(0));
            let p256 = CommandSigner::new(Arc::new(P256Probe {
                signs: Arc::clone(&signs),
            }));

            let err = vote(&mut cell, &deps, &pid, B, &p256)
                .await
                .expect_err("a P-256 signer cannot sign a vote");

            assert!(
                matches!(
                    &err,
                    scp_protocol::context::ContextError::CryptoFailed(m) if m.contains("not Ed25519")
                ),
                "{err:?}"
            );
            assert_eq!(signs.load(Ordering::SeqCst), 0, "custody is never asked");
        }

        /// A vote the engine precheck refuses never reaches the signer: an
        /// ineligible voter and a duplicate vote each fail with the signer's
        /// count at zero.
        #[tokio::test]
        async fn failed_governance_precheck_never_signs() {
            let (deps, clock, _) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose(&mut cell, &deps, A, &local(A)).await;
            vote(&mut cell, &deps, &pid, B, &local(B))
                .await
                .expect("B's first vote");

            let (outsider, outsider_signs) = probe(OUTSIDER, &clock, 0);
            let err = vote(&mut cell, &deps, &pid, OUTSIDER, &outsider)
                .await
                .expect_err("an ineligible voter is refused");
            assert!(
                matches!(
                    err,
                    scp_protocol::context::ContextError::GovernanceFailed(_)
                ),
                "ineligible voter: {err:?}"
            );
            assert_eq!(outsider_signs.load(Ordering::SeqCst), 0);

            let (again, again_signs) = probe(B, &clock, 0);
            let err = vote(&mut cell, &deps, &pid, B, &again)
                .await
                .expect_err("a duplicate vote is refused");
            assert!(
                matches!(
                    err,
                    scp_protocol::context::ContextError::GovernanceFailed(_)
                ),
                "duplicate vote: {err:?}"
            );
            assert_eq!(again_signs.load(Ordering::SeqCst), 0);
        }

        /// A Majority vote cast after the voting deadline resolves the
        /// proposal without a signature, and the approved action executes
        /// through `vote_on_proposal_inner`'s tail.
        #[tokio::test]
        async fn majority_vote_past_deadline_executes_through_vote_on_proposal_inner() {
            let (deps, clock, persists) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose(&mut cell, &deps, A, &local(A)).await;
            for voter in [B, C] {
                let (status, _) = vote(&mut cell, &deps, &pid, voter, &local(voter))
                    .await
                    .expect("an approval");
                assert_eq!(
                    status,
                    ProposalStatus::Pending,
                    "two approvals of four voters is not an absolute majority"
                );
            }

            clock.advance(WINDOW + 1);
            let persists_before = persists.load(Ordering::SeqCst);
            let (a_signer, a_signs) = probe(A, &clock, 0);
            let (status, events) = vote(&mut cell, &deps, &pid, A, &a_signer)
                .await
                .expect("A's vote past the deadline resolves the proposal");

            assert_eq!(status, ProposalStatus::Approved);
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    GovernanceEvent::ProposalResolved {
                        status: ProposalStatus::Approved,
                        ..
                    }
                )),
                "expected ProposalResolved(Approved): {events:?}"
            );
            assert_eq!(a_signs.load(Ordering::SeqCst), 0, "nothing is signed");
            assert_eq!(
                cell.membership.get(&did(A)).map(|m| m.role_name.as_str()),
                Some("observer"),
                "the role change is applied"
            );
            let executed = cell.class_c_view().receive_buffer_mut().drain();
            assert!(
                executed.iter().any(|e| matches!(
                    e,
                    scp_protocol::context::membership::ContextEvent::GovernanceActionExecuted {
                        proposal_id,
                        ..
                    } if *proposal_id == pid
                )),
                "expected GovernanceActionExecuted for the proposal: {executed:?}"
            );
            assert!(
                persists.load(Ordering::SeqCst) > persists_before,
                "the vote path persists"
            );
        }

        /// A majority migration proposed by A, which records no vote for A.
        async fn propose_migration(cell: &mut ClassSCell, deps: &ActorDeps) -> ProposalId {
            let migrate = GovernanceAction::ProposeContextMigration {
                new_context_params: Box::new(ContextParams {
                    ceiling: ceiling(),
                    governance: GovernanceModel::SingleAdmin,
                    ..ContextParams::default()
                }),
                reason: "fixture".to_owned(),
                grace_period_secs: 60,
                auto_invite: false,
            };
            let (proposal, _, _) = crate::helpers::propose_governance_action_inner(
                cell,
                deps,
                &ctx_hex(),
                &did(A),
                migrate,
                &local(A),
                false,
                None,
            )
            .await
            .expect("propose the migration");
            assert_eq!(proposal.status, ProposalStatus::Pending);
            proposal.proposal_id
        }

        fn assert_busy(
            result: &Result<
                (ProposalStatus, Vec<GovernanceEvent>),
                scp_protocol::context::ContextError,
            >,
        ) {
            assert!(
                matches!(
                    result,
                    Err(scp_protocol::context::ContextError::ActorBusy(msg)) if msg.contains("retry")
                ),
                "{result:?}"
            );
        }

        /// The migration ran: its destination exists and the source is
        /// migrating out.
        fn assert_migrated(
            cell: &ClassSCell,
            result: &Result<
                (ProposalStatus, Vec<GovernanceEvent>),
                scp_protocol::context::ContextError,
            >,
        ) {
            assert!(
                matches!(result, Ok((ProposalStatus::Approved, _))),
                "the retried vote executes the migration; got {result:?}"
            );
            assert!(
                cell.migration_state.is_some(),
                "the retried vote started the migration"
            );
            assert_eq!(cell.handle.state(), ContextState::MigratingOut);
        }

        /// The approval that carries a migration past quorum, cast while
        /// another bootstrap holds `bootstrap_spawn_lock`, fails with a
        /// retryable `ActorBusy` before the vote is recorded, so the same
        /// vote cast again once the lock is free is counted and executes the
        /// migration instead of being refused as a duplicate.
        #[tokio::test]
        async fn a_busy_migration_vote_records_nothing_and_its_retry_counts() {
            let (deps, clock, _) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose_migration(&mut cell, &deps).await;
            for voter in [B, C] {
                let (status, _) = vote(&mut cell, &deps, &pid, voter, &local(voter))
                    .await
                    .expect("an approval short of quorum");
                assert_eq!(status, ProposalStatus::Pending);
            }

            let held = deps
                .supervisor
                .try_lock_bootstrap_spawn_for_test()
                .expect("the bootstrap lock is free");
            let busy = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                vote(&mut cell, &deps, &pid, D, &local(D)),
            )
            .await
            .expect("the vote turn must not wait for the bootstrap lock");
            assert_busy(&busy);
            let tracked = cell
                .governance()
                .engine
                .get_proposal(&pid)
                .expect("proposal");
            assert_eq!(
                tracked.status,
                ProposalStatus::Pending,
                "nothing was approved"
            );
            assert!(
                tracked.approvals.iter().all(|v| v.voter_did != did(D)),
                "a busy vote must not be recorded"
            );
            drop(held);

            let retried = vote(&mut cell, &deps, &pid, D, &local(D)).await;
            assert_migrated(&cell, &retried);
        }

        /// A majority vote past the migration proposal's deadline resolves it
        /// to `Approved` and executes it. Cast while another bootstrap holds
        /// `bootstrap_spawn_lock`, it fails with a retryable `ActorBusy`
        /// before the resolution is recorded, so the proposal stays `Pending`
        /// and the same vote cast once the lock is free executes the
        /// migration instead of failing as no longer pending.
        #[tokio::test]
        async fn a_busy_vote_past_a_migrations_deadline_leaves_it_pending_and_its_retry_executes() {
            let (deps, clock, _) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose_migration(&mut cell, &deps).await;
            for voter in [B, C] {
                let (status, _) = vote(&mut cell, &deps, &pid, voter, &local(voter))
                    .await
                    .expect("an approval");
                assert_eq!(status, ProposalStatus::Pending);
            }
            clock.advance(WINDOW + 1);

            let held = deps
                .supervisor
                .try_lock_bootstrap_spawn_for_test()
                .expect("the bootstrap lock is free");
            let busy = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                vote(&mut cell, &deps, &pid, A, &local(A)),
            )
            .await
            .expect("the vote turn must not wait for the bootstrap lock");
            assert_busy(&busy);
            assert_eq!(
                cell.governance()
                    .engine
                    .get_proposal(&pid)
                    .expect("proposal")
                    .status,
                ProposalStatus::Pending,
                "a busy vote resolves nothing"
            );
            assert!(cell.migration_state.is_none());
            drop(held);

            let retried = vote(&mut cell, &deps, &pid, A, &local(A)).await;
            assert_migrated(&cell, &retried);
        }

        /// An approval of a migration proposal that leaves it short of
        /// quorum executes nothing, so it is recorded while another
        /// bootstrap holds `bootstrap_spawn_lock`.
        #[tokio::test]
        async fn a_migration_vote_short_of_quorum_counts_while_the_lock_is_held() {
            let (deps, clock, _) = deps_and_clock().await;
            let mut cell = majority_cell(&clock);
            let pid = propose_migration(&mut cell, &deps).await;
            let held = deps
                .supervisor
                .try_lock_bootstrap_spawn_for_test()
                .expect("the bootstrap lock is free");

            let (status, _) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                vote(&mut cell, &deps, &pid, B, &local(B)),
            )
            .await
            .expect("the vote turn must not wait for the bootstrap lock")
            .expect("a vote that executes nothing never fails busy");

            assert_eq!(status, ProposalStatus::Pending);
            assert!(
                cell.governance()
                    .engine
                    .get_proposal(&pid)
                    .expect("proposal")
                    .approvals
                    .iter()
                    .any(|v| v.voter_did == did(B)),
                "the vote is recorded"
            );
            drop(held);
        }

        /// The signed vote carries the `gov_ctx.now` read before the sign. A
        /// clock that advances during the sign does not move it, so the
        /// engine's `vote.timestamp == gov_ctx.now` check passes.
        #[tokio::test]
        async fn vote_applies_when_clock_advances_during_sign() {
            let (deps, clock, _) = deps_and_clock().await;
            let signers = vec![did(A), did(B), did(C), did(D)];
            let engine = ThresholdEngine::new(WINDOW, resolver()).expect("threshold engine");
            let mut cell = cell_with(
                GovernanceModel::Threshold {
                    signers,
                    threshold: 3,
                },
                Box::new(engine),
                &clock,
            );
            let pid = propose(&mut cell, &deps, A, &local(A)).await;

            let pre_sign_now = scp_clock::Clock::now_secs(&*clock);
            let (b_signer, b_signs) = probe(B, &clock, 5);
            let (status, _) = vote(&mut cell, &deps, &pid, B, &b_signer)
                .await
                .expect("B's vote applies although the clock moved during the sign");
            assert_eq!(status, ProposalStatus::Pending);
            assert_eq!(b_signs.load(Ordering::SeqCst), 1);
            let proposal = cell
                .governance()
                .engine
                .get_proposal(&pid)
                .expect("proposal");
            let b_vote = proposal
                .approvals
                .iter()
                .find(|v| v.voter_did == did(B))
                .expect("B's vote is recorded");
            assert_eq!(b_vote.timestamp, pre_sign_now);
            assert_eq!(
                scp_clock::Clock::now_secs(&*clock),
                pre_sign_now + 5,
                "the clock did advance inside the sign"
            );
        }
    }
}
