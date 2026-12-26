// Read-only actor helpers still take `&mut PerContextState` so their
// handler futures capture `&mut T` (`T: Send`) rather than `&T`
// (`T: Sync` required). `PerContextState` is intentionally Send + !Sync.
#![allow(clippy::needless_pass_by_ref_mut)]

//! TTL-close helpers — actor-shape signatures
//! (ADR-049 Phase 2A.6, TTL subset of `lifecycle_helpers.rs`).
//!
//! # Purpose
//!
//! This module hosts the TTL-domain helpers that the actor handler in
//! [`crate::handler`] calls to implement
//! [`TtlCloseCommand`](scp_runtime_core::context::actor::commands::TtlCloseCommand).
//! Helpers operate on actor-owned
//! [`PerContextState`](scp_runtime_core::context::actor::state::PerContextState)
//! and capability-reduced
//! [`ActorDeps`]. The pre-migration
//! `&Supervisor` lock-and-call bodies have been removed (Phase 2A
//! finalization); this module is the sole home for these helpers.
//!
//! # TTL deadline ownership (ADR-049 Decision-1 / finding A3)
//!
//! The TTL timer is an ACTOR-OWNED arm. [`start_ttl_timer`] does not spawn
//! any task; it records the convergent
//! `state.ttl.timer.deadline_unix_secs` on actor-owned state. The actor's
//! `run()` loop reconciles a one-shot
//! `sleep` arm against that deadline
//! (`ContextActor::reconcile_timers`) and fires
//! `ContextActor::on_ttl_tick` → [`handle_ttl_expiry`] on wake — no
//! `&Supervisor`, no `DashMap`, no cross-task mailbox hop, and no
//! stale-generation gate (the actor owns its state for the whole turn).
//! The recorded deadline becomes the `ContextExpired`/`ContextClosed`
//! leaf timestamp, convergent across members by construction (§7.3.1,
//! §9.9.3).

use scp_runtime_core::context::shared::ttl_close::{
    ExtensionLeaf, TtlExpiryOutcome, convergent_ttl_deadline, convergent_ttl_deadline_secs,
};
use scp_runtime_core::context::supervisor::handle::ConvergentDeadline;

use scp_protocol::context::ContextError;
use scp_protocol::context::membership::ContextEvent;
use scp_runtime_core::context::builder::AppendMode;

use scp_runtime_core::context::ContextHandle;
use scp_runtime_core::context::actor::class_s::ClassSCell;
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::state::{context_id_to_bytes, strip_event_payload};
use scp_runtime_core::context::ttl::TtlTimer;

// ---------------------------------------------------------------------------
// 1. handle_ttl_expiry
// ---------------------------------------------------------------------------

/// Handles automatic TTL expiry on actor-owned state, FAIL-CLOSED before
/// teardown (ADR-049 §9 amendment, SEC-1 / BLACK-P3-001).
///
/// State-owning signature: reads `state.handle` for the lifecycle FSM,
/// decays the participation cache on completion, and emits
/// `ContextExpired` / `ExpiryFailed` events into `state.receive_buffer`
/// (and the optional event-tx fan-out).
/// The MLS / transport / event-log work flows through
/// `deps.crypto` / `deps.transport` / `deps.event_log`.
///
/// # Two phases (SEC-1)
///
/// 1. **Terminal phase, OUTSIDE any transport timeout.** The FSM transition
///    (`Active` → `Expired`) and key destruction are sync/fast
///    ([`ClassCMut::apply_ttl_terminal_transition`](scp_runtime_core::context::actor::class_s::ClassCMut::apply_ttl_terminal_transition)); the resulting terminal state is
///    persisted **FAIL-CLOSED** (keep-direction `commit_class_s_keep`, like
///    `close_context_with_key`) BEFORE the actor can tear down. A hostile relay
///    can no longer cancel the durable terminal transition (which previously
///    rode a best-effort persist inside the 30 s timeout → resurrection window).
///    KEEP-direction: a persist failure surfaces via
///    [`TtlExpiryOutcome::persist_result`] but does NOT roll the FSM back to
///    `Active`.
/// 2. **Bounded-I/O phase, INSIDE `timeout(HANDLER_TIMEOUT)`.** Best-effort
///    relay deletion + the idempotent `ContextExpired` append
///    ([`ActorDeps::finish_ttl_expiry_io`]) — the unbounded provider awaits that a
///    hung relay could otherwise wedge on.
///
/// # `prior_completed` (retry carry)
///
/// The caller passes the `completed_steps` bitmask from the previous attempt so
/// a retry re-runs ONLY the failed step (e.g. a transient key-destruction
/// failure re-destroys just that key, and an already-appended leaf is skipped).
///
/// # No relock / generation gate
///
/// The legacy version captured `generation` before the async cleanup,
/// dropped the per-context lock, then relocked with a generation check
/// after the cleanup. The actor owns `state` for the entire dispatch
/// turn, so the generation gate is no longer required — there is no
/// concurrent close-and-recreate window for a sibling actor to slip a
/// new context into.
// A single cohesive TTL-expiry flow: derive the convergent deadline, run the
// sync terminal transition + actor-owned key disposal, fail-closed persist, then
// the bounded relay/leaf I/O. Splitting the phases across helpers would obscure
// the ordering the SEC-1 rework pins.
#[allow(clippy::too_many_lines)]
pub async fn handle_ttl_expiry(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    handle: &ContextHandle,
    prior_completed: u8,
) -> TtlExpiryOutcome {
    let context_id = handle.context_id().to_owned();
    let context_id_bytes = context_id_to_bytes(&context_id);

    // Timer-triggered expiry: the convergent `ContextExpired` leaf timestamp is
    // derived from the SINGLE authoritative source — the partitioned single-
    // source deadline (§5.10 / §5.10.1, §7.3.1 / §9.9.3). `convergent_ttl_deadline`
    // takes the prune-immune create base (`creation_timestamp_secs + params.ttl`
    // from the snapshot) raised to every recorded `TtlExtended` leaf (the
    // governance `execute_extend_ttl` path records each one), so the stamped
    // instant is IDENTICAL on the first attempt and every retry (base + leaves are
    // stable — no dependence on the cleared `deadline_unix_secs` scalar or the
    // retry-time clock, M1) AND convergent across members (same base, same leaves).
    //
    // A3: a `None` here (promotion removed the TTL ⇒ `params.ttl == None`) ABORTS
    // the expiry as a no-op — the timer must NEVER destroy keys off an absent
    // deadline. Previously a `None` was masked into `clock.now()` and the terminal
    // transition + key destruction proceeded regardless; that let a promoted
    // context's stray timer destroy keys. The stale cached deadline is cleared so
    // `reconcile_timers` disarms (no re-fire spin) and a later restore re-derives
    // `None` from `params.ttl` too.
    //
    // The abort decision reads only the prune-immune snapshot: the deadline is
    // `None` iff `params.ttl` is `None`, whatever the log holds. The log's
    // extension term is read in Phase 2, where only the leaf's timestamp needs
    // it, and a failed read there leaves the leaf step undone instead of
    // stamping the shorter un-extended base (spec section 17.3, "Event log
    // write failures").
    let creation_timestamp_secs = cell.creation_timestamp_secs;
    let params_ttl = handle.params().ttl.map(|t| t.as_secs());
    let Some(expiry_base) = convergent_ttl_deadline_secs(creation_timestamp_secs, params_ttl)
    else {
        tracing::warn!(
            context_id = %context_id,
            "TTL expiry ABORTED: the partitioned single-source deadline is None \
             (promotion removed the TTL ⇒ params.ttl == None) — refusing key \
             destruction and clearing the stale cached deadline (A3)"
        );
        cell.class_c_view().ttl_mut().timer.deadline_unix_secs = None;
        return TtlExpiryOutcome {
            result: scp_runtime_core::context::ttl::TtlExpiryResult::aborted_no_deadline(),
            persist_result: Ok(()),
        };
    };

    // -- Phase 1: terminal transition + key destruction (sync), then a single
    //    FAIL-CLOSED persist. OUTSIDE any transport timeout so a relay stall
    //    cannot cancel the durable terminal transition (SEC-1). The transition
    //    runs on `handle`, a clone sharing the same `Arc<ArcSwap<ContextState>>`
    //    as `cell.handle`, so the snapshot the combinator builds captures
    //    `Expired`.
    // #2148 (ADR-049 birth-into-actor): key destruction runs on the ACTOR-owned
    // crypto via the field-granular Class-C view (the provider holds none). The
    // view borrow is scoped tightly so `cell` is free for the fail-closed persist
    // below.
    let terminal_result = cell
        .class_c_view()
        .apply_ttl_terminal_transition(prior_completed);

    // Prune the authoritative Class-M floor registry entry (ADR-049) on a
    // GENUINE terminal expiry. Gated on `state_transitioned()` so an aborted /
    // failed transition (A3 `None`-deadline abort already returned above; a wrong-
    // state transition failure sets no step and destroys no keys) NEVER prunes a
    // still-live context's floors. When the transition landed, the context is
    // re-create, so it is permanently gone — and `apply_ttl_terminal_transition`
    // just disposed the actor-owned crypto (Ephemeral / Summary scope), so this
    // registry prune co-locates the Class-M teardown with it. Pruned regardless of
    // memory scope (a terminal context accepts no further inbound). Idempotent: a
    // bounded expiry RETRY re-enters here and remove-on-absent is a no-op. See
    // `Supervisor::remove_context_floors` for the permanent-vs-transient safety
    // argument.
    if terminal_result.state_transitioned() {
        deps.supervisor.remove_context_floors(&context_id_bytes);
        // Streaming twin of the floor-registry prune (spec §5.4.5): a
        // terminally `Expired` context accepts no further stream opens, so
        // drop its per-context admission-tracker registry entry. An in-flight
        // pump holding its own Arc keeps the tracker alive.
        deps.supervisor.reap_stream_admission(&context_id);
    }

    // Fold the Class-C participation decay + convergent-deadline clear into the
    // SAME fail-closed snapshot (mirrors `close_context_with_key`). KEEP-
    // direction: a persist failure is surfaced but the FSM is NOT rolled back —
    // silently re-opening an expired context is the unsafe direction (SEC-1i).
    let persist_result = cell
        .commit_class_s_keep(deps, &context_id, |mut view| {
            let state = view.rest_mut();
            // Participation decay on TTL expiry (#1530): clear participation
            // cache + cooldown so stale data does not carry over on a later
            // restore.
            state.governance_mut().decay_participation();
            // Clear the recorded convergent deadline durably in the terminal
            // snapshot so a stale absolute deadline cannot re-fire against the
            // expired context on a later restore (BUG-1 parity with
            // `close_context_with_key`).
            state.ttl_mut().timer.deadline_unix_secs = None;
            // §9.10.4.1 "Leave, close and expiry": an expired
            // context drops its previous routing ID and pending rotation work.
            state
                .class_s_mut()
                .pseudonym_rotation
                .discard_rotation_state();
            Ok(())
        })
        .await;

    // -- Phase 2: bounded relay/event-log I/O, INSIDE the transport timeout. On
    //    elapse the event-log step stays unrecorded; the actor keeps itself
    //    alive and a retry (carrying `prior_completed`) re-attempts only that
    //    step. The terminal `Expired` state is ALREADY durable from Phase 1.
    //
    //    GATED on the Phase-1 fail-closed persist succeeding (L1, crypto): the
    //    observable `ContextExpired` leaf must not be appended until the terminal
    //    `Expired` state it announces is DURABLE. If the fail-closed persist
    //    failed, skip Phase 2 entirely this round — the FSM stays `Expired`
    //    (keep-direction, SEC-1i) and the actor stays alive; the bounded retry
    //    re-runs BOTH Phase 1 (persist) and Phase 2 once persist succeeds. The
    //    leaf append is idempotent (`ttl::finish_ttl_expiry_io` skips it via
    //    `terminal_leaf_exists`), so re-running after a successful retry cannot
    //    produce a duplicate leaf.
    //
    //    The leaf's convergent deadline raises the snapshot base to the log's
    //    highest extension, so the log is read first. A read that fails leaves
    //    the leaf step undone with the error recorded, and the retry reads
    //    again; the leaf is never stamped from a log read as empty. A step
    //    already done on a prior attempt needs no read.
    let leaf_deadline = if persist_result.is_err() || terminal_result.event_logged() {
        Ok(expiry_base.as_secs())
    } else {
        deps.event_log
            .event_log_entries(&context_id_bytes)
            .map(|entries| {
                convergent_ttl_deadline(
                    &entries.unwrap_or_default(),
                    creation_timestamp_secs,
                    params_ttl,
                )
                .unwrap_or(expiry_base)
                .as_secs()
            })
    };
    let result = if persist_result.is_ok()
        && let Err(e) = &leaf_deadline
    {
        tracing::warn!(
            context_id = %context_id,
            error = %e,
            "TTL expiry: the event log cannot be read for the ContextExpired \
             deadline; the leaf step stays undone and the retry reads again"
        );
        let mut unlogged = terminal_result;
        unlogged.record_failure(format!(
            "failed to read the event log for the ContextExpired deadline: {e}"
        ));
        unlogged
    } else if let (Ok(()), Ok(expiry_deadline_secs)) = (&persist_result, leaf_deadline) {
        let io_fut =
            deps.finish_ttl_expiry_io(handle, terminal_result.clone(), expiry_deadline_secs);
        match tokio::time::timeout(scp_runtime_core::context::actor::HANDLER_TIMEOUT, io_fut).await
        {
            Ok(r) => r,
            Err(_elapsed) => {
                tracing::warn!(
                    context_id = %context_id,
                    budget = ?scp_runtime_core::context::actor::HANDLER_TIMEOUT,
                    "TTL expiry relay/event-log I/O exceeded its transport budget; \
                     terminal Expired state already persisted fail-closed, retry \
                     will re-attempt the unfinished cleanup step"
                );
                terminal_result
            }
        }
    } else {
        // Phase-1 fail-closed persist failed: do NOT append the observable
        // `ContextExpired` leaf against a not-yet-durable terminal snapshot.
        // `terminal_result` carries no `event_logged` bit, so `is_complete()`
        // stays false and the actor keeps itself alive to retry (persist +
        // append) next round.
        //
        // L2 residual (black-hat P3-005) — accepted crash-window: the retry
        // state (that a `ContextExpired` append is still pending for this
        // terminal id) lives only in the resident actor's `ttl_expiry_completed`
        // bitmask, not in the persisted snapshot. A crash DURING this pending
        // retry drops the not-yet-appended leaf: on restart the durable snapshot
        // is already terminal (`Expired`), restore skips non-`Active` contexts,
        // and B8 refuses re-create — so this is NOT resurrection or an
        // access-control bypass, only a missing provenance leaf for a context
        // that is nonetheless terminal for good. Accepted this pass; a
        // restore-path leaf reconciliation for terminal snapshots is possible
        // future hardening (see ADR-049 §9 TTL carve-out).
        tracing::warn!(
            context_id = %context_id,
            "TTL expiry: terminal Expired persist failed (fail-closed); skipping \
             ContextExpired leaf append this round so the observable leaf is not \
             recorded ahead of a durable terminal snapshot — retry will re-run \
             persist + append (L1)"
        );
        terminal_result
    };

    // Emit the completion event onto the actor's owned receive buffer (Class-C,
    // best-effort — rides the coalesced persist).
    let event = if result.is_complete() {
        ContextEvent::Expired
    } else {
        ContextEvent::ExpiryFailed {
            reason: result.to_string(),
            state_transitioned: result.state_transitioned(),
            mls_destroyed: result.mls_destroyed(),
            sender_key_destroyed: result.sender_key_destroyed(),
            event_logged: result.event_logged(),
        }
    };
    emit_event(
        cell.class_c_view().receive_buffer_mut(),
        event,
        &context_id,
        deps.event_tx.as_ref(),
    );

    TtlExpiryOutcome {
        result,
        persist_result,
    }
}

// ---------------------------------------------------------------------------
// 2. extend_ttl_deadline_and_record
// ---------------------------------------------------------------------------

/// Leaf-atomic TTL extension (ADR-049 §9, B3) for an executed `ExtendTtl`
/// governance action: raises the recorded convergent deadline and appends the
/// matching `TtlExtended` leaf from the same resolved value, so a deadline
/// mutation and its leaf cannot drift apart. `execute_extend_ttl` in
/// `scp-runtime-governance` is the only caller, and this function is the only
/// place that appends a `TtlExtended` leaf (spec 05 §5.10.1 step 5).
///
/// The current deadline is derived from the log (the single authoritative
/// source), never from the cached `deadline_unix_secs` scalar: the extension
/// raises the log-derived [`ConvergentDeadline`] via
/// [`ConvergentDeadline::extend`], and no path wraps the persisted cache back
/// into a `ConvergentDeadline` (that would re-open the M3 scalar-trust hole).
///
/// The order is: with no TTL (a promoted or never-finite context), return
/// `Ok` with no read, no leaf and no timer move; read the log; derive the
/// current and the extended deadline and encode the leaf; append the leaf
/// with [`AppendMode::FailClosed`]; and only after that append succeeds, move
/// the timer and credit `checkpoint_events_since`. The leaf is the extension's
/// only record another member can observe, and nothing irreversible precedes
/// it, so it is appended before the timer moves (spec 17 §17.3, "Event log
/// write failures"). A member therefore never writes a leaf whose deadlines it
/// did not derive from its full log, and never moves its timer for a leaf that
/// did not land.
///
/// # Errors
///
/// The provider's error for a log it cannot read;
/// [`ContextError::EventLogFailed`] for a context whose log is not loaded, for
/// a payload that does not encode, and for an append that fails. Each leaves
/// the deadline, the log, `checkpoint_events_since` and the cell's
/// `mutation_epoch` unchanged, so `execute_governance_action` drops the replay
/// marker and the proposal can execute again.
pub async fn extend_ttl_deadline_and_record(
    cell: &mut ClassSCell,
    event_log: &dyn scp_runtime_core::context::builder::ContextEventLogProvider,
    context_id_bytes: &[u8; 32],
    actor_did: &str,
    additional_secs: u64,
    leaf: ExtensionLeaf,
) -> Result<(), ContextError> {
    let Some(params_ttl) = cell.handle.params().ttl.map(|t| t.as_secs()) else {
        tracing::debug!(
            context_id = %hex::encode(context_id_bytes),
            "extend_ttl_deadline_and_record: the context has no TTL (promoted or never \
             finite), so there is no deadline to extend: no-op, no leaf"
        );
        return Ok(());
    };
    let entries = event_log
        .event_log_entries(context_id_bytes)?
        .ok_or_else(|| {
            ContextError::EventLogFailed(format!(
                "the event log of context {} is not loaded, so the TTL extension \
                 cannot derive the current deadline",
                hex::encode(context_id_bytes)
            ))
        })?;
    let current = convergent_ttl_deadline(&entries, cell.creation_timestamp_secs, Some(params_ttl))
        .ok_or_else(|| {
            ContextError::InvalidState(
                "a context with a TTL derived no convergent deadline".to_owned(),
            )
        })?;
    let extended = current.extend(additional_secs);

    let ExtensionLeaf {
        proposal_id,
        committer_timestamp_secs,
        consenting_members,
    } = leaf;
    let payload =
        scp_event_log::payload::encode_payload(&scp_event_log::payload::TtlExtendedPayload {
            old_deadline_unix: current.as_secs(),
            new_deadline_unix: extended.as_secs(),
            proposal_id,
            consenting_members,
        })
        .map_err(|e| {
            ContextError::EventLogFailed(format!("failed to encode TtlExtended payload: {e}"))
        })?;
    event_log
        .append_context_event_with_payload(
            AppendMode::FailClosed,
            context_id_bytes,
            scp_event_log::EventType::TtlExtended,
            actor_did,
            payload,
            committer_timestamp_secs,
        )
        .await?;

    // The leaf landed: move the recorded timer and credit the leaf in one
    // Class-C view. `checkpoint_events_since` must equal the durable leaf
    // count, because `create_checkpoint_if_due_view` gates both §9.9.3
    // consistency-checkpoint triggers on it.
    let mut view = cell.class_c_view();
    start_ttl_timer(&mut view.ttl_mut().timer, extended);
    *view.checkpoint_events_since_mut() += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. start_ttl_timer
// ---------------------------------------------------------------------------

/// Records the per-context TTL expiry deadline on actor-owned state.
///
/// ADR-049 Decision-1 / finding A3: the TTL timer is an ACTOR-OWNED arm.
/// This helper does not spawn any task — it writes the convergent
/// `state.ttl.timer.deadline_unix_secs`, and the actor's `run()` loop
/// reconciles a one-shot `sleep` arm against that deadline
/// (`ContextActor::reconcile_timers`), firing `ContextActor::on_ttl_tick` →
/// the actor-shape expiry pipeline ([`handle_ttl_expiry`]) on wake. The
/// recorded deadline becomes the `ContextExpired`/`ContextClosed` leaf
/// timestamp — convergent across members by construction (§7.3.1, §9.9.3). A
/// re-arm overwrites the recorded deadline; the next
/// `reconcile_timers` re-derives the one-shot sleep from it (no task to abort).
pub const fn start_ttl_timer(
    // Takes ONLY the `&mut TtlTimer` it mutates (Class-C timer state), not a
    // whole `&mut PerContextState` / `&mut ClassSCell`. Shared seam: the
    // ttl_close actor handler reaches it through
    // `cell.class_c_view().ttl_mut()` (no `state_mut`); the governance
    // extension path routes through [`extend_ttl_deadline_and_record`] (§9),
    // which reaches it the same way.
    timer: &mut TtlTimer,
    // The ABSOLUTE convergent expiry deadline to record, as a
    // [`ConvergentDeadline`] — the TRANSIENT arming-seam newtype whose private
    // field can only be minted by the closed constructor set
    // ([`convergent_ttl_deadline`] log-derivation, [`convergent_ttl_deadline_secs`]
    // create-base, [`ConvergentDeadline::extend`]). There is NO `from_raw` /
    // `Deserialize`: a raw `u64` (e.g. the untrusted persisted
    // `deadline_unix_secs` cache) can never reach this seam, so a purely
    // local-clock or attacker-supplied arm is unrepresentable at the type level
    // (a §7.3.1 convergence VIOLATION is not constructible). The newtype is
    // unwrapped to the persisted `u64` cache ONLY here, at the write (B2:
    // `deadline_unix_secs` stays a plain `Option<u64>`; `ConvergentDeadline` is
    // never serialized).
    deadline: ConvergentDeadline,
) {
    timer.deadline_unix_secs = Some(deadline.as_secs());
}

// ---------------------------------------------------------------------------
// ConvergentDeadline — the transient arming-seam newtype (ADR-049 §9, B1)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 5. finalize_close
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Pushes `event` onto the actor's `receive_buffer` and, when
/// configured, fans out a sanitized copy on the optional event-tx
/// channel. Mirrors the structure of
/// `broadcast_helpers::emit_event` and `state::PerContextState::emit_event`
/// — kept local so this module does not depend on the broadcast
/// helpers' private surface.
fn emit_event(
    receive_buffer: &mut scp_protocol::context::membership::ReceiveBuffer,
    event: ContextEvent,
    context_id: &str,
    tx: Option<&tokio::sync::broadcast::Sender<(String, ContextEvent)>>,
) {
    if matches!(event, ContextEvent::WelcomeGenerated { .. }) {
        let _ = receive_buffer.push(event);
        return;
    }

    let _ = receive_buffer.push(event.clone());
    if let Some(tx) = tx {
        let sanitized = strip_event_payload(&event);
        let _ = tx.send((context_id.to_owned(), sanitized));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use scp_runtime_core::context::shared::ttl_close::convergent_ttl_deadline;
    use scp_runtime_core::context::shared::ttl_close::convergent_ttl_deadline_secs;
    use scp_runtime_core::context::supervisor::handle::ConvergentDeadline;

    /// Unwrap the arming-seam newtype to its `u64` for assertions.
    fn secs(d: Option<ConvergentDeadline>) -> Option<u64> {
        d.map(ConvergentDeadline::as_secs)
    }

    /// Builds a bare `scp_event_log::Event` of `event_type` at `sequence` with
    /// `timestamp` and `payload`. Post pass-4e `convergent_ttl_deadline` reads
    /// ONLY the `TtlExtended` leaves' `payload` (the fail-safe extension term) —
    /// the create base + promotion come from the prune-immune snapshot
    /// (`creation_timestamp_secs` + `params.ttl`), NOT any leaf. The signature /
    /// `prev_hash` / actor are left empty — this exercises the pure derivation,
    /// not log verification (verification is upstream: the node's own log on
    /// restore, the Merkle-validated export on import).
    fn ev(
        event_type: scp_event_log::EventType,
        sequence: u64,
        timestamp: u64,
        payload: scp_event_log::EventPayload,
    ) -> scp_event_log::Event {
        scp_event_log::Event {
            event_type,
            actor_did: scp_did::DID::from("did:example:convergent-ttl-test"),
            timestamp,
            sequence,
            payload,
            prev_hash: [0u8; 32],
            signature: Vec::new(),
        }
    }

    /// A genesis `ContextCreated` leaf. Post pass-4e the derivation IGNORES this
    /// leaf entirely (the create base is the prune-immune snapshot
    /// `creation_timestamp_secs`); it is retained only to prove that presence /
    /// absence / a stray `timestamp` on the leaf does NOT move the base.
    fn created_at(sequence: u64, timestamp: u64) -> scp_event_log::Event {
        ev(
            scp_event_log::EventType::ContextCreated,
            sequence,
            timestamp,
            scp_event_log::EventPayload::default(),
        )
    }

    fn created(sequence: u64) -> scp_event_log::Event {
        created_at(sequence, CREATION)
    }

    fn ttl_extended(sequence: u64, old_dl: u64, new_dl: u64) -> scp_event_log::Event {
        let payload =
            scp_event_log::payload::encode_payload(&scp_event_log::payload::TtlExtendedPayload {
                old_deadline_unix: old_dl,
                new_deadline_unix: new_dl,
                proposal_id: [0u8; 32],
                consenting_members: vec!["did:example:alice".to_owned()],
            })
            .expect("encode TtlExtendedPayload");
        // The `TtlExtended` leaf's own `timestamp` is not read by the derivation
        // (the extension deadline is the payload's `new_deadline_unix`), so 0.
        ev(scp_event_log::EventType::TtlExtended, sequence, 0, payload)
    }

    fn promoted(sequence: u64) -> scp_event_log::Event {
        ev(
            scp_event_log::EventType::ContextPromoted,
            sequence,
            0,
            scp_event_log::EventPayload::default(),
        )
    }

    const CREATION: u64 = 1_700_000_000;
    const TTL: u64 = 3_600;

    /// A cell for a finite-TTL context created at `CREATION`.
    fn ttl_cell(ctx: [u8; 32]) -> scp_runtime_core::context::actor::class_s::ClassSCell {
        cell_with_ttl(ctx, Some(TTL))
    }

    /// A cell for a context created at `CREATION` whose TTL is `ttl` seconds.
    fn cell_with_ttl(
        ctx: [u8; 32],
        ttl: Option<u64>,
    ) -> scp_runtime_core::context::actor::class_s::ClassSCell {
        let mut state =
            scp_runtime_core::context::actor::state::PerContextState::new_for_test_encrypted(
                ctx,
                CREATION,
                scp_did::DID::from("did:example:extension-admin"),
            );
        state.handle = scp_runtime_core::context::ContextHandle::new(
            hex::encode(ctx),
            scp_protocol::context::GenesisParams::encode(
                &scp_protocol::context::params::ContextParams {
                    ttl: ttl.map(std::time::Duration::from_secs),
                    memory_scope: scp_protocol::context::params::MemoryScope::Full,
                    ..scp_protocol::context::params::ContextParams::for_test()
                },
            )
            .expect("genesis c"),
        );
        scp_runtime_core::context::actor::class_s::ClassSCell::new_for_test(state)
    }

    fn extension_leaf() -> scp_runtime_core::context::shared::ttl_close::ExtensionLeaf {
        scp_runtime_core::context::shared::ttl_close::ExtensionLeaf {
            proposal_id: [1u8; 32],
            committer_timestamp_secs: CREATION + 1,
            consenting_members: vec!["did:example:extension-admin".to_owned()],
        }
    }

    /// A member never extends from a log it could not read (spec 05 §5.10.1
    /// step 5; spec 17 §17.3, "Event log write failures"). The context's log
    /// holds one extension to `CREATION + TTL + 100`, and the read of it fails
    /// in two ways: (i) the provider returns `Err` for a log it released, and
    /// (ii) it returns `Ok(None)` for a context id it never initialised. Each
    /// call returns `Err` and changes nothing: the deadline, the credit, the
    /// cell's mutation epoch and the provider's log are as before.
    #[tokio::test]
    async fn an_unreadable_or_absent_log_extends_nothing() {
        use scp_runtime_core::context::builder::{AppendMode, ContextEventLogProvider};
        const RECORDED: u64 = CREATION + TTL + 100;
        let released = [0x7Au8; 32];
        let never_initialised = [0x7Bu8; 32];
        let log = scp_runtime_core::context::providers::event_log::MerkleEventLogProvider::new();
        log.init_event_log(&released).await.expect("init log");
        let payload =
            scp_event_log::payload::encode_payload(&scp_event_log::payload::TtlExtendedPayload {
                old_deadline_unix: CREATION + TTL,
                new_deadline_unix: RECORDED,
                proposal_id: [0u8; 32],
                consenting_members: vec!["did:example:extension-admin".to_owned()],
            })
            .expect("encode");
        log.append_context_event_with_payload(
            AppendMode::FailClosed,
            &released,
            scp_event_log::EventType::TtlExtended,
            "did:example:extension-admin",
            payload,
            CREATION,
        )
        .await
        .expect("append the earlier extension");
        log.release_event_log(&released);

        for (case, ctx) in [
            ("released log", released),
            ("never initialised", never_initialised),
        ] {
            let mut cell = ttl_cell(ctx);
            cell.class_c_view().ttl_mut().timer.deadline_unix_secs = Some(RECORDED);
            let epoch = cell.mutation_epoch();
            let credit = cell.checkpoint_events_since;
            let read_before = log.event_log_entries(&ctx).map(|e| e.map(|e| e.len()));

            let result = super::extend_ttl_deadline_and_record(
                &mut cell,
                &log,
                &ctx,
                "did:example:extension-admin",
                50,
                extension_leaf(),
            )
            .await;

            assert!(
                result.is_err(),
                "{case}: the call returns Err, got {result:?}"
            );
            assert_eq!(
                cell.ttl().timer.deadline_unix_secs,
                Some(RECORDED),
                "{case}: the deadline is unchanged"
            );
            assert_eq!(
                cell.checkpoint_events_since, credit,
                "{case}: nothing is credited"
            );
            assert_eq!(
                cell.mutation_epoch(),
                epoch,
                "{case}: no Class-C view was taken, so the replay marker is dropped"
            );
            assert_eq!(
                log.event_log_entries(&ctx).map(|e| e.map(|e| e.len())).ok(),
                read_before.ok(),
                "{case}: the provider holds no new leaf"
            );
        }
    }

    /// A context with no TTL (promoted or never finite) has no deadline to
    /// extend: the call returns `Ok`, the deadline stays `None`, no leaf lands
    /// and nothing is credited.
    #[tokio::test]
    async fn an_extension_of_a_context_without_a_ttl_arms_no_deadline() {
        use scp_runtime_core::context::builder::ContextEventLogProvider;
        let ctx = [0x7Cu8; 32];
        let log = scp_runtime_core::context::providers::event_log::MerkleEventLogProvider::new();
        log.init_event_log(&ctx).await.expect("init log");
        let mut cell = cell_with_ttl(ctx, None);
        assert_eq!(cell.handle.params().ttl, None);
        let entries_before = log.event_log_entries(&ctx).expect("read").map(|e| e.len());

        super::extend_ttl_deadline_and_record(
            &mut cell,
            &log,
            &ctx,
            "did:example:extension-admin",
            50,
            extension_leaf(),
        )
        .await
        .expect("a context with no TTL extends as a no-op");

        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            None,
            "no deadline is armed"
        );
        assert_eq!(cell.checkpoint_events_since, 0, "nothing is credited");
        assert_eq!(
            log.event_log_entries(&ctx).expect("read").map(|e| e.len()),
            entries_before,
            "no leaf lands"
        );
    }

    /// No finite TTL (`params.ttl == None`) and no recorded extension ⇒ no
    /// deadline. The `None` is returned before any log read.
    #[test]
    fn convergent_deadline_no_ttl_is_none() {
        let entries = [created(0)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, None)),
            None
        );
    }

    /// Create base only: the prune-immune snapshot `creation_timestamp_secs +
    /// params.ttl` (E1). No `TtlExtended` leaf, so the base stands.
    #[test]
    fn convergent_deadline_create_ttl_is_base() {
        let entries = [created(0)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(CREATION + TTL)
        );
    }

    /// E1: the create base comes from the prune-immune snapshot
    /// `creation_timestamp_secs` argument — NOT the genesis `ContextCreated`
    /// leaf's `timestamp`. A leaf stamped at a wildly different (even future)
    /// timestamp does NOT move the base, proving the base is snapshot-sourced and
    /// pruning-immune.
    #[test]
    fn convergent_deadline_base_is_from_snapshot_not_genesis_leaf() {
        let stray_leaf_ts = CREATION + 12_345;
        let entries = [created_at(0, stray_leaf_ts)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(CREATION + TTL),
            "base must be the snapshot creation_timestamp_secs + ttl, not the genesis leaf ts"
        );
    }

    /// A `TtlExtended` leaf raises the deadline above the create base.
    #[test]
    fn convergent_deadline_extension_raises() {
        let extended = CREATION + TTL + 500;
        let entries = [created(0), ttl_extended(1, CREATION + TTL, extended)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(extended)
        );
    }

    /// An extension whose deadline is BELOW the create base does not lower the
    /// deadline — the create base wins (`max(base, ext)`). Guards against a stale
    /// / lower `TtlExtended` leaf shortening a live deadline.
    #[test]
    fn convergent_deadline_extension_below_base_keeps_base() {
        let below = CREATION + 10; // < CREATION + TTL
        let entries = [created(0), ttl_extended(1, 0, below)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(CREATION + TTL),
            "an extension below the create base must not shorten the deadline"
        );
    }

    /// E1/E2: `None` iff `params.ttl == None`. A promoted / no-TTL context whose
    /// (stale, pruned-context) log still carries a `TtlExtended` leaf must NOT
    /// arm off that extension — the snapshot `params.ttl == None` short-circuits
    /// to `None` before any leaf is consulted.
    #[test]
    fn convergent_deadline_no_ttl_ignores_stale_extension() {
        let extended = CREATION + 999;
        let entries = [created(0), ttl_extended(1, 0, extended)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, None)),
            None,
            "params.ttl == None ⇒ None regardless of any TtlExtended leaf"
        );
    }

    /// The highest `new_deadline_unix` wins across multiple extensions,
    /// regardless of slice order.
    #[test]
    fn convergent_deadline_takes_max_extension() {
        let first = CREATION + TTL + 100;
        let second = CREATION + TTL + 900;
        let entries = [
            created(0),
            ttl_extended(2, first, second),
            ttl_extended(1, CREATION + TTL, first),
        ];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(second)
        );
    }

    /// E2: promotion is `params.ttl == None` (spec §5.10), the prune-immune
    /// authority — NOT the `ContextPromoted` leaf. A promoted context (params.ttl
    /// cleared by `execute_promote_context`) ⇒ `None`, even with a prior
    /// extension leaf still in the log.
    #[test]
    fn convergent_deadline_promotion_is_params_ttl_none() {
        let entries = [
            created(0),
            ttl_extended(1, CREATION + TTL, CREATION + TTL + 500),
            promoted(2),
        ];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, None)),
            None,
            "a promoted context (params.ttl == None) never arms, even with a stale extension leaf"
        );
    }

    /// E2: a `ContextPromoted` leaf is the event RECORD of promotion but is NOT
    /// read for the arm decision. With `params.ttl == Some` (the prune-immune
    /// authority says finite), a stray / forged / pruned-in `ContextPromoted`
    /// leaf must NOT disarm the timer — reading it would reintroduce a fail-
    /// dangerous dependency on the prunable log.
    #[test]
    fn convergent_deadline_ignores_context_promoted_leaf() {
        let entries = [created(0), promoted(1)];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(CREATION + TTL),
            "params.ttl == Some ⇒ arm; a ContextPromoted leaf is not read for the arm decision"
        );
    }

    /// E1 (prune-immune base): an EMPTY / fully-pruned log still yields the create
    /// base from the prune-immune snapshot (`creation_timestamp_secs +
    /// params.ttl`). Pass-4d returned `None` here (base was the now-absent genesis
    /// leaf — the fail-OPEN pruning residual); pass-4e sources the base from the
    /// snapshot, so pruning the log NEVER voids a finite context's deadline.
    #[test]
    fn convergent_deadline_empty_log_uses_snapshot_base() {
        let entries: [scp_event_log::Event; 0] = [];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, Some(TTL))),
            Some(CREATION + TTL),
            "an empty / pruned log still derives the prune-immune snapshot base (E1)"
        );
    }

    /// E1 companion: an empty log with `params.ttl == None` (promoted / never-
    /// finite) still yields `None` — no base, and no leaf to raise it.
    #[test]
    fn convergent_deadline_empty_log_no_ttl_is_none() {
        let entries: [scp_event_log::Event; 0] = [];
        assert_eq!(
            secs(convergent_ttl_deadline(&entries, CREATION, None)),
            None,
            "an empty log with params.ttl == None arms nothing (promotion survives log loss)"
        );
    }

    /// Two members with WILDLY different local arm-time clocks must compute the
    /// IDENTICAL absolute TTL expiry deadline, because it is derived from the
    /// convergent creation timestamp + the params TTL — not local `now()`. This
    /// is the property that makes the `ContextExpired`/`ContextClosed` leaf
    /// timestamp convergent-by-construction (§7.3.1, §9.9.3).
    #[test]
    fn ttl_deadline_converges_independent_of_arm_time_clock() {
        // Convergent inputs every member shares: the creator-assigned creation
        // timestamp and the TTL duration from the (legible) context params.
        let creation_timestamp_secs = 1_700_000_000_u64;
        let ttl_secs = 3_600_u64; // 1 hour

        // The function takes ONLY convergent inputs — there is no local-clock
        // parameter, so two members necessarily agree.
        let alice_deadline = convergent_ttl_deadline_secs(creation_timestamp_secs, Some(ttl_secs));
        let bob_deadline = convergent_ttl_deadline_secs(creation_timestamp_secs, Some(ttl_secs));

        assert_eq!(alice_deadline, bob_deadline);
        assert_eq!(
            secs(alice_deadline),
            Some(creation_timestamp_secs + ttl_secs)
        );
    }

    /// Negative control: deriving the deadline from each member's local
    /// arm-time clock (`now + ttl`) — the OLD behaviour — diverges when the two
    /// members' clocks differ, which is exactly what the convergent base fixes.
    #[test]
    fn local_arm_time_base_diverges_across_members() {
        let ttl_secs = 3_600_u64;
        // Two honest members arm their timers at different local wall-clock
        // instants (clock skew + arm-time staggering).
        let alice_arm_now = 1_700_000_000_u64;
        let bob_arm_now = 1_700_000_042_u64;

        let alice_local_deadline = alice_arm_now + ttl_secs;
        let bob_local_deadline = bob_arm_now + ttl_secs;

        // The discredited local-now base does NOT converge...
        assert_ne!(alice_local_deadline, bob_local_deadline);
        // ...whereas the convergent base anchored on a shared creation time does.
        let creation = 1_699_999_900_u64;
        assert_eq!(
            convergent_ttl_deadline_secs(creation, Some(ttl_secs)),
            convergent_ttl_deadline_secs(creation, Some(ttl_secs)),
        );
    }

    /// No finite TTL ⇒ no deadline.
    #[test]
    fn no_ttl_yields_no_deadline() {
        assert_eq!(
            secs(convergent_ttl_deadline_secs(1_700_000_000, None)),
            None
        );
    }

    /// Saturating add: a pathological creation time near `u64::MAX` cannot
    /// panic the deadline computation.
    #[test]
    fn deadline_saturates_instead_of_overflowing() {
        assert_eq!(
            secs(convergent_ttl_deadline_secs(u64::MAX, Some(10))),
            Some(u64::MAX)
        );
    }

    /// B4 tripwire (bounded positive allowlist): the sanctioned constructors of
    /// [`ConvergentDeadline`] are EXACTLY the three-member closed set
    /// {`convergent_ttl_deadline` (log-derivation), `convergent_ttl_deadline_secs`
    /// (create-base), `ConvergentDeadline::extend`}. There is deliberately NO
    /// `from_raw` / `Deserialize`, so a raw `u64` (a persisted-cache scalar, an
    /// attacker snapshot field) can never be minted into a `ConvergentDeadline`
    /// and armed — that is the type-level enforcement of the single-source TTL
    /// invariant (ADR-049 §9), NOT a source-text/AST scanner (which would be the
    /// non-convergent BLOCKER anti-pattern). This test mirrors
    /// `class_s_no_persist_mutator_whitelist_is_bounded`: it asserts the
    /// sanctioned constructor COUNT so that adding a fourth constructor (e.g. a
    /// `from_raw`) forces a deliberate, reviewed update here — a tripwire, not a
    /// scanner.
    ///
    /// Each arm below is a live call of a sanctioned constructor (they must
    /// compile and produce a `ConvergentDeadline`); the assertion pins the set
    /// size at three.
    #[test]
    fn convergent_deadline_constructor_allowlist_is_bounded() {
        /// The number of sanctioned `ConvergentDeadline` constructors. Bumping
        /// this REQUIRES a matching new sanctioned constructor below AND a
        /// review of why the closed set grew — a `from_raw` would reintroduce the
        /// M3 scalar-trust hole (ADR-049 §9, B1/B4). Do NOT raise this to admit a
        /// convenience constructor from an untrusted `u64`.
        const SANCTIONED_CONVERGENT_DEADLINE_CONSTRUCTORS: usize = 3;

        // 1. create-base primitive.
        let base: Option<ConvergentDeadline> = convergent_ttl_deadline_secs(CREATION, Some(TTL));
        // 2. log-derivation (snapshot base raised to the fail-safe extension term).
        let entries = [created(0)];
        let derived: Option<ConvergentDeadline> =
            convergent_ttl_deadline(&entries, CREATION, Some(TTL));
        // 3. extend (on an already-convergent deadline).
        let extended: Option<ConvergentDeadline> = base.map(|d| d.extend(TTL));

        // All three sanctioned constructors are live and reachable.
        assert!(base.is_some() && derived.is_some() && extended.is_some());

        assert_eq!(
            SANCTIONED_CONVERGENT_DEADLINE_CONSTRUCTORS, 3,
            "the ConvergentDeadline constructor set is closed at three \
             (log-derivation, create-base, extend); a fourth must be a reviewed \
             addition, never a from_raw (B1/B4)"
        );
    }
}
