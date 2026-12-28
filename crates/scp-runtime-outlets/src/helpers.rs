//! Outlet helpers -- actor-shape signatures
//! (ADR-049 Phase 2A.4 + Phase 2A finalization, `outlet` domain).
//!
//! # Purpose
//!
//! This module hosts outlet-domain helpers that actor handlers call with
//! actor-owned state (`&mut PerContextState`). Two surfaces live here:
//!
//! 1. The hard-rate-limit consume / refund helpers
//!    ([`try_consume_hard_rate_limit`], [`refund_hard_rate_limit`]).
//! 2. The economy-pipeline split for outlet invocation
//!    ([`reserve_outlet_economy`], [`settle_outlet_economy_capture`],
//!    [`rollback_outlet_economy`]) plus the supervisor-side orchestrator
//!    [`scp_runtime_core::context::shared::outlets::invoke_outlet_with_economy`].
//!
//! # The `invoke_outlet_with_economy` actor split (Phase 2A finalization)
//!
//! The legacy `invoke_outlet_with_economy` ran the entire economy pipeline
//! under the `contexts` `DashMap` mutex (Phase 1 reserve), dropped the
//! lock, ran the executor off-lock (Phase 2), then re-locked for
//! post-invocation bookkeeping (Phase 3). ADR-049 deletes the `DashMap`,
//! so per-context state now lives ONLY inside the per-context actor.
//!
//! The outlet executor is a non-`Send` generic `FnOnce` closure (FFI
//! bridges supply GIL-bound / JS-bound closures) that cannot cross the
//! actor mailbox. The economy bookkeeping, by contrast, is `Send` and
//! mutates owned [`PerContextState`](scp_runtime_core::context::actor::state::PerContextState). The split therefore runs:
//!
//! - **Phase 1 (reserve)** — [`reserve_outlet_economy`] runs INSIDE the
//!   actor handler ([`OutletsCommand::ReserveOutletEconomy`](scp_runtime_core::context::actor::commands::OutletsCommand::ReserveOutletEconomy)) on
//!   `&mut PerContextState`. It consumes the hard rate limit, records the
//!   velocity entry, runs the economy pre-check, deducts budget,
//!   authorizes the payment escrow, and returns a `Send`
//!   [`OutletEconomyReservation`] (context handle + role-state snapshot +
//!   the in-flight [`OutletEconomyTicket`]).
//! - **Phase 2 (execute)** — the supervisor-side orchestrator
//!   [`scp_runtime_core::context::shared::outlets::invoke_outlet_with_economy`] runs the non-`Send` executor through
//!   `scp_runtime_core::context::outlets::invoke::invoke_outlet_execute_and_validate` BETWEEN the two mailbox
//!   round-trips. No lock is held; the actor is free to process other
//!   commands.
//! - **Phase 3 (settle)** — on executor success
//!   [`settle_outlet_economy_capture`] runs inside the actor
//!   ([`OutletsCommand::SettleOutletEconomy`](scp_runtime_core::context::actor::commands::OutletsCommand::SettleOutletEconomy)) to perform post-invocation
//!   bookkeeping + consequence enforcement + payment capture; on
//!   executor failure [`rollback_outlet_economy`] voids the escrow and
//!   reverses budget / velocity / rate-limit.
//!
//! Splitting reserve/execute/settle keeps state mutation actor-exclusive
//! (the actor processes one command at a time) while letting the
//! non-`Send` closure run on the supervisor — which is exactly the
//! off-lock-executor invariant the legacy lock-split protected, expressed
//! in the actor model.

use scp_protocol::trust::caveats::InvocationCaveatBinding;
use scp_runtime_core::context::shared::outlets::{
    OutletEconomyReservation, OutletEconomyTicket, OutletSettleOutcome, OutletSettleRequest,
    SCP_OUTLET_6089_MARKER, StreamEconomyReservation, authorize_and_capture_stream_billed,
    invocation_error_to_context, rollback_outlet_economy,
};
use std::collections::HashMap;

use scp_did::DID;
use scp_protocol::context::ContextError;
use scp_protocol::context::ContextState;
use scp_protocol::context::outlets::guard::{
    CounterVerdict, GuardDenial, GuardDetail, GuardInput, GuardLayer, Invocation, PresentedCaveats,
    RateExhausted, ValueVerdict, evaluate_all_layers,
};
use scp_protocol::context::outlets::interface::{OutboundPolicy, RateVerdict};
use scp_protocol::economy::policy::ObservableMetrics;
use scp_protocol::economy::types::{Amount, PaymentAdapterRef};
use scp_protocol::trust::CaveatKind;
use scp_protocol::trust::caveat_counters::StagedCounters;
use scp_runtime_core::context::ContextHandle;
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::domains::{ReserveOutletEconomyRequest, ReservePath};
use scp_runtime_core::context::outlets::invoke::{
    InvocationError, OutletEconomyContext, outlet_action_cost, post_outlet_invocation_bookkeeping,
};
use scp_runtime_core::context::shared::outlets::ReserveOutletError;
use scp_runtime_types::economy::adapter::PaymentReceipt;

// ---------------------------------------------------------------------------
// try_consume_hard_rate_limit (actor-handler entry point)
// ---------------------------------------------------------------------------

/// Async hard-rate-limit consume for a live context actor.
///
/// Returns `true` if a token was consumed and `false` when the sender is
/// over budget. Unknown-context pass-through remains in the supervisor
/// shim fallback; once a command reaches this helper, the context actor
/// already owns the target [`PerContextState`](scp_runtime_core::context::actor::state::PerContextState).
#[must_use]
pub fn try_consume_hard_rate_limit(
    mut view: scp_runtime_core::context::actor::class_s::ClassCMut<'_>,
    did: &DID,
    now_secs: u64,
) -> bool {
    view.governance_class_c_mut()
        .hard_rate_limit_mut()
        .try_consume(did, now_secs)
}

// ---------------------------------------------------------------------------
// refund_hard_rate_limit (actor-handler entry point)
// ---------------------------------------------------------------------------

/// Refund one hard-rate-limit token for a live context actor.
///
/// Unknown-context no-op behavior remains in the supervisor shim
/// fallback; the actor path only runs after mailbox lookup succeeds.
pub fn refund_hard_rate_limit(
    mut view: scp_runtime_core::context::actor::class_s::ClassCMut<'_>,
    did: &DID,
) {
    view.governance_class_c_mut()
        .hard_rate_limit_mut()
        .refund(did);
}

// ---------------------------------------------------------------------------
// ManagedOutletInvocationOutput
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// OutletEconomyTicket — the in-flight economy bookkeeping bundle
// ---------------------------------------------------------------------------

fn commit_outlet_economy_ticket(mut ticket: OutletEconomyTicket) -> Option<Amount> {
    ticket.consumed = true;
    ticket.needs_hard_rate_limit_refund = false;
    ticket.deducted_cost
}

/// Reverse a cross-context saga's caller-side Prepare-A reservation.
///
/// The reservation is read from its
/// durable [`CallerReservationRecord`](scp_runtime_core::context::supervisor::saga_prepared_state::CallerReservationRecord) (spec §6.2.4 "Reservation release on
/// every terminal path"), used EXCLUSIVELY by the crash-recovery abort path
/// (`Abort { None }`) where the in-memory RAII carrier died with the crash.
/// (The LIVE `Abort { Some }` and Commit-A paths reverse via the carrier
/// through [`scp_runtime_core::context::shared::outlets::rollback_outlet_economy_generation_checked`], NOT this function — so
/// this is the crash-recovery-only path and has exactly one production caller.)
///
/// Reverses the local budget / velocity / hard-rate-limit AND voids the
/// external escrow UNCONDITIONALLY — it does NOT gate on `state.generation`. On
/// the crash-recovery path the record AND the deductions it reverses are
/// rehydrated from ONE consistent Class-S snapshot into the SAME context's
/// restored state (`restore_context`), and the restored actor is routed by
/// `context_id` to the correct caller context (`record.actor_did` keys the very
/// trackers being reversed). A spawn-generation comparison here is therefore a
/// FALSE mismatch: every spawn — including a crash-recovery respawn — stamps a
/// fresh monotonic `state.generation` via `spawn_generation.fetch_add(1) + 1`
/// (resetting to 0 on a fresh process), while the restored record carries the
/// PRE-CRASH generation, so `record.generation != state.generation` ALWAYS
/// holds post-restart. Gating the refund on it would SKIP the local reversal on
/// every real restart and leave the caller durably over-charged on
/// budget / velocity / hard-rate-limit (the matching deductions are rehydrated
/// from the same snapshot) — exactly the over-charge this record exists to
/// close.
///
/// The confused-deputy concern the generation check addresses — a DIFFERENT
/// instance replacing the state between reserve and settle — belongs to the
/// LIVE reserve→settle race, which the carrier path
/// ([`scp_runtime_core::context::shared::outlets::rollback_outlet_economy_generation_checked`]) handles. It does not apply
/// here: there is no "replaced instance" on the crash path, only the same
/// context's state restored from its own consistent snapshot. Routing by
/// `context_id` and keying every reversal by `record.actor_did` is what
/// guarantees this writes only this actor's OWNED bookkeeping.
///
/// Always returns `true` (a present record on this path always drives a local
/// reversal); the caller folds that into its Class-S fail-closed persist
/// decision exactly as it does for a carrier rollback.
pub async fn reverse_caller_reservation_record(
    mut view: scp_runtime_core::context::actor::class_s::ClassCMut<'_>,
    deps: &ActorDeps,
    record: &scp_runtime_core::context::supervisor::saga_prepared_state::CallerReservationRecord,
) -> bool {
    // External escrow void is always safe (and required to avoid a leak): the
    // payment hold authorized at Prepare-A is real and external to any actor
    // instance. MUST be idempotent across a recovery re-drive — a persist
    // failure after this void leaves the record durable, so the next recovery
    // sweep voids the SAME `PaymentAuthorization` again (the same assumption
    // the carrier's `void_external_and_consume` already relies on).
    if let (Some(adapter), Some(auth)) = (
        deps.payment_adapter.as_ref(),
        record.escrow_authorization.as_ref(),
    ) && let Err(e) = adapter.void_dyn(auth).await
    {
        tracing::warn!(
            actor_did = %record.actor_did,
            "failed to void caller cross-context saga payment escrow on crash-recovery abort: {e}"
        );
    }

    // Reverse this restored actor's OWNED economy bookkeeping (Class-C governance
    // economy fields, reached through the field-granular `GovernanceClassCMut`
    // view — this helper cannot touch Class-S). Keyed by `record.actor_did`;
    // routing already guarantees this is the right context's restored state, so
    // there is no instance to confuse. No spawn-generation gate (see the
    // doc-comment): a fresh respawn-stamped generation never matches the
    // pre-crash record, so gating would wrongly skip every real crash-recovery
    // refund and durably over-charge the caller.
    let gov = view.governance_class_c_mut();
    gov.velocity_tracker_mut()
        .rollback_one_at(&record.actor_did, record.recorded_at_secs);
    if let Some(cost) = record.deducted_cost {
        gov.budget_tracker_mut()
            .reverse_spend(&record.actor_did, cost);
    }
    if record.needs_hard_rate_limit_refund {
        gov.hard_rate_limit_mut().refund(&record.actor_did);
    }
    true
}

// ---------------------------------------------------------------------------
// OutletEconomyReservation — the Send payload that crosses the mailbox
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// StreamEconomyReservation — the Send payload for the streaming open reserve
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Context-lifecycle Active gate (shared by every forward-debit reserve path)
// ---------------------------------------------------------------------------

/// Fail-closed `ContextState::Active` gate for the outlet forward-debit reserve
/// paths (#2196).
///
/// The outlet-stream reserve path (`open_outlet_stream_phase1` →
/// `reserve_outlet_stream_economy`), the same-context unary reserve
/// (`reserve_outlet_economy`), and the mid-stream grant top-up
/// (`reserve_stream_grant_escrow`) all DEBIT escrow / budget, but historically
/// gated only hard-rate / velocity / membership (6089) / overflow / funds — NOT
/// context lifecycle. So a non-active (`Closing` / `Expired` / `MigratingOut` /
/// …) context could take on NEW spend as long as no caller-side bridge guard
/// rejected it first (SCP-OUT-047 added such guards on the 3 FFI bridges, but
/// the same-context unary + stream-open paths shared the gap).
///
/// This is the single authoritative runtime gate that closes the root cause: it
/// reads the sync lock-free authoritative [`ContextHandle::state`] (an `ArcSwap`
/// load — never the lagging FFI handle cache) and, when the context is not
/// `Active`, returns the typed
/// [`ContextError::OutletContextNotActive`](scp_protocol::context::ContextError::OutletContextNotActive)
/// carrier. The per-bridge guards are thereby demoted to true defense-in-depth.
///
/// Called as the FIRST predicate on each reserve path (before any escrow debit
/// or bookkeeping mutation), so a rejected open touches no state and needs no
/// rollback.
///
/// # FFI safety (SCP-OUT-031 PR-2a)
///
/// This gate runs BEFORE the authorization/membership check on BOTH reserve
/// paths, so its error can reach an unauthorized caller. It therefore must NOT
/// carry the raw lifecycle state as FFI-facing prose (the pre-fix
/// `SCP-OUTLET-6080: context not active: {state}` `PermissionDenied` leaked the
/// exact state — `Closing` / `Expired` / `MigratingOut` — before authz):
///
/// - **Unary path** (`reserve_outlet_economy` → `?` →
///   `Supervisor::invoke_outlet_with_economy`): the `ContextError` propagates
///   verbatim to the FFI bridge, which renders `Display` = the structured,
///   **state-free** `[SCP-OUTLET-6101] protocol: protocol.context-closed-mid-stream`.
/// - **Streaming path** (`reserve_outlet_stream_economy` /
///   `reserve_stream_grant_escrow`): the `ContextError` is reverse-mapped by
///   [`scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection`], which reads `current_state` **typed**
///   into [`OpenStreamRejection::ContextNotActive`](scp_runtime_core::context::outlets::dispatch::OpenStreamRejection::ContextNotActive); the stream-open FFI seam
///   (`open_rejection_to_err`) then emits only `error_code()` + `slug()` — also
///   state-free.
///
/// So `current_state` stays available internally (streaming reverse-map) yet
/// never reaches any FFI caller.
///
/// # Errors
///
/// [`ContextError::OutletContextNotActive`] carrying the observed
/// [`ContextState`] (typed, internal-only) when
/// `handle.state() != ContextState::Active`.
fn ensure_context_active(handle: &ContextHandle) -> Result<(), ContextError> {
    let state = handle.state();
    if state != ContextState::Active {
        return Err(ContextError::OutletContextNotActive {
            current_state: state,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 1: reserve_outlet_economy (actor handler entry point)
// ---------------------------------------------------------------------------

/// Returns the caller interface's two §6.2.0.2 outbound windows a call
/// consumed before a later step refused it (spec 06 §6.2.0.1: "A refused call
/// consumes nothing, the escrow refusal included"). A same-context call and
/// an interface with no configured window took nothing to return.
fn release_caller_windows(
    view: &mut scp_runtime_core::context::actor::class_s::ClassCMut<'_>,
    path: ReservePath<'_>,
    taken: Option<scp_protocol::context::outlets::interface::OutboundWindowsTaken>,
) {
    let (
        ReservePath::CrossContextCaller {
            outlet_registration_id,
        },
        Some(taken),
    ) = (path, taken)
    else {
        return;
    };
    if let Some(interface) = view
        .governance_class_c_mut()
        .outlet_interfaces_mut()
        .iter_mut()
        .find(|i| i.outlet_id == outlet_registration_id)
    {
        interface.release_outbound_windows(taken);
    }
}

/// Phase 1 of the outlet economy pipeline, run inside the per-context
/// actor on owned state. Consumes the hard rate limit, records the
/// velocity entry, runs the economy pre-check, deducts budget, validates
/// the spending UCAN, and authorizes the payment escrow.
///
/// On any failure branch the hard-rate-limit token is refunded inline
/// (and velocity rolled back / budget reversed as applicable) so a
/// rejected reservation leaves observable state unchanged. On success
/// returns a `Send` [`OutletEconomyReservation`] the supervisor carries
/// across the executor.
///
/// # Errors
///
/// Propagates [`ContextError`] for rate-limit, budget, spending-UCAN, and
/// escrow-authorization failures.
/// # §7.3.8 value-caveat enforcement
///
/// When `caveat_binding` is `Some` (the VALIDATED INVOCATION UCAN — the
/// token granting `outlet_call:*` / `outlet_query:*` — carried a
/// validated-narrowed `nb` caveat set, resolved by the FFI bridge via
/// `TokenNbCaveatResolver` at its `validate_outlet_invocation_ucan` site and
/// threaded here as an internal runtime param, bundled with the delegation's
/// `ucan_cid` so "caveats present ⟹ cid present" holds by construction; NOT
/// sourced from `spending_ucan`, a separate §19.5 economy token), this function
/// runs the two-stage §7.3.8 gate:
///
/// 1. [`scp_protocol::trust::caveats::InvocationCaveats::check_invocation_local`] — the SYNCHRONOUS stateless
///    checks (`input_schema` / `amount_max_per_call` / `allowed_adapters` /
///    `allowed_target_dids`). Runs FIRST, so a bad schema / adapter / target /
///    per-call amount rejects BEFORE any Class-S consume — velocity and the
///    hard rate limit are refunded and no nonce / budget / counter capacity is
///    spent.
/// 2. [`consume_caveat_counters`] — the counter-bearing caps (`max_calls` /
///    `amount_max_cumulative` / `rate_window`) of the invocation token and of
///    every ancestor in its chain that carries one (spec 07 §7.3.8 "Caveat
///    counters"), staged all-or-nothing on copies. Written as a Class-S mutation
///    folded into the paid-path `commit_class_s_keep_compensating` (one persist
///    per invocation) or a dedicated `commit_class_s_keep` on the free path.
///    A consumed cap is KEPT on persist failure (ADR-049 §9) and KEPT across a
///    later executor failure (attempt-based, not success-based).
///
/// `negotiated_adapter` is derived here from `deps.payment_adapter` (the
/// adapter the paid path will use); the target of a same-context invocation is
/// this context (spec 07 §7.3.8 "The invocation guard"), so
/// `allowed_target_dids` is compared with `context_id`.
///
/// On the caller side of a cross-context saga ([`ReservePath::CrossContextCaller`])
/// the reserve carries no caveat layer (the target runs the token's layers at
/// Prepare-B, spec 06 §6.2.4) and runs the caller interface's `OutboundPolicy`:
/// its two §6.2.0.2 windows are computed on the live interface, and, once the
/// guard admits, consumed both-or-neither in the same synchronous step,
/// before the reserve's first await.
///
/// The escrow authorization runs before the spending nonce, the budget charge
/// and the caveat counters are written, so a refused authorization leaves
/// none of them consumed; a later failure voids the authorized escrow.
#[allow(clippy::too_many_lines)]
pub async fn reserve_outlet_economy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    req: ReserveOutletEconomyRequest<'_>,
) -> Result<OutletEconomyReservation, ReserveOutletError> {
    let ReserveOutletEconomyRequest {
        context_id,
        invoker_did,
        spending_ucan,
        path,
        input,
        now_secs,
    } = req;
    let caveat_binding = match path {
        ReservePath::SameContext { caveat_binding } => caveat_binding,
        ReservePath::CrossContextCaller { .. } => None,
    };
    // ADR-049 §9 Class-S cell seam. The spending-nonce consume + budget charge
    // + fail-closed persist on the PAID path are routed through
    // `commit_class_s_keep_compensating` below; the pre-persist bookkeeping that
    // runs regardless (hard rate limit, velocity, pre-check) is ALL Class-C, so
    // it is routed through the non-persisting `class_c_view()` (the run loop
    // coalesce-persists the bookkeeping mutations), with the view dropped before
    // the combinator call.
    //
    // The §19 economy pre-check needs `&mut budget_tracker` held SIMULTANEOUSLY
    // with `&velocity_tracker` (plus `&economic_policy` / `&consequence_rules` /
    // `&message_pricing`) — two-plus disjoint fields of the SAME governance
    // bucket. `GovernanceClassCMut::economy_pre_check_borrows()` destructures the
    // view into exactly those five disjoint `&mut`/`&` field references at once,
    // so the whole pre-check runs without re-borrowing the view between steps.
    // The borrows struct is dropped before the error arm's `velocity_tracker_mut`
    // rollback / `hard_rate_limit_mut` refund so those `&mut self` reborrows are
    // permitted (NLL).
    let event_log = &deps.event_log;
    let key_resolver = &deps.key_resolver;
    let clock = deps.clock.as_ref();
    let payment_adapter = deps.payment_adapter.clone();

    // The target of a same-context invocation is this context (spec 07
    // §7.3.8 "The invocation guard").
    let same_context_target = DID(context_id.to_owned());

    let handle;
    let role_state;
    let velocity_token;
    let metrics;
    let economic_policy;
    let action_cost;
    let staged_counters;
    // What the counter consume took, which a settle of an outlet that never
    // ran returns.
    let consumed_counters;
    // The caller interface's windows as the consume found them, returned by
    // every failure that follows the consume.
    let windows_taken;
    {
        let mut view = cell.class_c_view();

        handle = view.handle_mut().clone();

        // #2196 — fail-closed context-lifecycle gate. FIRST predicate, before the
        // hard-rate consume / velocity tick / economy pre-check / any budget
        // debit, so a non-active context is rejected touching no state (no
        // rollback path). `view` is dropped on the early return without
        // persisting.
        ensure_context_active(&handle)?;

        // The caller interface's outbound layer, on its live §6.2.0.2
        // windows. The supervisor proved the interface exists before the saga
        // began (`SCP-SAGA-13062`) and Prepare-A re-checked it in this actor
        // turn, so a missing row is refused, never admitted unbounded.
        // `None` on the same-context path, which crosses no interface.
        let layers = match path {
            ReservePath::SameContext { caveat_binding } => {
                ReserveLayers::SameContext { caveat_binding }
            }
            ReservePath::CrossContextCaller {
                outlet_registration_id,
            } => {
                let Some(interface) = view
                    .governance_class_c_mut()
                    .outlet_interfaces_mut()
                    .iter()
                    .find(|i| i.outlet_id == outlet_registration_id)
                else {
                    return Err(ReserveOutletError::Failed(ContextError::PermissionDenied(
                        format!(
                            "SCP-SAGA-13062: the caller context has no interface for outlet \
                             '{outlet_registration_id}'"
                        ),
                    )));
                };
                ReserveLayers::CallerInterface {
                    outbound_policy: interface.outbound_policy.clone(),
                    rate: interface.outbound_rate_verdict(invoker_did, clock),
                }
            }
        };

        role_state = view.role_state().clone();
        let member_count = u64::try_from(view.membership_class_c_mut().count()).unwrap_or(u64::MAX);

        let gov = view.governance_class_c_mut();

        // Hard rate limit — the Matrix Synapse–style defense-in-depth cap on
        // the outlet path. try_consume before any Phase-1 bookkeeping.
        if !gov.hard_rate_limit_mut().try_consume(invoker_did, now_secs) {
            return Err(ReserveOutletError::Failed(ContextError::RateLimited {
                resource: "outlet_call".to_owned(),
                message: "hard rate limit exceeded for invoker".to_owned(),
                // Token-bucket hard limit: no exact refill instant to surface.
                retry_after_ms: None,
            }));
        }

        velocity_token = gov
            .velocity_tracker_mut()
            .record_message(invoker_did, now_secs);

        let velocity = gov
            .velocity_tracker_mut()
            .get_velocity(invoker_did, now_secs);
        let aggregate = gov.velocity_tracker_mut().aggregate_velocity(now_secs);
        metrics = ObservableMetrics {
            sender_velocity: velocity,
            member_count,
            context_message_rate: aggregate,
            relay_queue_depth: 0,
            time_of_day: now_secs % 86400,
            storage_usage: 0,
        };

        // `economic_policy` is cloned out for the later escrow-authorization
        // `.await` (which holds no view borrow). The pre-check's own reads of
        // `economic_policy` / `consequence_rules` / `message_pricing` come from
        // `economy_pre_check_borrows()` below, so no separate clones are needed.
        economic_policy = gov.economic_policy_mut().clone();

        // Before the outlet runs or any budget is debited: an unreadable log
        // fails the invocation, and the velocity tick and hard-rate token
        // taken above are returned (spec section 17.3, "Event log write
        // failures").
        let read = deps.domains.governance.event_log_entries_for_consequences(
            view.receive_buffer_mut(),
            context_id,
            now_secs,
            event_log.as_ref(),
        );
        let (events_snapshot, convergent_now) = match read {
            Ok(read) => read,
            Err(e) => {
                let gov = view.governance_class_c_mut();
                gov.velocity_tracker_mut()
                    .rollback(invoker_did, velocity_token);
                gov.hard_rate_limit_mut().refund(invoker_did);
                return Err(e.into());
            }
        };

        let mut participation_cache: HashMap<
            String,
            scp_protocol::trust::participation::ParticipationRecord,
        > = HashMap::new();

        // The cost, then the invocation guard over every layer in the §7.3.8
        // order (caveat time-box, value caveats, counters, OutboundPolicy,
        // spending capability, member budget). The counter verdict and the
        // value-caveat result are computed here because only the runtime holds
        // the counter record and the negotiated adapter; the guard consumes
        // nothing. `economy_pre_check_borrows()` hands back `&mut
        // budget_tracker` held simultaneously with `&velocity_tracker` /
        // `&economic_policy` / `&message_pricing` — the disjoint borrows the
        // cost and the guard need at once; scoped so it drops before the
        // rollback below (NLL).
        // The token records the counter verdict reads, under the token's CID.
        let counter_records = &view.class_s().caveat_counters;
        let guarded = {
            let borrows = view.governance_class_c_mut().economy_pre_check_borrows();
            let economy = OutletEconomyContext {
                economic_policy: borrows.economic_policy.as_ref(),
                budget_tracker: borrows.budget_tracker,
                spending_ucan,
                context_id,
                now: now_secs,
                events: &events_snapshot,
                convergent_now,
                participation_cache: &mut participation_cache,
                consequence_rules: borrows.consequence_rules,
                payment_adapter: payment_adapter.clone(),
                metrics: metrics.clone(),
                velocity_tracker: Some(borrows.velocity_tracker),
                message_pricing: borrows.message_pricing.as_ref(),
            };
            outlet_action_cost(&economy, invoker_did)
                .map_err(|err| ReserveOutletError::Failed(invocation_error_to_context(err)))
                .and_then(|cost| {
                    let invocation = Invocation {
                        now_secs,
                        invoker: invoker_did,
                        input,
                        cost,
                    };
                    let mut staged = None;
                    let guard_input = match layers {
                        // The presented token's caveat layers: the value
                        // verdict from its own caveats (the §7.3.8
                        // synchronous local check, which consumes nothing),
                        // then the counter verdict on copies of the records
                        // of its token and of every capped ancestor. Nothing
                        // is written until every layer admits.
                        ReserveLayers::SameContext { caveat_binding } => {
                            let adapter: Option<PaymentAdapterRef> =
                                payment_adapter.as_ref().map(|a| a.adapter_id().to_owned());
                            let presented = caveat_binding.map(|binding| {
                                let value = ValueVerdict::check(
                                    binding,
                                    invocation,
                                    adapter.as_ref(),
                                    Some(&same_context_target),
                                );
                                let (presented, consumed) =
                                    consume_caveat_counters(value, counter_records);
                                staged = consumed;
                                presented
                            });
                            GuardInput::same_context_reserve(
                                invocation,
                                presented,
                                spending_ucan,
                                economy.budget_tracker,
                            )
                        }
                        // Prepare-A: the target resolves the token and runs
                        // its caveat layers.
                        ReserveLayers::CallerInterface {
                            ref outbound_policy,
                            rate,
                        } => GuardInput::prepare_a(
                            invocation,
                            outbound_policy.as_ref(),
                            rate,
                            spending_ucan,
                            economy.budget_tracker,
                        ),
                    };
                    guard_reserve(&guard_input, invoker_did, cost, caveat_binding)
                        .map(|()| (cost, staged))
                })
        };
        // The guard admitted: consume the caller interface's two §6.2.0.2
        // windows, both or neither, in this same synchronous step (spec 06
        // §6.2.4 "Initiation consumes budget; no terminal outcome refunds
        // it").
        let guarded = guarded.and_then(|(cost, staged)| {
            let ReservePath::CrossContextCaller {
                outlet_registration_id,
            } = path
            else {
                return Ok((cost, staged, None));
            };
            view.governance_class_c_mut()
                .outlet_interfaces_mut()
                .iter_mut()
                .find(|i| i.outlet_id == outlet_registration_id)
                .map_or(Ok(None), |interface| {
                    interface
                        .consume_outbound_windows(invoker_did, clock)
                        .map(Some)
                })
                .map(|taken| (cost, staged, taken))
                .map_err(|exhausted| ReserveOutletError::Denied {
                    denial: GuardDenial {
                        layer: GuardLayer::Outbound,
                        detail: match exhausted {
                            RateExhausted::Interface { retry_after_secs } => {
                                GuardDetail::InterfaceRateLimited { retry_after_secs }
                            }
                            RateExhausted::Caller { retry_after_secs } => {
                                GuardDetail::CallerRateLimited { retry_after_secs }
                            }
                        },
                    },
                    invoker: invoker_did.clone(),
                    cost,
                })
        });
        match guarded {
            Ok((cost, staged, taken)) => {
                action_cost = cost;
                let (staged_records, consumed) = staged.map(StagedCounters::into_parts).unzip();
                staged_counters = staged_records.unwrap_or_default();
                consumed_counters = consumed;
                windows_taken = taken;
            }
            Err(err) => {
                // A denied or unpriceable call consumes nothing: return the
                // velocity tick and the hard-rate token taken above.
                let gov = view.governance_class_c_mut();
                gov.velocity_tracker_mut()
                    .rollback(invoker_did, velocity_token);
                gov.hard_rate_limit_mut().refund(invoker_did);
                return Err(err);
            }
        }
        // `view` is dropped here, releasing `cell` for the combinator call.
    }

    // The escrow authorization is an EXTERNAL `.await` that touches no actor
    // state; it runs before the spending nonce, the budget charge and the
    // caveat counters are written, so a refused authorization consumes none
    // of them (spec 07 §7.3.8: a denied call consumes nothing). Its failure
    // arm returns the velocity tick, the hard-rate token and the caller
    // interface's two windows (spec 06 §6.2.0.1, "the escrow refusal
    // included") through the non-persisting `class_c_view()`.
    let escrow = match (economic_policy.as_ref(), payment_adapter.as_ref()) {
        (Some(policy), Some(_)) => {
            match deps
                .authorize_outlet_payment(policy, context_id, invoker_did, &metrics)
                .await
            {
                Ok(prepared) => prepared,
                Err(auth_err) => {
                    let mut view = cell.class_c_view();
                    release_caller_windows(&mut view, path, windows_taken);
                    let gov = view.governance_class_c_mut();
                    gov.velocity_tracker_mut()
                        .rollback(invoker_did, velocity_token);
                    gov.hard_rate_limit_mut().refund(invoker_did);
                    return Err(invocation_error_to_context(auth_err).into());
                }
            }
        }
        _ => None,
    };
    // A failure after the authorization releases the authorized hold.
    let void_escrow = async || {
        if let (Some(adapter), Some(prepared)) = (payment_adapter.as_ref(), escrow.as_ref()) {
            scp_runtime_core::context::outlets::invoke::void_outlet_escrow(
                adapter.as_ref(),
                prepared,
            )
            .await;
        }
    };

    // PAID path (`action_cost.0 > 0`, spending UCAN present): the spending-UCAN
    // replay validation, budget charge, and spending-nonce consume are Class-S
    // (+ Class-C) mutations that MUST be durably persisted fail-closed BEFORE
    // the reservation is acknowledged — otherwise an actor crash in the ≤50ms
    // coalesce window would roll the nonce consume back, letting the same
    // spending UCAN nonce be replayed after the caller already saw the spend
    // succeed. `commit_class_s_keep_compensating` performs that fail-closed
    // persist: `f` consumes the nonce (Class-S — KEPT on persist failure, since
    // un-consuming re-opens the replay window) and charges the in-memory budget
    // (Class-C); on persist failure `on_persist_failure` REVERSES the Class-C
    // budget reservation and the velocity tick (which did not durably land),
    // while the consumed nonce is intentionally retained. The hard-rate-limit
    // refund runs in the outer error arm below — `ClassCMut` holds no reference
    // to the `hard_rate_limit` token bucket, so the persist-failure refund
    // cannot be expressed through that view.
    //
    // FREE path (`action_cost.0 == 0`): no spending UCAN nonce is consumed and
    // no budget is charged, so — exactly as before — NO fail-closed persist runs
    // (the velocity tick / hard-rate consume ride the ordinary best-effort
    // persist elsewhere); the combinator is skipped entirely.
    let deducted_cost = if action_cost.0 > 0 {
        let combinator_result = cell
                .commit_class_s_keep_compensating(
                    deps,
                    context_id,
                    |mut view| {
                        let state = view.rest_mut();
                        // Spending UCAN replay validation (Class-S nonce dedup record).
                        let spending = spending_ucan.ok_or_else(|| {
                            ContextError::PermissionDenied(
                                "SCP-ECON-12060: paid action requires spending UCAN".to_owned(),
                            )
                        })?;
                        let governance = state.governance_mut();
                        if let Err(err) =
                        scp_runtime_core::context::shared::economy::validate_spending_ucan_or_error(
                            spending,
                            invoker_did,
                            context_id,
                            &mut governance.class_s.spending_nonce_tracker,
                            &governance.revoked_spending_ucan_cids,
                            key_resolver,
                            clock,
                        )
                    {
                        governance
                            .velocity_tracker
                            .rollback(invoker_did, velocity_token);
                        // hard rate limit is refunded once in the outer error arm
                        // (it is not reachable through the `ClassCMut` compensation
                        // view, and a second refund would over-credit the bucket).
                        return Err(err);
                    }

                        // Budget charge (Class-C). Reversed by `on_persist_failure`
                        // if the persist does not land.
                        if state
                            .governance_mut()
                            .budget_tracker
                            .record_spend(invoker_did, action_cost)
                            .is_err()
                        {
                            let remaining =
                                state.governance().budget_tracker.remaining(invoker_did).0;
                            state
                                .governance()
                                .velocity_tracker
                                .rollback(invoker_did, velocity_token);
                            // hard rate limit refunded once in the outer error arm.
                            return Err(invocation_error_to_context(
                                InvocationError::BudgetExceeded {
                                    did: invoker_did.to_string(),
                                    cost: action_cost.0,
                                    remaining,
                                },
                            ));
                        }
                        let deducted_cost = Some(action_cost);

                        // Spending-nonce consume (Class-S). On commit failure, roll
                        // the just-charged budget + velocity back inline and reject
                        // before any persist runs (hard rate limit refunded once in
                        // the outer error arm).
                        if let Err(e) =
                            scp_protocol::crypto::ucan::spending::commit_spending_ucan_nonce(
                                spending,
                                &mut state.governance_mut().class_s.spending_nonce_tracker,
                            )
                        {
                            if let Some(cost) = deducted_cost {
                                state
                                    .governance_mut()
                                    .budget_tracker
                                    .reverse_spend(invoker_did, cost);
                            }
                            state
                                .governance()
                                .velocity_tracker
                                .rollback(invoker_did, velocity_token);
                            return Err(ContextError::PermissionDenied(format!(
                                "SCP-ECON-12066: nonce commit failed after budget acceptance: {e}"
                            )));
                        }

                        // §7.3.8 counter-bearing caveat consume (Class-S): the
                        // record the guard admitted on, folded into THIS combinator
                        // so the paid path persists exactly once. It rides the
                        // fail-closed persist below and is KEPT on persist failure
                        // (a consumed cap must never un-consume).
                        for (ucan_cid, record) in staged_counters.clone() {
                            state.class_s_mut().caveat_counters.insert(ucan_cid, record);
                        }

                        // `value` = the deducted cost; `external` = the handle the
                        // persist-failure reversal needs to reverse the Class-C
                        // budget reservation.
                        Ok((deducted_cost, deducted_cost))
                    },
                    // KEEP-direction Class-S (nonce stays consumed). Reverse the
                    // Class-C budget reservation + velocity tick the failed persist
                    // did not make durable. `view` is a `ClassCMut` — it cannot
                    // re-touch Class-S (and cannot reach `hard_rate_limit`, which is
                    // refunded in the outer arm below).
                    async |charged_cost: Option<Amount>, mut view, _deps| {
                        let gov = view.governance_class_c_mut();
                        if let Some(cost) = charged_cost {
                            gov.budget_tracker_mut().reverse_spend(invoker_did, cost);
                        }
                        gov.velocity_tracker_mut()
                            .rollback(invoker_did, velocity_token);
                    },
                )
                .await;

        match combinator_result {
            Ok(deducted_cost) => deducted_cost,
            Err(err) => {
                // Single hard-rate-limit refund site for every combinator error
                // path (`f`-reject and persist-failure alike). `f` and
                // `on_persist_failure` perform the velocity / budget reversals they
                // can reach; the hard rate limit is NOT reachable through the
                // `ClassCMut` compensation view, so its refund runs here — exactly
                // once, matching the original inline single refund (a second refund
                // would over-credit the token bucket). The refund is a Class-C
                // governance mutation routed through the non-persisting
                // `class_c_view()` (the reserve path's persist already happened in
                // the combinator above; this error arm injects no extra persist).
                let mut view = cell.class_c_view();
                release_caller_windows(&mut view, path, windows_taken);
                view.governance_class_c_mut()
                    .hard_rate_limit_mut()
                    .refund(invoker_did);
                void_escrow().await;
                return Err(err.into());
            }
        }
    } else {
        // FREE path (`action_cost == 0`, no spending nonce / budget). A free
        // outlet may still carry a counter-bearing caveat (`max_calls` /
        // `rate_window`, or an `amount_max_cumulative` that consumes 0 but still
        // asserts its cap), so the counter consume gets its OWN dedicated
        // fail-closed `commit_class_s_keep` — KEEP on persist failure (a consumed
        // cap must never un-consume). On reject / persist failure the velocity
        // tick + hard-rate token are refunded (they were consumed in the Class-C
        // pre-block above and, on this path, would otherwise ride only the
        // best-effort coalesce persist).
        if !staged_counters.is_empty() {
            let consume_result = cell
                .commit_class_s_keep(deps, context_id, |mut view| {
                    let counters = &mut view.rest_mut().class_s_mut().caveat_counters;
                    for (ucan_cid, record) in staged_counters {
                        counters.insert(ucan_cid, record);
                    }
                    Ok(())
                })
                .await;
            if let Err(err) = consume_result {
                let mut view = cell.class_c_view();
                release_caller_windows(&mut view, path, windows_taken);
                let gov = view.governance_class_c_mut();
                gov.velocity_tracker_mut()
                    .rollback(invoker_did, velocity_token);
                gov.hard_rate_limit_mut().refund(invoker_did);
                void_escrow().await;
                return Err(err.into());
            }
        }
        None
    };

    let ticket = OutletEconomyTicket {
        actor_did: invoker_did.clone(),
        deducted_cost,
        velocity_token,
        escrow,
        policy_for_capture: economic_policy,
        metrics_for_capture: metrics,
        needs_hard_rate_limit_refund: true,
        // The counters a same-context reserve consumed above, which a settle
        // of an outlet that never ran returns.
        consumed_counters: consumed_counters.map(Box::new),
        consumed: false,
    };

    // `generation` is a Class-C structural field read through the cell `Deref`.
    Ok(OutletEconomyReservation {
        handle,
        role_state,
        generation: cell.generation,
        ticket,
    })
}

// ---------------------------------------------------------------------------
// reserve_outlet_stream_economy (streaming open — actor handler entry point)
// ---------------------------------------------------------------------------

/// Streaming open-time economy reserve, run inside the per-context actor on
/// owned Class-S state — the streaming-native counterpart of
/// [`reserve_outlet_economy`].
///
/// Mirrors the unary reserve's shared prelude (handle + role-state snapshot,
/// hard-rate-limit consume, velocity record, economic-policy snapshot) and
/// then runs the streaming-specific open-time gates:
///
/// 1. **Membership gate** — the invoker must be on the §9.8.5 membership
///    roster ([`MembershipState::contains`](scp_protocol::context::membership::MembershipState::contains));
///    a non-member has no per-sender stream state and is rejected. This
///    reservation carries no send-sequence; A's re-seal draws A's own
///    persistent per-sender counter at the §9.16/§5.15.7 encrypt seam
///    (SCP-OUT-047) — do not mint a bridge-local counter here.
/// 2. **Open-time escrow** — a faithful port of the reference
///    `outlet_stream_reserve_escrow`: `reserved = cost_per_chunk ×
///    estimated_chunk_count` (checked; overflow → `EscrowOverflow`), gated
///    against the invoker's live remaining budget AND-folded with the §19.5
///    `max_per_action` per-action ceiling, then DEBITED under a fail-closed
///    persist. `cost_per_chunk == 0` (Query / zero-cost) short-circuits to
///    `reserved = 0` with no debit and no balance consultation.
///
/// The §7.3.8 counter-bearing caveat reserve is NOT performed here — it stays
/// at the pump's open-time Step 5.5 (a later sub-chunk), preserving the R4
/// HIGH-2 ordering (counters are the LAST gate, after the pump permit).
///
/// On ANY failure branch after a consume the token is refunded / the mutation
/// rolled back inline: the hard-rate token is refunded exactly once (on the
/// early-return branches and in the single outer error arm around the
/// combinator), the velocity tick is rolled back on whichever branch consumed
/// it, and the budget debit is reversed by the persist-failure compensation —
/// so a rejected reservation leaves observable state unchanged. No sequence is
/// allocated here, so there is none to roll back.
///
/// # Errors
///
/// - [`ContextError::RateLimited`] — hard rate limit exceeded for the invoker.
/// - [`ContextError::PermissionDenied`] — the invoker is not a member of the
///   context (no per-sender stream state).
/// - An escrow-overflow / insufficient-funds [`ContextError`] — reusing the
///   [`OpenStreamRejection`](scp_runtime_core::context::outlets::dispatch::OpenStreamRejection)
///   `EscrowOverflow` / `InsufficientFunds` variants routed through
///   [`OpenStreamRejection::to_open_error`](scp_runtime_core::context::outlets::dispatch::OpenStreamRejection::to_open_error)
///   — `cost × count` overflowed, or the effective remaining budget is below
///   the reservation.
/// - [`ContextError::PersistenceFailed`] — the fail-closed escrow-debit persist
///   did not land (budget + velocity + sequence reversed by the compensation).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn reserve_outlet_stream_economy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    invoker_did: &DID,
    cost_per_chunk: Amount,
    estimated_chunk_count: u32,
    max_per_action: Option<Amount>,
    now_secs: u64,
) -> Result<StreamEconomyReservation, ContextError> {
    use scp_runtime_core::context::outlets::dispatch::OpenStreamRejection;

    // --- Shared prelude (mirrors reserve_outlet_economy ~588-626): handle +
    // role-state snapshot, hard-rate consume, velocity record, economic-policy
    // snapshot. All Class-C, routed through the non-persisting `class_c_view()`
    // (the run loop coalesce-persists these bookkeeping mutations).
    let handle;
    let role_state;
    let velocity_token;
    let economic_policy;
    {
        let mut view = cell.class_c_view();
        handle = view.handle_mut().clone();

        // #2196 — fail-closed context-lifecycle gate. FIRST predicate, before the
        // hard-rate consume / velocity tick / membership gate / overflow / escrow
        // debit, so a non-active (Closing / Expired / MigratingOut) context can
        // never open a stream that debits escrow. `view` is dropped on the early
        // return without persisting.
        ensure_context_active(&handle)?;

        role_state = view.role_state().clone();

        let gov = view.governance_class_c_mut();
        // Hard rate limit — the Matrix Synapse-style defense-in-depth cap.
        // try_consume before any streaming-open bookkeeping.
        if !gov.hard_rate_limit_mut().try_consume(invoker_did, now_secs) {
            return Err(ContextError::RateLimited {
                resource: "outlet_stream_open".to_owned(),
                message: "hard rate limit exceeded for invoker".to_owned(),
                // Token-bucket hard limit: no exact refill instant to surface.
                retry_after_ms: None,
            });
        }
        velocity_token = gov
            .velocity_tracker_mut()
            .record_message(invoker_did, now_secs);
        economic_policy = gov.economic_policy_mut().clone();
        // `view` dropped here.
    }

    // --- Membership gate (Class-C membership roster, §9.8.5). A non-member has
    // no per-sender stream state — reject (rolling back the velocity tick +
    // hard-rate token consumed above). This reservation carries no send-sequence;
    // A's re-seal draws A's own persistent per-sender counter at the
    // §9.16/§5.15.7 encrypt seam (SCP-OUT-047) — do not mint a bridge-local
    // counter here.
    let invoker_did_str = invoker_did.to_string();
    if !cell
        .class_c_view()
        .membership_class_c_mut()
        .contains(&invoker_did_str)
    {
        let mut view = cell.class_c_view();
        let gov = view.governance_class_c_mut();
        gov.velocity_tracker_mut()
            .rollback(invoker_did, velocity_token);
        gov.hard_rate_limit_mut().refund(invoker_did);
        return Err(ContextError::PermissionDenied(format!(
            "{SCP_OUTLET_6089_MARKER}: invoker {invoker_did} is not a member of context \
             '{context_id}' — cannot open a stream"
        )));
    }

    // --- Open-time escrow reserve (port of `outlet_stream_reserve_escrow`).
    let reserved_escrow = if cost_per_chunk.value() == 0 {
        // Zero-cost / Query: no debit, no balance consultation, no persist.
        Amount::new(0)
    } else {
        // Overflow is a PURE check on `cost × count` — done BEFORE any debit so
        // an overflow rejects without consulting or debiting the budget. On
        // overflow the velocity tick + hard-rate token consumed above are
        // rolled back (no sequence was allocated — see the membership gate).
        let Some(reserved) = cost_per_chunk.checked_mul(u64::from(estimated_chunk_count)) else {
            let mut view = cell.class_c_view();
            let gov = view.governance_class_c_mut();
            gov.velocity_tracker_mut()
                .rollback(invoker_did, velocity_token);
            gov.hard_rate_limit_mut().refund(invoker_did);
            return Err(invocation_error_to_context(
                OpenStreamRejection::EscrowOverflow.to_open_error(),
            ));
        };

        // Gate + DEBIT under a fail-closed persist. The actor processes commands
        // serially, so the check-and-debit is atomic without an external lock
        // (the two-concurrent-opens race the reference closed with `arc.lock()`
        // cannot occur on the mailbox). The budget debit is Class-C; on persist
        // failure the compensation reverses it (mirroring the unary paid path),
        // and the outer arm refunds the hard-rate token.
        let debit_result = cell
            .commit_class_s_keep_compensating(
                deps,
                context_id,
                |mut view| {
                    let state = view.rest_mut();
                    let remaining = state.governance().budget_tracker.remaining(invoker_did);
                    // §19.5 AND-composition: fold the per-action ceiling into the
                    // effective spendable balance when a cap is present.
                    let effective_remaining = max_per_action.map_or(remaining, |cap| {
                        Amount::new(remaining.value().min(cap.value()))
                    });
                    if reserved.value() > effective_remaining.value() {
                        // Insufficient funds: reject BEFORE the debit. Roll the
                        // velocity tick back inline (reachable through the owned
                        // state); the hard-rate token is refunded once in the
                        // outer arm. No sequence was allocated to roll back.
                        state
                            .governance()
                            .velocity_tracker
                            .rollback(invoker_did, velocity_token);
                        return Err(invocation_error_to_context(
                            OpenStreamRejection::InsufficientFunds.to_open_error(),
                        ));
                    }
                    if state
                        .governance_mut()
                        .budget_tracker
                        .record_spend(invoker_did, reserved)
                        .is_err()
                    {
                        // Defensive: a `record_spend` reject (budget drained after
                        // the local comparison). The serial actor makes this
                        // unreachable, but fail closed — roll back the velocity
                        // tick inline (no sequence was allocated).
                        state
                            .governance()
                            .velocity_tracker
                            .rollback(invoker_did, velocity_token);
                        return Err(invocation_error_to_context(
                            OpenStreamRejection::InsufficientFunds.to_open_error(),
                        ));
                    }
                    // `value` = the reserved hold returned to the caller;
                    // `external` = the same hold the persist-failure reversal
                    // needs to reverse the Class-C budget debit.
                    Ok((reserved, reserved))
                },
                // KEEP-direction (no Class-S mutation to restore). On persist
                // failure reverse the Class-C budget debit + velocity tick the
                // failed persist did not make durable (no sequence was
                // allocated). `view` is a `ClassCMut` — it cannot reach
                // `hard_rate_limit`, which is refunded in the outer arm below.
                async |reserved: Amount, mut view, _deps| {
                    let gov = view.governance_class_c_mut();
                    gov.budget_tracker_mut()
                        .reverse_spend(invoker_did, reserved);
                    gov.velocity_tracker_mut()
                        .rollback(invoker_did, velocity_token);
                },
            )
            .await;

        match debit_result {
            Ok(reserved) => reserved,
            Err(err) => {
                // Single hard-rate-limit refund site for every combinator error
                // path (`f`-reject and persist-failure alike): `f` and the
                // compensation reverse the velocity + budget they can reach; the
                // hard-rate token is refunded here exactly once (it is
                // not reachable through the compensation `ClassCMut` view). Routed
                // through the non-persisting `class_c_view()` — the reserve's
                // persist already ran in the combinator; this arm injects none.
                cell.class_c_view()
                    .governance_class_c_mut()
                    .hard_rate_limit_mut()
                    .refund(invoker_did);
                return Err(err);
            }
        }
    };

    // `generation` is a Class-C structural field read through the cell `Deref`.
    Ok(StreamEconomyReservation {
        handle,
        role_state,
        generation: cell.generation,
        reserved_escrow,
        economic_policy,
    })
}

/// §5.4.5 GRANT-time escrow top-up on actor-owned state — the mid-stream
/// counterpart of the escrow-debit block in [`reserve_outlet_stream_economy`].
///
/// Spec §5.4.5 "Credit-grant escrow top-up": each validly accepted
/// `OutletStreamCredit` grant on an Action outlet with `cost > 0` tops up the
/// stream's escrow by `cost_per_chunk × grant`, computed via `checked_mul`
/// (overflow → `EscrowOverflow`), rejecting with `InsufficientFunds` when the
/// invoker's available balance is below the top-up. This function performs
/// exactly that check-and-DEBIT against the invoker's
/// [`MemberBudgetTracker`](scp_protocol::economy::budget::MemberBudgetTracker),
/// returning the reserved hold the FFI bridge threads into
/// [`apply_credit_grant`](scp_runtime_core::context::outlets::dispatch::StreamSessionHandle::apply_credit_grant)
/// as `reserved_top_up`.
///
/// It DELIBERATELY runs NO hard-rate / velocity / membership gate — those are
/// admission-time concerns already paid at open; a grant is a mid-stream
/// top-up on an already-admitted stream. The §5.4.5:758 cumulative billable
/// ceiling (`min(credit_window, max_calls)`) is enforced separately by the
/// pump's `CreditTracker::max_billable`, so no quantity of grants can bill past
/// the invoker's caveat ceiling regardless of how much escrow is held.
///
/// # Money-conservation + crash-recovery
///
/// The debit is the ONLY authority for billing the granted chunks: the pump
/// bills at most `reserved_top_up / cost_per_chunk` further Data chunks against
/// this hold, and the unspent remainder is refunded at close by the same
/// settlement path that refunds the open-time hold. If the grant apply then
/// rejects, the caller MUST reverse this exact amount via
/// [`reverse_stream_grant_escrow`] so `billed + refund == reserved` holds across
/// open + every grant.
///
/// The debit is paired ATOMICALLY (same fail-closed commit) with a bump of the
/// durable crash-recovery record's
/// [`reserved_escrow`](scp_runtime_core::context::outlets::invoke::StreamReservationRecord::reserved_escrow)
/// keyed by `request_id`. Without this, a hard crash AFTER a grant would leave
/// [`reconcile_stream_reservations`] refunding only the OPEN-time hold (the
/// record still carries the open value) while the grant top-up — durably
/// debited but tracked only in the ephemeral pump escrow ledger, which dies
/// with the crash — is never refunded and no settle fires (billed = 0), so the
/// invoker is permanently OVER-charged the cumulative grant. Bumping the record
/// makes reconcile refund `open + Σgrants`. A stream that reserved zero escrow
/// at open (declared estimate 0) persisted no record; the first grant CREATES
/// one (escrow-only: empty `ucan_cid`, zero counter) so the top-up is still
/// crash-covered.
///
/// [`commit_class_s_compensating`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_compensating)
/// (NOT the keep variant) is the correct combinator: on persist failure it
/// SNAPSHOT-RESTORES the Class-S record bump AND runs the Class-C compensation
/// to reverse the budget debit — both undone together, so a failed grant leaves
/// budget and record consistent. The keep variant's Class-C-only compensation
/// cannot reach the Class-S record, which would leave the record over-stating
/// the reversed budget.
///
/// # Errors
///
/// Propagates [`ContextError`] for `EscrowOverflow` (arithmetic) and
/// `InsufficientFunds` (balance), plus any fail-closed persist failure.
pub async fn reserve_stream_grant_escrow(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    member_did: &DID,
    request_id: scp_protocol::context::outlets::stream::RequestId,
    cost_per_chunk: Amount,
    grant: u32,
) -> Result<Amount, ContextError> {
    use scp_runtime_core::context::outlets::dispatch::OpenStreamRejection;

    // #2196 — fail-closed context-lifecycle gate. FIRST predicate, before the
    // zero-cost early return and before any budget debit / durable record bump:
    // a Closing (or otherwise non-active) context must not take on NEW spend via
    // a mid-stream credit top-up. Reads the sync authoritative handle state off
    // a transient Class-C view (the handle is a cheap Arc-backed clone whose
    // `state()` shares the live ArcSwap).
    let handle = cell.class_c_view().handle_mut().clone();
    ensure_context_active(&handle)?;

    // Zero-cost / Query outlets, or a zero grant: no debit, no balance
    // consultation, no persist (spec: "no top-up is performed").
    if cost_per_chunk.value() == 0 || grant == 0 {
        return Ok(Amount::new(0));
    }

    // Overflow is a PURE check on `cost × grant` — done BEFORE any debit so an
    // overflow rejects without consulting or debiting the budget.
    let Some(reserved) = cost_per_chunk.checked_mul(u64::from(grant)) else {
        return Err(invocation_error_to_context(
            OpenStreamRejection::EscrowOverflow.to_open_error(),
        ));
    };

    let generation = cell.generation;
    let record_key = hex::encode(request_id);
    let member_owned = member_did.clone();

    // Gate + DEBIT the budget AND bump the durable crash-recovery record under
    // ONE fail-closed persist. The actor processes commands serially, so the
    // check-and-debit is atomic without an external lock. NO velocity /
    // hard-rate token is consumed by a grant, so the only rollback needed on
    // rejection is the (not-yet-applied) debit + record bump.
    cell.commit_class_s_compensating(
        deps,
        context_id,
        |mut view| {
            let state = view.rest_mut();
            let remaining = state.governance().budget_tracker.remaining(&member_owned);
            if reserved.value() > remaining.value() {
                // Insufficient funds: reject BEFORE the debit / record bump.
                return Err(invocation_error_to_context(
                    OpenStreamRejection::InsufficientFunds.to_open_error(),
                ));
            }
            if state
                .governance_mut()
                .budget_tracker
                .record_spend(&member_owned, reserved)
                .is_err()
            {
                // Defensive: `record_spend` reject (budget drained after the
                // local comparison). The serial actor makes this unreachable,
                // but fail closed.
                return Err(invocation_error_to_context(
                    OpenStreamRejection::InsufficientFunds.to_open_error(),
                ));
            }
            // Bump the durable crash-recovery record so reconcile refunds
            // `open + Σgrants` on a hard crash (Class-S). `or_insert_with`
            // covers a stream that reserved zero escrow at open (no record was
            // persisted) — the grant creates an escrow-only record.
            let record = state
                .class_s_mut()
                .stream_reservations
                .entry(record_key.clone())
                .or_insert_with(|| {
                    scp_runtime_core::context::outlets::invoke::StreamReservationRecord {
                        invoker_did: member_owned.clone(),
                        ucan_cid: String::new(),
                        cost_per_chunk,
                        amount_cumulative_reserved: 0,
                        reserved_escrow: Amount::new(0),
                        generation,
                    }
                });
            record.reserved_escrow = record.reserved_escrow.saturating_add(reserved);
            // `value` = the reserved hold returned to the caller; `external` =
            // the same hold the persist-failure compensation reverses on the
            // Class-C budget (the Class-S record bump is restored by the
            // combinator's snapshot).
            Ok((reserved, reserved))
        },
        // On persist failure the combinator has ALREADY snapshot-restored the
        // Class-S record bump; this Class-C compensation reverses the budget
        // debit the failed persist did not make durable.
        async |reserved: Amount, mut view, _deps| {
            view.governance_class_c_mut()
                .budget_tracker_mut()
                .reverse_spend(member_did, reserved);
        },
    )
    .await
}

/// Reverse of [`reserve_stream_grant_escrow`] — CREDIT the budget hold back AND
/// un-bump the durable crash-recovery record, atomically, when a grant apply is
/// rejected (signature / replay / stream-closed) after the reserve debited.
///
/// Both legs must move together or a crash between them re-introduces the exact
/// over-/under-charge asymmetry the reserve's atomic bump closes: crediting the
/// budget while leaving the record bumped would make
/// [`reconcile_stream_reservations`] double-refund the reversed hold. Both
/// operations are saturating (`reverse_spend` / `saturating_sub`), so a
/// double-reverse (a Drop-guard racing an explicit reverse) is a safe no-op.
/// Run under [`commit_class_s_keep`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_keep):
/// a reverse must never un-reverse, so KEEP-on-persist-failure (the run loop
/// retries the durable write) is the correct direction.
///
/// # Errors
///
/// [`ContextError::PersistenceFailed`] when the fail-closed persist does not
/// land (the credit is KEEP'd in memory — the run loop retries).
pub async fn reverse_stream_grant_escrow(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    member_did: &DID,
    request_id: scp_protocol::context::outlets::stream::RequestId,
    amount: Amount,
) -> Result<(), ContextError> {
    if amount.value() == 0 {
        return Ok(());
    }
    let member_owned = member_did.clone();
    let record_key = hex::encode(request_id);
    cell.commit_class_s_keep(deps, context_id, move |mut view| {
        let state = view.rest_mut();
        state
            .governance_mut()
            .budget_tracker
            .reverse_spend(&member_owned, amount);
        if let Some(record) = state.class_s_mut().stream_reservations.get_mut(&record_key) {
            record.reserved_escrow = record.reserved_escrow.saturating_sub(amount);
        }
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Streaming close-time settlement (chunk 3c) — the actor-mailbox port of the
// reference `ContextManager::outlet_stream_settle`.
// ---------------------------------------------------------------------------

/// Outcome of [`settle_outlet_stream`] — distinguishes a confused-deputy DROP
/// (which touched nothing, so the handler must NOT flag a mutation) from a
/// real settlement (which mutated owned state and owes a coalesced persist).
#[derive(Debug)]
pub enum StreamSettleOutcome {
    /// The reservation's `generation` no longer matches the live actor (an
    /// import-replace / crash-respawn between reserve and settle). Fix-D: the
    /// settlement STILL captures the §19.15.5 receipt for service already
    /// rendered (H8) against the open-time policy SNAPSHOT, but touches NO owned
    /// state — releasing/refunding against this (possibly replaced) instance
    /// would corrupt the wrong economy, and the durable reserves are left for
    /// the restore-time reconcile sweep. The handler must NOT flag a mutation.
    /// The inner `Option` is the captured receipt (`None` when nothing was
    /// billed / no adapter / policy snapshot / capture failed).
    CapturedWithoutMutation(Option<PaymentReceipt>),
    /// The settlement ran on the matching live instance; it released/refunded
    /// the owned reserves, CLEARED the crash-recovery record, and captured the
    /// receipt. The inner `Option` is the captured receipt (`None` when nothing
    /// was billed / no adapter / capture failed). Owed a coalesced persist.
    Settled(Option<PaymentReceipt>),
    /// SCP-OUT-046 CRITICAL (pass-3) — the idempotent no-op: a witness-bearing
    /// xctx settle whose durable `settled` flag was ALREADY set by a prior settle
    /// (a concurrent live seal task or a crash-recovery sweep), observed by the
    /// AUTHORITATIVE pre-commit read at the top of [`settle_outlet_stream`]. The
    /// money moved EXACTLY ONCE on that first settle, so this settle skips the
    /// ENTIRE money move — NO persist and NO capture run. The caller still
    /// resolves `Committed` (the money is durably accounted), but the handler
    /// flags NO mutation (unchanged owned state), so no spurious Class-C persist
    /// is scheduled.
    ///
    /// DISTINCT from `Settled(None)`: that is a genuine FIRST settle that moved
    /// money (release/refund + record clear) but captured no receipt (zero-cost
    /// / no adapter / capture failed) — owed a persist. `AlreadySettled` touched
    /// nothing at all. Separating them is why the pre-commit read is
    /// authoritative even across a persist failure: an in-closure `bool` return
    /// is discarded by `commit_class_s_keep` on a persist `Err`
    /// (`persist_state_fail_closed(..).map(|()| value)` only maps on `Ok`), which
    /// would let the external capture re-run and double-bill.
    AlreadySettled,
}

/// §5.4.5 close-time economic settlement of a streaming-native invocation, run
/// inside the per-context actor on owned state.
///
/// # Confused-deputy guard
///
/// The reservation was made against a specific actor-instance `generation`. If
/// this actor's generation differs, the original instance was despawned and a
/// NEW instance respawned for the same `context_id` between reserve and settle
/// (an import replace / node teardown+respawn). Releasing the cumulative counter
/// or refunding budget against THIS instance's owned state would corrupt the
/// WRONG context's economy. So on a mismatch the settlement does NOT touch owned
/// state — it returns
/// [`StreamSettleOutcome::CapturedWithoutMutation`](StreamSettleOutcome::CapturedWithoutMutation):
/// it STILL captures the §19.15.5 receipt for rendered service against the
/// open-time `economic_policy_snapshot` only (a payment-adapter call that mutates
/// no owned Class-S state — H8 "service rendered is billed", matching the
/// no-actor fallback), but SKIPS the cumulative-counter release and the budget
/// refund. The unspent escrow and counter of the original (crash-restored)
/// reservation are instead reconciled by the durable [`StreamReservationRecord`](scp_runtime_core::context::outlets::invoke::StreamReservationRecord)
/// and its restore sweep ([`reconcile_stream_reservations`]), which owns THIS
/// context's own state. `generation` is a Class-C structural field read through
/// the cell `Deref`.
///
/// Order (matches the reference "release FIRST"): (1) RELEASE the unspent R4
/// HIGH-1 cumulative-counter reserve back to the owned §7.3.8 `AmountCumulative`
/// counter, and (2) REFUND the unspent escrow to the invoker's budget tracker —
/// both under ONE fail-closed
/// [`commit_class_s_keep`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_keep)
/// so the two durable bookkeeping mutations land atomically; then (3) capture
/// the §19.15.5 `PaymentReceipt` for the EXACT billed amount off-persist,
/// against the LIVE per-context economic policy (falling back to the open-time
/// [`EconomicPolicySnapshot`](scp_runtime_core::context::outlets::invoke::EconomicPolicySnapshot)
/// only when the live policy is absent — H8 "service rendered is billed").
///
/// Capture runs INDEPENDENTLY of the release/refund persist: a persist failure
/// is KEEP'd in memory (the actor run loop retries the durable write) and logged,
/// and capture still proceeds. Returns the captured receipt, or `None` when
/// nothing was billed, no payment adapter / policy is configured, or capture
/// failed (a `PaymentCaptureFailed` local event records the failure — the billed
/// budget is NOT reversed).
///
/// # Exactly-once billing — the two-layer model (SCP-OUT-046)
///
/// The external payment capture is NOT transactional with the durable owned
/// state, so exactly-once is provided by two complementary layers (one
/// runtime-enforced, one delegated to the adapter):
///
/// 1. **The durable `settled` flag (concurrent guard, same-process,
///    authoritative).** For a witness-bearing xctx settle the flag is read at the
///    TOP of this function (pre-commit, through the cell `Deref`) and set inside
///    the money-move persist. Because the per-context actor serializes every
///    settle through its mailbox, this read wins any CONCURRENT double-settle race
///    (two overlapping recovery sweeps, or a sweep racing the live seal task): the
///    first settle moves the money + sets the flag; every later settle observes it
///    and returns [`StreamSettleOutcome::AlreadySettled`] BEFORE any persist or
///    capture. The read is deliberately pre-commit — an in-closure gate cannot
///    survive a persist `Err` (`commit_class_s_keep` discards the closure's return
///    on failure), which would let the external capture re-run and double-bill.
///
/// 2. **The payment adapter idempotency key (crash-window layer — a REQUIRED
///    ADAPTER CONTRACT, not a runtime guarantee).** The flag cannot close the
///    unavoidable CRASH window: a first settle that captures its receipt, then
///    fails the money-move persist, then crashes before the run-loop retry lands,
///    leaves the durable witness at `settled == false`, so crash recovery
///    re-settles and re-captures. The runtime does NOT itself close this window:
///    it does not maintain a capture-dedup ledger keyed by `request_id`. What the
///    runtime provides is the STABLE IDEMPOTENCY KEY — every capture flows through
///    [`authorize_and_capture_stream_billed`], which sets
///    [`PaymentMetadata::idempotency_key`](scp_runtime_types::economy::adapter::PaymentMetadata::idempotency_key)
///    to the stream `request_id` on `authorize`, and (because `capture` carries no
///    key of its own) lets capture idempotency ride the authorization identity
///    derived from that keyed authorize. The `request_id` is stable across the
///    crash (recovery rebuilds the identical settlement from the durable witness),
///    so a crash-window re-run reconstructs the identical authorize key.
///
///    Whether that re-run actually bills ONCE therefore DEPENDS ENTIRELY on the
///    INJECTED [`PaymentAdapter`](scp_runtime_types::economy::adapter::PaymentAdapter): exactly-once
///    across a crash requires the adapter to (a) DEDUP `authorize` on
///    `idempotency_key` AND (b) be IDEMPOTENT on `capture` of an already-captured
///    authorization. An adapter that ignores the key WILL double-bill across a
///    crash and the runtime cannot detect or prevent it. This is the
///    MUST-honor adapter contract stated on the trait (see
///    [`PaymentAdapter::authorize`](scp_runtime_types::economy::adapter::PaymentAdapter::authorize)
///    /
///    [`PaymentAdapter::capture`](scp_runtime_types::economy::adapter::PaymentAdapter::capture)).
///    A durable "captured" sub-flag would NOT help — capture is external and
///    non-transactional, so a sub-flag would only shrink, never close, the window.
///    The RUNTIME-ENFORCED root close is a runtime capture-dedup ledger keyed by
///    `request_id`, tracked as the follow-up
///    <https://github.com/limn-works/scp/issues/2156>; until it lands, crash-window
///    exactly-once is a delegated adapter contract, not a runtime guarantee.
#[allow(
    clippy::too_many_lines,
    reason = "one linear close-time settlement: unspent math + live-policy read + \
              combined release/refund persist + off-persist capture with capture-failure \
              recording — splitting it would scatter the fixed ordering the doc-comment pins"
)]
pub async fn settle_outlet_stream(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    settlement: scp_runtime_core::context::outlets::invoke::StreamSettlement,
    generation: u64,
    // SCP-OUT-046 CRITICAL — the cross-context streaming-saga witness key. `Some`
    // ⇒ this settle reads `xctx_committed_stream_outputs[saga_id].settled` FIRST
    // (in-closure, actor-serialized ⇒ authoritative): if already `true` a prior
    // settle moved the money exactly once, so the WHOLE money move (release +
    // refund + capture) is a no-op; otherwise it moves the money AND flips
    // `settled` to `true` in the SAME Class-S persist (atomic money+flag; the flag
    // is THE xctx double-refund guard, closing the concurrent-double-settle TOCTOU
    // between two recovery sweeps or a sweep racing the live seal task). On a
    // generation mismatch it instead DEFERS the entire settlement (no capture) so
    // crash recovery completes it exactly once against the restored instance
    // rather than double-billing.
    witness_saga_id: Option<&scp_runtime_types::context::supervisor::saga_journal::SagaId>,
) -> StreamSettleOutcome {
    // Destructure up front so the Fix-D generation-mismatch branch below can
    // read the settlement for its snapshot-policy capture. `reserved`
    // (= billed + refund) is the TOTAL escrow hold the pump accrued over the
    // stream's life — the open-time hold PLUS every accepted credit-grant
    // top-up (`apply_reserved_top_up` extends the same ledger `reserved` is read
    // from at close), NOT the open-time hold alone. The clean path operates on
    // `billed_amount` / `refund_amount` (not `reserved`); `reserved` is the
    // audit/receipt-provenance figure, kept here only to assert the money-
    // conservation invariant below. (Record detection uses `has_record` —
    // whether an entry actually exists — NOT `reserved > 0`.)
    let scp_runtime_core::context::outlets::invoke::StreamSettlement {
        context_id,
        invoker_did,
        reserved,
        billed_amount,
        refund_amount,
        billed_count,
        request_id,
        economic_policy_snapshot,
        amount_cumulative_reserved,
        ucan_cid,
        cost_per_chunk,
        ..
    } = settlement;

    // Money-conservation invariant: the total hold is exactly billed + refund
    // (open + Σgrants). The settlement is CONSTRUCTED this way at pump close, so
    // a violation is a runtime-internal bug, not attacker input — a debug assert
    // documents + guards it without a release-build cost.
    debug_assert_eq!(
        reserved.value(),
        billed_amount.value().saturating_add(refund_amount.value()),
        "StreamSettlement.reserved must equal billed + refund"
    );

    // SCP-OUT-046 CRITICAL (pass-3) — AUTHORITATIVE pre-commit idempotency read.
    // For a witness-bearing xctx settle, read the durable `settled` flag through
    // the cell `Deref` BEFORE the commit block. The per-context actor serializes
    // every settle for this context through its mailbox, so no other settle
    // interleaves within this single handler turn — this read is authoritative and
    // wins any concurrent-double-settle race (two overlapping recovery sweeps, or a
    // sweep racing the live seal task).
    //
    // It is placed BEFORE the fail-closed commit ON PURPOSE. `commit_class_s_keep`
    // runs `persist_state_fail_closed(..).map(|()| value)`: on a persist FAILURE the
    // closure's return is DISCARDED (mapped only on `Ok`), so an in-closure "already
    // settled" signal cannot survive a persist `Err`. If the money move were gated
    // only inside the closure, an already-settled settle whose (redundant) persist
    // then failed would fall through to the external capture below and bill a SECOND
    // time — the xctx path has NO `stream_reservations` reconcile net to dedup the
    // capture (streaming saga runs with `settlement_sink = None`). Reading the flag
    // here, before any persist, closes that window: if a prior settle already moved
    // the money exactly once, skip the WHOLE settlement (no persist, no capture) and
    // resolve `Committed` via `AlreadySettled`. The first-settle atomic money+flag
    // SET stays inside the closure below (money and `settled` land in ONE persist).
    if let Some(sid) = witness_saga_id
        && cell
            .class_s()
            .xctx_committed_stream_outputs
            .get(sid)
            .is_some_and(|w| w.settled)
    {
        tracing::debug!(
            context_id = %context_id,
            request_id = %hex::encode(request_id),
            "outlet stream settlement (xctx saga): witness already settled \
             (authoritative pre-commit read) — skipping the whole settlement \
             (no persist, no capture)"
        );
        return StreamSettleOutcome::AlreadySettled;
    }

    // Money-conservation fail-closed (crypto): `billed_amount` and the
    // (`billed_count`, `cost_per_chunk`) pair are INDEPENDENT settlement fields,
    // but the captured `PaymentReceipt` (a money artifact) must never bill MORE
    // than `cost_per_chunk × billed_count`. Cap the captured amount at that
    // per-chunk-derived figure so a settlement constructed with an inflated
    // `billed_amount` can never OVER-charge the invoker (a `cost × count`
    // overflow derives `0` — capture nothing rather than a bogus amount). `min`
    // only ever REDUCES the captured amount; an under-stated `billed_amount`
    // (e.g. a zero-cost / release-only settlement) is left as-is. The refund
    // leg (`refund_amount`, computed independently as `reserved − billed`) is
    // unaffected.
    let derived_billed = cost_per_chunk
        .value()
        .checked_mul(u64::from(billed_count))
        .unwrap_or(0);
    let billed_amount = Amount::new(billed_amount.value().min(derived_billed));

    // Fix-D confused-deputy handling. The reservation was made against a
    // specific actor-instance `generation`. If this actor's generation differs,
    // the original instance was despawned and a NEW one respawned for the same
    // `context_id` (crash-respawn or import-replace) between reserve and settle.
    // We CANNOT distinguish those here, and releasing/refunding against THIS
    // instance's owned state could corrupt the WRONG context's economy — so we
    // touch NO owned state. But the service WAS rendered (H8), so we STILL
    // capture the §19.15.5 receipt against the OPEN-TIME policy SNAPSHOT (never
    // the live per-context policy — this may be a different context), via the
    // supervisor payment adapter, exactly like the no-actor fallback in
    // `settle_outlet_stream_via_actor`. The durable escrow hold + cumulative
    // counter reserve are left in place: on a crash-restore the restore-time
    // `ReconcileStreamReservations` sweep releases them from the persisted
    // recovery record; on an import-replace they were already dropped with the
    // replaced state (the record is stripped on export). Either way this path
    // does NOT clear the record.
    if generation != cell.generation {
        // SCP-OUT-046 CRITICAL — a witness-bearing cross-context streaming
        // settlement DEFERS ENTIRELY on a generation mismatch: touch no owned
        // state AND do NOT capture. Touching owned state is unsafe here (this may
        // be the WRONG respawned context), so the release/refund MUST defer to
        // recovery on the restored instance regardless. Bundling the capture into
        // that deferral keeps the whole settlement single-shot and avoids relying
        // on the payment adapter to collapse an eager capture here against
        // recovery's — the durable witness stays `settled == false`, so crash
        // recovery completes the WHOLE settlement (refund + release + capture)
        // exactly once against the restored instance, using the SAME durable
        // `request_id` as this call's idempotency key.
        if witness_saga_id.is_some() {
            tracing::debug!(
                context_id = %context_id,
                reserved_generation = generation,
                live_generation = cell.generation,
                "outlet stream settlement (xctx saga) landed on a replaced instance — \
                 deferring the whole settlement to crash recovery (witness left unsettled)"
            );
            return StreamSettleOutcome::CapturedWithoutMutation(None);
        }
        tracing::debug!(
            context_id = %context_id,
            reserved_generation = generation,
            live_generation = cell.generation,
            "outlet stream settlement landed on a replaced actor instance — \
             capturing the rendered bill against the open-time policy snapshot \
             without touching owned state (Fix-D)"
        );
        let (Some(adapter), Some(policy)) = (
            deps.payment_adapter.as_ref(),
            economic_policy_snapshot.map(|snap| snap.policy),
        ) else {
            return StreamSettleOutcome::CapturedWithoutMutation(None);
        };
        if billed_amount.value() == 0 {
            return StreamSettleOutcome::CapturedWithoutMutation(None);
        }
        return match authorize_and_capture_stream_billed(
            adapter.as_ref(),
            &policy,
            &invoker_did,
            billed_amount,
            request_id,
            &context_id,
        )
        .await
        {
            Ok(receipt) => {
                tracing::debug!(
                    request_id = %hex::encode(request_id),
                    billed = billed_amount.value(),
                    receipt_id = %hex::encode(receipt.receipt_id),
                    "outlet stream settlement captured PaymentReceipt on a replaced \
                     instance (reserves left for the reconcile sweep)"
                );
                StreamSettleOutcome::CapturedWithoutMutation(Some(receipt))
            }
            Err(err) => {
                // H8: service rendered but capture failed on a replaced instance.
                // There is no trustworthy owned receive buffer to emit a
                // `PaymentCaptureFailed` event into here (this may be the wrong
                // context) — log only; the reserve record stays for the sweep.
                tracing::warn!(
                    context_id = %context_id,
                    "outlet stream settlement: payment capture failed on a replaced \
                     instance: {err}"
                );
                StreamSettleOutcome::CapturedWithoutMutation(None)
            }
        };
    }

    // ---- Matching live instance: the clean close-time settlement. ----

    // The UNSPENT cumulative reserve to release: `reserved − billed_count ×
    // cost_per_chunk` (saturating). A degenerate `billed × cost` overflow FAILS
    // CLOSED — releases nothing, leaving the counter conservatively over-charged
    // (never under-charged). Mirrors
    // [`CounterReserveSettlement::unspent_release_amount`](scp_runtime_core::context::outlets::dispatch::CounterReserveSettlement::unspent_release_amount).
    let unspent_release = u64::from(billed_count)
        .checked_mul(cost_per_chunk.value())
        .map_or(0, |billed| {
            amount_cumulative_reserved.saturating_sub(billed)
        });
    // An empty `ucan_cid` (legacy / test caller with no durable counter
    // reservation) has no counter to release to.
    let should_release = unspent_release > 0 && !ucan_cid.is_empty();

    // Read the LIVE per-context economic policy for capture BEFORE the commit
    // borrows the cell. Prefer live (it may have changed via governance since
    // open); fall back to the open-time snapshot (H8) when the live policy is
    // absent. Routed through the non-persisting `class_c_view()`.
    let capture_policy = cell
        .class_c_view()
        .governance_class_c_mut()
        .economic_policy_mut()
        .clone()
        .or_else(|| economic_policy_snapshot.map(|snap| snap.policy));

    // Release the cumulative reserve + refund the escrow under ONE fail-closed
    // persist. Both are owned-state writes; combining them means either both
    // survive a coalesce-window crash or the KEEP'd in-memory mutation is
    // retried by the run loop.
    // Fix-D: the crash-recovery record's WHOLE purpose is refunding UNSPENT
    // escrow on a crash where this clean settle never runs. This clean terminal
    // has fully accounted the escrow (release + refund above), so the record is
    // now stale and MUST be removed in the SAME persist — otherwise a later
    // restart's reconcile sweep would see it and double-release. Remove it
    // UNCONDITIONALLY (not gated on `reserved`/`cum`): a record can exist even
    // when the ledger-derived `reserved` settled to `0` — e.g. a zero-escrow-
    // open stream whose first grant CREATED a record and then had its apply
    // REJECTED (the reverse un-bumped `reserved_escrow` to 0 but left the entry)
    // — and that 0-record must not linger in durable state. `has_record` (read
    // before the commit borrows the cell) keeps a truly recordless stream
    // (zero-cost, no grant) skipping the persist entirely; the removal inside is
    // a no-op if somehow absent. Removing a record NEVER changes budget: the
    // refund is the independent `refund_amount` reverse above; the record is
    // only the crash-recovery figure a clean settle supersedes.
    let request_key = hex::encode(request_id);
    let has_record = cell
        .class_s()
        .stream_reservations
        .contains_key(&request_key);
    // SCP-OUT-046 CRITICAL: a witness-bearing xctx settle ALWAYS persists (even a
    // zero-money settle) so the `settled` flag is flipped atomically with any
    // money move — recovery reads the flag to know the settlement completed. The
    // already-settled case has ALREADY returned above (the authoritative
    // pre-commit read), so reaching here is necessarily the FIRST settle for this
    // witness; the closure just SETS `settled` in the same persist as the money.
    let witness_for_commit = witness_saga_id.cloned();
    if should_release || refund_amount.value() > 0 || has_record || witness_for_commit.is_some() {
        let invoker_for_commit = invoker_did.clone();
        let ucan_for_commit = ucan_cid.clone();
        let commit_result = cell
            .commit_class_s_keep(deps, &context_id, move |mut view| {
                let state = view.rest_mut();
                // SCP-OUT-046 CRITICAL — FIRST-settle atomic money+flag SET. The
                // authoritative idempotency decision happened PRE-COMMIT (above): an
                // already-settled witness returned `AlreadySettled` before this block,
                // and the per-context actor serializes settles so no other settle
                // interleaves between that read and this persist. Reaching here is
                // therefore the first settle — flip `settled` in the SAME Class-S
                // persist as the money move below so money and flag land (or KEEP)
                // together, making `settled` the durable, atomic record that the
                // refund + §7.3.8 counter release actually happened. (Gating the money
                // move on the flag INSIDE the closure would be unsound on its own: a
                // fallible persist discards the closure's return on `Err`, so a
                // persist-failed already-settled settle could still reach the external
                // capture below — the pre-commit read closes exactly that window.)
                // NOTE (R2, H8-accepted cost): `settled` flips HERE, in the
                // money-move persist, BEFORE and INDEPENDENT of the external
                // capture below. So a capture that fails after this persist lands
                // is a terminal lost-bill (future re-settles see `settled == true`
                // and short-circuit, never re-capturing) — a deliberate
                // best-effort-once tradeoff, detailed at the capture-failure `Err`
                // branch below.
                if let Some(sid) = witness_for_commit.as_ref()
                    && let Some(w) = state
                        .class_s_mut()
                        .xctx_committed_stream_outputs
                        .get_mut(sid)
                {
                    w.settled = true;
                }
                if should_release {
                    // The unspent amount returns to every counter the open
                    // charged: the token's and each capped ancestor's (spec
                    // 07 §7.3.8 "Caveat counters").
                    scp_protocol::trust::caveat_counters::release_chain(
                        &mut state.class_s_mut().caveat_counters,
                        &ucan_for_commit,
                        CaveatKind::AmountCumulative,
                        unspent_release,
                    );
                }
                if refund_amount.value() > 0 {
                    state
                        .governance_mut()
                        .budget_tracker
                        .reverse_spend(&invoker_for_commit, refund_amount);
                }
                // Unconditionally drop the crash-recovery record on the clean
                // terminal (no-op if absent) — the double-release guard.
                state.class_s_mut().stream_reservations.remove(&request_key);
                Ok(())
            })
            .await;
        if let Err(err) = commit_result {
            // KEEP semantics: the in-memory release/refund IS applied; the run loop
            // retries the durable write. Capture runs regardless (H8). If this FIRST
            // settle's persist fails and the process crashes before the retry lands,
            // the durable witness stays `settled == false` and crash recovery
            // re-settles with the SAME durable `request_id` — the payment adapter's
            // idempotency key collapses the re-capture (the two-layer exactly-once
            // model; see the fn doc-comment).
            tracing::warn!(
                context_id = %context_id,
                request_id = %hex::encode(request_id),
                "outlet stream settlement: release/refund persist failed (kept in memory): {err}"
            );
        }
    }

    // Capture the §19.15.5 PaymentReceipt for the EXACT billed amount. Skip when
    // nothing was billed or no adapter/policy is configured (the legitimate
    // zero-cost / no-payment-rail default).
    let (Some(adapter), Some(policy)) = (deps.payment_adapter.as_ref(), capture_policy.as_ref())
    else {
        return StreamSettleOutcome::Settled(None);
    };
    if billed_amount.value() == 0 {
        return StreamSettleOutcome::Settled(None);
    }
    match authorize_and_capture_stream_billed(
        adapter.as_ref(),
        policy,
        &invoker_did,
        billed_amount,
        request_id,
        &context_id,
    )
    .await
    {
        Ok(receipt) => {
            tracing::debug!(
                request_id = %hex::encode(request_id),
                billed = billed_amount.value(),
                billed_count,
                receipt_id = %hex::encode(receipt.receipt_id),
                "outlet stream settlement captured PaymentReceipt"
            );
            StreamSettleOutcome::Settled(Some(receipt))
        }
        Err(err) => {
            // Capture failed AFTER service was rendered (H8): the billed budget
            // is NOT reversed — only the unspent refund (already applied above)
            // is returned. Surface a `PaymentCaptureFailed` LOCAL event for the
            // reconciliation audit trail (ADR-051 §6 — per-payee, non-durable).
            //
            // R2 — capture-failure LOST-BILL, the explicit H8-accepted cost. On a
            // witness-bearing xctx settle the durable `settled` flag was flipped to
            // `true` in the money-move persist ABOVE, BEFORE (and independent of)
            // this external capture. So a transient `capture` failure here is
            // terminal for the bill: `settled == true` means every FUTURE re-settle
            // short-circuits at the authoritative pre-commit read
            // (`AlreadySettled`) and NEVER re-captures. Capture is deliberately
            // BEST-EFFORT-ONCE — the failed bill is reconciled out-of-band via this
            // `PaymentCaptureFailed` audit event, NOT auto-retried — an
            // invoker-favoring tradeoff (the invoker is never re-charged, the payee
            // absorbs a rail-transient loss surfaced in the audit trail) chosen over
            // a retry loop that could double-bill or wedge settlement. This is the
            // accepted cost of flipping the durable flag pre-capture (which is
            // itself REQUIRED so recovery can tell a completed settlement from an
            // un-run one); it is documented behavior, not a defect to "fix" by
            // reversing budget or re-capturing.
            tracing::warn!(
                context_id = %context_id,
                "outlet stream settlement: payment capture failed: {err}"
            );
            let event = scp_protocol::context::membership::ContextEvent::PaymentCaptureFailed {
                action: "outlet_stream".to_owned(),
                actor_did: invoker_did.clone(),
                error: err.to_string(),
                cost: Some(billed_amount.value()),
            };
            deps.emit_event_into(cell.class_c_view().receive_buffer_mut(), event, &context_id);
            StreamSettleOutcome::Settled(None)
        }
    }
}

/// Fix-D restore-time streaming crash-recovery sweep core, run inside the
/// per-context actor on owned state.
///
/// Drains `ClassSState.stream_reservations` under ONE fail-closed
/// [`commit_class_s_keep`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_keep).
/// For each unresolved record it REFUNDS the full `reserved_escrow` to the
/// invoker's `MemberBudgetTracker` (`reverse_spend`, saturating) and RELEASES the
/// full `amount_cumulative_reserved` back to the §7.3.8 `AmountCumulative` counter
/// keyed by `ucan_cid` (`release`, saturating). The billed count is unknown once
/// the pump is gone, so the FULL reserved amounts are returned — conservative:
/// the invoker is never over-charged and the cumulative cap is never
/// over-consumed. Billing for rendered service is authoritative only where a
/// settle actually fired: on a SOFT respawn the pump survived the actor restart
/// and its close-time
/// [`CapturedWithoutMutation`](StreamSettleOutcome::CapturedWithoutMutation)
/// settle captured the manifest-anchored bill before this sweep runs; on a HARD
/// crash (the pump died with the process, no settle ever fired) no manifest
/// reaches settle, so service rendered before the crash is un-billed — the
/// operator absorbs it (the correct, invoker-favoring direction). Either way the
/// sweep never bills; it only returns the unspent reserve. Runs REGARDLESS of
/// generation — a restore overwrites
/// `PerContextState::generation` with a fresh spawn generation, and the reserves
/// are this restored context's OWN state. The releases + the clear land in the
/// SAME persist, so the sweep is idempotent across restarts.
///
/// Returns the number of records reconciled.
///
/// # Errors
///
/// [`ContextError::PersistenceFailed`] if the fail-closed persist did not land.
/// The in-memory releases + clear are KEEP'd regardless (the run loop retries
/// the durable write; a restart before it lands re-runs the sweep from the
/// restored record — idempotent).
pub async fn reconcile_stream_reservations(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
) -> Result<usize, ContextError> {
    let count = cell.class_s().stream_reservations.len();
    if count == 0 {
        return Ok(0);
    }
    cell.commit_class_s_keep(deps, context_id, move |mut view| {
        let state = view.rest_mut();
        // Take the map out so the per-record reversal can borrow the sibling
        // governance / caveat-counter state mutably without aliasing.
        let records = std::mem::take(&mut state.class_s_mut().stream_reservations);
        for record in records.into_values() {
            if record.reserved_escrow.value() > 0 {
                // Refund the FULL open-time escrow hold — the pump is gone and
                // the billed count is unknown. Saturating (`reverse_spend`), so a
                // benign over-refund of an already-settled hold is a no-op.
                state
                    .governance_mut()
                    .budget_tracker
                    .reverse_spend(&record.invoker_did, record.reserved_escrow);
            }
            if record.amount_cumulative_reserved > 0 && !record.ucan_cid.is_empty() {
                // Release the FULL cumulative reserve back to every counter
                // the open charged (spec 07 §7.3.8 "Caveat counters").
                scp_protocol::trust::caveat_counters::release_chain(
                    &mut state.class_s_mut().caveat_counters,
                    &record.ucan_cid,
                    CaveatKind::AmountCumulative,
                    record.amount_cumulative_reserved,
                );
            }
        }
        Ok(())
    })
    .await?;
    Ok(count)
}

/// §5.4.5 open-time escrow REVERSAL on actor-owned state — the actor-mailbox
/// port of the reference `ContextManager::outlet_stream_reverse_spend`.
///
/// Credits `amount` back to `member_did`'s
/// [`MemberBudgetTracker`](scp_protocol::economy::budget::MemberBudgetTracker)
/// via [`reverse_spend`](scp_protocol::economy::budget::MemberBudgetTracker::reverse_spend)
/// — infallible / SATURATING at `0`, so a double-refund (a Drop-guard reversal
/// after an explicit settlement already returned the hold) is a safe no-op —
/// under a fail-closed
/// [`commit_class_s_keep`](scp_runtime_core::context::actor::class_s::ClassSCell::commit_class_s_keep),
/// so the returned budget survives a coalesce-window crash the same way the
/// original debit does.
///
/// # Errors
///
/// [`ContextError::PersistenceFailed`] when the fail-closed persist does not land
/// (the credit is KEEP'd in memory — the run loop retries the durable write).
pub async fn reverse_stream_escrow(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    member_did: &DID,
    amount: Amount,
) -> Result<(), ContextError> {
    let member_did_owned = member_did.clone();
    cell.commit_class_s_keep(deps, context_id, move |mut view| {
        view.rest_mut()
            .governance_mut()
            .budget_tracker
            .reverse_spend(&member_did_owned, amount);
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Phase 3a: settle_outlet_economy_capture (actor handler entry point)
// ---------------------------------------------------------------------------

/// Phase 3 of the outlet economy pipeline on executor SUCCESS, run inside
/// the per-context actor on owned state. Performs post-invocation
/// participation bookkeeping + consequence enforcement, then captures the
/// escrowed payment, and finally commits the ticket.
///
/// Returns the triggered consequences and the optional payment receipt.
///
/// `downward_auth_sink` (ADR-049 §9, RED-CS3): a CALLER-OWNED
/// `&mut Option<ClassSCommitToken>` that this function POPULATES with a
/// fail-closed-persist obligation if consequence enforcement performed a
/// downward-authorization mutation (a `suspended_capabilities` GROW or an
/// `AssignRole` role-assignment replacement). The token is a caller-owned
/// sink rather than part of the return value SO IT SURVIVES THE PAYMENT-CAPTURE
/// ERROR PATH: the mutation is applied in memory BEFORE the fallible payment
/// capture, and on capture failure this function returns `Err` early — a
/// returned token would be STRANDED/DROPPED by that `?` (tripping the token's Drop
/// guard on a path that legitimately must still persist, or losing the obligation
/// entirely — the RED-CS3 hole). With the token living in the caller's `Option`,
/// passed by `&mut`, an early `return Err` here does NOT drop it; the cell-holding
/// caller ([`settle_outlet_economy`]) commits it fail-closed AFTER the call
/// regardless of Ok/Err. On payment-capture failure the ticket is reversed (budget
/// / velocity / rate-limit) and the error surfaced; the in-memory downward-auth
/// mutation is NOT reversed (keep-direction).
///
/// # Errors
///
/// Propagates [`ContextError::PermissionDenied`] when payment capture
/// fails after a successful execution.
pub async fn settle_outlet_economy_capture(
    mut view: scp_runtime_core::context::actor::class_s::ClassCMut<'_>,
    deps: &ActorDeps,
    context_id: &str,
    invoker_did: &DID,
    ticket: OutletEconomyTicket,
    downward_auth_sink: &mut Option<scp_runtime_core::context::actor::class_s::ClassSCommitToken>,
) -> Result<
    (
        Vec<scp_protocol::trust::consequence::TriggeredConsequence>,
        Option<PaymentReceipt>,
    ),
    ContextError,
> {
    let event_log = &deps.event_log;
    let event_tx = deps.event_tx.clone();
    let clock = deps.clock.as_ref();
    let payment_adapter = deps.payment_adapter.clone();

    let now = clock.now_secs();
    let (events_for_consequences, convergent_now) = deps
        .domains
        .governance
        .event_log_entries_for_consequences_after_side_effect(
            view.receive_buffer_mut(),
            context_id,
            now,
            event_log.as_ref(),
        );
    let consequence_rules = view
        .governance_class_c_mut()
        .consequence_rules_mut()
        .clone();

    let consequences = post_outlet_invocation_bookkeeping(
        &events_for_consequences,
        invoker_did,
        context_id,
        now,
        convergent_now,
        view.governance_class_c_mut().participation_cache_mut(),
        &consequence_rules,
    );

    // Consequence path (ADR-049 §9 / RED-CS3). `consequence_split()` yields the
    // consequence-engine split — disjoint Class-C / structural borrows plus the
    // consequence-only `ConsequenceRoleStateMut` (the ONE role view exposing the
    // downward-auth GROW + demotion) — from the field-granular cell view, with NO
    // whole `&mut PerContextState` and NO `&mut` reach into any PRIVATIZED Class-S
    // sub-struct. (`ceiling` is read-only even here; the GROW
    // `suspended_capabilities` / the role-assignment demotion are applied
    // through methods.) Consequence EVALUATION stays best-effort (the run loop
    // coalesce-persists); only a downward-auth OUTCOME owes a fail-closed persist,
    // which the cell-holding caller performs when `downward_auth_applied` is set.
    let mut split = view.consequence_split();
    // The GROW arms the caller-owned `downward_auth_sink` directly (GAP-A closed),
    // so the mutation's fail-closed-persist obligation survives the payment-capture
    // error path below (a returned token would be stranded/dropped by the early
    // `return Err` — RED-CS3).
    let _ = deps
        .domains
        .governance
        .enforce_triggered_consequences(
            &mut split,
            &scp_runtime_core::context::shared::governance::EnforceConsequencesCtx {
                context_id,
                member_did: invoker_did,
                now,
                triggered: &consequences,
                rules: &consequence_rules,
                clock,
                event_log: event_log.as_ref(),
                event_tx: event_tx.as_ref(),
            },
            downward_auth_sink,
        )
        .await;

    let payment_receipt = match (
        payment_adapter.as_ref(),
        ticket.escrow.as_ref(),
        ticket.policy_for_capture.as_ref(),
    ) {
        (Some(_), Some(prepared), policy_opt) => {
            match deps
                .complete_outlet_payment(policy_opt, prepared, &ticket.metrics_for_capture)
                .await
            {
                Ok(receipt) => receipt,
                Err(capture_err) => {
                    // Reverse the Class-C governance economy bookkeeping through
                    // the field-granular `GovernanceClassCMut` view (no `&mut`
                    // path to any Class-S sub-struct; coalesce-persisted).
                    let gov = view.governance_class_c_mut();
                    if let Some(cost) = ticket.deducted_cost {
                        gov.budget_tracker_mut().reverse_spend(invoker_did, cost);
                    }
                    gov.velocity_tracker_mut()
                        .rollback(invoker_did, ticket.velocity_token);
                    if ticket.needs_hard_rate_limit_refund {
                        gov.hard_rate_limit_mut().refund(invoker_did);
                    }
                    let mut ticket = ticket;
                    ticket.consumed = true;
                    ticket.needs_hard_rate_limit_refund = false;
                    return Err(invocation_error_to_context(capture_err));
                }
            }
        }
        _ => None,
    };

    let _cost = commit_outlet_economy_ticket(ticket);
    Ok((consequences, payment_receipt))
}

// ---------------------------------------------------------------------------
// Phase 3b: rollback_outlet_economy (actor handler entry point)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Supervisor-side orchestrator: invoke_outlet_with_economy
// ---------------------------------------------------------------------------

/// Single Phase-3 settle entry point for the actor
/// [`SettleOutletEconomy`](scp_runtime_core::context::actor::commands::OutletsCommand::SettleOutletEconomy)
/// handler. Dispatches the request to
/// [`settle_outlet_economy_capture`] (success) or [`rollback_outlet_economy`]
/// (failure) on owned state and assembles the [`OutletSettleOutcome`].
///
/// # Errors
///
/// Propagates the capture path's [`ContextError`] on payment-capture
/// failure. The rollback path is infallible.
pub async fn settle_outlet_economy(
    cell: &mut scp_runtime_core::context::actor::class_s::ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    invoker_did: &DID,
    request: OutletSettleRequest,
) -> Result<OutletSettleOutcome, ContextError> {
    // Confused-deputy guard: the reservation was made against a specific
    // actor-instance generation. If this actor's generation differs, the
    // original instance was despawned and a NEW instance respawned for
    // the same `context_id` between reserve and settle (e.g. an import
    // replace). Capturing or refunding against THIS instance's owned
    // budget / velocity / rate-limit would corrupt the wrong context's
    // economy state. Reject without touching this state — void only the
    // EXTERNAL escrow (a real payment hold from the prior instance's
    // reserve) and consume the ticket so it does not leak or trip the
    // unbalanced-Drop guard. `generation` is a Class-C structural field read
    // through the `Deref` to `&PerContextState`.
    if request.generation() != cell.generation {
        let expected = request.generation();
        let actual = cell.generation;
        let ticket = request.into_ticket();
        ticket
            .void_external_and_consume(deps.payment_adapter.as_ref())
            .await;
        return Err(ContextError::ContextNotRegistered(format!(
            "SCP-OUTLET-6088: outlet-economy settle for context '{context_id}' landed on a replaced \
             actor instance (reserved generation {expected}, live generation {actual}); escrow \
             voided, reservation not captured"
        )));
    }

    match request {
        OutletSettleRequest::Capture { ticket, .. } => {
            // Read the committed cost before the ticket is consumed by
            // the capture path so it can be threaded into the event.
            let cost = ticket.deducted_cost;
            // The capture path runs consequence enforcement plus post-invocation
            // participation bookkeeping — it reaches the receive buffer, role
            // state, membership, and the checkpoint counter in ADDITION to the
            // Class-C governance economy fields. `class_c_view()` hands out a
            // `ClassCMut` holding all of those as disjoint field references;
            // `consequence_split()` (inside `settle_outlet_economy_capture`) yields
            // the `ConsequenceStateSplit` shape (consequence-only GROW role view)
            // with NO whole `&mut PerContextState` and NO Class-S reach. Evaluation
            // coalesces
            // through the run loop; the downward-auth outcomes — a
            // consequence-engine capability suspension or an `AssignRole` demotion
            // — populate the caller-owned `downward_auth_obligation` token sink and
            // are persisted fail-closed below (ADR-049 §9, RED-CS3). The sink is
            // owned HERE (not returned by the callee) so the obligation survives the
            // callee's payment-capture error path — a returned token would be
            // stranded/dropped by that early `return Err`, tripping its Drop guard on
            // a path that must still persist or losing the obligation. The token
            // carrier (vs. a `bool`) makes a populated-but-undischarged obligation a
            // Drop-guard PANIC in debug/CI.
            let mut downward_auth_obligation: Option<
                scp_runtime_core::context::actor::class_s::ClassSCommitToken,
            > = None;
            let capture_result = settle_outlet_economy_capture(
                cell.class_c_view(),
                deps,
                context_id,
                invoker_did,
                ticket,
                &mut downward_auth_obligation,
            )
            .await;
            // Fail-closed persist (token `commit`) of an applied downward-auth
            // mutation (keep-direction), run on BOTH the Ok and Err arms: the
            // mutation is already in memory; commit it before acking so a
            // coalesce-window crash cannot silently re-grant the removed authority.
            // `take()` discharges the Drop guard. The view above has been consumed,
            // so the `&mut cell` borrow is released here. ERROR PRECEDENCE: when the
            // capture itself failed, the commit still runs; if the commit ALSO
            // fails, the §9 durability failure (`PersistenceFailed`) is surfaced over
            // the original capture error (durability is the security obligation), and
            // the original capture cause is preserved in its message. When the
            // commit succeeds, the original capture error is surfaced unchanged.
            if let Some(token) = downward_auth_obligation.take()
                && let Err(persist_err) = token.commit(cell, deps, context_id).await
            {
                return Err(match capture_result {
                    Ok(_) => persist_err,
                    Err(capture_err) => ContextError::PersistenceFailed(format!(
                        "{persist_err} (after a outlet-settle payment-capture failure: \
                         {capture_err})"
                    )),
                });
            }
            let (consequences, payment_receipt) = capture_result?;
            Ok(OutletSettleOutcome {
                consequences,
                payment_receipt,
                cost,
            })
        }
        OutletSettleRequest::Rollback { ticket, .. } => {
            rollback_outlet_economy(cell.class_c_view(), deps, ticket).await;
            Ok(OutletSettleOutcome::default())
        }
        OutletSettleRequest::NotRun { mut ticket, .. } => {
            // The outlet never ran: reverse the reservation, then return the
            // caveat counters the reserve consumed (spec 07 §7.3.8, "a denied
            // call consumes none of them") under the same fail-closed persist
            // that consumed them.
            let counters = ticket.consumed_counters.take();
            rollback_outlet_economy(cell.class_c_view(), deps, ticket).await;
            if let Some(counters) = counters {
                cell.commit_class_s_keep(deps, context_id, |mut view| {
                    scp_protocol::trust::caveat_counters::return_unrun_call(
                        &mut view.rest_mut().class_s_mut().caveat_counters,
                        *counters,
                    );
                    Ok(())
                })
                .await?;
            }
            Ok(OutletSettleOutcome::default())
        }
    }
}

// ---------------------------------------------------------------------------
// §7.3.8 value-caveat counter enforcement (reserve-phase helpers)
// ---------------------------------------------------------------------------

/// The presented caveats of a same-context unary reserve: `value`, the
/// token's value verdict, and the counter verdict of consuming every
/// counter-bearing §7.3.8 caveat on copies of the records `records` holds
/// under the CIDs of the token and of every capped ancestor (spec 07 §7.3.8
/// "Caveat counters": a cap bounds its token's subtree).
///
/// **All-or-nothing.** The consume runs on copies; the staged records come
/// back only when every level admits, and the reserve writes them inside a
/// `commit_class_s_keep`-family combinator (ADR-049 §9) only once every other
/// layer admits too, so a coalesce-window crash cannot un-consume a cap. A
/// refusal at any level stages nothing.
///
/// Field→counter map (§7.3.8): `max_calls` = `try_consume(MaxCalls, 1, cap)`;
/// `amount_max_cumulative` = `try_consume(AmountCumulative, action_cost, cap)`;
/// `rate_window` = `try_consume(RateWindow, 0, max, window_secs)`.
fn consume_caveat_counters<'a>(
    value: ValueVerdict<'a>,
    records: &HashMap<String, scp_protocol::trust::caveat_counters::CaveatCounters>,
) -> (PresentedCaveats<'a>, Option<StagedCounters>) {
    CounterVerdict::consume_on(value, records)
}

/// The layers of a reserve that differ by its path: a same-context reserve
/// carries the presented token's caveats; the caller side of a cross-context
/// invocation carries the caller interface's `OutboundPolicy` and its window
/// verdict.
enum ReserveLayers<'b> {
    SameContext {
        caveat_binding: Option<&'b InvocationCaveatBinding>,
    },
    CallerInterface {
        outbound_policy: Option<OutboundPolicy>,
        rate: RateVerdict,
    },
}

/// Runs the invocation guard (spec §7.3.8 "The invocation guard") for the
/// reserve over the verdicts the reserve computed: the value-caveat verdict and
/// the counter verdict staged on copies of the chain's counter records. On a
/// denial nothing was written.
fn guard_reserve(
    input: &GuardInput<'_>,
    invoker: &DID,
    cost: Amount,
    caveat_binding: Option<&InvocationCaveatBinding>,
) -> Result<(), ReserveOutletError> {
    evaluate_all_layers(input).map_err(|denial| {
        // The structured surface keeps only the slug; log the layer and the
        // ucan_cid here so the operator diagnostic is not lost across the seam.
        tracing::debug!(
            layer = %denial.layer,
            ucan_cid = caveat_binding.map_or("", |b| b.ucan_cid.as_str()),
            detail = %denial.detail,
            "outlet invocation guard denied the invocation"
        );
        ReserveOutletError::Denied {
            denial,
            invoker: invoker.clone(),
            cost,
        }
    })
}

// ---------------------------------------------------------------------------
// Streaming open orchestrator helpers (chunk 3e)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod stream_settlement_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use scp_runtime_core::context::actor::state::PerContextState;

    fn test_did() -> DID {
        DID::from("did:test:outlets-rate-limit")
    }

    fn test_admin() -> DID {
        DID::from("did:test:admin")
    }

    #[test]
    fn consume_hard_rate_limit_uses_actor_owned_state() {
        let did = test_did();
        let state = PerContextState::new_for_test_encrypted([9u8; 32], 1, test_admin());
        // The helpers take the field-granular `ClassCMut`; wrap the test state in
        // a `ClassSCell` to construct the view.
        let mut cell = scp_runtime_core::context::actor::class_s::ClassSCell::new_for_test(state);

        assert!(try_consume_hard_rate_limit(cell.class_c_view(), &did, 10));
    }

    #[test]
    fn refund_hard_rate_limit_restores_actor_owned_bucket() {
        let did = test_did();
        let state = PerContextState::new_for_test_encrypted([10u8; 32], 1, test_admin());
        let mut cell = scp_runtime_core::context::actor::class_s::ClassSCell::new_for_test(state);

        for _ in 0..10 {
            assert!(try_consume_hard_rate_limit(cell.class_c_view(), &did, 10));
        }
        assert!(!try_consume_hard_rate_limit(cell.class_c_view(), &did, 10));
        refund_hard_rate_limit(cell.class_c_view(), &did);
        assert!(try_consume_hard_rate_limit(cell.class_c_view(), &did, 10));
    }

    fn ticket_with_budget(did: &DID) -> OutletEconomyTicket {
        OutletEconomyTicket::new_for_test_no_escrow(did.clone())
    }

    /// `OutletSettleRequest::generation()` reports the reservation's
    /// generation for both variants, and `into_ticket()` hands the inner
    /// ticket back so the orchestrator can reverse it on an unreachable
    /// settle.
    #[test]
    fn settle_request_exposes_generation_and_ticket() {
        let did = test_did();

        let capture = OutletSettleRequest::Capture {
            generation: 42,
            ticket: ticket_with_budget(&did),
        };
        assert_eq!(capture.generation(), 42);
        // Consume the reclaimed ticket so its Drop balance guard does not
        // fire (no escrow ⇒ pure consume).
        capture.into_ticket().consume_abandoning_escrow();

        let rollback = OutletSettleRequest::Rollback {
            generation: 7,
            ticket: ticket_with_budget(&did),
        };
        assert_eq!(rollback.generation(), 7);
        rollback.into_ticket().consume_abandoning_escrow();
    }

    /// The unreachable-actor reversal path
    /// (`OutletEconomyTicket::void_external_and_consume`) must consume the
    /// ticket so its `#[must_use]` Drop balance guard does not fire — a
    /// dropped unbalanced ticket would `debug_assert!`-panic. With no
    /// payment adapter there is no external escrow to void, so this is a
    /// pure consume; reaching the end without a panic is the assertion.
    #[tokio::test]
    async fn void_external_and_consume_consumes_ticket_without_panic() {
        let did = test_did();
        let ticket = ticket_with_budget(&did);
        ticket.void_external_and_consume(None).await;
        // No panic on Drop ⇒ the ticket was consumed.
    }

    /// ADR-049 §9 (RED-CS3): the outlet-settle CAPTURE-FAILURE path must NOT
    /// strand an applied capability suspension on best-effort persistence.
    /// A consequence suspends the invoker in memory BEFORE the fallible payment
    /// capture; if capture then fails, `settle_outlet_economy_capture` returns
    /// `Err` early — so the suspension obligation is carried on a CALLER-OWNED
    /// `&mut Option<ClassSCommitToken>` token sink (not a returned token the `?`
    /// would strand/drop). This test drives the capture path with a FAILING adapter
    /// and a suspending state and asserts the function returns `Err` while the
    /// obligation STILL persists fail-closed (the token survived the error) and the
    /// suspension is retained in memory. Without the fix (a returned token) the
    /// obligation would be stranded by the `?`.
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::similar_names)]
    mod outlet_settle_fail_closed {
        use std::sync::Arc;
        use std::time::Duration;

        use scp_did::DID;
        use scp_protocol::context::params::Capability;
        use scp_protocol::economy::types::{CostSchedule, EconomicPolicy};
        use scp_protocol::trust::consequence::{
            ConsequenceAction, ConsequenceRule, ConsequenceTrigger, EnforcementSeverity,
        };

        use scp_protocol::economy::types::{Amount, CurrencyCode, PaidActionType};
        use scp_runtime_core::context::actor::class_s::ClassSCell;
        use scp_runtime_core::context::actor::deps::ActorDeps;
        use scp_runtime_core::context::actor::state::PerContextState;
        use scp_runtime_core::context::builder::ContextEventLogProvider;
        use scp_runtime_core::context::providers::MerkleEventLogProvider;
        use scp_runtime_types::economy::adapter::PaymentMetadata;
        use scp_runtime_types::economy::adapter::{
            AdapterCapabilities, PaymentAdapter, PaymentAuthorization, PaymentError,
            PaymentReceipt, RefundConfirmation, VerificationResult,
        };
        use scp_runtime_types::economy::integration::{ActionEnvelope, PreparedAction};

        const ADMIN: &str = "did:dht:z6MkAdminOutletSettle";
        const INVOKER: &str = "did:dht:z6MkInvokerOutletSettle";
        const PAYEE: &str = "did:dht:z6MkPayeeOutletSettle";
        const CTX_BYTE: u8 = 0x7c;

        /// A payment adapter whose `capture` ALWAYS fails — the path that drives
        /// `complete_outlet_payment` into its error arm. `verify_authorization`
        /// must succeed first (it runs before capture in `process_paid_action`).
        struct FailingCaptureAdapter;
        impl PaymentAdapter for FailingCaptureAdapter {
            fn adapter_id(&self) -> &'static str {
                "failing-capture"
            }
            fn capabilities(&self) -> AdapterCapabilities {
                AdapterCapabilities {
                    supported_currencies: vec![CurrencyCode::from_code("USD").unwrap()],
                    supports_streaming: false,
                    supports_batch_auth: false,
                    supports_single_step: false,
                    min_amount: None,
                    max_amount: None,
                    typical_settlement_ms: 0,
                    requires_facilitator: false,
                }
            }
            async fn authorize(
                &self,
                payer: &DID,
                payee: &DID,
                amount: Amount,
                currency: CurrencyCode,
                _metadata: PaymentMetadata,
            ) -> Result<PaymentAuthorization, PaymentError> {
                Ok(auth(payer, payee, amount, currency))
            }
            async fn verify_authorization(
                &self,
                _auth: &PaymentAuthorization,
            ) -> Result<(), PaymentError> {
                Ok(())
            }
            async fn capture(
                &self,
                _auth: &PaymentAuthorization,
            ) -> Result<PaymentReceipt, PaymentError> {
                Err(PaymentError::AdapterError("induced capture failure".into()))
            }
            async fn void(&self, _auth: &PaymentAuthorization) -> Result<(), PaymentError> {
                Ok(())
            }
            async fn verify(
                &self,
                _receipt: &PaymentReceipt,
            ) -> Result<VerificationResult, PaymentError> {
                Ok(VerificationResult {
                    valid: true,
                    adapter_id: "failing-capture".to_owned(),
                    verified_amount: Amount(0),
                    verified_currency: CurrencyCode::from_code("USD").unwrap(),
                    verification_timestamp: 0,
                })
            }
            async fn refund(
                &self,
                _receipt: &PaymentReceipt,
                _amount: Option<Amount>,
            ) -> Result<RefundConfirmation, PaymentError> {
                Ok(RefundConfirmation {
                    refund_id: [0u8; 32],
                    original_receipt_id: [0u8; 32],
                    refunded_amount: Amount(0),
                    currency: CurrencyCode::from_code("USD").unwrap(),
                    adapter_proof: vec![],
                })
            }
        }

        fn auth(
            payer: &DID,
            payee: &DID,
            amount: Amount,
            currency: CurrencyCode,
        ) -> PaymentAuthorization {
            PaymentAuthorization {
                auth_id: [9u8; 32],
                payer: payer.clone(),
                payee: payee.clone(),
                amount,
                currency,
                adapter_id: "failing-capture".to_owned(),
                created_at: 1_000_000,
                expires_at: 2_000_000,
                adapter_state: vec![],
            }
        }

        fn paid_policy() -> EconomicPolicy {
            EconomicPolicy {
                locked: false,
                cost_schedule: CostSchedule {
                    currency: CurrencyCode::from_code("USD").unwrap(),
                    per_message: None,
                    per_outlet_call: Some(Amount(50)),
                    per_join: None,
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: vec!["failing-capture".to_owned()],
                pricing_formula: None,
                payee: DID(PAYEE.to_owned()),
            }
        }

        /// An escrow-bearing ticket whose capture will run (escrow + policy set),
        /// carrying a budget deduction. Consumed by the capture path.
        fn escrow_ticket() -> scp_runtime_core::context::shared::outlets::OutletEconomyTicket {
            let invoker = DID(INVOKER.to_owned());
            scp_runtime_core::context::shared::outlets::OutletEconomyTicket::new_for_test_with_escrow(
                invoker.clone(),
                PreparedAction {
                    envelope: ActionEnvelope {
                        actor: invoker.clone(),
                        action_type: PaidActionType::OutletCall,
                        context_id: None,
                        authorization: Some(auth(
                            &invoker,
                            &DID(PAYEE.to_owned()),
                            Amount(50),
                            CurrencyCode::from_code("USD").unwrap(),
                        )),
                        payload: Vec::new(),
                    },
                    evaluated_cost: Amount(50),
                },
                paid_policy(),
            )
        }

        async fn build_deps() -> ActorDeps {
            use scp_platform::in_memory::InMemoryStorage;
            use scp_runtime_core::context::supervisor::supervisor::Supervisor;

            let crypto = Arc::new(
                scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                    ADMIN.to_owned(),
                    std::sync::Arc::new(scp_clock::SystemClock),
                ),
            );
            let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
                Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
            let event_log: Box<dyn ContextEventLogProvider> =
                Box::new(MerkleEventLogProvider::new());
            let key_resolver: scp_protocol::context::governance::KeyResolver =
                Arc::new(|_, _| None);
            let mls_storage: Arc<
                dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
            > = Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(InMemoryStorage::new()),
                ),
            );
            let clock: Arc<dyn scp_clock::Clock> =
                Arc::new(scp_clock::TestClock::new(1_700_000_000));
            let payment_adapter: Arc<dyn scp_runtime_types::economy::adapter::PaymentAdapterDyn> =
                Arc::new(FailingCaptureAdapter);
            let supervisor = Supervisor::with_providers(
                crypto,
                transport,
                event_log,
                key_resolver,
                Some(Box::new(super::FailOutletPersistence)),
                Some(payment_adapter),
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

        fn seed_state() -> PerContextState {
            let mut state = PerContextState::new_for_test_encrypted(
                [CTX_BYTE; 32],
                1_700_000_000,
                DID(ADMIN.to_owned()),
            );
            state
                .membership
                .add_member(DID(INVOKER.to_owned()), "member".to_owned(), Vec::new());
            state.role_state.insert_member_for_test(INVOKER.to_owned());
            state
                .role_state
                .set_ceiling(scp_protocol::context::roles::CapabilityCeiling::new(
                    state
                        .role_state
                        .ceiling()
                        .iter()
                        .cloned()
                        .chain([Capability::MessagesWrite]),
                ))
                .expect("well-formed ceiling");
            state
                .role_state
                .assign_fixture_capabilities(
                    INVOKER,
                    &[Capability::MessagesWrite],
                    &scp_clock::SystemClock,
                )
                .unwrap();
            // Buffer per-author MessageSent events so a MessageVelocity rule with
            // threshold 1 fires for INVOKER when the settle runs its consequence
            // evaluation (the trigger type is immaterial to the persist path under
            // test — any rule producing a SuspendAccess outcome exercises it).
            for seq in 0..5u64 {
                state.receive_buffer.push(
                    scp_protocol::context::membership::ContextEvent::MessageSent {
                        sender_did: DID(INVOKER.to_owned()),
                        sequence_number: seq,
                        payload: Vec::new(),
                    },
                );
            }
            state
                .governance_mut()
                .consequence_rules
                .push(ConsequenceRule {
                    trigger: ConsequenceTrigger::MessageVelocity,
                    action: ConsequenceAction::Enforcement(EnforcementSeverity::SuspendAccess),
                    threshold: 1,
                    window: Duration::from_hours(1),
                });
            state
        }

        /// The capture-failure path persists the applied suspension fail-closed:
        /// the surfaced error reflects the §9 durability failure (over the
        /// capture error) and the suspension is retained in memory.
        #[tokio::test]
        async fn outlet_settle_capture_failure_persists_suspension_fail_closed() {
            let deps = build_deps().await;
            let mut cell = ClassSCell::new_for_test(seed_state());
            let ctx_str = hex::encode([CTX_BYTE; 32]);

            let request =
                scp_runtime_core::context::shared::outlets::OutletSettleRequest::Capture {
                    generation: cell.generation,
                    ticket: escrow_ticket(),
                };
            let result = super::super::settle_outlet_economy(
                &mut cell,
                &deps,
                &ctx_str,
                &DID(INVOKER.to_owned()),
                request,
            )
            .await;

            // Capture failed, but the suspension's fail-closed persist still ran
            // and itself failed → the §9 durability error surfaces (with the
            // capture cause preserved in its message).
            assert!(
                matches!(
                    result,
                    Err(scp_protocol::context::ContextError::PersistenceFailed(_))
                ),
                "a outlet-settle whose capture fails AFTER a consequence suspension must \
                 still persist the suspension fail-closed; a failing persist surfaces \
                 PersistenceFailed; got {result:?}"
            );
            assert!(
                cell.role_state.denies(INVOKER, &Capability::MessagesWrite),
                "the suspended capability is retained in memory (keep-direction) even \
                 though the payment capture failed"
            );
        }
    }

    /// Persistence whose `persist_context` ALWAYS fails — drives the outlet-settle
    /// fail-closed path. Defined at the `tests` module scope so the nested
    /// `outlet_settle_fail_closed` module can reference it via `super::`.
    struct FailOutletPersistence;
    #[async_trait::async_trait]
    impl scp_runtime_core::context::persistence::ContextPersistence for FailOutletPersistence {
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

    /// §7.3.8 value-caveat runtime-enforcement KATs.
    ///
    /// Covers (1) the counter-denial Authorization-class slug mapping; (2) the TOKEN-SOURCE correctness — effective caveats are
    /// sourced from the INVOCATION UCAN's `nb`, never from `spending_ucan`
    /// (`nb: None` on a spending token yields no caveats, which is exactly why
    /// the earlier `spending_ucan`-sourced resolution silently dropped every
    /// caveat); (3) the Class-S snapshot round-trip; and (4) end-to-end
    /// enforcement driven through `reserve_outlet_economy` (the actor-shape
    /// reserve seam where the gate lives) for the free-path counter bounds,
    /// the synchronous local bounds, the sync-before-counter ordering, and the
    /// no-rollback (KEEP-on-persist-failure) guarantee.
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    mod caveat_enforcement {
        use std::collections::HashMap;
        use std::sync::Arc;

        use scp_clock::Clock as _;
        use scp_did::DID;
        use scp_protocol::crypto::ucan::validate::{CaveatResolver, TokenNbCaveatResolver};
        use scp_protocol::crypto::ucan::{UcanHeader, UcanPayload, UcanToken};
        use scp_protocol::economy::types::Amount;
        use scp_protocol::trust::CaveatKind;
        use scp_protocol::trust::caveats::{InvocationCaveats, RateWindow};
        use scp_runtime_core::context::domains::{ReserveOutletEconomyRequest, ReservePath};
        use scp_runtime_core::context::shared::outlets::ReserveOutletError;

        use scp_protocol::context::ContextError;
        use scp_protocol::context::ContextState;
        use scp_protocol::trust::caveat_counters::CaveatCounters;
        use scp_protocol::trust::caveats::InvocationCaveatBinding;
        use scp_runtime_core::context::actor::class_s::ClassSCell;
        use scp_runtime_core::context::actor::deps::ActorDeps;
        use scp_runtime_core::context::actor::state::PerContextState;
        use scp_runtime_core::context::outlets::invoke::InvocationError;

        /// SCP-OUT-031 PR-2a root-cause proof: the runtime → `ContextError`
        /// seam (`invocation_error_to_context`) NO LONGER flattens outlet
        /// invocation errors into `PermissionDenied(String)` — it carries the
        /// typed `ContextError::Outlet(OutletErrorSurface)`.
        #[test]
        fn invocation_error_to_context_yields_typed_outlet_never_permission_denied() {
            use scp_protocol::context::outlets::errors::OutletErrorClass;

            let timeout = scp_runtime_core::context::shared::outlets::invocation_error_to_context(
                InvocationError::Timeout { timeout_ms: 100 },
            );
            match timeout {
                ContextError::Outlet(surface) => {
                    assert_eq!(surface.class, OutletErrorClass::Execution);
                    assert_eq!(
                        surface.code,
                        scp_protocol::context::outlets::error_codes::CODE_EXECUTION_FAULT
                    );
                }
                other => panic!("expected ContextError::Outlet, got {other:?}"),
            }

            // Every outlet invocation error must be typed Outlet — never the
            // pre-PR-2a `PermissionDenied(String)` flattening.
            for err in [
                InvocationError::Cancelled,
                InvocationError::OutletNotFound {
                    outlet_id: "o".into(),
                },
                InvocationError::CaveatViolation {
                    slug: "maxCalls".into(),
                    message: "m".into(),
                },
            ] {
                assert!(
                    matches!(
                        scp_runtime_core::context::shared::outlets::invocation_error_to_context(
                            err
                        ),
                        ContextError::Outlet(_)
                    ),
                    "outlet errors must not flatten to PermissionDenied(String)"
                );
            }
        }

        /// A shutdown refusal crosses the seam as `SupervisorShutDown` with its
        /// detail intact; `ContextNotActive` stays a typed outlet error.
        #[test]
        fn invocation_error_to_context_keeps_supervisor_shut_down() {
            match scp_runtime_core::context::shared::outlets::invocation_error_to_context(
                scp_runtime_core::context::outlets::invoke::OutletOpenError::SupervisorShutDown {
                    message: "open refused".into(),
                },
            ) {
                ContextError::SupervisorShutDown(m) => assert_eq!(m, "open refused"),
                other => panic!("expected ContextError::SupervisorShutDown, got {other:?}"),
            }
            let not_active =
                scp_runtime_core::context::shared::outlets::invocation_error_to_context(
                    InvocationError::ContextNotActive {
                        current_state: "Closing".into(),
                    },
                );
            assert!(
                matches!(not_active, ContextError::Outlet(_)),
                "got {not_active:?}"
            );
        }

        /// SCP-OUT-031 PR-2a — direct coverage of the supervisor-side
        /// `reserve_error_to_open_rejection` reverse-map arms (previously only
        /// exercised indirectly through Display-string assertions).
        #[test]
        fn reserve_error_reverse_map_arms() {
            use scp_protocol::context::outlets::error_codes;
            use scp_protocol::context::outlets::errors::OutletErrorSurface;
            use scp_runtime_core::context::outlets::dispatch::OpenStreamRejection;
            use scp_runtime_core::context::outlets::invoke::OutletStreamOpenError;

            // Economic reserve rejections cross the mailbox as the typed
            // `Outlet(surface)` and are routed by the surface's structured slug.
            let escrow =
                scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                    &ContextError::Outlet(Box::new(OutletErrorSurface::from_class(
                        error_codes::SLUG_ECONOMIC_ESCROW_OVERFLOW,
                        None,
                    ))),
                );
            assert!(
                matches!(
                    escrow,
                    OutletStreamOpenError::Rejected(OpenStreamRejection::EscrowOverflow)
                ),
                "{escrow:?}"
            );

            let funds = scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                &ContextError::Outlet(Box::new(OutletErrorSurface::from_class(
                    error_codes::SLUG_ECONOMIC_INSUFFICIENT_FUNDS,
                    None,
                ))),
            );
            assert!(
                matches!(
                    funds,
                    OutletStreamOpenError::Rejected(OpenStreamRejection::InsufficientFunds)
                ),
                "{funds:?}"
            );

            // The typed context-not-active carrier keeps `current_state`.
            let not_active =
                scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                    &ContextError::OutletContextNotActive {
                        current_state: ContextState::Closing,
                    },
                );
            match not_active {
                OutletStreamOpenError::Rejected(OpenStreamRejection::ContextNotActive {
                    current_state,
                }) => {
                    assert!(
                        current_state.contains("Closing"),
                        "reverse-map recovers the typed lifecycle state: {current_state}"
                    );
                }
                other => panic!("expected ContextNotActive, got {other:?}"),
            }

            // Hard-rate-limit → transport admission slug.
            let rl = scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                &ContextError::RateLimited {
                    resource: "outlet_call".to_owned(),
                    message: "bucket empty".to_owned(),
                    retry_after_ms: None,
                },
            );
            assert!(
                matches!(
                    rl,
                    OutletStreamOpenError::Rejected(
                        OpenStreamRejection::AdmissionRateLimited { .. }
                    )
                ),
                "{rl:?}"
            );

            // Any other error is genuinely transient → retryable transport slug.
            let other = scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                &ContextError::PersistenceFailed("disk".to_owned()),
            );
            assert!(
                matches!(
                    other,
                    OutletStreamOpenError::Rejected(
                        OpenStreamRejection::AdmissionRateLimited { .. }
                    )
                ),
                "{other:?}"
            );

            // A shutdown refusal keeps the Supervisor's shutdown arm and its
            // message, not the retryable transport slug.
            let shut = scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(
                &ContextError::SupervisorShutDown("reserve refused".to_owned()),
            );
            assert!(
                matches!(
                    &shut,
                    OutletStreamOpenError::SupervisorShutDown { message } if message == "reserve refused"
                ),
                "{shut:?}"
            );
        }

        const INVOKER: &str = "did:dht:z6MkCaveatInvoker";
        const CTX_BYTE: u8 = 0xCA;

        fn ctx_key() -> String {
            hex::encode([CTX_BYTE; 32])
        }

        fn max_calls_caveats(cap: u64) -> InvocationCaveats {
            let mut c = InvocationCaveats::empty();
            c.max_calls = Some(cap);
            c
        }

        // -------------------------------------------------------------------
        // Pure `consume_caveat_counters` helper
        // -------------------------------------------------------------------

        /// The staging helper consumes on a copy of the record stored under
        /// the token's own CID and reports the counter kind that has no
        /// capacity left: `amount_max_cumulative` (already 3 of 3) refuses,
        /// so the guard denies on the counter layer, nothing is staged and
        /// the stored record is untouched.
        #[test]
        fn consume_caveat_counters_reports_the_exhausted_kind() {
            use scp_protocol::context::outlets::guard::{
                GuardDetail, GuardInput, GuardLayer, Invocation, ValueVerdict, evaluate_all_layers,
            };
            let mut caveats = InvocationCaveats::empty();
            caveats.max_calls = Some(5);
            caveats.amount_max_cumulative = Some(Amount::new(3));
            let binding = InvocationCaveatBinding {
                caveats,
                ucan_cid: "cid-exhausted".to_owned(),
                ancestors: Vec::new(),
            };
            let records = HashMap::from([(
                binding.ucan_cid.clone(),
                CaveatCounters {
                    amount_cumulative_used: 3,
                    ..Default::default()
                },
            )]);
            let invoker = DID(INVOKER.to_owned());
            let input = serde_json::json!({});
            let call = Invocation {
                now_secs: 1_000,
                invoker: &invoker,
                input: &input,
                cost: Amount::new(1),
            };
            let (presented, staged) = super::super::consume_caveat_counters(
                ValueVerdict::check(&binding, call, None, None),
                &records,
            );
            let budget = scp_protocol::economy::budget::MemberBudgetTracker::new();
            let denial = evaluate_all_layers(&GuardInput::same_context_reserve(
                call,
                Some(presented),
                None,
                &budget,
            ))
            .expect_err("amount cap already met — the consume must refuse");
            assert_eq!(denial.layer, GuardLayer::CaveatCounter);
            assert!(matches!(
                denial.detail,
                GuardDetail::CounterExhausted(CaveatKind::AmountCumulative)
            ));
            assert!(staged.is_none(), "a refusal stages nothing");
            assert_eq!(records["cid-exhausted"].max_calls_used, 0);
        }

        /// A guard counter denial maps to the Authorization-class
        /// caveat-violation code (`SCP-OUTLET-6110`) carrying the §5.4.4 slug
        /// of the kind that fired: `amount_max_cumulative` to
        /// `authorization.cumulative-exceeded`, `max_calls` (no dedicated slug)
        /// to `authorization.denied`.
        #[test]
        fn guard_counter_denial_maps_to_authorization_slug() {
            use scp_protocol::context::outlets::guard::{GuardDenial, GuardDetail, GuardLayer};
            let surface = |kind| {
                ContextError::from(ReserveOutletError::Denied {
                    denial: GuardDenial {
                        layer: GuardLayer::CaveatCounter,
                        detail: GuardDetail::CounterExhausted(kind),
                    },
                    invoker: DID(INVOKER.to_owned()),
                    cost: Amount::new(0),
                })
                .to_string()
            };
            let cumulative = surface(CaveatKind::AmountCumulative);
            assert!(
                cumulative.contains("authorization.cumulative-exceeded"),
                "{cumulative}"
            );
            let max_calls = surface(CaveatKind::MaxCalls);
            assert!(
                max_calls.contains(scp_protocol::CODE_AUTHORIZATION_DENIED)
                    && max_calls.contains("authorization.denied"),
                "{max_calls}"
            );
        }

        // -------------------------------------------------------------------
        // Token-source correctness (resolver)
        // -------------------------------------------------------------------

        fn ucan_with_nb(nb: Option<InvocationCaveats>) -> UcanToken {
            UcanToken {
                header: UcanHeader::new(),
                payload: UcanPayload {
                    iss: INVOKER.to_owned(),
                    aud: "did:dht:z6MkCaveatCtx".to_owned(),
                    exp: 9_999_999_999,
                    nbf: None,
                    nnc: "0-00000000000000000000000000000000".to_owned(),
                    att: vec![],
                    prf: vec![],
                    fct: None,
                    nb,
                },
                signature: vec![],
                encoded: "header.payload.sig".to_owned(),
            }
        }

        /// THE token-source KAT. The value-caveats live in the INVOCATION UCAN's
        /// `nb`; a spending UCAN (§19.5 economy token) carries `nb: None`. The
        /// resolver the bridges use reads exactly the `nb` field, so the
        /// invocation token IS the caveat source and a spending token yields
        /// NONE — the precise reason the prior `spending_ucan`-sourced
        /// resolution left §7.3.8 caveats entirely inert.
        #[test]
        fn caveats_sourced_from_invocation_nb_never_from_spending_ucan() {
            let caveats = max_calls_caveats(2);
            let invocation = ucan_with_nb(Some(caveats.clone()));
            let spending = ucan_with_nb(None);
            assert_eq!(
                TokenNbCaveatResolver.resolve_caveats(&invocation),
                Some(caveats),
                "the invocation UCAN's nb must resolve to its caveats"
            );
            assert_eq!(
                TokenNbCaveatResolver.resolve_caveats(&spending),
                None,
                "a spending UCAN (nb None) must resolve to NO caveats — never a source"
            );
        }

        // -------------------------------------------------------------------
        // Class-S snapshot round-trip
        // -------------------------------------------------------------------

        /// Consumed counters survive a Class-S snapshot → clear → restore cycle
        /// (the on-disk `ContextSnapshot` mirror rehydrates them after a crash).
        #[test]
        fn caveat_counters_survive_class_s_snapshot_round_trip() {
            let mut state = active_state();
            state.class_s_mut().caveat_counters.insert(
                "cid-snap".to_owned(),
                CaveatCounters {
                    max_calls_used: 3,
                    amount_cumulative_used: 42,
                    rate_window_timestamps: vec![1, 2, 3],
                    chain_ancestors: Vec::new(),
                },
            );
            let snap = state.class_s().snapshot_for_test();
            state.class_s_mut().caveat_counters.clear();
            assert!(state.class_s().caveat_counters.is_empty());
            state.class_s_mut().restore_for_test(snap);
            let rec = &state.class_s().caveat_counters["cid-snap"];
            assert_eq!(rec.max_calls_used, 3);
            assert_eq!(rec.amount_cumulative_used, 42);
            assert_eq!(rec.rate_window_timestamps, vec![1, 2, 3]);
        }

        /// Fix-D: streaming reservation recovery records survive a Class-S
        /// snapshot → clear → restore cycle (the ADR-049 §9 mirror rehydrates
        /// them after a crash so the reconcile sweep can release the stranded
        /// escrow hold + cumulative counter reserve).
        #[test]
        fn stream_reservations_survive_class_s_snapshot_round_trip() {
            use scp_runtime_core::context::outlets::invoke::StreamReservationRecord;

            let expected = StreamReservationRecord {
                invoker_did: scp_did::DID::from("did:key:snap-invoker"),
                ucan_cid: "cid-open".to_owned(),
                cost_per_chunk: Amount::new(9),
                amount_cumulative_reserved: 270,
                reserved_escrow: Amount::new(180),
                generation: 2,
            };
            let mut state = active_state();
            state
                .class_s_mut()
                .stream_reservations
                .insert("req-snap".to_owned(), expected.clone());

            let snap = state.class_s().snapshot_for_test();
            state.class_s_mut().stream_reservations.clear();
            assert!(state.class_s().stream_reservations.is_empty());
            state.class_s_mut().restore_for_test(snap);
            assert_eq!(state.class_s().stream_reservations["req-snap"], expected);
        }

        // -------------------------------------------------------------------
        // End-to-end enforcement via `reserve_outlet_economy`
        // -------------------------------------------------------------------

        /// Persistence double whose `persist_context` always SUCCEEDS — the
        /// happy path for the counter consume's fail-closed persist.
        struct OkPersistence;
        #[async_trait::async_trait]
        impl scp_runtime_core::context::persistence::ContextPersistence for OkPersistence {
            async fn persist_context(
                &self,
                _: &str,
                _: &scp_runtime_core::context::state::ContextSnapshot,
            ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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

        async fn build_deps(
            persistence: Box<dyn scp_runtime_core::context::persistence::ContextPersistence>,
        ) -> ActorDeps {
            use scp_platform::in_memory::InMemoryStorage;
            use scp_runtime_core::context::supervisor::supervisor::Supervisor;

            let crypto = Arc::new(
                scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                    INVOKER.to_owned(),
                    Arc::new(scp_clock::SystemClock),
                ),
            );
            let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
                Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
            let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
                Box::new(scp_runtime_core::context::providers::MerkleEventLogProvider::new());
            let key_resolver: scp_protocol::context::governance::KeyResolver =
                Arc::new(|_, _| None);
            let mls_storage: Arc<
                dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
            > = Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(InMemoryStorage::new()),
                ),
            );
            let clock: Arc<dyn scp_clock::Clock> =
                Arc::new(scp_clock::TestClock::new(1_700_000_000));
            // No payment adapter: a free outlet (action_cost == 0) whose
            // counter consume rides the dedicated free-path commit_class_s_keep.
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
                .build_actor_deps_loaded(&DID(INVOKER.to_owned()))
                .await
                .expect("build_actor_deps")
        }

        fn active_state() -> PerContextState {
            let state = PerContextState::new_for_test_encrypted(
                [CTX_BYTE; 32],
                1_700_000_000,
                DID(INVOKER.to_owned()),
            );
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("transition to Active");
            state
        }

        /// Drive one reserve step. On success, consume the returned ticket (its
        /// `#[must_use]` Drop balance guard would otherwise fire); the counter
        /// consume already committed as Class-S BEFORE the ticket was built, and
        /// the void does not touch `caveat_counters`.
        async fn reserve_step(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            caveats: Option<&InvocationCaveats>,
            cid: Option<&str>,
            input: &serde_json::Value,
            now: u64,
        ) -> Result<(), ContextError> {
            // Mirror the bridge: caveats + cid are minted together from the
            // ONE invocation UCAN, so they bundle into one binding or neither.
            let binding = caveats.zip(cid).map(|(c, id)| InvocationCaveatBinding {
                caveats: c.clone(),
                ucan_cid: id.to_owned(),
                ancestors: Vec::new(),
            });
            reserve_binding_step(cell, deps, binding.as_ref(), input, now).await
        }

        /// [`reserve_step`] over a whole binding, ancestors included.
        async fn reserve_binding_step(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            binding: Option<&InvocationCaveatBinding>,
            input: &serde_json::Value,
            now: u64,
        ) -> Result<(), ContextError> {
            let reservation = super::super::reserve_outlet_economy(
                cell,
                deps,
                ReserveOutletEconomyRequest {
                    context_id: &ctx_key(),
                    invoker_did: &DID(INVOKER.to_owned()),
                    spending_ucan: None,
                    path: ReservePath::SameContext {
                        caveat_binding: binding,
                    },
                    input,
                    now_secs: now,
                },
            )
            .await?;
            reservation.ticket.void_external_and_consume(None).await;
            Ok(())
        }

        /// Two children delegated from one root, each presenting its own
        /// token: `caveats` on the root and on each child.
        fn sibling_bindings(
            caveats: &InvocationCaveats,
        ) -> (InvocationCaveatBinding, InvocationCaveatBinding) {
            let root = scp_protocol::trust::caveat_counters::ChainCounterCap {
                ucan_cid: "cid-root".to_owned(),
                caveats: caveats.clone(),
            };
            let child = |cid: &str| InvocationCaveatBinding {
                caveats: caveats.clone(),
                ucan_cid: cid.to_owned(),
                ancestors: vec![root.clone()],
            };
            (child("cid-child-a"), child("cid-child-b"))
        }

        /// Spec 07 §7.3.8 "Caveat counters": a `max_calls: 1` root bounds
        /// its whole subtree. The first child's call admits, the second
        /// child's call refuses at the root, and the refusal writes no
        /// counter for the second child.
        #[tokio::test]
        async fn reserve_root_max_calls_bounds_every_child() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let (a, b) = sibling_bindings(&max_calls_caveats(1));
            let input = serde_json::json!({});
            reserve_binding_step(&mut cell, &deps, Some(&a), &input, 1_700_000_100)
                .await
                .expect("the first child's call fits the root's one call");
            let err = reserve_binding_step(&mut cell, &deps, Some(&b), &input, 1_700_000_101)
                .await
                .expect_err("the second child's call exceeds the root's one call");
            assert!(format!("{err}").contains("authorization.denied"), "{err}");
            let counters = &cell.class_s().caveat_counters;
            assert_eq!(counters["cid-root"].max_calls_used, 1);
            assert_eq!(counters["cid-child-a"].max_calls_used, 1);
            assert!(
                !counters.contains_key("cid-child-b"),
                "a refusal at the root consumes nothing at the child"
            );
        }

        /// The same subtree bound for `rate_window`.
        #[tokio::test]
        async fn reserve_root_rate_window_bounds_every_child() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let caveats = InvocationCaveats {
                rate_window: Some(scp_protocol::trust::caveats::RateWindow {
                    max: 1,
                    window_secs: 3_600,
                }),
                ..InvocationCaveats::empty()
            };
            let (a, b) = sibling_bindings(&caveats);
            let input = serde_json::json!({});
            reserve_binding_step(&mut cell, &deps, Some(&a), &input, 1_700_000_100)
                .await
                .expect("the first child's call fits the root's window");
            let err = reserve_binding_step(&mut cell, &deps, Some(&b), &input, 1_700_000_101)
                .await
                .expect_err("the second child's call exceeds the root's window");
            assert!(
                format!("{err}").contains("authorization.rate-exceeded"),
                "{err}"
            );
            assert!(!cell.class_s().caveat_counters.contains_key("cid-child-b"));
        }

        /// Spec 07 §7.3.8 "The invocation guard": the target of a
        /// same-context invocation is the context itself, so a token whose
        /// `allowed_target_dids` names this context admits and one naming
        /// another context refuses.
        #[tokio::test]
        async fn reserve_compares_allowed_target_dids_with_this_context() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let input = serde_json::json!({});
            let targeting = |target: String| InvocationCaveats {
                allowed_target_dids: Some(vec![DID(target)]),
                ..InvocationCaveats::empty()
            };
            reserve_step(
                &mut cell,
                &deps,
                Some(&targeting(ctx_key())),
                Some("cid-this"),
                &input,
                1_700_000_100,
            )
            .await
            .expect("a token that allows this context admits");
            reserve_step(
                &mut cell,
                &deps,
                Some(&targeting(hex::encode([0xEE_u8; 32]))),
                Some("cid-other"),
                &input,
                1_700_000_101,
            )
            .await
            .expect_err("a token that allows only another context refuses");
        }

        /// `max_calls` (counter bound): the first invocation admits and consumes
        /// the single slot; the second is rejected as `maxCalls`. Sourced from
        /// the `effective_caveats` param — exactly what the bridge derives from
        /// the invocation UCAN's `nb`.
        #[tokio::test]
        async fn reserve_free_path_enforces_max_calls() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let caveats = max_calls_caveats(1);
            let cid = "cid-mc";
            let input = serde_json::json!({});
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &input,
                1_700_000_100,
            )
            .await
            .expect("first invocation within max_calls=1 must admit");
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &input,
                1_700_000_101,
            )
            .await
            .expect_err("second invocation must exceed max_calls=1");
            // SCP-OUT-031 PR-2a: `max_calls` collapses onto `authorization.denied`
            // (no dedicated §5.4.4 slug); the counter-state assertions below are
            // the authoritative proof it was the max_calls path.
            assert!(
                format!("{err}").contains("authorization.denied"),
                "reject must surface the Authorization collapse slug: {err}"
            );
            assert_eq!(
                cell.class_s().caveat_counters[cid].max_calls_used,
                1,
                "exactly one call consumed"
            );
        }

        /// A settle of an outlet that never ran (`NotRun`: the pre-run check,
        /// the MCP Invoke check, refused a call the reserve admitted, as a
        /// replay) returns what the reserve took: the `max_calls` slot, so the
        /// next call admits, and the hard-rate token. A settle of an outlet
        /// that may have run (`Rollback`) returns the hard-rate token and keeps
        /// the counter consumed.
        #[tokio::test]
        async fn not_run_settle_returns_the_counters_and_the_hard_rate_token() {
            use scp_runtime_core::context::shared::outlets::OutletSettleRequest;
            let deps = build_deps(Box::new(OkPersistence)).await;
            let invoker = DID(INVOKER.to_owned());
            let caveats = max_calls_caveats(1);
            let binding = InvocationCaveatBinding {
                caveats: caveats.clone(),
                ucan_cid: "cid-not-run".to_owned(),
                ancestors: Vec::new(),
            };
            let input = serde_json::json!({});
            let now = 1_700_000_100;
            let context_id = ctx_key();
            // The hard-rate tokens a bucket holds for INVOKER at `now`,
            // counted by draining it.
            let drain = |cell: &mut ClassSCell| {
                let mut n = 0u32;
                while n < 1_000
                    && super::super::try_consume_hard_rate_limit(cell.class_c_view(), &invoker, now)
                {
                    n += 1;
                }
                n
            };
            let full = drain(&mut ClassSCell::new_for_test(active_state()));
            assert!(full > 0, "the default bucket admits a call");

            for (not_run, used_after, admits_again) in [(true, 0, true), (false, 1, false)] {
                let mut cell = ClassSCell::new_for_test(active_state());
                let request = || ReserveOutletEconomyRequest {
                    context_id: &context_id,
                    invoker_did: &invoker,
                    spending_ucan: None,
                    path: ReservePath::SameContext {
                        caveat_binding: Some(&binding),
                    },
                    input: &input,
                    now_secs: now,
                };
                let reservation = super::super::reserve_outlet_economy(&mut cell, &deps, request())
                    .await
                    .expect("the first call within max_calls=1 admits");
                assert_eq!(
                    cell.class_s().caveat_counters["cid-not-run"].max_calls_used,
                    1
                );
                let settle = if not_run {
                    OutletSettleRequest::NotRun {
                        generation: reservation.generation,
                        ticket: reservation.ticket,
                    }
                } else {
                    OutletSettleRequest::Rollback {
                        generation: reservation.generation,
                        ticket: reservation.ticket,
                    }
                };
                super::super::settle_outlet_economy(
                    &mut cell,
                    &deps,
                    &context_id,
                    &invoker,
                    settle,
                )
                .await
                .expect("the settle runs on the reserving actor");
                assert_eq!(
                    cell.class_s().caveat_counters["cid-not-run"].max_calls_used,
                    used_after,
                    "not_run={not_run}"
                );
                let again = super::super::reserve_outlet_economy(&mut cell, &deps, request()).await;
                assert_eq!(again.is_ok(), admits_again, "not_run={not_run}");
                if let Ok(reservation) = again {
                    reservation.ticket.void_external_and_consume(None).await;
                    // The admitted call holds one token; give it back so the
                    // drain counts the bucket the settle left.
                    super::super::refund_hard_rate_limit(cell.class_c_view(), &invoker);
                }
                assert_eq!(
                    drain(&mut cell),
                    full,
                    "not_run={not_run}: the settle returned the token"
                );
            }
        }

        /// Counters are keyed by `ucan_cid`, and a guard denial writes none:
        /// exhausting one delegation's `max_calls` leaves another delegation's
        /// record untouched, and the denied call leaves the exhausted record
        /// at its cap.
        #[tokio::test]
        async fn reserve_counters_are_per_ucan_cid_and_denial_writes_none() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let caveats = max_calls_caveats(1);
            let input = serde_json::json!({});
            for cid in ["cid-a", "cid-b"] {
                reserve_step(
                    &mut cell,
                    &deps,
                    Some(&caveats),
                    Some(cid),
                    &input,
                    1_700_000_100,
                )
                .await
                .expect("each delegation's first call admits");
            }
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some("cid-a"),
                &input,
                1_700_000_101,
            )
            .await
            .expect_err("cid-a's second call exceeds its cap");
            assert_eq!(cell.class_s().caveat_counters["cid-a"].max_calls_used, 1);
            assert_eq!(cell.class_s().caveat_counters["cid-b"].max_calls_used, 1);
        }

        /// Spec section 17.3 ("Event log write failures"): a reserve whose
        /// event log cannot be read fails with the read error before the
        /// outlet runs, and hands back the velocity tick and the hard-rate
        /// token it took. The log here is initialized, then released and not
        /// loaded again.
        #[tokio::test]
        async fn reserve_over_an_unreadable_log_returns_velocity_and_rate_tokens() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let ctx_bytes = scp_runtime_core::context::state::context_id_to_bytes(&ctx_key());
            deps.event_log
                .init_event_log(&ctx_bytes)
                .await
                .expect("init log");
            deps.event_log.release_event_log(&ctx_bytes);
            let mut cell = ClassSCell::new_for_test(active_state());
            let invoker = DID(INVOKER.to_owned());
            let now = 1_700_000_100;

            // Leave exactly one hard-rate token: drain the bucket, then
            // return one.
            let mut drained = 0_u32;
            while super::super::try_consume_hard_rate_limit(cell.class_c_view(), &invoker, now) {
                drained += 1;
                assert!(drained < 10_000, "the hard-rate bucket never empties");
            }
            super::super::refund_hard_rate_limit(cell.class_c_view(), &invoker);
            assert_eq!(
                cell.governance()
                    .velocity_tracker
                    .get_velocity(&invoker, now),
                0
            );

            let err = reserve_step(&mut cell, &deps, None, None, &serde_json::json!({}), now)
                .await
                .expect_err("an unreadable log fails the reserve");
            assert!(
                matches!(err, ContextError::ContextNotRegistered(_)),
                "the reserve fails with the read error; got {err:?}"
            );

            assert_eq!(
                cell.governance()
                    .velocity_tracker
                    .get_velocity(&invoker, now),
                0,
                "the velocity tick is rolled back"
            );
            assert!(
                super::super::try_consume_hard_rate_limit(cell.class_c_view(), &invoker, now),
                "the hard-rate token is refunded"
            );
            assert!(
                !super::super::try_consume_hard_rate_limit(cell.class_c_view(), &invoker, now),
                "exactly the one token the reserve took comes back"
            );
        }

        /// TOKEN-SOURCE at the reserve seam: the reserve enforces the
        /// `effective_caveats` param and consults NO other token's `nb`. With
        /// caveats present the cap is enforced; with `effective_caveats == None`
        /// (the invocation UCAN carried no `nb`) NO cap exists and every call
        /// admits, creating no counter record.
        #[tokio::test]
        async fn reserve_enforces_effective_caveats_param_not_spending_nb() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let input = serde_json::json!({});

            let mut cell = ClassSCell::new_for_test(active_state());
            let caveats = max_calls_caveats(1);
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some("cid-src"),
                &input,
                1_700_000_100,
            )
            .await
            .expect("admit");
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some("cid-src"),
                &input,
                1_700_000_101,
            )
            .await
            .expect_err("cap enforced when sourced from the invocation caveats");

            let mut cell2 = ClassSCell::new_for_test(active_state());
            for i in 0..3 {
                reserve_step(&mut cell2, &deps, None, None, &input, 1_700_000_200 + i)
                    .await
                    .expect("no invocation caveats => always admit");
            }
            assert!(
                cell2.class_s().caveat_counters.is_empty(),
                "no caveats resolved => no counter record — reserve never fabricates caveats"
            );
        }

        /// Sync-first ordering: a bad `input_schema` is rejected by the
        /// synchronous local check BEFORE the `max_calls` counter is touched, so
        /// the single slot survives for a subsequent conforming call.
        #[tokio::test]
        async fn reserve_sync_check_precedes_counter_consume() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let mut caveats = InvocationCaveats::empty();
            caveats.max_calls = Some(1);
            caveats.input_schema = Some(serde_json::json!({
                "type": "object",
                "required": ["x"],
                "properties": {"x": {"type": "string"}}
            }));
            let cid = "cid-order";
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &serde_json::json!({}),
                1_700_000_100,
            )
            .await
            .expect_err("input missing required 'x' must reject on the schema");
            assert!(
                format!("{err}").contains("input"),
                "must reject on the input_schema sync check: {err}"
            );
            assert!(
                !cell.class_s().caveat_counters.contains_key(cid),
                "a sync-rejected call must NOT create or consume a counter record"
            );
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &serde_json::json!({"x": "ok"}),
                1_700_000_101,
            )
            .await
            .expect(
                "conforming input within max_calls=1 must admit — the rejected call spent nothing",
            );
            assert_eq!(
                cell.class_s().caveat_counters[cid].max_calls_used,
                1,
                "the single slot was consumed only by the conforming call"
            );
        }

        /// `rate_window` (counter bound): admits until the window cap, then
        /// rejects as `rateWindow`.
        #[tokio::test]
        async fn reserve_free_path_enforces_rate_window() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let mut caveats = InvocationCaveats::empty();
            caveats.rate_window = Some(RateWindow {
                max: 1,
                window_secs: 100,
            });
            let cid = "cid-rw";
            let input = serde_json::json!({});
            reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &input,
                1_700_000_100,
            )
            .await
            .expect("first within the rate window admits");
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &input,
                1_700_000_101,
            )
            .await
            .expect_err("second within the same window exceeds max=1");
            // SCP-OUT-031 PR-2a: registered §5.4.4 slug for the rate-window cap.
            assert!(
                format!("{err}").contains("authorization.rate-exceeded"),
                "reject must name the rate-window caveat slug: {err}"
            );
        }

        /// `allowed_target_dids` (sync bound): a same-context call's target is
        /// this context, so an allow-list naming only another target refuses —
        /// touching no counter.
        #[tokio::test]
        async fn reserve_sync_rejects_disallowed_target_did() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let mut caveats = InvocationCaveats::empty();
            caveats.allowed_target_dids = Some(vec![DID::from("did:dht:z6MkOtherTarget")]);
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some("cid-target"),
                &serde_json::json!({}),
                1_700_000_100,
            )
            .await
            .expect_err("populated allowed_target_dids must reject a same-context call");
            assert!(
                format!("{err}").contains(scp_protocol::CODE_AUTHORIZATION_DENIED),
                "target-DID reject must surface a caveat violation: {err}"
            );
            assert!(
                cell.class_s().caveat_counters.is_empty(),
                "a sync reject touches no counter"
            );
        }

        /// `allowed_adapters` (sync bound): the free path negotiates no payment
        /// adapter, so a populated adapter allow-list is unsatisfiable and
        /// fail-closed rejects.
        #[tokio::test]
        async fn reserve_sync_rejects_disallowed_adapter() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let mut caveats = InvocationCaveats::empty();
            caveats.allowed_adapters = Some(vec!["x402".to_owned()]);
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some("cid-adapter"),
                &serde_json::json!({}),
                1_700_000_100,
            )
            .await
            .expect_err("populated allowed_adapters must reject when no adapter is negotiated");
            assert!(
                format!("{err}").contains(scp_protocol::CODE_AUTHORIZATION_DENIED),
                "adapter reject must surface a caveat violation: {err}"
            );
        }

        /// No-rollback: the free-path counter consume rides a fail-closed
        /// `commit_class_s_keep`. A persist FAILURE surfaces an error to the
        /// caller, but the consumed cap is KEPT in memory (a consumed cap must
        /// never un-consume — ADR-049 §9). No ticket is built on this path, so
        /// there is no Drop-guard obligation.
        #[tokio::test]
        async fn reserve_counter_consume_is_kept_on_persist_failure() {
            let deps = build_deps(Box::new(super::FailOutletPersistence)).await;
            let mut cell = ClassSCell::new_for_test(active_state());
            let caveats = max_calls_caveats(1);
            let cid = "cid-keep";
            let err = reserve_step(
                &mut cell,
                &deps,
                Some(&caveats),
                Some(cid),
                &serde_json::json!({}),
                1_700_000_100,
            )
            .await
            .expect_err("a persist failure must surface fail-closed");
            assert!(
                format!("{err}").to_lowercase().contains("persist"),
                "expected a fail-closed persistence error: {err}"
            );
            assert_eq!(
                cell.class_s().caveat_counters[cid].max_calls_used,
                1,
                "the consumed cap must be KEPT across the persist failure (no un-consume)"
            );
        }

        // -------------------------------------------------------------------
        // End-to-end enforcement via `reserve_outlet_economy` — PAID path
        // -------------------------------------------------------------------
        //
        // The free-path tests above drive the counter consume through the
        // dedicated `commit_class_s_keep` (outlets_helpers.rs ~919). The PAID
        // path folds the counter consume into `commit_class_s_keep_compensating`
        // (outlets_helpers.rs ~842-863) — a different combinator with its own
        // budget/velocity compensation. This block exercises THAT path with a
        // real `action_cost > 0` and a VALID signed spending UCAN.

        /// Deterministic Ed25519 seed from a DID (mirrors the outlet-economy
        /// wiring test's `did_to_seed` so signing and verification agree).
        fn did_to_seed(did: &DID) -> [u8; 32] {
            let mut s = [0u8; 32];
            for (i, b) in did.as_ref().as_bytes().iter().enumerate() {
                s[i % 32] ^= *b;
            }
            s
        }

        /// Signing key for `did` — the private half of what `mock_key_resolver`
        /// returns, so a spending UCAN issued by `did` verifies against it.
        fn signing_key_for_did(did: &DID) -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&did_to_seed(did))
        }

        /// Key resolver that returns the verifying key `signing_key_for_did`
        /// signs with. Wired into the paid deps so
        /// `validate_spending_ucan_or_error` (called inside
        /// `commit_class_s_keep_compensating`) can resolve the spending-UCAN
        /// issuer DID → key and verify the Ed25519 signature. The free-path
        /// `build_deps` uses a `|_, _| None` resolver, which would fail signature
        /// verification — a paid test MUST supply real keys.
        fn mock_key_resolver() -> scp_protocol::context::governance::KeyResolver {
            Arc::new(|did: &DID, _kid: scp_did::SigningKeyId| {
                Some(ed25519_dalek::SigningKey::from_bytes(&did_to_seed(did)).verifying_key())
            })
        }

        /// A paid economic policy: a per-outlet-call cost > 0 makes
        /// `outlet_action_cost` return a cost > 0, routing the reserve
        /// through the PAID `commit_class_s_keep_compensating` branch.
        fn paid_policy() -> scp_protocol::economy::types::EconomicPolicy {
            use scp_protocol::economy::types::{CostSchedule, CurrencyCode, EconomicPolicy};
            EconomicPolicy {
                locked: false,
                cost_schedule: CostSchedule {
                    currency: CurrencyCode::from_code("USD").unwrap(),
                    per_message: None,
                    per_outlet_call: Some(Amount::new(5)),
                    per_join: None,
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: vec![],
                pricing_formula: None,
                payee: DID::from("did:key:caveat-payee"),
            }
        }

        /// Fully-signed spending UCAN bound to `actor_did` (iss == aud), valid at
        /// wall-clock time. Mirrors the outlet-economy wiring test's
        /// `signed_spending_ucan_for`: `kid: "#active"` + `scp_key_scope: "#active"`
        /// fact, a `scp:spending:*` attenuation, a capability that comfortably
        /// covers the per-call cost, and a FRESH single-use nonce (each call
        /// generates a new one). The token is signed over the base64url
        /// `header.payload` and `encoded` carries the full three-segment JWT so
        /// `verify_signature` reconstructs the signing input.
        fn signed_spending_ucan_for(actor_did: &DID) -> UcanToken {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use scp_protocol::crypto::ucan::nonce::generate_nonce;
            use scp_protocol::crypto::ucan::spending::SpendingCapability;
            use scp_protocol::crypto::ucan::{Attenuation, UcanHeader};
            use scp_protocol::economy::types::{Amount, CurrencyCode};

            let cap = SpendingCapability {
                max_per_action: Amount(u64::MAX),
                max_total: Amount(u64::MAX),
                currency: CurrencyCode::from_code("USD").unwrap(),
                time_window: std::time::Duration::from_hours(1),
                allowed_adapters: vec![],
            };
            let mut fct = serde_json::Map::new();
            fct.insert(
                "spending_capability".to_owned(),
                cap.to_fact_value()
                    .expect("capability serializes to a fact value"),
            );
            fct.insert(
                "scp_key_scope".to_owned(),
                serde_json::Value::String("#active".to_owned()),
            );

            // Wall-clock times: the paid deps use a `SystemClock`, and the
            // in-state spending-nonce tracker (built by `new_for_test_encrypted`)
            // also uses `SystemClock`, so expiry + nonce-freshness both validate
            // against real time.
            let now = scp_clock::SystemClock.now_secs();
            let header = UcanHeader::with_kid("#active".to_owned());
            let payload = UcanPayload {
                iss: actor_did.as_ref().to_owned(),
                aud: actor_did.as_ref().to_owned(),
                exp: now + 3600,
                nbf: Some(now.saturating_sub(60)),
                nnc: generate_nonce(&scp_clock::SystemClock),
                att: vec![Attenuation {
                    with: "scp:spending:*".to_owned(),
                    can: "spend".to_owned(),
                }],
                prf: vec![],
                fct: Some(serde_json::Value::Object(fct)),
                nb: None,
            };

            let header_json = serde_json::to_vec(&header).expect("header serializes");
            let payload_json = serde_json::to_vec(&payload).expect("payload serializes");
            let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
            let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signing_key = signing_key_for_did(actor_did);
            let signature = ed25519_dalek::Signer::sign(&signing_key, signing_input.as_bytes());
            let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
            let encoded = format!("{signing_input}.{sig_b64}");

            UcanToken {
                header,
                payload,
                signature: signature.to_bytes().to_vec(),
                encoded,
            }
        }

        /// Paid deps: a real-time `SystemClock` (so the spending UCAN's expiry
        /// and nonce freshness validate against the same wall clock the in-state
        /// nonce tracker uses) and a `mock_key_resolver` that resolves the
        /// spending-UCAN issuer DID → verifying key. No payment adapter is
        /// configured: the reserve's escrow authorization only runs when BOTH a
        /// policy AND an adapter are present (`outlets_helpers.rs` ~948), so with no
        /// adapter the escrow is skipped and the PAID
        /// `commit_class_s_keep_compensating` (spending-nonce + budget + counter
        /// consume) is exactly the path under test. This matches the committed
        /// outlet-economy wiring reference, whose paid happy path also configures
        /// no adapter and asserts `payment_receipt.is_none()`.
        async fn build_deps_paid(
            persistence: Box<dyn scp_runtime_core::context::persistence::ContextPersistence>,
        ) -> ActorDeps {
            build_deps_paid_with_adapter(persistence, None).await
        }

        /// [`build_deps_paid`] with the context's payment adapter.
        async fn build_deps_paid_with_adapter(
            persistence: Box<dyn scp_runtime_core::context::persistence::ContextPersistence>,
            payment_adapter: Option<
                Arc<dyn scp_runtime_types::economy::adapter::PaymentAdapterDyn>,
            >,
        ) -> ActorDeps {
            use scp_platform::in_memory::InMemoryStorage;
            use scp_runtime_core::context::supervisor::supervisor::Supervisor;

            let crypto = Arc::new(
                scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                    INVOKER.to_owned(),
                    Arc::new(scp_clock::SystemClock),
                ),
            );
            let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
                Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
            let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
                Box::new(scp_runtime_core::context::providers::MerkleEventLogProvider::new());
            let key_resolver = mock_key_resolver();
            let mls_storage: Arc<
                dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
            > = Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(InMemoryStorage::new()),
                ),
            );
            let clock: Arc<dyn scp_clock::Clock> = Arc::new(scp_clock::SystemClock);
            let supervisor = Supervisor::with_providers(
                crypto,
                transport,
                event_log,
                key_resolver,
                Some(persistence),
                payment_adapter,
                None,
                Some(clock),
                mls_storage,
                crate::test_support::test_domain_handlers(),
            );
            scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
            supervisor
                .build_actor_deps_loaded(&DID(INVOKER.to_owned()))
                .await
                .expect("build_actor_deps")
        }

        /// `active_state()` plus a paid economic policy and a funded budget for
        /// INVOKER, so `outlet_action_cost` yields a cost > 0 and
        /// `record_spend` succeeds on the paid branch.
        fn paid_active_state() -> PerContextState {
            let mut state = active_state();
            state.governance_mut().economic_policy = Some(paid_policy());
            state
                .governance_mut()
                .budget_tracker
                .grant(&DID(INVOKER.to_owned()), Amount::new(1_000));
            state
        }

        /// Drive one PAID reserve step: thread a signed spending UCAN into the
        /// `spending_ucan` slot (the free-path `reserve_step` passes `None`
        /// there) alongside the counter-bearing caveat binding. On success,
        /// consume the returned ticket (its `#[must_use]` Drop balance guard
        /// would otherwise fire); with no payment adapter there is no escrow to
        /// void, and the counter consume already committed as Class-S before the
        /// ticket was built.
        async fn paid_reserve_step(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            spending: &UcanToken,
            caveats: &InvocationCaveats,
            cid: &str,
            input: &serde_json::Value,
            now: u64,
        ) -> Result<(), ContextError> {
            let binding = InvocationCaveatBinding {
                caveats: caveats.clone(),
                ucan_cid: cid.to_owned(),
                ancestors: Vec::new(),
            };
            paid_reserve_binding_step(cell, deps, spending, &binding, input, now).await
        }

        /// [`paid_reserve_step`] over a whole binding, ancestors included.
        async fn paid_reserve_binding_step(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            spending: &UcanToken,
            binding: &InvocationCaveatBinding,
            input: &serde_json::Value,
            now: u64,
        ) -> Result<(), ContextError> {
            let reservation = super::super::reserve_outlet_economy(
                cell,
                deps,
                ReserveOutletEconomyRequest {
                    context_id: &ctx_key(),
                    invoker_did: &DID(INVOKER.to_owned()),
                    spending_ucan: Some(spending),
                    path: ReservePath::SameContext {
                        caveat_binding: Some(binding),
                    },
                    input,
                    now_secs: now,
                },
            )
            .await?;
            reservation.ticket.void_external_and_consume(None).await;
            Ok(())
        }

        /// PAID-path caveat KAT (§7.3.8). Drives `reserve_outlet_economy` on the
        /// PAID branch (`action_cost > 0` + a VALID signed spending UCAN) and
        /// proves the counter consume folded into
        /// `commit_class_s_keep_compensating` (outlets_helpers.rs ~842-863) is
        /// live on that path:
        ///
        /// (a) a `max_calls = 1` caveat IS consumed on the paid path — after one
        ///     successful paid reserve the owned Class-S counter reads
        ///     `max_calls_used == 1`, and a SECOND paid reserve (same cid, a FRESH
        ///     spending UCAN) rejects naming `maxCalls`.
        ///
        /// (b) On the `CounterExhausted` reject the paid-path compensation runs
        ///     (outlets_helpers.rs ~852-862): the just-charged budget is rolled
        ///     back inline while the spending nonce stays consumed (the closure
        ///     returns Err AFTER `commit_spending_ucan_nonce`). The governance
        ///     budget tracker is `pub(crate)` and thus observable from this test
        ///     module, so the rollback is asserted directly — the invoker's
        ///     remaining budget after the REJECTED second call equals its
        ///     remaining budget after the first (ADMITTED) call, so only the one
        ///     admitted charge stuck. The nonce's single-use is proven separately:
        ///     re-presenting the first UCAN rejects on replay INSIDE
        ///     `validate_spending_ucan_or_error` (which runs before the counter
        ///     consume), so each paid reserve genuinely needs a distinct fresh
        ///     spending UCAN.
        #[tokio::test]
        async fn reserve_paid_path_enforces_max_calls_and_compensates() {
            let deps = build_deps_paid(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(paid_active_state());
            let invoker = DID(INVOKER.to_owned());
            let caveats = max_calls_caveats(1);
            let cid = "cid-paid-mc";
            let input = serde_json::json!({});
            // `now` here feeds the velocity / hard-rate / caveat bookkeeping; the
            // spending UCAN's own expiry + nonce validate against the deps'
            // `SystemClock`, independent of this value.
            let now = scp_clock::SystemClock.now_secs();

            let remaining_start = cell.governance().budget_tracker.remaining(&invoker).0;
            assert_eq!(remaining_start, 1_000, "seeded invoker budget");

            // FIRST paid reserve: valid signed UCAN, action_cost = 5 (> 0 → paid
            // branch). The counter consume in `commit_class_s_keep_compensating`
            // admits and consumes the single max_calls slot.
            let spending1 = signed_spending_ucan_for(&invoker);
            paid_reserve_step(&mut cell, &deps, &spending1, &caveats, cid, &input, now)
                .await
                .expect("first paid reserve within max_calls=1 must admit on the PAID branch");
            assert_eq!(
                cell.class_s().caveat_counters[cid].max_calls_used,
                1,
                "the PAID path consumed exactly one max_calls slot"
            );
            let remaining_after_first = cell.governance().budget_tracker.remaining(&invoker).0;
            assert_eq!(
                remaining_after_first,
                remaining_start - 5,
                "the first paid reserve charged the per_outlet_call cost (5) exactly once"
            );

            // SECOND paid reserve: a DISTINCT fresh spending UCAN (single-use
            // nonce — reusing spending1 would reject on nonce replay, not the
            // caveat). The max_calls slot is exhausted, so the counter consume —
            // the LAST mutation in the paid closure — rejects with
            // CounterExhausted (maxCalls).
            let spending2 = signed_spending_ucan_for(&invoker);
            let err = paid_reserve_step(&mut cell, &deps, &spending2, &caveats, cid, &input, now)
                .await
                .expect_err("second paid reserve must exceed max_calls=1");
            // SCP-OUT-031 PR-2a: `max_calls` collapses onto `authorization.denied`.
            assert!(
                format!("{err}").contains("authorization.denied"),
                "the PAID-path reject must surface the Authorization collapse slug: {err}"
            );

            // (b) Compensation ran: the CounterExhausted reject rolled the
            // just-charged budget back inline (outlets_helpers.rs ~852-862), so
            // the net remaining budget is unchanged from after the first
            // (admitted) charge — the rejected call left NO budget stuck.
            let remaining_after_second = cell.governance().budget_tracker.remaining(&invoker).0;
            assert_eq!(
                remaining_after_second, remaining_after_first,
                "the rejected paid reserve rolled back its budget charge (compensation) — \
                 only the first, admitted call's charge stuck"
            );
            assert_eq!(
                cell.class_s().caveat_counters[cid].max_calls_used,
                1,
                "a rejected paid reserve does not advance the exhausted counter past its cap"
            );

            // Re-presenting the FIRST spending UCAN on the exhausted counter is
            // refused at the caveat counter layer: the invocation guard runs
            // the caveat layers before `SpendingCapability` (spec §7.3.8 "The
            // invocation guard"), so the denial consumes neither the nonce nor
            // the budget.
            let err_replay =
                paid_reserve_step(&mut cell, &deps, &spending1, &caveats, cid, &input, now)
                    .await
                    .expect_err("an exhausted max_calls refuses before spending validation");
            assert!(
                format!("{err_replay}").contains("authorization.denied"),
                "the caveat counter layer refuses first: {err_replay}"
            );
            assert_eq!(
                cell.governance().budget_tracker.remaining(&invoker).0,
                remaining_after_first,
                "the refused call charged nothing"
            );
        }

        /// PAID-path `amount_max_cumulative` KAT (§7.3.8). This is the one
        /// counter-bearing caveat that can ONLY be exhausted on the paid branch:
        /// its consume charges `action_cost` (the free path's `action_cost == 0`
        /// never advances the cumulative sum against a positive cap). Drives
        /// `reserve_outlet_economy` on the paid branch (`per_outlet_call` = 5)
        /// with a cumulative cap of 12: two calls admit (5, then 10), the third
        /// (would-be 15 > 12) rejects naming `amountMaxCumulative`. Proves the
        /// `CounterVerdict::consume_on` `AmountCumulative` arm is live on the
        /// paid path and that the running total — not a
        /// per-call amount — is what trips the cap.
        #[tokio::test]
        async fn reserve_paid_path_enforces_amount_max_cumulative() {
            let deps = build_deps_paid(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(paid_active_state());
            let mut caveats = InvocationCaveats::empty();
            // Cap = 12; each paid call charges the per_outlet_call cost (5), so the
            // cumulative sum is 5 -> 10 -> (would-be 15, rejected).
            caveats.amount_max_cumulative = Some(Amount::new(12));
            let cid = "cid-paid-amt";
            let input = serde_json::json!({});
            let now = scp_clock::SystemClock.now_secs();

            let spending1 = signed_spending_ucan_for(&DID(INVOKER.to_owned()));
            paid_reserve_step(&mut cell, &deps, &spending1, &caveats, cid, &input, now)
                .await
                .expect("first paid reserve: cumulative 5 <= 12 admits");
            assert_eq!(
                cell.class_s().caveat_counters[cid].amount_cumulative_used,
                5,
                "the paid path charged the per_outlet_call cost against the cumulative counter"
            );

            let spending2 = signed_spending_ucan_for(&DID(INVOKER.to_owned()));
            paid_reserve_step(&mut cell, &deps, &spending2, &caveats, cid, &input, now)
                .await
                .expect("second paid reserve: cumulative 10 <= 12 admits");
            assert_eq!(
                cell.class_s().caveat_counters[cid].amount_cumulative_used,
                10
            );

            let spending3 = signed_spending_ucan_for(&DID(INVOKER.to_owned()));
            let err = paid_reserve_step(&mut cell, &deps, &spending3, &caveats, cid, &input, now)
                .await
                .expect_err("third paid reserve: cumulative would be 15 > 12");
            // SCP-OUT-031 PR-2a: registered §5.4.4 slug for the cumulative cap.
            assert!(
                format!("{err}").contains("authorization.cumulative-exceeded"),
                "the reject must name the cumulative caveat slug: {err}"
            );
            // The rejected call did not advance the cumulative counter past its
            // last admitted value (all-or-nothing consume on a clone).
            assert_eq!(
                cell.class_s().caveat_counters[cid].amount_cumulative_used,
                10,
                "a rejected paid reserve leaves the cumulative counter at its last admitted total"
            );
        }

        /// Spec 07 §7.3.8 "Caveat counters": a root's
        /// `amount_max_cumulative` bounds its whole subtree. With a root cap
        /// of 7 and a call cost of 5, the first child's paid call admits and
        /// the second child's refuses at the root, leaving the second child's
        /// counter unwritten.
        #[tokio::test]
        async fn reserve_root_amount_max_cumulative_bounds_every_child() {
            let deps = build_deps_paid(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(paid_active_state());
            let caveats = InvocationCaveats {
                amount_max_cumulative: Some(Amount::new(7)),
                ..InvocationCaveats::empty()
            };
            let (a, b) = sibling_bindings(&caveats);
            let input = serde_json::json!({});
            let now = scp_clock::SystemClock.now_secs();
            let spending1 = signed_spending_ucan_for(&DID(INVOKER.to_owned()));
            paid_reserve_binding_step(&mut cell, &deps, &spending1, &a, &input, now)
                .await
                .expect("5 of the root's 7");
            let spending2 = signed_spending_ucan_for(&DID(INVOKER.to_owned()));
            let err = paid_reserve_binding_step(&mut cell, &deps, &spending2, &b, &input, now)
                .await
                .expect_err("10 exceeds the root's 7");
            assert!(
                format!("{err}").contains("authorization.cumulative-exceeded"),
                "{err}"
            );
            let counters = &cell.class_s().caveat_counters;
            assert_eq!(counters["cid-root"].amount_cumulative_used, 5);
            assert!(!counters.contains_key("cid-child-b"));
        }

        /// A payment adapter that refuses every authorization.
        struct RefusingAuthorizeAdapter;
        impl scp_runtime_types::economy::adapter::PaymentAdapter for RefusingAuthorizeAdapter {
            fn adapter_id(&self) -> &'static str {
                "refusing-authorize"
            }
            fn capabilities(&self) -> scp_runtime_types::economy::adapter::AdapterCapabilities {
                scp_runtime_types::economy::adapter::AdapterCapabilities {
                    supported_currencies: vec![
                        scp_protocol::economy::types::CurrencyCode::from_code("USD").unwrap(),
                    ],
                    supports_streaming: false,
                    supports_batch_auth: false,
                    supports_single_step: false,
                    min_amount: None,
                    max_amount: None,
                    typical_settlement_ms: 0,
                    requires_facilitator: false,
                }
            }
            async fn authorize(
                &self,
                _payer: &DID,
                _payee: &DID,
                _amount: Amount,
                _currency: scp_protocol::economy::types::CurrencyCode,
                _metadata: scp_runtime_types::economy::adapter::PaymentMetadata,
            ) -> Result<
                scp_runtime_types::economy::adapter::PaymentAuthorization,
                scp_runtime_types::economy::adapter::PaymentError,
            > {
                Err(refused())
            }
            async fn verify_authorization(
                &self,
                _auth: &scp_runtime_types::economy::adapter::PaymentAuthorization,
            ) -> Result<(), scp_runtime_types::economy::adapter::PaymentError> {
                Err(refused())
            }
            async fn capture(
                &self,
                _auth: &scp_runtime_types::economy::adapter::PaymentAuthorization,
            ) -> Result<
                scp_runtime_types::economy::adapter::PaymentReceipt,
                scp_runtime_types::economy::adapter::PaymentError,
            > {
                Err(refused())
            }
            async fn void(
                &self,
                _auth: &scp_runtime_types::economy::adapter::PaymentAuthorization,
            ) -> Result<(), scp_runtime_types::economy::adapter::PaymentError> {
                Err(refused())
            }
            async fn verify(
                &self,
                _receipt: &scp_runtime_types::economy::adapter::PaymentReceipt,
            ) -> Result<
                scp_runtime_types::economy::adapter::VerificationResult,
                scp_runtime_types::economy::adapter::PaymentError,
            > {
                Err(refused())
            }
            async fn refund(
                &self,
                _receipt: &scp_runtime_types::economy::adapter::PaymentReceipt,
                _amount: Option<Amount>,
            ) -> Result<
                scp_runtime_types::economy::adapter::RefundConfirmation,
                scp_runtime_types::economy::adapter::PaymentError,
            > {
                Err(refused())
            }
        }

        fn refused() -> scp_runtime_types::economy::adapter::PaymentError {
            scp_runtime_types::economy::adapter::PaymentError::AdapterError(
                "induced authorization refusal".into(),
            )
        }

        /// A refused escrow authorization consumes nothing (spec 07 §7.3.8): it
        /// runs before the spending nonce, the budget charge and the caveat
        /// counters are written. After the refusal the budget is whole, the
        /// `max_calls = 1` counter has no record, and the SAME spending UCAN
        /// then admits against a context with no adapter, so its nonce was not
        /// consumed either.
        #[tokio::test]
        async fn refused_escrow_authorization_consumes_no_nonce_budget_or_counter() {
            let refusing = build_deps_paid_with_adapter(
                Box::new(OkPersistence),
                Some(Arc::new(RefusingAuthorizeAdapter)),
            )
            .await;
            let mut cell = ClassSCell::new_for_test(paid_active_state());
            let invoker = DID(INVOKER.to_owned());
            let caveats = max_calls_caveats(1);
            let cid = "cid-refused-authorize";
            let input = serde_json::json!({});
            let now = scp_clock::SystemClock.now_secs();
            let spending = signed_spending_ucan_for(&invoker);

            let err =
                paid_reserve_step(&mut cell, &refusing, &spending, &caveats, cid, &input, now)
                    .await
                    .expect_err("a refused escrow authorization refuses the call");
            assert!(
                matches!(err, ContextError::Outlet(_)),
                "the refusal is the typed outlet error: {err:?}"
            );
            assert_eq!(
                cell.governance().budget_tracker.remaining(&invoker).0,
                1_000,
                "the refused call charged no budget"
            );
            assert!(
                !cell.class_s().caveat_counters.contains_key(cid),
                "the refused call consumed no caveat counter"
            );

            let admitting = build_deps_paid(Box::new(OkPersistence)).await;
            paid_reserve_step(&mut cell, &admitting, &spending, &caveats, cid, &input, now)
                .await
                .expect("the spending nonce was not consumed by the refused call");
            assert_eq!(cell.class_s().caveat_counters[cid].max_calls_used, 1);
        }

        /// The caller side of a cross-context call (Prepare-A) consumes the
        /// interface's two §6.2.0.2 windows when the guard admits; a refused
        /// escrow authorization after that returns both (spec 06 §6.2.0.1, "the
        /// escrow refusal included"). After the refusal the interface's window
        /// and the caller's per-caller entry are as before the call; the same
        /// call against a context with no adapter then consumes one unit of
        /// each, so the windows are live on this path.
        #[tokio::test]
        async fn refused_escrow_authorization_returns_both_outbound_windows() {
            use scp_protocol::context::outlets::interface::{
                OutletInterface, PerCallerRateLimit, RateLimit,
            };
            const OUTLET_X: &str = "outlet-windows";
            let invoker = DID(INVOKER.to_owned());
            let mut state = paid_active_state();
            state
                .governance_mut()
                .outlet_interfaces
                .push(OutletInterface {
                    source_context: ctx_key(),
                    target_context: "ctx-target".to_owned(),
                    outlet_id: OUTLET_X.to_owned(),
                    rate_limit: Some(RateLimit::with_burst(
                        5,
                        std::time::Duration::from_hours(1),
                        0,
                        std::time::Duration::from_secs(1),
                        &scp_clock::SystemClock,
                    )),
                    inbound_rate_limit: None,
                    per_caller_rate_limit: Some(PerCallerRateLimit::with_burst(
                        5,
                        std::time::Duration::from_hours(1),
                        0,
                        std::time::Duration::from_secs(1),
                    )),
                    approved_by_source: true,
                    approved_by_target: true,
                    outbound_policy: None,
                    inbound_policy: None,
                });
            let before = state.governance().outlet_interfaces[0].clone();
            let mut cell = ClassSCell::new_for_test(state);
            let spending = signed_spending_ucan_for(&invoker);
            let input = serde_json::json!({});
            let now = scp_clock::SystemClock.now_secs();
            let context_id = ctx_key();
            let request = || ReserveOutletEconomyRequest {
                context_id: &context_id,
                invoker_did: &invoker,
                spending_ucan: Some(&spending),
                path: ReservePath::CrossContextCaller {
                    outlet_registration_id: OUTLET_X,
                },
                input: &input,
                now_secs: now,
            };

            let refusing = build_deps_paid_with_adapter(
                Box::new(OkPersistence),
                Some(Arc::new(RefusingAuthorizeAdapter)),
            )
            .await;
            let Err(err) =
                super::super::reserve_outlet_economy(&mut cell, &refusing, request()).await
            else {
                panic!("a refused escrow authorization refuses the call");
            };
            assert!(
                matches!(err, ReserveOutletError::Failed(ContextError::Outlet(_))),
                "the refusal is the typed outlet error: {err:?}"
            );
            let after = &cell.governance().outlet_interfaces[0];
            assert_eq!(
                after.rate_limit, before.rate_limit,
                "the refused call returned the per-interface window"
            );
            assert_eq!(
                after.per_caller_rate_limit, before.per_caller_rate_limit,
                "the refused call returned the caller's per-caller window"
            );

            let admitting = build_deps_paid(Box::new(OkPersistence)).await;
            let reservation =
                super::super::reserve_outlet_economy(&mut cell, &admitting, request())
                    .await
                    .expect("with no adapter the call is admitted");
            reservation.ticket.void_external_and_consume(None).await;
            let after = &cell.governance().outlet_interfaces[0];
            assert_eq!(after.rate_limit.as_ref().map(|r| r.current_count), Some(1));
            assert_eq!(
                after
                    .per_caller_rate_limit
                    .as_ref()
                    .and_then(|p| p.callers.get(&invoker))
                    .map(|c| c.count),
                Some(1)
            );
        }

        /// #2196 — fail-closed `ContextState::Active` gate on the unary reserve.
        /// A non-active (Closing / Expired / `MigratingOut`) context rejects with
        /// the typed `ContextError::OutletContextNotActive` carrier (SCP-OUT-031
        /// PR-2a) BEFORE any budget debit, spending-nonce consume, or
        /// caveat-counter mutation — the gate is the FIRST predicate. A paid
        /// reserve that WOULD charge leaves the funded budget untouched and
        /// touches no counter. That the error is the typed `OutletContextNotActive`
        /// carrier (not a `RateLimited` / `maxCalls` / insufficient-funds reject)
        /// proves the gate short-circuited BEFORE the hard-rate / velocity /
        /// pre-check gates ran (no rollback path was taken); its `Display` is the
        /// structured, state-free `SCP-OUTLET-6101` surface (no pre-authz leak).
        /// Also covers the caller side of the unary cross-context saga
        /// (`prepare_a` → `reserve_outlet_economy`).
        #[tokio::test]
        async fn unary_reserve_gated_on_non_active_context() {
            let deps = build_deps_paid(Box::new(OkPersistence)).await;
            let invoker = DID(INVOKER.to_owned());
            let caveats = max_calls_caveats(1);
            let input = serde_json::json!({});
            let now = scp_clock::SystemClock.now_secs();
            for target in [
                ContextState::Closing,
                ContextState::Expired,
                ContextState::MigratingOut,
            ] {
                let state = paid_active_state();
                state
                    .handle
                    .transition_to(&target)
                    .expect("Active → non-active transition");
                let mut cell = ClassSCell::new_for_test(state);
                let spending = signed_spending_ucan_for(&invoker);

                let err = paid_reserve_step(
                    &mut cell,
                    &deps,
                    &spending,
                    &caveats,
                    "cid-2196-unary",
                    &input,
                    now,
                )
                .await
                .expect_err("a non-active context must reject the unary reserve before any debit");
                // SCP-OUT-031 PR-2a: the shared `ensure_context_active` gate
                // returns the TYPED `OutletContextNotActive` carrier. It carries
                // `current_state` for the streaming reverse-map, but its
                // `Display` (and therefore the unary FFI render) is state-free —
                // the raw lifecycle state MUST NOT leak to an unauthorized caller
                // (this gate runs before authz).
                let ContextError::OutletContextNotActive { current_state } = &err else {
                    panic!("expected ContextError::OutletContextNotActive, got {err:?}");
                };
                assert_eq!(
                    *current_state, target,
                    "the typed carrier retains the lifecycle state INTERNALLY ({target})"
                );
                let rendered = format!("{err}");
                assert!(
                    rendered
                        .contains(scp_protocol::context::outlets::error_codes::CODE_PROTOCOL_SESSION)
                        && rendered.contains(
                            scp_protocol::context::outlets::error_codes::SLUG_PROTOCOL_CONTEXT_CLOSED_MID_STREAM
                        ),
                    "Display must be the structured Protocol-session surface: {rendered}"
                );
                assert!(
                    !rendered.contains(&target.to_string()),
                    "Display MUST NOT leak the raw lifecycle state {target}: {rendered}"
                );
                assert_eq!(
                    cell.governance().budget_tracker.remaining(&invoker).0,
                    1_000,
                    "the active gate fires BEFORE the paid debit — the funded budget is \
                     untouched ({target})"
                );
                assert!(
                    !cell
                        .class_s()
                        .caveat_counters
                        .contains_key("cid-2196-unary"),
                    "the gate short-circuits before any caveat-counter mutation ({target})"
                );
            }
        }
    }

    /// Sub-chunk 3a — streaming open-time economy reserve
    /// ([`reserve_outlet_stream_economy`]).
    ///
    /// Covers the escrow-debit math (`cost × count`, `cost == 0 → 0`, checked
    /// overflow), the generation/economic-policy capture, the not-a-member
    /// reject, and the budget reversal on persist failure. No per-sender
    /// sequence is allocated at reserve (allocate-at-consumption), so the tests
    /// assert the membership sequence counter is left UNTOUCHED.
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    mod stream_reserve {
        use std::sync::Arc;

        use scp_did::DID;
        use scp_protocol::economy::types::{Amount, EconomicPolicy};

        use scp_protocol::context::ContextError;
        use scp_protocol::context::ContextState;
        use scp_runtime_core::context::actor::class_s::ClassSCell;
        use scp_runtime_core::context::actor::deps::ActorDeps;
        use scp_runtime_core::context::actor::state::PerContextState;

        const INVOKER: &str = "did:dht:z6MkStreamInvoker";
        const CTX_BYTE: u8 = 0x57;
        const NOW: u64 = 1_700_000_000;

        fn ctx_key() -> String {
            hex::encode([CTX_BYTE; 32])
        }

        fn invoker() -> DID {
            DID(INVOKER.to_owned())
        }

        /// Persistence double whose `persist_context` always SUCCEEDS.
        struct OkPersistence;
        #[async_trait::async_trait]
        impl scp_runtime_core::context::persistence::ContextPersistence for OkPersistence {
            async fn persist_context(
                &self,
                _: &str,
                _: &scp_runtime_core::context::state::ContextSnapshot,
            ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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

        /// Persistence double whose `persist_context` always FAILS — drives the
        /// fail-closed escrow-debit compensation path.
        struct FailPersistence;
        #[async_trait::async_trait]
        impl scp_runtime_core::context::persistence::ContextPersistence for FailPersistence {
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

        async fn build_deps(
            persistence: Box<dyn scp_runtime_core::context::persistence::ContextPersistence>,
        ) -> ActorDeps {
            use scp_platform::in_memory::InMemoryStorage;
            use scp_runtime_core::context::supervisor::supervisor::Supervisor;

            let crypto = Arc::new(
                scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                    INVOKER.to_owned(),
                    Arc::new(scp_clock::SystemClock),
                ),
            );
            let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
                Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
            let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
                Box::new(scp_runtime_core::context::providers::MerkleEventLogProvider::new());
            let key_resolver: scp_protocol::context::governance::KeyResolver =
                Arc::new(|_, _| None);
            let mls_storage: Arc<
                dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
            > = Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(InMemoryStorage::new()),
                ),
            );
            let clock: Arc<dyn scp_clock::Clock> = Arc::new(scp_clock::TestClock::new(NOW));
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
                .build_actor_deps_loaded(&invoker())
                .await
                .expect("build_actor_deps")
        }

        /// Active context with `INVOKER` a member holding `budget` spendable.
        fn member_state(budget: u64) -> PerContextState {
            let mut state = PerContextState::new_for_test_encrypted([CTX_BYTE; 32], NOW, invoker());
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("transition to Active");
            state
                .membership
                .add_member(invoker(), "member".to_owned(), Vec::new());
            if budget > 0 {
                state
                    .governance_mut()
                    .budget_tracker
                    .grant(&invoker(), Amount::new(budget));
            }
            state
        }

        fn economic_policy() -> EconomicPolicy {
            use scp_protocol::economy::types::{CostSchedule, CurrencyCode};
            EconomicPolicy {
                locked: false,
                cost_schedule: CostSchedule {
                    currency: CurrencyCode::from_code("USD").unwrap(),
                    per_message: None,
                    per_outlet_call: Some(Amount::new(10)),
                    per_join: None,
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: vec![],
                pricing_formula: None,
                payee: DID::from("did:key:stream-payee"),
            }
        }

        async fn reserve(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            cost: u64,
            count: u32,
            max_per_action: Option<u64>,
        ) -> Result<
            scp_runtime_core::context::shared::outlets::StreamEconomyReservation,
            ContextError,
        > {
            super::super::reserve_outlet_stream_economy(
                cell,
                deps,
                &ctx_key(),
                &invoker(),
                Amount::new(cost),
                count,
                max_per_action.map(Amount::new),
                NOW,
            )
            .await
        }

        /// Success: `reserved = cost × count` is DEBITED, and the reservation
        /// captures the generation and economic-policy snapshot. No per-sender
        /// sequence is allocated (allocate-at-consumption).
        #[tokio::test]
        async fn debits_escrow_and_captures_fields() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = member_state(1000);
            state.governance_mut().economic_policy = Some(economic_policy());
            let mut cell = ClassSCell::new_for_test(state);
            let generation = cell.generation;

            let reservation = reserve(&mut cell, &deps, 10, 4, None)
                .await
                .expect("reserve admits within budget");

            assert_eq!(
                reservation.reserved_escrow,
                Amount::new(40),
                "reserved_escrow = cost 10 × count 4"
            );
            assert_eq!(
                reservation.generation, generation,
                "the reservation captures the actor generation"
            );
            assert_eq!(
                reservation.economic_policy,
                Some(economic_policy()),
                "the reservation snapshots the economic policy at acceptance"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(40),
                "the 40-unit escrow hold is DEBITED against the invoker's budget"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "the reserve does NOT allocate a per-sender sequence \
                 (allocate-at-consumption) — the counter is left at 0"
            );
        }

        /// Successive opens each debit their own hold and NEVER touch the
        /// per-sender sequence counter (allocate-at-consumption).
        #[tokio::test]
        async fn escrow_debits_across_opens_without_touching_sequence() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let _first = reserve(&mut cell, &deps, 10, 2, None)
                .await
                .expect("first open");
            let _second = reserve(&mut cell, &deps, 10, 3, None)
                .await
                .expect("second open");

            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(50),
                "both holds (20 + 30) are debited"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "neither open advanced the per-sender sequence counter"
            );
        }

        /// `cost_per_chunk == 0` (Query / zero-cost) short-circuits to a zero
        /// hold with no debit and no balance consultation — and, like every
        /// open, allocates no per-sender sequence.
        #[tokio::test]
        async fn zero_cost_reserves_nothing() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            // No budget at all — a zero-cost open must not consult the balance.
            let mut cell = ClassSCell::new_for_test(member_state(0));

            let reservation = reserve(&mut cell, &deps, 0, 5, None)
                .await
                .expect("zero-cost open admits without budget");

            assert_eq!(
                reservation.reserved_escrow,
                Amount::new(0),
                "zero cost → zero hold"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "no debit for a zero-cost stream"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "a zero-cost open allocates no per-sender sequence either"
            );
        }

        /// `cost × count` overflow → an escrow-overflow error, with no budget
        /// debited and the per-sender sequence counter left untouched.
        #[tokio::test]
        async fn overflow_rejects_and_rolls_back() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let err = reserve(&mut cell, &deps, u64::MAX, 2, None)
                .await
                .expect_err("cost u64::MAX × count 2 overflows");

            assert!(
                format!("{err}").contains("economic.escrow-overflow"),
                "the overflow reject names the escrow-overflow slug: {err}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "overflow rejects BEFORE any debit"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "the per-sender sequence counter is never allocated at reserve"
            );
        }

        /// `reserved > effective_remaining` → an insufficient-funds error, with
        /// no budget debited and the per-sender sequence counter left untouched.
        #[tokio::test]
        async fn insufficient_funds_rejects_and_rolls_back() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            // Budget 50, but the reservation wants 10 × 100 = 1000.
            let mut cell = ClassSCell::new_for_test(member_state(50));

            let err = reserve(&mut cell, &deps, 10, 100, None)
                .await
                .expect_err("reserved 1000 > remaining 50");

            assert!(
                format!("{err}").contains("economic.insufficient-funds"),
                "the reject names the insufficient-funds slug: {err}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "insufficient funds rejects BEFORE any debit"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "the per-sender sequence counter is never allocated at reserve"
            );
        }

        /// The §19.5 `max_per_action` ceiling AND-folds into the effective
        /// spendable balance: a reservation under the raw balance but over the
        /// per-action cap is rejected.
        #[tokio::test]
        async fn max_per_action_ceiling_gates_reservation() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            // Balance 1000, but the per-action cap is 30 while the reservation
            // wants 10 × 5 = 50.
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let err = reserve(&mut cell, &deps, 10, 5, Some(30))
                .await
                .expect_err("reserved 50 > per-action cap 30");

            assert!(
                format!("{err}").contains("economic.insufficient-funds"),
                "the per-action ceiling reject reuses the insufficient-funds slug: {err}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "the capped reservation debits nothing"
            );
        }

        /// A non-member has no per-sender sequence counter → reject.
        #[tokio::test]
        async fn rejects_non_member() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = PerContextState::new_for_test_encrypted([CTX_BYTE; 32], NOW, invoker());
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("transition to Active");
            state
                .governance_mut()
                .budget_tracker
                .grant(&invoker(), Amount::new(1000));
            // NOTE: no `add_member` — the invoker is not on the roster.
            let mut cell = ClassSCell::new_for_test(state);

            let err = reserve(&mut cell, &deps, 10, 4, None)
                .await
                .expect_err("a non-member cannot open a stream");

            assert!(
                matches!(err, ContextError::PermissionDenied(_)),
                "a non-member open is a permission denial: {err:?}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "a rejected non-member open debits nothing"
            );
        }

        /// A fail-closed escrow-debit persist failure reverses the budget debit
        /// (the compensation path); the per-sender sequence counter is never
        /// allocated at reserve, so it stays untouched throughout.
        #[tokio::test]
        async fn persist_failure_reverses_budget_and_sequence() {
            let deps = build_deps(Box::new(FailPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let err = reserve(&mut cell, &deps, 10, 4, None)
                .await
                .expect_err("a failed escrow-debit persist rejects the open");

            assert!(
                matches!(err, ContextError::PersistenceFailed(_)),
                "a failed fail-closed persist surfaces PersistenceFailed: {err:?}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "the budget debit is REVERSED when the persist does not land"
            );
            assert_eq!(
                cell.membership.get(INVOKER).unwrap().sequence_number,
                0,
                "the per-sender sequence counter is never allocated at reserve"
            );
        }

        // -------------------------------------------------------------------
        // reserve_stream_grant_escrow — §5.4.5 mid-stream GRANT top-up
        // -------------------------------------------------------------------

        /// A fixed stream `request_id` keying the crash-recovery record the
        /// grant reserve bumps.
        const GRANT_REQ: scp_protocol::context::outlets::stream::RequestId = [7u8; 16];

        /// Seeds a durable open-time crash-recovery record for `GRANT_REQ` with
        /// `open_hold` escrow — mirrors what the open path persists once a stream
        /// has debited an escrow hold. Lets the grant tests assert the record's
        /// `reserved_escrow` tracks `open + Σgrants`.
        fn seed_open_record(state: &mut PerContextState, open_hold: u64) {
            state.class_s_mut().stream_reservations.insert(
                hex::encode(GRANT_REQ),
                scp_runtime_core::context::outlets::invoke::StreamReservationRecord {
                    invoker_did: invoker(),
                    ucan_cid: String::new(),
                    cost_per_chunk: Amount::new(10),
                    amount_cumulative_reserved: 0,
                    reserved_escrow: Amount::new(open_hold),
                    generation: 0,
                },
            );
        }

        async fn grant_reserve(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            cost: u64,
            grant: u32,
        ) -> Result<Amount, ContextError> {
            super::super::reserve_stream_grant_escrow(
                cell,
                deps,
                &ctx_key(),
                &invoker(),
                GRANT_REQ,
                Amount::new(cost),
                grant,
            )
            .await
        }

        /// Success: a grant DEBITS `cost_per_chunk × grant` from the invoker's
        /// budget, returns exactly that hold (the amount the bridge threads into
        /// `apply_credit_grant` as `reserved_top_up`), AND bumps the durable
        /// crash-recovery record's `reserved_escrow` by the same amount so a
        /// hard crash refunds `open + grant`.
        #[tokio::test]
        async fn grant_debits_incremental_escrow_and_bumps_record() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = member_state(1000);
            seed_open_record(&mut state, 50); // open-time hold
            let mut cell = ClassSCell::new_for_test(state);

            let reserved = grant_reserve(&mut cell, &deps, 10, 4)
                .await
                .expect("grant reserve admits within budget");

            assert_eq!(reserved, Amount::new(40), "reserved = cost 10 × grant 4");
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(40),
                "the 40-unit grant hold is DEBITED against the invoker's budget"
            );
            assert_eq!(
                cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                Amount::new(90),
                "the crash-recovery record tracks open 50 + grant 40 = 90"
            );
        }

        /// A grant on a stream that reserved ZERO escrow at open (no record was
        /// persisted) CREATES an escrow-only record so the top-up is still
        /// crash-covered.
        #[tokio::test]
        async fn grant_creates_record_when_open_reserved_nothing() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000)); // no seeded record

            let _ = grant_reserve(&mut cell, &deps, 10, 3)
                .await
                .expect("grant reserve");

            assert_eq!(
                cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                Amount::new(30),
                "the first grant creates the record with reserved_escrow = grant 30"
            );
        }

        /// A grant does NOT run the hard-rate / velocity / membership gates the
        /// OPEN reserve does — successive grants each debit their own hold and
        /// accumulate (bounding real spend behind every credit extension).
        #[tokio::test]
        async fn successive_grants_accumulate_debits() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let _a = grant_reserve(&mut cell, &deps, 10, 2)
                .await
                .expect("grant a");
            let _b = grant_reserve(&mut cell, &deps, 10, 3)
                .await
                .expect("grant b");

            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(50),
                "both grant holds (20 + 30) are debited"
            );
        }

        /// Zero-cost / Query outlets perform NO grant top-up (spec §5.4.5).
        #[tokio::test]
        async fn zero_cost_grant_reserves_nothing() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(0));

            let reserved = grant_reserve(&mut cell, &deps, 0, 5)
                .await
                .expect("zero-cost grant admits without budget");

            assert_eq!(reserved, Amount::new(0), "zero cost → zero hold");
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "no debit for a zero-cost grant"
            );
        }

        /// A zero-chunk grant is a no-op debit (defensive; the bridge never
        /// signs a `grant == 0`).
        #[tokio::test]
        async fn zero_grant_reserves_nothing() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let reserved = grant_reserve(&mut cell, &deps, 10, 0)
                .await
                .expect("zero-chunk grant admits");

            assert_eq!(reserved, Amount::new(0), "grant 0 → zero hold");
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "no debit for a zero-chunk grant"
            );
        }

        /// `cost × grant` overflow → an escrow-overflow error with no debit.
        #[tokio::test]
        async fn grant_overflow_rejects_before_debit() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(1000));

            let err = grant_reserve(&mut cell, &deps, u64::MAX, 2)
                .await
                .expect_err("cost u64::MAX × grant 2 overflows");

            assert!(
                format!("{err}").contains("economic.escrow-overflow"),
                "the overflow reject names the escrow-overflow slug: {err}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "overflow rejects BEFORE any debit"
            );
        }

        /// `cost × grant > remaining` → insufficient-funds with no debit — the
        /// budget cap keeps bounding real spend across grants.
        #[tokio::test]
        async fn grant_insufficient_funds_rejects_before_debit() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut cell = ClassSCell::new_for_test(member_state(50));

            let err = grant_reserve(&mut cell, &deps, 10, 100)
                .await
                .expect_err("grant 10 × 100 = 1000 > remaining 50");

            assert!(
                format!("{err}").contains("economic.insufficient-funds"),
                "the reject names the insufficient-funds slug: {err}"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "insufficient funds rejects BEFORE any debit"
            );
        }

        /// A grant hold that a rejected apply must reverse round-trips to a net
        /// ZERO debit AND leaves the durable record un-bumped: reserve DEBITS +
        /// bumps the record, then `reverse_stream_grant_escrow` CREDITS the
        /// budget back AND un-bumps the record ATOMICALLY — the money-
        /// conservation invariant the bridge upholds on an apply rejection. If
        /// the reverse un-bumped only the budget, a crash after it would make
        /// reconcile double-refund the still-bumped record.
        #[tokio::test]
        async fn grant_reserve_then_reverse_conserves_budget_and_record() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = member_state(1000);
            seed_open_record(&mut state, 50);
            let mut cell = ClassSCell::new_for_test(state);

            let reserved = grant_reserve(&mut cell, &deps, 10, 4)
                .await
                .expect("grant reserve");
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(40),
                "the grant hold is debited"
            );
            assert_eq!(
                cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                Amount::new(90),
                "the record is bumped to open 50 + grant 40"
            );

            super::super::reverse_stream_grant_escrow(
                &mut cell,
                &deps,
                &ctx_key(),
                &invoker(),
                GRANT_REQ,
                reserved,
            )
            .await
            .expect("reverse the grant hold");

            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "reverse credits the full hold back — net-zero debit (billed + refund == reserved)"
            );
            assert_eq!(
                cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                Amount::new(50),
                "reverse un-bumps the record back to the open-time hold (no double-refund on crash)"
            );
        }

        /// HARD-CRASH crash-recovery (HIGH — crypto): open (record persisted with
        /// the open hold) → grant (budget + record both bumped) → simulate a hard
        /// crash BEFORE any settle (the ephemeral pump escrow ledger is lost) →
        /// the restore-time `reconcile_stream_reservations` sweep refunds
        /// `open + grant`, so the invoker is NOT over-charged the grant top-up.
        #[tokio::test]
        async fn grant_then_hard_crash_reconcile_refunds_open_plus_grant() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = member_state(1000);
            seed_open_record(&mut state, 50); // open-time escrow hold, durable
            // The open hold was already debited at open; model that on the state
            // before wrapping it in the cell.
            state
                .governance_mut()
                .budget_tracker
                .record_spend(&invoker(), Amount::new(50))
                .expect("open-time debit");
            let mut cell = ClassSCell::new_for_test(state);

            // A grant tops up escrow by 10 × 4 = 40 (budget + durable record).
            grant_reserve(&mut cell, &deps, 10, 4)
                .await
                .expect("grant reserve");
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(90),
                "open 50 + grant 40 debited"
            );

            // HARD CRASH before settle: the pump + its ephemeral escrow ledger
            // vanish; only the durable record survives. Restore-time reconcile
            // refunds the FULL record (billed unknown post-crash — service-
            // rendered billing is captured elsewhere, so full refund is the
            // conservative, no-over-charge choice).
            let refunded =
                super::super::reconcile_stream_reservations(&mut cell, &deps, &ctx_key())
                    .await
                    .expect("reconcile sweep");
            assert_eq!(refunded, 1, "one unresolved record reconciled");

            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "reconcile refunds open 50 + grant 40 = 90 — the invoker is NOT over-charged \
                 the grant top-up (the pre-fix bug refunded only the open 50)"
            );
            assert!(
                cell.class_s().stream_reservations.is_empty(),
                "the reconciled record is cleared"
            );
        }

        /// A fail-closed persist failure during the grant debit reverses the
        /// debit AND restores the record bump (the `commit_class_s_compensating`
        /// snapshot-restore path) — no funds stranded, record unchanged.
        #[tokio::test]
        async fn grant_persist_failure_reverses_debit_and_restores_record() {
            let deps = build_deps(Box::new(FailPersistence)).await;
            let mut state = member_state(1000);
            seed_open_record(&mut state, 50);
            let mut cell = ClassSCell::new_for_test(state);

            let err = grant_reserve(&mut cell, &deps, 10, 4)
                .await
                .expect_err("a failed grant-debit persist rejects the top-up");

            assert!(
                matches!(err, ContextError::PersistenceFailed(_)),
                "a failed fail-closed persist surfaces PersistenceFailed: {err:?}"
            );
            assert_eq!(
                cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                Amount::new(50),
                "the record bump is RESTORED on persist failure (back to the open hold)"
            );
            assert_eq!(
                cell.governance().budget_tracker.total_spent(&invoker()),
                Amount::new(0),
                "the grant debit is REVERSED when the persist does not land"
            );
        }

        // -------------------------------------------------------------------
        // #2196 — fail-closed ContextState::Active gate on the forward-debit
        // reserve paths. A non-active context must reject with SCP-OUTLET-6080
        // BEFORE any escrow debit / durable record bump (the gate is the FIRST
        // predicate — no rollback path is taken).
        // -------------------------------------------------------------------

        /// The three non-Active lifecycle states a forward-debit reserve rejects.
        const NON_ACTIVE_STATES: [ContextState; 3] = [
            ContextState::Closing,
            ContextState::Expired,
            ContextState::MigratingOut,
        ];

        /// An `INVOKER`-member context transitioned Active → `target`, funded so a
        /// reserve WOULD debit if the gate did not fire first.
        fn non_active_member_state(budget: u64, target: &ContextState) -> PerContextState {
            let state = member_state(budget);
            state
                .handle
                .transition_to(target)
                .expect("Active → non-active transition");
            state
        }

        /// Streaming open reserve (SCP-OUT-037 same-context open; SCP-OUT-047
        /// target-side saga reserve): a non-active context rejects with the typed
        /// `ContextError::OutletContextNotActive` carrier (SCP-OUT-031 PR-2a),
        /// debiting NO escrow. The typed carrier (not a `RateLimited` /
        /// membership / overflow reject) proves the gate ran before the hard-rate
        /// / velocity / membership / overflow / funds gates; the reverse-map reads
        /// `current_state` typed into `OpenStreamRejection::ContextNotActive`.
        #[tokio::test]
        async fn stream_reserve_gated_on_non_active_context() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            for target in NON_ACTIVE_STATES {
                let mut cell = ClassSCell::new_for_test(non_active_member_state(1000, &target));

                let err = reserve(&mut cell, &deps, 10, 4, None).await.expect_err(
                    "a non-active context must reject the stream open before any debit",
                );
                // SCP-OUT-031 PR-2a: the shared `ensure_context_active` gate
                // returns the TYPED `OutletContextNotActive` carrier — it keeps
                // `current_state` internally for the reverse-map, but its
                // `Display` is state-free (no leak to an unauthorized caller).
                let ContextError::OutletContextNotActive { current_state } = &err else {
                    panic!("expected ContextError::OutletContextNotActive, got {err:?}");
                };
                assert_eq!(
                    *current_state, target,
                    "the typed carrier retains the lifecycle state INTERNALLY ({target})"
                );
                let rendered = format!("{err}");
                assert!(
                    rendered.contains(
                        scp_protocol::context::outlets::error_codes::CODE_PROTOCOL_SESSION
                    ) && !rendered.contains(&target.to_string()),
                    "Display must be the structured state-free surface: {rendered}"
                );
                assert_eq!(
                    cell.governance().budget_tracker.total_spent(&invoker()),
                    Amount::new(0),
                    "the active gate fires BEFORE any escrow debit — nothing is spent ({target})"
                );
            }
        }

        /// Mid-stream grant top-up: a non-active context rejects with
        /// SCP-OUTLET-6080 BEFORE the zero-cost early return and BEFORE any budget
        /// debit / durable record bump — a Closing context must not take on NEW
        /// spend. The seeded open-time record is left un-bumped.
        #[tokio::test]
        async fn grant_reserve_gated_on_non_active_context() {
            let deps = build_deps(Box::new(OkPersistence)).await;
            for target in NON_ACTIVE_STATES {
                let mut state = non_active_member_state(1000, &target);
                seed_open_record(&mut state, 50);
                let mut cell = ClassSCell::new_for_test(state);

                let err = grant_reserve(&mut cell, &deps, 10, 4)
                    .await
                    .expect_err("a non-active context must reject a mid-stream grant top-up");
                // SCP-OUT-031 PR-2a: the shared `ensure_context_active` gate
                // returns the TYPED `OutletContextNotActive` carrier — it keeps
                // `current_state` internally for the reverse-map, but its
                // `Display` is state-free (no leak to an unauthorized caller).
                let ContextError::OutletContextNotActive { current_state } = &err else {
                    panic!("expected ContextError::OutletContextNotActive, got {err:?}");
                };
                assert_eq!(
                    *current_state, target,
                    "the typed carrier retains the lifecycle state INTERNALLY ({target})"
                );
                let rendered = format!("{err}");
                assert!(
                    rendered.contains(
                        scp_protocol::context::outlets::error_codes::CODE_PROTOCOL_SESSION
                    ) && !rendered.contains(&target.to_string()),
                    "Display must be the structured state-free surface: {rendered}"
                );
                assert_eq!(
                    cell.governance().budget_tracker.total_spent(&invoker()),
                    Amount::new(0),
                    "the active gate fires BEFORE any grant debit — nothing is spent ({target})"
                );
                assert_eq!(
                    cell.class_s().stream_reservations[&hex::encode(GRANT_REQ)].reserved_escrow,
                    Amount::new(50),
                    "the seeded open-time record is left un-bumped ({target})"
                );
            }
        }

        /// #2196 error-masking — a non-member same-context open produces the
        /// canonical SCP-OUTLET-6089 membership denial, and the supervisor-side
        /// reverse-map (`reserve_error_to_open_rejection`) must route that
        /// PERMANENT authorization failure to a NON-retryable class, NOT the
        /// retryable transport rate-limit the catch-all uses. Feeds the REAL
        /// reserve error through the reverse-map so the producer marker + consumer
        /// match move together.
        #[tokio::test]
        async fn non_member_open_maps_to_non_retryable_authorization() {
            use scp_protocol::context::outlets::error_codes;
            use scp_protocol::context::outlets::errors::RetryPolicy;

            let deps = build_deps(Box::new(OkPersistence)).await;
            let mut state = PerContextState::new_for_test_encrypted([CTX_BYTE; 32], NOW, invoker());
            state
                .handle
                .transition_to(&ContextState::Active)
                .expect("transition to Active");
            state
                .governance_mut()
                .budget_tracker
                .grant(&invoker(), Amount::new(1000));
            // NOTE: no `add_member` — the invoker is not on the roster, so the
            // membership gate (not the active gate) fires with 6089.
            let mut cell = ClassSCell::new_for_test(state);

            let err = reserve(&mut cell, &deps, 10, 4, None)
                .await
                .expect_err("a non-member cannot open a stream");
            let ContextError::PermissionDenied(msg) = &err else {
                panic!("expected PermissionDenied(SCP-OUTLET-6089), got {err:?}");
            };
            assert!(
                msg.contains("SCP-OUTLET-6089"),
                "the reserve emits the canonical 6089 membership marker: {msg}"
            );

            let scp_runtime_core::context::outlets::invoke::OutletStreamOpenError::Rejected(
                rejection,
            ) = scp_runtime_core::context::shared::outlets::reserve_error_to_open_rejection(&err)
            else {
                panic!("a membership denial is an open rejection, not a shutdown refusal");
            };
            assert_ne!(
                rejection.error_code(),
                error_codes::CODE_TRANSPORT_FAULT,
                "a permanent membership denial must NOT surface the retryable \
                 transport-fault code (the pre-fix catch-all bug)"
            );
            assert_eq!(
                rejection.error_code(),
                error_codes::CODE_AUTHORIZATION_DENIED,
                "6089 maps to the authorization-denied class (SCP-OUTLET-6110)"
            );
            assert_eq!(
                error_codes::error_code_to_retry_policy(rejection.error_code()),
                Some(RetryPolicy::Never),
                "a 6089 membership denial must be NON-retryable"
            );
        }
    }
}
