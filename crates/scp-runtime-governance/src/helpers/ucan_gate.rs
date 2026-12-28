//! The UCAN gate a bridge presents a token at, run inside the context's
//! actor against the context's one UCAN nonce tracker (spec 07 §7.2.1 and
//! §7.2.4; see [`scp_runtime_core::context::actor::ucan_gate`]).

use std::collections::HashSet;

use scp_protocol::context::ContextError;
use scp_protocol::crypto::ucan::UcanError;
use scp_protocol::crypto::ucan::replay::{ReplayDefense, ReplayProbe};
use scp_protocol::crypto::ucan::revoke::RevocationList;
use scp_protocol::crypto::ucan::validate::{
    CapabilityValidation, DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, InMemoryProofResolver, NonceTracker,
    RevocationChecker, TokenNbCaveatResolver, ValidationContext, evaluate_ucan, validate_ucan,
};
use scp_runtime_core::context::actor::class_s::ClassSCell;
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::actor::state::PerContextState;
use scp_runtime_core::context::actor::ucan_gate::{
    SharedDidResolver, UcanEvaluation, UcanGateRefusal, UcanPresentation,
};
use scp_runtime_core::context::state::require_active;

/// Refuses a CID that the bridge's revocation list or the context's own
/// revocation set names (step 10).
struct EitherRevocation<'a> {
    bridge: &'a RevocationList,
    context: &'a HashSet<String>,
}

impl RevocationChecker for EitherRevocation<'_> {
    fn is_revoked(&self, token_cid: &str) -> bool {
        self.bridge.is_revoked(token_cid) || self.context.contains(token_cid)
    }
}

/// Whether `checked` is the tracker's refusal of a nonce it holds.
const fn is_held(checked: &Result<(), UcanError>) -> bool {
    matches!(checked, Err(UcanError::NonceReused(_)))
}

/// Runs the spec 07 §7.2.1 pipeline on a token a bridge gate presents,
/// against the context's one UCAN nonce tracker.
///
/// It persists the record fail-closed when step 9 recorded the nonce,
/// including when a later step refuses the token. A token refused before
/// step 9 records and writes nothing.
///
/// # Errors
///
/// - [`UcanGateRefusal::Context`] with [`ContextError::ContextNotActive`]
///   when the context is not `Active`, or
///   [`ContextError::PersistenceFailed`] when the record does not persist.
/// - [`UcanGateRefusal::Ucan`] with the step's error when the token fails
///   the pipeline.
pub async fn present_ucan(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    p: UcanPresentation,
) -> Result<(), UcanGateRefusal> {
    require_active(&cell.handle).map_err(UcanGateRefusal::Context)?;
    let ceiling = cell.role_state.ceiling().to_ucan_string_set();
    let creator_did = cell.role_state.creator_did.clone();
    let revoked = cell.governance().ucan_revocation_set().clone();
    let nonce = p.token.payload.nnc.clone();
    let expiry = p.token.payload.exp;
    let (verdict, record) = cell
        .begin_class_s_conditional(&p.context_id, |mut view| {
            let tracker = &mut view.governance_class_s_mut().ucan_nonce_tracker;
            let held_before = is_held(&NonceTracker::check_replay(tracker, &nonce, expiry));
            let proofs = InMemoryProofResolver { proofs: p.proofs };
            let revocation = EitherRevocation {
                bridge: &p.revocation_list,
                context: &revoked,
            };
            let did_resolver = SharedDidResolver(&*p.did_resolver);
            let verdict = validate_ucan(
                &p.token,
                &p.required,
                &mut ValidationContext {
                    did_resolver: &did_resolver,
                    replay: ReplayDefense::Tracked(&mut *tracker),
                    revocation_checker: &revocation,
                    proof_resolver: &proofs,
                    ceiling: &ceiling,
                    context_creator_did: &creator_did,
                    presenting_agent_did: &p.presenting_agent_did,
                    clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                    clock: &*deps.clock,
                    caveat_resolver: &TokenNbCaveatResolver,
                },
            );
            let recorded =
                !held_before && is_held(&NonceTracker::check_replay(tracker, &nonce, expiry));
            Ok((verdict, recorded))
        })
        .map_err(UcanGateRefusal::Context)?;
    if let Some(record) = record {
        record
            .commit(cell, deps, &p.context_id)
            .await
            .map_err(UcanGateRefusal::Context)?;
    }
    verdict.map_err(UcanGateRefusal::Ucan)
}

/// Evaluates a token read-only (spec 07 §7.2.4) against the context's UCAN
/// nonce tracker.
///
/// `nonce_valid` reports whether the token is still spendable here, and
/// nothing is recorded.
///
/// # Errors
///
/// [`ContextError::ContextNotActive`] when the context is not `Active`.
pub fn evaluate_ucan_in_context(
    state: &PerContextState,
    deps: &ActorDeps,
    p: UcanEvaluation,
) -> Result<CapabilityValidation, ContextError> {
    require_active(&state.handle)?;
    let ceiling = state.role_state.ceiling().to_ucan_string_set();
    let proofs = InMemoryProofResolver { proofs: p.proofs };
    let revocation = EitherRevocation {
        bridge: &p.revocation_list,
        context: state.governance().ucan_revocation_set(),
    };
    let did_resolver = SharedDidResolver(&*p.did_resolver);
    Ok(evaluate_ucan(
        &p.token,
        p.required.as_ref(),
        &ValidationContext {
            did_resolver: &did_resolver,
            replay: ReplayProbe::Tracked(&state.governance().class_s.ucan_nonce_tracker),
            revocation_checker: &revocation,
            proof_resolver: &proofs,
            ceiling: &ceiling,
            context_creator_did: &state.role_state.creator_did,
            presenting_agent_did: &p.presenting_agent_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &*deps.clock,
            caveat_resolver: &TokenNbCaveatResolver,
        },
    ))
}
