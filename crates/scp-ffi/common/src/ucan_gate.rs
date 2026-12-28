//! The bridge side of the context actor's UCAN gate (spec 07 §7.2.1 and
//! §7.2.4).
//!
//! A context keeps one record of the UCAN nonces it has seen, in its actor,
//! so every bridge gate sends the presented token to the actor through these
//! two calls instead of validating against a record of its own. A bridge
//! calls them outside every registry closure, because they wait on the
//! actor.

use std::collections::HashMap;
use std::sync::Arc;

use scp_core::context::ContextError;
use scp_core::context::actor::commands::GovernanceCommand;
use scp_core::context::actor::ucan_gate::{
    GateDidResolver, UcanEvaluation, UcanGateRefusal, UcanPresentation,
};
use scp_core::context::supervisor::Supervisor;
use scp_core::crypto::ucan::UcanError;
use scp_core::crypto::ucan::validate::{CapabilityValidation, DidResolver};

use crate::{DispatchDidResolver, IdentityBackedDidResolver};

/// The bridge's DID resolver as the actor's gate takes it: the production
/// resolver when the bridge instance has one, else the DID-string fallback
/// [`DispatchDidResolver`] chooses.
#[must_use]
pub fn gate_did_resolver(production: Option<Arc<IdentityBackedDidResolver>>) -> GateDidResolver {
    Arc::new(OwnedDispatchDidResolver(production))
}

/// [`DispatchDidResolver`] over an owned production resolver.
struct OwnedDispatchDidResolver(Option<Arc<IdentityBackedDidResolver>>);

impl DidResolver for OwnedDispatchDidResolver {
    fn resolve_public_key(&self, did: &str) -> Result<[u8; 32], UcanError> {
        DispatchDidResolver::new(self.0.as_deref()).resolve_public_key(did)
    }

    fn resolve_public_key_by_kid(
        &self,
        did: &str,
        kid: scp_did::SigningKeyId,
    ) -> Result<[u8; 32], UcanError> {
        DispatchDidResolver::new(self.0.as_deref()).resolve_public_key_by_kid(did, kid)
    }
}

/// Presents a token at the context's actor, which runs the spec 07 §7.2.1
/// pipeline against the context's one UCAN nonce tracker and persists the
/// record before it answers.
///
/// # Errors
///
/// [`UcanGateRefusal::Ucan`] when the token fails the pipeline;
/// [`UcanGateRefusal::Context`] when no actor serves the context, the
/// context is not `Active`, the actor dropped the reply, or the record did
/// not persist.
pub async fn present_ucan(
    supervisor: &Supervisor,
    presentation: UcanPresentation,
) -> Result<(), UcanGateRefusal> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    supervisor
        .dispatch_governance_command(GovernanceCommand::PresentUcan {
            payload: Box::new(presentation),
            reply,
        })
        .await
        .map_err(UcanGateRefusal::Context)?;
    answer
        .await
        .map_err(|_| UcanGateRefusal::Context(reply_dropped("present_ucan")))?
}

/// Evaluates a token at the context's actor read-only (spec 07 §7.2.4):
/// `nonce_valid` says whether the token is still spendable in the context,
/// and nothing is recorded.
///
/// # Errors
///
/// A [`ContextError`] when no actor serves the context, the context is not
/// `Active`, or the actor dropped the reply.
pub async fn evaluate_ucan(
    supervisor: &Supervisor,
    evaluation: UcanEvaluation,
) -> Result<CapabilityValidation, ContextError> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    supervisor
        .dispatch_governance_command(GovernanceCommand::EvaluateUcan {
            payload: Box::new(evaluation),
            reply,
        })
        .await?;
    answer.await.map_err(|_| reply_dropped("evaluate_ucan"))?
}

/// The proof tokens a caller passed, by CID, as the actor's gate takes them.
#[must_use]
pub fn proofs_by_cid(
    proofs: impl IntoIterator<Item = scp_core::crypto::ucan::UcanToken>,
) -> HashMap<String, scp_core::crypto::ucan::UcanToken> {
    proofs
        .into_iter()
        .map(|token| (scp_core::crypto::ucan::mint::compute_cid(&token), token))
        .collect()
}

fn reply_dropped(operation: &str) -> ContextError {
    ContextError::TransportFailed(format!(
        "{operation}: the context actor dropped the reply before answering"
    ))
}

/// Why an MCP outlet grant was refused.
#[derive(Debug)]
pub enum OutletGrantDenial {
    /// The token does not authorize the outlet; the text names the check.
    Denied(String),
    /// The context could not answer: no actor serves it, it is not `Active`,
    /// or the nonce record did not persist.
    Unreadable(ContextError),
}

/// Answers an MCP outlet grant at the context's actor.
///
/// An [`scp_mcp::server::CapabilityCheck::Invoke`] check presents the token
/// (spec 07 §7.2.1), which spends its nonce in the context's one record. A
/// [`scp_mcp::server::CapabilityCheck::Probe`] check evaluates it read-only
/// (§7.2.4) and grants only when every stage passes, so a probe of a spent
/// token is refused and a probe of an unspent one leaves it spendable. The
/// probe's verdict is a [`CapabilityValidation`], which no executing path
/// takes as an authorization.
///
/// # Errors
///
/// [`OutletGrantDenial::Denied`] when the token fails a check, and
/// [`OutletGrantDenial::Unreadable`] when the context cannot answer.
pub async fn outlet_grant(
    supervisor: &Supervisor,
    check: scp_mcp::server::CapabilityCheck,
    presentation: UcanPresentation,
) -> Result<(), OutletGrantDenial> {
    let outlet = presentation.required.to_string();
    match check {
        scp_mcp::server::CapabilityCheck::Invoke => present_ucan(supervisor, presentation)
            .await
            .map_err(|refusal| match refusal {
                UcanGateRefusal::Ucan(e) => OutletGrantDenial::Denied(format!(
                    "UCAN authorization failed for '{outlet}': {e}"
                )),
                UcanGateRefusal::Context(e) => OutletGrantDenial::Unreadable(e),
            }),
        scp_mcp::server::CapabilityCheck::Probe => {
            let UcanPresentation {
                context_id,
                token,
                required,
                presenting_agent_did,
                proofs,
                did_resolver,
                revocation_list,
            } = presentation;
            let verdict = evaluate_ucan(
                supervisor,
                UcanEvaluation {
                    context_id,
                    token,
                    required: Some(required),
                    presenting_agent_did,
                    proofs,
                    did_resolver,
                    revocation_list,
                },
            )
            .await
            .map_err(OutletGrantDenial::Unreadable)?;
            first_failed_stage(&verdict).map_or(Ok(()), |stage| {
                Err(OutletGrantDenial::Denied(format!(
                    "UCAN authorization failed for '{outlet}': the token fails the {stage} check"
                )))
            })
        }
    }
}

/// The first stage a [`CapabilityValidation`] reports failed, or `None` when
/// every stage passed.
#[must_use]
pub const fn first_failed_stage(verdict: &CapabilityValidation) -> Option<&'static str> {
    if !verdict.tokens_valid {
        Some("parse")
    } else if !verdict.signatures_valid {
        Some("signature and delegation")
    } else if !verdict.within_ceiling {
        Some("capability ceiling")
    } else if !verdict.nonce_valid {
        Some("nonce")
    } else if !verdict.not_revoked {
        Some("revocation")
    } else if !verdict.time_bounds_valid {
        Some("time bounds")
    } else {
        None
    }
}
