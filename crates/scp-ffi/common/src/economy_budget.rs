//! The read every bridge's `economy_budget_remaining` export calls.
//!
//! A member's spending budget lives in its context actor's governance budget
//! tracker (spec §19.5). Only an executed governance `ApproveSpend` grants into
//! it, and a paid action reserves against it. No bridge keeps a copy of it and
//! no bridge changes it.

use scp_core::context::ContextError;
use scp_core::context::actor::commands::QueriesCommand;
use scp_core::context::supervisor::Supervisor;
use scp_core::economy::Amount;

/// Reads the budget `did` has left in context `context_id` from the context's
/// actor, through the supervisor's query dispatch.
///
/// The actor answers only while the context is `Active`, and only for a `did`
/// that is a member of the context, both checked in the turn that reads the
/// tracker.
///
/// # Errors
///
/// - [`ContextError::ContextNotRegistered`] when the supervisor serves no
///   context `context_id`;
/// - [`ContextError::ContextNotActive`] when the context is not `Active`;
/// - [`ContextError::PermissionDenied`] when `did` is not a member of the
///   context;
/// - [`ContextError::ActorBusy`] when the actor dropped the reply;
/// - every error [`Supervisor::dispatch_query`] returns.
pub async fn read_budget_remaining(
    supervisor: &Supervisor,
    context_id: &str,
    did: &scp_did::DID,
) -> Result<Amount, ContextError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    supervisor
        .dispatch_query(QueriesCommand::BudgetRemaining {
            context_id: context_id.to_owned(),
            did: did.clone(),
            reply: tx,
        })
        .await?;
    rx.await
        .map_err(|_| ContextError::ActorBusy(context_id.to_owned()))?
}
