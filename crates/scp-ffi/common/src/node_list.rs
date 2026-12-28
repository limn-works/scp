//! The read every bridge's `context_node_list` export calls.
//!
//! It returns what a context committed of the genesis `ContextParams` member
//! `node_list` (spec 05 §5.12.3.5) and which list its governance state holds
//! (§5.13.3 "Governance state"), with the `params_hash` that commits the
//! genesis member (`.docs/standards/sdk-common.md` §A node list in the create
//! params).

use scp_core::context::ContextError;
use scp_core::context::actor::commands::QueriesCommand;
use scp_core::context::supervisor::Supervisor;

use crate::context_params::NodeListInput;

/// What [`read_context_node_lists`] returns for one context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextNodeLists {
    /// The genesis member `node_list`, decoded from the context's stored
    /// `c`; `None` for a context whose member is `null`.
    pub genesis: Option<NodeListInput>,
    /// The governance state's `node_list`, the list in force: the context's
    /// current parameters, the genesis values with every change governance
    /// executed applied.
    pub in_force: Option<NodeListInput>,
    /// `params_hash`, SHA-256 of the stored `c` (§5.12.3.5).
    pub params_hash: [u8; 32],
}

impl ContextNodeLists {
    /// `params_hash` as lowercase hexadecimal, the form every bridge returns.
    #[must_use]
    pub fn params_hash_hex(&self) -> String {
        hex::encode(self.params_hash)
    }

    /// The JSON object a bridge that returns the read as JSON text returns:
    /// `genesis` and `in_force` each `null` or the
    /// [`NodeListInput::to_json`] object, and `params_hash` its lowercase
    /// hexadecimal string.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let list = |l: &Option<NodeListInput>| {
            l.as_ref()
                .map_or(serde_json::Value::Null, NodeListInput::to_json)
        };
        serde_json::json!({
            "genesis": list(&self.genesis),
            "in_force": list(&self.in_force),
            "params_hash": self.params_hash_hex(),
        })
    }
}

/// Reads [`ContextNodeLists`] for `context_id` through the supervisor's
/// query dispatch, from the context's own actor.
///
/// # Errors
///
/// - [`ContextError::ContextNotRegistered`] when the supervisor serves no
///   context `context_id`;
/// - [`ContextError::ActorBusy`] when the actor dropped a reply;
/// - every error [`Supervisor::dispatch_query`] or the query handler
///   returns.
pub async fn read_context_node_lists(
    supervisor: &Supervisor,
    context_id: &str,
) -> Result<ContextNodeLists, ContextError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    supervisor
        .dispatch_query(QueriesCommand::GenesisParams {
            context_id: context_id.to_owned(),
            reply: tx,
        })
        .await?;
    let genesis = rx
        .await
        .map_err(|_| ContextError::ActorBusy(context_id.to_owned()))??
        .ok_or_else(|| ContextError::ContextNotRegistered(context_id.to_owned()))?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    supervisor
        .dispatch_query(QueriesCommand::ContextParams {
            context_id: context_id.to_owned(),
            reply: tx,
        })
        .await?;
    let current = rx
        .await
        .map_err(|_| ContextError::ActorBusy(context_id.to_owned()))??
        .ok_or_else(|| ContextError::ContextNotRegistered(context_id.to_owned()))?;

    Ok(ContextNodeLists {
        genesis: genesis
            .params()
            .node_list
            .as_ref()
            .map(NodeListInput::from_list),
        in_force: current.node_list.as_ref().map(NodeListInput::from_list),
        params_hash: genesis.params_hash(),
    })
}
