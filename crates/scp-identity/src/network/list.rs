//! The node list a network holds (`09-security-model.md` §9.6.3) and the
//! fallback set it yields (§9.7.4.2's definitions).

use std::time::SystemTime;

use scp_did::NodeUrl;
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    AcceptedNodeList, DecodedListState, NodeListPointer, NodeListRejection, NodeListSource,
    NodeListState, PageRead, PersistedListError, Refresh, RefreshRun, VerifiedServiceRecord,
};

use super::{HeldList, NodeNetwork};
use crate::kel::IdentityError;

/// The instance-store key of the node list held for the node-list context
/// `genesis_hash` names: `identity/node_list/<hex genesis_hash>`
/// (`03-identity.md` §3.10.10 "Construction": the held node list lives in
/// the instance's one store).
pub(super) fn state_key(genesis_hash: &[u8; 32]) -> String {
    format!("identity/node_list/{}", hex::encode(genesis_hash))
}

/// The fallback set of `09-security-model.md` §9.7.4.2's definitions: the
/// entries of `list` that `record` does not name, or every entry where that
/// set is empty or `record` is `None`. Pure.
#[must_use]
pub fn fallback_set(
    list: &AcceptedNodeList,
    record: Option<&VerifiedServiceRecord>,
) -> Vec<NodeUrl> {
    let Some(record) = record else {
        return list.urls().to_vec();
    };
    let named = record.node_urls();
    let rest: Vec<NodeUrl> = list
        .urls()
        .iter()
        .filter(|url| !named.contains(url))
        .cloned()
        .collect();
    if rest.is_empty() {
        list.urls().to_vec()
    } else {
        rest
    }
}

/// The state persisted for `pointer`'s context, the default where none is
/// stored, with the reason its record was dropped where it no longer passes
/// step 1 or the release floor.
///
/// # Errors
///
/// [`IdentityError::PersistFailed`] when the store fails; and, inside the
/// `Ok`, the [`PersistedListError`] of bytes that do not decode for
/// `pointer`, which leave the network holding no list.
pub(super) async fn load_state<S: EncryptedStorage>(
    storage: &S,
    pointer: &NodeListPointer,
) -> Result<Result<DecodedListState, PersistedListError>, IdentityError> {
    let bytes = storage
        .retrieve(&state_key(pointer.genesis_hash()))
        .await
        .map_err(|error| {
            tracing::error!(%error, "the held node list could not be read");
            IdentityError::PersistFailed
        })?;
    Ok(bytes.map_or_else(
        || {
            Ok(DecodedListState {
                state: NodeListState::default(),
                dropped: None,
            })
        },
        |bytes| NodeListState::decode(&bytes, pointer),
    ))
}

/// A network's held node list, with the fetch and the acceptance over it
/// (`09-security-model.md` §9.6.3).
///
/// Only
/// [`NodeNetwork::node_list_fetch`] returns one, and only in a build that
/// carries a pointer, so a build with no pointer has no fetch and no
/// acceptance method (§9.6.4).
pub struct NodeListFetch<'a, S, C> {
    pub(super) network: &'a NodeNetwork<S, C>,
    pub(super) list: &'a HeldList,
}

impl<S, C> NodeListFetch<'_, S, C> {
    /// The pointer this network accepts node lists under.
    #[must_use]
    pub const fn pointer(&self) -> &NodeListPointer {
        &self.list.pointer
    }

    /// The state held, as persisted: the adopted list, and each operator's
    /// floor.
    #[must_use]
    pub fn held(&self) -> NodeListState {
        self.list.lock_state().clone()
    }

    /// Why the persisted node list was refused when the network was built,
    /// or `None` where it was read or none was stored.
    #[must_use]
    pub const fn load_refusal(&self) -> Option<&PersistedListError> {
        self.list.load_refusal.as_ref()
    }

    /// Why the persisted record was dropped when the network was built,
    /// where it no longer passes step 1 or the pointer's
    /// `min_list_sequence`; the operator floors were kept. `None` where the
    /// record was kept or none was stored.
    #[must_use]
    pub const fn dropped_record(&self) -> Option<&NodeListRejection> {
        self.list.dropped_record.as_ref()
    }
}

impl<S, C> NodeListFetch<'_, S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + Send + Sync,
    C::Error: Send,
{
    /// Runs one refresh of the node list (`09-security-model.md` §9.6.3,
    /// "The fetch"): reads every bootstrap node and every node of the held
    /// list through the client, one page at a time as a [`RefreshRun`] names
    /// them, runs the acceptance procedure, and persists the resulting
    /// state before the network acts on it. The caller schedules it on every
    /// launch and once per `SELF_OBSERVATION_INTERVAL`. One refresh runs at
    /// a time.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] when the state cannot be written;
    /// the network then keeps the state it held before the refresh.
    pub async fn refresh_node_list(&self) -> Result<Refresh<C::Error>, IdentityError> {
        let _one = self.list.refreshing.lock().await;
        let mut state = self.held();
        let mut run = RefreshRun::new(&self.list.pointer, &state);
        while let Some(request) = run.next_request() {
            // The page's deadline runs from the send and nothing extends it;
            // the run sums each answer's time into the source's walk bound
            // (`09-security-model.md` §9.18.17, §9.7.4.2 R9).
            let sent = tokio::time::Instant::now();
            let answer = tokio::time::timeout(
                request.deadline,
                self.network.client.query_page(&request.url, request.query),
            )
            .await;
            let read = if let Ok(page) = answer {
                PageRead::Answered {
                    page,
                    took: sent.elapsed(),
                }
            } else {
                tracing::warn!(
                    url = request.url.as_str(),
                    "a node left a node-list page unanswered past its deadline"
                );
                PageRead::PastDeadline
            };
            if let Err(error) = run.feed(read) {
                // The run named the page just read, so it takes the answer;
                // a refusal ends the reads, and finish reports the rest short.
                tracing::error!(%error, "the node-list refresh refused a page it named");
                break;
            }
        }
        let report = run.finish(&mut state, SystemTime::now());
        self.network
            .storage
            .store(
                &state_key(self.list.pointer.genesis_hash()),
                &state.encode(),
            )
            .await
            .map_err(|error| {
                tracing::error!(%error, "the node list could not be persisted");
                IdentityError::PersistFailed
            })?;
        tracing::info!(
            outcome = ?report.outcome,
            rejected = report.rejected.len(),
            unexhausted = report.unexhausted.len(),
            unresolved = report.unresolved.len(),
            "node-list refresh"
        );
        *self.list.lock_state() = state;
        Ok(report)
    }
}
