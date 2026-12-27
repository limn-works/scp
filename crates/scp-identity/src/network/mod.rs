//! `NodeNetwork`, the one implementor of
//! [`IdentityBackend`](crate::backend::IdentityBackend) (`03-identity.md`
//! §3.10.10).
//!
//! The network reaches nodes through two ports, so this crate names no
//! transport: [`NodeListSource`] (one QUERY page) and [`WellKnownSource`]
//! (one `.well-known/scp` document). The native transport implements both
//! over its node client; the browser client implements them over its
//! driver. Every piece of network state lives in the instance's encrypted
//! store.
//!
//! The one constructor is [`NodeNetwork::with_pointer`], under
//! `#[cfg(any(test, feature = "testing"))]`: a build without `testing`
//! cannot name it, so no production caller chooses the trust root.
//!
#![cfg_attr(not(feature = "testing"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing", doc = "```")]
//! use scp_identity::network::NodeNetwork;
//! use scp_platform::EncryptedStorage;
//! use scp_protocol::node::NodeListPointer;
//!
//! fn build<S: EncryptedStorage, C>(storage: S, client: C, pointer: NodeListPointer) {
//!     drop(NodeNetwork::with_pointer(storage, client, pointer));
//! }
//! ```

use std::sync::{Mutex, MutexGuard, PoisonError};

use scp_did::{Identifier, NodeUrl};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    AcceptedNodeList, NodeListPointer, NodeListRejection, NodeListSource, NodeListState,
    PersistedListError, ResolutionOutcome, ServiceRecordVerdict,
};

use crate::backend::{IdentityBackend, sealed};
use crate::kel::IdentityError;

mod chain_fetch;
mod list;
mod locks;
mod observe;
mod policy;
mod resolve;
mod service_read;
mod verifier_store;

pub use chain_fetch::fetch_held_chains;
pub use list::fallback_set;
pub use observe::{
    ChainObservation, ChainRelation, DiscardedOwnEvent, EntryObservation, EntryReach, EntryResult,
    ExtendingAct, NotSentReason, OwnDiscardClass, SelfLog, SelfObservation,
};
pub use policy::{DeclaredWritePolicy, WellKnownSource, declared_write_policy};
pub use resolve::IdentityForkObserved;
pub use verifier_store::ContactTier;

/// The node network: the node list it accepted, the pointer it accepts
/// under, and the ports it reads nodes through.
pub struct NodeNetwork<S, C> {
    storage: S,
    client: C,
    pointer: NodeListPointer,
    state: Mutex<NodeListState>,
    refreshing: tokio::sync::Mutex<()>,
    /// Serializes every read-modify-write of one identifier's verifier
    /// record or retained log, so two resolutions of one identifier never
    /// interleave their load and their write, and no identifier waits on
    /// another's.
    records: locks::RecordLocks,
    load_refusal: Option<PersistedListError>,
    dropped_record: Option<NodeListRejection>,
}

impl<S: EncryptedStorage, C> NodeNetwork<S, C> {
    /// A network over `storage` and `client` that accepts node lists under
    /// `pointer`, holding the state `storage` persisted for the pointer's
    /// context. Persisted bytes that do not decode for `pointer` leave it
    /// holding no list, and [`Self::load_refusal`] names why.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] when the store cannot be read.
    #[cfg(any(test, feature = "testing"))]
    pub async fn with_pointer(
        storage: S,
        client: C,
        pointer: NodeListPointer,
    ) -> Result<Self, IdentityError> {
        let (state, load_refusal, dropped_record) = match list::load_state(&storage, &pointer)
            .await?
        {
            Ok(decoded) => {
                if let Some(rejection) = &decoded.dropped {
                    tracing::warn!(
                        %rejection,
                        "the persisted node-list record is dropped; the operator floors are kept"
                    );
                }
                (decoded.state, None, decoded.dropped)
            }
            Err(refusal) => {
                tracing::warn!(%refusal, "the persisted node list is refused; holding none");
                (NodeListState::default(), Some(refusal), None)
            }
        };
        Ok(Self {
            storage,
            client,
            pointer,
            state: Mutex::new(state),
            refreshing: tokio::sync::Mutex::new(()),
            records: locks::RecordLocks::default(),
            load_refusal,
            dropped_record,
        })
    }
}

impl<S, C> NodeNetwork<S, C> {
    /// Why the persisted node list was refused when this network was built,
    /// or `None` where it was read or none was stored.
    #[must_use]
    pub const fn load_refusal(&self) -> Option<&PersistedListError> {
        self.load_refusal.as_ref()
    }

    /// Why the persisted record was dropped when this network was built,
    /// where it no longer passes step 1 or the pointer's
    /// `min_list_sequence`; the operator floors were kept. `None` where the
    /// record was kept or none was stored.
    #[must_use]
    pub const fn dropped_record(&self) -> Option<&NodeListRejection> {
        self.dropped_record.as_ref()
    }

    /// The pointer this network accepts node lists under.
    #[must_use]
    pub const fn pointer(&self) -> &NodeListPointer {
        &self.pointer
    }

    /// The state held, as persisted: the adopted list, and each operator's
    /// floor.
    #[must_use]
    pub fn held(&self) -> NodeListState {
        self.lock_state().clone()
    }

    /// The list this network last accepted, or `None` where it holds none.
    fn adopted_list(&self) -> Option<AcceptedNodeList> {
        self.lock_state().adopted().cloned()
    }

    fn lock_state(&self) -> MutexGuard<'_, NodeListState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S, C> sealed::Sealed for NodeNetwork<S, C> {}

impl<S, C> IdentityBackend for NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + WellKnownSource + Send + Sync,
    C::Error: Send,
{
    async fn resolve(&self, identifier: &Identifier) -> Result<ResolutionOutcome, IdentityError> {
        self.resolve_identity(identifier).await
    }

    async fn read_service_record(
        &self,
        identifier: &Identifier,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
        self.read_record(identifier).await
    }

    async fn observe(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> Result<SelfObservation, IdentityError> {
        self.observe_pass(identifier, retained).await
    }

    async fn read_policy(
        &self,
        url: &NodeUrl,
    ) -> Result<Option<DeclaredWritePolicy>, IdentityError> {
        // The port errs only for a node that answered nothing; a node that
        // answered with no usable document is `Ok(None)` (§3.10.10).
        let document = self.client.well_known(url).await.map_err(|_| {
            tracing::warn!(
                url = url.as_str(),
                "the node answered no .well-known/scp request"
            );
            IdentityError::NodeUnreachable
        })?;
        Ok(document.as_deref().and_then(declared_write_policy))
    }

    fn node_list(&self) -> Option<AcceptedNodeList> {
        self.adopted_list()
    }
}

#[cfg(test)]
mod tests;
