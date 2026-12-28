//! `NodeNetwork`, the one implementor of
//! [`IdentityBackend`](crate::backend::IdentityBackend) (`03-identity.md`
//! §3.10.10).
//!
//! The network reaches nodes through three ports, so this crate names no
//! transport: [`NodeListSource`] (one QUERY page), [`WellKnownSource`]
//! (one `.well-known/scp` document) and [`NodePublisher`] (one retained
//! PUBLISH). The native transport implements both
//! over its node client; the browser client implements them over its
//! driver. Every piece of network state lives in the instance's encrypted
//! store.
//!
//! The production constructor is [`NodeNetwork::new`], which takes no URL,
//! no list and no pointer: it reads the release constant through
//! [`release_pointer`], so any call builds the one correct network
//! (`03-identity.md` §3.10.10 "Construction"):
//!
//! ```
//! use scp_identity::kel::IdentityError;
//! use scp_identity::network::NodeNetwork;
//! use scp_platform::EncryptedStorage;
//!
//! async fn build<S: EncryptedStorage, C>(
//!     storage: S,
//!     client: C,
//! ) -> Result<NodeNetwork<S, C>, IdentityError> {
//!     NodeNetwork::new(storage, client).await
//! }
//! ```
//!
//! The network carries no fetch and no acceptance method of its own: both
//! belong to the [`NodeListFetch`] that [`NodeNetwork::node_list_fetch`]
//! returns, and a build with no pointer has none (`09-security-model.md`
//! §9.6.4). A call to a fetch on the network itself does not compile:
//!
//! ```compile_fail,E0599
//! use scp_identity::network::NodeNetwork;
//! use scp_platform::EncryptedStorage;
//! use scp_protocol::node::NodeListSource;
//!
//! async fn refresh<S: EncryptedStorage, C: NodeListSource + Send + Sync>(
//!     network: &NodeNetwork<S, C>,
//! ) where
//!     C::Error: Send,
//! {
//!     drop(network.refresh_node_list().await);
//! }
//! ```
//!
//! The positive control reaches the fetch through the held list:
//!
//! ```
//! use scp_identity::network::NodeNetwork;
//! use scp_platform::EncryptedStorage;
//! use scp_protocol::node::NodeListSource;
//!
//! async fn refresh<S: EncryptedStorage, C: NodeListSource + Send + Sync>(
//!     network: &NodeNetwork<S, C>,
//! ) where
//!     C::Error: Send,
//! {
//!     if let Some(fetch) = network.node_list_fetch() {
//!         drop(fetch.refresh_node_list().await);
//!     }
//! }
//! ```
//!
//! The test constructor [`NodeNetwork::with_pointer`] is under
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
    PersistedListError, PublishCounter, ResolutionOutcome, ServiceRecordVerdict,
    SignedServiceRecord, release_pointer,
};

use crate::backend::{IdentityBackend, sealed};
use crate::kel::IdentityError;

mod chain_fetch;
mod list;
mod locks;
mod observe;
mod policy;
mod publish;
mod resolve;
mod service_read;
mod verifier_store;

pub use chain_fetch::fetch_held_chains;
pub use list::{NodeListFetch, fallback_set};
pub use observe::{
    ChainObservation, ChainRelation, DiscardedOwnEvent, EntryObservation, EntryReach, ExtendingAct,
    OwnDiscardClass, SelfLog, SelfObservation,
};
pub use policy::{DeclaredWritePolicy, WellKnownSource, declared_write_policy};
pub use publish::{
    EntryOutcome, IdentityLinkRead, PublishDeadlines, PublishDegraded, PublishOutcome,
    TokioRetryTimer, publish_until_accepted,
};
pub use resolve::IdentityForkObserved;
pub use scp_protocol::node::{EntryResult, NodePublisher, NotSentReason, PublishAnswer};
pub use verifier_store::ContactTier;

/// The node network: the ports it reads nodes through, and, in a build
/// that carries a pointer, the node list it holds under that pointer.
pub struct NodeNetwork<S, C> {
    storage: S,
    client: C,
    /// The held list and its pointer; `None` in a build with no pointer,
    /// which fetches nothing and holds no list (`09-security-model.md`
    /// §9.6.4).
    list: Option<HeldList>,
    /// Serializes every read-modify-write of one identifier's verifier
    /// record or retained log, so two resolutions of one identifier never
    /// interleave their load and their write, and no identifier waits on
    /// another's.
    records: locks::RecordLocks,
    /// The publisher's count of the `PUBLISH`es it sent each entry in the
    /// trailing minute (§3.10.6).
    counter: Mutex<PublishCounter>,
    /// The deadlines a publish cycle runs under (§3.10.5).
    deadlines: PublishDeadlines,
}

/// What a network holds of the node list under its pointer.
struct HeldList {
    pointer: NodeListPointer,
    state: Mutex<NodeListState>,
    refreshing: tokio::sync::Mutex<()>,
    load_refusal: Option<PersistedListError>,
    dropped_record: Option<NodeListRejection>,
}

impl HeldList {
    fn lock_state(&self) -> MutexGuard<'_, NodeListState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S: EncryptedStorage, C> NodeNetwork<S, C> {
    /// The production network over `storage` and `client`, under this
    /// build's pointer ([`release_pointer`]): holding the state `storage`
    /// persisted for the pointer's context, or holding no list and fetching
    /// none where the build carries no pointer (`09-security-model.md`
    /// §9.6.4).
    ///
    /// # Errors
    ///
    /// [`IdentityError::ReleasePointerRefused`] when the build's pointer
    /// breaks a bootstrap rule, and [`IdentityError::PersistFailed`] when
    /// the store cannot be read.
    pub async fn new(storage: S, client: C) -> Result<Self, IdentityError> {
        let pointer = release_pointer().map_err(|error| {
            tracing::error!(%error, "the build's NODE_LIST_POINTER is refused; no network is built");
            IdentityError::ReleasePointerRefused
        })?;
        Self::from_release(storage, client, pointer).await
    }

    /// A network over `storage` and `client` that accepts node lists under
    /// `pointer`, as [`Self::new`] builds one for a pointer a test chooses.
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
        Self::from_release(storage, client, Some(pointer)).await
    }

    /// The network under `pointer`. With a pointer it holds the state
    /// `storage` persisted for the pointer's context; persisted bytes that
    /// do not decode for the pointer leave it holding no list, and
    /// [`NodeListFetch::load_refusal`] names why. With none it reads
    /// nothing and holds no list.
    async fn from_release(
        storage: S,
        client: C,
        pointer: Option<NodeListPointer>,
    ) -> Result<Self, IdentityError> {
        let list = match pointer {
            Some(pointer) => Some(HeldList::load(&storage, pointer).await?),
            None => None,
        };
        Ok(Self {
            storage,
            client,
            list,
            records: locks::RecordLocks::default(),
            counter: Mutex::new(PublishCounter::default()),
            deadlines: PublishDeadlines::default(),
        })
    }

    /// This network with `deadlines` in place of §3.10.5's, so a test sees
    /// an entry pass its total deadline without waiting out
    /// `PUBLISH_ENTRY_DEADLINE_SECS`.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn with_publish_deadlines(mut self, deadlines: PublishDeadlines) -> Self {
        self.deadlines = deadlines;
        self
    }
}

impl HeldList {
    /// The list `storage` persisted for `pointer`'s context.
    async fn load<S: EncryptedStorage>(
        storage: &S,
        pointer: NodeListPointer,
    ) -> Result<Self, IdentityError> {
        let (state, load_refusal, dropped_record) = match list::load_state(storage, &pointer)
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
            pointer,
            state: Mutex::new(state),
            refreshing: tokio::sync::Mutex::new(()),
            load_refusal,
            dropped_record,
        })
    }
}

impl<S, C> NodeNetwork<S, C> {
    /// The held list and the fetch and acceptance over it, or `None` in a
    /// build that carries no pointer, which has neither
    /// (`03-identity.md` §3.10.10 "Construction").
    #[must_use]
    pub fn node_list_fetch(&self) -> Option<NodeListFetch<'_, S, C>> {
        self.list.as_ref().map(|list| NodeListFetch {
            network: self,
            list,
        })
    }

    /// The list this network last accepted, or `None` where it holds none
    /// or carries no pointer.
    fn adopted_list(&self) -> Option<AcceptedNodeList> {
        self.list
            .as_ref()
            .and_then(|list| list.lock_state().adopted().cloned())
    }

    /// The pointer's bootstrap URLs, or none in a build with no pointer.
    fn bootstrap(&self) -> &[NodeUrl] {
        self.list
            .as_ref()
            .map_or(&[][..], |list| list.pointer.bootstrap())
    }

    fn lock_counter(&self) -> MutexGuard<'_, PublishCounter> {
        self.counter.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S, C> sealed::Sealed for NodeNetwork<S, C> {}

impl<S, C> IdentityBackend for NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + WellKnownSource + NodePublisher + Send + Sync,
    C::Error: Send,
    C::PublishError: Send,
{
    async fn resolve(&self, identifier: &Identifier) -> Result<ResolutionOutcome, IdentityError> {
        self.resolve_identity(identifier).await
    }

    async fn publish(
        &self,
        identifier: &Identifier,
        chain: &[Vec<u8>],
    ) -> Result<PublishOutcome, IdentityError> {
        self.publish_chain(identifier, chain).await
    }

    async fn publish_service_record(
        &self,
        identifier: &Identifier,
        record: &SignedServiceRecord,
    ) -> Result<PublishOutcome, IdentityError> {
        self.publish_record(identifier, record).await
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
