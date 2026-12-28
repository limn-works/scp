//! The sealed seam between the identity model and the node network
//! (`03-identity.md` §3.10.10, ADR-063).
//!
//! [`IdentityBackend`] is sealed: its supertrait sits in a private module,
//! so no crate outside this one implements it, and
//! [`NodeNetwork`](crate::network::NodeNetwork) is its one implementor. The
//! trait grows by story: it carries `resolve`, `publish`,
//! `read_service_record`, `publish_service_record`, `read_policy`,
//! `node_list` and `observe`, and each later method arrives with its
//! implementation.
//!
//! A type of another crate does not implement it:
//!
//! ```compile_fail,E0277
//! use scp_did::{Identifier, NodeUrl};
//! use scp_identity::backend::IdentityBackend;
//! use scp_identity::kel::IdentityError;
//! use scp_identity::network::{DeclaredWritePolicy, PublishOutcome, SelfObservation};
//! use scp_protocol::node::{
//!     AcceptedNodeList, ResolutionOutcome, ServiceRecordVerdict, SignedServiceRecord,
//! };
//!
//! struct Local;
//! impl IdentityBackend for Local {
//!     async fn resolve(&self, _: &Identifier) -> Result<ResolutionOutcome, IdentityError> {
//!         Err(IdentityError::NodeUnreachable)
//!     }
//!     async fn publish(&self, _: &Identifier, _: &[Vec<u8>]) -> Result<PublishOutcome, IdentityError> {
//!         Err(IdentityError::NodeUnreachable)
//!     }
//!     async fn publish_service_record(
//!         &self,
//!         _: &Identifier,
//!         _: &SignedServiceRecord,
//!     ) -> Result<PublishOutcome, IdentityError> {
//!         Err(IdentityError::NodeUnreachable)
//!     }
//!     async fn read_service_record(
//!         &self,
//!         _: &Identifier,
//!     ) -> Result<ServiceRecordVerdict, IdentityError> {
//!         Ok(ServiceRecordVerdict::Absent)
//!     }
//!     async fn observe(
//!         &self,
//!         _: &Identifier,
//!         _: &[Vec<u8>],
//!     ) -> Result<SelfObservation, IdentityError> {
//!         Err(IdentityError::NodeUnreachable)
//!     }
//!     async fn read_policy(
//!         &self,
//!         _url: &NodeUrl,
//!     ) -> Result<Option<DeclaredWritePolicy>, IdentityError> {
//!         Ok(None)
//!     }
//!     fn node_list(&self) -> Option<AcceptedNodeList> {
//!         None
//!     }
//! }
//! ```

use std::future::Future;

use scp_did::{Identifier, NodeUrl};
use scp_protocol::node::{
    AcceptedNodeList, ResolutionOutcome, ServiceRecordVerdict, SignedServiceRecord,
};

use crate::kel::IdentityError;
use crate::network::{DeclaredWritePolicy, PublishOutcome, SelfObservation};

pub(crate) mod sealed {
    /// The supertrait no type outside this crate can implement.
    pub trait Sealed {}
}

/// What the identity model reads from and writes to the node network
/// (`03-identity.md` §3.10.10).
pub trait IdentityBackend: sealed::Sealed + Send + Sync {
    /// Resolves `identifier`'s key-event log over the node network
    /// (`03-identity.md` §3.10.4): the identity's own nodes and the
    /// fallback set together, every source walked to exhaustion, failure or
    /// `RESOLUTION_SOURCE_DEADLINE_SECS`. The verifier record, with the
    /// retention set, the verdict, the baseline and every newly seen branch
    /// head, is persisted before the outcome returns
    /// (`09-security-model.md` §9.7.4.2 R14). Where no node answers, a
    /// cached key state under seven days old returns as `Confirmed`.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the verifier record cannot be
    /// read, rebuilt or written; no outcome returns then.
    fn resolve(
        &self,
        identifier: &Identifier,
    ) -> impl Future<Output = Result<ResolutionOutcome, IdentityError>> + Send;

    /// Publishes the identity's key-event chain at its `scp:did:` routing id
    /// to every entry of the publication set (`03-identity.md` §3.10.5):
    /// the `SCPNode` entries of the identity's own accepted service record
    /// and the fallback set over them, the set read from the node list the
    /// network holds when the call runs. `chain` is the encoded events from
    /// the inception to the head. Each entry is read first, and sent, in
    /// sequence order and with `retain`, frames of the events it does not
    /// hold, cut against the `max_blob_size` it declares; an entry holding
    /// every event is `Accepted` with no frame sent, and an entry whose
    /// ceiling admits no segment is `NotSent { SegmentTooLarge }`. On a
    /// `4044` the publisher checks the frame's events under R3 itself: each
    /// it discards is a `DiscardedOwnEvent` of the outcome, and where it
    /// discards none the entry is recorded non-conforming for that frame,
    /// which no later cycle sends it (`09-security-model.md` §9.7.4.2 R10).
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] for a chain that cannot be framed
    /// (empty, a unit that does not decode, or a sequence other than its
    /// position), before any PUBLISH, and [`IdentityError::PersistFailed`]
    /// where a store record cannot be read or written.
    fn publish(
        &self,
        identifier: &Identifier,
        chain: &[Vec<u8>],
    ) -> impl Future<Output = Result<PublishOutcome, IdentityError>> + Send;

    /// Publishes the identity's signed service record, checked under the
    /// writer's own retained chain when it was signed (`03-identity.md`
    /// §3.10.13 **Who signs it**), at its `scp:svc:` routing id with
    /// `retain` to the publication set `publish` addresses, after retaining
    /// the frame in the instance store for the self-observation cadence.
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] where `record` names another
    /// identifier, and [`IdentityError::PersistFailed`] where the frame
    /// cannot be retained.
    fn publish_service_record(
        &self,
        identifier: &Identifier,
        record: &SignedServiceRecord,
    ) -> impl Future<Output = Result<PublishOutcome, IdentityError>> + Send;

    /// Reads the identity's service record at `SHA-256("scp:svc:" ‖
    /// identifier)` under the settlement rules of `03-identity.md`
    /// §3.10.13, and persists the mark it leaves before the verdict
    /// returns.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the verifier record cannot be
    /// read, rebuilt or written.
    fn read_service_record(
        &self,
        identifier: &Identifier,
    ) -> impl Future<Output = Result<ServiceRecordVerdict, IdentityError>> + Send;

    /// Reads one node's declared write policy from the `node_config` object
    /// that node publishes at `.well-known/scp`
    /// (`18-addressability-and-deployment.md` §18.3.3). `url` names any node
    /// the caller can address. Returns `None` where that node declares no
    /// write policy: it serves no `.well-known/scp`, serves one carrying no
    /// `node_config` member, or serves an object the caller cannot decode.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NodeUnreachable`] when the node answers nothing.
    fn read_policy(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<DeclaredWritePolicy>, IdentityError>> + Send;

    /// The node list this network last accepted under
    /// `09-security-model.md` §9.6.3, or `None` where it holds none.
    fn node_list(&self) -> Option<AcceptedNodeList>;

    /// Fetches every entry of the identity's publication set and compares
    /// what each served against `retained`, the controller's own retained
    /// log as raw units, under `09-security-model.md` §9.7.4.2 R10.
    /// Publishes nothing: the caller publishes what R10's arms name. The
    /// stored retained log is the source of truth: the pass merges
    /// `retained` into it, so a stale `retained` never shortens it, and
    /// persists the log it adopts, with its held-head marker in the mode it
    /// was stored in, as raw units before the observation returns
    /// (`17-persistence-and-storage.md` §17.3).
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] where the stored log and
    /// `retained` hold no valid inception of `identifier`, and [`IdentityError::PersistFailed`]
    /// where a record cannot be read or written.
    fn observe(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> impl Future<Output = Result<SelfObservation, IdentityError>> + Send;
}
