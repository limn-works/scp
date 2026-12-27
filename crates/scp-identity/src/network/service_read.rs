//! `read_service_record`'s driver, and the identity's own nodes `resolve`
//! and `observe` read from the held record (`03-identity.md` §3.10.4 step
//! 2, §3.10.13; `09-security-model.md` §9.10.7).
//!
//! The settlement is the wasm-safe core in
//! `scp_protocol::node::service_read`; this module performs the I/O around
//! it and keeps the mark in the verifier record.

use std::collections::HashSet;
use std::time::SystemTime;

use scp_did::{Identifier, NodeUrl};
use scp_kel::ResolutionVerdict;
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    KeyStateBasis, NodeListSource, ResolutionOutcome, ServiceRecordMark, ServiceRecordRead,
    ServiceRecordVerdict,
};

use super::NodeNetwork;
use super::resolve::{distinct, drive, fallback_excluding};
use super::verifier_store::{self, HeldMark, HeldSet};
use crate::kel::IdentityError;

impl<S, C> NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + Send + Sync,
    C::Error: Send,
{
    /// The held record's `SCPNode` URLs where `resolve` and `observe` may
    /// route on them without a read (§3.10.4 step 2): the copy is within
    /// the caching bound of the identifier's tier, and no `Contested`
    /// verdict is held, under which the read re-tests the held record
    /// instead (§3.10.13, the contested paragraph). `None` where a read is
    /// due.
    async fn fresh_own_nodes(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<Vec<NodeUrl>>, IdentityError> {
        let record = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        if record.held.as_ref().is_some_and(HeldSet::contested) {
            return Ok(None);
        }
        Ok(record.mark.as_ref().and_then(|held| {
            SystemTime::now()
                .duration_since(held.mark.accepted_at())
                .is_ok_and(|age| age < record.tier.bound())
                .then(|| held.nodes.clone())
        }))
    }

    /// The identity's own nodes for one observation: the held record's
    /// `SCPNode` URLs within its bound, else those of the record a read
    /// adopts, else none.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read,
    /// rebuilt or written.
    pub(super) async fn own_nodes(
        &self,
        identifier: &Identifier,
    ) -> Result<Vec<NodeUrl>, IdentityError> {
        if let Some(nodes) = self.fresh_own_nodes(identifier).await? {
            return Ok(nodes);
        }
        Ok(adopted_nodes(&self.read_record(identifier).await?))
    }

    /// `resolve` (§3.10.4 step 2). Where the held record is within its
    /// bound, one resolution over its `SCPNode` URLs and the fallback set
    /// together. Otherwise the read's resolution over the fallback set
    /// alone, then the record read under its state: where the read adopts a
    /// record, one resolution over that record's nodes and the fallback set
    /// together, and where it adopts none, the first resolution is the
    /// outcome, because step 2 then queries the fallback set alone.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where a record cannot be read,
    /// rebuilt or written.
    pub(super) async fn resolve_identity(
        &self,
        identifier: &Identifier,
    ) -> Result<ResolutionOutcome, IdentityError> {
        if let Some(own) = self.fresh_own_nodes(identifier).await? {
            return self.resolve_over(identifier, own).await;
        }
        let contested = verifier_store::load(&self.storage, identifier)
            .await?
            .and_then(|record| record.held)
            .is_some_and(|held| held.contested());
        if contested {
            let own = adopted_nodes(&self.read_contested(identifier).await?);
            return self.resolve_over(identifier, own).await;
        }
        let first = self.resolve_over(identifier, Vec::new()).await?;
        let own = adopted_nodes(&self.settle_record(identifier, &first).await?);
        if own.is_empty() {
            return Ok(first);
        }
        self.resolve_over(identifier, own).await
    }

    /// One service-record read of `identifier` (§3.10.13).
    ///
    /// Under a held `Contested` verdict it settles against the held set's
    /// shared prefix and sends no query. Otherwise it first resolves the
    /// key-event log over the fallback set alone, because the record
    /// verifies only under a key state; that resolution persists as every
    /// resolution does, and [`Self::settle_record`] reads the record under
    /// it.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read,
    /// rebuilt or written.
    pub(super) async fn read_record(
        &self,
        identifier: &Identifier,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
        let contested = verifier_store::load(&self.storage, identifier)
            .await?
            .and_then(|record| record.held)
            .is_some_and(|held| held.contested());
        if contested {
            return self.read_contested(identifier).await;
        }
        let outcome = self.resolve_over(identifier, Vec::new()).await?;
        self.settle_record(identifier, &outcome).await
    }

    /// The record read under `outcome`'s key state. Where `outcome` is
    /// `Contested`, the read settles as under a held contest. Where it
    /// carries no key state otherwise, the read reads no record and returns
    /// `Inconclusive` with `exhausted` 0 and `reached` the listed URLs the
    /// resolution reached. Otherwise it reads the record's address on the
    /// publication set, the held record's `SCPNode` URLs and the fallback
    /// set over them, settles under the resolved state against the held
    /// mark, and writes the mark it returns before the verdict returns.
    async fn settle_record(
        &self,
        identifier: &Identifier,
        outcome: &ResolutionOutcome,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
        let Some(state) = &outcome.key_state else {
            if matches!(outcome.verdict, ResolutionVerdict::Contested { .. }) {
                return self.read_contested(identifier).await;
            }
            let listed = self.listed();
            let reached = outcome
                .sources
                .nodes_reached
                .iter()
                .filter(|url| listed.contains(*url))
                .count();
            return Ok(ServiceRecordVerdict::Inconclusive {
                exhausted: 0,
                reached: u32::try_from(reached).unwrap_or(u32::MAX),
            });
        };
        let record = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        let held_nodes = record
            .mark
            .as_ref()
            .map(|held| held.nodes.clone())
            .unwrap_or_default();
        let fallback = self
            .adopted_list()
            .map(|list| fallback_excluding(&list, &held_nodes))
            .unwrap_or_default();
        let read = ServiceRecordRead {
            identifier: *identifier,
            listed: self.listed(),
            sources: distinct(held_nodes.into_iter().chain(fallback)),
            verifier_runs: HashSet::new(),
        };
        let mut walks = read.walks::<C::Error>();
        drive(&self.client, walks.sources_mut().collect()).await;
        let _one = self.records.lock().await;
        let mut current = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        let held_mark = current.mark.as_ref().map(|held| &held.mark);
        let (verdict, mark) = read.settle(
            walks,
            KeyStateBasis::Resolved(state),
            held_mark,
            SystemTime::now(),
        );
        current.mark = next_mark(current.mark.take(), mark, &verdict);
        verifier_store::store(&self.storage, identifier, &current).await?;
        Ok(verdict)
    }

    /// The contested arm (§3.10.13): the held record where it qualifies
    /// under the held set's shared prefix, no query, and the mark kept.
    async fn read_contested(
        &self,
        identifier: &Identifier,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
        let _one = self.records.lock().await;
        let record = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        let held = record.held.as_ref().ok_or_else(|| {
            tracing::error!("a contested read found no held set");
            IdentityError::PersistFailed
        })?;
        let basis = held.restore(identifier)?.contested_basis().ok_or_else(|| {
            tracing::error!("a contested verdict is held over a set that records no contest");
            IdentityError::PersistFailed
        })?;
        let read = ServiceRecordRead {
            identifier: *identifier,
            listed: self.listed(),
            sources: Vec::new(),
            verifier_runs: HashSet::new(),
        };
        let walks = read.walks::<C::Error>();
        let (verdict, _kept) = read.settle(
            walks,
            KeyStateBasis::Contested(&basis),
            record.mark.as_ref().map(|held| &held.mark),
            SystemTime::now(),
        );
        Ok(verdict)
    }

    /// The URLs of the held list, empty where none is held.
    fn listed(&self) -> HashSet<NodeUrl> {
        self.adopted_list()
            .map(|list| list.urls().iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// The `SCPNode` URLs of the record `verdict` adopts, none where it adopts
/// none.
fn adopted_nodes(verdict: &ServiceRecordVerdict) -> Vec<NodeUrl> {
    match verdict {
        ServiceRecordVerdict::Adopted { record } => record.node_urls(),
        ServiceRecordVerdict::Rejected { .. }
        | ServiceRecordVerdict::Absent
        | ServiceRecordVerdict::Inconclusive { .. } => Vec::new(),
    }
}

/// The held mark after a read: the mark the core returned, with the
/// `SCPNode` URLs of the record an `Adopted` verdict carries, or the URLs
/// held before where the core kept the held mark.
fn next_mark(
    before: Option<HeldMark>,
    mark: Option<ServiceRecordMark>,
    verdict: &ServiceRecordVerdict,
) -> Option<HeldMark> {
    let mark = mark?;
    let nodes = match verdict {
        ServiceRecordVerdict::Adopted { record } => record.node_urls(),
        ServiceRecordVerdict::Rejected { .. }
        | ServiceRecordVerdict::Absent
        | ServiceRecordVerdict::Inconclusive { .. } => {
            before.map(|held| held.nodes).unwrap_or_default()
        }
    };
    Some(HeldMark { mark, nodes })
}
