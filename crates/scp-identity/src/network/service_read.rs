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
use scp_kel::{AdoptedBasis, ResolutionVerdict, ResolvedState, classify_cached};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    KeyStateBasis, NodeListSource, ResolutionOutcome, ServiceRecordMark, ServiceRecordRead,
    ServiceRecordVerdict,
};

use super::NodeNetwork;
use super::resolve::{Resolution, cached_state, distinct, drive, fallback_excluding};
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
            return Ok(self.resolve_over(identifier, own).await?.outcome);
        }
        if let Some(verdict) = self.read_contested(identifier).await? {
            return Ok(self
                .resolve_over(identifier, adopted_nodes(&verdict))
                .await?
                .outcome);
        }
        let first = self.resolve_over(identifier, Vec::new()).await?;
        let own = adopted_nodes(&self.settle_record(identifier, &first).await?);
        if own.is_empty() {
            return Ok(first.outcome);
        }
        Ok(self.resolve_over(identifier, own).await?.outcome)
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
        if let Some(verdict) = self.read_contested(identifier).await? {
            return Ok(verdict);
        }
        let first = self.resolve_over(identifier, Vec::new()).await?;
        self.settle_record(identifier, &first).await
    }

    /// The record read under `first`'s key state (§3.10.13, "How a backend
    /// runs a read"). A `Confirmed` or `Adopted` resolution carries it.
    /// Under `Contested`, the read settles as under a held contest, and a
    /// contest another resolution ended meanwhile falls through to the
    /// held-basis read. A `Discarded` or `Inconclusive` resolution settles
    /// under the key state the held accepted, uncontested basis replays to,
    /// which those verdicts keep (`09-security-model.md` §9.7.4.2 R11,
    /// R14), only where no source served a chain R6 ranks above that basis
    /// or level with it and the basis is within its tier's caching bound
    /// ([`Self::held_basis_state`]). An `Invalid` resolution reads no
    /// record. Where no key state results, the read returns `Inconclusive`
    /// with `exhausted` 0 and `reached` the listed URLs the resolution
    /// reached, and sends no query. With a key state it reads the record's
    /// address on the publication set, the held record's `SCPNode` URLs and
    /// the fallback set over them, settles against the held mark, and
    /// writes the mark it returns before the verdict returns.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read,
    /// rebuilt or written, or a `Confirmed` or `Adopted` resolution carries
    /// no key state, which the classifier never returns.
    pub(super) async fn settle_record(
        &self,
        identifier: &Identifier,
        first: &Resolution,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
        let outcome = &first.outcome;
        let held_state;
        let state = match &outcome.verdict {
            ResolutionVerdict::Confirmed | ResolutionVerdict::Adopted { .. } => {
                Some(outcome.key_state.as_ref().ok_or_else(|| {
                    tracing::error!("a resolution that accepts a head carries no key state");
                    IdentityError::PersistFailed
                })?)
            }
            ResolutionVerdict::Contested { .. } => {
                if let Some(verdict) = self.read_contested(identifier).await? {
                    return Ok(verdict);
                }
                held_state = self
                    .held_basis_state(identifier, first.served_above_basis)
                    .await?;
                held_state.as_ref()
            }
            ResolutionVerdict::Discarded { .. } | ResolutionVerdict::Inconclusive { .. } => {
                held_state = self
                    .held_basis_state(identifier, first.served_above_basis)
                    .await?;
                held_state.as_ref()
            }
            ResolutionVerdict::Invalid => None,
        };
        let Some(state) = state else {
            return Ok(self.unverifiable(outcome));
        };
        self.read_under(identifier, state, outcome).await
    }

    /// The key state the held accepted, uncontested basis replays to, at the
    /// instant of the resolution that cached it, where the read may settle
    /// under it (§3.10.13): no source served a chain R6 ranks above the
    /// basis or level with it (`served_above_basis` false), because such a
    /// chain may be the suppressed newest head of `09-security-model.md`
    /// §9.7.4.2 R12, and the instant is within the caching bound of the
    /// identifier's contact tier, the bound [`Self::cached`] applies.
    /// `None` otherwise, and where the verifier holds no such basis.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// rebuilt, or holds an accepted basis and no resolution instant, which
    /// only a damaged record does.
    async fn held_basis_state(
        &self,
        identifier: &Identifier,
        served_above_basis: bool,
    ) -> Result<Option<ResolvedState>, IdentityError> {
        if served_above_basis {
            tracing::warn!(
                "a source served a chain above the held basis; the read does not settle under it"
            );
            return Ok(None);
        }
        let Some(record) = verifier_store::load(&self.storage, identifier).await? else {
            return Ok(None);
        };
        let Some(held) = record.held.as_ref().filter(|held| !held.contested()) else {
            return Ok(None);
        };
        let set = held.restore(identifier)?;
        if record.resolved_at.is_none() && classify_cached(&set, SystemTime::UNIX_EPOCH).is_some() {
            tracing::error!("a verifier record holds an accepted basis and no instant");
            return Err(IdentityError::PersistFailed);
        }
        Ok(cached_state(
            &record,
            Some(&set),
            SystemTime::now(),
            record.tier.bound(),
        ))
    }

    /// The read's verdict where no key state verifies a record, or the
    /// basis it would verify under changed during the walk: `exhausted` 0
    /// and `reached` the listed URLs `outcome` reached.
    fn unverifiable(&self, outcome: &ResolutionOutcome) -> ServiceRecordVerdict {
        let listed = self.listed();
        let reached = outcome
            .sources
            .nodes_reached
            .iter()
            .filter(|url| listed.contains(*url))
            .count();
        ServiceRecordVerdict::Inconclusive {
            exhausted: 0,
            reached: u32::try_from(reached).unwrap_or(u32::MAX),
        }
    }

    /// The record read under `state`, its mark written before the verdict
    /// returns. The read settles under the record lock, against the record
    /// loaded under it, and only where that record still holds `state`'s
    /// head as its accepted, uncontested basis (§3.10.13): where another
    /// call stored a resolution during the walk, the read settles nothing,
    /// moves no mark and returns [`Self::unverifiable`] over `outcome`, the
    /// resolution `state` came from, because a record accepted under a
    /// replaced basis can be signed by a key the replacing head retired.
    async fn read_under(
        &self,
        identifier: &Identifier,
        state: &ResolvedState,
        outcome: &ResolutionOutcome,
    ) -> Result<ServiceRecordVerdict, IdentityError> {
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
        let _one = self.records.lock(identifier).await;
        let mut current = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        let basis = AdoptedBasis::Accepted {
            head: state.head_digest(),
        };
        if !current
            .held
            .as_ref()
            .is_some_and(|held| !held.contested() && held.adopted == basis)
        {
            tracing::warn!(
                "the held basis changed while the service record was read; the read settles nothing"
            );
            return Ok(self.unverifiable(outcome));
        }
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
    /// `None` where the held verdict is not `Contested`, decided under the
    /// record lock the held set is read under, so a contest another
    /// resolution ended meanwhile falls through to the caller's resolved
    /// path.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// rebuilt, or a `Contested` verdict is held over a set that records no
    /// contest.
    pub(super) async fn read_contested(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<ServiceRecordVerdict>, IdentityError> {
        let _one = self.records.lock(identifier).await;
        let Some(record) = verifier_store::load(&self.storage, identifier).await? else {
            return Ok(None);
        };
        let Some(held) = record.held.as_ref().filter(|held| held.contested()) else {
            return Ok(None);
        };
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
        Ok(Some(verdict))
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
