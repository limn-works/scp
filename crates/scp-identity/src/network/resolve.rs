//! `resolve`'s driver: the concurrent page walks over [`NodeListSource`],
//! the verifier record it persists before any verdict returns, the cached
//! key state and its tiers, and the fork reports a caller takes
//! (`03-identity.md` §3.10.4, §3.10.10; `09-security-model.md` §9.7.4.2
//! R9, R11, R14, §9.7.4.3, §9.10.7).
//!
//! The decision logic is the wasm-safe core in `scp_protocol::node::resolve`;
//! this module performs the I/O around it.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, SystemTime};

use futures::future::join_all;
use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::RESOLUTION_SOURCE_DEADLINE_SECS;
use scp_kel::{AdoptedBasis, ResolutionVerdict, ResolvedState, RetentionSet, classify_cached};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    AcceptedNodeList, NodeListSource, PageWalk, ResolutionOutcome, ResolutionQuery,
    ResolutionSources,
};

use super::NodeNetwork;
use super::verifier_store::{self, CACHED_RETURN_BOUND, ContactTier, HeldSet, VerifierRecord};
use crate::kel::IdentityError;

/// One branch head the verifier has not reported before for `identifier`.
///
/// A caller raises it on the instance's event stream (`03-identity.md`
/// §3.10.10, `09-security-model.md` §9.7.4.3), and
/// [`NodeNetwork::take_fork_reports`] yields each once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityForkObserved {
    /// The identifier resolved.
    pub identifier: Identifier,
    /// The head of the verifier's basis when the branch was first seen.
    pub adopted_head: [u8; 32],
    /// The branch head the verifier retains and did not adopt.
    pub branch_head: [u8; 32],
}

/// The last verdict that moved the set the verifier holds for an
/// identifier, and that set, rebuilt from the raw units it persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldResolution {
    /// The last `Confirmed`, `Adopted` or `Contested` verdict.
    pub verdict: ResolutionVerdict,
    /// The retention set, its basis and every retained suffix.
    pub retention: RetentionSet,
}

/// How long a QUERY page may go unanswered before the walk of its source
/// ends as failed (`09-security-model.md` §9.18.17).
const SOURCE_DEADLINE: Duration = Duration::from_secs(RESOLUTION_SOURCE_DEADLINE_SECS);

/// Drives every walk at once through `client`, each page by page until its
/// walk ends, and ends a walk whose page goes unanswered past
/// [`SOURCE_DEADLINE`] (§3.10.4 step 4): the core's `finish` reads a walk
/// left before its end as failed. Returns once every walk has ended.
pub(super) async fn drive<C>(client: &C, walks: Vec<&mut PageWalk<C::Error>>)
where
    C: NodeListSource + Sync,
    C::Error: Send,
{
    join_all(walks.into_iter().map(|walk| async move {
        while let Some(query) = walk.next_query() {
            let url = walk.url().clone();
            if let Ok(page) =
                tokio::time::timeout(SOURCE_DEADLINE, client.query_page(&url, query)).await
            {
                walk.feed(page);
            } else {
                tracing::warn!(
                    url = url.as_str(),
                    "a node left a QUERY page unanswered past the source deadline"
                );
                break;
            }
        }
    }))
    .await;
}

/// The fallback set over the URLs `own` names (`09-security-model.md`
/// §9.7.4.2's definitions): the entries of `list` that `own` does not name,
/// or every entry where that set is empty.
pub(super) fn fallback_excluding(list: &AcceptedNodeList, own: &[NodeUrl]) -> Vec<NodeUrl> {
    let rest: Vec<NodeUrl> = list
        .urls()
        .iter()
        .filter(|url| !own.contains(url))
        .cloned()
        .collect();
    if rest.is_empty() {
        list.urls().to_vec()
    } else {
        rest
    }
}

/// Each URL once, in ascending byte order of its canonical text.
pub(super) fn distinct(urls: impl IntoIterator<Item = NodeUrl>) -> Vec<NodeUrl> {
    let mut by_text: BTreeMap<String, NodeUrl> = BTreeMap::new();
    for url in urls {
        by_text.entry(url.as_str().to_owned()).or_insert(url);
    }
    by_text.into_values().collect()
}

impl<S, C> NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + Send + Sync,
    C::Error: Send,
{
    /// The query of one resolution of `identifier` whose own nodes are
    /// `own`: the held list's URLs, the fallback set over `own`, and the
    /// pointer's bootstrap URLs where `identifier` is an operator of the
    /// node-list context (§3.10.2). A network holding no list queries `own`
    /// alone, and no URL counts toward the floor.
    fn query(&self, identifier: &Identifier, own: Vec<NodeUrl>) -> ResolutionQuery {
        let list = self.adopted_list();
        let (listed, fallback, bootstrap) = list.as_ref().map_or_else(
            || (HashSet::new(), Vec::new(), Vec::new()),
            |list| {
                let operator = list
                    .record()
                    .operator_set()
                    .operators()
                    .contains(identifier);
                (
                    list.urls().iter().cloned().collect(),
                    fallback_excluding(list, &own),
                    if operator {
                        self.pointer.bootstrap.clone()
                    } else {
                        Vec::new()
                    },
                )
            },
        );
        ResolutionQuery {
            identifier: *identifier,
            listed,
            fallback,
            own,
            bootstrap,
            // This network runs no node of its own: a verifier that runs one
            // reads its store through the same port, and every URL it is
            // given is another party's.
            verifier_runs: HashSet::new(),
        }
    }

    /// One resolution of `identifier` over `own` and the fallback set
    /// together (§3.10.4 step 2): every walk driven at once, then, under
    /// the record lock, the settlement against the held set, and the
    /// verifier record written before the outcome returns (R14). Where no
    /// node answered and a cached key state under seven days old exists,
    /// the cached return replaces the settlement's.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read,
    /// rebuilt or written; no outcome returns then.
    pub(super) async fn resolve_over(
        &self,
        identifier: &Identifier,
        own: Vec<NodeUrl>,
    ) -> Result<ResolutionOutcome, IdentityError> {
        let query = self.query(identifier, own);
        let mut walks = query.walks::<C::Error>();
        drive(&self.client, walks.sources_mut().collect()).await;
        let now = SystemTime::now();
        let _one = self.records.lock().await;
        let mut record = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        let held = record
            .held
            .as_ref()
            .map(|held| held.restore(identifier))
            .transpose()?;
        let settled = query
            .settle(walks, held.as_ref(), record.provenance, now)
            .map_err(|error| {
                // Only a held set of another identifier, or a ranking fault
                // valid chains never reach, refuses: a damaged store.
                tracing::error!(%error, "the held set does not settle this resolution");
                IdentityError::PersistFailed
            })?;
        if settled.outcome.sources.nodes_reached.is_empty()
            && let Some(cached) = cached_return(&record, held.as_ref(), now)
        {
            tracing::warn!(
                identifier = %hex::encode(identifier.as_bytes()),
                "no node answered; returning the cached key state, which is stale"
            );
            return Ok(cached);
        }
        let outcome = settled.outcome;
        if let Some(set) = settled.retention {
            let verdict = match &outcome.verdict {
                ResolutionVerdict::Confirmed
                | ResolutionVerdict::Adopted { .. }
                | ResolutionVerdict::Contested { .. } => outcome.verdict.clone(),
                ResolutionVerdict::Inconclusive { .. }
                | ResolutionVerdict::Invalid
                | ResolutionVerdict::Discarded { .. } => record
                    .held
                    .as_ref()
                    .map(|held| held.verdict.clone())
                    .ok_or_else(|| {
                        tracing::error!("a verdict that changes nothing returned a set none held");
                        IdentityError::PersistFailed
                    })?,
            };
            record.reconcile_reports(&outcome.unadopted_heads, set.basis().chain().head_digest());
            record.held = Some(HeldSet {
                adopted: AdoptedBasis::of(set.basis()),
                retention: set.persisted(),
                verdict,
            });
            record.provenance = Some(outcome.sources.head_provenance);
        }
        if outcome.key_state.is_some() {
            record.resolved_at = Some(now);
        }
        verifier_store::store(&self.storage, identifier, &record).await?;
        Ok(outcome)
    }

    /// The cached key state of `identifier`, read without a query, where its
    /// age at `now` is below the bound of the tier the caller set
    /// (`09-security-model.md` §9.10.7 item 3): 24 hours for an active
    /// contact, the default, and 7 days for an inactive one. `None` where no
    /// resolution cached one, where the last verdict was `Contested`, at an
    /// age at or past the bound, and where `now` precedes the resolution
    /// instant. The state keeps the instant of the resolution that cached
    /// it, so its `is_fresh` counts from that instant.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// rebuilt.
    pub async fn cached(
        &self,
        identifier: &Identifier,
        now: SystemTime,
    ) -> Result<Option<ResolvedState>, IdentityError> {
        let Some(record) = verifier_store::load(&self.storage, identifier).await? else {
            return Ok(None);
        };
        let held = record
            .held
            .as_ref()
            .map(|held| held.restore(identifier))
            .transpose()?;
        Ok(cached_state(
            &record,
            held.as_ref(),
            now,
            record.tier.bound(),
        ))
    }

    /// Sets the tier that bounds `identifier`'s cached key state and held
    /// service-record copy (`09-security-model.md` §9.10.7 item 3).
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// written.
    pub async fn set_contact_tier(
        &self,
        identifier: &Identifier,
        tier: ContactTier,
    ) -> Result<(), IdentityError> {
        let _one = self.records.lock().await;
        let mut record = verifier_store::load(&self.storage, identifier)
            .await?
            .unwrap_or_default();
        record.tier = tier;
        verifier_store::store(&self.storage, identifier, &record).await
    }

    /// Every fork report for `identifier` no caller has taken, each marked
    /// taken in the same store write, so each branch head is yielded once
    /// across restarts (`09-security-model.md` §9.7.4.3). A head R9 evicted
    /// and a node served again is a new report.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// written; no report is marked taken then.
    pub async fn take_fork_reports(
        &self,
        identifier: &Identifier,
    ) -> Result<Vec<IdentityForkObserved>, IdentityError> {
        let _one = self.records.lock().await;
        let Some(mut record) = verifier_store::load(&self.storage, identifier).await? else {
            return Ok(Vec::new());
        };
        let taken: Vec<IdentityForkObserved> = record
            .reports
            .iter_mut()
            .filter(|report| !report.taken)
            .map(|report| {
                report.taken = true;
                IdentityForkObserved {
                    identifier: *identifier,
                    adopted_head: report.adopted_head,
                    branch_head: report.branch_head,
                }
            })
            .collect();
        if !taken.is_empty() {
            verifier_store::store(&self.storage, identifier, &record).await?;
        }
        Ok(taken)
    }

    /// The last verdict that moved the set this verifier holds for
    /// `identifier`, with that set rebuilt from its persisted units, or
    /// `None` where it holds none.
    ///
    /// # Errors
    ///
    /// [`IdentityError::PersistFailed`] where the record cannot be read or
    /// rebuilt.
    pub async fn held_resolution(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<HeldResolution>, IdentityError> {
        let Some(record) = verifier_store::load(&self.storage, identifier).await? else {
            return Ok(None);
        };
        record
            .held
            .map(|held| {
                Ok(HeldResolution {
                    retention: held.restore(identifier)?,
                    verdict: held.verdict,
                })
            })
            .transpose()
    }
}

/// The cached key state at `now` where its age is below `bound` and the
/// last verdict adopted it. A `now` before the resolution instant is no
/// age, and returns nothing.
fn cached_state(
    record: &VerifierRecord,
    held: Option<&RetentionSet>,
    now: SystemTime,
    bound: Duration,
) -> Option<ResolvedState> {
    let held_set = record.held.as_ref()?;
    if held_set.contested() {
        return None;
    }
    let resolved_at = record.resolved_at?;
    let age = now.duration_since(resolved_at).ok()?;
    if age >= bound {
        return None;
    }
    classify_cached(held?, resolved_at)?.key_state
}

/// §3.10.4's return where every node fails: `Confirmed` with the cached key
/// state, under seven days old whatever the tier, no node reached, the head
/// provenance the earlier resolution recorded, and the branch heads the set
/// retains. `None` where no such cache exists.
pub(super) fn cached_return(
    record: &VerifierRecord,
    held: Option<&RetentionSet>,
    now: SystemTime,
) -> Option<ResolutionOutcome> {
    let state = cached_state(record, held, now, CACHED_RETURN_BOUND)?;
    let basis = state.head_digest();
    let mut unadopted_heads: Vec<[u8; 32]> = held?
        .suffixes()
        .iter()
        .map(scp_kel::RetainedSuffix::head)
        .filter(|head| *head != basis)
        .collect();
    unadopted_heads.sort_unstable();
    unadopted_heads.dedup();
    Some(ResolutionOutcome {
        verdict: ResolutionVerdict::Confirmed,
        key_state: Some(state),
        sources: ResolutionSources {
            nodes_reached: Vec::new(),
            exhausted: Vec::new(),
            unexhausted: Vec::new(),
            head_provenance: record
                .provenance
                .unwrap_or(scp_protocol::node::HeadProvenance::SingleNode),
        },
        residue: 0,
        unadopted_heads,
    })
}
