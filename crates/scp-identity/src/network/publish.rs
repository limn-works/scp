//! `publish`, `publish_service_record` and `observe_self` on `NodeNetwork`,
//! and the retry driver around a publish cycle (`03-identity.md` §3.10.5,
//! §3.10.6, §3.10.10, §3.10.13; `09-security-model.md` §9.7.4.2 R10).
//!
//! The decisions are the wasm-safe core in `scp_protocol::node::publish`:
//! which events an entry lacks, the frames that fit its ceiling, and the
//! retry schedule. This module performs the I/O around them: it reads each
//! entry through the network's [`NodeListSource`] port, sends each frame
//! through its [`NodePublisher`] port, and keeps three records in the
//! instance store: the frames each entry was recorded non-conforming for,
//! the own events the publisher's check discarded, and the controller's own
//! signed service record, which the self-observation cadence re-publishes.
//!
//! **Memory.** The publisher keeps no blob an entry serves past the page it
//! reads (§3.10.5): each page folds into the chain's own event digests, or,
//! for the record, into whether the record's frame is served. One entry's
//! run holds one page, which the transport's message bound limits, plus at
//! most 32 bytes per event of the chain; a cycle holds that once per entry
//! of the publication set, so a node that serves up to R9's fetch bound
//! costs the publisher no more than an honest one.

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use scp_did::{Identifier, NodeUrl};
use scp_kel::{
    CheckStep, EntryVerdict, InceptionDefect, MaybeSend, RoutingKind, SourceExhaustion, routing_id,
    validate_entry,
};
use scp_platform::EncryptedStorage;
use scp_protocol::identity::attestation::IdentityLinkAttestation;
use scp_protocol::node::{
    ChainShapeError, DEFAULT_RATE_LIMIT_PUBLISH, EntryFacts, EntryPlan, EntryResult,
    IDENTITY_LINK_ATTESTATION_TYPE, IdentityLinkError, IdentityLinkVerdict, KEY_EVENT_ILLEGAL,
    MAX_REFUSALS_PER_ENTRY, MAX_REFUSALS_PER_IDENTITY, NON_CONFORMING_RETENTION_SECS,
    NodeListSource, NodePublisher, NotSentReason, PUBLISH_DEGRADED_AFTER,
    PUBLISH_ENTRY_DEADLINE_SECS, PageWalk, PlannedFrame, PublishAnswer, RATE_LIMITED, RetryTimer,
    ServiceEntry, ServiceRecordVerdict, SignedServiceRecord, SourceWalk, chain_digests,
    frame_ceiling, own_digests_in, plan_entry, publish_retry_delay,
};
use sha2::{Digest, Sha256};

use super::observe::{DiscardedOwnEvent, OwnDiscardClass, SelfObservation, discarded_own};
use super::policy::{DeclaredWritePolicy, WellKnownSource};
use super::resolve::{SOURCE_DEADLINE, WALK_DEADLINE, distinct, fallback_excluding};
use super::{ChainRelation, EntryReach, NodeNetwork};
use crate::backend::IdentityBackend;
use crate::kel::IdentityError;

/// One publication-set entry's answer to one publish cycle (§3.10.10).
///
/// `entry` holds the node URL's canonical text. One entry answers once per
/// frame, and `result` carries the answer to the first frame the entry did
/// not store, or `Accepted` where it stored every frame or already held
/// the write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryOutcome {
    /// The entry's canonical URL text.
    pub entry: String,
    /// What it answered.
    pub result: EntryResult,
    /// True where the entry's QUERY walk ended at a failed page, so the
    /// publisher read its held set as partial, or as empty where the first
    /// page failed, and still sent it the frames (§3.10.5).
    pub read_failed: bool,
}

/// What one publish cycle over the publication set did (§3.10.5, §3.10.6).
/// Every entry of the publication set appears in `per_entry` exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    /// One answer per entry, in ascending URL order.
    pub per_entry: Vec<EntryOutcome>,
    /// True where at least one fallback-set entry accepted the write. A
    /// cycle where this is false is degraded and gates nothing.
    pub fallback_reached: bool,
    /// One `DiscardedOwnEvent` for each own event the publisher's check of
    /// R3 discarded, after an entry answered `4044` in this cycle or in an
    /// earlier one whose recorded discard stopped this cycle's frames.
    pub discarded_own: Vec<DiscardedOwnEvent>,
}

impl PublishOutcome {
    /// Whether an entry of the publication set accepted the write: with the
    /// controller's durable retention, confirmed publication (R10).
    #[must_use]
    pub fn accepted_by_any(&self) -> bool {
        self.per_entry
            .iter()
            .any(|entry| entry.result == EntryResult::Accepted)
    }
}

/// The warning the retry driver raises once a publish has failed
/// [`PUBLISH_DEGRADED_AFTER`] cycles in a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishDegraded {
    /// The consecutive cycles no entry accepted.
    pub consecutive_failures: u32,
    /// The last of them.
    pub last: PublishOutcome,
}

/// One `ScpIdentityLinkAttestation` entry of a service record read from
/// the nodes, and the verdict on the attestation it names (§3.5.3 "A
/// reader binds each entry to the record").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityLinkRead {
    /// The entry the record carries.
    pub entry: ServiceEntry,
    /// The attestation bound to the record and whether that binding is
    /// verified or, for a Class 2 method, unverified, or why it is refused.
    pub verdict: Result<(IdentityLinkAttestation, IdentityLinkVerdict), IdentityLinkError>,
}

/// The deadlines one publish cycle runs under (§3.10.5).
///
/// `request` bounds
/// one QUERY page, the `read_policy` read and one PUBLISH, and `entry`
/// bounds one entry's whole run, after which the entry is `Unreachable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishDeadlines {
    /// One request's deadline.
    pub request: Duration,
    /// One entry's whole run.
    pub entry: Duration,
}

impl Default for PublishDeadlines {
    fn default() -> Self {
        Self {
            request: SOURCE_DEADLINE,
            entry: Duration::from_secs(PUBLISH_ENTRY_DEADLINE_SECS),
        }
    }
}

/// Runs publish cycles of `chain` through `backend` until an entry of the
/// publication set accepts one, or until a cycle reports a discarded own
/// event, which no later cycle publishes (§3.10.5).
///
/// It waits [`publish_retry_delay`] through
/// `timer` after each failed cycle: 30 s, 1 min, 2 min, 4 min, 8 min and
/// 16 min, then 30 min. Each cycle is one `publish` call, which reads the
/// fallback set from the node list the network last accepted, so a retry
/// reaches a list adopted since the first try. After the sixth consecutive
/// failed cycle it calls `degraded` once, the warning the application
/// layer receives, and keeps retrying.
///
/// # Errors
///
/// The error of a cycle that failed before it reached any node: a chain
/// that cannot be framed, or a store that cannot be read or written.
pub async fn publish_until_accepted<B, T>(
    backend: &B,
    identifier: &Identifier,
    chain: &[Vec<u8>],
    timer: &T,
    mut degraded: impl FnMut(&PublishDegraded) + Send,
) -> Result<PublishOutcome, IdentityError>
where
    B: IdentityBackend,
    T: RetryTimer + Sync,
{
    let mut failures: u32 = 0;
    loop {
        let outcome = backend.publish(identifier, chain).await?;
        if outcome.accepted_by_any() || !outcome.discarded_own.is_empty() {
            return Ok(outcome);
        }
        failures = failures.saturating_add(1);
        if failures == PUBLISH_DEGRADED_AFTER {
            tracing::warn!(
                failures,
                "no entry of the publication set accepted the write; publication is degraded"
            );
            degraded(&PublishDegraded {
                consecutive_failures: failures,
                last: outcome,
            });
        }
        timer.wait(publish_retry_delay(failures)).await;
    }
}

/// The native [`RetryTimer`]: a tokio sleep.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioRetryTimer;

impl RetryTimer for TokioRetryTimer {
    fn wait(&self, delay: Duration) -> impl std::future::Future<Output = ()> + MaybeSend {
        tokio::time::sleep(delay)
    }
}

/// The store key of the frames `identifier`'s publisher recorded entries
/// non-conforming for: `identity/{hex identifier}/non_conforming`.
fn non_conforming_key(identifier: &Identifier) -> String {
    format!(
        "identity/{}/non_conforming",
        hex::encode(identifier.as_bytes())
    )
}

/// The store key of the own events the publisher's check discarded:
/// `identity/{hex identifier}/discarded_own`.
fn discarded_key(identifier: &Identifier) -> String {
    format!(
        "identity/{}/discarded_own",
        hex::encode(identifier.as_bytes())
    )
}

/// The store key of the controller's own signed service record:
/// `identity/{hex identifier}/own_service_record`.
fn own_record_key(identifier: &Identifier) -> String {
    format!(
        "identity/{}/own_service_record",
        hex::encode(identifier.as_bytes())
    )
}

/// The format version of the publisher's store records.
const RECORD_VERSION: u8 = 1;

/// The most discarded own events the record keeps; past it the oldest
/// drops.
const MAX_DISCARDED: usize = 4_096;

/// `0x01 ‖ BE32 n ‖ n × N-byte row`, oldest first.
fn encode_rows<const N: usize>(rows: &[[u8; N]]) -> Vec<u8> {
    let mut out = vec![RECORD_VERSION];
    out.extend_from_slice(&u32::try_from(rows.len()).unwrap_or(u32::MAX).to_be_bytes());
    for row in rows {
        out.extend_from_slice(row);
    }
    out
}

/// The rows a stored value holds, refusing an unknown version, a count that
/// disagrees with the length, and a count past `cap`.
fn decode_rows<const N: usize>(bytes: &[u8], cap: usize) -> Option<Vec<[u8; N]>> {
    let (version, rest) = bytes.split_first()?;
    if *version != RECORD_VERSION || rest.len() < 4 {
        return None;
    }
    let (n, rows) = rest.split_at(4);
    let n = usize::try_from(u32::from_be_bytes(n.try_into().ok()?)).ok()?;
    if n > cap || rows.len() != n.checked_mul(N)? {
        return None;
    }
    Some(rows.as_chunks::<N>().0.to_vec())
}

/// One recorded `4044` refusal: SHA-256 of the entry's URL, the frame's
/// refusal key, and when it was recorded, in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refusal {
    entry: [u8; 32],
    key: [u8; 32],
    at: u64,
}

/// The bytes of one stored [`Refusal`].
const REFUSAL_ROW: usize = 72;

impl Refusal {
    fn row(&self) -> [u8; REFUSAL_ROW] {
        let mut row = [0; REFUSAL_ROW];
        row[..32].copy_from_slice(&self.entry);
        row[32..64].copy_from_slice(&self.key);
        row[64..].copy_from_slice(&self.at.to_be_bytes());
        row
    }

    const fn from_row(row: &[u8; REFUSAL_ROW]) -> Self {
        let (entry, rest) = row.split_at(32);
        let (key, at) = rest.split_at(32);
        let mut refusal = Self {
            entry: [0; 32],
            key: [0; 32],
            at: 0,
        };
        refusal.entry.copy_from_slice(entry);
        refusal.key.copy_from_slice(key);
        let mut secs = [0; 8];
        secs.copy_from_slice(at);
        refusal.at = u64::from_be_bytes(secs);
        refusal
    }

    /// Whether the refusal still holds at `now_secs` (§3.10.5: seven days).
    const fn live(&self, now_secs: u64) -> bool {
        now_secs.saturating_sub(self.at) < NON_CONFORMING_RETENTION_SECS
    }
}

/// SHA-256 of `url`'s canonical text, the entry a [`Refusal`] names.
fn entry_hash(url: &NodeUrl) -> [u8; 32] {
    Sha256::digest(url.as_str().as_bytes()).into()
}

/// `held` with each of `fresh` added, at most [`MAX_REFUSALS_PER_ENTRY`]
/// kept per entry and [`MAX_REFUSALS_PER_IDENTITY`] in all, the oldest of
/// an entry dropped first, and every refusal no longer live at `now_secs`
/// dropped (§3.10.5).
fn merge_refusals(mut held: Vec<Refusal>, fresh: &[Refusal], now_secs: u64) -> Vec<Refusal> {
    held.retain(|refusal| refusal.live(now_secs));
    for refusal in fresh {
        if held.iter().any(|kept| kept.key == refusal.key) {
            continue;
        }
        held.push(*refusal);
        let of_entry = held
            .iter()
            .filter(|kept| kept.entry == refusal.entry)
            .count();
        if of_entry > MAX_REFUSALS_PER_ENTRY
            && let Some(oldest) = held.iter().position(|kept| kept.entry == refusal.entry)
        {
            held.remove(oldest);
        }
    }
    let excess = held.len().saturating_sub(MAX_REFUSALS_PER_IDENTITY);
    held.drain(..excess);
    held
}

/// `now` in Unix seconds, zero before the epoch.
fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Why a chain cannot be framed, as the check step it fails.
fn shape_fault(error: ChainShapeError) -> IdentityError {
    tracing::error!(%error, "the chain handed to publish cannot be framed");
    IdentityError::IllegalKeyEvent {
        stage: match error {
            ChainShapeError::Empty | ChainShapeError::Unreadable(_) => CheckStep::Unit,
            ChainShapeError::SequenceMismatch { .. } => CheckStep::Header,
        },
    }
}

fn persist_fault(what: &'static str) -> impl FnOnce(scp_platform::PlatformError) -> IdentityError {
    move |error| {
        tracing::error!(%error, what, "a publisher store record could not be read or written");
        IdentityError::PersistFailed
    }
}

/// What one entry's run of a cycle produced.
struct EntryRun {
    entry: String,
    result: EntryResult,
    /// Whether the run sent the entry any frame or would have and could
    /// not; false where the entry already held the write.
    published: bool,
    /// The refusal the entry is now recorded non-conforming for.
    non_conforming: Option<Refusal>,
    discarded: Vec<DiscardedOwnEvent>,
    /// Whether the entry's walk ended at a failed page.
    read_failed: bool,
}

impl EntryRun {
    fn new(url: &NodeUrl, result: EntryResult) -> Self {
        Self {
            entry: url.as_str().to_owned(),
            result,
            published: true,
            non_conforming: None,
            discarded: Vec::new(),
            read_failed: false,
        }
    }

    /// This run, marked as read through a walk that ended at a failed page
    /// where `walk` did.
    fn read_through<E>(mut self, walk: &SourceWalk<E>) -> Self {
        self.read_failed = walk.exhaustion == SourceExhaustion::Failed;
        self
    }

    fn unreachable(url: &NodeUrl) -> Self {
        Self::new(url, EntryResult::Unreachable)
    }
}

/// The own events R3's check order discards among `chain[first .. end]`,
/// checked against the chain before them (R10: "runs R3's check order over
/// its own retained log for the frame's events and never takes the node's
/// word").
fn own_check(
    identifier: &Identifier,
    chain: &[&[u8]],
    first: usize,
    end: usize,
) -> Vec<DiscardedOwnEvent> {
    let prefix = &chain[..end.min(chain.len())];
    // Stub — see PQ-014: R3's signature checks run in the form main's
    // key-event log verifies today.
    let validation = validate_entry(identifier, prefix);
    let mut discards: Vec<DiscardedOwnEvent> = validation
        .discarded
        .iter()
        .filter(|discarded| (first..end).contains(&discarded.served_index()))
        .map(|discarded| discarded_own(prefix, discarded))
        .collect();
    let inception_failed = match validation.verdict {
        EntryVerdict::Valid { .. } => None,
        EntryVerdict::InceptionInvalid { defect } => Some(match defect {
            InceptionDefect::ZeroCheck(_) | InceptionDefect::Header(_) => CheckStep::Header,
            InceptionDefect::Content(_) => CheckStep::Content,
        }),
        EntryVerdict::NoInception => Some(CheckStep::Unit),
    };
    if let Some(stage) = inception_failed
        && first == 0
        && !discards.iter().any(|discarded| discarded.sequence == 0)
    {
        discards.push(DiscardedOwnEvent {
            sequence: 0,
            event_digest: chain_digests(&prefix[..1])
                .ok()
                .and_then(|digests| digests.first().copied()),
            stage,
            class: OwnDiscardClass::Change,
        });
    }
    discards
}

/// Walks `routing` at `url` page by page through `client`, handing each
/// served blob to `fold` and keeping none: a page past `request` ends the
/// walk as failed, and a walk past `WALK_DEADLINE` ends unexhausted.
async fn fold_walk<C>(
    client: &C,
    url: &NodeUrl,
    routing: [u8; 32],
    request: Duration,
    mut fold: impl FnMut(&[u8]) + Send,
) -> SourceWalk<C::Error>
where
    C: NodeListSource + Sync,
    C::Error: Send,
{
    let mut walk: PageWalk<C::Error> = PageWalk::new(url.clone(), routing);
    let pages = async {
        while let Some(query) = walk.next_query() {
            if let Ok(page) = tokio::time::timeout(request, client.query_page(url, query)).await {
                walk.feed_records(page, |blob| {
                    fold(blob);
                    None::<()>
                });
            } else {
                tracing::warn!(
                    url = url.as_str(),
                    "a node left a QUERY page unanswered past the request deadline"
                );
                walk.fail_at_page_deadline();
                return;
            }
        }
    };
    if tokio::time::timeout(WALK_DEADLINE, pages).await.is_err() {
        tracing::warn!(
            url = url.as_str(),
            "a node's walk ran past the walk deadline; reading it as unexhausted"
        );
        walk.stop_at_walk_deadline();
    }
    walk.finish()
}

/// What one cycle reads from the store before it sends anything.
struct CycleFacts {
    /// Every live refusal key.
    refused: HashSet<[u8; 32]>,
    /// The recorded own discard the chain holds and the current check
    /// still discards, which no frame carries.
    stop: HashSet<[u8; 32]>,
    /// The `DiscardedOwnEvent` of that discard.
    reported: Vec<DiscardedOwnEvent>,
}

impl<S, C> NodeNetwork<S, C>
where
    S: EncryptedStorage,
    C: NodeListSource + WellKnownSource + NodePublisher + Send + Sync,
    C::Error: Send,
    C::PublishError: Send,
{
    /// The publication set of `identifier` (§3.10.5): its own nodes and the
    /// fallback set over them, each URL once in ascending order, and the
    /// fallback set's URL texts.
    async fn publication_set(
        &self,
        identifier: &Identifier,
    ) -> Result<(Vec<NodeUrl>, HashSet<String>), IdentityError> {
        let own = self.own_nodes(identifier).await?;
        let fallback = self
            .adopted_list()
            .map(|list| fallback_excluding(&list, &own))
            .unwrap_or_default();
        let names = fallback.iter().map(|url| url.as_str().to_owned()).collect();
        Ok((distinct(own.into_iter().chain(fallback)), names))
    }

    /// `IdentityBackend::publish` (§3.10.5).
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] at `Unit` for an empty chain or a
    /// unit that does not decode, and at `Header` for a unit whose sequence
    /// is not its position, before any PUBLISH; [`IdentityError::PersistFailed`]
    /// where a store record cannot be read or written.
    pub(super) async fn publish_chain(
        &self,
        identifier: &Identifier,
        chain: &[Vec<u8>],
    ) -> Result<PublishOutcome, IdentityError> {
        let units: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        chain_digests(&units).map_err(shape_fault)?;
        let (targets, fallback) = self.publication_set(identifier).await?;
        let (runs, reported) = self.publish_chain_to(identifier, &units, &targets).await?;
        Ok(outcome_of(runs, reported, &fallback))
    }

    /// The refusals and the recorded own discard a cycle of `chain` plans
    /// under. A recorded discard stops the cycle only where the current
    /// check still discards that event, so a check corrected since stops
    /// nothing.
    async fn cycle_facts(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        digests: &[[u8; 32]],
    ) -> Result<CycleFacts, IdentityError> {
        let now = unix_secs(SystemTime::now());
        let refused = self
            .load_refusals(identifier)
            .await?
            .into_iter()
            .filter(|refusal| refusal.live(now))
            .map(|refusal| refusal.key)
            .collect();
        let recorded: HashSet<[u8; 32]> =
            self.load_discarded(identifier).await?.into_iter().collect();
        let mut facts = CycleFacts {
            refused,
            stop: HashSet::new(),
            reported: Vec::new(),
        };
        if let Some(at) = digests.iter().position(|digest| recorded.contains(digest)) {
            facts.reported = own_check(identifier, chain, at, at + 1);
            if !facts.reported.is_empty() {
                facts.stop.insert(digests[at]);
            }
        }
        Ok(facts)
    }

    /// One cycle of `chain` to each of `targets`, all entries at once, each
    /// under its own total deadline: each entry is read at the identity's
    /// `scp:did:` routing id, then sent the frames of the events it lacks.
    /// Records every refusal and own discard the cycle met before it
    /// returns, and returns with the runs the `DiscardedOwnEvent`s of a
    /// recorded discard that stopped the cycle.
    async fn publish_chain_to(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        targets: &[NodeUrl],
    ) -> Result<(Vec<EntryRun>, Vec<DiscardedOwnEvent>), IdentityError> {
        let digests = chain_digests(chain).map_err(shape_fault)?;
        let facts = self.cycle_facts(identifier, chain, &digests).await?;
        let routing = routing_id(RoutingKind::KeyEvents, identifier);
        let runs = join_all(targets.iter().map(|url| {
            let (facts, digests) = (&facts, &digests);
            async move {
                let run = self.chain_entry(identifier, chain, digests, facts, url, routing);
                tokio::time::timeout(self.deadlines.entry, run)
                    .await
                    .unwrap_or_else(|_| {
                        tracing::warn!(
                            entry = url.as_str(),
                            "an entry's run passed the entry deadline; reading it as unreachable"
                        );
                        Ok(EntryRun::unreachable(url))
                    })
            }
        }))
        .await
        .into_iter()
        .collect::<Result<Vec<EntryRun>, IdentityError>>()?;
        let refusals: Vec<Refusal> = runs.iter().filter_map(|run| run.non_conforming).collect();
        if !refusals.is_empty() {
            self.record_refusals(identifier, &refusals).await?;
        }
        let discarded: Vec<[u8; 32]> = runs
            .iter()
            .flat_map(|run| run.discarded.iter().filter_map(|event| event.event_digest))
            .collect();
        if !discarded.is_empty() {
            self.record_discarded(identifier, &discarded).await?;
        }
        Ok((runs, facts.reported))
    }

    /// One entry's run of a chain cycle: its walk, its policy read and its
    /// frames.
    async fn chain_entry(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        digests: &[[u8; 32]],
        facts: &CycleFacts,
        url: &NodeUrl,
        routing: [u8; 32],
    ) -> Result<EntryRun, IdentityError> {
        let own: HashSet<[u8; 32]> = digests.iter().copied().collect();
        let mut held = HashSet::new();
        let walk = fold_walk(&self.client, url, routing, self.deadlines.request, |blob| {
            held.extend(own_digests_in(identifier, blob, &own));
        })
        .await;
        // An entry whose first page failed is read as serving no event and
        // is still sent the frames; its policy read and its PUBLISH decide
        // whether it is reachable (§3.10.5).
        let Some(policy) = self.policy_of(url).await else {
            return Ok(EntryRun::unreachable(url).read_through(&walk));
        };
        let entry = EntryFacts {
            url,
            routing_id: routing,
            held: &held,
            exhausted: walk.exhaustion == SourceExhaustion::Exhausted,
            discarded: &facts.stop,
            declared_ceiling: policy.and_then(|policy| policy.max_blob_size),
            non_conforming: &facts.refused,
        };
        let plan = plan_entry(identifier, chain, digests, &entry).map_err(|error| {
            tracing::error!(%error, "a planned frame does not encode");
            IdentityError::IllegalKeyEvent {
                stage: CheckStep::Unit,
            }
        })?;
        Ok(self
            .run_plan(identifier, chain, url, routing, policy, plan)
            .await
            .read_through(&walk))
    }

    /// The entry's declared policy: `Some(None)` where it declares none,
    /// and `None` where it answered nothing within the request deadline, so
    /// the publisher sends it no frame segmented against defaults it never
    /// read (§3.10.10).
    async fn policy_of(&self, url: &NodeUrl) -> Option<Option<DeclaredWritePolicy>> {
        tokio::time::timeout(
            self.deadlines.request,
            IdentityBackend::read_policy(self, url),
        )
        .await
        .ok()?
        .ok()
    }

    /// Sends `plan`'s frames to `url` one at a time until one is not
    /// stored, and reads that answer as the entry's result; where every
    /// frame was stored and the plan stops short of the chain's head, the
    /// result is the reason it stops.
    async fn run_plan(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        url: &NodeUrl,
        routing: [u8; 32],
        policy: Option<DeclaredWritePolicy>,
        plan: EntryPlan,
    ) -> EntryRun {
        let mut run = EntryRun::new(url, EntryResult::Accepted);
        let (frames, short) = match plan {
            EntryPlan::Held => {
                run.published = false;
                return run;
            }
            EntryPlan::NotSent(reason) => {
                run.result = EntryResult::NotSent { reason };
                return run;
            }
            EntryPlan::Send { frames, short } => (frames, short),
        };
        for frame in &frames {
            let answer = self.send(url, routing, frame.frame.clone(), policy).await;
            if answer
                == (EntryResult::Failed {
                    code: KEY_EVENT_ILLEGAL,
                })
            {
                Self::read_illegal(identifier, chain, url, frame, &mut run);
            }
            if answer != EntryResult::Accepted {
                run.result = answer;
                return run;
            }
        }
        if let Some(reason) = short {
            run.result = EntryResult::NotSent { reason };
        }
        run
    }

    /// Reads an entry's `4044` to `frame` under the publisher's own check
    /// (R10): the own events it discards go into the run, and where it
    /// discards none, the entry is recorded non-conforming for the frame.
    fn read_illegal(
        identifier: &Identifier,
        chain: &[&[u8]],
        url: &NodeUrl,
        frame: &PlannedFrame,
        run: &mut EntryRun,
    ) {
        run.discarded = own_check(identifier, chain, frame.first, frame.end);
        if run.discarded.is_empty() {
            tracing::warn!(
                entry = url.as_str(),
                "a node refused a legal frame with 4044; recording it as non-conforming"
            );
            run.non_conforming = Some(Refusal {
                entry: entry_hash(url),
                key: frame.refusal_key,
                at: unix_secs(SystemTime::now()),
            });
        }
    }

    /// One retained PUBLISH of `blob` at `routing` to `url`, counted, and
    /// the entry's answer to it within the request deadline.
    async fn send(
        &self,
        url: &NodeUrl,
        routing: [u8; 32],
        blob: Vec<u8>,
        policy: Option<DeclaredWritePolicy>,
    ) -> EntryResult {
        self.lock_counter()
            .record(url, unix_secs(SystemTime::now()));
        let answer = tokio::time::timeout(
            self.deadlines.request,
            self.client.publish_retained(url, routing, blob),
        )
        .await;
        match answer {
            Ok(Ok(PublishAnswer::Stored)) => EntryResult::Accepted,
            Ok(Ok(PublishAnswer::Refused { code: RATE_LIMITED })) => EntryResult::Refused {
                ceiling_per_minute: policy
                    .and_then(|policy| policy.rate_limit_publish)
                    .unwrap_or(DEFAULT_RATE_LIMIT_PUBLISH),
                retry_after_seconds: self
                    .lock_counter()
                    .retry_after(url, unix_secs(SystemTime::now())),
            },
            Ok(Ok(PublishAnswer::Refused { code })) => EntryResult::Failed { code },
            Ok(Err(_)) | Err(_) => {
                tracing::warn!(entry = url.as_str(), "the entry answered no PUBLISH");
                EntryResult::Unreachable
            }
        }
    }

    async fn load_refusals(&self, identifier: &Identifier) -> Result<Vec<Refusal>, IdentityError> {
        let bytes = self
            .storage
            .retrieve(&non_conforming_key(identifier))
            .await
            .map_err(persist_fault("non-conforming record"))?;
        bytes.map_or(Ok(Vec::new()), |bytes| {
            decode_rows::<REFUSAL_ROW>(&bytes, MAX_REFUSALS_PER_IDENTITY)
                .map(|rows| rows.iter().map(Refusal::from_row).collect())
                .ok_or_else(|| {
                    tracing::error!("the non-conforming record does not decode");
                    IdentityError::PersistFailed
                })
        })
    }

    /// Adds `fresh` to the stored record under the identifier's record lock
    /// (§3.10.5's retention and caps).
    async fn record_refusals(
        &self,
        identifier: &Identifier,
        fresh: &[Refusal],
    ) -> Result<(), IdentityError> {
        let _one = self.records.lock(identifier).await;
        let held = self.load_refusals(identifier).await?;
        let kept = merge_refusals(held, fresh, unix_secs(SystemTime::now()));
        let rows: Vec<[u8; REFUSAL_ROW]> = kept.iter().map(Refusal::row).collect();
        self.storage
            .store(&non_conforming_key(identifier), &encode_rows(&rows))
            .await
            .map_err(persist_fault("non-conforming record"))
    }

    async fn load_discarded(
        &self,
        identifier: &Identifier,
    ) -> Result<Vec<[u8; 32]>, IdentityError> {
        let bytes = self
            .storage
            .retrieve(&discarded_key(identifier))
            .await
            .map_err(persist_fault("discarded-own record"))?;
        bytes.map_or(Ok(Vec::new()), |bytes| {
            decode_rows::<32>(&bytes, MAX_DISCARDED).ok_or_else(|| {
                tracing::error!("the discarded-own record does not decode");
                IdentityError::PersistFailed
            })
        })
    }

    /// Adds the digests of `fresh` to the discarded-own record under the
    /// identifier's record lock, dropping the oldest past [`MAX_DISCARDED`].
    async fn record_discarded(
        &self,
        identifier: &Identifier,
        fresh: &[[u8; 32]],
    ) -> Result<(), IdentityError> {
        let _one = self.records.lock(identifier).await;
        let mut held = self.load_discarded(identifier).await?;
        for digest in fresh {
            if !held.contains(digest) {
                held.push(*digest);
            }
        }
        let excess = held.len().saturating_sub(MAX_DISCARDED);
        held.drain(..excess);
        self.storage
            .store(&discarded_key(identifier), &encode_rows(&held))
            .await
            .map_err(persist_fault("discarded-own record"))
    }

    /// `IdentityBackend::publish_service_record` (§3.10.10, §3.10.13): under
    /// the identifier's record lock the controller retains the signed frame
    /// in the instance store where its sequence exceeds the retained one's,
    /// then sends it with `retain` at the identity's `scp:svc:` routing id
    /// to every entry of the publication set that does not already serve
    /// it.
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] at `InceptionBinding` where the
    /// record names another identifier than `identifier`;
    /// [`IdentityError::ServiceRecordNotNewer`] where its sequence is below
    /// the retained record's, or equals it with other bytes; both before
    /// any write. [`IdentityError::PersistFailed`] where the frame cannot
    /// be retained.
    pub(super) async fn publish_record(
        &self,
        identifier: &Identifier,
        record: &SignedServiceRecord,
    ) -> Result<PublishOutcome, IdentityError> {
        if record.identifier() != *identifier {
            tracing::error!("the service record names another identifier");
            return Err(IdentityError::IllegalKeyEvent {
                stage: CheckStep::InceptionBinding,
            });
        }
        {
            let _one = self.records.lock(identifier).await;
            let offered = record.sequence();
            match self.own_record(identifier).await? {
                Some((held, frame))
                    if offered < held || (offered == held && frame != record.frame()) =>
                {
                    tracing::error!(
                        held,
                        offered,
                        "the service record is not newer than the retained one"
                    );
                    return Err(IdentityError::ServiceRecordNotNewer { held, offered });
                }
                Some((held, _)) if held == offered => {}
                Some(_) | None => {
                    let mut stored = offered.to_be_bytes().to_vec();
                    stored.extend_from_slice(record.frame());
                    self.storage
                        .store(&own_record_key(identifier), &stored)
                        .await
                        .map_err(persist_fault("own service record"))?;
                }
            }
        }
        let (targets, fallback) = self.publication_set(identifier).await?;
        let runs = self
            .publish_record_to(identifier, record.frame(), &targets)
            .await;
        Ok(outcome_of(runs, Vec::new(), &fallback))
    }

    /// Sends `frame` at `identifier`'s `scp:svc:` routing id to each of
    /// `targets` that does not serve it byte for byte, each entry under its
    /// own total deadline.
    async fn publish_record_to(
        &self,
        identifier: &Identifier,
        frame: &[u8],
        targets: &[NodeUrl],
    ) -> Vec<EntryRun> {
        let routing = routing_id(RoutingKind::ServiceRecord, identifier);
        join_all(targets.iter().map(|url| async move {
            let run = self.record_entry(url, routing, frame);
            tokio::time::timeout(self.deadlines.entry, run)
                .await
                .unwrap_or_else(|_| {
                    tracing::warn!(
                        entry = url.as_str(),
                        "an entry's run passed the entry deadline; reading it as unreachable"
                    );
                    EntryRun::unreachable(url)
                })
        }))
        .await
    }

    /// One entry's run of a record cycle.
    async fn record_entry(&self, url: &NodeUrl, routing: [u8; 32], frame: &[u8]) -> EntryRun {
        let mut served = false;
        let walk = fold_walk(&self.client, url, routing, self.deadlines.request, |blob| {
            served |= blob == frame;
        })
        .await;
        if served {
            let mut run = EntryRun::new(url, EntryResult::Accepted);
            run.published = false;
            return run.read_through(&walk);
        }
        let Some(policy) = self.policy_of(url).await else {
            return EntryRun::unreachable(url).read_through(&walk);
        };
        let result = if frame.len() > frame_ceiling(policy.and_then(|policy| policy.max_blob_size))
        {
            EntryResult::NotSent {
                reason: NotSentReason::SegmentTooLarge,
            }
        } else {
            self.send(url, routing, frame.to_vec(), policy).await
        };
        EntryRun::new(url, result).read_through(&walk)
    }

    /// The retained own record: its sequence and its frame.
    async fn own_record(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<(u64, Vec<u8>)>, IdentityError> {
        let stored = self
            .storage
            .retrieve(&own_record_key(identifier))
            .await
            .map_err(persist_fault("own service record"))?;
        stored.map_or(Ok(None), |stored| {
            let (sequence, frame) = stored.split_at_checked(8).ok_or_else(|| {
                tracing::error!("the own service record does not decode");
                IdentityError::PersistFailed
            })?;
            let mut secs = [0; 8];
            secs.copy_from_slice(sequence);
            Ok(Some((u64::from_be_bytes(secs), frame.to_vec())))
        })
    }

    /// The identity-link entries of `identifier`'s service record as the
    /// nodes serve it, each with its verdict (§3.5.3), or `None` where the
    /// read adopted no record.
    ///
    /// Each verdict is [`IdentityLinkError::AttestationStoreAbsent`]: the
    /// attestation store on the identity's `SCPNode` nodes, from which the
    /// reader fetches the attestation an entry names before
    /// `scp_protocol::node::verify_identity_link_entry` binds it, is not
    /// built, so no entry is accepted.
    ///
    /// # Errors
    ///
    /// The errors of `read_service_record`.
    pub async fn read_identity_links(
        &self,
        identifier: &Identifier,
    ) -> Result<Option<Vec<IdentityLinkRead>>, IdentityError> {
        let ServiceRecordVerdict::Adopted { record } =
            IdentityBackend::read_service_record(self, identifier).await?
        else {
            return Ok(None);
        };
        Ok(Some(
            record
                .entries()
                .iter()
                .filter(|entry| entry.entry_type == IDENTITY_LINK_ATTESTATION_TYPE)
                .map(|entry| IdentityLinkRead {
                    entry: entry.clone(),
                    // Stub — see SCP-417: the attestation store is not built,
                    // so the attestation is fetched from no node and no
                    // entry is accepted.
                    verdict: Err(IdentityLinkError::AttestationStoreAbsent),
                })
                .collect(),
        ))
    }

    /// One pass of the self-observation cadence (§3.10.10 `observe_self`;
    /// `09-security-model.md` §9.7.4.2 R10).
    ///
    /// It runs [`IdentityBackend::observe`] with `retained`, then publishes
    /// what R10's arms name. Each answered entry that served a chain whose
    /// relation is `Absent`, `Superseded` or `Diverged` is sent the events
    /// of the controller's log after the pass that it does not hold; each
    /// whose relation is `Absent` or `Superseded` is also sent the
    /// controller's own service record where one is retained and the entry
    /// does not serve it. Each such chain's `republished` carries the
    /// entry's answer, and stays `None` where the entry already held every
    /// event, which is a `Diverged` chain whose prefix the pass adopted
    /// under R6. An `Unreachable` or `Unexhausted` entry is sent nothing.
    /// Every `DiscardedOwnEvent` the re-publication meets joins the
    /// observation's `discarded_own`. An error in the re-publication, such
    /// as a store record that cannot be read or written, leaves the
    /// observation whole and sets `republish_failure`.
    ///
    /// # Errors
    ///
    /// The errors of `observe`.
    pub async fn observe_self(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> Result<SelfObservation, IdentityError> {
        let mut pass = IdentityBackend::observe(self, identifier, retained).await?;
        if let Err(error) = self.republish(identifier, &mut pass).await {
            tracing::warn!(%error, "the self-observation pass could not re-publish");
            pass.republish_failure = Some(error);
        }
        Ok(pass)
    }

    /// The re-publication of one self-observation pass, filling `pass`.
    async fn republish(
        &self,
        identifier: &Identifier,
        pass: &mut SelfObservation,
    ) -> Result<(), IdentityError> {
        let arms = |relations: &[ChainRelation]| -> Vec<NodeUrl> {
            pass.entries
                .iter()
                .filter(|entry| match &entry.reach {
                    EntryReach::Answered(chains) => chains
                        .iter()
                        .any(|chain| relations.contains(&chain.relation)),
                    EntryReach::Unreachable | EntryReach::Unexhausted => false,
                })
                .filter_map(|entry| NodeUrl::new(&entry.entry).ok())
                .collect()
        };
        let chain_targets = arms(&[
            ChainRelation::Absent,
            ChainRelation::Superseded,
            ChainRelation::Diverged,
        ]);
        let record_targets = arms(&[ChainRelation::Absent, ChainRelation::Superseded]);
        if chain_targets.is_empty() {
            return Ok(());
        }
        let Some(log) = self.retained_log(identifier).await? else {
            return Ok(());
        };
        let units: Vec<&[u8]> = log.units.iter().map(Vec::as_slice).collect();
        let (chain_runs, reported) = self
            .publish_chain_to(identifier, &units, &chain_targets)
            .await?;
        let record_runs = match self.own_record(identifier).await? {
            Some((_, frame)) if !record_targets.is_empty() => {
                self.publish_record_to(identifier, &frame, &record_targets)
                    .await
            }
            Some(_) | None => Vec::new(),
        };
        let discards = reported
            .iter()
            .chain(chain_runs.iter().flat_map(|run| run.discarded.iter()));
        for discarded in discards {
            if !pass.discarded_own.contains(discarded) {
                pass.discarded_own.push(*discarded);
            }
        }
        for entry in &mut pass.entries {
            let EntryReach::Answered(chains) = &mut entry.reach else {
                continue;
            };
            let chain_run = chain_runs.iter().find(|run| run.entry == entry.entry);
            let record_run = record_runs.iter().find(|run| run.entry == entry.entry);
            for chain in chains.iter_mut() {
                let publishes_chain = matches!(
                    chain.relation,
                    ChainRelation::Absent | ChainRelation::Superseded | ChainRelation::Diverged
                );
                let publishes_record = matches!(
                    chain.relation,
                    ChainRelation::Absent | ChainRelation::Superseded
                );
                let chain_answer = chain_run
                    .filter(|run| publishes_chain && run.published)
                    .map(|run| run.result);
                let record_answer = record_run
                    .filter(|run| publishes_record && run.published)
                    .map(|run| run.result);
                chain.republished = match (chain_answer, record_answer) {
                    (Some(EntryResult::Accepted), Some(record)) => Some(record),
                    (Some(answer), _) => Some(answer),
                    (None, record) => record,
                };
            }
        }
        Ok(())
    }
}

/// The cycle's outcome over `runs` and the discards a recorded verdict
/// reported, `fallback` naming the fallback set.
fn outcome_of(
    runs: Vec<EntryRun>,
    reported: Vec<DiscardedOwnEvent>,
    fallback: &HashSet<String>,
) -> PublishOutcome {
    let fallback_reached = runs
        .iter()
        .any(|run| run.result == EntryResult::Accepted && fallback.contains(&run.entry));
    if !fallback_reached {
        tracing::warn!("no fallback-set entry accepted the write; the cycle is degraded");
    }
    let mut discarded_own = reported;
    discarded_own.dedup();
    let mut per_entry = Vec::with_capacity(runs.len());
    for run in runs {
        for discarded in run.discarded {
            if !discarded_own.contains(&discarded) {
                discarded_own.push(discarded);
            }
        }
        per_entry.push(EntryOutcome {
            entry: run.entry,
            result: run.result,
            read_failed: run.read_failed,
        });
    }
    PublishOutcome {
        per_entry,
        fallback_reached,
        discarded_own,
    }
}

#[cfg(test)]
mod tests;
