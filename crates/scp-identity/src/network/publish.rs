//! `publish`, `publish_service_record` and `observe_self` on `NodeNetwork`,
//! and the retry driver around a publish cycle (`03-identity.md` §3.10.5,
//! §3.10.6, §3.10.10, §3.10.13; `09-security-model.md` §9.7.4.2 R10).
//!
//! The decisions are the wasm-safe core in `scp_protocol::node::publish`:
//! which events an entry lacks, the frames that fit its ceiling, and the
//! retry schedule. This module performs the I/O around them: it reads each
//! entry through the network's [`NodeListSource`] port, sends each frame
//! through its [`NodePublisher`] port, and keeps two records in the
//! instance store: the frames each entry was recorded non-conforming for,
//! and the controller's own signed service record, which the
//! self-observation cadence re-publishes.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use scp_did::{Identifier, NodeUrl};
use scp_kel::{
    CheckStep, EntryVerdict, InceptionDefect, MaybeSend, RoutingKind, routing_id, validate_entry,
};
use scp_platform::EncryptedStorage;
use scp_protocol::node::{
    ChainShapeError, DEFAULT_RATE_LIMIT_PUBLISH, EntryFacts, EntryPlan, EntryResult,
    KEY_EVENT_ILLEGAL, NodeListSource, NodePublisher, NotSentReason, PUBLISH_DEGRADED_AFTER,
    PageWalk, PlannedFrame, PublishAnswer, RATE_LIMITED, RetryTimer, SignedServiceRecord,
    chain_digests, frame_ceiling, held_digests, plan_entry, publish_retry_delay,
};

use super::observe::{DiscardedOwnEvent, OwnDiscardClass, SelfObservation, discarded_own};
use super::policy::{DeclaredWritePolicy, WellKnownSource};
use super::resolve::{SOURCE_DEADLINE, distinct, drive, fallback_excluding};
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
    /// One `DiscardedOwnEvent` for each event of a frame an entry answered
    /// with `4044` that the publisher's own check of R3 then discarded.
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

/// Runs publish cycles of `chain` through `backend` until an entry of the
/// publication set accepts one.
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
        if outcome.accepted_by_any() {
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
    fn wait(
        &self,
        delay: std::time::Duration,
    ) -> impl std::future::Future<Output = ()> + MaybeSend {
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

/// The store key of the controller's own signed service record:
/// `identity/{hex identifier}/own_service_record`.
fn own_record_key(identifier: &Identifier) -> String {
    format!(
        "identity/{}/own_service_record",
        hex::encode(identifier.as_bytes())
    )
}

/// The format version of the non-conforming record.
const NON_CONFORMING_VERSION: u8 = 1;

/// The most refusal keys the record keeps; past it the oldest drops.
const MAX_NON_CONFORMING: usize = 4_096;

/// `0x01 ‖ BE32 n ‖ n × 32-byte key`, oldest first.
fn encode_non_conforming(keys: &[[u8; 32]]) -> Vec<u8> {
    let mut out = vec![NON_CONFORMING_VERSION];
    out.extend_from_slice(&u32::try_from(keys.len()).unwrap_or(u32::MAX).to_be_bytes());
    for key in keys {
        out.extend_from_slice(key);
    }
    out
}

/// The keys a stored value holds, refusing an unknown version, a count
/// that disagrees with the length, and a count past the bound.
fn decode_non_conforming(bytes: &[u8]) -> Option<Vec<[u8; 32]>> {
    let (version, rest) = bytes.split_first()?;
    if *version != NON_CONFORMING_VERSION || rest.len() < 4 {
        return None;
    }
    let (n, keys) = rest.split_at(4);
    let n = usize::try_from(u32::from_be_bytes(n.try_into().ok()?)).ok()?;
    if n > MAX_NON_CONFORMING || keys.len() != n.checked_mul(32)? {
        return None;
    }
    Some(keys.as_chunks::<32>().0.to_vec())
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

/// What one entry's run of a cycle produced.
struct EntryRun {
    entry: String,
    result: EntryResult,
    /// Whether the run sent the entry any frame or would have and could
    /// not; false where the entry already held the write.
    published: bool,
    /// The refusal key the entry is now recorded non-conforming for.
    non_conforming: Option<[u8; 32]>,
    discarded: Vec<DiscardedOwnEvent>,
}

/// The own events R3's check order discards among `chain[frame.first ..
/// frame.end]`, checked against the chain before them (R10: "runs R3's
/// check order over its own retained log for the frame's events and never
/// takes the node's word").
fn own_check(
    identifier: &Identifier,
    chain: &[&[u8]],
    frame: &PlannedFrame,
) -> Vec<DiscardedOwnEvent> {
    let prefix = &chain[..frame.end.min(chain.len())];
    // Stub — see PQ-014: R3's signature checks run in the form main's
    // key-event log verifies today.
    let validation = validate_entry(identifier, prefix);
    let mut discards: Vec<DiscardedOwnEvent> = validation
        .discarded
        .iter()
        .filter(|discarded| (frame.first..frame.end).contains(&discarded.served_index()))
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
        && frame.first == 0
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
        let runs = self.publish_chain_to(identifier, &units, &targets).await?;
        Ok(outcome_of(runs, &fallback))
    }

    /// One cycle of `chain` to each of `targets`: each entry is read at the
    /// identity's `scp:did:` routing id, then sent the frames of the events
    /// it lacks, all entries at once. Records every entry a `4044` makes
    /// non-conforming before it returns.
    async fn publish_chain_to(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        targets: &[NodeUrl],
    ) -> Result<Vec<EntryRun>, IdentityError> {
        let digests = chain_digests(chain).map_err(shape_fault)?;
        let routing = routing_id(RoutingKind::KeyEvents, identifier);
        let mut walks: Vec<PageWalk<C::Error>> = targets
            .iter()
            .map(|url| PageWalk::new(url.clone(), routing))
            .collect();
        drive(&self.client, walks.iter_mut().collect()).await;
        let refused: HashSet<[u8; 32]> = self
            .load_non_conforming(identifier)
            .await?
            .into_iter()
            .collect();
        let runs = join_all(walks.into_iter().map(|walk| {
            let refused = &refused;
            let digests = &digests;
            async move {
                let walk = walk.finish();
                let url = walk.url.clone();
                if !walk.answered {
                    return Ok(EntryRun::unreachable(&url));
                }
                let Some(policy) = self.policy_of(&url).await else {
                    return Ok(EntryRun::unreachable(&url));
                };
                let held = held_digests(identifier, &walk.blobs);
                let facts = EntryFacts {
                    url: &url,
                    routing_id: routing,
                    held: &held,
                    declared_ceiling: policy.and_then(|policy| policy.max_blob_size),
                    non_conforming: refused,
                };
                let plan = plan_entry(identifier, chain, digests, &facts).map_err(|error| {
                    tracing::error!(%error, "a planned frame does not encode");
                    IdentityError::IllegalKeyEvent {
                        stage: CheckStep::Unit,
                    }
                })?;
                Ok(self
                    .run_plan(identifier, chain, &url, routing, policy, plan)
                    .await)
            }
        }))
        .await
        .into_iter()
        .collect::<Result<Vec<EntryRun>, IdentityError>>()?;
        let recorded: Vec<[u8; 32]> = runs.iter().filter_map(|run| run.non_conforming).collect();
        if !recorded.is_empty() {
            self.record_non_conforming(identifier, &recorded).await?;
        }
        Ok(runs)
    }

    /// The entry's declared policy: `Some(None)` where it declares none,
    /// and `None` where it answered nothing, so the publisher sends it no
    /// frame segmented against defaults it never read (§3.10.10).
    async fn policy_of(&self, url: &NodeUrl) -> Option<Option<DeclaredWritePolicy>> {
        IdentityBackend::read_policy(self, url).await.ok()
    }

    /// Sends `plan`'s frames to `url` one at a time until one is not
    /// stored, and reads that answer as the entry's result.
    async fn run_plan(
        &self,
        identifier: &Identifier,
        chain: &[&[u8]],
        url: &NodeUrl,
        routing: [u8; 32],
        policy: Option<DeclaredWritePolicy>,
        plan: EntryPlan,
    ) -> EntryRun {
        let mut run = EntryRun {
            entry: url.as_str().to_owned(),
            result: EntryResult::Accepted,
            published: true,
            non_conforming: None,
            discarded: Vec::new(),
        };
        let frames = match plan {
            EntryPlan::Held => {
                run.published = false;
                return run;
            }
            EntryPlan::NotSent(reason) => {
                run.result = EntryResult::NotSent { reason };
                return run;
            }
            EntryPlan::Send(frames) => frames,
        };
        for frame in &frames {
            let answer = self.send(url, routing, frame.frame.clone(), policy).await;
            if answer
                == (EntryResult::Failed {
                    code: KEY_EVENT_ILLEGAL,
                })
            {
                run.discarded = own_check(identifier, chain, frame);
                if run.discarded.is_empty() {
                    tracing::warn!(
                        entry = url.as_str(),
                        "a node refused a legal frame with 4044; recording it as non-conforming"
                    );
                    run.non_conforming = Some(frame.refusal_key);
                }
            }
            if answer != EntryResult::Accepted {
                run.result = answer;
                break;
            }
        }
        run
    }

    /// One retained PUBLISH of `blob` at `routing` to `url`, counted, and
    /// the entry's answer to it.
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
            SOURCE_DEADLINE,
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

    async fn load_non_conforming(
        &self,
        identifier: &Identifier,
    ) -> Result<Vec<[u8; 32]>, IdentityError> {
        let bytes = self
            .storage
            .retrieve(&non_conforming_key(identifier))
            .await
            .map_err(|error| {
                tracing::error!(%error, "the non-conforming record could not be read");
                IdentityError::PersistFailed
            })?;
        bytes.map_or(Ok(Vec::new()), |bytes| {
            decode_non_conforming(&bytes).ok_or_else(|| {
                tracing::error!("the non-conforming record does not decode");
                IdentityError::PersistFailed
            })
        })
    }

    /// Adds `keys` to the stored record under the identifier's record lock,
    /// dropping the oldest past [`MAX_NON_CONFORMING`].
    async fn record_non_conforming(
        &self,
        identifier: &Identifier,
        keys: &[[u8; 32]],
    ) -> Result<(), IdentityError> {
        let _one = self.records.lock(identifier).await;
        let mut held = self.load_non_conforming(identifier).await?;
        for key in keys {
            if !held.contains(key) {
                held.push(*key);
            }
        }
        let excess = held.len().saturating_sub(MAX_NON_CONFORMING);
        held.drain(..excess);
        self.storage
            .store(
                &non_conforming_key(identifier),
                &encode_non_conforming(&held),
            )
            .await
            .map_err(|error| {
                tracing::error!(%error, "the non-conforming record could not be written");
                IdentityError::PersistFailed
            })
    }

    /// `IdentityBackend::publish_service_record` (§3.10.13): the controller
    /// retains the signed frame in the instance store, then sends it with
    /// `retain` at the identity's `scp:svc:` routing id to every entry of
    /// the publication set that does not already serve it.
    ///
    /// # Errors
    ///
    /// [`IdentityError::IllegalKeyEvent`] at `InceptionBinding` where the
    /// record names another identifier than `identifier`, before any
    /// write; [`IdentityError::PersistFailed`] where the frame cannot be
    /// retained.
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
        self.storage
            .store(&own_record_key(identifier), record.frame())
            .await
            .map_err(|error| {
                tracing::error!(%error, "the own service record could not be retained");
                IdentityError::PersistFailed
            })?;
        let (targets, fallback) = self.publication_set(identifier).await?;
        let runs = self
            .publish_record_to(identifier, record.frame(), &targets)
            .await;
        Ok(outcome_of(runs, &fallback))
    }

    /// Sends `frame` at `identifier`'s `scp:svc:` routing id to each of
    /// `targets` that does not serve it byte for byte.
    async fn publish_record_to(
        &self,
        identifier: &Identifier,
        frame: &[u8],
        targets: &[NodeUrl],
    ) -> Vec<EntryRun> {
        let routing = routing_id(RoutingKind::ServiceRecord, identifier);
        let mut walks: Vec<PageWalk<C::Error>> = targets
            .iter()
            .map(|url| PageWalk::new(url.clone(), routing))
            .collect();
        drive(&self.client, walks.iter_mut().collect()).await;
        join_all(walks.into_iter().map(|walk| async move {
            let walk = walk.finish();
            let url = walk.url.clone();
            if !walk.answered {
                return EntryRun::unreachable(&url);
            }
            let Some(policy) = self.policy_of(&url).await else {
                return EntryRun::unreachable(&url);
            };
            let mut run = EntryRun::unreachable(&url);
            run.result = if walk.blobs.iter().any(|blob| blob.as_slice() == frame) {
                run.published = false;
                EntryResult::Accepted
            } else if frame.len() > frame_ceiling(policy.and_then(|policy| policy.max_blob_size)) {
                EntryResult::NotSent {
                    reason: NotSentReason::SegmentTooLarge,
                }
            } else {
                self.send(&url, routing, frame.to_vec(), policy).await
            };
            run
        }))
        .await
    }

    async fn own_record(&self, identifier: &Identifier) -> Result<Option<Vec<u8>>, IdentityError> {
        self.storage
            .retrieve(&own_record_key(identifier))
            .await
            .map_err(|error| {
                tracing::error!(%error, "the own service record could not be read");
                IdentityError::PersistFailed
            })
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
    /// Every `DiscardedOwnEvent` a `4044` to a re-publication yields joins
    /// the observation's `discarded_own`.
    ///
    /// # Errors
    ///
    /// The errors of `observe`, and [`IdentityError::PersistFailed`] where
    /// a store record cannot be read or written.
    pub async fn observe_self(
        &self,
        identifier: &Identifier,
        retained: &[Vec<u8>],
    ) -> Result<SelfObservation, IdentityError> {
        let mut pass = IdentityBackend::observe(self, identifier, retained).await?;
        let arms = |relations: &[ChainRelation]| -> Vec<String> {
            pass.entries
                .iter()
                .filter(|entry| match &entry.reach {
                    EntryReach::Answered(chains) => chains
                        .iter()
                        .any(|chain| relations.contains(&chain.relation)),
                    EntryReach::Unreachable | EntryReach::Unexhausted => false,
                })
                .map(|entry| entry.entry.clone())
                .collect()
        };
        let chain_targets = urls(&arms(&[
            ChainRelation::Absent,
            ChainRelation::Superseded,
            ChainRelation::Diverged,
        ]));
        let record_targets = urls(&arms(&[ChainRelation::Absent, ChainRelation::Superseded]));
        if chain_targets.is_empty() {
            return Ok(pass);
        }
        let Some(log) = self.retained_log(identifier).await? else {
            return Ok(pass);
        };
        let units: Vec<&[u8]> = log.units.iter().map(Vec::as_slice).collect();
        let chain_runs = self
            .publish_chain_to(identifier, &units, &chain_targets)
            .await?;
        let record_runs = match self.own_record(identifier).await? {
            Some(frame) if !record_targets.is_empty() => {
                self.publish_record_to(identifier, &frame, &record_targets)
                    .await
            }
            Some(_) | None => Vec::new(),
        };
        for run in &chain_runs {
            for discarded in &run.discarded {
                if !pass.discarded_own.contains(discarded) {
                    pass.discarded_own.push(*discarded);
                }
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
        Ok(pass)
    }
}

/// The URLs `texts` name, each parsed back from its canonical text.
fn urls(texts: &[String]) -> Vec<NodeUrl> {
    texts
        .iter()
        .filter_map(|text| NodeUrl::new(text).ok())
        .collect()
}

impl EntryRun {
    fn unreachable(url: &NodeUrl) -> Self {
        Self {
            entry: url.as_str().to_owned(),
            result: EntryResult::Unreachable,
            published: true,
            non_conforming: None,
            discarded: Vec::new(),
        }
    }
}

/// The cycle's outcome over `runs`, `fallback` naming the fallback set.
fn outcome_of(runs: Vec<EntryRun>, fallback: &HashSet<String>) -> PublishOutcome {
    let fallback_reached = runs
        .iter()
        .any(|run| run.result == EntryResult::Accepted && fallback.contains(&run.entry));
    if !fallback_reached {
        tracing::warn!("no fallback-set entry accepted the write; the cycle is degraded");
    }
    let mut discarded_own = Vec::new();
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
        });
    }
    PublishOutcome {
        per_entry,
        fallback_reached,
        discarded_own,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The non-conforming record round-trips and refuses a count that
    /// disagrees with its length.
    ///
    /// Mutant: skip the length check.
    #[test]
    fn non_conforming_record_round_trips() {
        let keys = vec![[1; 32], [2; 32]];
        let bytes = encode_non_conforming(&keys);
        assert_eq!(decode_non_conforming(&bytes), Some(keys));
        assert_eq!(decode_non_conforming(&bytes[..bytes.len() - 1]), None);
        let mut other = bytes;
        other[0] = 2;
        assert_eq!(decode_non_conforming(&other), None);
    }
}
