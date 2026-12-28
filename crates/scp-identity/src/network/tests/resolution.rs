//! `resolve`, the verifier record, the cached key state and its tiers, fork
//! reports and the retained log over a scripted node set
//! (`03-identity.md` §3.10.4, §3.10.10; `09-security-model.md` §9.7.4.2
//! R9, R10, R14, §9.7.4.3, §9.10.7). The node-level criteria run against
//! `AdversarialNode` in scp-testing's `identity_resolve` test.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use scp_kel::{
    ChainRelation, ExtendingAct, HeldHeadMarker, InconclusiveCause, MarkerMode, ResolutionVerdict,
    RetentionSet, SequenceRange, TieClass,
};
use scp_platform::PlatformError;
use scp_protocol::node::{
    HeadProvenance, ResolutionOutcome, ResolutionSources, ServiceRecordMark, ServiceRecordVerdict,
};

use super::super::observe::{EntryReach, decode_log, encode_log, log_key, merged_within};
use super::super::resolve::{Resolution, cached_return};
use super::super::verifier_store::{self, ContactTier, HeldMark, VerifierRecord};
use super::*;

const LISTED_C: &str = "wss://c.example.com/scp/v1";
const LISTED: [&str; 3] = [LISTED_A, LISTED_B, LISTED_C];

/// A store whose verifier-record writes fail while `fail` is set.
#[derive(Default)]
struct Flaky {
    inner: InMemoryStorage,
    fail: Arc<AtomicBool>,
}

impl Storage for Flaky {
    async fn store(&self, key: &str, data: &[u8]) -> Result<(), PlatformError> {
        if self.fail.load(Ordering::SeqCst) && key.ends_with("/verifier") {
            return Err(PlatformError::StorageError("injected".to_owned()));
        }
        self.inner.store(key, data).await
    }
    async fn retrieve(&self, key: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        self.inner.retrieve(key).await
    }
    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        self.inner.delete(key).await
    }
    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, PlatformError> {
        self.inner.list_keys(prefix).await
    }
    async fn delete_prefix(&self, prefix: &str) -> Result<u64, PlatformError> {
        self.inner.delete_prefix(prefix).await
    }
    async fn exists(&self, key: &str) -> Result<bool, PlatformError> {
        self.inner.exists(key).await
    }
}

type FlakyStore = Arc<EncryptingAdapter<Flaky>>;

/// A network over `store` whose held list names [`LISTED`], adopted from
/// the bootstrap node, with `subject`'s log served by each listed node.
async fn listed_network<T: EncryptedStorage>(
    source: &Source,
    store: T,
) -> TestResult<NodeNetwork<T, Source>> {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    serve_logs(source, NODE, &[&a])?;
    serve_frame(source, NODE, &ctx, ctx.record(1, &LISTED, &[&a])?);
    let pointer = ctx.pointer(1)?;
    let net = NodeNetwork::with_pointer(store, source.clone(), pointer).await?;
    fetch(&net)?.refresh_node_list().await?;
    if net.node_list().is_none() {
        return Err("the list was not adopted".into());
    }
    Ok(net)
}

/// The network a restart builds over the same store and source.
async fn restarted<T: EncryptedStorage>(
    source: &Source,
    store: T,
) -> TestResult<NodeNetwork<T, Source>> {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let pointer = ctx.pointer(1)?;
    Ok(NodeNetwork::with_pointer(store, source.clone(), pointer).await?)
}

/// Serves `log`'s units from `from` on as one key-event frame at `url`.
fn serve_log(source: &Source, url: &str, log: &Identity, from: usize) -> TestResult {
    let units: Vec<&[u8]> = log.units()[from..].iter().map(Vec::as_slice).collect();
    source.serve(
        url,
        routing_id(RoutingKind::KeyEvents, &log.identifier),
        encode_key_event_frame(&log.identifier, u64::try_from(from)?, &units)?,
    );
    Ok(())
}

fn subject() -> TestResult<Identity> {
    incept(0x40, 0x41, 0x42)
}

/// The verdict and the set the verifier record holds for `identifier`.
async fn held_set<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
) -> TestResult<(ResolutionVerdict, RetentionSet)> {
    let record = record_of(net, identifier).await?;
    let held = record.held.as_ref().ok_or("nothing held")?;
    Ok((held.verdict.clone(), held.restore(identifier)?))
}

async fn record_of<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
) -> TestResult<VerifierRecord> {
    Ok(verifier_store::load(&net.storage, identifier)
        .await?
        .ok_or("no verifier record")?)
}

/// Criterion 1: `resolve` returns a `ResolutionOutcome` with every field
/// filled from the nodes: three listed nodes serving one log meet the
/// floor and adopt its head with the state it replays to.
///
/// Mutant: `key_state: None` on `Adopted`.
#[tokio::test]
async fn resolve_returns_outcome_with_every_field() -> TestResult {
    let source = Source::default();
    let log = subject()?.rotate(0x43)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    let outcome = net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    let state = outcome.key_state.as_ref().ok_or("no key state")?;
    assert_eq!(state.head_digest(), log.head);
    assert_eq!(state.head_sequence(), 1);
    let listed: Vec<NodeUrl> = LISTED
        .iter()
        .map(|url| NodeUrl::new(url))
        .collect::<Result<_, _>>()?;
    let mut sorted = listed;
    sorted.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    assert_eq!(outcome.sources.nodes_reached, sorted);
    assert_eq!(outcome.sources.exhausted, sorted);
    assert_eq!(outcome.sources.unexhausted, [] as [scp_did::NodeUrl; 0]);
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::FloorRead);
    assert_eq!(outcome.residue, 0);
    assert_eq!(outcome.unadopted_heads, [] as [[u8; 32]; 0]);
    Ok(())
}

/// Criterion 19: an injected persist failure returns `PersistFailed`
/// (SCP-IDENT-1104) and no verdict, and leaves no record behind.
///
/// Mutant: return the outcome before the store write.
#[tokio::test]
async fn resolve_persist_failure_returns_1104() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let flaky = Flaky::default();
    let fail = Arc::clone(&flaky.fail);
    let store: FlakyStore = Arc::new(EncryptingAdapter::new(flaky, Zeroizing::new([4; 32])));
    let net = listed_network(&source, Arc::clone(&store)).await?;
    fail.store(true, Ordering::SeqCst);
    let error = net
        .resolve(&log.identifier)
        .await
        .err()
        .ok_or("a verdict returned")?;
    assert_eq!(error, IdentityError::PersistFailed);
    assert_eq!(error.code(), "SCP-IDENT-1104");
    assert!(
        verifier_store::load(&net.storage, &log.identifier)
            .await?
            .is_none()
    );
    Ok(())
}

/// Two `KeyState`s at sequence 1 of `log`, each signed by its root.
fn tied(log: &Identity) -> TestResult<(Identity, Identity)> {
    Ok((log.clone().rotate(0x51)?, log.clone().rotate(0x52)?))
}

/// Criterion 19: a resolution over [inception, A@1, B@1] persists the
/// contested verdict, both suffixes and the contested prefix; a restart
/// over the same store restores that verdict, the suffixes in the order
/// the resolver first observed each, and the prefix from the held units.
/// A later rollover at sequence 1, which forks below neither suffix's
/// head and outranks both, is adopted with both suffixes kept in that
/// order, and a second restart restores the adoption.
///
/// Mutants: persist nothing on `Contested`; restore the suffixes sorted by
/// head.
#[tokio::test]
async fn resolve_restart_restores_contested_state() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (a, b) = tied(&log)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
        serve_log(&source, url, &a, 1)?;
        serve_log(&source, url, &b, 1)?;
    }
    let store = store();
    let net = listed_network(&source, Arc::clone(&store)).await?;
    let first = net.resolve(&log.identifier).await?;
    let mut heads = vec![a.head, b.head];
    heads.sort_unstable();
    let ResolutionVerdict::Contested {
        tie,
        heads: tied_heads,
        shared_prefix_head,
        ..
    } = &first.verdict
    else {
        return Err(format!("not contested: {:?}", first.verdict).into());
    };
    assert_eq!(*tie, TieClass::Rank3Pending);
    assert_eq!(tied_heads, &heads);
    assert_eq!(*shared_prefix_head, log.head);
    assert!(first.key_state.is_none());

    let (_, before) = held_set(&net, &log.identifier).await?;
    let observed: Vec<[u8; 32]> = before
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    drop(net);
    let again = restarted(&source, Arc::clone(&store)).await?;
    let (verdict, held) = held_set(&again, &log.identifier).await?;
    assert_eq!(verdict, first.verdict);
    let restored: Vec<[u8; 32]> = held
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    assert_eq!(restored, observed);
    let mut sorted = restored.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, heads);
    assert_eq!(held.basis().chain().head_digest(), log.head);
    assert_eq!(held.persisted().units, before.persisted().units);
    assert_eq!(
        held.persisted().units.first().map(|unit| unit.to_vec()),
        log.units().first().cloned()
    );

    let rolled = log.clone().rollover(0x53)?;
    for url in LISTED {
        serve_log(&source, url, &rolled, 1)?;
    }
    let adopted = again.resolve(&log.identifier).await?;
    assert_eq!(
        adopted.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert_eq!(adopted.unadopted_heads, heads);
    drop(again);
    let third = restarted(&source, store).await?;
    let (verdict, held) = held_set(&third, &log.identifier).await?;
    assert_eq!(verdict, adopted.verdict);
    assert_eq!(held.basis().chain().head_digest(), rolled.head);
    let kept: Vec<[u8; 32]> = held
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    assert_eq!(kept, observed);
    Ok(())
}

/// Resolves `log` once over the listed nodes, and the instant the record
/// cached.
async fn resolved_once(
    source: &Source,
    log: &Identity,
) -> TestResult<(NodeNetwork<Store, Source>, SystemTime)> {
    for url in LISTED {
        serve_log(source, url, log, 0)?;
    }
    let net = listed_network(source, store()).await?;
    net.resolve(&log.identifier).await?;
    let at = record_of(&net, &log.identifier)
        .await?
        .resolved_at
        .ok_or("no cached instant")?;
    Ok((net, at))
}

fn at(base: SystemTime, offset: Duration, minus: bool) -> TestResult<SystemTime> {
    Ok(if minus {
        base.checked_sub(offset)
    } else {
        base.checked_add(offset)
    }
    .ok_or("an unrepresentable instant")?)
}

const SECOND: Duration = Duration::from_secs(1);
const DAY: Duration = Duration::from_hours(24);

/// Criterion 5, active tier (the default): the cached key state is
/// returned at 24 h − 1 s, and not at 24 h or 24 h + 1 s.
///
/// Mutant: `age > bound` in place of `age >= bound`.
#[tokio::test]
async fn cached_key_state_active_tier_bounds() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, cached_at) = resolved_once(&source, &log).await?;
    let bound = at(cached_at, DAY, false)?;
    let state = net
        .cached(&log.identifier, at(bound, SECOND, true)?)
        .await?
        .ok_or("no cache below the bound")?;
    assert_eq!(state.head_digest(), log.head);
    assert!(net.cached(&log.identifier, bound).await?.is_none());
    assert!(
        net.cached(&log.identifier, at(bound, SECOND, false)?)
            .await?
            .is_none()
    );
    Ok(())
}

/// Criterion 5, inactive tier: once the caller sets it, the cached key
/// state is returned at 7 d − 1 s, and not at 7 d or 7 d + 1 s.
///
/// Mutant: `set_contact_tier` writes nothing, so 7 d − 1 s reads the
/// active bound and returns nothing.
#[tokio::test]
async fn cached_key_state_inactive_tier_bounds() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, cached_at) = resolved_once(&source, &log).await?;
    net.set_contact_tier(&log.identifier, ContactTier::Inactive)
        .await?;
    let bound = at(cached_at, DAY * 7, false)?;
    assert!(
        net.cached(&log.identifier, at(bound, SECOND, true)?)
            .await?
            .is_some()
    );
    assert!(net.cached(&log.identifier, bound).await?.is_none());
    assert!(
        net.cached(&log.identifier, at(bound, SECOND, false)?)
            .await?
            .is_none()
    );
    Ok(())
}

/// Criterion 6: where every node fails, a cached key state returns as
/// `Confirmed` carrying the cached head, with an empty `nodes_reached`, an
/// empty `exhausted`, and the provenance the earlier resolution recorded;
/// the returned state keeps the cached resolution instant.
///
/// Mutants: reset the provenance to `SingleNode`; build the state at the
/// cached return's instant.
#[tokio::test]
async fn resolve_all_nodes_fail_returns_cached_confirmed() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    for url in LISTED {
        source.silence(url);
    }
    let outcome = net.resolve(&log.identifier).await?;
    assert_eq!(outcome.verdict, ResolutionVerdict::Confirmed);
    let state = outcome.key_state.as_ref().ok_or("no cached state")?;
    assert_eq!(state.head_digest(), log.head);
    assert_eq!(outcome.sources.nodes_reached, [] as [scp_did::NodeUrl; 0]);
    assert_eq!(outcome.sources.exhausted, [] as [scp_did::NodeUrl; 0]);
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::FloorRead);
    Ok(())
}

/// Criterion 6: the cached return's state is fresh at the cached instant
/// and stale 300 s after it, however late the cached return ran.
#[tokio::test]
async fn resolve_cached_return_keeps_resolution_instant() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, cached_at) = resolved_once(&source, &log).await?;
    for url in LISTED {
        source.silence(url);
    }
    let outcome = net.resolve(&log.identifier).await?;
    let state = outcome.key_state.as_ref().ok_or("no cached state")?;
    assert!(state.is_fresh(cached_at));
    assert!(!state.is_fresh(at(cached_at, Duration::from_secs(300), false)?));
    Ok(())
}

/// Criteria 5 and 6: the all-nodes-fail return reads its own 7-day bound
/// whatever the tier: returned at 7 d − 1 s on an active contact, and not
/// at 7 d or 7 d + 1 s.
#[tokio::test]
async fn cached_return_seven_day_bound() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, cached_at) = resolved_once(&source, &log).await?;
    let record = record_of(&net, &log.identifier).await?;
    assert_eq!(record.tier, ContactTier::Active);
    let held = record
        .held
        .as_ref()
        .ok_or("no held set")?
        .restore(&log.identifier)?;
    let bound = at(cached_at, DAY * 7, false)?;
    assert!(cached_return(&record, Some(&held), at(bound, SECOND, true)?).is_some());
    assert!(cached_return(&record, Some(&held), bound).is_none());
    assert!(cached_return(&record, Some(&held), at(bound, SECOND, false)?).is_none());
    Ok(())
}

/// A writer into one test's own buffer: no static and no thread-local, so
/// the capture belongs to the dispatcher the test builds.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }
}

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Criterion 7: the stale cached return writes a warning log.
///
/// The capture is this thread's default dispatcher while the resolution
/// runs on the current-thread runtime, and the callsite interest is rebuilt
/// once it is set, so a callsite another test registered first is enabled
/// for it.
///
/// Mutant: delete the `warn!`.
#[tokio::test(flavor = "current_thread")]
async fn resolve_cached_return_logs_warning() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    for url in LISTED {
        source.silence(url);
    }
    let captured = Captured::default();
    let capture = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_ansi(false)
            .finish(),
    );
    let outcome = {
        let _guard = tracing::dispatcher::set_default(&capture);
        tracing::callsite::rebuild_interest_cache();
        net.resolve(&log.identifier).await?
    };
    assert_eq!(outcome.verdict, ResolutionVerdict::Confirmed);
    let text = captured.text();
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("cached key state, which is stale"), "{text}");
    Ok(())
}

/// Criterion 11: a rollover branch and a `KeyState` branch at sequence 1;
/// `resolve` adopts the rollover, reports the other head once, none on a
/// second resolution, and none after a restart over the same store.
///
/// Mutants: report every resolution; forget taken heads on restart.
#[tokio::test]
async fn kel_read_reports_fork_once_across_restart() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let rolled = log.clone().rollover(0x53)?;
    let branch = log.clone().rotate(0x54)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
        serve_log(&source, url, &rolled, 1)?;
        serve_log(&source, url, &branch, 1)?;
    }
    let store = store();
    let net = listed_network(&source, Arc::clone(&store)).await?;
    let outcome = net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert_eq!(outcome.unadopted_heads, vec![branch.head]);
    assert_eq!(
        net.take_fork_reports(&log.identifier).await?,
        vec![IdentityForkObserved {
            identifier: log.identifier,
            adopted_head: rolled.head,
            branch_head: branch.head,
        }]
    );
    assert_eq!(
        net.take_fork_reports(&log.identifier).await?,
        [] as [crate::network::resolve::IdentityForkObserved; 0]
    );
    net.resolve(&log.identifier).await?;
    assert_eq!(
        net.take_fork_reports(&log.identifier).await?,
        [] as [crate::network::resolve::IdentityForkObserved; 0]
    );
    drop(net);
    let again = restarted(&source, store).await?;
    again.resolve(&log.identifier).await?;
    assert_eq!(
        again.take_fork_reports(&log.identifier).await?,
        [] as [crate::network::resolve::IdentityForkObserved; 0]
    );
    Ok(())
}

/// Serves, on every listed node and nothing else, `log`'s units and each
/// of `branches` from sequence 1 on, as one frame each.
fn serve_branches(source: &Source, log: &Identity, branches: &[&Identity]) -> TestResult {
    source.clear();
    for url in LISTED {
        serve_log(source, url, log, 0)?;
        for branch in branches {
            serve_log(source, url, branch, 1)?;
        }
    }
    Ok(())
}

/// The reports `net` yields for `identifier`, as branch heads.
async fn taken<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
) -> TestResult<Vec<[u8; 32]>> {
    Ok(net
        .take_fork_reports(identifier)
        .await?
        .into_iter()
        .map(|report| report.branch_head)
        .collect())
}

/// Criterion 11, the eviction clause, through `resolve` and reads alone.
///
/// The accepted chain is a rollover at sequence 1 (rank 1), and every
/// branch is a `KeyState` at sequence 1 (rank 3), which the rollover beats.
/// Seven branches are retained first and H after them, filling
/// `MAX_RETAINED_SUFFIXES`, and H is reported. A ninth branch K8 arrives
/// while H is no longer served: R9 evicts the equal-rank suffix observed
/// most recently, H, so H leaves `unadopted_heads` and its report is
/// dropped, and K8 is reported. A node then serves H again while K8 is no
/// longer served: R9 re-ranks H as new, evicts K8, and `NodeNetwork`
/// yields one `IdentityForkObserved` naming H (`09-security-model.md`
/// §9.7.4.2 R9, §9.7.4.3).
///
/// Mutant: keep a head's report after its suffix is evicted, so H is not
/// yielded again.
#[tokio::test]
async fn fork_report_returns_after_eviction_and_reserve() -> TestResult {
    const SEEDS: [u8; 8] = [0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77];
    let source = Source::default();
    let log = subject()?;
    let rolled = log.clone().rollover(0x53)?;
    let mut branches = Vec::with_capacity(SEEDS.len());
    for seed in SEEDS {
        branches.push(log.clone().rotate(seed)?);
    }
    let h = log.clone().rotate(0x78)?;
    let (first_seven, k8) = branches.split_at(7);
    let k8 = &k8[0];
    let seven: Vec<&Identity> = std::iter::once(&rolled).chain(first_seven).collect();
    serve_branches(&source, &log, &seven)?;
    let net = listed_network(&source, store()).await?;
    let first = net.resolve(&log.identifier).await?;
    assert_eq!(
        first.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert_eq!(first.unadopted_heads.len(), 7);
    assert_eq!(taken(&net, &log.identifier).await?.len(), 7);

    let with_h: Vec<&Identity> = seven.iter().copied().chain([&h]).collect();
    serve_branches(&source, &log, &with_h)?;
    let full = net.resolve(&log.identifier).await?;
    assert_eq!(
        full.unadopted_heads.len(),
        usize::try_from(scp_kel::constants::MAX_RETAINED_SUFFIXES)?
    );
    assert!(full.unadopted_heads.contains(&h.head));
    assert_eq!(taken(&net, &log.identifier).await?, vec![h.head]);

    let with_k8: Vec<&Identity> = seven.iter().copied().chain([k8]).collect();
    serve_branches(&source, &log, &with_k8)?;
    let evicted = net.resolve(&log.identifier).await?;
    assert!(!evicted.unadopted_heads.contains(&h.head));
    assert!(evicted.unadopted_heads.contains(&k8.head));
    assert_eq!(taken(&net, &log.identifier).await?, vec![k8.head]);

    serve_branches(&source, &log, &with_h)?;
    let reserved = net.resolve(&log.identifier).await?;
    assert!(reserved.unadopted_heads.contains(&h.head));
    assert!(!reserved.unadopted_heads.contains(&k8.head));
    assert_eq!(
        net.take_fork_reports(&log.identifier).await?,
        vec![IdentityForkObserved {
            identifier: log.identifier,
            adopted_head: rolled.head,
            branch_head: h.head,
        }]
    );
    assert_eq!(
        net.take_fork_reports(&log.identifier).await?,
        [] as [crate::network::resolve::IdentityForkObserved; 0]
    );
    Ok(())
}

/// The verifier record round-trips, and the decoder refuses a truncated
/// value, trailing bytes and an unknown version.
#[tokio::test]
async fn verifier_record_round_trips_and_refuses_damage() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    let record = record_of(&net, &log.identifier).await?;
    let bytes = verifier_store::encode(&record).map_err(|_| "encode")?;
    assert_eq!(verifier_store::decode(&bytes).ok(), Some(record));
    assert!(verifier_store::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(verifier_store::decode(&trailing).is_err());
    let mut version = bytes;
    version[0] = 2;
    assert!(verifier_store::decode(&version).is_err());
    Ok(())
}

/// Criterion 14: a retained log persisted with one illegal own event, a
/// unit of another identity at sequence 1, is re-validated on load: the
/// event is discarded and reported, and the log reads the inception alone.
///
/// Mutant: return the stored units without `validate_entry`.
#[tokio::test]
async fn retained_log_reload_discards_illegal_own_event() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let foreign = incept(0x60, 0x61, 0x62)?.rotate(0x63)?;
    let illegal = foreign.units().last().ok_or("no foreign event")?.clone();
    let units = vec![log.units()[0].clone(), illegal];
    let net = listed_network(&source, store()).await?;
    let chain = scp_kel::validate_entry(&log.identifier, &[log.units()[0].as_slice()]);
    let scp_kel::EntryVerdict::Valid { chains } = chain.verdict else {
        return Err("the inception does not validate".into());
    };
    let own = chains.single().ok_or("one chain")?;
    let marker = scp_kel::HeldHeadMarker::adopt(own, scp_kel::MarkerMode::Any);
    net.storage
        .store(&log_key(&log.identifier), &encode_log(&marker, &units)?)
        .await?;
    let loaded = net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no log loaded")?;
    assert_eq!(loaded.units, vec![log.units()[0].clone()]);
    assert_eq!(loaded.discarded.len(), 1);
    assert_eq!(loaded.marker, marker);
    assert_eq!(loaded.state, scp_kel::replay(own));
    Ok(())
}

// --- the stored bounds are bytes ---------------------------------------------

/// The verifier record and the retained-log value hold more units than any
/// count bound would admit, because R9 bounds their bytes and no count of
/// events (`17-persistence-and-storage.md` §17.3).
///
/// Mutant: refuse a unit count past 65,536.
#[tokio::test]
async fn stored_units_take_no_count_bound() -> TestResult {
    const UNITS: usize = 70_000;
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    let mut record = record_of(&net, &log.identifier).await?;
    let held = record.held.as_mut().ok_or("no held set")?;
    held.retention
        .units
        .extend((0..UNITS).map(|_| Arc::<[u8]>::from(&[0x5a][..])));
    let bytes = verifier_store::encode(&record).map_err(|_| "encode")?;
    assert_eq!(verifier_store::decode(&bytes).ok(), Some(record));

    let marker = HeldHeadMarker::adopt(&inception_chain(&log)?, MarkerMode::Any);
    let units = vec![vec![0x5a]; UNITS];
    let value = encode_log(&marker, &units)?;
    assert_eq!(decode_log(&value), Some((marker, units)));
    Ok(())
}

/// §17.3: a verifier record past its stored-value bound does not encode, so
/// no record that encodes fails the store write for its size; the bound
/// is 999,000,000 bytes, a million under SQLite's default
/// `SQLITE_MAX_LENGTH`.
///
/// Mutant: drop the whole-record check at the end of the encoding.
#[tokio::test]
async fn verifier_record_past_value_bound_does_not_encode() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    let record = record_of(&net, &log.identifier).await?;
    let bytes = verifier_store::encode(&record).map_err(|_| "encode")?;
    assert!(verifier_store::encode_within(&record, bytes.len()).is_ok());
    assert!(verifier_store::encode_within(&record, bytes.len() - 1).is_err());
    assert_eq!(verifier_store::MAX_RECORD_BYTES, 999_000_000);
    Ok(())
}

// --- observe ---------------------------------------------------------------

/// `log`'s inception as a validated chain.
fn inception_chain(log: &Identity) -> TestResult<scp_kel::ValidatedChain> {
    let scp_kel::EntryVerdict::Valid { chains } =
        scp_kel::validate_entry(&log.identifier, &[log.units()[0].as_slice()]).verdict
    else {
        return Err("the inception does not validate".into());
    };
    Ok(chains.single().ok_or("one chain")?.clone())
}

/// Stores `units` and `marker` as `identifier`'s retained log.
async fn store_log<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
    marker: &HeldHeadMarker,
    units: &[Vec<u8>],
) -> TestResult {
    net.storage
        .store(&log_key(identifier), &encode_log(marker, units)?)
        .await?;
    Ok(())
}

async fn self_log<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
) -> TestResult<SelfLog> {
    Ok(net
        .retained_log(identifier)
        .await?
        .ok_or("no retained log")?)
}

/// R10's extending arm: a pass that adopts a root-signed `KeyState` the
/// controller did not author alerts on it, though its relation is
/// `Extending(Adopted)`; the next entry, which serves the adopted chain,
/// is `Identical` and not alerted.
///
/// Mutant: set `alerted` false under `Extending(Adopted)`.
#[tokio::test]
async fn observe_alerts_on_adopted_foreign_key_state() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let foreign = log.clone().rotate(0x55)?;
    for url in LISTED {
        serve_log(&source, url, &foreign, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    let pass = net
        .observe(&log.identifier, &[log.units()[0].clone()])
        .await?;
    assert_eq!(pass.entries.len(), 3);
    assert_eq!(pass.entries[0].entry, LISTED_A);
    let EntryReach::Answered(first) = &pass.entries[0].reach else {
        return Err("the first entry was not read to exhaustion".into());
    };
    assert_eq!(
        first,
        &vec![ChainObservation {
            head: Some(foreign.head),
            relation: ChainRelation::Extending(ExtendingAct::Adopted),
            republished: None,
            alerted: true,
        }]
    );
    let EntryReach::Answered(second) = &pass.entries[1].reach else {
        return Err("the second entry was not read to exhaustion".into());
    };
    assert_eq!(second[0].relation, ChainRelation::Identical);
    assert!(!second[0].alerted);
    assert_eq!(
        self_log(&net, &log.identifier).await?.units,
        foreign.units().to_vec()
    );
    Ok(())
}

/// R10's marker clause: a stored `RevealOnly` marker keeps its mode across
/// a pass that adopts nothing and across a pass that adopts, which moves
/// it to the adopted head; `observe` is no resolution.
///
/// Mutant: write the marker under `MarkerMode::Any` on adoption.
#[tokio::test]
async fn observe_keeps_reveal_only_marker() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    let marker = HeldHeadMarker::adopt(&inception_chain(&log)?, MarkerMode::RevealOnly);
    store_log(&net, &log.identifier, &marker, &log.units()[..1]).await?;
    net.observe(&log.identifier, &log.units()[..1]).await?;
    let kept = self_log(&net, &log.identifier).await?;
    assert_eq!(kept.marker, marker);

    let rotated = log.clone().rotate(0x56)?;
    source.clear();
    for url in LISTED {
        serve_log(&source, url, &rotated, 0)?;
    }
    net.observe(&log.identifier, &kept.units).await?;
    let moved = self_log(&net, &log.identifier).await?;
    assert_eq!(moved.units, rotated.units().to_vec());
    assert_eq!(moved.marker.event_digest(), rotated.head);
    assert_eq!(moved.marker.sequence(), 1);
    assert_eq!(moved.marker.mode(), MarkerMode::RevealOnly);
    Ok(())
}

/// The stored log is the source of truth: a pass handed a stale log, the
/// inception alone, while the nodes lag at the inception too, leaves the
/// stored chain and its marker as they were, so the marker names a head
/// the stored log holds.
///
/// Mutant: read the caller's units alone.
#[tokio::test]
async fn observe_stale_retained_log_keeps_stored_chain() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let rotated = log.clone().rotate(0x57)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    net.observe(&log.identifier, rotated.units()).await?;
    let stored = self_log(&net, &log.identifier).await?;
    assert_eq!(stored.units, rotated.units().to_vec());
    net.observe(&log.identifier, &log.units()[..1]).await?;
    let after = self_log(&net, &log.identifier).await?;
    assert_eq!(after.units, rotated.units().to_vec());
    assert_eq!(after.marker, stored.marker);
    assert_eq!(after.marker.event_digest(), rotated.head);
    Ok(())
}

/// Two passes at once, one handed the inception alone and one the longer
/// chain, leave the longer chain stored whichever writes last, with the
/// marker at its head.
///
/// Mutant: drop the record lock between the read of the stored log and
/// its write, or read the caller's units alone.
#[tokio::test]
async fn observe_concurrent_passes_keep_longest_log() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let rotated = log.clone().rotate(0x58)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    let (with_chain, with_inception) = tokio::join!(
        net.observe(&log.identifier, rotated.units()),
        net.observe(&log.identifier, &log.units()[..1]),
    );
    with_chain?;
    with_inception?;
    let after = self_log(&net, &log.identifier).await?;
    assert_eq!(after.units, rotated.units().to_vec());
    assert_eq!(after.marker.event_digest(), rotated.head);
    Ok(())
}

// --- the service-record read ----------------------------------------------

/// A signed service record of `log` naming `nodes` as its `SCPNode`
/// entries, signed by `log`'s `#active` key `active`.
fn service_frame(log: &Identity, active: u8, nodes: &[&str]) -> TestResult<Vec<u8>> {
    use scp_protocol::node::{
        SCP_NODE_TYPE, ServiceEntry, ServiceRecord, encode_service_record,
        encode_service_record_frame,
    };
    let record = ServiceRecord {
        identifier: log.identifier,
        sequence: 1,
        entries: nodes
            .iter()
            .enumerate()
            .map(|(at, url)| ServiceEntry {
                id: format!("#node-{at}"),
                entry_type: SCP_NODE_TYPE.to_owned(),
                service_endpoint: (*url).to_owned(),
            })
            .collect(),
    };
    let encoded = encode_service_record(&record)?;
    let signature = ScpSignature::from_composite(&key(active)?.sign(
        encoded.signed_preimage().as_bytes(),
        SignatureContext::Active,
    )?)?;
    Ok(
        encode_service_record_frame(encoded, &signature, &log.retained()?)?
            .frame()
            .to_vec(),
    )
}

fn service_routing(log: &Identity) -> [u8; 32] {
    routing_id(RoutingKind::ServiceRecord, &log.identifier)
}

/// §3.10.13: where the fallback set lags, so the first resolution reads
/// no key event and returns no key state, the read settles under the held
/// basis, adopts the record naming the identity's own node, and `resolve`
/// reaches that node and adopts the rotation only it serves.
///
/// Mutant: return `Inconclusive` wherever the first resolution carries no
/// key state.
#[tokio::test]
async fn resolve_reaches_own_nodes_under_held_basis() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    let rotated = log.clone().rotate(0x59)?;
    source.clear();
    let record = service_frame(&log, 0x41, &[OTHER])?;
    for url in LISTED {
        source.serve(url, service_routing(&log), record.clone());
    }
    serve_log(&source, OTHER, &rotated, 0)?;
    let outcome = net.resolve(&log.identifier).await?;
    assert!(
        outcome
            .sources
            .nodes_reached
            .contains(&NodeUrl::new(OTHER)?)
    );
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rotated.head,
            baseline_decreased: false
        }
    );
    Ok(())
}

/// §3.10.13: a reader holding no basis whose first resolution returns no
/// key state reads no record: `Inconclusive` with `exhausted` 0, `reached`
/// the listed URLs that answered, and no `scp:svc:` QUERY sent.
///
/// Mutant: query the record's address before checking for a key state.
#[tokio::test]
async fn read_without_key_state_or_basis_is_inconclusive() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let record = service_frame(&log, 0x41, &[LISTED_A])?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
        source.serve(url, service_routing(&log), record.clone());
    }
    source.silence(LISTED_C);
    let net = listed_network(&source, store()).await?;
    assert_eq!(
        net.read_service_record(&log.identifier).await?,
        ServiceRecordVerdict::Inconclusive {
            exhausted: 0,
            reached: 2
        }
    );
    assert_eq!(source.queries_at(service_routing(&log)), 0);
    Ok(())
}

/// Serves `log` and a record naming [`LISTED_A`] at every listed node, and
/// returns a network that read and adopted that record.
async fn with_record(source: &Source, log: &Identity) -> TestResult<NodeNetwork<Store, Source>> {
    let record = service_frame(log, 0x41, &[LISTED_A])?;
    for url in LISTED {
        serve_log(source, url, log, 0)?;
        source.serve(url, service_routing(log), record.clone());
    }
    let net = listed_network(source, store()).await?;
    let ServiceRecordVerdict::Adopted { record } = net.read_service_record(&log.identifier).await?
    else {
        return Err("the record was not adopted".into());
    };
    assert_eq!(record.node_urls(), vec![NodeUrl::new(LISTED_A)?]);
    Ok(net)
}

/// §3.10.13's contested paragraph: under a held `Contested` verdict the
/// read sends no QUERY and returns the held record, which qualifies under
/// the shared prefix.
///
/// Mutant: resolve before settling the contested arm.
#[tokio::test]
async fn contested_read_sends_no_query_and_returns_held_record() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let net = with_record(&source, &log).await?;
    let (a, b) = tied(&log)?;
    for url in LISTED {
        serve_log(&source, url, &a, 1)?;
        serve_log(&source, url, &b, 1)?;
    }
    let contested = net.resolve(&log.identifier).await?;
    assert!(
        matches!(contested.verdict, ResolutionVerdict::Contested { .. }),
        "{:?}",
        contested.verdict
    );
    let key_events = routing_id(RoutingKind::KeyEvents, &log.identifier);
    let before = (
        source.queries_at(key_events),
        source.queries_at(service_routing(&log)),
    );
    let ServiceRecordVerdict::Adopted { record } = net.read_service_record(&log.identifier).await?
    else {
        return Err("the held record does not qualify".into());
    };
    assert_eq!(record.node_urls(), vec![NodeUrl::new(LISTED_A)?]);
    assert_eq!(
        (
            source.queries_at(key_events),
            source.queries_at(service_routing(&log)),
        ),
        before
    );
    Ok(())
}

/// The contested arm is decided under the lock it reads: where no
/// `Contested` verdict is held, it returns nothing, never `PersistFailed`,
/// so the caller takes the resolved path.
///
/// Mutant: refuse a held set that records no contest.
#[tokio::test]
async fn contested_arm_falls_through_without_a_contest() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let net = with_record(&source, &log).await?;
    assert_eq!(net.read_contested(&log.identifier).await?, None);
    Ok(())
}

/// Makes the held service-record copy of `identifier` `age` old.
async fn age_mark<T: EncryptedStorage>(
    net: &NodeNetwork<T, Source>,
    identifier: &Identifier,
    age: Duration,
) -> TestResult {
    let mut record = record_of(net, identifier).await?;
    let held = record.mark.take().ok_or("no mark held")?;
    let mark = ServiceRecordMark::restore(
        held.mark.frame(),
        *held.mark.designated_key_id(),
        at(SystemTime::now(), age, true)?,
        *held.mark.anchor_head(),
        held.mark.anchor_sequence(),
    )?;
    record.mark = Some(HeldMark {
        mark,
        nodes: held.nodes,
    });
    verifier_store::store(&net.storage, identifier, &record).await?;
    Ok(())
}

/// §3.10.4 step 2 and §9.10.7 item 3: `resolve` routes on the held copy
/// without a read while the copy is younger than its tier's bound, a
/// minute below it, and reads the record again a second past it, for each
/// tier.
///
/// Mutant: compare the copy's age with the active bound whatever the tier.
#[tokio::test]
async fn held_copy_routes_within_tier_bound_and_reads_past_it() -> TestResult {
    for (tier, bound) in [(ContactTier::Active, DAY), (ContactTier::Inactive, DAY * 7)] {
        let source = Source::default();
        let log = subject()?;
        let net = with_record(&source, &log).await?;
        net.set_contact_tier(&log.identifier, tier).await?;
        let reads = || source.queries_at(service_routing(&log));

        age_mark(
            &net,
            &log.identifier,
            bound
                .checked_sub(Duration::from_secs(60))
                .ok_or("a bound under a minute")?,
        )
        .await?;
        let before = reads();
        net.resolve(&log.identifier).await?;
        assert_eq!(reads(), before, "{tier:?}: read within the bound");

        age_mark(&net, &log.identifier, bound + SECOND).await?;
        net.resolve(&log.identifier).await?;
        assert!(reads() > before, "{tier:?}: no read past the bound");
    }
    Ok(())
}

/// §3.10.13 condition (a) and R12: a rotation only a source the walk did
/// not read to exhaustion served, on a paused clock, leaves the first
/// resolution `Inconclusive` with a chain above the held basis, and the read
/// does not settle under that basis: `Inconclusive`, and no `scp:svc:`
/// QUERY, so the record signed by the key the rotation retired is never
/// read.
///
/// Mutant: settle under the held basis whatever the settlement reports.
#[tokio::test(start_paused = true)]
async fn read_refuses_held_basis_after_unread_rotation() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    let rotated = log.clone().rotate(0x5a)?;
    source.clear();
    serve_log(&source, LISTED_A, &log, 0)?;
    serve_log(&source, LISTED_B, &log, 0)?;
    for _ in 0..20 {
        serve_log(&source, LISTED_C, &rotated, 0)?;
    }
    source.delay(LISTED_C, Duration::from_secs(29));
    let record = service_frame(&log, 0x41, &[OTHER])?;
    for url in LISTED {
        source.serve(url, service_routing(&log), record.clone());
    }
    let before = source.queries_at(service_routing(&log));
    let verdict = net.read_service_record(&log.identifier).await?;
    assert!(
        matches!(
            verdict,
            ServiceRecordVerdict::Inconclusive { exhausted: 0, .. }
        ),
        "{verdict:?}"
    );
    assert_eq!(source.queries_at(service_routing(&log)), before);
    Ok(())
}

/// §3.10.13 condition (b): a held basis whose cached instant is past the
/// contact tier's caching bound is not settled under, though no source
/// served a chain above it: `Inconclusive`, and no `scp:svc:` QUERY. The
/// lagging-fallback case within the bound is
/// `resolve_reaches_own_nodes_under_held_basis`.
///
/// Mutant: settle under the held basis at any age.
#[tokio::test]
async fn read_refuses_held_basis_past_tier_bound() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    source.clear();
    let record = service_frame(&log, 0x41, &[OTHER])?;
    for url in LISTED {
        source.serve(url, service_routing(&log), record.clone());
    }
    let mut stored = record_of(&net, &log.identifier).await?;
    stored.resolved_at = Some(at(SystemTime::now(), DAY + SECOND, true)?);
    verifier_store::store(&net.storage, &log.identifier, &stored).await?;
    let before = source.queries_at(service_routing(&log));
    let verdict = net.read_service_record(&log.identifier).await?;
    assert!(
        matches!(
            verdict,
            ServiceRecordVerdict::Inconclusive { exhausted: 0, .. }
        ),
        "{verdict:?}"
    );
    assert_eq!(source.queries_at(service_routing(&log)), before);
    Ok(())
}

/// A resolution with `verdict` that reached every listed URL, carries no
/// key state and served no chain above the held basis.
fn reached_listed(verdict: ResolutionVerdict) -> TestResult<Resolution> {
    let reached = LISTED
        .iter()
        .map(|url| NodeUrl::new(url))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Resolution {
        outcome: ResolutionOutcome {
            verdict,
            key_state: None,
            sources: ResolutionSources {
                nodes_reached: reached,
                exhausted: Vec::new(),
                unexhausted: Vec::new(),
                head_provenance: HeadProvenance::SingleNode,
            },
            residue: 0,
            unadopted_heads: Vec::new(),
        },
        served_above_basis: false,
    })
}

/// An `Inconclusive` verdict for events no source served.
const fn missing_events() -> ResolutionVerdict {
    ResolutionVerdict::Inconclusive {
        cause: InconclusiveCause::MissingEvents {
            range: SequenceRange {
                from: None,
                to: None,
            },
            failed_sources: Vec::new(),
        },
    }
}

/// §3.10.13: the read settles only where the verifier record it loads
/// under the record lock still holds the key state's head as its basis.
/// On a paused clock, while the held-basis read walks the record's
/// address, another call stores, under the lock, a resolution that adopted
/// a rotation; the read then settles nothing and returns `Inconclusive`
/// over the listed URLs the resolution reached, and the record stays as
/// that call stored it, its mark included.
///
/// Mutant: settle under the key state whatever basis the locked record
/// holds.
#[tokio::test(start_paused = true)]
async fn read_settles_nothing_after_basis_moves_mid_walk() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let net = with_record(&source, &log).await?;
    let rotated = log.clone().rotate(0x5b)?;
    let rotating = Source::default();
    for url in LISTED {
        serve_log(&rotating, url, &rotated, 0)?;
    }
    let other = listed_network(&rotating, store()).await?;
    other.resolve(&log.identifier).await?;
    let moved = record_of(&other, &log.identifier).await?;
    assert_eq!(
        moved.held.as_ref().map(|held| held.adopted),
        Some(scp_kel::AdoptedBasis::Accepted { head: rotated.head })
    );
    for url in LISTED {
        source.delay(url, Duration::from_secs(10));
    }
    let first = reached_listed(missing_events())?;
    let (verdict, stored) = tokio::join!(net.settle_record(&log.identifier, &first), async {
        tokio::time::sleep(SECOND).await;
        let _one = net.records.lock(&log.identifier).await;
        verifier_store::store(&net.storage, &log.identifier, &moved).await
    });
    stored?;
    assert_eq!(
        verdict?,
        ServiceRecordVerdict::Inconclusive {
            exhausted: 0,
            reached: 3
        }
    );
    assert_eq!(record_of(&net, &log.identifier).await?, moved);
    Ok(())
}

/// §17.3 of the persistence spec: `observe`'s merges hold to the retained
/// log's byte bound, so a union past it is `PersistFailed` before the pass
/// validates or writes anything, and a union at it keeps each distinct
/// unit once, the first slice's units first.
///
/// Mutant: merge without the bound.
#[test]
fn retained_log_merge_holds_to_byte_bound() {
    let (a, b): (&[u8], &[u8]) = (&[0x01; 4], &[0x02; 4]);
    assert_eq!(merged_within(&[a], &[a, b], 8), Ok(vec![a, b]));
    assert_eq!(
        merged_within(&[a], &[b], 7),
        Err(IdentityError::PersistFailed)
    );
}

/// §3.10.13: an `Invalid` resolution reads no record, though the verifier
/// holds an accepted basis within its bound: `Inconclusive` with the listed
/// URLs reached, and no `scp:svc:` QUERY. The same resolution read as
/// `Inconclusive` settles under the basis and adopts the held record.
///
/// Mutant: send `Invalid` to the held-basis read with `Discarded` and
/// `Inconclusive`.
#[tokio::test]
async fn invalid_resolution_reads_no_record() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let net = with_record(&source, &log).await?;
    let invalid = reached_listed(ResolutionVerdict::Invalid)?;
    let before = source.queries_at(service_routing(&log));
    assert_eq!(
        net.settle_record(&log.identifier, &invalid).await?,
        ServiceRecordVerdict::Inconclusive {
            exhausted: 0,
            reached: 3
        }
    );
    assert_eq!(source.queries_at(service_routing(&log)), before);
    let inconclusive = reached_listed(missing_events())?;
    let ServiceRecordVerdict::Adopted { record } =
        net.settle_record(&log.identifier, &inconclusive).await?
    else {
        return Err("the held basis did not settle the read".into());
    };
    assert_eq!(record.node_urls(), vec![NodeUrl::new(LISTED_A)?]);
    Ok(())
}

/// One identifier's record lock holds up no other identifier: while a task
/// holds `log`'s lock, another identifier's tier write and fork-report read
/// complete, a second take of `log`'s lock waits, and the table is empty
/// once every guard has dropped.
///
/// Mutant: one lock for every identifier.
#[tokio::test]
async fn record_lock_is_per_identifier() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let other = incept(0x60, 0x61, 0x62)?;
    let net = listed_network(&source, store()).await?;
    let held = net.records.lock(&log.identifier).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        net.set_contact_tier(&other.identifier, ContactTier::Inactive)
            .await?;
        net.take_fork_reports(&other.identifier).await
    })
    .await
    .map_err(|_| "another identifier waited on the held lock")??;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), net.records.lock(&log.identifier))
            .await
            .is_err()
    );
    drop(held);
    assert_eq!(net.records.in_use(), 0);
    Ok(())
}

// --- the walk deadline ------------------------------------------------------

/// R9's walk deadline, on a paused clock: a listed node answering each
/// two-blob page 29 s after it is asked, inside the page deadline, still
/// serving at `SOURCE_WALK_DEADLINE_SECS`, ends unexhausted there, and the
/// resolution settles once the deadline passes.
///
/// Mutant: drive each walk until it ends, with no walk deadline.
#[tokio::test(start_paused = true)]
async fn resolve_walk_deadline_ends_slow_source_unexhausted() -> TestResult {
    let walk_deadline = Duration::from_secs(scp_kel::constants::SOURCE_WALK_DEADLINE_SECS);
    let source = Source::default();
    let log = subject()?;
    serve_log(&source, LISTED_A, &log, 0)?;
    serve_log(&source, LISTED_B, &log, 0)?;
    for _ in 0..20 {
        serve_log(&source, LISTED_C, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    source.delay(LISTED_C, Duration::from_secs(29));
    let started = tokio::time::Instant::now();
    let outcome = net.resolve(&log.identifier).await?;
    let elapsed = started.elapsed();
    let slow = NodeUrl::new(LISTED_C)?;
    assert_eq!(outcome.sources.unexhausted, vec![slow.clone()]);
    assert!(!outcome.sources.exhausted.contains(&slow));
    assert!(outcome.sources.nodes_reached.contains(&slow));
    assert!(elapsed >= walk_deadline, "{elapsed:?}");
    assert!(
        elapsed < walk_deadline + Duration::from_secs(29),
        "{elapsed:?}"
    );
    Ok(())
}

// --- the cached return and the restart --------------------------------------

/// The cached return substitutes no provenance: a record that holds a set
/// and no provenance, which only a damaged record does, gives no cached
/// outcome.
///
/// Mutant: default the provenance to `SingleNode`.
#[tokio::test]
async fn cached_return_without_provenance_returns_nothing() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    let (net, cached_at) = resolved_once(&source, &log).await?;
    let mut record = record_of(&net, &log.identifier).await?;
    let held = record
        .held
        .as_ref()
        .ok_or("no held set")?
        .restore(&log.identifier)?;
    let now = at(cached_at, SECOND, false)?;
    assert!(cached_return(&record, Some(&held), now).is_some());
    record.provenance = None;
    assert!(cached_return(&record, Some(&held), now).is_none());
    Ok(())
}

/// Criterion 19: a resolution retains two suffixes tied at sequence 2 and
/// persists the contest; a later rollover at sequence 1, which forks below
/// the suffixes' fork, is adopted with both suffixes kept; a restart
/// restores the adoption, the suffixes in the order the resolver first
/// observed each, and the baseline from the held units.
///
/// Mutant: restore the suffixes sorted by head.
#[tokio::test]
async fn resolve_restart_after_fork_below_retained_suffixes() -> TestResult {
    let source = Source::default();
    let inception = subject()?;
    let base = inception.clone().rotate(0x43)?;
    let (a, b) = tied(&base)?;
    for url in LISTED {
        serve_log(&source, url, &base, 0)?;
        serve_log(&source, url, &a, 2)?;
        serve_log(&source, url, &b, 2)?;
    }
    let store = store();
    let net = listed_network(&source, Arc::clone(&store)).await?;
    let first = net.resolve(&base.identifier).await?;
    let ResolutionVerdict::Contested {
        shared_prefix_head, ..
    } = &first.verdict
    else {
        return Err(format!("not contested: {:?}", first.verdict).into());
    };
    assert_eq!(*shared_prefix_head, base.head);
    let (_, contested) = held_set(&net, &base.identifier).await?;
    let observed: Vec<[u8; 32]> = contested
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    let mut heads = vec![a.head, b.head];
    heads.sort_unstable();
    let mut sorted = observed.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, heads);

    let rolled = inception.clone().rollover(0x53)?;
    for url in LISTED {
        serve_log(&source, url, &rolled, 1)?;
    }
    let adopted = net.resolve(&base.identifier).await?;
    assert_eq!(
        adopted.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert!(adopted.unadopted_heads.contains(&a.head));
    assert!(adopted.unadopted_heads.contains(&b.head));
    drop(net);
    let again = restarted(&source, store).await?;
    let (verdict, held) = held_set(&again, &base.identifier).await?;
    assert_eq!(verdict, adopted.verdict);
    assert_eq!(held.basis().chain().head_digest(), rolled.head);
    let kept: Vec<[u8; 32]> = held
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    assert_eq!(kept, observed);
    assert_eq!(
        held.persisted().units.first().map(|unit| unit.to_vec()),
        inception.units().first().cloned()
    );
    Ok(())
}

/// §3.10.2: an operator of the held record's operator set is read at the
/// pointer's bootstrap URL too, and that URL counts toward no floor. The
/// bootstrap node alone serves the operator's log, so the resolution sends
/// it a QUERY and stays below the floor with no listed source exhausted.
///
/// Mutants: `query` passes no bootstrap URL for an operator; the bootstrap
/// URL joins `listed`.
#[tokio::test]
async fn operator_resolution_queries_bootstrap_counts_none() -> TestResult {
    let source = Source::default();
    let net = listed_network(&source, store()).await?;
    let a = op(0x10)?;
    let routing = routing_id(RoutingKind::KeyEvents, &a.id());
    let before = source.queries_to(NODE, routing);
    let outcome = net.resolve(&a.id()).await?;
    assert!(source.queries_to(NODE, routing) > before);
    assert!(
        matches!(
            outcome.verdict,
            ResolutionVerdict::Inconclusive {
                cause: InconclusiveCause::BelowFloor { exhausted: 0, .. }
            }
        ),
        "{:?}",
        outcome.verdict
    );
    Ok(())
}

/// §3.10.2: an identity outside the held record's operator set is never
/// read at a bootstrap URL, even where the bootstrap node serves its log.
///
/// Mutant: `query` passes the bootstrap URLs for every identity.
#[tokio::test]
async fn non_operator_resolution_sends_no_query_to_bootstrap() -> TestResult {
    let source = Source::default();
    let log = subject()?;
    serve_log(&source, NODE, &log, 0)?;
    for url in LISTED {
        serve_log(&source, url, &log, 0)?;
    }
    let net = listed_network(&source, store()).await?;
    net.resolve(&log.identifier).await?;
    assert_eq!(
        source.queries_to(NODE, routing_id(RoutingKind::KeyEvents, &log.identifier)),
        0
    );
    Ok(())
}
