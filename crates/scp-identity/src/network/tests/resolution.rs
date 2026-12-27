//! `resolve`, the verifier record, the cached key state and its tiers, fork
//! reports and the retained log over a scripted node set
//! (`03-identity.md` §3.10.4, §3.10.10; `09-security-model.md` §9.7.4.2
//! R9, R10, R14, §9.7.4.3, §9.10.7). The node-level criteria run against
//! `AdversarialNode` in scp-testing's `identity_resolve` test.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use scp_kel::{ResolutionVerdict, TieClass};
use scp_platform::PlatformError;
use scp_protocol::node::HeadProvenance;

use super::super::observe::{encode_log, log_key};
use super::super::resolve::cached_return;
use super::super::verifier_store::{self, ContactTier, VerifierRecord};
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
    net.refresh_node_list().await?;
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
    assert!(outcome.sources.unexhausted.is_empty());
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::FloorRead);
    assert_eq!(outcome.residue, 0);
    assert!(outcome.unadopted_heads.is_empty());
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

    let before = net
        .held_resolution(&log.identifier)
        .await?
        .ok_or("nothing held")?;
    let observed: Vec<[u8; 32]> = before
        .retention
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    drop(net);
    let again = restarted(&source, Arc::clone(&store)).await?;
    let held = again
        .held_resolution(&log.identifier)
        .await?
        .ok_or("nothing restored")?;
    assert_eq!(held.verdict, first.verdict);
    let restored: Vec<[u8; 32]> = held
        .retention
        .persisted()
        .suffixes
        .iter()
        .map(|suffix| suffix.head)
        .collect();
    assert_eq!(restored, observed);
    let mut sorted = restored.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, heads);
    assert_eq!(held.retention.basis().chain().head_digest(), log.head);
    assert_eq!(
        held.retention.persisted().units,
        before.retention.persisted().units
    );
    assert_eq!(
        held.retention
            .persisted()
            .units
            .first()
            .map(|unit| unit.to_vec()),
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
    let held = third
        .held_resolution(&log.identifier)
        .await?
        .ok_or("nothing restored")?;
    assert_eq!(held.verdict, adopted.verdict);
    assert_eq!(held.retention.basis().chain().head_digest(), rolled.head);
    let kept: Vec<[u8; 32]> = held
        .retention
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
    assert!(outcome.sources.nodes_reached.is_empty());
    assert!(outcome.sources.exhausted.is_empty());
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

/// The capture dispatcher and a second, both live before any callsite of
/// this module registers, so each thread's default decides what is
/// recorded (as `republish.rs` does).
static CAPTURE: std::sync::LazyLock<[tracing::Dispatch; 2]> = std::sync::LazyLock::new(|| {
    [
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(ThreadBuf)
                .with_ansi(false)
                .finish(),
        ),
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
    ]
});

thread_local! {
    static CAPTURED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct ThreadBuf;

impl std::io::Write for ThreadBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with_borrow_mut(|captured| captured.extend_from_slice(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadBuf {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        Self
    }
}

/// Criterion 7: the stale cached return writes a warning log.
///
/// Mutant: delete the `warn!`.
#[tokio::test(flavor = "current_thread")]
async fn resolve_cached_return_logs_warning() -> TestResult {
    let [capture, _] = &*CAPTURE;
    let source = Source::default();
    let log = subject()?;
    let (net, _) = resolved_once(&source, &log).await?;
    for url in LISTED {
        source.silence(url);
    }
    CAPTURED.with_borrow_mut(Vec::clear);
    let outcome = {
        let _guard = tracing::dispatcher::set_default(capture);
        net.resolve(&log.identifier).await?
    };
    assert_eq!(outcome.verdict, ResolutionVerdict::Confirmed);
    let text = CAPTURED.with_borrow(|captured| String::from_utf8_lossy(captured).into_owned());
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
    assert!(net.take_fork_reports(&log.identifier).await?.is_empty());
    net.resolve(&log.identifier).await?;
    assert!(net.take_fork_reports(&log.identifier).await?.is_empty());
    drop(net);
    let again = restarted(&source, store).await?;
    again.resolve(&log.identifier).await?;
    assert!(again.take_fork_reports(&log.identifier).await?.is_empty());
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
    assert!(net.take_fork_reports(&log.identifier).await?.is_empty());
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
