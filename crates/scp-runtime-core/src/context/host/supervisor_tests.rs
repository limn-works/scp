#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Tests of the context host's runtime, over real sealed stores opened
//! through host custody (`testing::TestStoreHost`) and a recording domain.
//! `scp-runtime-lifecycle` tests the production domain.
//!
//! A test that waits awaits an event or a probe under a `timeout` that is
//! only an upper bound, or runs on a paused clock; none sleeps.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use futures::FutureExt;
use tokio::sync::{Notify, broadcast, oneshot, watch};

use super::ObjectKind;
use super::actor::{self, NoAnswer};
use super::commands::RunningContextCommand;
use super::supervisor::{ExitReport, RESPAWN_BOUND, await_exit};
use super::testing::{ReopenAs, TestReopen, TestStoreHost};
use super::*;
use crate::context::actor::handle::REPLY_TIMEOUT;
use crate::context::store::{ProbeClose, StoreProbe};
use crate::context::supervisor::ACTOR_MAILBOX_CAPACITY;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;

const GENESIS_A: [u8; 32] = [0xa1; 32];
const GENESIS_B: [u8; 32] = [0xb2; 32];
const GENESIS_C: [u8; 32] = [0xc3; 32];
const GENESIS_D: [u8; 32] = [0xd4; 32];

/// The input of every start through the fixture.
const START_INPUT: u64 = 7;
/// The `Resume` input the test reopen builds; the domain answers it with
/// its `on_resume` behaviour.
const RESUME_INPUT: u64 = 99;
/// An input the domain always refuses.
const REFUSE_INPUT: u64 = 13;
/// An input at which the domain's start always panics.
const PANIC_INPUT: u64 = 21;

/// The object the recording domain writes at start.
const STARTED_NAME: &str = "recorded/start";

/// The upper bound on every wait for an event or a probe.
const BOUND: Duration = Duration::from_secs(10);

/// The recording domain's start refusal.
#[derive(Debug, thiserror::Error)]
enum TestRefusal {
    /// The domain refused.
    #[error("the recording domain refused the start")]
    Refused,
    /// A store operation failed, the test reopen's included.
    #[error("the recording domain's store failed: {0}")]
    Store(#[from] ContextStoreError),
}

/// A gate a domain method waits at: it notifies `entered`, then waits for
/// `release`.
#[derive(Default)]
struct Gate {
    entered: Notify,
    release: Notify,
}

impl Gate {
    async fn pass(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

/// What the recording domain's `start` does after its gate.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OnStart {
    /// Writes [`STARTED_NAME`] and starts.
    #[default]
    Write,
    /// Refuses with [`TestRefusal::Refused`].
    Refuse,
    /// Panics.
    Panic,
}

/// What the recording domain's `flush` does after its gate.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OnFlush {
    /// Succeeds.
    #[default]
    Succeed,
    /// Fails with `StoreClosed`.
    Fail,
    /// Panics.
    Panic,
}

/// Records each start, the input it took and the task it ran on, and each
/// flush; each method waits at its gate when it has one (a `Resume` start
/// at its resume gate too), then does what its behaviour says. A start's behaviour is `on_resume` for [`RESUME_INPUT`],
/// a refusal for [`REFUSE_INPUT`], a panic for [`PANIC_INPUT`], and
/// `on_start` for any other input.
#[derive(Default)]
struct RecordingDomain {
    starts: AtomicUsize,
    last_input: AtomicU64,
    start_tasks: RwLock<Vec<Option<tokio::task::Id>>>,
    on_start: OnStart,
    on_resume: OnStart,
    start_gate: Option<Arc<Gate>>,
    /// A gate only a start with [`RESUME_INPUT`] waits at.
    resume_gate: Option<Arc<Gate>>,
    flushes: AtomicUsize,
    on_flush: OnFlush,
    flush_gate: Option<Arc<Gate>>,
}

#[async_trait]
impl RunningContextDomain for RecordingDomain {
    type Input = u64;
    type StartRefusal = TestRefusal;

    async fn start(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
        input: u64,
    ) -> Result<(), TestRefusal> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.last_input.store(input, Ordering::SeqCst);
        self.start_tasks
            .write()
            .expect("start task record")
            .push(tokio::task::try_id());
        assert_eq!(deps.genesis_hash(), state.genesis_hash());
        if let Some(gate) = &self.start_gate {
            gate.pass().await;
        }
        if input == RESUME_INPUT
            && let Some(gate) = &self.resume_gate
        {
            gate.pass().await;
        }
        let behaviour = match input {
            RESUME_INPUT => self.on_resume,
            REFUSE_INPUT => OnStart::Refuse,
            PANIC_INPUT => OnStart::Panic,
            _ => self.on_start,
        };
        match behaviour {
            OnStart::Panic => panic!("recording domain panics at start"),
            OnStart::Refuse => return Err(TestRefusal::Refused),
            OnStart::Write => {}
        }
        Ok(deps
            .put(ObjectKind::Snapshot, STARTED_NAME, b"started")
            .await?)
    }

    async fn flush(
        &self,
        _deps: &mut RunningContextDeps,
        _state: &mut RunningContextState,
    ) -> Result<(), ContextStoreError> {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.flush_gate {
            gate.pass().await;
        }
        match self.on_flush {
            OnFlush::Panic => panic!("recording domain panics at flush"),
            OnFlush::Fail => Err(ContextStoreError::StoreClosed),
            OnFlush::Succeed => Ok(()),
        }
    }
}

type Host = ContextHostSupervisor<RecordingDomain>;

struct Fixture {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    custody: Arc<TestStoreHost>,
    clock: Arc<scp_clock::TestClock>,
    reopen: Arc<TestReopen<RecordingDomain>>,
    domain: Arc<RecordingDomain>,
    host: Arc<Host>,
    events: broadcast::Receiver<HostEvent>,
}

impl Fixture {
    async fn new(domain: RecordingDomain) -> Result<Self, BoxError> {
        let dir = tempfile::tempdir()?;
        let domain = Arc::new(domain);
        let custody =
            Arc::new(TestStoreHost::new(scp_sqlite_pools::ConnectionFence::new()?).await?);
        let clock = Arc::new(scp_clock::TestClock::new(1_000_000));
        let reopen = Arc::new(TestReopen::new(Arc::clone(&custody), |_| RESUME_INPUT));
        let (events_tx, events) = broadcast::channel(64);
        let host = ContextHostSupervisor::new(ContextHostSupervisorConfig {
            clock: Arc::clone(&clock) as Arc<dyn scp_clock::Clock>,
            domain: Arc::clone(&domain),
            reopen: Arc::clone(&reopen) as Arc<dyn RunningContextReopen<RecordingDomain>>,
            events: events_tx,
        });
        Ok(Self {
            dir: dir.path().to_path_buf(),
            _dir: dir,
            custody,
            clock,
            reopen,
            domain,
            host,
            events,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Creates a store, and registers it as the one a respawn of
    /// `genesis_hash` reopens.
    async fn store(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, BoxError> {
        let store = self.custody.create(&self.path(file), genesis_hash).await?;
        self.reopen.register(
            genesis_hash,
            ReopenAs {
                path: self.path(file),
                genesis_hash,
                close: ProbeClose::Real,
            },
        );
        Ok(store)
    }

    /// Panics the running context's actor through the test command.
    async fn crash(&self, genesis_hash: [u8; 32]) -> Result<(), BoxError> {
        let inbox = self.host.inbox_for_test(&genesis_hash).ok_or("live")?;
        inbox
            .send(RunningContextCommand::RunForTest(Box::new(|| {
                panic!("induced crash");
            })))
            .await
            .map_err(|_| "actor takes commands")?;
        Ok(())
    }

    /// Starts `file` with `input`.
    async fn start_with(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
        input: u64,
    ) -> Result<Result<StartedContext, HostStartError<TestRefusal>>, BoxError> {
        let store = self.store(file, genesis_hash).await?;
        Ok(self
            .host
            .dispatch_start_context(RunningContextStart { store, input })
            .await)
    }

    /// A store, probed.
    async fn probed(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
        close: ProbeClose,
    ) -> Result<(ContextSealedStorage, StoreProbe), BoxError> {
        let mut store = self.store(file, genesis_hash).await?;
        let probe = store.probe_for_test(close);
        Ok((store, probe))
    }

    async fn start_store(
        &self,
        store: ContextSealedStorage,
    ) -> Result<StartedContext, HostStartError<TestRefusal>> {
        self.host
            .dispatch_start_context(RunningContextStart {
                store,
                input: START_INPUT,
            })
            .await
    }

    async fn start(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
    ) -> Result<Result<StartedContext, HostStartError<TestRefusal>>, BoxError> {
        let store = self.store(file, genesis_hash).await?;
        Ok(self.start_store(store).await)
    }

    async fn next_event(&mut self) -> Result<HostEvent, BoxError> {
        Ok(tokio::time::timeout(BOUND, self.events.recv()).await??)
    }

    fn assert_no_event(&mut self) {
        assert!(
            matches!(
                self.events.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            ),
            "no further event"
        );
    }

    async fn drain(&self) -> HostDrain {
        self.host
            .drain_with_deadline(tokio::time::Instant::now() + BOUND, |_| {})
            .await
    }
}

/// Polls `future` once, then spawns it. A dispatch claims its context
/// before its first await, so once this returns the claim is made: the
/// caller can release a gate knowing the claim precedes the actor's exit.
async fn spawn_after_first_poll<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut future = Box::pin(future);
    assert!(
        futures::poll!(&mut future).is_pending(),
        "the dispatch waits for the actor"
    );
    tokio::spawn(future)
}

/// Whether the probe already reports a close, without waiting.
fn closed_already(probe: &mut StoreProbe) -> bool {
    probe.close_ran().now_or_never() == Some(true)
}

async fn close_ran(probe: &mut StoreProbe) -> Result<bool, BoxError> {
    Ok(tokio::time::timeout(BOUND, probe.close_ran()).await?)
}

/// Start runs the domain's `start` on the actor's task with the start's
/// input, over the store the start handed it, registers the context under
/// the store's genesis hash, and reports `Started`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_runs_domain_start_in_actor() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    let started = fx.start("a.db", GENESIS_A).await??;
    assert_eq!(
        started,
        StartedContext {
            genesis_hash: GENESIS_A
        }
    );
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 1);
    assert_eq!(fx.domain.last_input.load(Ordering::SeqCst), START_INPUT);
    assert_eq!(fx.host.running_count(), 1);

    let tasks = fx.domain.start_tasks.read().expect("record").clone();
    assert_eq!(tasks.len(), 1);
    assert!(tasks[0].is_some(), "start ran on a spawned task");
    assert_ne!(
        tasks[0],
        tokio::task::try_id(),
        "start ran off the caller's task"
    );

    // The domain wrote through the store the start handed the actor.
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    let mut reopened = fx.custody.open(&fx.path("a.db"), GENESIS_A).await?;
    assert_eq!(
        reopened
            .get(ObjectKind::Snapshot, STARTED_NAME)
            .await?
            .as_deref()
            .map(Vec::as_slice),
        Some(b"started".as_slice())
    );
    Ok(())
}

/// A second start of a running genesis hash is refused before an actor:
/// it runs no domain start, ends the refused store, and reports no event;
/// over a store whose close fails it returns `RefusedAndNotClosed` with the
/// lock released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_start_refuses_already_running() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("first.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));

    let (store, mut probe) = fx.probed("second.db", GENESIS_A, ProbeClose::Real).await?;
    let second = fx.start_store(store).await;
    assert!(
        matches!(
            second,
            Err(HostStartError::AlreadyRunning { genesis_hash }) if genesis_hash == GENESIS_A
        ),
        "{second:?}"
    );
    assert!(closed_already(&mut probe), "the refused store closed");
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 1);
    assert_eq!(fx.host.running_count(), 1);
    fx.assert_no_event();

    let (store, mut probe) = fx.probed("third.db", GENESIS_A, ProbeClose::Fail).await?;
    let third = fx.start_store(store).await;
    assert!(
        matches!(
            &third,
            Err(HostStartError::RefusedAndNotClosed {
                refusal: Refusal::AlreadyRunning { genesis_hash },
                error,
                lock: StoreLock::Released,
            }) if *genesis_hash == GENESIS_A
                && matches!(**error, ContextStoreError::WalNotTruncated { .. })
        ),
        "{third:?}"
    );
    assert!(closed_already(&mut probe));
    fx.assert_no_event();

    // The first context still runs and stops.
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

/// A start after the drain began is refused before an actor with
/// `HostShutDown`: the refused store closed and no event is reported; over a
/// store whose close fails it returns `RefusedAndNotClosed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_after_drain_is_refused_and_closes_its_store() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    assert!(matches!(
        fx.drain().await,
        HostDrain::Finished(DrainReport { failures }) if failures.is_empty()
    ));

    let (store, mut probe) = fx.probed("late.db", GENESIS_A, ProbeClose::Real).await?;
    let late = fx.start_store(store).await;
    assert!(
        matches!(late, Err(HostStartError::HostShutDown)),
        "{late:?}"
    );
    assert!(closed_already(&mut probe));

    let (store, mut probe) = fx.probed("later.db", GENESIS_B, ProbeClose::Fail).await?;
    let later = fx.start_store(store).await;
    assert!(
        matches!(
            later,
            Err(HostStartError::RefusedAndNotClosed {
                refusal: Refusal::HostShutDown,
                lock: StoreLock::Released,
                ..
            })
        ),
        "{later:?}"
    );
    assert!(closed_already(&mut probe));
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 0);
    fx.assert_no_event();
    Ok(())
}

/// A stop flushes, closes the store before it reports `StoppedByHost`, and
/// leaves no entry; a second stop finds nothing running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_closes_store_before_stopped_by_host() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    fx.start_store(store).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));

    let stop = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    });
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    assert!(
        closed_already(&mut probe),
        "the close ran before StoppedByHost"
    );
    tokio::time::timeout(BOUND, stop).await???;
    assert_eq!(fx.domain.flushes.load(Ordering::SeqCst), 1);
    assert_eq!(fx.host.running_count(), 0);
    fx.custody.open(&fx.path("a.db"), GENESIS_A).await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    fx.assert_no_event();
    Ok(())
}

/// A stop whose close fails returns `StopFailed { step: Close }` with the
/// lock released, reports `StopFailed` and no `StoppedByHost`, and leaves no
/// entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_close_returns_stop_failed() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Fail).await?;
    fx.start_store(store).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));

    let stopped = fx.host.dispatch_stop_context(GENESIS_A).await;
    assert!(
        matches!(
            &stopped,
            Err(HostError::StopFailed {
                step: StopStep::Close,
                error,
                lock: StoreLock::Released,
            }) if matches!(**error, ContextStoreError::WalNotTruncated { .. })
        ),
        "{stopped:?}"
    );
    assert!(close_ran(&mut probe).await?);
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StopFailed {
            genesis_hash: GENESIS_A,
            step: StopStep::Close,
            lock: StoreLock::Released,
        }
    );
    fx.assert_no_event();
    // The connection closed after the failed close, so the file opens.
    fx.custody.open(&fx.path("a.db"), GENESIS_A).await?;
    Ok(())
}

/// A stop whose flush fails returns `StopFailed { step: Flush }`, and the
/// store's close still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_flush_still_closes_the_store() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        on_flush: OnFlush::Fail,
        ..RecordingDomain::default()
    })
    .await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    fx.start_store(store).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));

    let stopped = fx.host.dispatch_stop_context(GENESIS_A).await;
    assert!(
        matches!(
            &stopped,
            Err(HostError::StopFailed {
                step: StopStep::Flush,
                lock: StoreLock::Released,
                ..
            })
        ),
        "{stopped:?}"
    );
    assert!(
        close_ran(&mut probe).await?,
        "the close ran after the flush failed"
    );
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StopFailed {
            genesis_hash: GENESIS_A,
            step: StopStep::Flush,
            lock: StoreLock::Released,
        }
    );
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// A start the domain refuses returns `Refused`, the actor closes the
/// store, the channel carries `StartRefused` alone, and no entry is left;
/// over a store whose close fails it returns `RefusedAndNotClosed` with the
/// domain's refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_start_closes_the_store_and_reports_start_refused() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        on_start: OnStart::Refuse,
        ..RecordingDomain::default()
    })
    .await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    let refused = fx.start_store(store).await;
    assert!(
        matches!(refused, Err(HostStartError::Refused(TestRefusal::Refused))),
        "{refused:?}"
    );
    assert!(closed_already(&mut probe));
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StartRefused {
            genesis_hash: GENESIS_A
        }
    );
    fx.assert_no_event();

    let (store, mut probe) = fx.probed("b.db", GENESIS_B, ProbeClose::Fail).await?;
    let refused = fx.start_store(store).await;
    assert!(
        matches!(
            refused,
            Err(HostStartError::RefusedAndNotClosed {
                refusal: Refusal::Domain(TestRefusal::Refused),
                lock: StoreLock::Released,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(closed_already(&mut probe));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StartRefused {
            genesis_hash: GENESIS_B
        }
    );
    fx.assert_no_event();
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// Dropping the host while a context runs drops the actor's stop signal:
/// the actor ends its store, and the watchdog reports `ActorExited` after
/// that, so the store's file opens again once the event arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_host_ends_a_running_store() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    fx.start_store(store).await?;
    let Fixture {
        host,
        custody,
        domain,
        _dir,
        dir,
        mut events,
        ..
    } = fx;
    assert!(matches!(
        tokio::time::timeout(BOUND, events.recv()).await??,
        HostEvent::Started { .. }
    ));
    drop(host);
    // The exit event is sent once the actor's task returned, after its
    // store ended.
    assert_eq!(
        tokio::time::timeout(BOUND, events.recv()).await??,
        HostEvent::ActorExited {
            genesis_hash: GENESIS_A,
            panicked: false
        }
    );
    assert!(closed_already(&mut probe), "the actor ended its store");
    assert_eq!(domain.flushes.load(Ordering::SeqCst), 1);
    // The close released the file.
    custody.open(&dir.join("a.db"), GENESIS_A).await?;
    Ok(())
}

/// A stop and a refused start each return with no registry entry left, on
/// every one of 100 runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_and_refused_start_leave_no_entry() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    let path = fx.path("a.db");
    fx.custody.create(&path, GENESIS_A).await?.end().await;
    for run in 0..100 {
        let store = fx.custody.open(&path, GENESIS_A).await?;
        fx.start_store(store).await?;
        fx.host.dispatch_stop_context(GENESIS_A).await?;
        assert_eq!(fx.host.running_count(), 0, "after stop {run}");
    }

    let refusing = Fixture::new(RecordingDomain {
        on_start: OnStart::Refuse,
        ..RecordingDomain::default()
    })
    .await?;
    let path = refusing.path("b.db");
    refusing.custody.create(&path, GENESIS_B).await?.end().await;
    for run in 0..100 {
        let store = refusing.custody.open(&path, GENESIS_B).await?;
        assert!(matches!(
            refusing.start_store(store).await,
            Err(HostStartError::Refused(TestRefusal::Refused))
        ));
        assert_eq!(refusing.host.running_count(), 0, "after refusal {run}");
    }
    Ok(())
}

/// An exit of registration N delivered after registration N+1 of the same
/// genesis hash registered leaves N+1 registered, and N+1 still stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_exit_of_an_earlier_registration_keeps_the_later_one() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("first.db", GENESIS_A).await??;
    let first = fx.host.instance_for_test(&GENESIS_A).ok_or("registered")?;
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    fx.start("second.db", GENESIS_A).await??;
    let second = fx.host.instance_for_test(&GENESIS_A).ok_or("registered")?;
    assert_ne!(first, second);

    fx.host
        .on_exit(GENESIS_A, first, ExitReport::Stopped(Ok(())));
    assert_eq!(fx.host.instance_for_test(&GENESIS_A), Some(second));
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// The drain awaits every task the host tracks, after every context's
/// outcome: with one tracked task held, a drain with no running context
/// returns `TimedOut` with nothing pending once its deadline passes, and
/// `on_late` receives a report with no failure once the task ends.
#[tokio::test(start_paused = true)]
async fn drain_awaits_every_tracked_task() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    let release = Arc::new(Notify::new());
    fx.host.spawn_tracked_for_test({
        let release = Arc::clone(&release);
        async move { release.notified().await }
    });
    let (late_tx, late_rx) = oneshot::channel();
    let report = fx
        .host
        .drain_with_deadline(tokio::time::Instant::now() + BOUND, move |late| {
            let _no_reader = late_tx.send(late.is_ok_and(|report| report.failures.is_empty()));
        })
        .await;
    assert!(
        matches!(
            &report,
            HostDrain::TimedOut { failures, pending } if failures.is_empty() && pending.is_empty()
        ),
        "{report:?}"
    );
    release.notify_one();
    assert!(late_rx.await?, "the late report has no failure");
    Ok(())
}

/// A drain whose deadline passes while a flush waits returns `TimedOut`
/// with that context pending; once the flush is released, `on_late`
/// receives a report with no failure.
#[tokio::test(start_paused = true)]
async fn drain_deadline_reports_pending_then_late_report() -> TestResult {
    let gate = Arc::new(Gate::default());
    let fx = Fixture::new(RecordingDomain {
        flush_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    fx.start_store(store).await?;

    let (late_tx, late_rx) = oneshot::channel();
    let drained = fx
        .host
        .drain_with_deadline(
            tokio::time::Instant::now() + Duration::from_secs(5),
            move |report| {
                let _ = late_tx.send(report);
            },
        )
        .await;
    assert!(
        matches!(
            &drained,
            HostDrain::TimedOut { failures, pending }
                if failures.is_empty() && pending == &vec![GENESIS_A]
        ),
        "{drained:?}"
    );
    assert!(!closed_already(&mut probe), "the flush still waits");

    gate.release.notify_one();
    let late = late_rx.await?;
    assert!(
        matches!(&late, Ok(DrainReport { failures }) if failures.is_empty()),
        "{late:?}"
    );
    assert!(closed_already(&mut probe));
    Ok(())
}

/// Drain stops every running context, closes each store, leaves the
/// registry empty, and reports no failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_stops_every_context() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    let (store_a, mut probe_a) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    let (store_b, mut probe_b) = fx.probed("b.db", GENESIS_B, ProbeClose::Real).await?;
    fx.start_store(store_a).await?;
    fx.start_store(store_b).await?;
    assert_eq!(fx.host.running_count(), 2);

    assert!(matches!(
        fx.drain().await,
        HostDrain::Finished(DrainReport { failures }) if failures.is_empty()
    ));
    assert!(closed_already(&mut probe_a));
    assert!(closed_already(&mut probe_b));
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// A drain lists each context whose stop failed, and leaves the registry
/// empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_reports_a_failed_stop() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    let (store, _probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Fail).await?;
    fx.start_store(store).await?;
    fx.start("b.db", GENESIS_B).await??;
    let HostDrain::Finished(report) = fx.drain().await else {
        panic!("the drain finished");
    };
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].0, GENESIS_A);
    assert!(matches!(
        report.failures[0].1,
        HostError::StopFailed {
            step: StopStep::Close,
            ..
        }
    ));
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// Two concurrent stops of one context send one `Stop` and both return
/// `Ok`; a stop beside a drain returns `Ok` and the drain reports no
/// failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_stops_and_drain_share_one_outcome() -> TestResult {
    let gate = Arc::new(Gate::default());
    let fx = Fixture::new(RecordingDomain {
        flush_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    fx.start("a.db", GENESIS_A).await??;
    let first = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    });
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    let second = spawn_after_first_poll({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    })
    .await;
    gate.release.notify_one();
    tokio::time::timeout(BOUND, first).await???;
    tokio::time::timeout(BOUND, second).await???;
    assert_eq!(fx.domain.flushes.load(Ordering::SeqCst), 1, "one Stop ran");

    fx.start("b.db", GENESIS_B).await??;
    let stop = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_B).await }
    });
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    let drain = spawn_after_first_poll({
        let host = Arc::clone(&fx.host);
        async move {
            host.drain_with_deadline(tokio::time::Instant::now() + BOUND, |_| {})
                .await
        }
    })
    .await;
    gate.release.notify_one();
    tokio::time::timeout(BOUND, stop).await???;
    assert!(matches!(
        tokio::time::timeout(BOUND, drain).await??,
        HostDrain::Finished(DrainReport { failures }) if failures.is_empty()
    ));
    assert_eq!(fx.domain.flushes.load(Ordering::SeqCst), 2);
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// A flush that panics: both concurrent stoppers get `ActorGone`, the
/// channel carries `ActorExited { panicked: true }`, and the reopen is never
/// called, because a panic after `Stop` is no crash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panicking_flush_gives_every_stopper_actor_gone() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        flush_gate: Some(Arc::clone(&gate)),
        on_flush: OnFlush::Panic,
        ..RecordingDomain::default()
    })
    .await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let first = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    });
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    let second = spawn_after_first_poll({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    })
    .await;
    gate.release.notify_one();
    assert!(matches!(
        tokio::time::timeout(BOUND, first).await??,
        Err(HostError::ActorGone)
    ));
    assert!(matches!(
        tokio::time::timeout(BOUND, second).await??,
        Err(HostError::ActorGone)
    ));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::ActorExited {
            genesis_hash: GENESIS_A,
            panicked: true
        }
    );
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(fx.reopen.calls(), 0);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), None);
    fx.assert_no_event();
    Ok(())
}

/// A start whose domain panics returns `ActorGone`, leaves no entry, and is
/// reported as `ActorExited { panicked: true }`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panicking_start_returns_actor_gone() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        on_start: OnStart::Panic,
        ..RecordingDomain::default()
    })
    .await?;
    let outcome = fx.start("a.db", GENESIS_A).await?;
    assert!(
        matches!(outcome, Err(HostStartError::ActorGone)),
        "{outcome:?}"
    );
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(
        fx.next_event().await?,
        HostEvent::ActorExited {
            genesis_hash: GENESIS_A,
            panicked: true
        }
    );
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    // A panic before the start completed is no crash.
    assert_eq!(fx.reopen.calls(), 0);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), None);
    Ok(())
}

/// A start and a stop of one context queued together produce `Started`,
/// then `StoppedByHost`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_and_stop_queued_together_report_in_order() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        start_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    let store = fx.store("a.db", GENESIS_A).await?;
    let start = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move {
            host.dispatch_start_context(RunningContextStart { store, input: 1 })
                .await
        }
    });
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    let stop = spawn_after_first_poll({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    })
    .await;
    gate.release.notify_one();
    tokio::time::timeout(BOUND, start).await???;
    tokio::time::timeout(BOUND, stop).await???;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    fx.assert_no_event();
    Ok(())
}

/// While a running context runs, its store file is open in its actor; a
/// second open of the same file is refused with `StoreInUse`, and after the
/// stop the file opens again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reopen_while_running_is_refused() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    let second = fx.custody.open(&fx.path("a.db"), GENESIS_A).await;
    assert!(
        matches!(second, Err(ContextStoreError::StoreInUse)),
        "a running context's store opens once: {second:?}"
    );
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    fx.custody.open(&fx.path("a.db"), GENESIS_A).await?;
    Ok(())
}

/// The delivery mappings: a reply or a publication that does not arrive
/// within the reply timeout is `Late`, and one whose sender dropped is
/// `Dropped`.
#[tokio::test(start_paused = true)]
async fn delivery_mappings() -> TestResult {
    let (reply, answer) = oneshot::channel::<()>();
    let asked = tokio::time::Instant::now();
    assert_eq!(actor::await_reply(answer).await, Err(NoAnswer::Late));
    assert!(asked.elapsed() >= REPLY_TIMEOUT);
    drop(reply);
    let (reply, answer) = oneshot::channel::<()>();
    drop(reply);
    assert_eq!(actor::await_reply(answer).await, Err(NoAnswer::Dropped));

    let (published, mut exit) = watch::channel(None);
    assert!(matches!(await_exit(&mut exit).await, Err(NoAnswer::Late)));
    drop(published);
    assert!(matches!(
        await_exit(&mut exit).await,
        Err(NoAnswer::Dropped)
    ));
    let (published, mut exit) = watch::channel(None);
    published.send_replace(Some(ExitReport::Stopped(Ok(()))));
    assert!(matches!(
        await_exit(&mut exit).await,
        Ok(ExitReport::Stopped(Ok(())))
    ));
    Ok(())
}

/// Fills the mailbox of `genesis_hash`'s actor with test commands that each
/// count a run in `ran`, while the actor waits in its start.
fn fill_mailbox(fx: &Fixture, genesis_hash: [u8; 32], ran: &Arc<AtomicUsize>) -> TestResult {
    let inbox = fx.host.inbox_for_test(&genesis_hash).ok_or("registered")?;
    for _ in 0..ACTOR_MAILBOX_CAPACITY {
        let ran = Arc::clone(ran);
        inbox
            .try_send(RunningContextCommand::RunForTest(Box::new(move || {
                ran.fetch_add(1, Ordering::SeqCst);
            })))
            .map_err(|_| "mailbox has room")?;
    }
    assert!(
        inbox
            .try_send(RunningContextCommand::RunForTest(Box::new(|| {})))
            .is_err(),
        "the mailbox is full"
    );
    Ok(())
}

/// Starts `store` on a task with the fixture's start gate held, and returns
/// the task once the start waits at the gate.
async fn start_gated(
    fx: &Fixture,
    gate: &Gate,
    store: ContextSealedStorage,
) -> Result<tokio::task::JoinHandle<Result<StartedContext, HostStartError<TestRefusal>>>, BoxError>
{
    let start = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move {
            host.dispatch_start_context(RunningContextStart {
                store,
                input: START_INPUT,
            })
            .await
        }
    });
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    Ok(start)
}

/// A stop to an actor whose mailbox is full reaches it: the stop returns
/// `Ok` once the actor exits, the store closed, and the stop was taken
/// ahead of every queued command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_reaches_an_actor_whose_mailbox_is_full() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        start_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    let start = start_gated(&fx, &gate, store).await?;
    let ran = Arc::new(AtomicUsize::new(0));
    fill_mailbox(&fx, GENESIS_A, &ran)?;
    let stop = spawn_after_first_poll({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_A).await }
    })
    .await;
    gate.release.notify_one();
    tokio::time::timeout(BOUND, start).await???;
    tokio::time::timeout(BOUND, stop).await???;
    assert!(closed_already(&mut probe), "the store closed");
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the stop came first");
    assert_eq!(fx.host.running_count(), 0);
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    fx.assert_no_event();
    Ok(())
}

/// A drain of an actor whose mailbox is full stops it: the drain finishes
/// with no failure and nothing pending, and the store closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_ends_with_a_full_mailbox() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        start_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    let (store, mut probe) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    let start = start_gated(&fx, &gate, store).await?;
    let ran = Arc::new(AtomicUsize::new(0));
    fill_mailbox(&fx, GENESIS_A, &ran)?;
    let mut drain = Box::pin(fx.drain());
    assert!(
        futures::poll!(&mut drain).is_pending(),
        "the drain waits for the actor"
    );
    gate.release.notify_one();
    let report = drain.await;
    assert!(
        matches!(&report, HostDrain::Finished(DrainReport { failures }) if failures.is_empty()),
        "{report:?}"
    );
    tokio::time::timeout(BOUND, start).await???;
    assert!(closed_already(&mut probe), "the store closed");
    assert_eq!(ran.load(Ordering::SeqCst), 0, "the stop came first");
    assert_eq!(fx.host.running_count(), 0);
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    Ok(())
}

/// A stop after the store's connection fence began the process's exit
/// returns `StopFailed { step: Close }` with the lock held until the
/// process exits: the close leaked the connection with its lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_after_the_fence_reports_stop_failed() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    scp_sqlite_pools::fence_for_testing(fx.custody.fence())?;
    let stopped = fx.host.dispatch_stop_context(GENESIS_A).await;
    assert!(
        matches!(
            &stopped,
            Err(HostError::StopFailed {
                step: StopStep::Close,
                error,
                lock: StoreLock::HeldUntilProcessExit,
            }) if matches!(**error, ContextStoreError::Connection(_))
        ),
        "{stopped:?}"
    );
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StopFailed {
            genesis_hash: GENESIS_A,
            step: StopStep::Close,
            lock: StoreLock::HeldUntilProcessExit,
        }
    );
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// A start whose domain does not answer within the reply timeout returns
/// `Unanswered`; once released, the context reports `Started`.
#[tokio::test(start_paused = true)]
async fn unanswered_start_reports_started_later() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        start_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    let store = fx.store("a.db", GENESIS_A).await?;
    let outcome = fx.start_store(store).await;
    assert!(
        matches!(outcome, Err(HostStartError::Unanswered)),
        "{outcome:?}"
    );
    gate.release.notify_one();
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

/// A stop whose flush does not finish within the reply timeout returns
/// `Unanswered`; once released, the context reports `StoppedByHost`. A stop
/// future dropped after its `Stop` was queued loses no event either.
#[tokio::test(start_paused = true)]
async fn unanswered_and_dropped_stops_still_report_the_outcome() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        flush_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::Unanswered)
    ));
    // Take the first flush's arrival, so the next wait sees the second's.
    gate.entered.notified().await;
    gate.release.notify_one();
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );

    fx.start("b.db", GENESIS_B).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let stop = tokio::spawn({
        let host = Arc::clone(&fx.host);
        async move { host.dispatch_stop_context(GENESIS_B).await }
    });
    gate.entered.notified().await;
    stop.abort();
    assert!(stop.await.is_err_and(|e| e.is_cancelled()));
    gate.release.notify_one();
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_B
        }
    );
    Ok(())
}

/// The config and the deps have exactly these fields: each destructuring
/// names every field and no `..`.
#[tokio::test]
async fn config_and_deps_field_sets() -> TestResult {
    let (events, _) = broadcast::channel(1);
    let custody = Arc::new(TestStoreHost::new(scp_sqlite_pools::ConnectionFence::new()?).await?);
    let config = ContextHostSupervisorConfig {
        clock: Arc::new(scp_clock::SystemClock) as Arc<dyn scp_clock::Clock>,
        domain: Arc::new(RecordingDomain::default()),
        reopen: Arc::new(TestReopen::new(Arc::clone(&custody), |_| RESUME_INPUT))
            as Arc<dyn RunningContextReopen<RecordingDomain>>,
        events,
    };
    let ContextHostSupervisorConfig {
        clock,
        domain: _,
        reopen: _,
        events: _,
    } = config;

    let dir = tempfile::tempdir()?;
    let store = custody.create(&dir.path().join("a.db"), GENESIS_A).await?;
    let RunningContextDeps { store, clock: _ } = RunningContextDeps::new(store, clock);
    assert!(matches!(store.end().await, StoreEnd::Closed));
    Ok(())
}

/// Crashes `genesis_hash`, and asserts the crash below the threshold and the
/// respawn's `Started`.
async fn crash_and_respawn(fx: &mut Fixture, genesis_hash: [u8; 32]) -> TestResult {
    fx.crash(genesis_hash).await?;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Crashed {
            genesis_hash,
            poisoned: false
        }
    );
    assert_eq!(fx.next_event().await?, HostEvent::Started { genesis_hash });
    Ok(())
}

/// Poisons `genesis_hash`: two crashes that respawn, then a third that
/// poisons, inside one window.
async fn poison(fx: &mut Fixture, genesis_hash: [u8; 32]) -> TestResult {
    crash_and_respawn(fx, genesis_hash).await?;
    crash_and_respawn(fx, genesis_hash).await?;
    fx.crash(genesis_hash).await?;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Crashed {
            genesis_hash,
            poisoned: true
        }
    );
    Ok(())
}

/// A crash of a started context ends its store, counts once, and respawns
/// it through the reopen with the `Resume` input over the reopened store,
/// under the same registration; the context then stops `Ok` and the
/// reopened store closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashed_running_context_respawns_by_resume() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    let (store, mut first) = fx.probed("a.db", GENESIS_A, ProbeClose::Real).await?;
    fx.start_store(store).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let instance = fx.host.instance_for_test(&GENESIS_A);

    crash_and_respawn(&mut fx, GENESIS_A).await?;
    assert!(
        close_ran(&mut first).await?,
        "the crashed actor ended its store"
    );
    assert_eq!(fx.reopen.calls(), 1);
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 2);
    assert_eq!(fx.domain.last_input.load(Ordering::SeqCst), RESUME_INPUT);
    assert_eq!(fx.host.instance_for_test(&GENESIS_A), instance);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((1, false)));

    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    let mut reopened = fx.reopen.take_probes();
    assert_eq!(reopened.len(), 1);
    assert!(
        closed_already(&mut reopened[0]),
        "the respawn's store closed"
    );
    assert_eq!(fx.host.running_count(), 0);
    fx.assert_no_event();
    Ok(())
}

/// A respawn the domain refuses, as `RebuildRequired` will, a reopen that
/// fails, and a reopen that returns another context's store are each a
/// failed respawn: it counts a crash, ends any reopened store, and gives
/// `RespawnFailed { poisoned: false }`, then `ActorCrashed` to a stop. A
/// start after the failed respawn starts and clears the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_respawn_counts_as_crash() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        on_resume: OnStart::Refuse,
        ..RecordingDomain::default()
    })
    .await?;

    // The domain refuses the Resume start.
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    fx.crash(GENESIS_A).await?;
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::Crashed {
            poisoned: false,
            ..
        }
    ));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_A,
            poisoned: false
        }
    );
    let mut reopened = fx.reopen.take_probes();
    assert!(
        closed_already(&mut reopened[0]),
        "the refused respawn's store closed"
    );
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((2, false)));
    assert_eq!(fx.host.running_count(), 0);
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::ActorCrashed { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    fx.start("a2.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), None);
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::StoppedByHost { .. }
    ));

    // The reopen fails: its file does not exist.
    fx.start("b.db", GENESIS_B).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    fx.reopen.register(
        GENESIS_B,
        ReopenAs {
            path: fx.path("missing/b.db"),
            genesis_hash: GENESIS_B,
            close: ProbeClose::Real,
        },
    );
    fx.crash(GENESIS_B).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_B,
            poisoned: false
        }
    );
    assert!(fx.reopen.take_probes().is_empty(), "no store opened");
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_B), Some((2, false)));

    // The reopen returns another context's store.
    let other = fx.store("d.db", GENESIS_D).await?;
    assert!(matches!(other.end().await, StoreEnd::Closed));
    fx.start("c.db", GENESIS_C).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    fx.reopen.register(
        GENESIS_C,
        ReopenAs {
            path: fx.path("d.db"),
            genesis_hash: GENESIS_D,
            close: ProbeClose::Real,
        },
    );
    fx.crash(GENESIS_C).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    assert_eq!(
        fx.next_event().await?,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_C,
            poisoned: false
        }
    );
    let mut reopened = fx.reopen.take_probes();
    assert_eq!(reopened.len(), 1);
    assert!(
        closed_already(&mut reopened[0]),
        "the other context's store closed"
    );
    assert_eq!(
        fx.domain.starts.load(Ordering::SeqCst),
        5,
        "no Resume start ran"
    );
    fx.custody.open(&fx.path("d.db"), GENESIS_D).await?;
    fx.assert_no_event();
    Ok(())
}

/// The third crash inside the window poisons: no third respawn runs, and a
/// stop answers `ContextPoisoned`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn third_crash_in_window_poisons() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    poison(&mut fx, GENESIS_A).await?;
    assert_eq!(fx.reopen.calls(), 2);
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((3, true)));
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::ContextPoisoned { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    fx.assert_no_event();
    Ok(())
}

/// Crashes 61 seconds apart, by the host's clock, leave one crash in the
/// window each time and never poison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crashes_a_window_apart_do_not_poison() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    for _ in 0..4 {
        crash_and_respawn(&mut fx, GENESIS_A).await?;
        assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((1, false)));
        fx.clock.advance(61);
    }
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::StoppedByHost { .. }
    ));
    Ok(())
}

/// A start over a poisoned context runs and clears the record; a refused
/// start and a panicking start over a poisoned context leave it poisoned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starts_over_a_poisoned_context() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    poison(&mut fx, GENESIS_A).await?;

    let refused = fx.start_with("a2.db", GENESIS_A, REFUSE_INPUT).await?;
    assert!(
        matches!(refused, Err(HostStartError::Refused(TestRefusal::Refused))),
        "{refused:?}"
    );
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::StartRefused { .. }
    ));
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((3, true)));
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::ContextPoisoned { .. })
    ));

    let panicked = fx.start_with("a3.db", GENESIS_A, PANIC_INPUT).await?;
    assert!(
        matches!(panicked, Err(HostStartError::ActorGone)),
        "{panicked:?}"
    );
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::ActorExited { panicked: true, .. }
    ));
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((3, true)));

    fx.start("a4.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), None);
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(matches!(
        fx.next_event().await?,
        HostEvent::StoppedByHost { .. }
    ));
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    Ok(())
}

/// While a respawn's reopen waits, a stop and a start answer
/// `ActorCrashed`, and the refused start's store closes; a drain begun then
/// ends the reopened store, starts no actor, reports no failure, and drops
/// the crash record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_start_and_drain_during_a_respawn() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let hold = fx.reopen.hold_next();
    fx.crash(GENESIS_A).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    tokio::time::timeout(BOUND, hold.entered.notified()).await?;

    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::ActorCrashed { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    let (store, mut refused_probe) = fx.probed("a2.db", GENESIS_A, ProbeClose::Real).await?;
    // The probed store is registered as the reopen's store; put the crashed
    // context's file back.
    fx.reopen.register(
        GENESIS_A,
        ReopenAs {
            path: fx.path("a.db"),
            genesis_hash: GENESIS_A,
            close: ProbeClose::Real,
        },
    );
    let refused = fx.start_store(store).await;
    assert!(
        matches!(refused, Err(HostStartError::ActorCrashed { genesis_hash }) if genesis_hash == GENESIS_A),
        "{refused:?}"
    );
    assert!(
        closed_already(&mut refused_probe),
        "the refused store closed"
    );

    let mut drain = Box::pin(
        fx.host
            .drain_with_deadline(tokio::time::Instant::now() + BOUND, |_| {}),
    );
    assert!(
        futures::poll!(&mut drain).is_pending(),
        "the drain waits for the respawn"
    );
    hold.release.notify_one();
    let report = drain.await;
    assert!(
        matches!(&report, HostDrain::Finished(DrainReport { failures }) if failures.is_empty()),
        "{report:?}"
    );
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    fx.assert_no_event();
    let mut reopened = fx.reopen.take_probes();
    assert_eq!(reopened.len(), 1);
    assert!(
        closed_already(&mut reopened[0]),
        "the reopened store closed"
    );
    assert_eq!(
        fx.domain.starts.load(Ordering::SeqCst),
        1,
        "no Resume start ran"
    );
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), None);
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

/// The next host event, waiting past the respawn bound on a paused clock.
async fn event_past_the_respawn_bound(fx: &mut Fixture) -> Result<HostEvent, BoxError> {
    Ok(tokio::time::timeout(RESPAWN_BOUND * 2, fx.events.recv()).await??)
}

/// The probe of the one store the reopen opened.
fn the_reopened(reopen: &TestReopen<RecordingDomain>) -> Result<StoreProbe, BoxError> {
    let mut probes = reopen.take_probes();
    assert_eq!(probes.len(), 1, "one reopened store");
    Ok(probes.pop().ok_or("one reopened store")?)
}

/// A reopen that does not answer within the respawn bound is a failed
/// respawn: it counts a crash and reports `RespawnFailed { poisoned: false
/// }`, and the store the reopen opens late is ended.
#[tokio::test(start_paused = true)]
async fn a_hung_reopen_counts_as_a_failed_respawn() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let hold = fx.reopen.hold_next();
    fx.crash(GENESIS_A).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    tokio::time::timeout(BOUND, hold.entered.notified()).await?;
    let waited = tokio::time::Instant::now();
    assert_eq!(
        event_past_the_respawn_bound(&mut fx).await?,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_A,
            poisoned: false
        }
    );
    assert!(waited.elapsed() >= RESPAWN_BOUND);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((2, false)));
    assert_eq!(fx.host.running_count(), 0);

    hold.release.notify_one();
    // The task that ends the late store is tracked, so the drain awaits it.
    let report = fx.drain().await;
    assert!(
        matches!(&report, HostDrain::Finished(DrainReport { failures }) if failures.is_empty()),
        "{report:?}"
    );
    let mut late = the_reopened(&fx.reopen)?;
    assert!(closed_already(&mut late), "the late store was ended");
    assert_eq!(
        fx.domain.starts.load(Ordering::SeqCst),
        1,
        "no Resume start"
    );
    fx.assert_no_event();
    Ok(())
}

/// A `Resume` start that does not answer within the respawn bound is a
/// failed respawn: it counts a crash and reports `RespawnFailed { poisoned:
/// false }`, and the late actor stops and ends its store once its start
/// returns.
#[tokio::test(start_paused = true)]
async fn a_hung_resume_start_counts_as_a_failed_respawn() -> TestResult {
    let gate = Arc::new(Gate::default());
    let mut fx = Fixture::new(RecordingDomain {
        resume_gate: Some(Arc::clone(&gate)),
        ..RecordingDomain::default()
    })
    .await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    fx.crash(GENESIS_A).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    tokio::time::timeout(BOUND, gate.entered.notified()).await?;
    let waited = tokio::time::Instant::now();
    assert_eq!(
        event_past_the_respawn_bound(&mut fx).await?,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_A,
            poisoned: false
        }
    );
    assert!(waited.elapsed() >= RESPAWN_BOUND);
    assert_eq!(fx.host.crash_record_for_test(&GENESIS_A), Some((2, false)));
    assert_eq!(fx.host.running_count(), 0);

    // The reopen finished before the `Resume` start waited at its gate.
    let mut late = the_reopened(&fx.reopen)?;
    gate.release.notify_one();
    // The late actor is tracked, so the drain awaits its end.
    let report = fx.drain().await;
    assert!(
        matches!(&report, HostDrain::Finished(DrainReport { failures }) if failures.is_empty()),
        "{report:?}"
    );
    assert!(closed_already(&mut late), "the late actor ended its store");
    Ok(())
}

/// Dropping every outside handle to the host while a respawn's reopen
/// waits drops the host: no respawn holds it. The store the reopen opens
/// afterwards is ended, and the watchdog then reports `RespawnFailed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_host_during_a_respawn_frees_it() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert!(matches!(fx.next_event().await?, HostEvent::Started { .. }));
    let hold = fx.reopen.hold_next();
    fx.crash(GENESIS_A).await?;
    assert!(matches!(fx.next_event().await?, HostEvent::Crashed { .. }));
    tokio::time::timeout(BOUND, hold.entered.notified()).await?;

    let Fixture {
        host,
        reopen,
        mut events,
        ..
    } = fx;
    let weak = Arc::downgrade(&host);
    drop(host);
    assert!(weak.upgrade().is_none(), "the respawn holds no host");

    hold.release.notify_one();
    // The watchdog reports the failed respawn after the respawn ended the
    // store it reopened.
    assert_eq!(
        tokio::time::timeout(BOUND, events.recv()).await??,
        HostEvent::RespawnFailed {
            genesis_hash: GENESIS_A,
            poisoned: false
        }
    );
    let mut late = the_reopened(&reopen)?;
    assert!(closed_already(&mut late), "the reopened store was ended");
    Ok(())
}
