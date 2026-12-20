#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Tests of the context host's runtime, over real sealed stores opened
//! through host custody (`testing::TestStoreHost`) and a recording domain.
//! `scp-runtime-lifecycle` tests the production domain.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::broadcast;

use super::ObjectKind;
use super::actor::{RunningContextHandle, Undelivered, mailbox};
use super::commands::RunningContextCommand;
use super::testing::TestStoreHost;
use super::*;
use crate::context::supervisor::ACTOR_MAILBOX_CAPACITY;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GENESIS_A: [u8; 32] = [0xa1; 32];
const GENESIS_B: [u8; 32] = [0xb2; 32];

/// The object the recording domain writes at start.
const STARTED_NAME: &str = "recorded/start";

/// Records each start and the task it ran on, writes [`STARTED_NAME`]
/// through the deps' store, and panics at start when told to. Its stop
/// closes the store, or, when told to fail, drops it unclosed and returns
/// the error a close returns when its blocking task was lost.
#[derive(Default)]
struct RecordingDomain {
    starts: AtomicUsize,
    start_tasks: RwLock<Vec<Option<tokio::task::Id>>>,
    panic_on_start: bool,
    fail_stop: bool,
}

/// `ContextStoreError::BlockingTaskFailed` over the `JoinError` of a task
/// that really panicked.
async fn lost_task_error() -> ContextStoreError {
    let joined = tokio::spawn(async { panic!("the store's blocking task panicked") }).await;
    ContextStoreError::BlockingTaskFailed(joined.expect_err("the task panicked"))
}

#[async_trait]
impl RunningContextDomain for RecordingDomain {
    async fn start(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
    ) -> Result<(), StartError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.start_tasks
            .write()
            .expect("start task record")
            .push(tokio::task::try_id());
        assert_eq!(deps.store.genesis_hash(), state.genesis_hash());
        assert!(!self.panic_on_start, "recording domain panics at start");
        deps.store
            .put(ObjectKind::Snapshot, STARTED_NAME, b"started")
            .await
            .map_err(|_| StartError::ActorGone)?;
        Ok(())
    }

    async fn stop(
        &self,
        mut deps: RunningContextDeps,
        _state: RunningContextState,
    ) -> Result<(), HostError> {
        if self.fail_stop {
            drop(deps);
            return Err(HostError::Store(lost_task_error().await));
        }
        deps.store.close().await.map_err(HostError::Store)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    custody: TestStoreHost,
    domain: Arc<RecordingDomain>,
    host: Arc<ContextHostSupervisor>,
    events: broadcast::Receiver<HostEvent>,
}

impl Fixture {
    async fn new(
        domain: RecordingDomain,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let dir = tempfile::tempdir()?;
        let domain = Arc::new(domain);
        let (events_tx, events) = broadcast::channel(16);
        let host = ContextHostSupervisor::new(ContextHostSupervisorConfig {
            clock: Arc::new(scp_clock::SystemClock),
            domain: Arc::clone(&domain) as Arc<dyn RunningContextDomain>,
            events: events_tx,
        });
        Ok(Self {
            dir: dir.path().to_path_buf(),
            _dir: dir,
            custody: TestStoreHost::new(scp_sqlite_pools::ConnectionFence::new()?).await?,
            domain,
            host,
            events,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    async fn start(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
    ) -> Result<Result<StartedContext, StartError>, Box<dyn std::error::Error + Send + Sync>> {
        let store = self.custody.create(&self.path(file), genesis_hash).await?;
        Ok(self
            .host
            .dispatch_start_context(RunningContextStart {
                genesis_hash,
                store,
            })
            .await)
    }

    async fn next_event(&mut self) -> Result<HostEvent, Box<dyn std::error::Error + Send + Sync>> {
        Ok(tokio::time::timeout(Duration::from_secs(10), self.events.recv()).await??)
    }
}

fn wal(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

/// Start sends a `Start` to the actor, which runs the domain's `start` on
/// its own task over the store the start handed it, and registers the
/// context.
#[tokio::test]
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

/// A second start of a running genesis hash is refused, runs no domain start,
/// and closes the refused store.
#[tokio::test]
async fn second_start_refuses_already_running() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("first.db", GENESIS_A).await??;

    let second = fx.start("second.db", GENESIS_A).await?;
    assert!(matches!(
        second,
        Err(StartError::AlreadyRunning { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 1);
    assert!(
        !wal(&fx.path("second.db")).exists(),
        "the refused store closed"
    );
    assert_eq!(fx.host.running_count(), 1);

    // The first context still runs and stops.
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

/// Stop closes the store (its `-wal` file goes with its last connection),
/// unregisters the context, and a second stop finds nothing running.
#[tokio::test]
async fn stop_closes_store_and_unregisters() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );
    let path = fx.path("a.db");
    assert!(wal(&path).exists(), "the running context's store is open");

    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(
        !wal(&path).exists(),
        "stop closed the store's last connection"
    );
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    fx.custody.open(&path, GENESIS_A).await?;

    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { genesis_hash }) if genesis_hash == GENESIS_A
    ));
    Ok(())
}

/// Stopping a genesis hash that never started returns `NotRunning`.
#[tokio::test]
async fn stop_unknown_returns_not_running() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_B).await,
        Err(HostError::NotRunning { genesis_hash }) if genesis_hash == GENESIS_B
    ));
    Ok(())
}

/// An actor that panics is unregistered and reported with `panicked: true`,
/// and nothing starts it again.
#[tokio::test]
async fn panicking_actor_emits_actor_exited_and_is_not_respawned() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        panic_on_start: true,
        ..RecordingDomain::default()
    })
    .await?;
    let outcome = fx.start("a.db", GENESIS_A).await?;
    assert!(matches!(outcome, Err(StartError::ActorGone)));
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

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fx.domain.starts.load(Ordering::SeqCst), 1, "no respawn");
    assert_eq!(fx.host.running_count(), 0);
    assert!(matches!(
        fx.events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    Ok(())
}

/// Drain stops every running context, closes each store, leaves the registry
/// empty, and refuses every later start.
#[tokio::test]
async fn drain_stops_every_context() -> TestResult {
    let fx = Fixture::new(RecordingDomain::default()).await?;
    fx.start("a.db", GENESIS_A).await??;
    fx.start("b.db", GENESIS_B).await??;
    assert_eq!(fx.host.running_count(), 2);

    tokio::time::timeout(Duration::from_secs(10), fx.host.drain()).await??;
    assert!(!wal(&fx.path("a.db")).exists());
    assert!(!wal(&fx.path("b.db")).exists());
    assert_eq!(fx.host.running_count(), 0);

    let late = fx.start("c.db", [0xc3; 32]).await?;
    assert!(matches!(late, Err(StartError::HostShutDown)));
    assert!(!wal(&fx.path("c.db")).exists(), "the refused store closed");
    Ok(())
}

/// While a running context runs, its store file is open in its actor; a
/// second open of the same file is refused with `StoreInUse`, and after the
/// stop the file opens again.
#[tokio::test]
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

/// A stop whose store does not close returns the store's error as
/// `HostError::Store`, and leaves no context registered: the actor exited,
/// its store handle dropped (so the file opens again), and the host reports
/// the stop. A drain reports the same failure per context and also leaves
/// the registry empty.
#[tokio::test]
async fn failed_close_returns_store_error_and_unregisters() -> TestResult {
    let mut fx = Fixture::new(RecordingDomain {
        fail_stop: true,
        ..RecordingDomain::default()
    })
    .await?;
    fx.start("a.db", GENESIS_A).await??;
    assert_eq!(
        fx.next_event().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );

    let stopped = fx.host.dispatch_stop_context(GENESIS_A).await;
    assert!(
        matches!(
            stopped,
            Err(HostError::Store(ContextStoreError::BlockingTaskFailed(_)))
        ),
        "{stopped:?}"
    );
    assert_eq!(fx.host.running_count(), 0);
    assert_eq!(
        fx.next_event().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    fx.custody.open(&fx.path("a.db"), GENESIS_A).await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));

    fx.start("b.db", GENESIS_B).await??;
    let drained = tokio::time::timeout(Duration::from_secs(10), fx.host.drain()).await?;
    let failures = drained
        .expect_err("the drain reports the failed close")
        .failures;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, GENESIS_B);
    assert!(matches!(
        failures[0].1,
        HostError::Store(ContextStoreError::BlockingTaskFailed(_))
    ));
    assert_eq!(fx.host.running_count(), 0);
    Ok(())
}

fn stop_command() -> RunningContextCommand {
    let (reply, _answer) = tokio::sync::oneshot::channel();
    RunningContextCommand::Stop { reply }
}

/// The mailbox bound, at capacity minus one, capacity and capacity plus one
/// queued commands: the first two are taken, the third is refused, and a
/// dispatch to a full mailbox returns `Busy` once the send timeout passes.
#[tokio::test(start_paused = true)]
async fn mailbox_takes_capacity_commands_and_refuses_one_more() -> TestResult {
    let (inbox, _held) = mailbox();
    for queued in 0..ACTOR_MAILBOX_CAPACITY - 1 {
        assert!(inbox.try_send(stop_command()).is_ok(), "command {queued}");
    }
    // Capacity minus one queued: one more fits.
    assert!(
        inbox.try_send(stop_command()).is_ok(),
        "the capacity-th command"
    );
    // Capacity queued: the next is refused.
    assert!(matches!(
        inbox.try_send(stop_command()),
        Err(tokio::sync::mpsc::error::TrySendError::Full(_))
    ));
    let handle = RunningContextHandle::new(inbox, 0);
    let outcome = handle
        .request(|reply| RunningContextCommand::Stop { reply })
        .await;
    assert_eq!(outcome.err(), Some(Undelivered::Busy));
    Ok(())
}
