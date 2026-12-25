#![cfg(test)]
//! Tests of the running-context domain through a real context host and real
//! sealed stores.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use scp_runtime_core::context::host::testing::{TestReopen, TestStoreHost};
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, HostEvent, RunningContextReopen,
    RunningContextStart, StartedContext,
};
use scp_runtime_core::context::store::ProbeClose;
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

use super::RunningContextHandler;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GENESIS_A: [u8; 32] = [0xa1; 32];

/// A host over the handler whose respawn reopens `custody`'s stores.
fn host(
    custody: &Arc<TestStoreHost>,
) -> (
    Arc<ContextHostSupervisor<RunningContextHandler>>,
    broadcast::Receiver<HostEvent>,
) {
    let (events, heard) = broadcast::channel(16);
    let reopen: Arc<dyn RunningContextReopen<RunningContextHandler>> =
        Arc::new(TestReopen::new(Arc::clone(custody), |_| ()));
    let host = ContextHostSupervisor::new(ContextHostSupervisorConfig {
        clock: Arc::new(scp_clock::SystemClock),
        domain: Arc::new(RunningContextHandler),
        reopen,
        events,
    });
    (host, heard)
}

fn wal(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

/// The handler starts a context under its store's genesis hash, and its
/// stop flushes and closes the store: the probe reports the close before
/// the host reports `StoppedByHost`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_start_and_stop_close_the_store() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(TestStoreHost::new(ConnectionFence::new()?).await?);
    let (host, mut events) = host(&custody);
    let mut store = custody.create(&dir.path().join("a.db"), GENESIS_A).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    let started = host
        .dispatch_start_context(RunningContextStart { store, input: () })
        .await?;
    assert_eq!(
        started,
        StartedContext {
            genesis_hash: GENESIS_A
        }
    );
    host.dispatch_stop_context(GENESIS_A).await?;
    assert!(tokio::time::timeout(Duration::from_secs(10), probe.close_ran()).await?);
    assert_eq!(
        events.recv().await?,
        HostEvent::Started {
            genesis_hash: GENESIS_A
        }
    );
    assert_eq!(
        events.recv().await?,
        HostEvent::StoppedByHost {
            genesis_hash: GENESIS_A
        }
    );
    Ok(())
}

/// The handler's stop releases the store file's lock: its last connection
/// goes with its `-wal` file, and the file opens again through custody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_stop_releases_the_file_lock() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(TestStoreHost::new(ConnectionFence::new()?).await?);
    let (host, _events) = host(&custody);
    let path = dir.path().join("a.db");
    let store = custody.create(&path, GENESIS_A).await?;
    host.dispatch_start_context(RunningContextStart { store, input: () })
        .await?;
    assert!(wal(&path).exists());

    host.dispatch_stop_context(GENESIS_A).await?;
    assert!(!wal(&path).exists(), "the stop released the store's file");
    custody.open(&path, GENESIS_A).await?;
    Ok(())
}
