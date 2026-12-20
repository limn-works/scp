#![cfg(test)]
//! Tests of the running-context domain through a real context host and real
//! sealed stores.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use scp_runtime_core::context::host::testing::TestStoreHost;
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, RunningContextDomain, RunningContextStart,
    StartError, StartedContext,
};
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

use super::RunningContextHandler;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GENESIS_A: [u8; 32] = [0xa1; 32];
const GENESIS_B: [u8; 32] = [0xb2; 32];

fn host() -> Arc<ContextHostSupervisor> {
    let (events, _) = broadcast::channel(16);
    ContextHostSupervisor::new(ContextHostSupervisorConfig {
        clock: Arc::new(scp_clock::SystemClock),
        domain: Arc::new(RunningContextHandler) as Arc<dyn RunningContextDomain>,
        events,
    })
}

fn wal(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

/// A start whose store was opened under another genesis hash is refused
/// with both hashes, its store is closed, and nothing stays registered.
#[tokio::test]
async fn start_refuses_store_of_other_genesis() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = TestStoreHost::new(ConnectionFence::new()?).await?;
    let host = host();

    let other = dir.path().join("b.db");
    let store = custody.create(&other, GENESIS_B).await?;
    let refused = host
        .dispatch_start_context(RunningContextStart {
            genesis_hash: GENESIS_A,
            store,
        })
        .await;
    assert!(
        matches!(
            refused,
            Err(StartError::StoreGenesisMismatch { start, store })
                if start == GENESIS_A && store == GENESIS_B
        ),
        "{refused:?}"
    );
    assert!(!wal(&other).exists(), "the refused store closed");

    // Nothing stayed registered: the right store starts under the same hash.
    let own = dir.path().join("a.db");
    let store = custody.create(&own, GENESIS_A).await?;
    let started = host
        .dispatch_start_context(RunningContextStart {
            genesis_hash: GENESIS_A,
            store,
        })
        .await?;
    assert_eq!(
        started,
        StartedContext {
            genesis_hash: GENESIS_A
        }
    );
    host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

/// The handler's stop closes the store: its last connection goes, and the
/// file reopens through custody.
#[tokio::test]
async fn running_stop_closes_store() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = TestStoreHost::new(ConnectionFence::new()?).await?;
    let host = host();
    let path = dir.path().join("a.db");
    let store = custody.create(&path, GENESIS_A).await?;
    host.dispatch_start_context(RunningContextStart {
        genesis_hash: GENESIS_A,
        store,
    })
    .await?;
    assert!(wal(&path).exists());

    host.dispatch_stop_context(GENESIS_A).await?;
    assert!(!wal(&path).exists(), "stop closed the store");
    custody.open(&path, GENESIS_A).await?;
    Ok(())
}
