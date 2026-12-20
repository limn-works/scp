#![cfg(feature = "context-store")]
//! `running_context_domain()` is the lifecycle crate's running-context
//! handler: a context host built with it refuses a store of another context,
//! which only that handler checks, and closes the store of one it stops.

use std::path::PathBuf;
use std::sync::Arc;

use scp_runtime::running_context_domain;
use scp_runtime_core::context::host::testing::TestStoreHost;
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, RunningContextStart, StartError,
};
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[tokio::test]
async fn running_context_domain_is_the_lifecycle_handler() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = TestStoreHost::new(ConnectionFence::new()?).await?;
    let (events, _) = broadcast::channel(16);
    let host = ContextHostSupervisor::new(ContextHostSupervisorConfig {
        clock: Arc::new(scp_clock::SystemClock),
        domain: running_context_domain(),
        events,
    });

    let store = custody.create(&dir.path().join("b.db"), [0xb2; 32]).await?;
    let refused = host
        .dispatch_start_context(RunningContextStart {
            genesis_hash: [0xa1; 32],
            store,
        })
        .await;
    assert!(
        matches!(refused, Err(StartError::StoreGenesisMismatch { .. })),
        "{refused:?}"
    );

    let path = dir.path().join("a.db");
    let store = custody.create(&path, [0xa1; 32]).await?;
    host.dispatch_start_context(RunningContextStart {
        genesis_hash: [0xa1; 32],
        store,
    })
    .await?;
    host.dispatch_stop_context([0xa1; 32]).await?;
    assert!(!PathBuf::from(format!("{}-wal", path.display())).exists());
    Ok(())
}
