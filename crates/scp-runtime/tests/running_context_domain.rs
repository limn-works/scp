#![cfg(feature = "context-store")]
//! `running_context_domain()` is the lifecycle crate's running-context
//! handler: a context host built with it starts a context under its store's
//! genesis hash and closes the store of one it stops.

use std::sync::Arc;
use std::time::Duration;

use scp_runtime::running_context_domain;
use scp_runtime_core::context::host::testing::{TestReopen, TestStoreHost};
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, RunningContextReopen, RunningContextStart,
    StartedContext,
};
use scp_runtime_core::context::store::ProbeClose;
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_context_domain_is_the_lifecycle_handler() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(TestStoreHost::new(ConnectionFence::new()?).await?);
    let (events, _) = broadcast::channel(16);
    let domain: Arc<scp_runtime_lifecycle::RunningContextHandler> = running_context_domain();
    let reopen: Arc<dyn RunningContextReopen<scp_runtime_lifecycle::RunningContextHandler>> =
        Arc::new(TestReopen::new(Arc::clone(&custody), |_| ()));
    let host = ContextHostSupervisor::new(ContextHostSupervisorConfig {
        clock: Arc::new(scp_clock::SystemClock),
        domain,
        reopen,
        events,
    });

    let mut store = custody.create(&dir.path().join("a.db"), [0xa1; 32]).await?;
    let mut probe = store.probe_for_test(ProbeClose::Real);
    let started = host
        .dispatch_start_context(RunningContextStart { store, input: () })
        .await?;
    assert_eq!(
        started,
        StartedContext {
            genesis_hash: [0xa1; 32]
        }
    );
    host.dispatch_stop_context([0xa1; 32]).await?;
    assert!(tokio::time::timeout(Duration::from_secs(10), probe.close_ran()).await?);
    Ok(())
}
