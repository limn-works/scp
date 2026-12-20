#![cfg(feature = "context-store")]
//! Each misuse of the context host's public operations, attempted from
//! outside its crate with the production running-context domain, is refused
//! with its typed error.
//!
//! The misuses its public signatures forbid at compile time (a member
//! operation on the host, building a running context's state, a config
//! missing a field or taken by default, reaching a running context's
//! mailbox) are the `compile_fail` doctests of
//! `scp_runtime_core::context::host::context_host_supervisor_has_no_create_context`
//! and `scp_runtime_core::context::host::context_host_misuse`, because a
//! compile failure is checked only by rustdoc in this workspace.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use scp_runtime::running_context_domain;
use scp_runtime_core::context::host::testing::TestStoreHost;
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, HostError, RunningContextStart, StartError,
};
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GENESIS_A: [u8; 32] = [0xa1; 32];
const GENESIS_B: [u8; 32] = [0xb2; 32];

struct Fixture {
    dir: tempfile::TempDir,
    custody: TestStoreHost,
    host: Arc<ContextHostSupervisor>,
}

impl Fixture {
    async fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (events, _) = broadcast::channel(16);
        Ok(Self {
            dir: tempfile::tempdir()?,
            custody: TestStoreHost::new(ConnectionFence::new()?).await?,
            host: ContextHostSupervisor::new(ContextHostSupervisorConfig {
                clock: Arc::new(scp_clock::SystemClock),
                domain: running_context_domain(),
                events,
            }),
        })
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    async fn start(
        &self,
        file: &str,
        store_genesis: [u8; 32],
        genesis_hash: [u8; 32],
    ) -> Result<Result<(), StartError>, Box<dyn std::error::Error + Send + Sync>> {
        let store = self.custody.create(&self.path(file), store_genesis).await?;
        Ok(self
            .host
            .dispatch_start_context(RunningContextStart {
                genesis_hash,
                store,
            })
            .await
            .map(|_| ()))
    }
}

fn closed(path: &Path) -> bool {
    !PathBuf::from(format!("{}-wal", path.display())).exists()
}

#[tokio::test]
async fn starting_a_running_context_twice_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    fx.start("a.db", GENESIS_A, GENESIS_A).await??;
    let second = fx.start("a2.db", GENESIS_A, GENESIS_A).await?;
    assert!(
        matches!(second, Err(StartError::AlreadyRunning { genesis_hash }) if genesis_hash == GENESIS_A)
    );
    assert!(closed(&fx.path("a2.db")));
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

#[tokio::test]
async fn starting_with_another_contexts_store_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    let refused = fx.start("b.db", GENESIS_B, GENESIS_A).await?;
    assert!(matches!(
        refused,
        Err(StartError::StoreGenesisMismatch { .. })
    ));
    assert!(closed(&fx.path("b.db")));
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn stopping_a_context_that_is_not_running_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    fx.start("a.db", GENESIS_A, GENESIS_A).await??;
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn starting_after_the_drain_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    fx.start("a.db", GENESIS_A, GENESIS_A).await??;
    fx.host.drain().await?;
    assert!(closed(&fx.path("a.db")));
    let late = fx.start("b.db", GENESIS_B, GENESIS_B).await?;
    assert!(matches!(late, Err(StartError::HostShutDown)));
    assert!(closed(&fx.path("b.db")));
    Ok(())
}
