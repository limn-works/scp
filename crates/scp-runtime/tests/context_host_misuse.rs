#![cfg(feature = "context-store")]
//! Each misuse of the context host's public operations, attempted from
//! outside its crate with the production running-context domain, is refused
//! with its typed error.
//!
//! The misuses its public signatures forbid at compile time (a member
//! operation on the host, building a running context's state or deps, a
//! start that names a genesis hash, a config missing a field or taken by
//! default, reaching the store through the deps, reaching a running
//! context's mailbox) are the `compile_fail` doctests of
//! `scp_runtime_core::context::host::context_host_supervisor_has_no_create_context`
//! and `scp_runtime_core::context::host::context_host_misuse`, because a
//! compile failure is checked only by rustdoc in this workspace.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use scp_runtime::running_context_domain;
use scp_runtime_core::context::host::testing::{TestReopen, TestStoreHost};
use scp_runtime_core::context::host::{
    ContextHostSupervisor, ContextHostSupervisorConfig, DrainReport, HostDrain, HostError,
    HostStartError, RunningContextReopen, RunningContextStart,
};
use scp_runtime_core::context::store::{ProbeClose, StoreProbe};
use scp_runtime_lifecycle::{RunningContextHandler, StartError};
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::broadcast;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
type BoxError = Box<dyn std::error::Error + Send + Sync>;

const GENESIS_A: [u8; 32] = [0xa1; 32];
const GENESIS_B: [u8; 32] = [0xb2; 32];

struct Fixture {
    dir: tempfile::TempDir,
    custody: Arc<TestStoreHost>,
    host: Arc<ContextHostSupervisor<RunningContextHandler>>,
}

impl Fixture {
    async fn new() -> Result<Self, BoxError> {
        let (events, _) = broadcast::channel(16);
        let custody = Arc::new(TestStoreHost::new(ConnectionFence::new()?).await?);
        let reopen: Arc<dyn RunningContextReopen<RunningContextHandler>> =
            Arc::new(TestReopen::new(Arc::clone(&custody), |_| ()));
        Ok(Self {
            dir: tempfile::tempdir()?,
            custody,
            host: ContextHostSupervisor::new(ContextHostSupervisorConfig {
                clock: Arc::new(scp_clock::SystemClock),
                domain: running_context_domain(),
                reopen,
                events,
            }),
        })
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    /// Starts the store of `genesis_hash` at `file`, probed.
    async fn start(
        &self,
        file: &str,
        genesis_hash: [u8; 32],
    ) -> Result<(Result<(), HostStartError<StartError>>, StoreProbe), BoxError> {
        let mut store = self.custody.create(&self.path(file), genesis_hash).await?;
        let probe = store.probe_for_test(ProbeClose::Real);
        let outcome = self
            .host
            .dispatch_start_context(RunningContextStart { store, input: () })
            .await
            .map(|_| ());
        Ok((outcome, probe))
    }
}

async fn closed(probe: &mut StoreProbe) -> Result<bool, BoxError> {
    Ok(tokio::time::timeout(Duration::from_secs(10), probe.close_ran()).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starting_a_running_context_twice_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    fx.start("a.db", GENESIS_A).await?.0?;
    let (second, mut probe) = fx.start("a2.db", GENESIS_A).await?;
    assert!(
        matches!(second, Err(HostStartError::AlreadyRunning { genesis_hash }) if genesis_hash == GENESIS_A)
    );
    assert!(closed(&mut probe).await?);
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_a_context_that_is_not_running_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    fx.start("a.db", GENESIS_A).await?.0?;
    fx.host.dispatch_stop_context(GENESIS_A).await?;
    assert!(matches!(
        fx.host.dispatch_stop_context(GENESIS_A).await,
        Err(HostError::NotRunning { .. })
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starting_after_the_drain_is_refused() -> TestResult {
    let fx = Fixture::new().await?;
    let (started, mut running) = fx.start("a.db", GENESIS_A).await?;
    started?;
    let drained = fx
        .host
        .drain_with_deadline(
            tokio::time::Instant::now() + Duration::from_secs(10),
            |_| {},
        )
        .await;
    assert!(matches!(
        drained,
        HostDrain::Finished(DrainReport { failures }) if failures.is_empty()
    ));
    assert!(closed(&mut running).await?);
    let (late, mut probe) = fx.start("b.db", GENESIS_B).await?;
    assert!(matches!(late, Err(HostStartError::HostShutDown)));
    assert!(closed(&mut probe).await?);
    Ok(())
}
