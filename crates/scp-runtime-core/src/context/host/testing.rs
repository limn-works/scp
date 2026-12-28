//! A host custody and its sealed stores, and a respawn reopen over them, for
//! tests of the context host (`testing` only; no production build compiles
//! this module).
//!
//! It creates and opens stores through [`crate::context::store`], the path a
//! running context's store takes, over an in-memory custody that holds one
//! host wrapping key, under the one connection fence its caller passes in.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};
use scp_sqlite_pools::ConnectionFence;
use tokio::sync::Notify;

use super::{
    ContextSealedStorage, ContextStoreConfig, ContextStoreError, HostWrapping,
    RunningContextDomain, RunningContextReopen, RunningContextStart, create_context_store,
    open_context_store,
};
use crate::context::actor::composite_signer::CompositeCommandSigner;
use crate::context::store::{ProbeClose, StoreProbe};
use crate::crypto::wrapping::ErasedCustody;
use scp_platform::signer::CompositeCustodySigner;

/// An in-memory host custody for the running-context stores.
///
/// It holds one host wrapping key, the composite host key that signs its
/// wraps (`05-contexts.md` §5.16.5), and the connection fence every store it
/// creates or opens is tracked by.
pub struct TestStoreHost {
    custody: ErasedCustody<InMemoryKeyCustody>,
    handle: KeyHandle,
    host_key: CompositeCommandSigner,
    fence: ConnectionFence,
}

impl std::fmt::Debug for TestStoreHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStoreHost").finish_non_exhaustive()
    }
}

impl TestStoreHost {
    /// A custody with one new host wrapping key and one new composite host
    /// key, whose stores open under `fence`.
    ///
    /// # Errors
    ///
    /// The custody's error when a key does not generate.
    pub async fn new(
        fence: ConnectionFence,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
        let host_handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
        let host_key = CompositeCommandSigner::from_custody(
            CompositeCustodySigner::new(Arc::clone(&custody), host_handle).await?,
        );
        Ok(Self {
            custody: ErasedCustody(custody),
            handle,
            host_key,
            fence,
        })
    }

    /// The connection fence every store this custody creates or opens is
    /// tracked by, so a test can begin the fence's exit.
    #[must_use]
    pub const fn fence(&self) -> &ConnectionFence {
        &self.fence
    }

    fn config(&self, path: &Path, genesis_hash: [u8; 32]) -> ContextStoreConfig {
        ContextStoreConfig {
            path: path.to_path_buf(),
            genesis_hash,
            fence: self.fence.clone(),
        }
    }

    /// Creates the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`HostWrapping::new`] and [`create_context_store`].
    pub async fn create(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, ContextStoreError> {
        let host = HostWrapping::new(&self.custody, &self.handle, &self.host_key).await?;
        create_context_store(&host, self.config(path, genesis_hash)).await
    }

    /// Opens the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`HostWrapping::new`] and [`open_context_store`].
    pub async fn open(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, ContextStoreError> {
        let host = HostWrapping::new(&self.custody, &self.handle, &self.host_key).await?;
        open_context_store(&host, self.config(path, genesis_hash)).await
    }
}

/// Which store [`TestReopen`] opens for a genesis hash.
#[derive(Debug, Clone)]
pub struct ReopenAs {
    /// The store file.
    pub path: PathBuf,
    /// The genesis hash the store is opened under: the crashed context's, or
    /// another context's to test the respawn's check.
    pub genesis_hash: [u8; 32],
    /// How the reopened store's next close behaves.
    pub close: ProbeClose,
}

/// A hold on [`TestReopen`]'s next reopen: the reopen notifies `entered`,
/// then waits for `release`.
#[derive(Debug, Default)]
pub struct ReopenHold {
    /// Notified once the held reopen began.
    pub entered: Notify,
    /// Releases the held reopen.
    pub release: Notify,
}

/// The respawn reopen of tests.
///
/// It opens the store registered for a genesis hash through a
/// [`TestStoreHost`], probes it, and builds the domain's `Resume` input with
/// `input`. A registered file that does not open is
/// refused with the store's error, and a genesis hash with no registration
/// with `ContextStoreError::StoreClosed`.
pub struct TestReopen<D: RunningContextDomain> {
    custody: Arc<TestStoreHost>,
    stores: RwLock<HashMap<[u8; 32], ReopenAs>>,
    input: Box<dyn Fn([u8; 32]) -> D::Input + Send + Sync>,
    calls: AtomicUsize,
    hold: RwLock<Option<Arc<ReopenHold>>>,
    probes: RwLock<Vec<StoreProbe>>,
}

impl<D: RunningContextDomain> std::fmt::Debug for TestReopen<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestReopen")
            .field("calls", &self.calls())
            .finish_non_exhaustive()
    }
}

impl<D: RunningContextDomain> TestReopen<D> {
    /// A reopen over `custody`'s stores whose `Resume` input for a genesis
    /// hash is `input(genesis_hash)`.
    pub fn new(
        custody: Arc<TestStoreHost>,
        input: impl Fn([u8; 32]) -> D::Input + Send + Sync + 'static,
    ) -> Self {
        Self {
            custody,
            stores: RwLock::new(HashMap::new()),
            input: Box::new(input),
            calls: AtomicUsize::new(0),
            hold: RwLock::new(None),
            probes: RwLock::new(Vec::new()),
        }
    }

    /// Registers the store a reopen of `genesis_hash` opens.
    pub fn register(&self, genesis_hash: [u8; 32], reopen_as: ReopenAs) {
        self.stores
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(genesis_hash, reopen_as);
    }

    /// Holds the next reopen until the returned hold is released.
    pub fn hold_next(&self) -> Arc<ReopenHold> {
        let hold = Arc::new(ReopenHold::default());
        *self.hold.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&hold));
        hold
    }

    /// How many reopens ran.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// The probes of every store a reopen opened, in order, taken out.
    pub fn take_probes(&self) -> Vec<StoreProbe> {
        std::mem::take(&mut *self.probes.write().unwrap_or_else(PoisonError::into_inner))
    }
}

#[async_trait]
impl<D> RunningContextReopen<D> for TestReopen<D>
where
    D: RunningContextDomain,
    D::StartRefusal: From<ContextStoreError>,
{
    async fn reopen(
        &self,
        genesis_hash: [u8; 32],
    ) -> Result<RunningContextStart<D>, D::StartRefusal> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let hold = self
            .hold
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(hold) = hold {
            hold.entered.notify_one();
            hold.release.notified().await;
        }
        let reopen_as = self
            .stores
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&genesis_hash)
            .cloned()
            .ok_or(ContextStoreError::StoreClosed)?;
        let mut store = self
            .custody
            .open(&reopen_as.path, reopen_as.genesis_hash)
            .await?;
        let probe = store.probe_for_test(reopen_as.close);
        self.probes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(probe);
        Ok(RunningContextStart {
            store,
            input: (self.input)(genesis_hash),
        })
    }
}
