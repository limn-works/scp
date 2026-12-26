//! [`RunningContextDomain`], the one value through which the context host's
//! runtime reaches running-context code, and the deps and state a running
//! context's actor owns.
//!
//! The trait lives here and its implementation in `scp-runtime-lifecycle`
//! (`running/handler.rs`), so this crate does not depend on a domain crate,
//! as with [`DomainHandlers`](crate::context::domains::DomainHandlers)
//! (ADR-070 §3). `scp_runtime::running_context_domain()` builds the domain a
//! production context host runs.
//!
//! A domain returns only its own errors: its start refusal, and the store's
//! error from a flush. Every error that names a dispatch outcome
//! ([`HostStartError`](super::HostStartError),
//! [`HostError`](super::HostError)) belongs to the host, which maps the
//! domain's errors into it.

use std::sync::Arc;

use async_trait::async_trait;
use scp_clock::Clock;
use zeroize::Zeroizing;

use super::{ContextSealedStorage, ContextStoreError, ObjectKind};

/// What a running context does at its start and before its store closes.
///
/// The actor calls both methods inside its own task. `start` runs once,
/// before the actor takes any command; `flush` runs once, on `Stop`, before
/// the host closes the store. The host closes the store itself: no method
/// receives it by value, and [`RunningContextDeps`] exposes no method that
/// closes or replaces it.
#[async_trait]
pub trait RunningContextDomain: Send + Sync + 'static {
    /// What a start carries to the actor: the start check's result, built
    /// before the store reaches the host.
    type Input: Send + 'static;

    /// Why the domain refuses a start.
    type StartRefusal: std::error::Error + Send + Sync + 'static;

    /// Starts the running context over the store `deps` holds.
    ///
    /// # Errors
    ///
    /// [`Self::StartRefusal`] refuses the start. The host then closes the
    /// store and the actor exits.
    async fn start(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
        input: Self::Input,
    ) -> Result<(), Self::StartRefusal>;

    /// Writes every value of `state` that the store does not hold yet,
    /// before the host closes the store.
    ///
    /// # Errors
    ///
    /// The store's error from a write. The host closes the store all the
    /// same and reports the flush's failure.
    async fn flush(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
    ) -> Result<(), ContextStoreError>;
}

/// How the context host respawns a crashed running context.
///
/// A respawn is a `Resume` start over the context's store, opened again
/// (ADR-049 Decision 10, "respawns from the persisted snapshot";
/// `05-contexts.md` §5.16.2 "Start", `Resume`).
///
/// It is a required field of the host's config, with no default and no
/// implementation that succeeds without opening the store. The part that
/// opens stores for production implements it; `testing::TestReopen`
/// implements it over a real store for tests.
#[async_trait]
pub trait RunningContextReopen<D: RunningContextDomain>: Send + Sync {
    /// Opens the store of `genesis_hash` again and builds its `Resume`
    /// start input.
    ///
    /// # Errors
    ///
    /// The domain's refusal when the store does not open or the `Resume`
    /// input cannot be built. The host counts it as a failed respawn.
    async fn reopen(
        &self,
        genesis_hash: [u8; 32],
    ) -> Result<super::RunningContextStart<D>, D::StartRefusal>;
}

/// The resources a running context's actor owns besides its state: the open
/// sealed store and the host's clock.
///
/// Its fields are private. Each method forwards one operation of
/// [`ContextSealedStorage`] except `close` and `end`, and none returns the
/// store, by reference or by value, so a domain can neither close nor swap
/// it.
pub struct RunningContextDeps {
    pub(super) store: ContextSealedStorage,
    pub(super) clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RunningContextDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningContextDeps")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl RunningContextDeps {
    pub(super) fn new(store: ContextSealedStorage, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// Hands the store back to the actor, which ends it.
    pub(super) fn into_store(self) -> ContextSealedStorage {
        self.store
    }

    /// The host's clock.
    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    /// The store's genesis hash ([`ContextSealedStorage::genesis_hash`]).
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        self.store.genesis_hash()
    }

    /// The store's current `state_key_seq`
    /// ([`ContextSealedStorage::state_key_seq`]).
    #[must_use]
    pub const fn state_key_seq(&self) -> u64 {
        self.store.state_key_seq()
    }

    /// The store's seal count under its current storage key
    /// ([`ContextSealedStorage::write_count`]).
    #[must_use]
    pub const fn write_count(&self) -> u64 {
        self.store.write_count()
    }

    /// [`ContextSealedStorage::put`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContextSealedStorage::put`].
    pub async fn put(
        &mut self,
        kind: ObjectKind,
        name: &str,
        value: &[u8],
    ) -> Result<(), ContextStoreError> {
        self.store.put(kind, name, value).await
    }

    /// [`ContextSealedStorage::get`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContextSealedStorage::get`].
    pub async fn get(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ContextStoreError> {
        self.store.get(kind, name).await
    }

    /// [`ContextSealedStorage::delete`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContextSealedStorage::delete`].
    pub async fn delete(
        &mut self,
        kind: ObjectKind,
        name: &str,
    ) -> Result<bool, ContextStoreError> {
        self.store.delete(kind, name).await
    }

    /// [`ContextSealedStorage::delete_prefix`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContextSealedStorage::delete_prefix`].
    pub async fn delete_prefix(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<u64, ContextStoreError> {
        self.store.delete_prefix(kind, prefix).await
    }

    /// [`ContextSealedStorage::list_names`].
    ///
    /// # Errors
    ///
    /// The errors of [`ContextSealedStorage::list_names`].
    pub async fn list_names(
        &mut self,
        kind: ObjectKind,
        prefix: &str,
    ) -> Result<Vec<String>, ContextStoreError> {
        self.store.list_names(kind, prefix).await
    }
}

/// A running context's state, which its actor owns by move.
#[derive(Debug)]
pub struct RunningContextState {
    genesis_hash: [u8; 32],
}

impl RunningContextState {
    /// The state of the running context `genesis_hash` before its start.
    pub(super) const fn new(genesis_hash: [u8; 32]) -> Self {
        Self { genesis_hash }
    }

    /// The genesis hash of the context this state belongs to: its store's
    /// genesis hash, under which the host registered it.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }
}
