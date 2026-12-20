//! [`RunningContextDomain`], the one value through which the context host's
//! runtime reaches running-context code, and the deps and state a running
//! context's actor owns.
//!
//! The trait lives here and its implementation in `scp-runtime-lifecycle`
//! (`running/handler.rs`), so this crate does not depend on a domain crate,
//! as with [`DomainHandlers`](crate::context::domains::DomainHandlers)
//! (ADR-070 §3). The assembly crate's `running_context_domain()` is its only
//! production constructor.

use std::sync::Arc;

use async_trait::async_trait;
use scp_clock::Clock;

use super::ContextSealedStorage;
use super::error::{HostError, StartError};

/// What a running context does at `Start` and `Stop`.
///
/// The actor calls both methods inside its own task, in mailbox order.
/// `start` runs once, on the first command; `stop` runs once, on `Stop`, on a
/// refused start, or when every handle to the actor has dropped, and consumes
/// the deps and the state, so no operation runs after it.
#[async_trait]
pub trait RunningContextDomain: Send + Sync {
    /// Starts the running context over the store `deps` owns.
    ///
    /// # Errors
    ///
    /// A [`StartError`] that refuses the start. The actor then calls
    /// [`Self::stop`] and exits.
    async fn start(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
    ) -> Result<(), StartError>;

    /// Flushes and closes the running context's store.
    ///
    /// # Errors
    ///
    /// [`HostError::Store`] when the store does not close.
    async fn stop(
        &self,
        deps: RunningContextDeps,
        state: RunningContextState,
    ) -> Result<(), HostError>;
}

/// The non-state resources a running context's actor owns.
///
/// The actor owns it by move; nothing outside the actor's task reaches the
/// store.
pub struct RunningContextDeps {
    /// The running context's open sealed store (`05-contexts.md` §5.16.2
    /// item 8).
    pub store: ContextSealedStorage,
    /// The host's clock.
    pub clock: Arc<dyn Clock>,
    /// The running-context domain the actor dispatches to.
    pub domain: Arc<dyn RunningContextDomain>,
}

impl std::fmt::Debug for RunningContextDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningContextDeps")
            .field("store", &self.store)
            .finish_non_exhaustive()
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

    /// The genesis hash of the context this state belongs to: the hash the
    /// host registered the running context under.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }
}
