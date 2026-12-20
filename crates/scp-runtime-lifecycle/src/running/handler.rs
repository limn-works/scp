//! [`RunningContextHandler`], the running-context domain.

use async_trait::async_trait;
use scp_runtime_core::context::host::{
    HostError, RunningContextDeps, RunningContextDomain, RunningContextState, StartError,
};

use super::helpers;

/// The running-context domain a node's context host runs each running
/// context with. `scp_runtime::running_context_domain()` is its one
/// production constructor.
#[derive(Debug, Clone, Copy)]
pub struct RunningContextHandler;

#[async_trait]
impl RunningContextDomain for RunningContextHandler {
    /// Checks that the store was opened for the context the start names.
    async fn start(
        &self,
        deps: &mut RunningContextDeps,
        state: &mut RunningContextState,
    ) -> Result<(), StartError> {
        helpers::check_store_genesis(deps, state)
    }

    /// Flushes and closes the store.
    async fn stop(
        &self,
        deps: RunningContextDeps,
        _state: RunningContextState,
    ) -> Result<(), HostError> {
        helpers::close_store(deps).await
    }
}
