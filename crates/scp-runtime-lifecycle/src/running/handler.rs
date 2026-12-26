//! [`RunningContextHandler`], the running-context domain.

use async_trait::async_trait;
use scp_runtime_core::context::host::{
    RunningContextDeps, RunningContextDomain, RunningContextState,
};
use scp_runtime_core::context::store::ContextStoreError;

use super::StartError;

/// The running-context domain a production context host runs;
/// `scp_runtime::running_context_domain()` builds it.
#[derive(Debug, Clone, Copy)]
pub struct RunningContextHandler;

#[async_trait]
impl RunningContextDomain for RunningContextHandler {
    /// No start step exists in this part, so a start carries nothing.
    // Stub — see RCTX-015: its start check builds a `VerifiedStart`, which
    // becomes this input.
    type Input = ();
    type StartRefusal = StartError;

    /// Runs no step: the running context's start steps are not built yet.
    /// The host registers the context and its actor owns the store.
    // Stub — see RCTX-017: the `Found` start founds the group here, and
    // RCTX-015's `Resume` and `Import` starts run their checks' result here.
    async fn start(
        &self,
        _deps: &mut RunningContextDeps,
        _state: &mut RunningContextState,
        (): (),
    ) -> Result<(), StartError> {
        Ok(())
    }

    /// Writes nothing: `RunningContextState` holds only the genesis hash,
    /// which the store already binds, so the store holds every value of the
    /// state before the host closes it.
    async fn flush(
        &self,
        _deps: &mut RunningContextDeps,
        _state: &mut RunningContextState,
    ) -> Result<(), ContextStoreError> {
        Ok(())
    }
}
