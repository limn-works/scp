//! The steps of the running-context domain, one function each.

use scp_runtime_core::context::host::{
    HostError, RunningContextDeps, RunningContextState, StartError,
};

/// Refuses a start whose store was opened for another context than the one
/// the start registered.
///
/// # Errors
///
/// [`StartError::StoreGenesisMismatch`] naming both genesis hashes.
pub(super) fn check_store_genesis(
    deps: &RunningContextDeps,
    state: &RunningContextState,
) -> Result<(), StartError> {
    let start = *state.genesis_hash();
    let store = *deps.store.genesis_hash();
    if store != start {
        return Err(StartError::StoreGenesisMismatch { start, store });
    }
    Ok(())
}

/// Flushes and closes the running context's store. Every write committed in
/// its own transaction, so the flush is the store's write-ahead-log
/// truncation inside its close; the close also settles an operation whose
/// future was dropped, and on success drops the store's keys.
///
/// # Errors
///
/// [`HostError::Store`] carrying whichever `ContextStoreError` the close
/// returns, `BlockingTaskFailed` among them. The deps, and the store handle
/// with them, drop on return either way, so no operation runs after a stop.
pub(super) async fn close_store(mut deps: RunningContextDeps) -> Result<(), HostError> {
    deps.store.close().await.map_err(HostError::Store)
}
