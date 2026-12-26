//! A node's context host runtime (`05-contexts.md` §5.16.1 and §5.16.2
//! "Start").
//!
//! A node runs each context it hosts as one running context. The context
//! host's runtime is [`ContextHostSupervisor`]: a registry of running-context
//! actors keyed by their stores' genesis hashes, whose dispatch surface holds
//! only running-context operations. It holds no member `Supervisor`, no
//! `ActorDeps`, no `KeyResolver`, no transport, no `KeyPackage` store and no
//! `OwnedIdentityDid`, and its config has a field for none of them, so a
//! member operation on a context host does not compile (see
//! [`context_host_supervisor_has_no_create_context`]).
//!
//! ```text
//! ContextHostSupervisor::dispatch_start_context(RunningContextStart { store, input })
//!   └─ registers one RunningContextActor under store.genesis_hash(), mailbox
//!      of ACTOR_MAILBOX_CAPACITY, plus one watchdog that awaits its exit
//!   └─ actor → RunningContextDomain::start(input)
//!        (scp-runtime-lifecycle's RunningContextHandler) → HostEvent::Started
//! ContextHostSupervisor::dispatch_stop_context(genesis_hash)
//!   └─ stop signal, outside the mailbox → actor → RunningContextDomain::flush
//!      → store end
//!   └─ watchdog removes the entry, publishes the outcome,
//!      HostEvent::StoppedByHost or HostEvent::StopFailed
//! ContextHostSupervisor::drain_with_deadline(deadline, on_late)
//!   └─ refuses later starts and respawns, stops every running context,
//!      awaits every task
//! watchdog, on a crash (a panic after the start, before any stop)
//!   └─ CrashWindow::record → HostEvent::Crashed; below the threshold
//!      RunningContextReopen::reopen → a new actor's `Resume` start, each
//!      bounded by the reply timeout, holding the host only as a Weak
//! ```
//!
//! A started running context is one actor that owns its open sealed store
//! ([`ContextSealedStorage`]) by move. The store arrives open: its caller
//! opened it through host custody under the fence of the instance or
//! executable that opened it, and the host builds no store config of its
//! own. Every path that ends a running context ends its store through
//! [`ContextSealedStorage::end`]; an actor that panics ends its store before
//! its task completes, and a store handle dropped open closes on a blocking
//! thread.
//!
//! A crash is a panic of an actor whose start completed, that no stop has
//! claimed, before the drain began (ADR-049 Decision 10). The host counts it
//! in the context's crash record and, below three crashes in sixty seconds,
//! respawns the context once by a `Resume` start through
//! [`RunningContextReopen`]; a failed respawn counts as a crash, and the
//! third poisons the context. Any other exit that completes no `Stop` is
//! reported as [`HostEvent::ActorExited`], and no respawn follows it.

// The sealed store's items, named here and nowhere else in this module, so a
// move of the store changes this one block.
pub use crate::context::store::StoreLock;
use crate::context::store::{ContextSealedStorage, ContextStoreError, ObjectKind, StoreEnd};
#[cfg(any(test, feature = "testing"))]
use crate::context::store::{
    ContextStoreConfig, HostWrapping, create_context_store, open_context_store,
};

mod actor;
mod commands;
mod domain;
mod error;
mod events;
mod supervisor;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;

pub use domain::{
    RunningContextDeps, RunningContextDomain, RunningContextReopen, RunningContextState,
};
pub use error::{DrainReport, HostDrain, HostError, HostStartError, Refusal, StopStep};
pub use events::HostEvent;
pub use supervisor::{
    ContextHostSupervisor, ContextHostSupervisorConfig, RunningContextStart, StartedContext,
};

/// A member operation on a context host does not compile: the context host's
/// runtime has no `dispatch_create_context`, nor any other member-side
/// dispatch, and no accessor to a member `Supervisor`.
///
/// ```compile_fail,E0599
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::{ContextHostSupervisor, RunningContextDomain};
///
/// async fn create<D: RunningContextDomain>(host: Arc<ContextHostSupervisor<D>>) {
///     let _ = host.dispatch_create_context().await;
/// }
/// ```
///
/// The running-context operation compiles:
///
/// ```no_run
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::{
///     ContextHostSupervisor, RunningContextDomain, RunningContextStart,
/// };
///
/// async fn start<D: RunningContextDomain>(
///     host: Arc<ContextHostSupervisor<D>>,
///     start: RunningContextStart<D>,
/// ) {
///     let _ = host.dispatch_start_context(start).await;
/// }
/// ```
pub mod context_host_supervisor_has_no_create_context {}

/// The other misuses the context host's public signatures forbid. Each case
/// must fail to compile with the error code it names, and each has a twin
/// that compiles.
///
/// The running misuses (a second start, a stop of a context that is not
/// running, a start after the drain) are tested in
/// `crates/scp-runtime/tests/context_host_misuse.rs`.
///
/// A running context's state is built only by the host:
///
/// ```compile_fail,E0624
/// use scp_runtime_core::context::host::RunningContextState;
/// let _ = RunningContextState::new([0; 32]);
/// ```
///
/// Its genesis hash is readable:
///
/// ```no_run
/// use scp_runtime_core::context::host::RunningContextState;
/// fn read(state: &RunningContextState) -> [u8; 32] {
///     *state.genesis_hash()
/// }
/// ```
///
/// Every field of the host's config is required; a config without the
/// respawn's reopen does not compile:
///
/// ```compile_fail,E0063
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::{
///     ContextHostSupervisorConfig, HostEvent, RunningContextDomain,
/// };
/// fn build<D: RunningContextDomain>(
///     clock: Arc<dyn scp_clock::Clock>,
///     domain: Arc<D>,
///     events: tokio::sync::broadcast::Sender<HostEvent>,
/// ) {
///     let _ = ContextHostSupervisorConfig::<D> {
///         clock,
///         domain,
///         events,
///     };
/// }
/// ```
///
/// A config with every field compiles:
///
/// ```no_run
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::{
///     ContextHostSupervisorConfig, HostEvent, RunningContextDomain, RunningContextReopen,
/// };
/// fn build<D: RunningContextDomain>(
///     clock: Arc<dyn scp_clock::Clock>,
///     domain: Arc<D>,
///     reopen: Arc<dyn RunningContextReopen<D>>,
///     events: tokio::sync::broadcast::Sender<HostEvent>,
/// ) -> ContextHostSupervisorConfig<D> {
///     ContextHostSupervisorConfig {
///         clock,
///         domain,
///         reopen,
///         events,
///     }
/// }
/// ```
///
/// The config has no default domain, clock or reopen:
///
/// ```compile_fail,E0599
/// use scp_runtime_core::context::host::{ContextHostSupervisorConfig, RunningContextDomain};
/// fn build<D: RunningContextDomain>() {
///     let _ = ContextHostSupervisorConfig::<D>::default();
/// }
/// ```
///
/// A start names no genesis hash: the host reads it from the store.
///
/// ```compile_fail,E0560
/// use scp_runtime_core::context::host::{RunningContextDomain, RunningContextStart};
/// use scp_runtime_core::context::store::ContextSealedStorage;
/// fn build<D: RunningContextDomain>(store: ContextSealedStorage, input: D::Input) {
///     let _ = RunningContextStart::<D> {
///         genesis_hash: [0; 32],
///         store,
///         input,
///     };
/// }
/// ```
///
/// A start of the store and the input compiles:
///
/// ```no_run
/// use scp_runtime_core::context::host::{RunningContextDomain, RunningContextStart};
/// use scp_runtime_core::context::store::ContextSealedStorage;
/// fn build<D: RunningContextDomain>(
///     store: ContextSealedStorage,
///     input: D::Input,
/// ) -> RunningContextStart<D> {
///     RunningContextStart { store, input }
/// }
/// ```
///
/// A domain builds no deps of its own:
///
/// ```compile_fail,E0451
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::RunningContextDeps;
/// use scp_runtime_core::context::store::ContextSealedStorage;
/// fn build(store: ContextSealedStorage, clock: Arc<dyn scp_clock::Clock>) {
///     let _ = RunningContextDeps { store, clock };
/// }
/// ```
///
/// A domain reaches no `&mut ContextSealedStorage`, by method or by field, so
/// it can neither close nor swap the store:
///
/// ```compile_fail,E0599
/// use scp_runtime_core::context::host::RunningContextDeps;
/// fn swap(deps: &mut RunningContextDeps) {
///     let _ = deps.store_mut();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use scp_runtime_core::context::host::RunningContextDeps;
/// fn swap(deps: &mut RunningContextDeps) {
///     let _ = &mut deps.store;
/// }
/// ```
///
/// The store's operations, forwarded, compile:
///
/// ```no_run
/// use scp_runtime_core::context::host::RunningContextDeps;
/// use scp_runtime_core::context::store::{ContextStoreError, ObjectKind};
/// async fn write(deps: &mut RunningContextDeps) -> Result<(), ContextStoreError> {
///     let _ = deps.genesis_hash();
///     deps.put(ObjectKind::Snapshot, "name", b"value").await
/// }
/// ```
///
/// No caller reaches a running context's mailbox:
///
/// ```compile_fail,E0603
/// use scp_runtime_core::context::host::commands::RunningContextCommand;
/// ```
///
/// The host's public items are reachable:
///
/// ```no_run
/// use scp_runtime_core::context::host::HostEvent;
/// ```
pub mod context_host_misuse {}
