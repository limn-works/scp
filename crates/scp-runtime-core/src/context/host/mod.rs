//! A node's context host runtime (`05-contexts.md` §5.16.1 and §5.16.2
//! "Start").
//!
//! A node runs each context it hosts as one running context. The context
//! host's runtime is [`ContextHostSupervisor`]: a registry of running-context
//! actors keyed by `genesis_hash`, whose dispatch surface holds only
//! running-context operations. It holds no member `Supervisor`, no
//! `ActorDeps`, no `KeyResolver`, no transport, no `KeyPackage` store and no
//! `OwnedIdentityDid`, and its config has a field for none of them, so a
//! member operation on a context host does not compile (see
//! [`context_host_supervisor_has_no_create_context`]).
//!
//! ```text
//! ContextHostSupervisor::dispatch_start_context(RunningContextStart)
//!   └─ registers one RunningContextActor per genesis_hash, mailbox of
//!      ACTOR_MAILBOX_CAPACITY, plus a watchdog that awaits its exit
//!   └─ Start command → actor → RunningContextDomain::start
//!        (scp-runtime-lifecycle's RunningContextHandler)
//! ContextHostSupervisor::dispatch_stop_context(genesis_hash)
//!   └─ Stop command → actor → RunningContextDomain::stop (closes the store)
//!   └─ handle removed; HostEvent::StoppedByHost
//! ContextHostSupervisor::drain()
//!   └─ refuses later starts, stops every running context, awaits every task
//! ```
//!
//! A started running context is one actor that owns its open sealed store
//! ([`ContextSealedStorage`]) by move. The store arrives open: its caller
//! opened it through host custody under the process's one connection fence,
//! and the host builds no store config of its own. An actor that exits without a `Stop`
//! (a panic) is reported as [`HostEvent::ActorExited`] and is not respawned:
//! a respawn reopens the store, which is a `Resume` start, and only the host
//! starts one.
//!

// The sealed store's items, named here and nowhere else in this module, so a
// move of the store changes this one block.
#[cfg(test)]
use crate::context::store::ObjectKind;
use crate::context::store::{ContextSealedStorage, ContextStoreError};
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

pub use domain::{RunningContextDeps, RunningContextDomain, RunningContextState};
pub use error::{DrainError, HostError, StartError};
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
/// use scp_runtime_core::context::host::ContextHostSupervisor;
///
/// async fn create(host: Arc<ContextHostSupervisor>) {
///     let _ = host.dispatch_create_context().await;
/// }
/// ```
///
/// The running-context operation compiles:
///
/// ```no_run
/// use std::sync::Arc;
/// use scp_runtime_core::context::host::{ContextHostSupervisor, RunningContextStart};
///
/// async fn start(host: Arc<ContextHostSupervisor>, start: RunningContextStart) {
///     let _ = host.dispatch_start_context(start).await;
/// }
/// ```
pub mod context_host_supervisor_has_no_create_context {}

/// The other misuses the context host's public signatures forbid.
///
/// Each case must fail to compile with the error code it names. The running misuses
/// (a second start, a stop of a context that is not running, a start after
/// the drain, a store of another context) are tested in
/// `crates/scp-runtime/tests/context_host_misuse.rs`.
///
/// A running context's state is built only by the host:
///
/// ```compile_fail,E0624
/// use scp_runtime_core::context::host::RunningContextState;
/// let _ = RunningContextState::new([0; 32]);
/// ```
///
/// Every field of the host's config is required:
///
/// ```compile_fail,E0063
/// use scp_runtime_core::context::host::ContextHostSupervisorConfig;
/// fn build(events: tokio::sync::broadcast::Sender<scp_runtime_core::context::host::HostEvent>) {
///     let _ = ContextHostSupervisorConfig { events };
/// }
/// ```
///
/// The config has no default domain or clock:
///
/// ```compile_fail,E0599
/// use scp_runtime_core::context::host::ContextHostSupervisorConfig;
/// let _ = ContextHostSupervisorConfig::default();
/// ```
///
/// No caller reaches a running context's mailbox:
///
/// ```compile_fail,E0603
/// use scp_runtime_core::context::host::commands::RunningContextCommand;
/// ```
pub mod context_host_misuse {}
