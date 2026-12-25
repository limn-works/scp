//! The running-context domain (`05-contexts.md` §5.16.2 "Start"):
//! [`RunningContextHandler`], the
//! [`RunningContextDomain`](scp_runtime_core::context::host::RunningContextDomain)
//! that `scp-runtime`'s `running_context_domain()` builds for a node's
//! context host, and [`StartError`], its start refusal.

mod error;
mod handler;

#[cfg(test)]
#[path = "running_tests.rs"]
mod tests;

pub use error::StartError;
pub use handler::RunningContextHandler;
