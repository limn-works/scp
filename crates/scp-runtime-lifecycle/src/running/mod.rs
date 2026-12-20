//! The running-context domain (`05-contexts.md` §5.16.2 "Start"):
//! [`RunningContextHandler`], the
//! [`RunningContextDomain`](scp_runtime_core::context::host::RunningContextDomain)
//! that `scp-runtime`'s `running_context_domain()` installs in a node's
//! context host.
//!
//! `handler.rs` implements the trait and calls one function of `helpers.rs`
//! per step, so each step is a single call a later change replaces.

mod handler;
mod helpers;

#[cfg(test)]
#[path = "running_tests.rs"]
mod tests;

pub use handler::RunningContextHandler;
