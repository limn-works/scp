//! The SCP runtime's per-context actor, supervisor, stores and transports (ADR-070 §2).
//!
//! `scp-runtime-core` holds every runtime module that is neither a types module
//! (`scp-runtime-types`) nor one of the 13 domains: the per-context actor and its
//! dispatch hub, the [`Supervisor`](context::supervisor::Supervisor), persistence,
//! the stores, sync, trust and push. The hub reaches each domain only through the
//! [`DomainHandlers`](context::domains::DomainHandlers) trait objects that the
//! assembly crate `scp-runtime` builds, so no core module names a domain crate.
//!
//! See `.docs/architecture.md` for the full crate layout and build phases.
//!
//! No impl here is of a trait with an `async fn` or an `-> impl Future` method; a trait
//! of this crate's own impls returns boxed futures instead. rustc asks which items of the
//! crate are reachable when it checks such an impl, before it type-checks bodies on
//! several threads. The answer needs the hidden type of every public `async fn`, so one
//! thread then type-checks most of the crate. On four threads that made every dependent
//! wait 9.2 s for this crate instead of 7.5 s.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

// Test targets require the `testing` feature: numerous `#[cfg(test)]` modules call
// `#[cfg(feature = "testing")]`-gated helpers. No dev-dependency edge turns it on,
// so every test command names the feature. This tripwire turns a missing
// `--features` into a clear message instead of a cryptic E0599.
#[cfg(all(test, not(feature = "testing")))]
compile_error!(
    "scp-runtime-core test targets require the `testing` feature: pass \
     `--features testing` (or `--features scp-runtime-core/testing` in a multi-package command)."
);

pub mod context;
pub mod crypto;
pub mod envelope;
pub mod identity;
pub mod push;
pub mod store;
pub mod sync;
pub mod trust;

#[cfg(test)]
#[path = "tests/custody_signer.rs"]
mod test_signer;

// Re-export the MLS module's primary types at the crate level for convenience.
pub use crypto::mls;

/// The control for the exit ban this crate's `clippy.toml` copies from the
/// root file (persistence spec §17.6, Connections at Process Exit): clippy
/// reports the reference below, so the expectation is met, and a copy that
/// loses the entry fails the lint run with `unfulfilled_lint_expectations`.
#[cfg(test)]
mod exit_ban_control {
    #[test]
    fn the_exit_ban_reports_process_exit() {
        // Taken as a value, never called.
        #[expect(clippy::disallowed_methods)]
        let exit: fn(i32) -> ! = std::process::exit;
        std::hint::black_box(exit);
    }
}
