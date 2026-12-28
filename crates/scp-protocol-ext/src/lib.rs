#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Pure sync protocol logic that no crate below `scp-runtime-governance` uses.
//! No tokio, no async, no `OpenMLS`, no scp-platform.
//!
//! ADR-074: `scp-protocol` sits below every crate of the runtime's build chain, so
//! each of them waits for all of its code. A module lives here instead when
//! `scp-mls`, `scp-identity`, `scp-runtime-types`, `scp-runtime-core` and
//! `scp-protocol` itself do not use it, and when it needs only what `scp-protocol`
//! makes public. This crate then builds beside that chain.
//!
//! A module that one of those crates starts to use may stay here: the crate then
//! depends on this one, which builds beside `scp-mls` and `scp-runtime-types`.

pub mod context;
pub mod discovery;
pub mod economy;
pub mod envelope;
pub mod identity;
pub mod provenance;
pub mod sync;
pub mod trust;
