#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! One participant's own judgments and private records.
//! No tokio, no async, no `OpenMLS`, no scp-platform.
//!
//! ADR-074 decides what belongs here with one question: must every member of a
//! context compute the same answer?
//!
//! - Yes: the code belongs in `scp-protocol`. Shared rules, wire formats and context
//!   state live there.
//! - No: the code belongs here. A participant judges an invitation, an outlet, a
//!   device attestation, an identity's Sybil signals, a record's provenance or a cost
//!   for itself, and keeps its petnames and private state to itself.

pub mod context;
pub mod discovery;
pub mod economy;
pub mod identity;
pub mod provenance;
pub mod sync;
pub mod trust;
