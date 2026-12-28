//! Identity types and utilities for SCP — pure protocol types.
//!
//! Pure module re-exports. Async modules (blocking, recovery,
//! `custody_migration`, scpid sign/verify) stay in scp-runtime.

pub mod attestation;
pub mod attestation_composite;
pub mod block_list;
pub mod scpid;
