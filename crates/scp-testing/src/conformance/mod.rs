//! Conformance test macros for SCP trait implementations.
//!
//! Each conformance macro generates a suite of tests that validate an
//! implementation of a core SCP trait against the protocol specification.
//! Mirrors the pattern established for transport conformance (spec section
//! 16.12.1) and blob store conformance (spec section 17.11, 17.13).

pub mod attestation;
#[cfg(feature = "relay-conformance")]
pub mod blob_store;
pub mod key_custody;
pub mod next_set_custody;
#[cfg(feature = "harness")]
pub mod outlet_registration;
#[cfg(feature = "harness")]
pub mod payment;
pub mod push;
pub mod storage;
#[cfg(feature = "relay-conformance")]
pub mod transport;
