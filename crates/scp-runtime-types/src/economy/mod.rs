//! Economic governance — async runtime.
//!
//! Pure types are in `scp-protocol::economy`. This module retains the async
//! modules: adapter, credentials, integration, receipt.

pub mod adapter;
pub mod credentials;
pub mod integration;
pub mod receipt;
pub mod receipt_signature;
