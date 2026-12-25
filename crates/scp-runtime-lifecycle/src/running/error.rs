//! [`StartError`], why the running-context domain refuses a start.

use scp_runtime_core::context::store::ContextStoreError;

/// Why the running-context domain refuses a start (`05-contexts.md`
/// §5.16.2 "Start"). The context host carries it inside
/// `HostStartError::Refused`.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The running context's sealed store refused.
    #[error("running context store: {0}")]
    Store(#[from] ContextStoreError),
}
