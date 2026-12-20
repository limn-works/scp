//! The context host's errors.
//!
//! No variant carries a key or a decrypted value; a store error carries only
//! what `ContextStoreError` carries.

use super::ContextStoreError;

/// Why a running context did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// A running context with this genesis hash is already registered.
    #[error("context {} is already running", hex::encode(genesis_hash))]
    AlreadyRunning {
        /// The genesis hash of the running context.
        genesis_hash: [u8; 32],
    },

    /// The store was opened for another context than the start names.
    #[error(
        "the store of context {} was given to start context {}",
        hex::encode(store),
        hex::encode(start)
    )]
    StoreGenesisMismatch {
        /// The genesis hash the start names.
        start: [u8; 32],
        /// The genesis hash the store was opened for.
        store: [u8; 32],
    },

    /// The host has begun to drain and starts no running context.
    #[error("the context host is draining and starts no context")]
    HostShutDown,

    /// The actor's mailbox stayed full for the send timeout, or the actor did
    /// not answer within the reply timeout. The actor stays registered.
    #[error("the running context's actor did not take or answer the command in time")]
    ActorBusy,

    /// The actor exited before it answered: it panicked, or a `Stop` reached
    /// it first.
    #[error("the running context's actor exited before it answered")]
    ActorGone,

    /// The start was refused, and closing the refused store then failed too.
    #[error("start refused ({refusal}), and the store did not close: {stop}")]
    RefusedAndNotStopped {
        /// Why the start was refused.
        refusal: Box<Self>,
        /// Why the store did not close.
        #[source]
        stop: HostError,
    },
}

/// Why a context host operation on a running context failed.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// No running context with this genesis hash is registered.
    #[error("context {} is not running", hex::encode(genesis_hash))]
    NotRunning {
        /// The genesis hash asked for.
        genesis_hash: [u8; 32],
    },

    /// The running context's store refused, or did not close.
    #[error("running context store: {0}")]
    Store(#[source] ContextStoreError),

    /// The actor's mailbox stayed full for the send timeout, or the actor did
    /// not answer within the reply timeout. The actor stays registered.
    #[error("the running context's actor did not take or answer the command in time")]
    ActorBusy,

    /// The actor exited before it answered.
    #[error("the running context's actor exited before it answered")]
    ActorGone,
}

/// The running contexts that [`drain`](super::ContextHostSupervisor::drain)
/// did not stop cleanly, each with its error. Every other running context
/// stopped.
#[derive(Debug, thiserror::Error)]
#[error("{} running context(s) did not stop cleanly", failures.len())]
pub struct DrainError {
    /// Each running context whose stop failed, by genesis hash.
    pub failures: Vec<([u8; 32], HostError)>,
}
