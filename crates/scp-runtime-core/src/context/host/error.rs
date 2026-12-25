//! The context host's errors.
//!
//! No variant carries a key or a decrypted value; a store error carries only
//! what `ContextStoreError` carries. A delivery failure says whether the
//! command reached the actor: [`HostError::NotTaken`] means nothing
//! happened, and a retry is safe; `Unanswered` means the actor took the
//! command and its outcome arrives as a [`HostEvent`](super::HostEvent);
//! `ActorGone` means the actor panicked before it reported an outcome.

use std::sync::Arc;

use super::{ContextStoreError, StoreLock};

/// Why a running context did not start. `R` is the domain's
/// [`StartRefusal`](super::RunningContextDomain::StartRefusal).
#[derive(Debug, thiserror::Error)]
pub enum HostStartError<R> {
    /// A running context with this genesis hash is registered. The refused
    /// store closed.
    #[error("context {} is already running", hex::encode(genesis_hash))]
    AlreadyRunning {
        /// The store's genesis hash.
        genesis_hash: [u8; 32],
    },

    /// The host has begun to drain and starts no running context. The
    /// refused store closed.
    #[error("the context host is draining and starts no context")]
    HostShutDown,

    /// A respawn of this context is running (ADR-049 Decision 10). The
    /// refused store closed; a start after the respawn ends can succeed.
    #[error("context {} is respawning after a crash", hex::encode(genesis_hash))]
    ActorCrashed {
        /// The store's genesis hash.
        genesis_hash: [u8; 32],
    },

    /// The actor took the start and reported no outcome within the reply
    /// timeout. Its outcome arrives as an event: `Started`, or
    /// `StartRefused`.
    #[error("the running context's actor took the start and did not answer in time")]
    Unanswered,

    /// The actor panicked before it reported the start's outcome; the host
    /// reports `ActorExited { panicked: true }`.
    #[error("the running context's actor panicked before it answered")]
    ActorGone,

    /// The domain refused the start. The store closed, and the actor exited.
    #[error("the running context refused to start: {0}")]
    Refused(#[source] R),

    /// The start was refused, and the refused store's close failed.
    #[error("start refused ({refusal}), and the store did not close: {error}")]
    RefusedAndNotClosed {
        /// Why the start was refused.
        refusal: Refusal<R>,
        /// Why the store did not close.
        #[source]
        error: Arc<ContextStoreError>,
        /// Whether the store's file lock is released.
        lock: StoreLock,
    },
}

/// Why a start was refused, inside [`HostStartError::RefusedAndNotClosed`].
#[derive(Debug, thiserror::Error)]
pub enum Refusal<R> {
    /// As [`HostStartError::AlreadyRunning`].
    #[error("context {} is already running", hex::encode(genesis_hash))]
    AlreadyRunning {
        /// The store's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// As [`HostStartError::HostShutDown`].
    #[error("the context host is draining")]
    HostShutDown,
    /// As [`HostStartError::ActorCrashed`].
    #[error("context {} is respawning after a crash", hex::encode(genesis_hash))]
    ActorCrashed {
        /// The store's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// As [`HostStartError::Refused`].
    #[error("{0}")]
    Domain(R),
}

/// Which step of a stop failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopStep {
    /// The domain's `flush`. The host closed the store all the same.
    Flush,
    /// The store's close.
    Close,
}

/// Why a stop of a running context failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum HostError {
    /// No running context with this genesis hash is registered.
    #[error("context {} is not running", hex::encode(genesis_hash))]
    NotRunning {
        /// The genesis hash asked for.
        genesis_hash: [u8; 32],
    },

    /// The context's actor crashed and its respawn is running, or its last
    /// respawn failed below the crash threshold (ADR-049 Decision 10). A
    /// stop during a respawn can be retried once the respawn ends.
    #[error(
        "context {} crashed and is respawning or failed to respawn",
        hex::encode(genesis_hash)
    )]
    ActorCrashed {
        /// The genesis hash asked for.
        genesis_hash: [u8; 32],
    },

    /// The context crashed three times within 60 seconds and is poisoned:
    /// the host respawns it no more, and only a start brings it back
    /// (ADR-049 Decision 10).
    #[error(
        "context {} is poisoned after repeated crashes",
        hex::encode(genesis_hash)
    )]
    ContextPoisoned {
        /// The genesis hash asked for.
        genesis_hash: [u8; 32],
    },

    /// The actor's mailbox stayed full for the send timeout: the stop did
    /// not reach the actor, and a retry is safe.
    #[error("the running context's actor did not take the command in time")]
    NotTaken,

    /// The actor took the stop and reported no outcome within the reply
    /// timeout. Its outcome arrives as an event: `StoppedByHost`,
    /// `StopFailed`, or `ActorExited`.
    #[error("the running context's actor took the stop and did not answer in time")]
    Unanswered,

    /// The actor panicked before it reported the stop's outcome; the host
    /// reports `ActorExited { panicked: true }`.
    #[error("the running context's actor panicked before it answered")]
    ActorGone,

    /// The stop ran, and its flush or its close failed. The actor exited
    /// and the store's keys dropped; `lock` says whether the store's file
    /// lock is released.
    #[error("the running context's {step:?} failed: {error}")]
    StopFailed {
        /// The step that failed.
        step: StopStep,
        /// The store's error.
        #[source]
        error: Arc<ContextStoreError>,
        /// Whether the store's file lock is released.
        lock: StoreLock,
    },
}

/// What a drain reports once it ends: each running context that did not
/// stop cleanly, with its error. A context whose stop succeeded, a
/// concurrent stop's included, is not listed.
#[derive(Debug, Clone, Default)]
pub struct DrainReport {
    /// Each running context whose stop failed, by genesis hash.
    pub failures: Vec<([u8; 32], HostError)>,
}

/// The result of
/// [`ContextHostSupervisor::drain_with_deadline`](super::ContextHostSupervisor::drain_with_deadline).
#[derive(Debug)]
pub enum HostDrain {
    /// The drain ended within the deadline.
    Finished(DrainReport),
    /// The drain task ended without returning.
    Failed(crate::context::supervisor::JoinFailure),
    /// The deadline passed first. The drain keeps running, and its final
    /// report goes to the `on_late` callback.
    TimedOut {
        /// The failures heard before the deadline.
        failures: Vec<([u8; 32], HostError)>,
        /// The running contexts not yet heard from, in byte order.
        pending: Vec<[u8; 32]>,
    },
}
