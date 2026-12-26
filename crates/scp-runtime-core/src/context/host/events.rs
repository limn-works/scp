//! What the context host reports to its host (`05-contexts.md` §5.16.2
//! "Start": a running context reports to its host).

use super::{StopStep, StoreLock};

/// A change in a running context's life, sent on the
/// [`ContextHostSupervisorConfig::events`](super::ContextHostSupervisorConfig::events)
/// channel.
///
/// The task that owns an outcome sends its event: the actor sends
/// [`Self::Started`] before it answers the start, and the context's watchdog
/// sends every exit event after it removes the registry entry. No dispatch
/// method sends one, so a dispatch future that is dropped or times out loses
/// no event and reorders none. An event that no subscriber receives is
/// dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEvent {
    /// A running context started.
    Started {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// The domain refused a start inside the actor; the store closed or its
    /// close failed, as the start's error says.
    StartRefused {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// The host stopped a running context: its flush and its store's close
    /// succeeded.
    StoppedByHost {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// The host stopped a running context, and its flush or its store's
    /// close failed.
    StopFailed {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
        /// The step that failed.
        step: StopStep,
        /// Whether the store's file lock is released.
        lock: StoreLock,
    },
    /// A started running context's actor panicked with no stop sent and no
    /// drain begun: a crash (ADR-049 Decision 10). Below the threshold the
    /// host respawns it through a `Resume` start; `poisoned` means the crash
    /// reached the threshold and the host respawns it no more.
    Crashed {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
        /// Whether the crash poisoned the context.
        poisoned: bool,
    },
    /// A respawn after a crash failed: the reopen refused, the reopened
    /// store named another context, or the respawned start was refused or
    /// panicked. It counts as a crash; `poisoned` means it reached the
    /// threshold.
    RespawnFailed {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
        /// Whether the failed respawn poisoned the context.
        poisoned: bool,
    },
    /// A running context's actor exited without completing a stop, and no
    /// respawn followed: it panicked before its start completed, after its
    /// stop signal fired, or after the drain began, or the host dropped and
    /// the actor ended its store. Every exit event is sent after the actor's
    /// task returned, so the store has ended when a subscriber reads it.
    ActorExited {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
        /// Whether the actor panicked. The panic payload is never read
        /// (ADR-049 Decision 10).
        panicked: bool,
    },
}
