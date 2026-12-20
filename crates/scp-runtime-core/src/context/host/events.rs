//! What the context host reports to its host (`05-contexts.md` §5.16.2
//! "Start": a running context reports to its host).

/// A change in a running context's life, sent on the
/// [`ContextHostSupervisorConfig::events`](super::ContextHostSupervisorConfig::events)
/// channel.
///
/// An event is a notification beside each dispatch method's own result; an
/// event that no subscriber receives is dropped. [`Self::ActorExited`] is the
/// one report of an exit that no dispatch caused, and the watchdog also logs
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEvent {
    /// A running context started.
    Started {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// The host stopped a running context, with `dispatch_stop_context` or
    /// `drain`.
    StoppedByHost {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
    },
    /// A running context's actor exited without a `Stop`. It is unregistered
    /// and not respawned.
    ActorExited {
        /// The running context's genesis hash.
        genesis_hash: [u8; 32],
        /// Whether the actor panicked. The panic payload is never read
        /// (ADR-049 Decision 10).
        panicked: bool,
    },
}
