//! The commands a running context's actor takes from its mailbox.
//!
//! The start is not a mailbox command: the actor is built with it and runs
//! it before it reads the mailbox, so a start runs once and precedes every
//! command. The stop is not a mailbox command either: it is a signal the
//! registry entry holds, so a full mailbox never refuses it. This part has
//! no production command.

/// One command to a running context's actor. No command carries a reply
/// channel: the actor's exit is its outcome, which the context's watchdog
/// publishes.
pub(super) enum RunningContextCommand {
    /// Run a test's closure on the actor's task; a closure that panics
    /// reaches the crash path (ADR-049 Decision 10 permits a test-only fault
    /// seam). No build but this crate's tests compiles it.
    #[cfg(test)]
    RunForTest(Box<dyn FnOnce() + Send>),
}
