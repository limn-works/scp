//! The commands a running context's actor takes from its mailbox.
//!
//! The start is not a mailbox command: the actor is built with it and runs
//! it before it reads the mailbox, so a start runs once and precedes every
//! command.

/// One command to a running context's actor. No command carries a reply
/// channel: the actor's exit is its outcome, which the context's watchdog
/// publishes.
pub(super) enum RunningContextCommand {
    /// Flush the running context's state, close its store, then exit.
    Stop,
}
