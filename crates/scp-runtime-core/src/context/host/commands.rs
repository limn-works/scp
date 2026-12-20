//! The commands a running context's actor takes.

use tokio::sync::oneshot;

use super::error::{HostError, StartError};

/// One command to a running context's actor, carrying its reply channel.
pub(super) enum RunningContextCommand {
    /// Start the running context (`05-contexts.md` §5.16.2 "Start").
    Start {
        /// Where the actor sends the start's outcome.
        reply: oneshot::Sender<Result<(), StartError>>,
    },
    /// Flush and close the running context's store, then exit.
    Stop {
        /// Where the actor sends the stop's outcome.
        reply: oneshot::Sender<Result<(), HostError>>,
    },
}
