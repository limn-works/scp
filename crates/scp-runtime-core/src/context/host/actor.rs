//! A running context's actor and the handle the context host sends to it.
//!
//! One tokio task per running context owns that context's
//! [`RunningContextDeps`] (its open sealed store among them) and its
//! [`RunningContextState`] by move, and takes commands from a bounded mailbox
//! (ADR-049 Decision 1). The task returns an [`ActorExit`] that tells the
//! watchdog why it ended; a panic reaches the watchdog as a `JoinError`.

use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use super::commands::RunningContextCommand;
use super::domain::{RunningContextDeps, RunningContextState};
use super::error::StartError;
use crate::context::actor::handle::{REPLY_TIMEOUT, SEND_TIMEOUT};
use crate::context::supervisor::ACTOR_MAILBOX_CAPACITY;

/// A running context's mailbox: [`ACTOR_MAILBOX_CAPACITY`] commands, the
/// capacity of a member context's actor (ADR-049).
pub(super) fn mailbox() -> (
    mpsc::Sender<RunningContextCommand>,
    mpsc::Receiver<RunningContextCommand>,
) {
    mpsc::channel(ACTOR_MAILBOX_CAPACITY)
}

/// Why a running context's actor task returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActorExit {
    /// It ran `Stop`; the stop's caller has the outcome.
    Stopped,
    /// Its start was refused and it closed its store; the start's caller has
    /// the outcome.
    StartRefused,
    /// Every handle dropped before a `Stop`; it closed its store.
    InboxClosed,
}

/// A running context's actor.
pub(super) struct RunningContextActor {
    deps: RunningContextDeps,
    state: RunningContextState,
    inbox: mpsc::Receiver<RunningContextCommand>,
    started: bool,
}

impl RunningContextActor {
    pub(super) const fn new(
        deps: RunningContextDeps,
        state: RunningContextState,
        inbox: mpsc::Receiver<RunningContextCommand>,
    ) -> Self {
        Self {
            deps,
            state,
            inbox,
            started: false,
        }
    }

    /// Takes commands until `Stop`, a refused start, or a closed inbox, and
    /// closes the store on each of the three.
    ///
    /// A reply whose receiver was dropped is discarded: its caller cancelled
    /// the call, and the command's effect stands.
    pub(super) async fn run(mut self) -> ActorExit {
        loop {
            let Some(command) = self.inbox.recv().await else {
                return self.close_after_inbox_closed().await;
            };
            match command {
                RunningContextCommand::Start { reply } => {
                    if self.started {
                        let _cancelled = reply.send(Err(StartError::AlreadyRunning {
                            genesis_hash: *self.state.genesis_hash(),
                        }));
                        continue;
                    }
                    let domain = Arc::clone(&self.deps.domain);
                    match domain.start(&mut self.deps, &mut self.state).await {
                        Ok(()) => {
                            self.started = true;
                            let _cancelled = reply.send(Ok(()));
                        }
                        Err(refusal) => {
                            let outcome = match domain.stop(self.deps, self.state).await {
                                Ok(()) => refusal,
                                Err(stop) => StartError::RefusedAndNotStopped {
                                    refusal: Box::new(refusal),
                                    stop,
                                },
                            };
                            let _cancelled = reply.send(Err(outcome));
                            return ActorExit::StartRefused;
                        }
                    }
                }
                RunningContextCommand::Stop { reply } => {
                    let domain = Arc::clone(&self.deps.domain);
                    let outcome = domain.stop(self.deps, self.state).await;
                    let _cancelled = reply.send(outcome);
                    return ActorExit::Stopped;
                }
            }
        }
    }

    /// Closes the store after every handle dropped. No caller waits for this
    /// close, so a failure is logged.
    async fn close_after_inbox_closed(self) -> ActorExit {
        let genesis_hash = hex::encode(self.state.genesis_hash());
        let domain = Arc::clone(&self.deps.domain);
        if let Err(error) = domain.stop(self.deps, self.state).await {
            tracing::error!(
                genesis_hash,
                %error,
                "running context closed after its host dropped it, and its store did not close"
            );
        }
        ActorExit::InboxClosed
    }
}

/// Why a command did not get the actor's reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Undelivered {
    /// The mailbox stayed full for [`SEND_TIMEOUT`], or no reply came within
    /// [`REPLY_TIMEOUT`].
    Busy,
    /// The actor's inbox is closed, or it dropped the reply: it exited.
    Gone,
}

/// The context host's handle to one running context's actor.
#[derive(Clone)]
pub(super) struct RunningContextHandle {
    inbox: mpsc::Sender<RunningContextCommand>,
    /// Which spawn this handle belongs to, so a late removal of one actor's
    /// entry never removes a later actor's entry for the same genesis hash.
    instance: u64,
}

impl RunningContextHandle {
    pub(super) const fn new(inbox: mpsc::Sender<RunningContextCommand>, instance: u64) -> Self {
        Self { inbox, instance }
    }

    pub(super) const fn instance(&self) -> u64 {
        self.instance
    }

    /// Sends the command `make` builds around a reply channel and awaits the
    /// reply, bounding the send by [`SEND_TIMEOUT`] and the reply by
    /// [`REPLY_TIMEOUT`].
    pub(super) async fn request<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> RunningContextCommand,
    ) -> Result<T, Undelivered> {
        let (reply, answer) = oneshot::channel();
        match tokio::time::timeout(SEND_TIMEOUT, self.inbox.send(make(reply))).await {
            Ok(Ok(())) => match tokio::time::timeout(REPLY_TIMEOUT, answer).await {
                Ok(Ok(outcome)) => Ok(outcome),
                Ok(Err(_dropped)) => Err(Undelivered::Gone),
                Err(_elapsed) => Err(Undelivered::Busy),
            },
            Ok(Err(_closed)) => Err(Undelivered::Gone),
            Err(_elapsed) => Err(Undelivered::Busy),
        }
    }
}
