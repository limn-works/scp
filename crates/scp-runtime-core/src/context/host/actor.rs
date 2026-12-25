//! A running context's actor, and the bounded waits a dispatch makes on it.
//!
//! One tokio task per running context owns that context's
//! [`RunningContextDeps`] (its open sealed store among them) and its
//! [`RunningContextState`] by move, and takes commands from a bounded mailbox
//! (ADR-049 Decision 1). It runs its start before it reads the mailbox, and
//! returns an [`ActorExit`] that tells the context's watchdog how it ended; a
//! panic reaches the watchdog as a `JoinError`. Every path that ends the
//! actor ends its store through
//! [`ContextSealedStorage::end`](super::ContextSealedStorage::end).

use std::sync::Arc;

use tokio::sync::{broadcast, mpsc, oneshot};

use super::commands::RunningContextCommand;
use super::domain::{RunningContextDeps, RunningContextDomain, RunningContextState};
use super::events::HostEvent;
use super::{ContextStoreError, StopStep, StoreEnd, StoreLock};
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

/// The start an actor runs before it reads its mailbox.
pub(super) struct PendingStart<D: RunningContextDomain> {
    pub(super) input: D::Input,
    pub(super) reply: oneshot::Sender<Result<(), StartRefused<D::StartRefusal>>>,
}

/// A start the domain refused inside the actor, and how the actor then
/// ended the store.
pub(super) struct StartRefused<R> {
    pub(super) refusal: R,
    pub(super) end: StoreEnd,
}

/// A stop whose flush or close failed.
#[derive(Debug, Clone)]
pub(super) struct StopFailure {
    pub(super) step: StopStep,
    pub(super) error: Arc<ContextStoreError>,
    pub(super) lock: StoreLock,
}

/// How a running context's actor task returned.
#[derive(Debug)]
pub(super) enum ActorExit {
    /// The domain refused its start; the start's caller has the refusal.
    StartRefused,
    /// It ran `Stop`, with this outcome.
    Stopped(Result<(), StopFailure>),
    /// Every handle to it dropped before a `Stop`; it flushed and ended its
    /// store.
    InboxClosed,
}

/// A running context's actor.
pub(super) struct RunningContextActor<D: RunningContextDomain> {
    domain: Arc<D>,
    deps: RunningContextDeps,
    state: RunningContextState,
    inbox: mpsc::Receiver<RunningContextCommand>,
    events: broadcast::Sender<HostEvent>,
}

impl<D: RunningContextDomain> RunningContextActor<D> {
    pub(super) const fn new(
        domain: Arc<D>,
        deps: RunningContextDeps,
        state: RunningContextState,
        inbox: mpsc::Receiver<RunningContextCommand>,
        events: broadcast::Sender<HostEvent>,
    ) -> Self {
        Self {
            domain,
            deps,
            state,
            inbox,
            events,
        }
    }

    /// Runs `start`, then takes commands until `Stop` or a closed inbox.
    ///
    /// A started context reports [`HostEvent::Started`] before it answers
    /// the start. A reply whose receiver was dropped is discarded: its caller
    /// cancelled the call, and the start's effect stands.
    pub(super) async fn run(mut self, start: PendingStart<D>) -> ActorExit {
        let PendingStart { input, reply } = start;
        match self
            .domain
            .start(&mut self.deps, &mut self.state, input)
            .await
        {
            Ok(()) => {
                let _no_subscriber = self.events.send(HostEvent::Started {
                    genesis_hash: *self.state.genesis_hash(),
                });
                let _cancelled = reply.send(Ok(()));
            }
            Err(refusal) => {
                let end = self.deps.into_store().end().await;
                let _cancelled = reply.send(Err(StartRefused { refusal, end }));
                return ActorExit::StartRefused;
            }
        }
        match self.inbox.recv().await {
            Some(RunningContextCommand::Stop) => ActorExit::Stopped(self.stop().await),
            None => self.end_after_inbox_closed().await,
        }
    }

    /// Flushes the state, then ends the store whether or not the flush
    /// succeeded.
    async fn stop(mut self) -> Result<(), StopFailure> {
        let flushed = self.domain.flush(&mut self.deps, &mut self.state).await;
        let end = self.deps.into_store().end().await;
        match (flushed, end) {
            (Ok(()), StoreEnd::Closed) => Ok(()),
            (Ok(()), StoreEnd::NotClosed { error, lock }) => Err(StopFailure {
                step: StopStep::Close,
                error: Arc::new(error),
                lock,
            }),
            (Err(error), end) => {
                let lock = match end {
                    StoreEnd::Closed => StoreLock::Released,
                    StoreEnd::NotClosed { error: close, lock } => {
                        tracing::error!(
                            genesis_hash = hex::encode(self.state.genesis_hash()),
                            error = %close,
                            "running context's flush failed, and its store's close failed too"
                        );
                        lock
                    }
                };
                Err(StopFailure {
                    step: StopStep::Flush,
                    error: Arc::new(error),
                    lock,
                })
            }
        }
    }

    /// Ends the context after every handle to it dropped. No caller waits
    /// for this end, so a failure is logged.
    async fn end_after_inbox_closed(self) -> ActorExit {
        let genesis_hash = hex::encode(self.state.genesis_hash());
        if let Err(failure) = self.stop().await {
            tracing::error!(
                genesis_hash,
                step = ?failure.step,
                lock = ?failure.lock,
                error = %failure.error,
                "running context ended after its host dropped it, and its stop failed"
            );
        }
        ActorExit::InboxClosed
    }
}

/// Why a command did not reach the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unsent {
    /// The mailbox stayed full for [`SEND_TIMEOUT`]: nothing reached the
    /// actor.
    Full,
    /// The inbox is closed: the actor has exited.
    Closed,
}

/// Why no answer arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoAnswer {
    /// None arrived within [`REPLY_TIMEOUT`].
    Late,
    /// Its sender dropped first: the task that owed it ended without it.
    Dropped,
}

/// Sends `command`, bounding the send by [`SEND_TIMEOUT`].
pub(super) async fn send(
    inbox: &mpsc::Sender<RunningContextCommand>,
    command: RunningContextCommand,
) -> Result<(), Unsent> {
    match tokio::time::timeout(SEND_TIMEOUT, inbox.send(command)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_closed)) => Err(Unsent::Closed),
        Err(_elapsed) => Err(Unsent::Full),
    }
}

/// Awaits `reply`, bounding the wait by [`REPLY_TIMEOUT`].
pub(super) async fn await_reply<T>(reply: oneshot::Receiver<T>) -> Result<T, NoAnswer> {
    match tokio::time::timeout(REPLY_TIMEOUT, reply).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_dropped)) => Err(NoAnswer::Dropped),
        Err(_elapsed) => Err(NoAnswer::Late),
    }
}
