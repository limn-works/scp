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

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures::FutureExt;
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

/// What the domain-facing part of an actor's run ended with, before the
/// actor ends the store.
enum Served<R> {
    /// The domain refused the start.
    Refused {
        refusal: R,
        reply: oneshot::Sender<Result<(), StartRefused<R>>>,
    },
    /// `Stop` arrived; holds the flush's outcome.
    Stop(Result<(), ContextStoreError>),
    /// The inbox closed; holds the flush's outcome.
    InboxClosed(Result<(), ContextStoreError>),
}

/// A running context's actor.
pub(super) struct RunningContextActor<D: RunningContextDomain> {
    domain: Arc<D>,
    deps: RunningContextDeps,
    state: RunningContextState,
    inbox: mpsc::Receiver<RunningContextCommand>,
    events: broadcast::Sender<HostEvent>,
    /// Set once the start completed, for the watchdog, which reads it after
    /// the task ends, a panic included.
    started: Arc<AtomicBool>,
}

impl<D: RunningContextDomain> RunningContextActor<D> {
    pub(super) const fn new(
        domain: Arc<D>,
        deps: RunningContextDeps,
        state: RunningContextState,
        inbox: mpsc::Receiver<RunningContextCommand>,
        events: broadcast::Sender<HostEvent>,
        started: Arc<AtomicBool>,
    ) -> Self {
        Self {
            domain,
            deps,
            state,
            inbox,
            events,
            started,
        }
    }

    /// Runs `start`, then takes commands until `Stop` or a closed inbox, and
    /// ends the store on each path.
    ///
    /// The domain's calls and the mailbox run inside `catch_unwind`, with
    /// the deps outside it. A panic there ends the store here, then resumes
    /// the panic unread, so the watchdog still sees a panicked task (ADR-049
    /// Decision 10) and a respawn's reopen finds the store's file released
    /// (`17-persistence-and-storage.md` §17.6, one opener per file).
    pub(super) async fn run(self, start: PendingStart<D>) -> ActorExit {
        let Self {
            domain,
            mut deps,
            mut state,
            mut inbox,
            events,
            started,
        } = self;
        let served = AssertUnwindSafe(serve(
            domain.as_ref(),
            &mut deps,
            &mut state,
            &mut inbox,
            &events,
            &started,
            start,
        ))
        .catch_unwind()
        .await;
        match served {
            Ok(Served::Refused { refusal, reply }) => {
                let end = deps.into_store().end().await;
                let _cancelled = reply.send(Err(StartRefused { refusal, end }));
                ActorExit::StartRefused
            }
            Ok(Served::Stop(flushed)) => {
                ActorExit::Stopped(end_after_flush(deps, &state, flushed).await)
            }
            Ok(Served::InboxClosed(flushed)) => {
                if let Err(failure) = end_after_flush(deps, &state, flushed).await {
                    tracing::error!(
                        genesis_hash = hex::encode(state.genesis_hash()),
                        step = ?failure.step,
                        lock = ?failure.lock,
                        error = %failure.error,
                        "running context ended after its host dropped it, and its stop failed"
                    );
                }
                ActorExit::InboxClosed
            }
            Err(payload) => {
                if let StoreEnd::NotClosed { error, lock } = deps.into_store().end().await {
                    tracing::error!(
                        genesis_hash = hex::encode(state.genesis_hash()),
                        %error,
                        ?lock,
                        "running context actor panicked, and its store's close failed"
                    );
                }
                std::panic::resume_unwind(payload)
            }
        }
    }
}

/// The domain's start, then the mailbox, until `Stop` or a closed inbox. A
/// started context reports [`HostEvent::Started`] before it answers the
/// start; a reply whose receiver was dropped is discarded, because its
/// caller cancelled the call and the start's effect stands.
async fn serve<D: RunningContextDomain>(
    domain: &D,
    deps: &mut RunningContextDeps,
    state: &mut RunningContextState,
    inbox: &mut mpsc::Receiver<RunningContextCommand>,
    events: &broadcast::Sender<HostEvent>,
    started: &AtomicBool,
    start: PendingStart<D>,
) -> Served<D::StartRefusal> {
    let PendingStart { input, reply } = start;
    if let Err(refusal) = domain.start(deps, state, input).await {
        return Served::Refused { refusal, reply };
    }
    started.store(true, Ordering::Release);
    let _no_subscriber = events.send(HostEvent::Started {
        genesis_hash: *state.genesis_hash(),
    });
    let _cancelled = reply.send(Ok(()));
    let flushed_for_stop = until_stop(inbox).await;
    let flushed = domain.flush(deps, state).await;
    if flushed_for_stop {
        Served::Stop(flushed)
    } else {
        Served::InboxClosed(flushed)
    }
}

/// Waits for `Stop`, `true`, or a closed inbox, `false`. A test build first
/// runs each test closure that arrives.
async fn until_stop(inbox: &mut mpsc::Receiver<RunningContextCommand>) -> bool {
    let command = inbox.recv().await;
    #[cfg(test)]
    let command = {
        let mut command = command;
        while let Some(RunningContextCommand::RunForTest(run)) = command {
            run();
            command = inbox.recv().await;
        }
        command
    };
    matches!(command, Some(RunningContextCommand::Stop))
}

/// Ends the store after a flush, whether or not the flush succeeded, and
/// reports the first step that failed.
async fn end_after_flush(
    deps: RunningContextDeps,
    state: &RunningContextState,
    flushed: Result<(), ContextStoreError>,
) -> Result<(), StopFailure> {
    let end = deps.into_store().end().await;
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
                        genesis_hash = hex::encode(state.genesis_hash()),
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
