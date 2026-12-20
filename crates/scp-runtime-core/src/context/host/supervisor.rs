//! [`ContextHostSupervisor`], the context host's runtime (D-SUP of the
//! running-context plan).
//!
//! Concurrency, by the rules of this crate's `AGENTS.md`:
//! - `actors` is a `DashMap`; a start inserts through its entry API, so one
//!   genesis hash registers at most one actor, and no shard guard lives
//!   across an `.await`.
//! - `spawn_gate` is a `std::sync::RwLock<bool>` held only across the
//!   synchronous register-and-spawn of a start, never across an `.await`.
//!   [`ContextHostSupervisor::drain`] sets it before it lists the running
//!   contexts, so no start registers an actor the drain does not stop
//!   (ADR-049 Decision 16, item 2).
//! - Every actor and watchdog spawns onto `tracker`, which the drain closes
//!   and awaits (ADR-049 Decision 16, items 1 and 3).
//! - A watchdog holds a `Weak<ContextHostSupervisor>` and upgrades it once,
//!   after its actor exits (ADR-049 Decision 16, item 4).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, Weak};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use scp_clock::Clock;
use tokio::sync::broadcast;
use tokio_util::task::TaskTracker;

use super::ContextSealedStorage;
use super::actor::{self, ActorExit, RunningContextActor, RunningContextHandle, Undelivered};
use super::commands::RunningContextCommand;
use super::domain::{RunningContextDeps, RunningContextDomain, RunningContextState};
use super::error::{DrainError, HostError, StartError};
use super::events::HostEvent;
use crate::context::supervisor::JoinFailure;

/// What a [`ContextHostSupervisor`] is built from. Every field is required.
pub struct ContextHostSupervisorConfig {
    /// The host's clock, which each running context's deps carry.
    pub clock: Arc<dyn Clock>,
    /// The running-context domain; `scp_runtime::running_context_domain()`
    /// is its one production constructor.
    pub domain: Arc<dyn RunningContextDomain>,
    /// Where the host reports [`HostEvent`]s.
    pub events: broadcast::Sender<HostEvent>,
}

impl std::fmt::Debug for ContextHostSupervisorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextHostSupervisorConfig")
            .finish_non_exhaustive()
    }
}

/// A running context to start: the genesis hash it runs under and its open
/// sealed store, which the running context's actor takes by move.
#[derive(Debug)]
pub struct RunningContextStart {
    /// The context's genesis hash.
    pub genesis_hash: [u8; 32],
    /// The context's sealed store, opened through host custody
    /// (`crate::context::store`).
    pub store: ContextSealedStorage,
}

/// A running context that started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartedContext {
    /// The running context's genesis hash.
    pub genesis_hash: [u8; 32],
}

/// The context host's runtime: one actor per running context, keyed by
/// genesis hash (module documentation above).
pub struct ContextHostSupervisor {
    clock: Arc<dyn Clock>,
    domain: Arc<dyn RunningContextDomain>,
    events: broadcast::Sender<HostEvent>,
    actors: DashMap<[u8; 32], RunningContextHandle>,
    next_instance: AtomicU64,
    spawn_gate: RwLock<bool>,
    tracker: TaskTracker,
}

impl std::fmt::Debug for ContextHostSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextHostSupervisor")
            .field("running", &self.actors.len())
            .finish_non_exhaustive()
    }
}

impl ContextHostSupervisor {
    /// A context host with no running context.
    #[must_use]
    pub fn new(config: ContextHostSupervisorConfig) -> Arc<Self> {
        let ContextHostSupervisorConfig {
            clock,
            domain,
            events,
        } = config;
        Arc::new(Self {
            clock,
            domain,
            events,
            actors: DashMap::new(),
            next_instance: AtomicU64::new(0),
            spawn_gate: RwLock::new(false),
            tracker: TaskTracker::new(),
        })
    }

    /// Starts a running context: registers one actor for
    /// `start.genesis_hash`, which takes `start.store` by move, and runs the
    /// domain's `start` inside it.
    ///
    /// # Errors
    ///
    /// [`StartError::AlreadyRunning`] when a running context with this
    /// genesis hash is registered, and [`StartError::HostShutDown`] once
    /// [`Self::drain`] has begun; each closes the refused store first. Any
    /// refusal the domain's `start` returns, after which the actor closes the
    /// store, exits and is unregistered;
    /// [`StartError::RefusedAndNotStopped`] when that close fails too.
    /// [`StartError::ActorBusy`] when the actor does not take or answer the
    /// command in time, and [`StartError::ActorGone`] when it exits first.
    pub async fn dispatch_start_context(
        self: &Arc<Self>,
        start: RunningContextStart,
    ) -> Result<StartedContext, StartError> {
        let RunningContextStart {
            genesis_hash,
            store,
        } = start;
        let handle = match self.register(genesis_hash, store) {
            Ok(handle) => handle,
            Err(refused) => {
                let RefusedStart { refusal, store } = *refused;
                return Err(close_refused(refusal, store).await);
            }
        };
        match handle
            .request(|reply| RunningContextCommand::Start { reply })
            .await
        {
            Ok(Ok(())) => {
                self.emit(HostEvent::Started { genesis_hash });
                Ok(StartedContext { genesis_hash })
            }
            Ok(Err(refusal)) => {
                self.unregister(&genesis_hash, handle.instance());
                Err(refusal)
            }
            // The actor exited without answering; its watchdog unregisters
            // it and reports the exit.
            Err(Undelivered::Gone) => Err(StartError::ActorGone),
            Err(Undelivered::Busy) => Err(StartError::ActorBusy),
        }
    }

    /// Stops the running context `genesis_hash`: its actor flushes and closes
    /// the store and exits, and the host unregisters it and reports
    /// [`HostEvent::StoppedByHost`].
    ///
    /// # Errors
    ///
    /// [`HostError::NotRunning`] when no running context with this genesis
    /// hash is registered; the domain's stop error when the store does not
    /// close ([`HostError::Store`] with the store's error, whichever it is),
    /// after which the actor has exited, its store handle has dropped, and
    /// the context is unregistered and reported as stopped all the same;
    /// [`HostError::ActorBusy`] when the actor does not take or answer
    /// the command in time; [`HostError::ActorGone`] when it exited first.
    pub async fn dispatch_stop_context(&self, genesis_hash: [u8; 32]) -> Result<(), HostError> {
        let handle = self
            .actors
            .get(&genesis_hash)
            .map(|entry| entry.value().clone())
            .ok_or(HostError::NotRunning { genesis_hash })?;
        self.stop_registered(genesis_hash, &handle).await
    }

    /// Stops every running context, for node shutdown (ADR-048 §5, as
    /// amended 2026-10-04): refuses every later start with
    /// [`StartError::HostShutDown`], stops each registered running context,
    /// then awaits every actor and watchdog task. It sets no deadline of its
    /// own; its caller bounds it.
    ///
    /// # Errors
    ///
    /// [`DrainError`] listing each running context whose stop failed; every
    /// other running context stopped.
    pub async fn drain(&self) -> Result<(), DrainError> {
        *self
            .spawn_gate
            .write()
            .unwrap_or_else(PoisonError::into_inner) = true;
        let running: Vec<([u8; 32], RunningContextHandle)> = self
            .actors
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect();
        let outcomes =
            futures::future::join_all(running.iter().map(|(genesis_hash, handle)| async move {
                (
                    *genesis_hash,
                    self.stop_registered(*genesis_hash, handle).await,
                )
            }))
            .await;
        self.tracker.close();
        self.tracker.wait().await;
        let failures: Vec<([u8; 32], HostError)> = outcomes
            .into_iter()
            .filter_map(|(genesis_hash, outcome)| outcome.err().map(|e| (genesis_hash, e)))
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(DrainError { failures })
        }
    }

    /// The number of registered running contexts.
    #[cfg(test)]
    pub(super) fn running_count(&self) -> usize {
        self.actors.len()
    }

    /// Sends `Stop` to `handle`, the registered actor of `genesis_hash`, and
    /// unregisters it once it answers.
    async fn stop_registered(
        &self,
        genesis_hash: [u8; 32],
        handle: &RunningContextHandle,
    ) -> Result<(), HostError> {
        match handle
            .request(|reply| RunningContextCommand::Stop { reply })
            .await
        {
            Ok(outcome) => {
                self.unregister(&genesis_hash, handle.instance());
                self.emit(HostEvent::StoppedByHost { genesis_hash });
                outcome
            }
            Err(Undelivered::Gone) => Err(HostError::ActorGone),
            Err(Undelivered::Busy) => Err(HostError::ActorBusy),
        }
    }

    /// Registers and spawns the actor of `genesis_hash`, or refuses and
    /// hands `store` back, for the caller to close once the spawn gate is
    /// released, because the close awaits.
    fn register(
        self: &Arc<Self>,
        genesis_hash: [u8; 32],
        store: ContextSealedStorage,
    ) -> Result<RunningContextHandle, Box<RefusedStart>> {
        let gate = self
            .spawn_gate
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if *gate {
            drop(gate);
            return Err(Box::new(RefusedStart {
                refusal: StartError::HostShutDown,
                store,
            }));
        }
        let vacant = match self.actors.entry(genesis_hash) {
            Entry::Occupied(_) => {
                drop(gate);
                return Err(Box::new(RefusedStart {
                    refusal: StartError::AlreadyRunning { genesis_hash },
                    store,
                }));
            }
            Entry::Vacant(vacant) => vacant,
        };
        let (inbox, mailbox) = actor::mailbox();
        let handle =
            RunningContextHandle::new(inbox, self.next_instance.fetch_add(1, Ordering::Relaxed));
        drop(vacant.insert(handle.clone()));
        let deps = RunningContextDeps {
            store,
            clock: Arc::clone(&self.clock),
            domain: Arc::clone(&self.domain),
        };
        let actor = RunningContextActor::new(deps, RunningContextState::new(genesis_hash), mailbox);
        let join = self.tracker.spawn(actor.run());
        spawn_watchdog(
            &self.tracker,
            Arc::downgrade(self),
            genesis_hash,
            handle.instance(),
            join,
        );
        drop(gate);
        Ok(handle)
    }

    /// Removes the registry entry of `genesis_hash` when it is still the
    /// actor `instance`.
    fn unregister(&self, genesis_hash: &[u8; 32], instance: u64) {
        self.actors
            .remove_if(genesis_hash, |_, handle| handle.instance() == instance);
    }

    /// Reports `event`. A send with no subscriber is dropped (see
    /// [`HostEvent`]).
    fn emit(&self, event: HostEvent) {
        let _no_subscriber = self.events.send(event);
    }

    /// Handles the exit of the actor `instance` of `genesis_hash`.
    ///
    /// A `Stop` or a refused start was reported to its caller, so the
    /// watchdog only removes the entry if the dispatch has not yet. Any other
    /// exit is unregistered, logged without its panic payload, and reported
    /// as [`HostEvent::ActorExited`]; it is not respawned, because a respawn
    /// reopens the store, which is a `Resume` start that only the host makes.
    fn on_actor_exit(
        &self,
        genesis_hash: [u8; 32],
        instance: u64,
        outcome: Result<ActorExit, tokio::task::JoinError>,
    ) {
        self.unregister(&genesis_hash, instance);
        let panicked = match outcome {
            Ok(ActorExit::Stopped | ActorExit::StartRefused) => return,
            Ok(ActorExit::InboxClosed) => false,
            Err(error) => JoinFailure::from_join_error(&error) == JoinFailure::Panicked,
        };
        tracing::error!(
            actor_kind = "running_context",
            genesis_hash = hex::encode(genesis_hash),
            panicked,
            panic_location = "unknown",
            "running context actor exited without a stop; not respawned, payload intentionally not logged"
        );
        self.emit(HostEvent::ActorExited {
            genesis_hash,
            panicked,
        });
    }
}

/// A start the host refused before an actor took its store.
struct RefusedStart {
    refusal: StartError,
    store: ContextSealedStorage,
}

/// Closes a store whose start was refused before an actor took it, and
/// returns the refusal, or [`StartError::RefusedAndNotStopped`] carrying
/// every [`ContextStoreError`](super::ContextStoreError) the close returns.
/// After a failed close the store drops here: it holds no registry entry
/// and no actor.
async fn close_refused(refusal: StartError, mut store: ContextSealedStorage) -> StartError {
    match store.close().await {
        Ok(()) => refusal,
        Err(error) => StartError::RefusedAndNotStopped {
            refusal: Box::new(refusal),
            stop: HostError::Store(error),
        },
    }
}

/// Spawns the watchdog of one running context's actor onto `tracker`: it
/// awaits the actor's exit and hands it to
/// [`ContextHostSupervisor::on_actor_exit`]. A free function, as the member
/// supervisor's `spawn_actor_watchdog_task` is, holding a
/// `Weak<ContextHostSupervisor>` until the actor exits (ADR-049 Decisions 10
/// and 16).
fn spawn_watchdog(
    tracker: &TaskTracker,
    supervisor: Weak<ContextHostSupervisor>,
    genesis_hash: [u8; 32],
    instance: u64,
    join: tokio::task::JoinHandle<ActorExit>,
) {
    tracker.spawn(async move {
        let outcome = join.await;
        let Some(supervisor) = supervisor.upgrade() else {
            let panicked = match &outcome {
                Ok(ActorExit::Stopped | ActorExit::StartRefused) => return,
                Ok(ActorExit::InboxClosed) => false,
                Err(error) => JoinFailure::from_join_error(error) == JoinFailure::Panicked,
            };
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(genesis_hash),
                panicked,
                "running context actor exited after its context host dropped; payload intentionally not logged"
            );
            return;
        };
        supervisor.on_actor_exit(genesis_hash, instance, outcome);
    });
}
