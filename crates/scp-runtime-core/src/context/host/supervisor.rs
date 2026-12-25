//! [`ContextHostSupervisor`], the context host's runtime: ADR-071's table
//! "What survives, and where its code runs", row ADR-049 decision 2, "a
//! node's context host is a separate runtime that no member SDK instance
//! builds".
//!
//! Concurrency, by the rules of this crate's `AGENTS.md`:
//! - `actors` is a `DashMap`; a start inserts through its entry API, so one
//!   genesis hash registers at most one actor, and no shard guard lives
//!   across an `.await`.
//! - `spawn_gate` is a `std::sync::RwLock<bool>` held only across the
//!   synchronous register-and-spawn of a start, never across an `.await`.
//!   [`ContextHostSupervisor::drain_with_deadline`] sets it before it lists
//!   the running contexts, so no start registers an actor the drain does not
//!   stop (ADR-049 Decision 16, item 2).
//! - Every actor and watchdog spawns onto `tracker`, which the drain closes
//!   and awaits (ADR-049 Decision 16, items 1 and 3).
//! - Each registered context has one watchdog, which holds a
//!   `Weak<ContextHostSupervisor>` and upgrades it once, after its actor
//!   exits (ADR-049 Decision 16, item 4). The watchdog is the only code that
//!   removes a registry entry, and it publishes the exit's outcome on the
//!   entry's `watch` channel after the removal, so a dispatch that awaits the
//!   outcome returns with no entry left.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, Weak};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use scp_clock::Clock;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::task::TaskTracker;

use super::actor::{
    self, ActorExit, NoAnswer, PendingStart, RunningContextActor, StartRefused, StopFailure, Unsent,
};
use super::commands::RunningContextCommand;
use super::domain::{RunningContextDeps, RunningContextDomain, RunningContextState};
use super::error::{DrainReport, HostDrain, HostError, HostStartError, Refusal};
use super::events::HostEvent;
use super::{ContextSealedStorage, StoreEnd};
use crate::context::actor::handle::REPLY_TIMEOUT;
use crate::context::supervisor::JoinFailure;

/// What a [`ContextHostSupervisor`] is built from. Every field is required.
pub struct ContextHostSupervisorConfig<D: RunningContextDomain> {
    /// The host's clock, which each running context's deps carry.
    pub clock: Arc<dyn Clock>,
    /// The domain a production context host runs;
    /// `scp_runtime::running_context_domain()` builds it.
    pub domain: Arc<D>,
    /// Where the host reports [`HostEvent`]s.
    pub events: broadcast::Sender<HostEvent>,
}

impl<D: RunningContextDomain> std::fmt::Debug for ContextHostSupervisorConfig<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextHostSupervisorConfig")
            .finish_non_exhaustive()
    }
}

/// A running context to start: its open sealed store, which the running
/// context's actor takes by move, and the domain's start input. The host
/// registers the context under the store's genesis hash.
pub struct RunningContextStart<D: RunningContextDomain> {
    /// The context's sealed store, opened through host custody
    /// (`crate::context::store`).
    pub store: ContextSealedStorage,
    /// What the domain's `start` takes.
    pub input: D::Input,
}

impl<D: RunningContextDomain> std::fmt::Debug for RunningContextStart<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningContextStart")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

/// A running context that started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartedContext {
    /// The running context's genesis hash: its store's.
    pub genesis_hash: [u8; 32],
}

/// How a registered context's actor ended, as its watchdog publishes it.
#[derive(Debug, Clone)]
pub(super) enum ExitReport {
    /// The domain refused the start.
    StartRefused,
    /// The actor ran `Stop`.
    Stopped(Result<(), StopFailure>),
    /// The actor exited without a stop.
    Exited {
        /// Whether it panicked.
        panicked: bool,
    },
}

impl ExitReport {
    /// What a stop of `genesis_hash` that waited for this exit returns.
    fn stop_outcome(&self, genesis_hash: [u8; 32]) -> Result<(), HostError> {
        match self {
            Self::Stopped(Ok(())) => Ok(()),
            Self::Stopped(Err(StopFailure { step, error, lock })) => Err(HostError::StopFailed {
                step: *step,
                error: Arc::clone(error),
                lock: *lock,
            }),
            Self::Exited { panicked: true } => Err(HostError::ActorGone),
            // The start was refused, or every handle dropped: the context
            // never ran or no longer runs.
            Self::StartRefused | Self::Exited { panicked: false } => {
                Err(HostError::NotRunning { genesis_hash })
            }
        }
    }

    const fn event(&self, genesis_hash: [u8; 32]) -> HostEvent {
        match self {
            Self::StartRefused => HostEvent::StartRefused { genesis_hash },
            Self::Stopped(Ok(())) => HostEvent::StoppedByHost { genesis_hash },
            Self::Stopped(Err(StopFailure { step, lock, .. })) => HostEvent::StopFailed {
                genesis_hash,
                step: *step,
                lock: *lock,
            },
            Self::Exited { panicked } => HostEvent::ActorExited {
                genesis_hash,
                panicked: *panicked,
            },
        }
    }
}

/// What a running context's actor can be sent.
#[derive(Debug)]
enum Phase {
    /// The actor runs and takes commands.
    Live {
        inbox: mpsc::Sender<RunningContextCommand>,
        /// Whether a stop or the drain has claimed it: set before `Stop` is
        /// sent, so a later stop awaits the first one's outcome.
        stopping: bool,
    },
}

/// One registered running context.
#[derive(Debug)]
struct Registered {
    /// Which registration this is, so a late removal of one actor's entry
    /// never removes a later registration of the same genesis hash.
    instance: u64,
    phase: Phase,
    /// The outcome of the actor's exit, once its watchdog publishes it.
    exit: watch::Receiver<Option<ExitReport>>,
}

/// A stop that claimed a registered context, ready to send and await.
struct ClaimedStop {
    instance: u64,
    /// `Some` when this stop sends `Stop`; `None` when an earlier stop did.
    inbox: Option<mpsc::Sender<RunningContextCommand>>,
    exit: watch::Receiver<Option<ExitReport>>,
}

/// The context host's runtime: one actor per running context, keyed by its
/// store's genesis hash (module documentation above).
pub struct ContextHostSupervisor<D: RunningContextDomain> {
    clock: Arc<dyn Clock>,
    domain: Arc<D>,
    events: broadcast::Sender<HostEvent>,
    actors: DashMap<[u8; 32], Registered>,
    next_instance: AtomicU64,
    spawn_gate: RwLock<bool>,
    tracker: TaskTracker,
}

impl<D: RunningContextDomain> std::fmt::Debug for ContextHostSupervisor<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextHostSupervisor")
            .field("running", &self.actors.len())
            .finish_non_exhaustive()
    }
}

impl<D: RunningContextDomain> ContextHostSupervisor<D> {
    /// A context host with no running context.
    #[must_use]
    pub fn new(config: ContextHostSupervisorConfig<D>) -> Arc<Self> {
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

    /// Starts a running context: registers one actor under the store's
    /// genesis hash, which takes the store by move and runs the domain's
    /// `start` with `start.input` before it takes any command.
    ///
    /// # Errors
    ///
    /// [`HostStartError::AlreadyRunning`] when a running context with this
    /// genesis hash is registered, and [`HostStartError::HostShutDown`] once
    /// the drain has begun; each ends the refused store first.
    /// [`HostStartError::Refused`] with the domain's refusal, after which the
    /// actor ended the store and exited, and no entry is left;
    /// [`HostStartError::RefusedAndNotClosed`] when a refused store's close
    /// failed. [`HostStartError::Unanswered`] when the actor did not answer
    /// within the reply timeout, and [`HostStartError::ActorGone`] when it
    /// panicked first.
    pub async fn dispatch_start_context(
        self: &Arc<Self>,
        start: RunningContextStart<D>,
    ) -> Result<StartedContext, HostStartError<D::StartRefusal>> {
        let RunningContextStart { store, input } = start;
        let genesis_hash = *store.genesis_hash();
        let (reply, answer) = oneshot::channel();
        let mut exit = match self.register(store, PendingStart { input, reply }) {
            Ok(exit) => exit,
            Err(refused) => {
                let RefusedStart { refusal, store } = *refused;
                return Err(end_refused(refusal, store.end().await));
            }
        };
        match actor::await_reply(answer).await {
            Ok(Ok(())) => Ok(StartedContext { genesis_hash }),
            Ok(Err(StartRefused { refusal, end })) => {
                // The watchdog removes the entry, then publishes; once the
                // publication is in, no entry is left.
                let _published = await_exit(&mut exit).await;
                Err(end_refused(Refusal::Domain(refusal), end))
            }
            Err(NoAnswer::Dropped) => {
                let _published = await_exit(&mut exit).await;
                Err(HostStartError::ActorGone)
            }
            Err(NoAnswer::Late) => Err(HostStartError::Unanswered),
        }
    }

    /// Stops the running context `genesis_hash`: its actor flushes its
    /// state, the store closes, and the actor exits. It returns once the
    /// context's watchdog has removed its entry and published the outcome,
    /// which a concurrent stop and the drain share.
    ///
    /// # Errors
    ///
    /// [`HostError::NotRunning`] when no running context with this genesis
    /// hash is registered; [`HostError::StopFailed`] when the flush or the
    /// close failed, after which the actor exited and the store's keys
    /// dropped; [`HostError::NotTaken`] when the mailbox stayed full, after
    /// which nothing changed; [`HostError::Unanswered`] when the outcome did
    /// not arrive within the reply timeout; [`HostError::ActorGone`] when
    /// the actor panicked.
    pub async fn dispatch_stop_context(&self, genesis_hash: [u8; 32]) -> Result<(), HostError> {
        let claimed = self.claim_stop(genesis_hash)?;
        self.finish_stop(genesis_hash, claimed).await
    }

    /// Drains the host for node shutdown (ADR-048 §5, as amended
    /// 2026-10-04): refuses every later start with
    /// [`HostStartError::HostShutDown`], stops each registered running
    /// context, then awaits every actor and watchdog task.
    ///
    /// The drain runs on a task of its own that nothing aborts; `deadline`
    /// bounds only this call's wait. When the deadline passes first, this
    /// returns [`HostDrain::TimedOut`] with the failures heard so far and the
    /// contexts not yet heard from, and `on_late` receives the final report
    /// once the drain ends (`Err` carrying the payload-free [`JoinFailure`]
    /// when the drain task did not return).
    pub async fn drain_with_deadline<L>(
        self: &Arc<Self>,
        deadline: tokio::time::Instant,
        on_late: L,
    ) -> HostDrain
    where
        L: FnOnce(Result<DrainReport, JoinFailure>) + Send + 'static,
    {
        *self
            .spawn_gate
            .write()
            .unwrap_or_else(PoisonError::into_inner) = true;
        let genesis_hashes: Vec<[u8; 32]> = self.actors.iter().map(|entry| *entry.key()).collect();
        let claims: Vec<([u8; 32], ClaimedStop)> = genesis_hashes
            .into_iter()
            .filter_map(|genesis_hash| {
                self.claim_stop(genesis_hash)
                    .ok()
                    .map(|claimed| (genesis_hash, claimed))
            })
            .collect();
        let (progress, heard) = watch::channel(DrainProgress {
            pending: claims
                .iter()
                .map(|(genesis_hash, _)| *genesis_hash)
                .collect(),
            failures: Vec::new(),
        });
        let host = Arc::clone(self);
        let mut drain = tokio::spawn(async move { host.drain(claims, progress).await });
        match tokio::time::timeout_at(deadline, &mut drain).await {
            Ok(Ok(report)) => HostDrain::Finished(report),
            Ok(Err(join_error)) => HostDrain::Failed(JoinFailure::from_join_error(&join_error)),
            Err(_elapsed) => {
                let DrainProgress { pending, failures } = heard.borrow().clone();
                drop(tokio::spawn(async move {
                    on_late(
                        drain
                            .await
                            .map_err(|join_error| JoinFailure::from_join_error(&join_error)),
                    );
                }));
                HostDrain::TimedOut {
                    failures,
                    pending: pending.into_iter().collect(),
                }
            }
        }
    }

    /// The number of registered running contexts.
    #[cfg(test)]
    pub(super) fn running_count(&self) -> usize {
        self.actors.len()
    }

    /// A clone of the mailbox of the registered context `genesis_hash`, so
    /// a test can fill it.
    #[cfg(test)]
    pub(super) fn inbox_for_test(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Option<mpsc::Sender<RunningContextCommand>> {
        self.actors
            .get(genesis_hash)
            .map(|entry| match &entry.phase {
                Phase::Live { inbox, .. } => inbox.clone(),
            })
    }

    /// The registration number of the registered context `genesis_hash`.
    #[cfg(test)]
    pub(super) fn instance_for_test(&self, genesis_hash: &[u8; 32]) -> Option<u64> {
        self.actors.get(genesis_hash).map(|entry| entry.instance)
    }

    /// Claims the registered context `genesis_hash` for a stop, under its
    /// shard lock: the first claim marks it stopping and sends `Stop`; a
    /// later claim awaits the first one's outcome.
    fn claim_stop(&self, genesis_hash: [u8; 32]) -> Result<ClaimedStop, HostError> {
        let mut entry = self
            .actors
            .get_mut(&genesis_hash)
            .ok_or(HostError::NotRunning { genesis_hash })?;
        let Registered {
            instance,
            phase,
            exit,
        } = &mut *entry;
        let inbox = match phase {
            Phase::Live { inbox, stopping } => {
                if *stopping {
                    None
                } else {
                    *stopping = true;
                    Some(inbox.clone())
                }
            }
        };
        let claimed = ClaimedStop {
            instance: *instance,
            inbox,
            exit: exit.clone(),
        };
        drop(entry);
        Ok(claimed)
    }

    /// Sends a claimed stop's `Stop`, when it owes one, and awaits the
    /// published outcome.
    async fn finish_stop(
        &self,
        genesis_hash: [u8; 32],
        claimed: ClaimedStop,
    ) -> Result<(), HostError> {
        let ClaimedStop {
            instance,
            inbox,
            mut exit,
        } = claimed;
        if let Some(inbox) = inbox {
            match actor::send(&inbox, RunningContextCommand::Stop).await {
                Err(Unsent::Full) => {
                    self.release_stop(genesis_hash, instance);
                    return Err(HostError::NotTaken);
                }
                // A closed inbox means the actor has exited; its watchdog
                // publishes how.
                Ok(()) | Err(Unsent::Closed) => {}
            }
        }
        match await_exit(&mut exit).await {
            Ok(report) => report.stop_outcome(genesis_hash),
            Err(NoAnswer::Late) => Err(HostError::Unanswered),
            Err(NoAnswer::Dropped) => Err(HostError::ActorGone),
        }
    }

    /// Clears the stopping mark of a stop whose `Stop` was not taken, so a
    /// later stop sends one.
    fn release_stop(&self, genesis_hash: [u8; 32], instance: u64) {
        if let Some(mut entry) = self.actors.get_mut(&genesis_hash)
            && entry.instance == instance
        {
            match &mut entry.phase {
                Phase::Live { stopping, .. } => *stopping = false,
            }
        }
    }

    /// The drain's task: stops each claimed context, recording each outcome
    /// as it arrives, then closes and awaits the tracker.
    async fn drain(
        self: Arc<Self>,
        claims: Vec<([u8; 32], ClaimedStop)>,
        progress: watch::Sender<DrainProgress>,
    ) -> DrainReport {
        let progress = &progress;
        let host = &self;
        futures::future::join_all(
            claims
                .into_iter()
                .map(|(genesis_hash, claimed)| async move {
                    let outcome = host.drain_one(genesis_hash, claimed).await;
                    progress.send_modify(|heard| {
                        heard.pending.remove(&genesis_hash);
                        if let Err(error) = outcome {
                            heard.failures.push((genesis_hash, error));
                        }
                    });
                }),
        )
        .await;
        self.tracker.close();
        self.tracker.wait().await;
        DrainReport {
            failures: progress.borrow().failures.clone(),
        }
    }

    /// Stops one context for the drain. The drain waits without the reply
    /// timeout, because its caller's deadline bounds it; a context that was
    /// no longer running is not a failure.
    async fn drain_one(
        &self,
        genesis_hash: [u8; 32],
        claimed: ClaimedStop,
    ) -> Result<(), HostError> {
        let ClaimedStop {
            instance,
            inbox,
            mut exit,
        } = claimed;
        if let Some(inbox) = inbox
            && actor::send(&inbox, RunningContextCommand::Stop).await == Err(Unsent::Full)
        {
            self.release_stop(genesis_hash, instance);
            return Err(HostError::NotTaken);
        }
        let report = exit
            .wait_for(Option::is_some)
            .await
            .map_err(|_dropped| HostError::ActorGone)?
            .clone()
            .ok_or(HostError::ActorGone)?;
        match report.stop_outcome(genesis_hash) {
            Err(HostError::NotRunning { .. }) => Ok(()),
            outcome => outcome,
        }
    }

    /// Registers and spawns the actor of `store`'s genesis hash with its
    /// start, or refuses and hands `store` back, for the caller to end once
    /// the spawn gate is released, because the end awaits.
    fn register(
        self: &Arc<Self>,
        store: ContextSealedStorage,
        start: PendingStart<D>,
    ) -> Result<watch::Receiver<Option<ExitReport>>, Box<RefusedStart<D::StartRefusal>>> {
        let genesis_hash = *store.genesis_hash();
        let gate = self
            .spawn_gate
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if *gate {
            drop(gate);
            return Err(Box::new(RefusedStart {
                refusal: Refusal::HostShutDown,
                store,
            }));
        }
        let vacant = match self.actors.entry(genesis_hash) {
            Entry::Occupied(_) => {
                drop(gate);
                return Err(Box::new(RefusedStart {
                    refusal: Refusal::AlreadyRunning { genesis_hash },
                    store,
                }));
            }
            Entry::Vacant(vacant) => vacant,
        };
        let (inbox, mailbox) = actor::mailbox();
        let (published, exit) = watch::channel(None);
        let instance = self.next_instance.fetch_add(1, Ordering::Relaxed);
        drop(vacant.insert(Registered {
            instance,
            phase: Phase::Live {
                inbox,
                stopping: false,
            },
            exit: exit.clone(),
        }));
        let actor = RunningContextActor::new(
            Arc::clone(&self.domain),
            RunningContextDeps::new(store, Arc::clone(&self.clock)),
            RunningContextState::new(genesis_hash),
            mailbox,
            self.events.clone(),
        );
        let join = self.tracker.spawn(actor.run(start));
        let watchdog = Watchdog {
            host: Arc::downgrade(self),
            genesis_hash,
            instance,
            published,
        };
        self.tracker.spawn(watchdog.run(join));
        drop(gate);
        Ok(exit)
    }

    /// Removes the entry of `genesis_hash` when it is still the registration
    /// `instance`, publishes `report` to every requester, and reports the
    /// exit.
    pub(super) fn on_exit(
        &self,
        genesis_hash: [u8; 32],
        instance: u64,
        published: &watch::Sender<Option<ExitReport>>,
        report: ExitReport,
    ) {
        self.actors
            .remove_if(&genesis_hash, |_, entry| entry.instance == instance);
        if let ExitReport::Exited { panicked } = report {
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(genesis_hash),
                panicked,
                panic_location = "unknown",
                "running context actor exited without a stop; payload intentionally not logged"
            );
        }
        let event = report.event(genesis_hash);
        published.send_replace(Some(report));
        let _no_subscriber = self.events.send(event);
    }
}

/// What a drain has heard so far.
#[derive(Debug, Clone)]
struct DrainProgress {
    pending: BTreeSet<[u8; 32]>,
    failures: Vec<([u8; 32], HostError)>,
}

/// A start the host refused before an actor took its store.
struct RefusedStart<R: std::error::Error + 'static> {
    refusal: Refusal<R>,
    store: ContextSealedStorage,
}

/// The start error of `refusal`, given how its store ended.
fn end_refused<R: std::error::Error + 'static>(
    refusal: Refusal<R>,
    end: StoreEnd,
) -> HostStartError<R> {
    match end {
        StoreEnd::Closed => match refusal {
            Refusal::AlreadyRunning { genesis_hash } => {
                HostStartError::AlreadyRunning { genesis_hash }
            }
            Refusal::HostShutDown => HostStartError::HostShutDown,
            Refusal::Domain(refusal) => HostStartError::Refused(refusal),
        },
        StoreEnd::NotClosed { error, lock } => HostStartError::RefusedAndNotClosed {
            refusal,
            error: Arc::new(error),
            lock,
        },
    }
}

/// Awaits the published outcome of an actor's exit, bounding the wait by
/// [`REPLY_TIMEOUT`].
pub(super) async fn await_exit(
    exit: &mut watch::Receiver<Option<ExitReport>>,
) -> Result<ExitReport, NoAnswer> {
    match tokio::time::timeout(REPLY_TIMEOUT, exit.wait_for(Option::is_some)).await {
        Ok(Ok(report)) => report.clone().ok_or(NoAnswer::Dropped),
        Ok(Err(_dropped)) => Err(NoAnswer::Dropped),
        Err(_elapsed) => Err(NoAnswer::Late),
    }
}

/// The watchdog of one registered context: it awaits its actor's exit and
/// hands it to [`ContextHostSupervisor::on_exit`], holding a
/// `Weak<ContextHostSupervisor>` until then (ADR-049 Decisions 10 and 16).
struct Watchdog<D: RunningContextDomain> {
    host: Weak<ContextHostSupervisor<D>>,
    genesis_hash: [u8; 32],
    instance: u64,
    published: watch::Sender<Option<ExitReport>>,
}

impl<D: RunningContextDomain> Watchdog<D> {
    async fn run(self, join: tokio::task::JoinHandle<ActorExit>) {
        let report = match join.await {
            Ok(ActorExit::StartRefused) => ExitReport::StartRefused,
            Ok(ActorExit::Stopped(outcome)) => ExitReport::Stopped(outcome),
            Ok(ActorExit::InboxClosed) => ExitReport::Exited { panicked: false },
            Err(error) => ExitReport::Exited {
                panicked: JoinFailure::from_join_error(&error) == JoinFailure::Panicked,
            },
        };
        if let Some(host) = self.host.upgrade() {
            host.on_exit(self.genesis_hash, self.instance, &self.published, report);
        } else {
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(self.genesis_hash),
                exit = ?report,
                "running context actor exited after its context host dropped; payload intentionally not logged"
            );
            self.published.send_replace(Some(report));
        }
    }
}
