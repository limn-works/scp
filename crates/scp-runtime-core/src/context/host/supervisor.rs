//! [`ContextHostSupervisor`], the context host's runtime: ADR-071's table
//! "What survives, and where its code runs", row ADR-049 decision 2, "a
//! node's context host is a separate runtime that no member SDK instance
//! builds".
//!
//! Concurrency, by the rules of this crate's `AGENTS.md`:
//! - `actors` and `crash_records` are `DashMap`s; a start inserts through
//!   the entry API, so one genesis hash registers at most one actor, and no
//!   shard guard lives across an `.await`.
//! - `spawn_gate` is a `std::sync::RwLock<bool>` held only across the
//!   synchronous register-and-spawn of a start or a respawn, never across an
//!   `.await`. [`ContextHostSupervisor::drain_with_deadline`] sets it before
//!   it lists the running contexts, so no start registers an actor the drain
//!   does not stop and no respawn begins after the drain (ADR-049 Decision
//!   16, item 2). Lock order: `spawn_gate`, then a shard of `actors`.
//! - Every actor and watchdog spawns onto `tracker`, which the drain closes
//!   and awaits (ADR-049 Decision 16, items 1 and 3).
//! - Each registered context has one watchdog across its respawns. It holds
//!   a `Weak<ContextHostSupervisor>` and upgrades it only after an actor
//!   exits (ADR-049 Decision 16, item 4). The watchdog is the only code that
//!   removes a registry entry. The entry holds the only sender of its
//!   outcome's `watch` channel, so the outcome is published through the
//!   removed entry, and a dispatch that awaits the outcome returns with no
//!   entry left.
//!
//! Crash budget (ADR-049 Decision 10, carried to the running context by
//! ADR-071): a crash is a panic of an actor whose start completed, that no
//! stop has claimed, before the drain began. The watchdog counts it in the
//! context's [`CrashWindow`], and below `CRASH_POISON_THRESHOLD` crashes in
//! `CRASH_WINDOW_MS` respawns the context once through
//! [`RunningContextReopen`], a `Resume` start. A failed respawn counts as a
//! crash. A user start takes the context's crash record and drops it once
//! the start completes; a start that is refused or panics first puts it
//! back.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, Weak};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use scp_clock::Clock;
#[cfg(test)]
use tokio::sync::mpsc;
use tokio::sync::{broadcast, oneshot, watch};
use tokio_util::task::TaskTracker;

use super::actor::{
    self, ActorExit, NoAnswer, PendingStart, RunningContextActor, StartRefused, StopFailure,
};
#[cfg(test)]
use super::commands::RunningContextCommand;
use super::domain::{
    RunningContextDeps, RunningContextDomain, RunningContextReopen, RunningContextState,
};
use super::error::{DrainReport, HostDrain, HostError, HostStartError, Refusal, StopStep};
use super::events::HostEvent;
use super::{ContextSealedStorage, StoreEnd, StoreLock};
use crate::context::actor::handle::REPLY_TIMEOUT;
use crate::context::supervisor::{CrashWindow, JoinFailure};

/// What a [`ContextHostSupervisor`] is built from. Every field is required.
pub struct ContextHostSupervisorConfig<D: RunningContextDomain> {
    /// The host's clock, which each running context's deps carry and which
    /// times its crashes.
    pub clock: Arc<dyn Clock>,
    /// The domain a production context host runs;
    /// `scp_runtime::running_context_domain()` builds it.
    pub domain: Arc<D>,
    /// How the host opens a crashed context's store again for its `Resume`
    /// respawn.
    pub reopen: Arc<dyn RunningContextReopen<D>>,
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

/// How a registered context ended, as its watchdog publishes it.
#[derive(Debug, Clone)]
pub(super) enum ExitReport {
    /// The domain refused the start.
    StartRefused,
    /// The actor ran `Stop`, or the drain stopped a respawn: the outcome of
    /// the flush and the store's end.
    Stopped(Result<(), StopFailure>),
    /// The actor exited without a stop, and no respawn followed.
    Exited {
        /// Whether it panicked.
        panicked: bool,
    },
    /// The actor crashed, and the crash poisoned the context.
    Poisoned,
    /// The respawn after a crash failed.
    RespawnFailed {
        /// Whether the failed respawn poisoned the context.
        poisoned: bool,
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
            Self::Poisoned | Self::RespawnFailed { poisoned: true } => {
                Err(HostError::ContextPoisoned { genesis_hash })
            }
            Self::RespawnFailed { poisoned: false } => {
                Err(HostError::ActorCrashed { genesis_hash })
            }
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
            Self::Poisoned => HostEvent::Crashed {
                genesis_hash,
                poisoned: true,
            },
            Self::RespawnFailed { poisoned } => HostEvent::RespawnFailed {
                genesis_hash,
                poisoned: *poisoned,
            },
        }
    }
}

/// What a registered context's actor can be sent.
#[derive(Debug)]
enum Phase {
    /// The actor runs and takes commands.
    Live {
        /// The mailbox's sender. Only the test command uses the mailbox, so
        /// a production build keeps no sender, and its actor waits on its
        /// stop signal alone.
        #[cfg(test)]
        inbox: mpsc::Sender<RunningContextCommand>,
        /// The actor's stop signal until a stop or the drain claims it: the
        /// first claim takes it and fires it, which never waits and never
        /// fails for capacity, and a later claim awaits the first one's
        /// outcome.
        stop: Option<oneshot::Sender<()>>,
    },
    /// The actor crashed, and its watchdog is respawning it.
    Respawning,
}

/// One registered running context.
#[derive(Debug)]
struct Registered {
    /// Which registration this is, so a late removal of one actor's entry
    /// never removes a later registration of the same genesis hash.
    instance: u64,
    phase: Phase,
    /// The context's outcome, which its watchdog publishes once it has
    /// removed this entry.
    outcome: Outcome,
}

/// A stop that claimed a registered context, ready to await its outcome.
struct ClaimedStop {
    exit: watch::Receiver<Option<ExitReport>>,
}

/// Why a stop claimed nothing.
enum Unclaimed {
    /// No entry is registered.
    Absent,
    /// The context is respawning; holds its outcome channel.
    Respawning(watch::Receiver<Option<ExitReport>>),
}

/// An actor, spawned, with the live phase that reaches it.
struct SpawnedActor {
    live: Phase,
    join: tokio::task::JoinHandle<ActorExit>,
    started: Arc<AtomicBool>,
}

/// How a respawn ended.
enum Respawn {
    /// The respawned actor started; its watchdog awaits it next.
    Running {
        join: tokio::task::JoinHandle<ActorExit>,
        started: Arc<AtomicBool>,
    },
    /// The respawn failed.
    Failed,
    /// The drain began first: the reopened store was ended with this
    /// outcome and no actor started.
    RefusedByDrain(Result<(), StopFailure>),
    /// Every outside handle to the host dropped before the respawn spawned
    /// its actor; the reopened store was ended.
    HostGone,
}

mod outcome {
    //! The publisher of a registered context's outcome, private to this
    //! module so that only an owner of the publisher can publish.

    use tokio::sync::watch;

    use super::ExitReport;

    /// The only sender of a registered context's outcome. Publishing takes
    /// it by value, so only the owner of a registry entry removed from the
    /// registry publishes; a borrow of a registered entry only subscribes.
    #[derive(Debug)]
    pub(super) struct Outcome {
        sender: watch::Sender<Option<ExitReport>>,
    }

    impl Outcome {
        /// A publisher with no outcome yet, and its first subscriber.
        pub(super) fn new() -> (Self, watch::Receiver<Option<ExitReport>>) {
            let (sender, receiver) = watch::channel(None);
            (Self { sender }, receiver)
        }

        /// A subscriber of the outcome.
        pub(super) fn subscribe(&self) -> watch::Receiver<Option<ExitReport>> {
            self.sender.subscribe()
        }

        /// Publishes `report` to every subscriber, then drops the sender.
        pub(super) fn publish(self, report: ExitReport) {
            self.sender.send_replace(Some(report));
        }
    }
}

use outcome::Outcome;

/// The context host's runtime: one actor per running context, keyed by its
/// store's genesis hash (module documentation above).
pub struct ContextHostSupervisor<D: RunningContextDomain> {
    clock: Arc<dyn Clock>,
    domain: Arc<D>,
    reopen: Arc<dyn RunningContextReopen<D>>,
    events: broadcast::Sender<HostEvent>,
    actors: DashMap<[u8; 32], Registered>,
    /// Each context's crash record, kept after its entry is removed.
    crash_records: DashMap<[u8; 32], CrashWindow>,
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
            reopen,
            events,
        } = config;
        Arc::new(Self {
            clock,
            domain,
            reopen,
            events,
            actors: DashMap::new(),
            crash_records: DashMap::new(),
            next_instance: AtomicU64::new(0),
            spawn_gate: RwLock::new(false),
            tracker: TaskTracker::new(),
        })
    }

    /// Starts a running context: registers one actor under the store's
    /// genesis hash, which takes the store by move and runs the domain's
    /// `start` with `start.input` before it takes any command. A start of a
    /// crashed or poisoned context that completes clears its crash record.
    ///
    /// # Errors
    ///
    /// [`HostStartError::AlreadyRunning`] when a running context with this
    /// genesis hash is registered (a respawned actor included),
    /// [`HostStartError::ActorCrashed`] while its respawn reopens its store,
    /// and [`HostStartError::HostShutDown`] once the drain
    /// has begun; each ends the refused store first.
    /// [`HostStartError::Refused`] with the domain's refusal, after which the
    /// actor ended the store and exited, and no entry is left;
    /// [`HostStartError::RefusedAndNotClosed`] when a refused store's close
    /// failed. [`HostStartError::Unanswered`] when the actor did not answer
    /// within the reply timeout, and [`HostStartError::ActorGone`] when it
    /// panicked first. A refused or panicked start leaves the context's
    /// crash record as it found it.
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
    /// hash is registered and it has no crash on record;
    /// [`HostError::ContextPoisoned`] when it is poisoned;
    /// [`HostError::ActorCrashed`] while its respawn reopens its store and
    /// after its last respawn failed; [`HostError::StopFailed`] when the flush or the close
    /// failed, after which the actor exited and the store's keys dropped;
    /// [`HostError::Unanswered`] when the outcome did not arrive within the
    /// reply timeout after the stop signal fired; [`HostError::ActorGone`]
    /// when the actor panicked.
    pub async fn dispatch_stop_context(&self, genesis_hash: [u8; 32]) -> Result<(), HostError> {
        let claimed = match self.claim_stop(genesis_hash) {
            Ok(claimed) => claimed,
            Err(Unclaimed::Respawning(_)) => return Err(HostError::ActorCrashed { genesis_hash }),
            Err(Unclaimed::Absent) => return Err(self.absent(genesis_hash)),
        };
        Self::finish_stop(genesis_hash, claimed).await
    }

    /// Drains the host for node shutdown (ADR-048 §5, as amended
    /// 2026-10-04): refuses every later start and respawn, stops each
    /// registered running context (a respawn that runs ends first, then the
    /// host stops what it started), awaits every actor and watchdog task, and
    /// drops every crash record.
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
            .filter_map(|genesis_hash| match self.claim_stop(genesis_hash) {
                Ok(claimed) => Some((genesis_hash, claimed)),
                Err(Unclaimed::Respawning(exit)) => Some((genesis_hash, ClaimedStop { exit })),
                Err(Unclaimed::Absent) => None,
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

    /// A clone of the mailbox of the registered context `genesis_hash`
    /// while its actor is live, so a test can fill it or send it a test
    /// command.
    #[cfg(test)]
    pub(super) fn inbox_for_test(
        &self,
        genesis_hash: &[u8; 32],
    ) -> Option<mpsc::Sender<RunningContextCommand>> {
        self.actors
            .get(genesis_hash)
            .and_then(|entry| match &entry.phase {
                Phase::Live { inbox, .. } => Some(inbox.clone()),
                Phase::Respawning => None,
            })
    }

    /// The registration number of the registered context `genesis_hash`.
    #[cfg(test)]
    pub(super) fn instance_for_test(&self, genesis_hash: &[u8; 32]) -> Option<u64> {
        self.actors.get(genesis_hash).map(|entry| entry.instance)
    }

    /// Spawns `task` onto the host's tracker, which the drain awaits.
    #[cfg(test)]
    pub(super) fn spawn_tracked_for_test(
        &self,
        task: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        drop(self.tracker.spawn(task));
    }

    /// The crash count and poison flag on record for `genesis_hash`.
    #[cfg(test)]
    pub(super) fn crash_record_for_test(&self, genesis_hash: &[u8; 32]) -> Option<(usize, bool)> {
        self.crash_records
            .get(genesis_hash)
            .map(|record| (record.crash_count(), record.is_poisoned()))
    }

    /// The stop error for a genesis hash with no registered entry, read from
    /// its crash record.
    fn absent(&self, genesis_hash: [u8; 32]) -> HostError {
        match self.crash_records.get(&genesis_hash) {
            Some(record) if record.is_poisoned() => HostError::ContextPoisoned { genesis_hash },
            Some(record) if record.last_respawn_failed() => {
                HostError::ActorCrashed { genesis_hash }
            }
            _ => HostError::NotRunning { genesis_hash },
        }
    }

    /// Claims the registered context `genesis_hash` for a stop, under its
    /// shard lock: the first claim takes the actor's stop signal and fires
    /// it; a later claim awaits the first one's outcome.
    fn claim_stop(&self, genesis_hash: [u8; 32]) -> Result<ClaimedStop, Unclaimed> {
        let mut entry = self
            .actors
            .get_mut(&genesis_hash)
            .ok_or(Unclaimed::Absent)?;
        let Registered { phase, outcome, .. } = &mut *entry;
        let exit = outcome.subscribe();
        let claimed = match phase {
            Phase::Live { stop, .. } => {
                if let Some(stop) = stop.take() {
                    // A send fails only when the actor already exited; its
                    // watchdog publishes how.
                    let _exited = stop.send(());
                }
                Ok(ClaimedStop { exit })
            }
            Phase::Respawning => Err(Unclaimed::Respawning(exit)),
        };
        drop(entry);
        claimed
    }

    /// Awaits a claimed stop's published outcome.
    async fn finish_stop(genesis_hash: [u8; 32], claimed: ClaimedStop) -> Result<(), HostError> {
        let ClaimedStop { mut exit } = claimed;
        match await_exit(&mut exit).await {
            Ok(report) => report.stop_outcome(genesis_hash),
            Err(NoAnswer::Late) => Err(HostError::Unanswered),
            Err(NoAnswer::Dropped) => Err(HostError::ActorGone),
        }
    }

    /// The drain's task: stops each claimed context, recording each outcome
    /// as it arrives, then closes and awaits the tracker and drops every
    /// crash record.
    async fn drain(
        self: Arc<Self>,
        claims: Vec<([u8; 32], ClaimedStop)>,
        progress: watch::Sender<DrainProgress>,
    ) -> DrainReport {
        let progress = &progress;
        futures::future::join_all(
            claims
                .into_iter()
                .map(|(genesis_hash, claimed)| async move {
                    let outcome = Self::drain_one(genesis_hash, claimed).await;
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
        self.crash_records.clear();
        DrainReport {
            failures: progress.borrow().failures.clone(),
        }
    }

    /// Stops one context for the drain. The drain waits without the reply
    /// timeout, because its caller's deadline bounds it; a context that was
    /// no longer running is not a failure.
    async fn drain_one(genesis_hash: [u8; 32], claimed: ClaimedStop) -> Result<(), HostError> {
        let ClaimedStop { mut exit } = claimed;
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
    /// start, taking the context's crash record into its watchdog, or
    /// refuses and hands `store` back, for the caller to end once the spawn
    /// gate is released, because the end awaits.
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
            Entry::Occupied(occupied) => {
                let refusal = match occupied.get().phase {
                    Phase::Live { .. } => Refusal::AlreadyRunning { genesis_hash },
                    Phase::Respawning => Refusal::ActorCrashed { genesis_hash },
                };
                drop(occupied);
                drop(gate);
                return Err(Box::new(RefusedStart { refusal, store }));
            }
            Entry::Vacant(vacant) => vacant,
        };
        let prior = self
            .crash_records
            .remove(&genesis_hash)
            .map(|(_, record)| record);
        let (outcome, exit) = Outcome::new();
        let instance = self.next_instance.fetch_add(1, Ordering::Relaxed);
        let SpawnedActor {
            live,
            join,
            started,
        } = self.spawn_actor(store, start);
        drop(vacant.insert(Registered {
            instance,
            phase: live,
            outcome,
        }));
        let watchdog = Watchdog {
            host: Arc::downgrade(self),
            events: self.events.clone(),
            genesis_hash,
            instance,
            prior,
        };
        self.tracker.spawn(watchdog.run(join, started));
        drop(gate);
        Ok(exit)
    }

    /// Spawns an actor over `store` with its start, with a new mailbox and
    /// stop signal, and returns the live phase that holds the stop signal.
    /// The caller holds the spawn gate's read lock.
    fn spawn_actor(&self, store: ContextSealedStorage, start: PendingStart<D>) -> SpawnedActor {
        let genesis_hash = *store.genesis_hash();
        let started = Arc::new(AtomicBool::new(false));
        let (inbox, mailbox) = actor::mailbox();
        let (stop, stop_signal) = oneshot::channel();
        let actor = RunningContextActor::new(
            Arc::clone(&self.domain),
            RunningContextDeps::new(store, Arc::clone(&self.clock)),
            RunningContextState::new(genesis_hash),
            mailbox,
            stop_signal,
            self.events.clone(),
            Arc::clone(&started),
        );
        // A production build has no command, so it drops the mailbox's
        // sender here; the actor then waits on its stop signal alone.
        #[cfg(not(test))]
        drop(inbox);
        SpawnedActor {
            live: Phase::Live {
                #[cfg(test)]
                inbox,
                stop: Some(stop),
            },
            join: self.tracker.spawn(actor.run(start)),
            started,
        }
    }

    /// Marks the registration `instance` of `genesis_hash` as respawning,
    /// when its actor's panic is a crash: no stop claimed it and the drain
    /// has not begun. Returns whether it did.
    fn begin_respawn(&self, genesis_hash: [u8; 32], instance: u64) -> bool {
        let gate = self
            .spawn_gate
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if *gate {
            return false;
        }
        let Some(mut entry) = self.actors.get_mut(&genesis_hash) else {
            return false;
        };
        let crash =
            entry.instance == instance && matches!(entry.phase, Phase::Live { stop: Some(_), .. });
        if crash {
            entry.phase = Phase::Respawning;
        }
        drop(entry);
        drop(gate);
        crash
    }

    /// Counts a crash of `genesis_hash` at the clock's time, and returns the
    /// crash count and whether the context is now poisoned. A failed respawn
    /// also marks the record so.
    fn record_crash(&self, genesis_hash: [u8; 32], failed_respawn: bool) -> (usize, bool) {
        let now_ms = self.clock.now_millis();
        let mut record = self.crash_records.entry(genesis_hash).or_default();
        let poisoned = record.record(now_ms);
        if failed_respawn {
            record.mark_respawn_failed();
        }
        let crash_count = record.crash_count();
        drop(record);
        (crash_count, poisoned)
    }

    /// Respawns the crashed registration `instance` of `genesis_hash`
    /// through a `Resume` start: reopens its store, checks that the store is
    /// the crashed context's, spawns a new actor and makes the same entry
    /// live with it before the actor can report `Started`, and awaits its
    /// start. A stop or the drain that claims the entry from then on stops
    /// the respawned actor. The reopen and the start's reply are each bounded
    /// by [`RESPAWN_BOUND`], and an elapsed bound is a failed respawn. The
    /// respawn holds the host only through `host`, a `Weak`, and upgrades it
    /// only for the synchronous steps, so dropping every outside handle to
    /// the host during a respawn drops the host. Every refused, reopened or
    /// late store is ended here or by its actor.
    async fn respawn(
        host: &Weak<Self>,
        reopen: Arc<dyn RunningContextReopen<D>>,
        tracker: TaskTracker,
        genesis_hash: [u8; 32],
        instance: u64,
    ) -> Respawn {
        let Some(RunningContextStart { store, input }) =
            Self::reopen_bounded(reopen, &tracker, genesis_hash).await
        else {
            return Respawn::Failed;
        };
        if *store.genesis_hash() != genesis_hash {
            let store_genesis = hex::encode(store.genesis_hash());
            let lock = lock_after(&store.end().await);
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(genesis_hash),
                store_genesis,
                ?lock,
                "running context respawn: the reopened store belongs to another context"
            );
            return Respawn::Failed;
        }
        let (reply, answer) = oneshot::channel();
        let Some(live) = host.upgrade() else {
            let lock = lock_after(&store.end().await);
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(genesis_hash),
                ?lock,
                "running context respawn: the context host dropped before the respawn spawned"
            );
            return Respawn::HostGone;
        };
        let spawned =
            live.spawn_live_unless_draining(store, PendingStart { input, reply }, instance);
        drop(live);
        let (join, started) = match spawned {
            Ok(spawned) => spawned,
            Err(store) => return Respawn::RefusedByDrain(stop_after_drain(store.end().await)),
        };
        match tokio::time::timeout(RESPAWN_BOUND, answer).await {
            Ok(Ok(Ok(()))) => Respawn::Running { join, started },
            Ok(Ok(Err(StartRefused { refusal, end }))) => {
                tracing::error!(
                    actor_kind = "running_context",
                    genesis_hash = hex::encode(genesis_hash),
                    error = %refusal,
                    lock = ?lock_after(&end),
                    "running context respawn: the Resume start was refused"
                );
                // The actor ended its store and returns; its outcome is the
                // refusal above.
                let _refused_exit = join.await;
                Respawn::Failed
            }
            Ok(Err(_panicked)) => {
                // The actor ended its store and resumed its panic, which its
                // join reports; the payload is not read.
                let _panicked_exit = join.await;
                Respawn::Failed
            }
            Err(_elapsed) => {
                tracing::error!(
                    actor_kind = "running_context",
                    genesis_hash = hex::encode(genesis_hash),
                    "running context respawn: the Resume start did not answer within the respawn bound"
                );
                // Claiming the entry fires the late actor's stop signal: it
                // stops once its start returns and ends its store, and its
                // task stays tracked, so the drain awaits it. With the host
                // gone, the entry dropped with it, and the dropped signal
                // ends the actor the same way.
                if let Some(live) = host.upgrade() {
                    drop(live.claim_stop(genesis_hash));
                }
                Respawn::Failed
            }
        }
    }

    /// Reopens the store of `genesis_hash` on a tracked task, bounded by
    /// [`RESPAWN_BOUND`]. `None` is a failed reopen: refused, panicked, or
    /// late, in which case a tracked task ends the store when it arrives.
    async fn reopen_bounded(
        reopen: Arc<dyn RunningContextReopen<D>>,
        tracker: &TaskTracker,
        genesis_hash: [u8; 32],
    ) -> Option<RunningContextStart<D>> {
        let mut reopening = tracker.spawn(async move { reopen.reopen(genesis_hash).await });
        match tokio::time::timeout(RESPAWN_BOUND, &mut reopening).await {
            Ok(Ok(Ok(start))) => Some(start),
            Ok(Ok(Err(refusal))) => {
                tracing::error!(
                    actor_kind = "running_context",
                    genesis_hash = hex::encode(genesis_hash),
                    error = %refusal,
                    "running context respawn: the store's reopen was refused"
                );
                None
            }
            Ok(Err(join_error)) => {
                tracing::error!(
                    actor_kind = "running_context",
                    genesis_hash = hex::encode(genesis_hash),
                    failure = ?JoinFailure::from_join_error(&join_error),
                    "running context respawn: the store's reopen did not return; payload intentionally not logged"
                );
                None
            }
            Err(_elapsed) => {
                tracing::error!(
                    actor_kind = "running_context",
                    genesis_hash = hex::encode(genesis_hash),
                    "running context respawn: the store's reopen did not answer within the respawn bound"
                );
                drop(tracker.spawn(async move {
                    if let Ok(Ok(late)) = reopening.await {
                        let lock = lock_after(&late.store.end().await);
                        tracing::error!(
                            actor_kind = "running_context",
                            genesis_hash = hex::encode(genesis_hash),
                            ?lock,
                            "running context respawn: a late reopened store was ended"
                        );
                    }
                }));
                None
            }
        }
    }

    /// Spawns a respawn's actor and makes the registration `instance` of
    /// its genesis hash live with it, under the spawn gate's read lock and
    /// the entry's shard lock, or hands `store` back when the drain has
    /// begun. The entry is live before the actor runs, so no `Started` of a
    /// respawn precedes it. Synchronous, so no lock is held across an
    /// `.await`.
    fn spawn_live_unless_draining(
        &self,
        store: ContextSealedStorage,
        start: PendingStart<D>,
        instance: u64,
    ) -> Result<(tokio::task::JoinHandle<ActorExit>, Arc<AtomicBool>), ContextSealedStorage> {
        let gate = self
            .spawn_gate
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if *gate {
            drop(gate);
            return Err(store);
        }
        let genesis_hash = *store.genesis_hash();
        // Only the watchdog running this respawn removes the entry, so it
        // is still this registration's.
        let Some(mut entry) = self
            .actors
            .get_mut(&genesis_hash)
            .filter(|entry| entry.instance == instance)
        else {
            drop(gate);
            return Err(store);
        };
        let SpawnedActor {
            live,
            join,
            started,
        } = self.spawn_actor(store, start);
        entry.phase = live;
        drop(entry);
        drop(gate);
        Ok((join, started))
    }

    /// Removes the entry of `genesis_hash` when it is still the registration
    /// `instance`, publishes `report` through the removed entry to every
    /// requester, and reports the exit. An exit of a registration no longer
    /// registered changes nothing.
    pub(super) fn on_exit(&self, genesis_hash: [u8; 32], instance: u64, report: ExitReport) {
        let Some((_, removed)) = self
            .actors
            .remove_if(&genesis_hash, |_, entry| entry.instance == instance)
        else {
            return;
        };
        if let ExitReport::Exited { panicked } = report {
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(genesis_hash),
                panicked,
                panic_location = "unknown",
                "running context actor exited without completing a stop, and no respawn follows; payload intentionally not logged"
            );
        }
        let event = report.event(genesis_hash);
        removed.outcome.publish(report);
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
struct RefusedStart<R> {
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
            Refusal::ActorCrashed { genesis_hash } => HostStartError::ActorCrashed { genesis_hash },
            Refusal::Domain(refusal) => HostStartError::Refused(refusal),
        },
        StoreEnd::NotClosed { error, lock } => HostStartError::RefusedAndNotClosed {
            refusal,
            error: Arc::new(error),
            lock,
        },
    }
}

/// The lock state after a store's end.
const fn lock_after(end: &StoreEnd) -> StoreLock {
    match end {
        StoreEnd::Closed => StoreLock::Released,
        StoreEnd::NotClosed { lock, .. } => *lock,
    }
}

/// The stop outcome of a reopened store the drain refused to respawn.
fn stop_after_drain(end: StoreEnd) -> Result<(), StopFailure> {
    match end {
        StoreEnd::Closed => Ok(()),
        StoreEnd::NotClosed { error, lock } => Err(StopFailure {
            step: StopStep::Close,
            error: Arc::new(error),
            lock,
        }),
    }
}

/// The bound on each step of a respawn that awaits code outside the host:
/// the store's reopen and the `Resume` start's reply, the bound a user
/// start's reply has.
pub(super) const RESPAWN_BOUND: std::time::Duration = REPLY_TIMEOUT;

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

/// The watchdog of one registered context, across its respawns: it awaits
/// each actor's exit, holding a `Weak<ContextHostSupervisor>` until then
/// (ADR-049 Decisions 10 and 16), respawns a crash below the threshold, and
/// otherwise hands the exit to [`ContextHostSupervisor::on_exit`]. When the
/// host has dropped, it reports the exit itself, once the actor has ended
/// its store.
struct Watchdog<D: RunningContextDomain> {
    host: Weak<ContextHostSupervisor<D>>,
    /// The host's event channel, so an exit after the host dropped is still
    /// reported to the host's subscribers.
    events: broadcast::Sender<HostEvent>,
    genesis_hash: [u8; 32],
    instance: u64,
    /// The crash record a user start took, restored when that start does
    /// not complete.
    prior: Option<CrashWindow>,
}

impl<D: RunningContextDomain> Watchdog<D> {
    /// Reports an exit after the host dropped. The actor's task has
    /// returned, so its store has ended: the event tells a subscriber that
    /// the store's file lock is settled. No entry is left to remove, and no
    /// respawn follows.
    fn exited_after_host_dropped(&self, outcome: Result<ActorExit, tokio::task::JoinError>) {
        let report = exit_report(outcome);
        tracing::error!(
            actor_kind = "running_context",
            genesis_hash = hex::encode(self.genesis_hash),
            exit = ?report,
            "running context actor exited after its context host dropped; payload intentionally not logged"
        );
        let _no_subscriber = self.events.send(report.event(self.genesis_hash));
    }

    /// Handles a respawn that ended after the host dropped. A respawned
    /// actor ends on its dropped stop signal, so its join and start flag are
    /// returned for the loop to await and report. Otherwise no actor runs,
    /// and the watchdog reports `RespawnFailed`. The respawn ended every
    /// store it opened before it returned, except a store whose reopen
    /// answered after the respawn bound, which a tracked task ends when it
    /// arrives.
    fn respawned_after_host_dropped(
        &self,
        respawned: Respawn,
    ) -> Option<(tokio::task::JoinHandle<ActorExit>, Arc<AtomicBool>)> {
        if let Respawn::Running { join, started } = respawned {
            return Some((join, started));
        }
        tracing::error!(
            actor_kind = "running_context",
            genesis_hash = hex::encode(self.genesis_hash),
            "running context respawn ended after its context host dropped"
        );
        let failed = ExitReport::RespawnFailed { poisoned: false };
        let _no_subscriber = self.events.send(failed.event(self.genesis_hash));
        None
    }

    async fn run(
        mut self,
        mut join: tokio::task::JoinHandle<ActorExit>,
        mut started: Arc<AtomicBool>,
    ) {
        loop {
            let outcome = join.await;
            let Some(host) = self.host.upgrade() else {
                self.exited_after_host_dropped(outcome);
                return;
            };
            let completed = started.load(Ordering::Acquire);
            if let Some(prior) = self.prior.take()
                && !completed
            {
                host.crash_records.insert(self.genesis_hash, prior);
            }
            let panicked = outcome
                .as_ref()
                .is_err_and(tokio::task::JoinError::is_panic);
            if !(panicked && completed && host.begin_respawn(self.genesis_hash, self.instance)) {
                host.on_exit(self.genesis_hash, self.instance, exit_report(outcome));
                return;
            }
            let (crash_count, poisoned) = host.record_crash(self.genesis_hash, false);
            tracing::error!(
                actor_kind = "running_context",
                genesis_hash = hex::encode(self.genesis_hash),
                crash_count,
                poisoned,
                panic_location = "unknown",
                "running context actor crashed; payload intentionally not logged"
            );
            if poisoned {
                host.on_exit(self.genesis_hash, self.instance, ExitReport::Poisoned);
                return;
            }
            let _no_subscriber = host.events.send(HostEvent::Crashed {
                genesis_hash: self.genesis_hash,
                poisoned: false,
            });
            let (reopen, tracker) = (Arc::clone(&host.reopen), host.tracker.clone());
            // The respawn awaits with no strong reference to the host
            // (ADR-049 Decision 16, item 4).
            drop(host);
            let respawned = ContextHostSupervisor::respawn(
                &self.host,
                reopen,
                tracker,
                self.genesis_hash,
                self.instance,
            )
            .await;
            let Some(host) = self.host.upgrade() else {
                if let Some((respawned, respawned_started)) =
                    self.respawned_after_host_dropped(respawned)
                {
                    join = respawned;
                    started = respawned_started;
                    continue;
                }
                return;
            };
            match respawned {
                Respawn::Running {
                    join: respawned,
                    started: respawned_started,
                } => {
                    join = respawned;
                    started = respawned_started;
                }
                Respawn::Failed => {
                    let (crash_count, poisoned) = host.record_crash(self.genesis_hash, true);
                    tracing::error!(
                        actor_kind = "running_context",
                        genesis_hash = hex::encode(self.genesis_hash),
                        crash_count,
                        poisoned,
                        "running context respawn failed and counts as a crash"
                    );
                    host.on_exit(
                        self.genesis_hash,
                        self.instance,
                        ExitReport::RespawnFailed { poisoned },
                    );
                    return;
                }
                Respawn::RefusedByDrain(outcome) => {
                    host.on_exit(
                        self.genesis_hash,
                        self.instance,
                        ExitReport::Stopped(outcome),
                    );
                    return;
                }
                // The host is gone, so the upgrade above failed; this arm
                // keeps the match exhaustive.
                Respawn::HostGone => return,
            }
        }
    }
}

/// How an actor's task ended, as a report, when no respawn follows.
fn exit_report(outcome: Result<ActorExit, tokio::task::JoinError>) -> ExitReport {
    match outcome {
        Ok(ActorExit::StartRefused) => ExitReport::StartRefused,
        Ok(ActorExit::Stopped(outcome)) => ExitReport::Stopped(outcome),
        Ok(ActorExit::Abandoned) => ExitReport::Exited { panicked: false },
        Err(error) => ExitReport::Exited {
            panicked: JoinFailure::from_join_error(&error) == JoinFailure::Panicked,
        },
    }
}
