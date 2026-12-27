//! Test ports for [`ScpClientConfig`](crate::ScpClientConfig)'s node-list
//! slots.
//!
//! They are under `#[cfg(any(test, feature = "testing"))]`: a build without
//! `testing` cannot name them, so no shipped client runs over them.
//!
//! [`ClosedNodeSockets`] opens no socket: every `open` fails, so a refresh
//! over it reads no node and reports each source short. [`ManualTimer`]
//! runs the tasks it is handed only when a test polls them, and completes a
//! sleep only when a test fires it.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use scp_did::NodeUrl;

use crate::node_list::{NodeListReadError, NodeListTimer, NodeSocketId, NodeSocketPort};
use crate::relay_sink::RelaySink;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A node-socket port that opens no socket and counts the calls to `open`.
#[derive(Debug, Default)]
pub struct ClosedNodeSockets {
    opens: AtomicUsize,
}

impl ClosedNodeSockets {
    /// How many times a client asked this port to open a socket.
    #[must_use]
    pub fn opens(&self) -> usize {
        self.opens.load(Ordering::SeqCst)
    }
}

impl NodeSocketPort for ClosedNodeSockets {
    fn open(&self, _url: &NodeUrl, _socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        Err("this test port opens no node socket".to_owned())
    }

    fn close(&self, _socket: NodeSocketId) {}
}

/// A spawned task.
type Task = Pin<Box<dyn Future<Output = ()>>>;

#[derive(Default)]
struct TimerState {
    tasks: Vec<Task>,
    spawned: usize,
    sleeps: Vec<Duration>,
    failures: Vec<NodeListReadError>,
}

/// A timer a test drives: [`Self::run`] polls every task it was handed, and
/// [`Self::fire`] completes the oldest sleep not yet completed.
#[derive(Default)]
pub struct ManualTimer {
    state: Mutex<TimerState>,
    fired: Arc<AtomicUsize>,
}

impl std::fmt::Debug for ManualTimer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManualTimer").finish_non_exhaustive()
    }
}

impl ManualTimer {
    /// Polls every task once, keeping the ones that have not ended, and
    /// returns how many have not.
    pub fn run(&self) -> usize {
        let tasks = std::mem::take(&mut locked(&self.state).tasks);
        let mut cx = Context::from_waker(Waker::noop());
        let pending: Vec<Task> = tasks
            .into_iter()
            .filter_map(|mut task| match task.as_mut().poll(&mut cx) {
                Poll::Ready(()) => None,
                Poll::Pending => Some(task),
            })
            .collect();
        let mut state = locked(&self.state);
        state.tasks.splice(0..0, pending);
        state.tasks.len()
    }

    /// Completes the oldest sleep that has not completed, whether it has
    /// been asked for yet or not.
    pub fn fire(&self) {
        self.fired.fetch_add(1, Ordering::SeqCst);
    }

    /// How many tasks this timer was handed.
    #[must_use]
    pub fn spawned(&self) -> usize {
        locked(&self.state).spawned
    }

    /// The duration of every sleep asked for, in order.
    #[must_use]
    pub fn sleeps(&self) -> Vec<Duration> {
        locked(&self.state).sleeps.clone()
    }

    /// Every failure a cadence reported, in order.
    #[must_use]
    pub fn failures(&self) -> Vec<NodeListReadError> {
        locked(&self.state).failures.clone()
    }
}

/// One sleep of a [`ManualTimer`]: it completes once the timer has fired
/// as many times as its place in the order of sleeps.
struct ManualSleep {
    fired: Arc<AtomicUsize>,
    ticket: usize,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.fired.load(Ordering::SeqCst) >= self.ticket {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl NodeListTimer for ManualTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
        let ticket = {
            let mut state = locked(&self.state);
            state.sleeps.push(duration);
            state.sleeps.len()
        };
        Box::pin(ManualSleep {
            fired: Arc::clone(&self.fired),
            ticket,
        })
    }

    fn spawn(&self, task: Pin<Box<dyn Future<Output = ()>>>) {
        let mut state = locked(&self.state);
        state.spawned += 1;
        state.tasks.push(task);
    }

    fn refresh_failed(&self, error: &NodeListReadError) {
        locked(&self.state).failures.push(error.clone());
    }
}
