//! Test ports for [`ScpClientConfig`](crate::ScpClientConfig)'s node-list
//! slots.
//!
//! They are under `#[cfg(any(test, feature = "testing"))]`: a build without
//! `testing` cannot name them, so no shipped client runs over them.
//!
//! [`ClosedNodeSockets`] opens no socket: every `open` fails, so a refresh
//! over it reads no node and reports each source short. [`ManualTimer`]
//! runs the tasks it is handed only when a test polls them, and keeps a
//! virtual time that moves only when a test advances it: a sleep completes
//! once that time reaches its end.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use scp_did::NodeUrl;

use crate::node_list::{
    NodeListReadError, NodeListTimer, NodeSocketId, NodeSocketPort, TimerFuture,
};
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
type Task = TimerFuture;

#[derive(Default)]
struct TimerState {
    tasks: Vec<Task>,
    spawned: usize,
    sleeps: Vec<Duration>,
    failures: Vec<NodeListReadError>,
}

/// A timer a test drives: [`Self::run`] polls every task it was handed, and
/// [`Self::advance`] moves its virtual time, which [`NodeListTimer::now`]
/// reads and every sleep completes against.
#[derive(Default)]
pub struct ManualTimer {
    state: Mutex<TimerState>,
    now: Arc<Mutex<Duration>>,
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

    /// Moves the virtual time forward by `by`; every sleep whose end it
    /// reaches completes when its task is next polled.
    pub fn advance(&self, by: Duration) {
        let mut now = locked(&self.now);
        *now = now.saturating_add(by);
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

/// One sleep of a [`ManualTimer`]: it completes once the timer's virtual
/// time reaches `until`.
struct ManualSleep {
    now: Arc<Mutex<Duration>>,
    until: Duration,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if *locked(&self.now) >= self.until {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl NodeListTimer for ManualTimer {
    fn sleep(&self, duration: Duration) -> TimerFuture {
        locked(&self.state).sleeps.push(duration);
        Box::pin(ManualSleep {
            now: Arc::clone(&self.now),
            until: locked(&self.now).saturating_add(duration),
        })
    }

    fn now(&self) -> Duration {
        *locked(&self.now)
    }

    fn spawn(&self, task: TimerFuture) {
        let mut state = locked(&self.state);
        state.spawned += 1;
        state.tasks.push(task);
    }

    fn refresh_failed(&self, error: &NodeListReadError) {
        locked(&self.state).failures.push(error.clone());
    }
}
