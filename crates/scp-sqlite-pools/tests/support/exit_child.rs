//! Re-runs one exit test in child processes of its own test binary and checks
//! how each child ended, shared by `exit_fence.rs` and `exit_windows.rs`
//! (spec §17.6, Connections at Process Exit). The crash these tests guard
//! against happens after a test body returns, so the parent asserts on the
//! child's exit status.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

use scp_sqlite_pools::{ConnectionFence, GuardedConnection, params};

use super::keyed::{open_keyed, open_writer};

/// The variable that carries the case into the child process.
pub const CASE_VAR: &str = "SCP_EXIT_CASE";
/// The variable that carries the child's scratch directory.
pub const DIR_VAR: &str = "SCP_EXIT_DIR";
/// Children the parent runs at once.
const PARALLEL: usize = 8;
/// The writers' busy timeout, inside the fence's grace.
pub const WRITER_BUSY: Duration = Duration::from_millis(100);

/// The case this process runs, or `None` in the parent test process.
pub fn child_case() -> Option<String> {
    std::env::var(CASE_VAR).ok()
}

/// The child's scratch directory.
pub fn child_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(DIR_VAR).expect("the parent sets the child's directory"))
}

/// One child run: its output and how long it took.
pub struct Run {
    pub output: Output,
    pub elapsed: Duration,
}

impl Run {
    pub fn describe(&self) -> String {
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&self.output.status);
        #[cfg(not(unix))]
        let signal: Option<i32> = None;
        format!(
            "status {:?} (signal {signal:?}) after {:?}\nstdout:\n{}\nstderr:\n{}",
            self.output.status.code(),
            self.elapsed,
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
        )
    }

    /// The child exited with status 0 after its one test ran and passed. A
    /// signal leaves no status code. libtest exits 0 when its filter matches
    /// no test, so the count is required too.
    pub fn passed(&self) -> bool {
        self.output.status.code() == Some(0)
            && String::from_utf8_lossy(&self.output.stdout).contains("test result: ok. 1 passed;")
    }
}

/// Runs test `test_fn` with `case` in one child process with `dir` as its
/// scratch directory.
pub fn run_child(test_fn: &str, case: &str, dir: &Path) -> Run {
    let start = Instant::now();
    let output = Command::new(std::env::current_exe().expect("current_exe"))
        .args([test_fn, "--exact", "--test-threads=1", "--nocapture"])
        .env(CASE_VAR, case)
        .env(DIR_VAR, dir)
        .output()
        .expect("spawn the test binary");
    Run {
        output,
        elapsed: start.elapsed(),
    }
}

/// Runs test `test_fn` with `case` in `runs` fresh child processes, at most
/// `PARALLEL` at once, each with a scratch directory of its own.
pub fn run_children(test_fn: &str, case: &str, runs: usize) -> Vec<Run> {
    let mut results = Vec::with_capacity(runs);
    for chunk_start in (0..runs).step_by(PARALLEL) {
        let chunk = PARALLEL.min(runs - chunk_start);
        let batch: Vec<Run> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(chunk);
            for _ in 0..chunk {
                handles.push(s.spawn(|| {
                    let dir = tempfile::tempdir().expect("tempdir");
                    run_child(test_fn, case, dir.path())
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("the spawning thread"))
                .collect()
        });
        results.extend(batch);
    }
    results
}

/// Asserts that every run passed, reporting how many did not and the first.
pub fn assert_all_passed(test_fn: &str, runs: &[Run]) {
    let failed: Vec<&Run> = runs.iter().filter(|r| !r.passed()).collect();
    assert!(
        failed.is_empty(),
        "{} of {} child runs of {test_fn} did not exit 0 after passing; the first:\n{}",
        failed.len(),
        runs.len(),
        failed.first().map(|r| r.describe()).unwrap_or_default()
    );
}

/// Inserts rows through `conn` until a lock refuses, which the fence causes.
fn write_until_refused(conn: &GuardedConnection) {
    let row = vec![0x5A_u8; 512];
    loop {
        let Ok(guard) = conn.lock() else { return };
        // A statement the fence interrupts, or a busy database, is not the
        // assertion here; the exit status is.
        let _ = guard.execute("INSERT INTO t (b) VALUES (?1)", params![row]);
    }
}

/// Creates the database at `path`, then starts `count` threads that each open
/// their own connection to it under `fence` and insert until the fence
/// refuses them. Returns once every thread has opened its connection and is
/// about to write, so the exit lands mid-workload; a thread that fails before
/// that fails the child.
pub fn start_writers(fence: &ConnectionFence, path: &Path, count: usize) {
    drop(open_keyed(fence, path, WRITER_BUSY));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    for _ in 0..count {
        let fence = fence.clone();
        let path = path.to_path_buf();
        let ready_tx = ready_tx.clone();
        thread::spawn(move || {
            let conn = open_writer(&fence, &path, WRITER_BUSY);
            ready_tx.send(()).ok();
            drop(ready_tx);
            write_until_refused(&conn);
        });
    }
    drop(ready_tx);
    for _ in 0..count {
        ready_rx
            .recv()
            .expect("every writer must open before the child exits");
    }
}
