//! A Windows executable that fences its pool before it returns from `main`
//! exits cleanly while threads still run `SQLCipher` statements (spec §17.6,
//! Connections at Process Exit). On Windows the pool registers no exit
//! handler, so an executable fences each pool itself, as `scp-node` and
//! `scp-relay` do.
//!
//! The test re-runs itself in a child process of this test binary with
//! `CASE_VAR` set. The child starts writers, fences the pool, and returns
//! from its one test, so libtest returns from `main` and the CRT runs its exit
//! teardown while the writer threads still exist.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

use scp_sqlite_pools::{ConnectionFence, GuardedConnection, open, params};

/// The variable that carries the case into the child process.
const CASE_VAR: &str = "SCP_EXIT_WINDOWS_CASE";
/// The variable that carries the child's scratch directory.
const DIR_VAR: &str = "SCP_EXIT_WINDOWS_DIR";
/// Child runs.
const RUNS: usize = 100;
/// Children the parent runs at once.
const PARALLEL: usize = 8;
/// Writer threads in each child.
const WRITERS: usize = 4;

const KEY: &str =
    "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";

/// Opens `path` through `pool` with memory security on, the key applied, and
/// a short busy timeout, as a store's constructor does.
fn open_writer(pool: &ConnectionFence, path: &Path) -> GuardedConnection {
    let conn = open(pool, path).expect("open should succeed");
    {
        let guard = conn.lock().expect("the new connection should lock");
        guard
            .execute_batch("PRAGMA cipher_memory_security = ON;")
            .expect("the pragma should run");
        scp_sqlite_pools::require_memory_security(&guard).expect("memory security should be on");
        guard.execute_batch(KEY).expect("the key should apply");
        guard
            .busy_timeout(Duration::from_millis(100))
            .expect("the busy timeout should set");
    }
    conn
}

/// The child: writers insert until the fence refuses them, then the pool is
/// fenced and the test returns.
fn child(dir: &Path) {
    let pool = ConnectionFence::new().expect("the pool should construct");
    let path = dir.join("scp.db");
    open_writer(&pool, &path)
        .lock()
        .expect("the connection should lock")
        .execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, b BLOB NOT NULL);",
        )
        .expect("the schema should apply");
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    for _ in 0..WRITERS {
        let pool = pool.clone();
        let path = path.clone();
        let ready_tx = ready_tx.clone();
        thread::spawn(move || {
            let conn = open_writer(&pool, &path);
            ready_tx.send(()).ok();
            drop(ready_tx);
            let row = vec![0x5A_u8; 512];
            loop {
                let Ok(guard) = conn.lock() else { return };
                // The exit status is the assertion, not a statement's result.
                let _ = guard.execute("INSERT INTO t (b) VALUES (?1)", params![row]);
            }
        });
    }
    drop(ready_tx);
    for _ in 0..WRITERS {
        ready_rx
            .recv()
            .expect("every writer must open before the child fences");
    }
    thread::sleep(Duration::from_millis(20));
    pool.fence()
        .expect("the fence should finish within its limit");
}

/// Runs this test in a fresh child process with its own scratch directory.
fn run_child(exe: &Path, test_fn: &str) -> Output {
    let dir = tempfile::tempdir().expect("tempdir");
    Command::new(exe)
        .args([test_fn, "--exact", "--test-threads=1", "--nocapture"])
        .env(CASE_VAR, "fence-then-return")
        .env(DIR_VAR, dir.path())
        .output()
        .expect("spawn the test binary")
}

#[test]
fn windows_executable_fences_then_returns() {
    const NAME: &str = "windows_executable_fences_then_returns";
    if std::env::var_os(CASE_VAR).is_some() {
        let dir = PathBuf::from(std::env::var_os(DIR_VAR).expect("the parent sets the directory"));
        child(&dir);
        return;
    }
    let exe = std::env::current_exe().expect("current_exe");
    let mut runs = Vec::with_capacity(RUNS);
    for start in (0..RUNS).step_by(PARALLEL) {
        let batch: Vec<Output> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(PARALLEL);
            for _ in start..RUNS.min(start + PARALLEL) {
                handles.push(s.spawn(|| run_child(&exe, NAME)));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("the spawning thread"))
                .collect()
        });
        runs.extend(batch);
    }
    // libtest exits 0 when its filter matches no test, so the count is
    // required too.
    let failed: Vec<&Output> = runs
        .iter()
        .filter(|o| {
            o.status.code() != Some(0)
                || !String::from_utf8_lossy(&o.stdout).contains("test result: ok. 1 passed;")
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {RUNS} child runs did not exit 0 after passing; the first: status {:?}\n{}\n{}",
        failed.len(),
        failed.first().map(|o| o.status),
        failed
            .first()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default(),
        failed
            .first()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
            .unwrap_or_default(),
    );
}
