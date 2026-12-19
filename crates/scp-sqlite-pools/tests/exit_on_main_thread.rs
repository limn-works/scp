//! A process whose main thread calls C `exit` from inside a tokio
//! `block_on` while it holds a pool connection's guard exits 0: the fence
//! skips the lock the exiting thread holds, and reads no Rust thread-local,
//! which the main thread may already have destroyed when the handler runs
//! (spec §17.6, Connections at Process Exit).
//!
//! libtest runs every test on a thread it spawns, so this target sets
//! `harness = false` and runs the case on the real main thread. It answers
//! the libtest listing that `cargo nextest` asks for, so nextest runs it as
//! one test.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use scp_sqlite_pools::{ConnectionFence, ConnectionGuard, GuardedConnection, open, params};

const NAME: &str = "exit_on_a_main_thread_holding_a_guard";
/// The variable that carries the child's scratch directory; its presence
/// makes this process the child.
const DIR_VAR: &str = "SCP_EXIT_ON_MAIN_THREAD_DIR";
const RUNS: usize = 50;

const KEY: &str =
    "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--list") {
        // `--ignored` lists ignored tests, and this target has none.
        if !args.iter().any(|a| a == "--ignored") {
            println!("{NAME}: test");
        }
        return ExitCode::SUCCESS;
    }
    if let Some(dir) = std::env::var_os(DIR_VAR) {
        child(Path::new(&dir));
    }
    // A positional argument is a test-name filter; skip on a mismatch.
    let exact = args.iter().any(|a| a == "--exact");
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if !filters.is_empty()
        && !filters.iter().any(|f| {
            if exact {
                *f == NAME
            } else {
                NAME.contains(f.as_str())
            }
        })
    {
        println!("running 0 tests");
        return ExitCode::SUCCESS;
    }
    parent()
}

/// Runs the child `RUNS` times and requires exit status 0, by no signal, from
/// each.
fn parent() -> ExitCode {
    println!("running 1 test");
    let exe = std::env::current_exe().expect("current_exe");
    let mut failures = Vec::new();
    for _ in 0..RUNS {
        let dir = tempfile::tempdir().expect("tempdir");
        let output = Command::new(&exe)
            .env(DIR_VAR, dir.path())
            .output()
            .expect("spawn the test binary");
        if output.status.code() != Some(0) || output.status.signal().is_some() {
            failures.push(format!(
                "status {:?} (signal {:?})\nstderr:\n{}",
                output.status.code(),
                output.status.signal(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    if failures.is_empty() {
        println!("test {NAME} ... ok");
        ExitCode::SUCCESS
    } else {
        println!(
            "test {NAME} ... FAILED\n{} of {RUNS} children exiting on a main thread holding a \
             guard did not exit 0; the first:\n{}",
            failures.len(),
            failures[0]
        );
        ExitCode::FAILURE
    }
}

/// On the main thread: opens a keyed store, enters a runtime, takes a guard,
/// writes, and calls `exit(0)` while holding it.
fn child(dir: &Path) -> ! {
    let pool = ConnectionFence::new().expect("the pool should construct");
    let conn = open_keyed(&pool, &dir.join("scp.db"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime should build");
    runtime.block_on(async { write_then_exit_holding(&conn.lock().expect("the guard")) })
}

fn open_keyed(pool: &ConnectionFence, path: &Path) -> GuardedConnection {
    let conn = open(pool, path).expect("open should succeed");
    {
        let guard = conn.lock().expect("the new connection should lock");
        guard
            .execute_batch("PRAGMA cipher_memory_security = ON;")
            .expect("the pragma should run");
        scp_sqlite_pools::require_memory_security(&guard).expect("memory security should be on");
        guard.execute_batch(KEY).expect("the key should apply");
        guard
            .busy_timeout(Duration::from_secs(5))
            .expect("the busy timeout should set");
        guard
            .execute_batch(
                "PRAGMA journal_mode = WAL;\n\
                 CREATE TABLE t (id INTEGER PRIMARY KEY, b BLOB NOT NULL);",
            )
            .expect("the schema should apply");
    }
    conn
}

/// Writes one row through `guard`, then calls C `exit(0)` while the calling
/// thread still holds it.
fn write_then_exit_holding(guard: &ConnectionGuard<'_>) -> ! {
    guard
        .execute("INSERT INTO t (b) VALUES (?1)", params![vec![3_u8; 32]])
        .expect("the insert should run");
    // SAFETY: `exit` runs the exit handlers and ends the process; the guard
    // this thread holds is never released.
    unsafe { libc::exit(0) }
}
