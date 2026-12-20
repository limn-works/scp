//! A process whose main thread calls C `exit` from inside a tokio
//! `block_on` while it holds a fenced connection's guard exits 0: the fence
//! skips the lock the exiting thread holds, and reads no Rust thread-local,
//! which the main thread may already have destroyed when the handler runs
//! (spec §17.6, Connections at Process Exit).
//!
//! libtest runs every test on a thread it spawns, so this target sets
//! `harness = false` and runs the case on the real main thread. It answers
//! the libtest listing that `cargo nextest` asks for, so nextest runs it as
//! one test. The fence registers no exit handler on Windows, so there the
//! target compiles to an empty `main` that lists no test.

#![cfg_attr(unix, allow(clippy::unwrap_used, clippy::expect_used, unsafe_code))]

#[cfg(unix)]
#[path = "support/keyed.rs"]
mod keyed;

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
const NAME: &str = "exit_on_a_main_thread_holding_a_guard";
/// The variable that carries the child's scratch directory; its presence
/// makes this process the child.
#[cfg(unix)]
const DIR_VAR: &str = "SCP_EXIT_ON_MAIN_THREAD_DIR";
#[cfg(unix)]
const RUNS: usize = 50;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--list") {
        // `--ignored` lists ignored tests, and this target has none.
        if !args.iter().any(|a| a == "--ignored") {
            println!("{NAME}: test");
        }
        return ExitCode::SUCCESS;
    }
    if let Some(dir) = std::env::var_os(DIR_VAR) {
        child(std::path::Path::new(&dir));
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

/// Runs the child `RUNS` times and requires exit status 0 from each; a signal
/// leaves no status code.
#[cfg(unix)]
fn parent() -> std::process::ExitCode {
    use std::process::{Command, ExitCode};

    println!("running 1 test");
    let exe = std::env::current_exe().expect("current_exe");
    let mut failures = Vec::new();
    for _ in 0..RUNS {
        let dir = tempfile::tempdir().expect("tempdir");
        let output = Command::new(&exe)
            .env(DIR_VAR, dir.path())
            .output()
            .expect("spawn the test binary");
        if output.status.code() != Some(0) {
            failures.push(format!(
                "status {:?}\nstderr:\n{}",
                output.status,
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
#[cfg(unix)]
fn child(dir: &std::path::Path) -> ! {
    let fence = scp_sqlite_pools::ConnectionFence::new().expect("the fence should construct");
    let conn = keyed::open_keyed(
        &fence,
        &dir.join("scp.db"),
        std::time::Duration::from_secs(5),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("the runtime should build");
    runtime.block_on(async { write_then_exit_holding(&conn.lock().expect("the guard")) })
}

/// Writes one row through `guard`, then calls C `exit(0)` while the calling
/// thread still holds it.
#[cfg(unix)]
fn write_then_exit_holding(guard: &scp_sqlite_pools::ConnectionGuard<'_>) -> ! {
    guard
        .execute(
            "INSERT INTO t (b) VALUES (?1)",
            scp_sqlite_pools::params![vec![3_u8; 32]],
        )
        .expect("the insert should run");
    // The test must reach the C exit handlers from a thread that holds a
    // guard, which is what the ban on `libc::exit` exists to stop elsewhere.
    // SAFETY: `exit` runs the exit handlers and ends the process; the guard
    // this thread holds is never released.
    #[expect(clippy::disallowed_methods)]
    unsafe {
        libc::exit(0)
    }
}
