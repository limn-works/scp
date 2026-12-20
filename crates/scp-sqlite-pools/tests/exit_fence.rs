//! A process that exits while threads still run `SQLCipher` statements on
//! fenced connections exits cleanly: the fence's exit handler fences every
//! connection before `SQLCipher`'s and libcrypto's teardown frees their state
//! (spec §17.6, Connections at Process Exit).
//!
//! Each test re-runs itself in a child process of this test binary with the
//! case variable set (`support/exit_child.rs`). The child runs its one test
//! on a thread libtest spawns; when the test returns, libtest returns from
//! `main`, which calls C `exit` while the workload's threads still run.
//! `exit_on_main_thread.rs` covers an exit on the main thread itself.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]

#[path = "support/exit_child.rs"]
mod exit_child;
#[path = "support/keyed.rs"]
mod keyed;

use std::ffi::{c_int, c_void};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use exit_child::{
    WRITER_BUSY, assert_all_passed, child_case, child_dir, run_child, run_children, start_writers,
};
use keyed::{open_keyed, open_writer};
use scp_sqlite_pools::{
    AtRest, ConnectionFence, GuardedConnection, Location, OpenConfig, PoolsError, open, params,
};

#[test]
fn exit_while_writers_run_exits_cleanly() {
    const NAME: &str = "exit_while_writers_run_exits_cleanly";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        start_writers(&fence, &child_dir().join("scp.db"), 4);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "writers", 200));
}

#[test]
fn exit_while_connections_drop_exits_cleanly() {
    const NAME: &str = "exit_while_connections_drop_exits_cleanly";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        let path = child_dir().join("scp.db");
        drop(open_keyed(&fence, &path, WRITER_BUSY));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        for _ in 0..4 {
            let fence = fence.clone();
            let path = path.clone();
            let mut ready_tx = Some(ready_tx.clone());
            thread::spawn(move || {
                loop {
                    let Ok(conn) = open(OpenConfig {
                        fence: &fence,
                        location: Location::File(&path),
                        at_rest: AtRest::Keyed(&keyed::KEY),
                    }) else {
                        return;
                    };
                    {
                        let Ok(guard) = conn.lock() else { return };
                        let _ = guard.busy_timeout(WRITER_BUSY);
                        let _ =
                            guard.execute("INSERT INTO t (b) VALUES (?1)", params![vec![7_u8; 64]]);
                    }
                    drop(conn);
                    // Report the first full cycle, and drop the sender so a
                    // thread that stops early cannot keep `recv` waiting.
                    if let Some(tx) = ready_tx.take() {
                        tx.send(()).ok();
                    }
                }
            });
        }
        drop(ready_tx);
        for _ in 0..4 {
            ready_rx
                .recv()
                .expect("every thread must complete one cycle before the child exits");
        }
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "drops", 200));
}

#[test]
fn exit_with_two_fences_exits_cleanly() {
    const NAME: &str = "exit_with_two_fences_exits_cleanly";
    if child_case().is_some() {
        let first = ConnectionFence::new().expect("the first fence should construct");
        let second = ConnectionFence::new().expect("the second fence should construct");
        start_writers(&first, &child_dir().join("first.db"), 2);
        start_writers(&second, &child_dir().join("second.db"), 2);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "two-fences", 200));
}

/// A read that runs far longer than the fence's limit is interrupted at the
/// grace: exit 0 shows the fence interrupted it, where it would otherwise
/// have ended the process with status 70.
#[test]
fn exit_interrupts_a_long_read() {
    const NAME: &str = "exit_interrupts_a_long_read";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        let conn = open_keyed(&fence, &child_dir().join("scp.db"), WRITER_BUSY);
        conn.lock()
            .expect("the connection should lock")
            .execute_batch(
                "CREATE TABLE n (x INTEGER);\n\
                 WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 50000)\n\
                 INSERT INTO n SELECT i FROM c;",
            )
            .expect("the table should fill");
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let guard = conn.lock().expect("the reader's connection should lock");
            started_tx.send(()).ok();
            let _ = guard.query_row("SELECT count(*) FROM n AS a, n AS b", [], |row| {
                row.get::<_, i64>(0)
            });
            drop(guard);
            std::mem::forget(conn);
        });
        started_rx.recv().expect("the reader reports it started");
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "long-read", 20));
}

/// The line a holder writes to standard error when the fence's wait releases
/// it.
const FENCE_MARKER: &str = "scp-exit-test: fence released the holder";
/// The line `SQLCipher` writes to standard error when its exit teardown
/// begins, with `cipher_log` set to standard error at debug level.
const TEARDOWN_LINE: &str = "sqlcipher_atexit";

/// The fence's exit handler runs before `SQLCipher`'s exit teardown. A holder
/// thread keeps a connection's lock past the moment the test body returns,
/// waits until the fence refuses a second connection's lock, writes
/// [`FENCE_MARKER`] to standard error, and releases. `SQLCipher` logs its
/// teardown to the same stream, so the marker precedes [`TEARDOWN_LINE`] only
/// when the fence's handler ran first.
#[test]
fn the_exit_handler_runs_before_sqlcipher_teardown() {
    const NAME: &str = "the_exit_handler_runs_before_sqlcipher_teardown";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        let path = child_dir().join("scp.db");
        let conn = open_keyed(&fence, &path, WRITER_BUSY);
        let probe = open_writer(&fence, &path, WRITER_BUSY);
        conn.lock()
            .expect("the connection should lock")
            .execute_batch("PRAGMA cipher_log = stderr; PRAGMA cipher_log_level = DEBUG;")
            .expect("SQLCipher should log to standard error");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let guard = conn.lock().expect("the holder's connection should lock");
            held_tx.send(()).ok();
            while !matches!(probe.lock(), Err(PoolsError::ProcessExiting)) {
                thread::yield_now();
            }
            let line = format!("\n{FENCE_MARKER}\n");
            // SAFETY: `line` is a live buffer of `line.len()` bytes and fd 2
            // is standard error; the write takes no lock Rust's `eprintln!`
            // would.
            unsafe { libc::write(2, line.as_ptr().cast(), line.len()) };
            drop(guard);
            std::mem::forget(conn);
            std::mem::forget(probe);
        });
        held_rx
            .recv()
            .expect("the holder reports it holds the lock");
        return;
    }
    for _ in 0..10 {
        let dir = tempfile::tempdir().expect("tempdir");
        let run = run_child(NAME, "order", dir.path());
        assert!(run.passed(), "{}", run.describe());
        let stderr = String::from_utf8_lossy(&run.output.stderr);
        let marker = stderr.find(FENCE_MARKER);
        let teardown = stderr.find(TEARDOWN_LINE);
        assert!(
            matches!((marker, teardown), (Some(m), Some(t)) if m < t),
            "the fence must release its holder before SQLCipher's teardown begins:\n{}",
            run.describe()
        );
    }
}

unsafe extern "C" {
    fn __cxa_atexit(
        func: unsafe extern "C" fn(*mut c_void),
        arg: *mut c_void,
        dso_handle: *mut c_void,
    ) -> c_int;
}

/// What the late exit handler of `operations_after_the_fence_fail` reads.
struct LateHandlerState {
    fence_and_conn: Mutex<Option<(ConnectionFence, GuardedConnection)>>,
    out: PathBuf,
}

/// Registered before the fence, so it runs after the fence's handler and
/// after `SQLCipher`'s teardown. Records what an open and a lock return then.
unsafe extern "C" fn late_exit_handler(arg: *mut c_void) {
    // SAFETY: `arg` is the `Box::into_raw` pointer the child leaked for this
    // handler, which nothing else reclaims.
    let state = unsafe { &*arg.cast::<LateHandlerState>().cast_const() };
    let taken = state
        .fence_and_conn
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some((fence, conn)) = taken else {
        return;
    };
    let opened = match open(OpenConfig {
        fence: &fence,
        location: Location::Memory,
        at_rest: AtRest::Unkeyed,
    }) {
        Err(PoolsError::ProcessExiting) => "open: ProcessExiting".to_owned(),
        Err(e) => format!("open: {e:?}"),
        Ok(_) => "open: Ok".to_owned(),
    };
    let locked = match conn.lock() {
        Err(PoolsError::ProcessExiting) => "lock: ProcessExiting".to_owned(),
        Err(e) => format!("lock: {e:?}"),
        Ok(_) => "lock: Ok".to_owned(),
    };
    let _ = std::fs::write(&state.out, format!("{opened}\n{locked}\n"));
}

#[test]
fn operations_after_the_fence_fail() {
    const NAME: &str = "operations_after_the_fence_fail";
    if child_case().is_some() {
        let state: &'static LateHandlerState = Box::leak(Box::new(LateHandlerState {
            fence_and_conn: Mutex::new(None),
            out: child_dir().join("late-handler.txt"),
        }));
        // SAFETY: `late_exit_handler` matches the signature, and `state` is
        // leaked, so it lives until the handler runs at exit.
        let code = unsafe {
            __cxa_atexit(
                late_exit_handler,
                std::ptr::from_ref(state).cast_mut().cast(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(code, 0, "the late handler should register");
        let fence = ConnectionFence::new().expect("the fence should construct");
        let conn = open_keyed(&fence, &child_dir().join("scp.db"), WRITER_BUSY);
        *state.fence_and_conn.lock().expect("the state lock") = Some((fence, conn));
        return;
    }
    // The parent keeps the child's directory to read the handler's file.
    let dir = tempfile::tempdir().expect("tempdir");
    let run = run_child(NAME, "late-handler", dir.path());
    assert!(run.passed(), "{}", run.describe());
    let recorded = std::fs::read_to_string(dir.path().join("late-handler.txt"))
        .expect("the late handler must have run and written its file");
    assert_eq!(recorded, "open: ProcessExiting\nlock: ProcessExiting\n");
}

/// A guard held past the bound ends the process with status 70, and only
/// after the fence waited its whole limit.
#[test]
fn exit_with_a_guard_held_past_the_limit_ends_with_70() {
    const NAME: &str = "exit_with_a_guard_held_past_the_limit_ends_with_70";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        let conn = open_keyed(&fence, &child_dir().join("scp.db"), WRITER_BUSY);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let guard = conn.lock().expect("the connection should lock");
            held_tx.send(()).ok();
            thread::sleep(Duration::from_secs(60));
            drop(guard);
        });
        held_rx
            .recv()
            .expect("the holder reports it holds the guard");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let run = run_child(NAME, "held-past-limit", dir.path());
    assert_eq!(
        run.output.status.code(),
        Some(scp_sqlite_pools::EXIT_STATUS_STILL_HELD),
        "{}",
        run.describe()
    );
    assert!(
        run.elapsed >= scp_sqlite_pools::EXIT_LIMIT,
        "{}",
        run.describe()
    );
    assert!(
        String::from_utf8_lossy(&run.output.stderr).contains("exit fence reached its limit"),
        "{}",
        run.describe()
    );
}

/// A fork child inherits the fence's handler and a slot mutex the parent's
/// thread holds; its handler does nothing, so it exits 0 instead of waiting
/// the limit and ending with status 70.
#[test]
fn a_fork_child_handler_does_nothing() {
    const NAME: &str = "a_fork_child_handler_does_nothing";
    if child_case().is_some() {
        let fence = ConnectionFence::new().expect("the fence should construct");
        let conn = Arc::new(open_keyed(&fence, &child_dir().join("scp.db"), WRITER_BUSY));
        let release = Arc::new(AtomicBool::new(false));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = {
            let conn = Arc::clone(&conn);
            let release = Arc::clone(&release);
            thread::spawn(move || {
                let guard = conn.lock().expect("the connection should lock");
                held_tx.send(()).ok();
                while !release.load(Ordering::SeqCst) {
                    thread::yield_now();
                }
                drop(guard);
            })
        };
        held_rx
            .recv()
            .expect("the holder reports it holds the guard");
        // SAFETY: the child calls only `exit`, whose handlers include the
        // fence's; the fork copies the held slot mutex but not its holder.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork should succeed");
        if pid == 0 {
            // The fork child must run the C exit handlers, which is what the
            // ban on `libc::exit` exists to stop elsewhere; this line is the
            // ban's control in this crate's clippy configuration.
            // SAFETY: as above; `exit` runs the handlers and never returns.
            #[expect(clippy::disallowed_methods)]
            unsafe {
                libc::exit(0)
            }
        }
        let mut status: c_int = 0;
        // SAFETY: `pid` is this process's child and `status` a live int.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid, "waitpid should reap the child");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the fork child must exit 0, got raw status {status}"
        );
        release.store(true, Ordering::SeqCst);
        holder.join().expect("the holder thread");
        conn.lock()
            .expect("the parent's connection must still lock")
            .execute("INSERT INTO t (b) VALUES (?1)", params![vec![9_u8; 8]])
            .expect("the parent's connection must still write");
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "fork", 20));
}

#[cfg(not(target_vendor = "apple"))]
unsafe extern "C" {
    /// libcrypto's initialization; returns 0 once `OPENSSL_cleanup` has run.
    fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
}

/// Registered before the fence, so it runs after every exit handler the
/// fence's construction registered, libcrypto's included had it registered
/// one. Writes whether libcrypto is still initialized then.
#[cfg(not(target_vendor = "apple"))]
unsafe extern "C" fn libcrypto_probe_handler(arg: *mut c_void) {
    // SAFETY: `arg` is the `Box::into_raw` pointer the child leaked for this
    // handler, which nothing else reclaims.
    let out = unsafe { &*arg.cast::<PathBuf>().cast_const() };
    // SAFETY: option bits 0 request no initialization step; a null settings
    // pointer is allowed.
    let alive = unsafe { OPENSSL_init_crypto(0, std::ptr::null()) };
    let _ = std::fs::write(out, format!("libcrypto alive: {alive}\n"));
}

/// libcrypto runs no exit teardown in a process whose first fence initialized
/// it, so a thread that ends during exit cannot free libcrypto's thread state
/// twice (spec §17.6, Connections at Process Exit). The child runs keyed
/// writers, which make libcrypto keep per-thread state, and returns.
#[cfg(not(target_vendor = "apple"))]
#[test]
fn libcrypto_runs_no_exit_teardown() {
    const NAME: &str = "libcrypto_runs_no_exit_teardown";
    if child_case().is_some() {
        let out: &'static PathBuf = Box::leak(Box::new(child_dir().join("libcrypto.txt")));
        // SAFETY: `libcrypto_probe_handler` matches the signature, and `out`
        // is leaked, so it lives until the handler runs at exit.
        let code = unsafe {
            __cxa_atexit(
                libcrypto_probe_handler,
                std::ptr::from_ref(out).cast_mut().cast(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(code, 0, "the probe handler should register");
        let fence = ConnectionFence::new().expect("the fence should construct");
        start_writers(&fence, &child_dir().join("scp.db"), 2);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    for _ in 0..10 {
        let dir = tempfile::tempdir().expect("tempdir");
        let run = run_child(NAME, "libcrypto", dir.path());
        assert!(run.passed(), "{}", run.describe());
        let recorded = std::fs::read_to_string(dir.path().join("libcrypto.txt"))
            .expect("the probe handler writes its file");
        assert_eq!(recorded, "libcrypto alive: 1\n", "{}", run.describe());
    }
}
