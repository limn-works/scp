//! A process that exits while threads still run `SQLCipher` statements on
//! pool connections exits cleanly: the pool's exit handler fences every
//! connection before `SQLCipher`'s and libcrypto's teardown frees their state
//! (spec §17.6, Connections at Process Exit).
//!
//! The crash these tests guard against happens after a test body returns, so
//! each test re-runs itself in a child process of this test binary with
//! `CASE_VAR` set, and asserts on the child's exit status. The child runs its
//! one test (`--exact --test-threads=1`) on a thread libtest spawns; when the
//! test returns, libtest returns from `main`, which calls C `exit` while the
//! workload's threads still run. `exit_on_main_thread.rs` covers an exit on
//! the main thread itself.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]

use std::ffi::{c_int, c_void};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scp_sqlite_pools::{ConnectionFence, GuardedConnection, PoolsError, open, params};

/// The variable that carries the case into the child process.
const CASE_VAR: &str = "SCP_EXIT_FENCE_CASE";
/// The variable that carries the child's scratch directory.
const DIR_VAR: &str = "SCP_EXIT_FENCE_DIR";
/// Children the parent runs at once.
const PARALLEL: usize = 8;

const KEY: &str =
    "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";

/// The case this process runs, or `None` in the parent test process.
fn child_case() -> Option<String> {
    std::env::var(CASE_VAR).ok()
}

fn child_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(DIR_VAR).expect("the parent sets the child's directory"))
}

/// One child run: its output and how long it took.
struct Run {
    output: Output,
    elapsed: Duration,
    /// When the parent saw the child end.
    ended: SystemTime,
}

impl Run {
    fn describe(&self) -> String {
        format!(
            "status {:?} (signal {:?}) after {:?}\nstdout:\n{}\nstderr:\n{}",
            self.output.status.code(),
            self.output.status.signal(),
            self.elapsed,
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
        )
    }

    /// The child exited with status 0, by no signal.
    fn exited_cleanly(&self) -> bool {
        self.output.status.code() == Some(0) && self.output.status.signal().is_none()
    }

    /// The child exited cleanly after its one test ran and passed. libtest
    /// exits 0 when its filter matches no test, so the count is required too.
    fn passed(&self) -> bool {
        self.exited_cleanly()
            && String::from_utf8_lossy(&self.output.stdout).contains("test result: ok. 1 passed;")
    }
}

/// Runs test `test_fn` with `case` in `runs` fresh child processes, at most
/// `PARALLEL` at once, each with a scratch directory of its own.
fn run_children(test_fn: &str, case: &str, runs: usize) -> Vec<Run> {
    let exe = std::env::current_exe().expect("current_exe");
    let mut results = Vec::with_capacity(runs);
    for chunk_start in (0..runs).step_by(PARALLEL) {
        let chunk = PARALLEL.min(runs - chunk_start);
        let batch: Vec<Run> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(chunk);
            for _ in 0..chunk {
                handles.push(s.spawn(|| {
                    let dir = tempfile::tempdir().expect("tempdir");
                    let start = Instant::now();
                    let output = Command::new(&exe)
                        .args([test_fn, "--exact", "--test-threads=1", "--nocapture"])
                        .env(CASE_VAR, case)
                        .env(DIR_VAR, dir.path())
                        .output()
                        .expect("spawn the test binary");
                    Run {
                        output,
                        elapsed: start.elapsed(),
                        ended: SystemTime::now(),
                    }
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
fn assert_all_passed(test_fn: &str, runs: &[Run]) {
    let failed: Vec<&Run> = runs.iter().filter(|r| !r.passed()).collect();
    assert!(
        failed.is_empty(),
        "{} of {} child runs of {test_fn} did not exit 0 after passing; the first:\n{}",
        failed.len(),
        runs.len(),
        failed.first().map(|r| r.describe()).unwrap_or_default()
    );
}

/// Opens `path` through `pool` with memory security on, the key applied, and
/// a busy timeout, as a store's constructor does.
fn open_writer(pool: &ConnectionFence, path: &Path) -> GuardedConnection {
    let conn = open(pool, path).expect("open should succeed");
    {
        let guard = conn.lock().expect("the new connection should lock");
        guard
            .execute_batch("PRAGMA cipher_memory_security = ON;")
            .expect("the pragma should run");
        scp_sqlite_pools::require_memory_security(&guard).expect("memory security should be on");
        guard.execute_batch(KEY).expect("the key should apply");
        // Short, so a writer waiting in SQLite's busy handler, which
        // `sqlite3_interrupt` does not wake, returns within the fence's grace.
        guard
            .busy_timeout(Duration::from_millis(100))
            .expect("the busy timeout should set");
    }
    conn
}

/// Opens a keyed file database through `pool` and, alone on the file, puts
/// it in WAL mode and creates the table the writers use. Changing the
/// journal mode needs the file to itself, so this runs before any writer.
fn open_keyed(pool: &ConnectionFence, path: &Path) -> GuardedConnection {
    let conn = open_writer(pool, path);
    conn.lock()
        .expect("the new connection should lock")
        .execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, b BLOB NOT NULL);",
        )
        .expect("the schema should apply");
    conn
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
/// their own connection to it through `pool` and insert until the fence
/// refuses them. Returns once every thread has opened its connection and is
/// about to write, so the exit lands mid-workload; a thread that fails before
/// that fails the child.
fn start_writers(pool: &ConnectionFence, path: &Path, count: usize) {
    drop(open_keyed(pool, path));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    for _ in 0..count {
        let pool = pool.clone();
        let path = path.to_path_buf();
        let ready_tx = ready_tx.clone();
        thread::spawn(move || {
            let conn = open_writer(&pool, &path);
            ready_tx.send(()).ok();
            drop(ready_tx);
            write_until_refused(&conn);
        });
    }
    drop(ready_tx);
    for _ in 0..count {
        ready_rx
            .recv()
            .expect("every writer must write once before the child exits");
    }
}

#[test]
fn exit_while_writers_run_exits_cleanly() {
    const NAME: &str = "exit_while_writers_run_exits_cleanly";
    if child_case().is_some() {
        let pool = ConnectionFence::new().expect("the pool should construct");
        start_writers(&pool, &child_dir().join("scp.db"), 4);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "writers", 200));
}

#[test]
fn exit_while_connections_drop_exits_cleanly() {
    const NAME: &str = "exit_while_connections_drop_exits_cleanly";
    if child_case().is_some() {
        let pool = ConnectionFence::new().expect("the pool should construct");
        let path = child_dir().join("scp.db");
        drop(open_keyed(&pool, &path));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        for _ in 0..4 {
            let pool = pool.clone();
            let path = path.clone();
            let mut ready_tx = Some(ready_tx.clone());
            thread::spawn(move || {
                loop {
                    let Ok(conn) = open(&pool, &path) else { return };
                    {
                        let Ok(guard) = conn.lock() else { return };
                        let _ = guard.execute_batch(KEY);
                        let _ = guard.busy_timeout(Duration::from_millis(100));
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
fn exit_with_two_pools_exits_cleanly() {
    const NAME: &str = "exit_with_two_pools_exits_cleanly";
    if child_case().is_some() {
        let first = ConnectionFence::new().expect("the first pool should construct");
        let second = ConnectionFence::new().expect("the second pool should construct");
        start_writers(&first, &child_dir().join("first.db"), 2);
        start_writers(&second, &child_dir().join("second.db"), 2);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "two-pools", 200));
}

#[test]
fn exit_interrupts_a_long_read() {
    const NAME: &str = "exit_interrupts_a_long_read";
    if child_case().is_some() {
        let pool = ConnectionFence::new().expect("the pool should construct");
        let path = child_dir().join("scp.db");
        let conn = open_keyed(&pool, &path);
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
        thread::sleep(Duration::from_millis(100));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        println!("{EXIT_STARTED}{}", now.as_nanos());
        return;
    }
    let runs = run_children(NAME, "long-read", 20);
    // Exit 0 shows the fence ended the read before its limit, where it would
    // have ended the process with status 70; the read alone runs far longer.
    assert_all_passed(NAME, &runs);
    // The fence's exit path, measured from the moment the test body returns,
    // ends shortly after the grace. The child's whole run is not bounded: its
    // start-up and table fill share the runner's cores with the other
    // children and with the other tests nextest runs at the same time.
    let slowest = runs.iter().map(exit_duration).max().unwrap_or_default();
    assert!(
        slowest < Duration::from_secs(3),
        "a child's exit took {slowest:?}; the fence must interrupt the read at the grace of \
         one second and exit"
    );
}

/// The marker a long-read child prints, followed by the Unix time in
/// nanoseconds at which its test body returned. libtest has already printed
/// `test <name> ... ` on the same line.
const EXIT_STARTED: &str = "exit-started-at-unix-nanos=";

/// How long a long-read child took from returning out of its test body to
/// ending, by the wall clock both processes share.
fn exit_duration(run: &Run) -> Duration {
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let nanos: u64 = stdout
        .lines()
        .find_map(|line| line.split_once(EXIT_STARTED))
        .and_then(|(_, value)| {
            value
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        })
        .expect("the child prints when its test body returned");
    let started = UNIX_EPOCH + Duration::from_nanos(nanos);
    run.ended
        .duration_since(started)
        .expect("the child ends after its test body returns")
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
    pool_and_conn: Mutex<Option<(ConnectionFence, GuardedConnection)>>,
    out: PathBuf,
}

/// Registered before the pool, so it runs after the pool's handler and after
/// `SQLCipher`'s teardown. Records what an open and a lock return then.
unsafe extern "C" fn late_exit_handler(arg: *mut c_void) {
    // SAFETY: `arg` is the `Box::into_raw` pointer the child leaked for this
    // handler, which nothing else reclaims.
    let state = unsafe { &*arg.cast::<LateHandlerState>().cast_const() };
    let taken = state
        .pool_and_conn
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some((pool, conn)) = taken else {
        return;
    };
    let opened = match scp_sqlite_pools::open_in_memory(&pool) {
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
        let state = Box::new(LateHandlerState {
            pool_and_conn: Mutex::new(None),
            out: child_dir().join("late-handler.txt"),
        });
        let state: &'static LateHandlerState = Box::leak(state);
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
        let pool = ConnectionFence::new().expect("the pool should construct");
        let conn = open_keyed(&pool, &child_dir().join("scp.db"));
        *state.pool_and_conn.lock().expect("the state lock") = Some((pool, conn));
        return;
    }
    // The parent keeps the child's directory to read the handler's file.
    let dir = tempfile::tempdir().expect("tempdir");
    let output = Command::new(std::env::current_exe().expect("current_exe"))
        .args([NAME, "--exact", "--test-threads=1"])
        .env(CASE_VAR, "late-handler")
        .env(DIR_VAR, dir.path())
        .output()
        .expect("spawn the test binary");
    let run = Run {
        output,
        elapsed: Duration::ZERO,
        ended: SystemTime::now(),
    };
    assert!(run.passed(), "{}", run.describe());
    let recorded = std::fs::read_to_string(dir.path().join("late-handler.txt"))
        .expect("the late handler must have run and written its file");
    assert_eq!(recorded, "open: ProcessExiting\nlock: ProcessExiting\n");
}

#[test]
fn exit_with_a_guard_held_past_the_limit_ends_with_70() {
    const NAME: &str = "exit_with_a_guard_held_past_the_limit_ends_with_70";
    if child_case().is_some() {
        let pool = ConnectionFence::new().expect("the pool should construct");
        let conn = open_keyed(&pool, &child_dir().join("scp.db"));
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
    let runs = run_children(NAME, "held-past-limit", 1);
    let run = &runs[0];
    assert_eq!(
        run.output.status.code(),
        Some(scp_sqlite_pools::EXIT_STATUS_STILL_HELD),
        "{}",
        run.describe()
    );
    assert!(
        run.elapsed >= scp_sqlite_pools::EXIT_LIMIT && run.elapsed < Duration::from_secs(15),
        "{}",
        run.describe()
    );
    assert!(
        String::from_utf8_lossy(&run.output.stderr).contains("exit fence reached its limit"),
        "{}",
        run.describe()
    );
}

#[test]
fn a_fork_child_handler_does_nothing() {
    const NAME: &str = "a_fork_child_handler_does_nothing";
    if child_case().is_some() {
        let pool = ConnectionFence::new().expect("the pool should construct");
        let conn = Arc::new(open_keyed(&pool, &child_dir().join("scp.db")));
        let release = Arc::new(AtomicBool::new(false));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let holder = {
            let conn = Arc::clone(&conn);
            let release = Arc::clone(&release);
            thread::spawn(move || {
                let guard = conn.lock().expect("the connection should lock");
                held_tx.send(()).ok();
                while !release.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(1));
                }
                drop(guard);
            })
        };
        held_rx
            .recv()
            .expect("the holder reports it holds the guard");
        let start = Instant::now();
        // SAFETY: the child calls only `exit`, whose handlers include the
        // pool's; the fork copies the held slot mutex but not its holder.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork should succeed");
        if pid == 0 {
            // SAFETY: as above; `exit` runs the handlers and never returns.
            unsafe { libc::exit(0) }
        }
        let mut status: c_int = 0;
        // SAFETY: `pid` is this process's child and `status` a live int.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        let elapsed = start.elapsed();
        assert_eq!(waited, pid, "waitpid should reap the child");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the fork child must exit 0, got raw status {status}"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "the fork child took {elapsed:?}; its handler must not wait on the parent's guard"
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

#[test]
fn a_dropped_pool_leaves_a_handler_that_finds_nothing() {
    const NAME: &str = "a_dropped_pool_leaves_a_handler_that_finds_nothing";
    if child_case().is_some() {
        let dropped = ConnectionFence::new().expect("the first pool should construct");
        let store = open_keyed(&dropped, &child_dir().join("dropped.db"));
        drop(store);
        drop(dropped);
        let live = ConnectionFence::new().expect("the second pool should construct");
        start_writers(&live, &child_dir().join("live.db"), 2);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    assert_all_passed(NAME, &run_children(NAME, "dropped-pool", 50));
}

#[cfg(not(target_vendor = "apple"))]
unsafe extern "C" {
    /// libcrypto's initialization; returns 0 once `OPENSSL_cleanup` has run.
    fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
}

/// Registered before the pool, so it runs after every exit handler the pool's
/// construction registered, libcrypto's included had it registered one.
/// Writes whether libcrypto is still initialized then.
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

/// libcrypto runs no exit teardown in a process whose first pool initialized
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
        let pool = ConnectionFence::new().expect("the pool should construct");
        start_writers(&pool, &child_dir().join("scp.db"), 2);
        thread::sleep(Duration::from_millis(20));
        return;
    }
    for _ in 0..10 {
        let dir = tempfile::tempdir().expect("tempdir");
        let output = Command::new(std::env::current_exe().expect("current_exe"))
            .args([NAME, "--exact", "--test-threads=1"])
            .env(CASE_VAR, "libcrypto")
            .env(DIR_VAR, dir.path())
            .output()
            .expect("spawn the test binary");
        let run = Run {
            output,
            elapsed: Duration::ZERO,
            ended: SystemTime::now(),
        };
        assert!(run.passed(), "{}", run.describe());
        let recorded = std::fs::read_to_string(dir.path().join("libcrypto.txt"))
            .expect("the probe handler writes its file");
        assert_eq!(recorded, "libcrypto alive: 1\n", "{}", run.describe());
    }
}
