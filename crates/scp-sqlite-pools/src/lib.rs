//! Opens `SQLCipher` connections with `SQLite`'s lookaside pool, page-cache
//! bulk block, and page-cache buffer all shown off (spec §17.6, `SQLCipher` configuration, and §9.15
//! of the security-model spec, freed heap memory).
//!
//! `PRAGMA cipher_memory_security = ON` makes `SQLCipher` wipe each block its
//! allocator frees. Two `SQLite` pools reuse their slots without freeing them
//! through that allocator, so the pragma never wipes them:
//!
//! - the per-connection lookaside pool, whose slots keep a parsed key,
//!   statement text, or a bound value until the connection closes;
//! - the page cache's bulk block, allocated once per cache, whose freed page
//!   slots keep the decrypted plaintext of a page that a rollback, truncation,
//!   or cache shrink dropped (`pcache1InitBulk` and `pcache1FreePage` in
//!   `sqlite3.c`).
//!
//! [`open`] turns both off before the connection's first statement, for a
//! file and for an in-memory database:
//!
//! - **Page-cache bulk block.** When `SQLite` starts, `pcache1Init` copies the
//!   page count of its global page-cache configuration into `nInitPage`, and
//!   each page cache created afterwards allocates a bulk block of that many
//!   pages unless the count is 0. Before the first open in the process opens
//!   any connection, the crate calls
//!   `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` once, which sets
//!   the count to 0 and configures no page-cache buffer, and records the
//!   result. `SQLite` accepts the call only before it starts and returns
//!   `SQLITE_MISUSE` after, so, while no code starts `SQLite` on another
//!   thread during the call, `SQLITE_OK` shows that `SQLite` had not started
//!   and will start with no bulk block, whatever options compiled it. Every
//!   open reads the record first and refuses with
//!   [`PoolsError::SqliteStartedFirst`] unless it is `SQLITE_OK`, so code that
//!   starts the same copy of `SQLite` before the first open makes every open
//!   in the process refuse. `SQLite` offers no way to read the count back
//!   after it starts. [`configure_page_cache`] makes the same call for a host
//!   that opens its own connections on the same copy of `SQLite`.
//! - **Lookaside.** After opening, each call runs
//!   `sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, NULL, 0, 0)`. `SQLite`
//!   returns `SQLITE_BUSY` while any slot is in use, so `SQLITE_OK` shows the
//!   pool is off for that connection.
//!
//! A third reuse path is a page-cache buffer handed to `SQLite` with
//! `sqlite3_config(SQLITE_CONFIG_PAGECACHE, ...)` before it starts.
//! `pcache1Free` returns a slot of that buffer to `SQLite`'s own free list
//! without calling `sqlite3_free`. The configuration call above configures no
//! buffer and so discards a buffer configured before it; a buffer reaches
//! `SQLite` only through code that reconfigures it after that call.
//!
//! - **Page-cache buffer.** Before it opens the caller's connection, each call
//!   opens a throwaway in-memory connection, sets its page size to 512 bytes,
//!   runs one statement on it that writes a page, closes it, and reads the
//!   process's
//!   `SQLITE_STATUS_PAGECACHE_USED` high-water mark, refusing with
//!   [`PoolsError::PageCacheBufferUsed`] unless it is 0. The check must come
//!   before the caller's connection opens: opening a connection already checks
//!   a buffer slot out for the pager's scratch space, and the connection's
//!   first statement reads the database's pages into slots, so a check made
//!   after either would leave that connection's pages in slots `SQLite` reuses
//!   unwiped. `SQLite` asks a buffer only for blocks of at least one page of
//!   the asking connection's page size (`pcache1Alloc` callers in
//!   `sqlite3.c`), 512 bytes is its smallest page size, and the probe's
//!   statement asks for a 512-byte B-tree scratch page. The probe therefore
//!   draws a slot from every buffer whose slots could serve any connection,
//!   unless every slot is already in use, and then the high-water mark is
//!   already above 0. A buffer whose slots are smaller than 512 bytes passes
//!   and never holds a page.
//!
//! The throwaway connection is the one `SQLCipher` connection exempt from the
//! requirements above and from the pragma: it sets no key, keeps its
//! lookaside pool, and is never passed to [`require_memory_security`]. It
//! opens no database SCP stores data in and holds no data, so no block it
//! frees and no slot it leaves holds a secret.
//!
//! The crate keeps one record: the result of its configuration call (spec
//! §17.6). Every other check reads `SQLite`'s own state on each open.
//!
//! These checks read `SQLite`'s state, and code in the same process can change
//! that state. While no code in the process reconfigures `SQLite`, they show
//! the three paths off. Code in the same process that reconfigures `SQLite`,
//! by any call, is one limit of every check here and of the readback below.
//! Its forms include configuring a page count other than 0 with
//! `SQLITE_CONFIG_PAGECACHE` after the crate's configuration call, before
//! `SQLite` starts or after `sqlite3_shutdown`, after which every page cache
//! allocates a bulk block although the record is `SQLITE_OK`; installing a
//! custom page cache with `SQLITE_CONFIG_PCACHE2` before `SQLite` starts,
//! which `SQLite` offers no way to read back; replacing the allocator with
//! `SQLITE_CONFIG_MALLOC` after `sqlite3_shutdown`, after which freed blocks go unwiped while the readback
//! still returns `1`; resetting the `SQLITE_STATUS_PAGECACHE_USED` high-water
//! mark, after which a buffer that has held pages reads 0; and installing a
//! page-cache buffer or custom page cache after `sqlite3_shutdown`, between an
//! open's page-cache buffer check and its connection, after which that
//! connection keeps its pages there although the check read 0.
//!
//! A second limit, of the recorded configuration result alone, is code in
//! the same process that starts `SQLite` on another thread while the
//! configuration call runs. `pcache1Init` reads the page count during
//! `sqlite3_initialize`, which marks `SQLite` started only after it returns,
//! and `sqlite3_config` takes no lock, so a call that lands in between
//! returns `SQLITE_OK` and every page cache still allocates a bulk block.
//! Every open in this crate makes the call inside the same `OnceLock` and
//! waits for it, so only code that starts the same copy of `SQLite` without
//! the call, such as a Swift host application's own `SQLite` calls, can be
//! that other thread.
//!
//! [`open`] runs the pragma in a statement of its own, then reads it back and
//! refuses unless it returns `1`, then runs the key statement of an
//! [`AtRest::Keyed`] connection and reads one page, and only then returns the
//! connection; no caller runs any of these statements itself. `SQLCipher`
//! wipes only blocks freed after the pragma takes effect, so a refusal after
//! the key statement would come after `SQLite` had freed blocks holding the
//! key's hex text unwiped. A plain `SQLite` returns no row, so the readback
//! also shows `SQLCipher` is the linked engine.
//!
//! # Connections at process exit
//!
//! `SQLCipher` frees its crypto provider, private heap, and mutexes in an exit
//! handler it registers when `SQLite` starts and in a static finalizer, and on
//! the `OpenSSL` provider libcrypto frees its state in an exit handler of its
//! own. A thread that runs `SQLCipher` code after that teardown begins reads
//! freed memory (spec §17.6, Connections at Process Exit).
//!
//! Every connection therefore belongs to a [`ConnectionFence`]. [`open`] takes
//! the fence and returns a [`GuardedConnection`] that the fence tracks;
//! [`ConnectionFence::new`] is the only way to obtain a fence, and the fence
//! keeps its state in the object, never in process-global state (ADR-048, SCP
//! as a first-class multi-instance SDK object, §5 amendment 2026-12-19).
//!
//! libcrypto's exit handler frees the state of every thread that used
//! libcrypto without taking a lock, so a thread that ends while it runs, such
//! as a writer the fence refused, frees the same memory a second time. On
//! every target other than Apple, `new` therefore first initializes libcrypto
//! with `OPENSSL_INIT_NO_ATEXIT`, which registers no exit handler when it is
//! the process's first libcrypto initialization.
//!
//! On Linux, Android and Apple, `new` then opens `SQLite`'s probe connection,
//! which makes `SQLCipher` register its exit handler, and registers the
//! fence's own handler with `__cxa_atexit`, holding a weak reference to the
//! fence's state. C runs exit handlers newest first, so the fence's handler
//! runs before `SQLCipher`'s and before the static finalizers. A build for any
//! other Unix target fails to compile, because only these three read a thread
//! identity without thread-local storage, which the handler needs.
//!
//! The fence routine sets the fence's `exiting` flag, after which every open
//! through the fence and every [`GuardedConnection::lock`] fails with
//! [`PoolsError::ProcessExiting`] without running `SQLCipher` code. It waits
//! [`EXIT_GRACE`] for opens in flight and for each connection's lock,
//! interrupts every statement still running, and waits until [`EXIT_LIMIT`] in
//! total. When a lock is still held then, it ends the process with
//! `_exit(70)`, which runs no later exit handler. The routine closes no
//! connection: a connection left open and untouched at exit is permitted, and
//! a [`GuardedConnection`] that drops or closes after the flag is set leaks
//! its connection instead of closing it.
//!
//! A fence enters its fenced state only when the process is ending, because a
//! fenced store leaks its connections and their keys stay in memory while the
//! process continues. Two callers reach the routine in a build without the
//! `testing` feature: the exit handler, and [`run_executable`], the one entry
//! function of an executable, which fences the fence it built after its
//! runtime shut down. A library that opens stores for its caller, such as
//! `scp_node::host_site`, takes the caller's fence and closes its stores
//! itself. The unit test `no_public_item_but_run_executable_fences` reads this
//! file's call graph and fails when another public item reaches the routine.
//! Each fence counts its own wait, and the C library runs one handler at a
//! time, so exit waits one grace period per fence with an operation in
//! progress.
//!
//! The crate's limits at exit are those §17.6 states: a fence constructed or
//! under construction when exit begins opens its probe unfenced; libcrypto
//! keeps its exit handler when other code initialized the same libcrypto copy
//! first, or when a build links libcrypto for an Apple target; on Apple
//! platforms and on glibc a second concurrent `exit` takes no lock; a lock
//! holder blocked on the exiting thread ends the process with status 70;
//! connections the host application or the Swift SDK's `AppleStorage` open on
//! the same `SQLCipher` copy are outside every fence; and on Windows, where
//! exit registration takes no argument, an executable is fenced only through
//! [`run_executable`], and a DLL host relies on process exit terminating every
//! other thread before `SQLCipher`'s `DllMain` runs.

#![deny(unsafe_code)]

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
compile_error!(
    "scp-sqlite-pools supports Linux, Android and Apple among Unix targets: only these read a \
     thread identity without thread-local storage, which the exit handler needs (spec 17.6, \
     Connections at Process Exit)"
);

use std::ffi::{c_int, c_void};
use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::ExitCode;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak};
use std::time::{Duration, Instant};

use rusqlite::{InterruptHandle, ffi};

use crate::exit_flag::ExitFlag;

/// The connection a [`ConnectionGuard`] dereferences to. Clippy's
/// `disallowed-methods` bans its constructors outside this crate, so every
/// connection still opens through [`open`].
pub use rusqlite::Connection;
/// `SQLite`'s error, which every statement on a [`ConnectionGuard`] returns;
/// [`PoolsError`] is this crate's own.
pub use rusqlite::Error as SqliteError;
pub use rusqlite::types::{self, ToSql};
pub use rusqlite::{
    CachedStatement, ErrorCode, OptionalExtension, Row, Rows, Statement, Transaction,
    TransactionBehavior, params,
};

/// How long the exit fence waits for operations in progress before it
/// interrupts them (spec §17.6, Connections at Process Exit).
pub const EXIT_GRACE: Duration = Duration::from_secs(1);

/// How long the exit fence waits in total, counted from the moment it sets the
/// fence's `exiting` flag, before it reports [`PoolsError::ConnectionsStillHeld`]
/// (spec §17.6, Connections at Process Exit).
pub const EXIT_LIMIT: Duration = Duration::from_secs(10);

/// The status [`run_executable`] and the exit handler end
/// the process with when a connection lock is still held at [`EXIT_LIMIT`]
/// (`EX_SOFTWARE` in `sysexits.h`).
pub const EXIT_STATUS_STILL_HELD: c_int = 70;

/// How long [`run_executable`] waits for its runtime's tasks before it fences.
/// Dropping the runtime instead would wait without bound for blocking tasks.
pub const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// The status [`run_executable`] returns after its body panicked, matching the
/// status Rust's runtime gives an uncaught panic.
pub const EXIT_STATUS_PANICKED: u8 = 101;

/// How often the fence polls the connection locks.
const FENCE_POLL: Duration = Duration::from_millis(1);

/// Why a `SQLCipher` connection cannot be opened with every reuse path off, or
/// cannot be used.
#[derive(Debug)]
pub enum PoolsError {
    /// `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` did not return
    /// `SQLITE_OK`: code in this process started `SQLite` before the crate's
    /// one configuration call (`SQLITE_MISUSE`, 21), so its page caches may
    /// allocate a bulk block that the pragma never wipes. The record lasts
    /// for the life of the process.
    SqliteStartedFirst {
        /// The `SQLite` result code the configuration call returned.
        code: c_int,
    },
    /// `SQLite` could not open the connection.
    Open(rusqlite::Error),
    /// `sqlite3_db_config(SQLITE_DBCONFIG_LOOKASIDE, NULL, 0, 0)` did not
    /// return `SQLITE_OK`; `SQLITE_BUSY` (5) means a lookaside slot was in use.
    LookasideOn {
        /// The `SQLite` result code the call returned.
        code: c_int,
    },
    /// `sqlite3_db_status` or `sqlite3_status64` did not return `SQLITE_OK`.
    Status {
        /// The `SQLite` result code the call returned.
        code: c_int,
    },
    /// `PRAGMA cipher_memory_security` did not read back as `1`. `None` means
    /// the pragma returned no row, which a plain `SQLite` without `SQLCipher`
    /// does.
    MemorySecurityOff {
        /// The value the pragma returned, if any.
        reported: Option<String>,
    },
    /// `PRAGMA cipher_memory_security` could not be read.
    MemorySecurityUnreadable(rusqlite::Error),
    /// `PRAGMA cipher_memory_security = ON` could not run.
    MemorySecurityPragma(rusqlite::Error),
    /// The key statement of an [`AtRest::Keyed`] connection failed, or the
    /// page read after it failed because the key does not open the database.
    Key(rusqlite::Error),
    /// A page-cache buffer configured with `SQLITE_CONFIG_PAGECACHE` has held
    /// a page in this process, and `SQLite` returns its freed slots to its own
    /// free list without the pragma wiping them.
    PageCacheBufferUsed {
        /// The `SQLITE_STATUS_PAGECACHE_USED` high-water mark: the most buffer
        /// slots checked out at once since `SQLite` started.
        high_water: i64,
    },
    /// The throwaway in-memory connection that probes for a page-cache buffer
    /// could not open, run its statement, or close.
    Probe(rusqlite::Error),
    /// The process has begun to exit, and the fence has refused the
    /// open or the operation without running `SQLCipher` code (spec §17.6,
    /// Connections at Process Exit).
    ProcessExiting,
    /// [`GuardedConnection::close`] has closed the connection.
    Closed,
    /// `SQLite` refused to close the connection, which stays open and usable.
    Close(rusqlite::Error),
    /// A thread panicked while it held the connection's lock, so a statement
    /// on the connection may have stopped part way.
    Poisoned,
    /// The fence reached [`EXIT_LIMIT`] while connection locks were still held
    /// or opens were still in flight.
    ConnectionsStillHeld {
        /// The connection locks still held and the opens still in flight.
        count: usize,
    },
    /// The fence could not keep the library image that holds its exit handler
    /// loaded until the process exits.
    PinFailed {
        /// Which step failed.
        reason: &'static str,
    },
    /// `__cxa_atexit` refused to register the fence's exit handler.
    ExitRegistration {
        /// The value `__cxa_atexit` returned.
        code: c_int,
    },
    /// `OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT)` returned 0: libcrypto
    /// failed to initialize, or its exit teardown already ran.
    CryptoInit,
}

impl fmt::Display for PoolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqliteStartedFirst { code } => write!(
                f,
                "SQLite started in this process before SCP configured its page cache: \
                 sqlite3_config(SQLITE_CONFIG_PAGECACHE) returned code {code}, so page caches \
                 could allocate a bulk block whose freed pages keep decrypted plaintext \
                 unwiped; open an SCP store before any other code in this process uses SQLite"
            ),
            Self::Open(e) => write!(f, "failed to open database: {e}"),
            Self::LookasideOn { code } => write!(
                f,
                "SQLite's lookaside pool cannot be turned off for this connection: \
                 sqlite3_db_config(SQLITE_DBCONFIG_LOOKASIDE) returned code {code}"
            ),
            Self::Status { code } => write!(f, "a SQLite status call returned code {code}"),
            Self::MemorySecurityOff {
                reported: Some(value),
            } => write!(
                f,
                "SQLCipher's memory security is off: PRAGMA cipher_memory_security returned \
                 {value:?}, not \"1\""
            ),
            Self::MemorySecurityOff { reported: None } => f.write_str(
                "PRAGMA cipher_memory_security returned no row, so the linked engine is not \
                 SQLCipher",
            ),
            Self::MemorySecurityUnreadable(e) => {
                write!(f, "failed to read PRAGMA cipher_memory_security: {e}")
            }
            Self::MemorySecurityPragma(e) => {
                write!(f, "failed to set PRAGMA cipher_memory_security: {e}")
            }
            Self::Key(e) => write!(f, "the SQLCipher key does not open the database: {e}"),
            Self::PageCacheBufferUsed { high_water } => write!(
                f,
                "a SQLITE_CONFIG_PAGECACHE buffer has held pages in this process (high-water \
                 mark {high_water}), so freed pages could keep decrypted plaintext unwiped"
            ),
            Self::Probe(e) => write!(f, "the page-cache buffer probe failed: {e}"),
            Self::ProcessExiting => f.write_str(
                "the process is exiting, so the connection fence refuses every open and every \
                 operation on its connections",
            ),
            Self::Closed => f.write_str("the connection is closed"),
            Self::Close(e) => write!(f, "SQLite refused to close the connection: {e}"),
            Self::Poisoned => f.write_str(
                "a thread panicked while it held the connection's lock, so the connection \
                 refuses further operations",
            ),
            Self::ConnectionsStillHeld { count } => write!(
                f,
                "{count} connection lock(s) or open(s) were still held {} s after process exit \
                 began",
                EXIT_LIMIT.as_secs()
            ),
            Self::PinFailed { reason } => write!(
                f,
                "the connection fence could not keep its exit handler's library loaded: {reason}"
            ),
            Self::ExitRegistration { code } => write!(
                f,
                "__cxa_atexit refused to register the connection fence's exit handler (returned \
                 {code})"
            ),
            Self::CryptoInit => f.write_str(
                "libcrypto failed to initialize without its exit handler \
                 (OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT) returned 0)",
            ),
        }
    }
}

impl std::error::Error for PoolsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(e)
            | Self::MemorySecurityUnreadable(e)
            | Self::MemorySecurityPragma(e)
            | Self::Key(e)
            | Self::Close(e)
            | Self::Probe(e) => Some(e),
            Self::SqliteStartedFirst { .. }
            | Self::LookasideOn { .. }
            | Self::Status { .. }
            | Self::MemorySecurityOff { .. }
            | Self::PageCacheBufferUsed { .. }
            | Self::ProcessExiting
            | Self::Closed
            | Self::Poisoned
            | Self::ConnectionsStillHeld { .. }
            | Self::PinFailed { .. }
            | Self::ExitRegistration { .. }
            | Self::CryptoInit => None,
        }
    }
}

/// Tracks every `SQLCipher` connection an SDK instance, a node, or a relay
/// opens, and fences them at process exit (spec §17.6, Connections at Process
/// Exit; ADR-048 §5 amendment 2026-12-19).
///
/// Clones share one fence. The owner constructs one fence and passes it, or a
/// clone, to every store it opens; a store keeps the fence it opened under.
/// [`open`] requires it. A fence enters its fenced state only when the
/// process is ending: in its exit handler, and at the end of
/// [`run_executable`] (crate docs, Connections at process exit).
#[derive(Clone)]
pub struct ConnectionFence {
    shared: Arc<PoolShared>,
}

impl fmt::Debug for ConnectionFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionFence")
            .field("exiting", &self.shared.exiting.is_set())
            .finish_non_exhaustive()
    }
}

/// The state a fence's clones, its connections and its exit handler share.
/// The exit handler holds only a weak reference, so the state is freed once
/// the last clone and the last connection drop.
struct PoolShared {
    /// Raised once by the fence; never cleared.
    exiting: ExitFlag,
    /// Opens between their `exiting` check and the moment their connection
    /// joins `slots`.
    opens_in_flight: AtomicUsize,
    /// Every connection the fence opened that has not dropped.
    slots: Mutex<Vec<Weak<Slot>>>,
    /// The fence's poll iterations, which the unit tests read to force an
    /// order without timing (testing standard, "A race or ordering
    /// guarantee").
    #[cfg(test)]
    polls: AtomicUsize,
    /// The process that constructed the fence. A fork child inherits the exit
    /// handler, and the handler does nothing there.
    #[cfg(unix)]
    creator_pid: libc::pid_t,
}

/// One tracked connection.
///
/// Invariants: every `sqlite3_close` of the connection runs while the closing
/// thread holds `conn`'s lock, and a `Slot` drops only with `None` in `conn`.
struct Slot {
    conn: Mutex<Option<Connection>>,
    interrupt: InterruptHandle,
    /// The thread that holds a [`ConnectionGuard`] on this slot.
    holder: Mutex<Option<ThreadToken>>,
}

/// The raw thread identity: the kernel thread id from the `gettid` system
/// call on Linux and Android, which every glibc and musl version provides
/// (glibc's own `gettid` wrapper first appeared in 2.30).
#[cfg(any(target_os = "linux", target_os = "android"))]
type RawThreadId = libc::c_long;

/// The raw thread identity: the system-wide thread id on Apple.
#[cfg(target_vendor = "apple")]
type RawThreadId = u64;

/// The raw thread identity: a hash of the standard library's thread id
/// outside Unix, where no exit handler runs and the fence runs only from
/// [`run_executable`], whose thread-local storage is live.
#[cfg(not(unix))]
type RawThreadId = u64;

/// A thread identity the exit handler can read after the exiting thread's
/// thread-local storage was destroyed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ThreadToken(RawThreadId);

impl ThreadToken {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[allow(unsafe_code)]
    fn current() -> Self {
        // SAFETY: `SYS_gettid` takes no argument, cannot fail, and reads no
        // thread-local storage.
        Self(unsafe { libc::syscall(libc::SYS_gettid) })
    }

    #[cfg(target_vendor = "apple")]
    #[allow(unsafe_code)]
    fn current() -> Self {
        let mut tid: u64 = 0;
        // SAFETY: thread 0 names the calling thread, and `tid` is a live
        // `u64` the call writes. The call reads no thread-local storage.
        unsafe { libc::pthread_threadid_np(0, &raw mut tid) };
        Self(tid)
    }

    #[cfg(not(unix))]
    fn current() -> Self {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        Self(BuildHasherDefault::<DefaultHasher>::default().hash_one(std::thread::current().id()))
    }
}

impl ConnectionFence {
    /// Constructs a fence and, on Linux, Android and Apple, registers its exit
    /// handler.
    ///
    /// On every target other than Apple the constructor first initializes
    /// libcrypto with `OPENSSL_INIT_NO_ATEXIT`, so libcrypto registers no exit
    /// handler that could free a thread's state while the thread ends. It then
    /// makes the process's page-cache configuration call if no open has made
    /// it, and opens and closes one probe connection through the same checks
    /// as [`open`]. That open starts `SQLite`, which makes `SQLCipher` register
    /// its exit handler. On Linux, Android and Apple the constructor then keeps
    /// the library image that holds the handler loaded until exit (unless the
    /// image is the main executable) and registers the handler with
    /// `__cxa_atexit`, holding a weak reference to the fence's state, so the
    /// handler runs before `SQLCipher`'s. On Windows it registers nothing.
    ///
    /// Each fence keeps one exit-handler entry until the process ends; an
    /// owner that constructs instances in a loop passes them one fence.
    ///
    /// An executable does not call this constructor: its `main` returns
    /// [`run_executable`], which constructs the fence, passes it to the body,
    /// and fences it after the runtime shut down. On Windows a fence registers
    /// no exit handler, so the fence `run_executable` built is the only one
    /// that fences there, and a store opened under a fence from this
    /// constructor runs `SQLCipher`'s exit teardown unfenced. A library that
    /// a host process loads, such as an SDK bridge, constructs its fence here.
    ///
    /// # Errors
    ///
    /// [`PoolsError::CryptoInit`] on a target other than Apple; every error
    /// [`open`] returns before it connects, and [`PoolsError::Probe`] when the
    /// probe connection fails; [`PoolsError::PinFailed`] and
    /// [`PoolsError::ExitRegistration`] on Linux, Android and Apple.
    pub fn new() -> Result<Self, PoolsError> {
        #[cfg(not(target_vendor = "apple"))]
        libcrypto::init_without_exit_handler()?;
        let configured = page_cache_configuration();
        let probe = checked_connection(configured, Connection::open_in_memory)?;
        probe.close().map_err(|(_, e)| PoolsError::Probe(e))?;
        let shared = Arc::new(PoolShared {
            exiting: ExitFlag::default(),
            opens_in_flight: AtomicUsize::new(0),
            slots: Mutex::new(Vec::new()),
            #[cfg(test)]
            polls: AtomicUsize::new(0),
            #[cfg(unix)]
            creator_pid: exit::current_pid(),
        });
        #[cfg(unix)]
        exit::register(&shared)?;
        Ok(Self { shared })
    }
}

/// Runs an executable's `body` and returns its exit code, fenced (spec §17.6,
/// Connections at Process Exit).
///
/// The function builds a multi-thread runtime and a [`ConnectionFence`], runs
/// `body` on the runtime with the fence, shuts the runtime down with
/// [`RUNTIME_SHUTDOWN_GRACE`], and fences.
///
/// An executable's `main` returns this function's result and never calls
/// `std::process::exit`, so the fence runs on every path that returns from
/// `main`, on Windows too, where no exit handler is registered. A panic in
/// `body` is caught and returns [`EXIT_STATUS_PANICKED`] after the fence. A
/// connection still held when the fence reaches [`EXIT_LIMIT`] ends the
/// process with [`EXIT_STATUS_STILL_HELD`]. When the runtime or the fence
/// cannot be built, the function writes the reason to standard error and
/// returns `ExitCode::FAILURE` without running `body`.
///
/// Called from inside a tokio runtime, the function writes the reason to
/// standard error and returns `ExitCode::FAILURE` without building anything or
/// running `body`. It blocks its thread on `body`, which only the top of
/// `main` may do: on a runtime worker, the block would stall every task
/// queued on that worker.
pub fn run_executable<F, Fut>(body: F) -> ExitCode
where
    F: FnOnce(ConnectionFence) -> Fut,
    Fut: Future<Output = ExitCode>,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        eprintln!("error: run_executable was called inside a tokio runtime; only main may call it");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("error: failed to build the tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let fence = match ConnectionFence::new() {
        Ok(fence) => fence,
        Err(e) => {
            eprintln!("error: failed to construct the SQLCipher connection fence: {e}");
            return ExitCode::FAILURE;
        }
    };
    let shared = Arc::clone(&fence.shared);
    // The check at the top of this function keeps every async caller out of
    // this block.
    let outcome = catch_unwind(AssertUnwindSafe(|| runtime.block_on(body(fence)))); // ci-allow: block-on: run_executable owns this runtime at the top of main and refuses to run inside one
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    fence_or_terminate(&shared);
    outcome.unwrap_or_else(|_| ExitCode::from(EXIT_STATUS_PANICKED))
}

/// Fences `fence` at once, as process exit does, and returns the fence's
/// result.
///
/// Compiled only for tests and under the `testing` feature, which the
/// shipped-feature-graph gate rejects in every shipped graph, so a test can
/// reach a store whose fence has fenced (spec §17.6, Connections at Process
/// Exit).
///
/// # Errors
///
/// [`PoolsError::ConnectionsStillHeld`] when a connection lock is still held
/// at [`EXIT_LIMIT`].
#[cfg(any(test, feature = "testing"))]
pub fn fence_for_testing(fence: &ConnectionFence) -> Result<(), PoolsError> {
    fence_shared(&fence.shared)
}

/// Where [`open`] opens its database.
#[derive(Clone, Copy, Debug)]
pub enum Location<'a> {
    /// The database file at this path, created when absent.
    File(&'a Path),
    /// A private in-memory database.
    Memory,
}

/// Whether [`open`] keys the connection.
#[derive(Clone, Copy)]
pub enum AtRest<'a> {
    /// Keyed with this raw 32-byte `SQLCipher` key: `PRAGMA key` with its hex
    /// form, 4096-byte pages, 256,000 PBKDF2-HMAC-SHA512 iterations, and
    /// HMAC-SHA512 (spec §17.6, `SQLCipher` configuration).
    Keyed(&'a [u8; 32]),
    /// No key, for a database whose contents a spec section lets the operator
    /// read, such as the relay's blob and push stores.
    Unkeyed,
}

impl fmt::Debug for AtRest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keyed(_) => "Keyed(<redacted>)",
            Self::Unkeyed => "Unkeyed",
        })
    }
}

/// What [`open`] opens: the fence that tracks the connection, the database,
/// and whether it is keyed.
#[derive(Clone, Copy, Debug)]
pub struct OpenConfig<'a> {
    /// The fence that tracks the connection and fences it at process exit.
    pub fence: &'a ConnectionFence,
    /// The database to open.
    pub location: Location<'a>,
    /// Whether the connection is keyed.
    pub at_rest: AtRest<'a>,
}

/// Opens a connection that `config.fence` tracks, with every `SQLite` reuse
/// path off, memory security on, and the key applied.
///
/// The open checks the page-cache bulk block, the page-cache buffer, and the
/// lookaside pool off; runs `PRAGMA cipher_memory_security = ON` alone and
/// reads it back; and for [`AtRest::Keyed`] runs the key statement and reads
/// one page, so a wrong key fails here. It returns the connection only after
/// every step succeeded (spec §17.6, `SQLCipher` configuration).
///
/// # Errors
///
/// [`PoolsError::ProcessExiting`] once the fence has begun;
/// [`PoolsError::SqliteStartedFirst`] when the process's one
/// `SQLITE_CONFIG_PAGECACHE` call did not return `SQLITE_OK`,
/// [`PoolsError::PageCacheBufferUsed`] when a page-cache buffer has held a
/// page, [`PoolsError::Probe`] when the probe connection fails, and
/// [`PoolsError::Status`] when `sqlite3_status64` fails, none of them having
/// opened the database; [`PoolsError::Open`] when `SQLite` cannot open it,
/// [`PoolsError::LookasideOn`] when lookaside cannot be turned off,
/// [`PoolsError::MemorySecurityPragma`], [`PoolsError::MemorySecurityOff`]
/// and [`PoolsError::MemorySecurityUnreadable`] when memory security is not
/// on, and [`PoolsError::Key`] when the key does not open the database.
pub fn open(config: OpenConfig<'_>) -> Result<GuardedConnection, PoolsError> {
    let configured = page_cache_configuration();
    match config.location {
        Location::File(path) => open_checked(config.fence, configured, config.at_rest, || {
            Connection::open(path)
        }),
        Location::Memory => open_checked(
            config.fence,
            configured,
            config.at_rest,
            Connection::open_in_memory,
        ),
    }
}

/// A `SQLCipher` connection that a [`ConnectionFence`] tracks.
///
/// Every statement runs through a [`ConnectionGuard`] from
/// [`lock`](Self::lock). Closing and dropping close the connection only while
/// holding its lock, and leak it once the fence has begun.
pub struct GuardedConnection {
    slot: Arc<Slot>,
    fence: Arc<PoolShared>,
}

impl fmt::Debug for GuardedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedConnection").finish_non_exhaustive()
    }
}

impl GuardedConnection {
    /// The fence that tracks this connection, for a store that opens a
    /// further connection under the same fence.
    #[must_use]
    pub fn connection_fence(&self) -> ConnectionFence {
        ConnectionFence {
            shared: Arc::clone(&self.fence),
        }
    }

    /// Takes the connection's lock.
    ///
    /// # Errors
    ///
    /// [`PoolsError::ProcessExiting`] once the fence has begun,
    /// [`PoolsError::Closed`] after [`close`](Self::close) closed the
    /// connection, and [`PoolsError::Poisoned`] after a thread panicked while
    /// it held the lock. Each releases the lock before it returns and runs no
    /// `SQLCipher` code.
    pub fn lock(&self) -> Result<ConnectionGuard<'_>, PoolsError> {
        let (mut guard, poisoned) = match self.slot.conn.lock() {
            Ok(guard) => (guard, false),
            Err(poison) => (poison.into_inner(), true),
        };
        if self.fence.exiting.is_set() {
            return Err(PoolsError::ProcessExiting);
        }
        let Some(conn) = guard.as_mut() else {
            return Err(PoolsError::Closed);
        };
        if poisoned {
            return Err(PoolsError::Poisoned);
        }
        let conn = NonNull::from(conn);
        *lock_recovering(&self.slot.holder) = Some(ThreadToken::current());
        Ok(ConnectionGuard {
            conn,
            slot: &self.slot,
            _guard: guard,
        })
    }

    /// Closes the connection while holding its lock. Idempotent: a closed
    /// connection returns `Ok` and changes nothing.
    ///
    /// Once the fence has begun, the connection is leaked with `mem::forget`
    /// instead of closed, so no `SQLCipher` code runs.
    ///
    /// # Errors
    ///
    /// [`PoolsError::Close`] carrying `SQLite`'s error when `SQLite` refuses to
    /// close the connection. The connection then stays open and usable (spec
    /// §17.6, "A refused close keeps the lock").
    pub fn close(&self) -> Result<(), PoolsError> {
        let mut guard = lock_recovering(&self.slot.conn);
        let closed = match guard.take() {
            None => Ok(()),
            Some(conn) if self.fence.exiting.is_set() => {
                std::mem::forget(conn);
                Ok(())
            }
            Some(conn) => conn.close().map_err(|(conn, e)| {
                *guard = Some(conn);
                PoolsError::Close(e)
            }),
        };
        // The lock is held until the close above has returned (struct docs).
        drop(guard);
        closed
    }

    /// Ends the connection and reports how it ended: closed, or leaked with
    /// `mem::forget`, which keeps its file lock until the process exits
    /// (spec §17.6, "A refused close keeps the lock"). Where [`close`](Self::close)
    /// keeps a connection `SQLite` refuses to close, this forgets it itself,
    /// so the report is exact; [`Drop`] forgets it too, without a report.
    ///
    /// A connection already closed reports [`ConnectionEnd::Closed`]. Once
    /// the fence has begun, the connection is leaked without running
    /// `SQLCipher` code, and the report is [`ConnectionEnd::Leaked`] holding
    /// [`PoolsError::ProcessExiting`].
    #[must_use]
    pub fn close_or_leak(self) -> ConnectionEnd {
        let mut guard = lock_recovering(&self.slot.conn);
        let end = match guard.take() {
            None => ConnectionEnd::Closed,
            Some(conn) if self.fence.exiting.is_set() => {
                std::mem::forget(conn);
                ConnectionEnd::Leaked(PoolsError::ProcessExiting)
            }
            Some(conn) => match conn.close() {
                Ok(()) => ConnectionEnd::Closed,
                Err((conn, e)) => {
                    std::mem::forget(conn);
                    ConnectionEnd::Leaked(PoolsError::Close(e))
                }
            },
        };
        // The lock is held until the close above has returned (struct docs);
        // the slot now holds no connection, so the drop of `self` runs no
        // `SQLite` code.
        drop(guard);
        end
    }
}

/// How [`GuardedConnection::close_or_leak`] ended a connection.
#[derive(Debug)]
pub enum ConnectionEnd {
    /// The connection is closed and its file lock released.
    Closed,
    /// The connection was leaked: its file lock stays held until the process
    /// exits. Holds why it was not closed: [`PoolsError::Close`] when `SQLite`
    /// refused, [`PoolsError::ProcessExiting`] once the fence had begun.
    Leaked(PoolsError),
}

impl Drop for GuardedConnection {
    /// Closes the connection as [`close`](GuardedConnection::close) does. A
    /// close `SQLite` refuses leaks the connection, so the `Slot` never drops
    /// holding one.
    fn drop(&mut self) {
        if self.close().is_err()
            && let Some(conn) = lock_recovering(&self.slot.conn).take()
        {
            std::mem::forget(conn);
        }
    }
}

/// The held lock of a [`GuardedConnection`]; derefs to the connection.
///
/// Hold it only for the statements of one operation, and never across an
/// `.await`: the exit fence waits for every guard another thread holds.
pub struct ConnectionGuard<'a> {
    /// Points into `_guard`'s `Some` value, which no code changes while this
    /// guard holds the lock.
    conn: NonNull<Connection>,
    slot: &'a Slot,
    _guard: MutexGuard<'a, Option<Connection>>,
}

impl Deref for ConnectionGuard<'_> {
    type Target = Connection;

    #[allow(unsafe_code)]
    fn deref(&self) -> &Connection {
        // SAFETY: `conn` was taken from the `Some` value `_guard` protects.
        // `_guard` holds the slot's lock for this guard's life, and the only
        // code that replaces the `Option` (`close` and `drop` of
        // `GuardedConnection`) takes that same lock, so the value stays in
        // place and initialized. Moving the `MutexGuard` into this struct does
        // not move the data it protects. The returned borrow is tied to
        // `&self`, so it ends before the guard releases the lock.
        unsafe { self.conn.as_ref() }
    }
}

impl DerefMut for ConnectionGuard<'_> {
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut Connection {
        // SAFETY: as in `deref`; `&mut self` makes this the only borrow of the
        // connection for its duration, and no code reads the `Option` through
        // `_guard` while this guard lives.
        unsafe { self.conn.as_mut() }
    }
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        *lock_recovering(&self.slot.holder) = None;
    }
}

/// Makes the process's one `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0,
/// 0)` call if no open has made it yet, and reports its recorded result (spec
/// §17.6).
///
/// A host that opens its own `SQLite` connections on the copy of `SQLite`
/// this crate links calls this before its first open, so that its open does
/// not start `SQLite` before the configuration call and make every [`open`]
/// in the process refuse.
///
/// # Errors
///
/// [`PoolsError::SqliteStartedFirst`] when the call did not return
/// `SQLITE_OK`, because code in the process started `SQLite` first.
pub fn configure_page_cache() -> Result<(), PoolsError> {
    require_configured(page_cache_configuration())
}

/// The result code of the process's one
/// `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` call.
///
/// Process-global because `SQLite`'s configuration is process-global and
/// `SQLite` accepts the call only before it starts: once the first open has
/// started `SQLite`, every later call returns `SQLITE_MISUSE`, so each open
/// reads the first call's result instead of making its own. `get_or_init`
/// makes the call at most once and holds concurrent first opens until it
/// returns.
static PAGECACHE_CONFIG: OnceLock<c_int> = OnceLock::new();

/// Returns the recorded configuration result, making the call first if no
/// caller has made it.
fn page_cache_configuration() -> c_int {
    *PAGECACHE_CONFIG.get_or_init(configure_page_cache_count_zero)
}

/// Only `SQLITE_OK` shows that `SQLite` had not started when the call set
/// the page count to 0, and it shows that only while no code starts `SQLite`
/// on another thread during the call (crate docs, second limit).
const fn require_configured(code: c_int) -> Result<(), PoolsError> {
    if code == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(PoolsError::SqliteStartedFirst { code })
    }
}

#[allow(unsafe_code)]
fn configure_page_cache_count_zero() -> c_int {
    let no_buffer: *mut c_void = ptr::null_mut();
    let zero: c_int = 0;
    // SAFETY: `SQLITE_CONFIG_PAGECACHE` takes three variadic arguments, a
    // `void*` buffer, an `int` slot size and an `int` slot count, and these
    // are exactly those types; a null buffer with a zero size and count
    // configures no buffer and sets the bulk-block page count to 0. SQLite
    // stores the three values and touches no other state, or returns
    // `SQLITE_MISUSE` without touching any when it has started. The call is
    // made at most once per process, inside `PAGECACHE_CONFIG.get_or_init`.
    unsafe { ffi::sqlite3_config(ffi::SQLITE_CONFIG_PAGECACHE, no_buffer, zero, zero) }
}

/// Turns memory security on and reads it back, then keys a keyed connection
/// and reads one page (spec §17.6, `SQLCipher` configuration). The pragma
/// runs alone and is read back before the key statement, and before any
/// statement that reads a page.
fn secure(conn: &Connection, at_rest: AtRest<'_>) -> Result<(), PoolsError> {
    conn.execute_batch("PRAGMA cipher_memory_security = ON;")
        .map_err(PoolsError::MemorySecurityPragma)?;
    require_memory_security(conn)?;
    if let AtRest::Keyed(key) = at_rest {
        apply_key(conn, key)?;
    }
    Ok(())
}

/// Runs the key statement with the hex form of `key` and the hardening
/// pragmas, then reads one page: `PRAGMA key` succeeds whatever the key, and
/// the first page read is what fails on a wrong key. The hex text and the
/// statement are wiped when they drop.
fn apply_key(conn: &Connection, key: &[u8; 32]) -> Result<(), PoolsError> {
    let mut hex = zeroize::Zeroizing::new(String::with_capacity(64));
    for byte in key {
        hex.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    let mut statement = zeroize::Zeroizing::new(String::with_capacity(256));
    statement.push_str("PRAGMA key = \"x'");
    statement.push_str(&hex);
    statement.push_str(
        "'\";\n\
         PRAGMA cipher_page_size = 4096;\n\
         PRAGMA kdf_iter = 256000;\n\
         PRAGMA cipher_hmac_algorithm = HMAC_SHA512;\n\
         PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
    );
    conn.execute_batch(&statement).map_err(PoolsError::Key)?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
        .map_err(PoolsError::Key)
}

/// Lowercase hexadecimal digits, for the key statement's `x'..'` literal.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Reads `PRAGMA cipher_memory_security` back on `conn` and refuses unless it
/// returns `1`.
fn require_memory_security(conn: &Connection) -> Result<(), PoolsError> {
    let reported: Option<String> = conn
        .query_row("PRAGMA cipher_memory_security", [], |row| row.get(0))
        .optional()
        .map_err(PoolsError::MemorySecurityUnreadable)?;
    require_reported_one(reported)
}

/// Accepts only the single value `1`; no row (`None`) means the engine is not
/// `SQLCipher`.
fn require_reported_one(reported: Option<String>) -> Result<(), PoolsError> {
    if reported.as_deref() == Some("1") {
        Ok(())
    } else {
        Err(PoolsError::MemorySecurityOff { reported })
    }
}

/// Refuses when a `SQLITE_CONFIG_PAGECACHE` buffer has held a page in this
/// process, after a throwaway connection has read a page so that a configured
/// buffer has served one (spec §17.6). The status is process-wide, so the call
/// reads `SQLite`'s own counter and keeps no state.
fn require_no_page_cache_buffer() -> Result<(), PoolsError> {
    probe_page_cache()?;
    require_no_buffer_slot_used(page_cache_used_high_water()?)
}

/// Writes one page on a throwaway in-memory connection at a 512-byte page.
///
/// 512 bytes is `SQLite`'s smallest page size. Every
/// block `SQLite` asks a page-cache buffer for is at least one page of the
/// asking connection's page size, so the probe's 512-byte scratch page fits
/// any slot that could serve any connection (spec §17.6). The connection
/// holds no data of any database.
fn probe_page_cache() -> Result<(), PoolsError> {
    let probe = Connection::open_in_memory().map_err(PoolsError::Probe)?;
    probe
        .execute_batch("PRAGMA page_size = 512; CREATE TABLE probe (x)")
        .map_err(PoolsError::Probe)?;
    probe.close().map_err(|(_, e)| PoolsError::Probe(e))
}

/// Only a high-water mark of 0 shows that no buffer slot ever held a page.
const fn require_no_buffer_slot_used(high_water: i64) -> Result<(), PoolsError> {
    if high_water == 0 {
        Ok(())
    } else {
        Err(PoolsError::PageCacheBufferUsed { high_water })
    }
}

/// How much a connection's lookaside pool has served since it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookasideUse {
    /// The most lookaside slots checked out at once
    /// (`SQLITE_DBSTATUS_LOOKASIDE_USED` high-water mark).
    pub slots_high_water: c_int,
    /// The allocations the pool served (`SQLITE_DBSTATUS_LOOKASIDE_HIT`).
    pub hits: c_int,
}

/// Reports `conn`'s lookaside use since it opened. A connection from [`open`]
/// reports zero for both.
///
/// # Errors
///
/// [`PoolsError::Status`] when `sqlite3_db_status` fails.
pub fn lookaside_use(conn: &ConnectionGuard<'_>) -> Result<LookasideUse, PoolsError> {
    Ok(LookasideUse {
        slots_high_water: status_high_water(conn, ffi::SQLITE_DBSTATUS_LOOKASIDE_USED)?,
        hits: status_high_water(conn, ffi::SQLITE_DBSTATUS_LOOKASIDE_HIT)?,
    })
}

/// Counts an open in flight from its `exiting` check until it returns, so the
/// fence can wait for it.
struct OpenInFlight<'a>(&'a PoolShared);

impl<'a> OpenInFlight<'a> {
    /// Counts the open, then refuses it when the fence has begun. The fence
    /// sets `exiting` before it reads the count, and both use `SeqCst`, so
    /// either this open sees the flag or the fence sees this open.
    fn enter(shared: &'a PoolShared) -> Result<Self, PoolsError> {
        shared.opens_in_flight.fetch_add(1, Ordering::SeqCst);
        let entered = Self(shared);
        if shared.exiting.is_set() {
            return Err(PoolsError::ProcessExiting);
        }
        Ok(entered)
    }
}

impl Drop for OpenInFlight<'_> {
    fn drop(&mut self) {
        self.0.opens_in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Refuses once the fence has begun, then opens through
/// [`checked_connection`], secures the connection, and tracks it in `fence`.
/// [`open`] passes the real configuration record; only this crate's unit
/// tests pass another.
fn open_checked(
    fence: &ConnectionFence,
    configured: c_int,
    at_rest: AtRest<'_>,
    connect: impl FnOnce() -> rusqlite::Result<Connection>,
) -> Result<GuardedConnection, PoolsError> {
    let _in_flight = OpenInFlight::enter(&fence.shared)?;
    let conn = checked_connection(configured, connect)?;
    secure(&conn, at_rest)?;
    let slot = Arc::new(Slot {
        interrupt: conn.get_interrupt_handle(),
        conn: Mutex::new(Some(conn)),
        holder: Mutex::new(None),
    });
    let mut slots = lock_recovering(&fence.shared.slots);
    slots.retain(|tracked| tracked.strong_count() > 0);
    slots.push(Arc::downgrade(&slot));
    drop(slots);
    Ok(GuardedConnection {
        slot,
        fence: Arc::clone(&fence.shared),
    })
}

/// Refuses before `connect` runs unless `configured` (the recorded result of
/// the page-cache configuration call) is `SQLITE_OK` and no page-cache buffer
/// has held a page, then turns lookaside off on the new connection. The
/// configuration check comes first, so a refusal opens no connection, the
/// buffer probe's included.
fn checked_connection(
    configured: c_int,
    connect: impl FnOnce() -> rusqlite::Result<Connection>,
) -> Result<Connection, PoolsError> {
    require_configured(configured)?;
    require_no_page_cache_buffer()?;
    let conn = connect().map_err(PoolsError::Open)?;
    turn_lookaside_off(&conn)?;
    Ok(conn)
}

/// Locks `mutex`, recovering a poisoned lock: every value these locks protect
/// stays well formed when a holder panics.
fn lock_recovering<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The fence routine (crate docs, Connections at process exit). Touches no
/// Rust thread-local, never calls `std::thread::current`, recovers every
/// poisoned lock, and closes nothing.
fn fence_shared(shared: &PoolShared) -> Result<(), PoolsError> {
    shared.exiting.raise_exiting();
    let start = Instant::now();
    let me = ThreadToken::current();
    loop {
        #[cfg(test)]
        shared.polls.fetch_add(1, Ordering::SeqCst);
        let held = held_slots(shared, me);
        let opening = shared.opens_in_flight.load(Ordering::SeqCst);
        if held.is_empty() && opening == 0 {
            return Ok(());
        }
        let elapsed = start.elapsed();
        if elapsed >= EXIT_GRACE {
            for slot in &held {
                slot.interrupt.interrupt();
            }
        }
        if elapsed >= EXIT_LIMIT {
            return Err(PoolsError::ConnectionsStillHeld {
                count: held.len() + opening,
            });
        }
        std::thread::sleep(FENCE_POLL);
    }
}

/// The tracked connections whose lock a thread other than `me` holds. A slot
/// whose lock is free, or poisoned and free, runs no `SQLCipher` code once
/// `exiting` is set: a later `lock` refuses, and a later close or drop leaks.
fn held_slots(shared: &PoolShared, me: ThreadToken) -> Vec<Arc<Slot>> {
    lock_recovering(&shared.slots)
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|slot| match slot.conn.try_lock() {
            Ok(_) | Err(TryLockError::Poisoned(_)) => false,
            Err(TryLockError::WouldBlock) => *lock_recovering(&slot.holder) != Some(me),
        })
        .collect()
}

/// Runs the fence and ends the process when it does not return `Ok`. A panic
/// inside the fence also ends the process, so no panic unwinds out of the
/// exit handler.
fn fence_or_terminate(shared: &PoolShared) {
    let fenced = catch_unwind(AssertUnwindSafe(|| fence_shared(shared)));
    if !matches!(fenced, Ok(Ok(()))) {
        terminate_still_held();
    }
}

/// Writes one line to standard error and ends the process with
/// [`EXIT_STATUS_STILL_HELD`] without running later exit handlers.
#[allow(unsafe_code)]
fn terminate_still_held() -> ! {
    const LINE: &[u8] = b"scp-sqlite-pools: a SQLCipher connection was still in use when the \
        exit fence reached its limit; ending the process with status 70 (spec 17.6, \
        Connections at Process Exit)\n";
    #[cfg(unix)]
    {
        // SAFETY: `LINE` is a live static buffer of `LINE.len()` bytes, and fd 2
        // is standard error; a failed write changes nothing. `_exit` takes a
        // status, runs no exit handler, and does not return.
        unsafe {
            libc::write(2, LINE.as_ptr().cast(), LINE.len());
            libc::_exit(EXIT_STATUS_STILL_HELD)
        }
    }
    #[cfg(windows)]
    {
        use std::io::Write as _;
        let _ = std::io::stderr().write_all(LINE);
        // SAFETY: `_exit` takes a status, runs no exit handler, and does not
        // return.
        unsafe { libc::_exit(EXIT_STATUS_STILL_HELD) }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = LINE;
        std::process::abort()
    }
}

mod exit_flag;

/// libcrypto's initialization, on the targets whose `SQLCipher` links
/// libcrypto: libsqlite3-sys links `CommonCrypto` only when both the build
/// host and the target are Apple, and libcrypto everywhere else.
#[cfg(not(target_vendor = "apple"))]
mod libcrypto {
    use std::ffi::{c_int, c_void};

    use super::PoolsError;

    /// `OPENSSL_INIT_NO_ATEXIT` from `openssl/crypto.h`, `OpenSSL` 1.1.1b and
    /// later: the initialization registers no `OPENSSL_cleanup` exit handler.
    const OPENSSL_INIT_NO_ATEXIT: u64 = 0x0008_0000;

    #[allow(unsafe_code)]
    unsafe extern "C" {
        /// libcrypto's initialization, from the libcrypto libsqlite3-sys
        /// links. Returns 1 on success and 0 on failure, including after
        /// `OPENSSL_cleanup` ran.
        fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
    }

    /// Initializes libcrypto so that it registers no exit handler. libcrypto
    /// honors the option on its first initialization only; a later call
    /// returns 1 and changes nothing (spec §17.6 states that limit).
    #[allow(unsafe_code)]
    pub fn init_without_exit_handler() -> Result<(), PoolsError> {
        // SAFETY: `OPENSSL_init_crypto` takes an option bit set and an
        // optional settings pointer, which may be null; it is thread-safe and
        // may be called any number of times.
        let ok = unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, std::ptr::null()) };
        if ok == 1 {
            Ok(())
        } else {
            Err(PoolsError::CryptoInit)
        }
    }
}

/// The exit handler on Linux, Android and Apple (the Unix targets the crate
/// builds for): its registration, the image pin, and the main-executable
/// check.
#[cfg(unix)]
mod exit {
    use std::ffi::{c_int, c_void};
    use std::mem::ManuallyDrop;
    use std::sync::{Arc, Weak};

    use super::{PoolShared, PoolsError, fence_or_terminate};

    #[allow(unsafe_code)]
    unsafe extern "C" {
        /// The C++ ABI's exit registration, which every Unix C library this
        /// crate targets provides; `libc` declares it only for QNX. It
        /// registers `func` to run with `arg` at `exit`, newest first; a null
        /// `dso_handle` keeps `__cxa_finalize` at `dlclose` from running it.
        fn __cxa_atexit(
            func: unsafe extern "C" fn(*mut c_void),
            arg: *mut c_void,
            dso_handle: *mut c_void,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub fn current_pid() -> libc::pid_t {
        // SAFETY: `getpid` takes no argument and cannot fail.
        unsafe { libc::getpid() }
    }

    /// What [`register`] did to keep the exit handler's code mapped until
    /// the process exits.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HandlerImage {
        /// The handler is in the main executable, which is never unloaded,
        /// so nothing was pinned.
        MainExecutable,
        /// The handler is in a shared library, which is now pinned with
        /// `RTLD_NODELETE`.
        PinnedLibrary,
    }

    /// Pins the handler's image, then registers the handler with a weak
    /// reference to `shared` as its argument, so the state is freed when the
    /// last clone and connection drop and the handler then finds nothing.
    /// Returns what the pin did.
    #[allow(unsafe_code)]
    pub fn register(shared: &Arc<PoolShared>) -> Result<HandlerImage, PoolsError> {
        let image = pin_handler_image()?;
        let arg = Weak::into_raw(Arc::downgrade(shared));
        // SAFETY: `pool_exit_handler` has the signature `__cxa_atexit` takes,
        // and `arg` is a pointer `Weak::into_raw` produced, which stays valid
        // until a matching `Weak::from_raw` drops it; only the refusal below
        // drops one, and the handler never does.
        let code = unsafe {
            __cxa_atexit(
                pool_exit_handler,
                arg.cast_mut().cast(),
                std::ptr::null_mut(),
            )
        };
        if code != 0 {
            // SAFETY: `__cxa_atexit` refused, so nothing else holds `arg`;
            // this reclaims the weak reference `into_raw` leaked, once.
            drop(unsafe { Weak::from_raw(arg) });
            return Err(PoolsError::ExitRegistration { code });
        }
        Ok(image)
    }

    /// Runs at `exit` with the weak reference [`register`] leaked, and
    /// returns at once when the fence's state was freed.
    #[allow(unsafe_code)]
    unsafe extern "C" fn pool_exit_handler(arg: *mut c_void) {
        // SAFETY: `arg` is the pointer `Weak::into_raw` produced in
        // `register`, and nothing drops that weak reference, so its
        // allocation stays live. `ManuallyDrop` keeps this borrow from
        // dropping it.
        let weak =
            ManuallyDrop::new(unsafe { Weak::from_raw(arg.cast::<PoolShared>().cast_const()) });
        let Some(shared) = weak.upgrade() else {
            return;
        };
        if current_pid() != shared.creator_pid {
            return;
        }
        fence_or_terminate(&shared);
    }

    fn handler_address() -> *const c_void {
        let handler: unsafe extern "C" fn(*mut c_void) = pool_exit_handler;
        handler as *const c_void
    }

    /// Keeps the library image that holds [`pool_exit_handler`] loaded until
    /// the process exits, so the registered function pointer stays mapped
    /// after a host `dlclose`.
    fn pin_handler_image() -> Result<HandlerImage, PoolsError> {
        pin_image_containing(handler_address())
    }

    /// Keeps the image that holds `address` loaded until the process exits.
    /// The main executable is never unloaded, so it needs no pin.
    #[allow(unsafe_code)]
    fn pin_image_containing(address: *const c_void) -> Result<HandlerImage, PoolsError> {
        if is_main_executable(address) {
            return Ok(HandlerImage::MainExecutable);
        }
        // SAFETY: `Dl_info` holds only raw pointers, for which all-zero bytes
        // are a valid value, and `dladdr` overwrites it on success.
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // SAFETY: `address` is a code address in this image and `info` is a
        // live `Dl_info` the call writes.
        if unsafe { libc::dladdr(address, &raw mut info) } == 0 || info.dli_fname.is_null() {
            return Err(PoolsError::PinFailed {
                reason: "dladdr found no image for the exit handler",
            });
        }
        // SAFETY: `dli_fname` is the NUL-terminated path the loader recorded
        // for the loaded image. `RTLD_NOLOAD` only takes a reference to that
        // already-loaded image, and `RTLD_NODELETE` keeps it mapped until the
        // process exits. The handle is kept, never closed.
        let handle = unsafe {
            libc::dlopen(
                info.dli_fname,
                libc::RTLD_NOW | libc::RTLD_NOLOAD | libc::RTLD_NODELETE,
            )
        };
        if handle.is_null() {
            return Err(PoolsError::PinFailed {
                reason: "dlopen with RTLD_NOLOAD | RTLD_NODELETE returned null",
            });
        }
        Ok(HandlerImage::PinnedLibrary)
    }

    /// The image holding `address` is the main executable when it is the
    /// first object `dl_iterate_phdr` reports.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[allow(unsafe_code)]
    fn is_main_executable(address: *const c_void) -> bool {
        struct Search {
            address: usize,
            index: usize,
            found: Option<usize>,
        }
        unsafe extern "C" fn visit(
            info: *mut libc::dl_phdr_info,
            _size: libc::size_t,
            data: *mut c_void,
        ) -> c_int {
            // SAFETY: `data` is the `Search` `is_main_executable` passed, live
            // for the whole iteration, and `info` is the loader's record for
            // one object, valid during this call.
            let (search, info) = unsafe { (&mut *data.cast::<Search>(), &*info) };
            for i in 0..usize::from(info.dlpi_phnum) {
                // SAFETY: `dlpi_phdr` points at `dlpi_phnum` program headers.
                let header = unsafe { &*info.dlpi_phdr.add(i) };
                if header.p_type != libc::PT_LOAD {
                    continue;
                }
                let (Ok(base), Ok(offset), Ok(size)) = (
                    usize::try_from(info.dlpi_addr),
                    usize::try_from(header.p_vaddr),
                    usize::try_from(header.p_memsz),
                ) else {
                    continue;
                };
                let start = base.wrapping_add(offset);
                if search.address >= start && search.address - start < size {
                    search.found = Some(search.index);
                    return 1;
                }
            }
            search.index += 1;
            0
        }
        let mut search = Search {
            address: address as usize,
            index: 0,
            found: None,
        };
        // SAFETY: `visit` matches the callback type, and `search` outlives the
        // call, which invokes `visit` only before it returns.
        unsafe { libc::dl_iterate_phdr(Some(visit), (&raw mut search).cast()) };
        search.found == Some(0)
    }

    #[cfg(target_vendor = "apple")]
    #[allow(unsafe_code)]
    unsafe extern "C" {
        /// dyld's header of loaded image `image_index`; index 0 is the main
        /// executable. Declared here because `libc` deprecates its own
        /// declaration in favour of another crate.
        fn _dyld_get_image_header(image_index: u32) -> *const c_void;
    }

    /// The image holding `address` is the main executable when its base is
    /// image 0's Mach-O header.
    #[cfg(target_vendor = "apple")]
    #[allow(unsafe_code)]
    fn is_main_executable(address: *const c_void) -> bool {
        // SAFETY: as in `pin_handler_image`.
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // SAFETY: as in `pin_handler_image`.
        if unsafe { libc::dladdr(address, &raw mut info) } == 0 {
            return false;
        }
        // SAFETY: image index 0 is the main executable, which is always loaded.
        let main = unsafe { _dyld_get_image_header(0) };
        info.dli_fbase.cast_const() == main
    }

    #[cfg(test)]
    mod tests {
        /// The main-executable check reads `true` for code linked into the
        /// test executable.
        #[test]
        fn handler_in_a_test_executable_is_in_the_main_executable() {
            assert!(super::is_main_executable(super::handler_address()));
        }

        /// `register` reports how it kept the handler's image mapped: the
        /// handler is linked into this test executable, so the report is
        /// the main executable. A `register` that skips the pin cannot
        /// produce that report without running the image check.
        #[test]
        fn register_reports_that_the_handler_is_in_the_main_executable()
        -> Result<(), super::PoolsError> {
            let fence = super::super::ConnectionFence::new()?;
            assert_eq!(
                super::register(&fence.shared)?,
                super::HandlerImage::MainExecutable
            );
            Ok(())
        }

        /// A shared library this crate does not link, so only the test's own
        /// `dlopen` keeps it loaded.
        #[cfg(target_os = "linux")]
        const UNLINKED_LIBRARY: &std::ffi::CStr = c"libbz2.so.1.0";

        /// A function `UNLINKED_LIBRARY` exports.
        #[cfg(target_os = "linux")]
        const UNLINKED_SYMBOL: &std::ffi::CStr = c"BZ2_bzlibVersion";

        /// Whether `UNLINKED_LIBRARY` is loaded, without loading it.
        #[cfg(target_os = "linux")]
        #[allow(unsafe_code)]
        fn unlinked_library_is_loaded() -> bool {
            // SAFETY: the name is a NUL-terminated string, and `RTLD_NOLOAD`
            // loads nothing: it returns a new reference to the image when it
            // is loaded, which the `dlclose` below drops again.
            let handle = unsafe {
                libc::dlopen(
                    UNLINKED_LIBRARY.as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_NOLOAD,
                )
            };
            if handle.is_null() {
                return false;
            }
            // SAFETY: `handle` is the reference `dlopen` just returned.
            unsafe { libc::dlclose(handle) };
            true
        }

        /// Loads `UNLINKED_LIBRARY`, optionally pins the image that holds
        /// `UNLINKED_SYMBOL` the way the exit handler's image is pinned,
        /// closes the test's handle, and reports whether the image is still
        /// loaded.
        #[cfg(target_os = "linux")]
        #[allow(unsafe_code)]
        fn loaded_after_dlclose(pin: bool) -> Result<bool, super::PoolsError> {
            // SAFETY: the name is a NUL-terminated string naming a shared
            // library with no constructor that touches this process's state.
            let handle = unsafe { libc::dlopen(UNLINKED_LIBRARY.as_ptr(), libc::RTLD_NOW) };
            assert!(!handle.is_null(), "{UNLINKED_LIBRARY:?} must be installed");
            // SAFETY: `handle` is live and the symbol name is NUL-terminated.
            let symbol = unsafe { libc::dlsym(handle, UNLINKED_SYMBOL.as_ptr()) };
            assert!(!symbol.is_null(), "{UNLINKED_SYMBOL:?} must resolve");
            if pin {
                assert_eq!(
                    super::pin_image_containing(symbol.cast_const())?,
                    super::HandlerImage::PinnedLibrary,
                    "a symbol in {UNLINKED_LIBRARY:?} is in a shared library"
                );
            }
            // SAFETY: `handle` is the reference this function's `dlopen` took,
            // and nothing reads `symbol` after this call.
            unsafe { libc::dlclose(handle) };
            Ok(unlinked_library_is_loaded())
        }

        /// The pin keeps a library image loaded after its loader closes it.
        /// The control runs first: without the pin, closing the only handle
        /// unloads the library, so the pinned run's result comes from the
        /// pin and not from some other reference to the image.
        #[cfg(target_os = "linux")]
        #[test]
        fn a_pinned_image_stays_loaded_after_dlclose() -> Result<(), super::PoolsError> {
            assert!(
                !unlinked_library_is_loaded(),
                "{UNLINKED_LIBRARY:?} must not be loaded before the test loads it"
            );
            assert!(
                !loaded_after_dlclose(false)?,
                "the control: without the pin, dlclose must unload {UNLINKED_LIBRARY:?}"
            );
            assert!(
                loaded_after_dlclose(true)?,
                "a pinned image must stay loaded after dlclose"
            );
            Ok(())
        }
    }
}

#[allow(unsafe_code)]
fn turn_lookaside_off(conn: &Connection) -> Result<(), PoolsError> {
    let no_buffer: *mut c_void = ptr::null_mut();
    let zero: c_int = 0;
    // SAFETY: `conn.handle()` is the live `sqlite3*` that `conn` owns and keeps
    // open for the whole borrow. `SQLITE_DBCONFIG_LOOKASIDE` takes three
    // variadic arguments, a `void*` buffer, an `int` slot size and an `int`
    // slot count, and these are exactly those types; a null buffer with a zero
    // size and count frees the connection's lookaside memory and leaves it
    // with no pool.
    let code = unsafe {
        ffi::sqlite3_db_config(
            conn.handle(),
            ffi::SQLITE_DBCONFIG_LOOKASIDE,
            no_buffer,
            zero,
            zero,
        )
    };
    if code == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(PoolsError::LookasideOn { code })
    }
}

#[allow(unsafe_code)]
fn page_cache_used_high_water() -> Result<i64, PoolsError> {
    let mut current: i64 = 0;
    let mut high_water: i64 = 0;
    // SAFETY: both out-pointers point at local `i64`s (`sqlite3_int64`) that
    // outlive the call, and a zero reset flag leaves the counters unchanged.
    // `sqlite3_status64` reads process-wide counters under SQLite's own mutex
    // and is thread-safe.
    let code = unsafe {
        ffi::sqlite3_status64(
            ffi::SQLITE_STATUS_PAGECACHE_USED,
            &raw mut current,
            &raw mut high_water,
            0,
        )
    };
    if code == ffi::SQLITE_OK {
        Ok(high_water)
    } else {
        Err(PoolsError::Status { code })
    }
}

#[allow(unsafe_code)]
fn status_high_water(conn: &Connection, op: c_int) -> Result<c_int, PoolsError> {
    let mut current: c_int = 0;
    let mut high_water: c_int = 0;
    // SAFETY: `conn.handle()` is the live `sqlite3*` that `conn` owns for the
    // whole borrow, and both out-pointers point at local `c_int`s that outlive
    // the call. A zero reset flag leaves the counters unchanged.
    let code = unsafe {
        ffi::sqlite3_db_status(conn.handle(), op, &raw mut current, &raw mut high_water, 0)
    };
    if code == ffi::SQLITE_OK {
        Ok(high_water)
    } else {
        Err(PoolsError::Status { code })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::AtomicBool;

    use super::*;

    fn open_in_memory(fence: &ConnectionFence) -> Result<GuardedConnection, PoolsError> {
        open(OpenConfig {
            fence,
            location: Location::Memory,
            at_rest: AtRest::Unkeyed,
        })
    }

    fn open_file(fence: &ConnectionFence, path: &Path) -> Result<GuardedConnection, PoolsError> {
        open(OpenConfig {
            fence,
            location: Location::File(path),
            at_rest: AtRest::Unkeyed,
        })
    }

    /// A call from inside a runtime would block a worker thread on `body`, so
    /// `run_executable` refuses it before it builds a runtime or a fence.
    #[tokio::test]
    async fn run_executable_refuses_to_run_inside_a_runtime() {
        let ran = Cell::new(false);
        let code = run_executable(|_fence| {
            ran.set(true);
            async { ExitCode::SUCCESS }
        });
        assert_eq!(code, ExitCode::FAILURE);
        assert!(!ran.get(), "run_executable ran its body inside a runtime");
    }

    /// Every test in this binary opens through the crate, or configures the
    /// page cache, before any raw open, so the one configuration call ran
    /// before `SQLite` started and recorded `SQLITE_OK`.
    #[test]
    fn configuration_call_records_ok_in_this_binary() {
        assert!(configure_page_cache().is_ok());
        assert_eq!(page_cache_configuration(), ffi::SQLITE_OK);
    }

    #[test]
    fn configuration_check_accepts_only_sqlite_ok() {
        assert!(require_configured(ffi::SQLITE_OK).is_ok());
        for code in [ffi::SQLITE_MISUSE, ffi::SQLITE_ERROR, -1] {
            assert!(
                matches!(
                    require_configured(code),
                    Err(PoolsError::SqliteStartedFirst { code: c }) if c == code
                ),
                "code {code} must be refused"
            );
        }
    }

    /// The refusal names the returned code and what the caller must change.
    #[test]
    fn started_first_refusal_names_the_code_and_the_remedy() {
        let message = PoolsError::SqliteStartedFirst {
            code: ffi::SQLITE_MISUSE,
        }
        .to_string();
        assert!(message.contains("returned code 21"), "{message}");
        assert!(
            message.contains("open an SCP store before any other code in this process uses SQLite"),
            "{message}"
        );
    }

    /// A failed configuration call is refused before the caller's connection
    /// opens. `checked_connection` checks the record before the buffer probe,
    /// so the probe's connection does not open either.
    #[test]
    fn open_refuses_when_configuration_failed_and_opens_nothing() -> Result<(), PoolsError> {
        let fence = ConnectionFence::new()?;
        let connected = Cell::new(false);
        let result = open_checked(&fence, ffi::SQLITE_MISUSE, AtRest::Unkeyed, || {
            connected.set(true);
            Connection::open_in_memory()
        });
        assert!(
            matches!(
                result,
                Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE
            ),
            "open must refuse when the configuration call returned SQLITE_MISUSE, got {result:?}"
        );
        assert!(
            !connected.get(),
            "the refusal must come before the connection opens"
        );
        Ok(())
    }

    /// A keyed open reads a page under the key, so a database written under
    /// one key refuses an open under another with `Key`, and reopens under
    /// its own key.
    #[test]
    fn a_keyed_open_refuses_a_wrong_key() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("keyed.db");
        let fence = ConnectionFence::new()?;
        let right = [0x11_u8; 32];
        let wrong = [0x22_u8; 32];
        let keyed = |key| {
            open(OpenConfig {
                fence: &fence,
                location: Location::File(&path),
                at_rest: AtRest::Keyed(key),
            })
        };
        let conn = keyed(&right)?;
        conn.lock()?
            .execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")?;
        drop(conn);
        let refused = keyed(&wrong);
        assert!(
            matches!(refused, Err(PoolsError::Key(_))),
            "an open under the wrong key must fail with Key, got {refused:?}"
        );
        let reopened = keyed(&right)?;
        let count: i64 = reopened
            .lock()?
            .query_row("SELECT count(*) FROM t", [], |row| row.get(0))?;
        assert_eq!(count, 1);
        Ok(())
    }

    #[test]
    fn memory_security_readback_accepts_only_one() {
        assert!(require_reported_one(Some("1".to_owned())).is_ok());
        for reported in [None, Some("0".to_owned()), Some("ON".to_owned())] {
            let result = require_reported_one(reported.clone());
            assert!(
                matches!(&result, Err(PoolsError::MemorySecurityOff { reported: r }) if *r == reported),
                "{reported:?} must be refused, got {result:?}"
            );
        }
    }

    #[test]
    fn page_cache_buffer_check_accepts_only_zero() {
        assert!(require_no_buffer_slot_used(0).is_ok());
        for high_water in [1, 64, -1] {
            assert!(
                matches!(
                    require_no_buffer_slot_used(high_water),
                    Err(PoolsError::PageCacheBufferUsed { high_water: h }) if h == high_water
                ),
                "high-water mark {high_water} must be refused"
            );
        }
    }

    /// No page-cache buffer is configured in this test binary, so the real
    /// counter reads 0 after the probe and a connection have read pages.
    #[test]
    fn page_cache_buffer_check_passes_without_a_buffer() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        conn.lock()?
            .execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")?;
        require_no_page_cache_buffer()?;
        Ok(())
    }

    /// The probe error names the probe and keeps the `SQLite` error as its
    /// source.
    #[test]
    fn probe_error_keeps_its_source() {
        let e = PoolsError::Probe(rusqlite::Error::InvalidQuery);
        assert!(
            e.to_string()
                .starts_with("the page-cache buffer probe failed: ")
        );
        assert!(std::error::Error::source(&e).is_some());
    }

    /// A live prepared statement holds lookaside slots, so `SQLite` refuses
    /// to free the pool with `SQLITE_BUSY` and the call reports it; once the
    /// statement is finalized the same call succeeds.
    #[test]
    fn lookaside_in_use_is_refused_with_busy() -> Result<(), Box<dyn std::error::Error>> {
        // The raw open below would start `SQLite`; configuring first keeps
        // every crate open in this binary from refusing.
        configure_page_cache()?;
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("CREATE TABLE t (x)")?;
        let statement = conn.prepare("SELECT x FROM t WHERE x = ?1")?;
        assert!(
            status_high_water(&conn, ffi::SQLITE_DBSTATUS_LOOKASIDE_USED)? > 0,
            "the plain connection must have used lookaside for this test to reach the busy path"
        );
        let refused = turn_lookaside_off(&conn);
        assert!(
            matches!(refused, Err(PoolsError::LookasideOn { code }) if code == ffi::SQLITE_BUSY),
            "turning lookaside off under a live statement must fail with SQLITE_BUSY, got {refused:?}"
        );
        drop(statement);
        conn.flush_prepared_statement_cache();
        turn_lookaside_off(&conn)?;
        Ok(())
    }

    /// `SQLite` refuses to close a connection that an unfinalized statement
    /// still uses. `close` then reports [`PoolsError::Close`] and keeps the
    /// connection open and lockable, and once the statement is finalized the
    /// same `close` succeeds (spec §17.6, "A refused close keeps the lock").
    #[test]
    #[allow(unsafe_code)]
    fn a_refused_close_reports_close_and_keeps_the_connection()
    -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        let sql = c"SELECT 1";
        let mut statement: *mut ffi::sqlite3_stmt = std::ptr::null_mut();
        let prepared = {
            let guard = conn.lock()?;
            // SAFETY: `handle` is the open connection the guard holds; `sql`
            // is NUL-terminated, a length of -1 tells SQLite to read to the
            // NUL, `statement` is a valid out-pointer, and the tail pointer
            // may be null.
            unsafe {
                ffi::sqlite3_prepare_v2(
                    guard.handle(),
                    sql.as_ptr(),
                    -1,
                    &raw mut statement,
                    std::ptr::null_mut(),
                )
            }
        };
        assert_eq!(prepared, ffi::SQLITE_OK, "the raw statement must prepare");
        let refused = conn.close();
        assert!(
            matches!(refused, Err(PoolsError::Close(_))),
            "a close SQLite refuses must report PoolsError::Close, got {refused:?}"
        );
        conn.lock()?.execute_batch("SELECT 1")?;
        // SAFETY: `statement` came from the successful prepare above on this
        // connection, which is still open, and is finalized exactly once.
        let finalized = unsafe { ffi::sqlite3_finalize(statement) };
        assert_eq!(finalized, ffi::SQLITE_OK, "the raw statement must finalize");
        conn.close()?;
        assert!(
            matches!(conn.lock(), Err(PoolsError::Closed)),
            "a closed connection must refuse its lock"
        );
        Ok(())
    }

    /// After the fence, an open through the fence and a lock on one of its
    /// connections both refuse with `ProcessExiting`, while a second fence in
    /// the same process keeps working (spec §17.6, Connections at Process
    /// Exit).
    #[test]
    fn the_fence_refuses_later_opens_and_locks_on_its_own_connections_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let fenced = ConnectionFence::new()?;
        let other = ConnectionFence::new()?;
        let conn = open_in_memory(&fenced)?;
        conn.lock()?.execute_batch("CREATE TABLE t (x)")?;
        fence_for_testing(&fenced)?;
        assert!(matches!(conn.lock(), Err(PoolsError::ProcessExiting)));
        assert!(matches!(
            open_in_memory(&fenced),
            Err(PoolsError::ProcessExiting)
        ));
        let unaffected = open_in_memory(&other)?;
        unaffected.lock()?.execute_batch("CREATE TABLE t (x)")?;
        Ok(())
    }

    /// The fence closes nothing, and a connection dropped after it is leaked,
    /// not closed. `SQLite` checkpoints a WAL database and deletes its `-wal`
    /// file when the last connection closes, so the file surviving the drop
    /// shows the drop ran no close.
    #[test]
    fn drop_after_the_fence_does_not_close() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("scp.db");
        let wal = dir.path().join("scp.db-wal");

        let control_fence = ConnectionFence::new()?;
        let control = open_file(&control_fence, &path)?;
        wal_write(&control)?;
        assert!(wal.exists(), "a WAL write must create the -wal file");
        drop(control);
        assert!(
            !wal.exists(),
            "control: closing the last connection must delete the -wal file"
        );

        let target_fence = ConnectionFence::new()?;
        let conn = open_file(&target_fence, &path)?;
        wal_write(&conn)?;
        fence_for_testing(&target_fence)?;
        drop(conn);
        assert!(
            wal.exists(),
            "a connection dropped after the fence must not be closed"
        );
        Ok(())
    }

    fn wal_write(conn: &GuardedConnection) -> Result<(), Box<dyn std::error::Error>> {
        let guard = conn.lock()?;
        guard.pragma_update(None, "journal_mode", "WAL")?;
        guard.execute_batch("CREATE TABLE IF NOT EXISTS t (x); INSERT INTO t VALUES (1);")?;
        drop(guard);
        Ok(())
    }

    /// `close` after the fence leaks the connection and reports `Ok`, and a
    /// lock afterwards reports the fence, not a closed connection.
    #[test]
    fn close_after_the_fence_does_not_close() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let fence = ConnectionFence::new()?;
        let conn = open_file(&fence, &dir.path().join("scp.db"))?;
        wal_write(&conn)?;
        fence_for_testing(&fence)?;
        conn.close()?;
        assert!(dir.path().join("scp.db-wal").exists());
        assert!(matches!(conn.lock(), Err(PoolsError::ProcessExiting)));
        Ok(())
    }

    /// A closed connection refuses a lock with `Closed`, and a second close
    /// changes nothing.
    #[test]
    fn lock_after_close_reports_closed() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        conn.close()?;
        assert!(matches!(conn.lock(), Err(PoolsError::Closed)));
        conn.close()?;
        Ok(())
    }

    /// A thread that panics while it holds the lock leaves the connection
    /// refusing with `Poisoned`, and `close` still closes it.
    #[test]
    fn a_poisoned_lock_refuses_until_closed() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        let poisoner = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = conn.lock();
                std::panic::resume_unwind(Box::new("poison the connection lock"));
            })
            .join()
        });
        assert!(poisoner.is_err());
        assert!(matches!(conn.lock(), Err(PoolsError::Poisoned)));
        conn.close()?;
        assert!(matches!(conn.lock(), Err(PoolsError::Closed)));
        Ok(())
    }

    /// The fence skips a lock the calling thread holds, because `exit` never
    /// returns to that holder; it returns at once instead of waiting until
    /// `EXIT_LIMIT`.
    #[test]
    fn the_fence_skips_a_lock_the_calling_thread_holds() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        let guard = conn.lock()?;
        let start = Instant::now();
        fence_for_testing(&fence)?;
        assert!(
            start.elapsed() < EXIT_GRACE,
            "the fence must not wait on its own thread"
        );
        drop(guard);
        Ok(())
    }

    /// Whether the fence has polled at least twice, so it is waiting, or has
    /// returned.
    fn fence_waiting_or_done(fence: &ConnectionFence, done: &AtomicBool) -> bool {
        fence.shared.polls.load(Ordering::SeqCst) >= 2 || done.load(Ordering::SeqCst)
    }

    /// The fence waits for a lock another thread holds and returns only after
    /// the holder released it. The holder releases once the fence has polled
    /// twice, and sets `released` just before it does; the fencing thread
    /// reads `released` as soon as the fence returns, so a fence that returned
    /// without waiting reads it false. The order is forced, not timed (spec
    /// §17.6, Connections at Process Exit).
    #[test]
    fn the_fence_waits_for_a_lock_another_thread_holds() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let held = open_in_memory(&fence)?;
        let released = AtomicBool::new(false);
        let done = AtomicBool::new(false);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
            let holder = s.spawn(|| -> Result<(), PoolsError> {
                let guard = held.lock()?;
                locked_tx.send(()).ok();
                while !fence_waiting_or_done(&fence, &done) {
                    std::thread::yield_now();
                }
                released.store(true, Ordering::SeqCst);
                drop(guard);
                Ok(())
            });
            locked_rx.recv()?;
            let fenced = fence_for_testing(&fence);
            let released_first = released.load(Ordering::SeqCst);
            done.store(true, Ordering::SeqCst);
            holder.join().map_err(|_| "the holder panicked")??;
            fenced?;
            assert!(
                released_first,
                "the fence returned while another thread still held a connection lock"
            );
            Ok(())
        })
    }

    /// The fence waits for an open that passed its `exiting` check and has
    /// not yet tracked its connection. The open's connect step blocks until
    /// the fence has polled twice and sets `finished` before it returns; the
    /// fencing thread reads `finished` as soon as the fence returns, so a
    /// fence that ignored opens in flight reads it false.
    #[test]
    fn the_fence_waits_for_an_open_in_flight() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let finished = AtomicBool::new(false);
        let done = AtomicBool::new(false);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
            let (opener_fence, opener_finished) = (&fence, &finished);
            // The receiver moves in, so the closure needs no shared reference
            // to it.
            let opener = s.spawn(move || {
                open_checked(opener_fence, ffi::SQLITE_OK, AtRest::Unkeyed, || {
                    entered_tx.send(()).ok();
                    go_rx.recv().ok();
                    opener_finished.store(true, Ordering::SeqCst);
                    Connection::open_in_memory()
                })
                .map(drop)
            });
            entered_rx.recv()?;
            let fencer = s.spawn(|| {
                let fenced = fence_for_testing(&fence);
                let finished_first = finished.load(Ordering::SeqCst);
                done.store(true, Ordering::SeqCst);
                (fenced, finished_first)
            });
            while !fence_waiting_or_done(&fence, &done) {
                std::thread::yield_now();
            }
            go_tx.send(())?;
            let (fence_result, finished_first) = fencer.join().map_err(|_| "the fence panicked")?;
            opener.join().map_err(|_| "the opener panicked")??;
            fence_result?;
            assert!(
                finished_first,
                "the fence returned while an open was still in flight"
            );
            Ok(())
        })
    }

    /// The control for this crate's `std::process::exit` entry (persistence
    /// spec §17.6): clippy reports the reference, so the expectation is met,
    /// and losing the entry fails the lint run with
    /// `unfulfilled_lint_expectations`.
    #[test]
    fn the_exit_ban_reports_process_exit() {
        // Taken as a value, never called.
        #[expect(clippy::disallowed_methods)]
        let exit: fn(i32) -> ! = std::process::exit;
        std::hint::black_box(exit);
    }

    /// Holds a guard across an await, which the `await-holding-invalid-types`
    /// entry for [`ConnectionGuard`] reports.
    #[expect(clippy::await_holding_invalid_type)]
    fn read_across_an_await(
        runtime: &tokio::runtime::Runtime,
        conn: &GuardedConnection,
    ) -> Result<i64, Box<dyn std::error::Error>> {
        runtime.block_on(async {
            let guard = conn.lock()?;
            tokio::task::yield_now().await;
            Ok(guard.query_row("SELECT 1", [], |row| row.get(0))?)
        })
    }

    /// The control for the `await-holding-invalid-types` entry: the function
    /// above meets its expectation only while the entry names
    /// [`ConnectionGuard`], and here it runs.
    #[test]
    fn the_await_ban_reports_a_guard_held_across_an_await() -> Result<(), Box<dyn std::error::Error>>
    {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        assert_eq!(read_across_an_await(&runtime, &conn)?, 1);
        Ok(())
    }

    /// The exit handler holds only a weak reference, so dropping the last
    /// clone of a fence with no connection frees its state.
    #[test]
    fn a_dropped_fence_frees_its_state() -> Result<(), PoolsError> {
        let fence = ConnectionFence::new()?;
        let state = Arc::downgrade(&fence.shared);
        drop(fence);
        assert!(
            state.upgrade().is_none(),
            "a dropped fence's state must be freed, but a strong reference survived"
        );
        Ok(())
    }

    /// A statement still running at `EXIT_GRACE` is interrupted, its holder
    /// releases the lock, and the fence returns before `EXIT_LIMIT`.
    #[test]
    fn the_fence_interrupts_a_statement_past_the_grace() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let conn = open_in_memory(&fence)?;
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
            let reader = s.spawn(|| -> Result<rusqlite::Error, PoolsError> {
                let guard = conn.lock()?;
                locked_tx.send(()).ok();
                // An unbounded recursive count runs until interrupted.
                let outcome = guard.query_row(
                    "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) \
                     SELECT count(*) FROM c",
                    [],
                    |row| row.get::<_, i64>(0),
                );
                drop(guard);
                outcome.err().ok_or(PoolsError::Closed)
            });
            locked_rx.recv()?;
            let start = Instant::now();
            fence_for_testing(&fence)?;
            let elapsed = start.elapsed();
            let error = reader.join().map_err(|_| "the reader panicked")??;
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::OperationInterrupted)
            );
            assert!(elapsed >= EXIT_GRACE && elapsed < EXIT_LIMIT, "{elapsed:?}");
            Ok(())
        })
    }

    /// The consuming close reports `Closed` for a plain connection, whose
    /// file then opens again.
    #[test]
    fn close_or_leak_reports_a_closed_connection() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("plain.db");
        let fence = ConnectionFence::new()?;
        let conn = open_file(&fence, &path)?;
        conn.lock()?
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; CREATE TABLE t (x);")?;
        assert!(matches!(conn.close_or_leak(), ConnectionEnd::Closed));
        let again = open_file(&fence, &path)?;
        again
            .lock()?
            .query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))?;
        Ok(())
    }

    /// A connection that holds a statement left unfinalized refuses
    /// `sqlite3_close`, so the consuming close reports it `Leaked` with
    /// `SQLite`'s refusal, and its exclusive lock stays held: a second
    /// connection to the file gets `SQLITE_BUSY`.
    #[test]
    #[allow(unsafe_code)]
    fn close_or_leak_reports_a_leaked_connection() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("held.db");
        let fence = ConnectionFence::new()?;
        let conn = open_file(&fence, &path)?;
        {
            let guard = conn.lock()?;
            guard.execute_batch("PRAGMA locking_mode = EXCLUSIVE; CREATE TABLE t (x);")?;
            let mut stmt: *mut ffi::sqlite3_stmt = ptr::null_mut();
            let sql = c"SELECT x FROM t";
            // SAFETY: `handle` is the guard's open connection, which the
            // guard keeps alive and locked for this call; `sql` is a
            // NUL-terminated string and `stmt` a live out-pointer. The
            // statement is left unfinalized on purpose, so `sqlite3_close`
            // refuses; it leaks with the connection.
            let rc = unsafe {
                ffi::sqlite3_prepare_v2(
                    guard.handle(),
                    sql.as_ptr(),
                    -1,
                    &raw mut stmt,
                    ptr::null_mut(),
                )
            };
            assert_eq!(rc, ffi::SQLITE_OK);
            assert!(!stmt.is_null());
        }
        let end = conn.close_or_leak();
        assert!(
            matches!(end, ConnectionEnd::Leaked(PoolsError::Close(_))),
            "{end:?}"
        );
        // A zero busy timeout: the lock is never released, so waiting out
        // `rusqlite`'s five-second default would only delay the refusal.
        let second = Connection::open(&path)?;
        second.busy_timeout(Duration::ZERO)?;
        let read = second.query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0));
        assert_eq!(
            read.as_ref()
                .err()
                .and_then(rusqlite::Error::sqlite_error_code),
            Some(rusqlite::ErrorCode::DatabaseBusy),
            "the leaked connection keeps the lock: {read:?}"
        );
        Ok(())
    }
}
