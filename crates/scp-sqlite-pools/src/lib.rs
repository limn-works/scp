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
//! [`open`] and [`open_in_memory`] turn both off before the connection's
//! first statement:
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
//! Each constructor runs the pragma in a statement of its own and then calls
//! [`require_memory_security`], which reads the pragma back and refuses unless
//! it returns `1`, before the connection's `PRAGMA key` statement, or, on a
//! connection that runs no key statement, before any statement that reads a
//! page. `SQLCipher` wipes only blocks freed after the pragma takes effect, so
//! a refusal after the key statement would come after `SQLite` had freed
//! blocks holding the key's hex text unwiped. A plain `SQLite` returns no row,
//! so the readback also shows `SQLCipher` is the linked engine.

#![deny(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::fmt;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

use rusqlite::{Connection, OptionalExtension, ffi};

/// Why a `SQLCipher` connection cannot be opened with every reuse path off.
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
            Self::PageCacheBufferUsed { high_water } => write!(
                f,
                "a SQLITE_CONFIG_PAGECACHE buffer has held pages in this process (high-water \
                 mark {high_water}), so freed pages could keep decrypted plaintext unwiped"
            ),
            Self::Probe(e) => write!(f, "the page-cache buffer probe failed: {e}"),
        }
    }
}

impl std::error::Error for PoolsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(e) | Self::MemorySecurityUnreadable(e) | Self::Probe(e) => Some(e),
            Self::SqliteStartedFirst { .. }
            | Self::LookasideOn { .. }
            | Self::Status { .. }
            | Self::MemorySecurityOff { .. }
            | Self::PageCacheBufferUsed { .. } => None,
        }
    }
}

/// Opens the database file at `path` with the page-cache bulk block, the
/// page-cache buffer, and the lookaside pool all checked off. The caller runs
/// its key statement next.
///
/// # Errors
///
/// [`PoolsError::SqliteStartedFirst`] when the process's one
/// `SQLITE_CONFIG_PAGECACHE` call did not return `SQLITE_OK`,
/// [`PoolsError::PageCacheBufferUsed`] when
/// a page-cache buffer has held a page, [`PoolsError::Probe`] when the probe
/// connection fails, and [`PoolsError::Status`] when `sqlite3_status64` fails,
/// none of them having opened the file; [`PoolsError::Open`] when `SQLite`
/// cannot open the file, and [`PoolsError::LookasideOn`] when lookaside cannot
/// be turned off.
pub fn open(path: &Path) -> Result<Connection, PoolsError> {
    open_checked(page_cache_configuration(), || Connection::open(path))
}

/// Opens an in-memory database with every reuse path checked off, as [`open`]
/// does.
///
/// # Errors
///
/// As [`open`].
pub fn open_in_memory() -> Result<Connection, PoolsError> {
    open_checked(page_cache_configuration(), Connection::open_in_memory)
}

/// Makes the process's one `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0,
/// 0)` call if no open has made it yet, and reports its recorded result (spec
/// §17.6).
///
/// A host that opens its own `SQLite` connections on the copy of `SQLite`
/// this crate links calls this before its first open, so that its open does
/// not start `SQLite` before the configuration call and make every
/// [`open`] and [`open_in_memory`] in the process refuse.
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

/// Reads `PRAGMA cipher_memory_security` back on `conn` and refuses unless it
/// returns `1`.
///
/// Each `SQLCipher` constructor calls this after running the
/// pragma alone and before its key statement, or, unkeyed, before any
/// statement that reads a page (spec §17.6).
///
/// # Errors
///
/// [`PoolsError::MemorySecurityOff`] when the pragma returns anything but `1`
/// or no row, and [`PoolsError::MemorySecurityUnreadable`] when the query
/// fails.
pub fn require_memory_security(conn: &Connection) -> Result<(), PoolsError> {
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
pub fn lookaside_use(conn: &Connection) -> Result<LookasideUse, PoolsError> {
    Ok(LookasideUse {
        slots_high_water: status_high_water(conn, ffi::SQLITE_DBSTATUS_LOOKASIDE_USED)?,
        hits: status_high_water(conn, ffi::SQLITE_DBSTATUS_LOOKASIDE_HIT)?,
    })
}

/// Refuses before `connect` runs unless `configured` (the recorded result of
/// the page-cache configuration call) is `SQLITE_OK` and no page-cache buffer
/// has held a page, then turns lookaside off on the new connection. The
/// configuration check comes first, so a refusal opens no connection, the
/// buffer probe's included. [`open`] and [`open_in_memory`] pass the real
/// record; only this crate's unit tests pass another.
fn open_checked(
    configured: c_int,
    connect: impl FnOnce() -> rusqlite::Result<Connection>,
) -> Result<Connection, PoolsError> {
    require_configured(configured)?;
    require_no_page_cache_buffer()?;
    let conn = connect().map_err(PoolsError::Open)?;
    turn_lookaside_off(&conn)?;
    Ok(conn)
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

    use super::*;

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
    /// opens. `open_checked` checks the record before the buffer probe, so
    /// the probe's connection does not open either.
    #[test]
    fn open_refuses_when_configuration_failed_and_opens_nothing() {
        let connected = Cell::new(false);
        let result = open_checked(ffi::SQLITE_MISUSE, || {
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
    }

    /// A connection on which no constructor ran the pragma is refused. The
    /// pragma is process-wide and can only be turned on, so nothing in this
    /// test binary turns it on.
    #[test]
    fn require_memory_security_refuses_a_connection_without_the_pragma() -> Result<(), PoolsError> {
        let conn = open_in_memory()?;
        let result = require_memory_security(&conn);
        assert!(
            matches!(
                &result,
                Err(PoolsError::MemorySecurityOff { reported: Some(value) }) if value == "0"
            ),
            "a connection without the pragma must be refused, got {result:?}"
        );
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
        let conn = open_in_memory()?;
        conn.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);")?;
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
}
