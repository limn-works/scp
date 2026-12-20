//! Code that starts `SQLite` before the first `scp_sqlite_pools::ConnectionFence`
//! makes the crate's configuration call return `SQLITE_MISUSE`, and every fence
//! constructor in the process then refuses before its probe opens a
//! connection, so no open can run (spec §17.6, `SQLCipher` configuration).
//! The crate's unit test `open_refuses_when_configuration_failed_and_opens_nothing`
//! checks that `open` itself refuses the same record before it connects. `SQLite` starts once per process, so this file
//! holds one test and runs in a process of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use rusqlite::ffi;
use scp_sqlite_pools::PoolsError;

#[test]
fn every_pool_refuses_after_sqlite_started_first() {
    // SAFETY: `sqlite3_initialize` takes no arguments and starts SQLite.
    let code = unsafe { ffi::sqlite3_initialize() };
    assert_eq!(code, ffi::SQLITE_OK, "SQLite should start");

    // The fence's own probe refuses first, before it registers anything.
    let fence = scp_sqlite_pools::ConnectionFence::new();
    assert!(
        matches!(fence, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "ConnectionFence::new must refuse when SQLite started before the configuration call, got \
         {fence:?}"
    );
    // The record lasts for the process: a later fence refuses with the same
    // code, and so does the explicit configuration call.
    let later = scp_sqlite_pools::ConnectionFence::new();
    assert!(
        matches!(later, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "a later ConnectionFence::new must refuse with the recorded code, got {later:?}"
    );
    let configured = scp_sqlite_pools::configure_page_cache();
    assert!(
        matches!(configured, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "configure_page_cache must report the recorded code, got {configured:?}"
    );
}
