//! Code that starts `SQLite` before the first [`scp_sqlite_pools::open`] makes
//! the crate's configuration call return `SQLITE_MISUSE`, and every open in
//! the process then refuses before it opens any connection (spec §17.6,
//! `SQLCipher` configuration). `SQLite` starts once per process, so this file
//! holds one test and runs in a process of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use rusqlite::ffi;
use scp_sqlite_pools::PoolsError;

#[test]
fn every_open_refuses_after_sqlite_started_first() {
    // SAFETY: `sqlite3_initialize` takes no arguments and starts SQLite.
    let code = unsafe { ffi::sqlite3_initialize() };
    assert_eq!(code, ffi::SQLITE_OK, "SQLite should start");

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let path = dir.path().join("pools.db");
    let file = scp_sqlite_pools::open(&path);
    assert!(
        matches!(file, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "open must refuse when SQLite started before the configuration call, got {file:?}"
    );
    assert!(
        !path.exists(),
        "the refusal must come before the file opens"
    );

    // The record lasts for the process: a later open refuses with the same
    // code, and so does the explicit configuration call.
    let memory = scp_sqlite_pools::open_in_memory();
    assert!(
        matches!(memory, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "open_in_memory must refuse with the recorded code, got {memory:?}"
    );
    let configured = scp_sqlite_pools::configure_page_cache();
    assert!(
        matches!(configured, Err(PoolsError::SqliteStartedFirst { code }) if code == ffi::SQLITE_MISUSE),
        "configure_page_cache must report the recorded code, got {configured:?}"
    );
}
