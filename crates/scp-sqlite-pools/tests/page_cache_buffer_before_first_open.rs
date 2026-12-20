//! A page-cache buffer configured before the first [`scp_sqlite_pools::open`]
//! never holds a page: the open's configuration call,
//! `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)`, configures no buffer
//! and so discards it (spec §17.6, `SQLCipher` configuration).
//!
//! As a control, the same buffer configured after a shutdown, which the
//! configuration call cannot reach, serves the next open's probe, and the open
//! refuses. `SQLite` starts once per process before the control's shutdown, so
//! this file holds one test and runs in a process of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

#[path = "support/page_cache_buffer.rs"]
mod page_cache_buffer;

use rusqlite::ffi;

/// `SQLite`'s largest page size, so every page fits a slot.
const LARGEST_PAGE: i32 = 65_536;

fn page_cache_used_high_water() -> i64 {
    let mut current: i64 = 0;
    let mut high_water: i64 = 0;
    // SAFETY: both out-pointers point at local `i64`s that outlive the call,
    // and a zero reset flag leaves the counters unchanged.
    let code = unsafe {
        ffi::sqlite3_status64(
            ffi::SQLITE_STATUS_PAGECACHE_USED,
            &raw mut current,
            &raw mut high_water,
            0,
        )
    };
    assert_eq!(code, ffi::SQLITE_OK, "sqlite3_status64 should succeed");
    high_water
}

#[test]
fn buffer_configured_before_the_first_open_is_discarded() {
    page_cache_buffer::configure_buffer(LARGEST_PAGE);

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let first_fence = scp_sqlite_pools::ConnectionFence::new()
        .expect("the fence's probe must discard a buffer configured before it");
    let conn = scp_sqlite_pools::open(scp_sqlite_pools::OpenConfig {
        fence: &first_fence,
        location: scp_sqlite_pools::Location::File(&dir.path().join("first.db")),
        at_rest: scp_sqlite_pools::AtRest::Unkeyed,
    })
    .expect("the first open must discard a buffer configured before it and open");
    conn.lock()
        .expect("the connection should lock")
        .execute_batch("CREATE TABLE t (b BLOB); INSERT INTO t VALUES (zeroblob(8192));")
        .expect("statements should run");
    assert_eq!(
        page_cache_used_high_water(),
        0,
        "no page-cache buffer slot may hold a page after the configuration call"
    );
    drop(conn);

    // Control: the same buffer configured after a shutdown serves pages, so
    // the high-water mark above could have read above 0.
    let fence = page_cache_buffer::install(LARGEST_PAGE);
    let path = dir.path().join("second.db");
    let e = scp_sqlite_pools::open(scp_sqlite_pools::OpenConfig {
        fence: &fence,
        location: scp_sqlite_pools::Location::File(&path),
        at_rest: scp_sqlite_pools::AtRest::Unkeyed,
    })
    .expect_err("open must refuse a buffer configured after a shutdown");
    page_cache_buffer::assert_refused_before_open(
        &fence,
        "scp_sqlite_pools::open",
        &e.to_string(),
        &path,
    );
}
