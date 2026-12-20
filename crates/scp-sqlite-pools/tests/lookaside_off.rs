//! A connection from `open`, at a file location or in memory, serves nothing
//! from `SQLite`'s lookaside pool, even after the key statement and an insert with bound
//! values, the statements whose text and values a lookaside slot would keep
//! (spec §17.6, `SQLCipher` configuration).

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use std::ffi::c_int;

use rusqlite::Connection;
use rusqlite::ffi;
use scp_sqlite_pools::{ConnectionFence, LookasideUse, lookaside_use, open};

const NO_LOOKASIDE: LookasideUse = LookasideUse {
    slots_high_water: 0,
    hits: 0,
};

fn key_and_insert(conn: &Connection) {
    conn.execute_batch(
        "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";\n\
         CREATE TABLE kv (key TEXT PRIMARY KEY, value BLOB NOT NULL);",
    )
    .expect("key statement and schema should run");
    conn.execute(
        "INSERT INTO kv (key, value) VALUES (?1, ?2)",
        rusqlite::params!["a-key", vec![0x5A_u8; 64]],
    )
    .expect("insert should run");
}

/// Reads `conn`'s lookaside counters with `sqlite3_db_status` directly, so the
/// positive control can read a connection `lookaside_use` does not accept.
fn raw_lookaside_use(conn: &Connection) -> LookasideUse {
    let read = |op: c_int| {
        let (mut current, mut high_water): (c_int, c_int) = (0, 0);
        // SAFETY: `conn.handle()` is the live `sqlite3*` `conn` owns for the
        // borrow, both out-pointers are live locals, and a zero reset flag
        // changes nothing.
        let code = unsafe {
            ffi::sqlite3_db_status(conn.handle(), op, &raw mut current, &raw mut high_water, 0)
        };
        assert_eq!(code, ffi::SQLITE_OK, "sqlite3_db_status should succeed");
        high_water
    };
    LookasideUse {
        slots_high_water: read(ffi::SQLITE_DBSTATUS_LOOKASIDE_USED),
        hits: read(ffi::SQLITE_DBSTATUS_LOOKASIDE_HIT),
    }
}

#[test]
fn file_connection_serves_nothing_from_lookaside() {
    let fence = ConnectionFence::new().expect("the fence should construct");
    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let guarded = open(scp_sqlite_pools::OpenConfig {
        fence: &fence,
        location: scp_sqlite_pools::Location::File(&dir.path().join("pools.db")),
        at_rest: scp_sqlite_pools::AtRest::Unkeyed,
    })
    .expect("open should succeed");
    let conn = guarded.lock().expect("the connection should lock");
    key_and_insert(&conn);
    let reported = lookaside_use(&conn).expect("status should read");
    let raw = raw_lookaside_use(&conn);
    drop(conn);
    assert_eq!(reported, raw);
    assert_eq!(reported, NO_LOOKASIDE);
}

/// Positive control: a default connection keeps lookaside on, and the same
/// workload checks slots out of it, so the reader the tests above compare
/// `lookaside_use` with can read above zero and those tests can fail.
#[test]
fn default_connection_serves_from_lookaside() {
    // The raw open below starts `SQLite`. Configuring the page cache first
    // keeps the crate's opens in the other tests of this binary, which may run
    // later on another thread, from refusing (spec §17.6).
    scp_sqlite_pools::configure_page_cache().expect("the page cache should configure");
    let conn = Connection::open_in_memory().expect("default connection should open");
    key_and_insert(&conn);
    let used = raw_lookaside_use(&conn);
    assert!(
        used.slots_high_water > 0,
        "a default connection must check lookaside slots out, got {used:?}"
    );
    assert!(
        used.hits > 0,
        "a default connection must serve allocations from lookaside, got {used:?}"
    );
}

#[test]
fn in_memory_connection_serves_nothing_from_lookaside() {
    let fence = ConnectionFence::new().expect("the fence should construct");
    let guarded = open(scp_sqlite_pools::OpenConfig {
        fence: &fence,
        location: scp_sqlite_pools::Location::Memory,
        at_rest: scp_sqlite_pools::AtRest::Unkeyed,
    })
    .expect("an in-memory open should succeed");
    let conn = guarded.lock().expect("the connection should lock");
    key_and_insert(&conn);
    let reported = lookaside_use(&conn).expect("status should read");
    let raw = raw_lookaside_use(&conn);
    drop(conn);
    assert_eq!(reported, raw);
    assert_eq!(reported, NO_LOOKASIDE);
}
