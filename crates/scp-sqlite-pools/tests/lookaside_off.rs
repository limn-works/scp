//! A connection from `open` or `open_in_memory` serves nothing from `SQLite`'s
//! lookaside pool, even after the key statement and an insert with bound
//! values, the statements whose text and values a lookaside slot would keep
//! (spec §17.6, `SQLCipher` configuration).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use scp_sqlite_pools::{LookasideUse, lookaside_use, open, open_in_memory};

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

#[test]
fn file_connection_serves_nothing_from_lookaside() {
    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let conn = open(&dir.path().join("pools.db")).expect("open should succeed");
    key_and_insert(&conn);
    assert_eq!(
        lookaside_use(&conn).expect("status should read"),
        NO_LOOKASIDE
    );
}

/// Positive control: a default connection keeps lookaside on, and the same
/// workload checks slots out of it, so `lookaside_use` can read above zero
/// and the two tests above can fail.
#[test]
fn default_connection_serves_from_lookaside() {
    // The raw open below starts `SQLite`. Configuring the page cache first
    // keeps the crate's opens in the other tests of this binary, which may run
    // later on another thread, from refusing (spec §17.6).
    scp_sqlite_pools::configure_page_cache().expect("the page cache should configure");
    let conn = Connection::open_in_memory().expect("default connection should open");
    key_and_insert(&conn);
    let used = lookaside_use(&conn).expect("status should read");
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
    let conn = open_in_memory().expect("open_in_memory should succeed");
    key_and_insert(&conn);
    assert_eq!(
        lookaside_use(&conn).expect("status should read"),
        NO_LOOKASIDE
    );
}
