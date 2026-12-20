//! `SqliteBlobStore::open` turns on `SQLCipher`'s memory security, which makes
//! `SQLCipher` wipe every block it frees (spec §17.6, and §9.15 of the
//! security-model spec, freed heap memory). `open` and `in_memory` share one
//! connection initializer, so this covers both.
//!
//! `SQLCipher` keeps the setting process-wide and never turns it off once on, so
//! this file holds exactly one test and runs in a process of its own: a probe
//! connection reads the setting as off, the production constructor runs, and
//! the probe reads it as on.
//!
//! The keyed constructors are covered by `sqlcipher_key_wipe_*` tests, which
//! check that no freed block keeps the key. The blob store runs no key
//! statement, so this file checks the setting itself.

#![cfg(feature = "sqlite-blob")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use scp_transport::native::sqlite_blob::SqliteBlobStore;

/// `SQLCipher`'s process-wide memory-security setting as `PRAGMA
/// cipher_memory_security` reports it on a fresh probe connection: `"1"` once
/// a connection has turned it on and `SQLCipher`'s allocator has run.
///
/// Every fenced open turns memory security on, so the probe opens its
/// connection unfenced, after the fence's construction made the process's
/// configuration call; it closes before the function returns.
fn memory_security() -> String {
    #[expect(clippy::disallowed_methods)]
    let probe =
        scp_sqlite_pools::Connection::open_in_memory().expect("probe connection should open");
    probe
        .query_row("PRAGMA cipher_memory_security", [], |row| row.get(0))
        .expect("SQLCipher should report cipher_memory_security")
}

#[test]
fn sqlite_blob_store_turns_on_sqlcipher_memory_security() {
    let fence =
        scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct");
    assert_eq!(
        memory_security(),
        "0",
        "nothing has turned memory security on yet"
    );

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let store = SqliteBlobStore::open(&fence, &dir.path().join("blobs.db"))
        .expect("SqliteBlobStore::open should succeed");

    assert_eq!(
        memory_security(),
        "1",
        "SqliteBlobStore::open must set PRAGMA cipher_memory_security = ON"
    );
    drop(store);
}
