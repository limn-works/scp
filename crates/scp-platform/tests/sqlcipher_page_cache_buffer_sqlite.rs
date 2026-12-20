//! `SqliteStorage::new` refuses, before it opens its database, to hand out a
//! connection when `SQLite` serves pages from a `SQLITE_CONFIG_PAGECACHE`
//! buffer, whose freed slots `SQLite` keeps
//! on its own free list without `SQLCipher`'s memory security wiping them
//! (spec §17.6, `SQLCipher` configuration, and §9.15 of the security-model
//! spec, freed heap memory).
//!
//! `install` in `scp-sqlite-pools/tests/support/page_cache_buffer.rs` runs the
//! page-cache configuration through one open, shuts `SQLite` down, and
//! configures the buffer, which reaches `SQLite` only after such a shutdown
//! (spec §17.6). That happens once per process, so this file holds one test
//! and runs in a process of its own. Nothing reads a page between the
//! shutdown and the constructor, so only the constructor's own probe can raise
//! the high-water mark it refuses.

#![cfg(feature = "sqlite")]
#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

#[path = "../../scp-sqlite-pools/tests/support/page_cache_buffer.rs"]
mod page_cache_buffer;

use scp_platform::sqlite::SqliteStorage;

const KEY: &[u8; 32] = b"SCP page-cache buffer test key!!";

#[test]
fn sqlite_storage_refuses_a_page_cache_buffer() {
    // `SQLite`'s largest page size, so every page fits a slot.
    let fence = page_cache_buffer::install(65_536);

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let database = dir.path().join("scp.db");
    let e = SqliteStorage::new(&fence, dir.path(), KEY)
        .err()
        .expect("SqliteStorage::new must refuse a process whose SQLite serves pages from a page-cache buffer");
    page_cache_buffer::assert_refused_before_open(
        &fence,
        "SqliteStorage::new",
        &e.to_string(),
        &database,
    );
}
