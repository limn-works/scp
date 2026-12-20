//! [`scp_sqlite_pools::open`] refuses, before it opens the file, a process
//! whose `SQLite` serves pages from a `SQLITE_CONFIG_PAGECACHE` buffer (spec
//! §17.6, `SQLCipher` configuration). `install` configures the buffer after a
//! first open and a shutdown, which happens once per process, so this file
//! holds one test and runs in a process of its own; nothing reads a page
//! between the shutdown and the open, so only the open's own probe can raise
//! the high-water mark it refuses.

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

#[path = "support/page_cache_buffer.rs"]
mod page_cache_buffer;

use scp_sqlite_pools::PoolsError;

// The support file's written-out declarations match `sqlite3.h` as rusqlite
// binds it.
const _: () = {
    assert!(page_cache_buffer::ffi::SQLITE_OK == rusqlite::ffi::SQLITE_OK);
    assert!(
        page_cache_buffer::ffi::SQLITE_CONFIG_PAGECACHE == rusqlite::ffi::SQLITE_CONFIG_PAGECACHE
    );
    assert!(
        page_cache_buffer::ffi::SQLITE_CONFIG_PCACHE_HDRSZ
            == rusqlite::ffi::SQLITE_CONFIG_PCACHE_HDRSZ
    );
};

#[test]
fn open_refuses_a_configured_buffer_before_opening() {
    // `SQLite`'s largest page size, so every page fits a slot.
    let fence = page_cache_buffer::install(65_536);

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let path = dir.path().join("pools.db");
    let e = scp_sqlite_pools::open(scp_sqlite_pools::OpenConfig {
        fence: &fence,
        location: scp_sqlite_pools::Location::File(&path),
        at_rest: scp_sqlite_pools::AtRest::Unkeyed,
    })
    .expect_err("open must refuse a process whose SQLite serves pages from a page-cache buffer");
    assert!(
        matches!(e, PoolsError::PageCacheBufferUsed { high_water } if high_water > 0),
        "open must refuse a page-cache buffer with a high-water mark above 0, got {e:?}"
    );
    page_cache_buffer::assert_refused_before_open(
        &fence,
        "scp_sqlite_pools::open",
        &e.to_string(),
        &path,
    );
}
