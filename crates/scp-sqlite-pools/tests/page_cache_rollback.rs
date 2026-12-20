//! In a process whose first [`scp_sqlite_pools::ConnectionFence`] ran the
//! crate's configuration call, a page that a rollback drops is freed through
//! `SQLite`'s allocator, the path `SQLCipher`'s memory security wipes, instead
//! of staying on a bulk block's private free list (spec §17.6, `SQLCipher`
//! configuration).
//!
//! The test installs the recording allocator of `support/freed_blocks.rs`
//! under `SQLite` before it initializes, counting each freed block of at least
//! a page that still holds a marker. The recorder must see each freed block
//! as `SQLite` left it, so `SQLCipher`'s memory security must stay off in this
//! process, and every connection [`scp_sqlite_pools::open`] returns turns it
//! on. The test therefore constructs the fence, which makes the configuration
//! call and turns nothing on, and opens its one connection with `rusqlite`
//! directly, which this crate's clippy configuration allows. A
//! transaction inserts rows carrying the marker into new pages, small enough
//! that every page would fit in the twenty-page bulk block `SQLite` allocates
//! by default, then rolls back. A page taken from a bulk block goes back to the
//! cache's free list when dropped, and nothing holding the marker is freed
//! before the connection closes; a page allocated on its own is freed at once.
//!
//! The crate's configuration call, `sqlite3_config(SQLITE_CONFIG_PAGECACHE,
//! NULL, 0, 0)`, sets the bulk block's page count to 0. Without that call the
//! count stays at its compiled default of twenty, the rolled-back pages stay
//! on the bulk block's free list, and the assertion fails; with the call made
//! after `SQLite` starts, the fence's construction refuses. The test first
//! checks that the linked `SQLite` was compiled without
//! `SQLITE_ENABLE_MEMORY_MANAGEMENT`, because that option alone also keeps
//! every cache from allocating a bulk block, and a build with it would pass
//! without the configuration call.
//!
//! The file holds one test and runs in a process of its own, because the
//! allocator must be installed before anything initializes `SQLite`.

#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

mod support {
    pub mod freed_blocks;
}

use std::ffi::c_int;

use support::freed_blocks;

// The support file's written-out declarations match `sqlite3.h` as rusqlite
// binds it.
const _: () = {
    assert!(freed_blocks::ffi::SQLITE_OK == rusqlite::ffi::SQLITE_OK);
    assert!(freed_blocks::ffi::SQLITE_CONFIG_MALLOC == rusqlite::ffi::SQLITE_CONFIG_MALLOC);
    assert!(freed_blocks::ffi::SQLITE_CONFIG_GETMALLOC == rusqlite::ffi::SQLITE_CONFIG_GETMALLOC);
    assert!(
        size_of::<freed_blocks::ffi::MemMethods>()
            == size_of::<rusqlite::ffi::sqlite3_mem_methods>()
    );
    assert!(
        std::mem::offset_of!(freed_blocks::ffi::MemMethods, x_free)
            == std::mem::offset_of!(rusqlite::ffi::sqlite3_mem_methods, xFree)
    );
    assert!(
        std::mem::offset_of!(freed_blocks::ffi::MemMethods, x_size)
            == std::mem::offset_of!(rusqlite::ffi::sqlite3_mem_methods, xSize)
    );
};

const MARKER: &[u8; 32] = b"SCP-PAGE-CACHE-ROLLBACK-MARKER!!";
/// `cipher_page_size` below; a page buffer is this plus the cache's header.
const PAGE_SIZE: c_int = 4096;
/// Rows of `ROW_BYTES` each; about two rows share a page, so the transaction
/// adds well under twenty pages.
const ROWS: usize = 8;
const ROW_BYTES: usize = 1600;

#[test]
fn rolled_back_pages_are_freed_through_sqlite_free() {
    freed_blocks::install(MARKER.to_vec(), PAGE_SIZE);
    // SAFETY: `sqlite3_compileoption_used` takes one NUL-terminated C string
    // and only reads it; the literal is static and NUL-terminated.
    let memory_management =
        unsafe { rusqlite::ffi::sqlite3_compileoption_used(c"ENABLE_MEMORY_MANAGEMENT".as_ptr()) };
    assert_eq!(
        memory_management, 0,
        "SQLITE_ENABLE_MEMORY_MANAGEMENT alone keeps the bulk block off, so this test must run \
         on a SQLite compiled without it to check the configuration call"
    );

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let _fence = scp_sqlite_pools::ConnectionFence::new().expect("the fence should construct");
    let conn =
        rusqlite::Connection::open(dir.path().join("pools.db")).expect("open should succeed");
    conn.execute_batch(
        "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";\n\
         PRAGMA cipher_page_size = 4096;\n\
         CREATE TABLE t (b BLOB NOT NULL);",
    )
    .expect("key statement and schema should run");
    let memory_security: String = conn
        .query_row("PRAGMA cipher_memory_security", [], |row| row.get(0))
        .expect("SQLCipher should report cipher_memory_security");
    assert_eq!(
        memory_security, "0",
        "the recorder must see freed blocks unwiped"
    );

    let row: Vec<u8> = MARKER.iter().copied().cycle().take(ROW_BYTES).collect();
    conn.execute_batch("BEGIN").expect("BEGIN should run");
    for _ in 0..ROWS {
        conn.execute("INSERT INTO t (b) VALUES (?1)", [&row])
            .expect("insert should run");
    }
    freed_blocks::take_matching_frees();
    conn.execute_batch("ROLLBACK").expect("ROLLBACK should run");
    let freed_by_rollback = freed_blocks::take_matching_frees();

    assert!(
        freed_by_rollback > 0,
        "ROLLBACK must free the pages holding the marker through SQLite's allocator; \
         none reached it, so the page cache kept them on its bulk free list"
    );
    drop(conn);
}
