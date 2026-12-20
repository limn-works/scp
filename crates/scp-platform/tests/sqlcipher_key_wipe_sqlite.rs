//! `SqliteStorage::new` leaves no freed `SQLite` block holding its key's
//! hex text (spec §17.6, `SQLCipher` configuration, and §9.15 of the
//! security-model spec, freed heap memory).
//!
//! The key statement embeds the key as hex text, and `SQLite` copies that text
//! into blocks it frees while parsing and running the statement. `SQLCipher`
//! wipes a freed block only once `PRAGMA cipher_memory_security = ON` has
//! taken effect, so the constructor must run the pragma before the key
//! statement; a freed block still holding the hex key shows it did not, or
//! did not run the pragma at all. A copy in a lookaside slot is not a freed
//! block: it stays live until the connection closes, and closing frees the
//! whole lookaside buffer through `SQLCipher`'s allocator, which wipes it. The
//! constructor's `connection_serves_nothing_from_lookaside` unit test covers
//! lookaside instead.
//!
//! The recording allocator of `scp-sqlite-pools/tests/support/freed_blocks.rs`
//! sits under `SQLCipher`'s allocator wrapper and sees each block after any
//! wipe. `SQLCipher` keeps memory security process-wide and never turns it off
//! once on, so this file holds one test and runs in a process of its own.
//!
//! The test counts freed blocks before it checks that `SqliteStorage::new`
//! succeeded, so a constructor that refuses because memory security is off
//! must also have freed no block holding the key: its readback must come
//! before the key statement (spec §17.6).

#![cfg(feature = "sqlite")]
#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

#[path = "../../scp-sqlite-pools/tests/support/freed_blocks.rs"]
mod freed_blocks;

use std::ffi::{c_int, c_void};
use std::fmt::Write as _;

use scp_platform::sqlite::SqliteStorage;

/// `SQLITE_DBCONFIG_LOOKASIDE` from `sqlite3.h`.
const SQLITE_DBCONFIG_LOOKASIDE: c_int = 1001;

unsafe extern "C" {
    /// `sqlite3_db_config` of the `SQLCipher` that `scp-sqlite-pools` links.
    fn sqlite3_db_config(db: *mut c_void, op: c_int, ...) -> c_int;
}

/// A key whose hex text appears nowhere else in the process.
const KEY: &[u8; 32] = b"SCP freed-key wipe test key 32B!";

#[test]
fn sqlite_storage_frees_no_block_holding_the_key() {
    let hex_key = KEY.iter().fold(String::new(), |mut hex, b| {
        write!(hex, "{b:02x}").unwrap();
        hex
    });
    freed_blocks::install(hex_key.clone().into_bytes(), 0);

    // Positive control: before anything turns memory security on, a
    // statement holding the hex text frees blocks that still hold it, so the
    // recorder can see the key when a wipe is missing.
    // Every fenced open turns memory security on, so the control opens its
    // connection unfenced, after the fence's construction made the process's
    // configuration call; it closes before the test ends. It turns lookaside
    // off as a fenced open does: a lookaside buffer holding the hex text,
    // freed unwiped when the control closes, leaves the text in memory a
    // later allocation of `SqliteStorage::new` can reuse and free, so the
    // recorder would count a block the constructor never wrote the key into.
    let fence =
        scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct");
    #[expect(clippy::disallowed_methods)]
    let control =
        scp_sqlite_pools::Connection::open_in_memory().expect("control connection should open");
    // SAFETY: `SQLITE_DBCONFIG_LOOKASIDE` takes a `void*` buffer and two
    // `int`s, and these are exactly those types; a null buffer with a zero
    // size and count turns lookaside off. `control` is a live connection on
    // this thread that has run no statement, so no lookaside slot is in use.
    let code = unsafe {
        sqlite3_db_config(
            control.handle().cast(),
            SQLITE_DBCONFIG_LOOKASIDE,
            std::ptr::null_mut::<c_void>(),
            0 as c_int,
            0 as c_int,
        )
    };
    assert_eq!(code, 0, "the control connection should turn lookaside off");
    control
        .execute_batch(&format!("SELECT '{hex_key}';"))
        .expect("control statement should run");
    drop(control);
    assert!(
        freed_blocks::take_matching_frees() > 0,
        "the recorder must see the hex key in blocks freed without memory security"
    );

    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let opened = SqliteStorage::new(&fence, dir.path(), KEY);
    let refusal = opened.as_ref().err().map(|e| format!("{e:?}"));
    drop(opened);

    assert_eq!(
        freed_blocks::take_matching_frees(),
        0,
        "SqliteStorage::new freed a SQLite block that still holds the key's hex text \
         (refusal: {refusal:?})"
    );
    assert!(
        refusal.is_none(),
        "SqliteStorage::new should succeed, got {refusal:?}"
    );
}
