//! Opens keyed file databases through a [`ConnectionFence`] the way a store
//! does, shared by the exit tests (spec §17.6, Connections at Process Exit).

use std::path::Path;
use std::time::Duration;

use scp_sqlite_pools::{AtRest, ConnectionFence, GuardedConnection, Location, OpenConfig, open};

/// The tests' `SQLCipher` key.
pub const KEY: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Opens `path` keyed under `fence` and sets `busy` as the busy timeout. A
/// short timeout keeps a writer waiting in `SQLite`'s busy handler, which
/// `sqlite3_interrupt` does not wake, inside the fence's grace.
pub fn open_writer(fence: &ConnectionFence, path: &Path, busy: Duration) -> GuardedConnection {
    let conn = open(OpenConfig {
        fence,
        location: Location::File(path),
        at_rest: AtRest::Keyed(&KEY),
    })
    .expect("open should succeed");
    conn.lock()
        .expect("the new connection should lock")
        .busy_timeout(busy)
        .expect("the busy timeout should set");
    conn
}

/// Opens a keyed file database and, alone on the file, puts it in WAL mode
/// and creates the table the writers use. Changing the journal mode needs the
/// file to itself, so this runs before any writer.
pub fn open_keyed(fence: &ConnectionFence, path: &Path, busy: Duration) -> GuardedConnection {
    let conn = open_writer(fence, path, busy);
    conn.lock()
        .expect("the new connection should lock")
        .execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, b BLOB NOT NULL);",
        )
        .expect("the schema should apply");
    conn
}
