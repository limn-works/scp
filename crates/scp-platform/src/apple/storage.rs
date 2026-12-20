//! ``SQLCipher`` [`Storage`] adapter for Apple platforms (iOS, macOS).
//!
//! [`AppleStorage`] wraps a `SQLCipher` connection from `scp-sqlite-pools` to
//! provide an encrypted key-value store. The encryption key is supplied by the caller --
//! on Apple platforms the 32-byte AES-256 key is generated and managed by the
//! Keychain in the Swift `AppleStorage` actor.
//!
//! # Schema
//!
//! ```sql
//! CREATE TABLE kv (
//!     key TEXT PRIMARY KEY,
//!     value BLOB NOT NULL
//! ) WITHOUT ROWID;
//! ```
//!
//! `WITHOUT ROWID` uses a clustered B-tree index on `key`, which is optimal
//! for KV workloads. WAL mode enables concurrent readers with one writer.
//!
//! # Prefix Queries
//!
//! `list_keys` and `delete_prefix` use B-tree range scans (`key >= ? AND key < ?`)
//! rather than `LIKE`. The upper bound is computed by [`prefix_successor`], which
//! increments the last byte of the prefix. This leverages the clustered index
//! directly and avoids full-table scans.
//!
//! # References
//!
//! - Spec section 17.5 (``SQLCipher`` configuration)
//! - Spec section 17.6 (``SQLite`` schema)
//! - ADR-025 (Apple Platform Adapter)

use std::path::Path;

use scp_sqlite_pools::{
    AtRest, ConnectionFence, ConnectionGuard, GuardedConnection, Location, OpenConfig,
    OptionalExtension,
};

use crate::error::PlatformError;
use crate::traits::Storage;

/// ``SQLCipher``-encrypted [`Storage`] adapter for Apple platforms.
///
/// Opened via [`AppleStorage::open`] with a directory path and an externally-
/// managed encryption key (from Apple Keychain). Implements the 6-method
/// [`Storage`] trait using a `WITHOUT ROWID` KV table.
///
/// # Thread Safety
///
/// The connection's lock is the `std::sync::Mutex` of its fence slot. Every
/// database operation first waits on the store's async gate, so concurrent
/// tasks queue without blocking a runtime worker on the connection's lock,
/// then takes the lock, runs synchronous ``SQLite`` calls with no `.await`
/// while it holds it, and releases it. This is safe because `SQLite`
/// operations are fast (< 1ms for typical KV operations) and the lock
/// prevents concurrent writes. The fence that opened the connection fences it
/// at process exit, after which every operation returns
/// [`PlatformError::StorageClosed`] (spec §17.6, Connections at Process Exit).
pub struct AppleStorage {
    /// Serializes this store's operations before they take the connection's
    /// lock, so a waiting task parks instead of blocking its worker thread.
    gate: tokio::sync::Mutex<()>,
    conn: GuardedConnection,
}

impl AppleStorage {
    /// Open (or create) an encrypted `SQLite` database in `dir`, with its
    /// connection tracked by `fence`.
    ///
    /// The database file is named `scp.db` inside `dir`. The encryption key
    /// must be exactly 32 bytes (AES-256). [`scp_sqlite_pools::open`] turns
    /// memory security on, reads it back, and keys the connection with
    /// 4096-byte pages, 256,000 PBKDF2-HMAC-SHA512 iterations and
    /// HMAC-SHA512 (spec §17.6, `SQLCipher` configuration); this constructor
    /// then sets `journal_mode = WAL`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::StorageError`] if:
    /// - The encryption key is not exactly 32 bytes.
    /// - The database file cannot be opened or created.
    /// - Memory security is not on, or the key does not open the database.
    /// - WAL mode or the schema fails to apply.
    ///
    /// Returns [`PlatformError::StorageClosed`] once `fence` has begun
    /// fencing.
    pub fn open(
        fence: &ConnectionFence,
        dir: &Path,
        encryption_key: &[u8],
    ) -> Result<Self, PlatformError> {
        let key = <&[u8; 32]>::try_from(encryption_key).map_err(|_| {
            PlatformError::StorageError(format!(
                "encryption key must be exactly 32 bytes, got {}",
                encryption_key.len()
            ))
        })?;
        let db_path = dir.join("scp.db");
        // The open refuses unless SQLite's reuse paths are off, turns memory
        // security on and reads it back before the key statement, and keys
        // the connection (spec §17.6, `SQLCipher` configuration).
        let guarded = scp_sqlite_pools::open(OpenConfig {
            fence,
            location: Location::File(&db_path),
            at_rest: AtRest::Keyed(key),
        })
        .map_err(|e| match PlatformError::from(e) {
            PlatformError::StorageError(text) => {
                PlatformError::StorageError(format!("{text} (database {})", db_path.display()))
            }
            other => other,
        })?;
        let conn = lock_conn(&guarded)?;

        // Enable WAL mode for concurrent read access.
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| PlatformError::StorageError(format!("failed to set WAL mode: {e}")))?;

        // Create the KV table if it does not exist.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv (\
                 key TEXT PRIMARY KEY,\
                 value BLOB NOT NULL\
             ) WITHOUT ROWID;",
        )
        .map_err(|e| PlatformError::StorageError(format!("failed to create kv table: {e}")))?;
        drop(conn);

        Ok(Self {
            gate: tokio::sync::Mutex::new(()),
            conn: guarded,
        })
    }
}

/// Takes the connection's lock, mapping a refusal to its [`PlatformError`].
fn lock_conn(conn: &GuardedConnection) -> Result<ConnectionGuard<'_>, PlatformError> {
    conn.lock().map_err(PlatformError::from)
}

/// Compute the exclusive upper bound for a B-tree range scan on `prefix`.
///
/// Given a prefix string, returns a string that is lexicographically just past
/// all strings that start with `prefix`. This is done by incrementing the last
/// byte. If the last byte is `0xFF`, it is removed and the preceding byte is
/// incremented (recursively). If the entire prefix is `0xFF` bytes (or empty),
/// returns `None` -- meaning there is no upper bound and the query should use
/// `key >= prefix` without an upper constraint.
///
/// # Examples
///
/// - `"abc"` -> `Some("abd")`
/// - `"abc\xff"` -> `Some("abd")`
/// - `"\xff\xff"` -> `None`
/// - `""` -> `None`
fn prefix_successor(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();

    // Pop trailing 0xFF bytes -- they cannot be incremented.
    while bytes.last() == Some(&0xFF) {
        bytes.pop();
    }

    if bytes.is_empty() {
        // The prefix is empty or was all 0xFF bytes; no finite upper bound.
        return None;
    }

    // Increment the last non-0xFF byte.
    if let Some(last) = bytes.last_mut() {
        *last += 1;
    }

    // If incrementing the byte produced invalid UTF-8 (e.g., multi-byte
    // sequence edge case), fall back to unbounded scan.
    String::from_utf8(bytes).ok()
}

// The trait uses RPITIT (`-> impl Future<...> + Send`), so each impl method
// must return a future rather than use `async fn` directly.
#[allow(
    clippy::manual_async_fn,
    clippy::significant_drop_tightening,
    clippy::single_match_else
)]
impl Storage for AppleStorage {
    fn store(
        &self,
        key: &str,
        data: &[u8],
    ) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let key = key.to_owned();
        let data = data.to_vec();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;
            conn.execute(
                "INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2)",
                scp_sqlite_pools::params![key, data],
            )
            .map_err(|e| PlatformError::StorageError(format!("store failed: {e}")))?;
            Ok(())
        }
    }

    fn retrieve(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;
            let mut stmt = conn
                .prepare_cached("SELECT value FROM kv WHERE key = ?1")
                .map_err(|e| {
                    PlatformError::StorageError(format!("retrieve prepare failed: {e}"))
                })?;
            let result = stmt
                .query_row(scp_sqlite_pools::params![key], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .optional()
                .map_err(|e| PlatformError::StorageError(format!("retrieve failed: {e}")))?;
            Ok(result)
        }
    }

    fn delete(&self, key: &str) -> impl Future<Output = Result<(), PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;
            conn.execute(
                "DELETE FROM kv WHERE key = ?1",
                scp_sqlite_pools::params![key],
            )
            .map_err(|e| PlatformError::StorageError(format!("delete failed: {e}")))?;
            Ok(())
        }
    }

    fn list_keys(
        &self,
        prefix: &str,
    ) -> impl Future<Output = Result<Vec<String>, PlatformError>> + Send {
        let prefix = prefix.to_owned();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;

            let keys = match prefix_successor(&prefix) {
                Some(upper) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT key FROM kv WHERE key >= ?1 AND key < ?2 ORDER BY key",
                        )
                        .map_err(|e| {
                            PlatformError::StorageError(format!("list_keys prepare failed: {e}"))
                        })?;
                    let rows = stmt
                        .query_map(scp_sqlite_pools::params![prefix, upper], |row| {
                            row.get::<_, String>(0)
                        })
                        .map_err(|e| {
                            PlatformError::StorageError(format!("list_keys query failed: {e}"))
                        })?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                        PlatformError::StorageError(format!("list_keys row read failed: {e}"))
                    })?
                }
                None => {
                    // No upper bound: either empty prefix (return all) or all-0xFF prefix.
                    let mut stmt = conn
                        .prepare_cached("SELECT key FROM kv WHERE key >= ?1 ORDER BY key")
                        .map_err(|e| {
                            PlatformError::StorageError(format!("list_keys prepare failed: {e}"))
                        })?;
                    let rows = stmt
                        .query_map(scp_sqlite_pools::params![prefix], |row| {
                            row.get::<_, String>(0)
                        })
                        .map_err(|e| {
                            PlatformError::StorageError(format!("list_keys query failed: {e}"))
                        })?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
                        PlatformError::StorageError(format!("list_keys row read failed: {e}"))
                    })?
                }
            };

            Ok(keys)
        }
    }

    fn delete_prefix(
        &self,
        prefix: &str,
    ) -> impl Future<Output = Result<u64, PlatformError>> + Send {
        let prefix = prefix.to_owned();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;

            let deleted = match prefix_successor(&prefix) {
                Some(upper) => conn
                    .execute(
                        "DELETE FROM kv WHERE key >= ?1 AND key < ?2",
                        scp_sqlite_pools::params![prefix, upper],
                    )
                    .map_err(|e| {
                        PlatformError::StorageError(format!("delete_prefix failed: {e}"))
                    })?,
                None => conn
                    .execute(
                        "DELETE FROM kv WHERE key >= ?1",
                        scp_sqlite_pools::params![prefix],
                    )
                    .map_err(|e| {
                        PlatformError::StorageError(format!("delete_prefix failed: {e}"))
                    })?,
            };

            Ok(deleted as u64)
        }
    }

    fn exists(&self, key: &str) -> impl Future<Output = Result<bool, PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let _gate = self.gate.lock().await;
            let conn = lock_conn(&self.conn)?;
            let mut stmt = conn
                .prepare_cached("SELECT 1 FROM kv WHERE key = ?1 LIMIT 1")
                .map_err(|e| PlatformError::StorageError(format!("exists prepare failed: {e}")))?;
            let found = stmt
                .query_row(scp_sqlite_pools::params![key], |_row| Ok(true))
                .optional()
                .map_err(|e| PlatformError::StorageError(format!("exists failed: {e}")))?;
            Ok(found.unwrap_or(false))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fence for one store; each registers its own exit handler.
    fn test_fence() -> ConnectionFence {
        ConnectionFence::new().expect("the connection fence should construct")
    }

    /// Once the store's fence has fenced, every operation reports the typed
    /// closed-store error without running `SQLCipher` code (spec §17.6,
    /// Connections at Process Exit).
    #[tokio::test]
    async fn operations_after_the_exit_fence_report_storage_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let fence = scp_sqlite_pools::ConnectionFence::new().expect("the fence constructs");
        let store = AppleStorage::open(&fence, &path, &[0x42u8; 32]).unwrap();
        store
            .store("k", b"v")
            .await
            .expect("store before the fence");
        scp_sqlite_pools::fence_for_testing(&fence).expect("the fence returns");
        assert!(matches!(
            store.store("k", b"w").await,
            Err(PlatformError::StorageClosed)
        ));
        assert!(matches!(
            store.retrieve("k").await,
            Err(PlatformError::StorageClosed)
        ));
        assert!(matches!(
            store.list_keys("").await,
            Err(PlatformError::StorageClosed)
        ));
    }

    /// While another operation of the store holds its gate and its
    /// connection, a waiting operation parks on the gate instead of blocking
    /// its runtime worker on the connection's lock: the worker's other task,
    /// a 10 ms sleep, finishes first.
    #[test]
    fn a_waiting_operation_parks_on_the_gate() {
        let (store, _dir) = test_storage();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("the runtime builds");
        let (held, wait_held) = std::sync::mpsc::channel();
        let parked = std::thread::scope(|scope| {
            scope.spawn(|| {
                let _gate = store.gate.blocking_lock();
                let _conn = store.conn.lock();
                let _ = held.send(());
                std::thread::sleep(std::time::Duration::from_millis(300));
            });
            wait_held.recv().expect("the holder takes the gate");
            runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = store.retrieve("k") => false,
                    () = tokio::time::sleep(std::time::Duration::from_millis(10)) => true,
                }
            })
        });
        assert!(
            parked,
            "the operation blocked its worker on the connection's lock"
        );
    }

    /// Create a temporary directory and a deterministic 32-byte key for testing.
    fn test_storage() -> (AppleStorage, PathBuf) {
        let dir = tempfile::tempdir().unwrap().keep();
        let key = [0x42u8; 32];
        let storage = AppleStorage::open(&test_fence(), &dir, &key).unwrap();
        (storage, dir)
    }

    /// The constructor's own connection serves nothing from `SQLite`'s
    /// lookaside pool after its key statement and an insert with bound values
    /// (spec §17.6, `SQLCipher` configuration).
    #[test]
    fn connection_serves_nothing_from_lookaside() {
        let (storage, _dir) = test_storage();
        let conn = storage.conn.lock().expect("the connection should lock");
        conn.execute_batch("CREATE TABLE lookaside_probe (k TEXT NOT NULL, v BLOB NOT NULL)")
            .expect("probe table should be created");
        conn.execute(
            "INSERT INTO lookaside_probe (k, v) VALUES (?1, ?2)",
            scp_sqlite_pools::params!["a-key", vec![0x5A_u8; 64]],
        )
        .expect("insert should run");
        let used = scp_sqlite_pools::lookaside_use(&conn).expect("lookaside status should read");
        drop(conn);
        assert_eq!(
            used,
            scp_sqlite_pools::LookasideUse {
                slots_high_water: 0,
                hits: 0
            },
            "no lookaside slot may hold the key statement or the bound values"
        );
    }

    #[tokio::test]
    async fn store_and_retrieve_roundtrip() {
        let (storage, _dir) = test_storage();
        storage.store("key1", b"value1").await.unwrap();
        let result = storage.retrieve("key1").await.unwrap();
        assert_eq!(result, Some(b"value1".to_vec()));
    }

    #[tokio::test]
    async fn retrieve_nonexistent_returns_none() {
        let (storage, _dir) = test_storage();
        let result = storage.retrieve("missing").await.unwrap();
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn store_overwrites_existing_value() {
        let (storage, _dir) = test_storage();
        storage.store("key", b"first").await.unwrap();
        storage.store("key", b"second").await.unwrap();
        let result = storage.retrieve("key").await.unwrap();
        assert_eq!(result, Some(b"second".to_vec()));
    }

    #[tokio::test]
    async fn delete_removes_value() {
        let (storage, _dir) = test_storage();
        storage.store("key", b"value").await.unwrap();
        storage.delete("key").await.unwrap();
        let result = storage.retrieve("key").await.unwrap();
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn delete_nonexistent_is_noop() {
        let (storage, _dir) = test_storage();
        storage.delete("nonexistent").await.unwrap();
    }

    #[tokio::test]
    async fn list_keys_returns_matching_prefix_in_sorted_order() {
        let (storage, _dir) = test_storage();
        storage.store("prefix/c", b"").await.unwrap();
        storage.store("prefix/a", b"").await.unwrap();
        storage.store("prefix/b", b"").await.unwrap();
        storage.store("other/x", b"").await.unwrap();

        let keys = storage.list_keys("prefix/").await.unwrap();
        assert_eq!(keys, vec!["prefix/a", "prefix/b", "prefix/c"]);
    }

    #[tokio::test]
    async fn list_keys_empty_prefix_returns_all_sorted() {
        let (storage, _dir) = test_storage();
        storage.store("b", b"").await.unwrap();
        storage.store("a", b"").await.unwrap();

        let keys = storage.list_keys("").await.unwrap();
        assert_eq!(keys, vec!["a", "b"]);
    }

    #[tokio::test]
    async fn list_keys_no_matches_returns_empty() {
        let (storage, _dir) = test_storage();
        storage.store("foo", b"").await.unwrap();

        let keys = storage.list_keys("bar").await.unwrap();
        assert!(keys.is_empty());
    }

    #[tokio::test]
    async fn delete_prefix_removes_matching_keys_and_returns_count() {
        let (storage, _dir) = test_storage();
        storage.store("ctx/a", b"1").await.unwrap();
        storage.store("ctx/b", b"2").await.unwrap();
        storage.store("ctx/c", b"3").await.unwrap();
        storage.store("other/d", b"4").await.unwrap();

        let deleted = storage.delete_prefix("ctx/").await.unwrap();
        assert_eq!(deleted, 3);

        assert_eq!(storage.retrieve("ctx/a").await.unwrap(), None);
        assert_eq!(storage.retrieve("ctx/b").await.unwrap(), None);
        assert_eq!(storage.retrieve("ctx/c").await.unwrap(), None);
        assert_eq!(
            storage.retrieve("other/d").await.unwrap(),
            Some(b"4".to_vec())
        );
    }

    #[tokio::test]
    async fn delete_prefix_no_matches_returns_zero() {
        let (storage, _dir) = test_storage();
        storage.store("foo", b"bar").await.unwrap();
        let deleted = storage.delete_prefix("zzz").await.unwrap();
        assert_eq!(deleted, 0);
    }

    #[tokio::test]
    async fn exists_returns_true_for_stored_key() {
        let (storage, _dir) = test_storage();
        storage.store("key", b"value").await.unwrap();
        assert!(storage.exists("key").await.unwrap());
    }

    #[tokio::test]
    async fn exists_returns_false_for_missing_key() {
        let (storage, _dir) = test_storage();
        assert!(!storage.exists("missing").await.unwrap());
    }

    #[tokio::test]
    async fn exists_returns_false_after_delete() {
        let (storage, _dir) = test_storage();
        storage.store("key", b"value").await.unwrap();
        storage.delete("key").await.unwrap();
        assert!(!storage.exists("key").await.unwrap());
    }

    #[tokio::test]
    async fn store_empty_value_succeeds() {
        let (storage, _dir) = test_storage();
        storage.store("empty", b"").await.unwrap();
        let result = storage.retrieve("empty").await.unwrap();
        assert_eq!(result, Some(vec![]));
    }

    #[tokio::test]
    async fn rejects_wrong_key_length() {
        let dir = tempfile::tempdir().unwrap();
        let short_key = [0u8; 16];
        let result = AppleStorage::open(&test_fence(), dir.path(), &short_key);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn reopen_persists_data() {
        let dir = tempfile::tempdir().unwrap().keep();
        let key = [0xABu8; 32];

        // Write with one instance.
        {
            let storage = AppleStorage::open(&test_fence(), &dir, &key).unwrap();
            storage.store("persist", b"across restarts").await.unwrap();
        }

        // Read with a new instance.
        {
            let storage = AppleStorage::open(&test_fence(), &dir, &key).unwrap();
            let result = storage.retrieve("persist").await.unwrap();
            assert_eq!(result, Some(b"across restarts".to_vec()));
        }
    }

    // -- prefix_successor unit tests -----------------------------------------

    #[test]
    fn prefix_successor_normal() {
        assert_eq!(prefix_successor("abc"), Some("abd".to_owned()));
    }

    #[test]
    fn prefix_successor_trailing_high_byte() {
        // UTF-8 strings cannot contain raw 0xFF bytes. Test with the highest
        // valid single-byte ASCII character (0x7E = '~') to exercise the
        // increment logic. '~' (0x7E) + 1 = 0x7F (DEL control char).
        assert_eq!(prefix_successor("ab~"), Some("ab\x7f".to_owned()));
    }

    #[test]
    fn prefix_successor_empty() {
        assert_eq!(prefix_successor(""), None);
    }

    #[test]
    fn prefix_successor_single_char() {
        assert_eq!(prefix_successor("a"), Some("b".to_owned()));
    }
}
