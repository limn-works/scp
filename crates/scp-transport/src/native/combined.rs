//! Combined client + relay storage in a single `SQLite` database.
//!
//! [`CombinedNodeStorage`] implements both [`Storage`] (key-value store for
//! client state via `ProtocolRepository`) and [`BlobStorage`] (blob store for relay
//! state) in one `SQLCipher`-encrypted `SQLite` database. This enables the
//! "personal node" deployment pattern where one directory = complete node state.
//!
//! See SCP-PERSIST-063 and spec section 17.1 (deployment patterns).

use scp_clock::Clock;
use std::path::Path;
use std::sync::Arc;

use scp_sqlite_pools::{
    AtRest, ConnectionFence, ConnectionGuard, GuardedConnection, Location, OpenConfig,
    OptionalExtension,
};

use scp_platform::{PlatformError, Storage};

use super::sql_blob;
use super::storage::{
    BlobStorage, ClaimRedemption, ClaimedStore, LifetimeFilter, QueryCursor, StorageError,
    StoredBlob, StoredLifetime,
};

// ---------------------------------------------------------------------------
// Clock function for testability
// ---------------------------------------------------------------------------

/// A clock function that returns the current Unix timestamp in seconds.
///
/// The default ([`system_clock`]) delegates to [`scp_clock::SystemClock`].
/// Tests inject a deterministic clock via [`CombinedNodeStorage::open_with_clock`].
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Returns a [`ClockFn`] backed by the real system clock.
#[must_use]
pub fn system_clock() -> ClockFn {
    Arc::new(|| scp_clock::SystemClock.now_secs())
}

// ---------------------------------------------------------------------------
// Prefix successor computation (for B-tree range scans)
// ---------------------------------------------------------------------------

/// Computes the lexicographic successor of `prefix` for B-tree range scans.
///
/// Returns `None` if the prefix is empty or consists entirely of `0xFF` bytes
/// (no finite successor exists). Otherwise, increments the last non-`0xFF`
/// byte and truncates.
fn prefix_successor(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();
    // Pop trailing 0xFF bytes.
    while bytes.last() == Some(&0xFF) {
        bytes.pop();
    }
    if bytes.is_empty() {
        return None;
    }
    // Increment the last byte.
    if let Some(last) = bytes.last_mut() {
        *last += 1;
    }
    // SAFETY: The input was valid UTF-8 and we only incremented a byte.
    // In practice, SCP keys are ASCII, so this is always valid.
    String::from_utf8(bytes).ok()
}

// ---------------------------------------------------------------------------
// CombinedNodeStorage
// ---------------------------------------------------------------------------

/// Combined client + relay storage backed by a single `SQLCipher`-encrypted
/// `SQLite` database.
///
/// The database contains two tables:
/// - `kv` — key-value store implementing [`Storage`] (client `ProtocolRepository`)
/// - `blobs` — blob store implementing [`BlobStorage`] (relay blob storage)
///
/// The connection's lock is the `std::sync::Mutex` of its fence slot (not a
/// `tokio::sync::Mutex`) because
/// all `SQLite` operations are sub-millisecond and blocking briefly is cheaper
/// than the overhead of an async mutex. The `Arc` wrapper enables cheap clones
/// for concurrent access patterns. This matches the pattern established by
/// `InMemoryStorage` for the [`Storage`] trait.
///
/// # Construction
///
/// ```ignore
/// let storage = CombinedNodeStorage::open(&fence, dir, encryption_key)?;
/// ```
///
/// Creates `node.db` inside `dir` with WAL mode and `SQLCipher` encryption.
///
/// Clone is cheap — the connection and clock are shared via `Arc`.
#[derive(Clone)]
pub struct CombinedNodeStorage {
    conn: Arc<GuardedConnection>,
    clock: ClockFn,
}

impl std::fmt::Debug for CombinedNodeStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CombinedNodeStorage")
            .field("conn", &"<Arc<GuardedConnection>>")
            .finish()
    }
}

impl CombinedNodeStorage {
    /// Opens (or creates) a combined node database at `dir/node.db`, with its
    /// connection tracked by `fence`, which fences it at process exit (spec
    /// §17.6, Connections at Process Exit).
    ///
    /// The database is encrypted with `SQLCipher` using the provided 32-byte
    /// `key`. WAL mode is enabled for concurrent read performance.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened
    /// or keyed, or the schema cannot be
    /// initialized, and [`StorageError::Closed`] once `fence` has begun
    /// fencing.
    ///
    /// A key of any other length does not compile:
    ///
    /// ```compile_fail,E0308
    /// # fn open(fence: &scp_sqlite_pools::ConnectionFence) {
    /// let _ = scp_transport::native::combined::CombinedNodeStorage::open(fence, std::path::Path::new("db"), &[0u8; 16]);
    /// # }
    /// ```
    pub fn open(fence: &ConnectionFence, dir: &Path, key: &[u8; 32]) -> Result<Self, StorageError> {
        Self::open_impl(fence, dir, key, system_clock())
    }

    /// Opens (or creates) a combined node database with an injectable clock.
    ///
    /// Useful for tests that need deterministic timestamps for TTL expiry.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open`].
    pub fn open_with_clock(
        fence: &ConnectionFence,
        dir: &Path,
        key: &[u8; 32],
        clock: ClockFn,
    ) -> Result<Self, StorageError> {
        Self::open_impl(fence, dir, key, clock)
    }

    fn open_impl(
        fence: &ConnectionFence,
        dir: &Path,
        key: &[u8; 32],
        clock: ClockFn,
    ) -> Result<Self, StorageError> {
        // Ensure the target directory exists.
        std::fs::create_dir_all(dir)
            .map_err(|e| StorageError::Internal(format!("failed to create directory: {e}")))?;

        let db_path = dir.join("node.db");
        // The open refuses unless SQLite's reuse paths are off, turns memory
        // security on and reads it back before the key statement, and keys
        // the connection (spec §17.6, `SQLCipher` configuration).
        let guarded = scp_sqlite_pools::open(OpenConfig {
            fence,
            location: Location::File(&db_path),
            at_rest: AtRest::Keyed(key),
        })?;
        let conn = guarded.lock()?;

        // Enable WAL mode for concurrent reads.
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(|e| StorageError::Internal(format!("failed to enable WAL: {e}")))?;

        // Create the kv table (Storage trait).
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            ) WITHOUT ROWID;",
        )
        .map_err(|e| StorageError::Internal(format!("failed to create kv table: {e}")))?;

        // Create the blobs table (BlobStorage trait) per spec section 17.7.
        conn.execute_batch(sql_blob::SCHEMA)
            .map_err(|e| StorageError::Internal(format!("failed to create blobs table: {e}")))?;
        drop(conn);

        Ok(Self {
            conn: Arc::new(guarded),
            clock,
        })
    }

    /// Acquires the database connection lock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if a thread panicked holding the
    /// lock, and [`StorageError::Closed`] once the store's fence has begun
    /// (spec §17.6, Connections at Process Exit).
    fn lock_conn(&self) -> Result<ConnectionGuard<'_>, StorageError> {
        Ok(self.conn.lock()?)
    }
}

// ---------------------------------------------------------------------------
// Storage trait implementation (kv table)
// ---------------------------------------------------------------------------

#[allow(clippy::manual_async_fn, clippy::significant_drop_tightening)]
impl Storage for CombinedNodeStorage {
    fn store(
        &self,
        key: &str,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<(), PlatformError>> + Send {
        let key = key.to_owned();
        let data = data.to_vec();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;
            conn.execute(
                "INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2)",
                scp_sqlite_pools::params![key, data],
            )
            .map_err(|e| PlatformError::StorageError(format!("insert failed: {e}")))?;
            Ok(())
        }
    }

    fn retrieve(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;
            let mut stmt = conn
                .prepare_cached("SELECT value FROM kv WHERE key = ?1")
                .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
            let result = stmt
                .query_row(scp_sqlite_pools::params![key], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .optional()
                .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?;
            Ok(result)
        }
    }

    fn delete(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<(), PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;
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
    ) -> impl std::future::Future<Output = Result<Vec<String>, PlatformError>> + Send {
        let prefix = prefix.to_owned();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;

            let keys = if prefix.is_empty() {
                // Empty prefix: return all keys sorted.
                let mut stmt = conn
                    .prepare_cached("SELECT key FROM kv ORDER BY key")
                    .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
                stmt.query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| PlatformError::StorageError(format!("collect failed: {e}")))?
            } else if let Some(successor) = prefix_successor(&prefix) {
                // B-tree range scan: key >= prefix AND key < successor.
                let mut stmt = conn
                    .prepare_cached("SELECT key FROM kv WHERE key >= ?1 AND key < ?2 ORDER BY key")
                    .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
                stmt.query_map(scp_sqlite_pools::params![prefix, successor], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| PlatformError::StorageError(format!("collect failed: {e}")))?
            } else {
                // Prefix is all 0xFF — fall back to LIKE (very rare edge case).
                let mut stmt = conn
                    .prepare_cached("SELECT key FROM kv WHERE key >= ?1 ORDER BY key")
                    .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
                stmt.query_map(scp_sqlite_pools::params![prefix], |row| {
                    row.get::<_, String>(0)
                })
                .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?
                .filter_map(|r| {
                    r.ok().and_then(|k| {
                        if k.starts_with(&prefix) {
                            Some(Ok(k))
                        } else {
                            None
                        }
                    })
                })
                .collect::<Result<Vec<_>, scp_sqlite_pools::SqliteError>>()
                .map_err(|e| PlatformError::StorageError(format!("collect failed: {e}")))?
            };

            Ok(keys)
        }
    }

    fn delete_prefix(
        &self,
        prefix: &str,
    ) -> impl std::future::Future<Output = Result<u64, PlatformError>> + Send {
        let prefix = prefix.to_owned();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;

            let deleted = if prefix.is_empty() {
                conn.execute("DELETE FROM kv", [])
                    .map_err(|e| PlatformError::StorageError(format!("delete failed: {e}")))?
            } else if let Some(successor) = prefix_successor(&prefix) {
                conn.execute(
                    "DELETE FROM kv WHERE key >= ?1 AND key < ?2",
                    scp_sqlite_pools::params![prefix, successor],
                )
                .map_err(|e| PlatformError::StorageError(format!("delete failed: {e}")))?
            } else {
                // Prefix is all 0xFF — fall back to scanning keys then deleting.
                // Collect keys under the same lock to avoid a second lock acquisition.
                let mut stmt = conn
                    .prepare_cached("SELECT key FROM kv WHERE key >= ?1 ORDER BY key")
                    .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
                let keys: Vec<String> = stmt
                    .query_map(scp_sqlite_pools::params![prefix], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?
                    .filter_map(|r| r.ok().filter(|k| k.starts_with(&prefix)))
                    .collect();
                let count = keys.len();
                for key in &keys {
                    conn.execute(
                        "DELETE FROM kv WHERE key = ?1",
                        scp_sqlite_pools::params![key],
                    )
                    .map_err(|e| PlatformError::StorageError(format!("delete failed: {e}")))?;
                }
                count
            };

            Ok(deleted as u64)
        }
    }

    fn exists(
        &self,
        key: &str,
    ) -> impl std::future::Future<Output = Result<bool, PlatformError>> + Send {
        let key = key.to_owned();
        async move {
            let conn = self.conn.lock().map_err(PlatformError::from)?;
            let mut stmt = conn
                .prepare_cached("SELECT 1 FROM kv WHERE key = ?1")
                .map_err(|e| PlatformError::StorageError(format!("prepare failed: {e}")))?;
            let exists = stmt
                .query_row(scp_sqlite_pools::params![key], |_| Ok(()))
                .optional()
                .map_err(|e| PlatformError::StorageError(format!("query failed: {e}")))?
                .is_some();
            Ok(exists)
        }
    }
}

// ---------------------------------------------------------------------------
// BlobStorage trait implementation (blobs table)
// ---------------------------------------------------------------------------

#[allow(clippy::significant_drop_tightening)]
#[async_trait::async_trait]
impl BlobStorage for CombinedNodeStorage {
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError> {
        let stored = StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime,
            stored_at: (self.clock)(),
            blob,
        };
        sql_blob::store(&*self.lock_conn()?, stored)
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let now = (self.clock)();
        sql_blob::get(&*self.lock_conn()?, blob_id, now)
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        let now = (self.clock)();
        sql_blob::query(&*self.lock_conn()?, routing_id, cursor, filter, limit, now)
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        sql_blob::delete(&*self.lock_conn()?, blob_id)
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        sql_blob::set_branches(&*self.lock_conn()?, blob_id, branches)
    }

    async fn store_claimed(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        ttl: u32,
        blob: Vec<u8>,
        claim: [u8; 32],
    ) -> Result<ClaimedStore, StorageError> {
        let stored = StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime: StoredLifetime::Ttl(ttl),
            stored_at: (self.clock)(),
            blob,
        };
        sql_blob::store_claimed(&mut *self.lock_conn()?, stored, claim)
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        let now = (self.clock)();
        sql_blob::redeem_delete_claim(&mut *self.lock_conn()?, blob_id, claim, now)
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        let now = (self.clock)();
        sql_blob::delete_claims(&*self.lock_conn()?, routing_id, blob_id, now)
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        let now = (self.clock)();
        sql_blob::purge_expired(&*self.lock_conn()?, now)
    }

    async fn count(&self) -> Result<usize, StorageError> {
        sql_blob::count(&*self.lock_conn()?)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A fence for one store; each registers its own exit handler.
    fn test_fence() -> ConnectionFence {
        ConnectionFence::new().expect("the connection fence should construct")
    }

    /// Once the store's fence has fenced, every key-value operation reports
    /// [`PlatformError::StorageClosed`] and every blob operation
    /// [`StorageError::Closed`], without running `SQLCipher` code (spec §17.6,
    /// Connections at Process Exit).
    #[tokio::test]
    async fn operations_after_the_exit_fence_report_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let fence = scp_sqlite_pools::ConnectionFence::new().expect("the fence constructs");
        let store = CombinedNodeStorage::open(&fence, &path, &[7; 32]).unwrap();
        Storage::store(&store, "k", b"v").await.unwrap();
        scp_sqlite_pools::fence_for_testing(&fence).expect("the fence returns");
        assert!(matches!(
            Storage::store(&store, "k", b"w").await,
            Err(PlatformError::StorageClosed)
        ));
        assert!(matches!(
            Storage::retrieve(&store, "k").await,
            Err(PlatformError::StorageClosed)
        ));
        assert!(matches!(
            BlobStorage::count(&store).await,
            Err(StorageError::Closed)
        ));
    }

    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Creates a deterministic test clock starting at the given timestamp.
    fn test_clock(start: u64) -> (ClockFn, Arc<AtomicU64>) {
        let time = Arc::new(AtomicU64::new(start));
        let time_clone = Arc::clone(&time);
        let clock: ClockFn = Arc::new(move || time_clone.load(Ordering::Relaxed));
        (clock, time)
    }

    /// Creates a `CombinedNodeStorage` in a temporary directory with a test clock.
    fn make_test_storage(dir: &Path, start_time: u64) -> (CombinedNodeStorage, Arc<AtomicU64>) {
        let key = [0u8; 32]; // Test encryption key.
        let (clock, time) = test_clock(start_time);
        let storage = CombinedNodeStorage::open_with_clock(&test_fence(), dir, &key, clock)
            .expect("failed to create test storage");
        (storage, time)
    }

    /// The constructor's own connection serves nothing from `SQLite`'s
    /// lookaside pool after its key statement and an insert with bound values
    /// (spec §17.6, `SQLCipher` configuration).
    #[test]
    fn connection_serves_nothing_from_lookaside() {
        let dir = tempfile::tempdir().expect("tempdir should succeed");
        let storage = CombinedNodeStorage::open(&test_fence(), dir.path(), &[0xAB; 32])
            .expect("open should succeed");
        let conn = storage
            .conn
            .lock()
            .expect("connection lock should not be poisoned");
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

    fn make_blob_id(data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        out
    }

    // -----------------------------------------------------------------------
    // Storage trait tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn kv_store_and_retrieve_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "key1", b"value1").await.unwrap();
        let result = Storage::retrieve(&storage, "key1").await.unwrap();
        assert_eq!(result, Some(b"value1".to_vec()));
    }

    #[tokio::test]
    async fn kv_retrieve_nonexistent_returns_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let result = Storage::retrieve(&storage, "missing").await.unwrap();
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn kv_store_overwrites_existing_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "key", b"first").await.unwrap();
        Storage::store(&storage, "key", b"second").await.unwrap();
        let result = Storage::retrieve(&storage, "key").await.unwrap();
        assert_eq!(result, Some(b"second".to_vec()));
    }

    #[tokio::test]
    async fn kv_delete_removes_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "key", b"value").await.unwrap();
        Storage::delete(&storage, "key").await.unwrap();
        let result = Storage::retrieve(&storage, "key").await.unwrap();
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn kv_delete_nonexistent_is_noop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::delete(&storage, "nonexistent").await.unwrap();
    }

    #[tokio::test]
    async fn kv_list_keys_prefix_sorted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "prefix/c", b"").await.unwrap();
        Storage::store(&storage, "prefix/a", b"").await.unwrap();
        Storage::store(&storage, "prefix/b", b"").await.unwrap();
        Storage::store(&storage, "other/x", b"").await.unwrap();

        let keys = Storage::list_keys(&storage, "prefix/").await.unwrap();
        assert_eq!(keys, vec!["prefix/a", "prefix/b", "prefix/c"]);
    }

    #[tokio::test]
    async fn kv_list_keys_empty_prefix_returns_all_sorted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "b", b"").await.unwrap();
        Storage::store(&storage, "a", b"").await.unwrap();

        let keys = Storage::list_keys(&storage, "").await.unwrap();
        assert_eq!(keys, vec!["a", "b"]);
    }

    #[tokio::test]
    async fn kv_list_keys_no_matches_returns_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "foo", b"").await.unwrap();
        let keys = Storage::list_keys(&storage, "bar").await.unwrap();
        assert_eq!(keys, [] as [String; 0]);
    }

    #[tokio::test]
    async fn kv_delete_prefix_removes_matching() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "ctx/a", b"1").await.unwrap();
        Storage::store(&storage, "ctx/b", b"2").await.unwrap();
        Storage::store(&storage, "ctx/c", b"3").await.unwrap();
        Storage::store(&storage, "other/d", b"4").await.unwrap();

        let deleted = Storage::delete_prefix(&storage, "ctx/").await.unwrap();
        assert_eq!(deleted, 3);

        assert_eq!(Storage::retrieve(&storage, "ctx/a").await.unwrap(), None);
        assert_eq!(Storage::retrieve(&storage, "ctx/b").await.unwrap(), None);
        assert_eq!(Storage::retrieve(&storage, "ctx/c").await.unwrap(), None);
        assert_eq!(
            Storage::retrieve(&storage, "other/d").await.unwrap(),
            Some(b"4".to_vec())
        );
    }

    #[tokio::test]
    async fn kv_delete_prefix_no_matches_returns_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "foo", b"bar").await.unwrap();
        let deleted = Storage::delete_prefix(&storage, "zzz").await.unwrap();
        assert_eq!(deleted, 0);
    }

    #[tokio::test]
    async fn kv_exists_returns_true_for_stored_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "key", b"value").await.unwrap();
        assert!(Storage::exists(&storage, "key").await.unwrap());
    }

    #[tokio::test]
    async fn kv_exists_returns_false_for_missing_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        assert!(!Storage::exists(&storage, "missing").await.unwrap());
    }

    #[tokio::test]
    async fn kv_exists_returns_false_after_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "key", b"value").await.unwrap();
        Storage::delete(&storage, "key").await.unwrap();
        assert!(!Storage::exists(&storage, "key").await.unwrap());
    }

    #[tokio::test]
    async fn kv_store_empty_value_succeeds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        Storage::store(&storage, "empty", b"").await.unwrap();
        let result = Storage::retrieve(&storage, "empty").await.unwrap();
        assert_eq!(result, Some(vec![]));
    }

    // -----------------------------------------------------------------------
    // BlobStorage trait tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn blob_store_and_get_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let blob_data = vec![1, 2, 3, 4];
        let blob_id = make_blob_id(&blob_data);

        let stored = BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            blob_data.clone(),
        )
        .await
        .unwrap();

        assert_eq!(stored.blob_id, blob_id);
        assert_eq!(stored.routing_id, routing_id);
        assert_eq!(stored.blob, blob_data);
        assert_eq!(stored.lifetime, StoredLifetime::Ttl(3600));
        assert_eq!(stored.stored_at, 1_000_000);

        let retrieved = storage.get(&blob_id).await.unwrap().unwrap();
        assert_eq!(retrieved.blob, blob_data);
        assert_eq!(retrieved.blob_id, blob_id);
    }

    #[tokio::test]
    async fn blob_get_nonexistent_returns_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let blob_id = [0xFF; 32];
        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn blob_delete_removes_blob() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let blob_data = vec![5, 6, 7];
        let blob_id = make_blob_id(&blob_data);

        BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            blob_data,
        )
        .await
        .unwrap();

        let deleted = BlobStorage::delete(&storage, &blob_id).await.unwrap();
        assert!(deleted);

        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn blob_delete_nonexistent_returns_false() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let blob_id = [0xFF; 32];
        let deleted = BlobStorage::delete(&storage, &blob_id).await.unwrap();
        assert!(!deleted);
    }

    #[tokio::test]
    async fn blob_query_returns_blobs_for_routing_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];

        for i in 0u8..5 {
            // Advance clock by 1 second between stores so each gets a distinct stored_at.
            time.store(1_000_000 + u64::from(i), Ordering::Relaxed);
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            BlobStorage::store(
                &storage,
                routing_id,
                blob_id,
                None,
                StoredLifetime::Ttl(3600),
                data,
            )
            .await
            .unwrap();
        }

        let results = storage
            .query(
                &routing_id,
                crate::native::storage::QueryCursor::All,
                crate::native::storage::LifetimeFilter::Any,
                100,
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 5);
    }

    #[tokio::test]
    async fn blob_query_respects_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xBB; 32];

        for i in 0u8..10 {
            time.store(1_000_000 + u64::from(i), Ordering::Relaxed);
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            BlobStorage::store(
                &storage,
                routing_id,
                blob_id,
                None,
                StoredLifetime::Ttl(3600),
                data,
            )
            .await
            .unwrap();
        }

        let results = storage
            .query(
                &routing_id,
                crate::native::storage::QueryCursor::All,
                crate::native::storage::LifetimeFilter::Any,
                3,
            )
            .await
            .unwrap();
        assert_eq!(results.len(), 3);
    }

    #[tokio::test]
    async fn blob_query_returns_oldest_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xCC; 32];

        for i in 0u8..3 {
            time.store(1_000_000 + u64::from(i), Ordering::Relaxed);
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            BlobStorage::store(
                &storage,
                routing_id,
                blob_id,
                None,
                StoredLifetime::Ttl(3600),
                data,
            )
            .await
            .unwrap();
        }

        let results = storage
            .query(
                &routing_id,
                crate::native::storage::QueryCursor::All,
                crate::native::storage::LifetimeFilter::Any,
                100,
            )
            .await
            .unwrap();
        for window in results.windows(2) {
            assert!(window[0].stored_at <= window[1].stored_at);
        }
    }

    #[tokio::test]
    async fn blob_query_different_routing_id_returns_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id_a = [0xAA; 32];
        let routing_id_b = [0xBB; 32];

        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);
        BlobStorage::store(
            &storage,
            routing_id_a,
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            data,
        )
        .await
        .unwrap();

        let results = storage
            .query(
                &routing_id_b,
                crate::native::storage::QueryCursor::All,
                crate::native::storage::LifetimeFilter::Any,
                100,
            )
            .await
            .unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn blob_store_with_recipient_hint_preserves_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let hint = [0xBB; 32];
        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);

        let stored = BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            Some(hint),
            StoredLifetime::Ttl(3600),
            data,
        )
        .await
        .unwrap();
        assert_eq!(stored.recipient_hint, Some(hint));

        let retrieved = storage.get(&blob_id).await.unwrap().unwrap();
        assert_eq!(retrieved.recipient_hint, Some(hint));
    }

    #[tokio::test]
    async fn blob_purge_expired_removes_old_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);

        // Store with TTL of 100 seconds.
        BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(100),
            data,
        )
        .await
        .unwrap();

        // Advance clock past expiry.
        time.store(1_000_101, Ordering::Relaxed);

        let purged = storage.purge_expired().await.unwrap();
        assert_eq!(purged, 1);

        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn blob_purge_expired_does_not_remove_active_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let data = vec![4, 5, 6];
        let blob_id = make_blob_id(&data);

        BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            data,
        )
        .await
        .unwrap();

        let purged = storage.purge_expired().await.unwrap();
        assert_eq!(purged, 0);

        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_some());
    }

    #[tokio::test]
    async fn blob_get_expired_returns_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, time) = make_test_storage(dir.path(), 1_000_000);

        let routing_id = [0xAA; 32];
        let data = vec![7, 8, 9];
        let blob_id = make_blob_id(&data);

        BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(100),
            data,
        )
        .await
        .unwrap();

        // Advance clock past expiry.
        time.store(1_000_101, Ordering::Relaxed);

        // get should filter out expired blobs.
        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    // -----------------------------------------------------------------------
    // Combined: both tables coexist in one database
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn combined_kv_and_blobs_coexist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (storage, _time) = make_test_storage(dir.path(), 1_000_000);

        // Store KV data.
        Storage::store(&storage, "client/state", b"hello")
            .await
            .unwrap();

        // Store blob data.
        let routing_id = [0xDD; 32];
        let blob_data = vec![42; 100];
        let blob_id = make_blob_id(&blob_data);
        BlobStorage::store(
            &storage,
            routing_id,
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            blob_data.clone(),
        )
        .await
        .unwrap();

        // Both should be retrievable independently.
        assert_eq!(
            Storage::retrieve(&storage, "client/state").await.unwrap(),
            Some(b"hello".to_vec())
        );
        let blob = storage.get(&blob_id).await.unwrap().unwrap();
        assert_eq!(blob.blob, blob_data);
    }

    #[tokio::test]
    async fn one_directory_complete_node_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = [0u8; 32];

        // Create storage, write data, drop it.
        {
            let (clock, _time) = test_clock(1_000_000);
            let storage =
                CombinedNodeStorage::open_with_clock(&test_fence(), dir.path(), &key, clock)
                    .expect("create storage");
            Storage::store(&storage, "identity/did", b"did:dht:test")
                .await
                .unwrap();
            let routing_id = [0xEE; 32];
            let blob_data = vec![99; 50];
            let blob_id = make_blob_id(&blob_data);
            BlobStorage::store(
                &storage,
                routing_id,
                blob_id,
                None,
                StoredLifetime::Ttl(86400),
                blob_data,
            )
            .await
            .unwrap();
        }

        // Re-open from same directory — data should survive.
        {
            let (clock, _time) = test_clock(1_000_000);
            let storage =
                CombinedNodeStorage::open_with_clock(&test_fence(), dir.path(), &key, clock)
                    .expect("reopen storage");
            let did = Storage::retrieve(&storage, "identity/did").await.unwrap();
            assert_eq!(did, Some(b"did:dht:test".to_vec()));

            let blob_data = vec![99; 50];
            let blob_id = make_blob_id(&blob_data);
            let blob = storage.get(&blob_id).await.unwrap();
            assert!(blob.is_some());
            assert_eq!(blob.unwrap().blob, blob_data);
        }
    }

    // -----------------------------------------------------------------------
    // Prefix successor helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn prefix_successor_normal_ascii() {
        assert_eq!(prefix_successor("abc"), Some("abd".to_string()));
        assert_eq!(prefix_successor("prefix/"), Some("prefix0".to_string()));
    }

    #[test]
    fn prefix_successor_empty_returns_none() {
        assert_eq!(prefix_successor(""), None);
    }
}
