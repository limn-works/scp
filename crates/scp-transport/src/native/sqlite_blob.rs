//! `SQLite`-backed blob storage for the SCP native relay.
//!
//! Implements [`BlobStorage`] on a `SQLCipher` connection from `scp-sqlite-pools`. Schema
//! matches spec section 17.7 (`SqliteBlobStore` Schema): blobs table `WITHOUT
//! ROWID`, routing index, and expiry index. WAL mode is enabled for concurrent
//! reader/writer access.
//!
//! Gated behind the `sqlite-blob` feature flag.
//!
//! See spec section 17.7 in `.docs/specs/17-persistence-and-storage.md`.

use std::path::Path;
use std::sync::Arc;

use scp_sqlite_pools::{
    AtRest, ConnectionFence, ConnectionGuard, GuardedConnection, Location, OpenConfig,
};

use super::sql_blob;
use super::storage::{
    BlobStorage, ClaimRedemption, ClaimedStore, ClockFn, LifetimeFilter, QueryCursor, StorageError,
    StoredBlob, StoredLifetime, system_clock,
};

/// `SQLite`-backed blob storage for relay-side encrypted message blobs.
///
/// No at-rest encryption is applied because relay blob stores contain
/// already-encrypted data (MLS ciphertexts or broadcast AES-256-GCM
/// payloads). Operators who want at-rest encryption can use
/// filesystem-level encryption (e.g., LUKS, `FileVault`).
///
/// Schema per spec section 17.7:
///
/// ```sql
/// CREATE TABLE blobs (
///     routing_id BLOB NOT NULL,
///     blob_id BLOB NOT NULL,
///     recipient_hint BLOB,
///     blob_ttl INTEGER,          -- NULL: a retained record
///     admission INTEGER,         -- a retained record's admission counter; NULL on a TTL blob
///     branches INTEGER NOT NULL DEFAULT 0, -- a retained record's branch mark; 0 on a TTL blob
///     stored_at INTEGER NOT NULL,
///     expires_at INTEGER,        -- NULL: never expires
///     blob BLOB NOT NULL,
///     delete_claims BLOB NOT NULL DEFAULT x'', -- a TTL row's delete claims, 32 bytes each, in order added
///     PRIMARY KEY (routing_id, blob_id) -- the same bytes at two routing ids are two rows
/// ) WITHOUT ROWID;
///
/// CREATE INDEX idx_blob ON blobs (blob_id);
/// CREATE INDEX idx_routing ON blobs (routing_id, stored_at, blob_id);
/// CREATE INDEX idx_expiry ON blobs (expires_at);
/// ```
///
/// WAL mode is enabled for concurrent reader/writer access.
///
/// Every operation first waits on the store's async gate, so concurrent tasks
/// queue without blocking a runtime worker on the connection's lock.
#[derive(Clone)]
pub struct SqliteBlobStore {
    /// Serializes the operations of this store and its clones before they
    /// take the connection's lock.
    gate: Arc<tokio::sync::Mutex<()>>,
    conn: Arc<GuardedConnection>,
    clock: ClockFn,
}

impl std::fmt::Debug for SqliteBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteBlobStore")
            .field("clock", &"<fn>")
            .finish()
    }
}

impl SqliteBlobStore {
    /// Opens (or creates) an `SQLite` blob store at the given file path, with
    /// its connection tracked by `fence`, which fences it at process exit
    /// (spec §17.6, Connections at Process Exit).
    ///
    /// The database is created with WAL mode and the required schema if it
    /// does not already exist.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened or
    /// the schema cannot be applied, or once `fence`'s exit fence has begun.
    pub fn open(fence: &ConnectionFence, path: &Path) -> Result<Self, StorageError> {
        Self::open_with_clock(fence, path, system_clock())
    }

    /// Opens an `SQLite` blob store with a controllable clock.
    ///
    /// Used by conformance tests for deterministic TTL testing.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened.
    pub fn open_with_clock(
        fence: &ConnectionFence,
        path: &Path,
        clock: ClockFn,
    ) -> Result<Self, StorageError> {
        Self::open_location(fence, Location::File(path), clock)
    }

    /// Creates an in-memory `SQLite` blob store (useful for testing without
    /// filesystem state).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened.
    pub fn in_memory(fence: &ConnectionFence) -> Result<Self, StorageError> {
        Self::in_memory_with_clock(fence, system_clock())
    }

    /// Creates an in-memory `SQLite` blob store with a controllable clock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened.
    pub fn in_memory_with_clock(
        fence: &ConnectionFence,
        clock: ClockFn,
    ) -> Result<Self, StorageError> {
        Self::open_location(fence, Location::Memory, clock)
    }

    /// Opens `location` unkeyed under `fence`, then sets WAL mode and the
    /// schema.
    fn open_location(
        fence: &ConnectionFence,
        location: Location<'_>,
        clock: ClockFn,
    ) -> Result<Self, StorageError> {
        // The open refuses unless SQLite's reuse paths are off and turns
        // memory security on and reads it back before this constructor's first
        // statement that reads a page (spec §17.6, `SQLCipher` configuration).
        // The store is unkeyed: it holds MLS ciphertexts and broadcast
        // payloads already encrypted.
        let guarded = scp_sqlite_pools::open(OpenConfig {
            fence,
            location,
            at_rest: AtRest::Unkeyed,
        })?;
        let conn = guarded.lock()?;
        // PRAGMA synchronous = NORMAL with WAL mode: the last transaction
        // before a power failure may be lost, but the database will not be
        // corrupted. This is acceptable for relay blob storage because
        // messages can always be retransmitted by senders. The performance
        // benefit (fewer fsyncs) outweighs the minor durability trade-off.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )
        .map_err(|e| StorageError::Internal(format!("sqlite pragma: {e}")))?;

        conn.execute_batch(sql_blob::SCHEMA)
            .map_err(|e| StorageError::Internal(format!("sqlite schema: {e}")))?;
        drop(conn);

        Ok(Self {
            gate: Arc::new(tokio::sync::Mutex::new(())),
            conn: Arc::new(guarded),
            clock,
        })
    }

    /// Takes the connection's lock; it refuses with [`StorageError::Closed`]
    /// once the store's fence has begun. The caller holds the store's gate.
    fn lock_conn(&self) -> Result<ConnectionGuard<'_>, StorageError> {
        Ok(self.conn.lock()?)
    }
}

#[allow(clippy::significant_drop_tightening)]
#[async_trait::async_trait]
impl BlobStorage for SqliteBlobStore {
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
        let _gate = self.gate.lock().await;
        sql_blob::store(&*self.lock_conn()?, stored)
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let _gate = self.gate.lock().await;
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
        let _gate = self.gate.lock().await;
        sql_blob::query(&*self.lock_conn()?, routing_id, cursor, filter, limit, now)
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        let _gate = self.gate.lock().await;
        sql_blob::delete(&*self.lock_conn()?, blob_id)
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        let _gate = self.gate.lock().await;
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
        let _gate = self.gate.lock().await;
        sql_blob::store_claimed(&mut *self.lock_conn()?, stored, claim)
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        let now = (self.clock)();
        let _gate = self.gate.lock().await;
        sql_blob::redeem_delete_claim(&mut *self.lock_conn()?, blob_id, claim, now)
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        let now = (self.clock)();
        let _gate = self.gate.lock().await;
        sql_blob::delete_claims(&*self.lock_conn()?, routing_id, blob_id, now)
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        let now = (self.clock)();
        let _gate = self.gate.lock().await;
        sql_blob::purge_expired(&*self.lock_conn()?, now)
    }

    async fn count(&self) -> Result<usize, StorageError> {
        let _gate = self.gate.lock().await;
        sql_blob::count(&*self.lock_conn()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Once the store's fence has fenced, every operation reports
    /// [`StorageError::Closed`] without running `SQLCipher` code (spec §17.6,
    /// Connections at Process Exit).
    #[tokio::test]
    async fn operations_after_the_exit_fence_report_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let fence = scp_sqlite_pools::ConnectionFence::new()?;
        let store = SqliteBlobStore::in_memory(&fence)?;
        store.count().await?;
        scp_sqlite_pools::fence_for_testing(&fence)?;
        assert!(matches!(store.count().await, Err(StorageError::Closed)));
        assert!(matches!(
            store.get(&[1; 32]).await,
            Err(StorageError::Closed)
        ));
        assert!(matches!(
            store.purge_expired().await,
            Err(StorageError::Closed)
        ));
        Ok(())
    }

    /// While another operation of the store holds its gate and its
    /// connection, a waiting operation parks on the gate instead of blocking
    /// its runtime worker on the connection's lock: the worker's other task,
    /// a 10 ms sleep, finishes first.
    #[test]
    fn a_waiting_operation_parks_on_the_gate() -> Result<(), Box<dyn std::error::Error>> {
        let fence = ConnectionFence::new()?;
        let store = SqliteBlobStore::in_memory(&fence)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let (held, wait_held) = std::sync::mpsc::channel();
        let parked = std::thread::scope(|scope| {
            scope.spawn(|| {
                let _gate = store.gate.blocking_lock();
                let _conn = store.conn.lock();
                let _ = held.send(());
                std::thread::sleep(std::time::Duration::from_millis(300));
            });
            wait_held.recv()?;
            Ok::<_, Box<dyn std::error::Error>>(runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = store.count() => false,
                    () = tokio::time::sleep(std::time::Duration::from_millis(10)) => true,
                }
            }))
        })?;
        assert!(
            parked,
            "the operation blocked its worker on the connection's lock"
        );
        Ok(())
    }

    /// Each constructor's own connection serves nothing from `SQLite`'s
    /// lookaside pool after its pragmas and an insert with bound values
    /// (spec §17.6, `SQLCipher` configuration).
    fn assert_serves_nothing_from_lookaside(
        store: &SqliteBlobStore,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let conn = store.conn.lock()?;
        conn.execute_batch("CREATE TABLE lookaside_probe (k TEXT NOT NULL, v BLOB NOT NULL)")?;
        conn.execute(
            "INSERT INTO lookaside_probe (k, v) VALUES (?1, ?2)",
            scp_sqlite_pools::params!["a-key", vec![0x5A_u8; 64]],
        )?;
        let used = scp_sqlite_pools::lookaside_use(&conn)?;
        drop(conn);
        assert_eq!(
            used,
            scp_sqlite_pools::LookasideUse {
                slots_high_water: 0,
                hits: 0
            },
            "no lookaside slot may hold the key statement or the bound values"
        );
        Ok(())
    }

    #[test]
    fn file_connection_serves_nothing_from_lookaside() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let fence = ConnectionFence::new()?;
        let store = SqliteBlobStore::open(&fence, &dir.path().join("blobs.db"))?;
        assert_serves_nothing_from_lookaside(&store)
    }

    #[test]
    fn in_memory_connection_serves_nothing_from_lookaside() -> Result<(), Box<dyn std::error::Error>>
    {
        let fence = ConnectionFence::new()?;
        let store = SqliteBlobStore::in_memory(&fence)?;
        assert_serves_nothing_from_lookaside(&store)
    }
}
