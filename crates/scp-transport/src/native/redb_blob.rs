//! redb-backed blob storage for the SCP native relay.
//!
//! Implements [`BlobStorage`] using redb (pure Rust B-tree database). Three
//! tables: `blobs` (`blob_id` -> serialized `StoredBlob`), `routing`
//! (multimap: `routing_id` -> `blob_id` set) and `claims` (`blob_id` -> the
//! blob's delete claims, ADR-004 operation 1). TTL enforcement via periodic
//! scan of the blobs table.
//!
//! Gated behind the `redb-blob` feature flag.
//!
//! See spec section 17.7 (`RedbBlobStore`) in
//! `.docs/specs/17-persistence-and-storage.md`.

use std::path::Path;
use std::sync::Arc;

use redb::{
    Database, MultimapTableDefinition, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::storage::{
    BlobStorage, ClaimRedemption, ClockFn, LifetimeFilter, MAX_DELETE_CLAIMS, QueryCursor,
    StorageError, StoredBlob, StoredLifetime, system_clock,
};

/// Table: `blob_id` (32 bytes) -> `MessagePack`-serialized [`SerializedBlob`].
const BLOBS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blobs");

/// Multimap table: `routing_id` (32 bytes) -> set of `blob_id` (32 bytes).
const ROUTING_TABLE: MultimapTableDefinition<&[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("routing");

/// Table: `blob_id` (32 bytes) -> the blob's delete claims, the 32-byte
/// `delete_token_hash`es concatenated in the order they were added. Every
/// write that stores, deletes or purges a blob removes its entry in the same
/// transaction, so a claim lives exactly as long as the row it was added to.
const CLAIMS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("claims");

fn redb_error(op: &str, e: impl std::fmt::Display) -> StorageError {
    StorageError::Internal(format!("redb {op}: {e}"))
}

/// Internal serializable representation of a stored blob.
///
/// Stored as `MessagePack` in the blobs table. Fields mirror [`StoredBlob`]
/// plus `expires_at` for TTL enforcement. A retained record has no
/// `blob_ttl` and no `expires_at`, and carries its `admission` counter and
/// its `branches` mark; a TTL blob carries no counter and a mark of 0. The body is borrowed from the table's value, so
/// reading a blob's metadata copies no body.
#[derive(Debug, Serialize, Deserialize)]
struct SerializedBlob<'a> {
    routing_id: [u8; 32],
    blob_id: [u8; 32],
    recipient_hint: Option<[u8; 32]>,
    blob_ttl: Option<u32>,
    admission: Option<u64>,
    branches: u16,
    stored_at: u64,
    expires_at: Option<u64>,
    #[serde(borrow)]
    blob: &'a serde_bytes::Bytes,
}

/// Decodes a blobs-table value.
fn decode(value: &[u8]) -> Result<SerializedBlob<'_>, StorageError> {
    rmp_serde::from_slice(value).map_err(|e| StorageError::Internal(format!("msgpack decode: {e}")))
}

impl SerializedBlob<'_> {
    /// The stored lifetime its `blob_ttl`, `admission` and `branches` read
    /// back as.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] for an entry carrying both or neither.
    fn lifetime(&self) -> Result<StoredLifetime, StorageError> {
        StoredLifetime::from_columns(self.blob_ttl, self.admission, self.branches)
    }

    /// Converts to a [`StoredBlob`], copying the body.
    ///
    /// `recipient_hint` is `Option<[u8; 32]>` in both types, so no manual
    /// conversion is needed — serde validates the length at deserialization
    /// time.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] for an entry whose lifetime does not read.
    fn to_stored_blob(&self) -> Result<StoredBlob, StorageError> {
        Ok(StoredBlob {
            routing_id: self.routing_id,
            blob_id: self.blob_id,
            recipient_hint: self.recipient_hint,
            lifetime: self.lifetime()?,
            stored_at: self.stored_at,
            blob: self.blob.to_vec(),
        })
    }

    /// Whether the blob has expired at `now`; a retained blob never does.
    fn expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|expires_at| expires_at <= now)
    }
}

/// redb-backed blob storage for relay-side encrypted message blobs.
///
/// Uses two redb tables per spec section 17.7:
/// - `blobs: Table<&[u8; 32], &[u8]>` -- `blob_id` -> serialized blob
/// - `routing: MultimapTable<&[u8; 32], &[u8; 32]>` -- `routing_id` -> `blob_id` set
///
/// TTL enforcement via periodic scan (redb does not support secondary
/// indexes natively).
#[derive(Clone)]
pub struct RedbBlobStore {
    db: Arc<Mutex<Database>>,
    clock: ClockFn,
}

impl std::fmt::Debug for RedbBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbBlobStore")
            .field("clock", &"<fn>")
            .finish()
    }
}

impl RedbBlobStore {
    /// Opens (or creates) a redb blob store at the given file path.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_clock(path, system_clock())
    }

    /// Opens a redb blob store with a controllable clock.
    ///
    /// Used by conformance tests for deterministic TTL testing.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be opened.
    pub fn open_with_clock(path: &Path, clock: ClockFn) -> Result<Self, StorageError> {
        let db = Database::create(path)
            .map_err(|e| StorageError::Internal(format!("redb create: {e}")))?;
        Self::init_tables(db, clock)
    }

    /// Creates a temporary redb blob store (useful for testing without
    /// persistent filesystem state).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be created.
    pub fn temporary() -> Result<Self, StorageError> {
        Self::temporary_with_clock(system_clock())
    }

    /// Creates a temporary redb blob store with a controllable clock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Internal`] if the database cannot be created.
    pub fn temporary_with_clock(clock: ClockFn) -> Result<Self, StorageError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| StorageError::Internal(format!("redb create: {e}")))?;
        Self::init_tables(db, clock)
    }

    /// Initializes the database by opening a write transaction that touches
    /// both table definitions, ensuring they exist.
    fn init_tables(db: Database, clock: ClockFn) -> Result<Self, StorageError> {
        // Open a write transaction to create tables if they don't exist.
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Internal(format!("redb begin_write: {e}")))?;
        {
            let _blobs = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
            let _routing = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open routing: {e}")))?;
            let _claims = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Internal(format!("redb commit: {e}")))?;

        Ok(Self {
            db: Arc::new(Mutex::new(db)),
            clock,
        })
    }
}

#[allow(clippy::significant_drop_tightening)]
#[async_trait::async_trait]
impl BlobStorage for RedbBlobStore {
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError> {
        let stored_at = (self.clock)();

        let entry = SerializedBlob {
            routing_id,
            blob_id,
            recipient_hint,
            blob_ttl: lifetime.ttl(),
            admission: lifetime.admission(),
            branches: lifetime.branches(),
            stored_at,
            expires_at: lifetime.expires_at(stored_at),
            blob: serde_bytes::Bytes::new(&blob),
        };

        let serialized = rmp_serde::to_vec(&entry)
            .map_err(|e| StorageError::Internal(format!("msgpack encode: {e}")))?;

        let db = self.db.lock().await;
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Internal(format!("redb begin_write: {e}")))?;
        {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
            // An overwrite at another routing id leaves no index entry of the
            // blob it replaces (spec §17.7).
            let replaced = blobs_table
                .get(&blob_id)
                .map_err(|e| StorageError::Internal(format!("redb get: {e}")))?
                .map(|value| decode(value.value()).map(|entry| entry.routing_id))
                .transpose()?;
            blobs_table
                .insert(&blob_id, serialized.as_slice())
                .map_err(|e| StorageError::Internal(format!("redb insert blob: {e}")))?;

            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open routing: {e}")))?;
            if let Some(previous) = replaced.filter(|previous| *previous != routing_id) {
                routing_table
                    .remove(&previous, &blob_id)
                    .map_err(|e| StorageError::Internal(format!("redb remove routing: {e}")))?;
            }
            routing_table
                .insert(&routing_id, &blob_id)
                .map_err(|e| StorageError::Internal(format!("redb insert routing: {e}")))?;

            // The row this store writes holds no claim.
            write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?
                .remove(&blob_id)
                .map_err(|e| redb_error("remove claims", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Internal(format!("redb commit: {e}")))?;

        Ok(StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime,
            stored_at,
            blob,
        })
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        let read_txn = db
            .begin_read()
            .map_err(|e| StorageError::Internal(format!("redb begin_read: {e}")))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;

        let Some(value) = blobs_table
            .get(blob_id)
            .map_err(|e| StorageError::Internal(format!("redb get: {e}")))?
        else {
            return Ok(None);
        };

        let entry = decode(value.value())?;

        if entry.expired(now) {
            return Ok(None);
        }

        entry.to_stored_blob().map(Some)
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        let read_txn = db
            .begin_read()
            .map_err(|e| StorageError::Internal(format!("redb begin_read: {e}")))?;

        let routing_table = read_txn
            .open_multimap_table(ROUTING_TABLE)
            .map_err(|e| StorageError::Internal(format!("redb open routing: {e}")))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;

        // Collect all blob_ids for this routing_id.
        let blob_ids_iter = routing_table
            .get(routing_id)
            .map_err(|e| StorageError::Internal(format!("redb routing get: {e}")))?;

        // Pass one reads metadata only: the (`stored_at`, `blob_id`) of every
        // live entry at the routing id the filter and cursor admit.
        let mut candidates = Vec::new();
        for result in blob_ids_iter {
            let bid_guard =
                result.map_err(|e| StorageError::Internal(format!("redb routing iter: {e}")))?;
            let bid = *bid_guard.value();

            if let Some(value) = blobs_table
                .get(&bid)
                .map_err(|e| StorageError::Internal(format!("redb get blob: {e}")))?
            {
                let entry = decode(value.value())?;
                if entry.routing_id != *routing_id
                    || entry.expired(now)
                    || !filter.admits(entry.lifetime()?)
                    || !cursor.admits(entry.stored_at, &entry.blob_id)
                {
                    continue;
                }
                candidates.push((entry.stored_at, entry.blob_id));
            }
        }
        candidates.sort_unstable();
        candidates.truncate(usize::try_from(limit).unwrap_or(usize::MAX));

        // Pass two copies the bodies the limit keeps.
        let mut results = Vec::with_capacity(candidates.len());
        for (_, bid) in candidates {
            let value = blobs_table
                .get(&bid)
                .map_err(|e| StorageError::Internal(format!("redb get blob: {e}")))?
                .ok_or_else(|| {
                    StorageError::Internal(
                        "redb blob vanished inside a read transaction".to_owned(),
                    )
                })?;
            results.push(decode(value.value())?.to_stored_blob()?);
        }
        Ok(results)
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        let db = self.db.lock().await;

        // First, read the blob to get its routing_id for index cleanup.
        let routing_id = {
            let read_txn = db
                .begin_read()
                .map_err(|e| StorageError::Internal(format!("redb begin_read: {e}")))?;
            let blobs_table = read_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;

            let Some(value) = blobs_table
                .get(blob_id)
                .map_err(|e| StorageError::Internal(format!("redb get: {e}")))?
            else {
                return Ok(false);
            };

            decode(value.value())?.routing_id
        };

        // Delete from both tables in a single write transaction.
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Internal(format!("redb begin_write: {e}")))?;
        {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
            blobs_table
                .remove(blob_id)
                .map_err(|e| StorageError::Internal(format!("redb remove blob: {e}")))?;

            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open routing: {e}")))?;
            routing_table
                .remove(&routing_id, blob_id)
                .map_err(|e| StorageError::Internal(format!("redb remove routing: {e}")))?;
            write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?
                .remove(blob_id)
                .map_err(|e| redb_error("remove claims", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Internal(format!("redb commit: {e}")))?;

        Ok(true)
    }

    async fn add_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: [u8; 32],
    ) -> Result<bool, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        // The check and the write share one write transaction, and redb
        // admits one writer at a time, so no other claim change lands
        // between them.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        {
            let blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let Some(value) = blobs_table.get(blob_id).map_err(|e| redb_error("get", e))? else {
                return Ok(false);
            };
            let entry = decode(value.value())?;
            if entry.expired(now) || entry.lifetime()?.is_retained() {
                return Ok(false);
            }
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            let mut held = claims_table
                .get(blob_id)
                .map_err(|e| redb_error("get claims", e))?
                .map(|value| value.value().to_vec())
                .unwrap_or_default();
            let claims = super::storage::split_delete_claims(&held)?;
            if claims.len() >= MAX_DELETE_CLAIMS || claims.contains(&claim) {
                return Ok(false);
            }
            held.extend_from_slice(&claim);
            claims_table
                .insert(blob_id, held.as_slice())
                .map_err(|e| redb_error("insert claims", e))?;
        }
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(true)
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        // One write transaction checks the claim, removes it, and deletes the
        // blob with its last claim.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let redemption = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let routing_id = {
                let Some(value) = blobs_table.get(blob_id).map_err(|e| redb_error("get", e))?
                else {
                    return Ok(ClaimRedemption::NoMatch);
                };
                let entry = decode(value.value())?;
                if entry.expired(now) || entry.lifetime()?.is_retained() {
                    return Ok(ClaimRedemption::NoMatch);
                }
                entry.routing_id
            };
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            let mut claims = match claims_table
                .get(blob_id)
                .map_err(|e| redb_error("get claims", e))?
            {
                Some(value) => super::storage::split_delete_claims(value.value())?,
                None => return Ok(ClaimRedemption::NoMatch),
            };
            let Some(at) = claims.iter().position(|held| held == claim) else {
                return Ok(ClaimRedemption::NoMatch);
            };
            claims.remove(at);
            if claims.is_empty() {
                claims_table
                    .remove(blob_id)
                    .map_err(|e| redb_error("remove claims", e))?;
                blobs_table
                    .remove(blob_id)
                    .map_err(|e| redb_error("remove blob", e))?;
                write_txn
                    .open_multimap_table(ROUTING_TABLE)
                    .map_err(|e| redb_error("open routing", e))?
                    .remove(&routing_id, blob_id)
                    .map_err(|e| redb_error("remove routing", e))?;
                ClaimRedemption::Deleted
            } else {
                claims_table
                    .insert(blob_id, claims.concat().as_slice())
                    .map_err(|e| redb_error("insert claims", e))?;
                ClaimRedemption::Removed
            }
        };
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(redemption)
    }

    async fn delete_claims(&self, blob_id: &[u8; 32]) -> Result<Vec<[u8; 32]>, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        let read_txn = db.begin_read().map_err(|e| redb_error("begin_read", e))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| redb_error("open blobs", e))?;
        let Some(value) = blobs_table.get(blob_id).map_err(|e| redb_error("get", e))? else {
            return Ok(Vec::new());
        };
        if decode(value.value())?.expired(now) {
            return Ok(Vec::new());
        }
        let claims_table = read_txn
            .open_table(CLAIMS_TABLE)
            .map_err(|e| redb_error("open claims", e))?;
        claims_table
            .get(blob_id)
            .map_err(|e| redb_error("get claims", e))?
            .map_or_else(
                || Ok(Vec::new()),
                |value| super::storage::split_delete_claims(value.value()),
            )
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        let db = self.db.lock().await;
        // The read and the rewrite share one write transaction, so no other
        // write lands between them.
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Internal(format!("redb begin_write: {e}")))?;
        let rewritten = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
            let serialized = {
                let Some(value) = blobs_table
                    .get(blob_id)
                    .map_err(|e| StorageError::Internal(format!("redb get: {e}")))?
                else {
                    return Ok(false);
                };
                let mut entry = decode(value.value())?;
                if !entry.lifetime()?.is_retained() {
                    return Ok(false);
                }
                entry.branches = branches;
                rmp_serde::to_vec(&entry)
                    .map_err(|e| StorageError::Internal(format!("msgpack encode: {e}")))?
            };
            blobs_table
                .insert(blob_id, serialized.as_slice())
                .map_err(|e| StorageError::Internal(format!("redb insert blob: {e}")))?;
            true
        };
        write_txn
            .commit()
            .map_err(|e| StorageError::Internal(format!("redb commit: {e}")))?;
        Ok(rewritten)
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;

        // Phase 1: Identify expired blob_ids by scanning the blobs table.
        let expired: Vec<([u8; 32], [u8; 32])> = {
            let read_txn = db
                .begin_read()
                .map_err(|e| StorageError::Internal(format!("redb begin_read: {e}")))?;
            let blobs_table = read_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;

            let mut expired_entries = Vec::new();
            let iter = blobs_table
                .iter()
                .map_err(|e| StorageError::Internal(format!("redb iter: {e}")))?;

            for result in iter {
                let (key, value) =
                    result.map_err(|e| StorageError::Internal(format!("redb iter entry: {e}")))?;
                let entry = decode(value.value())?;

                if entry.expired(now) {
                    expired_entries.push((*key.value(), entry.routing_id));
                }
            }
            expired_entries
        };

        if expired.is_empty() {
            return Ok(0);
        }

        let count = expired.len();

        // Phase 2: Remove expired entries in a single write transaction.
        let write_txn = db
            .begin_write()
            .map_err(|e| StorageError::Internal(format!("redb begin_write: {e}")))?;
        {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| StorageError::Internal(format!("redb open routing: {e}")))?;

            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;

            for (blob_id, routing_id) in &expired {
                blobs_table
                    .remove(blob_id)
                    .map_err(|e| StorageError::Internal(format!("redb remove blob: {e}")))?;
                claims_table
                    .remove(blob_id)
                    .map_err(|e| redb_error("remove claims", e))?;
                routing_table
                    .remove(routing_id, blob_id)
                    .map_err(|e| StorageError::Internal(format!("redb remove routing: {e}")))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| StorageError::Internal(format!("redb commit: {e}")))?;

        Ok(count)
    }

    async fn count(&self) -> Result<usize, StorageError> {
        let db = self.db.lock().await;
        let read_txn = db
            .begin_read()
            .map_err(|e| StorageError::Internal(format!("redb begin_read: {e}")))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StorageError::Internal(format!("redb open blobs: {e}")))?;
        let len = blobs_table
            .len()
            .map_err(|e| StorageError::Internal(format!("redb len: {e}")))?;
        #[allow(clippy::cast_possible_truncation)]
        Ok(len as usize)
    }
}
