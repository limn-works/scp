//! redb-backed blob storage for the SCP native relay.
//!
//! Implements [`BlobStorage`] using redb (pure Rust B-tree database). A row
//! is keyed by its `blob_id` and `routing_id` together
//! (`17-persistence-and-storage.md` **Delete claims**). Three tables:
//! `blobs` (`blob_id || routing_id` -> serialized row), `routing` (multimap:
//! `routing_id` -> `blob_id` set) and `claims` (`blob_id || routing_id` ->
//! the row's delete claims, ADR-004 operation 1). The `blob_id` leads the row
//! key, so every operation on one blob range-scans its rows. TTL enforcement
//! via periodic scan of the blobs table.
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
    BlobStorage, ClaimRedemption, ClaimedStore, ClockFn, LifetimeFilter, MAX_DELETE_CLAIMS,
    QueryCursor, StorageError, StoredBlob, StoredLifetime, chosen_row, split_delete_claims,
    system_clock,
};

/// The key of one row: its `blob_id` then its `routing_id`.
type RowKey = [u8; 64];

/// Table: [`RowKey`] -> `MessagePack`-serialized [`SerializedBlob`].
const BLOBS_TABLE: TableDefinition<&RowKey, &[u8]> = TableDefinition::new("blobs");

/// Multimap table: `routing_id` (32 bytes) -> set of `blob_id` (32 bytes),
/// one entry per row.
const ROUTING_TABLE: MultimapTableDefinition<&[u8; 32], &[u8; 32]> =
    MultimapTableDefinition::new("routing");

/// Table: [`RowKey`] -> the row's delete claims, the 32-byte
/// `delete_token_hash`es concatenated in the order they were added. Every
/// write that stores, deletes or purges a row removes its entry in the same
/// transaction, so a claim lives exactly as long as the row it was added to.
const CLAIMS_TABLE: TableDefinition<&RowKey, &[u8]> = TableDefinition::new("claims");

fn redb_error(op: &str, e: impl std::fmt::Display) -> StorageError {
    StorageError::Internal(format!("redb {op}: {e}"))
}

/// The key of the row at (`routing_id`, `blob_id`).
fn row_key(blob_id: &[u8; 32], routing_id: &[u8; 32]) -> RowKey {
    let mut key = [0; 64];
    key[..32].copy_from_slice(blob_id);
    key[32..].copy_from_slice(routing_id);
    key
}

/// The `routing_id` half of a row key.
fn routing_of(key: &RowKey) -> [u8; 32] {
    let mut routing_id = [0; 32];
    routing_id.copy_from_slice(&key[32..]);
    routing_id
}

/// Calls `visit` with the key and the decoded value of every row of
/// `blob_id`, at every routing id, in key order.
fn for_each_row<T>(
    table: &T,
    blob_id: &[u8; 32],
    mut visit: impl FnMut(RowKey, SerializedBlob<'_>) -> Result<(), StorageError>,
) -> Result<(), StorageError>
where
    T: ReadableTable<&'static RowKey, &'static [u8]>,
{
    let low = row_key(blob_id, &[0; 32]);
    let high = row_key(blob_id, &[0xFF; 32]);
    for item in table
        .range::<&RowKey>(&low..=&high)
        .map_err(|e| redb_error("range", e))?
    {
        let (key, value) = item.map_err(|e| redb_error("range entry", e))?;
        visit(*key.value(), decode(value.value())?)?;
    }
    Ok(())
}

/// Internal serializable representation of a stored blob.
///
/// Stored as `MessagePack` in the blobs table. Fields mirror [`StoredBlob`]
/// plus `expires_at` for TTL enforcement. A retained record has no
/// `blob_ttl` and no `expires_at`, and carries its `admission` counter and
/// its `branches` mark; a TTL blob carries no counter and a mark of 0. The
/// body is borrowed from the table's value, so reading a blob's metadata
/// copies no body.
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

/// Encodes a blobs-table value.
fn encode(entry: &SerializedBlob<'_>) -> Result<Vec<u8>, StorageError> {
    rmp_serde::to_vec(entry).map_err(|e| StorageError::Internal(format!("msgpack encode: {e}")))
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
/// Uses three redb tables per spec section 17.7, each row keyed by
/// `blob_id || routing_id`:
/// - `blobs: Table<&[u8; 64], &[u8]>` -- row key -> serialized row
/// - `routing: MultimapTable<&[u8; 32], &[u8; 32]>` -- `routing_id` -> `blob_id` set
/// - `claims: Table<&[u8; 64], &[u8]>` -- row key -> the row's delete claims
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
    /// every table definition, ensuring they exist.
    fn init_tables(db: Database, clock: ClockFn) -> Result<Self, StorageError> {
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        {
            let _blobs = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let _routing = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| redb_error("open routing", e))?;
            let _claims = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
        }
        write_txn.commit().map_err(|e| redb_error("commit", e))?;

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
        let serialized = encode(&SerializedBlob {
            routing_id,
            blob_id,
            recipient_hint,
            blob_ttl: lifetime.ttl(),
            admission: lifetime.admission(),
            branches: lifetime.branches(),
            stored_at,
            expires_at: lifetime.expires_at(stored_at),
            blob: serde_bytes::Bytes::new(&blob),
        })?;
        let key = row_key(&blob_id, &routing_id);

        let db = self.db.lock().await;
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        {
            // The row at this pair alone is replaced; rows of the blob at
            // other routing ids are other keys.
            write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?
                .insert(&key, serialized.as_slice())
                .map_err(|e| redb_error("insert blob", e))?;
            write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| redb_error("open routing", e))?
                .insert(&routing_id, &blob_id)
                .map_err(|e| redb_error("insert routing", e))?;
            // The row this store writes holds no claim.
            write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?
                .remove(&key)
                .map_err(|e| redb_error("remove claims", e))?;
        }
        write_txn.commit().map_err(|e| redb_error("commit", e))?;

        Ok(StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime,
            stored_at,
            blob,
        })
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
        let now = (self.clock)();
        let key = row_key(&blob_id, &routing_id);
        let db = self.db.lock().await;
        // The read of the row at the pair and every write share one write
        // transaction, and redb admits one writer at a time, so no other
        // store or redemption lands between them.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let claimed = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            let held = blobs_table
                .get(&key)
                .map_err(|e| redb_error("get", e))?
                .map(|value| {
                    let entry = decode(value.value())?;
                    if entry.expired(now) {
                        return Ok(None);
                    }
                    Ok::<_, StorageError>(Some(entry.to_stored_blob()?))
                })
                .transpose()?
                .flatten();
            if let Some(row) = held {
                if row.lifetime.is_retained() {
                    return Ok(ClaimedStore::Unclaimable(row));
                }
                let mut claims = claims_table
                    .get(&key)
                    .map_err(|e| redb_error("get claims", e))?
                    .map(|value| value.value().to_vec())
                    .unwrap_or_default();
                let held_claims = split_delete_claims(&claims)?;
                if held_claims.is_empty() {
                    return Ok(ClaimedStore::Unclaimable(row));
                }
                if held_claims.len() >= MAX_DELETE_CLAIMS || held_claims.contains(&claim) {
                    return Ok(ClaimedStore::Unchanged(row));
                }
                claims.extend_from_slice(&claim);
                claims_table
                    .insert(&key, claims.as_slice())
                    .map_err(|e| redb_error("insert claims", e))?;
                ClaimedStore::Added(row)
            } else {
                // No live row at the pair: store one with the one claim,
                // replacing an expired row and its claims.
                let lifetime = StoredLifetime::Ttl(ttl);
                let serialized = encode(&SerializedBlob {
                    routing_id,
                    blob_id,
                    recipient_hint,
                    blob_ttl: lifetime.ttl(),
                    admission: lifetime.admission(),
                    branches: lifetime.branches(),
                    stored_at: now,
                    expires_at: lifetime.expires_at(now),
                    blob: serde_bytes::Bytes::new(&blob),
                })?;
                blobs_table
                    .insert(&key, serialized.as_slice())
                    .map_err(|e| redb_error("insert blob", e))?;
                claims_table
                    .insert(&key, claim.as_slice())
                    .map_err(|e| redb_error("insert claims", e))?;
                write_txn
                    .open_multimap_table(ROUTING_TABLE)
                    .map_err(|e| redb_error("open routing", e))?
                    .insert(&routing_id, &blob_id)
                    .map_err(|e| redb_error("insert routing", e))?;
                ClaimedStore::Stored(StoredBlob {
                    routing_id,
                    blob_id,
                    recipient_hint,
                    lifetime,
                    stored_at: now,
                    blob,
                })
            }
        };
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(claimed)
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        let read_txn = db.begin_read().map_err(|e| redb_error("begin_read", e))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| redb_error("open blobs", e))?;
        let mut live = Vec::new();
        for_each_row(&blobs_table, blob_id, |_, entry| {
            if !entry.expired(now) {
                live.push(entry.to_stored_blob()?);
            }
            Ok(())
        })?;
        Ok(chosen_row(&live).cloned())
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
        let read_txn = db.begin_read().map_err(|e| redb_error("begin_read", e))?;

        let routing_table = read_txn
            .open_multimap_table(ROUTING_TABLE)
            .map_err(|e| redb_error("open routing", e))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| redb_error("open blobs", e))?;

        let blob_ids_iter = routing_table
            .get(routing_id)
            .map_err(|e| redb_error("routing get", e))?;

        // Pass one reads metadata only: the (`stored_at`, `blob_id`) of every
        // live row at the routing id the filter and cursor admit.
        let mut candidates = Vec::new();
        for result in blob_ids_iter {
            let bid = *result.map_err(|e| redb_error("routing iter", e))?.value();
            if let Some(value) = blobs_table
                .get(&row_key(&bid, routing_id))
                .map_err(|e| redb_error("get blob", e))?
            {
                let entry = decode(value.value())?;
                if entry.expired(now)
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
                .get(&row_key(&bid, routing_id))
                .map_err(|e| redb_error("get blob", e))?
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
        // The scan and the removal share one write transaction.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let deleted = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let mut keys = Vec::new();
            for_each_row(&blobs_table, blob_id, |key, _| {
                keys.push(key);
                Ok(())
            })?;
            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| redb_error("open routing", e))?;
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            for key in &keys {
                blobs_table
                    .remove(key)
                    .map_err(|e| redb_error("remove blob", e))?;
                claims_table
                    .remove(key)
                    .map_err(|e| redb_error("remove claims", e))?;
                routing_table
                    .remove(&routing_of(key), blob_id)
                    .map_err(|e| redb_error("remove routing", e))?;
            }
            !keys.is_empty()
        };
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(deleted)
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        // One write transaction checks the claim in every row of the blob,
        // removes it, and deletes each row with its last claim.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let redemption = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let mut live_ttl = Vec::new();
            for_each_row(&blobs_table, blob_id, |key, entry| {
                if !entry.expired(now) && !entry.lifetime()?.is_retained() {
                    live_ttl.push(key);
                }
                Ok(())
            })?;
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| redb_error("open routing", e))?;
            let mut redemption = ClaimRedemption::NoMatch;
            for key in &live_ttl {
                let mut claims = match claims_table
                    .get(key)
                    .map_err(|e| redb_error("get claims", e))?
                {
                    Some(value) => split_delete_claims(value.value())?,
                    None => continue,
                };
                let Some(at) = claims.iter().position(|held| held == claim) else {
                    continue;
                };
                claims.remove(at);
                if claims.is_empty() {
                    claims_table
                        .remove(key)
                        .map_err(|e| redb_error("remove claims", e))?;
                    blobs_table
                        .remove(key)
                        .map_err(|e| redb_error("remove blob", e))?;
                    routing_table
                        .remove(&routing_of(key), blob_id)
                        .map_err(|e| redb_error("remove routing", e))?;
                    redemption = ClaimRedemption::Deleted;
                } else {
                    claims_table
                        .insert(key, claims.concat().as_slice())
                        .map_err(|e| redb_error("insert claims", e))?;
                    if redemption == ClaimRedemption::NoMatch {
                        redemption = ClaimRedemption::Removed;
                    }
                }
            }
            redemption
        };
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(redemption)
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        let now = (self.clock)();
        let key = row_key(blob_id, routing_id);
        let db = self.db.lock().await;
        let read_txn = db.begin_read().map_err(|e| redb_error("begin_read", e))?;
        let blobs_table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| redb_error("open blobs", e))?;
        let Some(value) = blobs_table.get(&key).map_err(|e| redb_error("get", e))? else {
            return Ok(Vec::new());
        };
        if decode(value.value())?.expired(now) {
            return Ok(Vec::new());
        }
        let claims_table = read_txn
            .open_table(CLAIMS_TABLE)
            .map_err(|e| redb_error("open claims", e))?;
        claims_table
            .get(&key)
            .map_err(|e| redb_error("get claims", e))?
            .map_or_else(
                || Ok(Vec::new()),
                |value| split_delete_claims(value.value()),
            )
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        let db = self.db.lock().await;
        // The read and the rewrite share one write transaction, so no other
        // write lands between them.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let rewritten = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let mut retained = Vec::new();
            for_each_row(&blobs_table, blob_id, |key, mut entry| {
                if entry.lifetime()?.is_retained() {
                    entry.branches = branches;
                    retained.push((key, encode(&entry)?));
                }
                Ok(())
            })?;
            for (key, serialized) in &retained {
                blobs_table
                    .insert(key, serialized.as_slice())
                    .map_err(|e| redb_error("insert blob", e))?;
            }
            !retained.is_empty()
        };
        write_txn.commit().map_err(|e| redb_error("commit", e))?;
        Ok(rewritten)
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        let now = (self.clock)();
        let db = self.db.lock().await;
        // The scan and the removal share one write transaction, so a store
        // of the same pair cannot land between them and be purged.
        let write_txn = db.begin_write().map_err(|e| redb_error("begin_write", e))?;
        let count = {
            let mut blobs_table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| redb_error("open blobs", e))?;
            let mut expired: Vec<RowKey> = Vec::new();
            for result in blobs_table.iter().map_err(|e| redb_error("iter", e))? {
                let (key, value) = result.map_err(|e| redb_error("iter entry", e))?;
                if decode(value.value())?.expired(now) {
                    expired.push(*key.value());
                }
            }
            let mut routing_table = write_txn
                .open_multimap_table(ROUTING_TABLE)
                .map_err(|e| redb_error("open routing", e))?;
            let mut claims_table = write_txn
                .open_table(CLAIMS_TABLE)
                .map_err(|e| redb_error("open claims", e))?;
            for key in &expired {
                let mut blob_id = [0; 32];
                blob_id.copy_from_slice(&key[..32]);
                blobs_table
                    .remove(key)
                    .map_err(|e| redb_error("remove blob", e))?;
                claims_table
                    .remove(key)
                    .map_err(|e| redb_error("remove claims", e))?;
                routing_table
                    .remove(&routing_of(key), &blob_id)
                    .map_err(|e| redb_error("remove routing", e))?;
            }
            expired.len()
        };
        if count == 0 {
            write_txn.abort().map_err(|e| redb_error("abort", e))?;
        } else {
            write_txn.commit().map_err(|e| redb_error("commit", e))?;
        }
        Ok(count)
    }

    async fn count(&self) -> Result<usize, StorageError> {
        let db = self.db.lock().await;
        let read_txn = db.begin_read().map_err(|e| redb_error("begin_read", e))?;
        let len = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| redb_error("open blobs", e))?
            .len()
            .map_err(|e| redb_error("len", e))?;
        Ok(usize::try_from(len).unwrap_or(usize::MAX))
    }
}
