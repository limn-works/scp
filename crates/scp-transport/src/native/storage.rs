//! Blob storage trait and implementations for the SCP native relay.
//!
//! The [`BlobStorage`] trait defines the storage interface used by the relay
//! server. Phase 1 provides [`InMemoryBlobStorage`], a `HashMap`-backed
//! implementation suitable for development and testing.
//!
//! [`BlobStorageBackend`] is a concrete enum that wraps all available storage
//! implementations, eliminating the need for generic type parameters on
//! [`RelayServer`](super::server::RelayServer) and its downstream consumers.
//! New storage backends are added as enum variants.
//!
//! Blobs are keyed by `(routing_id, blob_id)` and carry a TTL. The storage
//! layer is responsible for tracking when blobs expire so the relay's
//! background task can purge them.
//!
//! See ADR-004 in `.docs/adrs/phase-1.md` for the full specification.

use scp_clock::Clock;
use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use tokio::sync::RwLock;

/// A clock function that returns the current Unix timestamp in seconds.
///
/// Used by blob storage implementations for TTL enforcement. Production
/// code uses [`system_clock`]. Conformance tests supply a controllable
/// clock (e.g., backed by `AtomicU64`) for deterministic TTL testing.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Returns a [`ClockFn`] backed by the real system clock.
///
/// # Panics
///
/// Panics if the system clock is before the Unix epoch (unrecoverable
/// environment failure — see `scp_clock` for rationale).
#[must_use]
pub fn system_clock() -> ClockFn {
    Arc::new(|| scp_clock::SystemClock.now_secs())
}

/// How long a node keeps a blob (`09-security-model.md` §9.10.12).
///
/// A blob under the shared TTL expires `ttl` seconds after it is stored. The
/// retained kinds are `scp:did:`, `scp:svc:` and `scp:nls:`. A retained
/// record carries no TTL: TTL purge never removes it, and only the node's
/// public-record selection drops it. It carries the node's admission counter
/// instead (§9.10.12 "Held earliest is admission order") and its branch mark
/// (§9.10.12 "Per-operator branch bound"), which every backend persists with
/// it in the write that stores it (spec §17.7 "Retained records and the
/// lifetime filter").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoredLifetime {
    /// Expires this many seconds after `stored_at`.
    Ttl(u32),
    /// Kept with no TTL (a `retain` PUBLISH).
    Retained {
        /// The order the node admitted the record in at its routing id: one
        /// above every counter the node held there when it stored it.
        admission: u64,
        /// The branch mark: bit `i` is set when the node's selection keeps
        /// the record under the branch of its `i`-th `record_sig`. A frame
        /// carries at most `MAX_OPERATORS` (16) `record_sig`s, so 16 bits
        /// hold every branch. A kind whose selection keeps no branches
        /// stores 0.
        branches: u16,
    },
}

impl StoredLifetime {
    /// The TTL the BLOB message carries; `None` on a retained record.
    #[must_use]
    pub const fn ttl(self) -> Option<u32> {
        match self {
            Self::Ttl(ttl) => Some(ttl),
            Self::Retained { .. } => None,
        }
    }

    /// The admission counter of a retained record; `None` on a TTL blob.
    #[must_use]
    pub const fn admission(self) -> Option<u64> {
        match self {
            Self::Ttl(_) => None,
            Self::Retained { admission, .. } => Some(admission),
        }
    }

    /// The branch mark of a retained record; 0 on a TTL blob, which no
    /// selection keeps under a branch.
    #[must_use]
    pub const fn branches(self) -> u16 {
        match self {
            Self::Ttl(_) => 0,
            Self::Retained { branches, .. } => branches,
        }
    }

    /// Whether the blob is a retained record.
    #[must_use]
    pub const fn is_retained(self) -> bool {
        matches!(self, Self::Retained { .. })
    }

    /// The unix second the blob expires at; `None` on a retained record.
    #[must_use]
    pub const fn expires_at(self, stored_at: u64) -> Option<u64> {
        match self {
            Self::Ttl(ttl) => Some(stored_at.saturating_add(ttl as u64)),
            Self::Retained { .. } => None,
        }
    }

    /// The lifetime a stored row's `blob_ttl`, `admission` and `branches`
    /// columns read back as: a TTL alone is a TTL blob and a counter alone a
    /// retained record, which carries the mark.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] for a row carrying both a TTL and a
    /// counter or neither, or a TTL row with a branch mark, which no store
    /// writes; a damaged row never reads as a record TTL purge must keep.
    pub fn from_columns(
        ttl: Option<u32>,
        admission: Option<u64>,
        branches: u16,
    ) -> Result<Self, StorageError> {
        match (ttl, admission) {
            (Some(_), None) if branches != 0 => Err(StorageError::Internal(
                "a stored TTL blob carries a branch mark".to_owned(),
            )),
            (Some(ttl), None) => Ok(Self::Ttl(ttl)),
            (None, Some(admission)) => Ok(Self::Retained {
                admission,
                branches,
            }),
            (Some(_), Some(_)) => Err(StorageError::Internal(
                "a stored blob carries both a TTL and an admission counter".to_owned(),
            )),
            (None, None) => Err(StorageError::Internal(
                "a stored blob carries neither a TTL nor an admission counter".to_owned(),
            )),
        }
    }

    /// Whether a blob stored at `stored_at` has expired at `now`.
    #[must_use]
    pub const fn expired(self, stored_at: u64, now: u64) -> bool {
        match self.expires_at(stored_at) {
            Some(expires_at) => expires_at <= now,
            None => false,
        }
    }
}

/// Which lifetimes a query returns.
///
/// Every backend applies it inside the query, before its limit, and reads no body of a blob it drops (spec
/// §17.7 "Retained records and the lifetime filter"), so TTL-bearing blobs a
/// publisher floods at a routing id cost a retained-only read nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifetimeFilter {
    /// Every live blob: what a QUERY and a SUBSCRIBE backfill read.
    Any,
    /// Retained records only: what the node's selection reads.
    Retained,
    /// TTL-bearing blobs only: what the TTL quota counts.
    Ttl,
}

impl LifetimeFilter {
    /// Whether a blob of `lifetime` passes the filter.
    #[must_use]
    pub const fn admits(self, lifetime: StoredLifetime) -> bool {
        match self {
            Self::Any => true,
            Self::Retained => lifetime.is_retained(),
            Self::Ttl => !lifetime.is_retained(),
        }
    }

    /// The filter as the SQL backends bind it: `0` any, `1` retained, `2`
    /// TTL.
    #[must_use]
    pub const fn sql_code(self) -> i32 {
        match self {
            Self::Any => 0,
            Self::Retained => 1,
            Self::Ttl => 2,
        }
    }
}

/// The SQL predicate over a bound filter code (see
/// [`LifetimeFilter::sql_code`]) at placeholder `param`: a retained row is
/// the one with no `blob_ttl`.
#[cfg(any(
    feature = "sqlite-blob",
    feature = "combined",
    feature = "postgres-blob"
))]
pub(crate) fn lifetime_predicate(param: &str) -> String {
    format!(
        "({param} = 0 OR ({param} = 1 AND blob_ttl IS NULL) OR ({param} = 2 AND blob_ttl IS NOT NULL))"
    )
}

/// Which blobs of a routing id a query returns, before its limit (ADR-004
/// operation 4).
///
/// Every query returns blobs in ascending (`stored_at`, `blob_id`) order, so
/// the pair is a total order a page walk resumes from (§9.7.4.2 R9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryCursor {
    /// Every live blob.
    All,
    /// The blobs stored strictly after this unix second.
    Since(u64),
    /// The blobs whose (`stored_at`, `blob_id`) sorts strictly after
    /// (`since`, `blob_id`).
    After {
        /// The `stored_at` of the last blob the walk read.
        since: u64,
        /// The `blob_id` of the last blob the walk read.
        blob_id: [u8; 32],
    },
}

impl QueryCursor {
    /// The cursor a QUERY's `since` and `after_blob` name; `None` for
    /// `after_blob` without `since`, which ADR-004 answers with `4002`.
    #[must_use]
    pub const fn from_wire(since: Option<u64>, after_blob: Option<[u8; 32]>) -> Option<Self> {
        match (since, after_blob) {
            (None, None) => Some(Self::All),
            (Some(since), None) => Some(Self::Since(since)),
            (Some(since), Some(blob_id)) => Some(Self::After { since, blob_id }),
            (None, Some(_)) => None,
        }
    }

    /// Whether a blob at (`stored_at`, `blob_id`) sorts after the cursor.
    #[must_use]
    pub fn admits(&self, stored_at: u64, blob_id: &[u8; 32]) -> bool {
        match self {
            Self::All => true,
            Self::Since(since) => stored_at > *since,
            Self::After {
                since,
                blob_id: after,
            } => (stored_at, blob_id) > (*since, after),
        }
    }

    /// The `stored_at` floor a backend's index scan starts from: every
    /// admitted blob has `stored_at` at or above it.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        match self {
            Self::All => 0,
            Self::Since(since) => since.saturating_add(1),
            Self::After { since, .. } => *since,
        }
    }

    /// The `blob_id` a blob at [`floor`](Self::floor) must sort above, for
    /// an [`After`](Self::After) cursor; every other cursor admits the whole
    /// floor second.
    #[must_use]
    pub const fn after_blob(&self) -> Option<[u8; 32]> {
        match self {
            Self::All | Self::Since(_) => None,
            Self::After { blob_id, .. } => Some(*blob_id),
        }
    }
}

/// Sorts blobs into the one query order, ascending (`stored_at`, `blob_id`).
pub fn sort_query_order(blobs: &mut [StoredBlob]) {
    blobs.sort_by_key(|a| (a.stored_at, a.blob_id));
}

/// A stored blob with its metadata.
#[derive(Debug, Clone)]
pub struct StoredBlob {
    /// Per-context pseudonym this blob was published to (32 bytes).
    pub routing_id: [u8; 32],
    /// SHA-256 hash identifying the blob (32 bytes).
    pub blob_id: [u8; 32],
    /// Optional recipient pseudonym for directed delivery (32 bytes).
    pub recipient_hint: Option<[u8; 32]>,
    /// How long the node keeps the blob.
    pub lifetime: StoredLifetime,
    /// Unix timestamp when the relay stored the blob.
    pub stored_at: u64,
    /// The opaque blob content.
    pub blob: Vec<u8>,
}

/// Errors that can occur during blob storage operations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StorageError {
    /// The storage backend is full and cannot accept new blobs.
    #[error("storage full")]
    StorageFull,

    /// An internal storage error occurred.
    #[error("internal error: {0}")]
    Internal(String),

    /// The store refuses every operation: its connection fence has fenced at
    /// process exit, or its connection is closed (spec §17.6, Connections at
    /// Process Exit).
    #[error("storage closed: the store's connection is fenced or closed")]
    Closed,
}

#[cfg(any(feature = "sqlite-blob", feature = "combined"))]
impl From<scp_sqlite_pools::PoolsError> for StorageError {
    /// The fence and a closed connection are [`StorageError::Closed`]; every
    /// other error is [`StorageError::Internal`] carrying its text.
    fn from(e: scp_sqlite_pools::PoolsError) -> Self {
        use scp_sqlite_pools::PoolsError;
        match e {
            PoolsError::ProcessExiting | PoolsError::Closed => Self::Closed,
            other => Self::Internal(other.to_string()),
        }
    }
}

/// Blob metadata without the body. Returned by streaming operations
/// so metadata is available before the body stream is consumed.
#[derive(Debug, Clone)]
pub struct BlobMetadata {
    /// Per-context pseudonym this blob was published to (32 bytes).
    pub routing_id: [u8; 32],
    /// SHA-256 hash identifying the blob (32 bytes).
    pub blob_id: [u8; 32],
    /// Optional recipient pseudonym for directed delivery (32 bytes).
    pub recipient_hint: Option<[u8; 32]>,
    /// How long the node keeps the blob.
    pub lifetime: StoredLifetime,
    /// Unix timestamp when the relay stored the blob.
    pub stored_at: u64,
    /// Content length in bytes, if known.
    pub content_length: Option<u64>,
}

impl From<&StoredBlob> for BlobMetadata {
    fn from(sb: &StoredBlob) -> Self {
        Self {
            routing_id: sb.routing_id,
            blob_id: sb.blob_id,
            recipient_hint: sb.recipient_hint,
            lifetime: sb.lifetime,
            stored_at: sb.stored_at,
            content_length: Some(sb.blob.len() as u64),
        }
    }
}

/// The most delete claims one blob holds (ADR-004 operation 1): a PUBLISH
/// of a blob that holds this many adds none.
pub const MAX_DELETE_CLAIMS: usize = 16;

/// Splits a stored run of delete claims, each 32 bytes, into its claims,
/// for a backend that keeps a blob's claims as one concatenated value.
///
/// # Errors
///
/// [`StorageError::Internal`] when `bytes` is not a whole number of
/// 32-byte claims.
pub fn split_delete_claims(bytes: &[u8]) -> Result<Vec<[u8; 32]>, StorageError> {
    let (claims, rest) = bytes.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(StorageError::Internal(format!(
            "stored delete claims hold {} bytes, not a multiple of 32",
            bytes.len()
        )));
    }
    Ok(claims.to_vec())
}

/// What [`BlobStorage::redeem_delete_claim`] did (ADR-004 operation 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimRedemption {
    /// No live TTL row with that `blob_id` holds the claim; nothing
    /// changed.
    NoMatch,
    /// The claim is removed from every row that held it, and each of those
    /// rows keeps another claim, so every row stays.
    Removed,
    /// The claim was the last of at least one row, and each such row is
    /// deleted.
    Deleted,
}

/// What [`BlobStorage::store_claimed`] did (ADR-004 operation 1). Each
/// variant carries the row as the store holds it afterwards.
#[derive(Debug, Clone)]
pub enum ClaimedStore {
    /// No live row was held at the pair, so the row is stored with the one
    /// claim.
    Stored(StoredBlob),
    /// The live TTL row at the pair held other claims, and the claim is
    /// added to them.
    Added(StoredBlob),
    /// The live TTL row at the pair already holds the claim or holds
    /// [`MAX_DELETE_CLAIMS`]; nothing changed.
    Unchanged(StoredBlob),
    /// The live row at the pair is retained or holds no claim, so it accepts
    /// none; nothing changed.
    Unclaimable(StoredBlob),
}

impl ClaimedStore {
    /// The row as the store holds it.
    #[must_use]
    pub const fn row(&self) -> &StoredBlob {
        match self {
            Self::Stored(row)
            | Self::Added(row)
            | Self::Unchanged(row)
            | Self::Unclaimable(row) => row,
        }
    }

    /// The row, consumed.
    #[must_use]
    pub fn into_row(self) -> StoredBlob {
        match self {
            Self::Stored(row)
            | Self::Added(row)
            | Self::Unchanged(row)
            | Self::Unclaimable(row) => row,
        }
    }
}

/// A stream of blob body chunks.
pub type BlobBodyStream = Pin<Box<dyn Stream<Item = Result<Bytes, StorageError>> + Send>>;

/// Trait defining the blob storage interface for the SCP native relay.
///
/// Implementations must be `Send + Sync` to support concurrent access from
/// multiple connection handlers.
///
/// A row is keyed by its `routing_id` and `blob_id` together
/// (`17-persistence-and-storage.md` **Delete claims**): the same bytes
/// stored at two routing ids are two rows, each with its own lifetime,
/// `stored_at` and delete claims, and no write at one routing id changes a
/// row at another (ADR-004 operation 1).
#[async_trait::async_trait]
pub trait BlobStorage: Send + Sync {
    /// Stores the row at (`routing_id`, `blob_id`), with no delete claim,
    /// replacing a row held at that pair and no other row, and returns it.
    ///
    /// The `stored_at` timestamp is set by the storage implementation. A
    /// [`StoredLifetime::Retained`] blob never expires and
    /// [`purge_expired`](Self::purge_expired) never removes it. A row stored
    /// here holds no claim, so [`store_claimed`](Self::store_claimed) adds
    /// none to it and no `DELETE` by token removes it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::StorageFull`] if the backend cannot accept
    /// more blobs.
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError>;

    /// Retrieves a live row with `blob_id`: the retained row when one is
    /// held, else the TTL row with the lowest (`stored_at`, `routing_id`).
    ///
    /// Returns `None` if no live row has that `blob_id`.
    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError>;

    /// Queries the live blobs of a `routing_id` whose lifetime `filter`
    /// admits and that sort after `cursor`, at most `limit` of them.
    ///
    /// Results are in ascending (`stored_at`, `blob_id`) order, so a page
    /// walk resumes from the last pair it read (ADR-004 operation 4). The
    /// filter applies before the limit, and a backend reads no body of a blob
    /// the filter drops.
    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError>;

    /// Deletes every row with `blob_id`, at every routing id. Best-effort;
    /// returns `true` if a row was found and removed.
    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError>;

    /// The PUBLISH of a TTL blob, in one atomic step (ADR-004 operation 1):
    /// where no live row is held at (`routing_id`, `blob_id`), stores the
    /// row with `ttl` and the one delete claim `claim`, replacing an expired
    /// row at the pair; where a live TTL row holding claims is held there,
    /// adds `claim` to them, changing nothing else. A held row that already
    /// holds `claim` or [`MAX_DELETE_CLAIMS`] is left as it is, and so is a
    /// retained row or a row [`store`](Self::store) wrote with no claim. No
    /// row at another routing id is read or changed.
    ///
    /// A claim lives exactly as long as its row: [`delete`](Self::delete),
    /// [`purge_expired`](Self::purge_expired) and a `store` over the pair
    /// drop it. A persistent backend keeps claims across a restart.
    ///
    /// # Errors
    ///
    /// [`StorageError::StorageFull`] when storing a new row would exceed the
    /// backend's capacity; [`StorageError::Internal`] when the backend fails
    /// the read or write.
    async fn store_claimed(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        ttl: u32,
        blob: Vec<u8>,
        claim: [u8; 32],
    ) -> Result<ClaimedStore, StorageError>;

    /// Removes `claim` from every live TTL row with `blob_id` that holds it,
    /// at every routing id, and deletes each such row that holds no claim
    /// afterwards (ADR-004 operation 5). The check and the removal are one
    /// atomic step, so two `DELETE`s that present the same token remove one
    /// claim, and no claim another call adds meanwhile is lost.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] when the backend fails the read or write.
    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError>;

    /// The delete claims of the live row at (`routing_id`, `blob_id`), in
    /// the order they were added; empty when no live row is held there.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] when the backend fails the read.
    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError>;

    /// Rewrites the branch mark of every retained row with `blob_id`
    /// ([`StoredLifetime::Retained`]'s `branches`), leaving its routing id,
    /// body, `stored_at` and admission counter as they are (spec §17.7
    /// "Retained records and the lifetime filter").
    ///
    /// Returns `false` when no retained row has that `blob_id`; a TTL
    /// row carries no mark and is left untouched.
    ///
    /// # Errors
    ///
    /// [`StorageError::Internal`] when the backend fails the write.
    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError>;

    /// Removes every row whose TTL has expired, and no retained row.
    /// Returns the number of rows purged.
    async fn purge_expired(&self) -> Result<usize, StorageError>;

    /// Returns the total number of rows currently stored.
    ///
    /// Used by the dev API health/status endpoints to report storage
    /// metrics. Implementations should return the count of non-expired
    /// blobs where feasible, but may include expired-but-not-yet-purged
    /// blobs if a precise count is expensive.
    async fn count(&self) -> Result<usize, StorageError>;

    /// Stores a blob from a stream of chunks.
    ///
    /// Default implementation collects the stream to `Vec<u8>` and delegates
    /// to [`store`](Self::store). Backends where streaming avoids materialization
    /// (e.g., S3) override this.
    async fn store_streaming(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        content_length: Option<u64>,
        mut body: BlobBodyStream,
    ) -> Result<BlobMetadata, StorageError> {
        // content_length is advisory — used only as a capacity hint.
        // Cap at 64 MiB to prevent a malicious hint from causing OOM.
        const MAX_PREALLOC: u64 = 64 * 1024 * 1024;
        #[allow(clippy::cast_possible_truncation)]
        let mut buf = content_length.map_or_else(Vec::new, |len| {
            Vec::with_capacity(len.min(MAX_PREALLOC) as usize)
        });
        while let Some(chunk) = body.next().await {
            buf.extend_from_slice(&chunk?);
        }
        let stored = self
            .store(routing_id, blob_id, recipient_hint, lifetime, buf)
            .await?;
        Ok(BlobMetadata::from(&stored))
    }

    /// Retrieves a blob as metadata + body stream.
    ///
    /// Default implementation calls [`get`](Self::get) and wraps the `Vec<u8>`
    /// in a single-chunk stream. Backends where streaming avoids materialization
    /// (e.g., S3) override this.
    async fn get_streaming(
        &self,
        blob_id: &[u8; 32],
    ) -> Result<Option<(BlobMetadata, BlobBodyStream)>, StorageError> {
        let Some(stored) = self.get(blob_id).await? else {
            return Ok(None);
        };
        let meta = BlobMetadata::from(&stored);
        let body: BlobBodyStream =
            Box::pin(stream::once(async move { Ok(Bytes::from(stored.blob)) }));
        Ok(Some((meta, body)))
    }
}

/// Internal entry stored in the in-memory map.
#[derive(Debug, Clone)]
struct BlobEntry {
    stored_blob: StoredBlob,
    /// The row's delete claims, in the order added.
    claims: Vec<[u8; 32]>,
}

impl BlobEntry {
    const fn expired(&self, now: u64) -> bool {
        self.stored_blob
            .lifetime
            .expired(self.stored_blob.stored_at, now)
    }
}

/// The rows of an [`InMemoryBlobStorage`], under one lock so every
/// operation sees and changes the rows and their index together.
#[derive(Debug, Default)]
struct Rows {
    /// `blob_id` to the rows of that blob, by `routing_id`.
    by_blob: HashMap<[u8; 32], HashMap<[u8; 32], BlobEntry>>,
    /// `routing_id` to the (`stored_at`, `blob_id`) of its rows, which sorts
    /// them in query order, so a page reads only from its cursor on.
    by_routing: HashMap<[u8; 32], BTreeSet<(u64, [u8; 32])>>,
    /// The number of rows.
    len: usize,
}

impl Rows {
    fn row(&self, routing_id: &[u8; 32], blob_id: &[u8; 32]) -> Option<&BlobEntry> {
        self.by_blob.get(blob_id)?.get(routing_id)
    }

    /// Inserts `entry` at its pair, replacing the row held there.
    fn insert(&mut self, entry: BlobEntry) {
        let routing_id = entry.stored_blob.routing_id;
        let blob_id = entry.stored_blob.blob_id;
        let stored_at = entry.stored_blob.stored_at;
        let replaced = self
            .by_blob
            .entry(blob_id)
            .or_default()
            .insert(routing_id, entry);
        let order = self.by_routing.entry(routing_id).or_default();
        if let Some(old) = replaced {
            order.remove(&(old.stored_blob.stored_at, blob_id));
        } else {
            self.len += 1;
        }
        order.insert((stored_at, blob_id));
    }

    /// Removes the row at the pair.
    fn remove(&mut self, routing_id: &[u8; 32], blob_id: &[u8; 32]) -> Option<BlobEntry> {
        let rows = self.by_blob.get_mut(blob_id)?;
        let entry = rows.remove(routing_id)?;
        if rows.is_empty() {
            self.by_blob.remove(blob_id);
        }
        if let Some(order) = self.by_routing.get_mut(routing_id) {
            order.remove(&(entry.stored_blob.stored_at, *blob_id));
            if order.is_empty() {
                self.by_routing.remove(routing_id);
            }
        }
        self.len -= 1;
        Some(entry)
    }

    /// The routing ids of the rows of `blob_id`.
    fn routing_ids(&self, blob_id: &[u8; 32]) -> Vec<[u8; 32]> {
        self.by_blob
            .get(blob_id)
            .map(|rows| rows.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Whether storing a row at the pair needs room for one more row.
    fn is_new(&self, routing_id: &[u8; 32], blob_id: &[u8; 32]) -> bool {
        self.row(routing_id, blob_id).is_none()
    }
}

/// Default maximum number of rows that can be stored.
const DEFAULT_MAX_BLOBS: usize = 100_000;

/// In-memory blob storage backed by a `HashMap`.
///
/// Not persistent: every row is lost when the process exits.
///
/// Thread-safe via `Arc<RwLock<...>>`. Clone is cheap (shared inner state).
#[derive(Clone)]
pub struct InMemoryBlobStorage {
    rows: Arc<RwLock<Rows>>,
    /// Maximum number of rows this storage will accept.
    max_blobs: usize,
    /// Clock function for timestamps. Defaults to [`system_clock`].
    clock: ClockFn,
}

impl std::fmt::Debug for InMemoryBlobStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryBlobStorage")
            .field("rows", &self.rows)
            .field("max_blobs", &self.max_blobs)
            .field("clock", &"<fn>")
            .finish()
    }
}

impl InMemoryBlobStorage {
    /// Creates a new, empty in-memory blob storage with default capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_BLOBS)
    }

    /// Creates a new, empty in-memory blob storage with the given capacity
    /// limit, in rows.
    #[must_use]
    pub fn with_capacity(max_blobs: usize) -> Self {
        Self {
            rows: Arc::new(RwLock::new(Rows::default())),
            max_blobs,
            clock: system_clock(),
        }
    }

    /// Creates a new, empty in-memory blob storage with a controllable clock.
    ///
    /// Used by conformance tests to deterministically control TTL expiry
    /// without relying on real time.
    #[must_use]
    pub fn with_clock(clock: ClockFn) -> Self {
        Self {
            rows: Arc::new(RwLock::new(Rows::default())),
            max_blobs: DEFAULT_MAX_BLOBS,
            clock,
        }
    }
}

/// The row [`BlobStorage::get`] answers among the live rows of one
/// `blob_id`: the retained row when one is held, else the TTL row with the
/// lowest (`stored_at`, `routing_id`).
pub fn chosen_row<'a>(rows: impl IntoIterator<Item = &'a StoredBlob>) -> Option<&'a StoredBlob> {
    rows.into_iter()
        .min_by_key(|row| (!row.lifetime.is_retained(), row.stored_at, row.routing_id))
}

impl Default for InMemoryBlobStorage {
    fn default() -> Self {
        Self::new()
    }
}

// Lock guards are held for the minimal scope needed across async operations.
#[allow(clippy::significant_drop_tightening)]
#[async_trait::async_trait]
impl BlobStorage for InMemoryBlobStorage {
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError> {
        let stored_blob = StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime,
            stored_at: (self.clock)(),
            blob,
        };
        let mut rows = self.rows.write().await;
        if rows.len >= self.max_blobs && rows.is_new(&routing_id, &blob_id) {
            return Err(StorageError::StorageFull);
        }
        rows.insert(BlobEntry {
            stored_blob: stored_blob.clone(),
            claims: Vec::new(),
        });
        Ok(stored_blob)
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
        let mut rows = self.rows.write().await;
        if let Some(entry) = rows
            .by_blob
            .get_mut(&blob_id)
            .and_then(|rows| rows.get_mut(&routing_id))
            .filter(|entry| !entry.expired(now))
        {
            let row = entry.stored_blob.clone();
            if entry.stored_blob.lifetime.is_retained() || entry.claims.is_empty() {
                return Ok(ClaimedStore::Unclaimable(row));
            }
            if entry.claims.len() >= MAX_DELETE_CLAIMS || entry.claims.contains(&claim) {
                return Ok(ClaimedStore::Unchanged(row));
            }
            entry.claims.push(claim);
            return Ok(ClaimedStore::Added(row));
        }
        if rows.len >= self.max_blobs && rows.is_new(&routing_id, &blob_id) {
            return Err(StorageError::StorageFull);
        }
        let stored_blob = StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime: StoredLifetime::Ttl(ttl),
            stored_at: now,
            blob,
        };
        rows.insert(BlobEntry {
            stored_blob: stored_blob.clone(),
            claims: vec![claim],
        });
        Ok(ClaimedStore::Stored(stored_blob))
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let rows = self.rows.read().await;
        let Some(held) = rows.by_blob.get(blob_id) else {
            return Ok(None);
        };
        Ok(chosen_row(
            held.values()
                .filter(|entry| !entry.expired(now))
                .map(|entry| &entry.stored_blob),
        )
        .cloned())
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        let mut rows = self.rows.write().await;
        let Some(held) = rows.by_blob.get_mut(blob_id) else {
            return Ok(false);
        };
        let mut set = false;
        for entry in held.values_mut() {
            if let StoredLifetime::Retained { branches: mark, .. } = &mut entry.stored_blob.lifetime
            {
                *mark = branches;
                set = true;
            }
        }
        Ok(set)
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        let now = (self.clock)();
        let rows = self.rows.read().await;
        let Some(order) = rows.by_routing.get(routing_id) else {
            return Ok(Vec::new());
        };
        let from = (cursor.floor(), cursor.after_blob().unwrap_or_default());
        Ok(order
            .range(from..)
            .filter_map(|(_, blob_id)| rows.row(routing_id, blob_id))
            .filter(|entry| {
                let blob = &entry.stored_blob;
                !entry.expired(now)
                    && filter.admits(blob.lifetime)
                    && cursor.admits(blob.stored_at, &blob.blob_id)
            })
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|entry| entry.stored_blob.clone())
            .collect())
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        let mut rows = self.rows.write().await;
        let routing_ids = rows.routing_ids(blob_id);
        for routing_id in &routing_ids {
            rows.remove(routing_id, blob_id);
        }
        Ok(!routing_ids.is_empty())
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        let now = (self.clock)();
        let mut rows = self.rows.write().await;
        let mut outcome = ClaimRedemption::NoMatch;
        for routing_id in rows.routing_ids(blob_id) {
            let Some(entry) = rows
                .by_blob
                .get_mut(blob_id)
                .and_then(|held| held.get_mut(&routing_id))
                .filter(|entry| !entry.expired(now) && !entry.stored_blob.lifetime.is_retained())
            else {
                continue;
            };
            let Some(at) = entry.claims.iter().position(|held| held == claim) else {
                continue;
            };
            entry.claims.remove(at);
            if entry.claims.is_empty() {
                rows.remove(&routing_id, blob_id);
                outcome = ClaimRedemption::Deleted;
            } else if outcome == ClaimRedemption::NoMatch {
                outcome = ClaimRedemption::Removed;
            }
        }
        Ok(outcome)
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        let now = (self.clock)();
        let rows = self.rows.read().await;
        Ok(rows
            .row(routing_id, blob_id)
            .filter(|entry| !entry.expired(now))
            .map(|entry| entry.claims.clone())
            .unwrap_or_default())
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        let now = (self.clock)();
        // One write lock, so a store of the same pair between a scan and the
        // removal cannot be deleted as expired.
        let mut rows = self.rows.write().await;
        let expired: Vec<([u8; 32], [u8; 32])> = rows
            .by_blob
            .iter()
            .flat_map(|(blob_id, held)| {
                held.iter()
                    .filter(|(_, entry)| entry.expired(now))
                    .map(|(routing_id, _)| (*routing_id, *blob_id))
            })
            .collect();
        for (routing_id, blob_id) in &expired {
            rows.remove(routing_id, blob_id);
        }
        Ok(expired.len())
    }

    async fn count(&self) -> Result<usize, StorageError> {
        Ok(self.rows.read().await.len)
    }
}

// ---------------------------------------------------------------------------
// Enum dispatch: concrete storage backend (eliminates generic propagation)
// ---------------------------------------------------------------------------

/// Concrete blob storage backend used by [`RelayServer`](super::server::RelayServer).
///
/// Wraps all available [`BlobStorage`] implementations behind an enum,
/// eliminating the `<S: BlobStorage>` generic parameter from `RelayServer`
/// and all downstream handler functions. This trades a single `match` per
/// storage call (negligible cost vs. the I/O itself) for removing turbofish
/// operators and generic propagation across the entire server stack.
///
/// New backends (e.g., `SQLite`, redb) are added as variants here.
///
/// See issue [#242](https://github.com/limn-works/scp/issues/242).
#[derive(Debug, Clone)]
pub enum BlobStorageBackend {
    /// In-memory `HashMap`-backed storage (development / testing).
    InMemory(InMemoryBlobStorage),
    /// SQLite-backed blob storage.
    #[cfg(feature = "sqlite-blob")]
    Sqlite(super::sqlite_blob::SqliteBlobStore),
    /// redb-backed blob storage.
    #[cfg(feature = "redb-blob")]
    Redb(super::redb_blob::RedbBlobStore),
    /// S3-compatible blob storage.
    #[cfg(feature = "s3-blob")]
    S3(super::s3_blob::S3BlobStore),
    /// PostgreSQL-backed blob storage.
    #[cfg(feature = "postgres-blob")]
    Postgres(super::postgres_blob::PostgresBlobStore),
    /// Combined SQLCipher-backed node storage (protocol + blob in one DB).
    #[cfg(feature = "combined")]
    Combined(super::combined::CombinedNodeStorage),
    /// Size-limited local blob cache wrapping another backend.
    #[cfg(feature = "local-cache")]
    Cached(Box<super::local_cache::LocalBlobCache<Self>>),
}

/// Runs a blob store's open on tokio's blocking pool and returns its result.
///
/// A file-backed open creates or recovers a database file, runs schema
/// statements, and syncs, and a `SQLite` open waits up to its busy timeout
/// (5 s) for a lock another connection holds. Run inline in an async
/// function, that work stalls the tokio worker thread and every task
/// scheduled on it. The file-backed constructors are async for that reason,
/// so no async caller can run an open inline.
///
/// Dropping the returned future leaves the open running to completion; the
/// opened store is then dropped, which closes it.
///
/// # Errors
///
/// Returns whatever `open` returns, and [`StorageError::Internal`] when the
/// blocking task panicked or the runtime shut down under it.
#[cfg(any(feature = "sqlite-blob", feature = "redb-blob", feature = "combined"))]
async fn open_on_blocking_pool<F>(open: F) -> Result<BlobStorageBackend, StorageError>
where
    F: FnOnce() -> Result<BlobStorageBackend, StorageError> + Send + 'static,
{
    tokio::task::spawn_blocking(open).await.map_err(|e| {
        StorageError::Internal(format!("the task opening the blob store failed: {e}"))
    })?
}

impl BlobStorageBackend {
    /// Creates a new in-memory backend with default capacity.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::InMemory(InMemoryBlobStorage::new())
    }

    /// Creates a new in-memory backend with the given capacity limit.
    #[must_use]
    pub fn in_memory_with_capacity(max_blobs: usize) -> Self {
        Self::InMemory(InMemoryBlobStorage::with_capacity(max_blobs))
    }

    /// Opens an SQLite-backed blob storage at `path`, with its connection
    /// tracked by `fence` (spec §17.6, Connections at Process Exit).
    ///
    /// The open runs on tokio's blocking pool, so it does not stall the
    /// calling worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the database cannot be opened.
    #[cfg(feature = "sqlite-blob")]
    pub async fn sqlite(
        fence: &scp_sqlite_pools::ConnectionFence,
        path: &std::path::Path,
    ) -> Result<Self, StorageError> {
        let path = path.to_path_buf();
        let fence = fence.clone();
        open_on_blocking_pool(move || {
            Ok(Self::Sqlite(super::sqlite_blob::SqliteBlobStore::open(
                &fence, &path,
            )?))
        })
        .await
    }

    /// Opens a redb-backed blob storage at `path`.
    ///
    /// The open runs on tokio's blocking pool, so it does not stall the
    /// calling worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the database cannot be opened.
    #[cfg(feature = "redb-blob")]
    pub async fn redb(path: &std::path::Path) -> Result<Self, StorageError> {
        let path = path.to_path_buf();
        open_on_blocking_pool(move || Ok(Self::Redb(super::redb_blob::RedbBlobStore::open(&path)?)))
            .await
    }

    /// Opens a combined SQLCipher-backed node storage at `dir/node.db`, with
    /// its connection tracked by `fence` (spec §17.6, Connections at Process
    /// Exit).
    ///
    /// The open runs on tokio's blocking pool, so it does not stall the
    /// calling worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the database cannot be opened.
    #[cfg(feature = "combined")]
    pub async fn combined(
        fence: &scp_sqlite_pools::ConnectionFence,
        dir: &std::path::Path,
        key: &[u8; 32],
    ) -> Result<Self, StorageError> {
        let dir = dir.to_path_buf();
        let key = zeroize::Zeroizing::new(*key);
        let fence = fence.clone();
        open_on_blocking_pool(move || {
            Ok(Self::Combined(super::combined::CombinedNodeStorage::open(
                &fence, &dir, &key,
            )?))
        })
        .await
    }

    /// Wraps an existing backend in a size-limited local cache.
    #[cfg(feature = "local-cache")]
    #[must_use]
    pub fn cached(self, max_cache_size: usize) -> Self {
        Self::Cached(Box::new(super::local_cache::LocalBlobCache::new(
            self,
            max_cache_size,
        )))
    }
}

// NOTE (SCP-CAPINJECT-010 / ADR-062 §Decision 5, spec §17.17.1): this enum has
// deliberately NO `Default` implementation. `InMemory` is a durability-only
// development arm (SCP-CAPSEL-8010/8011): it may be selected EXPLICITLY
// (`in_memory()` / `in_memory_with_capacity()`), but it must never be
// manufactured as a default or reached as a fallback. A `Default` that returned
// `in_memory()` was a live SCP-CAPSEL-8011 violation (the runtime silently
// selecting the dev arm the operator never chose); the backend is now a required,
// non-`Option` selection made by the caller at the relay/node construction
// boundary (see `scp-node`'s `NodeConfig::blob_storage` / `self_host`).

impl From<InMemoryBlobStorage> for BlobStorageBackend {
    fn from(storage: InMemoryBlobStorage) -> Self {
        Self::InMemory(storage)
    }
}

#[cfg(feature = "sqlite-blob")]
impl From<super::sqlite_blob::SqliteBlobStore> for BlobStorageBackend {
    fn from(storage: super::sqlite_blob::SqliteBlobStore) -> Self {
        Self::Sqlite(storage)
    }
}

#[cfg(feature = "redb-blob")]
impl From<super::redb_blob::RedbBlobStore> for BlobStorageBackend {
    fn from(storage: super::redb_blob::RedbBlobStore) -> Self {
        Self::Redb(storage)
    }
}

#[cfg(feature = "s3-blob")]
impl From<super::s3_blob::S3BlobStore> for BlobStorageBackend {
    fn from(storage: super::s3_blob::S3BlobStore) -> Self {
        Self::S3(storage)
    }
}

#[cfg(feature = "postgres-blob")]
impl From<super::postgres_blob::PostgresBlobStore> for BlobStorageBackend {
    fn from(storage: super::postgres_blob::PostgresBlobStore) -> Self {
        Self::Postgres(storage)
    }
}

#[cfg(feature = "combined")]
impl From<super::combined::CombinedNodeStorage> for BlobStorageBackend {
    fn from(storage: super::combined::CombinedNodeStorage) -> Self {
        Self::Combined(storage)
    }
}

#[cfg(feature = "local-cache")]
impl From<super::local_cache::LocalBlobCache<Self>> for BlobStorageBackend {
    fn from(cache: super::local_cache::LocalBlobCache<Self>) -> Self {
        Self::Cached(Box::new(cache))
    }
}

/// Dispatch macro — generates a match arm for every `BlobStorageBackend` variant,
/// forwarding to the inner implementation. Keeps the 8 trait methods DRY.
macro_rules! dispatch {
    ($self:expr, $method:ident ( $($arg:expr),* $(,)? )) => {
        match $self {
            BlobStorageBackend::InMemory(s) => s.$method($($arg),*).await,
            #[cfg(feature = "sqlite-blob")]
            BlobStorageBackend::Sqlite(s) => s.$method($($arg),*).await,
            #[cfg(feature = "redb-blob")]
            BlobStorageBackend::Redb(s) => s.$method($($arg),*).await,
            #[cfg(feature = "s3-blob")]
            BlobStorageBackend::S3(s) => s.$method($($arg),*).await,
            #[cfg(feature = "postgres-blob")]
            BlobStorageBackend::Postgres(s) => s.$method($($arg),*).await,
            #[cfg(feature = "combined")]
            BlobStorageBackend::Combined(s) => s.$method($($arg),*).await,
            #[cfg(feature = "local-cache")]
            BlobStorageBackend::Cached(s) => s.$method($($arg),*).await,
        }
    };
}

#[async_trait::async_trait]
impl BlobStorage for BlobStorageBackend {
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError> {
        dispatch!(
            self,
            store(routing_id, blob_id, recipient_hint, lifetime, blob)
        )
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        dispatch!(self, get(blob_id))
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        dispatch!(self, query(routing_id, cursor, filter, limit))
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        dispatch!(self, delete(blob_id))
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        dispatch!(self, set_branches(blob_id, branches))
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
        dispatch!(
            self,
            store_claimed(routing_id, blob_id, recipient_hint, ttl, blob, claim)
        )
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        dispatch!(self, redeem_delete_claim(blob_id, claim))
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        dispatch!(self, delete_claims(routing_id, blob_id))
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        dispatch!(self, purge_expired())
    }

    async fn count(&self) -> Result<usize, StorageError> {
        dispatch!(self, count())
    }

    async fn store_streaming(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        content_length: Option<u64>,
        body: BlobBodyStream,
    ) -> Result<BlobMetadata, StorageError> {
        dispatch!(
            self,
            store_streaming(
                routing_id,
                blob_id,
                recipient_hint,
                lifetime,
                content_length,
                body
            )
        )
    }

    async fn get_streaming(
        &self,
        blob_id: &[u8; 32],
    ) -> Result<Option<(BlobMetadata, BlobBodyStream)>, StorageError> {
        dispatch!(self, get_streaming(blob_id))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn make_blob_id(data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash);
        out
    }

    #[tokio::test]
    async fn store_and_get_returns_blob() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xAA; 32];
        let blob_data = vec![1, 2, 3, 4];
        let blob_id = make_blob_id(&blob_data);

        let stored = storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                blob_data.clone(),
            )
            .await
            .unwrap();

        assert_eq!(stored.blob_id, blob_id);
        assert_eq!(stored.routing_id, routing_id);
        assert_eq!(stored.blob, blob_data);
        assert_eq!(stored.lifetime, StoredLifetime::Ttl(3600));
        assert!(stored.stored_at > 0);

        let retrieved = storage.get(&blob_id).await.unwrap().unwrap();
        assert_eq!(retrieved.blob, blob_data);
        assert_eq!(retrieved.blob_id, blob_id);
    }

    #[tokio::test]
    async fn get_nonexistent_returns_none() {
        let storage = InMemoryBlobStorage::new();
        let blob_id = [0xFF; 32];
        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn delete_removes_blob() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xAA; 32];
        let blob_data = vec![5, 6, 7];
        let blob_id = make_blob_id(&blob_data);

        storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                blob_data,
            )
            .await
            .unwrap();

        let deleted = storage.delete(&blob_id).await.unwrap();
        assert!(deleted);

        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn delete_nonexistent_returns_false() {
        let storage = InMemoryBlobStorage::new();
        let blob_id = [0xFF; 32];
        let deleted = storage.delete(&blob_id).await.unwrap();
        assert!(!deleted);
    }

    #[tokio::test]
    async fn query_returns_blobs_for_routing_id() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xAA; 32];

        for i in 0u8..5 {
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            storage
                .store(
                    routing_id,
                    blob_id,
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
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
    async fn query_respects_limit() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xBB; 32];

        for i in 0u8..10 {
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            storage
                .store(
                    routing_id,
                    blob_id,
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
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
    async fn query_returns_oldest_first() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xCC; 32];

        for i in 0u8..3 {
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            storage
                .store(
                    routing_id,
                    blob_id,
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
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
        // All should be sorted by stored_at ascending.
        for window in results.windows(2) {
            assert!(window[0].stored_at <= window[1].stored_at);
        }
    }

    /// A blob stored again moves to the place of its new `stored_at`: a
    /// one-row page at a time reads each blob once, in order, and a deleted
    /// blob is on no page.
    #[tokio::test]
    async fn query_pages_follow_a_blob_stored_again() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let storage =
            InMemoryBlobStorage::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
        let routing_id = [0xCD; 32];
        for (at, id) in [(10, 3u8), (10, 1), (10, 2), (20, 4), (30, 1)] {
            now.store(at, Ordering::SeqCst);
            storage
                .store(
                    routing_id,
                    [id; 32],
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
                    vec![id],
                )
                .await
                .unwrap();
        }
        assert!(storage.delete(&[2; 32]).await.unwrap());

        let mut read = Vec::new();
        let mut cursor = crate::native::storage::QueryCursor::All;
        loop {
            let page = storage
                .query(
                    &routing_id,
                    cursor,
                    crate::native::storage::LifetimeFilter::Any,
                    1,
                )
                .await
                .unwrap();
            let [row] = page.as_slice() else {
                assert!(page.is_empty());
                break;
            };
            read.push((row.stored_at, row.blob_id[0]));
            cursor = crate::native::storage::QueryCursor::After {
                since: row.stored_at,
                blob_id: row.blob_id,
            };
        }
        assert_eq!(read, [(10, 3), (20, 4), (30, 1)]);
    }

    #[tokio::test]
    async fn query_different_routing_id_returns_empty() {
        let storage = InMemoryBlobStorage::new();
        let routing_id_a = [0xAA; 32];
        let routing_id_b = [0xBB; 32];

        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);
        storage
            .store(
                routing_id_a,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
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
    async fn store_with_recipient_hint_preserves_it() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xAA; 32];
        let hint = [0xBB; 32];
        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);

        let stored = storage
            .store(
                routing_id,
                blob_id,
                Some(hint),
                crate::native::storage::StoredLifetime::Ttl(3600),
                data,
            )
            .await
            .unwrap();

        assert_eq!(stored.recipient_hint, Some(hint));

        let retrieved = storage.get(&blob_id).await.unwrap().unwrap();
        assert_eq!(retrieved.recipient_hint, Some(hint));
    }

    #[tokio::test]
    async fn purge_expired_removes_old_blobs() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let clock_value = Arc::new(AtomicU64::new(1_000_000));
        let cv = clock_value.clone();
        let clock: ClockFn = Arc::new(move || cv.load(Ordering::Relaxed));
        let storage = InMemoryBlobStorage::with_clock(clock);
        let routing_id = [0xAA; 32];
        let data = vec![1, 2, 3];
        let blob_id = make_blob_id(&data);

        // Store with TTL of 10 seconds.
        storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(10),
                data,
            )
            .await
            .unwrap();

        // Advance clock past expiry.
        clock_value.store(1_000_011, Ordering::Relaxed);

        let purged = storage.purge_expired().await.unwrap();
        assert_eq!(purged, 1);

        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn purge_expired_does_not_remove_active_blobs() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xAA; 32];
        let data = vec![4, 5, 6];
        let blob_id = make_blob_id(&data);

        storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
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
    async fn default_creates_empty_storage() {
        let storage = InMemoryBlobStorage::default();
        let blob_id = [0xFF; 32];
        let result = storage.get(&blob_id).await.unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn delete_cleans_up_routing_index() {
        let storage = InMemoryBlobStorage::new();
        let routing_id = [0xDD; 32];
        let data = vec![7, 8, 9];
        let blob_id = make_blob_id(&data);

        storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data,
            )
            .await
            .unwrap();

        storage.delete(&blob_id).await.unwrap();

        // After deletion, query should return empty.
        let results = storage
            .query(
                &routing_id,
                crate::native::storage::QueryCursor::All,
                crate::native::storage::LifetimeFilter::Any,
                100,
            )
            .await
            .unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn store_rejects_when_at_capacity() {
        let storage = InMemoryBlobStorage::with_capacity(3);
        let routing_id = [0xAA; 32];

        // Fill to capacity.
        for i in 0u8..3 {
            let data = vec![i; 10];
            let blob_id = make_blob_id(&data);
            storage
                .store(
                    routing_id,
                    blob_id,
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
                    data,
                )
                .await
                .unwrap();
        }

        // The 4th store should fail.
        let data = vec![99u8; 10];
        let blob_id = make_blob_id(&data);
        let result = storage
            .store(
                routing_id,
                blob_id,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data,
            )
            .await;
        assert!(matches!(result, Err(StorageError::StorageFull)));
    }

    #[tokio::test]
    async fn store_allows_overwrite_at_capacity() {
        let storage = InMemoryBlobStorage::with_capacity(2);
        let routing_id = [0xAA; 32];

        let data1 = vec![1u8; 10];
        let blob_id1 = make_blob_id(&data1);
        storage
            .store(
                routing_id,
                blob_id1,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data1.clone(),
            )
            .await
            .unwrap();

        let data2 = vec![2u8; 10];
        let blob_id2 = make_blob_id(&data2);
        storage
            .store(
                routing_id,
                blob_id2,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data2,
            )
            .await
            .unwrap();

        // At capacity (2/2). Overwriting an existing blob_id should succeed.
        let updated_data = vec![1u8; 20];
        let result = storage
            .store(
                routing_id,
                blob_id1,
                None,
                crate::native::storage::StoredLifetime::Ttl(7200),
                updated_data,
            )
            .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn store_succeeds_after_delete_frees_capacity() {
        let storage = InMemoryBlobStorage::with_capacity(2);
        let routing_id = [0xAA; 32];

        let data1 = vec![1u8; 10];
        let blob_id1 = make_blob_id(&data1);
        storage
            .store(
                routing_id,
                blob_id1,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data1,
            )
            .await
            .unwrap();

        let data2 = vec![2u8; 10];
        let blob_id2 = make_blob_id(&data2);
        storage
            .store(
                routing_id,
                blob_id2,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data2,
            )
            .await
            .unwrap();

        // Delete one blob to free capacity.
        storage.delete(&blob_id1).await.unwrap();

        // Now a new store should succeed.
        let data3 = vec![3u8; 10];
        let blob_id3 = make_blob_id(&data3);
        let result = storage
            .store(
                routing_id,
                blob_id3,
                None,
                crate::native::storage::StoredLifetime::Ttl(3600),
                data3,
            )
            .await;
        assert!(result.is_ok());
    }

    /// Runs one file-backed constructor under the shared blocking-pool probe
    /// and asserts that its open waited for the pool and that `created` did
    /// not exist while the pool's only thread was held.
    ///
    /// A constructor that opens inline (its `open_on_blocking_pool` wrapper
    /// removed) finishes on its first poll and has created `created` by then,
    /// so each arm fails both assertions under that revert.
    #[cfg(any(feature = "sqlite-blob", feature = "redb-blob", feature = "combined"))]
    fn assert_opens_on_the_blocking_pool<F>(label: &str, open: F, created: &std::path::Path)
    where
        F: std::future::Future<Output = Result<BlobStorageBackend, StorageError>>,
    {
        use scp_platform::testing::blocking_pool::{
            blocking_pool_of_one, drive_while_the_blocking_pool_is_held,
        };

        let runtime = blocking_pool_of_one().expect("build the probe runtime");
        let outcome = runtime
            .block_on(drive_while_the_blocking_pool_is_held(open, || {
                created.exists()
            }))
            .expect("run the probe");
        assert!(
            !outcome.finished_while_held,
            "{label}: the open ran on the thread polling it"
        );
        assert!(
            !outcome.observed,
            "{label}: {} was created on the thread polling the open",
            created.display()
        );
        outcome
            .output
            .unwrap_or_else(|e| panic!("{label}: the open fails once the pool is free: {e}"));
        assert!(
            created.exists(),
            "{label}: the open creates {}",
            created.display()
        );
    }

    /// `BlobStorageBackend::sqlite` opens on the blocking pool.
    #[cfg(feature = "sqlite-blob")]
    #[test]
    fn sqlite_blob_store_opens_on_the_blocking_pool() {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let path = dir.path().join("blobs.db");
        assert_opens_on_the_blocking_pool(
            "sqlite",
            BlobStorageBackend::sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &path,
            ),
            &path,
        );
    }

    /// `BlobStorageBackend::redb` opens on the blocking pool.
    #[cfg(feature = "redb-blob")]
    #[test]
    fn redb_blob_store_opens_on_the_blocking_pool() {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let path = dir.path().join("blobs.redb");
        assert_opens_on_the_blocking_pool("redb", BlobStorageBackend::redb(&path), &path);
    }

    /// `BlobStorageBackend::combined` creates its directory and opens on the
    /// blocking pool.
    #[cfg(feature = "combined")]
    #[test]
    fn combined_node_store_opens_on_the_blocking_pool() {
        let dir = tempfile::tempdir().expect("create a temporary directory");
        let node_dir = dir.path().join("node");
        assert_opens_on_the_blocking_pool(
            "combined",
            BlobStorageBackend::combined(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &node_dir,
                &[0x5A; 32],
            ),
            &node_dir,
        );
    }
}
