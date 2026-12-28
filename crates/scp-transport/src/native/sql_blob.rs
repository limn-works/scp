//! The `blobs` table both `SQLite` blob stores share: `SqliteBlobStore`
//! (feature `sqlite-blob`) and `CombinedNodeStorage` (feature `combined`)
//! (spec §17.7, `SqliteBlobStore` Schema). The module compiles under either
//! feature alone, so it links to neither type.
//!
//! A retained record (`09-security-model.md` §9.10.12) stores NULL in
//! `blob_ttl` and `expires_at` and its admission counter in `admission`: no
//! live-row check expires it and TTL purge never deletes it. A TTL blob
//! stores NULL in `admission`. A retained record's branch mark rides in
//! `branches`, which is 0 on a TTL blob. Queries return rows in ascending
//! (`stored_at`, `blob_id`) order, resume after a [`QueryCursor`], and apply
//! a [`LifetimeFilter`] in the `WHERE` clause.
//!
//! A row is keyed by (`routing_id`, `blob_id`) together, so the same bytes
//! stored at two routing ids are two rows (spec §17.7 **Delete claims**);
//! `idx_blob` serves the reads and writes that reach every row of one
//! `blob_id`.
//!
//! A TTL row's delete claims (ADR-004 operation 1) ride in `delete_claims`,
//! the 32-byte `delete_token_hash`es concatenated in the order they were
//! added. A plain store writes the row with no claim, and a delete or a
//! purge drops the claims with the row. `store_claimed` and
//! `redeem_delete_claim` each run in one `IMMEDIATE` transaction, so the
//! read that decides and the write it makes are one step.

use scp_sqlite_pools::{Connection, OptionalExtension, TransactionBehavior};

use super::storage::{
    ClaimRedemption, ClaimedStore, LifetimeFilter, MAX_DELETE_CLAIMS, QueryCursor, StorageError,
    StoredBlob, StoredLifetime, lifetime_predicate, split_delete_claims,
};

/// Creates the `blobs` table and its indexes.
pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS blobs (
        routing_id BLOB NOT NULL,
        blob_id BLOB NOT NULL,
        recipient_hint BLOB,
        blob_ttl INTEGER,
        admission INTEGER,
        branches INTEGER NOT NULL DEFAULT 0,
        stored_at INTEGER NOT NULL,
        expires_at INTEGER,
        blob BLOB NOT NULL,
        delete_claims BLOB NOT NULL DEFAULT x'',
        PRIMARY KEY (routing_id, blob_id)
    ) WITHOUT ROWID;

    CREATE INDEX IF NOT EXISTS idx_blob ON blobs (blob_id);
    CREATE INDEX IF NOT EXISTS idx_routing ON blobs (routing_id, stored_at, blob_id);
    CREATE INDEX IF NOT EXISTS idx_expiry ON blobs (expires_at);";

/// The columns [`read_row`] reads, in order.
const COLUMNS: &str =
    "routing_id, blob_id, recipient_hint, blob_ttl, admission, stored_at, blob, branches";

/// The live-row predicate over `?2 = now`: a retained row never expires.
const LIVE: &str = "(expires_at IS NULL OR expires_at > ?2)";

/// The live TTL row predicate over `?2 = now`: the only rows that hold
/// delete claims.
const LIVE_TTL: &str = "(blob_ttl IS NOT NULL AND expires_at > ?2)";

fn internal(op: &str, e: &scp_sqlite_pools::SqliteError) -> StorageError {
    StorageError::Internal(format!("sqlite {op}: {e}"))
}

/// Reads a 32-byte column, failing the row on any other width.
fn column32(
    row: &scp_sqlite_pools::Row<'_>,
    index: usize,
    name: &str,
) -> Result<[u8; 32], scp_sqlite_pools::SqliteError> {
    let bytes: Vec<u8> = row.get(index)?;
    bytes.as_slice().try_into().map_err(|_| {
        scp_sqlite_pools::SqliteError::InvalidColumnType(
            index,
            name.to_owned(),
            scp_sqlite_pools::types::Type::Blob,
        )
    })
}

/// Reads a row of [`COLUMNS`]. A row carrying both a TTL and an admission
/// counter, or neither, or a TTL with a branch mark, fails as a conversion
/// error.
fn read_row(row: &scp_sqlite_pools::Row<'_>) -> Result<StoredBlob, scp_sqlite_pools::SqliteError> {
    let recipient_hint = match row.get::<_, Option<Vec<u8>>>(2)? {
        Some(_) => Some(column32(row, 2, "recipient_hint")?),
        None => None,
    };
    Ok(StoredBlob {
        routing_id: column32(row, 0, "routing_id")?,
        blob_id: column32(row, 1, "blob_id")?,
        recipient_hint,
        lifetime: StoredLifetime::from_columns(row.get(3)?, row.get(4)?, row.get(7)?).map_err(
            |e| {
                scp_sqlite_pools::SqliteError::FromSqlConversionFailure(
                    4,
                    scp_sqlite_pools::types::Type::Integer,
                    e.into(),
                )
            },
        )?,
        stored_at: row.get(5)?,
        blob: row.get(6)?,
    })
}

/// Writes `stored` at its (`routing_id`, `blob_id`) with `claims` as its
/// `delete_claims`, replacing the row held at that pair and no other.
fn insert(conn: &Connection, stored: &StoredBlob, claims: &[u8]) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR REPLACE INTO blobs
            (routing_id, blob_id, recipient_hint, blob_ttl, admission, stored_at, expires_at, blob,
             branches, delete_claims)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        scp_sqlite_pools::params![
            stored.routing_id.as_slice(),
            stored.blob_id.as_slice(),
            stored.recipient_hint.map(|h| h.to_vec()),
            stored.lifetime.ttl(),
            stored.lifetime.admission(),
            stored.stored_at,
            stored.lifetime.expires_at(stored.stored_at),
            stored.blob.as_slice(),
            stored.lifetime.branches(),
            claims,
        ],
    )
    .map_err(|e| internal("insert", &e))?;
    Ok(())
}

/// Stores `stored` at its pair with no delete claim.
pub(super) fn store(conn: &Connection, stored: StoredBlob) -> Result<StoredBlob, StorageError> {
    insert(conn, &stored, &[])?;
    Ok(stored)
}

/// Reads the live row [`super::storage::chosen_row`] picks among the rows
/// of `blob_id`: the retained row, else the TTL row with the lowest
/// (`stored_at`, `routing_id`).
pub(super) fn get(
    conn: &Connection,
    blob_id: &[u8; 32],
    now: u64,
) -> Result<Option<StoredBlob>, StorageError> {
    conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM blobs WHERE blob_id = ?1 AND {LIVE}
         ORDER BY (blob_ttl IS NOT NULL) ASC, stored_at ASC, routing_id ASC
         LIMIT 1"
    ))
    .map_err(|e| internal("prepare", &e))?
    .query_row(scp_sqlite_pools::params![blob_id.as_slice(), now], read_row)
    .optional()
    .map_err(|e| internal("get", &e))
}

/// Reads the live blobs of a routing id that `filter` admits after
/// `cursor`, in query order.
pub(super) fn query(
    conn: &Connection,
    routing_id: &[u8; 32],
    cursor: QueryCursor,
    filter: LifetimeFilter,
    limit: u32,
    now: u64,
) -> Result<Vec<StoredBlob>, StorageError> {
    // ?3 is the `stored_at` floor and ?4 the cursor's `blob_id`, or NULL for a
    // cursor without one; a row at the floor passes only above ?4. ?6 is the
    // lifetime filter's code.
    let lifetime = lifetime_predicate("?6");
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM blobs
             WHERE routing_id = ?1 AND {LIVE} AND {lifetime} AND stored_at >= ?3
               AND (?4 IS NULL OR stored_at > ?3 OR blob_id > ?4)
             ORDER BY stored_at ASC, blob_id ASC
             LIMIT ?5"
        ))
        .map_err(|e| internal("prepare", &e))?;
    let rows = stmt
        .query_map(
            scp_sqlite_pools::params![
                routing_id.as_slice(),
                now,
                cursor.floor(),
                cursor.after_blob().map(|id| id.to_vec()),
                limit,
                filter.sql_code(),
            ],
            read_row,
        )
        .map_err(|e| internal("query", &e))?;
    rows.map(|row| row.map_err(|e| internal("row", &e)))
        .collect()
}

/// Deletes every row of `blob_id`, at every routing id; `true` when a row
/// was removed.
pub(super) fn delete(conn: &Connection, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
    conn.execute(
        "DELETE FROM blobs WHERE blob_id = ?1",
        scp_sqlite_pools::params![blob_id.as_slice()],
    )
    .map(|n| n > 0)
    .map_err(|e| internal("delete", &e))
}

/// Rewrites the branch mark of every retained row of `blob_id`; `true` when
/// one was rewritten.
pub(super) fn set_branches(
    conn: &Connection,
    blob_id: &[u8; 32],
    branches: u16,
) -> Result<bool, StorageError> {
    conn.execute(
        "UPDATE blobs SET branches = ?2 WHERE blob_id = ?1 AND blob_ttl IS NULL",
        scp_sqlite_pools::params![blob_id.as_slice(), branches],
    )
    .map(|n| n > 0)
    .map_err(|e| internal("set branches", &e))
}

/// Deletes every expired TTL row, and no retained one.
pub(super) fn purge_expired(conn: &Connection, now: u64) -> Result<usize, StorageError> {
    conn.execute(
        "DELETE FROM blobs WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        scp_sqlite_pools::params![now],
    )
    .map_err(|e| internal("purge", &e))
}

/// Reads the live row at (`routing_id`, `blob_id`) with its `delete_claims`
/// value.
fn read_live_at(
    conn: &Connection,
    routing_id: &[u8; 32],
    blob_id: &[u8; 32],
    now: u64,
) -> Result<Option<(StoredBlob, Vec<u8>)>, StorageError> {
    conn.prepare_cached(&format!(
        "SELECT {COLUMNS}, delete_claims FROM blobs
         WHERE routing_id = ?1 AND blob_id = ?3 AND {LIVE}"
    ))
    .map_err(|e| internal("prepare", &e))?
    .query_row(
        scp_sqlite_pools::params![routing_id.as_slice(), now, blob_id.as_slice()],
        |row| Ok((read_row(row)?, row.get::<_, Vec<u8>>(8)?)),
    )
    .optional()
    .map_err(|e| internal("read row", &e))
}

/// Writes `claims` as the `delete_claims` of the row at the pair.
fn write_claims(
    conn: &Connection,
    routing_id: &[u8; 32],
    blob_id: &[u8; 32],
    claims: &[u8],
) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE blobs SET delete_claims = ?3 WHERE routing_id = ?1 AND blob_id = ?2",
        scp_sqlite_pools::params![routing_id.as_slice(), blob_id.as_slice(), claims],
    )
    .map_err(|e| internal("write claims", &e))?;
    Ok(())
}

/// The PUBLISH of a TTL row `stored` with `claim` (ADR-004 operation 1), in
/// one `IMMEDIATE` transaction: stores the row with the one claim where no
/// live row is held at its pair, replacing an expired one, or adds `claim`
/// to the live TTL row there that holds claims.
pub(super) fn store_claimed(
    conn: &mut Connection,
    stored: StoredBlob,
    claim: [u8; 32],
) -> Result<ClaimedStore, StorageError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| internal("begin", &e))?;
    let outcome = match read_live_at(&tx, &stored.routing_id, &stored.blob_id, stored.stored_at)? {
        None => {
            insert(&tx, &stored, &claim)?;
            ClaimedStore::Stored(stored)
        }
        Some((held, _)) if held.lifetime.is_retained() => ClaimedStore::Unclaimable(held),
        Some((held, mut claims)) => {
            let parsed = split_delete_claims(&claims)?;
            if parsed.is_empty() {
                ClaimedStore::Unclaimable(held)
            } else if parsed.len() >= MAX_DELETE_CLAIMS || parsed.contains(&claim) {
                ClaimedStore::Unchanged(held)
            } else {
                claims.extend_from_slice(&claim);
                write_claims(&tx, &held.routing_id, &held.blob_id, &claims)?;
                ClaimedStore::Added(held)
            }
        }
    };
    tx.commit().map_err(|e| internal("commit", &e))?;
    Ok(outcome)
}

/// Removes `claim` from every live TTL row of `blob_id` that holds it, and
/// deletes each such row left with no claim, in one `IMMEDIATE`
/// transaction (ADR-004 operation 5).
pub(super) fn redeem_delete_claim(
    conn: &mut Connection,
    blob_id: &[u8; 32],
    claim: &[u8; 32],
    now: u64,
) -> Result<ClaimRedemption, StorageError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| internal("begin", &e))?;
    let held: Vec<([u8; 32], Vec<u8>)> = {
        let mut stmt = tx
            .prepare_cached(&format!(
                "SELECT routing_id, delete_claims FROM blobs WHERE blob_id = ?1 AND {LIVE_TTL}"
            ))
            .map_err(|e| internal("prepare", &e))?;
        let rows = stmt
            .query_map(scp_sqlite_pools::params![blob_id.as_slice(), now], |row| {
                Ok((column32(row, 0, "routing_id")?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| internal("read claims", &e))?;
        rows.map(|row| row.map_err(|e| internal("row", &e)))
            .collect::<Result<_, _>>()?
    };
    let mut outcome = ClaimRedemption::NoMatch;
    for (routing_id, bytes) in held {
        let mut claims = split_delete_claims(&bytes)?;
        let Some(at) = claims.iter().position(|held| held == claim) else {
            continue;
        };
        claims.remove(at);
        if claims.is_empty() {
            tx.execute(
                "DELETE FROM blobs WHERE routing_id = ?1 AND blob_id = ?2",
                scp_sqlite_pools::params![routing_id.as_slice(), blob_id.as_slice()],
            )
            .map_err(|e| internal("delete", &e))?;
            outcome = ClaimRedemption::Deleted;
        } else {
            write_claims(&tx, &routing_id, blob_id, &claims.concat())?;
            if outcome == ClaimRedemption::NoMatch {
                outcome = ClaimRedemption::Removed;
            }
        }
    }
    tx.commit().map_err(|e| internal("commit", &e))?;
    Ok(outcome)
}

/// The delete claims of the live row at (`routing_id`, `blob_id`), in the
/// order added; empty when no live row is held there.
pub(super) fn delete_claims(
    conn: &Connection,
    routing_id: &[u8; 32],
    blob_id: &[u8; 32],
    now: u64,
) -> Result<Vec<[u8; 32]>, StorageError> {
    read_live_at(conn, routing_id, blob_id, now)?
        .map_or_else(|| Ok(Vec::new()), |(_, held)| split_delete_claims(&held))
}

/// Counts every stored row, expired or not.
pub(super) fn count(conn: &Connection) -> Result<usize, StorageError> {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
        .map_err(|e| internal("count", &e))?;
    usize::try_from(count)
        .map_err(|e| StorageError::Internal(format!("blob count {count} out of range: {e}")))
}
