//! The in-browser client's reconnect catch-up (`09-security-model.md`
//! §9.10.2, "The page walk" and "The point it last read").
//!
//! The client persists, per routing ID it holds, the highest `stored_at` it
//! has read (its read mark). On every reconnect it walks each routing ID by
//! `QUERY` pages from that mark less 5 seconds, or from the first stored blob
//! when it holds none. The client subscribes to every routing ID it walks
//! over the same socket, so the page's `BLOB`s interleave with live ones and
//! the cursor comes from [`scp_relay_client::page_walk::step_window`]. A walk
//! raises its routing ID's mark to each completed page's cursor and, when it
//! ends, to the highest `stored_at` it read. A live `BLOB` raises the mark
//! only while no walk of its routing ID is owed: a walk is owed from its
//! start until it ends at a short page, so a walk that an error, an unsent
//! `QUERY` or a crash ends early leaves the mark at its last completed page.
//!
//! A blob the client fails to process holds the mark below its `stored_at`
//! ([`CatchUp::hold`]) and leaves its routing ID owed, so no later page and
//! no live `BLOB` raises the mark past it. An owed routing ID with no walk in
//! flight is walked again [`OWED_WALK_RETRY`] after it became so
//! ([`CatchUp::schedule`], [`CatchUp::retry`]), and at every reconnect.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use scp_relay_client::ClientMessage;
use scp_relay_client::page_walk::{self, CATCH_UP_PAGE_LIMIT, PageCursor, PageStep};

/// The overlap a walk re-reads below its read mark (ADR-004 Connection
/// Recovery).
const SINCE_OVERLAP_SECS: u64 = 5;

/// How long an owed routing ID with no walk in flight waits for its next
/// walk while the connection stays up (`09-security-model.md` §9.10.2,
/// "The point it last read").
pub const OWED_WALK_RETRY: Duration = Duration::from_secs(30);

/// The bytes of one persisted read mark: the routing ID, then the mark as a
/// big-endian `u64`.
const MARK_RECORD_LEN: usize = 40;

/// One routing ID's walk in flight.
struct Walk {
    /// The `ref` of the page's `QUERY`, which its `query_complete` echoes.
    ref_id: String,
    /// The first page's `since`.
    start: Option<u64>,
    /// The previous page's cursor, `None` on the first page.
    cursor: Option<PageCursor>,
    /// The page's index, from 0.
    page: u32,
    /// The pair of every `BLOB` received at the routing ID since the page's
    /// `QUERY` went out.
    received: Vec<PageCursor>,
    /// The highest `stored_at` the walk received.
    high: Option<u64>,
}

/// What a terminal answer did to a walk.
pub enum PageAnswer {
    /// Send `query` for the walk's next page.
    Next {
        /// The next page's `QUERY`.
        query: ClientMessage,
        /// Whether the completed page raised the routing ID's mark.
        raised: bool,
    },
    /// The walk ended; raise the routing ID's mark to `high`.
    Done {
        /// The highest `stored_at` the walk received.
        high: Option<u64>,
    },
    /// The page failed; the walk ended, stays owed, and the mark stays at
    /// the last completed page.
    Failed {
        /// The failed page's index.
        page: u32,
        /// Why the page failed.
        reason: String,
    },
}

/// The read marks and the walks in flight.
#[derive(Default)]
pub struct CatchUp {
    /// The highest `stored_at` read, per routing ID.
    marks: HashMap<[u8; 32], u64>,
    /// The walk in flight, per routing ID.
    walks: HashMap<[u8; 32], Walk>,
    /// The routing IDs whose walk started and has not ended at a short
    /// page with every blob processed: a live `BLOB` there raises no mark.
    owed: HashSet<[u8; 32]>,
    /// Per routing ID, the lowest `stored_at` of a blob the client failed to
    /// process since the routing ID's last walk started: the mark stays
    /// below it.
    held: HashMap<[u8; 32], u64>,
    /// The owed routing IDs whose next walk is scheduled.
    scheduled: HashSet<[u8; 32]>,
    /// The number the next page's `ref` carries.
    next_ref: u64,
}

impl CatchUp {
    /// Starts (or restarts) the walk of `routing_id` and returns its first
    /// page's `QUERY`.
    pub fn start(&mut self, routing_id: [u8; 32]) -> ClientMessage {
        let start = self
            .marks
            .get(&routing_id)
            .map(|mark| mark.saturating_sub(SINCE_OVERLAP_SECS));
        let walk = Walk {
            ref_id: self.fresh_ref(),
            start,
            cursor: None,
            page: 0,
            received: Vec::new(),
            high: None,
        };
        let query = page_query(routing_id, &walk);
        self.walks.insert(routing_id, walk);
        self.owed.insert(routing_id);
        // The walk re-reads every blob above the mark, a held one included.
        self.held.remove(&routing_id);
        self.scheduled.remove(&routing_id);
        query
    }

    /// Holds the mark of `routing_id` below `stored_at`, the time of a blob
    /// the client failed to process there, and leaves the routing ID owed
    /// until a walk reads every blob above the mark without a failure.
    pub fn hold(&mut self, routing_id: [u8; 32], stored_at: u64) {
        let held = self.held.entry(routing_id).or_insert(stored_at);
        *held = (*held).min(stored_at);
        self.owed.insert(routing_id);
    }

    /// Marks the next walk of `routing_id` scheduled, and returns whether
    /// the caller must schedule it: the routing ID is owed, no walk of it is
    /// in flight, and none is scheduled.
    pub fn schedule(&mut self, routing_id: [u8; 32]) -> bool {
        if !self.owed.contains(&routing_id) || self.walks.contains_key(&routing_id) {
            return false;
        }
        self.scheduled.insert(routing_id)
    }

    /// Starts the scheduled walk of `routing_id` and returns its first
    /// page's `QUERY`, or `None` when the routing ID is no longer owed, or a
    /// walk of it started since it was scheduled.
    pub fn retry(&mut self, routing_id: [u8; 32]) -> Option<ClientMessage> {
        if !self.scheduled.remove(&routing_id)
            || !self.owed.contains(&routing_id)
            || self.walks.contains_key(&routing_id)
        {
            return None;
        }
        Some(self.start(routing_id))
    }

    /// Drops the walk of `routing_id`, whose `QUERY` never left; the walk
    /// stays owed.
    pub fn abandon(&mut self, routing_id: &[u8; 32]) {
        self.walks.remove(routing_id);
    }

    /// Raises the mark of `routing_id` to the `stored_at` of a live `BLOB`
    /// read there, unless a walk of the routing ID is owed, and returns
    /// whether the mark rose.
    pub fn raise_live(&mut self, routing_id: [u8; 32], stored_at: u64) -> bool {
        if self.owed.contains(&routing_id) {
            return false;
        }
        self.raise(routing_id, stored_at)
    }

    /// Records a `BLOB` received at `routing_id` for the walk in flight there,
    /// and returns whether one is.
    pub fn observe(&mut self, routing_id: &[u8; 32], pair: PageCursor) -> bool {
        let Some(walk) = self.walks.get_mut(routing_id) else {
            return false;
        };
        walk.received.push(pair);
        walk.high = walk.high.max(Some(pair.0));
        true
    }

    /// Removes and returns the walk whose page `ref_id` names, with its
    /// routing ID.
    fn take_walk(&mut self, ref_id: &str) -> Option<([u8; 32], Walk)> {
        let routing_id = *self.walks.iter().find(|(_, walk)| walk.ref_id == ref_id)?.0;
        self.walks
            .remove(&routing_id)
            .map(|walk| (routing_id, walk))
    }

    /// Applies a `query_complete` `count` to the walk whose page `ref_id`
    /// names; `None` when no walk's page does.
    pub fn complete(&mut self, ref_id: &str, count: u32) -> Option<([u8; 32], PageAnswer)> {
        let (routing_id, mut walk) = self.take_walk(ref_id)?;
        let answer =
            match page_walk::step_window(walk.cursor, CATCH_UP_PAGE_LIMIT, count, &walk.received) {
                Ok(PageStep::Done) => {
                    // A blob that failed holds the routing ID owed, so the
                    // next walk reads it again.
                    if !self.held.contains_key(&routing_id) {
                        self.owed.remove(&routing_id);
                    }
                    PageAnswer::Done { high: walk.high }
                }
                Ok(PageStep::Next(cursor)) => {
                    // Every stored blob at or below the cursor is read, so
                    // the mark may rise to it before the walk ends.
                    let raised = self.raise(routing_id, cursor.0);
                    walk.cursor = Some(cursor);
                    walk.page = walk.page.saturating_add(1);
                    walk.received.clear();
                    walk.ref_id = self.fresh_ref();
                    let query = page_query(routing_id, &walk);
                    self.walks.insert(routing_id, walk);
                    PageAnswer::Next { query, raised }
                }
                Err(e) => PageAnswer::Failed {
                    page: walk.page,
                    reason: e.to_string(),
                },
            };
        Some((routing_id, answer))
    }

    /// Ends the walk whose page `ref_id` names on the node's `ERR`; `None`
    /// when no walk's page does.
    pub fn fail(&mut self, ref_id: &str, reason: String) -> Option<([u8; 32], PageAnswer)> {
        let (routing_id, walk) = self.take_walk(ref_id)?;
        Some((
            routing_id,
            PageAnswer::Failed {
                page: walk.page,
                reason,
            },
        ))
    }

    /// Raises the mark of `routing_id` to `stored_at`, but never to or past
    /// a held blob ([`Self::hold`]), and returns whether it rose. A live
    /// `BLOB` goes through [`Self::raise_live`].
    pub fn raise(&mut self, routing_id: [u8; 32], stored_at: u64) -> bool {
        let stored_at = self
            .held
            .get(&routing_id)
            .map_or(stored_at, |held| stored_at.min(held.saturating_sub(1)));
        let mark = self.marks.entry(routing_id).or_insert(0);
        if stored_at > *mark {
            *mark = stored_at;
            return true;
        }
        false
    }

    /// The persisted form of the marks of `routing_ids`: one 40-byte record per
    /// routing ID that holds a mark.
    pub fn encode(&self, routing_ids: &[[u8; 32]]) -> Vec<u8> {
        let mut out = Vec::with_capacity(routing_ids.len() * MARK_RECORD_LEN);
        for routing_id in routing_ids {
            if let Some(mark) = self.marks.get(routing_id) {
                out.extend_from_slice(routing_id);
                out.extend_from_slice(&mark.to_be_bytes());
            }
        }
        out
    }

    /// Installs the marks of a persisted record.
    ///
    /// # Errors
    ///
    /// A message naming the defect when `bytes` is not a whole number of
    /// 40-byte records.
    pub fn install(&mut self, bytes: &[u8]) -> Result<(), String> {
        let (records, rest) = bytes.as_chunks::<MARK_RECORD_LEN>();
        if !rest.is_empty() {
            return Err(format!(
                "a read-mark record of {} bytes is not a whole number of {MARK_RECORD_LEN}-byte entries",
                bytes.len()
            ));
        }
        for record in records {
            let (routing_id, mark) = record.split_at(32);
            let routing_id: [u8; 32] = routing_id.try_into().map_err(|_| "routing id length")?;
            let mark: [u8; 8] = mark.try_into().map_err(|_| "mark length")?;
            self.raise(routing_id, u64::from_be_bytes(mark));
        }
        Ok(())
    }

    /// The marks of every persisted record in `records`.
    ///
    /// # Errors
    ///
    /// As [`Self::install`], for the first torn record.
    pub fn restore(records: &[Vec<u8>]) -> Result<Self, String> {
        let mut catch_up = Self::default();
        for record in records {
            catch_up.install(record)?;
        }
        Ok(catch_up)
    }

    /// Forgets the marks and walks of `routing_ids`.
    pub fn forget(&mut self, routing_ids: &[[u8; 32]]) {
        for routing_id in routing_ids {
            self.marks.remove(routing_id);
            self.walks.remove(routing_id);
            self.owed.remove(routing_id);
            self.held.remove(routing_id);
            self.scheduled.remove(routing_id);
        }
    }

    /// A `ref` no page in flight carries.
    fn fresh_ref(&mut self) -> String {
        let ref_id = format!("catch-up-{}", self.next_ref);
        self.next_ref = self.next_ref.wrapping_add(1);
        ref_id
    }
}

/// `routing_id` as lowercase hex, the form a [`crate::ClientError::CatchUpPageFailed`]
/// names it in.
pub fn hex_routing_id(routing_id: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    routing_id
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The `QUERY` of `walk`'s current page at `routing_id`.
fn page_query(routing_id: [u8; 32], walk: &Walk) -> ClientMessage {
    let (since, after_blob) = page_walk::query_fields(walk.start, walk.cursor);
    ClientMessage::Query {
        ref_id: Some(walk.ref_id.clone()),
        routing_id,
        since,
        after_blob,
        limit: Some(CATCH_UP_PAGE_LIMIT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ref`, `since` and `after_blob` of a catch-up `QUERY`.
    type QueryFields = (String, Option<u64>, Option<[u8; 32]>);

    /// The [`QueryFields`] of `query`.
    fn fields(query: &ClientMessage) -> Result<QueryFields, String> {
        match query {
            ClientMessage::Query {
                ref_id: Some(ref_id),
                since,
                after_blob,
                limit: Some(CATCH_UP_PAGE_LIMIT),
                ..
            } => Ok((ref_id.clone(), *since, *after_blob)),
            other => Err(format!("not a catch-up QUERY: {other:?}")),
        }
    }

    /// A `blob_id` whose first four bytes are `i`.
    fn id(i: u32) -> [u8; 32] {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        id
    }

    /// The first page starts at the mark less 5 s; a page with fewer distinct
    /// pairs than its `count` fails the walk; a full page asks for the blobs
    /// after its `count`-th pair; the walk raises no mark before it ends, and
    /// it reports the highest `stored_at` of all its pages when it does.
    #[test]
    fn a_walk_starts_below_the_mark_and_resumes_after_each_full_page() -> Result<(), String> {
        let rid = [7; 32];
        let mut catch_up = CatchUp::default();
        catch_up.raise(rid, 100);
        let (first_ref, since, after) = fields(&catch_up.start(rid))?;
        assert_eq!((since, after), (Some(95), None));
        for i in 0..CATCH_UP_PAGE_LIMIT {
            assert!(catch_up.observe(&rid, (96 + u64::from(i / 10), [0; 32])));
        }
        // 1,000 BLOBs with only 100 distinct pairs: fewer pairs than count.
        assert!(matches!(
            catch_up.complete(&first_ref, CATCH_UP_PAGE_LIMIT),
            Some((r, PageAnswer::Failed { page: 0, .. })) if r == rid
        ));
        assert!(!catch_up.observe(&rid, (1, [0; 32])), "the walk ended");
        assert!(
            catch_up.complete(&first_ref, 0).is_none(),
            "an old ref names no walk"
        );

        let (ref_id, _, _) = fields(&catch_up.start(rid))?;
        assert_ne!(ref_id, first_ref, "a restarted walk takes a fresh ref");
        for i in 0..CATCH_UP_PAGE_LIMIT {
            catch_up.observe(&rid, (200, id(i)));
        }
        let Some((
            _,
            PageAnswer::Next {
                query: next,
                raised,
            },
        )) = catch_up.complete(&ref_id, CATCH_UP_PAGE_LIMIT)
        else {
            return Err("a full page asks for the next".to_owned());
        };
        let (next_ref, since, after) = fields(&next)?;
        assert_eq!(
            (since, after),
            (Some(200), Some(id(CATCH_UP_PAGE_LIMIT - 1)))
        );
        assert!(raised);
        assert_eq!(
            catch_up.encode(&[rid]),
            [rid.as_slice(), &200u64.to_be_bytes()].concat(),
            "a completed page raises the mark to its cursor"
        );
        assert!(matches!(
            catch_up.complete(&next_ref, 0),
            Some((_, PageAnswer::Done { high: Some(200) }))
        ));
        assert!(catch_up.fail("catch-up-999", "e".to_owned()).is_none());
        Ok(())
    }

    /// A live `BLOB` raises no mark while a walk of its routing ID is owed:
    /// after a failed page, after an abandoned first page, and until a walk
    /// ends at a short page. Then it raises the mark again.
    ///
    /// Mutant: `fail` (or `abandon`) also clears `owed`; the live `BLOB` at
    /// 700 raises the mark past the blobs the failed walk never read.
    #[test]
    fn a_live_blob_raises_no_mark_while_a_walk_is_owed() -> Result<(), String> {
        let rid = [9; 32];
        let mut catch_up = CatchUp::default();
        assert!(catch_up.raise_live(rid, 100), "no walk was ever owed");

        let (first_ref, _, _) = fields(&catch_up.start(rid))?;
        assert!(!catch_up.raise_live(rid, 650), "a walk in flight is owed");
        assert!(matches!(
            catch_up.fail(&first_ref, "rate limited".to_owned()),
            Some((_, PageAnswer::Failed { page: 0, .. }))
        ));
        assert!(!catch_up.raise_live(rid, 700), "a failed walk stays owed");

        let _ = catch_up.start(rid);
        catch_up.abandon(&rid);
        assert!(
            !catch_up.raise_live(rid, 800),
            "an abandoned walk stays owed"
        );
        assert_eq!(
            catch_up.encode(&[rid]),
            [rid.as_slice(), &100u64.to_be_bytes()].concat()
        );

        let (ref_id, since, _) = fields(&catch_up.start(rid))?;
        assert_eq!(since, Some(95), "the next walk starts below the old mark");
        assert!(matches!(
            catch_up.complete(&ref_id, 0),
            Some((_, PageAnswer::Done { high: None }))
        ));
        assert!(
            catch_up.raise_live(rid, 900),
            "a walk that ended is not owed"
        );
        Ok(())
    }

    /// A blob the client failed to process holds the mark below it: a
    /// completed page whose cursor passes the blob raises the mark only to
    /// just below it, the walk that ends stays owed, a live `BLOB` raises
    /// nothing, and the next walk starts below the failed blob.
    ///
    /// Mutant: `raise` ignores `held`; the completed page raises the mark to
    /// its cursor at 200, past the failed blob at 150.
    #[test]
    fn a_blob_that_failed_holds_the_mark_below_it() -> Result<(), String> {
        let rid = [5; 32];
        let mut catch_up = CatchUp::default();
        let (ref_id, _, _) = fields(&catch_up.start(rid))?;
        for i in 0..CATCH_UP_PAGE_LIMIT {
            let stored_at = 100 + u64::from(i / 10);
            catch_up.observe(&rid, (stored_at, id(i)));
            if stored_at == 150 && i % 10 == 0 {
                catch_up.hold(rid, stored_at);
            }
        }
        let Some((_, PageAnswer::Next { query, raised })) =
            catch_up.complete(&ref_id, CATCH_UP_PAGE_LIMIT)
        else {
            return Err("a full page asks for the next".to_owned());
        };
        assert!(raised);
        assert_eq!(
            catch_up.encode(&[rid]),
            [rid.as_slice(), &149u64.to_be_bytes()].concat(),
            "the mark stops below the failed blob"
        );
        let (next_ref, _, _) = fields(&query)?;
        assert!(matches!(
            catch_up.complete(&next_ref, 0),
            Some((_, PageAnswer::Done { .. }))
        ));
        assert!(
            !catch_up.raise(rid, 300),
            "a held mark does not rise past the blob"
        );
        assert!(
            !catch_up.raise_live(rid, 400),
            "a walk that read a failed blob stays owed"
        );
        let (_, since, _) = fields(&catch_up.start(rid))?;
        assert_eq!(
            since,
            Some(144),
            "the next walk reads the failed blob again"
        );
        Ok(())
    }

    /// An owed routing ID with no walk in flight is scheduled once, and the
    /// scheduled retry starts a walk only while the routing ID is still owed
    /// and no walk of it started since.
    ///
    /// Mutant: `fail` clears `owed`; `schedule` answers false after the
    /// failed page and no retry is ever scheduled.
    #[test]
    fn an_owed_routing_id_is_walked_again_once_per_schedule() -> Result<(), String> {
        let rid = [6; 32];
        let mut catch_up = CatchUp::default();
        assert!(
            !catch_up.schedule(rid),
            "a routing ID never walked is not owed"
        );
        let (ref_id, _, _) = fields(&catch_up.start(rid))?;
        assert!(!catch_up.schedule(rid), "a walk in flight needs no retry");
        assert!(catch_up.fail(&ref_id, "rate limited".to_owned()).is_some());
        assert!(catch_up.schedule(rid), "a failed walk is scheduled");
        assert!(!catch_up.schedule(rid), "one retry is scheduled at a time");
        let retry = catch_up
            .retry(rid)
            .ok_or("the scheduled retry starts a walk")?;
        let (retry_ref, _, _) = fields(&retry)?;
        assert!(catch_up.retry(rid).is_none(), "a retry runs once");

        assert!(
            catch_up
                .fail(&retry_ref, "rate limited".to_owned())
                .is_some()
        );
        assert!(catch_up.schedule(rid));
        let _ = catch_up.start(rid);
        assert!(
            catch_up.retry(rid).is_none(),
            "a reconnect's walk replaces the scheduled retry"
        );
        catch_up.forget(&[rid]);
        assert!(
            !catch_up.schedule(rid),
            "a forgotten routing ID is not owed"
        );
        Ok(())
    }

    #[test]
    fn marks_round_trip_and_a_torn_record_is_refused() -> Result<(), String> {
        let mut catch_up = CatchUp::default();
        catch_up.raise([1; 32], 10);
        catch_up.raise([2; 32], 20);
        let bytes = catch_up.encode(&[[1; 32], [2; 32], [3; 32]]);
        assert_eq!(bytes.len(), 2 * MARK_RECORD_LEN);
        let restored = CatchUp::restore(std::slice::from_ref(&bytes))?;
        assert_eq!(restored.encode(&[[1; 32], [2; 32]]), bytes);
        assert!(CatchUp::restore(&[bytes[..39].to_vec()]).is_err());
        Ok(())
    }

    #[test]
    fn a_routing_id_reads_as_lowercase_hex() {
        assert_eq!(hex_routing_id(&[0xAB; 32]), "ab".repeat(32));
    }
}
