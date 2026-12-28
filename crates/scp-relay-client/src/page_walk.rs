//! The reconnect catch-up page walk over one routing ID
//! (`09-security-model.md` §9.10.2, "The page walk").
//!
//! A node answers one `QUERY` with at most its `limit` blobs, in ascending
//! (`stored_at`, `blob_id`) order (`10-infrastructure-and-self-hosting.md`
//! §10.4.1). A reconnecting device therefore sends `QUERY` pages: while a
//! page returns as many blobs as its `limit`, the next page asks for the
//! blobs strictly after that page's cursor. This module holds the decision
//! each page takes, with no I/O, so the native client and the in-browser
//! client walk by one rule.

use crate::protocol::MAX_QUERY_LIMIT;

/// The `limit` every catch-up page sends (§9.10.2, "The page walk").
pub const CATCH_UP_PAGE_LIMIT: u32 = MAX_QUERY_LIMIT;

/// A (`stored_at`, `blob_id`) pair: a blob's place in a node's answer order,
/// and the cursor a page walk resumes after.
pub type PageCursor = (u64, [u8; 32]);

/// The `since` and `after_blob` of the next page's `QUERY`: `start` and no
/// `after_blob` for the first page, the cursor's pair after it.
#[must_use]
pub const fn query_fields(
    start: Option<u64>,
    cursor: Option<PageCursor>,
) -> (Option<u64>, Option<[u8; 32]>) {
    match cursor {
        Some((stored_at, blob_id)) => (Some(stored_at), Some(blob_id)),
        None => (start, None),
    }
}

/// What a page walk does after one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageStep {
    /// The page held as many blobs as its `limit`: ask for the blobs after
    /// this cursor.
    Next(PageCursor),
    /// The page held fewer blobs than its `limit`: the walk is complete.
    Done,
}

/// Why a page ends its routing ID's walk with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PageWalkError {
    /// The page held more blobs than the `limit` its `QUERY` sent.
    #[error("the page held {returned} blobs past its limit of {limit}")]
    OverLimit {
        /// The blobs the page held, or the `count` its `query_complete` named.
        returned: u32,
        /// The page's `limit`.
        limit: u32,
    },
    /// The device received fewer distinct pairs above the previous cursor
    /// than the page's `query_complete` `count`.
    #[error("the page named {count} blobs and the device received {received}")]
    FewerPairs {
        /// The page's `query_complete` `count`.
        count: u32,
        /// The distinct pairs above the previous cursor the device received.
        received: u32,
    },
}

/// The step after one page.
///
/// `count` is the page's `query_complete` `count`, and `received` the pair of
/// every `BLOB` the device received at the routing ID between sending the
/// `QUERY` and reading its `query_complete`. The cursor is the `count`-th
/// lowest distinct pair above `previous`. On a
/// routing ID the device does not subscribe to, `received` holds the page's
/// blobs alone and the cursor is the page's highest pair; on one it subscribes
/// to over the same connection, live `BLOB`s interleave with the page's, and
/// a live blob can only lower the cursor, which repeats a blob on the next
/// page and never skips one.
///
/// # Errors
///
/// [`PageWalkError::OverLimit`] for a `count` above `limit`, and
/// [`PageWalkError::FewerPairs`] when fewer than `count` distinct pairs above
/// `previous` were received. A cursor taken from pairs above `previous`
/// always rises above it, so a walk ends.
pub fn step_window(
    previous: Option<PageCursor>,
    limit: u32,
    count: u32,
    received: &[PageCursor],
) -> Result<PageStep, PageWalkError> {
    if count > limit {
        return Err(PageWalkError::OverLimit {
            returned: count,
            limit,
        });
    }
    let mut above: Vec<PageCursor> = received
        .iter()
        .copied()
        .filter(|pair| previous.is_none_or(|floor| *pair > floor))
        .collect();
    above.sort_unstable();
    above.dedup();
    let got = u32::try_from(above.len()).unwrap_or(u32::MAX);
    if got < count {
        return Err(PageWalkError::FewerPairs {
            count,
            received: got,
        });
    }
    if count < limit {
        return Ok(PageStep::Done);
    }
    let index = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .saturating_sub(1);
    let Some(cursor) = above.get(index).copied() else {
        return Ok(PageStep::Done);
    };
    Ok(PageStep::Next(cursor))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(stored_at: u64, id: u8) -> PageCursor {
        (stored_at, [id; 32])
    }

    #[test]
    fn the_first_page_asks_from_the_start_and_later_pages_from_the_cursor() {
        assert_eq!(query_fields(Some(7), None), (Some(7), None));
        assert_eq!(query_fields(None, None), (None, None));
        assert_eq!(
            query_fields(Some(7), Some(pair(9, 3))),
            (Some(9), Some([3; 32]))
        );
    }

    #[test]
    fn a_full_page_resumes_after_its_highest_pair() {
        let pairs = [pair(5, 2), pair(5, 9), pair(4, 7)];
        assert_eq!(
            step_window(None, 3, 3, &pairs),
            Ok(PageStep::Next(pair(5, 9)))
        );
    }

    #[test]
    fn a_short_page_ends_the_walk() {
        assert_eq!(step_window(None, 3, 1, &[pair(1, 1)]), Ok(PageStep::Done));
        assert_eq!(step_window(None, 3, 0, &[]), Ok(PageStep::Done));
    }

    #[test]
    fn a_page_past_its_limit_is_refused() {
        let pairs = [pair(1, 1), pair(1, 2), pair(1, 3)];
        assert_eq!(
            step_window(None, 2, 3, &pairs),
            Err(PageWalkError::OverLimit {
                returned: 3,
                limit: 2
            })
        );
    }

    /// Live blobs above the page's own blobs leave the cursor at the page's
    /// `count`-th pair; a pair at or below the previous cursor counts for
    /// nothing.
    #[test]
    fn a_window_cursor_is_the_count_th_pair_above_the_previous_cursor() {
        let received = [
            pair(9, 9),
            pair(3, 1),
            pair(2, 5),
            pair(3, 1),
            pair(4, 4),
            pair(1, 1),
        ];
        assert_eq!(
            step_window(Some(pair(1, 1)), 3, 3, &received),
            Ok(PageStep::Next(pair(4, 4)))
        );
    }

    #[test]
    fn a_window_with_fewer_pairs_than_its_count_is_refused() {
        assert_eq!(
            step_window(None, 3, 3, &[pair(1, 1), pair(1, 1), pair(2, 2)]),
            Err(PageWalkError::FewerPairs {
                count: 3,
                received: 2
            })
        );
    }
}
