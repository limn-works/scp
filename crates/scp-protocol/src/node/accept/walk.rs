//! The port to one node, and the page walk that decides how a source is read
//! to exhaustion (`09-security-model.md` §9.7.4.2 R9). The walk performs no
//! I/O: its caller sends each query through the port and feeds back the
//! page.
//!
//! R9: the cursor is the (`stored_at`, `blob_id`) of the last frame a page
//! returned, a source is exhausted when a page returns no frame, and a
//! verifier reads at most [`MAX_RETAINED_BYTES`] from one source.

use std::future::Future;

use scp_did::NodeUrl;
use scp_kel::constants::MAX_RETAINED_BYTES;
use scp_kel::{MaybeSend, SourceExhaustion};

/// One QUERY page a [`NodeListSource`] asks a node for (ADR-004
/// operation 4): every blob stored at `routing_id` after the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageQuery {
    /// The routing id queried.
    pub routing_id: [u8; 32],
    /// The cursor: the (`stored_at`, `blob_id`) of the last blob the walk
    /// read, or `None` on the first page.
    pub after: Option<(u64, [u8; 32])>,
}

/// One blob a node served on a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageBlob {
    /// `SHA-256(blob)`, which the port checks.
    pub blob_id: [u8; 32],
    /// When the node stored the blob.
    pub stored_at: u64,
    /// The blob.
    pub blob: Vec<u8>,
}

/// The port to the nodes a party reads: one QUERY page from one node. The
/// native transport and the browser transport each implement it.
pub trait NodeListSource {
    /// Why a page was not read. A refresh keeps it in its report across
    /// later reads, so it is `Send` wherever the port's futures are.
    type Error: MaybeSend;

    /// The page `query` names from the node `url` names, in the order the
    /// node served it.
    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + MaybeSend;
}

/// What one walk of one source read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceWalk<E> {
    /// The source.
    pub url: NodeUrl,
    /// Every blob the source served, in served order.
    pub blobs: Vec<Vec<u8>>,
    /// How far the walk read the source.
    pub exhaustion: SourceExhaustion,
    /// The port's error where the walk ended on one.
    pub failure: Option<E>,
    /// Whether the source answered any page, so a port error on the first
    /// query (a source that did not answer) tells apart from one after a
    /// page.
    pub answered: bool,
}

/// What one served blob costs against the fetch bound: its bytes and its
/// cursor, so a source that serves empty blobs still reaches the bound.
const CURSOR_COST: u64 = 40;

/// The walk of one source at one routing id, page by page until a page
/// returns no blob (R9).
///
/// A page whose cursor does not sort after the walk's cursor ends the walk
/// as [`SourceExhaustion::Failed`], because a node that serves a cursor
/// twice would hold the walk forever; reading more than
/// [`MAX_RETAINED_BYTES`], every blob counted, or, through
/// [`Self::feed_records`], more records than the walk's record bound, ends
/// it as [`SourceExhaustion::StoppedAtFetchBound`] and keeps what it read
/// before the bound; a port error ends it as [`SourceExhaustion::Failed`]
/// and is kept in [`SourceWalk::failure`].
#[derive(Debug)]
pub struct PageWalk<E> {
    walk: SourceWalk<E>,
    routing_id: [u8; 32],
    after: Option<(u64, [u8; 32])>,
    spent: u64,
    bound: u64,
    max_records: usize,
    records: usize,
    ended: bool,
}

impl<E> PageWalk<E> {
    /// A walk of `routing_id` on `url` under the fetch bound
    /// [`MAX_RETAINED_BYTES`].
    #[must_use]
    pub fn new(url: NodeUrl, routing_id: [u8; 32]) -> Self {
        Self::within(url, routing_id, u64::from(MAX_RETAINED_BYTES), usize::MAX)
    }

    /// A walk whose [`Self::feed_records`] keeps at most `max_records`
    /// records that pass the caller's step 1, under the fetch bound
    /// [`MAX_RETAINED_BYTES`] that every blob counts against: the `scp:nls:`
    /// read bounds its records by
    /// [`crate::node::list::MAX_NODE_LIST_RECORDS_PER_SOURCE`]
    /// (`09-security-model.md` §9.6.3 "The fetch").
    #[must_use]
    pub fn records(url: NodeUrl, routing_id: [u8; 32], max_records: usize) -> Self {
        Self::within(url, routing_id, u64::from(MAX_RETAINED_BYTES), max_records)
    }

    /// A walk under the fetch bound `bound` and the record bound
    /// `max_records`.
    pub(in crate::node) const fn within(
        url: NodeUrl,
        routing_id: [u8; 32],
        bound: u64,
        max_records: usize,
    ) -> Self {
        Self {
            walk: SourceWalk {
                url,
                blobs: Vec::new(),
                exhaustion: SourceExhaustion::Exhausted,
                failure: None,
                answered: false,
            },
            routing_id,
            after: None,
            spent: 0,
            bound,
            max_records,
            records: 0,
            ended: false,
        }
    }

    /// The source the walk reads.
    #[must_use]
    pub const fn url(&self) -> &NodeUrl {
        &self.walk.url
    }

    /// The next page to ask the source for, or `None` once the walk ended.
    #[must_use]
    pub const fn next_query(&self) -> Option<PageQuery> {
        if self.ended {
            None
        } else {
            Some(PageQuery {
                routing_id: self.routing_id,
                after: self.after,
            })
        }
    }

    /// Takes the source's answer to [`Self::next_query`], keeping every
    /// blob. An answer after the walk ended changes nothing.
    pub fn feed(&mut self, page: Result<Vec<PageBlob>, E>) {
        self.take_page(page, |walk, blob| {
            walk.walk.blobs.push(blob);
            true
        });
    }

    /// Takes the source's answer to [`Self::next_query`], running
    /// `step_one` on each blob as the page is read, and returns what it
    /// passed. A blob `step_one` refuses counts against the byte bound only
    /// and is dropped here; a blob it passes counts against the record
    /// bound too, and the record past that bound ends the walk as
    /// [`SourceExhaustion::StoppedAtFetchBound`] (`09-security-model.md`
    /// §9.6.3 "The fetch"). The walk keeps no blob in
    /// [`SourceWalk::blobs`].
    pub fn feed_records<T>(
        &mut self,
        page: Result<Vec<PageBlob>, E>,
        mut step_one: impl FnMut(&[u8]) -> Option<T>,
    ) -> Vec<T> {
        let mut passed = Vec::new();
        self.take_page(page, |walk, blob| {
            let Some(record) = step_one(&blob) else {
                return true;
            };
            if walk.records >= walk.max_records {
                walk.end(SourceExhaustion::StoppedAtFetchBound);
                return false;
            }
            walk.records += 1;
            passed.push(record);
            true
        });
        passed
    }

    /// Reads one page: a port error or an empty page ends the walk, each
    /// blob advances the cursor and counts its bytes against the fetch
    /// bound, and `take` gets each blob within the bound and returns
    /// whether the walk goes on.
    fn take_page(
        &mut self,
        page: Result<Vec<PageBlob>, E>,
        mut take: impl FnMut(&mut Self, Vec<u8>) -> bool,
    ) {
        if self.ended {
            return;
        }
        let page = match page {
            Ok(page) => {
                self.walk.answered = true;
                page
            }
            Err(e) => {
                self.end(SourceExhaustion::Failed);
                self.walk.failure = Some(e);
                return;
            }
        };
        if page.is_empty() {
            self.ended = true;
            return;
        }
        for blob in page {
            let cursor = (blob.stored_at, blob.blob_id);
            if self.after.is_some_and(|last| cursor <= last) {
                self.end(SourceExhaustion::Failed);
                return;
            }
            self.after = Some(cursor);
            self.spent = self
                .spent
                .saturating_add(u64::try_from(blob.blob.len()).unwrap_or(u64::MAX))
                .saturating_add(CURSOR_COST);
            if self.spent > self.bound {
                self.end(SourceExhaustion::StoppedAtFetchBound);
                return;
            }
            if !take(self, blob.blob) {
                return;
            }
        }
    }

    /// Ends the walk at `SOURCE_WALK_DEADLINE_SECS` (`09-security-model.md`
    /// §9.7.4.2 R9): the source ends unexhausted, exactly as one stopped at
    /// the fetch bound, and keeps what it served before the deadline. A
    /// walk that already ended keeps how it ended.
    pub const fn stop_at_walk_deadline(&mut self) {
        if !self.ended {
            self.end(SourceExhaustion::StoppedAtFetchBound);
        }
    }

    /// Ends the walk as [`SourceExhaustion::Failed`] where its page went
    /// unanswered past `RESOLUTION_SOURCE_DEADLINE_SECS`
    /// (`09-security-model.md` §9.18.17). A walk that already ended keeps
    /// how it ended.
    pub const fn fail_at_page_deadline(&mut self) {
        if !self.ended {
            self.end(SourceExhaustion::Failed);
        }
    }

    /// What the walk read, and how it ended. A walk its caller stops before
    /// it ended reports [`SourceExhaustion::Failed`].
    #[must_use]
    pub fn finish(mut self) -> SourceWalk<E> {
        if !self.ended {
            self.walk.exhaustion = SourceExhaustion::Failed;
        }
        self.walk
    }

    const fn end(&mut self, exhaustion: SourceExhaustion) {
        self.walk.exhaustion = exhaustion;
        self.ended = true;
    }
}
