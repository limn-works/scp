//! The publication decisions a publisher takes for each entry of the
//! publication set (`03-identity.md` §3.10.5, §3.10.6, §3.10.10;
//! `09-security-model.md` §9.7.4.2 R10).
//!
//! The publisher reads each entry through [`super::NodeListSource`] to
//! learn which events it holds, cuts the events it lacks into frames that
//! fit the entry's declared ceiling ([`plan_entry`]), sends them one at a
//! time through [`NodePublisher`], and reads the first answer that is not
//! [`PublishAnswer::Stored`] as the entry's [`EntryResult`]. Every function
//! here is pure, so the native transport and the browser client take the
//! same decisions over their own ports.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::BuildHasher;
use std::time::Duration;

use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::MAX_EVENTS_PER_FRAME;
use scp_kel::{EventUnit, MaybeSend, decode_event};
use sha2::{Digest, Sha256};

use super::frame::RECORD_FRAME_PREFIX_LEN;
use super::key_events::{KeyEventFrameError, decode_key_event_frame, encode_key_event_frame};
use crate::envelope::did_record::MAX_BLOB_SIZE;

/// A node's answer to one PUBLISH it received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublishAnswer {
    /// The node answered `OK`: it stored the blob.
    Stored,
    /// The node answered ADR-004's `ERR` with `code`.
    Refused {
        /// The ADR-004 error code.
        code: u16,
    },
}

/// The port a publisher sends PUBLISH through: one retained PUBLISH to one
/// node. The native transport implements it over its node client.
pub trait NodePublisher {
    /// Why the node answered nothing: the dial failed or passed its
    /// deadline, or the link closed before the answer.
    type PublishError: MaybeSend;

    /// Sends `blob` at `routing_id` to the node `url` names with the wire's
    /// `retain` flag set and no `blob_ttl`, the form every retained kind
    /// of `09-security-model.md` §9.10.12 requires (`03-identity.md`
    /// §3.10.5), and returns the node's answer.
    fn publish_retained(
        &self,
        url: &NodeUrl,
        routing_id: [u8; 32],
        blob: Vec<u8>,
    ) -> impl Future<Output = Result<PublishAnswer, Self::PublishError>> + MaybeSend;
}

/// What one entry answered. Every SDK binding carries the type name and
/// every variant name verbatim (`03-identity.md` §3.10.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryResult {
    /// The entry stored the write.
    Accepted,
    /// The entry answered ADR-004's `4020` `RATE_LIMITED`. The publisher fills
    /// the figures from what it holds: the ceiling is the
    /// `rate_limit_publish` term the entry declared, and the retry interval
    /// is the wait the publisher's own counter measured.
    Refused {
        /// The entry's declared publishes per minute.
        ceiling_per_minute: u64,
        /// The wait the publisher's counter measured.
        retry_after_seconds: u64,
    },
    /// The entry answered and named no declared term, carrying the wire
    /// code it sent (`4040`, `4044`, `4010`, `5001`, `5000`, `5002`).
    Failed {
        /// The ADR-004 code.
        code: u16,
    },
    /// The entry answered nothing.
    Unreachable,
    /// The publisher sent the entry nothing (§3.10.5).
    NotSent {
        /// Why.
        reason: NotSentReason,
    },
}

/// Why the publisher sent an entry nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotSentReason {
    /// The entry's declared `max_blob_size` admits no segment of the chain.
    SegmentTooLarge,
    /// The next frame is one this entry answered with `4044` that the
    /// publisher's own check passed, so the publisher recorded the entry as
    /// a non-conforming node for that frame and sends it there in no later
    /// cycle (`09-security-model.md` §9.7.4.2 R10).
    NonConforming,
    /// The entry lacks an own event the publisher's check discarded in this
    /// cycle or an earlier one, and the publisher frames no event from that
    /// one on (`03-identity.md` §3.10.5).
    OwnEventDiscarded,
}

/// ADR-004's `4020` `RATE_LIMITED`.
pub const RATE_LIMITED: u16 = 4020;

/// ADR-004's `4044` `KEY_EVENT_ILLEGAL`.
pub const KEY_EVENT_ILLEGAL: u16 = 4044;

/// How long one entry's run, its walk, its `read_policy` read and every
/// frame, may take before the entry is `Unreachable` (`03-identity.md`
/// §3.10.5).
pub const PUBLISH_ENTRY_DEADLINE_SECS: u64 = 300;

/// How long a non-conforming record holds before the publisher sends that
/// frame to that entry once more (`03-identity.md` §3.10.5).
pub const NON_CONFORMING_RETENTION_SECS: u64 = 604_800;

/// The most refusal keys the publisher keeps for one entry of one identity.
pub const MAX_REFUSALS_PER_ENTRY: usize = 64;

/// The most refusal keys the publisher keeps for one identity.
pub const MAX_REFUSALS_PER_IDENTITY: usize = 4_096;

/// The `rate_limit_publish` a node that declares none runs under
/// (`18-addressability-and-deployment.md` §18.3.3).
pub const DEFAULT_RATE_LIMIT_PUBLISH: u64 = 6_000;

/// `first_sequence` (8), `last_sequence` (8) and `event_count` (4) after the
/// 33-byte prefix: the bytes a key-event frame holds besides its events
/// (`09-security-model.md` §9.10.12).
pub const KEY_EVENT_FRAME_OVERHEAD: usize = RECORD_FRAME_PREFIX_LEN + 20;

/// The largest frame an entry admits.
///
/// That is its declared `max_blob_size`, never above the protocol's blob
/// bound, which an entry declaring no ceiling of its own runs under
/// (`18-addressability-and-deployment.md` §18.3.3).
#[must_use]
pub fn frame_ceiling(declared: Option<u64>) -> usize {
    declared.map_or(MAX_BLOB_SIZE, |declared| {
        usize::try_from(declared).map_or(MAX_BLOB_SIZE, |declared| declared.min(MAX_BLOB_SIZE))
    })
}

/// Why a chain handed to the publisher cannot be framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainShapeError {
    /// The chain holds no event.
    #[error("the chain holds no event")]
    Empty,
    /// The unit at `index` does not decode as an event.
    #[error("the unit at {0} does not decode as an event")]
    Unreadable(usize),
    /// The unit at `index` carries another sequence than its position: an
    /// event's sequence is its predecessor's plus one and the inception's is
    /// zero (`09-security-model.md` §9.7.4.2).
    #[error("the unit at {index} carries sequence {found}")]
    SequenceMismatch {
        /// The unit's position, which its sequence must equal.
        index: usize,
        /// The sequence the unit carries.
        found: u64,
    },
}

/// The preimage digest of each unit of `chain`, in chain order, checking
/// that each decodes and that its sequence is its position.
///
/// # Errors
///
/// [`ChainShapeError`] for an empty chain, a unit that does not decode, or a
/// sequence other than the unit's position.
pub fn chain_digests(chain: &[&[u8]]) -> Result<Vec<[u8; 32]>, ChainShapeError> {
    if chain.is_empty() {
        return Err(ChainShapeError::Empty);
    }
    chain
        .iter()
        .enumerate()
        .map(|(index, unit)| match decode_event(unit, 0) {
            EventUnit::Read(read) => {
                let found = read.header().sequence();
                if u64::try_from(index).ok() == Some(found) {
                    Ok(read.raw().event_digest())
                } else {
                    Err(ChainShapeError::SequenceMismatch { index, found })
                }
            }
            EventUnit::Unframed | EventUnit::NoSeparator | EventUnit::HeaderFailed(_) => {
                Err(ChainShapeError::Unreadable(index))
            }
        })
        .collect()
}

/// The digests among `chain` of the events `blob` carries, where `blob` is
/// a key-event frame of `identifier`; nothing for any other blob.
///
/// A publisher folds each served page through this and keeps no blob
/// (`03-identity.md` §3.10.5), so what it holds for one entry is bounded by
/// the chain, 32 bytes per event, and never by what the entry serves.
#[must_use]
pub fn own_digests_in<H: BuildHasher>(
    identifier: &Identifier,
    blob: &[u8],
    chain: &HashSet<[u8; 32], H>,
) -> Vec<[u8; 32]> {
    decode_key_event_frame(blob)
        .ok()
        .filter(|frame| frame.identifier() == *identifier)
        .map(|frame| {
            frame
                .events()
                .map(super::key_events::FrameEvent::digest)
                .filter(|digest| chain.contains(digest))
                .collect()
        })
        .unwrap_or_default()
}

/// The position of the first event of the chain whose digest `held` lacks.
///
/// It is the chain's length where `held` lacks none (§3.10.5: the publisher
/// sends an entry only the events it does not hold, from the first it
/// lacks).
#[must_use]
pub fn first_lacking<H: BuildHasher>(digests: &[[u8; 32]], held: &HashSet<[u8; 32], H>) -> usize {
    digests
        .iter()
        .position(|digest| !held.contains(digest))
        .unwrap_or(digests.len())
}

/// Why the events from one position cannot be framed for one entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SegmentError {
    /// An event does not fit one frame under the entry's ceiling.
    #[error("an event does not fit one frame under the entry's ceiling")]
    TooLarge,
    /// The frame encoder refused a segment.
    #[error(transparent)]
    Frame(#[from] KeyEventFrameError),
}

/// The events of `chain` from `from` on, cut into frames.
///
/// The frames are contiguous, of at most `MAX_EVENTS_PER_FRAME` events and
/// at most `ceiling` bytes each, cut greedily in sequence order (§3.10.5).
/// Each unit's sequence is its position, which [`chain_digests`] checks.
///
/// # Errors
///
/// [`SegmentError::TooLarge`] where one event does not fit a frame under
/// `ceiling`: a segment carries at least one whole event, so the entry
/// admits no segment of the chain.
pub fn segment(
    identifier: &Identifier,
    chain: &[&[u8]],
    from: usize,
    ceiling: usize,
) -> Result<Vec<Vec<u8>>, SegmentError> {
    let per_frame = usize::try_from(MAX_EVENTS_PER_FRAME).unwrap_or(usize::MAX);
    let mut frames = Vec::new();
    let mut start = from;
    while start < chain.len() {
        let mut end = start;
        let mut size = KEY_EVENT_FRAME_OVERHEAD;
        while let Some(unit) = chain.get(end) {
            let next = size.saturating_add(unit.len());
            if end - start == per_frame || next > ceiling {
                break;
            }
            size = next;
            end += 1;
        }
        if end == start {
            return Err(SegmentError::TooLarge);
        }
        let first = u64::try_from(start).map_err(|_| SegmentError::TooLarge)?;
        frames.push(encode_key_event_frame(
            identifier,
            first,
            &chain[start..end],
        )?);
        start = end;
    }
    Ok(frames)
}

/// What a publisher sends one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryPlan {
    /// The entry serves every event of the chain: it holds the write, and
    /// its result is [`EntryResult::Accepted`] with no frame sent.
    Held,
    /// The publisher sends the entry nothing.
    NotSent(NotSentReason),
    /// The frames to send, in sequence order, each with its refusal key
    /// ([`frame_refusal_key`]), and why the plan stops short of the chain's
    /// head where it does: the entry's result is that reason once it stored
    /// every frame.
    Send {
        /// The frames.
        frames: Vec<PlannedFrame>,
        /// Why the frames end before the chain's head, if they do.
        short: Option<NotSentReason>,
    },
}

/// One frame a plan sends, and the key a `4044` to it is recorded under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFrame {
    /// The frame's bytes.
    pub frame: Vec<u8>,
    /// The position of the frame's first event on the chain.
    pub first: usize,
    /// The position after the frame's last event.
    pub end: usize,
    /// [`frame_refusal_key`] of the entry, the routing id and the frame.
    pub refusal_key: [u8; 32],
}

/// What [`plan_entry`] reads about one entry.
#[derive(Debug, Clone, Copy)]
pub struct EntryFacts<'a> {
    /// The entry's canonical URL.
    pub url: &'a NodeUrl,
    /// The routing id the chain is published at.
    pub routing_id: [u8; 32],
    /// The digest of every chain event the entry served.
    pub held: &'a HashSet<[u8; 32]>,
    /// Whether the entry's walk read it to exhaustion; where it did not, the
    /// held set is partial and the plan frames from the event after the last
    /// one the entry served (`03-identity.md` §3.10.5).
    pub exhausted: bool,
    /// The own events the publisher's check discarded, which no frame
    /// carries (`03-identity.md` §3.10.5).
    pub discarded: &'a HashSet<[u8; 32]>,
    /// The entry's declared `max_blob_size`.
    pub declared_ceiling: Option<u64>,
    /// The refusal keys the publisher recorded this entry as non-conforming
    /// for.
    pub non_conforming: &'a HashSet<[u8; 32]>,
}

/// What a publisher sends the entry `facts` describes.
///
/// It plans for `chain` and the digests [`chain_digests`] returned for it,
/// up to the first event in `facts.discarded`. The frames open at the first
/// event the entry lacks, or, after an unexhausted walk, at the event after
/// the last one it served; where a frame's refusal key is one the entry was
/// recorded non-conforming for, the plan ends before it, and where that is
/// the first frame the entry receives nothing.
///
/// # Errors
///
/// [`KeyEventFrameError`] where the encoder refuses a segment.
pub fn plan_entry(
    identifier: &Identifier,
    chain: &[&[u8]],
    digests: &[[u8; 32]],
    facts: &EntryFacts<'_>,
) -> Result<EntryPlan, KeyEventFrameError> {
    let stop = digests
        .iter()
        .position(|digest| facts.discarded.contains(digest))
        .unwrap_or(chain.len());
    let from = if facts.exhausted {
        first_lacking(digests, facts.held)
    } else {
        digests
            .iter()
            .rposition(|digest| facts.held.contains(digest))
            .map_or(0, |last| last + 1)
    };
    let short_of_head = (stop < chain.len()).then_some(NotSentReason::OwnEventDiscarded);
    if from >= stop {
        return Ok(short_of_head.map_or(EntryPlan::Held, EntryPlan::NotSent));
    }
    let frames = match segment(
        identifier,
        &chain[..stop],
        from,
        frame_ceiling(facts.declared_ceiling),
    ) {
        Ok(frames) => frames,
        Err(SegmentError::TooLarge) => {
            return Ok(EntryPlan::NotSent(NotSentReason::SegmentTooLarge));
        }
        Err(SegmentError::Frame(error)) => return Err(error),
    };
    let mut planned = Vec::with_capacity(frames.len());
    let mut short = short_of_head;
    let mut first = from;
    for frame in frames {
        let refusal_key = frame_refusal_key(facts.url, &facts.routing_id, &frame);
        if facts.non_conforming.contains(&refusal_key) {
            short = Some(NotSentReason::NonConforming);
            break;
        }
        let events = decode_key_event_frame(&frame)?.event_count();
        planned.push(PlannedFrame {
            frame,
            first,
            end: first + events,
            refusal_key,
        });
        first += events;
    }
    if planned.is_empty() {
        return Ok(EntryPlan::NotSent(NotSentReason::NonConforming));
    }
    Ok(EntryPlan::Send {
        frames: planned,
        short,
    })
}

/// The key a `4044` to `frame` at `url` is recorded under:
/// `SHA-256(BE32(len(url)) ‖ url ‖ routing_id ‖ frame)`, the node cache's
/// SHA-256(`routing_id ‖ frame`) of R10 scoped to the entry.
#[must_use]
pub fn frame_refusal_key(url: &NodeUrl, routing_id: &[u8; 32], frame: &[u8]) -> [u8; 32] {
    let url = url.as_str().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(u32::try_from(url.len()).unwrap_or(u32::MAX).to_be_bytes());
    hasher.update(url);
    hasher.update(routing_id);
    hasher.update(frame);
    hasher.finalize().into()
}

/// The window the publisher's counter measures over: the per-minute term
/// `rate_limit_publish` names.
const COUNTER_WINDOW_SECS: u64 = 60;

/// The most sends the counter keeps per entry: past it the oldest drops,
/// so a long run of refusals grows nothing.
const COUNTER_MAX_PER_ENTRY: usize = 8_192;

/// The publisher's own count of the `PUBLISH`es it sent each entry in the
/// trailing minute, from which [`EntryResult::Refused`]'s retry interval
/// comes (§3.10.6: no entry sends one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublishCounter {
    sent: BTreeMap<String, VecDeque<u64>>,
}

impl PublishCounter {
    /// Records one PUBLISH to `entry` at `now_secs`, dropping the sends
    /// that left the window and every entry left with none.
    pub fn record(&mut self, entry: &NodeUrl, now_secs: u64) {
        let floor = now_secs.saturating_sub(COUNTER_WINDOW_SECS);
        self.sent.retain(|_, sends| {
            while sends.front().is_some_and(|sent| *sent <= floor) {
                sends.pop_front();
            }
            !sends.is_empty()
        });
        let sends = self.sent.entry(entry.as_str().to_owned()).or_default();
        if sends.len() == COUNTER_MAX_PER_ENTRY {
            sends.pop_front();
        }
        sends.push_back(now_secs);
    }

    /// The seconds until the oldest send to `entry` in the trailing minute
    /// leaves the window, at least one: the wait after which the counter
    /// holds one send fewer than the node refused at.
    #[must_use]
    pub fn retry_after(&self, entry: &NodeUrl, now_secs: u64) -> u64 {
        let floor = now_secs.saturating_sub(COUNTER_WINDOW_SECS);
        self.sent
            .get(entry.as_str())
            .and_then(|sends| sends.iter().find(|sent| **sent > floor))
            .map_or(COUNTER_WINDOW_SECS, |oldest| {
                COUNTER_WINDOW_SECS.saturating_sub(now_secs.saturating_sub(*oldest))
            })
            .max(1)
    }
}

/// The waits after the first six consecutive failed cycles: 30 s, 1 min,
/// 2 min, 4 min, 8 min and 16 min.
pub const PUBLISH_RETRY_SCHEDULE_SECS: [u64; 6] = [30, 60, 120, 240, 480, 960];

/// The wait after every later failed cycle: 30 min.
pub const PUBLISH_RETRY_CAP_SECS: u64 = 1_800;

/// The consecutive failed cycles after which the publisher warns the
/// application that publication is degraded.
pub const PUBLISH_DEGRADED_AFTER: u32 = 6;

/// The wait before the next cycle after `consecutive_failures` failed
/// cycles in a row; zero before any failure.
#[must_use]
pub fn publish_retry_delay(consecutive_failures: u32) -> Duration {
    let Some(index) = consecutive_failures.checked_sub(1) else {
        return Duration::ZERO;
    };
    let secs = usize::try_from(index)
        .ok()
        .and_then(|index| PUBLISH_RETRY_SCHEDULE_SECS.get(index))
        .copied()
        .unwrap_or(PUBLISH_RETRY_CAP_SECS);
    Duration::from_secs(secs)
}

/// The port a retry driver waits through. The native runtime and the
/// browser client each implement it over their own timer.
pub trait RetryTimer {
    /// Completes once `delay` has passed.
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + MaybeSend;
}

#[cfg(test)]
mod tests;
