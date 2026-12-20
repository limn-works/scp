//! Why a key-position Commit's advances, or its `KeyPositionRecorded`
//! leaves, are invalid (`09-security-model.md` §9.7.1).

use scp_did::Identifier;
use scp_event_log::payload::KeyPositionPayloadError;
use scp_kel::{CheckStep, ResolveError};

use crate::node::key_events::KeyEventFrameError;

/// Why every member rejects a Commit's `KeyHistoryAdvance`s.
///
/// The same type says why a position cannot be read or seated. A Commit any
/// of whose advances fails
/// is rejected whole, and the positions it was applied to are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyAdvanceError {
    /// The Commit carries more than `MAX_KEY_ADVANCES_PER_COMMIT` advances
    /// (§9.7.1, "Where advances ride").
    #[error("the Commit carries {count} KeyHistoryAdvance proposals, more than 13")]
    TooManyAdvances {
        /// The number of advances.
        count: usize,
    },
    /// The advances' bodies total more than
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes, or one body alone does
    /// (§9.7.1, "Where advances ride").
    #[error("KeyHistoryAdvance bodies total {total} bytes, more than 131,072")]
    AdvanceBytes {
        /// The total, saturated at `usize::MAX`.
        total: usize,
    },
    /// A body is shorter than its 4-byte length prefix (§9.5.1).
    #[error("a KeyHistoryAdvance body of {len} bytes holds no length prefix")]
    BodyTruncated {
        /// The body's length.
        len: usize,
    },
    /// A body's length prefix differs from the bytes after it: the frame is
    /// cut short, or bytes follow it (§9.5.1).
    #[error("a KeyHistoryAdvance body declares a {declared}-byte frame and carries {actual}")]
    BodyLength {
        /// The length the prefix declares.
        declared: u32,
        /// The bytes after the prefix.
        actual: usize,
    },
    /// The frame breaks a §9.10.12 decoder rule; an empty frame is
    /// [`KeyEventFrameError::NoEvents`].
    #[error(transparent)]
    Frame(KeyEventFrameError),
    /// The advance is for an identity that holds no leaf in the sending-epoch
    /// tree, and the committer's role does not grant `member:invite`
    /// (§9.7.1, "Who may advance a position").
    #[error("an advance for {identifier}, which holds no leaf, needs member:invite")]
    NeedsMemberInvite {
        /// The identity the advance is for.
        identifier: Identifier,
    },
    /// The frame starts at sequence 0, and its inception recomputes to an
    /// identifier other than the frame's (§9.7.4.2 R2, R13).
    #[error("the inception recomputes to {recomputed}, not {identifier}")]
    IdentifierMismatch {
        /// The frame's identifier.
        identifier: Identifier,
        /// The identifier the inception recomputes to.
        recomputed: Identifier,
    },
    /// An event fails §9.7.4.2's check order, steps 1 to 9, against the
    /// state its predecessor leaves. A copy-level defect counts: a proposal
    /// is one copy, which its sender presents clean (§9.7.1).
    #[error("event {seq} of {identifier} fails the check order at {step:?}")]
    EventInvalid {
        /// The identity.
        identifier: Identifier,
        /// The failing event's sequence.
        seq: u64,
        /// The step of the check order that failed.
        step: CheckStep,
    },
    /// A frame with `first_sequence` 0 for a held position (§9.7.1,
    /// "Attach").
    #[error("a frame from sequence 0 for {identifier}, whose position is held")]
    ZeroSequenceOnHeld {
        /// The identity.
        identifier: Identifier,
    },
    /// The frame attaches to no kept chain: no kept chain holds an event at
    /// `seq − 1` whose digest the first event names as its predecessor, or
    /// the position has no kept chain at all (§9.7.1, "Attach").
    #[error("the frame for {identifier} from sequence {seq} attaches to no kept chain")]
    NoAttachment {
        /// The identity.
        identifier: Identifier,
        /// The frame's `first_sequence`.
        seq: u64,
    },
    /// The frame's first event equals, by digest, a kept event at its
    /// sequence (§9.7.1, "Divergence").
    #[error("the first event of the frame for {identifier} equals the kept event at {seq}")]
    FirstEventEqualsKept {
        /// The identity.
        identifier: Identifier,
        /// The event's sequence.
        seq: u64,
    },
    /// Another head beats the head the advance made, so the advance proves
    /// nothing the position lacks (§9.7.1, "Ranking, for `heads`").
    #[error("another head of {identifier} beats the head the advance made")]
    NewHeadBeaten {
        /// The identity.
        identifier: Identifier,
    },
    /// More than `MAX_RETAINED_SUFFIXES` heads would remain (§9.7.1,
    /// "Ranking, for `heads`").
    #[error("{count} heads of {identifier} would remain, more than 8")]
    TooManyHeads {
        /// The identity.
        identifier: Identifier,
        /// The number of heads that would remain.
        count: usize,
    },
    /// More than `MAX_RETAINED_SUFFIXES` `presented` tips (§9.7.1, "For
    /// `presented`").
    #[error("{count} presented tips of {identifier}, more than 8")]
    TooManyPresented {
        /// The identity.
        identifier: Identifier,
        /// The number of tips.
        count: usize,
    },
    /// After the Commit's last advance, more than `MAX_PENDING_POSITIONS`
    /// positions are pending with one `staged_by` (§9.7.1, "Pending cap").
    #[error("{count} positions are pending with staged_by {staged_by}, more than 13")]
    PendingCap {
        /// The staging identity.
        staged_by: Identifier,
        /// The number of positions pending with it.
        count: usize,
    },
    /// The position is held, and this member holds none of its chain bytes,
    /// which every member keeps for a held position (§9.7.1, "Bytes follow
    /// the held set"). The member installed state without them.
    #[error("the position of {identifier} is held, and its chain bytes are absent")]
    ChainBytesAbsent {
        /// The identity.
        identifier: Identifier,
    },
    /// R6's pairwise comparisons over the heads reach none of R6's outcomes,
    /// which valid chains of one identifier never do (§9.7.4.2 R6).
    #[error(transparent)]
    Ranking(ResolveError),
    /// The Commit's sending epoch is `u64::MAX`, so no epoch follows it.
    #[error("no epoch follows sending epoch {epoch}")]
    EpochExhausted {
        /// The sending epoch.
        epoch: u64,
    },
    /// A derived position breaks a rule of the `KeyPositionRecorded`
    /// payload, which the rules above never let a position do.
    #[error(transparent)]
    Payload(KeyPositionPayloadError),
    /// The context records no position for the identity.
    #[error("no key position is recorded for {identifier}")]
    NoPosition {
        /// The identity.
        identifier: Identifier,
    },
    /// The Commit carries a number of `KeyPositionRecorded` leaves other
    /// than one per identity its advances move
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
    #[error(
        "the Commit carries {received} KeyPositionRecorded leaves; its advances derive {derived}"
    )]
    LeafCount {
        /// The number of leaves the advances derive.
        derived: usize,
        /// The number of leaves the Commit carries.
        received: usize,
    },
    /// A received `KeyPositionRecorded` leaf's payload differs, byte for
    /// byte, from the payload derived at its position in the leaf order
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6: "A
    /// received leaf in any other order is not the derived leaf").
    #[error("KeyPositionRecorded leaf {index} is not the derived leaf")]
    LeafMismatch {
        /// The leaf's index among the Commit's `KeyPositionRecorded` leaves.
        index: usize,
    },
}

/// The key positions have no RFC 8785 form: an integer of a position is
/// above 2^53, where two integers share one canonical number
/// (`crate::jcs`), so no `key_positions_hash` exists for them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the key positions have no canonical form: {reason}")]
pub struct PositionsHashError {
    /// Why the canonical form fails.
    pub reason: String,
}
