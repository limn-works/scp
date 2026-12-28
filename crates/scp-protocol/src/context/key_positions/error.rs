//! The errors of each key-position operation (`09-security-model.md`
//! §9.7.1): one type per operation, each holding only the failures that
//! operation can return.

use scp_did::Identifier;
use scp_event_log::EventType;
use scp_event_log::payload::KeyPositionFieldsError;
use scp_kel::{CheckStep, ResolveError};

use super::{
    CommitClassError, MAX_KEY_ADVANCE_BYTES_PER_COMMIT, MAX_KEY_ADVANCES_PER_COMMIT,
    MAX_PENDING_POSITIONS,
};
use crate::node::key_events::KeyEventFrameError;

/// Why bytes are not a `KeyHistoryAdvance` body: the errors of
/// [`super::KeyHistoryAdvance::decode`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdvanceDecodeError {
    /// The body alone is longer than `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`
    /// (§9.7.1, "Where advances ride").
    #[error(
        "a KeyHistoryAdvance body of {len} bytes, more than {}",
        MAX_KEY_ADVANCE_BYTES_PER_COMMIT
    )]
    TooLarge {
        /// The body's length.
        len: usize,
    },
    /// The body is shorter than its 4-byte length prefix (§9.5.1).
    #[error("a KeyHistoryAdvance body of {len} bytes holds no length prefix")]
    BodyTruncated {
        /// The body's length.
        len: usize,
    },
    /// The body's length prefix differs from the bytes after it: the frame is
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
}

/// The body [`super::KeyHistoryAdvance::encode`] would build is longer than
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`, which no Commit carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a KeyHistoryAdvance body of {len} bytes, more than {}",
    MAX_KEY_ADVANCE_BYTES_PER_COMMIT
)]
pub struct AdvanceTooLarge {
    /// The body's length, saturated at `usize::MAX`.
    pub len: usize,
}

/// The integer a key position, or the Commit that writes one, would carry
/// above 2^53 − 1 (`05-contexts.md` §5.13.3, "Key positions").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegerField {
    /// The epoch the Commit creates, which `recovered_at` names.
    CreatedEpoch,
    /// A `seq` of `heads`.
    HeadSeq,
    /// `contested_since`.
    ContestedSince,
    /// A `seq` of `presented`.
    PresentedSeq,
    /// `pending_since`.
    PendingSince,
    /// The `seq` of `recovered_at`.
    RecoveredAtSeq,
}

/// One integer a position write refused: the field and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnsafeField {
    pub(super) field: IntegerField,
    pub(super) value: u64,
}

/// Why every member rejects a Commit's `KeyHistoryAdvance`s: the errors of
/// [`super::KeyPositions::apply_commit`].
///
/// A Commit any of whose advances fails is rejected whole, and the positions
/// it was applied to are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyAdvanceError {
    /// The Commit fails the key-position class check
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
    #[error(transparent)]
    Class(CommitClassError),
    /// The sending-epoch tree holds no leaf at the Commit's sender leaf
    /// index.
    #[error("the sending-epoch tree holds no leaf at sender index {leaf_index}")]
    NoSender {
        /// The sender leaf index.
        leaf_index: u32,
    },
    /// The Commit carries an advance and its sender is the context leaf,
    /// whose six Commit forms carry none (`05-contexts.md` §5.16.7 check 5).
    #[error("a context-leaf Commit carries a KeyHistoryAdvance")]
    ContextLeafCommitter,
    /// The epoch the Commit creates is above 2^53 − 1, or no epoch follows
    /// the sending epoch; or an advance would record an integer above
    /// 2^53 − 1 (`05-contexts.md` §5.13.3, "Key positions").
    #[error("{field:?} would be {value}, above 2^53 - 1")]
    UnsafeInteger {
        /// The integer.
        field: IntegerField,
        /// Its value, saturated at `u64::MAX`.
        value: u64,
    },
    /// The Commit carries more than `MAX_KEY_ADVANCES_PER_COMMIT` advances
    /// (§9.7.1, "Where advances ride").
    #[error(
        "the Commit carries {count} KeyHistoryAdvance proposals, more than {}",
        MAX_KEY_ADVANCES_PER_COMMIT
    )]
    TooManyAdvances {
        /// The number of advances.
        count: usize,
    },
    /// The advances' bodies total more than
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes (§9.7.1, "Where advances
    /// ride").
    #[error(
        "KeyHistoryAdvance bodies total {total} bytes, more than {}",
        MAX_KEY_ADVANCE_BYTES_PER_COMMIT
    )]
    AdvanceBytes {
        /// The total, saturated at `usize::MAX`.
        total: usize,
    },
    /// The body at `index`, in proposal order, is not a `KeyHistoryAdvance`.
    #[error("KeyHistoryAdvance body {index}: {source}")]
    Decode {
        /// The body's index in proposal order.
        index: usize,
        /// Why it does not decode.
        source: AdvanceDecodeError,
    },
    /// The advance is for an identity that holds no leaf in the sending-epoch
    /// tree, and the committer does not hold `member:invite` there (§9.7.1,
    /// "Who may advance a position").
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
    #[error(
        "{count} positions are pending with staged_by {staged_by}, more than {}",
        MAX_PENDING_POSITIONS
    )]
    PendingCap {
        /// The staging identity.
        staged_by: Identifier,
        /// The number of positions pending with it.
        count: usize,
    },
    /// The position is held, and this member holds none of its chain bytes,
    /// which every member keeps for a held position (§9.7.1, "Bytes follow
    /// the held set"). The member installed state without them; seating
    /// refuses to make such a position held.
    #[error("the position of {identifier} is held, and its chain bytes are absent")]
    ChainBytesAbsent {
        /// The identity.
        identifier: Identifier,
    },
    /// R6's pairwise comparisons over the heads reach none of R6's outcomes,
    /// which valid chains of one identifier never do (§9.7.4.2 R6).
    #[error(transparent)]
    Ranking(ResolveError),
    /// A derived position breaks a rule of the `KeyPositionRecorded`
    /// payload, which the rules above never let a position do.
    #[error(transparent)]
    Payload(KeyPositionFieldsError),
}

impl From<UnsafeField> for KeyAdvanceError {
    fn from(unsafe_field: UnsafeField) -> Self {
        Self::UnsafeInteger {
            field: unsafe_field.field,
            value: unsafe_field.value,
        }
    }
}

/// Why a Commit's leaves do not merge into the key positions: the errors of
/// [`super::AppliedKeyPositions::merge`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyMergeError {
    /// A Commit that carries an advance carries a leaf other than
    /// `KeyPositionRecorded` (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1 step 1.6: "no leaf other than `KeyPositionRecorded`").
    #[error("a key-position Commit carries a {event_type:?} leaf")]
    ForeignLeaf {
        /// The leaf's type.
        event_type: EventType,
    },
    /// The Commit carries a number of `KeyPositionRecorded` leaves other
    /// than one per identity its advances move, none for a Commit with no
    /// advance (step 1.6).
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
    /// (step 1.6: "A received leaf in any other order is not the derived
    /// leaf").
    #[error("KeyPositionRecorded leaf {index} is not the derived leaf")]
    LeafMismatch {
        /// The leaf's index among the Commit's `KeyPositionRecorded` leaves.
        index: usize,
    },
    /// A received `KeyPositionRecorded` leaf's `actor_did` names someone
    /// other than the committer.
    #[error("KeyPositionRecorded leaf {index} names another actor than the committer")]
    ActorMismatch {
        /// The leaf's index among the Commit's `KeyPositionRecorded` leaves.
        index: usize,
    },
    /// A `MemberJoined` or `MemberReset` leaf's identity cannot be seated.
    #[error(transparent)]
    Seat(SeatError),
    /// A re-seat names an identity whose position records no
    /// `recovered_at`, so the re-seat names no recovery (§9.7.1, "A newer
    /// request supersedes").
    #[error("the re-seat of {identifier} names no recorded recovery")]
    ReseatWithoutRecovery {
        /// The re-seated identity.
        identifier: Identifier,
    },
    /// A re-seat placement in a Commit that carries a `KeyHistoryAdvance`
    /// (`05-contexts.md` §5.16.7: "A re-seat Commit carries no
    /// `KeyHistoryAdvance`").
    #[error("the re-seat of {identifier} sits in a Commit that carries an advance")]
    ReseatWithAdvance {
        /// The re-seated identity.
        identifier: Identifier,
    },
    /// A re-seat's `request_seq`, or the `count` it reaches, is above
    /// 2^53 − 1 (`05-contexts.md` §5.13.3, "Key positions").
    #[error("the re-seat of {identifier} records an integer above 2^53 - 1")]
    ReseatUnsafeInteger {
        /// The re-seated identity.
        identifier: Identifier,
    },
}

/// Why the identity a `MemberJoined` or `MemberReset` leaf names cannot be
/// seated (§9.7.1, "Checks before the leaf check", "What an Add or reset
/// re-add of X records").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeatError {
    /// The leaf's payload names no identifier.
    #[error("a {event_type:?} leaf names no identifier")]
    MalformedLeaf {
        /// The leaf's type.
        event_type: EventType,
    },
    /// The context records no position for the identity.
    #[error("no key position is recorded for {identifier}")]
    NoPosition {
        /// The identity.
        identifier: Identifier,
    },
    /// The position is not held at the sending epoch.
    #[error("the position of {identifier} is not held")]
    NotHeld {
        /// The identity.
        identifier: Identifier,
    },
    /// The position is Contested.
    #[error("the position of {identifier} is Contested")]
    Contested {
        /// The identity.
        identifier: Identifier,
    },
    /// A reset re-add of an identity whose position has `presented` tips:
    /// a Commit that seats them is an Add (§9.7.1, "Checks before the leaf
    /// check": "When `presented` is non-empty, the Commit is an Add").
    #[error("a reset re-add of {identifier}, whose position has presented tips")]
    ResetWithPresented {
        /// The identity.
        identifier: Identifier,
    },
    /// This member keeps none of the position's chain bytes, so seating
    /// would make a position held without them.
    #[error("the chain bytes of {identifier}'s position are absent")]
    ChainBytesAbsent {
        /// The identity.
        identifier: Identifier,
    },
    /// R6's comparisons over the `presented` tips reach none of R6's
    /// outcomes (§9.7.4.2 R6).
    #[error(transparent)]
    Ranking(ResolveError),
    /// The seated position would record an integer above 2^53 − 1
    /// (`05-contexts.md` §5.13.3, "Key positions").
    #[error("{field:?} would be {value}, above 2^53 - 1")]
    UnsafeInteger {
        /// The integer.
        field: IntegerField,
        /// Its value.
        value: u64,
    },
}

impl From<UnsafeField> for SeatError {
    fn from(unsafe_field: UnsafeField) -> Self {
        Self::UnsafeInteger {
            field: unsafe_field.field,
            value: unsafe_field.value,
        }
    }
}

/// Why an [`super::EpochTree`] cannot be built: the errors of
/// [`super::EpochTree::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EpochTreeError {
    /// Two leaves name one leaf index.
    #[error("two leaves name leaf index {leaf_index}")]
    RepeatedLeafIndex {
        /// The repeated index.
        leaf_index: u32,
    },
    /// No leaf sits at the context leaf index, which every group a running
    /// context founds holds (`05-contexts.md` §5.16.3).
    #[error("no leaf sits at the context leaf index {context_leaf_index}")]
    NoContextLeaf {
        /// The context leaf index.
        context_leaf_index: u32,
    },
}

/// Why [`super::check_leaf_entry`] rejects a placed leaf (§9.7.1,
/// "Seating").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafEntryError {
    /// The created tree holds no leaf of the attested identity at the
    /// leaf's index.
    #[error("the created tree holds no leaf of the attested identity at index {leaf_index}")]
    LeafNotInTree {
        /// The leaf's index.
        leaf_index: u32,
    },
    /// A replacement leaf's attestation binds an identifier other than the
    /// leaf it replaces (§9.7.1, "Seating").
    #[error("a replacement leaf binds another identifier than the leaf it replaces")]
    ReplacementChangesIdentity,
    /// A leaf naming `#host` sits at a member's index (§9.7.1, "The context
    /// leaf").
    #[error("a host-role leaf sits outside the context leaf index")]
    HostOutsideContextLeaf,
    /// A leaf naming `#active` sits at the context leaf index.
    #[error("an active-role leaf sits at the context leaf index")]
    ActiveAtContextLeaf,
    /// The Add seats a non-empty `presented`, and the proposer of its
    /// `AddMember` does not hold `member:invite` at the sending epoch,
    /// suspension included (§9.7.1, "Checks before the leaf check").
    #[error("the proposer of the Add does not hold member:invite")]
    AdderWithoutMemberInvite,
    /// The identity holds more than [`super::MAX_LEAVES_PER_IDENTITY`] leaves after
    /// the Commit, whatever their standing (§9.7.1, "The leaf count").
    #[error("the identity holds {after} leaves after the Commit")]
    TooManyLeaves {
        /// The identity's leaves in the created tree.
        after: usize,
    },
    /// No position is recorded for the identity.
    #[error("no key position is recorded for the identity")]
    NoPosition,
    /// The position still has `presented` tips at a site other than an Add,
    /// the one site that seats them.
    #[error("the position has presented tips and the leaf is not placed by an Add")]
    PresentedOnNonAdd,
    /// The position is Contested and the site adds a leaf.
    #[error("the identity's position is Contested, so no leaf of it is added")]
    ContestedAdd,
    /// The position is Contested and the replacement names another key.
    #[error("the identity's position is Contested, so a replacement keeps the replaced key")]
    ContestedKeyChange,
    /// The leaf is not current at the position after the Commit.
    #[error("the leaf is not current at its identity's position: {0:?}")]
    NotCurrent(super::StaleCause),
}

/// Why [`super::check_own_device_commit`] rejects an own-device Commit
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6, "With
/// own-device changes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OwnDeviceError {
    /// The Commit carries a `KeyHistoryAdvance`, a proposal record, or a
    /// number of `GroupContextExtensions` proposals other than the one step
    /// 1.1 derives.
    #[error("an own-device Commit carries a proposal or an advance")]
    CarriesProposalOrAdvance,
    /// The Commit's block is not the empty block.
    #[error("an own-device Commit carries a block that is not empty")]
    BlockNotEmpty,
    /// The Commit carries no Add and no Remove.
    #[error("an own-device Commit carries no Add and no Remove")]
    NoDeviceChange,
    /// The committer's epoch-`E` leaf is not current.
    #[error("the committer's leaf is not current: {0:?}")]
    CommitterNotCurrent(super::LeafStanding),
    /// An Add places a leaf binding an identity other than the committer's.
    #[error("Add {index} places a leaf of another identity")]
    AddForOtherIdentity {
        /// The Add's position among the Commit's Adds.
        index: usize,
    },
    /// An Add places a leaf that is not current.
    #[error("Add {index} places a leaf that is not current: {standing:?}")]
    AddNotCurrent {
        /// The Add's position among the Commit's Adds.
        index: usize,
        /// The added leaf's standing.
        standing: super::LeafStanding,
    },
    /// A Remove takes a leaf of an identity other than the committer's.
    #[error("Remove {index} takes a leaf of another identity")]
    RemoveOfOtherIdentity {
        /// The Remove's position among the Commit's Removes.
        index: usize,
    },
    /// A Remove takes a current leaf.
    #[error("Remove {index} takes a current leaf")]
    RemoveOfCurrentLeaf {
        /// The Remove's position among the Commit's Removes.
        index: usize,
    },
    /// The identity holds more than [`super::MAX_LEAVES_PER_IDENTITY`]
    /// leaves after the Commit, whatever their standing.
    #[error("the identity holds {after} leaves after the Commit")]
    TooManyLeaves {
        /// The identity's leaves in the created tree.
        after: usize,
    },
}

/// Why [`super::check_authority`] rejects a Commit at `E` (§9.7.1,
/// "Authority from current leaves").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    /// The committer's leaf is not current at `E`, and the Commit carries
    /// more than its own leaf replacement and a key-position Commit's
    /// advances.
    #[error("the committer's leaf is not current: {0:?}")]
    CommitterNotCurrent(super::LeafStanding),
    /// A proposal included by reference comes from a leaf that is not
    /// current at `E`, and is not an Update the exception admits.
    #[error("proposal {index} comes from a leaf that is not current: {standing:?}")]
    ProposalFromNonCurrentLeaf {
        /// The proposal's position among those included by reference.
        index: usize,
        /// The sender leaf's standing at `E`.
        standing: super::LeafStanding,
    },
    /// A proposal included by reference has a sender type other than
    /// `member`.
    #[error("proposal {index} has a sender type other than member")]
    NonMemberSender {
        /// The proposal's position among those included by reference.
        index: usize,
    },
}

/// Why [`super::check_reseat_per_recovery`] rejects a Commit (§9.7.1, "One
/// re-seat per recovery").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReseatError {
    /// After the Commit the identity holds a leaf its latest recorded
    /// `RootRecovery` cut off and no leaf attested under a key installed at
    /// or above it, and before the Commit it held one.
    #[error("the Commit takes {identifier}'s last post-recovery leaf while a cut-off leaf remains")]
    LastPostRecoveryLeafRemoved {
        /// The identity.
        identifier: Identifier,
    },
}
