//! Which state folds each commit-ordered leaf.
//!
//! A member holds two states that leaves change: the governance state of
//! `07-trust-validation-and-capabilities.md` §7.3.1.1, "Governance state
//! every member holds identically", and the key positions of
//! `09-security-model.md` §9.7.1, "Key positions are group state", which
//! `05-contexts.md` §5.13.3 commits by their own `key_positions_hash` (rule
//! 17) and not by `governance_state_hash`. [`classify_leaf`] holds the one
//! match over [`EventType`] that names the owners of each type, and it is the
//! only constructor of [`GovernanceLeaf`], [`KeyPositionSeat`],
//! [`KeyPositionLeaf`] and [`UnfoldedLeaf`].
//!
//! Two types have two owners. `MemberJoined` and `MemberReset` change the
//! governance state and, by seating, the key positions (§9.7.1, "What an
//! Add or reset re-add of X records"; spec 07 §7.3.1.1 step 3), so
//! [`LeafOwner::GovernanceAndSeat`] carries both halves and a fold of either
//! state compiles only by matching it. `KeyPositionRecorded` changes the key
//! positions alone. [`GovernanceState::apply_leaf`] takes only a
//! [`GovernanceLeaf`] and the key positions read only a [`KeyPositionLeaf`]
//! and a [`KeyPositionSeat`], so no caller hands either state the other's
//! leaf.
//!
//! [`GovernanceState::apply_leaf`]: crate::context::governance::state::GovernanceState::apply_leaf

use scp_did::Identifier;
use scp_event_log::EventType;
use scp_event_log::leaf::Event;
use scp_event_log::payload::{MemberResetPayload, MembershipChangePayload, decode_payload};

use crate::context::key_positions::SeatError;

/// The state that folds a leaf, with the leaf.
#[derive(Debug, Clone, Copy)]
pub enum LeafOwner<'a> {
    /// The governance state folds it.
    Governance(GovernanceLeaf<'a>),
    /// Both states fold it: the governance state applies the leaf, and the
    /// key positions seat the identity it names. Only `MemberJoined` and
    /// `MemberReset` leaves.
    GovernanceAndSeat {
        /// The governance state's half.
        governance: GovernanceLeaf<'a>,
        /// The key positions' half.
        seat: KeyPositionSeat<'a>,
    },
    /// The key positions fold it: a `KeyPositionRecorded` leaf.
    KeyPositions(KeyPositionLeaf<'a>),
    /// No state folds it: the leaf records an act and changes no member of
    /// either state.
    Unfolded(UnfoldedLeaf<'a>),
}

/// A leaf whose type the governance state owns. Only [`classify_leaf`]
/// builds one.
#[derive(Debug, Clone, Copy)]
pub struct GovernanceLeaf<'a> {
    leaf: &'a Event,
    step: GovernanceStep,
}

impl<'a> GovernanceLeaf<'a> {
    /// The leaf.
    #[must_use]
    pub const fn leaf(&self) -> &'a Event {
        self.leaf
    }

    /// The step the governance state runs for the leaf.
    pub(crate) const fn step(&self) -> GovernanceStep {
        self.step
    }
}

/// A `KeyPositionRecorded` leaf. Only [`classify_leaf`] builds one.
#[derive(Debug, Clone, Copy)]
pub struct KeyPositionLeaf<'a> {
    leaf: &'a Event,
}

impl<'a> KeyPositionLeaf<'a> {
    /// The leaf.
    #[must_use]
    pub const fn leaf(&self) -> &'a Event {
        self.leaf
    }
}

/// The key positions' half of a `MemberJoined` or `MemberReset` leaf: the
/// identity it seats. Only [`classify_leaf`] builds one.
#[derive(Debug, Clone, Copy)]
pub struct KeyPositionSeat<'a> {
    leaf: &'a Event,
    kind: SeatKind,
}

/// The two leaf types that seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatKind {
    /// A `MemberJoined` leaf: an Add.
    Joined,
    /// A `MemberReset` leaf: a reset re-add.
    Reset,
}

impl<'a> KeyPositionSeat<'a> {
    /// The leaf.
    #[must_use]
    pub const fn leaf(&self) -> &'a Event {
        self.leaf
    }

    /// Whether the leaf is an Add's or a reset re-add's.
    pub(crate) const fn kind(&self) -> SeatKind {
        self.kind
    }

    /// The identity the leaf's `subject_did` names.
    ///
    /// # Errors
    ///
    /// [`SeatError::MalformedLeaf`] when the payload does not decode, or its
    /// `subject_did` is not an identifier's text form.
    pub(crate) fn identifier(&self) -> Result<Identifier, SeatError> {
        let malformed = || SeatError::MalformedLeaf {
            event_type: self.leaf.event_type(),
        };
        let subject = match self.kind {
            SeatKind::Joined => decode_payload::<MembershipChangePayload>(self.leaf.payload())
                .map(|payload| payload.subject_did),
            SeatKind::Reset => decode_payload::<MemberResetPayload>(self.leaf.payload())
                .map(|payload| payload.subject_did),
        }
        .map_err(|_| malformed())?;
        subject.parse().map_err(|_| malformed())
    }
}

/// A leaf no state folds. Only [`classify_leaf`] builds one.
#[derive(Debug, Clone, Copy)]
pub struct UnfoldedLeaf<'a> {
    leaf: &'a Event,
}

impl<'a> UnfoldedLeaf<'a> {
    /// The leaf.
    #[must_use]
    pub const fn leaf(&self) -> &'a Event {
        self.leaf
    }
}

/// What the governance state does with a leaf of a type it owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GovernanceStep {
    /// The leaf changes the state.
    Change(StateChange),
    /// A leaf whose effect on a state member spec 07 §7.3.1.1 defines and the
    /// state does not apply yet: the state refuses it.
    Unapplied,
    /// A per-action leaf of ADR-011 that no Commit derives: the state refuses
    /// it.
    NotDerived,
}

/// The nine leaf types that change the governance state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateChange {
    /// A `MemberJoined` leaf.
    MemberJoined,
    /// A `MemberLeft` leaf.
    MemberLeft,
    /// A `MemberReset` leaf.
    MemberReset,
    /// A `TtlExtended` leaf.
    TtlExtended,
    /// A `GovernanceActionExecuted` leaf.
    ActionExecuted,
    /// A `ContextExpired` leaf.
    ContextExpired,
    /// An `OutletRegistered` leaf.
    OutletRegistered,
    /// An `OutletUpdated` leaf.
    OutletUpdated,
    /// An `OutletRemoved` leaf.
    OutletRemoved,
}

/// The owner of `leaf`, read from its `event_type` alone.
///
/// The match names every [`EventType`] variant and has no catch-all arm, so
/// a new event type does not compile until it names its owner.
#[must_use]
pub const fn classify_leaf(leaf: &Event) -> LeafOwner<'_> {
    let step = match leaf.event_type() {
        EventType::MemberJoined => {
            return seat(leaf, StateChange::MemberJoined, SeatKind::Joined);
        }
        EventType::MemberReset => {
            return seat(leaf, StateChange::MemberReset, SeatKind::Reset);
        }
        EventType::MemberLeft => GovernanceStep::Change(StateChange::MemberLeft),
        EventType::TtlExtended => GovernanceStep::Change(StateChange::TtlExtended),
        EventType::GovernanceActionExecuted => GovernanceStep::Change(StateChange::ActionExecuted),
        EventType::ContextExpired => GovernanceStep::Change(StateChange::ContextExpired),
        EventType::OutletRegistered => GovernanceStep::Change(StateChange::OutletRegistered),
        EventType::OutletUpdated => GovernanceStep::Change(StateChange::OutletUpdated),
        EventType::OutletRemoved => GovernanceStep::Change(StateChange::OutletRemoved),
        // Stub — see SCP-335
        EventType::TokenRevoked
        | EventType::CeilingModificationPending
        // Stub — see SCP-337
        | EventType::Checkpoint => GovernanceStep::Unapplied,
        // Each records one governance action's execution, which the
        // `GovernanceActionExecuted` leaf records, and no step of §7.3.1.1
        // derives it ("Which leaves are governance leaves").
        EventType::RoleAssigned
        | EventType::AdminTransferred
        | EventType::CeilingModified
        | EventType::MemberSuspended
        | EventType::MemberSuspendedAll
        | EventType::MemberUnblocked
        | EventType::AccessRestored
        | EventType::AccessRevoked
        | EventType::SignerAdded
        | EventType::SignerRemoved
        | EventType::ThresholdModified
        | EventType::GovernanceReconfigured
        | EventType::ContextPromoted
        | EventType::EconomicPolicyLocked
        | EventType::EconomicPolicyChanged
        | EventType::EconomicPolicyApplied
        | EventType::PseudonymRotationPolicyModified
        | EventType::MemberBlocked
        | EventType::ChildContextCreated
        | EventType::GovernanceDeadlockRecovery
        | EventType::PruningPolicyModified
        | EventType::HardRateLimitModified
        | EventType::ContentKeysRotated
        | EventType::ContextMigrationStarted
        | EventType::ContextMigrationCancelled
        | EventType::SpendApproved
        | EventType::OutletInterfaceEstablished
        | EventType::ConsequenceEscalatedToSuspendAll
        // Step 1.6 derives it only for a consequence rule, and creation
        // rejects every consequence rule while the open-questions entries
        // "Consequence triggers over governance state" and "Rate-triggered
        // consequences" stand (§7.3.7, "Where consequences run").
        | EventType::ConsequenceEnforced => GovernanceStep::NotDerived,
        // The key positions of `09-security-model.md` §9.7.1 fold it.
        EventType::KeyPositionRecorded => {
            return LeafOwner::KeyPositions(KeyPositionLeaf { leaf });
        }
        EventType::ContextCreated
        | EventType::ContextClosing
        | EventType::ContextClosed
        | EventType::MessageSent
        | EventType::OutletInvoked
        | EventType::OutletVerified
        | EventType::GovernanceAction
        | EventType::ConsistencyCheckpoint
        | EventType::AbsenceProofRequested
        | EventType::KeyEpochAdvance
        | EventType::MediaSessionStarted
        | EventType::MediaSessionEnded
        | EventType::PaymentReceived
        | EventType::SpendingUcanGranted
        | EventType::SpendingUcanRevoked
        | EventType::GovernanceProposalCreated
        | EventType::GovernanceVoteCast
        | EventType::GovernanceVoteWithdrawn
        | EventType::GovernanceProposalResolved
        | EventType::GovernanceConflictDetected
        | EventType::GovernanceConflictResolved
        | EventType::ProvenanceAttached
        | EventType::ProvenanceReceived
        | EventType::GovernanceFreezeExpired
        | EventType::CommitBroadcasted
        | EventType::CommitBroadcastPending
        | EventType::ContextTombstoned
        | EventType::TtlExtensionRejected
        | EventType::PaymentCaptureFailed
        | EventType::ConsequenceTriggered
        | EventType::ConsequenceEnforcementFailed
        | EventType::CommitBroadcastSucceeded
        | EventType::CommitBroadcastFailed
        | EventType::RecoveryEpochAdvanced
        | EventType::AppBound
        | EventType::AppUnbound
        | EventType::CrossContextOutletInvoked
        | EventType::CrossContextDivergenceMarker => {
            return LeafOwner::Unfolded(UnfoldedLeaf { leaf });
        }
    };
    LeafOwner::Governance(GovernanceLeaf { leaf, step })
}

/// The two-owner form of a `MemberJoined` or `MemberReset` leaf.
const fn seat(leaf: &Event, change: StateChange, kind: SeatKind) -> LeafOwner<'_> {
    LeafOwner::GovernanceAndSeat {
        governance: GovernanceLeaf {
            leaf,
            step: GovernanceStep::Change(change),
        },
        seat: KeyPositionSeat { leaf, kind },
    }
}
