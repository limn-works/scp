//! Tests of key positions and `KeyHistoryAdvance` verification
//! (`09-security-model.md` §9.7.1; SCP-401).
//!
//! Every test runs at two receivers. They hold different positions: the
//! second also holds an unheld position for an identity W that no Commit of
//! any test touches. Each Commit runs through `apply_commit` and `merge` at
//! both, and asserts that both reach the same verdict and derive the same
//! leaves, and each read of a position asserts both hold the same one. Every
//! expected value is written from §9.7.1's rules and §9.7.4.2 R6 and R7, or
//! read from spec 25's text.
//!
//! The chains come from [`crate::test_kel`]: a `KeyState` reveals nothing
//! (rank 3 under R6), a `CommitmentRollover` reveals the standing commitment
//! with a root signature (rank 1), a `RootRecovery{CoSigns}` ranks 1 and a
//! `RootRecovery{Lost}` ranks 2.

mod advance;
mod authority;
mod branches;
mod classes;
mod entry;
mod install;
mod merge;
mod own_device;
mod pending;
mod reseat;
mod signatures;
mod standing;
mod structural;
mod vectors;

use std::collections::{BTreeSet, HashSet};

use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{
    HeadPair, Heads, KeyPositionRecordedPayload, MembershipChangePayload, encode_payload,
};
use scp_event_log::{EventPayload, EventType};

use super::{
    Adder, AttestedKey, CommitContents, Entry, EpochTree, KeyAdvanceError, KeyHistoryAdvance,
    KeyMergeError, KeyPosition, KeyPositionCommit, KeyPositionMerge, KeyPositions, LeafChanges,
    LeafEntry, LeafEntryError, LeafEntryVerdict, LeafStanding, MergedPositions, ReseatPlacement,
    SeatError, check_leaf_entry,
};
use crate::context::governance::state::{GenesisGovernance, GovernanceState};
use crate::context::governance::wire::{GovernanceBody, encode_action};
use crate::context::governance::{GovernanceAction, GovernanceModelConfig};
use crate::context::leaf_owner::{LeafOwner, classify_leaf};
use crate::context::outlets::OutletRegistrationPolicy;
use crate::context::params::{ContextMode, MemoryScope};
use crate::context::roles::{Capability, CapabilityCeiling, RoleDefinition};
use crate::node::key_events::encode_key_event_frame;
use crate::test_kel::{Identity, TestResult, incept};
use scp_crypto::composite::CompositePublicKey;

/// Every [`EventType`] variant. The macro also builds a `match` over the
/// same names with no catch-all arm, so a variant missing from the list does
/// not compile.
fn every_event_type() -> Vec<EventType> {
    macro_rules! exhaustive_list {
        ($($variant:ident),+ $(,)?) => {{
            let _exhaustive = |event_type: EventType| match event_type {
                $(EventType::$variant => ()),+
            };
            vec![$(EventType::$variant),+]
        }};
    }
    exhaustive_list![
        ContextCreated,
        ContextClosing,
        ContextClosed,
        ContextExpired,
        MemberJoined,
        MemberLeft,
        RoleAssigned,
        TokenRevoked,
        MessageSent,
        OutletRegistered,
        OutletUpdated,
        OutletInvoked,
        OutletVerified,
        OutletInterfaceEstablished,
        GovernanceAction,
        ConsistencyCheckpoint,
        MemberBlocked,
        KeyEpochAdvance,
        MediaSessionStarted,
        MediaSessionEnded,
        PaymentReceived,
        EconomicPolicyChanged,
        EconomicPolicyApplied,
        SpendingUcanGranted,
        SpendingUcanRevoked,
        GovernanceProposalCreated,
        GovernanceVoteCast,
        GovernanceVoteWithdrawn,
        GovernanceProposalResolved,
        GovernanceConflictDetected,
        GovernanceConflictResolved,
        GovernanceDeadlockRecovery,
        GovernanceActionExecuted,
        ProvenanceAttached,
        ProvenanceReceived,
        AdminTransferred,
        CeilingModified,
        CeilingModificationPending,
        ThresholdModified,
        SignerAdded,
        SignerRemoved,
        ChildContextCreated,
        ContextPromoted,
        ContentKeysRotated,
        MemberReset,
        MemberSuspended,
        MemberSuspendedAll,
        MemberUnblocked,
        AccessRestored,
        GovernanceReconfigured,
        GovernanceFreezeExpired,
        HardRateLimitModified,
        EconomicPolicyLocked,
        ContextMigrationStarted,
        OutletRemoved,
        PruningPolicyModified,
        CommitBroadcasted,
        CommitBroadcastPending,
        ContextTombstoned,
        ContextMigrationCancelled,
        TtlExtended,
        TtlExtensionRejected,
        AccessRevoked,
        SpendApproved,
        PaymentCaptureFailed,
        ConsequenceTriggered,
        ConsequenceEnforced,
        ConsequenceEnforcementFailed,
        ConsequenceEscalatedToSuspendAll,
        CommitBroadcastSucceeded,
        CommitBroadcastFailed,
        RecoveryEpochAdvanced,
        AppBound,
        AppUnbound,
        CrossContextOutletInvoked,
        CrossContextDivergenceMarker,
        PseudonymRotationPolicyModified,
        Checkpoint,
        KeyPositionRecorded,
    ]
}

/// An identifier that is not a key-event identity: a committer or a member
/// whose own position no test advances.
fn member(byte: u8) -> Identifier {
    Identifier::from_bytes([byte; 32])
}

/// The committer of every Commit unless a test names another.
fn committer() -> Identifier {
    member(0xC0)
}

/// W, whose unheld position only the second receiver holds.
fn bystander() -> Identifier {
    member(0x57)
}

/// The identity X most tests advance: an inception and `rotations`
/// `KeyState`s, so its log runs from 0 to `rotations`.
fn identity_x(rotations: u8) -> TestResult<Identity> {
    (0..rotations).try_fold(incept(1, 2, 3)?, |identity, seed| {
        identity.rotate(seed.wrapping_add(10))
    })
}

/// `count` one-event key-event frames, each the head event of a distinct
/// branch of X after event 5, in ascending byte order of their head
/// digests: the order a `contested_branches` field gives one position's
/// branches (`05-contexts.md` §5.12.3.1).
fn ascending_heads(count: u8) -> TestResult<Vec<Vec<u8>>> {
    let prefix = identity_x(5)?;
    let mut heads = (0..count)
        .map(|seed| {
            let branch = prefix.clone().rotate(seed.wrapping_add(40))?;
            let last = branch.units().len().saturating_sub(1);
            let unit = branch.units().get(last).ok_or("an empty log")?;
            let frame = encode_key_event_frame(
                &branch.identifier,
                u64::try_from(last)?,
                &[unit.as_slice()],
            )?;
            Ok((branch.head, frame))
        })
        .collect::<TestResult<Vec<_>>>()?;
    heads.sort();
    Ok(heads.into_iter().map(|(_, frame)| frame).collect())
}

/// The body of an advance carrying `identity`'s events `from..to`.
fn body(identity: &Identity, from: usize, to: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity
        .units()
        .get(from..to)
        .ok_or("the identity's log is shorter than the range")?
        .iter()
        .map(Vec::as_slice)
        .collect();
    let frame = encode_key_event_frame(&identity.identifier, u64::try_from(from)?, &units)?;
    let frame = crate::node::key_events::decode_key_event_frame(&frame)?;
    Ok(KeyHistoryAdvance::encode(&frame)?)
}

/// The body of an advance carrying every event of `identity` from `from`.
fn tail(identity: &Identity, from: usize) -> TestResult<Vec<u8>> {
    body(identity, from, identity.units().len())
}

/// The `(seq, event_digest)` pair of `identity`'s head.
fn head_of(identity: &Identity) -> TestResult<HeadPair> {
    Ok(HeadPair {
        seq: u64::try_from(identity.units().len())?
            .checked_sub(1)
            .ok_or("an empty log")?,
        event_digest: identity.head,
    })
}

/// What the committer's role grants in the sending-epoch governance state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grant {
    /// The `admin` role, which holds the whole ceiling, `member:invite`
    /// included.
    Invite,
    /// The custom role `plain`, which holds `messages:read` alone.
    NoInvite,
    /// The `admin` role, with `member:invite` suspended by a
    /// `SuspendCapability`.
    Suspended,
}

/// One Commit as the receivers read it.
#[derive(Debug, Clone)]
struct Commit {
    epoch: u64,
    committer: Identifier,
    grant: Grant,
    /// The identities beside the committer that hold a leaf in the sending
    /// epoch's tree.
    holders: Vec<Identifier>,
    /// The identities beside the committer that hold a leaf in the created
    /// epoch's tree, or `None` when the Commit changes no leaf.
    created: Option<Vec<Identifier>>,
    advances: Vec<Vec<u8>>,
    /// The Commit's sender leaf index: 1, the committer's, or 0, the context
    /// leaf's, for an executing Commit.
    sender_leaf_index: u32,
    /// The leaf indices of the sending epoch's tree the Commit removes.
    removed: Vec<u32>,
    /// The re-seat the Commit carries: the identity, the request's
    /// `request_seq`, and the new leaf's index.
    reseat: Option<(Identifier, u64, u32)>,
}

impl Commit {
    /// A Commit at `epoch` by [`committer`], whose role grants
    /// `member:invite`, in an epoch whose tree holds `holders` and the
    /// committer.
    fn at(epoch: u64, holders: &[Identifier], advances: Vec<Vec<u8>>) -> Self {
        Self {
            epoch,
            committer: committer(),
            grant: Grant::Invite,
            holders: holders.to_vec(),
            created: None,
            advances,
            sender_leaf_index: 1,
            removed: Vec::new(),
            reseat: None,
        }
    }
}

/// The leaf a test lets a Commit carry: the derived payloads and the
/// committer in, the Commit's leaves out.
type Leaves<'f> = &'f dyn Fn(&[KeyPositionRecordedPayload], Identifier) -> TestResult<Vec<Event>>;

/// A refusal at either call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    Advance(KeyAdvanceError),
    Merge(KeyMergeError),
}

/// The tree of `holders` with `committer` at leaf index 1, the context leaf
/// at 0.
fn tree_of(committer: Identifier, holders: &[Identifier]) -> EpochTree {
    let mut members = vec![committer];
    members.extend(
        holders
            .iter()
            .copied()
            .filter(|holder| *holder != committer),
    );
    EpochTree::for_test(&members)
}

/// The fixture ceiling: `admin` holds all of it.
fn ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::RoleAssign,
    ])
}

/// A leaf the context leaf authors.
fn context_leaf(event_type: EventType, sequence: u64, payload: EventPayload) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type,
        actor_did: Actor::Context([0x11; 32]),
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// A `MemberJoined` or `MemberReset`-shaped leaf of `event_type` naming
/// `subject` in `role`.
fn membership_leaf(
    event_type: EventType,
    sequence: u64,
    subject: &Identifier,
    role: &str,
) -> TestResult<Event> {
    context_leaf(
        event_type,
        sequence,
        encode_payload(&MembershipChangePayload {
            subject_did: subject.to_string(),
            role_name: role.to_owned(),
        })?,
    )
}

/// The fixture genesis: the custom role `plain`, no member and no outlet
/// rule.
fn genesis() -> TestResult<GenesisGovernance> {
    Ok(GenesisGovernance {
        custom_roles: vec![RoleDefinition {
            name: "plain".to_owned(),
            capabilities: HashSet::from([Capability::MessagesRead]),
        }],
        ceiling: ceiling(),
        model: GovernanceModelConfig::Majority {
            voting_window_secs: 3_600,
            min_participation_bps: 5_000,
        },
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: None,
        outlet_policy: OutletRegistrationPolicy::try_new(Vec::new())?,
        node_list: None,
        mode: ContextMode::Encrypted,
    })
}

/// The governance state in which `committer` joined in the role `grant`
/// names.
fn governance(committer: Identifier, grant: Grant) -> TestResult<GovernanceState> {
    let role = match grant {
        Grant::Invite | Grant::Suspended => "admin",
        Grant::NoInvite => "plain",
    };
    let mut leaves = vec![membership_leaf(
        EventType::MemberJoined,
        0,
        &committer,
        role,
    )?];
    if grant == Grant::Suspended {
        let action = GovernanceAction::SuspendCapability {
            did: committer.to_string().as_str().into(),
            capabilities: vec![Capability::MemberInvite],
        };
        leaves.push(context_leaf(
            EventType::GovernanceActionExecuted,
            1,
            encode_payload(&scp_event_log::payload::GovernanceActionExecutedPayload {
                target_did: committer.to_string(),
                action_type: action.variant_name().to_owned(),
                proposal_id: [0x01; 32],
                action_bytes: encode_action(&action)?.as_bytes().to_vec(),
            })?,
        )?);
    }
    Ok(GovernanceState::from_leaves(genesis()?, &leaves)?)
}

/// The `KeyPositionRecorded` leaves a committer builds from `derived`.
fn recorded(
    derived: &[KeyPositionRecordedPayload],
    committer: Identifier,
) -> TestResult<Vec<Event>> {
    derived
        .iter()
        .zip(1..)
        .map(|(payload, sequence)| recorded_leaf(payload.encode(), committer, sequence))
        .collect()
}

/// One `KeyPositionRecorded` leaf with `payload`, by `actor`.
fn recorded_leaf(payload: EventPayload, actor: Identifier, sequence: u64) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type: EventType::KeyPositionRecorded,
        actor_did: Actor::Identity(actor),
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// The block every test Commit with an advance carries: no proposal, no
/// reset request.
fn no_proposal_block() -> GovernanceBody {
    GovernanceBody::NoProposal {
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    }
}

/// The contents of a key-position Commit: the block above and the one
/// `GroupContextExtensions` proposal step 1.1 derives.
fn key_position_contents(body: &GovernanceBody) -> CommitContents<'_> {
    CommitContents {
        body: Some(body),
        adds: 0,
        removes: 0,
        group_context_extensions: 1,
    }
}

/// Two receivers, and the epoch and tree the last merged Commit created.
struct Receivers {
    first: KeyPositions,
    second: KeyPositions,
    /// The two receivers' merged positions for the last merged Commit, which
    /// the leaf-placing checks read.
    merged: (MergedPositions, MergedPositions),
    created_epoch: u64,
    created_holders: Vec<Identifier>,
}

/// Positions no Commit merged yet, as the leaf checks of a test before any
/// Commit read them.
fn unmerged(positions: &KeyPositions) -> MergedPositions {
    MergedPositions {
        positions: positions.clone(),
        reattached: BTreeSet::new(),
        reseat_before: std::collections::BTreeMap::new(),
    }
}

impl Receivers {
    /// Two receivers; the second holds W's unheld position, with no chain
    /// bytes and no staging.
    fn new() -> TestResult<Self> {
        let mut second = KeyPositions::default();
        let w = bystander();
        second.entries.insert(
            w.to_string(),
            Entry {
                position: KeyPosition::new(
                    w,
                    Heads::Linear(HeadPair {
                        seq: 3,
                        event_digest: [0x57; 32],
                    }),
                )
                .map_err(|_| "W's position")?,
                chains: None,
            },
        );
        let first = KeyPositions::default();
        Ok(Self {
            merged: (unmerged(&first), unmerged(&second)),
            first,
            second,
            created_epoch: 0,
            created_holders: Vec::new(),
        })
    }

    /// Runs `commit` through `apply_commit` and `merge` at both receivers,
    /// with the leaves `leaves` builds. Asserts that both reach the same
    /// verdict, derive the same leaves and hold the same positions for the
    /// identities the Commit advances; on acceptance both move to the
    /// merged positions, and on a refusal neither moves.
    fn run(
        &mut self,
        commit: &Commit,
        leaves: Leaves<'_>,
    ) -> TestResult<Result<Vec<KeyPositionRecordedPayload>, Refusal>> {
        let governance = governance(commit.committer, commit.grant)?;
        let tree = tree_of(commit.committer, &commit.holders);
        let created_holders = commit.created.as_ref().unwrap_or(&commit.holders);
        let created_tree = tree_of(commit.committer, created_holders);
        let block = no_proposal_block();
        let advances: Vec<&[u8]> = commit.advances.iter().map(Vec::as_slice).collect();
        let input = KeyPositionCommit {
            sending_epoch: commit.epoch,
            governance: &governance,
            tree: &tree,
            sender_leaf_index: commit.sender_leaf_index,
            contents: key_position_contents(&block),
            advances: &advances,
        };
        let (first, second) = match (
            self.first.apply_commit(input),
            self.second.apply_commit(input),
        ) {
            (Ok(first), Ok(second)) => (first, second),
            (Err(first), Err(second)) => {
                assert_eq!(first, second, "the two receivers reach different verdicts");
                return Ok(Err(Refusal::Advance(first)));
            }
            (first, second) => {
                return Err(format!("one receiver accepts: {first:?} / {second:?}").into());
            }
        };
        assert_eq!(
            first.derived_leaves(),
            second.derived_leaves(),
            "the two receivers derive different leaves"
        );
        let derived = first.derived_leaves().to_vec();
        let events = leaves(&derived, commit.committer)?;
        let owners: Vec<LeafOwner<'_>> = events.iter().map(classify_leaf).collect();
        let reseat = commit
            .reseat
            .as_ref()
            .map(|(identifier, request_seq, leaf_index)| ReseatPlacement {
                identifier,
                request_seq: *request_seq,
                leaf_index: *leaf_index,
            });
        let merge = KeyPositionMerge {
            leaves: &owners,
            created_tree: &created_tree,
            leaf_changes: LeafChanges {
                committer_leaf_index: commit.sender_leaf_index,
                removed: &commit.removed,
                reseat,
            },
        };
        let (first, second) = match (first.merge(merge), second.merge(merge)) {
            (Ok(first), Ok(second)) => (first, second),
            (Err(first), Err(second)) => {
                assert_eq!(first, second, "the two receivers merge differently");
                return Ok(Err(Refusal::Merge(first)));
            }
            (first, second) => {
                return Err(format!("one receiver merges: {first:?} / {second:?}").into());
            }
        };
        for payload in &derived {
            let identifier = payload.identifier();
            assert_eq!(first.position(identifier), second.position(identifier));
        }
        // The merged positions are not `Clone`: the leaf checks of a test
        // read a second merge of the same Commit.
        let again = |positions: &KeyPositions| -> TestResult<MergedPositions> {
            let applied = positions
                .apply_commit(input)
                .map_err(|error| format!("{error:?}"))?;
            Ok(applied.merge(merge).map_err(|error| format!("{error:?}"))?)
        };
        self.merged = (again(&self.first)?, again(&self.second)?);
        assert_eq!(
            self.merged.0, first,
            "a second merge differs from the first"
        );
        self.first = first.install_epoch();
        self.second = second.install_epoch();
        self.created_epoch = commit.epoch.saturating_add(1);
        self.created_holders.clone_from(created_holders);
        Ok(Ok(derived))
    }

    /// Runs `commit` with the leaves it derives, and expects acceptance.
    fn commit(&mut self, commit: &Commit) -> TestResult<Vec<KeyPositionRecordedPayload>> {
        match self.run(commit, &recorded)? {
            Ok(derived) => Ok(derived),
            Err(refusal) => Err(format!("the Commit is refused: {refusal:?}").into()),
        }
    }

    /// Runs `commit` with the leaves it derives, expects `apply_commit` to
    /// refuse it, and returns the refusal.
    fn refuse(&mut self, commit: &Commit) -> TestResult<KeyAdvanceError> {
        let before = (self.first.clone(), self.second.clone());
        match self.run(commit, &recorded)? {
            Err(Refusal::Advance(error)) => {
                assert_eq!((self.first.clone(), self.second.clone()), before);
                Ok(error)
            }
            other => Err(format!("expected an advance refusal: {other:?}").into()),
        }
    }

    /// Runs `commit` with `leaves`, expects `merge` to refuse it, and
    /// returns the refusal.
    fn refuse_merge(&mut self, commit: &Commit, leaves: Leaves<'_>) -> TestResult<KeyMergeError> {
        let before = (self.first.clone(), self.second.clone());
        match self.run(commit, leaves)? {
            Err(Refusal::Merge(error)) => {
                assert_eq!((self.first.clone(), self.second.clone()), before);
                Ok(error)
            }
            other => Err(format!("expected a merge refusal: {other:?}").into()),
        }
    }

    /// The Commit with no advance after the last merged one: sent in the
    /// epoch that one created, from its tree.
    fn next_commit(&self) -> Commit {
        Commit::at(self.created_epoch, &self.created_holders, Vec::new())
    }

    /// Runs a Commit with no advance after which the tree holds `holders`,
    /// such as the `MemberLeft` Commit that removes an identity's leaf, sent
    /// in `epoch_after − 1`.
    fn membership(&mut self, holders: &[Identifier], epoch_after: u64) -> TestResult {
        let commit = Commit {
            epoch: epoch_after.checked_sub(1).ok_or("an epoch after 0")?,
            created: Some(holders.to_vec()),
            ..self.next_commit()
        };
        self.commit(&commit)?;
        Ok(())
    }

    /// The Commit that seats `identifier`: an Add's `MemberJoined` leaf, sent
    /// in the epoch the last merged Commit created, from its tree.
    fn seat_commit(&self, identifier: &Identifier) -> Commit {
        let mut created = self.created_holders.clone();
        created.push(*identifier);
        Commit {
            created: Some(created),
            ..self.next_commit()
        }
    }

    /// Seats `identifier` at both receivers.
    fn seat(&mut self, identifier: &Identifier) -> TestResult {
        let commit = self.seat_commit(identifier);
        let subject = *identifier;
        let leaves = move |_: &[KeyPositionRecordedPayload], _: Identifier| {
            Ok(vec![membership_leaf(
                EventType::MemberJoined,
                1,
                &subject,
                "plain",
            )?])
        };
        match self.run(&commit, &leaves)? {
            Ok(_) => Ok(()),
            Err(refusal) => Err(format!("the seat is refused: {refusal:?}").into()),
        }
    }

    /// Expects the seating of `identifier` to be refused, and returns why.
    fn seat_refused(&mut self, identifier: &Identifier) -> TestResult<SeatError> {
        let commit = self.seat_commit(identifier);
        let subject = *identifier;
        let leaves = move |_: &[KeyPositionRecordedPayload], _: Identifier| {
            Ok(vec![membership_leaf(
                EventType::MemberJoined,
                1,
                &subject,
                "plain",
            )?])
        };
        match self.refuse_merge(&commit, &leaves)? {
            KeyMergeError::Seat(error) => Ok(error),
            other => Err(format!("expected a seat refusal: {other:?}").into()),
        }
    }

    /// The position both receivers hold for `identifier`.
    fn position(&self, identifier: &Identifier) -> TestResult<KeyPosition> {
        let first = self.first.position(identifier).cloned();
        assert_eq!(
            first,
            self.second.position(identifier).cloned(),
            "the two receivers hold different positions"
        );
        Ok(first.ok_or("no position is recorded")?)
    }

    /// Whether both receivers keep chain bytes for `identifier`'s position.
    fn keeps_bytes(&self, identifier: &Identifier) -> TestResult<bool> {
        let key = identifier.to_string();
        let first = self.first.entries.get(&key).ok_or("no position")?;
        let second = self.second.entries.get(&key).ok_or("no position")?;
        assert_eq!(first.chains.is_some(), second.chains.is_some());
        Ok(first.chains.is_some())
    }

    /// The first receiver's `key_positions_hash`; the second's differs by W.
    fn hash(&self) -> [u8; 32] {
        self.first.hash()
    }
}

/// The `active_key_algorithm` byte of the composite,
/// `KEY_ALGORITHM_MLDSA87_ECDSA_P384` (§9.5.2 field 8, §9.18.17).
const COMPOSITE: u8 = 0x01;

/// The attested key of a leaf of `identifier` under `key`, attested with
/// algorithm `0x01`.
const fn attested<'a>(identifier: &'a Identifier, key: &'a CompositePublicKey) -> AttestedKey<'a> {
    AttestedKey {
        identifier,
        active_key: key,
        active_key_algorithm: COMPOSITE,
    }
}

/// The composite public key of `seed`'s key, the key a test's leaf names.
fn point(seed: u8) -> TestResult<CompositePublicKey> {
    crate::test_kel::public_key(seed)
}

/// The composite public keys of `seeds`, the keys a test's leaves name.
fn points<const N: usize>(seeds: [u8; N]) -> TestResult<[CompositePublicKey; N]> {
    let keys = seeds.map(point);
    let mut out = Vec::with_capacity(N);
    for key in keys {
        out.push(key?);
    }
    out.try_into().map_err(|_| "the key count is N".into())
}

/// Receivers that hold `identity`'s log as its position, staged at epoch 1
/// by [`committer`] and seated by an Add in epoch 2: the identity holds a
/// leaf, its staging is cleared, and the created epoch is 3.
fn held_by(identity: &Identity) -> TestResult<Receivers> {
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[], vec![tail(identity, 0)?]))?;
    receivers.seat(&identity.identifier)?;
    Ok(receivers)
}

impl Receivers {
    /// The tree the last merged Commit created, with [`committer`] at leaf
    /// index 1.
    fn created_tree(&self) -> EpochTree {
        tree_of(committer(), &self.created_holders)
    }

    /// The standing both receivers give `key` in the epoch and tree the last
    /// merged Commit created. Asserts that the two agree.
    fn standing(&self, key: AttestedKey<'_>) -> LeafStanding {
        self.standing_in(key, &self.created_tree(), self.created_epoch)
    }

    /// The standing both receivers give `key` in `epoch`, whose tree is
    /// `tree`. Asserts that the two agree.
    fn standing_in(&self, key: AttestedKey<'_>, tree: &EpochTree, epoch: u64) -> LeafStanding {
        let first = self.first.leaf_standing(key, tree, epoch);
        assert_eq!(
            first,
            self.second.leaf_standing(key, tree, epoch),
            "the two receivers judge the leaf differently"
        );
        first
    }
}

/// The proposer of an executed `AddMember` and the sending-epoch governance
/// state in which it joined in the role its grant names, from which an
/// Add's [`Adder`] borrows.
struct AdderFixture {
    proposer: Identifier,
    governance: GovernanceState,
}

impl AdderFixture {
    /// The proposer `proposer`, whose role grants `grant`, in the fixture's
    /// `Majority` context.
    fn proposer(proposer: Identifier, grant: Grant) -> TestResult<Self> {
        Ok(Self {
            proposer,
            governance: governance(proposer, grant)?,
        })
    }

    /// The Add's adder.
    const fn adder(&self) -> Adder<'_> {
        Adder {
            proposer: &self.proposer,
            governance: &self.governance,
        }
    }
}

impl Receivers {
    /// Seats `identifier` by an Add the context leaf executes, and returns
    /// that Commit.
    fn seat_by_context_leaf(&mut self, identifier: &Identifier) -> TestResult<Commit> {
        let commit = Commit {
            sender_leaf_index: 0,
            ..self.seat_commit(identifier)
        };
        let subject = *identifier;
        let leaves = move |_: &[KeyPositionRecordedPayload], _: Identifier| {
            Ok(vec![membership_leaf(
                EventType::MemberJoined,
                1,
                &subject,
                "plain",
            )?])
        };
        match self.run(&commit, &leaves)? {
            Ok(_) => Ok(commit),
            Err(refusal) => Err(format!("the seat is refused: {refusal:?}").into()),
        }
    }

    /// The index of `identifier`'s last leaf in the tree the last merged
    /// Commit created.
    fn last_leaf_of(&self, identifier: &Identifier) -> TestResult<u32> {
        let members = self
            .created_holders
            .iter()
            .filter(|holder| **holder != committer());
        let position = members
            .enumerate()
            .filter(|(_, holder)| *holder == identifier)
            .map(|(index, _)| index)
            .last()
            .ok_or("the identity holds no leaf")?;
        Ok(u32::try_from(position)?.saturating_add(2))
    }

    /// The verdict both receivers give `entry` in the epoch and tree the
    /// last merged Commit created. Asserts that the two agree.
    fn entry(&self, entry: LeafEntry<'_>) -> Result<LeafEntryVerdict, LeafEntryError> {
        self.entry_in(entry, &self.created_tree(), self.created_epoch)
    }

    /// The verdict both receivers give `entry` in `epoch`, whose tree is
    /// `tree`. Asserts that the two agree.
    fn entry_in(
        &self,
        entry: LeafEntry<'_>,
        tree: &EpochTree,
        epoch: u64,
    ) -> Result<LeafEntryVerdict, LeafEntryError> {
        let first = check_leaf_entry(&self.merged.0, tree, entry, epoch);
        assert_eq!(
            first,
            check_leaf_entry(&self.merged.1, tree, entry, epoch),
            "the two receivers check the leaf differently"
        );
        first
    }
}
