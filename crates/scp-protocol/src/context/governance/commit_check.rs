//! The receiver's check of a Commit's governance block.
//!
//! Every receiver runs it before it merges the Commit
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Receiver
//! processing", steps 1.2 to 1.6, step 2 and step 3; SCP-335).
//!
//! [`check_commit`] reads one decoded block, the opened `signatures` field
//! beside it, the Commit's Add and Remove proposals, the epoch-`E` leaf map,
//! the receiver's commit-ordered leaf count and log head, its governance
//! state before the Commit and the committed `0xFF02` promotion policy. It
//! reads no clock, no leaf timestamp, no key-event log and no relay, so every
//! receiver that merged the same Commits reaches one verdict.
//!
//! An executing Commit is authored by the context leaf (spec 07 line "A
//! context leaf authors every executing Commit"), so its leaves carry the
//! author fields of step 1.6 and need no member-leaf signature; the check
//! verifies them in full. A recording Commit and a Commit with no proposal
//! carry leaves a member authors: the check derives them and hands each to
//! [`verify_member_leaf_in_group`], whose refusal it returns unchanged
//! until that verifier checks the composite `#active` signature (PQ-014).

use std::collections::BTreeSet;

use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, LeafError, ReceivedLeaf};
use scp_event_log::payload::{
    GovernanceActionExecutedPayload, MemberResetPayload, MembershipChangePayload,
    OutletRemovedPayload, TtlExtendedPayload, decode_payload, encode_payload,
};
use scp_event_log::{EventLogError, EventPayload, EventType};
use sha2::{Digest, Sha256};

use super::event_leaf::verify_member_leaf_in_group;
use super::executability::LeafStanding;
use super::in_group::{verify_proposal_in_group, verify_vote_in_group};
use super::intake::{Execution, NotExecutable, check_execution};
use super::state::{GovernanceState, GovernanceStateError};
use super::wire::{
    ActionBytes, ApprovalRecord, BlockProposalRecord, CommitSignatures, GovernanceBody,
    GovernanceWireError, NamedDigests, ProposalRecord, VoteRecord, decode_action, leaf_key_hash,
};
use super::{AccessScope, GovernanceAction, GovernanceModelConfig, ProposalId};
use crate::context::leaf_owner::{LeafOwner, classify_leaf};
use crate::context::params::{Capability, PromotionPolicy};
use crate::context::tree_key::{HeldRef, LeafMap, LeafMaps, LeafStatus, TreeKeyError};

/// The Commit's sender in epoch `E`.
///
/// A caller takes it from the MLS framing's sender index of the Commit,
/// never from a body field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitCommitter {
    /// The context's context leaf, which authors every executing Commit
    /// (`09-security-model.md` §9.7.1, "The context leaf").
    ContextLeaf,
    /// A member's leaf, at this index of the epoch-`E` tree.
    Member {
        /// The committer leaf's index.
        leaf_index: u32,
    },
}

/// The Commit's `signatures` field as the receiver holds it (spec 07
/// §7.3.1.1 step 1.4, "Signatures beside the block").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturesField<'a> {
    /// The Commit's `side` carries an empty field.
    Empty,
    /// The field opened under the block's key and its own additional data;
    /// the plaintext.
    Opened(&'a [u8]),
    /// The field is not empty and did not open.
    Unopened,
}

/// One Remove proposal of the Commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoveProposal {
    /// The epoch-`E` leaf index the Remove takes.
    pub leaf_index: u32,
    /// The proposal's MLS sender: the leaf of its `Sender::Member`, or the
    /// committer for a Remove the Commit carries by value. A caller takes it
    /// from the MLS framing's sender index, never from a body field, because
    /// step 2 authorizes a Remove by the leaf that proposed it.
    pub sender: CommitCommitter,
}

/// The MLS group the Commit belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitGroup {
    /// A context's group.
    Context,
    /// A broadcast context's authors group, where losing `messages:write`
    /// removes the member's leaf (`05-contexts.md` §5.14.13).
    BroadcastAuthors,
}

/// One Commit as [`check_commit`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct CommitCheckInput<'a> {
    /// The receiver's `context_id`.
    pub context_id: &'a str,
    /// The decoded block body, or `None` for the empty block.
    pub body: Option<&'a GovernanceBody>,
    /// The Commit's `signatures` field.
    pub signatures: SignaturesField<'a>,
    /// The Commit's sender.
    pub committer: CommitCommitter,
    /// The sending epoch `E`.
    pub epoch: u64,
    /// The `governance_epoch` of the epoch-`E` `0xFF02` extension.
    pub governance_epoch: u64,
    /// The receiver's leaf maps, which hold the epoch-`E` tree's leaves and
    /// each leaf's standing at `E`.
    pub maps: &'a LeafMaps,
    /// The receiver's commit-ordered leaf count `N` before the Commit.
    pub leaf_count: u64,
    /// The leaf hash of the receiver's log head, or 32 zero bytes for an
    /// empty log.
    pub log_head: [u8; 32],
    /// The receiver's governance state before the Commit.
    pub state: &'a GovernanceState,
    /// The identifier each Add proposal's verified `0xFF03` attestation
    /// binds, in proposal order.
    pub adds: &'a [Identifier],
    /// Each Remove proposal, with the leaf it takes and its MLS sender, in
    /// proposal order.
    pub removes: &'a [RemoveProposal],
    /// The `promotion_policy` of the committed `0xFF02` extension
    /// (`05-contexts.md` §5.13.3 rule 10).
    pub promotion_policy: PromotionPolicy,
    /// The group the Commit belongs to.
    pub group: CommitGroup,
    /// The identity whose re-seat request the Commit's `side` carries, when
    /// it carries one (step 1.6, "With a re-seat").
    pub reseat: Option<Identifier>,
    /// When the Commit's `UpdatePath` replaces the committer's own leaf, the
    /// standing the key positions after the Commit give the new leaf
    /// (`MergedPositions::leaf_standing`, `09-security-model.md` §9.7.1,
    /// "Current"), as scp-mls fills a leaf map entry's standing. A caller
    /// takes the `UpdatePath` and its sender from the MLS framing.
    pub committer_update: Option<LeafStatus>,
}

/// A Commit the check authorizes: its verified leaves and the state after.
///
/// The leaves are in append order and the state is step 3's. Only the
/// check's authorize step, which applies step 2's committer and Remove
/// rules, builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    leaves: Vec<Event>,
    state: GovernanceState,
}

impl Authorized {
    /// The leaves the receiver appends.
    #[must_use]
    pub fn leaves(&self) -> &[Event] {
        &self.leaves
    }

    /// The governance state after the leaves.
    #[must_use]
    pub const fn state(&self) -> &GovernanceState {
        &self.state
    }

    /// The leaves and the state after them.
    #[must_use]
    pub fn into_parts(self) -> (Vec<Event>, GovernanceState) {
        (self.leaves, self.state)
    }
}

/// What authorizes a Commit's Removes at step 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Basis {
    /// The governance action the Commit executes, under its approvals.
    Action,
    /// The re-seat request the Commit's `side` carries.
    Reseat,
    /// The committer and the leaves that proposed each Remove.
    Committer,
}

/// The leaves [`View::authorize`] folds: leaves already verified, or
/// member-authored leaves it verifies after step 2's rules.
enum Leaves<'s> {
    /// Leaves the check derived and verified.
    Verified(Vec<Event>),
    /// Member-authored leaves, with the signatures beside the block.
    Member {
        received: Vec<ReceivedLeaf>,
        signatures: &'s CommitSignatures,
    },
}

impl Leaves<'_> {
    const fn is_empty(&self) -> bool {
        match self {
            Self::Verified(leaves) => leaves.is_empty(),
            Self::Member { received, .. } => received.is_empty(),
        }
    }
}

/// What a Commit's Add and Remove proposals do that its block does not
/// allow (step 1.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalShape {
    /// The Adds bind other identifiers than the derivation requires.
    Adds,
    /// The Removes take other leaves than the derivation requires.
    Removes,
}

/// Why [`check_commit`] rejects a Commit. A rejected Commit changes nothing.
///
/// A message shows integers, validated identifiers, fixed text, and the
/// escaped `Debug` form of every string field and wrapped source, so no
/// string a Commit carries reaches it unescaped.
#[derive(Debug, thiserror::Error)]
pub enum CommitCheckError {
    /// The epoch-`E` leaf map is not held.
    #[error("no leaf map for epoch {epoch}")]
    NoTreeView {
        /// The sending epoch.
        epoch: u64,
    },
    /// The member committer's epoch-`E` leaf is closed or not `Current`
    /// (step 2, "Authority from current leaves").
    #[error("committer leaf {leaf_index} is not current at the sending epoch")]
    CommitterNotCurrent {
        /// The committer's leaf index.
        leaf_index: u32,
    },
    /// A Remove after which its member still holds a leaf, which the removed
    /// leaf did not propose, in a Commit that is not an own-device Commit, by
    /// a committer without `MemberRemove` (step 2).
    #[error("remove of leaf {leaf_index} is not authorized")]
    RemoveNotAuthorized {
        /// The removed leaf.
        leaf_index: u32,
    },
    /// A body leaf of a governance-freeze event type (tags 29, 30 and 51),
    /// which ADR-066's consequences withdraw from the protocol.
    #[error("leaf {index} is a {event_type:?} leaf of the withdrawn governance freeze")]
    FreezeLeaf {
        /// The leaf's position in the body.
        index: usize,
        /// Its event type.
        event_type: EventType,
    },
    /// The committer leaf is not in the epoch-`E` tree.
    #[error("the committer leaf {leaf_index} is not in the epoch-E tree")]
    NoCommitterLeaf {
        /// The committer leaf's index.
        leaf_index: u32,
    },
    /// A Remove takes a leaf the epoch-`E` tree does not hold.
    #[error("a Remove takes leaf {leaf_index}, which the epoch-E tree does not hold")]
    NoRemovedLeaf {
        /// The leaf's index.
        leaf_index: u32,
    },
    /// The body or the `signatures` field is malformed, or the
    /// `action_bytes` fail §5.9.1 check 3.
    #[error("the block does not decode: {0:?}")]
    Wire(#[from] GovernanceWireError),
    /// The block names digests and the `signatures` field is empty.
    #[error("the block names signatures and the signatures field is empty")]
    SignaturesAbsent,
    /// The block names no digest and the `signatures` field is not empty.
    #[error("the signatures field is not empty and the block names no digest")]
    SignaturesUnexpected,
    /// The `signatures` field did not open.
    #[error("the signatures field did not open")]
    SignaturesUnopened,
    /// A carried leaf does not decode.
    #[error("leaf {index} does not decode: {source:?}")]
    LeafUndecodable {
        /// The leaf's position in the block.
        index: usize,
        /// Why.
        source: LeafError,
    },
    /// A body with a proposal does not carry exactly one
    /// `GovernanceActionExecuted` leaf, or exactly one leaf in all, a
    /// `GovernanceProposalRecorded` leaf (step 1.3).
    #[error("a body with a proposal carries {executed} GovernanceActionExecuted leaves of {total}")]
    ProposalLeaves {
        /// The `GovernanceActionExecuted` leaves.
        executed: usize,
        /// All leaves.
        total: usize,
    },
    /// The proposal leaf's payload does not decode.
    #[error("the proposal leaf's payload does not decode: {0:?}")]
    ProposalPayload(EventLogError),
    /// The proposal leaf names another `proposal_id` than the one the block
    /// record and its `action_bytes` give.
    #[error("the leaf's proposal_id is not the recomputed one")]
    ProposalIdMismatch,
    /// `anchor_seq` exceeds `N`.
    #[error("anchor_seq {anchor_seq} exceeds the leaf count {leaf_count}")]
    AnchorAhead {
        /// The block record's `anchor_seq`.
        anchor_seq: u64,
        /// `N`.
        leaf_count: u64,
    },
    /// A member commits an executing Commit.
    #[error("only the context leaf executes an action")]
    ExecutorNotContextLeaf,
    /// The context leaf commits a recording Commit.
    #[error("the context leaf records no proposal")]
    RecorderIsContextLeaf,
    /// The execution rules other than the count refuse the action.
    #[error("the action is not executable: {0:?}")]
    Execution(#[from] NotExecutable),
    /// No leaf of the epoch-`E` tree has a `signature_key` whose SHA-256 is
    /// the record's `leaf_key_hash`.
    #[error("no epoch-E leaf matches the leaf_key_hash of {signer}")]
    NoSignerLeaf {
        /// The signer's identifier.
        signer: Identifier,
    },
    /// The leaf the record names binds another identifier.
    #[error("the leaf {signer}'s record names binds another identifier")]
    LeafBindsAnother {
        /// The signer's identifier.
        signer: Identifier,
    },
    /// The signer's leaf is not current at `E` (`09-security-model.md`
    /// §9.7.1, "Authority from current leaves").
    #[error("the leaf of {signer} is not current at E")]
    SignerNotCurrent {
        /// The signer's identifier.
        signer: Identifier,
    },
    /// The signature does not verify under the signer's leaf.
    #[error("the signature of {signer} does not verify: {source:?}")]
    Signature {
        /// The signer's identifier.
        signer: Identifier,
        /// Why.
        source: TreeKeyError,
    },
    /// A voter has a second approval in the Commit.
    #[error("{voter} has two approvals in the Commit")]
    DuplicateApproval {
        /// The voter.
        voter: Identifier,
    },
    /// The voter may not approve the action (step 1.4).
    #[error("{voter} may not approve this action")]
    VoterNotEligible {
        /// The voter.
        voter: Identifier,
    },
    /// The vote's `expires_epoch` is below the `governance_epoch` of `E`.
    #[error("the vote of {voter} expired at governance_epoch {expires_epoch}")]
    VoteExpired {
        /// The voter.
        voter: Identifier,
        /// The vote's `expires_epoch`.
        expires_epoch: u64,
    },
    /// A recording Commit carries a vote.
    #[error("a recording Commit carries a vote")]
    RecordingCarriesVote,
    /// Fewer approvals than the requirement (step 1.5).
    #[error("{have} of {need} approvals")]
    InsufficientApprovals {
        /// Carried approvals.
        have: usize,
        /// Required approvals.
        need: usize,
    },
    /// The Adds or Removes differ from the ones the block derives.
    #[error("the Commit's proposals differ from the derivation: {0:?}")]
    ProposalsDiffer(ProposalShape),
    /// A `ResetMember` or removal names a member that holds no leaf.
    #[error("{member} holds no leaf")]
    MemberHoldsNoLeaf {
        /// The member.
        member: Identifier,
    },
    /// An `ExtendTtl` or `PromoteContext` in a context with no TTL.
    #[error("the context has no ttl_deadline")]
    NoTtl,
    /// An `ExtendTtl` whose new deadline exceeds 2^64 − 1.
    #[error("the extended deadline overflows")]
    TtlOverflow,
    /// A `PromoteContext` in a context whose promotion policy is
    /// `no_promotion`.
    #[error("the context's promotion policy is no_promotion")]
    NoPromotion,
    /// A `RemoveOutlet` of an outlet `outlets` does not hold.
    #[error("no registered outlet {outlet_id:?}")]
    OutletNotHeld {
        /// The outlet.
        outlet_id: String,
    },
    /// A `RegisterOutlet`: the action carries registration terms, and step
    /// 1.6 derives its leaf from the action's §5.4.1 header, which holds the
    /// operator's `key_state_head` and signature digest the terms do not.
    #[error("a RegisterOutlet action carries no outlet header to derive its leaf from")]
    OutletHeaderUnderivable,
    /// The block carries another number of leaves than the derivation gives.
    #[error("the block carries {carried} leaves and the Commit derives {derived}")]
    LeafCount {
        /// Derived leaves.
        derived: usize,
        /// Carried leaves.
        carried: usize,
    },
    /// A carried context-leaf leaf differs from the derived leaf.
    #[error("leaf {index} differs from the derived leaf: {source:?}")]
    Leaf {
        /// The leaf's position in the block.
        index: usize,
        /// The first field that differs.
        source: LeafError,
    },
    /// A member-authored leaf fails its verification under the committer's
    /// leaf.
    #[error("member leaf {index} refused: {source:?}")]
    MemberLeaf {
        /// The leaf's position in the block.
        index: usize,
        /// The verifier's refusal.
        source: TreeKeyError,
    },
    /// A member-authored leaf names no signature beside the block.
    #[error("member leaf {index} names no signature beside the block")]
    MemberLeafUnsigned {
        /// The leaf's position in the block.
        index: usize,
    },
    /// The derived leaf could not be built.
    #[error("the derived leaf could not be built: {0:?}")]
    Derive(EventLogError),
    /// The derived leaf breaks the event-log leaf rules.
    #[error("the derived leaf breaks the leaf rules: {0:?}")]
    DerivedLeaf(LeafError),
    /// The governance state refuses a verified leaf (step 3).
    #[error("the governance state refuses a leaf: {0:?}")]
    State(#[from] GovernanceStateError),
    /// A block with no proposal whose class another check decides: a
    /// checkpoint, revocation, key-position, outlet, consequence or TTL-close
    /// Commit. This check authorizes none of them.
    #[error("a {event_type:?} Commit is not a governance-block class this check decides")]
    ClassNotChecked {
        /// The leaf type that gives the class.
        event_type: EventType,
    },
}

/// Checks one Commit's governance block against the receiver's state before
/// the Commit, and returns its verified leaves and the state after them.
///
/// The order is spec 07 §7.3.1.1's: the shape of the block (step 1.2), the
/// proposal (step 1.3), the `signatures` field and the votes (step 1.4), the
/// approvals (step 1.5), the leaves (step 1.6) with the Commit's Add and
/// Remove proposals, and the state update (step 3).
///
/// # Errors
///
/// The [`CommitCheckError`] of the first rule the Commit breaks.
pub fn check_commit(input: &CommitCheckInput<'_>) -> Result<Authorized, CommitCheckError> {
    let map = epoch_map(input)?;
    let committer = match input.committer {
        CommitCommitter::ContextLeaf => None,
        CommitCommitter::Member { leaf_index } => Some(
            map.entry(leaf_index)
                .map(|entry| entry.identifier)
                .ok_or(CommitCheckError::NoCommitterLeaf { leaf_index })?,
        ),
    };
    let removed = removed_members(input, map)?;
    let view = View {
        input,
        map,
        committer,
        removed,
    };
    match input.body {
        Some(GovernanceBody::Proposal {
            proposal,
            vote_digests,
            leaves,
        }) => {
            let named = body_digests(input.body)?;
            let signatures = open_signatures(input.signatures, named.as_named(vote_digests))?;
            view.with_proposal(proposal, leaves, &signatures)
        }
        Some(GovernanceBody::NoProposal {
            leaves,
            reset_requests,
        }) => {
            let named = body_digests(input.body)?;
            let signatures = open_signatures(input.signatures, named.as_named(&[]))?;
            view.without_proposal(leaves, reset_requests.len(), &signatures)
        }
        None => {
            open_signatures(
                input.signatures,
                NamedDigests {
                    votes: &[],
                    signatures: &[],
                },
            )?;
            view.without_proposal(
                &[],
                0,
                &CommitSignatures {
                    votes: Vec::new(),
                    signatures: Vec::new(),
                },
            )
        }
    }
}

/// The epoch-`E` leaf map.
fn epoch_map<'a>(input: &CommitCheckInput<'a>) -> Result<&'a LeafMap, CommitCheckError> {
    input
        .maps
        .iter()
        .find(|(epoch, _)| *epoch == input.epoch)
        .map(|(_, map)| map)
        .ok_or(CommitCheckError::NoTreeView { epoch: input.epoch })
}

/// The identifier of each leaf the Commit's Removes take, in proposal order.
fn removed_members(
    input: &CommitCheckInput<'_>,
    map: &LeafMap,
) -> Result<Vec<Identifier>, CommitCheckError> {
    input
        .removes
        .iter()
        .map(|&RemoveProposal { leaf_index, .. }| {
            map.entry(leaf_index)
                .map(|entry| entry.identifier)
                .ok_or(CommitCheckError::NoRemovedLeaf { leaf_index })
        })
        .collect()
}

/// The signature digests a body names.
struct BodyDigests(Vec<[u8; 32]>);

impl BodyDigests {
    fn as_named<'a>(&'a self, votes: &'a [[u8; 32]]) -> NamedDigests<'a> {
        NamedDigests {
            votes,
            signatures: &self.0,
        }
    }
}

fn body_digests(body: Option<&GovernanceBody>) -> Result<BodyDigests, CommitCheckError> {
    Ok(BodyDigests(
        body.map(GovernanceBody::signature_digests)
            .transpose()?
            .unwrap_or_default(),
    ))
}

/// Opens the `signatures` field against the digests the body names (step
/// 1.4): empty exactly when the body names none, and otherwise the records
/// and signatures whose SHA-256 are those digests, in order.
fn open_signatures(
    field: SignaturesField<'_>,
    named: NamedDigests<'_>,
) -> Result<CommitSignatures, CommitCheckError> {
    match (named.is_empty(), field) {
        (true, SignaturesField::Empty) => Ok(CommitSignatures {
            votes: Vec::new(),
            signatures: Vec::new(),
        }),
        (true, SignaturesField::Opened(_) | SignaturesField::Unopened) => {
            Err(CommitCheckError::SignaturesUnexpected)
        }
        (false, SignaturesField::Empty) => Err(CommitCheckError::SignaturesAbsent),
        (false, SignaturesField::Unopened) => Err(CommitCheckError::SignaturesUnopened),
        (false, SignaturesField::Opened(plaintext)) => {
            Ok(CommitSignatures::decode_plaintext(plaintext, named)?)
        }
    }
}

/// Whether a Commit with a proposal executes or records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProposalCommit {
    Executing,
    Recording,
}

/// The Commit, its epoch-`E` map and the members it names.
struct View<'a> {
    input: &'a CommitCheckInput<'a>,
    map: &'a LeafMap,
    /// The committer's identifier, `None` for the context leaf.
    committer: Option<Identifier>,
    /// The identifier of each leaf a Remove takes, in proposal order.
    removed: Vec<Identifier>,
}

/// One derived leaf before its fields are fixed: its type and payload, and
/// for a context-leaf leaf the actor its act names.
struct Derived {
    event_type: EventType,
    payload: EventPayload,
}

fn derived<T: serde::Serialize>(
    event_type: EventType,
    payload: &T,
) -> Result<Derived, CommitCheckError> {
    Ok(Derived {
        event_type,
        payload: encode_payload(payload).map_err(CommitCheckError::Derive)?,
    })
}

fn membership(
    event_type: EventType,
    member: &Identifier,
    role: &str,
) -> Result<Derived, CommitCheckError> {
    derived(
        event_type,
        &MembershipChangePayload {
            subject_did: member.to_string(),
            role_name: role.to_owned(),
        },
    )
}

impl View<'_> {
    /// The leaves of `member` in the epoch-`E` tree, ascending by index.
    fn leaves_of(&self, member: &Identifier) -> BTreeSet<u32> {
        self.map
            .iter()
            .filter(|(_, entry)| entry.identifier == *member)
            .map(|(index, _)| index)
            .collect()
    }

    /// `member`'s role before the Commit.
    fn role_of(&self, member: &Identifier) -> Result<String, CommitCheckError> {
        self.input
            .state
            .members()
            .get(&member.to_string())
            .cloned()
            .ok_or_else(|| GovernanceStateError::NotAMember(member.to_string()).into())
    }

    /// Checks that the Removes take exactly `member`'s leaves, and at least
    /// one.
    fn require_removal_of(&self, member: &Identifier) -> Result<(), CommitCheckError> {
        let held = self.leaves_of(member);
        if held.is_empty() {
            return Err(CommitCheckError::MemberHoldsNoLeaf { member: *member });
        }
        let taken: BTreeSet<u32> = self
            .input
            .removes
            .iter()
            .map(|remove| remove.leaf_index)
            .collect();
        if taken != held || taken.len() != self.input.removes.len() {
            return Err(CommitCheckError::ProposalsDiffer(ProposalShape::Removes));
        }
        Ok(())
    }

    const fn require_no_removes(&self) -> Result<(), CommitCheckError> {
        if self.input.removes.is_empty() {
            Ok(())
        } else {
            Err(CommitCheckError::ProposalsDiffer(ProposalShape::Removes))
        }
    }

    fn require_adds(&self, adds: &[Identifier]) -> Result<(), CommitCheckError> {
        if self.input.adds == adds {
            Ok(())
        } else {
            Err(CommitCheckError::ProposalsDiffer(ProposalShape::Adds))
        }
    }

    // -- With a proposal ------------------------------------------------------

    /// Steps 1.3 to 1.6 and 3 for a body with a proposal.
    fn with_proposal(
        &self,
        proposal: &BlockProposalRecord,
        leaves: &[Vec<u8>],
        signatures: &CommitSignatures,
    ) -> Result<Authorized, CommitCheckError> {
        let received = decode_leaves(leaves)?;
        let (kind, index) = proposal_commit(&received)?;
        let (action_bytes, leaf_proposal_id) = proposal_leaf(kind, &received[index])?;
        let action = decode_action(&action_bytes)?;
        let proposal_id = self.check_proposal(proposal, &action)?;
        if proposal_id != leaf_proposal_id {
            return Err(CommitCheckError::ProposalIdMismatch);
        }
        match kind {
            ProposalCommit::Executing => {
                if self.committer.is_some() {
                    return Err(CommitCheckError::ExecutorNotContextLeaf);
                }
                self.check_execution(proposal, &proposal_id, action.action())?;
                self.check_votes(&proposal_id, action.action(), &signatures.votes)?;
                let derived = self.derive_execution(&proposal_id, &action, &signatures.votes)?;
                let actor = Actor::Identity(proposal.proposer_did);
                self.verify_context_leaves(received, derived, actor)
            }
            ProposalCommit::Recording => {
                if self.committer.is_none() {
                    return Err(CommitCheckError::RecorderIsContextLeaf);
                }
                if !signatures.votes.is_empty() {
                    return Err(CommitCheckError::RecordingCarriesVote);
                }
                self.authorize(
                    Leaves::Member {
                        received,
                        signatures,
                    },
                    Basis::Committer,
                )
            }
        }
    }

    /// Step 1.3's checks of the block proposal record: the executed set,
    /// `anchor_seq ≤ N`, `expires_epoch`, `GovernancePropose`, and the
    /// signature under the proposer's epoch-`E` leaf. Returns the recomputed
    /// `proposal_id`.
    fn check_proposal(
        &self,
        proposal: &BlockProposalRecord,
        action: &ActionBytes,
    ) -> Result<ProposalId, CommitCheckError> {
        let input = self.input;
        let proposal_id = proposal.preimage(input.context_id, action).proposal_id()?;
        if input.state.executed().contains(&proposal_id) {
            return Err(NotExecutable::AlreadyExecuted.into());
        }
        if proposal.anchor_seq > input.leaf_count {
            return Err(CommitCheckError::AnchorAhead {
                anchor_seq: proposal.anchor_seq,
                leaf_count: input.leaf_count,
            });
        }
        if proposal.expires_epoch < input.governance_epoch {
            return Err(NotExecutable::ProposalExpired {
                expires_epoch: proposal.expires_epoch,
            }
            .into());
        }
        if !input.state.holds(
            &proposal.proposer_did.to_string(),
            &Capability::GovernancePropose,
        ) {
            return Err(NotExecutable::ProposerLacksPropose.into());
        }
        let record = ProposalRecord {
            proposer_did: proposal.proposer_did,
            action: action.clone(),
            anchor_seq: proposal.anchor_seq,
            expires_epoch: proposal.expires_epoch,
            leaf_key_hash: proposal.leaf_key_hash,
            signature: proposal.signature.clone(),
            child_params: None,
        };
        let at = self.signer_leaf(&proposal.proposer_did, &proposal.leaf_key_hash)?;
        verify_proposal_in_group(&record, input.context_id, input.maps, at).map_err(|source| {
            CommitCheckError::Signature {
                signer: proposal.proposer_did,
                source,
            }
        })?;
        Ok(proposal_id)
    }

    /// The epoch-`E` leaf whose `signature_key` hashes to `named`: it binds
    /// `signer`, and it is open and current at `E` (`09-security-model.md`
    /// §9.7.1, "Authority from current leaves"). The leaf map records the
    /// standing `KeyPositions::leaf_standing` gave the leaf's attested key
    /// at `E`, the answer `signer_leaf_is_current` gives.
    fn signer_leaf(
        &self,
        signer: &Identifier,
        named: &[u8; 32],
    ) -> Result<HeldRef, CommitCheckError> {
        let (leaf_index, entry) = self
            .map
            .iter()
            .find(|(_, entry)| leaf_key_hash(&entry.signature_key) == *named)
            .ok_or(CommitCheckError::NoSignerLeaf { signer: *signer })?;
        if entry.identifier != *signer {
            return Err(CommitCheckError::LeafBindsAnother { signer: *signer });
        }
        if entry.closed || entry.status != LeafStatus::Current {
            return Err(CommitCheckError::SignerNotCurrent { signer: *signer });
        }
        Ok(HeldRef {
            epoch: self.input.epoch,
            leaf_index,
        })
    }

    /// The epoch-`E` leaf map, which every standing read of the check uses.
    const fn standing(&self) -> LeafStanding<'_> {
        LeafStanding {
            maps: self.input.maps,
            epoch: self.input.epoch,
        }
    }

    /// The execution rules of steps 1.3, 1.5 and 2 other than the count.
    fn check_execution(
        &self,
        proposal: &BlockProposalRecord,
        proposal_id: &ProposalId,
        action: &GovernanceAction,
    ) -> Result<(), CommitCheckError> {
        let proposer = proposal.proposer_did.to_string();
        check_execution(
            self.input.state,
            &Execution {
                proposal_id,
                proposer: &proposer,
                anchor_seq: proposal.anchor_seq,
                expires_epoch: proposal.expires_epoch,
                action,
            },
            self.input.governance_epoch,
            self.standing(),
        )?;
        Ok(())
    }

    /// Step 1.4's checks of every vote record and step 1.5's count.
    fn check_votes(
        &self,
        proposal_id: &ProposalId,
        action: &GovernanceAction,
        approvals: &[ApprovalRecord],
    ) -> Result<(), CommitCheckError> {
        let input = self.input;
        let state = input.state;
        let mut seen = BTreeSet::new();
        for approval in approvals {
            let voter = approval.voter_did;
            if !seen.insert(voter) {
                return Err(CommitCheckError::DuplicateApproval { voter });
            }
            if !may_approve(state, action, &voter.to_string()) {
                return Err(CommitCheckError::VoterNotEligible { voter });
            }
            if approval.expires_epoch < input.governance_epoch {
                return Err(CommitCheckError::VoteExpired {
                    voter,
                    expires_epoch: approval.expires_epoch,
                });
            }
            let at = self.signer_leaf(&voter, &approval.leaf_key_hash)?;
            let record = VoteRecord::from(approval.clone());
            verify_vote_in_group(
                &record,
                proposal_id,
                input.context_id,
                input.maps,
                at,
                input.governance_epoch,
            )
            .map_err(|source| CommitCheckError::Signature {
                signer: voter,
                source,
            })?;
        }
        let need = super::executability::required_approvals(state, action, self.standing()).count;
        if approvals.len() < need {
            return Err(CommitCheckError::InsufficientApprovals {
                have: approvals.len(),
                need,
            });
        }
        Ok(())
    }

    /// The leaves an executing Commit of `action` derives (step 1.6, "With a
    /// proposal"), checking the Commit's Adds and Removes against them.
    fn derive_execution(
        &self,
        proposal_id: &ProposalId,
        action: &ActionBytes,
        votes: &[ApprovalRecord],
    ) -> Result<Vec<Derived>, CommitCheckError> {
        let mut leaves = self.derive_action_leaves(proposal_id, action.action(), votes)?;
        leaves.push(derived(
            EventType::GovernanceActionExecuted,
            &GovernanceActionExecutedPayload {
                target_did: action
                    .action()
                    .target_did()
                    .map_or("", AsRef::as_ref)
                    .to_owned(),
                action_type: action.action().variant_name().to_owned(),
                proposal_id: *proposal_id,
                action_bytes: action.as_bytes().to_vec(),
            },
        )?);
        Ok(leaves)
    }

    /// The leaves before the `GovernanceActionExecuted` leaf.
    fn derive_action_leaves(
        &self,
        proposal_id: &ProposalId,
        action: &GovernanceAction,
        votes: &[ApprovalRecord],
    ) -> Result<Vec<Derived>, CommitCheckError> {
        let state = self.input.state;
        match action {
            GovernanceAction::AddMember { did, role } => {
                let member = identifier(did.as_ref())?;
                self.require_no_removes()?;
                self.require_adds(&[member])?;
                Ok(vec![membership(EventType::MemberJoined, &member, role)?])
            }
            GovernanceAction::RemoveMember { did, .. } => self.derive_removal(did.as_ref()),
            GovernanceAction::ChangeRole { did, .. }
                if self.input.group == CommitGroup::BroadcastAuthors
                    && !state
                        .after_action(action)?
                        .holds(did.as_ref(), &Capability::MessagesWrite) =>
            {
                self.derive_removal(did.as_ref())
            }
            GovernanceAction::RevokeAccess {
                did,
                access: AccessScope::Write | AccessScope::Both,
            } if self.input.group == CommitGroup::BroadcastAuthors => {
                self.derive_removal(did.as_ref())
            }
            GovernanceAction::ResetMember { did, .. } => {
                let member = identifier(did.as_ref())?;
                self.require_removal_of(&member)?;
                self.require_adds(&[member])?;
                Ok(vec![derived(
                    EventType::MemberReset,
                    &MemberResetPayload {
                        subject_did: member.to_string(),
                        last_known_epoch: None,
                        reset_counter: None,
                        reason: String::new(),
                    },
                )?])
            }
            _ => {
                self.require_no_removes()?;
                self.require_adds(&[])?;
                self.derive_unpaired(proposal_id, action, votes)
            }
        }
    }

    /// A removal of `did`: Removes of every leaf it holds and its
    /// `MemberLeft` leaf.
    fn derive_removal(&self, did: &str) -> Result<Vec<Derived>, CommitCheckError> {
        let member = identifier(did)?;
        let role = self.role_of(&member)?;
        self.require_removal_of(&member)?;
        self.require_adds(&[])?;
        Ok(vec![membership(EventType::MemberLeft, &member, &role)?])
    }

    /// The leaves of an action that carries no Add or Remove.
    fn derive_unpaired(
        &self,
        proposal_id: &ProposalId,
        action: &GovernanceAction,
        votes: &[ApprovalRecord],
    ) -> Result<Vec<Derived>, CommitCheckError> {
        let state = self.input.state;
        match action {
            GovernanceAction::ExtendTtl { additional_secs } => {
                let old = state.ttl_deadline().ok_or(CommitCheckError::NoTtl)?;
                let new = old
                    .checked_add(*additional_secs)
                    .ok_or(CommitCheckError::TtlOverflow)?;
                let mut consenting: Vec<String> = votes
                    .iter()
                    .map(|vote| vote.voter_did.to_string())
                    .collect();
                consenting.sort_unstable();
                Ok(vec![derived(
                    EventType::TtlExtended,
                    &TtlExtendedPayload {
                        old_deadline_unix: old,
                        new_deadline_unix: new,
                        proposal_id: *proposal_id,
                        consenting_members: consenting,
                    },
                )?])
            }
            GovernanceAction::PromoteContext => {
                if self.input.promotion_policy == PromotionPolicy::NoPromotion {
                    return Err(CommitCheckError::NoPromotion);
                }
                state.ttl_deadline().ok_or(CommitCheckError::NoTtl)?;
                Ok(Vec::new())
            }
            GovernanceAction::RegisterOutlet { .. } => {
                Err(CommitCheckError::OutletHeaderUnderivable)
            }
            GovernanceAction::RemoveOutlet { outlet_id } => {
                let outlet_id = outlet_id.clone();
                if !state.outlets().contains_key(&outlet_id) {
                    return Err(CommitCheckError::OutletNotHeld { outlet_id });
                }
                Ok(vec![derived(
                    EventType::OutletRemoved,
                    &OutletRemovedPayload { outlet_id },
                )?])
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Checks each carried leaf against its derived leaf under the author
    /// fields of a context leaf's leaves (step 1.6), and applies them.
    fn verify_context_leaves(
        &self,
        received: Vec<ReceivedLeaf>,
        derived: Vec<Derived>,
        actor: Actor,
    ) -> Result<Authorized, CommitCheckError> {
        if received.len() != derived.len() {
            return Err(CommitCheckError::LeafCount {
                derived: derived.len(),
                carried: received.len(),
            });
        }
        let mut sequence = self.input.leaf_count;
        let mut prev_hash = self.input.log_head;
        let mut leaves = Vec::with_capacity(received.len());
        for (index, (leaf, expected)) in received.into_iter().zip(derived).enumerate() {
            let inputs = ContextLeafInputs {
                event_type: expected.event_type,
                actor_did: actor,
                // The committer's value (§7.3.1.1 "Timestamps"): no check
                // reads it.
                timestamp: leaf.timestamp(),
                sequence,
                payload: expected.payload,
                prev_hash,
            };
            let event = leaf
                .verify_context_leaf(&inputs)
                .map_err(|source| CommitCheckError::Leaf { index, source })?;
            prev_hash = event.leaf_hash();
            sequence = sequence.saturating_add(1);
            leaves.push(event);
        }
        self.authorize(Leaves::Verified(leaves), Basis::Action)
    }

    /// Hands each member-authored leaf, with the signature its digest names,
    /// to [`verify_member_leaf_in_group`] under the committer's leaf.
    fn verify_member_leaves(
        &self,
        received: Vec<ReceivedLeaf>,
        signatures: &CommitSignatures,
    ) -> Result<Vec<Event>, CommitCheckError> {
        let CommitCommitter::Member { leaf_index } = self.input.committer else {
            return Err(CommitCheckError::RecorderIsContextLeaf);
        };
        let at = HeldRef {
            epoch: self.input.epoch,
            leaf_index,
        };
        let mut leaves = Vec::with_capacity(received.len());
        for (index, leaf) in received.into_iter().enumerate() {
            let signature = signatures
                .signatures
                .iter()
                .find(|field| {
                    Sha256::digest(field.as_bytes()).as_slice() == leaf.signature_digest()
                })
                .ok_or(CommitCheckError::MemberLeafUnsigned { index })?;
            let event = verify_member_leaf_in_group(leaf, signature, self.input.maps, at)
                .map_err(|source| CommitCheckError::MemberLeaf { index, source })?;
            leaves.push(event);
        }
        Ok(leaves)
    }

    /// Step 2's committer and Remove rules, then the member-leaf signature
    /// check, then step 3: the state after the verified leaves, by the
    /// function `GovernanceState::from_leaves` folds them with. Every path
    /// that authorizes a Commit ends here, and step 2's rules run before the
    /// signature check, so they hold whatever that check accepts.
    ///
    /// A member committer whose epoch-`E` leaf is closed or not `Current` may
    /// only replace its own leaf by a current one and carry
    /// `KeyHistoryAdvance`s (`09-security-model.md` §9.7.1, "Authority from
    /// current leaves"). A Commit with advances is the key-position class,
    /// which this check does not decide; any other Commit from it passes
    /// only when it carries the empty block, no Add, no Remove and no
    /// re-seat, and its `UpdatePath` gives the committer a leaf the key
    /// positions after the Commit hold current.
    fn authorize(&self, leaves: Leaves<'_>, basis: Basis) -> Result<Authorized, CommitCheckError> {
        if let CommitCommitter::Member { leaf_index } = self.input.committer
            && !self.is_current(leaf_index)
            && !self.replaces_own_leaf_only(&leaves, basis)
        {
            return Err(CommitCheckError::CommitterNotCurrent { leaf_index });
        }
        self.check_removes(basis)?;
        let leaves = match leaves {
            Leaves::Verified(leaves) => leaves,
            Leaves::Member {
                received,
                signatures,
            } => self.verify_member_leaves(received, signatures)?,
        };
        let mut state = self.input.state.clone();
        for leaf in &leaves {
            match classify_leaf(leaf) {
                LeafOwner::Governance(leaf)
                | LeafOwner::GovernanceAndSeat {
                    governance: leaf, ..
                } => state.apply_leaf(leaf)?,
                LeafOwner::KeyPositions(_) | LeafOwner::Unfolded(_) => {}
            }
        }
        Ok(Authorized { leaves, state })
    }

    /// Whether the epoch-`E` leaf `leaf_index` is open and `Current`.
    fn is_current(&self, leaf_index: u32) -> bool {
        self.map
            .entry(leaf_index)
            .is_some_and(|entry| !entry.closed && entry.status == LeafStatus::Current)
    }

    /// Whether the Commit's one change is the committer's `UpdatePath` to a
    /// leaf the key positions after the Commit hold current.
    fn replaces_own_leaf_only(&self, leaves: &Leaves<'_>, basis: Basis) -> bool {
        basis == Basis::Committer
            && self.input.committer_update == Some(LeafStatus::Current)
            && self.input.body.is_none()
            && leaves.is_empty()
            && self.input.adds.is_empty()
            && self.input.removes.is_empty()
            && self.input.reseat.is_none()
    }

    /// Step 2's rules for the Commit's Removes. Every Remove is decided by
    /// the rule its basis and its member's state after the Commit select:
    ///
    /// | Basis | The member keeps a leaf | The member keeps none |
    /// |---|---|---|
    /// | [`Basis::Action`] | The executed action, whose derivation (step 1.6) fixed the Removes | The same |
    /// | [`Basis::Reseat`] | The member is the re-seat's requester | Refused |
    /// | [`Basis::Committer`] | An own-device Commit, the removed leaf's own Remove while current at `E`, or a committer holding `MemberRemove` | A leaf of the member, current at `E`, sent the Remove (the `MemberLeft` rule) |
    ///
    /// Each Remove's sender is its MLS sender ([`RemoveProposal::sender`]).
    fn check_removes(&self, basis: Basis) -> Result<(), CommitCheckError> {
        let own_device = self.is_own_device();
        let may_remove = self.committer.is_some_and(|committer| {
            self.input
                .state
                .holds(&committer.to_string(), &Capability::MemberRemove)
        });
        for (remove, member) in self.input.removes.iter().zip(&self.removed) {
            let authorized = match (basis, self.holds_leaf_after(member)) {
                (Basis::Action, _) => true,
                (Basis::Reseat, true) => self.input.reseat == Some(*member),
                (Basis::Reseat, false) => false,
                (Basis::Committer, true) => {
                    own_device
                        || may_remove
                        || (remove.sender
                            == CommitCommitter::Member {
                                leaf_index: remove.leaf_index,
                            }
                            && self.is_current(remove.leaf_index))
                }
                (Basis::Committer, false) => self.sent_by_current_leaf_of(remove.sender, member),
            };
            if !authorized {
                return Err(CommitCheckError::RemoveNotAuthorized {
                    leaf_index: remove.leaf_index,
                });
            }
        }
        Ok(())
    }

    /// Whether `sender` is a leaf of `member` that is current at `E`.
    fn sent_by_current_leaf_of(&self, sender: CommitCommitter, member: &Identifier) -> bool {
        let CommitCommitter::Member { leaf_index } = sender else {
            return false;
        };
        self.map
            .entry(leaf_index)
            .is_some_and(|entry| entry.identifier == *member)
            && self.is_current(leaf_index)
    }

    /// Whether `member` holds a leaf after the Commit's Removes and Adds.
    fn holds_leaf_after(&self, member: &Identifier) -> bool {
        self.input.adds.contains(member)
            || self
                .removed
                .iter()
                .filter(|removed| *removed == member)
                .count()
                < self.leaves_of(member).len()
    }

    // -- Without a proposal ---------------------------------------------------

    /// Step 1.6 "Without a proposal" for an empty block or a block with no
    /// proposal, with `reset_requests` reset-request records.
    fn without_proposal(
        &self,
        leaves: &[Vec<u8>],
        reset_requests: usize,
        signatures: &CommitSignatures,
    ) -> Result<Authorized, CommitCheckError> {
        let received = decode_leaves(leaves)?;
        if let Some(event_type) = received
            .iter()
            .map(ReceivedLeaf::event_type)
            .find(|event_type| other_class(*event_type))
        {
            return Err(CommitCheckError::ClassNotChecked { event_type });
        }
        if let Some(requester) = self.input.reseat {
            return self.reseat(&requester, received.len() + reset_requests);
        }
        if self.committer.is_none() && !self.is_empty_commit(received.len()) {
            // The founding Commit and a suite move's return Commit: their
            // checks are `05-contexts.md` §5.16.6's and §5.16.8's.
            return Err(CommitCheckError::ClassNotChecked {
                event_type: received
                    .first()
                    .map_or(EventType::MemberJoined, ReceivedLeaf::event_type),
            });
        }
        if self.is_own_device() {
            return if received.is_empty() && reset_requests == 0 {
                self.authorize(Leaves::Verified(Vec::new()), Basis::Committer)
            } else {
                Err(CommitCheckError::LeafCount {
                    derived: 0,
                    carried: received.len(),
                })
            };
        }
        let derived = self.derive_membership()?;
        if derived != received.len() {
            return Err(CommitCheckError::LeafCount {
                derived,
                carried: received.len(),
            });
        }
        if received.is_empty() {
            return self.authorize(Leaves::Verified(Vec::new()), Basis::Committer);
        }
        self.authorize(
            Leaves::Member {
                received,
                signatures,
            },
            Basis::Committer,
        )
    }

    /// Whether the Commit carries no Add, no Remove and no leaf.
    const fn is_empty_commit(&self, leaves: usize) -> bool {
        leaves == 0 && self.input.adds.is_empty() && self.input.removes.is_empty()
    }

    /// A re-seat Commit for `requester` (step 1.6, "With a re-seat"): the
    /// Remove of one leaf of the requester and the Add of a leaf binding it,
    /// with an empty block. It derives no leaf; its leaf checks are the key
    /// positions' (`09-security-model.md` §9.7.1, "The re-seat").
    fn reseat(
        &self,
        requester: &Identifier,
        carried: usize,
    ) -> Result<Authorized, CommitCheckError> {
        if carried != 0 {
            return Err(CommitCheckError::LeafCount {
                derived: 0,
                carried,
            });
        }
        if self.removed.as_slice() != [*requester] {
            return Err(CommitCheckError::ProposalsDiffer(ProposalShape::Removes));
        }
        self.require_adds(&[*requester])?;
        self.authorize(Leaves::Verified(Vec::new()), Basis::Reseat)
    }

    /// Whether the Commit is an own-device Commit: a member commits it, and
    /// every Add and Remove is of the committer's own leaves (step 1.6,
    /// "With own-device changes"). Its leaf-key checks are the key
    /// positions' (`09-security-model.md` §9.7.1, "Own devices").
    fn is_own_device(&self) -> bool {
        let Some(committer) = self.committer else {
            return false;
        };
        (!self.input.adds.is_empty() || !self.input.removes.is_empty())
            && self.input.adds.iter().all(|added| *added == committer)
            && self.removed.iter().all(|removed| *removed == committer)
    }

    /// The number of leaves the Commit's Removes and Adds derive with no
    /// proposal: one `MemberReset` per Remove of X that an Add re-adds, one
    /// `MemberLeft` per X the Removes leave with no leaf. An Add that
    /// re-adds no removed member rejects the Commit.
    fn derive_membership(&self) -> Result<usize, CommitCheckError> {
        let mut readded: BTreeSet<Identifier> = BTreeSet::new();
        for added in self.input.adds {
            if !self.removed.contains(added) || !readded.insert(*added) {
                return Err(CommitCheckError::ProposalsDiffer(ProposalShape::Adds));
            }
        }
        let removed: BTreeSet<Identifier> = self.removed.iter().copied().collect();
        let mut count = 0;
        for member in &removed {
            if readded.contains(member) {
                count += 1;
                continue;
            }
            let taken = self.removed.iter().filter(|r| *r == member).count();
            if taken >= self.leaves_of(member).len() {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Whether `voter` may approve `action` in `state` (step 1.4): any current
/// member for an `ExtendTtl` or `PromoteContext`, otherwise a holder of
/// `GovernanceVote` that, under `Threshold`, is a signer.
fn may_approve(state: &GovernanceState, action: &GovernanceAction, voter: &str) -> bool {
    if action.requires_every_member() {
        return state.members().contains_key(voter);
    }
    state.holds(voter, &Capability::GovernanceVote)
        && (!matches!(state.model(), GovernanceModelConfig::Threshold { .. })
            || state
                .signers()
                .iter()
                .any(|signer| signer.as_ref() == voter))
}

/// Whether a no-proposal leaf of `event_type` gives a class another check
/// decides (step 1.6).
const fn other_class(event_type: EventType) -> bool {
    matches!(
        event_type,
        EventType::Checkpoint
            | EventType::TokenRevoked
            | EventType::KeyPositionRecorded
            | EventType::OutletRegistered
            | EventType::OutletUpdated
            | EventType::OutletRemoved
            | EventType::ConsequenceEnforced
            | EventType::ContextExpired
    )
}

fn identifier(text: &str) -> Result<Identifier, CommitCheckError> {
    text.parse()
        .map_err(|_| GovernanceStateError::NotAMember(text.to_owned()).into())
}

/// Decodes a body's leaves, refusing the event types of the governance
/// freeze, which ADR-066's consequences withdraw from the protocol.
fn decode_leaves(leaves: &[Vec<u8>]) -> Result<Vec<ReceivedLeaf>, CommitCheckError> {
    leaves
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            let leaf = ReceivedLeaf::decode(bytes)
                .map_err(|source| CommitCheckError::LeafUndecodable { index, source })?;
            match leaf.event_type() {
                event_type @ (EventType::GovernanceConflictDetected
                | EventType::GovernanceConflictResolved
                | EventType::GovernanceFreezeExpired) => {
                    Err(CommitCheckError::FreezeLeaf { index, event_type })
                }
                _ => Ok(leaf),
            }
        })
        .collect()
}

/// Step 1.3: exactly one `GovernanceActionExecuted` leaf, or exactly one leaf
/// in all, a `GovernanceProposalRecorded` leaf.
fn proposal_commit(received: &[ReceivedLeaf]) -> Result<(ProposalCommit, usize), CommitCheckError> {
    let executed: Vec<usize> = received
        .iter()
        .enumerate()
        .filter(|(_, leaf)| leaf.event_type() == EventType::GovernanceActionExecuted)
        .map(|(index, _)| index)
        .collect();
    match (executed.as_slice(), received) {
        ([index], _) => Ok((ProposalCommit::Executing, *index)),
        ([], [only]) if only.event_type() == EventType::GovernanceProposalRecorded => {
            Ok((ProposalCommit::Recording, 0))
        }
        _ => Err(CommitCheckError::ProposalLeaves {
            executed: executed.len(),
            total: received.len(),
        }),
    }
}

/// The `action_bytes`, as received, and the `proposal_id` of the proposal
/// leaf.
fn proposal_leaf(
    kind: ProposalCommit,
    leaf: &ReceivedLeaf,
) -> Result<(Vec<u8>, ProposalId), CommitCheckError> {
    match kind {
        ProposalCommit::Executing => {
            let payload: GovernanceActionExecutedPayload =
                decode_payload(leaf.payload()).map_err(CommitCheckError::ProposalPayload)?;
            Ok((payload.action_bytes, payload.proposal_id))
        }
        ProposalCommit::Recording => {
            let (_, _, proposal_id, action_bytes): (
                String,
                u64,
                serde_bytes::ByteBuf,
                serde_bytes::ByteBuf,
            ) = decode_payload(leaf.payload()).map_err(CommitCheckError::ProposalPayload)?;
            let proposal_id = <[u8; 32]>::try_from(proposal_id.as_slice()).map_err(|_| {
                CommitCheckError::ProposalPayload(EventLogError::SerializationFailed(
                    "proposal_id is not 32 bytes".to_owned(),
                ))
            })?;
            Ok((action_bytes.into_vec(), proposal_id))
        }
    }
}

#[cfg(test)]
mod tests;
