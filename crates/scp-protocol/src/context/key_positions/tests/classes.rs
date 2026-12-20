//! The key-position Commit class (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With key-history advances"; SCP-401 AC2 tests 1 and
//! 2). The check is pure; each case runs at two receivers, each building the
//! Commit's contents from the same values.

use scp_event_log::EventType;

use super::super::{CommitClassError, CommitContents, Forbidden, check_key_position_class};
use super::{TestResult, member};
use crate::context::governance::wire::{
    BlockProposalRecord, GovernanceBody, ResetReason, ResetRequestConfig, UnsignedResetRequest,
};

/// The parts of a Commit the class check reads.
#[derive(Clone)]
struct Contents {
    body: Option<GovernanceBody>,
    advances: usize,
    adds: usize,
    removes: usize,
    group_context_extensions: usize,
    leaf_types: Vec<EventType>,
}

impl Contents {
    /// A key-position Commit: one advance, its one `KeyPositionRecorded`
    /// leaf, the one `GroupContextExtensions` proposal, and nothing else.
    fn key_position() -> Self {
        Self {
            body: Some(no_proposal(Vec::new())),
            advances: 1,
            adds: 0,
            removes: 0,
            group_context_extensions: 1,
            leaf_types: vec![EventType::KeyPositionRecorded],
        }
    }

    /// The Commit of `body` and `leaf_types`, plus one advance.
    fn with_advance(body: Option<GovernanceBody>, leaf_types: &[EventType]) -> Self {
        Self {
            body,
            leaf_types: leaf_types.to_vec(),
            ..Self::key_position()
        }
    }

    /// The class check's verdict, at two receivers.
    fn check(&self) -> Result<(), CommitClassError> {
        let at = |contents: &Self| {
            check_key_position_class(&CommitContents {
                body: contents.body.as_ref(),
                advances: contents.advances,
                adds: contents.adds,
                removes: contents.removes,
                group_context_extensions: contents.group_context_extensions,
                leaf_types: &contents.leaf_types,
            })
        };
        let first = at(self);
        let second = at(&self.clone());
        assert_eq!(first, second, "the two receivers classify differently");
        first
    }
}

/// A body with a nil proposal, one leaf placeholder (the class check reads
/// the decoded leaf types, not these bytes), and the reset requests
/// `resets`.
fn no_proposal(
    resets: Vec<crate::context::governance::wire::ResetRequestRecord>,
) -> GovernanceBody {
    GovernanceBody::NoProposal {
        leaves: vec![vec![0xC0]],
        reset_requests: resets,
    }
}

fn proposal() -> GovernanceBody {
    GovernanceBody::Proposal {
        proposal: BlockProposalRecord {
            proposer_did: member(0x0A),
            anchor_seq: 1,
            expires_epoch: 9,
            leaf_key_hash: [0x33; 32],
            signature: [0x44; 64],
        },
        approvals: Vec::new(),
        leaves: vec![vec![0xC0]],
    }
}

const OUTSIDE: Result<(), CommitClassError> =
    Err(CommitClassError::AdvanceOutsideKeyPositionCommit);

fn forbidden(item: Forbidden) -> Result<(), CommitClassError> {
    Err(CommitClassError::ForbiddenInKeyPositionCommit(item))
}

#[test]
fn commit_class_key_position_commit_passes_and_a_commit_without_advances_is_not_checked() {
    assert_eq!(Contents::key_position().check(), Ok(()));
    let two = Contents {
        advances: 2,
        leaf_types: vec![EventType::KeyPositionRecorded; 2],
        ..Contents::key_position()
    };
    assert_eq!(two.check(), Ok(()));
    let none = Contents {
        advances: 0,
        ..Contents::with_advance(None, &[])
    };
    assert_eq!(none.check(), Ok(()));
}

/// AC2 test 1. Each class other than key-position, plus one
/// `KeyHistoryAdvance`: "No other class carries a `KeyHistoryAdvance`".
#[test]
fn commit_class_every_other_class_with_an_advance_is_rejected() -> TestResult {
    let reset = UnsignedResetRequest::create(ResetRequestConfig {
        context_id: "ctx",
        member_did: member(0x0B),
        last_known_epoch: 1,
        reset_counter: 1,
        member_since: 0,
        key_package_hash: [0; 32],
        replaced_leaf_key_hash: [0; 32],
        reason: ResetReason::extended_offline(691_200),
        timestamp: 0,
    })?
    .signed([1; 64]);
    let cases = [
        ("empty block", Contents::with_advance(None, &[])),
        (
            "with a proposal, recording",
            Contents::with_advance(Some(proposal()), &[EventType::CeilingModificationPending]),
        ),
        (
            "with a proposal, executing",
            Contents::with_advance(Some(proposal()), &[EventType::GovernanceActionExecuted]),
        ),
        (
            "checkpoint",
            Contents::with_advance(Some(no_proposal(Vec::new())), &[EventType::Checkpoint]),
        ),
        (
            "revocation",
            Contents::with_advance(Some(no_proposal(Vec::new())), &[EventType::TokenRevoked]),
        ),
        (
            "outlet change",
            Contents::with_advance(
                Some(no_proposal(Vec::new())),
                &[EventType::OutletRegistered],
            ),
        ),
        (
            "own-device",
            Contents {
                adds: 1,
                removes: 1,
                ..Contents::with_advance(None, &[])
            },
        ),
        (
            "without a proposal",
            Contents::with_advance(Some(no_proposal(vec![reset])), &[EventType::MemberReset]),
        ),
        (
            "without a proposal, a reset request beside the advance's own leaf",
            Contents::with_advance(
                Some(no_proposal(vec![reset])),
                &[EventType::KeyPositionRecorded],
            ),
        ),
        (
            "TTL close",
            Contents::with_advance(Some(no_proposal(Vec::new())), &[EventType::ContextExpired]),
        ),
        (
            "consequence",
            Contents::with_advance(
                Some(no_proposal(Vec::new())),
                &[EventType::MemberLeft, EventType::ConsequenceEnforced],
            ),
        ),
    ];
    for (class, contents) in cases {
        assert_eq!(contents.check(), OUTSIDE, "{class}");
    }
    Ok(())
}

/// AC2 test 2: an Add.
#[test]
fn commit_class_key_position_commit_with_an_add_is_rejected() {
    let contents = Contents {
        adds: 1,
        ..Contents::key_position()
    };
    assert_eq!(contents.check(), forbidden(Forbidden::Add));
}

/// AC2 test 2: a Remove.
#[test]
fn commit_class_key_position_commit_with_a_remove_is_rejected() {
    let contents = Contents {
        removes: 1,
        ..Contents::key_position()
    };
    assert_eq!(contents.check(), forbidden(Forbidden::Remove));
}

/// AC2 test 2: a block proposal record. Vote records ride only beside one.
#[test]
fn commit_class_key_position_commit_with_a_block_proposal_is_rejected() {
    let contents = Contents::with_advance(Some(proposal()), &[EventType::KeyPositionRecorded]);
    assert_eq!(contents.check(), forbidden(Forbidden::Proposal));
}

/// AC2 test 2: a leaf other than `KeyPositionRecorded` that names no other
/// class.
#[test]
fn commit_class_key_position_commit_with_another_leaf_is_rejected() {
    for other in [
        EventType::TtlExtended,
        EventType::GovernanceActionExecuted,
        EventType::CeilingModificationPending,
    ] {
        let contents = Contents::with_advance(
            Some(no_proposal(Vec::new())),
            &[EventType::KeyPositionRecorded, other],
        );
        assert_eq!(
            contents.check(),
            forbidden(Forbidden::Leaf(other)),
            "{other:?}"
        );
    }
}

/// Exactly the one `GroupContextExtensions` proposal step 1.1 derives.
#[test]
fn commit_class_key_position_commit_needs_exactly_one_group_context_extensions() {
    for count in [0, 2] {
        let contents = Contents {
            group_context_extensions: count,
            ..Contents::key_position()
        };
        assert_eq!(
            contents.check(),
            forbidden(Forbidden::GroupContextExtensions { count })
        );
    }
}
