//! The key-position Commit class (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With key-history advances"; SCP-401 AC2 tests 1 and
//! 2). Each case runs through `apply_commit` at the two receivers of
//! [`Receivers::new`], whose positions differ by W. The advances are bytes
//! that are not bodies: a Commit that passes the class check is refused
//! only when its first body is decoded. The leaf half of step 1.6 runs in
//! `merge` (`tests/merge.rs`).

use super::super::{
    AdvanceDecodeError, CommitClassError, CommitContents, Forbidden, KeyAdvanceError,
    KeyPositionCommit,
};
use super::{Grant, Receivers, TestResult, committer, governance, member, tree_of};
use crate::context::governance::wire::{
    BlockProposalRecord, GovernanceBody, LeafSignature, ResetReason, ResetRequestConfig,
    ResetRequestRecord, UnsignedResetRequest,
};

/// The parts of a Commit the class check reads.
#[derive(Clone)]
struct Contents {
    body: Option<GovernanceBody>,
    advances: usize,
    adds: usize,
    removes: usize,
    group_context_extensions: usize,
}

impl Contents {
    /// A key-position Commit: one advance, the one `GroupContextExtensions`
    /// proposal, and nothing else.
    fn key_position() -> Self {
        Self {
            body: Some(no_proposal(Vec::new())),
            advances: 1,
            adds: 0,
            removes: 0,
            group_context_extensions: 1,
        }
    }

    /// The Commit of `body`, plus one advance.
    fn with_advance(body: Option<GovernanceBody>) -> Self {
        Self {
            body,
            ..Self::key_position()
        }
    }

    /// The class check's verdict, read from `apply_commit` at two receivers:
    /// `Ok` when the Commit passes it and fails later, at its first body.
    fn check(&self) -> TestResult<Result<(), CommitClassError>> {
        let receivers = Receivers::new()?;
        let governance = governance(committer(), Grant::Invite)?;
        let tree = tree_of(committer(), &[]);
        let bodies = vec![NOT_A_BODY; self.advances];
        let input = KeyPositionCommit {
            sending_epoch: 1,
            governance: &governance,
            tree: &tree,
            sender_leaf_index: 1,
            contents: CommitContents {
                body: self.body.as_ref(),
                adds: self.adds,
                removes: self.removes,
                group_context_extensions: self.group_context_extensions,
            },
            advances: &bodies,
        };
        let verdict = |result: Result<_, KeyAdvanceError>| match result {
            Err(KeyAdvanceError::Class(error)) => Ok(Err(error)),
            Err(KeyAdvanceError::Decode {
                index: 0,
                source: AdvanceDecodeError::BodyTruncated { len: 1 },
            })
            | Ok(_) => Ok(Ok(())),
            Err(other) => Err(format!("a refusal other than the class check: {other:?}")),
        };
        let first = verdict(receivers.first.apply_commit(input))?;
        let second = verdict(receivers.second.apply_commit(input))?;
        assert_eq!(first, second, "the two receivers classify differently");
        Ok(first)
    }
}

/// A body with a nil proposal, one leaf placeholder, and the reset requests
/// `resets`.
fn no_proposal(resets: Vec<ResetRequestRecord>) -> GovernanceBody {
    GovernanceBody::NoProposal {
        leaves: vec![vec![0xC0]],
        reset_requests: resets,
    }
}

/// A body with a block proposal record and one leaf placeholder.
pub(super) fn proposal() -> TestResult<GovernanceBody> {
    Ok(GovernanceBody::Proposal {
        proposal: BlockProposalRecord {
            proposer_did: member(0x0A),
            anchor_seq: 1,
            expires_epoch: 9,
            leaf_key_hash: [0x33; 32],
            signature: LeafSignature::new(vec![0x44; scp_crypto::composite::MIN_SIGNATURE_LEN])?,
        },
        vote_digests: Vec::new(),
        leaves: vec![vec![0xC0]],
    })
}

/// One byte, shorter than a body's length prefix.
const NOT_A_BODY: &[u8] = &[0xFF];

const OUTSIDE: Result<(), CommitClassError> =
    Err(CommitClassError::AdvanceOutsideKeyPositionCommit);

const fn forbidden(item: Forbidden) -> Result<(), CommitClassError> {
    Err(CommitClassError::ForbiddenInKeyPositionCommit(item))
}

#[test]
fn commit_class_key_position_commit_passes_and_a_commit_without_advances_is_not_checked()
-> TestResult {
    assert_eq!(Contents::key_position().check()?, Ok(()));
    let two = Contents {
        advances: 2,
        ..Contents::key_position()
    };
    assert_eq!(two.check()?, Ok(()));
    let none = Contents {
        advances: 0,
        adds: 1,
        ..Contents::with_advance(None)
    };
    assert_eq!(none.check()?, Ok(()));
    Ok(())
}

/// AC2 test 1. A block that makes the Commit another class, plus one
/// `KeyHistoryAdvance`: "No other class carries a `KeyHistoryAdvance`". The
/// classes whose block is the key-position block and whose leaves name the
/// class are refused by `merge` (`tests/merge.rs`).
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
    .signed(&scp_crypto::signature_field::ScpSignature::decode(
        &[0; 4732],
    )?);
    let cases = [
        ("empty block", Contents::with_advance(None)),
        (
            "own-device",
            Contents {
                adds: 1,
                removes: 1,
                ..Contents::with_advance(None)
            },
        ),
        (
            "without a proposal",
            Contents::with_advance(Some(no_proposal(vec![reset]))),
        ),
    ];
    for (class, contents) in cases {
        assert_eq!(contents.check()?, OUTSIDE, "{class}");
    }
    Ok(())
}

/// AC2 test 2: an Add.
#[test]
fn commit_class_key_position_commit_with_an_add_is_rejected() -> TestResult {
    let contents = Contents {
        adds: 1,
        ..Contents::key_position()
    };
    assert_eq!(contents.check()?, forbidden(Forbidden::Add));
    Ok(())
}

/// AC2 test 2: a Remove.
#[test]
fn commit_class_key_position_commit_with_a_remove_is_rejected() -> TestResult {
    let contents = Contents {
        removes: 1,
        ..Contents::key_position()
    };
    assert_eq!(contents.check()?, forbidden(Forbidden::Remove));
    Ok(())
}

/// AC2 test 2: a block proposal record, the Commit with a proposal whether
/// it records or executes. Vote records ride only beside one.
#[test]
fn commit_class_key_position_commit_with_a_block_proposal_is_rejected() -> TestResult {
    let contents = Contents::with_advance(Some(proposal()?));
    assert_eq!(contents.check()?, forbidden(Forbidden::Proposal));
    Ok(())
}

/// Exactly the one `GroupContextExtensions` proposal step 1.1 derives.
#[test]
fn commit_class_key_position_commit_needs_exactly_one_group_context_extensions() -> TestResult {
    for count in [0, 2] {
        let contents = Contents {
            group_context_extensions: count,
            ..Contents::key_position()
        };
        assert_eq!(
            contents.check()?,
            forbidden(Forbidden::GroupContextExtensions { count })
        );
    }
    Ok(())
}
