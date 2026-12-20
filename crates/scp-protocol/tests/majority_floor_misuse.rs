//! Each misuse of `GovernanceAction::check_majority_floor` that its public
//! signature admits, attempted from outside the crate: every one is refused
//! as the floor of spec 07 §7.3.1.1 requires, so no caller can inflate a
//! count by what it passes in.

use scp_did::DID;
use scp_protocol::context::ContextError;
use scp_protocol::context::governance::{GovernanceAction, SignedVote, VoteType, signed_vote};
use scp_protocol::context::params::GovernanceModel;

fn did(n: u8) -> DID {
    DID::from(format!("did:dht:z6MkVoter{n}").as_str())
}

fn voters(n: u8) -> Vec<DID> {
    (0..n).map(did).collect()
}

fn vote(kind: &VoteType, voter: &DID) -> SignedVote {
    signed_vote(kind, voter, 0, [0; 64])
}

fn majority(eligible: &[DID]) -> GovernanceModel {
    GovernanceModel::Majority {
        eligible_voters: eligible.to_vec(),
    }
}

fn change_role() -> GovernanceAction {
    GovernanceAction::ChangeRole {
        did: did(0),
        new_role: "observer".to_owned(),
    }
}

/// The counts `check_majority_floor` refuses with, `Ok(None)` when it admits,
/// and the error itself when it refuses with anything else.
fn refused(
    eligible: &[DID],
    approvals: &[SignedVote],
) -> Result<Option<(usize, usize, usize)>, ContextError> {
    match change_role().check_majority_floor(&majority(eligible), eligible, approvals) {
        Ok(()) => Ok(None),
        Err(ContextError::MajorityFloorNotMet {
            approvals,
            required,
            eligible,
        }) => Ok(Some((approvals, required, eligible))),
        Err(other) => Err(other),
    }
}

/// One voter's approval repeated counts once.
#[test]
fn a_repeated_approval_counts_once() {
    let five = voters(5);
    let approvals = vec![vote(&VoteType::Approve, &five[0]); 3];
    assert_eq!(refused(&five, &approvals).ok(), Some(Some((1, 3, 5))));
}

/// An approval from a DID outside the eligible voters counts for nothing.
#[test]
fn an_approval_from_outside_the_eligible_voters_counts_for_nothing() {
    let five = voters(5);
    let outsiders: Vec<SignedVote> = (10..13)
        .map(|n| vote(&VoteType::Approve, &did(n)))
        .collect();
    assert_eq!(refused(&five, &outsiders).ok(), Some(Some((0, 3, 5))));
}

/// A rejection passed among the approvals is not an approval.
#[test]
fn a_rejection_passed_as_an_approval_is_not_one() {
    let five = voters(5);
    let votes: Vec<SignedVote> = five[..3]
        .iter()
        .map(|v| vote(&VoteType::Reject, v))
        .collect();
    assert_eq!(refused(&five, &votes).ok(), Some(Some((0, 3, 5))));
}

/// An eligible voter listed twice counts once, so a padded list cannot lower
/// the share the approvals hold, and the floor is taken over distinct voters.
#[test]
fn a_repeated_eligible_voter_counts_once() {
    let four = voters(4);
    let padded = [four.clone(), four.clone()].concat();
    let approvals: Vec<SignedVote> = four[..2]
        .iter()
        .map(|v| vote(&VoteType::Approve, v))
        .collect();
    assert_eq!(refused(&padded, &approvals).ok(), Some(Some((2, 3, 4))));
}

/// With no eligible voter the floor is one approval, which nothing can meet.
#[test]
fn no_eligible_voter_meets_no_floor() {
    let approvals = vec![vote(&VoteType::Approve, &did(0))];
    assert_eq!(refused(&[], &approvals).ok(), Some(Some((0, 1, 0))));
}
