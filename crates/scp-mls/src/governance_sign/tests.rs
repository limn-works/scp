//! SCP-407 criterion 5: a vote and a proposal signed under the group's own
//! leaf key. The leaf key is a composite key, and the records' composite
//! signatures are not built (PQ-008), so signing a record that names the
//! own leaf returns the documented gap.

use scp_clock::SystemClock;
use scp_did::{Identifier, SigningKeyId};
use scp_protocol::context::governance::GovernanceAction;
use scp_protocol::context::governance::wire::{VoteChoice, encode_action};

use super::*;
use crate::credential::ScpCredential;
use crate::group::create_group;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CTX: &str = "ctx-governance-sign";

/// A one-member group and its member's identifier.
fn fixture() -> TestResult<(ScpMlsGroup, Identifier)> {
    let identifier = Identifier::from_bytes([0x31; 32]);
    let credential = ScpCredential::new(
        "did:dht:z6MkGovernanceSign".to_owned(),
        None,
        SigningKeyId::Active,
    )?;
    let group = create_group(
        &credential,
        &scp_crypto::p256::testing::uncompressed_point_for(&identifier.to_string()),
        &SystemClock,
    )?;
    Ok((group, identifier))
}

#[test]
fn sign_vote_returns_the_pending_gap() -> TestResult {
    let (group, voter) = fixture()?;
    let leaf_key_hash = group.own_leaf_key_hash()?;
    let result = sign_leaf_vote(
        &group,
        &VotePreimage {
            context_id: CTX,
            proposal_id: &[0x44; 32],
            vote: VoteChoice::Approve,
            voter_did: &voter,
            leaf_key_hash: &leaf_key_hash,
            expires_epoch: 3,
        },
    );
    assert!(matches!(result, Err(MlsError::LeafRecordSigningPending)));
    Ok(())
}

#[test]
fn sign_proposal_returns_the_pending_gap() -> TestResult {
    let (group, proposer) = fixture()?;
    let leaf_key_hash = group.own_leaf_key_hash()?;
    let action = encode_action(&GovernanceAction::ExtendTtl {
        additional_secs: 60,
    })?;
    let preimage = ProposalPreimage {
        context_id: CTX,
        proposer_did: &proposer,
        action: &action,
        anchor_seq: 2,
        expires_epoch: 3,
        leaf_key_hash: &leaf_key_hash,
    };
    assert!(matches!(
        sign_leaf_proposal(&group, &preimage, None),
        Err(MlsError::LeafRecordSigningPending)
    ));
    Ok(())
}

#[test]
fn a_preimage_naming_another_leaf_key_is_refused() -> TestResult {
    let (group, voter) = fixture()?;
    let result = sign_leaf_vote(
        &group,
        &VotePreimage {
            context_id: CTX,
            proposal_id: &[0x44; 32],
            vote: VoteChoice::Approve,
            voter_did: &voter,
            leaf_key_hash: &[0; 32],
            expires_epoch: 3,
        },
    );
    assert!(matches!(
        result,
        Err(MlsError::TreeKey(TreeKeyError::LeafKeyHashMismatch))
    ));
    Ok(())
}
