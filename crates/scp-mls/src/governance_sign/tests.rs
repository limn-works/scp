//! SCP-407 criterion 5: a vote and a proposal signed under the group's own
//! leaf key verify in the group under the tree-key arm's leaf checks.

use std::collections::BTreeMap;

use scp_clock::SystemClock;
use scp_did::{Identifier, SigningKeyId};
use scp_protocol::context::governance::GovernanceAction;
use scp_protocol::context::governance::in_group::{verify_proposal_in_group, verify_vote_in_group};
use scp_protocol::context::governance::wire::{VoteChoice, encode_action};
use scp_protocol::context::tree_key::{HeldRef, LeafMap, LeafMapEntry, LeafMaps, LeafStatus};

use super::*;
use crate::credential::ScpCredential;
use crate::group::create_group;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CTX: &str = "ctx-governance-sign";

/// A one-member group, its member's identifier, and the leaf maps of its
/// epoch with the member's leaf `Current`.
fn fixture() -> TestResult<(ScpMlsGroup, Identifier, LeafMaps, HeldRef)> {
    let identifier = Identifier::from_bytes([0x31; 32]);
    // The credential carries a did:dht DID, the form ScpCredential accepts;
    // the leaf map binds the leaf to `identifier`.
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
    let leaf_index = group.own_leaf_index()?.u32();
    let signature_key: [u8; 65] = group
        .inner()?
        .own_leaf_node()
        .ok_or("own leaf")?
        .signature_key()
        .as_slice()
        .try_into()?;
    let mut maps = LeafMaps::default();
    maps.install(
        0,
        LeafMap::new(BTreeMap::from([(
            leaf_index,
            LeafMapEntry {
                identifier,
                active_key: scp_crypto::p256::P256PublicKey::from_uncompressed(&signature_key)?
                    .to_compressed(),
                signature_key,
                status: LeafStatus::Current,
                closed: false,
            },
        )])),
    )?;
    let at = HeldRef {
        epoch: 0,
        leaf_index,
    };
    Ok((group, identifier, maps, at))
}

#[test]
fn sign_vote_verifies_in_group() -> TestResult {
    let (group, voter, maps, at) = fixture()?;
    let leaf_key_hash = group.own_leaf_key_hash()?;
    let proposal_id = [0x44; 32];
    let record = sign_leaf_vote(
        &group,
        &VotePreimage {
            context_id: CTX,
            proposal_id: &proposal_id,
            vote: VoteChoice::Approve,
            voter_did: &voter,
            leaf_key_hash: &leaf_key_hash,
            expires_epoch: 3,
        },
    )?;
    let verified = verify_vote_in_group(&record, &proposal_id, CTX, &maps, at, 3)?;
    assert_eq!(verified.voter().as_ref(), voter.to_string());
    Ok(())
}

#[test]
fn sign_proposal_verifies_in_group() -> TestResult {
    let (group, proposer, maps, at) = fixture()?;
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
    let record = sign_leaf_proposal(&group, &preimage, None)?;
    assert_eq!(
        verify_proposal_in_group(&record, CTX, &maps, at)?,
        preimage.proposal_id()?
    );
    Ok(())
}

#[test]
fn a_preimage_naming_another_leaf_key_is_refused() -> TestResult {
    let (group, voter, ..) = fixture()?;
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
