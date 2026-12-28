//! SCP-407 criterion 5: a vote and a proposal signed under the group's own
//! leaf key. The leaf key is a composite key, and each record carries its
//! composite signature over the whole §9.5.1 preimage under
//! `SCP-LEAF-SIGNATURE-V1` (PQ-008 criterion 1).

use scp_clock::SystemClock;
use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, verify};
use scp_did::{Identifier, SigningKeyId};
use scp_protocol::context::governance::GovernanceAction;
use scp_protocol::context::governance::wire::{VoteChoice, encode_action};
use sha2::{Digest, Sha256};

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

/// The group's own leaf key.
fn own_key(group: &ScpMlsGroup) -> TestResult<CompositePublicKey> {
    Ok(CompositePublicKey::from_bytes(
        group.signer_key_pair()?.public(),
    )?)
}

/// `signature` verifies under `key` over the whole `preimage` under
/// `SCP-LEAF-SIGNATURE-V1`, and not over its SHA-256 nor under the empty
/// context string an MLS signature uses.
fn assert_signs_the_whole_preimage(
    key: &CompositePublicKey,
    preimage: &[u8],
    signature: &[u8],
) -> TestResult {
    verify(key, preimage, SignatureContext::Leaf, signature)?;
    assert!(
        verify(
            key,
            &Sha256::digest(preimage),
            SignatureContext::Leaf,
            signature
        )
        .is_err()
    );
    assert!(verify(key, preimage, SignatureContext::MlsSignContent, signature).is_err());
    Ok(())
}

#[test]
fn sign_vote_signs_the_whole_preimage_under_the_leaf_context() -> TestResult {
    let (group, voter) = fixture()?;
    let leaf_key_hash = group.own_leaf_key_hash()?;
    let preimage = VotePreimage {
        context_id: CTX,
        proposal_id: &[0x44; 32],
        vote: VoteChoice::Approve,
        voter_did: &voter,
        leaf_key_hash: &leaf_key_hash,
        expires_epoch: 3,
    };
    let record = sign_leaf_vote(&group, &preimage)?;
    assert_eq!(record.voter_did, voter);
    assert_eq!(record.leaf_key_hash, leaf_key_hash);
    assert_eq!(record.expires_epoch, 3);
    assert_signs_the_whole_preimage(
        &own_key(&group)?,
        preimage.signed_preimage()?.as_bytes(),
        record.signature.as_bytes(),
    )
}

#[test]
fn sign_proposal_signs_the_whole_preimage_under_the_leaf_context() -> TestResult {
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
    let record = sign_leaf_proposal(&group, &preimage, None)?;
    assert_eq!(record.action, action);
    assert_eq!(record.anchor_seq, 2);
    assert_signs_the_whole_preimage(
        &own_key(&group)?,
        preimage.signed_preimage()?.as_bytes(),
        record.signature.as_bytes(),
    )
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
