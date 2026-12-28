//! SCP-407 criterion 5: governance proposals and votes under the sender's
//! MLS leaf key. A leaf key is a composite key, and the records' signatures
//! under it are not built (PQ-008), so every record that passes the
//! standing checks reaches [`TreeKeyError::LeafSignaturePending`]; the tally
//! of verified tree-key votes returns with those signatures.

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use scp_crypto::p256::P256SecretKey;
use scp_did::{Identifier, SigningKeyId};
use zeroize::Zeroizing;

use super::*;
use crate::context::governance::ProposalInput;
use crate::context::governance::majority::MajorityVoteEngine;
use crate::context::governance::wire::encode_action;
use crate::context::governance::{
    GovernanceAction, GovernanceContext, GovernanceEngine, GovernanceEngineRawKey, GovernanceError,
    GovernanceRoster, KeyResolver, SignedVote, VoteRule, VoteType, sign_vote,
    verify_proposal_votes, verify_vote,
};
use crate::context::key_positions::{LeafStanding, StaleCause};
use crate::context::tree_key::{LEAF_SIGNATURE_KEY_LEN, LeafMap, LeafMapEntry, LeafStatus};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CTX: &str = "ctx-governance-in-group";
const PID: ProposalId = [0x5A; 32];
const NOW: u64 = 1_700_000_000;
const WINDOW: u64 = 86_400;

/// Member `n`'s identifier.
fn id(n: u8) -> Identifier {
    Identifier::from_bytes([n; 32])
}

/// Member `n`'s DID, the identifier's text form.
fn did(n: u8) -> DID {
    DID::from(id(n).to_string())
}

/// The MLS leaf key `n`: the scalar `[n; 32]`.
fn leaf(n: u8) -> TestResult<P256SecretKey> {
    Ok(P256SecretKey::from_scalar_bytes(&[n; 32])?)
}

/// Leaf key `n`'s 2,689-byte composite `signature_key`, from the seed
/// `[n; 32]`.
fn signature_key(n: u8) -> TestResult<[u8; LEAF_SIGNATURE_KEY_LEN]> {
    Ok(
        *scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new([n; 32]))?
            .signing_key()?
            .public_key()
            .as_bytes(),
    )
}

/// The entry of member `member`'s leaf at `status`, whose ratchet-tree
/// `signature_key` is leaf key `member`.
fn entry(member: u8, status: LeafStatus) -> TestResult<LeafMapEntry> {
    entry_keyed(member, member, status)
}

/// The entry of member `member`'s leaf at `status`, whose ratchet-tree
/// `signature_key` is leaf key `tree_key`.
fn entry_keyed(member: u8, tree_key: u8, status: LeafStatus) -> TestResult<LeafMapEntry> {
    Ok(LeafMapEntry {
        identifier: id(member),
        active_key: leaf(member)?.public_key().to_compressed(),
        signature_key: Box::new(signature_key(tree_key)?),
        status,
        closed: false,
    })
}

/// The maps of epoch `epoch` holding `entry` at leaf `leaf_index`.
fn maps(epoch: u64, leaf_index: u32, entry: LeafMapEntry) -> TestResult<LeafMaps> {
    let mut maps = LeafMaps::default();
    maps.install(epoch, LeafMap::new(BTreeMap::from([(leaf_index, entry)])))?;
    Ok(maps)
}

const fn at(epoch: u64, leaf_index: u32) -> HeldRef {
    HeldRef { epoch, leaf_index }
}

#[derive(Clone, Copy)]
enum Kind {
    Vote,
    Proposal,
}

/// A vote record by `voter` on [`PID`], naming leaf key `named` by
/// `leaf_key_hash`.
fn vote_record(voter: u8, named: u8) -> TestResult<VoteRecord> {
    Ok(VoteRecord {
        voter_did: id(voter),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        expires_epoch: 9,
        signature: [0x5A; 64],
    })
}

/// A proposal record by `proposer`, as [`vote_record`] builds a vote.
fn proposal_record(proposer: u8, named: u8) -> TestResult<ProposalRecord> {
    Ok(ProposalRecord {
        proposer_did: id(proposer),
        action: encode_action(&GovernanceAction::ExtendTtl {
            additional_secs: 60,
        })?,
        anchor_seq: 4,
        expires_epoch: 9,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        signature: [0x5A; 64],
        child_params: None,
    })
}

/// Verifies a `kind` record by `signer`, naming `named`, from the sender at
/// `at`, under the `signature_key` the sender leaf's entry in `maps`
/// records.
fn verify(
    kind: Kind,
    signer: u8,
    named: u8,
    maps: &LeafMaps,
    at: HeldRef,
) -> TestResult<Result<(), TreeKeyError>> {
    Ok(match kind {
        Kind::Vote => {
            verify_vote_in_group(&vote_record(signer, named)?, &PID, CTX, maps, at, 1).map(drop)
        }
        Kind::Proposal => {
            verify_proposal_in_group(&proposal_record(signer, named)?, CTX, maps, at).map(drop)
        }
    })
}

// Leaf key 1 is X's leaf before its rotation Commit (epoch 1); leaf key 2
// replaces it in that Commit (epoch 2).

/// A record from a current leaf passes the standing checks and reaches the
/// signature, which is not built.
fn from_current_leaf_reaches_the_signature(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 1, &maps, at(1, 3))?,
        Err(TreeKeyError::LeafSignaturePending)
    );
    Ok(())
}

/// After the rotation Commit, a record naming the old key is refused.
fn k_after_rotation_rejected(kind: Kind) -> TestResult {
    let maps = maps(2, 3, entry_keyed(1, 2, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 1, &maps, at(2, 3))?,
        Err(TreeKeyError::LeafKeyHashMismatch)
    );
    Ok(())
}

fn old_leaf_closed_after_merge(kind: Kind) -> TestResult {
    let mut maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, LeafStatus::Current)?)])),
        |_| LeafStanding::Stale(StaleCause::NotCurrentInRole),
    )?;
    assert_eq!(
        verify(kind, 1, 1, &maps, at(1, 3))?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: 3
        })
    );
    Ok(())
}

fn signer_not_sender_leaf_rejected(kind: Kind) -> TestResult {
    // Leaf 3 is Y's (member 7); the record names X (member 1).
    let maps = maps(1, 3, entry(7, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 7, &maps, at(1, 3))?,
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

fn stale_leaf_rejected_from_recording_commit(kind: Kind) -> TestResult {
    let maps = maps(2, 3, entry(1, LeafStatus::Stale)?)?;
    assert_eq!(
        verify(kind, 1, 1, &maps, at(2, 3))?,
        Err(TreeKeyError::Stale {
            epoch: 2,
            leaf_index: 3
        })
    );
    Ok(())
}

fn leaf_key_hash_mismatch_rejected(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 2, &maps, at(1, 3))?,
        Err(TreeKeyError::LeafKeyHashMismatch)
    );
    Ok(())
}

#[test]
fn vote_from_current_leaf_reaches_the_signature() -> TestResult {
    from_current_leaf_reaches_the_signature(Kind::Vote)
}
#[test]
fn vote_k_after_rotation_rejected() -> TestResult {
    k_after_rotation_rejected(Kind::Vote)
}
#[test]
fn vote_old_leaf_closed_after_merge() -> TestResult {
    old_leaf_closed_after_merge(Kind::Vote)
}
#[test]
fn vote_signer_not_sender_leaf_rejected() -> TestResult {
    signer_not_sender_leaf_rejected(Kind::Vote)
}
#[test]
fn vote_stale_leaf_rejected_from_recording_commit() -> TestResult {
    stale_leaf_rejected_from_recording_commit(Kind::Vote)
}
#[test]
fn vote_leaf_key_hash_mismatch_rejected() -> TestResult {
    leaf_key_hash_mismatch_rejected(Kind::Vote)
}
#[test]
fn proposal_from_current_leaf_reaches_the_signature() -> TestResult {
    from_current_leaf_reaches_the_signature(Kind::Proposal)
}
#[test]
fn proposal_k_after_rotation_rejected() -> TestResult {
    k_after_rotation_rejected(Kind::Proposal)
}
#[test]
fn proposal_old_leaf_closed_after_merge() -> TestResult {
    old_leaf_closed_after_merge(Kind::Proposal)
}
#[test]
fn proposal_signer_not_sender_leaf_rejected() -> TestResult {
    signer_not_sender_leaf_rejected(Kind::Proposal)
}
#[test]
fn proposal_stale_leaf_rejected_from_recording_commit() -> TestResult {
    stale_leaf_rejected_from_recording_commit(Kind::Proposal)
}
#[test]
fn proposal_leaf_key_hash_mismatch_rejected() -> TestResult {
    leaf_key_hash_mismatch_rejected(Kind::Proposal)
}

// ---------------------------------------------------------------------------
// Votes labelled with the tree-key rule
// ---------------------------------------------------------------------------

/// Member 1, the proposer, signs its implicit approval through the engines'
/// existing key path under this Ed25519 key.
fn proposer_key() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn context() -> GovernanceContext {
    let members: Vec<DID> = (1..=5).map(did).collect();
    GovernanceContext {
        quorum: GovernanceRoster {
            vote_holders: GovernanceRoster::vote_holders(&members).vote_holders,
            ..GovernanceRoster::all_members(&members, 3)
        },
        context_id: CTX.to_owned(),
        members: members
            .into_iter()
            .map(|d| (d, "member".to_owned()))
            .collect(),
        current_epoch: Some(1),
        now: NOW,
    }
}

fn add_member() -> GovernanceAction {
    GovernanceAction::AddMember {
        did: DID::from("did:dht:z6MkNewbie"),
        role: "member".to_owned(),
    }
}

/// The Ed25519 key resolver of [`verify_proposal_votes`] that knows only
/// the proposer, member 1.
fn proposer_only(d: &DID) -> Option<ed25519_dalek::VerifyingKey> {
    (*d == did(1)).then(|| proposer_key().verifying_key())
}

/// Member 2's correctly signed Ed25519 approval of a proposal in a
/// Majority engine whose resolver knows members 1 and 2, labelled with the
/// tree-key rule.
fn ed25519_approval_labelled_in_group()
-> TestResult<(Box<dyn GovernanceEngine>, ProposalId, SignedVote)> {
    let voter_key = SigningKey::from_bytes(&[2; 32]);
    let voter_public = voter_key.verifying_key();
    let resolver: KeyResolver = Arc::new(move |d: &DID, _kid: SigningKeyId| {
        if *d == did(1) {
            Some(proposer_key().verifying_key())
        } else {
            (*d == did(2)).then_some(voter_public)
        }
    });
    let mut engine: Box<dyn GovernanceEngine> =
        Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver)?);
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(add_member())?,
        &context(),
        &proposer_key(),
    )?;
    let pid = proposal.proposal_id;
    let mut vote = sign_vote(&pid, &VoteType::Approve, did(2).as_ref(), NOW, &voter_key)?;
    verify_vote(&pid, &vote, &voter_public)?;
    vote.rule = VoteRule::InGroup {
        leaf_key_hash: leaf_key_hash(&signature_key(2)?),
        expires_epoch: 9,
    };
    Ok((engine, pid, vote))
}

/// The Ed25519 verifier refuses a vote labelled with the tree-key rule,
/// though its Ed25519 signature verifies, and no tally records it.
#[test]
fn an_ed25519_vote_labelled_in_group_is_refused_by_the_ed25519_verifier() -> TestResult {
    let (mut engine, pid, vote) = ed25519_approval_labelled_in_group()?;
    assert!(matches!(
        verify_vote(
            &pid,
            &vote,
            &SigningKey::from_bytes(&[2; 32]).verifying_key()
        ),
        Err(GovernanceError::VerificationFailed(_))
    ));
    let before = engine.get_proposal(&pid).ok_or("held")?.approvals.clone();
    assert!(matches!(
        engine.approve_signed(&pid, &did(2), &context(), vote),
        Err(GovernanceError::InvalidSignature { .. })
    ));
    let after = &engine.get_proposal(&pid).ok_or("held")?.approvals;
    assert_eq!(after.len(), before.len());
    Ok(())
}

/// The tree-key verifier refuses an Ed25519 vote labelled with the
/// tree-key rule: no acceptance record names it.
#[test]
fn an_ed25519_vote_labelled_in_group_is_refused_by_the_tree_key_verifier() -> TestResult {
    let (engine, pid, vote) = ed25519_approval_labelled_in_group()?;
    let mut held = engine.get_proposal(&pid).ok_or("held")?.clone();
    held.approvals.push(vote);
    let own_maps = maps(1, 2, entry(2, LeafStatus::Current)?)?;
    assert!(matches!(
        verify_proposal_votes(&held, CTX, &own_maps, &[], proposer_only),
        Err(GovernanceError::VoteAcceptanceMissing { .. })
    ));
    Ok(())
}
