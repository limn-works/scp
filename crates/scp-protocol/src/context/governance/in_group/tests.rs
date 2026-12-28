//! SCP-407 criterion 5: governance proposals and votes under the sender's
//! MLS leaf key. A leaf key is a composite key, and a record's signature is
//! a composite signature over the whole §9.5.1 preimage under
//! `SCP-LEAF-SIGNATURE-V1` (PQ-008 criterion 1).

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use scp_crypto::composite::{CompositeSigningKey, MIN_SIGNATURE_LEN};
use scp_did::{Identifier, SigningKeyId};
use sha2::{Digest, Sha256};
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

/// Member `n`'s attested `active_key`: the composite key of the seed
/// `[n; 32]` with its last byte flipped, so it differs from leaf key `n`.
fn active_key(n: u8) -> TestResult<scp_crypto::composite::CompositePublicKey> {
    let mut seed = Zeroizing::new([n; 32]);
    seed[31] ^= 0xFF;
    Ok(scp_crypto::seed::CompositeSeed::from_bytes(&seed)?
        .signing_key()?
        .public_key())
}

/// Leaf key `n`'s composite signing key, from the seed `[n; 32]`.
fn leaf_signer(n: u8) -> TestResult<CompositeSigningKey> {
    Ok(scp_crypto::seed::CompositeSeed::from_bytes(&Zeroizing::new([n; 32]))?.signing_key()?)
}

/// Leaf key `n`'s 2,689-byte composite `signature_key`.
fn signature_key(n: u8) -> TestResult<[u8; LEAF_SIGNATURE_KEY_LEN]> {
    Ok(*leaf_signer(n)?.public_key().as_bytes())
}

/// How a test record's signature is made.
#[derive(Clone, Copy)]
enum Signing {
    /// Leaf key `n` over the whole preimage under `SCP-LEAF-SIGNATURE-V1`,
    /// as §9.5 asks.
    Leaf(u8),
    /// Leaf key `n` over the preimage's SHA-256 under
    /// `SCP-LEAF-SIGNATURE-V1`.
    Hash(u8),
    /// Leaf key `n` over the whole preimage under the empty context string
    /// MLS's `SignWithLabel` uses.
    EmptyContext(u8),
}

/// The record signature `signing` makes over `preimage`.
fn sign(signing: Signing, preimage: &LeafPreimage) -> TestResult<LeafSignature> {
    let signature = match signing {
        Signing::Leaf(n) => leaf_signer(n)?.sign(preimage.as_bytes(), SignatureContext::Leaf)?,
        Signing::Hash(n) => {
            leaf_signer(n)?.sign(&Sha256::digest(preimage.as_bytes()), SignatureContext::Leaf)?
        }
        Signing::EmptyContext(n) => {
            leaf_signer(n)?.sign(preimage.as_bytes(), SignatureContext::MlsSignContent)?
        }
    };
    Ok(LeafSignature::try_from(signature)?)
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
        active_key: active_key(member)?,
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

/// A vote record by `voter` on [`PID`] in [`CTX`], naming leaf key `named`
/// by `leaf_key_hash`, signed as `signing` says.
fn vote_record(voter: u8, named: u8, signing: Signing) -> TestResult<VoteRecord> {
    let mut record = VoteRecord {
        voter_did: id(voter),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        expires_epoch: 9,
        signature: LeafSignature::new(vec![0; MIN_SIGNATURE_LEN])?,
    };
    record.signature = sign(signing, &record.preimage(CTX, &PID).signed_preimage()?)?;
    Ok(record)
}

/// A proposal record by `proposer`, as [`vote_record`] builds a vote.
fn proposal_record(proposer: u8, named: u8, signing: Signing) -> TestResult<ProposalRecord> {
    let mut record = ProposalRecord {
        proposer_did: id(proposer),
        action: encode_action(&GovernanceAction::ExtendTtl {
            additional_secs: 60,
        })?,
        anchor_seq: 4,
        expires_epoch: 9,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        signature: LeafSignature::new(vec![0; MIN_SIGNATURE_LEN])?,
        child_params: None,
    };
    record.signature = sign(signing, &record.preimage(CTX).signed_preimage()?)?;
    Ok(record)
}

/// Verifies a `kind` record by `signer`, naming leaf key `named` and signed
/// by it, from the sender at `at`, under the `signature_key` the sender
/// leaf's entry in `maps` records.
fn verify(
    kind: Kind,
    signer: u8,
    named: u8,
    maps: &LeafMaps,
    at: HeldRef,
) -> TestResult<Result<(), TreeKeyError>> {
    verify_signed(kind, signer, named, Signing::Leaf(named), maps, at)
}

/// [`verify`] with the record's signature made as `signing` says.
fn verify_signed(
    kind: Kind,
    signer: u8,
    named: u8,
    signing: Signing,
    maps: &LeafMaps,
    at: HeldRef,
) -> TestResult<Result<(), TreeKeyError>> {
    Ok(match kind {
        Kind::Vote => verify_vote_in_group(
            &vote_record(signer, named, signing)?,
            &PID,
            CTX,
            maps,
            at,
            1,
        )
        .map(drop),
        Kind::Proposal => {
            verify_proposal_in_group(&proposal_record(signer, named, signing)?, CTX, maps, at)
                .map(drop)
        }
    })
}

// Leaf key 1 is X's leaf before its rotation Commit (epoch 1); leaf key 2
// replaces it in that Commit (epoch 2).

/// A record from a current leaf, signed over its whole preimage under
/// `SCP-LEAF-SIGNATURE-V1` by the leaf's key, verifies.
fn from_current_leaf_verifies(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(verify(kind, 1, 1, &maps, at(1, 3))?, Ok(()));
    Ok(())
}

/// A signature over the preimage's SHA-256, one under the empty context
/// string, and one by another leaf key each fail to verify, though the
/// record names the sender leaf's key.
fn other_signatures_rejected(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    for signing in [Signing::Hash(1), Signing::EmptyContext(1), Signing::Leaf(2)] {
        assert_eq!(
            verify_signed(kind, 1, 1, signing, &maps, at(1, 3))?,
            Err(TreeKeyError::LeafSignatureInvalid)
        );
    }
    Ok(())
}

/// A sender leaf whose `signature_key` bytes are not a composite key
/// refuses the record before any signature check.
fn leaf_key_not_composite_rejected(kind: Kind) -> TestResult {
    let bogus = [0xFF; LEAF_SIGNATURE_KEY_LEN];
    let maps = maps(
        1,
        3,
        LeafMapEntry {
            signature_key: Box::new(bogus),
            ..entry(1, LeafStatus::Current)?
        },
    )?;
    let result = match kind {
        Kind::Vote => {
            let mut record = vote_record(1, 1, Signing::Leaf(1))?;
            record.leaf_key_hash = leaf_key_hash(&bogus);
            verify_vote_in_group(&record, &PID, CTX, &maps, at(1, 3), 1).map(drop)
        }
        Kind::Proposal => {
            let mut record = proposal_record(1, 1, Signing::Leaf(1))?;
            record.leaf_key_hash = leaf_key_hash(&bogus);
            verify_proposal_in_group(&record, CTX, &maps, at(1, 3)).map(drop)
        }
    };
    assert_eq!(result, Err(TreeKeyError::LeafKeyInvalid));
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
fn vote_from_current_leaf_verifies() -> TestResult {
    from_current_leaf_verifies(Kind::Vote)
}
#[test]
fn vote_over_hash_empty_context_or_other_key_rejected() -> TestResult {
    other_signatures_rejected(Kind::Vote)
}
#[test]
fn vote_leaf_key_not_composite_rejected() -> TestResult {
    leaf_key_not_composite_rejected(Kind::Vote)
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
fn proposal_from_current_leaf_verifies() -> TestResult {
    from_current_leaf_verifies(Kind::Proposal)
}
#[test]
fn proposal_over_hash_empty_context_or_other_key_rejected() -> TestResult {
    other_signatures_rejected(Kind::Proposal)
}
#[test]
fn proposal_leaf_key_not_composite_rejected() -> TestResult {
    leaf_key_not_composite_rejected(Kind::Proposal)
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

/// A composite vote that verified under the voter's leaf key becomes a
/// stored vote, and the tally's re-verification accepts it at the MLS
/// epoch and sender leaf its acceptance record holds.
#[test]
fn a_verified_tree_key_vote_passes_the_tally_check() -> TestResult {
    let (engine, pid, _) = ed25519_approval_labelled_in_group()?;
    let mut record = VoteRecord {
        voter_did: id(2),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(2)?),
        expires_epoch: 9,
        signature: LeafSignature::new(vec![0; MIN_SIGNATURE_LEN])?,
    };
    record.signature = sign(
        Signing::Leaf(2),
        &record.preimage(CTX, &pid).signed_preimage()?,
    )?;
    let own_maps = maps(1, 2, entry(2, LeafStatus::Current)?)?;
    let verified = verify_vote_in_group(&record, &pid, CTX, &own_maps, at(1, 2), 1)?;
    let stored = verified
        .clone()
        .into_signed(&pid, &VoteType::Approve, &context())?;
    assert_eq!(stored.signature, record.signature.as_bytes());
    let mut held = engine.get_proposal(&pid).ok_or("held")?.clone();
    held.approvals.push(stored);
    verify_proposal_votes(&held, CTX, &own_maps, &[verified], proposer_only)?;
    Ok(())
}
