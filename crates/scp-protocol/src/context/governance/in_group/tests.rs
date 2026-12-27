//! SCP-407 criterion 5: governance proposals and votes under the sender's
//! MLS leaf key, and the four tally rules counting a vote only on that
//! verdict of valid.

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::{Identifier, SigningKeyId};

use super::*;
use crate::context::governance::ProposalInput;
use crate::context::governance::every_member::GovernanceEngines;
use crate::context::governance::majority::MajorityVoteEngine;
use crate::context::governance::multisig::ThresholdEngine;
use crate::context::governance::unanimity::UnanimityEngine;
use crate::context::governance::wire::encode_action;
use crate::context::governance::{
    GovernanceAction, GovernanceContext, GovernanceEngine, GovernanceEngineRawKey, GovernanceError,
    GovernanceProposal, GovernanceRoster, KeyResolver, ProposalStatus, SignedVote, VoteRule,
    VoteType, sign_vote, verify_proposal_votes, verify_vote,
};
use crate::context::key_positions::{LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};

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

/// The leaf key's 65-byte uncompressed `signature_key`.
fn signature_key(n: u8) -> TestResult<[u8; 65]> {
    Ok(leaf(n)?.public_key().to_uncompressed())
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
        signature_key: signature_key(tree_key)?,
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
/// `leaf_key_hash` and signed under leaf key `signed_by`.
fn vote_record(voter: u8, named: u8, signed_by: u8) -> TestResult<VoteRecord> {
    let mut record = VoteRecord {
        voter_did: id(voter),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        expires_epoch: 9,
        signature: [0; 64],
    };
    record.signature =
        sign_prehash_rfc6979(&leaf(signed_by)?, &record.preimage(CTX, &PID).digest()?)?;
    Ok(record)
}

/// A proposal record by `proposer`, as [`vote_record`] builds a vote.
fn proposal_record(proposer: u8, named: u8, signed_by: u8) -> TestResult<ProposalRecord> {
    let mut record = ProposalRecord {
        proposer_did: id(proposer),
        action: encode_action(&GovernanceAction::ExtendTtl {
            additional_secs: 60,
        })?,
        anchor_seq: 4,
        expires_epoch: 9,
        leaf_key_hash: leaf_key_hash(&signature_key(named)?),
        signature: [0; 64],
        child_params: None,
    };
    record.signature = sign_prehash_rfc6979(&leaf(signed_by)?, &record.preimage(CTX).digest()?)?;
    Ok(record)
}

/// Verifies a `kind` record by `signer`, naming `named` and signed under
/// `signed_by`, from the sender at `at`, under the `signature_key` the
/// sender leaf's entry in `maps` records.
fn verify(
    kind: Kind,
    signer: u8,
    named: u8,
    signed_by: u8,
    maps: &LeafMaps,
    at: HeldRef,
) -> TestResult<Result<(), TreeKeyError>> {
    Ok(match kind {
        Kind::Vote => verify_vote_in_group(
            &vote_record(signer, named, signed_by)?,
            &PID,
            CTX,
            maps,
            at,
            1,
        )
        .map(drop),
        Kind::Proposal => {
            verify_proposal_in_group(&proposal_record(signer, named, signed_by)?, CTX, maps, at)
                .map(drop)
        }
    })
}

// Leaf key 1 is X's leaf before its rotation Commit (epoch 1); leaf key 2
// replaces it in that Commit (epoch 2).

fn from_current_leaf_verifies(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(verify(kind, 1, 1, 1, &maps, at(1, 3))?, Ok(()));
    Ok(())
}

fn k_prime_before_rotation_rejected(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 1, 2, &maps, at(1, 3))?,
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

fn k_after_rotation_rejected(kind: Kind) -> TestResult {
    let maps = maps(2, 3, entry_keyed(1, 2, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 2, 1, &maps, at(2, 3))?,
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

fn old_leaf_before_merge_accepted_after_rejected(kind: Kind) -> TestResult {
    let mut maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(verify(kind, 1, 1, 1, &maps, at(1, 3))?, Ok(()));
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, LeafStatus::Current)?)])),
        |_| LeafStanding::Stale(StaleCause::NotCurrentInRole),
    )?;
    assert_eq!(
        verify(kind, 1, 1, 1, &maps, at(1, 3))?,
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
        verify(kind, 1, 7, 7, &maps, at(1, 3))?,
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

fn stale_leaf_rejected_from_recording_commit(kind: Kind) -> TestResult {
    let maps = maps(2, 3, entry(1, LeafStatus::Stale)?)?;
    assert_eq!(
        verify(kind, 1, 1, 1, &maps, at(2, 3))?,
        Err(TreeKeyError::Stale {
            epoch: 2,
            leaf_index: 3
        })
    );
    Ok(())
}

fn stale_leaf_accepted_before(kind: Kind) -> TestResult {
    let mut maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    // The Commit that records the stale leaf starts epoch 2 and closes no
    // entry of epoch 1 under this standing.
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, LeafStatus::Stale)?)])),
        |_| LeafStanding::Current,
    )?;
    assert_eq!(verify(kind, 1, 1, 1, &maps, at(1, 3))?, Ok(()));
    Ok(())
}

fn leaf_key_hash_mismatch_rejected(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 2, 2, &maps, at(1, 3))?,
        Err(TreeKeyError::LeafKeyHashMismatch)
    );
    Ok(())
}

/// The record names, and is signed under, a key other than the tree's
/// `signature_key` at the sender leaf: the verifier reads the key from its
/// own tree, so the record is refused.
fn key_not_the_trees_rejected(kind: Kind) -> TestResult {
    let maps = maps(1, 3, entry_keyed(1, 3, LeafStatus::Current)?)?;
    assert_eq!(
        verify(kind, 1, 1, 1, &maps, at(1, 3))?,
        Err(TreeKeyError::LeafKeyHashMismatch)
    );
    Ok(())
}

#[test]
fn vote_under_a_key_not_the_trees_rejected() -> TestResult {
    key_not_the_trees_rejected(Kind::Vote)
}
#[test]
fn proposal_under_a_key_not_the_trees_rejected() -> TestResult {
    key_not_the_trees_rejected(Kind::Proposal)
}
#[test]
fn vote_from_current_leaf_verifies() -> TestResult {
    from_current_leaf_verifies(Kind::Vote)
}
#[test]
fn vote_k_prime_before_rotation_rejected() -> TestResult {
    k_prime_before_rotation_rejected(Kind::Vote)
}
#[test]
fn vote_k_after_rotation_rejected() -> TestResult {
    k_after_rotation_rejected(Kind::Vote)
}
#[test]
fn vote_old_leaf_before_merge_accepted_after_rejected() -> TestResult {
    old_leaf_before_merge_accepted_after_rejected(Kind::Vote)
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
fn vote_stale_leaf_accepted_before() -> TestResult {
    stale_leaf_accepted_before(Kind::Vote)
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
fn proposal_k_prime_before_rotation_rejected() -> TestResult {
    k_prime_before_rotation_rejected(Kind::Proposal)
}
#[test]
fn proposal_k_after_rotation_rejected() -> TestResult {
    k_after_rotation_rejected(Kind::Proposal)
}
#[test]
fn proposal_old_leaf_before_merge_accepted_after_rejected() -> TestResult {
    old_leaf_before_merge_accepted_after_rejected(Kind::Proposal)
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
fn proposal_stale_leaf_accepted_before() -> TestResult {
    stale_leaf_accepted_before(Kind::Proposal)
}
#[test]
fn proposal_leaf_key_hash_mismatch_rejected() -> TestResult {
    leaf_key_hash_mismatch_rejected(Kind::Proposal)
}

#[test]
fn proposal_id_is_recomputed_from_the_record() -> TestResult {
    let record = proposal_record(1, 1, 1)?;
    let maps = maps(1, 3, entry(1, LeafStatus::Current)?)?;
    assert_eq!(
        verify_proposal_in_group(&record, CTX, &maps, at(1, 3)),
        Ok(record.preimage(CTX).proposal_id()?)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Tally rules
// ---------------------------------------------------------------------------

/// Member 1, the proposer, signs its implicit approval through the engines'
/// existing key path under this Ed25519 key.
fn proposer_key() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn resolver() -> KeyResolver {
    Arc::new(|d: &DID, _kid: SigningKeyId| (*d == did(1)).then(|| proposer_key().verifying_key()))
}

/// Members 1 to 5; the Threshold signer set is all five with threshold 3.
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

/// Member `voter`'s approval of `pid`, from its leaf `voter` in epoch 1 at
/// `status`, through [`verify_vote_in_group`].
fn verified_approval(
    voter: u8,
    pid: &ProposalId,
    status: LeafStatus,
) -> TestResult<Result<VerifiedVote, TreeKeyError>> {
    verified_approval_in(voter, pid, status, CTX, 1)
}

/// Member `voter`'s approval of `pid` in `context_id`, expiring at
/// governance epoch 9, from its leaf `voter` in epoch 1 at `status`,
/// carried by a message of governance epoch `governance_epoch`.
fn verified_approval_in(
    voter: u8,
    pid: &ProposalId,
    status: LeafStatus,
    context_id: &str,
    governance_epoch: u64,
) -> TestResult<Result<VerifiedVote, TreeKeyError>> {
    let mut record = VoteRecord {
        voter_did: id(voter),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(voter)?),
        expires_epoch: 9,
        signature: [0; 64],
    };
    record.signature =
        sign_prehash_rfc6979(&leaf(voter)?, &record.preimage(context_id, pid).digest()?)?;
    let maps = maps(1, u32::from(voter), entry(voter, status)?)?;
    Ok(verify_vote_in_group(
        &record,
        pid,
        context_id,
        &maps,
        at(1, u32::from(voter)),
        governance_epoch,
    ))
}

/// Proposes `action` as member 1, then passes each approval of `approvers`
/// that verifies to `approve_verified`; the last approver's leaf is at
/// `last`. Returns the proposal's status.
fn tally(
    mut engine: Box<dyn GovernanceEngine>,
    action: GovernanceAction,
    approvers: &[u8],
    last: LeafStatus,
) -> TestResult<ProposalStatus> {
    let ctx = context();
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(action)?,
        &ctx,
        &proposer_key(),
    )?;
    let pid = proposal.proposal_id;
    for (i, voter) in approvers.iter().enumerate() {
        let status = if i + 1 == approvers.len() {
            last
        } else {
            LeafStatus::Current
        };
        match verified_approval(*voter, &pid, status)? {
            Ok(vote) => {
                engine.approve_verified(&pid, &ctx, vote)?;
            }
            Err(e) => assert_eq!(
                e,
                TreeKeyError::Stale {
                    epoch: 1,
                    leaf_index: u32::from(*voter)
                }
            ),
        }
    }
    Ok(engine
        .get_proposal(&pid)
        .ok_or("the proposal is held")?
        .status
        .clone())
}

fn add_member() -> GovernanceAction {
    GovernanceAction::AddMember {
        did: DID::from("did:dht:z6MkNewbie"),
        role: "member".to_owned(),
    }
}

/// The rule's approvals reach its threshold only with the last approver,
/// so a stale last leaf leaves the proposal `Pending` and a current one
/// approves it.
fn stale_leaf_vote_not_counted(
    engine: impl Fn() -> TestResult<Box<dyn GovernanceEngine>>,
    action: impl Fn() -> GovernanceAction,
    approvers: &[u8],
) -> TestResult {
    assert_eq!(
        tally(engine()?, action(), approvers, LeafStatus::Stale)?,
        ProposalStatus::Pending
    );
    assert_eq!(
        tally(engine()?, action(), approvers, LeafStatus::Current)?,
        ProposalStatus::Approved
    );
    Ok(())
}

#[test]
fn majority_stale_leaf_vote_not_counted() -> TestResult {
    // Three of five: the proposer casts no vote in the majority model.
    stale_leaf_vote_not_counted(
        || Ok(Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver())?)),
        add_member,
        &[2, 3, 4],
    )
}

#[test]
fn unanimity_stale_leaf_vote_not_counted() -> TestResult {
    stale_leaf_vote_not_counted(
        || Ok(Box::new(UnanimityEngine::new(WINDOW, resolver())?)),
        add_member,
        &[2, 3, 4, 5],
    )
}

#[test]
fn multisig_stale_leaf_vote_not_counted() -> TestResult {
    // Threshold 3: the proposer's implicit approval and two more.
    stale_leaf_vote_not_counted(
        || Ok(Box::new(ThresholdEngine::new(WINDOW, resolver())?)),
        add_member,
        &[2, 3],
    )
}

#[test]
fn every_member_stale_leaf_vote_not_counted() -> TestResult {
    stale_leaf_vote_not_counted(
        || {
            Ok(Box::new(GovernanceEngines::new(
                Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver())?),
                WINDOW,
                resolver(),
            )))
        },
        || GovernanceAction::ExtendTtl {
            additional_secs: 60,
        },
        &[2, 3, 4, 5],
    )
}

#[test]
fn a_vote_verified_for_another_proposal_is_not_counted() -> TestResult {
    let mut engine: Box<dyn GovernanceEngine> =
        Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver())?);
    let ctx = context();
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(add_member())?,
        &ctx,
        &proposer_key(),
    )?;
    let vote = verified_approval(2, &[0x77; 32], LeafStatus::Current)??;
    assert!(matches!(
        engine.approve_verified(&proposal.proposal_id, &ctx, vote),
        Err(GovernanceError::InvalidSignature { .. })
    ));
    assert!(
        engine
            .get_proposal(&proposal.proposal_id)
            .ok_or("held")?
            .approvals
            .is_empty()
    );
    Ok(())
}

/// The four tally rules, each a fresh engine.
fn engines() -> TestResult<Vec<Box<dyn GovernanceEngine>>> {
    Ok(vec![
        Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver())?),
        Box::new(UnanimityEngine::new(WINDOW, resolver())?),
        Box::new(ThresholdEngine::new(WINDOW, resolver())?),
        Box::new(GovernanceEngines::new(
            Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver())?),
            WINDOW,
            resolver(),
        )),
    ])
}

/// Proposes `action` in `engine` as member 1 and passes it `vote(pid)`;
/// returns the result of `approve_verified` and the approvals the proposal
/// then holds.
fn approve_in(
    mut engine: Box<dyn GovernanceEngine>,
    action: GovernanceAction,
    vote: impl Fn(&ProposalId) -> TestResult<VerifiedVote>,
) -> TestResult<(Result<(), GovernanceError>, usize)> {
    let ctx = context();
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(action)?,
        &ctx,
        &proposer_key(),
    )?;
    let before = proposal.approvals.len();
    let result = engine
        .approve_verified(&proposal.proposal_id, &ctx, vote(&proposal.proposal_id)?)
        .map(drop);
    let after = engine
        .get_proposal(&proposal.proposal_id)
        .ok_or("held")?
        .approvals
        .len();
    Ok((result, after - before))
}

/// §5.9.1: a vote verified over another context's preimage is refused by
/// each tally rule and not recorded.
#[test]
fn a_vote_verified_for_another_context_is_not_counted() -> TestResult {
    for (i, engine) in engines()?.into_iter().enumerate() {
        let action = if i == 3 {
            GovernanceAction::ExtendTtl {
                additional_secs: 60,
            }
        } else {
            add_member()
        };
        let (result, added) = approve_in(engine, action, |pid| {
            Ok(verified_approval_in(
                2,
                pid,
                LeafStatus::Current,
                "ctx-other",
                1,
            )??)
        })?;
        assert!(
            matches!(result, Err(GovernanceError::InvalidSignature { .. })),
            "engine {i}: {result:?}"
        );
        assert_eq!(added, 0, "engine {i}");
    }
    Ok(())
}

/// §5.9.1 check 4: a vote whose `expires_epoch` (9) lies below the
/// `governance_epoch` of its message (10) is refused by each tally rule and
/// not recorded; at governance epoch 9 the same vote is recorded.
#[test]
fn an_expired_vote_is_not_counted() -> TestResult {
    for (i, engine) in engines()?.into_iter().enumerate() {
        let action = || {
            if i == 3 {
                GovernanceAction::ExtendTtl {
                    additional_secs: 60,
                }
            } else {
                add_member()
            }
        };
        let (result, added) = approve_in(engine, action(), |pid| {
            Ok(verified_approval_in(2, pid, LeafStatus::Current, CTX, 10)??)
        })?;
        assert!(
            matches!(result, Err(GovernanceError::VotingWindowExpired { .. })),
            "engine {i}: {result:?}"
        );
        assert_eq!(added, 0, "engine {i}");
    }
    for (i, engine) in engines()?.into_iter().enumerate() {
        let action = if i == 3 {
            GovernanceAction::ExtendTtl {
                additional_secs: 60,
            }
        } else {
            add_member()
        };
        let (result, added) = approve_in(engine, action, |pid| {
            Ok(verified_approval_in(2, pid, LeafStatus::Current, CTX, 9)??)
        })?;
        assert!(result.is_ok(), "engine {i}: {result:?}");
        assert_eq!(added, 1, "engine {i}");
    }
    Ok(())
}

/// A proposal holding the proposer's Ed25519 approval and a tree-key
/// approval verifies under `verify_proposal_votes`, each vote under the
/// rule it was recorded on and the tree-key vote at its acceptance record;
/// without that record, without the voter's leaf in the maps, or with the
/// tree-key vote relabelled Ed25519, it does not.
#[test]
fn a_proposal_holding_one_vote_of_each_rule_verifies() -> TestResult {
    let mut engine: Box<dyn GovernanceEngine> = Box::new(ThresholdEngine::new(WINDOW, resolver())?);
    let ctx = context();
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(add_member())?,
        &ctx,
        &proposer_key(),
    )?;
    let pid = proposal.proposal_id;
    let accepted = verified_approval(2, &pid, LeafStatus::Current)??;
    engine.approve_verified(&pid, &ctx, accepted.clone())?;
    let held = engine.get_proposal(&pid).ok_or("held")?.clone();
    assert_eq!(
        held.approvals.iter().map(|v| v.rule).collect::<Vec<_>>(),
        vec![
            VoteRule::Ed25519,
            VoteRule::InGroup {
                leaf_key_hash: leaf_key_hash(&signature_key(2)?),
                expires_epoch: 9,
            },
        ]
    );
    let own_maps = maps(1, 2, entry(2, LeafStatus::Current)?)?;
    let records = [accepted];
    assert_eq!(
        verify_proposal_votes(&held, CTX, &own_maps, &records, proposer_only)
            .map_err(|e| e.to_string()),
        Ok(())
    );
    assert!(matches!(
        verify_proposal_votes(&held, CTX, &own_maps, &[], proposer_only),
        Err(GovernanceError::VoteAcceptanceMissing { .. })
    ));
    assert!(
        verify_proposal_votes(&held, CTX, &LeafMaps::default(), &records, proposer_only).is_err()
    );
    let mut relabelled = held;
    relabelled.approvals[1].rule = VoteRule::Ed25519;
    assert!(verify_proposal_votes(&relabelled, CTX, &own_maps, &records, proposer_only).is_err());
    Ok(())
}

/// The Ed25519 key resolver of [`verify_proposal_votes`] that knows only
/// the proposer, member 1.
fn proposer_only(d: &DID) -> Option<ed25519_dalek::VerifyingKey> {
    (*d == did(1)).then(|| proposer_key().verifying_key())
}

/// The stored tree-key vote of `voter` on `pid`, as a store or a sync
/// payload holds it: the choice, the signature and the two fields the
/// signature covers.
fn stored_vote(voter: u8, choice: VoteType, signature: &[u8; 64]) -> TestResult<SignedVote> {
    Ok(SignedVote {
        voter_did: did(voter),
        vote: choice,
        timestamp: NOW,
        signature: signature.to_vec(),
        rule: VoteRule::InGroup {
            leaf_key_hash: leaf_key_hash(&signature_key(voter)?),
            expires_epoch: 9,
        },
    })
}

/// The proposal member 1 proposes in a fresh Threshold engine, holding the
/// proposer's Ed25519 approval only.
fn proposed() -> TestResult<GovernanceProposal> {
    let mut engine: Box<dyn GovernanceEngine> = Box::new(ThresholdEngine::new(WINDOW, resolver())?);
    let (proposal, _) = engine.propose(
        &did(1),
        ProposalInput::try_from(add_member())?,
        &context(),
        &proposer_key(),
    )?;
    Ok(proposal)
}

/// §5.9.1 check 4 on a stored vote: the vote's message had governance
/// epoch 10, past its `expires_epoch` 9, so no tally recorded it. Stored
/// anyway, it carries no governance epoch of its own to lower; the
/// verifier reads epoch 10 from its acceptance record and refuses the vote,
/// and with no record refuses it as unaccepted.
#[test]
fn a_stored_vote_past_its_window_is_refused_at_its_records_governance_epoch() -> TestResult {
    let mut held = proposed()?;
    let pid = held.proposal_id;
    let accepted = verified_approval_in(2, &pid, LeafStatus::Current, CTX, 10)??;
    assert_eq!(accepted.governance_epoch(), 10);
    held.approvals
        .push(stored_vote(2, VoteType::Approve, accepted.signature())?);
    let own_maps = maps(1, 2, entry(2, LeafStatus::Current)?)?;
    assert!(matches!(
        verify_proposal_votes(&held, CTX, &own_maps, &[accepted], proposer_only),
        Err(GovernanceError::VotingWindowExpired { .. })
    ));
    assert!(matches!(
        verify_proposal_votes(&held, CTX, &own_maps, &[], proposer_only),
        Err(GovernanceError::VoteAcceptanceMissing { .. })
    ));
    Ok(())
}

/// Leaf 2 is `Current` in epoch 1 and `Stale` in epoch 2. Its approval,
/// accepted in epoch 1, verifies at its record. A rejection signed under
/// the same leaf key after the leaf went stale has no record of its own,
/// since the verifier refuses it at epoch 2; stored with the approval's
/// record of epoch 1, it is refused, because the record names another
/// vote.
#[test]
fn a_stored_vote_under_a_leaf_gone_stale_is_refused_with_an_earlier_record() -> TestResult {
    let mut held = proposed()?;
    let pid = held.proposal_id;
    let mut own_maps = maps(1, 2, entry(2, LeafStatus::Current)?)?;
    own_maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(2, entry(2, LeafStatus::Stale)?)])),
        |_| LeafStanding::Current,
    )?;
    let mut approval = VoteRecord {
        voter_did: id(2),
        vote: VoteChoice::Approve,
        leaf_key_hash: leaf_key_hash(&signature_key(2)?),
        expires_epoch: 9,
        signature: [0; 64],
    };
    approval.signature = sign_prehash_rfc6979(&leaf(2)?, &approval.preimage(CTX, &pid).digest()?)?;
    let accepted = verify_vote_in_group(&approval, &pid, CTX, &own_maps, at(1, 2), 1)?;
    let mut rejection = VoteRecord {
        vote: VoteChoice::Reject,
        ..approval
    };
    rejection.signature =
        sign_prehash_rfc6979(&leaf(2)?, &rejection.preimage(CTX, &pid).digest()?)?;
    assert_eq!(
        verify_vote_in_group(&rejection, &pid, CTX, &own_maps, at(2, 2), 2),
        Err(TreeKeyError::Stale {
            epoch: 2,
            leaf_index: 2
        })
    );
    held.approvals
        .push(stored_vote(2, VoteType::Approve, &approval.signature)?);
    let records = [accepted];
    assert_eq!(
        verify_proposal_votes(&held, CTX, &own_maps, &records, proposer_only)
            .map_err(|e| e.to_string()),
        Ok(())
    );
    held.rejections
        .push(stored_vote(2, VoteType::Reject, &rejection.signature)?);
    assert!(matches!(
        verify_proposal_votes(&held, CTX, &own_maps, &records, proposer_only),
        Err(GovernanceError::VoteAcceptanceMissing { .. })
    ));
    Ok(())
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
