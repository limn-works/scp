//! A committer's staged Commit across a restart, across another member's
//! Commit for its epoch, and across its running context's refusal
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1 "The committer").

use std::cell::{Cell, RefCell};

use openmls::prelude::KeyPackageIn;
use scp_clock::SystemClock;

use super::*;
use crate::credential::ScpCredential;
use crate::encrypt::{decrypt, encrypt, serialize_ciphertext};
use crate::governance_leaf_block::receive_commit;
use crate::group::{add_member, create_group, generate_key_package, join_group_from_bytes};
use crate::leaf_key::LeafSigner;
use crate::provider::InMemoryMlsProvider;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const CTX: &str = "ctx-staged-commit";

fn cred(name: &str) -> TestResult<ScpCredential> {
    Ok(ScpCredential::new(
        format!("did:dht:z6Mk{name}"),
        None,
        scp_did::SigningKeyId::Active,
    )?)
}

fn wrapping_key(name: &str) -> TestResult<scp_crypto::mlkem1024p384::MlKem1024P384PublicKey> {
    Ok(crate::test_wrapping::wrapping_key_for(&cred(name)?.did))
}

fn key_package(name: &str) -> TestResult<(KeyPackageIn, LeafSigner, InMemoryMlsProvider)> {
    let (bundle, signer, provider) =
        generate_key_package(&cred(name)?, &wrapping_key(name)?, &SystemClock)?;
    Ok((bundle.key_package().clone().into(), signer, provider))
}

/// The DIDs of the group's leaves, in leaf order.
fn dids(group: &ScpMlsGroup) -> TestResult<Vec<String>> {
    Ok(MemberLeaves::of_group(group)?
        .leaves()
        .iter()
        .map(|leaf| leaf.did.clone())
        .collect())
}

/// The epoch, the leaf DIDs and the epoch authenticator: the state a
/// discarded Commit must leave as it was.
fn state(group: &ScpMlsGroup) -> TestResult<(u64, Vec<String>, Vec<u8>)> {
    Ok((
        group.epoch()?,
        dids(group)?,
        group.inner()?.epoch_authenticator().as_slice().to_vec(),
    ))
}

/// A governance check that admits every intent while `admit` holds, counts
/// its calls and records the epoch it saw each at.
struct Governance {
    admit: Cell<bool>,
    seen_epochs: RefCell<Vec<u64>>,
}

impl Governance {
    const fn admitting() -> Self {
        Self {
            admit: Cell::new(true),
            seen_epochs: RefCell::new(Vec::new()),
        }
    }
}

impl CommitGovernance for Governance {
    fn authorize(&self, group: &ScpMlsGroup, _intent: &CommitIntent) -> Result<Vec<u8>, MlsError> {
        self.seen_epochs.borrow_mut().push(group.epoch()?);
        if self.admit.get() {
            Ok(b"governed intent".to_vec())
        } else {
            Err(MlsError::CommitProcessingFailed(
                "governance refuses at the head".to_owned(),
            ))
        }
    }
}

/// Alice created the group and added Bob; both sit at epoch 1.
fn alice_and_bob() -> TestResult<(ScpMlsGroup, ScpMlsGroup)> {
    let mut alice = create_group(&cred("alice")?, &wrapping_key("alice")?, &SystemClock)?;
    let (bob_kp, bob_signer, bob_provider) = key_package("bob")?;
    let add_bob = add_member(
        &mut alice,
        bob_kp,
        &GovernanceLeafBlockInput::empty(CTX),
        &SystemClock,
    )?;
    let bob = join_group_from_bytes(
        &add_bob.welcome_bytes,
        bob_provider,
        bob_signer,
        &SystemClock,
    )?;
    assert_eq!((alice.epoch()?, bob.epoch()?), (1, 1));
    Ok((alice, bob))
}

/// Bob reads the Commit and merges it.
fn bob_merges(bob: &mut ScpMlsGroup, commit_bytes: &[u8]) -> TestResult {
    receive_commit(bob, CTX, commit_bytes)?.merge(bob)?;
    Ok(())
}

/// Alice and Bob exchange one application message each way, which holds
/// only when both sit in the same epoch with the same secrets.
fn converse(alice: &mut ScpMlsGroup, bob: &mut ScpMlsGroup) -> TestResult {
    let to_bob = serialize_ciphertext(&encrypt(alice, b"to bob")?)?;
    assert_eq!(decrypt(bob, &to_bob)?, b"to bob");
    let to_alice = serialize_ciphertext(&encrypt(bob, b"to alice")?)?;
    assert_eq!(decrypt(alice, &to_alice)?, b"to alice");
    Ok(())
}

fn add(name: &str) -> TestResult<CommitIntent> {
    Ok(CommitIntent::AddMember {
        key_package: Box::new(key_package(name)?.0),
    })
}

fn restart(group: ScpMlsGroup) -> TestResult<ScpMlsGroup> {
    let snapshot = group.serialize_state()?;
    drop(group);
    Ok(ScpMlsGroup::deserialize_state(&snapshot)?)
}

/// The staged record's Commit bytes; the test fails when none is staged.
fn staged_bytes(group: &ScpMlsGroup) -> TestResult<Vec<u8>> {
    Ok(staged_commit(group)?
        .ok_or("a Commit is staged")?
        .commit_bytes)
}

/// Criterion 1: a staged Commit survives a restart unmerged, with the group
/// still at its epoch and its record (bytes, Welcome, intent) restored;
/// merging it at the chain entry holding those bytes moves the group to the
/// next epoch. Fails if staging merges, or if a snapshot drops openmls's
/// pending Commit or the record.
#[test]
fn staged_commit_survives_a_restart_and_merges_to_the_next_epoch() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let (carol_kp, carol_signer, carol_provider) = key_package("carol")?;
    let governance = Governance::admitting();
    let staged = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &governance,
        &SystemClock,
    )?;
    assert_eq!(staged.record.epoch, 1);
    assert_eq!(alice.epoch()?, 1, "staging merges nothing");

    let mut alice = restart(alice)?;
    assert_eq!(alice.epoch()?, 1, "the restarted group is at its epoch");
    let restored = staged_commit(&alice)?.ok_or("the record survives the restart")?;
    assert_eq!(restored.epoch, 1);
    assert_eq!(restored.commit_digest(), staged.record.commit_digest());
    assert_eq!(restored.welcome_bytes, staged.record.welcome_bytes);
    assert!(matches!(restored.intent, CommitIntent::AddMember { .. }));
    assert!(alice.inner()?.pending_commit().is_some());

    let merged = merge_staged_commit(&mut alice, &staged.record.commit_bytes)?;
    assert_eq!(alice.epoch()?, 2);
    assert!(staged_commit(&alice)?.is_none());
    assert!(dids(&alice)?.contains(&cred("carol")?.did));

    bob_merges(&mut bob, &merged.commit_bytes)?;
    assert_eq!(bob.epoch()?, 2);
    let welcome = merged.welcome_bytes.ok_or("an Add carries a Welcome")?;
    let carol = join_group_from_bytes(&welcome, carol_provider, carol_signer, &SystemClock)?;
    assert_eq!(carol.epoch()?, 2);
    converse(&mut alice, &mut bob)
}

/// Criterion 2: another member's valid Commit for epoch N merges first; the
/// group reaches N + 1 through it, and the staged Commit is discarded
/// without having changed the group's state. Its record stays, so the
/// refusal that follows rebuilds from the intent at the new head. Fails if
/// the staged Commit leaked into the tree or the secrets, survived the other
/// merge, or lost its intent.
#[test]
fn another_members_commit_for_the_epoch_discards_the_staged_commit() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let governance = Governance::admitting();
    let staged = stage_commit(&mut alice, CTX, add("carol")?, &governance, &SystemClock)?;
    assert_eq!(staged.record.epoch, 1);

    let (dave_kp, ..) = key_package("dave")?;
    let bob_add = add_member(
        &mut bob,
        dave_kp,
        &GovernanceLeafBlockInput::empty(CTX),
        &SystemClock,
    )?;
    let received = receive_commit(&mut alice, CTX, &bob_add.commit_bytes)?;
    assert_eq!(received.sending_epoch(), 1, "Bob's Commit names epoch 1");
    received.merge(&mut alice)?;

    assert_eq!(state(&alice)?, state(&bob)?, "Alice holds Bob's epoch 2");
    assert_eq!(alice.epoch()?, 2);
    assert!(!dids(&alice)?.contains(&cred("carol")?.did));
    assert!(alice.inner()?.pending_commit().is_none());
    assert!(matches!(
        merge_staged_commit(&mut alice, &staged.record.commit_bytes),
        Err(MlsError::NoStagedCommit)
    ));
    converse(&mut alice, &mut bob)?;

    // The running context refuses Alice's Commit for epoch 1.
    let rebuilt = rebuild_refused_commit(
        &mut alice,
        CTX,
        &staged.record.commit_bytes,
        &governance,
        &SystemClock,
    )?;
    assert_eq!(*governance.seen_epochs.borrow(), vec![1, 2]);
    assert_eq!(rebuilt.record.epoch, 2);
    merge_staged_commit(&mut alice, &rebuilt.record.commit_bytes)?;
    bob_merges(&mut bob, &rebuilt.record.commit_bytes)?;
    assert!(dids(&alice)?.contains(&cred("carol")?.did));
    assert_eq!(state(&alice)?, state(&bob)?);
    Ok(())
}

/// Criterion 3: the running context refuses the staged Commit; the
/// committer discards it with no state change, re-checks governance at its
/// head, and stages a Commit rebuilt from the same intent, which every
/// member then merges. Fails if the discard changes state, if the rebuild
/// skips governance, or if it builds from anything but the intent.
#[test]
fn a_refused_commit_is_discarded_and_rebuilt_from_its_intent() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let before = state(&alice)?;
    let governance = Governance::admitting();
    let refused = stage_commit(&mut alice, CTX, add("carol")?, &governance, &SystemClock)?;

    let rebuilt = rebuild_refused_commit(
        &mut alice,
        CTX,
        &refused.record.commit_bytes,
        &governance,
        &SystemClock,
    )?;
    assert_eq!(
        *governance.seen_epochs.borrow(),
        vec![1, 1],
        "governance ran again at the head"
    );
    assert_eq!(state(&alice)?, before, "the discard changed nothing");
    assert_eq!(rebuilt.record.epoch, 1);
    assert_ne!(
        rebuilt.record.commit_digest(),
        refused.record.commit_digest(),
        "a new Commit was built"
    );
    assert!(matches!(
        rebuilt.record.intent,
        CommitIntent::AddMember { .. }
    ));
    let carol = cred("carol")?.did;
    assert!(
        rebuilt
            .members
            .leaves()
            .iter()
            .any(|leaf| leaf.did == carol)
    );
    assert_eq!(staged_bytes(&alice)?, rebuilt.record.commit_bytes);

    assert!(matches!(
        merge_staged_commit(&mut alice, &refused.record.commit_bytes),
        Err(MlsError::StagedCommitNotOnChain)
    ));
    merge_staged_commit(&mut alice, &rebuilt.record.commit_bytes)?;
    bob_merges(&mut bob, &rebuilt.record.commit_bytes)?;
    assert_eq!(state(&alice)?, state(&bob)?);
    assert_eq!(alice.epoch()?, 2);
    converse(&mut alice, &mut bob)
}

/// Criterion 3 across a restart: the committer stages a Remove, restarts,
/// and on the refusal rebuilds from the restored intent. Fails if the
/// snapshot drops the record or its intent.
#[test]
fn a_commit_refused_after_a_restart_is_rebuilt_from_the_restored_intent() -> TestResult {
    let (mut alice, bob) = alice_and_bob()?;
    let governance = Governance::admitting();
    let bob_leaf = bob.own_leaf_index()?;
    let refused = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::RemoveMember {
            leaf_index: bob_leaf,
        },
        &governance,
        &SystemClock,
    )?;
    assert!(refused.record.welcome_bytes.is_none());

    let mut alice = restart(alice)?;
    let rebuilt = rebuild_refused_commit(
        &mut alice,
        CTX,
        &refused.record.commit_bytes,
        &governance,
        &SystemClock,
    )?;
    assert!(matches!(
        rebuilt.record.intent,
        CommitIntent::RemoveMember { leaf_index } if leaf_index == bob_leaf
    ));
    assert_eq!(rebuilt.record.epoch, 1);
    let mut alice = restart(alice)?;
    merge_staged_commit(&mut alice, &rebuilt.record.commit_bytes)?;
    assert_eq!(alice.epoch()?, 2);
    assert_eq!(dids(&alice)?, vec![cred("alice")?.did]);
    Ok(())
}

/// Stage A, discard it, stage B at the same epoch; the chain then holds A.
/// The merge at A's position refuses, and a refusal naming A leaves B
/// staged. Fails if a staged Commit is identified by its epoch.
#[test]
fn a_staged_commit_is_identified_by_its_digest_not_its_epoch() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let governance = Governance::admitting();
    let a = stage_commit(&mut alice, CTX, add("carol")?, &governance, &SystemClock)?;
    let discarded = discard_staged_commit(&mut alice)?;
    assert_eq!(discarded.commit_digest(), a.record.commit_digest());
    let b = stage_commit(&mut alice, CTX, add("dave")?, &governance, &SystemClock)?;
    assert_eq!((a.record.epoch, b.record.epoch), (1, 1));
    let before = state(&alice)?;

    assert!(matches!(
        merge_staged_commit(&mut alice, &a.record.commit_bytes),
        Err(MlsError::StagedCommitNotOnChain)
    ));
    assert!(matches!(
        rebuild_refused_commit(
            &mut alice,
            CTX,
            &a.record.commit_bytes,
            &governance,
            &SystemClock
        ),
        Err(MlsError::RefusedCommitNotStaged)
    ));
    assert_eq!(state(&alice)?, before);
    assert_eq!(staged_bytes(&alice)?, b.record.commit_bytes);
    assert_eq!(governance.seen_epochs.borrow().len(), 2, "no rebuild ran");

    merge_staged_commit(&mut alice, &b.record.commit_bytes)?;
    bob_merges(&mut bob, &b.record.commit_bytes)?;
    assert!(dids(&alice)?.contains(&cred("dave")?.did));
    assert_eq!(state(&alice)?, state(&bob)?);
    Ok(())
}

/// A refused Commit whose intent governance no longer admits at the head is
/// discarded and nothing is staged in its place; its record keeps the
/// intent, which [`discard_staged_commit`] then returns.
#[test]
fn a_refused_commit_governance_no_longer_admits_keeps_its_intent() -> TestResult {
    let (mut alice, _bob) = alice_and_bob()?;
    let before = state(&alice)?;
    let governance = Governance::admitting();
    let refused = stage_commit(&mut alice, CTX, add("carol")?, &governance, &SystemClock)?;
    governance.admit.set(false);
    assert!(matches!(
        rebuild_refused_commit(
            &mut alice,
            CTX,
            &refused.record.commit_bytes,
            &governance,
            &SystemClock
        ),
        Err(MlsError::CommitProcessingFailed(_))
    ));
    assert!(alice.inner()?.pending_commit().is_none());
    assert_eq!(state(&alice)?, before);
    let kept = discard_staged_commit(&mut alice)?;
    assert_eq!(kept.commit_digest(), refused.record.commit_digest());
    assert!(matches!(kept.intent, CommitIntent::AddMember { .. }));
    assert!(staged_commit(&alice)?.is_none());
    Ok(())
}

/// A second stage while one is staged, and a merge, discard or rebuild with
/// none staged, are refused with typed errors and change nothing.
#[test]
fn staging_twice_and_ending_nothing_are_refused() -> TestResult {
    let (mut alice, _bob) = alice_and_bob()?;
    let before = state(&alice)?;
    let governance = Governance::admitting();
    assert!(matches!(
        merge_staged_commit(&mut alice, b"commit"),
        Err(MlsError::NoStagedCommit)
    ));
    assert!(matches!(
        discard_staged_commit(&mut alice),
        Err(MlsError::NoStagedCommit)
    ));
    assert!(matches!(
        rebuild_refused_commit(&mut alice, CTX, b"commit", &governance, &SystemClock),
        Err(MlsError::NoStagedCommit)
    ));
    stage_commit(&mut alice, CTX, add("carol")?, &governance, &SystemClock)?;
    assert!(matches!(
        stage_commit(&mut alice, CTX, add("dave")?, &governance, &SystemClock),
        Err(MlsError::CommitAlreadyPending)
    ));
    assert_eq!(governance.seen_epochs.borrow().len(), 1);
    discard_staged_commit(&mut alice)?;
    assert_eq!(state(&alice)?, before);
    Ok(())
}
