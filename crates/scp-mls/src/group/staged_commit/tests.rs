//! A committer's staged Commit across a restart, across another member's
//! Commit for its epoch, and across its running context's refusal
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1 "The committer").

use std::cell::{Cell, RefCell};

use openmls::prelude::{KeyPackageIn, LeafNodeIndex};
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

fn wrapping_key(name: &str) -> TestResult<[u8; 65]> {
    Ok(scp_crypto::p256::testing::uncompressed_point_for(
        &cred(name)?.did,
    ))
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

/// Bob reads `staged`'s Commit and merges it.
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

/// Criterion 1: a staged Commit survives a restart unmerged, with the group
/// still at its epoch; merging it then moves the group to the next epoch.
/// Fails if staging merges, or if a snapshot drops openmls's pending Commit.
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
    assert_eq!(staged.epoch, 1);
    assert_eq!(alice.epoch()?, 1, "staging merges nothing");
    assert_eq!(staged_commit_epoch(&alice)?, Some(1));

    let snapshot = alice.serialize_state()?;
    drop(alice);
    let mut alice = ScpMlsGroup::deserialize_state(&snapshot)?;
    assert_eq!(alice.epoch()?, 1, "the restarted group is at its epoch");
    assert_eq!(
        staged_commit_epoch(&alice)?,
        Some(1),
        "the Commit is still staged after the restart"
    );

    merge_staged_commit(&mut alice)?;
    assert_eq!(alice.epoch()?, 2);
    assert_eq!(staged_commit_epoch(&alice)?, None);
    assert!(dids(&alice)?.contains(&cred("carol")?.did));

    bob_merges(&mut bob, &staged.commit_bytes)?;
    assert_eq!(bob.epoch()?, 2);
    let welcome = staged.welcome_bytes.ok_or("an Add carries a Welcome")?;
    let carol = join_group_from_bytes(&welcome, carol_provider, carol_signer, &SystemClock)?;
    assert_eq!(carol.epoch()?, 2);
    converse(&mut alice, &mut bob)
}

/// Criterion 2: another member's valid Commit for epoch N merges first; the
/// group reaches N + 1 through it, and the staged Commit is discarded
/// without having changed the group's state. Fails if the staged Commit
/// leaked into the tree or the secrets, or survived the other merge.
#[test]
fn another_members_commit_for_the_epoch_discards_the_staged_commit() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let (carol_kp, ..) = key_package("carol")?;
    let staged = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &Governance::admitting(),
        &SystemClock,
    )?;
    assert_eq!(staged.epoch, 1);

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
    assert_eq!(staged_commit_epoch(&alice)?, None);
    assert!(matches!(
        merge_staged_commit(&mut alice),
        Err(MlsError::NoStagedCommit)
    ));
    converse(&mut alice, &mut bob)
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
    let (carol_kp, ..) = key_package("carol")?;
    let governance = Governance::admitting();
    let refused = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &governance,
        &SystemClock,
    )?;
    let refused_bytes = refused.commit_bytes.clone();

    // The running context refuses the submission carrying `refused`.
    let rebuilt = rebuild_refused_commit(&mut alice, CTX, refused, &governance, &SystemClock)?;
    assert_eq!(
        *governance.seen_epochs.borrow(),
        vec![1, 1],
        "governance ran again at the head"
    );
    assert_eq!(state(&alice)?, before, "the discard changed nothing");
    assert_eq!(rebuilt.epoch, 1);
    assert_ne!(
        rebuilt.commit_bytes, refused_bytes,
        "a new Commit was built"
    );
    assert!(matches!(rebuilt.intent, CommitIntent::AddMember { .. }));
    let carol = cred("carol")?.did;
    assert!(
        rebuilt
            .members
            .leaves()
            .iter()
            .any(|leaf| leaf.did == carol)
    );
    assert_eq!(staged_commit_epoch(&alice)?, Some(1));

    merge_staged_commit(&mut alice)?;
    bob_merges(&mut bob, &rebuilt.commit_bytes)?;
    assert_eq!(state(&alice)?, state(&bob)?);
    assert_eq!(alice.epoch()?, 2);
    converse(&mut alice, &mut bob)
}

/// A refused Commit whose intent governance no longer admits at the new
/// head is discarded and nothing is staged in its place.
#[test]
fn a_refused_commit_governance_no_longer_admits_stages_nothing() -> TestResult {
    let (mut alice, _bob) = alice_and_bob()?;
    let before = state(&alice)?;
    let (carol_kp, ..) = key_package("carol")?;
    let governance = Governance::admitting();
    let refused = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &governance,
        &SystemClock,
    )?;
    governance.admit.set(false);
    assert!(matches!(
        rebuild_refused_commit(&mut alice, CTX, refused, &governance, &SystemClock),
        Err(MlsError::CommitProcessingFailed(_))
    ));
    assert_eq!(staged_commit_epoch(&alice)?, None);
    assert_eq!(state(&alice)?, before);
    Ok(())
}

/// A refusal of a Commit the group has already moved past, while the group
/// holds a later staged Commit, leaves that later Commit staged.
#[test]
fn a_refusal_for_another_epoch_leaves_the_staged_commit() -> TestResult {
    let (mut alice, mut bob) = alice_and_bob()?;
    let governance = Governance::admitting();
    let (carol_kp, ..) = key_package("carol")?;
    let stale = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &governance,
        &SystemClock,
    )?;
    let (dave_kp, ..) = key_package("dave")?;
    let bob_add = add_member(
        &mut bob,
        dave_kp,
        &GovernanceLeafBlockInput::empty(CTX),
        &SystemClock,
    )?;
    receive_commit(&mut alice, CTX, &bob_add.commit_bytes)?.merge(&mut alice)?;
    let current = stage_commit(
        &mut alice,
        CTX,
        CommitIntent::RemoveMember {
            leaf_index: LeafNodeIndex::new(2),
        },
        &governance,
        &SystemClock,
    )?;
    assert_eq!(current.epoch, 2);
    assert!(matches!(
        rebuild_refused_commit(&mut alice, CTX, stale, &governance, &SystemClock),
        Err(MlsError::StagedCommitMismatch {
            staged_epoch: 1,
            group_epoch: 2
        })
    ));
    assert_eq!(staged_commit_epoch(&alice)?, Some(2));
    merge_staged_commit(&mut alice)?;
    bob_merges(&mut bob, &current.commit_bytes)?;
    assert!(!dids(&alice)?.contains(&cred("dave")?.did));
    assert_eq!(state(&alice)?, state(&bob)?);
    Ok(())
}

/// A second stage while one is staged, and a merge or discard with none
/// staged, are refused with typed errors and change nothing.
#[test]
fn staging_twice_and_ending_nothing_are_refused() -> TestResult {
    let (mut alice, _bob) = alice_and_bob()?;
    let before = state(&alice)?;
    assert!(matches!(
        merge_staged_commit(&mut alice),
        Err(MlsError::NoStagedCommit)
    ));
    assert!(matches!(
        discard_staged_commit(&mut alice),
        Err(MlsError::NoStagedCommit)
    ));
    let governance = Governance::admitting();
    let (carol_kp, ..) = key_package("carol")?;
    stage_commit(
        &mut alice,
        CTX,
        CommitIntent::AddMember {
            key_package: Box::new(carol_kp),
        },
        &governance,
        &SystemClock,
    )?;
    let (dave_kp, ..) = key_package("dave")?;
    assert!(matches!(
        stage_commit(
            &mut alice,
            CTX,
            CommitIntent::AddMember {
                key_package: Box::new(dave_kp),
            },
            &governance,
            &SystemClock,
        ),
        Err(MlsError::CommitAlreadyPending)
    ));
    assert_eq!(governance.seen_epochs.borrow().len(), 1);
    discard_staged_commit(&mut alice)?;
    assert_eq!(state(&alice)?, before);
    Ok(())
}
