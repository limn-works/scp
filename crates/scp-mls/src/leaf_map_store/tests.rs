//! Tests of the leaf map store (SCP-407 criterion 3). Each test drives a
//! real two-member group over its in-memory storage, through the store's
//! functions, with failures injected through the transaction's hook.

use std::collections::BTreeMap;

use openmls::prelude::*;
use scp_clock::SystemClock;
use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::{Identifier, SigningKeyId};
use scp_protocol::context::tree_key::{
    HeldRef, LeafMapEntry, LeafStatus, TreeKeyError, verify_in_group,
};
use tls_codec::Serialize as _;

use super::*;
use crate::credential::ScpCredential;
use crate::encrypt::{encrypt, serialize_ciphertext};
use crate::group::{add_member, create_group, generate_key_package, join_group};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// `scalar_1` of spec 25 §25.2 (`scripts/gen-test-vectors-p256.py`), Bob's
/// `#active` key.
const BOB_SCALAR: [u8; 32] = [
    0x6f, 0x07, 0x12, 0x10, 0x4c, 0x3f, 0x61, 0xba, 0x04, 0x52, 0x6a, 0x82, 0x28, 0x36, 0xd3, 0xf4,
    0xa1, 0x3b, 0xe1, 0x2e, 0x09, 0xa8, 0xc3, 0xc7, 0x58, 0x6b, 0x2d, 0xa0, 0xc7, 0x95, 0x99, 0x8b,
];
const BOB: Identifier = Identifier::from_bytes([0x11; 32]);
const ALICE: Identifier = Identifier::from_bytes([0x22; 32]);
/// The digest Bob signs and sends.
const DIGEST: [u8; 32] = [0x5C; 32];

/// Alice, Bob, and their leaf indices, both at epoch 1 with a map installed.
struct Pair {
    alice: ScpMlsGroup,
    bob: ScpMlsGroup,
    alice_leaf: u32,
    bob_leaf: u32,
    bob_key: P256SecretKey,
}

fn credential(name: &str) -> TestResult<ScpCredential> {
    Ok(ScpCredential::new(
        format!("did:dht:z6Mk{name}"),
        None,
        SigningKeyId::Active,
    )?)
}

impl Pair {
    fn new() -> TestResult<Self> {
        let alice_credential = credential("alice")?;
        let mut alice = create_group(
            &alice_credential,
            &scp_crypto::p256::testing::uncompressed_point_for("alice"),
            &SystemClock,
        )?;
        let bob_credential = credential("bob")?;
        let (bundle, signer, provider) = generate_key_package(
            &bob_credential,
            &scp_crypto::p256::testing::uncompressed_point_for("bob"),
            &SystemClock,
        )?;
        let added = add_member(
            &mut alice,
            bundle.key_package().clone().into(),
            &crate::GovernanceLeafBlockInput::empty("test-context"),
            &SystemClock,
        )?;
        let bob = join_group(&added.welcome, provider, signer, &SystemClock)?;
        let mut pair = Self {
            alice_leaf: alice.own_leaf_index()?.u32(),
            bob_leaf: bob.own_leaf_index()?.u32(),
            alice,
            bob,
            bob_key: P256SecretKey::from_scalar_bytes(&BOB_SCALAR)?,
        };
        let map = pair.map(LeafStatus::Current);
        install_leaf_map(&mut pair.alice, map.clone())?;
        install_leaf_map(&mut pair.bob, map)?;
        Ok(pair)
    }

    /// The map of one epoch, Bob's leaf at `bob`.
    fn map(&self, bob: LeafStatus) -> LeafMap {
        let entry = |identifier, active_key, status| LeafMapEntry {
            identifier,
            active_key,
            status,
            closed: false,
        };
        LeafMap::new(BTreeMap::from([
            (
                self.alice_leaf,
                entry(ALICE, [0x02; 33], LeafStatus::Current),
            ),
            (
                self.bob_leaf,
                entry(BOB, self.bob_key.public_key().to_compressed(), bob),
            ),
        ]))
    }

    /// The update of a Commit that leaves Bob at `bob`, closing his entries
    /// when it makes him stale.
    fn update(&self, bob: LeafStatus) -> LeafMapUpdate {
        LeafMapUpdate {
            map: self.map(bob),
            closing: if bob == LeafStatus::Current {
                Vec::new()
            } else {
                vec![self.bob_leaf]
            },
        }
    }

    /// Bob sends his signature over [`DIGEST`] in his current epoch.
    fn bob_sends(&mut self) -> TestResult<Vec<u8>> {
        let signature = sign_prehash_rfc6979(&self.bob_key, &DIGEST)?;
        Ok(serialize_ciphertext(&encrypt(&mut self.bob, &signature)?)?)
    }

    /// Alice stages a self-update Commit and returns its bytes.
    fn alice_commits(&mut self) -> TestResult<Vec<u8>> {
        let signer = self.alice.signer.as_ref().ok_or("no signer")?;
        let g = self.alice.group.as_mut().ok_or("no group")?;
        let bundle = g.self_update(&self.alice.provider, signer, LeafNodeParameters::default())?;
        Ok(bundle.into_commit().tls_serialize_detached()?)
    }

    /// Alice commits and both members merge, each through the store, with
    /// Bob's leaf at `bob` in the new epoch.
    fn advance(&mut self, bob: LeafStatus) -> TestResult {
        let commit = self.alice_commits()?;
        let update = self.update(bob);
        merge_own_pending_with_leaf_map(&mut self.alice, update)?;
        let staged = staged(&mut self.bob, &commit)?;
        let update = self.update(bob);
        merge_staged_with_leaf_map(&mut self.bob, staged, update)?;
        Ok(())
    }
}

/// Processes `bytes` on `group` through openmls, so a test reads the epoch
/// and sender openmls authenticated.
fn process(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<ProcessedMessage> {
    let message = crate::wire::parse_mls_message_in(bytes)?.try_into_protocol_message()?;
    let g = group.group.as_mut().ok_or("no group")?;
    Ok(g.process_message(&group.provider, message)?)
}

/// The staged Commit `bytes` carries, processed on `group`.
fn staged(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<StagedCommit> {
    match process(group, bytes)?.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => Ok(*staged),
        _ => Err("not a commit".into()),
    }
}

/// Decrypts Bob's message on `group` and keeps only its `HeldRef` and the
/// signature it carries.
fn hold(group: &mut ScpMlsGroup, bytes: &[u8]) -> TestResult<(HeldRef, [u8; 64])> {
    let processed = process(group, bytes)?;
    let Sender::Member(leaf) = processed.sender() else {
        return Err("not a member".into());
    };
    let at = HeldRef {
        epoch: processed.epoch().as_u64(),
        leaf_index: leaf.u32(),
    };
    match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(message) => {
            Ok((at, message.into_bytes().as_slice().try_into()?))
        }
        _ => Err("not an application message".into()),
    }
}

/// Verifies Bob's held message under `group`'s stored maps.
fn verify(
    group: &ScpMlsGroup,
    at: HeldRef,
    signature: &[u8; 64],
) -> TestResult<Result<(), TreeKeyError>> {
    Ok(verify_in_group(
        &read_leaf_maps(group)?,
        at,
        &BOB.to_string(),
        SigningKeyId::Active,
        &DIGEST,
        signature,
    ))
}

/// The SHA-256 of `bytes`, which an assertion prints in place of a value
/// that holds secrets.
fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

fn epochs(group: &ScpMlsGroup) -> TestResult<Vec<u64>> {
    Ok(read_leaf_maps(group)?.epochs().collect())
}

/// Whether Bob's entry in `epoch` is closed in `group`'s stored maps.
fn closed(group: &ScpMlsGroup, bob_leaf: u32, epoch: u64) -> TestResult<Option<bool>> {
    Ok(read_leaf_maps(group)?
        .lookup(HeldRef {
            epoch,
            leaf_index: bob_leaf,
        })
        .map(|entry| entry.closed))
}

/// Criterion 3, "a late message": Bob's epoch-1 message, decrypted by Alice
/// after she merged epoch 2, verifies under her retained epoch-1 map.
#[test]
fn late_message_verifies_under_retained_epoch() -> TestResult {
    let mut pair = Pair::new()?;
    let message = pair.bob_sends()?;
    pair.advance(LeafStatus::Current)?;
    let (at, signature) = hold(&mut pair.alice, &message)?;
    assert_eq!(at.epoch, 1);
    assert_eq!(verify(&pair.alice, at, &signature)?, Ok(()));
    Ok(())
}

/// Criterion 3, "after a restart": after three merges past epoch 1, a
/// restored Alice holds maps for exactly the epochs openmls retained, and
/// Bob's epoch-1 message fails openmls's decrypt.
#[test]
fn restart_keeps_maps_for_retained_epochs() -> TestResult {
    let mut pair = Pair::new()?;
    let message = pair.bob_sends()?;
    for _ in 0..3 {
        pair.advance(LeafStatus::Current)?;
    }
    let mut restored = ScpMlsGroup::deserialize_state(&pair.alice.serialize_state()?)?;
    assert_eq!(restored.epoch()?, 4);
    assert_eq!(epochs(&restored)?, [2, 3, 4]);
    let protocol = crate::wire::parse_mls_message_in(&message)?.try_into_protocol_message()?;
    let g = restored.group.as_mut().ok_or("no group")?;
    let refused = g.process_message(&restored.provider, protocol).map(|_| ());
    assert!(
        matches!(
            refused,
            Err(ProcessMessageError::ValidationError(
                ValidationError::UnableToDecrypt(
                    openmls::framing::errors::MessageDecryptionError::SecretTreeError(
                        openmls::framing::errors::SecretTreeError::TooDistantInThePast
                    )
                )
            ))
        ),
        "{refused:?}"
    );
    Ok(())
}

/// Criterion 3, "pruning with the epoch's secrets": after each of four
/// merges the maps cover exactly the epochs a message still decrypts under.
#[test]
fn maps_pruned_with_secrets() -> TestResult {
    let mut pair = Pair::new()?;
    let mut sent = BTreeMap::new();
    for epoch in 2..=5_u64 {
        sent.insert(epoch - 1, pair.bob_sends()?);
        pair.advance(LeafStatus::Current)?;
        let retained: Vec<u64> = (epoch.saturating_sub(2).max(1)..=epoch).collect();
        assert_eq!(epochs(&pair.alice)?, retained, "after the merge to {epoch}");
        if let Some(evicted) = epoch.checked_sub(3).and_then(|e| sent.get(&e)) {
            assert!(
                process(&mut pair.alice, evicted).is_err(),
                "epoch {}",
                epoch - 3
            );
        }
    }
    for epoch in [3, 4] {
        let message = sent.get(&epoch).ok_or("no message")?.clone();
        let (at, signature) = hold(&mut pair.alice, &message)?;
        assert_eq!(
            verify(&pair.alice, at, &signature)?,
            Ok(()),
            "epoch {epoch}"
        );
    }
    Ok(())
}

/// Call 4's first condition: a merge through the store changes the group's
/// state exactly as openmls's plain merge does, except for the leaf-map
/// entries, and leaves every field outside the snapshot equal.
#[test]
fn merge_with_leaf_map_matches_plain_merge() -> TestResult {
    let mut pair = Pair::new()?;
    let mut twin_group = ScpMlsGroup::deserialize_state(&pair.bob.serialize_state()?)?;
    let commit = pair.alice_commits()?;
    let plain = staged(&mut pair.bob, &commit)?;
    crate::leaf_signer::merge_staged(&mut pair.bob, plain)?;
    let staged = staged(&mut twin_group, &commit)?;
    merge_staged_with_leaf_map(&mut twin_group, staged, pair.update(LeafStatus::Current))?;

    let (twin, bob) = (
        twin_group.capture_signers_and_storage()?,
        pair.bob.capture_signers_and_storage()?,
    );
    let entries = |captured: &crate::snapshot::CapturedGroupSigners| {
        captured
            .mls_storage_entries
            .iter()
            .filter(|(key, _)| !key.starts_with(LABEL))
            .map(|(key, value)| {
                // Values compare as JSON, the form openmls writes, with
                // openmls's `added_at`, the wall-clock time a merge stored
                // the epoch's secrets at, removed: the two merges ran at two
                // instants.
                let mut value = serde_json::from_slice::<serde_json::Value>(value).ok();
                if let Some(serde_json::Value::Object(fields)) = value.as_mut() {
                    if let Some(serde_json::Value::Object(secrets)) =
                        fields.get_mut("message_secrets")
                    {
                        secrets.remove("added_at");
                    }
                    if let Some(serde_json::Value::Array(past)) = fields.get_mut("past_epoch_trees")
                    {
                        for tree in past {
                            if let Some(serde_json::Value::Object(secrets)) =
                                tree.get_mut("message_secrets")
                            {
                                secrets.remove("added_at");
                            }
                        }
                    }
                }
                (key.clone(), value)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let (twin_entries, bob_entries) = (entries(&twin), entries(&bob));
    // The assertion prints storage keys only: the values hold epoch secrets.
    let differing: Vec<String> = twin_entries
        .keys()
        .chain(bob_entries.keys())
        .filter(|key| twin_entries.get(*key) != bob_entries.get(*key))
        .map(|key| String::from_utf8_lossy(key).into_owned())
        .collect();
    assert!(differing.is_empty(), "{differing:?}");
    assert_eq!(
        fingerprint(&twin.signer_bytes),
        fingerprint(&bob.signer_bytes)
    );
    assert_eq!(
        twin.pending_signer_bytes
            .iter()
            .map(|s| fingerprint(s))
            .collect::<Vec<_>>(),
        bob.pending_signer_bytes
            .iter()
            .map(|s| fingerprint(s))
            .collect::<Vec<_>>()
    );
    // The fields outside the storage: the live `MlsGroup` and `destroyed`.
    let (t, b) = (
        twin_group.group.as_ref().ok_or("no group")?,
        pair.bob.group.as_ref().ok_or("no group")?,
    );
    assert_eq!(t.epoch(), b.epoch());
    assert_eq!(t.own_leaf_index(), b.own_leaf_index());
    assert_eq!(
        t.configuration().padding_size(),
        b.configuration().padding_size()
    );
    assert_eq!(
        fingerprint(t.epoch_authenticator().as_slice()),
        fingerprint(b.epoch_authenticator().as_slice())
    );
    assert_eq!(
        fingerprint(&t.confirmation_tag().tls_serialize_detached()?),
        fingerprint(&b.confirmation_tag().tls_serialize_detached()?)
    );
    assert_eq!(
        t.members().map(|m| m.index).collect::<Vec<_>>(),
        b.members().map(|m| m.index).collect::<Vec<_>>()
    );
    assert_eq!(twin_group.destroyed, pair.bob.destroyed);
    assert_eq!(epochs(&twin_group)?, [1, 2]);
    assert_eq!(epochs(&pair.bob)?, [1]);
    Ok(())
}

/// Criterion 3, "an injected failure between them leaves neither": a
/// failure after the merge and before the map write leaves the group's
/// epoch, its snapshot bytes and its maps as they were.
#[test]
fn injected_failure_leaves_neither() -> TestResult {
    let mut pair = Pair::new()?;
    let commit = pair.alice_commits()?;
    let staged = staged(&mut pair.bob, &commit)?;
    let before = pair.bob.serialize_state()?;
    let update = pair.update(LeafStatus::Current);
    let result = merge_with_leaf_map_inner(
        &mut pair.bob,
        |copy| crate::leaf_signer::merge_staged(copy, staged),
        update,
        |copy| {
            assert_eq!(copy.epoch().ok(), Some(2));
            Err(LeafMapError::Storage("injected".to_owned()))
        },
    );
    assert!(
        matches!(&result, Err(LeafMapError::Storage(m)) if m == "injected"),
        "{result:?}"
    );
    assert_eq!(pair.bob.epoch()?, 1);
    assert_eq!(
        fingerprint(&pair.bob.serialize_state()?),
        fingerprint(&before)
    );
    assert_eq!(epochs(&pair.bob)?, [1]);
    Ok(())
}

/// Criterion 3, "with a crash injected after F's merge transaction commits,
/// the restarted member holds every closing mark F caused".
#[test]
fn crash_after_f_keeps_every_mark() -> TestResult {
    let mut pair = Pair::new()?;
    pair.advance(LeafStatus::Current)?;
    pair.advance(LeafStatus::Stale)?;
    let restored = ScpMlsGroup::deserialize_state(&pair.alice.serialize_state()?)?;
    assert_eq!(restored.epoch()?, 3);
    for (epoch, mark) in [(1, Some(true)), (2, Some(true)), (3, Some(false))] {
        assert_eq!(
            closed(&restored, pair.bob_leaf, epoch)?,
            mark,
            "epoch {epoch}"
        );
    }
    Ok(())
}

/// Criterion 3, "with one injected before, it holds F unmerged and no
/// mark": the crash lands inside F's transaction, after openmls merged F
/// into the working copy.
#[test]
fn crash_before_f_keeps_no_mark() -> TestResult {
    let mut pair = Pair::new()?;
    pair.advance(LeafStatus::Current)?;
    pair.alice_commits()?;
    let update = pair.update(LeafStatus::Stale);
    let crashed = merge_with_leaf_map_inner(
        &mut pair.alice,
        crate::leaf_signer::merge_own_pending,
        update,
        |_| Err(LeafMapError::Storage("crash".to_owned())),
    );
    assert!(crashed.is_err());
    let restored = ScpMlsGroup::deserialize_state(&pair.alice.serialize_state()?)?;
    assert_eq!(restored.epoch()?, 2);
    for epoch in [1, 2] {
        assert_eq!(
            closed(&restored, pair.bob_leaf, epoch)?,
            Some(false),
            "epoch {epoch}"
        );
    }
    Ok(())
}

/// Criterion 3, "a message decrypted before F and verified after F's merge
/// is rejected", and "a closed entry rejects": the held message keeps only
/// its `HeldRef`, so it reads the entry F closed.
#[test]
fn held_message_reads_live_entry() -> TestResult {
    let mut pair = Pair::new()?;
    let message = pair.bob_sends()?;
    let (at, signature) = hold(&mut pair.alice, &message)?;
    assert_eq!(verify(&pair.alice, at, &signature)?, Ok(()));
    pair.advance(LeafStatus::Stale)?;
    assert_eq!(
        verify(&pair.alice, at, &signature)?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: pair.bob_leaf
        })
    );
    Ok(())
}

/// Criterion 3, "a closed entry rejects": Bob's epoch-1 message, which
/// Alice first decrypts after merging the Commit that made Bob stale, reads
/// the entry that Commit closed.
#[test]
fn closed_entry_rejects() -> TestResult {
    let mut pair = Pair::new()?;
    let message = pair.bob_sends()?;
    pair.advance(LeafStatus::Stale)?;
    let (at, signature) = hold(&mut pair.alice, &message)?;
    assert_eq!(at.epoch, 1);
    assert_eq!(
        verify(&pair.alice, at, &signature)?,
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: pair.bob_leaf
        })
    );
    Ok(())
}

/// Criterion 3, "a lookup with no entry rejects": Alice holds no map for
/// epoch 0, which no installer or merge wrote.
#[test]
fn lookup_without_entry_rejects() -> TestResult {
    let mut pair = Pair::new()?;
    let message = pair.bob_sends()?;
    let (at, signature) = hold(&mut pair.alice, &message)?;
    let unmapped = HeldRef { epoch: 0, ..at };
    assert_eq!(
        verify(&pair.alice, unmapped, &signature)?,
        Err(TreeKeyError::NoEntry {
            epoch: 0,
            leaf_index: pair.bob_leaf
        })
    );
    Ok(())
}

/// A second map for one epoch, and a stored map that does not decode, are
/// refused with typed errors and change nothing.
#[test]
fn store_refuses_a_second_map_and_a_corrupt_map() -> TestResult {
    let mut pair = Pair::new()?;
    let map = pair.map(LeafStatus::Current);
    let again = install_leaf_map(&mut pair.alice, map);
    assert!(
        matches!(&again, Err(LeafMapError::Storage(m)) if m == "a leaf map for epoch 1 is already written"),
        "{again:?}"
    );
    let mut key = prefix(pair.alice.group_id()?)?;
    key.extend_from_slice(&1_u64.to_be_bytes());
    pair.alice
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| e.to_string())?
        .insert(key, vec![0, 0, 0, 1]);
    let corrupt = read_leaf_maps(&pair.alice);
    assert!(
        matches!(
            corrupt,
            Err(LeafMapError::Decode(LeafMapDecodeError::Truncated))
        ),
        "{corrupt:?}"
    );
    Ok(())
}
