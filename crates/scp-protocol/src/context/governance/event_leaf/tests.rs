//! SCP-407 criterion 5: a governance leaf signature under the committer's
//! leaf, with the criterion 4 tests.

use std::collections::BTreeMap;

use scp_crypto::p256::{P256SecretKey, sign_prehash_rfc6979};
use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs};
use scp_event_log::{EventPayload, EventType};

use super::*;
use crate::context::key_positions::{LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn id(n: u8) -> Identifier {
    Identifier::from_bytes([n; 32])
}

/// Key `n`: the scalar `[n; 32]`.
fn key(n: u8) -> TestResult<P256SecretKey> {
    Ok(P256SecretKey::from_scalar_bytes(&[n; 32])?)
}

/// The entry of `member`'s leaf attesting key `active` at `status`.
fn entry(member: u8, active: u8, status: LeafStatus) -> TestResult<LeafMapEntry> {
    Ok(LeafMapEntry {
        identifier: id(member),
        active_key: key(active)?.public_key().to_compressed(),
        signature_key: Box::new([active; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN]),
        status,
        closed: false,
    })
}

fn maps(epoch: u64, entry: LeafMapEntry) -> TestResult<LeafMaps> {
    let mut maps = LeafMaps::default();
    maps.install(epoch, LeafMap::new(BTreeMap::from([(3, entry)])))?;
    Ok(maps)
}

const fn at(epoch: u64) -> HeldRef {
    HeldRef {
        epoch,
        leaf_index: 3,
    }
}

fn inputs(actor: u8) -> MemberLeafInputs {
    MemberLeafInputs {
        event_type: EventType::ContextCreated,
        actor: id(actor),
        timestamp: 1_700_000_000,
        sequence: 4,
        payload: EventPayload::default(),
        prev_hash: [0x0A; 32],
        key_state_head: [0x0B; 32],
    }
}

/// `actor`'s leaf signed under key `signed_by`, as a receiver reads it.
fn received(actor: u8, signed_by: u8) -> TestResult<ReceivedLeaf> {
    let inputs = inputs(actor);
    let digest = member_leaf_signing_digest(&inputs)?;
    let signature = sign_prehash_rfc6979(&key(signed_by)?, digest.as_bytes())?;
    Ok(ReceivedLeaf::decode(
        Event::member_leaf(inputs, signature)?.encode(),
    )?)
}

#[test]
fn member_leaf_round_trips() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let event = verify_member_leaf_in_group(received(1, 1)?, &maps, at(1))?;
    assert_eq!(event.actor_did(), Actor::Identity(id(1)));
    assert_eq!(event.key_state_head(), &[0x0B; 32]);
    Ok(())
}

#[test]
fn member_leaf_k_prime_before_rotation_rejected() -> TestResult {
    // Before X's rotation Commit, X's leaf attests key 1; key 2 is K'.
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    assert_eq!(
        verify_member_leaf_in_group(received(1, 2)?, &maps, at(1)),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_k_after_rotation_rejected() -> TestResult {
    let maps = maps(2, entry(1, 2, LeafStatus::Current)?)?;
    assert_eq!(
        verify_member_leaf_in_group(received(1, 1)?, &maps, at(2)),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_old_leaf_before_merge_accepted_after_rejected() -> TestResult {
    let mut maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    assert!(verify_member_leaf_in_group(received(1, 1)?, &maps, at(1)).is_ok());
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, 2, LeafStatus::Current)?)])),
        |_| LeafStanding::Stale(StaleCause::NotCurrentInRole),
    )?;
    assert_eq!(
        verify_member_leaf_in_group(received(1, 1)?, &maps, at(1)),
        Err(TreeKeyError::Closed {
            epoch: 1,
            leaf_index: 3
        })
    );
    Ok(())
}

#[test]
fn member_leaf_actor_not_committer_leaf_rejected() -> TestResult {
    // The committer's leaf is Y's (member 7); the leaf names X.
    let maps = maps(1, entry(7, 7, LeafStatus::Current)?)?;
    assert_eq!(
        verify_member_leaf_in_group(received(1, 7)?, &maps, at(1)),
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

#[test]
fn member_leaf_stale_leaf_rejected_from_recording_commit() -> TestResult {
    let maps = maps(2, entry(1, 1, LeafStatus::Stale)?)?;
    assert_eq!(
        verify_member_leaf_in_group(received(1, 1)?, &maps, at(2)),
        Err(TreeKeyError::Stale {
            epoch: 2,
            leaf_index: 3
        })
    );
    Ok(())
}

#[test]
fn member_leaf_stale_leaf_accepted_before() -> TestResult {
    let mut maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, 1, LeafStatus::Stale)?)])),
        |_| LeafStanding::Current,
    )?;
    assert!(verify_member_leaf_in_group(received(1, 1)?, &maps, at(1)).is_ok());
    Ok(())
}

#[test]
fn ctx_leaf_refused() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let leaf = Event::context_leaf(ContextLeafInputs {
        event_type: EventType::ContextCreated,
        actor_did: Actor::Identity(id(1)),
        timestamp: 1_700_000_000,
        sequence: 0,
        payload: EventPayload::default(),
        prev_hash: [0; 32],
    })?;
    assert_eq!(
        verify_member_leaf_in_group(ReceivedLeaf::decode(leaf.encode())?, &maps, at(1)),
        Err(TreeKeyError::NotActive)
    );
    Ok(())
}

#[test]
fn the_signature_covers_key_state_head() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let signed = inputs(1);
    let signature =
        sign_prehash_rfc6979(&key(1)?, member_leaf_signing_digest(&signed)?.as_bytes())?;
    let moved = MemberLeafInputs {
        key_state_head: [0x0C; 32],
        ..signed
    };
    let leaf = ReceivedLeaf::decode(Event::member_leaf(moved, signature)?.encode())?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &maps, at(1)),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}
