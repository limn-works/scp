//! SCP-407 criterion 5: a governance leaf signature under the committer's
//! leaf, with the criterion 4 tests. A member's leaf names its signature
//! field by digest (PQ-008 criterion 6); the composite `#active` check is the
//! PQ-014 gap.

use std::collections::BTreeMap;

use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, MemberLeafInputs};
use scp_event_log::{EventPayload, EventType};

use super::*;
use crate::context::key_positions::{LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn id(n: u8) -> Identifier {
    Identifier::from_bytes([n; 32])
}

/// The entry of `member`'s leaf at `status`.
fn entry(member: u8, status: LeafStatus) -> LeafMapEntry {
    LeafMapEntry {
        identifier: id(member),
        active_key: crate::test_kel::point(member),
        signature_key: Box::new([member; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN]),
        status,
        closed: false,
    }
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

/// A signature field holding the one-byte signature `byte`.
fn field(byte: u8) -> TestResult<ScpSignature> {
    let mut bytes = vec![0u8; 4732];
    bytes[..3].copy_from_slice(&[0, 1, byte]);
    Ok(ScpSignature::decode(&bytes)?)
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

/// `actor`'s leaf naming the field `field(0x5A)`, as a receiver reads it.
fn received(actor: u8) -> TestResult<ReceivedLeaf> {
    Ok(ReceivedLeaf::decode(
        Event::member_leaf(inputs(actor), &field(0x5A)?)?.encode(),
    )?)
}

#[test]
fn member_leaf_on_current_leaf_reaches_the_active_signature_gap() -> TestResult {
    let maps = maps(1, entry(1, LeafStatus::Current))?;
    assert_eq!(
        verify_member_leaf_in_group(received(1)?, &field(0x5A)?, &maps, at(1)),
        Err(TreeKeyError::ActiveSignaturePending)
    );
    Ok(())
}

#[test]
fn member_leaf_field_it_does_not_name_rejected() -> TestResult {
    let maps = maps(1, entry(1, LeafStatus::Current))?;
    assert_eq!(
        verify_member_leaf_in_group(received(1)?, &field(0x5B)?, &maps, at(1)),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_old_leaf_closed_after_merge_rejected() -> TestResult {
    let mut maps = maps(1, entry(1, LeafStatus::Current))?;
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, LeafStatus::Current))])),
        |_| LeafStanding::Stale(StaleCause::NotCurrentInRole),
    )?;
    assert_eq!(
        verify_member_leaf_in_group(received(1)?, &field(0x5A)?, &maps, at(1)),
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
    let maps = maps(1, entry(7, LeafStatus::Current))?;
    assert_eq!(
        verify_member_leaf_in_group(received(1)?, &field(0x5A)?, &maps, at(1)),
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

#[test]
fn member_leaf_stale_leaf_rejected_from_recording_commit() -> TestResult {
    let maps = maps(2, entry(1, LeafStatus::Stale))?;
    assert_eq!(
        verify_member_leaf_in_group(received(1)?, &field(0x5A)?, &maps, at(2)),
        Err(TreeKeyError::Stale {
            epoch: 2,
            leaf_index: 3
        })
    );
    Ok(())
}

#[test]
fn ctx_leaf_refused() -> TestResult {
    let maps = maps(1, entry(1, LeafStatus::Current))?;
    let leaf = Event::context_leaf(ContextLeafInputs {
        event_type: EventType::ContextCreated,
        actor_did: Actor::Identity(id(1)),
        timestamp: 1_700_000_000,
        sequence: 0,
        payload: EventPayload::default(),
        prev_hash: [0; 32],
    })?;
    assert_eq!(leaf.signature_digest(), &[0u8; 32]);
    assert_eq!(
        verify_member_leaf_in_group(
            ReceivedLeaf::decode(leaf.encode())?,
            &field(0x5A)?,
            &maps,
            at(1)
        ),
        Err(TreeKeyError::NotActive)
    );
    Ok(())
}
