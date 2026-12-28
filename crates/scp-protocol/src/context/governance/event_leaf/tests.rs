//! SCP-407 criterion 5: a governance leaf signature under the committer's
//! leaf, with the criterion 4 tests. A member's leaf names its signature
//! field by digest (PQ-008 criterion 6), and the field holds the actor's
//! composite `#active` signature over the leaf's whole preimage (§9.5).

use std::collections::BTreeMap;

use scp_crypto::SignatureContext;
use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, MemberLeafInputs, member_leaf_preimage};
use scp_event_log::{EventPayload, EventType};

use super::*;
use crate::context::key_positions::{LeafStanding, StaleCause};
use crate::context::tree_key::{LeafMap, LeafMapEntry, LeafStatus};
use crate::test_kel;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn id(n: u8) -> Identifier {
    Identifier::from_bytes([n; 32])
}

/// The entry of `member`'s leaf attesting the composite key of seed
/// `active` at `status`.
fn entry(member: u8, active: u8, status: LeafStatus) -> TestResult<LeafMapEntry> {
    Ok(LeafMapEntry {
        identifier: id(member),
        active_key: test_kel::public_key(active)?,
        signature_key: Box::new([member; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN]),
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

/// The composite signature field of key `signed_by` over `message` under
/// `context`.
fn sign(signed_by: u8, message: &[u8], context: SignatureContext) -> TestResult<ScpSignature> {
    Ok(ScpSignature::from_composite(
        &test_kel::key(signed_by)?.sign(message, context)?,
    )?)
}

/// `actor`'s leaf over `signed`, naming `field`, as a receiver reads it.
fn leaf_naming(signed: MemberLeafInputs, field: &ScpSignature) -> TestResult<ReceivedLeaf> {
    Ok(ReceivedLeaf::decode(
        Event::member_leaf(signed, field)?.encode(),
    )?)
}

/// `actor`'s leaf signed under key `signed_by`, with its field.
fn received(actor: u8, signed_by: u8) -> TestResult<(ReceivedLeaf, ScpSignature)> {
    let inputs = inputs(actor);
    let field = sign(
        signed_by,
        &member_leaf_preimage(&inputs)?,
        SignatureContext::Active,
    )?;
    Ok((leaf_naming(inputs, &field)?, field))
}

#[test]
fn member_leaf_round_trips() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let (leaf, field) = received(1, 1)?;
    let event = verify_member_leaf_in_group(leaf, &field, &maps, at(1))?;
    assert_eq!(event.actor_did(), Actor::Identity(id(1)));
    assert_eq!(event.key_state_head(), &[0x0B; 32]);
    Ok(())
}

#[test]
fn member_leaf_field_it_does_not_name_rejected() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let (leaf, _) = received(1, 1)?;
    let (_, other) = received(1, 2)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &other, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_k_prime_before_rotation_rejected() -> TestResult {
    // Before X's rotation Commit, X's leaf attests key 1; key 2 is K'.
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let (leaf, field) = received(1, 2)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &field, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_k_after_rotation_rejected() -> TestResult {
    let maps = maps(2, entry(1, 2, LeafStatus::Current)?)?;
    let (leaf, field) = received(1, 1)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &field, &maps, at(2)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

/// A field over the SHA-256 of the preimage, in place of the preimage, does
/// not verify (§9.5: the composite signs the whole preimage).
#[test]
fn member_leaf_signature_over_preimage_hash_rejected() -> TestResult {
    use sha2::{Digest, Sha256};
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let signed = inputs(1);
    let hash = Sha256::digest(member_leaf_preimage(&signed)?);
    let field = sign(1, &hash, SignatureContext::Active)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf_naming(signed, &field)?, &field, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

/// A field made under another role's context string does not verify under
/// `SCP-ACTIVE-SIGNATURE-V1`.
#[test]
fn member_leaf_signature_under_other_context_rejected() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let signed = inputs(1);
    let field = sign(
        1,
        &member_leaf_preimage(&signed)?,
        SignatureContext::MlsSignContent,
    )?;
    assert_eq!(
        verify_member_leaf_in_group(leaf_naming(signed, &field)?, &field, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn member_leaf_old_leaf_before_merge_accepted_after_rejected() -> TestResult {
    let mut maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let (leaf, field) = received(1, 1)?;
    assert!(verify_member_leaf_in_group(leaf.clone(), &field, &maps, at(1)).is_ok());
    maps.merge(
        2,
        LeafMap::new(BTreeMap::from([(3, entry(1, 2, LeafStatus::Current)?)])),
        |_| LeafStanding::Stale(StaleCause::NotCurrentInRole),
    )?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &field, &maps, at(1)).map(|_| ()),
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
    let (leaf, field) = received(1, 7)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &field, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignerMismatch)
    );
    Ok(())
}

#[test]
fn member_leaf_stale_leaf_rejected_from_recording_commit() -> TestResult {
    let maps = maps(2, entry(1, 1, LeafStatus::Stale)?)?;
    let (leaf, field) = received(1, 1)?;
    assert_eq!(
        verify_member_leaf_in_group(leaf, &field, &maps, at(2)).map(|_| ()),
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
    let (leaf, field) = received(1, 1)?;
    assert!(verify_member_leaf_in_group(leaf, &field, &maps, at(1)).is_ok());
    Ok(())
}

#[test]
fn the_signature_covers_key_state_head() -> TestResult {
    let maps = maps(1, entry(1, 1, LeafStatus::Current)?)?;
    let signed = inputs(1);
    let field = sign(1, &member_leaf_preimage(&signed)?, SignatureContext::Active)?;
    let moved = MemberLeafInputs {
        key_state_head: [0x0C; 32],
        ..signed
    };
    assert_eq!(
        verify_member_leaf_in_group(leaf_naming(moved, &field)?, &field, &maps, at(1)).map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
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
    assert_eq!(leaf.signature_digest(), &[0u8; 32]);
    let (_, field) = received(1, 1)?;
    assert_eq!(
        verify_member_leaf_in_group(ReceivedLeaf::decode(leaf.encode())?, &field, &maps, at(1))
            .map(|_| ()),
        Err(TreeKeyError::NotActive)
    );
    Ok(())
}
