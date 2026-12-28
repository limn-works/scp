//! SCP-407 criterion 5: a member leaf signed through a custody-backed P-256
//! [`CommandSigner`] verifies under the tree-key arm against the committer's
//! leaf entry holding the custody key, and fails under another leaf's key.

use std::collections::BTreeMap;

use scp_event_log::leaf::{Actor, ReceivedLeaf};
use scp_event_log::{EventPayload, EventType};
use scp_protocol::context::governance::event_leaf::verify_member_leaf_in_group;
use scp_protocol::context::tree_key::{
    HeldRef, LeafMap, LeafMapEntry, LeafMaps, LeafStatus, TreeKeyError,
};
use scp_protocol::test_kel::{TestResult, point};

use super::*;
use crate::test_signer::custody_identity;

const AT: HeldRef = HeldRef {
    epoch: 6,
    leaf_index: 1,
};

fn maps(entry: LeafMapEntry) -> TestResult<LeafMaps> {
    let mut maps = LeafMaps::default();
    maps.install(
        AT.epoch,
        LeafMap::new(BTreeMap::from([(AT.leaf_index, entry)])),
    )?;
    Ok(maps)
}

#[tokio::test]
async fn member_leaf_p256_signer_round_trips() -> TestResult {
    let alice = custody_identity().await?;
    let leaf = sign_member_leaf_p256(
        MemberLeafInputs {
            event_type: EventType::ContextCreated,
            actor: alice.identity.identifier,
            timestamp: 1_700_000_000,
            sequence: 2,
            payload: EventPayload::default(),
            prev_hash: [0x0C; 32],
            key_state_head: alice.identity.head,
        },
        &alice.signer,
    )
    .await?;
    let entry = LeafMapEntry {
        identifier: alice.identity.identifier,
        active_key: alice.active,
        signature_key: Box::new(*scp_mls::LeafSigner::generate()?.public()),
        status: LeafStatus::Current,
        closed: false,
    };
    let event = verify_member_leaf_in_group(
        ReceivedLeaf::decode(leaf.encode())?,
        &maps(entry.clone())?,
        AT,
    )?;
    assert_eq!(
        event.actor_did(),
        Actor::Identity(alice.identity.identifier)
    );

    let other_key = LeafMapEntry {
        active_key: point(9),
        ..entry
    };
    assert_eq!(
        verify_member_leaf_in_group(ReceivedLeaf::decode(leaf.encode())?, &maps(other_key)?, AT)
            .map(|_| ()),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}
