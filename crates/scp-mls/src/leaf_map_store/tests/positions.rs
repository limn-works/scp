//! The key positions the store's tests merge under, built as a receiver
//! builds them: from [`KeyPositions::default`], through
//! [`KeyPositions::apply_commit`] and its `merge`, over one Commit a
//! committer C sends carrying every member's whole key-event log as a
//! `KeyHistoryAdvance` (`09-security-model.md` §9.7.1, "Where advances
//! ride").
//!
//! A second Commit C sends seats every member: one `MemberJoined` leaf each,
//! into a tree holding C and every member, which clears each position's
//! staging (§9.7.1, "What an Add or reset re-add of X records"). A member
//! then stands at what the store's tree and its log give: `Current` while
//! its tree holds it under the key its log lists as current,
//! `NotCurrentInRole` once its log rotates that key away, and `Stale`
//! (`NotHeld`) once the store's tree holds it no more, as on a production
//! removal.

use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{KeyPositionRecordedPayload, MembershipChangePayload, encode_payload};
use scp_event_log::{EventPayload, EventType};
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::state::{GenesisGovernance, GovernanceState};
use scp_protocol::context::governance::wire::GovernanceBody;
use scp_protocol::context::key_positions::{
    CommitContents, EpochTree, KeyHistoryAdvance, KeyPositionCommit, KeyPositionMerge,
    KeyPositions, LeafChanges, MergedPositions,
};
use scp_protocol::context::leaf_owner::{LeafOwner, classify_leaf};
use scp_protocol::context::outlets::OutletRegistrationPolicy;
use scp_protocol::context::params::{ContextMode, MemoryScope};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::node::key_events::{decode_key_event_frame, encode_key_event_frame};
use scp_protocol::test_kel::Identity;

use super::{Identifier, TestResult};

/// The committer that carries every advance; it is no member of the store's
/// groups.
const COMMITTER: Identifier = Identifier::from_bytes([0xC0; 32]);

/// The positions after C's Commit carrying the whole log of each of `logs`
/// and C's Commit seating each of them.
pub(super) fn merged(logs: &[Identity]) -> TestResult<MergedPositions> {
    let governance = governance()?;
    let tree = EpochTree::for_test(&[COMMITTER]);
    let advanced = advanced(logs, &governance, &tree)?.install_epoch();
    let mut seated_members = vec![COMMITTER];
    seated_members.extend(logs.iter().map(|identity| identity.identifier));
    let seated_tree = EpochTree::for_test(&seated_members);
    let body = no_proposal();
    let applied = advanced.apply_commit(KeyPositionCommit {
        sending_epoch: 2,
        governance: &governance,
        tree: &tree,
        sender_leaf_index: 1,
        contents: contents(&body),
        advances: &[],
    })?;
    let seats = logs
        .iter()
        .zip(1..)
        .map(|(identity, sequence)| seat(&identity.identifier, sequence))
        .collect::<TestResult<Vec<_>>>()?;
    let owners: Vec<LeafOwner<'_>> = seats.iter().map(classify_leaf).collect();
    Ok(applied.merge(KeyPositionMerge {
        leaves: &owners,
        created_tree: &seated_tree,
        leaf_changes: LeafChanges {
            committer_leaf_index: 1,
            removed: &[],
            reseat: None,
        },
    })?)
}

/// The `NoProposal` body both of C's Commits carry.
const fn no_proposal() -> GovernanceBody {
    GovernanceBody::NoProposal {
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    }
}

/// The contents of a Commit carrying `body` and one `GroupContextExtensions`
/// proposal.
const fn contents(body: &GovernanceBody) -> CommitContents<'_> {
    CommitContents {
        body: Some(body),
        adds: 0,
        removes: 0,
        group_context_extensions: 1,
    }
}

/// The `MemberJoined` leaf of an Add seating `identifier` as `admin`, which
/// the context leaf authors.
fn seat(identifier: &Identifier, sequence: u64) -> TestResult<Event> {
    leaf(
        EventType::MemberJoined,
        sequence,
        encode_payload(&MembershipChangePayload {
            subject_did: identifier.to_string(),
            role_name: "admin".to_owned(),
        })?,
        Actor::Context([0x11; 32]),
    )
}

/// The positions after C's Commit, sent from `tree`, carrying the whole log
/// of each of `logs`: each is pending, held by staging.
fn advanced(
    logs: &[Identity],
    governance: &GovernanceState,
    tree: &EpochTree,
) -> TestResult<MergedPositions> {
    let advances = logs.iter().map(advance).collect::<TestResult<Vec<_>>>()?;
    let advances: Vec<&[u8]> = advances.iter().map(Vec::as_slice).collect();
    let body = no_proposal();
    let applied = KeyPositions::default().apply_commit(KeyPositionCommit {
        sending_epoch: 1,
        governance,
        tree,
        sender_leaf_index: 1,
        contents: contents(&body),
        advances: &advances,
    })?;
    let events = recorded(applied.derived_leaves())?;
    let owners: Vec<LeafOwner<'_>> = events.iter().map(classify_leaf).collect();
    Ok(applied.merge(KeyPositionMerge {
        leaves: &owners,
        created_tree: tree,
        leaf_changes: LeafChanges {
            committer_leaf_index: 1,
            removed: &[],
            reseat: None,
        },
    })?)
}

/// The governance state in which C joined as `admin`.
fn governance() -> TestResult<GovernanceState> {
    let genesis = GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: Vec::new(),
        ceiling: CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
        ]),
        model: GovernanceModelConfig::Majority {
            voting_window_secs: 3_600,
            min_participation_bps: 5_000,
        },
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: None,
        outlet_policy: OutletRegistrationPolicy::try_new(Vec::new())?,
        node_list: None,
    };
    let joined = leaf(
        EventType::MemberJoined,
        0,
        encode_payload(&MembershipChangePayload {
            subject_did: COMMITTER.to_string(),
            role_name: "admin".to_owned(),
        })?,
        Actor::Context([0x11; 32]),
    )?;
    Ok(GovernanceState::from_leaves(genesis, [&joined])?)
}

/// The `KeyPositionRecorded` leaves of the Commit's derived payloads, which
/// C sends.
fn recorded(derived: &[KeyPositionRecordedPayload]) -> TestResult<Vec<Event>> {
    derived
        .iter()
        .zip(1..)
        .map(|(payload, sequence)| {
            leaf(
                EventType::KeyPositionRecorded,
                sequence,
                payload.encode(),
                Actor::Identity(COMMITTER),
            )
        })
        .collect()
}

fn leaf(
    event_type: EventType,
    sequence: u64,
    payload: EventPayload,
    actor_did: Actor,
) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type,
        actor_did,
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// The `KeyHistoryAdvance` body of `identity`'s whole log.
fn advance(identity: &Identity) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity.units().iter().map(Vec::as_slice).collect();
    let frame = encode_key_event_frame(&identity.identifier, 0, &units)?;
    Ok(KeyHistoryAdvance::encode(&decode_key_event_frame(&frame)?)?)
}
