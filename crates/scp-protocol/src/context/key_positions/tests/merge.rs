//! The merge of a Commit's key-position effects: the leaf half of step 1.6
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1), and the two owners
//! of `MemberJoined` and `MemberReset` (§9.7.1, "What an Add or reset
//! re-add of X records"; RCTX-062 criterion 9).

use scp_event_log::leaf::Event;
use scp_event_log::payload::KeyPositionRecordedPayload;
use scp_event_log::{EventPayload, EventType};

use super::super::KeyMergeError;
use super::{
    Commit, Receivers, TestResult, committer, context_leaf, every_event_type, genesis, identity_x,
    member, membership_leaf, recorded, recorded_leaf, tail,
};
use crate::context::governance::state::GovernanceState;
use crate::context::leaf_owner::{LeafOwner, classify_leaf};

/// A Commit carrying an advance for X, X holding a leaf.
fn advancing() -> TestResult<(Commit, scp_did::Identifier)> {
    let x = identity_x(2)?;
    Ok((
        Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]),
        x.identifier,
    ))
}

/// Beside an advance, every leaf type other than `KeyPositionRecorded` is
/// refused, each naming its type, and the Commit with only its derived
/// `KeyPositionRecorded` leaves is accepted. The types come from
/// [`every_event_type`], so a new variant is tested here once it compiles.
#[test]
fn only_key_position_recorded_rides_beside_an_advance() -> TestResult {
    let (commit, _) = advancing()?;
    for other in every_event_type() {
        if other == EventType::KeyPositionRecorded {
            Receivers::new()?.commit(&commit)?;
            continue;
        }
        let leaves = move |derived: &[KeyPositionRecordedPayload], committer| {
            let mut leaves = recorded(derived, committer)?;
            leaves.push(context_leaf(other, 9, EventPayload { data: vec![0xC0] })?);
            Ok(leaves)
        };
        let mut receivers = Receivers::new()?;
        assert_eq!(
            receivers.refuse_merge(&commit, &leaves)?,
            KeyMergeError::ForeignLeaf { event_type: other },
            "{other:?}"
        );
    }
    Ok(())
}

/// `classify_leaf` gives a leaf both owners, the governance state and
/// seating, exactly when its type is `MemberJoined` or `MemberReset`, over
/// every type [`every_event_type`] lists.
#[test]
fn only_joined_and_reset_seat() -> TestResult {
    for event_type in every_event_type() {
        let leaf = context_leaf(event_type, 1, EventPayload { data: vec![0xC0] })?;
        assert_eq!(
            matches!(classify_leaf(&leaf), LeafOwner::GovernanceAndSeat { .. }),
            matches!(event_type, EventType::MemberJoined | EventType::MemberReset),
            "{event_type:?}"
        );
    }
    Ok(())
}

/// A received leaf whose payload is not the derived payload is refused, and
/// so is one whose `actor_did` is not the committer.
#[test]
fn a_leaf_with_another_payload_or_another_actor_is_refused() -> TestResult {
    let (commit, _) = advancing()?;
    let mut receivers = Receivers::new()?;
    let other_payload = |derived: &[KeyPositionRecordedPayload], committer| {
        let [payload] = derived else {
            return Err("one derived leaf".into());
        };
        let mut data = payload.encode().data;
        let last = data.last_mut().ok_or("a payload")?;
        *last ^= 0x01;
        Ok(vec![recorded_leaf(EventPayload { data }, committer, 1)?])
    };
    assert_eq!(
        receivers.refuse_merge(&commit, &other_payload)?,
        KeyMergeError::LeafMismatch { index: 0 }
    );
    let other_actor = |derived: &[KeyPositionRecordedPayload], _| {
        let [payload] = derived else {
            return Err("one derived leaf".into());
        };
        Ok(vec![recorded_leaf(payload.encode(), member(0x99), 1)?])
    };
    assert_eq!(
        receivers.refuse_merge(&commit, &other_actor)?,
        KeyMergeError::ActorMismatch { index: 0 }
    );
    Ok(())
}

/// A Commit with no advance derives no leaf, so it carries no
/// `KeyPositionRecorded` leaf; its other leaves are not the key positions'.
#[test]
fn a_commit_without_an_advance_carries_no_key_position_leaf() -> TestResult {
    let (staging, x) = advancing()?;
    let mut receivers = Receivers::new()?;
    let derived = receivers.commit(&staging)?;
    let commit = receivers.next_commit();
    let replayed = move |_: &[KeyPositionRecordedPayload], committer| recorded(&derived, committer);
    assert_eq!(
        receivers.refuse_merge(&commit, &replayed)?,
        KeyMergeError::LeafCount {
            derived: 0,
            received: 1,
        }
    );
    let token = |_: &[KeyPositionRecordedPayload], _| {
        Ok(vec![context_leaf(
            EventType::TokenRevoked,
            1,
            EventPayload { data: vec![0xC0] },
        )?])
    };
    let before = receivers.position(&x)?;
    receivers
        .run(&commit, &token)?
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(receivers.position(&x)?, before);
    Ok(())
}

/// The log of a staging and an Add: X's staging `KeyPositionRecorded` leaf,
/// then X's `MemberJoined` leaf. The merge of the second Commit clears X's
/// staging, and `GovernanceState::from_leaves` over the same two leaves
/// makes X a member: both states fold the `MemberJoined` leaf.
#[test]
fn a_member_joined_leaf_changes_both_states() -> TestResult {
    let (staging, x) = advancing()?;
    let staging = Commit {
        holders: Vec::new(),
        ..staging
    };
    let mut receivers = Receivers::new()?;
    let derived = receivers.commit(&staging)?;
    assert!(receivers.position(&x)?.staging().is_some());
    let joined = membership_leaf(EventType::MemberJoined, 2, &x, "plain")?;
    let commit = receivers.seat_commit(&x);
    let add = {
        let joined = joined.clone();
        move |_: &[KeyPositionRecordedPayload], _| Ok(vec![joined.clone()])
    };
    receivers
        .run(&commit, &add)?
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(receivers.position(&x)?.staging(), None);

    let mut log: Vec<Event> = recorded(&derived, committer())?;
    log.push(joined);
    let state = GovernanceState::from_leaves(genesis()?, &log)?;
    assert!(state.members().contains_key(&x.to_string()));
    Ok(())
}
