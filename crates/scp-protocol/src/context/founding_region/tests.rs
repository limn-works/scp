//! Tests of the founding region's baseline fields (`05-contexts.md`
//! §5.16.6, "Founding region").
//!
//! Vector 101's key-state heads are fixtures that no key-event log holds,
//! so the vector test feeds Vector 122's key positions to the derivation
//! below the log read; the log read is tested on `test_kel` identities.

use scp_event_log::payload::HeadPair;

use super::*;
use crate::context::baseline::ReceivedBaselineFrame;
use crate::context::key_positions::FoundingPosition;
use crate::context::params::{GenesisParams, VECTOR_111_C};
use crate::context::test_fixtures::{
    TestOperator, signed_genesis, spec_bytes, two_operators, vector_101_genesis_hash,
};
use crate::test_kel::TestResult;

/// Vector 122's baseline frame at position 2.
fn vector_122_frame() -> TestResult<ReceivedBaselineFrame> {
    Ok(ReceivedBaselineFrame::decode(
        vector_101_genesis_hash()?,
        &spec_bytes("baseline frame, position 2 (3061 bytes):")?,
    )?)
}

/// The founding positions a `key_positions` field lists: each element's
/// identifier, its one head pair and its `recovered_at`.
fn positions_in(key_positions: &[u8]) -> TestResult<Vec<FoundingPosition>> {
    let elements: Vec<serde_json::Value> = serde_json::from_slice(key_positions)?;
    elements
        .iter()
        .map(|element| {
            let identifier = element[0].as_str().ok_or("an identifier")?.parse()?;
            let pair = &element[1][0];
            let digest: [u8; 32] = hex::decode(pair[1].as_str().ok_or("a digest")?)?
                .try_into()
                .map_err(|_| "a digest is 32 bytes")?;
            assert!(element[6].is_null(), "Vector 111 records no recovery");
            Ok(FoundingPosition {
                identifier,
                head: HeadPair {
                    seq: pair[0].as_u64().ok_or("a sequence")?,
                    event_digest: digest,
                },
                recovered_at: None,
            })
        })
        .collect()
}

/// Every one of Vector 122's nine position-2 fields is the one the
/// founding region derives from Vector 101's genesis record, Vector 111's
/// `c`, the start record's assignments and the operators' key positions:
/// the governance state after the four founding leaves, the genesis
/// policies, `null`, `[]`, the assignments and the genesis operator set.
#[test]
fn founding_region_fields_match_vector_122_baseline() -> TestResult {
    let frame = vector_122_frame()?;
    let expected = frame.body().fields();
    let genesis = GenesisRecord::decode(
        &expected.genesis_record,
        GenesisParams::from_wire(VECTOR_111_C.as_bytes().to_vec())?,
    )?;
    let positions = positions_in(&expected.key_positions)?;
    assert_eq!(positions.len(), 2);
    let derived = region_fields(&genesis, &expected.host_assignments, &positions)?;
    assert_eq!(&derived, expected);
    assert_eq!(derived.field_hashes(), frame.body().field_hashes());
    Ok(())
}

/// [`signed_genesis`] of `ops` at threshold 1.
fn genesis_of(
    ops: &[TestOperator; 2],
    edit: impl FnOnce(&mut crate::context::params::ContextParams),
) -> TestResult<GenesisRecord> {
    signed_genesis(ops, 1, edit)
}

fn start_of(ops: &[TestOperator; 2], genesis: &GenesisRecord) -> TestResult<AssignmentList> {
    let genesis_hash = genesis.genesis_hash();
    Ok(AssignmentList::new(
        ops.iter()
            .map(|op| op.assignment(&genesis_hash, 0))
            .collect::<TestResult<Vec<_>>>()?,
    )?)
}

fn states_of(ops: &[TestOperator; 2]) -> TestResult<OperatorStates> {
    Ok(OperatorStates::new(
        ops.iter()
            .map(TestOperator::state)
            .collect::<TestResult<Vec<_>>>()?,
    )?)
}

/// The logs' read: each operator's key position names the event at its
/// genesis `key_state_head`, at that event's sequence, whatever events the
/// log adds after it; and the governance state lists each genesis operator
/// under its genesis role.
#[test]
fn founding_positions_read_each_operator_at_its_genesis_head() -> TestResult {
    let mut ops = two_operators(0x30, 0x40)?;
    let genesis = genesis_of(&ops, |_| {})?;
    let start = start_of(&ops, &genesis)?;
    let heads: Vec<(u64, [u8; 32])> = ops
        .iter()
        .map(|op| Ok((op.state()?.head_sequence(), op.id.head)))
        .collect::<TestResult<_>>()?;
    ops[0].id = ops[0].id.clone().rotate(0x3a)?;
    let fields = founding_region_fields(FoundingRegionInput {
        genesis: &genesis,
        start: &start,
        operator_states: &states_of(&ops)?,
    })?;
    let positions: Vec<FoundingPosition> = ops
        .iter()
        .zip(&heads)
        .map(|(op, (seq, digest))| FoundingPosition {
            identifier: op.operator(),
            head: HeadPair {
                seq: *seq,
                event_digest: *digest,
            },
            recovered_at: None,
        })
        .collect();
    assert_eq!(
        fields.key_positions,
        crate::context::key_positions::founding_positions_form(&positions)
            .map_err(|(field, value)| format!("{field:?} {value}"))?
    );
    assert_eq!(fields.genesis_record, genesis.encode());
    assert_eq!(fields.host_assignments, start);
    assert_eq!(fields.operator_set, *genesis.operator_set());
    assert_eq!(fields.open_proposals, b"[]");
    assert_eq!(fields.economic_policy, b"null");
    for op in &ops {
        assert!(fields.governance_state.is_member(&op.operator()));
    }
    Ok(())
}

/// An operator whose genesis head follows a `RootRecovery` has
/// `recovered_at` `[1, seq, digest]` of that recovery, and a recovery after
/// its genesis head is not named.
#[test]
fn founding_position_names_the_recovery_at_or_below_the_genesis_head() -> TestResult {
    let mut ops = two_operators(0x50, 0x60)?;
    let index = 0;
    ops[index].id = ops[index].id.clone().recover(0x5a, Some(0x5b), 0x5c)?;
    ops[index].active = 0x5b;
    let state = ops[index].state()?;
    let recovery = (state.head_sequence(), ops[index].id.head);
    let genesis = genesis_of(&ops, |_| {})?;
    let start = start_of(&ops, &genesis)?;
    ops[index].id = ops[index].id.clone().recover(0x5d, None, 0x5e)?;
    let later = ops[index].id.head;
    let fields = founding_region_fields(FoundingRegionInput {
        genesis: &genesis,
        start: &start,
        operator_states: &states_of(&ops)?,
    })?;
    let (seq, digest) = (recovery.0, hex::encode(recovery.1));
    let text = String::from_utf8(fields.key_positions)?;
    let element = format!("[[{seq},\"{digest}\"]],null,[],null,null,[1,{seq},\"{digest}\"],null]");
    assert_eq!(text.matches(&element).count(), 1, "{text}");
    assert!(!text.contains(&hex::encode(later)), "{text}");
    assert_eq!(text.matches("null,null,null,null]").count(), 1, "{text}");
    Ok(())
}

/// A genesis operator whose key state is not held, or whose genesis head
/// is not on its held log, is refused.
#[test]
fn founding_region_refuses_a_missing_state_or_a_head_off_the_log() -> TestResult {
    let ops = two_operators(0x70, 0x80)?;
    let genesis = genesis_of(&ops, |_| {})?;
    let start = start_of(&ops, &genesis)?;
    let one = OperatorStates::new(vec![ops[0].state()?])?;
    assert!(matches!(
        founding_region_fields(FoundingRegionInput {
            genesis: &genesis,
            start: &start,
            operator_states: &one,
        }),
        Err(FoundingRegionError::MissingState { operator }) if operator == ops[1].operator()
    ));
    let root = ops[1].active - 1;
    let mut lagging = ops[1].clone();
    lagging.id = crate::test_kel::incept(root, root + 1, root + 2)?;
    assert_eq!(lagging.operator(), ops[1].operator());
    assert_ne!(lagging.id.head, ops[1].id.head);
    let states = OperatorStates::new(vec![ops[0].state()?, lagging.state()?])?;
    assert!(matches!(
        founding_region_fields(FoundingRegionInput {
            genesis: &genesis,
            start: &start,
            operator_states: &states,
        }),
        Err(FoundingRegionError::HeadNotOnLog { operator }) if operator == ops[1].operator()
    ));
    Ok(())
}

/// A context with a TTL has `ttl_deadline` `created_at_secs` plus `ttl` in
/// its founding governance state.
#[test]
fn founding_governance_state_carries_the_ttl_deadline() -> TestResult {
    let ops = two_operators(0xa0, 0xb0)?;
    let genesis = genesis_of(&ops, |params| {
        params.ttl = Some(std::time::Duration::from_secs(3_600));
    })?;
    let start = start_of(&ops, &genesis)?;
    let fields = founding_region_fields(FoundingRegionInput {
        genesis: &genesis,
        start: &start,
        operator_states: &states_of(&ops)?,
    })?;
    assert_eq!(fields.governance_state.ttl_deadline(), Some(1_700_003_600));
    Ok(())
}
