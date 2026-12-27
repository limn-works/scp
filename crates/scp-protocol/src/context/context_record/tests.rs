//! Tests of the kind-0x11 context records and their assignment lists
//! (`05-contexts.md` §5.16.2, §5.16.3).

use scp_crypto::p256::SIGNATURE_LEN;
use scp_did::Identifier;

use super::*;
use crate::context::host_assignment::AssignmentListField;
use crate::context::submission::MAX_ITEM_BYTES;
use crate::test_kel::{TestResult, point};

/// An assignment of a fixture operator whose identifier is 32 bytes of
/// `operator`, so ascending `operator` stands in ascending order. Its keys
/// decode as points; its signature verifies under nothing, because the
/// codec reads it as bytes.
fn assignment(operator: u8) -> HostAssignment {
    HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: u64::from(operator),
        host_key: point(1),
        host_wrap_key: point(2),
        key_state_head: [operator; 32],
        signature: [0x11; SIGNATURE_LEN],
    }
}

/// `count` ascending assignments, of operators 1 to `count`.
fn ascending(count: u8) -> Vec<HostAssignment> {
    (1..=count).map(assignment).collect()
}

/// `record_type ‖ BE32(count) ‖ assignments`, whatever their number and
/// order.
fn list_item(record_type: u8, count: u32, assignments: &[HostAssignment]) -> Vec<u8> {
    let mut out = vec![record_type];
    out.extend_from_slice(&count.to_be_bytes());
    for assignment in assignments {
        out.extend_from_slice(&assignment.encode());
    }
    out
}

fn decode(bytes: &[u8]) -> Result<ContextRecord, ContextRecordError> {
    ContextRecord::decode(ItemBytes::new(bytes).map_err(ContextRecordError::from)?)
}

fn list(assignments: Vec<HostAssignment>) -> TestResult<AssignmentList> {
    Ok(AssignmentList::new(assignments)?)
}

/// A start record is `0x01 ‖ BE32(m) ‖ m × assignment` and reads back as
/// itself.
///
/// Mutant (run, then restored): `AssignmentList::write` emits the
/// assignments in reverse order; the decoder then refuses them.
#[test]
fn start_record_round_trips() -> TestResult {
    let assignments = ascending(3);
    let record = ContextRecord::Start(list(assignments.clone())?);
    let item = record.encode()?;
    assert_eq!(item.as_slice(), list_item(0x01, 3, &assignments));
    assert_eq!(record.record_type(), RecordType::Start);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// A host-change record is `0x02 ‖ assignment`, 203 bytes, and reads back
/// as itself.
///
/// Mutant (run, then restored): the decoder reads a `BE32(m)` before the
/// assignment.
#[test]
fn host_change_record_round_trips() -> TestResult {
    let record = ContextRecord::HostChange(assignment(7));
    let item = record.encode()?;
    let mut expected = vec![0x02];
    expected.extend_from_slice(&assignment(7).encode());
    assert_eq!(item.as_slice().len(), 203);
    assert_eq!(item.as_slice(), expected);
    assert_eq!(record.record_type(), RecordType::HostChange);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// A move record is `0x03 ‖ BE32(m) ‖ m × assignment` and reads back as
/// itself.
#[test]
fn move_record_round_trips() -> TestResult {
    let assignments = ascending(2);
    let record = ContextRecord::Move(list(assignments.clone())?);
    let item = record.encode()?;
    assert_eq!(item.as_slice(), list_item(0x03, 2, &assignments));
    assert_eq!(record.record_type(), RecordType::Move);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// `move_record_digest` covers `BE32(m)` and each `assignment_digest`, not
/// the assignments' bytes: recomputed here from its §5.16.2 definition.
#[test]
fn move_record_digest_is_its_definition() -> TestResult {
    let genesis_hash = [0x36; 32];
    let assignments = ascending(2);
    let mut preimage = MOVE_RECORD_TAG.to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(&3u64.to_be_bytes());
    preimage.extend_from_slice(&2u32.to_be_bytes());
    for held in &assignments {
        preimage.extend_from_slice(&held.assignment_digest(&genesis_hash));
    }
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(
        move_record_digest(&genesis_hash, 3, &list(assignments)?),
        expected
    );
    Ok(())
}

/// A `record_type` that names no context record is refused.
///
/// Mutant (run, then restored): `TryFrom<u8>` maps an unknown byte to
/// `Start`.
#[test]
fn record_type_rejected() {
    for byte in [0x00, 0x06, 0xff] {
        let item = list_item(byte, 1, &ascending(1));
        assert_eq!(
            decode(&item),
            Err(ContextRecordError::UnknownRecordType(byte)),
            "record_type {byte:#04x}"
        );
    }
    assert_eq!(
        decode(&[]),
        Err(ContextRecordError::Truncated(
            ContextRecordField::RecordType
        ))
    );
}

/// One byte after the body of each record type is refused.
///
/// Mutant (run, then restored): the decoder ignores `remaining()`.
#[test]
fn trailing_byte_rejected_each_record_type() -> TestResult {
    let records = [
        ContextRecord::Start(list(ascending(2))?),
        ContextRecord::HostChange(assignment(4)),
        ContextRecord::Move(list(ascending(2))?),
    ];
    for record in records {
        let mut item = record.encode()?.into_vec();
        item.push(0);
        assert_eq!(
            decode(&item),
            Err(ContextRecordError::TrailingBytes(1)),
            "{:?}",
            record.record_type()
        );
    }
    Ok(())
}

/// A host-change record whose assignment is cut short names the field.
#[test]
fn host_change_record_truncated() {
    let mut item = vec![0x02];
    item.extend_from_slice(&assignment(4).encode()[..201]);
    assert_eq!(
        decode(&item),
        Err(ContextRecordError::Truncated(
            ContextRecordField::HostAssignment
        ))
    );
}

/// Assignments out of ascending operator order are refused through
/// `AssignmentList::new` and through the decoder of each list record.
#[test]
fn assignments_out_of_order_rejected() {
    let descending = vec![assignment(2), assignment(1)];
    assert_eq!(
        AssignmentList::new(descending.clone()),
        Err(AssignmentListError::Order)
    );
    for record_type in [0x01, 0x03] {
        assert_eq!(
            decode(&list_item(record_type, 2, &descending)),
            Err(ContextRecordError::Assignments(AssignmentListError::Order)),
            "record_type {record_type:#04x}"
        );
    }
}

/// One operator twice is refused through `AssignmentList::new` and through
/// the decoder of each list record.
///
/// Mutant (run, then restored): `check_next` accepts an equal neighbour.
#[test]
fn assignment_operator_twice_rejected() {
    let twice = vec![assignment(1), assignment(3), assignment(3)];
    assert_eq!(
        AssignmentList::new(twice.clone()),
        Err(AssignmentListError::DuplicateOperator)
    );
    for record_type in [0x01, 0x03] {
        assert_eq!(
            decode(&list_item(record_type, 3, &twice)),
            Err(ContextRecordError::Assignments(
                AssignmentListError::DuplicateOperator
            )),
            "record_type {record_type:#04x}"
        );
    }
}

/// No assignment is refused through `AssignmentList::new` and through the
/// decoder of each list record; one is accepted.
#[test]
fn assignments_empty_rejected() -> TestResult {
    assert_eq!(
        AssignmentList::new(Vec::new()),
        Err(AssignmentListError::Empty)
    );
    for record_type in [0x01, 0x03] {
        assert_eq!(
            decode(&list_item(record_type, 0, &[])),
            Err(ContextRecordError::Assignments(AssignmentListError::Empty)),
            "record_type {record_type:#04x}"
        );
        let one = list_item(record_type, 1, &ascending(1));
        assert_eq!(decode(&one)?.encode()?.as_slice(), one);
    }
    assert_eq!(AssignmentList::new(ascending(1))?.as_slice().len(), 1);
    Ok(())
}

/// Table 3.1, `m` against `MAX_OPERATORS`: 15 and 16 accepted, 17 refused
/// as `TooMany(17)` through `new`, and through the decoder with only the
/// count present, so no assignment byte is read; `u32::MAX` too.
#[test]
fn assignment_count_at_max_operators() -> TestResult {
    for count in [15u8, 16] {
        let assignments = ascending(count);
        assert_eq!(
            AssignmentList::new(assignments.clone())?.as_slice(),
            &assignments[..]
        );
        for record_type in [0x01, 0x03] {
            let item = list_item(record_type, u32::from(count), &assignments);
            assert_eq!(decode(&item)?.encode()?.as_slice(), item, "m = {count}");
        }
    }
    assert_eq!(
        AssignmentList::new(ascending(17)),
        Err(AssignmentListError::TooMany(17))
    );
    for count in [17, u32::MAX] {
        for record_type in [0x01, 0x03] {
            assert_eq!(
                decode(&list_item(record_type, count, &[])),
                Err(ContextRecordError::Assignments(
                    AssignmentListError::TooMany(count)
                )),
                "m = {count}"
            );
        }
    }
    Ok(())
}

/// A list cut inside its count or inside an assignment names the field.
#[test]
fn assignment_list_truncated() {
    assert_eq!(
        decode(&[0x01, 0, 0]),
        Err(ContextRecordError::Assignments(
            AssignmentListError::Truncated(AssignmentListField::Count)
        ))
    );
    let item = list_item(0x03, 2, &ascending(2));
    assert_eq!(
        decode(&item[..item.len() - 1]),
        Err(ContextRecordError::Assignments(
            AssignmentListError::Truncated(AssignmentListField::Assignment)
        ))
    );
}

/// Table 3.2, whole item: a zeroed item one under and at `MAX_ITEM_BYTES`
/// reaches the decoder and is refused for its `record_type`; one past the
/// bound is no item. One zeroed allocation, sliced at each length.
#[test]
fn context_record_item_over_max_item_bytes_rejected() {
    let zeros = vec![0u8; MAX_ITEM_BYTES + 1];
    for len in [MAX_ITEM_BYTES - 1, MAX_ITEM_BYTES] {
        assert_eq!(
            decode(&zeros[..len]),
            Err(ContextRecordError::UnknownRecordType(0)),
            "len {len}"
        );
    }
    assert_eq!(
        ItemBytes::new(&zeros).err(),
        Some(ItemTooLong(MAX_ITEM_BYTES + 1))
    );
}
