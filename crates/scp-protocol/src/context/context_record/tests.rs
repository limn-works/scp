//! Tests of the kind-0x11 context records and their assignment lists
//! (`05-contexts.md` §5.16.2, §5.16.3).

use scp_did::Identifier;

use super::*;
use crate::context::host_assignment::{AssignmentListField, HOST_ASSIGNMENT_LEN};
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::unchecked_signature;
use crate::test_kel::TestResult;

/// An assignment of a fixture operator whose identifier is 32 bytes of
/// `operator`, so ascending `operator` stands in ascending order. Its key
/// ids name fixture keys; its signature verifies under nothing, because
/// the codec reads it as bytes.
fn assignment(operator: u8) -> TestResult<HostAssignment> {
    Ok(HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: u64::from(operator),
        host_key_id: [0x01; 32],
        host_wrap_key_id: [0x02; 32],
        key_state_head: [operator; 32],
        signature: unchecked_signature()?,
    })
}

/// `count` ascending assignments, of operators 1 to `count`.
fn ascending(count: u8) -> TestResult<Vec<HostAssignment>> {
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
    let assignments = ascending(3)?;
    let record = ContextRecord::Start(list(assignments.clone())?);
    let item = record.encode()?;
    assert_eq!(item.as_slice(), list_item(0x01, 3, &assignments));
    assert_eq!(record.record_type(), RecordType::Start);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// A host-change record is `0x02 ‖ assignment`, 4,869 bytes, and reads back
/// as itself.
///
/// Mutant (run, then restored): the decoder reads a `BE32(m)` before the
/// assignment.
#[test]
fn host_change_record_round_trips() -> TestResult {
    let record = ContextRecord::HostChange(assignment(7)?);
    let item = record.encode()?;
    let mut expected = vec![0x02];
    expected.extend_from_slice(&assignment(7)?.encode());
    assert_eq!(item.as_slice().len(), 1 + HOST_ASSIGNMENT_LEN);
    assert_eq!(HOST_ASSIGNMENT_LEN, 4868);
    assert_eq!(item.as_slice(), expected);
    assert_eq!(record.record_type(), RecordType::HostChange);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// A move record is `0x03 ‖ BE32(m) ‖ m × assignment` and reads back as
/// itself.
#[test]
fn move_record_round_trips() -> TestResult {
    let assignments = ascending(2)?;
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
    let assignments = ascending(2)?;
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
fn record_type_rejected() -> TestResult {
    for byte in [0x00, 0x06, 0xff] {
        let item = list_item(byte, 1, &ascending(1)?);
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
    Ok(())
}

/// One byte after the body of each record type is refused.
///
/// Mutant (run, then restored): the decoder ignores `remaining()`.
#[test]
fn trailing_byte_rejected_each_record_type() -> TestResult {
    let records = [
        ContextRecord::Start(list(ascending(2)?)?),
        ContextRecord::HostChange(assignment(4)?),
        ContextRecord::Move(list(ascending(2)?)?),
        ContextRecord::Baseline(Box::new(crate::context::baseline::tests::body()?)),
        ContextRecord::Phase(phase_body(PhasePayload::Commit)),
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
fn host_change_record_truncated() -> TestResult {
    let mut item = vec![0x02];
    item.extend_from_slice(&assignment(4)?.encode()[..HOST_ASSIGNMENT_LEN - 1]);
    assert_eq!(
        decode(&item),
        Err(ContextRecordError::Truncated(
            ContextRecordField::HostAssignment
        ))
    );
    Ok(())
}

/// Assignments out of ascending operator order are refused through
/// `AssignmentList::new` and through the decoder of each list record.
#[test]
fn assignments_out_of_order_rejected() -> TestResult {
    let descending = vec![assignment(2)?, assignment(1)?];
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
    Ok(())
}

/// One operator twice is refused through `AssignmentList::new` and through
/// the decoder of each list record.
///
/// Mutant (run, then restored): `check_next` accepts an equal neighbour.
#[test]
fn assignment_operator_twice_rejected() -> TestResult {
    let twice = vec![assignment(1)?, assignment(3)?, assignment(3)?];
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
    Ok(())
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
        let one = list_item(record_type, 1, &ascending(1)?);
        assert_eq!(decode(&one)?.encode()?.as_slice(), one);
    }
    assert_eq!(AssignmentList::new(ascending(1)?)?.as_slice().len(), 1);
    Ok(())
}

/// Table 3.1, `m` against `MAX_OPERATORS`: 7 and 8 accepted, 9 refused
/// as `TooMany(9)` through `new`, and through the decoder with only the
/// count present, so no assignment byte is read; `u32::MAX` too.
#[test]
fn assignment_count_at_max_operators() -> TestResult {
    for count in [7u8, 8] {
        let assignments = ascending(count)?;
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
        AssignmentList::new(ascending(9)?),
        Err(AssignmentListError::TooMany(9))
    );
    for count in [9, u32::MAX] {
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
fn assignment_list_truncated() -> TestResult {
    assert_eq!(
        decode(&[0x01, 0, 0]),
        Err(ContextRecordError::Assignments(
            AssignmentListError::Truncated(AssignmentListField::Count)
        ))
    );
    let item = list_item(0x03, 2, &ascending(2)?);
    assert_eq!(
        decode(&item[..item.len() - 1]),
        Err(ContextRecordError::Assignments(
            AssignmentListError::Truncated(AssignmentListField::Assignment)
        ))
    );
    Ok(())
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

/// A phase body of fixed fields around `payload`.
fn phase_body(payload: PhasePayload) -> PhaseBody {
    PhaseBody {
        saga_id: [0x5a; 32],
        to_genesis_hash: [0x70; 32],
        from_position: 41,
        from_entry_digest: [0xe4; 32],
        previous_phase_digest: [0x9d; 32],
        payload,
    }
}

/// One payload of each phase: a 3-byte envelope, nothing, nothing, a
/// 5-byte receipt and reason 0x0102.
fn each_phase() -> [PhasePayload; 5] {
    [
        PhasePayload::Prepare {
            envelope: vec![0xe1, 0xe2, 0xe3],
        },
        PhasePayload::Prepared,
        PhasePayload::Commit,
        PhasePayload::Committed {
            receipt: vec![0xc1, 0xc2, 0xc3, 0xc4, 0xc5],
        },
        PhasePayload::Abort { reason: 0x0102 },
    ]
}

/// `0x05 ‖ phase_body` with `phase` and `payload` written as given, whether
/// or not they agree.
fn phase_item(phase: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut out = vec![0x05];
    out.extend_from_slice(&[0x5a; 32]);
    out.push(phase);
    out.extend_from_slice(&[0x70; 32]);
    out.extend_from_slice(&41u64.to_be_bytes());
    out.extend_from_slice(&[0xe4; 32]);
    out.extend_from_slice(&[0x9d; 32]);
    out.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Each phase byte's record is `0x05 ‖ phase_body` and reads back as
/// itself; an Abort carries its reason as `BE16`.
///
/// Mutant (run, then restored): an Abort writes its reason as `BE32`.
#[test]
fn phase_record_round_trips_each_phase() -> TestResult {
    for (payload, (phase, bytes)) in each_phase().into_iter().zip([
        (0x01, vec![0xe1, 0xe2, 0xe3]),
        (0x02, Vec::new()),
        (0x03, Vec::new()),
        (0x04, vec![0xc1, 0xc2, 0xc3, 0xc4, 0xc5]),
        (0x05, vec![0x01, 0x02]),
    ]) {
        assert_eq!(payload.phase().byte(), phase);
        let record = ContextRecord::Phase(phase_body(payload));
        let item = record.encode()?;
        assert_eq!(
            item.as_slice(),
            phase_item(phase, &bytes)?,
            "phase {phase:#04x}"
        );
        assert_eq!(item.as_slice().len(), 1 + PHASE_HEADER_LEN + bytes.len());
        assert_eq!(record.record_type(), RecordType::Phase);
        assert_eq!(
            ContextRecord::decode(item.as_item())?,
            record,
            "phase {phase:#04x}"
        );
    }
    Ok(())
}

/// `phase_digest` is its §5.16.3 definition for each phase: the payload
/// enters as `SHA-256(payload)`, and `from_genesis_hash`, which the body
/// does not carry, enters after `BE8(phase)`.
#[test]
fn phase_digest_is_its_definition() {
    let from_genesis_hash = [0x36; 32];
    for payload in each_phase() {
        let body = phase_body(payload);
        let mut preimage = SAGA_PHASE_TAG.to_vec();
        preimage.extend_from_slice(&body.saga_id);
        preimage.push(body.payload.phase().byte());
        preimage.extend_from_slice(&from_genesis_hash);
        preimage.extend_from_slice(&body.to_genesis_hash);
        preimage.extend_from_slice(&body.from_position.to_be_bytes());
        preimage.extend_from_slice(&body.from_entry_digest);
        preimage.extend_from_slice(&body.previous_phase_digest);
        preimage.extend_from_slice(&Sha256::digest(body.payload.bytes()));
        let expected: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(body.phase_digest(&from_genesis_hash), expected);
        assert_ne!(body.phase_digest(&[0x37; 32]), expected);
    }
}

/// A `phase` that names no saga phase is refused.
///
/// Mutant (run, then restored): an unknown phase decodes as Abort.
#[test]
fn phase_rejected() -> TestResult {
    for phase in [0x00, 0x06] {
        assert_eq!(
            decode(&phase_item(phase, &[0x01, 0x02])?),
            Err(ContextRecordError::UnknownPhase(phase)),
            "phase {phase:#04x}"
        );
    }
    Ok(())
}

/// Table 3.1, Prepared: an empty payload is accepted, one byte refused.
/// The writer cannot express the refusal: `PhasePayload::Prepared` holds no
/// bytes.
#[test]
fn prepared_with_payload_rejected() -> TestResult {
    let empty = phase_item(0x02, &[])?;
    assert_eq!(decode(&empty)?.encode()?.as_slice(), empty);
    assert_eq!(
        decode(&phase_item(0x02, &[0])?),
        Err(ContextRecordError::PayloadForPhase {
            phase: SagaPhase::Prepared,
            len: 1
        })
    );
    Ok(())
}

/// Table 3.1, Commit: an empty payload is accepted, one byte refused.
///
/// Mutant (run, then restored): the reader skips the shape check for
/// Commit.
#[test]
fn commit_with_payload_rejected() -> TestResult {
    let empty = phase_item(0x03, &[])?;
    assert_eq!(decode(&empty)?.encode()?.as_slice(), empty);
    assert_eq!(
        decode(&phase_item(0x03, &[0])?),
        Err(ContextRecordError::PayloadForPhase {
            phase: SagaPhase::Commit,
            len: 1
        })
    );
    Ok(())
}

/// Table 3.1, Abort: a payload of 2 bytes is accepted; 0, 1 and 3 bytes
/// are refused before any payload byte is read.
#[test]
fn abort_payload_not_two_bytes_rejected() -> TestResult {
    let two = phase_item(0x05, &[0x00, 0x07])?;
    assert_eq!(
        decode(&two)?,
        ContextRecord::Phase(phase_body(PhasePayload::Abort { reason: 7 }))
    );
    for len in [0u32, 1, 3] {
        let mut item = phase_item(0x05, &[])?;
        let at = item.len() - 4;
        item[at..].copy_from_slice(&len.to_be_bytes());
        assert_eq!(
            decode(&item),
            Err(ContextRecordError::PayloadForPhase {
                phase: SagaPhase::Abort,
                len
            }),
            "len {len}"
        );
    }
    Ok(())
}

/// A phase record cut inside each field names that field.
#[test]
fn phase_record_truncated_in_each_field() -> TestResult {
    let item = phase_item(0x01, &[0xe1, 0xe2])?;
    for (len, field) in [
        (1, ContextRecordField::SagaId),
        (33, ContextRecordField::Phase),
        (34, ContextRecordField::ToGenesisHash),
        (66, ContextRecordField::FromPosition),
        (74, ContextRecordField::FromEntryDigest),
        (106, ContextRecordField::PreviousPhaseDigest),
        (138, ContextRecordField::PayloadLength),
        (143, ContextRecordField::Payload),
    ] {
        assert_eq!(
            decode(&item[..len]),
            Err(ContextRecordError::Truncated(field)),
            "{len}"
        );
    }
    Ok(())
}

/// Table 3.2, phase payload prefix: a Prepare header whose `BE32(len)` is
/// one under, at and one past `MAX_ITEM_BYTES`, over 10 bytes. Past the
/// bound is refused as too long before any payload byte is read; at and
/// under, the payload is cut short.
///
/// Mutant (run, then restored): the prefix check removed, so `MAX + 1`
/// reads as `Truncated(Payload)`.
#[test]
fn phase_payload_length_checked_before_read() -> TestResult {
    for (len, expected) in [
        (
            MAX_ITEM_BYTES - 1,
            ContextRecordError::Truncated(ContextRecordField::Payload),
        ),
        (
            MAX_ITEM_BYTES,
            ContextRecordError::Truncated(ContextRecordField::Payload),
        ),
        (
            MAX_ITEM_BYTES + 1,
            ContextRecordError::TooLong(MAX_ITEM_BYTES + 1),
        ),
    ] {
        let mut item = phase_item(0x01, &[])?;
        let at = item.len() - 4;
        item[at..].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
        item.extend_from_slice(&[0u8; 10]);
        assert_eq!(item.len(), 1 + PHASE_HEADER_LEN + 10);
        assert_eq!(decode(&item), Err(expected), "len(payload) {len}");
    }
    Ok(())
}

/// Table 3.2, phase encoder: a Prepare whose envelope makes the item one
/// under and at `MAX_ITEM_BYTES` encodes to an item of that length; one
/// past is refused. One envelope allocation, truncated in place.
///
/// Mutant (run, then restored): `encode` counts the item one byte long,
/// so the item of exactly `MAX_ITEM_BYTES` is refused. The refusal past the
/// bound is checked twice, by `ItemBuf::output` before allocation
/// (`phase_record_encode_refuses_before_allocating`) and by `ItemBuf::new`.
#[test]
fn phase_encode_over_max_item_bytes_refused_before_allocation() {
    let mut record = ContextRecord::Phase(phase_body(PhasePayload::Prepare {
        envelope: vec![0u8; MAX_ITEM_BYTES + 1 - 1 - PHASE_HEADER_LEN],
    }));
    assert_eq!(
        record
            .encode()
            .map(ItemBuf::into_vec)
            .map(|item| item.len()),
        Err(ContextRecordError::TooLong(MAX_ITEM_BYTES + 1))
    );
    for len in [MAX_ITEM_BYTES, MAX_ITEM_BYTES - 1] {
        if let ContextRecord::Phase(PhaseBody {
            payload: PhasePayload::Prepare { envelope },
            ..
        }) = &mut record
        {
            envelope.truncate(len - 1 - PHASE_HEADER_LEN);
        }
        assert_eq!(
            record.encode().map(|item| item.as_slice().len()),
            Ok(len),
            "item {len}"
        );
    }
}
