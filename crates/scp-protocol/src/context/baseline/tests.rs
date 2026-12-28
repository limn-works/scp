//! Tests of the baseline body, `baseline_digest` and the signed baseline
//! (`05-contexts.md` §5.16.6 "Join bundle").

use scp_crypto::composite::CompositeSigningKey;
use scp_did::Identifier;

use super::*;
use crate::context::chain::RECORD_SIG_LEN;
use crate::context::context_record::{ContextRecord, ContextRecordError};
use crate::context::governance::state::{GenesisGovernance, GovernanceState};
use crate::context::host_assignment::HostAssignment;
use crate::context::params::ContextParams;
use crate::context::submission::{ItemBytes, MAX_ITEM_BYTES};
use crate::context::test_fixtures::{
    assigned_signers, spec_block, unchecked_signature, vector_101_genesis_hash,
};
use crate::node::governed_list::NodeList;
use crate::test_kel::TestResult;

/// The nine body fields, in order.
const FIELDS: [BaselineField; 9] = [
    BaselineField::GenesisRecord,
    BaselineField::GovernanceState,
    BaselineField::GovernancePolicy,
    BaselineField::CapabilityCeiling,
    BaselineField::EconomicPolicy,
    BaselineField::KeyPositions,
    BaselineField::OpenProposals,
    BaselineField::HostAssignments,
    BaselineField::OperatorSet,
];

const P_ADD: u64 = 2;
const ENTRY_DIGEST: [u8; 32] = [0xe2; 32];

/// Vector 111's governance state value, read from spec 25.
fn governance_state() -> TestResult<GovernanceStateValue> {
    Ok(GovernanceStateValue::decode(
        spec_block("governance_state:")?.as_bytes(),
    )?)
}

/// Two operators' assignments in Vector 101's context, their host keys,
/// and the operator set of the two, threshold 2, the second the leaf
/// operator.
fn operators() -> TestResult<([(HostAssignment, CompositeSigningKey); 2], OperatorSet)> {
    let signers = assigned_signers(&vector_101_genesis_hash()?)?;
    let set = OperatorSet::new(
        2,
        &[signers[0].0.operator, signers[1].0.operator],
        signers[1].0.operator,
    )?;
    Ok((signers, set))
}

/// Fields whose six byte fields are distinct short strings.
///
/// Composite signing is randomized, so two calls would carry two different
/// assignment signatures and two different bodies. The body codec and the
/// frame writer read an assignment's operator and host key, never its
/// signature, so each assignment here carries the fixed
/// [`unchecked_signature`] and every call returns the same fields.
fn fields() -> TestResult<BaselineFields> {
    let (signers, operator_set) = operators()?;
    let fixed = |assignment: &HostAssignment| -> TestResult<HostAssignment> {
        Ok(HostAssignment {
            signature: unchecked_signature()?,
            ..assignment.clone()
        })
    };
    Ok(BaselineFields {
        genesis_record: b"genesis record".to_vec(),
        governance_state: governance_state()?,
        governance_policy: b"{\"policy\":1}".to_vec(),
        capability_ceiling: b"[\"messages:read\"]".to_vec(),
        economic_policy: b"null".to_vec(),
        key_positions: b"{\"positions\":[]}".to_vec(),
        open_proposals: b"[]".to_vec(),
        host_assignments: AssignmentList::new(vec![fixed(&signers[0].0)?, fixed(&signers[1].0)?])?,
        operator_set,
    })
}

fn body_of(fields: BaselineFields) -> Result<BaselineBody, BaselineError> {
    BaselineBody::new(BaselineBodyConfig {
        p_add: P_ADD,
        entry_digest: ENTRY_DIGEST,
        fields,
    })
}

/// A body of `fields()`, for the record tests too.
pub(crate) fn body() -> TestResult<BaselineBody> {
    Ok(body_of(fields()?)?)
}

/// `BE64(P_ADD) ‖ ENTRY_DIGEST ‖ BE32(count) ‖ each field length-prefixed`,
/// whatever the fields hold.
fn raw_body(count: u32, fields: &[&[u8]]) -> TestResult<Vec<u8>> {
    let mut out = P_ADD.to_be_bytes().to_vec();
    out.extend_from_slice(&ENTRY_DIGEST);
    out.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        out.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// The nine fields' bytes of `fields()`.
fn field_bytes() -> TestResult<Vec<Vec<u8>>> {
    Ok(fields()?.bytes().iter().map(|f| f.to_vec()).collect())
}

/// `raw_body` of `fields()` with field `at` replaced by `value`.
fn body_with(at: usize, value: &[u8]) -> TestResult<Vec<u8>> {
    let mut fields = field_bytes()?;
    fields[at] = value.to_vec();
    raw_body(9, &fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

/// A body read both ways it reaches a reader: alone, and as a 0x04 record.
fn decode_both(bytes: &[u8]) -> Result<BaselineBody, BaselineError> {
    let body = BaselineBody::decode(bytes);
    let mut item = vec![0x04];
    item.extend_from_slice(bytes);
    let record = ItemBytes::new(&item)
        .map_err(|error| BaselineError::TooLong(error.0))
        .and_then(|item| match ContextRecord::decode(item) {
            Ok(ContextRecord::Baseline(body)) => Ok(*body),
            Err(ContextRecordError::Baseline(error)) => Err(error),
            Ok(_) | Err(_) => Err(BaselineError::TooLong(0)),
        });
    assert_eq!(
        body, record,
        "the record reader agrees with the body reader"
    );
    body
}

/// `fields()`'s body signed by both operators.
fn signed_frame() -> TestResult<BaselineFrame> {
    let (signers, _) = operators()?;
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, body()?);
    for (assignment, host) in &signers {
        let sig = RecordSig::sign_for_testing(
            &frame,
            assignment.operator,
            host,
            assignment.key_state_head,
        )?;
        frame.push_signature(sig)?;
    }
    Ok(frame)
}

/// Fields of 8 operators, the 32 bytes 1 to 8 each, whose assignments all
/// name the second operator's host key, so [`sig_by`] signs as a carried
/// signer of each.
fn wide_fields() -> TestResult<BaselineFields> {
    let (signers, _) = operators()?;
    let host_key_id = *signers[1].1.public_key().key_id().as_bytes();
    let assignments: Vec<HostAssignment> = (1..=8u8)
        .map(|operator| {
            Ok(HostAssignment {
                operator: Identifier::from_bytes([operator; 32]),
                assign_seq: 0,
                host_key_id,
                host_wrap_key_id: [0x02; 32],
                key_state_head: [0x5e; 32],
                signature: unchecked_signature()?,
            })
        })
        .collect::<TestResult<_>>()?;
    let ids: Vec<Identifier> = assignments.iter().map(|a| a.operator).collect();
    let mut wide = fields()?;
    wide.host_assignments = AssignmentList::new(assignments)?;
    wide.operator_set = OperatorSet::new(1, &ids, ids[0])?;
    Ok(wide)
}

/// The body of [`wide_fields`].
fn wide_body() -> TestResult<BaselineBody> {
    Ok(body_of(wide_fields()?)?)
}

/// A record signature over `frame` by the operator of 32 bytes `operator`,
/// under the second operator's host key.
fn sig_by(frame: &BaselineFrame, operator: u8) -> TestResult<RecordSig> {
    let (signers, _) = operators()?;
    RecordSig::sign_for_testing(
        frame,
        Identifier::from_bytes([operator; 32]),
        &signers[1].1,
        [0x5e; 32],
    )
}

/// The body is `BE64(p_add) ‖ entry_digest ‖ BE32(9) ‖ 9 × (BE32(len(f)) ‖
/// f)` with the fields in §5.16.6 order, and reads back as itself alone and
/// as a 0x04 record, whose item is `0x04 ‖ body`.
///
/// Mutant (run, then restored): the writer swaps `governance_policy` and
/// `capability_ceiling`.
#[test]
fn baseline_body_round_trips() -> TestResult {
    let body = body()?;
    let expected = raw_body(
        9,
        &[
            b"genesis record",
            governance_state()?.as_bytes(),
            b"{\"policy\":1}",
            b"[\"messages:read\"]",
            b"null",
            b"{\"positions\":[]}",
            b"[]",
            &fields()?.host_assignments.encode(),
            &fields()?.operator_set.encode(),
        ],
    )?;
    assert_eq!(body.encode(), expected);
    assert_eq!(body.p_add(), P_ADD);
    assert_eq!(body.entry_digest(), &ENTRY_DIGEST);
    assert_eq!(decode_both(&expected)?, body);
    let record = ContextRecord::Baseline(Box::new(body));
    let item = record.encode()?;
    assert_eq!(item.as_slice()[0], 0x04);
    assert_eq!(&item.as_slice()[1..], &expected[..]);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    Ok(())
}

/// A joiner takes the node list in force from its baseline: a body whose
/// `governance_state` is the genesis state of parameters naming a node list
/// decodes to a value that carries that list (spec 05 §5.12.3.5 `node_list`
/// row, §5.13.3).
#[test]
fn the_baseline_carries_the_genesis_node_list() -> TestResult {
    let list = NodeList::new(
        &[
            "wss://1.1.1.1/scp/v1".to_owned(),
            "wss://node1.example.com/scp/v1".to_owned(),
            "wss://node2.example.com/scp/v1".to_owned(),
        ],
        &["ws://8.8.8.8/scp/v1".to_owned()],
    )?;
    let params = ContextParams {
        node_list: Some(list.clone()),
        ..ContextParams::for_test()
    };
    let state = GovernanceState::genesis(GenesisGovernance::of(&params, 0)?)?;
    let mut with_list = fields()?;
    with_list.governance_state = GovernanceStateValue::decode(state.governance_state_value())?;
    let listed = body_of(with_list)?;
    let read = decode_both(&listed.encode())?;
    assert_eq!(read.fields().governance_state.node_list(), Some(&list));
    // Vector 111's state, a context that is not a node-list context, carries
    // none.
    assert_eq!(body()?.fields().governance_state.node_list(), None);
    Ok(())
}

/// Table 3.1: a field count of 8 or 10 is refused; 9 is accepted.
///
/// Mutant (run, then restored): the reader accepts `BE32(8)`.
#[test]
fn baseline_field_count_rejected() -> TestResult {
    let fields = field_bytes()?;
    let slices = fields.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert_eq!(decode_both(&raw_body(9, &slices)?)?, body()?);
    assert_eq!(
        decode_both(&raw_body(8, &slices[..8])?),
        Err(BaselineError::FieldCount(8))
    );
    let mut ten = slices.clone();
    ten.push(b"tenth");
    assert_eq!(
        decode_both(&raw_body(10, &ten)?),
        Err(BaselineError::FieldCount(10))
    );
    Ok(())
}

/// `baseline_digest` is its §5.16.6 definition: the tag, `genesis_hash`,
/// `BE64(p_add)`, `entry_digest`, `BE32(9)` and `SHA-256(f)` of each field,
/// not of its length-prefixed form.
///
/// Mutants (run, then restored): a field hash covers `BE32(len(f)) ‖ f`;
/// the digest omits `genesis_hash`.
#[test]
fn baseline_digest_is_its_definition() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let mut preimage = b"SCP-CONTEXT-BASELINE-V2:".to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(&P_ADD.to_be_bytes());
    preimage.extend_from_slice(&ENTRY_DIGEST);
    preimage.extend_from_slice(&9u32.to_be_bytes());
    for field in field_bytes()? {
        preimage.extend_from_slice(&Sha256::digest(&field));
    }
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(body()?.baseline_digest(&genesis_hash), expected);
    assert_eq!(
        BaselineFrame::new(genesis_hash, body()?).baseline_digest(),
        expected
    );
    Ok(())
}

/// The free function over the nine field hashes, as the hash form `bh`
/// carries them, equals the body's digest.
#[test]
fn baseline_digest_from_hashes_equals_body_digest() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let body = body()?;
    let hashes: Vec<[u8; 32]> = field_bytes()?
        .iter()
        .map(|field| Sha256::digest(field).into())
        .collect();
    assert_eq!(body.field_hashes().to_vec(), hashes);
    assert_eq!(
        baseline_digest(&genesis_hash, P_ADD, &ENTRY_DIGEST, &body.field_hashes()),
        body.baseline_digest(&genesis_hash)
    );
    Ok(())
}

/// The signed baseline is `body ‖ BE32(k) ‖ k × record_sig`, ascending by
/// operator, and reads back as itself; both frames sign under the
/// assignments in force at `p_add`.
///
/// Mutant (run, then restored): the frame writes `k` as `BE8`.
#[test]
fn baseline_frame_round_trips() -> TestResult {
    let frame = signed_frame()?;
    let mut expected = body()?.encode();
    expected.extend_from_slice(&2u32.to_be_bytes());
    for sig in frame.signatures() {
        expected.extend_from_slice(&sig.encode());
    }
    assert_eq!(frame.encode(), expected);
    assert!(
        frame.signatures()[0].operator().as_bytes() < frame.signatures()[1].operator().as_bytes()
    );
    let read = ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &expected)?;
    assert_eq!(read.encode(), expected);
    assert_eq!(read.body(), frame.body());
    assert_eq!(read.baseline_digest(), frame.baseline_digest());
    assert_eq!(read.record_digest(), frame.record_digest());
    assert_eq!(read.genesis_hash(), frame.genesis_hash());
    assert_eq!(read.signatures().len(), 2);
    assert_eq!(frame.signer_rule(), SignerRule::InForceAt(P_ADD));
    assert_eq!(read.signer_rule(), SignerRule::InForceAt(P_ADD));
    Ok(())
}

/// A record signature over another record's digest, here a baseline at
/// another `p_add`, is refused.
///
/// Mutant (run, then restored): `push_record_sig` skips the digest
/// comparison.
#[test]
fn baseline_signature_for_other_record_rejected() -> TestResult {
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, wide_body()?);
    let other = BaselineFrame::new(
        vector_101_genesis_hash()?,
        BaselineBody::new(BaselineBodyConfig {
            p_add: P_ADD + 1,
            entry_digest: ENTRY_DIGEST,
            fields: wide_fields()?,
        })?,
    );
    assert_eq!(
        frame.push_signature(sig_by(&other, 0x08)?),
        Err(BaselineError::SignatureForOtherRecord)
    );
    frame.push_signature(sig_by(&frame, 0x08)?)?;
    Ok(())
}

/// Record signatures out of ascending operator order are refused by the
/// reader; the writer puts each in its place.
#[test]
fn baseline_signature_order_rejected() -> TestResult {
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, wide_body()?);
    let (high, low) = (sig_by(&frame, 0x08)?, sig_by(&frame, 0x06)?);
    frame.push_signature(high.clone())?;
    frame.push_signature(low.clone())?;
    assert_eq!(frame.signatures(), [low.clone(), high.clone()]);
    let mut bytes = wide_body()?.encode();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&high.encode());
    bytes.extend_from_slice(&low.encode());
    assert_eq!(
        ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &bytes),
        Err(BaselineError::SignatureOrder)
    );
    Ok(())
}

/// One operator twice is refused by the writer and by the reader.
#[test]
fn baseline_operator_twice_rejected() -> TestResult {
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, wide_body()?);
    let sig = sig_by(&frame, 0x08)?;
    frame.push_signature(sig.clone())?;
    assert_eq!(
        frame.push_signature(sig.clone()),
        Err(BaselineError::DuplicateOperator)
    );
    let mut bytes = wide_body()?.encode();
    bytes.extend_from_slice(&2u32.to_be_bytes());
    bytes.extend_from_slice(&sig.encode());
    bytes.extend_from_slice(&sig.encode());
    assert_eq!(
        ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &bytes),
        Err(BaselineError::DuplicateOperator)
    );
    Ok(())
}

/// The writer takes a record signature only from a signer the body's
/// `host_assignments` names, under the host key that assignment names,
/// because a joiner verifies the signatures under those assignments
/// (§5.16.6 check 6): a listed operator under another operator's host key
/// and an unlisted operator are refused; each listed pair is accepted.
///
/// Mutant (run, then restored): the carried-signer check dropped.
#[test]
fn baseline_signature_by_uncarried_signer_rejected() -> TestResult {
    let (signers, _) = operators()?;
    let [(member, member_host), (admin, admin_host)] = &signers;
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, body()?);
    let other_key =
        RecordSig::sign_for_testing(&frame, member.operator, admin_host, member.key_state_head)?;
    assert_eq!(
        frame.push_signature(other_key),
        Err(BaselineError::SignerNotCarried)
    );
    let unlisted = RecordSig::sign_for_testing(
        &frame,
        Identifier::from_bytes([0x10; 32]),
        admin_host,
        admin.key_state_head,
    )?;
    assert_eq!(
        frame.push_signature(unlisted),
        Err(BaselineError::SignerNotCarried)
    );
    assert_eq!(frame.signatures(), []);
    frame.push_signature(RecordSig::sign_for_testing(
        &frame,
        member.operator,
        member_host,
        member.key_state_head,
    )?)?;
    frame.push_signature(RecordSig::sign_for_testing(
        &frame,
        admin.operator,
        admin_host,
        admin.key_state_head,
    )?)?;
    assert_eq!(frame.signatures().len(), 2);
    Ok(())
}

/// Table 3.1, `k` against `MAX_OPERATORS`: 7 and 8 signatures accepted by
/// the writer and the reader over a body of 8 operators; a 9th refused by
/// the writer, which names no 9th operator, as `SignerNotCarried`, and by
/// the reader given only the count as `TooManySignatures(9)`.
///
/// Mutant (run, then restored): the reader's count check refuses only past
/// 9 signatures.
#[test]
fn baseline_signature_count_at_max_operators() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let mut frame = BaselineFrame::new(genesis_hash, wide_body()?);
    for operator in 1..=8 {
        frame.push_signature(sig_by(&frame, operator)?)?;
        if operator >= 7 {
            let bytes = frame.encode();
            let read = ReceivedBaselineFrame::decode(genesis_hash, &bytes)?;
            assert_eq!(read.signatures().len(), usize::from(operator));
            assert_eq!(read.encode(), bytes);
        }
    }
    // The body names 8 operators, so a 9th signer is no carried signer.
    assert_eq!(
        frame.push_signature(sig_by(&frame, 9)?),
        Err(BaselineError::SignerNotCarried)
    );
    let mut bytes = wide_body()?.encode();
    bytes.extend_from_slice(&9u32.to_be_bytes());
    assert_eq!(
        ReceivedBaselineFrame::decode(genesis_hash, &bytes),
        Err(BaselineError::TooManySignatures(9))
    );
    Ok(())
}

/// `host_assignments` must name exactly `operator_set`'s operators: one
/// missing, one extra, and one foreign operator in place of a listed one
/// are each refused through `new` and through the readers.
///
/// Mutant (run, then restored): the check compares the lists' lengths
/// only.
#[test]
fn baseline_assignments_not_operator_set_rejected() -> TestResult {
    let (signers, _) = operators()?;
    let (member, admin) = (signers[0].0.clone(), signers[1].0.clone());
    let mut extra = admin.clone();
    extra.operator = Identifier::from_bytes([0xff; 32]);
    let mut foreign = member.clone();
    foreign.operator = Identifier::from_bytes([0x01; 32]);
    for (name, assignments) in [
        ("missing", vec![member.clone()]),
        ("extra", vec![member, admin.clone(), extra]),
        ("foreign", vec![foreign, admin]),
    ] {
        let list = AssignmentList::new(assignments)?;
        let mut wrong = fields()?;
        wrong.host_assignments = list.clone();
        assert_eq!(
            body_of(wrong),
            Err(BaselineError::AssignmentsNotOperatorSet),
            "{name}"
        );
        assert_eq!(
            decode_both(&body_with(7, &list.encode())?),
            Err(BaselineError::AssignmentsNotOperatorSet),
            "{name}"
        );
    }
    Ok(())
}

/// Table 3.1, `host_assignments` count: refused at 0 and at 9 with only
/// the count present; 7 and 8 accepted, each under an operator set of as
/// many operators.
#[test]
fn baseline_host_assignment_count_bounds() -> TestResult {
    for (count, expected) in [
        (0u32, AssignmentListError::Empty),
        (9, AssignmentListError::TooMany(9)),
    ] {
        assert_eq!(
            decode_both(&body_with(7, &count.to_be_bytes())?),
            Err(BaselineError::HostAssignments(expected)),
            "m = {count}"
        );
    }
    for count in [7u8, 8] {
        let assignments: Vec<HostAssignment> = (1..=count)
            .map(|operator| {
                Ok(HostAssignment {
                    operator: Identifier::from_bytes([operator; 32]),
                    assign_seq: 0,
                    host_key_id: [0x01; 32],
                    host_wrap_key_id: [0x02; 32],
                    key_state_head: [operator; 32],
                    signature: unchecked_signature()?,
                })
            })
            .collect::<TestResult<_>>()?;
        let ids: Vec<Identifier> = assignments.iter().map(|a| a.operator).collect();
        let mut wide = fields()?;
        wide.host_assignments = AssignmentList::new(assignments)?;
        wide.operator_set = OperatorSet::new(1, &ids, ids[0])?;
        let body = body_of(wide)?;
        assert_eq!(decode_both(&body.encode())?, body, "m = {count}");
    }
    Ok(())
}

/// Field 1 is a §5.13.3 value: one with a space added after it is no RFC
/// 8785 form and is refused by both readers.
///
/// Mutant (run, then restored): the reader decodes field 1 with its
/// surrounding whitespace trimmed.
#[test]
fn baseline_governance_state_non_canonical_rejected() -> TestResult {
    let mut spaced = governance_state()?.as_bytes().to_vec();
    spaced.push(b' ');
    let refused = decode_both(&body_with(1, &spaced)?);
    assert!(
        matches!(refused, Err(BaselineError::GovernanceState(_))),
        "{refused:?}"
    );
    assert_eq!(
        decode_both(&body_with(1, governance_state()?.as_bytes())?)?,
        body()?
    );
    Ok(())
}

/// Field 8 that is no operator set is refused.
#[test]
fn baseline_operator_set_refused() -> TestResult {
    let mut set = fields()?.operator_set.encode();
    set.push(0);
    assert!(matches!(
        decode_both(&body_with(8, &set)?),
        Err(BaselineError::OperatorSet(_))
    ));
    Ok(())
}

/// A body or frame cut inside each part names that part, and a byte after
/// either is refused.
#[test]
fn baseline_truncated_in_each_part() -> TestResult {
    let bytes = body()?.encode();
    assert_eq!(
        decode_both(&bytes[..7]),
        Err(BaselineError::Truncated(BaselineField::PAdd))
    );
    assert_eq!(
        decode_both(&bytes[..39]),
        Err(BaselineError::Truncated(BaselineField::EntryDigest))
    );
    assert_eq!(
        decode_both(&bytes[..43]),
        Err(BaselineError::Truncated(BaselineField::FieldCount))
    );
    let mut at = 44;
    for (field, value) in FIELDS.iter().zip(field_bytes()?) {
        assert_eq!(
            decode_both(&bytes[..at + 2]),
            Err(BaselineError::Truncated(*field)),
            "{field:?} length"
        );
        if !value.is_empty() {
            assert_eq!(
                decode_both(&bytes[..at + 4 + value.len() - 1]),
                Err(BaselineError::Truncated(*field)),
                "{field:?} bytes"
            );
        }
        at += 4 + value.len();
    }
    assert_eq!(at, bytes.len());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        BaselineBody::decode(&trailing),
        Err(BaselineError::TrailingBytes(1))
    );
    let genesis_hash = vector_101_genesis_hash()?;
    let frame = signed_frame()?.encode();
    assert_eq!(
        ReceivedBaselineFrame::decode(genesis_hash, &bytes),
        Err(BaselineError::Truncated(BaselineField::SignatureCount))
    );
    assert_eq!(
        ReceivedBaselineFrame::decode(genesis_hash, &frame[..frame.len() - 1]),
        Err(BaselineError::Truncated(BaselineField::RecordSignature))
    );
    let mut trailing = frame.clone();
    trailing.push(0);
    assert_eq!(
        ReceivedBaselineFrame::decode(genesis_hash, &trailing),
        Err(BaselineError::TrailingBytes(1))
    );
    assert_eq!(frame.len(), bytes.len() + 4 + 2 * RECORD_SIG_LEN);
    Ok(())
}

/// Table 3.2, the nine field prefixes: a body valid up to field `i` whose
/// `BE32(len)` at field `i` makes the 0x04 item one under, at and one past
/// `MAX_ITEM_BYTES`, then 10 bytes, through the body reader and the record
/// reader (each row checks both), and field 0 through the frame reader. The
/// first two read as `Truncated`; one past the item bound is `TooLong`, and
/// a field length past `MAX_ITEM_BYTES` itself is `FieldTooLong`, each
/// before any byte of the field is read.
///
/// Mutants (run, then restored): the field prefix check removed, so
/// `MAX + 1` reads as `TooLong`; the running item-length check removed, so
/// one past the item bound reads as `Truncated`.
#[test]
fn baseline_field_length_checked_before_read() -> TestResult {
    let fields = field_bytes()?;
    for (i, field) in FIELDS.iter().enumerate() {
        let before = fields[..i].iter().map(Vec::as_slice).collect::<Vec<_>>();
        let mut prefix = raw_body(9, &before)?;
        let at = prefix.len();
        prefix.extend_from_slice(&[0u8; 4 + 10]);
        // The field length that makes the 0x04 item exactly MAX_ITEM_BYTES.
        let at_bound = MAX_ITEM_BYTES - (1 + at + 4);
        for (len, expected) in [
            (at_bound - 1, BaselineError::Truncated(*field)),
            (at_bound, BaselineError::Truncated(*field)),
            (at_bound + 1, BaselineError::TooLong(MAX_ITEM_BYTES + 1)),
            (
                MAX_ITEM_BYTES + 1,
                BaselineError::FieldTooLong {
                    field: *field,
                    len: MAX_ITEM_BYTES + 1,
                },
            ),
        ] {
            prefix[at..at + 4].copy_from_slice(&u32::try_from(len)?.to_be_bytes());
            assert_eq!(
                decode_both(&prefix),
                Err(expected.clone()),
                "{field:?} {len}"
            );
            if i == 0 {
                assert_eq!(
                    ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &prefix),
                    Err(expected),
                    "frame {len}"
                );
            }
        }
    }
    Ok(())
}

/// A body whose fields each pass `MAX_ITEM_BYTES` but whose 0x04 item does
/// not is refused at the field that crosses the bound, before that field
/// is parsed: field 1 here is `MAX_ITEM_BYTES` bytes of spaces, no
/// governance-state value at all, and the reader returns `TooLong`, not the
/// `GovernanceState` error parsing it would give.
///
/// Mutant (run, then restored): the running item-length check moved back
/// to the end of the body.
#[test]
fn baseline_body_over_item_bound_refused_before_parse() -> TestResult {
    let mut bytes = raw_body(9, &[b""])?;
    bytes.extend_from_slice(&u32::try_from(MAX_ITEM_BYTES)?.to_be_bytes());
    let total = 1 + bytes.len() + MAX_ITEM_BYTES;
    bytes.resize(bytes.len() + MAX_ITEM_BYTES, b' ');
    assert_eq!(
        BaselineBody::decode(&bytes),
        Err(BaselineError::TooLong(total))
    );
    assert_eq!(
        ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &bytes),
        Err(BaselineError::TooLong(total))
    );
    Ok(())
}

/// Table 3.2, `BaselineBody::new`: `open_proposals` sized so the 0x04 item
/// is one under, at and one past `MAX_ITEM_BYTES`; the last is refused as
/// `TooLong(MAX + 1)`. The zeroed field is never written or copied.
///
/// Mutant (run, then restored): the check leaves out the record-type byte.
#[test]
fn baseline_new_over_max_item_bytes_refused() -> TestResult {
    let mut small = fields()?;
    small.open_proposals = Vec::new();
    let base = body_of(small)?.encoded_len() + 1;
    for item_len in [MAX_ITEM_BYTES - 1, MAX_ITEM_BYTES, MAX_ITEM_BYTES + 1] {
        let mut big = fields()?;
        big.open_proposals = vec![0u8; item_len - base];
        let built = body_of(big);
        if item_len > MAX_ITEM_BYTES {
            assert_eq!(built.err(), Some(BaselineError::TooLong(item_len)));
        } else {
            assert_eq!(built?.encoded_len() + 1, item_len);
        }
    }
    Ok(())
}
