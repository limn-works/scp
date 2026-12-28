//! Node-list record tests (`09-security-model.md` §9.6.3, §9.10.12), over
//! a record of spec 25 Vector 49's shape (`.docs/specs/25-test-vectors.md`
//! §25.27): two operators at threshold 2, two assignments, Vector 49's two
//! URLs and two record signatures. Its operators, assignments and host keys
//! are composite ones built here from seeds, so acceptance runs against
//! their logs; `node_list_matches_vector_49` checks Vector 49's printed
//! frame itself, which carries the §25.1 fixture's signatures.
//!
//! Hand-built frames are written field by field from the §9.6.3 grammar or
//! cut from the fixture's frame.

use crate::crypto::anchored_key::FreshState;
use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeError, CompositeSigningKey};
use scp_did::Identifier;
use std::time::SystemTime;

use super::*;
use crate::context::chain::{
    ChainEntry, ChainEntryFields, RecordSigRequest, RecordSigRequestConfig, RecordSigRequestError,
    SigningAssignment,
};
use crate::context::genesis::{MAX_OPERATORS, ReaderGenesis, genesis_hash_from_commitment};
use crate::context::host_assignment::{AssignmentInForce, current_assignment};
use crate::context::submission::HeldGenesis;
use crate::crypto::forgeries::{self, sign_active};
use crate::test_kel::{Identity, TestResult, incept, key, key_id, wrap_key_id};

/// Spec 25 Vector 49's URLs, in ascending byte order.
const VECTOR_49_URLS: [&str; 2] = [
    "wss://node.example.com/scp/v1",
    "wss://node2.example.com/scp/v1",
];
/// The seeds of the fixture's two operators' `#active` keys and host
/// pairs; each operator's log is an inception at the `#active` seed minus
/// one, then one `KeyState` that installs its host pair.
const OPERATOR_SEEDS: [(u8, (u8, u8)); 2] = [(0x82, (0x84, 0x85)), (0x92, (0x94, 0x95))];
/// The fixture's `rest_digest`.
const REST_DIGEST: [u8; 32] = [0x4f; 32];

/// Byte offsets of the fixture frame's fields (§9.6.3 with `n` = 2, `m` = 2,
/// URLs of 29 and 30 bytes, and `k` = 2).
const AT_OPERATOR_SET: usize = 33;
const AT_REST_DIGEST: usize = 137;
const AT_SEQUENCE: usize = 169;
const AT_ASSIGNMENT_COUNT: usize = 177;
const AT_ASSIGNMENTS: usize = 181;
const AT_URL_COUNT: usize = AT_ASSIGNMENTS + 2 * HOST_ASSIGNMENT_LEN;
const AT_SIGNATURE_COUNT: usize = AT_URL_COUNT + 4 + (4 + 29) + (4 + 30);
const AT_RECORD_SIGS: usize = AT_SIGNATURE_COUNT + 4;
/// The offset of an assignment's signature field (§5.16.5 "Host
/// assignment"), and of a `record_sig`'s (§5.16.5 "Record signature").
const ASSIGNMENT_SIGNATURE_AT: usize = 32 + 8 + 32 + 32 + 32;
const RECORD_SIG_SIGNATURE_AT: usize = 32 + 32 + 32;

/// One fixture operator: its identity, its `#active` seed, and its host
/// key and host wrapping key seeds.
type Operator = (Identity, u8, (u8, u8));

/// The fixture's operators, in ascending byte order of identifiers, each
/// with its `#active` seed and host pair.
fn operators() -> TestResult<Vec<Operator>> {
    let mut ops = OPERATOR_SEEDS
        .iter()
        .map(|&(active, host)| {
            Ok((
                incept(active - 1, active, active + 1)?.install_hosts(&[host])?,
                active,
                host,
            ))
        })
        .collect::<TestResult<Vec<_>>>()?;
    ops.sort_by_key(|(log, _, _)| log.identifier);
    Ok(ops)
}

/// The fixture's frame: [`vector_49_config`] with each operator's record
/// signature by its host key pushed in ascending operator order, and those
/// signatures.
/// The fixture's frame and its record signatures, over `config`. Composite
/// signing is hedged, so a test that compares the frame with its inputs
/// signs one config and keeps it.
fn vector_49_signed(config: NodeListConfig) -> TestResult<(Vec<u8>, Vec<RecordSig>)> {
    let assignments = config.assignments.clone();
    let mut record = NodeListRecord::new(config)?;
    let mut sigs = Vec::new();
    for (assignment, host) in assignments.iter().zip(vector_109_hosts()?) {
        let sig = RecordSig::sign_for_testing(
            &record,
            assignment.operator,
            &host,
            assignment.key_state_head,
        )?;
        record.push_signature(sig.clone())?;
        sigs.push(sig);
    }
    Ok((record.encode_frame(), sigs))
}

fn vector_49_frame() -> TestResult<Vec<u8>> {
    Ok(vector_49_signed(vector_49_config()?)?.0)
}

fn decode(frame: &[u8]) -> Result<ReceivedNodeListRecord, NodeListError> {
    ReceivedNodeListRecord::decode_frame(frame)
}

/// `BE32(value)`.
fn be32(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

/// `BE32(e) ‖ e × (BE32(len) ‖ url)` over raw URL bytes.
fn entries(urls: &[&[u8]]) -> Vec<u8> {
    let mut out = be32(u32::try_from(urls.len()).unwrap_or(u32::MAX)).to_vec();
    for url in urls {
        out.extend_from_slice(&be32(u32::try_from(url.len()).unwrap_or(u32::MAX)));
        out.extend_from_slice(url);
    }
    out
}

/// Vector 49's frame up to its URL count, then `tail`.
fn vector_49_with_tail(tail: &[u8]) -> TestResult<Vec<u8>> {
    let mut frame = vector_49_frame()?[..AT_URL_COUNT].to_vec();
    frame.extend_from_slice(tail);
    Ok(frame)
}

/// Vector 49's frame with the URL list `urls` and no record signature.
fn vector_49_with_urls(urls: &[&[u8]]) -> TestResult<Vec<u8>> {
    let mut tail = entries(urls);
    tail.extend_from_slice(&be32(0));
    vector_49_with_tail(&tail)
}

/// A frame for `count` operators `[i; 32]` (i from 1), threshold 1, leaf
/// the first, with one assignment and one record signature per operator,
/// none of them signed: the decoder verifies no signature.
fn wide_frame(count: u8) -> TestResult<Vec<u8>> {
    let operators: Vec<Identifier> = (1..=count)
        .map(|i| Identifier::from_bytes([i; 32]))
        .collect();
    let operator_set = OperatorSet::new(1, &operators, operators[0])?;
    let rest_digest = [0x52; 32];
    let genesis_hash = genesis_hash_from_commitment(&operator_set, &rest_digest);
    let mut value = operator_set.encode();
    value.extend_from_slice(&rest_digest);
    value.extend_from_slice(&1u64.to_be_bytes());
    value.extend_from_slice(&be32(u32::from(count)));
    let unsigned = sign_active(&key(0x64)?, b"no assignment")?;
    for operator in &operators {
        value.extend_from_slice(
            &HostAssignment {
                operator: *operator,
                assign_seq: 0,
                host_key_id: key_id(0x61)?,
                host_wrap_key_id: wrap_key_id(0x62)?,
                key_state_head: [0x63; 32],
                signature: unsigned.clone(),
            }
            .encode(),
        );
    }
    value.extend_from_slice(&entries(&[VECTOR_49_URLS[0].as_bytes()]));
    value.extend_from_slice(&be32(u32::from(count)));
    for operator in &operators {
        value.extend_from_slice(operator.as_bytes());
        value.extend_from_slice(&key_id(0x61)?);
        value.extend_from_slice(&[0x63; 32]);
        value.extend_from_slice(unsigned.as_bytes());
    }
    Ok(join_frame(NODE_LIST_FRAME_VERSION, &genesis_hash, &value))
}

/// The fixture's inputs as a running context hands them in: each
/// operator's assignment of its host pair at its head, at `assign_seq` 0,
/// signed by its `#active` key.
fn vector_49_config() -> TestResult<NodeListConfig> {
    let ops = operators()?;
    let ids: Vec<Identifier> = ops.iter().map(|(log, _, _)| log.identifier).collect();
    let operator_set = OperatorSet::new(2, &ids, ids[0])?;
    let genesis_hash = genesis_hash_from_commitment(&operator_set, &REST_DIGEST);
    let assignments = ops
        .iter()
        .map(|(log, active, host)| {
            let active = key(*active)?;
            let mut assignment = HostAssignment {
                operator: log.identifier,
                assign_seq: 0,
                host_key_id: key_id(host.0)?,
                host_wrap_key_id: wrap_key_id(host.1)?,
                key_state_head: log.head,
                signature: sign_active(&active, b"unsigned")?,
            };
            assignment.signature =
                sign_active(&active, &assignment.signed_preimage(&genesis_hash))?;
            Ok(assignment)
        })
        .collect::<TestResult<Vec<_>>>()?;
    Ok(NodeListConfig {
        operator_set,
        rest_digest: REST_DIGEST,
        sequence: 1,
        assignments,
        urls: VECTOR_49_URLS
            .iter()
            .map(|url| NodeUrl::new(url))
            .collect::<Result<_, _>>()?,
    })
}

/// The fixture's host keys, in the order of [`vector_49_config`]'s
/// assignments.
fn vector_109_hosts() -> TestResult<[CompositeSigningKey; 2]> {
    let ops = operators()?;
    Ok([key(ops[0].2.0)?, key(ops[1].2.0)?])
}

/// The fixture's frame decodes field by field to its commitment, its
/// assignments, sequence 1, two URLs and two record signatures; its
/// `node_list_digest` is the encoder's; and it re-encodes to its input.
///
/// Mutant (run, then restored): `entries_hash` left out of the
/// `node_list_digest` preimage.
#[test]
fn vector_49_frame_decodes_and_re_encodes() -> TestResult {
    let config = vector_49_config()?;
    let (frame, pushed) = vector_49_signed(config.clone())?;
    assert_eq!(frame.len(), AT_RECORD_SIGS + 2 * RECORD_SIG_LEN);
    let record = decode(&frame)?;
    assert_eq!(
        record.genesis_hash(),
        &genesis_hash_from_commitment(&config.operator_set, &REST_DIGEST)
    );
    assert_eq!(record.operator_set().encode(), config.operator_set.encode());
    assert_eq!(record.rest_digest(), &REST_DIGEST);
    assert_eq!(record.sequence(), 1);
    let assignments: Vec<Vec<u8>> = record
        .assignments()
        .iter()
        .map(HostAssignment::encode)
        .collect();
    let expected: Vec<Vec<u8>> = config
        .assignments
        .iter()
        .map(HostAssignment::encode)
        .collect();
    assert_eq!(assignments, expected);
    let urls: Vec<&str> = record.urls().iter().map(NodeUrl::as_str).collect();
    assert_eq!(urls, VECTOR_49_URLS);
    let sigs: Vec<Vec<u8>> = record
        .record_sigs()
        .iter()
        .map(|sig| sig.encode().to_vec())
        .collect();
    let expected: Vec<Vec<u8>> = pushed.iter().map(|sig| sig.encode().to_vec()).collect();
    assert_eq!(sigs, expected);
    assert_eq!(
        record.node_list_digest(),
        NodeListRecord::new(config)?.node_list_digest()
    );
    assert_eq!(record.encode_frame(), frame);
    Ok(())
}

/// V1: each of the fixture's record signatures verifies over its record
/// under the host key it names.
///
/// Mutant (run, then restored): the verifier verifies over the bare
/// `record_digest` in place of `signer_digest`'s preimage.
#[test]
fn vector_49_record_sigs_verify_under_their_own_keys() -> TestResult {
    let record = decode(&vector_49_frame()?)?;
    assert_eq!(record.record_sigs().len(), 2);
    for (sig, host) in record.record_sigs().iter().zip(vector_109_hosts()?) {
        sig.verify_under_key(&record, &host.public_key())?;
    }
    Ok(())
}

/// V2: a fixture record signature does not verify over a record with
/// another `sequence`.
#[test]
fn vector_49_record_sig_refuses_another_sequence() -> TestResult {
    let record = decode(&vector_49_frame()?)?;
    let mut config = vector_49_config()?;
    config.sequence = 2;
    let other = NodeListRecord::new(config)?;
    let [member_host, _] = vector_109_hosts()?;
    assert_eq!(
        record.record_sigs()[0].verify_under_key(&other, &member_host.public_key()),
        Err(RecordSigError::Signature(CompositeError::MlDsaRejected))
    );
    Ok(())
}

/// E4: the fixture's inputs through `new` and `push_signature`, the same
/// signatures pushed in descending operator order, give the fixture frame
/// byte for byte: the encoder sorts them. The signatures come from the host
/// keys directly;
/// `record_sig_request_signs_a_node_list_record_under_a_carried_assignment`
/// covers the request path.
#[test]
fn vector_49_encodes_from_its_inputs() -> TestResult {
    let config = vector_49_config()?;
    let (frame, sigs) = vector_49_signed(config.clone())?;
    for (assignment, host) in config.assignments.iter().zip(vector_109_hosts()?) {
        assert_eq!(
            assignment.host_key_id,
            *host.public_key().key_id().as_bytes()
        );
    }
    let mut record = NodeListRecord::new(config)?;
    for sig in sigs.into_iter().rev() {
        record.push_signature(sig)?;
    }
    assert_eq!(record.encode_frame(), frame);
    Ok(())
}

/// X1: the frame prefix rules of §9.10.12, in order.
#[test]
fn decode_refuses_a_short_or_misversioned_prefix() {
    assert_eq!(
        decode(&[]),
        Err(NodeListError::Prefix(FramePrefixError::TooShort(0)))
    );
    assert_eq!(
        decode(&[6; 32]),
        Err(NodeListError::Prefix(FramePrefixError::TooShort(32)))
    );
    assert_eq!(
        decode(&[5; 40]),
        Err(NodeListError::Prefix(FramePrefixError::WrongVersion {
            expected: 6,
            found: 5
        }))
    );
}

/// X2: a `value` one byte past `Max blob size − 33`.
#[test]
fn decode_refuses_a_value_past_the_blob_bound() {
    let frame = join_frame(NODE_LIST_FRAME_VERSION, &[0; 32], &vec![0; 262_112]);
    assert_eq!(
        decode(&frame),
        Err(NodeListError::Prefix(FramePrefixError::ValueTooLarge(
            262_112
        )))
    );
}

/// X3: `n` of 0, `MAX_OPERATORS` + 1 (9) and `0xFFFFFFFF` in an 8-byte
/// value, each refused before any later byte is read.
///
/// Mutant (run, then restored): the operator bound raised by one.
#[test]
fn decode_refuses_an_operator_count_outside_one_to_max_operators() -> TestResult {
    for n in [0, u32::try_from(MAX_OPERATORS + 1)?, u32::MAX] {
        let mut value = be32(1).to_vec();
        value.extend_from_slice(&be32(n));
        let frame = join_frame(NODE_LIST_FRAME_VERSION, &[0x31; 32], &value);
        assert_eq!(
            decode(&frame),
            Err(NodeListError::OperatorSet(GenesisError::OperatorCount(
                u64::from(n)
            ))),
            "n = {n}"
        );
    }
    Ok(())
}

/// X4: each operator-set rule, through Vector 49's frame.
#[test]
fn decode_refuses_each_operator_set_rule() -> TestResult {
    let frame = vector_49_frame()?;
    let first = AT_OPERATOR_SET + 8;
    let second = first + 32;
    let leaf = second + 32;
    let mut descending = frame.clone();
    descending[first..second].copy_from_slice(&frame[second..leaf]);
    descending[second..leaf].copy_from_slice(&frame[first..second]);
    assert!(matches!(
        decode(&descending),
        Err(NodeListError::OperatorSet(
            GenesisError::OperatorsOutOfOrder { .. }
        ))
    ));
    let mut repeated = frame.clone();
    repeated.copy_within(first..second, second);
    assert!(matches!(
        decode(&repeated),
        Err(NodeListError::OperatorSet(
            GenesisError::RepeatedOperator { .. }
        ))
    ));
    for threshold in [0, 3] {
        let mut changed = frame.clone();
        changed[AT_OPERATOR_SET..AT_OPERATOR_SET + 4].copy_from_slice(&be32(threshold));
        assert_eq!(
            decode(&changed),
            Err(NodeListError::OperatorSet(GenesisError::Threshold {
                threshold,
                count: 2
            })),
            "threshold {threshold}"
        );
    }
    let mut outside = frame;
    outside[leaf..leaf + 32].copy_from_slice(&[0x01; 32]);
    assert_eq!(
        decode(&outside),
        Err(NodeListError::OperatorSet(
            GenesisError::LeafOperatorNotListed
        ))
    );
    Ok(())
}

/// X5 and X14's upper end: one operator and `MAX_OPERATORS` (8), each with
/// an assignment and a record signature per operator, decode and re-encode.
///
/// Mutant (run, then restored): `k` bounded by `MAX_OPERATORS - 1`, which
/// refuses the eight-signature row.
#[test]
fn decode_accepts_one_and_max_operators() -> TestResult {
    for count in [1, u8::try_from(MAX_OPERATORS)?] {
        let frame = wide_frame(count)?;
        let record = decode(&frame)?;
        assert_eq!(record.assignments().len(), usize::from(count));
        assert_eq!(record.record_sigs().len(), usize::from(count));
        assert_eq!(record.encode_frame(), frame);
    }
    Ok(())
}

/// X6: one byte of `rest_digest` flipped recomputes another genesis hash.
///
/// Mutant (run, then restored): the `check_commitment` call skipped.
#[test]
fn decode_refuses_a_commitment_to_another_genesis_hash() -> TestResult {
    let mut frame = vector_49_frame()?;
    frame[AT_REST_DIGEST + 3] ^= 0x01;
    assert_eq!(
        decode(&frame),
        Err(NodeListError::GenesisMismatch(CommitmentMismatch))
    );
    Ok(())
}

/// X7: `sequence` 0.
///
/// Mutant (run, then restored): `sequence` 0 accepted.
#[test]
fn decode_refuses_sequence_zero() -> TestResult {
    let mut frame = vector_49_frame()?;
    frame[AT_SEQUENCE..AT_ASSIGNMENT_COUNT].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(decode(&frame), Err(NodeListError::SequenceZero));
    Ok(())
}

/// X8: `m` = `n` + 1 with no assignment byte after it is refused on the
/// count, so the bound runs before any assignment is read.
///
/// Mutant (run, then restored): `m > n` checked after the assignments.
#[test]
fn decode_refuses_more_assignments_than_operators() -> TestResult {
    let mut frame = vector_49_frame()?[..AT_ASSIGNMENT_COUNT].to_vec();
    frame.extend_from_slice(&be32(3));
    assert_eq!(
        decode(&frame),
        Err(NodeListError::TooManyAssignments { m: 3, n: 2 })
    );
    Ok(())
}

/// X9: an assignment of an unlisted operator, two assignments of one
/// operator, and a signature field whose length prefix is past the
/// signature bound.
///
/// Mutant (run, then restored): the duplicate-operator check deleted.
#[test]
fn decode_refuses_each_assignment_rule() -> TestResult {
    let frame = vector_49_frame()?;
    let second = AT_ASSIGNMENTS + HOST_ASSIGNMENT_LEN;
    let mut unlisted = frame.clone();
    unlisted[AT_ASSIGNMENTS..AT_ASSIGNMENTS + 32].copy_from_slice(&[0x01; 32]);
    assert_eq!(decode(&unlisted), Err(NodeListError::OperatorNotInSet));
    let mut twice = frame.clone();
    twice.copy_within(AT_ASSIGNMENTS..AT_ASSIGNMENTS + 32, second);
    assert_eq!(
        decode(&twice),
        Err(NodeListError::DuplicateAssignmentOperator)
    );
    let mut long_field = frame;
    let at = AT_ASSIGNMENTS + ASSIGNMENT_SIGNATURE_AT;
    long_field[at..at + 2].copy_from_slice(&[0xff, 0xff]);
    assert!(matches!(
        decode(&long_field),
        Err(NodeListError::Assignment(
            HostAssignmentError::SignatureField(_)
        ))
    ));
    Ok(())
}

/// X10: a URL count whose four bytes per URL run past the ten bytes left.
#[test]
fn decode_refuses_a_url_count_past_the_end() -> TestResult {
    let mut tail = be32(0x4000_0000).to_vec();
    tail.extend_from_slice(&[0; 10]);
    assert_eq!(
        decode(&vector_49_with_tail(&tail)?),
        Err(NodeListError::CountPastEnd(1_073_741_824))
    );
    Ok(())
}

/// X11: a record with no URL decodes.
#[test]
fn decode_accepts_no_url() -> TestResult {
    let frame = vector_49_with_urls(&[])?;
    let record = decode(&frame)?;
    assert_eq!(record.urls(), []);
    assert_eq!(record.encode_frame(), frame);
    Ok(())
}

/// X12: a URL not in its §9.18.2 canonical form, a URL of bytes that are not
/// UTF-8, and a URL length past the bytes.
///
/// Mutant (run, then restored): the canonical-form comparison skipped.
#[test]
fn decode_refuses_a_url_not_in_canonical_form() -> TestResult {
    for url in [
        &b"wss://NODE.example.com/scp/v1"[..],
        b"wss://node.example.com:443/scp/v1",
        b"wss://node.example.com/scp/v1/",
        b"wss://node.example.com/scp/v1?a=b",
        &[0x77, 0x73, 0xff, 0xfe],
    ] {
        assert_eq!(
            decode(&vector_49_with_urls(&[url])?),
            Err(NodeListError::UrlNotCanonical),
            "{url:?}"
        );
    }
    let mut past = be32(1).to_vec();
    past.extend_from_slice(&be32(100));
    past.extend_from_slice(&[0x61; 20]);
    assert_eq!(
        decode(&vector_49_with_tail(&past)?),
        Err(NodeListError::Truncated(NodeListField::Url))
    );
    Ok(())
}

/// X13: two equal URLs and two descending URLs.
///
/// Mutant (run, then restored): URLs compared with `<=` in place of `<`.
#[test]
fn decode_refuses_urls_out_of_order() -> TestResult {
    let [first, second] = VECTOR_49_URLS.map(str::as_bytes);
    for urls in [[first, first], [second, first]] {
        assert_eq!(
            decode(&vector_49_with_urls(&urls)?),
            Err(NodeListError::UrlOrder)
        );
    }
    Ok(())
}

/// X14: `k` = `MAX_OPERATORS` + 1 (9) with no signature byte after it is
/// refused on the count.
#[test]
fn decode_refuses_more_signatures_than_max_operators() -> TestResult {
    let over = u32::try_from(MAX_OPERATORS + 1)?;
    let mut frame = vector_49_frame()?[..AT_SIGNATURE_COUNT].to_vec();
    frame.extend_from_slice(&be32(over));
    assert_eq!(decode(&frame), Err(NodeListError::TooManySignatures(over)));
    Ok(())
}

/// X15: a record signature whose signature field's length prefix is past
/// the signature bound, two in descending operator order, and two by one
/// operator.
#[test]
fn decode_refuses_each_record_sig_rule() -> TestResult {
    let frame = vector_49_frame()?;
    let second = AT_RECORD_SIGS + RECORD_SIG_LEN;
    let mut long_field = frame.clone();
    let at = AT_RECORD_SIGS + RECORD_SIG_SIGNATURE_AT;
    long_field[at..at + 2].copy_from_slice(&[0xff, 0xff]);
    assert!(matches!(
        decode(&long_field),
        Err(NodeListError::RecordSig(RecordSigError::SignatureField(_)))
    ));
    let mut descending = frame.clone();
    descending[AT_RECORD_SIGS..second].copy_from_slice(&frame[second..]);
    descending[second..].copy_from_slice(&frame[AT_RECORD_SIGS..second]);
    assert_eq!(decode(&descending), Err(NodeListError::SignatureOrder));
    let mut twice = frame;
    twice.copy_within(AT_RECORD_SIGS..AT_RECORD_SIGS + 32, second);
    assert_eq!(
        decode(&twice),
        Err(NodeListError::DuplicateSignatureOperator)
    );
    Ok(())
}

/// X16: Vector 49's frame plus one byte, and cut at each field boundary.
///
/// Mutant (run, then restored): the trailing-bytes check skipped.
#[test]
fn decode_refuses_trailing_bytes_and_each_truncation() -> TestResult {
    let frame = vector_49_frame()?;
    let mut longer = frame.clone();
    longer.push(0);
    assert_eq!(decode(&longer), Err(NodeListError::TrailingBytes(1)));
    assert!(matches!(
        decode(&frame[..AT_OPERATOR_SET]),
        Err(NodeListError::OperatorSet(GenesisError::Truncated { .. }))
    ));
    let url_0 = AT_URL_COUNT + 4;
    let url_1 = url_0 + 4 + 29;
    for (cut, expected) in [
        (
            AT_REST_DIGEST,
            NodeListError::Truncated(NodeListField::RestDigest),
        ),
        (
            AT_SEQUENCE,
            NodeListError::Truncated(NodeListField::Sequence),
        ),
        (
            AT_ASSIGNMENT_COUNT,
            NodeListError::Truncated(NodeListField::AssignmentCount),
        ),
        (
            AT_ASSIGNMENTS,
            NodeListError::Truncated(NodeListField::Assignment),
        ),
        (
            AT_ASSIGNMENTS + HOST_ASSIGNMENT_LEN,
            NodeListError::Truncated(NodeListField::Assignment),
        ),
        (
            AT_URL_COUNT,
            NodeListError::Truncated(NodeListField::UrlCount),
        ),
        // Two URLs need eight bytes, and fewer are left: the count bound
        // answers before a URL length is read.
        (url_0, NodeListError::CountPastEnd(2)),
        (url_1, NodeListError::Truncated(NodeListField::UrlLength)),
        (url_1 + 4, NodeListError::Truncated(NodeListField::Url)),
        (
            AT_SIGNATURE_COUNT,
            NodeListError::Truncated(NodeListField::SignatureCount),
        ),
        (
            AT_RECORD_SIGS,
            NodeListError::Truncated(NodeListField::RecordSignature),
        ),
        (
            AT_RECORD_SIGS + RECORD_SIG_LEN,
            NodeListError::Truncated(NodeListField::RecordSignature),
        ),
    ] {
        assert_eq!(decode(&frame[..cut]), Err(expected), "cut at {cut}");
    }
    Ok(())
}

/// X17: a main-era node binding (operator, key-state head, URL hash and two
/// signatures) written into Vector 49's first entry after its URL, once
/// inside the URL's length and once after it, is refused both times.
#[test]
fn node_list_record_rejects_node_binding() -> TestResult {
    let mut binding = vec![0x14; 32];
    binding.extend_from_slice(&[0x42; 32]);
    binding.extend_from_slice(&[0x9c; 32]);
    binding.extend_from_slice(&[0xd7; 128]);
    let url = VECTOR_49_URLS[0].as_bytes();
    let mut inside = url.to_vec();
    inside.extend_from_slice(&binding);
    assert_eq!(
        decode(&vector_49_with_urls(&[&inside])?),
        Err(NodeListError::UrlNotCanonical)
    );
    let mut after = entries(&[url]);
    after.extend_from_slice(&binding);
    after.extend_from_slice(&be32(0));
    assert!(decode(&vector_49_with_tail(&after)?).is_err());
    Ok(())
}

/// E1: `sequence` 0, an assignment of an unlisted operator, two of one
/// operator, and URLs equal or descending build no record.
#[test]
fn new_refuses_each_config_rule() -> TestResult {
    let mut zero = vector_49_config()?;
    zero.sequence = 0;
    assert_eq!(NodeListRecord::new(zero), Err(NodeListError::SequenceZero));
    let mut unlisted = vector_49_config()?;
    unlisted.assignments[0].operator = Identifier::from_bytes([0x01; 32]);
    assert_eq!(
        NodeListRecord::new(unlisted),
        Err(NodeListError::OperatorNotInSet)
    );
    let mut twice = vector_49_config()?;
    twice.assignments[1] = twice.assignments[0].clone();
    assert_eq!(
        NodeListRecord::new(twice),
        Err(NodeListError::DuplicateAssignmentOperator)
    );
    for urls in [[0, 0], [1, 0]] {
        let mut config = vector_49_config()?;
        config.urls = urls
            .iter()
            .map(|at| NodeUrl::new(VECTOR_49_URLS[*at]))
            .collect::<Result<_, _>>()?;
        assert_eq!(NodeListRecord::new(config), Err(NodeListError::UrlOrder));
    }
    Ok(())
}

/// E2: 9,000 URLs of 30 bytes make a frame past `Max blob size`.
#[test]
fn new_refuses_a_frame_past_the_blob_bound() -> TestResult {
    let mut config = vector_49_config()?;
    config.urls = (0..9_000)
        .map(|i| NodeUrl::new(&format!("wss://n{i:04}.example.com/scp/v1")))
        .collect::<Result<_, _>>()?;
    assert_eq!(config.urls[0].as_str().len(), 30);
    let len = 189 + 2 * (HOST_ASSIGNMENT_LEN + RECORD_SIG_LEN) + 9_000 * 34;
    assert_eq!(
        NodeListRecord::new(config),
        Err(NodeListError::TooLarge(len))
    );
    Ok(())
}

/// E3: a signature over a chain entry's digest, one whose operator and host
/// key no carried assignment names, and a second signature of one operator
/// join no record.
#[test]
fn push_signature_refuses_each_rule() -> TestResult {
    let config = vector_49_config()?;
    let member = config.assignments[0].clone();
    let mut record = NodeListRecord::new(config)?;
    let [member_host, admin_host] = vector_109_hosts()?;
    let entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: *record.genesis_hash(),
        position: 1,
        item_hash: [0x1e; 32],
        previous_hash: [0x1f; 32],
    })?;
    let over_entry =
        RecordSig::sign_for_testing(&entry, member.operator, &member_host, member.key_state_head)?;
    assert_eq!(
        record.push_signature(over_entry),
        Err(NodeListError::SignatureForOtherRecord)
    );
    let other_key =
        RecordSig::sign_for_testing(&record, member.operator, &admin_host, member.key_state_head)?;
    assert_eq!(
        record.push_signature(other_key),
        Err(NodeListError::SignerNotCarried)
    );
    let sig = RecordSig::sign_for_testing(
        &record,
        member.operator,
        &member_host,
        member.key_state_head,
    )?;
    record.push_signature(sig.clone())?;
    assert_eq!(
        record.push_signature(sig.clone()),
        Err(NodeListError::DuplicateSignatureOperator)
    );
    assert_eq!(record.record_sigs(), &[sig]);
    Ok(())
}

/// The running context's operator for the request tests, with one host
/// pair installed.
const ACTIVE: u8 = 0x72;
const HOST: (u8, u8) = (0x74, 0x75);

fn operator() -> TestResult<Identity> {
    incept(0x71, ACTIVE, 0x73)?.install_hosts(&[HOST])
}

/// A one-operator context of `id` and its operator's assignment of `HOST`
/// at its head, signed by its `#active` key.
fn one_operator_context(id: &Identity) -> TestResult<(OperatorSet, [u8; 32], HostAssignment)> {
    let operator_set = OperatorSet::new(1, &[id.identifier], id.identifier)?;
    let rest_digest = [0x76; 32];
    let genesis_hash = genesis_hash_from_commitment(&operator_set, &rest_digest);
    let active = key(ACTIVE)?;
    let mut assignment = HostAssignment {
        operator: id.identifier,
        assign_seq: 0,
        host_key_id: key_id(HOST.0)?,
        host_wrap_key_id: wrap_key_id(HOST.1)?,
        key_state_head: id.head,
        signature: sign_active(&active, b"unsigned")?,
    };
    assignment.signature = sign_active(&active, &assignment.signed_preimage(&genesis_hash))?;
    Ok((operator_set, rest_digest, assignment))
}

/// `05-contexts.md` §5.16.5 "Record signature" and criterion 10: a running
/// context signs a node-list record under its operator's current
/// assignment, which the record carries; the signature joins the record,
/// re-decodes, verifies under its own host key, and the carried assignment
/// verifies under the operator's retained chain.
#[test]
fn record_sig_request_signs_a_node_list_record_under_a_carried_assignment() -> TestResult {
    let id = operator()?;
    let (operator_set, rest_digest, assignment) = one_operator_context(&id)?;
    let mut record = NodeListRecord::new(NodeListConfig {
        operator_set,
        rest_digest,
        sequence: 1,
        assignments: vec![assignment.clone()],
        urls: vec![NodeUrl::new(VECTOR_49_URLS[0])?],
    })?;
    let genesis = HeldGenesis::for_testing(*record.genesis_hash());
    let state = id.resolved()?;
    let current = current_assignment(
        ReaderGenesis::Held(&genesis),
        &[assignment.accept_current(
            ReaderGenesis::Held(&genesis),
            &FreshState::check(&state, SystemTime::now())?,
        )?],
        &state,
    )?;
    let request = RecordSigRequest::new(RecordSigRequestConfig {
        record: &record,
        assignment: SigningAssignment::Current(&current),
        operator_state: &state,
        now: SystemTime::now(),
    })?;
    let signature = forgeries::sign(
        &key(HOST.0)?,
        &request.signed_preimage(),
        SignatureContext::Host,
    )?;
    let sig = request.signed(signature)?;
    assert_eq!(sig.record_digest(), &record.node_list_digest());
    record.push_signature(sig)?;
    let received = decode(&record.encode_frame())?;
    assert_eq!(received.encode_frame(), record.encode_frame());
    received.record_sigs()[0].verify_under_key(&received, &key(HOST.0)?.public_key())?;
    received.assignments()[0].accept_current(
        ReaderGenesis::Held(&genesis),
        &FreshState::check(&state, SystemTime::now())?,
    )?;
    Ok(())
}

/// R3: an assignment in force signs no node-list record, even one that
/// carries that assignment.
#[test]
fn record_sig_request_refuses_an_assignment_in_force_for_a_node_list_record() -> TestResult {
    let id = operator()?;
    let (operator_set, rest_digest, assignment) = one_operator_context(&id)?;
    let record = NodeListRecord::new(NodeListConfig {
        operator_set,
        rest_digest,
        sequence: 1,
        assignments: vec![assignment.clone()],
        urls: Vec::new(),
    })?;
    let state = id.resolved()?;
    let anchored = assignment.verify_anchored(
        &HeldGenesis::for_testing(*record.genesis_hash()),
        &state,
        SystemTime::now(),
    )?;
    let in_force = AssignmentInForce::for_testing(anchored, 1);
    assert_eq!(
        RecordSigRequest::new(RecordSigRequestConfig {
            record: &record,
            assignment: SigningAssignment::InForce(&in_force),
            operator_state: &state,
            now: SystemTime::now(),
        }),
        Err(RecordSigRequestError::RuleMismatch)
    );
    Ok(())
}

/// Spec 25 Vector 49: Vector 101's genesis fields, sequence 1, Vector 111's
/// two assignments and Vector 49's URLs, under both operators' record
/// signatures over the printed `node_list_digest`, each the signature spec
/// 25 prints, checked against its block. The frame is 19,648 bytes, its
/// SHA-256 is the printed one, and it decodes to those fields and encodes
/// back to itself.
#[test]
fn node_list_matches_vector_49() -> TestResult {
    use crate::context::test_fixtures::{
        spec_bytes, vector_101_genesis_record, vector_111_assignments, vector_record_sig,
    };
    use sha2::{Digest, Sha256};
    let genesis = vector_101_genesis_record()?;
    let assignments = vector_111_assignments()?;
    let node_list_digest: [u8; 32] = spec_bytes("node_list_digest:")?
        .try_into()
        .map_err(|_| "a digest is 32 bytes")?;
    let mut frame = vec![0x06];
    frame.extend_from_slice(&genesis.genesis_hash());
    frame.extend_from_slice(&genesis.operator_set().encode());
    frame.extend_from_slice(&genesis.rest_digest());
    frame.extend_from_slice(&1u64.to_be_bytes());
    frame.extend_from_slice(&2u32.to_be_bytes());
    for assignment in &assignments {
        frame.extend_from_slice(&assignment.encode());
    }
    frame.extend_from_slice(&2u32.to_be_bytes());
    for url in VECTOR_49_URLS {
        frame.extend_from_slice(&u32::try_from(url.len())?.to_be_bytes());
        frame.extend_from_slice(url.as_bytes());
    }
    frame.extend_from_slice(&2u32.to_be_bytes());
    let mut sigs = Vec::new();
    for role in ["member", "admin"] {
        let sig = vector_record_sig(
            &format!("vector_49.record_sig_{role}"),
            &node_list_digest,
            role,
        )?;
        frame.extend_from_slice(&sig.encode());
        sigs.push(sig);
    }
    assert_eq!(frame.len(), 19_648);
    assert_eq!(
        Sha256::digest(&frame).to_vec(),
        spec_bytes(
            "frame = 0x06 ‖ node_list_record (node_list_record 19647 bytes): 19648 bytes, SHA-256"
        )?
    );
    let record = ReceivedNodeListRecord::decode_frame(&frame)?;
    assert_eq!(record.genesis_hash(), &genesis.genesis_hash());
    assert_eq!(record.operator_set(), genesis.operator_set());
    assert_eq!(record.sequence(), 1);
    assert_eq!(record.assignments(), assignments.as_slice());
    assert_eq!(record.record_sigs(), sigs.as_slice());
    assert_eq!(record.node_list_digest(), node_list_digest);
    assert_eq!(record.encode_frame(), frame);
    Ok(())
}
