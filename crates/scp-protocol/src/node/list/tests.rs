//! Node-list record tests (`09-security-model.md` §9.6.3, §9.10.12), with
//! known answers from spec 25 Vector 49 (`.docs/specs/25-test-vectors.md`
//! §25.27), which reads Vectors 101, 109 and 111.
//!
//! Hand-built frames are written field by field from the §9.6.3 grammar or
//! cut from Vector 49's printed frame, never produced by the encoder under
//! test.

use crate::crypto::anchored_key::FreshState;
use scp_crypto::p256::{P256Error, P256SecretKey, sign_prehash_rfc6979};
use scp_did::Identifier;
use std::time::SystemTime;

use super::*;
use crate::context::chain::{
    ChainEntry, ChainEntryFields, RecordSigRequest, RecordSigRequestConfig, RecordSigRequestError,
    SigningAssignment,
};
use crate::context::genesis::{ReaderGenesis, genesis_hash_from_commitment};
use crate::context::host_assignment::{AssignmentInForce, AssignmentKeyField, current_assignment};
use crate::context::submission::HeldGenesis;
use crate::context::test_fixtures::{
    VECTOR_111_ADMIN_ASSIGNMENT, VECTOR_111_MEMBER_ASSIGNMENT, vector_101_genesis_hash,
};
use crate::test_kel::{Identity, TestResult, host_point, incept, key, point};

/// Spec 25 Vector 49's frame.
const VECTOR_49_FRAME: &str = "06e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e120000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23914fb428e02e1fb92841ce1c444c7673284586da5a82340dad99f01e81540bd136000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc088881bc913ea4221cf3b6779975b3afe732fb2634549dae0dbdca00f9fbf25289024a49ba51a266cdb9485d2d0ded52795793d20f70a99e5d2cdae3366c5cd4a0441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1559eea0ab0e5d6c5d955103ee7d6b8d12dc84565e291bd2df3448625f404c784492ab90a6c57970a30ac924ee2d75918d5164ec7eecff5f7e45b8c35799e2770000000020000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f763100000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08286246442893b8c7a7da80a3ac77210f5a3c03e56521a4fbd1bf3f7c76f407883ea0f9a4f9c1fa62ba8ad54b588c0513dd4252a0e51a482948162d2e39fa9b65441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db146a83153ac90374beb25f508cb1dfa43d5c388f7413d3b84ada32292ef98cb9215596aa89c858ae1f03925aaea373a4b0943bfeffd71c506ab5a3a99f40b052e";
/// Spec 25 Vector 49's `node_list_digest`.
const VECTOR_49_NODE_LIST_DIGEST: &str =
    "0a5f2de1816c7e7bdd6f3dc0d8edb4303e7eda7f16cb114700b343a4275b4bca";
/// Spec 25 Vector 49's `operator_set`, Vector 101's.
const VECTOR_49_OPERATOR_SET: &str = "0000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391";
/// Spec 25 Vector 49's `rest_digest`, Vector 101's.
const VECTOR_49_REST_DIGEST: &str =
    "4fb428e02e1fb92841ce1c444c7673284586da5a82340dad99f01e81540bd136";
/// Spec 25 Vector 49's member `record_sig`.
const VECTOR_49_RECORD_SIG_MEMBER: &str = "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08286246442893b8c7a7da80a3ac77210f5a3c03e56521a4fbd1bf3f7c76f407883ea0f9a4f9c1fa62ba8ad54b588c0513dd4252a0e51a482948162d2e39fa9b65";
/// Spec 25 Vector 49's admin `record_sig`.
const VECTOR_49_RECORD_SIG_ADMIN: &str = "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db146a83153ac90374beb25f508cb1dfa43d5c388f7413d3b84ada32292ef98cb9215596aa89c858ae1f03925aaea373a4b0943bfeffd71c506ab5a3a99f40b052e";
/// Spec 25 Vector 49's URLs, in ascending byte order.
const VECTOR_49_URLS: [&str; 2] = [
    "wss://node.example.com/scp/v1",
    "wss://node2.example.com/scp/v1",
];
/// Spec 25 Vector 109's host private scalars, which Vector 49's record
/// signatures use.
const HOST_SCALAR_MEMBER: &str = "b787bf39f3fe57004e8b12dcf73af1b455c35e7a76ae12cd2f700ac3fd2a7ef4";
const HOST_SCALAR_ADMIN: &str = "0faadf2e078d21c26a9c7532546c7261b031835705bb36a3ca8db457921e8c5f";

/// Byte offsets of Vector 49's frame fields (§9.6.3 with `n` = 2, `m` = 2,
/// URLs of 29 and 30 bytes, and `k` = 2).
const AT_OPERATOR_SET: usize = 33;
const AT_REST_DIGEST: usize = 137;
const AT_SEQUENCE: usize = 169;
const AT_ASSIGNMENT_COUNT: usize = 177;
const AT_ASSIGNMENTS: usize = 181;
const AT_URL_COUNT: usize = 585;
const AT_SIGNATURE_COUNT: usize = 656;
const AT_RECORD_SIGS: usize = 660;

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    Ok(hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "hex is not the expected length")?)
}

fn vector_49_frame() -> TestResult<Vec<u8>> {
    Ok(hex::decode(VECTOR_49_FRAME)?)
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
    for operator in &operators {
        value.extend_from_slice(
            &HostAssignment {
                operator: *operator,
                assign_seq: 0,
                host_key: host_point(0x61),
                host_wrap_key: host_point(0x62),
                key_state_head: [0x63; 32],
                signature: [0x64; 64],
            }
            .encode(),
        );
    }
    value.extend_from_slice(&entries(&[VECTOR_49_URLS[0].as_bytes()]));
    value.extend_from_slice(&be32(u32::from(count)));
    for operator in &operators {
        value.extend_from_slice(operator.as_bytes());
        value.extend_from_slice(&point(0x61));
        value.extend_from_slice(&[0x63; 32]);
        value.extend_from_slice(&[0x65; 64]);
    }
    Ok(join_frame(NODE_LIST_FRAME_VERSION, &genesis_hash, &value))
}

/// Vector 49's inputs as a running context hands them in.
fn vector_49_config() -> TestResult<NodeListConfig> {
    Ok(NodeListConfig {
        operator_set: OperatorSet::decode_exact(&hex::decode(VECTOR_49_OPERATOR_SET)?)?,
        rest_digest: array(VECTOR_49_REST_DIGEST)?,
        sequence: 1,
        assignments: vec![
            HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?,
            HostAssignment::decode(&hex::decode(VECTOR_111_ADMIN_ASSIGNMENT)?)?,
        ],
        urls: VECTOR_49_URLS
            .iter()
            .map(|url| NodeUrl::new(url))
            .collect::<Result<_, _>>()?,
    })
}

/// Vector 109's host keys, member first, beside Vector 111's assignments.
fn vector_109_hosts() -> TestResult<[P256SecretKey; 2]> {
    Ok([
        P256SecretKey::from_scalar_bytes(&array(HOST_SCALAR_MEMBER)?)?,
        P256SecretKey::from_scalar_bytes(&array(HOST_SCALAR_ADMIN)?)?,
    ])
}

/// Spec 25 Vector 49: the printed frame decodes field by field to Vector
/// 101's commitment, Vector 111's assignments, sequence 1, two URLs and two
/// record signatures; its `node_list_digest` is the printed one; and it
/// re-encodes to its input.
///
/// Mutant (run, then restored): `entries_hash` left out of the
/// `node_list_digest` preimage.
#[test]
fn vector_49_frame_decodes_and_re_encodes() -> TestResult {
    let frame = vector_49_frame()?;
    assert_eq!(frame.len(), 982);
    let record = decode(&frame)?;
    assert_eq!(record.genesis_hash(), &vector_101_genesis_hash()?);
    assert_eq!(
        hex::encode(record.operator_set().encode()),
        VECTOR_49_OPERATOR_SET
    );
    assert_eq!(hex::encode(record.rest_digest()), VECTOR_49_REST_DIGEST);
    assert_eq!(record.sequence(), 1);
    let assignments: Vec<String> = record
        .assignments()
        .iter()
        .map(|assignment| hex::encode(assignment.encode()))
        .collect();
    assert_eq!(
        assignments,
        [VECTOR_111_MEMBER_ASSIGNMENT, VECTOR_111_ADMIN_ASSIGNMENT]
    );
    let urls: Vec<&str> = record.urls().iter().map(NodeUrl::as_str).collect();
    assert_eq!(urls, VECTOR_49_URLS);
    let sigs: Vec<String> = record
        .record_sigs()
        .iter()
        .map(|sig| hex::encode(sig.encode()))
        .collect();
    assert_eq!(
        sigs,
        [VECTOR_49_RECORD_SIG_MEMBER, VECTOR_49_RECORD_SIG_ADMIN]
    );
    assert_eq!(
        hex::encode(record.node_list_digest()),
        VECTOR_49_NODE_LIST_DIGEST
    );
    assert_eq!(record.encode_frame(), frame);
    Ok(())
}

/// V1: each of Vector 49's record signatures verifies over its record under
/// the host key it names.
///
/// Mutant (run, then restored): `verify_own_key` verifies over the bare
/// `record_digest` in place of `signer_digest`.
#[test]
fn vector_49_record_sigs_verify_under_their_own_keys() -> TestResult {
    let record = decode(&vector_49_frame()?)?;
    assert_eq!(record.record_sigs().len(), 2);
    for sig in record.record_sigs() {
        sig.verify_own_key(&record)?;
    }
    Ok(())
}

/// V2: a Vector 49 record signature does not verify over a record with
/// another `sequence`.
#[test]
fn vector_49_record_sig_refuses_another_sequence() -> TestResult {
    let record = decode(&vector_49_frame()?)?;
    let mut config = vector_49_config()?;
    config.sequence = 2;
    let other = NodeListRecord::new(config)?;
    assert_eq!(
        record.record_sigs()[0].verify_own_key(&other),
        Err(RecordSigError::Signature(P256Error::VerificationFailed))
    );
    Ok(())
}

/// E4: Vector 49's inputs through `new` and `push_signature`, the
/// signatures pushed admin first, give the printed frame byte for byte.
/// Vector 111's `key_state_head`s are fixture digests no resolved key state
/// holds, so the signatures come from Vector 109's host keys directly;
/// `record_sig_request_signs_a_node_list_record_under_a_carried_assignment`
/// covers the request path.
#[test]
fn vector_49_encodes_from_its_inputs() -> TestResult {
    let config = vector_49_config()?;
    let assignments = config.assignments.clone();
    let mut record = NodeListRecord::new(config)?;
    assert_eq!(record.genesis_hash(), &vector_101_genesis_hash()?);
    assert_eq!(
        hex::encode(record.node_list_digest()),
        VECTOR_49_NODE_LIST_DIGEST
    );
    for (assignment, host) in assignments.iter().zip(vector_109_hosts()?).rev() {
        assert_eq!(assignment.host_key, host.public_key().to_compressed());
        let sig = RecordSig::sign_for_testing(
            &record,
            assignment.operator,
            &host,
            assignment.key_state_head,
        )?;
        record.push_signature(sig)?;
    }
    assert_eq!(hex::encode(record.encode_frame()), VECTOR_49_FRAME);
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

/// X3: `n` of 0, 17 and `0xFFFFFFFF` in an 8-byte value, each refused
/// before any later byte is read.
///
/// Mutant (run, then restored): the operator bound raised to 17.
#[test]
fn decode_refuses_an_operator_count_outside_one_to_sixteen() {
    for n in [0, 17, u32::MAX] {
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

/// X5 and X14's upper end: one operator and sixteen, each with an
/// assignment and a record signature per operator, decode and re-encode.
///
/// Mutant (run, then restored): `k` bounded by `MAX_OPERATORS + 1`, which
/// the seventeen-signature row below refuses.
#[test]
fn decode_accepts_one_and_sixteen_operators() -> TestResult {
    for count in [1, 16] {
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
/// operator, and a host key that is no point.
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
    let mut not_a_point = frame;
    not_a_point[AT_ASSIGNMENTS + 40] = 0x05;
    assert_eq!(
        decode(&not_a_point),
        Err(NodeListError::Assignment(HostAssignmentError::NotAPoint(
            AssignmentKeyField::HostKey
        )))
    );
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
    assert!(record.urls().is_empty());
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

/// X14: `k` = 17 with no signature byte after it is refused on the count.
#[test]
fn decode_refuses_more_signatures_than_max_operators() -> TestResult {
    let mut frame = vector_49_frame()?[..AT_SIGNATURE_COUNT].to_vec();
    frame.extend_from_slice(&be32(17));
    assert_eq!(decode(&frame), Err(NodeListError::TooManySignatures(17)));
    Ok(())
}

/// X15: a record signature whose host key is no point, two in descending
/// operator order, and two by one operator.
#[test]
fn decode_refuses_each_record_sig_rule() -> TestResult {
    let frame = vector_49_frame()?;
    let second = AT_RECORD_SIGS + RECORD_SIG_LEN;
    let mut not_a_point = frame.clone();
    not_a_point[AT_RECORD_SIGS + 32] = 0x05;
    assert_eq!(
        decode(&not_a_point),
        Err(NodeListError::RecordSig(RecordSigError::NotAPoint))
    );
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
    twice.assignments[1] = twice.assignments[0];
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
    let member = config.assignments[0];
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
    record.push_signature(sig)?;
    assert_eq!(
        record.push_signature(sig),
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
    let mut assignment = HostAssignment {
        operator: id.identifier,
        assign_seq: 0,
        host_key: host_point(HOST.0),
        host_wrap_key: host_point(HOST.1),
        key_state_head: id.head,
        signature: [0; 64],
    };
    assignment.signature =
        sign_prehash_rfc6979(&key(ACTIVE), &assignment.assignment_digest(&genesis_hash))?;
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
        assignments: vec![assignment],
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
    let signature = sign_prehash_rfc6979(&key(HOST.0), &request.digest())?;
    let sig = request.signed(signature)?;
    assert_eq!(sig.record_digest(), &record.node_list_digest());
    record.push_signature(sig)?;
    let received = decode(&record.encode_frame())?;
    assert_eq!(received.encode_frame(), record.encode_frame());
    received.record_sigs()[0].verify_own_key(&received)?;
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
        assignments: vec![assignment],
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
