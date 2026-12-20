//! Tests of the governance wire layer (SCP-331).
//!
//! Expected bytes come from `rmpv`, an independent `MessagePack` encoder that
//! writes the shortest header for every item, or from hand-written bytes.
//! Expected sizes and hashes are literals from `05-contexts.md` §5.9.1,
//! `07-trust-validation-and-capabilities.md` §7.3.1.1, and
//! `25-test-vectors.md` Vectors 8 and 104, or were computed outside this
//! crate.

use std::str::FromStr;

use rmpv::Value;
use scp_did::{DID, Identifier};
use sha2::{Digest, Sha256};

use super::*;
use crate::context::governance::DeadlockJustification;
use crate::context::params::{ContextParams, GovernanceModel};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// The fixture proposer of `25-test-vectors.md` §25.1.
const PROPOSER: &str = "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa";
/// The fixture new member of §25.1.
const NEW_MEMBER: &str = "scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja";
/// The fixture voter of Vector 104.
const VOTER: &str = "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a";
/// The identifier of Vector 8.
const SYNC_MEMBER: &str = "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q";
/// Vector 104's context.
const V104_CONTEXT: &str = "ctx-d9c62677ebb202cc0c32f6cd59012f8a021de335b1bd18f815ebe90734468098";

/// The 96 bytes of Vector 23's `AddMember` action.
const ADD_MEMBER_JSON: &str = r#"{"AddMember":{"did":"scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja","role":"member"}}"#;

/// The fixture identifiers, parsed once per test.
#[derive(Clone, Copy)]
struct Fx {
    proposer: Identifier,
    new_member: Identifier,
    voter: Identifier,
    sync_member: Identifier,
}

fn fx() -> BoxResult<Fx> {
    Ok(Fx {
        proposer: Identifier::from_str(PROPOSER)?,
        new_member: Identifier::from_str(NEW_MEMBER)?,
        voter: Identifier::from_str(VOTER)?,
        sync_member: Identifier::from_str(SYNC_MEMBER)?,
    })
}

impl Fx {
    const fn vote(self, choice: VoteChoice, expires_epoch: u64) -> VoteRecord {
        VoteRecord {
            voter_did: self.voter,
            vote: choice,
            leaf_key_hash: [0x11; 32],
            expires_epoch,
            signature: [0x22; 64],
        }
    }

    const fn block(self, anchor_seq: u64, expires_epoch: u64) -> BlockProposalRecord {
        BlockProposalRecord {
            proposer_did: self.proposer,
            anchor_seq,
            expires_epoch,
            leaf_key_hash: [0x33; 32],
            signature: [0x44; 64],
        }
    }

    const fn proposal(
        self,
        action_bytes: Vec<u8>,
        anchor_seq: u64,
        expires_epoch: u64,
    ) -> ProposalRecord {
        ProposalRecord {
            proposer_did: self.proposer,
            action_bytes,
            anchor_seq,
            expires_epoch,
            leaf_key_hash: [0x33; 32],
            signature: [0x44; 64],
            child_params: None,
        }
    }

    fn reset(self, reason: &str, ints: u64) -> ResetRequestRecord {
        ResetRequestRecord {
            member_did: self.new_member,
            last_known_epoch: ints,
            reset_counter: ints,
            member_since: ints,
            key_package_hash: [0x55; 32],
            replaced_leaf_key_hash: [0x66; 32],
            reason: reason.into(),
            nonce: [0x77; 16],
            timestamp: ints,
            signature: [0x88; 64],
        }
    }

    fn max_votes_body(self) -> GovernanceBody {
        GovernanceBody {
            proposal: Some(self.block(u64::MAX, u64::MAX)),
            votes: vec![self.vote(VoteChoice::Approve, u64::MAX); MAX_GOVERNANCE_APPROVALS],
            leaves: leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES),
            reset_requests: Vec::new(),
        }
    }

    fn max_reset(self) -> ResetRequestRecord {
        self.reset(&"x".repeat(MAX_RESET_REASON_BYTES), u64::MAX)
    }
}

fn mp(value: &Value) -> BoxResult<Vec<u8>> {
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, value)?;
    Ok(out)
}

fn bin(bytes: &[u8]) -> Value {
    Value::Binary(bytes.to_vec())
}

fn text(s: &str) -> Value {
    Value::String(s.into())
}

fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}

fn unhex(s: &str) -> BoxResult<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(s.get(i..i + 2).ok_or("odd hex")?, 16)?))
        .collect()
}

fn arr32(hex: &str) -> BoxResult<[u8; 32]> {
    unhex(hex)?.try_into().map_err(|_| "not 32 bytes".into())
}

/// Returns the error of `result`, or fails the test when it is `Ok`.
fn err_of<T: std::fmt::Debug>(
    result: Result<T, GovernanceWireError>,
) -> BoxResult<GovernanceWireError> {
    match result {
        Ok(value) => Err(format!("expected an error, got {value:?}").into()),
        Err(err) => Ok(err),
    }
}

/// A `CloseContext` action whose RFC 8785 form is exactly `len` bytes.
fn close_action_of_len(len: usize) -> BoxResult<Vec<u8>> {
    // {"CloseContext":{"reason":"…"}} is 30 bytes around the reason.
    let bytes = encode_action(&GovernanceAction::CloseContext {
        reason: Some("r".repeat(len - 30)),
    })?;
    assert_eq!(bytes.len(), len);
    Ok(bytes)
}

fn child_action() -> BoxResult<Vec<u8>> {
    Ok(encode_action(&GovernanceAction::CreateChildContext {
        params: Box::default(),
    })?)
}

fn vote_value(record: &VoteRecord) -> Value {
    Value::Array(vec![
        text(&record.voter_did.to_string()),
        uint(u64::from(record.vote.as_byte())),
        bin(&record.leaf_key_hash),
        uint(record.expires_epoch),
        bin(&record.signature),
    ])
}

fn block_value(record: &BlockProposalRecord) -> Value {
    Value::Array(vec![
        text(&record.proposer_did.to_string()),
        uint(record.anchor_seq),
        uint(record.expires_epoch),
        bin(&record.leaf_key_hash),
        bin(&record.signature),
    ])
}

fn proposal_items(record: &ProposalRecord) -> Vec<Value> {
    let mut items = vec![
        text(&record.proposer_did.to_string()),
        bin(&record.action_bytes),
        uint(record.anchor_seq),
        uint(record.expires_epoch),
        bin(&record.leaf_key_hash),
        bin(&record.signature),
    ];
    if let Some(child_params) = &record.child_params {
        items.push(bin(child_params));
    }
    items
}

fn reset_value(record: &ResetRequestRecord) -> Value {
    Value::Array(vec![
        text(&record.member_did.to_string()),
        uint(record.last_known_epoch),
        uint(record.reset_counter),
        uint(record.member_since),
        bin(&record.key_package_hash),
        bin(&record.replaced_leaf_key_hash),
        text(&record.reason),
        bin(&record.nonce),
        uint(record.timestamp),
        bin(&record.signature),
    ])
}

fn body_value(body: &GovernanceBody) -> Value {
    Value::Array(vec![
        body.proposal.as_ref().map_or(Value::Nil, block_value),
        Value::Array(body.votes.iter().map(vote_value).collect()),
        Value::Array(body.leaves.iter().map(|l| bin(l)).collect()),
        Value::Array(body.reset_requests.iter().map(reset_value).collect()),
    ])
}

/// A body of the four given items, written by `rmpv`.
fn raw_body(
    proposal: Value,
    votes: Vec<Value>,
    leaves: Vec<Value>,
    resets: Vec<Value>,
) -> BoxResult<Vec<u8>> {
    mp(&Value::Array(vec![
        proposal,
        Value::Array(votes),
        Value::Array(leaves),
        Value::Array(resets),
    ]))
}

/// A vote message whose vote record is `items`, written by `rmpv`.
fn raw_vote_message(items: Value) -> BoxResult<Vec<u8>> {
    mp(&Value::Array(vec![bin(&[0; 32]), items]))
}

/// The items of a vote record with item `index` replaced by `value`.
fn vote_items_with(f: Fx, index: usize, value: Value) -> Value {
    let mut items = vote_value(&f.vote(VoteChoice::Approve, 7));
    if let Value::Array(fields) = &mut items {
        fields[index] = value;
    }
    items
}

/// Encodes `body`, checks the bytes against `rmpv`'s encoding of the same
/// items, decodes them back, and returns them.
fn round_trip(body: &GovernanceBody) -> BoxResult<Vec<u8>> {
    let bytes = body.encode()?;
    assert_eq!(bytes, mp(&body_value(body))?);
    assert_eq!(&GovernanceBody::decode(&bytes)?, body);
    Ok(bytes)
}

/// One leaf whose leaves array, header included, takes `array_len` bytes.
fn leaves_of_array_len(array_len: usize) -> Vec<Vec<u8>> {
    // fixarray (1) + bin16 header (3) + payload.
    vec![vec![0xab; array_len - 4]]
}

/// The nil-proposal body of one leaf, with the leaf's `bin8` header at index 4.
const SMALL_BODY: [u8; 8] = [0x94, 0xc0, 0x90, 0x91, 0xc4, 0x01, 0xaa, 0x90];

// ---------------------------------------------------------------------------
// Criterion 2: layouts, round trips and sizes
// ---------------------------------------------------------------------------

#[test]
fn body_with_nil_proposal_and_zero_votes_round_trips() -> TestResult {
    let body = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: vec![b"leaf".to_vec()],
        reset_requests: Vec::new(),
    };
    // Hand-written: fixarray 4, nil, fixarray 0, fixarray 1 [bin8 4 "leaf"],
    // fixarray 0.
    let expected = [
        0x94, 0xc0, 0x90, 0x91, 0xc4, 0x04, b'l', b'e', b'a', b'f', 0x90,
    ];
    assert_eq!(round_trip(&body)?, expected);
    Ok(())
}

#[test]
fn body_with_96_votes_round_trips() -> TestResult {
    let f = fx()?;
    let body = GovernanceBody {
        proposal: Some(f.block(4, 7)),
        votes: vec![f.vote(VoteChoice::Approve, 7); 96],
        leaves: vec![b"leaf".to_vec()],
        reset_requests: Vec::new(),
    };
    let bytes = round_trip(&body)?;
    let mut block_bytes = Vec::new();
    f.block(4, 7).write(&mut block_bytes)?;
    // array16 header for 96 votes.
    let votes_at = 1 + block_bytes.len();
    assert_eq!(
        bytes.get(votes_at..votes_at + 3),
        Some(&[0xdc, 0x00, 0x60][..])
    );
    Ok(())
}

#[test]
fn body_with_16_leaves_round_trips() -> TestResult {
    let f = fx()?;
    round_trip(&GovernanceBody {
        proposal: Some(f.block(4, 7)),
        votes: vec![f.vote(VoteChoice::Approve, 7)],
        leaves: (0u8..16).map(|i| vec![i; 300]).collect(),
        reset_requests: Vec::new(),
    })?;
    Ok(())
}

#[test]
fn body_with_16_reset_requests_round_trips() -> TestResult {
    let f = fx()?;
    round_trip(&GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: (0u8..16).map(|i| vec![i; 40]).collect(),
        reset_requests: vec![f.reset("extended offline (8 days)", 42); 16],
    })?;
    Ok(())
}

#[test]
fn vote_record_with_uint64_expiry_encodes_in_169_bytes() -> TestResult {
    let f = fx()?;
    let message = VoteMessage {
        proposal_id: [0x99; 32],
        vote: f.vote(VoteChoice::Withdraw, u64::MAX),
    };
    let bytes = message.encode()?;
    assert_eq!(
        bytes,
        mp(&Value::Array(vec![
            bin(&message.proposal_id),
            vote_value(&message.vote)
        ]))?
    );
    // Message: fixarray (1) + bin8 32 (34) + the vote record.
    assert_eq!(bytes.len() - 1 - 34, 169);
    assert_eq!(VoteMessage::decode(&bytes)?, message);
    Ok(())
}

#[test]
fn proposal_record_with_uint64_integers_encodes_in_180_plus_action_bytes() -> TestResult {
    let record = fx()?.proposal(close_action_of_len(300)?, u64::MAX, u64::MAX);
    let bytes = record.encode()?;
    assert_eq!(bytes, mp(&Value::Array(proposal_items(&record)))?);
    assert_eq!(bytes.len(), 180 + 300);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

#[test]
fn proposal_record_with_largest_action_encodes_in_180_plus_8192() -> TestResult {
    let action = close_action_of_len(MAX_GOVERNANCE_ACTION_BYTES)?;
    let record = fx()?.proposal(action, u64::MAX, u64::MAX);
    let bytes = record.encode()?;
    assert_eq!(bytes.len(), 180 + 8_192);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

#[test]
fn proposal_record_for_create_child_context_holds_seven_items() -> TestResult {
    let mut record = fx()?.proposal(child_action()?, 4, 7);
    record.child_params = Some(vec![0x5a; 200]);
    let bytes = record.encode()?;
    assert_eq!(bytes.first(), Some(&0x97));
    assert_eq!(bytes, mp(&Value::Array(proposal_items(&record)))?);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

#[test]
fn proposal_record_rejects_child_params_over_limit() -> TestResult {
    let mut record = fx()?.proposal(child_action()?, 4, 7);
    record.child_params = Some(vec![0; MAX_CHILD_PARAMS_BYTES + 1]);
    let expected = GovernanceWireError::ChildParamsTooLarge {
        size: MAX_CHILD_PARAMS_BYTES + 1,
        max: MAX_CHILD_PARAMS_BYTES,
    };
    assert_eq!(record.encode(), Err(expected.clone()));
    let bytes = mp(&Value::Array(proposal_items(&record)))?;
    assert_eq!(ProposalRecord::decode(&bytes), Err(expected));
    Ok(())
}

#[test]
fn block_proposal_record_with_uint64_integers_encodes_in_177_bytes() -> TestResult {
    let f = fx()?;
    let record = f.block(u64::MAX, u64::MAX);
    let mut bytes = Vec::new();
    record.write(&mut bytes)?;
    assert_eq!(bytes, mp(&block_value(&record))?);
    assert_eq!(bytes.len(), 177);
    // The proposal record with the same values, less its action bytes.
    let full = f.proposal(close_action_of_len(300)?, u64::MAX, u64::MAX);
    assert_eq!(full.to_block_record(), record);
    Ok(())
}

#[test]
fn reset_request_record_with_256_byte_reason_encodes_in_506_bytes() -> TestResult {
    let record = fx()?.max_reset();
    let mut bytes = Vec::new();
    record.write(&mut bytes)?;
    assert_eq!(bytes, mp(&reset_value(&record))?);
    assert_eq!(bytes.len(), 506);
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 3: one rejection each
// ---------------------------------------------------------------------------

#[test]
fn decoder_rejects_non_minimal_string_header() -> TestResult {
    // voter_did written with str16 although str8 holds 56 bytes.
    let message = VoteMessage {
        proposal_id: [0; 32],
        vote: fx()?.vote(VoteChoice::Approve, 7),
    };
    let mut bytes = message.encode()?;
    let at = 1 + 34 + 1;
    assert_eq!(bytes.get(at..at + 2), Some(&[0xd9, 56][..]));
    bytes.splice(at..at + 2, [0xda, 0x00, 56]);
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::NonMinimalHeader { item: Item::String })
    );
    Ok(())
}

#[test]
fn decoder_rejects_non_minimal_binary_header() {
    // A 1-byte leaf written with bin16.
    let bytes = [0x94, 0xc0, 0x90, 0x91, 0xc5, 0x00, 0x01, 0xaa, 0x90];
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::NonMinimalHeader { item: Item::Binary })
    );
}

#[test]
fn decoder_rejects_non_minimal_array_header() {
    // The body array written with array16 although fixarray holds 4.
    let mut bytes = SMALL_BODY.to_vec();
    bytes.splice(0..1, [0xdc, 0x00, 0x04]);
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::NonMinimalHeader { item: Item::Array })
    );
}

#[test]
fn decoder_rejects_non_minimal_integer_header() -> TestResult {
    // expires_epoch 7 written as uint8 although a positive fixint holds it.
    let mut bytes = VoteMessage {
        proposal_id: [0; 32],
        vote: fx()?.vote(VoteChoice::Approve, 7),
    }
    .encode()?;
    let at = 1 + 34 + 1 + 58 + 1 + 34;
    assert_eq!(bytes.get(at), Some(&0x07));
    bytes.splice(at..=at, [0xcc, 0x07]);
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::NonMinimalHeader {
            item: Item::Integer
        })
    );
    Ok(())
}

/// A header of `marker` followed by the big-endian `value` in `width` bytes.
fn header(marker: u8, width: usize, value: u64) -> Vec<u8> {
    let mut out = vec![marker];
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
    out
}

/// The decoder's answer to a header that is longer than its value needs.
const fn non_minimal<T>(item: Item) -> Result<T, GovernanceWireError> {
    Err(GovernanceWireError::NonMinimalHeader { item })
}

/// Every multi-byte header width, at the least value it may carry and one
/// below it: the first is accepted, the second is `NonMinimalHeader`.
#[test]
fn every_header_width_rejects_a_value_one_below_its_minimum() -> TestResult {
    for (marker, width, min) in [
        (0xcc, 1, 1u64 << 7),
        (0xcd, 2, 1 << 8),
        (0xce, 4, 1 << 16),
        (0xcf, 8, 1 << 32),
    ] {
        assert_eq!(
            Reader::new(&header(marker, width, min)).uint(),
            Ok(min),
            "{marker:#x}"
        );
        assert_eq!(
            Reader::new(&header(marker, width, min - 1)).uint(),
            non_minimal(Item::Integer),
            "{marker:#x}"
        );
    }
    for (marker, width, min) in [(0xd9, 1, 32usize), (0xda, 2, 1 << 8), (0xdb, 4, 1 << 16)] {
        for len in [min, min - 1] {
            let mut bytes = header(marker, width, u64::try_from(len)?);
            bytes.resize(bytes.len() + len, b'a');
            let want = if len == min {
                Ok(len)
            } else {
                non_minimal(Item::String)
            };
            assert_eq!(
                Reader::new(&bytes).str(Field::Reason).map(str::len),
                want,
                "{marker:#x}"
            );
        }
    }
    for (marker, width, min) in [(0xc5, 2, 1usize << 8), (0xc6, 4, 1 << 16)] {
        for len in [min, min - 1] {
            let mut bytes = header(marker, width, u64::try_from(len)?);
            bytes.resize(bytes.len() + len, 0xaa);
            let want = if len == min {
                Ok(len)
            } else {
                non_minimal(Item::Binary)
            };
            assert_eq!(
                Reader::new(&bytes).bin().map(<[u8]>::len),
                want,
                "{marker:#x}"
            );
        }
    }
    for (marker, width, min) in [(0xdc, 2, 16usize), (0xdd, 4, 1 << 16)] {
        let at_min = header(marker, width, u64::try_from(min)?);
        assert_eq!(Reader::new(&at_min).array(), Ok(min), "{marker:#x}");
        let below = header(marker, width, u64::try_from(min - 1)?);
        assert_eq!(
            Reader::new(&below).array(),
            non_minimal(Item::Array),
            "{marker:#x}"
        );
    }
    Ok(())
}

#[test]
fn decoder_rejects_vote_record_of_other_than_five_items() -> TestResult {
    let mut items = vote_value(&fx()?.vote(VoteChoice::Approve, 7));
    if let Value::Array(fields) = &mut items {
        fields.pop();
    }
    assert_eq!(
        VoteMessage::decode(&raw_vote_message(items)?),
        Err(GovernanceWireError::ItemCount {
            record: Record::Vote,
            found: 4
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_vote_message_of_other_than_two_items() -> TestResult {
    let vote = vote_value(&fx()?.vote(VoteChoice::Approve, 7));
    let bytes = mp(&Value::Array(vec![bin(&[0; 32]), vote, Value::Nil]))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::ItemCount {
            record: Record::VoteMessage,
            found: 3
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_reset_request_record_of_other_than_ten_items() -> TestResult {
    let mut record = reset_value(&fx()?.reset("extended offline (8 days)", 1));
    if let Value::Array(items) = &mut record {
        items.pop();
    }
    let bytes = raw_body(Value::Nil, Vec::new(), vec![bin(b"l")], vec![record])?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::ItemCount {
            record: Record::ResetRequest,
            found: 9
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_trailing_bytes_after_body() {
    let mut bytes = SMALL_BODY.to_vec();
    bytes.push(0x00);
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::TrailingBytes {
            record: Record::Body,
            count: 1
        })
    );
}

#[test]
fn decoder_rejects_body_array_of_other_than_four_items() {
    let three = [0x93, 0xc0, 0x90, 0x91, 0xc4, 0x01, 0xaa];
    let five = [0x95, 0xc0, 0x90, 0x91, 0xc4, 0x01, 0xaa, 0x90, 0x90];
    for (bytes, found) in [(&three[..], 3), (&five[..], 5)] {
        assert_eq!(
            GovernanceBody::decode(bytes),
            Err(GovernanceWireError::ItemCount {
                record: Record::Body,
                found
            })
        );
    }
}

#[test]
fn decoder_rejects_leaf_key_hash_of_wrong_length() -> TestResult {
    let bytes = raw_vote_message(vote_items_with(fx()?, 2, bin(&[0x11; 31])))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::FieldLength {
            field: Field::LeafKeyHash,
            expected: 32,
            found: 31
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_signature_of_wrong_length() -> TestResult {
    let bytes = raw_vote_message(vote_items_with(fx()?, 4, bin(&[0x22; 65])))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::FieldLength {
            field: Field::Signature,
            expected: 64,
            found: 65
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_vote_choice_above_2() -> TestResult {
    let bytes = raw_vote_message(vote_items_with(fx()?, 1, uint(3)))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::VoteChoice { value: 3 })
    );
    Ok(())
}

#[test]
fn decoder_rejects_more_than_96_votes() -> TestResult {
    let f = fx()?;
    let votes = vec![vote_value(&f.vote(VoteChoice::Approve, 7)); 97];
    let bytes = raw_body(
        block_value(&f.block(4, 7)),
        votes,
        vec![bin(b"l")],
        Vec::new(),
    )?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::TooManyVotes {
            count: 97,
            max: MAX_GOVERNANCE_APPROVALS
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_more_than_16_leaves() -> TestResult {
    let leaves = (0..17).map(|_| bin(b"l")).collect();
    let bytes = raw_body(Value::Nil, Vec::new(), leaves, Vec::new())?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::TooManyLeaves {
            count: 17,
            max: MAX_GOVERNANCE_LEAVES_PER_COMMIT
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_action_bytes_longer_than_8192() -> TestResult {
    let action = close_action_of_len(MAX_GOVERNANCE_ACTION_BYTES)?;
    let mut record = fx()?.proposal(action, 4, 7);
    record.action_bytes.push(b' ');
    let bytes = mp(&Value::Array(proposal_items(&record)))?;
    assert_eq!(
        ProposalRecord::decode(&bytes),
        Err(GovernanceWireError::ActionTooLarge {
            size: 8_193,
            max: MAX_GOVERNANCE_ACTION_BYTES
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_proposal_record_of_wrong_item_count() -> TestResult {
    let f = fx()?;
    let plain = f.proposal(ADD_MEMBER_JSON.as_bytes().to_vec(), 4, 7);
    let mut child = f.proposal(child_action()?, 4, 7);
    child.child_params = Some(vec![1, 2, 3]);

    let mut five = proposal_items(&plain);
    five.pop();
    let mut plain_seven = proposal_items(&plain);
    plain_seven.push(bin(&[1, 2, 3]));
    let mut child_six = proposal_items(&child);
    child_six.pop();
    let mut eight = proposal_items(&child);
    eight.push(bin(&[1]));

    for (items, found) in [(five, 5), (plain_seven, 7), (child_six, 6), (eight, 8)] {
        assert_eq!(
            ProposalRecord::decode(&mp(&Value::Array(items))?),
            Err(GovernanceWireError::ItemCount {
                record: Record::Proposal,
                found
            }),
            "{found} items"
        );
    }
    // The encoder refuses the same mismatches.
    let mut plain_with_child = plain;
    plain_with_child.child_params = Some(vec![1]);
    assert!(matches!(
        plain_with_child.encode(),
        Err(GovernanceWireError::ItemCount { found: 7, .. })
    ));
    child.child_params = None;
    assert!(matches!(
        child.encode(),
        Err(GovernanceWireError::ItemCount { found: 6, .. })
    ));
    Ok(())
}

#[test]
fn decoder_rejects_block_proposal_record_of_other_than_five_items() -> TestResult {
    let mut record = block_value(&fx()?.block(4, 7));
    if let Value::Array(items) = &mut record {
        items.pop();
    }
    let bytes = raw_body(record, Vec::new(), vec![bin(b"l")], Vec::new())?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::ItemCount {
            record: Record::BlockProposal,
            found: 4
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_reset_reason_longer_than_256() -> TestResult {
    let long = fx()?.reset(&"x".repeat(257), 1);
    let bytes = raw_body(
        Value::Nil,
        Vec::new(),
        vec![bin(b"l")],
        vec![reset_value(&long)],
    )?;
    let expected = GovernanceWireError::ResetReasonTooLong {
        size: 257,
        max: MAX_RESET_REASON_BYTES,
    };
    assert_eq!(GovernanceBody::decode(&bytes), Err(expected.clone()));
    // The encoder and the preimage refuse it too.
    let body = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: vec![b"l".to_vec()],
        reset_requests: vec![long.clone()],
    };
    assert_eq!(body.encode(), Err(expected.clone()));
    assert_eq!(long.preimage("c").digest(), Err(expected));
    Ok(())
}

#[test]
fn decoder_rejects_votes_with_nil_proposal() -> TestResult {
    let votes = vec![vote_value(&fx()?.vote(VoteChoice::Approve, 7))];
    let bytes = raw_body(Value::Nil, votes, vec![bin(b"l")], Vec::new())?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::VotesWithoutProposal)
    );
    Ok(())
}

#[test]
fn decoder_rejects_reset_requests_with_proposal() -> TestResult {
    let f = fx()?;
    let resets = vec![reset_value(&f.reset("extended offline (8 days)", 1))];
    let bytes = raw_body(
        block_value(&f.block(4, 7)),
        Vec::new(),
        vec![bin(b"l")],
        resets,
    )?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::ResetRequestsWithProposal)
    );
    Ok(())
}

#[test]
fn body_rejects_votes_other_than_approve() -> TestResult {
    let f = fx()?;
    for choice in [VoteChoice::Reject, VoteChoice::Withdraw] {
        let body = GovernanceBody {
            proposal: Some(f.block(4, 7)),
            votes: vec![f.vote(VoteChoice::Approve, 7), f.vote(choice, 7)],
            leaves: vec![b"l".to_vec()],
            reset_requests: Vec::new(),
        };
        let expected = GovernanceWireError::VoteNotApprove { choice };
        assert_eq!(body.encode(), Err(expected.clone()));
        assert_eq!(
            GovernanceBody::decode(&mp(&body_value(&body))?),
            Err(expected)
        );
    }
    Ok(())
}

#[test]
fn decoder_rejects_truncated_and_mistyped_items() -> TestResult {
    assert_eq!(
        GovernanceBody::decode(&SMALL_BODY[..5]),
        Err(GovernanceWireError::Truncated { item: Item::Binary })
    );
    // A signed integer where the layout names an unsigned one.
    let signed = Value::Integer((-1i64).into());
    let bytes = raw_vote_message(vote_items_with(fx()?, 3, signed))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::UnexpectedItem {
            expected: Item::Integer,
            marker: 0xff
        })
    );
    Ok(())
}

#[test]
fn decoder_rejects_identifier_not_in_text_form() -> TestResult {
    let short = text(&NEW_MEMBER[..55]);
    let bytes = raw_vote_message(vote_items_with(fx()?, 0, short))?;
    assert!(matches!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::InvalidIdentifier {
            field: Field::VoterDid,
            ..
        })
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criteria 4, 12 and 16: body sizes and limits
// ---------------------------------------------------------------------------

#[test]
fn body_max_votes_encodes_in_32022() -> TestResult {
    let bytes = round_trip(&fx()?.max_votes_body())?;
    assert_eq!(bytes.len(), 32_022);
    assert!(bytes.len() <= MAX_GOVERNANCE_BODY_BYTES);
    Ok(())
}

#[test]
fn body_16_resets_encodes_in_23718() -> TestResult {
    let body = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES),
        reset_requests: vec![fx()?.max_reset(); 16],
    };
    assert_eq!(round_trip(&body)?.len(), 23_718);
    Ok(())
}

#[test]
fn decoder_rejects_97th_vote() -> TestResult {
    // 97 maximum-size votes and a one-byte leaf fit in 32,764 bytes.
    let f = fx()?;
    let mut body = f.max_votes_body();
    body.leaves = vec![vec![0xab]];
    body.votes.push(f.vote(VoteChoice::Approve, u64::MAX));
    let bytes = mp(&body_value(&body))?;
    assert!(bytes.len() <= MAX_GOVERNANCE_BODY_BYTES, "{}", bytes.len());
    let expected = GovernanceWireError::TooManyVotes {
        count: 97,
        max: MAX_GOVERNANCE_APPROVALS,
    };
    assert_eq!(GovernanceBody::decode(&bytes), Err(expected.clone()));
    assert_eq!(body.encode(), Err(expected));
    Ok(())
}

#[test]
fn encoder_rejects_body_over_limit() -> TestResult {
    // 34 maximum-size reset requests and a full leaves array:
    // 1 + 1 + 1 + 15,616 + 3 + 34 × 506 = 32,826 bytes.
    let body = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES),
        reset_requests: vec![fx()?.max_reset(); 34],
    };
    let expected = GovernanceWireError::BodyTooLarge {
        size: 32_826,
        max: 32_764,
    };
    let err = err_of(body.encode())?;
    assert_eq!(err, expected);
    assert!(err.to_string().contains("32764"), "{err}");
    // The decoder refuses the same bytes before reading them.
    assert_eq!(
        GovernanceBody::decode(&mp(&body_value(&body))?),
        Err(expected)
    );
    Ok(())
}

/// The `Checkpoint` leaf of `07-trust-validation-and-capabilities.md`
/// §7.3.1.1 ("The leaf bound") with 95 cosignatures and every integer a
/// uint64, built from its positional layout with `rmpv`. Returns the
/// `CheckpointPayload` bytes and the `rmp_serde(Event)` bytes.
fn checkpoint_leaf() -> BoxResult<(Vec<u8>, Vec<u8>)> {
    let cosignature = Value::Array(vec![text(VOTER), bin(&[0x01; 32]), bin(&[0x02; 64])]);
    let payload = mp(&Value::Array(vec![
        uint(u64::MAX),   // checkpoint_seq
        bin(&[0x03; 32]), // merkle_root
        uint(u64::MAX),   // event_count
        bin(&[0x04; 32]), // last_event_hash
        bin(&[0x05; 32]), // state_snapshot_hash
        uint(u64::MAX),   // created_at
        bin(&[0x06; 32]), // creator_key_state_head
        bin(&[0x07; 64]), // signature
        Value::Array(vec![cosignature; 95]),
    ]))?;
    let event = mp(&Value::Array(vec![
        text("Checkpoint"),
        text(PROPOSER),
        uint(u64::MAX),
        uint(u64::MAX),
        Value::Array(vec![bin(&payload)]),
        Value::Array(vec![uint(0xff); 32]),
        bin(&[0x08; 64]),
        text("#active"),
        bin(&[0x09; 32]),
    ]))?;
    Ok((payload, event))
}

#[test]
fn checkpoint_body_encodes_in_15613() -> TestResult {
    let (payload, event) = checkpoint_leaf()?;
    assert_eq!(payload.len(), 15_338);
    assert_eq!(event.len(), 15_605);
    let body = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: vec![event],
        reset_requests: Vec::new(),
    };
    let bytes = round_trip(&body)?;
    assert_eq!(bytes.len(), 15_613);
    // The leaves array, after the body header, the nil and the empty votes
    // array and before the empty reset-request array: fixarray 1, a bin16
    // header of 15,605, the leaf.
    assert_eq!(bytes.len() - 3 - 1, 15_609);
    assert_eq!(bytes.get(3..7), Some(&[0x91, 0xc5, 0x3c, 0xf5][..]));
    Ok(())
}

#[test]
fn leaves_array_15617_rejected() -> TestResult {
    let leaf = vec![bin(&vec![0xab; 15_617 - 4])];
    let bytes = raw_body(Value::Nil, Vec::new(), leaf, Vec::new())?;
    let expected = GovernanceWireError::LeavesTooLarge {
        size: 15_617,
        max: MAX_GOVERNANCE_LEAF_BYTES,
    };
    assert_eq!(GovernanceBody::decode(&bytes), Err(expected.clone()));
    let over = GovernanceBody {
        proposal: None,
        votes: Vec::new(),
        leaves: leaves_of_array_len(15_617),
        reset_requests: Vec::new(),
    };
    assert_eq!(over.encode(), Err(expected));
    Ok(())
}

#[test]
fn empty_body_is_not_encoded() {
    assert_eq!(
        GovernanceBody::default().encode(),
        Err(GovernanceWireError::EmptyBody)
    );
    assert_eq!(
        GovernanceBody::decode(&[0x94, 0xc0, 0x90, 0x90, 0x90]),
        Err(GovernanceWireError::EmptyBody)
    );
}

#[test]
fn body_is_a_four_item_array() -> TestResult {
    let bytes = round_trip(&GovernanceBody {
        proposal: Some(fx()?.block(1, 2)),
        votes: Vec::new(),
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    })?;
    assert_eq!(bytes.first(), Some(&0x94));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5: preimages
// ---------------------------------------------------------------------------

/// `25-test-vectors.md` Vector 104's "SCP-PROPOSAL-V2:" preimage.
const V104_PROPOSAL_PREIMAGE: &str = "5343502d50524f504f53414c2d56323a000000446374782d64396336323637376562623230326363306333326636636435393031326638613032316465333335623162643138663831356562653930373334343638303938000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007";
/// Vector 104's proposal ID.
const V104_PROPOSAL_ID: &str = "98e7abf3ff2080c0a67084d92b6bf1299d66b2e96bc0cee38838a95a472600a2";
/// Vector 104's voter `leaf_key_hash`.
const V104_LEAF_KEY_HASH: &str = "77a8336abdcffcbd495ba0237415cad1eaad710505e61b3691c0227e2c158d63";
/// Vector 104's "SCP-VOTE-V2:" canonical hash.
const V104_VOTE_HASH: &str = "7b398f9d09d8a3f3230fe19a625d5a60247cae2fb069d115fd8fa153c06fe755";
/// Vector 104's proposer `leaf_key_hash`.
const V104_PROPOSER_LEAF_KEY_HASH: &str =
    "ac06286bdde466b208a7eb68be811760a9cfe9d76b5cd7298d68a0b3a8e11a86";
/// Vector 104's 163-byte "SCP-GOVERNANCE-PROPOSAL-V1:" preimage.
const V104_GOVERNANCE_PROPOSAL_PREIMAGE: &str = "5343502d474f5645524e414e43452d50524f504f53414c2d56313a000000446374782d6439633632363737656262323032636330633332663663643539303132663861303231646533333562316264313866383135656265393037333434363830393898e7abf3ff2080c0a67084d92b6bf1299d66b2e96bc0cee38838a95a472600a2ac06286bdde466b208a7eb68be811760a9cfe9d76b5cd7298d68a0b3a8e11a86";
/// Vector 104's "SCP-GOVERNANCE-PROPOSAL-V1:" canonical hash.
const V104_GOVERNANCE_PROPOSAL_HASH: &str =
    "53bf343410a6fac212c8561291921657b84a6bba68eb3cd326a0429ab0db2ec9";
/// SHA-256 of Vector 8's 243-byte "SCP-RESET-REQUEST-V2:" preimage.
const V8_RESET_HASH: &str = "297543898a4b59aa32bd65a6f008edc362f47875ab5eb9d485237a923ce8f76e";

#[test]
fn proposal_id_matches_vector_104() -> TestResult {
    let preimage = unhex(V104_PROPOSAL_PREIMAGE)?;
    assert_eq!(preimage.len(), 264);
    let expected = arr32(V104_PROPOSAL_ID)?;
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&preimage)), expected);
    let action_bytes = encode_action(&add_member(NEW_MEMBER))?;
    assert_eq!(action_bytes, ADD_MEMBER_JSON.as_bytes());
    let id = proposal_id(V104_CONTEXT, &fx()?.proposer, &action_bytes, 4, 7)?;
    assert_eq!(id, expected);
    Ok(())
}

#[test]
fn proposal_id_changes_with_each_field() -> TestResult {
    let f = fx()?;
    let action = ADD_MEMBER_JSON.as_bytes();
    let base = proposal_id(V104_CONTEXT, &f.proposer, action, 4, 7)?;
    let changed = [
        proposal_id("other", &f.proposer, action, 4, 7)?,
        proposal_id(V104_CONTEXT, &f.voter, action, 4, 7)?,
        proposal_id(V104_CONTEXT, &f.proposer, b"{}", 4, 7)?,
        proposal_id(V104_CONTEXT, &f.proposer, action, 5, 7)?,
        proposal_id(V104_CONTEXT, &f.proposer, action, 4, 8)?,
    ];
    for (i, other) in changed.into_iter().enumerate() {
        assert_ne!(other, base, "field {}", i + 1);
    }
    assert_eq!(
        proposal_id(V104_CONTEXT, &f.proposer, &[b' '; 8_193], 4, 7),
        Err(GovernanceWireError::ActionTooLarge {
            size: 8_193,
            max: MAX_GOVERNANCE_ACTION_BYTES
        })
    );
    Ok(())
}

#[test]
fn governance_proposal_digest_matches_vector_104() -> TestResult {
    let preimage = unhex(V104_GOVERNANCE_PROPOSAL_PREIMAGE)?;
    assert_eq!(preimage.len(), 163);
    let expected = arr32(V104_GOVERNANCE_PROPOSAL_HASH)?;
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&preimage)), expected);
    let digest = governance_proposal_digest(
        V104_CONTEXT,
        &arr32(V104_PROPOSAL_ID)?,
        &arr32(V104_PROPOSER_LEAF_KEY_HASH)?,
    )?;
    assert_eq!(digest, expected);
    Ok(())
}

#[test]
fn governance_proposal_digest_changes_with_each_field() -> TestResult {
    let pid = arr32(V104_PROPOSAL_ID)?;
    let lkh = arr32(V104_LEAF_KEY_HASH)?;
    let base = governance_proposal_digest(V104_CONTEXT, &pid, &lkh)?;
    let mut other_pid = pid;
    other_pid[0] ^= 1;
    let mut other_lkh = lkh;
    other_lkh[31] ^= 1;
    let changed = [
        governance_proposal_digest("other", &pid, &lkh)?,
        governance_proposal_digest(V104_CONTEXT, &other_pid, &lkh)?,
        governance_proposal_digest(V104_CONTEXT, &pid, &other_lkh)?,
    ];
    for (i, other) in changed.into_iter().enumerate() {
        assert_ne!(other, base, "field {}", i + 1);
    }
    Ok(())
}

#[test]
fn vote_digest_matches_vector_104() -> TestResult {
    let digest = vote_digest(
        V104_CONTEXT,
        &arr32(V104_PROPOSAL_ID)?,
        VoteChoice::Approve,
        &fx()?.voter,
        &arr32(V104_LEAF_KEY_HASH)?,
        7,
    )?;
    assert_eq!(digest, arr32(V104_VOTE_HASH)?);
    Ok(())
}

#[test]
fn vote_digest_changes_with_each_field() -> TestResult {
    let f = fx()?;
    let pid = arr32(V104_PROPOSAL_ID)?;
    let lkh = arr32(V104_LEAF_KEY_HASH)?;
    let mut other_pid = pid;
    other_pid[5] ^= 1;
    let mut other_lkh = lkh;
    other_lkh[9] ^= 1;
    let (ctx, approve) = (V104_CONTEXT, VoteChoice::Approve);
    let base = vote_digest(ctx, &pid, approve, &f.voter, &lkh, 7)?;
    let changed = [
        vote_digest("other", &pid, approve, &f.voter, &lkh, 7)?,
        vote_digest(ctx, &other_pid, approve, &f.voter, &lkh, 7)?,
        vote_digest(ctx, &pid, VoteChoice::Reject, &f.voter, &lkh, 7)?,
        vote_digest(ctx, &pid, VoteChoice::Withdraw, &f.voter, &lkh, 7)?,
        vote_digest(ctx, &pid, approve, &f.proposer, &lkh, 7)?,
        vote_digest(ctx, &pid, approve, &f.voter, &other_lkh, 7)?,
        vote_digest(ctx, &pid, approve, &f.voter, &lkh, 8)?,
    ];
    for (i, other) in changed.into_iter().enumerate() {
        assert_ne!(other, base, "change {}", i + 1);
    }
    Ok(())
}

fn v8_record(f: Fx) -> BoxResult<ResetRequestRecord> {
    Ok(ResetRequestRecord {
        member_did: f.sync_member,
        last_known_epoch: 42,
        reset_counter: 3,
        member_since: 7,
        key_package_hash: Sha256::digest(b"SCP test vector reset key package").into(),
        replaced_leaf_key_hash: Sha256::digest(b"SCP test vector reset replaced leaf key").into(),
        reason: ResetReason::extended_offline(691_200).to_string(),
        nonce: unhex("01020304050607080910111213141516")?
            .try_into()
            .map_err(|_| "not 16 bytes")?,
        timestamp: 1_700_000_000,
        signature: [0; 64],
    })
}

#[test]
fn reset_request_digest_matches_vector_8() -> TestResult {
    let record = v8_record(fx()?)?;
    assert_eq!(record.reason, "extended offline (8 days)");
    assert_eq!(
        record.preimage("sync-test-context").digest()?,
        arr32(V8_RESET_HASH)?
    );
    Ok(())
}

#[test]
fn reset_request_digest_changes_with_each_field() -> TestResult {
    let f = fx()?;
    let base = v8_record(f)?.preimage("sync-test-context").digest()?;
    let proposer = f.proposer;
    let edits: [&dyn Fn(&mut ResetRequestRecord); 9] = [
        &|r| r.member_did = proposer,
        &|r| r.last_known_epoch += 1,
        &|r| r.reset_counter += 1,
        &|r| r.member_since += 1,
        &|r| r.key_package_hash[0] ^= 1,
        &|r| r.replaced_leaf_key_hash[0] ^= 1,
        &|r| r.reason = "extended offline (9 days)".into(),
        &|r| r.nonce[15] ^= 1,
        &|r| r.timestamp += 1,
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut record = v8_record(f)?;
        edit(&mut record);
        let digest = record.preimage("sync-test-context").digest()?;
        assert_ne!(digest, base, "field {}", i + 2);
    }
    let other_context = v8_record(f)?.preimage("other").digest()?;
    assert_ne!(other_context, base, "context_id");
    Ok(())
}

#[test]
fn leaf_key_hash_is_sha256_of_the_signature_key() {
    let key = [0x04; 65];
    assert_eq!(leaf_key_hash(&key), <[u8; 32]>::from(Sha256::digest(key)));
}

// ---------------------------------------------------------------------------
// Criterion 8: the I-JSON bound on actions
// ---------------------------------------------------------------------------

#[test]
fn canonicalize_action_rejects_2pow53() -> TestResult {
    let err = err_of(encode_action(&GovernanceAction::ExtendTtl {
        additional_secs: 1 << 53,
    }))?;
    assert!(
        matches!(&err, GovernanceWireError::ActionNotIJson(v) if v.path == "/ExtendTtl/additional_secs"),
        "{err:?}"
    );
    // No GovernanceAction field is signed, so −2^53 reaches the range check
    // encode_action runs only as a JSON value.
    let negative = serde_json::json!({ "n": -9_007_199_254_740_992_i64 });
    assert!(crate::jcs::require_i_json_within(&negative, ACTION_INTEGER_BOUND).is_err());
    Ok(())
}

#[test]
fn canonicalize_action_accepts_2pow53_minus_1() -> TestResult {
    let bytes = encode_action(&GovernanceAction::ExtendTtl {
        additional_secs: (1 << 53) - 1,
    })?;
    assert_eq!(
        bytes,
        br#"{"ExtendTtl":{"additional_secs":9007199254740991}}"#
    );
    let negative = serde_json::json!({ "n": -9_007_199_254_740_991_i64 });
    assert!(crate::jcs::require_i_json_within(&negative, ACTION_INTEGER_BOUND).is_ok());
    Ok(())
}

#[test]
fn decode_action_rejects_non_canonical_and_undecodable_bytes() -> TestResult {
    let spaced = ADD_MEMBER_JSON.replacen('{', "{ ", 1);
    assert!(matches!(
        decode_action(spaced.as_bytes()),
        Err(GovernanceWireError::ActionNotCanonical)
    ));
    assert!(matches!(
        decode_action(b"not json"),
        Err(GovernanceWireError::ActionUndecodable(_))
    ));
    let decoded = decode_action(ADD_MEMBER_JSON.as_bytes())?;
    assert!(matches!(
        decoded,
        GovernanceAction::AddMember { did, role } if did.as_ref() == NEW_MEMBER && role == "member"
    ));
    Ok(())
}

#[test]
fn proposal_record_decoder_runs_the_action_checks() -> TestResult {
    let bad = br#"{"ExtendTtl":{"additional_secs":9007199254740992}}"#.to_vec();
    let bytes = mp(&Value::Array(proposal_items(&fx()?.proposal(bad, 4, 7))))?;
    assert!(matches!(
        ProposalRecord::decode(&bytes),
        Err(GovernanceWireError::ActionNotIJson(_))
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 9: reset reason text forms
// ---------------------------------------------------------------------------

#[test]
fn catch_up_failed_with_every_source_is_75_bytes() -> TestResult {
    let reason = ResetReason::CatchUpFailed {
        sources: CatchUpSources::new(&[
            CatchUpSource::WelcomeFastForward,
            CatchUpSource::RunningContextCatchUp,
            CatchUpSource::PeerRequest,
        ])?,
    };
    let text = reason.to_string();
    assert_eq!(
        text,
        "catch-up failed (tried: relay-backfill, peer-request, welcome-fast-forward)"
    );
    assert_eq!(text.len(), 75);
    assert_eq!(text.parse::<ResetReason>(), Ok(reason));
    Ok(())
}

#[test]
fn longest_extended_offline_is_39_bytes() {
    let reason = ResetReason::extended_offline(u64::MAX);
    let text = reason.to_string();
    assert_eq!(text, "extended offline (213503982334601 days)");
    assert_eq!(text.len(), 39);
    assert_eq!(text.parse::<ResetReason>(), Ok(reason));
    assert_eq!(
        "extended offline (213503982334602 days)".parse::<ResetReason>(),
        Err(ResetReasonError::OfflineDaysOutOfRange {
            days: "213503982334602".into(),
            max: OfflineDays::MAX
        })
    );
}

#[test]
fn reason_parser_rejects_empty_source_list() {
    assert_eq!(
        "catch-up failed (tried: )".parse::<ResetReason>(),
        Err(ResetReasonError::NoSources)
    );
    assert_eq!(CatchUpSources::new(&[]), Err(ResetReasonError::NoSources));
}

#[test]
fn reason_parser_rejects_repeated_source() {
    let repeated = ResetReasonError::RepeatedSource {
        catch_up_source: CatchUpSource::PeerRequest,
    };
    assert_eq!(
        "catch-up failed (tried: peer-request, peer-request)".parse::<ResetReason>(),
        Err(repeated.clone())
    );
    assert_eq!(
        CatchUpSources::new(&[CatchUpSource::PeerRequest, CatchUpSource::PeerRequest]),
        Err(repeated)
    );
}

#[test]
fn reason_parser_rejects_sources_out_of_order() {
    assert_eq!(
        "catch-up failed (tried: peer-request, relay-backfill)".parse::<ResetReason>(),
        Err(ResetReasonError::SourcesOutOfOrder)
    );
}

#[test]
fn reason_parser_rejects_unknown_source_name() {
    assert_eq!(
        "catch-up failed (tried: gossip)".parse::<ResetReason>(),
        Err(ResetReasonError::UnknownSource {
            name: "gossip".into()
        })
    );
}

#[test]
fn reason_parser_rejects_text_of_neither_form() {
    for text in [
        "",
        "offline",
        "extended offline (8 days",
        "extended offline ( days)",
        "extended offline (08 days)",
        "extended offline (-8 days)",
        "Extended offline (8 days)",
        "catch-up failed (tried: relay-backfill",
    ] {
        assert_eq!(
            text.parse::<ResetReason>(),
            Err(ResetReasonError::NotATextForm),
            "{text:?}"
        );
    }
    assert_eq!(
        "extended offline (0 days)".parse::<ResetReason>(),
        Ok(ResetReason::extended_offline(86_399))
    );
}

#[test]
fn reason_serde_goes_through_the_text_form() -> TestResult {
    let reason = ResetReason::extended_offline(691_200);
    let json = serde_json::to_string(&reason)?;
    assert_eq!(json, r#""extended offline (8 days)""#);
    assert_eq!(serde_json::from_str::<ResetReason>(&json)?, reason);
    assert!(serde_json::from_str::<ResetReason>(r#""offline""#).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// Criteria 10 and 11: identifiers in actions
// ---------------------------------------------------------------------------

fn add_member(did: &str) -> GovernanceAction {
    GovernanceAction::AddMember {
        did: DID::from(did),
        role: "member".into(),
    }
}

fn transfer_admin(did: &str) -> GovernanceAction {
    GovernanceAction::TransferAdmin {
        new_admin: DID::from(did),
    }
}

/// Checks that `encode_action` refuses `text` in `did` and in `new_admin`
/// with the parser's own error.
fn assert_identifier_refused(text: &str) -> TestResult {
    let Err(source) = Identifier::from_str(text) else {
        return Err(format!("{text:?} parses").into());
    };
    for (action, member) in [
        (add_member(text), "did"),
        (transfer_admin(text), "new_admin"),
    ] {
        assert!(
            matches!(
                encode_action(&action),
                Err(GovernanceWireError::InvalidActionIdentifier { member: m, source: s })
                    if m == member && s == source
            ),
            "{member}"
        );
    }
    Ok(())
}

#[test]
fn action_identifier_of_55_bytes_is_rejected() -> TestResult {
    assert_identifier_refused(&NEW_MEMBER[..55])
}

#[test]
fn action_identifier_of_57_bytes_is_rejected() -> TestResult {
    let long = format!("{NEW_MEMBER}a");
    assert_eq!(long.len(), 57);
    assert_identifier_refused(&long)
}

#[test]
fn action_identifier_of_56_invalid_bytes_is_rejected() -> TestResult {
    // 56 bytes, but the last character carries bits the 32-byte value
    // cannot hold.
    let invalid = format!("{}b", &NEW_MEMBER[..55]);
    assert_eq!(invalid.len(), 56);
    assert_identifier_refused(&invalid)
}

#[test]
fn action_identifier_of_56_valid_bytes_is_accepted() -> TestResult {
    for action in [add_member(NEW_MEMBER), transfer_admin(NEW_MEMBER)] {
        let bytes = encode_action(&action)?;
        let decoded = decode_action(&bytes)?;
        assert_eq!(encode_action(&decoded)?, bytes);
    }
    Ok(())
}

#[test]
fn nested_action_identifiers_are_checked() {
    let params = ContextParams {
        governance: GovernanceModel::Threshold {
            threshold: 1,
            signers: vec![DID::from(PROPOSER), DID::from("did:dht:z6MkBob")],
        },
        ..ContextParams::default()
    };
    assert!(matches!(
        check_action_identifiers(&GovernanceAction::CreateChildContext {
            params: Box::new(params),
        }),
        Err(GovernanceWireError::InvalidActionIdentifier {
            member: "signers",
            ..
        })
    ));
    let recovery = GovernanceAction::ReconfigureGovernance {
        changes: Vec::new(),
        justification: DeadlockJustification {
            unavailable_dids: vec![DID::from(PROPOSER)],
            missed_windows: vec![(DID::from("scp:"), 3)],
            detected_at: 0,
        },
    };
    assert!(matches!(
        check_action_identifiers(&recovery),
        Err(GovernanceWireError::InvalidActionIdentifier {
            member: "missed_windows",
            ..
        })
    ));
}

#[test]
fn add_member_action_bytes_hold_did_as_string() -> TestResult {
    let bytes = encode_action(&add_member(NEW_MEMBER))?;
    let json: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        json["AddMember"]["did"],
        serde_json::Value::String(NEW_MEMBER.into())
    );
    assert_eq!(fx()?.new_member.to_string(), NEW_MEMBER);
    Ok(())
}

// ---------------------------------------------------------------------------
// Property: every body the encoder accepts is rmpv's encoding and decodes back
// ---------------------------------------------------------------------------

fn fail(err: impl std::fmt::Display) -> proptest::test_runner::TestCaseError {
    proptest::test_runner::TestCaseError::fail(err.to_string())
}

proptest::proptest! {
    #[test]
    fn any_body_matches_rmpv_and_round_trips(
        with_proposal in proptest::bool::ANY,
        anchor_seq in proptest::num::u64::ANY,
        expires_epoch in proptest::num::u64::ANY,
        vote_expiries in proptest::collection::vec(proptest::num::u64::ANY, 0..4),
        leaves in proptest::collection::vec(
            proptest::collection::vec(proptest::num::u8::ANY, 0..300),
            1..17,
        ),
        reset_ints in proptest::collection::vec(proptest::num::u64::ANY, 0..3),
        offline_secs in proptest::num::u64::ANY,
    ) {
        let f = fx().map_err(fail)?;
        let reason = ResetReason::extended_offline(offline_secs);
        let text = reason.to_string();
        let body = GovernanceBody {
            proposal: with_proposal.then(|| f.block(anchor_seq, expires_epoch)),
            votes: if with_proposal {
                vote_expiries.iter().map(|&e| f.vote(VoteChoice::Approve, e)).collect()
            } else {
                Vec::new()
            },
            leaves,
            reset_requests: if with_proposal {
                Vec::new()
            } else {
                reset_ints.iter().map(|&n| f.reset(&text, n)).collect()
            },
        };
        round_trip(&body).map_err(fail)?;
        proptest::prop_assert_eq!(text.parse::<ResetReason>(), Ok(reason));
    }
}
