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
use crate::context::genesis::MAX_OPERATORS;
use crate::context::governance::DeadlockJustification;
use crate::context::governance::GovernanceModelConfig;
use crate::context::governance::child_params::{ChildOperator, ChildParams, ChildParamsConfig};
use crate::context::params::{ContextParams, GenesisParams};
use crate::context::roles::RoleDefinition;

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
const V104_CONTEXT: &str = "ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8";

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

/// A composite signature of the largest length, 4,730 bytes of `byte`. The
/// codec checks lengths and encodings; `in_group` checks signatures.
fn sig(byte: u8) -> LeafSignature {
    LeafSignature(vec![byte; MAX_SIGNATURE_LEN])
}

impl Fx {
    fn vote(self, choice: VoteChoice, expires_epoch: u64) -> VoteRecord {
        VoteRecord {
            voter_did: self.voter,
            vote: choice,
            leaf_key_hash: [0x11; 32],
            expires_epoch,
            signature: sig(0x22),
        }
    }

    fn block(self, anchor_seq: u64, expires_epoch: u64) -> BlockProposalRecord {
        BlockProposalRecord {
            proposer_did: self.proposer,
            anchor_seq,
            expires_epoch,
            leaf_key_hash: [0x33; 32],
            signature: sig(0x44),
        }
    }

    fn approval(self, expires_epoch: u64) -> ApprovalRecord {
        ApprovalRecord {
            voter_did: self.voter,
            leaf_key_hash: [0x11; 32],
            expires_epoch,
            signature: sig(0x22),
        }
    }

    fn proposal(self, action: ActionBytes, anchor_seq: u64, expires_epoch: u64) -> ProposalRecord {
        ProposalRecord {
            proposer_did: self.proposer,
            action,
            anchor_seq,
            expires_epoch,
            leaf_key_hash: [0x33; 32],
            signature: sig(0x44),
            child_params: None,
        }
    }

    const fn reset(self, reason: ResetReason, ints: u64) -> ResetRequestRecord {
        ResetRequestRecord {
            member_did: self.new_member,
            last_known_epoch: ints,
            reset_counter: ints,
            member_since: ints,
            key_package_hash: [0x55; 32],
            replaced_leaf_key_hash: [0x66; 32],
            reason,
            nonce: [0x77; 16],
            timestamp: ints,
            signature_digest: [0x88; 32],
        }
    }

    /// A body holding the largest block proposal record, 96 vote digests and
    /// a full leaves array.
    fn max_votes_body(self) -> BoxResult<GovernanceBody> {
        Ok(GovernanceBody::Proposal {
            proposal: self.block(u64::MAX, u64::MAX),
            vote_digests: vec![self.approval(u64::MAX).digest()?; MAX_GOVERNANCE_APPROVALS],
            leaves: leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES),
        })
    }

    /// The largest reset-request record a member can sign: its 75-byte
    /// reason is the longest text form, and every integer is a uint64.
    fn max_reset(self) -> BoxResult<ResetRequestRecord> {
        Ok(self.reset(every_source_failed()?, u64::MAX))
    }
}

/// `catch-up failed (tried: relay-backfill, peer-request,
/// welcome-fast-forward)`, the longest reason text form.
fn every_source_failed() -> BoxResult<ResetReason> {
    Ok(ResetReason::CatchUpFailed {
        sources: CatchUpSources::new(&CatchUpSource::ALL)?,
    })
}

const EIGHT_DAYS: ResetReason = ResetReason::extended_offline(691_200);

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
fn close_action_of_len(len: usize) -> BoxResult<ActionBytes> {
    // {"CloseContext":{"reason":"…"}} is 30 bytes around the reason.
    let action = encode_action(&GovernanceAction::CloseContext {
        reason: Some("r".repeat(len - 30)),
    })?;
    assert_eq!(action.as_bytes().len(), len);
    Ok(action)
}

/// A §25.37 fixture identifier.
fn fixture_identifier(label: &str) -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(format!("SCP test vector identifier {label}").as_bytes()).into(),
    )
}

/// `ContextParams::TEST_ADMIN`, the `admin_did` of `for_test`'s
/// `SingleAdmin`.
fn child_admin() -> Identifier {
    fixture_identifier("genesis operator admin")
}

/// `child_params` over `for_test`'s `c` with its admin as the one operator.
fn child_params() -> BoxResult<ChildParams> {
    Ok(ChildParams::new(ChildParamsConfig {
        c_child: GenesisParams::encode(&ContextParams::for_test())?,
        creator: child_admin(),
        operator_threshold: 1,
        operators: vec![ChildOperator {
            operator: child_admin(),
            role: "admin".to_owned(),
        }],
        leaf_operator: child_admin(),
    })?)
}

/// The `CreateChildContext` action carrying `child_params`' `match_hash`.
fn child_action_for(child_params: &ChildParams) -> BoxResult<ActionBytes> {
    Ok(encode_action(&GovernanceAction::CreateChildContext {
        match_hash: child_params.match_hash(),
    })?)
}

/// A `CreateChildContext` proposal record with its `child_params`.
fn child_record(f: Fx) -> BoxResult<ProposalRecord> {
    let child_params = child_params()?;
    let mut record = f.proposal(child_action_for(&child_params)?, 4, 7);
    record.child_params = Some(child_params);
    Ok(record)
}

fn add_member_action() -> BoxResult<ActionBytes> {
    Ok(encode_action(&add_member(NEW_MEMBER))?)
}

fn vote_value(record: &VoteRecord) -> Value {
    Value::Array(vec![
        text(&record.voter_did.to_string()),
        uint(u64::from(record.vote.as_byte())),
        bin(&record.leaf_key_hash),
        uint(record.expires_epoch),
        bin(record.signature.as_bytes()),
    ])
}

fn block_value(record: &BlockProposalRecord) -> Value {
    Value::Array(vec![
        text(&record.proposer_did.to_string()),
        uint(record.anchor_seq),
        uint(record.expires_epoch),
        bin(&record.leaf_key_hash),
        bin(record.signature.as_bytes()),
    ])
}

fn proposal_items(record: &ProposalRecord) -> Vec<Value> {
    proposal_items_with_action(record, record.action.as_bytes())
}

/// The items of `record` with `action_bytes` in place of its action, for
/// bytes no `ActionBytes` can hold.
fn proposal_items_with_action(record: &ProposalRecord, action_bytes: &[u8]) -> Vec<Value> {
    let mut items = vec![
        text(&record.proposer_did.to_string()),
        bin(action_bytes),
        uint(record.anchor_seq),
        uint(record.expires_epoch),
        bin(&record.leaf_key_hash),
        bin(record.signature.as_bytes()),
    ];
    if let Some(child_params) = &record.child_params {
        items.push(bin(child_params.as_bytes()));
    }
    items
}

fn reset_value(record: &ResetRequestRecord) -> Value {
    reset_value_with_reason(record, &record.reason.to_string())
}

/// The items of `record` with `reason` in place of its reason's text form,
/// for text no `ResetReason` writes.
fn reset_value_with_reason(record: &ResetRequestRecord, reason: &str) -> Value {
    Value::Array(vec![
        text(&record.member_did.to_string()),
        uint(record.last_known_epoch),
        uint(record.reset_counter),
        uint(record.member_since),
        bin(&record.key_package_hash),
        bin(&record.replaced_leaf_key_hash),
        text(reason),
        bin(&record.nonce),
        uint(record.timestamp),
        bin(&record.signature_digest),
    ])
}

fn body_value(body: &GovernanceBody) -> Value {
    let leaves = Value::Array(body.leaves().iter().map(|l| bin(l)).collect());
    match body {
        GovernanceBody::Proposal {
            proposal,
            vote_digests,
            ..
        } => Value::Array(vec![
            block_value(proposal),
            Value::Array(vote_digests.iter().map(|d| bin(d)).collect()),
            leaves,
            Value::Array(Vec::new()),
        ]),
        GovernanceBody::NoProposal { reset_requests, .. } => Value::Array(vec![
            Value::Nil,
            Value::Array(Vec::new()),
            leaves,
            Value::Array(reset_requests.iter().map(reset_value).collect()),
        ]),
    }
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
    let body = GovernanceBody::NoProposal {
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
fn body_with_96_vote_digests_round_trips() -> TestResult {
    let f = fx()?;
    let digest = f.approval(7).digest()?;
    let body = GovernanceBody::Proposal {
        proposal: f.block(4, 7),
        vote_digests: vec![digest; 96],
        leaves: vec![b"leaf".to_vec()],
    };
    let bytes = round_trip(&body)?;
    let mut block_bytes = Vec::new();
    f.block(4, 7).write(&mut block_bytes)?;
    // array16 header for 96 digests, then the first digest as a bin8 of 32.
    let votes_at = 1 + block_bytes.len();
    assert_eq!(
        bytes.get(votes_at..votes_at + 5),
        Some(&[0xdc, 0x00, 0x60, 0xc4, 0x20][..])
    );
    assert_eq!(bytes.get(votes_at + 5..votes_at + 37), Some(&digest[..]));
    assert_eq!(body.vote_digests(), &[digest; 96][..]);
    Ok(())
}

#[test]
fn body_with_16_leaves_round_trips() -> TestResult {
    let f = fx()?;
    round_trip(&GovernanceBody::Proposal {
        proposal: f.block(4, 7),
        vote_digests: vec![f.approval(7).digest()?],
        leaves: (0u8..16).map(|i| vec![i; 300]).collect(),
    })?;
    Ok(())
}

#[test]
fn body_with_16_reset_requests_round_trips() -> TestResult {
    let f = fx()?;
    round_trip(&GovernanceBody::NoProposal {
        leaves: (0u8..16).map(|i| vec![i; 40]).collect(),
        reset_requests: vec![f.reset(EIGHT_DAYS, 42); 16],
    })?;
    Ok(())
}

/// Criterion 2: the largest vote record, a uint64 expiry and a 4,730-byte
/// signature, is 1 + 58 + 1 + 34 + 9 + 4,733 = 4,836 bytes.
#[test]
fn vote_record_with_uint64_expiry_encodes_in_4836_bytes() -> TestResult {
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
    assert_eq!(bytes.len() - 1 - 34, 4_836);
    assert_eq!(message.vote.encode()?.len(), MAX_VOTE_RECORD_BYTES);
    assert_eq!(VoteMessage::decode(&bytes)?, message);
    Ok(())
}

/// Criterion 2: 1 + 58 + 3 + 9 + 9 + 34 + 4,733 = 4,847 bytes plus the
/// action bytes, whose `bin16` header the 3 counts.
#[test]
fn proposal_record_with_uint64_integers_encodes_in_4847_plus_action_bytes() -> TestResult {
    let record = fx()?.proposal(close_action_of_len(300)?, u64::MAX, u64::MAX);
    let bytes = record.encode()?;
    assert_eq!(bytes, mp(&Value::Array(proposal_items(&record)))?);
    assert_eq!(bytes.len(), 4_847 + 300);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

#[test]
fn proposal_record_with_largest_action_encodes_in_4847_plus_8192() -> TestResult {
    let action = close_action_of_len(MAX_GOVERNANCE_ACTION_BYTES)?;
    let record = fx()?.proposal(action, u64::MAX, u64::MAX);
    let bytes = record.encode()?;
    assert_eq!(bytes.len(), 4_847 + 8_192);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

#[test]
fn proposal_record_for_create_child_context_holds_seven_items() -> TestResult {
    let record = child_record(fx()?)?;
    let bytes = record.encode()?;
    assert_eq!(bytes.first(), Some(&0x97));
    assert_eq!(bytes, mp(&Value::Array(proposal_items(&record)))?);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

/// An item 7 one byte over the limit is refused before
/// `ChildParams::decode` reads it: the zero bytes would otherwise fail as a
/// truncated `c_child`.
#[test]
fn proposal_record_rejects_child_params_over_limit() -> TestResult {
    let record = child_record(fx()?)?;
    let mut items = proposal_items(&record);
    items.pop();
    items.push(bin(&vec![0; MAX_CHILD_PARAMS_BYTES + 1]));
    assert_eq!(
        ProposalRecord::decode(&mp(&Value::Array(items))?),
        Err(GovernanceWireError::ChildParamsTooLarge {
            size: MAX_CHILD_PARAMS_BYTES + 1,
            max: MAX_CHILD_PARAMS_BYTES,
        })
    );
    Ok(())
}

/// Criterion 2: 1 + 58 + 9 + 9 + 34 + 4,733 = 4,844 bytes.
#[test]
fn block_proposal_record_with_uint64_integers_encodes_in_4844_bytes() -> TestResult {
    let f = fx()?;
    let record = f.block(u64::MAX, u64::MAX);
    let mut bytes = Vec::new();
    record.write(&mut bytes)?;
    assert_eq!(bytes, mp(&block_value(&record))?);
    assert_eq!(bytes.len(), 4_844);
    // The proposal record with the same values, less its action bytes.
    let full = f.proposal(close_action_of_len(300)?, u64::MAX, u64::MAX);
    assert_eq!(full.to_block_record(), record);
    Ok(())
}

/// Spec 07 §7.3.1.1 sizes the reset-request record at its 256-byte `reason`
/// bound: 474 bytes, its tenth item the 32-byte `signature_digest`. No
/// `ResetReason` writes 256 bytes (its longest text form is 75), so the 474
/// bytes are written by `rmpv`; the decoder accepts the length and then
/// refuses the text, which is neither text form.
#[test]
fn reset_request_record_with_256_byte_reason_is_474_bytes_and_refused() -> TestResult {
    let record = fx()?.max_reset()?;
    let bytes = mp(&reset_value_with_reason(
        &record,
        &"x".repeat(MAX_RESET_REASON_BYTES),
    ))?;
    assert_eq!(bytes.len(), 474);
    assert_eq!(
        ResetRequestRecord::decode(&bytes),
        Err(GovernanceWireError::InvalidReason(
            ResetReasonError::NotATextForm
        ))
    );
    Ok(())
}

/// The largest record a member signs: the 474-byte layout with a 75-byte
/// reason in a `str8` header, 474 − (3 + 256) + (2 + 75) = 292 bytes.
#[test]
fn largest_signable_reset_request_record_encodes_in_292_bytes() -> TestResult {
    let record = fx()?.max_reset()?;
    let bytes = record.encode()?;
    assert_eq!(bytes, mp(&reset_value(&record))?);
    assert_eq!(bytes.len(), 292);
    assert_eq!(ResetRequestRecord::decode(&bytes)?, record);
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
    let mut record = reset_value(&fx()?.reset(EIGHT_DAYS, 1));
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

/// A signature one byte longer than a composite signature is refused; one
/// of 4,730 bytes, and one of 4,635, decode, because `in_group` checks the
/// signature.
#[test]
fn decoder_rejects_signature_longer_than_4730_bytes() -> TestResult {
    let long = vec![0x22; MAX_SIGNATURE_LEN + 1];
    let bytes = raw_vote_message(vote_items_with(fx()?, 4, bin(&long)))?;
    assert_eq!(
        VoteMessage::decode(&bytes),
        Err(GovernanceWireError::SignatureTooLong {
            size: 4_731,
            max: 4_730
        })
    );
    assert_eq!(
        LeafSignature::new(long),
        Err(GovernanceWireError::SignatureTooLong {
            size: 4_731,
            max: 4_730
        })
    );
    for len in [MIN_SIGNATURE_LEN, MAX_SIGNATURE_LEN] {
        let bytes = raw_vote_message(vote_items_with(fx()?, 4, bin(&vec![0x22; len])))?;
        assert_eq!(
            VoteMessage::decode(&bytes)?.vote.signature.as_bytes().len(),
            len
        );
    }
    Ok(())
}

/// A signature shorter than the shortest composite signature, 4,635 bytes,
/// is refused by the decoder and by [`LeafSignature::new`]: an empty one, a
/// 64-byte P-256 one, and one a byte short (`09-security-model.md` §9.5).
#[test]
fn decoder_rejects_signature_shorter_than_4635_bytes() -> TestResult {
    for len in [0, 64, MIN_SIGNATURE_LEN - 1] {
        let short = vec![0x22; len];
        let refusal = Some(GovernanceWireError::SignatureTooShort {
            size: len,
            min: 4_635,
        });
        let bytes = raw_vote_message(vote_items_with(fx()?, 4, bin(&short)))?;
        assert_eq!(VoteMessage::decode(&bytes).err(), refusal, "{len} bytes");
        assert_eq!(LeafSignature::new(short).err(), refusal, "{len} bytes");
    }
    Ok(())
}

/// A reset-request record's tenth item is a 32-byte digest; the 64-byte
/// signature it once held is refused.
#[test]
fn decoder_rejects_reset_request_signature_digest_of_wrong_length() -> TestResult {
    let record = fx()?.reset(EIGHT_DAYS, 1);
    let mut items = reset_value(&record);
    if let Value::Array(fields) = &mut items {
        fields[9] = bin(&[0x88; 64]);
    }
    assert_eq!(
        ResetRequestRecord::decode(&mp(&items)?),
        Err(GovernanceWireError::FieldLength {
            field: Field::SignatureDigest,
            expected: 32,
            found: 64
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
    let votes = vec![bin(&f.approval(7).digest()?); 97];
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
    let record = fx()?.proposal(action, 4, 7);
    let mut long = record.action.as_bytes().to_vec();
    long.push(b' ');
    let bytes = mp(&Value::Array(proposal_items_with_action(&record, &long)))?;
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
    let plain = f.proposal(add_member_action()?, 4, 7);
    let child = child_record(f)?;

    let mut five = proposal_items(&plain);
    five.pop();
    let mut eight = proposal_items(&child);
    eight.push(bin(&[1]));
    for (items, found) in [(five, 5), (eight, 8)] {
        assert_eq!(
            ProposalRecord::decode(&mp(&Value::Array(items))?),
            Err(GovernanceWireError::ItemCount {
                record: Record::Proposal,
                found
            }),
            "{found} items"
        );
    }
    Ok(())
}

/// Seven items for an action other than `CreateChildContext`, or six for
/// one, is a `child_params` mismatch, not an item count the layout forbids.
#[test]
fn proposal_record_rejects_child_params_mismatch() -> TestResult {
    let f = fx()?;
    let plain = f.proposal(add_member_action()?, 4, 7);
    let mut child = child_record(f)?;

    let mut plain_seven = proposal_items(&plain);
    plain_seven.push(bin(child_params()?.as_bytes()));
    let mut child_six = proposal_items(&child);
    child_six.pop();
    for (items, create_child_context) in [(plain_seven, false), (child_six, true)] {
        assert_eq!(
            ProposalRecord::decode(&mp(&Value::Array(items))?),
            Err(GovernanceWireError::ChildParamsMismatch {
                create_child_context
            }),
            "CreateChildContext: {create_child_context}"
        );
    }
    // The encoder refuses the same mismatches.
    let mut plain_with_child = plain;
    plain_with_child.child_params = Some(child_params()?);
    assert_eq!(
        plain_with_child.encode(),
        Err(GovernanceWireError::ChildParamsMismatch {
            create_child_context: false
        })
    );
    child.child_params = None;
    assert_eq!(
        child.encode(),
        Err(GovernanceWireError::ChildParamsMismatch {
            create_child_context: true
        })
    );
    Ok(())
}

/// `MAX_CHILD_PARAMS_BYTES` is the literal of `05-contexts.md` §5.9.1: the
/// decoder refuses an item 7 of 66,389 bytes before `ChildParams::decode`
/// reads it, and hands one of 66,388 bytes to the decoder, which then
/// refuses its content (a `c_child` length prefix of zero), not its size.
#[test]
fn child_params_limit_is_66388_bytes() -> TestResult {
    assert_eq!(MAX_CHILD_PARAMS_BYTES, 66_388);
    let record = child_record(fx()?)?;
    let with_item_7 = |len: usize| -> BoxResult<Vec<u8>> {
        let mut items = proposal_items(&record);
        items.pop();
        items.push(bin(&vec![0; len]));
        mp(&Value::Array(items))
    };
    assert_eq!(
        ProposalRecord::decode(&with_item_7(66_389)?),
        Err(GovernanceWireError::ChildParamsTooLarge {
            size: 66_389,
            max: 66_388,
        })
    );
    assert!(
        matches!(
            ProposalRecord::decode(&with_item_7(66_388)?),
            Err(GovernanceWireError::ChildParams(_))
        ),
        "66,388 bytes pass the bound and reach ChildParams::decode"
    );
    Ok(())
}

/// `05-contexts.md` §5.9.1 c4: `MAX_OPERATORS` (8) operators, seven with
/// 64-byte roles and the admin with `admin`, and a 65,536-byte `c_child`
/// make `child_params` of 66,329 bytes, and the record with `u64::MAX`
/// integers and a 4,730-byte signature takes 4,847 - 1 + 104 + 5 + 66,329
/// bytes, within the 71,344 bytes the spec gives for 64-byte roles
/// throughout, and decodes to itself.
#[test]
fn child_record_max_operators_max_c_within_71344() -> TestResult {
    let custom_roles = MAX_OPERATORS - 1;
    let mut ids: Vec<Identifier> = (0..custom_roles)
        .map(|i| fixture_identifier(&format!("child operator {i}")))
        .chain([child_admin()])
        .collect();
    ids.sort();
    let role_of = |i: usize| format!("{i:02}{}", "r".repeat(62));
    let mut params = ContextParams::for_test();
    params.roles = (0..custom_roles)
        .map(|i| RoleDefinition {
            name: role_of(i),
            capabilities: std::collections::HashSet::new(),
        })
        .collect();
    params.extensions = Vec::new();
    let base = params.to_wire()?.len();
    let prefix = "scp:ext/a";
    let fill = 65_536 - base - 2 - prefix.len();
    params.extensions = vec![format!("{prefix}{}", "x".repeat(fill))];
    let c_child = GenesisParams::encode(&params)?;
    assert_eq!(c_child.c().len(), 65_536);
    let mut custom = 0..custom_roles;
    let operators = ids
        .iter()
        .map(|id| ChildOperator {
            operator: *id,
            role: if *id == child_admin() {
                "admin".to_owned()
            } else {
                custom.next().map_or_else(String::new, role_of)
            },
        })
        .collect();
    let child_params = ChildParams::new(ChildParamsConfig {
        c_child,
        creator: child_admin(),
        operator_threshold: 1,
        operators,
        leaf_operator: child_admin(),
    })?;
    assert_eq!(
        child_params.as_bytes().len(),
        4 + 65_536 + 32 + 4 + 4 + MAX_OPERATORS * 33 + 5 + custom_roles * 64 + 32
    );
    assert_eq!(child_params.as_bytes().len(), 66_329);
    let mut record = fx()?.proposal(child_action_for(&child_params)?, u64::MAX, u64::MAX);
    record.child_params = Some(child_params);
    let bytes = record.encode()?;
    // §5.9.1's 4,847 bytes allow a bin16 header for the action; the 104-byte
    // action takes a bin8 header, one byte less. Then the action, item 7's
    // bin32 header and its 66,329 bytes.
    assert_eq!(bytes.len(), 4_847 - 1 + 104 + 5 + 66_329);
    assert!(bytes.len() <= 71_344, "{} bytes", bytes.len());
    assert_eq!(bytes, mp(&Value::Array(proposal_items(&record)))?);
    assert_eq!(ProposalRecord::decode(&bytes)?, record);
    Ok(())
}

/// A record whose `child_params` hash to another `match_hash` is refused by
/// the decoder and the encoder (`05-contexts.md` §5.9.1 check 3).
#[test]
fn proposal_record_rejects_match_hash_mismatch() -> TestResult {
    let f = fx()?;
    let mut record = child_record(f)?;
    record.action = encode_action(&GovernanceAction::CreateChildContext {
        match_hash: [0x5c; 32],
    })?;
    assert_eq!(
        ProposalRecord::decode(&mp(&Value::Array(proposal_items(&record)))?),
        Err(GovernanceWireError::MatchHashMismatch)
    );
    Ok(())
}

#[test]
fn proposal_record_encode_refuses_match_hash_mismatch() -> TestResult {
    let mut record = child_record(fx()?)?;
    record.action = encode_action(&GovernanceAction::CreateChildContext {
        match_hash: [0x5c; 32],
    })?;
    assert_eq!(record.encode(), Err(GovernanceWireError::MatchHashMismatch));
    Ok(())
}

/// The child record with item 7 replaced by `bytes`, which
/// `ChildParams::decode` refuses, fails `ProposalRecord::decode` with that
/// error (`05-contexts.md` §5.9.1 check 3).
fn assert_record_refuses_child_params(bytes: &[u8]) -> TestResult {
    let record = child_record(fx()?)?;
    let mut items = proposal_items(&record);
    items.pop();
    items.push(bin(bytes));
    let expected = ChildParams::decode(bytes).err().ok_or("decode accepted")?;
    assert_eq!(
        ProposalRecord::decode(&mp(&Value::Array(items))?),
        Err(GovernanceWireError::ChildParams(expected))
    );
    Ok(())
}

/// Item 7 with a byte after `leaf_operator` does not decode canonically.
#[test]
fn proposal_record_rejects_child_params_with_a_trailing_byte() -> TestResult {
    let mut trailing = child_params()?.as_bytes().to_vec();
    trailing.push(0);
    assert_eq!(
        ChildParams::decode(&trailing),
        Err(crate::context::governance::child_params::ChildParamsError::TrailingBytes(1))
    );
    assert_record_refuses_child_params(&trailing)
}

/// Item 7 whose `c_child` is not `c`'s one RFC 8785 form fails §5.12.3.5's
/// acceptance rule: a space after the opening brace, with the length prefix
/// raised by one.
#[test]
fn proposal_record_rejects_child_params_whose_c_child_is_not_canonical() -> TestResult {
    let good = child_params()?;
    let c = good.c_child().c();
    let mut spaced = u32::try_from(c.len() + 1)?.to_be_bytes().to_vec();
    spaced.push(b'{');
    spaced.push(b' ');
    spaced.extend_from_slice(c.get(1..).ok_or("empty c")?);
    spaced.extend_from_slice(good.as_bytes().get(4 + c.len()..).ok_or("short")?);
    assert!(matches!(
        ChildParams::decode(&spaced),
        Err(crate::context::governance::child_params::ChildParamsError::Params(_))
    ));
    assert_record_refuses_child_params(&spaced)
}

/// Item 7 whose creator is not among the operators fails §5.16.6 check 3.
#[test]
fn proposal_record_rejects_child_params_that_fail_check_3() -> TestResult {
    let f = fx()?;
    let good = child_params()?;
    let mut stranger = good.as_bytes().to_vec();
    let creator_at = 4 + good.c_child().c().len();
    stranger[creator_at..creator_at + 32].copy_from_slice(f.new_member.as_bytes());
    assert!(matches!(
        ChildParams::decode(&stranger),
        Err(crate::context::governance::child_params::ChildParamsError::Operators(_))
    ));
    assert_record_refuses_child_params(&stranger)
}

/// `match_hash` in `action_bytes` is the JSON string of its lowercase
/// hexadecimal, so the action is 104 bytes (`05-contexts.md` §5.9.1).
#[test]
fn create_child_context_action_bytes_are_104_bytes() -> TestResult {
    let action = encode_action(&GovernanceAction::CreateChildContext {
        match_hash: [0xff; 32],
    })?;
    let expected = format!(
        r#"{{"CreateChildContext":{{"match_hash":"{}"}}}}"#,
        "ff".repeat(32)
    );
    assert_eq!(action.as_bytes(), expected.as_bytes());
    assert_eq!(action.as_bytes().len(), 104);
    assert_eq!(decode_action(expected.as_bytes())?, action);
    Ok(())
}

/// Uppercase hexadecimal is not the action's one form.
#[test]
fn create_child_context_action_rejects_uppercase_hex() {
    let upper = format!(
        r#"{{"CreateChildContext":{{"match_hash":"{}"}}}}"#,
        "FF".repeat(32)
    );
    assert_eq!(
        decode_action(upper.as_bytes()),
        Err(GovernanceWireError::ActionNotCanonical)
    );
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
    let record = fx()?.reset(EIGHT_DAYS, 1);
    let bytes = raw_body(
        Value::Nil,
        Vec::new(),
        vec![bin(b"l")],
        vec![reset_value_with_reason(&record, &"x".repeat(257))],
    )?;
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::ResetReasonTooLong {
            size: 257,
            max: MAX_RESET_REASON_BYTES,
        })
    );
    Ok(())
}

/// A reason of at most 256 bytes that is not one of the two text forms is
/// refused at decode, with the parser's own error.
#[test]
fn decoder_rejects_reset_reason_of_neither_text_form() -> TestResult {
    let record = fx()?.reset(EIGHT_DAYS, 1);
    for (text, error) in [
        ("governance action", ResetReasonError::NotATextForm),
        (
            "catch-up failed (tried: gossip)",
            ResetReasonError::UnknownSource { position: 0 },
        ),
    ] {
        let bytes = mp(&reset_value_with_reason(&record, text))?;
        assert_eq!(
            ResetRequestRecord::decode(&bytes),
            Err(GovernanceWireError::InvalidReason(error)),
            "{text:?}"
        );
    }
    Ok(())
}

#[test]
fn decoder_rejects_votes_with_nil_proposal() -> TestResult {
    let votes = vec![bin(&fx()?.approval(7).digest()?)];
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
    let resets = vec![reset_value(&f.reset(EIGHT_DAYS, 1))];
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

/// A Commit carries only approvals: a `Reject` or `Withdraw` record is not
/// an `ApprovalRecord`, so the `signatures` field refuses it.
#[test]
fn signatures_field_rejects_votes_other_than_approve() -> TestResult {
    let f = fx()?;
    for choice in [VoteChoice::Reject, VoteChoice::Withdraw] {
        let record = f.vote(choice, 7).encode()?;
        let mut plaintext = 1u32.to_be_bytes().to_vec();
        plaintext.extend_from_slice(&u32::try_from(record.len())?.to_be_bytes());
        plaintext.extend_from_slice(&record);
        plaintext.extend_from_slice(&0u32.to_be_bytes());
        let digest: [u8; 32] = Sha256::digest(&record).into();
        let expected = GovernanceWireError::VoteNotApprove { choice };
        assert_eq!(
            CommitSignatures::decode_plaintext(
                &plaintext,
                NamedDigests {
                    votes: &[digest],
                    signatures: &[]
                }
            ),
            Err(expected.clone())
        );
        assert_eq!(ApprovalRecord::try_from(f.vote(choice, 7)), Err(expected));
    }
    let approval = ApprovalRecord::try_from(f.vote(VoteChoice::Approve, 7))?;
    assert_eq!(approval, f.approval(7));
    assert_eq!(VoteRecord::from(approval), f.vote(VoteChoice::Approve, 7));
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

/// Criterion 3: a block proposal record of 4,844 bytes, 96 digests of 34
/// encoded bytes and a 15,616-byte leaves array make
/// 1 + 4,844 + 3 + 3,264 + 15,616 + 1 = 23,729 bytes.
#[test]
fn body_max_votes_encodes_in_23729() -> TestResult {
    let bytes = round_trip(&fx()?.max_votes_body()?)?;
    assert_eq!(bytes.len(), 23_729);
    assert!(bytes.len() <= MAX_GOVERNANCE_BODY_BYTES);
    Ok(())
}

/// Spec 07 §7.3.1.1 sizes 16 reset-request records at the 256-byte `reason`
/// bound and a full leaves array at 23,206 bytes. `rmpv` writes those bytes,
/// because no `ResetReason` is 256 bytes long; the decoder accepts every
/// limit they reach and refuses the first reason, which is neither text form.
/// The largest body a member's records make, with 75-byte reasons, is
/// 23,206 − 16 × (474 − 292) = 20,294 bytes, and it round-trips.
#[test]
fn body_16_resets_encodes_in_20294_and_refuses_23206() -> TestResult {
    let f = fx()?;
    let record = f.max_reset()?;
    let reason = "x".repeat(MAX_RESET_REASON_BYTES);
    let leaves = leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES);
    let bytes = raw_body(
        Value::Nil,
        Vec::new(),
        leaves.iter().map(|l| bin(l)).collect(),
        vec![reset_value_with_reason(&record, &reason); 16],
    )?;
    assert_eq!(bytes.len(), 23_206);
    assert_eq!(
        GovernanceBody::decode(&bytes),
        Err(GovernanceWireError::InvalidReason(
            ResetReasonError::NotATextForm
        ))
    );
    let signable = GovernanceBody::NoProposal {
        leaves,
        reset_requests: vec![record; 16],
    };
    assert_eq!(round_trip(&signable)?.len(), 20_294);
    Ok(())
}

#[test]
fn decoder_rejects_97th_vote() -> TestResult {
    // 97 digests and a one-byte leaf fit in 32,764 bytes.
    let f = fx()?;
    let body = GovernanceBody::Proposal {
        proposal: f.block(u64::MAX, u64::MAX),
        vote_digests: vec![f.approval(u64::MAX).digest()?; MAX_GOVERNANCE_APPROVALS + 1],
        leaves: vec![vec![0xab]],
    };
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
    // 59 of the largest signable reset requests and a full leaves array:
    // 1 + 1 + 1 + 15,616 + 3 + 59 × 292 = 32,850 bytes.
    let body = GovernanceBody::NoProposal {
        leaves: leaves_of_array_len(MAX_GOVERNANCE_LEAF_BYTES),
        reset_requests: vec![fx()?.max_reset()?; 59],
    };
    let expected = GovernanceWireError::BodyTooLarge {
        size: 32_850,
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
/// uint64, built from its positional layout with `rmpv`. Every signature is
/// named by a 32-byte digest. Returns the `CheckpointPayload` bytes and the
/// `rmp_serde(Event)` bytes.
fn checkpoint_leaf() -> BoxResult<(Vec<u8>, Vec<u8>)> {
    let cosignature = Value::Array(vec![text(VOTER), bin(&[0x01; 32]), bin(&[0x02; 32])]);
    let payload = mp(&Value::Array(vec![
        uint(u64::MAX),   // checkpoint_seq
        bin(&[0x03; 32]), // merkle_root
        uint(u64::MAX),   // event_count
        bin(&[0x04; 32]), // last_event_hash
        bin(&[0x05; 32]), // state_snapshot_hash
        uint(u64::MAX),   // created_at
        bin(&[0x06; 32]), // creator_key_state_head
        bin(&[0x07; 32]), // signature_digest
        Value::Array(vec![cosignature; 95]),
    ]))?;
    let event = mp(&Value::Array(vec![
        text("Checkpoint"),
        text(PROPOSER),
        uint(u64::MAX),
        uint(u64::MAX),
        Value::Array(vec![bin(&payload)]),
        Value::Array(vec![uint(0xff); 32]),
        bin(&[0x08; 32]),
        text("#active"),
        bin(&[0x09; 32]),
    ]))?;
    Ok((payload, event))
}

/// Criterion 6: a checkpoint with 95 cosignatures is a 12,266-byte payload,
/// a 12,501-byte leaf and 12,505 leaf-array bytes, and its body is
/// 1 + 1 + 1 + 12,505 + 1 = 12,509 bytes.
#[test]
fn checkpoint_with_95_cosignatures_encodes_in_12505_leaf_bytes() -> TestResult {
    let (payload, event) = checkpoint_leaf()?;
    assert_eq!(payload.len(), 12_266);
    assert_eq!(event.len(), 12_501);
    let body = GovernanceBody::NoProposal {
        leaves: vec![event.clone()],
        reset_requests: Vec::new(),
    };
    let bytes = round_trip(&body)?;
    assert_eq!(bytes.len(), 12_509);
    // The leaves array, after the body header, the nil and the empty votes
    // array and before the empty reset-request array: fixarray 1, a bin16
    // header of 12,501, the leaf.
    let leaves_array = bytes.get(3..bytes.len() - 1).ok_or("short body")?;
    assert_eq!(leaves_array.len(), 12_505);
    assert_eq!(
        leaves_array,
        mp(&Value::Array(vec![bin(&event)]))?.as_slice()
    );
    assert_eq!(leaves_array.get(..4), Some(&[0x91, 0xc5, 0x30, 0xd5][..]));
    assert_eq!(bytes.last(), Some(&0x90));
    // The leaf names its own signature, the creator's and the 95
    // cosigners', in that order.
    let mut named = vec![[0x08; 32], [0x07; 32]];
    named.extend([[0x02; 32]; 95]);
    assert_eq!(body.signature_digests()?, named);
    Ok(())
}

/// The digests a body names: each leaf's own `signature_digest`, which a
/// `"#ctx"` leaf's zero digest leaves out, then the reset-request records'.
#[test]
fn body_names_leaf_and_reset_request_signature_digests_in_order() -> TestResult {
    use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, MemberLeafInputs};
    use scp_event_log::{EventPayload, EventType};
    let f = fx()?;
    let field = ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?;
    let member = Event::member_leaf(
        MemberLeafInputs {
            event_type: EventType::MemberLeft,
            actor: f.voter,
            timestamp: 1,
            sequence: 2,
            payload: EventPayload { data: vec![0x90] },
            prev_hash: [0x0a; 32],
            key_state_head: [0x0b; 32],
        },
        &field,
    )?;
    let context = Event::context_leaf(ContextLeafInputs {
        event_type: EventType::MemberReset,
        actor_did: Actor::Identity(f.new_member),
        timestamp: 1,
        sequence: 3,
        payload: EventPayload { data: vec![0x90] },
        prev_hash: [0x0c; 32],
    })?;
    let reset = f.reset(EIGHT_DAYS, 1);
    let body = GovernanceBody::NoProposal {
        leaves: vec![member.encode().to_vec(), context.encode().to_vec()],
        reset_requests: vec![reset],
    };
    let leaf_digest: [u8; 32] = Sha256::digest(field.as_bytes()).into();
    assert_eq!(body.signature_digests()?, vec![leaf_digest, [0x88; 32]]);
    assert_eq!(body.vote_digests(), &[] as &[[u8; 32]]);
    // A leaf that is not a §9.5.2 leaf names nothing a receiver can read.
    let opaque = GovernanceBody::NoProposal {
        leaves: vec![vec![0xc0]],
        reset_requests: Vec::new(),
    };
    assert!(matches!(
        opaque.signature_digests(),
        Err(GovernanceWireError::Leaf(_))
    ));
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
    let over = GovernanceBody::NoProposal {
        leaves: leaves_of_array_len(15_617),
        reset_requests: Vec::new(),
    };
    assert_eq!(over.encode(), Err(expected));
    Ok(())
}

#[test]
fn empty_body_is_not_encoded() {
    let empty = GovernanceBody::NoProposal {
        leaves: Vec::new(),
        reset_requests: Vec::new(),
    };
    assert_eq!(empty.encode(), Err(GovernanceWireError::EmptyBody));
    assert_eq!(
        GovernanceBody::decode(&[0x94, 0xc0, 0x90, 0x90, 0x90]),
        Err(GovernanceWireError::EmptyBody)
    );
}

#[test]
fn body_is_a_four_item_array() -> TestResult {
    let bytes = round_trip(&GovernanceBody::Proposal {
        proposal: fx()?.block(1, 2),
        vote_digests: Vec::new(),
        leaves: Vec::new(),
    })?;
    assert_eq!(bytes.first(), Some(&0x94));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5: preimages
// ---------------------------------------------------------------------------

/// `25-test-vectors.md` Vector 104's "SCP-PROPOSAL-V2:" preimage.
const V104_PROPOSAL_PREIMAGE: &str = "5343502d50524f504f53414c2d56323a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465303630623361646432386231663336373733343032626138000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007";
/// Vector 104's proposal ID.
const V104_PROPOSAL_ID: &str = "ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1a";
/// Vector 104's voter `leaf_key_hash`.
const V104_LEAF_KEY_HASH: &str = "58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa";
/// Vector 104's "SCP-VOTE-V2:" canonical hash.
const V104_VOTE_HASH: &str = "44c9ca58e2e8288d0ff950139f88f54a97c16f689c1d4df98a741ecd3d71ebe0";
/// Vector 104's proposer `leaf_key_hash`.
const V104_PROPOSER_LEAF_KEY_HASH: &str =
    "b9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3";
/// Vector 104's 163-byte "SCP-GOVERNANCE-PROPOSAL-V1:" preimage.
const V104_GOVERNANCE_PROPOSAL_PREIMAGE: &str = "5343502d474f5645524e414e43452d50524f504f53414c2d56313a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465303630623361646432386231663336373733343032626138ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1ab9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3";
/// Vector 104's "SCP-GOVERNANCE-PROPOSAL-V1:" canonical hash.
const V104_GOVERNANCE_PROPOSAL_HASH: &str =
    "a51a1e6a12633085aceb03e63908bf6cfea14a0e8f9519aa3e8fada16e7c65c9";
/// SHA-256 of Vector 8's 243-byte "SCP-RESET-REQUEST-V2:" preimage.
const V8_RESET_HASH: &str = "297543898a4b59aa32bd65a6f008edc362f47875ab5eb9d485237a923ce8f76e";

/// Vector 104's proposal by `proposer`, with `leaf_key_hash` `lkh`.
const fn v104_proposal<'a>(
    proposer: &'a Identifier,
    action: &'a ActionBytes,
    lkh: &'a [u8; 32],
) -> ProposalPreimage<'a> {
    ProposalPreimage {
        context_id: V104_CONTEXT,
        proposer_did: proposer,
        action,
        anchor_seq: 4,
        expires_epoch: 7,
        leaf_key_hash: lkh,
    }
}

#[test]
fn proposal_id_matches_vector_104() -> TestResult {
    let preimage = unhex(V104_PROPOSAL_PREIMAGE)?;
    assert_eq!(preimage.len(), 264);
    let expected = arr32(V104_PROPOSAL_ID)?;
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&preimage)), expected);
    let action = add_member_action()?;
    assert_eq!(action.as_bytes(), ADD_MEMBER_JSON.as_bytes());
    let lkh = arr32(V104_PROPOSER_LEAF_KEY_HASH)?;
    assert_eq!(
        v104_proposal(&fx()?.proposer, &action, &lkh).proposal_id()?,
        expected
    );
    Ok(())
}

#[test]
fn proposal_id_changes_with_each_field() -> TestResult {
    let f = fx()?;
    let action = add_member_action()?;
    let other_action = encode_action(&transfer_admin(NEW_MEMBER))?;
    let lkh = arr32(V104_PROPOSER_LEAF_KEY_HASH)?;
    let base = v104_proposal(&f.proposer, &action, &lkh);
    let id = base.proposal_id()?;
    let changed = [
        ProposalPreimage {
            context_id: "other",
            ..base
        },
        ProposalPreimage {
            proposer_did: &f.voter,
            ..base
        },
        ProposalPreimage {
            action: &other_action,
            ..base
        },
        ProposalPreimage {
            anchor_seq: 5,
            ..base
        },
        ProposalPreimage {
            expires_epoch: 8,
            ..base
        },
    ];
    for (i, other) in changed.iter().enumerate() {
        assert_ne!(other.proposal_id()?, id, "field {}", i + 1);
    }
    // The proposal ID covers no leaf key, so a proposer that re-signs after a
    // key change keeps its proposal ID (`09-security-model.md` §9.5.2).
    let other_lkh = [0xee; 32];
    let rekeyed = ProposalPreimage {
        leaf_key_hash: &other_lkh,
        ..base
    };
    assert_eq!(rekeyed.proposal_id()?, id);
    Ok(())
}

#[test]
fn governance_proposal_digest_matches_vector_104() -> TestResult {
    let preimage = unhex(V104_GOVERNANCE_PROPOSAL_PREIMAGE)?;
    assert_eq!(preimage.len(), 163);
    let expected = arr32(V104_GOVERNANCE_PROPOSAL_HASH)?;
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&preimage)), expected);
    let action = add_member_action()?;
    let lkh = arr32(V104_PROPOSER_LEAF_KEY_HASH)?;
    let proposer = fx()?.proposer;
    let signed = v104_proposal(&proposer, &action, &lkh).signed_preimage()?;
    // The leaf key signs these bytes whole; their SHA-256 names the
    // structure and is signed by no key (§9.5).
    assert_eq!(signed.as_bytes(), preimage.as_slice());
    assert_eq!(signed.sha256(), expected);
    assert_eq!(v104_proposal(&proposer, &action, &lkh).digest()?, expected);
    Ok(())
}

#[test]
fn governance_proposal_digest_changes_with_each_field() -> TestResult {
    let f = fx()?;
    let action = add_member_action()?;
    let other_action = encode_action(&transfer_admin(NEW_MEMBER))?;
    let lkh = arr32(V104_PROPOSER_LEAF_KEY_HASH)?;
    let mut other_lkh = lkh;
    other_lkh[31] ^= 1;
    let base = v104_proposal(&f.proposer, &action, &lkh);
    let digest = base.digest()?;
    let changed = [
        ProposalPreimage {
            context_id: "other",
            ..base
        },
        ProposalPreimage {
            proposer_did: &f.voter,
            ..base
        },
        ProposalPreimage {
            action: &other_action,
            ..base
        },
        ProposalPreimage {
            anchor_seq: 5,
            ..base
        },
        ProposalPreimage {
            expires_epoch: 8,
            ..base
        },
        ProposalPreimage {
            leaf_key_hash: &other_lkh,
            ..base
        },
    ];
    for (i, other) in changed.iter().enumerate() {
        assert_ne!(other.digest()?, digest, "field {}", i + 1);
    }
    Ok(())
}

#[test]
fn record_preimages_take_their_fields_from_the_record() -> TestResult {
    let f = fx()?;
    let record = f.proposal(add_member_action()?, 4, 7);
    let from_record = record.preimage(V104_CONTEXT);
    assert_eq!(
        from_record,
        ProposalPreimage {
            context_id: V104_CONTEXT,
            proposer_did: &f.proposer,
            action: &record.action,
            anchor_seq: 4,
            expires_epoch: 7,
            leaf_key_hash: &[0x33; 32],
        }
    );
    let block = record.to_block_record();
    assert_eq!(block.preimage(V104_CONTEXT, &record.action), from_record);
    let pid = from_record.proposal_id()?;
    let vote = f.vote(VoteChoice::Approve, 9);
    let expected_vote = VotePreimage {
        context_id: V104_CONTEXT,
        proposal_id: &pid,
        vote: VoteChoice::Approve,
        voter_did: &f.voter,
        leaf_key_hash: &[0x11; 32],
        expires_epoch: 9,
    };
    assert_eq!(vote.preimage(V104_CONTEXT, &pid), expected_vote);
    assert_eq!(f.approval(9).preimage(V104_CONTEXT, &pid), expected_vote);
    Ok(())
}

#[test]
fn vote_digest_matches_vector_104() -> TestResult {
    let pid = arr32(V104_PROPOSAL_ID)?;
    let lkh = arr32(V104_LEAF_KEY_HASH)?;
    let digest = VotePreimage {
        context_id: V104_CONTEXT,
        proposal_id: &pid,
        vote: VoteChoice::Approve,
        voter_did: &fx()?.voter,
        leaf_key_hash: &lkh,
        expires_epoch: 7,
    }
    .digest()?;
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
    let base = VotePreimage {
        context_id: V104_CONTEXT,
        proposal_id: &pid,
        vote: VoteChoice::Approve,
        voter_did: &f.voter,
        leaf_key_hash: &lkh,
        expires_epoch: 7,
    };
    let digest = base.digest()?;
    let changed = [
        VotePreimage {
            context_id: "other",
            ..base
        },
        VotePreimage {
            proposal_id: &other_pid,
            ..base
        },
        VotePreimage {
            vote: VoteChoice::Reject,
            ..base
        },
        VotePreimage {
            vote: VoteChoice::Withdraw,
            ..base
        },
        VotePreimage {
            voter_did: &f.proposer,
            ..base
        },
        VotePreimage {
            leaf_key_hash: &other_lkh,
            ..base
        },
        VotePreimage {
            expires_epoch: 8,
            ..base
        },
    ];
    for (i, other) in changed.iter().enumerate() {
        assert_ne!(other.digest()?, digest, "change {}", i + 1);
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
        reason: EIGHT_DAYS,
        nonce: unhex("01020304050607080910111213141516")?
            .try_into()
            .map_err(|_| "not 16 bytes")?,
        timestamp: 1_700_000_000,
        signature_digest: [0; 32],
    })
}

#[test]
fn reset_request_digest_matches_vector_8() -> TestResult {
    let record = v8_record(fx()?)?;
    assert_eq!(record.reason.to_string(), "extended offline (8 days)");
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
        &|r| r.reason = ResetReason::extended_offline(9 * 86_400),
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
    let key = [0x04; crate::context::tree_key::LEAF_SIGNATURE_KEY_LEN];
    assert_eq!(leaf_key_hash(&key), <[u8; 32]>::from(Sha256::digest(key)));
}

// ---------------------------------------------------------------------------
// Criterion 8: the I-JSON bound on actions
// ---------------------------------------------------------------------------

/// The canonical bytes of `action` under the wider 2^53 bound, which
/// `encode_action` refuses to write for an action outside the action bound:
/// the bytes a proposer that skipped the check would send.
fn unchecked_action_bytes(action: &GovernanceAction) -> BoxResult<Vec<u8>> {
    Ok(crate::jcs::to_vec(action, crate::jcs::IntegerBound::Exact)?)
}

/// Asserts that `encode_action` refuses `action` and that `decode_action`
/// refuses its canonical bytes, each with `ActionNotIJson` at `path`.
fn assert_action_out_of_range(action: &GovernanceAction, path: &str) -> TestResult {
    let bytes = unchecked_action_bytes(action)?;
    for err in [
        err_of(encode_action(action))?,
        err_of(decode_action(&bytes))?,
    ] {
        assert!(
            matches!(&err, GovernanceWireError::ActionNotIJson(v) if v.path == path),
            "{err:?}"
        );
    }
    Ok(())
}

/// Asserts that `action` encodes and that its bytes decode back to them.
fn assert_action_in_range(action: &GovernanceAction) -> TestResult {
    let encoded = encode_action(action)?;
    assert_eq!(decode_action(encoded.as_bytes())?, encoded);
    Ok(())
}

/// An outlet registration whose input schema holds `n` and whose every
/// identifier is valid.
fn outlet_with_schema_number(n: i64) -> GovernanceAction {
    outlet_with_input_schema(serde_json::json!({ "maximum": n }))
}

/// An outlet registration whose input schema is `schema` and whose every
/// identifier is valid.
fn outlet_with_input_schema(schema: serde_json::Value) -> GovernanceAction {
    let mut registration = registration(PROPOSER, VOTER);
    registration.schema.input_schema = schema;
    GovernanceAction::RegisterOutlet {
        registration: Box::new(registration),
    }
}

/// An outlet registration whose input schema holds the float `x`.
fn outlet_with_schema_float(x: f64) -> GovernanceAction {
    outlet_with_input_schema(serde_json::json!({ "maximum": x }))
}

/// `05-contexts.md` §5.9.1 bounds every integer of an action at
/// ±(2^53 − 1). 2^53 and −2^53 are refused by `encode_action` and by
/// `decode_action`, through an unsigned field, a signed JSON value and a
/// float JSON value (both in an outlet schema).
#[test]
fn canonicalize_action_rejects_2pow53() -> TestResult {
    assert_action_out_of_range(
        &GovernanceAction::ExtendTtl {
            additional_secs: 1 << 53,
        },
        "/ExtendTtl/additional_secs",
    )?;
    assert_action_out_of_range(
        &outlet_with_schema_number(-9_007_199_254_740_992),
        "/RegisterOutlet/registration/schema/input_schema/maximum",
    )?;
    assert_action_out_of_range(
        &outlet_with_schema_float(-9_007_199_254_740_992.0),
        "/RegisterOutlet/registration/schema/input_schema/maximum",
    )
}

#[test]
fn canonicalize_action_accepts_2pow53_minus_1() -> TestResult {
    let encoded = encode_action(&GovernanceAction::ExtendTtl {
        additional_secs: (1 << 53) - 1,
    })?;
    assert_eq!(
        encoded.as_bytes(),
        br#"{"ExtendTtl":{"additional_secs":9007199254740991}}"#
    );
    assert_eq!(decode_action(encoded.as_bytes())?, encoded);
    assert_action_in_range(&outlet_with_schema_number(-9_007_199_254_740_991))
}

/// `ActionBytes` compare by their bytes: two different actions are unequal,
/// and the value `encode_action` returns equals the one `decode_action`
/// returns for its bytes.
#[test]
fn action_bytes_equal_exactly_when_their_bytes_are() -> TestResult {
    let add = add_member_action()?;
    let close = close_action_of_len(40)?;
    assert_ne!(add, close);
    assert_eq!(decode_action(add.as_bytes())?, add);
    assert_eq!(decode_action(close.as_bytes())?, close);
    Ok(())
}

/// The bound reaches an integer inside an array: an `enum` entry of an
/// outlet's input schema.
#[test]
fn canonicalize_action_checks_integers_inside_arrays() -> TestResult {
    assert_action_out_of_range(
        &outlet_with_input_schema(serde_json::json!({ "enum": [1_u64 << 53] })),
        "/RegisterOutlet/registration/schema/input_schema/enum/0",
    )
}

#[test]
fn decode_action_rejects_non_canonical_and_undecodable_bytes() -> TestResult {
    let spaced = ADD_MEMBER_JSON.replacen('{', "{ ", 1);
    assert_eq!(
        decode_action(spaced.as_bytes()),
        Err(GovernanceWireError::ActionNotCanonical)
    );
    assert_eq!(
        decode_action(b"not json"),
        Err(GovernanceWireError::ActionUndecodable { line: 1, column: 1 })
    );
    let decoded = decode_action(ADD_MEMBER_JSON.as_bytes())?;
    assert_eq!(decoded.as_bytes(), ADD_MEMBER_JSON.as_bytes());
    assert!(matches!(
        decoded.action(),
        GovernanceAction::AddMember { did, role } if did.as_ref() == NEW_MEMBER && role == "member"
    ));
    Ok(())
}

/// No error carries text the sender chose: an unknown variant tag of control
/// characters reaches neither `ActionUndecodable` nor its `Display`, and an
/// object key reaches an `IJsonViolation` path only escaped.
#[test]
fn action_errors_carry_no_sender_text() -> TestResult {
    let tagged = "{\"\\u001b[31mforged\\nline\":null}";
    let err = err_of(decode_action(tagged.as_bytes()))?;
    assert!(
        matches!(err, GovernanceWireError::ActionUndecodable { .. }),
        "{err:?}"
    );
    let shown = err.to_string();
    assert!(
        !shown.contains("forged") && !shown.contains('\u{1b}'),
        "{shown}"
    );

    let mut registration = registration(PROPOSER, VOTER);
    registration.schema.input_schema =
        serde_json::json!({ "a\nb\u{1b}/~": 9_007_199_254_740_992_u64 });
    let err = err_of(encode_action(&GovernanceAction::RegisterOutlet {
        registration: Box::new(registration),
    }))?;
    let GovernanceWireError::ActionNotIJson(violation) = &err else {
        return Err(format!("{err:?}").into());
    };
    assert_eq!(
        violation.path,
        "/RegisterOutlet/registration/schema/input_schema/a\\nb\\u{1b}~1~0"
    );
    assert!(!err.to_string().contains(['\n', '\u{1b}']), "{err}");
    Ok(())
}

#[test]
fn proposal_record_decoder_runs_the_action_checks() -> TestResult {
    let f = fx()?;
    let record = f.proposal(add_member_action()?, 4, 7);
    let bad = br#"{"ExtendTtl":{"additional_secs":9007199254740992}}"#;
    let bytes = mp(&Value::Array(proposal_items_with_action(&record, bad)))?;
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
            digits: 15,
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
        Err(ResetReasonError::UnknownSource { position: 0 })
    );
    assert_eq!(
        "catch-up failed (tried: relay-backfill, \u{1b}[2J)".parse::<ResetReason>(),
        Err(ResetReasonError::UnknownSource { position: 1 })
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
    assert_eq!(INVALID_56.len(), 56);
    assert_identifier_refused(INVALID_56)
}

#[test]
fn action_identifier_of_56_valid_bytes_is_accepted() -> TestResult {
    for action in [add_member(NEW_MEMBER), transfer_admin(NEW_MEMBER)] {
        let encoded = encode_action(&action)?;
        let decoded = decode_action(encoded.as_bytes())?;
        assert_eq!(decoded, encoded);
        assert_eq!(
            encode_action(&decoded.into_action())?.as_bytes(),
            encoded.as_bytes()
        );
    }
    Ok(())
}

/// A 56-byte string whose last character carries bits the 32-byte value
/// cannot hold: the length of an identifier, and not one.
const INVALID_56: &str = "scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmjb";

/// The currency of every fixture's cost.
const USD: crate::economy::types::CurrencyCode =
    match crate::economy::types::CurrencyCode::from_code("USD") {
        Ok(code) => code,
        Err(_) => unreachable!(),
    };

/// An outlet registration operated by `operator` whose cost pays `payee`.
fn registration(operator: &str, payee: &str) -> crate::context::outlets::OutletRegistrationTerms {
    crate::context::outlets::OutletRegistrationTerms {
        outlet_id: "outlet-1".into(),
        kind: crate::context::outlets::OutletKind::Query,
        reads_context: crate::context::outlets::ContextReadAreas::NONE,
        declared_capabilities: Vec::new(),
        name: "lookup".into(),
        description: "looks things up".into(),
        schema: crate::context::outlets::registry::OutletSchema::new(
            serde_json::json!({}),
            serde_json::json!({}),
        ),
        implementation_hash: [0x01; 32],
        test_vectors: Vec::new(),
        operator_did: DID::from(operator),
        cost: Some(crate::context::outlets::registry::OutletCost {
            amount: crate::economy::types::Amount(10),
            currency: USD,
            payee: DID::from(payee),
            cost_formula: None,
        }),
        message_catalog: Vec::new(),
        registered_at: 0,
    }
}

/// An economic policy that pays `payee`.
fn economic_policy(payee: &str) -> crate::economy::types::EconomicPolicy {
    crate::economy::types::EconomicPolicy {
        locked: false,
        cost_schedule: crate::economy::types::CostSchedule {
            currency: USD,
            per_message: None,
            per_outlet_call: None,
            per_join: None,
            per_period: None,
            per_byte_stored: None,
        },
        payment_adapters: Vec::new(),
        pricing_formula: None,
        payee: DID::from(payee),
    }
}

/// An outlet interface whose outbound policy allows `allowed` and whose
/// per-caller rate limit tracks `caller`.
fn interface(allowed: &str, caller: &str) -> GovernanceAction {
    use crate::context::outlets::interface::{
        CallerState, OutboundPolicy, OutletInterface, PerCallerRateLimit,
    };
    let mut per_caller = PerCallerRateLimit::new(10, std::time::Duration::from_secs(60));
    per_caller.callers.insert(
        DID::from(caller),
        CallerState {
            count: 1,
            window_start: 0,
            burst_count: 0,
            burst_window_start: 0,
        },
    );
    GovernanceAction::EstablishOutletInterface {
        interface: OutletInterface {
            source_context: "ctx-a".into(),
            target_context: "ctx-b".into(),
            outlet_id: "outlet-1".into(),
            rate_limit: None,
            inbound_rate_limit: None,
            per_caller_rate_limit: Some(per_caller),
            approved_by_source: true,
            approved_by_target: false,
            outbound_policy: Some(OutboundPolicy {
                allowed_callers: vec![DID::from(allowed)],
                ..OutboundPolicy::default()
            }),
            inbound_policy: None,
        },
    }
}

/// A consequence rule whose enforcement names `did`.
fn consequence_rule(did: &str, revoke: bool) -> crate::trust::consequence::ConsequenceRule {
    use crate::trust::consequence::{
        ConsequenceAction, ConsequenceRule, ConsequenceTrigger, EnforcementSeverity,
    };
    let did = DID::from(did);
    ConsequenceRule {
        trigger: ConsequenceTrigger::WarningCount,
        action: ConsequenceAction::Enforcement(if revoke {
            EnforcementSeverity::RevokeAccess {
                did,
                access: super::super::AccessScope::Both,
            }
        } else {
            EnforcementSeverity::RemoveMember { did, reason: None }
        }),
        threshold: 3,
        window: std::time::Duration::from_secs(60),
    }
}

/// `ContextParams` whose identifier fields hold `valid` everywhere and `did`
/// at the one site `site` names.
fn params_with(site: &str, did: &str) -> ContextParams {
    let at = |name: &str| if name == site { did } else { PROPOSER };
    ContextParams {
        governance: match site {
            "admin_did" => GovernanceModelConfig::SingleAdmin {
                admin_did: DID::from(at("admin_did")),
            },
            _ => GovernanceModelConfig::Threshold {
                signers: vec![DID::from(at("signers"))],
                threshold: 1,
                voting_window_secs: 86_400,
            },
        },
        projection_policy: Some(crate::context::params::ProjectionPolicy {
            default_rule: crate::context::params::ProjectionRule::Public,
            overrides: vec![crate::context::params::ProjectionOverride {
                did: DID::from(at("override")),
                rule: crate::context::params::ProjectionRule::Gated,
            }],
        }),
        // A genesis header decodes only from valid terms, and a Query outlet
        // carries no positive cost (§5.4.2), so the priced outlet is an Action.
        outlets: vec![
            crate::context::outlets::OutletRegistrationTerms {
                kind: crate::context::outlets::OutletKind::Action,
                ..registration(at("outlet_operator"), at("outlet_payee"))
            }
            .header_for_test(),
        ],
        economic_policy: Some(economic_policy(at("economic_payee"))),
        consequence_rules: vec![
            consequence_rule(at("revoke"), true),
            consequence_rule(at("remove"), false),
        ],
        ..ContextParams::for_test()
    }
}

/// One row per identifier site of the walk: a builder that puts its argument
/// at that site and a valid identifier at every other, and the JSON member
/// the error names.
type SiteRow = (&'static str, fn(&str) -> GovernanceAction, &'static str);

/// The sites a `GovernanceAction` holds outside `ContextParams`.
fn action_identifier_sites() -> [SiteRow; 11] {
    [
        ("subject did", |d| add_member(d), "did"),
        ("new_admin", |d| transfer_admin(d), "new_admin"),
        (
            "spender",
            |d| GovernanceAction::ApproveSpend {
                spender: DID::from(d),
                amount: crate::economy::types::Amount(5),
                purpose: "fees".into(),
            },
            "spender",
        ),
        (
            "outlet operator_did",
            |d| GovernanceAction::RegisterOutlet {
                registration: Box::new(registration(d, PROPOSER)),
            },
            "operator_did",
        ),
        (
            "outlet cost payee",
            |d| GovernanceAction::RegisterOutlet {
                registration: Box::new(registration(PROPOSER, d)),
            },
            "payee",
        ),
        (
            "economic policy payee",
            |d| GovernanceAction::SetEconomicPolicy {
                policy: economic_policy(d),
            },
            "payee",
        ),
        (
            "interface allowed_callers",
            |d| interface(d, PROPOSER),
            "allowed_callers",
        ),
        ("interface callers", |d| interface(PROPOSER, d), "callers"),
        (
            "removed inactive signer",
            |d| GovernanceAction::ReconfigureGovernance {
                changes: vec![GovernanceReconfigAction::RemoveInactiveSigner { did: DID::from(d) }],
                justification: DeadlockJustification {
                    unavailable_dids: Vec::new(),
                    missed_windows: Vec::new(),
                    detected_at: 0,
                },
            },
            "did",
        ),
        (
            "unavailable_dids",
            |d| GovernanceAction::ReconfigureGovernance {
                changes: Vec::new(),
                justification: DeadlockJustification {
                    unavailable_dids: vec![DID::from(d)],
                    missed_windows: Vec::new(),
                    detected_at: 0,
                },
            },
            "unavailable_dids",
        ),
        (
            "missed_windows",
            |d| GovernanceAction::ReconfigureGovernance {
                changes: Vec::new(),
                justification: DeadlockJustification {
                    unavailable_dids: Vec::new(),
                    missed_windows: vec![(DID::from(d), 3)],
                    detected_at: 0,
                },
            },
            "missed_windows",
        ),
    ]
}

/// The sites inside `ContextParams`, reached through
/// `ProposeContextMigration`. A `CreateChildContext` carries only
/// `match_hash`, so it holds no identifier.
fn params_identifier_sites() -> [SiteRow; 8] {
    [
        (
            "migration signers",
            |d| migration(&params_with("signers", d)),
            "signers",
        ),
        (
            "migration single admin",
            |d| migration(&params_with("admin_did", d)),
            "admin_did",
        ),
        (
            "migration projection override",
            |d| migration(&params_with("override", d)),
            "did",
        ),
        (
            "migration outlet operator_did",
            |d| migration(&params_with("outlet_operator", d)),
            "operator_did",
        ),
        (
            "migration outlet cost payee",
            |d| migration(&params_with("outlet_payee", d)),
            "payee",
        ),
        (
            "migration economic policy payee",
            |d| migration(&params_with("economic_payee", d)),
            "payee",
        ),
        (
            "migration RevokeAccess consequence",
            |d| migration(&params_with("revoke", d)),
            "did",
        ),
        (
            "migration RemoveMember consequence",
            |d| migration(&params_with("remove", d)),
            "did",
        ),
    ]
}

fn migration(params: &ContextParams) -> GovernanceAction {
    GovernanceAction::ProposeContextMigration {
        new_context_params: Box::new(params.clone()),
        reason: "move".into(),
        grace_period_secs: 60,
        auto_invite: true,
    }
}

/// `05-contexts.md` §5.9.1 check 3 covers every identifier a
/// `GovernanceAction` holds. For each site of the walk, the action with a
/// valid identifier there encodes, and the action with a 56-byte invalid
/// identifier there is refused by `encode_action` and, as bytes, by
/// `decode_action`, naming that site's member. Removing a site from the walk
/// fails its row.
#[test]
fn every_action_identifier_site_is_checked() -> TestResult {
    let sites = action_identifier_sites()
        .into_iter()
        .chain(params_identifier_sites());
    assert_eq!(sites.clone().count(), 19);
    for (site, build, member) in sites {
        encode_action(&build(NEW_MEMBER)).map_err(|e| format!("{site}: valid: {e}"))?;
        let invalid = build(INVALID_56);
        let bytes = unchecked_action_bytes(&invalid)?;
        for err in [
            err_of(encode_action(&invalid))?,
            err_of(decode_action(&bytes))?,
        ] {
            assert!(
                matches!(
                    err,
                    GovernanceWireError::InvalidActionIdentifier { member: m, .. } if m == member
                ),
                "{site}: {err:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn add_member_action_bytes_hold_did_as_string() -> TestResult {
    let encoded = encode_action(&add_member(NEW_MEMBER))?;
    let json: serde_json::Value = serde_json::from_slice(encoded.as_bytes())?;
    assert_eq!(
        json["AddMember"]["did"],
        serde_json::Value::String(NEW_MEMBER.into())
    );
    assert_eq!(fx()?.new_member.to_string(), NEW_MEMBER);
    Ok(())
}

// ---------------------------------------------------------------------------
// The signer entry (`09-security-model.md` §9.5.2 `nonce`)
// ---------------------------------------------------------------------------

fn reset_config(context_id: &str, f: Fx) -> ResetRequestConfig<'_> {
    ResetRequestConfig {
        context_id,
        member_did: f.proposer,
        last_known_epoch: 42,
        reset_counter: 3,
        member_since: 7,
        key_package_hash: [0x55; 32],
        replaced_leaf_key_hash: [0x66; 32],
        reason: EIGHT_DAYS,
        timestamp: 1_700_000_000,
    }
}

/// Two requests created from identical fields carry different nonces, drawn
/// from the CSPRNG.
#[test]
fn unsigned_reset_requests_from_identical_fields_carry_different_nonces() -> TestResult {
    let config = reset_config("c", fx()?);
    let a = UnsignedResetRequest::create(config)?;
    let b = UnsignedResetRequest::create(config)?;
    assert_ne!(a.nonce(), b.nonce());
    assert_ne!(a.digest()?, b.digest()?);
    Ok(())
}

/// A member resetting in two contexts creates one request per context, each
/// with its own drawn nonce and a digest over its own context, so no nonce
/// is shared between them.
#[test]
fn unsigned_reset_requests_for_two_contexts_carry_different_nonces_and_digests() -> TestResult {
    let f = fx()?;
    let a = UnsignedResetRequest::create(reset_config("ctx-a", f))?;
    let b = UnsignedResetRequest::create(reset_config("ctx-b", f))?;
    assert_eq!((a.context_id(), b.context_id()), ("ctx-a", "ctx-b"));
    assert_ne!(a.nonce(), b.nonce());
    assert_ne!(a.digest()?, b.digest()?);
    let (nonce_a, digest_a) = (*a.nonce(), a.digest()?);
    let record_a = a.signed(&ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?);
    assert_eq!(record_a.preimage("ctx-a").digest()?, digest_a);
    assert_eq!(record_a.nonce(), &nonce_a);
    Ok(())
}

/// The reset-request API hands a signer the whole `"SCP-RESET-REQUEST-V2:"`
/// preimage: a composite `#active` signature over it verifies under
/// `SCP-ACTIVE-SIGNATURE-V1`, and one over its SHA-256, the request's digest,
/// does not (`09-security-model.md` §9.5; ADR-073 decision 12).
#[test]
fn reset_request_signer_signs_the_whole_preimage() -> TestResult {
    use scp_crypto::SignatureContext;
    use scp_crypto::composite::verify;
    let unsigned = UnsignedResetRequest::create(reset_config("ctx", fx()?))?;
    let preimage = unsigned.signed_preimage()?;
    assert!(
        preimage
            .as_bytes()
            .starts_with(RESET_REQUEST_SEPARATOR.as_bytes())
    );
    assert_eq!(preimage.sha256(), unsigned.digest()?);
    let key = scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([0x55; 32]))?
        .signing_key()?;
    let public = key.public_key();
    let whole = key.sign(preimage.as_bytes(), SignatureContext::Active)?;
    verify(
        &public,
        preimage.as_bytes(),
        SignatureContext::Active,
        whole.as_bytes(),
    )?;
    let over_digest = key.sign(&unsigned.digest()?, SignatureContext::Active)?;
    assert!(
        verify(
            &public,
            preimage.as_bytes(),
            SignatureContext::Active,
            over_digest.as_bytes()
        )
        .is_err()
    );
    Ok(())
}

/// The signed record holds the config's fields, the drawn nonce and the
/// digest of the signature field, its preimage hashes to the digest of the
/// preimage the signer signed, and it round-trips through the wire.
#[test]
fn signed_reset_request_is_the_record_the_signer_hashed() -> TestResult {
    let config = reset_config("ctx", fx()?);
    let unsigned = UnsignedResetRequest::create(config)?;
    let digest = unsigned.digest()?;
    let nonce = *unsigned.nonce();
    let mut field = [0u8; SCP_SIGNATURE_BYTES];
    field[..3].copy_from_slice(&[0, 1, 0x99]);
    let field = ScpSignature::decode(&field)?;
    let record = unsigned.signed(&field);
    assert_eq!(record.preimage("ctx").digest()?, digest);
    assert_eq!(record.nonce(), &nonce);
    assert_eq!(
        record.signature_digest,
        <[u8; 32]>::from(Sha256::digest(field.as_bytes()))
    );
    assert_eq!(record.member_did, config.member_did);
    assert_eq!(record.reason, config.reason);
    assert_eq!(record.timestamp, config.timestamp);
    assert_eq!(ResetRequestRecord::decode(&record.encode()?)?, record);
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
        let body = if with_proposal {
            GovernanceBody::Proposal {
                proposal: f.block(anchor_seq, expires_epoch),
                vote_digests: vote_expiries
                    .iter()
                    .map(|&e| f.approval(e).digest())
                    .collect::<Result<_, _>>()
                    .map_err(fail)?,
                leaves,
            }
        } else {
            GovernanceBody::NoProposal {
                leaves,
                reset_requests: reset_ints.iter().map(|&n| f.reset(reason, n)).collect(),
            }
        };
        round_trip(&body).map_err(fail)?;
        proptest::prop_assert_eq!(reason.to_string().parse::<ResetReason>(), Ok(reason));
    }
}

// ---------------------------------------------------------------------------
// `25-test-vectors.md` Vector 80: the `MAX_KEY_ADVANCES_PER_COMMIT` bound
// ---------------------------------------------------------------------------

mod vector_80 {
    use super::*;
    use crate::context::test_fixtures::specs::SPEC_25;

    /// Vector 80's code block that prints the largest `KeyPositionRecorded`
    /// payload and leaf.
    fn vector_80_largest_block() -> BoxResult<&'static str> {
        let section = SPEC_25
            .find("### Vector 80:")
            .and_then(|at| SPEC_25.get(at..))
            .ok_or("spec 25 prints Vector 80")?;
        let rest = section
            .find("**The largest `KeyPositionRecorded` payload and leaf.**")
            .and_then(|at| section.get(at..))
            .ok_or("Vector 80 prints the largest leaf")?;
        let open = rest.find("```\n").ok_or("a code block follows")? + 4;
        let close = open
            + rest
                .get(open..)
                .and_then(|r| r.find("```"))
                .ok_or("the block closes")?;
        Ok(rest.get(open..close).ok_or("the block")?)
    }

    /// The number Vector 80 prints after `label`, up to " bytes".
    fn vector_80_figure(label: &str) -> BoxResult<usize> {
        let block = vector_80_largest_block()?;
        let at = block.find(label).ok_or("Vector 80 prints the label")? + label.len();
        let rest = block.get(at..).ok_or("the figure")?;
        let end = rest.find(" bytes").ok_or("the figure ends with bytes")?;
        Ok(rest.get(..end).ok_or("the figure")?.parse()?)
    }

    /// The SHA-256 value Vector 80 prints on the line after `label`.
    fn vector_80_hash_after(label: &str) -> BoxResult<Vec<u8>> {
        let block = vector_80_largest_block()?;
        let at = block.find(label).ok_or("Vector 80 prints the label")? + label.len();
        let line = block
            .get(at..)
            .and_then(|rest| rest.lines().nth(1))
            .ok_or("a hash line follows")?;
        Ok(hex::decode(line.trim().trim_start_matches("0x"))?)
    }

    /// Vector 80's largest leaf, built from its stated inputs; the caller checks
    /// it against the SHA-256 the vector prints.
    fn vector_80_largest_leaf() -> BoxResult<Vec<u8>> {
        use scp_event_log::payload::{
            HeadPair, Heads, KeyPositionRecordedFields, KeyPositionRecordedPayload, Staging,
        };
        let identifier = |role: &str| {
            Identifier::from_bytes(
                Sha256::digest(format!("SCP test vector identifier {role}")).into(),
            )
        };
        let pairs = |kind: &str| -> Vec<HeadPair> {
            (0..8)
                .map(|index| HeadPair {
                    seq: u64::MAX,
                    event_digest: Sha256::digest(format!(
                        "SCP test vector key position largest {kind} {index}"
                    ))
                    .into(),
                })
                .collect()
        };
        let payload = KeyPositionRecordedPayload::new(KeyPositionRecordedFields {
            identifier: identifier("key position largest"),
            heads: Heads::Contested {
                heads: pairs("head"),
                since: u64::MAX,
            },
            presented: pairs("tip"),
            staging: Some(Staging {
                since: u64::MAX,
                by: identifier("key position largest stager"),
            }),
        })?
        .encode()
        .data;
        // The nine-element leaf of spec 07 §7.3.1.1 "The leaf bound", each field
        // in its widest form.
        let mut leaf = vec![0x99, 0xb3];
        leaf.extend_from_slice(b"KeyPositionRecorded");
        leaf.extend_from_slice(&[0xd9, 0x38]);
        leaf.extend_from_slice(
            identifier("key position largest committer")
                .to_string()
                .as_bytes(),
        );
        for _ in 0..2 {
            leaf.push(0xcf);
            leaf.extend_from_slice(&u64::MAX.to_be_bytes());
        }
        leaf.extend_from_slice(&[0x91, 0xc5]);
        leaf.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
        leaf.extend_from_slice(&payload);
        leaf.extend_from_slice(&[0xdc, 0x00, 0x20]);
        leaf.extend_from_slice(&[0xcc, 0xff].repeat(32));
        leaf.extend_from_slice(&[0xc4, 0x20]);
        leaf.extend_from_slice(&[0; 32]);
        leaf.push(0xa7);
        leaf.extend_from_slice(b"#active");
        leaf.extend_from_slice(&[0xc4, 0x20]);
        leaf.extend_from_slice(&[0; 32]);
        Ok(leaf)
    }

    /// Thirteen and fourteen copies of Vector 80's largest leaf encode in
    /// bodies whose leaves arrays are the lengths Vector 80 prints, and
    /// fifteen are refused at the length it prints. `MAX_KEY_ADVANCES_PER_COMMIT`
    /// stays 13, within the count `MAX_GOVERNANCE_LEAF_BYTES` admits
    /// (`09-security-model.md` §9.18.17).
    #[test]
    fn thirteen_and_fourteen_largest_key_position_leaves_fit_and_fifteen_do_not() -> TestResult {
        let leaf = vector_80_largest_leaf()?;
        assert_eq!(
            Sha256::digest(&leaf).to_vec(),
            vector_80_hash_after(&format!("leaf ({} bytes), SHA-256:", leaf.len()))?
        );
        for count in [13, 14] {
            let fits = GovernanceBody::NoProposal {
                leaves: vec![leaf.clone(); count],
                reset_requests: Vec::new(),
            };
            let bytes = round_trip(&fits)?;
            // The body header, the nil proposal and the empty votes array
            // precede the leaves array, and the empty reset-request array
            // follows it.
            let leaves_array = bytes.get(3..bytes.len() - 1).ok_or("short body")?;
            assert_eq!(
                leaves_array.len(),
                vector_80_figure(&format!("leaves array of {count} leaves: "))?
            );
        }
        let over = GovernanceBody::NoProposal {
            leaves: vec![leaf; 15],
            reset_requests: Vec::new(),
        };
        assert_eq!(
            over.encode(),
            Err(GovernanceWireError::LeavesTooLarge {
                size: vector_80_figure("leaves array of 15 leaves: ")?,
                max: MAX_GOVERNANCE_LEAF_BYTES,
            })
        );
        Ok(())
    }
}
