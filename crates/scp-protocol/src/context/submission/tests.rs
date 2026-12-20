//! Tests of the submission codec (`05-contexts.md` §5.16.5 "Submission").
//!
//! Byte strings here are built field by field from the §5.16.5 grammar, not
//! by the encoder under test.

use proptest::prelude::*;
use scp_did::Identifier;

use super::*;

const GENESIS: [u8; 32] = [0x6e; 32];
const SENDER: [u8; 32] = [0x5a; 32];

/// `BE8(1) ‖ BE8(kind) ‖ BE8(class) ‖ genesis ‖ sender ‖ BE32(leaf_index)
/// ‖ BE64(sender_seq) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls`,
/// written out from §5.16.5.
fn wire(kind: u8, class: u8, leaf_index: u32, sender_seq: u64, side: &[u8], mls: &[u8]) -> Vec<u8> {
    let mut out = vec![1, kind, class];
    out.extend_from_slice(&GENESIS);
    out.extend_from_slice(&SENDER);
    out.extend_from_slice(&leaf_index.to_be_bytes());
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend_from_slice(&u32::try_from(side.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(side);
    out.extend_from_slice(&u32::try_from(mls.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(mls);
    out
}

/// `"SCP-SUBMIT-AD-V1:" ‖ BE8(kind) ‖ BE8(class) ‖ BE64(head_position)
/// ‖ head_entry_digest ‖ BE64(sender_seq) ‖ side_hash`, written out from
/// §5.16.5.
fn ad_wire(kind: u8, class: u8, head_position: u64, sender_seq: u64) -> Vec<u8> {
    let mut out = b"SCP-SUBMIT-AD-V1:".to_vec();
    out.push(kind);
    out.push(class);
    out.extend_from_slice(&head_position.to_be_bytes());
    out.extend_from_slice(&[0xd1; 32]);
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend_from_slice(&[0x5e; 32]);
    out
}

/// Every one of the 256 kind bytes decodes as the kind §5.16.5 gives it,
/// as a submission kind (0x01 to 0x05) or an item kind (0x10, 0x11), and as
/// nothing else; a submission carrying any other byte, an item kind
/// included, is rejected naming that byte.
#[test]
fn every_kind_byte_decodes_or_is_rejected() {
    let submission_kinds = [
        (0x01, SubmissionKind::Commit),
        (0x02, SubmissionKind::ApplicationMessage),
        (0x03, SubmissionKind::Governance),
        (0x04, SubmissionKind::ReseatRequest),
        (0x05, SubmissionKind::Resubmission),
    ];
    let item_kinds = [
        (0x10, ItemKind::ContextCommit),
        (0x11, ItemKind::ContextRecord),
    ];
    for byte in 0..=u8::MAX {
        let expected = submission_kinds
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, kind)| *kind)
            .ok_or(SubmissionError::UnknownKind(byte));
        assert_eq!(SubmissionKind::try_from(byte), expected, "byte {byte:#04x}");
        if let Ok(kind) = expected {
            assert_eq!(kind.byte(), byte);
        }
        let expected_item = item_kinds
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, kind)| *kind)
            .ok_or(SubmissionError::UnknownKind(byte));
        assert_eq!(ItemKind::try_from(byte), expected_item, "byte {byte:#04x}");
        if let Ok(kind) = expected_item {
            assert_eq!(kind.byte(), byte);
        }
        let decoded = Submission::decode(&wire(byte, 0, 0, 0, &[], &[])).map(|s| s.kind);
        assert_eq!(decoded, expected, "submission with kind byte {byte:#04x}");
    }
}

/// Bytes written from the §5.16.5 grammar decode to the fields they hold,
/// and encode back to the same bytes.
#[test]
fn submission_decodes_its_fields_and_encodes_back() -> Result<(), SubmissionError> {
    let bytes = wire(0x01, 3, 7, 0x0102_0304_0506_0708, b"side", b"mls!");
    let submission = Submission::decode(&bytes)?;
    assert_eq!(
        submission,
        Submission {
            kind: SubmissionKind::Commit,
            class: 3,
            genesis_hash: GENESIS,
            sender: Identifier::from_bytes(SENDER),
            leaf_index: 7,
            sender_seq: 0x0102_0304_0506_0708,
            side: b"side".to_vec(),
            mls: b"mls!".to_vec(),
        }
    );
    assert_eq!(submission.encode()?, bytes);
    Ok(())
}

/// A submission cut inside each field names that field: the cut lengths
/// are the field offsets §5.16.5's grammar gives (3-byte `side`, 2-byte
/// `mls`).
#[test]
fn submission_truncated_in_each_field_names_it() {
    use SubmissionField as F;
    let bytes = wire(0x02, 0, 1, 2, b"abc", b"xy");
    let cuts = [
        (0, F::Version),
        (1, F::Kind),
        (2, F::Class),
        (3, F::GenesisHash),
        (34, F::GenesisHash),
        (35, F::Sender),
        (66, F::Sender),
        (67, F::LeafIndex),
        (70, F::LeafIndex),
        (71, F::SenderSeq),
        (78, F::SenderSeq),
        (79, F::SideLength),
        (82, F::SideLength),
        (83, F::Side),
        (85, F::Side),
        (86, F::MlsLength),
        (89, F::MlsLength),
        (90, F::Mls),
        (91, F::Mls),
    ];
    assert_eq!(bytes.len(), 92);
    for (len, field) in cuts {
        assert_eq!(
            Submission::decode(&bytes[..len]),
            Err(SubmissionError::Truncated(field)),
            "cut at {len}"
        );
    }
}

/// A `side` length prefix of `u32::MAX` over a short input is rejected as a
/// truncated `side`, before any byte of it is read.
#[test]
fn submission_side_length_past_input_rejected() {
    let mut bytes = wire(0x02, 0, 1, 2, &[], &[]);
    bytes[79..83].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        Submission::decode(&bytes),
        Err(SubmissionError::Truncated(SubmissionField::Side))
    );
}

/// One byte after `mls` is rejected.
#[test]
fn submission_with_trailing_byte_rejected() {
    let mut bytes = wire(0x02, 0, 1, 2, b"s", b"m");
    bytes.push(0);
    assert_eq!(
        Submission::decode(&bytes),
        Err(SubmissionError::TrailingBytes(1))
    );
}

/// A version byte other than 1 is rejected.
#[test]
fn submission_version_other_than_1_rejected() {
    let mut bytes = wire(0x02, 0, 1, 2, b"s", b"m");
    bytes[0] = 2;
    assert_eq!(
        Submission::decode(&bytes),
        Err(SubmissionError::UnsupportedVersion(2))
    );
}

/// `ad` written from the §5.16.5 grammar decodes to its fields and encodes
/// back to the same 99 bytes.
#[test]
fn ad_decodes_its_fields_and_encodes_back() -> Result<(), SubmissionError> {
    let bytes = ad_wire(0x01, 2, 0x0a0b_0c0d, 0x1122_3344);
    assert_eq!(bytes.len(), 99);
    let ad = SubmitAd::decode(&bytes)?;
    assert_eq!(
        ad,
        SubmitAd {
            kind: SubmissionKind::Commit,
            class: 2,
            head_position: 0x0a0b_0c0d,
            head_entry_digest: [0xd1; 32],
            sender_seq: 0x1122_3344,
            side_hash: [0x5e; 32],
        }
    );
    assert_eq!(ad.encode().as_slice(), bytes.as_slice());
    Ok(())
}

/// `ad` one byte short or one byte long is rejected with its length.
#[test]
fn ad_of_98_or_100_bytes_rejected() {
    let bytes = ad_wire(0x02, 0, 1, 1);
    assert_eq!(
        SubmitAd::decode(&bytes[..98]),
        Err(SubmissionError::AdLength(98))
    );
    let mut long = bytes;
    long.push(0);
    assert_eq!(SubmitAd::decode(&long), Err(SubmissionError::AdLength(100)));
}

/// `ad` under another separator is rejected.
#[test]
fn ad_with_other_tag_rejected() {
    let mut bytes = ad_wire(0x02, 0, 1, 1);
    bytes[15] = b'2';
    assert_eq!(SubmitAd::decode(&bytes), Err(SubmissionError::AdTag));
}

/// `ad` naming kind 0x04 or 0x05, which carry no `ad`, or an item kind, is
/// rejected.
#[test]
fn ad_naming_kind_without_ad_rejected() {
    assert_eq!(
        SubmitAd::decode(&ad_wire(0x04, 0, 1, 1)),
        Err(SubmissionError::KindCarriesNoAd(
            SubmissionKind::ReseatRequest
        ))
    );
    assert_eq!(
        SubmitAd::decode(&ad_wire(0x05, 0, 1, 1)),
        Err(SubmissionError::KindCarriesNoAd(
            SubmissionKind::Resubmission
        ))
    );
    assert_eq!(
        SubmitAd::decode(&ad_wire(0x10, 0, 1, 1)),
        Err(SubmissionError::UnknownKind(0x10))
    );
}

fn submission_kind() -> impl Strategy<Value = SubmissionKind> {
    prop_oneof![
        Just(SubmissionKind::Commit),
        Just(SubmissionKind::ApplicationMessage),
        Just(SubmissionKind::Governance),
        Just(SubmissionKind::ReseatRequest),
        Just(SubmissionKind::Resubmission),
    ]
}

proptest! {
    /// Every submission encodes to bytes that decode back to it.
    #[test]
    fn submission_round_trips(
        kind in submission_kind(),
        class in any::<u8>(),
        genesis_hash in any::<[u8; 32]>(),
        sender in any::<[u8; 32]>(),
        leaf_index in any::<u32>(),
        sender_seq in any::<u64>(),
        side in proptest::collection::vec(any::<u8>(), 0..64),
        mls in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let submission = Submission {
            kind, class, genesis_hash, sender: Identifier::from_bytes(sender),
            leaf_index, sender_seq, side, mls,
        };
        let bytes = submission.encode().map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(Submission::decode(&bytes), Ok(submission));
    }

    /// Every `ad` of a kind that carries one encodes to 99 bytes that decode
    /// back to it.
    #[test]
    fn ad_round_trips(
        kind in prop_oneof![
            Just(SubmissionKind::Commit),
            Just(SubmissionKind::ApplicationMessage),
            Just(SubmissionKind::Governance),
        ],
        class in any::<u8>(),
        head_position in any::<u64>(),
        head_entry_digest in any::<[u8; 32]>(),
        sender_seq in any::<u64>(),
        side_hash in any::<[u8; 32]>(),
    ) {
        let ad = SubmitAd { kind, class, head_position, head_entry_digest, sender_seq, side_hash };
        prop_assert_eq!(SubmitAd::decode(&ad.encode()), Ok(ad));
    }
}
