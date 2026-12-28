//! Tests of the submission codec (`05-contexts.md` §5.16.5 "Submission").
//!
//! Byte strings here are built field by field from the §5.16.5 grammar, not
//! by the encoder under test.

use proptest::prelude::*;
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::*;

/// [`Submission::decode`] of `bytes`, refusing bytes over
/// [`MAX_ITEM_BYTES`] as a receiver's [`ItemBytes::new`] does.
pub(super) fn decode_submission(bytes: &[u8]) -> Result<Submission, SubmissionError> {
    Submission::decode(ItemBytes::new(bytes)?)
}

/// [`ContextCommitItem::decode`] of `bytes`, refusing bytes over
/// [`MAX_ITEM_BYTES`].
pub(super) fn decode_commit_item(bytes: &[u8]) -> Result<ContextCommitItem, SubmissionError> {
    ContextCommitItem::decode(ItemBytes::new(bytes)?)
}

const GENESIS: [u8; 32] = [0x6e; 32];
const SENDER: [u8; 32] = [0x5a; 32];

/// `BE32(len(field)) ‖ field`.
pub(super) fn prefixed(field: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(field.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(field);
    out
}

/// `BE8(1) ‖ BE8(kind) ‖ BE8(class) ‖ genesis ‖ sender ‖ BE32(leaf_index)
/// ‖ BE64(sender_seq) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls`,
/// written out from §5.16.5.
fn wire(kind: u8, class: u8, leaf_index: u32, sender_seq: u64, side: &[u8], mls: &[u8]) -> Vec<u8> {
    let mut out = vec![1, kind, class];
    out.extend_from_slice(&GENESIS);
    out.extend_from_slice(&SENDER);
    out.extend_from_slice(&leaf_index.to_be_bytes());
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend(prefixed(side));
    out.extend(prefixed(mls));
    out
}

/// `"SCP-SUBMIT-AD-V1:" ‖ BE8(kind) ‖ BE8(class) ‖ BE64(head_position)
/// ‖ head_entry_digest ‖ BE64(sender_seq) ‖ side_hash`, written out from
/// §5.16.5.
fn ad_wire(kind: u8, class: u8, head_position: u64, sender_seq: u64) -> [u8; SUBMIT_AD_LEN] {
    let mut out = b"SCP-SUBMIT-AD-V1:".to_vec();
    out.push(kind);
    out.push(class);
    out.extend_from_slice(&head_position.to_be_bytes());
    out.extend_from_slice(&[0xd1; 32]);
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend_from_slice(&[0x5e; 32]);
    out.try_into().unwrap_or([0; SUBMIT_AD_LEN])
}

/// The kind and class a (kind, class) byte pair decodes to under §5.16.5,
/// written out here independently of the kind table: a Commit (0x01)
/// carries class 1, 2 or 3; kinds 0x02 to 0x05 carry class 0; every other
/// kind byte, an item kind included, names no submission kind.
fn expected_kind(kind: u8, class: u8) -> Result<SubmissionKind, SubmissionError> {
    let classes = [
        (1, CommitClass::Remove),
        (2, CommitClass::Rejoin),
        (3, CommitClass::Arrival),
    ];
    let unit = [
        (0x02, SubmissionKind::ApplicationMessage),
        (0x03, SubmissionKind::Governance),
        (0x04, SubmissionKind::ReseatRequest),
        (0x05, SubmissionKind::Resubmission),
    ];
    let wrong_class = SubmissionError::KindClass { kind, class };
    if kind == 0x01 {
        return classes
            .iter()
            .find(|(code, _)| *code == class)
            .map(|(_, class)| SubmissionKind::Commit(*class))
            .ok_or(wrong_class);
    }
    let found = unit.iter().find(|(code, _)| *code == kind);
    match found {
        Some((_, found)) if class == 0 => Ok(*found),
        Some(_) => Err(wrong_class),
        None => Err(SubmissionError::UnknownKind(kind)),
    }
}

/// Every one of the 65,536 (kind, class) byte pairs decodes as the kind and
/// class §5.16.5 gives it, or is rejected naming the kind byte, or the kind
/// and class bytes together, and a decoded kind encodes back to both bytes.
/// Every kind byte decodes as an item kind (0x10, 0x11) or is rejected with
/// the item kind error.
#[test]
fn every_kind_byte_decodes_or_is_rejected() {
    let item_kinds = [
        (0x10, ItemKind::ContextCommit),
        (0x11, ItemKind::ContextRecord),
    ];
    for kind in 0..=u8::MAX {
        for class in 0..=u8::MAX {
            let expected = expected_kind(kind, class);
            let decoded = decode_submission(&wire(kind, class, 0, 0, &[], &[]));
            assert_eq!(
                decoded.clone().map(|s| s.kind),
                expected.clone(),
                "kind {kind:#04x}, class {class}"
            );
            if let Ok(submission) = decoded {
                assert_eq!(submission.kind.byte(), kind);
                assert_eq!(submission.kind.class_byte(), class);
            }
        }
        let expected_item = item_kinds
            .iter()
            .find(|(b, _)| *b == kind)
            .map(|(_, kind)| *kind)
            .ok_or(SubmissionError::UnknownItemKind(kind));
        assert_eq!(ItemKind::try_from(kind), expected_item, "byte {kind:#04x}");
        if let Ok(item) = expected_item {
            assert_eq!(item.byte(), kind);
        }
    }
}

/// Bytes written from the §5.16.5 grammar decode to the fields they hold,
/// and encode back to the same bytes.
#[test]
fn submission_decodes_its_fields_and_encodes_back() -> Result<(), SubmissionError> {
    let bytes = wire(0x01, 3, 7, 0x0102_0304_0506_0708, b"side", b"mls!");
    let submission = Submission::decode(ItemBytes::new(&bytes)?)?;
    assert_eq!(
        submission,
        Submission {
            kind: SubmissionKind::Commit(CommitClass::Arrival),
            genesis_hash: GENESIS,
            sender: Identifier::from_bytes(SENDER),
            leaf_index: 7,
            sender_seq: 0x0102_0304_0506_0708,
            side: b"side".to_vec(),
            mls: b"mls!".to_vec(),
        }
    );
    assert_eq!(submission.encode()?.into_vec(), bytes);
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
            decode_submission(&bytes[..len]),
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
        decode_submission(&bytes),
        Err(SubmissionError::Truncated(SubmissionField::Side))
    );
}

/// One byte after `mls` is rejected.
#[test]
fn submission_with_trailing_byte_rejected() {
    let mut bytes = wire(0x02, 0, 1, 2, b"s", b"m");
    bytes.push(0);
    assert_eq!(
        decode_submission(&bytes),
        Err(SubmissionError::TrailingBytes(1))
    );
}

/// A version byte other than 1 is rejected.
#[test]
fn submission_version_other_than_1_rejected() {
    let mut bytes = wire(0x02, 0, 1, 2, b"s", b"m");
    bytes[0] = 2;
    assert_eq!(
        decode_submission(&bytes),
        Err(SubmissionError::UnsupportedVersion(2))
    );
}

/// `ad` written from the §5.16.5 grammar decodes to its fields and encodes
/// back to the same 99 bytes.
#[test]
fn ad_decodes_its_fields_and_encodes_back() -> Result<(), SubmissionError> {
    let bytes = ad_wire(0x01, 2, 0x0a0b_0c0d, 0x1122_3344);
    let ad = SubmitAd::decode(&bytes)?;
    assert_eq!(
        ad.kind().kind(),
        SubmissionKind::Commit(CommitClass::Rejoin)
    );
    assert_eq!(ad.head_position(), 0x0a0b_0c0d);
    assert_eq!(ad.head_entry_digest(), &[0xd1; 32]);
    assert_eq!(ad.sender_seq(), 0x1122_3344);
    assert_eq!(ad.side_hash(), &[0x5e; 32]);
    assert_eq!(ad.encode(), bytes);
    Ok(())
}

/// `ad` under another separator is rejected, whichever of the separator's
/// 17 bytes differs.
#[test]
fn ad_with_other_tag_rejected() {
    for at in 0..SUBMIT_AD_TAG.len() {
        let mut bytes = ad_wire(0x02, 0, 1, 1);
        bytes[at] ^= 0x01;
        assert_eq!(
            SubmitAd::decode(&bytes),
            Err(SubmissionError::AdTag),
            "byte {at}"
        );
    }
}

/// `SubmitAd::new` computes `side_hash` from the `side` it is given, so an
/// `ad` built over a `side` equals the `ad` written out over that `side`.
#[test]
fn ad_built_by_new_hashes_its_side() -> Result<(), SubmissionError> {
    let side = b"the side";
    let ad = SubmitAd::new(SubmitAdFields {
        kind: AdKind::try_from(SubmissionKind::Governance)?,
        head_position: 4,
        head_entry_digest: [0x0f; 32],
        sender_seq: 8,
        side,
    });
    let mut wire = SUBMIT_AD_TAG.to_vec();
    wire.extend_from_slice(&[0x03, 0]);
    wire.extend_from_slice(&4u64.to_be_bytes());
    wire.extend_from_slice(&[0x0f; 32]);
    wire.extend_from_slice(&8u64.to_be_bytes());
    wire.extend_from_slice(&Sha256::digest(side));
    assert_eq!(ad.encode().as_slice(), wire.as_slice());
    Ok(())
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

pub(super) fn commit_class() -> impl Strategy<Value = CommitClass> {
    prop_oneof![
        Just(CommitClass::Remove),
        Just(CommitClass::Rejoin),
        Just(CommitClass::Arrival),
    ]
}

/// A kind that carries `ad`: 0x01 with each class, 0x02 or 0x03.
pub(super) fn ad_kind() -> impl Strategy<Value = AdKind> {
    prop_oneof![
        commit_class().prop_map(SubmissionKind::Commit),
        Just(SubmissionKind::ApplicationMessage),
        Just(SubmissionKind::Governance),
    ]
    .prop_filter_map("a kind that carries ad", |kind| AdKind::try_from(kind).ok())
}

fn submission_kind() -> impl Strategy<Value = SubmissionKind> {
    prop_oneof![
        commit_class().prop_map(SubmissionKind::Commit),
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
        genesis_hash in any::<[u8; 32]>(),
        sender in any::<[u8; 32]>(),
        leaf_index in any::<u32>(),
        sender_seq in any::<u64>(),
        side in proptest::collection::vec(any::<u8>(), 0..64),
        mls in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let submission = Submission {
            kind, genesis_hash, sender: Identifier::from_bytes(sender),
            leaf_index, sender_seq, side, mls,
        };
        let bytes = submission.encode().map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(Submission::decode(bytes.as_item()), Ok(submission));
    }

    /// Every `ad` of a kind that carries one encodes to 99 bytes that decode
    /// back to it.
    #[test]
    fn ad_round_trips(
        kind in ad_kind(),
        head_position in any::<u64>(),
        head_entry_digest in any::<[u8; 32]>(),
        sender_seq in any::<u64>(),
        side_hash in any::<[u8; 32]>(),
    ) {
        let ad = SubmitAd { kind, head_position, head_entry_digest, sender_seq, side_hash };
        prop_assert_eq!(SubmitAd::decode(&ad.encode()), Ok(ad));
    }
}

/// `aad` of `len` bytes whose byte at offset `i` is `i mod 251`, so every
/// window of it is distinct from every other window of equal length.
pub(super) fn patterned(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect()
}

/// Each form's reader accepts exactly its one length (§5.16.5: 32,904,
/// 32,805 and 99 bytes) and refuses every other form's length and one byte
/// fewer or more, naming the form and the length it got.
#[test]
fn each_aad_reader_accepts_only_its_length() {
    let lengths = [32_904, 32_805, 99];
    for (form, len) in [
        (AadForm::MemberCommit, 32_904),
        (AadForm::ContextLeafCommit, 32_805),
        (AadForm::Message, 99),
    ] {
        assert_eq!(form.aad_len(), len, "{form:?}");
        let read = |aad: &[u8]| match form {
            AadForm::MemberCommit => MemberCommitAad::read(aad).map(|_| ()),
            AadForm::ContextLeafCommit => ContextLeafCommitAad::read(aad).map(|_| ()),
            AadForm::Message => MessageAad::read(aad).map(|_| ()),
        };
        assert_eq!(read(&patterned(len)), Ok(()), "{form:?}");
        for wrong in lengths
            .into_iter()
            .filter(|other| *other != len)
            .chain([0, len - 1, len + 1])
        {
            assert_eq!(
                read(&patterned(wrong)),
                Err(SubmissionError::AadLength { form, len: wrong }),
                "{form:?} at {wrong}"
            );
        }
    }
}

/// A member Commit's `ad` is the first 99 bytes and its block the last
/// 32,805 (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Wire
/// placement"); the other readers return their whole input.
#[test]
fn member_commit_block_is_last_32805_bytes() -> Result<(), SubmissionError> {
    let aad = patterned(32_904);
    let read = MemberCommitAad::read(&aad)?;
    assert_eq!(read.ad.as_slice(), &aad[..99]);
    assert_eq!(read.block.as_slice(), &aad[99..]);
    let block = patterned(32_805);
    assert_eq!(
        ContextLeafCommitAad::read(&block)?.block.as_slice(),
        block.as_slice()
    );
    let ad = patterned(99);
    assert_eq!(MessageAad::read(&ad)?.ad.as_slice(), ad.as_slice());
    Ok(())
}

/// An RFC 9420 §2.1.2 size: `len` in the one, two or four bytes the RFC
/// gives it, written out here independently of the reader.
fn mls_size(len: usize) -> Vec<u8> {
    let value = u32::try_from(len).unwrap_or(u32::MAX);
    if value < 64 {
        vec![u8::try_from(value).unwrap_or(0)]
    } else if value < 16_384 {
        (0x4000 | u16::try_from(value).unwrap_or(0))
            .to_be_bytes()
            .to_vec()
    } else {
        (0x8000_0000 | value).to_be_bytes().to_vec()
    }
}

/// A `PrivateMessage` header (RFC 9420 §6.3): version 1, wire format 2,
/// `group_id`, epoch, `content_type`, `authenticated_data`, then a body.
pub(super) fn private_message(
    group_id: &[u8],
    epoch: u64,
    content_type: u8,
    aad: &[u8],
) -> Vec<u8> {
    let mut out = vec![0, 1, 0, 2];
    out.extend(mls_size(group_id.len()));
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(content_type);
    out.extend(mls_size(aad.len()));
    out.extend_from_slice(aad);
    out.extend_from_slice(&[1, 0xee, 1, 0xff]);
    out
}

/// RFC 9420 §6 `Sender` bytes: `member` (1) at `leaf`.
pub(super) fn member_sender(leaf: u32) -> Vec<u8> {
    [&[1][..], &leaf.to_be_bytes()].concat()
}

/// A `PublicMessage` header (RFC 9420 §6.2): version 1, wire format 1,
/// `group_id`, epoch, the `Sender` bytes `sender`, `authenticated_data`,
/// `content_type`, then a body.
pub(super) fn public_message(
    group_id: &[u8],
    epoch: u64,
    sender: &[u8],
    aad: &[u8],
    content_type: u8,
) -> Vec<u8> {
    let mut out = vec![0, 1, 0, 1];
    out.extend(mls_size(group_id.len()));
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(sender);
    out.extend(mls_size(aad.len()));
    out.extend_from_slice(aad);
    out.push(content_type);
    out.extend_from_slice(&[0xab; 8]);
    out
}

/// The reader returns each clear field of a `PrivateMessage` and of a
/// `PublicMessage`, with sizes of one, two and four bytes.
#[test]
fn mls_header_reads_both_framings() -> Result<(), MlsHeaderError> {
    for aad_len in [0, 63, 64, 16_383, 16_384, 32_904] {
        let aad = patterned(aad_len);
        let bytes = private_message(b"group-1", 9, 3, &aad);
        assert_eq!(
            MlsMessageHeader::decode(&bytes)?,
            MlsMessageHeader {
                framing: MlsFraming::Private,
                group_id: b"group-1",
                epoch: 9,
                content_type: MlsContentType::Commit,
                authenticated_data: &aad,
            },
            "private, aad of {aad_len}"
        );
        let bytes = public_message(b"g", 0x0102_0304_0506_0708, &member_sender(5), &aad, 3);
        assert_eq!(
            MlsMessageHeader::decode(&bytes)?,
            MlsMessageHeader {
                framing: MlsFraming::Public(MlsSender::Member(5)),
                group_id: b"g",
                epoch: 0x0102_0304_0506_0708,
                content_type: MlsContentType::Commit,
                authenticated_data: &aad,
            },
            "public, aad of {aad_len}"
        );
    }
    Ok(())
}

/// A `PublicMessage` with `sender` and `content_type` over the
/// `authenticated_data` `[0xaa, 0xbb]`.
fn with_sender(sender: &[u8], content_type: u8) -> Vec<u8> {
    public_message(b"g", 3, sender, &[0xaa, 0xbb], content_type)
}

/// Each sender type RFC 9420 §6 assigns is read, with its index or without
/// one, paired with each content type §6.1 allows it, and every other
/// sender type is rejected.
#[test]
fn mls_header_reads_each_sender_type() -> Result<(), MlsHeaderError> {
    for (sender, content_type, framed, read) in [
        (
            &[1, 0, 0, 0, 4][..],
            2,
            MlsSender::Member(4),
            MlsContentType::Proposal,
        ),
        (
            &[1, 0, 0, 0, 4],
            3,
            MlsSender::Member(4),
            MlsContentType::Commit,
        ),
        (
            &[2, 0, 0, 0, 1],
            2,
            MlsSender::External(1),
            MlsContentType::Proposal,
        ),
        (
            &[3],
            2,
            MlsSender::NewMemberProposal,
            MlsContentType::Proposal,
        ),
        (&[4], 3, MlsSender::NewMemberCommit, MlsContentType::Commit),
    ] {
        let bytes = with_sender(sender, content_type);
        let header = MlsMessageHeader::decode(&bytes)?;
        assert_eq!(header.framing, MlsFraming::Public(framed));
        assert_eq!(header.authenticated_data, &[0xaa, 0xbb]);
        assert_eq!(header.content_type, read);
    }
    for bad in [0, 5] {
        assert_eq!(
            MlsMessageHeader::decode(&with_sender(&[bad], 2)),
            Err(MlsHeaderError::UnknownSenderType(bad))
        );
    }
    Ok(())
}

/// A `PublicMessage` carrying `application` content is refused (RFC 9420
/// §6), whatever its sender.
#[test]
fn mls_header_refuses_public_application() {
    for sender in [&[1, 0, 0, 0, 4][..], &[2, 0, 0, 0, 1], &[3], &[4]] {
        assert_eq!(
            MlsMessageHeader::decode(&with_sender(sender, 1)),
            Err(MlsHeaderError::PublicApplication),
            "{sender:?}"
        );
    }
}

/// An `external` sender sends only proposals (RFC 9420 §6.1).
#[test]
fn mls_header_refuses_external_sender_commit() {
    assert_eq!(
        MlsMessageHeader::decode(&with_sender(&[2, 0, 0, 0, 1], 3)),
        Err(MlsHeaderError::ExternalSenderContent(
            MlsContentType::Commit
        ))
    );
}

/// A `new_member_proposal` sender sends only proposals (RFC 9420 §6.1).
#[test]
fn mls_header_refuses_new_member_proposal_commit() {
    assert_eq!(
        MlsMessageHeader::decode(&with_sender(&[3], 3)),
        Err(MlsHeaderError::NewMemberProposalContent(
            MlsContentType::Commit
        ))
    );
}

/// A `new_member_commit` sender sends only commits (RFC 9420 §6.1).
#[test]
fn mls_header_refuses_new_member_commit_proposal() {
    assert_eq!(
        MlsMessageHeader::decode(&with_sender(&[4], 2)),
        Err(MlsHeaderError::NewMemberCommitContent(
            MlsContentType::Proposal
        ))
    );
}

/// A version other than `mls10`, a wire format without framed content, and
/// a content type outside 1 to 3 are each rejected, naming the value.
#[test]
fn mls_header_rejects_unassigned_values() {
    let mut bytes = private_message(b"g", 1, 2, b"");
    bytes[1] = 2;
    assert_eq!(
        MlsMessageHeader::decode(&bytes),
        Err(MlsHeaderError::UnsupportedVersion(2))
    );
    for wire_format in [0, 3, 4, 5] {
        let mut bytes = private_message(b"g", 1, 2, b"");
        bytes[3] = wire_format;
        assert_eq!(
            MlsMessageHeader::decode(&bytes),
            Err(MlsHeaderError::UnsupportedWireFormat(u16::from(
                wire_format
            )))
        );
    }
    for content_type in [0, 4] {
        assert_eq!(
            MlsMessageHeader::decode(&private_message(b"g", 1, content_type, b"")),
            Err(MlsHeaderError::UnknownContentType(content_type))
        );
    }
}

/// A size with the prefix 0b11 is invalid, and a size written in more bytes
/// than its value needs is rejected (RFC 9420 §2.1.2).
#[test]
fn mls_header_rejects_invalid_and_non_minimal_sizes() {
    let with_group_size = |size: &[u8]| {
        let mut out = vec![0, 1, 0, 2];
        out.extend_from_slice(size);
        out.extend_from_slice(&[0x55; 128]);
        out
    };
    assert_eq!(
        MlsMessageHeader::decode(&with_group_size(&[0xc0])),
        Err(MlsHeaderError::InvalidLengthPrefix)
    );
    assert_eq!(
        MlsMessageHeader::decode(&with_group_size(&[0x40, 0x3f])),
        Err(MlsHeaderError::NonMinimalLength)
    );
    assert_eq!(
        MlsMessageHeader::decode(&with_group_size(&[0x80, 0x00, 0x3f, 0xff])),
        Err(MlsHeaderError::NonMinimalLength)
    );
}

/// The header cut at every byte before its last returns `Truncated`, and a
/// size past the input is rejected before any byte under it is read.
#[test]
fn mls_header_truncated_anywhere_rejected() {
    let bytes = private_message(b"group", 1, 3, b"aad");
    let header_len = bytes.len() - 4;
    for len in 0..header_len {
        assert_eq!(
            MlsMessageHeader::decode(&bytes[..len]),
            Err(MlsHeaderError::Truncated),
            "cut at {len}"
        );
    }
    let mut past = vec![0, 1, 0, 2];
    past.extend_from_slice(&[0xbf, 0xff, 0xff, 0xff]);
    past.extend_from_slice(&[0; 12]);
    assert_eq!(
        MlsMessageHeader::decode(&past),
        Err(MlsHeaderError::Truncated)
    );
}

/// The three lengths every `MAX_ITEM_BYTES` boundary table reads: the
/// bound minus one, the bound, and the bound plus one.
const AROUND_BOUND: [usize; 3] = [MAX_ITEM_BYTES - 1, MAX_ITEM_BYTES, MAX_ITEM_BYTES + 1];

/// `05-contexts.md` §5.16.5 "Submission": decoder input is an item only to
/// `MAX_ITEM_BYTES`. One zeroed allocation, sliced at each length.
///
/// Mutant (run, then restored): `>=` in place of `>` in `check_item_len`.
#[test]
fn item_bytes_bound() {
    let zeros = vec![0u8; MAX_ITEM_BYTES + 1];
    for (len, expected) in
        AROUND_BOUND
            .into_iter()
            .zip([Ok(()), Ok(()), Err(ItemTooLong(MAX_ITEM_BYTES + 1))])
    {
        let item = ItemBytes::new(&zeros[..len]);
        assert_eq!(
            item.map(|item| item.as_slice().len()),
            expected.map(|()| len)
        );
    }
}

/// An encoder's output is an item only to `MAX_ITEM_BYTES`.
///
/// Mutant (run, then restored): `ItemBuf::new` without `check_item_len`.
#[test]
fn item_buf_bound() {
    for (len, expected) in
        AROUND_BOUND
            .into_iter()
            .zip([Ok(()), Ok(()), Err(ItemTooLong(MAX_ITEM_BYTES + 1))])
    {
        let item = ItemBuf::new(vec![0u8; len]);
        assert_eq!(
            item.map(|item| item.as_slice().len()),
            expected.map(|()| len)
        );
    }
}

/// A submission whose `side` alone is `MAX_ITEM_BYTES` bytes encodes past
/// the bound, so `encode`, `submission_hash` and `check` each refuse it.
///
/// Mutant (run, then restored): `ItemBuf::new` without `check_item_len`.
#[test]
fn submission_encode_refuses_over_max_item_bytes() {
    let submission = Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash: [0x11; 32],
        sender: Identifier::from_bytes([0x22; 32]),
        leaf_index: 0,
        sender_seq: 1,
        side: vec![0u8; MAX_ITEM_BYTES],
        mls: Vec::new(),
    };
    let expected = SubmissionError::TooLong(SUBMISSION_FIXED_LEN + MAX_ITEM_BYTES);
    assert_eq!(submission.encode(), Err(expected.clone()));
    assert_eq!(submission.submission_hash(), Err(expected));
}

/// `submission_len` is the length `encode` writes, and refuses one byte
/// past `MAX_ITEM_BYTES` and a sum past `usize::MAX`, as `encode` does.
///
/// Mutant: `submission_len` without `check_item_len` passes the bound.
#[test]
fn submission_len_is_the_encoded_length_and_refuses_past_the_bound() -> Result<(), SubmissionError>
{
    let submission = Submission {
        kind: SubmissionKind::Commit(CommitClass::Arrival),
        genesis_hash: GENESIS,
        sender: Identifier::from_bytes(SENDER),
        leaf_index: 3,
        sender_seq: 9,
        side: vec![0x0a; 12],
        mls: vec![0x0b; 300],
    };
    assert_eq!(
        submission_len(submission.side.len(), submission.mls.len()),
        Ok(submission.encode()?.as_slice().len())
    );
    let at_bound = MAX_ITEM_BYTES - SUBMISSION_FIXED_LEN - 12;
    assert_eq!(submission_len(12, at_bound), Ok(MAX_ITEM_BYTES));
    assert_eq!(
        submission_len(12, at_bound + 1),
        Err(ItemTooLong(MAX_ITEM_BYTES + 1))
    );
    assert_eq!(submission_len(usize::MAX, 1), Err(ItemTooLong(usize::MAX)));
    Ok(())
}

/// A context Commit item whose `side` alone is `MAX_ITEM_BYTES` bytes
/// encodes past the bound.
#[test]
fn context_commit_item_encode_refuses_over_max_item_bytes() {
    let item = ContextCommitItem {
        class: CommitClass::Arrival,
        side: vec![0u8; MAX_ITEM_BYTES],
        mls: Vec::new(),
    };
    assert_eq!(
        item.encode(),
        Err(SubmissionError::TooLong(9 + MAX_ITEM_BYTES))
    );
}

/// A context Commit item (kind 0x10) longer than `MAX_ITEM_BYTES` is
/// refused before any field is read. At the bound minus one and the bound,
/// the zeroed bytes fail on their class byte 0.
#[test]
fn context_commit_item_over_max_item_bytes_rejected() {
    let zeros = vec![0u8; MAX_ITEM_BYTES + 1];
    let class_0 = SubmissionError::KindClass {
        kind: ItemKind::ContextCommit.byte(),
        class: 0,
    };
    for (len, expected) in AROUND_BOUND.into_iter().zip([
        class_0.clone(),
        class_0,
        SubmissionError::TooLong(MAX_ITEM_BYTES + 1),
    ]) {
        assert_eq!(decode_commit_item(&zeros[..len]), Err(expected));
    }
}

/// `09-security-model.md` §9.18.11: a submission longer than
/// `MAX_ITEM_BYTES` is refused before any field is read. One zeroed
/// allocation, sliced at the bound minus one, the bound and the bound plus
/// one: only the last is `TooLong`; the two others fail on their version
/// byte 0.
#[test]
fn submission_over_max_item_bytes_rejected() {
    let zeros = vec![0u8; 1_060_925_244];
    for (len, expected) in [
        (1_060_925_242, SubmissionError::UnsupportedVersion(0)),
        (1_060_925_243, SubmissionError::UnsupportedVersion(0)),
        (1_060_925_244, SubmissionError::TooLong(1_060_925_244)),
    ] {
        assert_eq!(decode_submission(&zeros[..len]), Err(expected));
    }
}
