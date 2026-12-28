//! Tests of the header checks of `05-contexts.md` §5.16.5 "Submission",
//! the Commit `side` and the §5.12.3.4 re-seat request.
//!
//! Each rejection test starts from a submission that passes and breaks one
//! field, so the error it expects can come only from that field's rule.
//! `side`, re-seat request and proof bytes are written out from the
//! grammar, not by the encoders under test.

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::tests::{
    decode_commit_item, decode_submission, member_sender, patterned, prefixed, private_message,
    public_message,
};
use super::*;
use crate::context::governance::wire::MAX_SIGNATURES_FIELD_BYTES;
use crate::context::inclusion_path::InclusionPath;

const SENDER: [u8; 32] = [0x33; 32];
const RESUBMITTER: [u8; 32] = [0x55; 32];

/// The offset of `content_type` in [`mls`]'s `PrivateMessage`: version (2),
/// wire format (2), a one-byte size and 5-byte `group_id`, and epoch (8).
const CONTENT_TYPE_AT: usize = 18;

/// A Commit `side` with an empty `signatures`: four length-prefixed fields.
fn side_wire(welcome: &[u8], reseat_request: &[u8], rejoin_proofs: &[u8]) -> Vec<u8> {
    side_wire_signed(welcome, reseat_request, rejoin_proofs, b"")
}

/// A Commit `side` whose `signatures` field is `signatures`.
fn side_wire_signed(
    welcome: &[u8],
    reseat_request: &[u8],
    rejoin_proofs: &[u8],
    signatures: &[u8],
) -> Vec<u8> {
    [
        prefixed(welcome),
        prefixed(reseat_request),
        prefixed(rejoin_proofs),
        prefixed(signatures),
    ]
    .concat()
}

/// A proof: `BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖ m × 32`.
fn proof_wire(leaf_index: u64, tree_size: u64, path: &[[u8; 32]]) -> Vec<u8> {
    let mut out = leaf_index.to_be_bytes().to_vec();
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.push(u8::try_from(path.len()).unwrap_or(u8::MAX));
    for hash in path {
        out.extend_from_slice(hash);
    }
    out
}

/// `rejoin_proofs`: `BE32(n) ‖ n × (BE32(len) ‖ proof)`.
fn proofs_wire(proofs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = u32::try_from(proofs.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    for proof in proofs {
        out.extend(prefixed(proof));
    }
    out
}

/// A re-seat request (§5.12.3.4) for `identifier` at `lost_leaf_index`,
/// with a 5-byte key package.
fn reseat_wire(identifier: [u8; 32], lost_leaf_index: u32) -> Vec<u8> {
    let mut out = identifier.to_vec();
    out.extend_from_slice(&lost_leaf_index.to_be_bytes());
    out.extend_from_slice(&11u64.to_be_bytes());
    out.extend_from_slice(&[0xad; 32]);
    out.extend_from_slice(&2u64.to_be_bytes());
    out.extend(prefixed(b"kpkg!"));
    out.extend_from_slice(&[0x51; 64]);
    out
}

/// The 99 bytes of the `ad` a submission of `kind` and `sender_seq` over
/// `side` carries, written out from §5.16.5.
fn ad_for(kind: SubmissionKind, sender_seq: u64, side: &[u8]) -> [u8; SUBMIT_AD_LEN] {
    let mut out = SUBMIT_AD_TAG.to_vec();
    out.push(kind.byte());
    out.push(kind.class_byte());
    out.extend_from_slice(&7u64.to_be_bytes());
    out.extend_from_slice(&[0x11; 32]);
    out.extend_from_slice(&sender_seq.to_be_bytes());
    out.extend_from_slice(&Sha256::digest(side));
    out.try_into().unwrap_or([0; SUBMIT_AD_LEN])
}

/// A `PrivateMessage` of `content_type` whose `authenticated_data` is `aad`.
fn mls(content_type: u8, aad: &[u8]) -> Vec<u8> {
    private_message(b"group", 4, content_type, aad)
}

const REJOIN: SubmissionKind = SubmissionKind::Commit(CommitClass::Rejoin);

/// A kind-0x01 Commit of class 2 that passes every header check.
fn commit() -> Submission {
    let side = side_wire(b"welcome", &[], &[]);
    let aad = [
        ad_for(REJOIN, 9, &side).to_vec(),
        patterned(GOVERNANCE_LEAF_BLOCK_LEN),
    ]
    .concat();
    Submission {
        kind: REJOIN,
        genesis_hash: [0x22; 32],
        sender: Identifier::from_bytes(SENDER),
        leaf_index: 4,
        sender_seq: 9,
        mls: mls(3, &aad),
        side,
    }
}

/// A kind-0x02 or 0x03 message that passes every header check.
pub(super) fn message(kind: SubmissionKind) -> Submission {
    let side = b"message side".to_vec();
    Submission {
        kind,
        genesis_hash: [0x22; 32],
        sender: Identifier::from_bytes(SENDER),
        leaf_index: 4,
        sender_seq: 10,
        mls: mls(1, &ad_for(kind, 10, &side)),
        side,
    }
}

/// A kind-0x04 re-seat request that passes every header check.
fn reseat() -> Submission {
    Submission {
        kind: SubmissionKind::ReseatRequest,
        genesis_hash: [0x22; 32],
        sender: Identifier::from_bytes(SENDER),
        leaf_index: 4,
        sender_seq: 0,
        side: reseat_wire(SENDER, 4),
        mls: Vec::new(),
    }
}

/// A kind-0x05 resubmission of `inner_bytes`, from another member.
fn resubmission(inner_bytes: Vec<u8>) -> Submission {
    Submission {
        kind: SubmissionKind::Resubmission,
        genesis_hash: [0x22; 32],
        sender: Identifier::from_bytes(RESUBMITTER),
        leaf_index: 6,
        sender_seq: 0,
        side: inner_bytes,
        mls: Vec::new(),
    }
}

/// A kind-0x10 context Commit item that passes every header check.
fn context_commit() -> ContextCommitItem {
    ContextCommitItem {
        class: CommitClass::Arrival,
        side: side_wire(b"welcome", &[], &[]),
        mls: mls(3, &patterned(GOVERNANCE_LEAF_BLOCK_LEN)),
    }
}

fn encoded(submission: &Submission) -> Vec<u8> {
    submission
        .encode()
        .map(ItemBuf::into_vec)
        .unwrap_or_default()
}

/// The context's held `genesis_hash`, which every fixture names.
const GENESIS: [u8; 32] = [0x22; 32];

/// `submission` checked as a member's, against [`GENESIS`].
pub(super) fn member(submission: Submission) -> Result<CheckedSubmission, SubmissionError> {
    submission.check(CheckInput {
        genesis: &HeldGenesis::for_testing(GENESIS),
        sender_role: SenderRole::Member,
    })
}

#[test]
fn well_formed_submission_of_each_kind_passes() -> Result<(), SubmissionError> {
    let checked = member(commit())?;
    assert_eq!(checked.submission(), &commit());
    assert!(matches!(
        checked.kind(),
        CheckedKind::Commit { ad, side }
            if ad.kind().kind() == REJOIN && side.welcome == b"welcome" && side.reseat_request.is_none()
    ));
    for kind in [
        SubmissionKind::ApplicationMessage,
        SubmissionKind::Governance,
    ] {
        assert!(matches!(
            member(message(kind))?.kind(),
            CheckedKind::Message { ad } if ad.kind().kind() == kind
        ));
    }
    assert!(matches!(
        member(reseat())?.kind(),
        CheckedKind::Reseat { request } if request.lost_leaf_index == 4
    ));
    let checked = member(resubmission(encoded(&commit())))?;
    let CheckedKind::Resubmission { inner } = checked.kind() else {
        return Err(SubmissionError::InnerKind(checked.submission().kind));
    };
    assert_eq!(**inner, member(commit())?);
    let item = context_commit().check()?;
    assert_eq!(item.item(), &context_commit());
    assert_eq!(item.side().welcome, b"welcome");
    Ok(())
}

/// Pairing (§5.16.5): each kind refused with the `content_type` it does
/// not pair with, one test per kind.
#[test]
fn commit_carrying_application_content_refused() {
    let mut submission = commit();
    submission.mls[CONTENT_TYPE_AT] = 1;
    assert_eq!(
        member(submission),
        Err(SubmissionError::ContentType {
            kind_byte: 0x01,
            content_type: MlsContentType::Application
        })
    );
}

#[test]
fn application_message_carrying_commit_content_refused() {
    let mut submission = message(SubmissionKind::ApplicationMessage);
    submission.mls[CONTENT_TYPE_AT] = 3;
    assert_eq!(
        member(submission),
        Err(SubmissionError::ContentType {
            kind_byte: 0x02,
            content_type: MlsContentType::Commit
        })
    );
}

#[test]
fn governance_carrying_proposal_content_refused() {
    let mut submission = message(SubmissionKind::Governance);
    submission.mls[CONTENT_TYPE_AT] = 2;
    assert_eq!(
        member(submission),
        Err(SubmissionError::ContentType {
            kind_byte: 0x03,
            content_type: MlsContentType::Proposal
        })
    );
}

#[test]
fn reseat_request_carrying_mls_refused() {
    let mut submission = reseat();
    submission.mls = message(SubmissionKind::ApplicationMessage).mls;
    assert_eq!(
        member(submission),
        Err(SubmissionError::MlsNotEmpty(SubmissionKind::ReseatRequest))
    );
}

#[test]
fn context_commit_carrying_application_content_refused() {
    let mut item = context_commit();
    item.mls[CONTENT_TYPE_AT] = 1;
    assert_eq!(
        item.check(),
        Err(SubmissionError::ContentType {
            kind_byte: 0x10,
            content_type: MlsContentType::Application
        })
    );
}

/// `mls` that is not an `MLSMessage` is refused through its header error.
#[test]
fn commit_whose_mls_is_not_an_mls_message_refused() {
    let mut submission = commit();
    submission.mls = vec![0, 2, 0, 2];
    assert_eq!(
        member(submission),
        Err(SubmissionError::Mls(MlsHeaderError::UnsupportedVersion(2)))
    );
}

/// `submission`'s bytes with its class byte and its `ad`'s class byte both
/// set to `class`, so only the class rule can refuse it.
fn with_class(submission: &Submission, class: u8) -> Vec<u8> {
    let mut bytes = encoded(submission);
    bytes[2] = class;
    let ad_class_at = bytes
        .windows(SUBMIT_AD_TAG.len())
        .position(|window| window == SUBMIT_AD_TAG)
        .map_or(0, |at| at + SUBMIT_AD_TAG.len() + 1);
    if ad_class_at != 0 {
        bytes[ad_class_at] = class;
    }
    bytes
}

/// `class` is 1 to 3 on a Commit of kind 0x01 or 0x10, and 0 on every other
/// kind: decoding refuses the class byte with the `ad`'s class byte equal to
/// it, for the submission, its `ad` and a context Commit item.
#[test]
fn class_outside_its_kinds_range_refused_at_decode() {
    for class in [0, 4, 255] {
        assert_eq!(
            decode_submission(&with_class(&commit(), class)),
            Err(SubmissionError::KindClass { kind: 0x01, class })
        );
        let mut ad = ad_for(REJOIN, 9, b"");
        ad[SUBMIT_AD_TAG.len() + 1] = class;
        assert_eq!(
            SubmitAd::decode(&ad),
            Err(SubmissionError::KindClass { kind: 0x01, class })
        );
        let mut item = context_commit()
            .encode()
            .map(ItemBuf::into_vec)
            .unwrap_or_default();
        item[0] = class;
        assert_eq!(
            decode_commit_item(&item),
            Err(SubmissionError::KindClass { kind: 0x10, class })
        );
    }
    for submission in [
        message(SubmissionKind::ApplicationMessage),
        message(SubmissionKind::Governance),
        reseat(),
        resubmission(encoded(&commit())),
    ] {
        let kind = submission.kind.byte();
        assert_eq!(
            decode_submission(&with_class(&submission, 1)),
            Err(SubmissionError::KindClass { kind, class: 1 })
        );
    }
    for kind in [
        SubmissionKind::ApplicationMessage,
        SubmissionKind::Governance,
    ] {
        let mut ad = ad_for(kind, 10, b"");
        ad[SUBMIT_AD_TAG.len() + 1] = 1;
        assert_eq!(
            SubmitAd::decode(&ad),
            Err(SubmissionError::KindClass {
                kind: kind.byte(),
                class: 1
            })
        );
    }
}

/// A member Commit whose `authenticated_data` is `ad` alone, and a message
/// whose is `ad ‖ block`, are refused at the length check.
#[test]
fn authenticated_data_of_the_wrong_form_refused() {
    let mut submission = commit();
    submission.mls = mls(3, &ad_for(REJOIN, 9, &submission.side));
    assert_eq!(
        member(submission),
        Err(SubmissionError::AadLength {
            form: AadForm::MemberCommit,
            len: 99
        })
    );
    let mut submission = message(SubmissionKind::ApplicationMessage);
    submission.mls = mls(1, &patterned(MEMBER_COMMIT_AAD_LEN));
    assert_eq!(
        member(submission),
        Err(SubmissionError::AadLength {
            form: AadForm::Message,
            len: 32_904
        })
    );
    let mut item = context_commit();
    item.mls = mls(3, &patterned(MEMBER_COMMIT_AAD_LEN));
    assert_eq!(
        item.check(),
        Err(SubmissionError::AadLength {
            form: AadForm::ContextLeafCommit,
            len: 32_904
        })
    );
}

/// Criterion 5: each `ad` field compared with the submission's, one field
/// broken at a time.
#[test]
fn ad_kind_differing_from_submission_refused() {
    let mut submission = message(SubmissionKind::ApplicationMessage);
    submission.mls = mls(1, &ad_for(SubmissionKind::Governance, 10, &submission.side));
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::Kind))
    );
}

/// A Commit whose `ad` names another class names another kind.
#[test]
fn ad_class_differing_from_submission_refused() {
    let mut submission = commit();
    submission.kind = SubmissionKind::Commit(CommitClass::Remove);
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::Kind))
    );
}

#[test]
fn ad_sender_seq_differing_from_submission_refused() {
    let mut submission = commit();
    submission.sender_seq = 10;
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::SenderSeq))
    );
}

#[test]
fn side_hash_differing_from_side_refused() {
    let mut submission = message(SubmissionKind::Governance);
    submission.side.push(0);
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::SideHash))
    );
}

#[test]
fn ad_with_other_separator_in_mls_refused() {
    let mut submission = message(SubmissionKind::ApplicationMessage);
    let mut ad = ad_for(submission.kind, 10, &submission.side);
    ad[0] = b's';
    submission.mls = mls(1, &ad);
    assert_eq!(member(submission), Err(SubmissionError::AdTag));
}

/// Criterion 5: kind 0x04's comparisons, one field broken at a time.
#[test]
fn reseat_sender_differing_from_identifier_refused() {
    let mut submission = reseat();
    submission.sender = Identifier::from_bytes([0x34; 32]);
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::Sender))
    );
}

#[test]
fn reseat_leaf_index_differing_from_lost_leaf_index_refused() {
    let mut submission = reseat();
    submission.leaf_index = 5;
    assert_eq!(
        member(submission),
        Err(SubmissionError::HeaderMismatch(HeaderField::LeafIndex))
    );
}

#[test]
fn reseat_with_non_zero_sender_seq_refused() {
    let mut submission = reseat();
    submission.sender_seq = 1;
    assert_eq!(
        member(submission),
        Err(SubmissionError::NotZero(HeaderField::SenderSeq))
    );
}

/// §5.12.3.4: a re-seat request cut inside each field names that field,
/// and one with a byte after `signature` is rejected.
#[test]
fn reseat_request_truncated_or_trailing_rejected() {
    let bytes = reseat_wire(SENDER, 4);
    let fields = [
        (32, SideField::Identifier),
        (36, SideField::LostLeafIndex),
        (44, SideField::AnchorSeq),
        (76, SideField::AnchorDigest),
        (84, SideField::RequestSeq),
        (88, SideField::KeyPackageLength),
        (93, SideField::KeyPackage),
        (157, SideField::Signature),
    ];
    assert_eq!(bytes.len(), 157);
    let mut start = 0;
    for (end, field) in fields {
        for len in start..end {
            assert_eq!(
                ReseatRequest::decode(&bytes[..len]),
                Err(SideError::Truncated(field)),
                "cut at {len}"
            );
        }
        start = end;
    }
    let mut long = bytes;
    long.push(0);
    assert_eq!(
        ReseatRequest::decode(&long),
        Err(SideError::TrailingBytes {
            after: SideField::ReseatRequest,
            count: 1
        })
    );
    let mut submission = reseat();
    submission.side.push(0);
    assert_eq!(
        member(submission),
        Err(SubmissionError::MalformedSide(SideError::TrailingBytes {
            after: SideField::ReseatRequest,
            count: 1
        }))
    );
}

/// Criterion 3: the Commit `side` grammar, one rule at a time.
#[test]
fn side_decodes_each_field() -> Result<(), SideError> {
    let path = [[0x0a; 32], [0x0b; 32]];
    let proofs = proofs_wire(&[proof_wire(3, 8, &path), proof_wire(0, 1, &[])]);
    let side = CommitSide::decode(&side_wire_signed(
        b"w",
        &reseat_wire(SENDER, 4),
        &proofs,
        b"sealed",
    ))?;
    assert_eq!(side.welcome, b"w");
    assert_eq!(side.signatures, b"sealed");
    assert_eq!(
        side.reseat_request.as_ref().map(|r| r.identifier),
        Some(Identifier::from_bytes(SENDER))
    );
    assert_eq!(
        side.rejoin_proofs,
        vec![
            InclusionPath {
                leaf_index: 3,
                tree_size: 8,
                path: path.to_vec()
            },
            InclusionPath {
                leaf_index: 0,
                tree_size: 1,
                path: Vec::new()
            },
        ]
    );
    assert_eq!(
        CommitSide::decode(&[0; 16])?,
        CommitSide {
            welcome: Vec::new(),
            reseat_request: None,
            rejoin_proofs: Vec::new(),
            signatures: Vec::new(),
        }
    );
    Ok(())
}

#[test]
fn side_cut_in_each_length_or_field_names_it() {
    let proofs = proofs_wire(&[proof_wire(1, 2, &[])]);
    let bytes = side_wire_signed(b"ww", b"", &proofs, b"sig");
    let proofs_end = 14 + proofs.len();
    let fields = [
        (4, SideField::WelcomeLength),
        (6, SideField::Welcome),
        (10, SideField::ReseatRequestLength),
        (14, SideField::RejoinProofsLength),
        (proofs_end, SideField::RejoinProofs),
        (proofs_end + 4, SideField::SignaturesLength),
        (bytes.len(), SideField::Signatures),
    ];
    let mut start = 0;
    for (end, field) in fields {
        for len in start..end {
            assert_eq!(
                CommitSide::decode(&bytes[..len]),
                Err(SideError::Truncated(field)),
                "cut at {len}"
            );
        }
        start = end;
    }
}

#[test]
fn side_with_trailing_byte_rejected() {
    let mut bytes = side_wire(b"", b"", b"");
    bytes.push(0);
    assert_eq!(
        CommitSide::decode(&bytes),
        Err(SideError::TrailingBytes {
            after: SideField::Side,
            count: 1
        })
    );
}

#[test]
fn side_length_prefix_past_input_rejected_before_read() {
    let mut bytes = u32::MAX.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0; 12]);
    assert_eq!(bytes.len(), 16);
    assert_eq!(
        CommitSide::decode(&bytes),
        Err(SideError::Truncated(SideField::Welcome))
    );
    let proofs = u32::MAX.to_be_bytes();
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &proofs)),
        Err(SideError::Truncated(SideField::ProofLength))
    );
}

/// `signatures` is at most `MAX_SIGNATURES_FIELD_BYTES` (502,532) bytes,
/// refused from its prefix before the field is read: a prefix one over the
/// bound with no byte behind it is refused as too long, not as truncated.
#[test]
fn side_signatures_over_bound_rejected_before_read() {
    let over = MAX_SIGNATURES_FIELD_BYTES + 1;
    let mut bytes = side_wire(b"", b"", b"");
    bytes.truncate(12);
    bytes.extend_from_slice(&u32::try_from(over).unwrap_or(u32::MAX).to_be_bytes());
    assert_eq!(
        CommitSide::decode(&bytes),
        Err(SideError::SignaturesTooLong { len: 502_533 })
    );
    let mut max = bytes.clone();
    max[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        CommitSide::decode(&max),
        Err(SideError::SignaturesTooLong {
            len: u64::from(u32::MAX)
        })
    );
    bytes.resize(16 + over, 0x5a);
    assert_eq!(
        CommitSide::decode(&bytes),
        Err(SideError::SignaturesTooLong { len: 502_533 })
    );
}

/// A `signatures` field at the bound decodes and keeps its bytes.
#[test]
fn side_signatures_at_bound_accepted() -> Result<(), SideError> {
    let field = vec![0x5a; MAX_SIGNATURES_FIELD_BYTES];
    let bytes = side_wire_signed(b"", b"", b"", &field);
    let side = CommitSide::decode(&bytes)?;
    assert_eq!(side.signatures, field);
    assert_eq!(side.encode()?, bytes);
    Ok(())
}

/// The encoder refuses a `signatures` field over the bound.
#[test]
fn side_encode_refuses_signatures_over_bound() {
    let side = CommitSide {
        welcome: Vec::new(),
        reseat_request: None,
        rejoin_proofs: Vec::new(),
        signatures: vec![0; MAX_SIGNATURES_FIELD_BYTES + 1],
    };
    assert_eq!(
        side.encode(),
        Err(SideError::SignaturesTooLong { len: 502_533 })
    );
}

/// A side that stops after `rejoin_proofs`, the form before `signatures`
/// joined it, is refused.
#[test]
fn side_without_signatures_length_rejected() {
    let mut bytes = side_wire(b"w", b"", b"");
    bytes.truncate(bytes.len() - 4);
    assert_eq!(
        CommitSide::decode(&bytes),
        Err(SideError::Truncated(SideField::SignaturesLength))
    );
}

/// A malformed `signatures` is reason 11.
#[test]
fn signatures_too_long_maps_to_reason_11() {
    let error = SubmissionError::from(SideError::SignaturesTooLong { len: 502_533 });
    assert_eq!(error.refusal_reason().code(), 11);
}

#[test]
fn side_reseat_request_malformed_rejected() {
    let mut request = reseat_wire(SENDER, 4);
    request.pop();
    assert_eq!(
        CommitSide::decode(&side_wire(b"", &request, b"")),
        Err(SideError::Truncated(SideField::Signature))
    );
}

#[test]
fn rejoin_proofs_with_count_zero_rejected() {
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &[0, 0, 0, 0])),
        Err(SideError::ZeroProofCount)
    );
}

#[test]
fn rejoin_proofs_count_cut_rejected() {
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &[0, 0, 1])),
        Err(SideError::Truncated(SideField::ProofCount))
    );
}

#[test]
fn rejoin_proofs_with_bytes_after_last_proof_rejected() {
    let mut proofs = proofs_wire(&[proof_wire(1, 2, &[])]);
    proofs.push(0);
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &proofs)),
        Err(SideError::TrailingBytes {
            after: SideField::RejoinProofs,
            count: 1
        })
    );
}

#[test]
fn proof_shorter_than_its_header_rejected() {
    let proof = proof_wire(1, 2, &[]);
    for len in 0..proof.len() {
        assert_eq!(
            CommitSide::decode(&side_wire(b"", b"", &proofs_wire(&[proof[..len].to_vec()]))),
            Err(SideError::Truncated(SideField::Proof)),
            "proof of {len} bytes"
        );
    }
}

#[test]
fn proof_path_shorter_than_m_hashes_rejected() {
    let mut proof = proof_wire(1, 2, &[[0x0c; 32]]);
    proof[16] = 2;
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &proofs_wire(&[proof]))),
        Err(SideError::Truncated(SideField::ProofPath))
    );
}

#[test]
fn proof_with_bytes_after_its_path_rejected() {
    let mut proof = proof_wire(1, 2, &[[0x0c; 32]]);
    proof.push(0);
    assert_eq!(
        CommitSide::decode(&side_wire(b"", b"", &proofs_wire(&[proof]))),
        Err(SideError::TrailingBytes {
            after: SideField::Proof,
            count: 1
        })
    );
}

#[test]
fn commit_with_malformed_side_refused() {
    let mut submission = commit();
    submission.side.push(0);
    let ad = ad_for(REJOIN, 9, &submission.side);
    submission.mls = mls(
        3,
        &[ad.to_vec(), patterned(GOVERNANCE_LEAF_BLOCK_LEN)].concat(),
    );
    assert_eq!(
        member(submission),
        Err(SubmissionError::MalformedSide(SideError::TrailingBytes {
            after: SideField::Side,
            count: 1
        }))
    );
}

/// `mls` reframed as a `PublicMessage` from the `Sender` bytes `sender`,
/// with the same group, epoch, content type and `authenticated_data`.
fn reframed(mls: &[u8], sender: &[u8]) -> Vec<u8> {
    let header = MlsMessageHeader::decode(mls);
    header.map_or_else(
        |_| Vec::new(),
        |header| {
            let content_type = match header.content_type {
                MlsContentType::Application => 1,
                MlsContentType::Proposal => 2,
                MlsContentType::Commit => 3,
            };
            public_message(
                header.group_id,
                header.epoch,
                sender,
                header.authenticated_data,
                content_type,
            )
        },
    )
}

/// A member Commit and a context Commit item in a `PublicMessage` pass
/// from a member sender, and each is refused from a `new_member_commit`
/// sender, the one non-member sender RFC 9420 §6.1 lets send a Commit.
#[test]
fn commit_kinds_refuse_a_non_member_sender() -> Result<(), SubmissionError> {
    let mut submission = commit();
    submission.mls = reframed(&submission.mls, &member_sender(4));
    member(submission.clone())?;
    submission.mls = reframed(&submission.mls, &[4]);
    assert_eq!(
        member(submission),
        Err(SubmissionError::NonMemberSender {
            kind_byte: 0x01,
            sender: MlsSender::NewMemberCommit
        })
    );
    let mut item = context_commit();
    item.mls = reframed(&item.mls, &member_sender(0));
    item.clone().check()?;
    item.mls = reframed(&item.mls, &[4]);
    assert_eq!(
        item.check(),
        Err(SubmissionError::NonMemberSender {
            kind_byte: 0x10,
            sender: MlsSender::NewMemberCommit
        })
    );
    Ok(())
}

/// Kinds 0x02 and 0x03 carry `application` content, which no
/// `PublicMessage` may carry (RFC 9420 §6), so neither reaches its check in
/// public framing from any sender.
#[test]
fn message_kinds_refuse_public_framing() {
    for kind in [
        SubmissionKind::ApplicationMessage,
        SubmissionKind::Governance,
    ] {
        for sender in [member_sender(4), vec![2, 0, 0, 0, 1], vec![3], vec![4]] {
            let mut submission = message(kind);
            submission.mls = reframed(&submission.mls, &sender);
            assert_eq!(
                member(submission),
                Err(SubmissionError::Mls(MlsHeaderError::PublicApplication)),
                "{kind:?} from {sender:?}"
            );
        }
    }
}

/// A context Commit item whose `side` carries one byte after its last field
/// is refused through the Commit check kinds 0x01 and 0x10 share.
#[test]
fn context_commit_with_malformed_side_refused() {
    let mut item = context_commit();
    item.side.push(0);
    assert_eq!(
        item.check(),
        Err(SubmissionError::MalformedSide(SideError::TrailingBytes {
            after: SideField::Side,
            count: 1
        }))
    );
}

#[test]
fn malformed_side_maps_to_reason_11() {
    let error = SubmissionError::from(SideError::ZeroProofCount);
    assert_eq!(error.refusal_reason().code(), 11);
}

/// The encoders write the bytes the decoders read.
#[test]
fn side_and_reseat_request_encode_back() -> Result<(), SideError> {
    let bytes = side_wire_signed(
        b"welcome",
        &reseat_wire(SENDER, 9),
        &proofs_wire(&[proof_wire(5, 6, &[[0x0d; 32]])]),
        b"signatures",
    );
    assert_eq!(CommitSide::decode(&bytes)?.encode()?, bytes);
    let request = reseat_wire(SENDER, 9);
    assert_eq!(ReseatRequest::decode(&request)?.encode()?, request);
    Ok(())
}

/// Kind 0x05's form rules, one test per rule (§5.16.5); its class rule is
/// decoding's (`class_outside_its_kinds_range_refused_at_decode`).
#[test]
fn resubmission_with_non_zero_sender_seq_refused() {
    let mut submission = resubmission(encoded(&commit()));
    submission.sender_seq = 3;
    assert_eq!(
        member(submission),
        Err(SubmissionError::NotZero(HeaderField::SenderSeq))
    );
}

#[test]
fn resubmission_with_non_empty_mls_refused() {
    let mut submission = resubmission(encoded(&commit()));
    submission.mls = vec![0];
    assert_eq!(
        member(submission),
        Err(SubmissionError::MlsNotEmpty(SubmissionKind::Resubmission))
    );
}

#[test]
fn resubmission_of_a_reseat_request_refused() {
    let submission = resubmission(encoded(&reseat()));
    assert_eq!(
        member(submission),
        Err(SubmissionError::InnerKind(SubmissionKind::ReseatRequest))
    );
}

#[test]
fn resubmission_of_a_resubmission_refused() {
    let submission = resubmission(encoded(&resubmission(encoded(&commit()))));
    assert_eq!(
        member(submission),
        Err(SubmissionError::InnerKind(SubmissionKind::Resubmission))
    );
}

#[test]
fn resubmission_of_an_item_kind_refused() {
    for item_kind in [0x10, 0x11] {
        let mut inner = encoded(&commit());
        inner[1] = item_kind;
        assert_eq!(
            member(resubmission(inner)),
            Err(SubmissionError::Inner(Box::new(
                SubmissionError::UnknownKind(item_kind)
            )))
        );
    }
}

#[test]
fn resubmission_with_bytes_after_inner_submission_refused() {
    let mut inner = encoded(&commit());
    inner.push(0);
    assert_eq!(
        member(resubmission(inner)),
        Err(SubmissionError::Inner(Box::new(
            SubmissionError::TrailingBytes(1)
        )))
    );
}

#[test]
fn resubmission_of_an_inner_submission_failing_its_header_refused() {
    let mut inner = commit();
    inner.sender_seq = 10;
    assert_eq!(
        member(resubmission(encoded(&inner))),
        Err(SubmissionError::Inner(Box::new(
            SubmissionError::HeaderMismatch(HeaderField::SenderSeq)
        )))
    );
}

/// A context Commit item cut in each field names it, and one with a
/// trailing byte is rejected.
#[test]
fn context_commit_item_round_trips_and_rejects_bad_framing() -> Result<(), SubmissionError> {
    let item = context_commit();
    let mut bytes = vec![item.class.code()];
    bytes.extend(prefixed(&item.side));
    bytes.extend(prefixed(&item.mls));
    assert_eq!(item.encode()?.into_vec(), bytes);
    assert_eq!(ContextCommitItem::decode(ItemBytes::new(&bytes)?)?, item);
    assert_eq!(
        ContextCommitItem::decode(ItemBytes::new(&bytes[..3])?),
        Err(SubmissionError::Truncated(SubmissionField::SideLength))
    );
    bytes.push(0);
    assert_eq!(
        ContextCommitItem::decode(ItemBytes::new(&bytes)?),
        Err(SubmissionError::TrailingBytes(1))
    );
    Ok(())
}

/// The subject a receipt names, one test per kind (§5.16.5 "Receipt and
/// refusal"): a Commit's, a message's and a governance message's own
/// `submission_hash`; a resubmission's inner submission's, which is
/// SHA-256(`side`) and differs from its own; and no hash for a re-seat
/// request, whose re-seat Commit's receipt answers it.
#[test]
fn receipt_subject_of_a_commit_is_its_own_hash() -> Result<(), SubmissionError> {
    let own: [u8; 32] = Sha256::digest(encoded(&commit())).into();
    let checked = member(commit())?;
    assert_eq!(checked.submission_hash(), &own);
    assert_eq!(checked.receipt_subject(), ReceiptSubject::Hash(own));
    Ok(())
}

#[test]
fn receipt_subject_of_a_message_is_its_own_hash() -> Result<(), SubmissionError> {
    for kind in [
        SubmissionKind::ApplicationMessage,
        SubmissionKind::Governance,
    ] {
        let own: [u8; 32] = Sha256::digest(encoded(&message(kind))).into();
        assert_eq!(
            member(message(kind))?.receipt_subject(),
            ReceiptSubject::Hash(own),
            "{kind:?}"
        );
    }
    Ok(())
}

#[test]
fn receipt_subject_of_a_resubmission_is_its_inner_hash() -> Result<(), SubmissionError> {
    let inner = commit();
    let outer = resubmission(encoded(&inner));
    let inner_hash: [u8; 32] = Sha256::digest(encoded(&inner)).into();
    let outer_hash: [u8; 32] = Sha256::digest(encoded(&outer)).into();
    assert_ne!(inner_hash, outer_hash);
    assert_eq!(outer.submission_hash()?, outer_hash);
    let checked = member(outer)?;
    assert_eq!(checked.submission_hash(), &outer_hash);
    assert_eq!(checked.receipt_subject(), ReceiptSubject::Hash(inner_hash));
    Ok(())
}

#[test]
fn receipt_subject_of_a_reseat_request_has_no_hash() -> Result<(), SubmissionError> {
    assert_eq!(
        member(reseat())?.receipt_subject(),
        ReceiptSubject::ReseatCommit
    );
    Ok(())
}

/// A submission whose `genesis_hash` names another context is refused
/// before its kind's checks, and so is a resubmission whose inner
/// submission names another context (§5.16.5).
#[test]
fn submission_naming_another_context_refused() {
    let mut submission = commit();
    submission.genesis_hash = [0x23; 32];
    let other = Err(SubmissionError::HeaderMismatch(HeaderField::GenesisHash));
    assert_eq!(member(submission.clone()), other);
    assert_eq!(
        member(submission.clone()).map_err(|error| error.refusal_reason().code()),
        Err(11)
    );
    assert_eq!(
        member(resubmission(encoded(&submission))),
        Err(SubmissionError::Inner(Box::new(
            SubmissionError::HeaderMismatch(HeaderField::GenesisHash)
        )))
    );
    let mut outer = resubmission(encoded(&commit()));
    outer.genesis_hash = [0x23; 32];
    assert_eq!(member(outer), other);
}
