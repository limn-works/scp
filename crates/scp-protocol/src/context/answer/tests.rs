//! Receipt and refusal tests (`05-contexts.md` §5.16.5 "Receipt and
//! refusal", §5.16.7 frames 0x02 and 0x03), with known answers from spec 25
//! Vector 117 (`.docs/specs/25-test-vectors.md` §25.38), which reads Vectors
//! 101, 109, 111 and 115.

use scp_crypto::p256::P256SecretKey;

use super::*;
use crate::context::chain::{ChainEntryFields, ChainItem, item_hash};
use crate::context::host_assignment::HostAssignment;
use crate::context::submission::{CheckInput, HeldGenesis, ItemBytes, SenderRole, Submission};
use crate::context::test_fixtures::{
    VECTOR_115_MESSAGE_SUBMISSION_HASH, VECTOR_115_RESUBMISSION, VECTOR_117_HEAD_ENTRY_DIGEST,
    VECTOR_117_MESSAGE_RECEIPT_BODY, VECTOR_117_MESSAGE_RECEIPT_DIGEST, VECTOR_117_REFUSAL_8_BODY,
    VECTOR_117_REFUSAL_8_DIGEST, VECTOR_117_REFUSAL_11_BODY, VECTOR_117_REFUSAL_11_DIGEST,
    VECTOR_117_RESUBMISSION_RECEIPT_BODY, VECTOR_117_RESUBMISSION_RECEIPT_DIGEST,
    VECTOR_117_RESUBMISSION_REFUSAL_BODY, VECTOR_117_RESUBMISSION_REFUSAL_DIGEST, fixture,
    vector_101_genesis_hash, vector_111_signers,
};
use crate::test_kel::{TestResult, key};

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    Ok(hex::decode(hex_text)?
        .try_into()
        .map_err(|_| "hex is not the expected length")?)
}

/// The entry a running context appended at `position` for `item_hash`.
fn entry(position: u64, item_hash: [u8; 32]) -> TestResult<ChainEntry> {
    Ok(ChainEntry::new(ChainEntryFields {
        genesis_hash: vector_101_genesis_hash()?,
        position,
        item_hash,
        previous_hash: fixture("answer previous entry"),
    })?)
}

/// Both Vector 111 operators' record signatures over `record`, at the
/// `key_state_head` each assignment names.
fn signatures(record: &dyn SignedRecord) -> TestResult<Vec<RecordSig>> {
    vector_111_signers()?
        .iter()
        .map(|(assignment, host): &(HostAssignment, P256SecretKey)| {
            Ok(RecordSig::sign_for_testing(
                record,
                assignment.operator,
                host,
                assignment.key_state_head,
            )?)
        })
        .collect()
}

/// Vector 117's refusal of the application message under `reason`.
fn message_refusal(reason: RefusalReason, detail: RefusalDetail) -> TestResult<RefusalFields> {
    Ok(RefusalFields {
        genesis_hash: vector_101_genesis_hash()?,
        submission_hash: array(VECTOR_115_MESSAGE_SUBMISSION_HASH)?,
        head_position: 9,
        head_entry_digest: array(VECTOR_117_HEAD_ENTRY_DIGEST)?,
        reason,
        detail,
    })
}

/// Vector 117's receipt body of the application message.
fn receipt_body() -> TestResult<Vec<u8>> {
    Ok(hex::decode(VECTOR_117_MESSAGE_RECEIPT_BODY)?)
}

/// Vector 117's reason-11 refusal body.
fn refusal_body() -> TestResult<Vec<u8>> {
    Ok(hex::decode(VECTOR_117_REFUSAL_11_BODY)?)
}

fn receipt(body: &[u8]) -> Result<ReceivedReceipt, AnswerError> {
    ReceivedReceipt::decode_body([0x36; 32], body)
}

fn refusal(body: &[u8]) -> Result<ReceivedRefusal, AnswerError> {
    ReceivedRefusal::decode_body([0x36; 32], body)
}

/// Criterion 1: Vector 117's receipt of the application message at position
/// 10, built from its entry and signed by both operators, is the printed
/// digest and body; the printed body decodes to the same fields and
/// signatures, re-encodes to itself, and each signature verifies under its
/// own host key over the decoded receipt.
#[test]
fn receipt_matches_vector_117() -> TestResult {
    let mut built = Receipt::for_entry(&entry(10, array(VECTOR_115_MESSAGE_SUBMISSION_HASH)?)?)?;
    assert_eq!(
        hex::encode(built.receipt_digest()),
        VECTOR_117_MESSAGE_RECEIPT_DIGEST
    );
    assert_eq!(built.signer_rule(), SignerRule::InForceAt(10));
    for sig in signatures(&built)?.into_iter().rev() {
        built.push_signature(sig)?;
    }
    let body = receipt_body()?;
    assert_eq!(built.encode_body(), body);

    let received = ReceivedReceipt::decode_body(vector_101_genesis_hash()?, &body)?;
    assert_eq!(received.fields(), built.fields());
    assert_eq!(received.receipt_digest(), built.receipt_digest());
    assert_eq!(received.encode_body(), body);
    assert_eq!(received.signatures().len(), 2);
    for sig in received.signatures() {
        sig.verify_own_key(&received)?;
    }
    Ok(())
}

/// Criterion 1: Vector 117's reason-11 refusal with an empty `detail` and
/// reason-8 refusal with `detail` = `BE64(2)`, built and signed, are the
/// printed digests and bodies, decode to the same fields, and re-encode.
/// Both are signed under the assignments in force at `head_position`.
///
/// Mutant (run, then restored): `BE32(len(detail))` left out of
/// `refusal_digest`.
#[test]
fn refusals_match_vector_117() -> TestResult {
    for (fields, digest, body) in [
        (
            message_refusal(RefusalReason::Malformed, RefusalDetail::Empty)?,
            VECTOR_117_REFUSAL_11_DIGEST,
            VECTOR_117_REFUSAL_11_BODY,
        ),
        (
            message_refusal(RefusalReason::ReseatRule, RefusalDetail::RequestSeq(2))?,
            VECTOR_117_REFUSAL_8_DIGEST,
            VECTOR_117_REFUSAL_8_BODY,
        ),
    ] {
        let mut built = Refusal::new(fields)?;
        assert_eq!(hex::encode(built.refusal_digest()), digest);
        assert_eq!(hex::encode(refusal_digest(&fields)), digest);
        assert_eq!(built.signer_rule(), SignerRule::InForceAt(9));
        for sig in signatures(&built)? {
            built.push_signature(sig)?;
        }
        let body = hex::decode(body)?;
        assert_eq!(built.encode_body(), body);
        let received = ReceivedRefusal::decode_body(vector_101_genesis_hash()?, &body)?;
        assert_eq!(received.fields(), &fields);
        assert_eq!(received.encode_body(), body);
        assert_eq!(received.signer_rule(), SignerRule::InForceAt(9));
        for sig in received.signatures() {
            sig.verify_own_key(&received)?;
        }
    }
    Ok(())
}

/// Criterion 1 and §5.16.5: the receipt of Vector 115's resubmission, built
/// from the entry whose `item_hash` the checked resubmission yields, names
/// the inner `submission_hash`; a refusal of it names the resubmission's
/// own. Both match Vector 117.
#[test]
fn resubmission_receipt_names_inner_refusal_names_outer() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let checked = Submission::decode(ItemBytes::new(&hex::decode(VECTOR_115_RESUBMISSION)?)?)?
        .check(CheckInput {
            genesis: &HeldGenesis::for_testing(genesis_hash),
            sender_role: SenderRole::Member,
        })?;
    let inner = item_hash(&genesis_hash, ChainItem::Member(&checked))?;
    assert_eq!(hex::encode(inner), VECTOR_115_MESSAGE_SUBMISSION_HASH);
    let mut built = Receipt::for_entry(&entry(11, inner)?)?;
    assert_eq!(built.fields().submission_hash, inner);
    assert_eq!(
        hex::encode(built.receipt_digest()),
        VECTOR_117_RESUBMISSION_RECEIPT_DIGEST
    );
    for sig in signatures(&built)? {
        built.push_signature(sig)?;
    }
    assert_eq!(
        hex::encode(built.encode_body()),
        VECTOR_117_RESUBMISSION_RECEIPT_BODY
    );

    let fields = RefusalFields {
        submission_hash: *checked.submission_hash(),
        ..message_refusal(RefusalReason::Malformed, RefusalDetail::Empty)?
    };
    assert_ne!(fields.submission_hash, inner);
    let mut refused = Refusal::new(fields)?;
    assert_eq!(
        hex::encode(refused.refusal_digest()),
        VECTOR_117_RESUBMISSION_REFUSAL_DIGEST
    );
    for sig in signatures(&refused)? {
        refused.push_signature(sig)?;
    }
    assert_eq!(
        hex::encode(refused.encode_body()),
        VECTOR_117_RESUBMISSION_REFUSAL_BODY
    );
    Ok(())
}

/// F2: `Refusal::new` refuses a `RequestSeq` detail under reason 11, and
/// takes an empty detail under reason 8.
#[test]
fn refusal_rejects_detail_outside_reason_8() -> TestResult {
    assert_eq!(
        Refusal::new(message_refusal(
            RefusalReason::Malformed,
            RefusalDetail::RequestSeq(2)
        )?),
        Err(AnswerError::DetailOutsideReason8)
    );
    Refusal::new(message_refusal(
        RefusalReason::ReseatRule,
        RefusalDetail::Empty,
    )?)?;
    Ok(())
}

/// A receipt body carrying `k` record signatures by `k` distinct operators,
/// in ascending operator order, each with a valid host key.
fn receipt_with(k: u32) -> TestResult<Vec<u8>> {
    let host_key = key(9).public_key().to_compressed();
    let mut body = 10u64.to_be_bytes().to_vec();
    body.extend_from_slice(&[0x5e; 32]);
    body.extend_from_slice(&k.to_be_bytes());
    for at in 0..k {
        let mut operator = [0u8; 32];
        operator[31] = u8::try_from(at)?;
        body.extend_from_slice(&operator);
        body.extend_from_slice(&host_key);
        body.extend_from_slice(&[0x4b; 32]);
        body.extend_from_slice(&[0x01; 64]);
    }
    Ok(body)
}

/// Criterion 8, A2: 15 and 16 record signatures decode; 17 is refused
/// naming 17; `k` = `u32::MAX` over a 48-byte body is refused before any
/// signature is read or any allocation sized from it.
///
/// Mutant (run, then restored): the `k` bound in `read_record_sigs`
/// skipped.
#[test]
fn receipt_record_sigs_over_max_operators_rejected() -> TestResult {
    for k in [15, 16] {
        assert_eq!(
            receipt(&receipt_with(k)?)?.signatures().len(),
            usize::try_from(k)?
        );
    }
    assert_eq!(
        receipt(&receipt_with(17)?),
        Err(AnswerError::TooManySignatures(17))
    );
    let mut body = receipt_with(0)?;
    body.truncate(40);
    body.extend_from_slice(&u32::MAX.to_be_bytes());
    body.extend_from_slice(&[0; 4]);
    assert_eq!(body.len(), 48);
    assert_eq!(
        receipt(&body),
        Err(AnswerError::TooManySignatures(u32::MAX))
    );
    Ok(())
}

/// A1: a receipt body ending inside each field names that field.
#[test]
fn receipt_truncated_in_each_field() -> TestResult {
    let body = receipt_body()?;
    for (len, field) in [
        (4, AnswerField::Position),
        (20, AnswerField::SubmissionHash),
        (42, AnswerField::SignatureCount),
        (44 + 100, AnswerField::RecordSignature),
    ] {
        assert_eq!(
            receipt(&body[..len]),
            Err(AnswerError::Truncated(field)),
            "{len}"
        );
    }
    Ok(())
}

/// A3: two signatures out of operator order, and two of one operator.
#[test]
fn receipt_signature_order_and_duplicates_rejected() -> TestResult {
    let body = receipt_body()?;
    let (head, sigs) = body.split_at(44);
    let (first, second) = sigs.split_at(RECORD_SIG_LEN);
    let swapped = [head, second, first].concat();
    assert_eq!(receipt(&swapped), Err(AnswerError::SignatureOrder));
    let twice = [head, first, first].concat();
    assert_eq!(receipt(&twice), Err(AnswerError::DuplicateOperator));
    Ok(())
}

/// A4: a `record_sig` whose `host_key` is no point.
#[test]
fn receipt_record_sig_off_the_curve_rejected() -> TestResult {
    let mut body = receipt_body()?;
    body[44 + 32] = 0x05;
    assert_eq!(
        receipt(&body),
        Err(AnswerError::RecordSig(RecordSigError::NotAPoint))
    );
    Ok(())
}

/// A5: one byte after the last signature of a receipt and of a refusal.
#[test]
fn answers_with_a_trailing_byte_rejected() -> TestResult {
    let mut body = receipt_body()?;
    body.push(0);
    assert_eq!(receipt(&body), Err(AnswerError::TrailingBytes(1)));
    let mut body = refusal_body()?;
    body.push(0);
    assert_eq!(refusal(&body), Err(AnswerError::TrailingBytes(1)));
    Ok(())
}

/// A6: the genesis entry at position 0 gets no receipt.
#[test]
fn receipt_for_genesis_entry_refused() -> TestResult {
    let genesis_hash = vector_101_genesis_hash()?;
    let genesis = ChainEntry::new(ChainEntryFields {
        genesis_hash,
        position: 0,
        item_hash: genesis_hash,
        previous_hash: crate::context::chain::ENTRY0_PREVIOUS,
    })?;
    assert_eq!(Receipt::for_entry(&genesis), Err(AnswerError::GenesisEntry));
    Ok(())
}

/// A7: `push_signature` refuses a signature over another record, and a
/// second signature of one operator; a refusal does the same.
#[test]
fn push_signature_refuses_other_record_and_second_of_operator() -> TestResult {
    let mut built = Receipt::for_entry(&entry(10, array(VECTOR_115_MESSAGE_SUBMISSION_HASH)?)?)?;
    let other = Receipt::for_entry(&entry(12, array(VECTOR_115_MESSAGE_SUBMISSION_HASH)?)?)?;
    let [over_other, _] =
        <[RecordSig; 2]>::try_from(signatures(&other)?).map_err(|_| "two signatures")?;
    assert_eq!(
        built.push_signature(over_other),
        Err(AnswerError::SignatureForOtherRecord)
    );
    let [sig, _] = <[RecordSig; 2]>::try_from(signatures(&built)?).map_err(|_| "two signatures")?;
    built.push_signature(sig)?;
    assert_eq!(
        built.push_signature(sig),
        Err(AnswerError::DuplicateOperator)
    );
    assert_eq!(built.signatures(), &[sig]);

    let mut refused = Refusal::new(message_refusal(
        RefusalReason::Malformed,
        RefusalDetail::Empty,
    )?)?;
    assert_eq!(
        refused.push_signature(sig),
        Err(AnswerError::SignatureForOtherRecord)
    );
    Ok(())
}

/// A refusal body with `reason` and `detail` bytes after its fixed fields
/// and no signature.
fn refusal_with(reason: u16, detail_len: u32, detail: &[u8]) -> Vec<u8> {
    let mut body = [0x5e; 32].to_vec();
    body.extend_from_slice(&9u64.to_be_bytes());
    body.extend_from_slice(&[0x4d; 32]);
    body.extend_from_slice(&reason.to_be_bytes());
    body.extend_from_slice(&detail_len.to_be_bytes());
    body.extend_from_slice(detail);
    body.extend_from_slice(&0u32.to_be_bytes());
    body
}

/// F1: reason codes 0, 3 and 15 are refused naming the code.
#[test]
fn refusal_with_unknown_reason_rejected() {
    for code in [0, 3, 15] {
        assert_eq!(
            refusal(&refusal_with(code, 0, &[])),
            Err(AnswerError::UnknownReason(UnknownRefusalReason(code)))
        );
    }
}

/// F2: an 8-byte `detail` under reason 11 is refused; under reason 8 it
/// decodes.
///
/// Mutant (run, then restored): `len(detail)` = 8 accepted under any
/// reason.
#[test]
fn refusal_body_with_detail_outside_reason_8_rejected() -> TestResult {
    assert_eq!(
        refusal(&refusal_with(11, 8, &2u64.to_be_bytes())),
        Err(AnswerError::DetailOutsideReason8)
    );
    assert_eq!(
        refusal(&refusal_with(8, 8, &2u64.to_be_bytes()))?
            .fields()
            .detail,
        RefusalDetail::RequestSeq(2)
    );
    Ok(())
}

/// F3: `len(detail)` of 7 and of 9 under reason 8, and of `u32::MAX`, is
/// refused before any `detail` byte is read: the body carries no detail
/// bytes at all.
#[test]
fn refusal_detail_length_refused_before_reading() {
    for len in [7, 9, u32::MAX] {
        let mut body = refusal_with(8, len, &[]);
        body.truncate(32 + 8 + 32 + 2 + 4);
        assert_eq!(refusal(&body), Err(AnswerError::DetailLength(len)), "{len}");
    }
}

/// A1 for a refusal: a body ending inside each field names that field.
#[test]
fn refusal_truncated_in_each_field() -> TestResult {
    let body = refusal_body()?;
    for (len, field) in [
        (10, AnswerField::SubmissionHash),
        (36, AnswerField::HeadPosition),
        (50, AnswerField::HeadEntryDigest),
        (73, AnswerField::Reason),
        (76, AnswerField::DetailLength),
        (80, AnswerField::SignatureCount),
        (82 + 1, AnswerField::RecordSignature),
    ] {
        assert_eq!(
            refusal(&body[..len]),
            Err(AnswerError::Truncated(field)),
            "{len}"
        );
    }
    let body = hex::decode(VECTOR_117_REFUSAL_8_BODY)?;
    assert_eq!(
        refusal(&body[..80]),
        Err(AnswerError::Truncated(AnswerField::Detail))
    );
    Ok(())
}

proptest::proptest! {
    /// Every refusal the decoder accepts re-encodes to its input bytes.
    #[test]
    fn decoded_refusal_re_encodes(reason in 0u16..16, seq in proptest::prelude::any::<u64>(), with_detail in proptest::prelude::any::<bool>()) {
        let detail = seq.to_be_bytes();
        let body = if with_detail {
            refusal_with(reason, 8, &detail)
        } else {
            refusal_with(reason, 0, &[])
        };
        if let Ok(decoded) = refusal(&body) {
            proptest::prop_assert_eq!(decoded.encode_body(), body);
        }
    }
}
