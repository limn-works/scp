//! Tests of the subscriber envelope and the subscriber submission's header
//! checks (`05-contexts.md` §5.16.5 "Submission").

use proptest::prelude::*;
use scp_crypto::p256::{P256Error, sign_prehash_rfc6979};
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::test_kel::{TestResult, incept, key};

const GENESIS: [u8; 32] = [0x6e; 32];

type Result<T = ()> = std::result::Result<T, SubmissionError>;

/// A change to one field of an `ad`, given kind 0x03 as an `ad` names it.
type BreakAd = fn(&mut SubmitAd, AdKind);

fn ad(side: &[u8], sender_seq: u64) -> Result<SubmitAd> {
    Ok(SubmitAd {
        kind: AdKind::try_from(SubmissionKind::ApplicationMessage)?,
        head_position: 3,
        head_entry_digest: [0x44; 32],
        sender_seq,
        side_hash: Sha256::digest(side).into(),
    })
}

fn envelope(side: &[u8]) -> Result<SubscriberEnvelope> {
    Ok(SubscriberEnvelope {
        ad: ad(side, 5)?,
        key_state_head: [0x77; 32],
        signature: [0x88; 64],
        payload: b"payload".to_vec(),
    })
}

/// `ad ‖ key_state_head ‖ signature ‖ BE32(len(payload)) ‖ payload`,
/// written out from §5.16.5.
fn envelope_wire(envelope: &SubscriberEnvelope) -> Vec<u8> {
    let mut out = envelope.ad.encode().to_vec();
    out.extend_from_slice(&envelope.key_state_head);
    out.extend_from_slice(&envelope.signature);
    out.extend_from_slice(
        &u32::try_from(envelope.payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(&envelope.payload);
    out
}

fn subscriber_submission(side: &[u8]) -> Result<Submission> {
    Ok(Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash: GENESIS,
        sender: Identifier::from_bytes([0x5b; 32]),
        leaf_index: 0,
        sender_seq: 5,
        side: side.to_vec(),
        mls: envelope_wire(&envelope(side)?),
    })
}

#[test]
fn subscriber_envelope_decodes_its_fields_and_encodes_back() -> Result {
    let expected = envelope(b"side")?;
    let bytes = envelope_wire(&expected);
    assert_eq!(bytes.len(), 99 + 32 + 64 + 4 + 7);
    assert_eq!(SubscriberEnvelope::decode(&bytes)?, expected);
    assert_eq!(expected.encode()?, bytes);
    Ok(())
}

#[test]
fn subscriber_envelope_truncated_in_each_field_names_it() -> Result {
    let bytes = envelope_wire(&envelope(b"side")?);
    let fields = [
        (99, SubmissionField::Ad),
        (131, SubmissionField::KeyStateHead),
        (195, SubmissionField::Signature),
        (199, SubmissionField::PayloadLength),
        (206, SubmissionField::Payload),
    ];
    let mut start = 0;
    for (end, field) in fields {
        for len in start..end {
            assert_eq!(
                SubscriberEnvelope::decode(&bytes[..len]),
                Err(SubmissionError::Truncated(field)),
                "cut at {len}"
            );
        }
        start = end;
    }
    let mut long = bytes;
    long.push(0);
    assert_eq!(
        SubscriberEnvelope::decode(&long),
        Err(SubmissionError::TrailingBytes(1))
    );
    Ok(())
}

#[test]
fn subscriber_envelope_with_bad_ad_rejected() -> Result {
    let mut bytes = envelope_wire(&envelope(b"side")?);
    bytes[17] = 0x04;
    assert_eq!(
        SubscriberEnvelope::decode(&bytes),
        Err(SubmissionError::KindCarriesNoAd(
            SubmissionKind::ReseatRequest
        ))
    );
    Ok(())
}

/// `subscriber_digest` is SHA-256 over the separator, `genesis_hash`,
/// `sender`, `key_state_head`, `ad` and SHA-256(`payload`), in that order.
#[test]
fn subscriber_digest_covers_each_field_in_order() -> Result {
    let envelope = envelope(b"side")?;
    let sender = Identifier::from_bytes([0x5b; 32]);
    let mut preimage = b"SCP-SUBSCRIBER-SUBMIT-V1:".to_vec();
    preimage.extend_from_slice(&GENESIS);
    preimage.extend_from_slice(&[0x5b; 32]);
    preimage.extend_from_slice(&[0x77; 32]);
    preimage.extend_from_slice(&envelope.ad.encode());
    preimage.extend_from_slice(&Sha256::digest(b"payload"));
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(envelope.digest(&GENESIS, &sender), expected);
    Ok(())
}

#[test]
fn subscriber_submission_passes_its_header_checks() -> Result {
    assert_eq!(
        subscriber_submission(b"side")?.check_subscriber()?,
        envelope(b"side")?
    );
    Ok(())
}

#[test]
fn subscriber_submission_of_kind_other_than_0x02_refused_malformed() -> Result {
    for kind in [
        SubmissionKind::Commit(CommitClass::Rejoin),
        SubmissionKind::Governance,
        SubmissionKind::ReseatRequest,
        SubmissionKind::Resubmission,
    ] {
        let mut submission = subscriber_submission(b"side")?;
        submission.kind = kind;
        let error = submission.check_subscriber();
        assert_eq!(error, Err(SubmissionError::SubscriberKind(kind)));
        assert_eq!(
            error.err().map(|e| e.refusal_reason().code()),
            Some(11),
            "{kind:?}"
        );
    }
    Ok(())
}

/// A subscriber submission of class 1 whose envelope's `ad` also names
/// class 1 is refused at decoding, the submission and the envelope each.
#[test]
fn subscriber_submission_with_non_zero_class_refused() -> Result {
    let submission = subscriber_submission(b"side")?;
    let mut envelope = submission.mls.clone();
    envelope[SUBMIT_AD_TAG.len() + 1] = 1;
    let mut bytes = Submission {
        mls: envelope.clone(),
        ..submission
    }
    .encode()
    .unwrap_or_default();
    bytes[2] = 1;
    let class_1 = SubmissionError::KindClass {
        kind: 0x02,
        class: 1,
    };
    assert_eq!(Submission::decode(&bytes), Err(class_1.clone()));
    assert_eq!(SubscriberEnvelope::decode(&envelope), Err(class_1));
    Ok(())
}

#[test]
fn subscriber_submission_with_non_zero_leaf_index_refused() -> Result {
    let mut submission = subscriber_submission(b"side")?;
    submission.leaf_index = 1;
    assert_eq!(
        submission.check_subscriber(),
        Err(SubmissionError::SubscriberLeafIndex(1))
    );
    Ok(())
}

/// "A running context and every member reject a subscriber item whose `ad`
/// fields differ from its header", one field at a time.
#[test]
fn subscriber_envelope_rejects_ad_mismatch() -> Result {
    let cases: [(BreakAd, HeaderField); 3] = [
        (|ad, governance| ad.kind = governance, HeaderField::Kind),
        (|ad, _| ad.sender_seq = 6, HeaderField::SenderSeq),
        (|ad, _| ad.side_hash = [0; 32], HeaderField::SideHash),
    ];
    for (breaks, field) in cases {
        let mut submission = subscriber_submission(b"side")?;
        let mut envelope = envelope(b"side")?;
        breaks(
            &mut envelope.ad,
            AdKind::try_from(SubmissionKind::Governance)?,
        );
        submission.mls = envelope_wire(&envelope);
        assert_eq!(
            submission.check_subscriber(),
            Err(SubmissionError::HeaderMismatch(field)),
            "{field:?}"
        );
    }
    Ok(())
}

/// Log-anchored verification: the key `Current` at `key_state_head`
/// verifies after a later rotation; the rotated key at the new head does
/// not verify the old key's signature; a changed payload, another
/// identity's state and a head off the chain each fail.
#[test]
fn subscriber_envelope_verifies_log_anchored() -> TestResult {
    let identity = incept(0x01, 0x02, 0x03)?;
    let sender = identity.identifier;
    let first_head = identity.head;
    let mut signed = envelope(b"side")?;
    signed.key_state_head = first_head;
    signed.signature = sign_prehash_rfc6979(&key(0x02), &signed.digest(&GENESIS, &sender))?;
    let identity = identity.rotate(0x04)?;
    let resolved = identity.resolved()?;
    signed.verify_log_anchored(&GENESIS, &sender, &resolved)?;

    let mut at_new_head = signed.clone();
    at_new_head.key_state_head = identity.head;
    assert_eq!(
        at_new_head.verify_log_anchored(&GENESIS, &sender, &resolved),
        Err(SubscriberSignatureError::Signature(
            P256Error::VerificationFailed
        ))
    );
    let mut changed = signed.clone();
    changed.payload.push(0);
    assert_eq!(
        changed.verify_log_anchored(&GENESIS, &sender, &resolved),
        Err(SubscriberSignatureError::Signature(
            P256Error::VerificationFailed
        ))
    );
    assert_eq!(
        signed.verify_log_anchored(&[0; 32], &sender, &resolved),
        Err(SubscriberSignatureError::Signature(
            P256Error::VerificationFailed
        ))
    );
    let other = incept(0x05, 0x06, 0x07)?.resolved()?;
    assert_eq!(
        signed.verify_log_anchored(&GENESIS, &sender, &other),
        Err(SubscriberSignatureError::Key(
            AnchoredKeyError::IdentityMismatch
        ))
    );
    let mut off_chain = signed;
    off_chain.key_state_head = [0x99; 32];
    assert_eq!(
        off_chain.verify_log_anchored(&GENESIS, &sender, &resolved),
        Err(SubscriberSignatureError::Key(
            AnchoredKeyError::HeadNotOnChain
        ))
    );
    Ok(())
}

fn submit_ad() -> impl Strategy<Value = SubmitAd> {
    (
        super::tests::ad_kind(),
        any::<u64>(),
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(kind, head_position, head_entry_digest, sender_seq, side_hash)| SubmitAd {
                kind,
                head_position,
                head_entry_digest,
                sender_seq,
                side_hash,
            },
        )
}

proptest! {
    #[test]
    fn subscriber_envelope_round_trips(
        ad in submit_ad(),
        key_state_head in any::<[u8; 32]>(),
        signature in proptest::collection::vec(any::<u8>(), 64),
        payload in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let envelope = SubscriberEnvelope {
            ad,
            key_state_head,
            signature: signature.try_into().unwrap_or([0; 64]),
            payload,
        };
        let bytes = envelope.encode();
        prop_assert!(bytes.is_ok());
        let bytes = bytes.unwrap_or_default();
        prop_assert_eq!(SubscriberEnvelope::decode(&bytes), Ok(envelope));
    }
}
