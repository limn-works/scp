//! Tests of the subscriber envelope and the subscriber submission's header
//! checks (`05-contexts.md` §5.16.5 "Submission").

use proptest::prelude::*;
use scp_crypto::SignatureContext;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::{Identifier, KeyCondition};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

use super::*;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::test_kel::{TestResult, incept, key};
use scp_kel::ResolvedState;

const GENESIS: [u8; 32] = [0x6e; 32];

type Result<T = ()> = std::result::Result<T, SubmissionError>;

/// A change to one field of an `ad`, given kind 0x03 as an `ad` names it.
type BreakAd = fn(&mut SubmitAd, AdKind);

fn ad(side: &[u8], sender_seq: u64) -> Result<SubmitAd> {
    Ok(SubmitAd::new(SubmitAdFields {
        kind: AdKind::try_from(SubmissionKind::ApplicationMessage)?,
        head_position: 3,
        head_entry_digest: [0x44; 32],
        sender_seq,
        side,
    }))
}

/// A signature field holding the one byte `byte`, for an envelope whose
/// signature no test verifies.
fn field_of(byte: u8) -> Result<ScpSignature> {
    let mut field = [0u8; SCP_SIGNATURE_BYTES];
    field[1] = 1;
    field[2] = byte;
    Ok(ScpSignature::decode(&field).map_err(SubscriberSignatureError::from)?)
}

fn envelope(side: &[u8]) -> Result<SubscriberEnvelope> {
    Ok(SubscriberEnvelope {
        ad: ad(side, 5)?,
        key_state_head: [0x77; 32],
        signature: field_of(0x88)?,
        payload: b"payload".to_vec(),
    })
}

/// `ad ‖ key_state_head ‖ signature ‖ BE32(len(payload)) ‖ payload`,
/// written out from §5.16.5.
fn envelope_wire(envelope: &SubscriberEnvelope) -> Vec<u8> {
    let mut out = envelope.ad.encode().to_vec();
    out.extend_from_slice(&envelope.key_state_head);
    out.extend_from_slice(envelope.signature.as_bytes());
    out.extend(super::tests::prefixed(&envelope.payload));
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

/// A subscriber whose `#active` key at its first head signed a subscriber
/// submission over `side`, after which it rotated that key.
struct Signed {
    submission: Submission,
    envelope: SubscriberEnvelope,
    key_state: ResolvedState,
    /// The head after the rotation.
    new_head: [u8; 32],
}

/// The envelope over `side` signed for `genesis_hash` by `key(0x02)`, the
/// `#active` key at `head` of `sender`.
fn sign(
    side: &[u8],
    genesis_hash: &[u8; 32],
    sender: &Identifier,
    head: [u8; 32],
) -> TestResult<SubscriberEnvelope> {
    let mut envelope = envelope(side)?;
    envelope.key_state_head = head;
    envelope.signature = sign_active(
        &key(0x02)?,
        envelope.preimage(genesis_hash, sender).as_bytes(),
    )?;
    Ok(envelope)
}

fn signed(side: &[u8]) -> TestResult<Signed> {
    let identity = incept(0x01, 0x02, 0x03)?;
    let sender = identity.identifier;
    let envelope = sign(side, &GENESIS, &sender, identity.head)?;
    signed_by(side, sender, envelope, &identity.rotate(0x04)?)
}

/// [`signed`] with the signing key dropped `Compromised` by the rotation,
/// and one more rotation after it, so the dropping event sits below the
/// head.
fn signed_compromised(side: &[u8]) -> TestResult<Signed> {
    let identity = incept(0x01, 0x02, 0x03)?;
    let sender = identity.identifier;
    let envelope = sign(side, &GENESIS, &sender, identity.head)?;
    let identity = identity
        .rotate_dropping(0x04, KeyCondition::Compromised)?
        .rotate(0x05)?;
    signed_by(side, sender, envelope, &identity)
}

/// The [`Signed`] of `envelope` over `side` from `sender`, whose log is
/// now `identity`'s.
fn signed_by(
    side: &[u8],
    sender: Identifier,
    envelope: SubscriberEnvelope,
    identity: &crate::test_kel::Identity,
) -> TestResult<Signed> {
    Ok(Signed {
        submission: Submission {
            sender,
            mls: envelope_wire(&envelope),
            ..subscriber_submission(side)?
        },
        envelope,
        key_state: identity.resolved()?,
        new_head: identity.head,
    })
}

/// `submission` checked as a subscriber's under `key_state`, against
/// [`GENESIS`], by a caller with no first-seen record.
fn subscriber(submission: Submission, key_state: &ResolvedState) -> Result<CheckedSubmission> {
    subscriber_seen(submission, key_state, FirstSeen::Unrecorded)
}

/// [`subscriber`] with the caller's `first_seen`.
fn subscriber_seen(
    submission: Submission,
    key_state: &ResolvedState,
    first_seen: FirstSeen,
) -> Result<CheckedSubmission> {
    submission.check(CheckInput {
        genesis: &HeldGenesis::for_testing(GENESIS),
        sender_role: SenderRole::Subscriber {
            now: SystemTime::now(),
            key_state,
            first_seen,
        },
    })
}

#[test]
fn subscriber_envelope_decodes_its_fields_and_encodes_back() -> Result {
    let expected = envelope(b"side")?;
    let bytes = envelope_wire(&expected);
    assert_eq!(bytes.len(), 99 + 32 + SCP_SIGNATURE_BYTES + 4 + 7);
    assert_eq!(SubscriberEnvelope::decode(&bytes)?, expected);
    assert_eq!(expected.encode()?, bytes);
    Ok(())
}

#[test]
fn subscriber_envelope_truncated_in_each_field_names_it() -> Result {
    let bytes = envelope_wire(&envelope(b"side")?);
    let signature_end = 131 + SCP_SIGNATURE_BYTES;
    let fields = [
        (99, SubmissionField::Ad),
        (131, SubmissionField::KeyStateHead),
        (signature_end, SubmissionField::Signature),
        (signature_end + 4, SubmissionField::PayloadLength),
        (signature_end + 4 + 7, SubmissionField::Payload),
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
    assert_eq!(
        envelope.preimage(&GENESIS, &sender).as_bytes(),
        preimage.as_slice()
    );
    Ok(())
}

/// A subscriber submission signed at a head its key state still lists
/// passes after a later rotation, and its receipt names its own hash.
#[test]
fn subscriber_submission_passes_its_checks() -> TestResult {
    let signed = signed(b"side")?;
    let own = signed.submission.submission_hash()?;
    let checked = subscriber(signed.submission.clone(), &signed.key_state)?;
    assert_eq!(checked.submission(), &signed.submission);
    assert_eq!(
        checked.kind(),
        &CheckedKind::Subscriber {
            envelope: signed.envelope
        }
    );
    assert_eq!(checked.receipt_subject(), ReceiptSubject::Hash(own));
    Ok(())
}

#[test]
fn subscriber_submission_of_kind_other_than_0x02_refused_malformed() -> TestResult {
    let signed = signed(b"side")?;
    for kind in [
        SubmissionKind::Commit(CommitClass::Rejoin),
        SubmissionKind::Governance,
        SubmissionKind::ReseatRequest,
        SubmissionKind::Resubmission,
    ] {
        let mut submission = signed.submission.clone();
        submission.kind = kind;
        let error = subscriber(submission, &signed.key_state);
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
    .encode()?
    .into_vec();
    bytes[2] = 1;
    let class_1 = SubmissionError::KindClass {
        kind: 0x02,
        class: 1,
    };
    assert_eq!(
        Submission::decode(ItemBytes::new(&bytes)?),
        Err(class_1.clone())
    );
    assert_eq!(SubscriberEnvelope::decode(&envelope), Err(class_1));
    Ok(())
}

#[test]
fn subscriber_submission_with_non_zero_leaf_index_refused() -> TestResult {
    let signed = signed(b"side")?;
    let mut submission = signed.submission;
    submission.leaf_index = 1;
    assert_eq!(
        subscriber(submission, &signed.key_state),
        Err(SubmissionError::SubscriberLeafIndex(1))
    );
    Ok(())
}

/// "A running context and every member reject a subscriber item whose `ad`
/// fields differ from its header", one field at a time.
#[test]
fn subscriber_envelope_rejects_ad_mismatch() -> TestResult {
    let signed = signed(b"side")?;
    let cases: [(BreakAd, HeaderField); 3] = [
        (|ad, governance| ad.kind = governance, HeaderField::Kind),
        (|ad, _| ad.sender_seq = 6, HeaderField::SenderSeq),
        (|ad, _| ad.side_hash = [0; 32], HeaderField::SideHash),
    ];
    for (breaks, field) in cases {
        let mut submission = signed.submission.clone();
        let mut envelope = signed.envelope.clone();
        breaks(
            &mut envelope.ad,
            AdKind::try_from(SubmissionKind::Governance)?,
        );
        submission.mls = envelope_wire(&envelope);
        assert_eq!(
            subscriber(submission, &signed.key_state),
            Err(SubmissionError::HeaderMismatch(field)),
            "{field:?}"
        );
    }
    Ok(())
}

/// A submission whose `side` differs from the `side` the subscriber signed
/// fails, though the signature over the envelope verifies.
#[test]
fn subscriber_submission_with_unsigned_side_refused() -> TestResult {
    let signed = signed(b"side")?;
    let mut submission = signed.submission;
    submission.side = b"other side".to_vec();
    assert_eq!(
        subscriber(submission, &signed.key_state),
        Err(SubmissionError::HeaderMismatch(HeaderField::SideHash))
    );
    Ok(())
}

/// A subscriber submission naming another context is refused before its
/// envelope is read, and a signature made for another context's
/// `genesis_hash` fails in this one.
#[test]
fn subscriber_submission_for_another_context_refused() -> TestResult {
    let signed = signed(b"side")?;
    let mut submission = signed.submission.clone();
    submission.genesis_hash = [0x6f; 32];
    assert_eq!(
        subscriber(submission, &signed.key_state),
        Err(SubmissionError::HeaderMismatch(HeaderField::GenesisHash))
    );
    let identity = incept(0x01, 0x02, 0x03)?;
    let elsewhere = sign(b"side", &[0x6f; 32], &identity.identifier, identity.head)?;
    let mut submission = signed.submission;
    submission.mls = envelope_wire(&elsewhere);
    assert_eq!(
        subscriber(submission, &signed.key_state),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Signature
        ))
    );
    Ok(())
}

/// Log-anchored verification through `check`: the rotated key at the new
/// head does not verify the old key's signature; a changed payload,
/// another identity's state and a head off the chain each fail.
#[test]
fn subscriber_signature_is_log_anchored() -> TestResult {
    let signed = signed(b"side")?;
    let refused = |envelope: &SubscriberEnvelope, key_state: &ResolvedState| {
        let mut submission = signed.submission.clone();
        submission.mls = envelope_wire(envelope);
        subscriber(submission, key_state)
    };
    let failed = Err(SubmissionError::SubscriberSignature(
        SubscriberSignatureError::Signature,
    ));
    let mut at_new_head = signed.envelope.clone();
    at_new_head.key_state_head = signed.new_head;
    assert_eq!(refused(&at_new_head, &signed.key_state), failed);
    let mut changed = signed.envelope.clone();
    changed.payload.push(0);
    assert_eq!(refused(&changed, &signed.key_state), failed);
    let other = incept(0x05, 0x06, 0x07)?.resolved()?;
    assert_eq!(
        refused(&signed.envelope, &other),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Key(AnchoredKeyError::IdentityMismatch)
        ))
    );
    let mut off_chain = signed.envelope.clone();
    off_chain.key_state_head = [0x99; 32];
    assert_eq!(
        refused(&off_chain, &signed.key_state),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Key(AnchoredKeyError::HeadNotOnChain)
        ))
    );
    Ok(())
}

/// §9.7.1's first-seen test: a key the subscriber's chain later lists
/// `Compromised` verifies an item signed at a head where it was `Current`
/// only for a caller that recorded first-seen for the item.
#[test]
fn later_compromised_key_needs_a_first_seen_record() -> TestResult {
    let signed = signed_compromised(b"side")?;
    let checked = subscriber_seen(
        signed.submission.clone(),
        &signed.key_state,
        FirstSeen::Recorded,
    )?;
    assert_eq!(
        checked.kind(),
        &CheckedKind::Subscriber {
            envelope: signed.envelope.clone()
        }
    );
    assert_eq!(
        subscriber(signed.submission, &signed.key_state),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::CompromisedUnrecorded { from: 1 }
        ))
    );
    Ok(())
}

/// A recorded first-seen does not admit a bad signature under a
/// compromised key: the signature is still verified.
#[test]
fn first_seen_record_does_not_skip_the_signature() -> TestResult {
    let signed = signed_compromised(b"side")?;
    let mut changed = signed.envelope;
    changed.payload.push(0);
    let mut submission = signed.submission;
    submission.mls = envelope_wire(&changed);
    assert_eq!(
        subscriber_seen(submission, &signed.key_state, FirstSeen::Recorded),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Signature
        ))
    );
    Ok(())
}

/// A key the chain later drops `Superseded` needs no first-seen record,
/// and a recorded one changes nothing. `Retired` cannot drop an `#active`
/// key: every snapshot lists a `Current` `#active` (§9.7.4.2 R3) and
/// `Retired` names no successor.
#[test]
fn superseded_key_needs_no_first_seen_record() -> TestResult {
    let signed = signed(b"side")?;
    for first_seen in [FirstSeen::Unrecorded, FirstSeen::Recorded] {
        let checked = subscriber_seen(signed.submission.clone(), &signed.key_state, first_seen)?;
        assert_eq!(
            checked.kind(),
            &CheckedKind::Subscriber {
                envelope: signed.envelope.clone()
            }
        );
    }
    Ok(())
}

/// PQ-014 criterion 1: the subscriber's signature over `subscriber_digest`,
/// the preimage's SHA-256, is refused (`09-security-model.md` §9.5).
#[test]
fn subscriber_signature_over_the_digest_refused() -> TestResult {
    forgery_refused(Forgery::OverDigest)
}

/// The subscriber's signature under `SCP-HOST-SIGNATURE-V1` is refused.
#[test]
fn subscriber_signature_under_another_context_refused() -> TestResult {
    forgery_refused(Forgery::OtherContext)
}

/// A signature whose P-384 part alone verifies is refused.
#[test]
fn subscriber_signature_p384_part_alone_refused() -> TestResult {
    forgery_refused(Forgery::P384Only)
}

/// The envelope [`signed`] verifies, and its `forgery` by the same key over
/// the same preimage is refused by the receiver's check.
fn forgery_refused(forgery: Forgery) -> TestResult {
    let signed = signed(b"side")?;
    subscriber(signed.submission.clone(), &signed.key_state)?;
    let identity = incept(0x01, 0x02, 0x03)?;
    let mut forged = signed.envelope.clone();
    forged.signature = forgery.sign(
        &key(0x02)?,
        forged.preimage(&GENESIS, &identity.identifier).as_bytes(),
        SignatureContext::Active,
    )?;
    let mut submission = signed.submission;
    submission.mls = envelope_wire(&forged);
    assert_eq!(
        subscriber(submission, &signed.key_state),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Signature
        ))
    );
    Ok(())
}

/// A signature field with a nonzero fill byte is refused when the envelope
/// is read (§9.5, "The signature field").
#[test]
fn subscriber_envelope_with_nonzero_fill_refused() -> TestResult {
    let mut bytes = envelope_wire(&envelope(b"side")?);
    let last_fill = SUBMIT_AD_LEN + 32 + SCP_SIGNATURE_BYTES - 1;
    bytes[last_fill] = 1;
    assert!(matches!(
        SubscriberEnvelope::decode(&bytes),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Field(_)
        ))
    ));
    Ok(())
}

/// A subscriber submission checked in the member role is read as a
/// member's message, whose `mls` must be an `MLSMessage`: the envelope's
/// separator is not one.
#[test]
fn subscriber_submission_in_the_member_role_refused() -> TestResult {
    let signed = signed(b"side")?;
    let refused = signed.submission.check(CheckInput {
        genesis: &HeldGenesis::for_testing(GENESIS),
        sender_role: SenderRole::Member,
    });
    assert_eq!(
        refused,
        Err(SubmissionError::Mls(MlsHeaderError::UnsupportedVersion(
            u16::from_be_bytes(*b"SC")
        )))
    );
    Ok(())
}

/// A member's message checked in the subscriber role is refused: a
/// subscriber holds no leaf, and a member's message names one.
#[test]
fn member_submission_in_the_subscriber_role_refused() -> TestResult {
    let signed = signed(b"side")?;
    let message = super::check_tests::message(SubmissionKind::ApplicationMessage);
    let held = HeldGenesis::for_testing(message.genesis_hash);
    let leaf_index = message.leaf_index;
    assert_ne!(leaf_index, 0);
    assert_eq!(
        message.check(CheckInput {
            genesis: &held,
            sender_role: SenderRole::Subscriber {
                now: SystemTime::now(),
                key_state: &signed.key_state,
                first_seen: FirstSeen::Unrecorded,
            },
        }),
        Err(SubmissionError::SubscriberLeafIndex(leaf_index))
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
        signature in any::<u8>(),
        payload in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let signature = field_of(signature);
        prop_assert!(signature.is_ok());
        let Ok(signature) = signature else { return Ok(()) };
        let envelope = SubscriberEnvelope {
            ad,
            key_state_head,
            signature,
            payload,
        };
        let bytes = envelope.encode();
        prop_assert!(bytes.is_ok());
        let bytes = bytes.unwrap_or_default();
        prop_assert_eq!(SubscriberEnvelope::decode(&bytes), Ok(envelope));
    }
}

/// An unsigned subscriber submission over `side` and `payload` from
/// `state`, in [`GENESIS`].
fn unsigned_from(
    state: &ResolvedState,
    side: Vec<u8>,
    payload: &[u8],
) -> Result<UnsignedSubscriberEnvelope> {
    UnsignedSubscriberEnvelope::new(SubscriberEnvelopeFields {
        genesis: &HeldGenesis::for_testing(GENESIS),
        key_state: state,
        now: SystemTime::now(),
        sender_seq: 5,
        head_position: 3,
        head_entry_digest: [0x44; 32],
        side,
        payload: payload.to_vec(),
    })
}

/// An unsigned subscriber submission over `side` from `incept(0x01, 0x02,
/// 0x03)`'s subscriber at its head, in [`GENESIS`], with that subscriber's
/// identity and resolved key state.
fn unsigned(
    side: &[u8],
) -> TestResult<(
    UnsignedSubscriberEnvelope,
    crate::test_kel::Identity,
    ResolvedState,
)> {
    let identity = incept(0x01, 0x02, 0x03)?;
    let state = identity.resolved()?;
    let unsigned = unsigned_from(&state, side.to_vec(), b"payload")?;
    Ok((unsigned, identity, state))
}

/// RCTX-007 criterion 11: the subscriber's `#active` key signs `digest()`,
/// and `signed` returns a kind-0x02 submission with `leaf_index` 0, naming
/// the key state's identifier and head, that a receiver decodes and accepts
/// with the subscriber role and no first-seen record. The expected envelope
/// is written out from its fields, and its digest is the one the receiver's
/// check reads.
///
/// Mutants (each run, then restored): `leaf_index` 1; `digest()` over
/// another `genesis_hash`.
#[test]
fn subscriber_submission_signed_passes_check() -> TestResult {
    let (unsigned, identity, state) = unsigned(b"side")?;
    assert_eq!(
        unsigned.digest(),
        Sha256::digest(unsigned.preimage().as_bytes()).as_slice()
    );
    let signature = sign_active(&key(0x02)?, unsigned.preimage().as_bytes())?;
    let submission = unsigned.signed(signature.clone())?;
    let envelope = SubscriberEnvelope {
        ad: ad(b"side", 5)?,
        key_state_head: identity.head,
        signature,
        payload: b"payload".to_vec(),
    };
    assert_eq!(
        submission,
        Submission {
            kind: SubmissionKind::ApplicationMessage,
            genesis_hash: GENESIS,
            sender: identity.identifier,
            leaf_index: 0,
            sender_seq: 5,
            side: b"side".to_vec(),
            mls: envelope_wire(&envelope),
        }
    );
    let received = Submission::decode(submission.encode()?.as_item())?;
    let checked = subscriber(received, &state)?;
    let CheckedKind::Subscriber { envelope: checked } = checked.kind() else {
        return Err(format!("checked as {:?}", checked.kind()).into());
    };
    assert_eq!(checked, &envelope);
    Ok(())
}

/// A signature by a key other than the subscriber's `#active` key, the
/// subscriber's own signature over another context's preimage, and each
/// forgery of a valid signature build no submission.
///
/// Mutant (run, then restored): the signature check in `signed` deleted.
#[test]
fn subscriber_submission_signed_refuses_other_key() -> TestResult {
    let refused = Err(SubmissionError::SubscriberSignature(
        SubscriberSignatureError::Signature,
    ));
    let (unsigned_root, identity, _) = unsigned(b"side")?;
    let by_root = sign_active(&key(0x01)?, unsigned_root.preimage().as_bytes())?;
    assert_eq!(unsigned_root.signed(by_root), refused);
    let (unsigned_other, _, _) = unsigned(b"side")?;
    let other_context = envelope(b"side")?.preimage(&[0x6f; 32], &identity.identifier);
    let wrong_preimage = sign_active(&key(0x02)?, other_context.as_bytes())?;
    assert_eq!(unsigned_other.signed(wrong_preimage), refused);
    for forgery in Forgery::ALL {
        let (unsigned_forged, _, _) = unsigned(b"side")?;
        let forged = forgery.sign(
            &key(0x02)?,
            unsigned_forged.preimage().as_bytes(),
            SignatureContext::Active,
        )?;
        assert_eq!(unsigned_forged.signed(forged), refused);
    }
    Ok(())
}

/// A subscriber whose rotation dropped its `#active` key `Compromised`
/// signs with its new key: the dropped key's signature builds no
/// submission, and the new key's builds one that names the new head and
/// passes the receiver's check with no first-seen record.
#[test]
fn subscriber_submission_signed_refuses_dropped_active_key() -> TestResult {
    let identity = incept(0x01, 0x02, 0x03)?.rotate_dropping(0x04, KeyCondition::Compromised)?;
    let state = identity.resolved()?;
    let unsigned = unsigned_from(&state, b"side".to_vec(), b"payload")?;
    let by_dropped = sign_active(&key(0x02)?, unsigned.preimage().as_bytes())?;
    assert_eq!(
        unsigned.signed(by_dropped),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Signature
        ))
    );
    let unsigned = unsigned_from(&state, b"side".to_vec(), b"payload")?;
    let by_current = sign_active(&key(0x04)?, unsigned.preimage().as_bytes())?;
    let submission = unsigned.signed(by_current)?;
    let envelope = SubscriberEnvelope::decode(&submission.mls)?;
    assert_eq!(envelope.key_state_head(), &identity.head);
    subscriber(submission, &state)?;
    Ok(())
}

/// A subscriber submission that encodes to `MAX_ITEM_BYTES` + 1 bytes is
/// refused by `signed` with that length, though its signature verifies.
/// The `side` makes up the length because the envelope copies `payload`
/// once more.
///
/// Mutant (run, then restored): the bounded encode in `signed` deleted.
#[test]
fn subscriber_submission_signed_refuses_over_max_item_bytes() -> TestResult {
    let state = incept(0x01, 0x02, 0x03)?.resolved()?;
    let mls_len = SUBMIT_AD_LEN + 32 + SCP_SIGNATURE_BYTES + 4 + b"payload".len();
    let side_len = MAX_ITEM_BYTES + 1 - SUBMISSION_FIXED_LEN - mls_len;
    let unsigned = unsigned_from(&state, vec![0u8; side_len], b"payload")?;
    let signature = sign_active(&key(0x02)?, unsigned.preimage().as_bytes())?;
    assert_eq!(
        unsigned.signed(signature),
        Err(SubmissionError::TooLong(MAX_ITEM_BYTES + 1))
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1: a subscriber reads the `#active` key it
/// signs under only from its own key state fresh at its time, so a state
/// exactly `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` old yields no
/// submission to sign, and the same state at the last instant inside the
/// bound does.
#[test]
fn subscriber_submission_refused_under_stale_key_state() -> TestResult {
    let identity = incept(0x01, 0x02, 0x03)?;
    let at = SystemTime::now();
    let state = identity.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let unsigned_at = |now| {
        UnsignedSubscriberEnvelope::new(SubscriberEnvelopeFields {
            genesis: &HeldGenesis::for_testing(GENESIS),
            key_state: &state,
            now,
            sender_seq: 5,
            head_position: 3,
            head_entry_digest: [0x44; 32],
            side: b"side".to_vec(),
            payload: b"payload".to_vec(),
        })
    };
    assert!(unsigned_at(inside).is_ok());
    assert_eq!(
        unsigned_at(past).err(),
        Some(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Key(AnchoredKeyError::StaleKeyState)
        ))
    );
    Ok(())
}
