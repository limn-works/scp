//! Known-answer tests of the submission codec against spec 25 §25.38
//! (`.docs/specs/25-test-vectors.md`, Vectors 115 and 116). Every expected
//! byte string is a literal spec 25 prints; `scripts/check-test-vectors-p256.py`
//! checks that the generator still emits each.

use scp_crypto::SignatureContext;
use scp_crypto::composite::verify;
use scp_crypto::seed::CompositeSeed;
use scp_did::Identifier;
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use zeroize::Zeroizing;

use super::*;
use crate::context::test_fixtures::{
    VECTOR_115_MESSAGE_SUBMISSION_HASH as MESSAGE_SUBMISSION_HASH,
    VECTOR_115_RESUBMISSION as RESUBMISSION, printed_signature, reference_key,
};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::test_kel::incept;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// §25.2's tertiary seed, the subscriber's `#active` key in Vector 116.
const TERTIARY_SEED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
/// Vector 101's `genesis_hash`.
const GENESIS_HASH: &str = "b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9";
/// The fixture "submission head entry".
const HEAD_ENTRY_DIGEST: &str = "63f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f535";
const MESSAGE_AD: &str = concat!(
    "5343502d5355424d49542d41442d56313a0200000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78",
    "52b855",
);
const MESSAGE_MLS: &str = concat!(
    "0001000220de694bac97e7eaf5d4959e477a17149cda6b5e78e3197171a53a16",
    "3d45d7bbd100000000000000010140635343502d5355424d49542d41442d5631",
    "3a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67",
    "e26c3dac98251d4283f5350000000000000000e3b0c44298fc1c149afbf4c899",
    "6fb92427ae41e4649b934ca495991b7852b855208fc5dbcb5c0697551aea2593",
    "61686cf8d73de06a699e848d3aa1cd662b77a1ae404059a925b71b227d22142c",
    "fad486b68adbed5c2e628c345ef33f34c8b211ce268359a925b71b227d22142c",
    "fad486b68adbed5c2e628c345ef33f34c8b211ce2683",
);
const MESSAGE_SUBMISSION: &str = concat!(
    "010200b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d",
    "198ce9142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff0731",
    "43cd4000000001000000000000000000000000000000f60001000220de694bac",
    "97e7eaf5d4959e477a17149cda6b5e78e3197171a53a163d45d7bbd100000000",
    "000000010140635343502d5355424d49542d41442d56313a0200000000000000",
    "000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283",
    "f5350000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b",
    "934ca495991b7852b855208fc5dbcb5c0697551aea259361686cf8d73de06a69",
    "9e848d3aa1cd662b77a1ae404059a925b71b227d22142cfad486b68adbed5c2e",
    "628c345ef33f34c8b211ce268359a925b71b227d22142cfad486b68adbed5c2e",
    "628c345ef33f34c8b211ce2683",
);
const RESUBMISSION_REFUSAL_HASH: &str =
    "ca7422ddf060d475b964e9d3113516dc90616560a09cce79f3775c66c2e5c67f";
const COMMIT_SIDE: &str = concat!(
    "00000017534350207465737420766563746f722077656c636f6d650000000000",
    "00000000000000",
);
const COMMIT_SIDE_HASH: &str = "8ec4f66611246034a3e15317c3ad2aadd37f23a03f66bfe68f290e4b33230c5f";
const COMMIT_AD: &str = concat!(
    "5343502d5355424d49542d41442d56313a0103000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "0000018ec4f66611246034a3e15317c3ad2aadd37f23a03f66bfe68f290e4b33",
    "230c5f",
);
const SUBSCRIBER: &str = "d89962024d727b23e778fec4c92de1bb62ec37ce42fe270f268620446cd7dc8f";
const KEY_STATE_HEAD: &str = "df196cccc5ddebee9c43ddabbfb7a385147e526cec39f8c256c61fc51a2ad838";
const SUBSCRIBER_DIGEST: &str = "ce542fe1a3639d07990e7aa17a77b3c36f4f580cf6dbfa452dc9a8916ba70cdb";
/// Vector 116's `ad`.
const SUBSCRIBER_AD: &str = concat!(
    "5343502d5355424d49542d41442d56313a0200000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78",
    "52b855",
);
/// Vector 116's subscriber preimage, whose SHA-256 is `subscriber_digest`.
const SUBSCRIBER_PREIMAGE: &str = concat!(
    "5343502d535542534352494245522d5355424d49542d56313ab846d8f0ac7611",
    "fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9d89962024d727b",
    "23e778fec4c92de1bb62ec37ce42fe270f268620446cd7dc8fdf196cccc5ddeb",
    "ee9c43ddabbfb7a385147e526cec39f8c256c61fc51a2ad8385343502d535542",
    "4d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc8047",
    "5018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c442",
    "98fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855196080e1",
    "cd9d3b1f82d7978bb8129bf92121a2587ae87b57422880b8eaeac84b",
);
/// The SHA-256 of Vector 116's 4901-byte envelope.
const ENVELOPE_SHA256: &str = "cc6f19c7fc1b75f9235ad5d3d7fa78d96c4cbee7719f1acf231d0beff2a889d2";
const SUBSCRIBER_SUBMISSION_HASH: &str =
    "1a1d1489b28d48ecaca74834a08ca8672a65f8f3210637e6216fbb4fd4e81d22";

fn bytes(hex_text: &str) -> TestResult<Vec<u8>> {
    Ok(hex::decode(hex_text)?)
}

fn array<const N: usize>(hex_text: &str) -> TestResult<[u8; N]> {
    bytes(hex_text)?
        .try_into()
        .map_err(|_| format!("expected {N} bytes").into())
}

/// The member operator's identifier: SHA-256(`SCP test vector identifier
/// genesis operator member`), §25.37's fixture rule.
fn member() -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(b"SCP test vector identifier genesis operator member").into(),
    )
}

/// Vector 101's `genesis_hash`, held.
fn held() -> TestResult<HeldGenesis> {
    Ok(HeldGenesis::for_testing(array(GENESIS_HASH)?))
}

/// The member role against `genesis`.
const fn member_input(genesis: &HeldGenesis) -> CheckInput<'_> {
    CheckInput {
        genesis,
        sender_role: SenderRole::Member,
    }
}

#[test]
fn submit_ad_matches_vector_115() -> TestResult {
    let message_ad = SubmitAd::new(SubmitAdFields {
        kind: AdKind::try_from(SubmissionKind::ApplicationMessage)?,
        head_position: 2,
        head_entry_digest: array(HEAD_ENTRY_DIGEST)?,
        sender_seq: 0,
        side: b"",
    });
    assert_eq!(message_ad.encode().to_vec(), bytes(MESSAGE_AD)?);
    assert_eq!(SubmitAd::decode(&array(MESSAGE_AD)?)?, message_ad);
    let commit_ad = SubmitAd::new(SubmitAdFields {
        kind: AdKind::try_from(SubmissionKind::Commit(CommitClass::Arrival))?,
        head_position: 2,
        head_entry_digest: array(HEAD_ENTRY_DIGEST)?,
        sender_seq: 1,
        side: &bytes(COMMIT_SIDE)?,
    });
    assert_eq!(commit_ad.side_hash(), &array::<32>(COMMIT_SIDE_HASH)?);
    assert_eq!(commit_ad.encode().to_vec(), bytes(COMMIT_AD)?);
    assert_eq!(SubmitAd::decode(&array(COMMIT_AD)?)?, commit_ad);
    Ok(())
}

#[test]
fn submission_matches_vector_115() -> TestResult {
    let submission = Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash: array(GENESIS_HASH)?,
        sender: member(),
        leaf_index: 1,
        sender_seq: 0,
        side: Vec::new(),
        mls: bytes(MESSAGE_MLS)?,
    };
    assert_eq!(submission.encode()?.into_vec(), bytes(MESSAGE_SUBMISSION)?);
    assert_eq!(
        submission.submission_hash()?,
        array(MESSAGE_SUBMISSION_HASH)?
    );
    assert_eq!(
        Submission::decode(ItemBytes::new(&bytes(MESSAGE_SUBMISSION)?)?)?,
        submission
    );
    let checked = submission.clone().check(member_input(&held()?))?;
    let CheckedKind::Message { ad } = checked.kind() else {
        return Err("Vector 115's message checks as a message".into());
    };
    assert_eq!(ad.encode().to_vec(), bytes(MESSAGE_AD)?);
    assert_eq!(
        checked.receipt_subject(),
        ReceiptSubject::Hash(array(MESSAGE_SUBMISSION_HASH)?)
    );
    let header = MlsMessageHeader::decode(&submission.mls)?;
    assert_eq!(header.authenticated_data, bytes(MESSAGE_AD)?.as_slice());
    assert_eq!(header.epoch, 1);
    Ok(())
}

#[test]
fn commit_side_matches_vector_115() -> TestResult {
    let side = CommitSide {
        welcome: b"SCP test vector welcome".to_vec(),
        reseat_request: None,
        rejoin_proofs: Vec::new(),
        signatures: Vec::new(),
    };
    assert_eq!(side.encode()?, bytes(COMMIT_SIDE)?);
    assert_eq!(CommitSide::decode(&bytes(COMMIT_SIDE)?)?, side);
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(bytes(COMMIT_SIDE)?)),
        array::<32>(COMMIT_SIDE_HASH)?
    );
    Ok(())
}

/// Vector 116's envelope: `ad ‖ key_state_head ‖` the signature field
/// spec 25 prints, by the subscriber's `#active` key (§25.2 tertiary) over
/// the whole preimage, `‖ BE32(len(payload)) ‖ payload`, whose SHA-256
/// spec 25 prints.
fn vector_116_envelope() -> TestResult<Vec<u8>> {
    let payload = b"SCP test vector subscriber payload";
    let signature = printed_signature(
        "vector_116.subscriber",
        &reference_key(3)?.public_key(),
        &bytes(SUBSCRIBER_PREIMAGE)?,
        SignatureContext::Active,
    )?;
    let mut envelope = bytes(SUBSCRIBER_AD)?;
    envelope.extend_from_slice(&array::<32>(KEY_STATE_HEAD)?);
    envelope.extend_from_slice(signature.as_bytes());
    envelope.extend_from_slice(&u32::try_from(payload.len())?.to_be_bytes());
    envelope.extend_from_slice(payload);
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&envelope)),
        array::<32>(ENVELOPE_SHA256)?
    );
    Ok(envelope)
}

#[test]
fn subscriber_digest_matches_vector_116() -> TestResult {
    let envelope_bytes = vector_116_envelope()?;
    let envelope = SubscriberEnvelope::decode(&envelope_bytes)?;
    assert_eq!(envelope.key_state_head, array::<32>(KEY_STATE_HEAD)?);
    assert_eq!(envelope.payload, b"SCP test vector subscriber payload");
    assert_eq!(envelope.encode()?, envelope_bytes);
    let genesis_hash = array(GENESIS_HASH)?;
    let subscriber = Identifier::from_bytes(array(SUBSCRIBER)?);
    let preimage = envelope.preimage(&genesis_hash, &subscriber);
    assert_eq!(preimage.as_bytes(), bytes(SUBSCRIBER_PREIMAGE)?.as_slice());
    assert_eq!(preimage.digest(), array::<32>(SUBSCRIBER_DIGEST)?);
    // The subscriber's `#active` key is the composite key of the tertiary
    // seed (`09-security-model.md` §9.5, "Keys from seeds"), and it signs
    // the whole preimage.
    let tertiary =
        CompositeSeed::from_bytes(&Zeroizing::new(array(TERTIARY_SEED)?))?.signing_key()?;
    verify(
        &tertiary.public_key(),
        preimage.as_bytes(),
        SignatureContext::Active,
        envelope.signature.signature(),
    )?;
    let submission = Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash,
        sender: subscriber,
        leaf_index: 0,
        sender_seq: 0,
        side: Vec::new(),
        mls: envelope_bytes,
    };
    assert_eq!(
        submission.submission_hash()?,
        array(SUBSCRIBER_SUBMISSION_HASH)?
    );
    // Vector 116 gives the subscriber no key-event log, so `check` in the
    // subscriber role passes the header comparison and stops at the key
    // lookup under another identity's state; the signature verified above.
    let other = incept(0x05, 0x06, 0x07)?.resolved()?;
    assert_eq!(
        submission.check(CheckInput {
            genesis: &held()?,
            sender_role: SenderRole::Subscriber {
                now: SystemTime::now(),
                key_state: &other,
                first_seen: FirstSeen::Unrecorded,
            },
        }),
        Err(SubmissionError::SubscriberSignature(
            SubscriberSignatureError::Key(AnchoredKeyError::IdentityMismatch)
        ))
    );
    Ok(())
}

/// The admin operator's identifier: SHA-256(`SCP test vector identifier
/// genesis operator admin`).
fn admin() -> Identifier {
    Identifier::from_bytes(
        Sha256::digest(b"SCP test vector identifier genesis operator admin").into(),
    )
}

#[test]
fn resubmission_matches_vector_115() -> TestResult {
    let resubmission = Submission {
        kind: SubmissionKind::Resubmission,
        genesis_hash: array(GENESIS_HASH)?,
        sender: admin(),
        leaf_index: 0,
        sender_seq: 0,
        side: bytes(MESSAGE_SUBMISSION)?,
        mls: Vec::new(),
    };
    assert_eq!(resubmission.encode()?.into_vec(), bytes(RESUBMISSION)?);
    assert_eq!(
        Submission::decode(ItemBytes::new(&bytes(RESUBMISSION)?)?)?,
        resubmission
    );
    assert_eq!(
        resubmission.submission_hash()?,
        array(RESUBMISSION_REFUSAL_HASH)?
    );
    let held = held()?;
    let checked = resubmission.check(member_input(&held))?;
    assert_eq!(
        checked.receipt_subject(),
        ReceiptSubject::Hash(array(MESSAGE_SUBMISSION_HASH)?)
    );
    let CheckedKind::Resubmission { inner } = checked.kind() else {
        return Err("Vector 115's resubmission checks as a resubmission".into());
    };
    assert_eq!(
        inner.submission().encode()?.into_vec(),
        bytes(MESSAGE_SUBMISSION)?
    );
    let alone = Submission::decode(ItemBytes::new(&bytes(MESSAGE_SUBMISSION)?)?)?
        .check(member_input(&held))?;
    assert_eq!(**inner, alone);
    Ok(())
}
