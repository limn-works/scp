//! Known-answer tests of the submission codec against spec 25 §25.38
//! (`.docs/specs/25-test-vectors.md`, Vectors 115 and 116). Every expected
//! byte string is a literal spec 25 prints; `scripts/check-test-vectors-p256.py`
//! checks that the generator still emits each.

use scp_crypto::p256::{P256SecretKey, SeedLabel, verify_prehash_strict};
use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::test_kel::incept;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// §25.2's tertiary seed, the subscriber's `#active` key in Vector 116.
const TERTIARY_SEED: &str = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
/// Vector 101's `genesis_hash`.
const GENESIS_HASH: &str = "4bbfd140a3f83afb6f90f34df857da064d0ea7dce997a584a5de5a3795fb31ca";
/// The fixture "submission head entry".
const HEAD_ENTRY_DIGEST: &str = "63f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f535";
const MESSAGE_AD: &str = concat!(
    "5343502d5355424d49542d41442d56313a0200000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78",
    "52b855",
);
const MESSAGE_MLS: &str = concat!(
    "000100022062c9672a28a6af3bacd020de4c703a0afd078e3cfa2d3e9ee8cf46",
    "e1cfa2101e00000000000000010140635343502d5355424d49542d41442d5631",
    "3a0200000000000000000263f17911181dfb60f9dc80475018164d8645729d67",
    "e26c3dac98251d4283f5350000000000000000e3b0c44298fc1c149afbf4c899",
    "6fb92427ae41e4649b934ca495991b7852b855208fc5dbcb5c0697551aea2593",
    "61686cf8d73de06a699e848d3aa1cd662b77a1ae404059a925b71b227d22142c",
    "fad486b68adbed5c2e628c345ef33f34c8b211ce268359a925b71b227d22142c",
    "fad486b68adbed5c2e628c345ef33f34c8b211ce2683",
);
const MESSAGE_SUBMISSION: &str = concat!(
    "0102004bbfd140a3f83afb6f90f34df857da064d0ea7dce997a584a5de5a3795",
    "fb31ca142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff0731",
    "43cd4000000001000000000000000000000000000000f6000100022062c9672a",
    "28a6af3bacd020de4c703a0afd078e3cfa2d3e9ee8cf46e1cfa2101e00000000",
    "000000010140635343502d5355424d49542d41442d56313a0200000000000000",
    "000263f17911181dfb60f9dc80475018164d8645729d67e26c3dac98251d4283",
    "f5350000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b",
    "934ca495991b7852b855208fc5dbcb5c0697551aea259361686cf8d73de06a69",
    "9e848d3aa1cd662b77a1ae404059a925b71b227d22142cfad486b68adbed5c2e",
    "628c345ef33f34c8b211ce268359a925b71b227d22142cfad486b68adbed5c2e",
    "628c345ef33f34c8b211ce2683",
);
const MESSAGE_SUBMISSION_HASH: &str =
    "6f3028e2cfdac911a18fe382007fafe916dc582e2d7fda98710a4ed8a9f37259";
const RESUBMISSION: &str = concat!(
    "0105004bbfd140a3f83afb6f90f34df857da064d0ea7dce997a584a5de5a3795",
    "fb31ca441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f6",
    "5d23910000000000000000000000000000014d0102004bbfd140a3f83afb6f90",
    "f34df857da064d0ea7dce997a584a5de5a3795fb31ca142516f4db11b332ec8b",
    "26c5c241726e66993f9e473589bcd0bfff073143cd4000000001000000000000",
    "000000000000000000f6000100022062c9672a28a6af3bacd020de4c703a0afd",
    "078e3cfa2d3e9ee8cf46e1cfa2101e00000000000000010140635343502d5355",
    "424d49542d41442d56313a0200000000000000000263f17911181dfb60f9dc80",
    "475018164d8645729d67e26c3dac98251d4283f5350000000000000000e3b0c4",
    "4298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855208fc5",
    "dbcb5c0697551aea259361686cf8d73de06a699e848d3aa1cd662b77a1ae4040",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "59a925b71b227d22142cfad486b68adbed5c2e628c345ef33f34c8b211ce2683",
    "00000000",
);
const RESUBMISSION_REFUSAL_HASH: &str =
    "56a579c00aaa1da9d99daaf3b7c9c7d65d3601717dcdc251d7390b1751238dc4";
const COMMIT_SIDE: &str = concat!(
    "00000017534350207465737420766563746f722077656c636f6d650000000000",
    "000000",
);
const COMMIT_SIDE_HASH: &str = "b742dba4902efa035ed9771ba34e5b74074e043f07ea43ce0d616f66dfb9f793";
const COMMIT_AD: &str = concat!(
    "5343502d5355424d49542d41442d56313a0103000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "000001b742dba4902efa035ed9771ba34e5b74074e043f07ea43ce0d616f66df",
    "b9f793",
);
const SUBSCRIBER: &str = "d89962024d727b23e778fec4c92de1bb62ec37ce42fe270f268620446cd7dc8f";
const KEY_STATE_HEAD: &str = "df196cccc5ddebee9c43ddabbfb7a385147e526cec39f8c256c61fc51a2ad838";
const SUBSCRIBER_DIGEST: &str = "04ea666522c1d94e6cd25e1900746f85891739ff0cd993ff2c46f3f3660f821b";
const SUBSCRIBER_SIGNATURE: &str = concat!(
    "e986c794d245b6f91d377b255e83542ce081b5ab059e89e6c277fe1c03271a61",
    "5a9b6767ca4f77aa583492f756c3033ad4a294e4356a12b6823d5f430ee4b6eb",
);
const ENVELOPE: &str = concat!(
    "5343502d5355424d49542d41442d56313a0200000000000000000263f1791118",
    "1dfb60f9dc80475018164d8645729d67e26c3dac98251d4283f5350000000000",
    "000000e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b78",
    "52b855df196cccc5ddebee9c43ddabbfb7a385147e526cec39f8c256c61fc51a",
    "2ad838e986c794d245b6f91d377b255e83542ce081b5ab059e89e6c277fe1c03",
    "271a615a9b6767ca4f77aa583492f756c3033ad4a294e4356a12b6823d5f430e",
    "e4b6eb00000022534350207465737420766563746f7220737562736372696265",
    "72207061796c6f6164",
);
const SUBSCRIBER_SUBMISSION_HASH: &str =
    "d576906e7ce882bd17e123f3881cfc91cb0e95942845a89bca50286a7b3e0679";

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
    assert_eq!(submission.encode()?, bytes(MESSAGE_SUBMISSION)?);
    assert_eq!(
        submission.submission_hash()?,
        array(MESSAGE_SUBMISSION_HASH)?
    );
    assert_eq!(Submission::decode(&bytes(MESSAGE_SUBMISSION)?)?, submission);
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
    };
    assert_eq!(side.encode()?, bytes(COMMIT_SIDE)?);
    assert_eq!(CommitSide::decode(&bytes(COMMIT_SIDE)?)?, side);
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(bytes(COMMIT_SIDE)?)),
        array::<32>(COMMIT_SIDE_HASH)?
    );
    Ok(())
}

#[test]
fn subscriber_digest_matches_vector_116() -> TestResult {
    let envelope = SubscriberEnvelope::decode(&bytes(ENVELOPE)?)?;
    assert_eq!(envelope.key_state_head, array::<32>(KEY_STATE_HEAD)?);
    assert_eq!(envelope.payload, b"SCP test vector subscriber payload");
    assert_eq!(envelope.signature, array::<64>(SUBSCRIBER_SIGNATURE)?);
    assert_eq!(envelope.encode()?, bytes(ENVELOPE)?);
    let genesis_hash = array(GENESIS_HASH)?;
    let subscriber = Identifier::from_bytes(array(SUBSCRIBER)?);
    let digest = envelope.digest(&genesis_hash, &subscriber);
    assert_eq!(digest, array::<32>(SUBSCRIBER_DIGEST)?);
    let tertiary = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &array(TERTIARY_SEED)?);
    verify_prehash_strict(&tertiary.public_key(), &digest, &envelope.signature)?;
    let submission = Submission {
        kind: SubmissionKind::ApplicationMessage,
        genesis_hash,
        sender: subscriber,
        leaf_index: 0,
        sender_seq: 0,
        side: Vec::new(),
        mls: bytes(ENVELOPE)?,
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
    assert_eq!(resubmission.encode()?, bytes(RESUBMISSION)?);
    assert_eq!(Submission::decode(&bytes(RESUBMISSION)?)?, resubmission);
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
    assert_eq!(inner.submission().encode()?, bytes(MESSAGE_SUBMISSION)?);
    let alone = Submission::decode(&bytes(MESSAGE_SUBMISSION)?)?.check(member_input(&held))?;
    assert_eq!(**inner, alone);
    Ok(())
}
