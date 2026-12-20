//! scp-protocol's `MLSMessage` header reader against openmls.
//!
//! `05-contexts.md` §5.16.5 "Submission" has a running context read a
//! submission's `content_type` and `authenticated_data` before it decrypts.
//! scp-protocol reads that clear header by hand (RFC 9420 §6, §2.1.2). These
//! tests build a Commit and an application message through scp-mls, parse
//! each with openmls, and check that the hand reader returns the
//! `content_type`, `group_id`, `epoch` and `authenticated_data` openmls
//! reads.

use openmls::prelude::{ContentType, KeyPackageIn, MlsMessageBodyIn};
use scp_clock::SystemClock;
use scp_crypto::p256::testing::uncompressed_point_for;
use scp_did::SigningKeyId;
use scp_mls::encrypt::{encrypt, serialize_ciphertext};
use scp_mls::ratchet::serialize_mls_message;
use scp_mls::wire::parse_mls_message_in;
use scp_mls::{
    ScpCredential, add_member_with_convergent_timestamp, create_group,
    encode_convergent_timestamp_aad, generate_key_package,
};
use scp_protocol::context::{MlsContentType, MlsWireFormat, read_mls_message_header};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const A: &str = "did:dht:zSubmissionHeaderAliceAAAAAAAAAAAAAAAAAA";
const B: &str = "did:dht:zSubmissionHeaderBobBBBBBBBBBBBBBBBBBBBB";

fn credential(did: &str) -> TestResult<ScpCredential> {
    Ok(ScpCredential::new(
        did.to_owned(),
        None,
        SigningKeyId::Active,
    )?)
}

/// openmls's reading of a `PrivateMessage`: its content type, group ID,
/// epoch and authenticated data.
fn openmls_reads(bytes: &[u8]) -> TestResult<(ContentType, Vec<u8>, u64, Vec<u8>)> {
    match parse_mls_message_in(bytes)?.extract() {
        MlsMessageBodyIn::PrivateMessage(message) => Ok((
            message.content_type(),
            message.group_id().as_slice().to_vec(),
            message.epoch().as_u64(),
            message.aad().to_vec(),
        )),
        other => Err(format!("expected a PrivateMessage, got {other:?}").into()),
    }
}

const fn content_type(read: MlsContentType) -> ContentType {
    match read {
        MlsContentType::Application => ContentType::Application,
        MlsContentType::Proposal => ContentType::Proposal,
        MlsContentType::Commit => ContentType::Commit,
    }
}

/// A Commit whose `authenticated_data` the committer set, and an
/// application message after it, each read by hand and by openmls: the
/// two readings agree field by field, the Commit's `authenticated_data` is
/// the bytes the committer set, and the message's epoch is the Commit's
/// epoch plus one.
#[test]
fn mls_header_reads_openmls_bytes() -> TestResult {
    let mut a = create_group(&credential(A)?, &uncompressed_point_for(A), &SystemClock)?;
    let (bundle, _, _) =
        generate_key_package(&credential(B)?, &uncompressed_point_for(B), &SystemClock)?;
    let key_package: KeyPackageIn = bundle.key_package().clone().into();
    let timestamp = 1_700_000_123;
    let added = add_member_with_convergent_timestamp(&mut a, key_package, &SystemClock, timestamp)?;
    let commit = serialize_mls_message(&added.commit)?;
    let message = serialize_ciphertext(&encrypt(&mut a, b"after the commit")?)?;

    let commit_header = read_mls_message_header(&commit)?;
    let (ct, group_id, epoch, aad) = openmls_reads(&commit)?;
    assert_eq!(commit_header.wire_format, MlsWireFormat::PrivateMessage);
    assert_eq!(content_type(commit_header.content_type), ct);
    assert_eq!(ct, ContentType::Commit);
    assert_eq!(commit_header.group_id, group_id.as_slice());
    assert_eq!(commit_header.epoch, epoch);
    assert_eq!(commit_header.authenticated_data, aad.as_slice());
    assert_eq!(aad, encode_convergent_timestamp_aad(timestamp));

    let message_header = read_mls_message_header(&message)?;
    let (ct, group_id, message_epoch, aad) = openmls_reads(&message)?;
    assert_eq!(message_header.wire_format, MlsWireFormat::PrivateMessage);
    assert_eq!(content_type(message_header.content_type), ct);
    assert_eq!(ct, ContentType::Application);
    assert_eq!(message_header.group_id, group_id.as_slice());
    assert_eq!(message_header.epoch, message_epoch);
    assert_eq!(message_epoch, epoch + 1);
    assert_eq!(message_header.authenticated_data, aad.as_slice());
    Ok(())
}
