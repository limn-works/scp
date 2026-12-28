//! scp-protocol's `MLSMessage` header reader against openmls.
//!
//! `05-contexts.md` §5.16.5 "Submission" has a running context read a
//! submission's `content_type` and `authenticated_data` before it decrypts.
//! scp-protocol reads that clear header by hand (RFC 9420 §6, §2.1.2). These
//! tests build a Commit through scp-mls's `add_member` builder and an
//! application message after it, parse each with openmls, and check that
//! the hand reader returns the framing, `content_type`, `group_id`, `epoch`
//! and `authenticated_data` openmls reads.
//!
//! A Commit's `side` carries the `signatures` field
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
//! the block"); the last test seals one through scp-mls, carries it in a
//! `side`, and opens what scp-protocol's `side` reader hands back.

use openmls::prelude::{ContentType, KeyPackageIn, MlsMessageBodyIn};
use scp_clock::SystemClock;
use scp_crypto::mlkem1024p384::{MlKem1024P384PrivateKey, MlKem1024P384PublicKey};
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, SigningKeyId};
use scp_mls::encrypt::{encrypt, serialize_ciphertext};
use scp_mls::governance_signatures::{open_signatures, seal_signatures};
use scp_mls::ratchet::serialize_mls_message;
use scp_mls::wire::parse_mls_message_in;
use scp_mls::{
    GovernanceLeafBlockInput, ScpCredential, add_member, create_group, generate_key_package,
};
use scp_protocol::context::governance::wire::{
    ApprovalRecord, CommitSignatures, LeafSignature, NamedDigests,
};
use scp_protocol::context::{
    CommitSide, ContextLeafCommitAad, GOVERNANCE_LEAF_BLOCK_LEN, MlsContentType, MlsFraming,
    MlsMessageHeader,
};
use sha2::{Digest as _, Sha256};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const A: &str = "did:dht:zSubmissionHeaderAliceAAAAAAAAAAAAAAAAAA";
const B: &str = "did:dht:zSubmissionHeaderBobBBBBBBBBBBBBBBBBBBBB";

/// The MLKEM1024-P384 wrapping key whose seed is `SHA-256(did)`
/// (`09-security-model.md` §9.5): never the all-zero seed.
fn wrapping_key(did: &str) -> TestResult<MlKem1024P384PublicKey> {
    let seed = zeroize::Zeroizing::new(<[u8; 32]>::from(Sha256::digest(did.as_bytes())));
    Ok(MlKem1024P384PrivateKey::from_seed(&seed)?.public_key())
}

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

/// A Commit from the `add_member` builder, and an application message
/// after it, each read by hand and by openmls: the two readings agree field
/// by field, the Commit's `authenticated_data` is the 32,805-byte
/// governance leaf block the builder emits alone (until RCTX-043 gives the
/// member builders `ad`), which the block-alone form's reader accepts, and
/// the message's epoch is the Commit's epoch plus one.
#[test]
fn mls_header_reads_openmls_bytes() -> TestResult {
    let mut a = create_group(&credential(A)?, &wrapping_key(A)?, &SystemClock)?;
    let (bundle, _, _) = generate_key_package(&credential(B)?, &wrapping_key(B)?, &SystemClock)?;
    let key_package: KeyPackageIn = bundle.key_package().clone().into();
    let added = add_member(
        &mut a,
        key_package,
        &GovernanceLeafBlockInput::empty("submission-header-test"),
        &SystemClock,
    )?;
    let commit = serialize_mls_message(&added.commit)?;
    let message = serialize_ciphertext(&encrypt(&mut a, b"after the commit")?)?;

    let commit_header = MlsMessageHeader::decode(&commit)?;
    let (ct, group_id, epoch, aad) = openmls_reads(&commit)?;
    assert_eq!(commit_header.framing, MlsFraming::Private);
    assert_eq!(content_type(commit_header.content_type), ct);
    assert_eq!(ct, ContentType::Commit);
    assert_eq!(commit_header.group_id, group_id.as_slice());
    assert_eq!(commit_header.epoch, epoch);
    assert_eq!(commit_header.authenticated_data, aad.as_slice());
    assert_eq!(aad.len(), GOVERNANCE_LEAF_BLOCK_LEN);
    let block = ContextLeafCommitAad::read(commit_header.authenticated_data)?;
    assert_eq!(block.block.as_slice(), aad.as_slice());

    let message_header = MlsMessageHeader::decode(&message)?;
    let (ct, group_id, message_epoch, aad) = openmls_reads(&message)?;
    assert_eq!(message_header.framing, MlsFraming::Private);
    assert_eq!(content_type(message_header.content_type), ct);
    assert_eq!(ct, ContentType::Application);
    assert_eq!(message_header.group_id, group_id.as_slice());
    assert_eq!(message_header.epoch, message_epoch);
    assert_eq!(message_epoch, epoch + 1);
    assert_eq!(message_header.authenticated_data, aad.as_slice());
    Ok(())
}

/// RCTX-007 criterion 3: the `side` reader keeps a `signatures` field within
/// its bound as the committer sealed it, and PQ-008's decoder opens those
/// bytes against the digests the block names. One vote record and one
/// signature field, sealed by `seal_signatures` in a real group, survive the
/// `side` round trip and open to the records sealed.
#[test]
fn side_hands_signatures_to_the_governance_decoder() -> TestResult {
    let group = create_group(&credential(A)?, &wrapping_key(A)?, &SystemClock)?;
    let mut field = vec![0u8; 4_732];
    field[..4].copy_from_slice(&[0, 2, 0x41, 0x41]);
    let signatures = CommitSignatures {
        votes: vec![ApprovalRecord {
            voter_did: Identifier::from_bytes([0x31; 32]),
            leaf_key_hash: [0x32; 32],
            expires_epoch: 9,
            signature: LeafSignature::new(vec![0x33; 4_730])?,
        }],
        signatures: vec![ScpSignature::decode(&field)?],
    };
    let sealed = seal_signatures(&group, "ctx-side", &signatures)?;
    let side = CommitSide {
        welcome: Vec::new(),
        reseat_request: None,
        rejoin_proofs: Vec::new(),
        signatures: sealed.clone(),
    }
    .encode()?;
    let read = CommitSide::decode(&side)?;
    assert_eq!(read.signatures, sealed);
    let votes = signatures.vote_digests()?;
    let sigs = signatures.signature_digests();
    let own = group.own_leaf_index()?.u32();
    assert_eq!(
        open_signatures(
            &group,
            "ctx-side",
            own,
            &read.signatures,
            NamedDigests {
                votes: &votes,
                signatures: &sigs,
            },
        )?,
        signatures
    );
    Ok(())
}
