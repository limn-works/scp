//! PQ-008 criteria 4, 5 and 7: the `signatures` field beside the block, sealed
//! under the block's key with the `SCPV` additional data, and every refusal
//! its decoder makes, and spec 25 Vector 164.

use std::str::FromStr;

use scp_clock::SystemClock;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, SigningKeyId};
use scp_protocol::context::governance::wire::{
    ApprovalRecord, GovernanceWireError, Item, LeafSignature, VoteRecord,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::InMemoryMlsProvider;
use crate::credential::ScpCredential;
use crate::error::GovernanceLeafBlockError;
use crate::governance_leaf_block::{
    GOVERNANCE_LEAF_BLOCK_MAGIC, GOVERNANCE_LEAF_BLOCK_VERSION, GOVERNANCE_LEAF_PLAINTEXT_LEN,
    decode_block, encode_block,
};
use crate::group::create_group;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const KEY: [u8; 32] = [0x11; 32];
const NONCE: [u8; 12] = [0x22; 12];
const VOTER: &str = "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q";

fn key() -> BlockKey {
    BlockKey::from_bytes_for_test(KEY)
}

const fn binding() -> BlockBinding<'static> {
    BlockBinding {
        group_id: b"group-g",
        epoch: 7,
        sender_leaf_index: 3,
    }
}

/// An approving vote record whose signature is `len` bytes of `byte`. The
/// field's decoder checks encodings and digests, not signatures.
fn vote(byte: u8, len: usize) -> TestResult<ApprovalRecord> {
    Ok(ApprovalRecord {
        voter_did: Identifier::from_str(VOTER)?,
        leaf_key_hash: [byte; 32],
        expires_epoch: 9,
        signature: LeafSignature::new(vec![byte; len])?,
    })
}

/// A signature field holding the two-byte signature `[byte, byte]`.
fn field_of(byte: u8) -> TestResult<ScpSignature> {
    let mut bytes = vec![0u8; 4_732];
    bytes[..4].copy_from_slice(&[0, 2, byte, byte]);
    Ok(ScpSignature::decode(&bytes)?)
}

/// One vote record and one signature field.
fn one_of_each() -> TestResult<CommitSignatures> {
    Ok(CommitSignatures {
        votes: vec![vote(0x31, 4_730)?],
        signatures: vec![field_of(0x41)?],
    })
}

/// The vote digests and the signature digests a body names.
type Digests = (Vec<[u8; 32]>, Vec<[u8; 32]>);

/// The digests a body names for `signatures`.
fn digests(signatures: &CommitSignatures) -> TestResult<Digests> {
    Ok((signatures.vote_digests()?, signatures.signature_digests()))
}

fn seal(signatures: &CommitSignatures) -> TestResult<Vec<u8>> {
    let provider = InMemoryMlsProvider::default();
    Ok(encode_signatures(
        provider.crypto(),
        &key(),
        &NONCE,
        &binding(),
        signatures,
    )?)
}

fn open(
    field: &[u8],
    votes: &[[u8; 32]],
    signatures: &[[u8; 32]],
) -> Result<CommitSignatures, MlsError> {
    let provider = InMemoryMlsProvider::default();
    decode_signatures(
        provider.crypto(),
        &key(),
        &binding(),
        field,
        NamedDigests { votes, signatures },
    )
}

/// Seals `plaintext` as a field, bypassing the plaintext encoder, so a test
/// can hand the decoder bytes no honest committer writes.
fn seal_raw(plaintext: &[u8]) -> TestResult<Vec<u8>> {
    let provider = InMemoryMlsProvider::default();
    let aad = additional_data_with_magic(GOVERNANCE_SIGNATURES_MAGIC, &binding())?;
    let ciphertext = provider
        .crypto()
        .aead_encrypt(AeadType::Aes256Gcm, &KEY, plaintext, &NONCE, &aad)
        .map_err(|e| format!("{e:?}"))?;
    Ok([&NONCE[..], &ciphertext].concat())
}

fn plaintext_error(result: Result<CommitSignatures, MlsError>) -> Option<GovernanceWireError> {
    match result {
        Err(MlsError::GovernanceSignatures(GovernanceSignaturesError::Plaintext(e))) => Some(e),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Criterion 4: layout, order, key and additional data
// ---------------------------------------------------------------------------

/// The field is the nonce and the AES-256-GCM ciphertext of
/// `BE32(n) ‖ n × (BE32(len) ‖ record) ‖ BE32(s) ‖ s × signature`, under the
/// block's key and the block's additional data with `SCPV` for `SCPG`.
#[test]
fn field_holds_votes_then_signatures_under_the_scpv_additional_data() -> TestResult {
    let signatures = CommitSignatures {
        votes: vec![vote(0x31, 4_730)?, vote(0x32, 4_635)?],
        signatures: vec![field_of(0x41)?, field_of(0x42)?],
    };
    let field = seal(&signatures)?;
    let record_a = signatures.votes[0].encode()?;
    let record_b = signatures.votes[1].encode()?;
    let mut plaintext = 2u32.to_be_bytes().to_vec();
    for record in [&record_a, &record_b] {
        plaintext.extend_from_slice(&u32::try_from(record.len())?.to_be_bytes());
        plaintext.extend_from_slice(record);
    }
    plaintext.extend_from_slice(&2u32.to_be_bytes());
    plaintext.extend_from_slice(signatures.signatures[0].as_bytes());
    plaintext.extend_from_slice(signatures.signatures[1].as_bytes());
    assert_eq!(field, seal_raw(&plaintext)?);
    assert_eq!(field.len(), 12 + plaintext.len() + 16);

    let aad = additional_data_with_magic(GOVERNANCE_SIGNATURES_MAGIC, &binding())?;
    assert_eq!(aad.get(..5), Some(&b"SCPV\x01"[..]));
    let block_aad = additional_data_with_magic(GOVERNANCE_LEAF_BLOCK_MAGIC, &binding())?;
    assert_eq!(aad.get(4..), block_aad.get(4..));

    let (votes, sigs) = digests(&signatures)?;
    assert_eq!(votes[0], <[u8; 32]>::from(Sha256::digest(&record_a)));
    assert_eq!(
        sigs[1],
        <[u8; 32]>::from(Sha256::digest(signatures.signatures[1].as_bytes()))
    );
    assert_eq!(open(&field, &votes, &sigs)?, signatures);
    Ok(())
}

/// A body that names no digest has an empty field, which opens empty.
#[test]
fn nothing_named_seals_and_opens_as_the_empty_field() -> TestResult {
    let empty = CommitSignatures {
        votes: Vec::new(),
        signatures: Vec::new(),
    };
    assert_eq!(seal(&empty)?, Vec::<u8>::new());
    assert_eq!(open(&[], &[], &[])?, empty);
    Ok(())
}

/// A block's ciphertext, moved into a field, does not open as the field.
#[test]
fn the_blocks_ciphertext_does_not_open_as_the_field() -> TestResult {
    let provider = InMemoryMlsProvider::default();
    let block = encode_block(provider.crypto(), &key(), &NONCE, &binding(), b"body")?;
    // magic (4) ‖ version (1) ‖ nonce (12) ‖ BE32 (4) ‖ ciphertext.
    let moved = [
        block.get(5..17).ok_or("nonce")?,
        block.get(21..).ok_or("ct")?,
    ]
    .concat();
    let (votes, sigs) = digests(&one_of_each()?)?;
    assert!(matches!(
        open(&moved, &votes, &sigs),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::TagMismatch
        ))
    ));
    Ok(())
}

/// A ciphertext sealed under the field's additional data, framed as a
/// block, does not open as the block; the same plaintext under the block's
/// additional data does.
#[test]
fn the_fields_ciphertext_does_not_open_as_the_block() -> TestResult {
    let provider = InMemoryMlsProvider::default();
    let mut padded = vec![0u8; GOVERNANCE_LEAF_PLAINTEXT_LEN];
    padded[..8].copy_from_slice(&[0, 0, 0, 4, b'b', b'o', b'd', b'y']);
    let framed = |magic: [u8; 4]| -> TestResult<Vec<u8>> {
        let aad = additional_data_with_magic(magic, &binding())?;
        let ciphertext = provider
            .crypto()
            .aead_encrypt(AeadType::Aes256Gcm, &KEY, &padded, &NONCE, &aad)
            .map_err(|e| format!("{e:?}"))?;
        let mut block = GOVERNANCE_LEAF_BLOCK_MAGIC.to_vec();
        block.push(GOVERNANCE_LEAF_BLOCK_VERSION);
        block.extend_from_slice(&NONCE);
        block.extend_from_slice(&u32::try_from(ciphertext.len())?.to_be_bytes());
        block.extend_from_slice(&ciphertext);
        Ok(block)
    };
    assert_eq!(
        decode_block(
            provider.crypto(),
            &key(),
            &binding(),
            &framed(GOVERNANCE_SIGNATURES_MAGIC)?
        ),
        Err(GovernanceLeafBlockError::TagMismatch)
    );
    let opened = decode_block(
        provider.crypto(),
        &key(),
        &binding(),
        &framed(GOVERNANCE_LEAF_BLOCK_MAGIC)?,
    )?;
    assert_eq!(opened.as_slice(), b"body");
    Ok(())
}

/// A field from another sender leaf does not open: the additional data
/// binds the committer.
#[test]
fn a_field_bound_to_another_sender_does_not_open() -> TestResult {
    let field = seal(&one_of_each()?)?;
    let (votes, sigs) = digests(&one_of_each()?)?;
    let provider = InMemoryMlsProvider::default();
    let other = BlockBinding {
        sender_leaf_index: 4,
        ..binding()
    };
    assert!(matches!(
        decode_signatures(
            provider.crypto(),
            &key(),
            &other,
            &field,
            NamedDigests {
                votes: &votes,
                signatures: &sigs
            }
        ),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::TagMismatch
        ))
    ));
    Ok(())
}

/// A live group seals the field under its sending epoch's block key and
/// opens its own field for its own leaf.
#[test]
fn a_group_seals_and_opens_its_own_field() -> TestResult {
    let identifier = Identifier::from_bytes([0x31; 32]);
    let credential = ScpCredential::new(
        "did:dht:z6MkGovernanceSignatures".to_owned(),
        None,
        SigningKeyId::Active,
    )?;
    let group = create_group(
        &credential,
        &scp_crypto::p256::testing::uncompressed_point_for(&identifier.to_string()),
        &SystemClock,
    )?;
    let signatures = one_of_each()?;
    let (votes, sigs) = digests(&signatures)?;
    let field = seal_signatures(&group, "ctx-signatures", &signatures)?;
    let named = NamedDigests {
        votes: &votes,
        signatures: &sigs,
    };
    let own = group.group.as_ref().ok_or("group")?.own_leaf_index().u32();
    assert_eq!(
        open_signatures(&group, "ctx-signatures", own, &field, named)?,
        signatures
    );
    assert!(matches!(
        open_signatures(&group, "ctx-other", own, &field, named),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::TagMismatch
        ))
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5: refusals, one test each
// ---------------------------------------------------------------------------

#[test]
fn a_field_present_with_no_digest_is_refused() -> TestResult {
    let field = seal(&one_of_each()?)?;
    assert!(matches!(
        open(&field, &[], &[]),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::PresentWithoutDigest
        ))
    ));
    Ok(())
}

#[test]
fn a_field_absent_with_one_digest_is_refused() -> TestResult {
    let (_, sigs) = digests(&one_of_each()?)?;
    assert!(matches!(
        open(&[], &[], &sigs),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::AbsentWithDigest { named: 1 }
        ))
    ));
    Ok(())
}

#[test]
fn a_vote_record_count_other_than_the_digests_named_is_refused() -> TestResult {
    let signatures = one_of_each()?;
    let field = seal(&signatures)?;
    let (votes, sigs) = digests(&signatures)?;
    let two = [votes[0], votes[0]];
    assert_eq!(
        plaintext_error(open(&field, &two, &sigs)),
        Some(GovernanceWireError::VoteRecordCount { found: 1, named: 2 })
    );
    Ok(())
}

#[test]
fn a_signature_count_other_than_the_digests_named_is_refused() -> TestResult {
    let signatures = one_of_each()?;
    let field = seal(&signatures)?;
    let (votes, sigs) = digests(&signatures)?;
    let two = [sigs[0], sigs[0]];
    assert_eq!(
        plaintext_error(open(&field, &votes, &two)),
        Some(GovernanceWireError::SignatureCount { found: 1, named: 2 })
    );
    Ok(())
}

#[test]
fn a_vote_record_whose_sha256_differs_from_its_digest_is_refused() -> TestResult {
    let signatures = one_of_each()?;
    let field = seal(&signatures)?;
    let (_, sigs) = digests(&signatures)?;
    let other = vote(0x33, 4_730)?.digest()?;
    assert_eq!(
        plaintext_error(open(&field, &[other], &sigs)),
        Some(GovernanceWireError::VoteDigestMismatch { index: 0 })
    );
    Ok(())
}

#[test]
fn a_signature_whose_sha256_differs_from_its_digest_is_refused() -> TestResult {
    let signatures = one_of_each()?;
    let field = seal(&signatures)?;
    let (votes, _) = digests(&signatures)?;
    let other: [u8; 32] = Sha256::digest(field_of(0x43)?.as_bytes()).into();
    assert_eq!(
        plaintext_error(open(&field, &votes, &[other])),
        Some(GovernanceWireError::SignatureDigestMismatch { index: 0 })
    );
    Ok(())
}

#[test]
fn a_byte_left_over_is_refused() -> TestResult {
    let signatures = one_of_each()?;
    let mut plaintext = signatures.encode_plaintext()?;
    plaintext.push(0);
    let (votes, sigs) = digests(&signatures)?;
    assert_eq!(
        plaintext_error(open(&seal_raw(&plaintext)?, &votes, &sigs)),
        Some(GovernanceWireError::TrailingBytes {
            record: scp_protocol::context::governance::wire::Record::Signatures,
            count: 1
        })
    );
    Ok(())
}

/// A vote record whose `expires_epoch` 9 is written `cc 09`, a uint8 header
/// where a positive fixint fits, is refused though its digest names it.
#[test]
fn a_non_minimal_messagepack_header_is_refused() -> TestResult {
    let record = VoteRecord::from(vote(0x31, 4_635)?).encode()?;
    // `... bin8(32) leaf_key_hash ‖ 09 ‖ c5 12 1b signature`.
    let at = record
        .windows(4)
        .position(|w| w == [0x09, 0xc5, 0x12, 0x1b])
        .ok_or("expires_epoch")?;
    let mut wide = record.get(..at).ok_or("head")?.to_vec();
    wide.extend_from_slice(&[0xcc, 0x09]);
    wide.extend_from_slice(record.get(at + 1..).ok_or("tail")?);
    let mut plaintext = 1u32.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&u32::try_from(wide.len())?.to_be_bytes());
    plaintext.extend_from_slice(&wide);
    plaintext.extend_from_slice(&0u32.to_be_bytes());
    let digest: [u8; 32] = Sha256::digest(&wide).into();
    assert_eq!(
        plaintext_error(open(&seal_raw(&plaintext)?, &[digest], &[])),
        Some(GovernanceWireError::NonMinimalHeader {
            item: Item::Integer
        })
    );
    Ok(())
}

/// A field one byte above 502,532 is refused with its length, before the
/// AEAD runs: random bytes would otherwise fail on the tag.
#[test]
fn a_field_above_502532_bytes_is_refused_before_decryption() -> TestResult {
    let (votes, sigs) = digests(&one_of_each()?)?;
    let over = vec![0x5a; MAX_SIGNATURES_FIELD_BYTES + 1];
    assert!(matches!(
        open(&over, &votes, &sigs),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::TooLarge { len: 502_533 }
        ))
    ));
    let at_limit = vec![0x5a; MAX_SIGNATURES_FIELD_BYTES];
    assert!(matches!(
        open(&at_limit, &votes, &sigs),
        Err(MlsError::GovernanceSignatures(
            GovernanceSignaturesError::TagMismatch
        ))
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 7: spec 25 Vector 164
// ---------------------------------------------------------------------------

/// `length` bytes of SHA-256(`SCP test vector <name>` ‖ BE32(i)) for
/// i = 0, 1, …, spec 25's `fixture_expand`.
fn fixture_expand(name: &str, length: usize) -> TestResult<Vec<u8>> {
    let label = format!("SCP test vector {name}");
    let mut out = Vec::with_capacity(length + 32);
    let mut index = 0u32;
    while out.len() < length {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update(index.to_be_bytes());
        out.extend_from_slice(&hasher.finalize());
        index = index.checked_add(1).ok_or("fixture index overflow")?;
    }
    out.truncate(length);
    Ok(out)
}

/// `25-test-vectors.md` Vector 164: the vote record approving Vector 104's
/// proposal, one signature field, their digests, and the `signatures` field
/// sealed under the vector's key and nonce with the `SCPV` additional data.
/// Each printed value is a literal here, so a change to the record codec,
/// the plaintext layout, the additional data or the AEAD turns this red.
#[test]
fn vector_164_signatures_field() -> TestResult {
    let vote = ApprovalRecord {
        voter_did: Identifier::from_str(
            "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a",
        )?,
        leaf_key_hash: hex::decode(
            "58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa",
        )?
        .as_slice()
        .try_into()?,
        expires_epoch: 7,
        signature: LeafSignature::new(fixture_expand(
            "governance signatures vote signature",
            4_730,
        )?)?,
    };
    let mut field_bytes = 4_730u16.to_be_bytes().to_vec();
    field_bytes.extend_from_slice(&fixture_expand(
        "governance signatures field signature",
        4_730,
    )?);
    let signatures = CommitSignatures {
        votes: vec![vote],
        signatures: vec![ScpSignature::decode(&field_bytes)?],
    };

    let record = signatures.votes[0].encode()?;
    assert_eq!(record.len(), 4_828);
    assert_eq!(
        hex::encode(&record[..100]),
        "95d9387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b3461366100c42058fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa07c5127a0fe1"
    );
    let (votes, sigs) = digests(&signatures)?;
    assert_eq!(
        votes.iter().map(hex::encode).collect::<Vec<_>>(),
        ["0036f279ec91778c9e83b60d69b60a6dfaca65e89413b66d0501b6f9158e532b"]
    );
    assert_eq!(
        sigs.iter().map(hex::encode).collect::<Vec<_>>(),
        ["073664b0461cb1e8894727c715fc2d75a667780d0edc6ec709de45d15347b985"]
    );
    let plaintext = signatures.encode_plaintext()?;
    assert_eq!(plaintext.len(), 9_572);
    assert_eq!(
        hex::encode(Sha256::digest(&plaintext)),
        "f3fcb836d51a8e0cd5d3bfe45d51e1370b88268ad077dcd0228242b32ff31f4e"
    );

    let group_id = Sha256::digest(b"SCP test vector governance signatures group id");
    assert_eq!(
        hex::encode(group_id),
        "dd198eb8caa5485cd183c58bf5dece4bfd024e64653bca20941250cc0b2c87c7"
    );
    let vector_binding = BlockBinding {
        group_id: &group_id,
        epoch: 1,
        sender_leaf_index: 0,
    };
    assert_eq!(
        hex::encode(additional_data_with_magic(
            GOVERNANCE_SIGNATURES_MAGIC,
            &vector_binding
        )?),
        "534350560100000020dd198eb8caa5485cd183c58bf5dece4bfd024e64653bca20941250cc0b2c87c7000000000000000100000000"
    );
    let key_bytes: [u8; 32] = Sha256::digest(b"SCP test vector governance signatures key").into();
    assert_eq!(
        hex::encode(key_bytes),
        "54fded510fcc7a4f7e9e4f6a50a33068d02350d2e00423b17ab92be42d64d589"
    );
    let nonce: [u8; 12] =
        Sha256::digest(b"SCP test vector governance signatures nonce")[..12].try_into()?;
    assert_eq!(hex::encode(nonce), "d21bd8502b35ca32e3d9b30f");

    let provider = InMemoryMlsProvider::default();
    let vector_key = BlockKey::from_bytes_for_test(key_bytes);
    let field = encode_signatures(
        provider.crypto(),
        &vector_key,
        &nonce,
        &vector_binding,
        &signatures,
    )?;
    assert_eq!(field.len(), 9_600);
    assert_eq!(
        hex::encode(Sha256::digest(&field)),
        "18a5437a7191a46701a9f49daa4121ce3f33eb0204a93d9391e3db942886ece3"
    );
    assert_eq!(
        hex::encode(field.get(field.len() - 16..).ok_or("short field")?),
        "6db08962948f3bc8ad0e2ba48dd7c087"
    );
    let opened = decode_signatures(
        provider.crypto(),
        &vector_key,
        &vector_binding,
        &field,
        NamedDigests {
            votes: &votes,
            signatures: &sigs,
        },
    )?;
    assert_eq!(opened, signatures);
    Ok(())
}
