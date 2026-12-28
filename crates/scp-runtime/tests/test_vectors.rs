//! §25 Cryptographic Test Vectors — the Rust assertions for the vectors whose
//! production builders live in `scp-protocol` and `scp-runtime`.
//!
//! Every value below, except the push vectors whose section says so, is
//! printed in `.docs/specs/25-test-vectors.md` and produced by
//! `scripts/gen-test-vectors-p256.py`. Each test feeds the spec
//! inputs to the production builder and asserts the spec output. A test also
//! hashes the spec's printed preimage and compares that digest with the
//! production result, which proves the production preimage is byte-identical
//! to the printed one.
//!
//! Vectors asserted elsewhere: V7 (`vote_signing_digest`, also here) and V27
//! (`pseudonymize_did`) in-module in `scp-protocol`, V25 (access-key
//! `build_hpke_info`) in-module in `scp-runtime`, V32 and V33 in
//! `scp-event-log/tests/test_vectors.rs`, V35 in `scp-protocol`'s
//! `sender_keys/broadcast.rs`, V36 in `scp-client-wasm`, V41, V42 and V153
//! in `scp-crypto`, and V154 in-module in `scp-crypto` and `scp-protocol`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use std::str::FromStr;

use sha2::{Digest, Sha256};

use scp_crypto::p256::{
    P256Error, P256PublicKey, P256SecretKey, SeedLabel, sign_prehash_rfc6979, verify_prehash_strict,
};
use scp_did::{
    ABSENT_BRIDGE_TARGET, BridgeEndpoint, BridgeTarget, CustodyType, DID, Identifier, NodeUrl,
    RelayService, SigningKeyId,
};
use scp_protocol::context::governance::wire;
use scp_protocol::context::governance::{GovernanceAction, VoteType, vote_signing_digest};
use scp_protocol::context::outlets::interface::InterfaceOffer;
use scp_protocol::crypto::canonical::{CanonicalField, canonical_hash_bytes};
use scp_protocol::crypto::sender_keys::key_protocol_verify::build_hpke_info;
use scp_protocol::discovery::push::{
    PushDeregistration, PushPlatform, PushRegistration, PushRelay,
    push_deregistration_signing_bytes, push_registration_routing_id,
    push_registration_signing_bytes, relay_service_push_routing_id, tier3_push_routing_id,
};
use scp_protocol::envelope::inner::compute_canonical_hash;
use scp_protocol::envelope::padding::{BUCKET_SIZES, pad_to_bucket, strip_padding};
use scp_protocol::envelope::{InnerEnvelopeParams, MessageType};
use scp_protocol::identity::attestation::IdentityLinkAttestation;
use scp_protocol::node::{
    NodeRecordKind, ReceivedNodeListRecord, SERVICE_RECORD_FRAME_VERSION, ServiceEntry,
    ServiceRecord, ServiceRecordDecodeError, ServiceRecordVerifyError, classify_node_record,
    decode_service_record_frame, encode_service_record, encode_service_record_frame, join_frame,
};
use scp_protocol::test_kel::{Identity, Inception, incept_from};
use scp_protocol::trust::capability_definition::CapabilityDefinition;
use scp_protocol::trust::capability_registry::MinCases;
use scp_protocol::trust::challenge::{
    ChallengeCase, ChallengeRequest, ChallengeResponse, ChallengeVerification, ExpectedOutput,
    TestOutput, canonical_challenge_request_bytes, canonical_challenge_response_bytes,
    canonical_challenge_verification_bytes, challenge_request_signing_digest,
    challenge_response_signing_digest, challenge_suite_digest, challenge_verification_id,
    challenge_verification_signing_digest,
};

// ---------------------------------------------------------------------------
// §25.2 Reference key material
// ---------------------------------------------------------------------------

/// The §25.2 seed-to-scalar label.
const TEST_VECTOR_KEY_LABEL: &[u8] = b"SCP-TEST-VECTOR-KEY-V1";

/// §25.2 reference seeds, scalars, and public keys, in that order per key.
const REFERENCE_KEYS: [(&str, &str, &str, &str); 3] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "6f0712104c3f61ba04526a822836d3f4a13be12e09a8c3c7586b2da0c795998b",
        "033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027",
        "043b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f3027471695574e78728df503a0c21dd1da9f7b77252d8398527a1b2177c78224f051",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "0fed5549df222a5cf0b537e423fbd60875c6fb2b334b381a0c0a6c89eae9ac6a",
        "0223702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aea",
        "0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da6",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "55118deda48fbb900efe9692e644dc5971211c8d3dfcc50f117d842c6056be4f",
        "026fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a670",
        "046fc6523b7b1e22ff3fbce8740cfbb7cbc816501864bf40f683db69c860d1a6700192d543b6d5d6b3d7990f4463d2f0692bcb7bdbaf3b1ee8f4465dd888323df0",
    ),
];

/// SHA-256(0x00) — the absent optional field sentinel (§9.5.1).
const ABSENT_SENTINEL_HEX: &str =
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";

/// §25.1 fixture identifiers, each `SHA-256("SCP test vector identifier <role>")`
/// in the `scp:` text form.
const ID_SENDER: &str = "scp:hv6a3pfs4qcibthh3kaekzhfo2xxqlfnie7ups6hvcsqsmkipyla";
const ID_SYNC_MEMBER: &str = "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q";
const ID_PROPOSER: &str = "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa";
const ID_NEW_MEMBER: &str = "scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja";
const ID_VOTER: &str = "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a";
const ID_HPKE_SENDER: &str = "scp:jx35aojrkpxu2pjy7k6v6blpsotz5iakm7yui2t3rc6lmthfcbpa";
const ID_ISSUER: &str = "scp:mhe6nmpij74wrgb46ngrakeetnlycmnfmcgppkfqqufyl7kkl3ia";
const ID_SUBJECT: &str = "scp:ktarg6aqtsju6mh2ws3hk7t5kmsvmckq7d5eqwsmaw5di3e3p4ta";
const ID_VERIFIER: &str = "scp:vsrmsobf2uzejsbdaag3txwauasjrpnt5wlkulhahbbfwtdfaapa";
const ID_DEFINER: &str = "scp:tfgiiao36zlseo2tzfoi32knfx6topped3qloxcsube5gdvfrqgq";
const ID_LEAF_ATTESTER: &str = "scp:gomjxlxjt4kesb5fghb6tpykrvhsxdduwwlo3uwgmvh2jhoqvjyq";

/// The P-256 group order `n`.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn unhex32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn reference_key() -> P256SecretKey {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &unhex32(REFERENCE_KEYS[0].0))
}

/// Asserts that the spec's printed preimage is `expected_len` bytes and hashes
/// to `digest`, the value the production builder returned.
fn assert_spec_preimage(label: &str, preimage_hex: &str, expected_len: usize, digest: &[u8]) {
    let preimage = unhex(preimage_hex);
    assert_eq!(preimage.len(), expected_len, "{label}: preimage length");
    assert_eq!(
        sha256(&preimage).as_slice(),
        digest,
        "{label}: production hash differs from SHA-256 of the spec preimage"
    );
}

/// Replaces `s` with `n − s`, which turns a low-`s` signature into the
/// high-`s` form of the same signature.
fn high_s_form(signature: &[u8; 64]) -> [u8; 64] {
    let mut out = *signature;
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let minuend = u16::from(P256_ORDER[i]);
        let subtrahend = u16::from(signature[32 + i]) + borrow;
        let (diff, next_borrow) = if minuend >= subtrahend {
            (minuend - subtrahend, 0)
        } else {
            (minuend + 0x100 - subtrahend, 1)
        };
        out[32 + i] = diff.to_le_bytes()[0];
        borrow = next_borrow;
    }
    assert_eq!(borrow, 0, "s must be below n");
    out
}

/// §25.17 step 5 for one signature: RFC 6979 over the canonical hash with the
/// §25.2 reference key reproduces the printed 64 bytes, strict verification
/// accepts them, rejects their high-`s` form, and rejects them over a changed
/// digest.
///
/// This asserts the signature through the scp-crypto P-256 primitives. The
/// production envelope, vote, reset-request, and attestation signers still
/// sign with Ed25519; slice S12 of the identity plan wires the P-256 signer
/// into those paths, and its tests assert these bytes through them.
fn assert_reference_signature(label: &str, digest: &[u8; 32], expected_hex: &str) {
    let key = reference_key();
    let signature = sign_prehash_rfc6979(&key, digest).unwrap();
    assert_eq!(
        hex::encode(signature),
        expected_hex,
        "{label}: signature bytes"
    );

    let public = P256PublicKey::from_sec1(&unhex(REFERENCE_KEYS[0].2)).unwrap();
    verify_prehash_strict(&public, digest, &signature)
        .unwrap_or_else(|e| panic!("{label}: strict verification rejected: {e}"));
    assert_eq!(
        verify_prehash_strict(&public, digest, &high_s_form(&signature)),
        Err(P256Error::HighS),
        "{label}: high-s form must be rejected"
    );
    let mut other_digest = *digest;
    other_digest[0] ^= 0x01;
    assert_eq!(
        verify_prehash_strict(&public, &other_digest, &signature),
        Err(P256Error::VerificationFailed),
        "{label}: signature must not verify over another digest"
    );
}

// ---------------------------------------------------------------------------
// §25.2 Reference key derivation
// ---------------------------------------------------------------------------

#[test]
fn vector_0_reference_keys_derive_from_seeds() {
    assert_eq!(SeedLabel::TestVectorKey.as_bytes(), TEST_VECTOR_KEY_LABEL);
    for (seed, scalar, compressed, uncompressed) in REFERENCE_KEYS {
        let key = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &unhex32(seed));
        assert_eq!(
            hex::encode(*key.to_scalar_bytes()),
            scalar,
            "scalar of seed {seed}"
        );
        let public = key.public_key();
        assert_eq!(hex::encode(public.to_compressed()), compressed);
        assert_eq!(hex::encode(public.to_uncompressed()), uncompressed);
    }
}

#[test]
fn high_s_form_is_rejected_and_its_normalization_accepted() {
    // Control for `high_s_form`: the RFC 6979 signer emits low `s`, and the
    // helper's output must differ from it and carry the same `r`.
    let digest = sha256(b"high-s control");
    let signature = sign_prehash_rfc6979(&reference_key(), &digest).unwrap();
    let high = high_s_form(&signature);
    assert_ne!(high, signature);
    assert_eq!(high[..32], signature[..32]);
    assert_eq!(high_s_form(&high), signature, "n - (n - s) = s");
}

// ---------------------------------------------------------------------------
// §25.3 Canonical hash construction
// ---------------------------------------------------------------------------

#[test]
fn vector_1_domain_separator_encoding() {
    assert_eq!(
        hex::encode(b"SCP-INNER-ENVELOPE-V1:"),
        "5343502d494e4e45522d454e56454c4f50452d56313a"
    );
}

#[test]
fn vector_2_variable_length_field_encoding() {
    let encoded = canonical_hash_bytes(
        b"",
        &[CanonicalField::VarBytes(SigningKeyId::Active.as_bytes())],
    )
    .unwrap();
    assert_eq!(hex::encode(encoded), "0000000723616374697665");
}

#[test]
fn vector_3_fixed_length_u64_encoding() {
    let encoded = canonical_hash_bytes(b"", &[CanonicalField::U64(1_700_000_000)]).unwrap();
    assert_eq!(hex::encode(encoded), "000000006553f100");
}

#[test]
fn vector_4_absent_sentinel() {
    assert_eq!(hex::encode(sha256(&[0x00])), ABSENT_SENTINEL_HEX);
    let encoded = canonical_hash_bytes(b"", &[CanonicalField::optional_fixed32(None)]).unwrap();
    assert_eq!(hex::encode(encoded), ABSENT_SENTINEL_HEX);
    let encoded = canonical_hash_bytes(b"", &[CanonicalField::optional_var(None)]).unwrap();
    assert_eq!(
        hex::encode(encoded),
        format!("00000020{ABSENT_SENTINEL_HEX}")
    );
}

// ---------------------------------------------------------------------------
// §25.4 InnerEnvelope signing
// ---------------------------------------------------------------------------

const fn vector_5_params() -> InnerEnvelopeParams<'static> {
    InnerEnvelopeParams {
        version: 256,
        context_id: "test-context-01",
        sender_did: ID_SENDER,
        epoch: 1,
        generation: 0,
        sequence: 0,
        timestamp: 1_700_000_000,
        message_type: MessageType::Content,
        payload: b"hello world",
        provenance: None,
        signing_key_id: SigningKeyId::Active,
    }
}

#[test]
fn vector_5_minimal_inner_envelope() {
    let payload_hash = sha256(b"hello world");
    assert_eq!(
        hex::encode(payload_hash),
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
    let hash = compute_canonical_hash(
        &vector_5_params(),
        &payload_hash,
        &unhex32(ABSENT_SENTINEL_HEX),
    )
    .unwrap();
    assert_eq!(
        hex::encode(hash),
        "cdc77fc58cb85548ba41ba1f5f074182a6af339847af091bf33020eb9fefab59"
    );
    assert_spec_preimage(
        "vector 5",
        "5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d0000000723616374697665",
        219,
        &hash,
    );
    assert_reference_signature(
        "vector 5",
        &hash,
        "e497dc3efd4154502252aefe673479166c0550d7b85255caa9dacab08178eb2109bb6c4226340c1bed189e7c5c187ae54f484dd174954a6debd301823116bf46",
    );
}

#[test]
fn vector_6_inner_envelope_with_provenance() {
    let hash = compute_canonical_hash(
        &vector_5_params(),
        &sha256(b"hello world"),
        &unhex32("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"),
    )
    .unwrap();
    assert_eq!(
        hex::encode(hash),
        "dfb243d4574dec6c798782906e381ed875f18b9b2b14a8bd87d0b2e8df1e1c1b"
    );
    assert_spec_preimage(
        "vector 6",
        "5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde900000020abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567890000000723616374697665",
        219,
        &hash,
    );
    assert_reference_signature(
        "vector 6",
        &hash,
        "5a52a4b0e87965a109a82439cd905eae241543be579e42d963713feae3f312406c2b0fdc15deaf5d3d40b41990f147c4c63cd702e16d2e656386bcf922a97203",
    );
}

// ---------------------------------------------------------------------------
// §25.5 Vote signing
// ---------------------------------------------------------------------------

/// Asserts the printed preimage, that the production `vote_signing_digest`
/// (the digest a voter's signer signs) equals its hash, and the signature over
/// that hash.
#[test]
fn vector_7_vote_signature() {
    let hash = unhex32("3a0c35742f6ddd8c3a935f924ede5ca85ad905c1312ca99e18eb618223769c67");
    let proposal_id = unhex32("0102030405060708091011121314151617181920212223242526272829303132");
    assert_eq!(
        vote_signing_digest(
            &proposal_id,
            "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a",
            &VoteType::Approve,
            1_700_000_000,
        )
        .expect("vote digest"),
        hash,
        "vector 7: production vote digest drift"
    );
    assert_spec_preimage(
        "vector 7",
        "5343502d564f54452d56313a0102030405060708091011121314151617181920212223242526272829303132000000387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b346136610000000922417070726f766522000000006553f100",
        125,
        &hash,
    );
    assert_reference_signature(
        "vector 7",
        &hash,
        "a67326a389ccc007e8980df47d08fd7c650967dbcda44518d161515a04f4df986a6255182635d282d4c77a9ae8948a8986ab48235ef93d377038454a341ed891",
    );
}

// ---------------------------------------------------------------------------
// §25.6 Reset request signing
// ---------------------------------------------------------------------------

#[test]
fn vector_8_reset_request() {
    use scp_protocol::context::governance::wire::{ResetReason, ResetRequestPreimage};

    let member = Identifier::from_str(ID_SYNC_MEMBER).unwrap();
    let other_member = Identifier::from_str(ID_PROPOSER).unwrap();
    let key_package_hash: [u8; 32] = Sha256::digest(b"SCP test vector reset key package").into();
    let replaced_leaf_key_hash: [u8; 32] =
        Sha256::digest(b"SCP test vector reset replaced leaf key").into();
    let nonce: [u8; 16] = unhex("01020304050607080910111213141516")
        .try_into()
        .unwrap();
    let request = ResetRequestPreimage {
        context_id: "sync-test-context",
        member_did: &member,
        last_known_epoch: 42,
        reset_counter: 3,
        member_since: 7,
        key_package_hash: &key_package_hash,
        replaced_leaf_key_hash: &replaced_leaf_key_hash,
        reason: ResetReason::extended_offline(691_200),
        nonce: &nonce,
        timestamp: 1_700_000_000,
    };
    assert_eq!(request.reason.to_string(), "extended offline (8 days)");
    let hash = request.digest().unwrap();
    assert_eq!(
        hex::encode(hash),
        "297543898a4b59aa32bd65a6f008edc362f47875ab5eb9d485237a923ce8f76e"
    );
    assert_spec_preimage(
        "vector 8",
        "5343502d52455345542d524551554553542d56323a0000001173796e632d746573742d636f6e74657874000000387363703a7566766561646a6779677770756a66656e7365337a3665366a777468786d756732366f777668726a6e767a64666a6b6a72713571000000000000002a000000000000000300000000000000079359dcb9b37147e0c119e478f4d8b8c475c4fa31243e94027ca1077b1e71e8cbfb1e9bac7f42f1a3fe85d081ae5c5f32f1fc95ca63cb90b64fb2c5dd10c4748c00000019657874656e646564206f66666c696e6520283820646179732901020304050607080910111213141516000000006553f100",
        243,
        &hash,
    );
    assert_reference_signature(
        "vector 8",
        &hash,
        "03864b3a13df44faf45bdc8d9a62b8cf0e93a4be819819809af5b5b121dad2782e7279246680d0a71411d0fa2c60563557d5e5c11747f67961456b79ccd81310",
    );
    // Each field the preimage covers changes the hash, and so the signature.
    let mut other_kp = key_package_hash;
    other_kp[0] ^= 1;
    let mut other_replaced = replaced_leaf_key_hash;
    other_replaced[0] ^= 1;
    let mut other_nonce = nonce;
    other_nonce[0] ^= 1;
    let changed = [
        ResetRequestPreimage {
            context_id: "sync-test-contextx",
            ..request
        },
        ResetRequestPreimage {
            member_did: &other_member,
            ..request
        },
        ResetRequestPreimage {
            last_known_epoch: 43,
            ..request
        },
        ResetRequestPreimage {
            reset_counter: 4,
            ..request
        },
        ResetRequestPreimage {
            member_since: 8,
            ..request
        },
        ResetRequestPreimage {
            key_package_hash: &other_kp,
            ..request
        },
        ResetRequestPreimage {
            replaced_leaf_key_hash: &other_replaced,
            ..request
        },
        ResetRequestPreimage {
            reason: ResetReason::extended_offline(9 * 86_400),
            ..request
        },
        ResetRequestPreimage {
            nonce: &other_nonce,
            ..request
        },
        ResetRequestPreimage {
            timestamp: 1_700_000_001,
            ..request
        },
    ];
    let key = reference_key();
    let signature = sign_prehash_rfc6979(&key, &hash).unwrap();
    for (i, changed) in changed.iter().enumerate() {
        let changed_hash = changed.digest().unwrap();
        assert_ne!(changed_hash, hash, "field {}", i + 1);
        assert_ne!(
            sign_prehash_rfc6979(&key, &changed_hash).unwrap(),
            signature,
            "field {}",
            i + 1
        );
    }
}

// ---------------------------------------------------------------------------
// §25.7 Envelope padding
// ---------------------------------------------------------------------------

#[test]
fn vector_9_empty_payload_padding() {
    let padded = pad_to_bucket(b"").unwrap();
    assert_eq!(padded.len(), 256);
    assert_eq!(&padded[252..256], &0u32.to_be_bytes());
    assert!(padded[..252].iter().all(|&b| b == 0));
}

#[test]
fn vector_10_small_payload_padding() {
    let payload = b"hello";
    let padded = pad_to_bucket(payload).unwrap();
    assert_eq!(padded.len(), 256);
    assert_eq!(&padded[..5], b"hello");
    assert!(padded[5..252].iter().all(|&b| b == 0));
    assert_eq!(&padded[252..256], &5u32.to_be_bytes());
    assert_eq!(strip_padding(&padded).unwrap(), payload);
}

#[test]
fn vector_11_exact_bucket_boundary() {
    let payload = vec![0xAB; 252];
    let padded = pad_to_bucket(&payload).unwrap();
    assert_eq!(padded.len(), 256);
    assert_eq!(&padded[..252], payload.as_slice());
    assert_eq!(&padded[252..256], &252u32.to_be_bytes());
    assert_eq!(strip_padding(&padded).unwrap(), payload);
}

#[test]
fn vector_12_one_byte_over_boundary() {
    let payload = vec![0xAB; 253];
    let padded = pad_to_bucket(&payload).unwrap();
    assert_eq!(padded.len(), 1024);
    assert_eq!(&padded[..253], payload.as_slice());
    assert!(padded[253..1020].iter().all(|&b| b == 0));
    assert_eq!(&padded[1020..1024], &253u32.to_be_bytes());
    assert_eq!(strip_padding(&padded).unwrap(), payload);
}

#[test]
fn vector_13_maximum_payload() {
    let payload = vec![0x42; 262_140];
    let padded = pad_to_bucket(&payload).unwrap();
    assert_eq!(padded.len(), 262_144);
    assert_eq!(&padded[..262_140], payload.as_slice());
    assert_eq!(&padded[262_140..262_144], &262_140u32.to_be_bytes());
    assert_eq!(strip_padding(&padded).unwrap().len(), payload.len());
}

#[test]
fn vector_14_payload_too_large() {
    assert!(
        pad_to_bucket(&vec![0x00; 262_141]).is_err(),
        "payload exceeding max bucket must return error"
    );
}

/// Bucket sizes are protocol invariants (ADR-043): an implementation with
/// other sizes is distinguishable by ciphertext size.
#[test]
fn padding_bucket_sizes_are_correct() {
    assert_eq!(BUCKET_SIZES, [256, 1024, 4096, 16384, 65536, 262_144]);
}

// ---------------------------------------------------------------------------
// §25.8 Merkle tree (RFC 6962)
// ---------------------------------------------------------------------------

fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

fn interior_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

#[test]
fn vector_15_empty_merkle_tree() {
    assert_eq!(
        hex::encode(sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn vector_16_single_leaf() {
    assert_eq!(
        hex::encode(leaf_hash(b"Hello")),
        "90b626dbb1e994c962942db2b3b16d97c63f679912a176bb96f4e308c213005b"
    );
}

#[test]
fn vector_17_two_leaves() {
    let leaf_1 = leaf_hash(b"Event1");
    let leaf_2 = leaf_hash(b"Event2");
    assert_eq!(
        hex::encode(leaf_1),
        "00d9ea40d70522a7d0aa41e2708afd5dc148a4dcc26011d598cbc28cdbde306f"
    );
    assert_eq!(
        hex::encode(leaf_2),
        "7a7b6da2a00d46f75c01d0c5a33cb62e99caa7f0ebbd084a169a00874751e7a3"
    );
    assert_eq!(
        hex::encode(interior_hash(&leaf_1, &leaf_2)),
        "9f7a0b4b3965ce3eb4dda7c7c56bc9f7fb2c627d5120692d4ff8e531920ebbf9"
    );
}

#[test]
fn vector_18_three_leaves_unbalanced() {
    let [a, b, c] = [b"A", b"B", b"C"].map(|d| leaf_hash(d));
    let interior_1 = interior_hash(&a, &b);
    assert_eq!(
        hex::encode(a),
        "c00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d"
    );
    assert_eq!(
        hex::encode(b),
        "87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e"
    );
    assert_eq!(
        hex::encode(c),
        "b563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2"
    );
    assert_eq!(
        hex::encode(interior_1),
        "ed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25"
    );
    assert_eq!(
        hex::encode(interior_hash(&interior_1, &c)),
        "961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5"
    );
}

#[test]
fn vector_19_four_leaves_balanced() {
    let [a, b, c, d] = [b"A", b"B", b"C", b"D"].map(|x| leaf_hash(x));
    let left = interior_hash(&a, &b);
    let right = interior_hash(&c, &d);
    assert_eq!(
        hex::encode(d),
        "08a2afecc9feaef6737f055c177a56a363d28a78d7b259b8c5f66b32174f2e7d"
    );
    assert_eq!(
        hex::encode(left),
        "ed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25"
    );
    assert_eq!(
        hex::encode(right),
        "d62c77efa9be96355bb8b07aefc985914377de5aec1287998c9a10f11cd8d075"
    );
    assert_eq!(
        hex::encode(interior_hash(&left, &right)),
        "5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca"
    );
}

// ---------------------------------------------------------------------------
// §25.11 Proposal ID
// ---------------------------------------------------------------------------

#[test]
fn vector_23_governance_proposal_id() {
    let action = GovernanceAction::AddMember {
        did: DID::from(ID_NEW_MEMBER),
        role: "member".to_owned(),
    };
    let action_bytes = wire::encode_action(&action).unwrap();
    assert_eq!(
        hex::encode(action_bytes.as_bytes()),
        "7b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d"
    );
    assert_eq!(action_bytes.as_bytes().len(), 96);

    let proposer = Identifier::from_str(ID_PROPOSER).unwrap();
    // The proposal ID covers no leaf key, so any `leaf_key_hash` yields it.
    let proposal_id = wire::ProposalPreimage {
        context_id: "gov-proposal-context",
        proposer_did: &proposer,
        action: &action_bytes,
        anchor_seq: 4,
        expires_epoch: 7,
        leaf_key_hash: &[0; 32],
    }
    .proposal_id()
    .unwrap();
    assert_eq!(
        hex::encode(proposal_id),
        "2c837cf662a1f1c96736d6f5474d335156c85ff9cef56f458de7f54578873d1f"
    );
    assert_spec_preimage(
        "vector 23",
        "5343502d50524f504f53414c2d56323a00000014676f762d70726f706f73616c2d636f6e74657874000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007",
        216,
        &proposal_id,
    );
}

/// §25.2 reference key `index` (0, 1 or 2).
fn reference_key_at(index: usize) -> P256SecretKey {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &unhex32(REFERENCE_KEYS[index].0))
}

/// `25-test-vectors.md` Vector 104: the V2 proposal ID over `anchor_seq` and
/// `expires_epoch`, the proposer's `"SCP-GOVERNANCE-PROPOSAL-V1:"` hash and
/// signature, and the voter's `"SCP-VOTE-V2:"` hash and signature.
#[test]
fn vector_104_proposal_id_and_votes() {
    const CONTEXT: &str = "ctx-2dd43cdeca7275f33b63f803002cf0b690c0afc37f34c088c4ec69fdced1d9bd";
    let action = GovernanceAction::AddMember {
        did: DID::from(ID_NEW_MEMBER),
        role: "member".to_owned(),
    };
    let proposer = Identifier::from_str(ID_PROPOSER).unwrap();
    let action_bytes = wire::encode_action(&action).unwrap();
    let proposer_key = reference_key_at(2);
    let proposer_leaf = wire::leaf_key_hash(&unhex(REFERENCE_KEYS[2].3).try_into().unwrap());
    let proposal = wire::ProposalPreimage {
        context_id: CONTEXT,
        proposer_did: &proposer,
        action: &action_bytes,
        anchor_seq: 4,
        expires_epoch: 7,
        leaf_key_hash: &proposer_leaf,
    };
    let proposal_id = proposal.proposal_id().unwrap();
    assert_eq!(
        hex::encode(proposal_id),
        "86b04a237725ab1593c3bc55ae95300a9a2f2d77d95dc32078e9990b58d959dc"
    );
    assert_spec_preimage(
        "vector 104 proposal",
        "5343502d50524f504f53414c2d56323a000000446374782d32646434336364656361373237356633336236336638303330303263663062363930633061666333376633346330383863346563363966646365643164396264000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007",
        264,
        &proposal_id,
    );

    assert_eq!(
        hex::encode(proposer_leaf),
        "ac06286bdde466b208a7eb68be811760a9cfe9d76b5cd7298d68a0b3a8e11a86"
    );
    let proposal_digest = proposal.digest().unwrap();
    assert_spec_preimage(
        "vector 104 governance proposal",
        "5343502d474f5645524e414e43452d50524f504f53414c2d56313a000000446374782d3264643433636465636137323735663333623633663830333030326366306236393063306166633337663334633038386334656336396664636564316439626486b04a237725ab1593c3bc55ae95300a9a2f2d77d95dc32078e9990b58d959dcac06286bdde466b208a7eb68be811760a9cfe9d76b5cd7298d68a0b3a8e11a86",
        163,
        &proposal_digest,
    );
    assert_eq!(
        hex::encode(proposal_digest),
        "fdc57694dec0c36e1f4e99e280c83051282feb15eca301e5fe94dd765190cd8e"
    );
    assert_eq!(
        hex::encode(sign_prehash_rfc6979(&proposer_key, &proposal_digest).unwrap()),
        "70a6112285e1df1ba24ef184a352b55f1e6527e4006cf64c45a3dd1f928afe6d0163106f31a642fab6107b546db45c04110e7b406b60277c8b63729a3db6e245"
    );

    let voter_key = reference_key_at(1);
    let voter_leaf = wire::leaf_key_hash(&unhex(REFERENCE_KEYS[1].3).try_into().unwrap());
    assert_eq!(
        hex::encode(voter_leaf),
        "77a8336abdcffcbd495ba0237415cad1eaad710505e61b3691c0227e2c158d63"
    );
    let vote_digest = wire::VotePreimage {
        context_id: CONTEXT,
        proposal_id: &proposal_id,
        vote: wire::VoteChoice::Approve,
        voter_did: &Identifier::from_str(ID_VOTER).unwrap(),
        leaf_key_hash: &voter_leaf,
        expires_epoch: 7,
    }
    .digest()
    .unwrap();
    assert_spec_preimage(
        "vector 104 vote",
        "5343502d564f54452d56323a000000446374782d3264643433636465636137323735663333623633663830333030326366306236393063306166633337663334633038386334656336396664636564316439626486b04a237725ab1593c3bc55ae95300a9a2f2d77d95dc32078e9990b58d959dc00000000387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b3461366177a8336abdcffcbd495ba0237415cad1eaad710505e61b3691c0227e2c158d630000000000000007",
        217,
        &vote_digest,
    );
    assert_eq!(
        hex::encode(vote_digest),
        "f1c1b1305b84fa3321ce06d05cb06ddea8c26e965b008e8c4bea5f5b29f205c7"
    );
    assert_eq!(
        hex::encode(sign_prehash_rfc6979(&voter_key, &vote_digest).unwrap()),
        "a8761d9e6fa9399b9148a940cbd07b381600f527f6cecd2c93be88501ef09b7824d7222023363a4309aca5f611344760592cbc27ff99d8afe22382fd3457a535"
    );
}

// ---------------------------------------------------------------------------
// §25.12 HPKE info strings
// ---------------------------------------------------------------------------

/// Vector 24 through the production sender-key builder. Vector 25's
/// access-key builder is private to `scp-runtime` and asserted in-module
/// (`spec_25_vector_25_access_key_hpke_info`).
#[test]
fn vector_24_sender_key_hpke_info() {
    let info = build_hpke_info("hpke-test-context", ID_HPKE_SENDER, 42);
    assert_eq!(info.len(), 106);
    assert_eq!(
        hex::encode(info),
        "7363702d73656e6465722d6b65792d76310000001168706b652d746573742d636f6e74657874000000387363703a6a783335616f6a726b70787532706a79376b367636626c70736f747a3569616b6d377975693274337263366c6d74686663627061000000000000002a"
    );
}

// ---------------------------------------------------------------------------
// §25.13 Identity link attestation signing
// ---------------------------------------------------------------------------

#[test]
fn vector_26_identity_link_attestation() {
    use scp_protocol::identity::attestation::{
        ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, VerificationMethod,
    };
    use scp_protocol::trust::attestation::RevocationStatus;
    use std::borrow::Cow;

    let issuer = DID::from(ID_ISSUER);
    let attestation = IdentityLinkAttestation {
        id: "att-001".to_owned(),
        attestation_type: Cow::Borrowed(ATTESTATION_TYPE_IDENTITY_LINK),
        issuer: issuer.clone(),
        subject: issuer,
        issued_at: 1_700_000_000,
        expires_at: None,
        claim: AttestationClaim::new("google.com".to_owned(), "alice@gmail.com".to_owned(), None),
        evidence: AttestationEvidence {
            method: VerificationMethod::Oauth,
            proof: r#"{"provider":"google.com","subject_id":"12345","verified_at":1700000000}"#
                .to_owned(),
            verified_at: 1_700_000_000,
            verifier_did: None,
        },
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    };

    let hash = attestation.canonical_signing_bytes().unwrap();
    assert_eq!(
        hex::encode(&hash),
        "7c30340a9e30605a1569b44e5f5bf9902b7b79246f9984c858c1d5b13a8bd66f"
    );
    assert_spec_preimage(
        "vector 26",
        "5343502d4944454e544954592d4c494e4b2d4154544553544154494f4e2d56313a000000076174742d3030310000000d6964656e746974795f6c696e6b000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000006553f1006e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d0000005083a8706c6174666f726daa676f6f676c652e636f6daf706c6174666f726d5f68616e646c65af616c69636540676d61696c2e636f6da96c696e6b5f74797065b073656c665f6174746573746174696f6e0000006e83a66d6574686f64a56f61757468a570726f6f66d9477b2270726f7669646572223a22676f6f676c652e636f6d222c227375626a6563745f6964223a223132333435222c2276657269666965645f6174223a313730303030303030307dab76657269666965645f6174ce6553f10000000007a6416374697665",
        430,
        &hash,
    );
    assert_reference_signature(
        "vector 26",
        &hash.try_into().unwrap(),
        "060e1ff0cd840e9fe7257d86f1702d15a19ae2fe26c78341903ec1e705ceeb2945b5917b8a8b400a4f3178267313f3573ab2556d4248bf6dc7bbe88ecd297318",
    );
}

// ---------------------------------------------------------------------------
// §25.15 Outlet interface offer ID
// ---------------------------------------------------------------------------

#[test]
fn vector_28_outlet_interface_offer_id() {
    let offer_id = InterfaceOffer::compute_offer_id(
        "source-ctx-01",
        "outlet-abc123",
        "target-ctx-02",
        1_700_000_000,
    );
    assert_eq!(
        hex::encode(offer_id),
        "ea9ce09b497405e8c160c8d0d57067c726092866f6d1ec541e8e6081a5328733"
    );
}

// ---------------------------------------------------------------------------
// §25.16 Attestation ID
// ---------------------------------------------------------------------------

#[test]
fn vector_29_attestation_id() {
    let attestation_id = IdentityLinkAttestation::compute_id(
        &DID::from(ID_ISSUER),
        "google.com",
        "alice@gmail.com",
        1_700_000_000,
    );
    assert_eq!(
        attestation_id,
        "e742f0c58ad19c527626b51608d3d8ef2a4093188fa98f1a70041f7b59044ce2"
    );
}

// ---------------------------------------------------------------------------
// §25.20 Trust attestation signing
// ---------------------------------------------------------------------------

fn vector_34_attestation() -> scp_protocol::trust::attestation::Attestation {
    use scp_protocol::trust::AttestationType;
    use scp_protocol::trust::attestation::{Attestation, RevocationStatus};

    // The claim's keys are inserted out of order on purpose: RFC 8785 sorts
    // them, so insertion order must not reach the preimage.
    Attestation {
        id: "att-trust-001".to_owned(),
        attestation_type: AttestationType::Endorsement,
        issuer: ID_ISSUER.into(),
        subject: ID_SUBJECT.into(),
        claim: serde_json::json!({"score": 42, "level": "gold"}),
        evidence: None,
        issued_at: 1_700_000_000,
        expires_at: None,
        renewal_interval: None,
        renewed_at: None,
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    }
}

#[test]
fn vector_34_trust_attestation_signature() {
    use scp_protocol::trust::attestation::canonical_attestation_bytes;

    let hash = canonical_attestation_bytes(&vector_34_attestation()).unwrap();
    assert_eq!(
        hex::encode(&hash),
        "1f9c8030daf165902bcae0a99e6120f0501ecaba7f182aad160ca89ec9d0f8fd"
    );
    assert_spec_preimage(
        "vector 34",
        "5343502d4154544553544154494f4e2d56313a0000000d6174742d74727573742d3030310004000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d6177356469336533703474610000001b7b226c6576656c223a22676f6c64222c2273636f7265223a34327d000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d000000006553f1006e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d00000007a6416374697665",
        276,
        &hash,
    );
    assert_reference_signature(
        "vector 34",
        &hash.try_into().unwrap(),
        "d095818e5e8218741043486f5c03756f7dd837d86fdc7933384247c86a6e216f769ae6de433bd71b4b51258d8b8133583707866b3a0b5976ffe2c1100e4fa944",
    );
}

/// Wiring test, not a §25 vector: the production `verify_attestation`
/// accepts a signature over the Vector 34 canonical hash. Production
/// attestation verification is still Ed25519 (rule B of the identity plan)
/// until slice S12 moves it to P-256, so this signs with the RFC 8032 §7.1
/// test-vector-1 Ed25519 key.
#[test]
fn trust_attestation_verify_round_trip_rule_b_ed25519() {
    use ed25519_dalek::Signer;
    use scp_clock::TestClock;
    use scp_protocol::trust::TrustError;
    use scp_protocol::trust::attestation::{
        ActiveKeyResolver, AttestationRevocationChecker, canonical_attestation_bytes,
        verify_attestation,
    };

    /// This vector carries no revocation list, so the list names nothing.
    struct EmptyRevocationList;
    impl AttestationRevocationChecker for EmptyRevocationList {
        fn check_revocation(&self, _id: &str, _issuer: &scp_did::DID) -> Option<u64> {
            None
        }
    }

    struct Resolver(Vec<u8>);
    impl ActiveKeyResolver for Resolver {
        fn resolve_active_key(&self, _did: &str) -> Result<Vec<u8>, TrustError> {
            Ok(self.0.clone())
        }
    }

    // Rule B: the RFC 8032 §7.1 test-vector-1 Ed25519 seed, which is also
    // the §25.2 P-256 reference seed 1.
    let rule_b_ed25519_key = ed25519_dalek::SigningKey::from_bytes(&unhex32(REFERENCE_KEYS[0].0));
    let resolver = Resolver(rule_b_ed25519_key.verifying_key().to_bytes().to_vec());

    let mut signed = vector_34_attestation();
    let hash = canonical_attestation_bytes(&signed).unwrap();
    signed.signature = rule_b_ed25519_key.sign(&hash).to_bytes().to_vec();
    let clock = TestClock::new(1_700_000_001);
    verify_attestation(&signed, &resolver, &clock, &EmptyRevocationList)
        .expect("signature must verify");

    let mut tampered = signed;
    tampered.subject = ID_ISSUER.into();
    assert!(
        verify_attestation(&tampered, &resolver, &clock, &EmptyRevocationList).is_err(),
        "a changed subject must invalidate the signature"
    );
}

// ---------------------------------------------------------------------------
// §25.23 KeyPackage attestation
// ---------------------------------------------------------------------------

/// §25.23 Vector 37, asserted over the spec bytes with primitives: the four
/// bound keys derive from their stated seeds, the ten-field preimage
/// (411 bytes) assembles from the stated fields, with the reference key's
/// compressed point as `active_key` and `0x01` as `active_key_algorithm`,
/// and the hash, the signature and the 445-byte `0xFF03` extension body
/// match the spec.
///
/// `scp-mls` asserts the same preimage, hash and body through
/// `LeafAttestation` (`leaf_attestation/tests.rs`,
/// `vector37_ten_field_matches`); this test pins the key derivations from
/// their seeds.
#[test]
fn vector37_keypackage_attestation() {
    let derived = |seed: u8| {
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
            .public_key()
            .to_uncompressed()
    };
    let leaf_signature_key = unhex(REFERENCE_KEYS[1].3);
    assert_eq!(
        hex::encode(&leaf_signature_key),
        "0423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da6"
    );
    let leaf_encryption_key = derived(0x33);
    let init_key = derived(0x11);
    let wrapping_key = derived(0x22);
    assert_eq!(
        hex::encode(leaf_encryption_key),
        "04bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550"
    );
    assert_eq!(
        hex::encode(init_key),
        "041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a"
    );
    assert_eq!(
        hex::encode(wrapping_key),
        "04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac3"
    );

    let mut fields = Vec::new();
    fields.extend_from_slice(&(ID_LEAF_ATTESTER.len() as u32).to_be_bytes());
    fields.extend_from_slice(ID_LEAF_ATTESTER.as_bytes());
    fields.extend_from_slice(&leaf_signature_key);
    fields.extend_from_slice(&leaf_encryption_key);
    fields.extend_from_slice(&init_key);
    fields.extend_from_slice(&wrapping_key);
    fields.extend_from_slice(&7u32.to_be_bytes());
    fields.extend_from_slice(b"#active");
    let active_key = reference_key().public_key().to_compressed();
    assert_eq!(hex::encode(active_key), REFERENCE_KEYS[0].2);
    fields.extend_from_slice(&active_key);
    fields.push(0x01);
    fields.extend_from_slice(&1_700_000_000u64.to_be_bytes());
    fields.extend_from_slice(&1_700_086_400u64.to_be_bytes());
    let mut preimage = b"SCP-KEYPACKAGE-ATTESTATION-V1:".to_vec();
    preimage.extend_from_slice(&fields);

    assert_eq!(preimage.len(), 411);
    assert_eq!(
        hex::encode(&preimage),
        "5343502d4b45595041434b4147452d4154544553544154494f4e2d56313a000000387363703a676f6d6a786c786a74346b6573623566676862367470796b727668737864647577776c6f337577676d7668326a686f71766a79710423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da604bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac30000000723616374697665033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f302701000000006553f1000000000065554280"
    );
    let hash = sha256(&preimage);
    assert_eq!(
        hex::encode(hash),
        "905f5919a0949568521c739c2c1eb0db86667fbcabf07b0e154fb60c7d6611fd"
    );
    assert_reference_signature(
        "vector 37",
        &hash,
        "07b4dd953e21ef014867b39e032cb3b6580239475da6f98692a8cb2445c8b4ed79639b807851d279256498ea4653122d38c2c4caa3bd6553cc9c4ad7c9b48418",
    );

    let signature = sign_prehash_rfc6979(&reference_key(), &hash).unwrap();
    let mut body = fields;
    body.extend_from_slice(&signature);
    assert_eq!(body.len(), 445);
    assert_eq!(
        hex::encode(body),
        "000000387363703a676f6d6a786c786a74346b6573623566676862367470796b727668737864647577776c6f337577676d7668326a686f71766a79710423702a648232f2d00713de9289753c2fbd4c4efa7e1e33905e3723a412b20aead0992a08064d996d9268dc511c7430f3a4e614871d4a888b52a8dbecb56d6da604bb9fe4749210aad657fb3937fa97a0d79c976c442c54176ccce88477e1b32f304661cb77defd365843a4d43584afc760fed0d9a889d9cb3dd155986b446f4550041f75a6a31cc4516a2eb0b28511c45160b976b44e8c31ec377b0c2cb67b05f0ad3195794c4fc38b105bd5f5e1239a3c73feb58bd815cbfd2fe049c084f7f88a8a04ff08966117691da4f3f0a3bbc4a63cab7193008d316127821b1e09b9e2aef925eaa5de2932cc294a2cc58f36e31a9a245f67404ad14d142d0e423901aa44cac30000000723616374697665033b1cac23f45cf1cdfdf0b32f8f777b99166c1b69649c2295b1517883d47f302701000000006553f100000000006555428007b4dd953e21ef014867b39e032cb3b6580239475da6f98692a8cb2445c8b4ed79639b807851d279256498ea4653122d38c2c4caa3bd6553cc9c4ad7c9b48418"
    );
}

// ---------------------------------------------------------------------------
// Push preimages and push routing IDs (§9.5.2, §9.18.2; §25.28 Vector 70)
// ---------------------------------------------------------------------------
//
// `scripts/gen-test-vectors-p256.py` computes these values from the §9.5.2
// tables outside the production builder, and §25.28 Vector 70 prints them.
// Each test checks the production bytes against both the golden hex and a
// layout the test assembles byte by byte. The registrant is the §25.1 sender
// fixture in its 56-byte `scp:` text form, the encoding §9.5.2 fixes, so the
// vectors stay valid when SCP-315 retypes the field. The bridge address is
// Vector 70c's.

const PUSH_TOKEN_HEX: &str = "0123456789abcdef";
const PUSH_TIMESTAMP: u64 = 1_700_000_000;
const PUSH_DEREGISTER_TIMESTAMP: u64 = 1_700_000_300;
const PUSH_RELAY_A: &str = "wss://relay.example";
const PUSH_RELAY_B: &str = "wss://relay.example/scp/v1";

const PUSH_REGISTER_A_HEX: &str = "5343502d505553482d52454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6101000000080123456789abcdef00000002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1ef6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725356e000000006553f100000000137773733a2f2f72656c61792e6578616d706c656e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
const PUSH_REGISTER_B_HEX: &str = "5343502d505553482d52454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6101000000080123456789abcdef00000002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1ef6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725356e000000006553f1000000001a7773733a2f2f72656c61792e6578616d706c652f7363702f76316e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
const PUSH_DEREGISTER_A_HEX: &str = "5343502d505553482d444552454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6102000000080123456789abcdef000000006553f22c000000137773733a2f2f72656c61792e6578616d706c656e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
const PUSH_DEREGISTER_B_HEX: &str = "5343502d505553482d444552454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6102000000080123456789abcdef000000006553f22c0000001a7773733a2f2f72656c61792e6578616d706c652f7363702f76316e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";
const PUSH_ROUTING_ID_A_HEX: &str =
    "b980a702c8f9cc2504a164bde90549a079621c8306fdf64d2c3adefd2739367a";
const PUSH_ROUTING_ID_B_HEX: &str =
    "b2f96d91d7b43038f18f9d1b686a5e033f8e07635e9baa819754d6a829942fcd";
const PUSH_BRIDGE_URL: &str = "wss://bridge.example.com/scp/v1";
const PUSH_BRIDGE_TARGET_HEX: &str =
    "94eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
const PUSH_REGISTER_BRIDGE_HEX: &str = "5343502d505553482d52454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6101000000080123456789abcdef00000002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1ef6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725356e000000006553f1000000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763194eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
const PUSH_DEREGISTER_BRIDGE_HEX: &str = "5343502d505553482d444552454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6102000000080123456789abcdef000000006553f22c0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763194eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
const PUSH_TIER3_PREIMAGE_HEX: &str = "7363702d707573682d6272696467653a7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763194eb996a4f3a053fe478587b4e2360352f1151a0698e660e1287953aeb57a34a";
const PUSH_TIER3_ROUTING_ID_HEX: &str =
    "c2dfbc3abb9778b00d92a9af594818575c37dc177f497877c955c3f0af3de703";
const PUSH_BRIDGE_RELAY_ROUTING_ID_HEX: &str =
    "e47cce36c946ac50a2ee3dbc40f0416d7012bf82344c8f24a756c0f62242eea1";

fn push_bridge_target() -> BridgeTarget {
    BridgeTarget::new(unhex(PUSH_BRIDGE_TARGET_HEX).try_into().unwrap()).unwrap()
}

fn push_routing_ids() -> [[u8; 32]; 2] {
    [
        sha256(b"SCP test vector push routing id 1"),
        sha256(b"SCP test vector push routing id 2"),
    ]
}

fn push_registration_fixture() -> PushRegistration {
    PushRegistration {
        registrant: DID::from(ID_SENDER),
        platform: PushPlatform::Apns,
        token: unhex(PUSH_TOKEN_HEX),
        routing_ids: push_routing_ids().to_vec(),
        timestamp: PUSH_TIMESTAMP,
        signature: [0; 64],
    }
}

fn push_deregistration_fixture() -> PushDeregistration {
    PushDeregistration {
        registrant: DID::from(ID_SENDER),
        platform: PushPlatform::Fcm,
        token: unhex(PUSH_TOKEN_HEX),
        timestamp: PUSH_DEREGISTER_TIMESTAMP,
        signature: [0; 64],
    }
}

/// Appends a 4-byte big-endian length and the bytes.
fn push_var(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The §9.5.2 `bridge_target` field: the target's 32 bytes, or
/// `SHA-256(0x00)` when absent.
fn push_target_bytes(target: Option<BridgeTarget>) -> [u8; 32] {
    target.map_or_else(|| sha256(&[0x00]), BridgeTarget::to_bytes)
}

/// The §9.5.2 `PushRegistration` table, assembled field by field.
fn push_register_layout(relay_url: &str, target: Option<BridgeTarget>) -> Vec<u8> {
    let mut out = b"SCP-PUSH-REGISTER-V1:".to_vec();
    assert_eq!(ID_SENDER.len(), 56);
    push_var(&mut out, ID_SENDER.as_bytes());
    out.push(0x01);
    push_var(&mut out, &unhex(PUSH_TOKEN_HEX));
    out.extend_from_slice(&2u32.to_be_bytes());
    for id in push_routing_ids() {
        out.extend_from_slice(&id);
    }
    out.extend_from_slice(&PUSH_TIMESTAMP.to_be_bytes());
    push_var(&mut out, relay_url.as_bytes());
    out.extend_from_slice(&push_target_bytes(target));
    out
}

/// The §9.5.2 `PushDeregistration` table, assembled field by field.
fn push_deregister_layout(relay_url: &str, target: Option<BridgeTarget>) -> Vec<u8> {
    let mut out = b"SCP-PUSH-DEREGISTER-V1:".to_vec();
    push_var(&mut out, ID_SENDER.as_bytes());
    out.push(0x02);
    push_var(&mut out, &unhex(PUSH_TOKEN_HEX));
    out.extend_from_slice(&PUSH_DEREGISTER_TIMESTAMP.to_be_bytes());
    push_var(&mut out, relay_url.as_bytes());
    out.extend_from_slice(&push_target_bytes(target));
    out
}

/// The [`PushRelay`] a golden is signed for: the tier 3 entry at `url` with
/// `target`, or the relay at `url` with no target.
fn push_relay(url: &str, target: Option<BridgeTarget>) -> PushRelay {
    target.map_or_else(
        || PushRelay::direct(url).unwrap(),
        |t| PushRelay::from(&RelayService::bridge(BridgeEndpoint::new(url).unwrap(), t)),
    )
}

#[test]
fn push_registration_signing_bytes_match_golden_vectors() {
    let reg = push_registration_fixture();
    for (url, target, golden) in [
        (PUSH_RELAY_A, None, PUSH_REGISTER_A_HEX),
        (PUSH_RELAY_B, None, PUSH_REGISTER_B_HEX),
        (
            PUSH_BRIDGE_URL,
            Some(push_bridge_target()),
            PUSH_REGISTER_BRIDGE_HEX,
        ),
    ] {
        let produced = push_registration_signing_bytes(&reg, &push_relay(url, target)).unwrap();
        assert_eq!(hex::encode(&produced), golden, "{url}: golden vector");
        assert_eq!(
            produced,
            push_register_layout(url, target),
            "{url}: §9.5.2 layout"
        );
    }
    assert_eq!(unhex(PUSH_REGISTER_A_HEX).len(), 225);
    assert_eq!(unhex(PUSH_REGISTER_B_HEX).len(), 232);
    assert_eq!(
        unhex(PUSH_REGISTER_A_HEX)[193..],
        ABSENT_BRIDGE_TARGET,
        "relay A ends with the absent sentinel"
    );
}

#[test]
fn push_deregistration_signing_bytes_match_golden_vectors() {
    let dereg = push_deregistration_fixture();
    for (url, target, golden) in [
        (PUSH_RELAY_A, None, PUSH_DEREGISTER_A_HEX),
        (PUSH_RELAY_B, None, PUSH_DEREGISTER_B_HEX),
        (
            PUSH_BRIDGE_URL,
            Some(push_bridge_target()),
            PUSH_DEREGISTER_BRIDGE_HEX,
        ),
    ] {
        let produced = push_deregistration_signing_bytes(&dereg, &push_relay(url, target)).unwrap();
        assert_eq!(hex::encode(&produced), golden, "{url}: golden vector");
        assert_eq!(
            produced,
            push_deregister_layout(url, target),
            "{url}: §9.5.2 layout"
        );
    }
    assert_eq!(unhex(PUSH_DEREGISTER_A_HEX).len(), 159);
    assert_eq!(unhex(PUSH_DEREGISTER_B_HEX).len(), 166);
}

#[test]
fn push_preimages_differ_across_relay_urls() {
    let reg = push_registration_fixture();
    assert_ne!(
        push_registration_signing_bytes(&reg, &push_relay(PUSH_RELAY_A, None)).unwrap(),
        push_registration_signing_bytes(&reg, &push_relay(PUSH_RELAY_B, None)).unwrap()
    );
    let dereg = push_deregistration_fixture();
    assert_ne!(
        push_deregistration_signing_bytes(&dereg, &push_relay(PUSH_RELAY_A, None)).unwrap(),
        push_deregistration_signing_bytes(&dereg, &push_relay(PUSH_RELAY_B, None)).unwrap()
    );
}

#[test]
fn push_preimages_are_equal_across_spellings_of_one_relay_url() {
    let reg = push_registration_fixture();
    assert_eq!(
        hex::encode(
            push_registration_signing_bytes(&reg, &push_relay("WSS://Relay.Example:443/", None))
                .unwrap()
        ),
        PUSH_REGISTER_A_HEX
    );
    let dereg = push_deregistration_fixture();
    assert_eq!(
        hex::encode(
            push_deregistration_signing_bytes(
                &dereg,
                &push_relay("WSS://Relay.Example:443/", None)
            )
            .unwrap()
        ),
        PUSH_DEREGISTER_A_HEX
    );
}

#[test]
fn push_registration_routing_id_matches_golden_vectors() {
    let a = push_registration_routing_id("WSS://Relay.Example:443/").unwrap();
    assert_eq!(a, push_registration_routing_id(PUSH_RELAY_A).unwrap());
    assert_eq!(hex::encode(a), PUSH_ROUTING_ID_A_HEX);
    assert_eq!(
        a,
        sha256(&[b"scp-push-registration".as_slice(), PUSH_RELAY_A.as_bytes()].concat())
    );
    assert_eq!(
        hex::encode(push_registration_routing_id(PUSH_RELAY_B).unwrap()),
        PUSH_ROUTING_ID_B_HEX
    );
}

/// §9.18.2 **Tier 3 push routing ID** over Vector 70c's bridge address, and the
/// bridge relay's own `"scp-push-registration"` ID, which differs from it.
#[test]
fn tier3_push_routing_id_matches_golden_vector() {
    let preimage = unhex(PUSH_TIER3_PREIMAGE_HEX);
    assert_eq!(preimage.len(), 79);
    assert_eq!(
        preimage,
        [
            b"scp-push-bridge:".as_slice(),
            PUSH_BRIDGE_URL.as_bytes(),
            &push_bridge_target().to_bytes(),
        ]
        .concat()
    );
    assert_eq!(hex::encode(sha256(&preimage)), PUSH_TIER3_ROUTING_ID_HEX);

    let bridge = RelayService::bridge(
        BridgeEndpoint::new(PUSH_BRIDGE_URL).unwrap(),
        push_bridge_target(),
    );
    assert_eq!(
        hex::encode(relay_service_push_routing_id(&bridge)),
        PUSH_TIER3_ROUTING_ID_HEX
    );
    assert_eq!(
        hex::encode(tier3_push_routing_id(
            &NodeUrl::new(PUSH_BRIDGE_URL).unwrap(),
            push_bridge_target()
        )),
        PUSH_TIER3_ROUTING_ID_HEX
    );
    let direct = RelayService::direct(NodeUrl::new(PUSH_BRIDGE_URL).unwrap());
    assert_eq!(
        hex::encode(relay_service_push_routing_id(&direct)),
        PUSH_BRIDGE_RELAY_ROUTING_ID_HEX
    );
    assert_eq!(
        hex::encode(push_registration_routing_id(PUSH_BRIDGE_URL).unwrap()),
        PUSH_BRIDGE_RELAY_ROUTING_ID_HEX
    );
}

// ---------------------------------------------------------------------------
// §25.31 Trust challenge vectors (§7.3.4, §7.3.4.6)
// ---------------------------------------------------------------------------

/// An identifier-scoped URI: `ID_DEFINER` followed by
/// `:capability:schema-validation/v1`.
const CHALLENGE_CAPABILITY_URI: &str =
    "scp:tfgiiao36zlseo2tzfoi32knfx6topped3qloxcsube5gdvfrqgq:capability:schema-validation/v1";
/// Vector 65 `definition_digest`.
const CHALLENGE_DEFINITION_DIGEST_HEX: &str =
    "1947de3173cb08e14fa71bd41bb256274ba2b62e0d0d9e73b83af1a971ee8f67";
/// Vector 61 `suite_digest`: SHA-256 of `T`, no prefix.
const CHALLENGE_SUITE_DIGEST_HEX: &str =
    "9cec9fc1c4c6a8a835e448fd94c33310692514aa51c4b52d2ba2d4a819f13cd8";
/// Vector 61 `D`.
const CHALLENGE_REQUEST_DIGEST_HEX: &str =
    "bf8a8adb49daf2eb0078296f1a4bd29a637b992aa1c795cf930a863978c0e7e2";
/// Vector 65 `Def`.
const VDEF_HEX: &str = "5343502d4341504142494c4954592d444546494e4954494f4e2d56313a000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f7631000000000100001f400000000200000e100000002d4669787475726520646566696e6974696f6e20666f72207370656320323520766563746f72732035392d36322e";
/// Vector 61 `T`.
const VT_HEX: &str = "0000000100000015736368656d612d76616c69646174696f6e2d3030310000001b7b22636f756e74223a332c226e616d65223a22776964676574227d00000006736368656d6100002710";
/// Vector 61 `R`.
const VR_HEX: &str = "5343502d4348414c4c454e47452d5245512d56313a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256274ba2b62e0d0d9e73b83af1a971ee8f670000000100000015736368656d612d76616c69646174696f6e2d3030310000001b7b22636f756e74223a332c226e616d65223a22776964676574227d00000006736368656d6100002710000000006553f10000000000655542800000000200000e1000001f400000000f746573742d636f6e746578742d3031000000387363703a7673726d736f626632757a656a73626461616733747877617561736a72706e7435776c6b756c6861686262667774646661617061000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461";
/// Vector 64 `P`, attempt 2.
const VP2_HEX: &str = "5343502d4348414c4c454e47452d524553502d56313a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20bf8a8adb49daf2eb0078296f1a4bd29a637b992aa1c795cf930a863978c0e7e2000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000020000000100000015736368656d612d76616c69646174696f6e2d3030310000001b7b22636f756e74223a332c226e616d65223a22776964676574227d";
/// Vector 62 attempt-1 response `P`.
const VP1_HEX: &str = "5343502d4348414c4c454e47452d524553502d56313a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20bf8a8adb49daf2eb0078296f1a4bd29a637b992aa1c795cf930a863978c0e7e2000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000010000000100000015736368656d612d76616c69646174696f6e2d303031000000117b226e616d65223a22776964676574227d";
/// Vector 62 `verification_id` preimage.
const VID60_HEX: &str = "000000387363703a7673726d736f626632757a656a73626461616733747877617561736a72706e7435776c6b756c6861686262667774646661617061000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f76310102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000001000000006553f358";
/// Vector 62 `R_v`.
const VRV60_HEX: &str = "5343502d4348414c4c454e47452d5645524946592d56313a9554fd256e3c6bb5ee6c73e1ca28e72ade44785bde24d84c17869cb1da667b77000000387363703a7673726d736f626632757a656a73626461616733747877617561736a72706e7435776c6b756c6861686262667774646661617061000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256274ba2b62e0d0d9e73b83af1a971ee8f679cec9fc1c4c6a8a835e448fd94c33310692514aa51c4b52d2ba2d4a819f13cd80102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000001e2d6a7768d281382acb3573e23ba9c76f58c07509c2f7727a151b589a687a1850000000200000e1000001f400000000100000000000000000100000000000000006553f1000000000065554280000000006553f3580000000065ca9a580000000f746573742d636f6e746578742d3031";
/// Vector 63 `verification_id` preimage.
const VID61_HEX: &str = "000000387363703a7673726d736f626632757a656a73626461616733747877617561736a72706e7435776c6b756c6861686262667774646661617061000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f76310102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20000000020000000065540168";
/// Vector 63 `R_v`.
const VRV61_HEX: &str = "5343502d4348414c4c454e47452d5645524946592d56313a5cec3cdef9ef548b71a346c713eead24381a8cac1e0d422e1a788cf524d99d63000000387363703a7673726d736f626632757a656a73626461616733747877617561736a72706e7435776c6b756c6861686262667774646661617061000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000587363703a7466676969616f33367a6c73656f32747a666f6933326b6e667836746f7070656433716c6f7863737562653567647666727167713a6361706162696c6974793a736368656d612d76616c69646174696f6e2f76311947de3173cb08e14fa71bd41bb256274ba2b62e0d0d9e73b83af1a971ee8f679cec9fc1c4c6a8a835e448fd94c33310692514aa51c4b52d2ba2d4a819f13cd80102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000002f6e06ef6438935719b8b784119b6f75e8095ea27ffdfb8c60efc1c88bddb49490000000200000e1000001f400000000101000027100000000100000001000000006553f100000000006555428000000000655401680000000065caa8680000000f746573742d636f6e746578742d3031";

fn challenge_vector_id() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i + 1).unwrap())
}

fn challenge_vector_request() -> ChallengeRequest {
    ChallengeRequest {
        challenge_id: challenge_vector_id(),
        capability_uri: CHALLENGE_CAPABILITY_URI.to_owned(),
        definition_digest: unhex32(CHALLENGE_DEFINITION_DIGEST_HEX),
        test_cases: vec![ChallengeCase {
            test_id: "schema-validation-001".to_owned(),
            input: serde_json::json!({"name": "widget", "count": 3}),
            category: "schema".to_owned(),
            weight: 10_000,
        }],
        created_at: 1_700_000_000,
        expires_at: 1_700_086_400,
        max_retries: 2,
        cooldown_secs: 3600,
        pass_threshold_bps: 8000,
        context_id: "test-context-01".to_owned(),
        verifier: DID(ID_VERIFIER.to_owned()),
        subject: DID(ID_SUBJECT.to_owned()),
        verifier_signature: Vec::new(),
    }
}

fn challenge_vector_response(attempt: u32, output: serde_json::Value) -> ChallengeResponse {
    ChallengeResponse {
        challenge_id: challenge_vector_id(),
        request_digest: unhex32(CHALLENGE_REQUEST_DIGEST_HEX),
        subject: DID(ID_SUBJECT.to_owned()),
        attempt,
        outputs: vec![TestOutput {
            test_id: "schema-validation-001".to_owned(),
            output,
        }],
        subject_signature: Vec::new(),
    }
}

/// The inputs and expected bytes of one verification-record vector.
struct VerificationVector<'a> {
    label: &'a str,
    attempt: u32,
    response_preimage_hex: &'a str,
    passed: bool,
    timestamp: u64,
    id_preimage_hex: &'a str,
    rv_hex: &'a str,
    dv_hex: &'a str,
}

/// Asserts one verification-record vector through the production encoders:
/// the `verification_id` preimage and value, `R_v` and `D_v`. Returns `R_v`.
fn assert_challenge_verification_vector(v: &VerificationVector<'_>) -> Vec<u8> {
    let VerificationVector {
        label,
        attempt,
        response_preimage_hex,
        passed,
        timestamp,
        id_preimage_hex,
        rv_hex,
        dv_hex,
    } = *v;
    let challenge_id = challenge_vector_id();
    let id_preimage = hex::decode(id_preimage_hex).unwrap();
    let verification_id = challenge_verification_id(
        ID_VERIFIER,
        ID_SUBJECT,
        CHALLENGE_CAPABILITY_URI,
        &challenge_id,
        attempt,
        timestamp,
    )
    .unwrap();
    assert_eq!(
        verification_id,
        sha256(&id_preimage),
        "{label}: verification_id"
    );
    let record = ChallengeVerification {
        verification_id,
        verifier: DID(ID_VERIFIER.to_owned()),
        subject: DID(ID_SUBJECT.to_owned()),
        capability_uri: CHALLENGE_CAPABILITY_URI.to_owned(),
        definition_digest: unhex32(CHALLENGE_DEFINITION_DIGEST_HEX),
        suite_digest: unhex32(CHALLENGE_SUITE_DIGEST_HEX),
        challenge_id,
        attempt,
        response_digest: sha256(&hex::decode(response_preimage_hex).unwrap()),
        max_retries: 2,
        cooldown_secs: 3600,
        pass_threshold_bps: 8000,
        min_category_cases: 1,
        passed,
        score: if passed { 10_000 } else { 0 },
        test_count: 1,
        pass_count: u32::from(passed),
        challenge_created_at: 1_700_000_000,
        challenge_expires_at: 1_700_086_400,
        timestamp,
        expires_at: timestamp + 7_776_000,
        context_id: "test-context-01".to_owned(),
        verifier_signature: Vec::new(),
    };
    let rv = canonical_challenge_verification_bytes(&record).unwrap();
    assert_eq!(rv.len(), 480, "{label}: R_v length");
    assert_eq!(hex::encode(&rv), rv_hex, "{label}: R_v");
    assert_eq!(
        hex::encode(challenge_verification_signing_digest(&record).unwrap()),
        dv_hex,
        "{label}: D_v"
    );
    assert_eq!(
        hex::encode(sha256(&rv)),
        dv_hex,
        "{label}: D_v = SHA-256(R_v)"
    );
    rv
}

#[test]
fn vector_65_capability_definition() {
    let definition = CapabilityDefinition {
        capability_uri: CHALLENGE_CAPABILITY_URI.to_owned(),
        min_cases: MinCases::Total(1),
        pass_threshold_bps: 8000,
        max_retries: 2,
        cooldown_secs: 3600,
        description: "Fixture definition for spec 25 vectors 59-62.".to_owned(),
    };
    let def = definition.canonical_bytes().unwrap();
    assert_eq!(def.len(), 187);
    assert_eq!(hex::encode(&def), VDEF_HEX);
    assert_eq!(
        hex::encode(definition.digest().unwrap()),
        CHALLENGE_DEFINITION_DIGEST_HEX
    );
    assert_eq!(hex::encode(sha256(&def)), CHALLENGE_DEFINITION_DIGEST_HEX);
}

#[test]
fn vector_61_challenge_request() {
    assert_eq!(
        CHALLENGE_CAPABILITY_URI,
        format!("{ID_DEFINER}:capability:schema-validation/v1")
    );
    let request = challenge_vector_request();
    let t = hex::decode(VT_HEX).unwrap();
    assert_eq!(t.len(), 74);
    assert_eq!(hex::encode(sha256(&t)), CHALLENGE_SUITE_DIGEST_HEX);
    assert_eq!(
        hex::encode(challenge_suite_digest(&request.test_cases).unwrap()),
        CHALLENGE_SUITE_DIGEST_HEX,
        "challenge_suite_digest"
    );
    let r = canonical_challenge_request_bytes(&request).unwrap();
    assert_eq!(r.len(), 418);
    assert_eq!(hex::encode(&r), VR_HEX, "R");
    // `R` embeds `T` verbatim and no byte of the expected output: `T` ends
    // at the last case's weight, and the next field is `created_at`.
    assert!(VR_HEX.contains(&format!("{VT_HEX}{:016x}", request.created_at)));
    let expected = ExpectedOutput::SchemaMatch {
        schema: serde_json::json!({"type": "object", "required": ["name", "count"]}),
    };
    let expected_jcs = hex::encode(
        scp_protocol::jcs::to_vec(&expected, scp_protocol::jcs::IntegerBound::Exact).unwrap(),
    );
    assert!(!VR_HEX.contains(&expected_jcs));
    assert_eq!(
        hex::encode(challenge_request_signing_digest(&request).unwrap()),
        CHALLENGE_REQUEST_DIGEST_HEX,
        "challenge_request_signing_digest"
    );
    assert_eq!(hex::encode(sha256(&r)), CHALLENGE_REQUEST_DIGEST_HEX);
}

#[test]
fn vector_64_challenge_response() {
    let request = challenge_vector_request();
    assert_eq!(
        challenge_request_signing_digest(&request).unwrap(),
        unhex32(CHALLENGE_REQUEST_DIGEST_HEX)
    );
    for (attempt, output, p_hex, d_r) in [
        (
            2,
            serde_json::json!({"count": 3, "name": "widget"}),
            VP2_HEX,
            "f6e06ef6438935719b8b784119b6f75e8095ea27ffdfb8c60efc1c88bddb4949",
        ),
        (
            1,
            serde_json::json!({"name": "widget"}),
            VP1_HEX,
            "e2d6a7768d281382acb3573e23ba9c76f58c07509c2f7727a151b589a687a185",
        ),
    ] {
        let response = challenge_vector_response(attempt, output);
        let p = canonical_challenge_response_bytes(&response).unwrap();
        assert_eq!(hex::encode(&p), p_hex, "attempt {attempt}: P");
        assert_eq!(
            hex::encode(challenge_response_signing_digest(&response).unwrap()),
            d_r,
            "attempt {attempt}: D_r"
        );
        assert_eq!(hex::encode(sha256(&p)), d_r);
    }
    assert_eq!(hex::decode(VP2_HEX).unwrap().len(), 210);
    assert_eq!(hex::decode(VP1_HEX).unwrap().len(), 200);
}

#[test]
fn vector_62_challenge_verification() {
    let rv = assert_challenge_verification_vector(&VerificationVector {
        label: "vector 62",
        attempt: 1,
        response_preimage_hex: VP1_HEX,
        passed: false,
        timestamp: 1_700_000_600,
        id_preimage_hex: VID60_HEX,
        rv_hex: VRV60_HEX,
        dv_hex: "b4c5366bb9a106b8819cb974e602a6490a9b1b3f862497a6def7764d5bfa162d",
    });
    assert_eq!(
        hex::encode(sha256(&hex::decode(VID60_HEX).unwrap())),
        "9554fd256e3c6bb5ee6c73e1ca28e72ade44785bde24d84c17869cb1da667b77"
    );
    assert_eq!(hex::decode(VID60_HEX).unwrap().len(), 256);
    assert!(!hex::encode(rv).contains(ABSENT_SENTINEL_HEX));
}

#[test]
fn vector_63_challenge_verification_passing_attempt() {
    let rv = assert_challenge_verification_vector(&VerificationVector {
        label: "vector 63",
        attempt: 2,
        response_preimage_hex: VP2_HEX,
        passed: true,
        timestamp: 1_700_004_200,
        id_preimage_hex: VID61_HEX,
        rv_hex: VRV61_HEX,
        dv_hex: "765bf9ca092df576175ae942aae2a0cc501fba5f899a96dbd065157f5e6c0fa3",
    });
    assert_eq!(
        hex::encode(sha256(&hex::decode(VID61_HEX).unwrap())),
        "5cec3cdef9ef548b71a346c713eead24381a8cac1e0d422e1a788cf524d99d63"
    );
    // The record has no optional field, so no absent-field sentinel appears.
    assert!(!hex::encode(rv).contains(ABSENT_SENTINEL_HEX));
}

// ---------------------------------------------------------------------------
// Cross-vector consistency
// ---------------------------------------------------------------------------

#[test]
fn domain_separators_are_all_unique() {
    // SHA-256 hash domain separators, used as the leading prefix of a hash
    // input. A prefix collision here would allow domain confusion.
    let hash_domains = [
        "SCP-INNER-ENVELOPE-V1:",
        "SCP-VOTE-V1:",
        "SCP-RESET-REQUEST-V2:",
        "SCP-PROPOSAL-V2:",
        "SCP-GOVERNANCE-PROPOSAL-V1:",
        "SCP-VOTE-V2:",
        "SCP-KEY-CONTINUITY-V1:",
        "SCP-PROPOSAL-V1:",
        "SCP-ATTESTATION-V1:",
        "SCP-PSEUDONYM-V1:",
        "SCP-OFFER-ID-V1:",
        "SCP-ATTESTATION-ID-V1:",
        "SCP-EVENT-V1:",
        "SCP-CHECKPOINT-V1:",
        "SCP-MIGRATION-V1:",
        "SCP-KEY-DESTRUCTION-V1:",
        "SCP-CHUNK-MSG-ID-V1:",
        "SCP-PRIVATE-LOG-V1:",
        "SCP-BROADCAST-ENVELOPE-V1:",
        "SCP-PARTICIPATION-V1:",
        "SCP-IDENTITY-LINK-ATTESTATION-V1:",
        "SCP-ACCESS-KEY-REQUEST-V1:",
        "SCP-OUTLET-REGISTRATION-V3:",
        "SCP-FORK-ID-V1:",
        "SCP-COMMIT-RANGE-REQ-V1:",
        "SCP-COMMIT-RANGE-RESP-V1:",
        "SCP-CONTEXT-SNAPSHOT-V1:",
        "SCP-CONTEXT-EXPORT-V1:",
        "SCP-CHALLENGE-REQ-V1:",
        "SCP-CHALLENGE-RESP-V1:",
        "SCP-CHALLENGE-VERIFY-V1:",
        "SCP-CAPABILITY-DEFINITION-V1:",
        "SCP-BRIDGE-REGISTER-V1:",
        "SCP-BLOCK-NOTIFICATION-V1:",
        "SCP-EPOCH-ADVANCE-V1:",
        "SCP-KEY-REQUEST-V1:",
        "SCP-DID-AUTH-V1:",
        "SCP-KEYPACKAGE-ATTESTATION-V1:",
        "SCP-PUSH-REGISTER-V1:",
        "SCP-PUSH-DEREGISTER-V1:",
        "SCP-NODE-URL-ID-V1:",
        "SCP-NODE-LIST-V1:",
        "SCP-SERVICE-RECORD-V1:",
    ];

    // HKDF/HMAC labels, used as info strings, salts, or trailing labels. A
    // prefix relation between two of them is structurally safe, but each
    // label must still be unique.
    let derivation_labels = [
        "scp-sender-key-v1",
        "scp-access-key-v1",
        "scp-private-state-v1",
        "scp-private-state-salt-v1",
        "scp-media-key-v1",
        "scp-pseudonym-secret-v1",
        "scp-participation-statement-v1",
        "scp-context-export-integrity-v1",
        "scp-psk-wrap-v1",
        "scp-test-attestation-v1:",
        "scp-pseudonym",
        "scp-pseudonym-v2",
        "scp-push-registration",
    ];

    let all: Vec<&str> = hash_domains
        .iter()
        .chain(&derivation_labels)
        .copied()
        .collect();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b, "domain separators must be unique");
        }
    }
    for (i, a) in hash_domains.iter().enumerate() {
        for b in &hash_domains[i + 1..] {
            assert!(
                !a.starts_with(b) && !b.starts_with(a),
                "no hash domain separator may prefix another: '{a}' vs '{b}'"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// §25.28 Vector 48: the service record (`03-identity.md` §3.10.13)
// ---------------------------------------------------------------------------
//
// The record's encoder, its decoder, its frame's signature check and its
// node-URL reader (`18-addressability-and-deployment.md` §18.2.1) against the
// bytes spec 25 prints. Every refusal below goes through
// `decode_service_record_frame`, the decoder a node's `scp:svc:` admission
// calls.

const V48_IDENTIFIER_HEX: &str = "ebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f";
const V48_ENTRIES_HEX: &str = "000000040000000b237363702d6e6f64652d31000000075343504e6f64650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d32000000075343504e6f64650000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f76310000001023707269766174652d73746174652d31000000144964656e746974795072697661746553746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d33000000075343504e6f6465000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363702f76313f726567696f6e3d6575";
const V48_PREIMAGE_HEX: &str = "5343502d534552564943452d5245434f52442d56313aebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f0000000000000004000000040000000b237363702d6e6f64652d31000000075343504e6f64650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d32000000075343504e6f64650000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f76310000001023707269766174652d73746174652d31000000144964656e746974795072697661746553746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d33000000075343504e6f6465000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363702f76313f726567696f6e3d6575";
const V48_CANONICAL_HASH_HEX: &str =
    "9a96ed34fe8929cd1f5f4f2ac2190400615a8a7716ea1241d88648f02c5aad13";
const V48_SIGNATURE_HEX: &str = "76a34c0b8224f54868ca513f0b27b0df03a4a3586a054627c27f874c60bc56f939a7a1a95d83633146830db0860aa1be0f24196302afe0b6b4b6b69c68349818";
/// The separator's 22 bytes, then the identifier's 32 and the sequence's 8.
const V48_SEPARATOR_LEN: usize = 22;
const V48_COUNT_AT: usize = 40;
/// `BE32(11) ‖ "#scp-node-1" ‖ BE32(7) ‖ "SCPNode" ‖ BE32(29) ‖ URL`.
const V48_ENTRY_0_END: usize = 44 + 4 + 11 + 4 + 7 + 4 + 29;

/// Vector 48's four entries, as spec 25 prints them.
fn vector_48_record() -> ServiceRecord {
    let entry = |id: &str, entry_type: &str, endpoint: &str| ServiceEntry {
        id: id.to_owned(),
        entry_type: entry_type.to_owned(),
        service_endpoint: endpoint.to_owned(),
    };
    ServiceRecord {
        identifier: Identifier::from_bytes(unhex32(V48_IDENTIFIER_HEX)),
        sequence: 4,
        entries: vec![
            entry("#scp-node-1", "SCPNode", "wss://node.example.com/scp/v1"),
            entry("#scp-node-2", "SCPNode", "wss://node2.example.com/scp/v1"),
            entry(
                "#private-state-1",
                "IdentityPrivateState",
                "wss://node.example.com/scp/v1",
            ),
            entry(
                "#scp-node-3",
                "SCPNode",
                "wss://node3.example.com/scp/v1?region=eu",
            ),
        ],
    }
}

/// The field bytes spec 25 prints: the preimage after its separator.
fn vector_48_fields() -> Vec<u8> {
    unhex(V48_PREIMAGE_HEX)[V48_SEPARATOR_LEN..].to_vec()
}

/// A frame over `fields` and Vector 48's printed signature.
fn vector_48_frame(fields: &[u8]) -> Vec<u8> {
    let mut value = fields.to_vec();
    value.extend_from_slice(&unhex(V48_SIGNATURE_HEX));
    join_frame(
        SERVICE_RECORD_FRAME_VERSION,
        &unhex32(V48_IDENTIFIER_HEX),
        &value,
    )
}

/// Spec 25 Vector 47a's commitment, the one next key Vector 41 commits to.
const V47A_COMMITMENT_HEX: &str =
    "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb";

/// Vector 41's log: root member 0 (§25.2's reference key) signs, in the raw
/// form, an inception listing it and `#active`, §25.2's secondary key, both
/// `Passkey`, committing to Vector 47a. Its identifier is Vector 48's.
fn vector_41_identity() -> Identity {
    let identity = incept_from(Inception {
        root: reference_key_at(0),
        active: unhex(REFERENCE_KEYS[1].2).try_into().unwrap(),
        host: None,
        commitment: unhex32(V47A_COMMITMENT_HEX),
        custody_type: CustodyType::Passkey,
    })
    .unwrap();
    assert_eq!(
        hex::encode(identity.identifier.as_bytes()),
        V48_IDENTIFIER_HEX
    );
    identity
}

/// `fields` with `extra` inserted at byte `at`.
fn vector_48_fields_with(at: usize, extra: &[u8]) -> Vec<u8> {
    let mut fields = vector_48_fields();
    fields.splice(at..at, extra.iter().copied());
    fields
}

/// `encode_service_record` over the four literal entries reproduces the
/// `entries` field, the 332-byte preimage and the canonical hash.
#[test]
fn vector_48_entries_preimage_and_hash() {
    let encoded = encode_service_record(&vector_48_record()).unwrap();
    assert_eq!(
        hex::encode(&encoded.fields()[V48_COUNT_AT..]),
        V48_ENTRIES_HEX,
        "entries field"
    );
    assert_eq!(hex::encode(encoded.signed_preimage()), V48_PREIMAGE_HEX);
    assert_eq!(
        hex::encode(encoded.signing_digest()),
        V48_CANONICAL_HASH_HEX
    );
    assert_spec_preimage(
        "vector_48",
        V48_PREIMAGE_HEX,
        332,
        &encoded.signing_digest(),
    );
}

/// The writer's join of Vector 48's record and printed signature, under the
/// chain Vector 41's own log holds, yields the printed frame. A reader's
/// decode and verify of that frame, under the state a resolution of the log
/// accepts, verifies under the key that state designates, §25.2's secondary
/// key (Vector 47b's point), and the state after the log rotates `#active`
/// away refuses it.
#[test]
fn vector_48_signature_verifies_under_the_designated_key() {
    let encoded = encode_service_record(&vector_48_record()).unwrap();
    let secondary = reference_key_at(1);
    assert_eq!(
        hex::encode(sign_prehash_rfc6979(&secondary, &encoded.signing_digest()).unwrap()),
        V48_SIGNATURE_HEX,
        "RFC 6979 under the secondary key"
    );
    let signature: [u8; 64] = unhex(V48_SIGNATURE_HEX).try_into().unwrap();
    let identity = vector_41_identity();
    let written =
        encode_service_record_frame(encoded, &signature, &identity.retained().unwrap()).unwrap();
    assert_eq!(
        written.frame(),
        vector_48_frame(&vector_48_fields()).as_slice()
    );
    assert_eq!(written.sequence(), 4);
    let frame = decode_service_record_frame(written.frame()).unwrap();
    let read = frame.verify(&identity.resolved().unwrap()).unwrap();
    assert_eq!(read.frame(), written.frame());
    assert_eq!(
        hex::encode(read.designated_key()),
        REFERENCE_KEYS[1].2,
        "the designated key"
    );
    assert_eq!(
        frame.verify(&identity.rotate(7).unwrap().resolved().unwrap()),
        Err(ServiceRecordVerifyError::Signature(
            P256Error::VerificationFailed
        ))
    );
}

/// The printed frame, decoded and verified under the designated key, reads
/// back the four literal entries, the identifier and sequence 4.
#[test]
fn vector_48_decoder_reparses_entries() {
    let frame = decode_service_record_frame(&vector_48_frame(&vector_48_fields())).unwrap();
    let read = frame
        .verify(&vector_41_identity().resolved().unwrap())
        .unwrap();
    let record = vector_48_record();
    assert_eq!(read.identifier(), record.identifier);
    assert_eq!(read.sequence(), 4);
    assert_eq!(read.entries(), record.entries.as_slice());
}

/// One byte after entry 3 is a byte past the last entry.
#[test]
fn vector_48_trailing_byte_refused() {
    let mut fields = vector_48_fields();
    fields.push(0);
    assert_eq!(
        decode_service_record_frame(&vector_48_frame(&fields)),
        Err(ServiceRecordDecodeError::TrailingBytes)
    );
}

/// A count of 5 over four entries leaves entry 4 unparsed; a count of 64,
/// within the cap, implies more bytes than remain; a count of 65 passes the
/// cap.
#[test]
fn vector_48_count_past_entries_refused() {
    for (count, refusal) in [
        (5u32, ServiceRecordDecodeError::EntryMalformed(4)),
        (64, ServiceRecordDecodeError::CountPastEnd(64)),
        (65, ServiceRecordDecodeError::TooManyEntries(65)),
    ] {
        let mut fields = vector_48_fields();
        fields[V48_COUNT_AT..V48_COUNT_AT + 4].copy_from_slice(&count.to_be_bytes());
        assert_eq!(
            decode_service_record_frame(&vector_48_frame(&fields)),
            Err(refusal),
            "count {count}"
        );
    }
}

/// The relay-era layout signed a 32-byte `bridgeTarget` and a length-prefixed
/// 33-byte `wrappingKey` after an `SCPRelay` entry's strings. After the last
/// entry either field is bytes past it; after entry 0 either field becomes
/// entry 1's first length or its first string, which does not parse.
#[test]
fn vector_48_relay_era_fields_refused() {
    let bridge_target = unhex(ABSENT_SENTINEL_HEX);
    let mut wrapping_key = 33u32.to_be_bytes().to_vec();
    wrapping_key.extend_from_slice(&unhex(REFERENCE_KEYS[1].2));
    let end = vector_48_fields().len();
    for (at, extra, refusal) in [
        (end, &bridge_target, ServiceRecordDecodeError::TrailingBytes),
        (end, &wrapping_key, ServiceRecordDecodeError::TrailingBytes),
        (
            V48_ENTRY_0_END,
            &bridge_target,
            ServiceRecordDecodeError::EntryMalformed(1),
        ),
        (
            V48_ENTRY_0_END,
            &wrapping_key,
            ServiceRecordDecodeError::EntryMalformed(1),
        ),
    ] {
        assert_eq!(
            decode_service_record_frame(&vector_48_frame(&vector_48_fields_with(at, extra))),
            Err(refusal),
            "{} bytes at {at}",
            extra.len()
        );
    }
}

/// §18.2.1 over the verified record: entries 0 and 1, in that order. Entry
/// 3's query gives it no canonical form, and entry 2 is not an `SCPNode`
/// entry.
#[test]
fn vector_48_node_urls_skip_entry_3() {
    let frame = decode_service_record_frame(&vector_48_frame(&vector_48_fields())).unwrap();
    let urls = frame
        .verify(&vector_41_identity().resolved().unwrap())
        .unwrap()
        .node_urls();
    let urls: Vec<&str> = urls.iter().map(NodeUrl::as_str).collect();
    assert_eq!(
        urls,
        [
            "wss://node.example.com/scp/v1",
            "wss://node2.example.com/scp/v1"
        ]
    );
}

// ---------------------------------------------------------------------------
// §25.27 Vector 49: the node-list record (`09-security-model.md` §9.6.3)
// ---------------------------------------------------------------------------

const V49_FRAME_HEX: &str = "06e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e120000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d23914fb428e02e1fb92841ce1c444c7673284586da5a82340dad99f01e81540bd136000000000000000100000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc088881bc913ea4221cf3b6779975b3afe732fb2634549dae0dbdca00f9fbf25289024a49ba51a266cdb9485d2d0ded52795793d20f70a99e5d2cdae3366c5cd4a0441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1559eea0ab0e5d6c5d955103ee7d6b8d12dc84565e291bd2df3448625f404c784492ab90a6c57970a30ac924ee2d75918d5164ec7eecff5f7e45b8c35799e2770000000020000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f763100000002142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd4003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca60753164151f72f2b449b5c97baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08286246442893b8c7a7da80a3ac77210f5a3c03e56521a4fbd1bf3f7c76f407883ea0f9a4f9c1fa62ba8ad54b588c0513dd4252a0e51a482948162d2e39fa9b65441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d239103c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db146a83153ac90374beb25f508cb1dfa43d5c388f7413d3b84ada32292ef98cb9215596aa89c858ae1f03925aaea373a4b0943bfeffd71c506ab5a3a99f40b052e";
const V49_NODE_LIST_DIGEST_HEX: &str =
    "0a5f2de1816c7e7bdd6f3dc0d8edb4303e7eda7f16cb114700b343a4275b4bca";
const V49_ROUTING_ID_HEX: &str = "20a606af25fb92cdd431ec5576c85215f9399a6f763b6fec8bff328fc7bcaad8";
const V101_GENESIS_HASH_HEX: &str =
    "e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12";

/// Vector 49's frame decodes through the public API to Vector 101's
/// `genesis_hash` and the printed `node_list_digest`, re-encodes to its
/// bytes, and classifies as a node list at `SHA-256("scp:nls:" ‖
/// genesis_hash)`, the printed routing id.
#[test]
fn vector_49_node_list_record() {
    let frame = unhex(V49_FRAME_HEX);
    let record = ReceivedNodeListRecord::decode_frame(&frame).unwrap();
    assert_eq!(record.genesis_hash(), &unhex32(V101_GENESIS_HASH_HEX));
    assert_eq!(record.node_list_digest(), unhex32(V49_NODE_LIST_DIGEST_HEX));
    assert_eq!(record.sequence(), 1);
    assert_eq!(record.encode_frame(), frame);
    let mut preimage = b"scp:nls:".to_vec();
    preimage.extend_from_slice(record.genesis_hash());
    let routing = unhex32(V49_ROUTING_ID_HEX);
    assert_eq!(sha256(&preimage), routing);
    assert_eq!(
        NodeRecordKind::NodeList.routing_id_for(record.genesis_hash()),
        routing
    );
    assert_eq!(
        classify_node_record(&routing, &frame),
        Some(NodeRecordKind::NodeList)
    );
}

/// Spec 25 Vector 148: the ten-field `"SCP-BROADCAST-ENVELOPE-V1:"` preimage
/// (`09-security-model.md` §9.5.2) through `broadcast_envelope_digest`.
#[test]
fn vector_148_broadcast_envelope_signature() {
    use scp_protocol::crypto::sender_keys::{SigningPayloadFields, broadcast_envelope_digest};

    let encrypted_content: Vec<u8> = (0x20..0x48).collect();
    let nonce: [u8; 12] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let digest = broadcast_envelope_digest(&SigningPayloadFields {
        version: 0x0100,
        context_id: "ctx:broadcast-vector",
        author_did: ID_ISSUER,
        sequence: 7,
        key_epoch: 2,
        timestamp: 1_700_000_000_000,
        nonce: &nonce,
        encrypted_content: &encrypted_content,
        provenance: None,
    })
    .unwrap();
    assert_eq!(
        hex::encode(digest.as_bytes()),
        "57eb4d8046621b946c80f166265a244a905eb11b27e600f6ac0d7cf36de16e05"
    );
    assert_spec_preimage(
        "vector 148",
        "5343502d42524f4144434153542d454e56454c4f50452d56313a0100000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000723616374697665000000000000000700000000000000020000018bcfe56800000102030405060708090a0b5f383a6d28ddb122a6588dd244ff7400aa94b869fe217b06a0a90930d762de2f6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        223,
        digest.as_bytes(),
    );
    assert_reference_signature(
        "vector 148",
        digest.as_bytes(),
        "13bccf1be56b030592c4f69e0016504d3b317372e8e0e878b37f519170b9adba7ce476df7c24f8be7c22f9706a6bd2222a364bd7eebc4478ab9d5323dbdd1bc1",
    );
}

/// Spec 25 Vectors 151 and 152: the six-field
/// `"SCP-BROADCAST-EPOCH-ADVANCE-V1:"` preimage (`05-contexts.md` §5.14.8)
/// through `broadcast_epoch_advance_digest`, with a `drop_event` and with
/// the bare absent sentinel in its place.
#[test]
fn vector_151_152_broadcast_epoch_advance_signature() {
    use scp_protocol::crypto::sender_keys::broadcast_arm::{
        BroadcastEpochAdvanceFields, broadcast_epoch_advance_digest,
    };

    let drop_event = sha256(b"SCP test vector drop_event");
    let with_drop = BroadcastEpochAdvanceFields {
        context_id: "ctx:broadcast-vector",
        author_did: ID_ISSUER,
        epoch: 3,
        bound_epoch: 5,
        last_sequence: 41,
        drop_event: Some(&drop_event),
    };
    let at_rotation = broadcast_epoch_advance_digest(&with_drop).unwrap();
    assert_eq!(
        hex::encode(at_rotation.as_bytes()),
        "6531bee74be5e17fe537b501ae32cbe3833dae4f9ab5187f2a10f0fa1156b079"
    );
    assert_spec_preimage(
        "vector 151",
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000000000000300000000000000050000000000000029eb5434dcbb38a1fce589bab8c25184d834c2d0a4fa283e0fa02470bf15ca708c",
        171,
        at_rotation.as_bytes(),
    );
    assert_reference_signature(
        "vector 151",
        at_rotation.as_bytes(),
        "2bdc4380915e39917f79a98b579c8a8d485f25277685b9587214bdbb902498fe6eee9a87f5a688aba147bff94a82a449a318a2afd2e487e70bc2b90d106235fe",
    );
    let without = broadcast_epoch_advance_digest(&BroadcastEpochAdvanceFields {
        drop_event: None,
        ..with_drop
    })
    .unwrap();
    assert_eq!(
        hex::encode(without.as_bytes()),
        "be5b84e97e043ea5c75bc73c5ef918627d144aed3e9ddf8ece3859590527db62"
    );
    assert_spec_preimage(
        "vector 152",
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000000000003000000000000000500000000000000296e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        171,
        without.as_bytes(),
    );
    assert_reference_signature(
        "vector 152",
        without.as_bytes(),
        "3839e67102389e3882cb073e2d24850568913a26bcc5f9fa8327886628ddd4be7dfffd4ceac74be55b19754f09afdbd8998bc4763ce4734d1dc620a90d2a4a65",
    );
}

/// Spec 25 Vector 149: the six-field `"SCP-KEY-DESTRUCTION-V1:"` preimage
/// (`09-security-model.md` §9.5.2), with and without a platform proof,
/// through `PublishableKeyDestructionAttestation::signing_digest`.
#[test]
fn vector_149_key_destruction_signature() {
    use scp_protocol::context::memory_scope::{
        DestructionMethod, PlatformAttestation, PublishableKeyDestructionAttestation,
    };

    let key_state_head = sha256(b"SCP test vector key_state_head");
    let record = |method, platform_attestation| {
        PublishableKeyDestructionAttestation::new(
            "ctx:destroyed".to_owned(),
            ID_SUBJECT.to_owned(),
            1_700_000_000,
            key_state_head,
            platform_attestation,
            method,
            Vec::new(),
        )
        .signing_digest()
        .unwrap()
    };
    let present = record(
        DestructionMethod::HardwareBacked,
        Some(PlatformAttestation {
            attestation_data: vec![0xCD; 16],
            platform: "android-keystore".to_owned(),
        }),
    );
    assert_eq!(
        hex::encode(present.as_bytes()),
        "b0e5b4e2bb3833fd873102fb404747ee15a179a05cc0d6ff602bc465892dd458"
    );
    assert_spec_preimage(
        "vector 149",
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a361010000002400000010616e64726f69642d6b657973746f7265cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        181,
        present.as_bytes(),
    );
    assert_reference_signature(
        "vector 149",
        present.as_bytes(),
        "fc9547346767dfe655b6e5040b7a826bfbcbbdfdaaefe6251aab9e0fc0fb771c312d20dea9ead1326b97f4a977dfe867097ec4dd8dcd40f1911ffc2500227884",
    );

    let absent = record(DestructionMethod::SoftwareOnly, None);
    assert_eq!(
        hex::encode(absent.as_bytes()),
        "a2dad99e62fae0a8d43e3d24207060945930176d1bb4116895351517013b35a1"
    );
    assert_spec_preimage(
        "vector 149 absent",
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a36100000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        177,
        absent.as_bytes(),
    );
    assert_reference_signature(
        "vector 149 absent",
        absent.as_bytes(),
        "149b719da7b9ad6d1ccbed6a0bc6fac19bf2ff7ca991f81750d032478811d5860cc093a186c29f8ee93b78fb7080af82978cc932c94b926294c9e26c38f33a0d",
    );
}

// ---------------------------------------------------------------------------
// §25.43 Post-quantum primitive vectors
// ---------------------------------------------------------------------------

/// Vector 155: `wrapping_key_id` of Vector 154's `pkRm`,
/// `SHA-256("SCP-WRAPPING-KEY-ID-V1:" ‖ BE16(0x0051) ‖ public_key)` over the
/// 1,665-byte key (`09-security-model.md` §9.5). The production function and
/// the printed preimage head hashed with `pkRm` give the printed value.
#[test]
fn vector_155_wrapping_key_id() {
    use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
    use scp_crypto::mlkem1024p384::testing::{PK_RM, hex_bytes};
    use scp_protocol::crypto::hpke::mlkem1024p384::{WrappingKeyId, wrapping_key_id};

    const PREIMAGE_HEAD: &str = "5343502d5752415050494e472d4b45592d49442d56313a0051";
    const EXPECTED: &str = "a5aed69afdd344a7493191fd396ab7558124393ba2e760700e898db6e77b294a";

    let pk_rm = hex_bytes(PK_RM).unwrap();
    let key = MlKem1024P384PublicKey::from_bytes(&pk_rm).unwrap();
    let id = wrapping_key_id(&key);
    assert_eq!(hex::encode(id.as_bytes()), EXPECTED);

    let mut preimage = hex::decode(PREIMAGE_HEAD).unwrap();
    preimage.extend_from_slice(&pk_rm);
    assert_eq!(preimage.len(), 1690);
    let digest: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(id, WrappingKeyId::from_bytes(digest));
}
