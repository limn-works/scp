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
//! A composite signature is hedged (§9.5), so no signer reproduces a printed
//! one: each test reads the signature field from the §25.1 fixture
//! `tests/conformance/vectors/composite_signatures.json`, asserts the
//! printed SHA-256 of the field and the printed P-384 part, verifies it over
//! the printed preimage under its key and context string, and refuses it
//! under every other context string.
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

use scp_crypto::SignatureContext;
use scp_crypto::composite::{
    CompositePublicKey, CompositeSigningKey, MLDSA87_SIGNATURE_LEN, PUBLIC_KEY_LEN, verify,
};
use scp_crypto::p256::{P256SecretKey, SeedLabel};
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{
    ABSENT_BRIDGE_TARGET, BridgeEndpoint, BridgeTarget, DID, Identifier, NodeUrl, RelayService,
    SigningKeyId,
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
use scp_protocol::test_kel::{Identity, incept};
use scp_protocol::trust::capability_definition::CapabilityDefinition;
use scp_protocol::trust::capability_registry::MinCases;
use scp_protocol::trust::challenge::{
    ChallengeCase, ChallengeRequest, ChallengeResponse, ChallengeVerification, ExpectedOutput,
    TestOutput, canonical_challenge_request_bytes, canonical_challenge_response_bytes,
    canonical_challenge_verification_bytes, challenge_request_signing_digest,
    challenge_response_signing_digest, challenge_suite_digest, challenge_verification_id,
    challenge_verification_signing_digest,
};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// §25.2 Reference key material
// ---------------------------------------------------------------------------

/// The §25.2 seed-to-scalar label.
const TEST_VECTOR_KEY_LABEL: &[u8] = b"SCP-TEST-VECTOR-KEY-V1";

/// §25.2 reference seeds, and the P-256 scalars and public keys derived from
/// them for the Web Push VAPID token (§25.30), in that order per key.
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

/// §25.2 reference composite key `index` (1, 2 or 3): the composite key of
/// reference seed `index` (§9.5 "Keys from seeds").
fn reference_composite(index: usize) -> CompositeSigningKey {
    CompositeSeed::from_bytes(&Zeroizing::new(unhex32(REFERENCE_KEYS[index - 1].0)))
        .unwrap()
        .signing_key()
        .unwrap()
}

/// The §25.1 composite signature fixture, the file the generator writes.
const SIGNATURE_FIXTURE: &str =
    include_str!("../../../tests/conformance/vectors/composite_signatures.json");

/// The fixture's 4,732-byte signature field `label`.
fn fixture_signature(label: &str) -> ScpSignature {
    let fixture: serde_json::Value = serde_json::from_str(SIGNATURE_FIXTURE).unwrap();
    let field = fixture["signatures"][label]
        .as_str()
        .unwrap_or_else(|| panic!("the fixture has no entry {label}"));
    ScpSignature::decode(&unhex(field)).unwrap()
}

/// One composite signature spec 25 prints: its fixture entry, the DER of its
/// P-384 part, and the SHA-256 of its 4,732-byte field.
struct PrintedSignature<'a> {
    label: &'a str,
    der: &'a str,
    field_sha256: &'a str,
}

/// Every §9.5 context string.
const ALL_CONTEXTS: [SignatureContext; 7] = [
    SignatureContext::MlsSignContent,
    SignatureContext::Leaf,
    SignatureContext::Root,
    SignatureContext::Active,
    SignatureContext::Host,
    SignatureContext::Participation,
    SignatureContext::Recovery,
];

/// §25.17 step 5 for one printed signature: the fixture's field hashes to
/// the printed SHA-256 and carries the printed P-384 part, its composite
/// signature verifies over `message` under `key` and `context`, and it
/// verifies under no other context string and over no changed message.
/// Returns the field.
fn assert_printed_signature(
    printed: &PrintedSignature<'_>,
    key: &CompositePublicKey,
    message: &[u8],
    context: SignatureContext,
) -> ScpSignature {
    let PrintedSignature {
        label,
        der,
        field_sha256,
    } = *printed;
    let field = fixture_signature(label);
    assert_eq!(
        hex::encode(sha256(field.as_bytes())),
        field_sha256,
        "{label}: SHA-256 of the signature field"
    );
    let signature = field.signature();
    assert_eq!(
        hex::encode(&signature[MLDSA87_SIGNATURE_LEN..]),
        der,
        "{label}: P-384 part"
    );
    verify(key, message, context, signature)
        .unwrap_or_else(|e| panic!("{label}: the signature does not verify: {e}"));
    for other in ALL_CONTEXTS.into_iter().filter(|c| *c != context) {
        assert!(
            verify(key, message, other, signature).is_err(),
            "{label}: the signature verifies under {other:?}"
        );
    }
    let mut changed = message.to_vec();
    changed[0] ^= 0x01;
    assert!(
        verify(key, &changed, context, signature).is_err(),
        "{label}: the signature verifies over a changed message"
    );
    field
}

/// [`assert_printed_signature`] under `SCP-ACTIVE-SIGNATURE-V1`, the context
/// of every `#active` signature spec 25 prints.
fn assert_active_signature(
    printed: &PrintedSignature<'_>,
    key: &CompositePublicKey,
    message: &[u8],
) -> ScpSignature {
    assert_printed_signature(printed, key, message, SignatureContext::Active)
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

/// §25.2's three composite reference keys, in seed order: the SHA-256 of the
/// 2,689-byte public key, its 97-byte P-384 part, and its `key_id`.
const COMPOSITE_REFERENCE_KEYS: [(&str, &str, &str); 3] = [
    (
        "4921c9a05fceac15b58f5ad0379e12918117f95fdc376fa19510ff761991f87f",
        "044960985ffe04a843ce7befae0e0b2f26b61e47b08fed2a05e6f1046892fedebc3fca8fbe065607bc704a202c586a4ec67016352d75adeddb8b60e6356514d90c175eca6f11422ac976b7d664629323d60f82588445515372f3c1a3007e3ede87",
        "6fbe49e22aa877ea0699ff25661cfc165932069d09b4ddb299d968e51db4d973",
    ),
    (
        "ea05e282051a076c34605c5ca927b66b4190ce8577f2179ebbd98a280a693b95",
        "0475aa2c853bbdab95d8c2a5204bd5770511c33c535caf1f76776a15cc6becfb0af3c76423663190753c177eca3445fdd0e1ad8660c57ba2e7635c04e5c248093ec087f899f6d42085ee14a8c11fcc2f9bc6a154b06eb20329d86cdd1fd9535de0",
        "fdf8d597e9dd9d91e69d22c7fc1d83606b840403b8e125fc5c828aa574d7711a",
    ),
    (
        "284cd50735cedcf5c0f2a0350e9e44a7b13b33fbf43b7982b4b34ef3614a27d0",
        "04934285514d31db412e4f63a1486719b8ce829dfa0cd4a41fc55da0eb6f973a158b9205b0115b6a0f9c6402b4462e2ccee96552425008b13699b818eb171db9a1f16c755ed8e6770e670d6251cdfd07dada55d03a0c6ae0030579876e2737a283",
        "118cff1f7a7fec1c3b65b01f81b724f532f9199554bb12a58abda201680a70fb",
    ),
];

/// §25.2: each reference seed derives the composite key spec 25 prints.
#[test]
fn vector_0_composite_reference_keys_derive_from_seeds() {
    for (index, (public_sha256, p384_point, key_id)) in (1..).zip(COMPOSITE_REFERENCE_KEYS) {
        let public = reference_composite(index).public_key();
        let bytes = public.as_bytes();
        assert_eq!(
            bytes.len(),
            PUBLIC_KEY_LEN,
            "key {index}: public key length"
        );
        assert_eq!(
            hex::encode(sha256(bytes)),
            public_sha256,
            "key {index}: public key SHA-256"
        );
        assert_eq!(
            hex::encode(&bytes[2592..]),
            p384_point,
            "key {index}: P-384 part"
        );
        assert_eq!(
            hex::encode(public.key_id().as_bytes()),
            key_id,
            "key {index}: key_id"
        );
    }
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

/// Vector 5's printed preimage, which the reference composite key signs.
const V5_PREIMAGE_HEX: &str = "5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d0000000723616374697665";
/// Vector 6's printed preimage, which the reference composite key signs.
const V6_PREIMAGE_HEX: &str = "5343502d494e4e45522d454e56454c4f50452d56313a0100000000000f746573742d636f6e746578742d3031000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c61000000000000000100000000000000000000000000000000000000006553f10000000020b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde900000020abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567890000000723616374697665";
/// Vector 7's printed preimage, which the reference composite key signs.
const V7_PREIMAGE_HEX: &str = "5343502d564f54452d56313a0102030405060708091011121314151617181920212223242526272829303132000000387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b346136610000000922417070726f766522000000006553f100";
/// Vector 8's printed preimage, which the reference composite key signs.
const V8_PREIMAGE_HEX: &str = "5343502d52455345542d524551554553542d56323a0000001173796e632d746573742d636f6e74657874000000387363703a7566766561646a6779677770756a66656e7365337a3665366a777468786d756732366f777668726a6e767a64666a6b6a72713571000000000000002a000000000000000300000000000000079359dcb9b37147e0c119e478f4d8b8c475c4fa31243e94027ca1077b1e71e8cbfb1e9bac7f42f1a3fe85d081ae5c5f32f1fc95ca63cb90b64fb2c5dd10c4748c00000019657874656e646564206f66666c696e6520283820646179732901020304050607080910111213141516000000006553f100";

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
    assert_spec_preimage("vector 5", V5_PREIMAGE_HEX, 219, &hash);
    assert_active_signature(
        &PrintedSignature {
            label: "vector_5",
            der: "306402303024ed46834e01a6ee13716d38f8e3dab29cfb8ad0003bd3b5ac5eb0fc2f3da4af21ab5a639999ac20518c463d124fa202304d58890649d5186a5dd6a310e3e7e9d7da5926d7a6099c5c9ccfaf1d49dd2bad171f0b6d89bcd8093c9e3074e6839b53",
            field_sha256: "d33673c6d85522c1ed229f8e82f8388e7a08d06903065c805f55ffd0240157be",
        },
        &reference_composite(1).public_key(),
        &unhex(V5_PREIMAGE_HEX),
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
    assert_spec_preimage("vector 6", V6_PREIMAGE_HEX, 219, &hash);
    assert_active_signature(
        &PrintedSignature {
            label: "vector_6",
            der: "3065023100f3cc6c0bf72fadc44ec72b4d3ccdea245a0730c672a666892e2263be7726696b831c846f59508ea0f3be0029130f2fbe02305d98e11b8e2c7e1575e3fb7150898c5adfa779ae8889d70dbcc5a8a99c2a63b68ab7d30e44c0659ec43d190e250ec8e0",
            field_sha256: "3f2e41c31eb4098ba7de6998b7fe4a568a67fa89adfcafc8319f58984de3449f",
        },
        &reference_composite(1).public_key(),
        &unhex(V6_PREIMAGE_HEX),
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
    assert_spec_preimage("vector 7", V7_PREIMAGE_HEX, 125, &hash);
    assert_active_signature(
        &PrintedSignature {
            label: "vector_7",
            der: "30640230799211285fec7c3d71b3ed718ee6eab8ffd0c7166c10ff682f0e6d87b7579274681854e86f5d3b3c8bfab22ef286c6fd0230693e98f58cf62bbd2a9959a3f32405c4d453ef11baedf04ffb0f04e2b90c2d4e7c0f845229e073517b4452e1c4f919b1",
            field_sha256: "c2a478110e6185965483887a7f20175389c9798e3684c9b4cabb3f2baf55ceb3",
        },
        &reference_composite(1).public_key(),
        &unhex(V7_PREIMAGE_HEX),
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
    assert_spec_preimage("vector 8", V8_PREIMAGE_HEX, 243, &hash);
    assert_active_signature(
        &PrintedSignature {
            label: "vector_8",
            der: "3065023100dadb6fd0906563a86bcece6be56161d636d3f12ecc9121de3dfed8a9fcb5d559f103b54d92a82ee3b79503a940c2be0002307c101fb3fe60ff473949a9b05fc8c144a70c872ff8c1fb53a2f075b0f322b9e88e98b6cd671330b790b37393ac99f8fe",
            field_sha256: "5732c9d1a666b7e26054570f08b5e020eb1ac30f01d8ce486eb29314cedae941",
        },
        &reference_composite(1).public_key(),
        &unhex(V8_PREIMAGE_HEX),
    );
    // Each field the preimage covers changes the preimage, so the printed
    // signature covers every field.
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
    for (i, changed) in changed.iter().enumerate() {
        assert_ne!(changed.digest().unwrap(), hash, "field {}", i + 1);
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

/// The composite leaf key a 32-byte `seed` derives (§9.5 "Keys from seeds").
fn composite_leaf_key(seed: &str) -> CompositeSigningKey {
    let seed = Zeroizing::new(unhex32(seed));
    CompositeSeed::from_bytes(&seed)
        .unwrap()
        .signing_key()
        .unwrap()
}

/// Asserts that `key` signs `preimage` whole under `SCP-LEAF-SIGNATURE-V1`,
/// and that a signature over its SHA-256 `digest` does not verify as one
/// over the preimage (§9.5.1).
fn assert_leaf_signs_whole_preimage(key: &CompositeSigningKey, preimage: &[u8], digest: &[u8; 32]) {
    let public = key.public_key();
    let signature = key.sign(preimage, SignatureContext::Leaf).unwrap();
    verify(
        &public,
        preimage,
        SignatureContext::Leaf,
        signature.as_bytes(),
    )
    .unwrap();
    let over_hash = key.sign(digest, SignatureContext::Leaf).unwrap();
    assert!(
        verify(
            &public,
            preimage,
            SignatureContext::Leaf,
            over_hash.as_bytes()
        )
        .is_err()
    );
}

/// `25-test-vectors.md` Vector 104: the V2 proposal ID over `anchor_seq` and
/// `expires_epoch`, the proposer's `"SCP-GOVERNANCE-PROPOSAL-V1:"` preimage,
/// hash and printed leaf signature, and the voter's `"SCP-VOTE-V2:"`
/// preimage, hash and printed leaf signature. The proposer's leaf key is
/// Vector 37's leaf `signature_key` and the voter's is Vector 158's; each
/// signs the whole preimage under `SCP-LEAF-SIGNATURE-V1` (§9.5.1).
#[test]
fn vector_104_proposal_id_and_votes() {
    const CONTEXT: &str = "ctx-b33272f9d742fdf0932297caa2d91329a81a994e060b3add28b1f36773402ba8";
    let action = GovernanceAction::AddMember {
        did: DID::from(ID_NEW_MEMBER),
        role: "member".to_owned(),
    };
    let proposer = Identifier::from_str(ID_PROPOSER).unwrap();
    let action_bytes = wire::encode_action(&action).unwrap();
    // The proposer's leaf key is Vector 37's leaf `signature_key`.
    let proposer_key = composite_leaf_key(&"44".repeat(32));
    let proposer_leaf = wire::leaf_key_hash(proposer_key.public_key().as_bytes());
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
        "ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1a"
    );
    assert_spec_preimage(
        "vector 104 proposal",
        "5343502d50524f504f53414c2d56323a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465303630623361646432386231663336373733343032626138000000387363703a666c726b66677936656872776a3335617935377033366c64666661726c636d68326d6a37736d7237726175797670726579716661000000607b224164644d656d626572223a7b22646964223a227363703a796b637a3378336479636e7463366c6b787a6265336e697876643777356333377269616f776c6832366c637a646e6335766d6a61222c22726f6c65223a226d656d626572227d7d00000000000000040000000000000007",
        264,
        &proposal_id,
    );

    assert_eq!(
        hex::encode(proposer_leaf),
        "b9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3"
    );
    let proposal_digest = proposal.digest().unwrap();
    let proposal_preimage = proposal.signed_preimage().unwrap();
    assert_spec_preimage(
        "vector 104 governance proposal",
        "5343502d474f5645524e414e43452d50524f504f53414c2d56313a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465303630623361646432386231663336373733343032626138ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1ab9cc25fcd33dab30b8bc227bbcf82334d74e68e90918291e4216b9310c005ae3",
        163,
        &proposal_digest,
    );
    assert_eq!(
        hex::encode(proposal_digest),
        "a51a1e6a12633085aceb03e63908bf6cfea14a0e8f9519aa3e8fada16e7c65c9"
    );
    assert_leaf_signs_whole_preimage(
        &proposer_key,
        proposal_preimage.as_bytes(),
        &proposal_digest,
    );
    assert_printed_signature(
        &PrintedSignature {
            label: "vector_104.governance_proposal",
            der: "3065023100d21f672f76126bfd5e715d79c34b7ef06e62a1fb467d8d84bcfd76e1070a7dbad1966cb17197c86e9c94e4de0721c8e602303d8c0773871d3b028ea81996044bfda05771dd65e6e3966fce3984b0b099ab80d5fdb95162ef2ad2dbead143d54554b4",
            field_sha256: "fcde343e01121f56fca59ba9a29254b67bd43ac8ce8d5c3a6b1dd3d7371223b3",
        },
        &proposer_key.public_key(),
        proposal_preimage.as_bytes(),
        SignatureContext::Leaf,
    );

    // The voter's leaf key is Vector 158's.
    let voter_key =
        composite_leaf_key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let voter_leaf = wire::leaf_key_hash(voter_key.public_key().as_bytes());
    assert_eq!(
        hex::encode(voter_leaf),
        "58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa"
    );
    let voter = Identifier::from_str(ID_VOTER).unwrap();
    let vote = wire::VotePreimage {
        context_id: CONTEXT,
        proposal_id: &proposal_id,
        vote: wire::VoteChoice::Approve,
        voter_did: &voter,
        leaf_key_hash: &voter_leaf,
        expires_epoch: 7,
    };
    let vote_digest = vote.digest().unwrap();
    let vote_preimage = vote.signed_preimage().unwrap();
    assert_spec_preimage(
        "vector 104 vote",
        "5343502d564f54452d56323a000000446374782d62333332373266396437343266646630393332323937636161326439313332396138316139393465303630623361646432386231663336373733343032626138ca693979dddf3aeaeea499e75fd48b46810b008676366a1810e6f85d1cacbe1a00000000387363703a6262786b70796576786b636f366f647776646471676c7566337567326133716a336c61636e346f6c677874707368756b3461366158fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa0000000000000007",
        217,
        &vote_digest,
    );
    assert_eq!(
        hex::encode(vote_digest),
        "44c9ca58e2e8288d0ff950139f88f54a97c16f689c1d4df98a741ecd3d71ebe0"
    );
    assert_leaf_signs_whole_preimage(&voter_key, vote_preimage.as_bytes(), &vote_digest);
    assert_printed_signature(
        &PrintedSignature {
            label: "vector_104.vote",
            der: "30640230056273d9fa52a21e0a29474c0812c4c427fad4c1c7fff9dc03df351ed83902bd61b028c176a80c9c57ee68401b92cad902300c5211fc96d3a04a7e5cab7e42fbae798356427541c6fed9631fb4ad3cc275aa00abee777c4f893032ba0feff084142f",
            field_sha256: "e06a95048af00fd7e8b2fbe4045e797d912ddde519401f9de1f0d9554100a757",
        },
        &voter_key.public_key(),
        vote_preimage.as_bytes(),
        SignatureContext::Leaf,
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
    let info = build_hpke_info("hpke-test-context", ID_HPKE_SENDER, 42).unwrap();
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
    use scp_protocol::identity::attestation_composite::identity_link_preimage;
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
    let preimage = identity_link_preimage(&attestation).unwrap();
    assert_eq!(preimage.digest().as_slice(), hash.as_slice());
    assert_active_signature(
        &PrintedSignature {
            label: "vector_26",
            der: "30650231008f652c3fda75c95d6471bacaddbd5afc06abc9731020036612a8a61d183523a4f4e196b49d4c99256a018425da91d7cd02300455a37e0228b23fa6b658a5ec4b3d77414c1c7176a898f2c7eeab2d6bffa8ec2c28816f08d5bef008425a9ddfc3c980",
            field_sha256: "d6250a07d9e038ad402cf0d9d458e4bfba7d05d765185eb3e7aa1816598dfea4",
        },
        &reference_composite(1).public_key(),
        preimage.as_bytes(),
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
    use scp_protocol::trust::attestation_composite::attestation_preimage;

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
    let preimage = attestation_preimage(&vector_34_attestation()).unwrap();
    assert_eq!(preimage.digest().as_slice(), hash.as_slice());
    assert_active_signature(
        &PrintedSignature {
            label: "vector_34",
            der: "306402307063ee866644a05aa831cff6def6380bf4b864ec9154e106122b25e877994287efc3b9a9b5454800e10a4d5b62228cfe02307ccb61cf04085928ffb76cd367f83d6fdcefd7f0f1304acab74c93958b7cc6939d550b06fc3aaf8afaeffc666cbf6e8e",
            field_sha256: "25b67eadf8dd547f69e0b2de6eab48d533b025decc1e1d53cfd5b11356a519ba",
        },
        &reference_composite(1).public_key(),
        preimage.as_bytes(),
    );
}

/// Wiring test, not a §25 vector: the production `verify_attestation`
/// accepts a signature over the Vector 34 canonical hash. Production
/// attestation verification is still Ed25519 (rule B of the identity plan);
/// its composite arm is `trust::attestation_composite`, beside it. So this
/// signs with the RFC 8032 §7.1 test-vector-1 Ed25519 key.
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
    // the §25.2 reference seed 1.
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
    "12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";
const PUSH_REGISTER_BRIDGE_HEX: &str = "5343502d505553482d52454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6101000000080123456789abcdef00000002f8f7da66a5b0f0d9466a2e1d8145fc72717465bb5e95638084d956dabd1ef6607c6b6cbf3a3930e627c126cfe0d79a6014853588f8aa56cfef59b6ef2725356e000000006553f1000000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";
const PUSH_DEREGISTER_BRIDGE_HEX: &str = "5343502d505553482d444552454749535445522d56313a000000387363703a68763661337066733471636962746868336b61656b7a68666f327878716c666e696537757073366876637371736d6b6970796c6102000000080123456789abcdef000000006553f22c0000001f7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";
const PUSH_TIER3_PREIMAGE_HEX: &str = "7363702d707573682d6272696467653a7773733a2f2f6272696467652e6578616d706c652e636f6d2f7363702f763112de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";
const PUSH_TIER3_ROUTING_ID_HEX: &str =
    "fea8408fb738327d468c006f78bb6d181c2fb6bca05a4bc6acc8caf1ed295394";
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

/// A signature field for a push fixture, whose signing bytes read every field
/// but the signature: a composite `#active` signature over no push preimage.
fn push_placeholder_signature() -> ScpSignature {
    let signature = reference_composite(1)
        .sign(b"push fixture", SignatureContext::Active)
        .unwrap();
    ScpSignature::from_composite(&signature).unwrap()
}

fn push_registration_fixture() -> PushRegistration {
    PushRegistration {
        registrant: DID::from(ID_SENDER),
        platform: PushPlatform::Apns,
        token: unhex(PUSH_TOKEN_HEX),
        routing_ids: push_routing_ids().to_vec(),
        timestamp: PUSH_TIMESTAMP,
        signature: push_placeholder_signature(),
    }
}

fn push_deregistration_fixture() -> PushDeregistration {
    PushDeregistration {
        registrant: DID::from(ID_SENDER),
        platform: PushPlatform::Fcm,
        token: unhex(PUSH_TOKEN_HEX),
        timestamp: PUSH_DEREGISTER_TIMESTAMP,
        signature: push_placeholder_signature(),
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

const V48_IDENTIFIER_HEX: &str = "7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c";
const V48_ENTRIES_HEX: &str = "000000040000000b237363702d6e6f64652d31000000075343504e6f64650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d32000000075343504e6f64650000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f76310000001023707269766174652d73746174652d31000000144964656e746974795072697661746553746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d33000000075343504e6f6465000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363702f76313f726567696f6e3d6575";
const V48_PREIMAGE_HEX: &str = "5343502d534552564943452d5245434f52442d56313a7dc579c60669c259b2304efc8e5ece03c72f7fa33d80fc2058d97ab36c58e74c0000000000000004000000040000000b237363702d6e6f64652d31000000075343504e6f64650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d32000000075343504e6f64650000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d2f7363702f76310000001023707269766174652d73746174652d31000000144964656e746974795072697661746553746174650000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f7363702f76310000000b237363702d6e6f64652d33000000075343504e6f6465000000287773733a2f2f6e6f6465332e6578616d706c652e636f6d2f7363702f76313f726567696f6e3d6575";
const V48_CANONICAL_HASH_HEX: &str =
    "491fc309a0706086a1d0d18f603443fc51d099942d9a305dc107906c6846f8fc";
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

/// A frame over `fields` and Vector 48's printed signature field.
fn vector_48_frame(fields: &[u8]) -> Vec<u8> {
    let mut value = fields.to_vec();
    value.extend_from_slice(fixture_signature("vector_48").as_bytes());
    join_frame(
        SERVICE_RECORD_FRAME_VERSION,
        &unhex32(V48_IDENTIFIER_HEX),
        &value,
    )
}

/// Vector 41's `#active` key, the key Vector 48's record designates: the
/// composite key of seed `SHA-256("scp-25-v41-active")` (§25.25).
fn vector_41_active() -> CompositePublicKey {
    CompositeSeed::from_bytes(&Zeroizing::new(sha256(b"scp-25-v41-active")))
        .unwrap()
        .signing_key()
        .unwrap()
        .public_key()
}

/// Vector 48's four entries for `identity`, signed by its `#active` key
/// (seed 2 of `test_kel::incept(1, 2, 3)`), joined under its retained chain.
/// Vector 41's log signs with keys of label seeds, which `test_kel` does not
/// build, so the reader-side checks run on this identity's record.
fn signed_record_for(identity: &Identity) -> scp_protocol::node::SignedServiceRecord {
    let record = ServiceRecord {
        identifier: identity.identifier,
        ..vector_48_record()
    };
    let encoded = encode_service_record(&record).unwrap();
    let signature = scp_protocol::test_kel::key(2)
        .unwrap()
        .sign(
            encoded.signed_preimage().as_bytes(),
            SignatureContext::Active,
        )
        .unwrap();
    encode_service_record_frame(
        encoded,
        &ScpSignature::from_composite(&signature).unwrap(),
        &identity.retained().unwrap(),
    )
    .unwrap()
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
    let preimage = encoded.signed_preimage();
    assert_eq!(hex::encode(preimage.as_bytes()), V48_PREIMAGE_HEX);
    assert_eq!(hex::encode(preimage.digest()), V48_CANONICAL_HASH_HEX);
    assert_spec_preimage("vector_48", V48_PREIMAGE_HEX, 332, &preimage.digest());
}

/// Vector 48's printed signature verifies over the whole preimage under
/// Vector 41's `#active` key and `SCP-ACTIVE-SIGNATURE-V1`, and the printed
/// frame of fields and signature field is 5,042 bytes of value and decodes.
#[test]
fn vector_48_signature_verifies_under_the_designated_key() {
    let encoded = encode_service_record(&vector_48_record()).unwrap();
    let preimage = encoded.signed_preimage();
    assert_active_signature(
        &PrintedSignature {
            label: "vector_48",
            der: "306402304894daba00a181478205b443197d3d052116adb138c68ec6c818157963aa361ee53c96f84f433c78fb982edc398ae12402301c1df296ff865041f6f7d75c72d7d3c00c5176f45075f246d4f4b171a24bfebfa0c1f5f633be0bd7a60e171c1125015b",
            field_sha256: "be215f25197fd32a2481f6a8d2a659398963d3a7dd3808bac08dfdaf2ec59c0f",
        },
        &vector_41_active(),
        preimage.as_bytes(),
    );
    assert_eq!(
        hex::encode(vector_41_active().key_id().as_bytes()),
        "4c7c185f114050f9113ee86a3d07158f1d56889a48a1f4e34e83a28f682486cd"
    );
    let fields = vector_48_fields();
    assert_eq!(fields, encoded.fields());
    assert_eq!(
        fields.len() + fixture_signature("vector_48").as_bytes().len(),
        5042
    );
    decode_service_record_frame(&vector_48_frame(&fields)).unwrap();
}

/// The writer's join of Vector 48's entries under an identity's chain,
/// decoded and verified under the state a resolution of its log accepts,
/// reads back the four entries, the identifier and sequence 4 under the
/// key that state designates; the state after the log rotates `#active`
/// away refuses it.
#[test]
fn vector_48_decoder_reparses_entries() {
    let identity = incept(1, 2, 3).unwrap();
    let written = signed_record_for(&identity);
    assert_eq!(written.sequence(), 4);
    let frame = decode_service_record_frame(written.frame()).unwrap();
    let read = frame.verify(&identity.resolved().unwrap()).unwrap();
    assert_eq!(read.frame(), written.frame());
    assert_eq!(read.identifier(), identity.identifier);
    assert_eq!(read.sequence(), 4);
    assert_eq!(read.entries(), vector_48_record().entries.as_slice());
    assert_eq!(
        read.designated_key_id(),
        &scp_protocol::test_kel::key_id(2).unwrap(),
        "the designated key"
    );
    assert!(matches!(
        frame.verify(&identity.rotate(7).unwrap().resolved().unwrap()),
        Err(ServiceRecordVerifyError::Signature(_))
    ));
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
    let identity = incept(1, 2, 3).unwrap();
    let written = signed_record_for(&identity);
    let urls = decode_service_record_frame(written.frame())
        .unwrap()
        .verify(&identity.resolved().unwrap())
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

/// Vector 101's `operator_set`, which Vector 49 prints.
const V49_OPERATOR_SET_HEX: &str = concat!(
    "0000000200000002142516f4db11b332ec8b26c5c241726e66993f9e473589bc",
    "d0bfff073143cd40441ce1330047569fe7460b348820a07bdd40aadd97f543c5",
    "a99b00e9f65d2391441ce1330047569fe7460b348820a07bdd40aadd97f543c5",
    "a99b00e9f65d2391",
);
/// Vector 101's `rest_digest`.
const V49_REST_DIGEST_HEX: &str =
    "019d6b9658a2646074cbbbcbfbe6079bb637350902fc3f97801beda7e9dfebf3";
/// Vector 49's `BE32(2)` and two length-prefixed URLs.
const V49_ENTRIES_PREIMAGE_HEX: &str = concat!(
    "000000020000001d7773733a2f2f6e6f64652e6578616d706c652e636f6d2f73",
    "63702f76310000001e7773733a2f2f6e6f6465322e6578616d706c652e636f6d",
    "2f7363702f7631",
);
/// Vector 111's member assignment up to its signature field.
const V111_ASSIGNMENT_MEMBER_HEAD_HEX: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40",
    "0000000000000000dbabd4645192121040f271f8715fb77eba61ae76ff72f4ea",
    "6dd04ff90f48422b6a8382ec85647dc344fbd461e2b3f6b520dd85b839f7b1e5",
    "1de79be0f52cbf387baa60666438799244bdc285f830059f419b35a0918eb777",
    "71e493217b2fbc08",
);
/// Vector 111's admin assignment up to its signature field.
const V111_ASSIGNMENT_ADMIN_HEAD_HEX: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391",
    "00000000000000004eb95babc5939adcd9225b2588273c22d2d96c82c05c2686",
    "9b9b95b9d7fedadb448d611cb589559cb54f8f4daa1d89a02a86bf2bee7c6c87",
    "7ec0bb32fbdfdcc89ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550",
    "d50418c4012d6db1",
);
/// Vector 49's member `record_sig`: `operator ‖ host_key_id ‖ key_state_head`.
const V49_RECORD_SIG_MEMBER_HEAD_HEX: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40",
    "dbabd4645192121040f271f8715fb77eba61ae76ff72f4ea6dd04ff90f48422b",
    "7baa60666438799244bdc285f830059f419b35a0918eb77771e493217b2fbc08",
);
/// Vector 49's admin `record_sig`: `operator ‖ host_key_id ‖ key_state_head`.
const V49_RECORD_SIG_ADMIN_HEAD_HEX: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391",
    "4eb95babc5939adcd9225b2588273c22d2d96c82c05c26869b9b95b9d7fedadb",
    "9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1",
);
/// The SHA-256 of Vector 49's 19,648-byte frame.
const V49_FRAME_SHA256_HEX: &str =
    "db607a9d27c385eae91fc53371937be9e4486fbd2a7dd58daae4cee434c0b5cb";
const V49_NODE_LIST_DIGEST_HEX: &str =
    "38c725014493039de1635f4f7617d95d050f1eb41986848b9a838fa73393ec91";
const V49_ROUTING_ID_HEX: &str = "dd1c78c5234119fb35e1415b0afee5d56bea7631a2b87246b2f3827b9d9f0c1b";
const V101_GENESIS_HASH_HEX: &str =
    "b846d8f0ac7611fa67bd69717e95e5e944e9096d11f18a693001ea6f1d198ce9";

/// Vector 49's frame, `0x06 ‖` the record, rebuilt from the values spec 25
/// prints and the signature fields of the §25.1 fixture: each assignment's
/// field is Vector 111's, and each `record_sig`'s field is a composite
/// signature by the operator's Vector 111 host key, the key whose seed is
/// the fixture "host key `role`", over the whole record-signature preimage
/// under `SCP-HOST-SIGNATURE-V1`.
fn vector_49_frame() -> Vec<u8> {
    let node_list_digest = unhex32(V49_NODE_LIST_DIGEST_HEX);
    let mut frame = vec![0x06];
    frame.extend_from_slice(&unhex(V101_GENESIS_HASH_HEX));
    frame.extend_from_slice(&unhex(V49_OPERATOR_SET_HEX));
    frame.extend_from_slice(&unhex(V49_REST_DIGEST_HEX));
    frame.extend_from_slice(&1u64.to_be_bytes());
    frame.extend_from_slice(&2u32.to_be_bytes());
    for (head, role) in [
        (V111_ASSIGNMENT_MEMBER_HEAD_HEX, "member"),
        (V111_ASSIGNMENT_ADMIN_HEAD_HEX, "admin"),
    ] {
        frame.extend_from_slice(&unhex(head));
        frame.extend_from_slice(
            fixture_signature(&format!("vector_111.assignment_{role}")).as_bytes(),
        );
    }
    frame.extend_from_slice(&unhex(V49_ENTRIES_PREIMAGE_HEX));
    frame.extend_from_slice(&2u32.to_be_bytes());
    let printed = [
        PrintedSignature {
            label: "vector_49.record_sig_member",
            der: "3065023100c82c48999ca2f3820e205d18800bd51185b255c28784936921c14690425198b271b960ccfa61786cd13adce9f43af1e602301a4cd4928b8f70b53b80cbe61586d740bc3f12f29ef80f2cf63593e65eaa28107b119bd8e6ef3cfecbd63b4ce348d5d6",
            field_sha256: "375cc2251cec4044892b226ddb7135ac4828b2d3b36a95fb9db6890e73e53266",
        },
        PrintedSignature {
            label: "vector_49.record_sig_admin",
            der: "30640230694ba653e9495c6419d8e3cfde577c19791374829c15319346848892b8ba449911e6c462899d6fbb794fbbdb995c8d50023038c81d74cf75558a6afca0374f0591ae9e79806b3a870f05b186eb530cd3afd8cb0c733d9ee6e58aaf66b2f500be09fd",
            field_sha256: "697cea498bf0be1ea239fc5292e730e6bf8a99cb76d30ba8dce6db6eae5c36c0",
        },
    ];
    for ((head, role), printed) in [
        (V49_RECORD_SIG_MEMBER_HEAD_HEX, "member"),
        (V49_RECORD_SIG_ADMIN_HEAD_HEX, "admin"),
    ]
    .into_iter()
    .zip(&printed)
    {
        let head = unhex(head);
        let host = CompositeSeed::from_bytes(&Zeroizing::new(sha256(
            format!("SCP test vector host key {role}").as_bytes(),
        )))
        .unwrap()
        .signing_key()
        .unwrap()
        .public_key();
        assert_eq!(
            &head[32..64],
            host.key_id().as_bytes(),
            "{role}: host_key_id"
        );
        let mut preimage = b"SCP-CONTEXT-RECORD-SIG-V1:".to_vec();
        preimage.extend_from_slice(&node_list_digest);
        preimage.extend_from_slice(&head);
        let field = assert_printed_signature(printed, &host, &preimage, SignatureContext::Host);
        frame.extend_from_slice(&head);
        frame.extend_from_slice(field.as_bytes());
    }
    assert_eq!(frame.len(), 19_648);
    assert_eq!(hex::encode(sha256(&frame)), V49_FRAME_SHA256_HEX);
    frame
}

/// Vector 49's frame decodes through the public API to Vector 101's
/// `genesis_hash` and the printed `node_list_digest`, re-encodes to its
/// bytes, and classifies as a node list at `SHA-256("scp:nls:" ‖
/// genesis_hash)`, the printed routing id.
#[test]
fn vector_49_node_list_record() {
    let frame = vector_49_frame();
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
/// (`09-security-model.md` §9.5.2) through `broadcast_envelope_preimage`,
/// and the reference composite key's signature over it.
#[test]
fn vector_148_broadcast_envelope_signature() {
    use scp_protocol::crypto::sender_keys::{SigningPayloadFields, broadcast_envelope_preimage};

    let encrypted_content: Vec<u8> = (0x20..0x48).collect();
    let nonce: [u8; 12] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let preimage = broadcast_envelope_preimage(&SigningPayloadFields {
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
        hex::encode(preimage.digest()),
        "57eb4d8046621b946c80f166265a244a905eb11b27e600f6ac0d7cf36de16e05"
    );
    assert_eq!(
        hex::encode(preimage.as_bytes()),
        "5343502d42524f4144434153542d454e56454c4f50452d56313a0100000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000723616374697665000000000000000700000000000000020000018bcfe56800000102030405060708090a0b5f383a6d28ddb122a6588dd244ff7400aa94b869fe217b06a0a90930d762de2f6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
    assert_spec_preimage(
        "vector 148",
        "5343502d42524f4144434153542d454e56454c4f50452d56313a0100000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000723616374697665000000000000000700000000000000020000018bcfe56800000102030405060708090a0b5f383a6d28ddb122a6588dd244ff7400aa94b869fe217b06a0a90930d762de2f6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        223,
        &preimage.digest(),
    );
    assert_active_signature(
        &PrintedSignature {
            label: "vector_148",
            der: "3065023100cfa514d85e36f858b932157071de6e4ee6df15f6bf275eeebcdd8dcface87f5459ebfcf211e534bad3b7c85a4719104402306d7d87e5e7f8579fcc2bca890281de370c447de5909457b366b1d261252895e231b0243d46ab5f822fc9aa73b2840b73",
            field_sha256: "74ac18ee708247a68c00fe8ce8069a75bedad1b1b0961bd9808b3fca63f4be80",
        },
        &reference_composite(1).public_key(),
        preimage.as_bytes(),
    );
}

/// Spec 25 Vectors 151 and 152: the six-field
/// `"SCP-BROADCAST-EPOCH-ADVANCE-V1:"` preimage (`05-contexts.md` §5.14.8)
/// through `broadcast_epoch_advance_digest`, with a `drop_event` and with
/// the bare absent sentinel in its place, and the reference composite key's
/// signature over each.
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
        hex::encode(at_rotation.digest()),
        "6531bee74be5e17fe537b501ae32cbe3833dae4f9ab5187f2a10f0fa1156b079"
    );
    assert_eq!(
        hex::encode(at_rotation.as_bytes()),
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000000000000300000000000000050000000000000029eb5434dcbb38a1fce589bab8c25184d834c2d0a4fa283e0fa02470bf15ca708c"
    );
    assert_spec_preimage(
        "vector 151",
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c336961000000000000000300000000000000050000000000000029eb5434dcbb38a1fce589bab8c25184d834c2d0a4fa283e0fa02470bf15ca708c",
        171,
        &at_rotation.digest(),
    );
    assert_active_signature(
        &PrintedSignature {
            label: "vector_151",
            der: "3064023013cc7b214ecf1ceb1aa45c96f55c7a2def59bbe2331a0b53d719824cda229912865f946f086f1f1b6d99500aa0ecedc902304b94d7d39239236fa1b51e2f243eb29fe1dfd49d8f568bf0dbe4dde879124fb44c594e7f81cb8372a5f2fb09eb009346",
            field_sha256: "4529a90432715eeaacdcb1768a99eabd7d32d002fe9e65bdb3553c030d1ca8d2",
        },
        &reference_composite(1).public_key(),
        at_rotation.as_bytes(),
    );
    let without = broadcast_epoch_advance_digest(&BroadcastEpochAdvanceFields {
        drop_event: None,
        ..with_drop
    })
    .unwrap();
    assert_eq!(
        hex::encode(without.digest()),
        "be5b84e97e043ea5c75bc73c5ef918627d144aed3e9ddf8ece3859590527db62"
    );
    assert_eq!(
        hex::encode(without.as_bytes()),
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000000000003000000000000000500000000000000296e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
    assert_spec_preimage(
        "vector 152",
        "5343502d42524f4144434153542d45504f43482d414456414e43452d56313a000000146374783a62726f6164636173742d766563746f72000000387363703a6d6865366e6d70696a37347772676234366e6772616b6565746e6c79636d6e666d636770706b6671717566796c376b6b6c3369610000000000000003000000000000000500000000000000296e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        171,
        &without.digest(),
    );
    assert_active_signature(
        &PrintedSignature {
            label: "vector_152",
            der: "30640230385ea9179ac03074d00c1c6f9f27177af8bea748ef873b713796f9716a9914bcc0588b991e81c7016a9ac34013601e93023013bbfb22e6bd012ab25bd3897c378377e5d24713a200049654649299240d7bce941213f2202ae29c3779708530a22752",
            field_sha256: "adc291f74ff2eae6c6fc1dbe0c892d04db526bbd66465d9ebb36057895b90c94",
        },
        &reference_composite(1).public_key(),
        without.as_bytes(),
    );
}

/// Spec 25 Vector 149: the six-field `"SCP-KEY-DESTRUCTION-V1:"` preimage
/// (`09-security-model.md` §9.5.2), with and without a platform proof,
/// through `PublishableKeyDestructionAttestation::signing_digest`, and the
/// reference composite key's signature over each.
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
        hex::encode(present.digest()),
        "b0e5b4e2bb3833fd873102fb404747ee15a179a05cc0d6ff602bc465892dd458"
    );
    assert_eq!(
        hex::encode(present.as_bytes()),
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a361010000002400000010616e64726f69642d6b657973746f7265cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
    assert_spec_preimage(
        "vector 149",
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a361010000002400000010616e64726f69642d6b657973746f7265cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        181,
        &present.digest(),
    );
    assert_active_signature(
        &PrintedSignature {
            label: "vector_149",
            der: "306402304dfe2afba27427a0cd1cbcd17c1e09ce203eb4666712b89d65b2df810d2e4b5fb524a4820e4cb6aac28f426750e08bd102301fdda8a2ec7235656d2e3cad5a53e92c39c5d6e834c46e015391115a68f530b98122238e13326761bf11b709b7bed0f7",
            field_sha256: "9f202748f1f49538e719231d68af81aecf09971e0a58c47cc14cd24f75a13863",
        },
        &reference_composite(1).public_key(),
        present.as_bytes(),
    );

    let absent = record(DestructionMethod::SoftwareOnly, None);
    assert_eq!(
        hex::encode(absent.digest()),
        "a2dad99e62fae0a8d43e3d24207060945930176d1bb4116895351517013b35a1"
    );
    assert_eq!(
        hex::encode(absent.as_bytes()),
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a36100000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
    assert_spec_preimage(
        "vector 149 absent",
        "5343502d4b45592d4445535452554354494f4e2d56313a0000000d6374783a64657374726f796564000000387363703a6b7461726736617174736a75366d6832777333686b3774356b6d73766d636b71376435657177736d617735646933653370347461000000006553f100b967915d4364da02813abd28cb93a2f0e9c85d70da0d89f980c9ed382b58a36100000000206e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        177,
        &absent.digest(),
    );
    assert_active_signature(
        &PrintedSignature {
            label: "vector_149.absent",
            der: "3065023100964fd907a8bb1794dd8a07a7019049fd53d3c559f189c80d7e5bbaaa52c0d713f2fe03a1bd77c46874ef4d0861354f6302305b14c81cb254e4a94dff31c209f01ceceb908e1f8eaea3139d7639fcd62ba4506e42c49bfa71d0457573dbc33bc8326f",
            field_sha256: "14bd55007a022697cf2eb6fecc75b805d432f0a32bc83a1462ec58d6b4306f3b",
        },
        &reference_composite(1).public_key(),
        absent.as_bytes(),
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
