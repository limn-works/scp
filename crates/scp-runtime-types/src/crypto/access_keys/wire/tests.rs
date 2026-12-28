//! Tests of the access-key wire protocol: the request's Ed25519 signature
//! against the claimed requester's resolved key, the MLKEM1024-P384 seal and
//! its custody open, the wire lengths, and the freshness and replay checks
//! (§9.17.1, §9.5).

use scp_crypto::mlkem1024p384::{ENC_LEN, MlKem1024P384PrivateKey, PUBLIC_KEY_LEN};
use scp_platform::testing::InMemoryKeyCustody;
use scp_protocol::crypto::access_keys::generate_access_key;
use scp_protocol::crypto::sender_keys::NonceDedup;
use scp_protocol::test_kel::{TestResult, wrap_key};

use super::*;
use crate::crypto::kem_counting_custody::KemCountingCustody;
use crate::crypto::key_loss_custody::{KeyLoss, KeyLossCustody};

/// A software wrapping key.
fn wrapping_key() -> TestResult<MlKem1024P384PrivateKey> {
    Ok(MlKem1024P384PrivateKey::generate()?)
}

/// A request with an all-zero signature, for the checks that read no
/// signature.
fn unsigned_request(timestamp: u64) -> TestResult<AccessKeyRequest> {
    Ok(AccessKeyRequest {
        requester_did: "did:dht:alice".to_owned(),
        context_id: "ctx-1".to_owned(),
        wrapping_pubkey: wrap_key(1)?,
        nonce: [0u8; ACCESS_KEY_NONCE_SIZE],
        timestamp,
        signature: vec![0u8; 64],
    })
}

/// A resolver that knows exactly `entries` (DID, `#active` key) and
/// resolves nothing else.
fn resolver(entries: &[(&str, ed25519_dalek::VerifyingKey)]) -> KeyResolver {
    let entries: Vec<(String, ed25519_dalek::VerifyingKey)> = entries
        .iter()
        .map(|(did, key)| ((*did).to_owned(), *key))
        .collect();
    std::sync::Arc::new(move |did: &DID, kid: SigningKeyId| {
        if kid != SigningKeyId::Active {
            return None;
        }
        entries
            .iter()
            .find(|(d, _)| d == did.as_ref())
            .map(|(_, key)| *key)
    })
}

/// Builds an `AccessKeyRequest` from `requester_did` for `context_id`,
/// signed by `signer`.
fn signed_request(
    signer: &ed25519_dalek::SigningKey,
    requester_did: &str,
    context_id: &str,
    wrapping_pubkey: MlKem1024P384PublicKey,
    timestamp: u64,
) -> TestResult<AccessKeyRequest> {
    use ed25519_dalek::Signer;
    let mut nonce = [0u8; ACCESS_KEY_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    let hash = compute_request_hash(
        context_id,
        requester_did,
        timestamp,
        &wrapping_pubkey,
        &nonce,
    )?;
    Ok(AccessKeyRequest {
        requester_did: requester_did.to_owned(),
        context_id: context_id.to_owned(),
        wrapping_pubkey,
        nonce,
        timestamp,
        signature: signer.sign(&hash).to_bytes().to_vec(),
    })
}

fn random_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&rand::random())
}

// ---------------------------------------------------------------------------
// Custody failures are typed
// ---------------------------------------------------------------------------

/// A requester whose custody no longer holds the signing key fails the
/// access-key request with the typed custody failure, so a caller sees
/// key-not-found as `SCP-CRYPTO-4006`.
#[tokio::test]
async fn request_access_key_carries_a_destroyed_signing_key_as_key_not_found() -> TestResult {
    let custody = InMemoryKeyCustody::new();
    let signing_key = custody.generate_keypair(KeyType::Ed25519).await?;
    custody.destroy_key(&signing_key).await?;
    assert_key_not_found(&request_with(&custody, &signing_key).await, "signing");
    Ok(())
}

fn assert_key_not_found<T: std::fmt::Debug>(result: &Result<T, AccessKeyError>, step: &str) {
    assert!(
        matches!(result, Err(AccessKeyError::Custody(failure)) if failure.is_key_not_found()),
        "{step}: expected AccessKeyError::Custody key-not-found, got {result:?}"
    );
}

async fn request_with(
    custody: &impl KeyCustody,
    signing_key: &KeyHandle,
) -> Result<AccessKeyRequestResult, AccessKeyError> {
    request_access_key(
        custody,
        signing_key,
        "did:dht:alice",
        "ctx-1",
        &scp_clock::SystemClock,
    )
    .await
}

/// A response whose `enc` is a real encapsulation, so `open` reaches
/// custody. The sealed key is never opened by these tests.
fn response_with_valid_enc() -> TestResult<AccessKeyResponse> {
    let (enc, _) = scp_crypto::mlkem1024p384::encapsulate(&wrapping_key()?.public_key())?;
    Ok(AccessKeyResponse {
        context_id: "ctx-1".to_owned(),
        member_did: "did:dht:alice".to_owned(),
        epoch: 1,
        hpke_sealed_key: [0u8; SEALED_KEY_LEN],
        ephemeral_pubkey: enc,
    })
}

#[tokio::test]
async fn request_access_key_wrapping_key_generation_is_custody_key_not_found() -> TestResult {
    let custody = KeyLossCustody::new(KeyLoss::OnGenerate);
    let signing_key = custody.inner.generate_keypair(KeyType::Ed25519).await?;
    assert_key_not_found(
        &request_with(&custody, &signing_key).await,
        "wrapping key generation",
    );
    Ok(())
}

#[tokio::test]
async fn request_access_key_wrapping_public_key_is_custody_key_not_found() -> TestResult {
    let custody = KeyLossCustody::new(KeyLoss::AfterGenerate);
    let signing_key = custody.inner.generate_keypair(KeyType::Ed25519).await?;
    assert_key_not_found(
        &request_with(&custody, &signing_key).await,
        "wrapping public key read",
    );
    Ok(())
}

#[tokio::test]
async fn open_access_key_response_with_a_destroyed_wrapping_key_is_custody_key_not_found()
-> TestResult {
    let custody = InMemoryKeyCustody::new();
    let wrapping_key = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    custody.destroy_key(&wrapping_key).await?;
    assert_key_not_found(
        &open_access_key_response(&custody, &wrapping_key, &response_with_valid_enc()?).await,
        "decapsulation",
    );
    Ok(())
}

#[tokio::test]
async fn open_access_key_response_decapsulation_is_custody_key_not_found() -> TestResult {
    let custody = KeyLossCustody::new(KeyLoss::OnDecapsulate);
    let wrapping_key = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    assert_key_not_found(
        &open_access_key_response(&custody, &wrapping_key, &response_with_valid_enc()?).await,
        "decapsulation",
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Wire type serialization tests
// ---------------------------------------------------------------------------

#[test]
fn access_key_request_serialization_roundtrip() -> TestResult {
    let request = unsigned_request(1_700_000_000)?;
    let json = serde_json::to_string(&request)?;
    let deserialized: AccessKeyRequest = serde_json::from_str(&json)?;
    assert_eq!(deserialized.requester_did, request.requester_did);
    assert_eq!(deserialized.context_id, request.context_id);
    assert_eq!(deserialized.timestamp, request.timestamp);
    assert_eq!(deserialized.nonce, request.nonce);
    assert_eq!(deserialized.wrapping_pubkey, request.wrapping_pubkey);
    assert_eq!(deserialized.signature, request.signature);
    Ok(())
}

#[test]
fn access_key_response_serialization_roundtrip() -> TestResult {
    let mut response = response_with_valid_enc()?;
    response.epoch = 5;
    response.hpke_sealed_key = [0x11; SEALED_KEY_LEN];
    let json = serde_json::to_string(&response)?;
    let deserialized: AccessKeyResponse = serde_json::from_str(&json)?;
    assert_eq!(deserialized.context_id, response.context_id);
    assert_eq!(deserialized.member_did, response.member_did);
    assert_eq!(deserialized.epoch, response.epoch);
    assert_eq!(
        deserialized.ephemeral_pubkey.as_bytes(),
        response.ephemeral_pubkey.as_bytes()
    );
    Ok(())
}

#[test]
fn access_key_request_msgpack_roundtrip() -> TestResult {
    let request = AccessKeyRequest {
        requester_did: "did:dht:bob".to_owned(),
        context_id: "ctx-2".to_owned(),
        wrapping_pubkey: wrap_key(42)?,
        nonce: [0xAA; ACCESS_KEY_NONCE_SIZE],
        timestamp: 1_700_000_000,
        signature: vec![7u8; 64],
    };
    let bytes = rmp_serde::to_vec(&request)?;
    let deserialized: AccessKeyRequest = rmp_serde::from_slice(&bytes)?;
    assert_eq!(deserialized.requester_did, request.requester_did);
    assert_eq!(deserialized.wrapping_pubkey, request.wrapping_pubkey);
    assert_eq!(deserialized.nonce, request.nonce);
    Ok(())
}

#[test]
fn access_key_response_msgpack_roundtrip() -> TestResult {
    let mut response = response_with_valid_enc()?;
    response.context_id = "ctx-2".to_owned();
    response.epoch = 10;
    response.hpke_sealed_key = [0x55; SEALED_KEY_LEN];
    let bytes = rmp_serde::to_vec(&response)?;
    let deserialized: AccessKeyResponse = rmp_serde::from_slice(&bytes)?;
    assert_eq!(deserialized.epoch, 10);
    assert_eq!(deserialized.hpke_sealed_key, response.hpke_sealed_key);
    Ok(())
}

/// The JSON encoding of an `AccessKeyRequest` decodes and re-encodes to the
/// same bytes, and carries the 64-byte Ed25519 signature as bytes.
#[test]
fn access_key_request_json_encoding_is_stable() -> TestResult {
    let request = AccessKeyRequest {
        requester_did: "did:dht:bob".to_owned(),
        context_id: "ctx-golden".to_owned(),
        wrapping_pubkey: wrap_key(9)?,
        nonce: [0x11; ACCESS_KEY_NONCE_SIZE],
        timestamp: 1_700_000_000,
        signature: vec![0x22; 64],
    };
    let encoded = serde_json::to_vec(&request)?;
    let decoded: AccessKeyRequest = serde_json::from_slice(&encoded)?;
    assert_eq!(serde_json::to_vec(&decoded)?, encoded);
    let value: serde_json::Value = serde_json::from_slice(&encoded)?;
    assert_eq!(
        value["signature"].as_array().map(Vec::len),
        Some(64),
        "the Ed25519 signature is 64 bytes on the wire"
    );
    Ok(())
}

/// §9.5: the request's `wrapping_pubkey` and the response's
/// `ephemeral_pubkey` (`enc`) are 1,665 bytes, and a decoder refuses any
/// other length, so neither the signature hash, the seal nor any
/// decapsulation reads it. The unmodified encoding is the positive control.
#[test]
fn access_key_wire_keys_are_1665_bytes_and_other_lengths_refused() -> TestResult {
    let request = serde_json::to_value(unsigned_request(1_000_000)?)?;
    let response = serde_json::to_value(response_with_valid_enc()?)?;
    serde_json::from_value::<AccessKeyRequest>(request.clone())?;
    serde_json::from_value::<AccessKeyResponse>(response.clone())?;
    assert_eq!(PUBLIC_KEY_LEN, 1665);
    assert_eq!(ENC_LEN, 1665);

    for len in [65, 1664, 1666] {
        let mut json = request.clone();
        json["wrapping_pubkey"] = serde_json::json!(vec![4u8; len]);
        assert!(
            serde_json::from_value::<AccessKeyRequest>(json).is_err(),
            "request key of {len} bytes"
        );

        let mut json = response.clone();
        json["ephemeral_pubkey"] = serde_json::json!(vec![4u8; len]);
        assert!(
            serde_json::from_value::<AccessKeyResponse>(json).is_err(),
            "response enc of {len} bytes"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HPKE info string tests
// ---------------------------------------------------------------------------

/// §25.12 Vector 25: the access-key HPKE info string the production
/// `build_hpke_info` builds from the spec inputs. The member is the
/// §25.1 fixture identifier hpke member.
#[test]
fn spec_25_vector_25_access_key_hpke_info() {
    let info = build_hpke_info(
        "hpke-test-context",
        "scp:4ggxxxop37nk6djtrfoclzjx6s7bi44zcsf6v4qit2zpoctr5tea",
        42,
    );
    assert_eq!(info.len(), 106, "§25.12 Vector 25 length drift");
    assert_eq!(
        hex::encode(&info),
        "7363702d6163636573732d6b65792d76310000001168706b652d746573742d636f6e74657874\
         000000387363703a3467677878786f7033376e6b36646a7472666f636c7a6a78367337626934\
         347a637366367634716974327a706f63747235746561000000000000002a",
        "§25.12 Vector 25 info drift"
    );
}

#[test]
fn build_hpke_info_uses_correct_domain_separator() {
    let info = build_hpke_info("ctx-1", "did:dht:alice", 0);
    assert!(info.starts_with(b"scp-access-key-v1"));
}

#[test]
fn build_hpke_info_is_deterministic() {
    let info1 = build_hpke_info("ctx-1", "did:dht:alice", 5);
    let info2 = build_hpke_info("ctx-1", "did:dht:alice", 5);
    assert_eq!(info1, info2);
}

#[test]
fn build_hpke_info_differs_by_epoch() {
    let info0 = build_hpke_info("ctx-1", "did:dht:alice", 0);
    let info1 = build_hpke_info("ctx-1", "did:dht:alice", 1);
    assert_ne!(info0, info1);
}

#[test]
fn build_hpke_info_differs_by_context() {
    let info_a = build_hpke_info("ctx-a", "did:dht:alice", 0);
    let info_b = build_hpke_info("ctx-b", "did:dht:alice", 0);
    assert_ne!(info_a, info_b);
}

#[test]
fn build_hpke_info_differs_by_member() {
    let info_alice = build_hpke_info("ctx-1", "did:dht:alice", 0);
    let info_bob = build_hpke_info("ctx-1", "did:dht:bob", 0);
    assert_ne!(info_alice, info_bob);
}

#[test]
fn build_hpke_info_distinct_from_sender_key_info() {
    let access_info = build_hpke_info("ctx-1", "did:dht:alice", 0);
    // Sender key HPKE uses "scp-sender-key-v1" as a flat info string.
    assert!(!access_info.starts_with(b"scp-sender-key"));
}

#[test]
fn build_hpke_info_has_length_prefixes() {
    let info = build_hpke_info("ctx-1", "did:dht:alice", 42);
    let prefix_len = HPKE_INFO_PREFIX.len();

    // After the domain separator, the next 4 bytes are the big-endian
    // length of "ctx-1" (5).
    assert_eq!(
        info.get(prefix_len..prefix_len + 4),
        Some(&5u32.to_be_bytes()[..])
    );

    // After context_id, the next 4 bytes are the big-endian length of
    // "did:dht:alice" (13).
    let member_offset = prefix_len + 4 + 5;
    assert_eq!(
        info.get(member_offset..member_offset + 4),
        Some(&13u32.to_be_bytes()[..])
    );

    // After member_did, the last 8 bytes are the epoch (42).
    let epoch_offset = member_offset + 4 + 13;
    assert_eq!(
        info.get(epoch_offset..epoch_offset + 8),
        Some(&42u64.to_be_bytes()[..])
    );
}

#[test]
fn build_hpke_info_length_prefixes_prevent_boundary_shift() {
    // Without length prefixes, ("ab", "cd") and ("a", "bcd") would
    // produce the same concatenation. With length prefixes they differ.
    let info_a = build_hpke_info("ab", "cd", 0);
    let info_b = build_hpke_info("a", "bcd", 0);
    assert_ne!(info_a, info_b);
}

// ---------------------------------------------------------------------------
// HPKE seal/open roundtrip tests (without KeyCustody)
// ---------------------------------------------------------------------------

#[test]
fn hpke_seal_open_roundtrip() -> TestResult {
    let wrapping_secret = wrapping_key()?;
    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let info = build_hpke_info("ctx-1", "did:dht:alice", 0);
    let aad = build_hpke_aad("ctx-1", "did:dht:alice", 0);

    let (enc, sealed) = hpke::seal(
        &wrapping_secret.public_key(),
        &info,
        &aad,
        access_key.as_bytes(),
    )?;

    // ct is exactly 48 bytes: 32-byte key + 16-byte AEAD tag.
    assert_eq!(sealed.len(), SEALED_KEY_LEN);

    let plaintext = hpke::open(&wrapping_secret, enc.as_bytes(), &info, &aad, &sealed)?;
    assert_eq!(plaintext.as_slice(), access_key.as_bytes());
    Ok(())
}

#[test]
fn hpke_different_info_produces_different_ciphertext() -> TestResult {
    // Sealing the same key under different info strings (different context)
    // must not cross-open: a ciphertext sealed with info_a fails to open
    // with info_b.
    let wrapping_secret = wrapping_key()?;
    let info_a = build_hpke_info("ctx-a", "did:dht:alice", 0);
    let aad_a = build_hpke_aad("ctx-a", "did:dht:alice", 0);
    let info_b = build_hpke_info("ctx-b", "did:dht:alice", 0);
    let aad_b = build_hpke_aad("ctx-b", "did:dht:alice", 0);

    let (enc, sealed) = hpke::seal(&wrapping_secret.public_key(), &info_a, &aad_a, &[42u8; 32])?;

    assert!(
        hpke::open(&wrapping_secret, enc.as_bytes(), &info_b, &aad_b, &sealed).is_err(),
        "different info/aad must fail to open"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Request freshness tests
// ---------------------------------------------------------------------------

#[test]
fn validate_request_freshness_window() -> TestResult {
    let request = unsigned_request(1_000_000)?;
    for (now, fresh) in [
        (1_000_010, true),
        // At exactly REQUEST_MAX_AGE_SECS (300s) age — still within window.
        (1_000_300, true),
        (1_000_301, false),
        // Within REQUEST_MAX_FUTURE_SECS ahead (clock skew, §9.14).
        (999_975, true),
        (999_970, true),
        (999_969, false),
    ] {
        assert_eq!(
            validate_request_freshness(&request, now).is_ok(),
            fresh,
            "now {now}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Signature verification tests
// ---------------------------------------------------------------------------

#[test]
fn verify_ed25519_signature_rejects_wrong_length_pubkey() {
    let result = verify_ed25519_signature(&[0u8; 16], b"msg", &[0u8; 64]);
    assert!(matches!(result, Err(AccessKeyError::VerificationFailed(_))));
}

#[test]
fn verify_ed25519_signature_rejects_wrong_length_signature() {
    let result = verify_ed25519_signature(&[0u8; 32], b"msg", &[0u8; 32]);
    assert!(matches!(result, Err(AccessKeyError::VerificationFailed(_))));
}

#[test]
fn handle_access_key_request_rejects_invalid_signature() -> TestResult {
    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let mut request = unsigned_request(1_000_000)?;
    request.requester_did = "did:dht:bob".to_owned();

    // Bob resolves to a key the all-zero signature does not verify under.
    let result = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver(&[("did:dht:bob", random_signing_key().verifying_key())]),
        &access_key,
        1_000_000,
        &mut NonceDedup::new(),
    );
    assert!(
        matches!(&result, Err(AccessKeyError::VerificationFailed(m)) if m.contains("signature")),
        "expected a signature failure, got {result:?}"
    );
    Ok(())
}

/// A correctly signed request one second past the 300-second window is
/// refused before any seal; the same request inside the window is the
/// positive control.
#[test]
fn handle_access_key_request_rejects_stale_request() -> TestResult {
    let bob = random_signing_key();
    let resolver = resolver(&[("did:dht:bob", bob.verifying_key())]);
    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let request = signed_request(&bob, "did:dht:bob", "ctx-1", wrap_key(4)?, 1_000_000)?;

    let result = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver,
        &access_key,
        1_000_000 + REQUEST_MAX_AGE_SECS + 1,
        &mut NonceDedup::new(),
    );
    assert!(
        matches!(result, Err(AccessKeyError::StaleRequest)),
        "{result:?}"
    );
    handle_access_key_request(
        &request,
        "ctx-1",
        &resolver,
        &access_key,
        1_000_000 + REQUEST_MAX_AGE_SECS,
        &mut NonceDedup::new(),
    )?;
    Ok(())
}

/// Spec 09 §9.17.1: a holder answers only requests for the context it
/// serves. A correctly signed request naming another context is rejected
/// before any seal; the same request against its own context is the
/// positive control.
#[test]
fn handle_access_key_request_rejects_another_context() -> TestResult {
    let bob = random_signing_key();
    let resolver = resolver(&[("did:dht:bob", bob.verifying_key())]);
    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let request = signed_request(
        &bob,
        "did:dht:bob",
        "ctx-other",
        wrap_key(4)?,
        1_700_000_000,
    )?;

    let result = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver,
        &access_key,
        1_700_000_000,
        &mut NonceDedup::new(),
    );
    assert!(
        matches!(
            &result,
            Err(AccessKeyError::ContextMismatch { expected, actual })
                if expected == "ctx-1" && actual == "ctx-other"
        ),
        "expected ContextMismatch, got {result:?}"
    );

    handle_access_key_request(
        &request,
        "ctx-other",
        &resolver,
        &generate_access_key("ctx-other", "did:dht:alice"),
        1_700_000_000,
        &mut NonceDedup::new(),
    )?;
    Ok(())
}

/// The holder resolves the verification key from the DID the request
/// claims. Mallory signing with her own key while claiming to be Bob is
/// rejected, whatever key she presents; Bob's own request is the positive
/// control, and a DID that resolves to no key fails closed.
#[test]
fn handle_access_key_request_verifies_against_the_claimed_did() -> TestResult {
    let bob = random_signing_key();
    let mallory = random_signing_key();
    let resolver = resolver(&[
        ("did:dht:bob", bob.verifying_key()),
        ("did:dht:mallory", mallory.verifying_key()),
    ]);
    let access_key = generate_access_key("ctx-1", "did:dht:alice");

    let forged = signed_request(
        &mallory,
        "did:dht:bob",
        "ctx-1",
        wrap_key(5)?,
        1_700_000_000,
    )?;
    let result = handle_access_key_request(
        &forged,
        "ctx-1",
        &resolver,
        &access_key,
        1_700_000_000,
        &mut NonceDedup::new(),
    );
    assert!(
        matches!(&result, Err(AccessKeyError::VerificationFailed(_))),
        "a request Mallory signed claiming Bob must fail, got {result:?}"
    );

    let unknown = signed_request(&bob, "did:dht:carol", "ctx-1", wrap_key(5)?, 1_700_000_000)?;
    let result = handle_access_key_request(
        &unknown,
        "ctx-1",
        &resolver,
        &access_key,
        1_700_000_000,
        &mut NonceDedup::new(),
    );
    assert!(
        matches!(&result, Err(AccessKeyError::VerificationFailed(m)) if m.contains("no #active key")),
        "an unresolvable requester must fail closed, got {result:?}"
    );

    let genuine = signed_request(&bob, "did:dht:bob", "ctx-1", wrap_key(5)?, 1_700_000_000)?;
    handle_access_key_request(
        &genuine,
        "ctx-1",
        &resolver,
        &access_key,
        1_700_000_000,
        &mut NonceDedup::new(),
    )?;
    Ok(())
}

/// Full HPKE distribution: a real Ed25519 request is answered, the response
/// opens with the software wrapping key, and a replay is refused.
#[test]
fn hpke_distribution_e2e_with_real_signing() -> TestResult {
    let mut nonce_dedup = NonceDedup::new();
    let bob = random_signing_key();
    let resolver = resolver(&[("did:dht:bob", bob.verifying_key())]);
    let wrapping_secret = wrapping_key()?;
    let timestamp = 1_700_000_000_u64;
    let request = signed_request(
        &bob,
        "did:dht:bob",
        "ctx-1",
        wrapping_secret.public_key(),
        timestamp,
    )?;

    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let response_bytes = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver,
        &access_key,
        timestamp,
        &mut nonce_dedup,
    )?;
    let response: AccessKeyResponse = serde_json::from_slice(&response_bytes)?;
    assert_eq!(response.context_id, "ctx-1");
    assert_eq!(response.member_did, "did:dht:alice");
    assert_eq!(response.epoch, 0);
    assert_eq!(response.ephemeral_pubkey.as_bytes().len(), ENC_LEN);

    let info = build_hpke_info("ctx-1", "did:dht:alice", 0);
    let aad = build_hpke_aad("ctx-1", "did:dht:alice", 0);
    let plaintext = hpke::open(
        &wrapping_secret,
        response.ephemeral_pubkey.as_bytes(),
        &info,
        &aad,
        &response.hpke_sealed_key,
    )?;
    assert_eq!(plaintext.as_slice(), access_key.as_bytes());

    let replay = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver,
        &access_key,
        timestamp,
        &mut nonce_dedup,
    );
    assert!(
        matches!(replay, Err(AccessKeyError::ReplayedNonce)),
        "{replay:?}"
    );
    Ok(())
}

#[test]
fn nonce_included_in_request_hash() -> TestResult {
    let key = wrap_key(1)?;
    let hash_a = compute_request_hash("ctx-1", "did:dht:bob", 100, &key, &[0xAA; 16])?;
    let hash_b = compute_request_hash("ctx-1", "did:dht:bob", 100, &key, &[0xBB; 16])?;
    assert_ne!(hash_a, hash_b);
    Ok(())
}

/// §9.5.2 `AccessKeyRequest` table: the signed preimage is the domain
/// separator, then `context_id` and `requester_did` (4-byte BE length +
/// UTF-8), `timestamp` (8-byte BE), the 1,665-byte wrapping key and the
/// 16-byte nonce, in that order. Rebuilt here byte by byte from the table,
/// not through the canonical encoder; the Ed25519 hash is its SHA-256.
#[test]
fn request_hash_matches_spec_field_order() -> TestResult {
    use sha2::{Digest, Sha256};

    let context_id = "ctx-spec";
    let requester_did = "did:dht:requester";
    let timestamp = 1_700_000_000_u64;
    let wrapping_pubkey = wrap_key(5)?;
    let nonce = [0x5Au8; ACCESS_KEY_NONCE_SIZE];

    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"SCP-ACCESS-KEY-REQUEST-V1:");
    preimage.extend_from_slice(&u32::try_from(context_id.len())?.to_be_bytes());
    preimage.extend_from_slice(context_id.as_bytes());
    preimage.extend_from_slice(&u32::try_from(requester_did.len())?.to_be_bytes());
    preimage.extend_from_slice(requester_did.as_bytes());
    preimage.extend_from_slice(&timestamp.to_be_bytes());
    preimage.extend_from_slice(wrapping_pubkey.as_bytes());
    preimage.extend_from_slice(&nonce);
    assert_eq!(preimage.len(), 26 + 4 + 8 + 4 + 17 + 8 + 1665 + 16);

    let whole = request_preimage(
        context_id,
        requester_did,
        timestamp,
        &wrapping_pubkey,
        &nonce,
    )?;
    assert_eq!(
        whole.as_bytes(),
        preimage.as_slice(),
        "§9.5.2 preimage drift"
    );
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(
        compute_request_hash(
            context_id,
            requester_did,
            timestamp,
            &wrapping_pubkey,
            &nonce
        )?,
        expected,
        "§9.5.2 AccessKeyRequest hash drift"
    );
    Ok(())
}

/// A request built by `request_access_key` (custody-held MLKEM1024-P384
/// wrapping key, custody Ed25519 signature) verifies against the signer's
/// public key, its wrapping key is 1,665 bytes, and a tampered timestamp
/// does not verify.
#[tokio::test]
async fn request_access_key_signs_and_verifies() -> TestResult {
    let custody = InMemoryKeyCustody::new();
    let signing_key = custody.generate_keypair(KeyType::Ed25519).await?;
    let signing_pub = custody.public_key(&signing_key).await?;
    let result = request_with(&custody, &signing_key).await?;
    let request: AccessKeyRequest = serde_json::from_slice(&result.request_message)?;
    assert_eq!(request.wrapping_pubkey.as_bytes().len(), PUBLIC_KEY_LEN);
    assert!(verify_access_key_request(&request, signing_pub.as_bytes())?);

    let mut tampered = request;
    tampered.timestamp += 1;
    assert!(!verify_access_key_request(
        &tampered,
        signing_pub.as_bytes()
    )?);
    Ok(())
}

/// Custody round trip: the requester's custody-held MLKEM1024-P384 key
/// opens what the responder sealed through one `KeyCustody::decapsulate`;
/// the wire `enc` is 1,665 bytes.
#[tokio::test]
async fn access_key_hpke_round_trips_mlkem1024p384() -> TestResult {
    let custody = KemCountingCustody::new();
    let signing_key = custody.generate_keypair(KeyType::Ed25519).await?;
    let signing_pub = custody.public_key(&signing_key).await?;
    let result = request_with(&custody, &signing_key).await?;
    let request: AccessKeyRequest = serde_json::from_slice(&result.request_message)?;

    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let signing_pub = ed25519_dalek::VerifyingKey::from_bytes(signing_pub.as_bytes().try_into()?)?;
    let response_bytes = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver(&[("did:dht:alice", signing_pub)]),
        &access_key,
        request.timestamp,
        &mut NonceDedup::new(),
    )?;
    let response: AccessKeyResponse = serde_json::from_slice(&response_bytes)?;
    assert_eq!(response.ephemeral_pubkey.as_bytes().len(), ENC_LEN);

    let opened = open_access_key_response(&custody, &result.wrapping_key_handle, &response).await?;
    assert_eq!(opened.as_bytes(), access_key.as_bytes());
    assert_eq!(opened.epoch(), access_key.epoch());
    assert_eq!(custody.decapsulate_calls(), 1);
    Ok(())
}

/// A response whose epoch was changed after sealing does not open: the
/// epoch is in the seal's `info` and `aad`.
#[tokio::test]
async fn open_access_key_response_refuses_another_epoch() -> TestResult {
    let custody = InMemoryKeyCustody::new();
    let handle = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    let public = MlKem1024P384PublicKey::from_bytes(custody.public_key(&handle).await?.as_bytes())?;
    let bob = random_signing_key();
    let request = signed_request(&bob, "did:dht:bob", "ctx-1", public, 1_700_000_000)?;
    let access_key = generate_access_key("ctx-1", "did:dht:alice");
    let bytes = handle_access_key_request(
        &request,
        "ctx-1",
        &resolver(&[("did:dht:bob", bob.verifying_key())]),
        &access_key,
        1_700_000_000,
        &mut NonceDedup::new(),
    )?;
    let mut response: AccessKeyResponse = serde_json::from_slice(&bytes)?;
    response.epoch += 1;
    let result = open_access_key_response(&custody, &handle, &response).await;
    assert!(
        matches!(result, Err(AccessKeyError::HpkeDecryptionFailed(_))),
        "{result:?}"
    );
    Ok(())
}
