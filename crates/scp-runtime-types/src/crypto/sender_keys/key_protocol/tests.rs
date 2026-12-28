//! Tests of the sender-key protocol's custody operations: each message is
//! signed and verified with the Ed25519 key custody holds, each seal
//! round-trips under MLKEM1024-P384 through `KeyCustody::decapsulate`
//! (`09-security-model.md` §9.5, §9.16.2), and each custody failure keeps
//! its type.

use std::collections::HashSet;

use scp_clock::Clock;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};

use super::*;
use crate::crypto::kem_counting_custody::KemCountingCustody;
use crate::crypto::key_loss_custody::{KeyLoss, KeyLossCustody};
use scp_crypto::mlkem1024p384::{ENC_LEN, MlKem1024P384PrivateKey, PUBLIC_KEY_LEN, encapsulate};
use scp_protocol::crypto::sender_keys::key_protocol_verify::{
    BLOCK_NOTIFICATION_FRESHNESS_MS, REQUEST_FRESHNESS_SECS,
};

/// Creates a test custody and an Ed25519 signing key.
async fn setup() -> (InMemoryKeyCustody, KeyHandle) {
    let custody = InMemoryKeyCustody::new();
    let key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
    (custody, key)
}

/// Creates test fixtures for sender key request handling tests.
///
/// Returns `(bob_custody, bob_signing_key, bob_public_key, sender_key)`.
async fn setup_request_test_fixtures() -> (
    InMemoryKeyCustody,
    KeyHandle,
    scp_platform::traits::PublicKey,
    SenderKey,
) {
    let bob_custody = InMemoryKeyCustody::new();
    let bob_signing_key = bob_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let bob_pubkey = bob_custody.public_key(&bob_signing_key).await.unwrap();
    let sender_key = generate_sender_key();
    (bob_custody, bob_signing_key, bob_pubkey, sender_key)
}

// -------------------------------------------------------------------
// SenderKeyEpochAdvance tests
// -------------------------------------------------------------------

/// A destroyed signing key fails the epoch advance with a typed
/// key-not-found custody failure, which every bridge reports as
/// `SCP-CRYPTO-4006`.
#[tokio::test]
async fn epoch_advance_with_a_destroyed_key_is_custody_key_not_found() {
    let (custody, signing_key) = setup().await;
    custody.destroy_key(&signing_key).await.unwrap();
    let err = publish_sender_key_epoch_advance(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        5,
        SigningKeyId::Active,
    )
    .await
    .expect_err("an epoch advance under a destroyed key must fail");
    assert!(
        matches!(&err, SenderKeyError::Custody(failure) if failure.is_key_not_found()),
        "expected SenderKeyError::Custody key-not-found, got {err:?}"
    );
}

// -------------------------------------------------------------------
// Custody key-not-found: one test per custody call. Each asserts the
// typed failure every bridge reports as `SCP-CRYPTO-4006`.
// -------------------------------------------------------------------

fn assert_key_not_found<T: std::fmt::Debug>(result: Result<T, SenderKeyError>, step: &str) {
    let err = result.expect_err(step);
    assert!(
        matches!(&err, SenderKeyError::Custody(failure) if failure.is_key_not_found()),
        "{step}: expected SenderKeyError::Custody key-not-found, got {err:?}"
    );
}

async fn request_with(
    custody: &impl KeyCustody,
    signing_key: &KeyHandle,
) -> Result<SenderKeyRequestResult, SenderKeyError> {
    request_sender_key(
        custody,
        signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &scp_clock::SystemClock,
    )
    .await
}

/// A response whose `enc` is a real MLKEM1024-P384 encapsulation, so `open`
/// reaches custody. The sealed key is never opened by these tests.
fn response_with_valid_enc() -> SenderKeyResponse {
    let recipient = MlKem1024P384PrivateKey::generate().unwrap();
    let (enc, _) = encapsulate(&recipient.public_key()).unwrap();
    SenderKeyResponse {
        sender_did: "did:dht:alice".to_owned(),
        epoch: 1,
        hpke_sealed_key: [0u8; SEALED_KEY_LEN],
        ephemeral_pubkey: enc,
        request_nonce: [0u8; REQUEST_NONCE_SIZE],
    }
}

/// Re-encodes the named-map `MessagePack` form of `value` with `field`
/// replaced by the binary `bytes`, as a peer could put on the wire.
fn with_wire_field(value: &impl serde::Serialize, field: &str, bytes: &[u8]) -> Vec<u8> {
    let encoded = rmp_serde::to_vec_named(value).unwrap();
    let mut map = rmpv::decode::read_value(&mut encoded.as_slice()).unwrap();
    let rmpv::Value::Map(entries) = &mut map else {
        panic!("a named struct encodes as a map");
    };
    let entry = entries
        .iter_mut()
        .find(|(k, _)| k.as_str() == Some(field))
        .unwrap();
    entry.1 = rmpv::Value::Binary(bytes.to_vec());
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &map).unwrap();
    out
}

/// §9.5: a wire key that is not a 1,665-byte MLKEM1024-P384 value fails at
/// decode, in the request's `wrapping_pubkey` and the response's
/// `ephemeral_pubkey` (`enc`), so no hash, seal or decapsulation reads it.
/// The positive control re-encodes each field with valid bytes through the
/// same path; each refusal names the length read.
#[test]
fn sender_key_wire_keys_reject_invalid_encodings_at_decode() {
    let wrapping_pubkey = MlKem1024P384PrivateKey::generate().unwrap().public_key();
    let request = SenderKeyRequest {
        requester_did: "did:dht:bob".to_owned(),
        sender_did: "did:dht:alice".to_owned(),
        epoch: 1,
        wrapping_pubkey: wrapping_pubkey.clone(),
        nonce: [0u8; REQUEST_NONCE_SIZE],
        timestamp: 1_700_000_000,
        signature: [0u8; 64],
    };
    let response = response_with_valid_enc();
    let valid_key = wrapping_pubkey.as_bytes().to_vec();
    let valid_enc = response.ephemeral_pubkey.as_bytes().to_vec();
    assert_eq!(valid_key.len(), PUBLIC_KEY_LEN);
    assert_eq!(valid_enc.len(), ENC_LEN);

    let decoded: SenderKeyRequest =
        rmp_serde::from_slice(&with_wire_field(&request, "wrapping_pubkey", &valid_key)).unwrap();
    assert_eq!(decoded.wrapping_pubkey, wrapping_pubkey);
    let decoded: SenderKeyResponse =
        rmp_serde::from_slice(&with_wire_field(&response, "ephemeral_pubkey", &valid_enc)).unwrap();
    assert_eq!(
        decoded.ephemeral_pubkey.as_bytes(),
        response.ephemeral_pubkey.as_bytes()
    );

    for len in [32, 65, 1664, 1666] {
        let request_err = rmp_serde::from_slice::<SenderKeyRequest>(&with_wire_field(
            &request,
            "wrapping_pubkey",
            &vec![0x04; len],
        ))
        .unwrap_err()
        .to_string();
        assert!(
            request_err.contains(&format!(
                "1,665-byte MLKEM1024-P384 public key, got {len} bytes"
            )),
            "{len}: {request_err}"
        );
        let response_err = rmp_serde::from_slice::<SenderKeyResponse>(&with_wire_field(
            &response,
            "ephemeral_pubkey",
            &vec![0x04; len],
        ))
        .unwrap_err()
        .to_string();
        assert!(
            response_err.contains(&format!("1,665-byte MLKEM1024-P384 enc, got {len} bytes")),
            "{len}: {response_err}"
        );
    }
}

#[tokio::test]
async fn request_sender_key_wrapping_key_generation_is_custody_key_not_found() {
    let custody = KeyLossCustody::new(KeyLoss::OnGenerate);
    let signing_key = custody
        .inner
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    assert_key_not_found(
        request_with(&custody, &signing_key).await,
        "wrapping key generation",
    );
}

#[tokio::test]
async fn request_sender_key_wrapping_public_key_is_custody_key_not_found() {
    let custody = KeyLossCustody::new(KeyLoss::AfterGenerate);
    let signing_key = custody
        .inner
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    assert_key_not_found(
        request_with(&custody, &signing_key).await,
        "wrapping public key read",
    );
}

#[tokio::test]
async fn request_sender_key_with_a_destroyed_signing_key_is_custody_key_not_found() {
    let (custody, signing_key) = setup().await;
    custody.destroy_key(&signing_key).await.unwrap();
    assert_key_not_found(
        request_with(&custody, &signing_key).await,
        "request signing",
    );
}

#[tokio::test]
async fn open_sender_key_response_with_a_destroyed_wrapping_key_is_custody_key_not_found() {
    let custody = InMemoryKeyCustody::new();
    let wrapping_key = custody
        .generate_keypair(KeyType::HpkeMlKem1024P384)
        .await
        .unwrap();
    custody.destroy_key(&wrapping_key).await.unwrap();
    assert_key_not_found(
        open_sender_key_response(
            &custody,
            &wrapping_key,
            "ctx-1",
            "did:dht:alice",
            &response_with_valid_enc(),
        )
        .await,
        "decapsulation",
    );
}

/// A response naming a sender other than the MLS sender is refused from
/// its public field, with no custody call; the same response under its
/// real sender reaches custody (positive control).
#[tokio::test]
async fn open_sender_key_response_refuses_a_wrong_sender_before_custody() {
    let custody = KemCountingCustody::new();
    let wrapping_key = custody
        .generate_keypair(KeyType::HpkeMlKem1024P384)
        .await
        .unwrap();
    let response = response_with_valid_enc();

    let refused = open_sender_key_response(
        &custody,
        &wrapping_key,
        "ctx-1",
        "did:dht:mallory",
        &response,
    )
    .await;
    assert!(
        matches!(
            &refused,
            Err(SenderKeyError::SenderMismatch { claimed, mls_sender })
                if claimed == "did:dht:alice" && mls_sender == "did:dht:mallory"
        ),
        "a wrong sender is SenderMismatch: {refused:?}"
    );
    assert_eq!(
        custody.decapsulate_calls(),
        0,
        "no decapsulate for a wrong sender"
    );

    // The `enc` was made for another key and the sealed key is all zeros,
    // so the open fails after the decapsulation; the real sender passes the
    // check and reaches custody.
    let opened =
        open_sender_key_response(&custody, &wrapping_key, "ctx-1", "did:dht:alice", &response)
            .await;
    assert!(
        matches!(opened, Err(SenderKeyError::HpkeDecryptionFailed(_))),
        "the real sender reaches the open: {opened:?}"
    );
    assert_eq!(
        custody.decapsulate_calls(),
        1,
        "the real sender reaches decapsulate"
    );
}

#[tokio::test]
async fn open_sender_key_response_decapsulation_is_custody_key_not_found() {
    let custody = KeyLossCustody::new(KeyLoss::OnDecapsulate);
    let wrapping_key = custody
        .generate_keypair(KeyType::HpkeMlKem1024P384)
        .await
        .unwrap();
    assert_key_not_found(
        open_sender_key_response(
            &custody,
            &wrapping_key,
            "ctx-1",
            "did:dht:alice",
            &response_with_valid_enc(),
        )
        .await,
        "decapsulation",
    );
}

#[tokio::test]
async fn send_block_notification_with_a_destroyed_key_is_custody_key_not_found() {
    let (custody, signing_key) = setup().await;
    custody.destroy_key(&signing_key).await.unwrap();
    assert_key_not_found(
        send_block_notification(
            &custody,
            &signing_key,
            "ctx-1",
            "did:dht:alice",
            "did:dht:dave",
            SigningKeyId::Active,
            &scp_clock::SystemClock,
        )
        .await,
        "block notification signing",
    );
}

#[tokio::test]
async fn rotate_sender_key_for_block_with_a_destroyed_key_is_custody_key_not_found() {
    let (custody, signing_key) = setup().await;
    custody.destroy_key(&signing_key).await.unwrap();
    let mut block_list = HashSet::new();
    assert_key_not_found(
        rotate_sender_key_for_block(
            &custody,
            &signing_key,
            &RotateForBlockParams {
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                current_epoch: 3,
                blocked_did: "did:dht:dave",
                signer_key_ref: SigningKeyId::Active,
            },
            &mut block_list,
        )
        .await,
        "epoch advance signing during block rotation",
    );
}

#[tokio::test]
async fn epoch_advance_creation_and_signature_verification() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let message = publish_sender_key_epoch_advance(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        5,
        SigningKeyId::Active,
    )
    .await
    .unwrap();

    let advance: SenderKeyEpochAdvance = rmp_serde::from_slice(&message).unwrap();
    assert_eq!(advance.sender_did, "did:dht:alice");
    assert_eq!(advance.epoch, 5);
    assert_eq!(advance.signer_key_ref, SigningKeyId::Active);

    let valid = verify_epoch_advance(&advance, "ctx-1", pubkey.as_bytes()).unwrap();
    assert!(valid, "epoch advance signature should be valid");
}

#[tokio::test]
async fn epoch_advance_rejects_wrong_context() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let message = publish_sender_key_epoch_advance(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        5,
        SigningKeyId::Active,
    )
    .await
    .unwrap();

    let advance: SenderKeyEpochAdvance = rmp_serde::from_slice(&message).unwrap();

    // Verify with wrong context_id should fail.
    let valid = verify_epoch_advance(&advance, "ctx-WRONG", pubkey.as_bytes()).unwrap();
    assert!(!valid, "wrong context should invalidate signature");
}

#[tokio::test]
async fn epoch_advance_rejects_wrong_key() {
    let (custody, signing_key) = setup().await;
    let other_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
    let wrong_pubkey = custody.public_key(&other_key).await.unwrap();

    let message = publish_sender_key_epoch_advance(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        5,
        SigningKeyId::Active,
    )
    .await
    .unwrap();

    let advance: SenderKeyEpochAdvance = rmp_serde::from_slice(&message).unwrap();
    let valid = verify_epoch_advance(&advance, "ctx-1", wrong_pubkey.as_bytes()).unwrap();
    assert!(!valid, "wrong public key should invalidate signature");
}

#[tokio::test]
async fn epoch_advance_serde_defaults_signer_key_ref_to_active() {
    // Simulate an old-format message without signer_key_ref by
    // constructing a minimal struct that omits the field.
    #[derive(serde::Serialize)]
    struct LegacyAdvance {
        sender_did: String,
        epoch: u64,
        #[serde(with = "serde_bytes")]
        signature: Vec<u8>,
    }

    let (custody, signing_key) = setup().await;

    let message = publish_sender_key_epoch_advance(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        5,
        SigningKeyId::Active,
    )
    .await
    .unwrap();

    let advance: SenderKeyEpochAdvance = rmp_serde::from_slice(&message).unwrap();
    let legacy = LegacyAdvance {
        sender_did: advance.sender_did.clone(),
        epoch: advance.epoch,
        signature: advance.signature.to_vec(),
    };
    let legacy_bytes = rmp_serde::to_vec_named(&legacy).unwrap();
    let deserialized: SenderKeyEpochAdvance = rmp_serde::from_slice(&legacy_bytes).unwrap();

    assert_eq!(
        deserialized.signer_key_ref,
        SigningKeyId::Active,
        "missing signer_key_ref should default to Active"
    );
}

// -------------------------------------------------------------------
// SenderKeyRequest/Response roundtrip with HPKE
// -------------------------------------------------------------------

#[tokio::test]
async fn request_response_roundtrip_with_hpke() {
    // Setup: Alice (sender/responder) and Bob (requester).
    let alice_custody = InMemoryKeyCustody::new();
    let _alice_signing_key = alice_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();

    let bob_custody = InMemoryKeyCustody::new();
    let bob_signing_key = bob_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let bob_pubkey = bob_custody.public_key(&bob_signing_key).await.unwrap();

    let sender_key = generate_sender_key();
    let sender_key_bytes = *sender_key.as_bytes();

    // Bob creates a request for Alice's key.
    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    // Alice handles the request (no membership gate — backward compat).
    let block_list = HashSet::new();
    let mut nonce_dedup = NonceDedup::new();
    let response_bytes = handle_sender_key_request(
        &request,
        bob_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response_bytes.is_some(),
        "non-blocked requester should get a response"
    );
    let response: SenderKeyResponse = rmp_serde::from_slice(&response_bytes.unwrap()).unwrap();

    assert_eq!(response.sender_did, "did:dht:alice");
    assert_eq!(response.epoch, 1);
    // MLKEM1024-P384: `enc` is 1,665 bytes, the sealed key 32 + 16 bytes.
    assert_eq!(response.ephemeral_pubkey.as_bytes().len(), ENC_LEN);
    assert_eq!(response.hpke_sealed_key.len(), 48);

    // Bob opens the response using his wrapping key.
    let recovered_key = open_sender_key_response(
        &bob_custody,
        &request_result.wrapping_key_handle,
        "ctx-1",
        "did:dht:alice",
        &response,
    )
    .await
    .unwrap();

    assert_eq!(
        recovered_key.as_bytes(),
        &sender_key_bytes,
        "recovered sender key should match original"
    );
}

/// PQ-007 criterion 1, sender keys: a request answered by the sender opens
/// to the sender's key through one `KeyCustody::decapsulate`; the wrapping
/// key and the response's `enc` are 1,665 bytes and the seal 48.
#[tokio::test]
async fn sender_key_hpke_round_trips_mlkem1024p384() {
    let (custody, signing_key, pubkey, sender_key) = {
        let custody = KemCountingCustody::new();
        let signing_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let pubkey = custody.public_key(&signing_key).await.unwrap();
        (custody, signing_key, pubkey, generate_sender_key())
    };
    let result = request_sender_key(
        &custody,
        &signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &scp_clock::SystemClock,
    )
    .await
    .unwrap();
    let request: SenderKeyRequest = rmp_serde::from_slice(&result.request_message).unwrap();
    assert_eq!(request.wrapping_pubkey.as_bytes().len(), PUBLIC_KEY_LEN);
    let block_list = HashSet::new();
    let response_bytes = handle_sender_key_request(
        &request,
        pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut NonceDedup::new(),
    )
    .await
    .unwrap()
    .unwrap();
    let response: SenderKeyResponse = rmp_serde::from_slice(&response_bytes).unwrap();
    assert_eq!(response.ephemeral_pubkey.as_bytes().len(), ENC_LEN);
    assert_eq!(response.hpke_sealed_key.len(), SEALED_KEY_LEN);
    let opened = open_sender_key_response(
        &custody,
        &result.wrapping_key_handle,
        "ctx-1",
        "did:dht:alice",
        &response,
    )
    .await
    .unwrap();
    assert_eq!(opened.as_bytes(), sender_key.as_bytes());
    assert_eq!(custody.decapsulate_calls(), 1);
}

#[tokio::test]
async fn request_signature_verification() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let clock = scp_clock::SystemClock;
    let result = request_sender_key(
        &custody,
        &signing_key,
        "did:dht:bob",
        "did:dht:alice",
        3,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&result.request_message).unwrap();

    let valid = verify_sender_key_request(&request, pubkey.as_bytes()).unwrap();
    assert!(valid, "request signature should be valid");
}

#[tokio::test]
async fn request_rejects_wrong_signer() {
    let custody = InMemoryKeyCustody::new();
    let signing_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
    let other_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
    let wrong_pubkey = custody.public_key(&other_key).await.unwrap();

    let clock = scp_clock::SystemClock;
    let result = request_sender_key(
        &custody,
        &signing_key,
        "did:dht:bob",
        "did:dht:alice",
        3,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&result.request_message).unwrap();

    let valid = verify_sender_key_request(&request, wrong_pubkey.as_bytes()).unwrap();
    assert!(!valid, "wrong signer should invalidate request signature");
}

// -------------------------------------------------------------------
// Block list enforcement
// -------------------------------------------------------------------

#[tokio::test]
async fn blocked_requester_gets_no_response() {
    let bob_custody = InMemoryKeyCustody::new();
    let bob_signing_key = bob_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let bob_pubkey = bob_custody.public_key(&bob_signing_key).await.unwrap();

    let sender_key = generate_sender_key();

    // Bob creates a request.
    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    // Alice has Bob on her block list.
    let mut block_list = HashSet::new();
    block_list.insert("did:dht:bob".into());

    let mut nonce_dedup = NonceDedup::new();
    let response = handle_sender_key_request(
        &request,
        bob_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response.is_none(),
        "blocked requester should receive no response"
    );
}

#[tokio::test]
async fn unblocked_requester_gets_response() {
    let bob_custody = InMemoryKeyCustody::new();
    let bob_signing_key = bob_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let bob_pubkey = bob_custody.public_key(&bob_signing_key).await.unwrap();

    let sender_key = generate_sender_key();

    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    // Block list has someone else, not Bob.
    let mut block_list = HashSet::new();
    block_list.insert("did:dht:dave".into());

    let mut nonce_dedup = NonceDedup::new();
    let response = handle_sender_key_request(
        &request,
        bob_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response.is_some(),
        "unblocked requester should receive a response"
    );
}

// -------------------------------------------------------------------
// Membership gate — Sybil defense (BLACK-006)
// -------------------------------------------------------------------

#[tokio::test]
async fn non_member_rejected_when_context_members_provided() {
    let sybil_custody = InMemoryKeyCustody::new();
    let sybil_signing_key = sybil_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let sybil_pubkey = sybil_custody.public_key(&sybil_signing_key).await.unwrap();

    let sender_key = generate_sender_key();

    // Sybil identity creates a request.
    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &sybil_custody,
        &sybil_signing_key,
        "did:dht:sybil",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    let block_list: HashSet<String> = HashSet::new();

    // Context members do NOT include the Sybil identity.
    let mut members = HashSet::new();
    members.insert("did:dht:alice".to_owned());
    members.insert("did:dht:bob".to_owned());

    let mut nonce_dedup = NonceDedup::new();
    let result = handle_sender_key_request(
        &request,
        sybil_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: Some(&members),
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await;

    assert!(
        matches!(result, Err(SenderKeyError::NotContextMember { .. })),
        "non-member Sybil DID should be rejected, got {result:?}"
    );
}

#[tokio::test]
async fn member_allowed_when_context_members_provided() {
    let bob_custody = InMemoryKeyCustody::new();
    let bob_signing_key = bob_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let bob_pubkey = bob_custody.public_key(&bob_signing_key).await.unwrap();

    let sender_key = generate_sender_key();

    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    let block_list: HashSet<String> = HashSet::new();

    // Context members include Bob.
    let mut members = HashSet::new();
    members.insert("did:dht:alice".to_owned());
    members.insert("did:dht:bob".to_owned());

    let mut nonce_dedup = NonceDedup::new();
    let response = handle_sender_key_request(
        &request,
        bob_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: Some(&members),
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response.is_some(),
        "member should receive a response when context_members is provided"
    );
}

// -------------------------------------------------------------------
// expand_block_list + Sybil (async E2E test)
// -------------------------------------------------------------------

#[tokio::test]
async fn expanded_block_list_blocks_sybil_identity() {
    // End-to-end: Dave is blocked. Dave's Sybil alias is linked.
    // The expanded block list should block the Sybil alias too.
    let sybil_custody = InMemoryKeyCustody::new();
    let sybil_signing_key = sybil_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let sybil_pubkey = sybil_custody.public_key(&sybil_signing_key).await.unwrap();

    let sender_key = generate_sender_key();

    // Sybil identity requests the key.
    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &sybil_custody,
        &sybil_signing_key,
        "did:dht:dave-alt",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    // Original block list only has Dave.
    let mut block_list = HashSet::new();
    block_list.insert("did:dht:dave".to_owned());

    // Expand with identity links.
    let expanded = expand_block_list(&block_list, |did| {
        if did == "did:dht:dave" {
            vec!["did:dht:dave-alt".to_owned()]
        } else {
            vec![]
        }
    });

    let mut nonce_dedup = NonceDedup::new();
    let response = handle_sender_key_request(
        &request,
        sybil_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &expanded,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response.is_none(),
        "Sybil alias should be blocked via expanded block list"
    );
}

// -------------------------------------------------------------------
// Block notification tests
// -------------------------------------------------------------------

#[tokio::test]
async fn block_notification_creation_and_verification() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let clock = scp_clock::SystemClock;
    let message = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let notification: BlockNotification = rmp_serde::from_slice(&message).unwrap();
    assert_eq!(notification.notification_type, "block");
    assert_eq!(notification.blocker, "did:dht:alice");
    assert_eq!(notification.blocked, "did:dht:dave");
    assert_eq!(notification.signing_key_id, SigningKeyId::Active);
    assert!(notification.timestamp > 0);

    let valid = verify_block_notification(&notification, "ctx-1", pubkey.as_bytes()).unwrap();
    assert!(valid, "block notification signature should be valid");
}

#[tokio::test]
async fn block_notification_rejects_wrong_context() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let clock = scp_clock::SystemClock;
    let message = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let notification: BlockNotification = rmp_serde::from_slice(&message).unwrap();
    let valid = verify_block_notification(&notification, "ctx-WRONG", pubkey.as_bytes()).unwrap();
    assert!(!valid, "wrong context should invalidate block notification");
}

#[tokio::test]
async fn block_notification_rejects_wrong_key() {
    let (custody, signing_key) = setup().await;
    let other_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
    let wrong_pubkey = custody.public_key(&other_key).await.unwrap();

    let clock = scp_clock::SystemClock;
    let message = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let notification: BlockNotification = rmp_serde::from_slice(&message).unwrap();
    let valid = verify_block_notification(&notification, "ctx-1", wrong_pubkey.as_bytes()).unwrap();
    assert!(!valid, "wrong key should invalidate block notification");
}

// -------------------------------------------------------------------
// rotate_sender_key_for_block flow
// -------------------------------------------------------------------

#[tokio::test]
async fn rotate_sender_key_for_block_increments_epoch_and_blocks() {
    let (custody, signing_key) = setup().await;
    let pubkey = custody.public_key(&signing_key).await.unwrap();

    let mut block_list = HashSet::new();
    let current_epoch = 3;

    let result = rotate_sender_key_for_block(
        &custody,
        &signing_key,
        &RotateForBlockParams {
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            current_epoch,
            blocked_did: "did:dht:dave",
            signer_key_ref: SigningKeyId::Active,
        },
        &mut block_list,
    )
    .await
    .unwrap();

    // Epoch should be incremented.
    assert_eq!(result.new_epoch, 4);

    // Block list should contain the blocked DID.
    assert!(block_list.contains("did:dht:dave"));

    // The epoch advance message should be valid.
    let advance: SenderKeyEpochAdvance =
        rmp_serde::from_slice(&result.epoch_advance_message).unwrap();
    assert_eq!(advance.epoch, 4);
    assert_eq!(advance.sender_did, "did:dht:alice");

    let valid = verify_epoch_advance(&advance, "ctx-1", pubkey.as_bytes()).unwrap();
    assert!(valid, "epoch advance from rotate should be valid");

    // New key should be 32 bytes.
    assert_eq!(result.new_key.as_bytes().len(), 32);
}

#[tokio::test]
async fn rotate_sender_key_for_block_multiple_blocks_accumulate() {
    let (custody, signing_key) = setup().await;

    let mut block_list = HashSet::new();

    let result1 = rotate_sender_key_for_block(
        &custody,
        &signing_key,
        &RotateForBlockParams {
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            current_epoch: 0,
            blocked_did: "did:dht:dave",
            signer_key_ref: SigningKeyId::Active,
        },
        &mut block_list,
    )
    .await
    .unwrap();

    let result2 = rotate_sender_key_for_block(
        &custody,
        &signing_key,
        &RotateForBlockParams {
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            current_epoch: result1.new_epoch,
            blocked_did: "did:dht:eve",
            signer_key_ref: SigningKeyId::Active,
        },
        &mut block_list,
    )
    .await
    .unwrap();

    assert_eq!(result2.new_epoch, 2);
    assert!(block_list.contains("did:dht:dave"));
    assert!(block_list.contains("did:dht:eve"));
    assert_eq!(block_list.len(), 2);
}

// -------------------------------------------------------------------
// End-to-end: block then request (blocked party gets nothing)
// -------------------------------------------------------------------

#[tokio::test]
async fn blocked_party_cannot_obtain_key_after_rotation() {
    let alice_custody = InMemoryKeyCustody::new();
    let alice_signing_key = alice_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();

    let dave_custody = InMemoryKeyCustody::new();
    let dave_signing_key = dave_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    let dave_pubkey = dave_custody.public_key(&dave_signing_key).await.unwrap();

    let mut block_list = HashSet::new();

    // Alice rotates her key, blocking Dave.
    let rotate_result = rotate_sender_key_for_block(
        &alice_custody,
        &alice_signing_key,
        &RotateForBlockParams {
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            current_epoch: 0,
            blocked_did: "did:dht:dave",
            signer_key_ref: SigningKeyId::Active,
        },
        &mut block_list,
    )
    .await
    .unwrap();

    // Dave tries to request the new key.
    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &dave_custody,
        &dave_signing_key,
        "did:dht:dave",
        "did:dht:alice",
        rotate_result.new_epoch,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    // Alice handles Dave's request with the updated block list.
    let mut nonce_dedup = NonceDedup::new();
    let response = handle_sender_key_request(
        &request,
        dave_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &rotate_result.new_key,
            sender_did: "did:dht:alice",
            epoch: rotate_result.new_epoch,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
            context_id: "ctx-1",
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap();

    assert!(
        response.is_none(),
        "blocked Dave should not receive Alice's new key"
    );
}

// -------------------------------------------------------------------
// Epoch overflow
// -------------------------------------------------------------------

#[tokio::test]
async fn rotate_sender_key_for_block_epoch_overflow_returns_error() {
    let (custody, signing_key) = setup().await;
    let mut block_list = HashSet::new();

    let result = rotate_sender_key_for_block(
        &custody,
        &signing_key,
        &RotateForBlockParams {
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            current_epoch: u64::MAX,
            blocked_did: "did:dht:dave",
            signer_key_ref: SigningKeyId::Active,
        },
        &mut block_list,
    )
    .await;

    assert!(
        matches!(result, Err(SenderKeyError::EpochOverflow)),
        "epoch at u64::MAX should return EpochOverflow, got {result:?}"
    );
}

// -------------------------------------------------------------------
// validate_block_notification_freshness — async variants
// -------------------------------------------------------------------

#[tokio::test]
async fn fresh_block_notification_passes_freshness_check() {
    let (custody, signing_key) = setup().await;
    let clock = scp_clock::SystemClock;
    let msg = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let notification: BlockNotification = rmp_serde::from_slice(&msg).unwrap();
    let now_ms = clock.now_millis();
    let result = validate_block_notification_freshness(&notification, now_ms);
    assert!(
        result.is_ok(),
        "fresh notification should pass freshness check"
    );
}

#[tokio::test]
async fn stale_block_notification_rejected() {
    let (custody, signing_key) = setup().await;
    let clock = scp_clock::SystemClock;
    let msg = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let notification: BlockNotification = rmp_serde::from_slice(&msg).unwrap();
    // Simulate the notification being received far in the future.
    let far_future_ms = notification.timestamp + BLOCK_NOTIFICATION_FRESHNESS_MS + 1_000;
    let result = validate_block_notification_freshness(&notification, far_future_ms);
    assert!(
        matches!(result, Err(SenderKeyError::StaleBlockNotification)),
        "stale notification should be rejected with StaleBlockNotification"
    );
}

#[tokio::test]
async fn future_timestamp_block_notification_rejected() {
    let (custody, signing_key) = setup().await;
    let clock = scp_clock::SystemClock;
    let msg = send_block_notification(
        &custody,
        &signing_key,
        "ctx-1",
        "did:dht:alice",
        "did:dht:dave",
        SigningKeyId::Active,
        &clock,
    )
    .await
    .unwrap();

    let mut notification: BlockNotification = rmp_serde::from_slice(&msg).unwrap();
    // Set the notification timestamp far ahead of "now" so it exceeds the
    // freshness window into the future.
    let now_ms = notification.timestamp;
    notification.timestamp = now_ms + BLOCK_NOTIFICATION_FRESHNESS_MS + 10_000;
    let result = validate_block_notification_freshness(&notification, now_ms);
    assert!(
        matches!(result, Err(SenderKeyError::StaleBlockNotification)),
        "future-timestamped notification should be rejected with StaleBlockNotification"
    );
}

#[tokio::test]
async fn sender_key_response_echoes_request_nonce() {
    let alice_custody = InMemoryKeyCustody::new();
    let _alice_signing_key = alice_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();

    let requester_custody = InMemoryKeyCustody::new();
    let requester_signing_key = requester_custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .unwrap();
    // The requester's *public* key is used by the responder to verify the request signature.
    let requester_pubkey = requester_custody
        .public_key(&requester_signing_key)
        .await
        .unwrap();

    let sender_key = generate_sender_key();
    let block_list: HashSet<String> = HashSet::new();
    let clock = scp_clock::SystemClock;

    let result = request_sender_key(
        &requester_custody,
        &requester_signing_key,
        "did:dht:requester",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&result.request_message).unwrap();
    let original_nonce = request.nonce;

    let mut nonce_dedup = NonceDedup::new();
    let response_bytes = handle_sender_key_request(
        &request,
        requester_pubkey.as_bytes(), // verify requester's signature
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: request.timestamp,
        },
        &mut nonce_dedup,
    )
    .await
    .unwrap()
    .unwrap();

    let response: SenderKeyResponse = rmp_serde::from_slice(&response_bytes).unwrap();
    assert_eq!(
        response.request_nonce, original_nonce,
        "response must echo the request nonce"
    );
}

// -------------------------------------------------------------------
// handle_request_rejects_stale_timestamp / replayed nonce
// -------------------------------------------------------------------

#[tokio::test]
async fn handle_request_rejects_stale_timestamp() {
    let (bob_custody, bob_signing_key, bob_pubkey, sender_key) =
        setup_request_test_fixtures().await;

    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    let block_list: HashSet<String> = HashSet::new();
    let mut nonce_dedup = NonceDedup::new();
    // Simulate receiving the request far in the future.
    let stale_now = request.timestamp + REQUEST_FRESHNESS_SECS + 100;
    let result = handle_sender_key_request(
        &request,
        bob_pubkey.as_bytes(),
        &HandleRequestParams {
            sender_key: &sender_key,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 1,
            block_list: &block_list,
            context_members: None,
            now_secs: stale_now,
        },
        &mut nonce_dedup,
    )
    .await;

    assert!(
        matches!(result, Err(SenderKeyError::StaleSenderKeyRequest)),
        "stale request should be rejected, got {result:?}"
    );
}

#[tokio::test]
async fn handle_request_rejects_replayed_nonce() {
    let (bob_custody, bob_signing_key, bob_pubkey, sender_key) =
        setup_request_test_fixtures().await;

    let clock = scp_clock::SystemClock;
    let request_result = request_sender_key(
        &bob_custody,
        &bob_signing_key,
        "did:dht:bob",
        "did:dht:alice",
        1,
        &clock,
    )
    .await
    .unwrap();

    let request: SenderKeyRequest = rmp_serde::from_slice(&request_result.request_message).unwrap();

    let block_list: HashSet<String> = HashSet::new();
    let mut nonce_dedup = NonceDedup::new();

    let params = HandleRequestParams {
        sender_key: &sender_key,
        context_id: "ctx-1",
        sender_did: "did:dht:alice",
        epoch: 1,
        block_list: &block_list,
        context_members: None,
        now_secs: request.timestamp,
    };

    // First call succeeds.
    let first =
        handle_sender_key_request(&request, bob_pubkey.as_bytes(), &params, &mut nonce_dedup).await;
    assert!(first.is_ok(), "first request should succeed");

    // Second call with same nonce should be rejected as replay.
    let second =
        handle_sender_key_request(&request, bob_pubkey.as_bytes(), &params, &mut nonce_dedup).await;
    assert!(
        matches!(second, Err(SenderKeyError::ReplayedRequest)),
        "replayed request should be rejected, got {second:?}"
    );
}
