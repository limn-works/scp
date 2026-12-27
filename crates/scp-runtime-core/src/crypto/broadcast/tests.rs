//! SCP-407 criterion 5: a broadcast envelope signed through a custody-backed
//! P-256 [`CommandSigner`] verifies under the broadcast arm against a key
//! state whose `#active` key is the custody's, and fails once its
//! ciphertext is swapped.

use std::sync::Arc;
use std::time::SystemTime;

use scp_crypto::SigAlg;
use scp_platform::signer::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::crypto::class_arm::{ContentInvalidCause, ContentVerdict};
use scp_protocol::crypto::sender_keys::broadcast_arm::verify_broadcast_envelope;
use scp_protocol::crypto::sender_keys::{
    SealBroadcastParams, encrypt_broadcast, generate_broadcast_key, generate_broadcast_nonce,
    seal_broadcast,
};
use scp_protocol::test_kel::{TestResult, incept};

use super::*;

const CONTEXT: &str = "ctx:broadcast-signer";

#[tokio::test]
async fn broadcast_envelope_p256_signer_round_trips() -> TestResult {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let active: [u8; 33] =
        scp_crypto::p256::P256PublicKey::from_sec1(public_key.as_bytes())?.to_compressed();
    let alice = incept(1, 2, 3)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    let signer = CommandSigner::from_custody(
        CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
    );

    let author = alice.identifier.to_string();
    let broadcast = generate_broadcast_key(&author);
    let nonce = generate_broadcast_nonce();
    let encrypted_content = encrypt_broadcast(&broadcast, b"post", &nonce, CONTEXT, 1)?;
    let signature = sign_broadcast_envelope_p256(
        &SigningPayloadFields {
            version: scp_protocol::envelope::SCP_PROTOCOL_VERSION,
            context_id: CONTEXT,
            author_did: &author,
            sequence: 1,
            key_epoch: broadcast.epoch(),
            timestamp: 1_700_000_000_000,
            nonce: &nonce,
            encrypted_content: &encrypted_content,
            provenance: None,
        },
        &signer,
    )
    .await?;
    let mut envelope = seal_broadcast(
        &broadcast,
        encrypted_content,
        &nonce,
        &SealBroadcastParams {
            context_id: CONTEXT,
            sequence: 1,
            timestamp: 1_700_000_000_000,
            provenance: None,
            signature,
        },
    )?;
    let state = alice.resolved()?;
    assert_eq!(
        verify_broadcast_envelope(
            &envelope,
            &alice.identifier,
            &state,
            SystemTime::now(),
            &[],
            &[]
        ),
        Ok(ContentVerdict::Valid)
    );

    envelope.encrypted_content = encrypt_broadcast(&broadcast, b"swapped", &nonce, CONTEXT, 1)?;
    assert_eq!(
        verify_broadcast_envelope(
            &envelope,
            &alice.identifier,
            &state,
            SystemTime::now(),
            &[],
            &[]
        ),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}
