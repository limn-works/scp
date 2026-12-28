//! A broadcast envelope signed through a custody-backed
//! [`CompositeCommandSigner`] verifies under the broadcast arm against a key
//! state whose `#active` key is the custody's, and fails once its
//! ciphertext is swapped.

use std::time::SystemTime;

use scp_protocol::crypto::class_arm::{ContentInvalidCause, ContentVerdict};
use scp_protocol::crypto::sender_keys::broadcast_arm::verify_broadcast_envelope;
use scp_protocol::crypto::sender_keys::{
    encrypt_broadcast, generate_broadcast_key, generate_broadcast_nonce,
};
use scp_protocol::test_kel::TestResult;

use super::*;
use crate::test_signer::custody_identity;

const CONTEXT: &str = "ctx:broadcast-signer";

#[tokio::test]
async fn broadcast_envelope_composite_signer_round_trips() -> TestResult {
    let custody_alice = custody_identity().await?;
    let alice = custody_alice.identity;
    let signer = custody_alice.signer;

    let author = alice.identifier.to_string();
    let broadcast = generate_broadcast_key(&author);
    let nonce = generate_broadcast_nonce();
    let encrypted_content = encrypt_broadcast(&broadcast, b"post", &nonce, CONTEXT, 1)?;
    let fields = SigningPayloadFields {
        version: scp_protocol::envelope::SCP_PROTOCOL_VERSION,
        context_id: CONTEXT,
        author_did: &author,
        sequence: 1,
        key_epoch: broadcast.epoch(),
        timestamp: 1_700_000_000_000,
        nonce: &nonce,
        encrypted_content: &encrypted_content,
        provenance: None,
    };
    let signature = sign_broadcast_envelope(&fields, &signer).await?;
    let state = alice.resolved()?;
    assert_eq!(
        verify_broadcast_envelope(
            &fields,
            &signature,
            &alice.identifier,
            &state,
            SystemTime::now(),
            &[],
            &[]
        ),
        Ok(ContentVerdict::Valid)
    );

    let swapped = encrypt_broadcast(&broadcast, b"swapped", &nonce, CONTEXT, 1)?;
    assert_eq!(
        verify_broadcast_envelope(
            &SigningPayloadFields {
                encrypted_content: &swapped,
                ..fields
            },
            &signature,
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
