//! Async inner envelope creation (signing).
//!
//! This module contains [`create_inner_envelope`], the only async function in
//! the inner envelope subsystem. It is separated from the pure sync types and
//! verification logic in the parent module to support clean extraction into
//! `scp-protocol` (#1446).

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use scp_platform::traits::{KeyCustody, KeyHandle};

use super::{InnerEnvelope, InnerEnvelopeParams};
use crate::context::actor::composite_signer::CompositeCommandSigner;
use crate::context::actor::signer::CommandSigner;
use scp_protocol::context::ContextError;
use scp_protocol::envelope::EnvelopeError;

// These functions are in the inner envelope module.
use scp_protocol::envelope::inner::in_group::CompositeInnerEnvelope;
use scp_protocol::envelope::inner::{
    compute_canonical_hash, compute_provenance_hash, inner_envelope_preimage,
};
use scp_protocol::envelope::padding::pad_to_bucket;

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

/// The hashes an inner envelope commits to, computed before any signature.
struct InnerEnvelopeDigest {
    payload: [u8; 32],
    provenance: [u8; 32],
    canonical: [u8; 32],
}

/// Steps 1-3 of construction: `payload_hash = SHA-256(payload)` over the
/// original plaintext, the provenance hash (`SHA-256(0x00)` when absent), and
/// the §13.2.1 canonical hash the signature covers.
fn inner_envelope_digest(
    params: &InnerEnvelopeParams<'_>,
) -> Result<InnerEnvelopeDigest, EnvelopeError> {
    let payload_hash: [u8; 32] = Sha256::digest(params.payload).into();
    let provenance_hash = compute_provenance_hash(params.provenance.as_ref())?;
    let canonical_hash = compute_canonical_hash(params, &payload_hash, &provenance_hash)?;
    Ok(InnerEnvelopeDigest {
        payload: payload_hash,
        provenance: provenance_hash,
        canonical: canonical_hash,
    })
}

/// Steps 5-6 of construction: pads the payload to its bucket and assembles
/// the envelope around `signature`.
fn assemble_inner_envelope(
    params: &InnerEnvelopeParams<'_>,
    digest: &InnerEnvelopeDigest,
    signature: [u8; 64],
) -> Result<InnerEnvelope, EnvelopeError> {
    let padded_payload = pad_to_bucket(params.payload)?;
    Ok(InnerEnvelope {
        // The version the canonical hash covers, so the envelope carries
        // what was signed.
        version: params.version,
        context_id: params.context_id.to_owned(),
        sender_did: params.sender_did.to_owned(),
        epoch: params.epoch,
        generation: params.generation,
        sequence: params.sequence,
        timestamp: params.timestamp,
        message_type: params.message_type,
        payload_hash: digest.payload,
        payload: padded_payload,
        provenance: params.provenance.clone(),
        provenance_hash: digest.provenance,
        signing_key_id: params.signing_key_id,
        signature,
        extensions: HashMap::new(),
    })
}

/// Creates an inner envelope with a signed, padded payload.
///
/// **Processing order:**
/// 1. Compute `payload_hash = SHA-256(payload)` (original plaintext).
/// 2. Compute `provenance_hash = SHA-256(serialize(provenance))` if present,
///    or `SHA-256(0x00)` if absent.
/// 3. Compute the canonical hash over all critical fields.
/// 4. Sign the canonical hash with `key_custody.sign(signing_key, hash)`.
/// 5. Pad the payload to the next bucket boundary.
/// 6. Return the complete inner envelope.
///
/// # Errors
///
/// Returns [`EnvelopeError::Custody`] if custody signing fails, and
/// [`EnvelopeError::SigningFailed`] if the signature is not 64 bytes.
/// Returns [`EnvelopeError::SerializationFailed`] if provenance serialization fails.
/// Returns [`EnvelopeError::PayloadTooLarge`] if the payload exceeds the
/// maximum bucket size.
pub async fn create_inner_envelope(
    params: &InnerEnvelopeParams<'_>,
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
) -> Result<InnerEnvelope, EnvelopeError> {
    let digest = inner_envelope_digest(params)?;
    let signature = key_custody
        .sign(signing_key, &digest.canonical)
        .await
        .map_err(|e| EnvelopeError::Custody(e.into()))?;
    let sig_bytes: [u8; 64] = signature
        .into_bytes()
        .try_into()
        .map_err(|_| EnvelopeError::SigningFailed("Ed25519 signature must be 64 bytes".into()))?;
    assemble_inner_envelope(params, &digest, sig_bytes)
}

/// Creates an inner envelope signed through the command's
/// [`CommandSigner`] (ADR-049 Decision 7a), the runtime send path's
/// constructor.
///
/// The canonical hash is computed first, then signed through
/// [`CommandSigner::sign_bounded_ed25519`] within the custody budget, then the envelope is
/// assembled. The signer's persona must match `params.signing_key_id`;
/// [`MessageSigner`](crate::context::supervisor::MessageSigner) pairs them.
///
/// # Errors
///
/// - [`ContextError::Custody`] when custody refuses the sign or does not
///   answer within the budget (`TimedOut`, `SCP-CRYPTO-4062`).
/// - [`ContextError::CryptoFailed`] when provenance serialization fails, the
///   payload exceeds the largest bucket, or the signer fails otherwise.
pub async fn create_inner_envelope_signed(
    params: &InnerEnvelopeParams<'_>,
    signer: &CommandSigner,
) -> Result<InnerEnvelope, ContextError> {
    let digest =
        inner_envelope_digest(params).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded_ed25519(&digest.canonical).await?;
    assemble_inner_envelope(params, &digest, signature)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))
}

/// Creates the composite inner envelope of `params`, signed under the
/// sender's composite `#active` key through `signer`.
///
/// It is for a context whose members verify it under the tree-key arm with
/// [`verify_inner_envelope_in_group`](scp_protocol::envelope::inner::in_group::verify_inner_envelope_in_group)
/// (`09-security-model.md` §9.7.1, "Sent directly").
///
/// The signer signs the whole `"SCP-INNER-ENVELOPE-V1:"` preimage of
/// [`inner_envelope_preimage`] under `SCP-ACTIVE-SIGNATURE-V1`, with no
/// SHA-256 step (§9.5, §9.5.2), within the custody budget. No production path sends this form
/// until SCP-406; the production send path is
/// [`create_inner_envelope_signed`].
///
/// # Errors
///
/// - [`ContextError::CryptoFailed`] when provenance serialization fails or the payload exceeds
///   the largest bucket.
/// - [`ContextError::Custody`] when custody refuses the sign or does not
///   answer within the budget.
pub async fn create_inner_envelope_composite(
    params: &InnerEnvelopeParams<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeInnerEnvelope, ContextError> {
    let digest =
        inner_envelope_digest(params).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let preimage = inner_envelope_preimage(params, &digest.payload, &digest.provenance)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    let payload =
        pad_to_bucket(params.payload).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    Ok(CompositeInnerEnvelope {
        version: params.version,
        context_id: params.context_id.to_owned(),
        sender_did: params.sender_did.to_owned(),
        epoch: params.epoch,
        generation: params.generation,
        sequence: params.sequence,
        timestamp: params.timestamp,
        message_type: params.message_type,
        payload_hash: digest.payload,
        payload,
        provenance: params.provenance.clone(),
        provenance_hash: digest.provenance,
        signing_key_id: params.signing_key_id,
        signature,
        extensions: HashMap::new(),
    })
}

/// Creates an inner envelope signed with a raw Ed25519 signing key.
///
/// Test-only: production signs through [`create_inner_envelope_signed`] or
/// [`create_inner_envelope`], and the actor holds no key material (ADR-049
/// Decision 7a). Tests and fuzz targets use this to build fixtures.
///
/// # Errors
///
/// Returns [`EnvelopeError::SerializationFailed`] if provenance serialization fails.
/// Returns [`EnvelopeError::PayloadTooLarge`] if the payload exceeds the maximum
/// bucket size.
#[cfg(any(test, feature = "testing"))]
pub fn create_inner_envelope_raw(
    params: &InnerEnvelopeParams<'_>,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<InnerEnvelope, EnvelopeError> {
    let digest = inner_envelope_digest(params)?;
    let signature = ed25519_dalek::Signer::sign(signing_key, &digest.canonical).to_bytes();
    assemble_inner_envelope(params, &digest, signature)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::match_same_arms
)]
mod tests {
    use scp_platform::testing::InMemoryKeyCustody;
    use scp_platform::traits::KeyType;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::envelope::inner::{
        MessageType, Provenance, SCP_INNER_ENVELOPE_VERSION, validate_inner_version,
        verify_inner_signature,
    };
    use scp_did::SigningKeyId;
    use scp_protocol::envelope::padding::strip_padding;

    async fn setup() -> (InMemoryKeyCustody, KeyHandle) {
        let custody = InMemoryKeyCustody::new();
        let key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        (custody, key)
    }

    /// A destroyed signing key fails inner-envelope signing with a typed
    /// key-not-found custody failure, which every bridge reports as
    /// `SCP-CRYPTO-4006`.
    #[tokio::test]
    async fn create_inner_envelope_with_a_destroyed_key_is_custody_key_not_found() {
        let (custody, signing_key) = setup().await;
        custody.destroy_key(&signing_key).await.unwrap();
        let err = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"hello world",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .expect_err("signing under a destroyed key must fail");
        assert!(
            matches!(&err, EnvelopeError::Custody(failure) if failure.is_key_not_found()),
            "expected EnvelopeError::Custody key-not-found, got {err:?}"
        );
    }

    #[tokio::test]
    async fn create_and_verify_inner_envelope_no_provenance() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"hello world",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Verify the signature.
        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(valid, "signature should be valid");

        // Verify signing_key_id is preserved.
        assert_eq!(envelope.signing_key_id, SigningKeyId::Active);

        // Verify payload_hash matches original payload.
        let expected_hash: [u8; 32] = Sha256::digest(b"hello world").into();
        assert_eq!(envelope.payload_hash, expected_hash);

        // Verify payload is padded.
        assert_eq!(envelope.payload.len(), 256);

        // Verify we can strip padding to recover original.
        let recovered = strip_padding(&envelope.payload).unwrap();
        assert_eq!(recovered, b"hello world");
    }

    #[tokio::test]
    async fn create_and_verify_inner_envelope_with_provenance() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let provenance = Provenance {
            source: "test-outlet".into(),
            upstream_hash: Some("abc123".into()),
        };

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-2",
                sender_did: "did:dht:bob",
                epoch: 5,
                generation: 3,
                sequence: 10,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"payload with provenance",
                provenance: Some(provenance.clone()),
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(valid, "signature should be valid with provenance");

        // Verify provenance is preserved.
        assert_eq!(envelope.provenance, Some(provenance));
    }

    #[tokio::test]
    async fn verify_rejects_wrong_public_key() {
        let (custody, signing_key) = setup().await;
        let other_key = custody.generate_keypair(KeyType::Ed25519).await.unwrap();
        let wrong_pubkey = custody.public_key(&other_key).await.unwrap();

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"hello",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let valid = verify_inner_signature(&envelope, wrong_pubkey.as_bytes()).unwrap();
        assert!(!valid, "signature should be invalid with wrong key");
    }

    #[tokio::test]
    async fn verify_rejects_tampered_payload_hash() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let mut envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"original",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Tamper with the payload hash.
        envelope.payload_hash = [0xFF; 32];

        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(!valid, "tampered payload hash should invalidate signature");
    }

    #[tokio::test]
    async fn verify_rejects_tampered_provenance() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let provenance = Provenance {
            source: "original-outlet".into(),
            upstream_hash: None,
        };

        let mut envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"data",
                provenance: Some(provenance),
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Strip provenance — should invalidate the signature.
        envelope.provenance = None;

        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(!valid, "stripping provenance should invalidate signature");
    }

    #[tokio::test]
    async fn verify_rejects_added_provenance() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"data",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Add provenance to an envelope that had none — should invalidate.
        let mut tampered = envelope;
        tampered.provenance = Some(Provenance {
            source: "injected".into(),
            upstream_hash: None,
        });

        let valid = verify_inner_signature(&tampered, pubkey.as_bytes()).unwrap();
        assert!(!valid, "adding provenance should invalidate signature");
    }

    #[tokio::test]
    async fn inner_envelope_serializes_with_msgpack() {
        let (custody, signing_key) = setup().await;

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"msgpack test",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let bytes = rmp_serde::to_vec_named(&envelope).unwrap();
        let deserialized: InnerEnvelope = rmp_serde::from_slice(&bytes).unwrap();

        assert_eq!(envelope.context_id, deserialized.context_id);
        assert_eq!(envelope.sender_did, deserialized.sender_did);
        assert_eq!(envelope.epoch, deserialized.epoch);
        assert_eq!(envelope.payload_hash, deserialized.payload_hash);
        assert_eq!(envelope.signing_key_id, deserialized.signing_key_id);
        assert_eq!(envelope.signature, deserialized.signature);
    }

    #[tokio::test]
    async fn verify_invalid_pubkey_length_returns_error() {
        let (custody, signing_key) = setup().await;

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"test",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let result = verify_inner_signature(&envelope, &[0u8; 16]);
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------
    // MessageType tests (issue #290)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn verify_rejects_tampered_message_type() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let mut envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"content message",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Tamper: flip message_type from Content to Signaling.
        envelope.message_type = MessageType::Signaling;

        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(
            !valid,
            "changing message_type after signing must invalidate signature"
        );
    }

    #[tokio::test]
    async fn create_and_verify_signaling_envelope() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Signaling,
                payload: b"signaling payload",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        assert_eq!(envelope.message_type, MessageType::Signaling);
        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(valid, "Signaling envelope should verify");
    }

    #[tokio::test]
    async fn different_message_types_produce_different_signatures() {
        let (custody, signing_key) = setup().await;

        let content_envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"same payload",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let signaling_envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Signaling,
                payload: b"same payload",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        assert_ne!(
            content_envelope.signature, signaling_envelope.signature,
            "different message_type must produce different signatures"
        );
    }

    #[tokio::test]
    async fn message_type_msgpack_roundtrip() {
        let (custody, signing_key) = setup().await;

        for msg_type in [MessageType::Content, MessageType::Signaling] {
            let envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: msg_type,
                    payload: b"roundtrip test",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            let bytes = rmp_serde::to_vec_named(&envelope).unwrap();
            let deserialized: InnerEnvelope = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(deserialized.message_type, msg_type);
        }
    }

    // -------------------------------------------------------------------
    // SigningKeyId-specific tests (ADR-039)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn create_and_verify_inner_envelope_with_active_signing_key() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"active key message",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        assert_eq!(envelope.signing_key_id, SigningKeyId::Active);
        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(valid, "Active signing key envelope should verify");
    }

    #[tokio::test]
    async fn inner_envelope_serde_defaults_signing_key_id_to_active() {
        // Simulate an old-format envelope by serializing without signing_key_id
        // then deserializing — serde(default) should give Active.
        let (custody, signing_key) = setup().await;

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-1",
                sender_did: "did:dht:alice",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"compat test",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Serialize to JSON, remove signing_key_id, deserialize back.
        let mut json_val: serde_json::Value = serde_json::to_value(&envelope).unwrap();
        json_val.as_object_mut().unwrap().remove("signing_key_id");
        let deserialized: InnerEnvelope = serde_json::from_value(json_val).unwrap();

        assert_eq!(
            deserialized.signing_key_id,
            SigningKeyId::Active,
            "missing signing_key_id should default to Active"
        );
    }

    #[tokio::test]
    async fn signing_key_id_msgpack_roundtrip() {
        let (custody, signing_key) = setup().await;

        for key_id in [SigningKeyId::Active] {
            let envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"msgpack roundtrip",
                    provenance: None,
                    signing_key_id: key_id,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            let bytes = rmp_serde::to_vec_named(&envelope).unwrap();
            let deserialized: InnerEnvelope = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(deserialized.signing_key_id, key_id);
        }
    }

    mod proptest_inner {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn create_then_verify_roundtrip(payload in proptest::collection::vec(any::<u8>(), 0..4000)) {
                let rt = tokio::runtime::Runtime::new().unwrap();
                rt.block_on(async {
                    let (custody, signing_key) = setup().await;
                    let pubkey = custody.public_key(&signing_key).await.unwrap();

                    let envelope = create_inner_envelope(
                        &InnerEnvelopeParams {
                            version: SCP_INNER_ENVELOPE_VERSION,
                            context_id: "ctx-prop",
                            sender_did: "did:dht:proptest",
                            epoch: 1,
                            generation: 0,
                            sequence: 1,
                            timestamp: 1_700_000_000,
                            message_type: MessageType::Content,
                            payload: &payload,
                            provenance: None,
                            signing_key_id: SigningKeyId::Active,
                        },
                        &custody,
                        &signing_key,
                    )
                    .await
                    .unwrap();

                    let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
                    prop_assert!(valid, "roundtrip signature must verify");

                    // Verify payload can be recovered.
                    let recovered = strip_padding(&envelope.payload).unwrap();
                    prop_assert_eq!(recovered, payload);

                    Ok(())
                })?;
            }
        }

        // -------------------------------------------------------------------
        // Version field tests (§13.2.1, #398)
        // -------------------------------------------------------------------

        #[tokio::test]
        async fn inner_envelope_has_version_field() {
            let (custody, signing_key) = setup().await;

            let envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"version test",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            assert_eq!(
                envelope.version, SCP_INNER_ENVELOPE_VERSION,
                "version must match SCP_INNER_ENVELOPE_VERSION"
            );
        }

        #[tokio::test]
        async fn validate_inner_version_accepts_current() {
            let (custody, signing_key) = setup().await;

            let envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"version ok",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            assert!(validate_inner_version(&envelope).is_ok());
        }

        #[tokio::test]
        async fn validate_inner_version_rejects_wrong_version() {
            let (custody, signing_key) = setup().await;

            let mut envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"wrong version",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            // Tamper with version.
            envelope.version = 0x0200;

            let result = validate_inner_version(&envelope);
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                format!("{err}").contains("0x0200"),
                "error must include the rejected version"
            );
        }

        #[tokio::test]
        async fn version_is_part_of_signature_commitment() {
            let (custody, signing_key) = setup().await;
            let pubkey = custody.public_key(&signing_key).await.unwrap();

            let mut envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"version commitment",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            // Tamper with version — verification must fail because version is
            // committed in the canonical hash. The verifier rejects unsupported
            // versions before reaching the signature check, so we expect an
            // UnsupportedVersion error (or Ok(false) if version validation
            // were removed — either way, the envelope must not pass).
            envelope.version = 0x0200;

            let result = verify_inner_signature(&envelope, pubkey.as_bytes());
            let rejected = match result {
                Err(_) => true,    // UnsupportedVersion error
                Ok(false) => true, // signature mismatch
                Ok(true) => false, // should not happen
            };
            assert!(
                rejected,
                "changing version after signing must reject the envelope"
            );
        }

        #[tokio::test]
        async fn version_survives_msgpack_roundtrip() {
            let (custody, signing_key) = setup().await;

            let envelope = create_inner_envelope(
                &InnerEnvelopeParams {
                    version: SCP_INNER_ENVELOPE_VERSION,
                    context_id: "ctx-1",
                    sender_did: "did:dht:alice",
                    epoch: 1,
                    generation: 0,
                    sequence: 1,
                    timestamp: 1_700_000_000,
                    message_type: MessageType::Content,
                    payload: b"roundtrip version",
                    provenance: None,
                    signing_key_id: SigningKeyId::Active,
                },
                &custody,
                &signing_key,
            )
            .await
            .unwrap();

            let bytes = rmp_serde::to_vec_named(&envelope).unwrap();
            let deserialized: InnerEnvelope = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(deserialized.version, SCP_INNER_ENVELOPE_VERSION);
        }
    }

    // -----------------------------------------------------------------------
    // from_bytes tests (#863)
    // -----------------------------------------------------------------------

    /// #863: Valid envelope serialized to msgpack and deserialized via
    /// `from_bytes` preserves all fields.
    #[tokio::test]
    async fn from_bytes_roundtrip_preserves_fields() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let provenance = Provenance {
            source: "from-bytes-test".into(),
            upstream_hash: Some("upstream-abc".into()),
        };

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-from-bytes",
                sender_did: "did:dht:from-bytes",
                epoch: 7,
                generation: 3,
                sequence: 42,
                timestamp: 1_700_000_000,
                message_type: MessageType::Signaling,
                payload: b"from_bytes roundtrip",
                provenance: Some(provenance.clone()),
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        let bytes = rmp_serde::to_vec_named(&envelope).unwrap();
        let decoded = InnerEnvelope::from_bytes(&bytes).unwrap();

        assert_eq!(decoded.version, SCP_INNER_ENVELOPE_VERSION);
        assert_eq!(decoded.context_id, "ctx-from-bytes");
        assert_eq!(decoded.sender_did, "did:dht:from-bytes");
        assert_eq!(decoded.epoch, 7);
        assert_eq!(decoded.generation, 3);
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.timestamp, 1_700_000_000);
        assert_eq!(decoded.message_type, MessageType::Signaling);
        assert_eq!(decoded.payload_hash, envelope.payload_hash);
        assert_eq!(decoded.payload, envelope.payload);
        assert_eq!(decoded.provenance, Some(provenance));
        assert_eq!(decoded.provenance_hash, envelope.provenance_hash);
        assert_eq!(decoded.signing_key_id, SigningKeyId::Active);
        assert_eq!(decoded.signature, envelope.signature);

        // Signature must still verify after from_bytes roundtrip.
        let valid = verify_inner_signature(&decoded, pubkey.as_bytes()).unwrap();
        assert!(valid, "signature must verify after from_bytes roundtrip");
    }

    // -----------------------------------------------------------------------
    // Forward compatibility: unknown fields preserved (#863, §13.5.1, #593)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn inner_envelope_preserves_unknown_fields_json_roundtrip() {
        let (custody, signing_key) = setup().await;

        let envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-fwd",
                sender_did: "did:dht:fwd-compat",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"forward compat test",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Inject an unknown extension field directly and verify msgpack roundtrip.
        let mut envelope_with_ext = envelope;
        envelope_with_ext.extensions.insert(
            "future_protocol_extension".into(),
            rmpv::Value::from("present"),
        );

        let bytes = rmp_serde::to_vec_named(&envelope_with_ext).unwrap();
        let decoded: InnerEnvelope = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(decoded.context_id, "ctx-fwd");
        assert_eq!(decoded.sender_did, "did:dht:fwd-compat");

        // Unknown field must be preserved in extensions.
        assert!(
            decoded.extensions.contains_key("future_protocol_extension"),
            "unknown field must be preserved in extensions, got: {:?}",
            decoded.extensions
        );

        // Re-serialize and re-deserialize — extensions must persist.
        let re_bytes = rmp_serde::to_vec_named(&decoded).unwrap();
        let re_decoded: InnerEnvelope = rmp_serde::from_slice(&re_bytes).unwrap();
        assert!(
            re_decoded
                .extensions
                .contains_key("future_protocol_extension"),
            "extensions must survive msgpack roundtrip"
        );
    }

    /// #863: Extensions must survive a `MessagePack` roundtrip — the actual wire
    /// format. Simulates a newer protocol version adding a field.
    #[test]
    fn inner_envelope_extensions_survive_msgpack_roundtrip() {
        #[derive(serde::Serialize)]
        struct ExtendedInnerEnvelope {
            version: u16,
            #[serde(with = "scp_protocol::serde_util::serde_bounded_string")]
            context_id: String,
            #[serde(with = "scp_protocol::serde_util::serde_bounded_string")]
            sender_did: String,
            epoch: u64,
            generation: u64,
            sequence: u64,
            timestamp: u64,
            message_type: MessageType,
            #[serde(with = "scp_protocol::serde_util::serde_hash_32")]
            payload_hash: [u8; 32],
            #[serde(with = "scp_protocol::serde_util::serde_bounded_bytes")]
            payload: Vec<u8>,
            provenance: Option<Provenance>,
            #[serde(with = "scp_protocol::serde_util::serde_hash_32")]
            provenance_hash: [u8; 32],
            signing_key_id: SigningKeyId,
            #[serde(with = "scp_protocol::serde_util::serde_signature_64")]
            signature: [u8; 64],
            /// Field unknown to the current `InnerEnvelope` definition.
            v2_sender_trust_score: rmpv::Value,
        }

        let trust_map = rmpv::Value::Map(vec![
            (rmpv::Value::from("score"), rmpv::Value::F64(0.95)),
            (rmpv::Value::from("basis"), rmpv::Value::from("direct")),
        ]);

        let extended = ExtendedInnerEnvelope {
            version: SCP_INNER_ENVELOPE_VERSION,
            context_id: "ctx-ext".into(),
            sender_did: "did:dht:ext-test".into(),
            epoch: 1,
            generation: 0,
            sequence: 1,
            timestamp: 1_700_000_000,
            message_type: MessageType::Content,
            payload_hash: Sha256::digest(b"test").into(),
            payload: vec![0xAA; 256],
            provenance: None,
            provenance_hash: Sha256::digest([0x00]).into(),
            signing_key_id: SigningKeyId::Active,
            signature: [0x42; 64],
            v2_sender_trust_score: trust_map,
        };

        // Serialize the extended struct to MessagePack.
        let msgpack_bytes = rmp_serde::to_vec_named(&extended).unwrap();

        // Deserialize as the standard InnerEnvelope.
        let decoded: InnerEnvelope = rmp_serde::from_slice(&msgpack_bytes).unwrap();

        // Known fields must be correct.
        assert_eq!(decoded.context_id, "ctx-ext");
        assert_eq!(decoded.sender_did, "did:dht:ext-test");
        assert_eq!(decoded.epoch, 1);

        // The unknown field must survive in extensions.
        assert!(
            decoded.extensions.contains_key("v2_sender_trust_score"),
            "unknown field must be preserved in extensions after msgpack roundtrip, got: {:?}",
            decoded.extensions
        );
        let ext = &decoded.extensions["v2_sender_trust_score"];
        assert_eq!(ext["score"], rmpv::Value::F64(0.95));
        assert_eq!(ext["basis"], rmpv::Value::from("direct"));

        // Re-serialize and re-deserialize — the extension must persist.
        let re_encoded = rmp_serde::to_vec_named(&decoded).unwrap();
        let re_decoded: InnerEnvelope = rmp_serde::from_slice(&re_encoded).unwrap();
        assert!(
            re_decoded.extensions.contains_key("v2_sender_trust_score"),
            "unknown field must survive msgpack roundtrip"
        );
    }

    /// #863: Extensions must NOT affect canonical hash or signature verification.
    #[tokio::test]
    async fn extensions_excluded_from_signature() {
        let (custody, signing_key) = setup().await;
        let pubkey = custody.public_key(&signing_key).await.unwrap();

        let mut envelope = create_inner_envelope(
            &InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: "ctx-ext-sig",
                sender_did: "did:dht:ext-sig-test",
                epoch: 1,
                generation: 0,
                sequence: 1,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: b"extensions dont affect sig",
                provenance: None,
                signing_key_id: SigningKeyId::Active,
            },
            &custody,
            &signing_key,
        )
        .await
        .unwrap();

        // Verify original signature.
        let valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(valid, "original signature must verify");

        // Add extensions — signature must still verify.
        envelope
            .extensions
            .insert("future_field".into(), rmpv::Value::from("future_value"));
        envelope.extensions.insert(
            "another_future_field".into(),
            rmpv::Value::Map(vec![(
                rmpv::Value::from("nested"),
                rmpv::Value::Array(vec![
                    rmpv::Value::from(1),
                    rmpv::Value::from(2),
                    rmpv::Value::from(3),
                ]),
            )]),
        );

        let still_valid = verify_inner_signature(&envelope, pubkey.as_bytes()).unwrap();
        assert!(
            still_valid,
            "extensions must not affect signature verification"
        );
    }

    /// The signer path and the raw-key fixture path produce the same envelope
    /// signature over the same canonical hash, and it verifies against the
    /// signer's public key: moving the sign behind `CommandSigner` (ADR-049
    /// Decision 7a) changes no signed byte.
    #[tokio::test]
    async fn inner_envelope_signed_matches_raw() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let signer = CommandSigner::local_ed25519(key.clone());
        let params = InnerEnvelopeParams {
            version: SCP_INNER_ENVELOPE_VERSION,
            context_id: "ctx-1",
            sender_did: "did:dht:alice",
            epoch: 3,
            generation: 7,
            sequence: 11,
            timestamp: 1_700_000_000,
            message_type: MessageType::Content,
            payload: b"signer path equals raw path",
            provenance: Some(Provenance {
                source: "test-outlet".into(),
                upstream_hash: Some("abc123".into()),
            }),
            signing_key_id: SigningKeyId::Active,
        };
        let via_signer = create_inner_envelope_signed(&params, &signer)
            .await
            .unwrap();
        let raw = create_inner_envelope_raw(&params, &key).unwrap();
        assert_eq!(via_signer.signature, raw.signature);
        assert_eq!(via_signer.payload_hash, raw.payload_hash);
        assert_eq!(via_signer.provenance_hash, raw.provenance_hash);
        assert!(
            verify_inner_signature(&via_signer, &signer.public_key()).unwrap(),
            "the signer-path envelope must verify against the signer's key"
        );
    }

    mod composite {
        use std::collections::BTreeMap;
        use std::sync::Arc;

        use scp_did::Identifier;
        use scp_protocol::context::tree_key::{
            HeldRef, LEAF_SIGNATURE_KEY_LEN, LeafMap, LeafMapEntry, LeafMaps, LeafStatus,
            TreeKeyError,
        };
        use scp_protocol::envelope::inner::in_group::verify_inner_envelope_in_group;
        use scp_runtime_types::crypto::forgeries::{Forgery, seeded_key};

        use super::*;

        type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

        const CONTEXT: &str = "ctx:composite-inner";
        const AT: HeldRef = HeldRef {
            epoch: 4,
            leaf_index: 2,
        };

        /// The sender's composite key, the identifier it signs for, and the
        /// maps whose entry at [`AT`] holds its public key at `Current`.
        fn sender() -> TestResult<(scp_crypto::composite::CompositeSigningKey, String, LeafMaps)> {
            let key = seeded_key(0x42)?;
            let identifier = Identifier::from_bytes([0x37; 32]);
            let mut maps = LeafMaps::default();
            maps.install(
                AT.epoch,
                LeafMap::new(BTreeMap::from([(
                    AT.leaf_index,
                    LeafMapEntry {
                        identifier,
                        active_key: key.public_key(),
                        signature_key: Box::new([0x5A; LEAF_SIGNATURE_KEY_LEN]),
                        status: LeafStatus::Current,
                        closed: false,
                    },
                )])),
            )?;
            Ok((key, identifier.to_string(), maps))
        }

        fn params(sender_did: &str, signing_key_id: SigningKeyId) -> InnerEnvelopeParams<'_> {
            InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: CONTEXT,
                sender_did,
                epoch: AT.epoch,
                generation: 5,
                sequence: 6,
                timestamp: 1_700_000_000_000,
                message_type: MessageType::Content,
                payload: b"composite round trip",
                provenance: Some(Provenance {
                    source: "test-outlet".into(),
                    upstream_hash: Some("abc123".into()),
                }),
                signing_key_id,
            }
        }

        /// An envelope signed through `create_inner_envelope_composite`
        /// verifies under the tree-key arm against the sender leaf's entry,
        /// carries the padded payload, and fails under another context.
        #[tokio::test]
        async fn composite_inner_envelope_round_trips() -> TestResult {
            let (key, name, maps) = sender()?;
            let signer = CompositeCommandSigner::new(Arc::new(key));
            let inner =
                create_inner_envelope_composite(&params(&name, SigningKeyId::Active), &signer)
                    .await?;
            assert_eq!(inner.signing_key_id, SigningKeyId::Active);
            assert_eq!(
                inner.payload_hash,
                <[u8; 32]>::from(Sha256::digest(b"composite round trip"))
            );
            assert_eq!(strip_padding(&inner.payload)?, b"composite round trip");
            assert_eq!(
                verify_inner_envelope_in_group(&inner, &maps, AT, CONTEXT),
                Ok(())
            );
            assert_eq!(
                verify_inner_envelope_in_group(&inner, &maps, AT, "ctx:another"),
                Err(TreeKeyError::ContextMismatch)
            );
            Ok(())
        }

        /// PQ-014 criterion 1: the verifier refuses `forgery` of the
        /// sender's signature over the envelope's preimage, and accepts the
        /// genuine signature it replaced.
        async fn composite_inner_envelope_refuses(forgery: Forgery) -> TestResult {
            let (key, name, maps) = sender()?;
            let signer = CompositeCommandSigner::new(Arc::new(seeded_key(0x42)?));
            let params = params(&name, SigningKeyId::Active);
            let genuine = create_inner_envelope_composite(&params, &signer).await?;
            assert_eq!(
                verify_inner_envelope_in_group(&genuine, &maps, AT, CONTEXT),
                Ok(())
            );
            let preimage =
                inner_envelope_preimage(&params, &genuine.payload_hash, &genuine.provenance_hash)?;
            let mut forged = genuine;
            forged.signature = forgery.sign(
                &key,
                preimage.as_bytes(),
                scp_crypto::SignatureContext::Active,
            )?;
            assert_eq!(
                verify_inner_envelope_in_group(&forged, &maps, AT, CONTEXT),
                Err(TreeKeyError::SignatureInvalid),
                "{forgery:?} verified"
            );
            Ok(())
        }

        /// A signature over the preimage's SHA-256 is refused.
        #[tokio::test]
        async fn composite_inner_envelope_refuses_signature_over_digest() -> TestResult {
            composite_inner_envelope_refuses(Forgery::OverDigest).await
        }

        /// A signature under another context string is refused.
        #[tokio::test]
        async fn composite_inner_envelope_refuses_signature_under_other_context_string()
        -> TestResult {
            composite_inner_envelope_refuses(Forgery::OtherContext).await
        }

        /// A signature whose P-384 part alone verifies is refused.
        #[tokio::test]
        async fn composite_inner_envelope_refuses_signature_p384_part_only() -> TestResult {
            composite_inner_envelope_refuses(Forgery::P384Only).await
        }
    }
}
