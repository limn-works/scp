//! SCP-407 criterion 4 for the inner envelope: tests 4a, 4b and 4d on the
//! shared scenario of `crypto/sender_keys/in_group/tests.rs`, and test 4e,
//! each calling [`verify_inner_envelope_in_group`] directly.

use std::collections::HashMap;

use scp_crypto::p256::P256SecretKey;
use scp_did::SigningKeyId;

use super::*;
use crate::crypto::sender_keys::in_group::tests::{
    CONTEXT, E, Scenario, TestResult, Verify, family_tests, sign_digest,
};
use crate::envelope::inner::{MessageType, SCP_INNER_ENVELOPE_VERSION};

/// The envelope `signer` signs under `key` over `context_id` at `epoch`.
fn envelope(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<InnerEnvelope> {
    let payload_hash = [0xA5; 32];
    let provenance_hash = compute_provenance_hash(None)?;
    let params = InnerEnvelopeParams {
        version: SCP_INNER_ENVELOPE_VERSION,
        context_id,
        sender_did: signer,
        epoch,
        generation: 2,
        sequence: 5,
        timestamp: 1_700_000_000_000,
        message_type: MessageType::Content,
        payload: &[],
        provenance: None,
        signing_key_id: SigningKeyId::Active,
    };
    let digest = inner_envelope_digest(&params, &payload_hash, &provenance_hash)?;
    Ok(InnerEnvelope {
        version: SCP_INNER_ENVELOPE_VERSION,
        context_id: context_id.to_owned(),
        sender_did: signer.to_owned(),
        epoch,
        generation: 2,
        sequence: 5,
        timestamp: 1_700_000_000_000,
        message_type: MessageType::Content,
        payload_hash,
        payload: Vec::new(),
        provenance: None,
        provenance_hash,
        signing_key_id: SigningKeyId::Active,
        signature: sign_digest(key, &digest)?,
        extensions: HashMap::new(),
    })
}

fn sign_inner_envelope(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
) -> TestResult<Verify> {
    let inner = envelope(key, signer, context_id, epoch)?;
    Ok(Box::new(move |maps, at, context_id| {
        verify_inner_envelope_in_group(&inner, maps, at, context_id)
    }))
}

mod inner_envelope {
    super::family_tests!(super::sign_inner_envelope);
}

/// 4e: an envelope whose `epoch` field is not the epoch that decrypted it
/// is rejected before any map lookup (§9.5, inner check 1), even where the
/// signature verifies under the sender leaf's entry in the decrypting
/// epoch.
#[test]
fn inner_envelope_epoch_field_mismatch_rejected() -> TestResult {
    let scenario = Scenario::new();
    let maps = scenario.before_for_tests()?;
    let (key, name) = scenario.x_for_tests();
    let inner = envelope(key, &name, CONTEXT, E + 1)?;
    let at = HeldRef {
        epoch: E,
        leaf_index: 3,
    };
    assert_eq!(
        verify_inner_envelope_in_group(&inner, &maps, at, CONTEXT),
        Err(TreeKeyError::EpochMismatch {
            envelope_epoch: E + 1,
            epoch: E,
        })
    );
    let matching = envelope(key, &name, CONTEXT, E)?;
    assert_eq!(
        verify_inner_envelope_in_group(&matching, &maps, at, CONTEXT),
        Ok(())
    );
    Ok(())
}

/// The envelope's own `context_id` field is not what the verifier hashes:
/// it recomputes over the receiver's context, so an envelope that claims
/// the receiver's context but was signed for another fails.
#[test]
fn inner_envelope_recomputed_over_receiver_context() -> TestResult {
    let scenario = Scenario::new();
    let maps = scenario.before_for_tests()?;
    let (key, name) = scenario.x_for_tests();
    let mut inner = envelope(key, &name, "ctx:another", E)?;
    inner.context_id = CONTEXT.to_owned();
    let at = HeldRef {
        epoch: E,
        leaf_index: 3,
    };
    assert_eq!(
        verify_inner_envelope_in_group(&inner, &maps, at, CONTEXT),
        Err(TreeKeyError::SignatureInvalid)
    );
    Ok(())
}
