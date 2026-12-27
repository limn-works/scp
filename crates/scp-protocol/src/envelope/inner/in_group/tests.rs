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
    envelope_at(key, signer, context_id, epoch, SCP_INNER_ENVELOPE_VERSION)
}

/// [`envelope`] signed and carried at `version`.
fn envelope_at(
    key: &P256SecretKey,
    signer: &str,
    context_id: &str,
    epoch: u64,
    version: u16,
) -> TestResult<InnerEnvelope> {
    let payload_hash = [0xA5; 32];
    let provenance_hash = compute_provenance_hash(None)?;
    let params = InnerEnvelopeParams {
        version,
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
        version,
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
    super::family_tests!(
        super::sign_inner_envelope,
        crate::context::tree_key::TreeKeyError::ContextMismatch
    );
}

/// 4e: an envelope whose `epoch` field is not the epoch that decrypted it
/// is rejected before any map lookup (§9.8.1, inner check 1), even where the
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

/// X's envelope at epoch `E` in X's leaf, verified against the map of `E`.
fn verify_x(inner: &InnerEnvelope) -> TestResult<Result<(), TreeKeyError>> {
    let scenario = Scenario::new();
    let at = HeldRef {
        epoch: E,
        leaf_index: 3,
    };
    Ok(verify_inner_envelope_in_group(
        inner,
        &scenario.before_for_tests()?,
        at,
        CONTEXT,
    ))
}

/// An envelope whose carried `provenance_hash` is not the hash of its
/// provenance is refused, though the signature covers the recomputed hash
/// and verifies (§9.8.1, "verify `provenance_hash`").
#[test]
fn inner_envelope_carried_provenance_hash_mismatch_rejected() -> TestResult {
    let scenario = Scenario::new();
    let (key, name) = scenario.x_for_tests();
    let mut inner = envelope(key, &name, CONTEXT, E)?;
    assert_eq!(verify_x(&inner)?, Ok(()));
    inner.provenance_hash = [0xEE; 32];
    assert_eq!(verify_x(&inner)?, Err(TreeKeyError::ProvenanceHashMismatch));
    Ok(())
}

/// The version gate of the class-arm verifier runs here too (§13.5): an
/// envelope of another major version is refused although its signature
/// verifies, and one of another minor version of the same major is
/// accepted.
#[test]
fn inner_envelope_version_gate_matches_the_class_arm() -> TestResult {
    let scenario = Scenario::new();
    let (key, name) = scenario.x_for_tests();
    let other_major = SCP_INNER_ENVELOPE_VERSION.wrapping_add(0x0100);
    let inner = envelope_at(key, &name, CONTEXT, E, other_major)?;
    assert_eq!(
        verify_x(&inner)?,
        Err(TreeKeyError::VersionIncompatible {
            version: other_major
        })
    );
    assert!(matches!(
        crate::envelope::inner::verify_inner_signature(&inner, &[0; 32]),
        Err(crate::envelope::EnvelopeError::UnsupportedVersion { version }) if version == other_major
    ));
    let other_minor = SCP_INNER_ENVELOPE_VERSION + 1;
    let inner = envelope_at(key, &name, CONTEXT, E, other_minor)?;
    assert_eq!(verify_x(&inner)?, Ok(()));
    Ok(())
}
