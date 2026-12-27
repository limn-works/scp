//! SCP-407 criterion 5: a broadcast envelope signed under P-256 verifies
//! under the content arm, and the content binding holds under it.

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::crypto::class_arm::ContentInvalidCause;
use crate::crypto::sender_keys::broadcast::{
    BroadcastKey, SealBroadcastParams, encrypt_broadcast, generate_broadcast_key,
    generate_broadcast_nonce, seal_broadcast,
};
use crate::test_kel::{Identity, TestResult, incept, key, point};

const CONTEXT: &str = "ctx:broadcast-arm";

/// Alice after one rotation: key 2 `Superseded`, key 4 her `#active`.
fn alice() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

/// An envelope from `author` encrypted under `broadcast` and signed by the
/// key `seed` names, as the send path of `05-contexts.md` §5.14.5 orders it.
fn envelope(broadcast: &BroadcastKey, seed: u8, payload: &[u8]) -> TestResult<BroadcastEnvelope> {
    let nonce = generate_broadcast_nonce();
    let encrypted_content = encrypt_broadcast(broadcast, payload, &nonce, CONTEXT, 1)?;
    let digest = broadcast_envelope_digest(&SigningPayloadFields {
        version: crate::envelope::SCP_PROTOCOL_VERSION,
        context_id: CONTEXT,
        author_did: broadcast.author_did(),
        sequence: 1,
        key_epoch: broadcast.epoch(),
        timestamp: 1_700_000_000_000,
        nonce: &nonce,
        encrypted_content: &encrypted_content,
        provenance: None,
    })?;
    let signature = sign_prehash_rfc6979(&key(seed), digest.as_bytes())?;
    Ok(seal_broadcast(
        broadcast,
        encrypted_content,
        &nonce,
        &SealBroadcastParams {
            context_id: CONTEXT,
            sequence: 1,
            timestamp: 1_700_000_000_000,
            provenance: None,
            signature,
        },
    )?)
}

#[test]
fn an_envelope_under_the_current_key_is_valid() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope_content(&sealed, &alice.identifier, &alice.resolved()?, &[], 0),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

/// A broadcast-key holder re-encrypts chosen plaintext under the author's
/// nonce and AAD; the author's P-256 signature no longer covers it.
#[test]
fn swapped_content_under_the_current_key_has_no_boundary() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let mut sealed = envelope(&broadcast, 4, b"author's words")?;
    sealed.encrypted_content =
        encrypt_broadcast(&broadcast, b"holder's words", &sealed.nonce, CONTEXT, 1)?;
    assert_eq!(
        verify_broadcast_envelope_content(&sealed, &alice.identifier, &alice.resolved()?, &[], 0),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}

#[test]
fn a_superseded_key_is_judged_against_its_boundary() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let watched = [WatchedKey {
        key: point(2),
        attested_at: inception,
        boundary: Some(5),
    }];
    assert_eq!(
        verify_broadcast_envelope_content(&sealed, &alice.identifier, &state, &watched, 4),
        Ok(ContentVerdict::Valid)
    );
    assert_eq!(
        verify_broadcast_envelope_content(&sealed, &alice.identifier, &state, &watched, 5),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

#[test]
fn an_envelope_naming_another_author_is_refused() -> TestResult {
    let (alice, _) = alice()?;
    let bob = incept(5, 6, 7)?;
    let broadcast = generate_broadcast_key(&bob.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope_content(&sealed, &alice.identifier, &alice.resolved()?, &[], 0),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}
