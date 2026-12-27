//! SCP-407 criterion 5: a broadcast envelope signed under P-256 verifies
//! under the broadcast arm (`09-security-model.md` §9.7.1, "The boundary in
//! a broadcast context"), and the content binding holds under it.

use std::time::{Duration, SystemTime};

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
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

fn now() -> SystemTime {
    SystemTime::now()
}

const NO_BOUNDARY: Result<ContentVerdict, ClassArmError> = Ok(ContentVerdict::Invalid {
    cause: ContentInvalidCause::NoBoundary,
});

/// The step Alice's `BroadcastEpochAdvance` for `context` records, signed by
/// her current key 4 and verified under the attestation arm.
fn step(
    alice: &Identity,
    context: &str,
    epoch: u64,
    last_sequence: u64,
) -> TestResult<BroadcastStep> {
    let author_did = alice.identifier.to_string();
    let fields = BroadcastEpochAdvanceFields {
        context_id: context,
        author_did: &author_did,
        epoch,
        bound_epoch: 3,
        last_sequence,
    };
    let signature =
        sign_prehash_rfc6979(&key(4), broadcast_epoch_advance_digest(&fields)?.as_bytes())?;
    Ok(verify_broadcast_epoch_advance(
        &fields,
        &signature,
        &alice.identifier,
        &alice.resolved()?,
        now(),
    )?)
}

/// Key 2, `#active` at Alice's inception, retired by `step`.
fn retired(inception: [u8; 32], step: Option<BroadcastStep>) -> [RetiredAuthorKey; 1] {
    [RetiredAuthorKey {
        key: point(2),
        held_at: inception,
        step,
    }]
}

#[test]
fn an_envelope_under_the_current_key_is_valid() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope(&sealed, &alice.identifier, &alice.resolved()?, now(), &[]),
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
        verify_broadcast_envelope(&sealed, &alice.identifier, &alice.resolved()?, now(), &[]),
        NO_BOUNDARY
    );
    Ok(())
}

/// The envelope carries sequence 1 under `key_epoch` E. Below a step at
/// E + 1 it is accepted when the advance records sequence 1 or more, and
/// rejected when the advance records sequence 0, as a holder of the retired
/// key minting a later chunk would produce it.
#[test]
fn a_retired_key_is_ordered_against_the_recorded_sequence() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let above = broadcast.epoch() + 1;
    for recorded in [1, 2] {
        assert_eq!(
            verify_broadcast_envelope(
                &sealed,
                &alice.identifier,
                &state,
                now(),
                &retired(inception, Some(step(&alice, CONTEXT, above, recorded)?)),
            ),
            Ok(ContentVerdict::Valid)
        );
    }
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(inception, Some(step(&alice, CONTEXT, above, 0)?)),
        ),
        Err(ClassArmError::AfterBoundary)
    );
    // A chunk whose `key_epoch` is the step itself is not below it.
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(
                inception,
                Some(step(&alice, CONTEXT, broadcast.epoch(), 1)?)
            ),
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

/// With no distribution recording the step, or only one for another
/// context, a retired key's chunk is `Invalid{NoBoundary}`, and so is a
/// chunk under a key the subscriber lists nowhere.
#[test]
fn a_retired_key_without_a_step_has_no_boundary() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let elsewhere = step(&alice, "ctx:another", broadcast.epoch() + 1, 1)?;
    for listed in [
        retired(inception, None).to_vec(),
        retired(inception, Some(elsewhere)).to_vec(),
        Vec::new(),
    ] {
        assert_eq!(
            verify_broadcast_envelope(&sealed, &alice.identifier, &state, now(), &listed),
            NO_BOUNDARY
        );
    }
    Ok(())
}

/// An advance signed by the retired key does not verify under the
/// attestation arm, so its holder cannot record a step of its own.
#[test]
fn an_advance_under_the_retired_key_is_refused() -> TestResult {
    let (alice, _) = alice()?;
    let author_did = alice.identifier.to_string();
    let fields = BroadcastEpochAdvanceFields {
        context_id: CONTEXT,
        author_did: &author_did,
        epoch: 9,
        bound_epoch: 3,
        last_sequence: 1_000,
    };
    let signature =
        sign_prehash_rfc6979(&key(2), broadcast_epoch_advance_digest(&fields)?.as_bytes())?;
    assert_eq!(
        verify_broadcast_epoch_advance(
            &fields,
            &signature,
            &alice.identifier,
            &alice.resolved()?,
            now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn a_stale_state_leaves_the_envelope_unverified() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now() + Duration::from_secs(301),
            &[]
        ),
        Ok(ContentVerdict::Unverified {
            reason: UnverifiedReason::NoFreshKeyState
        })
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
        verify_broadcast_envelope(&sealed, &alice.identifier, &alice.resolved()?, now(), &[]),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}
