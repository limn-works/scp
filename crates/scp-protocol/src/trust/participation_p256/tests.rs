//! SCP-407 criterion 6: a participation profile signed under a context's
//! participation key verifies under that key and no other, over the
//! `09-security-model.md` §9.5.2 `ParticipationProfile` preimage.

use scp_crypto::p256::P256SecretKey;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SEED: [u8; 32] = [7; 32];

fn context_key(context_id: &str) -> [u8; 33] {
    P256SecretKey::from_participation_seed(&SEED, context_id)
        .public_key()
        .to_compressed()
}

/// A profile signed for `context_id`.
fn signed(context_id: &str) -> TestResult<ParticipationProfileP256> {
    let mut profile = ParticipationProfileP256 {
        subject_did: DID::from("scp:subject"),
        signer_public_key: [0; 33],
        participation_duration_secs: 86_400,
        governance_actions_against: 1,
        governance_actions_by: 2,
        outlet_invocation_count: 3,
        context_creation_count: 4,
        role_progression_count: 5,
        attestation_count: 6,
        updated_at: 1_700_000_000,
        event_log_root: [9; 32],
        signature: [0; 64],
    };
    sign_participation_p256(&mut profile, &SEED, context_id)?;
    Ok(profile)
}

#[test]
fn participation_signer_round_trips() -> TestResult {
    let profile = signed("ctx:a")?;
    assert_eq!(profile.signer_public_key, context_key("ctx:a"));
    assert_eq!(
        verify_participation_p256(&profile, &context_key("ctx:a")),
        Ok(())
    );
    Ok(())
}

#[test]
fn participation_another_context_key_rejected() -> TestResult {
    let profile = signed("ctx:a")?;
    assert_eq!(
        verify_participation_p256(&profile, &context_key("ctx:b")),
        Err(ClassArmError::SignatureInvalid)
    );
    // The profile of another context, re-labelled with this context's key,
    // fails: the key is a signed field.
    let mut relabelled = signed("ctx:b")?;
    relabelled.signer_public_key = context_key("ctx:a");
    assert_eq!(
        verify_participation_p256(&relabelled, &context_key("ctx:a")),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// Each signed field, altered, fails the signature.
#[test]
fn participation_altered_profile_rejected() -> TestResult {
    let profile = signed("ctx:a")?;
    let alterations: [fn(&mut ParticipationProfileP256); 10] = [
        |p| p.subject_did = DID::from("scp:other"),
        |p| p.participation_duration_secs += 1,
        |p| p.governance_actions_against += 1,
        |p| p.governance_actions_by += 1,
        |p| p.outlet_invocation_count += 1,
        |p| p.context_creation_count += 1,
        |p| p.role_progression_count += 1,
        |p| p.attestation_count += 1,
        |p| p.updated_at += 1,
        |p| p.event_log_root[0] ^= 1,
    ];
    for alter in alterations {
        let mut altered = profile.clone();
        alter(&mut altered);
        assert_eq!(
            verify_participation_p256(&altered, &context_key("ctx:a")),
            Err(ClassArmError::SignatureInvalid)
        );
    }
    Ok(())
}
