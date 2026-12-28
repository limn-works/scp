//! PQ-014 criteria 1 and 4, SCP-407 criterion 6: a participation profile
//! signed under a context's composite participation key verifies under that
//! key and no other, over the `09-security-model.md` §9.5.2
//! `ParticipationProfile` preimage, and refuses the three forgeries of
//! `crate::crypto::forgeries`.

use scp_crypto::composite::CompositeSigningKey;

use super::*;
use crate::crypto::forgeries::Forgery;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn seed(context_id: &str) -> TestResult<ParticipationSeed> {
    Ok(ParticipationSeed::generate(context_id)?)
}

fn fields() -> ParticipationProfileFields {
    ParticipationProfileFields {
        subject_did: DID::from("scp:subject"),
        participation_duration_secs: 86_400,
        governance_actions_against: 1,
        governance_actions_by: 2,
        outlet_invocation_count: 3,
        context_creation_count: 4,
        role_progression_count: 5,
        attestation_count: 6,
        updated_at: 1_700_000_000,
        event_log_root: [9; 32],
    }
}

/// A profile signed under `seed`'s participation key.
fn signed(seed: &ParticipationSeed) -> TestResult<ParticipationProfileComposite> {
    Ok(sign_participation_profile(fields(), seed)?)
}

/// `forgery` of the context key's signature over the profile.
fn forged(
    signer: &CompositeSigningKey,
    forgery: Forgery,
) -> TestResult<ParticipationProfileComposite> {
    let fields = fields();
    let signer_public_key = signer.public_key();
    let preimage = participation_profile_preimage(&fields, &signer_public_key)?;
    let signature = forgery.sign(signer, preimage.as_bytes(), SignatureContext::Participation)?;
    Ok(ParticipationProfileComposite {
        fields,
        signer_public_key,
        signature,
    })
}

#[test]
fn participation_signer_round_trips() -> TestResult {
    let a = seed("ctx:a")?;
    let profile = signed(&a)?;
    assert_eq!(profile.signer_public_key, a.signer().public_key());
    assert_eq!(
        verify_participation_profile(&profile, &a.signer().public_key()),
        Ok(())
    );
    Ok(())
}

#[test]
fn participation_another_context_key_rejected() -> TestResult {
    let (a, b) = (seed("ctx:a")?, seed("ctx:b")?);
    assert_eq!(
        verify_participation_profile(&signed(&a)?, &b.signer().public_key()),
        Err(ClassArmError::SignatureInvalid)
    );
    // The profile of another context, re-labelled with this context's key,
    // fails: the key is a signed field.
    let mut relabelled = signed(&b)?;
    relabelled.signer_public_key = a.signer().public_key();
    assert_eq!(
        verify_participation_profile(&relabelled, &a.signer().public_key()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// Each signed field, altered, fails the signature.
#[test]
fn participation_altered_profile_rejected() -> TestResult {
    let a = seed("ctx:a")?;
    let profile = signed(&a)?;
    let alterations: [fn(&mut ParticipationProfileFields); 10] = [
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
        alter(&mut altered.fields);
        assert_eq!(
            verify_participation_profile(&altered, &a.signer().public_key()),
            Err(ClassArmError::SignatureInvalid)
        );
    }
    Ok(())
}

/// The §9.5.2 table puts the 2,689-byte key at position 2, so the preimage
/// is the domain, the length-prefixed DID, the key, eight counters and the
/// root.
#[test]
fn participation_preimage_carries_the_composite_key() -> TestResult {
    let key = seed("ctx:a")?.signer().public_key();
    let preimage = participation_profile_preimage(&fields(), &key)?;
    let did = fields().subject_did;
    let domain = PARTICIPATION_PROFILE_DOMAIN.len();
    assert_eq!(
        preimage.as_bytes().len(),
        domain + 4 + did.len() + 2_689 + 8 * 8 + 32
    );
    let at = domain + 4 + did.len();
    assert_eq!(&preimage.as_bytes()[at..at + 2_689], key.as_bytes());
    Ok(())
}

#[test]
fn participation_signature_over_digest_rejected() -> TestResult {
    let seed = seed("ctx:a")?;
    assert_eq!(
        verify_participation_profile(
            &forged(seed.signer(), Forgery::OverDigest)?,
            &seed.signer().public_key()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// A participation key's signature under `SCP-ACTIVE-SIGNATURE-V1` is not a
/// participation signature.
#[test]
fn participation_signature_under_other_context_rejected() -> TestResult {
    let seed = seed("ctx:a")?;
    assert_eq!(
        verify_participation_profile(
            &forged(seed.signer(), Forgery::OtherContext)?,
            &seed.signer().public_key()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn participation_p384_part_alone_rejected() -> TestResult {
    let seed = seed("ctx:a")?;
    assert_eq!(
        verify_participation_profile(
            &forged(seed.signer(), Forgery::P384Only)?,
            &seed.signer().public_key()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}
