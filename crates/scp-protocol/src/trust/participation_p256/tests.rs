//! SCP-407 criterion 6: a participation profile signed under a context's
//! participation key verifies under that key and no other.

use scp_crypto::p256::P256SecretKey;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SEED: [u8; 32] = [7; 32];

fn context_key(context_id: &str) -> [u8; 33] {
    P256SecretKey::from_participation_seed(&SEED, context_id)
        .public_key()
        .to_compressed()
}

#[test]
fn participation_signer_round_trips() -> TestResult {
    let signature = sign_participation_p256(b"profile", &SEED, "ctx:a")?;
    assert_eq!(
        verify_participation_p256(b"profile", &context_key("ctx:a"), &signature),
        Ok(())
    );
    Ok(())
}

#[test]
fn participation_another_context_key_rejected() -> TestResult {
    let signature = sign_participation_p256(b"profile", &SEED, "ctx:a")?;
    assert_eq!(
        verify_participation_p256(b"profile", &context_key("ctx:b"), &signature),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn participation_altered_profile_rejected() -> TestResult {
    let signature = sign_participation_p256(b"profile", &SEED, "ctx:a")?;
    assert_eq!(
        verify_participation_p256(b"profile!", &context_key("ctx:a"), &signature),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}
