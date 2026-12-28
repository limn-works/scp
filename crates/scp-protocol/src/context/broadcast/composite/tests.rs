//! Tests of the composite subscriber registration (`05-contexts.md`
//! §5.14.3; `09-security-model.md` §9.5, §9.7.1; PQ-014 criterion 1).
//!
//! The subscriber is `test_kel`'s `incept(1, 2, 3)`, whose `#active` key is
//! key 2.

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::mlkem1024p384::{MlKem1024P384PrivateKey, MlKem1024P384PublicKey};
use zeroize::Zeroizing;

use super::*;
use crate::crypto::forgeries::Forgery;
use crate::test_kel::{Identity, TestResult, incept, key};

const CONTEXT: &str = "ctx:broadcast";
const TIMESTAMP: u64 = 1_700_000_000;

/// The subscriber.
fn subscriber() -> TestResult<Identity> {
    incept(1, 2, 3)
}

/// A valid 1,665-byte wrapping key.
fn wrapping_pubkey() -> TestResult<MlKem1024P384PublicKey> {
    Ok(MlKem1024P384PrivateKey::from_seed(&Zeroizing::new([0x81; 32]))?.public_key())
}

/// The subscriber's registration in [`CONTEXT`], signed by its `#active` key.
fn registration(subscriber: &Identity) -> TestResult<CompositeSubscriberRegistration> {
    Ok(sign_composite_subscriber_registration(
        &key(2)?,
        CONTEXT,
        DID::from(subscriber.identifier.to_string()),
        wrapping_pubkey()?,
        None,
        TIMESTAMP,
    )?)
}

/// The registration signed by the subscriber's `#active` key verifies, and
/// fails in another context.
#[test]
fn signed_registration_verifies() -> TestResult {
    let alice = subscriber()?;
    let state = alice.resolved()?;
    let signed = registration(&alice)?;
    assert_eq!(
        verify_composite_subscriber_registration(&signed, CONTEXT, &state, SystemTime::now()),
        Ok(())
    );
    assert_eq!(
        verify_composite_subscriber_registration(&signed, "ctx:another", &state, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// A registration whose `subscriber_did` names another identity than the
/// key state is refused before its signature is read.
#[test]
fn registration_under_another_identitys_state_is_refused() -> TestResult {
    let alice = subscriber()?;
    let bob = incept(4, 5, 6)?;
    assert_eq!(
        verify_composite_subscriber_registration(
            &registration(&alice)?,
            CONTEXT,
            &bob.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// PQ-014 criterion 1: the registration carrying `forgery` of key 2's
/// signature over its preimage is refused, where the genuine signature
/// verifies.
fn forgery_refused(forgery: Forgery) -> TestResult {
    let alice = subscriber()?;
    let state = alice.resolved()?;
    let mut forged = registration(&alice)?;
    assert_eq!(
        verify_composite_subscriber_registration(&forged, CONTEXT, &state, SystemTime::now()),
        Ok(())
    );
    forged.signature = forgery.sign(
        &key(2)?,
        forged.signing_preimage(CONTEXT).as_bytes(),
        SignatureContext::Active,
    )?;
    assert_eq!(
        verify_composite_subscriber_registration(&forged, CONTEXT, &state, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid),
        "{forgery:?}"
    );
    Ok(())
}

/// A signature over the preimage's SHA-256 is refused.
#[test]
fn registration_signed_over_digest_is_refused() -> TestResult {
    forgery_refused(Forgery::OverDigest)
}

/// A signature under another context string is refused.
#[test]
fn registration_signed_under_other_context_string_is_refused() -> TestResult {
    forgery_refused(Forgery::OtherContext)
}

/// A signature whose P-384 part alone verifies is refused.
#[test]
fn registration_whose_p384_part_alone_verifies_is_refused() -> TestResult {
    forgery_refused(Forgery::P384Only)
}

/// The composite registration round-trips through `MessagePack`, and the
/// production registration's 64-byte Ed25519 `signature`, with every other
/// field the same, does not decode as one.
#[test]
fn decoder_refuses_a_64_byte_signature() -> TestResult {
    let alice = subscriber()?;
    let signed = registration(&alice)?;
    let decoded: CompositeSubscriberRegistration =
        rmp_serde::from_slice(&rmp_serde::to_vec(&signed)?)?;
    assert_eq!(decoded.signature, signed.signature);
    assert_eq!(decoded.subscriber_did, signed.subscriber_did);

    let ed25519 = SubscriberRegistration {
        subscriber_did: signed.subscriber_did,
        wrapping_pubkey: signed.wrapping_pubkey,
        ucan: None,
        timestamp: TIMESTAMP,
        signature: vec![0x5A; 64],
    };
    let bytes = rmp_serde::to_vec(&ed25519)?;
    assert!(rmp_serde::from_slice::<SubscriberRegistration>(&bytes).is_ok());
    assert!(rmp_serde::from_slice::<CompositeSubscriberRegistration>(&bytes).is_err());
    Ok(())
}
