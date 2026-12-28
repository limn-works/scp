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

/// `value`'s named `MessagePack` map with `field` replaced by a `bin` of
/// `bytes`.
fn with_wire_field(
    value: &impl serde::Serialize,
    field: &str,
    bytes: &[u8],
) -> TestResult<Vec<u8>> {
    let encoded = rmp_serde::to_vec_named(value)?;
    let mut map = rmpv::decode::read_value(&mut encoded.as_slice())?;
    let rmpv::Value::Map(entries) = &mut map else {
        return Err("a named struct encodes as a map".into());
    };
    let entry = entries
        .iter_mut()
        .find(|(key, _)| key.as_str() == Some(field))
        .ok_or("the map has no such field")?;
    entry.1 = rmpv::Value::Binary(bytes.to_vec());
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, &map)?;
    Ok(out)
}

/// PQ-007 criterion 3: the registration's `wrapping_pubkey` is 1,665 bytes,
/// and the decoder refuses a 1,664- or 1,666-byte key, naming the length
/// read. The positive control writes the valid key through the same path.
#[test]
fn composite_subscriber_registration_refuses_a_kem_field_of_another_length() -> TestResult {
    let signed = registration(&subscriber()?)?;
    let valid = signed.wrapping_pubkey.as_bytes().to_vec();
    assert_eq!(valid.len(), 1665);
    let decoded: CompositeSubscriberRegistration =
        rmp_serde::from_slice(&with_wire_field(&signed, "wrapping_pubkey", &valid)?)?;
    assert_eq!(decoded.wrapping_pubkey, signed.wrapping_pubkey);
    for bad in [valid[..1664].to_vec(), [valid.as_slice(), &[0]].concat()] {
        let len = bad.len();
        let Err(err) = rmp_serde::from_slice::<CompositeSubscriberRegistration>(&with_wire_field(
            &signed,
            "wrapping_pubkey",
            &bad,
        )?) else {
            return Err(format!("a {len}-byte wrapping key decoded").into());
        };
        assert!(
            err.to_string().contains(&format!(
                "1,665-byte MLKEM1024-P384 public key, got {len} bytes"
            )),
            "{len}: {err}"
        );
    }
    Ok(())
}
