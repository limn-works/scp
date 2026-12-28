//! Tests of the composite access-key request: its signature under the
//! attestation arm, the three forgeries §9.5 refuses, its wire form, and
//! the freshness window it shares with the Ed25519 request (§9.17.1, §9.5).

use std::time::{SystemTime, UNIX_EPOCH};

use scp_crypto::SignatureContext;
use scp_protocol::test_kel::{Identity, TestResult, incept, key, wrap_key};

use super::*;
use crate::crypto::forgeries::{self, Forgery};

const CONTEXT: &str = "ctx-1";

/// The requester: incepted under `#active` seed 2, rotated to seed 4.
fn requester() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

/// `requester`'s unsigned request, stamped `timestamp`.
fn unsigned(requester: &Identity, timestamp: u64) -> TestResult<UnsignedCompositeAccessKeyRequest> {
    Ok(UnsignedCompositeAccessKeyRequest {
        requester_did: requester.identifier.to_string(),
        context_id: CONTEXT.to_owned(),
        wrapping_pubkey: wrap_key(5)?,
        nonce: [0x5A; ACCESS_KEY_NONCE_SIZE],
        timestamp,
    })
}

/// The request signed by `#active` seed `seed`.
fn signed_by(
    unsigned: UnsignedCompositeAccessKeyRequest,
    seed: u8,
) -> TestResult<CompositeAccessKeyRequest> {
    let signature = forgeries::sign_active(&key(seed)?, unsigned.preimage()?.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(unsigned.signed(signature))
}

/// A request signed by the requester's current key, stamped now.
fn current_request(requester: &Identity) -> TestResult<CompositeAccessKeyRequest> {
    signed_by(unsigned(requester, now_secs())?, 4)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---------------------------------------------------------------------------
// Signature under the attestation arm (PQ-014 criterion 1)
// ---------------------------------------------------------------------------

#[test]
fn access_key_request_current_key_accepted() -> TestResult {
    let requester = requester()?;
    assert_eq!(
        verify_composite_access_key_request(
            &current_request(&requester)?,
            &requester.resolved()?,
            SystemTime::now()
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn access_key_request_retired_key_rejected() -> TestResult {
    let requester = requester()?;
    let request = signed_by(unsigned(&requester, now_secs())?, 2)?;
    assert_eq!(
        verify_composite_access_key_request(&request, &requester.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_for_another_context_rejected() -> TestResult {
    let requester = requester()?;
    let mut moved = current_request(&requester)?;
    moved.context_id = "ctx-2".to_owned();
    assert_eq!(
        verify_composite_access_key_request(&moved, &requester.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_under_another_requester_state_refused() -> TestResult {
    let requester = requester()?;
    let other = incept(5, 6, 7)?;
    assert!(
        verify_composite_access_key_request(
            &current_request(&requester)?,
            &other.resolved()?,
            SystemTime::now()
        )
        .is_err()
    );
    Ok(())
}

/// The request signed with the requester's current key in `forgery`'s form.
fn forged(requester: &Identity, forgery: Forgery) -> TestResult<CompositeAccessKeyRequest> {
    let unsigned = unsigned(requester, now_secs())?;
    let signature = forgery
        .sign(
            &key(4)?,
            unsigned.preimage()?.as_bytes(),
            SignatureContext::Active,
        )
        .map_err(|e| e.to_string())?;
    Ok(unsigned.signed(signature))
}

#[test]
fn access_key_request_signature_over_the_preimage_digest_refused() -> TestResult {
    let requester = requester()?;
    assert_eq!(
        verify_composite_access_key_request(
            &forged(&requester, Forgery::OverDigest)?,
            &requester.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_signature_under_another_context_refused() -> TestResult {
    let requester = requester()?;
    assert_eq!(
        verify_composite_access_key_request(
            &forged(&requester, Forgery::OtherContext)?,
            &requester.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_signature_whose_p384_part_alone_verifies_refused() -> TestResult {
    let requester = requester()?;
    assert_eq!(
        verify_composite_access_key_request(
            &forged(&requester, Forgery::P384Only)?,
            &requester.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Wire form and freshness
// ---------------------------------------------------------------------------

/// The request round-trips through JSON with its signature as base64url
/// text, and still verifies after decoding.
#[test]
fn composite_access_key_request_json_round_trips() -> TestResult {
    let requester = requester()?;
    let request = current_request(&requester)?;
    let encoded = serde_json::to_vec(&request)?;
    let decoded: CompositeAccessKeyRequest = serde_json::from_slice(&encoded)?;
    assert_eq!(serde_json::to_vec(&decoded)?, encoded);
    let value: serde_json::Value = serde_json::from_slice(&encoded)?;
    assert!(value["signature"].is_string(), "the signature is text");
    assert_eq!(
        verify_composite_access_key_request(&decoded, &requester.resolved()?, SystemTime::now()),
        Ok(())
    );
    Ok(())
}

#[test]
fn composite_request_freshness_window() -> TestResult {
    let requester = requester()?;
    let request = signed_by(unsigned(&requester, 1_000_000)?, 4)?;
    for (now, fresh) in [
        (1_000_010, true),
        (1_000_300, true),
        (1_000_301, false),
        (999_970, true),
        (999_969, false),
    ] {
        assert_eq!(request.validate_freshness(now).is_ok(), fresh, "now {now}");
    }
    Ok(())
}
