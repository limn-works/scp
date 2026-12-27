//! SCP-407 criterion 6: an access-key request verifies under the requester's
//! current key and not under a retired one.

use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_protocol::crypto::hpke::p256::P256Point;
use scp_protocol::test_kel::{Identity, TestResult, incept, key};

use super::*;

fn requester() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn request(requester: &Identity, seed: u8) -> TestResult<AccessKeyRequest> {
    let mut request = AccessKeyRequest {
        requester_did: requester.identifier.to_string(),
        context_id: "ctx-1".to_owned(),
        wrapping_pubkey: P256Point::try_from(
            &scp_crypto::p256::testing::valid_uncompressed_point(5)[..],
        )?,
        nonce: [0x5A; 16],
        timestamp: 1_700_000_000,
        signature: Vec::new(),
    };
    request.signature =
        sign_prehash_rfc6979(&key(seed), access_key_request_digest(&request)?.as_bytes())?.to_vec();
    Ok(request)
}

#[test]
fn access_key_request_current_key_accepted() -> TestResult {
    let requester = requester()?;
    assert_eq!(
        verify_access_key_request_p256(
            &request(&requester, 4)?,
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
    assert_eq!(
        verify_access_key_request_p256(
            &request(&requester, 2)?,
            &requester.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_for_another_context_rejected() -> TestResult {
    let requester = requester()?;
    let mut moved = request(&requester, 4)?;
    moved.context_id = "ctx-2".to_owned();
    assert_eq!(
        verify_access_key_request_p256(&moved, &requester.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn access_key_request_under_another_requester_state_refused() -> TestResult {
    let requester = requester()?;
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_access_key_request_p256(
            &request(&requester, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}
