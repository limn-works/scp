//! SCP-407 criterion 6: an access-key request signed through a custody-backed
//! P-256 [`CommandSigner`] verifies under the requester's current key.

use std::time::SystemTime;

use scp_protocol::crypto::hpke::p256::P256Point;
use scp_protocol::test_kel::TestResult;
use scp_runtime_types::crypto::access_keys::wire_p256::verify_access_key_request_p256;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn access_key_request_p256_signer_round_trips() -> TestResult {
    let requester = custody_identity().await?;
    let signed = sign_access_key_request_p256(
        AccessKeyRequest {
            requester_did: requester.identity.identifier.to_string(),
            context_id: "ctx-1".to_owned(),
            wrapping_pubkey: P256Point::try_from(
                &scp_crypto::p256::testing::valid_uncompressed_point(5)[..],
            )?,
            nonce: [0x5A; 16],
            timestamp: 1_700_000_000,
            signature: Vec::new(),
        },
        &requester.signer,
    )
    .await?;
    assert_eq!(
        verify_access_key_request_p256(&signed, &requester.identity.resolved()?, SystemTime::now()),
        Ok(())
    );
    Ok(())
}
