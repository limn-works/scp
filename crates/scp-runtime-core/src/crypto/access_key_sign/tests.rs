//! An access-key request signed through a custody-backed composite
//! [`CompositeCommandSigner`] verifies over its whole preimage under the requester's
//! current `#active` key and `SCP-ACTIVE-SIGNATURE-V1` (PQ-014 criterion 1).

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_protocol::test_kel::{TestResult, wrap_key};
use scp_runtime_types::crypto::access_keys::wire_composite::verify_composite_access_key_request;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn access_key_request_composite_signer_round_trips() -> TestResult {
    let requester = custody_identity().await?;
    let signed = sign_access_key_request(
        UnsignedCompositeAccessKeyRequest {
            requester_did: requester.identity.identifier.to_string(),
            context_id: "ctx-1".to_owned(),
            wrapping_pubkey: wrap_key(5)?,
            nonce: [0x5A; 16],
            timestamp: 1_700_000_000,
        },
        &requester.signer,
    )
    .await?;
    verify_composite_access_key_request(
        &signed,
        &requester.identity.resolved()?,
        SystemTime::now(),
    )?;
    let preimage = signed.preimage()?;
    assert!(
        scp_crypto::composite::verify(
            &requester.active,
            preimage.as_bytes(),
            SignatureContext::Host,
            signed.signature.signature()
        )
        .is_err(),
        "the signature is made under the #active context"
    );
    Ok(())
}
