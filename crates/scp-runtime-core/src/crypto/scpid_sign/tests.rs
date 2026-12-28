//! An SCPID response signed through a custody-backed composite
//! [`CompositeCommandSigner`] verifies over its whole preimage under the identity's
//! current `#active` key and `SCP-ACTIVE-SIGNATURE-V1` (PQ-014 criterion 1).

use std::time::Duration;

use scp_crypto::SignatureContext;
use scp_protocol::test_kel::TestResult;
use scp_runtime_types::identity::scpid::scpid_challenge;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn scpid_composite_signer_round_trips() -> TestResult {
    let subject = custody_identity().await?;
    let did = subject.identity.identifier.to_string();
    let challenge = scpid_challenge("https://example.com", Duration::from_mins(1))?;
    let response = scpid_sign(&did, &challenge, &subject.signer).await?;
    let preimage = scpid_response_digest(&ScpIdResponseFields {
        did: &response.did,
        signing_key_id: response.signing_key_id,
        nonce: &response.nonce,
        audience: &response.audience,
        signed_at: response.signed_at,
    })?;
    scp_crypto::composite::verify(
        &subject.active,
        preimage.as_bytes(),
        SignatureContext::Active,
        response.signature.signature(),
    )?;
    assert!(
        scp_crypto::composite::verify(
            &subject.active,
            &preimage.digest(),
            SignatureContext::Active,
            response.signature.signature()
        )
        .is_err(),
        "the signature covers the preimage, not its digest"
    );
    Ok(())
}
