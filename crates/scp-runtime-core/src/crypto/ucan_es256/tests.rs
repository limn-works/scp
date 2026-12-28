//! SCP-315's former UCAN criterion, verbatim: "A UCAN carries an ES256
//! signature: a round-trip test signs a UCAN with a P-256 key and verifies
//! it (`09-security-model.md` §9.5)."

use std::time::SystemTime;

use scp_platform::traits::KeyHandle;
use scp_protocol::crypto::ucan::es256::verify_signature_es256;
use scp_protocol::test_kel::TestResult;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn ucan_es256_round_trips() -> TestResult {
    let issuer = custody_identity().await?;
    let issuer_did = issuer.identity.identifier.to_string();
    let capabilities = vec!["messages:write".to_owned()];
    let unread = KeyHandle::new(0);
    let token = mint_ucan_es256(
        &MintParams {
            issuer_did: &issuer_did,
            issuer_key: &unread,
            audience_did: "scp:audience",
            context_id: "ctx-1",
            capabilities: &capabilities,
            lifetime_secs: 3600,
            not_before: None,
            proofs: Vec::new(),
            facts: None,
            key_scope: None,
            signing_key_id: None,
            ceiling: None,
            caveats: None,
        },
        &issuer.signer,
        &scp_clock::SystemClock,
    )
    .await?;
    assert_eq!(token.header.alg, "ES256");
    assert_eq!(
        verify_signature_es256(&token, &issuer.identity.resolved()?, SystemTime::now()),
        Ok(token.payload.clone())
    );
    Ok(())
}
