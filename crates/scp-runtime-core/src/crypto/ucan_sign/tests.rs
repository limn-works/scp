//! A UCAN signed through the command signer verifies under the issuer's
//! `Current` `#active` key (`09-security-model.md` §9.5.2, "UCAN signing").

use std::time::SystemTime;

use scp_platform::traits::KeyHandle;
use scp_protocol::crypto::ucan::UcanHeader;
use scp_protocol::crypto::ucan::composite::verify_signature_composite;
use scp_protocol::test_kel::TestResult;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn ucan_composite_round_trips() -> TestResult {
    let issuer = custody_identity().await?;
    let issuer_did = issuer.identity.identifier.to_string();
    let capabilities = vec!["messages:write".to_owned()];
    let unread = KeyHandle::new(0);
    let token = mint_ucan_composite(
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
    assert_eq!(token.header, UcanHeader::composite());
    assert_eq!(token.header.alg, "SCP-MLDSA87-ES384");
    assert_eq!(
        verify_signature_composite(&token, &issuer.identity.resolved()?, SystemTime::now()),
        Ok(token.payload.clone())
    );
    Ok(())
}
