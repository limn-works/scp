//! An identity link attestation signed through a custody-backed composite
//! [`CompositeCommandSigner`] verifies under the issuer's current key (PQ-014
//! criterion 1).

use std::borrow::Cow;
use std::time::SystemTime;

use scp_did::DID;
use scp_protocol::identity::attestation::{
    ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, VerificationMethod,
};
use scp_protocol::identity::attestation_composite::verify_identity_link_composite;
use scp_protocol::test_kel::TestResult;
use scp_protocol::trust::attestation::RevocationStatus;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn identity_link_composite_signer_round_trips() -> TestResult {
    let issuer = custody_identity().await?;
    let did = DID::from(issuer.identity.identifier.to_string());
    let signed = sign_identity_link(
        IdentityLinkAttestation {
            id: IdentityLinkAttestation::compute_id(&did, "github", "octocat", 1_000),
            attestation_type: Cow::Borrowed(ATTESTATION_TYPE_IDENTITY_LINK),
            issuer: did.clone(),
            subject: did,
            issued_at: 1_000,
            expires_at: None,
            claim: AttestationClaim::new("github".to_owned(), "octocat".to_owned(), None),
            evidence: AttestationEvidence {
                method: VerificationMethod::Oauth,
                proof: "proof".to_owned(),
                verified_at: 1_000,
                verifier_did: None,
            },
            revocation_status: RevocationStatus::Active,
            signature: Vec::new(),
        },
        &issuer.signer,
    )
    .await?;
    assert_eq!(
        verify_identity_link_composite(&signed, &issuer.identity.resolved()?, SystemTime::now()),
        Ok(())
    );
    Ok(())
}
