//! An attestation signed through a custody-backed composite
//! [`CompositeCommandSigner`] verifies under the issuer's current key (PQ-014
//! criterion 1).

use std::time::SystemTime;

use scp_protocol::test_kel::TestResult;
use scp_protocol::trust::attestation_composite::verify_attestation_composite;
use scp_protocol::trust::{AttestationType, RevocationStatus};

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn attestation_composite_signer_round_trips() -> TestResult {
    let issuer = custody_identity().await?;
    let attestation = sign_attestation(
        Attestation {
            id: "att-custody".to_owned(),
            attestation_type: AttestationType::Endorsement,
            issuer: issuer.identity.identifier.to_string().into(),
            subject: "scp:subject".into(),
            claim: serde_json::json!({"skill": "rust"}),
            evidence: None,
            issued_at: 1_000,
            expires_at: None,
            renewal_interval: None,
            renewed_at: None,
            revocation_status: RevocationStatus::Active,
            signature: Vec::new(),
        },
        &issuer.signer,
    )
    .await?;
    assert_eq!(
        attestation.signature.as_bytes().len(),
        scp_crypto::signature_field::SCP_SIGNATURE_BYTES
    );
    assert_eq!(
        verify_attestation_composite(
            &attestation,
            &issuer.identity.resolved()?,
            SystemTime::now()
        ),
        Ok(())
    );
    Ok(())
}
