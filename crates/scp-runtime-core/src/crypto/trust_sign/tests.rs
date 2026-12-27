//! SCP-407 criterion 6: an attestation signed through a custody-backed
//! P-256 [`CommandSigner`] verifies under the issuer's current key.

use std::sync::Arc;
use std::time::SystemTime;

use scp_crypto::SigAlg;
use scp_platform::signer::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::test_kel::{TestResult, incept};
use scp_protocol::trust::attestation_p256::verify_attestation_p256;
use scp_protocol::trust::{AttestationType, RevocationStatus};

use super::*;

#[tokio::test]
async fn attestation_p256_signer_round_trips() -> TestResult {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let active = scp_crypto::p256::P256PublicKey::from_sec1(public_key.as_bytes())?.to_compressed();
    let issuer = incept(1, 2, 3)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    let signer = CommandSigner::from_custody(
        CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
    );
    let attestation = sign_attestation_p256(
        Attestation {
            id: "att-custody".to_owned(),
            attestation_type: AttestationType::Endorsement,
            issuer: issuer.identifier.to_string().into(),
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
        &signer,
    )
    .await?;
    assert_eq!(
        verify_attestation_p256(&attestation, &issuer.resolved()?, SystemTime::now()),
        Ok(())
    );
    Ok(())
}
