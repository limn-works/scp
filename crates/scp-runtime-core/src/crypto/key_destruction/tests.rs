//! SCP-407: a key-destruction record signed through a custody-backed P-256
//! [`CommandSigner`] verifies under the log-anchored arm, and fails once its
//! platform proof is altered.

use std::sync::Arc;
use std::time::SystemTime;

use scp_crypto::SigAlg;
use scp_platform::signer::CustodySigner;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::crypto::class_arm::{ClassArmError, FirstSeen};
use scp_protocol::test_kel::{TestResult, incept};

use super::*;

#[tokio::test]
async fn key_destruction_p256_signer_round_trips() -> TestResult {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let active = scp_crypto::p256::P256PublicKey::from_sec1(public_key.as_bytes())?.to_compressed();
    let alice = incept(1, 2, 3)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    let signer = CommandSigner::from_custody(
        CustodySigner::new(Arc::clone(&custody), handle, SigAlg::EcdsaP256Sha256).await?,
    );

    let record = sign_key_destruction_p256(
        KeyDestructionFields {
            context_id: "ctx:destroyed".to_owned(),
            member_did: alice.identifier.to_string(),
            destroyed_at: 1_700_000_000,
            key_state_head: alice.head,
            platform_attestation: Some(PlatformAttestation {
                attestation_data: vec![0xCD; 16],
                platform: "apple-secure-enclave".to_owned(),
            }),
            method: DestructionMethod::HardwareBacked,
        },
        &signer,
    )
    .await?;
    let state = alice.resolved()?;
    assert_eq!(
        record.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Ok(())
    );

    let mut forged = record;
    forged.platform_attestation = None;
    assert_eq!(
        forged.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}
