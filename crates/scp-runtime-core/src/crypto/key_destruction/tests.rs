//! A key-destruction record signed through a custody-backed composite
//! [`CompositeCommandSigner`] verifies under the log-anchored arm, and fails once its
//! platform proof is altered.

use std::time::SystemTime;

use scp_protocol::crypto::class_arm::{ClassArmError, FirstSeen};
use scp_protocol::test_kel::TestResult;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn key_destruction_composite_signer_round_trips() -> TestResult {
    let custody_alice = custody_identity().await?;
    let alice = custody_alice.identity;
    let signer = custody_alice.signer;

    let record = sign_key_destruction(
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
