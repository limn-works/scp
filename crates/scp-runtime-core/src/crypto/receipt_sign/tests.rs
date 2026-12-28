//! A receipt signed through a custody-backed composite [`CompositeCommandSigner`] is
//! `Valid` against the payer's current key, with a context and without one
//! (PQ-014 criterion 1).

use std::time::SystemTime;

use scp_did::DID;
use scp_protocol::crypto::class_arm::ContentVerdict;
use scp_protocol::economy::types::{Amount, CurrencyCode, PaidActionType};
use scp_protocol::test_kel::TestResult;
use scp_runtime_types::economy::receipt_signature::verify_payment_receipt;

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn receipt_composite_signer_round_trips() -> TestResult {
    let payer = custody_identity().await?;
    let state = payer.identity.resolved()?;
    for context_id in [Some("ctx:shop".to_owned()), None] {
        let receipt = sign_payment_receipt(
            PaymentReceipt {
                receipt_id: [0x21; 32],
                payer: DID::from(payer.identity.identifier.to_string()),
                payee: DID::from("scp:payee".to_owned()),
                amount: Amount(250),
                currency: CurrencyCode::from_code("USD")?,
                action_type: PaidActionType::MessageSend,
                context_id,
                adapter_id: "x402".to_owned(),
                adapter_proof: Vec::new(),
                timestamp: 1_700_000_000,
                anchored: false,
                signature: Vec::new(),
            },
            &payer.signer,
        )
        .await?;
        assert_eq!(
            verify_payment_receipt(&receipt, &state, SystemTime::now(), &[], 4),
            Ok(ContentVerdict::Valid)
        );
    }
    Ok(())
}
