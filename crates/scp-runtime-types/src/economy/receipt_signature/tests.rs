//! SCP-407 criterion 5: a payment receipt that names a context under the
//! content arm, and one that names none under the attestation arm, over a
//! chain whose `KeyState` at sequence 1 lists key 2 `Superseded` and installs
//! key 4 (`scp_protocol::test_kel`: `incept(1, 2, 3)?.rotate(4)?`).

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_did::DID;
use scp_protocol::crypto::class_arm::ContentInvalidCause;
use scp_protocol::economy::types::{Amount, CurrencyCode};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, public_key};

use crate::crypto::forgeries::{Forgery, sign_active};

use super::*;

const BOUNDARY: u64 = 7;

fn rotated() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

/// A receipt from `payer` in `context_id`, signed by key `seed`.
fn receipt(payer: &Identity, context_id: Option<&str>, seed: u8) -> TestResult<PaymentReceipt> {
    let mut receipt = PaymentReceipt {
        receipt_id: [0x21; 32],
        payer: DID::from(payer.identifier.to_string()),
        payee: DID::from("scp:payee".to_owned()),
        amount: Amount(250),
        currency: CurrencyCode::from_code("USD")?,
        action_type: PaidActionType::OutletCall,
        context_id: context_id.map(str::to_owned),
        adapter_id: "x402".to_owned(),
        adapter_proof: vec![0xAB; 8],
        timestamp: 1_700_000_000,
        anchored: false,
        signature: Vec::new(),
    };
    let preimage = payment_receipt_digest(&receipt)?;
    receipt.signature = sign_active(&key(seed)?, preimage.as_bytes())
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec();
    Ok(receipt)
}

/// [`receipt`] with its signature replaced by `forgery` of key `seed` over
/// the receipt's preimage.
fn forged(
    payer: &Identity,
    context_id: Option<&str>,
    seed: u8,
    forgery: Forgery,
) -> TestResult<PaymentReceipt> {
    let mut receipt = receipt(payer, context_id, seed)?;
    let preimage = payment_receipt_digest(&receipt)?;
    receipt.signature = forgery
        .sign(&key(seed)?, preimage.as_bytes(), SignatureContext::Active)
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec();
    Ok(receipt)
}

fn watched(attested_at: [u8; 32]) -> TestResult<Vec<WatchedKey>> {
    Ok(vec![WatchedKey {
        key: public_key(2)?,
        attested_at,
        boundary: Some(BOUNDARY),
    }])
}

#[test]
fn receipt_current_key_valid() -> TestResult {
    let (payer, _) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, Some("ctx:shop"), 4)?,
            &payer.resolved()?,
            SystemTime::now(),
            &[],
            9
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

#[test]
fn receipt_superseded_key_before_boundary_valid() -> TestResult {
    let (payer, inception) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, Some("ctx:shop"), 2)?,
            &payer.resolved()?,
            SystemTime::now(),
            &watched(inception)?,
            BOUNDARY - 1
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

#[test]
fn receipt_superseded_key_after_boundary_rejected() -> TestResult {
    let (payer, inception) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, Some("ctx:shop"), 2)?,
            &payer.resolved()?,
            SystemTime::now(),
            &watched(inception)?,
            BOUNDARY
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

#[test]
fn receipt_unwatched_retired_key_no_boundary() -> TestResult {
    let (payer, _) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, Some("ctx:shop"), 2)?,
            &payer.resolved()?,
            SystemTime::now(),
            &[],
            BOUNDARY - 1
        ),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}

#[test]
fn receipt_without_context_current_key_accepted() -> TestResult {
    let (payer, _) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, None, 4)?,
            &payer.resolved()?,
            SystemTime::now(),
            &[],
            0
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

#[test]
fn receipt_without_context_retired_key_rejected() -> TestResult {
    // A watched key before its boundary admits content, but a receipt with
    // no context takes the attestation arm, which reads only the current key.
    let (payer, inception) = rotated()?;
    assert_eq!(
        verify_payment_receipt(
            &receipt(&payer, None, 2)?,
            &payer.resolved()?,
            SystemTime::now(),
            &watched(inception)?,
            BOUNDARY - 1
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn absent_context_id_takes_the_length_prefixed_sentinel() -> TestResult {
    // §9.5.1: `context_id` is variable-length, so its absent form is
    // `00 00 00 20 ‖ SHA-256(0x00)`. The preimage below is written out by
    // hand from §19.15.5's field list.
    use sha2::{Digest, Sha256};
    let (payer, _) = rotated()?;
    let receipt = receipt(&payer, None, 4)?;
    let payer_text = payer.identifier.to_string();
    let lp = |bytes: &[u8]| -> TestResult<Vec<u8>> {
        let mut field = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
        field.extend_from_slice(bytes);
        Ok(field)
    };
    let mut preimage = b"SCP-RECEIPT-V1:".to_vec();
    preimage.extend_from_slice(&[0x21; 32]);
    preimage.extend(lp(payer_text.as_bytes())?);
    preimage.extend(lp(b"scp:payee")?);
    preimage.extend_from_slice(&250u64.to_be_bytes());
    preimage.extend_from_slice(b"USD\0");
    preimage.push(0x01);
    preimage.extend(lp(&Sha256::digest([0x00]))?);
    preimage.extend(lp(b"x402")?);
    preimage.extend_from_slice(&1_700_000_000u64.to_be_bytes());
    assert_eq!(payment_receipt_digest(&receipt)?.as_bytes(), &preimage[..]);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(payment_receipt_digest(&receipt)?.digest(), expected);
    Ok(())
}

#[test]
fn the_signature_covers_the_action_type() -> TestResult {
    let (payer, _) = rotated()?;
    let mut altered = receipt(&payer, Some("ctx:shop"), 4)?;
    altered.action_type = PaidActionType::ContextJoin;
    assert_eq!(
        verify_payment_receipt(&altered, &payer.resolved()?, SystemTime::now(), &[], 9),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}

/// PQ-014 criterion 1: the current key's signature over the receipt
/// preimage's digest, under another context string, or with only its P-384
/// part valid is refused, under the attestation arm (no context) and the
/// content arm (a context) alike.
fn receipt_forgery_refused(forgery: Forgery) -> TestResult {
    let (payer, _) = rotated()?;
    let resolved = payer.resolved()?;
    assert_eq!(
        verify_payment_receipt(
            &forged(&payer, None, 4, forgery)?,
            &resolved,
            SystemTime::now(),
            &[],
            0
        ),
        Err(ClassArmError::SignatureInvalid),
        "{forgery:?} without a context"
    );
    assert_ne!(
        verify_payment_receipt(
            &forged(&payer, Some("ctx:shop"), 4, forgery)?,
            &resolved,
            SystemTime::now(),
            &[],
            9
        ),
        Ok(ContentVerdict::Valid),
        "{forgery:?} in a context"
    );
    Ok(())
}

#[test]
fn receipt_signed_over_the_digest_refused() -> TestResult {
    receipt_forgery_refused(Forgery::OverDigest)
}

#[test]
fn receipt_signed_under_another_context_refused() -> TestResult {
    receipt_forgery_refused(Forgery::OtherContext)
}

#[test]
fn receipt_with_only_its_p384_part_valid_refused() -> TestResult {
    receipt_forgery_refused(Forgery::P384Only)
}
