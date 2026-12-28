//! Positive control for the `compile_fail` examples on
//! `UnsignedResetRequest`: the same setup, used once and not cloned,
//! compiles and signs, so each example fails only on the misuse it shows.

use std::str::FromStr;

use scp_protocol::context::governance::wire::{
    ResetReason, ResetRequestConfig, ResetRequestRecord, UnsignedResetRequest,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_drawn_reset_request_signs_once_for_its_context() -> TestResult {
    let member_did =
        scp_did::Identifier::from_str("scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q")?;
    let unsigned = UnsignedResetRequest::create(ResetRequestConfig {
        context_id: "ctx",
        member_did,
        last_known_epoch: 1,
        reset_counter: 1,
        member_since: 0,
        key_package_hash: [0; 32],
        replaced_leaf_key_hash: [0; 32],
        reason: ResetReason::extended_offline(691_200),
        timestamp: 0,
    })?;
    let digest = unsigned.digest()?;
    let field = scp_crypto::signature_field::ScpSignature::decode(&[0; 4732])?;
    let first = unsigned.signed(&field);
    assert_eq!(first.preimage("ctx").digest()?, digest);
    assert_eq!(ResetRequestRecord::decode(&first.encode()?)?, first);
    Ok(())
}
