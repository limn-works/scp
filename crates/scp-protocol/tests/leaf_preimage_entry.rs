//! Positive controls for the `compile_fail` examples on `LeafPreimage` and
//! `ActivePreimage`: the same imports build a preimage through a record's
//! `signed_preimage`, so each example fails only on the private constructor
//! it shows.

use std::str::FromStr;

use scp_protocol::context::governance::wire::{
    ActivePreimage, LeafPreimage, ResetReason, ResetRequestConfig, UnsignedResetRequest,
    VoteChoice, VotePreimage,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_leaf_preimage_comes_from_a_record_preimage() -> TestResult {
    let voter =
        scp_did::Identifier::from_str("scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q")?;
    let preimage: LeafPreimage = VotePreimage {
        context_id: "ctx",
        proposal_id: &[0x44; 32],
        vote: VoteChoice::Approve,
        voter_did: &voter,
        leaf_key_hash: &[0x11; 32],
        expires_epoch: 3,
    }
    .signed_preimage()?;
    assert!(preimage.as_bytes().starts_with(b"SCP-VOTE-V2:"));
    Ok(())
}

#[test]
fn an_active_preimage_comes_from_a_reset_request() -> TestResult {
    let member_did =
        scp_did::Identifier::from_str("scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q")?;
    let preimage: ActivePreimage = UnsignedResetRequest::create(ResetRequestConfig {
        context_id: "ctx",
        member_did,
        last_known_epoch: 1,
        reset_counter: 1,
        member_since: 0,
        key_package_hash: [0; 32],
        replaced_leaf_key_hash: [0; 32],
        reason: ResetReason::extended_offline(691_200),
        timestamp: 0,
    })?
    .signed_preimage()?;
    assert!(preimage.as_bytes().starts_with(b"SCP-RESET-REQUEST-V2:"));
    Ok(())
}
