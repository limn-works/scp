//! Positive control for the `compile_fail` example on `LeafPreimage`: the
//! same import builds a preimage through a record's `signed_preimage`, so the
//! example fails only on the private constructor it shows.

use std::str::FromStr;

use scp_protocol::context::governance::wire::{LeafPreimage, VoteChoice, VotePreimage};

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
