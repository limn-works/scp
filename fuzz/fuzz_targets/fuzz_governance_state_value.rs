#![no_main]

//! B2, post-MLS plaintext: the `05-contexts.md` §5.13.3 governance state
//! value another member or the node that delivers a Welcome bundle sends, as
//! the ADR-030 checkpoint snapshot's `governance_state` (§5.13.3 rule 13).
//!
//! I1: no input panics `GovernanceStateValue::decode`. A value that decodes
//! is its input bytes, the value's RFC 8785 form, so decoding those bytes
//! again gives equal bytes and its hash is the SHA-256 of the input.
//!
//! The target asserts with `assert_eq!` alone, so it needs no lint allowance.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::governance::state::GovernanceStateValue;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = GovernanceStateValue::decode(data) {
        assert_eq!(value.as_bytes(), data);
        let again = GovernanceStateValue::decode(value.as_bytes());
        assert_eq!(again.as_ref().map(GovernanceStateValue::as_bytes), Ok(data));
        let expected: [u8; 32] = Sha256::digest(data).into();
        assert_eq!(value.hash(), expected);
    }
});
