#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the payload of a `KeyPositionRecorded` leaf, which
//! a member reads from a governance block or a join bundle
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6;
//! `09-security-model.md` §9.7.1).
//!
//! I1: no input panics `KeyPositionRecordedPayload::decode`.
//!
//! I2: every input it accepts is the one encoding of what it read: `encode`
//! of the decoded payload returns the input bytes, and `new` of the decoded
//! items gives the same payload.

use libfuzzer_sys::fuzz_target;
use scp_event_log::EventPayload;
use scp_event_log::payload::KeyPositionRecordedPayload;

fuzz_target!(|data: &[u8]| {
    let input = EventPayload {
        data: data.to_vec(),
    };
    if let Ok(payload) = KeyPositionRecordedPayload::decode(&input) {
        assert_eq!(payload.encode(), input);
        let rebuilt = KeyPositionRecordedPayload::new(payload.clone().into_fields()).unwrap();
        assert_eq!(rebuilt, payload);
    }
});
