#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the context records (kind 0x11) a context leaf
//! authors and every member reads from its context's chain
//! (`05-contexts.md` §5.16.3), and the signed baseline a joiner reads from
//! its join bundle (§5.16.6 "Join bundle").
//!
//! The first byte picks the decoder; the rest is its input. Selector 0 runs
//! `ContextRecord::decode` over the rest as an item; selector 1 runs
//! `ReceivedBaselineFrame::decode` over the rest, under a fixed
//! `genesis_hash`, which the reader hashes and never compares; every other
//! selector is reserved and returns, so no seed changes meaning.
//!
//! I1: no input panics either decoder. Decode-encode identity: every input
//! a decoder accepts re-encodes to itself and decodes again to the same
//! value, because each reader accepts one encoding.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::submission::ItemBytes;
use scp_protocol::context::{ContextRecord, ReceivedBaselineFrame};

/// The `genesis_hash` selector 1 reads a frame under.
const GENESIS_HASH: [u8; 32] = [0x6a; 32];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    if selector == 1 {
        let Ok(frame) = ReceivedBaselineFrame::decode(GENESIS_HASH, rest) else {
            return;
        };
        let encoded = frame.encode();
        assert_eq!(encoded, rest);
        let again = ReceivedBaselineFrame::decode(GENESIS_HASH, &encoded).unwrap();
        assert_eq!(again.body(), frame.body());
        assert_eq!(again.baseline_digest(), frame.baseline_digest());
        return;
    }
    if selector != 0 {
        return;
    }
    let Ok(item) = ItemBytes::new(rest) else {
        return;
    };
    let Ok(record) = ContextRecord::decode(item) else {
        return;
    };
    let encoded = record.encode().unwrap();
    assert_eq!(encoded.as_slice(), rest);
    assert_eq!(ContextRecord::decode(encoded.as_item()).unwrap(), record);
});
