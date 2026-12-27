#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the context records (kind 0x11) a context leaf
//! authors and every member reads from its context's chain
//! (`05-contexts.md` §5.16.3).
//!
//! The first byte picks the decoder; the rest is its input. Selector 0 runs
//! `ContextRecord::decode` over the rest as an item; every other selector
//! is reserved and returns, so a later decoder takes the next selector and
//! no seed of this one changes meaning.
//!
//! I1: no input panics the decoder. Decode-encode identity: every item the
//! decoder accepts re-encodes to itself and decodes again to the same
//! record, because the reader accepts one encoding of each record.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::submission::ItemBytes;
use scp_protocol::context::ContextRecord;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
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
