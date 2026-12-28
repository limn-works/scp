#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! A running context's answers and address records as a member receives
//! them (`05-contexts.md` §5.16.5 "Receipt and refusal" and "Address
//! record", §5.16.7 frames 0x02 and 0x03).
//!
//! The first byte selects the decoder: 0 a receipt body, 1 a refusal body,
//! anything else an address record; the rest is the input. Seeds are spec
//! 25 Vector 117's receipt and refusal bodies and Vector 118's two address
//! records (21,180 and 22,847 bytes), and refusal probes cut from them:
//! swapped assignments, a signature count of 9 and a truncated receipt. A
//! receipt body is at most 38,668 bytes; an address record's route URL has
//! no length constant.
//!
//! I1: no input panics a decoder. Every input a decoder accepts re-encodes
//! to exactly its bytes, because each form is canonical: fixed-width
//! fields, exact counts and lengths, and no byte after the last field. An
//! accepted record carries at most `MAX_OPERATORS` record signatures, and
//! an address record at most `MAX_OPERATORS` assignments.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::genesis::MAX_OPERATORS;
use scp_protocol::context::{ReceivedAddressRecord, ReceivedReceipt, ReceivedRefusal};

/// The answers' bodies carry no `genesis_hash`; the decoder takes the
/// member's.
const GENESIS_HASH: [u8; 32] = [0x36; 32];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    match selector {
        0 => {
            if let Ok(receipt) = ReceivedReceipt::decode_body(GENESIS_HASH, body) {
                assert!(receipt.signatures().len() <= MAX_OPERATORS);
                assert_eq!(receipt.encode_body(), body);
            }
        }
        1 => {
            if let Ok(refusal) = ReceivedRefusal::decode_body(GENESIS_HASH, body) {
                assert!(refusal.signatures().len() <= MAX_OPERATORS);
                assert_eq!(refusal.encode_body(), body);
            }
        }
        _ => {
            if let Ok(record) = ReceivedAddressRecord::decode(body) {
                assert!(record.record_sigs().len() <= MAX_OPERATORS);
                assert!(record.assignments().len() <= MAX_OPERATORS);
                assert_eq!(record.encode(), body);
            }
        }
    }
});
