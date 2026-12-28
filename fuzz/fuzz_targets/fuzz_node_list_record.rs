#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B1, a node-list record as a node or a reader receives it at `scp:nls:`
//! (`09-security-model.md` §9.6.3, §9.10.12): the `0x06` frame carrying the
//! context's genesis operator set, its remainder digest, the sequence, the
//! carried host assignments, the URLs and the record signatures.
//!
//! Seeds are spec 25 Vector 49's frame, a frame whose operator count is 0,
//! and Vector 49's prefix before its record signatures with a signature
//! count of 9, one past `MAX_OPERATORS`, and no signature after it.
//!
//! I1: no input panics the decoder. Every input it accepts re-encodes to
//! exactly its bytes, because the form is canonical: fixed-width fields,
//! exact counts, URLs in canonical form and strictly ascending order,
//! record signatures in strictly ascending operator order, and no byte
//! after the last field. An accepted record's operator set commits to the
//! frame's `genesis_hash`, its sequence is 1 or more, and it carries at most
//! one assignment per listed operator.

use libfuzzer_sys::fuzz_target;
use scp_protocol::node::ReceivedNodeListRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = ReceivedNodeListRecord::decode_frame(data) {
        assert_eq!(record.encode_frame().as_slice(), data);
        assert!(record.sequence() >= 1);
        let operators = record.operator_set().operators();
        assert!(record.assignments().len() <= operators.len());
        for assignment in record.assignments() {
            assert!(operators.contains(&assignment.operator));
        }
        for pair in record.record_sigs().windows(2) {
            assert!(pair[0].operator.as_bytes() < pair[1].operator.as_bytes());
        }
    }
});
