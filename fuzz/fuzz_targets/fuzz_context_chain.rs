#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B1, a running context's chain records as a member receives them
//! (`05-contexts.md` §5.16.5 "Host assignment", "Chain entry" and "Record
//! signature"): a 202-byte host assignment, a chain entry with its record
//! signatures, and one 161-byte record signature.
//!
//! The same bytes reach all three decoders. Seeds are spec 25 Vector 109's
//! two chain entries and one of their record signatures, Vector 111's two
//! assignments, Vector 113's start-record entry at position 1, and a
//! position-0 entry.
//!
//! I1: no input panics a decoder. Every input a decoder accepts re-encodes
//! to exactly its bytes, because each form is canonical: fixed-width
//! fields, an exact signature count and no byte after the last field. An
//! accepted chain entry carries at most `MAX_OPERATORS` record signatures
//! in strictly ascending byte order of operators, its `entry_digest` is
//! `entry_digest` over its header fields, and a position-0 entry names the
//! genesis record and SHA-256(0x00).

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::genesis::MAX_OPERATORS;
use scp_protocol::context::{
    ENTRY0_PREVIOUS, HOST_ASSIGNMENT_LEN, HostAssignment, RECORD_SIG_LEN, ReceivedChainEntry,
    ReceivedRecordSig, entry_digest,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(assignment) = HostAssignment::decode(data) {
        assert_eq!(data.len(), HOST_ASSIGNMENT_LEN);
        assert_eq!(assignment.encode().as_slice(), data);
    }

    if let Ok(raw) = <&[u8; RECORD_SIG_LEN]>::try_from(data) {
        if let Ok(sig) = ReceivedRecordSig::decode(raw) {
            assert_eq!(&sig.encode(), raw);
        }
    }

    if let Ok(entry) = ReceivedChainEntry::decode(data) {
        assert_eq!(entry.encode(), data);
        let signatures = entry.signatures();
        assert!(signatures.len() <= MAX_OPERATORS);
        for pair in signatures.windows(2) {
            assert!(pair[0].operator.as_bytes() < pair[1].operator.as_bytes());
        }
        let fields = entry.fields();
        assert_eq!(
            entry.entry_digest(),
            entry_digest(
                &fields.genesis_hash,
                fields.position,
                &fields.item_hash,
                &fields.previous_hash
            )
        );
        if fields.position == 0 {
            assert_eq!(fields.item_hash, fields.genesis_hash);
            assert_eq!(fields.previous_hash, ENTRY0_PREVIOUS);
        }
    }
});
