#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: an opened blob a member reads from a context's
//! head route, as a single blob or a first blob of a record larger than one
//! blob, for both record kinds (`05-contexts.md` §5.16.7 "Records larger than
//! one blob"; `09-security-model.md` §9.18.11).
//!
//! I1: no input panics the reader. A single blob that reads carries a record
//! of at most `MAX_RECORD_CHUNK_BYTES`, and `0x00` followed by its record is its input. A first blob that
//! reads holds exactly its kind's fields, an `A` of at most
//! `MAX_RECORD_HEAD_BYTES`, a `len(R)` within its kind's bound, and
//! `len(R) > MAX_RECORD_CHUNK_BYTES`, so `k = ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉ ≥ 2`; its fields, `len(R)` and `k`
//! re-encode to every input byte before the `k` chunk hashes, which follow
//! them to the input's end. Authorizing it names exactly `k` chunk routes.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::record_carrier::{
    CarrierKind, ConsentCheck, HeadCheck, HeadRefusal, MAX_RECORD_CHUNK_BYTES,
    MAX_RECORD_HEAD_BYTES, ReadPost, read_post,
};

struct Pass(CarrierKind);

impl HeadCheck for Pass {
    fn kind(&self) -> CarrierKind {
        self.0
    }

    fn check(&self, _head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
        Ok(())
    }
}

impl ConsentCheck for Pass {
    fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    for kind in [CarrierKind::FoundingEvidence, CarrierKind::InvitationBundle] {
        match read_post(kind, data) {
            Ok(ReadPost::Single(record)) => {
                assert!(data.len() - 1 <= MAX_RECORD_CHUNK_BYTES);
                assert_eq!(data[0], 0x00);
                assert_eq!(record, &data[1..]);
            }
            Ok(ReadPost::First(first)) => {
                assert_eq!(first.kind(), kind);
                let fields = first.head_fields();
                assert_eq!(fields.len(), kind.head_field_count());
                let mut a = Vec::new();
                for field in fields {
                    a.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
                    a.extend_from_slice(field);
                }
                assert!(a.len() <= MAX_RECORD_HEAD_BYTES);
                let k = first.chunk_count();
                // The form predicate: a first blob's record is longer than
                // one chunk, so it has at least two.
                assert!(first.record_len() > MAX_RECORD_CHUNK_BYTES as u64);
                assert!(k >= 2);
                assert!(first.record_len() <= kind.max_record_len());
                assert_eq!(
                    u64::try_from(k).unwrap(),
                    first.record_len().div_ceil(MAX_RECORD_CHUNK_BYTES as u64)
                );
                let mut prefix = vec![0x01];
                prefix.extend_from_slice(&u32::try_from(a.len()).unwrap().to_be_bytes());
                prefix.extend_from_slice(&a);
                prefix.extend_from_slice(&first.record_len().to_be_bytes());
                prefix.extend_from_slice(&u32::try_from(k).unwrap().to_be_bytes());
                assert_eq!(&data[..prefix.len()], prefix.as_slice());
                assert_eq!(data.len(), prefix.len() + 32 * k);
                let check = Pass(kind);
                let consent = match kind {
                    CarrierKind::InvitationBundle => Some(&check as &dyn ConsentCheck),
                    CarrierKind::FoundingEvidence => None,
                };
                let head = first.authorize(&check, consent).unwrap();
                assert_eq!(head.chunk_routes().len(), k);
            }
            Err(_) => {}
        }
    }
});
