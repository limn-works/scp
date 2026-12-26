#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the records a member reads at its context's head
//! route and the reader of a blob found there (`05-contexts.md` §5.16.7,
//! "Join-time key", "Heads", "Divergence post", "Founding confirmation",
//! "Close notice"; §5.16.5, "Head re-attestation").
//!
//! The first byte picks the decoder; the rest is its input. Selectors 0 to
//! 4 run `HeadRecord::decode` under Vector 101's `genesis_hash`,
//! `DivergencePost::decode`, `FoundingConfirmation::decode`,
//! `ReceivedCloseNotice::decode` and `ReattestPost::decode`. Selector 5 runs
//! `HeadRouteSeal::open_head_route_blob` under the fixture join key and
//! Vector 101's `genesis_hash`, so Vector 121's sealed blobs open.
//!
//! I1: no input panics a decoder or the reader. Decode-encode identity:
//! every input the head-record, divergence-post, founding-confirmation and
//! re-attestation decoders accept re-encodes to itself. Reader round trip: a
//! record of those four kinds that a decoder accepts or the reader returns,
//! posted through its `CarrierRecord` row under the same seal, reads back
//! from `open_head_route_blob` as the same record. Close-notice layout:
//! every input `ReceivedCloseNotice::decode` accepts is exactly
//! `BE32(len(e)) ‖ e ‖ BE32(len(i)) ‖ i ‖ leaf_key (16) ‖
//! BE32(sender_leaf_index) ‖ BE32(n) ‖ n × HOST_ASSIGNMENT_LEN` with
//! `n ≤ MAX_OPERATORS`, and the decoder refuses the input with its last
//! byte dropped or a byte appended. A `ReceivedCloseNotice` exposes no byte
//! before its signer check, so a close notice the reader returns is checked
//! for no panic only.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::head_route::{
    DivergencePost, FoundingConfirmation, HeadRecord, HeadRouteRecord, HeadRouteSeal,
    ReattestPost, ReceivedCloseNotice,
};
use scp_protocol::context::genesis::MAX_OPERATORS;
use scp_protocol::context::host_assignment::HOST_ASSIGNMENT_LEN;
use scp_protocol::context::join_key::JoinKey;
use scp_protocol::context::record_carrier::{CarrierRecord, PostedRecord};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Spec 25 Vector 101's `genesis_hash`.
const GENESIS_HASH: [u8; 32] = [
    0x36, 0xfd, 0xc5, 0x57, 0x1e, 0x75, 0x67, 0x81, 0x8d, 0x59, 0xa3, 0xde, 0xc5, 0xde, 0x6b, 0xa1,
    0x46, 0x5f, 0x22, 0x32, 0x2c, 0x24, 0xaf, 0x57, 0x50, 0x34, 0xb6, 0x1f, 0xd0, 0x4b, 0xe9, 0xcd,
];

/// The fixture "join key" of spec 25 §25.37.
fn join_key() -> JoinKey {
    let bytes: [u8; 32] = Sha256::digest(b"SCP test vector join key").into();
    let mut hasher = Sha256::new();
    hasher.update(b"SCP-CONTEXT-JOIN-KEY-V1:");
    hasher.update(bytes);
    let hash: [u8; 32] = hasher.finalize().into();
    JoinKey::restore(Zeroizing::new(bytes), &hash).unwrap()
}

/// `record` posted under `seal` and read back by the head-route reader.
fn reread(seal: &HeadRouteSeal<'_>, record: CarrierRecord<'_>) -> HeadRouteRecord {
    let PostedRecord::Single { blob } = record.post().unwrap() else {
        panic!("a single-blob record was chunked");
    };
    seal.open_head_route_blob(&blob).unwrap()
}

/// Asserts the reader round trip of a record the reader can return.
fn assert_reread(seal: &HeadRouteSeal<'_>, record: &HeadRouteRecord) {
    match record {
        HeadRouteRecord::Head(head) => {
            let HeadRouteRecord::Head(read) =
                reread(seal, CarrierRecord::HeadRecord { record: head, seal })
            else {
                panic!("a head record read back as another kind");
            };
            assert_eq!(&read, head);
        }
        HeadRouteRecord::Divergence(post) => {
            let HeadRouteRecord::Divergence(read) =
                reread(seal, CarrierRecord::DivergencePost { post, seal })
            else {
                panic!("a divergence post read back as another kind");
            };
            assert_eq!(&read, post);
        }
        HeadRouteRecord::Founding(confirmation) => {
            let HeadRouteRecord::Founding(read) =
                reread(seal, CarrierRecord::FoundingConfirmation { confirmation, seal })
            else {
                panic!("a founding confirmation read back as another kind");
            };
            assert_eq!(&read, confirmation);
        }
        HeadRouteRecord::Reattest(post) => {
            let HeadRouteRecord::Reattest(read) =
                reread(seal, CarrierRecord::ReattestPost { post, seal })
            else {
                panic!("a re-attestation post read back as another kind");
            };
            assert_eq!(&read, post);
        }
        HeadRouteRecord::Close(_)
        | HeadRouteRecord::Resubmission(_)
        | HeadRouteRecord::Misconduct(_)
        | HeadRouteRecord::Evidence(_)
        | HeadRouteRecord::CloseFirst(_) => {}
    }
}

/// Asserts that `input`, which `ReceivedCloseNotice::decode` accepted, is a
/// close notice's layout end to end, and that the decoder refuses it one
/// byte shorter or one byte longer.
fn assert_close_notice_layout(input: &[u8]) {
    let be32 = |at: usize| -> usize {
        usize::try_from(u32::from_be_bytes(input[at..at + 4].try_into().unwrap())).unwrap()
    };
    let item_at = 4 + be32(0);
    let key_at = item_at + 4 + be32(item_at);
    let count = be32(key_at + 16 + 4);
    assert!(count <= MAX_OPERATORS);
    assert_eq!(input.len(), key_at + 16 + 4 + 4 + count * HOST_ASSIGNMENT_LEN);
    assert!(ReceivedCloseNotice::decode(&input[..input.len() - 1]).is_err());
    let mut longer = input.to_vec();
    longer.push(0);
    assert!(ReceivedCloseNotice::decode(&longer).is_err());
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let key = join_key();
    let seal = HeadRouteSeal::new(&key, GENESIS_HASH);
    match selector % 6 {
        0 => {
            if let Ok(record) = HeadRecord::decode(GENESIS_HASH, input) {
                assert_eq!(record.encode(), input);
                assert_reread(&seal, &HeadRouteRecord::Head(record));
            }
        }
        1 => {
            if let Ok(post) = DivergencePost::decode(input) {
                assert_eq!(post.encode(), input);
                assert_reread(&seal, &HeadRouteRecord::Divergence(post));
            }
        }
        2 => {
            if let Ok(confirmation) = FoundingConfirmation::decode(input) {
                assert_eq!(confirmation.encode(), input);
                assert_reread(&seal, &HeadRouteRecord::Founding(confirmation));
            }
        }
        3 => {
            if ReceivedCloseNotice::decode(input).is_ok() {
                assert_close_notice_layout(input);
            }
        }
        4 => {
            if let Ok(post) = ReattestPost::decode(input) {
                assert_eq!(post.encode(), input);
                assert_reread(&seal, &HeadRouteRecord::Reattest(post));
            }
        }
        _ => {
            if let Ok(record) = seal.open_head_route_blob(input) {
                assert_reread(&seal, &record);
            }
        }
    }
});
