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
//! `CloseNotice::decode` and `ReattestPost::decode`. Selector 5 runs
//! `HeadRouteSeal::open_head_route_blob` under the fixture join key and
//! Vector 101's `genesis_hash`, so Vector 121's sealed blobs open.
//!
//! I1: no input panics a decoder or the reader. Decode-encode identity:
//! every input a decoder accepts re-encodes to itself, and every record the
//! reader returns re-encodes to the `R` it opened to.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::head_route::{
    CloseNotice, DivergencePost, FoundingConfirmation, HeadRecord, HeadRouteRecord,
    HeadRouteSeal, ReattestPost,
};
use scp_protocol::context::join_key::JoinKey;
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

fn read_blob(sealed: &[u8]) {
    let key = join_key();
    let seal = HeadRouteSeal::new(&key, GENESIS_HASH);
    let Ok(record) = seal.open_head_route_blob(sealed) else {
        return;
    };
    match record {
        HeadRouteRecord::Head(head) => {
            assert_eq!(HeadRecord::decode(GENESIS_HASH, &head.encode()).unwrap(), head);
        }
        HeadRouteRecord::Divergence(post) => {
            assert_eq!(DivergencePost::decode(&post.encode()).unwrap(), post);
        }
        HeadRouteRecord::Founding(confirmation) => {
            assert_eq!(
                FoundingConfirmation::decode(&confirmation.encode()).unwrap(),
                confirmation
            );
        }
        HeadRouteRecord::Close(notice) => {
            let bytes = notice.encode();
            assert_eq!(CloseNotice::decode(&bytes).unwrap().encode(), bytes);
        }
        HeadRouteRecord::Reattest(post) => {
            assert_eq!(ReattestPost::decode(&post.encode()).unwrap(), post);
        }
        HeadRouteRecord::Resubmission(_)
        | HeadRouteRecord::Misconduct(_)
        | HeadRouteRecord::Evidence(_)
        | HeadRouteRecord::CloseFirst(_) => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    match selector % 6 {
        0 => {
            if let Ok(record) = HeadRecord::decode(GENESIS_HASH, input) {
                assert_eq!(record.encode(), input);
            }
        }
        1 => {
            if let Ok(post) = DivergencePost::decode(input) {
                assert_eq!(post.encode(), input);
            }
        }
        2 => {
            if let Ok(confirmation) = FoundingConfirmation::decode(input) {
                assert_eq!(confirmation.encode(), input);
            }
        }
        3 => {
            if let Ok(notice) = CloseNotice::decode(input) {
                assert_eq!(notice.encode(), input);
            }
        }
        4 => {
            if let Ok(post) = ReattestPost::decode(input) {
                assert_eq!(post.encode(), input);
            }
        }
        _ => read_blob(input),
    }
});
