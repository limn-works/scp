#![no_main]
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

//! B2, post-MLS plaintext: the evidence bytes a member reads after it opens a
//! post under the join-time key's EVIDENCE seal (`09-security-model.md`
//! §9.9.3 step 1, tags 0x01 to 0x04; `05-contexts.md` §5.16.7).
//!
//! I1: no input panics the decoder. Evidence that decodes re-encodes to
//! exactly its input bytes (the encoding is canonical: an equivocation's
//! entries are in ascending `entry_digest` order and a founding `v` holds no
//! field or exactly fields 1, 7 and 8), its tag is the input's first byte, and
//! its `evidence_hash` is the hash of its input.

use libfuzzer_sys::fuzz_target;
use scp_protocol::context::evidence::Evidence;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    if let Ok(evidence) = Evidence::decode(data) {
        assert_eq!(evidence.encode().unwrap(), data);
        assert_eq!(evidence.tag() as u8, data[0]);
        let expected: [u8; 32] = Sha256::new()
            .chain_update(b"SCP-CONTEXT-EVIDENCE-V1:")
            .chain_update(data)
            .finalize()
            .into();
        assert_eq!(evidence.hash().unwrap(), expected);
    }
});
