#![no_main]

//! Cold-proof blob decoder fuzz target (Tier 3).
//!
//! Strategy: feed arbitrary bytes to `deserialize_cold_proof`, the decoder a
//! tiered log runs on a proof a relay returns for a cold-tier event
//! (`07-trust-validation-and-capabilities.md` §7.3.1; ADR-011 criterion 5).
//!
//! Security invariants verified:
//! - I1: `deserialize_cold_proof` never panics on any input.
//! - I2: The layout is strict: every blob it accepts is exactly
//!   `serialize_cold_proof` of the proof it decodes to, so no alternate
//!   encoding and no trailing byte is accepted, and the path holds at most
//!   `MAX_COLD_PROOF_PATH` hashes.

use libfuzzer_sys::fuzz_target;
use scp_event_log::tiered_storage::{
    MAX_COLD_PROOF_PATH, deserialize_cold_proof, serialize_cold_proof,
};

fuzz_target!(|data: &[u8]| {
    // I1: never panics.
    let Ok(proof) = deserialize_cold_proof(data) else {
        return;
    };
    // I2: one encoding per proof.
    assert!(
        proof.path.len() <= MAX_COLD_PROOF_PATH,
        "security invariant I2 violated: a decoded path holds {} hashes",
        proof.path.len()
    );
    let reencoded = serialize_cold_proof(&proof);
    assert!(
        reencoded.as_deref() == Ok(data),
        "security invariant I2 violated: an accepted blob is not the serializer's output"
    );
});
