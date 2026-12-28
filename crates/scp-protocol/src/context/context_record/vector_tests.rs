//! Spec 25 Vector 122: the phase records, which no key enters
//! (`05-contexts.md` §5.16.3). The start, host-change and move records
//! carry assignments under randomized composite signatures (PQ-015), so
//! `context_record/tests.rs` checks their layout and `move_record_digest`
//! from its definition. Every expected value is read from spec 25.

use super::*;
use crate::context::test_fixtures::{fixture, spec_bytes, vector_101_genesis_hash};
use crate::test_kel::TestResult;

/// A 32-byte value spec 25 prints under `header`.
fn spec_digest(header: &str) -> TestResult<[u8; 32]> {
    Ok(spec_bytes(header)?
        .try_into()
        .map_err(|_| format!("{header:?} is not 32 bytes"))?)
}

/// Each of Vector 122's six phase records decodes to the fields its text
/// names, re-encodes to its bytes, and has the `phase_digest` it prints
/// under its sender's `genesis_hash`; each saga's records chain through
/// `previous_phase_digest`.
///
/// Mutants (run, then restored): the digest hashes `payload` in place of
/// `SHA-256(payload)`; the digest omits `from_genesis_hash`; an Abort
/// writes its reason as `BE32`.
#[test]
fn phase_digest_matches_vector_122() -> TestResult {
    let a = vector_101_genesis_hash()?;
    let b = fixture("vector 122 peer genesis");
    let envelope = fixture("vector 122 invocation envelope").to_vec();
    let rows = [
        (
            "Prepare",
            174,
            "vector 122 saga id",
            a,
            b,
            PhasePayload::Prepare {
                envelope: envelope.clone(),
            },
            true,
        ),
        (
            "Prepared",
            142,
            "vector 122 saga id",
            b,
            a,
            PhasePayload::Prepared,
            false,
        ),
        (
            "Commit",
            142,
            "vector 122 saga id",
            a,
            b,
            PhasePayload::Commit,
            false,
        ),
        (
            "Committed",
            174,
            "vector 122 saga id",
            b,
            a,
            PhasePayload::Committed {
                receipt: fixture("vector 122 receipt").to_vec(),
            },
            false,
        ),
        (
            "second saga Prepare",
            174,
            "vector 122 abort saga id",
            a,
            b,
            PhasePayload::Prepare { envelope },
            true,
        ),
        (
            "second saga Abort",
            144,
            "vector 122 abort saga id",
            a,
            b,
            PhasePayload::Abort { reason: 1 },
            false,
        ),
    ];
    let mut previous = [0u8; 32];
    for (name, len, saga, from, to, payload, first) in rows {
        let bytes = spec_bytes(&format!("phase record, {name} ({len} bytes):"))?;
        let ContextRecord::Phase(body) = ContextRecord::decode(ItemBytes::new(&bytes)?)? else {
            return Err(format!("{name} is no phase record").into());
        };
        if first {
            previous = [0; 32];
        }
        assert_eq!(body.saga_id, fixture(saga), "{name}");
        assert_eq!(body.to_genesis_hash, to, "{name}");
        assert_eq!(body.previous_phase_digest, previous, "{name}");
        assert_eq!(body.payload, payload, "{name}");
        let record = ContextRecord::Phase(body.clone());
        assert_eq!(record.encode()?.as_slice(), bytes, "{name}");
        let digest = body.phase_digest(&from);
        assert_eq!(
            digest,
            spec_digest(&format!("phase_digest, {name}:"))?,
            "{name}"
        );
        previous = digest;
    }
    Ok(())
}
