//! Spec 25 Vector 122's printing of Vector 111's signed baseline at
//! position 2 (`05-contexts.md` §5.16.6 "Join bundle"). The frame's
//! genesis record, host assignments and record signatures carry the
//! composite signatures the §25.1 fixture holds, so every field and the
//! frame are known answers. Every expected value is read from spec 25.

use sha2::{Digest, Sha256};

use super::*;
use crate::context::test_fixtures::specs::SPEC_25;
use crate::context::test_fixtures::{
    spec_block, spec_bytes, vector_101_genesis_hash, vector_122_baseline_body, vector_122_frame,
};
use crate::test_kel::TestResult;

/// The nine field names in §5.16.6 order, as Vector 122's headers spell them.
const NAMES: [&str; 9] = [
    "genesis_record",
    "governance_state",
    "governance_policy",
    "capability_ceiling",
    "economic_policy",
    "key_positions",
    "open_proposals",
    "host_assignments",
    "operator_set",
];

/// The text of the spec 25 section headed `### {title}`, up to the next
/// heading, for a value printed under a header other vectors repeat.
fn section(title: &str) -> TestResult<&'static str> {
    let heading = format!("\n### {title}\n");
    let start = SPEC_25
        .find(&heading)
        .ok_or_else(|| format!("spec 25 has no section {title:?}"))?
        + heading.len();
    let rest = &SPEC_25[start..];
    Ok(&rest[..rest.find("\n#").unwrap_or(rest.len())])
}

/// The hexadecimal bytes under the first line `header` of `text`, each
/// later line carrying the two-space indent, a leading `0x` dropped.
fn bytes_in(text: &str, header: &str) -> TestResult<Vec<u8>> {
    let mut lines = text.lines().skip_while(|line| *line != header);
    if lines.next().is_none() {
        return Err(format!("no line {header:?}").into());
    }
    let block: String = lines.map_while(|line| line.strip_prefix("  ")).collect();
    Ok(hex::decode(block.strip_prefix("0x").unwrap_or(&block))?)
}

/// A 32-byte value spec 25 prints under `header`.
fn spec_digest(header: &str) -> TestResult<[u8; 32]> {
    Ok(spec_bytes(header)?
        .try_into()
        .map_err(|_| format!("{header:?} is not 32 bytes"))?)
}

/// Vector 122's body over its key-free field values, whose operator set is
/// Vector 101's as Vector 101 prints it.
fn key_free_body() -> TestResult<BaselineBody> {
    let body = vector_122_baseline_body()?;
    assert_eq!(
        body.fields().operator_set.encode(),
        bytes_in(
            section("Vector 101: a genesis record with roles and a creator")?,
            "operator_set (104 bytes):",
        )?
    );
    Ok(body)
}

/// Each of the nine fields' SHA-256 is the one Vector 122 prints, the
/// genesis record, key positions and assignments included.
#[test]
fn baseline_field_hashes_match_vector_122() -> TestResult {
    let hashes = key_free_body()?.field_hashes();
    for at in 0..NAMES.len() {
        assert_eq!(
            hashes[at],
            spec_digest(&format!("baseline field {} SHA-256:", NAMES[at]))?,
            "{}",
            NAMES[at]
        );
    }
    Ok(())
}

/// Field 1 holds Vector 111's `governance_state` bytes, whose hash is its
/// `governance_state_hash` (criterion 3; a non-canonical field 1 is refused
/// by `baseline_governance_state_non_canonical_rejected`).
#[test]
fn baseline_governance_state_is_vector_111() -> TestResult {
    let body = key_free_body()?;
    let state = &body.fields().governance_state;
    assert_eq!(
        state.as_bytes(),
        spec_block("governance_state:")?.as_bytes()
    );
    let hash: [u8; 32] = Sha256::digest(state.as_bytes()).into();
    assert_eq!(hash, spec_digest("governance_state_hash:")?);
    Ok(())
}

/// The signed frame carries the body and both record signatures over its
/// `baseline_digest`, the digest Vector 111 prints, and its bytes are the
/// ones Vector 122 prints (checked in `vector_122_frame`).
#[test]
fn baseline_frame_matches_vector_122() -> TestResult {
    let frame = vector_122_frame()?;
    assert_eq!(frame.body(), &vector_122_baseline_body()?);
    assert_eq!(
        frame.body().baseline_digest(&vector_101_genesis_hash()?),
        spec_digest("baseline_digest:")?
    );
    assert_eq!(frame.signatures().len(), 2);
    Ok(())
}
