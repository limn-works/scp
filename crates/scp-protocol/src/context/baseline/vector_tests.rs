//! Spec 25 Vector 122's printing of Vector 111's signed baseline at
//! position 2 (`05-contexts.md` §5.16.6 "Join bundle"). Every expected value
//! is read from spec 25.

use sha2::{Digest, Sha256};

use super::*;
use crate::context::chain::{ChainItem, item_hash};
use crate::context::context_record::ContextRecord;
use crate::context::submission::{ItemBytes, ItemKind};
use crate::context::test_fixtures::{
    fixture, spec_block, spec_bytes, vector_101_genesis_hash, vector_111_signers,
};
use crate::test_kel::TestResult;
use spec_25::section;

/// The header of the frame Vector 122 prints.
const FRAME: &str = "baseline frame, position 2 (3044 bytes):";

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

/// Spec 25's sections, for a value printed under a header other vectors
/// repeat. The module carries its own `#[cfg(test)]`, so the spec read sits
/// in a test module the CI's prose routing finds by reading this file.
#[cfg(test)]
mod spec_25 {
    use crate::test_kel::TestResult;

    /// Spec 25, read for the sections of Vectors 101, 102 and 111.
    const SPEC_25: &str = include_str!("../../../../../.docs/specs/25-test-vectors.md");

    /// The text of the spec 25 section headed `### {title}`, up to the next
    /// heading.
    pub(super) fn section(title: &str) -> TestResult<&'static str> {
        let heading = format!("\n### {title}\n");
        let start = SPEC_25
            .find(&heading)
            .ok_or_else(|| format!("spec 25 has no section {title:?}"))?
            + heading.len();
        let rest = &SPEC_25[start..];
        Ok(&rest[..rest.find("\n#").unwrap_or(rest.len())])
    }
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

/// The 32-byte hexadecimal value of `"{member}":"…"` in the indented JSON
/// that `text` prints across wrapped lines.
fn json_hash_in(text: &str, member: &str) -> TestResult<[u8; 32]> {
    let joined: String = text
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .collect();
    let key = format!("\"{member}\":\"");
    let at = joined
        .find(&key)
        .ok_or_else(|| format!("no member {member:?}"))?
        + key.len();
    let value = joined
        .get(at..at + 64)
        .ok_or_else(|| format!("{member:?} is cut short"))?;
    Ok(hex::decode(value)?
        .try_into()
        .map_err(|_| format!("{member:?} is not 32 bytes"))?)
}

/// A 32-byte value spec 25 prints under `header`.
fn spec_digest(header: &str) -> TestResult<[u8; 32]> {
    Ok(spec_bytes(header)?
        .try_into()
        .map_err(|_| format!("{header:?} is not 32 bytes"))?)
}

/// Vector 122's frame, read as a signed baseline of Vector 101's context.
fn read_frame() -> TestResult<(Vec<u8>, ReceivedBaselineFrame)> {
    let bytes = spec_bytes(FRAME)?;
    let frame = ReceivedBaselineFrame::decode(vector_101_genesis_hash()?, &bytes)?;
    Ok((bytes, frame))
}

/// The frame is 3,044 bytes with the SHA-256 Vector 111 prints, and reads
/// back as itself; its `baseline_digest` is Vector 111's, its `p_add` 2 and
/// its `entry_digest` the fixture "founding entry digest 2".
///
/// Mutant (run, then restored): the frame writes `k` as `BE8`.
#[test]
fn baseline_frame_matches_vector_111() -> TestResult {
    let (bytes, frame) = read_frame()?;
    assert_eq!(bytes.len(), 3044);
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(
        sha,
        spec_digest("Baseline frame body: 3044 bytes, SHA-256")?
    );
    assert_eq!(frame.encode(), bytes);
    assert_eq!(frame.baseline_digest(), spec_digest("baseline_digest:")?);
    assert_eq!(frame.body().p_add(), 2);
    assert_eq!(
        frame.body().entry_digest(),
        &fixture("founding entry digest 2")
    );
    assert_eq!(frame.signatures().len(), 2);
    Ok(())
}

/// The body Rust builds from the values Vectors 101 and 111 print, with its
/// governance policy and key positions taken from the printed frame (which
/// `baseline_fields_match_vectors_101_102_111` pins), is the frame's first
/// bytes; both operators' record signatures
/// over it, under their Vector 109 host keys, give the printed frame.
///
/// Mutant (run, then restored): the writer swaps `governance_policy` and
/// `capability_ceiling`.
#[test]
fn baseline_body_is_vector_111_frame_prefix() -> TestResult {
    let (bytes, read) = read_frame()?;
    let printed = read.body().fields();
    let signers = vector_111_signers()?;
    let body = BaselineBody::new(BaselineBodyConfig {
        p_add: 2,
        entry_digest: fixture("founding entry digest 2"),
        fields: BaselineFields {
            genesis_record: spec_bytes("genesis record (g, 446 bytes):")?,
            governance_state: GovernanceStateValue::decode(
                spec_block("governance_state:")?.as_bytes(),
            )?,
            governance_policy: printed.governance_policy.clone(),
            capability_ceiling: spec_block("capability_ceiling:")?.into_bytes(),
            economic_policy: b"null".to_vec(),
            key_positions: printed.key_positions.clone(),
            open_proposals: b"[]".to_vec(),
            host_assignments: AssignmentList::new(vec![signers[0].0, signers[1].0])?,
            operator_set: OperatorSet::decode_exact(&bytes_in(
                section("Vector 101: a genesis record with roles and a creator")?,
                "operator_set (104 bytes):",
            )?)?,
        },
    })?;
    let encoded = body.encode();
    assert_eq!(encoded, bytes[..encoded.len()]);
    let mut frame = BaselineFrame::new(vector_101_genesis_hash()?, body);
    for (assignment, host) in &signers {
        let sig = RecordSig::sign_for_testing(
            &frame,
            assignment.operator,
            host,
            assignment.key_state_head,
        )?;
        frame.push_signature(sig)?;
    }
    assert_eq!(frame.encode(), bytes);
    Ok(())
}

/// Each field's SHA-256 is the one Vector 122 prints, and `baseline_digest`
/// over the nine hashes alone, as a verifier holding the hash form `bh`
/// computes it, is Vector 111's.
///
/// Mutant (run, then restored): `field_hashes` hashes `BE32(len(f)) ‖ f` in
/// place of `f`.
#[test]
fn baseline_digest_matches_vector_111() -> TestResult {
    let (_, frame) = read_frame()?;
    let hashes = frame.body().field_hashes();
    for (name, hash) in NAMES.iter().zip(hashes) {
        assert_eq!(
            hash,
            spec_digest(&format!("baseline field {name} SHA-256:"))?,
            "{name}"
        );
    }
    assert_eq!(
        baseline_digest(
            &vector_101_genesis_hash()?,
            2,
            &fixture("founding entry digest 2"),
            &hashes
        ),
        spec_digest("baseline_digest:")?
    );
    Ok(())
}

/// Field 1 holds Vector 111's `governance_state` bytes, whose hash is its
/// `governance_state_hash` (criterion 3; a non-canonical field 1 is refused
/// by `baseline_governance_state_non_canonical_rejected`).
#[test]
fn baseline_governance_state_is_vector_111() -> TestResult {
    let (_, frame) = read_frame()?;
    let state = &frame.body().fields().governance_state;
    assert_eq!(
        state.as_bytes(),
        spec_block("governance_state:")?.as_bytes()
    );
    let hash: [u8; 32] = Sha256::digest(state.as_bytes()).into();
    assert_eq!(hash, spec_digest("governance_state_hash:")?);
    Ok(())
}

/// The baseline record `0x04 ‖ body` reads as the frame's body and has the
/// `item_hash` Vector 122 prints.
///
/// Mutant (run, then restored): the record writer appends a `BE32(k)`
/// signature count to the 0x04 item.
#[test]
fn baseline_record_matches_vector_122() -> TestResult {
    let (_, frame) = read_frame()?;
    let record = ContextRecord::Baseline(Box::new(frame.body().clone()));
    let item = record.encode()?;
    let mut expected = vec![0x04];
    expected.extend_from_slice(&frame.body().encode());
    assert_eq!(item.as_slice(), expected);
    assert_eq!(ContextRecord::decode(item.as_item())?, record);
    let hash = item_hash(
        &vector_101_genesis_hash()?,
        ChainItem::Context {
            kind: ItemKind::ContextRecord,
            item: ItemBytes::new(&expected)?,
        },
    )?;
    assert_eq!(hash, spec_digest("baseline record item_hash:")?);
    Ok(())
}

/// Four fields of Vector 122's printed frame are the values other vectors
/// print for them, read from those vectors: field 0 is the genesis
/// record Vector 120 prints in full, with Vector 101's SHA-256; field 2
/// hashes to the extension's `governance_policy_hash` and field 5 to its
/// `key_positions_hash` (Vector 111), which is Vector 102's; and field 8 is
/// Vector 101's `operator_set`.
#[test]
fn baseline_fields_match_vectors_101_102_111() -> TestResult {
    let (_, frame) = read_frame()?;
    let fields = frame.body().fields();
    let sha = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let vector_101 = section("Vector 101: a genesis record with roles and a creator")?;
    let vector_111 = section("Vector 111: the founding region")?;
    assert_eq!(
        fields.genesis_record,
        spec_bytes("genesis record (g, 446 bytes):")?
    );
    assert_eq!(
        sha(&fields.genesis_record).to_vec(),
        bytes_in(vector_101, "genesis_record: 446 bytes, SHA-256")?
    );
    assert_eq!(
        sha(&fields.governance_policy),
        json_hash_in(vector_111, "governance_policy_hash")?
    );
    assert_eq!(
        sha(&fields.key_positions),
        json_hash_in(vector_111, "key_positions_hash")?
    );
    assert_eq!(
        sha(&fields.key_positions).to_vec(),
        bytes_in(
            section("Vector 102: the founding key positions")?,
            "key_positions_hash = SHA-256(JCS(positions)):"
        )?
    );
    assert_eq!(
        fields.operator_set.encode(),
        bytes_in(vector_101, "operator_set (104 bytes):")?
    );
    Ok(())
}
