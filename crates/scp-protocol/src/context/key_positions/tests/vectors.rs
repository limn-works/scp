//! Vector 80 (`25-test-vectors.md`): the `KeyHistoryAdvance` body, the
//! contested position built from its frames and its `KeyPositionRecorded`
//! payload, the derived-leaf comparison, and `key_positions_hash`
//! (SCP-401 AC1 test 16; §5.13.3 "Key positions"). Every expected value is
//! read from spec 25's text.

use scp_did::Identifier;
use scp_event_log::leaf::{ContextLeafInputs, Event};
use scp_event_log::payload::HeadPair;
use scp_event_log::{EventPayload, EventType};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::{Entry, KeyPositionCommit, PositionShape, RecoveredAt, Reseat};
use super::{
    Commit, KeyAdvanceError, KeyHistoryAdvance, KeyPosition, KeyPositions, LeafHolders, Receivers,
    TestResult, head_of, identity_x,
};
use crate::context::leaf_owner::{KeyPositionLeaf, LeafOwner, classify_leaf};
use crate::node::key_events::encode_key_event_frame;

/// Spec 25's text. The read sits in a `#[cfg(test)]` module of this file:
/// the CI gate that keeps every reader of a prose file out of shipped code
/// reads each file alone and does not follow the parent's `mod tests;`.
#[cfg(test)]
mod spec {
    pub(super) const SPEC_25: &str =
        include_str!("../../../../../../.docs/specs/25-test-vectors.md");
}

use spec::SPEC_25;

/// The text of `heading`'s section, to the next `### ` or `## ` heading.
fn section(heading: &str) -> TestResult<&'static str> {
    let start = SPEC_25.find(heading).ok_or("spec 25 prints the vector")?;
    let rest = &SPEC_25[start..];
    let end = rest[1..]
        .find("\n### ")
        .into_iter()
        .chain(rest[1..].find("\n## "))
        .min()
        .ok_or("a section follows")?;
    Ok(&rest[..=end])
}

/// Vector 80's first code block after `label`.
fn block(label: &str) -> TestResult<&'static str> {
    let vector = section("### Vector 80:")?;
    let rest = &vector[vector.find(label).ok_or("Vector 80 prints the label")?..];
    let open = rest.find("```\n").ok_or("a code block follows")? + 4;
    let close = open + rest[open..].find("```").ok_or("the block closes")?;
    Ok(&rest[open..close])
}

/// The hex after `label` on its line in Vector 80's first code block.
fn frame_hex(label: &str) -> TestResult<Vec<u8>> {
    let vector = section("### Vector 80:")?;
    let at = vector.find(label).ok_or("Vector 80 prints the frame")?;
    let line = vector[at..]
        .lines()
        .find(|line| line.trim_start().starts_with("0x02"))
        .ok_or("the frame's hex line")?;
    Ok(hex::decode(line.trim().trim_start_matches("0x"))?)
}

/// The one `0x`-prefixed hex value of the block after `label`.
fn block_hex(label: &str) -> TestResult<Vec<u8>> {
    Ok(hex::decode(block(label)?.trim().trim_start_matches("0x"))?)
}

/// The value after `label` in `block_label`'s code block.
fn block_value(block_label: &str, label: &str) -> TestResult<String> {
    let text = block(block_label)?;
    let at = text.find(label).ok_or("the block prints the label")?;
    let mut lines = text[at + label.len()..].lines();
    let inline = lines.next().unwrap_or_default().trim();
    Ok(if inline.is_empty() {
        lines.next().unwrap_or_default().trim().to_owned()
    } else {
        inline.to_owned()
    })
}

/// Vector 41's inception unit: `BE32(len) ‖ preimage ‖ the raw signature`.
fn vector_41_unit() -> TestResult<Vec<u8>> {
    let vector = section("### Vector 41:")?;
    let hex_after = |label: &str| -> TestResult<Vec<u8>> {
        let at = vector.find(label).ok_or("Vector 41 prints the label")?;
        let text: String = vector[at..]
            .lines()
            .skip(1)
            .take_while(|line| !line.trim().is_empty() && !line.trim().starts_with("```"))
            .map(str::trim)
            .collect();
        Ok(hex::decode(text)?)
    };
    let preimage = hex_after("Preimage (324 bytes)")?;
    let mut unit = u32::try_from(preimage.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&preimage);
    unit.extend_from_slice(&hex_after("Indexed signature:")?);
    Ok(unit)
}

/// A position line of the `key_positions_hash` blocks, read as a position.
fn position_line(block_label: &str, name: &str) -> TestResult<KeyPosition> {
    let text = block(block_label)?;
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}:")))
        .ok_or("the block prints the position")?;
    let element: Value = serde_json::from_str(line.trim())?;
    position_from(&element)
}

fn position_from(element: &Value) -> TestResult<KeyPosition> {
    let identifier = |value: &Value| -> TestResult<Identifier> {
        Ok(value.as_str().ok_or("an identifier")?.parse()?)
    };
    let digest = |value: &Value| -> TestResult<[u8; 32]> {
        Ok(hex::decode(value.as_str().ok_or("a digest")?)?
            .try_into()
            .map_err(|_| "a 32-byte digest")?)
    };
    let pairs = |value: &Value| -> TestResult<Vec<HeadPair>> {
        value
            .as_array()
            .ok_or("pairs")?
            .iter()
            .map(|pair| {
                Ok(HeadPair {
                    seq: pair[0].as_u64().ok_or("a seq")?,
                    event_digest: digest(&pair[1])?,
                })
            })
            .collect()
    };
    let recovered_at = match &element[6] {
        Value::Null => None,
        triple => Some(RecoveredAt {
            epoch: triple[0].as_u64().ok_or("an epoch")?,
            seq: triple[1].as_u64().ok_or("a seq")?,
            event_digest: digest(&triple[2])?,
        }),
    };
    let reseat = match &element[7] {
        Value::Null => None,
        triple => Some(Reseat {
            request_seq: triple[0].as_u64().ok_or("a request_seq")?,
            count: triple[1].as_u64().ok_or("a count")?,
            open: triple[2].as_bool().ok_or("open")?,
        }),
    };
    Ok(KeyPosition {
        identifier: identifier(&element[0])?,
        heads: pairs(&element[1])?,
        contested_since: element[2].as_u64(),
        presented: pairs(&element[3])?,
        pending_since: element[4].as_u64(),
        staged_by: match &element[5] {
            Value::Null => None,
            value => Some(identifier(value)?),
        },
        recovered_at,
        reseat,
    })
}

/// Positions holding `positions`, with no chain bytes: the hash reads none.
fn positions_of(positions: Vec<KeyPosition>) -> KeyPositions {
    KeyPositions {
        entries: positions
            .into_iter()
            .map(|position| {
                (
                    position.identifier.to_string(),
                    Entry {
                        position,
                        chains: None,
                    },
                )
            })
            .collect(),
    }
}

/// The 32-byte value of a `0x`-prefixed hex string.
fn hex32(text: &str) -> TestResult<[u8; 32]> {
    Ok(hex::decode(text.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| "a 32-byte value")?)
}

/// The key-position leaf [`classify_leaf`] routes `event` to.
fn route(event: &Event) -> TestResult<KeyPositionLeaf<'_>> {
    match classify_leaf(event) {
        LeafOwner::KeyPositions(leaf) => Ok(leaf),
        LeafOwner::Governance(_) | LeafOwner::Unfolded(_) => {
            Err("a KeyPositionRecorded leaf routes to the key positions".into())
        }
    }
}

/// Vector 80's identity: Vector 41's inception, with the two branch frames.
struct Fixture {
    identifier: Identifier,
    inception: Vec<u8>,
    rollover: Vec<u8>,
    recovery: Vec<u8>,
}

fn fixture() -> TestResult<Fixture> {
    let rollover = frame_hex("Key-event frame (§9.10.12) of the rollover")?;
    let identifier = Identifier::from_bytes(
        rollover
            .get(1..33)
            .ok_or("a frame names its identifier")?
            .try_into()?,
    );
    let unit = vector_41_unit()?;
    let inception = encode_key_event_frame(&identifier, 0, &[unit.as_slice()])?;
    Ok(Fixture {
        identifier,
        inception: KeyHistoryAdvance::encode(&inception)?,
        rollover: KeyHistoryAdvance::encode(&rollover)?,
        recovery: KeyHistoryAdvance::encode(&frame_hex("Key-event frame of the recovery")?)?,
    })
}

#[test]
fn vector_80_advance_body() -> TestResult {
    let fixture = fixture()?;
    assert_eq!(fixture.rollover.len(), 392);
    let vector = section("### Vector 80:")?;
    let at = vector
        .find("**A `KeyHistoryAdvance`.**")
        .ok_or("the body paragraph")?;
    let line = vector[at..].lines().next().ok_or("a line")?;
    let start = line.find("SHA-256 `").ok_or("a digest")? + "SHA-256 `".len();
    let expected = hex32(line.get(start..start + 64).ok_or("64 hex digits")?)?;
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&fixture.rollover)),
        expected
    );
    let advance = KeyHistoryAdvance::decode(&fixture.rollover)?;
    assert_eq!(advance.identifier(), fixture.identifier);
    assert_eq!(advance.frame().events().len(), 1);
    Ok(())
}

/// Test 16. Vector 80's history, applied: the inception at epoch 1, the
/// recovery at epoch 4 (Linear, so `recovered_at` is [5, 1, d2]), then the
/// rollover at epoch 12, a rank-1 tie. The position is the vector's
/// contested position, its derived payload is the vector's 136 bytes, and a
/// leaf listing the heads in descending order is not the derived leaf.
#[test]
fn vector_80_contested_position_and_payload_from_its_frames() -> TestResult {
    let fixture = fixture()?;
    let x = fixture.identifier;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[x], vec![fixture.inception.clone()]))?;
    receivers.seat(&x)?;
    receivers.commit(&Commit::at(4, &[x], vec![fixture.recovery.clone()]))?;

    let tree: LeafHolders = std::iter::once(x).collect();
    let committer = super::committer();
    let advances = [fixture.rollover];
    let applied = receivers.first.apply_commit(KeyPositionCommit {
        sending_epoch: 12,
        committer: &committer,
        committer_grants_member_invite: true,
        tree: &tree,
        advances: &advances,
    })?;
    let derived = receivers.commit(&Commit::at(12, &[x], advances.to_vec()))?;
    assert_eq!(derived, applied.derived_leaves);

    let position = receivers.position(&x)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    let expected = position_line(
        "**`key_positions_hash` over three positions.**",
        "contested",
    )?;
    assert_eq!(position, expected);
    assert_eq!(
        position.hash_element(),
        expected.hash_element(),
        "the hashed element"
    );
    let bytes = block_hex("**The `KeyPositionRecorded` payload of the contested position.**")?;
    assert_eq!(bytes.len(), 136);
    let [payload] = derived.as_slice() else {
        return Err("one derived leaf".into());
    };
    assert_eq!(payload.encode(), bytes);

    // The received leaves: the derived payload passes; the same heads in
    // descending digest order, or a count other than one, do not.
    let leaf = |data: Vec<u8>| -> TestResult<Event> {
        Ok(Event::context_leaf(ContextLeafInputs {
            event_type: EventType::KeyPositionRecorded,
            actor_did: committer.to_string().parse()?,
            timestamp: 1_700_000_000,
            sequence: 9,
            payload: EventPayload { data },
            prev_hash: [0; 32],
        })?)
    };
    let good = leaf(bytes.clone())?;
    applied.check_leaves(&[route(&good)?])?;
    let pair = |head: &HeadPair| {
        let mut pair = vec![0x92];
        pair.push(u8::try_from(head.seq).unwrap_or(0));
        pair.extend_from_slice(&[0xc4, 0x20]);
        pair.extend_from_slice(&head.event_digest);
        pair
    };
    let (low, high) = (pair(&position.heads()[0]), pair(&position.heads()[1]));
    let mut ascending = low.clone();
    ascending.extend_from_slice(&high);
    let mut descending = high;
    descending.extend_from_slice(&low);
    let at = bytes
        .windows(ascending.len())
        .position(|window| window == ascending.as_slice())
        .ok_or("the payload carries both heads")?;
    let mut swapped = bytes;
    swapped.splice(at..at + ascending.len(), descending);
    let bad = leaf(swapped)?;
    assert_eq!(
        applied.check_leaves(&[route(&bad)?]),
        Err(KeyAdvanceError::LeafMismatch { index: 0 })
    );
    assert_eq!(
        applied.check_leaves(&[route(&good)?, route(&good)?]),
        Err(KeyAdvanceError::LeafCount {
            derived: 1,
            received: 2,
        })
    );
    assert_eq!(
        applied.check_leaves(&[]),
        Err(KeyAdvanceError::LeafCount {
            derived: 1,
            received: 0,
        })
    );
    Ok(())
}

/// Two heads whose digest order is not their `seq` order: the derived
/// payload lists them by digest. Of the branch pairs below, the test takes
/// the first whose digests run against their sequences.
#[test]
fn heads_at_unequal_sequences_are_ordered_by_digest() -> TestResult {
    let prefix = identity_x(5)?;
    for seed in 40..60u8 {
        let short = prefix.clone().rotate(seed)?;
        let long = prefix.clone().rotate(seed + 100)?.rotate(seed + 120)?;
        if long.head >= short.head {
            continue;
        }
        let mut receivers = Receivers::default();
        receivers.commit(&Commit::at(
            1,
            &[prefix.identifier],
            vec![super::tail(&short, 0)?],
        ))?;
        let derived = receivers.commit(&Commit::at(
            2,
            &[prefix.identifier],
            vec![super::tail(&long, 6)?],
        ))?;
        let position = receivers.position(&prefix.identifier)?;
        assert_eq!(position.heads(), [head_of(&long)?, head_of(&short)?]);
        assert_eq!(derived, vec![position.payload()?]);
        assert_eq!(position.heads()[0].seq, 7);
        return Ok(());
    }
    Err("no branch pair has digests against their sequences".into())
}

/// `key_positions_hash` over Vector 80's three positions, ordered by the
/// identifiers' UTF-8 bytes, and with the resolved position in place of the
/// contested one.
#[test]
fn vector_80_key_positions_hash() -> TestResult {
    let label = "**`key_positions_hash` over three positions.**";
    let contested = position_line(label, "contested")?;
    let linear = position_line(label, "linear")?;
    let unheld = position_line(label, "unheld")?;
    let expected = hex32(&block_value(
        label,
        "key_positions_hash = SHA-256(JCS(positions)):",
    )?)?;
    let positions = positions_of(vec![unheld.clone(), contested, linear.clone()]);
    assert_eq!(positions.hash()?, expected);

    let resolved_label = "**A contest that resolves to a chain with no recovery.**";
    let resolved = position_line(resolved_label, "resolved")?;
    let resolved_hash = hex32(&block_value(
        resolved_label,
        "key_positions_hash with the resolved position in place of the contested one:",
    )?)?;
    let positions = positions_of(vec![resolved, linear, unheld]);
    assert_eq!(positions.hash()?, resolved_hash);
    assert_eq!(
        KeyPositions::default().hash()?,
        <[u8; 32]>::from(Sha256::digest(b"[]"))
    );
    Ok(())
}

/// An integer above 2^53 has no exact RFC 8785 form, so the positions have
/// no hash rather than one two values share.
#[test]
fn a_position_integer_above_two_to_the_fifty_third_has_no_hash() -> TestResult {
    let label = "**`key_positions_hash` over three positions.**";
    let mut linear = position_line(label, "linear")?;
    linear.reseat = Some(Reseat {
        request_seq: (1 << 53) + 1,
        count: 1,
        open: false,
    });
    assert!(positions_of(vec![linear]).hash().is_err());
    Ok(())
}
