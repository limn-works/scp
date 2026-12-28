//! Vector 80 (`25-test-vectors.md`): the `KeyHistoryAdvance` body, the
//! contested position built from its frames and its `KeyPositionRecorded`
//! payload, the derived-leaf comparison, and `key_positions_hash`
//! (SCP-401 AC1 test 16; §5.13.3 "Key positions"). Every expected value is
//! read from spec 25's text.

use scp_did::Identifier;
use scp_event_log::EventPayload;
use scp_event_log::leaf::Event;
use scp_event_log::payload::{HeadPair, Heads, KeyPositionRecordedPayload, Staging};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::super::{Entry, IntegerField, KeyMergeError, PositionShape, RecoveredAt, Reseat};
use super::{
    Commit, KeyHistoryAdvance, KeyPosition, KeyPositions, Receivers, TestResult, head_of,
    identity_x, recorded_leaf,
};
use crate::context::leaf_owner::{KeyPositionLeaf, LeafOwner, classify_leaf};
use crate::jcs::{self, IntegerBound, UnsafeInteger};
use crate::node::key_events::{decode_key_event_frame, encode_key_event_frame};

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
        triple => Some(RecoveredAt::new(
            triple[0].as_u64().ok_or("an epoch")?,
            triple[1].as_u64().ok_or("a seq")?,
            digest(&triple[2])?,
        )?),
    };
    let reseat = match &element[7] {
        Value::Null => None,
        fields => Some(reseat_of(fields)?),
    };
    let tips = pairs(&element[1])?;
    let heads = match (element[2].as_u64(), <[HeadPair; 1]>::try_from(tips)) {
        (None, Ok([pair])) => Heads::Linear(pair),
        (Some(since), Err(heads)) => Heads::Contested { heads, since },
        _ => return Err("one head exactly when contested_since is null".into()),
    };
    let staging = match (element[4].as_u64(), &element[5]) {
        (None, Value::Null) => None,
        (Some(since), by) => Some(Staging {
            since,
            by: identifier(by)?,
        }),
        (None, _) => return Err("staged_by without pending_since".into()),
    };
    let mut position =
        KeyPosition::new(identifier(&element[0])?, heads.clone()).map_err(|_| "a safe position")?;
    position
        .write(heads, pairs(&element[3])?, staging)
        .map_err(|_| "a safe position")?;
    position.set_recovered_at(recovered_at);
    position.set_reseat(reseat);
    Ok(position)
}

/// `reseat`'s four fields, `[request_seq, count, open, leaf_index]`, with
/// `leaf_index` null or a 32-bit leaf index (`05-contexts.md` §5.13.3).
fn reseat_of(fields: &Value) -> TestResult<Reseat> {
    let [request_seq, count, open, leaf_index] = fields
        .as_array()
        .map(Vec::as_slice)
        .ok_or("reseat is an array")?
    else {
        return Err("reseat has four fields".into());
    };
    let leaf_index = match leaf_index {
        Value::Null => None,
        index => Some(u32::try_from(
            index.as_u64().ok_or("leaf_index is an integer")?,
        )?),
    };
    Ok(Reseat::new(
        request_seq.as_u64().ok_or("a request_seq")?,
        count.as_u64().ok_or("a count")?,
        open.as_bool().ok_or("open")?,
        leaf_index,
    )?)
}

/// `reseat`'s `leaf_index` reads null, 0 and the largest leaf index, and
/// the position's hash element writes each as RFC 8785 does; a negative
/// index, one above the largest, a string, and a three-field `reseat` are
/// refused.
#[test]
fn reseat_leaf_index_reads_null_zero_and_the_largest_index() -> TestResult {
    let identifier = Identifier::from_bytes([0x42; 32]);
    for (value, expected) in [
        (json!(null), None),
        (json!(0), Some(0)),
        (json!(u32::MAX), Some(u32::MAX)),
    ] {
        let reseat = reseat_of(&json!([7, 2, true, value]))?;
        assert_eq!(reseat.leaf_index(), expected, "{value}");
        let mut position = KeyPosition::new(
            identifier,
            Heads::Linear(HeadPair {
                seq: 2,
                event_digest: [0x01; 32],
            }),
        )
        .map_err(|_| "a safe position")?;
        position.set_recovered_at(Some(RecoveredAt::new(9, 1, [0x02; 32])?));
        position.set_reseat(Some(reseat));
        let elements = Value::Array(vec![element_value(&position)]);
        assert_eq!(
            positions_of(vec![position]).canonical_form().into_bytes(),
            jcs::to_vec(&elements, IntegerBound::Safe)?,
            "{value}"
        );
    }
    for malformed in [
        json!([7, 2, true, -1]),
        json!([7, 2, true, u64::from(u32::MAX) + 1]),
        json!([7, 2, true, "5"]),
        json!([7, 2, true]),
    ] {
        assert!(reseat_of(&malformed).is_err(), "{malformed}");
    }
    Ok(())
}

/// The element of `position` §5.13.3 hashes, built as a JSON value
/// independently of the hash writer.
fn element_value(position: &KeyPosition) -> Value {
    let pairs = |pairs: &[HeadPair]| -> Value {
        pairs
            .iter()
            .map(|pair| json!([pair.seq, hex::encode(pair.event_digest)]))
            .collect()
    };
    json!([
        position.identifier().to_string(),
        pairs(position.heads().pairs()),
        position.contested_since(),
        pairs(position.presented()),
        position.pending_since(),
        position.staged_by().map(ToString::to_string),
        position.recovered_at().map(|recovered| json!([
            recovered.epoch(),
            recovered.seq(),
            hex::encode(recovered.event_digest())
        ])),
        position.reseat().map(|reseat| json!([
            reseat.request_seq(),
            reseat.count(),
            reseat.open(),
            reseat.leaf_index()
        ])),
    ])
}

/// Positions holding `positions`, with no chain bytes: the hash reads none.
fn positions_of(positions: Vec<KeyPosition>) -> KeyPositions {
    KeyPositions {
        entries: positions
            .into_iter()
            .map(|position| {
                (
                    position.identifier().to_string(),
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
        LeafOwner::Governance(_) | LeafOwner::GovernanceAndSeat { .. } | LeafOwner::Unfolded(_) => {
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
    let recovery = frame_hex("Key-event frame of the recovery")?;
    Ok(Fixture {
        identifier,
        inception: KeyHistoryAdvance::encode(&decode_key_event_frame(&inception)?)?,
        rollover: KeyHistoryAdvance::encode(&decode_key_event_frame(&rollover)?)?,
        recovery: KeyHistoryAdvance::encode(&decode_key_event_frame(&recovery)?)?,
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
    assert_eq!(advance.frame().event_count(), 1);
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
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x], vec![fixture.inception.clone()]))?;
    receivers.seat(&x)?;
    receivers.commit(&Commit::at(4, &[x], vec![fixture.recovery.clone()]))?;

    let rollover = Commit::at(12, &[x], vec![fixture.rollover]);
    let bytes = block_hex("**The `KeyPositionRecorded` payload of the contested position.**")?;
    assert_eq!(bytes.len(), 136);

    // The received leaves: the same heads in descending digest order, or a
    // count other than one, are not the derived leaves.
    let swapped = move |derived: &[KeyPositionRecordedPayload], committer| {
        let [payload] = derived else {
            return Err("one derived leaf".into());
        };
        let data = payload.encode().data;
        let heads = payload.heads().pairs();
        let pair = |head: &HeadPair| -> TestResult<Vec<u8>> {
            let mut pair = vec![0x92, u8::try_from(head.seq)?, 0xc4, 0x20];
            pair.extend_from_slice(&head.event_digest);
            Ok(pair)
        };
        let (low, high) = (
            pair(heads.first().ok_or("two heads")?)?,
            pair(heads.get(1).ok_or("two heads")?)?,
        );
        let ascending = [low.as_slice(), high.as_slice()].concat();
        let descending = [high.as_slice(), low.as_slice()].concat();
        let at = data
            .windows(ascending.len())
            .position(|window| window == ascending.as_slice())
            .ok_or("the payload carries both heads")?;
        let mut data = data;
        data.splice(at..at + ascending.len(), descending);
        Ok(vec![recorded_leaf(EventPayload { data }, committer, 1)?])
    };
    assert_eq!(
        receivers.refuse_merge(&rollover, &swapped)?,
        KeyMergeError::LeafMismatch { index: 0 }
    );
    let twice = |derived: &[KeyPositionRecordedPayload], committer| {
        let mut leaves = super::recorded(derived, committer)?;
        leaves.extend(super::recorded(derived, committer)?);
        Ok(leaves)
    };
    assert_eq!(
        receivers.refuse_merge(&rollover, &twice)?,
        KeyMergeError::LeafCount {
            derived: 1,
            received: 2,
        }
    );
    let none = |_: &[KeyPositionRecordedPayload], _| Ok(Vec::new());
    assert_eq!(
        receivers.refuse_merge(&rollover, &none)?,
        KeyMergeError::LeafCount {
            derived: 1,
            received: 0,
        }
    );

    let derived = receivers.commit(&rollover)?;
    let position = receivers.position(&x)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    let expected = position_line(
        "**`key_positions_hash` over three positions.**",
        "contested",
    )?;
    assert_eq!(position, expected);
    let [payload] = derived.as_slice() else {
        return Err("one derived leaf".into());
    };
    assert_eq!(payload.encode().data, bytes);
    let good = recorded_leaf(payload.encode(), super::committer(), 1)?;
    route(&good)?;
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
        let mut receivers = Receivers::new()?;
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
        assert_eq!(
            position.heads().pairs(),
            [head_of(&long)?, head_of(&short)?]
        );
        assert_eq!(derived, vec![position.payload()?]);
        assert_eq!(position.heads().pairs()[0].seq, 7);
        return Ok(());
    }
    Err("no branch pair has digests against their sequences".into())
}

/// `key_positions_hash` over Vector 80's three positions, ordered by the
/// identifiers' UTF-8 bytes; with the reseated position in place of the
/// linear one; and with the resolved position in place of the contested
/// one.
#[test]
fn vector_80_key_positions_hash() -> TestResult {
    let label = "**`key_positions_hash` over three positions.**";
    let contested = position_line(label, "contested")?;
    let linear = position_line(label, "linear")?;
    let unheld = position_line(label, "unheld")?;
    let reseated = position_line(label, "reseated")?;
    assert_eq!(reseated.reseat(), Some(Reseat::new(7, 2, true, Some(5))?));
    let unplaced = position_line(label, "reseated_unplaced")?;
    assert_eq!(unplaced.reseat(), Some(Reseat::new(7, 2, true, None)?));
    let expected = hex32(&block_value(
        label,
        "key_positions_hash = SHA-256(JCS(positions)):",
    )?)?;
    let positions = positions_of(vec![unheld.clone(), contested.clone(), linear.clone()]);
    assert_eq!(positions.hash(), expected);

    let reseated_hash = hex32(&block_value(
        label,
        "key_positions_hash with the reseated position in place of the linear one:",
    )?)?;
    let positions = positions_of(vec![unheld.clone(), contested.clone(), reseated]);
    assert_eq!(positions.hash(), reseated_hash);
    let unplaced_hash = hex32(&block_value(
        label,
        "key_positions_hash with the reseated_unplaced position in place of the linear one:",
    )?)?;
    let positions = positions_of(vec![unheld.clone(), contested, unplaced]);
    assert_eq!(positions.hash(), unplaced_hash);

    let resolved_label = "**A Linear position with no recovery, as a hash fixture.**";
    let resolved = position_line(resolved_label, "resolved")?;
    let resolved_hash = hex32(&block_value(
        resolved_label,
        "key_positions_hash with the resolved position in place of the contested one:",
    )?)?;
    let positions = positions_of(vec![resolved, linear, unheld]);
    assert_eq!(positions.hash(), resolved_hash);
    assert_eq!(
        KeyPositions::default().hash(),
        <[u8; 32]>::from(Sha256::digest(b"[]"))
    );
    Ok(())
}

/// An `0xFF02` extension founded on Vector 80's three positions carries
/// their `key_positions_hash`, writes it as the 64 lowercase hexadecimal
/// characters spec 25 prints, and reads it back unchanged
/// (`05-contexts.md` §5.13.3 "Key positions" and "Serialization").
#[test]
fn extension_carries_vector_80_key_positions_hash() -> TestResult {
    use crate::context::governance::GovernanceModelConfig;
    use crate::context::params::{CeilingPolicy, ContextMode};
    use crate::context::roles::CapabilityCeiling;
    use crate::context::{ActorContextExtension, ScpContextGenesis};

    let label = "**`key_positions_hash` over three positions.**";
    let printed = block_value(label, "key_positions_hash = SHA-256(JCS(positions)):")?;
    let positions = positions_of(vec![
        position_line(label, "unheld")?,
        position_line(label, "contested")?,
        position_line(label, "linear")?,
    ]);
    let extension = ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:vector-80".to_owned(),
        creator_did: scp_did::DID::from("did:dht:z6MkVector80".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: crate::context::params::PromotionPolicy::NoPromotion,
        governance: &GovernanceModelConfig::SingleAdmin {
            admin_did: scp_did::DID::from("did:dht:z6MkVector80".to_owned()),
        },
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &CapabilityCeiling::new(std::iter::empty()),
        key_positions: &positions,
    })?;
    assert_eq!(extension.key_positions_hash, hex32(&printed)?);

    let bytes = extension.to_canonical_bytes()?;
    let written: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(
        written["key_positions_hash"],
        Value::String(printed.trim_start_matches("0x").to_owned())
    );
    assert_eq!(
        ActorContextExtension::from_canonical_bytes(&bytes)?,
        extension
    );
    Ok(())
}

/// The hash writer's bytes are `jcs::to_vec` of the element list under
/// `IntegerBound::Safe`, for every position Vector 80 prints.
#[test]
fn the_hash_preimage_is_the_jcs_form_of_the_elements() -> TestResult {
    let label = "**`key_positions_hash` over three positions.**";
    let mut all = Vec::new();
    for name in [
        "contested",
        "linear",
        "unheld",
        "reseated",
        "reseated_unplaced",
    ] {
        all.push(position_line(label, name)?);
    }
    all.push(position_line(
        "**A Linear position with no recovery, as a hash fixture.**",
        "resolved",
    )?);
    for position in all {
        let positions = positions_of(vec![position.clone()]);
        let elements = Value::Array(vec![element_value(&position)]);
        assert_eq!(
            positions.canonical_form().into_bytes(),
            jcs::to_vec(&elements, IntegerBound::Safe)?,
            "{}",
            position.identifier()
        );
    }
    Ok(())
}

/// Each integer of a position, and of the two triples, admits 2^53 − 1 and
/// refuses 2^53 where it is written (`05-contexts.md` §5.13.3).
#[test]
fn every_position_integer_is_bounded_at_its_write() -> TestResult {
    const MAX: u64 = (1 << 53) - 1;
    const OVER: u64 = 1 << 53;
    let over = UnsafeInteger { value: OVER };
    RecoveredAt::new(MAX, MAX, [0; 32])?;
    Reseat::new(MAX, MAX, true, Some(u32::MAX))?;
    assert_eq!(RecoveredAt::new(OVER, 1, [0; 32]), Err(over));
    assert_eq!(RecoveredAt::new(1, OVER, [0; 32]), Err(over));
    assert_eq!(Reseat::new(OVER, 1, true, None), Err(over));
    assert_eq!(Reseat::new(1, OVER, true, None), Err(over));

    let identifier = Identifier::from_bytes([0x42; 32]);
    let pair = |seq| HeadPair {
        seq,
        event_digest: [0x01; 32],
    };
    let other = |seq| HeadPair {
        seq,
        event_digest: [0x02; 32],
    };
    let staging = |since| Staging {
        since,
        by: identifier,
    };
    let mut position =
        KeyPosition::new(identifier, Heads::Linear(pair(MAX))).map_err(|_| "a safe head")?;
    let cases = [
        (
            Heads::Linear(pair(OVER)),
            Vec::new(),
            None,
            IntegerField::HeadSeq,
        ),
        (
            Heads::Contested {
                heads: vec![pair(1), other(1)],
                since: OVER,
            },
            Vec::new(),
            None,
            IntegerField::ContestedSince,
        ),
        (
            Heads::Linear(pair(1)),
            vec![pair(OVER)],
            None,
            IntegerField::PresentedSeq,
        ),
        (
            Heads::Linear(pair(1)),
            Vec::new(),
            Some(staging(OVER)),
            IntegerField::PendingSince,
        ),
    ];
    for (heads, presented, staged, field) in cases {
        let before = position.clone();
        let refused = position
            .write(heads, presented, staged)
            .err()
            .ok_or("the write is refused")?;
        assert_eq!((refused.field, refused.value), (field, OVER));
        assert_eq!(position, before, "{field:?}");
    }
    position
        .write(
            Heads::Contested {
                heads: vec![pair(MAX), other(MAX)],
                since: MAX,
            },
            vec![pair(MAX)],
            Some(staging(MAX)),
        )
        .map_err(|_| "every integer at 2^53 - 1 is written")?;
    assert!(KeyPosition::new(identifier, Heads::Linear(pair(OVER))).is_err());
    Ok(())
}

/// Vector 80's three positions, joined in identifier order, decode as the
/// recorded positions a baseline carries, and hash to the printed
/// `key_positions_hash` (`05-contexts.md` §5.13.3 rule 17).
#[test]
fn vector_80_positions_decode_as_recorded_positions() -> TestResult {
    let label = "**`key_positions_hash` over three positions.**";
    let text = block(label)?;
    let line = |name: &str| -> TestResult<&str> {
        text.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}:")))
            .map(str::trim)
            .ok_or_else(|| "the block prints the position".into())
    };
    let form = format!(
        "[{},{},{}]",
        line("contested")?,
        line("linear")?,
        line("unheld")?
    );
    let recorded =
        super::super::RecordedPositions::decode(form.as_bytes()).map_err(|e| format!("{e:?}"))?;
    let expected = hex32(&block_value(
        label,
        "key_positions_hash = SHA-256(JCS(positions)):",
    )?)?;
    assert_eq!(recorded.hash(), expected);
    assert_eq!(recorded.positions().count(), 3);
    Ok(())
}

/// Vector 150: the `contested_branches` field of Vector 80's Contested
/// position, its two one-frame branches in ascending order of their heads
/// (`05-contexts.md` §5.12.3.1, "Contested branches").
#[test]
fn vector_150_contested_branches() -> TestResult {
    let vector = section("### Vector 150:")?;
    let start = vector
        .find("contested_branches (")
        .ok_or("Vector 150 prints the field")?;
    let printed: String = vector[start..]
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("SHA-256"))
        .map(str::trim)
        .collect();
    let printed = hex::decode(printed)?;
    let at = vector
        .find("identifier:")
        .ok_or("Vector 150 prints the identifier")?;
    let identifier: Identifier = vector[at..]
        .lines()
        .nth(1)
        .ok_or("the identifier line")?
        .trim()
        .parse()?;
    let rollover = frame_hex("Key-event frame (§9.10.12) of the rollover")?;
    let recovery = frame_hex("Key-event frame of the recovery")?;
    let field = super::super::ContestedBranches::new(vec![(
        identifier,
        vec![vec![recovery.clone()], vec![rollover.clone()]],
    )])?;
    assert_eq!(field.encode(), printed);
    assert_eq!(super::super::ContestedBranches::decode(&printed)?, field);
    // The same branches swapped are the field in another order: the reader
    // and the writer refuse them, so the vector's bytes are the one encoding.
    let text = identifier.to_string();
    let mut swapped = u32::try_from(text.len())?.to_be_bytes().to_vec();
    swapped.extend_from_slice(text.as_bytes());
    swapped.extend_from_slice(&2u32.to_be_bytes());
    for frame in [&rollover, &recovery] {
        swapped.extend_from_slice(&1u32.to_be_bytes());
        swapped.extend_from_slice(&u32::try_from(frame.len())?.to_be_bytes());
        swapped.extend_from_slice(frame);
    }
    let refused = Err(super::super::ContestedBranchesError::BranchOrder { identifier });
    assert_eq!(super::super::ContestedBranches::decode(&swapped), refused);
    assert_eq!(
        super::super::ContestedBranches::new(vec![(
            identifier,
            vec![vec![rollover], vec![recovery]],
        )]),
        refused
    );
    Ok(())
}
