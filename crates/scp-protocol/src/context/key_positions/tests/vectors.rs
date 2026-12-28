//! Vector 80 (`25-test-vectors.md`): the `KeyHistoryAdvance` body, the
//! contested position built from its frames and its `KeyPositionRecorded`
//! payload, the derived-leaf comparison, and `key_positions_hash`
//! (SCP-401 AC1 test 16; §5.13.3 "Key positions"). Every expected value is
//! read from spec 25's text. Vector 80's events are rebuilt from their seed
//! labels and signed here, because signing is hedged and spec 25 prints no
//! signature for them.

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::seed::{CompositeSeed, RecoverySeed};
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::slh_dsa::SlhDsaSigningKey;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole,
};
use scp_event_log::EventPayload;
use scp_event_log::leaf::Event;
use scp_event_log::payload::{HeadPair, Heads, KeyPositionRecordedPayload, Staging};
use scp_kel::{
    CommitmentRolloverFields, Continuation, EncodedPreimage, EventPreimage, InceptionFields,
    IndexedSignature, KeyStateSnapshot, RootRecoveryFields, SignerGroup, SnapshotEntry,
    StandingRootSigning, encode_preimage, prerotation_commitment,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::{Entry, IntegerField, KeyMergeError, PositionShape, RecoveredAt, Reseat};
use super::{
    Commit, KeyHistoryAdvance, KeyPosition, KeyPositions, Receivers, TestResult, head_of,
    identity_x, recorded_leaf,
};
use crate::context::leaf_owner::{KeyPositionLeaf, LeafOwner, classify_leaf};
use crate::context::test_fixtures::specs::SPEC_25;
use crate::jcs::{self, IntegerBound, UnsafeInteger};
use crate::node::key_events::{decode_key_event_frame, encode_key_event_frame};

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

/// `value` with a comma between each group of three digits, as spec 25
/// prints a byte count.
fn thousands(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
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

/// The key whose seed is `SHA-256(label)`, the seed rule spec 25 gives
/// each of Vectors 41, 53 and 54's keys (§25.26, "Keys").
fn label_seed(label: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(label.as_bytes()).into())
}

fn composite_key(label: &str) -> TestResult<CompositeSigningKey> {
    Ok(CompositeSeed::from_bytes(&label_seed(label))?.signing_key()?)
}

fn recovery_key(label: &str) -> TestResult<SlhDsaSigningKey> {
    Ok(RecoverySeed::from_bytes(&label_seed(label))?.signing_key())
}

/// A `Current` passkey entry for the composite `key` in `role`, as every
/// key of Vectors 41 and 54 is declared.
fn passkey(key: &CompositeSigningKey, role: EntryRole) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *key.public_key().key_id().as_bytes(),
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type: CustodyType::Passkey,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

/// A one-key, threshold-1 commitment to the passkey SLH-DSA `next`.
fn commits_to(next: &SlhDsaSigningKey) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: prerotation_commitment(&next.public_key()),
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        }],
        next_threshold: 1,
    })
}

/// A snapshot of `keys` at root threshold 1, the `Active` service role and
/// no delegator.
fn snapshot_of(keys: Vec<SnapshotEntry>) -> KeyStateSnapshot {
    KeyStateSnapshot {
        root_threshold: 1,
        keys,
        service_key_role: KeyRole::Active,
        delegator: Identifier::ZERO,
    }
}

/// The group naming index 0 under `algorithm`.
fn index_0(algorithm: SigningAlgorithm) -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![algorithm],
    }
}

/// One key that fills a signature slot.
enum Slot<'a> {
    Composite(&'a CompositeSigningKey),
    Recovery(&'a SlhDsaSigningKey),
}

/// `preimage` encoded, with its unit: `BE32(len) ‖ signed preimage ‖` one
/// indexed signature per slot in group order, each over the whole signed
/// preimage under its algorithm's key-event context (§9.7.4.2). Composite
/// and SLH-DSA signing are hedged, so each call signs afresh.
fn signed_unit(
    preimage: &EventPreimage,
    slots: &[Slot<'_>],
) -> TestResult<(EncodedPreimage, Vec<u8>)> {
    let encoded = encode_preimage(preimage)?;
    let signed = encoded.signed_preimage();
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    for slot in slots {
        let signature = match slot {
            Slot::Composite(key) => IndexedSignature::from(ScpSignature::from_composite(
                &key.sign(&signed, SignatureContext::Root)?,
            )?),
            Slot::Recovery(key) => {
                IndexedSignature::from(&key.sign(&signed, SignatureContext::Recovery)?)
            }
        };
        unit.extend_from_slice(signature.as_bytes());
    }
    Ok((encoded, unit))
}

/// The 32-byte digest Vector 80's first code block prints after `label`.
fn printed_digest(label: &str) -> TestResult<[u8; 32]> {
    let text = section("### Vector 80:")?;
    let at = text.find(label).ok_or("the block prints the digest")?;
    let line = text[at + label.len()..]
        .lines()
        .next()
        .ok_or("a digest line")?;
    hex32(line.trim())
}

/// The 57-byte frame head Vector 80 prints under `label`: the two hex lines
/// after the `head` line that follows it.
fn printed_head(label: &str) -> TestResult<Vec<u8>> {
    let text = section("### Vector 80:")?;
    let at = text.find(label).ok_or("Vector 80 prints the frame")?;
    let lines: Vec<&str> = text[at..]
        .lines()
        .skip_while(|line| !line.trim_start().starts_with("head"))
        .skip(1)
        .take(2)
        .map(str::trim)
        .collect();
    Ok(hex::decode(lines.concat())?)
}

/// Vector 80's identity: Vector 41's inception, with the two branch frames,
/// each a `KeyHistoryAdvance` body.
struct Fixture {
    identifier: Identifier,
    inception: Vec<u8>,
    rollover: Vec<u8>,
    recovery: Vec<u8>,
    /// The rollover's key-event frame, the body of `rollover` after its
    /// `BE32` length.
    rollover_frame: Vec<u8>,
    /// The recovery's key-event frame.
    recovery_frame: Vec<u8>,
}

/// Vector 80's three events rebuilt from their seed labels and signed
/// afresh: Vector 41's inception, Vector 53's `CommitmentRollover` (d1) and
/// Vector 54's `RootRecovery{CoSigns}` (d2). Spec 25 prints no signature for
/// them, because signing is hedged; it prints each preimage digest, each
/// branch frame's length and its 57-byte head, which this checks.
fn fixture() -> TestResult<Fixture> {
    let root = composite_key("scp-25-v41-root")?;
    let active = composite_key("scp-25-v41-active")?;
    let next = recovery_key("scp-25-v41-next")?;
    let inception_state = snapshot_of(vec![
        passkey(&root, EntryRole::RootMember),
        passkey(&active, EntryRole::Active),
    ]);
    let (inception, inception_unit) = signed_unit(
        &EventPreimage::inception(InceptionFields {
            root_group: index_0(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            key_state: inception_state.clone(),
            continuation: commits_to(&next),
            installed_keys: vec![root.public_key(), active.public_key()],
        }),
        &[Slot::Composite(&root)],
    )?;
    let identifier = inception
        .inception_identifier()
        .ok_or("an inception derives its identifier")?;
    let fork_point = inception.event_digest();
    assert_eq!(
        fork_point,
        printed_digest("fork point (Vector 41 inception) digest:")?
    );

    let (rollover, rollover_unit) = signed_unit(
        &EventPreimage::commitment_rollover(CommitmentRolloverFields {
            identifier,
            sequence: 1,
            predecessor_digest: fork_point,
            reveal_group: index_0(SigningAlgorithm::SlhDsaSha2_192s),
            standing_root_group: index_0(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            revealed_keys: vec![next.public_key()],
            continuation: commits_to(&recovery_key("scp-25-v53-next")?),
        }),
        &[Slot::Recovery(&next), Slot::Composite(&root)],
    )?;
    assert_eq!(
        rollover.event_digest(),
        printed_digest("rollover branch digest d1:")?
    );

    let k_prime = composite_key("scp-25-v54-root")?;
    let new_active = composite_key("scp-25-v54-active")?;
    let mut keys = vec![
        passkey(&k_prime, EntryRole::RootMember),
        passkey(&new_active, EntryRole::Active),
    ];
    keys.extend(inception_state.keys.iter().map(|entry| SnapshotEntry {
        condition: KeyCondition::Superseded,
        ..*entry
    }));
    let (recovery, recovery_unit) = signed_unit(
        &EventPreimage::root_recovery(RootRecoveryFields {
            identifier,
            sequence: 1,
            predecessor_digest: fork_point,
            standing_root_signing: StandingRootSigning::CoSigns {
                standing_root_group: index_0(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            },
            reveal_group: index_0(SigningAlgorithm::SlhDsaSha2_192s),
            replacement_root_group: index_0(SigningAlgorithm::MlDsa87EcdsaP384Sha512),
            revealed_keys: vec![next.public_key()],
            installed_keys: vec![k_prime.public_key(), new_active.public_key()],
            key_state: snapshot_of(keys),
            continuation: commits_to(&recovery_key("scp-25-v54-next")?),
        }),
        // The reveal, the installed set K′, then the standing root.
        &[
            Slot::Recovery(&next),
            Slot::Composite(&k_prime),
            Slot::Composite(&root),
        ],
    )?;
    assert_eq!(
        recovery.event_digest(),
        printed_digest("recovery branch digest d2:")?
    );

    let rollover_frame = encode_key_event_frame(&identifier, 1, &[rollover_unit.as_slice()])?;
    assert_eq!(rollover_frame.len(), 21_235);
    assert_eq!(
        rollover_frame.get(..57),
        Some(printed_head("Key-event frame (§9.10.12) of the rollover")?.as_slice())
    );
    let recovery_frame = encode_key_event_frame(&identifier, 1, &[recovery_unit.as_slice()])?;
    assert_eq!(recovery_frame.len(), 31_604);
    assert_eq!(
        recovery_frame.get(..57),
        Some(printed_head("Key-event frame of the recovery")?.as_slice())
    );
    let inception_frame = encode_key_event_frame(&identifier, 0, &[inception_unit.as_slice()])?;
    Ok(Fixture {
        identifier,
        inception: KeyHistoryAdvance::encode(&decode_key_event_frame(&inception_frame)?)?,
        rollover: KeyHistoryAdvance::encode(&decode_key_event_frame(&rollover_frame)?)?,
        recovery: KeyHistoryAdvance::encode(&decode_key_event_frame(&recovery_frame)?)?,
        rollover_frame,
        recovery_frame,
    })
}

/// The `KeyHistoryAdvance` body is its one field, `BE32(21,235)` and the
/// rollover frame: 21,239 bytes. The frame ends in hedged signatures, so
/// spec 25 fixes no SHA-256 of the body; the body decodes to the vector's
/// identity and one event.
#[test]
fn vector_80_advance_body() -> TestResult {
    let fixture = fixture()?;
    assert_eq!(fixture.rollover.len(), 21_239);
    let vector = section("### Vector 80:")?;
    let at = vector
        .find("**A `KeyHistoryAdvance`.**")
        .ok_or("the body paragraph")?;
    let line = vector[at..].lines().next().ok_or("a line")?;
    assert!(
        line.contains("BE32(21,235)") && line.contains("21,239 bytes"),
        "{line}"
    );
    assert_eq!(
        fixture.rollover.get(..4),
        Some(&21_235_u32.to_be_bytes()[..])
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
    // The order the vector prints, which is the identifiers' byte order.
    let order = block_value(label, "order by the UTF-8 bytes of the identifier:")?;
    let names: Vec<&str> = order.split(',').map(str::trim).collect();
    assert_eq!(names.len(), 3, "{order}");
    let form = format!(
        "[{}]",
        names
            .iter()
            .map(|name| line(name))
            .collect::<TestResult<Vec<&str>>>()?
            .join(",")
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
    let after = |label: &str| -> TestResult<Vec<&str>> {
        let at = vector
            .find(label)
            .ok_or_else(|| format!("Vector 150 prints {label}"))?;
        Ok(vector[at..].lines().skip(1).map(str::trim).collect())
    };
    let identifier: Identifier = after("identifier:")?
        .first()
        .ok_or("the identifier line")?
        .parse()?;
    let fixture = fixture()?;
    assert_eq!(identifier, fixture.identifier);
    let rollover = fixture.rollover_frame;
    let recovery = fixture.recovery_frame;
    // Branch 0 is the rollover, branch 1 the recovery: the heads' ascending
    // order, which the vector prints.
    let head_of_branch = |label: &str| -> TestResult<[u8; 32]> {
        hex32(after(label)?.first().ok_or("a head line")?)
    };
    let heads = [
        head_of_branch("branch 0 head (rollover):")?,
        head_of_branch("branch 1 head (recovery):")?,
    ];
    assert!(heads[0] < heads[1]);
    let field = super::super::ContestedBranches::new(vec![(
        identifier,
        vec![vec![rollover.clone()], vec![recovery.clone()]],
    )])?;
    let encoded = field.encode();
    assert!(
        vector.contains(&format!(
            "contested_branches: {} bytes",
            thousands(encoded.len())
        )),
        "{} bytes",
        encoded.len()
    );
    // The printed head: BE32(56) ‖ identifier ‖ BE32(2) ‖ BE32(1) ‖
    // BE32(len(branch 0's frame)); then the frames.
    let head = hex::decode(
        after("head, BE32(56)")?
            .iter()
            .take_while(|line| !line.starts_with("then"))
            .copied()
            .collect::<String>(),
    )?;
    let mut expected = head;
    expected.extend_from_slice(&rollover);
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&u32::try_from(recovery.len())?.to_be_bytes());
    expected.extend_from_slice(&recovery);
    assert_eq!(encoded, expected);
    assert_eq!(super::super::ContestedBranches::decode(&encoded)?, field);
    // The same branches swapped are the field in another order: the reader
    // and the writer refuse them, so the vector's bytes are the one encoding.
    let text = identifier.to_string();
    let mut swapped = u32::try_from(text.len())?.to_be_bytes().to_vec();
    swapped.extend_from_slice(text.as_bytes());
    swapped.extend_from_slice(&2u32.to_be_bytes());
    for frame in [&recovery, &rollover] {
        swapped.extend_from_slice(&1u32.to_be_bytes());
        swapped.extend_from_slice(&u32::try_from(frame.len())?.to_be_bytes());
        swapped.extend_from_slice(frame);
    }
    let refused = Err(super::super::ContestedBranchesError::BranchOrder { identifier });
    assert_eq!(super::super::ContestedBranches::decode(&swapped), refused);
    assert_eq!(
        super::super::ContestedBranches::new(vec![(
            identifier,
            vec![vec![recovery], vec![rollover]],
        )]),
        refused
    );
    Ok(())
}
