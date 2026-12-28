//! Evidence codec tests (`09-security-model.md` §9.9.3 step 1): the reader
//! rules that need no signature, the assignment tail, `evidence_core`, and
//! the bounds on record signatures, `s`, `i` and `bh`.

use super::*;
use crate::context::chain::CHAIN_ENTRY_HEADER_LEN;
use crate::context::host_assignment::CompressedPoint;
use crate::context::record_carrier::testing::PlainSeal;
use crate::context::record_carrier::{CarrierRecord, PostedRecord};
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{VECTOR_101_GENESIS_HASH, fixture};
use crate::test_kel::{TestResult, host_point, point};
use scp_did::Identifier;
use std::time::SystemTime;

/// A chain entry of Vector 109's header: Vector 101's genesis hash,
/// position 7, the fixture item hash and previous hash, followed by
/// `BE32(count)` and one record signature of operator `[b; 32]` for each
/// `b` in `operators`, each under a P-256 host key with filler signature
/// bytes. The codec checks no signature.
fn entry_with(item_label: &str, count: u32, operators: &[u8]) -> TestResult<Vec<u8>> {
    let mut entry = hex::decode(VECTOR_101_GENESIS_HASH)?;
    entry.extend_from_slice(&7u64.to_be_bytes());
    entry.extend_from_slice(&fixture(item_label));
    entry.extend_from_slice(&fixture("equivocation previous entry"));
    entry.extend_from_slice(&count.to_be_bytes());
    for operator in operators {
        entry.extend_from_slice(&sig_bytes(*operator));
    }
    Ok(entry)
}

/// One record signature of operator `[operator; 32]` with filler bytes.
fn sig_bytes(operator: u8) -> Vec<u8> {
    let mut sig = vec![operator; 32];
    sig.extend_from_slice(&point(0x61));
    sig.extend_from_slice(&[0x62; 32]);
    sig.extend_from_slice(&[0x63; 64]);
    sig
}

/// [`entry_with`] carrying `k` record signatures in ascending order of
/// operators, as Vector 109's entries carry two.
fn chain_entry(item_label: &str, k: u8) -> TestResult<Vec<u8>> {
    let operators: Vec<u8> = (1..=k).collect();
    entry_with(item_label, u32::from(k), &operators)
}

/// A Receipt frame body at position 7 with `k` filler record signatures.
fn receipt_body(k: u8) -> Vec<u8> {
    let mut body = 7u64.to_be_bytes().to_vec();
    body.extend_from_slice(&fixture("drop submission hash"));
    body.extend_from_slice(&u32::from(k).to_be_bytes());
    for operator in 1..=k {
        body.extend_from_slice(&sig_bytes(operator));
    }
    body
}

/// A baseline hash form at `p_add` 2 with fixture hashes and `k` filler
/// record signatures.
fn bh_with(k: u8) -> Vec<u8> {
    let mut bh = 2u64.to_be_bytes().to_vec();
    bh.extend_from_slice(&fixture("evidence baseline entry"));
    bh.extend_from_slice(&9u32.to_be_bytes());
    for index in 0..9 {
        bh.extend_from_slice(&fixture(&format!("evidence baseline field {index}")));
    }
    bh.extend_from_slice(&u32::from(k).to_be_bytes());
    for operator in 1..=k {
        bh.extend_from_slice(&sig_bytes(operator));
    }
    bh
}

fn bh() -> Vec<u8> {
    bh_with(2)
}

fn framed(tag: u8, fields: &[&[u8]]) -> TestResult<Vec<u8>> {
    let length = fields.iter().map(|field| 4 + field.len()).sum::<usize>();
    let mut out = Vec::with_capacity(1 + length);
    out.push(tag);
    for field in fields {
        out.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

/// An assignment of operator `[operator; 32]` naming `host_seed`'s key. The
/// codec checks only that each key is a point.
fn assignment(operator: u8, host_seed: u8) -> HostAssignment {
    HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: 0,
        host_key: host_point(host_seed),
        host_wrap_key: host_point(0x70),
        key_state_head: [0x71; 32],
        signature: [0x72; 64],
    }
}

/// `BE32(m) ‖ m × assignment` of `assignments` in the order given.
fn tail(assignments: &[HostAssignment]) -> TestResult<Vec<u8>> {
    let mut out = u32::try_from(assignments.len())?.to_be_bytes().to_vec();
    for assignment in assignments {
        out.extend_from_slice(&assignment.encode());
    }
    Ok(out)
}

/// `framed(tag, fields)` followed by the tail of `assignments`.
fn with_tail(tag: u8, fields: &[&[u8]], assignments: &[HostAssignment]) -> TestResult<Vec<u8>> {
    let mut out = framed(tag, fields)?;
    out.extend_from_slice(&tail(assignments)?);
    Ok(out)
}

/// Two assignments in ascending (operator, `host_key`) order.
fn two_assignments() -> [HostAssignment; 2] {
    let mut pair = [assignment(1, 0x74), assignment(2, 0x75)];
    pair.sort_by_key(|a| (*a.operator.as_bytes(), *a.host_key.as_bytes()));
    pair
}

fn v_bytes(entries: &[(u32, &[u8])]) -> TestResult<Vec<u8>> {
    let mut v = u32::try_from(entries.len())?.to_be_bytes().to_vec();
    for (index, value) in entries {
        v.extend_from_slice(&index.to_be_bytes());
        v.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
        v.extend_from_slice(value);
    }
    Ok(v)
}

/// Spec 25 Vector 109's two `entry_digest`s, from the entries as the
/// chain-entry decoder reads them.
#[test]
fn entry_digest_matches_vector_109() -> TestResult {
    assert_eq!(
        hex::encode(
            ReceivedChainEntry::decode(&chain_entry("equivocation item a", 2)?)?.entry_digest()
        ),
        "367b817f620fac7376c41cf318e48eac89968f2cc3049b0482970113998430e4"
    );
    assert_eq!(
        hex::encode(
            ReceivedChainEntry::decode(&chain_entry("equivocation item b", 2)?)?.entry_digest()
        ),
        "3eb939e655463218fab7dc79f71a744ffcd8e469d7d9d3db8a08ae1247a4bb63"
    );
    Ok(())
}

/// An equivocation reads, re-encodes, is built from either order, and its
/// `evidence_hash` is over `evidence_core`, which excludes the tail.
#[test]
fn equivocation_decodes_and_encodes_its_bytes() -> TestResult {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let assignments = two_assignments();
    let core = framed(0x01, &[&e1, &e2])?;
    assert_eq!(core.len(), 869);
    let bytes = with_tail(0x01, &[&e1, &e2], &assignments)?;
    assert_eq!(bytes.len(), 869 + 4 + 2 * 202);
    let evidence = Evidence::decode(&bytes)?;
    let Evidence::Equivocation(read) = &evidence else {
        return Err("tag 0x01 decoded as another tag".into());
    };
    assert_eq!((read.e1(), read.e2()), (e1.as_slice(), e2.as_slice()));
    assert_eq!(read.assignments().as_slice(), &assignments);
    assert_eq!(evidence.encode()?, bytes);
    assert_eq!(read.encode()?, bytes);
    assert_eq!(evidence.encode_core()?, core);
    assert_eq!(evidence.hash()?, evidence_hash(&core));
    assert_ne!(evidence.hash()?, evidence_hash(&bytes));
    let reversed = vec![assignments[1], assignments[0]];
    assert_eq!(
        Evidence::equivocation(e1.clone(), e2.clone(), reversed.clone())?,
        evidence
    );
    assert_eq!(Evidence::equivocation(e2, e1, reversed)?, evidence);
    Ok(())
}

#[test]
fn equivocation_rejects_e1_e2_out_of_order() -> TestResult {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    assert_eq!(
        Evidence::decode(&with_tail(0x01, &[&e2, &e1], &[])?),
        Err(EvidenceError::EquivocationOutOfOrder)
    );
    assert_eq!(
        Evidence::decode(&with_tail(0x01, &[&e1, &e1], &[])?),
        Err(EvidenceError::EquivocationOutOfOrder)
    );
    assert_eq!(
        Evidence::equivocation(e1.clone(), e1, vec![]),
        Err(EvidenceError::EquivocationOutOfOrder)
    );
    Ok(())
}

#[test]
fn equivocation_rejects_an_entry_that_is_not_a_chain_entry() -> TestResult {
    let e1 = chain_entry("equivocation item a", 2)?;
    let mut short_sigs = chain_entry("equivocation item b", 2)?;
    short_sigs.pop();
    assert_eq!(
        Evidence::decode(&with_tail(0x01, &[&e1, &short_sigs], &[])?),
        Err(EvidenceError::MalformedChainEntry)
    );
    let header_only = &e1[..CHAIN_ENTRY_HEADER_LEN];
    assert_eq!(
        Evidence::decode(&with_tail(0x01, &[header_only, &e1], &[])?),
        Err(EvidenceError::MalformedChainEntry)
    );
    Ok(())
}

#[test]
fn drop_and_observation_decode_and_encode_their_bytes() -> TestResult {
    let entry = chain_entry("equivocation item b", 2)?;
    let r = receipt_body(2);
    let assignments = two_assignments();
    let drop_bytes = with_tail(0x02, &[&r, &entry, b"submission"], &assignments)?;
    let evidence = Evidence::decode(&drop_bytes)?;
    let Evidence::Drop(drop) = &evidence else {
        return Err("tag 0x02 decoded as another tag".into());
    };
    assert_eq!(
        (drop.r(), drop.e(), drop.s()),
        (r.as_slice(), entry.as_slice(), &b"submission"[..])
    );
    assert_eq!(drop.assignments().as_slice(), &assignments);
    assert_eq!(evidence.encode()?, drop_bytes);
    assert_eq!(
        evidence.encode_core()?,
        framed(0x02, &[&r, &entry, b"submission"])?
    );
    let observation = framed(0x03, &[&entry, b"item"])?;
    let evidence = Evidence::decode(&observation)?;
    let Evidence::Observation(observed) = &evidence else {
        return Err("tag 0x03 decoded as another tag".into());
    };
    assert_eq!(
        (observed.e(), observed.i()),
        (entry.as_slice(), &b"item"[..])
    );
    assert_eq!(evidence.encode()?, observation);
    assert_eq!(evidence.encode_core()?, observation);
    Ok(())
}

/// Each kind built through its checked constructor encodes to bytes that
/// decode to an equal value.
#[test]
fn every_built_kind_round_trips() -> TestResult {
    let entry = chain_entry("equivocation item b", 2)?;
    let built = [
        Evidence::equivocation(
            entry.clone(),
            chain_entry("equivocation item a", 2)?,
            two_assignments().to_vec(),
        )?,
        Evidence::Drop(DropEvidence::new(
            receipt_body(2),
            entry.clone(),
            b"submission".to_vec(),
            two_assignments().to_vec(),
        )?),
        Evidence::Observation(ObservationEvidence::new(entry.clone(), b"item".to_vec())?),
        Evidence::Founding(FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: b"si".to_vec(),
            se: entry,
            bh: bh(),
            condition: FoundingCondition::FoundingRegion,
        })?),
        Evidence::Founding(FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: vec![],
            se: vec![],
            bh: bh(),
            condition: FoundingCondition::OperatorSet {
                governance_state: b"state".to_vec(),
                host_assignments: b"assignments".to_vec(),
                operator_set: b"set".to_vec(),
            },
        })?),
    ];
    for evidence in built {
        assert_eq!(Evidence::decode(&evidence.encode()?)?, evidence);
    }
    Ok(())
}

/// `09-security-model.md` §9.9.3 step 1: "for this condition, `si` and `se`
/// may be empty" holds for the second condition only. Under the first (`v`
/// holds no field) an empty `se` and an empty `si` are refused, read and
/// built; under the second both pass.
#[test]
fn founding_start_record_may_be_empty_only_under_the_second_condition() -> TestResult {
    let se = chain_entry("equivocation item b", 2)?;
    let bh = bh();
    let first_v = v_bytes(&[])?;
    let second_v = v_bytes(&[(1, b"state"), (7, b"assignments"), (8, b"set")])?;
    let second = FoundingCondition::OperatorSet {
        governance_state: b"state".to_vec(),
        host_assignments: b"assignments".to_vec(),
        operator_set: b"set".to_vec(),
    };
    let build = |si: &[u8], se: &[u8], condition: FoundingCondition| {
        FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: si.to_vec(),
            se: se.to_vec(),
            bh: bh.clone(),
            condition,
        })
    };
    for (si, se, expected) in [
        (&b"si"[..], &b""[..], EvidenceError::MalformedChainEntry),
        (&b""[..], se.as_slice(), EvidenceError::EmptyStartItem),
    ] {
        let bytes = framed(0x04, &[b"g", b"c", si, se, &bh, &first_v])?;
        assert_eq!(Evidence::decode(&bytes), Err(expected));
        assert_eq!(evidence_head_fields(&bytes), Err(expected));
        assert_eq!(
            build(si, se, FoundingCondition::FoundingRegion),
            Err(expected)
        );
    }
    let bytes = framed(0x04, &[b"g", b"c", b"", b"", &bh, &second_v])?;
    assert!(Evidence::decode(&bytes).is_ok());
    assert!(evidence_head_fields(&bytes).is_ok());
    assert!(build(b"", b"", second).is_ok());
    Ok(())
}

/// Evidence reads every chain entry it carries through the chain-entry
/// decoder, so an entry with two signatures of one operator or two in
/// descending order is refused as `e1`, as a drop's `e`, as an
/// observation's `e` and as a founding `se`, read or built.
#[test]
fn evidence_refuses_each_chain_entry_the_decoder_refuses() -> TestResult {
    let good = chain_entry("equivocation item b", 2)?;
    let r = receipt_body(2);
    let bh = bh();
    for refused in [
        entry_with("equivocation item a", 2, &[1, 1])?,
        entry_with("equivocation item a", 2, &[2, 1])?,
    ] {
        assert!(ReceivedChainEntry::decode(&refused).is_err());
        let founding = framed(0x04, &[b"g", b"c", b"si", &refused, &bh, &v_bytes(&[])?])?;
        for evidence in [
            with_tail(0x01, &[&refused, &good], &[])?,
            with_tail(0x02, &[&r, &refused, b"submission"], &[])?,
            framed(0x03, &[&refused, b"item"])?,
            founding.clone(),
        ] {
            assert_eq!(
                Evidence::decode(&evidence),
                Err(EvidenceError::MalformedChainEntry),
                "tag {:#04x}",
                evidence[0]
            );
        }
        assert_eq!(
            evidence_head_fields(&founding),
            Err(EvidenceError::MalformedChainEntry)
        );
        assert_eq!(
            FoundingEvidence::new(FoundingEvidenceFields {
                g: b"g".to_vec(),
                c: b"c".to_vec(),
                si: b"si".to_vec(),
                se: refused.clone(),
                bh: bh.clone(),
                condition: FoundingCondition::FoundingRegion,
            }),
            Err(EvidenceError::MalformedChainEntry)
        );
        assert_eq!(
            DropEvidence::new(r.clone(), refused.clone(), b"submission".to_vec(), vec![]),
            Err(EvidenceError::MalformedChainEntry)
        );
        assert_eq!(
            ObservationEvidence::new(refused.clone(), b"item".to_vec()),
            Err(EvidenceError::MalformedChainEntry)
        );
        assert_eq!(
            Evidence::equivocation(refused, good.clone(), vec![]),
            Err(EvidenceError::MalformedChainEntry)
        );
    }
    Ok(())
}

#[test]
fn founding_evidence_decodes_and_encodes_both_conditions() -> TestResult {
    let empty_v = v_bytes(&[])?;
    assert_eq!(empty_v, [0, 0, 0, 0]);
    let se = chain_entry("equivocation item b", 2)?;
    let bh = bh();
    let first = framed(0x04, &[b"g", b"c", b"si", &se, &bh, &empty_v])?;
    let Evidence::Founding(founding) = Evidence::decode(&first)? else {
        return Err("tag 0x04 decoded as another tag".into());
    };
    assert_eq!(
        founding.head_fields(),
        [&[FOUNDING_TAG][..], b"g", b"c", b"si", &se, &bh]
    );
    assert_eq!(founding.condition(), &FoundingCondition::FoundingRegion);
    assert_eq!(Evidence::Founding(founding).encode()?, first);

    let second_v = v_bytes(&[(1, b"state"), (7, b"assignments"), (8, b"set")])?;
    let second = framed(0x04, &[b"g", b"c", b"", b"", &bh, &second_v])?;
    let Evidence::Founding(founding) = Evidence::decode(&second)? else {
        return Err("tag 0x04 decoded as another tag".into());
    };
    assert_eq!(
        founding.condition(),
        &FoundingCondition::OperatorSet {
            governance_state: b"state".to_vec(),
            host_assignments: b"assignments".to_vec(),
            operator_set: b"set".to_vec(),
        }
    );
    assert_eq!(Evidence::Founding(founding.clone()).encode()?, second);
    let built = FoundingEvidence::new(FoundingEvidenceFields {
        g: b"g".to_vec(),
        c: b"c".to_vec(),
        si: vec![],
        se: vec![],
        bh,
        condition: founding.condition().clone(),
    })?;
    assert_eq!(built, founding);
    Ok(())
}

#[test]
fn founding_evidence_rejects_another_v_index_set() -> TestResult {
    let bh = bh();
    // Counts 1, 2 and 4 sit beside the two allowed, 0 and 3.
    for entries in [
        vec![(1u32, &b"a"[..])],
        vec![(1, &b"a"[..]), (7, b"b")],
        vec![(1, &b"a"[..]), (7, b"b"), (8, b"c"), (9, b"d")],
        vec![(1, &b"a"[..]), (8, b"b"), (7, b"c")],
        vec![(0, &b"a"[..]), (7, b"b"), (8, b"c")],
    ] {
        let v = v_bytes(&entries)?;
        assert_eq!(
            Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"", &bh, &v])?),
            Err(EvidenceError::BaselineFieldSet)
        );
    }
    Ok(())
}

#[test]
fn decode_rejects_an_unknown_tag() -> TestResult {
    for tag in [0x00, 0x05, 0xff] {
        assert_eq!(
            Evidence::decode(&framed(tag, &[b"e", b"i"])?),
            Err(EvidenceError::UnknownTag(tag))
        );
    }
    assert_eq!(Evidence::decode(&[]), Err(EvidenceError::Empty));
    Ok(())
}

/// A field one byte short, a missing length prefix, and a tail that ends
/// inside its count or inside an assignment.
#[test]
fn decode_rejects_bytes_that_end_early() -> TestResult {
    let mut field_short = framed(0x03, &[b"entry", b"item"])?;
    field_short.pop();
    assert_eq!(
        Evidence::decode(&field_short),
        Err(EvidenceError::Truncated)
    );
    let prefix_short = framed(0x02, &[b"receipt", b"entry"])?;
    assert_eq!(
        Evidence::decode(&prefix_short),
        Err(EvidenceError::Truncated)
    );
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let r = receipt_body(2);
    for (tag, fields) in [
        (0x01, vec![e1.as_slice(), e2.as_slice()]),
        (0x02, vec![r.as_slice(), e2.as_slice(), b"submission"]),
    ] {
        let mut no_tail = framed(tag, &fields)?;
        assert_eq!(Evidence::decode(&no_tail), Err(EvidenceError::Truncated));
        no_tail.extend_from_slice(&[0, 0, 0]);
        assert_eq!(Evidence::decode(&no_tail), Err(EvidenceError::Truncated));
        let mut short = with_tail(tag, &fields, &two_assignments())?;
        short.pop();
        assert_eq!(Evidence::decode(&short), Err(EvidenceError::Truncated));
    }
    Ok(())
}

/// One valid encoding of each tag, tails included.
fn one_of_each_tag() -> TestResult<[Vec<u8>; 4]> {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let assignments = two_assignments();
    Ok([
        with_tail(0x01, &[&e1, &e2], &assignments)?,
        with_tail(0x02, &[&receipt_body(2), &e2, b"submission"], &assignments)?,
        framed(0x03, &[&e2, b"item"])?,
        framed(0x04, &[b"g", b"c", b"si", &e2, &bh(), &v_bytes(&[])?])?,
    ])
}

/// Each tag's decoder refuses one byte after its last field, which for
/// tags 0x01 and 0x02 is the tail.
#[test]
fn decode_rejects_bytes_after_the_last_field() -> TestResult {
    for valid in one_of_each_tag()? {
        assert!(Evidence::decode(&valid).is_ok(), "tag {:#04x}", valid[0]);
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            Evidence::decode(&trailing),
            Err(EvidenceError::TrailingBytes(1)),
            "tag {:#04x}",
            valid[0]
        );
    }
    let mut v = v_bytes(&[])?;
    v.push(0);
    assert_eq!(
        Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"", &bh(), &v])?),
        Err(EvidenceError::TrailingBytes(1))
    );
    Ok(())
}

/// Every evidence the decoder accepts re-encodes to its input bytes.
#[test]
fn every_accepted_evidence_reencodes() -> TestResult {
    for valid in one_of_each_tag()? {
        assert_eq!(
            Evidence::decode(&valid)?.encode()?,
            valid,
            "tag {:#04x}",
            valid[0]
        );
    }
    Ok(())
}

/// The carrier's borrowed read of evidence applies the rules `decode`
/// applies and returns each carried row's `A`, `tag` first: drop's `tag`,
/// `r`, `e`, observation's `tag`, `e`, founding's `tag`, `g`, `c`, `si`,
/// `se`, `bh`; an equivocation's `A` is not read, and one byte past the last
/// field, an unknown tag and no bytes are refused.
#[test]
fn evidence_head_fields_borrows_a_and_applies_the_reader_rules() -> TestResult {
    let [equivocation, drop, observation, founding] = one_of_each_tag()?;
    let e2 = chain_entry("equivocation item b", 2)?;
    let (r, bh) = (receipt_body(2), bh());
    assert_eq!(
        evidence_head_fields(&founding)?,
        EvidenceHead::Founding([&[FOUNDING_TAG][..], b"g", b"c", b"si", &e2[..], &bh[..]])
    );
    assert_eq!(
        evidence_head_fields(&drop)?,
        EvidenceHead::Drop([&[DROP_TAG][..], &r[..], &e2[..]])
    );
    assert_eq!(
        evidence_head_fields(&observation)?,
        EvidenceHead::Observation([&[OBSERVATION_TAG][..], &e2[..]])
    );
    assert_eq!(
        evidence_head_fields(&equivocation)?,
        EvidenceHead::Equivocation
    );
    for valid in [drop, observation, founding] {
        let mut trailing = valid;
        trailing.push(0);
        assert_eq!(
            evidence_head_fields(&trailing),
            Err(EvidenceError::TrailingBytes(1))
        );
    }
    assert_eq!(
        evidence_head_fields(&[0x05]),
        Err(EvidenceError::UnknownTag(0x05))
    );
    assert_eq!(evidence_head_fields(&[]), Err(EvidenceError::Empty));
    Ok(())
}

/// The head fields and the encoding of drop and observation evidence are
/// the ones `decode` reads: `encode` round-trips through `decode`, and
/// `head_fields` equals the borrowed read of the encoding.
#[test]
fn drop_and_observation_encode_with_their_head_fields() -> TestResult {
    let [_, drop, observation, _] = one_of_each_tag()?;
    let Evidence::Drop(decoded_drop) = Evidence::decode(&drop)? else {
        return Err("tag 0x02 decodes as drop evidence".into());
    };
    assert_eq!(decoded_drop.encode()?, drop);
    assert_eq!(
        evidence_head_fields(&drop)?,
        EvidenceHead::Drop(decoded_drop.head_fields())
    );
    let Evidence::Observation(decoded_observation) = Evidence::decode(&observation)? else {
        return Err("tag 0x03 decodes as observation evidence".into());
    };
    assert_eq!(decoded_observation.encode()?, observation);
    assert_eq!(
        evidence_head_fields(&observation)?,
        EvidenceHead::Observation(decoded_observation.head_fields())
    );
    Ok(())
}

/// Assignments out of operator order, or of one operator out of `host_key`
/// order, are refused when read; a repeated pair is refused read and built;
/// the constructors sort.
#[test]
fn assignments_out_of_order_rejected() -> TestResult {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let r = receipt_body(2);
    let [low, high] = two_assignments();
    let mut keys = [assignment(3, 0x76), assignment(3, 0x77)];
    keys.sort_by_key(|a| *a.host_key.as_bytes());
    for (tag, fields) in [
        (0x01, vec![e1.as_slice(), e2.as_slice()]),
        (0x02, vec![r.as_slice(), e2.as_slice(), b"submission"]),
    ] {
        for (tail_of, expected) in [
            (vec![high, low], EvidenceError::AssignmentsOutOfOrder),
            (vec![keys[1], keys[0]], EvidenceError::AssignmentsOutOfOrder),
            (vec![low, low], EvidenceError::RepeatedAssignment),
        ] {
            assert_eq!(
                Evidence::decode(&with_tail(tag, &fields, &tail_of)?),
                Err(expected),
                "tag {tag:#04x}"
            );
        }
        assert!(Evidence::decode(&with_tail(tag, &fields, &[keys[0], keys[1]])?).is_ok());
    }
    assert_eq!(
        Evidence::equivocation(e1.clone(), e2.clone(), vec![low, low]),
        Err(EvidenceError::RepeatedAssignment)
    );
    assert_eq!(
        DropEvidence::new(r, e2.clone(), b"submission".to_vec(), vec![low, low]),
        Err(EvidenceError::RepeatedAssignment)
    );
    let Evidence::Equivocation(sorted) = Evidence::equivocation(e1, e2, vec![high, low])? else {
        return Err("built another tag".into());
    };
    assert_eq!(sorted.assignments().as_slice(), &[low, high]);
    Ok(())
}

/// A tail of 2 × `MAX_OPERATORS` + 1 is refused before any assignment is
/// read, and an assignment whose host key is no point is refused.
#[test]
fn proof_tail_over_max_or_malformed_rejected() -> TestResult {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let mut over = framed(0x01, &[&e1, &e2])?;
    over.extend_from_slice(&u32::try_from(MAX_PROOF_ASSIGNMENTS + 1)?.to_be_bytes());
    assert_eq!(
        Evidence::decode(&over),
        Err(EvidenceError::TooManyAssignments)
    );
    let too_many: Vec<HostAssignment> = (0..=u8::try_from(MAX_PROOF_ASSIGNMENTS)?)
        .map(|operator| assignment(operator, 0x74))
        .collect();
    assert_eq!(
        Evidence::equivocation(e1.clone(), e2.clone(), too_many),
        Err(EvidenceError::TooManyAssignments)
    );
    let mut not_a_point = with_tail(0x01, &[&e1, &e2], &[assignment(1, 0x74)])?;
    let host_key_at = not_a_point.len() - 202 + 32 + 8;
    not_a_point[host_key_at] = 0x05;
    assert!(CompressedPoint::new(not_a_point[host_key_at..host_key_at + 33].try_into()?).is_err());
    assert_eq!(
        Evidence::decode(&not_a_point),
        Err(EvidenceError::Assignment)
    );
    Ok(())
}

/// A `bh` with 17 record signatures is refused read and built, before any
/// signature byte is read; 16 reads; a `bh` that is no hash form is
/// refused.
#[test]
fn bh_over_max_operators_rejected() -> TestResult {
    let se = chain_entry("equivocation item b", 2)?;
    let founding = |bh: &[u8]| framed(0x04, &[b"g", b"c", b"si", &se, bh, &[0, 0, 0, 0]]);
    let mut count_only = bh_with(0);
    count_only.truncate(crate::context::BASELINE_HASH_FORM_HEAD_LEN);
    count_only.extend_from_slice(&17u32.to_be_bytes());
    for over in [bh_with(17), count_only] {
        assert_eq!(
            Evidence::decode(&founding(&over)?),
            Err(EvidenceError::TooManySignatures)
        );
        assert_eq!(
            FoundingEvidence::new(FoundingEvidenceFields {
                g: b"g".to_vec(),
                c: b"c".to_vec(),
                si: b"si".to_vec(),
                se: se.clone(),
                bh: over,
                condition: FoundingCondition::FoundingRegion,
            }),
            Err(EvidenceError::TooManySignatures)
        );
    }
    assert!(Evidence::decode(&founding(&bh_with(16))?).is_ok());
    let mut eight_fields = bh_with(0);
    eight_fields[40..44].copy_from_slice(&8u32.to_be_bytes());
    for malformed in [b"bh".to_vec(), Vec::new(), eight_fields] {
        assert_eq!(
            Evidence::decode(&founding(&malformed)?),
            Err(EvidenceError::MalformedBaselineHash)
        );
    }
    Ok(())
}

#[test]
fn drop_s_over_max_item_bytes_rejected() -> TestResult {
    let entry = chain_entry("equivocation item b", 2)?;
    let r = receipt_body(2);
    // Zeros come from untouched pages. Any other byte writes a gigabyte twice per test.
    let at_bound = vec![0; MAX_ITEM_BYTES];
    let over = vec![0; MAX_ITEM_BYTES + 1];
    assert!(Evidence::decode(&with_tail(0x02, &[&r, &entry, &at_bound], &[])?).is_ok());
    assert_eq!(
        Evidence::decode(&with_tail(0x02, &[&r, &entry, &over], &[])?),
        Err(EvidenceError::ItemTooLong)
    );
    assert_eq!(
        DropEvidence::new(r, entry, over, vec![]),
        Err(EvidenceError::ItemTooLong)
    );
    Ok(())
}

#[test]
fn observation_i_over_max_item_bytes_rejected() -> TestResult {
    let entry = chain_entry("equivocation item b", 2)?;
    // Zeros come from untouched pages. Any other byte writes a gigabyte twice per test.
    let at_bound = vec![0; MAX_ITEM_BYTES];
    let over = vec![0; MAX_ITEM_BYTES + 1];
    assert!(Evidence::decode(&framed(0x03, &[&entry, &at_bound])?).is_ok());
    assert_eq!(
        Evidence::decode(&framed(0x03, &[&entry, &over])?),
        Err(EvidenceError::ItemTooLong)
    );
    assert_eq!(
        ObservationEvidence::new(entry, over),
        Err(EvidenceError::ItemTooLong)
    );
    Ok(())
}

/// A drop's `r` that is no Receipt frame body is refused, read and built.
#[test]
fn drop_r_not_a_receipt_rejected() -> TestResult {
    let entry = chain_entry("equivocation item b", 2)?;
    let mut short = receipt_body(2);
    short.pop();
    for r in [b"receipt".to_vec(), short] {
        assert_eq!(
            Evidence::decode(&with_tail(0x02, &[&r, &entry, b"s"], &[])?),
            Err(EvidenceError::MalformedReceipt)
        );
        assert_eq!(
            DropEvidence::new(r, entry.clone(), b"s".to_vec(), vec![]),
            Err(EvidenceError::MalformedReceipt)
        );
    }
    Ok(())
}

/// Chain entries, a receipt and a `bh` of 15 and 16 record signatures
/// round-trip in each tag; 17 is refused before any signature byte is read.
#[test]
fn record_sigs_over_max_operators_rejected() -> TestResult {
    let operators: Vec<u8> = (1..=17).collect();
    let entry = |k: u8| {
        entry_with(
            "equivocation item b",
            u32::from(k),
            &operators[..usize::from(k)],
        )
    };
    let other = |k: u8| {
        entry_with(
            "equivocation item a",
            u32::from(k),
            &operators[..usize::from(k)],
        )
    };
    let evidences = |k: u8| -> TestResult<Vec<Vec<u8>>> {
        let (a, b) = (entry(k)?, other(k)?);
        let (e1, e2) = if ReceivedChainEntry::decode(&a)
            .map(|x| x.entry_digest())
            .ok()
            < ReceivedChainEntry::decode(&b)
                .map(|x| x.entry_digest())
                .ok()
        {
            (a.clone(), b)
        } else {
            (b, a.clone())
        };
        let good = chain_entry("equivocation item b", 2)?;
        Ok(vec![
            with_tail(0x01, &[&e1, &e2], &[])?,
            with_tail(0x02, &[&receipt_body(2), &a, b"s"], &[])?,
            with_tail(0x02, &[&receipt_body(k), &good, b"s"], &[])?,
            framed(0x03, &[&a, b"i"])?,
            framed(0x04, &[b"g", b"c", b"si", &a, &bh(), &[0, 0, 0, 0]])?,
            framed(
                0x04,
                &[b"g", b"c", b"si", &good, &bh_with(k), &[0, 0, 0, 0]],
            )?,
        ])
    };
    for k in [15, 16] {
        for valid in evidences(k)? {
            assert_eq!(
                Evidence::decode(&valid)?.encode()?,
                valid,
                "k {k}, tag {:#04x}",
                valid[0]
            );
        }
    }
    for over in evidences(17)? {
        assert_eq!(
            Evidence::decode(&over),
            Err(EvidenceError::TooManySignatures),
            "tag {:#04x}",
            over[0]
        );
    }
    Ok(())
}

/// Two entries of `MAX_OPERATORS` record signatures each and 32
/// assignments, 16 operators under two host keys each: 11,845 bytes,
/// posted as `0x00 ‖ R` under the evidence seal.
#[test]
fn equivocation_at_max_operators_is_11845_bytes_and_posts_single() -> TestResult {
    let operators: Vec<u8> = (1..=16).collect();
    let a = entry_with("equivocation item b", 16, &operators)?;
    let b = entry_with("equivocation item a", 16, &operators)?;
    assert_eq!((a.len(), b.len()), (2684, 2684));
    let assignments: Vec<HostAssignment> = operators
        .iter()
        .flat_map(|&operator| [assignment(operator, 0x74), assignment(operator, 0x75)])
        .collect();
    assert_eq!(assignments.len(), 32);
    let Evidence::Equivocation(equivocation) = Evidence::equivocation(a, b, assignments)? else {
        return Err("built another tag".into());
    };
    let record = equivocation.encode()?;
    assert_eq!(record.len(), 11_845);
    assert_eq!(record.len(), 1 + 2 * (4 + 2684) + 4 + 32 * 202);
    let posted = CarrierRecord::Equivocation {
        evidence: &equivocation,
        seal: &PlainSeal,
    }
    .post()?;
    let PostedRecord::Single { blob } = posted else {
        return Err("an 11,845-byte equivocation posted chunked".into());
    };
    assert_eq!(blob[0], 0x00);
    assert_eq!(&blob[1..], record.as_slice());
    assert_eq!(
        Evidence::decode(&blob[1..])?,
        Evidence::Equivocation(equivocation)
    );
    Ok(())
}

/// Vector 109's or Vector 123's chain entry at `position` with the fixture
/// item and previous hashes, signed by both Vector 101 operators under
/// their Vector 109 host keys at their genesis key-state heads.
fn signed_vector_entry(position: u64, item: &str, previous: &str) -> TestResult<Vec<u8>> {
    use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash: crate::context::test_fixtures::vector_101_genesis_hash()?,
        position,
        item_hash: fixture(item),
        previous_hash: fixture(previous),
    })?;
    for (assignment, host) in crate::context::test_fixtures::vector_111_signers()? {
        let sig = RecordSig::sign_for_testing(
            &entry,
            assignment.operator,
            &host,
            assignment.key_state_head,
        )?;
        entry.push_signature(sig)?;
    }
    Ok(entry.encode())
}

/// Vector 111's two host assignments, member first.
fn vector_111_tail() -> TestResult<Vec<HostAssignment>> {
    Ok(crate::context::test_fixtures::vector_111_signers()?
        .into_iter()
        .map(|(assignment, _)| assignment)
        .collect())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Spec 25 Vector 109: the equivocation built from its signed entries and
/// Vector 111's two assignments is 1,277 bytes, and its `evidence_hash` is
/// over the first 869, `evidence_core`.
#[test]
fn vector_109_evidence_hash_over_core() -> TestResult {
    let evidence = Evidence::equivocation(
        signed_vector_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_vector_entry(7, "equivocation item a", "equivocation previous entry")?,
        vector_111_tail()?,
    )?;
    let bytes = evidence.encode()?;
    assert_eq!(bytes.len(), 1277);
    assert_eq!(
        sha256_hex(&bytes),
        "f24548fa1d824c0fe7000ed950bcbf9740fc49ff18699ba2733110d63351ee1b"
    );
    let core = evidence.encode_core()?;
    assert_eq!(core.len(), 869);
    assert_eq!(core.as_slice(), &bytes[..869]);
    assert_eq!(
        sha256_hex(&core),
        "0d0c1583eac8eb022ddcc2a43ca678c6be097a7fdec0237dd7e4cabca464f06d"
    );
    assert_eq!(
        hex::encode(evidence.hash()?),
        "9653081c201107b0a9bb8d1f67f3b5fdd57eb0963b7f8239eff965df19575924"
    );
    assert_eq!(Evidence::decode(&bytes)?, evidence);
    Ok(())
}

/// Two proofs of one act that carry different assignments for one pair
/// differ in bytes and share one `evidence_hash`.
#[test]
fn two_proofs_one_act_different_assignments_one_evidence_hash() -> TestResult {
    let genesis_hash = crate::context::test_fixtures::vector_101_genesis_hash()?;
    let (e1, e2) = (
        signed_vector_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_vector_entry(7, "equivocation item a", "equivocation previous entry")?,
    );
    let tail = vector_111_tail()?;
    let mut resigned = tail.clone();
    let admin = resigned
        .get_mut(1)
        .ok_or("Vector 111 has two assignments")?;
    admin.assign_seq = 1;
    let active = scp_crypto::p256::P256SecretKey::from_scalar_bytes(
        &hex::decode(crate::context::test_fixtures::REFERENCE_SCALAR)?
            .try_into()
            .map_err(|_| "a scalar is 32 bytes")?,
    )?;
    admin.signature =
        scp_crypto::p256::sign_prehash_rfc6979(&active, &admin.assignment_digest(&genesis_hash))?;
    let first = Evidence::equivocation(e1.clone(), e2.clone(), tail)?;
    let second = Evidence::equivocation(e1, e2, resigned)?;
    assert_ne!(first.encode()?, second.encode()?);
    assert_eq!(first.encode_core()?, second.encode_core()?);
    assert_eq!(first.hash()?, second.hash()?);
    Ok(())
}

/// Spec 25 Vector 123 (b): the drop proof of Vector 117's receipt, Vector
/// 115's application message and an entry at position 10 ordering another
/// item.
#[test]
fn vector_123_drop_proof_bytes_and_evidence_hash() -> TestResult {
    use crate::context::test_fixtures::{VECTOR_117_MESSAGE_RECEIPT_BODY, spec_bytes};
    let s = spec_bytes("application message submission (333 bytes):")?;
    let e = signed_vector_entry(10, "drop item", "drop previous entry")?;
    assert_eq!(e.len(), 430);
    assert_eq!(
        sha256_hex(&e),
        "34937e6019388250e37fc2d2d7e87702f0957151cf0c00ce33f91b62eb03e4cf"
    );
    assert_eq!(
        hex::encode(ReceivedChainEntry::decode(&e)?.entry_digest()),
        "6ce5c3a9bbae17c4f1caed726d3e81587007dfcce4e7999809036d1fbb5b7d2c"
    );
    let evidence = Evidence::Drop(DropEvidence::new(
        hex::decode(VECTOR_117_MESSAGE_RECEIPT_BODY)?,
        e,
        s,
        vector_111_tail()?,
    )?);
    let bytes = evidence.encode()?;
    assert_eq!(bytes.len(), 1550);
    assert_eq!(
        sha256_hex(&bytes),
        "6619f79b96ba846060608b95f9e07ae7d45ede0a04d944fce31aef1eaf6bd5fd"
    );
    assert_eq!(evidence.encode_core()?.len(), 1142);
    assert_eq!(
        hex::encode(evidence.hash()?),
        "45e721d371599889a3c0e8c9c89a9fe3d1ee6aa09a307a2c9a8d603fe58d61cb"
    );
    assert_eq!(Evidence::decode(&bytes)?, evidence);
    Ok(())
}

/// `Evidence::verify` on `evidence` in Vector 101's context with no
/// operator state: every check before the count passes, and the first
/// record counts no signature.
fn verify_without_states(evidence: &Evidence) -> TestResult<EvidenceVerifyError> {
    use crate::context::acceptance::OperatorStates;
    use crate::context::genesis::{OperatorSet, PairCheck};
    use crate::context::submission::HeldGenesis;
    let [(member, _), (admin, _)] = crate::context::test_fixtures::vector_111_signers()?;
    let set = OperatorSet::new(2, &[member.operator, admin.operator], admin.operator)?;
    let states = OperatorStates::new(Vec::new())?;
    let held = HeldGenesis::for_testing(crate::context::test_fixtures::vector_101_genesis_hash()?);
    match evidence.verify(EvidenceCheck {
        now: SystemTime::now(),
        genesis: &held,
        operator_set: &set,
        operator_states: &states,
        first_seen: &crate::context::first_seen::FirstSeenSet::new(),
        pair: PairCheck::NotAPair,
    }) {
        Ok(_) => Err("evidence verified with no operator state".into()),
        Err(error) => Ok(error),
    }
}

/// Spec 25 Vectors 109 and 123 (b) pass every verifier check that reads no
/// key-event log: the equivocation's context and position, and the drop's
/// position, differing item hash, SHA-256 of `s` and `s`'s kind. With no
/// operator state the first record counts no signature, which no earlier
/// check reaches.
#[test]
fn vector_109_and_123_proofs_reach_the_count() -> TestResult {
    use crate::context::test_fixtures::{VECTOR_117_MESSAGE_RECEIPT_BODY, spec_bytes};
    let equivocation = Evidence::equivocation(
        signed_vector_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_vector_entry(7, "equivocation item a", "equivocation previous entry")?,
        vector_111_tail()?,
    )?;
    let drop = Evidence::Drop(DropEvidence::new(
        hex::decode(VECTOR_117_MESSAGE_RECEIPT_BODY)?,
        signed_vector_entry(10, "drop item", "drop previous entry")?,
        spec_bytes("application message submission (333 bytes):")?,
        vector_111_tail()?,
    )?);
    for (evidence, record) in [
        (equivocation, EvidenceRecord::E1),
        (drop, EvidenceRecord::Receipt),
    ] {
        let error = verify_without_states(&evidence)?;
        assert!(
            matches!(
                error,
                EvidenceVerifyError::BelowThreshold {
                    record: counted_record,
                    counted: 0,
                    threshold: 2,
                } if counted_record == record
            ),
            "{error:?}"
        );
    }
    Ok(())
}
