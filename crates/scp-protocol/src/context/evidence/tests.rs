//! Evidence codec tests (`09-security-model.md` §9.9.3 step 1): the reader
//! rules that need no signature, the assignment tail, `evidence_core`, and
//! the bounds on record signatures, `s`, `i` and `bh`.

use super::*;
use crate::context::chain::CHAIN_ENTRY_HEADER_LEN;
use crate::context::chain::RECORD_SIG_LEN;
use crate::context::host_assignment::HOST_ASSIGNMENT_LEN;
use crate::context::record_carrier::testing::PlainSeal;
use crate::context::record_carrier::{CarrierRecord, PostedRecord};
use crate::context::submission::MAX_ITEM_BYTES;
use crate::context::test_fixtures::{
    VECTOR_101_GENESIS_HASH, assigned_signers, fixture, unchecked_signature,
};
use crate::test_kel::TestResult;
use scp_did::Identifier;
use std::time::SystemTime;

/// A chain entry of Vector 109's header: Vector 101's genesis hash,
/// position 7, the fixture item hash and previous hash, followed by
/// `BE32(count)` and one record signature of operator `[b; 32]` for each
/// `b` in `operators`, each naming a fixture host key id with a
/// well-formed signature field. The codec checks no signature.
fn entry_with(item_label: &str, count: u32, operators: &[u8]) -> TestResult<Vec<u8>> {
    let mut entry = hex::decode(VECTOR_101_GENESIS_HASH)?;
    entry.extend_from_slice(&7u64.to_be_bytes());
    entry.extend_from_slice(&fixture(item_label));
    entry.extend_from_slice(&fixture("equivocation previous entry"));
    entry.extend_from_slice(&count.to_be_bytes());
    for operator in operators {
        entry.extend_from_slice(&sig_bytes(*operator)?);
    }
    Ok(entry)
}

/// One 4,828-byte record signature of operator `[operator; 32]`: a fixture
/// `host_key_id` and head, and a well-formed signature field.
fn sig_bytes(operator: u8) -> TestResult<Vec<u8>> {
    let mut sig = vec![operator; 32];
    sig.extend_from_slice(&[0x61; 32]);
    sig.extend_from_slice(&[0x62; 32]);
    sig.extend_from_slice(unchecked_signature()?.as_bytes());
    assert_eq!(sig.len(), RECORD_SIG_LEN);
    Ok(sig)
}

/// [`entry_with`] carrying `k` record signatures in ascending order of
/// operators, as Vector 109's entries carry two.
fn chain_entry(item_label: &str, k: u8) -> TestResult<Vec<u8>> {
    let operators: Vec<u8> = (1..=k).collect();
    entry_with(item_label, u32::from(k), &operators)
}

/// A Receipt frame body at position 7 with `k` filler record signatures.
fn receipt_body(k: u8) -> TestResult<Vec<u8>> {
    let mut body = 7u64.to_be_bytes().to_vec();
    body.extend_from_slice(&fixture("drop submission hash"));
    body.extend_from_slice(&u32::from(k).to_be_bytes());
    for operator in 1..=k {
        body.extend_from_slice(&sig_bytes(operator)?);
    }
    Ok(body)
}

/// A baseline hash form at `p_add` 2 with fixture hashes and `k` filler
/// record signatures.
fn bh_with(k: u8) -> TestResult<Vec<u8>> {
    let mut bh = 2u64.to_be_bytes().to_vec();
    bh.extend_from_slice(&fixture("evidence baseline entry"));
    bh.extend_from_slice(&9u32.to_be_bytes());
    for index in 0..9 {
        bh.extend_from_slice(&fixture(&format!("evidence baseline field {index}")));
    }
    bh.extend_from_slice(&u32::from(k).to_be_bytes());
    for operator in 1..=k {
        bh.extend_from_slice(&sig_bytes(operator)?);
    }
    Ok(bh)
}

fn bh() -> TestResult<Vec<u8>> {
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

/// An assignment of operator `[operator; 32]` naming the host key id
/// `[host; 32]`. The codec checks only that the signature field is well
/// formed.
fn assignment(operator: u8, host: u8) -> TestResult<HostAssignment> {
    Ok(HostAssignment {
        operator: Identifier::from_bytes([operator; 32]),
        assign_seq: 0,
        host_key_id: [host; 32],
        host_wrap_key_id: [0x70; 32],
        key_state_head: [0x71; 32],
        signature: unchecked_signature()?,
    })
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

/// Two assignments in ascending (operator, `host_key_id`) order.
fn two_assignments() -> TestResult<[HostAssignment; 2]> {
    Ok([assignment(1, 0x74)?, assignment(2, 0x75)?])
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
        "58b7845fc359f6ad527780737f3df0eef851018c1a2875013b05c4c800498436"
    );
    assert_eq!(
        hex::encode(
            ReceivedChainEntry::decode(&chain_entry("equivocation item b", 2)?)?.entry_digest()
        ),
        "9ee26e22920c591d3f11da1019da085a67b8cfedcd3ef02a7a6fb23963e69952"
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
    let assignments = two_assignments()?;
    let core = framed(0x01, &[&e1, &e2])?;
    assert_eq!(
        core.len(),
        1 + 2 * (4 + CHAIN_ENTRY_HEADER_LEN + 4 + 2 * RECORD_SIG_LEN)
    );
    let bytes = with_tail(0x01, &[&e1, &e2], &assignments)?;
    assert_eq!(bytes.len(), core.len() + 4 + 2 * HOST_ASSIGNMENT_LEN);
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
    let reversed = vec![assignments[1].clone(), assignments[0].clone()];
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
    let r = receipt_body(2)?;
    let assignments = two_assignments()?;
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
            two_assignments()?.to_vec(),
        )?,
        Evidence::Drop(DropEvidence::new(
            receipt_body(2)?,
            entry.clone(),
            b"submission".to_vec(),
            two_assignments()?.to_vec(),
        )?),
        Evidence::Observation(ObservationEvidence::new(entry.clone(), b"item".to_vec())?),
        Evidence::Founding(FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: b"si".to_vec(),
            se: entry,
            bh: bh()?,
            condition: FoundingCondition::FoundingRegion,
        })?),
        Evidence::Founding(FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: vec![],
            se: vec![],
            bh: bh()?,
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
    let bh = bh()?;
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
    let r = receipt_body(2)?;
    let bh = bh()?;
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
    let bh = bh()?;
    let first = framed(0x04, &[b"g", b"c", b"si", &se, &bh, &empty_v])?;
    let Evidence::Founding(founding) = Evidence::decode(&first)? else {
        return Err("tag 0x04 decoded as another tag".into());
    };
    assert_eq!(
        founding.head_fields(),
        [&[FOUNDING_TAG][..], b"g", b"si", &se, &bh]
    );
    assert_eq!(founding.c(), b"c");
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
    let bh = bh()?;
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
    let r = receipt_body(2)?;
    for (tag, fields) in [
        (0x01, vec![e1.as_slice(), e2.as_slice()]),
        (0x02, vec![r.as_slice(), e2.as_slice(), b"submission"]),
    ] {
        let mut no_tail = framed(tag, &fields)?;
        assert_eq!(Evidence::decode(&no_tail), Err(EvidenceError::Truncated));
        no_tail.extend_from_slice(&[0, 0, 0]);
        assert_eq!(Evidence::decode(&no_tail), Err(EvidenceError::Truncated));
        let mut short = with_tail(tag, &fields, &two_assignments()?)?;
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
    let assignments = two_assignments()?;
    Ok([
        with_tail(0x01, &[&e1, &e2], &assignments)?,
        with_tail(0x02, &[&receipt_body(2)?, &e2, b"submission"], &assignments)?,
        framed(0x03, &[&e2, b"item"])?,
        framed(0x04, &[b"g", b"c", b"si", &e2, &bh()?, &v_bytes(&[])?])?,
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
        Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"", &bh()?, &v])?),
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
/// `r`, `e`, observation's `tag`, `e`, founding's `tag`, `g`, `si`, `se`,
/// `bh` (no `c`); an equivocation's `A` is not read, and one byte past the last
/// field, an unknown tag and no bytes are refused.
#[test]
fn evidence_head_fields_borrows_a_and_applies_the_reader_rules() -> TestResult {
    let [equivocation, drop, observation, founding] = one_of_each_tag()?;
    let e2 = chain_entry("equivocation item b", 2)?;
    let (r, bh) = (receipt_body(2)?, bh()?);
    assert_eq!(
        evidence_head_fields(&founding)?,
        EvidenceHead::Founding([&[FOUNDING_TAG][..], b"g", b"si", &e2[..], &bh[..]])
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

/// Assignments out of operator order, or of one operator out of `host_key_id`
/// order, are refused when read; a repeated pair is refused read and built;
/// the constructors sort.
#[test]
fn assignments_out_of_order_rejected() -> TestResult {
    let (e1, e2) = (
        chain_entry("equivocation item a", 2)?,
        chain_entry("equivocation item b", 2)?,
    );
    let r = receipt_body(2)?;
    let [low, high] = two_assignments()?;
    let keys = [assignment(3, 0x76)?, assignment(3, 0x77)?];
    for (tag, fields) in [
        (0x01, vec![e1.as_slice(), e2.as_slice()]),
        (0x02, vec![r.as_slice(), e2.as_slice(), b"submission"]),
    ] {
        for (tail_of, expected) in [
            (
                vec![high.clone(), low.clone()],
                EvidenceError::AssignmentsOutOfOrder,
            ),
            (
                vec![keys[1].clone(), keys[0].clone()],
                EvidenceError::AssignmentsOutOfOrder,
            ),
            (
                vec![low.clone(), low.clone()],
                EvidenceError::RepeatedAssignment,
            ),
        ] {
            assert_eq!(
                Evidence::decode(&with_tail(tag, &fields, &tail_of)?),
                Err(expected),
                "tag {tag:#04x}"
            );
        }
        assert!(Evidence::decode(&with_tail(tag, &fields, &keys)?).is_ok());
    }
    assert_eq!(
        Evidence::equivocation(e1.clone(), e2.clone(), vec![low.clone(), low.clone()]),
        Err(EvidenceError::RepeatedAssignment)
    );
    assert_eq!(
        DropEvidence::new(
            r,
            e2.clone(),
            b"submission".to_vec(),
            vec![low.clone(), low.clone()]
        ),
        Err(EvidenceError::RepeatedAssignment)
    );
    let Evidence::Equivocation(sorted) =
        Evidence::equivocation(e1, e2, vec![high.clone(), low.clone()])?
    else {
        return Err("built another tag".into());
    };
    assert_eq!(sorted.assignments().as_slice(), &[low, high]);
    Ok(())
}

/// A tail of 2 × `MAX_OPERATORS` + 1 is refused before any assignment is
/// read, and an assignment whose signature field's `BE16(len)` exceeds
/// 4,730 is refused.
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
        .collect::<TestResult<_>>()?;
    assert_eq!(
        Evidence::equivocation(e1.clone(), e2.clone(), too_many),
        Err(EvidenceError::TooManyAssignments)
    );
    let mut malformed = with_tail(0x01, &[&e1, &e2], &[assignment(1, 0x74)?])?;
    let field_at = malformed.len() - HOST_ASSIGNMENT_LEN + 32 + 8 + 32 + 32 + 32;
    malformed[field_at..field_at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(Evidence::decode(&malformed), Err(EvidenceError::Assignment));
    Ok(())
}

/// A `bh` with 9 record signatures is refused read and built, before any
/// signature byte is read; `MAX_OPERATORS` (8) reads; a `bh` that is no
/// hash form is refused.
#[test]
fn bh_over_max_operators_rejected() -> TestResult {
    let se = chain_entry("equivocation item b", 2)?;
    let founding = |bh: &[u8]| framed(0x04, &[b"g", b"c", b"si", &se, bh, &[0, 0, 0, 0]]);
    let mut count_only = bh_with(0)?;
    count_only.truncate(crate::context::BASELINE_HASH_FORM_HEAD_LEN);
    count_only.extend_from_slice(&9u32.to_be_bytes());
    for over in [bh_with(9)?, count_only] {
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
    assert!(Evidence::decode(&founding(&bh_with(8)?)?).is_ok());
    let mut eight_fields = bh_with(0)?;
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
    let r = receipt_body(2)?;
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
    let mut short = receipt_body(2)?;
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

/// Chain entries, a receipt and a `bh` of 7 and 8 record signatures
/// round-trip in each tag; 9 is refused before any signature byte is read.
#[test]
fn record_sigs_over_max_operators_rejected() -> TestResult {
    let operators: Vec<u8> = (1..=9).collect();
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
            with_tail(0x02, &[&receipt_body(2)?, &a, b"s"], &[])?,
            with_tail(0x02, &[&receipt_body(k)?, &good, b"s"], &[])?,
            framed(0x03, &[&a, b"i"])?,
            framed(0x04, &[b"g", b"c", b"si", &a, &bh()?, &[0, 0, 0, 0]])?,
            framed(
                0x04,
                &[b"g", b"c", b"si", &good, &bh_with(k)?, &[0, 0, 0, 0]],
            )?,
        ])
    };
    for k in [7, 8] {
        for valid in evidences(k)? {
            assert_eq!(
                Evidence::decode(&valid)?.encode()?,
                valid,
                "k {k}, tag {:#04x}",
                valid[0]
            );
        }
    }
    for over in evidences(9)? {
        assert_eq!(
            Evidence::decode(&over),
            Err(EvidenceError::TooManySignatures),
            "tag {:#04x}",
            over[0]
        );
    }
    Ok(())
}

/// `MAX_OPERATORS` (8) operators, as `[1; 32]` to `[8; 32]`.
fn max_operators() -> Vec<u8> {
    (1..=u8::try_from(crate::context::genesis::MAX_OPERATORS).unwrap_or(u8::MAX)).collect()
}

/// `2 × MAX_OPERATORS` assignments, each operator under two host keys, in
/// ascending (operator, `host_key_id`) order.
fn max_assignments() -> TestResult<Vec<HostAssignment>> {
    let mut out = Vec::new();
    for operator in max_operators() {
        out.push(assignment(operator, 0x74)?);
        out.push(assignment(operator, 0x75)?);
    }
    assert_eq!(out.len(), MAX_PROOF_ASSIGNMENTS);
    Ok(out)
}

/// PQ-015, `09-security-model.md` §9.9.3 step 1: the largest equivocation,
/// two entries of `MAX_OPERATORS` record signatures each (38,732 bytes)
/// and 16 assignments, encodes in 1 + 2 × (4 + 38,732) + 4 + 16 × 4,868 =
/// 155,365 bytes and posts as `0x00 ‖ R` under the evidence seal, the
/// single form.
#[test]
fn equivocation_at_max_operators_is_155365_bytes_and_posts_single() -> TestResult {
    let operators = max_operators();
    let a = entry_with("equivocation item b", 8, &operators)?;
    let b = entry_with("equivocation item a", 8, &operators)?;
    assert_eq!((a.len(), b.len()), (38_732, 38_732));
    let Evidence::Equivocation(equivocation) = Evidence::equivocation(a, b, max_assignments()?)?
    else {
        return Err("built another tag".into());
    };
    let record = equivocation.encode()?;
    assert_eq!(record.len(), 155_365);
    assert_eq!(
        record.len(),
        1 + 2 * (4 + 38_732) + 4 + MAX_PROOF_ASSIGNMENTS * HOST_ASSIGNMENT_LEN
    );
    let posted = CarrierRecord::Equivocation {
        evidence: &equivocation,
        seal: &PlainSeal,
    }
    .post()?;
    let PostedRecord::Single { blob } = posted else {
        return Err("a 155,365-byte equivocation posted chunked".into());
    };
    assert_eq!(blob[0], 0x00);
    assert_eq!(&blob[1..], record.as_slice());
    assert_eq!(
        Evidence::decode(&blob[1..])?,
        Evidence::Equivocation(equivocation)
    );
    Ok(())
}

/// PQ-015, `09-security-model.md` §9.18.11 `MAX_ITEM_BYTES`: the largest
/// drop proof's parts other than `s`, a receipt and an entry of
/// `MAX_OPERATORS` record signatures (77,413 bytes with the tag and the
/// three length prefixes) and 16 assignments with their count (77,892
/// bytes), encode in 155,305 bytes; `s` adds its own length. The drop is
/// built with an empty `s`, because one of `MAX_ITEM_BYTES` would write a
/// gigabyte.
#[test]
fn drop_at_max_operators_encodes_its_fixed_part_in_155305_bytes() -> TestResult {
    let operators = max_operators();
    let r = {
        let mut body = 7u64.to_be_bytes().to_vec();
        body.extend_from_slice(&fixture("drop submission hash"));
        body.extend_from_slice(&8u32.to_be_bytes());
        for operator in &operators {
            body.extend_from_slice(&sig_bytes(*operator)?);
        }
        body
    };
    assert_eq!(r.len(), 38_668);
    let e = entry_with("equivocation item b", 8, &operators)?;
    assert_eq!(e.len(), 38_732);
    let evidence = Evidence::Drop(DropEvidence::new(r, e, Vec::new(), max_assignments()?)?);
    let bytes = evidence.encode()?;
    assert_eq!(evidence.encode_core()?.len(), 77_413);
    assert_eq!(bytes.len() - 77_413, 77_892);
    assert_eq!(bytes.len(), 155_305);
    assert_eq!(Evidence::decode(&bytes)?, evidence);
    Ok(())
}

/// The longest genesis record at `MAX_OPERATORS` operators, as the
/// §5.16.6 grammar lays it out: the 296-byte operator set; `params_hash`,
/// eight entries of a 32-byte head and a 64-byte role after its length
/// byte, `creator`, `pair_digest`, `has_predecessor` and the 136-byte
/// predecessor, `BE64(created_at_secs)` and the nonce; and eight 4,732-byte
/// signature fields. 39,201 bytes; founding evidence carries `g` opaque.
fn longest_genesis_len() -> usize {
    let operators = crate::context::genesis::MAX_OPERATORS;
    let set = 4 + 4 + operators * 32 + 32;
    let rest = 32 + operators * (32 + 1 + 64) + 32 + 32 + 1 + 136 + 8 + 32;
    set + rest + operators * scp_crypto::signature_field::SCP_SIGNATURE_BYTES
}

/// PQ-015, `09-security-model.md` §9.18.11 `MAX_CONTEXT_PARAMS_BYTES` and
/// `MAX_RECORD_HEAD_BYTES`: the largest founding evidence of the first
/// condition at `MAX_OPERATORS`, with the longest `g`, a 65,536-byte `c`,
/// the start record of 8 assignments, a start entry and a `bh` of 8 record
/// signatures each, and an empty `v`, encodes in 221,407 bytes and posts
/// single. Evidence of the second condition, which alone travels chunked,
/// carries no `si` or `se`, so its `A` (`tag`, `g`, `si`, `se`, `bh`, each
/// after its `BE32` length) with the longest `g` and a `bh` of 8 record
/// signatures is 78,182 bytes, within `MAX_RECORD_HEAD_BYTES`.
#[test]
fn founding_at_max_operators_is_221407_bytes() -> TestResult {
    use crate::context::context_record::ContextRecord;
    use crate::context::host_assignment::AssignmentList;
    let operators = max_operators();
    let g = vec![0x67; longest_genesis_len()];
    assert_eq!(g.len(), 39_201);
    let c = vec![0x63; crate::context::params::MAX_CONTEXT_PARAMS_BYTES];
    let start: Vec<HostAssignment> = operators
        .iter()
        .map(|operator| assignment(*operator, 0x74))
        .collect::<TestResult<_>>()?;
    let si = ContextRecord::Start(AssignmentList::new(start)?)
        .encode()?
        .into_vec();
    assert_eq!(si.len(), 1 + 4 + 8 * HOST_ASSIGNMENT_LEN);
    let se = entry_with("equivocation item b", 8, &operators)?;
    let bh = bh_with(8)?;
    assert_eq!((se.len(), bh.len()), (38_732, 38_960));
    let second = FoundingEvidence::new(FoundingEvidenceFields {
        g: g.clone(),
        c: c.clone(),
        si: Vec::new(),
        se: Vec::new(),
        bh: bh.clone(),
        condition: FoundingCondition::OperatorSet {
            governance_state: b"state".to_vec(),
            host_assignments: b"assignments".to_vec(),
            operator_set: b"set".to_vec(),
        },
    })?;
    let a_len: usize = second.head_fields().iter().map(|f| 4 + f.len()).sum();
    assert_eq!(a_len, 78_182);
    assert!(a_len <= crate::context::record_carrier::MAX_RECORD_HEAD_BYTES);
    let founding = FoundingEvidence::new(FoundingEvidenceFields {
        g,
        c,
        si,
        se,
        bh,
        condition: FoundingCondition::FoundingRegion,
    })?;
    let evidence = Evidence::Founding(founding);
    let bytes = evidence.encode()?;
    assert_eq!(bytes.len(), 221_407);
    let PostedRecord::Single { blob } = CarrierRecord::FoundingEvidence {
        evidence: match &evidence {
            Evidence::Founding(founding) => founding,
            _ => return Err("built another tag".into()),
        },
        seal: &PlainSeal,
    }
    .post()?
    else {
        return Err("a 221,407-byte founding evidence posted chunked".into());
    };
    assert_eq!(&blob[1..], bytes.as_slice());
    assert_eq!(Evidence::decode(&bytes)?, evidence);
    Ok(())
}

/// A chain entry at `position` with the fixture item and previous hashes
/// in Vector 101's context, signed by both assigned operators' host keys at
/// their key-state heads.
fn signed_entry(position: u64, item: &str, previous: &str) -> TestResult<Vec<u8>> {
    use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
    let genesis_hash = crate::context::test_fixtures::vector_101_genesis_hash()?;
    let mut entry = ChainEntry::new(ChainEntryFields {
        genesis_hash,
        position,
        item_hash: fixture(item),
        previous_hash: fixture(previous),
    })?;
    for (assignment, host) in assigned_signers(&genesis_hash)? {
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

/// Both assigned operators' assignments in Vector 101's context, in
/// operator order.
fn signer_tail() -> TestResult<Vec<HostAssignment>> {
    Ok(
        assigned_signers(&crate::context::test_fixtures::vector_101_genesis_hash()?)?
            .into_iter()
            .map(|(assignment, _)| assignment)
            .collect(),
    )
}

/// The equivocation built from two signed entries at position 7 and both
/// operators' assignments: `evidence_core` is its first
/// 1 + 2 × (4 + 9,764) bytes, the tail follows, and `evidence_hash` is over
/// the core alone.
#[test]
fn signed_equivocation_hash_is_over_core() -> TestResult {
    let evidence = Evidence::equivocation(
        signed_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_entry(7, "equivocation item a", "equivocation previous entry")?,
        signer_tail()?,
    )?;
    let bytes = evidence.encode()?;
    let core = evidence.encode_core()?;
    assert_eq!(
        core.len(),
        1 + 2 * (4 + CHAIN_ENTRY_HEADER_LEN + 4 + 2 * RECORD_SIG_LEN)
    );
    assert_eq!(bytes.len(), core.len() + 4 + 2 * HOST_ASSIGNMENT_LEN);
    assert_eq!(core.as_slice(), &bytes[..core.len()]);
    assert_eq!(evidence.hash()?, evidence_hash(&core));
    assert_eq!(Evidence::decode(&bytes)?, evidence);
    Ok(())
}

/// Two proofs of one act that carry different assignments for one pair
/// differ in bytes and share one `evidence_hash`.
#[test]
fn two_proofs_one_act_different_assignments_one_evidence_hash() -> TestResult {
    let genesis_hash = crate::context::test_fixtures::vector_101_genesis_hash()?;
    let (e1, e2) = (
        signed_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_entry(7, "equivocation item a", "equivocation previous entry")?,
    );
    let tail = signer_tail()?;
    let [_, second] = crate::context::test_fixtures::two_operators(0x10, 0x20)?;
    let mut resigned = tail.clone();
    let admin = resigned.get_mut(1).ok_or("two assignments")?;
    assert_eq!(admin.operator, second.operator());
    *admin = second.assignment(&genesis_hash, 1)?;
    let first = Evidence::equivocation(e1.clone(), e2.clone(), tail)?;
    let other = Evidence::equivocation(e1, e2, resigned)?;
    assert_ne!(first.encode()?, other.encode()?);
    assert_eq!(first.encode_core()?, other.encode_core()?);
    assert_eq!(first.hash()?, other.hash()?);
    Ok(())
}

/// A receipt body at `position` for `submission_hash`, signed by both
/// assigned operators.
fn signed_receipt(position: u64, submission_hash: [u8; 32]) -> TestResult<Vec<u8>> {
    use crate::context::answer::Receipt;
    use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
    let genesis_hash = crate::context::test_fixtures::vector_101_genesis_hash()?;
    let mut receipt = Receipt::for_entry(&ChainEntry::new(ChainEntryFields {
        genesis_hash,
        position,
        item_hash: submission_hash,
        previous_hash: fixture("drop previous entry"),
    })?)?;
    for (assignment, host) in assigned_signers(&genesis_hash)? {
        receipt.push_signature(RecordSig::sign_for_testing(
            &receipt,
            assignment.operator,
            &host,
            assignment.key_state_head,
        )?)?;
    }
    Ok(receipt.encode_body())
}

/// A drop proof of Vector 115's application message: its signed receipt
/// at position 10, an entry at position 10 ordering another item, and the
/// message, which reads back and whose core excludes the tail.
#[test]
fn signed_drop_proof_round_trips() -> TestResult {
    use crate::context::test_fixtures::spec_bytes;
    let s = spec_bytes("application message submission (333 bytes):")?;
    let hash: [u8; 32] =
        hex::decode(crate::context::test_fixtures::VECTOR_115_MESSAGE_SUBMISSION_HASH)?
            .try_into()
            .map_err(|_| "a hash is 32 bytes")?;
    let r = signed_receipt(10, hash)?;
    let e = signed_entry(10, "drop item", "drop previous entry")?;
    assert_eq!(e.len(), CHAIN_ENTRY_HEADER_LEN + 4 + 2 * RECORD_SIG_LEN);
    let evidence = Evidence::Drop(DropEvidence::new(
        r.clone(),
        e.clone(),
        s.clone(),
        signer_tail()?,
    )?);
    let bytes = evidence.encode()?;
    let core_len = 1 + 4 + r.len() + 4 + e.len() + 4 + s.len();
    assert_eq!(evidence.encode_core()?.len(), core_len);
    assert_eq!(bytes.len(), core_len + 4 + 2 * HOST_ASSIGNMENT_LEN);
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
    let [first, second] = signer_tail()?.try_into().map_err(|_| "two assignments")?;
    let set = OperatorSet::new(2, &[first.operator, second.operator], second.operator)?;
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

/// A signed equivocation and a signed drop pass every verifier check that
/// reads no key-event log: the equivocation's context and position, and
/// the drop's position, differing item hash, SHA-256 of `s` and `s`'s
/// kind. With no operator state the first record counts no signature,
/// which no earlier check reaches.
#[test]
fn signed_proofs_reach_the_count() -> TestResult {
    use crate::context::test_fixtures::spec_bytes;
    let hash: [u8; 32] =
        hex::decode(crate::context::test_fixtures::VECTOR_115_MESSAGE_SUBMISSION_HASH)?
            .try_into()
            .map_err(|_| "a hash is 32 bytes")?;
    let equivocation = Evidence::equivocation(
        signed_entry(7, "equivocation item b", "equivocation previous entry")?,
        signed_entry(7, "equivocation item a", "equivocation previous entry")?,
        signer_tail()?,
    )?;
    let drop = Evidence::Drop(DropEvidence::new(
        signed_receipt(10, hash)?,
        signed_entry(10, "drop item", "drop previous entry")?,
        spec_bytes("application message submission (333 bytes):")?,
        signer_tail()?,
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
