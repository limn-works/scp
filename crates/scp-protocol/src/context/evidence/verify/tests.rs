//! Evidence verification tests (`09-security-model.md` §9.9.3): the two
//! proofs, the assignment each counted signature needs, the `Compromised`
//! tests, the thresholds, and founding evidence's checks.
//!
//! Operators are `test_kel` identities whose heads are on their logs, so
//! every signature verifies through the log-anchored path. Spec 25 Vectors
//! 101, 109 and 113 sign under fixture heads that no log holds, so no test
//! here verifies them; Vector 109's `evidence_hash` is checked over its
//! bytes in the codec tests.

use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::answer::Receipt;
use crate::context::baseline::{BaselineFields, BaselineHashForm};
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::evidence::{DropEvidence, FoundingEvidenceFields};
use crate::context::first_seen::FirstSeenSet;
use crate::context::founding_region::{FoundingRegionInput, founding_region_fields};
use crate::context::submission::SubmissionKind;
use crate::context::test_fixtures::{TestOperator, fixture, signed_genesis, two_operators};
use crate::test_kel::{TestResult, key};

/// A member's first-seen set that holds no record.
const NO_RECORDS: &FirstSeenSet = &FirstSeenSet::new();

/// Records in `set` the first-seen mark of each of `sigs` over `record`
/// that verifies under `states` and whose host key is uncompromised there,
/// as a member does that verifies the record at first sight.
fn record_first_seen(
    set: &mut FirstSeenSet,
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    states: &OperatorStates,
) -> TestResult {
    for sig in sigs {
        let state = states.get(&sig.operator).ok_or("no state for a signer")?;
        if let Some(mark) = sig
            .verify_log_anchored(record, state, SystemTime::now())?
            .first_seen_mark()
        {
            set.record(mark);
        }
    }
    Ok(())
}

/// The first-seen set of a member that verified, under `states`, every
/// signature of the proof's records that `seen` selects, in the order
/// e1, e2 or receipt, entry.
fn first_seen_of(
    evidence: &Evidence,
    states: &OperatorStates,
    seen: [bool; 2],
) -> TestResult<FirstSeenSet> {
    let mut set = FirstSeenSet::new();
    match evidence {
        Evidence::Equivocation(equivocation) => {
            for (bytes, take) in [equivocation.e1(), equivocation.e2()].into_iter().zip(seen) {
                let entry = read_chain_entry(bytes)?;
                if take {
                    record_first_seen(&mut set, &entry, entry.signatures(), states)?;
                }
            }
        }
        Evidence::Drop(drop) => {
            let entry = read_chain_entry(drop.e())?;
            let receipt = read_receipt(entry.fields().genesis_hash, drop.r())?;
            if seen[0] {
                record_first_seen(&mut set, &receipt, receipt.signatures(), states)?;
            }
            if seen[1] {
                record_first_seen(&mut set, &entry, entry.signatures(), states)?;
            }
        }
        _ => return Err("a proof has two records".into()),
    }
    Ok(set)
}

/// Two operators at threshold 2 in one context.
struct Ctx {
    ops: [TestOperator; 2],
    genesis_hash: [u8; 32],
    genesis: HeldGenesis,
    set: OperatorSet,
}

fn ctx() -> TestResult<Ctx> {
    ctx_at(2)
}

/// [`ctx`] at operator threshold `threshold`.
fn ctx_at(threshold: u32) -> TestResult<Ctx> {
    let ops = two_operators(0x10, 0x20)?;
    let genesis_hash = fixture("evidence genesis");
    let set = OperatorSet::new(
        threshold,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    Ok(Ctx {
        ops,
        genesis_hash,
        genesis: HeldGenesis::for_testing(genesis_hash),
        set,
    })
}

/// A record signature of `op` under its host key `host` at its head.
fn sig_of(record: &dyn SignedRecord, op: &TestOperator, host: u8) -> TestResult<RecordSig> {
    RecordSig::sign_for_testing(record, op.operator(), &key(host)?, op.id.head)
}

impl Ctx {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// Both operators' assignments of their first host pair.
    fn assignments(&self) -> TestResult<Vec<HostAssignment>> {
        self.ops
            .iter()
            .map(|op| op.assignment(&self.genesis_hash, 0))
            .collect()
    }

    /// A chain entry at `position` whose item hash is the fixture `label`,
    /// signed by each `(operator index, host seed)` of `signers`.
    fn entry(&self, label: &str, position: u64, signers: &[(usize, u8)]) -> TestResult<Vec<u8>> {
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position,
            item_hash: fixture(label),
            previous_hash: fixture("evidence previous"),
        })?;
        for (index, host) in signers {
            let sig = sig_of(&entry, &self.ops[*index], *host)?;
            entry.push_signature(sig)?;
        }
        Ok(entry.encode())
    }

    /// Both operators under their first host keys.
    fn both(&self) -> [(usize, u8); 2] {
        [(0, self.ops[0].host.0), (1, self.ops[1].host.0)]
    }

    /// A receipt at `position` naming `submission_hash`, signed by each of
    /// `signers`.
    fn receipt(
        &self,
        position: u64,
        submission_hash: [u8; 32],
        signers: &[(usize, u8)],
    ) -> TestResult<Vec<u8>> {
        let mut receipt = Receipt::for_entry(&ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position,
            item_hash: submission_hash,
            previous_hash: fixture("evidence previous"),
        })?)?;
        for (index, host) in signers {
            let sig = sig_of(&receipt, &self.ops[*index], *host)?;
            receipt.push_signature(sig)?;
        }
        Ok(receipt.encode_body())
    }

    /// A submission of `kind` to this context from the first operator.
    fn submission(&self, kind: SubmissionKind, side: Vec<u8>) -> TestResult<Vec<u8>> {
        Ok(Submission {
            kind,
            genesis_hash: self.genesis_hash,
            sender: self.ops[0].operator(),
            leaf_index: 1,
            sender_seq: 7,
            side,
            mls: b"evidence mls".to_vec(),
        }
        .encode()?
        .as_slice()
        .to_vec())
    }

    /// An equivocation at position 9 signed by both operators, carrying
    /// both assignments.
    fn equivocation(&self) -> TestResult<Evidence> {
        Ok(Evidence::equivocation(
            self.entry("equivocation a", 9, &self.both())?,
            self.entry("equivocation b", 9, &self.both())?,
            self.assignments()?,
        )?)
    }

    /// A drop of `s` at position 9: a receipt naming `named`, and an entry
    /// ordering the fixture "drop item", each signed by both operators.
    fn drop_of(&self, s: Vec<u8>, named: [u8; 32]) -> TestResult<Evidence> {
        Ok(Evidence::Drop(DropEvidence::new(
            self.receipt(9, named, &self.both())?,
            self.entry("drop item", 9, &self.both())?,
            s,
            self.assignments()?,
        )?))
    }

    /// A drop of an application message, named by its own hash.
    fn drop_proof(&self) -> TestResult<Evidence> {
        let s = self.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
        let hash: [u8; 32] = Sha256::digest(&s).into();
        self.drop_of(s, hash)
    }

    fn check<'a>(
        &'a self,
        states: &'a OperatorStates,
        first_seen: &'a FirstSeenSet,
    ) -> EvidenceCheck<'a> {
        EvidenceCheck {
            now: SystemTime::now(),
            genesis: &self.genesis,
            operator_set: &self.set,
            operator_states: states,
            first_seen,
            pair: PairCheck::NotAPair,
        }
    }

    fn verify(&self, evidence: &Evidence) -> Result<VerifiedEvidence, Box<dyn std::error::Error>> {
        let states = self.states()?;
        Ok(evidence.verify(self.check(&states, NO_RECORDS))?)
    }

    fn both_named(&self) -> Vec<Identifier> {
        vec![self.ops[0].operator(), self.ops[1].operator()]
    }
}

/// An equivocation and a drop signed by both operators verify and name
/// both, with the `evidence_hash` of their `evidence_core`.
#[test]
fn equivocation_and_drop_proof_name_both() -> TestResult {
    let c = ctx()?;
    for evidence in [c.equivocation()?, c.drop_proof()?] {
        let verified = c.verify(&evidence)?;
        assert_eq!(verified.named(), c.both_named().as_slice());
        assert_eq!(verified.tag(), evidence.tag());
        assert_eq!(verified.genesis_hash(), &c.genesis_hash);
        assert_eq!(verified.evidence_hash(), &evidence.hash()?);
    }
    Ok(())
}

/// A drop whose entry orders the very item its receipt names proves
/// nothing.
#[test]
fn drop_proof_rejects_matching_item_hash() -> TestResult {
    let c = ctx()?;
    let s = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let evidence = Evidence::Drop(DropEvidence::new(
        c.receipt(9, fixture("drop item"), &c.both())?,
        c.entry("drop item", 9, &c.both())?,
        s,
        c.assignments()?,
    )?);
    assert!(matches!(
        verify_error(&c, &evidence)?,
        EvidenceVerifyError::ItemMatchesReceipt
    ));
    Ok(())
}

/// The kind error of verifying `evidence`, or the other result.
fn verify_error(c: &Ctx, evidence: &Evidence) -> TestResult<EvidenceVerifyError> {
    let states = c.states()?;
    match evidence.verify(c.check(&states, NO_RECORDS)) {
        Ok(_) => Err("the evidence verified".into()),
        Err(error) => Ok(error),
    }
}

/// A re-seat request gets no receipt of its own, so a drop carrying one is
/// refused.
#[test]
fn drop_proof_rejects_kind_0x04_submission() -> TestResult {
    let c = ctx()?;
    let s = c.submission(SubmissionKind::ReseatRequest, b"reseat".to_vec())?;
    let hash: [u8; 32] = Sha256::digest(&s).into();
    assert!(matches!(
        verify_error(&c, &c.drop_of(s, hash)?)?,
        EvidenceVerifyError::SubmissionKind
    ));
    Ok(())
}

/// A resubmission wrapper is no member submission of kind 0x01 to 0x03.
#[test]
fn drop_proof_rejects_kind_0x05_wrapper() -> TestResult {
    let c = ctx()?;
    let inner = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let wrapper = c.submission(SubmissionKind::Resubmission, inner)?;
    let hash: [u8; 32] = Sha256::digest(&wrapper).into();
    assert!(matches!(
        verify_error(&c, &c.drop_of(wrapper, hash)?)?,
        EvidenceVerifyError::SubmissionKind
    ));
    Ok(())
}

/// A receipt for a resubmission names its inner submission's hash: the
/// drop that carries the inner submission verifies, and one that carries
/// the wrapper is refused, since the receipt names no hash of it.
#[test]
fn drop_proof_from_resubmission_receipt_carries_inner_submission() -> TestResult {
    let c = ctx()?;
    let inner = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let inner_hash: [u8; 32] = Sha256::digest(&inner).into();
    let wrapper = c.submission(SubmissionKind::Resubmission, inner.clone())?;
    assert_eq!(
        c.verify(&c.drop_of(inner, inner_hash)?)?.named(),
        c.both_named().as_slice()
    );
    assert!(matches!(
        verify_error(&c, &c.drop_of(wrapper, inner_hash)?)?,
        EvidenceVerifyError::SubmissionHashMismatch
    ));
    let other = c.submission(SubmissionKind::Governance, Vec::new())?;
    assert!(matches!(
        verify_error(&c, &c.drop_of(other, inner_hash)?)?,
        EvidenceVerifyError::SubmissionHashMismatch
    ));
    Ok(())
}

/// A receipt and an entry at two positions are no drop.
#[test]
fn drop_proof_rejects_another_position() -> TestResult {
    let c = ctx()?;
    let s = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let hash: [u8; 32] = Sha256::digest(&s).into();
    let evidence = Evidence::Drop(DropEvidence::new(
        c.receipt(8, hash, &c.both())?,
        c.entry("drop item", 9, &c.both())?,
        s,
        c.assignments()?,
    )?);
    assert!(matches!(
        verify_error(&c, &evidence)?,
        EvidenceVerifyError::PositionMismatch
    ));
    Ok(())
}

/// Two entries at two positions are no equivocation, and entries of
/// another context are refused.
#[test]
fn equivocation_rejects_other_positions() -> TestResult {
    let c = ctx()?;
    let evidence = Evidence::equivocation(
        c.entry("equivocation a", 9, &c.both())?,
        c.entry("equivocation b", 10, &c.both())?,
        c.assignments()?,
    )?;
    assert!(matches!(
        verify_error(&c, &evidence)?,
        EvidenceVerifyError::PositionsDiffer
    ));
    let mut other = ctx()?;
    other.genesis = HeldGenesis::for_testing(fixture("another genesis"));
    assert!(matches!(
        verify_error(&other, &c.equivocation()?)?,
        EvidenceVerifyError::ContextMismatch
    ));
    assert!(matches!(
        verify_error(&other, &c.drop_proof()?)?,
        EvidenceVerifyError::ContextMismatch
    ));
    Ok(())
}

/// An observation proves nothing to another member.
#[test]
fn observation_is_not_verifiable() -> TestResult {
    let c = ctx()?;
    let evidence = Evidence::Observation(super::super::ObservationEvidence::new(
        c.entry("observed", 9, &c.both())?,
        b"item".to_vec(),
    )?);
    assert!(matches!(
        verify_error(&c, &evidence)?,
        EvidenceVerifyError::ObservationNotVerifiable
    ));
    Ok(())
}

const ONE_OF_TWO_E1: (EvidenceRecord, u32, u32) = (EvidenceRecord::E1, 1, 2);

/// `(record, counted, threshold)` of a threshold refusal.
fn below(error: &EvidenceVerifyError) -> Option<(EvidenceRecord, u32, u32)> {
    match error {
        EvidenceVerifyError::BelowThreshold {
            record,
            counted,
            threshold,
        } => Some((*record, *counted, *threshold)),
        _ => None,
    }
}

/// A proof that carries no assignment for one signing pair leaves that
/// signature uncounted, and the record falls below the threshold.
#[test]
fn proof_without_assignment_for_signing_pair_refused() -> TestResult {
    let c = ctx()?;
    let evidence = Evidence::equivocation(
        c.entry("equivocation a", 9, &c.both())?,
        c.entry("equivocation b", 9, &c.both())?,
        vec![c.ops[0].assignment(&c.genesis_hash, 0)?],
    )?;
    assert_eq!(below(&verify_error(&c, &evidence)?), Some(ONE_OF_TWO_E1));
    Ok(())
}

/// The equivocation of [`Ctx::equivocation`] with the second operator's
/// assignment replaced by `assignment`.
fn with_second(c: &Ctx, assignment: HostAssignment) -> TestResult<Evidence> {
    Ok(Evidence::equivocation(
        c.entry("equivocation a", 9, &c.both())?,
        c.entry("equivocation b", 9, &c.both())?,
        vec![c.ops[0].assignment(&c.genesis_hash, 0)?, assignment],
    )?)
}

fn unused_of(error: &EvidenceVerifyError) -> Option<Identifier> {
    match error {
        EvidenceVerifyError::UnusedAssignment { operator } => Some(*operator),
        _ => None,
    }
}

fn not_verified_of(error: &EvidenceVerifyError) -> Option<Identifier> {
    match error {
        EvidenceVerifyError::AssignmentNotVerified { operator } => Some(*operator),
        _ => None,
    }
}

/// The record digests of a proof's two records, as a member that holds
/// both first-seen names them.
fn record_digests(evidence: &Evidence) -> TestResult<Vec<[u8; 32]>> {
    Ok(match evidence {
        Evidence::Equivocation(equivocation) => vec![
            read_chain_entry(equivocation.e1())?.record_digest(),
            read_chain_entry(equivocation.e2())?.record_digest(),
        ],
        Evidence::Drop(drop) => {
            let entry = read_chain_entry(drop.e())?;
            vec![
                read_receipt(entry.fields().genesis_hash, drop.r())?.record_digest(),
                entry.record_digest(),
            ]
        }
        _ => return Err("a proof has two records".into()),
    })
}

/// An assignment signed by a key other than the `#active` its operator's
/// log lists at its head counts no signature, and is refused as not
/// verifying, at threshold 1 so the other operator's signatures carry each
/// record past the threshold check.
#[test]
fn proof_assignment_not_under_active_refused() -> TestResult {
    let c = ctx_at(1)?;
    let mut assignment = c.ops[1].assignment(&c.genesis_hash, 0)?;
    assignment.signature = crate::context::test_fixtures::sign_active(
        c.ops[1].host.0,
        &assignment.signed_preimage(&c.genesis_hash),
    )?;
    assert_eq!(
        not_verified_of(&verify_error(&c, &with_second(&c, assignment)?)?),
        Some(c.ops[1].operator())
    );
    Ok(())
}

/// An assignment naming a host key other than the one that signed counts
/// no signature: it verifies, so it is refused as unused, at threshold 1.
#[test]
fn proof_assignment_naming_other_host_key_refused() -> TestResult {
    let mut c = ctx_at(1)?;
    c.ops[1].id = c.ops[1].id.clone().install_hosts(&[(0x2e, 0x2f)])?;
    let mut second = c.ops[1].clone();
    second.host = (0x2e, 0x2f);
    let evidence = with_second(&c, second.assignment(&c.genesis_hash, 0)?)?;
    assert_eq!(
        unused_of(&verify_error(&c, &evidence)?),
        Some(c.ops[1].operator())
    );
    Ok(())
}

/// A valid assignment for a pair that signed nothing in the proof, beside
/// the pairs that did, is refused.
#[test]
fn proof_unused_assignment_refused() -> TestResult {
    let mut c = ctx()?;
    c.ops[1].id = c.ops[1].id.clone().install_hosts(&[(0x2e, 0x2f)])?;
    let mut second = c.ops[1].clone();
    second.host = (0x2e, 0x2f);
    let mut assignments = c.assignments()?;
    assignments.push(second.assignment(&c.genesis_hash, 0)?);
    let evidence = Evidence::equivocation(
        c.entry("equivocation a", 9, &c.both())?,
        c.entry("equivocation b", 9, &c.both())?,
        assignments,
    )?;
    assert_eq!(
        unused_of(&verify_error(&c, &evidence)?),
        Some(c.ops[1].operator())
    );
    Ok(())
}

/// The bytes of `evidence` with its tail replaced by `assignments` in the
/// order given.
fn retailed(evidence: &Evidence, assignments: &[HostAssignment]) -> TestResult<Vec<u8>> {
    let mut bytes = evidence.encode_core()?;
    bytes.extend_from_slice(&u32::try_from(assignments.len())?.to_be_bytes());
    for assignment in assignments {
        bytes.extend_from_slice(&assignment.encode());
    }
    Ok(bytes)
}

/// A proof that carries one pair's assignment twice is refused by the
/// reader, and the constructors refuse to build one.
#[test]
fn proof_repeated_assignment_refused() -> TestResult {
    let c = ctx()?;
    let evidence = c.equivocation()?;
    let first = c.ops[0].assignment(&c.genesis_hash, 0)?;
    let resigned = c.ops[0].assignment(&c.genesis_hash, 1)?;
    for repeated in [[first.clone(), first.clone()], [first, resigned]] {
        let mut tail = repeated.to_vec();
        tail.push(c.ops[1].assignment(&c.genesis_hash, 0)?);
        assert_eq!(
            Evidence::decode(&retailed(&evidence, &tail)?),
            Err(EvidenceError::RepeatedAssignment)
        );
        let Evidence::Equivocation(equivocation) = &evidence else {
            return Err("built another tag".into());
        };
        assert_eq!(
            Evidence::equivocation(equivocation.e1().to_vec(), equivocation.e2().to_vec(), tail),
            Err(EvidenceError::RepeatedAssignment)
        );
    }
    Ok(())
}

/// A proof whose assignments are out of ascending operator order is
/// refused by the reader.
#[test]
fn proof_assignments_out_of_order_refused() -> TestResult {
    let c = ctx()?;
    let evidence = c.drop_proof()?;
    // The proof's own tail: composite signing is randomized, so assignments
    // signed again would carry other signatures.
    let Evidence::Drop(drop) = &evidence else {
        return Err("built another tag".into());
    };
    let mut tail = drop.assignments().as_slice().to_vec();
    assert!(tail.len() >= 2, "the tail has an order to break");
    tail.reverse();
    assert_eq!(
        Evidence::decode(&retailed(&evidence, &tail)?),
        Err(EvidenceError::AssignmentsOutOfOrder)
    );
    tail.reverse();
    assert_eq!(Evidence::decode(&retailed(&evidence, &tail)?)?, evidence);
    Ok(())
}

/// An assignment signed over another context's `genesis_hash` counts no
/// signature of this context's proof and is refused as not verifying.
#[test]
fn proof_assignment_of_other_context_refused() -> TestResult {
    let c = ctx_at(1)?;
    let assignment = c.ops[1].assignment(&fixture("another genesis"), 0)?;
    assert_eq!(
        not_verified_of(&verify_error(&c, &with_second(&c, assignment)?)?),
        Some(c.ops[1].operator())
    );
    Ok(())
}

/// An operator whose two records carry its signatures under two host keys,
/// with both pairs' assignments, counts once on each record and is named.
#[test]
fn operator_signing_under_two_host_keys_counted_on_each_record() -> TestResult {
    let mut c = ctx()?;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let mut second = c.ops[0].clone();
    second.host = (0x1e, 0x1f);
    let first_host = c.ops[0].host.0;
    let mut assignments = c.assignments()?;
    assignments.push(second.assignment(&c.genesis_hash, 0)?);
    let evidence = Evidence::equivocation(
        c.entry(
            "equivocation a",
            9,
            &[(0, first_host), (1, c.ops[1].host.0)],
        )?,
        c.entry("equivocation b", 9, &[(0, 0x1e), (1, c.ops[1].host.0)])?,
        assignments,
    )?;
    let Evidence::Equivocation(equivocation) = &evidence else {
        return Err("built another tag".into());
    };
    assert_eq!(equivocation.assignments().as_slice().len(), 3);
    assert_eq!(c.verify(&evidence)?.named(), c.both_named().as_slice());
    Ok(())
}

/// An assignment whose `#active` key the operator's log later marks
/// `Compromised` still verifies at its head, so the proof verifies and
/// names both.
#[test]
fn proof_assignment_under_later_compromised_active_verifies() -> TestResult {
    let mut c = ctx()?;
    let evidence = c.equivocation()?;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .rotate_dropping(0x1a, KeyCondition::Compromised)?;
    assert_eq!(c.verify(&evidence)?.named(), c.both_named().as_slice());
    Ok(())
}

/// A signing host key the operator's log marks `Compromised` counts toward
/// the threshold and names no operator outside first-seen; with the
/// member's first-seen records of its signatures, made by verifying them
/// before the mark, it names its operator.
#[test]
fn proof_signing_host_key_compromised_names_no_operator() -> TestResult {
    let mut c = ctx()?;
    let proofs = [c.equivocation()?, c.drop_proof()?];
    let before = c.states()?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    for evidence in &proofs {
        let outside = evidence.verify(c.check(&states, NO_RECORDS))?;
        assert_eq!(outside.named(), [c.ops[1].operator()].as_slice());
        let seen = first_seen_of(evidence, &before, [true, true])?;
        assert_eq!(seen.len(), 4);
        let inside = evidence.verify(c.check(&states, &seen))?;
        assert_eq!(inside.named(), c.both_named().as_slice());
    }
    Ok(())
}

/// The marks a verification returns are the first-seen record a member
/// keeps: one per counted signature, and after the first operator's host
/// key is marked `Compromised` they name it again; a founding evidence's
/// marks also hold each signature of `g`.
#[test]
fn verified_evidence_marks_are_the_members_first_seen_record() -> TestResult {
    let mut c = ctx()?;
    let proofs = [c.equivocation()?, c.drop_proof()?];
    let before = c.states()?;
    let seen: Vec<FirstSeenSet> = proofs
        .iter()
        .map(|evidence| -> TestResult<FirstSeenSet> {
            let verified = evidence.verify(c.check(&before, NO_RECORDS))?;
            assert_eq!(verified.first_seen_marks().len(), 4);
            let mut set = FirstSeenSet::new();
            for mark in verified.first_seen_marks() {
                set.record(*mark);
            }
            Ok(set)
        })
        .collect::<TestResult<_>>()?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    for (evidence, seen) in proofs.iter().zip(&seen) {
        let verified = evidence.verify(c.check(&states, seen))?;
        assert_eq!(verified.named(), c.both_named().as_slice());
        // The compromised host key's signatures earn no new mark.
        assert_eq!(verified.first_seen_marks().len(), 2);
    }
    let f = founding(1)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    let verified = f.verify(&f.first(f.bh(2, &off, &[0, 1])?)?)??;
    // Two of `g`, two of `se` and two of `bh`.
    assert_eq!(verified.first_seen_marks().len(), 6);
    Ok(())
}

/// Each record signature of a proof is read under the member's first-seen
/// record of that signature alone: with the first operator's host key
/// marked `Compromised`, a member that first saw only one record's
/// signatures attributes on that record only, so the operator is named on
/// neither proof; having seen both, it is named.
#[test]
fn proof_records_read_under_their_own_first_seen_standing() -> TestResult {
    let mut c = ctx()?;
    let proofs = [c.equivocation()?, c.drop_proof()?];
    let before = c.states()?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    for evidence in &proofs {
        for seen in [[true, false], [false, true]] {
            let only = first_seen_of(evidence, &before, seen)?;
            let verified = evidence.verify(c.check(&states, &only))?;
            assert_eq!(verified.named(), [c.ops[1].operator()].as_slice());
        }
        let both = first_seen_of(evidence, &before, [true, true])?;
        let verified = evidence.verify(c.check(&states, &both))?;
        assert_eq!(verified.named(), c.both_named().as_slice());
    }
    Ok(())
}

/// First-seen belongs to a signature, never to its record
/// (`09-security-model.md` §9.7.1): a member first saw an equivocation's
/// and a drop's two records carrying the second operator's signature only.
/// A holder of the first operator's host key, which its log then marks
/// `Compromised`, appends that operator's signature to each record, which
/// leaves every `record_digest` unchanged. The appended signatures count
/// toward the threshold and name no one, and the second operator's
/// first-seen signatures still name it.
#[test]
fn proof_signature_appended_to_first_seen_records_names_no_operator() -> TestResult {
    let mut c = ctx()?;
    let s = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let hash: [u8; 32] = Sha256::digest(&s).into();
    let one = [(1, c.ops[1].host.0)];
    let cases = [
        (
            Evidence::equivocation(
                c.entry("equivocation a", 9, &one)?,
                c.entry("equivocation b", 9, &one)?,
                c.assignments()?,
            )?,
            c.equivocation()?,
        ),
        (
            Evidence::Drop(DropEvidence::new(
                c.receipt(9, hash, &one)?,
                c.entry("drop item", 9, &one)?,
                s.clone(),
                c.assignments()?,
            )?),
            c.drop_of(s, hash)?,
        ),
    ];
    let before = c.states()?;
    let seen: Vec<FirstSeenSet> = cases
        .iter()
        .map(|(first, _)| first_seen_of(first, &before, [true, true]))
        .collect::<TestResult<_>>()?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    for ((first, appended), seen) in cases.iter().zip(&seen) {
        assert_eq!(seen.len(), 2);
        assert_eq!(record_digests(first)?, record_digests(appended)?);
        let verified = appended.verify(c.check(&states, seen))?;
        assert_eq!(verified.named(), [c.ops[1].operator()].as_slice());
    }
    Ok(())
}

/// A proof keeps verifying and counting toward re-founding after a later
/// `Compromised` mark of a signer's host key, and omits that operator from
/// the operators it names.
#[test]
fn proof_survives_later_compromise_mark() -> TestResult {
    let mut c = ctx()?;
    let evidence = c.equivocation()?;
    let before = c.verify(&evidence)?;
    assert_eq!(before.named(), c.both_named().as_slice());
    let host = c.ops[1].host.0;
    c.ops[1].id = c.ops[1]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let after = c.verify(&evidence)?;
    assert_eq!(after.evidence_hash(), before.evidence_hash());
    assert_eq!(after.named(), [c.ops[0].operator()].as_slice());
    Ok(())
}

/// Each of the four proof records signed by one operator of two is
/// refused at threshold 2, naming that record.
#[test]
fn proof_with_threshold_minus_one_signatures_rejected() -> TestResult {
    let c = ctx()?;
    let one = [(0, c.ops[0].host.0)];
    let s = c.submission(SubmissionKind::ApplicationMessage, Vec::new())?;
    let hash: [u8; 32] = Sha256::digest(&s).into();
    // An entry's digest excludes its signatures, so the label alone decides
    // which entry is `e1`.
    let digest = |label: &str| -> TestResult<[u8; 32]> {
        Ok(read_chain_entry(&c.entry(label, 9, &[])?)?.entry_digest())
    };
    let (low, high) = if digest("equivocation a")? < digest("equivocation b")? {
        ("equivocation a", "equivocation b")
    } else {
        ("equivocation b", "equivocation a")
    };
    let cases = [
        (
            Evidence::equivocation(
                c.entry(low, 9, &one)?,
                c.entry(high, 9, &c.both())?,
                c.assignments()?,
            )?,
            EvidenceRecord::E1,
        ),
        (
            Evidence::equivocation(
                c.entry(low, 9, &c.both())?,
                c.entry(high, 9, &one)?,
                c.assignments()?,
            )?,
            EvidenceRecord::E2,
        ),
        (
            Evidence::Drop(DropEvidence::new(
                c.receipt(9, hash, &one)?,
                c.entry("drop item", 9, &c.both())?,
                s.clone(),
                c.assignments()?,
            )?),
            EvidenceRecord::Receipt,
        ),
        (
            Evidence::Drop(DropEvidence::new(
                c.receipt(9, hash, &c.both())?,
                c.entry("drop item", 9, &one)?,
                s,
                c.assignments()?,
            )?),
            EvidenceRecord::Entry,
        ),
    ];
    for (evidence, record) in &cases {
        assert_eq!(
            below(&verify_error(&c, evidence)?),
            Some((*record, 1, 2)),
            "{record:?}"
        );
    }
    Ok(())
}

/// A founded context of two operators at `threshold`: its genesis record,
/// start record and start entry, and the founding region's fields.
struct Founding {
    ops: [TestOperator; 2],
    genesis: GenesisRecord,
    genesis_hash: [u8; 32],
    held: HeldGenesis,
    start: AssignmentList,
    si: Vec<u8>,
    fields: BaselineFields,
}

fn founding(threshold: u32) -> TestResult<Founding> {
    let ops = two_operators(0x30, 0x40)?;
    let genesis = signed_genesis(&ops, threshold, |_| {})?;
    let genesis_hash = genesis.genesis_hash();
    let start = AssignmentList::new(
        ops.iter()
            .map(|op| op.assignment(&genesis_hash, 0))
            .collect::<TestResult<Vec<_>>>()?,
    )?;
    let si = ContextRecord::Start(start.clone())
        .encode()?
        .as_slice()
        .to_vec();
    let states = OperatorStates::new(vec![ops[0].state()?, ops[1].state()?])?;
    let fields = founding_region_fields(FoundingRegionInput {
        genesis: &genesis,
        start: &start,
        operator_states: &states,
    })?;
    Ok(Founding {
        ops,
        genesis,
        genesis_hash,
        held: HeldGenesis::for_testing(genesis_hash),
        start,
        si,
        fields,
    })
}

impl Founding {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    /// The chain entry at `position` ordering `si`, after position 0's
    /// entry, signed by the operators at `signers` under their host keys.
    fn se(&self, si: &[u8], position: u64, signers: &[usize]) -> TestResult<Vec<u8>> {
        let entry_0 = ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position: 0,
            item_hash: self.genesis_hash,
            previous_hash: ENTRY0_PREVIOUS,
        }
        .entry_digest();
        let mut entry = ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position,
            item_hash: item_hash(
                &self.genesis_hash,
                ChainItem::Context {
                    kind: ItemKind::ContextRecord,
                    item: ItemBytes::new(si)?,
                },
            )?,
            previous_hash: entry_0,
        })?;
        for index in signers {
            let op = &self.ops[*index];
            entry.push_signature(sig_of(&entry, op, op.host.0)?)?;
        }
        Ok(entry.encode())
    }

    /// A hash form at `p_add` of `hashes`, signed by the operators at
    /// `signers` under their host keys.
    fn bh(&self, p_add: u64, hashes: &[[u8; 32]; 9], signers: &[usize]) -> TestResult<Vec<u8>> {
        let entry_digest = fixture("founding entry digest 2");
        let record = BaselineHashForm::from_parts(p_add, entry_digest, *hashes, Vec::new())?
            .record(self.genesis_hash);
        let sigs = signers
            .iter()
            .map(|index| {
                let op = &self.ops[*index];
                Ok(ReceivedRecordSig::decode(
                    &sig_of(&record, op, op.host.0)?.encode(),
                )?)
            })
            .collect::<TestResult<Vec<_>>>()?;
        Ok(BaselineHashForm::from_parts(p_add, entry_digest, *hashes, sigs)?.encode())
    }

    /// First-condition evidence over `bh`, with the start record signed by
    /// both operators.
    fn first(&self, bh: Vec<u8>) -> TestResult<Evidence> {
        self.evidence(
            self.si.clone(),
            self.se(&self.si, 1, &[0, 1])?,
            bh,
            FoundingCondition::FoundingRegion,
        )
    }

    fn evidence(
        &self,
        si: Vec<u8>,
        se: Vec<u8>,
        bh: Vec<u8>,
        condition: FoundingCondition,
    ) -> TestResult<Evidence> {
        Ok(Evidence::Founding(FoundingEvidence::new(
            FoundingEvidenceFields {
                g: self.genesis.encode().to_vec(),
                c: self.genesis.params().c().to_vec(),
                si,
                se,
                bh,
                condition,
            },
        )?))
    }

    fn verify_under(
        &self,
        evidence: &Evidence,
        held: &HeldGenesis,
        states: &OperatorStates,
    ) -> Result<VerifiedEvidence, EvidenceVerifyError> {
        self.verify_seen(evidence, held, states, NO_RECORDS)
    }

    fn verify_seen(
        &self,
        evidence: &Evidence,
        held: &HeldGenesis,
        states: &OperatorStates,
        first_seen: &FirstSeenSet,
    ) -> Result<VerifiedEvidence, EvidenceVerifyError> {
        evidence.verify(EvidenceCheck {
            now: SystemTime::now(),
            genesis: held,
            operator_set: self.genesis.operator_set(),
            operator_states: states,
            first_seen,
            pair: PairCheck::NotAPair,
        })
    }

    fn verify(
        &self,
        evidence: &Evidence,
    ) -> TestResult<Result<VerifiedEvidence, EvidenceVerifyError>> {
        Ok(self.verify_under(evidence, &self.held, &self.states()?))
    }

    fn both_named(&self) -> Vec<Identifier> {
        vec![self.ops[0].operator(), self.ops[1].operator()]
    }

    /// The nine position-2 field hashes, computed field by field here rather
    /// than by `founding_region_fields`: `g`'s bytes, the governance state
    /// [`region_fields`](crate::context::founding_region::region_fields)
    /// derives (Vector 122 pins it) over key positions read here from each
    /// operator's genesis head, the genesis policies' JSON, the ceiling's
    /// colon names in byte order, `null`, those key positions, `[]`, the
    /// start assignments and the genesis operator set.
    fn independent_hashes(&self) -> TestResult<[[u8; 32]; 9]> {
        use crate::context::key_positions::{FoundingPosition, founding_positions_form};
        let positions = self
            .ops
            .iter()
            .map(|op| {
                Ok(FoundingPosition {
                    identifier: op.operator(),
                    head: scp_event_log::payload::HeadPair {
                        seq: op.state()?.head_sequence(),
                        event_digest: op.id.head,
                    },
                    recovered_at: None,
                })
            })
            .collect::<TestResult<Vec<_>>>()?;
        let params = self.genesis.params().params();
        let mut ceiling: Vec<String> = params
            .ceiling
            .iter()
            .map(|capability| capability.name().into_owned())
            .collect();
        ceiling.sort();
        let region =
            crate::context::founding_region::region_fields(&self.genesis, &self.start, &positions)?;
        let fields: [Vec<u8>; 9] = [
            self.genesis.encode().to_vec(),
            region.governance_state.as_bytes().to_vec(),
            crate::jcs::to_vec(&params.governance, crate::jcs::IntegerBound::Safe)?,
            serde_json::to_vec(&ceiling)?,
            b"null".to_vec(),
            founding_positions_form(&positions)
                .map_err(|(field, value)| format!("{field:?} {value}"))?,
            b"[]".to_vec(),
            self.start.encode(),
            self.genesis.operator_set().encode(),
        ];
        Ok(fields.map(|field| Sha256::digest(&field).into()))
    }

    /// The honest field hashes with `index` replaced by the hash of `bytes`.
    fn hashes_with(&self, replaced: &[(usize, &[u8])]) -> [[u8; 32]; 9] {
        let mut hashes = self.fields.field_hashes();
        for (index, bytes) in replaced {
            hashes[*index] = Sha256::digest(bytes).into();
        }
        hashes
    }
}

/// A position-2 baseline whose `governance_policy` hash differs from the
/// founding region's proves misconduct and names both signers; the honest
/// baseline proves nothing, and neither does an off-shape baseline at
/// another `p_add`.
#[test]
fn founding_off_shape_names_both_and_honest_proves_nothing() -> TestResult {
    let f = founding(1)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    let verified = f.verify(&f.first(f.bh(2, &off, &[0, 1])?)?)??;
    assert_eq!(verified.named(), f.both_named().as_slice());
    assert_eq!(verified.tag(), EvidenceTag::FoundingContradiction);
    let honest = f.independent_hashes()?;
    assert_eq!(honest, f.fields.field_hashes());
    assert!(matches!(
        f.verify(&f.first(f.bh(2, &honest, &[0, 1])?)?)?,
        Err(EvidenceVerifyError::NoContradiction)
    ));
    assert!(matches!(
        f.verify(&f.first(f.bh(3, &off, &[0, 1])?)?)?,
        Err(EvidenceVerifyError::NoContradiction)
    ));
    Ok(())
}

/// The three second-condition fields of a baseline whose `operator_set`
/// lists `extra` beside the genesis operators.
fn second_condition(f: &Founding, extra: &[Identifier]) -> TestResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let mut operators = vec![f.ops[0].operator(), f.ops[1].operator()];
    operators.extend_from_slice(extra);
    operators.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok((
        f.fields.governance_state.as_bytes().to_vec(),
        f.start.encode(),
        OperatorSet::new(1, &operators, f.ops[0].operator())?.encode(),
    ))
}

fn operator_set_condition(fields: &(Vec<u8>, Vec<u8>, Vec<u8>)) -> FoundingCondition {
    FoundingCondition::OperatorSet {
        governance_state: fields.0.clone(),
        host_assignments: fields.1.clone(),
        operator_set: fields.2.clone(),
    }
}

/// An `operator_set` listing an identity its `governance_state` lists as
/// no member proves misconduct with `si` and `se` empty, `bh` signed under
/// `v`'s `host_assignments`; one listing members only proves nothing.
#[test]
fn founding_operator_set_with_a_non_member_names_both() -> TestResult {
    let f = founding(1)?;
    let stranger = TestOperator::new(0x50)?.operator();
    for (extra, contradicts) in [(vec![stranger], true), (Vec::new(), false)] {
        let v = second_condition(&f, &extra)?;
        let hashes = f.hashes_with(&[(1, &v.0), (7, &v.1), (8, &v.2)]);
        let evidence = f.evidence(
            Vec::new(),
            Vec::new(),
            f.bh(5, &hashes, &[0, 1])?,
            operator_set_condition(&v),
        )?;
        match f.verify(&evidence)? {
            Ok(verified) if contradicts => {
                assert_eq!(verified.named(), f.both_named().as_slice());
            }
            Err(EvidenceVerifyError::NoContradiction) if !contradicts => {}
            other => return Err(format!("unexpected result {other:?}").into()),
        }
    }
    Ok(())
}

/// Each `v` field's hash is checked over the bytes received before it is
/// decoded: a field-8 value `OperatorSet` refuses, whose hash `bh` holds,
/// passes the hash check and is then refused as malformed; a field-8 value
/// whose hash `bh` does not hold is refused at the hash check.
#[test]
fn founding_v_fields_hashed_as_received() -> TestResult {
    let f = founding(1)?;
    let mut v = second_condition(&f, &[])?;
    let honest_8 = v.2.clone();
    v.2 = b"no operator set".to_vec();
    let signed_8 = f.hashes_with(&[(1, &v.0), (7, &v.1), (8, &v.2)]);
    let evidence = f.evidence(
        Vec::new(),
        Vec::new(),
        f.bh(5, &signed_8, &[0, 1])?,
        operator_set_condition(&v),
    )?;
    assert!(matches!(
        f.verify(&evidence)?,
        Err(EvidenceVerifyError::MalformedField(8))
    ));
    let other_8 = f.hashes_with(&[(1, &v.0), (7, &v.1), (8, &honest_8)]);
    let evidence = f.evidence(
        Vec::new(),
        Vec::new(),
        f.bh(5, &other_8, &[0, 1])?,
        operator_set_condition(&v),
    )?;
    assert!(matches!(
        f.verify(&evidence)?,
        Err(EvidenceVerifyError::FieldHashMismatch(8))
    ));
    Ok(())
}

/// A `bh` with one signature of two at genesis threshold 2 is refused, as
/// is a start entry with one.
#[test]
fn founding_bh_threshold_minus_one_rejected() -> TestResult {
    let f = founding(2)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    assert!(matches!(
        f.verify(&f.first(f.bh(2, &off, &[0])?)?)?,
        Err(EvidenceVerifyError::BelowThreshold {
            record: EvidenceRecord::Baseline,
            counted: 1,
            threshold: 2
        })
    ));
    let evidence = f.evidence(
        f.si.clone(),
        f.se(&f.si, 1, &[1])?,
        f.bh(2, &off, &[0, 1])?,
        FoundingCondition::FoundingRegion,
    )?;
    assert!(matches!(
        f.verify(&evidence)?,
        Err(EvidenceVerifyError::BelowThreshold {
            record: EvidenceRecord::StartEntry,
            counted: 1,
            threshold: 2
        })
    ));
    assert_eq!(
        f.verify(&f.first(f.bh(2, &off, &[0, 1])?)?)??.named(),
        f.both_named().as_slice()
    );
    Ok(())
}

/// One refusal per check of `c`, `bh`'s field 0 and the start record, each
/// on evidence that otherwise proves misconduct.
#[test]
fn founding_checks_refuse_in_order() -> TestResult {
    let f = founding(1)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    let bh = f.bh(2, &off, &[0, 1])?;
    let se = f.se(&f.si, 1, &[0, 1])?;
    let with =
        |g: Vec<u8>, c: Vec<u8>, si: Vec<u8>, se: Vec<u8>, bh: Vec<u8>| -> TestResult<Evidence> {
            Ok(Evidence::Founding(FoundingEvidence::new(
                FoundingEvidenceFields {
                    g,
                    c,
                    si,
                    se,
                    bh,
                    condition: FoundingCondition::FoundingRegion,
                },
            )?))
        };
    let g = f.genesis.encode().to_vec();
    let c = f.genesis.params().c().to_vec();

    let not_json = with(
        g.clone(),
        b"not json".to_vec(),
        f.si.clone(),
        se.clone(),
        bh.clone(),
    )?;
    assert!(matches!(
        f.verify(&not_json)?,
        Err(EvidenceVerifyError::Params)
    ));

    let other_c = signed_genesis(&f.ops, 1, |params| {
        params.ttl = Some(std::time::Duration::from_secs(60));
    })?;
    let other_params = with(
        g.clone(),
        other_c.params().c().to_vec(),
        f.si.clone(),
        se,
        bh.clone(),
    )?;
    assert!(matches!(
        f.verify(&other_params)?,
        Err(EvidenceVerifyError::ParamsHash)
    ));

    let mut wrong_0 = off;
    wrong_0[0] = fixture("not the genesis record");
    let wrong_g = f.first(f.bh(2, &wrong_0, &[0, 1])?)?;
    assert!(matches!(
        f.verify(&wrong_g)?,
        Err(EvidenceVerifyError::GenesisFieldHash)
    ));

    let at_2 = with(
        g.clone(),
        c.clone(),
        f.si.clone(),
        f.se(&f.si, 2, &[0, 1])?,
        bh.clone(),
    )?;
    assert!(matches!(
        f.verify(&at_2)?,
        Err(EvidenceVerifyError::StartEntry)
    ));

    let host_change = ContextRecord::HostChange(f.ops[0].assignment(&f.genesis_hash, 1)?)
        .encode()?
        .as_slice()
        .to_vec();
    let not_start = with(
        g.clone(),
        c.clone(),
        host_change.clone(),
        f.se(&host_change, 1, &[0, 1])?,
        bh.clone(),
    )?;
    assert!(matches!(
        f.verify(&not_start)?,
        Err(EvidenceVerifyError::StartItem)
    ));

    let foreign = AssignmentList::new(vec![
        f.ops[0].assignment(&f.genesis_hash, 0)?,
        f.ops[1].assignment(&fixture("another genesis"), 0)?,
    ])?;
    let foreign_si = ContextRecord::Start(foreign).encode()?.as_slice().to_vec();
    let bad_start = with(g, c, foreign_si.clone(), f.se(&foreign_si, 1, &[0, 1])?, bh)?;
    assert!(matches!(
        f.verify(&bad_start)?,
        Err(EvidenceVerifyError::StartAssignment { operator }) if operator == f.ops[1].operator()
    ));
    Ok(())
}

/// The checks of `g` against the member's held context and the operators'
/// logs, each on evidence that otherwise proves misconduct.
#[test]
fn founding_genesis_checks_refuse() -> TestResult {
    let f = founding(1)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    let bh = f.bh(2, &off, &[0, 1])?;
    let honest = f.first(bh)?;
    let elsewhere = HeldGenesis::for_testing(fixture("another genesis"));
    assert!(matches!(
        f.verify_under(&honest, &elsewhere, &f.states()?),
        Err(EvidenceVerifyError::ContextMismatch)
    ));

    let one_state = OperatorStates::new(vec![f.ops[0].state()?])?;
    assert!(matches!(
        f.verify_under(&honest, &f.held, &one_state),
        Err(EvidenceVerifyError::MissingState { operator }) if operator == f.ops[1].operator()
    ));

    let mut compromised = f.ops.clone();
    compromised[0].id = compromised[0]
        .id
        .clone()
        .rotate_dropping(0x3a, KeyCondition::Compromised)?;
    let states = OperatorStates::new(vec![compromised[0].state()?, compromised[1].state()?])?;
    assert!(matches!(
        f.verify_under(&honest, &f.held, &states),
        Err(EvidenceVerifyError::Genesis(_))
    ));
    // A member that verified `g`'s signatures at first sight, before the
    // mark, still reads `g` as passing check 4, so the evidence verifies
    // and names both.
    let before = [f.ops[0].state()?, f.ops[1].state()?];
    let mut seen_g = FirstSeenSet::new();
    for mark in f
        .genesis
        .clone()
        .verify(GenesisCheck {
            now: SystemTime::now(),
            operator_states: &before,
            first_seen: NO_RECORDS,
            pair: PairCheck::NotAPair,
        })?
        .first_seen_marks()
    {
        seen_g.record(*mark);
    }
    assert_eq!(seen_g.len(), 2);
    assert_eq!(
        f.verify_seen(&honest, &f.held, &states, &seen_g)?.named(),
        f.both_named().as_slice()
    );

    Ok(())
}

/// A member first saw a misconduct baseline signed by the second operator
/// only. A holder of the first operator's host key, which its log then
/// marks `Compromised`, appends that operator's signature, which leaves
/// the `baseline_digest` unchanged: the appended signature names no one,
/// and the second operator's first-seen signature still names it. A member
/// that first saw both signatures names both.
#[test]
fn founding_signature_appended_to_first_seen_baseline_names_no_operator() -> TestResult {
    let f = founding(1)?;
    let off = f.hashes_with(&[(2, b"{}")]);
    let before = f.states()?;
    let seen_of = |signers: &[usize]| -> TestResult<FirstSeenSet> {
        let bh = read_baseline_hash(&f.bh(2, &off, signers)?)?;
        let mut set = FirstSeenSet::new();
        record_first_seen(
            &mut set,
            &bh.record(f.genesis_hash),
            bh.signatures(),
            &before,
        )?;
        Ok(set)
    };
    let (second_only, both) = (seen_of(&[1])?, seen_of(&[0, 1])?);
    assert_eq!((second_only.len(), both.len()), (1, 2));
    let evidence = f.first(f.bh(2, &off, &[0, 1])?)?;
    let mut ops = f.ops.clone();
    let host = ops[0].host.0;
    ops[0].id = ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = OperatorStates::new(vec![ops[0].state()?, ops[1].state()?])?;
    assert_eq!(
        f.verify_seen(&evidence, &f.held, &states, &second_only)?
            .named(),
        [f.ops[1].operator()].as_slice()
    );
    assert_eq!(
        f.verify_seen(&evidence, &f.held, &states, &both)?.named(),
        f.both_named().as_slice()
    );
    Ok(())
}
