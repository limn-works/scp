//! Live acceptance tests (`05-contexts.md` §5.16.5 "Acceptance"): one test
//! per condition, and the reads of a host key's condition from its own
//! operator's key state only.

use crate::crypto::anchored_key::FreshState;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::answer::Receipt;
use crate::context::chain::{ChainEntry, ChainEntryFields, RecordSig};
use crate::context::genesis::ReaderGenesis;
use crate::context::host_assignment::{HostAssignment, VerifiedAssignment, current_assignment};
use crate::context::test_fixtures::{CarryingRecord, TestOperator, fixture, two_operators};
use crate::test_kel::{TestResult, incept, key};

/// Two operators at threshold 2 in one context.
struct Ctx {
    ops: [TestOperator; 2],
    genesis_hash: [u8; 32],
    genesis: HeldGenesis,
    set: OperatorSet,
}

fn ctx() -> TestResult<Ctx> {
    let ops = two_operators(0x10, 0x20)?;
    let genesis_hash = fixture("acceptance genesis");
    let set = OperatorSet::new(
        2,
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

impl Ctx {
    fn states(&self) -> TestResult<OperatorStates> {
        Ok(OperatorStates::new(vec![
            self.ops[0].state()?,
            self.ops[1].state()?,
        ])?)
    }

    fn assignments(&self) -> TestResult<Vec<HostAssignment>> {
        self.ops
            .iter()
            .map(|op| op.assignment(&self.genesis_hash, 1))
            .collect()
    }

    /// A receipt at position 10 of this context.
    fn receipt(&self) -> TestResult<Receipt> {
        Ok(Receipt::for_entry(&ChainEntry::new(ChainEntryFields {
            genesis_hash: self.genesis_hash,
            position: 10,
            item_hash: fixture("acceptance item"),
            previous_hash: fixture("acceptance previous"),
        })?)?)
    }

    /// Each operator's assignment in force at `position`.
    fn in_force(&self, position: u64) -> TestResult<Vec<AssignmentInForce>> {
        self.ops
            .iter()
            .map(|op| {
                Ok(AssignmentInForce::for_testing(
                    op.assignment(&self.genesis_hash, 1)?.verify_anchored(
                        &self.genesis,
                        &op.state()?,
                        SystemTime::now(),
                    )?,
                    position,
                ))
            })
            .collect()
    }

    /// Each operator's current assignment over its own one assignment.
    fn current(&self) -> TestResult<Vec<CurrentAssignment>> {
        self.ops
            .iter()
            .map(|op| {
                let state = op.state()?;
                let verified: VerifiedAssignment =
                    op.assignment(&self.genesis_hash, 1)?.accept_current(
                        ReaderGenesis::Held(&self.genesis),
                        &FreshState::check(&state, SystemTime::now())?,
                    )?;
                Ok(current_assignment(
                    ReaderGenesis::Held(&self.genesis),
                    &[verified],
                    &state,
                )?)
            })
            .collect()
    }

    /// A record carrying both operators' assignments.
    fn carrying(&self) -> TestResult<CarryingRecord> {
        Ok(CarryingRecord {
            genesis_hash: self.genesis_hash,
            assignments: self.assignments()?,
            digest: fixture("acceptance record"),
        })
    }

    /// Both operators' signatures over `record` at their heads.
    fn sigs(&self, record: &dyn SignedRecord) -> TestResult<Vec<ReceivedRecordSig>> {
        self.ops
            .iter()
            .map(|op| op.sign(record, op.id.head))
            .collect()
    }
}

/// `accept_live` of `record` under `signers` and `states`, with no last
/// accepted head.
fn accept(
    c: &Ctx,
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    signers: SignerAssignments<'_>,
    states: &OperatorStates,
) -> Result<AcceptedRecord, AcceptanceError> {
    accept_live(
        record,
        sigs,
        LiveAcceptanceInput {
            genesis: &c.genesis,
            operator_set: &c.set,
            signers,
            operator_states: states,
            now: SystemTime::now(),
            last_accepted_heads: &[],
        },
    )
}

const ONE_OF_TWO: AcceptanceError = AcceptanceError::BelowThreshold {
    counted: 1,
    threshold: 2,
};

/// L13: two distinct counted operators at threshold 2 pass, and `counted`
/// lists them in ascending order, for a record at a position and for one
/// that carries its signers' assignments.
#[test]
fn threshold_of_counted_operators_accepted() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let accepted = accept(
        &c,
        &receipt,
        &c.sigs(&receipt)?,
        SignerAssignments::InForce(&in_force),
        &states,
    )?;
    assert_eq!(
        accepted.counted(),
        &[c.ops[0].operator(), c.ops[1].operator()]
    );
    assert_eq!(accepted.record_digest(), &receipt.record_digest());
    // Each counted signature's mark binds its own signer: two marks.
    let marks = accepted.first_seen_marks();
    assert_eq!(marks.len(), 2);
    assert_ne!(marks[0], marks[1]);
    let record = c.carrying()?;
    let current = c.current()?;
    let accepted = accept(
        &c,
        &record,
        &c.sigs(&record)?,
        SignerAssignments::Current(&current),
        &states,
    )?;
    assert_eq!(accepted.counted().len(), 2);
    Ok(())
}

/// L1: assignments in force for a record that carries its signers', and
/// current assignments for a receipt, are refused.
///
/// Mutant (run, then restored): the pairing check dropped, so any kind of
/// signer assignment serves any rule.
#[test]
fn signer_assignments_of_the_other_rule_refused() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let record = c.carrying()?;
    let in_force = c.in_force(10)?;
    assert_eq!(
        accept(
            &c,
            &record,
            &c.sigs(&record)?,
            SignerAssignments::InForce(&in_force),
            &states
        ),
        Err(AcceptanceError::RuleMismatch)
    );
    let receipt = c.receipt()?;
    let current = c.current()?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            SignerAssignments::Current(&current),
            &states
        ),
        Err(AcceptanceError::RuleMismatch)
    );
    Ok(())
}

/// L2: an assignment in force at 9 for a receipt at 10, and a current
/// assignment the record does not carry.
#[test]
fn signer_assignment_of_another_position_or_not_carried_refused() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(9)?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            SignerAssignments::InForce(&in_force),
            &states
        ),
        Err(AcceptanceError::PositionMismatch)
    );
    let mut record = c.carrying()?;
    record.assignments.truncate(1);
    let current = c.current()?;
    assert_eq!(
        accept(
            &c,
            &record,
            &c.sigs(&record)?,
            SignerAssignments::Current(&current),
            &states
        ),
        Err(AcceptanceError::NotCarried)
    );
    Ok(())
}

/// L3: a record of another context than the held genesis.
#[test]
fn record_of_another_context_refused() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let record = CarryingRecord {
        genesis_hash: fixture("another genesis"),
        ..c.carrying()?
    };
    let current = c.current()?;
    assert_eq!(
        accept(
            &c,
            &record,
            &c.sigs(&record)?,
            SignerAssignments::Current(&current),
            &states
        ),
        Err(AcceptanceError::ContextMismatch)
    );
    Ok(())
}

/// L4, condition 1: a signature that does not verify is not counted.
#[test]
fn signature_that_fails_to_verify_not_counted() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[1].signature = crate::context::test_fixtures::flipped(&sigs[1].signature, 10)?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &sigs,
            SignerAssignments::InForce(&in_force),
            &states
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L5, condition 2: a signature under a host key `Current` in its
/// operator's log that its signer assignment does not name is not counted.
#[test]
fn signature_under_host_key_its_assignment_does_not_name_not_counted() -> TestResult {
    let mut c = ctx()?;
    let assignments = c.in_force(10)?;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let states = c.states()?;
    let receipt = c.receipt()?;
    let other =
        RecordSig::sign_for_testing(&receipt, c.ops[0].operator(), &key(0x1e)?, c.ops[0].id.head)?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[0] = ReceivedRecordSig::decode(&other.encode())?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &sigs,
            SignerAssignments::InForce(&assignments),
            &states
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L6, criterion 6: a record is live until the member adopts a state of
/// the signing operator's own log that lists its host key `Retired`.
#[test]
fn live_record_not_live_after_its_operators_own_mark() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    accept(
        &c,
        &receipt,
        &sigs,
        SignerAssignments::InForce(&in_force),
        &c.states()?,
    )?;
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0].id.clone().drop_host(host, KeyCondition::Retired)?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &sigs,
            SignerAssignments::InForce(&in_force),
            &c.states()?
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L7, criterion 6: identity B lists operator V's host key and marks it
/// `Compromised` in B's own log; with B's state among the member's states,
/// V's signature still counts, because only V's own state bears on it.
///
/// Mutant (run, then restored): the host-key condition read from the
/// first state that lists the key bytes.
#[test]
fn live_record_stays_live_when_stranger_marks_its_host_key() -> TestResult {
    let c = ctx()?;
    let host = c.ops[0].host;
    let stranger = incept(0x50, 0x51, 0x52)?
        .install_hosts(&[host])?
        .drop_host(host.0, KeyCondition::Compromised)?;
    let states = OperatorStates::new(vec![
        stranger.resolved()?,
        c.ops[0].state()?,
        c.ops[1].state()?,
    ])?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let accepted = accept(
        &c,
        &receipt,
        &c.sigs(&receipt)?,
        SignerAssignments::InForce(&in_force),
        &states,
    )?;
    assert_eq!(accepted.counted().len(), 2);
    Ok(())
}

/// L8, condition 3: a `key_state_head` off the operator's log is not
/// counted.
///
/// Mutant (run, then restored): condition 3 skipped, so the signature
/// counts.
#[test]
fn signature_at_head_off_the_log_not_counted() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[0] = c.ops[0].sign(&receipt, fixture("off the log"))?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &sigs,
            SignerAssignments::InForce(&in_force),
            &c.states()?
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L8, condition 3: a head below the operator's last accepted head is not
/// counted; a head at it is.
#[test]
fn signature_below_last_accepted_head_not_counted() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let old_head = c.ops[0].id.head;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let states = c.states()?;
    let last = [LastAcceptedHead {
        operator: c.ops[0].operator(),
        key_state_head: c.ops[0].id.head,
    }];
    let input = |sigs: &[ReceivedRecordSig]| {
        accept_live(
            &receipt,
            sigs,
            LiveAcceptanceInput {
                genesis: &c.genesis,
                operator_set: &c.set,
                signers: SignerAssignments::InForce(&in_force),
                operator_states: &states,
                now: SystemTime::now(),
                last_accepted_heads: &last,
            },
        )
    };
    let mut sigs = c.sigs(&receipt)?;
    assert_eq!(input(&sigs)?.counted().len(), 2);
    sigs[0] = c.ops[0].sign(&receipt, old_head)?;
    assert_eq!(input(&sigs), Err(ONE_OF_TWO));
    Ok(())
}

/// L9: a signature by an identity outside the operator set is not
/// counted, though it has a signer assignment and a state.
#[test]
fn signature_outside_operator_set_not_counted() -> TestResult {
    let c = ctx()?;
    let stranger = TestOperator::new(0x60)?;
    let states = OperatorStates::new(vec![
        c.ops[0].state()?,
        c.ops[1].state()?,
        stranger.state()?,
    ])?;
    let receipt = c.receipt()?;
    let mut in_force = c.in_force(10)?;
    in_force[1] = AssignmentInForce::for_testing(
        stranger.assignment(&c.genesis_hash, 1)?.verify_anchored(
            &c.genesis,
            &stranger.state()?,
            SystemTime::now(),
        )?,
        10,
    );
    let sigs = [
        c.ops[0].sign(&receipt, c.ops[0].id.head)?,
        stranger.sign(&receipt, stranger.id.head)?,
    ];
    assert_eq!(
        accept(
            &c,
            &receipt,
            &sigs,
            SignerAssignments::InForce(&in_force),
            &states
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L10: a signing operator the member holds no state for is not counted.
#[test]
fn signature_without_operator_state_not_counted() -> TestResult {
    let c = ctx()?;
    let states = OperatorStates::new(vec![c.ops[0].state()?])?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            SignerAssignments::InForce(&in_force),
            &states
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L11: one signature passed twice counts once.
#[test]
fn signature_passed_twice_counted_once() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sig = c.ops[0].sign(&receipt, c.ops[0].id.head)?;
    assert_eq!(
        accept(
            &c,
            &receipt,
            &[sig.clone(), sig],
            SignerAssignments::InForce(&in_force),
            &c.states()?
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// L12: two states of one identity, two signer assignments of one
/// operator, and two last heads of one operator are refused.
#[test]
fn duplicate_inputs_refused() -> TestResult {
    let c = ctx()?;
    assert_eq!(
        OperatorStates::new(vec![c.ops[0].state()?, c.ops[0].state()?]),
        Err(AcceptanceError::DuplicateOperatorState)
    );
    let receipt = c.receipt()?;
    let mut in_force = c.in_force(10)?;
    in_force[1] = in_force[0].clone();
    assert_eq!(
        accept(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            SignerAssignments::InForce(&in_force),
            &c.states()?
        ),
        Err(AcceptanceError::DuplicateSignerAssignment)
    );
    let in_force = c.in_force(10)?;
    let head = LastAcceptedHead {
        operator: c.ops[0].operator(),
        key_state_head: c.ops[0].id.head,
    };
    assert_eq!(
        accept_live(
            &receipt,
            &c.sigs(&receipt)?,
            LiveAcceptanceInput {
                genesis: &c.genesis,
                operator_set: &c.set,
                signers: SignerAssignments::InForce(&in_force),
                operator_states: &c.states()?,
                now: SystemTime::now(),
                last_accepted_heads: &[head, head],
            },
        ),
        Err(AcceptanceError::DuplicateLastHead)
    );
    Ok(())
}

/// `OperatorStates::get` returns each identity's own state and none for an
/// identity it does not hold.
#[test]
fn operator_states_keyed_by_own_identifier() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    for op in &c.ops {
        assert_eq!(
            states.get(&op.operator()).map(ResolvedState::identifier),
            Some(&op.operator())
        );
    }
    assert!(states.get(&TestOperator::new(0x60)?.operator()).is_none());
    Ok(())
}

// ---------------------------------------------------------------------------
// Log-anchored acceptance through `accept_record` (`05-contexts.md` §5.16.5
// "Acceptance", "Attribution")
// ---------------------------------------------------------------------------

/// A member's first-seen set that holds no record.
const NO_RECORDS: &FirstSeenSet = &FirstSeenSet::new();

/// The first-seen set of a member that verified each of `sigs` over
/// `record` under `states` at first sight: the mark of every signature
/// that verifies there under an uncompromised host key.
fn seen(
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    states: &OperatorStates,
) -> FirstSeenSet {
    let mut set = FirstSeenSet::new();
    for sig in sigs {
        if let Some(mark) = states
            .get(&sig.operator)
            .and_then(|state| {
                sig.verify_log_anchored(record, state, SystemTime::now())
                    .ok()
            })
            .and_then(|verified| verified.first_seen_mark())
        {
            set.record(mark);
        }
    }
    set
}

/// `accept_record`'s log-anchored arm for `record` under `in_force` and
/// `states`.
fn anchored(
    c: &Ctx,
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    in_force: &[AssignmentInForce],
    states: &OperatorStates,
    first_seen: &FirstSeenSet,
) -> Result<AcceptedRecord, AcceptanceError> {
    accept_record(
        record,
        sigs,
        Acceptance::LogAnchored(AnchoredAcceptanceInput {
            now: SystemTime::now(),
            genesis: &c.genesis,
            operator_set: &c.set,
            in_force,
            operator_states: states,
            first_seen,
        }),
    )
}

/// Both signatures counted, and `counted` in ascending operator order.
fn both_counted(c: &Ctx, accepted: &AcceptedRecord) {
    assert_eq!(
        accepted.counted(),
        &[c.ops[0].operator(), c.ops[1].operator()]
    );
}

#[test]
fn anchored_below_threshold_refused() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    let states = c.states()?;
    both_counted(
        &c,
        &anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS)?,
    );
    assert_eq!(
        anchored(&c, &receipt, &sigs[..1], &in_force, &states, NO_RECORDS),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

#[test]
fn anchored_signature_passed_twice_counts_once() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    assert_eq!(
        anchored(
            &c,
            &receipt,
            &[sigs[0].clone(), sigs[0].clone()],
            &in_force,
            &c.states()?,
            NO_RECORDS
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// A third operator with a state, an assignment in force and a valid
/// signature is not in the operator set and is not counted.
#[test]
fn anchored_operator_outside_set_not_counted() -> TestResult {
    let c = ctx()?;
    let third = TestOperator::new(0x40)?;
    let receipt = c.receipt()?;
    let mut in_force = c.in_force(10)?;
    in_force.push(AssignmentInForce::for_testing(
        third.assignment(&c.genesis_hash, 1)?.verify_anchored(
            &c.genesis,
            &third.state()?,
            SystemTime::now(),
        )?,
        10,
    ));
    let states = OperatorStates::new(vec![c.ops[0].state()?, c.ops[1].state()?, third.state()?])?;
    let sigs = [
        c.ops[0].sign(&receipt, c.ops[0].id.head)?,
        third.sign(&receipt, third.id.head)?,
    ];
    assert_eq!(
        anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

#[test]
fn anchored_head_not_on_log_not_counted() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[1] = c.ops[1].sign(&receipt, fixture("a head on no log"))?;
    assert_eq!(
        anchored(&c, &receipt, &sigs, &in_force, &c.states()?, NO_RECORDS),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// A host key installed after the head a signature names is not `Current`
/// there; the same signature at the installing head counts.
#[test]
fn anchored_host_key_not_current_at_head_not_counted() -> TestResult {
    let mut c = ctx()?;
    let before = c.ops[0].id.head;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    c.ops[0].host = (0x1e, 0x1f);
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let states = c.states()?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[0] = c.ops[0].sign(&receipt, before)?;
    assert_eq!(
        anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS),
        Err(ONE_OF_TWO)
    );
    sigs[0] = c.ops[0].sign(&receipt, c.ops[0].id.head)?;
    both_counted(
        &c,
        &anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS)?,
    );
    Ok(())
}

/// A signature under the operator's `#active` key, named as the host key
/// of its assignment in force, is not counted: the key holds no host role.
#[test]
fn anchored_active_key_as_host_key_not_counted() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let mut in_force = c.in_force(10)?;
    let mut assignment = c.ops[0].assignment(&c.genesis_hash, 1)?;
    assignment.host_key_id = crate::test_kel::key_id(c.ops[0].active)?;
    in_force[0] = AssignmentInForce::for_testing(
        crate::context::host_assignment::AnchoredAssignment::unverified_for_testing(
            assignment,
            c.genesis_hash,
        ),
        10,
    );
    let mut sigs = c.sigs(&receipt)?;
    sigs[0] = ReceivedRecordSig::decode(
        &RecordSig::sign_for_testing(
            &receipt,
            c.ops[0].operator(),
            &key(c.ops[0].active)?,
            c.ops[0].id.head,
        )?
        .encode(),
    )?;
    assert_eq!(
        anchored(
            &c,
            &receipt,
            &sigs,
            &in_force,
            &c.states()?,
            &seen(&receipt, &sigs, &c.states()?)
        ),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// A host key `Current` at the signature's head that the operator's
/// assignment in force does not name is not counted.
#[test]
fn anchored_host_key_not_named_by_in_force_assignment_not_counted() -> TestResult {
    let mut c = ctx()?;
    let in_force = c.in_force(10)?;
    c.ops[0].id = c.ops[0].id.clone().install_hosts(&[(0x1e, 0x1f)])?;
    let receipt = c.receipt()?;
    let mut sigs = c.sigs(&receipt)?;
    sigs[0] = ReceivedRecordSig::decode(
        &RecordSig::sign_for_testing(&receipt, c.ops[0].operator(), &key(0x1e)?, c.ops[0].id.head)?
            .encode(),
    )?;
    assert_eq!(
        anchored(&c, &receipt, &sigs, &in_force, &c.states()?, NO_RECORDS),
        Err(ONE_OF_TWO)
    );
    Ok(())
}

/// The signing host key rotated out `Superseded` after the signature: the
/// log-anchored check reads the key at the signature's head and counts it.
#[test]
fn anchored_counts_after_later_host_key_rotation() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    let old = c.ops[0].host.0;
    c.ops[0].id = c.ops[0].id.clone().rotate_host(old, 0x1e, 0x1f)?;
    both_counted(
        &c,
        &anchored(&c, &receipt, &sigs, &in_force, &c.states()?, NO_RECORDS)?,
    );
    Ok(())
}

/// The signing host key marked `Compromised` after the signature counts
/// only for a member that holds its first-seen record of that signature,
/// the mark its own acceptance before the mark returned. A first-seen
/// record of the other operator's signature on the same record admits no
/// signature appended under the compromised key, whose `record_digest`
/// the appended signature leaves unchanged.
#[test]
fn anchored_compromised_host_key_counts_only_first_seen() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    let before = c.states()?;
    let accepted = anchored(&c, &receipt, &sigs, &in_force, &before, NO_RECORDS)?;
    let mut both = FirstSeenSet::new();
    for mark in accepted.first_seen_marks() {
        both.record(*mark);
    }
    assert_eq!(both.len(), 2);
    let second_only = seen(&receipt, &sigs[1..], &before);
    assert_eq!(second_only.len(), 1);
    let host = c.ops[0].host.0;
    c.ops[0].id = c.ops[0]
        .id
        .clone()
        .drop_host(host, KeyCondition::Compromised)?;
    let states = c.states()?;
    for first_seen in [NO_RECORDS, &second_only] {
        assert_eq!(
            anchored(&c, &receipt, &sigs, &in_force, &states, first_seen),
            Err(ONE_OF_TWO)
        );
    }
    let accepted = anchored(&c, &receipt, &sigs, &in_force, &states, &both)?;
    both_counted(&c, &accepted);
    // The compromised key's signature earns no new mark.
    assert_eq!(accepted.first_seen_marks().len(), 1);
    Ok(())
}

/// The operator's `#active` key rotated after its assignment voids the
/// assignment for a current reader, and the assignment stays in force.
#[test]
fn anchored_void_assignment_stays_in_force() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    c.ops[0].id = c.ops[0].id.clone().rotate(0x1d)?;
    let states = c.states()?;
    let state = states.get(&c.ops[0].operator()).ok_or("no state")?;
    assert!(
        crate::context::host_assignment::void_cause(in_force[0].assignment(), state)?.is_some()
    );
    both_counted(
        &c,
        &anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS)?,
    );
    Ok(())
}

/// A record of another context, and an assignment in force of another
/// context, are refused.
#[test]
fn anchored_other_context_refused() -> TestResult {
    let c = ctx()?;
    let states = c.states()?;
    let in_force = c.in_force(10)?;
    let other = Receipt::for_entry(&ChainEntry::new(ChainEntryFields {
        genesis_hash: fixture("another genesis"),
        position: 10,
        item_hash: fixture("acceptance item"),
        previous_hash: fixture("acceptance previous"),
    })?)?;
    assert_eq!(
        anchored(&c, &other, &c.sigs(&other)?, &in_force, &states, NO_RECORDS),
        Err(AcceptanceError::ContextMismatch)
    );
    let other_genesis = fixture("another genesis");
    let mut foreign = c.in_force(10)?;
    foreign[1] = AssignmentInForce::for_testing(
        c.ops[1].assignment(&other_genesis, 1)?.verify_anchored(
            &HeldGenesis::for_testing(other_genesis),
            &c.ops[1].state()?,
            SystemTime::now(),
        )?,
        10,
    );
    let receipt = c.receipt()?;
    assert_eq!(
        anchored(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            &foreign,
            &states,
            NO_RECORDS
        ),
        Err(AcceptanceError::ContextMismatch)
    );
    Ok(())
}

#[test]
fn anchored_position_mismatch_refused() -> TestResult {
    let c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(9)?;
    assert_eq!(
        anchored(
            &c,
            &receipt,
            &c.sigs(&receipt)?,
            &in_force,
            &c.states()?,
            NO_RECORDS
        ),
        Err(AcceptanceError::PositionMismatch)
    );
    Ok(())
}

/// A record that carries its signers' assignments takes no log-anchored
/// check at a position.
#[test]
fn anchored_carried_rule_refused() -> TestResult {
    let c = ctx()?;
    let record = c.carrying()?;
    let in_force = c.in_force(10)?;
    assert_eq!(
        anchored(
            &c,
            &record,
            &c.sigs(&record)?,
            &in_force,
            &c.states()?,
            &seen(&record, &c.sigs(&record)?, &c.states()?)
        ),
        Err(AcceptanceError::RuleMismatch)
    );
    Ok(())
}

/// A host key superseded after signing: the `Live` arm refuses it and
/// returns exactly `accept_live`'s result, and the `LogAnchored` arm
/// accepts it.
#[test]
fn live_arm_calls_accept_live() -> TestResult {
    let mut c = ctx()?;
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    let old = c.ops[0].host.0;
    c.ops[0].id = c.ops[0].id.clone().rotate_host(old, 0x1e, 0x1f)?;
    let states = c.states()?;
    let live = LiveAcceptanceInput {
        genesis: &c.genesis,
        operator_set: &c.set,
        signers: SignerAssignments::InForce(&in_force),
        operator_states: &states,
        now: SystemTime::now(),
        last_accepted_heads: &[],
    };
    let through_record = accept_record(&receipt, &sigs, Acceptance::Live(live));
    assert_eq!(through_record, Err(ONE_OF_TWO));
    assert_eq!(through_record, accept_live(&receipt, &sigs, live));
    both_counted(
        &c,
        &anchored(&c, &receipt, &sigs, &in_force, &states, NO_RECORDS)?,
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1: live acceptance reads a host key
/// `Current` only from an operator state fresh at the verifier's time. At
/// the instant one operator's state is exactly
/// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` old and the other's was
/// resolved then, the stale operator's signature counts for nothing and no
/// first-seen mark is minted for it: at threshold 2 the record is refused
/// with no mark at all, and at threshold 1 it passes with the fresh
/// operator's mark alone.
#[test]
fn live_acceptance_mints_no_mark_under_a_stale_state() -> TestResult {
    let c = ctx()?;
    let at = SystemTime::now();
    let (_, past) = crate::test_kel::freshness_edges(at);
    let receipt = c.receipt()?;
    let in_force = c.in_force(10)?;
    let sigs = c.sigs(&receipt)?;
    let live = |set: &OperatorSet, states: &OperatorStates, now| {
        accept_live(
            &receipt,
            &sigs,
            LiveAcceptanceInput {
                genesis: &c.genesis,
                operator_set: set,
                signers: SignerAssignments::InForce(&in_force),
                operator_states: states,
                now,
                last_accepted_heads: &[],
            },
        )
    };
    let both_fresh = OperatorStates::new(vec![
        c.ops[0].id.resolved_at(past)?,
        c.ops[1].id.resolved_at(past)?,
    ])?;
    let fresh_marks = live(&c.set, &both_fresh, past)?.first_seen_marks().to_vec();
    assert_eq!(fresh_marks.len(), 2);
    let one_stale = OperatorStates::new(vec![
        c.ops[0].id.resolved_at(past)?,
        c.ops[1].id.resolved_at(at)?,
    ])?;
    assert_eq!(live(&c.set, &one_stale, past).err(), Some(ONE_OF_TWO));
    let one_of = OperatorSet::new(
        1,
        &[c.ops[0].operator(), c.ops[1].operator()],
        c.ops[0].operator(),
    )?;
    let accepted = live(&one_of, &one_stale, past)?;
    assert_eq!(accepted.counted(), &[c.ops[0].operator()]);
    assert_eq!(accepted.first_seen_marks(), &fresh_marks[..1]);
    Ok(())
}
