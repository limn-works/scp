//! Live acceptance tests (`05-contexts.md` §5.16.5 "Acceptance"): one test
//! per condition, and the reads of a host key's condition from its own
//! operator's key state only.

use scp_did::KeyCondition;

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
                    op.assignment(&self.genesis_hash, 1)?
                        .verify_anchored(&self.genesis, &op.state()?)?,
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
                let verified: VerifiedAssignment = op
                    .assignment(&self.genesis_hash, 1)?
                    .accept_current(ReaderGenesis::Held(&self.genesis), &state)?;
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
    sigs[1].signature[10] ^= 0x01;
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
        RecordSig::sign_for_testing(&receipt, c.ops[0].operator(), &key(0x1e), c.ops[0].id.head)?;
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
        stranger
            .assignment(&c.genesis_hash, 1)?
            .verify_anchored(&c.genesis, &stranger.state()?)?,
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
            &[sig, sig],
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
    in_force[1] = in_force[0];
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
