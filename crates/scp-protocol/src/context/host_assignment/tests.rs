//! Host assignment tests (`05-contexts.md` §5.16.5 "Host assignment").

use crate::crypto::anchored_key::FreshState;
use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;
use std::time::SystemTime;

use super::*;
use crate::context::test_fixtures::{
    VECTOR_111_ADMIN_ASSIGNMENT, VECTOR_111_ADMIN_DIGEST, VECTOR_111_MEMBER_ASSIGNMENT,
    VECTOR_111_MEMBER_DIGEST, high_s, vector_101_genesis_hash,
};
use crate::test_kel::{Identity, TestResult, host_point, incept, key, point};
use scp_kel::ResolvedState;

/// The `genesis_hash` of the context the assignments below are for.
const GENESIS: [u8; 32] = [0x6a; 32];

/// The operator's root, `#active` and committed next key seeds.
const ROOT: u8 = 0x31;
const ACTIVE: u8 = 0x32;
const NEXT: u8 = 0x33;
/// Two host pairs, as (host key seed, host wrapping key seed).
const HOST_A: (u8, u8) = (0x34, 0x35);
const HOST_B: (u8, u8) = (0x36, 0x37);
/// The `#active` key a rotation installs.
const ROTATED: u8 = 0x38;

fn genesis() -> HeldGenesis {
    HeldGenesis::for_testing(GENESIS)
}

/// An operator with `HOST_A` and `HOST_B` installed at sequence 1.
fn operator() -> TestResult<Identity> {
    incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST_A, HOST_B])
}

/// An assignment for `id`'s operator naming the pair `host` at `head`,
/// signed by `key(signer)`.
fn signed(
    id: &Identity,
    signer: u8,
    head: [u8; 32],
    assign_seq: u64,
    host: (u8, u8),
) -> TestResult<HostAssignment> {
    let mut assignment = HostAssignment {
        operator: id.identifier,
        assign_seq,
        host_key: host_point(host.0),
        host_wrap_key: host_point(host.1),
        key_state_head: head,
        signature: [0; 64],
    };
    assignment.signature =
        sign_prehash_rfc6979(&key(signer), &assignment.assignment_digest(&GENESIS))?;
    Ok(assignment)
}

/// `signed` by the operator's `#active` key at its head.
fn at_head(id: &Identity, assign_seq: u64, host: (u8, u8)) -> TestResult<HostAssignment> {
    signed(id, ACTIVE, id.head, assign_seq, host)
}

/// Decodes a printed assignment, checks it re-encodes to its bytes, and
/// checks its digest in Vector 101's context.
fn matches_vector(assignment_hex: &str, digest_hex: &str) -> TestResult {
    let bytes = hex::decode(assignment_hex)?;
    assert_eq!(bytes.len(), HOST_ASSIGNMENT_LEN);
    let assignment = HostAssignment::decode(&bytes)?;
    assert_eq!(assignment.assign_seq, 0);
    assert_eq!(assignment.encode().as_slice(), bytes.as_slice());
    assert_eq!(
        hex::encode(assignment.assignment_digest(&vector_101_genesis_hash()?)),
        digest_hex
    );
    Ok(())
}

/// Spec 25 Vector 111, the member operator's assignment.
///
/// Mutants (each run, then restored): `host_wrap_key` and `host_key`
/// swapped in the digest; `assign_seq` little-endian in the digest.
#[test]
fn assignment_matches_vector_111_member() -> TestResult {
    matches_vector(VECTOR_111_MEMBER_ASSIGNMENT, VECTOR_111_MEMBER_DIGEST)
}

/// Spec 25 Vector 111, the admin operator's assignment.
#[test]
fn assignment_matches_vector_111_admin() -> TestResult {
    matches_vector(VECTOR_111_ADMIN_ASSIGNMENT, VECTOR_111_ADMIN_DIGEST)
}

/// Every length but 202 is refused, and each key field that is no P-256
/// point is named.
#[test]
fn assignment_decode_rejects_each_length_and_non_point() -> TestResult {
    let bytes = hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?;
    for len in [0, 1, HOST_ASSIGNMENT_LEN - 1] {
        assert_eq!(
            HostAssignment::decode(&bytes[..len]),
            Err(HostAssignmentError::Length(len))
        );
    }
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        HostAssignment::decode(&long),
        Err(HostAssignmentError::Length(HOST_ASSIGNMENT_LEN + 1))
    );
    for (offset, field) in [
        (40, AssignmentKeyField::HostKey),
        (73, AssignmentKeyField::HostWrapKey),
    ] {
        let mut no_point = bytes.clone();
        no_point[offset] = 0x05;
        assert_eq!(
            HostAssignment::decode(&no_point),
            Err(HostAssignmentError::NotAPoint(field))
        );
    }
    Ok(())
}

/// `CompressedPoint::new` refuses 33 zero bytes (SEC1 tag 0x00 at length
/// 33 is no encoding) and an even-tagged x of 1, for which x^3 - 3x + b is
/// no square mod p, so no point has it; it accepts the even-tagged x of 5,
/// which is on the curve, and the conversion from a key gives that key's
/// SEC1 bytes.
///
/// Mutant (run, then restored): `new` skips the `from_sec1` check.
#[test]
fn compressed_point_refuses_bytes_off_the_curve() -> TestResult {
    let x = |x: u8| {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[32] = x;
        bytes
    };
    assert_eq!(CompressedPoint::new([0; 33]), Err(NotACompressedPoint));
    assert_eq!(CompressedPoint::new(x(1)), Err(NotACompressedPoint));
    assert_eq!(CompressedPoint::new(x(5))?.as_bytes(), &x(5));
    assert_eq!(CompressedPoint::new(point(7))?, host_point(7));
    assert_eq!(host_point(7).as_bytes(), &point(7));
    Ok(())
}

/// `assignment_digest` writes `assign_seq` big-endian between `operator`
/// and `host_key`: the preimage here is spelled out byte by byte.
///
/// Mutant (run, then restored): `assign_seq` little-endian in the digest,
/// which Vector 111's `assign_seq` of 0 cannot show.
#[test]
fn assignment_digest_writes_assign_seq_big_endian() -> TestResult {
    let mut assignment = HostAssignment::decode(&hex::decode(VECTOR_111_MEMBER_ASSIGNMENT)?)?;
    assignment.assign_seq = 0x0102_0304_0506_0708;
    let genesis_hash = vector_101_genesis_hash()?;
    let mut preimage = b"SCP-CONTEXT-HOST-ASSIGN-V1:".to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(assignment.operator.as_bytes());
    preimage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    preimage.extend_from_slice(assignment.host_key.as_bytes());
    preimage.extend_from_slice(assignment.host_wrap_key.as_bytes());
    preimage.extend_from_slice(&assignment.key_state_head);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(assignment.assignment_digest(&genesis_hash), expected);
    let encoded = assignment.encode();
    assert_eq!(&encoded[32..40], &[1, 2, 3, 4, 5, 6, 7, 8]);
    Ok(())
}

/// RCTX-006 criterion 2: the assignment the `#active` key signed at the head
/// is accepted with its order, and after that key's rotation it is void,
/// reported as void and not as a failed signature.
///
/// Mutant (run, then restored): the signature check moved before
/// `void_cause`.
#[test]
fn assignment_rejected_after_active_rotation() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 3, HOST_A)?;
    let accepted = assignment.accept_current(
        ReaderGenesis::Held(&genesis()),
        &FreshState::check(&id.resolved()?, SystemTime::now())?,
    )?;
    assert_eq!(accepted.order(), (1, 3));
    assert_eq!(accepted.host_key(), &point(HOST_A.0));
    assert_eq!(accepted.host_wrap_key(), &point(HOST_A.1));
    let rotated = id.rotate(ROTATED)?;
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&rotated.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Void(VoidCause::ActiveKeyDropped {
            at: 2
        }))
    );
    Ok(())
}

/// Another identity's state decides nothing about this operator's
/// assignment, even when it lists the same host pair.
#[test]
fn assignment_rejected_for_other_operator() -> TestResult {
    let id = operator()?;
    let other = incept(0x41, 0x42, 0x43)?.install_hosts(&[HOST_A])?;
    assert_eq!(
        at_head(&id, 0, HOST_A)?.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&other.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// A `key_state_head` that is no event of the operator's chain makes the
/// assignment void.
#[test]
fn assignment_rejected_with_head_off_chain() -> TestResult {
    let id = operator()?;
    assert_eq!(
        signed(&id, ACTIVE, [0x22; 32], 0, HOST_A)?.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&id.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Void(VoidCause::HeadNotOnChain))
    );
    Ok(())
}

/// The `n − s` twin of a valid signature is refused under §9.5's low-S rule.
///
/// Mutant (run, then restored): `verify_prehash_lenient` in place of the
/// strict check.
#[test]
fn assignment_rejected_high_s() -> TestResult {
    let id = operator()?;
    let mut assignment = at_head(&id, 0, HOST_A)?;
    assignment.signature = high_s(&assignment.signature);
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&id.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Signature(P256Error::HighS))
    );
    Ok(())
}

/// The `#active` key is in no host role.
#[test]
fn assignment_rejects_active_key_as_host_key() -> TestResult {
    let id = operator()?;
    assert_eq!(
        at_head(&id, 0, (ACTIVE, HOST_A.1))?.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&id.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    Ok(())
}

/// `host_key` and `host_wrap_key` are one entry: host A's key with host B's
/// wrapping key is refused.
///
/// Mutant (run, then restored): wrap-key comparison deleted.
#[test]
fn assignment_rejects_wrap_key_of_other_host_entry() -> TestResult {
    let id = operator()?;
    assert_eq!(
        at_head(&id, 0, (HOST_A.0, HOST_B.1))?.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&id.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::HostPairNotListed)
    );
    Ok(())
}

/// A host key installed after `key_state_head` is not one of the key state's
/// entries at that head.
#[test]
fn assignment_rejects_host_key_absent_at_head() -> TestResult {
    let incepted = incept(ROOT, ACTIVE, NEXT)?;
    let assignment = at_head(&incepted, 0, HOST_A)?;
    let installed = incepted.install_hosts(&[HOST_A])?;
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&installed.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    Ok(())
}

/// RCTX-006 criterion 5: the host key is read in the operator's own log. An
/// operator whose log lists no host key cannot name one that identity B's
/// log lists, under its own state or under B's.
///
/// Mutant (run, then restored): identity check deleted from
/// `host_entry_at`.
#[test]
fn assignment_host_key_read_in_operators_log_only() -> TestResult {
    let v = incept(ROOT, ACTIVE, NEXT)?;
    let b = incept(0x41, 0x42, 0x43)?.install_hosts(&[HOST_A])?;
    let assignment = at_head(&v, 0, HOST_A)?;
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&v.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    assert_eq!(
        assignment.verify_anchored(&genesis(), &v.resolved()?, SystemTime::now()),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&b.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// Every order of `items`.
fn permutations(items: &[VerifiedAssignment]) -> Vec<Vec<VerifiedAssignment>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for (i, first) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(i);
        for mut tail in permutations(&rest) {
            tail.insert(0, *first);
            out.push(tail);
        }
    }
    out
}

/// A result with an equivocating pair taken in ascending order of the
/// pair's encodings: the pair names the assignment `current_assignment`
/// met first, so two orders of one held set give one pair in either order.
fn unordered(
    result: Result<CurrentAssignment, NoCurrentAssignment>,
) -> Result<CurrentAssignment, NoCurrentAssignment> {
    match result {
        Err(NoCurrentAssignment::Equivocation(pair)) => {
            let (a, b) = *pair;
            let pair = if a.assignment().encode() <= b.assignment().encode() {
                (a, b)
            } else {
                (b, a)
            };
            Err(NoCurrentAssignment::Equivocation(Box::new(pair)))
        }
        other => other,
    }
}

/// `current_assignment` over every order of `held`: asserts that each order
/// gives one result, an equivocating pair taken unordered, and returns the
/// result of `held`'s own order.
fn current_in_every_order(
    genesis: &HeldGenesis,
    held: &[VerifiedAssignment],
    state: &ResolvedState,
) -> Result<CurrentAssignment, NoCurrentAssignment> {
    let first = current_assignment(ReaderGenesis::Held(genesis), held, state);
    for order in permutations(held) {
        assert_eq!(
            unordered(current_assignment(
                ReaderGenesis::Held(genesis),
                &order,
                state
            )),
            unordered(first.clone()),
            "held in the order {:?}",
            order
                .iter()
                .map(VerifiedAssignment::order)
                .collect::<Vec<_>>()
        );
    }
    first
}

/// The current assignment among `held` at `id`'s state, in every order of
/// `held`.
fn current(
    held: &[VerifiedAssignment],
    id: &Identity,
) -> TestResult<Result<CurrentAssignment, NoCurrentAssignment>> {
    Ok(current_in_every_order(&genesis(), held, &id.resolved()?))
}

/// Accepts `assignment` at `id`'s state.
fn accept(assignment: &HostAssignment, id: &Identity) -> TestResult<VerifiedAssignment> {
    Ok(assignment.accept_current(
        ReaderGenesis::Held(&genesis()),
        &FreshState::check(&id.resolved()?, SystemTime::now())?,
    )?)
}

/// An assignment at a later key-state head outranks one at an earlier head
/// whatever their `assign_seq`.
///
/// Mutant (run, then restored): order compares `assign_seq` first.
#[test]
fn later_key_state_outranks_higher_assign_seq() -> TestResult {
    let first = incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST_A])?;
    let early = at_head(&first, 9, HOST_A)?;
    let second = first.install_hosts(&[HOST_B])?;
    let late = at_head(&second, 0, HOST_B)?;
    let held = [accept(&early, &second)?, accept(&late, &second)?];
    assert_eq!(held[0].order(), (1, 9));
    assert_eq!(held[1].order(), (2, 0));
    assert_eq!(current(&held, &second)??.host_key(), &point(HOST_B.0));
    let reversed = [held[1], held[0]];
    assert_eq!(current(&reversed, &second)??.host_key(), &point(HOST_B.0));
    Ok(())
}

/// At one key-state head, the higher `assign_seq` is current.
#[test]
fn equal_key_state_orders_by_assign_seq() -> TestResult {
    let id = operator()?;
    let held = [
        accept(&at_head(&id, 1, HOST_B)?, &id)?,
        accept(&at_head(&id, 0, HOST_A)?, &id)?,
    ];
    let chosen = current(&held, &id)??;
    assert_eq!(chosen.host_key(), &point(HOST_B.0));
    assert_eq!(chosen.host_wrap_key(), &point(HOST_B.1));
    assert_eq!(chosen.operator(), &id.identifier);
    assert_eq!(chosen.assignment().assign_seq, 1);
    Ok(())
}

/// Two assignments of one order naming different host keys void each other.
///
/// Mutant (run, then restored): equivocation check deleted, so the later
/// one wins.
#[test]
fn equal_order_different_host_key_is_equivocation() -> TestResult {
    let id = operator()?;
    let a = accept(&at_head(&id, 1, HOST_A)?, &id)?;
    let b = accept(&at_head(&id, 1, HOST_B)?, &id)?;
    assert_eq!(
        current(&[a, b], &id)?,
        Err(NoCurrentAssignment::Equivocation(Box::new((a, b))))
    );
    Ok(())
}

/// Two assignments of one order are rivals when their `assignment_digest`
/// values differ, whichever field differs: here only `host_wrap_key`. A
/// log lists one wrap key per host key at one head, so no second such
/// assignment passes `accept_current`; the pair is built as verified here
/// to reach the rule in `current_assignment`.
///
/// Mutant (run, then restored): a rival only on a `host_key` difference.
#[test]
fn assignments_differing_only_in_host_wrap_key_are_rivals() -> TestResult {
    let id = operator()?;
    let a = accept(&at_head(&id, 1, HOST_A)?, &id)?;
    let b = VerifiedAssignment {
        assignment: HostAssignment {
            host_wrap_key: host_point(HOST_B.1),
            ..a.assignment
        },
        ..a
    };
    assert_eq!(
        current(&[a, b], &id)?,
        Err(NoCurrentAssignment::Equivocation(Box::new((a, b))))
    );
    Ok(())
}

/// The same fields signed again are the same assignment: no rival, and
/// `is_same_assignment` holds across the two signatures.
///
/// Mutant (run, then restored): `is_same_assignment` compares whole
/// values, signatures included.
#[test]
fn assignment_signed_again_is_the_same_assignment() -> TestResult {
    let id = operator()?;
    let first = at_head(&id, 1, HOST_A)?;
    let again = HostAssignment {
        signature: scp_crypto::p256::testing::sign_prehash_hedged(
            &key(ACTIVE),
            &first.assignment_digest(&GENESIS),
            [0x5a; 32],
        )?,
        ..first
    };
    assert_ne!(first.signature, again.signature);
    assert!(first.is_same_assignment(&again, &GENESIS));
    let a = accept(&first, &id)?;
    let b = accept(&again, &id)?;
    for held in [[a, b], [b, a]] {
        let chosen = current_assignment(ReaderGenesis::Held(&genesis()), &held, &id.resolved()?)?;
        assert!(chosen.assignment().is_same_assignment(&first, &GENESIS));
    }
    Ok(())
}

/// RCTX-006 criterion 3: an equivocating pair at the top order leaves no
/// current assignment even beside a lower-ordered valid one.
///
/// Mutant (run, then restored): the equivocating pair skipped and the
/// next-ordered assignment returned.
#[test]
fn equivocation_leaves_no_current_assignment_despite_lower_valid() -> TestResult {
    let id = operator()?;
    let lower = accept(&at_head(&id, 0, HOST_A)?, &id)?;
    let a = accept(&at_head(&id, 1, HOST_A)?, &id)?;
    let b = accept(&at_head(&id, 1, HOST_B)?, &id)?;
    for held in [[lower, a, b], [a, b, lower], [a, lower, b]] {
        assert!(matches!(
            current(&held, &id)?,
            Err(NoCurrentAssignment::Equivocation(_))
        ));
    }
    Ok(())
}

/// A valid assignment of a higher order than the equivocating pair is
/// current, in every order of the three.
///
/// Mutant (run, then restored): `rival = None` deleted when a higher order
/// replaces `top`; the order `[a, b, higher]` keeps `b` as a rival.
#[test]
fn higher_order_assignment_after_equivocation_is_current() -> TestResult {
    let id = operator()?;
    let a = accept(&at_head(&id, 1, HOST_A)?, &id)?;
    let b = accept(&at_head(&id, 1, HOST_B)?, &id)?;
    let higher = accept(&at_head(&id, 2, HOST_A)?, &id)?;
    let chosen = current(&[a, higher, b], &id)??;
    assert_eq!(chosen.assignment(), higher.assignment());
    Ok(())
}

/// An event that keeps the `#active` key `Current` and adds a host key voids
/// no assignment.
#[test]
fn host_key_addition_voids_nothing() -> TestResult {
    let first = incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST_A])?;
    let assignment = at_head(&first, 0, HOST_A)?;
    let added = first.install_hosts(&[HOST_B])?;
    assert_eq!(void_cause(&assignment, &added.resolved()?)?, None);
    assert_eq!(accept(&assignment, &added)?.order(), (1, 0));
    Ok(())
}

/// A `RootRecovery` after `key_state_head` voids the assignment even when it
/// keeps the `#active` key `Current`.
///
/// Mutant (run, then restored): the `RootRecovery` clause deleted.
#[test]
fn root_recovery_keeping_active_voids() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let recovered = id.recover(0x51, None, 0x52)?;
    assert_eq!(
        void_cause(&assignment, &recovered.resolved()?)?,
        Some(VoidCause::RootRecovered { at: 2 })
    );
    assert_eq!(
        assignment.accept_current(
            ReaderGenesis::Held(&genesis()),
            &FreshState::check(&recovered.resolved()?, SystemTime::now())?
        ),
        Err(HostAssignmentError::Void(VoidCause::RootRecovered {
            at: 2
        }))
    );
    Ok(())
}

/// A head on a branch the reader's adopted log does not hold is void.
#[test]
fn head_on_discarded_fork_is_void() -> TestResult {
    let kept = incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST_A])?;
    let discarded = incept(ROOT, ACTIVE, NEXT)?.install_hosts(&[HOST_B])?;
    assert_eq!(kept.identifier, discarded.identifier);
    let assignment = at_head(&discarded, 0, HOST_B)?;
    assert_eq!(
        void_cause(&assignment, &kept.resolved()?)?,
        Some(VoidCause::HeadNotOnChain)
    );
    Ok(())
}

/// Rotating and retiring the host key the assignment names voids nothing;
/// the host key stops counting for signing instead.
#[test]
fn host_key_rotation_and_retirement_void_nothing() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let rotated = id.rotate_host(HOST_A.0, 0x39, 0x3a)?;
    assert_eq!(void_cause(&assignment, &rotated.resolved()?)?, None);
    let retired = rotated.drop_host(HOST_B.0, KeyCondition::Retired)?;
    assert_eq!(void_cause(&assignment, &retired.resolved()?)?, None);
    assert_eq!(
        void_cause(&at_head(&operator()?, 0, HOST_B)?, &retired.resolved()?)?,
        None
    );
    Ok(())
}

/// An assignment with the largest `assign_seq` before a recovery is void
/// after it, and one signed after the recovery at `assign_seq` 0 is current.
#[test]
fn pre_recovery_max_seq_loses_to_post_recovery() -> TestResult {
    let id = operator()?;
    let before = accept(&at_head(&id, u64::MAX, HOST_A)?, &id)?;
    let recovered = id.recover(0x51, None, 0x52)?;
    let after = accept(&at_head(&recovered, 0, HOST_B)?, &recovered)?;
    assert_eq!(
        current(&[before, after], &recovered)??.host_key(),
        &point(HOST_B.0)
    );
    assert_eq!(
        current(&[before], &recovered)?,
        Err(NoCurrentAssignment::NoneValid)
    );
    Ok(())
}

/// `void_cause` refuses another identity's state before it reads any key.
///
/// Mutant (run, then restored): identity check deleted from `void_cause`.
#[test]
fn void_cause_rejects_other_operators_state() -> TestResult {
    let id = operator()?;
    let other = incept(0x41, 0x42, 0x43)?;
    let assignment = at_head(&id, 0, HOST_A)?;
    assert_eq!(
        void_cause(&assignment, &other.resolved()?),
        Err(AnchoredKeyError::IdentityMismatch)
    );
    let held = accept(&at_head(&id, 0, HOST_A)?, &id)?;
    assert_eq!(
        current_in_every_order(&genesis(), &[held], &other.resolved()?),
        Err(NoCurrentAssignment::OperatorMismatch)
    );
    Ok(())
}

/// RCTX-006 criterion 2, anchored half: a host-change record from the
/// backlog carries an assignment the operator signed before rotating its
/// `#active` key; it verifies as log-anchored evidence at its head, and is
/// not current.
#[test]
fn honest_pre_rotation_host_change_record_accepted_from_backlog() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let rotated = id.rotate(ROTATED)?;
    let state = rotated.resolved()?;
    let anchored = assignment.verify_anchored(&genesis(), &state, SystemTime::now())?;
    assert_eq!(anchored.assignment(), &assignment);
    assert_eq!(anchored.host_key(), &point(HOST_A.0));
    assert_eq!(anchored.host_wrap_key(), &point(HOST_A.1));
    assert_eq!(
        void_cause(&assignment, &state)?,
        Some(VoidCause::ActiveKeyDropped { at: 2 })
    );
    let mut forged = assignment;
    forged.assign_seq = 1;
    assert_eq!(
        forged.verify_anchored(&genesis(), &state, SystemTime::now()),
        Err(HostAssignmentError::Signature(
            P256Error::VerificationFailed
        ))
    );
    Ok(())
}

/// The assignment current before an `#active` rotation is void after it,
/// whether its `VerifiedAssignment` is held or it is offered again.
///
/// Mutant (run, then restored): the `#active` drop read at the head in
/// place of after `key_state_head`.
#[test]
fn same_assignment_refused_as_current_after_rotation() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let held = accept(&assignment, &id)?;
    assert_eq!(current(&[held], &id)??.assignment(), &assignment);
    let rotated = id.rotate(ROTATED)?;
    assert_eq!(
        current(&[held], &rotated)?,
        Err(NoCurrentAssignment::NoneValid)
    );
    let resigned = signed(
        &rotated,
        ACTIVE,
        held.assignment().key_state_head,
        0,
        HOST_A,
    )?;
    assert_eq!(resigned, assignment);
    assert_eq!(
        void_cause(&assignment, &rotated.resolved()?)?,
        Some(VoidCause::ActiveKeyDropped { at: 2 })
    );
    Ok(())
}

/// The positive control of `current_assignment`'s `compile_fail` doctest,
/// in a test target `cargo nextest` runs.
#[test]
fn current_assignment_takes_verified_assignments() -> TestResult {
    let id = operator()?;
    let verified: VerifiedAssignment = accept(&at_head(&id, 0, HOST_A)?, &id)?;
    assert!(current_in_every_order(&genesis(), &[verified], &id.resolved()?).is_ok());
    Ok(())
}

/// RCTX-006: an operator's current host assignment is per context. Two
/// assignments accepted under different `genesis_hash` values are refused
/// together, and a current assignment names its context.
///
/// Mutant (run, then restored): the context comparison deleted.
#[test]
fn current_assignment_refuses_mixed_contexts() -> TestResult {
    let id = operator()?;
    let here = accept(&at_head(&id, 0, HOST_A)?, &id)?;
    assert_eq!(here.genesis_hash(), &GENESIS);
    let other_genesis = [0x6b; 32];
    let mut elsewhere = at_head(&id, 1, HOST_A)?;
    elsewhere.signature =
        sign_prehash_rfc6979(&key(ACTIVE), &elsewhere.assignment_digest(&other_genesis))?;
    let there = elsewhere.accept_current(
        ReaderGenesis::Held(&HeldGenesis::for_testing(other_genesis)),
        &FreshState::check(&id.resolved()?, SystemTime::now())?,
    )?;
    assert_eq!(
        current(&[here, there], &id)?,
        Err(NoCurrentAssignment::ContextMismatch)
    );
    assert_eq!(current(&[here], &id)??.genesis_hash(), &GENESIS);
    Ok(())
}

/// `id`'s assignment at its head, signed for and accepted in the context
/// `other_genesis`.
fn accepted_elsewhere(
    id: &Identity,
    assign_seq: u64,
    other_genesis: [u8; 32],
) -> TestResult<VerifiedAssignment> {
    let mut elsewhere = at_head(id, assign_seq, HOST_A)?;
    elsewhere.signature =
        sign_prehash_rfc6979(&key(ACTIVE), &elsewhere.assignment_digest(&other_genesis))?;
    Ok(elsewhere.accept_current(
        ReaderGenesis::Held(&HeldGenesis::for_testing(other_genesis)),
        &FreshState::check(&id.resolved()?, SystemTime::now())?,
    )?)
}

/// A held set made only of another context's assignments gives no current
/// assignment in the context asked about.
///
/// Mutant (run, then restored): the comparison made with the first held
/// assignment's context in place of `genesis`'s.
#[test]
fn current_assignment_refuses_other_context() -> TestResult {
    let id = operator()?;
    let there = accepted_elsewhere(&id, 0, [0x6b; 32])?;
    let again = accepted_elsewhere(&id, 1, [0x6b; 32])?;
    assert_eq!(
        current(&[there, again], &id)?,
        Err(NoCurrentAssignment::ContextMismatch)
    );
    Ok(())
}

/// An assignment verified as log-anchored evidence names the context whose
/// `assignment_digest` its signature verified under.
///
/// Mutant (run, then restored): `AnchoredAssignment.genesis_hash` all zero.
#[test]
fn anchored_assignment_names_its_context() -> TestResult {
    let id = operator()?;
    let anchored =
        at_head(&id, 0, HOST_A)?.verify_anchored(&genesis(), &id.resolved()?, SystemTime::now())?;
    assert_eq!(anchored.genesis_hash(), &GENESIS);
    Ok(())
}

/// RCTX-006: an assignment whose signing `#active` key a later event drops
/// `Compromised` still verifies as log-anchored evidence at its head, and
/// `void_cause` reports the drop; a `Compromised` drop names no other
/// cause than a `Superseded` one.
///
/// Mutant (run, then restored): `verify_anchored` returns an error for
/// `AnchoredKey::Compromised`.
#[test]
fn anchored_assignment_after_active_key_compromised() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let compromised = id.rotate_dropping(ROTATED, KeyCondition::Compromised)?;
    let state = compromised.resolved()?;
    let anchored = assignment.verify_anchored(&genesis(), &state, SystemTime::now())?;
    assert_eq!(anchored.assignment(), &assignment);
    assert_eq!(anchored.genesis_hash(), &GENESIS);
    assert_eq!(
        void_cause(&assignment, &state)?,
        Some(VoidCause::ActiveKeyDropped { at: 2 })
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Assignments in force at a chain position (`05-contexts.md` §5.16.5
// "Acceptance")
// ---------------------------------------------------------------------------

/// A genesis operator of the in-force tests: its log with two host pairs
/// installed at sequence 1, its `#active` seed, and the two pairs.
struct InForceOperator {
    id: Identity,
    active: u8,
    hosts: [(u8, u8); 2],
}

/// Two operators, in ascending byte order of identifiers.
fn in_force_operators() -> TestResult<[InForceOperator; 2]> {
    let mut operators = [
        InForceOperator {
            id: incept(0x41, 0x42, 0x43)?.install_hosts(&[(0x44, 0x45), (0x46, 0x47)])?,
            active: 0x42,
            hosts: [(0x44, 0x45), (0x46, 0x47)],
        },
        InForceOperator {
            id: incept(0x51, 0x52, 0x53)?.install_hosts(&[(0x54, 0x55), (0x56, 0x57)])?,
            active: 0x52,
            hosts: [(0x54, 0x55), (0x56, 0x57)],
        },
    ];
    operators.sort_by(|a, b| a.id.identifier.as_bytes().cmp(b.id.identifier.as_bytes()));
    Ok(operators)
}

/// The 2-of-2 operator set of `operators`.
fn in_force_set(operators: &[InForceOperator; 2]) -> TestResult<OperatorSet> {
    let ids = [operators[0].id.identifier, operators[1].id.identifier];
    Ok(OperatorSet::new(2, &ids, ids[0])?)
}

fn in_force_states(operators: &[InForceOperator; 2]) -> TestResult<OperatorStates> {
    Ok(OperatorStates::new(vec![
        operators[0].id.resolved()?,
        operators[1].id.resolved()?,
    ])?)
}

/// `operator`'s assignment of `assign_seq` naming its host pair `host`,
/// signed by its `#active` key at its head.
fn assignment_of(
    operator: &InForceOperator,
    assign_seq: u64,
    host: usize,
) -> TestResult<HostAssignment> {
    let pair = *operator.hosts.get(host).ok_or("no such host pair")?;
    signed(
        &operator.id,
        operator.active,
        operator.id.head,
        assign_seq,
        pair,
    )
}

/// The start record: each operator's first pair at `assign_seq` 0.
fn start_record(operators: &[InForceOperator; 2]) -> TestResult<ContextRecord> {
    Ok(ContextRecord::Start(AssignmentList::new(vec![
        assignment_of(&operators[0], 0, 0)?,
        assignment_of(&operators[1], 0, 0)?,
    ])?))
}

/// The assignments the function returns at `position` over `records`.
fn in_force(
    operators: &[InForceOperator; 2],
    records: &[(u64, &ContextRecord)],
    position: u64,
) -> Result<Vec<AssignmentInForce>, InForceError> {
    let at: Vec<ChainRecordAt<'_>> = records
        .iter()
        .map(|&(position, record)| ChainRecordAt { position, record })
        .collect();
    let set = in_force_set(operators).map_err(|_| InForceError::NoStartRecord)?;
    let states = in_force_states(operators).map_err(|_| InForceError::MissingState)?;
    assignments_in_force_at(&genesis(), &set, &at, position, &states, SystemTime::now())
}

/// The assignments of `result`, each checked to be for `position`.
fn assignments(
    result: Result<Vec<AssignmentInForce>, InForceError>,
    position: u64,
) -> TestResult<Vec<HostAssignment>> {
    let values = result?;
    assert!(values.iter().all(|value| value.position() == position));
    assert!(values.iter().all(|value| *value.genesis_hash() == GENESIS));
    Ok(values.iter().map(|value| *value.assignment()).collect())
}

#[test]
fn in_force_at_position_0_is_start_assignments() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let ContextRecord::Start(list) = &start else {
        return Err("not a start record".into());
    };
    let got = assignments(in_force(&operators, &[(1, &start)], 0), 0)?;
    assert_eq!(got, list.as_slice());
    Ok(())
}

#[test]
fn in_force_at_position_1_is_start_assignments() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let ContextRecord::Start(list) = &start else {
        return Err("not a start record".into());
    };
    let got = assignments(in_force(&operators, &[(1, &start)], 1), 1)?;
    assert_eq!(got, list.as_slice());
    Ok(())
}

/// At a host-change record's own position its changing operator's carried
/// assignment is in force, and the other operator keeps the start's.
#[test]
fn host_change_position_carried_for_changer_prior_for_others() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let changed = assignment_of(&operators[0], 1, 1)?;
    let change = ContextRecord::HostChange(changed);
    let got = assignments(in_force(&operators, &[(1, &start), (3, &change)], 3), 3)?;
    assert_eq!(got, [changed, assignment_of(&operators[1], 0, 0)?]);
    Ok(())
}

#[test]
fn after_host_change_carried_for_changer() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let changed = assignment_of(&operators[0], 1, 1)?;
    let change = ContextRecord::HostChange(changed);
    let got = assignments(in_force(&operators, &[(1, &start), (3, &change)], 5), 5)?;
    assert_eq!(got, [changed, assignment_of(&operators[1], 0, 0)?]);
    Ok(())
}

/// A move record's own position is checked against the assignments in
/// force before it.
#[test]
fn move_position_uses_prior_assignments() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let moved = ContextRecord::Move(AssignmentList::new(vec![
        assignment_of(&operators[0], 1, 1)?,
        assignment_of(&operators[1], 1, 1)?,
    ])?);
    let got = assignments(in_force(&operators, &[(1, &start), (4, &moved)], 4), 4)?;
    assert_eq!(
        got,
        [
            assignment_of(&operators[0], 0, 0)?,
            assignment_of(&operators[1], 0, 0)?
        ]
    );
    Ok(())
}

#[test]
fn after_move_uses_move_assignments() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let carried = vec![
        assignment_of(&operators[0], 1, 1)?,
        assignment_of(&operators[1], 1, 1)?,
    ];
    let moved = ContextRecord::Move(AssignmentList::new(carried.clone())?);
    let got = assignments(in_force(&operators, &[(1, &start), (4, &moved)], 5), 5)?;
    assert_eq!(got, carried);
    Ok(())
}

/// A higher-ordered assignment the member holds from an accepted address
/// record is the operator's current assignment, not its assignment in
/// force: the result is the chain's.
#[test]
fn address_record_higher_assignment_not_returned() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let from_address_record = assignment_of(&operators[0], 9, 1)?;
    let states = in_force_states(&operators)?;
    let state = states.get(&operators[0].id.identifier).ok_or("no state")?;
    let current = current_assignment(
        ReaderGenesis::Held(&genesis()),
        &[
            assignment_of(&operators[0], 0, 0)?.accept_current(
                ReaderGenesis::Held(&genesis()),
                &FreshState::check(state, SystemTime::now())?,
            )?,
            from_address_record.accept_current(
                ReaderGenesis::Held(&genesis()),
                &FreshState::check(state, SystemTime::now())?,
            )?,
        ],
        state,
    )?;
    assert_eq!(*current.assignment(), from_address_record);
    let got = assignments(in_force(&operators, &[(1, &start)], 6), 6)?;
    assert_eq!(got[0], assignment_of(&operators[0], 0, 0)?);
    assert_ne!(got[0], from_address_record);
    Ok(())
}

/// A rotation of the first operator's `#active` key after the start record
/// voids its start assignment for a reader, and the assignment stays in
/// force: the carried assignment is read at its `key_state_head`.
#[test]
fn carried_assignment_later_voided_stays_in_force() -> TestResult {
    let mut operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let ContextRecord::Start(list) = &start else {
        return Err("not a start record".into());
    };
    operators[0].id = operators[0].id.clone().rotate(0x4f)?;
    let rotated = operators[0].id.resolved()?;
    assert!(matches!(
        void_cause(&list.as_slice()[0], &rotated)?,
        Some(VoidCause::ActiveKeyDropped { .. })
    ));
    let got = assignments(in_force(&operators, &[(1, &start)], 7), 7)?;
    assert_eq!(got, list.as_slice());
    Ok(())
}

#[test]
fn start_missing_operator_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = ContextRecord::Start(AssignmentList::new(vec![assignment_of(
        &operators[0],
        0,
        0,
    )?])?);
    assert_eq!(
        in_force(&operators, &[(1, &start)], 1).err(),
        Some(InForceError::StartNotOnePerOperator)
    );
    Ok(())
}

/// A start record that carries a third identity's assignment beside the
/// two genesis operators' is refused.
#[test]
fn start_extra_assignment_refused() -> TestResult {
    let operators = in_force_operators()?;
    let third = InForceOperator {
        id: incept(0x61, 0x62, 0x63)?.install_hosts(&[(0x64, 0x65)])?,
        active: 0x62,
        hosts: [(0x64, 0x65), (0x64, 0x65)],
    };
    let mut carried = vec![
        assignment_of(&operators[0], 0, 0)?,
        assignment_of(&operators[1], 0, 0)?,
        assignment_of(&third, 0, 0)?,
    ];
    carried.sort_by(|a, b| a.operator.as_bytes().cmp(b.operator.as_bytes()));
    let start = ContextRecord::Start(AssignmentList::new(carried)?);
    assert_eq!(
        in_force(&operators, &[(1, &start)], 1).err(),
        Some(InForceError::StartNotOnePerOperator)
    );
    Ok(())
}

/// A host-change assignment at the order of the one in force, the same
/// head and `assign_seq` 0, is refused.
#[test]
fn host_change_not_ordered_above_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let change = ContextRecord::HostChange(assignment_of(&operators[0], 0, 1)?);
    assert_eq!(
        in_force(&operators, &[(1, &start), (3, &change)], 3).err(),
        Some(InForceError::NotOrderedAbove {
            operator: operators[0].id.identifier
        })
    );
    Ok(())
}

/// A move record whose second assignment is at the order of the one in
/// force is refused, also when the request is for the move's own position.
#[test]
fn move_not_ordered_above_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let moved = ContextRecord::Move(AssignmentList::new(vec![
        assignment_of(&operators[0], 1, 1)?,
        assignment_of(&operators[1], 0, 1)?,
    ])?);
    for position in [4, 9] {
        assert_eq!(
            in_force(&operators, &[(1, &start), (4, &moved)], position).err(),
            Some(InForceError::NotOrderedAbove {
                operator: operators[1].id.identifier
            })
        );
    }
    Ok(())
}

/// A start assignment signed over another context's `genesis_hash` fails
/// its signature under the held genesis.
#[test]
fn assignment_of_other_context_refused() -> TestResult {
    let operators = in_force_operators()?;
    let mut foreign = assignment_of(&operators[0], 0, 0)?;
    foreign.signature = sign_prehash_rfc6979(
        &key(operators[0].active),
        &foreign.assignment_digest(&[0x6b; 32]),
    )?;
    let start = ContextRecord::Start(AssignmentList::new(vec![
        foreign,
        assignment_of(&operators[1], 0, 0)?,
    ])?);
    assert!(matches!(
        in_force(&operators, &[(1, &start)], 1),
        Err(InForceError::Assignment(HostAssignmentError::Signature(_)))
    ));
    Ok(())
}

/// Records out of strictly ascending position order are refused, also two
/// records at one position.
#[test]
fn records_out_of_order_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let change = ContextRecord::HostChange(assignment_of(&operators[0], 1, 1)?);
    for records in [[(3, &change), (1, &start)], [(1, &start), (1, &change)]] {
        assert_eq!(
            in_force(&operators, &records, 3).err(),
            Some(InForceError::RecordsOutOfOrder)
        );
    }
    Ok(())
}

/// A start record at a position other than 1, and a second start record
/// after the first, are refused.
#[test]
fn start_not_at_position_one_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    assert_eq!(
        in_force(&operators, &[(2, &start)], 2).err(),
        Some(InForceError::StartNotAtPositionOne)
    );
    assert_eq!(
        in_force(&operators, &[(1, &start), (3, &start)], 3).err(),
        Some(InForceError::StartNotAtPositionOne)
    );
    Ok(())
}

/// A host-change record carrying an assignment of an identity outside the
/// operator set is refused.
#[test]
fn host_change_of_non_operator_refused() -> TestResult {
    let operators = in_force_operators()?;
    let start = start_record(&operators)?;
    let outsider = InForceOperator {
        id: incept(0x61, 0x62, 0x63)?.install_hosts(&[(0x64, 0x65)])?,
        active: 0x62,
        hosts: [(0x64, 0x65), (0x64, 0x65)],
    };
    let change = ContextRecord::HostChange(assignment_of(&outsider, 1, 0)?);
    assert_eq!(
        in_force(&operators, &[(1, &start), (3, &change)], 3).err(),
        Some(InForceError::NotGenesisOperator)
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1, log-anchored class: an assignment read as
/// log-anchored evidence verifies under an operator state fresh at the
/// reader's time, at the last instant inside
/// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`, and is refused at the bound
/// itself.
#[test]
fn anchored_assignment_refused_under_stale_operator_state() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let at = SystemTime::now();
    let state = id.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    assert_eq!(
        assignment
            .verify_anchored(&genesis(), &state, inside)?
            .assignment(),
        &assignment
    );
    assert_eq!(
        assignment.verify_anchored(&genesis(), &state, past),
        Err(HostAssignmentError::Key(AnchoredKeyError::StaleKeyState))
    );
    Ok(())
}

/// `09-security-model.md` §9.7.1, attestation class: a reader accepts an
/// assignment as current only over an operator state the freshness check
/// passed, so a state exactly `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`
/// old yields no `FreshState` and no current assignment, and the same state
/// at the last instant inside the bound does.
#[test]
fn current_assignment_needs_a_fresh_operator_state() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 0, HOST_A)?;
    let at = SystemTime::now();
    let state = id.resolved_at(at)?;
    let (inside, past) = crate::test_kel::freshness_edges(at);
    assert_eq!(
        assignment
            .accept_current(
                ReaderGenesis::Held(&genesis()),
                &FreshState::check(&state, inside)?
            )?
            .assignment(),
        &assignment
    );
    assert_eq!(
        FreshState::check(&state, past)
            .map_err(HostAssignmentError::Key)
            .and_then(|fresh| assignment.accept_current(ReaderGenesis::Held(&genesis()), &fresh))
            .err(),
        Some(HostAssignmentError::Key(AnchoredKeyError::StaleKeyState))
    );
    Ok(())
}

/// A context-leaf Commit's `operator_set_hash` (`05-contexts.md` §5.13.3
/// rule 11, §5.16.4) covers the assignments in force at its own position,
/// not an operator's latest: with a host-change record at position 5, a
/// TTL-close Commit at position 3 derives the hash over the start record's
/// assignments, which differs from the hash over the assignments in force
/// at 5, and the assignments of position 5 are refused for a Commit at 3.
#[test]
fn operator_set_hash_uses_assignments_in_force_not_latest() -> TestResult {
    use crate::context::genesis::operator_set_hash;
    use crate::context::running_extension::{
        CommitAuthor, ContextLeafCommit, ContextLeafCommitKind, RunningFields,
        RunningFieldsDerivationError, expected_running_fields,
    };
    let operators = in_force_operators()?;
    let set = in_force_set(&operators)?;
    let start = start_record(&operators)?;
    let change = ContextRecord::HostChange(assignment_of(&operators[0], 1, 1)?);
    let records = [(1, &start), (5, &change)];
    let at_3 = in_force(&operators, &records, 3)?;
    let latest = in_force(&operators, &records, 5)?;
    let pre = RunningFields {
        genesis_hash: GENESIS,
        context_leaf_index: 0,
        context_leaf_key: CompressedPoint::new(*at_3[0].host_key())?,
        join_key_hash: [0x4a; 32],
        operator_set_hash: [0; 32],
        governance_epoch: 0,
        governance_actor: None,
        context_update_run: 0,
    };
    let commit = |assignments: &[AssignmentInForce]| {
        expected_running_fields(
            &pre,
            &CommitAuthor::ContextLeaf(ContextLeafCommit {
                kind: ContextLeafCommitKind::TtlClose { replacement: None },
                position: 3,
                operator_set: &set,
                assignments_in_force: assignments,
            }),
        )
    };
    let derived = commit(&at_3)?.operator_set_hash;
    assert_eq!(derived, operator_set_hash(&set, &at_3)?);
    assert_ne!(derived, operator_set_hash(&set, &latest)?);
    assert_eq!(
        commit(&latest),
        Err(RunningFieldsDerivationError::AssignmentsAtAnotherPosition {
            commit: 3,
            assignments: 5
        })
    );
    Ok(())
}
