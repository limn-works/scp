//! Host assignment tests (`05-contexts.md` §5.16.5 "Host assignment").

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::KeyCondition;

use super::*;
use crate::context::test_fixtures::{high_s, vector_101_genesis_hash};
use crate::test_kel::{Identity, TestResult, incept, key, point};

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
        host_key: point(host.0),
        host_wrap_key: point(host.1),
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

/// Spec 25 Vector 111's member assignment, 202 bytes.
const V111_MEMBER: &str = concat!(
    "142516f4db11b332ec8b26c5c241726e66993f9e473589bcd0bfff073143cd40000000000000000003ccb236e0f043a6490ac0c8463ee3cd2cb150fbca607531",
    "64151f72f2b449b5c9026a67d189fe170b3b647b4102d77cddcafeacd1a3f56b8a24f6a3297c8966e55b7baa60666438799244bdc285f830059f419b35a0918e",
    "b77771e493217b2fbc08e4030b7046169ab4cd6a835630281eeeac7842bededfe53b5bd21becdccb4096583038f4a880f7569c996e89fe108612052604c30e40",
    "575d6fbec4f2731956f8",
);
/// Spec 25 Vector 111's member `assignment_digest`.
const V111_MEMBER_DIGEST: &str = "693b38942d27ea1749abe05f3413383024a8a860f41ccd05ed7f7b13517e72fb";
/// Spec 25 Vector 111's admin assignment, 202 bytes.
const V111_ADMIN: &str = concat!(
    "441ce1330047569fe7460b348820a07bdd40aadd97f543c5a99b00e9f65d2391000000000000000003c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485c",
    "e12908de822877d25e03fdeba79445f14f211706b10c1fd7e7124f7fd8cfbd21860a20183f2238f9d5d69ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3b",
    "b550d50418c4012d6db148e4748316caee7e63b038e9afec7feb6091b1c045560b6e0014365a6e24b6c1135f8ddab79801500edf361a7db54b59ff4f667e46f4",
    "dec61f62e52a0b6a55c9",
);
/// Spec 25 Vector 111's admin `assignment_digest`.
const V111_ADMIN_DIGEST: &str = "5dfebc2266bb42f317ca84a8f6824231b1853090ffa1e55c9016e8d9280a8131";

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
    matches_vector(V111_MEMBER, V111_MEMBER_DIGEST)
}

/// Spec 25 Vector 111, the admin operator's assignment.
#[test]
fn assignment_matches_vector_111_admin() -> TestResult {
    matches_vector(V111_ADMIN, V111_ADMIN_DIGEST)
}

/// Every length but 202 is refused, and each key field that is no P-256
/// point is named.
#[test]
fn assignment_decode_rejects_each_length_and_non_point() -> TestResult {
    let bytes = hex::decode(V111_MEMBER)?;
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

/// `assignment_digest` writes `assign_seq` big-endian between `operator`
/// and `host_key`: the preimage here is spelled out byte by byte.
///
/// Mutant (run, then restored): `assign_seq` little-endian in the digest,
/// which Vector 111's `assign_seq` of 0 cannot show.
#[test]
fn assignment_digest_writes_assign_seq_big_endian() -> TestResult {
    let mut assignment = HostAssignment::decode(&hex::decode(V111_MEMBER)?)?;
    assignment.assign_seq = 0x0102_0304_0506_0708;
    let genesis_hash = vector_101_genesis_hash()?;
    let mut preimage = b"SCP-CONTEXT-HOST-ASSIGN-V1:".to_vec();
    preimage.extend_from_slice(&genesis_hash);
    preimage.extend_from_slice(assignment.operator.as_bytes());
    preimage.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    preimage.extend_from_slice(&assignment.host_key);
    preimage.extend_from_slice(&assignment.host_wrap_key);
    preimage.extend_from_slice(&assignment.key_state_head);
    let expected: [u8; 32] = Sha256::digest(&preimage).into();
    assert_eq!(assignment.assignment_digest(&genesis_hash), expected);
    let encoded = assignment.encode();
    assert_eq!(&encoded[32..40], &[1, 2, 3, 4, 5, 6, 7, 8]);
    Ok(())
}

/// RCTX-006 criterion 2: the assignment the `#active` key signed at the head
/// is accepted with its order, and after that key's rotation the current
/// `#active` key no longer verifies its signature.
///
/// Mutants (each run, then restored): `active_at` at `key_state_head` in
/// place of `current_active`; identity check deleted from `current_active`'s
/// caller.
#[test]
fn assignment_rejected_after_active_rotation() -> TestResult {
    let id = operator()?;
    let assignment = at_head(&id, 3, HOST_A)?;
    let accepted = assignment.accept_current(&genesis(), &id.resolved()?)?;
    assert_eq!(accepted.order(), (1, 3));
    assert_eq!(accepted.host_key(), &point(HOST_A.0));
    assert_eq!(accepted.host_wrap_key(), &point(HOST_A.1));
    let rotated = id.rotate(ROTATED)?;
    assert_eq!(
        assignment.accept_current(&genesis(), &rotated.resolved()?),
        Err(HostAssignmentError::Signature(
            P256Error::VerificationFailed
        ))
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
        at_head(&id, 0, HOST_A)?.accept_current(&genesis(), &other.resolved()?),
        Err(HostAssignmentError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// A `key_state_head` that is no event of the operator's chain is refused.
#[test]
fn assignment_rejected_with_head_off_chain() -> TestResult {
    let id = operator()?;
    assert_eq!(
        signed(&id, ACTIVE, [0x22; 32], 0, HOST_A)?.accept_current(&genesis(), &id.resolved()?),
        Err(HostAssignmentError::Key(AnchoredKeyError::HeadNotOnChain))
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
        assignment.accept_current(&genesis(), &id.resolved()?),
        Err(HostAssignmentError::Signature(P256Error::HighS))
    );
    Ok(())
}

/// The `#active` key is in no host role.
#[test]
fn assignment_rejects_active_key_as_host_key() -> TestResult {
    let id = operator()?;
    assert_eq!(
        at_head(&id, 0, (ACTIVE, HOST_A.1))?.accept_current(&genesis(), &id.resolved()?),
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
        at_head(&id, 0, (HOST_A.0, HOST_B.1))?.accept_current(&genesis(), &id.resolved()?),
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
        assignment.accept_current(&genesis(), &installed.resolved()?),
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
        assignment.accept_current(&genesis(), &v.resolved()?),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    assert_eq!(
        assignment.verify_anchored(&genesis(), &v.resolved()?),
        Err(HostAssignmentError::Key(
            AnchoredKeyError::HostKeyNotCurrent
        ))
    );
    assert_eq!(
        assignment.accept_current(&genesis(), &b.resolved()?),
        Err(HostAssignmentError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// The current assignment among `held` at `id`'s state.
fn current(
    held: &[VerifiedAssignment],
    id: &Identity,
) -> TestResult<Result<CurrentAssignment, NoCurrentAssignment>> {
    Ok(current_assignment(held, &id.resolved()?))
}

/// Accepts `assignment` at `id`'s state.
fn accept(assignment: &HostAssignment, id: &Identity) -> TestResult<VerifiedAssignment> {
    Ok(assignment.accept_current(&genesis(), &id.resolved()?)?)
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
/// current.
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
        assignment.accept_current(&genesis(), &recovered.resolved()?),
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
        Err(HostAssignmentError::Key(AnchoredKeyError::IdentityMismatch))
    );
    let held = accept(&at_head(&id, 0, HOST_A)?, &id)?;
    assert_eq!(
        current_assignment(&[held], &other.resolved()?),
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
    let anchored = assignment.verify_anchored(&genesis(), &state)?;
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
        forged.verify_anchored(&genesis(), &state),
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
    assert!(current_assignment(&[verified], &id.resolved()?).is_ok());
    Ok(())
}
