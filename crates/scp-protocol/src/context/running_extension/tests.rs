//! Tests of the spec `0xFF02` extension and the running-context fields
//! (`05-contexts.md` §5.13.3, §5.16.3; spec 25 Vector 111).

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::*;
use crate::context::genesis::OperatorSet;
use crate::context::governance::GovernanceModelConfig;
use crate::context::group_context_extension::{
    ceiling_hash, governance_policy_hash, parent_governance_hash,
};
use crate::context::host_assignment::AssignmentInForce;
use crate::context::nesting::ParentGovernanceConfig;
use crate::context::params::GenesisParent;
use crate::context::roles::{Capability, CapabilityCeiling};
use crate::context::submission::HeldGenesis;
use crate::context::test_fixtures::two_operators;
use crate::test_kel::TestResult;

/// Spec 25's text. The module carries its own `#[cfg(test)]`, so the spec
/// read sits in a test module the CI's prose routing finds by reading this
/// file.
#[cfg(test)]
mod spec_25 {
    /// Spec 25, read for Vectors 111 and 150.
    pub(super) const SPEC_25: &str = include_str!("../../../../../.docs/specs/25-test-vectors.md");
}
use spec_25::SPEC_25;

/// The line that introduces Vector 111's epoch-1 extension.
const VECTOR_111_HEADER: &str = "in RFC 8785 form (1297 bytes):";

/// The line that introduces Vector 150's `parents` member.
const VECTOR_150_PARENTS_HEADER: &str = "context creation accepts (473 bytes):";

/// The line that introduces Vector 150's child extension.
const VECTOR_150_HEADER: &str = "In RFC 8785 form (1500 bytes):";

/// The block spec 25 prints after the line ending in `header`, its wrapped
/// lines joined, and the first hexadecimal value after `digest_prefix`
/// that follows it.
fn printed_block(header: &str, digest_prefix: &str) -> TestResult<(String, String)> {
    let mut lines = SPEC_25.lines().skip_while(|line| !line.ends_with(header));
    lines.next().ok_or("spec 25 prints the block")?;
    let mut lines = lines.skip_while(|line| line.is_empty() || *line == "```");
    let printed: String = lines
        .by_ref()
        .map_while(|line| line.strip_prefix("  "))
        .collect();
    let digest = SPEC_25
        .lines()
        .skip_while(|line| !line.ends_with(header))
        .find_map(|line| line.trim_start().strip_prefix(digest_prefix))
        .ok_or("the block's digest")?;
    Ok((printed, digest.to_owned()))
}

/// Vector 111's printed extension and the SHA-256 the vector prints for it.
fn vector_111_extension() -> TestResult<(String, String)> {
    printed_block(VECTOR_111_HEADER, "SHA-256: 0x")
}

/// Vector 150's printed child extension and its SHA-256.
fn vector_150_extension() -> TestResult<(String, String)> {
    printed_block(VECTOR_150_HEADER, "SHA-256: 0x")
}

fn hex32(text: &str) -> TestResult<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(text, &mut out)?;
    Ok(out)
}

/// Vector 111's epoch-1 extension decodes, writes back byte for byte as the
/// vector prints it (1297 bytes, the printed SHA-256), and holds the
/// running-context values the vector names: the admin operator's host key
/// as `context_leaf_key`, the V2 `operator_set_hash` that
/// `operator_set_hash_matches_vector_111` recomputes, and no governance
/// actor; its `economic_policy_hash` is SHA-256 of the 4 bytes `null`, and
/// its policy hashes are those the shared per-field value functions compute
/// from `c`'s governance policy and ceiling.
#[test]
fn extension_matches_vector_111() -> TestResult {
    let (printed, digest) = vector_111_extension()?;
    assert_eq!(printed.len(), 1297);
    assert_eq!(hex::encode(Sha256::digest(printed.as_bytes())), digest);
    let extension = ScpContextExtension::from_canonical_bytes(printed.as_bytes())?;
    assert_eq!(extension.to_canonical_bytes()?, printed.as_bytes());

    assert_eq!(
        extension.genesis_hash,
        hex32("e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12")?
    );
    assert_eq!(extension.context_leaf_index, 0);
    assert_eq!(
        hex::encode(extension.context_leaf_key.as_bytes()),
        "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e"
    );
    assert_eq!(
        extension.operator_set_hash,
        hex32("a453528c7f90c94a6cc41360df89c14fdf258c2b8880c0042efa83b2cd793e89")?
    );
    assert_eq!(
        extension.economic_policy_hash,
        <[u8; 32]>::from(Sha256::digest(b"null"))
    );
    assert_eq!(
        extension.creator_did.to_string(),
        "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"
    );
    // The per-field value functions the shipped extension also uses give
    // the spec extension's policy hashes from `c`'s policy and ceiling.
    assert_eq!(
        extension.governance_policy_hash,
        governance_policy_hash(&GovernanceModelConfig::SingleAdmin {
            admin_did: scp_did::DID::from(
                "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"
            ),
        })?
    );
    let ceiling = [
        "governance:propose",
        "governance:vote",
        "member:invite",
        "member:remove",
        "messages:read",
        "messages:write",
        "metadata:edit",
        "outlet:call:*",
        "outlet:query:*",
        "role:assign",
    ]
    .into_iter()
    .map(|name| Capability::new(name).ok_or("a ceiling entry"))
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        extension.ceiling_hash,
        ceiling_hash(&CapabilityCeiling::new(ceiling))?
    );
    assert_eq!(extension.governance_epoch, 0);
    assert_eq!(extension.governance_actor, None);
    assert_eq!(extension.context_update_run, 0);
    assert_eq!(extension.binding_epoch, 0);
    assert_eq!(extension.ttl_secs, Some(3600));
    assert_eq!(extension.parent_governance_hash, None);
    Ok(())
}

/// `printed` with the first `from` replaced by `to`, decoded.
fn decode_with(
    printed: &str,
    from: &str,
    to: &str,
) -> TestResult<Result<ScpContextExtension, ScpContextBindingError>> {
    if !printed.contains(from) {
        return Err(format!("the vector writes no {from}").into());
    }
    Ok(ScpContextExtension::from_canonical_bytes(
        printed.replacen(from, to, 1).as_bytes(),
    ))
}

/// The four byte-string members of §5.16.3 decode only from lowercase
/// hexadecimal of their length, and `context_leaf_key` only from a
/// compressed P-256 point; bytes that omit `governance_actor` or write it as
/// no identifier are refused, and a present one decodes (§5.13.3
/// "Serialization", rule 1).
#[test]
fn the_running_members_decode_only_from_their_written_form() -> TestResult {
    let (printed, _) = vector_111_extension()?;
    let genesis = "e84534c48028487af2f57f52b971aef3cb6e4c45cd2ac366679da24403105e12";
    let leaf_key = "03c68778428c14523e6b1ee0a0e46dfb3097cbcb385e485ce12908de822877d25e";
    let join_key = "4750d291653b408c99b4756f40259f135136235180855a9ddfa181252f734b0c";
    let set_hash = "a453528c7f90c94a6cc41360df89c14fdf258c2b8880c0042efa83b2cd793e89";
    for value in [genesis, leaf_key, join_key, set_hash] {
        for other in [
            value.to_uppercase(),
            value[..value.len() - 2].to_owned(),
            format!("{value}00"),
        ] {
            assert!(
                matches!(
                    decode_with(&printed, value, &other)?,
                    Err(ScpContextBindingError::DeserializationFailed(_))
                ),
                "{other} must be refused"
            );
        }
    }
    // 33 bytes that are no compressed point: an uncompressed prefix.
    let not_a_point = format!("04{}", &leaf_key[2..]);
    assert!(matches!(
        decode_with(&printed, leaf_key, &not_a_point)?,
        Err(ScpContextBindingError::DeserializationFailed(_))
    ));

    assert!(matches!(
        decode_with(&printed, "\"governance_actor\":null,", "")?,
        Err(ScpContextBindingError::DeserializationFailed(_))
    ));
    assert!(matches!(
        decode_with(
            &printed,
            "\"governance_actor\":null",
            "\"governance_actor\":\"did:dht:x\""
        )?,
        Err(ScpContextBindingError::DeserializationFailed(_))
    ));
    let actor = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq";
    let decoded = decode_with(
        &printed,
        "\"governance_actor\":null",
        &format!("\"governance_actor\":\"{actor}\""),
    )??;
    assert_eq!(
        decoded.governance_actor.map(|a| a.to_string()).as_deref(),
        Some(actor)
    );
    Ok(())
}

/// `binding_epoch` and `governance_epoch` above 2^53 − 1, and
/// `context_update_run` or `ceiling_policy` other than 0 or 1, are refused
/// (§5.13.3 "Serialization").
#[test]
fn the_bounded_running_members_are_refused_out_of_range() -> TestResult {
    let (printed, _) = vector_111_extension()?;
    for member in ["binding_epoch", "governance_epoch"] {
        let at_bound = decode_with(
            &printed,
            &format!("\"{member}\":0"),
            &format!("\"{member}\":9007199254740991"),
        )?;
        assert!(at_bound.is_ok(), "{member} at 2^53 - 1 decodes");
        assert_eq!(
            decode_with(
                &printed,
                &format!("\"{member}\":0"),
                &format!("\"{member}\":9007199254740992"),
            )?,
            Err(ScpContextBindingError::EpochOutOfRange {
                member,
                value: 9_007_199_254_740_992
            })
        );
    }
    for member in ["context_update_run", "ceiling_policy"] {
        assert_eq!(
            decode_with(
                &printed,
                &format!("\"{member}\":0"),
                &format!("\"{member}\":2")
            )?,
            Err(ScpContextBindingError::FlagOutOfRange { member, value: 2 })
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Fixtures of the running-context fields
// ---------------------------------------------------------------------------

const GENESIS: [u8; 32] = [0x61; 32];

/// A context's two operators, their operator set, and each operator's
/// assignment of `assign_seq` at its log's head, in force at `position`.
fn in_force_at(
    position: u64,
    assign_seq: u64,
) -> TestResult<(OperatorSet, Vec<AssignmentInForce>)> {
    let ops = two_operators(0x10, 0x20)?;
    let set = OperatorSet::new(
        2,
        &[ops[0].operator(), ops[1].operator()],
        ops[0].operator(),
    )?;
    let held = HeldGenesis::for_testing(GENESIS);
    let in_force = ops
        .iter()
        .map(|op| -> TestResult<AssignmentInForce> {
            let anchored = op.assignment(&GENESIS, assign_seq)?.verify_anchored(
                &held,
                &op.state()?,
                std::time::SystemTime::now(),
            )?;
            Ok(AssignmentInForce::for_testing(anchored, position))
        })
        .collect::<TestResult<_>>()?;
    Ok((set, in_force))
}

/// An identity no operator holds.
const OTHER: Identifier = Identifier::from_bytes([0x77; 32]);

/// Running fields before a Commit, under the assignments of `assign_seq` 0:
/// the first operator's host key at leaf index 0, governance
/// epoch `epoch` under `actor`, and `run` as `context_update_run`.
fn pre(epoch: u64, actor: Option<Identifier>, run: u8) -> TestResult<RunningFields> {
    let (set, in_force) = in_force_at(1, 0)?;
    let first = in_force.first().ok_or("an assignment")?;
    Ok(RunningFields {
        genesis_hash: GENESIS,
        context_leaf_index: 0,
        context_leaf_key: ContextLeafKey::new(*first.host_key())?,
        join_key_hash: [0x4a; 32],
        operator_set_hash: operator_set_hash(&set, &in_force)?,
        governance_epoch: epoch,
        governance_actor: actor,
        context_update_run: run,
    })
}

/// The fields a context-leaf Commit of `kind` at position 7, under the
/// assignments of `assign_seq` in force there, derives from `pre`.
fn leaf_commit(
    pre: &RunningFields,
    kind: ContextLeafCommitKind,
    assign_seq: u64,
) -> TestResult<Result<RunningFields, RunningFieldsDerivationError>> {
    let (set, in_force) = in_force_at(7, assign_seq)?;
    Ok(expected_running_fields(
        pre,
        &CommitAuthor::ContextLeaf(ContextLeafCommit {
            kind,
            position: 7,
            operator_set: &set,
            assignments_in_force: &in_force,
        }),
    ))
}

/// `operator_set_hash` over the assignments of `assign_seq` at position 7.
fn hash_at_7(assign_seq: u64) -> TestResult<[u8; 32]> {
    let (set, in_force) = in_force_at(7, assign_seq)?;
    Ok(operator_set_hash(&set, &in_force)?)
}

fn replacement() -> ContextLeafReplacement {
    ContextLeafReplacement {
        context_leaf_key: crate::test_kel::host_point(0x60),
    }
}

/// An Update of the context leaf alone to [`replacement`].
fn update(record_after_update: RecordAfterUpdate) -> ContextLeafCommitKind {
    ContextLeafCommitKind::UpdateAlone {
        replacement: replacement(),
        record_after_update,
    }
}

// ---------------------------------------------------------------------------
// Rule 11, one test per Commit kind
// ---------------------------------------------------------------------------

/// A member's Commit keeps every context-leaf field and `genesis_hash`, sets
/// `context_update_run` to 0, and acts as its committer.
#[test]
fn a_member_commit_keeps_the_context_leaf_fields() -> TestResult {
    let pre = pre(0, None, 1)?;
    let acting = two_operators(0x10, 0x20)?[0].operator();
    let next = expected_running_fields(&pre, &CommitAuthor::Member { acting })?;
    assert_eq!(
        next,
        RunningFields {
            governance_epoch: 1,
            governance_actor: Some(acting),
            context_update_run: 0,
            ..pre
        }
    );
    Ok(())
}

/// The founding Commit keeps the leaf, `governance_epoch` 0 and
/// `governance_actor` none, and sets `operator_set_hash` over the
/// assignments in force at its position.
#[test]
fn the_founding_commit_sets_operator_set_hash_and_keeps_governance() -> TestResult {
    let pre = RunningFields {
        operator_set_hash: [0; 32],
        ..pre(0, None, 0)?
    };
    let next = leaf_commit(&pre, ContextLeafCommitKind::Founding, 0)??;
    assert_eq!(
        next,
        RunningFields {
            operator_set_hash: hash_at_7(0)?,
            ..pre
        }
    );
    assert_ne!(next.operator_set_hash, [0; 32]);
    Ok(())
}

/// An Update of the context leaf alone sets the key its replacement gives,
/// keeps the leaf index, since an `UpdatePath` replaces the committer's leaf
/// in place (RFC 9420 §12.4), and sets `operator_set_hash` over the
/// assignments now in force and `context_update_run` 1.
#[test]
fn a_context_leaf_replacement_sets_the_key_and_keeps_the_index() -> TestResult {
    let pre = RunningFields {
        context_leaf_index: 3,
        ..pre(2, Some(OTHER), 0)?
    };
    let next = leaf_commit(&pre, update(RecordAfterUpdate::NoneHeld), 1)??;
    assert_eq!(
        next,
        RunningFields {
            context_leaf_key: crate::test_kel::host_point(0x60),
            operator_set_hash: hash_at_7(1)?,
            context_update_run: 1,
            ..pre
        }
    );
    assert_ne!(next.operator_set_hash, pre.operator_set_hash);
    Ok(())
}

/// The TTL-close Commit keeps the leaf and the governance epoch, which it
/// does not act for, and sets `context_update_run` to 0.
#[test]
fn a_ttl_close_commit_keeps_the_leaf_and_the_governance_epoch() -> TestResult {
    let pre = pre(4, Some(OTHER), 1)?;
    let next = leaf_commit(
        &pre,
        ContextLeafCommitKind::TtlClose { replacement: None },
        0,
    )??;
    assert_eq!(
        next,
        RunningFields {
            operator_set_hash: hash_at_7(0)?,
            context_update_run: 0,
            ..pre
        }
    );
    Ok(())
}

/// A governance action's executing Commit acts as its proposer: a proposer
/// other than `governance_actor` advances the epoch and becomes the actor.
#[test]
fn a_governance_executing_commit_acts_as_its_proposer() -> TestResult {
    let pre = pre(4, Some(OTHER), 0)?;
    let proposer = two_operators(0x10, 0x20)?[1].operator();
    let next = leaf_commit(
        &pre,
        ContextLeafCommitKind::Executing {
            proposer,
            replacement: None,
        },
        0,
    )??;
    assert_eq!(
        next,
        RunningFields {
            operator_set_hash: hash_at_7(0)?,
            governance_epoch: 5,
            governance_actor: Some(proposer),
            ..pre
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// "Governance epoch" and "Context update run", one test per rule
// ---------------------------------------------------------------------------

/// "Both are 0 and null at founding", and the first Commit with an acting
/// identity advances the epoch to 1 under that identity.
#[test]
fn governance_epoch_advances_from_founding_on_the_first_acting_identity() -> TestResult {
    let pre = pre(0, None, 0)?;
    let next = expected_running_fields(&pre, &CommitAuthor::Member { acting: OTHER })?;
    assert_eq!(
        (next.governance_epoch, next.governance_actor),
        (1, Some(OTHER))
    );
    Ok(())
}

/// A Commit whose acting identity is `governance_actor` leaves both
/// unchanged, a member's and an executing Commit's alike.
#[test]
fn governance_epoch_stays_while_the_acting_identity_is_governance_actor() -> TestResult {
    let pre = pre(6, Some(OTHER), 0)?;
    let member = expected_running_fields(&pre, &CommitAuthor::Member { acting: OTHER })?;
    assert_eq!(
        (member.governance_epoch, member.governance_actor),
        (6, Some(OTHER))
    );
    let executing = leaf_commit(
        &pre,
        ContextLeafCommitKind::Executing {
            proposer: OTHER,
            replacement: None,
        },
        0,
    )??;
    assert_eq!(
        (executing.governance_epoch, executing.governance_actor),
        (6, Some(OTHER))
    );
    Ok(())
}

/// A Commit with an acting identity other than `governance_actor` adds one
/// to `governance_epoch` and sets `governance_actor` to it.
#[test]
fn governance_epoch_advances_when_the_acting_identity_differs() -> TestResult {
    let acting = two_operators(0x10, 0x20)?[0].operator();
    let pre = pre(6, Some(OTHER), 0)?;
    let next = expected_running_fields(&pre, &CommitAuthor::Member { acting })?;
    assert_eq!(
        (next.governance_epoch, next.governance_actor),
        (7, Some(acting))
    );
    Ok(())
}

/// No Commit a context leaf authors other than an executing Commit has an
/// acting identity, so each leaves `governance_epoch` and
/// `governance_actor`.
#[test]
fn a_context_leaf_commit_without_an_acting_identity_leaves_governance() -> TestResult {
    let pre = pre(6, Some(OTHER), 0)?;
    for kind in [
        ContextLeafCommitKind::Founding,
        ContextLeafCommitKind::Consequence { replacement: None },
        ContextLeafCommitKind::TtlClose { replacement: None },
        ContextLeafCommitKind::Reseat { replacement: None },
        update(RecordAfterUpdate::NoneHeld),
    ] {
        let next = leaf_commit(&pre, kind, 0)??;
        assert_eq!(
            (next.governance_epoch, next.governance_actor),
            (6, Some(OTHER)),
            "{kind:?}"
        );
    }
    Ok(())
}

/// `governance_epoch` does not advance past 2^53 − 1, the largest value an
/// extension carries; a Commit that would advance it is refused, and one
/// that would not is derived.
#[test]
fn governance_epoch_does_not_advance_past_two_to_the_53_minus_one() -> TestResult {
    let pre = pre(MAX_EXTENSION_EPOCH, Some(OTHER), 0)?;
    let acting = two_operators(0x10, 0x20)?[0].operator();
    assert_eq!(
        expected_running_fields(&pre, &CommitAuthor::Member { acting }),
        Err(RunningFieldsDerivationError::GovernanceEpochExhausted)
    );
    let same = expected_running_fields(&pre, &CommitAuthor::Member { acting: OTHER })?;
    assert_eq!(same.governance_epoch, MAX_EXTENSION_EPOCH);
    Ok(())
}

/// `context_update_run` is 1 after an Update of the context leaf alone.
#[test]
fn context_update_run_is_one_after_an_update_of_the_context_leaf_alone() -> TestResult {
    let next = leaf_commit(&pre(0, None, 0)?, update(RecordAfterUpdate::NoneHeld), 0)??;
    assert_eq!(next.context_update_run, 1);
    Ok(())
}

/// `context_update_run` is 0 after every other Commit, from 1.
#[test]
fn context_update_run_is_zero_after_every_other_commit() -> TestResult {
    let pre = pre(0, None, 1)?;
    let member = expected_running_fields(&pre, &CommitAuthor::Member { acting: OTHER })?;
    assert_eq!(member.context_update_run, 0);
    for kind in [
        ContextLeafCommitKind::Founding,
        ContextLeafCommitKind::Executing {
            proposer: OTHER,
            replacement: None,
        },
        ContextLeafCommitKind::Consequence { replacement: None },
        ContextLeafCommitKind::TtlClose { replacement: None },
        ContextLeafCommitKind::Reseat { replacement: None },
    ] {
        assert_eq!(
            leaf_commit(&pre, kind, 0)??.context_update_run,
            0,
            "{kind:?}"
        );
    }
    Ok(())
}

/// The bound of §5.16.3 "What it authors": an Update of the context leaf
/// alone whose sending epoch's `context_update_run` is 1 is refused unless
/// a move or host-change record lies after the Commit that set it to 1.
#[test]
fn an_update_after_an_update_needs_a_move_or_host_change_between() -> TestResult {
    let pre = pre(0, None, 1)?;
    assert_eq!(
        leaf_commit(&pre, update(RecordAfterUpdate::NoneHeld), 1)?,
        Err(RunningFieldsDerivationError::ConsecutiveContextUpdate)
    );
    let next = leaf_commit(&pre, update(RecordAfterUpdate::MoveOrHostChange), 1)??;
    assert_eq!(next.context_update_run, 1);
    assert_eq!(next.context_leaf_key, crate::test_kel::host_point(0x60));
    Ok(())
}

/// A context-leaf Commit's assignments must be its context's, in force at
/// its own position.
#[test]
fn expected_refuses_assignments_of_another_context_or_position() -> TestResult {
    let pre = pre(0, None, 0)?;
    let (set, in_force) = in_force_at(5, 0)?;
    let at_7 = CommitAuthor::ContextLeaf(ContextLeafCommit {
        kind: ContextLeafCommitKind::TtlClose { replacement: None },
        position: 7,
        operator_set: &set,
        assignments_in_force: &in_force,
    });
    assert_eq!(
        expected_running_fields(&pre, &at_7),
        Err(RunningFieldsDerivationError::AssignmentsAtAnotherPosition {
            commit: 7,
            assignments: 5
        })
    );
    let other_context = RunningFields {
        genesis_hash: [0x62; 32],
        ..pre
    };
    let at_5 = CommitAuthor::ContextLeaf(ContextLeafCommit {
        position: 5,
        ..match at_7 {
            CommitAuthor::ContextLeaf(leaf) => leaf,
            CommitAuthor::Member { .. } => return Err("a context-leaf Commit".into()),
        }
    });
    assert_eq!(
        expected_running_fields(&other_context, &at_5),
        Err(RunningFieldsDerivationError::AssignmentsOfAnotherContext)
    );
    assert_eq!(
        expected_running_fields(
            &pre,
            &CommitAuthor::ContextLeaf(ContextLeafCommit {
                kind: ContextLeafCommitKind::TtlClose { replacement: None },
                position: 5,
                operator_set: &set,
                assignments_in_force: in_force.get(..1).ok_or("one assignment")?,
            })
        ),
        Err(RunningFieldsDerivationError::OperatorSet(
            GenesisRecordError::AssignmentCount {
                expected: 2,
                got: 1
            }
        ))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The member-Commit check, one test per field a member Commit changes
// ---------------------------------------------------------------------------

/// The check of a member's Commit whose committed fields are the expected
/// ones with `change` applied.
fn check_member_commit(
    change: impl FnOnce(&mut RunningFields),
) -> TestResult<Result<(), RunningFieldError>> {
    let expected =
        expected_running_fields(&pre(0, None, 0)?, &CommitAuthor::Member { acting: OTHER })?;
    let mut committed = expected;
    change(&mut committed);
    Ok(check_running_fields(&expected, &committed))
}

/// The refusal of a member Commit that changes `field`, and its reason.
fn assert_refused(
    field: RunningField,
    reason: RefusalReason,
    change: impl FnOnce(&mut RunningFields),
) -> TestResult {
    let error = check_member_commit(change)?
        .err()
        .ok_or("the change is refused")?;
    assert_eq!(error, RunningFieldError { field });
    assert_eq!(error.refusal_reason(), reason);
    Ok(())
}

#[test]
fn check_accepts_the_expected_fields() -> TestResult {
    assert_eq!(check_member_commit(|_| {})?, Ok(()));
    Ok(())
}

#[test]
fn check_refuses_a_member_commit_that_changes_context_leaf_index() -> TestResult {
    assert_refused(
        RunningField::ContextLeafIndex,
        RefusalReason::ContextLeaf,
        |c| {
            c.context_leaf_index = 1;
        },
    )
}

#[test]
fn check_refuses_a_member_commit_that_changes_context_leaf_key() -> TestResult {
    assert_refused(
        RunningField::ContextLeafKey,
        RefusalReason::ContextLeaf,
        |c| {
            c.context_leaf_key = crate::test_kel::host_point(0x60);
        },
    )
}

#[test]
fn check_refuses_a_member_commit_that_changes_join_key_hash() -> TestResult {
    assert_refused(RunningField::JoinKeyHash, RefusalReason::ContextLeaf, |c| {
        c.join_key_hash[0] ^= 1;
    })
}

#[test]
fn check_refuses_a_member_commit_that_changes_operator_set_hash() -> TestResult {
    assert_refused(
        RunningField::OperatorSetHash,
        RefusalReason::ContextLeaf,
        |c| {
            c.operator_set_hash[31] ^= 1;
        },
    )
}

/// `genesis_hash` is no reserved field of §5.16.3 but a genesis fact, so a
/// running context refuses its change with reason 11 (rule 11).
#[test]
fn check_refuses_a_member_commit_that_changes_genesis_hash() -> TestResult {
    assert_refused(RunningField::GenesisHash, RefusalReason::Malformed, |c| {
        c.genesis_hash[0] ^= 1;
    })
}

/// A Commit that commits `governance_epoch`, `governance_actor` or
/// `context_update_run` other than "Governance epoch" and "Context update
/// run" derive is refused with reason 11.
#[test]
fn check_refuses_governance_epoch_actor_and_run_other_than_derived() -> TestResult {
    assert_refused(
        RunningField::GovernanceEpoch,
        RefusalReason::Malformed,
        |c| {
            c.governance_epoch = 0;
        },
    )?;
    assert_refused(
        RunningField::GovernanceActor,
        RefusalReason::Malformed,
        |c| {
            c.governance_actor = None;
        },
    )?;
    assert_refused(
        RunningField::ContextUpdateRun,
        RefusalReason::Malformed,
        |c| {
            c.context_update_run = 1;
        },
    )
}

/// A member Commit that changes `genesis_hash` (reason 11) and
/// `operator_set_hash` (reason 6) together is refused for
/// `operator_set_hash` with reason 6, the lowest reason that applies
/// (§5.16.3 "Reserved fields").
#[test]
fn a_commit_that_changes_both_kinds_of_field_gets_the_lowest_reason() -> TestResult {
    assert_refused(
        RunningField::OperatorSetHash,
        RefusalReason::ContextLeaf,
        |c| {
            c.genesis_hash[0] ^= 1;
            c.operator_set_hash[31] ^= 1;
        },
    )
}

// ---------------------------------------------------------------------------
// A replacement in every Commit kind that may carry one (§5.16.3
// "Replacement")
// ---------------------------------------------------------------------------

/// Every Commit a context leaf authors but the founding Commit may carry a
/// replacement: with one, it commits the replacement's key and keeps the
/// leaf index and `context_update_run` 0; without one, it keeps the key.
#[test]
fn every_context_leaf_kind_but_founding_sets_the_key_its_replacement_gives() -> TestResult {
    let pre = RunningFields {
        context_leaf_index: 3,
        ..pre(0, None, 1)?
    };
    let with = |replacement| {
        [
            ContextLeafCommitKind::Executing {
                proposer: OTHER,
                replacement,
            },
            ContextLeafCommitKind::Consequence { replacement },
            ContextLeafCommitKind::TtlClose { replacement },
            ContextLeafCommitKind::Reseat { replacement },
        ]
    };
    for kind in with(Some(replacement())) {
        let next = leaf_commit(&pre, kind, 0)??;
        assert_eq!(
            (
                next.context_leaf_key,
                next.context_leaf_index,
                next.context_update_run
            ),
            (crate::test_kel::host_point(0x60), 3, 0),
            "{kind:?}"
        );
    }
    for kind in with(None) {
        let next = leaf_commit(&pre, kind, 0)??;
        assert_eq!(next.context_leaf_key, pre.context_leaf_key, "{kind:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Rule 5 and the identifier members (Vector 150, "Serialization")
// ---------------------------------------------------------------------------

/// Vector 150's child extension decodes and writes back byte for byte as
/// printed (1500 bytes, the printed SHA-256), and its
/// `parent_governance_hash` is SHA-256 of the printed `parents` member,
/// which the shared `parent_governance_hash` computes from the two parents
/// in either order.
#[test]
fn child_extension_matches_vector_150() -> TestResult {
    let (printed, digest) = vector_150_extension()?;
    assert_eq!(printed.len(), 1500);
    assert_eq!(hex::encode(Sha256::digest(printed.as_bytes())), digest);
    let extension = ScpContextExtension::from_canonical_bytes(printed.as_bytes())?;
    assert_eq!(extension.to_canonical_bytes()?, printed.as_bytes());

    let (parents_member, printed_hash) = printed_block(VECTOR_150_PARENTS_HEADER, "0x")?;
    assert_eq!(parents_member.len(), 473);
    let member_hash: [u8; 32] = Sha256::digest(parents_member.as_bytes()).into();
    assert_eq!(hex::encode(member_hash), printed_hash);
    assert_eq!(extension.parent_governance_hash, Some(member_hash));

    let parent = |id: &String| GenesisParent {
        config: ParentGovernanceConfig::at_creation(),
        context_id: id.clone(),
    };
    let ascending: Vec<GenesisParent> = extension.parent_context_ids.iter().map(parent).collect();
    let descending: Vec<GenesisParent> = extension
        .parent_context_ids
        .iter()
        .rev()
        .map(parent)
        .collect();
    assert_eq!(ascending.len(), 2);
    assert_eq!(parent_governance_hash(&ascending)?, member_hash);
    assert_eq!(parent_governance_hash(&descending)?, member_hash);
    Ok(())
}

/// `parent_context_ids` out of ascending byte order, or naming one parent
/// twice, is refused (§5.13.3 "Serialization", rule 5).
#[test]
fn parent_context_ids_out_of_order_or_repeated_are_refused() -> TestResult {
    let (printed, _) = vector_150_extension()?;
    let first = "ctx-2dd43cdeca7275f33b63f803002cf0b690c0afc37f34c088c4ec69fdced1d9bd";
    let second = "ctx-5ae1572dc9d176482e8c88ef84579bbc2497746219cf643ba08ccd4a4d643928";
    let ids = format!("[\"{first}\",\"{second}\"]");
    for other in [
        format!("[\"{second}\",\"{first}\"]"),
        format!("[\"{first}\",\"{first}\"]"),
    ] {
        assert!(
            matches!(
                decode_with(&printed, &ids, &other)?,
                Err(ScpContextBindingError::ParentStructureInvalid { .. })
            ),
            "{other} must be refused"
        );
    }
    Ok(())
}

/// A `context_id` or a parent identifier that is not `"ctx-"` and 64
/// lowercase hexadecimal characters is refused (§5.13.3 "Serialization",
/// §5.16.6).
#[test]
fn a_context_id_not_in_its_text_form_is_refused() -> TestResult {
    let (child, _) = vector_150_extension()?;
    let own = "ctx-4f5e593b9bcf76d87b2d81cf5335b9bcfefb3f4730cf8442961fddff89b99096";
    let parent = "ctx-5ae1572dc9d176482e8c88ef84579bbc2497746219cf643ba08ccd4a4d643928";
    for (value, member) in [(own, "context_id"), (parent, "parent_context_ids")] {
        for other in [
            value.replacen("ctx-", "ctx:", 1),
            value.to_uppercase(),
            value[..value.len() - 2].to_owned(),
            "ctx-running".to_owned(),
        ] {
            assert_eq!(
                decode_with(&child, value, &other)?,
                Err(ScpContextBindingError::ContextIdNotTextForm { member }),
                "{other} in {member}"
            );
        }
    }
    Ok(())
}

/// A root extension that carries a `parent_governance_hash`, and a child
/// one that carries none, are refused (rules 5 and 6).
#[test]
fn a_root_with_a_parent_hash_and_a_child_without_one_are_refused() -> TestResult {
    let (root, _) = vector_111_extension()?;
    assert!(matches!(
        decode_with(
            &root,
            "\"parent_governance_hash\":null",
            &format!("\"parent_governance_hash\":\"{}\"", "ab".repeat(32)),
        )?,
        Err(ScpContextBindingError::ParentStructureInvalid { .. })
    ));
    let (child, _) = vector_150_extension()?;
    assert!(matches!(
        decode_with(
            &child,
            "\"parent_governance_hash\":\"35a141c0e390ee867482f3f6bbc4a807c4db051907b5c9fd90dfc0ab8ae4d74d\"",
            "\"parent_governance_hash\":null",
        )?,
        Err(ScpContextBindingError::ParentStructureInvalid { .. })
    ));
    Ok(())
}
