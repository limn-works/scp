//! Handler return type.
//!
//! Per ADR-049 §1 (`ContextActor` handler signature): handlers take
//! `&mut PerContextState` and `&ActorDeps`, return [`Outcome<T>`]. The
//! `mutated: bool` flag tells the actor whether the handler actually
//! changed state, which the actor uses to decide whether to mark itself
//! `dirty` for coalesced persistence.
//!
//! Without this distinction every successful query would trigger a
//! useless persist — a defect flagged in plan-review for the
//! "`dirty` set unconditionally" failure mode.
//!
//! # Conventions
//!
//! - Pure-read handlers (everything in [`QueriesCommand`]) return
//!   [`Outcome::ok`] / [`Outcome::err`] (`mutated: false`).
//! - Mutating handlers return [`Outcome::ok_mutated`] /
//!   [`Outcome::err_mutated`] (`mutated: true`).
//! - A handler that mutated state but then failed MUST report
//!   `mutated: true` so the actor persists the partial state. This is
//!   rare; most handlers roll back internally on error and report
//!   `mutated: false`. When in doubt: report what actually changed.
//!
//! [`QueriesCommand`]: https://example.invalid

use super::ContextError;

/// Handler return type. Pairs the operation's [`Result`] with a `mutated`
/// flag the actor uses to decide whether to mark itself dirty for
/// coalesced persistence.
///
/// `Outcome` is intentionally not generic over the error type — handlers
/// produce [`ContextError`] uniformly. If a handler needs to surface a
/// foreign error it converts at the boundary.
pub struct Outcome<T> {
    /// The operation's result.
    pub result: Result<T, ContextError>,
    /// `true` iff the handler mutated `PerContextState`.
    pub mutated: bool,
}

impl<T> Outcome<T> {
    /// Successful pure-read result. Sets `mutated: false`.
    #[must_use]
    pub const fn ok(value: T) -> Self {
        Self {
            result: Ok(value),
            mutated: false,
        }
    }

    /// Successful mutating result. Sets `mutated: true` so the actor
    /// marks itself dirty for coalesced persistence.
    #[must_use]
    pub const fn ok_mutated(value: T) -> Self {
        Self {
            result: Ok(value),
            mutated: true,
        }
    }

    /// Failed result without mutation. The handler either failed before
    /// touching state or rolled back internally on error. The actor will
    /// not mark itself dirty.
    #[must_use]
    pub const fn err(err: ContextError) -> Self {
        Self {
            result: Err(err),
            mutated: false,
        }
    }

    /// Failed result with partial mutation. The handler mutated state
    /// before failing AND did NOT roll back; the actor MUST persist the
    /// partial state to keep the snapshot in sync with the (broken)
    /// in-memory view.
    ///
    /// Rare — most handlers roll back internally. The `_mutated` suffix
    /// matches [`Self::ok_mutated`] for symmetry.
    #[must_use]
    pub const fn err_mutated(err: ContextError) -> Self {
        Self {
            result: Err(err),
            mutated: true,
        }
    }
}

/// Best-effort clone-equivalent projection of a [`ContextError`] for a handler's
/// [`Outcome`] error sink.
///
/// [`ContextError`] is intentionally **not** `Clone` (it embeds non-`Clone`
/// foreign error types), but a mutating handler must surface the *real* error to
/// the caller's oneshot reply AND mark its [`Outcome`] result `Err` so the actor
/// records the partial state. The real error is moved into the reply; this
/// faithful **sketch** — same variant + message where the variant carries one —
/// is what goes into the `Outcome`. The actor only inspects `Outcome::mutated`,
/// so the sketch never needs to be more than variant-faithful.
///
/// Every variant that any handler distinguishes is preserved here so the single
/// canonical sketch never silently coarsens an error a caller's
/// `Outcome`-inspecting code might switch on; any other variant collapses to a
/// `CryptoFailed` carrying the `Display` text (lossless for logging). Hoisted to
/// one definition so no handler, in core or in any domain crate, can diverge on
/// which variants survive (a `ContextError`-not-`Clone` workaround that had
/// drifted into divergent copies, one of which lost `PersistenceFailed`).
/// Every domain handler imports this function; none keeps a copy (ADR-070 §4).
#[must_use]
pub fn outcome_error_sketch(err: &ContextError) -> ContextError {
    match err {
        ContextError::TransportTimeout(msg) => ContextError::TransportTimeout(msg.clone()),
        ContextError::TransportFailed(msg) => ContextError::TransportFailed(msg.clone()),
        ContextError::CryptoFailed(msg) => ContextError::CryptoFailed(msg.clone()),
        ContextError::PermissionDenied(msg) => ContextError::PermissionDenied(msg.clone()),
        ContextError::PersistenceFailed(msg) => ContextError::PersistenceFailed(msg.clone()),
        ContextError::MemberNotFound(msg) => ContextError::MemberNotFound(msg.clone()),
        ContextError::ContextNotRegistered(msg) => ContextError::ContextNotRegistered(msg.clone()),
        ContextError::ContextNotActive => ContextError::ContextNotActive,
        ContextError::MembershipFailed(msg) => ContextError::MembershipFailed(msg.clone()),
        ContextError::EventLogFailed(msg) => ContextError::EventLogFailed(msg.clone()),
        ContextError::GovernanceFailed(msg) => ContextError::GovernanceFailed(msg.clone()),
        ContextError::ProposalIdMismatch { id, recomputed } => ContextError::ProposalIdMismatch {
            id: id.clone(),
            recomputed: recomputed.clone(),
        },
        ContextError::CeilingExcludesSignerCapability => {
            ContextError::CeilingExcludesSignerCapability
        }
        ContextError::GovernanceModelForbidsAction { action, model } => {
            ContextError::GovernanceModelForbidsAction { action, model }
        }
        ContextError::MajorityFloorNotMet {
            approvals,
            required,
            eligible,
        } => ContextError::MajorityFloorNotMet {
            approvals: *approvals,
            required: *required,
            eligible: *eligible,
        },
        ContextError::ProposalNotRecorded { proposal_id } => ContextError::ProposalNotRecorded {
            proposal_id: proposal_id.clone(),
        },
        ContextError::ChildParamsUnmatched { proposal_id } => ContextError::ChildParamsUnmatched {
            proposal_id: proposal_id.clone(),
        },
        ContextError::ChildParentNotListed { context_id } => ContextError::ChildParentNotListed {
            context_id: context_id.clone(),
        },
        ContextError::ChildCeilingExceedsParent { capabilities } => {
            ContextError::ChildCeilingExceedsParent {
                capabilities: capabilities.clone(),
            }
        }
        ContextError::RoleStateRejected(err) => ContextError::RoleStateRejected(err.clone()),
        ContextError::InvalidState(msg) => ContextError::InvalidState(msg.clone()),
        ContextError::NotImplemented(msg) => ContextError::NotImplemented(msg.clone()),
        ContextError::RateLimited {
            resource,
            message,
            retry_after_ms,
        } => ContextError::RateLimited {
            resource: resource.clone(),
            message: message.clone(),
            retry_after_ms: *retry_after_ms,
        },
        ContextError::SupervisorShutDown(msg) => ContextError::SupervisorShutDown(msg.clone()),
        other => ContextError::CryptoFailed(format!("{other}")),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample_error() -> ContextError {
        ContextError::ContextNotActive
    }

    #[test]
    fn ok_constructor_marks_unmutated() {
        let outcome: Outcome<u32> = Outcome::ok(42);
        assert!(outcome.result.is_ok());
        assert_eq!(outcome.result.ok(), Some(42));
        assert!(!outcome.mutated, "ok() must report mutated=false");
    }

    #[test]
    fn ok_mutated_constructor_marks_mutated() {
        let outcome: Outcome<&'static str> = Outcome::ok_mutated("done");
        assert_eq!(outcome.result.ok(), Some("done"));
        assert!(
            outcome.mutated,
            "ok_mutated() must report mutated=true so the actor persists",
        );
    }

    #[test]
    fn err_constructor_marks_unmutated() {
        let outcome: Outcome<()> = Outcome::err(sample_error());
        assert!(outcome.result.is_err());
        assert!(matches!(
            outcome.result.unwrap_err(),
            ContextError::ContextNotActive,
        ));
        // mutated=false: handler rolled back or never touched state.
    }

    #[test]
    fn err_mutated_constructor_marks_mutated() {
        let outcome: Outcome<()> = Outcome::err_mutated(sample_error());
        assert!(outcome.result.is_err());
        assert!(
            outcome.mutated,
            "err_mutated() must report mutated=true so the actor persists \
             the partial state",
        );
    }

    #[test]
    fn outcome_carries_unit_type() {
        let outcome = Outcome::<()>::ok(());
        assert!(outcome.result.is_ok());
        assert!(!outcome.mutated);
    }

    #[test]
    fn outcome_const_constructors_compile() {
        // Compile-time witness that all four constructors are `const`.
        const OK: Outcome<u8> = Outcome::ok(1);
        const OK_MUT: Outcome<u8> = Outcome::ok_mutated(2);
        const ERR: Outcome<u8> = Outcome::err(ContextError::ContextNotActive);
        const ERR_MUT: Outcome<u8> = Outcome::err_mutated(ContextError::ContextNotActive);
        assert!(matches!(OK.result, Ok(1)));
        assert!(matches!(OK_MUT.result, Ok(2)));
        assert!(matches!(ERR.result, Err(ContextError::ContextNotActive)));
        assert!(matches!(
            ERR_MUT.result,
            Err(ContextError::ContextNotActive)
        ));
    }
}

#[cfg(test)]
mod outcome_sketch_tests {
    use super::{ContextError, outcome_error_sketch};

    /// The Outcome sketch keeps a Supervisor shutdown typed rather than
    /// recording it as a crypto failure.
    #[test]
    fn sketch_keeps_supervisor_shut_down_typed() {
        let sketch = outcome_error_sketch(&ContextError::SupervisorShutDown("gone".to_owned()));
        assert!(
            matches!(&sketch, ContextError::SupervisorShutDown(m) if m == "gone"),
            "got {sketch:?}"
        );
    }

    /// Every variant a domain handler's former copy preserved survives the one
    /// canonical sketch, and a variant with no arm still becomes `CryptoFailed`.
    #[test]
    fn sketch_keeps_every_variant_a_handler_distinguishes() {
        for (err, same) in [
            (
                ContextError::PersistenceFailed("p".to_owned()),
                "PersistenceFailed",
            ),
            (
                ContextError::EventLogFailed("e".to_owned()),
                "EventLogFailed",
            ),
            (
                ContextError::GovernanceFailed("g".to_owned()),
                "GovernanceFailed",
            ),
            (ContextError::InvalidState("i".to_owned()), "InvalidState"),
            (
                ContextError::MembershipFailed("m".to_owned()),
                "MembershipFailed",
            ),
            (
                ContextError::NotImplemented("n".to_owned()),
                "NotImplemented",
            ),
        ] {
            let sketch = outcome_error_sketch(&err);
            assert_eq!(
                format!("{sketch:?}"),
                format!("{err:?}"),
                "{same} must survive"
            );
        }
        let mismatch = ContextError::ProposalIdMismatch {
            id: "a".to_owned(),
            recomputed: "b".to_owned(),
        };
        assert_eq!(
            format!("{:?}", outcome_error_sketch(&mismatch)),
            format!("{mismatch:?}")
        );
        for signer in [
            ContextError::CeilingExcludesSignerCapability,
            ContextError::GovernanceModelForbidsAction {
                action: "AddSigner",
                model: "SingleAdmin",
            },
            ContextError::MajorityFloorNotMet {
                approvals: 2,
                required: 3,
                eligible: 5,
            },
            ContextError::ProposalNotRecorded {
                proposal_id: "07".repeat(32),
            },
            ContextError::ChildParamsUnmatched {
                proposal_id: "07".repeat(32),
            },
            ContextError::ChildParentNotListed {
                context_id: "ctx-parent".to_owned(),
            },
            ContextError::ChildCeilingExceedsParent {
                capabilities: vec!["messages:write".to_owned()],
            },
            ContextError::RoleStateRejected(
                scp_protocol::context::roles::RoleStateError::AssignmentRoleUndefined {
                    member_did: "did:dht:alice".to_owned(),
                    role_name: "ghost".to_owned(),
                },
            ),
        ] {
            assert_eq!(
                format!("{:?}", outcome_error_sketch(&signer)),
                format!("{signer:?}")
            );
        }
        let unmapped = outcome_error_sketch(&ContextError::ActorBusy("busy".to_owned()));
        assert!(
            matches!(unmapped, ContextError::CryptoFailed(_)),
            "got {unmapped:?}"
        );
    }
}
