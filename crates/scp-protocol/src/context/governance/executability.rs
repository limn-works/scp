//! When an action is executable, and the limits a proposal must keep.
//!
//! The rules are those of `07-trust-validation-and-capabilities.md`
//! §7.3.1.1 ("When an action is executable", "When a carried vote counts",
//! "The approval cap" and step 2) and `05-contexts.md` §5.9 invariants 4
//! and 5.
//!
//! [`required_approvals`] gives the approvals an action needs under the
//! receiver's governance state; [`check_action_limits`] refuses an action
//! that would break a limit of §5.9 invariant 4 or need more than
//! `MAX_GOVERNANCE_APPROVALS`; [`check_single_admin`] applies the
//! `SingleAdmin` proposer rule of step 2. The intake
//! ([`GovernanceIntake`](super::intake::GovernanceIntake)) runs the limit and
//! proposer checks when it accepts a proposal, and again, with the approvals,
//! when it decides an action is executable. Nothing here reads a clock.

use std::collections::BTreeSet;

use super::state::{GovernanceState, GovernanceStateError};
use super::wire::{MAX_GOVERNANCE_APPROVALS, leaf_key_hash};
use super::{GovernanceAction, GovernanceError, GovernanceLimit, GovernanceModelConfig};
use crate::context::params::Capability;
use crate::context::tree_key::{LeafMaps, LeafStatus};

/// Whose approvals count toward an action's requirement
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Electorate {
    /// Every current member, whether or not it holds `GovernanceVote`: the
    /// `ExtendTtl` and `PromoteContext` row, under every model.
    Members,
    /// The `Threshold` signers that are current members holding
    /// `GovernanceVote`.
    Signers,
    /// The members holding `GovernanceVote`.
    Voters,
}

/// The approvals an action needs in one governance state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// How many approvals the executing Commit carries.
    pub count: usize,
    /// Whose approvals count.
    pub electorate: Electorate,
}

/// The receiver's leaf map at the epoch a decision reads: the epoch a
/// received proposal was sent in, or the epoch `E` of the executing Commit.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeafStanding<'a> {
    /// The receiver's leaf maps.
    pub(crate) maps: &'a LeafMaps,
    /// The epoch whose map is read.
    pub(crate) epoch: u64,
}

impl LeafStanding<'_> {
    /// Whether `identifier` holds an open leaf whose standing is `Current`
    /// in the epoch's map.
    fn holds_current_leaf(&self, identifier: &str) -> bool {
        !current_leaf_key_hashes(self.maps, self.epoch, identifier).is_empty()
    }
}

/// The `Threshold` signers active in `state` at `standing`'s epoch: the
/// members of `signers` that are members holding a current leaf
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, the approval table;
/// ADR-031 §10 "Detection"). It reads no `DeadlockJustification`.
fn active_signers(state: &GovernanceState, standing: LeafStanding<'_>) -> usize {
    state
        .signers()
        .iter()
        .map(AsRef::as_ref)
        .collect::<BTreeSet<&str>>()
        .into_iter()
        .filter(|signer| state.members().contains_key(*signer))
        .filter(|signer| standing.holds_current_leaf(signer))
        .count()
}

/// The approvals `action` needs in `state`, by the table of spec 07
/// §7.3.1.1 "When an action is executable".
///
/// `ExtendTtl` and `PromoteContext` need one approval from every member under
/// every model. Otherwise `SingleAdmin` needs none; `Threshold` needs
/// `threshold` approvals from signers, except that a `ReconfigureGovernance`
/// in a deadlock, when fewer than `threshold` signers are active
/// ([`active_signers`] at `standing`), needs `floor(active / 2) + 1` and at
/// least 2; `Majority` needs `floor(eligible / 2) + 1` and `Unanimity`
/// `eligible`, where `eligible` counts the members holding `GovernanceVote`.
/// No count reads the action's `DeadlockJustification`, which the proposer
/// writes.
#[must_use]
pub(crate) fn required_approvals(
    state: &GovernanceState,
    action: &GovernanceAction,
    standing: LeafStanding<'_>,
) -> Requirement {
    if action.requires_every_member() {
        return Requirement {
            count: state.members().len(),
            electorate: Electorate::Members,
        };
    }
    let eligible = state.voters();
    match state.model() {
        GovernanceModelConfig::SingleAdmin { .. } => Requirement {
            count: 0,
            electorate: Electorate::Voters,
        },
        GovernanceModelConfig::Threshold { threshold, .. } => {
            let threshold = usize::try_from(*threshold).unwrap_or(usize::MAX);
            let count = match action {
                GovernanceAction::ReconfigureGovernance { .. } => {
                    let active = active_signers(state, standing);
                    if active < threshold {
                        (active / 2 + 1).max(2)
                    } else {
                        threshold
                    }
                }
                _ => threshold,
            };
            Requirement {
                count,
                electorate: Electorate::Signers,
            }
        }
        GovernanceModelConfig::Majority { .. } => Requirement {
            count: eligible.len() / 2 + 1,
            electorate: Electorate::Voters,
        },
        GovernanceModelConfig::Unanimity { .. } => Requirement {
            count: eligible.len(),
            electorate: Electorate::Voters,
        },
    }
}

/// Why an action breaks a limit or cannot be projected onto the state.
#[derive(Debug, thiserror::Error)]
pub enum LimitError {
    /// [`GovernanceError::LimitExceeded`] naming the limit.
    #[error(transparent)]
    Governance(#[from] GovernanceError),
    /// The action's state change refuses the state (for example a role no
    /// definition names), so no count after it exists.
    #[error(transparent)]
    State(#[from] GovernanceStateError),
}

/// The voter limit of `model` (`05-contexts.md` §5.9 invariant 4): 191
/// eligible voters under `Majority`, 96 under `Unanimity`, none otherwise.
const fn voter_limit(model: &GovernanceModelConfig) -> Option<GovernanceLimit> {
    match model {
        GovernanceModelConfig::Majority { .. } => Some(GovernanceLimit::MajorityVoters),
        GovernanceModelConfig::Unanimity { .. } => Some(GovernanceLimit::UnanimityVoters),
        GovernanceModelConfig::SingleAdmin { .. } | GovernanceModelConfig::Threshold { .. } => None,
    }
}

/// Refuses `action` in `state` when it breaks a limit of `05-contexts.md`
/// §5.9 invariant 4 or of `07-trust-validation-and-capabilities.md`
/// §7.3.1.1 "The approval cap".
///
/// An action breaks a limit when it would raise the eligible voters past the
/// context's voter limit, or the members of a context with a TTL past 96: the
/// count after the action exceeds the limit and exceeds the count before it,
/// so a context already above a limit is not frozen by an action that does
/// not raise the count. Any action whose required approvals exceed
/// `MAX_GOVERNANCE_APPROVALS` breaks the approval cap.
///
/// # Errors
///
/// [`LimitError::Governance`] carrying [`GovernanceError::LimitExceeded`]
/// naming the limit, or [`LimitError::State`] when the action's state change
/// refuses `state`.
pub(crate) fn check_action_limits(
    state: &GovernanceState,
    action: &GovernanceAction,
    standing: LeafStanding<'_>,
) -> Result<GovernanceState, LimitError> {
    let required = required_approvals(state, action, standing).count;
    if required > MAX_GOVERNANCE_APPROVALS {
        return Err(GovernanceError::LimitExceeded {
            limit: GovernanceLimit::MaxGovernanceApprovals,
        }
        .into());
    }
    let after = state.after_action(action)?;
    if let Some(limit) = voter_limit(after.model()) {
        let (before, now) = (state.voters().len(), after.voters().len());
        if now > limit.value() && now > before {
            return Err(GovernanceError::LimitExceeded { limit }.into());
        }
    }
    if state.ttl_deadline().is_some() {
        let limit = GovernanceLimit::TtlMembers;
        let (before, now) = (state.members().len(), after.members().len());
        if now > limit.value() && now > before {
            return Err(GovernanceError::LimitExceeded { limit }.into());
        }
    }
    Ok(after)
}

/// Why a `SingleAdmin` proposer may not propose or execute an action
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SingleAdminRefusal {
    /// The proposer is not the governance policy's `admin_did`.
    #[error("the proposer is not the context's admin_did")]
    NotAdmin,
    /// After the action, `admin_did` would not be a member holding
    /// `GovernancePropose`, so no member could propose again.
    #[error("the action would leave admin_did without a member holding governance:propose")]
    AdminLosesProposer,
}

/// The `SingleAdmin` proposer rule of spec 07 §7.3.1.1 step 2.
///
/// It checks `proposer`'s `action` in `state`, whose state after the action is
/// `after`: the proposer is `admin_did`, and after the action the policy's
/// `admin_did` is a member that holds `GovernancePropose`. Under any other
/// model it holds.
///
/// # Errors
///
/// The [`SingleAdminRefusal`] the proposal breaks.
pub(crate) fn check_single_admin(
    state: &GovernanceState,
    after: &GovernanceState,
    proposer: &str,
) -> Result<(), SingleAdminRefusal> {
    let GovernanceModelConfig::SingleAdmin { admin_did } = state.model() else {
        return Ok(());
    };
    if admin_did.as_ref() != proposer {
        return Err(SingleAdminRefusal::NotAdmin);
    }
    let GovernanceModelConfig::SingleAdmin { admin_did: next } = after.model() else {
        return Err(SingleAdminRefusal::AdminLosesProposer);
    };
    if after.holds(next.as_ref(), &Capability::GovernancePropose) {
        Ok(())
    } else {
        Err(SingleAdminRefusal::AdminLosesProposer)
    }
}

/// The capabilities `05-contexts.md` §5.5.1 names for `action`'s act.
///
/// A `SingleAdmin` proposer must also hold them (spec 07 §7.3.1.1 step 2):
/// `member:invite` to add a member, `member:remove` to remove one,
/// `role:assign` to assign or change a role, and both of the first two for a
/// `ResetMember`.
#[must_use]
pub(crate) const fn act_capabilities(action: &GovernanceAction) -> &'static [Capability] {
    match action {
        GovernanceAction::AddMember { .. } => &[Capability::MemberInvite],
        GovernanceAction::RemoveMember { .. } => &[Capability::MemberRemove],
        GovernanceAction::ChangeRole { .. } => &[Capability::RoleAssign],
        GovernanceAction::ResetMember { .. } => {
            &[Capability::MemberInvite, Capability::MemberRemove]
        }
        _ => &[],
    }
}

/// The SHA-256 hashes of the leaf keys `voter` holds in epoch `epoch`.
///
/// They are the `signature_key` of every leaf of `voter` that is open and
/// `Current` in epoch `epoch` of `maps`: the leaves a carried
/// vote's `leaf_key_hash` may name (spec 07 §7.3.1.1, "When a carried vote
/// counts"). One member may hold several leaves.
#[must_use]
pub(crate) fn current_leaf_key_hashes(maps: &LeafMaps, epoch: u64, voter: &str) -> Vec<[u8; 32]> {
    maps.iter()
        .filter(|(mapped, _)| *mapped == epoch)
        .flat_map(|(_, map)| map.iter())
        .filter(|(_, entry)| {
            !entry.closed
                && entry.status == LeafStatus::Current
                && entry.identifier.to_string() == voter
        })
        .map(|(_, entry)| leaf_key_hash(&entry.signature_key))
        .collect()
}

#[cfg(test)]
mod tests;
