//! The leaf entry checked against the key position (`09-security-model.md`
//! §9.7.1, "Seating", "Checks before the leaf check", "The context leaf",
//! "The leaf count", check 1 of "Verification (MUST)").
//!
//! Every path that places a leaf calls [`check_leaf_entry`]: the creation
//! Commit, an Add, a reset re-add, an own-device Add, a re-seat, an
//! `UpdatePath` and an Update proposal. It reads the [`MergedPositions`],
//! the tree the Commit creates, and, for an Add, the proposer of the
//! executed `AddMember` and the sending-epoch governance state. It reads no
//! committer capability, and no resolver, clock or node.

use scp_did::Identifier;

use super::standing::{AttestedKey, LeafStanding, StaleCause};
use super::tree::Sender;
use super::{EpochTree, LeafEntryError, MAX_LEAVES_PER_IDENTITY, MergedPositions};
use crate::context::governance::state::GovernanceState;
use crate::context::roles::Capability;

/// The role a leaf's attestation names in `signing_key_id` (§9.5.2 field
/// 6). SCP-405's decoder maps `#active` and `#host` to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafRole {
    /// `#active`: a member's leaf.
    Active,
    /// `#host`: a context leaf, attested under its leaf operator's host key.
    Host,
}

/// The leaf an `UpdatePath` or an Update proposal replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplacedLeaf<'a> {
    /// The identifier the replaced leaf's attestation binds, which the
    /// replacement's must equal (§9.7.1, "Seating").
    pub identifier: &'a Identifier,
    /// The `active_key` the replaced leaf's attestation names.
    pub active_key: &'a scp_crypto::composite::CompositePublicKey,
}

/// Who added the leaf of an Add: the proposer of the `AddMember` the
/// executing Commit carries, and the governance state that decides its
/// grant (§9.7.1, "Checks before the leaf check").
#[derive(Debug, Clone, Copy)]
pub struct Adder<'a> {
    /// The `AddMember` proposal's proposer.
    pub proposer: &'a Identifier,
    /// The receiver's governance state at the sending epoch.
    pub governance: &'a GovernanceState,
}

/// The path that places the leaf (§9.7.1, "Seating").
#[derive(Debug, Clone, Copy)]
pub enum LeafSite<'a> {
    /// The creation Commit.
    Creation,
    /// An Add of a member's leaf, and who added it.
    Add(Adder<'a>),
    /// A reset re-add (`23-sync-and-offline-strategy.md` §23.5.2).
    ResetReAdd,
    /// An Add in an own-device Commit
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
    OwnDeviceAdd,
    /// The Add of a re-seat (§9.7.1, "The re-seat").
    Reseat,
    /// A leaf replacement by the committer's `UpdatePath`.
    UpdatePath(ReplacedLeaf<'a>),
    /// A leaf replacement by an Update proposal.
    UpdateProposal(ReplacedLeaf<'a>),
}

impl LeafSite<'_> {
    /// The leaf this site replaces, for an `UpdatePath` or an Update proposal.
    const fn replaced(&self) -> Option<ReplacedLeaf<'_>> {
        match self {
            Self::UpdatePath(replaced) | Self::UpdateProposal(replaced) => Some(*replaced),
            Self::Creation
            | Self::Add(_)
            | Self::ResetReAdd
            | Self::OwnDeviceAdd
            | Self::Reseat => None,
        }
    }
}

/// One placed leaf, as [`check_leaf_entry`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct LeafEntry<'a> {
    /// The path that places the leaf.
    pub site: LeafSite<'a>,
    /// The role the leaf's attestation names.
    pub role: LeafRole,
    /// The leaf's attested key and the identity its attestation binds.
    pub key: AttestedKey<'a>,
    /// The leaf's index in the tree the Commit creates.
    pub leaf_index: u32,
}

/// What [`check_leaf_entry`] decides for a leaf it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a context leaf is checked by its caller, by `05-contexts.md` §5.16.6 check 7"]
pub enum LeafEntryVerdict {
    /// The leaf is a member's leaf and passes every position check.
    Seated,
    /// The leaf is the context leaf, which the position checks do not
    /// check: the caller runs `05-contexts.md` §5.16.6 check 7 on it.
    ContextLeaf,
}

/// Checks one leaf a Commit places against its identity's position after
/// the Commit's advances and seating (§9.7.1, "Seating").
///
/// `merged` is the `Ok` of [`super::AppliedKeyPositions::merge`] for the
/// Commit, `created_tree` the tree the Commit creates, and `epoch` the epoch
/// it creates. In order:
/// 1. A replacement binds the identifier of the leaf it replaces.
/// 2. The leaf's index: at the context leaf index a `#host` leaf returns
///    [`LeafEntryVerdict::ContextLeaf`] and an `#active` leaf is refused;
///    elsewhere a `#host` leaf is refused, and the leaf at the index must
///    belong to the attested identity.
/// 3. An Add that this Commit seated from a non-empty `presented` has a
///    proposer holding `member:invite` in the sending-epoch governance
///    state, suspension included. No other Add reads a capability here:
///    `07-trust-validation-and-capabilities.md` §7.3.1.1 step 2 authorizes
///    it.
/// 4. A site that adds a leaf leaves the identity at most
///    `MAX_LEAVES_PER_IDENTITY` leaves.
/// 5. A position is recorded; it has no `presented` tip unless the site is
///    an Add; when it is Contested, a replacement keeps the replaced key and
///    no other site places a leaf.
/// 6. The leaf is current ([`super::KeyPositions::leaf_standing`]).
///
/// The positions at the sending epoch are not merged positions, so they do
/// not compile in `merged`'s place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::key_positions::{
///     check_leaf_entry, EpochTree, KeyPositions, LeafEntry, LeafEntryError, LeafEntryVerdict,
/// };
/// fn judge(
///     at_e: &KeyPositions,
///     tree: &EpochTree,
///     entry: LeafEntry<'_>,
/// ) -> Result<LeafEntryVerdict, LeafEntryError> {
///     check_leaf_entry(at_e, tree, entry, 1)
/// }
/// ```
///
/// # Errors
///
/// The [`LeafEntryError`] of the first check that fails.
pub fn check_leaf_entry(
    merged: &MergedPositions,
    created_tree: &EpochTree,
    entry: LeafEntry<'_>,
    epoch: u64,
) -> Result<LeafEntryVerdict, LeafEntryError> {
    let identifier = entry.key.identifier;
    let replaced = entry.site.replaced();
    if replaced.is_some_and(|replaced| replaced.identifier != identifier) {
        return Err(LeafEntryError::ReplacementChangesIdentity);
    }
    match (created_tree.sender(entry.leaf_index), entry.role) {
        (Some(Sender::ContextLeaf), LeafRole::Host) => return Ok(LeafEntryVerdict::ContextLeaf),
        (Some(Sender::ContextLeaf), LeafRole::Active) => {
            return Err(LeafEntryError::ActiveAtContextLeaf);
        }
        (Some(Sender::Member(_)) | None, LeafRole::Host) => {
            return Err(LeafEntryError::HostOutsideContextLeaf);
        }
        (Some(Sender::Member(holder)), LeafRole::Active) if holder == *identifier => {}
        (Some(Sender::Member(_)) | None, LeafRole::Active) => {
            return Err(LeafEntryError::LeafNotInTree {
                leaf_index: entry.leaf_index,
            });
        }
    }
    if let LeafSite::Add(adder) = entry.site
        && merged.reattached(identifier)
        && !adder
            .governance
            .holds(&adder.proposer.to_string(), &Capability::MemberInvite)
    {
        return Err(LeafEntryError::AdderWithoutMemberInvite);
    }
    if replaced.is_none() {
        let after = created_tree.leaves_of(identifier);
        if after > MAX_LEAVES_PER_IDENTITY {
            return Err(LeafEntryError::TooManyLeaves { after });
        }
    }
    let position = merged
        .position(identifier)
        .ok_or(LeafEntryError::NoPosition)?;
    if !position.presented().is_empty() && !matches!(entry.site, LeafSite::Add(_)) {
        return Err(LeafEntryError::PresentedOnNonAdd);
    }
    match merged
        .positions
        .leaf_standing(entry.key, created_tree, epoch)
    {
        LeafStanding::Current => Ok(LeafEntryVerdict::Seated),
        LeafStanding::Contested => match replaced {
            Some(replaced) if replaced.active_key == entry.key.active_key => {
                Ok(LeafEntryVerdict::Seated)
            }
            Some(_) => Err(LeafEntryError::ContestedKeyChange),
            None => Err(LeafEntryError::ContestedAdd),
        },
        LeafStanding::Stale(StaleCause::NoPosition) => Err(LeafEntryError::NoPosition),
        LeafStanding::Stale(cause) => Err(LeafEntryError::NotCurrent(cause)),
    }
}
