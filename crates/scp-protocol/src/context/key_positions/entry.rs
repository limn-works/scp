//! The leaf entry checked against the key position (`09-security-model.md`
//! §9.7.1, "Seating", "Checks before the leaf check", "The context leaf",
//! "The leaf count", check 1 of "Verification (MUST)").
//!
//! Every path that places a leaf calls [`check_leaf_entry`]: the creation
//! Commit, an Add, a reset re-add, an own-device Add, a re-seat, an
//! `UpdatePath` and an Update proposal. It reads the positions after the
//! Commit's advances and seating, the tree the Commit creates, and, for an
//! Add, the sending-epoch tree and governance state that decide whether the
//! adder holds `member:invite`. It reads no resolver, clock, relay or node.

use super::standing::{AttestedKey, LeafStanding, StaleCause};
use super::tree::Sender;
use super::{EpochTree, KeyPositions, LeafEntryError, MAX_LEAVES_PER_IDENTITY};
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
    /// The `active_key` the replaced leaf's attestation names.
    pub active_key: &'a [u8; 33],
}

/// Who added the leaf of an Add: the Commit's sender in the sending-epoch
/// tree, and the governance state that decides its grant.
#[derive(Debug, Clone, Copy)]
pub struct Adder<'a> {
    /// The sending epoch's tree.
    pub sending_tree: &'a EpochTree,
    /// The Commit's sender leaf index in `sending_tree`.
    pub sender_leaf_index: u32,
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
/// 1. The leaf's index: at the context leaf index a `#host` leaf returns
///    [`LeafEntryVerdict::ContextLeaf`] and an `#active` leaf is refused;
///    elsewhere a `#host` leaf is refused, and the leaf at the index must
///    belong to the attested identity.
/// 2. An Add's adder holds `member:invite` in the sending-epoch governance
///    state, unless the context leaf sent the Add, which the form of its
///    Commit authorizes (`07-trust-validation-and-capabilities.md` §7.3.1.1
///    step 2).
/// 3. A site that adds a leaf leaves the identity at most
///    `MAX_LEAVES_PER_IDENTITY` leaves.
/// 4. A position is recorded; it has no `presented` tip unless the site is
///    an Add; when it is Contested, a replacement keeps the replaced key and
///    no other site places a leaf.
/// 5. The leaf is current ([`KeyPositions::leaf_standing`]).
///
/// # Errors
///
/// The [`LeafEntryError`] of the first check that fails.
pub fn check_leaf_entry(
    merged: &KeyPositions,
    created_tree: &EpochTree,
    entry: LeafEntry<'_>,
    epoch: u64,
) -> Result<LeafEntryVerdict, LeafEntryError> {
    let identifier = entry.key.identifier;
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
    if let LeafSite::Add(adder) = entry.site {
        match adder.sending_tree.sender(adder.sender_leaf_index) {
            None => {
                return Err(LeafEntryError::AdderNotInTree {
                    leaf_index: adder.sender_leaf_index,
                });
            }
            Some(Sender::ContextLeaf) => {}
            Some(Sender::Member(sender)) => {
                if !adder
                    .governance
                    .holds(&sender.to_string(), &Capability::MemberInvite)
                {
                    return Err(LeafEntryError::AdderWithoutMemberInvite);
                }
            }
        }
    }
    let replaced = entry.site.replaced();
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
    match merged.leaf_standing(entry.key, created_tree, epoch) {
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
