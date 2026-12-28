//! Key positions, the advances that move them, and the key-position Commit
//! class.
//!
//! Sources: `09-security-model.md` §9.7.1, "Key positions are group state";
//! `05-contexts.md` §5.13.3, "Key positions";
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6, "With
//! key-history advances".
//!
//! Every member holds one position per identity that holds or has held a
//! leaf, or that a member staged, and the chain bytes of every held
//! position. One Commit's effect on them is two calls that a caller cannot
//! run in part, for every Commit, with or without an advance:
//! [`KeyPositions::apply_commit`] runs the class check and applies the
//! Commit's advances in proposal order, each against the position the
//! advances before it left, without changing the positions it was called
//! on; and [`AppliedKeyPositions::merge`], the only path from its result to
//! the [`MergedPositions`] the next epoch installs, checks the Commit's leaves, seats each identity
//! a `MemberJoined` or `MemberReset` leaf names, and deletes the bytes of
//! every position the created epoch does not hold. Both read the Commit's
//! bytes, the receiver's sending-epoch governance state, the two trees and
//! the positions, and no resolver, node, clock or transport: every member
//! that holds an epoch therefore reaches the same verdict.
//!
//! What this module does not build: the leaf envelope around each payload
//! (`sequence`, `prev_hash` and the committer's signature) and the step 1.6
//! pipeline that decodes a received Commit's block are SCP-335 and SCP-336.
//! `scp-mls` reads a received Commit's advances and proposal counts
//! (`StagedGovernanceCommit::key_history_advances` and
//! `StagedGovernanceCommit::commit_contents`) and packs a sender's advances
//! (`commit_key_positions`). The Commit dispatch path that calls these
//! functions, fills the two [`EpochTree`]s and the [`LeafOwner`]s a received
//! Commit needs, and calls the committer on the sender side is SCP-406.
//!
//! A member that installs a tree it did not build decodes the recorded
//! positions ([`RecordedPositions`]) and builds its own with
//! [`KeyPositions::install`], from chains nodes served and the branch
//! frames the group state carries ([`ContestedBranches`]).
//!
//! Every leaf check reads the positions and a leaf's attested key
//! ([`AttestedKey`]), which SCP-405 decodes from the `0xFF03` body:
//! [`KeyPositions::leaf_standing`] gives a leaf's standing (§9.7.1,
//! "Current").

mod advance;
mod apply;
mod authority;
mod branches;
mod classes;
mod entry;
mod error;
mod install;
mod merge;
mod own_device;
mod position;
mod reseat;
mod standing;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use scp_did::Identifier;
use scp_event_log::payload::KeyPositionRecordedPayload;
use scp_kel::ValidatedChain;
use sha2::{Digest, Sha256};

pub use advance::{ADVANCE_LENGTH_PREFIX_BYTES, KeyHistoryAdvance};
pub use authority::{
    AuthorityInput, CommitSender, ProposalByReference, ProposalKind, ProposalSender,
    check_authority, signer_leaf_is_current,
};
pub use branches::{
    ContestedBranches, ContestedBranchesError, ContestedEntry, MAX_CONTESTED_BRANCHES,
};
pub use classes::{
    CommitClassError, CommitContents, Forbidden, GROUP_CONTEXT_EXTENSIONS_PER_COMMIT,
};
pub use entry::{
    Adder, LeafEntry, LeafEntryVerdict, LeafRole, LeafSite, ReplacedLeaf, check_leaf_entry,
};
pub use error::{
    AdvanceDecodeError, AdvanceTooLarge, AuthorityError, EpochTreeError, IntegerField,
    KeyAdvanceError, KeyMergeError, LeafEntryError, OwnDeviceError, ReseatError, SeatError,
};
pub use install::{
    InstallOutcome, InstallRefusal, PositionBasis, PositionField, PositionInstall,
    RecordedPositions,
};
pub use own_device::{OwnDeviceCommit, check_own_device_commit};
pub use position::{KeyPosition, PositionShape, RecoveredAt, Reseat};
pub use reseat::{PlacedLeaf, check_reseat_per_recovery};
pub use standing::{AttestedKey, LeafStanding, StaleCause, installing_sequence};
pub use tree::{EpochTree, EpochTreeFields, EpochTreeLeaf};

use crate::context::governance::state::GovernanceState;
use crate::context::leaf_owner::LeafOwner;
use crate::jcs::SafeInteger;
use crate::node::frame::{MAX_RECORD_FRAME_VALUE_LEN, RECORD_FRAME_PREFIX_LEN};

/// The MLS proposal type of a `KeyHistoryAdvance` (`09-security-model.md`
/// §9.18.7).
pub const KEY_HISTORY_ADVANCE_PROPOSAL_TYPE: u16 = 0xF000;

/// The most `KeyHistoryAdvance` proposals one Commit carries (§9.18.17).
pub const MAX_KEY_ADVANCES_PER_COMMIT: usize = 13;

/// The longest key-event record frame, 262,144 bytes (§9.10.12).
///
/// It is the 33-byte prefix and a `value` of at most `Max blob size` − 33
/// bytes, the bound [`crate::node::key_events::encode_key_event_frame`] and
/// the frame decoder hold every frame to.
///
/// `09-security-model.md` §9.18.17's `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` row
/// names it in prose, "a frame that carries it takes at most 262,144", and
/// derives the advance bound from it (§9.7.1, "Where advances ride"). One
/// event of `MAX_EVENT_BYTES` (245,760) with its 4-byte length prefix and
/// the frame's 20-byte `value` header fits within it.
pub const MAX_KEY_EVENT_FRAME_BYTES: usize = RECORD_FRAME_PREFIX_LEN + MAX_RECORD_FRAME_VALUE_LEN;

/// The most bytes the `KeyHistoryAdvance` bodies of one Commit total, two
/// bodies that each carry a full key-event frame and its length prefix,
/// 524,296 bytes (§9.18.17; §9.7.1, "Where advances ride").
pub const MAX_KEY_ADVANCE_BYTES_PER_COMMIT: usize =
    2 * (MAX_KEY_EVENT_FRAME_BYTES + ADVANCE_LENGTH_PREFIX_BYTES);

/// The most positions pending with one `staged_by` after a Commit
/// (§9.18.17).
pub const MAX_PENDING_POSITIONS: usize = 13;

/// The epochs a staged position stays pending after `pending_since`
/// (§9.18.17).
pub const MAX_STAGED_EPOCHS: u64 = 64;

/// The most leaves one identity holds after an Add, a reset re-add, a
/// re-seat or an own-device Commit, whatever their standing (§9.7.1, "The
/// leaf count"; §9.18.17).
pub const MAX_LEAVES_PER_IDENTITY: usize = 10;

/// One position and the chain bytes this member keeps for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    position: KeyPosition,
    /// The chain through each kept tip: through each `presented` tip when
    /// `presented` is non-empty, and through each head otherwise, in the
    /// tips' order. `None` when the position is not held and its bytes are
    /// deleted (§9.7.1, "Bytes follow the held set"). Each chain is shared,
    /// so copying the positions copies pointers, and an advance replaces
    /// only the chain it extends.
    chains: Option<Vec<Arc<ValidatedChain>>>,
}

/// The key positions a member holds, keyed by the identifier's text form,
/// whose UTF-8 byte order is the order `05-contexts.md` §5.13.3 hashes them
/// in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPositions {
    entries: BTreeMap<String, Entry>,
}

/// The positions after one Commit's advances and seating: what
/// [`AppliedKeyPositions::merge`] returns.
///
/// The leaf-placing checks ([`check_leaf_entry`], [`check_own_device_commit`],
/// [`check_reseat_per_recovery`]) read this type, and the authority checks
/// ([`check_authority`], [`signer_leaf_is_current`]) read the positions at
/// the Commit's sending epoch, a [`KeyPositions`], so a caller cannot pass
/// one where the other belongs. [`Self::install_epoch`] is the one way from
/// this type to the next epoch's [`KeyPositions`], and it consumes the
/// value. The type is not `Clone`, so a caller cannot keep merged positions
/// beside the installed ones and judge authority on them:
///
/// ```compile_fail,E0599
/// use scp_protocol::context::key_positions::MergedPositions;
/// fn keep(merged: &MergedPositions) -> MergedPositions {
///     MergedPositions::clone(merged)
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the merged positions become the next epoch's only through `install_epoch`"]
pub struct MergedPositions {
    positions: KeyPositions,
    /// The identities this Commit seated from a non-empty `presented`, whose
    /// Add needs a proposer holding `member:invite` (§9.7.1, "Checks before
    /// the leaf check").
    reattached: BTreeSet<Identifier>,
    /// Each identity whose `reseat` the Commit's transitions changed, with
    /// its `reseat` after the advances and before those transitions: the
    /// value "One re-seat per recovery" reads for the tree before the
    /// Commit.
    reseat_before: BTreeMap<Identifier, Option<Reseat>>,
}

impl MergedPositions {
    /// The position recorded for `identifier` after the Commit.
    #[must_use]
    pub fn position(&self, identifier: &Identifier) -> Option<&KeyPosition> {
        self.positions.position(identifier)
    }

    /// `key_positions_hash` of the positions after the Commit
    /// (`05-contexts.md` §5.13.3).
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.positions.hash()
    }

    /// The standing of the leaf whose attestation names `key` in the epoch
    /// `epoch` the Commit creates, whose tree is `tree`, at the positions
    /// after the Commit (§9.7.1, "Current"): [`KeyPositions::leaf_standing`]
    /// over them.
    #[must_use]
    pub fn leaf_standing(
        &self,
        key: AttestedKey<'_>,
        tree: &EpochTree,
        epoch: u64,
    ) -> LeafStanding {
        self.positions.leaf_standing(key, tree, epoch)
    }

    /// The positions the epoch the Commit creates starts from, once the
    /// Commit's leaf checks have passed.
    #[must_use]
    pub fn install_epoch(self) -> KeyPositions {
        self.positions
    }

    /// Whether this Commit seated `identifier` from a non-empty `presented`.
    fn reattached(&self, identifier: &Identifier) -> bool {
        self.reattached.contains(identifier)
    }

    /// `identifier`'s `reseat` after the Commit's advances and before its
    /// `reseat` transitions.
    fn reseat_before(&self, identifier: &Identifier) -> Option<Reseat> {
        self.reseat_before.get(identifier).map_or_else(
            || {
                self.positions
                    .position(identifier)
                    .and_then(KeyPosition::reseat)
            },
            |before| *before,
        )
    }
}

/// A re-seat Commit's Add, as the `reseat` transitions read it (§9.7.1, "A
/// newer request supersedes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReseatPlacement<'a> {
    /// The re-seated identity.
    pub identifier: &'a Identifier,
    /// The re-seat request's `request_seq`.
    pub request_seq: u64,
    /// The index, in the tree the Commit creates, at which the Add places
    /// the new leaf.
    pub leaf_index: u32,
}

/// What a Commit does to the tree's leaves, as the `reseat` transitions of
/// §9.7.1 "A newer request supersedes" read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafChanges<'a> {
    /// The committer's leaf index in the sending epoch's tree.
    pub committer_leaf_index: u32,
    /// The leaf indices, in the sending epoch's tree, that the Commit's
    /// Removes take. A replacement by `UpdatePath` or Update proposal keeps
    /// its index and is no Remove.
    pub removed: &'a [u32],
    /// The re-seat the Commit carries, or `None`.
    pub reseat: Option<ReseatPlacement<'a>>,
}

/// One Commit as the key positions read it: a flat input to
/// [`KeyPositions::apply_commit`].
#[derive(Debug, Clone, Copy)]
pub struct KeyPositionCommit<'a> {
    /// The Commit's sending epoch `E`.
    pub sending_epoch: u64,
    /// The receiver's governance state at `E`, which decides whether the
    /// committer holds `member:invite` (§9.7.1, "Who may advance a
    /// position").
    pub governance: &'a GovernanceState,
    /// `E`'s ratchet tree.
    pub tree: &'a EpochTree,
    /// The Commit's sender leaf index in `E`'s tree.
    pub sender_leaf_index: u32,
    /// The Commit's block and proposal counts, which the class check reads.
    pub contents: CommitContents<'a>,
    /// The bodies of the Commit's `0xF000` proposals, in proposal order.
    pub advances: &'a [&'a [u8]],
}

/// The positions after one Commit's advances, not yet merged. Only
/// [`KeyPositions::apply_commit`] builds one, and only [`Self::merge`] turns
/// it into the [`MergedPositions`].
#[derive(Debug, Clone)]
pub struct AppliedKeyPositions<'a> {
    positions: KeyPositions,
    derived_leaves: Vec<KeyPositionRecordedPayload>,
    /// The committer, or `None` for a context-leaf Commit, which carries no
    /// advance.
    committer: Option<Identifier>,
    /// Whether the Commit carried an advance.
    advanced: bool,
    sending_epoch: u64,
    created_epoch: SafeInteger,
    /// The sending-epoch tree, which seating reads.
    tree: &'a EpochTree,
}

/// What [`AppliedKeyPositions::merge`] checks and applies besides the
/// advances.
#[derive(Debug, Clone, Copy)]
pub struct KeyPositionMerge<'a> {
    /// Every leaf of the Commit, classified by
    /// [`crate::context::leaf_owner::classify_leaf`], in block order.
    pub leaves: &'a [LeafOwner<'a>],
    /// The tree of the epoch the Commit creates.
    pub created_tree: &'a EpochTree,
    /// What the Commit does to the tree's leaves.
    pub leaf_changes: LeafChanges<'a>,
}

impl AppliedKeyPositions<'_> {
    /// One `KeyPositionRecorded` payload per identity the advances move, in
    /// the order of each identity's first advance, each recording the
    /// position after that identity's last advance: the payloads a committer
    /// carries as leaves.
    #[must_use]
    pub fn derived_leaves(&self) -> &[KeyPositionRecordedPayload] {
        &self.derived_leaves
    }
}

impl KeyPositions {
    /// The position recorded for `identifier`.
    #[must_use]
    pub fn position(&self, identifier: &Identifier) -> Option<&KeyPosition> {
        self.entries
            .get(&identifier.to_string())
            .map(|entry| &entry.position)
    }

    /// Every recorded position, in ascending UTF-8 byte order of the
    /// identifiers' text forms.
    pub fn positions(&self) -> impl Iterator<Item = &KeyPosition> {
        self.entries.values().map(|entry| &entry.position)
    }

    /// Whether `identifier`'s position is held in `epoch`, whose tree is
    /// `tree`: the identity holds a leaf, or the position is pending
    /// (§9.7.1). False when no position is recorded.
    #[must_use]
    pub fn is_held(&self, identifier: &Identifier, tree: &EpochTree, epoch: u64) -> bool {
        self.position(identifier)
            .is_some_and(|position| held(position, tree, epoch))
    }

    /// `key_positions_hash`: SHA-256 of the RFC 8785 form of the positions,
    /// with no domain separator (`05-contexts.md` §5.13.3, "Key positions").
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_form()).into()
    }

    /// The RFC 8785 `positions` form [`Self::hash`] hashes
    /// (`05-contexts.md` §5.13.3, "Key positions"): the bytes a baseline's
    /// `key_positions` field carries, which [`RecordedPositions::decode`]
    /// reads.
    #[must_use]
    pub fn positions_form(&self) -> Vec<u8> {
        self.canonical_form().into_bytes()
    }

    /// The head digest of each chain kept for `identifier`'s position, in
    /// the tips' order; `None` when no position is recorded or its bytes
    /// are deleted. A test reads which branches a member still keeps.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn kept_chain_heads(&self, identifier: &Identifier) -> Option<Vec<[u8; 32]>> {
        let chains = self.entries.get(&identifier.to_string())?.chains.as_ref()?;
        Some(chains.iter().map(|chain| chain.head_digest()).collect())
    }

    /// The RFC 8785 form of the array of every position's element, in
    /// ascending UTF-8 byte order of the identifiers' text forms.
    fn canonical_form(&self) -> String {
        positions_form(self.entries.values().map(|entry| &entry.position))
    }
}

/// The RFC 8785 array of `positions`' elements, in the order given.
fn positions_form<'a>(positions: impl Iterator<Item = &'a KeyPosition>) -> String {
    let mut form = String::from("[");
    for (index, position) in positions.enumerate() {
        if index > 0 {
            form.push(',');
        }
        position.write_hash_element(&mut form);
    }
    form.push(']');
    form
}

/// One genesis operator's position in the founding region.
///
/// `05-contexts.md` §5.16.6, "Founding region", `key_positions`: `heads`
/// is the one pair of the event whose digest is the operator's genesis
/// `key_state_head`, and `recovered_at` names the latest `RootRecovery` at
/// or below that event, at epoch 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundingPosition {
    /// The genesis operator.
    pub identifier: Identifier,
    /// The event at the operator's genesis `key_state_head`.
    pub head: scp_event_log::payload::HeadPair,
    /// `[1, seq, digest]` of the latest `RootRecovery` at or below `head`,
    /// or `None` when there is none.
    pub recovered_at: Option<RecoveredAt>,
}

/// The RFC 8785 bytes of the founding `key_positions` field: one Linear
/// position per entry of `positions`, with no `presented` tip, no staging
/// and a null `reseat`, in ascending UTF-8 byte order of the identifiers'
/// text forms (`05-contexts.md` §5.16.6, "Founding region"; §5.13.3, "Key
/// positions").
///
/// # Errors
///
/// The field and value of an integer above 2^53 − 1.
pub(crate) fn founding_positions_form(
    positions: &[FoundingPosition],
) -> Result<Vec<u8>, (IntegerField, u64)> {
    let mut sorted = BTreeMap::new();
    for founding in positions {
        let mut position = KeyPosition::new(
            founding.identifier,
            scp_event_log::payload::Heads::Linear(founding.head),
        )
        .map_err(|unsafe_field| (unsafe_field.field, unsafe_field.value))?;
        position.set_recovered_at(founding.recovered_at);
        sorted.insert(founding.identifier.to_string(), position);
    }
    Ok(positions_form(sorted.values()).into_bytes())
}

/// Whether `position` is pending in `epoch`, whose tree is `tree` (§9.7.1):
/// `pending_since` is present, the identity holds no leaf, and the epoch is
/// below `pending_since` + `MAX_STAGED_EPOCHS`.
fn pending(position: &KeyPosition, tree: &EpochTree, epoch: u64) -> bool {
    position.pending_since().is_some_and(|since| {
        !tree.holds(position.identifier()) && epoch < since.saturating_add(MAX_STAGED_EPOCHS)
    })
}

/// Whether `position` is held in `epoch`: its identity holds a leaf, or it
/// is pending (§9.7.1).
fn held(position: &KeyPosition, tree: &EpochTree, epoch: u64) -> bool {
    tree.holds(position.identifier()) || pending(position, tree, epoch)
}

#[cfg(test)]
mod tests;
