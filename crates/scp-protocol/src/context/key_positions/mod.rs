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
//! position. [`KeyPositions::apply_commit`] applies a Commit's advances in
//! proposal order, each against the position the advances before it left,
//! and returns the positions after the Commit and the `KeyPositionRecorded`
//! payloads the Commit derives, without changing the positions it was called
//! on. It reads the Commit's bytes, the sending-epoch tree and the
//! positions, and no resolver, node, clock or transport: every member that
//! holds an epoch therefore reaches the same verdict.
//!
//! What this module does not build: the leaf envelope around each payload
//! (`actor_did`, `sequence`, `prev_hash` and the committer's signature) and
//! the step 1.6 pipeline that decodes a received Commit's block are SCP-335
//! and SCP-336; the `0xF000` proposals in `scp-mls` and the packer are
//! SCP-401's third part; the Add that calls [`KeyPositions::seat`] is
//! SCP-402; and the Commit dispatch path that calls these functions is
//! SCP-404.

mod advance;
mod apply;
mod classes;
mod error;
mod position;

use std::collections::{BTreeMap, BTreeSet};

use scp_did::Identifier;
use scp_event_log::payload::KeyPositionRecordedPayload;
use scp_kel::ValidatedChain;
use sha2::{Digest, Sha256};

pub use advance::KeyHistoryAdvance;
pub use classes::{CommitClassError, CommitContents, Forbidden, check_key_position_class};
pub use error::{KeyAdvanceError, PositionsHashError};
pub use position::{KeyPosition, PositionShape, RecoveredAt, Reseat};

use crate::context::leaf_owner::KeyPositionLeaf;
use crate::jcs::{self, IntegerBound};

/// The MLS proposal type of a `KeyHistoryAdvance` (`09-security-model.md`
/// §9.18.7).
pub const KEY_HISTORY_ADVANCE_PROPOSAL_TYPE: u16 = 0xF000;

/// The most `KeyHistoryAdvance` proposals one Commit carries (§9.18.17).
pub const MAX_KEY_ADVANCES_PER_COMMIT: usize = 13;

/// The most bytes the `KeyHistoryAdvance` bodies of one Commit total
/// (§9.18.17).
pub const MAX_KEY_ADVANCE_BYTES_PER_COMMIT: usize = 131_072;

/// The most positions pending with one `staged_by` after a Commit
/// (§9.18.17).
pub const MAX_PENDING_POSITIONS: usize = 13;

/// The epochs a staged position stays pending after `pending_since`
/// (§9.18.17).
pub const MAX_STAGED_EPOCHS: u64 = 64;

/// The identities that hold a leaf in one epoch's ratchet tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafHolders {
    identifiers: BTreeSet<Identifier>,
}

impl LeafHolders {
    /// Whether `identifier` holds a leaf.
    #[must_use]
    pub fn holds(&self, identifier: &Identifier) -> bool {
        self.identifiers.contains(identifier)
    }
}

impl FromIterator<Identifier> for LeafHolders {
    fn from_iter<I: IntoIterator<Item = Identifier>>(iter: I) -> Self {
        Self {
            identifiers: iter.into_iter().collect(),
        }
    }
}

/// One position and the chain bytes this member keeps for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    position: KeyPosition,
    /// The chain through each kept tip: through each `presented` tip when
    /// `presented` is non-empty, and through each head otherwise, in the
    /// tips' order. `None` when the position is not held and its bytes are
    /// deleted (§9.7.1, "Bytes follow the held set").
    chains: Option<Vec<ValidatedChain>>,
}

/// The key positions a member holds, keyed by the identifier's text form,
/// whose UTF-8 byte order is the order `05-contexts.md` §5.13.3 hashes them
/// in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyPositions {
    entries: BTreeMap<String, Entry>,
}

/// One Commit's advances and what they are checked against: a flat input to
/// [`KeyPositions::apply_commit`].
#[derive(Debug, Clone, Copy)]
pub struct KeyPositionCommit<'a> {
    /// The Commit's sending epoch `E`.
    pub sending_epoch: u64,
    /// The committer's identifier.
    pub committer: &'a Identifier,
    /// Whether the committer's role grants `member:invite` at `E`.
    pub committer_grants_member_invite: bool,
    /// The identities that hold a leaf in `E`'s tree.
    pub tree: &'a LeafHolders,
    /// The bodies of the Commit's `0xF000` proposals, in proposal order.
    pub advances: &'a [Vec<u8>],
}

/// The positions after a Commit's advances, and the payloads it derives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedKeyPositions {
    /// The positions after the Commit. The chain bytes of positions the
    /// Commit leaves unheld are still in it until
    /// [`KeyPositions::release_unheld`] runs on the tree after the Commit.
    pub positions: KeyPositions,
    /// One `KeyPositionRecorded` payload per identity the advances move, in
    /// the order of each identity's first advance, each recording the
    /// position after that identity's last advance.
    pub derived_leaves: Vec<KeyPositionRecordedPayload>,
}

impl AppliedKeyPositions {
    /// Checks the Commit's `KeyPositionRecorded` leaves, in block order,
    /// against [`Self::derived_leaves`]: one leaf per derived payload, each
    /// carrying the derived payload's bytes exactly
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
    ///
    /// # Errors
    ///
    /// [`KeyAdvanceError::LeafCount`] when the counts differ, and
    /// [`KeyAdvanceError::LeafMismatch`] for the first leaf whose payload
    /// differs from the derived one.
    pub fn check_leaves(&self, received: &[KeyPositionLeaf<'_>]) -> Result<(), KeyAdvanceError> {
        if received.len() != self.derived_leaves.len() {
            return Err(KeyAdvanceError::LeafCount {
                derived: self.derived_leaves.len(),
                received: received.len(),
            });
        }
        for (index, (leaf, derived)) in received.iter().zip(&self.derived_leaves).enumerate() {
            if leaf.leaf().payload().data != derived.encode() {
                return Err(KeyAdvanceError::LeafMismatch { index });
            }
        }
        Ok(())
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
    pub fn is_held(&self, identifier: &Identifier, tree: &LeafHolders, epoch: u64) -> bool {
        self.position(identifier)
            .is_some_and(|position| held(position, tree, epoch))
    }

    /// `key_positions_hash`: SHA-256 of the RFC 8785 form of the positions,
    /// with no domain separator (`05-contexts.md` §5.13.3, "Key positions").
    ///
    /// # Errors
    ///
    /// [`PositionsHashError`] when an integer of a position is above 2^53,
    /// which RFC 8785 cannot write exactly.
    pub fn hash(&self) -> Result<[u8; 32], PositionsHashError> {
        let positions: Vec<serde_json::Value> = self
            .entries
            .values()
            .map(|entry| entry.position.hash_element())
            .collect();
        let form = jcs::to_vec(&positions, IntegerBound::Exact)
            .map_err(|reason| PositionsHashError { reason })?;
        Ok(Sha256::digest(form).into())
    }

    /// Deletes the chain bytes of every position not held in `epoch_after`,
    /// whose tree is `tree_after`, and keeps every position's digests
    /// (§9.7.1, "When a position stops being held, every member deletes its
    /// bytes, in the transaction that merges that Commit. The position keeps
    /// its digests"). The caller runs it when it merges each Commit, with the
    /// tree and epoch that Commit creates.
    pub fn release_unheld(&mut self, tree_after: &LeafHolders, epoch_after: u64) {
        for entry in self.entries.values_mut() {
            if !held(&entry.position, tree_after, epoch_after) {
                entry.chains = None;
            }
        }
    }

    /// What an Add or reset re-add of `identifier` records: it removes
    /// `pending_since` and `staged_by` (§9.7.1, "What an Add or reset re-add
    /// of X records"). It reads neither, so the Add need not come from the
    /// identity that staged the position.
    ///
    /// # Errors
    ///
    /// [`KeyAdvanceError::NoPosition`] when no position is recorded for
    /// `identifier`, which seating rejects.
    pub fn seat(&mut self, identifier: &Identifier) -> Result<(), KeyAdvanceError> {
        let entry =
            self.entries
                .get_mut(&identifier.to_string())
                .ok_or(KeyAdvanceError::NoPosition {
                    identifier: *identifier,
                })?;
        entry.position.pending_since = None;
        entry.position.staged_by = None;
        Ok(())
    }
}

/// Whether `position` is pending in `epoch`, whose tree is `tree` (§9.7.1):
/// `pending_since` is present, the identity holds no leaf, and the epoch is
/// below `pending_since` + `MAX_STAGED_EPOCHS`.
fn pending(position: &KeyPosition, tree: &LeafHolders, epoch: u64) -> bool {
    position.pending_since.is_some_and(|since| {
        !tree.holds(&position.identifier) && epoch < since.saturating_add(MAX_STAGED_EPOCHS)
    })
}

/// Whether `position` is held in `epoch`: its identity holds a leaf, or it
/// is pending (§9.7.1).
fn held(position: &KeyPosition, tree: &LeafHolders, epoch: u64) -> bool {
    tree.holds(&position.identifier) || pending(position, tree, epoch)
}

#[cfg(test)]
mod tests;
