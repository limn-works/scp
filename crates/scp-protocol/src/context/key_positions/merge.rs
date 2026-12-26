//! The merge of one Commit's key-position effects (`09-security-model.md`
//! §9.7.1; `07-trust-validation-and-capabilities.md` §7.3.1.1 steps 1.6 and
//! 3): the leaf checks, seating, and the release of unheld bytes, in the
//! transaction that merges the Commit.
//!
//! Every match on [`LeafOwner`] here names each variant, so a variant added
//! later does not compile until this file says what the key positions do
//! with it.
#![forbid(clippy::wildcard_enum_match_arm)]

use scp_did::Identifier;
use scp_event_log::leaf::Actor;
use scp_event_log::payload::Heads;

use super::apply::{Epochs, rank, write_heads};
use super::error::SeatError;
use std::collections::BTreeMap;

use super::{
    AppliedKeyPositions, EpochTree, KeyMergeError, KeyPositionMerge, KeyPositions, LeafChanges,
    MergedPositions, Reseat, held,
};
use crate::context::leaf_owner::{KeyPositionLeaf, LeafOwner, SeatKind};

impl AppliedKeyPositions<'_> {
    /// Merges the Commit: the only path from [`super::KeyPositions::apply_commit`]'s
    /// result to the [`MergedPositions`] the leaf checks read and the next
    /// epoch installs. SCP-406 runs it for every
    /// Commit, one with no advance included.
    ///
    /// In order:
    /// 1. When the Commit carried an advance, every leaf is a
    ///    `KeyPositionRecorded` leaf (step 1.6: "no leaf other than
    ///    `KeyPositionRecorded`").
    /// 2. The `KeyPositionRecorded` leaves equal the derived payloads in
    ///    count, order and payload bytes, and each leaf's `actor_did` names
    ///    the committer. A Commit with no advance derives none, so it carries
    ///    none.
    /// 3. Each identity a `MemberJoined` or `MemberReset` leaf names is
    ///    seated, in leaf order (§9.7.1, "Checks before the leaf check" and
    ///    "What an Add or reset re-add of X records").
    /// 4. A re-seat carries no advance (`05-contexts.md` §5.16.7), and the
    ///    `reseat` transitions of §9.7.1 "A newer request supersedes" apply
    ///    ([`LeafChanges`]) to the positions after the advances, whose
    ///    `set_recovered_at` already nulled every `reseat` whose recovery
    ///    moved (rule 11 orders the advances, the Adds, then the change to
    ///    a `reseat` field).
    /// 5. The chain bytes of every position not held at the created epoch,
    ///    under `created_tree`, are deleted, and every position keeps its
    ///    digests (§9.7.1, "Bytes follow the held set").
    ///
    /// The leaf envelope's `sequence`, `prev_hash`, `signing_key_id` and
    /// signature are checked by SCP-335 and SCP-336's verifier, which SCP-406
    /// runs on the same leaves.
    ///
    /// # Errors
    ///
    /// The [`KeyMergeError`] of the first step that fails. The positions the
    /// Commit was applied to are unchanged.
    pub fn merge(self, merge: KeyPositionMerge<'_>) -> Result<MergedPositions, KeyMergeError> {
        let received = self.recorded_leaves(merge.leaves)?;
        self.check_recorded(&received)?;
        let epochs = Epochs {
            sending: self.sending_epoch,
            created: self.created_epoch,
        };
        let mut positions = self.positions;
        let mut reattached = std::collections::BTreeSet::new();
        for leaf in merge.leaves {
            match leaf {
                LeafOwner::GovernanceAndSeat { seat, .. } => {
                    let identifier = seat.identifier().map_err(KeyMergeError::Seat)?;
                    if positions
                        .position(&identifier)
                        .is_some_and(|position| !position.presented().is_empty())
                    {
                        reattached.insert(identifier);
                    }
                    positions = positions
                        .seated(&identifier, seat.kind(), self.tree, epochs)
                        .map_err(KeyMergeError::Seat)?;
                }
                LeafOwner::Governance(_) | LeafOwner::KeyPositions(_) | LeafOwner::Unfolded(_) => {}
            }
        }
        if self.advanced
            && let Some(placement) = merge.leaf_changes.reseat
        {
            return Err(KeyMergeError::ReseatWithAdvance {
                identifier: *placement.identifier,
            });
        }
        let reseat_before = positions.reseat_transitions(merge.leaf_changes)?;
        positions.release_unheld(merge.created_tree, self.created_epoch.get());
        Ok(MergedPositions {
            positions,
            reattached,
            reseat_before,
        })
    }

    /// The Commit's `KeyPositionRecorded` leaves, in block order, after
    /// refusing any other leaf beside an advance.
    fn recorded_leaves<'l>(
        &self,
        leaves: &[LeafOwner<'l>],
    ) -> Result<Vec<KeyPositionLeaf<'l>>, KeyMergeError> {
        let mut received = Vec::new();
        for leaf in leaves {
            let foreign = match leaf {
                LeafOwner::KeyPositions(leaf) => {
                    received.push(*leaf);
                    continue;
                }
                LeafOwner::Governance(governance)
                | LeafOwner::GovernanceAndSeat { governance, .. } => governance.leaf(),
                LeafOwner::Unfolded(unfolded) => unfolded.leaf(),
            };
            if self.advanced {
                return Err(KeyMergeError::ForeignLeaf {
                    event_type: foreign.event_type(),
                });
            }
        }
        Ok(received)
    }

    /// The received `KeyPositionRecorded` leaves against the derived
    /// payloads: count, then each leaf's payload bytes and `actor_did`.
    fn check_recorded(&self, received: &[KeyPositionLeaf<'_>]) -> Result<(), KeyMergeError> {
        if received.len() != self.derived_leaves.len() {
            return Err(KeyMergeError::LeafCount {
                derived: self.derived_leaves.len(),
                received: received.len(),
            });
        }
        for (index, (leaf, derived)) in received.iter().zip(&self.derived_leaves).enumerate() {
            let event = leaf.leaf();
            if *event.payload() != derived.encode() {
                return Err(KeyMergeError::LeafMismatch { index });
            }
            if self.committer.map(Actor::Identity) != Some(event.actor_did()) {
                return Err(KeyMergeError::ActorMismatch { index });
            }
        }
        Ok(())
    }
}

impl KeyPositions {
    /// The positions after seating `identifier`, and `self` unchanged
    /// (§9.7.1, "Checks before the leaf check", "What an Add or reset re-add
    /// of X records"). The position must exist, be held at the sending epoch
    /// under the sending tree `tree`, be Linear, have an empty `presented`
    /// when `kind` is a reset re-add, and have its chain bytes kept. When
    /// `presented` is non-empty, `heads` becomes the `presented`
    /// tips ranked as "Re-attach" ranks them, with "Status" read against the
    /// position before the Commit, `presented` is emptied, and the chains
    /// through the remaining heads are kept. Staging is cleared.
    fn seated(
        &self,
        identifier: &Identifier,
        kind: SeatKind,
        tree: &EpochTree,
        epochs: Epochs,
    ) -> Result<Self, SeatError> {
        let key = identifier.to_string();
        let entry = self.entries.get(&key).ok_or(SeatError::NoPosition {
            identifier: *identifier,
        })?;
        let before = &entry.position;
        if !held(before, tree, epochs.sending) {
            return Err(SeatError::NotHeld {
                identifier: *identifier,
            });
        }
        if matches!(before.heads(), Heads::Contested { .. }) {
            return Err(SeatError::Contested {
                identifier: *identifier,
            });
        }
        match kind {
            SeatKind::Reset if !before.presented().is_empty() => {
                return Err(SeatError::ResetWithPresented {
                    identifier: *identifier,
                });
            }
            SeatKind::Reset | SeatKind::Joined => {}
        }
        let chains = entry.chains.clone().ok_or(SeatError::ChainBytesAbsent {
            identifier: *identifier,
        })?;
        let mut seated = entry.clone();
        if !before.presented().is_empty() {
            let ranked = rank(chains).map_err(SeatError::Ranking)?;
            write_heads(&mut seated, epochs, Some(before), ranked)?;
        }
        let heads = seated.position.heads().clone();
        seated.position.write(heads, Vec::new(), None)?;
        let mut next = self.clone();
        next.entries.insert(key, seated);
        Ok(next)
    }

    /// Deletes the chain bytes of every position not held in `epoch`, whose
    /// tree is `tree`, and keeps every position's digests (§9.7.1, "When a
    /// position stops being held, every member deletes its bytes, in the
    /// transaction that merges that Commit. The position keeps its
    /// digests").
    fn release_unheld(&mut self, tree: &EpochTree, epoch: u64) {
        for entry in self.entries.values_mut() {
            if !held(&entry.position, tree, epoch) {
                entry.chains = None;
            }
        }
    }
}

impl KeyPositions {
    /// Applies the Commit's `reseat` transitions (§9.7.1, "A newer request
    /// supersedes") and returns, for each identity whose `reseat` they
    /// change, its value before them.
    ///
    /// For every recorded `reseat`: the Commit of the leaf at `leaf_index`
    /// sets `open` false; a Remove of that leaf sets `leaf_index` to null,
    /// unless the Commit is a re-seat of the same identity, whose Add sets
    /// the field anew. A replacement is no Remove, so it keeps both. Then a
    /// re-seat sets `request_seq`, adds 1 to `count`, sets `open` true and
    /// records its Add's leaf index.
    fn reseat_transitions(
        &mut self,
        changes: LeafChanges<'_>,
    ) -> Result<BTreeMap<Identifier, Option<Reseat>>, KeyMergeError> {
        let mut before = BTreeMap::new();
        for entry in self.entries.values_mut() {
            let position = &mut entry.position;
            let Some(recorded) = position.reseat() else {
                continue;
            };
            let identifier = *position.identifier();
            let mut after = recorded;
            if recorded.leaf_index() == Some(changes.committer_leaf_index) {
                after = after.with_open(false);
            }
            let reseated_again = changes
                .reseat
                .is_some_and(|placement| *placement.identifier == identifier);
            if !reseated_again
                && recorded
                    .leaf_index()
                    .is_some_and(|index| changes.removed.contains(&index))
            {
                after = after.with_leaf_index(None);
            }
            if after != recorded {
                before.insert(identifier, Some(recorded));
                position.set_reseat(Some(after));
            }
        }
        if let Some(placement) = changes.reseat {
            let identifier = *placement.identifier;
            let position = self
                .entries
                .get_mut(&identifier.to_string())
                .map(|entry| &mut entry.position)
                .filter(|position| position.recovered_at().is_some())
                .ok_or(KeyMergeError::ReseatWithoutRecovery { identifier })?;
            let prior = position.reseat();
            let count = prior
                .map_or(0, |reseat| reseat.count())
                .checked_add(1)
                .ok_or(KeyMergeError::ReseatUnsafeInteger { identifier })?;
            let reseat = Reseat::new(
                placement.request_seq,
                count,
                true,
                Some(placement.leaf_index),
            )
            .map_err(|_| KeyMergeError::ReseatUnsafeInteger { identifier })?;
            before.entry(identifier).or_insert(prior);
            position.set_reseat(Some(reseat));
        }
        Ok(before)
    }
}
