//! One epoch's ratchet tree as the key positions read it: which identities
//! hold a leaf, and which identity a leaf index names.
//!
//! The context leaf is no leaf of its leaf operator (`09-security-model.md`
//! §9.7.1, "The context leaf": "no rule of this section counts it as a leaf
//! of its leaf operator"), so [`EpochTree::new`] leaves it out of the holder
//! set and keeps only its index, which names a context-leaf sender.

use std::collections::{BTreeMap, BTreeSet};

use scp_did::Identifier;

use super::error::EpochTreeError;

/// One leaf of a ratchet tree: its index and the identifier its `0xFF03`
/// attestation binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochTreeLeaf {
    /// The leaf index.
    pub leaf_index: u32,
    /// The identity the leaf belongs to.
    pub identifier: Identifier,
}

/// The input of [`EpochTree::new`]: every leaf of one epoch's tree, the
/// context leaf included, and the context leaf's index from that epoch's
/// `0xFF02` extension.
#[derive(Debug, Clone, Copy)]
pub struct EpochTreeFields<'a> {
    /// Every leaf of the tree.
    pub leaves: &'a [EpochTreeLeaf],
    /// The context leaf's index.
    pub context_leaf_index: u32,
}

/// One epoch's ratchet tree, with the context leaf out of its holder set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochTree {
    /// Each leaf index other than the context leaf's, and its identity.
    members: BTreeMap<u32, Identifier>,
    /// The identities that hold a leaf other than the context leaf.
    holders: BTreeSet<Identifier>,
    context_leaf_index: u32,
}

/// Who sent a Commit, read from its sender leaf index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sender {
    /// A member's leaf.
    Member(Identifier),
    /// The context leaf.
    ContextLeaf,
}

impl EpochTree {
    /// The tree `fields` describe.
    ///
    /// # Errors
    ///
    /// [`EpochTreeError::RepeatedLeafIndex`] when two leaves name one index,
    /// and [`EpochTreeError::NoContextLeaf`] when no leaf sits at
    /// `context_leaf_index`.
    pub fn new(fields: EpochTreeFields<'_>) -> Result<Self, EpochTreeError> {
        let mut seen = BTreeSet::new();
        let mut members = BTreeMap::new();
        for leaf in fields.leaves {
            if !seen.insert(leaf.leaf_index) {
                return Err(EpochTreeError::RepeatedLeafIndex {
                    leaf_index: leaf.leaf_index,
                });
            }
            if leaf.leaf_index != fields.context_leaf_index {
                members.insert(leaf.leaf_index, leaf.identifier);
            }
        }
        if !seen.contains(&fields.context_leaf_index) {
            return Err(EpochTreeError::NoContextLeaf {
                context_leaf_index: fields.context_leaf_index,
            });
        }
        let holders = members.values().copied().collect();
        Ok(Self {
            members,
            holders,
            context_leaf_index: fields.context_leaf_index,
        })
    }

    /// The tree whose context leaf sits at `context_leaf_index` and whose
    /// other leaves are `leaves`, each leaf index with the identifier its
    /// attestation binds.
    ///
    /// `context_leaf_index` is the index of a leaf of the tree, the one the
    /// caller found the context leaf at; an entry of `leaves` at that index
    /// is the context leaf and is left out of the holder set. A map holds
    /// each index once, so neither error of [`Self::new`] can arise.
    #[must_use]
    pub fn from_context_leaf(
        context_leaf_index: u32,
        mut leaves: BTreeMap<u32, Identifier>,
    ) -> Self {
        leaves.remove(&context_leaf_index);
        let holders = leaves.values().copied().collect();
        Self {
            members: leaves,
            holders,
            context_leaf_index,
        }
    }

    /// A tree whose context leaf sits at index 0 and whose `members` hold
    /// the leaves from index 1, in order.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn for_test(members: &[Identifier]) -> Self {
        let members: BTreeMap<u32, Identifier> = (1..).zip(members.iter().copied()).collect();
        let holders = members.values().copied().collect();
        Self {
            members,
            holders,
            context_leaf_index: 0,
        }
    }

    /// Whether `identifier` holds a leaf other than the context leaf.
    #[must_use]
    pub fn holds(&self, identifier: &Identifier) -> bool {
        self.holders.contains(identifier)
    }

    /// The leaves `identifier` holds, the context leaf excluded.
    #[must_use]
    pub fn leaves_of(&self, identifier: &Identifier) -> usize {
        self.members
            .values()
            .filter(|holder| *holder == identifier)
            .count()
    }

    /// The sender at `leaf_index`, or `None` when no leaf sits there.
    pub(super) fn sender(&self, leaf_index: u32) -> Option<Sender> {
        if leaf_index == self.context_leaf_index {
            return Some(Sender::ContextLeaf);
        }
        self.members.get(&leaf_index).copied().map(Sender::Member)
    }
}
