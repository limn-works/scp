//! Offline conflict resolution for concurrent governance changes (SCP-124).
//!
//! When two or more admins are simultaneously offline and propose conflicting
//! governance modifications, the protocol must resolve the conflict
//! deterministically without relying on synchronized clocks.
//!
//! # Conflict resolution principles (ADR-029 section 5)
//!
//! 1. The Merkle event log order is authoritative (section 9.14).
//! 2. MLS epoch boundaries are synchronization points (section 9.8.3).
//! 3. No synchronized clock dependency -- ordering is determined by Merkle
//!    tree leaf indices, not wall-clock time.
//!
//! # Resolution strategies
//!
//! - **Metadata conflicts:** First-writer-wins, where "first" is determined by
//!   Merkle tree leaf index (lower index = earlier = wins).
//! - **Governance conflicts:** The proposal with the lower event log sequence
//!   number wins. The losing proposal is invalidated.
//! - **Mutual removal:** Two proposals that each remove the other's proposer
//!   always trigger a governance freeze regardless of leaf index ordering
//!   (ADR-031 section 7). Executing one removal invalidates the authority of
//!   the other proposer, creating a paradox.
//! - **Simultaneous commit (same sequence):** The context enters a governance
//!   freeze state requiring explicit resolution (ADR-031 section 7).
//! - **Deadlock:** Detected when the governance model requires votes from
//!   permanently unavailable DIDs (ADR-031 section 10).
//!
//! See ADR-029 in `.docs/adrs/phase-6.md` and ADR-031 section 7.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use scp_did::DID;
use scp_protocol::context::governance::{GovernanceAction, GovernanceModelConfig, ProposalId};
use scp_protocol::sync::ContextId;

// ---------------------------------------------------------------------------
// MerkleRoot type alias
// ---------------------------------------------------------------------------

/// A Merkle root hash (SHA-256, 32 bytes).
///
/// Used as the authoritative state reference for conflict resolution.
pub type MerkleRoot = [u8; 32];

// ---------------------------------------------------------------------------
// ConflictType
// ---------------------------------------------------------------------------

/// Classification of concurrent offline conflicts.
///
/// Different conflict types require different resolution strategies.
/// See ADR-029 section 5 for the full conflict taxonomy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictType {
    /// Two concurrent metadata changes to the same field (e.g., context
    /// settings). Resolved via first-writer-wins by Merkle position.
    MetadataConflict,
    /// Two concurrent governance proposals that are incompatible (e.g.,
    /// conflicting role changes, mutual removal). Resolved by Merkle log
    /// order or governance freeze if simultaneous.
    GovernanceConflict,
    /// Two concurrent role changes targeting the same DID with different
    /// target roles. Resolved by Merkle log order.
    RoleConflict,
    /// Two concurrent membership changes that are incompatible (e.g.,
    /// remove + role change for the same DID). Resolved by Merkle log order.
    MembershipConflict,
}

// ---------------------------------------------------------------------------
// ConflictResolutionStrategy
// ---------------------------------------------------------------------------

/// The resolution strategy applied to resolve a conflict.
///
/// Each variant records which strategy was used and the outcome. All
/// strategies are deterministic and clock-independent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolutionStrategy {
    /// First-writer-wins based on Merkle tree leaf index. The operation with
    /// the lower leaf index (committed first) wins.
    FirstWriterWins {
        /// Leaf index of the winning operation.
        winner_leaf_index: u64,
        /// Leaf index of the losing operation.
        loser_leaf_index: u64,
    },
    /// Ordered by Merkle log position. The proposal committed first wins.
    MerkleOrdered {
        /// Proposal ID of the winner.
        winner_proposal_id: ProposalId,
        /// Proposal ID of the loser (invalidated).
        loser_proposal_id: ProposalId,
    },
    /// Governance freeze: both proposals landed at the same sequence number.
    /// The context is frozen for new governance actions until explicit
    /// resolution (ADR-031 section 7).
    GovernanceFreeze {
        /// Proposal IDs that caused the freeze.
        conflicting_proposals: Vec<ProposalId>,
    },
    /// Both operations were compatible and merged without conflict.
    Merged,
}

// ---------------------------------------------------------------------------
// MetadataOp
// ---------------------------------------------------------------------------

/// A metadata operation from an offline member.
///
/// Captures a change to context metadata along with its Merkle tree leaf
/// index for deterministic ordering. The leaf index is assigned when the
/// operation is committed to the event log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataOp {
    /// The DID of the member who proposed this change.
    pub author_did: DID,
    /// The metadata field being changed (e.g., "description", "ttl").
    pub field: String,
    /// The new value for the field (serialized).
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
    /// Merkle tree leaf index where this operation was committed.
    /// Lower index = earlier in the log = committed first.
    pub leaf_index: u64,
}

// ---------------------------------------------------------------------------
// OfflineConflict
// ---------------------------------------------------------------------------

/// Captures two conflicting operations with their Merkle positions.
///
/// This is the input to conflict resolution. The two operations were
/// committed by different members while both were offline, and their
/// effects are incompatible.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineConflict {
    /// The context where the conflict occurred.
    pub context_id: ContextId,
    /// Classification of the conflict.
    pub conflict_type: ConflictType,
    /// Merkle tree leaf index of the first operation.
    pub leaf_index_a: u64,
    /// Merkle tree leaf index of the second operation.
    pub leaf_index_b: u64,
    /// Proposal ID of the first operation (if governance/role/membership).
    pub proposal_id_a: Option<ProposalId>,
    /// Proposal ID of the second operation (if governance/role/membership).
    pub proposal_id_b: Option<ProposalId>,
}

// ---------------------------------------------------------------------------
// GovernanceProposalSnapshot
// ---------------------------------------------------------------------------

/// A lightweight snapshot of a governance proposal for conflict detection.
///
/// Contains only the fields needed for conflict resolution -- not the full
/// [`scp_protocol::context::governance::GovernanceProposal`] with its vote tracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceProposalSnapshot {
    /// Unique proposal identifier.
    pub proposal_id: ProposalId,
    /// The DID of the proposer.
    pub proposer_did: DID,
    /// The governance action being proposed.
    pub action: GovernanceAction,
    /// Merkle tree leaf index where this proposal was committed.
    pub leaf_index: u64,
}

// ---------------------------------------------------------------------------
// ForkSnapshot
// ---------------------------------------------------------------------------

/// A minimal snapshot of context state at a specific Merkle root.
///
/// Used as input to `fork_context` when a governance deadlock requires
/// creating a new context branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSnapshot {
    /// The context identifier.
    pub context_id: ContextId,
    /// Current members and their roles.
    pub members: Vec<(DID, String)>,
    /// The governance model configuration.
    pub governance_config: GovernanceModelConfig,
    /// Merkle root at the snapshot point.
    pub merkle_root: MerkleRoot,
    /// Number of events in the log at snapshot time.
    pub event_count: u64,
}

// ---------------------------------------------------------------------------
// ContextFork
// ---------------------------------------------------------------------------

/// The result of forking a context due to irreconcilable governance deadlock.
///
/// Per ADR-031 section 7, the context is not forked automatically. Instead,
/// it is frozen until an admin resolves the conflict. If no resolution is
/// reached within the voting window, both proposals are invalidated and the
/// freeze is lifted. `ContextFork` represents the metadata for a new context
/// branch if the participants choose to fork.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextFork {
    /// The original context ID that was forked.
    pub original_context_id: ContextId,
    /// The new context ID for the fork.
    pub forked_context_id: ContextId,
    /// Merkle root at the fork point (last consistent state).
    pub fork_point: MerkleRoot,
    /// Number of events in the log at the fork point.
    pub fork_event_count: u64,
    /// Members included in the forked context.
    pub members: Vec<(DID, String)>,
    /// The governance model for the forked context.
    pub governance_config: GovernanceModelConfig,
}

// ---------------------------------------------------------------------------
// ConflictResolutionError
// ---------------------------------------------------------------------------

/// Errors produced by conflict resolution operations.
#[derive(Debug, thiserror::Error)]
pub enum ConflictResolutionError {
    /// The two operations are not actually conflicting.
    #[error("operations are not conflicting: {reason}")]
    NotConflicting {
        /// Explanation of why the operations are compatible.
        reason: String,
    },

    /// The proposals reference different contexts.
    #[error("proposals reference different contexts: {context_a} vs {context_b}")]
    ContextMismatch {
        /// Context ID of the first proposal.
        context_a: ContextId,
        /// Context ID of the second proposal.
        context_b: ContextId,
    },

    /// No proposals provided for governance conflict resolution.
    #[error("no proposals provided for conflict resolution")]
    EmptyProposals,

    /// Fork point not found in the event log.
    #[error("fork point not found: merkle root does not match any known state")]
    ForkPointNotFound,
}

// ---------------------------------------------------------------------------
// Conflict detection helpers
// ---------------------------------------------------------------------------

/// Checks whether two governance actions are conflicting.
///
/// Delegates to the canonical implementation in
/// [`scp_protocol::context::governance::actions_conflict`]. See ADR-031 section 7
/// for the conflict taxonomy.
#[must_use]
pub fn actions_conflict(
    a: &GovernanceAction,
    a_proposer: &DID,
    b: &GovernanceAction,
    b_proposer: &DID,
) -> bool {
    scp_protocol::context::governance::actions_conflict(a, a_proposer, b, b_proposer)
}

// ---------------------------------------------------------------------------
// Conflict pair classification (shared by resolve_governance_conflict and
// detect_deadlock — Finding 5, issue #576)
// ---------------------------------------------------------------------------

/// Classification of a single conflicting pair of proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictPairKind {
    /// Both proposals landed at the same leaf index (simultaneous commit).
    SimultaneousCommit,
    /// Each proposer removes the other — logical deadlock regardless of
    /// leaf index ordering (ADR-031 section 7).
    MutualRemoval,
    /// An ordinary conflict resolvable by Merkle log order.
    Regular,
}

/// A classified conflict pair: indices into the proposal slice plus its kind.
#[derive(Debug, Clone, Copy)]
struct ClassifiedPair {
    i: usize,
    j: usize,
    kind: ConflictPairKind,
}

/// Iterates all proposal pairs and classifies every conflict.
///
/// Returns an empty vec if no pair conflicts. Each pair is classified
/// independently. The vector is ordered by proposal index pairs `(i, j)`,
/// not by kind. The kinds have a natural priority: `SimultaneousCommit` and
/// `MutualRemoval` trigger freezes; `Regular` does not.
fn classify_conflict_pairs(proposals: &[GovernanceProposalSnapshot]) -> Vec<ClassifiedPair> {
    let mut pairs = Vec::new();
    for i in 0..proposals.len() {
        for j in (i + 1)..proposals.len() {
            if !actions_conflict(
                &proposals[i].action,
                &proposals[i].proposer_did,
                &proposals[j].action,
                &proposals[j].proposer_did,
            ) {
                continue;
            }

            let kind = if proposals[i].leaf_index == proposals[j].leaf_index {
                ConflictPairKind::SimultaneousCommit
            } else if is_mutual_removal(
                &proposals[i].action,
                &proposals[i].proposer_did,
                &proposals[j].action,
                &proposals[j].proposer_did,
            ) {
                ConflictPairKind::MutualRemoval
            } else {
                ConflictPairKind::Regular
            };

            pairs.push(ClassifiedPair { i, j, kind });
        }
    }
    pairs
}

// ---------------------------------------------------------------------------
// Metadata conflict resolution
// ---------------------------------------------------------------------------

/// Resolves a metadata conflict using first-writer-wins by Merkle position.
///
/// When two offline members concurrently modify the same metadata field,
/// the operation committed first to the Merkle event log wins. "First"
/// means lower leaf index — determined by the log's append order, not by
/// wall-clock time.
///
/// This satisfies the §9.8.3 requirement: no synchronized clock dependency.
///
/// # Returns
///
/// - `FirstWriterWins` with the winner and loser leaf indices.
/// - `Merged` if the operations modify different fields (no conflict).
///
/// See ADR-029 section 5c.
#[must_use]
pub fn resolve_metadata_conflict(a: &MetadataOp, b: &MetadataOp) -> ConflictResolutionStrategy {
    // Different fields — no conflict, merge both.
    if a.field != b.field {
        return ConflictResolutionStrategy::Merged;
    }

    // Same field — lower leaf index wins.
    if a.leaf_index <= b.leaf_index {
        ConflictResolutionStrategy::FirstWriterWins {
            winner_leaf_index: a.leaf_index,
            loser_leaf_index: b.leaf_index,
        }
    } else {
        ConflictResolutionStrategy::FirstWriterWins {
            winner_leaf_index: b.leaf_index,
            loser_leaf_index: a.leaf_index,
        }
    }
}

// ---------------------------------------------------------------------------
// Governance conflict resolution
// ---------------------------------------------------------------------------

/// Resolves conflicting governance proposals deterministically.
///
/// When two or more admins are offline and propose conflicting governance
/// actions, the conflict is resolved by Merkle log order:
///
/// - The proposal with the lower leaf index (committed first) wins.
/// - The losing proposal is invalidated with reason "Conflicting proposal
///   {`winner_id`} committed first".
/// - If two proposals have the same leaf index (simultaneous commit), the
///   context enters a governance freeze (ADR-031 section 7).
///
/// No synchronized clock dependency (§9.8.3).
///
/// # Note
///
/// Only resolves the first regular-conflict pair. For complete resolution
/// of all regular conflicts in a single call, use
/// [`resolve_all_governance_conflicts`].
///
/// # Errors
///
/// Returns [`ConflictResolutionError::EmptyProposals`] if the slice is empty.
/// Returns [`ConflictResolutionError::NotConflicting`] if no pair of
/// proposals actually conflicts.
///
/// See ADR-029 section 5c and ADR-031 section 7.
pub fn resolve_governance_conflict(
    proposals: &[GovernanceProposalSnapshot],
) -> Result<ConflictResolutionStrategy, ConflictResolutionError> {
    if proposals.is_empty() {
        return Err(ConflictResolutionError::EmptyProposals);
    }

    if proposals.len() == 1 {
        return Err(ConflictResolutionError::NotConflicting {
            reason: "only one proposal provided".to_owned(),
        });
    }

    // Classify all conflicting pairs using the shared helper.
    let classified = classify_conflict_pairs(proposals);

    if classified.is_empty() {
        return Err(ConflictResolutionError::NotConflicting {
            reason: "no conflicting action pairs found".to_owned(),
        });
    }

    // If ANY pair is a simultaneous commit or mutual removal, the context
    // must freeze. Include ALL conflicting proposals in the freeze — not
    // just the pair(s) that triggered it — so no conflicts are silently
    // dropped (Finding 4, issue #576).
    let has_freeze_trigger = classified.iter().any(|p| {
        matches!(
            p.kind,
            ConflictPairKind::SimultaneousCommit | ConflictPairKind::MutualRemoval
        )
    });

    if has_freeze_trigger {
        let mut all_ids: Vec<ProposalId> = classified
            .iter()
            .flat_map(|p| [proposals[p.i].proposal_id, proposals[p.j].proposal_id])
            .collect();
        all_ids.sort_unstable();
        all_ids.dedup();
        return Ok(ConflictResolutionStrategy::GovernanceFreeze {
            conflicting_proposals: all_ids,
        });
    }

    // All conflicting pairs are Regular (different leaf indices, no mutual
    // removal). Resolve the first conflicting pair — the proposal with the
    // lower leaf index wins (ADR-031 section 7).
    let first = &classified[0];
    let (winner, loser) = if proposals[first.i].leaf_index < proposals[first.j].leaf_index {
        (&proposals[first.i], &proposals[first.j])
    } else {
        (&proposals[first.j], &proposals[first.i])
    };

    Ok(ConflictResolutionStrategy::MerkleOrdered {
        winner_proposal_id: winner.proposal_id,
        loser_proposal_id: loser.proposal_id,
    })
}

/// Resolves **all** conflicting governance proposals in a single call.
///
/// This is the complete-resolution counterpart to
/// [`resolve_governance_conflict`], which resolves only the first
/// regular-conflict pair. This function iterates until every regular
/// conflict is resolved, returning one [`ConflictResolutionStrategy`] per
/// resolved pair.
///
/// **Freeze triggers are unchanged:** if ANY pair is a
/// `ConflictPairKind::SimultaneousCommit` or
/// `ConflictPairKind::MutualRemoval`, the function returns a single
/// [`ConflictResolutionStrategy::GovernanceFreeze`] containing all
/// conflicting proposal IDs (same behavior as
/// `resolve_governance_conflict`).
///
/// **Regular conflict iteration:** when all conflicts are `Regular`, the
/// function repeatedly classifies the remaining proposals, resolves the
/// first conflicting pair (lower leaf index wins), removes the loser from
/// the working set, and repeats until no conflicts remain. The result is a
/// `Vec` of [`ConflictResolutionStrategy::MerkleOrdered`] entries — one
/// per eliminated proposal.
///
/// No synchronized clock dependency (§9.8.3).
///
/// # Errors
///
/// Returns [`ConflictResolutionError::EmptyProposals`] if the slice is
/// empty. Returns [`ConflictResolutionError::NotConflicting`] if no pair
/// of proposals actually conflicts.
///
/// See ADR-029 section 5c and ADR-031 section 7.
pub fn resolve_all_governance_conflicts(
    proposals: &[GovernanceProposalSnapshot],
) -> Result<Vec<ConflictResolutionStrategy>, ConflictResolutionError> {
    if proposals.is_empty() {
        return Err(ConflictResolutionError::EmptyProposals);
    }

    if proposals.len() == 1 {
        return Err(ConflictResolutionError::NotConflicting {
            reason: "only one proposal provided".to_owned(),
        });
    }

    // Initial classification to check for freeze triggers and validate
    // that at least one conflict exists.
    let classified = classify_conflict_pairs(proposals);

    if classified.is_empty() {
        return Err(ConflictResolutionError::NotConflicting {
            reason: "no conflicting action pairs found".to_owned(),
        });
    }

    // If ANY pair triggers a freeze, delegate to the single-resolution
    // function — the freeze already collects ALL conflicting proposals.
    let has_freeze_trigger = classified.iter().any(|p| {
        matches!(
            p.kind,
            ConflictPairKind::SimultaneousCommit | ConflictPairKind::MutualRemoval
        )
    });

    if has_freeze_trigger {
        let mut all_ids: Vec<ProposalId> = classified
            .iter()
            .flat_map(|p| [proposals[p.i].proposal_id, proposals[p.j].proposal_id])
            .collect();
        all_ids.sort_unstable();
        all_ids.dedup();
        return Ok(vec![ConflictResolutionStrategy::GovernanceFreeze {
            conflicting_proposals: all_ids,
        }]);
    }

    // All conflicts are Regular. Iterate: resolve one pair, remove the
    // loser, re-classify, repeat.
    let mut remaining: Vec<GovernanceProposalSnapshot> = proposals.to_vec();
    let mut resolutions = Vec::new();

    loop {
        let pairs = classify_conflict_pairs(&remaining);
        if pairs.is_empty() {
            break;
        }

        // Resolve the first conflicting pair by Merkle log order.
        let first = &pairs[0];
        let (winner_idx, loser_idx) =
            if remaining[first.i].leaf_index < remaining[first.j].leaf_index {
                (first.i, first.j)
            } else {
                (first.j, first.i)
            };

        resolutions.push(ConflictResolutionStrategy::MerkleOrdered {
            winner_proposal_id: remaining[winner_idx].proposal_id,
            loser_proposal_id: remaining[loser_idx].proposal_id,
        });

        // Remove the loser from the working set and re-classify.
        remaining.remove(loser_idx);
    }

    Ok(resolutions)
}

// ---------------------------------------------------------------------------
// Deadlock detection
// ---------------------------------------------------------------------------

/// Detects whether a set of governance proposals constitutes a deadlock.
///
/// A deadlock occurs when conflicting proposals have the same Merkle leaf
/// index (simultaneous commit), making it impossible to determine a winner
/// by log order alone. The context enters a governance freeze state
/// requiring explicit resolution.
///
/// This also detects mutual-removal deadlocks: two proposals that each
/// remove the other's proposer, creating a circular dependency that cannot
/// be resolved by simple ordering.
///
/// Uses `classify_conflict_pairs` — the same classification logic as
/// [`resolve_governance_conflict`] — to avoid divergence risk.
///
/// See ADR-031 sections 7 and 10.
#[must_use]
pub fn detect_deadlock(proposals: &[GovernanceProposalSnapshot]) -> bool {
    if proposals.len() < 2 {
        return false;
    }

    classify_conflict_pairs(proposals).iter().any(|p| {
        matches!(
            p.kind,
            ConflictPairKind::SimultaneousCommit | ConflictPairKind::MutualRemoval
        )
    })
}

/// Checks whether two actions constitute mutual ejection (each proposer
/// ejects the other).
fn is_mutual_removal(
    a: &GovernanceAction,
    a_proposer: &DID,
    b: &GovernanceAction,
    b_proposer: &DID,
) -> bool {
    matches!(
        (a, b),
        (
            GovernanceAction::RemoveMember { did: did_a, .. },
            GovernanceAction::RemoveMember { did: did_b, .. },
        ) if did_a == b_proposer && did_b == a_proposer
    )
}

// ---------------------------------------------------------------------------
// Context fork
// ---------------------------------------------------------------------------

/// Creates a context fork from a snapshot at a given fork point.
///
/// When a governance deadlock cannot be resolved (no resolution reached
/// within the voting window, or participants choose to split), this
/// function generates the metadata for a new context branch.
///
/// The forked context:
/// - Starts from the last consistent state (the fork point).
/// - Inherits all members and the governance configuration.
/// - Gets a new deterministic context ID derived from the original ID
///   and the fork point Merkle root.
///
/// Per ADR-031 section 7, context fork is not automatic. It is an explicit
/// action taken when deadlock resolution fails.
///
/// # Errors
///
/// Returns [`ConflictResolutionError::ForkPointNotFound`] if the provided
/// Merkle root does not match the snapshot's root (sanity check).
pub fn fork_context(
    original: &ForkSnapshot,
    fork_point: &MerkleRoot,
) -> Result<ContextFork, ConflictResolutionError> {
    // Sanity check: the fork point must match the snapshot's Merkle root.
    if !bool::from(original.merkle_root.ct_eq(fork_point)) {
        return Err(ConflictResolutionError::ForkPointNotFound);
    }

    // Generate a deterministic forked context ID from the original ID and
    // the fork point. This ensures all members compute the same fork ID.
    let forked_id = generate_fork_id(&original.context_id, fork_point)?;

    Ok(ContextFork {
        original_context_id: original.context_id.clone(),
        forked_context_id: forked_id,
        fork_point: *fork_point,
        fork_event_count: original.event_count,
        members: original.members.clone(),
        governance_config: original.governance_config.clone(),
    })
}

/// Generates a deterministic context ID for a fork.
///
/// The fork ID is derived from `canonical_hash("SCP-FORK-ID-V1:", [context_id, merkle_root])`
/// encoded as a hex string prefixed with "fork-". This ensures all members
/// independently compute the same fork ID.
///
/// Uses the canonical hash infrastructure with a domain separator and
/// length-prefixed variable-length fields per the post-#371 standard.
fn generate_fork_id(
    original_context_id: &str,
    fork_point: &MerkleRoot,
) -> Result<String, ConflictResolutionError> {
    use scp_protocol::crypto::canonical::{CanonicalField, canonical_hash};

    let hash = canonical_hash(
        "SCP-FORK-ID-V1:",
        &[
            CanonicalField::VarBytes(original_context_id.as_bytes()),
            CanonicalField::Fixed32(fork_point),
        ],
    )
    .map_err(|e| ConflictResolutionError::NotConflicting {
        reason: format!("canonical hash failed: {e}"),
    })?;
    let hex: String = hash[..16]
        .iter()
        .fold(String::with_capacity(32), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
    Ok(format!("fork-{hex}"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_protocol::context::governance::AccessScope;

    // Helper: create a DID from a string.
    fn did(s: &str) -> DID {
        DID(s.to_owned())
    }

    // Helper: create a proposal ID from a byte.
    fn proposal_id(b: u8) -> ProposalId {
        let mut id = [0u8; 32];
        id[0] = b;
        id
    }

    // Helper: create a MetadataOp.
    fn metadata_op(author: &str, field: &str, value: &[u8], leaf_index: u64) -> MetadataOp {
        MetadataOp {
            author_did: did(author),
            field: field.to_owned(),
            value: value.to_vec(),
            leaf_index,
        }
    }

    // Helper: create a GovernanceProposalSnapshot.
    fn gov_proposal(
        id_byte: u8,
        proposer: &str,
        action: GovernanceAction,
        leaf_index: u64,
    ) -> GovernanceProposalSnapshot {
        GovernanceProposalSnapshot {
            proposal_id: proposal_id(id_byte),
            proposer_did: did(proposer),
            action,
            leaf_index,
        }
    }

    // -----------------------------------------------------------------------
    // ConflictType serialization
    // -----------------------------------------------------------------------

    #[test]
    fn conflict_type_variants_are_serializable() {
        let variants = vec![
            ConflictType::MetadataConflict,
            ConflictType::GovernanceConflict,
            ConflictType::RoleConflict,
            ConflictType::MembershipConflict,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant);
            assert!(json.is_ok(), "failed to serialize {variant:?}");
        }
    }

    // -----------------------------------------------------------------------
    // actions_conflict
    // -----------------------------------------------------------------------

    #[test]
    fn conflicting_role_changes_same_did_different_roles() {
        let a = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "admin".to_owned(),
        };
        let b = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "member".to_owned(),
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:bob"),
            &b,
            &did("did:dht:carol"),
        ));
    }

    #[test]
    fn non_conflicting_role_changes_same_did_same_role() {
        let a = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "admin".to_owned(),
        };
        let b = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "admin".to_owned(),
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:bob"),
            &b,
            &did("did:dht:carol"),
        ));
    }

    #[test]
    fn non_conflicting_role_changes_different_dids() {
        let a = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "admin".to_owned(),
        };
        let b = GovernanceAction::ChangeRole {
            did: did("did:dht:bob"),
            new_role: "member".to_owned(),
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:carol"),
            &b,
            &did("did:dht:dave"),
        ));
    }

    #[test]
    fn conflicting_ceiling_modifications() {
        let a = GovernanceAction::ModifyCeiling {
            new_ceiling: vec![],
        };
        let b = GovernanceAction::ModifyCeiling {
            new_ceiling: vec![],
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn conflicting_remove_and_role_change_same_did() {
        let remove = GovernanceAction::RemoveMember {
            did: did("did:dht:alice"),
            reason: None,
        };
        let change = GovernanceAction::ChangeRole {
            did: did("did:dht:alice"),
            new_role: "admin".to_owned(),
        };
        assert!(actions_conflict(
            &remove,
            &did("did:dht:bob"),
            &change,
            &did("did:dht:carol"),
        ));
        // Commutative.
        assert!(actions_conflict(
            &change,
            &did("did:dht:carol"),
            &remove,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn an_add_and_a_remove_of_one_member_conflict_in_either_order() {
        let add = GovernanceAction::AddMember {
            did: did("did:dht:carol"),
            role: "member".to_owned(),
        };
        let remove = GovernanceAction::RemoveMember {
            did: did("did:dht:carol"),
            reason: None,
        };
        assert!(actions_conflict(
            &add,
            &did("did:dht:alice"),
            &remove,
            &did("did:dht:bob"),
        ));
        assert!(actions_conflict(
            &remove,
            &did("did:dht:bob"),
            &add,
            &did("did:dht:alice"),
        ));
    }

    #[test]
    fn an_add_and_a_remove_of_different_members_do_not_conflict() {
        let add = GovernanceAction::AddMember {
            did: did("did:dht:carol"),
            role: "member".to_owned(),
        };
        let remove = GovernanceAction::RemoveMember {
            did: did("did:dht:dave"),
            reason: None,
        };
        assert!(!actions_conflict(
            &add,
            &did("did:dht:alice"),
            &remove,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn conflicting_mutual_removal() {
        let a = GovernanceAction::RemoveMember {
            did: did("did:dht:bob"),
            reason: None,
        };
        let b = GovernanceAction::RemoveMember {
            did: did("did:dht:alice"),
            reason: None,
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn non_conflicting_removals_of_different_members() {
        let a = GovernanceAction::RemoveMember {
            did: did("did:dht:carol"),
            reason: None,
        };
        let b = GovernanceAction::RemoveMember {
            did: did("did:dht:dave"),
            reason: None,
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn conflicting_same_target_removal_by_different_proposers() {
        // Two different admins both propose to remove the same member.
        let a = GovernanceAction::RemoveMember {
            did: did("did:dht:carol"),
            reason: Some("spam".to_owned()),
        };
        let b = GovernanceAction::RemoveMember {
            did: did("did:dht:carol"),
            reason: Some("inactive".to_owned()),
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn conflicting_rotate_content_keys() {
        // Two concurrent key rotations are always conflicting (global property).
        let a = GovernanceAction::RotateContentKeys {
            reason: Some("compromise detected".to_owned()),
        };
        let b = GovernanceAction::RotateContentKeys {
            reason: Some("periodic rotation".to_owned()),
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn non_conflicting_unrelated_actions() {
        let a = GovernanceAction::CloseContext {
            reason: Some("done".to_owned()),
        };
        let b = GovernanceAction::ExtendTtl {
            additional_secs: 3600,
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:alice"),
            &b,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn conflicting_revoke_same_did() {
        let a = GovernanceAction::RevokeAccess {
            did: did("did:dht:alice"),
            access: AccessScope::Read,
        };
        let b = GovernanceAction::RevokeAccess {
            did: did("did:dht:alice"),
            access: AccessScope::Write,
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:bob"),
            &b,
            &did("did:dht:carol"),
        ));
    }

    #[test]
    fn non_conflicting_revoke_different_dids() {
        let a = GovernanceAction::RevokeAccess {
            did: did("did:dht:alice"),
            access: AccessScope::Both,
        };
        let b = GovernanceAction::RevokeAccess {
            did: did("did:dht:bob"),
            access: AccessScope::Both,
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:carol"),
            &b,
            &did("did:dht:dave"),
        ));
    }

    #[test]
    fn conflicting_revoke_and_restore_access_same_did() {
        use scp_protocol::context::params::Capability;
        let revoke = GovernanceAction::RevokeAccess {
            did: did("did:dht:alice"),
            access: AccessScope::Both,
        };
        let restore = GovernanceAction::RestoreAccess {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesRead],
        };
        // Revoke then restore.
        assert!(actions_conflict(
            &revoke,
            &did("did:dht:bob"),
            &restore,
            &did("did:dht:carol"),
        ));
        // Commutative: restore then revoke.
        assert!(actions_conflict(
            &restore,
            &did("did:dht:carol"),
            &revoke,
            &did("did:dht:bob"),
        ));
    }

    #[test]
    fn non_conflicting_revoke_and_restore_access_different_dids() {
        use scp_protocol::context::params::Capability;
        let revoke = GovernanceAction::RevokeAccess {
            did: did("did:dht:alice"),
            access: AccessScope::Write,
        };
        let restore = GovernanceAction::RestoreAccess {
            did: did("did:dht:bob"),
            capabilities: vec![Capability::MessagesWrite],
        };
        assert!(!actions_conflict(
            &revoke,
            &did("did:dht:carol"),
            &restore,
            &did("did:dht:dave"),
        ));
    }

    #[test]
    fn conflicting_restore_access_same_did() {
        use scp_protocol::context::params::Capability;
        // Two concurrent restore proposals for the same member conflict
        // (concurrent modification of the same member's access state — ADR-031 §7).
        let a = GovernanceAction::RestoreAccess {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesRead],
        };
        let b = GovernanceAction::RestoreAccess {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesWrite],
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:bob"),
            &b,
            &did("did:dht:carol"),
        ));
    }

    #[test]
    fn non_conflicting_restore_access_different_dids() {
        use scp_protocol::context::params::Capability;
        let a = GovernanceAction::RestoreAccess {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesRead],
        };
        let b = GovernanceAction::RestoreAccess {
            did: did("did:dht:bob"),
            capabilities: vec![Capability::MessagesRead],
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:carol"),
            &b,
            &did("did:dht:dave"),
        ));
    }

    #[test]
    fn conflicting_suspend_member_same_did() {
        use scp_protocol::context::params::Capability;
        let a = GovernanceAction::SuspendCapability {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesWrite],
        };
        let b = GovernanceAction::SuspendCapability {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesRead],
        };
        assert!(actions_conflict(
            &a,
            &did("did:dht:bob"),
            &b,
            &did("did:dht:carol"),
        ));
    }

    #[test]
    fn non_conflicting_suspend_member_different_dids() {
        use scp_protocol::context::params::Capability;
        let a = GovernanceAction::SuspendCapability {
            did: did("did:dht:alice"),
            capabilities: vec![Capability::MessagesWrite],
        };
        let b = GovernanceAction::SuspendCapability {
            did: did("did:dht:bob"),
            capabilities: vec![Capability::MessagesWrite],
        };
        assert!(!actions_conflict(
            &a,
            &did("did:dht:carol"),
            &b,
            &did("did:dht:dave"),
        ));
    }

    // -----------------------------------------------------------------------
    // resolve_metadata_conflict
    // -----------------------------------------------------------------------

    #[test]
    fn metadata_conflict_different_fields_merges() {
        let a = metadata_op("did:dht:alice", "description", b"hello", 5);
        let b = metadata_op("did:dht:bob", "ttl", b"3600", 3);
        assert_eq!(
            resolve_metadata_conflict(&a, &b),
            ConflictResolutionStrategy::Merged,
        );
    }

    #[test]
    fn metadata_conflict_same_field_lower_index_wins() {
        let a = metadata_op("did:dht:alice", "description", b"first", 3);
        let b = metadata_op("did:dht:bob", "description", b"second", 7);
        assert_eq!(
            resolve_metadata_conflict(&a, &b),
            ConflictResolutionStrategy::FirstWriterWins {
                winner_leaf_index: 3,
                loser_leaf_index: 7,
            },
        );
    }

    #[test]
    fn metadata_conflict_reversed_order_still_lower_wins() {
        let a = metadata_op("did:dht:alice", "description", b"second", 10);
        let b = metadata_op("did:dht:bob", "description", b"first", 2);
        assert_eq!(
            resolve_metadata_conflict(&a, &b),
            ConflictResolutionStrategy::FirstWriterWins {
                winner_leaf_index: 2,
                loser_leaf_index: 10,
            },
        );
    }

    #[test]
    fn metadata_conflict_same_index_first_arg_wins() {
        // When indices are equal, a wins (a.leaf_index <= b.leaf_index).
        let a = metadata_op("did:dht:alice", "description", b"tied-a", 5);
        let b = metadata_op("did:dht:bob", "description", b"tied-b", 5);
        assert_eq!(
            resolve_metadata_conflict(&a, &b),
            ConflictResolutionStrategy::FirstWriterWins {
                winner_leaf_index: 5,
                loser_leaf_index: 5,
            },
        );
    }

    // -----------------------------------------------------------------------
    // resolve_governance_conflict
    // -----------------------------------------------------------------------

    #[test]
    fn governance_conflict_empty_proposals_errors() {
        let result = resolve_governance_conflict(&[]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::EmptyProposals)
        ));
    }

    #[test]
    fn governance_conflict_single_proposal_errors() {
        let p = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let result = resolve_governance_conflict(&[p]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::NotConflicting { .. })
        ));
    }

    #[test]
    fn governance_conflict_non_conflicting_proposals_errors() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:dave"),
                new_role: "member".to_owned(),
            },
            7,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::NotConflicting { .. })
        ));
    }

    #[test]
    fn governance_conflict_lower_leaf_index_wins() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            7,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(result.is_ok());
        assert_eq!(
            result.ok(),
            Some(ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(2),
            }),
        );
    }

    #[test]
    fn governance_conflict_order_independent() {
        // Same proposals in reversed order should produce the same winner.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            7,
        );
        let result_ab = resolve_governance_conflict(&[p1.clone(), p2.clone()]);
        let result_ba = resolve_governance_conflict(&[p2, p1]);
        assert_eq!(result_ab.ok(), result_ba.ok());
    }

    #[test]
    fn governance_conflict_same_leaf_index_triggers_freeze() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            5,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(result.is_ok());
        match result.ok() {
            Some(ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            }) => {
                assert_eq!(conflicting_proposals.len(), 2);
                assert!(conflicting_proposals.contains(&proposal_id(1)));
                assert!(conflicting_proposals.contains(&proposal_id(2)));
            }
            other => panic!("expected GovernanceFreeze, got {other:?}"),
        }
    }

    #[test]
    fn governance_conflict_mutual_removal_triggers_freeze() {
        // Mutual removal (each proposer removes the other) is a logical
        // deadlock even with different leaf indices — consistent with
        // detect_deadlock. See issue #576.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(result.is_ok());
        match result.ok() {
            Some(ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            }) => {
                assert_eq!(conflicting_proposals.len(), 2);
                assert!(conflicting_proposals.contains(&proposal_id(1)));
                assert!(conflicting_proposals.contains(&proposal_id(2)));
            }
            other => panic!("expected GovernanceFreeze, got {other:?}"),
        }
    }

    #[test]
    fn governance_conflict_mutual_removal_reversed_order_triggers_freeze() {
        // Same as above but proposals passed in reversed array order —
        // result must be identical (deterministic).
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        let result_ab = resolve_governance_conflict(&[p1.clone(), p2.clone()]);
        let result_ba = resolve_governance_conflict(&[p2, p1]);
        assert_eq!(result_ab.ok(), result_ba.ok());
    }

    #[test]
    fn governance_conflict_same_leaf_index_mutual_removal_caught_by_simultaneous_commit() {
        // Mutual removal with same leaf index — should still freeze (caught
        // by the simultaneous-commit check before the mutual-removal check).
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            5,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            5,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(result.is_ok());
        match result.ok() {
            Some(ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            }) => {
                assert_eq!(conflicting_proposals.len(), 2);
            }
            other => panic!("expected GovernanceFreeze, got {other:?}"),
        }
    }

    #[test]
    fn governance_conflict_mixed_mutual_removal_and_regular_freezes_all() {
        // Finding 3+4 (issue #576): 3 proposals where p1/p2 are mutual
        // removal and p1/p3 have a regular conflict (role change on same
        // DID). The freeze must include ALL three proposals — not just the
        // mutual-removal pair — so that p3's conflict is not invisible.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        // p3 conflicts with p1: Alice removes Bob (p1) while Carol changes
        // Bob's role (p3) — RemoveMember vs ChangeRole on same DID.
        let p3 = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "observer".to_owned(),
            },
            10,
        );
        let result = resolve_governance_conflict(&[p1, p2, p3]);
        assert!(result.is_ok());
        match result.ok() {
            Some(ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            }) => {
                // All three proposals should be included — p1/p2 (mutual
                // removal) AND p1/p3 (remove vs role change).
                assert_eq!(conflicting_proposals.len(), 3);
                assert!(conflicting_proposals.contains(&proposal_id(1)));
                assert!(conflicting_proposals.contains(&proposal_id(2)));
                assert!(conflicting_proposals.contains(&proposal_id(3)));
            }
            other => panic!("expected GovernanceFreeze with 3 proposals, got {other:?}"),
        }
    }

    #[test]
    fn governance_conflict_three_proposals_first_conflicting_pair_resolved() {
        // Three proposals: p1 and p3 conflict (same DID, different roles).
        // p2 is unrelated.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            2,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::CloseContext {
                reason: Some("unrelated".to_owned()),
            },
            5,
        );
        let p3 = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            8,
        );
        let result = resolve_governance_conflict(&[p1, p2, p3]);
        assert!(result.is_ok());
        assert_eq!(
            result.ok(),
            Some(ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(3),
            }),
        );
    }

    // -----------------------------------------------------------------------
    // resolve_all_governance_conflicts
    // -----------------------------------------------------------------------

    #[test]
    fn resolve_all_empty_proposals_errors() {
        let result = resolve_all_governance_conflicts(&[]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::EmptyProposals)
        ));
    }

    #[test]
    fn resolve_all_single_proposal_errors() {
        let p = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let result = resolve_all_governance_conflicts(&[p]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::NotConflicting { .. })
        ));
    }

    #[test]
    fn resolve_all_non_conflicting_proposals_errors() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:dave"),
                new_role: "member".to_owned(),
            },
            7,
        );
        let result = resolve_all_governance_conflicts(&[p1, p2]);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::NotConflicting { .. })
        ));
    }

    #[test]
    fn resolve_all_two_proposal_conflict() {
        // Simple two-proposal conflict — same as resolve_governance_conflict.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            7,
        );
        let result = resolve_all_governance_conflicts(&[p1, p2]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0],
            ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(2),
            },
        );
    }

    #[test]
    fn resolve_all_three_proposals_pairwise_regular_conflicts() {
        // Three proposals all targeting the same DID with different roles.
        // A (leaf 2) conflicts with B (leaf 5), B conflicts with C (leaf 8),
        // A conflicts with C. All pairwise conflicts are Regular.
        // Expected: A wins over B (first pair), then A wins over C.
        let p_a = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            2,
        );
        let p_b = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            5,
        );
        let p_c = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "member".to_owned(),
            },
            8,
        );
        let result = resolve_all_governance_conflicts(&[p_a, p_b, p_c]).unwrap();
        // A should beat both B and C — two resolutions.
        assert_eq!(result.len(), 2);
        // Verify all losers are identified (order may vary based on
        // classify_conflict_pairs enumeration, but A always wins).
        let loser_ids: Vec<ProposalId> = result
            .iter()
            .map(|r| match r {
                ConflictResolutionStrategy::MerkleOrdered {
                    loser_proposal_id, ..
                } => *loser_proposal_id,
                other => panic!("expected MerkleOrdered, got {other:?}"),
            })
            .collect();
        assert!(loser_ids.contains(&proposal_id(2)));
        assert!(loser_ids.contains(&proposal_id(3)));
        // Winner is always A.
        for r in &result {
            match r {
                ConflictResolutionStrategy::MerkleOrdered {
                    winner_proposal_id, ..
                } => assert_eq!(*winner_proposal_id, proposal_id(1)),
                other => panic!("expected MerkleOrdered, got {other:?}"),
            }
        }
    }

    #[test]
    fn resolve_all_conflict_with_unrelated_proposal() {
        // A-B conflict (role change on same target), C is unrelated.
        // Expected: A beats B. C is untouched. One resolution.
        let p_a = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            2,
        );
        let p_b = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            5,
        );
        let p_c = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ExtendTtl {
                additional_secs: 3600,
            },
            8,
        );
        let result = resolve_all_governance_conflicts(&[p_a, p_b, p_c]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(
            result[0],
            ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(2),
            },
        );
    }

    #[test]
    fn resolve_all_four_proposals_complete_resolution() {
        // Four proposals all conflicting (ModifyCeiling — always conflicts).
        // Leaf indices: A=1, B=3, C=5, D=7.
        // Expected: A beats B, then A beats C, then A beats D — 3 resolutions.
        let p_a = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            1,
        );
        let p_b = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            3,
        );
        let p_c = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            5,
        );
        let p_d = gov_proposal(
            4,
            "did:dht:dave",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            7,
        );
        let result = resolve_all_governance_conflicts(&[p_a, p_b, p_c, p_d]).unwrap();
        assert_eq!(result.len(), 3);

        // Collect all loser IDs.
        let loser_ids: Vec<ProposalId> = result
            .iter()
            .map(|r| match r {
                ConflictResolutionStrategy::MerkleOrdered {
                    loser_proposal_id, ..
                } => *loser_proposal_id,
                other => panic!("expected MerkleOrdered, got {other:?}"),
            })
            .collect();
        assert!(loser_ids.contains(&proposal_id(2)));
        assert!(loser_ids.contains(&proposal_id(3)));
        assert!(loser_ids.contains(&proposal_id(4)));

        // Winner is always A (lowest leaf index).
        for r in &result {
            match r {
                ConflictResolutionStrategy::MerkleOrdered {
                    winner_proposal_id, ..
                } => assert_eq!(*winner_proposal_id, proposal_id(1)),
                other => panic!("expected MerkleOrdered, got {other:?}"),
            }
        }
    }

    #[test]
    fn resolve_all_freeze_trigger_returns_single_freeze() {
        // Mutual removal triggers freeze — same as resolve_governance_conflict.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        let result = resolve_all_governance_conflicts(&[p1, p2]).unwrap();
        assert_eq!(result.len(), 1);
        match &result[0] {
            ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            } => {
                assert_eq!(conflicting_proposals.len(), 2);
                assert!(conflicting_proposals.contains(&proposal_id(1)));
                assert!(conflicting_proposals.contains(&proposal_id(2)));
            }
            other => panic!("expected GovernanceFreeze, got {other:?}"),
        }
    }

    #[test]
    fn resolve_all_mixed_freeze_and_regular_returns_freeze() {
        // Mixed: mutual removal (p1/p2) + regular conflict (p1/p3).
        // Freeze should include all three.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        let p3 = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "observer".to_owned(),
            },
            10,
        );
        let result = resolve_all_governance_conflicts(&[p1, p2, p3]).unwrap();
        assert_eq!(result.len(), 1);
        match &result[0] {
            ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals,
            } => {
                assert_eq!(conflicting_proposals.len(), 3);
                assert!(conflicting_proposals.contains(&proposal_id(1)));
                assert!(conflicting_proposals.contains(&proposal_id(2)));
                assert!(conflicting_proposals.contains(&proposal_id(3)));
            }
            other => panic!("expected GovernanceFreeze with 3 proposals, got {other:?}"),
        }
    }

    #[test]
    fn resolve_all_order_independent_losers() {
        // Same proposals in different input order produce the same set of
        // eliminated (loser) proposal IDs. The intermediate resolution
        // steps may differ (e.g., A beats B then A beats C vs B beats C
        // then A beats B), but the final outcome — which proposals survive
        // — is deterministic and order-independent.
        let p_a = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            1,
        );
        let p_b = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            3,
        );
        let p_c = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            5,
        );
        let result_abc =
            resolve_all_governance_conflicts(&[p_a.clone(), p_b.clone(), p_c.clone()]).unwrap();
        let result_cba =
            resolve_all_governance_conflicts(&[p_c.clone(), p_b.clone(), p_a.clone()]).unwrap();
        let result_bca = resolve_all_governance_conflicts(&[p_b, p_c, p_a]).unwrap();

        // All orderings produce the same number of resolutions.
        assert_eq!(result_abc.len(), result_cba.len());
        assert_eq!(result_abc.len(), result_bca.len());

        // Extract and sort loser IDs — they must match across orderings.
        let losers = |results: &[ConflictResolutionStrategy]| -> Vec<ProposalId> {
            let mut ids: Vec<_> = results
                .iter()
                .map(|r| match r {
                    ConflictResolutionStrategy::MerkleOrdered {
                        loser_proposal_id, ..
                    } => *loser_proposal_id,
                    other => panic!("expected MerkleOrdered, got {other:?}"),
                })
                .collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        };

        assert_eq!(losers(&result_abc), losers(&result_cba));
        assert_eq!(losers(&result_abc), losers(&result_bca));
        // Both B and C should be losers.
        assert_eq!(losers(&result_abc), vec![proposal_id(2), proposal_id(3)]);
    }

    #[test]
    fn resolve_all_two_independent_conflict_groups() {
        // Two independent conflicts: A-B conflict (role on target1),
        // C-D conflict (role on target2). A and C don't conflict.
        let p_a = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target1"),
                new_role: "admin".to_owned(),
            },
            2,
        );
        let p_b = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target1"),
                new_role: "observer".to_owned(),
            },
            5,
        );
        let p_c = gov_proposal(
            3,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target2"),
                new_role: "admin".to_owned(),
            },
            4,
        );
        let p_d = gov_proposal(
            4,
            "did:dht:dave",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target2"),
                new_role: "member".to_owned(),
            },
            9,
        );
        let result = resolve_all_governance_conflicts(&[p_a, p_b, p_c, p_d]).unwrap();
        // Two independent conflicts, two resolutions.
        assert_eq!(result.len(), 2);
        let mut pairs: Vec<(ProposalId, ProposalId)> = result
            .iter()
            .map(|r| match r {
                ConflictResolutionStrategy::MerkleOrdered {
                    winner_proposal_id,
                    loser_proposal_id,
                } => (*winner_proposal_id, *loser_proposal_id),
                other => panic!("expected MerkleOrdered, got {other:?}"),
            })
            .collect();
        pairs.sort_unstable();
        // A (leaf 2) beats B (leaf 5), C (leaf 4) beats D (leaf 9).
        assert!(pairs.contains(&(proposal_id(1), proposal_id(2))));
        assert!(pairs.contains(&(proposal_id(3), proposal_id(4))));
    }

    // -----------------------------------------------------------------------
    // detect_deadlock
    // -----------------------------------------------------------------------

    #[test]
    fn no_deadlock_with_single_proposal() {
        let p = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        assert!(!detect_deadlock(&[p]));
    }

    #[test]
    fn no_deadlock_with_non_conflicting_proposals() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:bob"),
                new_role: "admin".to_owned(),
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:carol",
            GovernanceAction::ChangeRole {
                did: did("did:dht:dave"),
                new_role: "member".to_owned(),
            },
            7,
        );
        assert!(!detect_deadlock(&[p1, p2]));
    }

    #[test]
    fn no_deadlock_with_different_leaf_indices_non_mutual() {
        // Conflicting but not simultaneous and not mutual removal.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            7,
        );
        assert!(!detect_deadlock(&[p1, p2]));
    }

    #[test]
    fn deadlock_with_same_leaf_index() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "admin".to_owned(),
            },
            5,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ChangeRole {
                did: did("did:dht:target"),
                new_role: "observer".to_owned(),
            },
            5,
        );
        assert!(detect_deadlock(&[p1, p2]));
    }

    #[test]
    fn deadlock_with_mutual_removal_even_different_indices() {
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::RemoveMember {
                did: did("did:dht:bob"),
                reason: None,
            },
            3,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::RemoveMember {
                did: did("did:dht:alice"),
                reason: None,
            },
            7,
        );
        assert!(detect_deadlock(&[p1, p2]));
    }

    #[test]
    fn no_deadlock_empty_proposals() {
        assert!(!detect_deadlock(&[]));
    }

    // -----------------------------------------------------------------------
    // fork_context
    // -----------------------------------------------------------------------

    #[test]
    fn fork_context_succeeds_with_matching_root() {
        let root = [42u8; 32];
        let snapshot = ForkSnapshot {
            context_id: "ctx-original".to_owned(),
            members: vec![
                (did("did:dht:alice"), "admin".to_owned()),
                (did("did:dht:bob"), "member".to_owned()),
            ],
            governance_config: GovernanceModelConfig::SingleAdmin {
                admin_did: did("did:dht:alice"),
            },
            merkle_root: root,
            event_count: 100,
        };

        let result = fork_context(&snapshot, &root);
        assert!(result.is_ok());
        let fork = result.ok();
        assert!(fork.is_some());
        let fork = fork.as_ref();
        assert_eq!(
            fork.map(|f| f.original_context_id.as_str()),
            Some("ctx-original"),
        );
        assert_eq!(fork.map(|f| f.fork_point), Some(root));
        assert_eq!(fork.map(|f| f.fork_event_count), Some(100));
        assert_eq!(fork.map(|f| f.members.len()), Some(2));
        // Fork ID should start with "fork-".
        assert!(fork.is_some_and(|f| f.forked_context_id.starts_with("fork-")));
    }

    #[test]
    fn fork_context_fails_with_mismatched_root() {
        let snapshot = ForkSnapshot {
            context_id: "ctx-original".to_owned(),
            members: vec![],
            governance_config: GovernanceModelConfig::SingleAdmin {
                admin_did: did("did:dht:alice"),
            },
            merkle_root: [1u8; 32],
            event_count: 50,
        };

        let different_root = [2u8; 32];
        let result = fork_context(&snapshot, &different_root);
        assert!(matches!(
            result,
            Err(ConflictResolutionError::ForkPointNotFound)
        ));
    }

    #[test]
    fn fork_id_is_deterministic() {
        let root = [99u8; 32];
        let snapshot = ForkSnapshot {
            context_id: "ctx-1".to_owned(),
            members: vec![],
            governance_config: GovernanceModelConfig::SingleAdmin {
                admin_did: did("did:dht:alice"),
            },
            merkle_root: root,
            event_count: 10,
        };

        let fork1 = fork_context(&snapshot, &root);
        let fork2 = fork_context(&snapshot, &root);
        assert!(fork1.is_ok());
        assert!(fork2.is_ok());
        assert_eq!(
            fork1.as_ref().ok().map(|f| &f.forked_context_id),
            fork2.as_ref().ok().map(|f| &f.forked_context_id),
        );
    }

    // -----------------------------------------------------------------------
    // ConflictResolutionStrategy serialization
    // -----------------------------------------------------------------------

    #[test]
    fn resolution_strategies_are_serializable() {
        let strategies = vec![
            ConflictResolutionStrategy::FirstWriterWins {
                winner_leaf_index: 3,
                loser_leaf_index: 7,
            },
            ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(2),
            },
            ConflictResolutionStrategy::GovernanceFreeze {
                conflicting_proposals: vec![proposal_id(1), proposal_id(2)],
            },
            ConflictResolutionStrategy::Merged,
        ];
        for strategy in &strategies {
            let json = serde_json::to_string(strategy);
            assert!(json.is_ok(), "failed to serialize {strategy:?}");
        }
    }

    // -----------------------------------------------------------------------
    // OfflineConflict struct
    // -----------------------------------------------------------------------

    #[test]
    fn offline_conflict_is_serializable() {
        let conflict = OfflineConflict {
            context_id: "ctx-1".to_owned(),
            conflict_type: ConflictType::GovernanceConflict,
            leaf_index_a: 3,
            leaf_index_b: 7,
            proposal_id_a: Some(proposal_id(1)),
            proposal_id_b: Some(proposal_id(2)),
        };
        let json = serde_json::to_string(&conflict);
        assert!(json.is_ok());
        let deserialized: Result<OfflineConflict, _> =
            serde_json::from_str(json.as_deref().unwrap_or(""));
        assert!(deserialized.is_ok());
    }

    // -----------------------------------------------------------------------
    // No clock dependency verification
    // -----------------------------------------------------------------------

    #[test]
    fn resolution_uses_leaf_index_not_timestamp() {
        // Two metadata ops where the "later" timestamp has the lower leaf index.
        // The lower leaf index should still win, proving no clock dependency.
        let early_clock_late_log = metadata_op("did:dht:alice", "title", b"early-clock", 10);
        let late_clock_early_log = metadata_op("did:dht:bob", "title", b"late-clock", 2);

        let result = resolve_metadata_conflict(&early_clock_late_log, &late_clock_early_log);
        assert_eq!(
            result,
            ConflictResolutionStrategy::FirstWriterWins {
                winner_leaf_index: 2,
                loser_leaf_index: 10,
            },
        );
    }

    #[test]
    fn governance_resolution_uses_leaf_index_not_timestamp() {
        // Proposal p2 was "created later" (higher leaf index) but should lose.
        let p1 = gov_proposal(
            1,
            "did:dht:alice",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            2,
        );
        let p2 = gov_proposal(
            2,
            "did:dht:bob",
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![],
            },
            100,
        );
        let result = resolve_governance_conflict(&[p1, p2]);
        assert!(result.is_ok());
        assert_eq!(
            result.ok(),
            Some(ConflictResolutionStrategy::MerkleOrdered {
                winner_proposal_id: proposal_id(1),
                loser_proposal_id: proposal_id(2),
            }),
        );
    }

    // -----------------------------------------------------------------------
    // ContextFork
    // -----------------------------------------------------------------------

    #[test]
    fn context_fork_is_serializable() {
        let fork = ContextFork {
            original_context_id: "ctx-1".to_owned(),
            forked_context_id: "fork-abc123".to_owned(),
            fork_point: [0u8; 32],
            fork_event_count: 50,
            members: vec![(did("did:dht:alice"), "admin".to_owned())],
            governance_config: GovernanceModelConfig::SingleAdmin {
                admin_did: did("did:dht:alice"),
            },
        };
        let json = serde_json::to_string(&fork);
        assert!(json.is_ok());
    }
}
