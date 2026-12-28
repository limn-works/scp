//! Merkle inclusion and absence proofs for the event log.
//!
//! - [`prove_inclusion`] -- the RFC 6962 audit path of a leaf in the tree of
//!   the log's first `tree_size` leaves (RFC 9162 §2.1.3.1).
//! - [`verify_inclusion`] -- RFC 9162 §2.1.3.2 against a root the caller
//!   supplies: each step's side comes from the leaf index and the tree size,
//!   never from the proof.
//! - [`prove_absence`] and [`verify_absence`] -- an event, named by its exact
//!   bytes `rmp_serde(Event)`, is not a leaf of the log, by the inclusion
//!   proof of the leaf at the event's `sequence`
//!   (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence").
//!
//! See ADR-011 criteria 3 to 5 and their 2026-12-27 amendment in
//! `.docs/adrs/phase-2.md`.

use subtle::ConstantTimeEq;

use super::{Event, EventLog, EventLogError, LeafForm, LogHead};
use crate::tree;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// An RFC 6962 inclusion proof: the audit path of the leaf at `leaf_index` in
/// the tree of the first `tree_size` leaves (RFC 9162 §2.1.3.1), nearest
/// sibling first.
///
/// The proof carries no root: [`verify_inclusion`] checks it against the root
/// its caller holds (ADR-011 criterion 3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InclusionProof {
    /// The index of the leaf in the append-order log.
    pub leaf_index: u64,
    /// The number of leaves of the tree the path climbs.
    pub tree_size: u64,
    /// The RFC 6962 leaf hash of the leaf.
    pub leaf_hash: [u8; 32],
    /// The audit path, nearest sibling first.
    pub path: Vec<[u8; 32]>,
}

/// A Merkle consistency proof: proves that the log at `old_size` is a prefix
/// of the log at `new_size` (CT-style per RFC 6962).
///
/// The proof stores the leaf hashes for the full new tree. A verifier
/// reconstructs both roots independently: the old root from the first
/// `old_size` leaf hashes, and the new root from all `new_size` leaf hashes.
/// The prefix relationship is guaranteed because both roots are computed
/// from the same ordered sequence of leaf hashes.
///
/// See ADR-011 and RFC 6962 Section 2.1.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    /// The size (number of leaves) of the old tree.
    pub old_size: u64,
    /// The size (number of leaves) of the new tree.
    pub new_size: u64,
    /// The Merkle root of the old tree.
    pub old_root: [u8; 32],
    /// The Merkle root of the new tree.
    pub new_root: [u8; 32],
    /// Leaf hashes for the new tree (first `new_size` leaves). The first
    /// `old_size` entries reconstruct the old root; all entries reconstruct
    /// the new root.
    pub leaf_hashes: Vec<[u8; 32]>,
}

/// An event paired with its Merkle inclusion proof.
///
/// Returned by [`query_events`] to provide both the event data and a
/// cryptographic proof of its inclusion in the log.
#[derive(Debug, Clone)]
pub struct EventWithProof {
    /// The full event data.
    pub event: super::Event,
    /// The Merkle inclusion proof for this event.
    pub inclusion_proof: InclusionProof,
}

/// A proof that an event is not a leaf of the log of a given head
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence").
///
/// See ADR-011 criterion 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbsenceProof {
    /// The inclusion proof of the leaf at the event's `sequence`; none exactly
    /// when that `sequence` is the tree size or more.
    pub occupant: Option<InclusionProof>,
}

// ---------------------------------------------------------------------------
// Public operations
// ---------------------------------------------------------------------------

/// Generates the inclusion proof of the leaf at `leaf_index` in the tree of
/// the log's first `tree_size` leaves.
///
/// # Errors
///
/// Returns [`EventLogError::LogRenumberedByPrune`] if a renumbering prune
/// produced the log, [`EventLogError::EmptyLog`] if the log has no leaf,
/// [`EventLogError::TreeSizeBeyondLog`] if `tree_size` exceeds the log, and
/// [`EventLogError::LeafIndexOutOfBounds`] if `leaf_index` is `tree_size` or
/// more.
///
/// See ADR-011 criterion 3.
pub fn prove_inclusion(
    log: &EventLog,
    leaf_index: u64,
    tree_size: u64,
) -> Result<InclusionProof, EventLogError> {
    refuse_renumbered(log)?;
    let len = tree::event_count(log);
    if len == 0 {
        return Err(EventLogError::EmptyLog);
    }
    if tree_size > len {
        return Err(EventLogError::TreeSizeBeyondLog { tree_size, len });
    }
    let out_of_bounds = EventLogError::LeafIndexOutOfBounds {
        index: leaf_index,
        count: tree_size,
    };
    if leaf_index >= tree_size {
        return Err(out_of_bounds);
    }
    let (Ok(index), Ok(size)) = (usize::try_from(leaf_index), usize::try_from(tree_size)) else {
        return Err(out_of_bounds);
    };
    let nodes = TreeNodes::new(log.leaves(), log.tree_layers());
    Ok(InclusionProof {
        leaf_index,
        tree_size,
        leaf_hash: log.leaves()[index],
        path: nodes.audit_path(index, size),
    })
}

/// Verifies an inclusion proof against the caller's head, `tree_size` leaves
/// and Merkle root `root`, under RFC 9162 §2.1.3.2.
///
/// RFC 6962 roots do not commit the tree size, so the size comes from the
/// caller and a proof carrying another size is refused. Each step's side
/// comes from `proof.leaf_index` and `tree_size`, so a path presented as
/// another index fails. Returns false when the index is the tree size or
/// more, when the path is longer or shorter than the index and size fix, or
/// when the computed root differs from `root`, compared in constant time.
///
/// See ADR-011 criterion 5.
#[must_use]
pub fn verify_inclusion(proof: &InclusionProof, tree_size: u64, root: &[u8; 32]) -> bool {
    if proof.tree_size != tree_size || proof.leaf_index >= tree_size {
        return false;
    }
    let mut fn_ = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = proof.leaf_hash;
    for p in &proof.path {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = hash_pair(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = hash_pair(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && bool::from(r.ct_eq(root))
}

/// Generates the proof that `event` is not a leaf of the log's first
/// `tree_size` leaves (`07-trust-validation-and-capabilities.md` §7.3.1,
/// "Proof of absence").
///
/// `event` is the exact bytes `rmp_serde` of an event in the log's leaf form
/// ("The form of E"). The proof is the inclusion proof of the leaf at the
/// event's `sequence`, or empty when that `sequence` is `tree_size` or more.
///
/// # Errors
///
/// Returns [`EventLogError::LogRenumberedByPrune`] if a renumbering prune
/// produced the log, [`EventLogError::TreeSizeBeyondLog`] if `tree_size`
/// exceeds the log, the errors of [`claim_sequence`] for the event's bytes,
/// and [`EventLogError::AbsenceProofForPresentEvent`] if the leaf at the
/// event's `sequence` is the event.
///
/// See ADR-011 criterion 4.
pub fn prove_absence(
    log: &EventLog,
    event: &[u8],
    tree_size: u64,
) -> Result<AbsenceProof, EventLogError> {
    refuse_renumbered(log)?;
    let len = tree::event_count(log);
    if tree_size > len {
        return Err(EventLogError::TreeSizeBeyondLog { tree_size, len });
    }
    let sequence = claim_sequence(log.leaf_form(), event)?;
    if sequence >= tree_size {
        return Ok(AbsenceProof { occupant: None });
    }
    let occupant = prove_inclusion(log, sequence, tree_size)?;
    if bool::from(occupant.leaf_hash.ct_eq(&tree::rfc6962_leaf_hash(event))) {
        return Err(EventLogError::AbsenceProofForPresentEvent);
    }
    Ok(AbsenceProof {
        occupant: Some(occupant),
    })
}

/// Verifies that `event` is not a leaf of the log at the caller's head.
///
/// The [`LogHead`] is the leaf form, the leaf count and the Merkle root of
/// one log, which the caller supplies from a head it trusts; the form comes
/// with the head, never apart from it, because the root does not commit it
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence" and
/// "The form of E").
///
/// Accepts only when `event` is canonical in the head's form
/// ([`claim_sequence`]), and then either that event's `sequence` is the
/// head's `tree_size` or more and the
/// proof is empty, or the occupant's leaf index is that `sequence`, it
/// verifies at the head ([`verify_inclusion`]), and its leaf hash differs
/// from `SHA-256(0x00 ‖ event)`.
///
/// See ADR-011 criterion 4.
#[must_use]
pub fn verify_absence(head: &LogHead, event: &[u8], proof: &AbsenceProof) -> bool {
    let LogHead {
        form,
        tree_size,
        root,
    } = *head;
    let root = &root;
    let Ok(sequence) = claim_sequence(form, event) else {
        return false;
    };
    proof
        .occupant
        .as_ref()
        .map_or(sequence >= tree_size, |occupant| {
            sequence < tree_size
                && occupant.leaf_index == sequence
                && verify_inclusion(occupant, tree_size, root)
                && !bool::from(occupant.leaf_hash.ct_eq(&tree::rfc6962_leaf_hash(event)))
        })
}

/// Returns the `sequence` of an absence claim's event bytes, decoded in the
/// leaf form `form` of the log the claim's head belongs to
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "The form of E").
///
/// # Errors
///
/// Returns [`EventLogError::ClaimEventWrongLeafForm`] if the bytes are
/// canonical in the other form, and [`EventLogError::ClaimEventNotCanonical`]
/// if they are canonical in neither.
pub fn claim_sequence(form: LeafForm, event: &[u8]) -> Result<u64, EventLogError> {
    let current = crate::leaf::ReceivedLeaf::decode(event).map(|leaf| leaf.sequence());
    // Stub — see SCP-336
    let retired = decode_canonical_event(event).map(|decoded| decoded.sequence);
    let (wanted, other, other_form) = match form {
        LeafForm::Current => (current.ok(), retired.is_ok(), LeafForm::Retired),
        LeafForm::Retired => (retired.ok(), current.is_ok(), LeafForm::Current),
    };
    match (wanted, other) {
        (Some(sequence), _) => Ok(sequence),
        (None, true) => Err(EventLogError::ClaimEventWrongLeafForm {
            claim: other_form,
            log: form,
        }),
        (None, false) => Err(EventLogError::ClaimEventNotCanonical),
    }
}

/// Refuses a proof on a log that a renumbering prune produced
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "A log a renumbering
/// prune produced").
// Stub — see SCP-337
const fn refuse_renumbered(log: &EventLog) -> Result<(), EventLogError> {
    if log.renumbered_by_prune() {
        Err(EventLogError::LogRenumberedByPrune)
    } else {
        Ok(())
    }
}

/// Decodes `event`, refusing bytes that are not canonical `rmp_serde(Event)`
/// of the retired crate-root `Event`.
///
/// The bytes must be exactly `rmp_serde` of the `Event` they decode to, so a
/// re-encoding of a present event never passes as absent
/// (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of absence",
/// first condition).
///
/// # Errors
///
/// Returns [`EventLogError::ClaimEventNotCanonical`] if `event` does not
/// decode to an `Event` or is not that event's `rmp_serde` encoding.
// Stub — see SCP-336
pub fn decode_canonical_event(event: &[u8]) -> Result<Event, EventLogError> {
    let decoded: Event =
        rmp_serde::from_slice(event).map_err(|_| EventLogError::ClaimEventNotCanonical)?;
    let encoded = rmp_serde::to_vec(&decoded)
        .map_err(|e| EventLogError::SerializationFailed(e.to_string()))?;
    if encoded == event {
        Ok(decoded)
    } else {
        Err(EventLogError::ClaimEventNotCanonical)
    }
}

/// The complete-subtree nodes of an RFC 6962 tree: the leaf layer and the
/// interior layers [`EventLog`] keeps, where the node at level `l` and index
/// `j` is the root of leaves `j·2^l` to `(j+1)·2^l − 1` whenever all of them
/// exist.
pub(crate) struct TreeNodes<'a> {
    leaves: &'a [[u8; 32]],
    layers: &'a [Vec<[u8; 32]>],
}

impl<'a> TreeNodes<'a> {
    /// The nodes over `leaves` and the interior `layers` built from them.
    pub(crate) const fn new(leaves: &'a [[u8; 32]], layers: &'a [Vec<[u8; 32]>]) -> Self {
        Self { leaves, layers }
    }

    /// The root of the `2^level` leaves from `start`, which is a multiple of
    /// `2^level`, read from the stored layer when it holds the node.
    fn complete(&self, level: u32, start: usize) -> [u8; 32] {
        if level == 0 {
            return self.leaves[start];
        }
        let stored = usize::try_from(level - 1)
            .ok()
            .and_then(|layer| self.layers.get(layer))
            .and_then(|layer| layer.get(start >> level));
        if let Some(node) = stored {
            return *node;
        }
        let half = 1usize << (level - 1);
        hash_pair(
            &self.complete(level - 1, start),
            &self.complete(level - 1, start + half),
        )
    }

    /// RFC 6962 `MTH(D[start:end])`, `start < end`, `start` aligned to the
    /// largest power of two the range splits at.
    fn subtree_root(&self, start: usize, end: usize) -> [u8; 32] {
        let n = end - start;
        if n.is_power_of_two() {
            return self.complete(n.trailing_zeros(), start);
        }
        let k = 1usize << (n - 1).ilog2();
        hash_pair(
            &self.subtree_root(start, start + k),
            &self.subtree_root(start + k, end),
        )
    }

    /// RFC 9162 §2.1.3.1 `PATH(m, D[n])`, nearest sibling first, for
    /// `m < n ≤ leaves.len()`.
    pub(crate) fn audit_path(&self, m: usize, n: usize) -> Vec<[u8; 32]> {
        let mut path = Vec::new();
        self.push_path(m, 0, n, &mut path);
        path
    }

    fn push_path(&self, m: usize, start: usize, end: usize, path: &mut Vec<[u8; 32]>) {
        let n = end - start;
        if n <= 1 {
            return;
        }
        let k = 1usize << (n - 1).ilog2();
        if m < k {
            self.push_path(m, start, start + k, path);
            path.push(self.subtree_root(start + k, end));
        } else {
            self.push_path(m - k, start + k, end, path);
            path.push(self.subtree_root(start, start + k));
        }
    }
}

/// Generates a consistency proof between two tree sizes (CT-style per RFC 6962).
///
/// Proves that the log at `old_size` is a prefix of the log at `new_size`.
/// Stores the leaf hashes for the new tree, enabling independent
/// reconstruction of both roots.
///
/// # Errors
///
/// Returns [`EventLogError::LogRenumberedByPrune`] if a renumbering prune
/// produced the log (`07-trust-validation-and-capabilities.md` §7.3.1).
/// Returns [`EventLogError::EmptyLog`] if the log is empty.
/// Returns [`EventLogError::LeafIndexOutOfBounds`] if `old_size` is 0,
/// `old_size > new_size`, or `new_size` exceeds the log size.
pub fn prove_consistency(
    log: &EventLog,
    old_size: u64,
    new_size: u64,
) -> Result<ConsistencyProof, EventLogError> {
    refuse_renumbered(log)?;
    let total = tree::event_count(log);

    if total == 0 {
        return Err(EventLogError::EmptyLog);
    }

    if old_size == 0 || old_size > new_size || new_size > total {
        return Err(EventLogError::LeafIndexOutOfBounds {
            index: if old_size == 0 || old_size > new_size {
                old_size
            } else {
                new_size
            },
            count: total,
        });
    }

    let leaves = log.leaves();
    // Safety: old_size <= new_size <= total, and total == leaves.len() which fits in usize.
    #[allow(clippy::cast_possible_truncation)]
    let old_end = old_size as usize;
    #[allow(clippy::cast_possible_truncation)]
    let new_end = new_size as usize;
    let old_root = compute_root_from_leaves(&leaves[..old_end]);
    let new_root = compute_root_from_leaves(&leaves[..new_end]);

    Ok(ConsistencyProof {
        old_size,
        new_size,
        old_root,
        new_root,
        leaf_hashes: leaves[..new_end].to_vec(),
    })
}

/// Verifies a consistency proof: confirms the old tree is a prefix of the new tree.
///
/// Reconstructs both Merkle roots from the stored leaf hashes: the old root
/// from the first `old_size` hashes, and the new root from all `new_size`
/// hashes. Both must match their stated values.
///
/// This is a **pure function** -- no access to the log needed.
///
/// See RFC 6962 Section 2.1.2.
#[must_use]
pub fn verify_consistency(proof: &ConsistencyProof) -> bool {
    if proof.old_size == 0 || proof.old_size > proof.new_size {
        return false;
    }

    // The leaf_hashes must have exactly new_size entries.
    if proof.leaf_hashes.len() as u64 != proof.new_size {
        return false;
    }

    // old_size must not exceed the available leaf hashes.
    if proof.old_size > proof.leaf_hashes.len() as u64 {
        return false;
    }

    // Reconstruct the old root from the first old_size leaf hashes.
    // Safety: old_size <= leaf_hashes.len() validated above.
    #[allow(clippy::cast_possible_truncation)]
    let old_end = proof.old_size as usize;
    let reconstructed_old = compute_root_from_leaves(&proof.leaf_hashes[..old_end]);
    // Constant-time comparison to prevent timing side-channels.
    if !bool::from(reconstructed_old.ct_eq(&proof.old_root)) {
        return false;
    }

    // Reconstruct the new root from all new_size leaf hashes.
    let reconstructed_new = compute_root_from_leaves(&proof.leaf_hashes);
    // Constant-time comparison to prevent timing side-channels.
    if !bool::from(reconstructed_new.ct_eq(&proof.new_root)) {
        return false;
    }

    true
}

/// Queries events in the given range and returns them with inclusion proofs.
///
/// Returns events at sequence numbers in `[start, end)` (half-open range),
/// each paired with its Merkle inclusion proof.
///
/// # Errors
///
/// Returns [`EventLogError::EmptyLog`] if the log is empty.
/// Returns [`EventLogError::LeafIndexOutOfBounds`] if the range exceeds
/// the number of events.
pub fn query_events(
    log: &EventLog,
    start: u64,
    end: u64,
) -> Result<Vec<EventWithProof>, EventLogError> {
    let total = tree::event_count(log);

    if total == 0 {
        return Err(EventLogError::EmptyLog);
    }

    if end > total {
        return Err(EventLogError::LeafIndexOutOfBounds {
            index: end,
            count: total,
        });
    }

    if start >= end {
        return Ok(Vec::new());
    }

    // Safety: end <= total which fits in leaves.len() (usize).
    #[allow(clippy::cast_possible_truncation)]
    let capacity = (end - start) as usize;
    let mut results = Vec::with_capacity(capacity);
    for seq in start..end {
        let event = log.get_event(seq)?.clone();
        let inclusion_proof = prove_inclusion(log, seq, total)?;
        results.push(EventWithProof {
            event,
            inclusion_proof,
        });
    }

    Ok(results)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

use super::tree::hash_pair;

/// Computes the Merkle root from a slice of leaf hashes.
///
/// Uses the same RFC 6962 structure as the main tree: odd nodes are
/// promoted directly to the next level (not hashed with themselves).
fn compute_root_from_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return super::tree::empty_tree_root();
    }
    if leaves.len() == 1 {
        return leaves[0];
    }

    let mut current: Vec<[u8; 32]> = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        let mut i = 0;
        while i < current.len() {
            if i + 1 < current.len() {
                next.push(hash_pair(&current[i], &current[i + 1]));
            } else {
                // Odd node: promote directly per RFC 6962.
                next.push(current[i]);
            }
            i += 2;
        }
        current = next;
    }
    current[0]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::test_helpers::build_test_log;
    use crate::tree;
    use crate::{EventLog, EventLogError};

    /// Helper: build a log with `n` events and return the log and leaf hashes.
    fn build_log(n: u64) -> (EventLog, Vec<[u8; 32]>) {
        build_test_log(n)
    }

    // -------------------------------------------------------------------
    // prove_consistency: basic consistency proof
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_basic() {
        let (log, _) = build_log(10);
        let proof = prove_consistency(&log, 5, 10).unwrap();

        assert_eq!(proof.old_size, 5);
        assert_eq!(proof.new_size, 10);
        assert_eq!(proof.leaf_hashes.len(), 10);
        assert!(verify_consistency(&proof));
    }

    // -------------------------------------------------------------------
    // prove_consistency: tampered intermediate hash fails
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_tampered_leaf_hash_fails() {
        let (log, _) = build_log(10);
        let mut proof = prove_consistency(&log, 5, 10).unwrap();

        // Tamper with a leaf hash in the middle.
        proof.leaf_hashes[3] = [0xFF; 32];

        assert!(!verify_consistency(&proof));
    }

    #[test]
    fn prove_consistency_tampered_new_leaf_fails() {
        let (log, _) = build_log(10);
        let mut proof = prove_consistency(&log, 5, 10).unwrap();

        // Tamper with a new leaf hash (beyond old_size).
        proof.leaf_hashes[7] = [0xFF; 32];

        assert!(!verify_consistency(&proof));
    }

    // -------------------------------------------------------------------
    // prove_consistency: same size returns valid proof with empty path
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_same_size() {
        let (log, _) = build_log(5);
        let proof = prove_consistency(&log, 5, 5).unwrap();

        assert_eq!(proof.old_size, 5);
        assert_eq!(proof.new_size, 5);
        assert_eq!(proof.old_root, proof.new_root);
        assert_eq!(proof.leaf_hashes.len(), 5);
        assert!(verify_consistency(&proof));
    }

    // -------------------------------------------------------------------
    // prove_consistency: power-of-two sizes
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_power_of_two() {
        let (log, _) = build_log(16);
        for old in [1, 2, 4, 8] {
            let proof = prove_consistency(&log, old, 16).unwrap();
            assert!(
                verify_consistency(&proof),
                "failed for old_size={old}, new_size=16"
            );
        }
    }

    // -------------------------------------------------------------------
    // prove_consistency: non-power-of-two sizes
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_non_power_of_two() {
        let (log, _) = build_log(13);
        for old in [1, 3, 5, 7, 9, 11] {
            let proof = prove_consistency(&log, old, 13).unwrap();
            assert!(
                verify_consistency(&proof),
                "failed for old_size={old}, new_size=13"
            );
        }
    }

    // -------------------------------------------------------------------
    // prove_consistency: errors
    // -------------------------------------------------------------------

    #[test]
    fn prove_consistency_rejects_empty_log() {
        let log = EventLog::new("ctx-empty".to_owned());
        let result = prove_consistency(&log, 1, 2);
        assert!(matches!(result.unwrap_err(), EventLogError::EmptyLog));
    }

    #[test]
    fn prove_consistency_rejects_zero_old_size() {
        let (log, _) = build_log(5);
        let result = prove_consistency(&log, 0, 5);
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::LeafIndexOutOfBounds { .. }
        ));
    }

    #[test]
    fn prove_consistency_rejects_old_greater_than_new() {
        let (log, _) = build_log(5);
        let result = prove_consistency(&log, 5, 3);
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::LeafIndexOutOfBounds { .. }
        ));
    }

    #[test]
    fn prove_consistency_rejects_new_exceeding_log() {
        let (log, _) = build_log(5);
        let result = prove_consistency(&log, 3, 10);
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::LeafIndexOutOfBounds { .. }
        ));
    }

    // -------------------------------------------------------------------
    // get_event: retrieval tests
    // -------------------------------------------------------------------

    #[test]
    fn get_event_returns_correct_event() {
        let (log, _) = build_log(10);
        let event = log.get_event(5).unwrap();

        assert_eq!(event.sequence, 5);
        assert_eq!(event.payload.data, b"message 5");
    }

    #[test]
    fn get_event_all_events_match() {
        let (log, _) = build_log(10);
        for i in 0..10u64 {
            let event = log.get_event(i).unwrap();
            assert_eq!(event.sequence, i);
            assert_eq!(event.payload.data, format!("message {i}").into_bytes());
        }
    }

    #[test]
    fn get_event_out_of_bounds() {
        let (log, _) = build_log(5);
        let result = log.get_event(5);
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::LeafIndexOutOfBounds { index: 5, count: 5 }
        ));
    }

    #[test]
    fn get_event_empty_log() {
        let log = EventLog::new("ctx-empty".to_owned());
        let result = log.get_event(0);
        assert!(matches!(result.unwrap_err(), EventLogError::EmptyLog));
    }

    // -------------------------------------------------------------------
    // query_events: range query with proofs
    // -------------------------------------------------------------------

    #[test]
    fn query_events_returns_events_with_valid_proofs() {
        let (log, _) = build_log(10);
        let results = query_events(&log, 3, 7).unwrap();

        assert_eq!(results.len(), 4);
        for (i, result) in results.iter().enumerate() {
            let expected_seq = 3 + i as u64;
            assert_eq!(result.event.sequence, expected_seq);
            assert!(verify_inclusion(
                &result.inclusion_proof,
                result.inclusion_proof.tree_size,
                &tree::root(&log)
            ));
        }
    }

    #[test]
    fn query_events_empty_range_returns_empty() {
        let (log, _) = build_log(10);
        let results = query_events(&log, 5, 5).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn query_events_full_range() {
        let (log, _) = build_log(5);
        let results = query_events(&log, 0, 5).unwrap();
        assert_eq!(results.len(), 5);
        for (i, result) in results.iter().enumerate() {
            assert_eq!(result.event.sequence, i as u64);
            assert!(verify_inclusion(
                &result.inclusion_proof,
                result.inclusion_proof.tree_size,
                &tree::root(&log)
            ));
        }
    }

    #[test]
    fn query_events_rejects_out_of_bounds() {
        let (log, _) = build_log(5);
        let result = query_events(&log, 3, 10);
        assert!(matches!(
            result.unwrap_err(),
            EventLogError::LeafIndexOutOfBounds {
                index: 10,
                count: 5
            }
        ));
    }

    #[test]
    fn query_events_rejects_empty_log() {
        let log = EventLog::new("ctx-empty".to_owned());
        let result = query_events(&log, 0, 1);
        assert!(matches!(result.unwrap_err(), EventLogError::EmptyLog));
    }
}

#[cfg(test)]
mod absence_tests {
    //! Index-bound inclusion and absence by position
    //! (`07-trust-validation-and-capabilities.md` §7.3.1, "Proof of
    //! absence"; `25-test-vectors.md` §25.8 Vectors 162 and 163).

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::test_helpers::build_test_log;
    use crate::{EventPayload, EventType};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// RFC 6962 `MTH(D[n])`, test-local.
    fn reference_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => Sha256::digest(b"").into(),
            1 => leaves[0],
            n => {
                let k = 1usize << (n - 1).ilog2();
                hash_pair(&reference_root(&leaves[..k]), &reference_root(&leaves[k..]))
            }
        }
    }

    /// RFC 9162 §2.1.3.1 `PATH(m, D[n])`, test-local.
    fn reference_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if n <= 1 {
            return Vec::new();
        }
        let k = 1usize << (n - 1).ilog2();
        if m < k {
            let mut path = reference_path(m, &leaves[..k]);
            path.push(reference_root(&leaves[k..]));
            path
        } else {
            let mut path = reference_path(m - k, &leaves[k..]);
            path.push(reference_root(&leaves[..k]));
            path
        }
    }

    fn hash32(hex_str: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let bytes = hex::decode(hex_str)?;
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(Into::into)
    }

    /// Vector 163's actor identifier.
    const V163_ACTOR: &str = "scp:gweyicxangesw4cafjfvafnt2cusxvt7nxked4z6356q4fzkmqoa";

    fn v163_event(sequence: u64, timestamp: u64, prev_hash: [u8; 32]) -> Event {
        Event {
            event_type: EventType::MessageSent,
            actor_did: crate::DID(V163_ACTOR.to_owned()),
            timestamp,
            sequence,
            payload: EventPayload {
                data: format!("message {sequence}").into_bytes(),
            },
            prev_hash,
            signature: Vec::new(),
        }
    }

    /// Vector 163's 7-leaf log, its events' bytes, and its leaf hashes.
    type V163Log = (EventLog, Vec<Vec<u8>>, Vec<[u8; 32]>);

    fn v163_log() -> Result<V163Log, EventLogError> {
        let mut log = EventLog::new("ctx-vector-163".to_owned());
        let mut events = Vec::new();
        let mut leaves = Vec::new();
        let mut prev = tree::GENESIS_PREV_HASH;
        for sequence in 0..7 {
            let event = v163_event(sequence, 1_700_000_000 + sequence, prev);
            tree::append_unsigned_event(&mut log, &event)?;
            prev = tree::leaf_hash(&event)?;
            leaves.push(prev);
            events.push(
                rmp_serde::to_vec(&event)
                    .map_err(|e| EventLogError::SerializationFailed(e.to_string()))?,
            );
        }
        Ok((log, events, leaves))
    }

    fn event_bytes(event: &Event) -> Result<Vec<u8>, EventLogError> {
        rmp_serde::to_vec(event).map_err(|e| EventLogError::SerializationFailed(e.to_string()))
    }

    /// E1 of Vector 163: leaf 3 with `timestamp` + 1.
    fn v163_e1(leaves: &[[u8; 32]]) -> Result<Vec<u8>, EventLogError> {
        event_bytes(&v163_event(3, 1_700_000_004, leaves[2]))
    }

    #[test]
    fn inclusion_path_matches_rfc9162_for_every_index_up_to_64() -> TestResult {
        let (log, leaves) = build_test_log(64);
        for n in 1..=64usize {
            let root = reference_root(&leaves[..n]);
            for i in 0..n {
                let proof = prove_inclusion(&log, i as u64, n as u64)?;
                assert_eq!(proof.path, reference_path(i, &leaves[..n]), "n={n} i={i}");
                assert_eq!(proof.leaf_hash, leaves[i]);
                assert!(
                    verify_inclusion(&proof, proof.tree_size, &root),
                    "n={n} i={i}"
                );
            }
        }
        // A log whose length is the tree size: the right edge comes from
        // the incomplete nodes of its own layers.
        for n in 1..=17u64 {
            let (log, leaves) = build_test_log(n);
            let root = tree::root(&log);
            assert_eq!(root, reference_root(&leaves));
            for i in 0..n {
                let proof = prove_inclusion(&log, i, n)?;
                assert!(
                    verify_inclusion(&proof, proof.tree_size, &root),
                    "n={n} i={i}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn inclusion_rejects_path_relabelled_to_another_index() -> TestResult {
        let (log, _) = build_test_log(7);
        let root = tree::root(&log);
        let mut proof = prove_inclusion(&log, 3, 7)?;
        assert!(verify_inclusion(&proof, proof.tree_size, &root));
        proof.leaf_index = 2;
        assert!(!verify_inclusion(&proof, proof.tree_size, &root));
        Ok(())
    }

    #[test]
    fn inclusion_rejects_wrong_tree_size() -> TestResult {
        let (log, _) = build_test_log(8);
        let root_7 = prove_root(&log, 7);
        let root_8 = tree::root(&log);
        // The size-7 proof presented as size 8 fails at the size-8 head.
        // For leaf 3 the two paths have one shape, so the relabelled path
        // still recomputes root(7): only the caller's (size, root) pair
        // separates the two heads.
        let mut proof = prove_inclusion(&log, 3, 7)?;
        assert!(verify_inclusion(&proof, proof.tree_size, &root_7));
        proof.tree_size = 8;
        assert!(!verify_inclusion(&proof, proof.tree_size, &root_8));
        // For leaf 6 the shapes differ (two hashes at size 7, three at
        // size 8), so the relabelled proof fails against either root.
        let mut proof = prove_inclusion(&log, 6, 7)?;
        assert!(verify_inclusion(&proof, proof.tree_size, &root_7));
        proof.tree_size = 8;
        assert!(!verify_inclusion(&proof, proof.tree_size, &root_8));
        assert!(!verify_inclusion(&proof, proof.tree_size, &root_7));
        Ok(())
    }

    fn prove_root(log: &EventLog, n: usize) -> [u8; 32] {
        reference_root(&log.leaves()[..n])
    }

    #[test]
    fn inclusion_rejects_index_at_or_past_size() -> TestResult {
        let (log, _) = build_test_log(7);
        let root = tree::root(&log);
        let mut proof = prove_inclusion(&log, 6, 7)?;
        proof.leaf_index = 7;
        assert!(!verify_inclusion(&proof, proof.tree_size, &root));
        proof.leaf_index = 8;
        assert!(!verify_inclusion(&proof, proof.tree_size, &root));
        assert!(matches!(
            prove_inclusion(&log, 7, 7),
            Err(EventLogError::LeafIndexOutOfBounds { index: 7, count: 7 })
        ));
        assert!(matches!(
            prove_inclusion(&log, 0, 8),
            Err(EventLogError::TreeSizeBeyondLog {
                tree_size: 8,
                len: 7
            })
        ));
        assert!(matches!(
            prove_inclusion(&EventLog::new("ctx".to_owned()), 0, 0),
            Err(EventLogError::EmptyLog)
        ));
        Ok(())
    }

    #[test]
    fn inclusion_rejects_extra_or_missing_path_hash() -> TestResult {
        let (log, _) = build_test_log(7);
        let root = tree::root(&log);
        let proof = prove_inclusion(&log, 2, 7)?;
        assert!(verify_inclusion(&proof, proof.tree_size, &root));
        let mut longer = proof.clone();
        longer.path.push([0u8; 32]);
        assert!(!verify_inclusion(&longer, longer.tree_size, &root));
        let mut shorter = proof;
        shorter.path.pop();
        assert!(!verify_inclusion(&shorter, shorter.tree_size, &root));
        Ok(())
    }

    #[test]
    fn inclusion_at_historical_size_verifies_against_that_root() -> TestResult {
        let (log, leaves) = build_test_log(13);
        let proof = prove_inclusion(&log, 4, 9)?;
        assert!(verify_inclusion(
            &proof,
            proof.tree_size,
            &reference_root(&leaves[..9])
        ));
        assert!(!verify_inclusion(
            &proof,
            proof.tree_size,
            &tree::root(&log)
        ));
        Ok(())
    }

    #[test]
    fn absence_of_event_whose_slot_holds_another_leaf_verifies() -> TestResult {
        let (log, _, leaves) = v163_log()?;
        let root = tree::root(&log);
        let e1 = v163_e1(&leaves)?;
        let proof = prove_absence(&log, &e1, 7)?;
        let occupant = proof
            .occupant
            .as_ref()
            .ok_or("E1's proof has an occupant")?;
        assert_eq!(occupant.leaf_index, 3);
        assert_eq!(occupant.leaf_hash, leaves[3]);
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e1,
            &proof
        ));
        Ok(())
    }

    #[test]
    fn absence_of_event_past_size_verifies_with_empty_proof() -> TestResult {
        let (log, _, leaves) = v163_log()?;
        let root = tree::root(&log);
        let e2 = event_bytes(&v163_event(9, 1_700_000_009, leaves[6]))?;
        let proof = prove_absence(&log, &e2, 7)?;
        assert_eq!(proof, AbsenceProof { occupant: None });
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e2,
            &proof
        ));
        // E.sequence equal to the tree size also has the empty proof.
        let at_n = event_bytes(&v163_event(7, 1_700_000_007, leaves[6]))?;
        assert_eq!(prove_absence(&log, &at_n, 7)?.occupant, None);
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &at_n,
            &proof
        ));
        // The same claim with an occupant attached fails.
        let attached = AbsenceProof {
            occupant: Some(prove_inclusion(&log, 6, 7)?),
        };
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e2,
            &attached
        ));
        Ok(())
    }

    #[test]
    fn absence_in_empty_log_verifies() -> TestResult {
        let log = EventLog::new("ctx-empty".to_owned());
        let event = event_bytes(&v163_event(0, 1_700_000_000, tree::GENESIS_PREV_HASH))?;
        let proof = prove_absence(&log, &event, 0)?;
        assert_eq!(proof.occupant, None);
        let empty_root: [u8; 32] = Sha256::digest(b"").into();
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 0,
                root: empty_root
            },
            &event,
            &proof
        ));
        Ok(())
    }

    #[test]
    fn prove_absence_of_present_event_is_refused() -> TestResult {
        let (log, events, _) = v163_log()?;
        assert!(matches!(
            prove_absence(&log, &events[3], 7),
            Err(EventLogError::AbsenceProofForPresentEvent)
        ));
        assert!(matches!(
            prove_absence(&log, &events[3], 8),
            Err(EventLogError::TreeSizeBeyondLog {
                tree_size: 8,
                len: 7
            })
        ));
        Ok(())
    }

    /// The sorted-neighbour construction this replaced accepted this proof:
    /// both neighbours are present and their inclusion proofs verify.
    #[test]
    fn absence_built_from_bracketing_neighbours_of_a_present_event_is_rejected() -> TestResult {
        let (log, events, leaves) = v163_log()?;
        let root = tree::root(&log);
        let target = leaves[3];
        let mut sorted: Vec<(usize, [u8; 32])> = leaves.iter().copied().enumerate().collect();
        sorted.sort_by_key(|(_, hash)| *hash);
        let pos = sorted
            .iter()
            .position(|(_, hash)| *hash == target)
            .ok_or("leaf 3 is in the sorted list")?;
        assert!(
            pos > 0 && pos + 1 < sorted.len(),
            "leaf 3 has two neighbours"
        );
        let (lower, upper) = (sorted[pos - 1], sorted[pos + 1]);
        assert!(lower.1 < target && target < upper.1);
        for (index, _) in [lower, upper] {
            let neighbour = prove_inclusion(&log, index as u64, 7)?;
            assert!(verify_inclusion(&neighbour, neighbour.tree_size, &root));
            let forged = AbsenceProof {
                occupant: Some(neighbour),
            };
            assert!(!verify_absence(
                &LogHead {
                    form: LeafForm::Retired,
                    tree_size: 7,
                    root
                },
                &events[3],
                &forged
            ));
        }
        Ok(())
    }

    #[test]
    fn forged_absence_with_relabelled_neighbour_path_is_rejected() -> TestResult {
        let (log, events, _) = v163_log()?;
        let root = tree::root(&log);
        let mut relabelled = prove_inclusion(&log, 4, 7)?;
        relabelled.leaf_index = 3;
        let forged = AbsenceProof {
            occupant: Some(relabelled),
        };
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &events[3],
            &forged
        ));
        Ok(())
    }

    #[test]
    fn absence_rejects_non_canonical_event_bytes() -> TestResult {
        let (log, events, _) = v163_log()?;
        let root = tree::root(&log);
        // E3: leaf 3's timestamp in the 9-byte 0xcf form.
        let canonical_ts = [0xce, 0x65, 0x53, 0xf1, 0x03];
        let at = events[3]
            .windows(canonical_ts.len())
            .position(|w| w == canonical_ts)
            .ok_or("leaf 3 carries its timestamp as a u32")?;
        let mut e3 = events[3][..at].to_vec();
        e3.extend_from_slice(&[0xcf, 0, 0, 0, 0, 0x65, 0x53, 0xf1, 0x03]);
        e3.extend_from_slice(&events[3][at + canonical_ts.len()..]);
        assert_eq!(
            hex::encode(&e3),
            "97ab4d65737361676553656e74d9387363703a67776579696378616e67657377346361666a667661666e7432637573787674376e786b6564347a363335367134667a6b6d716f61cf000000006553f1030391c4096d6573736167652033dc0020cc924ccc92cce3cc91cc8407ccbccceacce4ccb9cccb310c3b6fcca0cc95cc97ccb6cc850044cc80ccf7ccd7cc8bccb9ccd3cc91cce7cccdc400"
        );
        let decoded: Event = rmp_serde::from_slice(&e3)?;
        assert_eq!(decoded.sequence, 3, "E3 decodes to event 3");
        assert!(matches!(
            prove_absence(&log, &e3, 7),
            Err(EventLogError::ClaimEventNotCanonical)
        ));
        // Any occupant fails, the honest one of leaf 3 included.
        let occupant = AbsenceProof {
            occupant: Some(prove_inclusion(&log, 3, 7)?),
        };
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e3,
            &occupant
        ));
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 3,
                root
            },
            &e3,
            &AbsenceProof { occupant: None }
        ));
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 0,
                root
            },
            b"\xc0",
            &AbsenceProof { occupant: None }
        ));
        Ok(())
    }

    /// A log of the current leaf form: five `"#ctx"` leaves chained from
    /// genesis, and their leaves.
    fn current_form_log() -> Result<(EventLog, Vec<crate::leaf::Event>), EventLogError> {
        let mut log = EventLog::new_current_form("ctx-current-form".to_owned());
        let mut leaves = Vec::new();
        let mut prev = tree::GENESIS_PREV_HASH;
        for sequence in 0..5 {
            let leaf = crate::test_helpers::context_leaf_at(sequence, prev);
            tree::append_leaf(&mut log, &leaf)?;
            prev = leaf.leaf_hash();
            leaves.push(leaf);
        }
        Ok((log, leaves))
    }

    /// The retired-form encoding of a current-form leaf's act: the same
    /// type, actor, timestamp, sequence, payload and `prev_hash`.
    fn retired_encoding(leaf: &crate::leaf::Event) -> Result<Vec<u8>, EventLogError> {
        event_bytes(&Event {
            event_type: leaf.event_type(),
            actor_did: crate::DID(leaf.actor_did().to_string()),
            timestamp: leaf.timestamp(),
            sequence: leaf.sequence(),
            payload: leaf.payload().clone(),
            prev_hash: *leaf.prev_hash(),
            signature: Vec::new(),
        })
    }

    /// "The form of E" (§7.3.1): a present current-form leaf is refused as
    /// present on a current-form log.
    #[test]
    fn current_form_present_event_is_refused_as_present() -> TestResult {
        let (log, leaves) = current_form_log()?;
        assert!(matches!(
            prove_absence(&log, leaves[2].encode(), 5),
            Err(EventLogError::AbsenceProofForPresentEvent)
        ));
        let honest = prove_inclusion(&log, 2, 5)?;
        let as_absence = AbsenceProof {
            occupant: Some(honest),
        };
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Current,
                tree_size: 5,
                root: tree::root(&log)
            },
            leaves[2].encode(),
            &as_absence,
        ));
        Ok(())
    }

    /// A current-form leaf the log does not hold, at a present sequence and
    /// past the head, verifies absent at the head.
    #[test]
    fn current_form_absent_event_verifies() -> TestResult {
        let (log, leaves) = current_form_log()?;
        let root = tree::root(&log);
        let other = crate::test_helpers::context_leaf_at(2, *leaves[2].prev_hash());
        let shifted = crate::leaf::Event::context_leaf(crate::leaf::ContextLeafInputs {
            event_type: other.event_type(),
            actor_did: other.actor_did(),
            timestamp: other.timestamp() + 1,
            sequence: 2,
            payload: other.payload().clone(),
            prev_hash: *other.prev_hash(),
        })?;
        let proof = prove_absence(&log, shifted.encode(), 5)?;
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Current,
                tree_size: 5,
                root
            },
            shifted.encode(),
            &proof
        ));
        let beyond = crate::test_helpers::context_leaf_at(9, [7; 32]);
        let empty = prove_absence(&log, beyond.encode(), 5)?;
        assert_eq!(empty.occupant, None);
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Current,
                tree_size: 5,
                root
            },
            beyond.encode(),
            &empty
        ));
        Ok(())
    }

    /// The retired-form encoding of an act the log holds in the current form
    /// is refused with a typed error, never answered absent, by the prover
    /// and the verifier; the current-form bytes on a retired-form log are
    /// refused the same way.
    #[test]
    fn retired_form_encoding_of_a_current_form_act_is_refused() -> TestResult {
        let (log, leaves) = current_form_log()?;
        let root = tree::root(&log);
        let retired = retired_encoding(&leaves[2])?;
        assert!(matches!(
            prove_absence(&log, &retired, 5),
            Err(EventLogError::ClaimEventWrongLeafForm {
                claim: LeafForm::Retired,
                log: LeafForm::Current,
            })
        ));
        let occupant = prove_inclusion(&log, 2, 5)?;
        let proof = AbsenceProof {
            occupant: Some(occupant),
        };
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Current,
                tree_size: 5,
                root
            },
            &retired,
            &proof
        ));

        let (retired_log, _, _) = v163_log()?;
        assert!(matches!(
            prove_absence(&retired_log, leaves[2].encode(), 7),
            Err(EventLogError::ClaimEventWrongLeafForm {
                claim: LeafForm::Current,
                log: LeafForm::Retired,
            })
        ));
        // A retired-form event cannot join a current-form log, nor the reverse.
        let mut current = EventLog::new_current_form("ctx-mixed".to_owned());
        assert!(matches!(
            tree::append_unsigned_event(
                &mut current,
                &v163_event(0, 1_700_000_000, tree::GENESIS_PREV_HASH)
            ),
            Err(EventLogError::LeafFormMismatch { .. })
        ));
        let mut retired_only = EventLog::new("ctx-retired".to_owned());
        assert!(matches!(
            tree::append_leaf(&mut retired_only, &leaves[0]),
            Err(EventLogError::LeafFormMismatch { .. })
        ));
        Ok(())
    }

    /// A log marked as produced by a renumbering prune refuses every proof
    /// (`07-trust-validation-and-capabilities.md` §7.3.1, "A log a
    /// renumbering prune produced").
    #[test]
    fn renumbered_log_refuses_every_proof() -> TestResult {
        let (mut log, events, _) = v163_log()?;
        assert!(prove_inclusion(&log, 0, 7).is_ok(), "control");
        assert!(prove_consistency(&log, 3, 7).is_ok(), "control");
        log.mark_renumbered_by_prune();
        assert!(matches!(
            prove_consistency(&log, 3, 7),
            Err(EventLogError::LogRenumberedByPrune)
        ));
        assert!(matches!(
            prove_inclusion(&log, 0, 7),
            Err(EventLogError::LogRenumberedByPrune)
        ));
        assert!(matches!(
            prove_absence(&log, &events[0], 7),
            Err(EventLogError::LogRenumberedByPrune)
        ));
        Ok(())
    }

    #[test]
    fn absence_rejects_occupant_against_other_root() -> TestResult {
        let (log, _, leaves) = v163_log()?;
        let e1 = v163_e1(&leaves)?;
        let proof = prove_absence(&log, &e1, 7)?;
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root: tree::root(&log)
            },
            &e1,
            &proof,
        ));
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root: reference_root(&leaves[..6])
            },
            &e1,
            &proof,
        ));
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root: [0x42; 32]
            },
            &e1,
            &proof
        ));
        // The same proof checked against a head of another count fails.
        assert!(!verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 6,
                root: reference_root(&leaves[..6])
            },
            &e1,
            &proof,
        ));
        Ok(())
    }

    /// `25-test-vectors.md` §25.8 Vector 162 over the leaves `"A"` to `"H"`.
    #[test]
    fn vector_162_inclusion_paths() -> TestResult {
        let leaves: Vec<[u8; 32]> = (b'A'..=b'H')
            .map(|c| tree::rfc6962_leaf_hash(&[c]))
            .collect();
        let mut log = EventLog::new("ctx-vector-162".to_owned());
        for leaf in &leaves {
            log.push_leaf_raw(*leaf);
        }
        let roots = [
            (
                3,
                "961d2e2be20f538ffdf56962a86d1bd165498f222684ee4c5e02c1e9f852adc5",
            ),
            (
                7,
                "316cc65a242cdebb8795b5d051b4912380e76ed2e4e64dae44a5fd04e7251951",
            ),
            (
                8,
                "b13f019bd17bf7371b2ac2427a7c3780cab6c4281ff23af529f2ab2e6030cfae",
            ),
        ];
        for (n, root) in roots {
            assert_eq!(reference_root(&leaves[..n]), hash32(root)?, "root of {n}");
        }
        let n3 = [
            (
                0,
                vec![
                    "87afe6086fe4571e37657e76281301f189c75ebae1d2eaafb56d578067a1d95e",
                    "b563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2",
                ],
            ),
            (
                1,
                vec![
                    "c00b4d3c929cb5cc316691ed4636f634576f2c9b2954767234c5274e9dde185d",
                    "b563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2",
                ],
            ),
            (
                2,
                vec!["ed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25"],
            ),
        ];
        let n7 = [
            (
                3,
                vec![
                    "b563a5e69628743929eddec0ccfeb0745c39577e12a72e84915edd6633cb97f2",
                    "ed692f01f7f6c46930d7ad8f9adad3f9f38b7379cf6a8d2f399a0ba1e914fe25",
                    "f24f4fc768c14e1903bd09721502e97b5b058db6439d64662a64d9e0c4a20598",
                ],
            ),
            (
                4,
                vec![
                    "c02b4bb4ab96197a9a5a4537d8b87f27c1c8f3f9572d215c505c5f3339ee4399",
                    "81904e68a8b9a2427e9e87e2c61b1098057608d18357d70d9281e8513941cf53",
                    "5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca",
                ],
            ),
            (
                6,
                vec![
                    "0cf787b60da0e474cd87dcbb091f118e364a9a7ceb481845c6b414e98020afe9",
                    "5c8dc617d287a4297eb2bcb81b37644b5138e57ad461c657db152109e3fc9fca",
                ],
            ),
        ];
        for (n, cases) in [(3u64, n3.to_vec()), (7, n7.to_vec())] {
            let root = reference_root(&leaves[..usize::try_from(n)?]);
            for (i, expected) in cases {
                let proof = prove_inclusion(&log, i, n)?;
                let expected = expected
                    .iter()
                    .map(|h| hash32(h))
                    .collect::<Result<Vec<_>, _>>()?;
                assert_eq!(proof.path, expected, "n={n} i={i}");
                assert!(verify_inclusion(&proof, proof.tree_size, &root));
            }
        }
        // Every path of every size verifies, and fails under any other index.
        for n in 1..=8u64 {
            let root = reference_root(&leaves[..usize::try_from(n)?]);
            for i in 0..n {
                let proof = prove_inclusion(&log, i, n)?;
                assert!(verify_inclusion(&proof, proof.tree_size, &root));
                for j in (0..n).filter(|j| *j != i) {
                    let relabelled = InclusionProof {
                        leaf_index: j,
                        ..proof.clone()
                    };
                    assert!(
                        !verify_inclusion(&relabelled, relabelled.tree_size, &root),
                        "n={n} i={i} j={j}"
                    );
                }
            }
        }
        Ok(())
    }

    /// `25-test-vectors.md` §25.8 Vector 163.
    #[test]
    fn vector_163_absence() -> TestResult {
        let (log, events, leaves) = v163_log()?;
        let expected_leaves = [
            "679b53ea24f98bd20c819e46a71eb9dc400c336a9e2fffd992b11dd9402be9c4",
            "eecac56a0324bba13833b28f86574271d574d696440fec3ea63c6774ed1f8d20",
            "924c92e3918407bceae4b9cb310c3b6fa09597b685004480f7d78bb9d391e7cd",
            "1b43d951999b9ec5b2a478be5ca1dfcfea15dd54d5cddf9a2d994773cda90563",
            "1a04f00503d8d5bf4bed88909eac1c2398826ad26ca6bb79e9a08ae6420f555e",
            "a22feb08b60297fe41d0c6d3aac7da01c58533a9807e65fd57b0ec483646a1cd",
            "6b5edf64d5edc084180afd030b471cc1a5047b665e33a97aa3bf3bf25b94941e",
        ];
        for (leaf, expected) in leaves.iter().zip(expected_leaves) {
            assert_eq!(*leaf, hash32(expected)?);
        }
        let root = hash32("b005c46af1801d26d32236b1200bd0d1ace15691656441e236fe1a733a4c228a")?;
        assert_eq!(tree::root(&log), root);
        assert_eq!(
            hex::encode(&events[3]),
            "97ab4d65737361676553656e74d9387363703a67776579696378616e67657377346361666a667661666e7432637573787674376e786b6564347a363335367134667a6b6d716f61ce6553f1030391c4096d6573736167652033dc0020cc924ccc92cce3cc91cc8407ccbccceacce4ccb9cccb310c3b6fcca0cc95cc97ccb6cc850044cc80ccf7ccd7cc8bccb9ccd3cc91cce7cccdc400"
        );

        let e1 = v163_e1(&leaves)?;
        assert_eq!(
            tree::rfc6962_leaf_hash(&e1),
            hash32("1de41c1f6e2e663713b6617ef964bc788f4dc79f6a9831ae6cf2ee26cbb64223")?
        );
        let proof = prove_absence(&log, &e1, 7)?;
        let occupant = proof.occupant.as_ref().ok_or("E1 has an occupant")?;
        let path = [
            "924c92e3918407bceae4b9cb310c3b6fa09597b685004480f7d78bb9d391e7cd",
            "658ede70a0b41c980fd9f71902e68b94e9d4b66989f0644908d87ee54733e965",
            "a2a344a9ef25a5fbaba1cc4c2703d923bedbacfbb1e6258cfcea7df634701dee",
        ]
        .iter()
        .map(|h| hash32(h))
        .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            *occupant,
            InclusionProof {
                leaf_index: 3,
                tree_size: 7,
                leaf_hash: leaves[3],
                path,
            }
        );
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e1,
            &proof
        ));

        let e2 = event_bytes(&v163_event(9, 1_700_000_009, leaves[6]))?;
        assert_eq!(
            hex::encode(&e2),
            "97ab4d65737361676553656e74d9387363703a67776579696378616e67657377346361666a667661666e7432637573787674376e786b6564347a363335367134667a6b6d716f61ce6553f1090991c4096d6573736167652039dc00206b5eccdf64ccd5ccedccc0cc84180accfd030b471cccc1cca5047b665e33cca97acca3ccbf3bccf25bcc94cc941ec400"
        );
        let proof = prove_absence(&log, &e2, 7)?;
        assert_eq!(proof.occupant, None);
        assert!(verify_absence(
            &LogHead {
                form: LeafForm::Retired,
                tree_size: 7,
                root
            },
            &e2,
            &proof
        ));
        Ok(())
    }
}
