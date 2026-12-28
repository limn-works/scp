//! A governance leaf signature, `"SCP-EVENT-V2:"`, carried in a Commit and
//! verified under the tree-key arm (`09-security-model.md` §9.7.1,
//! "Carried in a Commit"; SCP-407 criterion 5).
//!
//! A member's leaf names its signature by `signature_digest`, and the
//! 4,732-byte signature field travels in the Commit's `signatures` field
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
//! the block"). The field holds a composite signature over the leaf's whole
//! §9.5.2 preimage under the actor's `#active` key (§9.5).
//!
//! Which leaf the signature verifies under (the committer's, or the
//! `UpdatePath` leaf of a key-position Commit) is the caller's, as
//! `crate::context::tree_key::in_group_arm` documents.

use scp_crypto::signature_field::ScpSignature;
use scp_event_log::leaf::{Event, MemberLeafError, ReceivedLeaf};

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, current_leaf_in_group};

/// Verifies `leaf`, a member's leaf a Commit carries, by `signature`, under
/// the tree-key arm at `committer`, the epoch and leaf whose key signs it.
///
/// `signature` is the field the Commit's `signatures` field holds for the
/// leaf. The function refuses a field the leaf does not name and runs the arm's standing
/// checks on the committer's leaf. The leaf map records a P-256
/// `active_key`, under which no composite signature verifies, so every leaf
/// that passes those checks is refused with
/// [`TreeKeyError::ActiveSignaturePending`] until the composite `#active`
/// key lands in the leaf map.
///
/// # Errors
///
/// [`TreeKeyError::NotActive`] for a `"#ctx"` leaf,
/// [`TreeKeyError::SignatureInvalid`] for a field whose SHA-256 is not the
/// leaf's `signature_digest`, the [`current_leaf_in_group`] errors, and
/// [`TreeKeyError::ActiveSignaturePending`].
pub fn verify_member_leaf_in_group(
    leaf: ReceivedLeaf,
    signature: &ScpSignature,
    maps: &LeafMaps,
    committer: HeldRef,
) -> Result<Event, TreeKeyError> {
    leaf.verify_member_leaf(signature, |actor, _preimage, _signature| {
        current_leaf_in_group(maps, committer, &actor.to_string())?;
        // Stub — see PQ-014: the composite signature over `_preimage` under
        // `SCP-ACTIVE-SIGNATURE-V1` verifies under the leaf's composite `#active` key,
        // which the leaf map does not record yet.
        Err(TreeKeyError::ActiveSignaturePending)
    })
    .map_err(|e| match e {
        MemberLeafError::ContextLeaf => TreeKeyError::NotActive,
        MemberLeafError::DigestMismatch => TreeKeyError::SignatureInvalid,
        MemberLeafError::Verify(e) => e,
    })
}

#[cfg(test)]
mod tests;
