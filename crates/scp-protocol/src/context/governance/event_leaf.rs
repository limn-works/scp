//! A governance leaf signature, `"SCP-EVENT-V2:"`, carried in a Commit and
//! verified under the tree-key arm (`09-security-model.md` §9.7.1,
//! "Carried in a Commit"; SCP-407 criterion 5).
//!
//! Which leaf the signature verifies under (the committer's, or the
//! `UpdatePath` leaf of a key-position Commit) is the caller's, as
//! `crate::context::tree_key::in_group_arm` documents.

use scp_did::SigningKeyId;
use scp_event_log::leaf::{
    Event, LeafError, MemberLeafError, MemberLeafInputs, ReceivedLeaf, member_leaf_digest,
};

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::crypto::canonical::PreimageDigest;

/// The digest a member's `#active` key signs for the leaf `inputs`
/// describes.
///
/// # Errors
///
/// The [`member_leaf_digest`] errors.
pub fn member_leaf_signing_digest(inputs: &MemberLeafInputs) -> Result<PreimageDigest, LeafError> {
    member_leaf_digest(inputs).map(PreimageDigest::from_canonical_hash)
}

/// Verifies `leaf`, a member's leaf a Commit carries, under the tree-key
/// arm at `committer`, the epoch and leaf whose key signs it.
///
/// # Errors
///
/// [`TreeKeyError::NotActive`] for a `"#ctx"` leaf, and every
/// [`verify_in_group`] error.
pub fn verify_member_leaf_in_group(
    leaf: ReceivedLeaf,
    maps: &LeafMaps,
    committer: HeldRef,
) -> Result<Event, TreeKeyError> {
    leaf.verify_member_leaf(|actor, digest, signature| {
        verify_in_group(
            maps,
            committer,
            &actor.to_string(),
            SigningKeyId::Active,
            digest,
            signature,
        )
    })
    .map_err(|e| match e {
        MemberLeafError::ContextLeaf => TreeKeyError::NotActive,
        MemberLeafError::Verify(e) => e,
    })
}

#[cfg(test)]
mod tests;
