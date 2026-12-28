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
use scp_did::SigningKeyId;
use scp_event_log::leaf::{Event, MemberLeafError, ReceivedLeaf};

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::crypto::canonical::SignedPreimage;

/// Verifies `leaf`, a member's leaf a Commit carries, by `signature`, under
/// the tree-key arm at `committer`, the epoch and leaf whose key signs it.
///
/// `signature` is the field the Commit's `signatures` field holds for the
/// leaf. The function refuses a field the leaf does not name, then runs
/// [`verify_in_group`]: the arm's standing checks on the committer's leaf,
/// and the composite signature over the leaf's whole §9.5.2 preimage under
/// the leaf map's `#active` key and `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
///
/// # Errors
///
/// [`TreeKeyError::NotActive`] for a `"#ctx"` leaf,
/// [`TreeKeyError::SignatureInvalid`] for a field whose SHA-256 is not the
/// leaf's `signature_digest`, and every [`verify_in_group`] error.
pub fn verify_member_leaf_in_group(
    leaf: ReceivedLeaf,
    signature: &ScpSignature,
    maps: &LeafMaps,
    committer: HeldRef,
) -> Result<Event, TreeKeyError> {
    leaf.verify_member_leaf(signature, |actor, preimage, signature| {
        verify_in_group(
            maps,
            committer,
            &actor.to_string(),
            SigningKeyId::Active,
            &SignedPreimage::from_preimage_bytes(preimage.to_vec()),
            signature,
        )
    })
    .map_err(|e| match e {
        MemberLeafError::ContextLeaf => TreeKeyError::NotActive,
        MemberLeafError::DigestMismatch => TreeKeyError::SignatureInvalid,
        MemberLeafError::Verify(e) => e,
    })
}

#[cfg(test)]
mod tests;
