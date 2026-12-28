//! Governance proposals and votes signed by the member's own MLS leaf key
//! (`05-contexts.md` §5.9.1; `09-security-model.md` §9.5.2; SCP-407
//! criterion 5).
//!
//! The leaf key is the group's own `signature_key`; its seed never leaves
//! this crate. It signs the record's whole §9.5.1 preimage under
//! `SCP-LEAF-SIGNATURE-V1` (`09-security-model.md` §9.5). A receiver
//! verifies the record with `scp_protocol::context::governance::in_group`.

use scp_protocol::context::ChildParams;
use scp_protocol::context::governance::wire::{
    LeafSignature, ProposalPreimage, ProposalRecord, VotePreimage, VoteRecord,
};
use scp_protocol::context::tree_key::TreeKeyError;

use crate::error::MlsError;
use crate::group::ScpMlsGroup;

/// Signs `preimage` under the group's own leaf key and returns the vote
/// record.
///
/// # Errors
///
/// [`MlsError::TreeKey`] with [`TreeKeyError::LeafKeyHashMismatch`] when
/// `preimage.leaf_key_hash` does not name the group's own leaf key;
/// [`MlsError::TreeKey`] with [`TreeKeyError::PreimageUnencodable`] when the
/// preimage cannot be encoded; the [`ScpMlsGroup::sign_leaf_record`] errors.
pub fn sign_leaf_vote(
    group: &ScpMlsGroup,
    preimage: &VotePreimage<'_>,
) -> Result<VoteRecord, MlsError> {
    require_own_leaf(group, preimage.leaf_key_hash)?;
    let signed = preimage
        .signed_preimage()
        .map_err(|_| MlsError::TreeKey(TreeKeyError::PreimageUnencodable))?;
    Ok(VoteRecord {
        voter_did: *preimage.voter_did,
        vote: preimage.vote,
        leaf_key_hash: *preimage.leaf_key_hash,
        expires_epoch: preimage.expires_epoch,
        signature: leaf_signature(group, &signed)?,
    })
}

/// Signs `preimage` under the group's own leaf key and returns the proposal
/// record, carrying `child_params` for a `CreateChildContext` action.
///
/// # Errors
///
/// As [`sign_leaf_vote`].
pub fn sign_leaf_proposal(
    group: &ScpMlsGroup,
    preimage: &ProposalPreimage<'_>,
    child_params: Option<ChildParams>,
) -> Result<ProposalRecord, MlsError> {
    require_own_leaf(group, preimage.leaf_key_hash)?;
    let signed = preimage
        .signed_preimage()
        .map_err(|_| MlsError::TreeKey(TreeKeyError::PreimageUnencodable))?;
    Ok(ProposalRecord {
        proposer_did: *preimage.proposer_did,
        action: preimage.action.clone(),
        anchor_seq: preimage.anchor_seq,
        expires_epoch: preimage.expires_epoch,
        leaf_key_hash: *preimage.leaf_key_hash,
        signature: leaf_signature(group, &signed)?,
        child_params,
    })
}

/// The group's leaf-key signature over `preimage`, as a record carries it.
fn leaf_signature(
    group: &ScpMlsGroup,
    preimage: &scp_protocol::context::governance::wire::LeafPreimage,
) -> Result<LeafSignature, MlsError> {
    let signature = group.sign_leaf_record(preimage)?;
    // A composite signature is at most 4,730 bytes, the bound the record
    // type holds, so this refusal is never reached.
    LeafSignature::try_from(signature).map_err(|_| {
        MlsError::LeafRecordSigning(scp_crypto::composite::CompositeError::SigningFailed)
    })
}

fn require_own_leaf(group: &ScpMlsGroup, named: &[u8; 32]) -> Result<(), MlsError> {
    if group.own_leaf_key_hash()? == *named {
        Ok(())
    } else {
        Err(MlsError::TreeKey(TreeKeyError::LeafKeyHashMismatch))
    }
}

#[cfg(test)]
mod tests;
