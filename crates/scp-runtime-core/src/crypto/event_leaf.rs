//! The P-256 signer of a member's governance leaf, `"SCP-EVENT-V2:"`
//! (`09-security-model.md` §9.5.2 "Event"; SCP-407 criterion 5).
//!
//! The actor signs the leaf's §9.5.2 digest under its `#active` key through
//! the command's [`CommandSigner`]. A receiver verifies the leaf a Commit
//! carries with
//! `scp_protocol::context::governance::event_leaf::verify_member_leaf_in_group`.

use scp_event_log::leaf::{Event, MemberLeafInputs};
use scp_protocol::context::ContextError;
use scp_protocol::context::governance::event_leaf::member_leaf_signing_digest;

use crate::context::actor::signer::CommandSigner;

/// Signs the member leaf `inputs` describes under the actor's P-256
/// `#active` key and returns the leaf.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the leaf cannot be encoded or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_member_leaf_p256(
    inputs: MemberLeafInputs,
    signer: &CommandSigner,
) -> Result<Event, ContextError> {
    let digest = member_leaf_signing_digest(&inputs)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded_p256(&digest).await?;
    Event::member_leaf(inputs, signature).map_err(|e| ContextError::CryptoFailed(e.to_string()))
}

#[cfg(test)]
mod tests;
