//! The P-256 signer of the publishable key-destruction record
//! (`09-security-model.md` §9.5.2, §9.15; SCP-407).
//!
//! The member signs the record's six-field `"SCP-KEY-DESTRUCTION-V1:"`
//! digest under its `#active` key at `key_state_head` through the command's
//! [`CommandSigner`]. A consumer verifies it with
//! `PublishableKeyDestructionAttestation::verify_log_anchored`.

use scp_protocol::context::ContextError;
use scp_protocol::context::memory_scope::{
    DestructionMethod, PlatformAttestation, PublishableKeyDestructionAttestation,
};

use crate::context::actor::signer::CommandSigner;

/// The fields of a key-destruction record a member signs (§9.5.2).
#[derive(Debug, Clone)]
pub struct KeyDestructionFields {
    /// The context whose keys were destroyed.
    pub context_id: String,
    /// The member's identifier, text form.
    pub member_did: String,
    /// Unix timestamp in seconds of the destruction.
    pub destroyed_at: u64,
    /// The member's key-state head the signature is anchored at.
    pub key_state_head: [u8; 32],
    /// The platform proof, when the platform produced one.
    pub platform_attestation: Option<PlatformAttestation>,
    /// The declared destruction method.
    pub method: DestructionMethod,
}

/// Signs a key-destruction record under the member's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_key_destruction_p256(
    fields: KeyDestructionFields,
    signer: &CommandSigner,
) -> Result<PublishableKeyDestructionAttestation, ContextError> {
    let mut record = PublishableKeyDestructionAttestation::new(
        fields.context_id,
        fields.member_did,
        fields.destroyed_at,
        fields.key_state_head,
        fields.platform_attestation,
        fields.method,
        Vec::new(),
    );
    let digest = record
        .signing_digest()
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    record.signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(record)
}

#[cfg(test)]
mod tests;
