//! The composite signer of the publishable key-destruction record
//! (`09-security-model.md` §9.5, §9.5.2, §9.15; PQ-014).
//!
//! The member signs the record's whole six-field `"SCP-KEY-DESTRUCTION-V1:"`
//! preimage under its `#active` key at `key_state_head` and
//! `SCP-ACTIVE-SIGNATURE-V1` through the command's
//! [`CompositeCommandSigner`]. A consumer verifies it with
//! `PublishableKeyDestructionAttestation::verify_log_anchored`.

use scp_protocol::context::ContextError;
use scp_protocol::context::memory_scope::{
    DestructionMethod, PlatformAttestation, PublishableKeyDestructionAttestation,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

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

/// Signs a key-destruction record under the member's composite `#active`
/// key, attaching the 4,732-byte signature field.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer fails; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_key_destruction(
    fields: KeyDestructionFields,
    signer: &CompositeCommandSigner,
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
    let preimage = record
        .signing_digest()
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    record.signature = signer.sign_bounded(&preimage).await?.as_bytes().to_vec();
    Ok(record)
}

#[cfg(test)]
mod tests;
