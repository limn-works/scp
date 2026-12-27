//! The broadcast envelope under the content arm (`09-security-model.md`
//! §9.7.1, "Content outside the group"; SCP-407 criterion 5).
//!
//! A subscriber is outside the authors' group, so it verifies the author's
//! P-256 signature over [`broadcast_envelope_digest`] against the author's
//! key state through [`verify_content_arm`].

use scp_did::Identifier;
use scp_kel::ResolvedState;

use super::broadcast::{BroadcastEnvelope, SigningPayloadFields, broadcast_envelope_digest};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::class_arm::{ClassArmError, ContentVerdict, WatchedKey, verify_content_arm};

/// Verifies `envelope`'s signature under the content arm, for `author`,
/// whose key state is `state`.
///
/// `watched` holds the keys the context's Commit history shows the author
/// attesting a leaf under, with their boundaries, and `reached_epoch` the
/// epoch under which the envelope reached the subscriber, both from the
/// subscriber's own evidence ([`verify_content_arm`]).
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when the envelope's
/// `author_did` is not `author`'s text form;
/// [`ClassArmError::PreimageUnencodable`] when the preimage cannot be
/// built; otherwise [`verify_content_arm`]'s errors.
pub fn verify_broadcast_envelope_content(
    envelope: &BroadcastEnvelope,
    author: &Identifier,
    state: &ResolvedState,
    watched: &[WatchedKey],
    reached_epoch: u64,
) -> Result<ContentVerdict, ClassArmError> {
    if envelope.author_did != author.to_string() {
        return Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch));
    }
    let digest = broadcast_envelope_digest(&SigningPayloadFields::of(envelope))
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_content_arm(
        author,
        state,
        watched,
        reached_epoch,
        &digest,
        &envelope.signature,
    )
}

#[cfg(test)]
mod tests;
