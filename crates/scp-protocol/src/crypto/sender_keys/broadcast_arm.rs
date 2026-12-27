//! The broadcast arm: a broadcast envelope judged against its author's
//! `BroadcastEpochAdvance` steps.
//!
//! `09-security-model.md` §9.7.1, "The boundary in a broadcast context";
//! `05-contexts.md` §5.14.5 and §5.14.8; SCP-407 criterion 5.
//!
//! A subscriber belongs to no MLS group and reads no epoch, so the boundary
//! for a retired author key is the step `key_epoch` and the highest chunk
//! sequence the author's `BroadcastEpochAdvance` records, never a field of
//! the chunk. [`verify_broadcast_epoch_advance`] verifies an advance under
//! the attestation arm and yields the [`BroadcastStep`] it records, and
//! [`verify_broadcast_envelope`] orders a chunk under a retired key against
//! that step.

use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::{ChainView, ResolvedState};

use super::broadcast::{BroadcastEnvelope, SigningPayloadFields, broadcast_envelope_digest};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::{CanonicalError, CanonicalField, PreimageDigest};
use crate::crypto::class_arm::{
    ClassArmError, ContentInvalidCause, ContentVerdict, UnverifiedReason, current_active_verifies,
    held_key_verifying, same_identity, verify_attestation_arm,
};

/// The domain separator of the `BroadcastEpochAdvance` signature
/// (`09-security-model.md` §9.18.2).
const BROADCAST_EPOCH_ADVANCE_DOMAIN: &str = "SCP-BROADCAST-EPOCH-ADVANCE-V1:";

/// The fields of a `BroadcastEpochAdvance` its author's signature covers
/// (`05-contexts.md` §5.14.8). The signature covers no pushed entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastEpochAdvanceFields<'a> {
    /// The broadcast context.
    pub context_id: &'a str,
    /// The author's DID.
    pub author_did: &'a str,
    /// The new key epoch, the step.
    pub epoch: u64,
    /// The authors group's MLS epoch in which the author rotated.
    pub bound_epoch: u64,
    /// The author's highest chunk sequence under the previous key.
    pub last_sequence: u64,
}

/// The digest the author's `#active` P-256 key signs over an advance
/// (§5.14.8).
///
/// `SHA-256("SCP-BROADCAST-EPOCH-ADVANCE-V1:" ‖ BE32(len(context_id)) ‖
/// context_id ‖ BE32(len(author_did)) ‖ author_did ‖ BE64(epoch) ‖
/// BE64(bound_epoch) ‖ BE64(last_sequence))`.
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when a text field exceeds `u32::MAX`
/// bytes.
pub fn broadcast_epoch_advance_digest(
    fields: &BroadcastEpochAdvanceFields<'_>,
) -> Result<PreimageDigest, CanonicalError> {
    PreimageDigest::canonical(
        BROADCAST_EPOCH_ADVANCE_DOMAIN,
        &[
            CanonicalField::VarBytes(fields.context_id.as_bytes()),
            CanonicalField::VarBytes(fields.author_did.as_bytes()),
            CanonicalField::U64(fields.epoch),
            CanonicalField::U64(fields.bound_epoch),
            CanonicalField::U64(fields.last_sequence),
        ],
    )
}

/// The step a verified `BroadcastEpochAdvance` records for one author in one
/// context: the new key epoch and the author's highest chunk sequence under
/// the previous key.
///
/// Only [`verify_broadcast_epoch_advance`] constructs one, so a step is
/// always one the author signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastStep {
    context_id: String,
    author_did: String,
    epoch: u64,
    last_sequence: u64,
}

impl BroadcastStep {
    /// The step `key_epoch`: a chunk under the retired key must carry a lower
    /// one.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The author's highest chunk sequence under the previous key: a chunk
    /// under the retired key must carry this one or a lower one.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Whether `envelope` lies below this step: same context and author,
    /// `key_epoch` below the step, sequence at or below the recorded one.
    const fn admits(&self, envelope: &BroadcastEnvelope) -> bool {
        envelope.key_epoch < self.epoch && envelope.sequence <= self.last_sequence
    }

    fn covers(&self, envelope: &BroadcastEnvelope) -> bool {
        self.context_id == envelope.context_id && self.author_did == envelope.author_did
    }
}

/// Verifies a `BroadcastEpochAdvance` under the attestation arm (§5.14.8,
/// "in the attestation class of §9.7.1") and returns the step it records.
///
/// `state` is `author`'s resolved key state, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `author_did` is not
/// `author`'s text form; [`ClassArmError::PreimageUnencodable`] when the
/// preimage cannot be built; otherwise [`verify_attestation_arm`]'s errors.
pub fn verify_broadcast_epoch_advance(
    fields: &BroadcastEpochAdvanceFields<'_>,
    signature: &[u8; 64],
    author: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
) -> Result<BroadcastStep, ClassArmError> {
    if fields.author_did != author.to_string() {
        return Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch));
    }
    let digest =
        broadcast_epoch_advance_digest(fields).map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_attestation_arm(author, state, now, &digest, signature)?;
    Ok(BroadcastStep {
        context_id: fields.context_id.to_owned(),
        author_did: fields.author_did.to_owned(),
        epoch: fields.epoch,
        last_sequence: fields.last_sequence,
    })
}

/// An author key no longer `Current` whose chunks a subscriber may still
/// hold, as the subscriber's own evidence records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredAuthorKey {
    /// The key's SEC1 compressed bytes.
    pub key: [u8; 33],
    /// A `key_state_head` of the author's chain at which the key was the
    /// `Current` `#active` key.
    pub held_at: [u8; 32],
    /// The step of the author's `BroadcastEpochAdvance` that retired the
    /// key, when the subscriber holds that distribution.
    pub step: Option<BroadcastStep>,
}

/// Verifies `envelope`'s signature for `author`, whose key state is `state`,
/// under the broadcast arm.
///
/// A chunk under the author's current `#active` key is `Valid`. A chunk
/// under a key of `retired` is `Valid` only below that key's step: its
/// `key_epoch` below the step and its sequence at or below the recorded
/// one. A retired key with no step for this context and author, and a
/// signature no listed key verifies, give `Invalid{NoBoundary}`. A `state`
/// not fresh at `now` gives `Unverified{NoFreshKeyState}`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when the envelope's
/// `author_did` is not `author`'s text form or `state` is another
/// identity's; [`ClassArmError::PreimageUnencodable`] when the preimage
/// cannot be built; [`ClassArmError::KeyNotHeld`] when only retired keys
/// that were not `#active` at their `held_at` verify the signature;
/// [`ClassArmError::AfterBoundary`] for a chunk under a retired key that
/// lies at or above its step.
pub fn verify_broadcast_envelope(
    envelope: &BroadcastEnvelope,
    author: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    retired: &[RetiredAuthorKey],
) -> Result<ContentVerdict, ClassArmError> {
    if envelope.author_did != author.to_string() {
        return Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch));
    }
    same_identity(author, state)?;
    if !state.is_fresh(now) {
        return Ok(ContentVerdict::Unverified {
            reason: UnverifiedReason::NoFreshKeyState,
        });
    }
    let digest = broadcast_envelope_digest(&SigningPayloadFields::of(envelope))
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    if current_active_verifies(state.head_keys(), &digest, &envelope.signature) {
        return Ok(ContentVerdict::Valid);
    }
    let held = held_key_verifying(
        state,
        retired,
        |r| (&r.key, &r.held_at),
        &digest,
        &envelope.signature,
    )?;
    match held
        .and_then(|r| r.step.as_ref())
        .filter(|step| step.covers(envelope))
    {
        None => Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary,
        }),
        Some(step) if step.admits(envelope) => Ok(ContentVerdict::Valid),
        Some(_) => Err(ClassArmError::AfterBoundary),
    }
}

#[cfg(test)]
mod tests;
