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
//! the step of the advance at that key's rotation.
//!
//! An author publishes advances on blocks and content-key rotations as well,
//! so a step alone names no retired key. The advance at an identity-key
//! rotation carries `drop_event`, the digest of the author's key event that
//! dropped the retired `#active` key (`05-contexts.md` §5.14.8), and the arm
//! pairs a retired key only with a step whose `drop_event` the author's
//! resolved chain shows dropping that key. No caller pairs a key with a
//! step.

use std::time::SystemTime;

use scp_did::{EntryRole, Identifier, KeyCondition};
use scp_kel::{ChainView, ResolvedState};

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::ScpSignature;

use super::broadcast::{SigningPayloadFields, broadcast_envelope_preimage};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::{CanonicalError, CanonicalField, SignedPreimage};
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
    /// The §9.5.1 preimage digest of the author's key event that dropped the
    /// retired `#active` key this advance records, or `None` on an advance
    /// that records no identity-key rotation (a block's, a content-key
    /// rotation's).
    pub drop_event: Option<&'a [u8; 32]>,
}

/// The preimage the author's `#active` composite key signs whole over an
/// advance (§5.14.8; `09-security-model.md` §9.5, §9.5.2).
///
/// `"SCP-BROADCAST-EPOCH-ADVANCE-V1:" ‖ BE32(len(context_id)) ‖ context_id ‖
/// BE32(len(author_did)) ‖ author_did ‖ BE64(epoch) ‖ BE64(bound_epoch) ‖
/// BE64(last_sequence) ‖ drop_event`, where an absent `drop_event` is the 32
/// bytes `SHA-256(0x00)` bare (§9.5.1).
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when a text field exceeds `u32::MAX`
/// bytes.
pub fn broadcast_epoch_advance_digest(
    fields: &BroadcastEpochAdvanceFields<'_>,
) -> Result<SignedPreimage, CanonicalError> {
    SignedPreimage::canonical(
        BROADCAST_EPOCH_ADVANCE_DOMAIN,
        &[
            CanonicalField::VarBytes(fields.context_id.as_bytes()),
            CanonicalField::VarBytes(fields.author_did.as_bytes()),
            CanonicalField::U64(fields.epoch),
            CanonicalField::U64(fields.bound_epoch),
            CanonicalField::U64(fields.last_sequence),
            CanonicalField::optional_fixed32(fields.drop_event),
        ],
    )
}

/// The step a verified `BroadcastEpochAdvance` records for one author in one
/// context.
///
/// The new key epoch, the author's highest chunk sequence under the previous
/// key, and the key event that dropped the retired `#active` key when the
/// advance records an identity-key rotation.
///
/// Only [`verify_broadcast_epoch_advance`] constructs one, so a step is
/// always one the author signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastStep {
    context_id: String,
    author_did: String,
    epoch: u64,
    last_sequence: u64,
    drop_event: Option<[u8; 32]>,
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
    const fn admits(&self, envelope: &SigningPayloadFields<'_>) -> bool {
        envelope.key_epoch < self.epoch && envelope.sequence <= self.last_sequence
    }

    fn covers(&self, envelope: &SigningPayloadFields<'_>) -> bool {
        self.context_id == envelope.context_id && self.author_did == envelope.author_did
    }

    /// Whether this step is the one at `key`'s rotation: it names a drop
    /// event, that event is the state-carrying event of `state`'s chain that
    /// drops `key` from `Current` ([`ChainView::drops_at`]), and its key list
    /// names `key` as an `#active` key. An event that carries no key list,
    /// such as a `CommitmentRollover`, whose position's snapshot still lists
    /// the dropped key, drops nothing, so an advance naming it records no
    /// step for `key` (`09-security-model.md` §9.7.1).
    fn retires(&self, key: &CompositePublicKey, state: &ResolvedState) -> bool {
        let key_id = *key.key_id().as_bytes();
        self.drop_event
            .filter(|event| state.drops_at(event, &key_id))
            .and_then(|event| state.keys_at(&event).ok())
            .is_some_and(|keys| {
                keys.iter().any(|entry| {
                    entry.key_id == key_id
                        && entry.role == EntryRole::Active
                        && entry.condition != KeyCondition::Current
                })
            })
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
    signature: &ScpSignature,
    author: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
) -> Result<BroadcastStep, ClassArmError> {
    if fields.author_did != author.to_string() {
        return Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch));
    }
    let preimage =
        broadcast_epoch_advance_digest(fields).map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_attestation_arm(author, state, now, &preimage, signature)?;
    Ok(BroadcastStep {
        context_id: fields.context_id.to_owned(),
        author_did: fields.author_did.to_owned(),
        epoch: fields.epoch,
        last_sequence: fields.last_sequence,
        drop_event: fields.drop_event.copied(),
    })
}

/// An author key no longer `Current` whose chunks a subscriber may still
/// hold, as the subscriber's own evidence records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredAuthorKey {
    /// The composite key.
    pub key: CompositePublicKey,
    /// A `key_state_head` of the author's chain at which the key was the
    /// `Current` `#active` key.
    pub held_at: [u8; 32],
}

/// Verifies `signature`, the author's `#active` composite signature over the
/// envelope's signed fields `envelope`, for `author`, whose key state is
/// `state`, under the broadcast arm.
///
/// It has no production caller: the production envelope carries main's
/// `Ed25519` signature, which [`open_broadcast`](super::open_broadcast)
/// verifies, until SCP-406 moves its call sites. No wire struct carries
/// `signature`.
///
/// A chunk under the author's current `#active` key is `Valid`. A chunk
/// under a key of `retired` is judged against the steps of `steps` at that
/// key's rotation: those for this context and author whose drop event
/// `state`'s chain shows dropping the key. It is `Valid` only when it lies
/// below every such step, its `key_epoch` below the step and its sequence
/// at or below the recorded one. A retired key with no such step, and a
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
/// lies at or above a step at its rotation.
pub fn verify_broadcast_envelope(
    envelope: &SigningPayloadFields<'_>,
    signature: &ScpSignature,
    author: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    retired: &[RetiredAuthorKey],
    steps: &[BroadcastStep],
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
    let preimage =
        broadcast_envelope_preimage(envelope).map_err(|_| ClassArmError::PreimageUnencodable)?;
    if current_active_verifies(state.head_keys(), &preimage, signature) {
        return Ok(ContentVerdict::Valid);
    }
    let held = held_key_verifying(
        state,
        retired,
        |r| (&r.key, &r.held_at),
        &preimage,
        signature,
    )?;
    let no_boundary = Ok(ContentVerdict::Invalid {
        cause: ContentInvalidCause::NoBoundary,
    });
    let Some(held) = held else {
        return no_boundary;
    };
    let mut at_rotation = steps
        .iter()
        .filter(|step| step.covers(envelope) && step.retires(&held.key, state))
        .peekable();
    if at_rotation.peek().is_none() {
        return no_boundary;
    }
    // Two advances naming one drop event that record different steps are
    // the author's to reconcile; the chunk must lie below each of them.
    if at_rotation.all(|step| step.admits(envelope)) {
        Ok(ContentVerdict::Valid)
    } else {
        Err(ClassArmError::AfterBoundary)
    }
}

#[cfg(test)]
mod tests;
