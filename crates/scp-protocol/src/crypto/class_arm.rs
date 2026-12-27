//! The class arms of `09-security-model.md` §9.7.1 over a resolved key state.
//!
//! The attestation arm, the log-anchored arm, and the content arm for
//! content outside a group (SCP-407 criteria 5, 6 and 11).
//!
//! Each arm reads the key from a [`ResolvedState`], which only the verdict
//! classifier constructs, through [`active_at`] and [`current_active`], and
//! verifies a §9.5.1 signature over a [`PreimageDigest`] with
//! [`verify_prehash_strict`]. No arm takes a resolver: the caller resolves
//! the signer first and hands the state in.
//!
//! - Attestation (§9.7.1, "reads the `Current` key of the named role at the
//!   latest state-carrying event"): [`verify_attestation_arm`].
//! - Log-anchored ("replays the chain to the position the artifact's
//!   `key_state_head` names"; a `Compromised{from: N}` key only with a
//!   first-seen record): [`verify_log_anchored_arm`].
//! - Content outside the group (§9.7.1, "Content outside the group" and
//!   "No boundary here"): [`verify_content_arm`].

use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_did::{EntryRole, Identifier, KeyCondition};
use scp_kel::{ChainView, InconclusiveCause, ResolvedState};

use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, active_at, current_active};
use crate::crypto::canonical::PreimageDigest;

/// The result of content verification (§9.7.1, "Content verification returns
/// `ContentVerdict`"). The names are name-bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentVerdict {
    /// The content verifies under a key the context's evidence admits.
    Valid,
    /// The verifier cannot test the content yet.
    Unverified {
        /// Why.
        reason: UnverifiedReason,
    },
    /// The content is invalid in this context.
    Invalid {
        /// Why.
        cause: ContentInvalidCause,
    },
}

/// Why content is `Invalid` in a context (§9.7.1; §9.7.4.2 R7;
/// `03-identity.md` §3.2.1 step 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentInvalidCause {
    /// No pre-fork basis admits the content (§9.7.4.2 R7).
    NoPreforkBasis,
    /// The context holds no boundary for the key (§9.7.1, "No boundary
    /// here").
    NoBoundary,
}

/// Why content is `Unverified` (§9.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnverifiedReason {
    /// The verifier has resolved no key state fresh enough to test it.
    NoFreshKeyState,
    /// The resolution returned `Inconclusive`.
    ResolutionInconclusive {
        /// The resolution's cause.
        cause: InconclusiveCause,
    },
}

/// A key a context's Commit history shows the identity attesting a leaf
/// under, and the boundary that history recorded for it, if any.
///
/// The caller reads these from its context's Commit history (§9.7.1, "No
/// boundary here"): `attested_at` is the `key_state_head` of the leaf
/// attestation that verified under `key`, and `boundary` the epoch of the
/// Commit that recorded the key's retirement in this context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchedKey {
    /// The key's SEC1 compressed bytes.
    pub key: [u8; 33],
    /// The `key_state_head` of the attestation the history verified under
    /// the key.
    pub attested_at: [u8; 32],
    /// The epoch of the Commit that recorded the key's retirement here.
    pub boundary: Option<u64>,
}

/// Whether the verifier holds a first-seen record for a log-anchored
/// artifact, from before the key's compromise position (§9.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstSeen {
    /// The verifier holds no first-seen record for the artifact.
    NotRecorded,
    /// The verifier first saw the artifact before the compromise position.
    RecordedBeforeCompromise,
}

/// Why a signature is rejected under its class arm. No variant carries
/// bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClassArmError {
    /// The signer's key could not be read from the key state.
    #[error("the signer's key cannot be read: {0}")]
    Key(#[from] AnchoredKeyError),
    /// The key a watched-key record names is not the `Current` `#active` key
    /// of the signer's chain at the position the record names.
    #[error("the watched key is not the signer's #active key at its position")]
    KeyNotHeld,
    /// The signature does not verify under the key the arm reads.
    #[error("the signature does not verify under the class arm's key")]
    SignatureInvalid,
    /// The key is listed `Compromised` and the verifier holds no first-seen
    /// record for the artifact.
    #[error("the key is compromised from position {from} and no first-seen record admits it")]
    CompromisedWithoutFirstSeen {
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// The content is signed under a retired key and reached the party at or
    /// after that key's boundary in the context.
    #[error("the content reached the party at or after the retired key's boundary")]
    AfterBoundary,
    /// The signed structure's §9.5.2 preimage cannot be built.
    #[error("the signed structure's preimage cannot be built")]
    PreimageUnencodable,
}

fn verifies(key: &P256PublicKey, digest: &PreimageDigest, signature: &[u8; 64]) -> bool {
    verify_prehash_strict(key, digest.as_bytes(), signature).is_ok()
}

/// The attestation arm: the signature verifies under the `Current` `#active`
/// key at the head of `state`, which must be `signer`'s.
///
/// # Errors
///
/// [`ClassArmError::Key`] when `state` is another identity's or lists no
/// single P-256 `#active` key; [`ClassArmError::SignatureInvalid`] when the
/// signature does not verify under it.
pub fn verify_attestation_arm(
    signer: &Identifier,
    state: &ResolvedState,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<(), ClassArmError> {
    let key = current_active(state, signer)?;
    if verifies(&key, digest, signature) {
        Ok(())
    } else {
        Err(ClassArmError::SignatureInvalid)
    }
}

/// The log-anchored arm: the signature verifies under the `#active` key
/// `Current` at the event of `signer`'s chain that `key_state_head` names.
///
/// # Errors
///
/// [`ClassArmError::Key`] for another identity's state or a head off the
/// chain (`HeadNotOnChain`, the spec's `NotOnChain`);
/// [`ClassArmError::CompromisedWithoutFirstSeen`] when the chain lists the
/// key `Compromised` and `first_seen` is [`FirstSeen::NotRecorded`];
/// [`ClassArmError::SignatureInvalid`] when the signature does not verify.
pub fn verify_log_anchored_arm(
    signer: &Identifier,
    state: &ResolvedState,
    key_state_head: &[u8; 32],
    first_seen: FirstSeen,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<(), ClassArmError> {
    let key = match active_at(state, signer, key_state_head)? {
        AnchoredKey::Uncompromised(key) => key,
        AnchoredKey::Compromised { key, from } => match first_seen {
            FirstSeen::RecordedBeforeCompromise => key,
            FirstSeen::NotRecorded => {
                return Err(ClassArmError::CompromisedWithoutFirstSeen { from });
            }
        },
    };
    if verifies(&key, digest, signature) {
        Ok(())
    } else {
        Err(ClassArmError::SignatureInvalid)
    }
}

/// The watched key of `watched` whose key verifies the signature, checked to
/// be the `Current` `#active` key of the state's chain at the position it
/// names, as it was when the history verified a leaf attestation under it.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`HeadNotOnChain`) or [`ClassArmError::KeyNotHeld`]
/// for the first watched key that verifies but is not on the chain as
/// `#active` at its position.
pub(crate) fn watched_key_verifying<'a>(
    state: &ResolvedState,
    watched: &'a [WatchedKey],
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<Option<&'a WatchedKey>, ClassArmError> {
    for candidate in watched {
        let Ok(key) = P256PublicKey::from_sec1(&candidate.key) else {
            continue;
        };
        if !verifies(&key, digest, signature) {
            continue;
        }
        let keys = state
            .keys_at(&candidate.attested_at)
            .map_err(|_| AnchoredKeyError::HeadNotOnChain)?;
        if keys.iter().any(|entry| {
            entry.key == candidate.key
                && entry.role == EntryRole::Active
                && entry.condition == KeyCondition::Current
        }) {
            return Ok(Some(candidate));
        }
        return Err(ClassArmError::KeyNotHeld);
    }
    Ok(None)
}

/// The content arm for content outside the group (§9.7.1, "Content outside
/// the group").
///
/// The signer's current `#active` key first; then each key the context's
/// Commit history shows the signer attesting a leaf under, with its boundary
/// there; content no such key verifies is `Invalid{NoBoundary}`.
///
/// `reached_epoch` is the epoch under which the content reached the party,
/// which the caller reads from its own evidence and never from a field the
/// signer wrote. It never returns `Unverified` or `NoPreforkBasis`: those are
/// verdicts of the resolution, which the caller reaches before it holds a
/// `ResolvedState`.
///
/// # Errors
///
/// [`ClassArmError::Key`] for another identity's state or a watched key's
/// position off the chain; [`ClassArmError::KeyNotHeld`] for a watched key
/// that is not `#active` at its position; [`ClassArmError::AfterBoundary`]
/// for content under a retired key that reached the party at or after its
/// boundary.
pub fn verify_content_arm(
    signer: &Identifier,
    state: &ResolvedState,
    watched: &[WatchedKey],
    reached_epoch: u64,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<ContentVerdict, ClassArmError> {
    let current = current_active(state, signer)?;
    if verifies(&current, digest, signature) {
        return Ok(ContentVerdict::Valid);
    }
    match watched_key_verifying(state, watched, digest, signature)? {
        None => Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary,
        }),
        Some(WatchedKey { boundary: None, .. }) => Ok(ContentVerdict::Valid),
        Some(WatchedKey {
            boundary: Some(boundary),
            ..
        }) if reached_epoch < *boundary => Ok(ContentVerdict::Valid),
        Some(_) => Err(ClassArmError::AfterBoundary),
    }
}

#[cfg(test)]
mod tests;
