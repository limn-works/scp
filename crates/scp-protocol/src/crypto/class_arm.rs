//! The class arms of `09-security-model.md` §9.7.1 over a resolved key state.
//!
//! The attestation arm, the log-anchored arm, and the content arm for
//! content outside a group (SCP-407 criteria 5, 6 and 11).
//!
//! Each arm reads the key from a [`ResolvedState`], which only the verdict
//! classifier constructs, through [`active_at`] and [`current_active`], and
//! verifies a §9.5.1 signature over a [`PreimageDigest`] with
//! [`verify_prehash_strict`]. No arm takes a resolver: the caller resolves
//! the signer first and hands the state in. Each arm checks that state's
//! freshness against `now` itself (§9.7.1, "four arms"; §9.18.7
//! `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS`).
//!
//! - Attestation (§9.7.1, "reads the `Current` key of the named role at the
//!   latest state-carrying event"): [`verify_attestation_arm`].
//! - Log-anchored ("replays the chain to the position the artifact's
//!   `key_state_head` names"; a `Compromised{from: N}` key only with a
//!   first-seen record): [`verify_log_anchored_arm`].
//! - Content outside the group (§9.7.1, "Content outside the group" and
//!   "No boundary here"): [`verify_content_arm`].

use scp_crypto::p256::{P256PublicKey, verify_prehash_lenient, verify_prehash_strict};
use std::time::SystemTime;

use scp_did::{EntryRole, Identifier, KeyCondition, KeyEntry};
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
    /// The epoch of the Commit that recorded the key's retirement here;
    /// `None` when the history recorded none, which leaves content outside
    /// the group under the key `Invalid{NoBoundary}`.
    pub boundary: Option<u64>,
}

/// Whether the verifier holds a first-seen record for a log-anchored
/// artifact, from before the key's compromise position (§9.7.1).
///
/// Only the code that reads a first-seen record may construct the value that
/// admits a `Compromised` key, so outside this module there is only
/// [`FirstSeen::NOT_RECORDED`]. The member-client first-seen reader is story
/// RCTX-032; until it lands the admitting value exists for this module's
/// tests alone:
///
/// ```compile_fail,E0451
/// use scp_protocol::crypto::class_arm::FirstSeen;
/// let _ = FirstSeen { recorded_before_compromise: true };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstSeen {
    recorded_before_compromise: bool,
}

impl FirstSeen {
    /// The verifier holds no first-seen record for the artifact.
    pub const NOT_RECORDED: Self = Self {
        recorded_before_compromise: false,
    };

    /// The verifier first saw the artifact before the compromise position.
    #[cfg(test)]
    pub(crate) const fn recorded_before_compromise() -> Self {
        Self {
            recorded_before_compromise: true,
        }
    }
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
    /// The key state was resolved longer ago than
    /// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` (§9.18.7) before the
    /// verification, so it can list as `Current` a key a later event dropped.
    #[error("the signer's key state is not fresh")]
    StaleKeyState,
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

/// [`ClassArmError::StaleKeyState`] unless `state` is fresh at `now`.
fn fresh(state: &ResolvedState, now: SystemTime) -> Result<(), ClassArmError> {
    if state.is_fresh(now) {
        Ok(())
    } else {
        Err(ClassArmError::StaleKeyState)
    }
}

/// The attestation arm: the signature verifies under the `Current` `#active`
/// key at the head of `state`, which must be `signer`'s and fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] when `state` is another identity's or lists no
/// single P-256 `#active` key; [`ClassArmError::StaleKeyState`] when
/// `state` is not fresh at `now`; [`ClassArmError::SignatureInvalid`] when
/// the signature does not verify under the key.
pub fn verify_attestation_arm(
    signer: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<(), ClassArmError> {
    let key = current_active(state, signer)?;
    fresh(state, now)?;
    if verifies(&key, digest, signature) {
        Ok(())
    } else {
        Err(ClassArmError::SignatureInvalid)
    }
}

/// The attestation arm for a JOSE ES256 signature (`09-security-model.md`
/// §9.5, "UCAN signing"): the signature verifies under the `Current`
/// `#active` key at the head of `state` over `digest`, the SHA-256 of the
/// JWS signing input. The low-`s` rule binds no JOSE ES256 signature on a
/// UCAN an outside party issued (§9.5), so a high `s` verifies.
///
/// # Errors
///
/// As [`verify_attestation_arm`].
pub(crate) fn verify_attestation_arm_es256(
    signer: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    digest: &PreimageDigest,
    signature: &[u8],
) -> Result<(), ClassArmError> {
    let key = current_active(state, signer)?;
    fresh(state, now)?;
    verify_prehash_lenient(&key, digest.as_bytes(), signature)
        .map_err(|_| ClassArmError::SignatureInvalid)
}

/// The log-anchored arm: the signature verifies under the `#active` key
/// `Current` at the event of `signer`'s chain that `key_state_head` names.
///
/// # Errors
///
/// [`ClassArmError::Key`] for another identity's state or a head off the
/// chain (`HeadNotOnChain`, the spec's `NotOnChain`);
/// [`ClassArmError::StaleKeyState`] when `state` is not fresh at `now`;
/// [`ClassArmError::CompromisedWithoutFirstSeen`] when the chain lists the
/// key `Compromised` and `first_seen` is [`FirstSeen::NOT_RECORDED`];
/// [`ClassArmError::SignatureInvalid`] when the signature does not verify.
pub fn verify_log_anchored_arm(
    signer: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    key_state_head: &[u8; 32],
    first_seen: FirstSeen,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<(), ClassArmError> {
    let anchored = active_at(state, signer, key_state_head)?;
    fresh(state, now)?;
    let key = match anchored {
        AnchoredKey::Uncompromised(key) => key,
        AnchoredKey::Compromised { key, .. } if first_seen.recorded_before_compromise => key,
        AnchoredKey::Compromised { from, .. } => {
            return Err(ClassArmError::CompromisedWithoutFirstSeen { from });
        }
    };
    if verifies(&key, digest, signature) {
        Ok(())
    } else {
        Err(ClassArmError::SignatureInvalid)
    }
}

/// Whether a `Current` `#active` entry of `keys` verifies the signature.
///
/// A list with no such entry verifies nothing, so a head that lists no
/// current key sends the caller on to its other keys instead of failing.
pub(crate) fn current_active_verifies(
    keys: &[KeyEntry],
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> bool {
    keys.iter()
        .filter(|entry| entry.role == EntryRole::Active && entry.condition == KeyCondition::Current)
        .any(|entry| {
            P256PublicKey::from_sec1(&entry.key).is_ok_and(|key| verifies(&key, digest, signature))
        })
}

/// The first of `candidates` whose key verifies the signature and is the
/// `Current` `#active` key of the state's chain at the position it names,
/// as it was when the caller's evidence verified it there. `place` reads a
/// candidate's key and position.
///
/// A candidate that verifies but fails that check, its position off the
/// chain included, is skipped.
///
/// # Errors
///
/// [`ClassArmError::KeyNotHeld`] when some candidate's key verifies the
/// signature and none of those passes the check.
pub(crate) fn held_key_verifying<'a, T>(
    state: &ResolvedState,
    candidates: &'a [T],
    place: impl Fn(&T) -> (&[u8; 33], &[u8; 32]),
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<Option<&'a T>, ClassArmError> {
    let mut verified_unheld = false;
    for candidate in candidates {
        let (key_bytes, position) = place(candidate);
        let Ok(key) = P256PublicKey::from_sec1(key_bytes) else {
            continue;
        };
        if !verifies(&key, digest, signature) {
            continue;
        }
        let held = state.keys_at(position).is_ok_and(|keys| {
            keys.iter().any(|entry| {
                entry.key == *key_bytes
                    && entry.role == EntryRole::Active
                    && entry.condition == KeyCondition::Current
            })
        });
        if held {
            return Ok(Some(candidate));
        }
        verified_unheld = true;
    }
    if verified_unheld {
        Err(ClassArmError::KeyNotHeld)
    } else {
        Ok(None)
    }
}

/// [`ClassArmError::Key`] (`IdentityMismatch`) unless `state` is `signer`'s.
pub(crate) fn same_identity(
    signer: &Identifier,
    state: &ResolvedState,
) -> Result<(), ClassArmError> {
    if state.identifier() == signer {
        Ok(())
    } else {
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    }
}

/// The content arm for content outside the group (§9.7.1, "Content outside
/// the group").
///
/// The signer's current `#active` key first; then each key the context's
/// Commit history shows the signer attesting a leaf under, with its boundary
/// there. Content no such key verifies, and content under a watched key the
/// history recorded no boundary for, is `Invalid{NoBoundary}`: content
/// outside the group carries no epoch, so the history's silence about a
/// key's retirement says nothing about when the content was signed. A
/// broadcast envelope is judged by
/// [`verify_broadcast_envelope`](crate::crypto::sender_keys::broadcast_arm::verify_broadcast_envelope),
/// never here.
///
/// `reached_epoch` is the epoch under which the content reached the party,
/// which the caller reads from its own evidence and never from a field the
/// signer wrote. A `state` that is not fresh at `now` gives
/// `Unverified{NoFreshKeyState}`. It never returns `ResolutionInconclusive`
/// or `NoPreforkBasis`: those are verdicts of the resolution, which the
/// caller reaches before it holds a `ResolvedState`.
///
/// # Errors
///
/// [`ClassArmError::Key`] for another identity's state;
/// [`ClassArmError::KeyNotHeld`] when only watched keys that are not
/// `#active` at their positions verify the signature;
/// [`ClassArmError::AfterBoundary`] for content under a retired key that
/// reached the party at or after its boundary.
pub fn verify_content_arm(
    signer: &Identifier,
    state: &ResolvedState,
    now: SystemTime,
    watched: &[WatchedKey],
    reached_epoch: u64,
    digest: &PreimageDigest,
    signature: &[u8; 64],
) -> Result<ContentVerdict, ClassArmError> {
    same_identity(signer, state)?;
    if !state.is_fresh(now) {
        return Ok(ContentVerdict::Unverified {
            reason: UnverifiedReason::NoFreshKeyState,
        });
    }
    if current_active_verifies(state.head_keys(), digest, signature) {
        return Ok(ContentVerdict::Valid);
    }
    let no_boundary = ContentVerdict::Invalid {
        cause: ContentInvalidCause::NoBoundary,
    };
    match held_key_verifying(
        state,
        watched,
        |w| (&w.key, &w.attested_at),
        digest,
        signature,
    )? {
        None | Some(WatchedKey { boundary: None, .. }) => Ok(no_boundary),
        Some(WatchedKey {
            boundary: Some(boundary),
            ..
        }) if reached_epoch < *boundary => Ok(ContentVerdict::Valid),
        Some(_) => Err(ClassArmError::AfterBoundary),
    }
}

/// What the content arm reads for one signer.
///
/// The signer, its resolved key state, the verification instant, the keys
/// the context's Commit history watches for it, and the epoch under which
/// the content reached the party.
///
/// A family verifier for content outside the group takes one, so each such
/// verifier passes the same five inputs to [`verify_content_arm`].
#[derive(Clone, Copy)]
pub struct ContentKeyState<'a> {
    /// The identity the content names as its signer.
    pub signer: &'a Identifier,
    /// The signer's resolved key state.
    pub state: &'a ResolvedState,
    /// The verification instant, against which `state`'s freshness is read.
    pub now: SystemTime,
    /// The keys the context's Commit history shows `signer` attesting a leaf
    /// under, with their boundaries.
    pub watched: &'a [WatchedKey],
    /// The epoch under which the content reached the party, read from the
    /// party's own evidence.
    pub reached_epoch: u64,
}

impl ContentKeyState<'_> {
    /// [`verify_content_arm`] over these inputs.
    ///
    /// # Errors
    ///
    /// As [`verify_content_arm`].
    pub fn verify(
        &self,
        digest: &PreimageDigest,
        signature: &[u8; 64],
    ) -> Result<ContentVerdict, ClassArmError> {
        verify_content_arm(
            self.signer,
            self.state,
            self.now,
            self.watched,
            self.reached_epoch,
            digest,
            signature,
        )
    }
}

#[cfg(test)]
mod tests;
