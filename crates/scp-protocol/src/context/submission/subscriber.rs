//! A broadcast subscriber's submission envelope (`05-contexts.md` §5.16.5
//! "Submission").
//!
//! ```text
//! subscriber_digest   = SHA-256("SCP-SUBSCRIBER-SUBMIT-V1:" ‖ genesis_hash ‖ sender (32)
//!                               ‖ key_state_head (32) ‖ ad (99) ‖ SHA-256(payload))
//! subscriber_envelope = ad (99) ‖ key_state_head (32) ‖ signature (64)
//!                       ‖ BE32(len(payload)) ‖ payload
//! ```
//!
//! A subscriber's `#active` key signs `subscriber_digest`. A member verifies
//! a subscriber item in its chain as log-anchored evidence at
//! `key_state_head` (`09-security-model.md` §9.7.1), which
//! [`Submission::check`] does for the subscriber role, with the header
//! comparison in the same call. A running context's live acceptance, which
//! also needs the key `Current` at that context's latest adopted state for
//! the subscriber, is RCTX-023's.

use std::time::SystemTime;

use scp_crypto::p256::{P256Error, P256PublicKey, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::{
    AdKind, FirstSeen, HeldGenesis, SUBMIT_AD_LEN, Submission, SubmissionError, SubmissionField,
    SubmissionKind, SubmitAd, SubmitAdFields, read_var,
};
use crate::bytes::{Reader, put_var};
use crate::crypto::anchored_key::{
    AnchoredKey, AnchoredKeyError, FreshState, active_at, current_active,
};

/// The domain separator of `subscriber_digest`.
pub const SUBSCRIBER_SUBMIT_TAG: &[u8; 25] = b"SCP-SUBSCRIBER-SUBMIT-V1:";

/// A subscriber's envelope, carried in a subscriber submission's `mls`.
///
/// Its fields are readable and not writable outside the submission module:
/// an envelope comes from [`SubscriberEnvelope::decode`] or from
/// [`UnsignedSubscriberEnvelope::signed`], which verifies its signature. A
/// literal does not compile:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::{SubmitAd, SubscriberEnvelope};
/// fn forge(ad: SubmitAd) -> SubscriberEnvelope {
///     SubscriberEnvelope { ad, key_state_head: [0; 32], signature: [0; 64], payload: Vec::new() }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::{SubmissionError, SubscriberEnvelope};
/// fn read(bytes: &[u8]) -> Result<SubscriberEnvelope, SubmissionError> {
///     SubscriberEnvelope::decode(bytes)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubscriberEnvelope {
    /// The submission's header.
    pub(super) ad: SubmitAd,
    /// The preimage digest of the subscriber's key-event log event whose
    /// `#active` key signs.
    pub(super) key_state_head: [u8; 32],
    /// The signature over `subscriber_digest`.
    pub(super) signature: [u8; SIGNATURE_LEN],
    /// The submitted content.
    pub(super) payload: Vec<u8>,
}

/// Why a subscriber envelope's signature does not verify as log-anchored
/// evidence.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubscriberSignatureError {
    /// The signer's key could not be read at `key_state_head`.
    #[error("subscriber key: {0}")]
    Key(#[from] AnchoredKeyError),
    /// The signature does not verify under that key.
    #[error("subscriber signature: {0}")]
    Signature(#[from] P256Error),
    /// The subscriber's chain lists the key `Compromised{from}`, and the
    /// caller holds no first-seen record for the item.
    #[error("subscriber key is Compromised from {from} and the item has no first-seen record")]
    CompromisedUnrecorded {
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

/// `subscriber_digest` over an envelope's signed fields.
fn subscriber_digest(
    genesis_hash: &[u8; 32],
    sender: &Identifier,
    key_state_head: &[u8; 32],
    ad: &SubmitAd,
    payload: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SUBSCRIBER_SUBMIT_TAG);
    hasher.update(genesis_hash);
    hasher.update(sender.as_bytes());
    hasher.update(key_state_head);
    hasher.update(ad.encode());
    hasher.update(Sha256::digest(payload));
    hasher.finalize().into()
}

impl SubscriberEnvelope {
    /// The submission's header.
    #[must_use]
    pub const fn ad(&self) -> &SubmitAd {
        &self.ad
    }

    /// The preimage digest of the subscriber's key-event log event whose
    /// `#active` key signs.
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// The signature over `subscriber_digest`.
    #[must_use]
    pub const fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    /// The submitted content.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The envelope's bytes.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`] when `payload` is longer than a
    /// `BE32` length holds.
    pub fn encode(&self) -> Result<Vec<u8>, SubmissionError> {
        let mut out =
            Vec::with_capacity(SUBMIT_AD_LEN + 32 + SIGNATURE_LEN + 4 + self.payload.len());
        out.extend_from_slice(&self.ad.encode());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(&self.signature);
        put_var(&mut out, &self.payload)
            .ok_or(SubmissionError::FieldTooLong(SubmissionField::Payload))?;
        Ok(out)
    }

    /// Reads an envelope.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::Truncated`] naming the field the bytes end inside,
    /// an `ad` error from [`SubmitAd::decode`], and
    /// [`SubmissionError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SubmissionError> {
        use SubmissionError::Truncated as Cut;
        use SubmissionField as F;
        let mut reader = Reader::new(bytes);
        let ad = SubmitAd::decode(&reader.array().ok_or(Cut(F::Ad))?)?;
        let key_state_head = reader.array().ok_or(Cut(F::KeyStateHead))?;
        let signature = reader.array().ok_or(Cut(F::Signature))?;
        let payload = read_var(&mut reader, Cut(F::PayloadLength), Cut(F::Payload))?;
        if reader.remaining() != 0 {
            return Err(SubmissionError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            ad,
            key_state_head,
            signature,
            payload: payload.to_vec(),
        })
    }

    /// `subscriber_digest` for the context `genesis_hash` and the subscriber
    /// `sender`.
    #[must_use]
    pub(super) fn digest(&self, genesis_hash: &[u8; 32], sender: &Identifier) -> [u8; 32] {
        subscriber_digest(
            genesis_hash,
            sender,
            &self.key_state_head,
            &self.ad,
            &self.payload,
        )
    }
}

/// The fields [`UnsignedSubscriberEnvelope::new`] builds a subscriber
/// submission from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriberEnvelopeFields<'a> {
    /// The context the submission is sent to.
    pub genesis: &'a HeldGenesis,
    /// The subscriber's latest adopted key state: the submission names its
    /// identifier as `sender` and its head as `key_state_head`, and the
    /// head's `#active` key signs.
    pub key_state: &'a ResolvedState,
    /// The subscriber's current time, at which `key_state` must be fresh
    /// (`09-security-model.md` §9.7.1): an older state can list as `Current`
    /// an `#active` key a later event dropped.
    pub now: SystemTime,
    /// The subscriber's sequence number for this submission.
    pub sender_seq: u64,
    /// The position of the last chain entry the subscriber verified.
    pub head_position: u64,
    /// The `entry_digest` at `head_position`.
    pub head_entry_digest: [u8; 32],
    /// The submission's `side`.
    pub side: Vec<u8>,
    /// The submitted content.
    pub payload: Vec<u8>,
}

/// A subscriber submission before its `#active` key signs it
/// (`05-contexts.md` §5.16.5 "Submission").
///
/// The subscriber signs [`Self::digest`] and hands the signature to
/// [`Self::signed`], which returns the submission only when the signature
/// verifies under the `#active` key [`Self::new`] read at the key state's
/// head. It is neither `Clone` nor `Copy`.
#[derive(Debug, PartialEq, Eq)]
pub struct UnsignedSubscriberEnvelope {
    genesis: HeldGenesis,
    sender: Identifier,
    sender_seq: u64,
    side: Vec<u8>,
    ad: SubmitAd,
    key_state_head: [u8; 32],
    payload: Vec<u8>,
    key: P256PublicKey,
}

impl UnsignedSubscriberEnvelope {
    /// An unsigned kind-0x02 subscriber submission from `fields`, its `ad`
    /// naming SHA-256(`side`), its `sender` the key state's identifier, its
    /// `key_state_head` the key state's head, and its verifying key the
    /// `#active` key `Current` at that head.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::SubscriberSignature`] with
    /// [`AnchoredKeyError::StaleKeyState`] when `key_state` is not fresh at
    /// `now`, and with [`AnchoredKeyError::ActiveKey`] when the head lists no
    /// single `Current` `#active` key on P-256. No `ResolvedState` produces it:
    /// resolution refuses a snapshot without exactly one `Current`
    /// `#active` key (`09-security-model.md` §9.7.4.2 R3) and a key that is
    /// no P-256 point (`scp-kel`'s `InvalidPoint` defect). The `Result`
    /// stays because reading the key as a point is fallible inside this
    /// crate; a reader that returns it without an error belongs to
    /// `scp-kel`.
    pub fn new(fields: SubscriberEnvelopeFields<'_>) -> Result<Self, SubmissionError> {
        let sender = *fields.key_state.identifier();
        let key = FreshState::check(fields.key_state, fields.now)
            .and_then(|fresh| current_active(&fresh, &sender))
            .map_err(SubscriberSignatureError::from)?;
        let ad = SubmitAd::new(SubmitAdFields {
            kind: AdKind::APPLICATION_MESSAGE,
            head_position: fields.head_position,
            head_entry_digest: fields.head_entry_digest,
            sender_seq: fields.sender_seq,
            side: &fields.side,
        });
        Ok(Self {
            genesis: *fields.genesis,
            sender,
            sender_seq: fields.sender_seq,
            side: fields.side,
            ad,
            key_state_head: fields.key_state.head_digest(),
            payload: fields.payload,
            key,
        })
    }

    /// `subscriber_digest`: the bytes the subscriber's `#active` key signs,
    /// and the bytes [`Submission::check`] verifies the signature over.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        subscriber_digest(
            self.genesis.genesis_hash(),
            &self.sender,
            &self.key_state_head,
            &self.ad,
            &self.payload,
        )
    }

    /// The subscriber submission carrying `signature`, when its encoding
    /// is no longer than `MAX_ITEM_BYTES` and `signature` verifies over
    /// [`Self::digest`] in low-S form under the `#active` key at the key
    /// state's head.
    ///
    /// That key is `Current` at the head, which is `key_state_head`, so the
    /// returned submission passes [`Submission::check`] with the subscriber
    /// role and [`FirstSeen::Unrecorded`] against that key state.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`] when `payload` is longer than a
    /// `BE32` length holds; [`SubmissionError::TooLong`] when the
    /// submission is longer than `MAX_ITEM_BYTES`; and
    /// [`SubmissionError::SubscriberSignature`] with
    /// [`SubscriberSignatureError::Signature`] when the signature does not
    /// verify.
    pub fn signed(self, signature: [u8; SIGNATURE_LEN]) -> Result<Submission, SubmissionError> {
        let digest = self.digest();
        let envelope = SubscriberEnvelope {
            ad: self.ad,
            key_state_head: self.key_state_head,
            signature,
            payload: self.payload,
        };
        let submission = Submission {
            kind: SubmissionKind::ApplicationMessage,
            genesis_hash: *self.genesis.genesis_hash(),
            sender: self.sender,
            leaf_index: 0,
            sender_seq: self.sender_seq,
            side: self.side,
            mls: envelope.encode()?,
        };
        submission.encode()?;
        verify_prehash_strict(&self.key, &digest, &signature)
            .map_err(SubscriberSignatureError::from)?;
        Ok(submission)
    }
}

impl Submission {
    /// The subscriber checks of [`Submission::check`], after its
    /// `genesis_hash` comparison (§5.16.5): kind 0x02, whose `class` is 0 by
    /// decoding, `leaf_index` 0 (a subscriber holds no leaf), `mls` one
    /// subscriber envelope whose `ad` fields equal the submission's `kind`,
    /// `class`, `sender_seq` and SHA-256(`side`), and whose signature over
    /// `subscriber_digest` for `genesis` and `sender` verifies strictly
    /// under the `#active` key `Current` at `key_state_head` on `sender`'s
    /// chain in `key_state`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::SubscriberKind`],
    /// [`SubmissionError::SubscriberLeafIndex`], an envelope error from
    /// [`SubscriberEnvelope::decode`], [`SubmissionError::HeaderMismatch`],
    /// or [`SubmissionError::SubscriberSignature`]: its `Key` arm when
    /// `key_state` is another identity's, `key_state_head` is not on its
    /// chain, or no single `#active` key is `Current` there, its
    /// `CompromisedUnrecorded` arm when the chain lists that key
    /// `Compromised` and `first_seen` is [`FirstSeen::Unrecorded`], and its
    /// `Signature` arm when the signature does not verify.
    pub(super) fn verify_subscriber(
        &self,
        genesis: &HeldGenesis,
        key_state: &ResolvedState,
        now: SystemTime,
        first_seen: FirstSeen,
    ) -> Result<SubscriberEnvelope, SubmissionError> {
        if self.kind != SubmissionKind::ApplicationMessage {
            return Err(SubmissionError::SubscriberKind(self.kind));
        }
        if self.leaf_index != 0 {
            return Err(SubmissionError::SubscriberLeafIndex(self.leaf_index));
        }
        let envelope = SubscriberEnvelope::decode(&self.mls)?;
        self.compare_ad(&envelope.ad)?;
        let key = match (
            FreshState::check(key_state, now)
                .and_then(|fresh| active_at(&fresh, &self.sender, &envelope.key_state_head))
                .map_err(SubscriberSignatureError::from)?,
            first_seen,
        ) {
            (
                AnchoredKey::Uncompromised(key) | AnchoredKey::Compromised { key, .. },
                FirstSeen::Recorded,
            )
            | (AnchoredKey::Uncompromised(key), FirstSeen::Unrecorded) => key,
            (AnchoredKey::Compromised { from, .. }, FirstSeen::Unrecorded) => {
                return Err(SubscriberSignatureError::CompromisedUnrecorded { from }.into());
            }
        };
        verify_prehash_strict(
            &key,
            &envelope.digest(genesis.genesis_hash(), &self.sender),
            &envelope.signature,
        )
        .map_err(SubscriberSignatureError::from)?;
        Ok(envelope)
    }
}
