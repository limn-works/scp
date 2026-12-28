//! A broadcast subscriber's submission envelope (`05-contexts.md` §5.16.5
//! "Submission").
//!
//! ```text
//! subscriber_digest   = SHA-256("SCP-SUBSCRIBER-SUBMIT-V1:" ‖ genesis_hash ‖ sender (32)
//!                               ‖ key_state_head (32) ‖ ad (99) ‖ SHA-256(payload))
//! subscriber_envelope = ad (99) ‖ key_state_head (32) ‖ signature (4,732)
//!                       ‖ BE32(len(payload)) ‖ payload
//! ```
//!
//! A subscriber's `#active` key signs `subscriber_digest`: its composite
//! signature (`09-security-model.md` §9.5) covers the whole preimage the
//! digest hashes, under `SCP-ACTIVE-SIGNATURE-V1`, and `subscriber_digest`
//! names the structure. A member verifies
//! a subscriber item in its chain as log-anchored evidence at
//! `key_state_head` (`09-security-model.md` §9.7.1), which
//! [`Submission::check`] does for the subscriber role, with the header
//! comparison in the same call. A running context's live acceptance, which
//! also needs the key `Current` at that context's latest adopted state for
//! the subscriber, is RCTX-023's.

use std::time::SystemTime;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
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
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::verifies;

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
/// use scp_crypto::signature_field::ScpSignature;
/// use scp_protocol::context::{SubmitAd, SubscriberEnvelope};
/// fn forge(ad: SubmitAd, signature: ScpSignature) -> SubscriberEnvelope {
///     SubscriberEnvelope { ad, key_state_head: [0; 32], signature, payload: Vec::new() }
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
    /// The composite signature over `subscriber_digest`'s preimage.
    pub(super) signature: ScpSignature,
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
    /// The signature is not that key's composite signature over the
    /// `subscriber_digest` preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
    #[error("subscriber signature does not verify")]
    Signature,
    /// The 4,732-byte signature field breaks §9.5's rules: a `len` above
    /// 4,730 or a nonzero fill byte.
    #[error("subscriber signature field: {0}")]
    Field(#[from] SignatureFieldError),
    /// The subscriber's chain lists the key `Compromised{from}`, and the
    /// caller holds no first-seen record for the item.
    #[error("subscriber key is Compromised from {from} and the item has no first-seen record")]
    CompromisedUnrecorded {
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

/// The preimage `subscriber_digest` hashes, the message the subscriber's
/// `#active` key signs whole (§9.5).
fn subscriber_preimage(
    genesis_hash: &[u8; 32],
    sender: &Identifier,
    key_state_head: &[u8; 32],
    ad: &SubmitAd,
    payload: &[u8],
) -> SignedPreimage {
    let mut out = Vec::with_capacity(SUBSCRIBER_SUBMIT_TAG.len() + 32 * 4 + SUBMIT_AD_LEN);
    out.extend_from_slice(SUBSCRIBER_SUBMIT_TAG);
    out.extend_from_slice(genesis_hash);
    out.extend_from_slice(sender.as_bytes());
    out.extend_from_slice(key_state_head);
    out.extend_from_slice(&ad.encode());
    out.extend_from_slice(&Sha256::digest(payload));
    SignedPreimage::from_preimage_bytes(out)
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

    /// The composite signature over `subscriber_digest`'s preimage.
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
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
            Vec::with_capacity(SUBMIT_AD_LEN + 32 + SCP_SIGNATURE_BYTES + 4 + self.payload.len());
        out.extend_from_slice(&self.ad.encode());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(self.signature.as_bytes());
        put_var(&mut out, &self.payload)
            .ok_or(SubmissionError::FieldTooLong(SubmissionField::Payload))?;
        Ok(out)
    }

    /// Reads an envelope.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::Truncated`] naming the field the bytes end inside,
    /// an `ad` error from [`SubmitAd::decode`],
    /// [`SubmissionError::SubscriberSignature`] with
    /// [`SubscriberSignatureError::Field`] for a signature field §9.5
    /// refuses, and [`SubmissionError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SubmissionError> {
        use SubmissionError::Truncated as Cut;
        use SubmissionField as F;
        let mut reader = Reader::new(bytes);
        let ad = SubmitAd::decode(&reader.array().ok_or(Cut(F::Ad))?)?;
        let key_state_head = reader.array().ok_or(Cut(F::KeyStateHead))?;
        let signature = reader
            .array::<SCP_SIGNATURE_BYTES>()
            .ok_or(Cut(F::Signature))?;
        let signature = ScpSignature::decode(&signature).map_err(SubscriberSignatureError::from)?;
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

    /// The `subscriber_digest` preimage for the context `genesis_hash` and
    /// the subscriber `sender`.
    #[must_use]
    pub(super) fn preimage(&self, genesis_hash: &[u8; 32], sender: &Identifier) -> SignedPreimage {
        subscriber_preimage(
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
/// The subscriber signs [`Self::preimage`] whole under
/// `SCP-ACTIVE-SIGNATURE-V1` and hands the signature to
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
    key: CompositePublicKey,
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
    /// single `Current` composite `#active` key. No `ResolvedState` produces
    /// it: resolution refuses a snapshot without exactly one `Current`
    /// `#active` key (`09-security-model.md` §9.7.4.2 R3) and a key that is
    /// no composite key. The `Result` stays because reading the key is
    /// fallible inside this crate; a reader that returns it without an error
    /// belongs to `scp-kel`.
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

    /// The `subscriber_digest` preimage: the bytes the subscriber's
    /// `#active` key signs whole, and the bytes [`Submission::check`]
    /// verifies the signature over (§9.5).
    #[must_use]
    pub fn preimage(&self) -> SignedPreimage {
        subscriber_preimage(
            self.genesis.genesis_hash(),
            &self.sender,
            &self.key_state_head,
            &self.ad,
            &self.payload,
        )
    }

    /// `subscriber_digest`, SHA-256 of [`Self::preimage`]: the structure's
    /// name, not the signed message.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.preimage().digest()
    }

    /// The subscriber submission carrying `signature`, when its encoding
    /// is no longer than `MAX_ITEM_BYTES` and `signature` is the composite
    /// signature over [`Self::preimage`] of the `#active` key at the key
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
    pub fn signed(self, signature: ScpSignature) -> Result<Submission, SubmissionError> {
        let preimage = self.preimage();
        let verified = verifies(&self.key, &preimage, &signature);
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
        if !verified {
            return Err(SubscriberSignatureError::Signature.into());
        }
        Ok(submission)
    }
}

impl Submission {
    /// The subscriber checks of [`Submission::check`], after its
    /// `genesis_hash` comparison (§5.16.5): kind 0x02, whose `class` is 0 by
    /// decoding, `leaf_index` 0 (a subscriber holds no leaf), `mls` one
    /// subscriber envelope whose `ad` fields equal the submission's `kind`,
    /// `class`, `sender_seq` and SHA-256(`side`), and whose composite
    /// signature over the `subscriber_digest` preimage for `genesis` and
    /// `sender` verifies under the `#active` key `Current` at
    /// `key_state_head` on `sender`'s chain in `key_state` (§9.5).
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
        if !verifies(
            &key,
            &envelope.preimage(genesis.genesis_hash(), &self.sender),
            &envelope.signature,
        ) {
            return Err(SubscriberSignatureError::Signature.into());
        }
        Ok(envelope)
    }
}
