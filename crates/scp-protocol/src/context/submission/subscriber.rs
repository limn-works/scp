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

use scp_crypto::p256::{P256Error, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::{
    FirstSeen, HeldGenesis, SUBMIT_AD_LEN, Submission, SubmissionError, SubmissionField,
    SubmissionKind, SubmitAd, read_var,
};
use crate::bytes::{Reader, put_var};
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, active_at};

/// The domain separator of `subscriber_digest`.
pub const SUBSCRIBER_SUBMIT_TAG: &[u8; 25] = b"SCP-SUBSCRIBER-SUBMIT-V1:";

/// A subscriber's envelope, carried in a subscriber submission's `mls`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SubscriberEnvelope {
    /// The submission's header.
    pub ad: SubmitAd,
    /// The preimage digest of the subscriber's key-event log event whose
    /// `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The signature over `subscriber_digest`.
    pub signature: [u8; SIGNATURE_LEN],
    /// The submitted content.
    pub payload: Vec<u8>,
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

impl SubscriberEnvelope {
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
        let mut hasher = Sha256::new();
        hasher.update(SUBSCRIBER_SUBMIT_TAG);
        hasher.update(genesis_hash);
        hasher.update(sender.as_bytes());
        hasher.update(self.key_state_head);
        hasher.update(self.ad.encode());
        hasher.update(Sha256::digest(&self.payload));
        hasher.finalize().into()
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
            active_at(key_state, &self.sender, &envelope.key_state_head)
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
