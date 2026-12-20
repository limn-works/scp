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
//! [`SubscriberEnvelope::verify_log_anchored`] does. A running context's
//! live acceptance, which also needs the key `Current` at that context's
//! latest adopted state for the subscriber, is RCTX-009's.

use scp_crypto::p256::{P256Error, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::{
    Reader, SUBMIT_AD_LEN, Submission, SubmissionError, SubmissionField, SubmissionKind, SubmitAd,
    put_prefixed,
};
use crate::crypto::anchored_key::{AnchoredKeyError, active_at};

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
        put_prefixed(&mut out, &self.payload, || {
            SubmissionError::FieldTooLong(SubmissionField::Payload)
        })?;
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
        let ad = SubmitAd::decode(reader.take(SUBMIT_AD_LEN).ok_or(Cut(F::Ad))?)?;
        let key_state_head = reader.array().ok_or(Cut(F::KeyStateHead))?;
        let signature = reader.array().ok_or(Cut(F::Signature))?;
        let payload = reader.prefixed().map_err(|in_prefix| {
            Cut(if in_prefix {
                F::PayloadLength
            } else {
                F::Payload
            })
        })?;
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
    pub fn digest(&self, genesis_hash: &[u8; 32], sender: &Identifier) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(SUBSCRIBER_SUBMIT_TAG);
        hasher.update(genesis_hash);
        hasher.update(sender.as_bytes());
        hasher.update(self.key_state_head);
        hasher.update(self.ad.encode());
        hasher.update(Sha256::digest(&self.payload));
        hasher.finalize().into()
    }

    /// Verifies the signature as log-anchored evidence: under the `#active`
    /// key `Current` at `key_state_head` on `sender`'s chain in `resolved`.
    ///
    /// # Errors
    ///
    /// [`SubscriberSignatureError::Key`] when `resolved` is another
    /// identity's, `key_state_head` is not on its chain, or no single
    /// `#active` key is `Current` there; [`SubscriberSignatureError::Signature`]
    /// when the signature does not verify strictly under that key.
    pub fn verify_log_anchored(
        &self,
        genesis_hash: &[u8; 32],
        sender: &Identifier,
        resolved: &ResolvedState,
    ) -> Result<(), SubscriberSignatureError> {
        let key = active_at(resolved, sender, &self.key_state_head)?;
        verify_prehash_strict(&key, &self.digest(genesis_hash, sender), &self.signature)?;
        Ok(())
    }
}

impl Submission {
    /// Checks a subscriber submission's header (§5.16.5): kind 0x02,
    /// `class` 0, `leaf_index` 0 (a subscriber holds no leaf), `mls` one
    /// subscriber envelope, and that envelope's `ad` fields equal the
    /// submission's `kind`, `class`, `sender_seq` and SHA-256(`side`).
    ///
    /// # Errors
    ///
    /// [`SubmissionError::SubscriberKind`],
    /// [`SubmissionError::ClassOutOfRange`],
    /// [`SubmissionError::SubscriberLeafIndex`], an envelope error from
    /// [`SubscriberEnvelope::decode`], or
    /// [`SubmissionError::HeaderMismatch`]; a running context refuses each
    /// with reason 11.
    pub fn check_subscriber(&self) -> Result<SubscriberEnvelope, SubmissionError> {
        if self.kind != SubmissionKind::ApplicationMessage {
            return Err(SubmissionError::SubscriberKind(self.kind));
        }
        if self.class != 0 {
            return Err(SubmissionError::ClassOutOfRange {
                kind_byte: self.kind.byte(),
                class: self.class,
            });
        }
        if self.leaf_index != 0 {
            return Err(SubmissionError::SubscriberLeafIndex(self.leaf_index));
        }
        let envelope = SubscriberEnvelope::decode(&self.mls)?;
        self.compare_ad(&envelope.ad)?;
        Ok(envelope)
    }
}
