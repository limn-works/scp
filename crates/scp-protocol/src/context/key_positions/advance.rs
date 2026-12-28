//! The `KeyHistoryAdvance` body (`09-security-model.md` §9.7.1, "A position
//! moves only by a committed `KeyHistoryAdvance`"): one length-prefixed field
//! (§9.5.1), `frame`, one non-empty key-event frame of §9.10.12.
//!
//! ```text
//! body := BE32(len(frame)) ‖ frame
//! ```
//!
//! The body is not signed: each event inside the frame carries its own
//! signatures, which [`super::KeyPositions::apply_commit`] verifies.

use scp_did::Identifier;

use super::MAX_KEY_ADVANCE_BYTES_PER_COMMIT;
use super::error::{AdvanceDecodeError, AdvanceTooLarge};
use crate::node::key_events::{KeyEventFrame, decode_key_event_frame};

/// The length prefix of the body's one field (§9.5.1), which
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` counts once per advance.
pub const ADVANCE_LENGTH_PREFIX_BYTES: usize = 4;

/// One decoded `KeyHistoryAdvance`: a frame that passed every §9.10.12
/// decoder rule. Its events are unverified until an advance applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistoryAdvance<'a> {
    frame: KeyEventFrame<'a>,
}

impl<'a> KeyHistoryAdvance<'a> {
    /// Reads a body: the 4-byte prefix, then exactly the frame it declares.
    ///
    /// The body's size and its prefix are checked before the frame decoder
    /// runs, and the decoder checks the frame's event count before it reads
    /// an event (§9.10.12).
    ///
    /// # Errors
    ///
    /// [`AdvanceDecodeError::TooLarge`] for a body above
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`; [`AdvanceDecodeError::BodyTruncated`]
    /// for one shorter than its prefix; [`AdvanceDecodeError::BodyLength`]
    /// when the prefix differs from the bytes after it; and
    /// [`AdvanceDecodeError::Frame`] for a frame the decoder refuses, an
    /// empty one included.
    pub fn decode(body: &'a [u8]) -> Result<Self, AdvanceDecodeError> {
        if body.len() > MAX_KEY_ADVANCE_BYTES_PER_COMMIT {
            return Err(AdvanceDecodeError::TooLarge { len: body.len() });
        }
        let Some((prefix, frame)) = body.split_first_chunk::<ADVANCE_LENGTH_PREFIX_BYTES>() else {
            return Err(AdvanceDecodeError::BodyTruncated { len: body.len() });
        };
        let declared = u32::from_be_bytes(*prefix);
        if usize::try_from(declared).ok() != Some(frame.len()) {
            return Err(AdvanceDecodeError::BodyLength {
                declared,
                actual: frame.len(),
            });
        }
        let frame = decode_key_event_frame(frame).map_err(AdvanceDecodeError::Frame)?;
        Ok(Self { frame })
    }

    /// The body that carries `frame`: its length prefix, then the bytes it
    /// was decoded from. [`Self::decode`] reads every body this returns back
    /// to `frame`.
    ///
    /// # Errors
    ///
    /// [`AdvanceTooLarge`] when the body would exceed
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`, which no Commit carries.
    pub fn encode(frame: &KeyEventFrame<'_>) -> Result<Vec<u8>, AdvanceTooLarge> {
        let bytes = frame.bytes();
        let len = bytes.len().saturating_add(ADVANCE_LENGTH_PREFIX_BYTES);
        let declared = u32::try_from(bytes.len())
            .ok()
            .filter(|_| len <= MAX_KEY_ADVANCE_BYTES_PER_COMMIT)
            .ok_or(AdvanceTooLarge { len })?;
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(&declared.to_be_bytes());
        body.extend_from_slice(bytes);
        Ok(body)
    }

    /// The identity the frame's `identifier` names.
    #[must_use]
    pub const fn identifier(&self) -> Identifier {
        self.frame.identifier()
    }

    /// The decoded frame.
    #[must_use]
    pub const fn frame(&self) -> &KeyEventFrame<'a> {
        &self.frame
    }
}
