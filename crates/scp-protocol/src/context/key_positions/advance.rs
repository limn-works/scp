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

use super::{KeyAdvanceError, MAX_KEY_ADVANCE_BYTES_PER_COMMIT};
use crate::node::key_events::{KeyEventFrame, decode_key_event_frame};

/// The length prefix of the body's one field (§9.5.1).
const PREFIX_LEN: usize = 4;

/// One decoded `KeyHistoryAdvance`: a frame that passed every §9.10.12
/// decoder rule. Its events are unverified until an advance applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistoryAdvance<'a> {
    frame: KeyEventFrame<'a>,
}

impl<'a> KeyHistoryAdvance<'a> {
    /// Reads a body: the 4-byte prefix, then exactly the frame it declares.
    ///
    /// The prefix and the body's size are checked before the frame decoder
    /// runs, and the decoder checks the frame's event count before it reads
    /// an event (§9.10.12).
    ///
    /// # Errors
    ///
    /// [`KeyAdvanceError::AdvanceBytes`] for a body above
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`; [`KeyAdvanceError::BodyTruncated`]
    /// for one shorter than its prefix; [`KeyAdvanceError::BodyLength`] when
    /// the prefix differs from the bytes after it; and
    /// [`KeyAdvanceError::Frame`] for a frame the decoder refuses, an empty
    /// one included.
    pub fn decode(body: &'a [u8]) -> Result<Self, KeyAdvanceError> {
        if body.len() > MAX_KEY_ADVANCE_BYTES_PER_COMMIT {
            return Err(KeyAdvanceError::AdvanceBytes { total: body.len() });
        }
        let Some((prefix, frame)) = body.split_first_chunk::<PREFIX_LEN>() else {
            return Err(KeyAdvanceError::BodyTruncated { len: body.len() });
        };
        let declared = u32::from_be_bytes(*prefix);
        if usize::try_from(declared).ok() != Some(frame.len()) {
            return Err(KeyAdvanceError::BodyLength {
                declared,
                actual: frame.len(),
            });
        }
        let frame = decode_key_event_frame(frame).map_err(KeyAdvanceError::Frame)?;
        Ok(Self { frame })
    }

    /// The body that carries `frame`, the bytes of one key-event frame.
    ///
    /// # Errors
    ///
    /// [`KeyAdvanceError::AdvanceBytes`] when the body would exceed
    /// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`, which no Commit carries.
    pub fn encode(frame: &[u8]) -> Result<Vec<u8>, KeyAdvanceError> {
        let total = frame.len().saturating_add(PREFIX_LEN);
        let declared = u32::try_from(frame.len())
            .ok()
            .filter(|_| total <= MAX_KEY_ADVANCE_BYTES_PER_COMMIT)
            .ok_or(KeyAdvanceError::AdvanceBytes { total })?;
        let mut body = Vec::with_capacity(total);
        body.extend_from_slice(&declared.to_be_bytes());
        body.extend_from_slice(frame);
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
