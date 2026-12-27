//! The context records a context leaf authors (kind 0x11), and the digest
//! of a move record.
//!
//! Source: `05-contexts.md` §5.16.3 "Context Leaf" and §5.16.2 "Move":
//!
//! ```text
//! context record     = BE8(record_type) ‖ body
//!   0x01 start       : BE32(m) ‖ m × assignment, ascending by operator
//!   0x02 host-change : assignment
//!   0x03 move        : BE32(m) ‖ m × assignment, ascending by operator
//! move_record_digest = SHA-256("SCP-CONTEXT-MOVE-RECORD-V1:" ‖ genesis_hash (32) ‖ BE64(position)
//!                              ‖ BE32(m) ‖ m × assignment_digest (32))
//! ```
//!
//! A reader rejects any other `record_type` and any bytes after a body. The
//! decoder takes [`ItemBytes`], so an item longer than `MAX_ITEM_BYTES`
//! never reaches it, and the encoder returns an [`ItemBuf`], allocated only
//! after the item's length passes `MAX_ITEM_BYTES`. No error carries bytes
//! from the input.

use sha2::{Digest, Sha256};

use super::host_assignment::{
    AssignmentList, AssignmentListError, HOST_ASSIGNMENT_LEN, HostAssignment, HostAssignmentError,
};
use super::submission::{ItemBuf, ItemBytes, ItemTooLong};
use crate::bytes::Reader;

/// The domain separator of `move_record_digest`.
pub const MOVE_RECORD_TAG: &[u8; 27] = b"SCP-CONTEXT-MOVE-RECORD-V1:";

/// A context record's `record_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RecordType {
    /// 0x01: the start record at position 1.
    Start = 0x01,
    /// 0x02: a host-change record.
    HostChange = 0x02,
    /// 0x03: a move record.
    Move = 0x03,
}

impl RecordType {
    /// The `record_type` byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for RecordType {
    type Error = ContextRecordError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            0x01 => Ok(Self::Start),
            0x02 => Ok(Self::HostChange),
            0x03 => Ok(Self::Move),
            other => Err(ContextRecordError::UnknownRecordType(other)),
        }
    }
}

/// The field of a context record that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContextRecordField {
    /// `BE8(record_type)`.
    RecordType,
    /// A host-change record's `assignment`.
    HostAssignment,
}

/// Why bytes are not a context record, or why a record does not encode.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextRecordError {
    /// `record_type` names no context record.
    #[error("record_type {0:#04x} names no context record")]
    UnknownRecordType(u8),
    /// The bytes end inside this field.
    #[error("context record ends inside {0:?}")]
    Truncated(ContextRecordField),
    /// This many bytes follow the record's body.
    #[error("{0} bytes follow the record's body")]
    TrailingBytes(usize),
    /// The item would be this many bytes, more than `MAX_ITEM_BYTES`.
    #[error("item of {0} bytes exceeds MAX_ITEM_BYTES")]
    TooLong(usize),
    /// A start or move record's assignment list is refused.
    #[error("assignments: {0}")]
    Assignments(AssignmentListError),
    /// A host-change record's assignment does not decode.
    #[error("assignment: {0}")]
    HostAssignment(HostAssignmentError),
}

impl From<ItemTooLong> for ContextRecordError {
    fn from(error: ItemTooLong) -> Self {
        Self::TooLong(error.0)
    }
}

/// A context record (kind 0x11): one of the records a context leaf authors
/// and its running context appends to its chain (§5.16.3).
///
/// Its start and move records hold an [`AssignmentList`], so a list the
/// reader would refuse has no value to encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextRecord {
    /// 0x01: one assignment per operator, ascending by operator.
    Start(AssignmentList),
    /// 0x02: the changing operator's new assignment.
    HostChange(HostAssignment),
    /// 0x03: every operator's new assignment, ascending by operator.
    Move(AssignmentList),
}

impl ContextRecord {
    /// The record's `record_type`.
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::Start(_) => RecordType::Start,
            Self::HostChange(_) => RecordType::HostChange,
            Self::Move(_) => RecordType::Move,
        }
    }

    /// `BE8(record_type) ‖ body`, allocated through the item encoder's
    /// output after the item's total length passes `MAX_ITEM_BYTES`.
    ///
    /// # Errors
    ///
    /// [`ContextRecordError::TooLong`] for an item longer than
    /// `MAX_ITEM_BYTES`.
    pub fn encode(&self) -> Result<ItemBuf, ContextRecordError> {
        let body_len = match self {
            Self::Start(list) | Self::Move(list) => list.encoded_len(),
            Self::HostChange(_) => HOST_ASSIGNMENT_LEN,
        };
        let mut out = ItemBuf::output(&[1, body_len])?;
        out.push(self.record_type().byte());
        match self {
            Self::Start(list) | Self::Move(list) => list.write(&mut out),
            Self::HostChange(assignment) => out.extend_from_slice(&assignment.encode()),
        }
        Ok(ItemBuf::new(out)?)
    }

    /// Reads one kind-0x11 item. Any other `record_type`, and any byte
    /// after the body, is refused, so [`Self::encode`] returns the bytes
    /// read.
    ///
    /// Only an [`ItemBytes`] is an item, so a slice does not type-check:
    ///
    /// ```compile_fail,E0308
    /// use scp_protocol::context::ContextRecord;
    /// fn misuse(bytes: &[u8]) {
    ///     let _ = ContextRecord::decode(bytes);
    /// }
    /// ```
    ///
    /// ```
    /// use scp_protocol::context::{ContextRecord, ItemBytes};
    /// fn intended(bytes: &[u8]) {
    ///     if let Ok(item) = ItemBytes::new(bytes) {
    ///         let _ = ContextRecord::decode(item);
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`ContextRecordError::Truncated`] naming the field the bytes end in;
    /// [`ContextRecordError::UnknownRecordType`];
    /// [`ContextRecordError::Assignments`];
    /// [`ContextRecordError::HostAssignment`]; and
    /// [`ContextRecordError::TrailingBytes`].
    pub fn decode(item: ItemBytes<'_>) -> Result<Self, ContextRecordError> {
        let mut reader = Reader::new(item.as_slice());
        let record_type = RecordType::try_from(reader.byte().ok_or(
            ContextRecordError::Truncated(ContextRecordField::RecordType),
        )?)?;
        let record = match record_type {
            RecordType::Start => Self::Start(
                AssignmentList::read(&mut reader).map_err(ContextRecordError::Assignments)?,
            ),
            RecordType::HostChange => {
                let raw = reader
                    .take(HOST_ASSIGNMENT_LEN)
                    .ok_or(ContextRecordError::Truncated(
                        ContextRecordField::HostAssignment,
                    ))?;
                Self::HostChange(
                    HostAssignment::decode(raw).map_err(ContextRecordError::HostAssignment)?,
                )
            }
            RecordType::Move => Self::Move(
                AssignmentList::read(&mut reader).map_err(ContextRecordError::Assignments)?,
            ),
        };
        match reader.remaining() {
            0 => Ok(record),
            n => Err(ContextRecordError::TrailingBytes(n)),
        }
    }
}

/// `move_record_digest` (§5.16.2) of a move record at chain `position`.
///
/// It covers the context `genesis_hash` and each carried assignment's
/// `assignment_digest`, once per operator, in ascending byte order of
/// operators.
#[must_use]
pub fn move_record_digest(
    genesis_hash: &[u8; 32],
    position: u64,
    assignments: &AssignmentList,
) -> [u8; 32] {
    let listed = assignments.as_slice();
    let mut hasher = Sha256::new();
    hasher.update(MOVE_RECORD_TAG);
    hasher.update(genesis_hash);
    hasher.update(position.to_be_bytes());
    // `m` is at most `MAX_OPERATORS` in every list.
    hasher.update(
        u32::try_from(listed.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for assignment in listed {
        hasher.update(assignment.assignment_digest(genesis_hash));
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests;
