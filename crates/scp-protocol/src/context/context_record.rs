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
//!   0x04 baseline    : baseline_body (§5.16.6, `super::baseline`)
//!   0x05 phase       : phase_body
//! phase_body         = saga_id (32) ‖ BE8(phase) ‖ to_genesis_hash (32) ‖ BE64(from_position) ‖ from_entry_digest (32)
//!                      ‖ previous_phase_digest (32) ‖ BE32(len(payload)) ‖ payload
//! phase_digest       = SHA-256("SCP-SAGA-PHASE-V1:" ‖ saga_id ‖ BE8(phase) ‖ from_genesis_hash (32) ‖ to_genesis_hash
//!                              ‖ BE64(from_position) ‖ from_entry_digest ‖ previous_phase_digest ‖ SHA-256(payload))
//! move_record_digest = SHA-256("SCP-CONTEXT-MOVE-RECORD-V1:" ‖ genesis_hash (32) ‖ BE64(position)
//!                              ‖ BE32(m) ‖ m × assignment_digest (32))
//! ```
//!
//! A reader rejects any other `record_type`, any other `phase`, and any bytes
//! after a body. A phase record's `BE32(len(payload))` and each baseline
//! field's `BE32(len(f))` pass `MAX_ITEM_BYTES` before any byte they count
//! is read. The rule that a target
//! context sends no Abort after its own Prepared reads the saga's earlier
//! phases, so the saga's reader checks it, not this one-record decoder. The
//! decoder takes [`ItemBytes`], so an item longer than `MAX_ITEM_BYTES`
//! never reaches it, and the encoder returns an [`ItemBuf`], allocated only
//! after the item's length passes `MAX_ITEM_BYTES`. No error carries bytes
//! from the input.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use super::baseline::{BaselineBody, BaselineError};
use super::host_assignment::{
    AssignmentList, AssignmentListError, HOST_ASSIGNMENT_LEN, HostAssignment, HostAssignmentError,
};
use super::submission::{ItemBuf, ItemBytes, ItemTooLong, check_item_len};
use crate::bytes::Reader;

/// The domain separator of `move_record_digest`.
pub const MOVE_RECORD_TAG: &[u8; 27] = b"SCP-CONTEXT-MOVE-RECORD-V1:";

/// The domain separator of `phase_digest`.
pub const SAGA_PHASE_TAG: &[u8; 18] = b"SCP-SAGA-PHASE-V1:";

/// The bytes of a phase body before its payload: `saga_id`, `BE8(phase)`,
/// `to_genesis_hash`, `BE64(from_position)`, `from_entry_digest`,
/// `previous_phase_digest` and `BE32(len(payload))`.
pub const PHASE_HEADER_LEN: usize = 141;

const _: () = assert!(32 + 1 + 32 + 8 + 32 + 32 + 4 == PHASE_HEADER_LEN);

/// The length of an Abort's payload, `BE16(reason)`.
const ABORT_PAYLOAD_LEN: u32 = 2;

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
    /// 0x04: the baseline of a joiner's bundle.
    Baseline = 0x04,
    /// 0x05: a cross-context saga phase record.
    Phase = 0x05,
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
            0x04 => Ok(Self::Baseline),
            0x05 => Ok(Self::Phase),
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
    /// A phase record's `saga_id`.
    SagaId,
    /// A phase record's `BE8(phase)`.
    Phase,
    /// A phase record's `to_genesis_hash`.
    ToGenesisHash,
    /// A phase record's `BE64(from_position)`.
    FromPosition,
    /// A phase record's `from_entry_digest`.
    FromEntryDigest,
    /// A phase record's `previous_phase_digest`.
    PreviousPhaseDigest,
    /// A phase record's `BE32(len(payload))`.
    PayloadLength,
    /// A phase record's `payload`.
    Payload,
}

/// Why bytes are not a context record, or why a record does not encode.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextRecordError {
    /// `record_type` names no context record.
    #[error("record_type {0:#04x} names no context record")]
    UnknownRecordType(u8),
    /// `phase` names no saga phase.
    #[error("phase {0:#04x} names no saga phase")]
    UnknownPhase(u8),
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
    /// A Prepared or Commit whose payload is not empty, or an Abort whose
    /// payload is not two bytes: `len` is the payload's length.
    #[error("a {phase:?} payload of {len} bytes")]
    PayloadForPhase {
        /// The record's phase.
        phase: SagaPhase,
        /// `len(payload)`.
        len: u32,
    },
    /// A baseline record's body is refused.
    #[error("baseline: {0}")]
    Baseline(BaselineError),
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
    /// 0x04: a baseline body, without its record signatures.
    Baseline(Box<BaselineBody>),
    /// 0x05: one step of a cross-context saga.
    Phase(PhaseBody),
}

impl ContextRecord {
    /// The record's `record_type`.
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::Start(_) => RecordType::Start,
            Self::HostChange(_) => RecordType::HostChange,
            Self::Move(_) => RecordType::Move,
            Self::Baseline(_) => RecordType::Baseline,
            Self::Phase(_) => RecordType::Phase,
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
            Self::Baseline(body) => body.encoded_len(),
            Self::Phase(body) => PHASE_HEADER_LEN.saturating_add(body.payload.bytes().len()),
        };
        // The total passes `MAX_ITEM_BYTES` before anything is allocated, so
        // a phase record's `len(payload)` fits a `BE32`.
        let mut out = ItemBuf::output(&[1, body_len])?;
        out.push(self.record_type().byte());
        match self {
            Self::Start(list) | Self::Move(list) => list.write(&mut out),
            Self::HostChange(assignment) => out.extend_from_slice(&assignment.encode()),
            Self::Baseline(body) => body.write(&mut out),
            Self::Phase(body) => body.write(&mut out),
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
    /// [`ContextRecordError::HostAssignment`];
    /// [`ContextRecordError::UnknownPhase`];
    /// [`ContextRecordError::TooLong`] for a `len(payload)` past
    /// `MAX_ITEM_BYTES`, before any payload byte is read;
    /// [`ContextRecordError::PayloadForPhase`];
    /// [`ContextRecordError::Baseline`] for a baseline body
    /// [`BaselineBody::decode`] refuses, each field's length checked against
    /// `MAX_ITEM_BYTES` before the field is read; and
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
            RecordType::Baseline => Self::Baseline(Box::new(
                BaselineBody::read(&mut reader).map_err(ContextRecordError::Baseline)?,
            )),
            RecordType::Phase => Self::Phase(PhaseBody::read(&mut reader)?),
        };
        match reader.remaining() {
            0 => Ok(record),
            n => Err(ContextRecordError::TrailingBytes(n)),
        }
    }
}

/// A cross-context saga's phase (§5.16.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SagaPhase {
    /// 0x01: carries the invocation envelope.
    Prepare = 0x01,
    /// 0x02: an empty payload.
    Prepared = 0x02,
    /// 0x03: an empty payload.
    Commit = 0x03,
    /// 0x04: carries the receipt.
    Committed = 0x04,
    /// 0x05: carries `BE16(reason)`.
    Abort = 0x05,
}

impl SagaPhase {
    /// The `phase` byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for SagaPhase {
    type Error = ContextRecordError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            0x01 => Ok(Self::Prepare),
            0x02 => Ok(Self::Prepared),
            0x03 => Ok(Self::Commit),
            0x04 => Ok(Self::Committed),
            0x05 => Ok(Self::Abort),
            other => Err(ContextRecordError::UnknownPhase(other)),
        }
    }
}

/// A phase record's payload. The variant fixes the phase, so a Prepared or
/// Commit with a payload, or an Abort whose payload is not two bytes, has
/// no value.
///
/// The invocation envelope and the receipt stay bytes: the saga's own
/// story reads them. The Abort `reason` stays a `u16`, because §5.16.3
/// gives only `BE16(reason)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhasePayload {
    /// 0x01: the invocation envelope.
    Prepare {
        /// The invocation envelope's bytes.
        envelope: Vec<u8>,
    },
    /// 0x02: no payload.
    Prepared,
    /// 0x03: no payload.
    Commit,
    /// 0x04: the receipt.
    Committed {
        /// The receipt's bytes.
        receipt: Vec<u8>,
    },
    /// 0x05: `BE16(reason)`.
    Abort {
        /// The abort reason.
        reason: u16,
    },
}

impl PhasePayload {
    /// The payload's phase.
    #[must_use]
    pub const fn phase(&self) -> SagaPhase {
        match self {
            Self::Prepare { .. } => SagaPhase::Prepare,
            Self::Prepared => SagaPhase::Prepared,
            Self::Commit => SagaPhase::Commit,
            Self::Committed { .. } => SagaPhase::Committed,
            Self::Abort { .. } => SagaPhase::Abort,
        }
    }

    /// The `payload` bytes: the envelope or the receipt, nothing, or
    /// `BE16(reason)`.
    #[must_use]
    pub fn bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Prepare { envelope: bytes } | Self::Committed { receipt: bytes } => {
                Cow::Borrowed(bytes)
            }
            Self::Prepared | Self::Commit => Cow::Borrowed(&[]),
            Self::Abort { reason } => Cow::Owned(reason.to_be_bytes().to_vec()),
        }
    }

    /// The payload of `phase` from its `len` bytes, read from `reader` only
    /// after `len` passes `MAX_ITEM_BYTES` and the phase's shape.
    fn read(
        phase: SagaPhase,
        len: u32,
        reader: &mut Reader<'_>,
    ) -> Result<Self, ContextRecordError> {
        let wrong = || ContextRecordError::PayloadForPhase { phase, len };
        let len_usize =
            usize::try_from(len).map_err(|_| ContextRecordError::TooLong(usize::MAX))?;
        check_item_len(len_usize)?;
        match phase {
            SagaPhase::Prepared | SagaPhase::Commit if len != 0 => return Err(wrong()),
            SagaPhase::Abort if len != ABORT_PAYLOAD_LEN => return Err(wrong()),
            _ => {}
        }
        let bytes = reader
            .take(len_usize)
            .ok_or(ContextRecordError::Truncated(ContextRecordField::Payload))?;
        Ok(match phase {
            SagaPhase::Prepare => Self::Prepare {
                envelope: bytes.to_vec(),
            },
            SagaPhase::Prepared => Self::Prepared,
            SagaPhase::Commit => Self::Commit,
            SagaPhase::Committed => Self::Committed {
                receipt: bytes.to_vec(),
            },
            SagaPhase::Abort => {
                let [high, low] = bytes else {
                    return Err(wrong());
                };
                Self::Abort {
                    reason: u16::from_be_bytes([*high, *low]),
                }
            }
        })
    }
}

/// A phase record's body (§5.16.3): one step of a cross-context saga from
/// its sending context to the peer context `to_genesis_hash`.
///
/// `from_position` and `from_entry_digest` name the entry before the phase
/// record in the sending chain, and `previous_phase_digest` is the
/// `phase_digest` of the saga's last phase record its sender holds, or 32
/// zero bytes for its first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBody {
    /// The saga's identifier.
    pub saga_id: [u8; 32],
    /// The peer context's `genesis_hash`.
    pub to_genesis_hash: [u8; 32],
    /// The position of the entry before the phase record.
    pub from_position: u64,
    /// The `entry_digest` of the entry before the phase record.
    pub from_entry_digest: [u8; 32],
    /// The previous phase record's `phase_digest`, or 32 zero bytes.
    pub previous_phase_digest: [u8; 32],
    /// The phase and its payload.
    pub payload: PhasePayload,
}

impl PhaseBody {
    /// `phase_digest`, where `from_genesis_hash` is the sending context's
    /// `genesis_hash`, which the body does not carry.
    #[must_use]
    pub fn phase_digest(&self, from_genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(SAGA_PHASE_TAG);
        hasher.update(self.saga_id);
        hasher.update([self.payload.phase().byte()]);
        hasher.update(from_genesis_hash);
        hasher.update(self.to_genesis_hash);
        hasher.update(self.from_position.to_be_bytes());
        hasher.update(self.from_entry_digest);
        hasher.update(self.previous_phase_digest);
        hasher.update(Sha256::digest(self.payload.bytes()));
        hasher.finalize().into()
    }

    /// Appends `phase_body`, whose payload length the caller bounded by
    /// `MAX_ITEM_BYTES`.
    fn write(&self, out: &mut Vec<u8>) {
        let payload = self.payload.bytes();
        out.extend_from_slice(&self.saga_id);
        out.push(self.payload.phase().byte());
        out.extend_from_slice(&self.to_genesis_hash);
        out.extend_from_slice(&self.from_position.to_be_bytes());
        out.extend_from_slice(&self.from_entry_digest);
        out.extend_from_slice(&self.previous_phase_digest);
        out.extend_from_slice(
            &u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&payload);
    }

    /// Reads `phase_body`, refusing an unknown `phase` as soon as it is
    /// read.
    fn read(reader: &mut Reader<'_>) -> Result<Self, ContextRecordError> {
        let saga_id = reader
            .array()
            .ok_or(ContextRecordError::Truncated(ContextRecordField::SagaId))?;
        let phase = SagaPhase::try_from(
            reader
                .byte()
                .ok_or(ContextRecordError::Truncated(ContextRecordField::Phase))?,
        )?;
        let to_genesis_hash = reader.array().ok_or(ContextRecordError::Truncated(
            ContextRecordField::ToGenesisHash,
        ))?;
        let from_position = reader.be64().ok_or(ContextRecordError::Truncated(
            ContextRecordField::FromPosition,
        ))?;
        let from_entry_digest = reader.array().ok_or(ContextRecordError::Truncated(
            ContextRecordField::FromEntryDigest,
        ))?;
        let previous_phase_digest = reader.array().ok_or(ContextRecordError::Truncated(
            ContextRecordField::PreviousPhaseDigest,
        ))?;
        let len = reader.be32().ok_or(ContextRecordError::Truncated(
            ContextRecordField::PayloadLength,
        ))?;
        Ok(Self {
            saga_id,
            to_genesis_hash,
            from_position,
            from_entry_digest,
            previous_phase_digest,
            payload: PhasePayload::read(phase, len, reader)?,
        })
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
#[cfg(test)]
mod vector_tests;
