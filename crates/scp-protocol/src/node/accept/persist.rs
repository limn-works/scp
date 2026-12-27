//! The bytes a party persists of its node list between launches
//! (`09-security-model.md` §9.6.3 step 3: "persists the record and each
//! operator's adopted head as floors for its later launches").
//!
//! ```text
//! state    = 0x01 ‖ adopted ‖ BE32(k) ‖ k × operator
//! adopted  = 0x00 | 0x01 ‖ BE32(len) ‖ frame
//! operator = identifier (32) ‖ head (32) ‖ BE64(sequence)
//!            ‖ (0x00 | 0x01 ‖ assignment (202))
//! ```
//!
//! Operators are in strictly ascending byte order, at most
//! [`MAX_OPERATORS`], and no byte follows the last. Decoding re-runs step 1
//! and the release floor of step 3 on the adopted frame against the
//! pointer; step 2 re-runs at the next refresh.

use std::collections::BTreeMap;

use scp_did::Identifier;

use super::{AcceptedNodeList, NodeListPointer, NodeListRejection, NodeListState, OperatorFloor};
use crate::bytes::Reader;
use crate::context::genesis::{CommittedGenesis, MAX_OPERATORS};
use crate::context::host_assignment::{HOST_ASSIGNMENT_LEN, HostAssignment, HostAssignmentError};
use crate::node::list::ReceivedNodeListRecord;

/// The persisted state's version byte.
const STATE_VERSION: u8 = 1;

/// What persisted node-list bytes decode to.
///
/// It is the state, and why the persisted record was dropped where it no
/// longer passes step 1 or the release floor (`09-security-model.md`
/// §9.6.3 step 3). Each operator's
/// floor is read either way, so a release that raises `min_list_sequence`
/// drops the record alone and keeps every operator's persisted head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedListState {
    /// The decoded state, holding no adopted record where `dropped` names
    /// why.
    pub state: NodeListState,
    /// Why the persisted record was dropped, or `None` where it was kept or
    /// none was persisted.
    pub dropped: Option<NodeListRejection>,
}

/// Why persisted node-list bytes are refused. No variant carries bytes
/// from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PersistedListError {
    /// The version byte is not 1.
    #[error("persisted node-list version {0} is not 1")]
    Version(u8),
    /// The bytes end inside a field.
    #[error("the persisted node list ends early")]
    Truncated,
    /// A presence byte is neither 0 nor 1.
    #[error("a presence byte is {0}, not 0 or 1")]
    Presence(u8),
    /// More operators than [`MAX_OPERATORS`].
    #[error("{0} persisted operators exceed MAX_OPERATORS")]
    TooManyOperators(u32),
    /// The operators are not in strictly ascending byte order.
    #[error("persisted operators are not strictly ascending")]
    OperatorOrder,
    /// A persisted assignment does not decode, or names another operator.
    #[error("a persisted assignment is refused")]
    Assignment(Option<HostAssignmentError>),
    /// This many bytes follow the last field.
    #[error("{0} bytes follow the persisted node list")]
    TrailingBytes(usize),
}

impl NodeListState {
    /// The state's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![STATE_VERSION];
        match &self.adopted {
            Some(list) => {
                let frame = list.record.encode_frame();
                out.push(1);
                out.extend_from_slice(
                    &u32::try_from(frame.len()).unwrap_or(u32::MAX).to_be_bytes(),
                );
                out.extend_from_slice(&frame);
            }
            None => out.push(0),
        }
        out.extend_from_slice(
            &u32::try_from(self.operators.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (operator, floor) in &self.operators {
            out.extend_from_slice(operator.as_bytes());
            out.extend_from_slice(&floor.head);
            out.extend_from_slice(&floor.sequence.to_be_bytes());
            match &floor.assignment {
                Some(assignment) => {
                    out.push(1);
                    out.extend_from_slice(&assignment.encode());
                }
                None => out.push(0),
            }
        }
        out
    }

    /// Reads persisted bytes for `pointer`, re-running step 1 and the
    /// release floor on the adopted record. A record that fails either is
    /// dropped alone, with its reason in [`DecodedListState::dropped`], and
    /// the operator floors are read whatever the record's standing.
    ///
    /// # Errors
    ///
    /// A [`PersistedListError`] naming the first field that fails.
    pub fn decode(
        bytes: &[u8],
        pointer: &NodeListPointer,
    ) -> Result<DecodedListState, PersistedListError> {
        let mut reader = Reader::new(bytes);
        let version = reader.byte().ok_or(PersistedListError::Truncated)?;
        if version != STATE_VERSION {
            return Err(PersistedListError::Version(version));
        }
        let adopted = if present(&mut reader)? {
            let len = reader.be32().ok_or(PersistedListError::Truncated)?;
            let frame = usize::try_from(len)
                .ok()
                .and_then(|len| reader.take(len))
                .ok_or(PersistedListError::Truncated)?;
            Some(adopted_list(frame, pointer))
        } else {
            None
        };
        let count = reader.be32().ok_or(PersistedListError::Truncated)?;
        if usize::try_from(count).map_or(true, |count| count > MAX_OPERATORS) {
            return Err(PersistedListError::TooManyOperators(count));
        }
        let mut operators: BTreeMap<Identifier, OperatorFloor> = BTreeMap::new();
        let mut previous: Option<Identifier> = None;
        for _ in 0..count {
            let operator =
                Identifier::from_bytes(reader.array().ok_or(PersistedListError::Truncated)?);
            if previous.is_some_and(|previous| operator <= previous) {
                return Err(PersistedListError::OperatorOrder);
            }
            previous = Some(operator);
            let head = reader.array().ok_or(PersistedListError::Truncated)?;
            let sequence = reader.be64().ok_or(PersistedListError::Truncated)?;
            let assignment = if present(&mut reader)? {
                let bytes = reader
                    .take(HOST_ASSIGNMENT_LEN)
                    .ok_or(PersistedListError::Truncated)?;
                let assignment = HostAssignment::decode(bytes)
                    .map_err(|e| PersistedListError::Assignment(Some(e)))?;
                if assignment.operator != operator {
                    return Err(PersistedListError::Assignment(None));
                }
                Some(assignment)
            } else {
                None
            };
            operators.insert(
                operator,
                OperatorFloor {
                    head,
                    sequence,
                    assignment,
                },
            );
        }
        if reader.remaining() != 0 {
            return Err(PersistedListError::TrailingBytes(reader.remaining()));
        }
        let (adopted, dropped) = match adopted {
            Some(Ok(list)) => (Some(list), None),
            Some(Err(rejection)) => (None, Some(rejection)),
            None => (None, None),
        };
        Ok(DecodedListState {
            state: Self { adopted, operators },
            dropped,
        })
    }
}

/// A presence byte.
fn present(reader: &mut Reader<'_>) -> Result<bool, PersistedListError> {
    match reader.byte().ok_or(PersistedListError::Truncated)? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(PersistedListError::Presence(other)),
    }
}

/// The persisted frame as an accepted list: step 1 against the pointer and
/// the release floor.
fn adopted_list(
    frame: &[u8],
    pointer: &NodeListPointer,
) -> Result<AcceptedNodeList, NodeListRejection> {
    let record = ReceivedNodeListRecord::decode_frame(frame).map_err(NodeListRejection::Decode)?;
    let genesis = CommittedGenesis::verify(
        record.operator_set(),
        record.rest_digest(),
        pointer.genesis_hash(),
    )
    .map_err(NodeListRejection::Commitment)?;
    if record.sequence() < pointer.min_list_sequence() {
        return Err(NodeListRejection::BelowReleaseFloor {
            sequence: record.sequence(),
            min_list_sequence: pointer.min_list_sequence(),
        });
    }
    Ok(AcceptedNodeList { record, genesis })
}
