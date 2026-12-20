//! One key position (`09-security-model.md` §9.7.1, "Key positions are group
//! state"; `05-contexts.md` §5.13.3, "Key positions").

use scp_did::Identifier;
use scp_event_log::payload::{HeadPair, KeyPositionRecordedFields, KeyPositionRecordedPayload};
use serde_json::{Value, json};

use super::KeyAdvanceError;

/// `recovered_at`: a `RootRecovery` on the position's head chain, and the
/// epoch of the state that the Commit recording it created (§9.7.1,
/// "`recovered_at`").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredAt {
    /// The epoch the recording Commit created.
    pub epoch: u64,
    /// The `RootRecovery`'s sequence.
    pub seq: u64,
    /// The `RootRecovery`'s digest (§9.7.4.2 R9).
    pub event_digest: [u8; 32],
}

/// `reseat`: the re-seats of the `RootRecovery` that `recovered_at` names
/// (§9.7.1, "A newer request supersedes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reseat {
    /// The `request_seq` of the latest re-seat request.
    pub request_seq: u64,
    /// The number of re-seats for the recovery.
    pub count: u64,
    /// Whether the latest re-seated leaf has committed nothing yet.
    pub open: bool,
}

/// A position with one head is Linear, and one with more is Contested
/// (§9.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionShape {
    /// One head.
    Linear,
    /// More than one head.
    Contested,
}

/// One identity's key position (§9.7.1, "A position holds").
///
/// Its fields are private: a position moves only by a committed
/// `KeyHistoryAdvance` or by the Commit that seats its identity, which
/// [`super::KeyPositions`] applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPosition {
    pub(super) identifier: Identifier,
    /// One to eight pairs, in ascending byte order of `event_digest`.
    pub(super) heads: Vec<HeadPair>,
    /// Present exactly when `heads` holds more than one pair.
    pub(super) contested_since: Option<u64>,
    /// Zero to eight pairs, in ascending byte order of `event_digest`.
    pub(super) presented: Vec<HeadPair>,
    pub(super) pending_since: Option<u64>,
    /// Present exactly when `pending_since` is.
    pub(super) staged_by: Option<Identifier>,
    pub(super) recovered_at: Option<RecoveredAt>,
    pub(super) reseat: Option<Reseat>,
}

impl KeyPosition {
    /// The identity.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The heads, in ascending byte order of `event_digest`.
    #[must_use]
    pub fn heads(&self) -> &[HeadPair] {
        &self.heads
    }

    /// Linear or Contested.
    #[must_use]
    pub const fn shape(&self) -> PositionShape {
        if self.heads.len() > 1 {
            PositionShape::Contested
        } else {
            PositionShape::Linear
        }
    }

    /// The sending epoch of the Commit that first recorded more than one
    /// head, present exactly when the position is Contested.
    #[must_use]
    pub const fn contested_since(&self) -> Option<u64> {
        self.contested_since
    }

    /// The tips of a chain being re-presented, in ascending byte order of
    /// `event_digest`.
    #[must_use]
    pub fn presented(&self) -> &[HeadPair] {
        &self.presented
    }

    /// The sending epoch of the Commit that last staged the position.
    #[must_use]
    pub const fn pending_since(&self) -> Option<u64> {
        self.pending_since
    }

    /// The committer of the Commit that last set `pending_since`.
    #[must_use]
    pub const fn staged_by(&self) -> Option<&Identifier> {
        self.staged_by.as_ref()
    }

    /// `recovered_at`.
    #[must_use]
    pub const fn recovered_at(&self) -> Option<RecoveredAt> {
        self.recovered_at
    }

    /// `reseat`.
    #[must_use]
    pub const fn reseat(&self) -> Option<Reseat> {
        self.reseat
    }

    /// The `KeyPositionRecorded` payload that records this position: its
    /// first six items (§9.7.1, "Where advances ride").
    ///
    /// # Errors
    ///
    /// [`KeyAdvanceError::Payload`] when the position breaks a payload rule,
    /// which no position the advance rules build does.
    pub fn payload(&self) -> Result<KeyPositionRecordedPayload, KeyAdvanceError> {
        KeyPositionRecordedPayload::new(KeyPositionRecordedFields {
            identifier: self.identifier,
            heads: self.heads.clone(),
            contested_since: self.contested_since,
            presented: self.presented.clone(),
            pending_since: self.pending_since,
            staged_by: self.staged_by,
        })
        .map_err(KeyAdvanceError::Payload)
    }

    /// The element `05-contexts.md` §5.13.3 "Key positions" hashes:
    /// `[identifier, heads, contested_since, presented, pending_since,
    /// staged_by, recovered_at, reseat]`, digests in lowercase hex.
    pub(super) fn hash_element(&self) -> Value {
        let pairs = |pairs: &[HeadPair]| -> Value {
            pairs
                .iter()
                .map(|pair| json!([pair.seq, hex::encode(pair.event_digest)]))
                .collect()
        };
        json!([
            self.identifier.to_string(),
            pairs(&self.heads),
            self.contested_since,
            pairs(&self.presented),
            self.pending_since,
            self.staged_by.map(|staged_by| staged_by.to_string()),
            self.recovered_at.map(|recovered| json!([
                recovered.epoch,
                recovered.seq,
                hex::encode(recovered.event_digest)
            ])),
            self.reseat
                .map(|reseat| json!([reseat.request_seq, reseat.count, reseat.open])),
        ])
    }
}
