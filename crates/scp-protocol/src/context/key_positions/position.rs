//! One key position (`09-security-model.md` §9.7.1, "Key positions are group
//! state"; `05-contexts.md` §5.13.3, "Key positions").
//!
//! A position's fields are private to this file. [`KeyPosition::write`] is
//! the only code that stores its heads, its `presented` tips and its
//! staging, and it refuses an integer above 2^53 − 1, so every stored
//! position has the RFC 8785 form [`KeyPosition::write_hash_element`]
//! writes.

use scp_did::Identifier;
use scp_event_log::payload::{
    HeadPair, Heads, KeyPositionFieldsError, KeyPositionRecordedFields, KeyPositionRecordedPayload,
    Staging,
};

use super::error::{IntegerField, UnsafeField};
use crate::jcs::{SafeInteger, UnsafeInteger};

/// `recovered_at`: a `RootRecovery` on the position's head chain, and the
/// epoch of the state that the Commit recording it created (§9.7.1,
/// "`recovered_at`").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredAt {
    epoch: SafeInteger,
    seq: SafeInteger,
    event_digest: [u8; 32],
}

impl RecoveredAt {
    /// The `RootRecovery` at `seq` with digest `event_digest`, recorded by
    /// the Commit that created `epoch`.
    ///
    /// # Errors
    ///
    /// [`UnsafeInteger`] when `epoch` or `seq` is above 2^53 − 1.
    pub const fn new(epoch: u64, seq: u64, event_digest: [u8; 32]) -> Result<Self, UnsafeInteger> {
        let epoch = match SafeInteger::new(epoch) {
            Ok(epoch) => epoch,
            Err(error) => return Err(error),
        };
        let seq = match SafeInteger::new(seq) {
            Ok(seq) => seq,
            Err(error) => return Err(error),
        };
        Ok(Self {
            epoch,
            seq,
            event_digest,
        })
    }

    /// The epoch the recording Commit created.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch.get()
    }

    /// The `RootRecovery`'s sequence.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq.get()
    }

    /// The `RootRecovery`'s digest (§9.7.4.2 R9).
    #[must_use]
    pub const fn event_digest(&self) -> [u8; 32] {
        self.event_digest
    }
}

/// `reseat`: the re-seats of the `RootRecovery` that `recovered_at` names
/// (§9.7.1, "A newer request supersedes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reseat {
    request_seq: SafeInteger,
    count: SafeInteger,
    open: bool,
    leaf_index: Option<u32>,
}

impl Reseat {
    /// The latest re-seat request's `request_seq`, the number of re-seats
    /// for the recovery, whether the latest re-seated leaf has committed
    /// nothing yet, and the index at which the latest re-seat's Add placed
    /// its leaf, or `None` once a Commit removed that leaf.
    ///
    /// A leaf index is a 32-bit MLS `LeafIndex` (RFC 9420 §4.1), within
    /// 2^53 − 1.
    ///
    /// # Errors
    ///
    /// [`UnsafeInteger`] when `request_seq` or `count` is above 2^53 − 1
    /// (`05-contexts.md` §5.13.3, "Key positions").
    pub const fn new(
        request_seq: u64,
        count: u64,
        open: bool,
        leaf_index: Option<u32>,
    ) -> Result<Self, UnsafeInteger> {
        let request_seq = match SafeInteger::new(request_seq) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let count = match SafeInteger::new(count) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(Self {
            request_seq,
            count,
            open,
            leaf_index,
        })
    }

    /// The `request_seq` of the latest re-seat request.
    #[must_use]
    pub const fn request_seq(&self) -> u64 {
        self.request_seq.get()
    }

    /// The number of re-seats for the recovery.
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.count.get()
    }

    /// Whether the latest re-seated leaf has committed nothing yet.
    #[must_use]
    pub const fn open(&self) -> bool {
        self.open
    }

    /// The index at which the latest re-seat's Add placed its leaf, or
    /// `None` once a Commit that is no re-seat for the recovery removed it.
    #[must_use]
    pub const fn leaf_index(&self) -> Option<u32> {
        self.leaf_index
    }

    /// The leaf index whose leaf counts as cut off by the recovery: the
    /// re-seated leaf while `open` is true (§9.7.1, "A newer request
    /// supersedes").
    #[must_use]
    pub const fn open_leaf_index(&self) -> Option<u32> {
        if self.open { self.leaf_index } else { None }
    }

    /// This value with `open` set to `open`.
    pub(super) const fn with_open(self, open: bool) -> Self {
        Self { open, ..self }
    }

    /// This value with `leaf_index` set to `leaf_index`.
    pub(super) const fn with_leaf_index(self, leaf_index: Option<u32>) -> Self {
        Self { leaf_index, ..self }
    }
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
/// A position moves only by a committed `KeyHistoryAdvance` or by the
/// Commit that seats its identity, which [`super::KeyPositions`] applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPosition {
    identifier: Identifier,
    /// The heads, with `contested_since` when there is more than one.
    heads: Heads,
    /// Zero to eight pairs, in ascending byte order of `event_digest`.
    presented: Vec<HeadPair>,
    /// `pending_since` and `staged_by`.
    staging: Option<Staging>,
    recovered_at: Option<RecoveredAt>,
    reseat: Option<Reseat>,
}

impl KeyPosition {
    /// The position `identifier` holds at `heads`, with no `presented` tip,
    /// no staging, no `recovered_at` and no `reseat`.
    pub(super) fn new(identifier: Identifier, heads: Heads) -> Result<Self, UnsafeField> {
        check_heads(&heads)?;
        Ok(Self {
            identifier,
            heads,
            presented: Vec::new(),
            staging: None,
            recovered_at: None,
            reseat: None,
        })
    }

    /// Stores `heads`, `presented` and `staging`, after checking each
    /// integer against 2^53 − 1. On a refusal the position is unchanged.
    pub(super) fn write(
        &mut self,
        heads: Heads,
        presented: Vec<HeadPair>,
        staging: Option<Staging>,
    ) -> Result<(), UnsafeField> {
        check_heads(&heads)?;
        for pair in &presented {
            safe(IntegerField::PresentedSeq, pair.seq)?;
        }
        if let Some(staging) = &staging {
            safe(IntegerField::PendingSince, staging.since)?;
        }
        self.heads = heads;
        self.presented = presented;
        self.staging = staging;
        Ok(())
    }

    /// Stores `recovered_at`, the one write of the field. When the recovery
    /// it names changes (another `seq` or event digest, or a recovery
    /// appearing or vanishing), `reseat` becomes null (§9.7.1, "A newer
    /// request supersedes": "An advance that moves `recovered_at` sets
    /// `reseat` to null"); when it names the same recovery, `reseat` is kept.
    pub(super) fn set_recovered_at(&mut self, recovered_at: Option<RecoveredAt>) {
        let names = |recovered: Option<RecoveredAt>| {
            recovered.map(|recovered| (recovered.seq(), recovered.event_digest()))
        };
        if names(recovered_at) != names(self.recovered_at) {
            self.reseat = None;
        }
        self.recovered_at = recovered_at;
    }

    /// Stores `reseat`, which only the transitions of §9.7.1 "A newer
    /// request supersedes" set ([`super::LeafChanges`]), besides an advance
    /// that moves `recovered_at`.
    pub(super) const fn set_reseat(&mut self, reseat: Option<Reseat>) {
        self.reseat = reseat;
    }

    /// The identity.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The heads, with `contested_since` when there is more than one.
    #[must_use]
    pub const fn heads(&self) -> &Heads {
        &self.heads
    }

    /// Linear or Contested.
    #[must_use]
    pub const fn shape(&self) -> PositionShape {
        match self.heads {
            Heads::Linear(_) => PositionShape::Linear,
            Heads::Contested { .. } => PositionShape::Contested,
        }
    }

    /// `contested_since`: the sending epoch of the Commit that first
    /// recorded more than one head, present exactly when the position is
    /// Contested.
    #[must_use]
    pub const fn contested_since(&self) -> Option<u64> {
        self.heads.contested_since()
    }

    /// The tips of a chain being re-presented, in ascending byte order of
    /// `event_digest`.
    #[must_use]
    pub fn presented(&self) -> &[HeadPair] {
        &self.presented
    }

    /// `pending_since` and `staged_by`.
    #[must_use]
    pub const fn staging(&self) -> Option<&Staging> {
        self.staging.as_ref()
    }

    /// `pending_since`: the sending epoch of the Commit that last staged the
    /// position.
    #[must_use]
    pub fn pending_since(&self) -> Option<u64> {
        self.staging.as_ref().map(|staging| staging.since)
    }

    /// `staged_by`: the committer of the Commit that last set
    /// `pending_since`.
    #[must_use]
    pub fn staged_by(&self) -> Option<&Identifier> {
        self.staging.as_ref().map(|staging| &staging.by)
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
    /// first six items (§9.7.1, "Where advances ride"), which a Welcome
    /// joiner compares with the positions it rebuilds
    /// ([`super::PositionBasis::Rebuilt`]).
    ///
    /// # Errors
    ///
    /// [`KeyPositionFieldsError`] when the position's fields break the
    /// payload's rules, which no merged position does.
    pub fn payload(&self) -> Result<KeyPositionRecordedPayload, KeyPositionFieldsError> {
        KeyPositionRecordedPayload::new(KeyPositionRecordedFields {
            identifier: self.identifier,
            heads: self.heads.clone(),
            presented: self.presented.clone(),
            staging: self.staging.clone(),
        })
    }

    /// Appends the RFC 8785 form of the element `05-contexts.md` §5.13.3
    /// "Key positions" hashes: `[identifier, heads, contested_since,
    /// presented, pending_since, staged_by, recovered_at, reseat]`, digests
    /// in lowercase hex.
    ///
    /// Every string is an identifier's text form or lowercase hex, which RFC
    /// 8785 writes with no escape, and every integer is at most 2^53 − 1
    /// ([`Self::write`] and the types of `recovered_at` and `reseat` refuse
    /// a larger one), which RFC 8785 writes as its decimal digits. The bytes
    /// are therefore `crate::jcs::to_vec` of the element under
    /// `IntegerBound::Safe`, which a test asserts, and the write cannot fail.
    pub(super) fn write_hash_element(&self, out: &mut String) {
        out.push('[');
        string(out, &self.identifier.to_string());
        out.push(',');
        pairs(out, self.heads.pairs());
        out.push(',');
        optional_integer(out, self.heads.contested_since());
        out.push(',');
        pairs(out, &self.presented);
        out.push(',');
        optional_integer(out, self.pending_since());
        out.push(',');
        match self.staged_by() {
            Some(staged_by) => string(out, &staged_by.to_string()),
            None => out.push_str("null"),
        }
        out.push(',');
        match self.recovered_at {
            Some(recovered) => {
                out.push('[');
                integer(out, recovered.epoch());
                out.push(',');
                integer(out, recovered.seq());
                out.push(',');
                string(out, &hex::encode(recovered.event_digest));
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push(',');
        match self.reseat {
            Some(reseat) => {
                out.push('[');
                integer(out, reseat.request_seq());
                out.push(',');
                integer(out, reseat.count());
                out.push(',');
                out.push_str(if reseat.open { "true" } else { "false" });
                out.push(',');
                optional_integer(out, reseat.leaf_index.map(u64::from));
                out.push(']');
            }
            None => out.push_str("null"),
        }
        out.push(']');
    }
}

/// Every integer of `heads` is at most 2^53 − 1.
fn check_heads(heads: &Heads) -> Result<(), UnsafeField> {
    for pair in heads.pairs() {
        safe(IntegerField::HeadSeq, pair.seq)?;
    }
    if let Some(since) = heads.contested_since() {
        safe(IntegerField::ContestedSince, since)?;
    }
    Ok(())
}

/// `value` when it is at most 2^53 − 1, else the refusal naming `field`.
fn safe(field: IntegerField, value: u64) -> Result<SafeInteger, UnsafeField> {
    SafeInteger::new(value).map_err(|refused| UnsafeField {
        field,
        value: refused.value,
    })
}

/// A JSON string whose characters RFC 8785 writes unescaped.
fn string(out: &mut String, text: &str) {
    out.push('"');
    out.push_str(text);
    out.push('"');
}

/// An integer of at most 2^53 − 1, as RFC 8785 writes it.
fn integer(out: &mut String, value: u64) {
    out.push_str(&value.to_string());
}

fn optional_integer(out: &mut String, value: Option<u64>) {
    match value {
        Some(value) => integer(out, value),
        None => out.push_str("null"),
    }
}

/// `[[seq, event_digest_hex], …]`.
fn pairs(out: &mut String, pairs: &[HeadPair]) {
    out.push('[');
    for (index, pair) in pairs.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('[');
        integer(out, pair.seq);
        out.push(',');
        string(out, &hex::encode(pair.event_digest));
        out.push(']');
    }
    out.push(']');
}
