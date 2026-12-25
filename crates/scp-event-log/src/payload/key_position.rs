//! The `KeyPositionRecorded` payload (`09-security-model.md` §9.7.1, "Where
//! advances ride"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step
//! 1.6, "With key-history advances"; `25-test-vectors.md` Vector 80).
//!
//! The payload is the six-item array that step 1.6's per-payload enumeration
//! defines, `[identifier, heads, contested_since, presented, pending_since,
//! staged_by]`: `identifier` a string; `heads` and `presented` arrays of
//! `[seq, event_digest]` two-item arrays of an unsigned integer and a 32-byte
//! binary; `contested_since` and `pending_since` each an unsigned integer or
//! nil; `staged_by` a string or nil. Every header and integer takes its
//! shortest `MessagePack` form, and both lists are in strictly ascending byte
//! order of `event_digest`. A receiver compares the payload it derives with
//! the received one byte for byte, so one position has exactly one encoding.
//!
//! [`KeyPositionRecordedPayload::decode`] reads each array header and checks
//! its count before it sizes a list, so no input makes it allocate more than
//! [`MAX_KEY_POSITION_PAIRS`] pairs per list.

use std::str::FromStr;

use scp_did::Identifier;

use crate::EventPayload;

/// The most pairs `heads` or `presented` holds: `MAX_RETAINED_SUFFIXES` of
/// `09-security-model.md` §9.18.17.
pub const MAX_KEY_POSITION_PAIRS: usize = 8;

/// The six items of the payload array.
const ITEMS: u32 = 6;

/// The length of an identifier's text form (`03-identity.md` §3.1).
const IDENTIFIER_TEXT_LEN: usize = 56;

/// The length of an event digest (`09-security-model.md` §9.7.4.2 R9).
const DIGEST_LEN: usize = 32;

/// The largest payload: 1 + 58 + 2 × (1 + 8 × 44) + 2 × 9 + 58 bytes
/// (`25-test-vectors.md` Vector 80).
const MAX_PAYLOAD_LEN: usize = 841;

/// One `(seq, event_digest)` pair of a key position: an event's sequence
/// number and its digest under `09-security-model.md` §9.7.4.2 R9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeadPair {
    /// The event's sequence number.
    pub seq: u64,
    /// The event's digest.
    pub event_digest: [u8; 32],
}

/// The heads of a key position, with the epoch a contest began when there is
/// more than one (`09-security-model.md` §9.7.1: `contested_since` is
/// "present exactly when `heads` holds more than one pair").
///
/// A contest cannot be built without its epoch:
///
/// ```compile_fail,E0063
/// use scp_event_log::payload::Heads;
/// let _ = Heads::Contested { heads: Vec::new() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heads {
    /// One head, and no contest.
    Linear(HeadPair),
    /// Two to [`MAX_KEY_POSITION_PAIRS`] heads, and `contested_since`.
    Contested {
        /// The heads. [`KeyPositionRecordedPayload::new`] puts them in
        /// ascending byte order of `event_digest`.
        heads: Vec<HeadPair>,
        /// The sending epoch of the Commit that first recorded more than one
        /// head.
        since: u64,
    },
}

impl Heads {
    /// Every head, one for [`Self::Linear`].
    #[must_use]
    pub fn pairs(&self) -> &[HeadPair] {
        match self {
            Self::Linear(pair) => std::slice::from_ref(pair),
            Self::Contested { heads, .. } => heads,
        }
    }

    /// `contested_since`: the epoch of [`Self::Contested`], and `None` for
    /// [`Self::Linear`].
    #[must_use]
    pub const fn contested_since(&self) -> Option<u64> {
        match self {
            Self::Linear(_) => None,
            Self::Contested { since, .. } => Some(*since),
        }
    }
}

/// `pending_since` and `staged_by`, which a position carries together or not
/// at all (`05-contexts.md` §5.13.3, "Key positions": `staged_by` "is present
/// exactly when `pending_since` is").
///
/// Staging cannot be built without its stager:
///
/// ```compile_fail,E0063
/// use scp_event_log::payload::Staging;
/// let _ = Staging { since: 7 };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staging {
    /// `pending_since`: the sending epoch of the Commit that last staged the
    /// position.
    pub since: u64,
    /// `staged_by`: the committer of that Commit.
    pub by: Identifier,
}

/// The items of a `KeyPositionRecorded` payload, the input of
/// [`KeyPositionRecordedPayload::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPositionRecordedFields {
    /// The identity whose position the leaf records.
    pub identifier: Identifier,
    /// The heads, and `contested_since` when there is more than one.
    pub heads: Heads,
    /// Zero to [`MAX_KEY_POSITION_PAIRS`] tips of a chain being re-presented.
    /// [`KeyPositionRecordedPayload::new`] puts them in ascending byte order
    /// of `event_digest`.
    pub presented: Vec<HeadPair>,
    /// `pending_since` and `staged_by`, or `None` when the position is not
    /// staged.
    pub staging: Option<Staging>,
}

/// The payload of an [`EventType::KeyPositionRecorded`](crate::EventType::KeyPositionRecorded)
/// leaf.
///
/// Every value of this type satisfies the rules of `09-security-model.md`
/// §9.7.1 that the six items alone decide, because [`Self::new`] and
/// [`Self::decode`] are its only constructors and both check them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPositionRecordedPayload {
    fields: KeyPositionRecordedFields,
}

/// The item of a `KeyPositionRecorded` payload a
/// [`KeyPositionPayloadError`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPositionItem {
    /// The six-item array itself.
    Payload,
    /// `identifier`.
    Identifier,
    /// `heads`.
    Heads,
    /// `contested_since`.
    ContestedSince,
    /// `presented`.
    Presented,
    /// `pending_since`.
    PendingSince,
    /// `staged_by`.
    StagedBy,
}

/// One of the two items that hold an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifierItem {
    /// `identifier`.
    Identifier,
    /// `staged_by`.
    StagedBy,
}

/// One of the two lists of `(seq, event_digest)` pairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairList {
    /// `heads`.
    Heads,
    /// `presented`.
    Presented,
}

impl From<IdentifierItem> for KeyPositionItem {
    fn from(item: IdentifierItem) -> Self {
        match item {
            IdentifierItem::Identifier => Self::Identifier,
            IdentifierItem::StagedBy => Self::StagedBy,
        }
    }
}

impl From<PairList> for KeyPositionItem {
    fn from(list: PairList) -> Self {
        match list {
            PairList::Heads => Self::Heads,
            PairList::Presented => Self::Presented,
        }
    }
}

/// Why [`KeyPositionRecordedFields`] are not a `KeyPositionRecorded`
/// payload: the errors of [`KeyPositionRecordedPayload::new`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyPositionFieldsError {
    /// A contest holds fewer than two heads or more than
    /// [`MAX_KEY_POSITION_PAIRS`].
    #[error("a contest holds {count} heads, not 2 to 8")]
    ContestedHeadCount {
        /// The number of heads.
        count: usize,
    },
    /// `presented` holds more than [`MAX_KEY_POSITION_PAIRS`] pairs.
    #[error("presented holds {count} pairs, more than 8")]
    PresentedCount {
        /// The number of pairs.
        count: usize,
    },
    /// Two pairs of `list` carry one `event_digest`.
    #[error("two pairs of {list:?} carry one event_digest")]
    DuplicateDigest {
        /// The list.
        list: PairList,
    },
}

/// Why bytes are not a `KeyPositionRecorded` payload: the errors of
/// [`KeyPositionRecordedPayload::decode`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyPositionPayloadError {
    /// The bytes end inside `item`.
    #[error("the payload ends inside {item:?}")]
    Truncated {
        /// The item being read.
        item: KeyPositionItem,
    },
    /// `item` starts with a `MessagePack` marker its type does not allow.
    #[error("{item:?} starts with marker {marker:#04x}, which its type does not allow")]
    WrongType {
        /// The item being read.
        item: KeyPositionItem,
        /// The marker byte read.
        marker: u8,
    },
    /// A header or an integer in `item` is not in its shortest `MessagePack`
    /// form.
    #[error("{item:?} holds a header or an integer that is not in its shortest form")]
    NonCanonical {
        /// The item being read.
        item: KeyPositionItem,
    },
    /// The payload array does not hold six items.
    #[error("the payload array holds {count} items, not 6")]
    ItemCount {
        /// The item count the array header states.
        count: u32,
    },
    /// `item` is not an identifier in its 56-character text form.
    #[error("{item:?} is not an identifier in its 56-character text form")]
    Identifier {
        /// The item.
        item: IdentifierItem,
    },
    /// The array header of `list` states a count outside the list's bound:
    /// one to [`MAX_KEY_POSITION_PAIRS`] heads, or zero to
    /// [`MAX_KEY_POSITION_PAIRS`] `presented` tips.
    #[error("{list:?} states {count} pairs, outside its bound")]
    ListCount {
        /// The list.
        list: PairList,
        /// The count the array header states.
        count: usize,
    },
    /// A pair in `list` is not a two-item array.
    #[error("a pair of {list:?} holds {count} items, not 2")]
    PairLength {
        /// The list.
        list: PairList,
        /// The item count the pair's array header states.
        count: u32,
    },
    /// An event digest in `list` is not 32 bytes.
    #[error("an event digest of {list:?} is {len} bytes, not 32")]
    DigestLength {
        /// The list.
        list: PairList,
        /// The length the binary header states.
        len: u32,
    },
    /// `list` is not in strictly ascending byte order of `event_digest`.
    #[error("{list:?} is not in strictly ascending byte order of event_digest")]
    Order {
        /// The list.
        list: PairList,
    },
    /// `contested_since` is present with one head, or absent with more.
    #[error("contested_since is present: {present}, with {heads} heads")]
    ContestedSince {
        /// The number of heads.
        heads: usize,
        /// Whether `contested_since` is present.
        present: bool,
    },
    /// `staged_by` is present without `pending_since`, or absent with it.
    #[error("staged_by is present: {staged_by}, while pending_since is present: {pending_since}")]
    StagedBy {
        /// Whether `pending_since` is present.
        pending_since: bool,
        /// Whether `staged_by` is present.
        staged_by: bool,
    },
    /// Bytes follow the six-item array.
    #[error("{extra} bytes follow the payload")]
    TrailingBytes {
        /// The number of bytes after the array.
        extra: usize,
    },
    /// The six items decode but are not a payload.
    #[error(transparent)]
    Fields(#[from] KeyPositionFieldsError),
}

impl KeyPositionRecordedPayload {
    /// The payload of `fields`, with the heads of a contest and the
    /// `presented` tips put in ascending byte order of `event_digest`, the
    /// one order `09-security-model.md` §9.7.1 allows.
    ///
    /// # Errors
    ///
    /// [`KeyPositionFieldsError::ContestedHeadCount`] for a contest of fewer
    /// than two or more than [`MAX_KEY_POSITION_PAIRS`] heads,
    /// [`KeyPositionFieldsError::PresentedCount`] for more than
    /// [`MAX_KEY_POSITION_PAIRS`] tips, and
    /// [`KeyPositionFieldsError::DuplicateDigest`] for two pairs of one list
    /// with one digest.
    pub fn new(fields: KeyPositionRecordedFields) -> Result<Self, KeyPositionFieldsError> {
        let KeyPositionRecordedFields {
            identifier,
            heads,
            mut presented,
            staging,
        } = fields;
        let heads = match heads {
            Heads::Linear(pair) => Heads::Linear(pair),
            Heads::Contested { mut heads, since } => {
                if !(2..=MAX_KEY_POSITION_PAIRS).contains(&heads.len()) {
                    return Err(KeyPositionFieldsError::ContestedHeadCount { count: heads.len() });
                }
                sort_by_digest(PairList::Heads, &mut heads)?;
                Heads::Contested { heads, since }
            }
        };
        if presented.len() > MAX_KEY_POSITION_PAIRS {
            return Err(KeyPositionFieldsError::PresentedCount {
                count: presented.len(),
            });
        }
        sort_by_digest(PairList::Presented, &mut presented)?;
        Ok(Self {
            fields: KeyPositionRecordedFields {
                identifier,
                heads,
                presented,
                staging,
            },
        })
    }

    /// Reads a payload from a leaf's payload bytes.
    ///
    /// # Errors
    ///
    /// A [`KeyPositionPayloadError`] naming the first item, in array order,
    /// whose bytes break a rule; then [`KeyPositionPayloadError::Order`],
    /// [`KeyPositionPayloadError::ContestedSince`] and
    /// [`KeyPositionPayloadError::StagedBy`] for the rules that read more
    /// than one item.
    pub fn decode(payload: &EventPayload) -> Result<Self, KeyPositionPayloadError> {
        let bytes = payload.data.as_slice();
        let mut reader = Reader { bytes, pos: 0 };
        let count = reader.array_len(KeyPositionItem::Payload)?;
        if count != ITEMS {
            return Err(KeyPositionPayloadError::ItemCount { count });
        }
        let identifier = reader.identifier(IdentifierItem::Identifier)?;
        let head_pairs = reader.pairs(PairList::Heads)?;
        let contested_since = reader.optional_uint(KeyPositionItem::ContestedSince)?;
        let presented = reader.pairs(PairList::Presented)?;
        let pending_since = reader.optional_uint(KeyPositionItem::PendingSince)?;
        let staged_by = if reader.nil(KeyPositionItem::StagedBy)? {
            None
        } else {
            Some(reader.identifier(IdentifierItem::StagedBy)?)
        };
        let extra = bytes.len() - reader.pos;
        if extra != 0 {
            return Err(KeyPositionPayloadError::TrailingBytes { extra });
        }
        // `new` would sort; received bytes in any other order are not the
        // derived payload, so they are refused before `new` runs.
        check_ascending(PairList::Heads, &head_pairs)?;
        check_ascending(PairList::Presented, &presented)?;
        let heads = match (head_pairs.len(), contested_since) {
            (1, None) => Heads::Linear(head_pairs[0]),
            (count, Some(since)) if count > 1 => Heads::Contested {
                heads: head_pairs,
                since,
            },
            (count, since) => {
                return Err(KeyPositionPayloadError::ContestedSince {
                    heads: count,
                    present: since.is_some(),
                });
            }
        };
        let staging = match (pending_since, staged_by) {
            (Some(since), Some(by)) => Some(Staging { since, by }),
            (None, None) => None,
            (pending_since, staged_by) => {
                return Err(KeyPositionPayloadError::StagedBy {
                    pending_since: pending_since.is_some(),
                    staged_by: staged_by.is_some(),
                });
            }
        };
        Ok(Self::new(KeyPositionRecordedFields {
            identifier,
            heads,
            presented,
            staging,
        })?)
    }

    /// The payload's bytes: the one encoding [`Self::decode`] accepts for
    /// this payload.
    #[must_use]
    pub fn encode(&self) -> EventPayload {
        let fields = &self.fields;
        let mut out = Vec::with_capacity(MAX_PAYLOAD_LEN);
        out.push(0x90 | 6);
        put_identifier(&mut out, &fields.identifier);
        put_pairs(&mut out, fields.heads.pairs());
        put_optional_uint(&mut out, fields.heads.contested_since());
        put_pairs(&mut out, &fields.presented);
        match &fields.staging {
            Some(staging) => {
                put_uint(&mut out, staging.since);
                put_identifier(&mut out, &staging.by);
            }
            None => out.extend_from_slice(&[0xc0, 0xc0]),
        }
        EventPayload { data: out }
    }

    /// The identity whose position the leaf records.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.fields.identifier
    }

    /// The heads, and `contested_since` when there is more than one.
    #[must_use]
    pub const fn heads(&self) -> &Heads {
        &self.fields.heads
    }

    /// The `presented` tips, in ascending byte order of `event_digest`.
    #[must_use]
    pub fn presented(&self) -> &[HeadPair] {
        &self.fields.presented
    }

    /// `pending_since` and `staged_by`, or `None` when the position is not
    /// staged.
    #[must_use]
    pub const fn staging(&self) -> Option<&Staging> {
        self.fields.staging.as_ref()
    }

    /// The items.
    #[must_use]
    pub fn into_fields(self) -> KeyPositionRecordedFields {
        self.fields
    }
}

/// Sorts `pairs` by `event_digest` and refuses a repeated digest.
fn sort_by_digest(list: PairList, pairs: &mut [HeadPair]) -> Result<(), KeyPositionFieldsError> {
    pairs.sort_unstable_by_key(|pair| pair.event_digest);
    if pairs
        .windows(2)
        .any(|pair| pair[0].event_digest == pair[1].event_digest)
    {
        return Err(KeyPositionFieldsError::DuplicateDigest { list });
    }
    Ok(())
}

fn check_ascending(list: PairList, pairs: &[HeadPair]) -> Result<(), KeyPositionPayloadError> {
    if pairs
        .windows(2)
        .all(|pair| pair[0].event_digest < pair[1].event_digest)
    {
        Ok(())
    } else {
        Err(KeyPositionPayloadError::Order { list })
    }
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// A 56-byte identifier text: the `str 8` header and the text.
fn put_identifier(out: &mut Vec<u8>, identifier: &Identifier) {
    let text = identifier.to_string();
    out.push(0xd9);
    // An identifier's text form is 56 bytes (`03-identity.md` §3.1).
    out.push(0x38);
    out.extend_from_slice(text.as_bytes());
}

/// A list of at most eight pairs: a fixarray of two-item fixarrays.
fn put_pairs(out: &mut Vec<u8>, pairs: &[HeadPair]) {
    // `KeyPositionRecordedPayload::new` holds the length at or below 8, so
    // the fixarray form holds it and the `map_or` arm never runs.
    out.push(u8::try_from(pairs.len()).map_or(0x9f, |len| 0x90 | (len & 0x0f)));
    for pair in pairs {
        out.push(0x92);
        put_uint(out, pair.seq);
        out.push(0xc4);
        out.push(0x20);
        out.extend_from_slice(&pair.event_digest);
    }
}

fn put_optional_uint(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => put_uint(out, value),
        None => out.push(0xc0),
    }
}

/// The shortest `MessagePack` form of an unsigned integer.
fn put_uint(out: &mut Vec<u8>, value: u64) {
    let bytes = value.to_be_bytes();
    match value {
        0..=0x7f => out.push(bytes[7]),
        0x80..=0xff => out.extend_from_slice(&[0xcc, bytes[7]]),
        0x100..=0xffff => {
            out.push(0xcd);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xce);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(0xcf);
            out.extend_from_slice(&bytes);
        }
    }
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(
        &mut self,
        len: usize,
        item: KeyPositionItem,
    ) -> Result<&'a [u8], KeyPositionPayloadError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(KeyPositionPayloadError::Truncated { item })?;
        let taken = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(taken)
    }

    fn byte(&mut self, item: KeyPositionItem) -> Result<u8, KeyPositionPayloadError> {
        Ok(self.take(1, item)?[0])
    }

    /// A big-endian length or integer of `width` bytes.
    fn be(&mut self, width: usize, item: KeyPositionItem) -> Result<u64, KeyPositionPayloadError> {
        Ok(self
            .take(width, item)?
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte)))
    }

    /// A length header: `fix` is the fixed form's marker and largest length,
    /// and `wide` the 8-, 16- and 32-bit forms' markers, each `None` when the
    /// type has no such form. A length a shorter form holds is refused.
    fn length(
        &mut self,
        item: KeyPositionItem,
        fix: Option<(u8, u8)>,
        wide: [Option<u8>; 3],
    ) -> Result<u32, KeyPositionPayloadError> {
        let marker = self.byte(item)?;
        if let Some((base, max)) = fix
            && (base..=base | max).contains(&marker)
        {
            return Ok(u32::from(marker & max));
        }
        // The smallest length each wider form may carry: one above the
        // largest the next shorter form holds.
        let floor_8 = fix.map_or(0, |(_, max)| u64::from(max) + 1);
        let floor_16 = if wide[0].is_some() { 0x100 } else { floor_8 };
        let (width, floor) = match wide {
            [Some(m), _, _] if m == marker => (1, floor_8),
            [_, Some(m), _] if m == marker => (2, floor_16),
            [_, _, Some(m)] if m == marker => (4, 0x1_0000),
            _ => return Err(KeyPositionPayloadError::WrongType { item, marker }),
        };
        let len = self.be(width, item)?;
        if len < floor {
            return Err(KeyPositionPayloadError::NonCanonical { item });
        }
        u32::try_from(len).map_err(|_| KeyPositionPayloadError::NonCanonical { item })
    }

    fn array_len(&mut self, item: KeyPositionItem) -> Result<u32, KeyPositionPayloadError> {
        self.length(item, Some((0x90, 0x0f)), [None, Some(0xdc), Some(0xdd)])
    }

    fn uint(&mut self, item: KeyPositionItem) -> Result<u64, KeyPositionPayloadError> {
        let marker = self.byte(item)?;
        let (width, floor) = match marker {
            0x00..=0x7f => return Ok(u64::from(marker)),
            0xcc => (1, 0x80),
            0xcd => (2, 0x100),
            0xce => (4, 0x1_0000),
            0xcf => (8, 0x1_0000_0000),
            _ => return Err(KeyPositionPayloadError::WrongType { item, marker }),
        };
        let value = self.be(width, item)?;
        if value < floor {
            return Err(KeyPositionPayloadError::NonCanonical { item });
        }
        Ok(value)
    }

    /// Consumes a nil and returns `true`, or consumes nothing and returns
    /// `false`.
    fn nil(&mut self, item: KeyPositionItem) -> Result<bool, KeyPositionPayloadError> {
        let marker = *self
            .bytes
            .get(self.pos)
            .ok_or(KeyPositionPayloadError::Truncated { item })?;
        if marker == 0xc0 {
            self.pos += 1;
            return Ok(true);
        }
        Ok(false)
    }

    fn optional_uint(
        &mut self,
        item: KeyPositionItem,
    ) -> Result<Option<u64>, KeyPositionPayloadError> {
        if self.nil(item)? {
            return Ok(None);
        }
        self.uint(item).map(Some)
    }

    fn identifier(&mut self, which: IdentifierItem) -> Result<Identifier, KeyPositionPayloadError> {
        let item = KeyPositionItem::from(which);
        let len = self.length(
            item,
            Some((0xa0, 0x1f)),
            [Some(0xd9), Some(0xda), Some(0xdb)],
        )?;
        if usize::try_from(len).ok() != Some(IDENTIFIER_TEXT_LEN) {
            return Err(KeyPositionPayloadError::Identifier { item: which });
        }
        let text = self.take(IDENTIFIER_TEXT_LEN, item)?;
        std::str::from_utf8(text)
            .ok()
            .and_then(|text| Identifier::from_str(text).ok())
            .ok_or(KeyPositionPayloadError::Identifier { item: which })
    }

    /// A list of pairs. The count the array header states is checked against
    /// the list's bound before any list is sized.
    fn pairs(&mut self, list: PairList) -> Result<Vec<HeadPair>, KeyPositionPayloadError> {
        let item = KeyPositionItem::from(list);
        let count = self.array_len(item)?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        let least = match list {
            PairList::Heads => 1,
            PairList::Presented => 0,
        };
        if !(least..=MAX_KEY_POSITION_PAIRS).contains(&count) {
            return Err(KeyPositionPayloadError::ListCount { list, count });
        }
        let mut pairs = Vec::with_capacity(count);
        for _ in 0..count {
            let pair_len = self.array_len(item)?;
            if pair_len != 2 {
                return Err(KeyPositionPayloadError::PairLength {
                    list,
                    count: pair_len,
                });
            }
            let seq = self.uint(item)?;
            let len = self.length(item, None, [Some(0xc4), Some(0xc5), Some(0xc6)])?;
            if usize::try_from(len).ok() != Some(DIGEST_LEN) {
                return Err(KeyPositionPayloadError::DigestLength { list, len });
            }
            let mut event_digest = [0u8; DIGEST_LEN];
            event_digest.copy_from_slice(self.take(DIGEST_LEN, item)?);
            pairs.push(HeadPair { seq, event_digest });
        }
        Ok(pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), KeyPositionPayloadError>;
    type Row = (&'static str, Vec<u8>, KeyPositionPayloadError);

    // A test-only `MessagePack` writer, independent of the production encoder,
    // so each rejection row below states its bytes directly.

    fn identifier_text(byte: u8) -> String {
        Identifier::from_bytes([byte; 32]).to_string()
    }

    fn str8(text: &str) -> Vec<u8> {
        let mut out = vec![0xd9, u8::try_from(text.len()).unwrap_or(u8::MAX)];
        out.extend_from_slice(text.as_bytes());
        out
    }

    const fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    const fn head(seq: u64, byte: u8) -> HeadPair {
        HeadPair {
            seq,
            event_digest: digest(byte),
        }
    }

    fn pair(seq: &[u8], digest: [u8; 32]) -> Vec<u8> {
        let mut out = vec![0x92];
        out.extend_from_slice(seq);
        out.extend_from_slice(&[0xc4, 0x20]);
        out.extend_from_slice(&digest);
        out
    }

    fn list(pairs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x90 | u8::try_from(pairs.len()).unwrap_or(u8::MAX)];
        for pair in pairs {
            out.extend_from_slice(pair);
        }
        out
    }

    /// Nine pairs with ascending digests, each `seq` 1.
    fn nine_pairs() -> Vec<u8> {
        let pairs: Vec<Vec<u8>> = (1..=9).map(|byte| pair(&[1], digest(byte))).collect();
        list(&pairs)
    }

    /// The six items of a valid payload in which every item is present:
    /// two heads, one `presented` tip, `pending_since` and `staged_by`.
    fn items() -> [Vec<u8>; 6] {
        [
            str8(&identifier_text(1)),
            list(&[pair(&[1], digest(0x10)), pair(&[5], digest(0x20))]),
            vec![12],
            list(&[pair(&[2], digest(0x30))]),
            vec![10],
            str8(&identifier_text(2)),
        ]
    }

    fn assemble(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x90 | u8::try_from(items.len()).unwrap_or(u8::MAX)];
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    fn with(index: usize, item: Vec<u8>) -> Vec<u8> {
        let mut items = items();
        items[index] = item;
        assemble(&items)
    }

    fn decode(bytes: &[u8]) -> Result<KeyPositionRecordedPayload, KeyPositionPayloadError> {
        KeyPositionRecordedPayload::decode(&EventPayload {
            data: bytes.to_vec(),
        })
    }

    /// The fields of `items()`.
    fn fields() -> KeyPositionRecordedFields {
        KeyPositionRecordedFields {
            identifier: Identifier::from_bytes([1; 32]),
            heads: Heads::Contested {
                heads: vec![head(1, 0x10), head(5, 0x20)],
                since: 12,
            },
            presented: vec![head(2, 0x30)],
            staging: Some(Staging {
                since: 10,
                by: Identifier::from_bytes([2; 32]),
            }),
        }
    }

    fn assert_refused(rows: Vec<Row>) {
        for (name, bytes, expected) in rows {
            assert_eq!(decode(&bytes), Err(expected), "{name}");
        }
    }

    #[test]
    fn decode_reads_every_item_of_a_valid_payload() -> TestResult {
        assert_eq!(decode(&assemble(&items()))?.into_fields(), fields());
        Ok(())
    }

    #[test]
    fn encode_writes_the_bytes_the_test_writer_writes() -> TestResult {
        let payload = KeyPositionRecordedPayload::new(fields())?;
        assert_eq!(payload.encode().data, assemble(&items()));
        Ok(())
    }

    /// A linear, unstaged position: one head, and nil for `contested_since`,
    /// `pending_since` and `staged_by`.
    #[test]
    fn a_linear_unstaged_position_writes_three_nils() -> TestResult {
        let fields = KeyPositionRecordedFields {
            identifier: Identifier::from_bytes([1; 32]),
            heads: Heads::Linear(head(3, 0x10)),
            presented: Vec::new(),
            staging: None,
        };
        let bytes = assemble(&[
            str8(&identifier_text(1)),
            list(&[pair(&[3], digest(0x10))]),
            vec![0xc0],
            list(&[]),
            vec![0xc0],
            vec![0xc0],
        ]);
        assert_eq!(
            KeyPositionRecordedPayload::new(fields.clone())?
                .encode()
                .data,
            bytes
        );
        assert_eq!(decode(&bytes)?.into_fields(), fields);
        Ok(())
    }

    /// Both edges of every integer form of `MessagePack`: 0x7f and 0x80, 0xff
    /// and 0x100, 0xffff and `0x1_0000`, `0xffff_ffff` and `0x1_0000_0000`.
    #[test]
    fn integers_take_their_shortest_form_at_both_edges_of_each_form() -> TestResult {
        let cases: [(u64, &[u8]); 8] = [
            (0x7f, &[0x7f]),
            (0x80, &[0xcc, 0x80]),
            (0xff, &[0xcc, 0xff]),
            (0x100, &[0xcd, 0x01, 0x00]),
            (0xffff, &[0xcd, 0xff, 0xff]),
            (0x1_0000, &[0xce, 0x00, 0x01, 0x00, 0x00]),
            (0xffff_ffff, &[0xce, 0xff, 0xff, 0xff, 0xff]),
            (0x1_0000_0000, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        ];
        let heads: Vec<HeadPair> = cases
            .iter()
            .zip(1u8..)
            .map(|(&(seq, _), byte)| head(seq, byte))
            .collect();
        let pairs: Vec<Vec<u8>> = cases
            .iter()
            .zip(1u8..)
            .map(|(&(_, form), byte)| pair(form, digest(byte)))
            .collect();
        let bytes = assemble(&[
            str8(&identifier_text(1)),
            list(&pairs),
            vec![0xcd, 0xff, 0xff],
            list(&[]),
            vec![0xcc, 0xff],
            str8(&identifier_text(2)),
        ]);
        let fields = KeyPositionRecordedFields {
            identifier: Identifier::from_bytes([1; 32]),
            heads: Heads::Contested {
                heads,
                since: 0xffff,
            },
            presented: Vec::new(),
            staging: Some(Staging {
                since: 0xff,
                by: Identifier::from_bytes([2; 32]),
            }),
        };
        let payload = KeyPositionRecordedPayload::new(fields.clone())?;
        assert_eq!(payload.encode().data, bytes);
        assert_eq!(decode(&bytes)?.into_fields(), fields);
        Ok(())
    }

    /// Each row writes a header or an integer in a form one size wider than
    /// its shortest, holding the largest value the shorter form holds.
    #[test]
    fn decode_refuses_each_header_or_integer_in_a_wider_form() {
        use KeyPositionItem as I;
        use KeyPositionPayloadError as E;
        let head_seq = |seq: &[u8]| {
            with(
                1,
                list(&[pair(seq, digest(0x10)), pair(&[5], digest(0x20))]),
            )
        };
        let mut array16 = vec![0xdc, 0x00, 0x06];
        array16.extend_from_slice(&assemble(&items())[1..]);
        let mut array32 = vec![0xdd, 0x00, 0x00, 0x00, 0x06];
        array32.extend_from_slice(&assemble(&items())[1..]);
        let mut str16 = vec![0xda, 0x00, 0x38];
        str16.extend_from_slice(identifier_text(1).as_bytes());
        let mut str32 = vec![0xdb, 0x00, 0x00, 0x00, 0x38];
        str32.extend_from_slice(identifier_text(1).as_bytes());
        let mut bin16 = vec![0x92, 0x01, 0xc5, 0x00, 0x20];
        bin16.extend_from_slice(&digest(0x10));
        let mut bin32 = vec![0x92, 0x01, 0xc6, 0x00, 0x00, 0x00, 0x20];
        bin32.extend_from_slice(&digest(0x10));
        let second = pair(&[5], digest(0x20));
        assert_refused(vec![
            (
                "an array 16 header for six items",
                array16,
                E::NonCanonical { item: I::Payload },
            ),
            (
                "an array 32 header for six items",
                array32,
                E::NonCanonical { item: I::Payload },
            ),
            (
                "a str 16 identifier header",
                with(0, str16),
                E::NonCanonical {
                    item: I::Identifier,
                },
            ),
            (
                "a str 32 identifier header",
                with(0, str32),
                E::NonCanonical {
                    item: I::Identifier,
                },
            ),
            (
                "a bin 16 digest header",
                with(1, list(&[bin16, second.clone()])),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a bin 32 digest header",
                with(1, list(&[bin32, second])),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 1 in the 8-bit form",
                head_seq(&[0xcc, 0x01]),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 0x7f in the 8-bit form",
                head_seq(&[0xcc, 0x7f]),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 0xff in the 16-bit form",
                head_seq(&[0xcd, 0x00, 0xff]),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 0xffff in the 32-bit form",
                head_seq(&[0xce, 0x00, 0x00, 0xff, 0xff]),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 0xffff_ffff in the 64-bit form",
                head_seq(&[0xcf, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "contested_since 12 in the 16-bit form",
                with(2, vec![0xcd, 0x00, 0x0c]),
                E::NonCanonical {
                    item: I::ContestedSince,
                },
            ),
            (
                "a presented seq of 2 in the 8-bit form",
                with(3, list(&[pair(&[0xcc, 0x02], digest(0x10))])),
                E::NonCanonical { item: I::Presented },
            ),
        ]);
    }

    /// Each row breaks one rule of the array, `identifier`, or the input's
    /// end.
    #[test]
    fn decode_refuses_each_malformed_frame_or_identifier() {
        use IdentifierItem as Id;
        use KeyPositionItem as I;
        use KeyPositionPayloadError as E;
        let mut truncated = assemble(&items());
        truncated.pop();
        let mut trailing = assemble(&items());
        trailing.push(0x00);
        let mut map_header = assemble(&items());
        map_header[0] = 0x86;
        // The largest count a fixarray holds, the top of its marker range.
        let mut fifteen_items = assemble(&items());
        fifteen_items[0] = 0x9f;
        let mut uppercase = identifier_text(1);
        uppercase.replace_range(5..6, &uppercase[5..6].to_uppercase());
        let mut seven_items = items().to_vec();
        seven_items.push(vec![0xc0]);
        // A 55-byte header over a whole 56-byte identifier: a reader that
        // took 56 bytes would read a valid payload.
        let mut short_header = vec![0xd9, 0x37];
        short_header.extend_from_slice(identifier_text(1).as_bytes());
        let mut bin_identifier = vec![0xc4, 0x38];
        bin_identifier.extend_from_slice(identifier_text(1).as_bytes());
        assert_refused(vec![
            (
                "a map, not an array",
                map_header,
                E::WrongType {
                    item: I::Payload,
                    marker: 0x86,
                },
            ),
            (
                "a fixarray header of fifteen items",
                fifteen_items,
                E::ItemCount { count: 15 },
            ),
            (
                "five items",
                assemble(&items()[..5]),
                E::ItemCount { count: 5 },
            ),
            (
                "seven items",
                assemble(&seven_items),
                E::ItemCount { count: 7 },
            ),
            (
                "an identifier header one byte short",
                with(0, short_header),
                E::Identifier {
                    item: Id::Identifier,
                },
            ),
            (
                "a 55-byte identifier",
                with(0, str8(&identifier_text(1)[..55])),
                E::Identifier {
                    item: Id::Identifier,
                },
            ),
            (
                "an identifier with an uppercase letter",
                with(0, str8(&uppercase)),
                E::Identifier {
                    item: Id::Identifier,
                },
            ),
            (
                "an identifier as a binary",
                with(0, bin_identifier),
                E::WrongType {
                    item: I::Identifier,
                    marker: 0xc4,
                },
            ),
            (
                "a byte after the array",
                trailing,
                E::TrailingBytes { extra: 1 },
            ),
            (
                "the last byte missing",
                truncated,
                E::Truncated { item: I::StagedBy },
            ),
        ]);
    }

    /// Each row breaks one rule of an optional item: its type, or the form of
    /// `staged_by`.
    #[test]
    fn decode_refuses_each_malformed_optional_item() {
        use IdentifierItem as Id;
        use KeyPositionItem as I;
        use KeyPositionPayloadError as E;
        assert_refused(vec![
            (
                "a 55-byte staged_by",
                with(5, str8(&identifier_text(2)[..55])),
                E::Identifier { item: Id::StagedBy },
            ),
            (
                "pending_since as an array",
                with(4, vec![0x90]),
                E::WrongType {
                    item: I::PendingSince,
                    marker: 0x90,
                },
            ),
            (
                "staged_by as an integer",
                with(5, vec![0x07]),
                E::WrongType {
                    item: I::StagedBy,
                    marker: 0x07,
                },
            ),
        ]);
    }

    /// Each row breaks one rule of a pair list: its count, a pair's length, a
    /// digest's length, or a seq's type.
    #[test]
    fn decode_refuses_each_malformed_pair_list() {
        use KeyPositionPayloadError as E;
        use PairList as L;
        let mut three_items = pair(&[1], digest(0x10));
        three_items[0] = 0x93;
        three_items.push(0x00);
        let mut short_digest = vec![0x92, 0x01, 0xc4, 0x1f];
        short_digest.extend_from_slice(&[0x10; 31]);
        let second = pair(&[5], digest(0x20));
        assert_refused(vec![
            (
                "no head",
                with(1, list(&[])),
                E::ListCount {
                    list: L::Heads,
                    count: 0,
                },
            ),
            (
                "nine heads",
                with(1, nine_pairs()),
                E::ListCount {
                    list: L::Heads,
                    count: 9,
                },
            ),
            (
                "heads stating 2^32 - 1 pairs",
                with(1, vec![0xdd, 0xff, 0xff, 0xff, 0xff]),
                E::ListCount {
                    list: L::Heads,
                    count: 0xffff_ffff,
                },
            ),
            (
                "nine presented tips",
                with(3, nine_pairs()),
                E::ListCount {
                    list: L::Presented,
                    count: 9,
                },
            ),
            (
                "presented stating 2^32 - 1 pairs",
                with(3, vec![0xdd, 0xff, 0xff, 0xff, 0xff]),
                E::ListCount {
                    list: L::Presented,
                    count: 0xffff_ffff,
                },
            ),
            (
                "a pair of three items",
                with(1, list(&[three_items, second.clone()])),
                E::PairLength {
                    list: L::Heads,
                    count: 3,
                },
            ),
            (
                "a 31-byte digest",
                with(1, list(&[short_digest, second.clone()])),
                E::DigestLength {
                    list: L::Heads,
                    len: 31,
                },
            ),
            (
                "a signed seq",
                with(1, list(&[pair(&[0xd0, 0x01], digest(0x10)), second])),
                E::WrongType {
                    item: KeyPositionItem::Heads,
                    marker: 0xd0,
                },
            ),
        ]);
    }

    /// Each row breaks one rule that reads the decoded items together.
    #[test]
    fn decode_refuses_items_that_break_a_rule_across_items() {
        use KeyPositionPayloadError as E;
        use PairList as L;
        assert_refused(vec![
            (
                "heads in descending digest order",
                with(
                    1,
                    list(&[pair(&[5], digest(0x20)), pair(&[1], digest(0x10))]),
                ),
                E::Order { list: L::Heads },
            ),
            (
                "two heads with one digest",
                with(
                    1,
                    list(&[pair(&[1], digest(0x10)), pair(&[5], digest(0x10))]),
                ),
                E::Order { list: L::Heads },
            ),
            (
                "presented in descending digest order",
                with(
                    3,
                    list(&[pair(&[2], digest(0x40)), pair(&[3], digest(0x30))]),
                ),
                E::Order { list: L::Presented },
            ),
            (
                "two heads and no contested_since",
                with(2, vec![0xc0]),
                E::ContestedSince {
                    heads: 2,
                    present: false,
                },
            ),
            (
                "one head and a contested_since",
                with(1, list(&[pair(&[1], digest(0x10))])),
                E::ContestedSince {
                    heads: 1,
                    present: true,
                },
            ),
            (
                "staged_by without pending_since",
                with(4, vec![0xc0]),
                E::StagedBy {
                    pending_since: false,
                    staged_by: true,
                },
            ),
            (
                "pending_since without staged_by",
                with(5, vec![0xc0]),
                E::StagedBy {
                    pending_since: true,
                    staged_by: false,
                },
            ),
        ]);
    }

    /// No input panics the decoder, and every input it accepts re-encodes to
    /// the same bytes. The inputs are a valid payload with one to four bytes
    /// changed, inserted or removed, from a fixed seed; the wide-form rows of
    /// `decode_refuses_each_header_or_integer_in_a_wider_form` cover forms
    /// four edits cannot reach.
    #[test]
    fn decode_never_panics_and_re_encodes_each_accepted_input_within_four_edits() {
        use rand::{Rng, SeedableRng};
        let base = assemble(&items());
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5c9_401);
        let mut accepted = 0usize;
        for _ in 0..20_000 {
            let mut bytes = base.clone();
            for _ in 0..rng.gen_range(1..=4) {
                let at = rng.gen_range(0..=bytes.len());
                match rng.gen_range(0..3) {
                    0 if at < bytes.len() => bytes[at] = rng.r#gen(),
                    1 => bytes.insert(at, rng.r#gen()),
                    _ if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ => {}
                }
            }
            if let Ok(payload) = decode(&bytes) {
                accepted += 1;
                assert_eq!(payload.encode().data, bytes);
            }
        }
        // Changes inside a digest or a seq keep the payload valid, so the
        // loop reaches the re-encoding assertion.
        assert!(accepted > 0);
    }

    /// `new` given heads and tips in descending digest order writes the
    /// payload in ascending order.
    #[test]
    fn new_puts_heads_and_presented_in_ascending_digest_order() -> TestResult {
        let mut reversed = fields();
        reversed.heads = Heads::Contested {
            heads: vec![head(5, 0x20), head(1, 0x10)],
            since: 12,
        };
        reversed.presented = vec![head(3, 0x40), head(2, 0x30)];
        let mut items = items();
        items[3] = list(&[pair(&[2], digest(0x30)), pair(&[3], digest(0x40))]);
        let payload = KeyPositionRecordedPayload::new(reversed)?;
        assert_eq!(payload.encode().data, assemble(&items));
        assert_eq!(payload.heads().pairs(), &[head(1, 0x10), head(5, 0x20)][..]);
        assert_eq!(payload.presented(), &[head(2, 0x30), head(3, 0x40)][..]);
        Ok(())
    }

    #[test]
    fn new_refuses_a_repeated_digest_in_each_list() {
        let mut heads = fields();
        heads.heads = Heads::Contested {
            heads: vec![head(1, 0x10), head(5, 0x10)],
            since: 12,
        };
        let mut presented = fields();
        presented.presented = vec![head(2, 0x30), head(3, 0x30)];
        for (fields, list) in [(heads, PairList::Heads), (presented, PairList::Presented)] {
            assert_eq!(
                KeyPositionRecordedPayload::new(fields),
                Err(KeyPositionFieldsError::DuplicateDigest { list })
            );
        }
    }

    #[test]
    fn new_refuses_fields_outside_the_count_bounds() {
        let pairs =
            |count: u8| -> Vec<HeadPair> { (1..=count).map(|byte| head(1, byte)).collect() };
        let mut one_contested = fields();
        one_contested.heads = Heads::Contested {
            heads: pairs(1),
            since: 12,
        };
        let mut nine_contested = fields();
        nine_contested.heads = Heads::Contested {
            heads: pairs(9),
            since: 12,
        };
        let mut nine_presented = fields();
        nine_presented.presented = pairs(9);
        for (fields, expected) in [
            (
                one_contested,
                KeyPositionFieldsError::ContestedHeadCount { count: 1 },
            ),
            (
                nine_contested,
                KeyPositionFieldsError::ContestedHeadCount { count: 9 },
            ),
            (
                nine_presented,
                KeyPositionFieldsError::PresentedCount { count: 9 },
            ),
        ] {
            assert_eq!(KeyPositionRecordedPayload::new(fields), Err(expected));
        }
    }

    #[test]
    fn eight_heads_and_eight_presented_tips_are_accepted() -> TestResult {
        let pairs = |from: u8| -> Vec<HeadPair> {
            (from..from + 8).map(|byte| head(u64::MAX, byte)).collect()
        };
        let mut largest = fields();
        largest.heads = Heads::Contested {
            heads: pairs(1),
            since: u64::MAX,
        };
        largest.presented = pairs(0x40);
        largest.staging = Some(Staging {
            since: u64::MAX,
            by: Identifier::from_bytes([2; 32]),
        });
        let bytes = KeyPositionRecordedPayload::new(largest.clone())?
            .encode()
            .data;
        assert_eq!(bytes.len(), MAX_PAYLOAD_LEN);
        assert_eq!(decode(&bytes)?.into_fields(), largest);
        Ok(())
    }
}
