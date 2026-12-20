//! The `KeyPositionRecorded` payload (`09-security-model.md` §9.7.1, "Where
//! advances ride"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step
//! 1.6, "With key-history advances"; `25-test-vectors.md` Vector 80).
//!
//! The payload is the positional `rmp_serde` array of six items, `[identifier,
//! heads, contested_since, presented, pending_since, staged_by]`: each
//! identifier a 56-character text form, each pair of `heads` and `presented`
//! a two-item array `[seq, event_digest]` whose digest is a 32-byte binary,
//! and each optional item nil when absent. A receiver compares the payload it
//! derives with the received one byte for byte, so one position has exactly
//! one encoding: every header and integer takes its shortest `MessagePack` form,
//! the form `rmp_serde` writes, and both lists are in strictly ascending byte
//! order of `event_digest`.
//!
//! [`KeyPositionRecordedPayload::decode`] reads each array header and checks
//! its count before it sizes a list, so no input makes it allocate more than
//! [`MAX_KEY_POSITION_PAIRS`] pairs per list.

use std::str::FromStr;

use scp_did::Identifier;

/// The most pairs `heads` or `presented` holds: `MAX_RETAINED_SUFFIXES` of
/// `09-security-model.md` §9.18.17.
pub const MAX_KEY_POSITION_PAIRS: usize = 8;

/// The six items of the payload array.
const ITEMS: u32 = 6;

/// The length of an identifier's text form (`03-identity.md` §3.1).
const IDENTIFIER_TEXT_LEN: usize = 56;

/// The length of an event digest (`09-security-model.md` §9.7.4.2 R9).
const DIGEST_LEN: usize = 32;

/// One `(seq, event_digest)` pair of a key position: an event's sequence
/// number and its digest under `09-security-model.md` §9.7.4.2 R9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeadPair {
    /// The event's sequence number.
    pub seq: u64,
    /// The event's digest.
    pub event_digest: [u8; 32],
}

/// The six items of a `KeyPositionRecorded` payload, the input of
/// [`KeyPositionRecordedPayload::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPositionRecordedFields {
    /// The identity whose position the leaf records.
    pub identifier: Identifier,
    /// One to [`MAX_KEY_POSITION_PAIRS`] heads, in strictly ascending byte
    /// order of `event_digest`.
    pub heads: Vec<HeadPair>,
    /// The sending epoch of the Commit that first recorded more than one
    /// head: present exactly when `heads` holds more than one pair.
    pub contested_since: Option<u64>,
    /// Zero to [`MAX_KEY_POSITION_PAIRS`] tips of a chain being re-presented,
    /// in strictly ascending byte order of `event_digest`.
    pub presented: Vec<HeadPair>,
    /// The sending epoch of the Commit that last staged the position.
    pub pending_since: Option<u64>,
    /// The committer of the Commit that last set `pending_since`: present
    /// exactly when `pending_since` is.
    pub staged_by: Option<Identifier>,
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

/// The item of the payload a [`KeyPositionPayloadError`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadItem {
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

/// Why bytes or fields are not a `KeyPositionRecorded` payload.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyPositionPayloadError {
    /// The bytes end inside `item`.
    #[error("the payload ends inside {item:?}")]
    Truncated {
        /// The item being read.
        item: PayloadItem,
    },
    /// `item` starts with a `MessagePack` marker its type does not allow.
    #[error("{item:?} starts with marker {marker:#04x}, which its type does not allow")]
    WrongType {
        /// The item being read.
        item: PayloadItem,
        /// The marker byte read.
        marker: u8,
    },
    /// A header or an integer in `item` is not in its shortest `MessagePack`
    /// form.
    #[error("{item:?} holds a header or an integer that is not in its shortest form")]
    NonCanonical {
        /// The item being read.
        item: PayloadItem,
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
        /// `Identifier` or `StagedBy`.
        item: PayloadItem,
    },
    /// A pair in `item` is not a two-item array.
    #[error("a pair of {item:?} holds {count} items, not 2")]
    PairLength {
        /// `Heads` or `Presented`.
        item: PayloadItem,
        /// The item count the pair's array header states.
        count: u32,
    },
    /// An event digest in `item` is not 32 bytes.
    #[error("an event digest of {item:?} is {len} bytes, not 32")]
    DigestLength {
        /// `Heads` or `Presented`.
        item: PayloadItem,
        /// The length the binary header states.
        len: u32,
    },
    /// `heads` holds no pair or more than [`MAX_KEY_POSITION_PAIRS`].
    #[error("heads holds {count} pairs, not 1 to 8")]
    HeadCount {
        /// The number of pairs.
        count: usize,
    },
    /// `presented` holds more than [`MAX_KEY_POSITION_PAIRS`] pairs.
    #[error("presented holds {count} pairs, more than 8")]
    PresentedCount {
        /// The number of pairs.
        count: usize,
    },
    /// `item` is not in strictly ascending byte order of `event_digest`.
    #[error("{item:?} is not in strictly ascending byte order of event_digest")]
    Order {
        /// `Heads` or `Presented`.
        item: PayloadItem,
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
}

impl KeyPositionRecordedPayload {
    /// The payload of `fields`.
    ///
    /// # Errors
    ///
    /// [`KeyPositionPayloadError::HeadCount`],
    /// [`KeyPositionPayloadError::PresentedCount`],
    /// [`KeyPositionPayloadError::Order`],
    /// [`KeyPositionPayloadError::ContestedSince`] or
    /// [`KeyPositionPayloadError::StagedBy`] for the first rule of
    /// `09-security-model.md` §9.7.1 the fields break, in that order.
    pub fn new(fields: KeyPositionRecordedFields) -> Result<Self, KeyPositionPayloadError> {
        check_head_count(fields.heads.len())?;
        check_presented_count(fields.presented.len())?;
        check_order(PayloadItem::Heads, &fields.heads)?;
        check_order(PayloadItem::Presented, &fields.presented)?;
        let contested = fields.heads.len() > 1;
        if contested != fields.contested_since.is_some() {
            return Err(KeyPositionPayloadError::ContestedSince {
                heads: fields.heads.len(),
                present: fields.contested_since.is_some(),
            });
        }
        if fields.pending_since.is_some() != fields.staged_by.is_some() {
            return Err(KeyPositionPayloadError::StagedBy {
                pending_since: fields.pending_since.is_some(),
                staged_by: fields.staged_by.is_some(),
            });
        }
        Ok(Self { fields })
    }

    /// Reads a payload from its bytes.
    ///
    /// # Errors
    ///
    /// A [`KeyPositionPayloadError`] naming the first item, in array order,
    /// whose bytes break a rule, or an error of [`Self::new`] when the six
    /// items decode but break a rule that reads more than one of them.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyPositionPayloadError> {
        let mut reader = Reader { bytes, pos: 0 };
        let count = reader.array_len(PayloadItem::Payload)?;
        if count != ITEMS {
            return Err(KeyPositionPayloadError::ItemCount { count });
        }
        let identifier = reader.identifier(PayloadItem::Identifier)?;
        let heads = reader.pairs(PayloadItem::Heads, check_head_count)?;
        let contested_since = reader.optional_uint(PayloadItem::ContestedSince)?;
        let presented = reader.pairs(PayloadItem::Presented, check_presented_count)?;
        let pending_since = reader.optional_uint(PayloadItem::PendingSince)?;
        let staged_by = if reader.nil(PayloadItem::StagedBy)? {
            None
        } else {
            Some(reader.identifier(PayloadItem::StagedBy)?)
        };
        let extra = bytes.len() - reader.pos;
        if extra != 0 {
            return Err(KeyPositionPayloadError::TrailingBytes { extra });
        }
        Self::new(KeyPositionRecordedFields {
            identifier,
            heads,
            contested_since,
            presented,
            pending_since,
            staged_by,
        })
    }

    /// The payload's bytes: the one encoding [`Self::decode`] accepts for
    /// these fields.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.fields;
        // 1 + 58 + 2 × (1 + 8 × 44) + 2 × 9 + 58 = 841 bytes at most.
        let mut out = Vec::with_capacity(841);
        out.push(0x90 | 6);
        put_identifier(&mut out, &fields.identifier);
        put_pairs(&mut out, &fields.heads);
        put_optional_uint(&mut out, fields.contested_since);
        put_pairs(&mut out, &fields.presented);
        put_optional_uint(&mut out, fields.pending_since);
        match &fields.staged_by {
            Some(staged_by) => put_identifier(&mut out, staged_by),
            None => out.push(0xc0),
        }
        out
    }

    /// The identity whose position the leaf records.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.fields.identifier
    }

    /// The heads, in ascending byte order of `event_digest`.
    #[must_use]
    pub fn heads(&self) -> &[HeadPair] {
        &self.fields.heads
    }

    /// `contested_since`, present exactly when there is more than one head.
    #[must_use]
    pub const fn contested_since(&self) -> Option<u64> {
        self.fields.contested_since
    }

    /// The `presented` tips, in ascending byte order of `event_digest`.
    #[must_use]
    pub fn presented(&self) -> &[HeadPair] {
        &self.fields.presented
    }

    /// `pending_since`.
    #[must_use]
    pub const fn pending_since(&self) -> Option<u64> {
        self.fields.pending_since
    }

    /// `staged_by`, present exactly when `pending_since` is.
    #[must_use]
    pub const fn staged_by(&self) -> Option<&Identifier> {
        self.fields.staged_by.as_ref()
    }

    /// The six items.
    #[must_use]
    pub fn into_fields(self) -> KeyPositionRecordedFields {
        self.fields
    }
}

const fn check_head_count(count: usize) -> Result<(), KeyPositionPayloadError> {
    if count == 0 || count > MAX_KEY_POSITION_PAIRS {
        return Err(KeyPositionPayloadError::HeadCount { count });
    }
    Ok(())
}

const fn check_presented_count(count: usize) -> Result<(), KeyPositionPayloadError> {
    if count > MAX_KEY_POSITION_PAIRS {
        return Err(KeyPositionPayloadError::PresentedCount { count });
    }
    Ok(())
}

fn check_order(item: PayloadItem, pairs: &[HeadPair]) -> Result<(), KeyPositionPayloadError> {
    if pairs
        .windows(2)
        .all(|pair| pair[0].event_digest < pair[1].event_digest)
    {
        Ok(())
    } else {
        Err(KeyPositionPayloadError::Order { item })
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
    fn take(&mut self, len: usize, item: PayloadItem) -> Result<&'a [u8], KeyPositionPayloadError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(KeyPositionPayloadError::Truncated { item })?;
        let taken = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(taken)
    }

    fn byte(&mut self, item: PayloadItem) -> Result<u8, KeyPositionPayloadError> {
        Ok(self.take(1, item)?[0])
    }

    /// A big-endian length or integer of `width` bytes.
    fn be(&mut self, width: usize, item: PayloadItem) -> Result<u64, KeyPositionPayloadError> {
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
        item: PayloadItem,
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

    fn array_len(&mut self, item: PayloadItem) -> Result<u32, KeyPositionPayloadError> {
        self.length(item, Some((0x90, 0x0f)), [None, Some(0xdc), Some(0xdd)])
    }

    fn uint(&mut self, item: PayloadItem) -> Result<u64, KeyPositionPayloadError> {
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
    fn nil(&mut self, item: PayloadItem) -> Result<bool, KeyPositionPayloadError> {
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

    fn optional_uint(&mut self, item: PayloadItem) -> Result<Option<u64>, KeyPositionPayloadError> {
        if self.nil(item)? {
            return Ok(None);
        }
        self.uint(item).map(Some)
    }

    fn identifier(&mut self, item: PayloadItem) -> Result<Identifier, KeyPositionPayloadError> {
        let len = self.length(
            item,
            Some((0xa0, 0x1f)),
            [Some(0xd9), Some(0xda), Some(0xdb)],
        )?;
        if usize::try_from(len).ok() != Some(IDENTIFIER_TEXT_LEN) {
            return Err(KeyPositionPayloadError::Identifier { item });
        }
        let text = self.take(IDENTIFIER_TEXT_LEN, item)?;
        std::str::from_utf8(text)
            .ok()
            .and_then(|text| Identifier::from_str(text).ok())
            .ok_or(KeyPositionPayloadError::Identifier { item })
    }

    /// A list of pairs. `check` bounds the count the array header states
    /// before any list is sized.
    fn pairs(
        &mut self,
        item: PayloadItem,
        check: fn(usize) -> Result<(), KeyPositionPayloadError>,
    ) -> Result<Vec<HeadPair>, KeyPositionPayloadError> {
        let count = self.array_len(item)?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        check(count)?;
        let mut pairs = Vec::with_capacity(count);
        for _ in 0..count {
            let pair_len = self.array_len(item)?;
            if pair_len != 2 {
                return Err(KeyPositionPayloadError::PairLength {
                    item,
                    count: pair_len,
                });
            }
            let seq = self.uint(item)?;
            let len = self.length(item, None, [Some(0xc4), Some(0xc5), Some(0xc6)])?;
            if usize::try_from(len).ok() != Some(DIGEST_LEN) {
                return Err(KeyPositionPayloadError::DigestLength { item, len });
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

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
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

    fn fields() -> KeyPositionRecordedFields {
        KeyPositionRecordedFields {
            identifier: Identifier::from_bytes([1; 32]),
            heads: vec![
                HeadPair {
                    seq: 1,
                    event_digest: digest(0x10),
                },
                HeadPair {
                    seq: 5,
                    event_digest: digest(0x20),
                },
            ],
            contested_since: Some(12),
            presented: vec![HeadPair {
                seq: 2,
                event_digest: digest(0x30),
            }],
            pending_since: Some(10),
            staged_by: Some(Identifier::from_bytes([2; 32])),
        }
    }

    #[test]
    fn decode_reads_every_item_of_a_valid_payload() -> TestResult {
        let payload = KeyPositionRecordedPayload::decode(&assemble(&items()))?;
        assert_eq!(payload.into_fields(), fields());
        Ok(())
    }

    #[test]
    fn encode_writes_the_bytes_the_test_writer_writes() -> TestResult {
        let payload = KeyPositionRecordedPayload::new(fields())?;
        assert_eq!(payload.encode(), assemble(&items()));
        Ok(())
    }

    /// Each integer form boundary of `MessagePack`: 0x7f is a positive fixint,
    /// and 0x80, 0x100, `0x1_0000` and `0x1_0000_0000` are the smallest values
    /// of the 8-, 16-, 32- and 64-bit forms.
    #[test]
    fn integers_take_their_shortest_form_at_each_boundary() -> TestResult {
        let seqs = [0x7f, 0x80, 0x100, 0x1_0000, 0x1_0000_0000_u64];
        let forms: [&[u8]; 5] = [
            &[0x7f],
            &[0xcc, 0x80],
            &[0xcd, 0x01, 0x00],
            &[0xce, 0x00, 0x01, 0x00, 0x00],
            &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0],
        ];
        let heads: Vec<HeadPair> = seqs
            .iter()
            .zip(1u8..)
            .map(|(&seq, byte)| HeadPair {
                seq,
                event_digest: digest(byte),
            })
            .collect();
        let pairs: Vec<Vec<u8>> = forms
            .iter()
            .zip(1u8..)
            .map(|(form, byte)| pair(form, digest(byte)))
            .collect();
        let bytes = assemble(&[
            str8(&identifier_text(1)),
            list(&pairs),
            vec![0xcd, 0x01, 0x00],
            list(&[]),
            vec![0xc0],
            vec![0xc0],
        ]);
        let fields = KeyPositionRecordedFields {
            identifier: Identifier::from_bytes([1; 32]),
            heads,
            contested_since: Some(0x100),
            presented: Vec::new(),
            pending_since: None,
            staged_by: None,
        };
        let payload = KeyPositionRecordedPayload::new(fields.clone())?;
        assert_eq!(payload.encode(), bytes);
        assert_eq!(
            KeyPositionRecordedPayload::decode(&bytes)?.into_fields(),
            fields
        );
        Ok(())
    }

    fn assert_refused(rows: Vec<(&str, Vec<u8>, KeyPositionPayloadError)>) {
        for (name, bytes, expected) in rows {
            assert_eq!(
                KeyPositionRecordedPayload::decode(&bytes),
                Err(expected),
                "{name}"
            );
        }
    }

    /// Each row breaks one rule of the array, the identifier, or the input's end.
    #[test]
    fn decode_refuses_each_malformed_frame_or_identifier() {
        use KeyPositionPayloadError as E;
        use PayloadItem as I;
        let mut truncated = assemble(&items());
        truncated.pop();
        let mut trailing = assemble(&items());
        trailing.push(0x00);
        let mut map_header = assemble(&items());
        map_header[0] = 0x86;
        let mut array16_header = vec![0xdc, 0x00, 0x06];
        array16_header.extend_from_slice(&assemble(&items())[1..]);
        let mut uppercase = identifier_text(1);
        uppercase.replace_range(5..6, &uppercase[5..6].to_uppercase());
        let mut seven_items = items().to_vec();
        seven_items.push(vec![0xc0]);
        // A 55-byte header over a whole 56-byte identifier: a reader that
        // took 56 bytes would read a valid payload.
        let mut short_header = vec![0xd9, 0x37];
        short_header.extend_from_slice(identifier_text(1).as_bytes());
        let mut str16 = vec![0xda, 0x00, 0x38];
        str16.extend_from_slice(identifier_text(1).as_bytes());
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
                "an array 16 header for six items",
                array16_header,
                E::NonCanonical { item: I::Payload },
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
                    item: I::Identifier,
                },
            ),
            (
                "an identifier under a str 16 header",
                with(0, str16),
                E::NonCanonical {
                    item: I::Identifier,
                },
            ),
            (
                "a 55-byte identifier",
                with(0, str8(&identifier_text(1)[..55])),
                E::Identifier {
                    item: I::Identifier,
                },
            ),
            (
                "an identifier with an uppercase letter",
                with(0, str8(&uppercase)),
                E::Identifier {
                    item: I::Identifier,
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

    /// Each row breaks one rule of a pair list (its count, a pair's length, a
    /// digest or a seq) or the type or form of an optional item.
    #[test]
    fn decode_refuses_each_malformed_pair_list_or_optional_item() {
        use KeyPositionPayloadError as E;
        use PayloadItem as I;
        let mut three_items = pair(&[1], digest(0x10));
        three_items[0] = 0x93;
        three_items.push(0x00);
        let mut short_digest = vec![0x92, 0x01, 0xc4, 0x1f];
        short_digest.extend_from_slice(&[0x10; 31]);
        let mut bin16_digest = vec![0x92, 0x01, 0xc5, 0x00, 0x20];
        bin16_digest.extend_from_slice(&digest(0x10));
        assert_refused(vec![
            ("no head", with(1, list(&[])), E::HeadCount { count: 0 }),
            (
                "nine heads",
                with(1, nine_pairs()),
                E::HeadCount { count: 9 },
            ),
            (
                "heads stating 2^32 - 1 pairs",
                with(1, vec![0xdd, 0xff, 0xff, 0xff, 0xff]),
                E::HeadCount { count: 0xffff_ffff },
            ),
            (
                "nine presented tips",
                with(3, nine_pairs()),
                E::PresentedCount { count: 9 },
            ),
            (
                "presented stating 2^32 - 1 pairs",
                with(3, vec![0xdd, 0xff, 0xff, 0xff, 0xff]),
                E::PresentedCount { count: 0xffff_ffff },
            ),
            (
                "a pair of three items",
                with(1, list(&[three_items, pair(&[5], digest(0x20))])),
                E::PairLength {
                    item: I::Heads,
                    count: 3,
                },
            ),
            (
                "a 31-byte digest",
                with(1, list(&[short_digest, pair(&[5], digest(0x20))])),
                E::DigestLength {
                    item: I::Heads,
                    len: 31,
                },
            ),
            (
                "a digest under a bin 16 header",
                with(1, list(&[bin16_digest, pair(&[5], digest(0x20))])),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a seq of 1 in the 8-bit form",
                with(
                    1,
                    list(&[pair(&[0xcc, 0x01], digest(0x10)), pair(&[5], digest(0x20))]),
                ),
                E::NonCanonical { item: I::Heads },
            ),
            (
                "a signed seq",
                with(
                    1,
                    list(&[pair(&[0xd0, 0x01], digest(0x10)), pair(&[5], digest(0x20))]),
                ),
                E::WrongType {
                    item: I::Heads,
                    marker: 0xd0,
                },
            ),
            (
                "contested_since 12 in the 16-bit form",
                with(2, vec![0xcd, 0x00, 0x0c]),
                E::NonCanonical {
                    item: I::ContestedSince,
                },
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

    /// Each row breaks one rule that reads the decoded items together.
    #[test]
    fn decode_refuses_items_that_break_a_rule_across_items() {
        use KeyPositionPayloadError as E;
        use PayloadItem as I;
        assert_refused(vec![
            (
                "heads in descending digest order",
                with(
                    1,
                    list(&[pair(&[5], digest(0x20)), pair(&[1], digest(0x10))]),
                ),
                E::Order { item: I::Heads },
            ),
            (
                "two heads with one digest",
                with(
                    1,
                    list(&[pair(&[1], digest(0x10)), pair(&[5], digest(0x10))]),
                ),
                E::Order { item: I::Heads },
            ),
            (
                "presented in descending digest order",
                with(
                    3,
                    list(&[pair(&[2], digest(0x40)), pair(&[3], digest(0x30))]),
                ),
                E::Order { item: I::Presented },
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

    /// No input panics the decoder, and every input it accepts is the one
    /// encoding of what it read. The inputs are a valid payload with up to
    /// four bytes changed, inserted or removed, from a fixed seed.
    #[test]
    fn decode_never_panics_and_accepts_only_canonical_bytes() {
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
            if let Ok(payload) = KeyPositionRecordedPayload::decode(&bytes) {
                accepted += 1;
                assert_eq!(payload.encode(), bytes);
            }
        }
        // Changes inside a digest or a seq keep the payload valid, so the
        // loop reaches the re-encoding assertion.
        assert!(accepted > 0);
    }

    #[test]
    fn new_refuses_fields_outside_the_count_bounds() {
        let pairs = |count: u8| -> Vec<HeadPair> {
            (1..=count)
                .map(|byte| HeadPair {
                    seq: 1,
                    event_digest: digest(byte),
                })
                .collect()
        };
        let mut no_head = fields();
        no_head.heads = Vec::new();
        no_head.contested_since = None;
        let mut nine_heads = fields();
        nine_heads.heads = pairs(9);
        let mut nine_presented = fields();
        nine_presented.presented = pairs(9);
        for (fields, expected) in [
            (no_head, KeyPositionPayloadError::HeadCount { count: 0 }),
            (nine_heads, KeyPositionPayloadError::HeadCount { count: 9 }),
            (
                nine_presented,
                KeyPositionPayloadError::PresentedCount { count: 9 },
            ),
        ] {
            assert_eq!(KeyPositionRecordedPayload::new(fields), Err(expected));
        }
    }

    #[test]
    fn eight_heads_and_eight_presented_tips_are_accepted() -> TestResult {
        let pairs = |from: u8| -> Vec<HeadPair> {
            (from..from + 8)
                .map(|byte| HeadPair {
                    seq: u64::MAX,
                    event_digest: digest(byte),
                })
                .collect()
        };
        let mut largest = fields();
        largest.heads = pairs(1);
        largest.presented = pairs(0x40);
        largest.contested_since = Some(u64::MAX);
        largest.pending_since = Some(u64::MAX);
        let payload = KeyPositionRecordedPayload::new(largest.clone())?;
        let bytes = payload.encode();
        assert_eq!(bytes.len(), 841);
        assert_eq!(
            KeyPositionRecordedPayload::decode(&bytes)?.into_fields(),
            largest
        );
        Ok(())
    }
}
