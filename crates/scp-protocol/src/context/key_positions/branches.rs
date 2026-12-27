//! A join bundle's `contested_branches`: the branch frames of every
//! Contested position of the baseline's `key_positions` (`05-contexts.md`
//! §5.12.3.1, "Contested branches"; `09-security-model.md` §9.7.1, "Where
//! chain bytes come from").
//!
//! The field is `BE32(len(identifier)) ‖ identifier ‖ BE32(b) ‖ b × (BE32(f)
//! ‖ f × (BE32(len(frame)) ‖ frame))` per Contested position, in ascending
//! byte order of identifiers' text forms, and empty when no position is
//! Contested. This module reads and writes that encoding and checks its
//! shape; the reader decodes each branch's last frame only for its head
//! digest, the order of a position's branches. The tree installer
//! ([`super::KeyPositions::install`]) decodes each frame and verifies it
//! against the recorded heads.

use std::str::FromStr;

use scp_did::Identifier;

use crate::node::key_events::decode_key_event_frame;

/// The most branches one position carries: `MAX_RETAINED_SUFFIXES`, the most
/// heads a position holds (`09-security-model.md` §9.7.1, "Ranking, for
/// `heads`"; §9.18.17).
pub const MAX_CONTESTED_BRANCHES: usize = scp_event_log::payload::MAX_KEY_POSITION_PAIRS;

/// Why bytes are not a `contested_branches` field (`05-contexts.md`
/// §5.12.3.1, "Wire checks").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContestedBranchesError {
    /// The bytes end inside a length prefix or a length-prefixed value.
    #[error("contested_branches is cut short at byte {offset}")]
    Truncated {
        /// The offset at which the missing bytes start.
        offset: usize,
    },
    /// An identifier is not the text form of an identifier (`03-identity.md`
    /// §3.1).
    #[error("contested_branches names an identifier that is not a text form")]
    Identifier,
    /// An identifier does not sort after the one before it, or repeats.
    #[error("contested_branches identifiers do not ascend with no repeat at {identifier}")]
    Order {
        /// The identifier out of order.
        identifier: Identifier,
    },
    /// An identifier carries no branch, or more than
    /// [`MAX_CONTESTED_BRANCHES`].
    #[error("contested_branches gives {identifier} {count} branches")]
    BranchCount {
        /// The identity.
        identifier: Identifier,
        /// The branch count the field declares.
        count: u32,
    },
    /// A branch carries no frame, or an empty frame.
    #[error("contested_branches gives {identifier} a branch with no frame or an empty frame")]
    EmptyBranch {
        /// The identity.
        identifier: Identifier,
    },
    /// The branches of one position do not ascend in byte order of their
    /// head digests, the digest of the last event of a branch's last frame,
    /// or a branch's last frame does not decode as a key-event frame.
    #[error("contested_branches gives {identifier} branches out of head-digest order")]
    BranchOrder {
        /// The identity.
        identifier: Identifier,
    },
    /// A branch carries more frames, or a frame more bytes, than a `BE32`
    /// prefix counts.
    #[error("contested_branches gives {identifier} a branch past a BE32 count")]
    TooLong {
        /// The identity.
        identifier: Identifier,
    },
}

/// One Contested position's branches: for each branch, its key-event frames
/// from the event after the fork point to its head, in ascending `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContestedEntry {
    identifier: Identifier,
    branches: Vec<Vec<Vec<u8>>>,
}

impl ContestedEntry {
    /// The identity.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// Each branch's frames, in the field's order.
    #[must_use]
    pub fn branches(&self) -> &[Vec<Vec<u8>>] {
        &self.branches
    }
}

/// A checked `contested_branches` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContestedBranches {
    entries: Vec<ContestedEntry>,
}

impl ContestedBranches {
    /// The field holding `entries`, each an identity and its branches' frames.
    ///
    /// # Errors
    ///
    /// [`ContestedBranchesError::Order`] when the identifiers' text forms do
    /// not ascend with no repeat; [`ContestedBranchesError::BranchCount`]
    /// when an identity carries no branch or more than
    /// [`MAX_CONTESTED_BRANCHES`]; [`ContestedBranchesError::EmptyBranch`]
    /// when a branch carries no frame or an empty frame;
    /// [`ContestedBranchesError::TooLong`] when a count passes `u32::MAX`;
    /// [`ContestedBranchesError::BranchOrder`] when a position's branches do
    /// not ascend by head digest, so the writer builds no field the reader
    /// refuses.
    pub fn new(
        entries: Vec<(Identifier, Vec<Vec<Vec<u8>>>)>,
    ) -> Result<Self, ContestedBranchesError> {
        let mut checked: Vec<ContestedEntry> = Vec::with_capacity(entries.len());
        for (identifier, branches) in entries {
            check_entry(checked.last(), &identifier, &branches)?;
            check_branch_order(&identifier, &branches)?;
            checked.push(ContestedEntry {
                identifier,
                branches,
            });
        }
        Ok(Self { entries: checked })
    }

    /// Reads the field.
    ///
    /// # Errors
    ///
    /// [`ContestedBranchesError::Truncated`] when the bytes end inside a
    /// prefix or a value (trailing bytes are read as a truncated next
    /// entry); [`ContestedBranchesError::Identifier`] for a name that is
    /// not an identifier's text form, written as `Identifier` writes it;
    /// and every error of [`Self::new`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ContestedBranchesError> {
        let mut reader = Reader { bytes, offset: 0 };
        let mut entries: Vec<ContestedEntry> = Vec::new();
        while reader.offset < bytes.len() {
            let text = std::str::from_utf8(reader.field()?)
                .map_err(|_| ContestedBranchesError::Identifier)?;
            let identifier =
                Identifier::from_str(text).map_err(|_| ContestedBranchesError::Identifier)?;
            if identifier.to_string() != text {
                return Err(ContestedBranchesError::Identifier);
            }
            let count = reader.count()?;
            let declared = usize::try_from(count).unwrap_or(usize::MAX);
            if declared == 0 || declared > MAX_CONTESTED_BRANCHES {
                return Err(ContestedBranchesError::BranchCount { identifier, count });
            }
            let mut branches = Vec::with_capacity(declared);
            for _ in 0..declared {
                let frames = reader.count()?;
                // Each frame takes at least its four-byte prefix, so a count
                // above the bytes left is cut short; the check bounds the
                // allocation by the input.
                let frames = usize::try_from(frames).unwrap_or(usize::MAX);
                if frames > reader.remaining() / 4 {
                    return Err(ContestedBranchesError::Truncated {
                        offset: reader.offset,
                    });
                }
                let mut branch = Vec::with_capacity(frames);
                for _ in 0..frames {
                    branch.push(reader.field()?.to_vec());
                }
                branches.push(branch);
            }
            check_entry(entries.last(), &identifier, &branches)?;
            check_branch_order(&identifier, &branches)?;
            entries.push(ContestedEntry {
                identifier,
                branches,
            });
        }
        Ok(Self { entries })
    }

    /// The field's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in &self.entries {
            field(&mut out, entry.identifier.to_string().as_bytes());
            count(&mut out, entry.branches.len());
            for branch in &entry.branches {
                count(&mut out, branch.len());
                for frame in branch {
                    field(&mut out, frame);
                }
            }
        }
        out
    }

    /// Every entry, in ascending byte order of identifiers' text forms.
    #[must_use]
    pub fn entries(&self) -> &[ContestedEntry] {
        &self.entries
    }

    /// The branches carried for `identifier`, or `None`.
    #[must_use]
    pub fn branches(&self, identifier: &Identifier) -> Option<&[Vec<Vec<u8>>]> {
        self.entries
            .iter()
            .find(|entry| entry.identifier == *identifier)
            .map(ContestedEntry::branches)
    }
}

/// The checks one entry passes against the entry before it.
fn check_entry(
    previous: Option<&ContestedEntry>,
    identifier: &Identifier,
    branches: &[Vec<Vec<u8>>],
) -> Result<(), ContestedBranchesError> {
    if previous.is_some_and(|previous| {
        previous.identifier.to_string().as_bytes() >= identifier.to_string().as_bytes()
    }) {
        return Err(ContestedBranchesError::Order {
            identifier: *identifier,
        });
    }
    if branches.is_empty() || branches.len() > MAX_CONTESTED_BRANCHES {
        return Err(ContestedBranchesError::BranchCount {
            identifier: *identifier,
            count: u32::try_from(branches.len()).unwrap_or(u32::MAX),
        });
    }
    if branches
        .iter()
        .any(|branch| branch.is_empty() || branch.iter().any(Vec::is_empty))
    {
        return Err(ContestedBranchesError::EmptyBranch {
            identifier: *identifier,
        });
    }
    let counted = |n: usize| u32::try_from(n).is_ok();
    if !branches
        .iter()
        .all(|branch| counted(branch.len()) && branch.iter().all(|frame| counted(frame.len())))
    {
        return Err(ContestedBranchesError::TooLong {
            identifier: *identifier,
        });
    }
    Ok(())
}

/// The writer's and the reader's check that one position's branches ascend in byte order of
/// their head digests, the order of the position's `heads`, so the field
/// has one encoding (`05-contexts.md` §5.12.3.1, "Wire checks"). A branch's
/// head digest is the digest of the last event of its last frame;
/// [`check_entry`] has already refused a branch with no frame.
fn check_branch_order(
    identifier: &Identifier,
    branches: &[Vec<Vec<u8>>],
) -> Result<(), ContestedBranchesError> {
    let out_of_order = ContestedBranchesError::BranchOrder {
        identifier: *identifier,
    };
    let mut previous: Option<[u8; 32]> = None;
    for branch in branches {
        let last = branch.last().ok_or_else(|| out_of_order.clone())?;
        let frame = decode_key_event_frame(last).map_err(|_| out_of_order.clone())?;
        let head = frame
            .events()
            .last()
            .ok_or_else(|| out_of_order.clone())?
            .digest();
        if previous.is_some_and(|previous| previous >= head) {
            return Err(out_of_order);
        }
        previous = Some(head);
    }
    Ok(())
}

/// A cursor over the field's bytes.
struct Reader<'b> {
    bytes: &'b [u8],
    offset: usize,
}

impl<'b> Reader<'b> {
    /// The bytes not yet read.
    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    /// `n` bytes from the cursor.
    fn take(&mut self, n: usize) -> Result<&'b [u8], ContestedBranchesError> {
        let end = self
            .offset
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(ContestedBranchesError::Truncated {
                offset: self.offset,
            })?;
        let taken = self
            .bytes
            .get(self.offset..end)
            .ok_or(ContestedBranchesError::Truncated {
                offset: self.offset,
            })?;
        self.offset = end;
        Ok(taken)
    }

    /// A `BE32` count.
    fn count(&mut self) -> Result<u32, ContestedBranchesError> {
        let offset = self.offset;
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| ContestedBranchesError::Truncated { offset })?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// A `BE32(len) ‖ value` field's value.
    fn field(&mut self) -> Result<&'b [u8], ContestedBranchesError> {
        let len = usize::try_from(self.count()?).unwrap_or(usize::MAX);
        self.take(len)
    }
}

/// Appends `BE32(n)`. [`ContestedBranches::new`] and
/// [`ContestedBranches::decode`] refuse every count past `u32::MAX`
/// ([`ContestedBranchesError::TooLong`]), and an identifier's text form is
/// 56 bytes, so no count written here saturates.
fn count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
}

/// Appends `BE32(len(value)) ‖ value`.
fn field(out: &mut Vec<u8>, value: &[u8]) {
    count(out, value.len());
    out.extend_from_slice(value);
}
