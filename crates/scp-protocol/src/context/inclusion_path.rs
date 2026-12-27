//! The RFC 6962 inclusion proof form of `05-contexts.md` §5.16.5
//! "Submission": a Commit side's rejoin proof and a join bundle's
//! checkpoint leaf (§5.12.3.1) both carry it.
//!
//! ```text
//! proof = BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖ m × hash (32)
//! ```
//!
//! The reader checks form only: verifying a proof against its root reads
//! state.

use crate::bytes::Reader;

/// An RFC 6962 inclusion proof: the leaf's index, the tree's size and the
/// audit path (§5.16.5 "Submission").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InclusionPath {
    /// The leaf's index in the tree.
    pub leaf_index: u64,
    /// The tree's size.
    pub tree_size: u64,
    /// The audit path, at most 255 hashes.
    pub path: Vec<[u8; 32]>,
}

/// Why [`InclusionPath::read`] or [`InclusionPath::encode`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InclusionPathError {
    /// The bytes end inside `BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m)`.
    Truncated,
    /// The bytes end inside the `m` hashes.
    PathTruncated,
    /// The path holds more than 255 hashes, more than `BE8(m)` counts.
    PathTooLong,
}

impl InclusionPath {
    /// The fixed bytes before the path: `BE64 ‖ BE64 ‖ BE8`.
    const HEADER_LEN: usize = 8 + 8 + 1;

    /// Reads one proof from `reader`, leaving any later bytes unread. The
    /// path count is not trusted for allocation: the vector grows only with
    /// hashes present.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, InclusionPathError> {
        let leaf_index = reader.be64().ok_or(InclusionPathError::Truncated)?;
        let tree_size = reader.be64().ok_or(InclusionPathError::Truncated)?;
        let m = reader.byte().ok_or(InclusionPathError::Truncated)?;
        let mut path = Vec::with_capacity(usize::from(m).min(reader.remaining() / 32));
        for _ in 0..m {
            path.push(reader.array().ok_or(InclusionPathError::PathTruncated)?);
        }
        Ok(Self {
            leaf_index,
            tree_size,
            path,
        })
    }

    /// The proof's bytes.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, InclusionPathError> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write(&mut out)?;
        Ok(out)
    }

    /// Appends the proof's bytes to `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), InclusionPathError> {
        let m = u8::try_from(self.path.len()).map_err(|_| InclusionPathError::PathTooLong)?;
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.tree_size.to_be_bytes());
        out.push(m);
        for hash in &self.path {
            out.extend_from_slice(hash);
        }
        Ok(())
    }

    /// The length of the proof's bytes.
    pub(crate) const fn encoded_len(&self) -> usize {
        self.path
            .len()
            .saturating_mul(32)
            .saturating_add(Self::HEADER_LEN)
    }
}
