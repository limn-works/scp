//! A genesis record's operator set and its public commitment.
//!
//! Source: `05-contexts.md` §5.16.6 "Genesis Record" and §5.16.4 "Operators
//! and Operator Set":
//!
//! ```text
//! operator_set = BE32(operator_threshold) ‖ BE32(n) ‖ n × operator (32) ‖ leaf_operator (32)
//! set_digest   = SHA-256(OPERATOR_SET_TAG ‖ operator_set)
//! genesis_hash = SHA-256(GENESIS_TAG ‖ set_digest ‖ rest_digest)
//! ```
//!
//! [`OPERATOR_SET_TAG`] and [`GENESIS_TAG`] hold the two domain separators.
//!
//! A party that holds `operator_set` and `rest_digest` recomputes
//! `genesis_hash` with [`genesis_hash_from_commitment`] (§5.16.6 "Public
//! commitment"); it reads no `genesis_rest` and no `ContextParams`. Every
//! [`OperatorSet`] value passed the operator-set checks of §5.16.6, because
//! [`OperatorSet::new`] and [`OperatorSet::decode`] run the same checks and no
//! other constructor exists.
//!
//! [`OperatorSet::decode`] rejects an `n` outside 1 to 16 before it reads an
//! operator, and it allocates nothing: the operators sit in a fixed array of
//! [`MAX_OPERATORS`] slots (`09-security-model.md` §9.10.12, "it sizes no
//! allocation from `n`").

use std::fmt;

use scp_did::Identifier;
use sha2::{Digest, Sha256};

/// The domain separator of `set_digest` (`09-security-model.md` §9.18.2).
pub const OPERATOR_SET_TAG: &[u8; 28] = b"SCP-CONTEXT-OPERATOR-SET-V1:";

/// The domain separator of `genesis_hash` (`09-security-model.md` §9.18.2).
pub const GENESIS_TAG: &[u8; 23] = b"SCP-CONTEXT-GENESIS-V2:";

/// The most operators an operator set lists (§5.16.6, "`n` is 1 to 16").
pub const MAX_OPERATORS: usize = 16;

/// The bytes of `operator_threshold` and `n`.
const OPERATOR_SET_PREFIX_LEN: usize = 4 + 4;

/// The bytes of one operator identifier, and of `leaf_operator`.
const IDENTIFIER_LEN: usize = 32;

/// Why a genesis operator set is refused. Each variant is one refusal of
/// §5.16.6 "Strict parsing" and "Public commitment"; no variant carries text
/// read from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GenesisError {
    /// The bytes end before the operator set does: `needed` bytes are the
    /// whole set, of which `len` were present.
    #[error("operator set needs {needed} bytes and {len} are present")]
    Truncated {
        /// The bytes the operator set takes, as far as the reader could
        /// compute it.
        needed: usize,
        /// The bytes present.
        len: usize,
    },
    /// `n` lies outside 1 to [`MAX_OPERATORS`].
    #[error("operator set lists {0} operators, outside 1 to 16")]
    OperatorCount(u64),
    /// The operator at `index` sorts below the one before it.
    #[error("operator {index} sorts below the operator before it")]
    OperatorsOutOfOrder {
        /// The position of the operator, from 0.
        index: usize,
    },
    /// The operator at `index` repeats the one before it.
    #[error("operator {index} repeats the operator before it")]
    RepeatedOperator {
        /// The position of the operator, from 0.
        index: usize,
    },
    /// `operator_threshold` lies outside 1 to `n`.
    #[error("operator threshold {threshold} lies outside 1 to {count}")]
    Threshold {
        /// The `operator_threshold` the set carries.
        threshold: u32,
        /// The operators the set lists.
        count: usize,
    },
    /// `leaf_operator` is none of the listed operators.
    #[error("leaf operator is not among the operators")]
    LeafOperatorNotListed,
}

/// A context's genesis operator set (§5.16.4, §5.16.6): its operators in
/// ascending byte order with none repeated, from 1 to 16 of them, a
/// threshold from 1 to their count, and a leaf operator among them.
///
/// Only [`OperatorSet::new`] and [`OperatorSet::decode`] build one, and both
/// run every check above, so no value breaks one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperatorSet {
    operator_threshold: u32,
    /// The number of listed operators, 1 to [`MAX_OPERATORS`].
    count: u8,
    /// The operators in slots `0..count`; every later slot holds
    /// [`Identifier::ZERO`], so the derived equality and hash read only the
    /// listed operators' values.
    operators: [Identifier; MAX_OPERATORS],
    leaf_operator: Identifier,
}

impl OperatorSet {
    /// Builds an operator set from its three fields.
    ///
    /// # Errors
    ///
    /// [`GenesisError::OperatorCount`] when `operators` holds 0 or more than
    /// 16 identifiers; [`GenesisError::OperatorsOutOfOrder`] or
    /// [`GenesisError::RepeatedOperator`] when they are not in strictly
    /// ascending byte order; [`GenesisError::Threshold`] when
    /// `operator_threshold` lies outside 1 to their count; and
    /// [`GenesisError::LeafOperatorNotListed`] when `leaf_operator` is none of
    /// them.
    pub fn new(
        operator_threshold: u32,
        operators: &[Identifier],
        leaf_operator: Identifier,
    ) -> Result<Self, GenesisError> {
        let count = checked_count(operators.len())?;
        let mut slots = [Identifier::ZERO; MAX_OPERATORS];
        for (slot, operator) in slots.iter_mut().zip(operators) {
            *slot = *operator;
        }
        let set = Self {
            operator_threshold,
            count,
            operators: slots,
            leaf_operator,
        };
        set.check()?;
        Ok(set)
    }

    /// Reads an operator set from the start of `bytes` and returns it with
    /// the number of bytes it took, 40 + 32n, so a caller reads what follows
    /// it.
    ///
    /// The reader rejects `n` outside 1 to 16 before it reads an operator,
    /// and it allocates nothing.
    ///
    /// # Errors
    ///
    /// [`GenesisError::Truncated`] when `bytes` end before the set does,
    /// [`GenesisError::OperatorCount`] when `n` lies outside 1 to 16, and
    /// every error [`OperatorSet::new`] returns for the fields read.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), GenesisError> {
        let truncated = |needed| GenesisError::Truncated {
            needed,
            len: bytes.len(),
        };
        let (prefix, rest) = bytes
            .split_first_chunk::<OPERATOR_SET_PREFIX_LEN>()
            .ok_or_else(|| truncated(OPERATOR_SET_PREFIX_LEN))?;
        let [t0, t1, t2, t3, n0, n1, n2, n3] = *prefix;
        let operator_threshold = u32::from_be_bytes([t0, t1, t2, t3]);
        let count = checked_count_wire(u32::from_be_bytes([n0, n1, n2, n3]))?;
        let consumed = encoded_len(count);
        let (listed, rest) = rest
            .split_at_checked(usize::from(count) * IDENTIFIER_LEN)
            .ok_or_else(|| truncated(consumed))?;
        let (leaf_operator, _) = rest
            .split_first_chunk::<IDENTIFIER_LEN>()
            .ok_or_else(|| truncated(consumed))?;
        let mut slots = [Identifier::ZERO; MAX_OPERATORS];
        for (slot, chunk) in slots.iter_mut().zip(listed.as_chunks::<IDENTIFIER_LEN>().0) {
            *slot = Identifier::from_bytes(*chunk);
        }
        let set = Self {
            operator_threshold,
            count,
            operators: slots,
            leaf_operator: Identifier::from_bytes(*leaf_operator),
        };
        set.check()?;
        Ok((set, consumed))
    }

    /// The operator set's bytes: `BE32(operator_threshold) ‖ BE32(n) ‖
    /// n × operator ‖ leaf_operator`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(encoded_len(self.count));
        out.extend_from_slice(&self.operator_threshold.to_be_bytes());
        out.extend_from_slice(&u32::from(self.count).to_be_bytes());
        for operator in self.operators() {
            out.extend_from_slice(operator.as_bytes());
        }
        out.extend_from_slice(self.leaf_operator.as_bytes());
        out
    }

    /// The record signatures a record needs (§5.16.5), from 1 to `n`.
    #[must_use]
    pub const fn operator_threshold(&self) -> u32 {
        self.operator_threshold
    }

    /// The operators, in ascending byte order.
    #[must_use]
    pub fn operators(&self) -> &[Identifier] {
        // `count` is 1 to `MAX_OPERATORS` in every value, so the range lies
        // inside the array.
        &self.operators[..usize::from(self.count)]
    }

    /// The operator whose host key attests the context leaf (§5.16.3).
    #[must_use]
    pub const fn leaf_operator(&self) -> Identifier {
        self.leaf_operator
    }

    /// Runs the operator-set checks of §5.16.6 "Public commitment" on a set
    /// whose count already lies within 1 to 16.
    fn check(&self) -> Result<(), GenesisError> {
        let listed = self.operators();
        for (index, pair) in listed.windows(2).enumerate() {
            if let [before, after] = pair {
                if after == before {
                    return Err(GenesisError::RepeatedOperator { index: index + 1 });
                }
                if after < before {
                    return Err(GenesisError::OperatorsOutOfOrder { index: index + 1 });
                }
            }
        }
        if self.operator_threshold == 0 || self.operator_threshold > u32::from(self.count) {
            return Err(GenesisError::Threshold {
                threshold: self.operator_threshold,
                count: usize::from(self.count),
            });
        }
        if !listed.contains(&self.leaf_operator) {
            return Err(GenesisError::LeafOperatorNotListed);
        }
        Ok(())
    }
}

/// Writes the threshold, the listed operators and the leaf operator; the
/// count and the unused slots stay out of the output.
impl fmt::Debug for OperatorSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorSet")
            .field("operator_threshold", &self.operator_threshold)
            .field("operators", &self.operators())
            .field("leaf_operator", &self.leaf_operator)
            .finish_non_exhaustive()
    }
}

/// `set_digest` = SHA-256([`OPERATOR_SET_TAG`] ‖ `operator_set`) (§5.16.4,
/// §5.16.6).
#[must_use]
pub fn set_digest(operator_set: &OperatorSet) -> [u8; 32] {
    Sha256::new()
        .chain_update(OPERATOR_SET_TAG)
        .chain_update(operator_set.encode())
        .finalize()
        .into()
}

/// `genesis_hash` = SHA-256([`GENESIS_TAG`] ‖ `set_digest` ‖ `rest_digest`)
/// (§5.16.6).
#[must_use]
pub fn genesis_hash(set_digest: &[u8; 32], rest_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(GENESIS_TAG)
        .chain_update(set_digest)
        .chain_update(rest_digest)
        .finalize()
        .into()
}

/// Recomputes `genesis_hash` from a genesis operator set and `rest_digest`
/// alone (§5.16.6 "Public commitment").
///
/// When the result equals a `genesis_hash` the caller authenticated
/// separately, `operator_set` is that context's genesis operator set.
#[must_use]
pub fn genesis_hash_from_commitment(
    operator_set: &OperatorSet,
    rest_digest: &[u8; 32],
) -> [u8; 32] {
    genesis_hash(&set_digest(operator_set), rest_digest)
}

/// The bytes of an operator set that lists `count` operators: 40 + 32n.
fn encoded_len(count: u8) -> usize {
    OPERATOR_SET_PREFIX_LEN + usize::from(count) * IDENTIFIER_LEN + IDENTIFIER_LEN
}

/// Narrows a list length to an operator count of 1 to [`MAX_OPERATORS`].
fn checked_count(len: usize) -> Result<u8, GenesisError> {
    match u8::try_from(len) {
        Ok(count) if (1..=MAX_OPERATORS).contains(&len) => Ok(count),
        _ => Err(GenesisError::OperatorCount(len as u64)),
    }
}

/// Narrows a wire `n` to an operator count of 1 to [`MAX_OPERATORS`].
fn checked_count_wire(n: u32) -> Result<u8, GenesisError> {
    match u8::try_from(n) {
        Ok(count) if (1..=MAX_OPERATORS).contains(&usize::from(count)) => Ok(count),
        _ => Err(GenesisError::OperatorCount(u64::from(n))),
    }
}

#[cfg(test)]
mod tests;
