//! `child_params`, the seventh item of a `CreateChildContext` proposal
//! record (`05-contexts.md` §5.9.1, "Proposal record"):
//!
//! ```text
//! child_params = BE32(len(c_child)) ‖ c_child ‖ creator (32) ‖ BE32(operator_threshold)
//!                ‖ BE32(n) ‖ n × (operator (32) ‖ BE8(len(role)) ‖ role) ‖ leaf_operator (32)
//! match_hash   = SHA-256("SCP-CHILD-MATCH-V1:" ‖ child_params)
//! ```
//!
//! `c_child` is the RFC 8785 bytes of the child's genesis `ContextParams`
//! (§5.12.3.5); `creator`, `operator_threshold`, the operators with their
//! roles and `leaf_operator` are the values the child's genesis record will
//! carry (§5.16.6). [`ChildParams::new`] and [`ChildParams::decode`] run
//! one set of checks, the child clauses of §5.9.1 check 3, so a value a
//! proposer builds and a value a receiver reads pass the same refusals. The
//! operator clauses are the genesis record's own check 3 functions, called
//! with `c_child`'s parameters.

use std::fmt;

use scp_did::Identifier;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::bytes::Reader;
use crate::context::genesis::{
    GenesisError, GenesisRecordError, MAX_OPERATORS, OperatorSet, check_operator_entries,
    check_operator_roles,
};
use crate::context::params::{ContextParamsWireError, GenesisParams, MAX_CONTEXT_PARAMS_BYTES};

/// The domain separator of `match_hash` (`09-security-model.md` §9.18.2).
pub const CHILD_MATCH_TAG: &[u8; 19] = b"SCP-CHILD-MATCH-V1:";

/// The bytes of one identifier: `creator`, an operator and `leaf_operator`.
const IDENTIFIER_LEN: usize = 32;

/// One operator of the child's genesis record with its role, in operator
/// order (`05-contexts.md` §5.9.1 `child_params`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildOperator {
    /// The operator's identifier.
    pub operator: Identifier,
    /// The operator's role, 1 to 64 bytes, a built-in role of `c_child`'s
    /// mode or a role of its `roles`.
    pub role: String,
}

/// The input of [`ChildParams::new`]: a flat named-field config
/// (`.docs/standards/construction.md`), every field required.
#[derive(Clone, PartialEq, Eq)]
pub struct ChildParamsConfig {
    /// The child's genesis `ContextParams` as `c_child`.
    pub c_child: GenesisParams,
    /// The child's creator, an operator whose role is `admin`.
    pub creator: Identifier,
    /// The child's `operator_threshold`, 1 to the number of operators.
    pub operator_threshold: u32,
    /// The child's operators with their roles, in ascending byte order of
    /// identifiers.
    pub operators: Vec<ChildOperator>,
    /// The operator whose host key attests the child's context leaf.
    pub leaf_operator: Identifier,
}

/// Writes every field but `c_child`, which holds the child's
/// `context_metadata_key`, as its length.
impl fmt::Debug for ChildParamsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildParamsConfig")
            .field("c_child_len", &self.c_child.c().len())
            .field("creator", &self.creator)
            .field("operator_threshold", &self.operator_threshold)
            .field("operators", &self.operators)
            .field("leaf_operator", &self.leaf_operator)
            .finish_non_exhaustive()
    }
}

/// The field of `child_params` inside which its bytes end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildParamsField {
    /// `BE32(len(c_child))`.
    CChildLength,
    /// `c_child`.
    CChild,
    /// `creator`.
    Creator,
    /// `BE32(operator_threshold)`.
    OperatorThreshold,
    /// `BE32(n)`.
    OperatorCount,
    /// Operator `index`'s identifier.
    Operator {
        /// The operator's position, from 0.
        index: usize,
    },
    /// Operator `index`'s `BE8(len(role))`.
    RoleLength {
        /// The operator's position, from 0.
        index: usize,
    },
    /// Operator `index`'s `role`.
    Role {
        /// The operator's position, from 0.
        index: usize,
    },
    /// `leaf_operator`.
    LeafOperator,
}

/// Why `child_params` are refused (`05-contexts.md` §5.9.1 check 3).
///
/// A variant carries lengths, counts, indices and field names, with one
/// exception: [`ChildParamsError::Params`] carries §5.12.3.5's error for
/// `c_child`, which can name a member or role read from `c_child` or carry
/// the parser's account of its content. No variant carries the
/// `child_params` bytes or `c_child`'s `context_metadata_key`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChildParamsError {
    /// The bytes end inside a field.
    #[error("child_params end inside {0:?}")]
    Truncated(ChildParamsField),
    /// Bytes follow `leaf_operator`.
    #[error("{0} bytes follow child_params' leaf_operator")]
    TrailingBytes(usize),
    /// The `BE32(len(c_child))` prefix exceeds `MAX_CONTEXT_PARAMS_BYTES`;
    /// it is refused before any byte of `c_child` is read.
    #[error("c_child is {0} bytes, above the {MAX_CONTEXT_PARAMS_BYTES}-byte bound")]
    CChildTooLong(u32),
    /// `c_child` fails §5.12.3.5's acceptance rule.
    #[error("c_child: {0}")]
    Params(ContextParamsWireError),
    /// The operators, `operator_threshold` or `leaf_operator` fail the
    /// operator-set checks of §5.16.6 check 3.
    #[error("child operator set: {0}")]
    OperatorSet(GenesisError),
    /// A role, `creator` or the governance clauses fail §5.16.6 check 3
    /// with `c_child`'s parameters.
    #[error("child operators: {0}")]
    Operators(GenesisRecordError),
}

/// `child_params` that passed the child clauses of `05-contexts.md` §5.9.1
/// check 3.
///
/// `c_child` passes §5.12.3.5's acceptance rule, and its operators,
/// `operator_threshold`, `creator`, `leaf_operator` and roles meet §5.16.6
/// check 3 with `c_child`'s `roles`.
///
/// Only [`ChildParams::new`] and [`ChildParams::decode`] build one, and
/// both run the same checks. Its serde form is the lowercase hexadecimal of
/// [`ChildParams::as_bytes`], and its deserializer runs
/// [`ChildParams::decode`].
#[derive(Clone, PartialEq, Eq)]
pub struct ChildParams {
    bytes: Vec<u8>,
    c_child: GenesisParams,
    creator: Identifier,
    operator_set: OperatorSet,
    /// One role per operator, in operator order.
    roles: Vec<String>,
}

impl ChildParams {
    /// Writes `child_params` from `config` after the checks
    /// [`ChildParams::decode`] runs.
    ///
    /// # Errors
    ///
    /// [`ChildParamsError::OperatorSet`] for operators, an
    /// `operator_threshold` or a `leaf_operator` [`OperatorSet::new`]
    /// refuses, and [`ChildParamsError::Operators`] for a role, a `creator`
    /// or a governance clause of §5.16.6 check 3 that `c_child` fails.
    pub fn new(config: ChildParamsConfig) -> Result<Self, ChildParamsError> {
        let ChildParamsConfig {
            c_child,
            creator,
            operator_threshold,
            operators,
            leaf_operator,
        } = config;
        let listed: Vec<Identifier> = operators.iter().map(|o| o.operator).collect();
        let operator_set = OperatorSet::new(operator_threshold, &listed, leaf_operator)
            .map_err(ChildParamsError::OperatorSet)?;
        let roles: Vec<String> = operators.into_iter().map(|o| o.role).collect();
        check(&c_child, creator, &operator_set, &roles)?;
        let bytes = encode(&c_child, creator, &operator_set, &roles)?;
        Ok(Self {
            bytes,
            c_child,
            creator,
            operator_set,
            roles,
        })
    }

    /// Reads `child_params` from `bytes`, which hold them and nothing
    /// else. The reader compares `len(c_child)` with
    /// `MAX_CONTEXT_PARAMS_BYTES` before it reads a byte of `c_child`, and
    /// `n` with 1 to 16 before it reads an operator.
    ///
    /// # Errors
    ///
    /// [`ChildParamsError::Truncated`] when the bytes end inside a field,
    /// [`ChildParamsError::TrailingBytes`] when bytes follow
    /// `leaf_operator`, [`ChildParamsError::CChildTooLong`],
    /// [`ChildParamsError::Params`] for a `c_child` §5.12.3.5 refuses, and
    /// the errors of [`ChildParams::new`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ChildParamsError> {
        use ChildParamsError::Truncated;
        let mut reader = Reader::new(bytes);
        let c_len = reader
            .be32()
            .ok_or(Truncated(ChildParamsField::CChildLength))?;
        let c_size = usize::try_from(c_len).map_err(|_| ChildParamsError::CChildTooLong(c_len))?;
        if c_size > MAX_CONTEXT_PARAMS_BYTES {
            return Err(ChildParamsError::CChildTooLong(c_len));
        }
        let c = reader
            .take(c_size)
            .ok_or(Truncated(ChildParamsField::CChild))?;
        let c_child = GenesisParams::from_wire(c.to_vec()).map_err(ChildParamsError::Params)?;
        let creator = read_identifier(&mut reader, ChildParamsField::Creator)?;
        let operator_threshold = reader
            .be32()
            .ok_or(Truncated(ChildParamsField::OperatorThreshold))?;
        let n = reader
            .be32()
            .ok_or(Truncated(ChildParamsField::OperatorCount))?;
        let count = usize::try_from(n)
            .ok()
            .filter(|count| (1..=MAX_OPERATORS).contains(count))
            .ok_or_else(|| {
                ChildParamsError::OperatorSet(GenesisError::OperatorCount(u64::from(n)))
            })?;
        let mut listed = Vec::with_capacity(count);
        let mut roles = Vec::with_capacity(count);
        for index in 0..count {
            listed.push(read_identifier(
                &mut reader,
                ChildParamsField::Operator { index },
            )?);
            let len = usize::from(
                reader
                    .byte()
                    .ok_or(Truncated(ChildParamsField::RoleLength { index }))?,
            );
            let role = reader
                .take(len)
                .ok_or(Truncated(ChildParamsField::Role { index }))?;
            let role = std::str::from_utf8(role).map_err(|_| {
                ChildParamsError::Operators(GenesisRecordError::RoleNotUtf8 { index })
            })?;
            roles.push(role.to_owned());
        }
        let leaf_operator = read_identifier(&mut reader, ChildParamsField::LeafOperator)?;
        if reader.remaining() != 0 {
            return Err(ChildParamsError::TrailingBytes(reader.remaining()));
        }
        let operator_set = OperatorSet::new(operator_threshold, &listed, leaf_operator)
            .map_err(ChildParamsError::OperatorSet)?;
        check(&c_child, creator, &operator_set, &roles)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            c_child,
            creator,
            operator_set,
            roles,
        })
    }

    /// The bytes `child_params`; [`ChildParams::decode`] of them returns an
    /// equal value.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The child's genesis `ContextParams` as `c_child`.
    #[must_use]
    pub const fn c_child(&self) -> &GenesisParams {
        &self.c_child
    }

    /// The child's creator.
    #[must_use]
    pub const fn creator(&self) -> Identifier {
        self.creator
    }

    /// The child's operators, `operator_threshold` and `leaf_operator`.
    #[must_use]
    pub const fn operator_set(&self) -> &OperatorSet {
        &self.operator_set
    }

    /// One role per operator, aligned with
    /// [`OperatorSet::operators`] of [`Self::operator_set`].
    #[must_use]
    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    /// `match_hash` = SHA-256([`CHILD_MATCH_TAG`] ‖ `child_params`)
    /// (`05-contexts.md` §5.9.1 item 7, §5.13.3).
    #[must_use]
    pub fn match_hash(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(CHILD_MATCH_TAG)
            .chain_update(&self.bytes)
            .finalize()
            .into()
    }
}

/// Writes the length of the bytes, `creator`, the operator set and the
/// roles; `c_child`, which holds the child's `context_metadata_key`, and
/// the bytes themselves stay out of the output.
impl fmt::Debug for ChildParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildParams")
            .field("len", &self.bytes.len())
            .field("creator", &self.creator)
            .field("operator_set", &self.operator_set)
            .field("roles", &self.roles)
            .finish_non_exhaustive()
    }
}

impl Serialize for ChildParams {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(&self.bytes))
    }
}

impl<'de> Deserialize<'de> for ChildParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = hex::decode(&text)
            .map_err(|_| serde::de::Error::custom("child_params is not hexadecimal"))?;
        if hex::encode(&bytes) != text {
            return Err(serde::de::Error::custom(
                "child_params is not lowercase hexadecimal",
            ));
        }
        Self::decode(&bytes).map_err(serde::de::Error::custom)
    }
}

/// The child clauses of §5.9.1 check 3 that read `c_child`: §5.16.6 check
/// 3's operator, role, `creator` and governance clauses, through the
/// functions the genesis record runs.
fn check(
    c_child: &GenesisParams,
    creator: Identifier,
    operator_set: &OperatorSet,
    roles: &[String],
) -> Result<(), ChildParamsError> {
    let listed = operator_set.operators();
    check_operator_entries(listed, roles, creator).map_err(ChildParamsError::Operators)?;
    check_operator_roles(listed, roles, creator, c_child.params())
        .map_err(ChildParamsError::Operators)
}

/// Writes `child_params` from fields that passed [`check`].
fn encode(
    c_child: &GenesisParams,
    creator: Identifier,
    operator_set: &OperatorSet,
    roles: &[String],
) -> Result<Vec<u8>, ChildParamsError> {
    let c = c_child.c();
    // `GenesisParams` holds a `c` of at most `MAX_CONTEXT_PARAMS_BYTES`, and
    // check 3 bounds every role to 64 bytes, so both lengths fit.
    let c_len = u32::try_from(c.len()).map_err(|_| ChildParamsError::CChildTooLong(u32::MAX))?;
    let listed = operator_set.operators();
    let mut out = Vec::with_capacity(
        4 + c.len() + IDENTIFIER_LEN + 8 + listed.len() * (IDENTIFIER_LEN + 65) + IDENTIFIER_LEN,
    );
    out.extend_from_slice(&c_len.to_be_bytes());
    out.extend_from_slice(c);
    out.extend_from_slice(creator.as_bytes());
    out.extend_from_slice(&operator_set.operator_threshold().to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(listed.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (index, (operator, role)) in listed.iter().zip(roles).enumerate() {
        let len = u8::try_from(role.len()).map_err(|_| {
            ChildParamsError::Operators(GenesisRecordError::RoleLength {
                index,
                len: role.len(),
            })
        })?;
        out.extend_from_slice(operator.as_bytes());
        out.push(len);
        out.extend_from_slice(role.as_bytes());
    }
    out.extend_from_slice(operator_set.leaf_operator().as_bytes());
    Ok(out)
}

/// Reads one 32-byte identifier, or refuses with `field` truncated.
fn read_identifier(
    reader: &mut Reader<'_>,
    field: ChildParamsField,
) -> Result<Identifier, ChildParamsError> {
    reader
        .array::<IDENTIFIER_LEN>()
        .map(Identifier::from_bytes)
        .ok_or(ChildParamsError::Truncated(field))
}

#[cfg(test)]
#[path = "tests/child_params.rs"]
mod tests;
