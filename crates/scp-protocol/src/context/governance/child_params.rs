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
use std::str::FromStr;

use scp_did::Identifier;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::{GovernanceAction, GovernanceError};
use crate::bytes::Reader;
use crate::context::genesis::{
    GenesisError, GenesisRecordError, MAX_OPERATORS, OperatorSet, check_operator_entries,
    check_operator_roles,
};
use crate::context::params::{
    ContextParams, ContextParamsWireError, GenesisParams, MAX_CONTEXT_PARAMS_BYTES,
};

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

#[cfg(any(test, feature = "testing"))]
impl ChildParams {
    /// `child_params` over `params` as `c_child`, with
    /// [`ContextParams::TEST_ADMIN`] as creator, leaf operator and the one
    /// operator, in the role `admin`, at threshold 1. `params` must name
    /// that admin where its governance names one, as
    /// [`ContextParams::for_test`] does. Compiled only under `test` or the
    /// `testing` feature.
    ///
    /// # Errors
    ///
    /// Every [`ChildParams::new`] error, and [`ChildParamsError::Params`]
    /// when `params` does not encode as `c`.
    pub fn for_test_of(params: &ContextParams) -> Result<Self, ChildParamsError> {
        // `TEST_ADMIN` is the §25.37 fixture identifier of this label.
        let admin = Identifier::from_bytes(
            Sha256::digest(b"SCP test vector identifier genesis operator admin").into(),
        );
        Self::new(ChildParamsConfig {
            c_child: GenesisParams::encode(params).map_err(ChildParamsError::Params)?,
            creator: admin,
            operator_threshold: 1,
            operators: vec![ChildOperator {
                operator: admin,
                role: "admin".to_owned(),
            }],
            leaf_operator: admin,
        })
    }

    /// [`ChildParams::for_test_of`] over [`ContextParams::for_test`] with
    /// `ceiling` and one parent, `parent_context_id`, in the one parent
    /// configuration `c` admits at creation (no power, membership preserved
    /// on sever; `05-contexts.md` §5.12.3.5). Compiled
    /// only under `test` or the `testing` feature.
    ///
    /// # Errors
    ///
    /// Every [`ChildParams::for_test_of`] error.
    pub fn for_test_child_of(
        parent_context_id: &str,
        ceiling: Vec<crate::context::roles::Capability>,
    ) -> Result<Self, ChildParamsError> {
        use crate::context::nesting::{OnSeverPolicy, ParentGovernanceConfig};
        let params = ContextParams {
            ceiling,
            parents: vec![crate::context::params::GenesisParent {
                config: ParentGovernanceConfig {
                    can_close_child: false,
                    can_evict_members: false,
                    can_restrict_ceiling: false,
                    requires_approval_for: std::collections::BTreeSet::new(),
                    on_sever: OnSeverPolicy::PreserveMembership,
                },
                context_id: parent_context_id.to_owned(),
            }],
            ..ContextParams::for_test()
        };
        Self::for_test_of(&params)
    }
}

// ---------------------------------------------------------------------------
// ProposalInput
// ---------------------------------------------------------------------------

/// What a proposer proposes: an action and, for a `CreateChildContext`
/// only, the `child_params` whose `match_hash` the action carries
/// (`05-contexts.md` §5.9.1 item 7).
///
/// [`ProposalInput::create_child_context`] derives the action from the
/// `child_params`, and [`ProposalInput::from_action`] refuses a
/// `CreateChildContext`, so no input pairs a `match_hash` with other bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalInput {
    action: GovernanceAction,
    child_params: Option<ChildParams>,
}

impl ProposalInput {
    /// The input of every action but `CreateChildContext`.
    ///
    /// # Errors
    ///
    /// [`GovernanceError::ChildProposalNeedsInput`] for a
    /// `CreateChildContext`, whose input
    /// [`ProposalInput::create_child_context`] builds.
    pub fn from_action(action: GovernanceAction) -> Result<Self, GovernanceError> {
        if matches!(action, GovernanceAction::CreateChildContext { .. }) {
            return Err(GovernanceError::ChildProposalNeedsInput);
        }
        Ok(Self {
            action,
            child_params: None,
        })
    }

    /// The input of a `CreateChildContext` whose `match_hash` is
    /// `child_params`' own.
    #[must_use]
    pub fn create_child_context(child_params: ChildParams) -> Self {
        Self {
            action: GovernanceAction::CreateChildContext {
                match_hash: child_params.match_hash(),
            },
            child_params: Some(child_params),
        }
    }

    /// Reads the JSON form a bridge passes: a `GovernanceAction`'s JSON, or
    /// for a child context
    /// `{"CreateChildContext": {"params": <ContextParams>, "creator": <id>,
    /// "operator_threshold": <n>, "operators": [{"operator": <id>,
    /// "role": <role>}], "leaf_operator": <id>}}`, with each identifier in
    /// its 56-byte text form (`03-identity.md` §3.1). The child form names
    /// no `match_hash`: the input derives it, and a member it does not name
    /// is refused.
    ///
    /// # Errors
    ///
    /// [`GovernanceError::InvalidProposalInput`] for JSON that does not
    /// decode, an unknown member or an identifier that does not parse;
    /// [`GovernanceError::ChildParams`] for child parameters that
    /// [`ChildParams::new`] or `c`'s encoder refuses; and the errors of
    /// [`ProposalInput::from_action`].
    pub fn from_json(json: &str) -> Result<Self, GovernanceError> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| invalid_input("action", &e))?;
        let child = match &value {
            serde_json::Value::Object(members) if members.len() == 1 => {
                members.get("CreateChildContext")
            }
            _ => None,
        };
        let Some(child) = child else {
            let action: GovernanceAction =
                serde_json::from_value(value).map_err(|e| invalid_input("action", &e))?;
            return Self::from_action(action);
        };
        let input: ChildInputJson = serde_json::from_value(child.clone())
            .map_err(|e| invalid_input("CreateChildContext", &e))?;
        let c_child = GenesisParams::encode(&input.params)
            .map_err(|e| GovernanceError::ChildParams(ChildParamsError::Params(e)))?;
        let operators = input
            .operators
            .into_iter()
            .enumerate()
            .map(|(index, entry)| {
                Ok(ChildOperator {
                    operator: parse_identifier(
                        &format!("operators[{index}].operator"),
                        &entry.operator,
                    )?,
                    role: entry.role,
                })
            })
            .collect::<Result<Vec<_>, GovernanceError>>()?;
        let child_params = ChildParams::new(ChildParamsConfig {
            c_child,
            creator: parse_identifier("creator", &input.creator)?,
            operator_threshold: input.operator_threshold,
            operators,
            leaf_operator: parse_identifier("leaf_operator", &input.leaf_operator)?,
        })
        .map_err(GovernanceError::ChildParams)?;
        Ok(Self::create_child_context(child_params))
    }

    /// The action proposed.
    #[must_use]
    pub const fn action(&self) -> &GovernanceAction {
        &self.action
    }

    /// The `child_params` of a `CreateChildContext`, `None` for every other
    /// action.
    #[must_use]
    pub const fn child_params(&self) -> Option<&ChildParams> {
        self.child_params.as_ref()
    }

    /// The action and its `child_params`.
    #[must_use]
    pub fn into_parts(self) -> (GovernanceAction, Option<ChildParams>) {
        (self.action, self.child_params)
    }
}

/// The JSON form of a child creation proposal's input
/// ([`ProposalInput::from_json`]).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildInputJson {
    params: ContextParams,
    creator: String,
    operator_threshold: u32,
    operators: Vec<ChildOperatorJson>,
    leaf_operator: String,
}

/// One operator of [`ChildInputJson`].
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildOperatorJson {
    operator: String,
    role: String,
}

/// [`GovernanceError::InvalidProposalInput`] naming `field`, the kind of
/// JSON error and its position. It leaves out serde's message, which can
/// quote an input value, and the input may hold `c`'s
/// `context_metadata_key`.
fn invalid_input(field: &str, error: &serde_json::Error) -> GovernanceError {
    GovernanceError::InvalidProposalInput {
        detail: format!(
            "{field}: {:?} error at line {} column {}",
            error.classify(),
            error.line(),
            error.column()
        ),
    }
}

/// `text` as an identifier in its 56-byte text form.
fn parse_identifier(field: &str, text: &str) -> Result<Identifier, GovernanceError> {
    Identifier::from_str(text).map_err(|e| GovernanceError::InvalidProposalInput {
        detail: format!("{field}: {e}"),
    })
}

#[cfg(test)]
#[path = "tests/child_params.rs"]
mod tests;
