//! The JSON input of `context_governance_propose`, parsed once for every
//! bridge (`.docs/standards/sdk-common.md` §Child context proposals).
//!
//! [`parse_proposal_input`] reads three forms:
//!
//! - an ordinary action, the JSON form of a [`GovernanceAction`] that is not
//!   a `CreateChildContext`;
//! - the parameter form of a child the proposer's SDK creates,
//!   `{"CreateChildContext": {"params", "creator", "operator_threshold",
//!   "operators", "leaf_operator", "parents"}}`, whose `params` is a create
//!   call's context parameters ([`crate::context_params_json`]); the core
//!   draws the child's `context_metadata_key` here, as a root creation does
//!   (`05-contexts.md` §5.13.3 creation step 1);
//! - the co-parent form, `{"CreateChildContext": {"child_params": hex}}`,
//!   which [`ProposalInput::from_json`] reads.
//!
//! Every refusal is a [`ProposeInputError`], and [`ProposeInputError::code`]
//! gives the one code each bridge reports for it.
//!
//! [`GovernanceAction`]: scp_core::context::governance::GovernanceAction

use scp_core::context::governance::child_params::{invalid_json, parse_identifier};
use scp_core::context::governance::{ProposalInput, ProposalInputError};
use scp_core::context::nesting::ParentGovernanceConfig;
use scp_core::context::params::GenesisParent;
use scp_core::context::{
    ChildOperator, ChildParams, ChildParamsConfig, ChildParamsError, GenesisParams,
};
use scp_did::DID;

use crate::context_params::ContextParamsError;
use crate::context_params_json::parse_context_params_value;
use crate::error_codes::{CTX_2040, CTX_2048};
use crate::validate::{ValidationError, validate_proposal_input_strings};

/// Why [`parse_proposal_input`] refused a proposal input.
///
/// No variant's text carries a `child_params` byte or the child's
/// `context_metadata_key`: [`ProposalInputError`] names a field and a rule,
/// and [`ContextParamsError`] names a parameter.
#[derive(Debug, thiserror::Error)]
pub enum ProposeInputError {
    /// The input is malformed, or its `child_params` fail `05-contexts.md`
    /// §5.9.1 check 3.
    #[error("invalid governance proposal input: {0}")]
    Input(#[from] ProposalInputError),
    /// The parameter form's `params` fail a create call's checks.
    #[error("invalid child context params: {0}")]
    Params(#[from] ContextParamsError),
    /// A user-authored string of the input fails its FFI boundary check.
    #[error("{0}")]
    Strings(#[from] ValidationError),
}

impl ProposeInputError {
    /// The code every bridge reports: `SCP-CTX-2048` for `child_params`
    /// that §5.9.1 check 3 refuses, the code creation gives a `params`
    /// refusal, and `SCP-CTX-2040` for every other malformed input.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Input(ProposalInputError::ChildParams(_)) => CTX_2048,
            Self::Input(
                ProposalInputError::Json { .. }
                | ProposalInputError::Identifier { .. }
                | ProposalInputError::Unpaired,
            )
            | Self::Strings(_) => CTX_2040,
            Self::Params(e) => e.code(),
        }
    }
}

/// The parameter form's members, every one required; no other member is
/// read.
const CHILD_CREATION_MEMBERS: &[&str] = &[
    "creator",
    "leaf_operator",
    "operator_threshold",
    "operators",
    "params",
    "parents",
];

/// [`ProposalInputError::Json`] naming `field` and the rule it breaks.
fn malformed(field: &str, rule: &str) -> ProposalInputError {
    ProposalInputError::Json {
        detail: format!("CreateChildContext.{field}: {rule}"),
    }
}

/// The string member `field` of `child`.
fn string_member<'a>(
    child: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a str, ProposalInputError> {
    child
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| malformed(field, "a required string"))
}

/// The array member `field` of `child`.
fn array_member<'a>(
    child: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<&'a [serde_json::Value], ProposalInputError> {
    child
        .get(field)
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| malformed(field, "a required array"))
}

/// Parses `json`, in one of the three forms the module documentation names,
/// into a [`ProposalInput`], and checks its user-authored strings.
///
/// # Errors
///
/// - [`ProposeInputError::Input`] for JSON that does not parse, an unknown
///   or missing member, an identifier that is not canonical, a bare
///   `CreateChildContext`, or `child_params` that §5.9.1 check 3 refuses;
/// - [`ProposeInputError::Params`] for `params` a create call refuses,
///   a `context_metadata_key` member inside it included;
/// - [`ProposeInputError::Strings`] for a user-authored string that fails
///   [`validate_proposal_input_strings`].
pub fn parse_proposal_input(json: &str) -> Result<ProposalInput, ProposeInputError> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| ProposeInputError::Input(invalid_json("action", &e)))?;
    let creation = match &value {
        serde_json::Value::Object(members) if members.len() == 1 => members
            .get("CreateChildContext")
            .filter(|child| child.get("params").is_some()),
        _ => None,
    };
    let input = match creation {
        Some(child) => child_creation_input(child)?,
        None => ProposalInput::from_json(json)?,
    };
    validate_proposal_input_strings(&input)?;
    Ok(input)
}

/// Lowers the parameter form `child` into a child creation input.
fn child_creation_input(child: &serde_json::Value) -> Result<ProposalInput, ProposeInputError> {
    let child = child
        .as_object()
        .ok_or_else(|| malformed("", "a JSON object"))?;
    if let Some(unknown) = child
        .keys()
        .find(|key| !CHILD_CREATION_MEMBERS.contains(&key.as_str()))
    {
        return Err(malformed(unknown, "an unknown member").into());
    }
    let params_value = child
        .get("params")
        .ok_or_else(|| malformed("params", "a required object"))?;
    let operator_threshold = child
        .get("operator_threshold")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| malformed("operator_threshold", "a required integer from 0 to 2^32-1"))?;
    // The child's key is drawn here, by `build_context_params`, and never
    // supplied: a caller's `context_metadata_key` is an unknown member of
    // `params`, which the context params parse refuses.
    let creator = parse_identifier("creator", string_member(child, "creator")?)?;
    let leaf_operator = parse_identifier("leaf_operator", string_member(child, "leaf_operator")?)?;
    let operators = array_member(child, "operators")?
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let field = format!("operators[{index}]");
            let entry = entry
                .as_object()
                .filter(|entry| {
                    entry.len() == 2 && entry.contains_key("operator") && entry.contains_key("role")
                })
                .ok_or_else(|| malformed(&field, "an object of exactly operator and role"))?;
            Ok(ChildOperator {
                operator: parse_identifier(
                    &format!("{field}.operator"),
                    string_member(entry, "operator")?,
                )?,
                role: string_member(entry, "role")?.to_owned(),
            })
        })
        .collect::<Result<Vec<_>, ProposalInputError>>()?;
    let parents = array_member(child, "parents")?
        .iter()
        .enumerate()
        .map(|(index, id)| {
            id.as_str()
                .map(|context_id| GenesisParent {
                    config: ParentGovernanceConfig::at_creation(),
                    context_id: context_id.to_owned(),
                })
                .ok_or_else(|| {
                    malformed(&format!("parents[{index}]"), "a context identifier string")
                })
        })
        .collect::<Result<Vec<_>, ProposalInputError>>()?;
    let mut params = parse_context_params_value(params_value, &DID(creator.to_string()))?.core;
    params.parents = parents;
    let c_child = GenesisParams::encode(&params)
        .map_err(|e| ProposalInputError::ChildParams(ChildParamsError::Params(e)))?;
    let child_params = ChildParams::new(ChildParamsConfig {
        c_child,
        creator,
        operator_threshold,
        operators,
        leaf_operator,
    })
    .map_err(ProposalInputError::ChildParams)?;
    Ok(ProposalInput::create_child_context(child_params))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scp_core::context::ContextParams;
    use scp_core::context::governance::GovernanceAction;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CREATOR: &str = ContextParams::TEST_ADMIN;

    fn params() -> serde_json::Value {
        serde_json::json!({
            "mode": "Encrypted",
            "ceiling": ["messages:read"],
            "governance": { "model": "single_admin" },
            "epochRetention": 8,
            "outletRegistrationPolicy": { "rules": [] },
        })
    }

    fn child_json(params: &serde_json::Value, extra: Option<(&str, serde_json::Value)>) -> String {
        let mut child = serde_json::json!({
            "params": params,
            "creator": CREATOR,
            "operator_threshold": 1,
            "operators": [{ "operator": CREATOR, "role": "admin" }],
            "leaf_operator": CREATOR,
            "parents": ["ctx-parent-a", "ctx-parent-b"],
        });
        if let Some((name, value)) = extra {
            child[name] = value;
        }
        serde_json::json!({ "CreateChildContext": child }).to_string()
    }

    /// The parameter form builds a child whose `c_child` lists each parent
    /// in the one admitted configuration and holds a key the core drew: two
    /// parses of one input draw two keys, so two `match_hash`es.
    #[test]
    fn parameter_form_builds_a_child_with_a_drawn_key() -> TestResult {
        let json = child_json(&params(), None);
        let first = parse_proposal_input(&json)?;
        let second = parse_proposal_input(&json)?;
        let child = first.child_params().ok_or("a child carries child_params")?;
        assert_eq!(
            first.action(),
            &GovernanceAction::CreateChildContext {
                match_hash: child.match_hash()
            }
        );
        let c_child = child.c_child().params();
        let parents: Vec<&str> = c_child
            .parents
            .iter()
            .map(|p| p.context_id.as_str())
            .collect();
        assert_eq!(parents, ["ctx-parent-a", "ctx-parent-b"]);
        assert!(
            c_child
                .parents
                .iter()
                .all(|p| p.config == ParentGovernanceConfig::at_creation())
        );
        assert_ne!(
            first.action(),
            second.action(),
            "each parse draws its own key"
        );
        Ok(())
    }

    /// The co-parent form of the bytes the initiator's response carried
    /// proposes the same `child_params`, and an ordinary action parses.
    #[test]
    fn co_parent_form_proposes_the_same_bytes() -> TestResult {
        let initiator = parse_proposal_input(&child_json(&params(), None))?;
        let child = initiator.child_params().ok_or("child_params")?;
        let co_parent = parse_proposal_input(
            &serde_json::json!({
                "CreateChildContext": { "child_params": hex::encode(child.as_bytes()) }
            })
            .to_string(),
        )?;
        assert_eq!(co_parent, initiator);
        let plain = parse_proposal_input(r#"{"ExtendTtl":{"additional_secs":60}}"#)?;
        assert_eq!(plain.child_params(), None);
        Ok(())
    }

    /// Each refusal carries its code: an unknown member, a missing member, a
    /// non-canonical identifier, and a bare `match_hash` are `SCP-CTX-2040`;
    /// `child_params` check 3 refuses are `SCP-CTX-2048`; `params` creation
    /// refuses (an absent ceiling, a caller's `context_metadata_key`) carry
    /// creation's code. No refusal's text holds the key a caller supplied.
    #[test]
    fn refusals_carry_one_code_each() -> TestResult {
        let key_hex = "ab".repeat(32);
        let mut keyed = params();
        keyed["context_metadata_key"] = serde_json::json!(key_hex);
        let mut ceilingless = params();
        if let Some(members) = ceilingless.as_object_mut() {
            members.remove("ceiling");
        }
        let missing_parents = serde_json::json!({
            "CreateChildContext": {
                "params": params(),
                "creator": CREATOR,
                "operator_threshold": 1,
                "operators": [{ "operator": CREATOR, "role": "admin" }],
                "leaf_operator": CREATOR,
            }
        })
        .to_string();
        let cases = [
            (
                child_json(&params(), Some(("match_hash", serde_json::json!(key_hex)))),
                CTX_2040,
            ),
            (missing_parents, CTX_2040),
            (
                child_json(&params(), Some(("creator", serde_json::json!("did:dht:x")))),
                CTX_2040,
            ),
            (
                serde_json::json!({ "CreateChildContext": { "match_hash": key_hex } }).to_string(),
                CTX_2040,
            ),
            (
                serde_json::json!({ "CreateChildContext": { "child_params": "00" } }).to_string(),
                CTX_2048,
            ),
            (
                child_json(
                    &params(),
                    Some(("operator_threshold", serde_json::json!(2))),
                ),
                CTX_2048,
            ),
            (
                child_json(&ceilingless, None),
                crate::error_codes::VALID_7004,
            ),
            (child_json(&keyed, None), crate::error_codes::VALID_7000),
        ];
        for (json, code) in cases {
            let Err(refused) = parse_proposal_input(&json) else {
                return Err(format!("{json}: accepted").into());
            };
            assert_eq!(refused.code(), code, "{json}: {refused}");
            let text = format!("{refused} {refused:?}");
            assert!(
                !text.contains(&key_hex),
                "{json}: the refusal prints the key: {text}"
            );
        }
        Ok(())
    }
}
