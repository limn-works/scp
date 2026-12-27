//! The inputs of the three propose calls every bridge exports, built once
//! for every bridge (`.docs/standards/sdk-common.md` §Child context
//! proposals).
//!
//! - [`parse_proposal_input`] reads the JSON of the generic
//!   `governance_propose`: the JSON form of a [`GovernanceAction`] that is
//!   not a `CreateChildContext`. It refuses a top-level `CreateChildContext`
//!   in either form, because a child is proposed only through the two child
//!   calls.
//! - [`child_proposal_input`] builds the input of `governance_propose_child`
//!   from the child's core [`ContextParams`], which each bridge lowers with
//!   the function that lowers its root-creation params, and its operators.
//!   The bridge's lowering drew the child's `context_metadata_key`, as a
//!   root creation does (`05-contexts.md` §5.13.3 creation step 1).
//! - [`co_parent_proposal_input`] builds the input of
//!   `governance_co_propose_child` from the `child_params` another parent's
//!   proposer handed this one.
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
    ChildOperator, ChildParams, ChildParamsConfig, ChildParamsError, ContextParams, GenesisParams,
};

use crate::context_params::ContextParamsError;
use crate::error_codes::{CTX_2040, CTX_2048};
use crate::validate::{ValidationError, validate_proposal_input_strings};

/// Why a propose call refused its input.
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
    /// The child's params fail a create call's checks.
    #[error("invalid child context params: {0}")]
    Params(#[from] ContextParamsError),
    /// A user-authored string of the input fails its FFI boundary check.
    #[error("{0}")]
    Strings(#[from] ValidationError),
    /// The generic propose call was handed a `CreateChildContext`.
    #[error(
        "a CreateChildContext is proposed only through governance_propose_child or \
         governance_co_propose_child (napi: context_governance_propose_child or \
         context_governance_co_propose_child), never through governance_propose"
    )]
    ChildThroughGenericPropose,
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
            | Self::Strings(_)
            | Self::ChildThroughGenericPropose => CTX_2040,
            Self::Params(e) => e.code(),
        }
    }
}

/// One operator of a child, as a bridge's child-proposal record carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildOperatorFields {
    /// The operator's identifier in its 56-byte text form (`03-identity.md`
    /// §3.1).
    pub operator: String,
    /// The operator's role, one the child's params define.
    pub role: String,
}

/// A bridge's child-proposal record, with its `params` already lowered.
pub struct ChildProposalFields {
    /// The child's core params, which the bridge lowered with the function
    /// that lowers its root-creation params, for the creator `creator`
    /// names, so they hold the `context_metadata_key` that lowering drew.
    pub params: ContextParams,
    /// The child's creator, in its 56-byte text form.
    pub creator: String,
    /// The number of operators that must sign: 1 to the number of
    /// operators (§5.12.3).
    pub operator_threshold: u32,
    /// The child's operators, 1 to 16, in any order; the core sorts them
    /// by identifier bytes, each with its role, and refuses a repeat.
    pub operators: Vec<ChildOperatorFields>,
    /// The leaf operator, one of `operators`, in its 56-byte text form.
    pub leaf_operator: String,
    /// The parents' context identifiers; each takes the one configuration
    /// §5.12.3.5 admits at creation.
    pub parents: Vec<String>,
}

/// Parses `json`, the input of the generic `governance_propose`, into a
/// [`ProposalInput`], and checks its user-authored strings.
///
/// # Errors
///
/// - [`ProposeInputError::ChildThroughGenericPropose`] (`SCP-CTX-2040`) for
///   a top-level `CreateChildContext`, in any form;
/// - [`ProposeInputError::Input`] for JSON that does not parse into a
///   [`GovernanceAction`](scp_core::context::governance::GovernanceAction);
/// - [`ProposeInputError::Strings`] for a user-authored string that fails
///   [`validate_proposal_input_strings`].
pub fn parse_proposal_input(json: &str) -> Result<ProposalInput, ProposeInputError> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| ProposeInputError::Input(invalid_json("action", &e)))?;
    if value
        .as_object()
        .is_some_and(|members| members.contains_key("CreateChildContext"))
    {
        return Err(ProposeInputError::ChildThroughGenericPropose);
    }
    checked(ProposalInput::from_json(json)?)
}

/// Builds the input of `governance_propose_child` from `fields`, and checks
/// its user-authored strings.
///
/// # Errors
///
/// - [`ProposeInputError::Input`] for an identifier that is not in its
///   56-byte text form, and for operators, threshold or leaf operator that
///   §5.9.1 check 3 refuses (`SCP-CTX-2048`), whose text states the rule;
/// - [`ProposeInputError::Strings`] for a user-authored string that fails
///   [`validate_proposal_input_strings`].
pub fn child_proposal_input(
    fields: ChildProposalFields,
) -> Result<ProposalInput, ProposeInputError> {
    let ChildProposalFields {
        mut params,
        creator,
        operator_threshold,
        operators,
        leaf_operator,
        parents,
    } = fields;
    let creator = parse_identifier("creator", &creator)?;
    let leaf_operator = parse_identifier("leaf_operator", &leaf_operator)?;
    let operators = operators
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
        .collect::<Result<Vec<_>, ProposalInputError>>()?;
    params.parents = parents
        .into_iter()
        .map(|context_id| GenesisParent {
            config: ParentGovernanceConfig::at_creation(),
            context_id,
        })
        .collect();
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
    checked(ProposalInput::create_child_context(child_params))
}

/// Builds the input of `governance_co_propose_child` from `child_params_hex`.
///
/// `child_params_hex` is the lowercase hexadecimal of the bytes another
/// parent's proposer handed this one (§5.13.3 step 1); the input's
/// user-authored strings are checked.
///
/// # Errors
///
/// - [`ProposeInputError::Input`] for text that is not lowercase
///   hexadecimal (`SCP-CTX-2040`), and for bytes §5.9.1 check 3 refuses
///   (`SCP-CTX-2048`);
/// - [`ProposeInputError::Strings`] for a user-authored string that fails
///   [`validate_proposal_input_strings`].
pub fn co_parent_proposal_input(
    child_params_hex: &str,
) -> Result<ProposalInput, ProposeInputError> {
    checked(ProposalInput::from_child_params_hex(child_params_hex)?)
}

/// `input` once its user-authored strings pass their FFI boundary check.
fn checked(input: ProposalInput) -> Result<ProposalInput, ProposeInputError> {
    validate_proposal_input_strings(&input)?;
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scp_core::context::governance::GovernanceAction;
    use scp_did::DID;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const CREATOR: &str = ContextParams::TEST_ADMIN;

    /// The child's params as napi's create lowering builds them for
    /// [`CREATOR`].
    fn params() -> Result<ContextParams, ContextParamsError> {
        crate::context_params_json::parse_context_params_value(
            &serde_json::json!({
                "mode": "Encrypted",
                "ceiling": ["messages:read"],
                "governance": { "model": "single_admin" },
                "epochRetention": 8,
                "outletRegistrationPolicy": { "rules": [] },
            }),
            &DID(CREATOR.to_owned()),
        )
        .map(|parsed| parsed.core)
    }

    fn fields(params: ContextParams) -> ChildProposalFields {
        ChildProposalFields {
            params,
            creator: CREATOR.to_owned(),
            operator_threshold: 1,
            operators: vec![ChildOperatorFields {
                operator: CREATOR.to_owned(),
                role: "admin".to_owned(),
            }],
            leaf_operator: CREATOR.to_owned(),
            parents: vec!["ctx-parent-a".to_owned(), "ctx-parent-b".to_owned()],
        }
    }

    /// The child built from lowered params lists each parent in the one
    /// admitted configuration and holds the key the lowering drew: two
    /// lowerings draw two keys, so two `match_hash`es.
    #[test]
    fn child_proposal_lists_its_parents_and_carries_the_drawn_key() -> TestResult {
        let first = child_proposal_input(fields(params()?))?;
        let second = child_proposal_input(fields(params()?))?;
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
            "each lowering draws its own key"
        );
        Ok(())
    }

    /// The co-parent input of the bytes the initiator's response carried
    /// proposes the same `child_params`, and an ordinary action parses
    /// through the generic call.
    #[test]
    fn co_parent_input_proposes_the_same_bytes() -> TestResult {
        let initiator = child_proposal_input(fields(params()?))?;
        let child = initiator.child_params().ok_or("child_params")?;
        let co_parent = co_parent_proposal_input(&hex::encode(child.as_bytes()))?;
        assert_eq!(co_parent, initiator);
        let plain = parse_proposal_input(r#"{"ExtendTtl":{"additional_secs":60}}"#)?;
        assert_eq!(plain.child_params(), None);
        Ok(())
    }

    /// The generic call refuses a top-level `CreateChildContext` in every
    /// form, the co-parent form of valid bytes included, with `SCP-CTX-2040`
    /// and a text naming the two child calls.
    #[test]
    fn generic_propose_refuses_every_child_form() -> TestResult {
        let child = child_proposal_input(fields(params()?))?;
        let bytes_hex = hex::encode(child.child_params().ok_or("child_params")?.as_bytes());
        for json in [
            serde_json::json!({ "CreateChildContext": { "child_params": bytes_hex } }).to_string(),
            serde_json::json!({ "CreateChildContext": { "match_hash": "ab".repeat(32) } })
                .to_string(),
            serde_json::json!({ "CreateChildContext": { "params": {}, "creator": CREATOR } })
                .to_string(),
        ] {
            let Err(refused) = parse_proposal_input(&json) else {
                return Err(format!("{json}: accepted").into());
            };
            assert!(
                matches!(refused, ProposeInputError::ChildThroughGenericPropose),
                "{refused:?}"
            );
            assert_eq!(refused.code(), CTX_2040);
            let text = refused.to_string();
            assert!(
                text.contains("governance_propose_child")
                    && text.contains("governance_co_propose_child"),
                "{text}"
            );
            assert!(
                !text.contains(&bytes_hex),
                "the refusal prints child_params"
            );
        }
        Ok(())
    }

    /// Each child refusal carries its code: a non-canonical identifier and
    /// `child_params` that are not lowercase hexadecimal are `SCP-CTX-2040`;
    /// an operator set check 3 refuses (threshold 0, above the operator
    /// count, a leaf operator not listed) and bytes check 3 refuses are
    /// `SCP-CTX-2048`, and the threshold refusal states the rule. No
    /// refusal's text holds the child's key or its bytes.
    #[test]
    fn child_refusals_carry_one_code_each() -> TestResult {
        let lowered = params()?;
        let key_hex = hex::encode(lowered.context_metadata_key.as_bytes());
        let good = child_proposal_input(fields(lowered.clone()))?;
        let bytes_hex = hex::encode(good.child_params().ok_or("child_params")?.as_bytes());
        let with = |edit: fn(&mut ChildProposalFields)| {
            let mut f = fields(lowered.clone());
            edit(&mut f);
            child_proposal_input(f)
        };
        let cases = [
            (
                "creator",
                with(|f| "did:dht:x".clone_into(&mut f.creator)),
                CTX_2040,
            ),
            ("threshold 0", with(|f| f.operator_threshold = 0), CTX_2048),
            ("threshold 2", with(|f| f.operator_threshold = 2), CTX_2048),
            (
                "leaf operator",
                with(|f| {
                    f.leaf_operator = scp_did::Identifier::from_bytes([7; 32]).to_string();
                }),
                CTX_2048,
            ),
            (
                "uppercase hex",
                co_parent_proposal_input(&bytes_hex.to_uppercase()),
                CTX_2040,
            ),
            ("short bytes", co_parent_proposal_input("00"), CTX_2048),
        ];
        for (case, result, code) in cases {
            let Err(refused) = result else {
                return Err(format!("{case}: accepted").into());
            };
            assert_eq!(refused.code(), code, "{case}: {refused}");
            let text = format!("{refused} {refused:?}");
            assert!(
                !text.contains(&key_hex),
                "{case}: the refusal prints the key"
            );
            assert!(
                !text.contains(&bytes_hex) && !text.contains(&bytes_hex.to_uppercase()),
                "{case}: the refusal prints child_params"
            );
            if case.starts_with("threshold") {
                assert!(text.contains("lies outside 1 to 1"), "{case}: {text}");
            }
        }
        Ok(())
    }
}
