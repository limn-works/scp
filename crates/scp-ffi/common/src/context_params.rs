//! Shared context-parameter builder for all FFI bridges.
//!
//! Each bridge (`PyO3`, napi-rs, `UniFFI`) converts its native input type
//! (`PyDict`, JSON, `UniFFI` Record) into [`CommonContextParams`], then calls
//! [`build_context_params`] to produce the core [`ContextParams`]. This
//! eliminates the duplicated ceiling parsing, governance model construction,
//! TTL configuration, consequence-rule validation, etc. that previously lived
//! independently in each bridge (the duplication class that caused #1419).
//!
//! Requires the `resolvers` feature (scp-core dependency).

use std::collections::HashSet;
use std::time::Duration;

use scp_core::context::ContextParams;
use scp_core::context::governance::GovernanceAction;
use scp_core::context::params::{
    CeilingPolicy, ConsequenceConfig, ContextMode, GovernanceModel, IncompleteVerificationPolicy,
    MemoryScope, MetadataVisibilityPolicy, OutletRegistrationTerms, PromotionPolicy,
    PseudonymRotationPolicy, RoleDefinition,
};
use scp_core::context::roles::Capability;
use scp_core::provenance::CounterpartyPolicy;
use scp_core::trust::ConsequenceRule;
use scp_core::trust::admission::CapabilityRequirements;
use scp_protocol::trust::{AdmissionError, CapabilityRequirement, RawCapabilityRequirement};

use crate::error_codes::{VALID_7000, admission_error_code};

/// Why [`build_context_params`] refused a bridge's parameters.
#[derive(Debug, thiserror::Error)]
pub enum ContextParamsError {
    /// A parameter is malformed: an unsupported value, invalid JSON, a
    /// capability the §5.4.2.1 parser refuses, or a consequence rule its
    /// config refuses. The bridge reports [`VALID_7000`].
    #[error("{0}")]
    Invalid(String),
    /// A capability requirement breaks a rule of spec 07 §7.3.4.4. The bridge
    /// reports the code [`admission_error_code`] gives it.
    #[error("invalid capability_requirements: {0}")]
    Requirement(#[from] AdmissionError),
    /// A `threshold`, `majority` or `unanimity` governance request named no
    /// signer or voter. Such a model would have no one to approve an action,
    /// and the bridge never substitutes `single_admin` for it. The bridge
    /// reports [`VALID_7000`].
    #[error("governance model {model:?} needs at least one {roster}, and none was given")]
    EmptyGovernanceRoster {
        /// The requested governance model string.
        model: String,
        /// `"signer"` for `threshold`, `"voter"` for `majority` and `unanimity`.
        roster: &'static str,
    },
}

impl From<String> for ContextParamsError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

impl ContextParamsError {
    /// The bridge error code, the same on every bridge. Every refusal is a
    /// validation error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) | Self::EmptyGovernanceRoster { .. } => VALID_7000,
            Self::Requirement(e) => admission_error_code(e).0,
        }
    }
}

// ---------------------------------------------------------------------------
// Bridge-agnostic intermediate type
// ---------------------------------------------------------------------------

/// Bridge-agnostic context creation parameters.
///
/// Each FFI bridge converts its native input type (`PyDict`, JSON, `UniFFI` Record)
/// into this common struct, then calls [`build_context_params`] to produce the
/// core [`ContextParams`].
///
/// All string fields use the same canonical values as the core types:
/// - `mode`: `"encrypted"` or `"broadcast"`
/// - `ceiling_policy`: `"immutable"` or `"governed"`
/// - `promotion_policy`: `"no_promotion"` or `"promotable"`
/// - `memory_scope`: `"ephemeral"`, `"summary"`, or `"full"`
/// - `governance`: `"single_admin"`
#[derive(Debug, Clone, Default)]
pub struct CommonContextParams {
    /// Context processing mode: `"encrypted"` (default) or `"broadcast"`.
    pub mode: String,

    /// Capability ceiling — maximum capabilities any participant can hold.
    /// Each string is parsed via [`Capability::new`].
    pub ceiling: Vec<String>,

    /// Ceiling mutability policy: `"immutable"` (default) or `"governed"`.
    pub ceiling_policy: String,

    /// Promotion policy: `"no_promotion"` (default) or `"promotable"`.
    pub promotion_policy: String,

    /// Memory scope: `"ephemeral"` (default), `"summary"`, or `"full"`.
    pub memory_scope: String,

    /// Governance model: `"single_admin"`, `"threshold"`, `"majority"`, `"unanimity"`.
    pub governance: String,

    /// Threshold for threshold governance (required when governance = "threshold").
    pub governance_threshold: Option<u32>,

    /// Signer DIDs for threshold governance.
    pub governance_signers: Option<Vec<String>>,

    /// Eligible voter DIDs for majority/unanimity governance.
    pub governance_voters: Option<Vec<String>>,

    /// Optional time-to-live. Each bridge converts its native TTL
    /// representation into a [`Duration`] before populating this field.
    pub ttl: Option<Duration>,

    /// Optional minimum protocol version as `(major, minor)`.
    pub min_protocol_version: Option<(u8, u8)>,

    /// Maximum cross-context chain depth (spec §24.4, ADR-043).
    pub max_chain_depth: Option<u8>,

    /// Maximum nesting depth for sub-contexts (spec §5.6, ADR-043).
    pub max_nesting_depth: Option<u32>,

    /// Per-caller session cap (spec §6.2.1, ADR-043).
    pub session_cap: Option<u32>,

    /// Optional economic policy as a JSON string (spec §19, ADR-033).
    pub economic_policy_json: Option<String>,

    /// The context's admission capability requirements as a JSON array of
    /// `CapabilityRequirement` objects (spec §7.3.4.4). `None` or an empty
    /// string means no requirements. The array is parsed through the
    /// validating `CapabilityRequirements` type, so a malformed entry or more
    /// than `MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT` entries refuses the
    /// create.
    pub capability_requirements_json: Option<String>,

    /// Consequence rules as a JSON string (ADR-017, #1531).
    /// `None` or empty string means no rules.
    pub consequence_rules_json: Option<String>,

    /// Consequence config as a JSON string (ADR-017, #1531).
    /// `None` means default config.
    pub consequence_config_json: Option<String>,

    /// Role definitions mapping role names to capability lists.
    /// Used by `PyO3` bridge; others leave empty.
    pub roles: Vec<(String, Vec<String>)>,

    /// Initial outlet names.
    ///
    /// A non-empty value is REFUSED: a name cannot carry the operator DID,
    /// schemas, implementation hash, and operator signature a §5.4.1
    /// `OutletRegistrationTerms` requires, and the creator installs
    /// `ContextParams.outlets` straight into the live authorization registry.
    /// See [`build_outlets`] for the refusal and what to call instead.
    pub outlets: Vec<String>,

    /// Optional template identifier (spec §5.14). Used by `PyO3` bridge.
    pub template_id: Option<String>,

    /// Pseudonym rotation policy (spec §9.10.4.1); `None` means no rotation.
    /// [`build_context_params`] rejects a policy that fails
    /// [`PseudonymRotationPolicy::validate`].
    pub pseudonym_rotation: Option<PseudonymRotationPolicy>,
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Converts bridge-agnostic [`CommonContextParams`] into the core
/// [`ContextParams`], performing all shared parsing and validation.
///
/// # Errors
///
/// Returns [`ContextParamsError::Requirement`] for a capability requirement
/// the validating type refuses, [`ContextParamsError::EmptyGovernanceRoster`]
/// for a `threshold`, `majority` or `unanimity` model with no signer or voter,
/// and [`ContextParamsError::Invalid`] on:
/// - An unsupported governance model string
/// - Invalid JSON in `economic_policy_json`, `capability_requirements_json`,
///   `consequence_rules_json`, or `consequence_config_json`
/// - Consequence rule validation failure against the config
pub fn build_context_params(
    params: &CommonContextParams,
) -> Result<ContextParams, ContextParamsError> {
    let mode = match params.mode.as_str() {
        "broadcast" | "Broadcast" => ContextMode::Broadcast,
        _ => ContextMode::Encrypted,
    };
    // Strict §5.4.2.1 parser — malformed outlet stems (e.g. `outlet:invoke:foo`,
    // `outlet_query:` empty suffix, `outlet_query:FOO` uppercase, suffix > 128
    // bytes) reject at the FFI boundary rather than silently degrading to
    // Custom. Per SCP-OUT-014 / ADR-049 §1, the deleted legacy outlet-invoke
    // and pre-rename outlet-invoke stems have no transitional alias.
    let ceiling: Vec<Capability> = params
        .ceiling
        .iter()
        .map(|s| {
            Capability::new(s).ok_or_else(|| {
                format!(
                    "invalid capability {s:?} in ceiling (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                )
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let ceiling_policy = match params.ceiling_policy.as_str() {
        "governed" => CeilingPolicy::Governed,
        _ => CeilingPolicy::Immutable,
    };
    let promotion_policy = match params.promotion_policy.as_str() {
        "promotable" => PromotionPolicy::Promotable,
        _ => PromotionPolicy::NoPromotion,
    };
    let memory_scope = match params.memory_scope.as_str() {
        "summary" => MemoryScope::Summary,
        "full" => MemoryScope::Full,
        _ => MemoryScope::Ephemeral,
    };
    let governance = parse_governance(&params.governance, params)?;
    let ttl = params.ttl;
    let economic_policy = parse_economic_policy(params.economic_policy_json.as_ref())?;
    let capability_requirements =
        parse_capability_requirements(params.capability_requirements_json.as_ref())?;
    let (consequence_rules, consequence_config) = parse_and_validate_consequences(
        params.consequence_rules_json.as_ref(),
        params.consequence_config_json.as_ref(),
    )?;
    let template_id = params
        .template_id
        .as_deref()
        .and_then(|tid| parse_template_id(tid).ok());
    if let Some(policy) = &params.pseudonym_rotation {
        policy
            .validate()
            .map_err(|e| format!("invalid pseudonym_rotation (spec §9.10.4.1): {e}"))?;
    }

    Ok(ContextParams {
        mode,
        ceiling,
        ceiling_policy,
        promotion_policy,
        roles: build_roles(&params.roles)?,
        outlets: build_outlets(&params.outlets)?,
        ttl,
        memory_scope,
        governance,
        template_id,
        economic_policy,
        metadata_visibility: MetadataVisibilityPolicy::default(),
        projection_policy: None,
        discoverable: false,
        max_chain_depth: params.max_chain_depth,
        max_nesting_depth: params.max_nesting_depth,
        session_cap: params.session_cap,
        counterparty_policy: CounterpartyPolicy::default(),
        participation_requirements: Vec::new(),
        capability_requirements,
        incomplete_verification_policy: IncompleteVerificationPolicy::default(),
        min_protocol_version: params.min_protocol_version,
        migration_source: None,
        consequence_rules,
        consequence_config,
        sybil_policy: None,
        pseudonym_rotation: params.pseudonym_rotation,
        // §9.18.B streaming ContextParams fields (SCP-OUT-034) are not yet
        // projected onto the FFI `CommonContextParams` surface; a context
        // created through the bridges takes the protocol defaults until the
        // outlet-streaming FFI surface wires them explicitly.
        ..ContextParams::default()
    })
}

// ---------------------------------------------------------------------------
// Internal helpers (keep build_context_params under 100 lines)
// ---------------------------------------------------------------------------

/// Validates and parses the governance model string.
///
/// A model that needs signers or voters is refused with
/// [`ContextParamsError::EmptyGovernanceRoster`] when none is given; it is
/// never replaced by `single_admin`, which would hand every governance
/// decision to the creator the caller asked to share it with.
fn parse_governance(
    governance: &str,
    params: &CommonContextParams,
) -> Result<GovernanceModel, ContextParamsError> {
    let roster = |list: &Option<Vec<String>>, roster: &'static str| {
        let dids = list.clone().unwrap_or_default();
        if dids.is_empty() {
            Err(ContextParamsError::EmptyGovernanceRoster {
                model: governance.to_owned(),
                roster,
            })
        } else {
            Ok(dids.into_iter().map(scp_did::DID::from).collect::<Vec<_>>())
        }
    };
    match governance {
        "single_admin" | "" => Ok(GovernanceModel::SingleAdmin),
        "threshold" | "multisig" => Ok(GovernanceModel::Threshold {
            threshold: params.governance_threshold.unwrap_or(1),
            signers: roster(&params.governance_signers, "signer")?,
        }),
        "majority" | "token_voting" => Ok(GovernanceModel::Majority {
            eligible_voters: roster(&params.governance_voters, "voter")?,
        }),
        "unanimity" => Ok(GovernanceModel::Unanimity {
            eligible_voters: roster(&params.governance_voters, "voter")?,
        }),
        other => Err(ContextParamsError::Invalid(format!(
            "unsupported governance model: {other:?} — \
             expected \"single_admin\", \"threshold\", \"majority\", or \"unanimity\""
        ))),
    }
}

/// Parses an optional economic policy JSON string.
fn parse_economic_policy(
    json: Option<&String>,
) -> Result<Option<scp_core::economy::EconomicPolicy>, String> {
    json.map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| serde_json::from_str(s).map_err(|e| format!("invalid economic_policy JSON: {e}")))
        .transpose()
}

/// Parses the admission capability requirements through the validating
/// [`CapabilityRequirements`] type; absent or empty means none.
///
/// The JSON decodes to the unvalidated wire form first, so a shape the
/// protocol refuses comes back as its typed [`AdmissionError`] and keeps its
/// own code, instead of a decoder message.
fn parse_capability_requirements(
    json: Option<&String>,
) -> Result<CapabilityRequirements, ContextParamsError> {
    let Some(json) = json.map(String::as_str).filter(|s| !s.is_empty()) else {
        return Ok(CapabilityRequirements::default());
    };
    decode_capability_requirements(json)
}

/// Decodes a JSON array of capability requirements through the validating
/// types: the wire form first, then each requirement, then the list, so every
/// refusal keeps the code [`ContextParamsError::code`] gives it.
fn decode_capability_requirements(
    json: &str,
) -> Result<CapabilityRequirements, ContextParamsError> {
    let raw: Vec<RawCapabilityRequirement> = serde_json::from_str(json).map_err(|e| {
        ContextParamsError::Invalid(format!("invalid capability_requirements JSON: {e}"))
    })?;
    let validated = raw
        .into_iter()
        .map(CapabilityRequirement::try_from)
        .collect::<Result<Vec<_>, AdmissionError>>()?;
    Ok(CapabilityRequirements::try_from(validated)?)
}

/// Builds the `ModifyCapabilityRequirements` governance action (spec 07
/// §7.3.4.4) from a JSON array holding the complete new list; `[]` clears it.
///
/// Every bridge's `modify capability requirements` export calls this, so a
/// malformed requirement reaches the caller with its own code (7147, 7148,
/// 7150) and malformed JSON with 7000, the same codes context creation gives.
///
/// # Errors
///
/// [`ContextParamsError`] when the JSON or a requirement is malformed.
pub fn modify_capability_requirements_action(
    requirements_json: &str,
) -> Result<GovernanceAction, ContextParamsError> {
    Ok(GovernanceAction::ModifyCapabilityRequirements {
        requirements: decode_capability_requirements(requirements_json)?,
    })
}

/// Parses and cross-validates consequence rules and config from JSON strings.
fn parse_and_validate_consequences(
    rules_json: Option<&String>,
    config_json: Option<&String>,
) -> Result<(Vec<ConsequenceRule>, ConsequenceConfig), String> {
    let rules: Vec<ConsequenceRule> = rules_json
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            serde_json::from_str(s).map_err(|e| format!("invalid consequence_rules JSON: {e}"))
        })
        .transpose()?
        .unwrap_or_default();
    let config: ConsequenceConfig = config_json
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            serde_json::from_str(s).map_err(|e| format!("invalid consequence_config JSON: {e}"))
        })
        .transpose()?
        .unwrap_or_default();
    for rule in &rules {
        rule.validate_against_config(&config)
            .map_err(|e| format!("consequence rule validation failed: {e}"))?;
    }
    Ok((rules, config))
}

/// Converts role name/capabilities pairs into core `RoleDefinition` values.
fn build_roles(roles: &[(String, Vec<String>)]) -> Result<Vec<RoleDefinition>, String> {
    roles
        .iter()
        .map(|(name, caps)| {
            let capabilities = caps
                .iter()
                .map(|s| {
                    Capability::new(s).ok_or_else(|| {
                        format!(
                            "invalid capability {s:?} in role {name:?} (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                        )
                    })
                })
                .collect::<Result<HashSet<_>, String>>()?;
            Ok(RoleDefinition {
                name: name.clone(),
                capabilities,
            })
        })
        .collect()
}

/// Refuses a name-only genesis outlet declaration, and accepts an empty one.
///
/// `CommonContextParams::outlets` carries one string per outlet. A §5.4.1
/// `OutletRegistrationTerms` carries an operator DID, an input schema, an output
/// schema, an implementation hash, and the operator's signature over the
/// canonical digest — none of which a name can supply. This function used to
/// fabricate them: `did:key:placeholder` for the operator, `{}` for both
/// schemas, 32 zero bytes for the implementation hash, and an empty signature.
///
/// Those fabricated values reached no live state while
/// `state::fresh_governance_state` hard-set `registered_outlets` to an empty
/// vec. GitHub #2020 made the creator seed the live registry from
/// `ContextParams.outlets`, at which point a bridge caller passing an outlet
/// name would install a registration naming an unresolvable operator into the
/// registry that authorizes outlet invocation, and would append an event-log
/// leaf asserting that an operator registered it. A fabricated grant that reads
/// as a real one is worse than no grant, because a reader cannot detect it, so
/// this path fails closed instead (GitHub #2250).
///
/// # Errors
///
/// Returns an error naming the fields the bridge surface cannot carry when
/// `outlets` is non-empty.
fn build_outlets(outlets: &[String]) -> Result<Vec<OutletRegistrationTerms>, String> {
    if let Some(first) = outlets.first() {
        return Err(format!(
            "cannot declare genesis outlet {first:?}: the bridge's outlet parameter carries \
             names only, and a §5.4.1 OutletRegistrationTerms also requires an operator DID, an \
             input schema, an output schema, an implementation hash, and the operator's \
             signature. Create the context with no outlets and register each one through the \
             outlet-registration governance action, which carries the full registration."
        ));
    }
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Template ID parsing (shared across all FFI bridges)
// ---------------------------------------------------------------------------

/// Parses a template ID string into the core `TemplateId` type.
///
/// Accepts both the variant name and the serde-renamed form. Returns `Err` if
/// the string is not a recognized template identifier.
fn parse_template_id(tid: &str) -> Result<scp_core::context::params::TemplateId, String> {
    use scp_core::context::params::TemplateId;
    match tid {
        "BilateralEphemeral" => Ok(TemplateId::BilateralEphemeral),
        "BilateralPersistent" => Ok(TemplateId::BilateralPersistent),
        "Coordination" => Ok(TemplateId::Coordination),
        "GroupDiscussion" => Ok(TemplateId::GroupDiscussion),
        "PublicBroadcast" => Ok(TemplateId::PublicBroadcast),
        "GatedBroadcast" => Ok(TemplateId::GatedBroadcast),
        "scp:template/outlet-interface" | "OutletInterfaceTemplate" => {
            Ok(TemplateId::OutletInterfaceTemplate)
        }
        "PaidService" | "scp:template/paid-service" => Ok(TemplateId::PaidService),
        "PaidBroadcast" | "scp:template/paid-broadcast" => Ok(TemplateId::PaidBroadcast),
        "scp:template/handle-registry"
        | "HandleRegistry"
        | "scp:template/discovery-context"
        | "DiscoveryContext" => Ok(TemplateId::HandleRegistry),
        _ => Err(format!(
            "unknown template ID: {tid:?} — valid values: BilateralEphemeral, \
             BilateralPersistent, Coordination, GroupDiscussion, PublicBroadcast, \
             GatedBroadcast, scp:template/outlet-interface, PaidService, PaidBroadcast, \
             HandleRegistry, scp:template/handle-registry, DiscoveryContext, \
             scp:template/discovery-context"
        )),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_core::trust::challenge::MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT;

    /// Helper: build and assert success.
    fn build_ok(params: &CommonContextParams) -> ContextParams {
        build_context_params(params).unwrap()
    }

    /// Helper: build and assert failure.
    fn build_err(params: &CommonContextParams) -> String {
        build_context_params(params).unwrap_err().to_string()
    }

    #[test]
    fn default_params_produce_valid_context_params() {
        let ctx = build_ok(&CommonContextParams::default());
        assert!(matches!(ctx.mode, ContextMode::Encrypted));
        assert!(ctx.ceiling.is_empty());
        assert!(matches!(ctx.ceiling_policy, CeilingPolicy::Immutable));
        assert!(matches!(ctx.promotion_policy, PromotionPolicy::NoPromotion));
        assert!(matches!(ctx.memory_scope, MemoryScope::Ephemeral));
        assert!(matches!(ctx.governance, GovernanceModel::SingleAdmin));
        assert!(ctx.ttl.is_none());
        assert!(ctx.economic_policy.is_none());
        assert!(ctx.consequence_rules.is_empty());
    }

    /// One `ChallengeVerified` requirement naming `verifiers`, as JSON.
    fn requirement_json(verifiers: &[String]) -> serde_json::Value {
        serde_json::json!({
            "capability": "scp:capability:schema-validation/v1",
            "verification_level": "ChallengeVerified",
            "trusted_verifiers": verifiers,
        })
    }

    fn verifier(seed: u8) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        scp_did::did_dht_from_public_key(&key.verifying_key().to_bytes()).to_string()
    }

    #[test]
    fn capability_requirements_reach_context_params() {
        let json = serde_json::json!([requirement_json(&[verifier(7)])]).to_string();
        let ctx = build_ok(&CommonContextParams {
            capability_requirements_json: Some(json),
            ..Default::default()
        });
        assert_eq!(ctx.capability_requirements.len(), 1);
        let requirement = &ctx.capability_requirements.as_slice()[0];
        assert_eq!(
            requirement.capability().to_string(),
            "scp:capability:schema-validation/v1"
        );
        assert_eq!(requirement.trusted_verifiers().len(), 1);
        // Absent and empty both mean no requirements.
        assert!(
            build_ok(&CommonContextParams::default())
                .capability_requirements
                .is_empty()
        );
        let empty = build_ok(&CommonContextParams {
            capability_requirements_json: Some(String::new()),
            ..Default::default()
        });
        assert!(empty.capability_requirements.is_empty());
    }

    /// Each refusal keeps its own code: a shape rule 7150, a non-canonical
    /// verifier 7147, more than the per-context bound 7148, and JSON that does
    /// not decode 7000.
    #[test]
    fn invalid_capability_requirements_refuse_create_with_their_codes() {
        let refuse = |json: String| {
            build_context_params(&CommonContextParams {
                capability_requirements_json: Some(json),
                ..Default::default()
            })
            .unwrap_err()
        };
        // A ChallengeVerified requirement must name a verifier.
        let err = refuse(serde_json::json!([requirement_json(&[])]).to_string());
        assert!(
            matches!(
                err,
                ContextParamsError::Requirement(AdmissionError::InvalidRequirement { .. })
            ),
            "{err:?}"
        );
        assert_eq!(err.code(), crate::error_codes::VALID_7150);
        assert!(err.to_string().contains("names a verifier"), "{err}");
        // A verifier that is not the canonical spelling of its key.
        let mut padded = verifier(7);
        padded.push('=');
        let err = refuse(serde_json::json!([requirement_json(&[padded])]).to_string());
        assert_eq!(err.code(), crate::error_codes::VALID_7147, "{err:?}");
        // More than the per-context bound.
        let over: Vec<_> = (0..=MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT)
            .map(|_| requirement_json(&[verifier(7)]))
            .collect();
        let err = refuse(serde_json::Value::from(over).to_string());
        assert!(
            matches!(
                err,
                ContextParamsError::Requirement(
                    AdmissionError::TooManyCapabilityRequirements { .. }
                )
            ),
            "{err:?}"
        );
        assert_eq!(err.code(), crate::error_codes::VALID_7148);
        // Malformed JSON.
        let err = refuse("{".to_owned());
        assert!(matches!(err, ContextParamsError::Invalid(_)), "{err:?}");
        assert_eq!(err.code(), crate::error_codes::VALID_7000);
        assert!(
            err.to_string()
                .contains("invalid capability_requirements JSON"),
            "{err}"
        );
    }

    #[test]
    fn modify_capability_requirements_action_keeps_each_refusal_code() {
        let list = serde_json::json!([requirement_json(&[verifier(7)])]).to_string();
        let GovernanceAction::ModifyCapabilityRequirements { requirements } =
            modify_capability_requirements_action(&list).unwrap()
        else {
            panic!("the builder makes a ModifyCapabilityRequirements action");
        };
        assert_eq!(requirements.len(), 1);
        let GovernanceAction::ModifyCapabilityRequirements { requirements } =
            modify_capability_requirements_action("[]").unwrap()
        else {
            panic!("the builder makes a ModifyCapabilityRequirements action");
        };
        assert!(requirements.is_empty());

        let code = |json: &str| {
            modify_capability_requirements_action(json)
                .unwrap_err()
                .code()
        };
        assert_eq!(
            code(&serde_json::json!([requirement_json(&[])]).to_string()),
            crate::error_codes::VALID_7150
        );
        let over: Vec<_> = (0..=MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT)
            .map(|_| requirement_json(&[verifier(7)]))
            .collect();
        assert_eq!(
            code(&serde_json::Value::from(over).to_string()),
            crate::error_codes::VALID_7148
        );
        // An absent list is not a clear: the caller must send `[]`.
        assert_eq!(code(""), crate::error_codes::VALID_7000);
        assert_eq!(code("{"), crate::error_codes::VALID_7000);
    }

    #[test]
    fn pseudonym_rotation_policy_carried_through() {
        let policy = PseudonymRotationPolicy {
            interval_secs: Some(3_600),
            on_membership_change: true,
        };
        let ctx = build_ok(&CommonContextParams {
            pseudonym_rotation: Some(policy),
            ..Default::default()
        });
        assert_eq!(ctx.pseudonym_rotation, Some(policy));
        assert_eq!(
            build_ok(&CommonContextParams::default()).pseudonym_rotation,
            None
        );
    }

    #[test]
    fn invalid_pseudonym_rotation_policy_rejected() {
        for invalid in [
            PseudonymRotationPolicy {
                interval_secs: None,
                on_membership_change: false,
            },
            PseudonymRotationPolicy {
                interval_secs: Some(599),
                on_membership_change: false,
            },
        ] {
            let err = build_err(&CommonContextParams {
                pseudonym_rotation: Some(invalid),
                ..Default::default()
            });
            assert!(err.contains("pseudonym_rotation"), "{err}");
        }
    }

    #[test]
    fn broadcast_mode_parsed() {
        let ctx = build_ok(&CommonContextParams {
            mode: "broadcast".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.mode, ContextMode::Broadcast));
    }

    #[test]
    fn broadcast_mode_titlecase_parsed() {
        let ctx = build_ok(&CommonContextParams {
            mode: "Broadcast".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.mode, ContextMode::Broadcast));
    }

    #[test]
    fn ceiling_parsed() {
        let ctx = build_ok(&CommonContextParams {
            ceiling: vec!["messages:write".to_owned(), "outlet:call:*".to_owned()],
            ..Default::default()
        });
        assert_eq!(ctx.ceiling.len(), 2);
    }

    #[test]
    fn governed_ceiling_policy() {
        let ctx = build_ok(&CommonContextParams {
            ceiling_policy: "governed".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.ceiling_policy, CeilingPolicy::Governed));
    }

    #[test]
    fn promotable_policy() {
        let ctx = build_ok(&CommonContextParams {
            promotion_policy: "promotable".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.promotion_policy, PromotionPolicy::Promotable));
    }

    #[test]
    fn memory_scope_full() {
        let ctx = build_ok(&CommonContextParams {
            memory_scope: "full".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.memory_scope, MemoryScope::Full));
    }

    #[test]
    fn memory_scope_summary() {
        let ctx = build_ok(&CommonContextParams {
            memory_scope: "summary".to_owned(),
            ..Default::default()
        });
        assert!(matches!(ctx.memory_scope, MemoryScope::Summary));
    }

    /// A model that needs signers or voters is refused when none is given,
    /// with the typed error and the validation code, and never becomes
    /// `SingleAdmin`; with a roster it builds the model it names.
    #[test]
    fn parse_governance_refuses_empty_signers_and_voters() {
        for (model, roster) in [
            ("threshold", "signer"),
            ("multisig", "signer"),
            ("majority", "voter"),
            ("token_voting", "voter"),
            ("unanimity", "voter"),
        ] {
            for empty in [None, Some(Vec::new())] {
                let err = build_context_params(&CommonContextParams {
                    governance: model.to_owned(),
                    governance_signers: empty.clone(),
                    governance_voters: empty,
                    ..Default::default()
                })
                .unwrap_err();
                assert!(
                    matches!(
                        &err,
                        ContextParamsError::EmptyGovernanceRoster { model: m, roster: r }
                            if m == model && *r == roster
                    ),
                    "{model}: {err:?}"
                );
                assert_eq!(err.code(), VALID_7000);
            }
        }
        let alice = vec!["did:dht:alice".to_owned()];
        let threshold = build_ok(&CommonContextParams {
            governance: "threshold".to_owned(),
            governance_signers: Some(alice.clone()),
            ..Default::default()
        });
        assert!(matches!(
            threshold.governance,
            GovernanceModel::Threshold { .. }
        ));
        let unanimity = build_ok(&CommonContextParams {
            governance: "unanimity".to_owned(),
            governance_voters: Some(alice),
            ..Default::default()
        });
        assert!(matches!(
            unanimity.governance,
            GovernanceModel::Unanimity { .. }
        ));
    }

    #[test]
    fn unsupported_governance_rejected() {
        let err = build_err(&CommonContextParams {
            governance: "federation".to_owned(),
            ..Default::default()
        });
        assert!(err.contains("unsupported governance model"));
    }

    #[test]
    fn ttl_set() {
        let ctx = build_ok(&CommonContextParams {
            ttl: Some(Duration::from_hours(1)),
            ..Default::default()
        });
        assert_eq!(ctx.ttl, Some(Duration::from_hours(1)));
    }

    #[test]
    fn ttl_none_when_not_provided() {
        let ctx = build_ok(&CommonContextParams::default());
        assert!(ctx.ttl.is_none());
    }

    #[test]
    fn min_protocol_version_set() {
        let ctx = build_ok(&CommonContextParams {
            min_protocol_version: Some((1, 2)),
            ..Default::default()
        });
        assert_eq!(ctx.min_protocol_version, Some((1, 2)));
    }

    #[test]
    fn invalid_economic_policy_json_rejected() {
        let err = build_err(&CommonContextParams {
            economic_policy_json: Some("not json".to_owned()),
            ..Default::default()
        });
        assert!(err.contains("invalid economic_policy JSON"));
    }

    #[test]
    fn invalid_consequence_rules_json_rejected() {
        let err = build_err(&CommonContextParams {
            consequence_rules_json: Some("not json".to_owned()),
            ..Default::default()
        });
        assert!(err.contains("invalid consequence_rules JSON"));
    }

    #[test]
    fn invalid_consequence_config_json_rejected() {
        let err = build_err(&CommonContextParams {
            consequence_config_json: Some("not json".to_owned()),
            ..Default::default()
        });
        assert!(err.contains("invalid consequence_config JSON"));
    }

    #[test]
    fn template_id_parsed_variant_name() {
        let ctx = build_ok(&CommonContextParams {
            template_id: Some("GroupDiscussion".to_owned()),
            ..Default::default()
        });
        assert!(ctx.template_id.is_some());
    }

    #[test]
    fn template_id_parsed_serde_form() {
        let ctx = build_ok(&CommonContextParams {
            template_id: Some("scp:template/outlet-interface".to_owned()),
            ..Default::default()
        });
        assert!(ctx.template_id.is_some());
    }

    #[test]
    fn invalid_template_id_ignored() {
        // Invalid template IDs are silently ignored (None), matching existing behavior
        let ctx = build_ok(&CommonContextParams {
            template_id: Some("invalid:template".to_owned()),
            ..Default::default()
        });
        assert!(ctx.template_id.is_none());
    }

    #[test]
    fn roles_converted() {
        let ctx = build_ok(&CommonContextParams {
            roles: vec![("admin".to_owned(), vec!["messages:write".to_owned()])],
            ..Default::default()
        });
        assert_eq!(ctx.roles.len(), 1);
        assert_eq!(ctx.roles[0].name, "admin");
    }

    /// A name-only genesis outlet declaration is refused rather than fabricated
    /// (GitHub #2250). Before the refusal this call returned one
    /// `OutletRegistrationTerms` whose operator DID was the literal
    /// `did:key:placeholder`, whose schemas were both `{}`, and whose signature
    /// was empty — values the creator now installs into the live authorization
    /// registry.
    #[test]
    fn name_only_genesis_outlet_declaration_is_refused() {
        let err = build_err(&CommonContextParams {
            outlets: vec!["calculator".to_owned()],
            ..Default::default()
        });
        assert!(
            err.contains("calculator"),
            "the refusal names the outlet it refused, got {err}"
        );
        assert!(
            err.contains("operator DID"),
            "the refusal names a field the bridge surface cannot carry, got {err}"
        );
    }

    /// An empty outlet list is the only accepted value, and it produces an empty
    /// genesis declaration rather than an error.
    #[test]
    fn empty_outlet_declaration_is_accepted() {
        let ctx = build_ok(&CommonContextParams {
            outlets: Vec::new(),
            ..Default::default()
        });
        assert!(ctx.outlets.is_empty());
    }

    #[test]
    fn limits_passed_through() {
        let ctx = build_ok(&CommonContextParams {
            max_chain_depth: Some(4),
            max_nesting_depth: Some(10),
            session_cap: Some(500),
            ..Default::default()
        });
        assert_eq!(ctx.max_chain_depth, Some(4));
        assert_eq!(ctx.max_nesting_depth, Some(10));
        assert_eq!(ctx.session_cap, Some(500));
    }
}
