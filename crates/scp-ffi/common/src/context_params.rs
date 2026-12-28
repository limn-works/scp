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
use std::num::NonZeroU32;
use std::time::Duration;

use scp_core::context::ContextParams;
use scp_core::context::governance::GovernanceModelConfig;
use scp_core::context::params::{
    CeilingPolicy, ContextMetadataKey, ContextMode, MemoryScope, MetadataVisibilityPolicy,
    PromotionPolicy, PseudonymRotationPolicy, RoleDefinition,
};
use scp_core::context::roles::Capability;
use scp_core::provenance::CounterpartyPolicy;
use scp_core::trust::ConsequenceRule;
use scp_core::trust::admission::CapabilityRequirements;
use scp_did::DID;
use scp_protocol::context::outlets::{OutletRegistrationHeader, OutletRegistrationPolicy};
use scp_protocol::node::governed_list::{NodeList, NodeListRuleError};
use scp_protocol::trust::{AdmissionError, CapabilityRequirement, RawCapabilityRequirement};

use crate::error_codes::{
    VALID_7000, VALID_7004, VALID_7005, admission_error_code, node_list_rule_code,
};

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
    /// A `threshold` governance request named no signer. Such a policy would
    /// have no one to approve an action, and the bridge never substitutes
    /// `single_admin` for it. The bridge reports [`VALID_7000`].
    #[error("the threshold governance policy needs at least one signer, and none was given")]
    EmptySignerList,
    /// The parameters declare no ceiling, a `null` one, or an empty one
    /// (construction.md M2). The bridge reports [`VALID_7004`] for the first
    /// two, a missing required field, and [`VALID_7005`] for the third, an
    /// invalid field value, as for [`ContextError::CeilingRequired`].
    ///
    /// [`ContextError::CeilingRequired`]: scp_core::context::ContextError::CeilingRequired
    #[error("context creation requires a non-empty capability ceiling: {0}")]
    CeilingRequired(scp_core::context::CeilingDeclaration),
    /// The node list breaks a rule of `09-security-model.md` §9.6.3 "The
    /// record". The bridge reports the code [`node_list_rule_code`] gives the
    /// rule.
    #[error("invalid node_list: {0}")]
    NodeList(#[from] NodeListRuleError),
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
            Self::Invalid(_) | Self::EmptySignerList => VALID_7000,
            Self::Requirement(e) => admission_error_code(e).0,
            Self::CeilingRequired(
                scp_core::context::CeilingDeclaration::Absent
                | scp_core::context::CeilingDeclaration::Null,
            ) => VALID_7004,
            Self::CeilingRequired(scp_core::context::CeilingDeclaration::Empty) => VALID_7005,
            Self::NodeList(e) => node_list_rule_code(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Governance input
// ---------------------------------------------------------------------------

/// The governance policy a create call names (spec 05 §5.13.3, "Governance
/// policy").
///
/// It is one of the four [`GovernanceModelConfig`] variants, every field
/// required, with no `SingleAdmin` admin, because at creation the admin is
/// the creator (§5.13.3: "At creation, `admin_did` is the `creator_did`").
/// [`build_context_params`] writes the create call's creator as `admin_did`.
/// The policy names no voter list: the voters of `Majority` and `Unanimity`
/// are the members that hold `GovernanceVote`.
///
/// Every bridge parses its input into this type, and no bridge supplies a
/// default (construction.md: no silent security default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceInput {
    /// The creator governs alone.
    SingleAdmin,
    /// `threshold` of `signers` approve.
    Threshold {
        /// The signer DIDs. Creation sorts them and refuses a repeat.
        signers: Vec<String>,
        /// Approvals required, `1..=signers.len()`.
        threshold: u32,
        /// Voting window in seconds, `300..=604_800`.
        voting_window_secs: u64,
    },
    /// A majority of the members holding `GovernanceVote` approve.
    Majority {
        /// Voting window in seconds, `300..=604_800`.
        voting_window_secs: u64,
        /// Minimum participation in basis points, `1..=10_000`.
        min_participation_bps: u32,
    },
    /// Every member holding `GovernanceVote` approves.
    Unanimity {
        /// Voting window in seconds, `300..=604_800`.
        voting_window_secs: u64,
    },
}

/// The key spelling of a bridge's governance object: the TypeScript SDK
/// writes `votingWindowSecs`, the Python SDK `voting_window_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCase {
    /// `votingWindowSecs`, `minParticipationBps`.
    Camel,
    /// `voting_window_secs`, `min_participation_bps`.
    Snake,
}

impl GovernanceInput {
    /// Parses the governance object a JSON-shaped bridge exchanges:
    /// `{"model": "single_admin"}`, `{"model": "threshold", "signers": [..],
    /// "threshold": n, "votingWindowSecs": s}`, `{"model": "majority",
    /// "votingWindowSecs": s, "minParticipationBps": b}` or `{"model":
    /// "unanimity", "votingWindowSecs": s}`, with the keys in `case`.
    ///
    /// # Errors
    ///
    /// [`ContextParamsError::Invalid`] for a value that is not an object, an
    /// unknown `model`, a missing or mistyped field, or a key the model does
    /// not take; [`ContextParamsError::EmptySignerList`] for a `threshold`
    /// policy with no signer.
    pub fn from_json(value: &serde_json::Value, case: KeyCase) -> Result<Self, ContextParamsError> {
        let (window_key, bps_key) = match case {
            KeyCase::Camel => ("votingWindowSecs", "minParticipationBps"),
            KeyCase::Snake => ("voting_window_secs", "min_participation_bps"),
        };
        let invalid = |detail: String| ContextParamsError::Invalid(format!("governance: {detail}"));
        let object = value
            .as_object()
            .ok_or_else(|| invalid("expected an object with a \"model\" key".to_owned()))?;
        let model = object
            .get("model")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid("\"model\" must be a string".to_owned()))?;
        let allowed: &[&str] = match model {
            "single_admin" => &["model"],
            "threshold" => &["model", "signers", "threshold", window_key],
            "majority" => &["model", window_key, bps_key],
            "unanimity" => &["model", window_key],
            other => {
                return Err(invalid(format!(
                    "unsupported model {other:?}: expected \"single_admin\", \"threshold\", \
                     \"majority\", or \"unanimity\""
                )));
            }
        };
        if let Some(extra) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(invalid(format!("model {model:?} takes no key {extra:?}")));
        }
        let uint = |key: &str| {
            object
                .get(key)
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| invalid(format!("{key:?} must be a non-negative integer")))
        };
        let u32_of = |key: &str| {
            uint(key)
                .and_then(|v| u32::try_from(v).map_err(|_| invalid(format!("{key:?} exceeds u32"))))
        };
        match model {
            "single_admin" => Ok(Self::SingleAdmin),
            "threshold" => {
                let signers = object
                    .get("signers")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| invalid("\"signers\" must be an array".to_owned()))?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| invalid("every signer must be a string".to_owned()))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Threshold {
                    signers,
                    threshold: u32_of("threshold")?,
                    voting_window_secs: uint(window_key)?,
                })
            }
            "majority" => Ok(Self::Majority {
                voting_window_secs: uint(window_key)?,
                min_participation_bps: u32_of(bps_key)?,
            }),
            _ => Ok(Self::Unanimity {
                voting_window_secs: uint(window_key)?,
            }),
        }
    }

    /// The snake-case model name, as [`governance_model_name`] gives it for
    /// the policy this input builds.
    #[must_use]
    pub const fn model_name(&self) -> &'static str {
        match self {
            Self::SingleAdmin => "single_admin",
            Self::Threshold { .. } => "threshold",
            Self::Majority { .. } => "majority",
            Self::Unanimity { .. } => "unanimity",
        }
    }

    /// The input that builds `config`, for a bridge that reports a joined
    /// context's params in its own create-input form: a `SingleAdmin`
    /// policy's admin is the context's, not an input.
    #[must_use]
    pub fn from_config(config: &GovernanceModelConfig) -> Self {
        match config {
            GovernanceModelConfig::SingleAdmin { admin_did: _ } => Self::SingleAdmin,
            GovernanceModelConfig::Threshold {
                signers,
                threshold,
                voting_window_secs,
            } => Self::Threshold {
                signers: signers.iter().map(|did| did.as_ref().to_owned()).collect(),
                threshold: *threshold,
                voting_window_secs: *voting_window_secs,
            },
            GovernanceModelConfig::Majority {
                voting_window_secs,
                min_participation_bps,
            } => Self::Majority {
                voting_window_secs: *voting_window_secs,
                min_participation_bps: *min_participation_bps,
            },
            GovernanceModelConfig::Unanimity { voting_window_secs } => Self::Unanimity {
                voting_window_secs: *voting_window_secs,
            },
        }
    }

    /// The policy a context `creator` creates under this input: a
    /// `SingleAdmin` input names `creator` as `admin_did`.
    ///
    /// # Errors
    ///
    /// [`ContextParamsError::EmptySignerList`] for a `Threshold` input with
    /// no signer.
    pub fn into_config(self, creator: &DID) -> Result<GovernanceModelConfig, ContextParamsError> {
        Ok(match self {
            Self::SingleAdmin => GovernanceModelConfig::SingleAdmin {
                admin_did: creator.clone(),
            },
            Self::Threshold {
                signers,
                threshold,
                voting_window_secs,
            } => {
                if signers.is_empty() {
                    return Err(ContextParamsError::EmptySignerList);
                }
                GovernanceModelConfig::Threshold {
                    signers: signers.into_iter().map(DID::from).collect(),
                    threshold,
                    voting_window_secs,
                }
            }
            Self::Majority {
                voting_window_secs,
                min_participation_bps,
            } => GovernanceModelConfig::Majority {
                voting_window_secs,
                min_participation_bps,
            },
            Self::Unanimity { voting_window_secs } => {
                GovernanceModelConfig::Unanimity { voting_window_secs }
            }
        })
    }
}

/// The snake-case model name every bridge's handle reports for a policy:
/// `"single_admin"`, `"threshold"`, `"majority"` or `"unanimity"`.
#[must_use]
pub const fn governance_model_name(config: &GovernanceModelConfig) -> &'static str {
    match config {
        GovernanceModelConfig::SingleAdmin { .. } => "single_admin",
        GovernanceModelConfig::Threshold { .. } => "threshold",
        GovernanceModelConfig::Majority { .. } => "majority",
        GovernanceModelConfig::Unanimity { .. } => "unanimity",
    }
}

// ---------------------------------------------------------------------------
// Node list input
// ---------------------------------------------------------------------------

/// The node list a create call names, as the caller wrote it: the genesis
/// `ContextParams` member `node_list` (spec 05 §5.12.3.5).
///
/// [`build_context_params`] checks it with [`NodeList::new`], the one check
/// of `09-security-model.md` §9.6.3 "The record", and no bridge sorts,
/// deduplicates or rewrites a URL before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListInput {
    /// The list's entries, node URL strings.
    pub entries: Vec<String>,
    /// The list's bootstrap URLs, node URL strings.
    pub bootstrap: Vec<String>,
}

impl NodeListInput {
    /// Parses the JSON form every bridge exchanges: `null` for no list, or
    /// an object of exactly `entries` and `bootstrap`, each an array of
    /// strings. A params object that omits `member` passes `null` here.
    ///
    /// # Errors
    ///
    /// [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) naming `member`
    /// for any other value.
    pub fn from_json(
        value: &serde_json::Value,
        member: &str,
    ) -> Result<Option<Self>, ContextParamsError> {
        let invalid = |detail: &str| {
            ContextParamsError::Invalid(format!(
                "{member} must be null or an object of exactly entries and bootstrap, each a \
                 list of node URL strings: {detail}"
            ))
        };
        if value.is_null() {
            return Ok(None);
        }
        let object = value.as_object().ok_or_else(|| invalid("not an object"))?;
        if let Some(extra) = object
            .keys()
            .find(|key| !matches!(key.as_str(), "entries" | "bootstrap"))
        {
            return Err(invalid(&format!("unknown member {extra:?}")));
        }
        let list = |key: &str| {
            object
                .get(key)
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| invalid(&format!("{key} is not a list")))?
                .iter()
                .map(|url| {
                    url.as_str().map(str::to_owned).ok_or_else(|| {
                        invalid(&format!("{key} holds a value that is not a string"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Some(Self {
            entries: list("entries")?,
            bootstrap: list("bootstrap")?,
        }))
    }

    /// Parses `text`, the JSON text of the form [`Self::from_json`] reads,
    /// for a bridge whose create params carry the list as a JSON string.
    ///
    /// # Errors
    ///
    /// [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) naming `member`
    /// when `text` is not JSON (an escaped lone surrogate among such text),
    /// and every error of [`Self::from_json`].
    pub fn from_json_text(text: &str, member: &str) -> Result<Option<Self>, ContextParamsError> {
        let value: serde_json::Value = serde_json::from_str(text).map_err(|e| {
            ContextParamsError::Invalid(format!(
                "{member} must be the JSON text of null or of an object of exactly entries and \
                 bootstrap: {e}"
            ))
        })?;
        Self::from_json(&value, member)
    }

    /// The [`NodeList`] this input names, under every rule of
    /// `09-security-model.md` §9.6.3 "The record".
    ///
    /// # Errors
    ///
    /// The [`NodeListRuleError`] of the first rule the input breaks.
    pub fn to_list(&self) -> Result<NodeList, NodeListRuleError> {
        NodeList::new(&self.entries, &self.bootstrap)
    }

    /// The input that names `list`, for a bridge that reports a joined
    /// context's params in its own create-input form.
    #[must_use]
    pub fn from_list(list: &NodeList) -> Self {
        let strings =
            |urls: &[scp_did::NodeUrl]| urls.iter().map(|u| u.as_str().to_owned()).collect();
        Self {
            entries: strings(list.entries()),
            bootstrap: strings(list.bootstrap()),
        }
    }

    /// The JSON form [`Self::from_json`] reads, with the members in byte
    /// order.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "bootstrap": self.bootstrap, "entries": self.entries })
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
///
/// `governance` is a required [`GovernanceInput`], so the struct has no
/// `Default`.
#[derive(Debug, Clone)]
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

    /// The governance policy (spec 05 §5.13.3). Required: no bridge
    /// supplies a default.
    pub governance: GovernanceInput,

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

    /// Whether a consequence rule may name `RevokeAccess` (spec 05
    /// §5.12.3.5, §7.3.7). `false` keeps revocation a governance action.
    pub allow_automatic_access_revocation: bool,

    /// Role definitions mapping role names to capability lists.
    /// Used by `PyO3` bridge; others leave empty.
    pub roles: Vec<(String, Vec<String>)>,

    /// Initial outlet names.
    ///
    /// A non-empty value is REFUSED: a name cannot carry the operator DID,
    /// schemas, implementation hash, and operator signature a §5.4.1
    /// `OutletRegistration` requires, and the creator installs
    /// `ContextParams.outlets` straight into the live authorization registry.
    /// See [`build_outlets`] for the refusal and what to call instead.
    pub outlets: Vec<String>,

    /// Optional template identifier (spec §5.14). Used by `PyO3` bridge.
    pub template_id: Option<String>,

    /// Pseudonym rotation policy (spec §9.10.4.1); `None` means no rotation.
    /// [`build_context_params`] rejects a policy that fails
    /// [`PseudonymRotationPolicy::validate`].
    pub pseudonym_rotation: Option<PseudonymRotationPolicy>,

    /// How many epochs the context and its members keep (spec 05 §5.16.2
    /// item 11). Required: each bridge parses it with
    /// [`parse_epoch_retention`], which refuses an absent or zero value.
    pub epoch_retention: NonZeroU32,

    /// Which outlet changes need a vote (spec 05 §5.4). Required: each
    /// bridge parses it with [`parse_outlet_registration_policy`] or builds
    /// it from typed records, and no bridge supplies a default.
    pub outlet_registration_policy: OutletRegistrationPolicy,

    /// The genesis member `node_list` (spec 05 §5.12.3.5), as the caller
    /// wrote it; `None` founds a context whose member is `null`.
    /// [`build_context_params`] checks it before any other member.
    pub node_list: Option<NodeListInput>,
}

/// Parses a bridge's `epoch_retention` (spec 05 §5.16.2 item 11): an integer
/// from 1 to 2^32−1, with no default.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) when the value is
/// absent, zero, negative, or above 2^32−1.
pub fn parse_epoch_retention(value: Option<i64>) -> Result<NonZeroU32, ContextParamsError> {
    let value = value.ok_or_else(|| {
        ContextParamsError::Invalid(
            "epoch_retention is required: an integer from 1 to 4294967295 (spec 05 §5.16.2 \
             item 11)"
                .to_owned(),
        )
    })?;
    u32::try_from(value)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(|| {
            ContextParamsError::Invalid(format!(
                "epoch_retention {value} is out of range: an integer from 1 to 4294967295"
            ))
        })
}

/// Parses a bridge's `outlet_registration_policy`, a JSON object
/// `{"rules":[…]}` whose rules take their wire form (spec 05 §5.4).
///
/// Each rule goes through the rule's own decoder, which refuses an unknown
/// member and an out-of-range value, and the rules through
/// [`OutletRegistrationPolicy::try_new`], which sorts every list into
/// general rule 7's order and refuses a repeat, so a caller lists rules and
/// their entries in any order.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) when the value is
/// absent, is not an object holding exactly `rules`, or a rule or the policy
/// is refused.
pub fn parse_outlet_registration_policy(
    value: Option<&serde_json::Value>,
) -> Result<OutletRegistrationPolicy, ContextParamsError> {
    let invalid = |detail: String| {
        ContextParamsError::Invalid(format!("invalid outlet_registration_policy: {detail}"))
    };
    let value = value.ok_or_else(|| {
        ContextParamsError::Invalid(
            "outlet_registration_policy is required: name the policy, {\"rules\":[]} for none \
             (spec 05 §5.4)"
                .to_owned(),
        )
    })?;
    let members = value
        .as_object()
        .ok_or_else(|| invalid(format!("expected an object {{\"rules\":[…]}}, got {value}")))?;
    if let Some(unknown) = members.keys().find(|key| *key != "rules") {
        return Err(invalid(format!("unknown member {unknown:?}")));
    }
    let rules = members
        .get("rules")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| invalid("rules must be an array".to_owned()))?
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            serde_json::from_value(rule.clone())
                .map_err(|e| invalid(format!("rules[{index}]: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    OutletRegistrationPolicy::try_new(rules).map_err(|e| invalid(e.to_string()))
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// The four choice members of `params`: `mode`, `ceiling_policy`,
/// `promotion_policy` and `memory_scope`.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] naming the member, the string and the
/// strings it accepts, for a string no arm names.
fn parse_choices(
    params: &CommonContextParams,
) -> Result<(ContextMode, CeilingPolicy, PromotionPolicy, MemoryScope), ContextParamsError> {
    // Each choice string maps to its value or is refused: a string no arm
    // names never becomes a default the caller did not write.
    let mode = match params.mode.as_str() {
        "broadcast" | "Broadcast" => ContextMode::Broadcast,
        "encrypted" | "Encrypted" => ContextMode::Encrypted,
        other => return Err(unknown_choice("mode", other, MODE_CHOICES)),
    };
    let ceiling_policy = match params.ceiling_policy.as_str() {
        "governed" => CeilingPolicy::Governed,
        "immutable" => CeilingPolicy::Immutable,
        other => {
            return Err(unknown_choice(
                "ceiling_policy",
                other,
                CEILING_POLICY_CHOICES,
            ));
        }
    };
    let promotion_policy = match params.promotion_policy.as_str() {
        "promotable" => PromotionPolicy::Promotable,
        "no_promotion" => PromotionPolicy::NoPromotion,
        other => {
            return Err(unknown_choice(
                "promotion_policy",
                other,
                PROMOTION_POLICY_CHOICES,
            ));
        }
    };
    let memory_scope = match params.memory_scope.as_str() {
        "summary" => MemoryScope::Summary,
        "full" => MemoryScope::Full,
        "ephemeral" => MemoryScope::Ephemeral,
        other => return Err(unknown_choice("memory_scope", other, MEMORY_SCOPE_CHOICES)),
    };
    Ok((mode, ceiling_policy, promotion_policy, memory_scope))
}

/// Converts bridge-agnostic [`CommonContextParams`] into the core
/// [`ContextParams`], performing all shared parsing and validation.
///
/// # Errors
///
/// `creator` is the create call's creator, whom a `SingleAdmin` policy names
/// as `admin_did` (spec 05 §5.13.3).
///
/// Returns [`ContextParamsError::NodeList`] for a node list that breaks a
/// rule of `09-security-model.md` §9.6.3 "The record", checked before any
/// other member and before the context metadata key is drawn, so a refused
/// list leaves nothing derived; [`ContextParamsError::Invalid`]
/// (`SCP-VALID-7000`) for a list in a create that names a `template_id`;
/// [`ContextParamsError::Requirement`] for a capability requirement
/// the validating type refuses, [`ContextParamsError::EmptySignerList`]
/// for a `threshold` policy with no signer, and
/// [`ContextParamsError::Invalid`] on:
/// - Invalid JSON in `economic_policy_json`, `capability_requirements_json`,
///   or `consequence_rules_json`
/// - Consequence rule validation failure against
///   `allow_automatic_access_revocation`
pub fn build_context_params(
    params: &CommonContextParams,
    creator: &DID,
) -> Result<ContextParams, ContextParamsError> {
    // The list the caller wrote is the list `NodeList::new` checks and `c`
    // commits (spec 05 §5.12.3.5); it is checked first.
    let node_list = params
        .node_list
        .as_ref()
        .map(|list| NodeList::new(&list.entries, &list.bootstrap))
        .transpose()?;
    // Every template fixes `node_list` to `null`, so the supervisor's template
    // check refuses this create; refusing it here gives it one code on every
    // bridge, before any state is registered.
    if node_list.is_some() && params.template_id.is_some() {
        return Err(ContextParamsError::Invalid(
            "node_list must be null in a create that names a template_id: every template fixes \
             node_list to null"
                .to_owned(),
        ));
    }
    let (mode, ceiling_policy, promotion_policy, memory_scope) = parse_choices(params)?;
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
    let governance = params.governance.clone().into_config(creator)?;
    let ttl = params.ttl;
    let economic_policy = parse_economic_policy(params.economic_policy_json.as_ref())?;
    let capability_requirements =
        parse_capability_requirements(params.capability_requirements_json.as_ref())?;
    let consequence_rules = parse_consequence_rules(params.consequence_rules_json.as_ref())?;
    let template_id = params
        .template_id
        .as_deref()
        .map(parse_template_id)
        .transpose()?;
    if let Some(policy) = &params.pseudonym_rotation {
        policy
            .validate()
            .map_err(|e| format!("invalid pseudonym_rotation (spec §9.10.4.1): {e}"))?;
    }

    let built = ContextParams {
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
        max_chain_depth: params.max_chain_depth,
        max_nesting_depth: params.max_nesting_depth,
        session_cap: params.session_cap,
        counterparty_policy: CounterpartyPolicy::default(),
        participation_requirements: Vec::new(),
        capability_requirements,
        min_protocol_version: params.min_protocol_version,
        consequence_rules,
        allow_automatic_access_revocation: params.allow_automatic_access_revocation,
        pseudonym_rotation: params.pseudonym_rotation,
        outlet_registration_policy: params.outlet_registration_policy.clone(),
        // No bridge carries an extension; a bridge-created context has none.
        extensions: Vec::new(),
        epoch_retention: params.epoch_retention,
        // The creator draws the key (spec 05 §5.12.3); it never crosses a
        // bridge.
        context_metadata_key: ContextMetadataKey::random(),
        // A bridge creates a root context with no predecessor; migration and
        // child creation build their own params.
        predecessor_root: None,
        node_list,
        parents: Vec::new(),
        // §9.18.B streaming ContextParams members (SCP-OUT-034) are not
        // projected onto the FFI `CommonContextParams` surface; a context
        // created through the bridges takes each member's protocol default.
        stream_window_default: scp_protocol::context::params::default_stream_window_default(),
        stream_credit_stall_secs: scp_protocol::context::params::default_stream_credit_stall_secs(),
        stream_cancel_ack_secs: scp_protocol::context::params::default_stream_cancel_ack_secs(),
        stream_ucan_recheck_secs: scp_protocol::context::params::default_stream_ucan_recheck_secs(),
        max_concurrent_inbound_streams_per_invoker:
            scp_protocol::context::params::default_max_concurrent_inbound_streams_per_invoker(),
        max_concurrent_inbound_streams_per_origin_invoker:
            scp_protocol::context::params::default_max_concurrent_inbound_streams_per_origin_invoker(
            ),
        max_concurrent_inbound_streams_per_outlet:
            scp_protocol::context::params::default_max_concurrent_inbound_streams_per_outlet(),
        stream_seal_idle_secs: scp_protocol::context::params::default_stream_seal_idle_secs(),
        stream_max_duration_secs: scp_protocol::context::params::default_stream_max_duration_secs(),
    };
    for rule in &built.consequence_rules {
        rule.validate_against_params(&built)
            .map_err(|e| format!("consequence rule validation failed: {e}"))?;
    }
    Ok(built)
}

// ---------------------------------------------------------------------------
// Internal helpers (keep build_context_params under 100 lines)
// ---------------------------------------------------------------------------

/// The `mode` strings [`build_context_params`] reads.
pub(crate) const MODE_CHOICES: &[&str] = &["encrypted", "Encrypted", "broadcast", "Broadcast"];
/// The `ceiling_policy` strings [`build_context_params`] reads.
pub(crate) const CEILING_POLICY_CHOICES: &[&str] = &["immutable", "governed"];
/// The `promotion_policy` strings [`build_context_params`] reads.
pub(crate) const PROMOTION_POLICY_CHOICES: &[&str] = &["no_promotion", "promotable"];
/// The `memory_scope` strings [`build_context_params`] reads.
pub(crate) const MEMORY_SCOPE_CHOICES: &[&str] = &["ephemeral", "summary", "full"];

/// [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) naming `member`, the
/// string it holds, and the strings it may hold.
fn unknown_choice(member: &str, value: &str, choices: &[&str]) -> ContextParamsError {
    ContextParamsError::Invalid(format!("{member} {value:?} is not one of {choices:?}"))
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
    let raw: Vec<RawCapabilityRequirement> = serde_json::from_str(json).map_err(|e| {
        ContextParamsError::Invalid(format!("invalid capability_requirements JSON: {e}"))
    })?;
    let validated = raw
        .into_iter()
        .map(CapabilityRequirement::try_from)
        .collect::<Result<Vec<_>, AdmissionError>>()?;
    Ok(CapabilityRequirements::try_from(validated)?)
}

/// Parses consequence rules from a JSON string; `build_context_params`
/// validates them against the built params.
fn parse_consequence_rules(rules_json: Option<&String>) -> Result<Vec<ConsequenceRule>, String> {
    Ok(rules_json
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| {
            serde_json::from_str(s).map_err(|e| format!("invalid consequence_rules JSON: {e}"))
        })
        .transpose()?
        .unwrap_or_default())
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

/// Refuses a genesis outlet declaration, and accepts an empty one.
///
/// `CommonContextParams::outlets` carries one name per outlet, and a name
/// cannot be an `OutletRegistrationHeader`, which carries the hashes of a
/// signed registration. Creation refuses genesis outlets in any case
/// (`ContextError::GenesisOutletsUnsupported`), so a bridge refuses the
/// names here, before it builds params (GitHub #2250).
// Stub — see SCP-342: creation accepts genesis headers once a verified body
// seeds the registry.
///
/// # Errors
///
/// Returns an error naming the first outlet when `outlets` is non-empty.
fn build_outlets(outlets: &[String]) -> Result<Vec<OutletRegistrationHeader>, String> {
    if let Some(first) = outlets.first() {
        return Err(format!(
            "cannot declare genesis outlet {first:?}: context creation takes no genesis \
             outlets. Create the context with no outlets and register each one through the \
             outlet-registration governance action, which carries the full registration."
        ));
    }
    Ok(Vec::new())
}

// ---------------------------------------------------------------------------
// Template inspection records (shared across all FFI bridges)
// ---------------------------------------------------------------------------

/// The member of a params JSON that holds the context metadata key, which
/// never crosses a bridge (spec 05 §5.12.3).
const METADATA_KEY_MEMBER: &str = "context_metadata_key";

/// The SDK params record of `template` for `creator` with `epoch_retention`:
/// the template's `ContextParams` as JSON, without `context_metadata_key`.
///
/// The template takes a key, so this draws one and drops it; the record a
/// bridge returns holds no key (spec 05 §5.12.1).
///
/// # Errors
///
/// A message when the params do not serialize.
pub fn template_record_json(
    template: &scp_core::context::params::TemplateId,
    creator: &DID,
    epoch_retention: NonZeroU32,
) -> Result<String, String> {
    let params = scp_core::context::templates::template_params(
        template,
        creator,
        epoch_retention,
        ContextMetadataKey::random(),
    );
    let mut record = serde_json::to_value(&params)
        .map_err(|e| format!("failed to serialize template params: {e}"))?;
    if let Some(members) = record.as_object_mut() {
        members.remove(METADATA_KEY_MEMBER);
    }
    serde_json::to_string(&record).map_err(|e| format!("failed to serialize template params: {e}"))
}

/// Parses an SDK params record, the JSON [`template_record_json`] returns,
/// into `ContextParams` for an inspection export to check.
///
/// The record holds no metadata key, so this draws one that the check never
/// reads and the caller drops. A record that carries a key is refused: a key
/// never crosses a bridge.
///
/// # Errors
///
/// A message when the JSON is not a params record or carries
/// `context_metadata_key`.
pub fn params_from_record_json(json: &str) -> Result<ContextParams, String> {
    let mut record: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("invalid ContextParams JSON: {e}"))?;
    let members = record
        .as_object_mut()
        .ok_or_else(|| "invalid ContextParams JSON: not an object".to_owned())?;
    if members.contains_key(METADATA_KEY_MEMBER) {
        return Err(format!(
            "invalid ContextParams JSON: a params record holds no {METADATA_KEY_MEMBER}; the \
             creator draws the key"
        ));
    }
    let key = serde_json::to_value(ContextMetadataKey::random())
        .map_err(|e| format!("failed to draw a metadata key: {e}"))?;
    members.insert(METADATA_KEY_MEMBER.to_owned(), key);
    serde_json::from_value(record).map_err(|e| format!("invalid ContextParams JSON: {e}"))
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

    /// The creator every test creates as.
    fn creator() -> DID {
        DID::from("did:dht:creator")
    }

    /// Params naming every field: a `SingleAdmin` policy and every other
    /// field empty or absent.
    fn base() -> CommonContextParams {
        CommonContextParams {
            mode: "encrypted".to_owned(),
            ceiling: Vec::new(),
            ceiling_policy: "immutable".to_owned(),
            promotion_policy: "no_promotion".to_owned(),
            memory_scope: "ephemeral".to_owned(),
            governance: GovernanceInput::SingleAdmin,
            ttl: None,
            min_protocol_version: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            economic_policy_json: None,
            capability_requirements_json: None,
            consequence_rules_json: None,
            allow_automatic_access_revocation: false,
            roles: Vec::new(),
            outlets: Vec::new(),
            template_id: None,
            pseudonym_rotation: None,
            epoch_retention: NonZeroU32::MIN,
            outlet_registration_policy: OutletRegistrationPolicy::empty(),
            node_list: None,
        }
    }

    /// Helper: build and assert success.
    fn build_ok(params: &CommonContextParams) -> ContextParams {
        build_context_params(params, &creator()).unwrap()
    }

    /// Helper: build and assert failure.
    fn build_err(params: &CommonContextParams) -> String {
        build_context_params(params, &creator())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn default_params_produce_valid_context_params() {
        let ctx = build_ok(&base());
        assert!(matches!(ctx.mode, ContextMode::Encrypted));
        assert_eq!(ctx.ceiling, [] as [Capability; 0]);
        assert!(matches!(ctx.ceiling_policy, CeilingPolicy::Immutable));
        assert!(matches!(ctx.promotion_policy, PromotionPolicy::NoPromotion));
        assert!(matches!(ctx.memory_scope, MemoryScope::Ephemeral));
        assert_eq!(
            ctx.governance,
            GovernanceModelConfig::SingleAdmin {
                admin_did: creator()
            }
        );
        assert!(ctx.ttl.is_none());
        assert!(ctx.economic_policy.is_none());
        assert_eq!(ctx.consequence_rules, [] as [ConsequenceRule; 0]);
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
            ..base()
        });
        assert_eq!(ctx.capability_requirements.len(), 1);
        let requirement = &ctx.capability_requirements.as_slice()[0];
        assert_eq!(
            requirement.capability().to_string(),
            "scp:capability:schema-validation/v1"
        );
        assert_eq!(requirement.trusted_verifiers().len(), 1);
        // Absent and empty both mean no requirements.
        assert!(build_ok(&base()).capability_requirements.is_empty());
        let empty = build_ok(&CommonContextParams {
            capability_requirements_json: Some(String::new()),
            ..base()
        });
        assert!(empty.capability_requirements.is_empty());
    }

    /// Each refusal keeps its own code: a shape rule 7150, a non-canonical
    /// verifier 7147, more than the per-context bound 7148, and JSON that does
    /// not decode 7000.
    #[test]
    fn invalid_capability_requirements_refuse_create_with_their_codes() {
        let refuse = |json: String| {
            build_context_params(
                &CommonContextParams {
                    capability_requirements_json: Some(json),
                    ..base()
                },
                &creator(),
            )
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
    fn pseudonym_rotation_policy_carried_through() {
        let policy = PseudonymRotationPolicy {
            interval_secs: Some(3_600),
            on_membership_change: true,
        };
        let ctx = build_ok(&CommonContextParams {
            pseudonym_rotation: Some(policy),
            ..base()
        });
        assert_eq!(ctx.pseudonym_rotation, Some(policy));
        assert_eq!(build_ok(&base()).pseudonym_rotation, None);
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
                ..base()
            });
            assert!(err.contains("pseudonym_rotation"), "{err}");
        }
    }

    #[test]
    fn broadcast_mode_parsed() {
        let ctx = build_ok(&CommonContextParams {
            mode: "broadcast".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.mode, ContextMode::Broadcast));
    }

    #[test]
    fn broadcast_mode_titlecase_parsed() {
        let ctx = build_ok(&CommonContextParams {
            mode: "Broadcast".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.mode, ContextMode::Broadcast));
    }

    #[test]
    fn ceiling_parsed() {
        let ctx = build_ok(&CommonContextParams {
            ceiling: vec!["messages:write".to_owned(), "outlet:call:*".to_owned()],
            ..base()
        });
        assert_eq!(ctx.ceiling.len(), 2);
    }

    #[test]
    fn governed_ceiling_policy() {
        let ctx = build_ok(&CommonContextParams {
            ceiling_policy: "governed".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.ceiling_policy, CeilingPolicy::Governed));
    }

    #[test]
    fn promotable_policy() {
        let ctx = build_ok(&CommonContextParams {
            promotion_policy: "promotable".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.promotion_policy, PromotionPolicy::Promotable));
    }

    #[test]
    fn memory_scope_full() {
        let ctx = build_ok(&CommonContextParams {
            memory_scope: "full".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.memory_scope, MemoryScope::Full));
    }

    #[test]
    fn memory_scope_summary() {
        let ctx = build_ok(&CommonContextParams {
            memory_scope: "summary".to_owned(),
            ..base()
        });
        assert!(matches!(ctx.memory_scope, MemoryScope::Summary));
    }

    /// Each JSON form builds the policy it names; a `SingleAdmin` input
    /// names the creator as admin (spec 05 §5.13.3).
    #[test]
    fn governance_input_builds_each_policy() {
        let cases = [
            (
                serde_json::json!({"model": "single_admin"}),
                GovernanceModelConfig::SingleAdmin {
                    admin_did: creator(),
                },
            ),
            (
                serde_json::json!({
                    "model": "threshold",
                    "signers": ["did:dht:alice", "did:dht:bob"],
                    "threshold": 2,
                    "votingWindowSecs": 3_600,
                }),
                GovernanceModelConfig::Threshold {
                    signers: vec![DID::from("did:dht:alice"), DID::from("did:dht:bob")],
                    threshold: 2,
                    voting_window_secs: 3_600,
                },
            ),
            (
                serde_json::json!({
                    "model": "majority",
                    "votingWindowSecs": 86_400,
                    "minParticipationBps": 5_000,
                }),
                GovernanceModelConfig::Majority {
                    voting_window_secs: 86_400,
                    min_participation_bps: 5_000,
                },
            ),
            (
                serde_json::json!({"model": "unanimity", "votingWindowSecs": 172_800}),
                GovernanceModelConfig::Unanimity {
                    voting_window_secs: 172_800,
                },
            ),
        ];
        for (json, expected) in cases {
            let governance = GovernanceInput::from_json(&json, KeyCase::Camel).unwrap();
            let built = build_ok(&CommonContextParams {
                governance,
                ..base()
            });
            assert_eq!(built.governance, expected, "{json}");
        }
        let snake = GovernanceInput::from_json(
            &serde_json::json!({
                "model": "majority",
                "voting_window_secs": 600,
                "min_participation_bps": 1,
            }),
            KeyCase::Snake,
        )
        .unwrap();
        assert_eq!(
            snake,
            GovernanceInput::Majority {
                voting_window_secs: 600,
                min_participation_bps: 1,
            }
        );
    }

    /// A malformed governance object is refused with `SCP-VALID-7000`: no
    /// model, an unknown model, a missing field, a key in the other case, a
    /// key the model does not take, and the retired `eligible_voters` list.
    #[test]
    fn governance_input_refuses_malformed_objects() {
        for json in [
            serde_json::json!("single_admin"),
            serde_json::json!({}),
            serde_json::json!({"model": "federation"}),
            serde_json::json!({"model": "multisig", "signers": ["did:dht:a"], "threshold": 1}),
            serde_json::json!({"model": "threshold", "signers": ["did:dht:a"], "threshold": 1}),
            serde_json::json!({"model": "majority", "votingWindowSecs": 600}),
            serde_json::json!({"model": "unanimity", "voting_window_secs": 600}),
            serde_json::json!({"model": "single_admin", "admin_did": "did:dht:x"}),
            serde_json::json!({
                "model": "unanimity",
                "votingWindowSecs": 600,
                "eligibleVoters": ["did:dht:a"],
            }),
            serde_json::json!({"model": "threshold", "signers": [7], "threshold": 1, "votingWindowSecs": 600}),
        ] {
            let err = GovernanceInput::from_json(&json, KeyCase::Camel).unwrap_err();
            assert!(
                matches!(err, ContextParamsError::Invalid(_)),
                "{json}: {err:?}"
            );
            assert_eq!(err.code(), VALID_7000);
        }
    }

    /// A `threshold` policy with no signer is refused, never replaced by
    /// `single_admin`.
    #[test]
    fn threshold_without_signers_is_refused() {
        let err = build_context_params(
            &CommonContextParams {
                governance: GovernanceInput::Threshold {
                    signers: Vec::new(),
                    threshold: 1,
                    voting_window_secs: 600,
                },
                ..base()
            },
            &creator(),
        )
        .unwrap_err();
        assert!(matches!(err, ContextParamsError::EmptySignerList));
        assert_eq!(err.code(), VALID_7000);
    }

    #[test]
    fn ttl_set() {
        let ctx = build_ok(&CommonContextParams {
            ttl: Some(Duration::from_hours(1)),
            ..base()
        });
        assert_eq!(ctx.ttl, Some(Duration::from_hours(1)));
    }

    #[test]
    fn ttl_none_when_not_provided() {
        let ctx = build_ok(&base());
        assert!(ctx.ttl.is_none());
    }

    #[test]
    fn min_protocol_version_set() {
        let ctx = build_ok(&CommonContextParams {
            min_protocol_version: Some((1, 2)),
            ..base()
        });
        assert_eq!(ctx.min_protocol_version, Some((1, 2)));
    }

    #[test]
    fn invalid_economic_policy_json_rejected() {
        let err = build_err(&CommonContextParams {
            economic_policy_json: Some("not json".to_owned()),
            ..base()
        });
        assert!(err.contains("invalid economic_policy JSON"));
    }

    #[test]
    fn invalid_consequence_rules_json_rejected() {
        let err = build_err(&CommonContextParams {
            consequence_rules_json: Some("not json".to_owned()),
            ..base()
        });
        assert!(err.contains("invalid consequence_rules JSON"));
    }

    #[test]
    fn template_id_parsed_variant_name() {
        let ctx = build_ok(&CommonContextParams {
            template_id: Some("GroupDiscussion".to_owned()),
            ..base()
        });
        assert!(ctx.template_id.is_some());
    }

    #[test]
    fn template_id_parsed_serde_form() {
        let ctx = build_ok(&CommonContextParams {
            template_id: Some("scp:template/outlet-interface".to_owned()),
            ..base()
        });
        assert!(ctx.template_id.is_some());
    }

    /// An unknown string in any choice field, the template id included, is
    /// refused with `SCP-VALID-7000` naming the field; none becomes a default.
    #[test]
    fn unknown_choice_strings_are_refused() {
        let cases = [
            (
                "mode",
                CommonContextParams {
                    mode: "Encryptd".to_owned(),
                    ..base()
                },
            ),
            (
                "ceiling_policy",
                CommonContextParams {
                    ceiling_policy: "Governed".to_owned(),
                    ..base()
                },
            ),
            (
                "promotion_policy",
                CommonContextParams {
                    promotion_policy: String::new(),
                    ..base()
                },
            ),
            (
                "memory_scope",
                CommonContextParams {
                    memory_scope: "forever".to_owned(),
                    ..base()
                },
            ),
            (
                "template",
                CommonContextParams {
                    template_id: Some("invalid:template".to_owned()),
                    ..base()
                },
            ),
        ];
        for (field, params) in cases {
            let refused = build_context_params(&params, &creator())
                .err()
                .unwrap_or_else(|| panic!("{field}: an unknown string was accepted"));
            assert_eq!(refused.code(), crate::error_codes::VALID_7000, "{field}");
            assert!(refused.to_string().contains(field), "{field}: {refused}");
        }
    }

    #[test]
    fn roles_converted() {
        let ctx = build_ok(&CommonContextParams {
            roles: vec![("editor".to_owned(), vec!["messages:write".to_owned()])],
            ..base()
        });
        assert_eq!(ctx.roles.len(), 1);
        assert_eq!(ctx.roles[0].name, "editor");
    }

    /// A name-only genesis outlet declaration is refused rather than fabricated
    /// into a header (GitHub #2250): creation takes no genesis outlets.
    #[test]
    fn name_only_genesis_outlet_declaration_is_refused() {
        let err = build_err(&CommonContextParams {
            outlets: vec!["calculator".to_owned()],
            ..base()
        });
        assert!(
            err.contains("calculator"),
            "the refusal names the outlet it refused, got {err}"
        );
        assert!(
            err.contains("takes no genesis outlets"),
            "the refusal says creation takes none, got {err}"
        );
    }

    /// An empty outlet list is the only accepted value, and it produces an empty
    /// genesis declaration rather than an error.
    #[test]
    fn empty_outlet_declaration_is_accepted() {
        let ctx = build_ok(&CommonContextParams {
            outlets: Vec::new(),
            ..base()
        });
        assert_eq!(ctx.outlets, [] as [OutletRegistrationHeader; 0]);
    }

    /// An absent `outlet_registration_policy` is refused with SCP-VALID-7000,
    /// as is one the policy's decoder refuses; the wire form of the empty
    /// policy parses (spec 05 §5.4).
    #[test]
    fn build_context_params_rejects_missing_outlet_registration_policy() {
        let missing = parse_outlet_registration_policy(None).unwrap_err();
        assert_eq!(missing.code(), VALID_7000);
        assert!(
            missing
                .to_string()
                .contains("outlet_registration_policy is required")
        );
        let unknown = parse_outlet_registration_policy(Some(&serde_json::json!({
            "rules": [],
            "extra": 1
        })))
        .unwrap_err();
        assert_eq!(unknown.code(), VALID_7000);
        assert!(parse_outlet_registration_policy(Some(&serde_json::json!("none"))).is_err());
        assert_eq!(
            parse_outlet_registration_policy(Some(&serde_json::json!({"rules": []}))).unwrap(),
            OutletRegistrationPolicy::empty()
        );
    }

    /// The shared policy fixture every binding's round-trip test reads.
    const POLICY_FIXTURE: &str = include_str!("../tests/fixtures/outlet_registration_policy.json");

    /// The shared fixture, in wire form, decodes through the policy's own
    /// decoder and through the bridges' parser to one policy, which writes
    /// the fixture back.
    #[test]
    fn outlet_registration_policy_fixture_round_trips() {
        let fixture: serde_json::Value = serde_json::from_str(POLICY_FIXTURE).unwrap();
        let decoded: OutletRegistrationPolicy = serde_json::from_value(fixture.clone()).unwrap();
        let parsed = parse_outlet_registration_policy(Some(&fixture)).unwrap();
        assert_eq!(parsed, decoded);
        assert_eq!(decoded.rules().len(), 2);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), fixture);
        // The bridges' parser sorts what the wire decoder refuses unsorted.
        let mut reversed = fixture;
        reversed["rules"].as_array_mut().unwrap().reverse();
        assert!(serde_json::from_value::<OutletRegistrationPolicy>(reversed.clone()).is_err());
        assert_eq!(
            parse_outlet_registration_policy(Some(&reversed)).unwrap(),
            parsed
        );
    }

    /// `epoch_retention` is required and lies in 1 to 2^32−1 (spec 05
    /// §5.16.2 item 11); every refusal is SCP-VALID-7000.
    #[test]
    fn epoch_retention_is_required_and_in_range() {
        for refused in [None, Some(0), Some(-1), Some(i64::from(u32::MAX) + 1)] {
            let err = parse_epoch_retention(refused).unwrap_err();
            assert_eq!(err.code(), VALID_7000, "{refused:?}");
        }
        assert_eq!(parse_epoch_retention(Some(1)).unwrap(), NonZeroU32::MIN);
        assert_eq!(
            parse_epoch_retention(Some(i64::from(u32::MAX)))
                .unwrap()
                .get(),
            u32::MAX
        );
    }

    /// The built params carry the caller's retention and policy, and each
    /// build draws its own metadata key: the key never comes from a caller.
    #[test]
    fn build_carries_retention_and_policy_and_draws_the_key() {
        let params = CommonContextParams {
            epoch_retention: NonZeroU32::MIN.saturating_add(4),
            ..base()
        };
        let first = build_ok(&params);
        let second = build_ok(&params);
        assert_eq!(first.epoch_retention.get(), 5);
        assert_eq!(
            first.outlet_registration_policy,
            OutletRegistrationPolicy::empty()
        );
        assert_ne!(first.context_metadata_key, second.context_metadata_key);
        assert!(first.extensions.is_empty() && first.parents.is_empty());
        assert_eq!(first.predecessor_root, None);
    }

    /// A template record holds no metadata key, carries the caller's
    /// retention, and parses back into params that pass the template check;
    /// a record that carries a key is refused.
    #[test]
    fn template_record_holds_no_key_and_round_trips() {
        use scp_core::context::params::TemplateId;
        let retention = NonZeroU32::MIN.saturating_add(2);
        let json =
            template_record_json(&TemplateId::GroupDiscussion, &creator(), retention).unwrap();
        let record: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(record.get(METADATA_KEY_MEMBER).is_none(), "{record}");
        assert_eq!(record["epoch_retention"], serde_json::json!(3));
        let params = params_from_record_json(&json).unwrap();
        assert_eq!(params.epoch_retention, retention);
        assert!(scp_core::context::templates::validate_against_template(&params).is_ok());

        let mut keyed = record;
        keyed[METADATA_KEY_MEMBER] = serde_json::json!("00".repeat(32));
        let refused = params_from_record_json(&keyed.to_string()).unwrap_err();
        assert!(refused.contains(METADATA_KEY_MEMBER), "{refused}");
    }

    #[test]
    fn limits_passed_through() {
        let ctx = build_ok(&CommonContextParams {
            max_chain_depth: Some(4),
            max_nesting_depth: Some(10),
            session_cap: Some(500),
            ..base()
        });
        assert_eq!(ctx.max_chain_depth, Some(4));
        assert_eq!(ctx.max_nesting_depth, Some(10));
        assert_eq!(ctx.session_cap, Some(500));
    }

    /// Three entries whose hosts are names and one bootstrap URL whose host
    /// is a public IPv4 literal, each list in ascending byte order: a list
    /// §9.6.3 "The record" accepts.
    fn node_list_input() -> NodeListInput {
        NodeListInput {
            entries: (0..3)
                .map(|i| format!("wss://node{i:02}.example.com/scp/v1"))
                .collect(),
            bootstrap: vec!["ws://8.8.8.1/scp/v1".to_owned()],
        }
    }

    /// The list a caller supplies is the list the built params hold, as
    /// `NodeList::new` checks it.
    #[test]
    fn a_supplied_node_list_reaches_context_params() {
        let input = node_list_input();
        let built = build_ok(&CommonContextParams {
            node_list: Some(input.clone()),
            ..base()
        });
        let expected = NodeList::new(&input.entries, &input.bootstrap).unwrap();
        assert_eq!(built.node_list, Some(expected));
        assert_eq!(
            built.node_list.as_ref().map(NodeListInput::from_list),
            Some(input)
        );
    }

    /// A create that names no list builds params whose member is `null`.
    #[test]
    fn a_create_without_a_node_list_holds_null() {
        assert_eq!(build_ok(&base()).node_list, None);
    }

    /// Each rule of §9.6.3 "The record" refuses with its `NodeListRuleError`
    /// and the code `node_list_rule_code` gives it.
    #[test]
    fn each_node_list_rule_refuses_with_its_code() {
        use scp_protocol::node::governed_list::NodeListPart;
        let e = |i: usize| format!("wss://node{i:02}.example.com/scp/v1");
        let boot = || vec!["ws://8.8.8.1/scp/v1".to_owned()];
        let long = format!("wss://zz.example.com/{}/scp/v1", "a".repeat(101));
        assert_eq!(long.len(), 129);
        let cases: [(&str, Vec<String>, Vec<String>, &str); 10] = [
            ("count", vec![e(0), e(1)], boot(), "SCP-VALID-7160"),
            ("too long", vec![e(0), e(1), long], boot(), "SCP-VALID-7161"),
            (
                "not a node URL",
                vec![e(0), e(1), "https://node02.example.com/scp/v1".to_owned()],
                boot(),
                "SCP-VALID-7162",
            ),
            (
                "not canonical",
                vec![e(0), e(1), "wss://Zz.example.com/scp/v1".to_owned()],
                boot(),
                "SCP-VALID-7163",
            ),
            (
                "local entry",
                vec!["wss://10.0.0.1/scp/v1".to_owned(), e(1), e(2)],
                boot(),
                "SCP-VALID-7164",
            ),
            (
                "bootstrap host name",
                vec![e(0), e(1), e(2)],
                vec!["wss://boot.example.com/scp/v1".to_owned()],
                "SCP-VALID-7165",
            ),
            (
                "local bootstrap",
                vec![e(0), e(1), e(2)],
                vec!["ws://127.0.0.1/scp/v1".to_owned()],
                "SCP-VALID-7166",
            ),
            ("repeated", vec![e(0), e(0), e(1)], boot(), "SCP-VALID-7167"),
            ("order", vec![e(1), e(0), e(2)], boot(), "SCP-VALID-7168"),
            (
                "same node",
                vec![
                    "wss://8.8.8.8/scp/v1".to_owned(),
                    "wss://[64:ff9b::808:808]/scp/v1".to_owned(),
                    e(0),
                ],
                boot(),
                "SCP-VALID-7169",
            ),
        ];
        for (name, entries, bootstrap, code) in cases {
            let rule = NodeList::new(&entries, &bootstrap).unwrap_err();
            let err = build_context_params(
                &CommonContextParams {
                    node_list: Some(NodeListInput { entries, bootstrap }),
                    ..base()
                },
                &creator(),
            )
            .unwrap_err();
            assert_eq!(err.code(), code, "{name}: {err}");
            match err {
                ContextParamsError::NodeList(carried) => assert_eq!(carried, rule, "{name}"),
                other => panic!("{name}: expected the node-list refusal, got {other:?}"),
            }
        }
        // The same-node case names the two URLs, as SCP-411's record decoder
        // will.
        let same = NodeList::new(
            &[
                "wss://8.8.8.8/scp/v1",
                "wss://[64:ff9b::808:808]/scp/v1",
                "wss://node00.example.com/scp/v1",
            ],
            &["ws://8.8.8.1/scp/v1"],
        )
        .unwrap_err();
        assert_eq!(
            same,
            NodeListRuleError::SameNode {
                part: NodeListPart::Entries,
                earlier: 0,
                index: 1,
            }
        );
    }

    /// The list is checked before every other member: params whose list and
    /// whose `mode` are both refused report the list.
    #[test]
    fn a_node_list_is_checked_before_any_other_parameter() {
        let mut input = node_list_input();
        input.entries.truncate(2);
        let err = build_context_params(
            &CommonContextParams {
                mode: "neither".to_owned(),
                node_list: Some(input),
                ..base()
            },
            &creator(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "SCP-VALID-7160", "{err}");
    }

    /// A create that names a template and carries a list is refused with
    /// `SCP-VALID-7000` naming `node_list`; the same create with no list
    /// builds.
    #[test]
    fn a_template_create_refuses_a_node_list() {
        let template = || CommonContextParams {
            template_id: Some("GroupDiscussion".to_owned()),
            ..base()
        };
        let err = build_context_params(
            &CommonContextParams {
                node_list: Some(node_list_input()),
                ..template()
            },
            &creator(),
        )
        .unwrap_err();
        assert_eq!(err.code(), "SCP-VALID-7000", "{err}");
        assert!(err.to_string().contains("node_list"), "{err}");
        assert!(build_context_params(&template(), &creator()).is_ok());
    }

    /// The JSON text form reads as the JSON form does, and text that is not
    /// JSON, an escaped lone surrogate among it, is `SCP-VALID-7000`.
    #[test]
    fn node_list_input_reads_its_json_text() {
        let input = node_list_input();
        assert_eq!(
            NodeListInput::from_json_text(&input.to_json().to_string(), "nodeListJson").unwrap(),
            Some(input)
        );
        assert_eq!(
            NodeListInput::from_json_text("null", "nodeListJson").unwrap(),
            None
        );
        for text in [
            "{",
            r#"{"entries":["\ud800"],"bootstrap":[]}"#,
            r#"{"entries":[],"bootstrap":[],"extra":1}"#,
        ] {
            let err = NodeListInput::from_json_text(text, "nodeListJson").unwrap_err();
            assert_eq!(err.code(), "SCP-VALID-7000", "{text}: {err}");
            assert!(err.to_string().contains("nodeListJson"), "{err}");
        }
    }

    /// The JSON form reads `null` as no list and an object of exactly
    /// `entries` and `bootstrap` as the list, and writes the object back.
    #[test]
    fn node_list_input_reads_its_json_form() {
        let input = node_list_input();
        assert_eq!(
            NodeListInput::from_json(&input.to_json(), "nodeList").unwrap(),
            Some(input)
        );
        assert_eq!(
            NodeListInput::from_json(&serde_json::Value::Null, "nodeList").unwrap(),
            None
        );
    }
}
