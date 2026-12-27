//! The JSON form of a create call's context parameters, parsed once.
//!
//! The member names are the ones the TypeScript `ContextParams` declares.
//! The callers are napi's `context_create` and Welcome join, and the
//! parameter form of a child creation proposal on every bridge
//! (`proposal_input`).
//!
//! The parse refuses every member it does not read and every malformed value
//! with a typed [`ContextParamsError`], then lowers the parameters through
//! [`build_context_params`], which draws a fresh `context_metadata_key`.

use scp_core::context::{CeilingDeclaration, ContextParams, PseudonymRotationPolicy};
use scp_did::DID;

use crate::context_params::{
    CommonContextParams, ContextParamsError, GovernanceInput, KeyCase, build_context_params,
    governance_model_name, parse_epoch_retention, parse_outlet_registration_policy,
};

/// Every top-level member [`parse_context_params_value`] reads, under the
/// names the TypeScript `ContextParams` declares; any other member is
/// refused.
pub const CONTEXT_PARAMS_MEMBERS: &[&str] = &[
    "allowAutomaticAccessRevocation",
    "capabilityRequirements",
    "ceiling",
    "ceilingPolicy",
    "consequenceRules",
    "economicPolicy",
    "epochRetention",
    "governance",
    "maxChainDepth",
    "maxNestingDepth",
    "memoryScope",
    "minProtocolVersion",
    "mode",
    "outletRegistrationPolicy",
    "outlets",
    "promotionPolicy",
    "pseudonymRotation",
    "roles",
    "sessionCap",
    "ttlSeconds",
];

/// Context parameters parsed from the JSON form, as the core
/// [`ContextParams`] and as the raw fields a bridge's context handle
/// reports.
pub struct ParsedContextParams {
    /// The runtime [`ContextParams`].
    pub core: ContextParams,
    /// Raw mode string (`"Encrypted"` / `"Broadcast"`).
    pub mode: String,
    /// Raw ceiling entries, as written.
    pub ceiling: Vec<String>,
    /// Ceiling policy string.
    pub ceiling_policy: String,
    /// TTL seconds, if declared.
    pub ttl_seconds: Option<u64>,
    /// Promotion policy, if declared.
    pub promotion_policy: Option<String>,
    /// Governance model name.
    pub governance: String,
    /// Economic policy JSON string, if declared.
    pub economic_policy: Option<String>,
}

/// Parses `params_json`, a JSON-encoded context parameters object, as
/// [`parse_context_params_value`] does.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] when `params_json` is not JSON, and every
/// error of [`parse_context_params_value`].
pub fn parse_context_params_json(
    params_json: &str,
    creator: &DID,
) -> Result<ParsedContextParams, ContextParamsError> {
    let params: serde_json::Value = serde_json::from_str(params_json).map_err(|e| {
        ContextParamsError::Invalid(format!(
            "params_json is not valid JSON: {e} — pass a JSON-encoded context parameters object"
        ))
    })?;
    parse_context_params_value(&params, creator)
}

/// Parses the context parameters object `params` and builds its
/// [`ContextParams`] for `creator`.
///
/// # Errors
///
/// - [`ContextParamsError::CeilingRequired`] (`SCP-VALID-7004`) when
///   `ceiling` is absent or `null`, and (`SCP-VALID-7005`) when it is an
///   empty array;
/// - [`ContextParamsError::Invalid`] (`SCP-VALID-7000`) when `params` is not
///   an object, names a member outside [`CONTEXT_PARAMS_MEMBERS`], has a
///   `ceiling` that is neither `null` nor an array of strings, or omits
///   `governance`;
/// - every error of [`GovernanceInput::from_json`],
///   [`parse_epoch_retention`], [`parse_outlet_registration_policy`] and
///   [`build_context_params`].
pub fn parse_context_params_value(
    params: &serde_json::Value,
    creator: &DID,
) -> Result<ParsedContextParams, ContextParamsError> {
    // Every field below indexes `params` by key, and serde_json's index reads
    // `Null` for any key of a non-object value, so an array, string, number,
    // bool, or `null` would otherwise build a context from the defaults of
    // every field that the caller never declared.
    let Some(members) = params.as_object() else {
        return Err(invalid(format!(
            "params_json must be a JSON object of context parameters, got {params}"
        )));
    };
    // A member this parse does not read, such as a misspelled one, would
    // otherwise leave the member the caller meant at its absent value with
    // no error.
    if let Some(unknown) = members
        .keys()
        .find(|key| !CONTEXT_PARAMS_MEMBERS.contains(&key.as_str()))
    {
        return Err(invalid(format!(
            "unknown context params member {unknown:?}; the members are {CONTEXT_PARAMS_MEMBERS:?}"
        )));
    }
    let roles = parse_roles(&params["roles"])?;
    let outlets = parse_outlet_names(&params["outlets"])?;

    let mode_str = params["mode"].as_str().unwrap_or("Encrypted").to_owned();
    let ceiling = parse_ceiling(params)?;
    let ceiling_policy = params["ceilingPolicy"]
        .as_str()
        .unwrap_or("immutable")
        .to_owned();
    let ttl_seconds = params["ttlSeconds"].as_u64();
    let promotion_policy = params["promotionPolicy"].as_str().map(str::to_owned);
    // The governance policy (spec 05 §5.13.3) is a required choice: no
    // default model is substituted (construction.md).
    if params["governance"].is_null() {
        return Err(invalid(
            "governance is required: { model: \"single_admin\" | \"threshold\" | \
             \"majority\" | \"unanimity\", ... }"
                .to_owned(),
        ));
    }
    let governance_input = GovernanceInput::from_json(&params["governance"], KeyCase::Camel)?;
    let economic_policy = params["economicPolicy"].as_str().map(str::to_owned);

    let consequence_rules_json = parse_consequence_rules(&params["consequenceRules"])?;
    let allow_automatic_access_revocation =
        parse_allow_revocation(&params["allowAutomaticAccessRevocation"])?;
    let capability_requirements_json =
        parse_capability_requirements(&params["capabilityRequirements"])?;

    // minProtocolVersion: [major, minor] array or null (spec §13.4).
    let min_protocol_version = params["minProtocolVersion"].as_array().and_then(|arr| {
        let major = u8::try_from(arr.first()?.as_u64()?).ok()?;
        let minor = u8::try_from(arr.get(1)?.as_u64()?).ok()?;
        Some((major, minor))
    });

    // Context-configurable limits (ADR-043).
    let max_chain_depth = params["maxChainDepth"]
        .as_u64()
        .and_then(|v| u8::try_from(v).ok());
    let max_nesting_depth = params["maxNestingDepth"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok());
    let session_cap = params["sessionCap"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok());

    let memory_scope_str = params["memoryScope"]
        .as_str()
        .unwrap_or("ephemeral")
        .to_owned();

    let pseudonym_rotation = parse_pseudonym_rotation(&params["pseudonymRotation"])?;

    // The two members a create call must name and no default fills (spec 05
    // §5.16.2 item 11, §5.4): `epochRetention`, an integer from 1 to
    // 2^32−1, and `outletRegistrationPolicy`, an object in the policy's wire
    // form `{ rules: [...] }`. Absent, null, or malformed is SCP-VALID-7000.
    let retention = parse_retention_number(&params["epochRetention"])?;
    let epoch_retention = parse_epoch_retention(retention)?;
    let policy = match &params["outletRegistrationPolicy"] {
        serde_json::Value::Null => None,
        other => Some(other),
    };
    let outlet_registration_policy = parse_outlet_registration_policy(policy)?;

    let common = CommonContextParams {
        mode: mode_str.clone(),
        ceiling: ceiling.clone(),
        ceiling_policy: ceiling_policy.clone(),
        promotion_policy: promotion_policy.clone().unwrap_or_default(),
        memory_scope: memory_scope_str,
        governance: governance_input,
        ttl: ttl_seconds.map(std::time::Duration::from_secs),
        min_protocol_version,
        max_chain_depth,
        max_nesting_depth,
        session_cap,
        economic_policy_json: economic_policy.clone(),
        capability_requirements_json,
        consequence_rules_json,
        allow_automatic_access_revocation,
        pseudonym_rotation,
        epoch_retention,
        outlet_registration_policy,
        // Named so a new common field does not compile until this parse
        // reads it.
        roles,
        outlets,
        template_id: None,
    };

    let core = build_context_params(&common, creator)?;
    let governance = governance_model_name(&core.governance).to_owned();
    Ok(ParsedContextParams {
        core,
        mode: mode_str,
        ceiling,
        ceiling_policy,
        ttl_seconds,
        promotion_policy,
        governance,
        economic_policy,
    })
}

/// `ContextParamsError::Invalid` carrying `message`.
const fn invalid(message: String) -> ContextParamsError {
    ContextParamsError::Invalid(message)
}

/// The `ceiling` member of `params`, a non-empty array of capability strings.
///
/// # Errors
///
/// [`ContextParamsError::CeilingRequired`] for an absent, `null`, or empty
/// ceiling, and [`ContextParamsError::Invalid`] for any other form.
fn parse_ceiling(params: &serde_json::Value) -> Result<Vec<String>, ContextParamsError> {
    // ceiling: string[], required and non-empty (construction.md M2).
    //
    // An absent key or a `null` value declares no ceiling, which would leave
    // the context's security boundary to a default nobody chose; an empty
    // array declares a context no member can use. All three reject with
    // `CeilingRequired` before any context state exists. A non-empty array
    // stands as written. Any other JSON type, and any non-string entry inside
    // the array, is a malformed declaration and rejects, because dropping the
    // entry would hand the caller a narrower ceiling than the one they wrote
    // and hide the mistake behind a context that refuses the capability.
    match &params["ceiling"] {
        serde_json::Value::Null => {
            let declared = if params.get("ceiling").is_some() {
                CeilingDeclaration::Null
            } else {
                CeilingDeclaration::Absent
            };
            Err(ContextParamsError::CeilingRequired(declared))
        }
        serde_json::Value::Array(entries) if entries.is_empty() => Err(
            ContextParamsError::CeilingRequired(CeilingDeclaration::Empty),
        ),
        serde_json::Value::Array(entries) => entries
            .iter()
            .map(|entry| {
                entry.as_str().map(str::to_owned).ok_or_else(|| {
                    invalid(format!(
                        "ceiling entries must be capability strings, got {entry}"
                    ))
                })
            })
            .collect::<Result<Vec<String>, _>>(),
        other => Err(invalid(format!(
            "ceiling must be a non-empty array of capability strings, got {other}"
        ))),
    }
}

/// `consequenceRules` (ADR-017): a JSON array, or a JSON-encoded string of
/// one, normalized to a JSON string for the common builder.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] when the value does not serialize.
fn parse_consequence_rules(
    value: &serde_json::Value,
) -> Result<Option<String>, ContextParamsError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) => Ok(Some(s.clone())),
        other => serde_json::to_string(other)
            .map(Some)
            .map_err(|e| invalid(format!("invalid consequenceRules: {e}"))),
    }
}

/// Whether a consequence rule may name `RevokeAccess` (spec 05 §5.12.3.5).
/// Absent means false.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] for any value other than a boolean.
fn parse_allow_revocation(value: &serde_json::Value) -> Result<bool, ContextParamsError> {
    match value {
        serde_json::Value::Null => Ok(false),
        serde_json::Value::Bool(b) => Ok(*b),
        _ => Err(invalid(
            "allowAutomaticAccessRevocation must be a boolean".to_owned(),
        )),
    }
}

/// The admission capability requirements (spec §7.3.4.4): the JSON string
/// the TypeScript SDK encodes from its typed requirements, which the common
/// builder parses through the validating type.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] for any JSON type other than a string, so
/// the parse has one input shape.
fn parse_capability_requirements(
    value: &serde_json::Value,
) -> Result<Option<String>, ContextParamsError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) => Ok(Some(s.clone())),
        _ => Err(invalid(
            "capabilityRequirements must be a JSON string".to_owned(),
        )),
    }
}

/// `epochRetention` as an integer, `None` when absent or `null`;
/// [`parse_epoch_retention`] checks its range.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] for any value that is not an integer.
fn parse_retention_number(value: &serde_json::Value) -> Result<Option<i64>, ContextParamsError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| invalid(format!("epochRetention must be an integer, got {n}"))),
        other => Err(invalid(format!(
            "epochRetention must be an integer, got {other}"
        ))),
    }
}

/// Parses the `roles` member, `{ [role]: string[] }` (spec 05 §5.5.1):
/// absent or `null` declares no custom role; any other shape, and any
/// capability that is not a string, is `SCP-VALID-7000`. The common builder
/// parses each capability.
fn parse_roles(
    value: &serde_json::Value,
) -> Result<Vec<(String, Vec<String>)>, ContextParamsError> {
    let invalid = |detail: String| {
        ContextParamsError::Invalid(format!(
            "roles must map each role name to a list of capability strings: {detail}"
        ))
    };
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(name, caps)| {
                let caps = caps
                    .as_array()
                    .ok_or_else(|| invalid(format!("role {name:?} maps to {caps}")))?
                    .iter()
                    .map(|cap| {
                        cap.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| invalid(format!("role {name:?} lists {cap}")))
                    })
                    .collect::<Result<Vec<String>, _>>()?;
                Ok((name.clone(), caps))
            })
            .collect(),
        other => Err(invalid(format!("got {other}"))),
    }
}

/// Parses the `outlets` member, a list of outlet names: absent or `null` is
/// none. The common builder refuses a non-empty list (genesis outlets are
/// unsupported); a list entry that is not a string, or another shape, is
/// `SCP-VALID-7000` here.
fn parse_outlet_names(value: &serde_json::Value) -> Result<Vec<String>, ContextParamsError> {
    let invalid = |detail: String| {
        ContextParamsError::Invalid(format!("outlets must be a list of outlet names: {detail}"))
    };
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Array(names) => names
            .iter()
            .map(|name| {
                name.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid(format!("got {name}")))
            })
            .collect(),
        other => Err(invalid(format!("got {other}"))),
    }
}

/// Parses the `pseudonymRotation` value (spec 09 §9.10.4.1): `null` or
/// absent disables rotation; otherwise it must be
/// `{ intervalSecs?: number | null, onMembershipChange: boolean }`. A
/// non-object, an unknown or misspelled key (so a typo cannot leave rotation
/// off), a missing or mistyped field each fail with `SCP-VALID-7000`; the
/// common builder then applies the §9.10.4.1 validity criterion.
fn parse_pseudonym_rotation(
    value: &serde_json::Value,
) -> Result<Option<PseudonymRotationPolicy>, ContextParamsError> {
    let invalid = |detail: String| {
        ContextParamsError::Invalid(format!(
            "invalid pseudonymRotation (spec §9.10.4.1): {detail}; expected null or \
             {{ intervalSecs?: number | null, onMembershipChange: boolean }}"
        ))
    };
    let object = match value {
        serde_json::Value::Null => return Ok(None),
        serde_json::Value::Object(object) => object,
        other => return Err(invalid(format!("not an object: {other}"))),
    };
    if let Some(key) = object
        .keys()
        .find(|k| *k != "intervalSecs" && *k != "onMembershipChange")
    {
        return Err(invalid(format!("unknown key '{key}'")));
    }
    let interval_secs =
        match object.get("intervalSecs") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                invalid(format!("intervalSecs is not a non-negative integer: {v}"))
            })?),
        };
    let on_membership_change = match object.get("onMembershipChange") {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(v) => return Err(invalid(format!("onMembershipChange is not a boolean: {v}"))),
        None => return Err(invalid("missing onMembershipChange".to_owned())),
    };
    Ok(Some(PseudonymRotationPolicy {
        interval_secs,
        on_membership_change,
    }))
}
