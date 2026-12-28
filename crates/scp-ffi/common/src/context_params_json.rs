//! The JSON form of a create call's context parameters, parsed once.
//!
//! The member names are the ones the TypeScript `ContextParams` declares.
//! The callers are napi's `context_create` and Welcome join, and the
//! parameter form of a child creation proposal on every bridge
//! (`proposal_input`).
//!
//! The parse refuses every member it does not read and every malformed value
//! with a typed [`ContextParamsError`], then lowers the parameters through
//! [`build_context_params`], which draws a fresh `context_metadata_key`. A
//! member is absent only when it is missing or `null`; a present member of
//! the wrong type, a fraction, a negative or out-of-range number, or a choice
//! string the parse does not name is refused with `SCP-VALID-7000` naming the
//! member, never read as absent (`.docs/standards/sdk-common.md` §Child
//! context proposals).

use scp_core::context::{CeilingDeclaration, ContextParams, PseudonymRotationPolicy};
use scp_did::DID;

use crate::context_params::{
    CEILING_POLICY_CHOICES, CommonContextParams, ContextParamsError, GovernanceInput, KeyCase,
    MEMORY_SCOPE_CHOICES, MODE_CHOICES, NodeListInput, PROMOTION_POLICY_CHOICES,
    build_context_params, governance_model_name, parse_epoch_retention,
    parse_outlet_registration_policy,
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
    "nodeList",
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
pub(crate) fn parse_context_params_value(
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

    let mode_str = choice(members, "mode", MODE_CHOICES)?.unwrap_or_else(|| "Encrypted".to_owned());
    let ceiling = parse_ceiling(params)?;
    let ceiling_policy = choice(members, "ceilingPolicy", CEILING_POLICY_CHOICES)?
        .unwrap_or_else(|| "immutable".to_owned());
    let ttl_seconds = unsigned::<u64>(members, "ttlSeconds")?;
    let promotion_policy = choice(members, "promotionPolicy", PROMOTION_POLICY_CHOICES)?;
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
    let economic_policy = string(members, "economicPolicy")?;

    let consequence_rules_json = parse_consequence_rules(&params["consequenceRules"])?;
    let allow_automatic_access_revocation =
        parse_allow_revocation(&params["allowAutomaticAccessRevocation"])?;
    let capability_requirements_json =
        parse_capability_requirements(&params["capabilityRequirements"])?;

    // minProtocolVersion: [major, minor], the §13.4 downgrade floor.
    let min_protocol_version = parse_min_protocol_version(members)?;

    // Context-configurable limits (ADR-043).
    let max_chain_depth = unsigned::<u8>(members, "maxChainDepth")?;
    let max_nesting_depth = unsigned::<u32>(members, "maxNestingDepth")?;
    let session_cap = unsigned::<u32>(members, "sessionCap")?;

    let memory_scope_str = choice(members, "memoryScope", MEMORY_SCOPE_CHOICES)?
        .unwrap_or_else(|| "ephemeral".to_owned());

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
    // `nodeList`: absent or `null` founds a context whose member is `null`
    // (spec 05 §5.12.3.5).
    let node_list = NodeListInput::from_json(&params["nodeList"], "nodeList")?;

    let common = CommonContextParams {
        mode: mode_str.clone(),
        ceiling: ceiling.clone(),
        ceiling_policy: ceiling_policy.clone(),
        promotion_policy: promotion_policy
            .clone()
            .unwrap_or_else(|| "no_promotion".to_owned()),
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
        node_list,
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

/// The value of `member`, `None` when it is missing or `null`: the one
/// reading of absence every member below shares.
fn present<'a>(
    members: &'a serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Option<&'a serde_json::Value> {
    members.get(member).filter(|value| !value.is_null())
}

/// The string `member`, `None` when absent.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] naming `member` for any other type.
fn string(
    members: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Result<Option<String>, ContextParamsError> {
    present(members, member)
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid(format!("{member} must be a string, got {value}")))
        })
        .transpose()
}

/// The choice string `member`, one of `choices`, `None` when absent.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] naming `member` for a value that is not a
/// string or a string outside `choices`.
fn choice(
    members: &serde_json::Map<String, serde_json::Value>,
    member: &str,
    choices: &[&str],
) -> Result<Option<String>, ContextParamsError> {
    let value = string(members, member)?;
    if let Some(text) = &value
        && !choices.contains(&text.as_str())
    {
        return Err(invalid(format!(
            "{member} {text:?} is not one of {choices:?}"
        )));
    }
    Ok(value)
}

/// The non-negative integer `member`, in the range of `T`, `None` when
/// absent.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] naming `member` for a value that is not
/// a JSON integer from 0 to the largest `T`: another type, a fraction, a
/// negative number, or one past the range.
fn unsigned<T: TryFrom<u64>>(
    members: &serde_json::Map<String, serde_json::Value>,
    member: &str,
) -> Result<Option<T>, ContextParamsError> {
    present(members, member)
        .map(|value| {
            value
                .as_u64()
                .and_then(|n| T::try_from(n).ok())
                .ok_or_else(|| {
                    invalid(format!(
                        "{member} must be a non-negative integer that fits in {}, got {value}",
                        std::any::type_name::<T>()
                    ))
                })
        })
        .transpose()
}

/// `minProtocolVersion`, exactly `[major, minor]` with each from 0 to 255
/// (spec §13.4), `None` when absent.
///
/// # Errors
///
/// [`ContextParamsError::Invalid`] naming `minProtocolVersion` for any other
/// value: another type, a shorter or longer array, or an entry that is not
/// an integer from 0 to 255.
fn parse_min_protocol_version(
    members: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<(u8, u8)>, ContextParamsError> {
    let Some(value) = present(members, "minProtocolVersion") else {
        return Ok(None);
    };
    let part = |entry: &serde_json::Value| entry.as_u64().and_then(|n| u8::try_from(n).ok());
    match value.as_array().map(Vec::as_slice) {
        Some([major, minor]) => part(major).zip(part(minor)).map(Some),
        _ => None,
    }
    .ok_or_else(|| {
        invalid(format!(
            "minProtocolVersion must be [major, minor], two integers from 0 to 255, got {value}"
        ))
    })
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
/// [`ContextParamsError::Invalid`] for any other JSON type, or an array that
/// does not serialize.
fn parse_consequence_rules(
    value: &serde_json::Value,
) -> Result<Option<String>, ContextParamsError> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) => Ok(Some(s.clone())),
        serde_json::Value::Array(_) => serde_json::to_string(value)
            .map(Some)
            .map_err(|e| invalid(format!("invalid consequenceRules: {e}"))),
        other => Err(invalid(format!(
            "consequenceRules must be an array of rules or a JSON-encoded string of one, got {other}"
        ))),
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

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn creator() -> DID {
        DID(ContextParams::TEST_ADMIN.to_owned())
    }

    /// Params every create accepts: the required members only.
    fn base() -> serde_json::Value {
        serde_json::json!({
            "ceiling": ["messages:read"],
            "governance": { "model": "single_admin" },
            "epochRetention": 8,
            "outletRegistrationPolicy": { "rules": [] },
        })
    }

    /// `member` as the error text spells it, in either casing.
    fn folded(text: &str) -> String {
        text.chars()
            .filter(|c| *c != '_')
            .flat_map(char::to_lowercase)
            .collect()
    }

    /// Every member the parse reads, one bad value per kind it can hold: a
    /// wrong type, a fraction, a negative, an out-of-range number, a short or
    /// long `minProtocolVersion`, and an unknown choice string. Each is refused
    /// with `SCP-VALID-7000` naming the member; none is read as absent.
    #[test]
    fn every_present_member_parses_strictly() -> TestResult {
        let cases: &[(&str, serde_json::Value)] = &[
            ("allowAutomaticAccessRevocation", serde_json::json!("yes")),
            ("capabilityRequirements", serde_json::json!(5)),
            ("ceiling", serde_json::json!("messages:read")),
            ("ceilingPolicy", serde_json::json!("Governed")),
            ("ceilingPolicy", serde_json::json!(1)),
            ("consequenceRules", serde_json::json!(5)),
            ("economicPolicy", serde_json::json!({ "locked": true })),
            ("epochRetention", serde_json::json!(1.5)),
            ("governance", serde_json::json!("single_admin")),
            ("maxChainDepth", serde_json::json!(300)),
            ("maxNestingDepth", serde_json::json!(-1)),
            ("maxNestingDepth", serde_json::json!(4_294_967_296_u64)),
            ("memoryScope", serde_json::json!("forever")),
            ("minProtocolVersion", serde_json::json!([1])),
            ("minProtocolVersion", serde_json::json!([1, 2, 3])),
            ("minProtocolVersion", serde_json::json!([1, 300])),
            ("minProtocolVersion", serde_json::json!("1.2")),
            ("mode", serde_json::json!("encryptd")),
            ("mode", serde_json::json!(7)),
            ("nodeList", serde_json::json!("x")),
            ("outletRegistrationPolicy", serde_json::json!("none")),
            ("outlets", serde_json::json!("x")),
            ("promotionPolicy", serde_json::json!("maybe")),
            ("pseudonymRotation", serde_json::json!(5)),
            ("roles", serde_json::json!([])),
            ("sessionCap", serde_json::json!(2.5)),
            ("ttlSeconds", serde_json::json!(3600.5)),
            ("ttlSeconds", serde_json::json!(-1)),
            ("ttlSeconds", serde_json::json!("3600")),
        ];
        let named: std::collections::BTreeSet<&str> =
            cases.iter().map(|(member, _)| *member).collect();
        assert_eq!(
            named,
            CONTEXT_PARAMS_MEMBERS
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            "one case for every member the parse reads"
        );
        parse_context_params_value(&base(), &creator())?;
        for (member, value) in cases {
            let mut params = base();
            params[*member] = value.clone();
            let Err(refused) = parse_context_params_value(&params, &creator()) else {
                return Err(format!("{member} = {value}: accepted").into());
            };
            assert_eq!(
                refused.code(),
                crate::error_codes::VALID_7000,
                "{member} = {value}: {refused}"
            );
            assert!(
                folded(&refused.to_string()).contains(&folded(member)),
                "{member} = {value}: the refusal names the member: {refused}"
            );
        }
        Ok(())
    }

    /// A missing or `null` optional member is absent and takes its default;
    /// a present one is read as written.
    #[test]
    fn missing_or_null_is_absent_and_a_value_is_read() -> TestResult {
        let mut nulls = base();
        for member in [
            "mode",
            "ceilingPolicy",
            "promotionPolicy",
            "memoryScope",
            "ttlSeconds",
            "minProtocolVersion",
            "maxChainDepth",
            "economicPolicy",
        ] {
            nulls[member] = serde_json::Value::Null;
        }
        let absent = parse_context_params_value(&nulls, &creator())?;
        assert_eq!(absent.mode, "Encrypted");
        assert_eq!(absent.ceiling_policy, "immutable");
        assert_eq!(absent.ttl_seconds, None);
        assert_eq!(absent.core.min_protocol_version, None);
        assert_eq!(absent.core.max_chain_depth, None);

        let mut written = base();
        written["ttlSeconds"] = serde_json::json!(3600);
        written["minProtocolVersion"] = serde_json::json!([1, 2]);
        written["maxChainDepth"] = serde_json::json!(255);
        written["ceilingPolicy"] = serde_json::json!("governed");
        let read = parse_context_params_value(&written, &creator())?;
        assert_eq!(read.ttl_seconds, Some(3600));
        assert_eq!(read.core.min_protocol_version, Some((1, 2)));
        assert_eq!(read.core.max_chain_depth, Some(255));
        assert_eq!(
            read.core.ceiling_policy,
            scp_core::context::params::CeilingPolicy::Governed
        );
        Ok(())
    }

    /// A node list three entries and one bootstrap URL long, in the JSON
    /// form the TypeScript `NodeList` declares.
    fn node_list() -> serde_json::Value {
        serde_json::json!({
            "entries": [
                "wss://node00.example.com/scp/v1",
                "wss://node01.example.com/scp/v1",
                "wss://node02.example.com/scp/v1",
            ],
            "bootstrap": ["ws://8.8.8.1/scp/v1"],
        })
    }

    /// `nodeList` takes `entries` and `bootstrap` and the built params hold
    /// that list; an absent or `null` member builds params whose member is
    /// `null`.
    #[test]
    fn the_node_list_member_takes_entries_and_bootstrap() -> TestResult {
        let mut params = base();
        params["nodeList"] = node_list();
        let built = parse_context_params_value(&params, &creator())?;
        let list = built.core.node_list.ok_or("the list was dropped")?;
        let urls = |u: &[scp_did::NodeUrl]| u.iter().map(|u| u.as_str().to_owned()).collect();
        let entries: Vec<String> = urls(list.entries());
        let bootstrap: Vec<String> = urls(list.bootstrap());
        assert_eq!(serde_json::json!(entries), node_list()["entries"]);
        assert_eq!(serde_json::json!(bootstrap), node_list()["bootstrap"]);

        assert_eq!(
            parse_context_params_value(&base(), &creator())?
                .core
                .node_list,
            None
        );
        params["nodeList"] = serde_json::Value::Null;
        assert_eq!(
            parse_context_params_value(&params, &creator())?
                .core
                .node_list,
            None
        );
        Ok(())
    }

    /// A `nodeList` that is not `null` and not an object of exactly
    /// `entries` and `bootstrap`, each a list of strings, is refused with
    /// `SCP-VALID-7000` naming the member; a well-formed list that breaks a
    /// rule of §9.6.3 keeps the rule's code.
    #[test]
    fn a_node_list_member_of_another_shape_is_refused() -> TestResult {
        let mut extra = node_list();
        extra["more"] = serde_json::json!([]);
        let mut no_bootstrap = node_list();
        no_bootstrap
            .as_object_mut()
            .ok_or("an object")?
            .remove("bootstrap");
        let mut number = node_list();
        number["entries"][0] = serde_json::json!(1);
        for (name, value) in [
            ("a list", serde_json::json!([])),
            ("an extra member", extra),
            ("no bootstrap", no_bootstrap),
            ("a number in entries", number),
            (
                "a string for entries",
                serde_json::json!({"entries": "x", "bootstrap": []}),
            ),
        ] {
            let mut params = base();
            params["nodeList"] = value;
            let Err(refused) = parse_context_params_value(&params, &creator()) else {
                return Err(format!("{name}: accepted").into());
            };
            assert_eq!(
                refused.code(),
                crate::error_codes::VALID_7000,
                "{name}: {refused}"
            );
            assert!(
                refused.to_string().contains("nodeList"),
                "{name}: {refused}"
            );
        }
        let mut short = node_list();
        short["entries"]
            .as_array_mut()
            .ok_or("an array")?
            .truncate(2);
        let mut params = base();
        params["nodeList"] = short;
        let Err(refused) = parse_context_params_value(&params, &creator()) else {
            return Err("two entries: accepted".into());
        };
        assert_eq!(refused.code(), crate::error_codes::VALID_7160, "{refused}");
        Ok(())
    }
}
