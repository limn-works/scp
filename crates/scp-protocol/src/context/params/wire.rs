//! The RFC 8785 wire form `c` of [`ContextParams`] (spec 05 §5.12.3.5).
//!
//! [`ContextParams::from_wire`] runs the section's acceptance checks in its
//! order: the size and depth scans on the raw bytes, one JSON object with no
//! member named twice in any object, RFC 8785 canonical bytes, exactly the
//! 39 listed members, each member in its row's form, and every list in its
//! order with no repeat. [`ContextParams::to_wire`] writes each list in that
//! order and then runs the same checks on the bytes it wrote, so a value it
//! returns is one every reader accepts.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::{ContextParams, GenesisParent, TemplateId};
use crate::context::governance::GovernanceModelConfig;
use crate::context::nesting::ParentGovernanceConfig;
use crate::context::outlets::OutletRegistrationHeader;
use crate::context::roles::{
    Capability, RoleDefinition, RoleError, check_threshold_counts, read_ceiling, validate_role_name,
};
use crate::jcs::{self, IntegerBound};
use crate::node::governed_list::{NodeList, NodeListRuleError};

/// `MAX_CONTEXT_PARAMS_BYTES` (spec 09 §9.18.6): the most bytes `c` holds.
pub const MAX_CONTEXT_PARAMS_BYTES: usize = 65_536;

/// `MAX_CONTEXT_PARAMS_DEPTH` (spec 09 §9.18.6): the most nested JSON arrays
/// and objects `c` holds, `c` itself counted as one.
pub const MAX_CONTEXT_PARAMS_DEPTH: usize = 8;

/// The 39 members of `c` for protocol version 1.0 (spec 05 §5.12.3.5), in
/// ascending order of their UTF-8 bytes, the order RFC 8785 writes them.
pub const CONTEXT_PARAMS_MEMBERS: [&str; 39] = [
    "allow_automatic_access_revocation",
    "capability_requirements",
    "ceiling",
    "ceiling_policy",
    "consequence_rules",
    "context_metadata_key",
    "counterparty_policy",
    "economic_policy",
    "epoch_retention",
    "extensions",
    "governance",
    "max_chain_depth",
    "max_concurrent_inbound_streams_per_invoker",
    "max_concurrent_inbound_streams_per_origin_invoker",
    "max_concurrent_inbound_streams_per_outlet",
    "max_nesting_depth",
    "memory_scope",
    "metadata_visibility",
    "min_protocol_version",
    "mode",
    "node_list",
    "outlet_registration_policy",
    "outlets",
    "parents",
    "participation_requirements",
    "predecessor_root",
    "projection_policy",
    "promotion_policy",
    "pseudonym_rotation",
    "roles",
    "session_cap",
    "stream_cancel_ack_secs",
    "stream_credit_stall_secs",
    "stream_max_duration_secs",
    "stream_seal_idle_secs",
    "stream_ucan_recheck_secs",
    "stream_window_default",
    "template_id",
    "ttl",
];

/// Why `c` is refused, or why a [`ContextParams`] has no `c` (spec 05
/// §5.12.3.5 "Acceptance"). Each variant is one check of that list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextParamsWireError {
    /// `c` is longer than [`MAX_CONTEXT_PARAMS_BYTES`].
    #[error("c is {len} bytes, above the {MAX_CONTEXT_PARAMS_BYTES}-byte bound")]
    TooLarge {
        /// The length of `c`.
        len: usize,
    },
    /// `c` nests arrays and objects deeper than [`MAX_CONTEXT_PARAMS_DEPTH`].
    #[error("c nests arrays and objects deeper than {MAX_CONTEXT_PARAMS_DEPTH}")]
    TooDeep,
    /// `c` is not one JSON value.
    #[error("c is not JSON: {detail}")]
    NotJson {
        /// The parser's message.
        detail: String,
    },
    /// `c` is JSON but not an object.
    #[error("c is not a JSON object")]
    NotAnObject,
    /// An object in `c` names a member twice (RFC 7493 §2.3).
    #[error("an object in c names the member {name:?} twice")]
    RepeatedMember {
        /// The repeated member name.
        name: String,
    },
    /// `c` is not the RFC 8785 form of the value it parses to.
    #[error("c is not in its RFC 8785 form")]
    NotCanonical,
    /// `c` holds a member the table does not list.
    #[error("c holds the unlisted member {name:?}")]
    UnlistedMember {
        /// The member's name.
        name: String,
    },
    /// `c` lacks a member the table lists.
    #[error("c lacks the member {name:?}")]
    MissingMember {
        /// The member's name.
        name: &'static str,
    },
    /// A member's value is not in its row's form.
    #[error("c member {name:?} is not in its form: {detail}")]
    InvalidMember {
        /// The member's name.
        name: &'static str,
        /// What is wrong.
        detail: String,
    },
    /// An integer in `c` lies outside ±(2^53 − 1) (general rule 3).
    #[error("c holds an integer outside ±(2^53 − 1)")]
    IntegerOutOfRange,
    /// A list member repeats an element or lists one out of its order.
    #[error("c member {name:?} repeats an element or lists one out of order")]
    ListNotCanonical {
        /// The member's name.
        name: &'static str,
    },
    /// The `governance` member is a `Threshold` policy that names no signer
    /// or more than [`MAX_SIGNERS`](crate::context::roles::MAX_SIGNERS), or
    /// whose `threshold` lies outside 1 to the number of signers (spec 05
    /// §5.13.3 "Governance policy").
    #[error(
        "c member \"governance\" names {signers} signers with threshold {threshold}, outside 1 to 64 signers and 1 to the signer count"
    )]
    ThresholdOutOfRange {
        /// The signers the policy names.
        signers: usize,
        /// The policy's `threshold`.
        threshold: u32,
    },
    /// The `node_list` member breaks a rule of spec 09 §9.6.3 "The record"
    /// (spec 05 §5.12.3.5 `node_list` row).
    #[error("c member \"node_list\" breaks a rule of spec 09 §9.6.3: {0}")]
    NodeList(#[from] NodeListRuleError),
    /// `roles` names a built-in role (spec 05 §5.12.3.5 `roles` row).
    #[error("c member \"roles\" names the built-in role {name:?}")]
    ReservedRoleName {
        /// The built-in role's name.
        name: String,
    },
}

type WireResult<T> = Result<T, ContextParamsWireError>;

impl ContextParams {
    /// Parses `c`, the RFC 8785 wire form of a context's genesis parameters,
    /// after the acceptance checks of spec 05 §5.12.3.5, in that order.
    ///
    /// # Errors
    ///
    /// Returns the [`ContextParamsWireError`] of the first check `c` fails.
    pub(crate) fn from_wire(c: &[u8]) -> WireResult<Self> {
        if c.len() > MAX_CONTEXT_PARAMS_BYTES {
            return Err(ContextParamsWireError::TooLarge { len: c.len() });
        }
        check_depth(c)?;
        let value = parse_without_repeats(c)?;
        // The value parsed from bytes always serializes, so a failure here is
        // the I-JSON integer bound of general rule 3.
        let canonical = jcs::to_vec(&value, IntegerBound::Safe)
            .map_err(|_| ContextParamsWireError::IntegerOutOfRange)?;
        if canonical != c {
            return Err(ContextParamsWireError::NotCanonical);
        }
        let Value::Object(members) = value else {
            return Err(ContextParamsWireError::NotAnObject);
        };
        for name in members.keys() {
            if !CONTEXT_PARAMS_MEMBERS.contains(&name.as_str()) {
                return Err(ContextParamsWireError::UnlistedMember { name: name.clone() });
            }
        }
        for name in CONTEXT_PARAMS_MEMBERS {
            if !members.contains_key(name) {
                return Err(ContextParamsWireError::MissingMember { name });
            }
        }
        decode_members(&Members(members))
    }

    /// The RFC 8785 wire form `c` of these parameters (spec 05 §5.12.3.5),
    /// with every list in the order of general rule 7, or of its own row.
    ///
    /// # Errors
    ///
    /// Returns a [`ContextParamsWireError`] when a value has no form in `c`,
    /// such as a TTL with a fraction of a second, a repeated list element,
    /// or a consequence rule, or when the written bytes fail a check of
    /// [`from_wire`](Self::from_wire).
    pub(crate) fn to_wire(&self) -> WireResult<Vec<u8>> {
        if !self.consequence_rules.is_empty() {
            return Err(invalid(
                "consequence_rules",
                "a context's genesis parameters hold no consequence rule",
            ));
        }
        let mut members: Map<String, Value> = self
            .list_members()?
            .into_iter()
            .chain(self.value_members()?)
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        for (name, value) in self.stream_members() {
            members.insert(name.to_owned(), Value::from(value));
        }
        for (member, path, list) in NESTED_LISTS {
            if let Some(value) = members.get_mut(member) {
                visit_list(value, path, &mut |elements| {
                    *elements = sorted_elements(list, std::mem::take(elements))?;
                    Ok(())
                })?;
            }
        }
        // Sorting each requirement's `trusted_verifiers` changes the
        // requirement's RFC 8785 form, the key the requirement list sorts by.
        if let Some(Value::Array(requirements)) = members.get_mut("capability_requirements") {
            *requirements =
                sorted_elements("capability_requirements", std::mem::take(requirements))?;
        }
        let c = jcs::to_vec(&Value::Object(members), IntegerBound::Safe)
            .map_err(|_| ContextParamsWireError::IntegerOutOfRange)?;
        Self::from_wire(&c)?;
        Ok(c)
    }

    /// The list members of `c`, each in its row's order with no repeat.
    fn list_members(&self) -> WireResult<[(&'static str, Value); 9]> {
        let requirements = self.capability_requirements.as_slice();
        let extensions = self.extensions.iter().cloned().map(Value::String).collect();
        Ok([
            (
                "capability_requirements",
                sorted_list(
                    "capability_requirements",
                    requirements
                        .iter()
                        .map(to_value)
                        .collect::<WireResult<_>>()?,
                )?,
            ),
            ("ceiling", ceiling_value("ceiling", &self.ceiling)?),
            ("consequence_rules", Value::Array(Vec::new())),
            ("extensions", sorted_list("extensions", extensions)?),
            ("outlets", outlets_value(&self.outlets)?),
            ("parents", parents_value(&self.parents)?),
            (
                "participation_requirements",
                sorted_list(
                    "participation_requirements",
                    self.participation_requirements
                        .iter()
                        .map(to_value)
                        .collect::<WireResult<_>>()?,
                )?,
            ),
            ("roles", roles_value(&self.roles)?),
            ("ttl", ttl_value(self.ttl)?),
        ])
    }

    /// The members of `c` whose serde form is their row's form.
    fn value_members(&self) -> WireResult<[(&'static str, Value); 21]> {
        let template = self.template_id.map_or(Value::Null, |t| {
            Value::String(template_wire_name(t).to_owned())
        });
        Ok([
            (
                "allow_automatic_access_revocation",
                Value::Bool(self.allow_automatic_access_revocation),
            ),
            ("ceiling_policy", to_value(&self.ceiling_policy)?),
            (
                "context_metadata_key",
                to_value(&self.context_metadata_key)?,
            ),
            ("counterparty_policy", to_value(&self.counterparty_policy)?),
            ("economic_policy", to_value(&self.economic_policy)?),
            ("epoch_retention", Value::from(self.epoch_retention.get())),
            ("governance", to_value(&self.governance)?),
            ("max_chain_depth", to_value(&self.max_chain_depth)?),
            ("max_nesting_depth", to_value(&self.max_nesting_depth)?),
            ("memory_scope", to_value(&self.memory_scope)?),
            ("metadata_visibility", to_value(&self.metadata_visibility)?),
            (
                "min_protocol_version",
                to_value(&self.min_protocol_version)?,
            ),
            ("mode", to_value(&self.mode)?),
            ("node_list", to_value(&self.node_list)?),
            (
                "outlet_registration_policy",
                to_value(&self.outlet_registration_policy)?,
            ),
            ("predecessor_root", to_value(&self.predecessor_root)?),
            ("projection_policy", to_value(&self.projection_policy)?),
            ("promotion_policy", to_value(&self.promotion_policy)?),
            ("pseudonym_rotation", to_value(&self.pseudonym_rotation)?),
            ("session_cap", to_value(&self.session_cap)?),
            ("template_id", template),
        ])
    }

    /// The nine streaming members and the three admission bounds, each an
    /// integer of §9.18.B, with their names in `c`.
    const fn stream_members(&self) -> [(&'static str, u32); 9] {
        [
            (
                "max_concurrent_inbound_streams_per_invoker",
                self.max_concurrent_inbound_streams_per_invoker,
            ),
            (
                "max_concurrent_inbound_streams_per_origin_invoker",
                self.max_concurrent_inbound_streams_per_origin_invoker,
            ),
            (
                "max_concurrent_inbound_streams_per_outlet",
                self.max_concurrent_inbound_streams_per_outlet,
            ),
            ("stream_cancel_ack_secs", self.stream_cancel_ack_secs),
            ("stream_credit_stall_secs", self.stream_credit_stall_secs),
            ("stream_max_duration_secs", self.stream_max_duration_secs),
            ("stream_seal_idle_secs", self.stream_seal_idle_secs),
            ("stream_ucan_recheck_secs", self.stream_ucan_recheck_secs),
            ("stream_window_default", self.stream_window_default),
        ]
    }
}

/// A context's genesis parameters together with the bytes `c` they were
/// read from or written as (spec 05 §5.12.3.5).
///
/// Every holder of a context's genesis parameters after creation (the
/// invitation bundle, the context handle and the persisted snapshot) holds
/// this type, so `params_hash` is SHA-256 of the bytes a reader received and
/// no path re-encodes a parsed value. Its serde form is `c` itself, and its
/// deserializer runs [`GenesisParams::from_wire`]. [`GenesisParams::from_wire`]
/// and [`GenesisParams::encode`] are the only readers and writers of `c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisParams {
    c: Vec<u8>,
    params: ContextParams,
    /// SHA-256(`c_0`), computed from `c` when it is read.
    params_hash_0: [u8; 32],
}

impl GenesisParams {
    /// Reads `c`, after the acceptance checks of spec 05 §5.12.3.5
    /// "Acceptance", in that order, and computes `params_hash_0` from it.
    ///
    /// # Errors
    ///
    /// Returns the [`ContextParamsWireError`] of the first check `c` fails.
    pub fn from_wire(c: Vec<u8>) -> WireResult<Self> {
        let params = ContextParams::from_wire(&c)?;
        let params_hash_0 = params_hash_0(&c)?;
        Ok(Self {
            c,
            params,
            params_hash_0,
        })
    }

    /// Writes `params` as `c`: the creator's one encoding of a context's
    /// genesis parameters. The held value is the one `c` parses to, so the
    /// creator and every joiner hold equal values.
    ///
    /// # Errors
    ///
    /// Returns a [`ContextParamsWireError`] when a value has no form in `c`,
    /// such as a TTL with a fraction of a second, a repeated list element,
    /// or a consequence rule, or when the written bytes fail a check of
    /// [`Self::from_wire`].
    pub fn encode(params: &ContextParams) -> WireResult<Self> {
        Self::from_wire(params.to_wire()?)
    }

    /// The bytes `c`.
    #[must_use]
    pub fn c(&self) -> &[u8] {
        &self.c
    }

    /// The parameters `c` holds.
    #[must_use]
    pub const fn params(&self) -> &ContextParams {
        &self.params
    }

    /// `params_hash`, SHA-256(`c`) (spec 05 §5.12.3.5, §5.16.6 check 1).
    #[must_use]
    pub fn params_hash(&self) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest(&self.c).into()
    }

    /// `params_hash_0`, SHA-256(`c_0`), where `c_0` is `c` with the last
    /// 128 hexadecimal characters of each `outlets` entry, its
    /// signature, replaced by `0` (spec 05 §5.4.1 "Signature scope"). A
    /// genesis outlet's context term commits it in place of `params_hash`.
    #[must_use]
    pub const fn params_hash_0(&self) -> [u8; 32] {
        self.params_hash_0
    }
}

/// The hexadecimal characters of an outlet header's 32-byte
/// `signature_digest`, the last characters of its entry in `c` (spec 05
/// §5.4.1 "Signature scope").
const SIGNATURE_HEX_LEN: usize = 64;

/// SHA-256(`c_0`) for an accepted `c` (spec 05 §5.4.1 "Signature scope"):
/// each string of the top-level `outlets` array keeps every character but
/// its last [`SIGNATURE_HEX_LEN`], its `signature_digest`, which become
/// `0`, and `c_0` is the
/// RFC 8785 form of the result.
///
/// # Errors
///
/// [`ContextParamsWireError::InvalidMember`] when an `outlets` entry is not
/// a string of more than [`SIGNATURE_HEX_LEN`] ASCII characters, which no
/// `c` that [`ContextParams::from_wire`] accepts holds, and
/// [`ContextParamsWireError::IntegerOutOfRange`] when `c_0` has no RFC 8785
/// form.
fn params_hash_0(c: &[u8]) -> WireResult<[u8; 32]> {
    use sha2::Digest as _;
    let mut value: Value =
        serde_json::from_slice(c).map_err(|e| ContextParamsWireError::NotJson {
            detail: e.to_string(),
        })?;
    if let Some(Value::Array(entries)) = value.get_mut("outlets") {
        for entry in entries {
            let Value::String(text) = entry else {
                return Err(invalid("outlets", "an outlet entry is a string"));
            };
            let kept = text
                .len()
                .checked_sub(SIGNATURE_HEX_LEN)
                .filter(|kept| *kept > 0 && text.is_ascii())
                .ok_or_else(|| {
                    invalid("outlets", "an outlet entry ends with its signature digest")
                })?;
            text.truncate(kept);
            text.extend(std::iter::repeat_n('0', SIGNATURE_HEX_LEN));
        }
    }
    let c_0 = jcs::to_vec(&value, IntegerBound::Safe)
        .map_err(|_| ContextParamsWireError::IntegerOutOfRange)?;
    Ok(sha2::Sha256::digest(&c_0).into())
}

impl Serialize for GenesisParams {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.c)
    }
}

impl<'de> serde::Deserialize<'de> for GenesisParams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let c = serde_bytes::ByteBuf::deserialize(deserializer)?.into_vec();
        Self::from_wire(c).map_err(serde::de::Error::custom)
    }
}

/// The identifier string of a template in `c` (spec 05 §5.12.1).
const fn template_wire_name(template: TemplateId) -> &'static str {
    match template {
        TemplateId::BilateralEphemeral => "scp:template/bilateral-ephemeral",
        TemplateId::BilateralPersistent => "scp:template/bilateral-persistent",
        TemplateId::Coordination => "scp:template/coordination",
        TemplateId::GroupDiscussion => "scp:template/group-discussion",
        TemplateId::PublicBroadcast => "scp:template/public-broadcast",
        TemplateId::GatedBroadcast => "scp:template/gated-broadcast",
        TemplateId::OutletInterfaceTemplate => "scp:template/outlet-interface",
        TemplateId::PaidService => "scp:template/paid-service",
        TemplateId::PaidBroadcast => "scp:template/paid-broadcast",
        TemplateId::HandleRegistry => "scp:template/handle-registry",
    }
}

/// Every [`TemplateId`], for the reverse lookup of [`template_wire_name`].
const TEMPLATES: [TemplateId; 10] = [
    TemplateId::BilateralEphemeral,
    TemplateId::BilateralPersistent,
    TemplateId::Coordination,
    TemplateId::GroupDiscussion,
    TemplateId::PublicBroadcast,
    TemplateId::GatedBroadcast,
    TemplateId::OutletInterfaceTemplate,
    TemplateId::PaidService,
    TemplateId::PaidBroadcast,
    TemplateId::HandleRegistry,
];

fn invalid(name: &'static str, detail: &str) -> ContextParamsWireError {
    ContextParamsWireError::InvalidMember {
        name,
        detail: detail.to_owned(),
    }
}

fn to_value(value: &impl Serialize) -> WireResult<Value> {
    serde_json::to_value(value).map_err(|e| ContextParamsWireError::NotJson {
        detail: e.to_string(),
    })
}

/// The RFC 8785 bytes of one list element, the key general rule 7 orders by.
fn element_key(name: &'static str, element: &Value) -> WireResult<Vec<u8>> {
    jcs::to_vec(element, IntegerBound::Safe).map_err(|detail| invalid(name, &detail))
}

/// `elements` as a JSON array in the order of general rule 7, refusing a
/// repeat.
fn sorted_list(name: &'static str, elements: Vec<Value>) -> WireResult<Value> {
    sorted_elements(name, elements).map(Value::Array)
}

/// `elements` in the order of general rule 7, refusing a repeat.
fn sorted_elements(name: &'static str, elements: Vec<Value>) -> WireResult<Vec<Value>> {
    let mut keyed = elements
        .into_iter()
        .map(|e| Ok((element_key(name, &e)?, e)))
        .collect::<WireResult<Vec<_>>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(ContextParamsWireError::ListNotCanonical { name });
    }
    Ok(keyed.into_iter().map(|(_, e)| e).collect())
}

/// Refuses an array that is out of the order of general rule 7 or repeats
/// an element.
fn check_sorted(name: &'static str, elements: &[Value]) -> WireResult<()> {
    let keys = elements
        .iter()
        .map(|e| element_key(name, e))
        .collect::<WireResult<Vec<_>>>()?;
    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(ContextParamsWireError::ListNotCanonical { name });
    }
    Ok(())
}

/// Every list general rule 7 orders inside a member of `c`, as the member's
/// name, the path from the member's value to the list, and the name a
/// refusal gives the list. A path step `*` enters each element of an array
/// and any other step the object member of that name; a step that meets
/// `null`, or a variant without that member, reaches no list. An inner list
/// comes before the list that holds it, so the encoder sorts the inner one
/// first and the outer one by the forms that sorting gives.
const NESTED_LISTS: [(&str, &[&str], &str); 5] = [
    (
        "capability_requirements",
        &["*", "trusted_verifiers"],
        "capability_requirements.trusted_verifiers",
    ),
    (
        "economic_policy",
        &["payment_adapters"],
        "economic_policy.payment_adapters",
    ),
    (
        "economic_policy",
        &["pricing_formula", "variables", "*", "Step", "thresholds"],
        "economic_policy.pricing_formula.variables.Step.thresholds",
    ),
    (
        "economic_policy",
        &["pricing_formula", "variables"],
        "economic_policy.pricing_formula.variables",
    ),
    (
        "projection_policy",
        &["overrides"],
        "projection_policy.overrides",
    ),
];

/// Calls `on_list` on each list `path` reaches from `value` (see
/// [`NESTED_LISTS`]). A value of another shape than the path expects is left
/// to the member's own decode to refuse.
fn visit_list(
    value: &mut Value,
    path: &[&str],
    on_list: &mut dyn FnMut(&mut Vec<Value>) -> WireResult<()>,
) -> WireResult<()> {
    match (path.split_first(), value) {
        (None, Value::Array(elements)) => on_list(elements),
        (Some((&"*", rest)), Value::Array(elements)) => elements
            .iter_mut()
            .try_for_each(|element| visit_list(element, rest, on_list)),
        (Some((step, rest)), Value::Object(object)) => object
            .get_mut(*step)
            .map_or(Ok(()), |inner| visit_list(inner, rest, on_list)),
        _ => Ok(()),
    }
}

/// Refuses a member of `c` that holds a [`NESTED_LISTS`] list out of general
/// rule 7's order or with a repeat, and a projection policy whose
/// `overrides` name one `did` twice (spec 05 §5.12.3.5 `projection_policy`
/// row).
fn check_nested_lists(members: &Members) -> WireResult<()> {
    for (member, path, list) in NESTED_LISTS {
        let mut value = members.get(member).clone();
        visit_list(&mut value, path, &mut |elements| {
            check_sorted(list, elements)
        })?;
    }
    if let Some(Value::Array(overrides)) = members.get("projection_policy").get("overrides") {
        let mut dids = std::collections::BTreeSet::new();
        for entry in overrides {
            if let Some(did) = entry.get("did").and_then(Value::as_str)
                && !dids.insert(did)
            {
                return Err(invalid(
                    "projection_policy",
                    &format!("overrides name {did:?} twice"),
                ));
            }
        }
    }
    Ok(())
}

/// A capability list in the form §5.13.3 rule 4 gives `capability_ceiling`:
/// each entry's colon-form name, in ascending order, with no repeat.
fn ceiling_value(name: &'static str, ceiling: &[Capability]) -> WireResult<Value> {
    sorted_list(
        name,
        ceiling
            .iter()
            .map(|cap| Value::String(cap.name().into_owned()))
            .collect(),
    )
}

fn ttl_value(ttl: Option<Duration>) -> WireResult<Value> {
    match ttl {
        None => Ok(Value::Null),
        Some(duration) if duration.subsec_nanos() == 0 => Ok(Value::from(duration.as_secs())),
        Some(_) => Err(invalid("ttl", "a TTL is whole seconds")),
    }
}

fn roles_value(roles: &[RoleDefinition]) -> WireResult<Value> {
    let mut names = BTreeSet::new();
    let mut entries = Vec::with_capacity(roles.len());
    for role in roles {
        if !names.insert(role.name.as_str()) {
            return Err(ContextParamsWireError::ListNotCanonical { name: "roles" });
        }
        let capabilities: Vec<Capability> = role.capabilities.iter().cloned().collect();
        entries.push(Value::Array(vec![
            Value::String(role.name.clone()),
            ceiling_value("roles", &capabilities)?,
        ]));
    }
    // Ascending role names: each entry's RFC 8785 form starts with its name,
    // so general rule 7's order is the names' order.
    sorted_list("roles", entries)
}

fn outlets_value(outlets: &[OutletRegistrationHeader]) -> WireResult<Value> {
    let mut sorted: Vec<&OutletRegistrationHeader> = outlets.iter().collect();
    sorted.sort_by(|a, b| a.outlet_id().as_bytes().cmp(b.outlet_id().as_bytes()));
    if sorted
        .windows(2)
        .any(|pair| pair[0].outlet_id() == pair[1].outlet_id())
    {
        return Err(ContextParamsWireError::ListNotCanonical { name: "outlets" });
    }
    Ok(Value::Array(
        sorted
            .into_iter()
            .map(to_value)
            .collect::<WireResult<_>>()?,
    ))
}

/// The only parent governance configuration context creation accepts
/// (spec 05 §5.12.3.5 `parents` row, §5.13.4).
fn is_creatable_parent_config(config: &ParentGovernanceConfig) -> bool {
    *config == ParentGovernanceConfig::at_creation()
}

fn parent_config_value() -> Value {
    serde_json::json!({
        "can_close_child": false,
        "can_evict_members": false,
        "can_restrict_ceiling": false,
        "on_sever": "preserve_membership",
        "requires_approval_for": [],
    })
}

/// The `parents` member of `c` for `parents`: each parent as
/// `{"config":g,"context_id":p}` in the order of general rule 7 (spec 05
/// §5.12.3.5 `parents` row), refusing a configuration creation does not
/// accept and a repeated parent.
pub fn parents_value(parents: &[GenesisParent]) -> WireResult<Value> {
    let mut entries = Vec::with_capacity(parents.len());
    for parent in parents {
        if !is_creatable_parent_config(&parent.config) {
            return Err(invalid(
                "parents",
                "a parent grants no power and preserves membership on sever",
            ));
        }
        entries.push(serde_json::json!({
            "config": parent_config_value(),
            "context_id": parent.context_id,
        }));
    }
    sorted_list("parents", entries)
}

/// The parsed members of `c`, each looked up by its listed name.
struct Members(Map<String, Value>);

impl Members {
    fn get(&self, name: &'static str) -> &Value {
        // `from_wire` checked that every listed member is present.
        self.0.get(name).unwrap_or(&Value::Null)
    }

    /// The member decoded as `T`, whose serde form is the row's form: the
    /// value must re-encode to exactly the member, so a missing, extra or
    /// differently written field is refused.
    fn exact<T: Serialize + DeserializeOwned>(&self, name: &'static str) -> WireResult<T> {
        let member = self.get(name);
        let decoded: T =
            serde_json::from_value(member.clone()).map_err(|e| invalid(name, &e.to_string()))?;
        if to_value(&decoded)? != *member {
            return Err(invalid(name, "the value does not re-encode to the member"));
        }
        Ok(decoded)
    }

    fn array(&self, name: &'static str) -> WireResult<&[Value]> {
        self.get(name)
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| invalid(name, "expected an array"))
    }

    /// An exact list member whose elements are in general rule 7's order.
    fn sorted<T: Serialize + DeserializeOwned>(&self, name: &'static str) -> WireResult<Vec<T>> {
        check_sorted(name, self.array(name)?)?;
        self.exact(name)
    }

    /// An integer member from `min` to `max`.
    fn integer(&self, name: &'static str, min: u64, max: u64) -> WireResult<u64> {
        self.get(name)
            .as_u64()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| invalid(name, &format!("expected an integer from {min} to {max}")))
    }

    fn optional_integer(&self, name: &'static str, min: u64, max: u64) -> WireResult<Option<u64>> {
        if self.get(name).is_null() {
            return Ok(None);
        }
        self.integer(name, min, max).map(Some)
    }

    /// A `u32` member: an integer from 0 to 2^32 − 1.
    fn u32(&self, name: &'static str) -> WireResult<u32> {
        let n = self.integer(name, 0, u64::from(u32::MAX))?;
        u32::try_from(n).map_err(|_| invalid(name, "above 2^32 − 1"))
    }
}

/// Decodes a capability list in the form of `ceiling`: each element a
/// colon-form name that names exactly that capability and passes the
/// ceiling-entry grammar ([`read_ceiling`]), in ascending order.
fn decode_ceiling(name: &'static str, value: &Value) -> WireResult<Vec<Capability>> {
    let entries = value
        .as_array()
        .ok_or_else(|| invalid(name, "expected an array"))?;
    check_sorted(name, entries)?;
    let texts = entries
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .ok_or_else(|| invalid(name, "expected a string"))
        })
        .collect::<WireResult<Vec<&str>>>()?;
    read_ceiling(texts).map_err(|index| {
        invalid(
            name,
            &format!("entry {index} is not a well-formed ceiling entry's colon form"),
        )
    })
}

fn decode_roles(members: &Members) -> WireResult<Vec<RoleDefinition>> {
    let entries = members.array("roles")?;
    check_sorted("roles", entries)?;
    let mut roles = Vec::with_capacity(entries.len());
    let mut previous: Option<&str> = None;
    for entry in entries {
        let [name, capabilities] = entry.as_array().map_or_default(Vec::as_slice) else {
            return Err(invalid("roles", "a role is a two-element array"));
        };
        let name = name
            .as_str()
            .ok_or_else(|| invalid("roles", "a role name is a string"))?;
        if previous.is_some_and(|p| p >= name) {
            return Err(ContextParamsWireError::ListNotCanonical { name: "roles" });
        }
        previous = Some(name);
        validate_role_name(name).map_err(|e| match e {
            RoleError::ReservedRoleName { name } => {
                ContextParamsWireError::ReservedRoleName { name }
            }
            other => invalid("roles", &other.to_string()),
        })?;
        let capabilities = decode_ceiling("roles", capabilities)?;
        roles.push(RoleDefinition {
            name: name.to_owned(),
            capabilities: capabilities.into_iter().collect(),
        });
    }
    Ok(roles)
}

fn decode_outlets(members: &Members) -> WireResult<Vec<OutletRegistrationHeader>> {
    let headers: Vec<OutletRegistrationHeader> = members.exact("outlets")?;
    if headers
        .windows(2)
        .any(|pair| pair[0].outlet_id().as_bytes() >= pair[1].outlet_id().as_bytes())
    {
        return Err(ContextParamsWireError::ListNotCanonical { name: "outlets" });
    }
    Ok(headers)
}

fn decode_parents(members: &Members) -> WireResult<Vec<GenesisParent>> {
    let entries = members.array("parents")?;
    check_sorted("parents", entries)?;
    let mut ids = BTreeSet::new();
    entries
        .iter()
        .map(|entry| {
            let object = entry.as_object().ok_or_else(|| invalid("parents", "a parent is an object"))?;
            if object.len() != 2 || object.get("config") != Some(&parent_config_value()) {
                return Err(invalid(
                    "parents",
                    "a parent is {\"config\":g,\"context_id\":p} with the one config creation accepts",
                ));
            }
            let id = object
                .get("context_id")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("parents", "a context_id is a string"))?;
            if !ids.insert(id) {
                return Err(ContextParamsWireError::ListNotCanonical { name: "parents" });
            }
            Ok(GenesisParent {
                config: ParentGovernanceConfig::at_creation(),
                context_id: id.to_owned(),
            })
        })
        .collect()
}

/// The `node_list` member: `null`, or `{"bootstrap":[…],"entries":[…]}`
/// whose URLs keep every rule of spec 09 §9.6.3 "The record", which
/// [`NodeList::new`] checks (spec 05 §5.12.3.5 `node_list` row).
fn decode_node_list(members: &Members) -> WireResult<Option<NodeList>> {
    let value = members.get("node_list");
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .filter(|object| object.len() == 2)
        .ok_or_else(|| {
            invalid(
                "node_list",
                "expected null or an object of bootstrap and entries",
            )
        })?;
    let urls = |list: &str| -> WireResult<Vec<String>> {
        object
            .get(list)
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("node_list", &format!("{list} is an array")))?
            .iter()
            .map(|url| {
                url.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("node_list", &format!("a {list} URL is a string")))
            })
            .collect()
    };
    Ok(Some(NodeList::new(&urls("entries")?, &urls("bootstrap")?)?))
}

fn decode_template(members: &Members) -> WireResult<Option<TemplateId>> {
    let value = members.get("template_id");
    if value.is_null() {
        return Ok(None);
    }
    let text = value
        .as_str()
        .ok_or_else(|| invalid("template_id", "expected a string or null"))?;
    TEMPLATES
        .into_iter()
        .find(|t| template_wire_name(*t) == text)
        .map(Some)
        .ok_or_else(|| invalid("template_id", &format!("{text:?} names no template")))
}

fn decode_members(members: &Members) -> WireResult<ContextParams> {
    check_nested_lists(members)?;
    let consequence_rules = members.array("consequence_rules")?;
    if !consequence_rules.is_empty() {
        return Err(invalid(
            "consequence_rules",
            "a context's genesis parameters hold no consequence rule",
        ));
    }
    let ceiling = decode_ceiling("ceiling", members.get("ceiling"))?;
    let roles = decode_roles(members)?;
    let epoch_retention = members.integer("epoch_retention", 1, u64::from(u32::MAX))?;
    let ttl = members
        .optional_integer("ttl", 0, jcs::I_JSON_SAFE_MAX_INTEGER)?
        .map(Duration::from_secs);
    let max_chain_depth = members
        .optional_integer("max_chain_depth", 1, u64::from(u8::MAX))?
        .map(|n| u8::try_from(n).map_err(|_| invalid("max_chain_depth", "above 255")))
        .transpose()?;
    let max_nesting_depth = optional_u32(members, "max_nesting_depth")?;
    let session_cap = optional_u32(members, "session_cap")?;
    let extensions: Vec<String> = members.sorted("extensions")?;
    let capability_requirements: Vec<crate::trust::CapabilityRequirement> =
        members.sorted("capability_requirements")?;
    Ok(ContextParams {
        mode: members.exact("mode")?,
        ceiling,
        ceiling_policy: members.exact("ceiling_policy")?,
        promotion_policy: members.exact("promotion_policy")?,
        roles,
        outlets: decode_outlets(members)?,
        ttl,
        memory_scope: members.exact("memory_scope")?,
        governance: decode_governance(members)?,
        template_id: decode_template(members)?,
        economic_policy: members.exact("economic_policy")?,
        metadata_visibility: members.exact("metadata_visibility")?,
        projection_policy: members.exact("projection_policy")?,
        max_chain_depth,
        max_nesting_depth,
        session_cap,
        counterparty_policy: members.exact("counterparty_policy")?,
        participation_requirements: members.sorted("participation_requirements")?,
        capability_requirements: crate::trust::CapabilityRequirements::try_from(
            capability_requirements,
        )
        .map_err(|e| invalid("capability_requirements", &e.to_string()))?,
        min_protocol_version: members.exact("min_protocol_version")?,
        consequence_rules: Vec::new(),
        allow_automatic_access_revocation: members.exact("allow_automatic_access_revocation")?,
        stream_window_default: members.u32("stream_window_default")?,
        stream_credit_stall_secs: members.u32("stream_credit_stall_secs")?,
        stream_cancel_ack_secs: members.u32("stream_cancel_ack_secs")?,
        stream_ucan_recheck_secs: members.u32("stream_ucan_recheck_secs")?,
        max_concurrent_inbound_streams_per_invoker: members
            .u32("max_concurrent_inbound_streams_per_invoker")?,
        max_concurrent_inbound_streams_per_origin_invoker: members
            .u32("max_concurrent_inbound_streams_per_origin_invoker")?,
        max_concurrent_inbound_streams_per_outlet: members
            .u32("max_concurrent_inbound_streams_per_outlet")?,
        pseudonym_rotation: members.exact("pseudonym_rotation")?,
        outlet_registration_policy: members.exact("outlet_registration_policy")?,
        node_list: decode_node_list(members)?,
        extensions,
        stream_seal_idle_secs: members.u32("stream_seal_idle_secs")?,
        stream_max_duration_secs: members.u32("stream_max_duration_secs")?,
        epoch_retention: u32::try_from(epoch_retention)
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or_else(|| invalid("epoch_retention", "expected an integer from 1 to 2^32 − 1"))?,
        context_metadata_key: members.exact("context_metadata_key")?,
        predecessor_root: members.exact("predecessor_root")?,
        parents: decode_parents(members)?,
    })
}

/// The `governance` member, refused when a `Threshold` policy breaks the
/// signer and threshold counts that context creation applies
/// ([`check_threshold_counts`]).
fn decode_governance(members: &Members) -> WireResult<GovernanceModelConfig> {
    let governance: GovernanceModelConfig = members.exact("governance")?;
    if let GovernanceModelConfig::Threshold {
        signers, threshold, ..
    } = &governance
    {
        check_threshold_counts(signers.len(), *threshold).map_err(|_| {
            ContextParamsWireError::ThresholdOutOfRange {
                signers: signers.len(),
                threshold: *threshold,
            }
        })?;
    }
    Ok(governance)
}

fn optional_u32(members: &Members, name: &'static str) -> WireResult<Option<u32>> {
    members
        .optional_integer(name, 1, u64::from(u32::MAX))?
        .map(|n| u32::try_from(n).map_err(|_| invalid(name, "above 2^32 − 1")))
        .transpose()
}

/// Refuses `c` when it nests arrays and objects deeper than
/// [`MAX_CONTEXT_PARAMS_DEPTH`], by a scan of its bytes that skips JSON
/// strings and runs before any parse.
fn check_depth(c: &[u8]) -> WireResult<()> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in c {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_CONTEXT_PARAMS_DEPTH {
                    return Err(ContextParamsWireError::TooDeep);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Parses `c` as one JSON value, refusing an object that names a member
/// twice; `serde_json::Value` alone keeps the last value of a repeat.
fn parse_without_repeats(c: &[u8]) -> WireResult<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(c);
    let value = NoRepeats
        .deserialize(&mut deserializer)
        .map_err(|e| repeated_or_not_json(&e))?;
    deserializer
        .end()
        .map_err(|e| ContextParamsWireError::NotJson {
            detail: e.to_string(),
        })?;
    Ok(value)
}

const REPEAT_MARK: &str = "scp-repeated-member:";

fn repeated_or_not_json(error: &serde_json::Error) -> ContextParamsWireError {
    let text = error.to_string();
    // serde_json appends " at line L column C"; the name is before it.
    text.strip_prefix(REPEAT_MARK).map_or_else(
        || ContextParamsWireError::NotJson {
            detail: text.clone(),
        },
        |rest| ContextParamsWireError::RepeatedMember {
            name: rest
                .rsplit_once(" at line ")
                .map_or(rest, |(name, _)| name)
                .to_owned(),
        },
    )
}

/// A seed that builds a [`Value`] and fails on a repeated object member.
#[derive(Clone, Copy)]
struct NoRepeats;

impl<'de> DeserializeSeed<'de> for NoRepeats {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for NoRepeats {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut elements = Vec::new();
        while let Some(element) = seq.next_element_seed(self)? {
            elements.push(element);
        }
        Ok(Value::Array(elements))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if members.contains_key(&key) {
                return Err(serde::de::Error::custom(format!("{REPEAT_MARK}{key}")));
            }
            let value = map.next_value_seed(self)?;
            members.insert(key, value);
        }
        Ok(Value::Object(members))
    }
}

#[cfg(test)]
mod tests;
