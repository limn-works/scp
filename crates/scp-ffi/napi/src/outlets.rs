//! napi-rs bridge for outlet operations.
//!
//! Exposes outlet registration, invocation, and verification:
//!
//! - `outlet_register` — Register an outlet in a context.
//! - `outlet_invoke` — Invoke an outlet within a context.
//! - `outlet_verify` — Verify an outlet against its test vectors.
//!
//! See ADR-022 in `.docs/adrs/phase-4.md`.

use napi_derive::napi;
use scp_clock::Clock;
use scp_ffi_common::error_codes as codes;
use scp_ffi_common::outlet_terms::RegistrationChange;
use scp_ffi_common::validate::{validate_did, validate_outlet_id, validate_ucan_token};

use crate::context::NapiContextHandle;
use crate::error::ScpNapiError;

/// Builds the refusal an outlet entry point reports under `code`: the message
/// the pre-authorization gate composed, unchanged.
fn outlet_refusal(code: &'static str) -> impl Fn(String) -> ScpNapiError + Copy {
    move |message| ScpNapiError::Outlet {
        message,
        code: code.to_owned(),
    }
}

/// Validates a UCAN token for outlet invocation authorization.
///
/// Performs the full 11-step ADR-016 validation pipeline.
///
/// ADR-016 step 8 compares the token's grants against the context's capability
/// ceiling, and step 4 anchors the chain on the context creator. Both come from
/// `role_state`.
///
/// Step 9 of that pipeline records the token's nonce, so this writes the
/// context's nonce entries to durable storage before returning — a nonce
/// accepted here is still refused after the bridge instance is rebuilt.
///
/// # Errors
///
/// Returns `ScpNapiError::Permission` when the pipeline rejects the token, and
/// `ScpNapiError::Context` when the pipeline accepted the token but the nonce
/// record did not reach durable storage. A rejected token keeps its own error:
/// the caller is already denied, so a durability failure on that path grants
/// nothing.
pub(crate) fn validate_ucan_for_outlet(
    bi: &crate::runtime::NapiBridgeInstance,
    context_id: &str,
    outlet_id: &str,
    identity_did: &str,
    ucan_token: &str,
    proof_resolver: &scp_ffi_common::BridgeProofResolver,
    role_state: &scp_core::context::roles::ContextRoleState,
) -> Result<(), ScpNapiError> {
    let (validated, recorded) = validate_ucan_for_outlet_in_memory(
        bi,
        context_id,
        outlet_id,
        identity_did,
        ucan_token,
        proof_resolver,
        role_state,
    );
    let persisted = crate::runtime::persist_ucan_nonces_blocking(bi, context_id, recorded);
    validated?;
    persisted
}

/// Runs the outlet-invocation UCAN pipeline against the in-memory per-context
/// state, leaving durability to [`validate_ucan_for_outlet`]. Returns the
/// pipeline's result with the [`scp_ffi_common::NonceRecorded`] its nonce
/// adapter reported, which is `None` when the run recorded no nonce.
fn validate_ucan_for_outlet_in_memory(
    bi: &crate::runtime::NapiBridgeInstance,
    context_id: &str,
    outlet_id: &str,
    identity_did: &str,
    ucan_token: &str,
    proof_resolver: &scp_ffi_common::BridgeProofResolver,
    role_state: &scp_core::context::roles::ContextRoleState,
) -> (
    Result<(), ScpNapiError>,
    Option<scp_ffi_common::NonceRecorded>,
) {
    let ceiling_strings = role_state.ceiling().to_ucan_string_set();

    let mut recorded = None;
    let validated = crate::runtime::with_context(bi, context_id, |rt| {
        // SCP-OUT-014: select the split capability stem from the outlet's
        // registered kind — `outlet_query:{id}` for Query outlets,
        // `outlet_call:{id}` for Action outlets.
        let outlet_kind_for_ucan = rt
            .outlet_registry
            .get(outlet_id)
            .map(|r| r.kind)
            .ok_or_else(|| ScpNapiError::Permission {
                message: format!("outlet '{outlet_id}' not registered in context '{context_id}'"),
                code: codes::PERM_3001.to_owned(),
            })?;

        let production_resolver = crate::runtime::did_resolver(bi);
        let did_resolver = scp_ffi_common::DispatchDidResolver::new(
            production_resolver.map(std::convert::AsRef::as_ref),
        );
        let revocation_checker = scp_ffi_common::BridgeRevocationChecker {
            revocation_list: &rt.core.revocation_list,
        };
        let mut nonce_adapter =
            scp_ffi_common::BridgeNonceTracker::new(&mut rt.core.nonce_tracker, &mut recorded);

        let mut ctx = scp_core::crypto::ucan::validate::ValidationContext {
            did_resolver: &did_resolver,
            nonce_tracker: &mut nonce_adapter,
            revocation_checker: &revocation_checker,
            proof_resolver,
            ceiling: &ceiling_strings,
            context_creator_did: &role_state.creator_did,
            presenting_agent_did: identity_did,
            clock_skew_tolerance_secs:
                scp_core::crypto::ucan::validate::DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            // §5.4.5 HIGH-3 — outlet-invocation site resolves effective caveats
            // from each token's `nb` field so §7.3.8 Step 7b (per-edge narrow)
            // and Step 11b (time-box) run over the proof chain's VALIDATED-
            // NARROWED caveat set.
            caveat_resolver: &scp_core::crypto::ucan::validate::TokenNbCaveatResolver,
        };

        scp_core::context::outlets::validate_outlet_invocation_ucan(
            ucan_token,
            context_id,
            outlet_id,
            outlet_kind_for_ucan,
            &mut ctx,
        )
        .map_err(|e| ScpNapiError::Permission {
            message: format!("UCAN authorization failed for outlet '{outlet_id}': {e}"),
            code: codes::PERM_3001.to_owned(),
        })
    });
    (validated, recorded)
}

// ---------------------------------------------------------------------------
// NapiOutletKind — outlet semantic class (Query vs Action) — §5.4.2
// ---------------------------------------------------------------------------

/// Outlet semantic class (§5.4.2).
///
/// Crosses the NAPI boundary as the variant name `"Query"` / `"Action"`, the
/// one string form of `OutletKind` spec 05 §5.4.1 states. Surfaced to
/// TypeScript as `OutletKind`.
///
/// - `Query` — read-only, idempotent. UCAN stem `outlet_query:{id}`.
/// - `Action` — may mutate state. UCAN stem `outlet_call:{id}`. §5.4.2
///   fail-safe default.
#[napi(string_enum, js_name = "OutletKind")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NapiOutletKind {
    /// Read-only, idempotent. UCAN stem `outlet_query:{id}`.
    Query,
    /// May mutate state. UCAN stem `outlet_call:{id}`. §5.4.2 fail-safe default.
    Action,
}

impl From<NapiOutletKind> for scp_core::context::outlets::OutletKind {
    fn from(k: NapiOutletKind) -> Self {
        match k {
            NapiOutletKind::Query => Self::Query,
            NapiOutletKind::Action => Self::Action,
        }
    }
}

/// One area of context content an outlet's executor reads (spec 05 §5.4.1
/// `ContextReadAreas`).
///
/// It is the enum the `UniFFI` bridge carries. It crosses the NAPI boundary as `"messages"`, `"event_log"`, `"membership"` or
/// `"outlet_registry"`; surfaced to TypeScript as `OutletReadArea`.
#[napi(string_enum = "snake_case", js_name = "OutletReadArea")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NapiOutletReadArea {
    /// The context's messages (`0x01`).
    Messages,
    /// The context's event log (`0x02`).
    EventLog,
    /// The context's membership and roles (`0x04`).
    Membership,
    /// The context's outlet registry (`0x08`).
    OutletRegistry,
}

impl From<NapiOutletReadArea> for scp_core::context::outlets::ContextReadAreas {
    fn from(area: NapiOutletReadArea) -> Self {
        match area {
            NapiOutletReadArea::Messages => Self::MESSAGES,
            NapiOutletReadArea::EventLog => Self::EVENT_LOG,
            NapiOutletReadArea::Membership => Self::MEMBERSHIP,
            NapiOutletReadArea::OutletRegistry => Self::OUTLET_REGISTRY,
        }
    }
}

// ---------------------------------------------------------------------------
// NapiOutletDefinition — outlet definition for registration
// ---------------------------------------------------------------------------

/// Outlet definition for registration in a context.
///
/// See ADR-010 (Outlet Registry) and spec §5.4.1 (Outlets).
#[napi(object)]
pub struct NapiOutletDefinition {
    /// Human-readable outlet name.
    pub name: String,
    /// Outlet description.
    pub description: String,
    /// Outlet semantic class (Query vs Action — §5.4.2). Selects the UCAN
    /// capability stem required to invoke the outlet. Surfaced as a required
    /// field on the TypeScript SDK's `OutletDefinition`.
    pub kind: NapiOutletKind,
    /// The areas of context content the outlet's executor reads (§5.4.1
    /// `reads_context`). Empty: the executor reads none.
    pub reads_context: Vec<NapiOutletReadArea>,
    /// §5.3.1 capability names the executor exercises through the invoker's
    /// handle, in any order with no repeats; the bridge sorts them into the
    /// §5.4.1 order.
    pub declared_capabilities: Vec<String>,
    /// JSON Schema for outlet input (as a JSON string).
    pub input_schema_json: String,
    /// JSON Schema for outlet output (as a JSON string).
    pub output_schema_json: String,
    /// JSON Schema of a streaming outlet's terminal aggregate (as a JSON
    /// string), absent for an outlet that declares none (§5.4.5).
    pub aggregate_schema_json: Option<String>,
    /// DID of the outlet operator (responsible party).
    pub operator_did: String,
    /// Test vectors for integrity verification (serialized as JSON string).
    pub test_vectors_json: Option<String>,
    /// SHA-256 hash of the outlet's implementation artifact (32 bytes).
    pub implementation_hash: Vec<u8>,
    /// Optional per-invocation cost metadata (spec §5.4.1).
    pub cost: Option<NapiOutletCost>,
    /// The wire-time message catalog, in the operator's order (§5.4.1).
    pub message_catalog: Vec<NapiOutletMessageTemplate>,
}

/// One entry of an outlet's wire-time message catalog (spec 05 §5.4.1,
/// §5.4.4).
#[napi(object)]
pub struct NapiOutletMessageTemplate {
    /// The catalog key, matching the §5.4.1 key grammar.
    pub key: String,
    /// The template text, at most 1,024 UTF-8 bytes.
    pub template: String,
}

/// Per-invocation cost metadata for an outlet (spec §5.4.1).
#[napi(object)]
pub struct NapiOutletCost {
    /// Cost per invocation in the smallest currency unit.
    ///
    /// Crosses the napi boundary as a JS `bigint` (`BigInt`) so a full `u64`
    /// round-trips exactly — a JS `number` narrows through `i64` and loses
    /// precision above 2^53 (ADR-060 native-integer money surface).
    pub amount: napi::bindgen_prelude::BigInt,
    /// ISO 4217 or protocol-defined currency code: 3 or 4 printable ASCII
    /// characters (spec 19 §19.15.1).
    pub currency: String,
    /// DID of the payment recipient. May differ from `operator_did`.
    pub payee: String,
    /// Optional pricing formula identifier for dynamic pricing (§19.4).
    pub cost_formula: Option<String>,
}

// ---------------------------------------------------------------------------
// NapiOutletVerificationResult — result of outlet verification
// ---------------------------------------------------------------------------

/// Result of verifying an outlet against its registered test vectors.
#[napi(object)]
pub struct NapiOutletVerificationResult {
    /// The verified outlet's ID.
    pub outlet_id: String,
    /// `true` if all test vectors passed.
    pub passed: bool,
    /// Failure messages for vectors that did not pass. Empty on success.
    pub failures: Vec<String>,
}

// ---------------------------------------------------------------------------
// Outlet definition conversion
// ---------------------------------------------------------------------------

/// The refusal of an outlet definition, with the code
/// `scp_ffi_common::outlet_terms` assigned.
fn outlet_input_error(e: scp_ffi_common::outlet_terms::OutletInputError) -> napi::Error {
    napi::Error::from(ScpNapiError::Validation {
        message: e.message,
        code: e.code.to_owned(),
    })
}

/// The registration terms `definition` defines, registered now, through the
/// conversion all three bridges share.
fn outlet_definition_terms(
    definition: NapiOutletDefinition,
) -> napi::Result<scp_core::context::outlets::OutletRegistrationTerms> {
    use scp_ffi_common::outlet_terms::{
        OutletCostInput, OutletSchemaInput, OutletTermsInput, outlet_terms, schema_from_json_text,
        test_vectors_from_json_text,
    };
    let NapiOutletDefinition {
        name,
        description,
        kind,
        reads_context,
        declared_capabilities,
        input_schema_json,
        output_schema_json,
        aggregate_schema_json,
        operator_did,
        test_vectors_json,
        implementation_hash,
        cost,
        message_catalog,
    } = definition;
    let cost = cost
        .map(|cost| -> napi::Result<OutletCostInput> {
            // ADR-060: the JS `bigint` marshals to an exact `u64` through the
            // shared economy helper, so values above 2^53 survive intact.
            Ok(OutletCostInput {
                amount: crate::economy::amount_u64_from_bigint(&cost.amount, "cost.amount")?,
                currency: cost.currency,
                payee: cost.payee,
                cost_formula: cost.cost_formula,
            })
        })
        .transpose()?;
    let input = OutletTermsInput {
        name,
        description,
        kind: kind.into(),
        reads_context: reads_context.into_iter().fold(
            scp_core::context::outlets::ContextReadAreas::NONE,
            |areas, area| areas.union(area.into()),
        ),
        declared_capabilities,
        input_schema: schema_from_json_text(OutletSchemaInput::Input, &input_schema_json)
            .map_err(outlet_input_error)?,
        output_schema: schema_from_json_text(OutletSchemaInput::Output, &output_schema_json)
            .map_err(outlet_input_error)?,
        aggregate_schema: aggregate_schema_json
            .map(|text| schema_from_json_text(OutletSchemaInput::Aggregate, &text))
            .transpose()
            .map_err(outlet_input_error)?,
        implementation_hash,
        test_vectors: test_vectors_from_json_text(test_vectors_json.as_deref())
            .map_err(outlet_input_error)?,
        operator_did,
        cost,
        message_catalog: message_catalog
            .into_iter()
            .map(|entry| (entry.key, entry.template))
            .collect(),
    };
    outlet_terms(input, scp_clock::Clock::now_secs(&scp_clock::SystemClock))
        .map_err(outlet_input_error)
}

// ---------------------------------------------------------------------------
// Bridge functions
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::outlet_register`](crate::scp::Scp::outlet_register)
/// and [`Scp::outlet_update`](crate::scp::Scp::outlet_update), named by
/// `change`.
///
/// An outlet enters or changes in the registry only through an outlet Commit
/// whose operator signature verifies (`05-contexts.md` §5.4 "Registration and
/// its policy"). No code builds that Commit or verifies that signature yet
/// (SCP-342), so this converts and validates the definition, runs the
/// lifecycle gate and the registrant's capability check, and then refuses
/// with `SCP-OUTLET-6036`, looking up no name, installing nothing and building
/// no UCAN state. An update validates exactly what a registration validates.
pub(crate) async fn outlet_register_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    definition: NapiOutletDefinition,
    change: RegistrationChange,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);

    let context_id = handle.context_id();
    let core_registration = outlet_definition_terms(definition)?;

    // The pure input checks above refuse a malformed definition before the
    // lifecycle gate. The supervisor actor answers the lifecycle question,
    // never the handle's cached string — see
    // `crate::runtime::active_role_state_before_authz`.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &context_id,
        change.verb(),
        outlet_refusal(change.gate_code()),
    )
    .await
    .map_err(napi::Error::from)?;

    // The registrant's `outlet:register` capability and every check that
    // reads the definition alone, with the code registration reports for
    // each. The registrant is the context creator: this entry point receives
    // no caller identity.
    core_registration
        .validate_registration(&role_state, &role_state.creator_did)
        .map_err(|e| ScpNapiError::Outlet {
            message: format!("outlet registration failed: {e}"),
            code: codes::OUTLET_6001.to_owned(),
        })?;

    // Stub — see SCP-342
    Err(ScpNapiError::Outlet {
        message: change.unavailable(&context_id),
        code: codes::OUTLET_6036.to_owned(),
    }
    .into())
}

/// Per-bridge-instance implementation of [`Scp::outlet_deregister`](crate::scp::Scp::outlet_deregister).
///
/// A deregistration is an outlet Commit too (`05-contexts.md` §5.4
/// "Registration and its policy"), and no code builds one yet (SCP-342), so
/// this validates `outlet_id`, runs the lifecycle gate, and then refuses with
/// `SCP-OUTLET-6036`, looking up nothing and removing nothing.
///
/// # Errors
///
/// `SCP-PERM-3030` for a handle from another instance, `SCP-VALID-*` for a
/// malformed `outlet_id`, `SCP-OUTLET-6015` when the supervisor does not
/// report the context `Active`, and otherwise `SCP-OUTLET-6036`.
pub(crate) async fn outlet_deregister_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    let change = RegistrationChange::Deregister;
    validate_outlet_id(&outlet_id).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let context_id = handle.context_id();
    crate::runtime::require_active_context_before_authz(
        bi,
        &context_id,
        change.verb(),
        outlet_refusal(change.gate_code()),
    )
    .await
    .map_err(napi::Error::from)?;
    // Stub — see SCP-342
    Err(ScpNapiError::Outlet {
        message: change.unavailable(&context_id),
        code: codes::OUTLET_6036.to_owned(),
    }
    .into())
}

/// Test harness only: installs terms no operator signature covers.
///
/// Converts `definition` as [`outlet_register_on`] does and installs the terms
/// in the context's bridge-local registry through the test-harness
/// `register_outlet`, with the context creator as registrant, so a test can
/// invoke an outlet while `outlet_register_on` refuses. Every caller is a
/// `testing` test, so a production-config test build compiles it out.
#[cfg(all(test, feature = "testing"))]
pub(crate) async fn outlet_register_for_test_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    definition: NapiOutletDefinition,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id();
    let core_registration = outlet_definition_terms(definition)?;
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &context_id,
        "register outlet in context",
        outlet_refusal(codes::OUTLET_6003),
    )
    .await
    .map_err(napi::Error::from)?;
    crate::runtime::ensure_registered(bi, handle)?;
    let creator_did = role_state.creator_did.clone();
    let registered_id = crate::runtime::with_context(bi, &context_id, |rt| {
        let (registered_id, _event) = scp_core::context::outlets::register_outlet(
            &mut rt.outlet_registry,
            &role_state,
            core_registration,
            &creator_did,
        )
        .map_err(|e| ScpNapiError::Outlet {
            message: format!("outlet registration failed: {e}"),
            code: codes::OUTLET_6001.to_owned(),
        })?;
        Ok(registered_id)
    })
    .map_err(napi::Error::from)?;
    Ok(registered_id)
}

/// Per-bridge-instance implementation of [`Scp::outlet_invoke`](crate::scp::Scp::outlet_invoke).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn outlet_invoke_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
    input_json: String,
    identity_did: String,
    ucan_token: String,
    proof_tokens: Option<Vec<String>>,
    spending_ucan_jwt: Option<String>,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_outlet_id(&outlet_id).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&identity_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_ucan_token(&ucan_token).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    if let Some(jwt) = spending_ucan_jwt.as_deref() {
        validate_ucan_token(jwt).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    }

    // The supervisor actor answers the lifecycle question, never the
    // handle's cached string — see `crate::runtime::active_role_state_before_authz`.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "invoke outlet in context",
        outlet_refusal(codes::OUTLET_6005),
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();
    crate::runtime::ensure_registered(bi, handle)?;

    // UCAN authorization (full 11-step ADR-016 pipeline). Bridge-owned
    // because the proof resolver, revocation list, and nonce tracker
    // live in the bridge UCAN registry, not in the runtime.
    let proof_resolver = crate::ucan::build_proof_resolver_from_tokens(proof_tokens.as_deref())
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Permission {
                message: format!("failed to build proof resolver: {e}"),
                code: codes::PERM_3001.to_owned(),
            })
        })?;
    validate_ucan_for_outlet(
        bi,
        &context_id,
        &outlet_id,
        &identity_did,
        &ucan_token,
        &proof_resolver,
        &role_state,
    )
    .map_err(napi::Error::from)?;

    // Parse the optional spending UCAN JWT (§19.5 AND-composition).
    // Mirrors `context_send`. An invalid JWT surfaces as
    // `SCP-ECON-12061` before the manager call.
    let spending_ucan_token = spending_ucan_jwt
        .as_deref()
        .map(scp_core::crypto::ucan::validate::parse_ucan)
        .transpose()
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Context {
                message: format!("invalid spending UCAN: {e}"),
                code: codes::ECON_12061.to_owned(),
            })
        })?;

    // §7.3.8 value-caveat resolution. The invocation caveats live in the `nb`
    // of the VALIDATED INVOCATION UCAN (`ucan_token`, the token granting the
    // `outlet_call:*` / `outlet_query:*` capability) — NOT the spending UCAN,
    // which is a SEPARATE economy token (§19.5). `narrow()` folds every parent's
    // value-caveats into the leaf, so the leaf's `nb` IS the effective,
    // validated-narrowed caveat set. Parsed from the same token string
    // `validate_ucan_for_outlet` validated above; `ucan_cid` (present iff
    // caveats are) keys the owned Class-S counters to this invocation
    // delegation's revocation CID.
    let invocation_ucan_token =
        scp_core::crypto::ucan::validate::parse_ucan(&ucan_token).map_err(|e| {
            napi::Error::from(ScpNapiError::Permission {
                message: format!("invalid invocation UCAN for outlet '{outlet_id}': {e}"),
                code: codes::PERM_3001.to_owned(),
            })
        })?;
    // Mint the caveats and their counter key TOGETHER, from the ONE validated
    // invocation token, into a single `InvocationCaveatBinding` — the `ucan_cid`
    // is computed only inside `.map` over the resolved caveats, so the runtime
    // receives "caveats present ⟹ cid present" by construction (§7.3.8
    // fail-closed coupling), not as a bridge-side convention.
    let caveat_binding = {
        use scp_core::crypto::ucan::validate::CaveatResolver as _;
        scp_core::crypto::ucan::validate::TokenNbCaveatResolver
            .resolve_caveats(&invocation_ucan_token)
            .map(
                |caveats| scp_core::context::outlets::InvocationCaveatBinding {
                    caveats,
                    ucan_cid: scp_core::crypto::ucan::revoke::compute_revocation_cid(
                        &invocation_ucan_token.encoded,
                    ),
                },
            )
    };

    // Snapshot the bridge-owned outlet registry and (optionally) the
    // registered handler closure BEFORE entering the runtime call. The
    // runtime requires `&OutletRegistry`; cloning the registry once is
    // cheap and avoids holding the bridge UCAN-state DashMap shard
    // lock across the runtime's three-phase lock split.
    let context_id_for_executor = context_id.clone();
    let outlet_id_for_executor = outlet_id.clone();
    let identity_for_executor = identity_did.clone();
    let (registry, handler) = crate::runtime::with_context(bi, &context_id, |rt| {
        Ok((
            rt.outlet_registry.clone(),
            rt.outlet_handlers.get(&outlet_id).cloned(),
        ))
    })
    .map_err(napi::Error::from)?;

    // Build the executor closure. Phase 2 of `invoke_outlet_with_economy`
    // runs WITHOUT holding the `contexts` mutex; the runtime calls the
    // executor exactly once with the validated input value.
    let executor = move |input: serde_json::Value| {
        let handler = handler.clone();
        let input_for_echo = input.clone();
        async move {
            handler.map_or_else(
                || {
                    Ok(serde_json::json!({
                        "outlet": outlet_id_for_executor,
                        "context": context_id_for_executor,
                        "status": "validated",
                        "input_valid": true,
                        "invoker_did": identity_for_executor,
                        "validated_input": input_for_echo,
                    }))
                },
                |h| {
                    h(input).map_err(|e| {
                        format!("outlet handler for '{outlet_id_for_executor}' failed: {e}")
                    })
                },
            )
        }
    };

    // Parse input JSON once (the runtime expects `serde_json::Value`).
    let input_value: serde_json::Value = serde_json::from_str(&input_json).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("invalid input JSON: {e}"),
            code: codes::OUTLET_6002.to_owned(),
        })
    })?;

    let supervisor = crate::runtime::supervisor(bi)?;
    let invoker_did_typed: scp_did::DID = identity_did.into();
    let outlet_id_typed = scp_core::context::outlets::OutletId::from(outlet_id.as_str());
    let outcome = supervisor
        .invoke_outlet_with_economy(
            &context_id,
            &registry,
            &outlet_id_typed,
            input_value,
            &invoker_did_typed,
            spending_ucan_token.as_ref(),
            caveat_binding,
            None,
            executor,
        )
        .await
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // The runtime built the canonical `OutletInvokedEvent`; the
    // transport / event-log layer is the one responsible for signing
    // and appending it. Pull the JSON output back out for the JS
    // caller.
    serde_json::to_string(&outcome.output).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("failed to serialize outlet output: {e}"),
            code: codes::OUTLET_6006.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::outlet_verify`](crate::scp::Scp::outlet_verify).
///
/// Refuses every verification: a verdict needs an executor that invokes the
/// outlet with each test vector's input, and this bridge holds none (SCP-026).
///
/// # Errors
///
/// `SCP-PERM-3030` for a handle from another instance, `SCP-OUTLET-6007` when
/// the supervisor does not report the context `Active`, `SCP-OUTLET-6002` for
/// an outlet the registry does not hold, and otherwise `SCP-OUTLET-6037`.
pub(crate) async fn outlet_verify_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
) -> napi::Result<NapiOutletVerificationResult> {
    crate::napi_check_handle!(&bi.core, handle);
    // The supervisor actor answers the lifecycle question, never the
    // handle's cached string — see `crate::runtime::require_active_context_before_authz`.
    crate::runtime::require_active_context_before_authz(
        bi,
        &handle.context_id(),
        "verify outlet in context",
        outlet_refusal(codes::OUTLET_6007),
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();
    crate::runtime::ensure_registered(bi, handle)?;

    let registered = crate::runtime::with_context(bi, &context_id, |rt| {
        Ok(rt.outlet_registry.get(&outlet_id).is_some())
    })
    .map_err(napi::Error::from)?;
    if !registered {
        return Err(ScpNapiError::Outlet {
            message: format!(
                "outlet verification failed: outlet '{outlet_id}' not found in context '{context_id}'"
            ),
            code: codes::OUTLET_6002.to_owned(),
        }
        .into());
    }
    // Stub — see SCP-026
    Err(ScpNapiError::Outlet {
        message: format!(
            "outlet verification unavailable: no executor runs the test vectors of outlet '{outlet_id}'"
        ),
        code: codes::OUTLET_6037.to_owned(),
    }
    .into())
}

// ---------------------------------------------------------------------------
// Cross-context outlet invocation
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::outlet_invoke_cross_context`](crate::scp::Scp::outlet_invoke_cross_context).
///
/// The target is named by its context id (spec 06 §6.2 `target_context`),
/// not by a handle: its lifecycle gate asks the target's supervisor actor by
/// that id, and its UCAN state is built from the ceiling of the role state
/// that actor returns.
///
/// # Errors
///
/// `SCP-VALID-*` for a malformed `target_context_id`, `SCP-OUTLET-6011` when
/// the target's actor does not report it `Active`, and the errors of the
/// source gate, the chain-depth check and the UCAN pipeline.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn outlet_invoke_cross_context_on(
    bi: &crate::runtime::NapiBridgeInstance,
    source_handle: &NapiContextHandle,
    target_context_id: String,
    outlet_id: String,
    input_json: String,
    invoker_did: String,
    ucan_token: String,
    chain_depth: u8,
    proof_tokens: Option<Vec<String>>,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, source_handle);
    scp_ffi_common::validate::validate_context_id(&target_context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    // Validate both contexts are active; the target gate also reads the target
    // context's role state for the UCAN pipeline below.
    let target_refusal = |msg: String| ScpNapiError::Outlet {
        message: format!("cannot invoke cross-context outlet: {msg}"),
        code: codes::OUTLET_6011.to_owned(),
    };
    crate::runtime::require_active_context_before_authz(
        bi,
        &source_handle.context_id(),
        "use source context",
        |msg| ScpNapiError::Outlet {
            message: format!("cannot invoke cross-context outlet: {msg}"),
            code: codes::OUTLET_6010.to_owned(),
        },
    )
    .await
    .map_err(napi::Error::from)?;

    let target_role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &target_context_id,
        "use target context",
        target_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    let source_context_id = source_handle.context_id();

    // Validate chain depth (context-configurable, default 8 per ADR-043).
    let max_chain_depth = {
        let supervisor = crate::runtime::supervisor(bi)?;
        let source_max = supervisor
            .context_params(&source_context_id)
            .await
            .and_then(|p| p.max_chain_depth);
        scp_core::provenance::attach::effective_max_chain_depth(source_max)
    };
    if chain_depth > max_chain_depth {
        return Err(ScpNapiError::Outlet {
            message: format!(
                "cross-context chain depth {chain_depth} exceeds maximum {max_chain_depth}"
            ),
            code: codes::OUTLET_6012.to_owned(),
        }
        .into());
    }

    // Ensure target context UCAN state is registered, built from the ceiling
    // of the role state the target's actor returned above.
    let target_ceiling: Vec<String> = target_role_state
        .ceiling()
        .iter()
        .map(|capability| capability.name().into_owned())
        .collect();
    crate::runtime::ensure_registered_id(bi, &target_context_id, &target_ceiling)?;

    // Primary authorization: UCAN token validation via the full 11-step
    // ADR-016 pipeline against the TARGET context's ceiling.
    // See spec §6.2, §8, ADR-016, and issue #319.
    let proof_resolver = crate::ucan::build_proof_resolver_from_tokens(proof_tokens.as_deref())
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Permission {
                message: format!("failed to build proof resolver: {e}"),
                code: codes::PERM_3001.to_owned(),
            })
        })?;
    validate_ucan_for_outlet(
        bi,
        &target_context_id,
        &outlet_id,
        &invoker_did,
        &ucan_token,
        &proof_resolver,
        &target_role_state,
    )
    .map_err(napi::Error::from)?;

    let input_value: serde_json::Value = serde_json::from_str(&input_json).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("invalid input JSON: {e}"),
            code: codes::OUTLET_6002.to_owned(),
        })
    })?;

    let output = crate::runtime::with_context(bi, &target_context_id, |rt| {
        let registration =
            rt.outlet_registry
                .get(&outlet_id)
                .ok_or_else(|| ScpNapiError::Outlet {
                    message: format!(
                        "outlet '{outlet_id}' not found in target context '{target_context_id}'"
                    ),
                    code: codes::OUTLET_6002.to_owned(),
                })?;

        // Validate input against the outlet's input schema.
        scp_core::context::outlets::validate_value_against_schema(
            &input_value,
            &registration.schema.input_schema,
        )
        .map_err(|e| ScpNapiError::Outlet {
            message: format!("input validation failed: {e}"),
            code: codes::OUTLET_6002.to_owned(),
        })?;

        // Dispatch to handler or echo mode.
        let output = if let Some(handler) = rt.outlet_handlers.get(&outlet_id) {
            let handler = handler.clone();
            let out = handler(input_value.clone()).map_err(|e| ScpNapiError::Outlet {
                message: format!("cross-context outlet handler for '{outlet_id}' failed: {e}"),
                code: codes::OUTLET_6002.to_owned(),
            })?;

            scp_core::context::outlets::validate_value_against_schema(
                &out,
                &registration.schema.output_schema,
            )
            .map_err(|msg| ScpNapiError::Outlet {
                message: format!("output validation failed for outlet '{outlet_id}': {msg}"),
                code: codes::OUTLET_6002.to_owned(),
            })?;

            out
        } else {
            serde_json::json!({
                "outlet": outlet_id,
                "source_context": source_context_id,
                "target_context": target_context_id,
                "status": "validated",
                "chain_depth": chain_depth,
                "invoker_did": invoker_did,
                "validated_input": input_value,
            })
        };

        Ok(output)
    })
    .map_err(napi::Error::from)?;

    serde_json::to_string(&output).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("failed to serialize cross-context output: {e}"),
            code: codes::OUTLET_6013.to_owned(),
        })
    })
}

// ---------------------------------------------------------------------------
// Cross-context outlet-invocation saga (§6.2.4, ADR-049 §3a)
// ---------------------------------------------------------------------------

/// The committed terminal of a §6.2.4 cross-context outlet-invocation saga.
///
/// Returned by [`Scp::outlet_invoke_cross_context_saga`](crate::scp::Scp) on a
/// `Committed` terminal. Every NON-committed terminal rejects the Promise with
/// a typed saga error (`SagaAborted` / `SagaNeedsRepair` / `SagaBusy`) instead.
///
/// Carries the supervisor-minted `saga_id` plus — for the committed
/// cross-context invocation — the target's signed receipt and the captured
/// outlet output (spec §6.2.4 "Receipt / response return path"). The `receipt`
/// is the JCS-canonical `CrossContextOutletReceipt` bytes; `output` is the
/// receipt's canonical `output_jcs` bytes (the exact bytes the caller side
/// recorded a hash of). Both are surfaced as JS `Buffer` so a caller can verify
/// the receipt signature and recompute `output_hash` without a re-serialization
/// step.
#[napi(object)]
pub struct NapiSagaResult {
    /// The durable saga identifier (supervisor-minted, never a caller input).
    pub saga_id: String,
    /// The target's signed `CrossContextOutletReceipt` bytes (JCS), or `None`.
    pub receipt: Option<napi::bindgen_prelude::Buffer>,
    /// The captured outlet output bytes (the receipt's canonical `output_jcs`),
    /// or `None`.
    pub output: Option<napi::bindgen_prelude::Buffer>,
}

/// Maps a `SagaError` terminal (the typed §6.2.4 terminal space) onto the
/// bridge's typed saga error variants.
///
/// The decomposition — the `SagaAbortReason::RateLimited → Option<u64>` read,
/// the `None`-never-coerced-to-`0` rule, and the `SCP-SAGA-{code}` formatting —
/// lives ONCE in [`scp_ffi_common::saga_errors::decompose_saga_error`], unit-
/// tested there, so the three bridges cannot drift. This function is the thin
/// per-bridge tail that carries the napi-rs field labels (`message:`); the
/// machine-parseable `(retry_after_ms=…)` / `(saga_id=…)` /
/// `(contended_context=…)` message suffix the TS wrapper reverses is encoded by
/// the `#[error(...)]` Display impl on [`ScpNapiError`], with `retry_after_ms`
/// rendered as a literal `null` when `None` (never `0`):
///
/// - `Aborted` → [`ScpNapiError::SagaAborted`] (`retry_after_ms`, `None` never
///   `0`).
/// - `NeedsRepair` → [`ScpNapiError::SagaNeedsRepair`] (durable repair handle,
///   `SCP-SAGA-13065`).
/// - `Busy` → [`ScpNapiError::SagaBusy`] (`SCP-SAGA-13066`).
pub(crate) fn map_saga_error(err: scp_core::context::supervisor::SagaError) -> ScpNapiError {
    use scp_ffi_common::saga_errors::{SagaErrorKind, decompose_saga_error};
    let parts = decompose_saga_error(err);
    match parts.kind {
        SagaErrorKind::Aborted { retry_after_ms } => ScpNapiError::SagaAborted {
            message: parts.message,
            code: parts.code,
            retry_after_ms,
        },
        SagaErrorKind::NeedsRepair { saga_id } => ScpNapiError::SagaNeedsRepair {
            message: parts.message,
            code: parts.code,
            saga_id,
        },
        SagaErrorKind::Busy { contended_context } => ScpNapiError::SagaBusy {
            message: parts.message,
            code: parts.code,
            contended_context,
        },
    }
}

/// Decodes the §6.2.4 envelope nonce from its canonical 32-char hex form into
/// the 16-byte value, FAIL-CLOSED.
///
/// The nonce is a 16-byte value carried as a hex string — the one canonical
/// wire form (§6.2.4 wire envelope). Any other length is a malformed envelope,
/// NOT a "pad it" situation. Both failure modes surface as a validation error.
pub(crate) fn decode_asserted_nonce(asserted_nonce_hex: &str) -> napi::Result<[u8; 16]> {
    let bytes = hex::decode(asserted_nonce_hex).map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: format!(
                "asserted_nonce_hex is not valid hex: {e} — supply the 16-byte §6.2.4 envelope \
                 nonce as a 32-char lowercase-hex string"
            ),
            code: codes::VALID_7001.to_owned(),
        })
    })?;
    <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| {
        napi::Error::from(ScpNapiError::Validation {
            message: format!(
                "asserted_nonce_hex must decode to exactly 16 bytes (32 hex chars), got {} bytes",
                bytes.len()
            ),
            code: codes::VALID_7001.to_owned(),
        })
    })
}

/// Enforces the §6.2.4 *Caller authentication* binding (normative — §6.2.4 +
/// ADR-049 §3a) BEFORE the saga runs.
///
/// `caller_did` / `caller_context_id` MUST be the channel-authenticated
/// identity of the transport leg, never an envelope-asserted free value. For
/// the co-resident NAPI bridge the "channel-authenticated principal" is an
/// identity THIS bridge instance hosts — one present in its per-instance
/// identity registry (populated only by the identity-creation paths on this
/// instance). Both axes are enforced here:
///
///   (a) `caller_did` is hosted/authenticated by this bridge instance, AND
///   (b) `caller_did` is a member of the named `caller_context_id`.
///
/// A mismatch on either axis ⇒ a typed `Rejected`-flavored `SagaAborted` (the
/// §6.2.4 "mismatch ⇒ Rejected" terminal), carrying the registered caller-axis
/// code `SCP-SAGA-13050`. The supervisor's own gate 1 ALSO checks membership,
/// but membership alone is necessary-not-sufficient (it does not prove the
/// request leg is authenticated AS that member) — so axis (a) is the
/// load-bearing addition this seam contributes. Enforcing here, before the
/// entry point, also means the saga never observes an unauthenticated caller.
pub(crate) async fn enforce_caller_principal_binding(
    bi: &crate::runtime::NapiBridgeInstance,
    supervisor: &std::sync::Arc<scp_core::context::supervisor::Supervisor>,
    caller_context_id: &str,
    caller_did: &str,
) -> napi::Result<()> {
    if !crate::runtime::identity_registry_contains(bi, caller_did) {
        return Err(ScpNapiError::SagaAborted {
            message: format!(
                "caller_did '{caller_did}' is not an identity hosted by this bridge instance — \
                 a cross-context saga's caller MUST be the channel-authenticated principal (an \
                 identity created on this instance), not an envelope-asserted value (§6.2.4 \
                 Caller authentication)"
            ),
            code: codes::SAGA_13050.to_owned(),
            retry_after_ms: None,
        }
        .into());
    }

    if !supervisor.is_member(caller_context_id, caller_did).await {
        return Err(ScpNapiError::SagaAborted {
            message: format!(
                "caller_did '{caller_did}' is hosted by this bridge but is not a member of \
                 caller_context_id '{caller_context_id}' — not authorized to initiate a \
                 cross-context saga over it (§6.2.4 Caller authentication)"
            ),
            code: codes::SAGA_13050.to_owned(),
            retry_after_ms: None,
        }
        .into());
    }
    Ok(())
}

/// Per-bridge-instance implementation of the §6.2.4 cross-context
/// outlet-invocation saga export.
///
/// See [`Scp::outlet_invoke_cross_context_saga`](crate::scp::Scp) for the full
/// contract. The flow is, in order:
///
/// 1. **Validate inputs** (an active source handle and an active target id
///    this instance holds; well-formed ids/dids/outlet-id; the nonce decodes
///    to `[u8; 16]`, fail-closed on a wrong length).
/// 2. **Caller-principal binding (§6.2.4 *Caller authentication*, normative).**
///    `caller_did` MUST be an identity THIS bridge instance hosts AND a member
///    of `caller_context_id`. A mismatch ⇒ a typed `Rejected`-flavored
///    `SagaAborted` BEFORE the saga runs. `nonce` / `timestamp` / `chain_depth`
///    REMAIN caller-supplied freshness fields (the target validates them).
/// 3. **Chokepoint (ADR-056).** Convert the caller/target id STRINGS → `[u8; 32]`
///    via `scp_core::context::state::context_id_to_bytes` (decode-64-hex-else-
///    SHA256). Raw `Sha256` of a 64-hex id would double-hash and miss the actor.
/// 4. **Signing keys.** Resolve each co-resident context's Active Signing Key
///    via the context's `creator_did`.
/// 5. **Executor.** Snapshot the TARGET context's outlet handler and build the
///    `move |input| async {…}` closure the supervisor runs at Commit-B (echo
///    fallback when no handler is registered, matching the synchronous path).
/// 6. Await the producer; map the terminal `SagaError` → typed bridge error,
///    `Committed` → [`NapiSagaResult`].
#[allow(clippy::too_many_arguments)] // Flat §6.2.4 envelope — agent-first named params, no builder.
pub(crate) async fn outlet_invoke_cross_context_saga_on(
    bi: &crate::runtime::NapiBridgeInstance,
    source_handle: &NapiContextHandle,
    target_context_id: String,
    caller_did: String,
    outlet_registration_id: String,
    input_json: String,
    asserted_nonce_hex: String,
    asserted_timestamp_ms: u64,
    asserted_chain_depth: u8,
    ucan_proof_id: Option<String>,
) -> napi::Result<NapiSagaResult> {
    use scp_core::context::supervisor::{CrossContextOutletInvocationRequest, SagaSigners};

    crate::napi_check_handle!(&bi.core, source_handle);

    // Each side's gate also reads the creator that side signs as. The target
    // crosses as an id and its gate reads it on this instance's supervisor, so
    // an id this instance does not hold refuses with the context-class
    // `SCP-OUTLET-6011` the other two bridges raise.
    let caller_refusal = |msg: String| ScpNapiError::Outlet {
        message: format!("cannot start cross-context saga: {msg}"),
        code: codes::OUTLET_6010.to_owned(),
    };
    let target_refusal = |msg: String| ScpNapiError::Context {
        message: format!("cannot start cross-context saga: {msg}"),
        code: codes::OUTLET_6011.to_owned(),
    };
    let caller_creator_did = crate::runtime::active_role_state_before_authz(
        bi,
        &source_handle.context_id(),
        "use caller context",
        caller_refusal,
    )
    .await
    .map_err(napi::Error::from)?
    .creator_did;
    let target_creator_did = crate::runtime::active_role_state_before_authz(
        bi,
        &target_context_id,
        "use target context",
        target_refusal,
    )
    .await
    .map_err(napi::Error::from)?
    .creator_did;

    let caller_context_id = source_handle.context_id();

    scp_ffi_common::validate::validate_context_id(&caller_context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    scp_ffi_common::validate::validate_context_id(&target_context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&caller_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_outlet_id(&outlet_registration_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    let asserted_nonce = decode_asserted_nonce(&asserted_nonce_hex)?;
    let input_value: serde_json::Value = serde_json::from_str(&input_json).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("invalid input JSON: {e}"),
            code: codes::OUTLET_6002.to_owned(),
        })
    })?;

    // Caller-principal binding (§6.2.4 *Caller authentication*) — BEFORE the
    // saga runs, so the supervisor never observes an unauthenticated caller.
    let supervisor = crate::runtime::supervisor(bi)?;
    enforce_caller_principal_binding(bi, supervisor, &caller_context_id, &caller_did).await?;

    // ----- Chokepoint (ADR-056): id STRING → [u8; 32] ------------------------
    //
    // MANDATORY: convert via the canonical cross-crate keying resolver, which
    // decodes a real 64-hex id rather than re-hashing it. The producer does
    // `hex::encode(wire)` for actor lookup, so a raw SHA-256 of a 64-hex id
    // here would double-hash and key the wrong (non-existent) actor slot,
    // surfacing as a spurious ContextNotRegistered abort.
    let caller_context_bytes = scp_core::context::state::context_id_to_bytes(&caller_context_id);
    let target_context_bytes = scp_core::context::state::context_id_to_bytes(&target_context_id);

    // ----- Signing keys: each context's Active Signing Key -------------------
    // Each side signs as the creator its supervisor actor reported to that
    // side's gate above.
    let target_signer = crate::runtime::identity_active_signer(bi, &target_creator_did).await?;
    let caller_signer = crate::runtime::identity_active_signer(bi, &caller_creator_did).await?;

    // ----- Executor: snapshot the TARGET context's outlet handler --------------
    //
    // Snapshot the registered handler closure (an `Arc<dyn Fn>` — cloning is a
    // refcount bump) OUTSIDE the runtime call, then move it into the `FnOnce`
    // executor the supervisor runs supervisor-side at Commit-B (off the actor
    // mailbox). Falls back to a schema-only echo when no handler is registered,
    // matching the synchronous cross-context path. A target context with no
    // FFI-side UCAN/outlet state yet registered (the lazy registry is unpopulated
    // until its first outlet/UCAN call) likewise carries no handler ⇒ echo. The
    // supervisor validates the output against the outlet's registered output
    // schema at Commit-B, so the executor only produces the value.
    let handler = crate::runtime::with_context(bi, &target_context_id, |rt| {
        Ok(rt.outlet_handlers.get(&outlet_registration_id).cloned())
    })
    .unwrap_or(None);
    let outlet_id_for_echo = outlet_registration_id.clone();
    let target_ctx_for_echo = target_context_id.clone();
    let caller_did_for_echo = caller_did.clone();
    let executor = move |value: serde_json::Value| {
        let handler = handler.clone();
        let echo_input = value.clone();
        async move {
            handler.map_or_else(
                || {
                    Ok(serde_json::json!({
                        "outlet": outlet_id_for_echo,
                        "target_context": target_ctx_for_echo,
                        "caller_did": caller_did_for_echo,
                        "status": "validated",
                        "input_valid": true,
                        "validated_input": echo_input,
                    }))
                },
                |h| {
                    h(value).map_err(|e| {
                        format!(
                            "cross-context saga outlet handler for '{outlet_id_for_echo}' failed: {e}"
                        )
                    })
                },
            )
        }
    };

    let request = CrossContextOutletInvocationRequest {
        caller_context_id: caller_context_bytes,
        target_context_id: target_context_bytes,
        caller_did: scp_did::DID(caller_did.clone()),
        outlet_registration_id: outlet_registration_id.clone(),
        ucan_proof_id,
        input: input_value,
        asserted_chain_depth,
        asserted_nonce,
        asserted_timestamp_ms,
    };

    // The producer drives a multi-phase saga; its future is large. Box it so
    // the held state does not bloat this bridge method's own future
    // (`clippy::large_futures`).
    let output = Box::pin(supervisor.start_cross_context_outlet_invocation_saga(
        request,
        SagaSigners {
            target: target_signer,
            caller: caller_signer,
        },
        executor,
    ))
    .await
    .map_err(map_saga_error)?;

    Ok(NapiSagaResult {
        saga_id: output.saga_id.0,
        receipt: output.receipt.map(napi::bindgen_prelude::Buffer::from),
        output: output.output.map(napi::bindgen_prelude::Buffer::from),
    })
}

// ---------------------------------------------------------------------------
// Stateful outlet sessions (spec section 6.2.1)
// ---------------------------------------------------------------------------

/// Converts the JS `bigint` session TTL to an exact `u64` of seconds.
///
/// Spec 06 §6.2.1 sets no bound on a session TTL and core holds it as a
/// `Duration` of seconds, so the whole `u64` range crosses the boundary as a
/// `BigInt`; a JS `number` would lose precision above 2^53. A negative value or
/// one that does not fit losslessly in `u64` refuses with `SCP-VALID-7002`.
pub(crate) fn session_ttl_seconds_from_bigint(
    ttl_seconds: Option<&napi::bindgen_prelude::BigInt>,
) -> napi::Result<Option<u64>> {
    let Some(ttl) = ttl_seconds else {
        return Ok(None);
    };
    let (signed, value, lossless) = ttl.get_u64();
    if signed || !lossless {
        return Err(napi::Error::from(ScpNapiError::Validation {
            message: "ttlSeconds must be a non-negative integer that fits in an unsigned \
                      64-bit integer"
                .to_owned(),
            code: codes::VALID_7002.to_owned(),
        }));
    }
    Ok(Some(value))
}

/// Per-bridge-instance implementation of [`Scp::outlet_session_create`](crate::scp::Scp::outlet_session_create).
pub(crate) async fn outlet_session_create_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
    source_context_id: String,
    ttl_seconds: Option<u64>,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    // The supervisor actor answers the lifecycle question, never the
    // handle's cached string — see `crate::runtime::require_active_context_before_authz`.
    crate::runtime::require_active_context_before_authz(
        bi,
        &handle.context_id(),
        "create session in context",
        outlet_refusal(codes::OUTLET_6014),
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();
    crate::runtime::ensure_registered(bi, handle)?;

    // Read context-configured session cap (ADR-043), falling back to default.
    let cap = {
        let supervisor = crate::runtime::supervisor(bi)?;
        supervisor
            .context_params(&context_id)
            .await
            .and_then(|p| p.session_cap)
            .unwrap_or(scp_core::context::outlets::DEFAULT_SESSION_CAP_PER_CALLER) as usize
    };

    crate::runtime::with_context(bi, &context_id, |rt| {
        // Enforce per-caller session cap (context-configured, ADR-043).
        let current = rt.session_store.count_by_source(&source_context_id);
        if current >= cap {
            return Err(ScpNapiError::Outlet {
                message: format!(
                    "session cap exceeded for caller '{source_context_id}': {current} active (max {cap})"
                ),
                code: codes::OUTLET_6015.to_owned(),
            });
        }

        let session_id = uuid::Uuid::new_v4().to_string();
        let now_ms = scp_clock::SystemClock.now_millis();

        let session = scp_core::context::outlets::OutletSession {
            session_id: session_id.clone(),
            outlet_id,
            source_context: source_context_id,
            state: serde_json::Value::Null,
            created_at: now_ms,
            ttl: ttl_seconds.map(std::time::Duration::from_secs),
            call_count: 0,
        };

        rt.session_store.insert(session);
        Ok(session_id)
    })
    .map_err(napi::Error::from)
}

/// Per-bridge-instance implementation of [`Scp::outlet_session_invoke`](crate::scp::Scp::outlet_session_invoke).
pub(crate) async fn outlet_session_invoke_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    session_id: String,
    input_json: String,
    invoker_did: String,
    ucan_token: String,
    proof_tokens: Option<Vec<String>>,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    // The supervisor actor answers the lifecycle question, never the
    // handle's cached string — see `crate::runtime::active_role_state_before_authz`.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "invoke session in context",
        outlet_refusal(codes::OUTLET_6017),
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();
    crate::runtime::ensure_registered(bi, handle)?;

    // Look up the outlet_id from the session before UCAN validation so we can
    // validate against the correct outlet capability.
    let outlet_id_for_ucan = crate::runtime::with_context(bi, &context_id, |rt| {
        let session = rt
            .session_store
            .get(&session_id)
            .ok_or_else(|| ScpNapiError::Outlet {
                message: format!("session '{session_id}' not found"),
                code: codes::OUTLET_6018.to_owned(),
            })?;
        Ok(session.outlet_id.clone())
    })
    .map_err(napi::Error::from)?;

    // Primary authorization: UCAN token validation via the full 11-step
    // ADR-016 pipeline. See spec §6.2, §8, ADR-016, and issue #319.
    let proof_resolver = crate::ucan::build_proof_resolver_from_tokens(proof_tokens.as_deref())
        .map_err(|e| {
            napi::Error::from(ScpNapiError::Permission {
                message: format!("failed to build proof resolver: {e}"),
                code: codes::PERM_3001.to_owned(),
            })
        })?;
    validate_ucan_for_outlet(
        bi,
        &context_id,
        &outlet_id_for_ucan,
        &invoker_did,
        &ucan_token,
        &proof_resolver,
        &role_state,
    )
    .map_err(napi::Error::from)?;

    let output = crate::runtime::with_context(bi, &context_id, |rt| {
        let session = rt
            .session_store
            .get(&session_id)
            .ok_or_else(|| ScpNapiError::Outlet {
                message: format!("session '{session_id}' not found"),
                code: codes::OUTLET_6018.to_owned(),
            })?;

        // Check expiry.
        let now_ms = scp_clock::SystemClock.now_millis();
        if session.is_expired(now_ms) {
            rt.session_store.remove(&session_id);
            return Err(ScpNapiError::Outlet {
                message: format!("session '{session_id}' has expired"),
                code: codes::OUTLET_6019.to_owned(),
            });
        }

        let outlet_id = session.outlet_id.clone();
        let current_state = session.state.clone();
        let call_count = session.call_count;

        let input_value: serde_json::Value =
            serde_json::from_str(&input_json).map_err(|e| ScpNapiError::Outlet {
                message: format!("invalid input JSON: {e}"),
                code: codes::OUTLET_6002.to_owned(),
            })?;

        // Validate input against outlet's input schema if outlet is registered.
        if let Some(registration) = rt.outlet_registry.get(&outlet_id) {
            scp_core::context::outlets::validate_value_against_schema(
                &input_value,
                &registration.schema.input_schema,
            )
            .map_err(|e| ScpNapiError::Outlet {
                message: format!("input validation failed: {e}"),
                code: codes::OUTLET_6002.to_owned(),
            })?;
        }

        // Execute via handler or echo mode.
        let (new_state, output) = if let Some(handler) = rt.outlet_handlers.get(&outlet_id) {
            let handler = handler.clone();
            let out = handler(input_value).map_err(|e| ScpNapiError::Outlet {
                message: format!("outlet handler for '{outlet_id}' failed: {e}"),
                code: codes::OUTLET_6002.to_owned(),
            })?;
            (current_state, out)
        } else {
            let out = serde_json::json!({
                "outlet": outlet_id,
                "session_id": session_id,
                "status": "validated",
                "call_count": call_count + 1,
                "invoker_did": invoker_did,
                "validated_input": input_value,
            });
            (current_state, out)
        };

        // Update session state and increment call count.
        if let Some(session) = rt.session_store.get_mut(&session_id) {
            session.state = new_state;
            session.call_count = session.call_count.saturating_add(1);
        }

        Ok(output)
    })
    .map_err(napi::Error::from)?;

    serde_json::to_string(&output).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("failed to serialize session invoke output: {e}"),
            code: codes::OUTLET_6020.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::outlet_session_close`](crate::scp::Scp::outlet_session_close).
///
/// Carries no lifecycle gate: this one authorizes nothing and removes one session
/// entry the bridge itself owns, so refusing it in a `Closing` or `Expired`
/// context would keep the entry until `context_close_on` releases the whole
/// `UcanContextState`.
///
/// It never builds registry state. A context with no `UcanContextState` on
/// this bridge instance holds no session, so the call reports
/// `SCP-OUTLET-6021`, and a call after `context_close_on` released the state
/// does not rebuild it.
pub(crate) fn outlet_session_close_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    session_id: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id();

    let removed = crate::runtime::ucan_registry(bi)
        .get_mut(&context_id)
        .is_some_and(|mut rt| rt.session_store.remove(&session_id).is_some());
    if removed {
        Ok(())
    } else {
        Err(ScpNapiError::Outlet {
            message: format!("session '{session_id}' not found"),
            code: codes::OUTLET_6021.to_owned(),
        }
        .into())
    }
}

// ---------------------------------------------------------------------------
// Bidirectional consent protocol (spec §6.2.0.1)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::outlet_interface_expose`](crate::scp::Scp::outlet_interface_expose).
pub(crate) async fn outlet_interface_expose_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
    target_context_id: String,
    rate_limit_json: Option<String>,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    scp_ffi_common::validate::validate_outlet_id(&outlet_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    scp_ffi_common::validate::validate_context_id(&target_context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // The supervisor actor answers the lifecycle question, never the
    // handle's cached string — see `crate::runtime::active_role_state_before_authz`.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "expose outlet interface in context",
        outlet_refusal(codes::OUTLET_6030),
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();
    crate::runtime::ensure_registered(bi, handle)?;

    let rate_limit = match rate_limit_json {
        Some(ref json) => {
            let parsed: scp_core::context::outlets::interface::RateLimit =
                serde_json::from_str(json).map_err(|e| {
                    napi::Error::from(ScpNapiError::Validation {
                        message: format!("invalid rate_limit_json: {e}"),
                        code: codes::VALID_7040.to_owned(),
                    })
                })?;
            Some(parsed)
        }
        None => None,
    };

    // `expose_outlet` checks whether the admin it receives holds `RoleAssign`,
    // and this entry point passes the context creator (`role_state.creator_did`)
    // as that admin: it receives no caller identity, so the check does not ask
    // whether the caller may offer this context's outlet. Roles and the creator
    // come from the supervisor actor, so a role change that strips the
    // creator's `RoleAssign` refuses the next offer.
    let creator_did = role_state.creator_did.clone();

    crate::runtime::with_context(bi, &context_id, |rt| {
        let interface = scp_core::context::outlets::interface::expose_outlet(
            &context_id,
            &outlet_id,
            &target_context_id,
            &role_state,
            &creator_did,
            &rt.outlet_registry,
            rate_limit,
            None,
        )
        .map_err(|e| ScpNapiError::Outlet {
            message: format!("expose_outlet failed: {e}"),
            code: codes::OUTLET_6030.to_owned(),
        })?;

        serde_json::to_string(&interface).map_err(|e| ScpNapiError::Outlet {
            message: format!("failed to serialize OutletInterface: {e}"),
            code: codes::OUTLET_6031.to_owned(),
        })
    })
    .map_err(napi::Error::from)
}

/// Per-bridge-instance implementation of [`Scp::outlet_interface_accept`](crate::scp::Scp::outlet_interface_accept).
pub(crate) async fn outlet_interface_accept_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    interface_json: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id();
    // The supervisor actor answers the lifecycle question, never the handle's
    // cached string — see `crate::runtime::active_role_state_before_authz`.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &context_id,
        "accept outlet interface in context",
        outlet_refusal(codes::OUTLET_6032),
    )
    .await
    .map_err(napi::Error::from)?;
    crate::runtime::ensure_registered(bi, handle)?;

    let mut interface: scp_core::context::outlets::interface::OutletInterface =
        serde_json::from_str(&interface_json).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: format!("invalid interface_json: {e}"),
                code: codes::VALID_7041.to_owned(),
            })
        })?;

    // `accept_outlet_interface` checks whether the admin it receives holds
    // `RoleAssign`, and this entry point passes the context creator
    // (`role_state.creator_did`) as that admin: it receives no caller identity,
    // so the check does not ask whether the caller may bind another context's
    // outlet offer into this context. Roles and the creator come from the
    // supervisor actor.
    scp_core::context::outlets::interface::accept_outlet_interface(
        &context_id,
        &mut interface,
        &role_state,
        &role_state.creator_did,
        None,
    )
    .map_err(|e| ScpNapiError::Outlet {
        message: format!("accept_outlet_interface failed: {e}"),
        code: codes::OUTLET_6032.to_owned(),
    })?;

    serde_json::to_string(&interface)
        .map_err(|e| ScpNapiError::Outlet {
            message: format!("failed to serialize OutletInterface: {e}"),
            code: codes::OUTLET_6033.to_owned(),
        })
        .map_err(napi::Error::from)
}

/// The outlets `handle`'s context holds, read from its actor through
/// `Supervisor::registered_outlets`, in the commit order of their
/// `OutletRegistered` leaves (`05-contexts.md` §5.4 "Registration and its
/// policy").
async fn registered_outlets_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<scp_core::context::outlets::OutletRegistrationTerms>> {
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = std::sync::Arc::clone(crate::runtime::supervisor(bi)?);
    supervisor
        .registered_outlets(&handle.context_id())
        .await
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

impl From<scp_ffi_common::outlet_terms::OutletTermsJsonError> for ScpNapiError {
    /// A registry-read rendering failure, `SCP-OUTLET-6001`.
    fn from(e: scp_ffi_common::outlet_terms::OutletTermsJsonError) -> Self {
        Self::Outlet {
            message: e.message,
            code: e.code.to_owned(),
        }
    }
}

/// The outlets `handle`'s context holds, each as the registry-read JSON of its
/// `OutletRegistrationTerms` (`scp_ffi_common::outlet_terms::outlet_terms_json`).
///
/// # Errors
///
/// `SCP-PERM-3030` for a handle from another instance, `SCP-CTX-2000` when
/// no supervisor is attached, the supervisor's context error (by
/// `classify_context_error`) for a context it does not serve, could not
/// reach, or that is not `Active` (`SCP-CTX-2001`), and `SCP-OUTLET-6001`
/// when a registration does not serialize.
pub(crate) async fn outlet_list_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<String>> {
    registered_outlets_on(bi, handle)
        .await?
        .iter()
        .map(|terms| {
            scp_ffi_common::outlet_terms::outlet_terms_json(terms)
                .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
        })
        .collect()
}

/// The registration terms JSON of outlet `outlet_id` in `handle`'s context.
///
/// # Errors
///
/// `SCP-VALID-*` for a malformed `outlet_id`, the errors of
/// [`outlet_list_on`], and `SCP-OUTLET-6002` for an outlet the context does
/// not hold.
pub(crate) async fn outlet_get_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    outlet_id: String,
) -> napi::Result<String> {
    validate_outlet_id(&outlet_id).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let outlets = registered_outlets_on(bi, handle).await?;
    let terms = outlets
        .iter()
        .find(|terms| terms.outlet_id == outlet_id)
        .ok_or_else(|| {
            napi::Error::from(ScpNapiError::Outlet {
                message: format!(
                    "outlet '{outlet_id}' not found in context '{}'",
                    handle.context_id()
                ),
                code: codes::OUTLET_6002.to_owned(),
            })
        })?;
    scp_ffi_common::outlet_terms::outlet_terms_json(terms)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

/// The cross-context outlet interfaces `handle`'s context holds (`06-*.md`
/// §6.2.0.1), each as the `OutletInterface` JSON that
/// `outlet_interface_expose` and `outlet_interface_accept` return, read from
/// its actor through `Supervisor::outlet_interfaces`.
///
/// # Errors
///
/// `SCP-PERM-3030` for a handle from another instance, `SCP-CTX-2000` when
/// no supervisor is attached, the supervisor's context error for a context it
/// does not serve or could not reach, and `SCP-OUTLET-6012` when an interface
/// does not serialize.
pub(crate) async fn outlet_interface_list_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<String>> {
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = std::sync::Arc::clone(crate::runtime::supervisor(bi)?);
    let interfaces = supervisor
        .outlet_interfaces(&handle.context_id())
        .await
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    interfaces
        .iter()
        .map(|interface| {
            serde_json::to_string(interface).map_err(|e| {
                napi::Error::from(ScpNapiError::Outlet {
                    message: format!("failed to serialize OutletInterface: {e}"),
                    code: codes::OUTLET_6012.to_owned(),
                })
            })
        })
        .collect()
}

/// Per-bridge-instance implementation of [`Scp::outlet_interface_revoke`](crate::scp::Scp::outlet_interface_revoke).
///
/// Carries no lifecycle gate: this one reads no context state and grants
/// nothing. It builds an `InterfaceRevoked` event and hands it back for the
/// caller to distribute.
pub(crate) fn outlet_interface_revoke_on(
    bi: &crate::runtime::NapiBridgeInstance,
    handle: &NapiContextHandle,
    interface_id_hex: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id();

    let interface_id_bytes = hex::decode(&interface_id_hex).map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: format!("invalid interface_id_hex: not valid hex: {e}"),
            code: codes::VALID_7042.to_owned(),
        })
    })?;
    let interface_id: [u8; 32] = scp_ffi_common::validate::expect_fixed_bytes::<32>(
        interface_id_bytes.as_slice(),
        "interface_id_hex",
    )
    .map_err(|msg| {
        napi::Error::from(ScpNapiError::Validation {
            message: format!("{msg} (64 hex chars)"),
            code: codes::VALID_7042.to_owned(),
        })
    })?;

    let now_ms = scp_clock::SystemClock.now_millis();

    let event = scp_core::context::outlets::interface::revoke_outlet_interface(
        interface_id,
        &context_id,
        now_ms,
    );

    serde_json::to_string(&event).map_err(|e| {
        napi::Error::from(ScpNapiError::Outlet {
            message: format!("failed to serialize InterfaceRevoked: {e}"),
            code: codes::OUTLET_6035.to_owned(),
        })
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_ffi_common::error_codes as codes;

    /// `outlet_register_on` on an `Active` context whose supervisor ceiling
    /// holds `outlet:register`, with a valid definition, refuses with
    /// `ScpNapiError::Outlet` `SCP-OUTLET-6036` and installs nothing: an
    /// invocation of the outlet the definition names fails as not registered,
    /// the bridge's registry stays empty, and `outlet_verify_on` refuses that
    /// id with `SCP-OUTLET-6002`. Once the test installer puts the outlet in,
    /// `outlet_verify_on` refuses it with `SCP-OUTLET-6037`, because no
    /// executor runs an outlet's vectors yet (SCP-026).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_register_refuses_with_outlet_6036_and_installs_nothing() {
        use crate::context::NapiContextHandle;

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("ctx-napi-register-refused-{}", uuid::Uuid::new_v4());
        let creator_did = "did:dht:z6MkNapiRegisterRefused";
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &ctx_id,
            creator_did,
            &["messages:write", "outlet:register", "outlet:call:*"],
        )
        .await
        .expect("create supervisor context");
        let handle = NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator_did.to_owned());

        let definition = || NapiOutletDefinition {
            reads_context: Vec::new(),
            declared_capabilities: Vec::new(),
            aggregate_schema_json: None,
            message_catalog: Vec::new(),
            name: "napi-refused-probe".to_owned(),
            description: "probes the registration refusal".to_owned(),
            kind: NapiOutletKind::Action,
            input_schema_json:
                r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}"#
                    .to_owned(),
            output_schema_json: r#"{"type":"object"}"#.to_owned(),
            test_vectors_json: None,
            implementation_hash: vec![0xAB; 32],
            operator_did: creator_did.to_owned(),
            cost: None,
        };
        let outlet_id = scp_ffi_common::outlet_id::generate_outlet_id("napi-refused-probe");

        let err = outlet_register_on(&bi, &handle, definition(), RegistrationChange::Register)
            .await
            .expect_err("registration must refuse while no outlet Commit can be built");
        assert!(
            err.to_string().contains(codes::OUTLET_6036)
                && err.to_string().contains("outlet registration unavailable"),
            "the refusal must be the SCP-OUTLET-6036 outlet error, got: {err}"
        );

        let invoke_err = outlet_invoke_on(
            &bi,
            &handle,
            outlet_id.clone(),
            r#"{"a":"x","b":1}"#.to_owned(),
            creator_did.to_owned(),
            "aaa.bbb.ccc".to_owned(),
            None,
            None,
        )
        .await
        .expect_err("an outlet the refusal did not install cannot be invoked");
        assert!(
            invoke_err.to_string().contains("not registered"),
            "the invocation must fail as not registered, got: {invoke_err}"
        );
        let empty =
            crate::runtime::with_context(&bi, &ctx_id, |rt| Ok(rt.outlet_registry.is_empty()))
                .expect("the invocation registered the context's UCAN state");
        assert!(empty, "a refused registration must install nothing");

        let absent = outlet_verify_on(&bi, &handle, outlet_id.clone())
            .await
            .err()
            .expect("a refused registration leaves no outlet to verify");
        assert!(
            absent.to_string().contains(codes::OUTLET_6002),
            "verify must refuse the unregistered id with SCP-OUTLET-6002, got: {absent}"
        );
        let installed = outlet_register_for_test_on(&bi, &handle, definition())
            .await
            .expect("the test installer installs the definition");
        assert_eq!(installed, outlet_id);
        let unavailable = outlet_verify_on(&bi, &handle, outlet_id)
            .await
            .err()
            .expect("no executor runs an installed outlet's vectors");
        assert!(
            unavailable.to_string().contains(codes::OUTLET_6037),
            "verify must refuse an installed outlet with SCP-OUTLET-6037, got: {unavailable}"
        );

        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// `outlet_update` validates its definition as `outlet_register` does and
    /// `outlet_deregister` validates its outlet id; each then refuses a valid
    /// request with `SCP-OUTLET-6036` (SCP-342) and a malformed one with its
    /// validation code, never 6036. Both run through the JS entry points'
    /// `run_*` bodies.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_update_and_deregister_validate_then_refuse_with_6036() {
        use crate::context::NapiContextHandle;

        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let ctx_id = format!("ctx-napi-update-refused-{}", uuid::Uuid::new_v4());
        let creator_did = "did:dht:z6MkNapiUpdateRefused";
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &ctx_id,
            creator_did,
            &["messages:write", "outlet:register"],
        )
        .await
        .expect("create supervisor context");
        let handle = NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator_did.to_owned());
        let definition = |implementation_hash: Vec<u8>| NapiOutletDefinition {
            reads_context: Vec::new(),
            declared_capabilities: Vec::new(),
            aggregate_schema_json: None,
            message_catalog: Vec::new(),
            name: "napi-update-probe".to_owned(),
            description: "probes the update refusal".to_owned(),
            kind: NapiOutletKind::Action,
            input_schema_json:
                r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}"#
                    .to_owned(),
            output_schema_json: r#"{"type":"object"}"#.to_owned(),
            test_vectors_json: None,
            implementation_hash,
            operator_did: creator_did.to_owned(),
            cost: None,
        };

        let update = scp
            .run_outlet_update(&handle, definition(vec![0xAB; 32]))
            .await
            .expect_err("outlet_update refuses until SCP-342");
        assert!(
            update.to_string().contains(codes::OUTLET_6036)
                && update.to_string().contains("outlet update unavailable"),
            "a valid update must refuse with SCP-OUTLET-6036, got: {update}"
        );
        let malformed = scp
            .run_outlet_update(&handle, definition(vec![0xAB; 3]))
            .await
            .expect_err("a malformed update is refused");
        assert!(
            malformed.to_string().contains(codes::VALID_7038)
                && !malformed.to_string().contains(codes::OUTLET_6036),
            "a malformed update must refuse with its validation code, got: {malformed}"
        );

        let deregister = scp
            .run_outlet_deregister(&handle, "outlet-napi-update-probe".to_owned())
            .await
            .expect_err("outlet_deregister refuses until SCP-342");
        assert!(
            deregister.to_string().contains(codes::OUTLET_6036)
                && deregister
                    .to_string()
                    .contains("outlet deregistration unavailable"),
            "a valid deregistration must refuse with SCP-OUTLET-6036, got: {deregister}"
        );
        let bad_id = scp
            .run_outlet_deregister(&handle, "Not An Outlet Id".to_owned())
            .await
            .expect_err("a malformed outlet id is refused");
        assert!(
            bad_id.to_string().contains("SCP-VALID-")
                && !bad_id.to_string().contains(codes::OUTLET_6036),
            "a malformed outlet id must refuse with its validation code, got: {bad_id}"
        );
        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// `registered_at` on an outlet registered via the NAPI bridge must be a
    /// seconds-epoch timestamp, not milliseconds or hardcoded 0.
    /// Calls the actual `outlet_register` bridge function and inspects the
    /// stored `OutletRegistrationTerms`. Catches the original bug from issue #871.
    // Needs a supervisor context, which only the `testing` feature builds.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn registered_at_is_seconds_epoch() {
        use crate::context::NapiContextHandle;

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("ctx-napi-ts-test-{}", std::process::id());
        let creator_did = "did:dht:z6MkNapiTsTest";

        // `outlet_register_on` gates on the actor and authorizes off the
        // actor's role state, so the fixture creates the context in a
        // supervisor rather than only registering bridge state.
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator_did)
            .await
            .expect("create supervisor context");
        let handle = NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator_did.to_owned());

        let definition = NapiOutletDefinition {
            reads_context: Vec::new(),
            declared_capabilities: Vec::new(),
            aggregate_schema_json: None,
            message_catalog: Vec::new(),
            name: "napi-timestamp-probe".to_owned(),
            description: "probes registered_at value".to_owned(),
            kind: NapiOutletKind::Action,
            input_schema_json:
                r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}"#
                    .to_owned(),
            output_schema_json: r#"{"type":"object"}"#.to_owned(),
            test_vectors_json: None,
            implementation_hash: vec![0xAB; 32],
            operator_did: creator_did.to_owned(),
            cost: None,
        };

        let outlet_id = outlet_register_for_test_on(&bi, &handle, definition)
            .await
            .expect("outlet_register should succeed");

        // Read the stored registration back and verify registered_at.
        let registered_at = crate::runtime::with_context(&bi, &ctx_id, |rt| {
            let reg = rt
                .outlet_registry
                .get(&outlet_id)
                .expect("outlet should exist in registry after registration");
            Ok(reg.registered_at)
        })
        .unwrap();

        assert!(
            registered_at > 1_700_000_000 && registered_at < 2_000_000_000,
            "registered_at should be seconds-epoch (got {registered_at}); \
             milliseconds would be ~1.7 trillion, hardcoded 0 would fail lower bound"
        );

        // Clean up global state.
        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// Every term of a definition whose fields all differ from their
    /// defaults reaches the stored `OutletRegistrationTerms` unchanged, but
    /// for the outlet id the name derives, the capabilities sorted, and the
    /// clock reading.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn register_stores_every_term_of_the_definition() {
        use crate::context::NapiContextHandle;
        use scp_core::context::outlets::{
            ContextReadAreas, MessageTemplate, OutletCost, OutletKind, OutletRegistrationTerms,
            OutletSchema, OutletTestVector,
        };

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("ctx-napi-terms-test-{}", std::process::id());
        let creator_did = "did:dht:z6MkNapiTermsTest";
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator_did)
            .await
            .expect("create supervisor context");
        let handle = NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator_did.to_owned());

        // A Query row, whose cost the §5.4.2 floor holds at zero with no
        // formula, and an Action row whose amount is above 2^53, so it
        // crosses as a BigInt with no rounding, and which has a formula.
        let rows = [
            (
                "napi-terms-probe",
                NapiOutletKind::Query,
                OutletKind::Query,
                0_u64,
                None,
            ),
            (
                "napi-terms-action",
                NapiOutletKind::Action,
                OutletKind::Action,
                9_007_199_254_740_993_u64,
                Some("per_call".to_owned()),
            ),
        ];
        for (name, napi_kind, kind, amount, cost_formula) in rows {
            let definition = NapiOutletDefinition {
            name: name.to_owned(),
            description: "probes every stored term".to_owned(),
            kind: napi_kind,
            reads_context: vec![NapiOutletReadArea::Messages, NapiOutletReadArea::Membership],
            declared_capabilities: vec!["outlet:register".to_owned(), "messages:read".to_owned()],
            input_schema_json:
                r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}"#
                    .to_owned(),
            output_schema_json: r#"{"type":"object","title":"out"}"#.to_owned(),
            aggregate_schema_json: Some(r#"{"type":"object","title":"agg"}"#.to_owned()),
            operator_did: creator_did.to_owned(),
            test_vectors_json: Some(
                r#"[{"input":{"a":"x"},"expected_output":{"n":1},"description":"one"}]"#.to_owned(),
            ),
            implementation_hash: vec![0x5A; 32],
            cost: Some(NapiOutletCost {
                amount: napi::bindgen_prelude::BigInt::from(amount),
                currency: "EUR".to_owned(),
                payee: "did:dht:z6MkNapiPayee".to_owned(),
                cost_formula: cost_formula.clone(),
            }),
            message_catalog: vec![
                NapiOutletMessageTemplate {
                    key: "rate.limited".to_owned(),
                    template: "Slow down".to_owned(),
                },
                NapiOutletMessageTemplate {
                    key: "busy".to_owned(),
                    template: "Try later".to_owned(),
                },
            ],
        };

            let outlet_id = outlet_register_for_test_on(&bi, &handle, definition)
                .await
                .expect("outlet_register should succeed");
            let stored = crate::runtime::with_context(&bi, &ctx_id, |rt| {
                Ok(rt
                    .outlet_registry
                    .get(&outlet_id)
                    .expect("registered")
                    .clone())
            })
            .unwrap();
            let expected = OutletRegistrationTerms {
                outlet_id: format!("outlet-{name}"),
                kind,
                reads_context: ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP),
                declared_capabilities: vec![
                    "messages:read".to_owned(),
                    "outlet:register".to_owned(),
                ],
                name: name.to_owned(),
                description: "probes every stored term".to_owned(),
                schema: OutletSchema {
                    input_schema: serde_json::json!({
                        "type": "object",
                        "properties": {"a": {"type": "string"}, "b": {"type": "number"}}
                    }),
                    output_schema: serde_json::json!({"type": "object", "title": "out"}),
                    aggregate_schema: Some(serde_json::json!({"type": "object", "title": "agg"})),
                },
                implementation_hash: [0x5A; 32],
                test_vectors: vec![OutletTestVector {
                    input: serde_json::json!({"a": "x"}),
                    expected_output: serde_json::json!({"n": 1}),
                    description: "one".to_owned(),
                }],
                operator_did: creator_did.into(),
                cost: Some(OutletCost {
                    amount: scp_core::economy::Amount(amount),
                    currency: scp_core::economy::CurrencyCode::from_code("EUR").unwrap(),
                    payee: "did:dht:z6MkNapiPayee".into(),
                    cost_formula,
                }),
                message_catalog: vec![
                    MessageTemplate::try_new("rate.limited", "Slow down").unwrap(),
                    MessageTemplate::try_new("busy", "Try later").unwrap(),
                ],
                registered_at: stored.registered_at,
            };
            assert_eq!(stored, expected, "{name}");
        }

        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// The read areas a definition names reach the bit set one bit each.
    #[test]
    fn each_read_area_maps_to_its_own_bit() {
        use scp_core::context::outlets::ContextReadAreas;
        for (area, bits) in [
            (NapiOutletReadArea::Messages, 0x01),
            (NapiOutletReadArea::EventLog, 0x02),
            (NapiOutletReadArea::Membership, 0x04),
            (NapiOutletReadArea::OutletRegistry, 0x08),
        ] {
            assert_eq!(ContextReadAreas::from(area).bits(), bits, "{area:?}");
        }
    }

    /// Spec 25 §25.24.5: each case of the catalog and schema hash fixture
    /// registers through `outlet_register_on` with the fixture's JSON texts
    /// unchanged, and the terms the bridge stored hash to the fixture's
    /// `hash`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_catalog_hash_fixture_crosses_the_napi_bridge() {
        use crate::context::NapiContextHandle;
        use scp_ffi_common::test_helpers::{
            OUTLET_HASH_FIXTURE_INPUT_SCHEMA, OUTLET_HASH_FIXTURE_OUTPUT_SCHEMA,
            OutletHashFixtureTerm, outlet_hash_fixture_cases, outlet_hash_fixture_stored_hash,
        };

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("ctx-napi-catalog-hash-{}", std::process::id());
        let creator_did = "did:dht:z6MkNapiCatalogHash";
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator_did)
            .await
            .expect("create supervisor context");
        let handle = NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator_did.to_owned());

        for (index, case) in outlet_hash_fixture_cases().unwrap().iter().enumerate() {
            let (input_schema_json, output_schema_json, aggregate_schema_json, message_catalog) =
                match &case.term {
                    OutletHashFixtureTerm::Catalog(entries) => (
                        OUTLET_HASH_FIXTURE_INPUT_SCHEMA.to_owned(),
                        OUTLET_HASH_FIXTURE_OUTPUT_SCHEMA.to_owned(),
                        None,
                        entries
                            .iter()
                            .map(|(key, template)| NapiOutletMessageTemplate {
                                key: key.clone(),
                                template: template.clone(),
                            })
                            .collect(),
                    ),
                    OutletHashFixtureTerm::Schema {
                        input_schema,
                        output_schema,
                        aggregate_schema,
                    } => (
                        input_schema.clone(),
                        output_schema.clone(),
                        aggregate_schema.clone(),
                        Vec::new(),
                    ),
                };
            let definition = NapiOutletDefinition {
                reads_context: Vec::new(),
                declared_capabilities: Vec::new(),
                aggregate_schema_json,
                message_catalog,
                name: format!("fixture-case-{index}"),
                description: "catalog and schema hash fixture".to_owned(),
                kind: NapiOutletKind::Action,
                input_schema_json,
                output_schema_json,
                test_vectors_json: None,
                implementation_hash: vec![0xAB; 32],
                operator_did: creator_did.to_owned(),
                cost: None,
            };
            let outlet_id = outlet_register_for_test_on(&bi, &handle, definition)
                .await
                .unwrap_or_else(|e| panic!("case {} must register: {e}", case.name));
            let terms = crate::runtime::with_context(&bi, &ctx_id, |rt| {
                Ok(rt.outlet_registry.get(&outlet_id).expect("stored").clone())
            })
            .unwrap();
            assert_eq!(
                outlet_hash_fixture_stored_hash(case, &terms),
                case.hash,
                "case {}",
                case.name
            );
        }

        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// The `NapiOutletKind` → core `OutletKind` mapping is exact.
    #[test]
    fn napi_outlet_kind_maps_to_core() {
        use scp_core::context::outlets::OutletKind;
        assert_eq!(OutletKind::from(NapiOutletKind::Query), OutletKind::Query);
        assert_eq!(OutletKind::from(NapiOutletKind::Action), OutletKind::Action);
    }

    // ------------------------------------------------------------------
    // map_saga_error — the bridge's typed-terminal → typed-error mapping.
    //
    // The classification itself (the `RateLimited → Option<u64>` read, the
    // `None`-never-`0` rule, the `SCP-SAGA-{code}` formatting, the fixed
    // terminal codes) lives in `scp_ffi_common::saga_errors` and is unit-tested
    // there for all three bridges. The producer's actual terminal behavior is
    // covered by the Committed e2e test below and in `scp-runtime`. Here we
    // test ONLY this bridge's thin tail: that each `SagaErrorKind` routes
    // through `common` onto the right `ScpNapiError` variant, AND the
    // napi-specific message-suffix Display encoding — the load-bearing
    // `(retry_after_ms=null)` rendering for a `None` hint (never `0`) that the
    // TS wrapper reverses, which `common` does not exercise.
    // ------------------------------------------------------------------

    use scp_core::context::saga_journal::SagaId as CoreSagaId;
    use scp_core::context::supervisor::{SagaAbortReason, SagaError as CoreSagaError};

    /// `Aborted` routes through `common` onto `ScpNapiError::SagaAborted` with
    /// the `SCP-SAGA-{code}` string and `retry_after_ms` carried structurally;
    /// a `None` back-off hint stays `None` (never `Some(0)`) AND renders as the
    /// literal `(retry_after_ms=null)` suffix the TS wrapper reverses.
    #[test]
    fn map_saga_error_aborted_routes_through_common_with_null_suffix() {
        let some = map_saga_error(CoreSagaError::Aborted {
            reason: SagaAbortReason::RateLimited {
                retry_after_ms: Some(2500),
            },
            code: 13026,
            message: "inbound rate limit exceeded".to_owned(),
        });
        match some {
            ScpNapiError::SagaAborted {
                code,
                retry_after_ms,
                ..
            } => {
                assert_eq!(code, "SCP-SAGA-13026");
                assert_eq!(retry_after_ms, Some(2500));
            }
            other => panic!("expected SagaAborted, got {other:?}"),
        }

        let none = map_saga_error(CoreSagaError::Aborted {
            reason: SagaAbortReason::RateLimited {
                retry_after_ms: None,
            },
            code: 13026,
            message: "hard limit, no precise back-off".to_owned(),
        });
        match &none {
            ScpNapiError::SagaAborted { retry_after_ms, .. } => {
                assert_eq!(*retry_after_ms, None, "None must NOT be coerced to Some(0)");
            }
            other => panic!("expected SagaAborted, got {other:?}"),
        }
        assert!(
            none.to_string().contains("(retry_after_ms=null)"),
            "None retry_after_ms must render as the literal `null`, not 0: {none}"
        );
    }

    /// `NeedsRepair` / `Busy` route through `common` onto their napi-rs variants
    /// with the fixed terminal codes and per-terminal datum carried.
    #[test]
    fn map_saga_error_needs_repair_and_busy_route_through_common() {
        let repair = map_saga_error(CoreSagaError::NeedsRepair {
            saga_id: CoreSagaId("saga-abc-123".to_owned()),
            message: "commit retries exhausted".to_owned(),
        });
        match repair {
            ScpNapiError::SagaNeedsRepair { code, saga_id, .. } => {
                assert_eq!(code, codes::SAGA_13065);
                assert_eq!(saga_id, "saga-abc-123");
            }
            other => panic!("expected SagaNeedsRepair, got {other:?}"),
        }

        let busy = map_saga_error(CoreSagaError::Busy {
            contended_context: "ctx-shared-99".to_owned(),
            message: "participant set overlaps an in-flight saga".to_owned(),
        });
        match busy {
            ScpNapiError::SagaBusy {
                code,
                contended_context,
                ..
            } => {
                assert_eq!(code, codes::SAGA_13066);
                assert_eq!(contended_context, "ctx-shared-99");
            }
            other => panic!("expected SagaBusy, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // decode_asserted_nonce — the §6.2.4 envelope-nonce hex decoder is
    // fail-closed on BOTH malformed-input arms. It is a pure hex-decode +
    // length-check (no supervisor, no custody), so these live in the
    // non-gated `mod tests` and run even in the no-feature lib build.
    // VALID_7001 is shared across both arms, so each test also pins its
    // arm-specific message substring (mirrors the UniFFI bridge's tests).
    // ------------------------------------------------------------------

    /// `decode_asserted_nonce` is fail-closed on non-hex input: it surfaces a
    /// validation error (`SCP-VALID-7001`) with the non-hex arm's message —
    /// the bridge never pads, truncates, or coerces a malformed envelope nonce.
    #[test]
    fn decode_asserted_nonce_non_hex_fails_closed() {
        let err = decode_asserted_nonce("not-hex-at-all-zz")
            .expect_err("non-hex must be rejected fail-closed");
        let msg = format!("{err}");
        assert!(
            msg.contains(codes::VALID_7001),
            "error should carry SCP-VALID-7001, got: {msg}"
        );
        // VALID_7001 is shared with the wrong-length arm; pin the non-hex arm
        // specifically (mirrors how the wrong-length test asserts "16 bytes").
        assert!(
            msg.contains("is not valid hex"),
            "must reject for the non-hex arm specifically; got: {msg}"
        );
    }

    /// `decode_asserted_nonce` is fail-closed on a wrong-length input (valid hex
    /// but 8 bytes, not 16): a wrong length is a malformed §6.2.4 envelope,
    /// surfaced as a validation error (`SCP-VALID-7001`) — never padded or
    /// truncated to fit.
    #[test]
    fn decode_asserted_nonce_wrong_length_fails_closed() {
        // 8 bytes (16 hex chars), not 16.
        let err = decode_asserted_nonce("0011223344556677")
            .expect_err("a wrong-length nonce must be rejected fail-closed");
        let msg = format!("{err}");
        assert!(
            msg.contains(codes::VALID_7001),
            "error should carry SCP-VALID-7001, got: {msg}"
        );
        assert!(
            msg.contains("exactly 16 bytes"),
            "message must explain the 16-byte requirement, got: {msg}"
        );
    }

    /// The happy path: a canonical 32-char hex nonce decodes to its 16 bytes
    /// verbatim — pins the success contract locally alongside the fail-closed
    /// arms.
    #[test]
    fn decode_asserted_nonce_accepts_canonical_32_hex_chars() {
        let nonce = decode_asserted_nonce("000102030405060708090a0b0c0d0e0f")
            .expect("a canonical 32-char hex nonce must decode");
        assert_eq!(
            nonce,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
    }

    /// All §6.2.4 cross-context-outlet saga binding tests and their pure-string /
    /// DHT / governance helpers live in this single submodule gated on
    /// `testing`. Gating the module (rather than each item)
    /// covers every helper AND every future saga test added here by
    /// construction, closing the no-feature `function is never used` regression
    /// class: a saga test added without an explicit per-item `#[cfg(...)]` can
    /// no longer silently reintroduce the no-feature compile warning.
    #[cfg(feature = "testing")]
    mod xctx_saga_tests {
        use super::*;

        // ------------------------------------------------------------------
        // End-to-end Committed terminal through the NAPI bridge.
        //
        // Mirrors the PyO3 e2e: an authenticated caller drives the §6.2.4
        // cross-context outlet-invocation saga to a real Committed terminal and the
        // bridge returns the committed receipt + output bytes. The setup wires the
        // two producer authorization axes:
        //
        //   1. Caller axis (gate 1): caller_did is hosted by this instance AND a
        //      member of the CALLER (source) context A — satisfied by creating A
        //      via the real context-create path with `owner` as single-admin.
        //   2. Target axis (gate 2): a bidirectionally-approved OutletInterface
        //      (approved_by_source && approved_by_target, source=A, target=B), which
        //      the producer queries against A's actor governance state, established
        //      IN A via a governance EstablishOutletInterface action (auto-executed
        //      under single_admin).
        //
        // Context B holds the outlet installed into its ACTOR governance state through
        // the supervisor's test installer (the saga's Prepare-B reads it from there;
        // a `RegisterOutlet` governance action refuses until SCP-342) PLUS the
        // FFI-side handler the executor snapshots and runs once at Commit-B.
        // The handler returns `{"sum":42,"ok":1}`, which Commit-B validates against
        // the registered numeric `{sum, ok}` output schema before committing.
        //
        // For hermeticity against the process-global `SHARED_DHT_CLIENT` `OnceLock`,
        // the test installs its OWN per-instance resolver (over a caller-retained
        // in-memory DHT) BEFORE the first `identity_create`, then explicitly seeds
        // the owner's DID document into that resolver-visible store. The supervisor
        // (built lazily on first `context_create_on`) snapshots that resolver, so
        // governance vote verification resolves the proposer key through it without
        // racing a concurrent sibling on the global. Prepare-B enforces a §9.14
        // ±5min timestamp skew, so the invocation uses `SystemTime::now()`.
        // ------------------------------------------------------------------

        /// The saga outlet's registration terms, installed into B's actor
        /// governance state. 2 input + 2 output properties (clears the §9.2.1
        /// specificity floor of 2), numeric `{sum, ok}` output so Commit-B's
        /// output-schema validation accepts the handler's response.
        fn saga_outlet_terms(
            outlet_id: &str,
            outlet_name: &str,
            owner: &str,
        ) -> scp_core::context::params::OutletRegistrationTerms {
            let impl_hash = serde_json::Value::from(vec![0u8; 32]);
            let registration = serde_json::json!({
                "outlet_id": outlet_id,
                "name": outlet_name,
                "description": format!("Outlet: {outlet_name}"),
                "schema": {
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "a": {"type": "string"},
                            "b": {"type": "string"}
                        }
                    },
                    "output_schema": {
                        "type": "object",
                        "properties": {
                            "sum": {"type": "number"},
                            "ok": {"type": "number"}
                        }
                    }
                },
                "implementation_hash": impl_hash,
                "test_vectors": [],
                "operator_did": owner,
                "reads_context": 0,
                "declared_capabilities": [],
                "cost": null,
                "message_catalog": [],
                "registered_at": 0
            });
            serde_json::from_value(registration).expect("the saga outlet terms deserialize")
        }

        /// Serializes the bidirectionally-approved `EstablishOutletInterface`
        /// governance action (source=A, target=B, BOTH approvals true).
        fn establish_interface_action_json(ctx_a: &str, ctx_b: &str, outlet_id: &str) -> String {
            let action = serde_json::json!({
                "EstablishOutletInterface": {
                    "interface": {
                        "source_context": ctx_a,
                        "target_context": ctx_b,
                        "outlet_id": outlet_id,
                        "rate_limit": null,
                        "inbound_rate_limit": null,
                        "per_caller_rate_limit": null,
                        "approved_by_source": true,
                        "approved_by_target": true,
                        "outbound_policy": null,
                        "inbound_policy": null
                    }
                }
            });
            serde_json::to_string(&action).unwrap()
        }

        /// The registered outlet registration definition for context B's FFI-side
        /// registry, matching the installed terms' schema (2-in/2-out,
        /// numeric `{sum, ok}` output) so the deterministic id agrees and the
        /// handler's response validates at Commit-B.
        fn build_napi_outlet_def(outlet_name: &str, owner: &str) -> NapiOutletDefinition {
            NapiOutletDefinition {
                reads_context: Vec::new(),
                declared_capabilities: Vec::new(),
                aggregate_schema_json: None,
                message_catalog: Vec::new(),
                name: outlet_name.to_owned(),
                description: format!("Outlet: {outlet_name}"),
                kind: NapiOutletKind::Action,
                input_schema_json:
                    r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}"#
                        .to_owned(),
                output_schema_json:
                    r#"{"type":"object","properties":{"sum":{"type":"number"},"ok":{"type":"number"}}}"#
                        .to_owned(),
                test_vectors_json: None,
                implementation_hash: vec![0xAB; 32],
                operator_did: owner.to_owned(),
                cost: None,
            }
        }

        /// Installs a per-instance DID resolver backed by a caller-retained
        /// in-memory DHT client on `bi` and returns that client, so the committed
        /// e2e test can seed the owner's DID document into the SAME store the
        /// supervisor's governance key resolver reads from — WITHOUT depending on
        /// the process-global `SHARED_DHT_CLIENT` `OnceLock`.
        ///
        /// Why this is necessary (test hermeticity): the production
        /// `ensure_did_resolver_initialized_on` path stores its `InMemoryDhtClient`
        /// in the process-wide `SHARED_DHT_CLIENT` `OnceLock` (so
        /// cross-identity flows in one process share a DHT). The three co-located
        /// `xctx_saga` tests run concurrently under the default test harness; a
        /// sibling can win the `SHARED_DHT_CLIENT.set` (or mutate the shared DHT)
        /// first, so this test's owner DID document lands in / is read from a
        /// resolver the committed test does not control, and governance vote
        /// verification fails with `[SCP-CTX-2041] unknown voter: cannot resolve
        /// public key for DID …`. Installing a FRESH per-instance resolver here,
        /// BEFORE the first identity creation, makes `ensure_did_resolver_initialized_on`
        /// a no-op (it short-circuits when a resolver is already present), so this
        /// retained client is the one the supervisor snapshots — fully isolated from
        /// the global. Mirrors the `UniFFI` bridge's `install_seedable_resolver`.
        fn install_seedable_resolver(
            bi: &std::sync::Arc<crate::runtime::NapiBridgeInstance>,
        ) -> std::sync::Arc<scp_dht::InMemoryDhtClient> {
            let dht_client = std::sync::Arc::new(scp_dht::InMemoryDhtClient::new());
            let resolver = std::sync::Arc::new(scp_identity::DualLayerResolver::without_healing(
                std::sync::Arc::new(scp_identity::NoOpRelayQuerier),
                std::sync::Arc::clone(&dht_client),
                std::sync::Arc::new(scp_identity::DidCache::new()),
                Vec::new(),
            ));
            crate::runtime::init_did_resolver(bi, resolver, tokio::runtime::Handle::current());
            dht_client
        }

        /// Publishes `owner_identity`'s DID document into `dht_client` (the
        /// resolver-visible store installed by [`install_seedable_resolver`]) by
        /// signing the BEP44 record with the identity's retained in-memory custody.
        /// Mirrors the production `publish_to_shared_dht_for` step so the
        /// supervisor's governance key resolver can resolve the proposer key during
        /// single-admin vote verification.
        async fn seed_owner_document_into_resolver(
            owner_identity: &crate::identity::NapiIdentity,
            dht_client: &std::sync::Arc<scp_dht::InMemoryDhtClient>,
        ) {
            use scp_dht::DhtClient as _;
            use scp_platform::traits::KeyCustody as _;

            let inner = &owner_identity.inner;
            let identity = inner
                .scp_identity
                .as_ref()
                .expect("in-memory owner retains its ScpIdentity");
            let document = inner
                .document
                .as_ref()
                .expect("in-memory owner retains its DID document");
            let custody = inner
                .custody
                .as_ref()
                .expect("in-memory owner retains its custody");

            let doc_json = document.to_json().expect("document serializes to JSON");
            let value = doc_json.as_bytes();
            let public_key =
                scp_identity::extract_public_key(&identity.did).expect("DID embeds the public key");
            let seq: u64 = 1;
            let signable = scp_dht::bep44_signable(value, seq);
            let sig_bytes = custody
                .sign(&identity.identity_key, &signable)
                .await
                .expect("identity custody signs the BEP44 record")
                .into_bytes();
            let signature: [u8; 64] = sig_bytes.try_into().expect("Ed25519 signature is 64 bytes");
            dht_client
                .publish(&public_key, &signature, value, seq)
                .await
                .expect("publish into the resolver-visible store");
        }

        /// `outlet_list_on`, `outlet_get_on` and `outlet_interface_list_on` read
        /// the context actor's governance state. A new context lists no outlet
        /// and no interface; once the actor holds an outlet and an established
        /// interface, the reads return each as its JSON, and `outlet_get_on`
        /// refuses an id the actor does not hold with `SCP-OUTLET-6002`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn outlet_registry_reads_return_what_the_context_actor_holds() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);
            let resolver_dht = install_seedable_resolver(&bi);
            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner = owner_identity.inner.did.clone();
            seed_owner_document_into_resolver(&owner_identity, &resolver_dht).await;

            let params_a = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["governance:propose", "outlet:interface"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle_a = crate::context::context_create_on(&bi, &owner_identity, params_a)
                .await
                .expect("context_create A should succeed");
            let ctx_a = handle_a.context_id();
            let params_b = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["governance:propose", "outlet:register"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle_b = crate::context::context_create_on(&bi, &owner_identity, params_b)
                .await
                .expect("context_create B should succeed");
            let ctx_b = handle_b.context_id();

            assert!(
                outlet_list_on(&bi, &handle_b)
                    .await
                    .expect("outlet_list of a new context")
                    .is_empty(),
                "a new context holds no outlet"
            );
            assert!(
                outlet_interface_list_on(&bi, &handle_a)
                    .await
                    .expect("outlet_interface_list of a new context")
                    .is_empty(),
                "a new context holds no interface"
            );

            let outlet_name = "registry_read_outlet";
            let outlet_id = scp_ffi_common::outlet_id::generate_outlet_id(outlet_name);
            let installed = saga_outlet_terms(&outlet_id, outlet_name, &owner);
            crate::runtime::supervisor(&bi)
                .expect("the bridge holds a supervisor")
                .test_install_outlet(&ctx_b, installed.clone())
                .await
                .expect("the test installer installs the outlet");

            let listed = outlet_list_on(&bi, &handle_b)
                .await
                .expect("outlet_list after the install");
            assert_eq!(listed.len(), 1, "the actor holds one outlet");
            assert_eq!(
                listed[0],
                scp_ffi_common::outlet_terms::outlet_terms_json(&installed)
                    .expect("the installed terms render"),
                "outlet_list returns the registry-read JSON of the installed terms"
            );
            let listed_json: serde_json::Value =
                serde_json::from_str(&listed[0]).expect("outlet_list returns terms JSON");
            assert_eq!(listed_json["outlet_id"], outlet_id.as_str());
            assert_eq!(listed_json["name"], outlet_name);
            assert_eq!(
                listed_json["registered_at"],
                installed.registered_at.to_string().as_str(),
                "registered_at crosses the bridge as a decimal string"
            );

            let got = outlet_get_on(&bi, &handle_b, outlet_id.clone())
                .await
                .expect("outlet_get of the installed outlet");
            assert_eq!(
                got, listed[0],
                "outlet_get returns the terms outlet_list lists"
            );

            let absent = outlet_get_on(&bi, &handle_b, "absent-outlet".to_owned())
                .await
                .expect_err("outlet_get of an outlet the actor does not hold");
            assert!(
                absent.to_string().contains(codes::OUTLET_6002),
                "an absent outlet refuses with SCP-OUTLET-6002, got {absent}"
            );
            assert!(
                outlet_list_on(&bi, &handle_a)
                    .await
                    .expect("outlet_list of context A")
                    .is_empty(),
                "the install in B adds no outlet to A"
            );

            crate::context::context_governance_propose_on(
                &bi,
                &handle_a,
                establish_interface_action_json(&ctx_a, &ctx_b, &outlet_id),
                owner.clone(),
            )
            .await
            .expect("EstablishOutletInterface must auto-execute under single_admin");
            let interfaces = outlet_interface_list_on(&bi, &handle_a)
                .await
                .expect("outlet_interface_list after the establish");
            assert_eq!(interfaces.len(), 1, "A holds the established interface");
            let interface: scp_core::context::outlets::interface::OutletInterface =
                serde_json::from_str(&interfaces[0]).expect("an OutletInterface JSON");
            assert_eq!(interface.outlet_id, outlet_id);
            assert_eq!(interface.target_context, ctx_b);
            assert!(interface.approved_by_source && interface.approved_by_target);
        }

        /// A context the owner closed through `context_close_on` keeps its
        /// actor, and that actor's governance state still holds what it held
        /// while `Active`; `outlet_list_on`, `outlet_get_on` and
        /// `outlet_interface_list_on` each refuse it with `SCP-CTX-2001`, the
        /// code every bridge reports for `ContextError::ContextNotActive`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn outlet_reads_refuse_a_closed_context_with_ctx_2001() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);
            let resolver_dht = install_seedable_resolver(&bi);
            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner = owner_identity.inner.did.clone();
            seed_owner_document_into_resolver(&owner_identity, &resolver_dht).await;
            let params = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["context:close", "messages:read", "messages:write"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle = crate::context::context_create_on(&bi, &owner_identity, params)
                .await
                .expect("context_create should succeed");
            assert!(
                outlet_list_on(&bi, &handle)
                    .await
                    .expect("an Active context answers its registry read")
                    .is_empty()
            );

            crate::context::context_close_on(&bi, &handle, owner)
                .await
                .expect("the owner closes the context");

            let reads = [
                ("outlet_list", outlet_list_on(&bi, &handle).await.map(drop)),
                (
                    "outlet_get",
                    outlet_get_on(&bi, &handle, "outlet-closed-probe".to_owned())
                        .await
                        .map(drop),
                ),
                (
                    "outlet_interface_list",
                    outlet_interface_list_on(&bi, &handle).await.map(drop),
                ),
            ];
            for (read, result) in reads {
                let err = result.expect_err("a registry read must refuse a closed context");
                assert!(
                    err.to_string().contains(codes::CTX_2001),
                    "{read} of a closed context must refuse with SCP-CTX-2001, got: {err}"
                );
            }
        }

        /// Full `Committed` terminal through the NAPI bridge: an authenticated
        /// caller drives the §6.2.4 cross-context outlet-invocation saga to a real
        /// commit and the bridge returns the committed receipt + output bytes.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn xctx_saga_authenticated_caller_commits_via_governance_established_interface() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);

            // Install a per-instance, caller-retained DID resolver BEFORE the first
            // identity creation, so this test is hermetic against the process-global
            // `SHARED_DHT_CLIENT` `OnceLock` a concurrent sibling `xctx_saga` test
            // could win first (which otherwise leaves this owner's DID unresolvable
            // → `[SCP-CTX-2041] unknown voter`). See `install_seedable_resolver`.
            let resolver_dht = install_seedable_resolver(&bi);

            // Owner via the real identity-create path so it retains a real
            // `ScpIdentity`, custody, and DID document. MUST precede the first
            // context_create (which lazily builds the supervisor + snapshots the
            // resolver installed above).
            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner = owner_identity.inner.did.clone();

            // Seed the owner's DID document into the per-instance resolver's store
            // so governance vote verification (the EstablishOutletInterface
            // auto-execute under single_admin) can resolve the proposer's public
            // key. Without this the resolver is empty and the propose below fails.
            seed_owner_document_into_resolver(&owner_identity, &resolver_dht).await;

            // Context A (caller/source): ceiling carries governance:propose (so the
            // admin can propose) and outlet:interface (required by
            // execute_establish_outlet_interface's ceiling check).
            let params_a = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": [
                    "governance:propose",
                    "outlet:interface",
                    "outlet:call:*",
                    "messages:read",
                    "messages:write"
                ],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle_a = crate::context::context_create_on(&bi, &owner_identity, params_a)
                .await
                .expect("context_create A should succeed");
            let ctx_a = handle_a.context_id();

            // Context B (target): ceiling carries governance:propose and
            // outlet:register so the saga outlet can be registered into B's ACTOR
            // governance state (the saga's Prepare-B reads it from there).
            let params_b = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["governance:propose", "outlet:register"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle_b = crate::context::context_create_on(&bi, &owner_identity, params_b)
                .await
                .expect("context_create B should succeed");
            let ctx_b = handle_b.context_id();

            // Deterministic outlet id shared across the actor registry, the interface,
            // and the FFI-side handler.
            let outlet_name = "xctx_saga_commit_outlet";
            let outlet_id = scp_ffi_common::outlet_id::generate_outlet_id(outlet_name);

            // Install the outlet into B's ACTOR governance state.
            crate::runtime::supervisor(&bi)
                .expect("the bridge holds a supervisor")
                .test_install_outlet(&ctx_b, saga_outlet_terms(&outlet_id, outlet_name, &owner))
                .await
                .expect("the test installer installs the saga outlet");

            // Register the outlet into B's FFI-side registry (so register_outlet_handler
            // accepts it) and attach the deterministic handler the executor runs at
            // Commit-B.
            let ffi_outlet_id = outlet_register_for_test_on(
                &bi,
                &handle_b,
                build_napi_outlet_def(outlet_name, &owner),
            )
            .await
            .expect("FFI outlet_register should succeed");
            assert_eq!(
                ffi_outlet_id, outlet_id,
                "FFI and governance outlet ids must agree (deterministic generate_outlet_id)"
            );
            let handler: crate::runtime::OutletHandler =
                std::sync::Arc::new(|_input: serde_json::Value| {
                    Ok(serde_json::json!({"sum": 42, "ok": 1}))
                });
            crate::runtime::register_outlet_handler(&bi, &ctx_b, &outlet_id, handler)
                .expect("register_outlet_handler should succeed");

            // Establish the bidirectionally-approved interface in A via governance.
            let interface_json = establish_interface_action_json(&ctx_a, &ctx_b, &outlet_id);
            let propose_result = crate::context::context_governance_propose_on(
                &bi,
                &handle_a,
                interface_json,
                owner.clone(),
            )
            .await
            .expect("EstablishOutletInterface must auto-execute under single_admin");
            assert!(
                !propose_result.is_empty(),
                "governance_propose must return a non-empty result JSON"
            );

            // A near-now timestamp: Prepare-B enforces a §9.14 ±5min skew tolerance.
            let now_ms = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap();
            // A 16-byte nonce as 32 lowercase-hex chars.
            let nonce_hex = "0123456789abcdef0123456789abcdef".to_owned();

            // Each side signs as the creator its supervisor reports. The
            // handles below name a creator that holds no signing key, so a saga
            // that took either side's creator from a handle would fail to
            // resolve that side's signing key.
            crate::runtime::ensure_registered(&bi, &handle_a)
                .expect("registering context A's bridge state must succeed");
            let handle_a = crate::context::NapiContextHandle::test_active_on(
                &bi,
                ctx_a.clone(),
                crate::runtime::KEYLESS_HANDLE_CREATOR.to_owned(),
            );
            let handle_b = crate::context::NapiContextHandle::test_active_on(
                &bi,
                ctx_b.clone(),
                crate::runtime::KEYLESS_HANDLE_CREATOR.to_owned(),
            );

            let result = Box::pin(outlet_invoke_cross_context_saga_on(
                &bi,
                &handle_a,
                handle_b.context_id(),
                owner.clone(),
                outlet_id.clone(),
                r#"{"a":"x","b":"y"}"#.to_owned(),
                nonce_hex,
                now_ms,
                1,
                None,
            ))
            .await
            .expect("saga must reach Committed");

            // Committed terminal: non-empty saga id + a receipt + output bytes.
            assert!(
                !result.saga_id.is_empty(),
                "a committed saga must carry a non-empty saga id"
            );
            let receipt = result.receipt.expect("committed saga must carry a receipt");
            assert!(!receipt.is_empty(), "receipt bytes must be non-empty");
            let output_buf = result
                .output
                .expect("committed saga must carry output bytes");

            // The committed output decodes to the handler's response (numeric, per
            // the registered output schema). Assert the parsed values, not raw
            // bytes, so a JCS-canonical encoding still passes.
            let out: serde_json::Value =
                serde_json::from_slice(output_buf.as_ref()).expect("output must be valid JSON");
            assert_eq!(out["sum"], 42, "committed output sum must be the handler's");
            assert_eq!(out["ok"], 1, "committed output ok must be the handler's");
        }

        // ------------------------------------------------------------------
        // Caller-principal binding (§6.2.4 *Caller authentication*) — the two
        // axes `enforce_caller_principal_binding` enforces at the NAPI seam,
        // BEFORE the saga runs. These are the behavioral counterparts of the
        // PyO3 `e2e_bridge.rs` axis-(a)/axis-(b) tests.
        //
        // MUTATION-RESISTANCE: the producer's own gate 1 ALSO rejects a
        // non-member caller with SCP-SAGA-13050. Asserting only the code (as the
        // TS addon test does) would PASS even if this bridge's binding were
        // removed — the producer would surface 13050 anyway. So each test asserts
        // the BRIDGE-UNIQUE message substring that `enforce_caller_principal_binding`
        // emits and the producer never does:
        //   axis (a): "is not an identity hosted by this bridge instance"
        //   axis (b): "is hosted by this bridge but is not a member of"
        // The producer's gate-1 message is "... is not a member of caller context
        // '...' — not authorized to initiate over it", which contains neither.
        // ------------------------------------------------------------------

        /// Creates an ephemeral single-admin context owned by `owner_identity` whose
        /// ceiling carries the saga-relevant capabilities. Mirrors the e2e setup but
        /// without the outlet/interface wiring the two binding-rejection tests never
        /// reach (they abort at the caller gate before the producer runs).
        async fn create_saga_context(
            bi: &std::sync::Arc<crate::runtime::NapiBridgeInstance>,
            owner_identity: &crate::identity::NapiIdentity,
        ) -> crate::context::NapiContextHandle {
            let params = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": [
                    "governance:propose",
                    "outlet:interface",
                    "outlet:register",
                    "outlet:call:*",
                    "messages:read",
                    "messages:write"
                ],
                "memoryScope": "ephemeral",
            })
            .to_string();
            crate::context::context_create_on(bi, owner_identity, params)
                .await
                .expect("context_create should succeed")
        }

        /// (a) Caller-principal binding, hosted axis: a `caller_did` this bridge
        /// instance does NOT host is rejected with `SagaAborted` (SCP-SAGA-13050)
        /// BEFORE the saga runs. Asserts the bridge-unique axis-(a) substring so the
        /// test fails if `enforce_caller_principal_binding`'s registry check is
        /// removed (the producer's gate-1 message never carries this phrasing).
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn xctx_saga_unhosted_caller_rejected_before_saga() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);

            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");

            let handle_a = create_saga_context(&bi, &owner_identity).await;
            let handle_b = create_saga_context(&bi, &owner_identity).await;
            let outlet_id =
                scp_ffi_common::outlet_id::generate_outlet_id("xctx_saga_unhosted_probe");

            // A syntactically valid DID that was never created on this instance.
            let unhosted_caller = "did:dht:z6MkUnhostedCallerPrincipal0001".to_owned();

            let now_ms = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap();

            // `NapiSagaResult` is not `Debug`, so destructure the `Err` terminal
            // explicitly rather than `expect_err`.
            let Err(err) = Box::pin(outlet_invoke_cross_context_saga_on(
                &bi,
                &handle_a,
                handle_b.context_id(),
                unhosted_caller,
                outlet_id,
                r#"{"a":"x","b":"y"}"#.to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
                now_ms,
                1,
                None,
            ))
            .await
            else {
                panic!("an unhosted caller_did must be rejected before the saga runs")
            };

            let msg = format!("{err}");
            assert!(
                msg.contains(codes::SAGA_13050),
                "expected caller-axis SCP-SAGA-13050, got: {msg}"
            );
            // BRIDGE-UNIQUE axis-(a) substring — the producer never emits it.
            assert!(
                msg.contains("is not an identity hosted by this bridge instance"),
                "message must be the BRIDGE axis-(a) hosted-principal rejection (not a producer \
             message), got: {msg}"
            );
        }

        /// (b) Caller-principal binding, membership axis: a `caller_did` that IS
        /// hosted by this bridge but is NOT a member of `caller_context_id` is
        /// rejected with `SagaAborted` (SCP-SAGA-13050) BEFORE the saga runs. Asserts
        /// the bridge-unique axis-(b) substring so the test fails if the bridge's
        /// `is_member` check is removed — the producer's gate-1 message shares only
        /// the bare "not a member of" phrasing, not this prefix.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn xctx_saga_hosted_non_member_caller_rejected() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);

            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");

            // A SECOND hosted identity that is NOT a member of the caller context.
            let stranger_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let stranger = stranger_identity.inner.did.clone();

            // Contexts created by `owner` ⇒ `stranger` is hosted but not a member.
            let handle_a = create_saga_context(&bi, &owner_identity).await;
            let handle_b = create_saga_context(&bi, &owner_identity).await;
            let outlet_id =
                scp_ffi_common::outlet_id::generate_outlet_id("xctx_saga_nonmember_probe");

            let now_ms = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap();

            // `NapiSagaResult` is not `Debug`, so destructure the `Err` terminal
            // explicitly rather than `expect_err`.
            let Err(err) = Box::pin(outlet_invoke_cross_context_saga_on(
                &bi,
                &handle_a,
                handle_b.context_id(),
                stranger, // hosted, but not a member of caller context A
                outlet_id,
                r#"{"a":"x","b":"y"}"#.to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
                now_ms,
                1,
                None,
            ))
            .await
            else {
                panic!("a hosted non-member caller must be rejected before the saga runs")
            };

            let msg = format!("{err}");
            assert!(
                msg.contains(codes::SAGA_13050),
                "expected caller-axis SCP-SAGA-13050, got: {msg}"
            );
            // BRIDGE-UNIQUE axis-(b) substring — the producer's gate-1 message
            // carries only the bare "not a member of" phrasing, not this prefix.
            assert!(
                msg.contains("is hosted by this bridge but is not a member of"),
                "message must be the BRIDGE axis-(b) membership rejection (not the producer gate-1 \
             message), got: {msg}"
            );
        }

        /// (a, axis-isolated) Caller-principal binding, hosted-here axis as the SOLE
        /// guard: a `caller_did` that IS a genuine member of `caller_context_id` (so
        /// the membership axis (b) would PASS) but is NOT an identity hosted by this
        /// bridge instance is STILL rejected with `SagaAborted` (SCP-SAGA-13050)
        /// BEFORE the saga runs.
        ///
        /// This is the property `xctx_saga_unhosted_caller_rejected_before_saga`
        /// cannot prove: that test's caller is BOTH unhosted AND a non-member, so
        /// axis (b) (and the producer's gate 1) would reject it even if axis (a) were
        /// deleted. Here the caller is inserted as a real member of `caller_ctx` via
        /// `Supervisor::test_insert_member` (the actor-state membership injection
        /// that bypasses the MLS Welcome a non-hosted DID could never complete), so
        /// `supervisor.is_member` returns true and axis (b) passes the caller. The
        /// ONLY thing that can reject it is axis (a): the caller DID was never
        /// `identity_create`'d, so it is absent from this instance's identity
        /// registry. The test therefore fails closed iff the bridge's
        /// `identity_registry_contains` axis (a) check is removed, and is INDEPENDENT
        /// of axis (b) by construction.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn xctx_saga_member_but_unhosted_caller_rejected_by_hosted_axis() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);

            // `owner` is a hosted identity used only to create the contexts.
            let owner_identity = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");

            let handle_a = create_saga_context(&bi, &owner_identity).await;
            let handle_b = create_saga_context(&bi, &owner_identity).await;
            let ctx_a = handle_a.context_id();
            let outlet_id =
                scp_ffi_common::outlet_id::generate_outlet_id("xctx_saga_member_unhosted_probe");

            // The caller is a syntactically valid DID that is NEVER `identity_create`'d
            // (so the bridge's identity registry does NOT host it — axis (a) must
            // reject), yet is injected as a genuine member of `caller_ctx` via the
            // actor-state membership path (so `supervisor.is_member` returns true and
            // axis (b) passes). `test_insert_member` is the test-only injection that
            // records the member into role state exactly as an executed `AddMember`
            // would, without the MLS Welcome a non-hosted DID could never complete.
            let member_but_unhosted_caller = "did:dht:z6MkMemberButUnhostedCaller001".to_owned();
            let supervisor =
                crate::runtime::supervisor(&bi).expect("supervisor must be initialized");
            supervisor
                .test_insert_member(
                    &ctx_a,
                    scp_did::DID(member_but_unhosted_caller.clone()),
                    "member",
                )
                .await
                .expect("test_insert_member should record the caller into caller_ctx membership");

            // Precondition: the supervisor MUST see the caller as a member of
            // `caller_ctx` (axis (b) passes), while the bridge's identity registry
            // does NOT host it (axis (a) is the sole remaining guard).
            assert!(
                supervisor
                    .is_member(&ctx_a, &member_but_unhosted_caller)
                    .await,
                "precondition: caller must be a genuine member of caller_ctx so axis (b) passes"
            );
            assert!(
                !crate::runtime::identity_registry_contains(&bi, &member_but_unhosted_caller),
                "precondition: caller must NOT be hosted so axis (a) is the sole guard"
            );

            let now_ms = u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap();

            // `NapiSagaResult` is not `Debug`, so destructure the `Err` terminal
            // explicitly rather than `expect_err`.
            let Err(err) = Box::pin(outlet_invoke_cross_context_saga_on(
                &bi,
                &handle_a,
                handle_b.context_id(),
                member_but_unhosted_caller, // member of caller_ctx, but NOT hosted
                outlet_id,
                r#"{"a":"x","b":"y"}"#.to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
                now_ms,
                1,
                None,
            ))
            .await
            else {
                panic!(
                    "a member-but-unhosted caller must be rejected by axis (a) before the saga runs"
                )
            };

            let msg = format!("{err}");
            assert!(
                msg.contains(codes::SAGA_13050),
                "expected caller-axis SCP-SAGA-13050, got: {msg}"
            );
            // BRIDGE-UNIQUE axis-(a) substring. Because the caller IS a member, the
            // membership axis (b) and the producer's gate 1 would BOTH pass — so the
            // axis-(b) message ("is hosted by this bridge but is not a member of") can
            // never appear here. The ONLY rejection that fits is axis (a). Asserting
            // its exact substring makes this test fail closed iff
            // `enforce_caller_principal_binding`'s `identity_registry_contains` check
            // is removed.
            assert!(
                msg.contains("is not an identity hosted by this bridge instance"),
                "message must be the BRIDGE axis-(a) hosted-here rejection, got: {msg}"
            );
        }
    }
}
