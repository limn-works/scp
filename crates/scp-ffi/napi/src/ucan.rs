//! napi-rs bridge for UCAN operations.
//!
//! Exposes UCAN token management to JavaScript:
//!
//! - `ucan_validate` — Validate a UCAN token for a required capability.
//! - `ucan_mint` — Mint a new UCAN token for a context member with real
//!   Ed25519 signing delegated to the creator identity's retained
//!   `KeyCustody` (in-memory OR production callback custody).
//! - `ucan_revoke` — Refuses with `SCP-PERM-3031` until SCP-055 builds the
//!   revocation Commit.
//!
//! # Validation pipeline
//!
//! `ucan_validate` delegates to `scp_core::crypto::ucan::validate::validate_ucan`,
//! which implements the full 11-step UCAN validation pipeline from ADR-016:
//!
//! 1. Parse JWT-format UCAN token.
//! 2. Verify Ed25519 signature via DID resolver.
//! 3. Verify delegation chain integrity (proof chain traversal).
//! 4. Verify root issuer is context creator.
//! 5. Verify audience matches presenting agent.
//! 6. Verify token capabilities include the required capability.
//! 7. Verify delegation attenuation (child <= parent capabilities).
//! 8. Verify capability is within context ceiling.
//! 9. Validate nonce (format, freshness, uniqueness).
//! 10. Check revocation list.
//! 11. Verify expiry and time bounds.
//!
//! See ADR-016 (UCAN Enforcement) and ADR-022 in `.docs/adrs/`.

use scp_ffi_common::error_codes as codes;
use std::collections::HashMap;

use napi_derive::napi;
use scp_core::crypto::ucan::mint::{MintParams, mint_ucan};
use scp_ffi_common::validate::{validate_capability_uri, validate_did, validate_ucan_token};

use scp_core::crypto::ucan::UcanError as CoreUcanError;

use scp_core::crypto::ucan::capability::CapabilityUri;
use scp_core::crypto::ucan::validate::{
    CapabilityValidation, DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, ValidationContext, evaluate_ucan,
    parse_ucan, validate_ucan,
};

use scp_ffi_common::{
    BridgeNonceTracker, BridgeProofResolver, BridgeRevocationChecker, DispatchDidResolver,
};

use crate::context::NapiContextHandle;
use crate::decrement_handle_count;
use crate::error::ScpNapiError;
use crate::increment_handle_count;
use crate::runtime::NapiBridgeInstance;

// ---------------------------------------------------------------------------
// NapiUcanTokenData — UCAN token metadata record
// ---------------------------------------------------------------------------

/// A UCAN token with metadata accessible to SDK consumers.
///
/// Exposes the token's decoded claims without the raw JWT bytes. The
/// encoded JWT is held internally for future validation operations.
///
/// See ADR-016 and spec section 10 (UCAN).
#[napi(object)]
pub struct NapiUcanTokenData {
    /// Unique token identifier (derived from the UCAN nonce).
    pub token_id: String,
    /// Issuer DID — the entity that created and signed this token.
    pub issuer: String,
    /// Audience DID — the entity this token is delegated to.
    pub audience: String,
    /// Capability URIs granted by this token
    /// (e.g., `"scp:ctx:abc123/messages:write"`).
    pub capabilities: Vec<String>,
    /// Expiry timestamp (seconds since Unix epoch). `null` = no expiry.
    pub expires_at: Option<f64>,
}

// ---------------------------------------------------------------------------
// NapiUcanToken — opaque JS class for UCAN token handles
// ---------------------------------------------------------------------------

/// Opaque handle to a UCAN token.
///
/// Exposes token metadata without leaking raw JWT or signature bytes.
///
/// # JS usage
///
/// ```js
/// const token = await ucanMint(ctx, memberDid, ["scp:ctx:.../messages:write"]);
/// console.log(token.tokenId);        // "ucan-..."
/// console.log(token.capabilities);   // ["scp:ctx:.../messages:write"]
/// ```
#[napi]
pub struct NapiUcanToken {
    /// Stable token metadata.
    pub(crate) data: NapiUcanTokenData,
    /// Raw encoded JWT string — retained for validation and delegation operations.
    encoded: String,
    /// `NapiBridgeInstance` id that minted this token — used for handle
    /// affinity checks at every FFI entry point. Mismatches are rejected
    /// with `SCP-PERM-3030`.
    pub(crate) instance_id: u64,
}

#[napi]
impl NapiUcanToken {
    /// Returns the token's metadata record.
    #[napi(getter, js_name = "tokenData")]
    #[must_use]
    pub fn token_data(&self) -> NapiUcanTokenData {
        NapiUcanTokenData {
            token_id: self.data.token_id.clone(),
            issuer: self.data.issuer.clone(),
            audience: self.data.audience.clone(),
            capabilities: self.data.capabilities.clone(),
            expires_at: self.data.expires_at,
        }
    }

    /// Returns the token's unique ID.
    ///
    /// Exposed as both `id` (matching the SDK `UcanToken` interface) and
    /// `tokenId` (legacy alias for backward compatibility).
    #[napi(getter)]
    #[must_use]
    pub fn id(&self) -> String {
        self.data.token_id.clone()
    }

    /// Returns the token's unique ID (legacy alias for `id`).
    #[napi(getter, js_name = "tokenId")]
    #[must_use]
    pub fn token_id(&self) -> String {
        self.data.token_id.clone()
    }

    /// Returns the encoded JWT string for this token.
    ///
    /// Needed for delegation (`delegateUcan` passes `originalToken.encoded`)
    /// and revocation operations.
    #[napi(getter)]
    #[must_use]
    pub fn encoded(&self) -> String {
        self.encoded.clone()
    }

    /// Returns the issuer DID.
    #[napi(getter)]
    #[must_use]
    pub fn issuer(&self) -> String {
        self.data.issuer.clone()
    }

    /// Returns the audience DID.
    #[napi(getter)]
    #[must_use]
    pub fn audience(&self) -> String {
        self.data.audience.clone()
    }

    /// Returns the list of capability URIs granted by this token.
    #[napi(getter)]
    #[must_use]
    pub fn capabilities(&self) -> Vec<String> {
        self.data.capabilities.clone()
    }

    /// Returns the expiry timestamp (seconds since epoch) or `null` if no expiry.
    #[napi(getter, js_name = "expiresAt")]
    #[must_use]
    #[allow(clippy::missing_const_for_fn)] // napi getter cannot be const
    pub fn expires_at(&self) -> Option<f64> {
        self.data.expires_at
    }
}

impl Drop for NapiUcanToken {
    fn drop(&mut self) {
        decrement_handle_count();
    }
}

// ---------------------------------------------------------------------------
// NapiCapabilityValidation
// ---------------------------------------------------------------------------

/// Structured, side-effect-free result of evaluating a UCAN token.
///
/// Mirrors scp-core's [`CapabilityValidation`] — the diagnostic counterpart to
/// the fail-closed `ucan_validate` gate. Each boolean reflects whether the
/// corresponding pipeline stage ran and passed; the pipeline short-circuits, so
/// a field is `true` only if its stage AND every prior stage passed.
///
/// napi-rs auto-camelCases the field names for JavaScript: `tokens_valid` →
/// `tokensValid`, etc.
///
/// Unlike `ucan_validate`, evaluation records NO state (the nonce is probed
/// read-only, never recorded). See ADR-016.
//
// Six per-stage outcome flags are the mandated public shape of this diagnostic,
// mirroring scp-core's `CapabilityValidation`. They are pure data — not
// behavior-selecting flags — so the `struct_excessive_bools` suggestion (a
// state machine / two-variant enums) would obscure the API and break the flat
// named-field shape the SDK trust signal consumes.
#[allow(clippy::struct_excessive_bools)]
#[napi(object)]
#[derive(Debug, Clone, Copy)]
pub struct NapiCapabilityValidation {
    /// Step 1: the token parsed and its header/attestation set validated.
    pub tokens_valid: bool,
    /// Steps 2-7: signature, delegation chain, root issuer, audience, key
    /// scope, capability grant-match, Category-A enforcement, and attenuation
    /// all passed (whole-chain).
    pub signatures_valid: bool,
    /// Step 8: every granted capability is within the context's ceiling.
    pub within_ceiling: bool,
    /// Step 9: nonce format, freshness, and uniqueness passed (probed
    /// read-only — the nonce is NOT recorded).
    pub nonce_valid: bool,
    /// Step 10: the token's revocation CID is not on the revocation list.
    pub not_revoked: bool,
    /// Step 11: `exp`/`nbf` time bounds are valid (within clock-skew tolerance).
    pub time_bounds_valid: bool,
}

impl From<CapabilityValidation> for NapiCapabilityValidation {
    fn from(v: CapabilityValidation) -> Self {
        Self {
            tokens_valid: v.tokens_valid,
            signatures_valid: v.signatures_valid,
            within_ceiling: v.within_ceiling,
            nonce_valid: v.nonce_valid,
            not_revoked: v.not_revoked,
            time_bounds_valid: v.time_bounds_valid,
        }
    }
}

// ---------------------------------------------------------------------------
// Bridge functions
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::ucan_validate`](crate::scp::Scp::ucan_validate).
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String/Option<Vec>
pub(crate) async fn ucan_validate_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    token: String,
    capability: String,
    presenting_agent_did: String,
    proof_tokens: Option<Vec<String>>,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_ucan_token(&token).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_capability_uri(&capability).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // FAIL CLOSED (no silent security default): `presenting_agent_did` is a
    // REQUIRED parameter — never defaulted to the token's own `aud` (which would
    // make the step-5 audience check tautological and inflate trust). Validated as
    // a pure input before any state lookup / token parse — mirrors
    // `ucan_evaluate_on`. `validate_did` rejects an empty/whitespace value.
    let agent_did = presenting_agent_did.trim();
    validate_did(agent_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // The supervisor must report `Active` before this bridge touches the
    // context's revocation list or nonce tracker, and the refusal withholds
    // the lifecycle state from a caller this call has not yet authorized.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "validate a UCAN in context",
        ucan_context_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    // Ensure the context's persistent runtime state (RevocationList, NonceTracker)
    // is registered. Uses the same registry as event_log and ucan_revoke.
    crate::runtime::ensure_registered(bi, handle).map_err(napi::Error::from)?;

    // Step 1: Parse the UCAN token using scp-core's parser.
    let parsed_token = parse_ucan(&token).map_err(ScpNapiError::from)?;

    // Parse the required capability URI.
    let required_cap: CapabilityUri =
        capability
            .parse()
            .map_err(|e: CoreUcanError| ScpNapiError::Permission {
                message: format!("invalid capability URI '{capability}': {e}"),
                code: codes::PERM_3001.to_owned(),
            })?;

    // Build proof resolver from optional proof tokens.
    // build_proof_resolver keys each proof by compute_cid, the `bafyrei`-prefixed
    // SHA-256 of the encoded JWT, because the proof chain's `prf` field stores
    // that form. compute_revocation_cid hashes the same string and returns the
    // hex digest without the prefix.
    let proof_resolver = build_proof_resolver(proof_tokens.as_deref())?;

    let context_id = handle.context_id();

    // ADR-016 step 8 compares the token's grants against the context's
    // capability ceiling, and step 4 anchors the chain on the context creator.
    // Both come from the supervisor actor, so a ceiling the supervisor narrowed
    // binds the very next validation, and a context no actor serves refuses.
    let ceiling_strings = role_state.ceiling().to_ucan_string_set();

    // Run validation inside with_context to use persistent revocation list
    // and nonce tracker from the runtime registry. This ensures:
    // - Revoked tokens are rejected across calls (persistent RevocationList).
    // - Replayed nonces are detected across calls (persistent NonceTracker).
    let mut recorded = None;
    let validated = crate::runtime::with_context(bi, &context_id, |rt| {
        // Build validation context using persistent runtime state.
        // Use production DID resolver when available (#311), fallback to string-only.
        let production_resolver = crate::runtime::did_resolver(bi);
        let did_resolver =
            DispatchDidResolver::new(production_resolver.map(std::convert::AsRef::as_ref));
        let revocation_checker = BridgeRevocationChecker {
            revocation_list: &rt.core.revocation_list,
        };
        let mut nonce_adapter = BridgeNonceTracker::new(&mut rt.core.nonce_tracker, &mut recorded);

        let mut ctx = ValidationContext {
            did_resolver: &did_resolver,
            replay: scp_core::crypto::ucan::replay::ReplayDefense::Tracked(&mut nonce_adapter),
            revocation_checker: &revocation_checker,
            proof_resolver: &proof_resolver,
            ceiling: &ceiling_strings,
            context_creator_did: &role_state.creator_did,
            presenting_agent_did: agent_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            // §7.3.8: resolve caveats from the token's own signed `nb`, so
            // Step 7b narrows every outlet edge and Step 11b enforces the
            // presenting token's time-box. A non-outlet token carries
            // `nb = None`, so both caveat steps are no-ops for it.
            caveat_resolver: &scp_core::crypto::ucan::validate::TokenNbCaveatResolver,
        };

        // Execute the full 11-step validation pipeline.
        validate_ucan(&parsed_token, &required_cap, &mut ctx).map_err(ScpNapiError::from)?;

        Ok(())
    });

    // Step 9 of the pipeline records the token's nonce, so write the context's
    // nonce entries to durable storage before returning. A rejected token keeps
    // its own error: the caller is already denied, so a durability failure on
    // that path grants nothing.
    let persisted = crate::runtime::persist_ucan_nonces_blocking(bi, &context_id, recorded);
    validated.map_err(napi::Error::from)?;
    persisted.map_err(napi::Error::from)?;

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::ucan_evaluate`](crate::scp::Scp::ucan_evaluate).
///
/// Diagnostic, **side-effect-free** counterpart to [`ucan_validate_on`]: runs
/// the same 11-step ADR-016 pipeline via `evaluate_ucan` but returns a
/// structured [`NapiCapabilityValidation`] instead of throwing, and never
/// records the token's nonce (read-only probe).
///
/// `capability` is OPTIONAL: `None` (or empty) evaluates the token's intrinsic
/// validity with no invoked-capability grant-match challenge (mirroring
/// `evaluate_ucan(None, ..)`); `Some` additionally requires the token grants it.
///
/// FAIL CLOSED: `presenting_agent_did` is a REQUIRED (non-optional) parameter (no
/// silent security default). It is never defaulted to the token's own `aud` —
/// defaulting would make the step-5 audience check a tautological self-check
/// (`aud == aud`) that does NOT bind the token to any external subject, so a token
/// addressed to someone else would report `signatures_valid` (trust inflation). An
/// empty/whitespace value is rejected by `validate_did`. The SDK trust path always
/// passes the subject; raw diagnostic callers must pass an explicit presenting agent.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String/Option<Vec>
pub(crate) async fn ucan_evaluate_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    token: String,
    capability: Option<String>,
    presenting_agent_did: String,
    proof_tokens: Option<Vec<String>>,
) -> napi::Result<NapiCapabilityValidation> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_ucan_token(&token).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    // An empty/whitespace-only capability means "no challenge" — treat it as
    // absent rather than validating it as a (non-empty) URI.
    let capability = capability.filter(|c| !c.trim().is_empty());
    if let Some(ref cap) = capability {
        validate_capability_uri(cap).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    }

    // FAIL CLOSED (no silent security default): `presenting_agent_did` is a
    // REQUIRED parameter — never defaulted to the token's own `aud` (which would
    // make the step-5 audience check tautological and inflate trust). Validated as
    // a pure input before any state lookup. `validate_did` rejects an
    // empty/whitespace value.
    let agent_did = presenting_agent_did.trim();
    validate_did(agent_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // The supervisor must report `Active` before this bridge touches the
    // context's revocation list or nonce tracker, and the refusal withholds
    // the lifecycle state from a caller this call has not yet authorized.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "evaluate a UCAN in context",
        ucan_context_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    // Ensure the context's persistent runtime state (RevocationList, NonceTracker)
    // is registered. Uses the same registry as event_log and ucan_revoke.
    crate::runtime::ensure_registered(bi, handle).map_err(napi::Error::from)?;

    // Step 1: Parse the UCAN token using scp-core's parser.
    let parsed_token = parse_ucan(&token).map_err(ScpNapiError::from)?;

    // Parse the optional required capability URI. `None` => intrinsic-validity
    // diagnostic (no invoked-capability grant-match challenge).
    let required_cap: Option<CapabilityUri> = capability
        .as_deref()
        .map(|cap| {
            cap.parse::<CapabilityUri>()
                .map_err(|e: CoreUcanError| ScpNapiError::Permission {
                    message: format!("invalid capability URI '{cap}': {e}"),
                    code: codes::PERM_3001.to_owned(),
                })
        })
        .transpose()?;

    // Build proof resolver from optional proof tokens.
    let proof_resolver = build_proof_resolver(proof_tokens.as_deref())?;

    let context_id = handle.context_id();

    let ceiling_strings = role_state.ceiling().to_ucan_string_set();

    // evaluate_ucan takes `&ValidationContext` and is read-only — it probes the
    // nonce tracker via check_replay but never records, so the persistent
    // NonceTracker is not mutated.
    let result = crate::runtime::with_context(bi, &context_id, |rt| {
        let production_resolver = crate::runtime::did_resolver(bi);
        let did_resolver =
            DispatchDidResolver::new(production_resolver.map(std::convert::AsRef::as_ref));
        let revocation_checker = BridgeRevocationChecker {
            revocation_list: &rt.core.revocation_list,
        };
        let mut never_recorded = None;
        let mut nonce_adapter =
            BridgeNonceTracker::new(&mut rt.core.nonce_tracker, &mut never_recorded);

        let ctx = ValidationContext {
            did_resolver: &did_resolver,
            replay: scp_core::crypto::ucan::replay::ReplayDefense::Tracked(&mut nonce_adapter),
            revocation_checker: &revocation_checker,
            proof_resolver: &proof_resolver,
            ceiling: &ceiling_strings,
            context_creator_did: &role_state.creator_did,
            presenting_agent_did: agent_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            // §7.3.8: resolve caveats from the token's own signed `nb`, so
            // Step 7b narrows every outlet edge and Step 11b enforces the
            // presenting token's time-box. A non-outlet token carries
            // `nb = None`, so both caveat steps are no-ops for it.
            caveat_resolver: &scp_core::crypto::ucan::validate::TokenNbCaveatResolver,
        };

        Ok(evaluate_ucan(&parsed_token, required_cap.as_ref(), &ctx))
    })
    .map_err(napi::Error::from)?;

    Ok(NapiCapabilityValidation::from(result))
}

// ---------------------------------------------------------------------------
// NapiInvocationCaveats — the §7.3.8 caveat set a mint or delegation signs
// ---------------------------------------------------------------------------

/// A sliding-window rate cap (§7.3.8 `RateWindow`). Surfaced to TypeScript as
/// `RateWindow`.
#[napi(object, js_name = "RateWindow")]
#[derive(Debug, Clone, Copy)]
pub struct NapiRateWindow {
    /// Maximum calls within the window.
    pub max: u32,
    /// Sliding window length in seconds, in `[1, 86400]`.
    pub window_secs: u32,
}

/// The invocation caveats a UCAN mint or delegation signs into `nb`.
///
/// Spec `07-trust-validation-and-capabilities.md` §7.3.8, "Caller-supplied
/// caveats at mint". Surfaced to TypeScript as `InvocationCaveats`.
///
/// Every field is optional; an absent field is absent from a root's `nb` and
/// inherits the parent's value in a delegation. The `u64` fields cross as JS
/// `bigint` so the whole range round-trips exactly. The bridge converts the
/// object through `scp_ffi_common::caveats::invocation_caveats`, so the masks,
/// the schema text and the target DIDs refuse exactly as on the other bridges.
#[napi(object, js_name = "InvocationCaveats")]
pub struct NapiInvocationCaveats {
    /// Per-invocation economic ceiling, in the smallest currency unit.
    pub amount_max_per_call: Option<napi::bindgen_prelude::BigInt>,
    /// Cumulative ceiling across invocations, in the smallest currency unit.
    pub amount_max_cumulative: Option<napi::bindgen_prelude::BigInt>,
    /// Unix seconds before which the token is not valid.
    pub valid_from: Option<napi::bindgen_prelude::BigInt>,
    /// Unix seconds after which the token is not valid.
    pub valid_until: Option<napi::bindgen_prelude::BigInt>,
    /// 24-bit UTC-hour mask; a bit at 24 or above refuses with `SCP-OUTLET-6114`.
    pub hours_of_day: Option<u32>,
    /// 7-bit weekday mask, bit 0 Sunday; a bit at 7 or above refuses with
    /// `SCP-OUTLET-6114`.
    pub days_of_week: Option<u32>,
    /// Absolute invocation cap.
    pub max_calls: Option<napi::bindgen_prelude::BigInt>,
    /// Sliding-window rate cap.
    pub rate_window: Option<NapiRateWindow>,
    /// The JSON text of a JSON Schema narrowing the parent's `inputSchema`.
    pub input_schema: Option<String>,
    /// Payment adapter identifiers the invocation may use.
    pub allowed_adapters: Option<Vec<String>>,
    /// Peer DIDs a cross-context invocation may target.
    pub allowed_target_dids: Option<Vec<String>>,
    /// The Query/Action amplification pin.
    pub origin_kind: Option<crate::outlets::NapiOutletKind>,
}

/// Reads the caveats object a JS caller passes to `ucanMint` or
/// `ucanDelegate`, refusing a property name outside the twelve camelCase
/// §7.3.8 fields, or outside `max` and `windowSecs` inside `rateWindow`, with
/// `SCP-VALID-7005` (spec 07 §7.3.8 "Caller-supplied caveats at mint", rule
/// 5). The bridge checks the names itself, so a caller that skips the SDK
/// helper gets the same refusal: the typed record conversion alone drops an
/// unknown property.
///
/// # Errors
///
/// `SCP-VALID-7005` for an unknown property name, and the record
/// conversion's error for a value of the wrong type.
pub(crate) fn napi_caveats_from_object(
    caveats: &napi::bindgen_prelude::Object<'_>,
) -> napi::Result<NapiInvocationCaveats> {
    use napi::bindgen_prelude::{FromNapiValue, JsValue, Object};
    use scp_ffi_common::caveats::{CAVEAT_FIELD_NAMES_CAMEL, refuse_unknown_caveat_keys};

    let refuse = |err| {
        napi::Error::from(match err {
            scp_ffi_common::caveats::CaveatsInputError::Invalid { message, code } => {
                ScpNapiError::Validation {
                    message,
                    code: code.to_owned(),
                }
            }
            scp_ffi_common::caveats::CaveatsInputError::MintLimit(mint) => {
                ScpNapiError::from(CoreUcanError::CaveatMintLimit(mint))
            }
        })
    };
    let keys = Object::keys(caveats)?;
    refuse_unknown_caveat_keys(keys.iter().map(String::as_str), &CAVEAT_FIELD_NAMES_CAMEL)
        .map_err(refuse)?;
    if let Some(window) = caveats.get::<Object<'_>>("rateWindow")? {
        let window_keys = Object::keys(&window)?;
        refuse_unknown_caveat_keys(
            window_keys.iter().map(String::as_str),
            &["max", "windowSecs"],
        )
        .map_err(refuse)?;
    }
    let raw = caveats.value();
    // SAFETY: `raw` is the live `napi_value` of the object the call received,
    // on the env that call runs in.
    unsafe { NapiInvocationCaveats::from_napi_value(raw.env, raw.value) }
}

/// Converts a JS `bigint` caveat field to an exact `u64`, refusing a negative
/// value or one past `u64` with `SCP-VALID-7005`.
fn caveat_u64(
    value: Option<&napi::bindgen_prelude::BigInt>,
    field: &str,
) -> Result<Option<u64>, scp_ffi_common::caveats::CaveatsInputError> {
    value
        .map(|big| {
            let (signed, value, lossless) = big.get_u64();
            if signed || !lossless {
                return Err(scp_ffi_common::caveats::invalid_caveat_field(
                    field,
                    "a non-negative bigint below 2n ** 64n",
                ));
            }
            Ok(value)
        })
        .transpose()
}

/// Converts the caveats object a JS caller passes to `ucanMint` or
/// `ucanDelegate` into the core `InvocationCaveats`, carrying every field
/// across unchanged.
///
/// # Errors
///
/// `SCP-OUTLET-6114` for a mask with a bit outside its width, and
/// `SCP-VALID-7002` / `SCP-VALID-7005` for schema text that is not JSON, a
/// target that is not a DID, or a `bigint` outside `u64`.
pub(crate) fn invocation_caveats_from_napi(
    caveats: NapiInvocationCaveats,
) -> napi::Result<scp_core::trust::caveats::InvocationCaveats> {
    use scp_ffi_common::caveats::{CaveatsInput, CaveatsInputError, invocation_caveats};

    let convert = || -> Result<_, CaveatsInputError> {
        invocation_caveats(CaveatsInput {
            amount_max_per_call: caveat_u64(
                caveats.amount_max_per_call.as_ref(),
                "amountMaxPerCall",
            )?,
            amount_max_cumulative: caveat_u64(
                caveats.amount_max_cumulative.as_ref(),
                "amountMaxCumulative",
            )?,
            valid_from: caveat_u64(caveats.valid_from.as_ref(), "validFrom")?,
            valid_until: caveat_u64(caveats.valid_until.as_ref(), "validUntil")?,
            hours_of_day: caveats.hours_of_day,
            days_of_week: caveats.days_of_week,
            max_calls: caveat_u64(caveats.max_calls.as_ref(), "maxCalls")?,
            rate_window: caveats.rate_window.map(|w| (w.max, w.window_secs)),
            input_schema: caveats.input_schema.clone(),
            allowed_adapters: caveats.allowed_adapters.clone(),
            allowed_target_dids: caveats.allowed_target_dids.clone(),
            origin_kind: caveats.origin_kind.map(Into::into),
        })
    };
    convert().map_err(|err| {
        napi::Error::from(match err {
            CaveatsInputError::MintLimit(mint) => {
                ScpNapiError::from(CoreUcanError::CaveatMintLimit(mint))
            }
            CaveatsInputError::Invalid { message, code } => ScpNapiError::Validation {
                message,
                code: code.to_owned(),
            },
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::ucan_mint`](crate::scp::Scp::ucan_mint).
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String/Vec/Option<Vec>
pub(crate) async fn ucan_mint_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    member_did: String,
    capabilities: Vec<String>,
    proofs: Option<Vec<String>>,
    caveats: Option<NapiInvocationCaveats>,
) -> napi::Result<NapiUcanToken> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&member_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    if let Some(ref tokens) = proofs {
        for t in tokens {
            validate_ucan_token(t).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
        }
    }
    let caveats = caveats.map(invocation_caveats_from_napi).transpose()?;

    // The supervisor must report `Active` before this bridge issues a token for
    // the context, because a context the supervisor stopped serving grants no
    // new authority.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "mint a UCAN in context",
        ucan_context_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    let context_id = handle.context_id();

    // The issuer is the context creator, and the ceiling bounds what a mint may
    // grant. Both come from the supervisor actor: a ceiling the supervisor
    // narrowed binds the next mint, and a context no actor serves refuses. The
    // handle's `ceiling` records what THIS bridge saw when it built the handle,
    // so a mint that read it granted what the supervisor had already withdrawn,
    // and a mint that widened an empty handle ceiling to `default_ceiling()`
    // granted capabilities the context never held.
    let creator_did = role_state.creator_did.clone();
    let ceiling = Some(role_state.ceiling().to_ucan_string_set());

    // Resolve the custody and the Active Signing Key from THIS instance's
    // identity registry under the live creator DID, never off the handle. The
    // handle carries the custody of whoever built it, so signing with that
    // custody while issuing as the live creator would mint a token whose `iss`
    // names one principal and whose signature belongs to another. Custody is
    // retained for an in-memory identity and for a production callback custody
    // (`identityCreateWithCustody`) alike.
    let (custody, signing_key) = crate::runtime::with_identity(bi, &creator_did, |entry| {
        Ok((
            std::sync::Arc::clone(&entry.custody),
            entry.identity.active_signing_key,
        ))
    })
    .map_err(|_| {
        napi::Error::from(ScpNapiError::Identity {
            message: format!(
                "UCAN minting requires retained signing custody — this bridge instance hosts \
                 no identity for context creator '{creator_did}'"
            ),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;

    let params = MintParams {
        issuer_did: &creator_did,
        issuer_key: &signing_key,
        audience_did: &member_did,
        context_id: &context_id,
        capabilities: &capabilities,
        lifetime_secs: 3600, // 1 hour default
        not_before: None,
        proofs: proofs.unwrap_or_default(),
        facts: None,
        key_scope: None,
        signing_key_id: None,
        ceiling,
        caveats,
    };

    // Sign the token by delegating to the retained `KeyCustody` via scp-core.
    // napi-rs async functions already run on the tokio runtime, so we can
    // await directly without spawning a separate task.
    let token = mint_ucan(&params, custody.as_ref(), &scp_clock::SystemClock)
        .await
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    let data = NapiUcanTokenData {
        token_id: token.payload.nnc.clone(),
        issuer: token.payload.iss.clone(),
        audience: token.payload.aud.clone(),
        capabilities: token.payload.att.iter().map(|a| a.with.clone()).collect(),
        #[allow(clippy::cast_precision_loss)] // Unix timestamp seconds fit in f64 mantissa for centuries.
        expires_at: Some(token.payload.exp as f64),
    };

    increment_handle_count();
    Ok(NapiUcanToken {
        data,
        encoded: token.encoded,
        instance_id: bi.instance_id(),
    })
}

/// Per-bridge-instance implementation of [`Scp::ucan_delegate`](crate::scp::Scp::ucan_delegate).
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String/Vec
pub(crate) async fn ucan_delegate_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    delegator_did: String,
    delegatee_did: String,
    parent_token: String,
    capabilities: Vec<String>,
    caveats: Option<NapiInvocationCaveats>,
) -> napi::Result<NapiUcanToken> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&delegator_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&delegatee_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_ucan_token(&parent_token).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    for cap in &capabilities {
        validate_capability_uri(cap).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    }
    let caveats = caveats.map(invocation_caveats_from_napi).transpose()?;

    use scp_core::crypto::ucan::Attenuation;
    use scp_core::crypto::ucan::mint::{DelegateParams, delegate_ucan};
    use scp_core::crypto::ucan::validate::parse_ucan;

    // The supervisor must report `Active` before this bridge issues a token for
    // the context, because a context the supervisor stopped serving grants no
    // new authority.
    let role_state = crate::runtime::active_role_state_before_authz(
        bi,
        &handle.context_id(),
        "delegate a UCAN in context",
        ucan_context_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    // Delegation is available for any context whose delegator identity retains
    // custody — in-memory OR a production callback custody
    // (`identityCreateWithCustody`). The delegator's key is looked up from the
    // identity registry below (NOT the context creator's key).
    let context_id = handle.context_id();

    // Parse the parent token.
    let parsed_parent = parse_ucan(&parent_token).map_err(ScpNapiError::from)?;

    // Defense-in-depth: verify delegator DID matches parent token's audience.
    // The delegator must be the audience of the parent token to form a valid
    // delegation chain (iss/aud linkage). scp-core enforces this too, but
    // catching it at the bridge level provides clearer error messages.
    if delegator_did != parsed_parent.payload.aud {
        return Err(napi::Error::from(ScpNapiError::Permission {
            message: format!(
                "delegator DID '{}' does not match parent token audience '{}'",
                delegator_did, parsed_parent.payload.aud
            ),
            code: codes::PERM_3001.to_owned(),
        }));
    }

    // Build attenuated capabilities from the capability URI strings.
    // Use CapabilityUri::from_str for validated parsing instead of ad-hoc
    // string splitting.
    let attenuations: Vec<Attenuation> = capabilities
        .iter()
        .map(|cap| {
            let cap_uri_str = if cap.starts_with("scp:ctx:") {
                cap.clone()
            } else {
                format!("scp:ctx:{context_id}/{cap}")
            };
            let parsed: CapabilityUri =
                cap_uri_str
                    .parse()
                    .map_err(|e: CoreUcanError| ScpNapiError::Permission {
                        message: format!("invalid capability URI '{cap_uri_str}': {e}"),
                        code: scp_ffi_common::ucan_errors::ucan_error_code(&e).to_owned(),
                    })?;
            Ok(Attenuation {
                with: cap_uri_str,
                can: parsed.action().to_owned(),
            })
        })
        .collect::<Result<Vec<_>, ScpNapiError>>()
        .map_err(napi::Error::from)?;

    // The ceiling bounds what a delegation may carry. It comes from the
    // supervisor actor, so a ceiling the supervisor narrowed binds the next
    // delegation, and it is never the handle's copy widened to
    // `default_ceiling()` when that copy is empty.
    let ceiling = Some(role_state.ceiling().to_ucan_string_set());

    // Look up the DELEGATOR's identity from the global identity registry.
    // This is critical: the delegation must be signed with the delegator's
    // Ed25519 key, NOT the context creator's key. The previous code used
    // `handle.signing_key` (the context creator's key), which would produce
    // tokens with invalid signatures when the delegator is not the creator.
    let token = crate::runtime::with_identity(bi, &delegator_did, |entry| {
        let params = DelegateParams {
            parent_token: &parsed_parent,
            delegator_did: &delegator_did,
            delegator_key: &entry.identity.active_signing_key,
            delegatee_did: &delegatee_did,
            attenuated_capabilities: &attenuations,
            lifetime_secs: 3600,
            facts: None,
            key_scope: None,
            signing_key_id: None,
            ceiling: ceiling.clone(),
            caveats: caveats.clone(),
        };

        // napi-rs async functions run on the tokio runtime, but
        // `with_identity` holds a DashMap ref guard (sync), so the delegation
        // is driven synchronously; waits on no context actor.
        crate::block_on_shared(async {
            delegate_ucan(&params, entry.custody.as_ref(), &scp_clock::SystemClock).await
        })?
        .map_err(ScpNapiError::from)
    })
    .map_err(napi::Error::from)?;

    let data = NapiUcanTokenData {
        token_id: token.payload.nnc.clone(),
        issuer: token.payload.iss.clone(),
        audience: token.payload.aud.clone(),
        capabilities: token.payload.att.iter().map(|a| a.with.clone()).collect(),
        #[allow(clippy::cast_precision_loss)]
        expires_at: Some(token.payload.exp as f64),
    };

    increment_handle_count();
    Ok(NapiUcanToken {
        data,
        encoded: token.encoded,
        instance_id: bi.instance_id(),
    })
}

/// Per-bridge-instance implementation of [`Scp::ucan_revoke`](crate::scp::Scp::ucan_revoke).
///
/// Refuses every revocation. In a context with an MLS group a revocation
/// travels as one Commit that carries a `TokenRevoked` leaf, and the revoker
/// denies the token from the moment it builds that Commit
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 "With a revocation";
/// ADR-066 decision 28). No code builds that Commit yet (SCP-055), so this
/// checks the handle, the input and the context's lifecycle and then refuses
/// with `SCP-PERM-3031`, changing no state.
///
/// # Errors
///
/// `SCP-PERM-3030` for a handle from another instance, a validation error
/// for a malformed token or DID, `SCP-CTX-2023` when the supervisor does not
/// report the context `Active`, and otherwise [`ScpNapiError::Permission`]
/// with `SCP-PERM-3031`.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn ucan_revoke_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    token: String,
    revoker_did: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_ucan_token(&token).map_err(ScpNapiError::from)?;
    validate_did(&revoker_did).map_err(ScpNapiError::from)?;

    // The supervisor must report `Active`, and the refusal withholds the
    // lifecycle state from a caller this call has not authorized. The PyO3
    // and UniFFI bridges run this same lifecycle-only gate before the same
    // refusal.
    let context_id = handle.context_id();
    crate::runtime::require_active_context_before_authz(
        bi,
        &context_id,
        "revoke a UCAN in context",
        ucan_context_refusal,
    )
    .await
    .map_err(napi::Error::from)?;

    // Stub — see SCP-055
    Err(ScpNapiError::Permission {
        message: format!(
            "UCAN revocation unavailable: no revocation Commit can be built for context '{context_id}'"
        ),
        code: codes::PERM_3031.to_owned(),
    }
    .into())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Builds the refusal every UCAN entry point reports when its pre-authorization
/// gate fails: [`ScpNapiError::Context`] with `SCP-CTX-2023`, which the
/// TypeScript SDK surfaces as `ContextError`.
fn ucan_context_refusal(message: String) -> ScpNapiError {
    ScpNapiError::Context {
        message,
        code: codes::CTX_2023.to_owned(),
    }
}

/// Builds a [`BridgeProofResolver`] from optional encoded proof token strings.
///
/// Parses each proof token and indexes it by its CID (SHA-256 of the encoded
/// JWT via `compute_cid`) so that the delegation chain verifier can resolve
/// proof references. Uses `compute_cid` (not `compute_revocation_cid`) because
/// the CID must match what was stored in the UCAN `prf` field during minting.
pub(crate) fn build_proof_resolver(
    proof_tokens: Option<&[String]>,
) -> Result<BridgeProofResolver, ScpNapiError> {
    let mut proofs = HashMap::new();

    if let Some(tokens) = proof_tokens {
        for encoded in tokens {
            let token = parse_ucan(encoded).map_err(ScpNapiError::from)?;
            // compute_cid and compute_revocation_cid both hash the encoded JWT
            // string. compute_cid prefixes the 64 hex characters with
            // `bafyrei`, and compute_revocation_cid returns them bare. A
            // proof-chain key is the `bafyrei` form, so this call uses
            // compute_cid.
            let cid = scp_core::crypto::ucan::mint::compute_cid(&token);
            proofs.insert(cid, token);
        }
    }

    Ok(BridgeProofResolver { proofs })
}

/// Convenience alias that mirrors the `PyO3` bridge naming convention.
///
/// Builds a [`BridgeProofResolver`] from optional encoded proof token strings.
pub(crate) fn build_proof_resolver_from_tokens(
    proof_tokens: Option<&[String]>,
) -> Result<BridgeProofResolver, ScpNapiError> {
    build_proof_resolver(proof_tokens)
}

/// Encodes a byte slice as lowercase hexadecimal.
#[cfg(test)]
fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::iter_on_single_items,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use scp_clock::Clock;
    use scp_core::crypto::ucan::UcanToken;
    use scp_core::crypto::ucan::validate::{
        DidResolver, NonceTracker as NonceTrackerTrait, ProofResolver, RevocationChecker,
    };
    use scp_ffi_common::BridgeDidResolver;

    // -----------------------------------------------------------------------
    // BridgeDidResolver
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_did_resolver_resolves_did_dht() {
        let pk_bytes: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        let did = format!("did:dht:z{}", zbase32::encode(&pk_bytes));

        let resolver = BridgeDidResolver;
        let result = resolver.resolve_public_key(&did).unwrap();
        assert_eq!(result, pk_bytes);
    }

    #[test]
    fn bridge_did_resolver_resolves_did_key_hex() {
        let pk_bytes: [u8; 32] = [0xab; 32];
        let hex = encode_hex(&pk_bytes);
        let did = format!("did:key:{hex}");

        let resolver = BridgeDidResolver;
        let result = resolver.resolve_public_key(&did).unwrap();
        assert_eq!(result, pk_bytes);
    }

    #[test]
    fn bridge_did_resolver_rejects_unknown_method() {
        let resolver = BridgeDidResolver;
        let result = resolver.resolve_public_key("did:web:example.com");
        assert!(result.is_err());
    }

    #[test]
    fn bridge_did_resolver_rejects_invalid_zbase32() {
        let resolver = BridgeDidResolver;
        let result = resolver.resolve_public_key("did:dht:zinvalid");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // BridgeRevocationChecker
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_revocation_checker_not_revoked() {
        let list = scp_core::crypto::ucan::revoke::RevocationList::new("ctx-test".to_owned());
        let checker = BridgeRevocationChecker {
            revocation_list: &list,
        };
        assert!(!checker.is_revoked("some-cid"));
    }

    #[test]
    fn bridge_revocation_checker_detects_revoked() {
        let mut list = scp_core::crypto::ucan::revoke::RevocationList::new("ctx-test".to_owned());
        list.revoke("revoked-cid".to_owned());
        let checker = BridgeRevocationChecker {
            revocation_list: &list,
        };
        assert!(checker.is_revoked("revoked-cid"));
    }

    // -----------------------------------------------------------------------
    // BridgeProofResolver
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_proof_resolver_returns_stored_token() {
        let token = UcanToken {
            header: scp_core::crypto::ucan::UcanHeader::new(),
            payload: scp_core::crypto::ucan::UcanPayload {
                iss: "did:dht:zCreator".to_owned(),
                aud: "did:dht:zMember".to_owned(),
                exp: 1_700_000_000,
                nbf: None,
                nnc: "0-aabbccdd11223344aabbccdd11223344".to_owned(),
                att: vec![],
                prf: vec![],
                fct: None,
                nb: None,
            },
            signature: vec![0u8; 64],
            encoded: "h.p.s".to_owned(),
        };

        let cid = "test-cid".to_owned();
        let resolver = BridgeProofResolver {
            proofs: [(cid.clone(), token.clone())].into_iter().collect(),
        };

        let result = resolver.resolve_proof(&cid).unwrap();
        assert_eq!(result.payload.iss, token.payload.iss);
    }

    #[test]
    fn bridge_proof_resolver_rejects_missing_cid() {
        let resolver = BridgeProofResolver {
            proofs: HashMap::new(),
        };
        let result = resolver.resolve_proof("nonexistent-cid");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // BridgeNonceTracker adapter
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_nonce_tracker_delegates_to_inner() {
        use scp_clock::SystemClock;

        let mut tracker =
            scp_core::crypto::ucan::nonce::NonceTracker::new("ctx-test".to_owned(), SystemClock);

        let now_millis = scp_clock::SystemClock.now_millis();
        let now_secs = now_millis / 1000;
        let nonce = format!("{now_millis}-aabbccdd11223344aabbccdd11223344");
        let expiry = now_secs + 3600;

        let mut recorded = None;
        let mut adapter = BridgeNonceTracker::new(&mut tracker, &mut recorded);

        // First check should succeed.
        assert!(adapter.check_and_record(&nonce, expiry).is_ok());

        // Replay should fail.
        let result = adapter.check_and_record(&nonce, expiry);
        assert!(matches!(result, Err(CoreUcanError::NonceReused(_))));
    }

    // -----------------------------------------------------------------------
    // build_proof_resolver
    // -----------------------------------------------------------------------

    #[test]
    fn build_proof_resolver_handles_empty_input() {
        let resolver = build_proof_resolver(None).unwrap();
        assert!(resolver.proofs.is_empty());
    }

    #[test]
    fn build_proof_resolver_handles_empty_slice() {
        let tokens: Vec<String> = vec![];
        let resolver = build_proof_resolver(Some(&tokens)).unwrap();
        assert!(resolver.proofs.is_empty());
    }

    // -----------------------------------------------------------------------
    // BridgeDidResolver rejects malformed did:key hex
    //
    // These three cases drive `BridgeDidResolver::resolve_public_key`, one
    // production entry point this bridge hands to UCAN validation. An earlier
    // trio asserted on `hex::encode` and `hex::decode` directly, which pinned
    // behaviour of a third-party crate and left every bridge symbol free to
    // change.
    // -----------------------------------------------------------------------

    #[test]
    fn did_key_hex_roundtrips_through_bridge_did_resolver() {
        let pk_bytes = [0x01u8; 32];
        let did = format!("did:key:{}", encode_hex(&pk_bytes));

        let resolver = BridgeDidResolver;
        let public_key = resolver
            .resolve_public_key(&did)
            .expect("a 32-byte lowercase-hex did:key must resolve");
        assert_eq!(public_key, pk_bytes);
    }

    #[test]
    fn bridge_did_resolver_rejects_odd_length_did_key_hex() {
        let resolver = BridgeDidResolver;
        // 63 hex characters cannot encode 32 bytes.
        let did = format!("did:key:{}", "a".repeat(63));
        let error = resolver
            .resolve_public_key(&did)
            .expect_err("an odd-length hex body must not resolve");
        assert!(
            matches!(error, CoreUcanError::MalformedToken(_)),
            "expected MalformedToken, got {error:?}"
        );
    }

    #[test]
    fn bridge_did_resolver_rejects_non_hex_did_key_body() {
        let resolver = BridgeDidResolver;
        let did = format!("did:key:{}", "g".repeat(64));
        let error = resolver
            .resolve_public_key(&did)
            .expect_err("a body outside [0-9a-f] must not resolve");
        assert!(
            matches!(error, CoreUcanError::MalformedToken(_)),
            "expected MalformedToken, got {error:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Persistent revocation list via runtime registry
    // -----------------------------------------------------------------------

    #[test]
    fn revocation_persists_across_with_context_calls() {
        use crate::runtime;

        let bi = runtime::NapiBridgeInstance::new_napi();
        // Use a unique context ID per test to avoid cross-test interference.
        let context_id = format!("ctx-revoke-persist-{}", uuid::Uuid::new_v4());

        // Manually register a context in the runtime registry.
        runtime::register_test_context(&bi, &context_id);

        // First call: revoke a CID.
        runtime::with_context(&bi, &context_id, |rt| {
            rt.core.revocation_list.revoke("revoked-cid-123".to_owned());
            Ok(())
        })
        .unwrap();

        // Second call: verify the revocation persists.
        let is_revoked = runtime::with_context(&bi, &context_id, |rt| {
            Ok(rt.core.revocation_list.is_revoked("revoked-cid-123"))
        })
        .unwrap();

        assert!(
            is_revoked,
            "revoked token must be detected across with_context calls"
        );

        // Unrevoked CIDs should not be affected.
        let other_revoked = runtime::with_context(&bi, &context_id, |rt| {
            Ok(rt.core.revocation_list.is_revoked("other-cid-456"))
        })
        .unwrap();

        assert!(
            !other_revoked,
            "non-revoked token must not be reported as revoked"
        );
    }

    // -----------------------------------------------------------------------
    // Persistent nonce tracker via runtime registry
    // -----------------------------------------------------------------------

    #[test]
    fn nonce_replay_detected_across_with_context_calls() {
        use crate::runtime;

        let bi = runtime::NapiBridgeInstance::new_napi();
        let context_id = format!("ctx-nonce-persist-{}", uuid::Uuid::new_v4());
        runtime::register_test_context(&bi, &context_id);

        let now_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let now_secs = (now_millis / 1000) as u64;
        let nonce = format!("{now_millis}-aabbccdd11223344aabbccdd11223344");
        let expiry = now_secs + 3600;

        // First call: record the nonce — should succeed.
        let first_result = runtime::with_context(&bi, &context_id, |rt| {
            rt.core
                .nonce_tracker
                .check_and_record(&nonce, expiry)
                .map_err(|e| crate::error::ScpNapiError::Permission {
                    message: format!("nonce check failed: {e}"),
                    code: codes::PERM_3001.to_owned(),
                })
        });
        assert!(first_result.is_ok(), "first nonce use should succeed");

        // Second call: replay the same nonce — should fail.
        let second_result = runtime::with_context(&bi, &context_id, |rt| {
            rt.core
                .nonce_tracker
                .check_and_record(&nonce, expiry)
                .map_err(|e| crate::error::ScpNapiError::Permission {
                    message: format!("nonce check failed: {e}"),
                    code: codes::PERM_3001.to_owned(),
                })
        });
        assert!(
            second_result.is_err(),
            "replayed nonce must be rejected on second call"
        );

        // A different nonce should succeed.
        let different_nonce = format!("{}-bbccddee22334455bbccddee22334455", now_millis + 1);
        let third_result = runtime::with_context(&bi, &context_id, |rt| {
            rt.core
                .nonce_tracker
                .check_and_record(&different_nonce, expiry)
                .map_err(|e| crate::error::ScpNapiError::Permission {
                    message: format!("nonce check failed: {e}"),
                    code: codes::PERM_3001.to_owned(),
                })
        });
        assert!(third_result.is_ok(), "unique nonce should be accepted");
    }

    // -----------------------------------------------------------------------
    // ucan_revoke_on — the bridge operation `Scp::ucan_revoke` exports
    //
    // `ucan_revoke_on` refuses with `SCP-PERM-3031` until SCP-055 builds the
    // revocation Commit. The refusal test calls it itself, so it fails if the
    // function starts recording a revocation again.
    //
    // The module is gated on `testing` because `ucan_revoke_on` takes a real
    // `NapiContextHandle`, and only `context_create_on` mints one from a
    // `NapiIdentity`. On a build without `testing` every production
    // identity-create path fails closed (ADR-062, capability injection,
    // §Decision 6), so no identity exists, and therefore no context handle
    // exists either. `crates/scp-ffi/napi/src/outlets.rs` gates its
    // cross-context saga tests on `testing` for the same reason.
    // -----------------------------------------------------------------------
    #[cfg(feature = "testing")]
    mod ucan_revoke_wiring {
        use super::*;
        use crate::runtime;

        /// The audience DID of the token the tests mint.
        const AUDIENCE_DID: &str = "did:dht:z6MkRevocationAudience0000000001";

        /// Creates an ephemeral single-admin context owned by `owner`, whose
        /// ceiling carries the capability the refusal test mints a token for.
        async fn create_revocable_context(
            bi: &std::sync::Arc<runtime::NapiBridgeInstance>,
            owner: &crate::identity::NapiIdentity,
        ) -> NapiContextHandle {
            let params = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["messages:read", "messages:write"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            crate::context::context_create_on(bi, owner, params)
                .await
                .expect("context_create should succeed")
        }

        /// Reads the number of leaves in a context's UCAN-registry event log.
        fn event_count(bi: &runtime::NapiBridgeInstance, context_id: &str) -> u64 {
            runtime::with_context(bi, context_id, |rt| {
                Ok(scp_event_log::tree::event_count(&rt.core.event_log))
            })
            .expect("the context must be registered in the UCAN state registry")
        }

        /// Asks `BridgeRevocationChecker` — the checker `ucan_validate` reads —
        /// whether the token with `token_cid` is revoked.
        fn checker_reports_revoked(
            bi: &runtime::NapiBridgeInstance,
            context_id: &str,
            token_cid: &str,
        ) -> bool {
            runtime::with_context(bi, context_id, |rt| {
                let checker = BridgeRevocationChecker {
                    revocation_list: &rt.core.revocation_list,
                };
                Ok(checker.is_revoked(token_cid))
            })
            .expect("the context must be registered in the UCAN state registry")
        }

        /// The context's creator revokes a token it minted for
        /// [`AUDIENCE_DID`] in an `Active` context. `ucan_revoke_on` refuses
        /// with `ScpNapiError::Permission` `SCP-PERM-3031` and changes
        /// nothing: the event log keeps its leaf count, the revocation list
        /// does not name the token, and the token still validates.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ucan_revoke_on_refuses_with_perm_3031_and_changes_nothing() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);
            let owner = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner_did = owner.did();
            let handle = create_revocable_context(&bi, &owner).await;
            let context_id = handle.context_id();
            let minted = ucan_mint_on(
                &bi,
                &handle,
                AUDIENCE_DID.to_owned(),
                vec!["messages:write".to_owned()],
                None,
                None,
            )
            .await
            .expect("ucan_mint_on should succeed");
            let token = minted.encoded.clone();
            let capability = minted
                .data
                .capabilities
                .first()
                .expect("the minted token carries its capability")
                .clone();
            // Register the UCAN state before the baseline read, so the
            // baseline predates the `ucan_revoke_on` call.
            runtime::ensure_registered(&bi, &handle)
                .expect("ensure_registered should register a freshly created context");
            let events_before = event_count(&bi, &context_id);

            let err = ucan_revoke_on(&bi, &handle, token.clone(), owner_did)
                .await
                .expect_err("ucan_revoke_on must refuse while no revocation Commit can be built");
            let message = format!("{err}");
            assert!(
                message.contains(codes::PERM_3031),
                "the refusal must carry SCP-PERM-3031, got: {message}"
            );

            assert_eq!(
                event_count(&bi, &context_id),
                events_before,
                "a refused revocation must append no event-log leaf"
            );
            let token_cid = scp_core::crypto::ucan::revoke::compute_revocation_cid(&token);
            assert!(
                !checker_reports_revoked(&bi, &context_id, &token_cid),
                "a refused revocation must leave the revocation list without the token"
            );
            ucan_validate_on(
                &bi,
                &handle,
                token,
                capability,
                AUDIENCE_DID.to_owned(),
                None,
            )
            .await
            .expect("a token whose revocation was refused still validates");
        }

        /// A context the supervisor reports `Active` but this bridge holds no
        /// UCAN state for refuses with `SCP-PERM-3031`, the code the `PyO3` and
        /// `UniFFI` bridges return for the same input.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ucan_revoke_on_without_bridge_state_refuses_with_perm_3031() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);
            let owner = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner_did = owner.did();
            let handle = create_revocable_context(&bi, &owner).await;
            let context_id = handle.context_id();
            runtime::remove_context(&bi, &context_id);
            assert!(
                runtime::with_context(&bi, &context_id, |_| Ok(())).is_err(),
                "the bridge must hold no state for the context"
            );

            let err = ucan_revoke_on(&bi, &handle, "aaa.bbb.ccc".to_owned(), owner_did)
                .await
                .expect_err("ucan_revoke_on must refuse");
            let message = format!("{err}");
            assert!(
                message.contains(codes::PERM_3031),
                "the refusal must carry SCP-PERM-3031, got: {message}"
            );
        }

        /// A token that validated before a close is refused after the close
        /// released the context's UCAN state.
        ///
        /// The creator's close takes the supervisor to `Closing` and releases
        /// this bridge's `UcanContextState`; `contextFinalizeClose` then takes
        /// it to `Closed`, and the actor stays resident and still answers the
        /// role-state read. The validation must refuse, `ensure_registered` must refuse
        /// to rebuild the state and leave the registry without it, and after
        /// `readmit_context` it builds the state again.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_token_is_refused_after_a_close_released_the_ucan_state() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);
            let owner = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed");
            let owner_did = owner.did();
            let params = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["messages:read", "messages:write", "context:close"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle = crate::context::context_create_on(&bi, &owner, params)
                .await
                .expect("context_create should succeed");
            let context_id = handle.context_id();

            let minted = ucan_mint_on(
                &bi,
                &handle,
                AUDIENCE_DID.to_owned(),
                vec!["messages:write".to_owned()],
                None,
                None,
            )
            .await
            .expect("ucan_mint_on should succeed");
            let token = minted.encoded.clone();
            let capability = minted
                .data
                .capabilities
                .first()
                .expect("the minted token carries its capability")
                .clone();

            ucan_validate_on(
                &bi,
                &handle,
                token.clone(),
                capability.clone(),
                AUDIENCE_DID.to_owned(),
                None,
            )
            .await
            .expect("an unrevoked token must validate while the context is active");

            crate::context::context_close_on(&bi, &handle, owner_did)
                .await
                .expect("the creator's close should succeed");
            crate::context::context_finalize_close_on(&bi, &handle)
                .await
                .expect("finalize should take the context from closing to closed");
            assert_eq!(
                runtime::read_live_context_state(&bi, &context_id)
                    .await
                    .expect("state read"),
                Some(scp_core::context::ContextState::Closed),
                "the actor must stay resident and report closed"
            );
            assert!(
                runtime::live_role_state(&bi, &context_id).await.is_ok(),
                "the closed actor still answers the role-state read, so the role-state \
                 read cannot be what refuses the validation below"
            );

            let err = ucan_validate_on(
                &bi,
                &handle,
                token,
                capability,
                AUDIENCE_DID.to_owned(),
                None,
            )
            .await
            .expect_err("a token must not validate after the close");
            let message = format!("{err}");
            assert!(
                message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
                "the validation must refuse at the lifecycle gate, got: {message}"
            );
            assert!(
                !message.to_lowercase().contains("closed"),
                "the refusal must withhold the lifecycle state, got: {message}"
            );

            // The step a validation takes after its gate passed: a close that
            // released the state in between must leave it nothing to read.
            let err = runtime::ensure_registered(&bi, &handle)
                .expect_err("ensure_registered must not rebuild a released context's state");
            assert!(
                format!("{err}").contains("SCP-CTX-2023"),
                "the refusal must carry SCP-CTX-2023, got: {err}"
            );
            assert!(
                !runtime::ucan_registry(&bi).contains_key(&context_id),
                "a refused rebuild must leave no state in the registry"
            );

            // The ungated session close finds no session and builds no state.
            let err =
                crate::outlets::outlet_session_close_on(&bi, &handle, "no-such-session".to_owned())
                    .expect_err("a released context holds no session");
            assert!(
                err.to_string().contains(codes::OUTLET_6021),
                "the session close must report session-not-found, got: {err}"
            );
            assert!(
                !runtime::ucan_registry(&bi).contains_key(&context_id),
                "a session close must not rebuild a released context's state"
            );

            runtime::readmit_context(&bi, &context_id);
            runtime::ensure_registered(&bi, &handle)
                .expect("a readmitted context builds fresh state again");
            assert!(runtime::ucan_registry(&bi).contains_key(&context_id));
        }
    }

    // -----------------------------------------------------------------------
    // ucan_delegate_on signs with a delegator's own key (#771)
    //
    // An earlier implementation signed every delegation with
    // `handle.signing_key`, which holds whichever key created that context.
    // That produced a token whose `iss` named a delegator while its signature
    // came from a creator. This test calls `ucan_delegate_on` with a delegator
    // distinct from its context creator, then runs `ucan_evaluate_on` over
    // that delegated token, which verifies each signature against its own
    // issuer's DID. Restoring creator-key signing turns `signatures_valid`
    // false.
    //
    // Gated on `testing` for one reason `ucan_revoke_wiring` also states: only
    // `context_create_on` mints a `NapiContextHandle`, and it needs an
    // identity, which every production create path refuses on a build without
    // `testing`.
    // -----------------------------------------------------------------------
    #[cfg(feature = "testing")]
    mod ucan_delegate_wiring {
        use super::*;
        use crate::runtime;

        /// Audience of this delegated token. Delegation requires no identity
        /// on a bridge for its audience, so this DID holds none.
        const DELEGATEE_DID: &str = "did:dht:z6MkDelegationAudience000000001";

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn ucan_delegate_signs_with_delegator_key_not_creator_key() {
            let scp = crate::scp::Scp::new_in_memory_for_test();
            let bi = std::sync::Arc::clone(&scp.inner);

            let creator = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed for a context creator");
            let delegator = scp
                .run_identity_create("in_memory".to_owned(), None)
                .await
                .expect("identity_create should succeed for a delegator");
            let creator_did = creator.did();
            let delegator_did = delegator.did();
            assert_ne!(
                creator_did, delegator_did,
                "this test needs a delegator distinct from its context creator"
            );

            let params = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["messages:read", "messages:write"],
                "memoryScope": "ephemeral",
            })
            .to_string();
            let handle = crate::context::context_create_on(&bi, &creator, params)
                .await
                .expect("context_create should succeed");
            runtime::ensure_registered(&bi, &handle)
                .expect("ensure_registered should register a freshly created context");

            // A creator mints a token addressed to a delegator, so that
            // delegator may attenuate it further.
            let parent = ucan_mint_on(
                &bi,
                &handle,
                delegator_did.clone(),
                vec!["messages:write".to_owned()],
                None,
                None,
            )
            .await
            .expect("ucan_mint_on should succeed");

            let delegated = ucan_delegate_on(
                &bi,
                &handle,
                delegator_did.clone(),
                DELEGATEE_DID.to_owned(),
                parent.encoded.clone(),
                vec!["messages:write".to_owned()],
                None,
            )
            .await
            .expect("ucan_delegate_on should succeed for a parent token's audience");

            assert_eq!(
                delegated.data.issuer, delegator_did,
                "this delegated token must name its delegator as issuer"
            );

            let context_id = handle.context_id();
            let evaluation = ucan_evaluate_on(
                &bi,
                &handle,
                delegated.encoded.clone(),
                Some(format!("scp:ctx:{context_id}/messages:write")),
                DELEGATEE_DID.to_owned(),
                Some(vec![parent.encoded.clone()]),
            )
            .await
            .expect("ucan_evaluate_on should return a diagnostic result");

            assert!(
                evaluation.signatures_valid,
                "every signature in this delegation chain must verify against its own \
                 issuer's DID; a false result here means ucan_delegate_on signed with a \
                 key other than its delegator's"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Identity registry keeps two DIDs' custody providers apart
    //
    // These three tests cover `runtime::register_identity`,
    // `runtime::with_identity`, `runtime::remove_identity` and
    // `runtime::remove_identity_if_present`. They call no UCAN entry point, so
    // they establish a precondition for delegation signing rather than
    // covering it. `ucan_delegate_signs_with_delegator_key_not_creator_key`
    // below covers `ucan_delegate_on` itself.
    // -----------------------------------------------------------------------

    #[cfg(feature = "testing")]
    #[test]
    fn identity_registry_returns_correct_identity_for_different_dids() {
        use std::sync::Arc;

        use crate::identity::OpaqueInMemoryKeyCustody;
        use crate::runtime;
        use scp_identity::DidMethod;
        use scp_platform::testing::InMemoryKeyCustody;

        // Create two distinct identities (creator and delegator).
        let custody_a = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let custody_b = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody_a =
            Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
        let pre_rotation_custody_b =
            Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());

        let dht_a = scp_identity::DidDht::with_client(std::sync::Arc::new(
            scp_dht::InMemoryDhtClient::new(),
        ));
        let dht_b = scp_identity::DidDht::with_client(std::sync::Arc::new(
            scp_dht::InMemoryDhtClient::new(),
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let (identity_a, doc_a, pre_rotation_handle_a) = rt
            .block_on(dht_a.create(&*custody_a, pre_rotation_custody_a.as_ref()))
            .unwrap();
        let (identity_b, doc_b, pre_rotation_handle_b) = rt
            .block_on(dht_b.create(&*custody_b, pre_rotation_custody_b.as_ref()))
            .unwrap();

        // Verify different DIDs were generated.
        assert_ne!(
            identity_a.did, identity_b.did,
            "two identities must have different DIDs"
        );

        let did_a = identity_a.did.clone();
        let did_b = identity_b.did.clone();

        let bi = runtime::NapiBridgeInstance::new_napi();

        // Register both in the global identity registry.
        runtime::register_identity(
            &bi,
            &did_a,
            runtime::NapiIdentityEntry {
                identity: identity_a,
                custody: Arc::clone(&custody_a),
                document: doc_a,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle: pre_rotation_handle_a,
                pre_rotation_custody: pre_rotation_custody_a,
            },
        );
        runtime::register_identity(
            &bi,
            &did_b,
            runtime::NapiIdentityEntry {
                identity: identity_b,
                custody: Arc::clone(&custody_b),
                document: doc_b,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle: pre_rotation_handle_b,
                pre_rotation_custody: pre_rotation_custody_b,
            },
        );

        // Look up identity A — must get A's DID, not B's.
        let looked_up_did_a =
            runtime::with_identity(&bi, &did_a, |entry| Ok(entry.identity.did.clone())).unwrap();
        assert_eq!(
            looked_up_did_a, did_a,
            "registry must return identity A's DID for A's DID"
        );

        // Look up identity B — must get B's DID, not A's.
        let looked_up_did_b =
            runtime::with_identity(&bi, &did_b, |entry| Ok(entry.identity.did.clone())).unwrap();
        assert_eq!(
            looked_up_did_b, did_b,
            "registry must return identity B's DID for B's DID"
        );

        // Cross-check: the custody Arc pointers must be different,
        // confirming different key material is returned for each DID.
        let custody_ptr_a =
            runtime::with_identity(
                &bi,
                &did_a,
                |entry| Ok(Arc::as_ptr(&entry.custody) as usize),
            )
            .unwrap();
        let custody_ptr_b =
            runtime::with_identity(
                &bi,
                &did_b,
                |entry| Ok(Arc::as_ptr(&entry.custody) as usize),
            )
            .unwrap();
        assert_ne!(
            custody_ptr_a, custody_ptr_b,
            "different identities in the registry must have different custody providers — \
             a mismatch here indicates the delegator != creator bug class"
        );

        // Clean up: remove both identities from the registry.
        runtime::remove_identity(&bi, &did_a);
        runtime::remove_identity(&bi, &did_b);
    }

    #[cfg(feature = "testing")]
    #[test]
    fn remove_identity_cleans_up_registry() {
        use std::sync::Arc;

        use crate::identity::OpaqueInMemoryKeyCustody;
        use crate::runtime;
        use scp_identity::DidMethod;
        use scp_platform::testing::InMemoryKeyCustody;

        let custody = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody =
            Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
        let dht = scp_identity::DidDht::with_client(std::sync::Arc::new(
            scp_dht::InMemoryDhtClient::new(),
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let (identity, doc, pre_rotation_handle) = rt
            .block_on(dht.create(&*custody, pre_rotation_custody.as_ref()))
            .unwrap();
        let did = identity.did.clone();

        let bi = runtime::NapiBridgeInstance::new_napi();

        // Register the identity.
        runtime::register_identity(
            &bi,
            &did,
            runtime::NapiIdentityEntry {
                identity,
                custody: Arc::clone(&custody),
                document: doc,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );

        // Verify it is present.
        assert!(
            runtime::with_identity(&bi, &did, |_| Ok(())).is_ok(),
            "identity should be found after registration"
        );

        // Remove it.
        runtime::remove_identity(&bi, &did);

        // Verify it is gone.
        assert!(
            runtime::with_identity(&bi, &did, |_| Ok(())).is_err(),
            "identity should not be found after remove_identity"
        );
    }

    #[cfg(feature = "testing")]
    #[test]
    fn remove_identity_if_present_returns_correct_bool() {
        use std::sync::Arc;

        use crate::identity::OpaqueInMemoryKeyCustody;
        use crate::runtime;
        use scp_identity::DidMethod;
        use scp_platform::testing::InMemoryKeyCustody;

        let custody = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody =
            Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
        let dht = scp_identity::DidDht::with_client(std::sync::Arc::new(
            scp_dht::InMemoryDhtClient::new(),
        ));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let (identity, doc, pre_rotation_handle) = rt
            .block_on(dht.create(&*custody, pre_rotation_custody.as_ref()))
            .unwrap();
        let did = identity.did.clone();

        let bi = runtime::NapiBridgeInstance::new_napi();

        // Register the identity.
        runtime::register_identity(
            &bi,
            &did,
            runtime::NapiIdentityEntry {
                identity,
                custody: Arc::clone(&custody),
                document: doc,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );

        // First removal should return true.
        assert!(
            runtime::remove_identity_if_present(&bi, &did),
            "remove_identity_if_present should return true for present identity"
        );

        // Second removal should return false.
        assert!(
            !runtime::remove_identity_if_present(&bi, &did),
            "remove_identity_if_present should return false for absent identity"
        );
    }

    // -----------------------------------------------------------------------
    // Missing-signing-custody → SCP-IDENT-1017
    //
    // A context whose supervisor creator has no identity on this bridge
    // instance (an externally loaded creator retains no custody) must reject
    // UCAN mint with the canonical missing-signing-custody code, not an
    // overloaded permission/nonce code.
    //
    // NOTE: the NAPI `ucan_delegate_on` path resolves the delegator key from
    // the identity registry (`with_identity`), so its no-custody condition
    // surfaces as the registry-miss SCP-IDENT-1001, not IDENT-1017. All three
    // bridges resolve a delegator key that way, so no bridge routes delegate to
    // IDENT-1017.
    // -----------------------------------------------------------------------

    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_without_retained_custody_returns_ident_1017() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("ctx-no-custody-mint-{}", uuid::Uuid::new_v4());
        let creator_did = "did:dht:z6MkCreatorNoCustody";
        // `ucan_mint_on` gates on the actor and reads the creator off it before
        // it resolves custody, so the actor has to serve this context. The mint
        // then fails at the custody lookup, which is what this test pins.
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator_did)
            .await
            .expect("test supervisor context creation must succeed");
        let handle =
            crate::context::NapiContextHandle::test_active_on(&bi, ctx_id, creator_did.to_owned());

        let result = ucan_mint_on(
            &bi,
            &handle,
            "did:dht:z6MkMember".to_owned(),
            vec!["messages:write".to_owned()],
            None,
            None,
        )
        .await;

        let Err(err) = result else {
            panic!("mint without retained custody must fail")
        };
        let reason = err.reason.clone();
        assert!(
            reason.contains("SCP-IDENT-1017"),
            "expected SCP-IDENT-1017, got: {reason}"
        );
    }

    /// A context creator whose signing key custody no longer holds fails the
    /// mint with `SCP-CRYPTO-4006`: the runtime carries the signing failure as
    /// `UcanError::Custody`, and the bridge maps its kind.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_with_a_destroyed_signing_key_is_crypto_4006() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let creator = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let params = serde_json::json!({
            "mode": "broadcast",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:write"],
            "memoryScope": "full",
        })
        .to_string();
        let handle = crate::context::context_create_on(&bi, &creator, params)
            .await
            .expect("context_create should succeed");
        let custody = handle
            .custody
            .as_ref()
            .expect("an in-memory identity retains its custody on the handle");
        let key = handle
            .signing_key
            .expect("the handle retains the signing key");
        scp_platform::traits::KeyCustody::destroy_key(custody.as_ref(), &key)
            .await
            .expect("destroy_key should succeed");

        let Err(err) = ucan_mint_on(
            &bi,
            &handle,
            "did:dht:z6MkMember".to_owned(),
            vec!["messages:write".to_owned()],
            None,
            None,
        )
        .await
        else {
            panic!("a mint under a destroyed signing key must fail")
        };
        assert!(
            err.reason
                .contains(scp_ffi_common::error_codes::CRYPTO_4006),
            "expected SCP-CRYPTO-4006 for a destroyed signing key, got: {}",
            err.reason
        );
    }

    /// SECURITY (Finding 2). `ucan_evaluate` MUST reject an empty/whitespace
    /// `presenting_agent_did` rather than defaulting to the token's own `aud`.
    /// Omission is impossible — the parameter is a required non-`Option` `String`,
    /// so the type system enforces presence. The check is a pure-input gate before
    /// context lookup / token parse, so a dummy token suffices.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_evaluate_rejects_empty_presenting_agent_did() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let handle = crate::context::NapiContextHandle::test_active_on(
            &bi,
            "ctx-eval-fail-closed".to_owned(),
            "did:dht:z6MkCreator".to_owned(),
        );

        let empty = ucan_evaluate_on(
            &bi,
            &handle,
            "header.payload.sig".to_owned(),
            None,
            "   ".to_owned(),
            None,
        )
        .await;
        // Pin this rejection to `validate_did`, not to any later failure.
        // With that DID gate deleted, this call would still fail — on a
        // malformed token — so a bare `is_err` assertion would certify a
        // removed gate.
        let error = empty.expect_err("ucan_evaluate must fail closed on an empty agent DID");
        assert!(
            error.reason.contains("DID must not be empty"),
            "rejection must come from validate_did, got: {}",
            error.reason
        );
    }

    /// SECURITY (symmetric gate hardening). The ENFORCING `ucan_validate` gate
    /// MUST reject an empty/whitespace `presenting_agent_did` rather than
    /// defaulting to the token's own `aud`. Omission is impossible — the parameter
    /// is a required non-`Option` `String`, so the type system enforces presence.
    /// Pure-input gate before context lookup / token parse, so a dummy token
    /// suffices.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_validate_rejects_empty_presenting_agent_did() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let handle = crate::context::NapiContextHandle::test_active_on(
            &bi,
            "ctx-validate-fail-closed".to_owned(),
            "did:dht:z6MkCreator".to_owned(),
        );

        let empty = ucan_validate_on(
            &bi,
            &handle,
            "header.payload.sig".to_owned(),
            "messages:write".to_owned(),
            "   ".to_owned(),
            None,
        )
        .await;
        // Pin this rejection to `validate_did` — see a sibling
        // `ucan_evaluate` test for why a bare `is_err` assertion passes even
        // with that gate deleted.
        let error = empty.expect_err("ucan_validate must fail closed on an empty agent DID");
        assert!(
            error.reason.contains("DID must not be empty"),
            "rejection must come from validate_did, got: {}",
            error.reason
        );
    }
}
