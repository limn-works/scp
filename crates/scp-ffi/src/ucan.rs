//! `PyO3` bridge functions for UCAN token management.
//!
//! Exposes SCP UCAN operations to Python as methods on the `SCP` class:
//!
//! - `PyScp::ucan_validate` -- Validate a UCAN token using the full 11-step
//!   ADR-016 pipeline with Ed25519 signature verification.
//! - `PyScp::ucan_mint` -- Mint a new UCAN token for a member.
//! - `PyScp::ucan_delegate` -- Delegate a UCAN token to another member.
//! - `PyScp::ucan_revoke` -- Refuses with `SCP-PERM-3031` until SCP-055
//!   builds the revocation Commit.
//!
//! Migrated from flat `#[pyfunction]` exports to `#[pymethods] impl PyScp`
//! methods in Phase 4 PR 4 sub-slice C (#1549).
//!
//! # Types
//!
//! - [`PyUcanToken`] -- UCAN token with ID, issuer, audience, capabilities,
//!   and expiry.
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
//! See ADR-013 in `.docs/adrs/phase-3.md` §6 and ADR-016 for the UCAN
//! specification.

use std::collections::HashMap;

use pyo3::prelude::*;

use scp_core::crypto::ucan::Attenuation;
use scp_core::crypto::ucan::UcanError as CoreUcanError;
use scp_core::crypto::ucan::capability::CapabilityUri;
use scp_core::crypto::ucan::mint::{DelegateParams, MintParams, delegate_ucan, mint_ucan};
use scp_core::crypto::ucan::validate::{
    CapabilityValidation, DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, ValidationContext, evaluate_ucan,
    parse_ucan, validate_ucan,
};

use crate::bridge_adapters::{
    BridgeNonceTracker, BridgeProofResolver, BridgeRevocationChecker, DispatchDidResolver,
};
use crate::error::ScpPyError;
use crate::validate;

// ---------------------------------------------------------------------------
// PyUcanToken
// ---------------------------------------------------------------------------

/// UCAN token exposed to Python.
///
/// Contains the token metadata accessible to Python code: a unique token ID
/// (derived from the nonce), the issuer DID, the audience DID, the list of
/// granted capabilities, an optional expiry timestamp, and the encoded JWT.
///
/// The encoded JWT is exposed so callers can feed a freshly minted token back
/// into `ucan_validate` / `ucan_evaluate` / `ucan_delegate` (which all take the
/// JWT string), matching the `encoded` accessor the NAPI and `UniFFI` bridges
/// already expose. The raw signature remains internal to the Rust crypto layer.
///
/// See ADR-016 (UCAN validation) and ADR-013 §6 (bridge layer).
#[pyclass(name = "UcanToken")]
#[derive(Debug, Clone)]
pub struct PyUcanToken {
    /// Unique token identifier (derived from the UCAN nonce).
    #[pyo3(get)]
    pub token_id: String,

    /// Issuer DID -- the entity that created and signed this token.
    #[pyo3(get)]
    pub issuer: String,

    /// Audience DID -- the entity this token is delegated to.
    #[pyo3(get)]
    pub audience: String,

    /// List of capability URIs granted by this token.
    ///
    /// Each string follows the SCP capability URI format:
    /// `scp:ctx:{context_id}/{capability}`.
    #[pyo3(get)]
    pub capabilities: Vec<String>,

    /// Expiry timestamp (seconds since Unix epoch). `None` if the token
    /// does not expire (not recommended).
    #[pyo3(get)]
    pub expires_at: Option<f64>,

    /// The CID of this token's direct parent; each ancestor is named only by
    /// its own child (spec 07 §7.3.8 "Nested `prf`"). Empty for root tokens
    /// issued by the context creator.
    #[pyo3(get)]
    pub proofs: Vec<String>,

    /// Encoded JWT string (`header.payload.signature`).
    ///
    /// The full wire form of the token, suitable for passing back into
    /// `ucan_validate` / `ucan_evaluate` / `ucan_delegate`. Mirrors the
    /// `encoded` accessor on the NAPI `NapiUcanToken` and `UniFFI` `UcanToken`.
    #[pyo3(get)]
    pub encoded: String,

    /// Bridge instance affinity id (Phase 4 PR 1 — #1549).
    ///
    /// `dead_code` allowance: future commits of this PR will add
    /// `check_handle` at every entry point that accepts a `UcanToken`.
    #[allow(dead_code)]
    pub(crate) instance_id: u64,
}

impl PyUcanToken {
    /// Stamps the given bridge instance's `instance_id` on this token.
    /// Called by constructor sites so handle-affinity checks can reject
    /// cross-instance reuse.
    pub(crate) const fn stamp_instance_id(mut self, bi: &crate::runtime::PyBridgeInstance) -> Self {
        self.instance_id = bi.core.instance_id();
        self
    }
}

#[pymethods]
impl PyUcanToken {
    fn __repr__(&self) -> String {
        format!(
            "UcanToken(token_id={:?}, issuer={:?}, audience={:?}, capabilities={}, expires_at={:?}, proofs={})",
            self.token_id,
            self.issuer,
            self.audience,
            self.capabilities.len(),
            self.expires_at,
            self.proofs.len()
        )
    }
}

// ---------------------------------------------------------------------------
// PyCapabilityValidation
// ---------------------------------------------------------------------------

/// Structured, side-effect-free result of evaluating a UCAN token.
///
/// Produced by [`PyScp::ucan_evaluate`](crate::scp::PyScp::ucan_evaluate), this mirrors scp-core's
/// [`CapabilityValidation`] — the diagnostic counterpart to the fail-closed
/// `ucan_validate` gate. Each boolean reflects whether the corresponding
/// pipeline stage ran and passed; because the pipeline short-circuits, a field
/// is `true` only if its stage AND every prior stage passed.
///
/// Unlike `ucan_validate`, evaluation records NO state — the nonce is probed
/// read-only and never recorded, so `ucan_evaluate` is safe to call repeatedly
/// on the same token. The result is a point-in-time diagnostic snapshot, NOT a
/// promise that a subsequent `ucan_validate` will accept the token.
///
/// See ADR-016 and `scp_core::crypto::ucan::validate::CapabilityValidation`.
//
// Six per-stage outcome flags are the mandated public shape of this diagnostic
// (one boolean per pipeline stage group), mirroring scp-core's
// `CapabilityValidation`. These are pure data — not behavior-selecting flags —
// so the `struct_excessive_bools` suggestion (a state machine / two-variant
// enums) would obscure, not clarify, the API and break the flat named-field
// shape the SDK trust signal consumes.
#[allow(clippy::struct_excessive_bools)]
#[pyclass(name = "CapabilityValidation")]
#[derive(Debug, Clone)]
pub struct PyCapabilityValidation {
    /// Step 1: the token parsed and its header/attestation set validated.
    #[pyo3(get)]
    pub tokens_valid: bool,
    /// Steps 2-7: signature, delegation chain, root issuer, audience, key
    /// scope, capability grant-match, Category-A enforcement, and attenuation
    /// all passed (whole-chain).
    #[pyo3(get)]
    pub signatures_valid: bool,
    /// Step 8: every granted capability is within the context's ceiling.
    #[pyo3(get)]
    pub within_ceiling: bool,
    /// Step 9: nonce format, freshness, and uniqueness passed (probed
    /// read-only — the nonce is NOT recorded).
    #[pyo3(get)]
    pub nonce_valid: bool,
    /// Step 10: the token's revocation CID is not on the revocation list.
    #[pyo3(get)]
    pub not_revoked: bool,
    /// Step 11: `exp`/`nbf` time bounds are valid (within clock-skew tolerance).
    #[pyo3(get)]
    pub time_bounds_valid: bool,
}

impl From<CapabilityValidation> for PyCapabilityValidation {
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

#[pymethods]
impl PyCapabilityValidation {
    fn __repr__(&self) -> String {
        format!(
            "CapabilityValidation(tokens_valid={}, signatures_valid={}, within_ceiling={}, \
             nonce_valid={}, not_revoked={}, time_bounds_valid={})",
            self.tokens_valid,
            self.signatures_valid,
            self.within_ceiling,
            self.nonce_valid,
            self.not_revoked,
            self.time_bounds_valid
        )
    }
}

/// Refuses to mint, delegate or revoke a UCAN in `context_id` unless this
/// bridge holds the context's `FfiBridgeState`, whose revocation list
/// `ucan_validate` reads.
///
/// `ucan_mint` and `ucan_delegate` read nothing else from that state, so
/// without this check they would issue a token for a context whose state this
/// bridge never registered or already released.
fn require_revocable_ucan_context(
    bi: &crate::runtime::PyBridgeInstance,
    context_id: &str,
) -> PyResult<()> {
    crate::runtime::with_context(bi, context_id, |_| Ok(()))?;
    Ok(())
}

/// Reads `context_id`'s role state for a UCAN entry point once its supervisor
/// actor reports `Active`.
///
/// Each of the four entry points that authorize a caller reads the context's
/// capability ceiling or creator from the supervisor actor (ADR-016 steps 4
/// and 8), so each first
/// asks that actor whether it still serves the context and then reads the role
/// state. A context the supervisor closed, tombstoned or poisoned, and one no
/// actor serves, refuse here with `SCP-CTX-2023`. The refusal withholds the
/// lifecycle state, because the gate runs before the caller is authorized.
fn active_ucan_role_state(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    context_id: &str,
    verb: &str,
) -> PyResult<scp_core::context::roles::ContextRoleState> {
    crate::runtime::active_role_state_before_authz(py, bi, context_id, verb, |message| {
        ScpPyError::ContextError {
            message,
            code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
        }
    })
    .map_err(Into::into)
}

// ---------------------------------------------------------------------------
// PyScp methods — migrated from #[pyfunction] exports (Phase 4 PR 4, #1549).
// ---------------------------------------------------------------------------

#[pymethods]
impl crate::scp::PyScp {
    /// Validates a UCAN token using the full 11-step ADR-016 pipeline.
    ///
    /// Delegates to `scp_core::crypto::ucan::validate::validate_ucan` for
    /// complete UCAN validation including Ed25519 signature verification, proof
    /// chain traversal, delegation depth enforcement, audience/issuer chain
    /// validation, scope attenuation, nonce uniqueness, revocation checking,
    /// and expiry verification.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context the token is presented in.
    /// * `token` -- The encoded UCAN token string (JWT format).
    /// * `capability` -- The required capability URI (e.g.,
    ///   `"scp:ctx:abc123/messages:write"`).
    /// * `presenting_agent_did` -- REQUIRED (non-optional). The DID of the agent
    ///   presenting the token. It is a required parameter — never defaulted to
    ///   the token's own `aud`. Defaulting would make the step-5 audience check a
    ///   tautological self-check (`aud == aud`) that does NOT bind the token to
    ///   any external subject, so a token addressed to someone else would pass
    ///   (trust inflation). An empty/whitespace value is rejected by
    ///   `validate_did` (it is not a valid `did:` string). Mirrors the diagnostic
    ///   `ucan_evaluate` gate.
    /// * `proof_tokens` -- Optional. List of encoded parent UCAN token strings
    ///   for delegation chain verification. Required when validating delegated
    ///   tokens with non-empty proof chains.
    ///
    /// # Errors
    ///
    /// Raises `UcanError` if validation fails at any step: malformed token,
    /// invalid Ed25519 signature, broken delegation chain, expired token,
    /// insufficient capabilities, revoked token, nonce replay, etc.
    ///
    /// Raises `ContextError` with `SCP-CTX-2023` when the context's supervisor
    /// actor reports any state other than `Active` or when no actor serves the
    /// context; the message withholds the lifecycle state.
    ///
    /// See ADR-016 §5 for the full 11-step validation specification.
    #[pyo3(signature = (context_id, token, capability, presenting_agent_did, proof_tokens=None))]
    #[allow(clippy::needless_pass_by_value)] // PyO3 requires owned Option<Vec<String>> for method arguments.
    pub fn ucan_validate(
        &self,
        py: Python<'_>,
        context_id: &str,
        token: &str,
        capability: &str,
        presenting_agent_did: &str,
        proof_tokens: Option<Vec<String>>,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_ucan_token(token)?;
        validate::validate_capability_uri(capability)?;
        // FAIL CLOSED (no silent security default): the presenting agent DID is a
        // REQUIRED parameter (never defaulted to the token's own `aud`, which
        // would make the step-5 audience check tautological and inflate trust for
        // a token addressed to someone else). Trimmed for input hygiene (parity
        // with `ucan_evaluate_on`/NAPI); `validate_did` then rejects an empty or
        // whitespace-only value (not a valid `did:` string). Mirrors
        // `ucan_evaluate`.
        let presenting_agent_did = presenting_agent_did.trim();
        validate::validate_did(presenting_agent_did)?;
        if let Some(ref tokens) = proof_tokens {
            for t in tokens {
                validate::validate_ucan_token(t)?;
            }
        }
        // ADR-016 step 8 compares the token's grants against the context's
        // capability ceiling, and the chain check anchors on the context creator.
        // Read BEFORE the token parse: an unknown or actor-less context
        // refuses on its own account rather than on the shape of a
        // caller-supplied token.
        let role_state = active_ucan_role_state(py, bi, context_id, "validate a UCAN in context")?;
        let ceiling_strings = role_state.ceiling().to_ucan_string_set();

        // Step 1: Parse the UCAN token using scp-core's parser.
        let parsed_token = parse_ucan(token).map_err(ScpPyError::from)?;

        // Parse the required capability URI.
        let required_cap: CapabilityUri = capability.parse().map_err(|e: CoreUcanError| {
            ScpPyError::ucan(format!("invalid capability URI '{capability}': {e}"))
        })?;

        // Presenting agent DID is a required parameter — never the token aud.
        let agent_did = presenting_agent_did;

        // Build proof resolver from optional proof tokens.
        let proof_resolver = build_proof_resolver(proof_tokens.as_deref())?;

        // Execute the full 11-step validation pipeline within the context runtime.
        // Use production DID resolver when available (#311), fallback to string-only.
        let mut recorded = None;
        let validated = crate::runtime::with_context(bi, context_id, |rt| {
            let production_resolver = crate::runtime::did_resolver(bi);
            let did_resolver =
                DispatchDidResolver::new(production_resolver.map(std::convert::AsRef::as_ref));
            let revocation_checker = BridgeRevocationChecker {
                revocation_list: &rt.revocation_list,
            };
            let mut nonce_adapter = BridgeNonceTracker::new(&mut rt.nonce_tracker, &mut recorded);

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
                // §7.3.8: resolve caveats from the token's own signed `nb`,
                // so Step 7b narrows every outlet edge and Step 11b enforces
                // the presenting token's time-box. A non-outlet token carries
                // `nb = None`, so both caveat steps are no-ops for it.
                caveat_resolver: &scp_core::crypto::ucan::validate::TokenNbCaveatResolver,
            };

            validate_ucan(&parsed_token, &required_cap, &mut ctx).map_err(ScpPyError::from)
        });

        // Step 9 of the pipeline records the token's nonce, so write the
        // context's nonce entries to durable storage before returning. A
        // rejected token keeps its own error: the caller is already denied, so
        // a durability failure on that path grants nothing.
        let persisted = crate::runtime::persist_ucan_nonces_blocking(bi, context_id, recorded);
        validated?;
        persisted?;

        Ok(())
    }

    /// Evaluates a UCAN token and returns a structured per-stage validity
    /// summary instead of throwing at the first failure.
    ///
    /// This is the diagnostic, **side-effect-free** counterpart to
    /// [`PyScp::ucan_validate`](crate::scp::PyScp::ucan_validate). It runs the EXACT same 11-step ADR-016
    /// pipeline via `scp_core::crypto::ucan::validate::evaluate_ucan`, but:
    ///
    /// - returns a [`PyCapabilityValidation`] (six booleans) rather than
    ///   raising on the first failing stage; and
    /// - is **read-only** — the nonce is probed (never recorded), so calling
    ///   `ucan_evaluate` does NOT consume the token's nonce. A later
    ///   `ucan_validate` can still accept the same token.
    ///
    /// # Arguments
    ///
    /// `context_id`, `token`, optional `capability`, REQUIRED
    /// `presenting_agent_did`, and optional `proof_tokens` for delegation chains.
    ///
    /// FAIL CLOSED: `presenting_agent_did` is a REQUIRED (non-optional) parameter
    /// (no silent security default). It is never defaulted to the token's own
    /// `aud` — defaulting would make the step-5 audience check a tautological
    /// self-check (`aud == aud`) that does NOT bind the token to any external
    /// subject, so a token addressed to someone else would report
    /// `signatures_valid` (trust inflation). An empty/whitespace value is rejected
    /// by `validate_did`. The SDK trust path always passes the subject; raw
    /// diagnostic callers must pass an explicit presenting agent.
    ///
    /// `capability` is OPTIONAL. When omitted (or empty), the token is evaluated
    /// for INTRINSIC validity only — no specific capability is challenged, so the
    /// invoked-capability grant-match step is skipped (mirroring
    /// `evaluate_ucan(None, ..)` in scp-core). This is the mode the SDK trust
    /// signal uses. When a capability IS supplied, the token must additionally
    /// grant it (identical to the historical mandatory-capability behavior). The
    /// enforcing gate [`PyScp::ucan_validate`](crate::scp::PyScp::ucan_validate) keeps a MANDATORY capability.
    ///
    /// # Returns
    ///
    /// A [`PyCapabilityValidation`]. A token that cannot be parsed yields
    /// `tokens_valid=False` with every later field `False`.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` for malformed FFI inputs (invalid
    /// `context_id`/`token`/`capability`/`did` strings) or an unparseable
    /// token / capability URI. Capability/signature/expiry failures are
    /// reported via the returned booleans, not as exceptions.
    ///
    /// Raises `ContextError` with `SCP-CTX-2023` when the context's supervisor
    /// actor reports any state other than `Active` or when no actor serves the
    /// context; the message withholds the lifecycle state.
    ///
    /// See ADR-016 §5 and `CapabilityValidation` in scp-core.
    #[pyo3(signature = (context_id, token, capability, presenting_agent_did, proof_tokens=None))]
    #[allow(clippy::needless_pass_by_value)] // PyO3 requires owned Option<Vec<String>> for method arguments.
    pub fn ucan_evaluate(
        &self,
        py: Python<'_>,
        context_id: &str,
        token: &str,
        capability: Option<&str>,
        presenting_agent_did: &str,
        proof_tokens: Option<Vec<String>>,
    ) -> PyResult<PyCapabilityValidation> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_ucan_token(token)?;
        // An empty/whitespace-only capability means "no challenge" — treat it as
        // absent rather than validating it as a (non-empty) URI.
        let capability = capability.filter(|c| !c.trim().is_empty());
        if let Some(cap) = capability {
            validate::validate_capability_uri(cap)?;
        }
        // FAIL CLOSED (no silent security default): the presenting agent DID is a
        // REQUIRED parameter (never defaulted to the token's own `aud`, which
        // would make the step-5 audience check tautological and inflate trust for
        // a token addressed to someone else). Trimmed for input hygiene (parity
        // with NAPI); `validate_did` then rejects an empty or whitespace-only
        // value (not a valid `did:` string).
        let presenting_agent_did = presenting_agent_did.trim();
        validate::validate_did(presenting_agent_did)?;
        if let Some(ref tokens) = proof_tokens {
            for t in tokens {
                validate::validate_ucan_token(t)?;
            }
        }
        // Same two supervisor-owned inputs the enforcing `ucan_validate` reads, and
        // read at the same point, so the diagnostic report and the gate agree on
        // the ceiling, on the creator, and on when a context refuses outright.
        let role_state = active_ucan_role_state(py, bi, context_id, "evaluate a UCAN in context")?;
        let ceiling_strings = role_state.ceiling().to_ucan_string_set();

        // Step 1: Parse the UCAN token using scp-core's parser.
        let parsed_token = parse_ucan(token).map_err(ScpPyError::from)?;

        // Parse the optional required capability URI. `None` => intrinsic-validity
        // diagnostic (no invoked-capability grant-match challenge).
        let required_cap: Option<CapabilityUri> = capability
            .map(|cap| {
                cap.parse::<CapabilityUri>().map_err(|e: CoreUcanError| {
                    ScpPyError::ucan(format!("invalid capability URI '{cap}': {e}"))
                })
            })
            .transpose()?;

        // The presenting agent DID is a required parameter, validated above.
        let agent_did = presenting_agent_did;

        // Build proof resolver from optional proof tokens.
        let proof_resolver = build_proof_resolver(proof_tokens.as_deref())?;

        // Run the read-only evaluation pipeline within the context runtime.
        // evaluate_ucan takes `&ValidationContext` and never records the nonce,
        // so a read-only probe of the nonce tracker suffices.
        let result = crate::runtime::with_context(bi, context_id, |rt| {
            let production_resolver = crate::runtime::did_resolver(bi);
            let did_resolver =
                DispatchDidResolver::new(production_resolver.map(std::convert::AsRef::as_ref));
            let revocation_checker = BridgeRevocationChecker {
                revocation_list: &rt.revocation_list,
            };
            let mut never_recorded = None;
            let mut nonce_adapter =
                BridgeNonceTracker::new(&mut rt.nonce_tracker, &mut never_recorded);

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
                // §7.3.8: resolve caveats from the token's own signed `nb`,
                // so Step 7b narrows every outlet edge and Step 11b enforces
                // the presenting token's time-box. A non-outlet token carries
                // `nb = None`, so both caveat steps are no-ops for it.
                caveat_resolver: &scp_core::crypto::ucan::validate::TokenNbCaveatResolver,
            };

            Ok(evaluate_ucan(&parsed_token, required_cap.as_ref(), &ctx))
        })?;

        Ok(PyCapabilityValidation::from(result))
    }

    /// Mints a new UCAN token for a context member.
    ///
    /// Creates a new UCAN token granting the specified capabilities to the
    /// given member DID. The token is structured with proper SCP capability
    /// URIs scoped to the context. Real Ed25519 signing requires `KeyCustody`
    /// integration (SCP-214).
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context to mint the token for.
    /// * `member_did` -- The DID of the member receiving the token.
    /// * `capabilities` -- List of capability strings (e.g., `"messages:write"`).
    /// * `caveats` -- Optional dict of invocation caveats the root token signs
    ///   into its `nb` (§7.3.8, "Caller-supplied caveats at mint"); its keys are
    ///   the twelve field names of `scp_ffi_common::caveats::CAVEAT_FIELD_NAMES`.
    ///
    /// # Returns
    ///
    /// A [`PyUcanToken`] with the minted token's metadata.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` if `member_did` fails `validate_did`
    /// (empty, malformed `did:{method}:{id}` format, or control characters),
    /// if any capability URI fails `validate_capability_uri`, or if any
    /// proof token fails `validate_ucan_token`.
    ///
    /// Raises `UcanError` if minting fails: capabilities outside the context
    /// ceiling, issuer not authorized, signing fails, etc. A caveat set that
    /// fails a mint limit raises `UcanError` with `SCP-OUTLET-6114`; one on a
    /// token with no outlet stem raises `UcanError` with `SCP-PERM-3001`.
    ///
    /// Raises `ValidationError` if `caveats` carries a key outside the twelve
    /// or a value of the wrong type.
    ///
    /// Raises `ContextError` with `SCP-CTX-2023` when the context's supervisor
    /// actor reports any state other than `Active` or when no actor serves the
    /// context; the message withholds the lifecycle state.
    ///
    /// Raises `ContextError` with `SCP-CTX-2001` when the supervisor admits the
    /// context but this bridge holds no state for it.
    ///
    /// See ADR-013 §6 and SCP-214 criterion 7.
    #[pyo3(signature = (context_id, member_did, capabilities, proofs=None, caveats=None))]
    #[allow(clippy::needless_pass_by_value)] // PyO3 requires owned Vec/Option<Vec> for method arguments.
    pub fn ucan_mint(
        &self,
        py: Python<'_>,
        context_id: &str,
        member_did: &str,
        capabilities: Vec<String>,
        proofs: Option<Vec<String>>,
        caveats: Option<&Bound<'_, pyo3::types::PyDict>>,
    ) -> PyResult<PyUcanToken> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_did(member_did)?;
        for cap in &capabilities {
            validate::validate_capability_uri(cap)?;
        }
        if let Some(ref tokens) = proofs {
            for t in tokens {
                validate::validate_ucan_token(t)?;
            }
        }
        let caveats = caveats.map(invocation_caveats_from_py).transpose()?;
        // The issuer is the context creator, and the ceiling bounds what may be
        // minted. Both come from the supervisor actor: a `ModifyCeiling`
        // narrows what a mint may grant, and a context no actor serves refuses.
        let live_role_state = active_ucan_role_state(py, bi, context_id, "mint a UCAN in context")?;
        require_revocable_ucan_context(bi, context_id)?;
        let creator_did = live_role_state.creator_did.clone();
        let live_ceiling_strings = live_role_state.ceiling().to_ucan_string_set();

        let context_id_owned = context_id.to_owned();
        let _nonce = scp_core::crypto::ucan::nonce::generate_nonce(&scp_clock::SystemClock);

        // Mint using real scp_core::mint_ucan with Ed25519 signing via
        // the retained KeyCustody. See SCP-214 criterion 7.
        // Clone the custody handle out of the registry guard before the wait,
        // so a GIL-released wait never holds the identity map's shard lock.
        let (custody, issuer_key) = crate::runtime::with_identity(bi, &creator_did, |entry| {
            Ok((entry.custody.clone(), entry.identity.active_signing_key))
        })?;
        let params = MintParams {
            issuer_did: &creator_did,
            issuer_key: &issuer_key,
            audience_did: member_did,
            context_id: &context_id_owned,
            capabilities: &capabilities,
            lifetime_secs: 3600,
            not_before: None,
            proofs: proofs.unwrap_or_default(),
            facts: None,
            key_scope: None,
            signing_key_id: None,
            ceiling: Some(live_ceiling_strings),
            caveats,
        };
        let token = crate::actor_wait::block_on_released(py, async {
            mint_ucan(&params, custody.as_ref(), &scp_clock::SystemClock).await
        })?
        .map_err(ScpPyError::from)?;

        // Convert capability attestations to URI strings for Python.
        let capability_uris: Vec<String> =
            token.payload.att.iter().map(|a| a.with.clone()).collect();

        Ok(PyUcanToken {
            token_id: token.payload.nnc.clone(),
            issuer: token.payload.iss.clone(),
            audience: token.payload.aud.clone(),
            capabilities: capability_uris,
            // Unix timestamp seconds fit in f64 mantissa for centuries.
            #[allow(clippy::cast_precision_loss)]
            expires_at: Some(token.payload.exp as f64),
            encoded: token.encoded,
            proofs: token.payload.prf,
            instance_id: scp_ffi_common::bridge_instance::UNSET_INSTANCE_ID,
        }
        .stamp_instance_id(bi))
    }

    /// Delegates a UCAN token to another member.
    ///
    /// Creates a delegated UCAN from an existing parent token, signed with the
    /// delegator's Ed25519 key via the retained `KeyCustody` provider.
    /// Delegation enforces attenuation (capabilities can only narrow, never
    /// widen).
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context.
    /// * `delegator_did` -- The DID of the entity delegating (must match
    ///   parent token's audience).
    /// * `delegatee_did` -- The DID of the entity receiving the delegation.
    /// * `parent_token` -- The encoded parent UCAN token (JWT format).
    /// * `capabilities` -- List of capability URI strings to delegate (must be
    ///   subset of parent's capabilities).
    /// * `caveats` -- Optional dict of the child's invocation caveats overlay
    ///   (§7.3.8, "Caller-supplied caveats at mint" rule 2): each key it
    ///   carries replaces the parent's value and must narrow it, each key it
    ///   omits inherits the parent's value.
    ///
    /// # Returns
    ///
    /// A [`PyUcanToken`] with the delegated token's metadata.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` if `delegator_did` or `delegatee_did` fails
    /// `validate_did` (empty, malformed `did:{method}:{id}` format, or
    /// control characters), if `parent_token` fails `validate_ucan_token`,
    /// or if any capability URI fails `validate_capability_uri`.
    ///
    /// Raises `UcanError` if delegation fails: delegator not matching parent
    /// audience, capabilities wider than parent, a caveat that widens the
    /// parent's, signing failure, etc. A caveat set that fails a mint limit
    /// raises `UcanError` with `SCP-OUTLET-6114`.
    ///
    /// Raises `ValidationError` if `caveats` carries a key outside the twelve
    /// or a value of the wrong type.
    ///
    /// Raises `ContextError` with `SCP-CTX-2023` when the context's supervisor
    /// actor reports any state other than `Active` or when no actor serves the
    /// context; the message withholds the lifecycle state.
    ///
    /// Raises `ContextError` with `SCP-CTX-2001` when the supervisor admits the
    /// context but this bridge holds no state for it.
    ///
    /// See ADR-016 criterion 4 and SCP-214 criterion 8.
    // PyO3 requires owned types for method arguments.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    #[pyo3(signature = (context_id, delegator_did, delegatee_did, parent_token, capabilities, caveats=None))]
    pub fn ucan_delegate(
        &self,
        py: Python<'_>,
        context_id: &str,
        delegator_did: &str,
        delegatee_did: &str,
        parent_token: &str,
        capabilities: Vec<String>,
        caveats: Option<&Bound<'_, pyo3::types::PyDict>>,
    ) -> PyResult<PyUcanToken> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_did(delegator_did)?;
        validate::validate_did(delegatee_did)?;
        validate::validate_ucan_token(parent_token)?;
        for cap in &capabilities {
            validate::validate_capability_uri(cap)?;
        }
        let caveats = caveats.map(invocation_caveats_from_py).transpose()?;
        // The ceiling bounds what a delegation may carry. Read BEFORE the
        // parent parse: an unknown or actor-less context refuses on its
        // own account rather than on the shape of a caller-supplied token.
        let ceiling_strings =
            active_ucan_role_state(py, bi, context_id, "delegate a UCAN in context")?
                .ceiling()
                .to_ucan_string_set();
        require_revocable_ucan_context(bi, context_id)?;

        // Parse the parent token.
        let parsed_parent = parse_ucan(parent_token).map_err(ScpPyError::from)?;

        // Build attenuated capabilities from the capability URI strings.
        let attenuations: Vec<Attenuation> = capabilities
            .iter()
            .map(|cap| {
                let cap_uri = if cap.starts_with("scp:ctx:") {
                    cap.clone()
                } else {
                    format!("scp:ctx:{context_id}/{cap}")
                };
                let action = cap_uri.rsplit_once('/').map_or_else(
                    || cap.clone(),
                    |(_, a)| {
                        a.split_once(':')
                            .map_or_else(|| a.to_owned(), |(_, act)| act.to_owned())
                    },
                );
                Attenuation {
                    with: cap_uri,
                    can: action,
                }
            })
            .collect();

        // Clone the custody handle out of the registry guard before the wait,
        // so a GIL-released wait never holds the identity map's shard lock.
        let (custody, delegator_key) = crate::runtime::with_identity(bi, delegator_did, |entry| {
            Ok((entry.custody.clone(), entry.identity.active_signing_key))
        })?;
        let params = DelegateParams {
            parent_token: &parsed_parent,
            delegator_did,
            delegator_key: &delegator_key,
            delegatee_did,
            attenuated_capabilities: &attenuations,
            lifetime_secs: 3600,
            facts: None,
            key_scope: None,
            signing_key_id: None,
            ceiling: Some(ceiling_strings),
            caveats,
        };
        let token = crate::actor_wait::block_on_released(py, async {
            delegate_ucan(&params, custody.as_ref(), &scp_clock::SystemClock).await
        })?
        .map_err(ScpPyError::from)?;

        let capability_uris: Vec<String> =
            token.payload.att.iter().map(|a| a.with.clone()).collect();

        Ok(PyUcanToken {
            token_id: token.payload.nnc.clone(),
            issuer: token.payload.iss.clone(),
            audience: token.payload.aud.clone(),
            // Unix timestamp seconds fit in f64 mantissa for centuries.
            capabilities: capability_uris,
            #[allow(clippy::cast_precision_loss)]
            expires_at: Some(token.payload.exp as f64),
            encoded: token.encoded,
            proofs: token.payload.prf,
            instance_id: scp_ffi_common::bridge_instance::UNSET_INSTANCE_ID,
        }
        .stamp_instance_id(bi))
    }

    /// Refuses to revoke a UCAN token: this build cannot distribute a
    /// revocation.
    ///
    /// In a context with an MLS group a revocation travels as one Commit that
    /// carries a `TokenRevoked` leaf, and the revoker denies the token from the
    /// moment it builds that Commit (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1 "With a revocation"; ADR-016 as amended; ADR-066 decision 28).
    /// No code builds that Commit yet (SCP-055), so this call checks its input
    /// and the context's lifecycle and then refuses. It changes no state: the
    /// revocation list gains no entry and the event log gains no leaf.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The ID of the context the token belongs to.
    /// * `token` -- The full encoded UCAN token string (JWT format).
    /// * `revoker_did` -- The DID of the entity requesting the revocation.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` when `context_id`, `token` or `revoker_did` is
    /// malformed.
    ///
    /// Raises `ContextError` with `SCP-CTX-2023` when the context's supervisor
    /// actor reports any state other than `Active`, when no actor serves the
    /// context, or when the actor did not answer; the message withholds the
    /// answer.
    ///
    /// Otherwise raises `UcanError` with `SCP-PERM-3031`, whether or not this
    /// bridge holds state for the context: the napi and `UniFFI` bridges run the
    /// same checks in the same order.
    pub fn ucan_revoke(
        &self,
        py: Python<'_>,
        context_id: &str,
        token: &str,
        revoker_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_ucan_token(token)?;
        validate::validate_did(revoker_did)?;

        // The supervisor must report `Active`. The refusal withholds every
        // answer about the context from a caller this call has not
        // authorized; a suspended bridge and a failed sync-to-async bridge
        // describe this bridge, not the context, and pass through.
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(bi)?);
        let ctx = context_id.to_owned();
        let state = crate::actor_wait::block_on_released(py, async move {
            sup.read_context_state_checked(&ctx).await
        })?;
        if !matches!(state, Ok(Some(scp_core::context::ContextState::Active))) {
            tracing::debug!(
                context_id,
                ?state,
                "pre-authorization lifecycle read did not report Active; withholding the \
                 answer from the caller"
            );
            return Err(ScpPyError::ContextError {
                message: format!(
                    "cannot revoke a UCAN in context: {}",
                    scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
                ),
                code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
            }
            .into());
        }

        // Stub — see SCP-055
        Err(ScpPyError::UcanError {
            message: format!(
                "UCAN revocation unavailable: no revocation Commit can be built for context '{context_id}'"
            ),
            code: scp_ffi_common::error_codes::PERM_3031.to_owned(),
        }
        .into())
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Converts the caveats dict a Python caller passes to `ucan_mint` or
/// `ucan_delegate` into the core `InvocationCaveats`, through the shared
/// `scp_ffi_common::caveats::invocation_caveats` conversion.
///
/// Every key must be one of the twelve §7.3.8 field names and every value of
/// its field's type; a `None` value leaves the field absent. A `bool` is
/// refused where an integer is expected, since Python's `bool` is an `int`.
///
/// # Errors
///
/// `ValidationError` (`SCP-VALID-7005`) for an unknown key or a value of the
/// wrong type, and the shared conversion's refusals: `UcanError` with
/// `SCP-OUTLET-6114` for a mask with a bit outside its width,
/// `ValidationError` for schema text that is not JSON or a target that is not
/// a DID.
fn invocation_caveats_from_py(
    dict: &Bound<'_, pyo3::types::PyDict>,
) -> PyResult<scp_core::trust::caveats::InvocationCaveats> {
    use scp_ffi_common::caveats::{
        CAVEAT_FIELD_NAMES, CaveatsInput, invalid_caveat_field, invocation_caveats,
        unknown_caveat_field,
    };

    let mut input = CaveatsInput::default();
    for (key, value) in dict.iter() {
        let key: String = key
            .extract()
            .map_err(|_| caveat_refusal(unknown_caveat_field(&key.to_string())))?;
        if !CAVEAT_FIELD_NAMES.contains(&key.as_str()) {
            return Err(caveat_refusal(unknown_caveat_field(&key)));
        }
        if value.is_none() {
            continue;
        }
        let u64_text = "a non-negative integer below 2**64";
        match key.as_str() {
            "amount_max_per_call" => {
                input.amount_max_per_call = Some(caveat_int(&value, &key, u64_text)?);
            }
            "amount_max_cumulative" => {
                input.amount_max_cumulative = Some(caveat_int(&value, &key, u64_text)?);
            }
            "valid_from" => input.valid_from = Some(caveat_int(&value, &key, u64_text)?),
            "valid_until" => input.valid_until = Some(caveat_int(&value, &key, u64_text)?),
            "max_calls" => input.max_calls = Some(caveat_int(&value, &key, u64_text)?),
            "hours_of_day" => {
                input.hours_of_day = Some(caveat_int(&value, &key, "a non-negative integer mask")?);
            }
            "days_of_week" => {
                input.days_of_week = Some(caveat_int(&value, &key, "a non-negative integer mask")?);
            }
            "rate_window" => input.rate_window = Some(caveat_rate_window(&value)?),
            "input_schema" => {
                input.input_schema = Some(value.extract::<String>().map_err(|_| {
                    caveat_refusal(invalid_caveat_field(&key, "the JSON text of a JSON Schema"))
                })?);
            }
            "allowed_adapters" => input.allowed_adapters = Some(caveat_strings(&value, &key)?),
            "allowed_target_dids" => {
                input.allowed_target_dids = Some(caveat_strings(&value, &key)?);
            }
            "origin_kind" => input.origin_kind = Some(caveat_origin_kind(&value)?),
            _ => return Err(caveat_refusal(unknown_caveat_field(&key))),
        }
    }
    invocation_caveats(input).map_err(caveat_refusal)
}

/// Maps a shared caveat-conversion refusal to the Python error it raises.
fn caveat_refusal(err: scp_ffi_common::caveats::CaveatsInputError) -> PyErr {
    match err {
        scp_ffi_common::caveats::CaveatsInputError::MintLimit(mint) => {
            ScpPyError::from(CoreUcanError::CaveatMintLimit(mint)).into()
        }
        scp_ffi_common::caveats::CaveatsInputError::Invalid { message, code } => {
            ScpPyError::ValidationError {
                message,
                code: code.to_owned(),
            }
            .into()
        }
    }
}

/// Extracts an integer caveat value, refusing a `bool` (a Python `int`).
fn caveat_int<'py, T: FromPyObject<'py>>(
    value: &Bound<'py, PyAny>,
    field: &str,
    expected: &str,
) -> PyResult<T> {
    use scp_ffi_common::caveats::invalid_caveat_field;
    if value.is_instance_of::<pyo3::types::PyBool>() {
        return Err(caveat_refusal(invalid_caveat_field(field, expected)));
    }
    value
        .extract::<T>()
        .map_err(|_| caveat_refusal(invalid_caveat_field(field, expected)))
}

/// Extracts a list-of-strings caveat value, refusing a bare `str`.
fn caveat_strings(value: &Bound<'_, PyAny>, field: &str) -> PyResult<Vec<String>> {
    use scp_ffi_common::caveats::invalid_caveat_field;
    if value.is_instance_of::<pyo3::types::PyString>() {
        return Err(caveat_refusal(invalid_caveat_field(
            field,
            "a list of strings",
        )));
    }
    value
        .extract::<Vec<String>>()
        .map_err(|_| caveat_refusal(invalid_caveat_field(field, "a list of strings")))
}

/// Extracts `rate_window`: a dict with exactly the keys `max` and
/// `window_secs`.
fn caveat_rate_window(value: &Bound<'_, PyAny>) -> PyResult<(u32, u32)> {
    use scp_ffi_common::caveats::invalid_caveat_field;
    let expected = "a dict with exactly the keys 'max' and 'window_secs'";
    let bad = || caveat_refusal(invalid_caveat_field("rate_window", expected));
    let window = value.downcast::<pyo3::types::PyDict>().map_err(|_| bad())?;
    if window.len() != 2 {
        return Err(bad());
    }
    let max = window.get_item("max")?.ok_or_else(bad)?;
    let secs = window.get_item("window_secs")?.ok_or_else(bad)?;
    let u32_text = "a non-negative 32-bit integer";
    Ok((
        caveat_int(&max, "rate_window.max", u32_text)?,
        caveat_int(&secs, "rate_window.window_secs", u32_text)?,
    ))
}

/// Extracts `origin_kind`: the variant name `"Query"` or `"Action"`.
fn caveat_origin_kind(
    value: &Bound<'_, PyAny>,
) -> PyResult<scp_core::context::outlets::OutletKind> {
    use scp_ffi_common::caveats::invalid_caveat_field;
    let bad = || caveat_refusal(invalid_caveat_field("origin_kind", "'Query' or 'Action'"));
    match value.extract::<String>().map_err(|_| bad())?.as_str() {
        "Query" => Ok(scp_core::context::outlets::OutletKind::Query),
        "Action" => Ok(scp_core::context::outlets::OutletKind::Action),
        _ => Err(bad()),
    }
}

/// Builds a [`BridgeProofResolver`] from optional encoded proof token strings.
///
/// Parses each proof token and indexes it by its CID (SHA-256 of the encoded
/// JWT) so that the delegation chain verifier can resolve proof references.
pub(crate) fn build_proof_resolver(
    proof_tokens: Option<&[String]>,
) -> Result<BridgeProofResolver, ScpPyError> {
    let mut proofs = HashMap::new();

    if let Some(tokens) = proof_tokens {
        for encoded in tokens {
            let token = parse_ucan(encoded).map_err(ScpPyError::from)?;
            let cid = scp_core::crypto::ucan::mint::compute_cid(&token);
            proofs.insert(cid, token);
        }
    }

    Ok(BridgeProofResolver { proofs })
}

/// Public alias for `build_proof_resolver` used by `outlets.rs` and `mcp.rs`.
///
/// Accepts the same `Option<&[String]>` parameter as the internal function.
pub(crate) fn build_proof_resolver_from_tokens(
    proof_tokens: Option<&[String]>,
) -> Result<BridgeProofResolver, ScpPyError> {
    build_proof_resolver(proof_tokens)
}

// ---------------------------------------------------------------------------
// Module registration
// ---------------------------------------------------------------------------

/// Registers UCAN bridge classes on the `_scp_core` module.
///
/// Post-migration (Phase 4 PR 4 sub-slice C) UCAN operations are exposed as
/// methods on `SCP` (see the `#[pymethods]` block above) and registered
/// automatically with the class. Only [`PyUcanToken`] still requires manual
/// class registration here.
///
/// # Errors
///
/// Returns `PyErr` if registration of classes fails.
pub fn register_ucan(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyUcanToken>()?;
    m.add_class::<PyCapabilityValidation>()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// NOTE: scp-ffi has `test = false` in Cargo.toml because the PyO3 cdylib
// cannot link a test binary without Python dev headers. These tests are
// compiled and verified via `cargo check -p scp-ffi --tests` or through the
// Python test infrastructure (`maturin develop` + `pytest`).
//
// The scp-core validation pipeline (which `ucan_validate` delegates to)
// has comprehensive tests in `crates/scp-core/src/crypto/ucan/validate.rs`
// covering all 11 ADR-016 steps including:
// - Forged UCAN (invalid signature) rejection
// - Expired UCAN rejection
// - Valid UCAN with correct Ed25519 signature acceptance
// - Delegated chain with 3 levels validation
// - Capability exceeding parent delegation rejection
// - Nonce replay detection
// - Revocation checking
// - Audience/issuer chain validation
// - Ceiling compliance
//
// The bridge-specific tests below verify the DID resolver, proof resolver,
// and nonce tracker adapter implementations.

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
        let hex_str = hex::encode(pk_bytes);
        let did = format!("did:key:{hex_str}");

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
    // hex encode/decode — the bridge's own `crate::types::encode_hex` encoder
    // and the `hex` crate's decoder
    // -----------------------------------------------------------------------

    #[test]
    fn hex_encode_decode_roundtrip() {
        let bytes = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let encoded = crate::types::encode_hex(&bytes);
        assert_eq!(
            encoded, "0123456789abcdef",
            "encode_hex must emit lowercase hex with two characters per byte"
        );
        let decoded = hex::decode(&encoded).unwrap();
        assert_eq!(decoded, bytes);
    }

    // -----------------------------------------------------------------------
    // PyScp::ucan_revoke refuses until SCP-055 builds the revocation Commit
    // -----------------------------------------------------------------------

    /// Reads how many leaves a context's UCAN-registry event log holds.
    fn revoke_event_count(scp: &crate::scp::PyScp, context_id: &str) -> u64 {
        crate::runtime::with_context(&scp.inner, context_id, |rt| {
            Ok(scp_event_log::tree::event_count(&rt.event_log))
        })
        .expect("this context must be registered in UCAN state registry")
    }

    /// Asks `BridgeRevocationChecker`, which `ucan_validate` reads, whether
    /// a token carrying `token_cid` is revoked.
    fn revoke_checker_reports_revoked(
        scp: &crate::scp::PyScp,
        context_id: &str,
        token_cid: &str,
    ) -> bool {
        crate::runtime::with_context(&scp.inner, context_id, |rt| {
            let checker = crate::bridge_adapters::BridgeRevocationChecker {
                revocation_list: &rt.revocation_list,
            };
            Ok(checker.is_revoked(token_cid))
        })
        .expect("this context must be registered in UCAN state registry")
    }

    /// The context's creator A revokes a token A minted for member B in an
    /// `Active` context. The call refuses with `UcanError` `SCP-PERM-3031`,
    /// because no revocation Commit can be built, and changes nothing: the
    /// event log keeps its leaf count, the revocation list does not name the
    /// token, and the token still validates for B.
    #[test]
    fn ucan_revoke_refuses_with_perm_3031_and_changes_nothing() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let creator = scp
                .identity_create(py, "in_memory", None)
                .expect("identity_create should succeed")
                .did()
                .to_owned();
            let params = pyo3::types::PyDict::new(py);
            params
                .set_item("ceiling", vec!["messages:read", "messages:write"])
                .unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            params.set_item("memory_scope", "full").unwrap();
            let context_id = scp
                .context_create(py, &creator, &params)
                .expect("context_create should succeed")
                .context_id()
                .to_owned();
            let member = "did:dht:z6MkPyo3RevokeRefusedMember";
            let capability = format!("scp:ctx:{context_id}/messages:read");
            let token = scp
                .ucan_mint(
                    py,
                    &context_id,
                    member,
                    vec!["messages:read".to_owned()],
                    None,
                    None,
                )
                .expect("the creator may mint a token in its own context")
                .encoded;
            let events_before = revoke_event_count(&scp, &context_id);

            let err = scp
                .ucan_revoke(py, &context_id, &token, &creator)
                .expect_err("ucan_revoke must refuse while no revocation Commit can be built");
            assert!(
                err.is_instance_of::<crate::error::UcanError>(py)
                    && err
                        .to_string()
                        .contains(scp_ffi_common::error_codes::PERM_3031),
                "the refusal must be UcanError SCP-PERM-3031, got: {err}"
            );

            assert_eq!(
                revoke_event_count(&scp, &context_id),
                events_before,
                "a refused revocation must append no event-log leaf"
            );
            let token_cid = scp_core::crypto::ucan::revoke::compute_revocation_cid(&token);
            assert!(
                !revoke_checker_reports_revoked(&scp, &context_id, &token_cid),
                "a refused revocation must leave the revocation list without the token"
            );
            scp.ucan_validate(py, &context_id, &token, &capability, member, None)
                .expect("a token whose revocation was refused still validates");
        });
    }

    // -----------------------------------------------------------------------
    // BridgeDidResolver rejects malformed did:key hex
    //
    // Both cases drive `BridgeDidResolver::resolve_public_key`, one
    // production entry point this bridge hands to UCAN validation. An earlier
    // pair asserted on `hex::decode` directly, which pinned behaviour of a
    // third-party crate and left every bridge symbol free to change.
    // -----------------------------------------------------------------------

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
    // ucan_evaluate fail-closed audience (no silent self-default)
    // -----------------------------------------------------------------------

    /// An empty/whitespace `presenting_agent_did` is rejected by `validate_did`
    /// (it is not a valid `did:` string). Omission is impossible — the parameter
    /// is a required non-`Option` `&str`, so the type system enforces presence.
    /// The check fires before context lookup, so no registered context is needed.
    #[test]
    fn ucan_evaluate_rejects_empty_presenting_agent_did() {
        pyo3::Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let error = scp
                .ucan_evaluate(py, "ctx-1", "header.payload.sig", None, "   ", None)
                .expect_err("ucan_evaluate must fail closed on an empty presenting_agent_did");
            // Pin this rejection to `validate_did`, not to any later failure.
            // With that DID gate deleted, this call would still fail — on a
            // malformed token, or on an unregistered context — so a bare `is_err`
            // assertion would certify a removed gate.
            let message = error.to_string();
            assert!(
                message.contains("DID must not be empty"),
                "rejection must come from validate_did, got: {message}"
            );
        });
    }

    // -----------------------------------------------------------------------
    // ucan_validate fail-closed audience (no silent self-default) — symmetric
    // with the diagnostic `ucan_evaluate` gate above.
    // -----------------------------------------------------------------------

    /// An empty/whitespace `presenting_agent_did` is rejected by `validate_did`
    /// on the enforcing gate. Omission is impossible — the parameter is a required
    /// non-`Option` `&str`, so the type system enforces presence.
    #[test]
    fn ucan_validate_rejects_empty_presenting_agent_did() {
        pyo3::Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let error = scp
                .ucan_validate(
                    py,
                    "ctx-1",
                    "header.payload.sig",
                    "messages:write",
                    "   ",
                    None,
                )
                .expect_err("ucan_validate must fail closed on an empty presenting_agent_did");
            // Pin this rejection to `validate_did` — see a sibling
            // `ucan_evaluate` test for why a bare `is_err` assertion passes even
            // with that gate deleted.
            let message = error.to_string();
            assert!(
                message.contains("DID must not be empty"),
                "rejection must come from validate_did, got: {message}"
            );
        });
    }

    // -----------------------------------------------------------------------
    // Every UCAN authorization input reaches the supervisor actor
    //
    // `register_context` receives an EMPTY ceiling argument below.
    // The absence tests below build a context no supervisor actor serves, so
    // each entry point refuses at `active_ucan_role_state`, the lifecycle gate
    // that runs before the live role-state read; the refusal carries
    // `SCP-CTX-2023` and withholds the lifecycle state.
    // `every_ucan_entry_point_refuses_a_resident_actor_that_is_not_active`
    // covers the gate's other arm: an actor that still holds role state but
    // reports `Closing`. The e2e_bridge.rs tests
    // `ucan_validate_evaluate_and_delegate_compare_against_the_supervisor_ceiling`
    // and `ucan_mint_enforces_the_supervisor_ceiling_not_the_registration_ceiling`
    // prove which ceiling value step 8 compares against.
    // `ucan_mint_delegate_and_revoke_refuse_a_context_this_bridge_holds_no_state_for`
    // covers the revocable-state check mint, delegate and revoke run after the
    // gate.
    // -----------------------------------------------------------------------

    /// Builds a `PyScp` whose context has FFI state but NO supervisor actor, so
    /// every UCAN entry point fails closed at its lifecycle gate.
    fn scp_without_supervisor_context(prefix: &str, creator: &str) -> (crate::scp::PyScp, String) {
        crate::init_runtime().ok();
        let scp = crate::scp::PyScp::new_in_memory_for_test();
        let ctx_id = format!("{prefix}-{}", uuid::Uuid::new_v4());
        crate::runtime::register_context(&scp.inner, &ctx_id, creator, &[]).unwrap();
        (scp, ctx_id)
    }

    /// `ucan_validate` reads the ceiling and the context creator from the
    /// supervisor, so a context with no supervisor role state refuses before it
    /// touches bridge-owned UCAN state.
    #[test]
    fn ucan_validate_refuses_without_supervisor_role_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanValidateNoActor";
            let (scp, ctx_id) = scp_without_supervisor_context("ucan-validate-no-actor", creator);

            // A token that passes the non-empty, no-control-character input check
            // but does not parse: the call must refuse at the lifecycle gate, before
            // any parse-level verdict, so a parse error here means the parse ran first.
            let err = scp
                .ucan_validate(py, &ctx_id, "aaa.bbb.ccc", "messages:write", creator, None)
                .expect_err("no supervisor role state must refuse the validation");
            let message = format!("{err}");
            assert!(
                message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && message.contains("SCP-CTX-2023"),
                "the refusal must come from the lifecycle gate: {message}"
            );
            crate::runtime::remove_context(&scp.inner, &ctx_id);
        });
    }

    /// `ucan_mint` and `ucan_delegate` refuse a context the supervisor serves
    /// as `Active` when this bridge holds no `FfiBridgeState` for it, the state
    /// an import or a restore leaves on this bridge, with `ContextError`
    /// `SCP-CTX-2001`; that state holds the revocation list `ucan_validate`
    /// reads. `ucan_revoke` reads no bridge state and refuses the same context
    /// with `UcanError` `SCP-PERM-3031`, the code the napi and `UniFFI` bridges
    /// return for the same input.
    #[test]
    fn a_context_this_bridge_holds_no_state_for_refuses_mint_and_delegate_and_revoke_reaches_perm_3031()
     {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanNoBridgeState";
            crate::init_runtime().ok();
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = &*scp.inner;
            let ctx_id = format!("ucan-no-bridge-state-{}", uuid::Uuid::new_v4());
            crate::runtime::init_context_manager_for_test(bi)
                .expect("the test supervisor initializes");
            crate::runtime::create_supervisor_context_for_test(
                bi,
                &ctx_id,
                creator,
                &["messages:read".to_owned(), "messages:write".to_owned()],
            );
            assert!(
                matches!(
                    crate::runtime::read_live_context_state(py, bi, &ctx_id),
                    Ok(Some(scp_core::context::ContextState::Active))
                ),
                "the fixture must leave the actor Active, so only the state check refuses"
            );

            let refusals: [(&str, PyResult<()>); 2] = [
                (
                    "mint",
                    scp.ucan_mint(
                        py,
                        &ctx_id,
                        "did:dht:z6MkUcanNoBridgeStateAudience",
                        vec!["messages:write".to_owned()],
                        None,
                        None,
                    )
                    .map(drop),
                ),
                (
                    "delegate",
                    scp.ucan_delegate(
                        py,
                        &ctx_id,
                        creator,
                        "did:dht:z6MkUcanNoBridgeStateAudience",
                        "aaa.bbb.ccc",
                        vec!["messages:write".to_owned()],
                        None,
                    )
                    .map(drop),
                ),
            ];
            for (entry_point, result) in refusals {
                let message = format!(
                    "{}",
                    result.expect_err("a context with no bridge state must refuse")
                );
                assert!(
                    message.contains("SCP-CTX-2001")
                        && message.contains("not found in FFI state registry"),
                    "{entry_point} must refuse at the bridge-state check: {message}"
                );
            }

            let err = scp
                .ucan_revoke(py, &ctx_id, "aaa.bbb.ccc", creator)
                .expect_err("ucan_revoke must refuse");
            assert!(
                err.is_instance_of::<crate::error::UcanError>(py)
                    && err
                        .to_string()
                        .contains(scp_ffi_common::error_codes::PERM_3031),
                "revoke must refuse with UcanError SCP-PERM-3031, got: {err}"
            );
        });
    }

    /// Drives `context_id`'s supervisor actor from `Active` to `Closing` through
    /// the `CloseContext` dispatch the bridges' `context_close` sends. The actor
    /// stays resident and keeps its role state.
    fn close_supervisor_context(
        bi: &crate::runtime::PyBridgeInstance,
        context_id: &str,
        creator: &str,
    ) {
        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(bi).expect("supervisor"));
        let rt = crate::runtime().expect("tokio runtime");
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id: context_id.to_owned(),
                initiator_did: scp_did::DID(creator.to_owned()),
            }),
            reply: tx,
        };
        rt.block_on(async move {
            sup.dispatch_lifecycle_command(cmd)
                .await
                .expect("close dispatch");
            rx.await.expect("close reply").expect("close must succeed");
        });
    }

    /// Every UCAN entry point refuses a context whose supervisor actor is still
    /// resident and still answers `live_role_state`, but reports `Closing`.
    ///
    /// In this state only the lifecycle gate refuses: the role-state read
    /// succeeds, so a gate weakened to an existence check (`Ok(Some(_))`) or
    /// dropped from one entry point lets that entry point run against a context
    /// the supervisor has stopped serving, and this test goes red. The same
    /// five calls against a context no actor serves pin the gate's absent arm,
    /// `ucan_mint` included.
    #[test]
    fn every_ucan_entry_point_refuses_a_resident_actor_that_is_not_active() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanGateClosing";
            crate::init_runtime().ok();
            let closing = crate::scp::PyScp::new_in_memory_for_test();
            let bi = &*closing.inner;
            let ctx_id = format!("ucan-gate-closing-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(bi, &ctx_id, creator, &[]).unwrap();
            crate::runtime::create_supervisor_context_for_test(
                bi,
                &ctx_id,
                creator,
                &[
                    "messages:read".to_owned(),
                    "messages:write".to_owned(),
                    "context:close".to_owned(),
                ],
            );
            close_supervisor_context(bi, &ctx_id, creator);
            assert!(
                matches!(
                    crate::runtime::read_live_context_state(py, bi, &ctx_id),
                    Ok(Some(scp_core::context::ContextState::Closing))
                ),
                "the fixture must leave the actor resident in Closing"
            );
            assert!(
                crate::runtime::live_role_state(py, bi, &ctx_id).is_ok(),
                "the fixture must leave the role state readable, so only the gate refuses"
            );

            let (absent, absent_ctx) =
                scp_without_supervisor_context("ucan-gate-absent", "did:dht:z6MkUcanGateAbsent");

            for (fixture, scp, ctx) in [
                ("closing", &closing, &ctx_id),
                ("absent", &absent, &absent_ctx),
            ] {
                let refusals: [(&str, PyResult<()>); 5] = [
                    (
                        "validate",
                        scp.ucan_validate(py, ctx, "aaa.bbb.ccc", "messages:write", creator, None)
                            .map(drop),
                    ),
                    (
                        "evaluate",
                        scp.ucan_evaluate(
                            py,
                            ctx,
                            "aaa.bbb.ccc",
                            Some("messages:write"),
                            creator,
                            None,
                        )
                        .map(drop),
                    ),
                    (
                        "mint",
                        scp.ucan_mint(
                            py,
                            ctx,
                            "did:dht:z6MkUcanGateAudience",
                            vec!["messages:write".to_owned()],
                            None,
                            None,
                        )
                        .map(drop),
                    ),
                    (
                        "delegate",
                        scp.ucan_delegate(
                            py,
                            ctx,
                            creator,
                            "did:dht:z6MkUcanGateAudience",
                            "aaa.bbb.ccc",
                            vec!["messages:write".to_owned()],
                            None,
                        )
                        .map(drop),
                    ),
                    ("revoke", scp.ucan_revoke(py, ctx, "aaa.bbb.ccc", creator)),
                ];
                for (entry_point, result) in refusals {
                    let message = format!(
                        "{}",
                        result.expect_err("a non-Active context must refuse every UCAN call")
                    );
                    assert!(
                        message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                            && message.contains("SCP-CTX-2023"),
                        "{entry_point} ({fixture}) must refuse at the lifecycle gate: {message}"
                    );
                }
            }
            crate::runtime::remove_context(&absent.inner, &absent_ctx);
            crate::runtime::remove_context(bi, &ctx_id);
        });
    }

    /// `every_ucan_entry_point_withholds_a_faulted_actor` and its helper, under the
    /// one `testing` gate both need.
    #[cfg(feature = "testing")]
    mod faulted_actor {
        use super::*;

        /// Calls every UCAN entry point against `ctx_id`.
        fn faulted_ucan_refusals(
            py: Python<'_>,
            scp: &crate::scp::PyScp,
            ctx_id: &str,
            creator: &str,
        ) -> [(&'static str, PyResult<()>); 5] {
            [
                (
                    "validate",
                    scp.ucan_validate(py, ctx_id, "aaa.bbb.ccc", "messages:write", creator, None)
                        .map(drop),
                ),
                (
                    "evaluate",
                    scp.ucan_evaluate(
                        py,
                        ctx_id,
                        "aaa.bbb.ccc",
                        Some("messages:write"),
                        creator,
                        None,
                    )
                    .map(drop),
                ),
                (
                    "mint",
                    scp.ucan_mint(
                        py,
                        ctx_id,
                        "did:dht:z6MkUcanGateFaultedAudience",
                        vec!["messages:write".to_owned()],
                        None,
                        None,
                    )
                    .map(drop),
                ),
                (
                    "delegate",
                    scp.ucan_delegate(
                        py,
                        ctx_id,
                        creator,
                        "did:dht:z6MkUcanGateFaultedAudience",
                        "aaa.bbb.ccc",
                        vec!["messages:write".to_owned()],
                        None,
                    )
                    .map(drop),
                ),
                (
                    "revoke",
                    scp.ucan_revoke(py, ctx_id, "aaa.bbb.ccc", creator),
                ),
            ]
        }

        /// Every UCAN entry point refuses a context whose actor crashed, was
        /// poisoned, or does not answer with the withheld `SCP-CTX-2023` refusal,
        /// and the refusal names neither the fault's own code nor the context.
        ///
        /// Each entry point reads the lifecycle state and the role state through
        /// `active_ucan_role_state`, so a fault refuses the same way whichever of
        /// the two reads it lands on; an entry point that read the role state
        /// through `live_role_state` directly would pass `SCP-CTX-2130`,
        /// `SCP-CTX-2134` or `SCP-CTX-2135` and the context id to an unauthorized
        /// caller. The `e2e_bridge.rs` tests pin that the same entry points pass the
        /// gate for an `Active` context.
        #[test]
        fn every_ucan_entry_point_withholds_a_faulted_actor() {
            let creator = "did:dht:z6MkUcanGateFaulted";
            crate::init_runtime().ok();
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = &*scp.inner;
            crate::runtime::init_context_manager_for_test(bi)
                .expect("the test supervisor initializes");
            let sup = std::sync::Arc::clone(crate::runtime::supervisor(bi).expect("supervisor"));
            let rt = crate::runtime().expect("tokio runtime");

            for fault in ["mid_respawn", "poisoned", "unreachable"] {
                let ctx_id = format!("ucan-gate-{fault}-{}", uuid::Uuid::new_v4());
                crate::runtime::register_context(bi, &ctx_id, creator, &[]).unwrap();
                crate::runtime::create_supervisor_context_for_test(
                    bi,
                    &ctx_id,
                    creator,
                    &["messages:read".to_owned(), "messages:write".to_owned()],
                );
                match fault {
                    "mid_respawn" => rt.block_on(sup.test_hold_context_mid_respawn(&ctx_id)),
                    "poisoned" => rt.block_on(sup.test_poison_context(&ctx_id)),
                    _ => sup.test_make_actor_unreachable(&ctx_id),
                }
                assert!(
                    !matches!(
                        Python::with_gil(|py| crate::runtime::read_live_context_state(
                            py, bi, &ctx_id
                        )),
                        Ok(Some(scp_core::context::ContextState::Active))
                    ),
                    "the fixture must leave the context unable to read Active ({fault})"
                );

                let refusals =
                    Python::with_gil(|py| faulted_ucan_refusals(py, &scp, &ctx_id, creator));
                for (entry_point, result) in refusals {
                    let message = format!(
                        "{}",
                        result.expect_err("a faulted context must refuse every UCAN call")
                    );
                    assert!(
                        message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                            && message.contains("SCP-CTX-2023"),
                        "{entry_point} ({fault}) must refuse with the withheld refusal: {message}"
                    );
                    assert!(
                        !message.contains("SCP-CTX-2130")
                            && !message.contains("SCP-CTX-2134")
                            && !message.contains("SCP-CTX-2135")
                            && !message.contains(&ctx_id),
                        "{entry_point} ({fault}) must not disclose the fault or echo the id: {message}"
                    );
                }
                crate::runtime::remove_context(bi, &ctx_id);
            }
        }
    }

    /// Every UCAN entry point returns the bridge's own error unchanged when the
    /// bridge is suspended or has no `ContextManager` attached, and never the
    /// withheld `SCP-CTX-2023` refusal: that state belongs to the caller's
    /// bridge instance, not to the context, so a caller told the context is not
    /// active would never learn to call `resume()`. The suspended bridge serves
    /// an `Active` context its gate admits before the suspend, so each refusal
    /// comes from the suspend and not from the context.
    #[test]
    fn every_ucan_entry_point_returns_a_bridge_instance_error_unchanged() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanGateSuspended";
            let calls =
                |scp: &crate::scp::PyScp, ctx_id: &str| -> [(&'static str, PyResult<()>); 5] {
                    [
                        (
                            "validate",
                            scp.ucan_validate(
                                py,
                                ctx_id,
                                "aaa.bbb.ccc",
                                "messages:write",
                                creator,
                                None,
                            )
                            .map(drop),
                        ),
                        (
                            "evaluate",
                            scp.ucan_evaluate(
                                py,
                                ctx_id,
                                "aaa.bbb.ccc",
                                Some("messages:write"),
                                creator,
                                None,
                            )
                            .map(drop),
                        ),
                        (
                            "mint",
                            scp.ucan_mint(
                                py,
                                ctx_id,
                                "did:dht:z6MkUcanGateSuspendedAudience",
                                vec!["messages:write".to_owned()],
                                None,
                                None,
                            )
                            .map(drop),
                        ),
                        (
                            "delegate",
                            scp.ucan_delegate(
                                py,
                                ctx_id,
                                creator,
                                "did:dht:z6MkUcanGateSuspendedAudience",
                                "aaa.bbb.ccc",
                                vec!["messages:write".to_owned()],
                                None,
                            )
                            .map(drop),
                        ),
                        (
                            "revoke",
                            scp.ucan_revoke(py, ctx_id, "aaa.bbb.ccc", creator),
                        ),
                    ]
                };

            crate::init_runtime().ok();
            let suspended = crate::scp::PyScp::new_in_memory_for_test();
            let ctx_id = format!("ucan-gate-suspended-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(&suspended.inner, &ctx_id, creator, &[]).unwrap();
            crate::runtime::create_supervisor_context_for_test(
                &suspended.inner,
                &ctx_id,
                creator,
                &["messages:read".to_owned(), "messages:write".to_owned()],
            );
            active_ucan_role_state(py, &suspended.inner, &ctx_id, "validate a UCAN in context")
                .expect("the gate must admit the Active context before the suspend");
            suspended.suspend(py, 10_000).expect("suspend");

            let unattached = crate::scp::PyScp::new_in_memory_for_test();
            assert!(
                !unattached.inner.core.has_supervisor(),
                "the fixture must leave the bridge with no ContextManager attached"
            );

            for (bridge, scp, expected) in [
                ("suspended", &suspended, "bridge is suspended"),
                ("unattached", &unattached, "ContextManager not yet attached"),
            ] {
                for (entry_point, result) in calls(scp, &ctx_id) {
                    let message = result
                        .expect_err("a bridge that cannot reach its supervisor must refuse")
                        .to_string();
                    assert!(
                        message.contains(expected),
                        "{entry_point} ({bridge}) must return the bridge's own error: {message}"
                    );
                    assert!(
                        !message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                            && !message.contains("SCP-CTX-2023"),
                        "{entry_point} ({bridge}) must not report bridge state as the withheld \
                     context refusal: {message}"
                    );
                }
            }
            crate::runtime::remove_context(&suspended.inner, &ctx_id);
        });
    }

    /// `ucan_evaluate` reads the same two supervisor-owned inputs the enforcing
    /// `ucan_validate` reads, so the diagnostic refuses on the same condition.
    #[test]
    fn ucan_evaluate_refuses_without_supervisor_role_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanEvaluateNoActor";
            let (scp, ctx_id) = scp_without_supervisor_context("ucan-evaluate-no-actor", creator);

            let err = scp
                .ucan_evaluate(
                    py,
                    &ctx_id,
                    "aaa.bbb.ccc",
                    Some("messages:write"),
                    creator,
                    None,
                )
                .expect_err("no supervisor role state must refuse the evaluation");
            let message = format!("{err}");
            assert!(
                message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && message.contains("SCP-CTX-2023"),
                "the refusal must come from the lifecycle gate: {message}"
            );
            crate::runtime::remove_context(&scp.inner, &ctx_id);
        });
    }

    /// `ucan_mint` takes its issuer and its mint-time ceiling from the
    /// supervisor, so the DID named in the refusal is the supervisor's creator.
    #[test]
    fn ucan_mint_reads_the_supervisor_creator_as_issuer() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let ffi_creator = "did:dht:z6MkUcanMintFfiCreator";
            let supervisor_creator = "did:dht:z6MkUcanMintSupervisorCreator";
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = &*scp.inner;
            let ctx_id = format!("ucan-mint-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(bi, &ctx_id, ffi_creator, &[]).unwrap();
            crate::runtime::create_supervisor_context_for_test(
                bi,
                &ctx_id,
                supervisor_creator,
                &["messages:read".to_owned(), "messages:write".to_owned()],
            );

            // Neither DID is custodied on this instance, so the identity lookup
            // refuses and names the issuer the mint selected.
            let err = scp
                .ucan_mint(
                    py,
                    &ctx_id,
                    "did:dht:z6MkUcanMintAudience",
                    vec!["messages:write".to_owned()],
                    None,
                    None,
                )
                .expect_err("an uncustodied issuer DID must refuse");
            let message = format!("{err}");
            assert!(
                message.contains(supervisor_creator),
                "the mint must issue as the supervisor's creator DID: {message}"
            );
            crate::runtime::remove_context(bi, &ctx_id);
        });
    }

    /// `ucan_delegate` takes its delegation-time ceiling from the supervisor, so
    /// a context with no supervisor role state refuses before it parses the
    /// parent token.
    #[test]
    fn ucan_delegate_refuses_without_supervisor_role_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanDelegateNoActor";
            let (scp, ctx_id) = scp_without_supervisor_context("ucan-delegate-no-actor", creator);

            let err = scp
                .ucan_delegate(
                    py,
                    &ctx_id,
                    creator,
                    "did:dht:z6MkUcanDelegateAudience",
                    "aaa.bbb.ccc",
                    vec!["messages:write".to_owned()],
                    None,
                )
                .expect_err("no supervisor role state must refuse the delegation");
            let message = format!("{err}");
            assert!(
                message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && message.contains("SCP-CTX-2023"),
                "the refusal must come from the lifecycle gate: {message}"
            );
            crate::runtime::remove_context(&scp.inner, &ctx_id);
        });
    }

    /// `ucan_revoke` runs the supervisor lifecycle gate before it refuses, so a
    /// context with no supervisor role state refuses with `SCP-CTX-2023`, not
    /// with the `SCP-PERM-3031` refusal.
    #[test]
    fn ucan_revoke_refuses_without_supervisor_role_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkUcanRevokeNoActor";
            let (scp, ctx_id) = scp_without_supervisor_context("ucan-revoke-no-actor", creator);

            let err = scp
                .ucan_revoke(py, &ctx_id, "aaa.bbb.ccc", creator)
                .expect_err("no supervisor role state must refuse the revocation");
            let message = format!("{err}");
            assert!(
                message.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && message.contains("SCP-CTX-2023"),
                "the refusal must come from the lifecycle gate: {message}"
            );
            crate::runtime::remove_context(&scp.inner, &ctx_id);
        });
    }

    /// Writes a durable revocation record naming `token` for `context_id` to
    /// `scp`'s store, as a revocation would leave it once SCP-055 builds the
    /// revocation Commit.
    fn persist_revocation_record(scp: &crate::scp::PyScp, context_id: &str, token: &str) {
        let mut revocations =
            scp_core::crypto::ucan::revoke::RevocationList::new(context_id.to_owned());
        revocations.revoke(scp_core::crypto::ucan::revoke::compute_revocation_cid(
            token,
        ));
        crate::runtime()
            .expect("bridge runtime")
            .block_on(scp_ffi_common::ucan_durable_state::persist_revocation_list(
                scp.inner
                    .storage_provider()
                    .expect("the instance selected a store"),
                context_id,
                &revocations,
            ))
            .expect("the durable revocation record must land");
    }

    /// A bridge instance over the `SQLCipher` store at `path`, as a process
    /// that opens that store sees it.
    fn sqlcipher_scp(path: &std::path::Path) -> crate::scp::PyScp {
        crate::scp::PyScp::from_bridge_instance(std::sync::Arc::new(
            crate::runtime::PyBridgeInstance::with_storage_py(
                crate::runtime::StorageConfig::Sqlite {
                    path: path.to_path_buf(),
                    key: crate::runtime::SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![
                        0x5Au8;
                        32
                    ])),
                },
            )
            .expect("SQLCipher open must succeed"),
        ))
    }

    /// A token revoked and a nonce recorded on one bridge instance stay
    /// revoked and recorded on a new instance opened over the same store.
    ///
    /// Instance A creates a context, mints three tokens, writes a durable
    /// revocation record naming the first without presenting it, and presents
    /// the second. No bridge call writes that record until SCP-055 builds the
    /// revocation Commit, so the test writes it through
    /// `ucan_durable_state::persist_revocation_list`. Instance B reopens the
    /// `SQLCipher` store, restores the context, and registers its bridge state
    /// through the readmitting registration path, so the only source of B's
    /// revocation list and nonce tracker is the durable record A wrote. B must
    /// refuse the first token as revoked, the second as a replay, and accept
    /// the third.
    #[test]
    fn ucan_revocation_and_nonce_survive_a_bridge_instance_restart() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        let tmp = tempfile::tempdir().expect("tempdir");
        let open = || sqlcipher_scp(tmp.path());

        Python::with_gil(|py| {
            let scp = open();
            let creator = scp
                .identity_create(py, "in_memory", None)
                .expect("identity_create should succeed")
                .did()
                .to_owned();
            let params = pyo3::types::PyDict::new(py);
            params
                .set_item("ceiling", vec!["messages:read", "messages:write"])
                .unwrap();
            let governance = crate::runtime::single_admin_governance_for_test(py);
            params.set_item("governance", governance).unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            params.set_item("memory_scope", "full").unwrap();
            let context_id = scp
                .context_create(py, &creator, &params)
                .expect("context_create should succeed")
                .context_id()
                .to_owned();
            let member = "did:dht:z6MkPyo3RevokedAcrossRestart";
            let capability = format!("scp:ctx:{context_id}/messages:read");

            let tokens: Vec<String> = (0..3)
                .map(|_| {
                    scp.ucan_mint(
                        py,
                        &context_id,
                        member,
                        vec!["messages:read".to_owned()],
                        None,
                        None,
                    )
                    .expect("the creator may mint a token in its own context")
                    .encoded
                })
                .collect();
            let (revoked, used, untouched) = (&tokens[0], &tokens[1], &tokens[2]);

            // A never presents the revoked token: step 9 records a nonce before
            // step 10 checks revocation, so a presentation here would make B
            // refuse it as a replay and hide whether the revocation survived.
            persist_revocation_record(&scp, &context_id, revoked);
            scp.ucan_validate(py, &context_id, used, &capability, member, None)
                .expect("an unrevoked token validates on A");
            // The PyO3 resolver keeps its DHT client per instance, and under
            // `testing` that client is an in-memory store. Hand A's client to B
            // so B reads the DHT A published to, as two processes share the
            // Mainline DHT.
            let dht = crate::runtime::resolver_dht_client(&scp.inner)
                .expect("identity_create attaches A's DHT client");
            scp.shutdown(py, 10_000)
                .expect("A's shutdown must release the store");
            drop(scp);

            let reopened = open();
            crate::runtime::init_context_manager_for_test(&reopened.inner).expect("supervisor");
            // A restarted process resolves the issuer's DID document through
            // the resolver an identity call attaches; B makes no identity call.
            crate::runtime::set_resolver_dht_client(&reopened.inner, dht);
            crate::identity::ensure_did_resolver_initialized_on(
                &reopened.inner,
                crate::runtime().expect("bridge runtime").handle().clone(),
            )
            .expect("resolver initialization must succeed on B");
            let restored = reopened
                .restore_all_contexts(py)
                .expect("restore_all_contexts must succeed on the reopened store");
            assert!(
                restored.contains(&context_id),
                "the reopened instance must restore the context: {restored}"
            );
            assert!(
                crate::runtime::with_context(&reopened.inner, &context_id, |_| Ok(())).is_err(),
                "instance B starts with no per-context UCAN state"
            );
            crate::runtime::readmit_and_register_ffi_state(&reopened.inner, &context_id, &[])
                .expect("B registers the restored context's bridge state");

            let err = reopened
                .ucan_validate(py, &context_id, revoked, &capability, member, None)
                .expect_err("a token revoked before the restart must stay revoked after it");
            assert!(
                err.to_string().contains("token revoked"),
                "B reported: {err}"
            );

            let err = reopened
                .ucan_validate(py, &context_id, used, &capability, member, None)
                .expect_err("a nonce accepted before the restart must stay used after it");
            assert!(
                err.to_string().contains("nonce reused"),
                "B reported: {err}"
            );

            reopened
                .ucan_validate(py, &context_id, untouched, &capability, member, None)
                .expect("a token nobody revoked or presented still validates after the restart");
            reopened
                .shutdown(py, 10_000)
                .expect("B's shutdown must release the store");
        });
    }
}
