//! `PyO3` bridge functions for SCP context lifecycle and messaging.
//!
//! This module exposes context operations to Python as flat `#[pyfunction]`
//! definitions and opaque `#[pyclass]` types. The Pythonic wrapper layer
//! (`scp_sdk.Context`) in pure Python builds async context managers and
//! method-chaining ergonomics on top of these primitives.
//!
//! # Types
//!
//! - [`PyContextHandle`] -- Opaque handle to a context, storing metadata
//!   (context ID, lifecycle state, creator DID).
//! - [`PyContextParams`] -- Context creation parameters, constructed from a
//!   Python dict.
//! - [`PyMessage`] -- A received message with sender DID, payload, timestamp,
//!   and context ID.
//! - [`PyMessageReceiver`] -- Async iterator over incoming messages, wrapping
//!   a `tokio::sync::mpsc::Receiver<PyMessage>`.
//!
//! # Bridge functions
//!
//! All bridge functions accept `identity_did: &str` rather than a `PyIdentity`
//! reference. The Python SDK wrapper extracts `.did` before calling these
//! functions, avoiding cross-module coupling at the bridge level (identity.rs
//! is implemented separately).
//!
//! See ADR-013 in `.docs/adrs/phase-3.md` for the full specification.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use scp_clock::Clock;
use scp_platform::traits::KeyCustody;
use tokio::sync::mpsc;

use scp_ffi_common::error_codes as codes;

use crate::validate;

// ---------------------------------------------------------------------------
// Lifecycle-state gate
// ---------------------------------------------------------------------------

/// Renders a lifecycle state as the string this bridge reports to Python.
///
/// Delegates to [`scp_ffi_common::context_state_str`], the rendering
/// `scp-ffi-common` defines for every bridge, so this bridge reports the
/// vocabulary that function pins.
const fn context_state_str(state: &scp_core::context::ContextState) -> &'static str {
    scp_ffi_common::context_state_str(state)
}

/// What `context_close` does after its first live lifecycle read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseDecision {
    /// The supervisor reports `Active`: dispatch `CloseContext`.
    Dispatch,
    /// No actor serves the context, or the supervisor reports `Closed`,
    /// `Expired` or `Tombstoned`: skip the dispatch.
    SkipDispatch,
}

/// The refusal `context_close` returns for a lifecycle state it neither
/// dispatches for nor releases: `SCP-CTX-2134` (`ContextPoisoned`) for
/// `Poisoned`, and `SCP-CTX-2017` naming the state for every other state.
fn close_state_refusal(
    context_id: &str,
    state: &scp_core::context::ContextState,
) -> crate::error::ScpPyError {
    if matches!(state, scp_core::context::ContextState::Poisoned) {
        return crate::error::ScpPyError::from(scp_core::context::ContextError::ContextPoisoned(
            context_id.to_owned(),
        ));
    }
    let state_name = context_state_str(state);
    crate::error::ScpPyError::ContextError {
        message: format!("cannot close context in '{state_name}' state"),
        code: codes::CTX_2017.to_owned(),
    }
}

/// Decides from the supervisor's first lifecycle answer what `context_close`
/// does.
///
/// # Errors
///
/// Returns [`close_state_refusal`]'s error for `Creating`, `Closing`,
/// `MigratingOut` and `Poisoned`.
fn close_decision(
    context_id: &str,
    state: Option<&scp_core::context::ContextState>,
) -> Result<CloseDecision, crate::error::ScpPyError> {
    use scp_core::context::ContextState;
    match state {
        None | Some(ContextState::Closed | ContextState::Expired | ContextState::Tombstoned) => {
            Ok(CloseDecision::SkipDispatch)
        }
        Some(ContextState::Active) => Ok(CloseDecision::Dispatch),
        Some(
            other @ (ContextState::Creating
            | ContextState::Closing
            | ContextState::MigratingOut
            | ContextState::Poisoned),
        ) => Err(close_state_refusal(context_id, other)),
    }
}

/// Runs `context_close` on `sup`, the supervisor the call resolved, given
/// `live`, that supervisor's first lifecycle answer for the handle's context.
///
/// # Errors
///
/// Returns the errors `context_close` documents for its close decision and its
/// `CloseContext` dispatch, and a `ContextError` with code `SCP-CTX-2017` when
/// the supervisor reports the context `Active` again after the dispatch or the
/// skipped dispatch.
fn close_context_on(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    handle: &PyContextHandle,
    identity_did: &str,
    sup: &std::sync::Arc<scp_core::context::supervisor::Supervisor>,
    live: Option<&scp_core::context::ContextState>,
) -> PyResult<()> {
    let decision = close_decision(&handle.context_id, live)?;
    // ----------------------------------------------------------------
    // Teardown ordering (close-auth-honoring, fail-closed on success).
    //
    // The `CloseContext` dispatch enforces close authorization: the
    // actor close handler runs `ttl::close_context`, which gates on the
    // initiator's `ContextClose` capability and the governance model and
    // can reject with `PermissionDenied` (or other non-idempotent
    // errors). Close is NON-terminal for the supervisor actor — it
    // transitions the context lifecycle to Closing and does NOT despawn
    // the actor (see `handle_close_context_actor`). Because the actor
    // stays alive, its per-context hard-rate-limit bucket remains live
    // and `try_consume_hard_rate_limit_from_any_context` stays
    // fail-CLOSED throughout; there is no despawn window in which the
    // rate limit fails open.
    //
    // The defense-in-depth value of removing the FFI bridge state (which
    // backs `with_context` outlet dispatch) is that, on a SUCCESSFUL
    // close, the bridge outlet-dispatch lookup fails closed first — once
    // the state is gone, `with_context` returns `not found` and the outlet
    // cannot dispatch. To make that property honor close authorization,
    // the dispatch runs BEFORE removal. Restoring an already-
    // removed `FfiBridgeState` is not viable: it holds non-reconstructible
    // live state (channel senders, registered outlet handlers, sessions,
    // the accumulated event log, nonce tracker, revocation list) that
    // `register_ffi_state` cannot rebuild.
    //
    // The receive channel lives inside the `FfiBridgeState`, so capture
    // a clone of its sender BEFORE any removal and use it to deliver the
    // drained `SystemClose` event AFTER the close completes (the close is
    // what produces that event). The clone keeps the receiver alive even
    // once the registry entry is dropped.
    let close_channel = crate::runtime::clone_receive_channel_handles(bi, &handle.context_id);

    // Delegate close to the shared supervisor FIRST so close
    // authorization (and any other precondition) is honored before the
    // FFI bridge state is touched. The bridge runs no capability check of
    // its own: the `CloseContext` dispatch runs `ttl::close_context`, which
    // checks the `ContextClose` capability.
    if decision == CloseDecision::Dispatch {
        let initiator_did = scp_did::DID(identity_did.to_owned());
        let sup = std::sync::Arc::clone(sup);
        let context_id = handle.context_id.clone();

        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id,
                initiator_did,
            }),
            reply: tx,
        };
        // A dispatch error and the actor's reply both arrive as the inner
        // `ContextError`; the outer error is a dropped reply.
        let dispatch_outcome: Result<
            Result<scp_core::context::ttl::CloseResult, scp_core::context::ContextError>,
            tokio::sync::oneshot::error::RecvError,
        > = crate::actor_wait::block_on_released(py, async move {
            if let Err(e) = sup.dispatch_lifecycle_command(cmd).await {
                return Ok(Err(e));
            }
            rx.await
        })?;
        // A failed dispatch returns its error here and releases nothing.
        check_close_dispatch_outcome(dispatch_outcome)?;
    }

    // Remove the FFI bridge state, so bridge outlet dispatch fails closed for
    // this id, unless the supervisor reports the context `Active` again.
    if !crate::runtime::release_context_unless_readmitted(py, bi, sup, &handle.context_id) {
        return Err(crate::error::ScpPyError::ContextError {
            message: "the context returned to Active while this close ran; it stays open and \
                      keeps its state on this bridge"
                .to_owned(),
            code: codes::CTX_2017.to_owned(),
        }
        .into());
    }

    // Transition directly to "closed" (skipping "closing" for the bridge
    // layer -- the full runtime will implement the cooperative closing window).
    // This writes the handle's cached snapshot, which the `state` getter
    // reports; the gate above read the supervisor rather than this string.
    // The close has already happened, so a poisoned lock is recovered rather
    // than failing the call and skipping the `SystemClose` delivery below.
    {
        let mut cached_state = handle
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        "closed".clone_into(&mut cached_state);
    }

    // Bridge: drain the `SystemClose` event the close produced and
    // deliver it through the channel sender captured before FFI-state
    // removal, so an active receiver still observes the close (#332).
    // The FFI state is already gone, so delivery cannot go through
    // `with_context`; it uses the captured sender directly.
    drain_and_deliver_via_sender(py, bi, &handle.context_id, close_channel);

    Ok(())
}

/// Turns the outcome of `context_close`'s `CloseContext` dispatch into the
/// close's result.
///
/// # Errors
///
/// Returns the dispatch's `ContextError` converted through
/// `ScpPyError::from`, and a `ContextError` with code `SCP-CTX-2000` when the
/// actor's reply was dropped.
fn check_close_dispatch_outcome(
    outcome: Result<
        Result<scp_core::context::ttl::CloseResult, scp_core::context::ContextError>,
        tokio::sync::oneshot::error::RecvError,
    >,
) -> Result<(), crate::error::ScpPyError> {
    match outcome {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(crate::error::ScpPyError::from(e)),
        Err(e) => Err(crate::error::ScpPyError::ContextError {
            message: format!("close_context shim reply dropped: {e}"),
            code: codes::CTX_2000.to_owned(),
        }),
    }
}

/// Rejects an operation unless a context's supervisor actor reports `Active`.
///
/// `verb` names the operation in the error a caller receives, so
/// `require_active_context(py, bi, id, "join", codes::CTX_2013)` produces a
/// `ContextError` carrying `SCP-CTX-2013` and "cannot join context in
/// 'closed' state -- context must be 'active'". `code` is the operation's own
/// code, and a context no supervisor actor serves is refused with it too.
///
/// A poisoned context is the exception: it is refused with `SCP-CTX-2134`
/// `ContextPoisoned`, never with `code`. ADR-049 §10 makes that code on the
/// next per-context operation the authoritative poison signal a caller
/// branches on for operator recovery. A crashed or mid-respawn actor already
/// surfaces as `SCP-CTX-2135` `ActorCrashed` through
/// [`crate::runtime::live_context_state`].
///
/// The state comes from [`crate::runtime::live_context_state`], which queries
/// the context's supervisor actor. Reading
/// [`PyContextHandle`]'s `state` string instead would admit an operation into a
/// context a TTL expiry, another member's close, a migration, or an actor
/// poison had already taken out of service, because that string only records a
/// transition this bridge itself observed.
fn require_active_context(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    context_id: &str,
    verb: &str,
    code: &str,
) -> PyResult<()> {
    let state = crate::runtime::live_context_state(py, bi, context_id, code)?;
    if matches!(state, scp_core::context::ContextState::Active) {
        return Ok(());
    }
    if matches!(state, scp_core::context::ContextState::Poisoned) {
        return Err(crate::error::ScpPyError::from(
            scp_core::context::ContextError::ContextPoisoned(context_id.to_owned()),
        )
        .into());
    }
    let state_name = context_state_str(&state);
    Err(crate::error::ScpPyError::ContextError {
        message: format!(
            "cannot {verb} context in '{state_name}' state -- context must be 'active'"
        ),
        code: code.to_owned(),
    }
    .into())
}

// ---------------------------------------------------------------------------
// PyContextHandle
// ---------------------------------------------------------------------------

/// Opaque handle to an SCP context.
///
/// Stores context metadata: unique ID, lifecycle state, the DID of the
/// context creator, and creation-time parameters. The actual context runtime
/// (MLS group, transport connections) lives in scp-core and will be connected
/// in future stories.
///
/// Exposed to Python as `_scp_core.PyContextHandle` with read-only properties
/// for `context_id`, `state`, and spec §5.7 metadata (`mode`, `ceiling_policy`,
/// `promotion_policy`, `template_id`, `economic_policy`).
#[pyclass]
#[derive(Debug, Clone)]
pub struct PyContextHandle {
    /// Unique identifier for this context.
    context_id: String,
    /// Current lifecycle state: `"creating"`, `"active"`, `"closing"`, `"closed"`,
    /// `"expired"`, `"migrating_out"`, `"tombstoned"`.
    state: Arc<Mutex<String>>,
    /// DID of the context creator.
    creator_did: String,
    /// Creation-time context parameters, retained for spec §5.7 metadata visibility.
    params: PyContextParams,
    /// Bridge instance affinity id (Phase 4 PR 1 — #1549). The
    /// `PyBridgeInstance` that issued this handle. `#[pyfunction]` entry
    /// points that consume this handle must invoke the
    /// `pyscp_check_handle!` macro so cross-instance reuse is rejected
    /// with [`scp_ffi_common::error_codes::PERM_3030`].
    pub(crate) instance_id: u64,
}

#[pymethods]
impl PyContextHandle {
    /// Returns the context's unique identifier.
    #[getter]
    pub(crate) fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the context's current lifecycle state as a string.
    ///
    /// One of: `"creating"`, `"active"`, `"closing"`, `"closed"`, `"expired"`,
    /// `"migrating_out"`, `"tombstoned"`, `"poisoned"`.
    ///
    /// This is a **best-effort, cached** snapshot taken at the last observed
    /// transition — it is intentionally NOT a live supervisor read (that would
    /// add a mailbox round-trip to every call). Per ADR-049 §10, join, leave,
    /// send, receive, and every operation the supervisor answers read the
    /// supervisor and refuse a context whose actor the watchdog poisoned or
    /// found crashed; polling this getter may still report the last-known
    /// non-terminal state. Join,
    /// leave, send, and receive refuse a poisoned context with `SCP-CTX-2134`
    /// `ContextPoisoned`, as every operation the supervisor answers does, and
    /// surface a crashed or mid-respawn actor as `SCP-CTX-2135`
    /// `ActorCrashed`. They refuse any other non-active state with the
    /// operation's own code (`SCP-CTX-2013`, `SCP-CTX-2015`, `SCP-CTX-2019`,
    /// `SCP-CTX-2021`). Operator recovery from a poisoned context is
    /// `clear_poison` / process restart, not an SDK call.
    #[getter]
    fn state(&self) -> PyResult<String> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
        Ok(guard.clone())
    }

    /// Returns the DID of the context creator.
    #[getter]
    fn creator_did(&self) -> &str {
        &self.creator_did
    }

    /// Returns the context mode: "encrypted" or "broadcast" (spec §5.1).
    #[getter]
    fn mode(&self) -> &str {
        &self.params.mode
    }

    /// Returns the ceiling policy: "immutable" or "governed" (spec §5.3).
    #[getter]
    fn ceiling_policy(&self) -> &str {
        &self.params.ceiling_policy
    }

    /// Returns the promotion policy: `"no_promotion"` or `"promotable"` (spec §5.10).
    #[getter]
    fn promotion_policy(&self) -> &str {
        &self.params.promotion_policy
    }

    /// Returns the template ID if the context was created from a template, or `None`.
    #[getter]
    fn template_id(&self) -> Option<&str> {
        self.params.template_id.as_deref()
    }

    /// Returns the economic policy as a JSON string, or `None` if the context
    /// is free (no economic policy). See spec §19.
    #[getter]
    fn economic_policy(&self) -> Option<&str> {
        self.params.economic_policy.as_deref()
    }

    fn __repr__(&self) -> PyResult<String> {
        let state = self
            .state
            .lock()
            .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
        let repr = format!(
            "PyContextHandle(context_id='{}', state='{}', creator_did='{}', mode='{}')",
            self.context_id, *state, self.creator_did, self.params.mode
        );
        drop(state);
        Ok(repr)
    }
}

impl PyContextHandle {
    /// Creates a new handle in the "creating" state with associated params,
    /// tagged with the given bridge instance's `instance_id`.
    fn new(
        bi: &crate::runtime::PyBridgeInstance,
        context_id: String,
        creator_did: String,
        params: PyContextParams,
    ) -> Self {
        Self {
            context_id,
            state: Arc::new(Mutex::new("creating".to_owned())),
            creator_did,
            params,
            instance_id: bi.core.instance_id(),
        }
    }
}

// ---------------------------------------------------------------------------
// PyContextParams
// ---------------------------------------------------------------------------

/// Context creation parameters, constructed from a Python dict.
///
/// The dict carries a required `ceiling` and any of the optional keys below:
/// - `ceiling` -- required non-empty list of capability strings
///   (construction.md M2). Omitting this key or passing `None` raises
///   `ValidationError` with `SCP-VALID-7004`, and passing `[]` raises it with
///   `SCP-VALID-7005`; no default ceiling is substituted.
/// - `roles` -- dict mapping role names to lists of capability strings
/// - `outlets` -- list of outlet name strings
/// - `ttl` -- float (seconds) or `None`
/// - `memory_scope` -- string: "ephemeral", "summary", "full"
/// - `governance` -- required dict naming the governance policy (spec 05
///   §5.13.3): `{"model": "single_admin"}`, `{"model": "threshold",
///   "signers": [str, ...], "threshold": int, "voting_window_secs": int}`,
///   `{"model": "majority", "voting_window_secs": int,
///   "min_participation_bps": int}` or `{"model": "unanimity",
///   "voting_window_secs": int}`. An absent, `None` or malformed value raises
///   `ValidationError` with `SCP-VALID-7000`; no default policy is
///   substituted. A `single_admin` context's admin is its creator.
/// - `mode` -- string: "encrypted" (default), "broadcast" (spec §5.1)
/// - `ceiling_policy` -- string: "immutable" (default), "governed" (spec §5.3)
/// - `promotion_policy` -- string: `"no_promotion"` (default), `"promotable"` (spec §5.10)
/// - `template_id` -- optional string: template identifier (spec §5.14)
/// - `economic_policy` -- optional JSON string: economic policy (spec §19)
/// - `node_list` -- `None` (default: the genesis member is `null`) or a dict
///   `{"entries": [str, ...], "bootstrap": [str, ...]}` of node URLs (spec 05
///   §5.12.3.5). Any other value raises `ValidationError` with
///   `SCP-VALID-7000`; a list that breaks a rule of spec 09 §9.6.3 "The
///   record" raises it with the rule's code, `SCP-VALID-7160` to
///   `SCP-VALID-7169`.
/// - `pseudonym_rotation` -- `None` (default: rotation off) or a dict
///   `{"interval_secs": int | None, "on_membership_change": bool}` (spec 09
///   §9.10.4.1). `on_membership_change` is required; a malformed dict, an
///   unknown key, and a policy failing the validity criterion (no trigger, or
///   `interval_secs` under 600) raise `ValidationError` with `SCP-VALID-7000`.
///
/// Unrecognized keys are silently ignored. A missing optional key uses its
/// protocol default.
#[pyclass]
#[derive(Debug, Clone)]
pub struct PyContextParams {
    /// Capability ceiling -- maximum capabilities any participant can hold.
    ///
    /// This field holds the ceiling the context runs under, and no later
    /// stage substitutes a default into it. `from_py_dict` rejects an absent,
    /// `None`, or empty declaration. `from_core_params`, which builds a Welcome
    /// joiner's params, copies the joined context's signed ceiling as it is:
    /// the runtime rejects an empty ceiling on a local create (see
    /// `ContextError::CeilingRequired`), but a joiner does not re-check the
    /// ceiling another member's software created the context with.
    ceiling: Vec<String>,
    /// Role definitions mapping role names to capability lists.
    roles: HashMap<String, Vec<String>>,
    /// Initial outlet registrations by name.
    outlets: Vec<String>,
    /// Optional time-to-live in seconds.
    ttl: Option<f64>,
    /// Memory scope: "ephemeral", "summary", or "full".
    memory_scope: String,
    /// The governance policy the create call names (spec 05 §5.13.3).
    governance: scp_ffi_common::context_params::GovernanceInput,
    /// Context mode: "encrypted" (default) or "broadcast" (spec §5.1).
    mode: String,
    /// Ceiling policy: "immutable" (default) or "governed" (spec §5.3).
    ceiling_policy: String,
    /// Promotion policy: `"no_promotion"` (default) or `"promotable"` (spec §5.10).
    promotion_policy: String,
    /// Optional template identifier (spec §5.14).
    template_id: Option<String>,
    /// Optional economic policy as a JSON string (spec §19).
    economic_policy: Option<String>,
    /// Minimum protocol version as `(major, minor)` tuple (spec §13.4).
    /// When `None`, defaults to `(1, 0)`.
    min_protocol_version: Option<(u8, u8)>,
    /// Maximum cross-context chain depth (spec §24.4, ADR-043).
    /// When `None`, defaults to `DEFAULT_MAX_CHAIN_DEPTH` (8).
    max_chain_depth: Option<u8>,
    /// Maximum nesting depth for sub-contexts (spec §5.6, ADR-043).
    /// When `None`, nesting is unbounded.
    max_nesting_depth: Option<u32>,
    /// Per-caller session cap (spec §6.2.1, ADR-043).
    /// When `None`, defaults to `DEFAULT_SESSION_CAP_PER_CALLER` (1000).
    session_cap: Option<u32>,
    /// Optional consequence rules as a JSON string (ADR-017, #1531).
    /// When `None`, defaults to an empty list (no consequences).
    consequence_rules: Option<String>,
    /// Whether a consequence rule may name `RevokeAccess` (spec 05
    /// §5.12.3.5, §7.3.7). `False` when the dict omits it.
    allow_automatic_access_revocation: bool,
    /// The admission capability requirements as a JSON array of
    /// `CapabilityRequirement` (spec §7.3.4.4). When `None`, the context has
    /// none.
    capability_requirements: Option<String>,
    /// Pseudonym rotation policy (spec 09 §9.10.4.1). `None` disables
    /// rotation.
    pseudonym_rotation: Option<scp_core::context::PseudonymRotationPolicy>,
    /// How many epochs the context and its members keep (spec 05 §5.16.2
    /// item 11). Required; no default.
    epoch_retention: std::num::NonZeroU32,
    /// Which outlet changes need a vote (spec 05 §5.4). Required; no
    /// default.
    outlet_registration_policy: scp_core::context::outlets::OutletRegistrationPolicy,
    /// The genesis member `node_list` as the caller wrote it (spec 05
    /// §5.12.3.5); `None` founds a context whose member is `null`.
    node_list: Option<scp_ffi_common::context_params::NodeListInput>,
}

#[pymethods]
impl PyContextParams {
    /// Creates a new `PyContextParams` from a Python dict.
    ///
    /// # Arguments
    ///
    /// * `params` -- A Python dict with a required non-empty `ceiling` list
    ///   and optional keys `roles`, `outlets`, `ttl`, `memory_scope`,
    ///   `governance`, `mode`, `ceiling_policy`, `promotion_policy`,
    ///   `template_id`, `economic_policy`, `capability_requirements`.
    ///
    /// # Errors
    ///
    /// Returns `ValidationError` (`SCP-VALID-7004` if `ceiling` is absent or
    /// `None`, `SCP-VALID-7005` if it is empty), `TypeError` if a value has an
    /// unexpected type, or
    /// `ValueError` if a value is out of the valid set.
    #[new]
    fn new(params: &Bound<'_, PyDict>) -> PyResult<Self> {
        Self::from_py_dict(params)
    }

    #[getter]
    fn ceiling(&self) -> Vec<String> {
        self.ceiling.clone()
    }

    #[getter]
    fn roles(&self) -> HashMap<String, Vec<String>> {
        self.roles.clone()
    }

    #[getter]
    fn outlets(&self) -> Vec<String> {
        self.outlets.clone()
    }

    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn ttl(&self) -> Option<f64> {
        self.ttl
    }

    #[getter]
    fn memory_scope(&self) -> &str {
        &self.memory_scope
    }

    /// The governance policy's model: `"single_admin"`, `"threshold"`,
    /// `"majority"` or `"unanimity"`.
    #[getter]
    const fn governance(&self) -> &str {
        self.governance.model_name()
    }

    /// Returns the context mode: "encrypted" or "broadcast" (spec §5.1).
    #[getter]
    fn mode(&self) -> &str {
        &self.mode
    }

    /// Returns the ceiling policy: "immutable" or "governed" (spec §5.3).
    #[getter]
    fn ceiling_policy(&self) -> &str {
        &self.ceiling_policy
    }

    /// Returns the promotion policy: `"no_promotion"` or `"promotable"` (spec §5.10).
    #[getter]
    fn promotion_policy(&self) -> &str {
        &self.promotion_policy
    }

    /// Returns the template ID, or `None` if the context was not created
    /// from a template (spec §5.14).
    #[getter]
    fn template_id(&self) -> Option<&str> {
        self.template_id.as_deref()
    }

    /// Returns the economic policy as a JSON string, or `None` if the context
    /// is free (spec §19).
    #[getter]
    fn economic_policy(&self) -> Option<&str> {
        self.economic_policy.as_deref()
    }

    /// Returns the minimum protocol version as `(major, minor)` tuple,
    /// or `None` if no minimum is set (defaults to SCP/1.0, spec §13.4).
    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn min_protocol_version(&self) -> Option<(u8, u8)> {
        self.min_protocol_version
    }

    /// Returns the maximum cross-context chain depth, or `None` if using
    /// the protocol default (8, spec §24.4, ADR-043).
    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn max_chain_depth(&self) -> Option<u8> {
        self.max_chain_depth
    }

    /// Returns the maximum nesting depth, or `None` for unbounded
    /// (spec §5.6, ADR-043).
    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn max_nesting_depth(&self) -> Option<u32> {
        self.max_nesting_depth
    }

    /// Returns the per-caller session cap, or `None` if using the protocol
    /// default (1000, spec §6.2.1, ADR-043).
    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn session_cap(&self) -> Option<u32> {
        self.session_cap
    }

    /// Returns the consequence rules as a JSON string, or `None` if the
    /// context has no consequence rules (ADR-017, #1531).
    #[getter]
    fn consequence_rules(&self) -> Option<&str> {
        self.consequence_rules.as_deref()
    }

    /// Returns whether a consequence rule may name `RevokeAccess` (spec 05
    /// §5.12.3.5).
    #[getter]
    const fn allow_automatic_access_revocation(&self) -> bool {
        self.allow_automatic_access_revocation
    }

    /// Returns the admission capability requirements as a JSON string, or
    /// `None` if the context has none (spec §7.3.4.4).
    #[getter]
    fn capability_requirements(&self) -> Option<&str> {
        self.capability_requirements.as_deref()
    }

    /// Returns `epoch_retention` (spec 05 §5.16.2 item 11).
    #[getter]
    const fn epoch_retention(&self) -> u32 {
        self.epoch_retention.get()
    }

    /// Returns `outlet_registration_policy` as its wire-form JSON
    /// `{"rules":[…]}` (spec 05 §5.4).
    ///
    /// # Errors
    ///
    /// `ValidationError` when the policy does not serialize.
    #[getter]
    fn outlet_registration_policy(&self) -> PyResult<String> {
        serde_json::to_string(&self.outlet_registration_policy).map_err(|e| {
            crate::error::ScpPyError::validation(format!(
                "failed to serialize outlet_registration_policy: {e}"
            ))
            .into()
        })
    }

    /// Returns the pseudonym rotation policy as a dict
    /// `{"interval_secs": int | None, "on_membership_change": bool}`, or
    /// `None` when rotation is off (spec 09 §9.10.4.1).
    #[getter]
    fn pseudonym_rotation<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.pseudonym_rotation
            .map(|policy| {
                let dict = PyDict::new(py);
                dict.set_item("interval_secs", policy.interval_secs)?;
                dict.set_item("on_membership_change", policy.on_membership_change)?;
                Ok(dict)
            })
            .transpose()
    }

    /// Returns the genesis member `node_list` as written, or `None` when the
    /// member is `null` (spec 05 §5.12.3.5).
    #[getter]
    fn node_list(&self) -> Option<PyNodeList> {
        self.node_list.clone().map(PyNodeList::from)
    }

    fn __repr__(&self) -> String {
        format!(
            "PyContextParams(ceiling={:?}, roles={:?}, outlets={:?}, ttl={:?}, \
             memory_scope='{}', governance='{}', mode='{}', ceiling_policy='{}', \
             promotion_policy='{}', template_id={:?}, economic_policy={:?}, \
             min_protocol_version={:?}, max_chain_depth={:?}, \
             max_nesting_depth={:?}, session_cap={:?}, \
             consequence_rules={:?}, allow_automatic_access_revocation={}, \
             capability_requirements={:?}, pseudonym_rotation={:?})",
            self.ceiling,
            self.roles,
            self.outlets,
            self.ttl,
            self.memory_scope,
            self.governance.model_name(),
            self.mode,
            self.ceiling_policy,
            self.promotion_policy,
            self.template_id,
            self.economic_policy,
            self.min_protocol_version,
            self.max_chain_depth,
            self.max_nesting_depth,
            self.session_cap,
            self.consequence_rules,
            self.allow_automatic_access_revocation,
            self.capability_requirements,
            self.pseudonym_rotation,
        )
    }
}

/// The Python exception for a failed supervisor call named `op`.
///
/// Every variant the shared `classify_context_error` gives a dedicated code
/// raises its typed exception with that code ([`typed_supervisor_error`]);
/// a variant with no dedicated code raises the `RuntimeError` this call site
/// raised before.
pub(crate) fn typed_supervisor_failure(op: &str, e: &scp_core::context::ContextError) -> PyErr {
    typed_supervisor_error(op, e).map_or_else(
        || PyRuntimeError::new_err(format!("{op} failed: {e}")),
        PyErr::from,
    )
}

/// The typed error [`typed_supervisor_failure`] raises: the bridge error the
/// shared classification names (`SCP-CTX-2130` for `ActorBusy`,
/// `SCP-CTX-2138` for `SupervisorShutDown`, the custody code for `Custody`,
/// `SCP-VALID-7005` for a malformed invitation `enc`, ...), or `None` for a
/// variant with no dedicated code.
pub(crate) fn typed_supervisor_error(
    op: &str,
    e: &scp_core::context::ContextError,
) -> Option<crate::error::ScpPyError> {
    scp_ffi_common::context_error_class::has_dedicated_code(e)
        .then(|| crate::error::ScpPyError::from_context_error(format!("{op} failed: {e}"), e))
}

/// Extracts a `pseudonym_rotation` dict (spec 09 §9.10.4.1). The dict holds
/// `on_membership_change` (bool, required) and optionally `interval_secs`
/// (non-negative int or `None`). A non-dict value, an unknown or misspelled
/// key, a missing or mistyped field, and a policy failing the §9.10.4.1
/// validity criterion (no trigger, or `interval_secs` under 600) each raise
/// `ValidationError` with `SCP-VALID-7000`.
fn pseudonym_rotation_from_py(
    val: &Bound<'_, PyAny>,
) -> PyResult<scp_core::context::PseudonymRotationPolicy> {
    let invalid = |detail: String| -> PyErr {
        crate::error::ScpPyError::ValidationError {
            message: format!(
                "invalid pseudonym_rotation (spec §9.10.4.1): {detail}; expected None or \
                 {{'interval_secs': int | None, 'on_membership_change': bool}}"
            ),
            code: codes::VALID_7000.to_owned(),
        }
        .into()
    };
    let dict = val
        .downcast::<PyDict>()
        .map_err(|_| invalid("not a dict".to_owned()))?;
    for key in dict.keys() {
        let key: String = key
            .extract()
            .map_err(|_| invalid("a key is not a string".to_owned()))?;
        if key != "interval_secs" && key != "on_membership_change" {
            return Err(invalid(format!("unknown key '{key}'")));
        }
    }
    let interval_secs: Option<u64> = match dict.get_item("interval_secs")? {
        Some(v) if v.is_none() => None,
        Some(v) => Some(
            v.extract()
                .map_err(|e| invalid(format!("interval_secs: {e}")))?,
        ),
        None => None,
    };
    let on_membership_change: bool = match dict.get_item("on_membership_change")? {
        Some(v) => v
            .extract()
            .map_err(|e| invalid(format!("on_membership_change: {e}")))?,
        None => return Err(invalid("missing 'on_membership_change'".to_owned())),
    };
    let policy = scp_core::context::PseudonymRotationPolicy {
        interval_secs,
        on_membership_change,
    };
    policy.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(policy)
}

/// Valid template ID strings accepted from the Python bridge layer.
///
/// These correspond to the `TemplateId` variants in scp-core, using the
/// exact serde serialization format: `PascalCase` for base templates, and
/// `scp:template/<name>` URIs for variants with explicit `#[serde(rename)]`.
const VALID_TEMPLATE_IDS: &[&str] = &[
    "BilateralEphemeral",
    "BilateralPersistent",
    "Coordination",
    "GroupDiscussion",
    "PublicBroadcast",
    "GatedBroadcast",
    "scp:template/outlet-interface",
    "scp:template/paid-service",
    "scp:template/paid-broadcast",
    "HandleRegistry",
    "scp:template/handle-registry",
    "DiscoveryContext",
    "scp:template/discovery-context",
];

impl PyContextParams {
    /// Extracts context parameters from a Python dict using `PyO3`'s native
    /// extraction API.
    ///
    /// This avoids depending on `crate::types::py_dict_to_json` (which may be
    /// implemented by a parallel subagent) and uses `PyO3` extraction directly.
    #[allow(clippy::too_many_lines)] // Flat field-by-field extraction with validation.
    fn from_py_dict(dict: &Bound<'_, PyDict>) -> PyResult<Self> {
        refuse_unknown_params_keys(dict)?;
        // ceiling: list[str], required and non-empty (construction.md M2).
        //
        // An absent key or a `None` value declares no ceiling, which would
        // leave the context's security boundary to a default nobody chose; an
        // empty list declares a context no member can use. All three raise
        // `ContextError::CeilingRequired` (`ValidationError`; SCP-VALID-7004
        // for an absent key or `None`, SCP-VALID-7005 for an empty list)
        // before any context state exists. A non-empty list stands as written.
        let ceiling_required = |declared| -> PyErr {
            crate::error::ScpPyError::from(scp_core::context::ContextError::CeilingRequired(
                declared,
            ))
            .into()
        };
        let ceiling: Vec<String> = match dict.get_item("ceiling")? {
            Some(val) if !val.is_none() => val.extract()?,
            Some(_) => {
                return Err(ceiling_required(
                    scp_core::context::CeilingDeclaration::Null,
                ));
            }
            None => {
                return Err(ceiling_required(
                    scp_core::context::CeilingDeclaration::Absent,
                ));
            }
        };
        if ceiling.is_empty() {
            return Err(ceiling_required(
                scp_core::context::CeilingDeclaration::Empty,
            ));
        }

        // roles: dict[str, list[str]] (default: empty)
        let roles: HashMap<String, Vec<String>> = match dict.get_item("roles")? {
            Some(val) => val.extract()?,
            None => HashMap::new(),
        };

        // outlets: list[str] (default: empty)
        let outlets: Vec<String> = match dict.get_item("outlets")? {
            Some(val) => val.extract()?,
            None => Vec::new(),
        };

        // ttl: Optional[float] (default: None)
        let ttl: Option<f64> = match dict.get_item("ttl")? {
            Some(val) if val.is_none() => None,
            Some(val) => Some(val.extract()?),
            None => None,
        };

        // memory_scope: str (default: "ephemeral")
        let memory_scope: String = match dict.get_item("memory_scope")? {
            Some(val) => {
                let scope: String = val.extract()?;
                match scope.as_str() {
                    "ephemeral" | "summary" | "full" => scope,
                    _ => {
                        return Err(PyValueError::new_err(format!(
                            "invalid memory_scope '{scope}': \
                             expected 'ephemeral', 'summary', or 'full'"
                        )));
                    }
                }
            }
            None => "ephemeral".to_owned(),
        };

        // governance: required dict (spec 05 §5.13.3); no default policy.
        let governance = {
            let invalid = |message: String| -> PyErr {
                crate::error::ScpPyError::ValidationError {
                    message,
                    code: codes::VALID_7000.to_owned(),
                }
                .into()
            };
            let val = dict
                .get_item("governance")?
                .filter(|v| !v.is_none())
                .ok_or_else(|| {
                    invalid(
                        "governance is required: {'model': 'single_admin' | 'threshold' | \
                         'majority' | 'unanimity', ...}"
                            .to_owned(),
                    )
                })?;
            let gov_dict = val
                .downcast::<PyDict>()
                .map_err(|_| invalid("governance must be a dict".to_owned()))?;
            let json = crate::types::py_dict_to_json(gov_dict).map_err(PyErr::from)?;
            scp_ffi_common::context_params::GovernanceInput::from_json(
                &json,
                scp_ffi_common::context_params::KeyCase::Snake,
            )
            .map_err(|e| {
                PyErr::from(crate::error::ScpPyError::ValidationError {
                    message: e.to_string(),
                    code: e.code().to_owned(),
                })
            })?
        };

        // mode: str (default: "encrypted") -- spec §5.1
        let mode: String = match dict.get_item("mode")? {
            Some(val) => {
                let m: String = val.extract()?;
                match m.as_str() {
                    "encrypted" | "broadcast" => m,
                    _ => {
                        return Err(PyValueError::new_err(format!(
                            "invalid mode '{m}': expected 'encrypted' or 'broadcast'"
                        )));
                    }
                }
            }
            None => "encrypted".to_owned(),
        };

        // ceiling_policy: str (default: "immutable") -- spec §5.3
        let ceiling_policy: String = match dict.get_item("ceiling_policy")? {
            Some(val) => {
                let cp: String = val.extract()?;
                match cp.as_str() {
                    "immutable" | "governed" => cp,
                    _ => {
                        return Err(PyValueError::new_err(format!(
                            "invalid ceiling_policy '{cp}': \
                             expected 'immutable' or 'governed'"
                        )));
                    }
                }
            }
            None => "immutable".to_owned(),
        };

        // promotion_policy: str (default: "no_promotion") -- spec §5.10
        let promotion_policy: String = match dict.get_item("promotion_policy")? {
            Some(val) => {
                let pp: String = val.extract()?;
                match pp.as_str() {
                    "no_promotion" | "promotable" => pp,
                    _ => {
                        return Err(PyValueError::new_err(format!(
                            "invalid promotion_policy '{pp}': \
                             expected 'no_promotion' or 'promotable'"
                        )));
                    }
                }
            }
            None => "no_promotion".to_owned(),
        };

        // template_id: Optional[str] (default: None) -- spec §5.14
        let template_id: Option<String> = match dict.get_item("template_id")? {
            Some(val) if val.is_none() => None,
            Some(val) => {
                let tid: String = val.extract()?;
                if !VALID_TEMPLATE_IDS.contains(&tid.as_str()) {
                    return Err(PyValueError::new_err(format!(
                        "invalid template_id '{tid}': expected one of {VALID_TEMPLATE_IDS:?}"
                    )));
                }
                Some(tid)
            }
            None => None,
        };

        // economic_policy: Optional[str] (JSON string, default: None) -- spec §19
        let economic_policy: Option<String> = match dict.get_item("economic_policy")? {
            Some(val) if val.is_none() => None,
            Some(val) => {
                let ep: String = val.extract()?;
                Some(ep)
            }
            None => None,
        };

        // min_protocol_version: Optional[tuple[int, int]] (default: None) -- spec §13.4
        let min_protocol_version: Option<(u8, u8)> = match dict.get_item("min_protocol_version")? {
            Some(val) if val.is_none() => None,
            Some(val) => {
                let (major, minor): (u8, u8) = val.extract()?;
                Some((major, minor))
            }
            None => None,
        };

        // max_chain_depth: Optional[int] (default: None → 8) -- spec §24.4, ADR-043
        let max_chain_depth: Option<u8> = match dict.get_item("max_chain_depth")? {
            Some(val) if val.is_none() => None,
            Some(val) => Some(val.extract()?),
            None => None,
        };

        // max_nesting_depth: Optional[int] (default: None → unbounded) -- spec §5.6, ADR-043
        let max_nesting_depth: Option<u32> = match dict.get_item("max_nesting_depth")? {
            Some(val) if val.is_none() => None,
            Some(val) => Some(val.extract()?),
            None => None,
        };

        // session_cap: Optional[int] (default: None → 1000) -- spec §6.2.1, ADR-043
        let session_cap: Option<u32> = match dict.get_item("session_cap")? {
            Some(val) if val.is_none() => None,
            Some(val) => Some(val.extract()?),
            None => None,
        };

        // consequence_rules: Optional[str] (JSON string, default: None) -- ADR-017, #1531
        let consequence_rules: Option<String> = match dict.get_item("consequence_rules")? {
            Some(val) if val.is_none() => None,
            Some(val) => {
                let cr: String = val.extract()?;
                Some(cr)
            }
            None => None,
        };

        // allow_automatic_access_revocation: bool (default: False) -- spec 05 §5.12.3.5
        let allow_automatic_access_revocation: bool =
            match dict.get_item("allow_automatic_access_revocation")? {
                Some(val) => val.extract()?,
                None => false,
            };

        // capability_requirements: Optional[str] (JSON array, default: None) -- spec §7.3.4.4
        let capability_requirements: Option<String> =
            match dict.get_item("capability_requirements")? {
                Some(val) if val.is_none() => None,
                Some(val) => Some(val.extract()?),
                None => None,
            };
        let pseudonym_rotation = match dict.get_item("pseudonym_rotation")? {
            Some(val) if val.is_none() => None,
            Some(val) => Some(pseudonym_rotation_from_py(&val)?),
            None => None,
        };
        let (epoch_retention, outlet_registration_policy) = required_creation_members(dict)?;
        let node_list = node_list_from_py(dict)?;

        Ok(Self {
            ceiling,
            roles,
            outlets,
            ttl,
            memory_scope,
            governance,
            mode,
            ceiling_policy,
            promotion_policy,
            template_id,
            economic_policy,
            min_protocol_version,
            max_chain_depth,
            max_nesting_depth,
            session_cap,
            consequence_rules,
            allow_automatic_access_revocation,
            capability_requirements,
            pseudonym_rotation,
            epoch_retention,
            outlet_registration_policy,
            node_list,
        })
    }

    /// Projects an AUTHENTICATED core [`ContextParams`](scp_core::context::ContextParams)
    /// into a `PyContextParams` for the handle returned by
    /// [`context_join_from_welcome`](crate::scp::PyScp::context_join_from_welcome).
    ///
    /// The joiner no longer supplies params — the authoritative params are the
    /// ones carried by the joined MLS group's signed context binding (opened
    /// inside the runtime). This is the inverse of the forward
    /// `build_core_context_params` path: it recovers exactly the subset of
    /// fields `PyContextParams` projects (the rest of `ContextParams` — metadata
    /// visibility, projection policy, participation requirements, etc. — has no
    /// `PyContextParams` field and is not surfaced here, matching the forward
    /// path which fills those with defaults). Enum discriminants are rendered to
    /// their canonical bridge string form; capability sets to their user-facing
    /// colon names; JSON-backed fields (economic policy, consequence rules)
    /// to their serialized JSON strings.
    fn from_core_params(params: &scp_core::context::ContextParams) -> Self {
        use scp_core::context::params::{CeilingPolicy, ContextMode, MemoryScope, PromotionPolicy};

        let mode = match params.mode {
            ContextMode::Broadcast => "broadcast",
            ContextMode::Encrypted => "encrypted",
        }
        .to_owned();
        let ceiling_policy = match params.ceiling_policy {
            CeilingPolicy::Governed => "governed",
            CeilingPolicy::Immutable => "immutable",
        }
        .to_owned();
        let promotion_policy = match params.promotion_policy {
            PromotionPolicy::Promotable => "promotable",
            PromotionPolicy::NoPromotion => "no_promotion",
        }
        .to_owned();
        let memory_scope = match params.memory_scope {
            MemoryScope::Full => "full",
            MemoryScope::Summary => "summary",
            MemoryScope::Ephemeral => "ephemeral",
        }
        .to_owned();
        let governance =
            scp_ffi_common::context_params::GovernanceInput::from_config(&params.governance);

        // Ceiling and role capabilities → user-facing colon names (`name()`),
        // the form a Python caller supplies on the forward path.
        let ceiling: Vec<String> = params
            .ceiling
            .iter()
            .map(|c| c.name().into_owned())
            .collect();
        let roles: HashMap<String, Vec<String>> = params
            .roles
            .iter()
            .map(|rd| {
                let mut caps: Vec<String> = rd
                    .capabilities
                    .iter()
                    .map(|c| c.name().into_owned())
                    .collect();
                caps.sort();
                (rd.name.clone(), caps)
            })
            .collect();
        let outlets: Vec<String> = params
            .outlets
            .iter()
            .map(|header| header.name().to_owned())
            .collect();

        // JSON-backed projections. `None` when absent/empty/default so the
        // getters honor their "None means default/free" contract.
        let template_id = params.template_id.as_ref().and_then(|tid| {
            serde_json::to_value(tid)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        });
        let economic_policy = params
            .economic_policy
            .as_ref()
            .and_then(|ep| serde_json::to_string(ep).ok());
        let consequence_rules = if params.consequence_rules.is_empty() {
            None
        } else {
            serde_json::to_string(&params.consequence_rules).ok()
        };
        let capability_requirements = if params.capability_requirements.is_empty() {
            None
        } else {
            serde_json::to_string(&params.capability_requirements).ok()
        };

        Self {
            ceiling,
            roles,
            outlets,
            ttl: params.ttl.map(|d| d.as_secs_f64()),
            memory_scope,
            governance,
            mode,
            ceiling_policy,
            promotion_policy,
            template_id,
            economic_policy,
            min_protocol_version: params.min_protocol_version,
            max_chain_depth: params.max_chain_depth,
            max_nesting_depth: params.max_nesting_depth,
            session_cap: params.session_cap,
            consequence_rules,
            allow_automatic_access_revocation: params.allow_automatic_access_revocation,
            capability_requirements,
            pseudonym_rotation: params.pseudonym_rotation,
            epoch_retention: params.epoch_retention,
            outlet_registration_policy: params.outlet_registration_policy.clone(),
            node_list: params
                .node_list
                .as_ref()
                .map(scp_ffi_common::context_params::NodeListInput::from_list),
        }
    }
}

/// Reads the `node_list` key: absent or `None` is no list; a dict goes
/// through [`NodeListInput::from_json`](scp_ffi_common::context_params::NodeListInput::from_json),
/// the parse every bridge shares.
///
/// # Errors
///
/// `ValidationError` with `SCP-VALID-7000` for a value that is neither
/// `None` nor a dict of exactly `entries` and `bootstrap`, each a list of
/// strings: a tuple, a set, `bytes` or a `str` that is not valid UTF-8 (a
/// lone surrogate) anywhere in the dict is refused with that code too.
fn node_list_from_py(
    dict: &Bound<'_, PyDict>,
) -> PyResult<Option<scp_ffi_common::context_params::NodeListInput>> {
    let refused = |e: scp_ffi_common::context_params::ContextParamsError| -> PyErr {
        crate::error::ScpPyError::ValidationError {
            message: e.to_string(),
            code: e.code().to_owned(),
        }
        .into()
    };
    let Some(value) = dict.get_item("node_list")?.filter(|v| !v.is_none()) else {
        return Ok(None);
    };
    let list = value.downcast::<PyDict>().map_err(|_| {
        refused(scp_ffi_common::context_params::ContextParamsError::Invalid(
            "node_list must be None or a dict of exactly entries and bootstrap, each a list of \
             node URL strings"
                .to_owned(),
        ))
    })?;
    // A value the JSON conversion cannot carry is a malformed list, the same
    // refusal `from_json` gives a list of another shape.
    let json = crate::types::py_dict_to_json(list).map_err(|e| {
        let detail = match e {
            crate::error::ScpPyError::ValidationError { message, .. } => message,
            other => other.to_string(),
        };
        refused(scp_ffi_common::context_params::ContextParamsError::Invalid(
            format!(
                "node_list must be None or a dict of exactly entries and bootstrap, each a list \
                 of node URL strings: {detail}"
            ),
        ))
    })?;
    scp_ffi_common::context_params::NodeListInput::from_json(&json, "node_list").map_err(refused)
}

// ---------------------------------------------------------------------------
// PyNodeList, PyContextNodeLists
// ---------------------------------------------------------------------------

/// A node list: its entries and bootstrap URLs (spec 05 §5.12.3.5).
#[pyclass(frozen)]
#[derive(Debug, Clone)]
pub struct PyNodeList {
    entries: Vec<String>,
    bootstrap: Vec<String>,
}

impl From<scp_ffi_common::context_params::NodeListInput> for PyNodeList {
    fn from(list: scp_ffi_common::context_params::NodeListInput) -> Self {
        Self {
            entries: list.entries,
            bootstrap: list.bootstrap,
        }
    }
}

#[pymethods]
impl PyNodeList {
    /// The entries, node URL strings in ascending byte order.
    #[getter]
    fn entries(&self) -> Vec<String> {
        self.entries.clone()
    }

    /// The bootstrap URLs, node URL strings in ascending byte order.
    #[getter]
    fn bootstrap(&self) -> Vec<String> {
        self.bootstrap.clone()
    }
}

/// What `context_node_list` reads (`.docs/standards/sdk-common.md` §A node
/// list in the create params).
#[pyclass(frozen)]
#[derive(Debug, Clone)]
pub struct PyContextNodeLists {
    genesis: Option<PyNodeList>,
    in_force: Option<PyNodeList>,
    params_hash: String,
}

impl From<scp_ffi_common::node_list::ContextNodeLists> for PyContextNodeLists {
    fn from(read: scp_ffi_common::node_list::ContextNodeLists) -> Self {
        Self {
            params_hash: read.params_hash_hex(),
            genesis: read.genesis.map(PyNodeList::from),
            in_force: read.in_force.map(PyNodeList::from),
        }
    }
}

#[pymethods]
impl PyContextNodeLists {
    /// The genesis member `node_list` decoded from the context's `c`, or
    /// `None` when it is `null`.
    #[getter]
    fn genesis(&self) -> Option<PyNodeList> {
        self.genesis.clone()
    }

    /// The governance state's `node_list`, the list in force, or `None`.
    #[getter]
    fn in_force(&self) -> Option<PyNodeList> {
        self.in_force.clone()
    }

    /// `params_hash`, SHA-256 of `c`, as lowercase hexadecimal.
    #[getter]
    fn params_hash(&self) -> String {
        self.params_hash.clone()
    }
}

/// Reads the two members a create call must name and no default fills:
/// `epoch_retention`, an `int` from 1 to 2^32−1 (spec 05 §5.16.2 item 11),
/// and `outlet_registration_policy`, a dict in the policy's wire form
/// `{"rules": [...]}` (spec 05 §5.4). An absent, `None`, or malformed value
/// raises `ValidationError` with `SCP-VALID-7000`.
/// Every key `PyContextParams::from_py_dict` reads; any other is refused.
const CONTEXT_PARAMS_KEYS: &[&str] = &[
    "allow_automatic_access_revocation",
    "capability_requirements",
    "ceiling",
    "ceiling_policy",
    "consequence_rules",
    "economic_policy",
    "epoch_retention",
    "governance",
    "max_chain_depth",
    "max_nesting_depth",
    "memory_scope",
    "min_protocol_version",
    "mode",
    "node_list",
    "outlet_registration_policy",
    "outlets",
    "promotion_policy",
    "pseudonym_rotation",
    "roles",
    "session_cap",
    "template_id",
    "ttl",
];

/// Refuses a params key `from_py_dict` does not read, such as a misspelled
/// one, which would otherwise leave the key the caller meant at its absent
/// value with no error: `ValidationError` `SCP-VALID-7000` naming the key.
/// A key that is not a `str` is refused the same way.
fn refuse_unknown_params_keys(dict: &Bound<'_, PyDict>) -> PyResult<()> {
    for key in dict.keys() {
        let known = key
            .extract::<String>()
            .ok()
            .filter(|name| CONTEXT_PARAMS_KEYS.contains(&name.as_str()));
        if known.is_none() {
            return Err(crate::error::ScpPyError::ValidationError {
                message: format!(
                    "unknown context params key {key:?}; the keys are {CONTEXT_PARAMS_KEYS:?}"
                ),
                code: codes::VALID_7000.to_owned(),
            }
            .into());
        }
    }
    Ok(())
}

fn required_creation_members(
    dict: &Bound<'_, PyDict>,
) -> PyResult<(
    std::num::NonZeroU32,
    scp_core::context::outlets::OutletRegistrationPolicy,
)> {
    let refused = |e: scp_ffi_common::context_params::ContextParamsError| -> PyErr {
        crate::error::ScpPyError::ValidationError {
            message: e.to_string(),
            code: e.code().to_owned(),
        }
        .into()
    };
    let not_an = |what: &str| -> PyErr {
        crate::error::ScpPyError::ValidationError {
            message: what.to_owned(),
            code: codes::VALID_7000.to_owned(),
        }
        .into()
    };
    let retention = match dict.get_item("epoch_retention")? {
        Some(val) if val.is_none() => None,
        // A Python `bool` is an `int`; it is no retention count.
        Some(val) if val.is_instance_of::<pyo3::types::PyBool>() => {
            return Err(not_an("epoch_retention must be an int, not a bool"));
        }
        Some(val) => Some(
            val.extract::<i64>()
                .map_err(|_| not_an("epoch_retention must be an int"))?,
        ),
        None => None,
    };
    let epoch_retention =
        scp_ffi_common::context_params::parse_epoch_retention(retention).map_err(refused)?;
    let policy_json = match dict.get_item("outlet_registration_policy")? {
        Some(val) if val.is_none() => None,
        Some(val) => {
            let policy = val
                .downcast::<PyDict>()
                .map_err(|_| not_an("outlet_registration_policy must be a dict"))?;
            Some(crate::types::py_dict_to_json(policy).map_err(PyErr::from)?)
        }
        None => None,
    };
    let outlet_registration_policy =
        scp_ffi_common::context_params::parse_outlet_registration_policy(policy_json.as_ref())
            .map_err(refused)?;
    Ok((epoch_retention, outlet_registration_policy))
}

// ---------------------------------------------------------------------------
// PySealedInvitation / PyInviteMemberOutcome
// ---------------------------------------------------------------------------

/// A sealed, signed invitation bundle (ADR-049 Phase 2J; FFI-02 Option A).
///
/// The wire artifact produced by
/// [`invite_member`](crate::scp::PyScp::invite_member) on the creator side and
/// consumed by [`context_join_from_welcome`](crate::scp::PyScp::context_join_from_welcome)
/// on the joiner side.
///
/// Flat named-field config object per the agent-first API tenet: an LLM builds
/// it from the field names plus one example, with no positional-argument
/// footgun. Mirrors the runtime wire type
/// [`SealedInvitation`](scp_core::context::invitation_helpers::SealedInvitation):
/// `enc` is the RFC 9180 DHKEM(P-256) encapsulated key (65 bytes) and `ciphertext` is
/// the HPKE ciphertext (`ct = ciphertext || tag`) of the serialized, signed
/// `ActorInvitationBundle`. Both are opaque bytes — the joiner does not interpret
/// them; the runtime opens the bundle and authenticates it.
#[pyclass]
#[derive(Debug, Clone)]
pub struct PySealedInvitation {
    /// Binding hint: the context id the bundle was sealed for.
    context_id: String,
    /// Binding hint: the creator DID the bundle was sealed by.
    creator_did: String,
    /// RFC 9180 DHKEM(P-256) encapsulated key (`enc`): a 65-byte
    /// uncompressed point. The join validates it before any custody call
    /// (spec 09 §9.16.2, fail-closed).
    enc: Vec<u8>,
    /// RFC 9180 HPKE ciphertext (`ct = ciphertext || tag`).
    ciphertext: Vec<u8>,
}

#[pymethods]
impl PySealedInvitation {
    /// Constructs a sealed invitation from its four wire fields.
    #[new]
    #[allow(clippy::missing_const_for_fn)] // PyO3 #[new] cannot be const.
    fn new(context_id: String, creator_did: String, enc: Vec<u8>, ciphertext: Vec<u8>) -> Self {
        Self {
            context_id,
            creator_did,
            enc,
            ciphertext,
        }
    }

    #[getter]
    fn context_id(&self) -> &str {
        &self.context_id
    }

    #[getter]
    fn creator_did(&self) -> &str {
        &self.creator_did
    }

    /// The HPKE encapsulated key (`enc`) as Python `bytes`.
    #[getter]
    fn enc<'py>(&self, py: Python<'py>) -> Bound<'py, pyo3::types::PyBytes> {
        pyo3::types::PyBytes::new(py, &self.enc)
    }

    /// The HPKE ciphertext (`ct`) as Python `bytes`.
    #[getter]
    fn ciphertext<'py>(&self, py: Python<'py>) -> Bound<'py, pyo3::types::PyBytes> {
        pyo3::types::PyBytes::new(py, &self.ciphertext)
    }

    fn __repr__(&self) -> String {
        format!(
            "PySealedInvitation(context_id='{}', creator_did='{}', \
             enc=<{} bytes>, ciphertext=<{} bytes>)",
            self.context_id,
            self.creator_did,
            self.enc.len(),
            self.ciphertext.len()
        )
    }
}

/// The outcome of [`invite_member`](crate::scp::PyScp::invite_member).
///
/// Carries the sealed [`PySealedInvitation`] `bundle` (directly usable as the
/// `sealed` argument to
/// [`context_join_from_welcome`](crate::scp::PyScp::context_join_from_welcome) —
/// no re-boxing) plus `delivered`: `true` if the runtime published the sealed
/// bundle to the invitee's routing id, `false` if the caller (or transport) must
/// deliver `bundle` itself.
///
/// `invite_member` supports only `SingleAdmin` contexts today; a voting-governed
/// context raises an error (governed-context invitations are not yet
/// implemented) rather than surfacing here. This is an extensible object: a
/// future governed-invite outcome is added additively.
#[pyclass]
#[derive(Debug, Clone)]
pub struct PyInviteMemberOutcome {
    bundle: PySealedInvitation,
    delivered: bool,
}

impl PyInviteMemberOutcome {
    /// Maps a runtime [`InviteMemberOutcome`](scp_core::context::supervisor::InviteMemberOutcome)
    /// to its flat bridge projection.
    fn from_outcome(outcome: scp_core::context::supervisor::InviteMemberOutcome) -> Self {
        use scp_core::context::supervisor::InviteMemberOutcome;
        match outcome {
            InviteMemberOutcome::Sealed { bundle, delivered } => Self {
                bundle: PySealedInvitation {
                    context_id: bundle.context_id,
                    creator_did: bundle.creator_did.to_string(),
                    enc: bundle.enc,
                    ciphertext: bundle.ciphertext,
                },
                delivered,
            },
        }
    }
}

#[pymethods]
impl PyInviteMemberOutcome {
    /// The sealed invitation bundle — pass it directly to
    /// [`context_join_from_welcome`](crate::scp::PyScp::context_join_from_welcome).
    #[getter]
    fn bundle(&self) -> PySealedInvitation {
        self.bundle.clone()
    }

    /// Whether the runtime published the sealed invitation to the invitee's
    /// routing id (`true`) or the caller must deliver it (`false`).
    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn delivered(&self) -> bool {
        self.delivered
    }

    fn __repr__(&self) -> String {
        format!(
            "PyInviteMemberOutcome(bundle={}, delivered={})",
            self.bundle.__repr__(),
            self.delivered,
        )
    }
}

// ---------------------------------------------------------------------------
// PyMessage
// ---------------------------------------------------------------------------

/// A received message from an SCP context.
///
/// Exposed to Python with read-only properties for all fields. The payload
/// is stored as raw bytes (`Vec<u8>`) and exposed to Python as `bytes`.
/// Messages originate from the Rust transport layer as encrypted byte
/// sequences, so bytes is the natural representation.
#[pyclass]
#[derive(Debug, Clone)]
pub struct PyMessage {
    /// DID of the message sender.
    sender_did: String,
    /// Message payload as raw bytes.
    payload: Vec<u8>,
    /// Message timestamp as seconds since Unix epoch.
    timestamp: f64,
    /// Context ID this message belongs to.
    context_id: String,
    /// Bridge instance affinity id (Phase 4 PR 1 — #1549). The instance
    /// whose receive channel produced this message. Entry points that
    /// consume `PyMessage` (none today — `PyMessage` is read-only from
    /// Python) should `check_handle` against this value before acting.
    ///
    /// `dead_code` allowance: future commits of this PR will add
    /// `check_handle` at every entry point that accepts a `PyMessage`.
    #[allow(dead_code)]
    pub(crate) instance_id: u64,
}

#[pymethods]
impl PyMessage {
    #[getter]
    fn sender_did(&self) -> &str {
        &self.sender_did
    }

    #[getter]
    fn payload<'py>(&self, py: Python<'py>) -> Bound<'py, pyo3::types::PyBytes> {
        pyo3::types::PyBytes::new(py, &self.payload)
    }

    #[getter]
    #[allow(clippy::missing_const_for_fn)] // PyO3 getter cannot be const.
    fn timestamp(&self) -> f64 {
        self.timestamp
    }

    #[getter]
    fn context_id(&self) -> &str {
        &self.context_id
    }

    fn __repr__(&self) -> String {
        format!(
            "PyMessage(sender_did='{}', context_id='{}', timestamp={})",
            self.sender_did, self.context_id, self.timestamp
        )
    }
}

impl PyMessage {
    /// Creates a new `PyMessage` tagged with the given bridge instance's
    /// `instance_id`. Used by `drain_and_deliver` and `deliver_message` to
    /// feed messages into the receive channel.
    #[must_use]
    pub const fn new(
        bi: &crate::runtime::PyBridgeInstance,
        sender_did: String,
        payload: Vec<u8>,
        timestamp: f64,
        context_id: String,
    ) -> Self {
        Self {
            sender_did,
            payload,
            timestamp,
            context_id,
            instance_id: bi.core.instance_id(),
        }
    }
}

// ---------------------------------------------------------------------------
// PyMessageReceiver -- async iterator
// ---------------------------------------------------------------------------

/// Async iterator over incoming messages from an SCP context (SCP-216).
///
/// Implements Python's async iterator protocol (`__aiter__` + `__anext__`).
/// Wraps a `tokio::sync::mpsc::Receiver<PyMessage>` and bridges to Python's
/// asyncio via the shared tokio runtime.
///
/// Created by `py_context_receive` -- not directly constructible from Python.
///
/// # Lifecycle (ADR-014)
///
/// - **Empty channel:** `__anext__` suspends (awaits) until a message arrives.
///   It does NOT raise `StopAsyncIteration` for an empty channel.
/// - **Closed channel:** `StopAsyncIteration` is raised when the sender is
///   dropped (on `leave()`, eviction, or context close).
/// - **Buffer overflow:** Handled by `deliver_message` in `runtime.rs` --
///   oldest event is dropped and a `BufferOverflow` warning is injected.
/// - **Concurrency:** Multiple `async for` loops on the same receiver race
///   for messages; each message goes to exactly one consumer.
#[pyclass]
pub struct PyMessageReceiver {
    /// The receiving half of the message channel, wrapped in a `tokio::sync::Mutex`
    /// so it can be locked across `.await` points in `__anext__`. Shared with
    /// `FfiBridgeState::message_rx` via `Arc` so that `deliver_message` can
    /// implement oldest-drop overflow.
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<PyMessage>>>,
    /// Bridge instance affinity id (Phase 4 PR 1 — #1549).
    ///
    /// `dead_code` allowance: future commits of this PR will add
    /// `check_handle` at entry points that consume a `PyMessageReceiver`.
    #[allow(dead_code)]
    pub(crate) instance_id: u64,
}

#[pymethods]
impl PyMessageReceiver {
    #[allow(clippy::missing_const_for_fn)] // PyO3 protocol method cannot be const.
    fn __aiter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    /// Returns the next message from the channel as a Python awaitable (SCP-216).
    ///
    /// Creates a Python `asyncio.Future`, spawns the `recv()` on the tokio
    /// runtime, and resolves the future via `call_soon_threadsafe` when a
    /// message arrives. This allows the asyncio event loop to run other
    /// coroutines while waiting for messages (fixes #138).
    ///
    /// When the channel is closed (sender dropped), the future resolves to
    /// `None` which the Python wrapper translates to `StopAsyncIteration`.
    fn __anext__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let rx = Arc::clone(&self.rx);
        let rt = crate::runtime()?;

        // Get the running asyncio event loop.
        let asyncio = py.import("asyncio")?;
        let event_loop = asyncio.call_method0("get_running_loop")?;

        // Create a Future on the running loop.
        let future = event_loop.call_method0("create_future")?;

        // Clone references for the spawned task.
        let future_ref = future.clone().unbind();
        let loop_ref = event_loop.clone().unbind();

        // Spawn the recv on the tokio runtime. The task runs on a tokio
        // worker thread, not the Python event loop thread.
        rt.spawn(async move {
            let result = {
                let mut guard = rx.lock().await;
                guard.recv().await
            };

            // Resolve the Python future from the tokio thread using
            // call_soon_threadsafe, which is the only thread-safe way
            // to resolve an asyncio.Future from a non-event-loop thread.
            Python::with_gil(|py| {
                resolve_future(py, &future_ref, &loop_ref, result);
            });
        });

        Ok(future)
    }
}

impl PyMessageReceiver {
    /// Creates a new receiver from a pre-wrapped shared receiver Arc,
    /// tagged with the given bridge instance's `instance_id`.
    ///
    /// The `Arc<tokio::sync::Mutex<Receiver>>` is shared with
    /// `FfiBridgeState::message_rx` so that `deliver_message` can access
    /// the receiver for oldest-drop overflow handling.
    #[must_use]
    pub const fn from_shared_rx(
        bi: &crate::runtime::PyBridgeInstance,
        rx: Arc<tokio::sync::Mutex<mpsc::Receiver<PyMessage>>>,
    ) -> Self {
        Self {
            rx,
            instance_id: bi.core.instance_id(),
        }
    }
}

// ---------------------------------------------------------------------------
// Async future resolution helper
// ---------------------------------------------------------------------------

/// Resolves a Python `asyncio.Future` with the result of a channel recv.
///
/// Called from a tokio worker thread inside `Python::with_gil`. Uses
/// `call_soon_threadsafe` to schedule the resolution on the asyncio event
/// loop thread. If any Python operation fails (which should not happen in
/// practice), the error is set as an exception on the future.
fn resolve_future(
    py: Python<'_>,
    future_ref: &Py<PyAny>,
    loop_ref: &Py<PyAny>,
    result: Option<PyMessage>,
) {
    let future = future_ref.bind(py);
    let event_loop = loop_ref.bind(py);

    // Obtain the set_result method. If this fails, something is
    // fundamentally wrong with the asyncio.Future object.
    let set_result = match future.getattr("set_result") {
        Ok(method) => method,
        Err(e) => {
            tracing::error!("failed to get set_result on asyncio.Future: {e}");
            // Try to set the exception on the future as a last resort.
            if let Ok(set_exception) = future.getattr("set_exception") {
                let _ = event_loop.call_method1("call_soon_threadsafe", (set_exception, e));
            }
            return;
        }
    };

    match result {
        Some(msg) => {
            match Py::new(py, msg) {
                Ok(msg_obj) => {
                    // call_soon_threadsafe(future.set_result, value)
                    let _ = event_loop.call_method1("call_soon_threadsafe", (set_result, msg_obj));
                }
                Err(e) => {
                    // Failed to wrap message in PyObject — set exception.
                    if let Ok(set_exception) = future.getattr("set_exception") {
                        let _ = event_loop.call_method1("call_soon_threadsafe", (set_exception, e));
                    }
                }
            }
        }
        None => {
            // Channel closed — set None as the result. The Python
            // wrapper raises StopAsyncIteration when it sees None.
            let _ = event_loop.call_method1("call_soon_threadsafe", (set_result, py.None()));
        }
    }
}

// ---------------------------------------------------------------------------
// Bridge functions
// ---------------------------------------------------------------------------

/// Drains events from the [`Supervisor`](scp_core::context::supervisor::Supervisor)'s receive buffer and delivers
/// them to the FFI bridge's receive channel via `deliver_message`.
///
/// This is the bridge between the `ContextManager`'s internal event buffer
/// (`ReceiveBuffer`) and the `PyO3` bridge's `tokio::sync::mpsc` channel that
/// feeds `PyMessageReceiver`. Without this, events pushed by
/// `ContextManager::send_message` (e.g., `MessageSent`, `MemberJoined`)
/// would accumulate in the `ReceiveBuffer` but never reach the Python
/// `async for msg in context.receive()` consumer.
///
/// Called after any `ContextManager` operation that may produce events:
/// - `py_context_send` (produces `MessageSent`)
/// - `py_context_join` (produces `MemberJoined`)
/// - `py_context_leave` (produces `MemberLeft`)
///
/// Events are converted from [`ContextEvent`](scp_core::context::membership::ContextEvent) to [`PyMessage`]:
/// - `MessageSent` -> payload is the message bytes, `sender_did` is the sender.
/// - Every other event -> `sender_did` is `"scp:system"` and payload is
///   [`context_event_wire_string`](scp_ffi_common::context_event::context_event_wire_string),
///   such as `"member_joined:{did}:{role}"`.
///
/// If no receive channel is open (i.e., `py_context_receive` has not been
/// called), events are silently discarded. This is intentional: the channel
/// is demand-driven, and events before subscription are lost (consistent
/// with the subscription model in `TransportAdapter::subscribe`).
/// Converts a [`ContextEvent`](scp_core::context::membership::ContextEvent) into the `(sender_did, payload, timestamp)` triple
/// used by the `PyO3` bridge event delivery pipeline.
#[allow(clippy::cast_precision_loss)]
fn convert_context_event(
    event: scp_core::context::membership::ContextEvent,
) -> (String, Vec<u8>, f64) {
    let ts = scp_clock::SystemClock.now_secs() as f64;
    match event {
        scp_core::context::membership::ContextEvent::MessageSent {
            sender_did,
            payload,
            ..
        } => (sender_did.to_string(), payload, ts),
        other => (
            "scp:system".to_owned(),
            scp_ffi_common::context_event::context_event_wire_string(&other).into_bytes(),
            ts,
        ),
    }
}

fn drain_and_deliver(py: Python<'_>, bi: &crate::runtime::PyBridgeInstance, context_id: &str) {
    let sup = match crate::runtime::supervisor(bi) {
        Ok(sup) => sup.clone(),
        Err(_) => return,
    };

    let Ok(events) = crate::actor_wait::block_on_released(py, sup.drain_events(context_id)) else {
        return;
    };

    for event in events {
        let (sender_did, payload, timestamp) = convert_context_event(event);

        let msg = PyMessage::new(bi, sender_did, payload, timestamp, context_id.to_owned());
        // Best-effort: if no channel is open or the channel is full, the
        // event is dropped. This matches the subscription model where
        // events before subscribe are lost.
        let _ = crate::runtime::deliver_message(py, bi, context_id, msg);
    }
}

/// Drain a context's pending events from the supervisor and deliver them
/// through pre-captured channel handles, instead of resolving the channel
/// via the FFI state registry.
///
/// Used by [`PyScp::context_close`](crate::scp::PyScp::context_close) (the close teardown): on a successful
/// close the FFI bridge state is removed (so bridge outlet dispatch fails
/// closed for the id — defense in depth; close itself is non-terminal for
/// the supervisor actor and does not despawn it), but the `SystemClose`
/// event the close produces must still reach an active receiver. The
/// receive-channel handles are cloned out before the FFI-state removal and
/// threaded here. No-op (events drained, delivery skipped) when no channel
/// was open.
fn drain_and_deliver_via_sender(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    context_id: &str,
    channel: Option<crate::runtime::ReceiveChannelHandles>,
) {
    let sup = match crate::runtime::supervisor(bi) {
        Ok(sup) => sup.clone(),
        Err(_) => return,
    };

    let Ok(events) = crate::actor_wait::block_on_released(py, sup.drain_events(context_id)) else {
        return;
    };

    // No receiver was subscribed — drain the supervisor buffer (above) so
    // it does not leak, but there is nowhere to deliver. Matches the
    // subscription model where events without an active receiver are lost.
    let Some((tx, rx)) = channel else {
        return;
    };

    for event in events {
        let (sender_did, payload, timestamp) = convert_context_event(event);

        let msg = PyMessage::new(bi, sender_did, payload, timestamp, context_id.to_owned());
        // Best-effort delivery through the captured handles (same
        // oldest-drop overflow semantics as `deliver_message`).
        let _ = crate::runtime::deliver_message_with_handles(py, bi, context_id, &tx, &rx, msg);
    }
}

// ---------------------------------------------------------------------------
// ContextManager delegation helpers
// ---------------------------------------------------------------------------

/// Builds scp-core [`ContextParams`](scp_core::context::ContextParams) from a [`PyContextParams`].
///
/// Delegates to the shared [`scp_ffi_common::context_params::build_context_params`]
/// builder, which centralizes all parameter parsing and validation logic
/// across the three FFI bridges (#1447).
fn build_core_context_params(
    py_params: &PyContextParams,
    creator: &scp_did::DID,
) -> PyResult<scp_core::context::ContextParams> {
    use scp_ffi_common::context_params::{CommonContextParams, build_context_params};

    let common = CommonContextParams {
        mode: py_params.mode.clone(),
        ceiling: py_params.ceiling.clone(),
        ceiling_policy: py_params.ceiling_policy.clone(),
        promotion_policy: py_params.promotion_policy.clone(),
        memory_scope: py_params.memory_scope.clone(),
        governance: py_params.governance.clone(),
        ttl: py_params.ttl.map(std::time::Duration::from_secs_f64),
        min_protocol_version: py_params.min_protocol_version,
        max_chain_depth: py_params.max_chain_depth,
        max_nesting_depth: py_params.max_nesting_depth,
        session_cap: py_params.session_cap,
        economic_policy_json: py_params.economic_policy.clone(),
        consequence_rules_json: py_params.consequence_rules.clone(),
        allow_automatic_access_revocation: py_params.allow_automatic_access_revocation,
        capability_requirements_json: py_params.capability_requirements.clone(),
        pseudonym_rotation: py_params.pseudonym_rotation,
        roles: py_params
            .roles
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        outlets: py_params.outlets.clone(),
        template_id: py_params.template_id.clone(),
        epoch_retention: py_params.epoch_retention,
        outlet_registration_policy: py_params.outlet_registration_policy.clone(),
        node_list: py_params.node_list.clone(),
    };

    // `PyContextParams::from_py_dict` already rejected an absent, `None`, or
    // empty ceiling, so `py_params.ceiling` holds the non-empty ceiling the
    // caller declared and this function passes it through unchanged.
    build_context_params(&common, creator).map_err(|e| {
        crate::error::ScpPyError::ValidationError {
            message: e.to_string(),
            code: e.code().to_owned(),
        }
        .into()
    })
}

/// `default_ceiling()` rendered as the capability strings a Python caller
/// writes in `ceiling`. Test fixtures use it to declare every capability in
/// `default_ceiling()`; `context_create` substitutes no default ceiling.
#[cfg(test)]
pub(crate) fn default_ceiling_strings() -> Vec<String> {
    scp_core::context::roles::default_ceiling()
        .iter()
        .map(|cap| cap.name().into_owned())
        .collect()
}

// ---------------------------------------------------------------------------
// Economic policy bridge (§19.3, ADR-033)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Context export/import bridge (#363)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Governance bridge (#369)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Context migration lifecycle (§5.11A, #580)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Governance proposal lifecycle (#621)
// ---------------------------------------------------------------------------

/// The keys of `governance_propose_child`'s `proposal` dict; no other key
/// is read.
const CHILD_PROPOSAL_KEYS: &[&str] = &[
    "creator",
    "leaf_operator",
    "operator_threshold",
    "operators",
    "params",
    "parents",
];

/// The `ValidationError` with the one code every bridge reports for `e`.
fn propose_input_refused(e: &scp_ffi_common::proposal_input::ProposeInputError) -> PyErr {
    crate::error::ScpPyError::ValidationError {
        message: e.to_string(),
        code: e.code().to_owned(),
    }
    .into()
}

/// `SCP-CTX-2040` naming the `proposal` key `field` and the rule it breaks.
fn malformed_child(field: &str, rule: &str) -> PyErr {
    crate::error::ScpPyError::ValidationError {
        message: format!("invalid child proposal: {field}: {rule}"),
        code: codes::CTX_2040.to_owned(),
    }
    .into()
}

/// The key `field` of `dict`, extracted as `T`.
///
/// # Errors
///
/// [`malformed_child`] when the key is missing or not a `T`; the text names
/// the key and the type, never the value.
fn child_key<'py, T: FromPyObject<'py>>(
    dict: &Bound<'py, PyDict>,
    field: &str,
    rule: &str,
) -> PyResult<T> {
    dict.get_item(field)?
        .ok_or_else(|| malformed_child(field, rule))?
        .extract()
        .map_err(|_| malformed_child(field, rule))
}

/// Lowers `governance_propose_child`'s `proposal` dict: its `params`
/// through [`PyContextParams::from_py_dict`] and
/// [`build_core_context_params`], as `context_create` lowers its params,
/// and the rest through
/// [`scp_ffi_common::proposal_input::child_proposal_input`].
fn child_proposal_from_py_dict(
    proposal: &Bound<'_, PyDict>,
) -> PyResult<scp_core::context::governance::ProposalInput> {
    use scp_ffi_common::proposal_input::{
        ChildOperatorFields, ChildProposalFields, child_proposal_input,
    };
    for key in proposal.keys() {
        let key: String = key
            .extract()
            .map_err(|_| malformed_child("proposal", "keys are strings"))?;
        if !CHILD_PROPOSAL_KEYS.contains(&key.as_str()) {
            return Err(malformed_child(&key, "an unknown key"));
        }
    }
    let creator: String = child_key(proposal, "creator", "a required string")?;
    let params: Bound<'_, PyDict> = child_key(proposal, "params", "a required dict")?;
    // A child carries no template label: the napi and UniFFI child records
    // cannot express one, so this bridge refuses it rather than build a
    // child the other two bridges cannot.
    if params.contains("template_id")? {
        return Err(crate::error::ScpPyError::ValidationError {
            message:
                "invalid child proposal: params.template_id: a child context carries no template_id"
                    .to_owned(),
            code: codes::VALID_7000.to_owned(),
        }
        .into());
    }
    let params = build_core_context_params(
        &PyContextParams::from_py_dict(&params)?,
        &scp_did::DID(creator.clone()),
    )?;
    let operator_threshold: u32 = child_key(
        proposal,
        "operator_threshold",
        "a required integer, 1 to the number of operators",
    )?;
    let operators: Vec<Bound<'_, PyDict>> = child_key(
        proposal,
        "operators",
        "a required list of 1 to 16 dicts of operator and role",
    )?;
    let operators = operators
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let field = format!("operators[{index}]");
            if entry.len() != 2 {
                return Err(malformed_child(
                    &field,
                    "a dict of exactly operator and role",
                ));
            }
            Ok(ChildOperatorFields {
                operator: child_key(entry, "operator", "a required string")?,
                role: child_key(entry, "role", "a required string")?,
            })
        })
        .collect::<PyResult<Vec<_>>>()?;
    let leaf_operator: String = child_key(
        proposal,
        "leaf_operator",
        "a required string, one of the operators",
    )?;
    let parents: Vec<String> = child_key(
        proposal,
        "parents",
        "a required list of context identifiers",
    )?;
    child_proposal_input(ChildProposalFields {
        params,
        creator,
        operator_threshold,
        operators,
        leaf_operator,
        parents,
    })
    .map_err(|e| propose_input_refused(&e))
}

/// Proposes an input a propose call built and checked through the
/// supervisor; the caller builds its wire string from the outcome.
fn propose_governance_action(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    handle: &PyContextHandle,
    identity_did: &str,
    input: scp_core::context::governance::ProposalInput,
) -> PyResult<scp_core::context::state::ProposalOutcome> {
    let sup = crate::runtime::supervisor(bi)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
        .clone();
    let context_id = handle.context_id.clone();
    let signer = resolve_signer(py, bi, identity_did)?;
    let proposer_did = scp_did::DID(identity_did.to_owned());

    crate::actor_wait::block_on_released(py, async move {
        let outcome = sup
            .propose_governance_action_checked(&context_id, &proposer_did, input, &signer)
            .await
            .map_err(|e| typed_supervisor_failure("SCP-CTX-2041: governance proposal", &e))?;

        Ok(outcome)
    })?
}

/// Builds the identity's `#active`
/// [`CommandSigner`](scp_core::context::actor::CommandSigner) (ADR-049
/// Decision 7a).
///
/// The private key stays in custody: the signer signs each digest through it.
/// The custody `Arc` and key handle are cloned out of the `with_identity`
/// closure before the await, so no `DashMap` shard guard is held across it.
///
/// # Errors
///
/// - The registry's typed identity error when `identity_did` is not
///   registered.
/// - The custody's error through [`ScpPyError::from`](crate::error::ScpPyError)
///   when the signer cannot be built; a destroyed key is `SCP-CRYPTO-4006`.
pub(crate) fn resolve_signer(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    identity_did: &str,
) -> PyResult<scp_core::context::actor::CommandSigner> {
    let (custody, handle) = crate::runtime::with_identity(bi, identity_did, |entry| {
        Ok((entry.custody.clone(), entry.identity.active_signing_key))
    })?;
    let signer = crate::actor_wait::block_on_released(
        py,
        scp_ffi_common::signer::identity_command_signer(custody, handle),
    )?
    .map_err(crate::error::ScpPyError::from)?;
    Ok(signer)
}

/// Mints the `KeyPackage` `identity_did` joins a context with: its leaf carries
/// the identity's wrapping key (`0xFF01`) and a `0xFF03` attestation signed
/// through the identity's `#active` custody key (spec 09 §9.7.1). A mint
/// failure keeps its typed `ContextError` code.
fn mint_self_join_key_package(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    sup: &scp_core::context::supervisor::Supervisor,
    identity_did: &str,
) -> PyResult<Vec<u8>> {
    let active_signer = resolve_signer(py, bi, identity_did)?;
    crate::actor_wait::block_on_released(
        py,
        sup.mint_attested_key_package(&scp_did::DID(identity_did.to_owned()), &active_signer),
    )?
    .map_err(|e| PyErr::from(crate::error::ScpPyError::from(e)))
}

/// Resolves the [`ResolvedMessageSigner`](scp_ffi_common::persona::ResolvedMessageSigner)
/// for a **message send** under the requested persona (ADR-039 Enforcement-Stack
/// Layer 2).
///
/// This is the persona-aware counterpart of [`resolve_signer`] (which
/// stays hard-`#active` for governance / Category-A signing). It selects BOTH
/// the key handle AND the persona in a single match, so the `#active`/`#agent`
/// stamp and the signing key are chosen together and cannot diverge:
/// - [`SigningKeyId::Active`](scp_did::SigningKeyId::Active) → the identity's
///   active signing key.
/// - [`SigningKeyId::Agent`](scp_did::SigningKeyId::Agent) → the identity's
///   agent signing key. **Fail-closed**: if the identity has no agent key this
///   returns `SCP-IDENT-1023`; it NEVER falls back to `#active` (that would let
///   an `#agent`-intended send be silently attributed to the human).
///
/// The signer signs through custody (ADR-049 Decision 7a); no key is exported.
/// The custody `Arc` and key handle are cloned OUT of the `with_identity`
/// closure before the signer is built, so no `DashMap` shard guard is held
/// across the await.
///
/// # Errors
///
/// - `SCP-IDENT-1023` when `persona` is `#agent` and the identity has no agent
///   key, and the registry's typed identity error when `identity_did` is not
///   registered.
/// - The custody's error through [`ScpPyError::from`](crate::error::ScpPyError)
///   when the signer cannot be built; a destroyed key is `SCP-CRYPTO-4006`.
fn resolve_message_signer(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    identity_did: &str,
    persona: scp_did::SigningKeyId,
) -> PyResult<scp_ffi_common::persona::ResolvedMessageSigner> {
    let (custody, handle) = crate::runtime::with_identity(bi, identity_did, |entry| {
        let handle = match persona {
            scp_did::SigningKeyId::Active => entry.identity.active_signing_key,
            scp_did::SigningKeyId::Agent => entry.identity.agent_signing_key.ok_or_else(|| {
                crate::error::ScpPyError::identity_with_code(
                    format!(
                        "identity '{identity_did}' has no agent signing key — cannot send \
                             under #agent; add one with add_agent_key first"
                    ),
                    scp_ffi_common::error_codes::IDENT_1023,
                )
            })?,
        };
        Ok((entry.custody.clone(), handle))
    })?;
    let signer = crate::actor_wait::block_on_released(
        py,
        scp_ffi_common::signer::identity_command_signer(custody, handle),
    )?
    .map_err(crate::error::ScpPyError::from)?;
    Ok(scp_ffi_common::persona::ResolvedMessageSigner::new(
        signer, persona,
    ))
}

/// Helper: resolve the Ed25519 *verifying* key for an identity DID without
/// materializing the private signing key (ADR-006).
///
/// Looks up the identity in the registry and asks custody for the public key
/// of the active signing-key handle. Private key material never leaves
/// custody — only the public verifying key is returned. Used by the
/// snapshot-signature import path, where only the public half is needed.
fn resolve_verifying_key(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    identity_did: &str,
) -> PyResult<ed25519_dalek::VerifyingKey> {
    // Clone the custody and handle out of the registry closure first: the
    // wait below releases the GIL, and a registry shard guard held across it
    // would deadlock against a thread that holds the GIL and wants the same
    // shard.
    let (custody, handle) = crate::runtime::with_identity(bi, identity_did, |entry| {
        Ok((entry.custody.clone(), entry.identity.active_signing_key))
    })
    .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    let public_key =
        crate::actor_wait::block_on_released(py, async move { custody.public_key(&handle).await })?
            .map_err(|e| {
                PyRuntimeError::new_err(
                    crate::error::ScpPyError::custody_failure(
                        format!("failed to resolve verifying key: {e}"),
                        &scp_crypto::CustodyFailure::from(&e),
                    )
                    .to_string(),
                )
            })?;
    // 32-byte length + canonical-point decode: the shared conversion tail
    // in scp-ffi-common, identical across all FFI bridges. A `None`
    // (wrong length or non-canonical point) is the fail-closed signal that
    // this DID has no usable local verifying key.
    scp_ffi_common::export_verify::verifying_key_from_public_key(&public_key).ok_or_else(|| {
        PyRuntimeError::new_err(
            crate::error::ScpPyError::context(
                "active signing-key public key is not a valid 32-byte Ed25519 verifying key",
            )
            .to_string(),
        )
    })
}

/// Resolves the snapshot creator's Ed25519 verification key for
/// snapshot-signature verification on context import (spec §23.16.8, ADR-050,
/// ADR-039).
///
/// Per §23.16.8 step 1 the verifying key is derived from the snapshot's
/// `creator_did` (`role_state.creator_did`), never from the unauthenticated
/// envelope `exporter_did`. The runtime separately asserts
/// `exporter_did == creator_did` (§23.16.8 step 2), so the bridge MUST resolve
/// from the creator identity.
///
/// Resolution order (local-custody-first, then DID resolver) is shared across
/// all FFI bridges via
/// [`scp_ffi_common::export_verify::resolve_export_verifying_key`]:
/// 1. **Local identity custody** — if the creator is a local identity (the
///    common self-export case: a device importing a context it exported), the
///    verifying key is resolved directly via `KeyCustody::public_key` on its
///    `#active` key handle (no private-key materialization, ADR-006).
///    This works even when the DID document has not been published to the DHT
///    (in-memory identities are not auto-published).
/// 2. **DID resolver** — otherwise resolve the creator DID's `#active` (then
///    `#agent`, ADR-039 shared-DID model) verification-method key.
///
/// Fails closed: if the creator is neither local nor resolvable, the import is
/// rejected with [`scp_ffi_common::error_codes::CTX_2093`] rather than
/// proceeding unverified.
fn resolve_creator_verifying_key(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    creator_did: &str,
) -> PyResult<ed25519_dalek::VerifyingKey> {
    let resolver = crate::runtime::did_resolver(bi).map(std::convert::AsRef::as_ref);

    scp_ffi_common::export_verify::resolve_export_verifying_key(
        resolver,
        // Local custody: resolve the public verifying key directly via
        // `KeyCustody::public_key` when the DID is a local identity (ADR-006).
        // Private key material never leaves custody — only the public key is
        // returned.
        |did| resolve_verifying_key(py, bi, did).ok(),
        creator_did,
    )
    .map_err(|e| PyRuntimeError::new_err(format!("{}: {e}", scp_ffi_common::error_codes::CTX_2093)))
}

/// Derives a member's OWN per-context pseudonym routing ID (§9.10.4).
///
/// Used by both the encrypted-context CREATE path and the (encrypted-only)
/// IMPORT path: in each case a real pseudonym is REQUIRED for a usable
/// encrypted context. Custody / derivation failure is a hard error carrying the
/// canonical pseudonym-derivation identity codes (1054 missing key material,
/// 1055 derivation failed or invalid P-256 point) — never a silent
/// zero-pseudonym fallback, which would reintroduce the relay-correlation
/// vector by leaving the routing axis degraded. On import the exporter's
/// pseudonym is local-instance state with no meaning to the importer, so it is
/// re-derived from the importer's identity; on create the creator derives its
/// own.
///
/// BROADCAST contexts MUST NOT call this — they carry no per-member pseudonym
/// (spec §5.14) and a derivation failure there is not a real error. The create
/// path branches on the context mode and only calls this for encrypted
/// contexts.
fn derive_member_pseudonym(
    py: Python<'_>,
    bi: &crate::runtime::PyBridgeInstance,
    importer_did: &str,
    context_id: &str,
) -> Result<[u8; 32], crate::error::ScpPyError> {
    // Clone the custody handle out of the registry guard before the wait, so
    // a GIL-released wait never holds the identity map's shard lock.
    let (custody, identity_key) = crate::runtime::with_identity(bi, importer_did, |entry| {
        Ok((Arc::clone(&entry.custody), entry.identity.identity_key))
    })
    .map_err(|e| {
        // A registry miss surfaces `with_identity`'s generic SCP-IDENT-1001;
        // remap it to the canonical "missing key material" code
        // (SCP-IDENT-1054) so a caller switching on `.code` gets the same code
        // for the same failure across bridges. Errors raised inside the closure
        // already carry specific codes and pass through unchanged.
        match e {
            crate::error::ScpPyError::IdentityError { message, code }
                if code == codes::IDENT_1001 =>
            {
                crate::error::ScpPyError::identity_with_code(
                    format!("{message} — cannot derive pseudonym without retained key material"),
                    codes::IDENT_1054,
                )
            }
            other => other,
        }
    })?;
    pseudonym_routing_id_on(py, &custody, identity_key, context_id)
}

/// Derives the §9.10.4 routing id of `identity_key`'s pseudonym in
/// `context_id` over `custody`: the derivation step every member-pseudonym
/// path shares. A failure carries the code
/// [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
/// assigns; a key destroyed mid-derivation fails as key-not-found
/// (§9.10.4.A).
pub(crate) fn pseudonym_routing_id_on(
    py: Python<'_>,
    custody: &crate::custody::FfiKeyCustody,
    identity_key: scp_platform::KeyHandle,
    context_id: &str,
) -> Result<[u8; 32], crate::error::ScpPyError> {
    let pseudonym = crate::actor_wait::block_on_released(py, async {
        custody
            .derive_pseudonym(&identity_key, context_id.as_bytes())
            .await
    })
    .map_err(|e| {
        crate::error::ScpPyError::identity_with_code(
            format!("pseudonym derivation could not run: {e}"),
            codes::IDENT_1055,
        )
    })?;
    // §9.10.4: the routing axis carries the 32-byte routing id of the
    // 33-byte P-256 pseudonym. `Pseudonym::from_point` already rejected a
    // malformed host-returned point, which surfaces here as SCP-IDENT-1055.
    let pseudonym = pseudonym.map_err(|e| {
        crate::error::ScpPyError::custody_failure(
            format!("pseudonym derivation failed: {e}"),
            &scp_crypto::CustodyFailure::from(&e),
        )
    })?;
    Ok(*pseudonym.routing_id())
}

/// Bridge-level local-custody gate for the bare-`DID` join-side bootstraps
/// ([`crate::scp::PyScp::reserve_key_package`] /
/// [`crate::scp::PyScp::context_join_from_welcome`]), mirroring the trust model
/// of `context_create`: a node-level bootstrap only runs on behalf of an
/// identity this bridge locally custodies.
///
/// Presence in the identity registry is exactly the local-custody signal
/// `context_create` relies on — its pseudonym derivation touches the same
/// registry entry's custody provider (see [`derive_member_pseudonym`]). Reserve
/// derives no pseudonym, so it needs this explicit up-front check; the
/// Welcome-join path enforces the identical gate implicitly via
/// `derive_member_pseudonym`. Fails closed with the identity-not-found error
/// when the DID is not a locally-custodied identity.
fn ensure_local_custody(bi: &crate::runtime::PyBridgeInstance, did: &str) -> PyResult<()> {
    crate::runtime::with_identity(bi, did, |_| Ok(()))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Validates all user-controlled string fields on a governance action.
#[cfg(test)]
fn validate_governance_action_strings(
    action: &scp_core::context::governance::GovernanceAction,
) -> Result<(), crate::error::ScpPyError> {
    scp_ffi_common::validate::validate_governance_action_strings(action)
        .map_err(|e| crate::error::ScpPyError::validation(e.message))
}

/// Parses a hex-encoded proposal ID into a 32-byte array.
fn parse_proposal_id(hex_str: &str) -> PyResult<[u8; 32]> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        PyValueError::new_err(format!("SCP-CTX-2040: invalid proposal ID hex: {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        PyValueError::new_err(format!(
            "SCP-CTX-2040: proposal ID must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Ceiling modification, context close, checkpoint, restore (#559)
// ---------------------------------------------------------------------------

/// Parses a hex string into a 32-byte array.
fn parse_hex_32(hex_str: &str, field_name: &str) -> PyResult<[u8; 32]> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        PyValueError::new_err(format!("SCP-CTX-2062: invalid {field_name} hex: {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        PyValueError::new_err(format!(
            "SCP-CTX-2062: {field_name} must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Broadcast bridge (#369)
// ---------------------------------------------------------------------------

/// Converts batch publish results into a Python dict `{"results": [...], "deploy_id": "..."}`.
fn build_batch_publish_dict(
    results: Vec<HashMap<String, String>>,
    deploy_id: &str,
) -> Result<PyObject, crate::error::ScpPyError> {
    Python::with_gil(|py| {
        use pyo3::IntoPyObjectExt;
        let outer = PyDict::new(py);
        outer
            .set_item(
                "results",
                results.into_py_any(py).map_err(|e| {
                    crate::error::ScpPyError::context(format!("failed to convert results: {e}"))
                })?,
            )
            .map_err(|e| {
                crate::error::ScpPyError::context(format!("failed to build result dict: {e}"))
            })?;
        outer.set_item("deploy_id", deploy_id).map_err(|e| {
            crate::error::ScpPyError::context(format!("failed to build result dict: {e}"))
        })?;
        Ok(outer.into_any().unbind())
    })
}

// ---------------------------------------------------------------------------
// Membership query bridge (#369)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Events bridge (#369)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TTL bridge (#369)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Module registration
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// App Sandboxing (#595, spec §8.4.1, §8.4.2)
// ---------------------------------------------------------------------------

/// Validates a capability declaration JSON string against a context ceiling and
/// role capabilities.
///
/// Returns a JSON string with fields: `valid` (bool), `granted_capabilities`
/// (list of str), `error` (str or null), `app_did` (str).
///
/// # Errors
///
/// Returns `PyValueError` if the declaration JSON is malformed or if any
/// `ceiling`/`role` capability string fails the §5.4.2.1 parser (fail-loud —
/// malformed entries are rejected, not silently dropped), or `PyRuntimeError`
/// if serialization of the result fails.
#[pyfunction]
fn py_validate_capability_declaration(
    declaration_json: String,
    ceiling_capabilities: Vec<String>,
    role_capabilities: Vec<String>,
) -> PyResult<String> {
    use scp_core::context::app_sandbox::{CapabilityDeclaration, check_declaration};
    use scp_core::context::roles::Capability;

    let decl: CapabilityDeclaration = serde_json::from_str(&declaration_json)
        .map_err(|e| PyValueError::new_err(format!("invalid declaration JSON: {e}")))?;

    let ceiling: Vec<Capability> = ceiling_capabilities
        .iter()
        .map(|s| {
            Capability::new(s).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "invalid capability {s:?} in ceiling (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                ))
            })
        })
        .collect::<PyResult<Vec<_>>>()?;
    let role_caps: Vec<Capability> = role_capabilities
        .iter()
        .map(|s| {
            Capability::new(s).ok_or_else(|| {
                PyValueError::new_err(format!(
                    "invalid capability {s:?} in role (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                ))
            })
        })
        .collect::<PyResult<Vec<_>>>()?;

    let result_json = match check_declaration(&decl, &ceiling, &role_caps) {
        Ok(granted_set) => {
            let granted: Vec<String> = granted_set
                .iter()
                .map(std::string::ToString::to_string)
                .collect();
            serde_json::json!({
                "valid": true,
                "granted_capabilities": granted,
                "error": null,
                "app_did": decl.app_id.to_string()
            })
        }
        Err(e) => {
            serde_json::json!({
                "valid": false,
                "granted_capabilities": [],
                "error": e.to_string(),
                "app_did": decl.app_id.to_string()
            })
        }
    };

    serde_json::to_string(&result_json)
        .map_err(|e| PyRuntimeError::new_err(format!("serialization failed: {e}")))
}

/// Checks whether a given capability is allowed for an app binding.
///
/// Returns `True` if the capability is granted, `False` otherwise.
#[pyfunction]
fn py_check_scoped_capability(
    granted_capabilities: Vec<String>,
    required_capability: String,
) -> bool {
    use scp_core::context::roles::{Capability, CapabilityCeiling};

    let granted: HashSet<Capability> = granted_capabilities
        .iter()
        .filter_map(Capability::new)
        .collect();
    // Fail-closed: malformed required capability -> deny.
    let Some(required) = Capability::new(&required_capability) else {
        return false;
    };

    // Single authority: `CapabilityCeiling::contains` handles exact matches plus
    // the disjoint wildcard families — `OutletCallAll ⊇ OutletCall(id)` and
    // `OutletQueryAll ⊇ OutletQuery(id)` — never widening across query/call
    // (§5.4.2). Routing through it keeps this helper fail-closed and in lockstep
    // with UCAN ceiling validation.
    CapabilityCeiling::new(granted).contains(&required)
}

// ---------------------------------------------------------------------------
// Invitation evaluation pipeline (#614)
// ---------------------------------------------------------------------------

/// FFI-concrete implementation of [`scp_core::context::invitation::TrustOracle`].
///
/// At the FFI boundary, we cannot accept a trait object. Trust is allowlist-only
/// (§5.12.2): the allowlist travels inside the policy's
/// `TrustRequirement::KnownDid(dids)` variant, so the oracle carries no external
/// state and checks membership of the inviter in that embedded list.
struct FfiBridgeTrustOracle;

impl scp_core::context::invitation::TrustOracle for FfiBridgeTrustOracle {
    fn satisfies_trust(
        &self,
        inviter: &scp_did::DID,
        requirement: &scp_core::context::policy::TrustRequirement,
    ) -> bool {
        match requirement {
            scp_core::context::policy::TrustRequirement::KnownDid(dids) => dids.contains(inviter),
        }
    }
}

// ---------------------------------------------------------------------------
// MetadataRecord inspection (§5.7.2, #615)
// ---------------------------------------------------------------------------

/// Serializes a `MetadataRecord` to a JSON string.
///
/// Constructs a `MetadataRecord` from the provided fields and returns its
/// JSON representation. The `signature` field is provided as a hex-encoded
/// string (64 bytes = 128 hex characters).
///
/// # Errors
///
/// Raises `ValidationError` if:
/// - `signer_did` is not a valid DID
/// - `context_id` is not a valid context ID
/// - `structural_json` or `operational_json` are not valid JSON
/// - `signature_hex` is not valid hex or wrong length
/// - Serialization fails
#[pyfunction]
#[pyo3(name = "metadata_record_to_json")]
pub fn py_metadata_record_to_json(
    context_id: String,
    sequence: u64,
    signer_did: String,
    timestamp: u64,
    structural_json: String,
    operational_json: String,
    signature_hex: String,
) -> PyResult<String> {
    use scp_core::context::metadata::{
        ActorStructuralMetadata, MetadataRecord, OperationalMetadata,
    };

    validate::validate_context_id(&context_id)?;
    validate::validate_did(&signer_did)?;

    if sequence == 0 {
        return Err(crate::error::ScpPyError::validation(
            "MetadataRecord sequence must start at 1 (per spec §5.7.2)",
        )
        .into());
    }

    let structural: ActorStructuralMetadata =
        serde_json::from_str(&structural_json).map_err(|e| {
            crate::error::ScpPyError::validation(format!("invalid structural metadata JSON: {e}"))
        })?;

    let operational: OperationalMetadata =
        serde_json::from_str(&operational_json).map_err(|e| {
            crate::error::ScpPyError::validation(format!("invalid operational metadata JSON: {e}"))
        })?;

    let signature = hex::decode(&signature_hex)
        .map_err(|e| crate::error::ScpPyError::validation(format!("invalid signature hex: {e}")))?;
    if signature.len() != 64 {
        return Err(crate::error::ScpPyError::validation(format!(
            "signature must be 64 bytes (got {})",
            signature.len()
        ))
        .into());
    }

    let record = MetadataRecord {
        context_id,
        sequence,
        signer_did: scp_did::DID::from(signer_did),
        timestamp,
        structural,
        operational,
        signature,
    };

    serde_json::to_string(&record).map_err(|e| {
        crate::error::ScpPyError::validation(format!("failed to serialize MetadataRecord: {e}"))
            .into()
    })
}

/// Deserializes a `MetadataRecord` from a JSON string.
///
/// Returns a dict with all fields of the metadata record. The `signature`
/// field is returned as a hex-encoded string.
///
/// # Errors
///
/// Raises `ValidationError` if the JSON is malformed or does not match the
/// `MetadataRecord` schema.
#[pyfunction]
#[pyo3(name = "metadata_record_from_json")]
pub fn py_metadata_record_from_json(json_str: String) -> PyResult<String> {
    use scp_core::context::metadata::MetadataRecord;

    // Validate that it parses, then return the normalized JSON
    let record: MetadataRecord = serde_json::from_str(&json_str).map_err(|e| {
        crate::error::ScpPyError::validation(format!("invalid MetadataRecord JSON: {e}"))
    })?;

    // F6: sequence must be >= 1 (spec §5.7.2)
    if record.sequence == 0 {
        return Err(crate::error::ScpPyError::validation(
            "MetadataRecord sequence must start at 1 (per spec §5.7.2)".to_owned(),
        )
        .into());
    }

    // F7: signature must be exactly 64 bytes (Ed25519)
    if record.signature.len() != 64 {
        return Err(crate::error::ScpPyError::validation(format!(
            "signature must be 64 bytes (got {})",
            record.signature.len()
        ))
        .into());
    }

    // Re-serialize to ensure canonical output
    serde_json::to_string(&record).map_err(|e| {
        crate::error::ScpPyError::validation(format!("failed to re-serialize MetadataRecord: {e}"))
            .into()
    })
}

// ---------------------------------------------------------------------------
// Context template inspection (§5.14, #615)
// ---------------------------------------------------------------------------

/// Returns the canonical `ContextParams` for a given template ID as JSON,
/// for a context `creator_did` creates.
///
/// Every template governs under
/// `SingleAdmin`, whose admin at creation is the creator (spec 05 §5.13.3).
///
/// Template IDs are well-known protocol constants (spec §5.12.1). The
/// returned JSON matches the `ContextParams` struct from `scp-core`.
///
/// Valid template IDs:
/// - `"BilateralEphemeral"`
/// - `"BilateralPersistent"`
/// - `"Coordination"`
/// - `"GroupDiscussion"`
/// - `"PublicBroadcast"`
/// - `"GatedBroadcast"`
/// - `"scp:template/outlet-interface"`
/// - `"PaidService"`
/// - `"PaidBroadcast"`
/// - `"HandleRegistry"`
///
/// # Errors
///
/// Raises `ValidationError` if the template ID is not recognized or
/// `creator_did` is not a valid DID.
#[pyfunction]
#[pyo3(name = "template_get_params")]
pub fn py_template_get_params(
    template_id: String,
    creator_did: String,
    epoch_retention: u32,
) -> PyResult<String> {
    let tid = parse_template_id(&template_id)?;
    validate::validate_did(&creator_did)?;
    let retention =
        scp_ffi_common::context_params::parse_epoch_retention(Some(i64::from(epoch_retention)))
            .map_err(|e| crate::error::ScpPyError::ValidationError {
                message: e.to_string(),
                code: e.code().to_owned(),
            })?;
    scp_ffi_common::context_params::template_record_json(
        &tid,
        &scp_did::DID(creator_did),
        retention,
    )
    .map_err(|e| crate::error::ScpPyError::validation(e).into())
}

/// Validates that a `ContextParams` JSON matches its template definition.
///
/// When the params contain a `template_id`, every field is compared against
/// the canonical template definition. Returns `None` on success, or a string
/// error message on validation failure.
///
/// # Errors
///
/// Raises `ValidationError` if the JSON is malformed.
#[pyfunction]
#[pyo3(name = "validate_against_template")]
pub fn py_validate_against_template(params_json: String) -> PyResult<Option<String>> {
    use scp_core::context::templates::validate_against_template;

    let params = scp_ffi_common::context_params::params_from_record_json(&params_json)
        .map_err(crate::error::ScpPyError::validation)?;

    match validate_against_template(&params) {
        Ok(()) => Ok(None),
        Err(e) => Ok(Some(e.to_string())),
    }
}

/// Validates cross-field invariants for `ContextParams` regardless of template.
///
/// Currently enforces: `projection_policy` must be `None` for Encrypted contexts.
/// Returns `None` on success, or a string error message on validation failure.
///
/// # Errors
///
/// Raises `ValidationError` if the JSON is malformed.
#[pyfunction]
#[pyo3(name = "validate_context_params")]
pub fn py_validate_context_params(params_json: String) -> PyResult<Option<String>> {
    use scp_core::context::templates::validate_context_params;

    let params = scp_ffi_common::context_params::params_from_record_json(&params_json)
        .map_err(crate::error::ScpPyError::validation)?;

    match validate_context_params(&params) {
        Ok(()) => Ok(None),
        Err(e) => Ok(Some(e.to_string())),
    }
}

/// Parses a template ID string into a `TemplateId` enum value.
///
/// Accepts both the variant name and the serde-renamed form.
fn parse_template_id(
    template_id: &str,
) -> Result<scp_core::context::params::TemplateId, crate::error::ScpPyError> {
    use scp_core::context::params::TemplateId;

    match template_id {
        "BilateralEphemeral" => Ok(TemplateId::BilateralEphemeral),
        "BilateralPersistent" => Ok(TemplateId::BilateralPersistent),
        "Coordination" => Ok(TemplateId::Coordination),
        "GroupDiscussion" => Ok(TemplateId::GroupDiscussion),
        "PublicBroadcast" => Ok(TemplateId::PublicBroadcast),
        "GatedBroadcast" => Ok(TemplateId::GatedBroadcast),
        "scp:template/outlet-interface" | "OutletInterfaceTemplate" => {
            Ok(TemplateId::OutletInterfaceTemplate)
        }
        "PaidService" => Ok(TemplateId::PaidService),
        "PaidBroadcast" => Ok(TemplateId::PaidBroadcast),
        "scp:template/handle-registry"
        | "HandleRegistry"
        | "scp:template/discovery-context"
        | "DiscoveryContext" => Ok(TemplateId::HandleRegistry),
        _ => Err(crate::error::ScpPyError::validation(format!(
            "unknown template ID: {template_id:?} — valid values: BilateralEphemeral, \
             BilateralPersistent, Coordination, GroupDiscussion, PublicBroadcast, \
             GatedBroadcast, scp:template/outlet-interface, PaidService, PaidBroadcast, \
             HandleRegistry, scp:template/handle-registry, DiscoveryContext, \
             scp:template/discovery-context"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Access key operations (§9.17, ADR-038, #1529)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Reconnection report (ADR-029)
// ---------------------------------------------------------------------------

/// Per-context reconnection result surfaced to Python.
///
/// Flat mirror of [`scp_ffi_common::reconnect::ContextReconnectResult`].
#[pyclass]
#[derive(Clone)]
pub struct PyContextReconnectResult {
    /// Context that was reconnected.
    #[pyo3(get)]
    pub context_id: String,
    /// Offline tier: `"short"` / `"extended"` / `"long"`; absent when the
    /// context's `last_relay_contact` is absent or unreadable, so no tier was
    /// classified (see `failure_code`).
    #[pyo3(get)]
    pub tier: Option<String>,
    /// Outcome string (`"fully_caught_up"`, `"reset"`, `"failed"`, …).
    #[pyo3(get)]
    pub outcome: String,
    /// MLS epochs caught up.
    #[pyo3(get)]
    pub epochs_caught_up: u64,
    /// Event-log events recovered.
    #[pyo3(get)]
    pub events_recovered: u64,
    /// Whether an MLS Update was issued (§9.12).
    #[pyo3(get)]
    pub mls_update_issued: bool,
    /// Number of equivocation alerts surfaced (§9.9.3).
    #[pyo3(get)]
    pub equivocations_detected: u64,
    /// Whether `needs_reconnect` was cleared on success.
    #[pyo3(get)]
    pub needs_reconnect_cleared: bool,
    /// Envelopes the actor accepted as application messages during this
    /// context's reconnection.
    #[pyo3(get)]
    pub envelopes_delivered: u64,
    /// Why writing the context's `last_relay_contact` failed after
    /// `needs_reconnect` was cleared; `None` when the write succeeded or no
    /// write was due.
    #[pyo3(get)]
    pub relay_contact_error: Option<String>,
    /// The code of a failure that ended this context's reconnection before
    /// its tier was classified: `SCP-TRANS-5102` when no `last_relay_contact`
    /// is stored, `SCP-TRANS-5103` when reading it failed. Absent for a
    /// classified context, whose `outcome` carries the result.
    #[pyo3(get)]
    pub failure_code: Option<String>,
    /// Sender-key distributions a relay accepted in the re-send that follows a
    /// terminal-success sync (spec 09 §9.16.9).
    #[pyo3(get)]
    pub sender_keys_sent: u64,
    /// Sender-key distributions whose re-send failed and that stay queued for
    /// the governance timer or the next reconnection.
    #[pyo3(get)]
    pub sender_keys_pending: u64,
    /// Sender-key distributions the re-send dropped undelivered: MLS could not
    /// seal one, or no TTL remained.
    #[pyo3(get)]
    pub sender_keys_dropped: u64,
    /// Why the re-send did not complete (its budget elapsed, or the actor
    /// could not be reached); absent when it completed or did not run. The
    /// sync `outcome` does not depend on it.
    #[pyo3(get)]
    pub sender_key_send_error: Option<String>,
}

/// Aggregate reconnection report surfaced to Python.
///
/// Flat mirror of [`scp_ffi_common::reconnect::ReconnectReport`].
#[pyclass]
#[derive(Clone)]
pub struct PyReconnectReport {
    /// Per-context results.
    #[pyo3(get)]
    pub contexts: Vec<PyContextReconnectResult>,
    /// Total queued messages drained (Phase 6).
    #[pyo3(get)]
    pub messages_drained: u64,
    /// Total queued messages discarded.
    #[pyo3(get)]
    pub messages_discarded: u64,
    /// Total reconnection duration in milliseconds.
    #[pyo3(get)]
    pub total_duration_ms: u64,
}

impl From<scp_ffi_common::reconnect::ReconnectReport> for PyReconnectReport {
    fn from(report: scp_ffi_common::reconnect::ReconnectReport) -> Self {
        Self {
            contexts: report
                .contexts
                .into_iter()
                .map(|c| PyContextReconnectResult {
                    context_id: c.context_id,
                    tier: c.tier,
                    outcome: c.outcome,
                    epochs_caught_up: c.epochs_caught_up,
                    events_recovered: c.events_recovered,
                    mls_update_issued: c.mls_update_issued,
                    equivocations_detected: c.equivocations_detected,
                    needs_reconnect_cleared: c.needs_reconnect_cleared,
                    envelopes_delivered: c.envelopes_delivered,
                    relay_contact_error: c.relay_contact_error,
                    failure_code: c.failure_code,
                    sender_keys_sent: c.sender_keys_sent,
                    sender_keys_pending: c.sender_keys_pending,
                    sender_keys_dropped: c.sender_keys_dropped,
                    sender_key_send_error: c.sender_key_send_error,
                })
                .collect(),
            messages_drained: report.messages_drained,
            messages_discarded: report.messages_discarded,
            total_duration_ms: report.total_duration_ms,
        }
    }
}

/// The bridge state `register_context` wrote for a create in progress.
///
/// Dropping it removes that state unless [`Self::keep`] ran, so every exit
/// of [`crate::scp::PyScp::context_create`] between `register_context` and
/// the supervisor's create (a failed pseudonym derivation, relay-set read,
/// supervisor lookup or create) leaves none behind.
struct RegisteredContextState<'a> {
    bi: &'a crate::runtime::PyBridgeInstance,
    context_id: &'a str,
    kept: bool,
}

impl<'a> RegisteredContextState<'a> {
    const fn new(bi: &'a crate::runtime::PyBridgeInstance, context_id: &'a str) -> Self {
        Self {
            bi,
            context_id,
            kept: false,
        }
    }

    /// Keeps the state: the supervisor now holds the context.
    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for RegisteredContextState<'_> {
    fn drop(&mut self) {
        if !self.kept {
            crate::runtime::remove_context(self.bi, self.context_id);
        }
    }
}

// ---------------------------------------------------------------------------
// PyScp methods — migrated from #[pyfunction] exports (Phase 4 PR 4, #1549).
// ---------------------------------------------------------------------------

#[pymethods]
impl crate::scp::PyScp {
    /// Creates a new SCP context.
    ///
    /// # Arguments
    ///
    /// * `identity_did` -- The DID string of the identity creating the context.
    /// * `params` -- A Python dict with context parameters. See [`PyContextParams`]
    ///   for accepted keys.
    ///
    /// # Returns
    ///
    /// A [`PyContextHandle`] in the "active" state.
    ///
    /// # Errors
    ///
    /// Returns `TypeError` if params contains invalid types, `ValueError` if
    /// parameter values are out of range, the typed SDK error with its code
    /// for a failure that has a dedicated code
    /// (`scp_ffi_common::context_error_class::has_dedicated_code`: a custody
    /// failure's custody code, `SCP-CTX-2138` when the Supervisor refused the
    /// create because shutdown began, ...), or `RuntimeError` if context
    /// creation fails otherwise.
    #[pyo3(signature = (identity_did, params))]
    #[allow(clippy::too_many_lines)] // orchestration: validates, registers FFI state, delegates to ContextManager, returns handle
    pub fn context_create(
        &self,
        py: Python<'_>,
        identity_did: &str,
        params: &Bound<'_, PyDict>,
    ) -> PyResult<PyContextHandle> {
        let bi = &*self.inner;
        validate::validate_did(identity_did)?;
        // Validate params eagerly (before any async work).
        let parsed = PyContextParams::from_py_dict(params)?;

        // Spec §18.4.1: context IDs MUST be 64-char lowercase hex so they
        // embed in `scp://context/<context_id_hex>` URIs. The shared helper
        // in `scp-ffi-common` is the single source of truth for all three
        // bridges — see ADR-048 §7a.
        let context_id = scp_ffi_common::generate_context_id();

        // Build scp-core ContextParams from the parsed PyContextParams. Built
        // BEFORE any state is registered, so a refused parameter (a node list
        // that breaks a rule of spec 09 §9.6.3 among them) leaves no bridge
        // state, and BEFORE pseudonym derivation so the context mode (the
        // authoritative encrypted-vs-broadcast axis) governs the derivation
        // policy.
        let core_params =
            build_core_context_params(&parsed, &scp_did::DID(identity_did.to_owned()))?;

        let handle = PyContextHandle::new(
            bi,
            context_id.clone(),
            identity_did.to_owned(),
            parsed.clone(),
        );

        // Register FFI-specific state (OutletRegistry, EventLog, RevocationList,
        // NonceTracker, session store) in this bridge instance's FFI state registry
        // so that outlets/UCAN/event_log bridge functions can look it up by context
        // ID. `register_context` also initializes the context manager.
        crate::runtime::register_context(bi, &context_id, identity_did, &parsed.ceiling).map_err(
            |e| PyRuntimeError::new_err(format!("failed to register context state: {e}")),
        )?;
        // Every exit from here until the supervisor holds the context removes
        // the state just registered.
        let registered = RegisteredContextState::new(bi, &context_id);
        let create_is_broadcast = matches!(
            core_params.mode,
            scp_core::context::params::ContextMode::Broadcast
        );

        // Delegate context creation to the shared ContextManager for lifecycle tracking.
        // §9.10.4: Derive pseudonym BEFORE context creation so it can be passed
        // to the ContextManager for per-member routing. The pseudonym derivation
        // is also reused for the known-contexts registry below.
        //
        // ENCRYPTED contexts hard-fail derivation: a degraded (zero) pseudonym
        // produces a silently unusable encrypted context (the member cannot
        // send app-data on a pseudonymous routing axis), so propagate the
        // canonical identity error. BROADCAST contexts soft-fail to `None`: they
        // carry no per-member pseudonym (spec §5.14) and the runtime ignores the
        // value.
        let local_pseudonym: Option<[u8; 32]> = if create_is_broadcast {
            None
        } else {
            Some(derive_member_pseudonym(py, bi, identity_did, &context_id)?)
        };

        // The bridge's relay set hosts the new context (§5.12.3.1
        // `relay_urls`, PUSH-025).
        let relay_urls = bi
            .core
            .context_relay_urls()
            .map_err(|e| crate::error::ScpPyError::transport(e.to_string()))?;

        // Create the context via the shared ContextManager.
        {
            let creator_did_owned = scp_did::DID(identity_did.to_owned());
            let sup = crate::runtime::supervisor(bi)
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let sup = sup.clone();
            let ctx_id = context_id.clone();
            let creator_did_for_register = scp_did::DID(identity_did.to_owned());
            crate::actor_wait::block_on_released(py, async move {
                sup.create_context(
                    ctx_id,
                    core_params,
                    creator_did_owned,
                    local_pseudonym,
                    relay_urls,
                )
                .await
                .map_err(create_context_failure)?;
                // Register the creator's DID as a local DID for defense-in-depth,
                // matching NAPI's behavior. Routes through the supervisor's direct
                // method (no per-context command — the local-DID set is
                // supervisor-wide).
                sup.register_local_did(creator_did_for_register).await;
                Ok::<(), scp_core::context::ContextError>(())
            })?
            .map_err(|e| typed_supervisor_failure("ContextManager create_context", &e))?;
        }
        registered.keep();

        // §9.10.4: Send pseudonym announcement to inform other members of the
        // creator's per-context routing ID. For freshly created single-member
        // contexts this is a no-op (no recipients), but on restored/imported
        // contexts with existing members the announcement is needed.
        if local_pseudonym.is_some()
            && let Ok(sk) = resolve_signer(py, bi, identity_did)
        {
            let sup = crate::runtime::supervisor(bi)
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let sup = sup.clone();
            use scp_core::context::actor::commands::{
                MessagingCommand, SendPseudonymAnnouncementPayload,
            };
            let sender_did = scp_did::DID(identity_did.to_owned());
            let ann_ctx_id = context_id.clone();
            crate::actor_wait::block_on_released(py, async move {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let cmd = MessagingCommand::SendPseudonymAnnouncement {
                    payload: Box::new(SendPseudonymAnnouncementPayload {
                        context_id: ann_ctx_id.clone(),
                        sender_did,
                        signer: sk,
                    }),
                    reply: tx,
                };
                if sup.dispatch_command(&ann_ctx_id, cmd).await.is_ok() {
                    let _ = rx.await;
                }
            })?;
        }

        // Register in the known-contexts registry for discovery via
        // py_mcp_load_contexts. Reuse the pre-derived pseudonym routing ID
        // (§9.10.4, SCP-214 criterion 4). Falls back to context_routing_id
        // for encrypted contexts or broadcast_routing_id for broadcast contexts.
        // Broadcast contexts use broadcast_routing_id (plain
        // SHA-256) matching the send path, not context_routing_id (domain-separated).
        {
            let routing_id = local_pseudonym.unwrap_or_else(|| {
                if handle.params.mode == "broadcast" {
                    scp_core::context::broadcast_routing_id(&context_id)
                } else {
                    scp_core::context::context_routing_id(&context_id)
                }
            });

            crate::actor_wait::block_on_released(
                py,
                bi.core.register_known_context_from_runtime(
                    &context_id,
                    routing_id,
                    identity_did.to_owned(),
                    scp_clock::SystemClock.now_secs(),
                ),
            )?;
        }

        // Transition to "active" -- in the full runtime this happens after MLS
        // group formation and parameter validation complete.
        {
            let mut guard = handle
                .state
                .lock()
                .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
            "active".clone_into(&mut guard);
        }

        Ok(handle)
    }

    /// Joins an existing SCP context.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context to join.
    /// * `identity_did` -- The DID string of the identity joining.
    ///
    /// # Errors
    ///
    /// Returns `ContextError` carrying `SCP-CTX-2013` when the supervisor reports
    /// the context in any state but active or no actor serves it,
    /// `SCP-CTX-2134` when the crash watchdog poisoned it, `SCP-CTX-2135`
    /// when its actor crashed or is mid-respawn, and `SCP-CTX-2138` when the
    /// Supervisor refused the join because shutdown began; every other failure
    /// with a dedicated code (`scp_ffi_common::context_error_class::has_dedicated_code`,
    /// such as a custody failure's custody code) raises its typed exception.
    #[pyo3(signature = (handle, identity_did, spending_ucan_jwt=None))]
    #[allow(clippy::too_many_lines)] // orchestration: validates, UCAN gate, delegates to ContextManager
    pub fn context_join(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        spending_ucan_jwt: Option<&str>,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(identity_did)?;
        require_active_context(py, bi, &handle.context_id, "join", codes::CTX_2013)?;

        // Parse optional spending UCAN JWT for AND-composition (join cost).
        let spending_ucan = spending_ucan_jwt
            .map(|jwt| {
                scp_core::crypto::ucan::validate::parse_ucan(jwt)
                    .map_err(|e| PyRuntimeError::new_err(format!("invalid spending UCAN: {e}")))
            })
            .transpose()?;

        // Ensure the ContextManager is initialized — context_join is a valid
        // first operation (e.g. a device joining a context without creating one).
        // init_context_manager is idempotent (CoreFields::set_context_manager
        // uses OnceLock internally — first call wins). #1073
        // Passes the joiner DID to NodeMlsFactory for real MLS encryption (#1324).
        #[cfg(test)]
        crate::runtime::init_context_manager_for_test(bi)?;
        #[cfg(not(test))]
        crate::runtime::init_context_manager(bi, identity_did)?;

        // Delegate join to the shared ContextManager for membership tracking.
        {
            let context_id = handle.context_id.clone();
            let member_did = identity_did.to_owned();
            let sup = crate::runtime::supervisor(bi)
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let sup = sup.clone();

            // The context mode governs the pseudonym policy. The handle's
            // params carry the mode `from_py_dict` accepted ("broadcast" or
            // "encrypted", spec §5.1).
            let join_is_broadcast = handle.params.mode == "broadcast";

            // §9.10.4: Derive pseudonym for the joining member so it can be
            // stored in PerContextState and announced to other members.
            //
            // ENCRYPTED contexts hard-fail derivation: a soft-failed join into
            // an encrypted context yields `None`, which the runtime maps to the
            // reserved `[0u8; 32]` sentinel — peers reject any announce of a
            // reserved value, so the joiner becomes permanently unaddressable
            // with no error surfaced. Propagate the canonical identity codes
            // (1054/1055) at the same granularity as create/import.
            // BROADCAST contexts soft-fail to `None`: they carry no per-member
            // pseudonym (spec §5.14) and the runtime ignores the value.
            let local_pseudonym: Option<[u8; 32]> = if join_is_broadcast {
                None
            } else {
                Some(derive_member_pseudonym(py, bi, identity_did, &context_id)?)
            };

            // Generate a real MLS key package for the joining member (#1324).
            // The key package contains the joiner's SCP credential (DID) and is
            // validated by NodeMlsFactory::validate_key_package before MLS
            // group addition. It runs after derivation, so a joiner with no
            // key material fails with derivation's `SCP-IDENT-1054` first. The
            // leaf carries the identity's wrapping key (`0xFF01`) and a `0xFF03`
            // attestation signed through its `#active` custody key (spec 09
            // §9.7.1); a mint failure keeps its typed `ContextError` code.
            let kp_bytes = mint_self_join_key_package(py, bi, &sup, identity_did)?;

            let key_package = scp_core::context::membership::KeyPackage {
                owner_did: scp_did::DID(member_did.clone()),
                mls_key_package_bytes: Some(kp_bytes),
            };
            // §9.10.4: pass the pseudonym to join_context so it is stored in
            // PerContextState for subsequent send_message fan-out.
            crate::actor_wait::block_on_released(py, async {
                sup.join_context(
                    &context_id,
                    key_package,
                    spending_ucan.as_ref(),
                    local_pseudonym,
                )
                .await
            })?
            .map_err(|e| typed_supervisor_failure("ContextManager join_context", &e))?;

            // §9.10.4: Send pseudonym announcement to inform existing members.
            if local_pseudonym.is_some()
                && let Ok(sk) = resolve_signer(py, bi, identity_did)
            {
                use scp_core::context::actor::commands::{
                    MessagingCommand, SendPseudonymAnnouncementPayload,
                };
                let sender_did = scp_did::DID(member_did.clone());
                let ann_ctx_id = context_id.clone();
                crate::actor_wait::block_on_released(py, async move {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let cmd = MessagingCommand::SendPseudonymAnnouncement {
                        payload: Box::new(SendPseudonymAnnouncementPayload {
                            context_id: ann_ctx_id.clone(),
                            sender_did,
                            signer: sk,
                        }),
                        reply: tx,
                    };
                    if sup.dispatch_command(&ann_ctx_id, cmd).await.is_ok() {
                        let _ = rx.await;
                    }
                })?;
            }

            // Bridge: drain events (MemberJoined) from ContextManager's receive
            // buffer and deliver to the FFI receive channel (#332).
            drain_and_deliver(py, bi, &context_id);

            // Register the joined context in the known-contexts registry so the
            // JOINER surfaces its own plain-joined context via
            // py_mcp_load_contexts, closing the discovery asymmetry with
            // context_create and context_join_from_welcome (both of which
            // register post-commit). Reuse the joiner's derived §9.10.4 pseudonym
            // as the routing ID for encrypted contexts; fall back to
            // broadcast_routing_id (plain SHA-256, matching the send path) for
            // broadcast contexts, which carry no per-member pseudonym.
            {
                let routing_id = local_pseudonym.unwrap_or_else(|| {
                    if join_is_broadcast {
                        scp_core::context::broadcast_routing_id(&context_id)
                    } else {
                        scp_core::context::context_routing_id(&context_id)
                    }
                });

                crate::actor_wait::block_on_released(
                    py,
                    bi.core.register_known_context_from_runtime(
                        &context_id,
                        routing_id,
                        member_did,
                        scp_clock::SystemClock.now_secs(),
                    ),
                )?;
            }
        }

        Ok(())
    }

    /// Reserves one of the owning identity's pooled MLS `KeyPackage`s for a
    /// spawn-from-Welcome join, returning the opaque `(reservation_id,
    /// key_package_public_bytes)` pair.
    ///
    /// The join-side peer of [`context_create`](Self::context_create): a node
    /// that intends to JOIN a context by receiving a Welcome first reserves a
    /// single-use `KeyPackage` under its own identity. The returned PUBLIC
    /// `KeyPackage` bytes are handed to the context creator (out of band), who
    /// adds them to its MLS group to mint a Welcome addressed to this
    /// reservation; the returned `reservation_id` is passed back to
    /// [`context_join_from_welcome`](Self::context_join_from_welcome) so the
    /// fused consume can match the join. The private signer state never leaves
    /// the node's `KeyPackage` actor — only PUBLIC bytes cross the FFI boundary.
    ///
    /// Local-identity custody is enforced at the bridge (the same trust model as
    /// `context_create`): `owning_did` MUST be a locally-custodied identity.
    ///
    /// # Arguments
    ///
    /// * `owning_did` -- DID of the LOCAL identity reserving the `KeyPackage`.
    ///
    /// # Returns
    ///
    /// `(reservation_id, key_package_public_bytes)` -- an opaque reservation id
    /// string and the PUBLIC MLS `KeyPackage` bytes (Python `(str, bytes)`).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if `owning_did` is not a locally-custodied
    /// identity, or if the reservation fails (providers not wired, empty pool).
    #[pyo3(name = "reserve_key_package", signature = (owning_did))]
    pub fn reserve_key_package(
        &self,
        py: Python<'_>,
        owning_did: &str,
    ) -> PyResult<(String, Vec<u8>)> {
        let bi = &*self.inner;
        validate::validate_did(owning_did)?;
        // Local-custody gate — same trust model as context_create.
        ensure_local_custody(bi, owning_did)?;

        // reserve_key_package can be a node's FIRST context op (it joins before
        // it ever creates), so ensure the supervisor is attached first — the
        // same idempotent init context_join performs.
        #[cfg(test)]
        crate::runtime::init_context_manager_for_test(bi)?;
        #[cfg(not(test))]
        crate::runtime::init_context_manager(bi, owning_did)?;

        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let owning = scp_did::DID(owning_did.to_owned());
        // Every pooled KeyPackage carries a `0xFF03` attestation signed through
        // the identity's `#active` custody key (spec 09 §9.7.1).
        let active_signer = resolve_signer(py, bi, owning_did)?;
        let (reservation_id, kp_public) = crate::actor_wait::block_on_released(py, async move {
            sup.reserve_key_package(owning, &active_signer).await
        })?
        .map_err(|e| typed_supervisor_failure("reserve_key_package", &e))?;
        Ok((reservation_id.to_string(), kp_public))
    }

    /// Joins an existing SCP context by processing a received MLS Welcome,
    /// standing the local (joiner) identity up as a send-capable participant.
    ///
    /// Completes the reserve → Welcome → join handshake begun by
    /// [`reserve_key_package`](Self::reserve_key_package): given the Welcome the
    /// context creator minted for a previously-reserved `KeyPackage`, this installs
    /// the joined MLS group, derives the joiner's §9.10.4 routing pseudonym,
    /// persists the initial keyed snapshot fail-closed, registers a context
    /// actor, and records the joined context in the known-contexts discovery
    /// registry (so `py_mcp_load_contexts` surfaces it, exactly as
    /// [`context_create`](Self::context_create) does). Without it a Welcome-joined
    /// node can DECRYPT but cannot SEND (no actor-backed handle).
    ///
    /// The bridge-side FFI state is registered only after the runtime join
    /// commits. When that registration fails, the function tears down the
    /// actor the join committed.
    ///
    /// Local-identity custody of the JOINER (`owning_did`) is enforced at the
    /// bridge exactly as `context_create` enforces it for the creator: the
    /// joiner's routing pseudonym is DERIVED from its locally-custodied identity
    /// (never caller-supplied), so a non-custodied joiner hard-fails at the
    /// derivation seam with the canonical `SCP-IDENT-1054` before the single-use
    /// `KeyPackage` is consumed.
    ///
    /// # Arguments
    ///
    /// * `owning_did` -- DID of the LOCAL (joiner) identity. Its custody derives
    ///   the routing pseudonym; passed separately from `creator_did` so the two
    ///   cannot be transposed.
    /// * `creator_did` -- DID of the context creator / admin (from the legible
    ///   params).
    /// * `context_id` -- Canonical 64-hex context id (ADR-056).
    /// * `params` -- Legible context parameters (a Python dict; see
    ///   [`PyContextParams`]).
    /// * `reservation_id` -- The opaque reservation id string returned by
    ///   `reserve_key_package` for the `KeyPackage` this Welcome addresses.
    /// * `welcome_bytes` -- The TLS-serialized MLS Welcome message (Python
    ///   `bytes`).
    ///
    /// # Returns
    ///
    /// A [`PyContextHandle`] in the "active" state for the joined context.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the joiner is not locally custodied, the params
    /// are invalid, the reservation id is malformed, or the spawn fails
    /// (bad/duplicate Welcome, single-use replay, first-writer-wins collision,
    /// or fail-closed persist failure).
    ///
    /// Returns `ScpContextError` with code `SCP-CTX-2001` when FFI state for
    /// the id is already registered, before the spawn or after it; after the
    /// spawn, the join first tears down the actor it committed.
    #[pyo3(
        name = "context_join_from_welcome",
        signature = (owning_did, sealed, reservation_id)
    )]
    pub fn context_join_from_welcome(
        &self,
        py: Python<'_>,
        owning_did: String,
        sealed: PySealedInvitation,
        reservation_id: String,
    ) -> PyResult<PyContextHandle> {
        let bi = &*self.inner;
        validate::validate_did(&owning_did)?;
        validate::validate_did(&sealed.creator_did)?;
        validate::validate_context_id(&sealed.context_id)?;

        // NOTE: the joiner no longer supplies `params`/`welcome_bytes`. The
        // authoritative params + Welcome now travel INSIDE the signed, sealed
        // `ActorInvitationBundle` (`sealed.enc`/`sealed.ciphertext`), which the
        // runtime opens and authenticates. The old up-front broadcast-mode check
        // is gone: there are no caller params to inspect, and a broadcast bundle
        // (which carries no MLS Welcome, spec §5.14) is rejected INSIDE the
        // runtime at the fused `ConfirmConsume` — not at this boundary.

        // spawn-from-Welcome always stands up an ENCRYPTED context; ensure the
        // node's supervisor is attached first (this may be the joiner's first
        // context op — the same idempotent init context_join performs).
        #[cfg(test)]
        crate::runtime::init_context_manager_for_test(bi)?;
        #[cfg(not(test))]
        crate::runtime::init_context_manager(bi, &owning_did)?;

        // §9.10.4 + local-custody enforcement: DERIVE the joiner's routing
        // pseudonym from its locally-custodied identity — never caller-supplied.
        // This is the SAME custody gate context_create uses; a non-custodied
        // joiner hard-fails here with SCP-IDENT-1054 before the single-use
        // KeyPackage is consumed.
        let local_pseudonym = derive_member_pseudonym(py, bi, &owning_did, &sealed.context_id)?;

        // Reconstruct the opaque reservation id via its sanctioned transparent
        // serde form (a bare string): the id round-trips through the FFI as a
        // string. It is a lookup key, not a capability — a bogus id simply fails
        // the fused consume match downstream, it grants nothing. Parsed BEFORE
        // any registry mutation so a malformed id can't leave orphaned state.
        let reservation: scp_core::context::supervisor::ReservationId =
            serde_json::from_value(serde_json::Value::String(reservation_id))
                .map_err(|e| PyRuntimeError::new_err(format!("invalid reservation id: {e}")))?;

        // Resolve the tokio runtime + supervisor handle. Neither lookup needs
        // registered bridge state.
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);

        // A pre-existing FFI-state entry for this id fails the join here, before
        // `spawn_actor_from_welcome` consumes the single-use `KeyPackage`, and
        // the entry is left untouched.
        if crate::runtime::ffi_state_registry(bi).contains_key(&sealed.context_id) {
            return Err(crate::runtime::ffi_state_already_registered(&sealed.context_id).into());
        }

        let owning = scp_did::DID(owning_did.clone());
        let req = scp_core::context::supervisor::WelcomeJoinRequest {
            creator_did: scp_did::DID(sealed.creator_did.clone()),
            context_id: sealed.context_id.clone(),
            sealed_bundle_enc: sealed.enc.clone(),
            sealed_bundle_ct: sealed.ciphertext.clone(),
            reservation_id: reservation,
            local_pseudonym: Some(local_pseudonym),
        };
        // Irreversible: open + authenticate the sealed bundle, consume the
        // KeyPackage, install the joined MLS group, persist the keyed snapshot,
        // register the context actor. Nothing is registered on this bridge
        // before the spawn succeeds, so a failed spawn leaves the id's bridge
        // state and release mark as they were.
        // A typed custody failure keeps its custody code (a wrapping key the
        // custody cannot agree with is `SCP-CRYPTO-4006`) through
        // `typed_supervisor_failure`.
        let joined =
            crate::actor_wait::block_on_released(py, sup.spawn_actor_from_welcome(owning, req))?
                .map_err(|e| typed_supervisor_failure("context_join_from_welcome", &e))?;

        // Clearing the id's release mark and registering its FFI state run in
        // one critical section. When the entry is occupied, the mark stays and
        // the just-committed actor is torn down.
        if let Err(e) = crate::runtime::readmit_and_register_ffi_state(bi, &sealed.context_id, &[])
        {
            // A failed discard outranks the registration error: the teardown
            // did not finish, and the caller has to see that.
            crate::actor_wait::block_on_released(
                py,
                sup.discard_joined_context(&sealed.context_id),
            )?
            .map_err(|discard| PyErr::from(crate::error::ScpPyError::from(discard)))?;
            return Err(PyErr::from(e));
        }

        // Runtime join committed. Register the context in the known-contexts
        // discovery registry so a Welcome-joined context is surfaced by
        // `py_mcp_load_contexts`. spawn-from-Welcome always stands up an
        // ENCRYPTED context, so the routing id is the joiner's derived §9.10.4
        // pseudonym (`local_pseudonym` is `Copy`, still valid after the request
        // move). The member is the JOINER (`owning_did`).
        crate::actor_wait::block_on_released(
            py,
            bi.core.register_known_context_from_runtime(
                &sealed.context_id,
                local_pseudonym,
                owning_did,
                scp_clock::SystemClock.now_secs(),
            ),
        )?;

        // Build the returned handle from the AUTHENTICATED params carried by the
        // joined MLS group's signed context binding — NOT from caller input
        // (there is none). The ceiling, mode, governance, and policies reflect
        // what the creator actually signed. `sealed` is fully consumed here
        // (its fields are moved into the handle; it is unused afterward).
        let authed_params = PyContextParams::from_core_params(joined.params());
        let handle = PyContextHandle::new(bi, sealed.context_id, sealed.creator_did, authed_params);
        {
            let mut guard = handle
                .state
                .lock()
                .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
            "active".clone_into(&mut guard);
        }
        Ok(handle)
    }

    /// Invites a member to an existing context, producing a sealed, signed
    /// invitation bundle (ADR-049 Phase 2J; FFI-02 Option A).
    ///
    /// The creator (or admin) seals the context's genesis params + Welcome for
    /// the invitee under RFC 9180 HPKE, binding them to the invitee's
    /// `KeyPackage`. Only a `SingleAdmin` context is supported today: the invite
    /// is unilateral and returns a [`PyInviteMemberOutcome`] whose `bundle` is
    /// the sealed [`PySealedInvitation`] — pass it directly to
    /// [`context_join_from_welcome`](Self::context_join_from_welcome). A
    /// voting-governed context raises `RuntimeError` (governed-context
    /// invitations are not yet implemented).
    ///
    /// The invite routes through the actor governance gate, which requires the
    /// inviter to hold the `governance:propose` capability. The creator of a
    /// `SingleAdmin` context holds the admin role, which grants every
    /// capability in the context's declared ceiling, so the creator can invite
    /// only when that ceiling includes `governance:propose`.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The context to invite into.
    /// * `creator_did` -- The inviting member's DID (must be locally custodied;
    ///   the invite is signed under its `#active` key).
    /// * `invitee_did` -- The DID being invited.
    /// * `invitee_key_package` -- The invitee's TLS-serialized MLS `KeyPackage`.
    ///
    /// The bundle carries the context's stored relay set (§5.12.3.1
    /// `relay_urls`), which the runtime reads; the caller supplies none.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the supervisor is not initialized, the signing
    /// key cannot be resolved, the context is voting-governed (governed-context
    /// invitations are not yet implemented), or the runtime invite fails (e.g.
    /// unauthorized inviter, invalid `KeyPackage`).
    #[pyo3(signature = (context_id, creator_did, invitee_did, invitee_key_package))]
    pub fn invite_member(
        &self,
        py: Python<'_>,
        context_id: String,
        creator_did: String,
        invitee_did: String,
        invitee_key_package: Vec<u8>,
    ) -> PyResult<PyInviteMemberOutcome> {
        let bi = &*self.inner;
        validate::validate_context_id(&context_id)?;
        validate::validate_did(&creator_did)?;
        validate::validate_did(&invitee_did)?;

        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);

        // Build the inviter's custody signer. `resolve_signer` runs its own
        // wait and returns BEFORE the invite wait below, so the two calls are
        // sequential, never nested.
        let signer = resolve_signer(py, bi, &creator_did)?;
        let outcome = crate::actor_wait::block_on_released(
            py,
            sup.invite_member(
                context_id,
                scp_did::DID(creator_did),
                scp_did::DID(invitee_did),
                invitee_key_package,
                &signer,
            ),
        )?;

        let outcome = outcome.map_err(|e| typed_supervisor_failure("invite_member", &e))?;
        Ok(PyInviteMemberOutcome::from_outcome(outcome))
    }

    /// Test-only: seed a peer's per-context pseudonym routing ID (§9.10.4)
    /// into this bridge's `Supervisor`, bypassing the `PseudonymAnnouncement`
    /// MLS round-trip.
    ///
    /// Single-member E2E tests host one view of a context, so a
    /// governance-added peer never gets to announce its pseudonym. This lets
    /// such tests populate the routing registry the way a delivered
    /// announcement would, so multi-member encrypted sends exercise real
    /// fan-out instead of failing closed with `SCP-CTX-2095`. Mirrors the
    /// runtime `Supervisor::seed_peer_pseudonym` test helper.
    ///
    /// Gated behind `testing` so it never ships in production
    /// builds.
    ///
    /// # Errors
    ///
    /// Returns `ValueError` if `pseudonym` is not exactly 32 bytes, or
    /// `RuntimeError` if the underlying supervisor call fails.
    #[cfg(feature = "testing")]
    pub fn context_seed_peer_pseudonym(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        peer_did: &str,
        pseudonym: &[u8],
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);

        if pseudonym.len() != 32 {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "pseudonym must be exactly 32 bytes, got {}",
                pseudonym.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(pseudonym);

        let context_id = handle.context_id.clone();
        let peer_did_owned = peer_did.to_owned();
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();

        crate::actor_wait::block_on_released(py, async move {
            sup.seed_peer_pseudonym(
                &context_id,
                scp_did::DID::from(peer_did_owned.as_str()),
                arr,
            )
            .await
        })?
        .map_err(|e| typed_supervisor_failure("ContextManager seed_peer_pseudonym", &e))?;

        Ok(())
    }

    /// Leaves an SCP context.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context to leave.
    /// * `identity_did` -- The DID string of the identity leaving.
    ///
    /// # Errors
    ///
    /// Returns `ContextError` carrying `SCP-CTX-2015` when the supervisor reports
    /// the context in any state but active or no actor serves it,
    /// `SCP-CTX-2134` when the crash watchdog poisoned it, and `SCP-CTX-2135`
    /// when its actor crashed or is mid-respawn.
    #[pyo3(signature = (handle, identity_did))]
    pub fn context_leave(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(identity_did)?;
        require_active_context(py, bi, &handle.context_id, "leave", codes::CTX_2015)?;

        // Delegate leave to the shared ContextManager for membership tracking.
        {
            let context_id = handle.context_id.clone();
            let member_did = scp_did::DID(identity_did.to_owned());
            let sup = crate::runtime::supervisor(bi)
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let sup = sup.clone();

            crate::actor_wait::block_on_released(py, async {
                // Self-removal: caller_did == member_did.
                sup.leave_context(&context_id, &member_did, &member_did)
                    .await
            })?
            .map_err(|e| typed_supervisor_failure("ContextManager leave_context", &e))?;

            // Bridge: drain events (MemberLeft) from ContextManager's receive
            // buffer and deliver BEFORE closing the channel (#332).
            drain_and_deliver(py, bi, &context_id);
        }

        // Close the receive channel so any active PyMessageReceiver raises
        // StopAsyncIteration (SCP-216 AC6).
        let _ = crate::runtime::close_receive_channel(bi, &handle.context_id);

        Ok(())
    }

    /// Closes an SCP context.
    ///
    /// Transitions the context from "active" to "closed". In the full runtime,
    /// this initiates the cooperative closing window (member notification,
    /// summary generation, key destruction).
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context to close.
    /// * `identity_did` -- The DID of the identity initiating the close. Must
    ///   hold the `ContextClose` capability (typically the context creator or
    ///   an admin).
    ///
    /// When no actor serves the context, or the supervisor reports it
    /// `closed`, `expired` or `tombstoned`, the call skips the supervisor
    /// dispatch.
    ///
    /// # Errors
    ///
    /// For the supervisor read this call takes before deciding whether to
    /// dispatch, it releases nothing and returns:
    /// - `ContextError` with code `SCP-CTX-2017` naming the state if the read
    ///   reports the context `creating`, `closing` or `migrating_out`, and
    ///   with code `SCP-CTX-2134` (`ContextPoisoned`) if it reports `poisoned`;
    /// - `ContextError` for the read's error, among them code `SCP-CTX-2135`
    ///   (`ActorCrashed`) for the causes `Supervisor::read_context_state_checked`
    ///   documents.
    ///
    /// If the `CloseContext` dispatch fails, it releases nothing and returns
    /// the dispatch's `ContextError` converted through `ScpPyError::from`, or
    /// `ContextError` with code `SCP-CTX-2000` when the actor's reply is
    /// dropped.
    ///
    /// After the dispatch succeeds or is skipped, it returns `ContextError`
    /// with code `SCP-CTX-2017` and releases nothing if the supervisor read
    /// this call takes next reports the context `active`.
    ///
    /// Returns the bridge's supervisor-resolution error unchanged when the
    /// bridge is suspended or has no `ContextManager` attached.
    /// Returns `ContextError` if the caller lacks the `ContextClose` capability.
    #[pyo3(signature = (handle, identity_did))]
    pub fn context_close(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(identity_did)?;
        // Read the supervisor, not the handle's cached string. The bridge
        // resolves its supervisor once, and both state reads and the dispatch
        // use that one supervisor.
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(bi)?);
        let live = crate::runtime::read_live_context_state_on(
            py,
            std::sync::Arc::clone(&sup),
            &handle.context_id,
        )?;
        close_context_on(py, bi, handle, identity_did, &sup, live.as_ref())
    }

    /// Sends a message to an SCP context.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context to send to.
    /// * `identity_did` -- The DID of the sender.
    /// * `payload` -- The message payload (bytes or str).
    ///
    /// # Errors
    ///
    /// Returns `ContextError` carrying `SCP-CTX-2019` when the supervisor reports
    /// the context in any state but active or no actor serves it,
    /// `SCP-CTX-2134` when the crash watchdog poisoned it, and `SCP-CTX-2135`
    /// when its actor crashed or is mid-respawn.
    /// Returns `TypeError` if the payload is not bytes or str.
    #[pyo3(signature = (handle, identity_did, payload, spending_ucan_jwt=None))]
    pub fn context_send(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        payload: &Bound<'_, PyAny>,
        spending_ucan_jwt: Option<&str>,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(identity_did)?;
        require_active_context(py, bi, &handle.context_id, "send to", codes::CTX_2019)?;

        // Extract payload bytes: must be bytes or str.
        let payload_bytes: Vec<u8> = if payload.is_instance_of::<pyo3::types::PyBytes>() {
            payload.extract::<Vec<u8>>()?
        } else if payload.is_instance_of::<pyo3::types::PyString>() {
            let s: String = payload.extract()?;
            s.into_bytes()
        } else {
            return Err(PyTypeError::new_err("payload must be bytes or str"));
        };

        // Parse optional spending UCAN JWT into a UcanToken for AND-composition.
        let spending_ucan = spending_ucan_jwt
            .map(|jwt| {
                scp_core::crypto::ucan::validate::parse_ucan(jwt)
                    .map_err(|e| PyRuntimeError::new_err(format!("invalid spending UCAN: {e}")))
            })
            .transpose()?;

        // Delegate message sending to the shared ContextManager. The ContextManager
        // validates Active state, checks write capabilities, assigns sequence numbers,
        // encrypts via the crypto provider, and sends via the transport provider.
        let context_id = handle.context_id.clone();
        let identity_did_owned = identity_did.to_owned();

        // ADR-039 Enforcement-Stack Layer 2: consult the per-instance
        // persona-source seam to choose the send persona (default `#active`;
        // a future determiner — RFC #2242 — overrides it), then resolve BOTH
        // the VM stamp and the matching key handle from that one persona so the
        // stamped persona and the signing key cannot diverge. Fail-closed on a
        // `#agent` request with no agent key. Passing no signer would cause the
        // encrypted send path to fail with "signing key required".
        let persona = (bi.core.persona_source())();
        let resolved_signer = resolve_message_signer(py, bi, &identity_did_owned, persona)?;

        // Delegate to ContextManager for message delivery through the transport.
        let context_id_for_drain = context_id.clone();
        {
            let sender_did = scp_did::DID(identity_did_owned);
            let sup = crate::runtime::supervisor(bi)
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
            let sup = sup.clone();

            crate::actor_wait::block_on_released(py, async {
                sup.send_message(
                    &context_id,
                    &sender_did,
                    &payload_bytes,
                    // The `MessageSigner` is derived from the same persona that
                    // selected the key handle (see `resolve_message_signer`), so
                    // the persona stamped on the wire and the key that signs are
                    // one source of truth (ADR-039).
                    resolved_signer.message_signer(),
                    None,
                    spending_ucan.as_ref(),
                )
                .await
            })?
            .map_err(|e| typed_supervisor_failure("ContextManager send_message", &e))?;
        }

        // Bridge: drain events from ContextManager's receive buffer and deliver
        // them to the FFI bridge's mpsc channel so that py_context_receive yields
        // them to Python consumers. This is the producer half of #332.
        drain_and_deliver(py, bi, &context_id_for_drain);

        Ok(())
    }

    /// Returns an async iterator of incoming messages for a context.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context to receive messages from.
    ///
    /// # Returns
    ///
    /// A [`PyMessageReceiver`] implementing Python's async iterator protocol.
    /// Iterate with `async for msg in receiver:`.
    ///
    /// # Errors
    ///
    /// Returns `ContextError` carrying `SCP-CTX-2021` when the supervisor reports
    /// the context in any state but active or no actor serves it,
    /// `SCP-CTX-2134` when the crash watchdog poisoned it, and `SCP-CTX-2135`
    /// when its actor crashed or is mid-respawn.
    #[pyo3(signature = (handle,))]
    pub fn context_receive(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<PyMessageReceiver> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        require_active_context(py, bi, &handle.context_id, "receive from", codes::CTX_2021)?;

        let (tx, rx) = mpsc::channel::<PyMessage>(crate::runtime::RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        let context_id = handle.context_id.clone();
        crate::runtime::with_ffi_state(bi, &context_id, |st| {
            st.message_tx = Some(tx);
            st.message_rx = Some(Arc::clone(&rx_arc));
            Ok(())
        })
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;

        Ok(PyMessageReceiver::from_shared_rx(bi, rx_arc))
    }

    /// Rejects direct economic policy mutation — use governance flow instead
    /// (§19.3, #728).
    ///
    /// Economic policy changes MUST go through the governance proposal flow
    /// (`SetEconomicPolicy` action), which §19.3 records in one Commit and
    /// executes in a later one, so every member holds the proposed policy
    /// before it takes effect. Direct setters bypass these controls.
    ///
    /// # Errors
    ///
    /// Always returns `PermissionError` directing the caller to use governance.
    #[pyo3(signature = (handle, policy_json))]
    pub fn set_economic_policy(
        &self,
        handle: &mut PyContextHandle,
        policy_json: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let _ = policy_json;
        Err(pyo3::exceptions::PyPermissionError::new_err(
            "economic policy changes must go through governance \
             (propose SetEconomicPolicy action). Direct mutation is \
             not permitted — see spec §19.3",
        ))
    }

    /// Returns the economic policy for a context as a JSON string, or `None`.
    ///
    /// # Errors
    ///
    /// Returns `PyErr` if the context handle is not valid, including when the
    /// handle was minted by a different `SCP` bridge instance
    /// ([`scp_ffi_common::error_codes::PERM_3030`]).
    #[pyo3(signature = (handle,))]
    pub fn get_economic_policy(&self, handle: &PyContextHandle) -> PyResult<Option<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        Ok(handle.params.economic_policy.clone())
    }

    /// Exports a context's full state as serialized `MessagePack` bytes.
    ///
    /// The returned bytes are a `StoredValue<ContextExport>` envelope per §17.5,
    /// suitable for backup, migration, or transfer to another node.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The context to export.
    ///
    /// # Returns
    ///
    /// Serialized bytes of the context export.
    ///
    /// # Errors
    ///
    /// - `RuntimeError` if the context does not exist or export fails.
    #[pyo3(signature = (context_id,))]
    pub fn context_export(&self, py: Python<'_>, context_id: &str) -> PyResult<Vec<u8>> {
        let bi = &*self.inner;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let ctx_id = context_id.to_owned();

        // The exporter MUST be the context creator: the importer enforces
        // `exporter_did == role_state.creator_did` (§23.16.8 step 2), so the
        // bridge resolves the authoritative creator DID from the context's
        // role state — never a nondeterministic membership-map iteration.
        let exporter_did =
            crate::actor_wait::block_on_released(py, async { sup.get_role_state(&ctx_id).await })?
                .map(|role_state| scp_did::DID::from(role_state.creator_did))
                .ok_or_else(|| {
                    PyRuntimeError::new_err(format!(
                        "context export failed: context '{ctx_id}' not found"
                    ))
                })?;

        // The creator's `#active` signer signs the §23.16.8 snapshot digest
        // through custody inside the exporting actor's turn, bounded by
        // `SIGN_TIMEOUT` (ADR-049 Decision 7a). No key leaves custody, so a
        // sign-only keychain or HSM custody exports too (ADR-006).
        let signer = resolve_signer(py, bi, &exporter_did.0)?;
        let export = crate::actor_wait::block_on_released(
            py,
            sup.export_context(&ctx_id, exporter_did, &signer),
        )?
        .map_err(|e| typed_supervisor_failure("context export", &e))?;

        scp_core::context::export_import::serialize_export(&export)
            .map_err(|e| PyRuntimeError::new_err(format!("export serialization failed: {e}")))
    }

    /// Imports a context from serialized `MessagePack` bytes.
    ///
    /// The bytes must be a `StoredValue<ContextExport>` envelope per §17.5,
    /// as produced by `py_context_export`.
    ///
    /// # Arguments
    ///
    /// * `data` -- Serialized context export bytes.
    /// * `importer_did` -- DID of the LOCAL member re-homing the context (the
    ///   caller's own identity), distinct from the snapshot creator. Used to
    ///   derive this member's own per-context pseudonym (§9.10.4). Must already
    ///   be a member of the imported snapshot, otherwise the import is rejected
    ///   with `SCP-CTX-2092`.
    ///
    /// # Returns
    ///
    /// The context ID string of the imported context.
    ///
    /// # Errors
    ///
    /// - `RuntimeError` if deserialization, validation, or import fails.
    /// - `ValueError` if the data is malformed.
    #[pyo3(signature = (data, importer_did))]
    pub fn context_import(
        &self,
        py: Python<'_>,
        data: &[u8],
        importer_did: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        let export = scp_core::context::export_import::deserialize_export(data).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("invalid export data: {e}"))
        })?;

        let context_id = export.snapshot.context_id.clone();

        // Resolve the verification-method key for the snapshot's `creator_did`
        // (§23.16.8 step 1, ADR-050) — NOT the unauthenticated envelope
        // `exporter_did`. The runtime separately asserts
        // `exporter_did == creator_did` (§23.16.8 step 2). Fail-closed: if no
        // key resolves, the import is rejected — never imported unverified.
        let creator_did = export.snapshot.role_state.creator_did.clone();
        validate::validate_did(&creator_did)?;
        // §9.10.4: the importer DID is DISTINCT from the snapshot creator —
        // it identifies the local member re-homing the context and is used to
        // derive this member's own per-context pseudonym. Validate it up front,
        // before any state mutation.
        validate::validate_did(importer_did)?;
        let verifying_key = resolve_creator_verifying_key(py, bi, &creator_did)?;

        // Verify-before-init: validate the snapshot signature, signer binding,
        // version gate, and Merkle chain BEFORE touching the bridge's
        // ContextManager. `init_context_manager` seeds the MLS provider's
        // credential identity from `creator_did`, and that OnceLock is
        // first-call-wins. Seeding it from an unverified snapshot would let an
        // attacker-crafted `creator_did` set the provider identity on a fresh
        // bridge whose first operation is an import. Running the full
        // verification here means the identity is only seeded from a
        // cryptographically authenticated `creator_did`. `import_context`
        // re-runs the same validation (authoritative path); the duplicate work
        // is acceptable to keep the security ordering correct.
        scp_core::context::export_import::validate_export_for_import(&export, &verifying_key)
            .map_err(crate::error::ScpPyError::from)?;

        // §9.10.4 misuse-resistance: the importer MUST be a member of the now-
        // verified snapshot, else its derived pseudonym routes to an ID no peer
        // expects and the member is silently unaddressable. Reject loudly
        // (SCP-CTX-2092). The creator is a member, so a creator re-homing its
        // own context passes.
        scp_core::context::export_import::ensure_importer_is_member(&export.snapshot, importer_did)
            .map_err(crate::error::ScpPyError::from)?;

        // Ensure the ContextManager is initialized — context_import is a valid
        // first operation (e.g. a device receiving exported context data).
        // init_context_manager is idempotent (CoreFields::set_context_manager
        // uses OnceLock internally — first call wins). Seeding from the
        // now-verified `creator_did` is safe per the verify-before-init step
        // above.
        #[cfg(test)]
        crate::runtime::init_context_manager_for_test(bi)?;
        #[cfg(not(test))]
        crate::runtime::init_context_manager(bi, &creator_did)?;

        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();

        // §9.10.4: derive the importer's OWN per-context pseudonym before the
        // runtime import. See `derive_member_pseudonym` for the hard-error /
        // no-fallback rationale. DISTINCT from `creator_did` — this is the
        // local member re-homing the context, not the snapshot creator.
        let local_pseudonym: [u8; 32] = derive_member_pseudonym(py, bi, importer_did, &context_id)?;

        // §9.10.4: capture the imported context's params + mode before `export`
        // is moved into the import call, so the post-import pseudonym
        // announcement can build a temporary handle without re-reading state.
        let imported_core_params = export.snapshot.current_params();
        let imported_is_broadcast = matches!(
            imported_core_params.mode,
            scp_core::context::params::ContextMode::Broadcast
        );
        // Resolve the importer's signer for the post-import announcement
        // (best-effort — a missing key just skips the announcement, which peers
        // recover on the importer's next explicit announcement).
        let announce_signing_key = resolve_signer(py, bi, importer_did).ok();
        let context_id_for_announce = context_id.clone();

        let admitted_at = std::time::Instant::now();
        crate::actor_wait::block_on_released(py, async move {
            // Dispatch the import carrying BOTH the creator verifying key
            // (verify-before-init, §23.16.8) and the importer's derived
            // pseudonym (§9.10.4). `import_context` re-runs the authoritative
            // verification and routes the typed `ContextError` (SCP-CTX-2091/
            // 2092/2093/2094, §9.10.4 codes) through the canonical converter so
            // it reaches Python as a `ScpContextError` carrying `.code`.
            sup.import_context(export, &verifying_key, Some(local_pseudonym))
                .await
                .map_err(|e| PyErr::from(crate::error::ScpPyError::from(e)))?;
            crate::runtime::clear_release_mark_set_by(bi, &context_id_for_announce, admitted_at);

            // §9.10.4: emit a PseudonymAnnouncement so existing members learn
            // this importer's per-context routing ID. Encrypted contexts only —
            // broadcast contexts use the shared `broadcast_routing_id` and carry
            // no pseudonym registry. Without this announcement peers' registries
            // stay stale and app-data fan-out would miss the importer entirely.
            if !imported_is_broadcast && let Some(sk) = announce_signing_key {
                use scp_core::context::actor::commands::{
                    MessagingCommand, SendPseudonymAnnouncementPayload,
                };
                let sender_did = scp_did::DID(importer_did.to_owned());
                let ann_ctx_id = context_id_for_announce.clone();
                let (atx, arx) = tokio::sync::oneshot::channel();
                let ann_cmd = MessagingCommand::SendPseudonymAnnouncement {
                    payload: Box::new(SendPseudonymAnnouncementPayload {
                        context_id: ann_ctx_id.clone(),
                        sender_did,
                        signer: sk,
                    }),
                    reply: atx,
                };
                if sup.dispatch_command(&ann_ctx_id, ann_cmd).await.is_ok() {
                    let _ = arx.await;
                }
            }
            Ok::<(), PyErr>(())
        })??;

        Ok(context_id)
    }

    /// Executes a previously-approved governance proposal by id.
    ///
    /// The runtime resolves the authoritative proposal from the context
    /// actor's own quorum-validated governance engine using `proposal_id_hex`;
    /// the bridge never supplies a proposal, action, or status. A caller
    /// therefore cannot fabricate an approved proposal or substitute an
    /// action — execution applies exactly the tracked, quorum-approved action.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `proposal_id_hex` -- Hex-encoded 32-byte id of the approved proposal.
    ///
    /// # Returns
    ///
    /// A string describing the governance action result (e.g., `"MemberAdded"`).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context manager is not initialized, the
    /// proposal id is malformed or not tracked/approved, or execution fails.
    // FFI orchestration: validate + dispatch + map; grew at the origin/main actor merge
    #[allow(clippy::too_many_lines)]
    #[pyo3(signature = (handle, proposal_id_hex))]
    pub fn governance_execute(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        proposal_id_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let handle_state = handle.state.clone();
        let proposal_id = parse_proposal_id(proposal_id_hex)?;

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{
                ExecuteGovernanceActionPayload, GovernanceCommand,
            };

            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::ExecuteGovernanceAction {
                payload: Box::new(ExecuteGovernanceActionPayload {
                    context_id: context_id.clone(),
                    proposal_id,
                }),
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_governance_command", &e)
            })?;
            let result = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!("governance execute shim reply dropped: {e}"))
                })?
                .map_err(|e| typed_supervisor_failure("governance execution", &e))?;

            let result_str =
                scp_ffi_common::governance_result::governance_action_result_name(&result);

            // Sync FFI handle state for migration transitions (§5.11A).
            // The core ContextManager has already transitioned; keep the
            // FFI-side string in lockstep.
            match result_str {
                "MigrationProposed" => {
                    if let Ok(mut s) = handle_state.lock() {
                        "migrating_out".clone_into(&mut s);
                    }
                }
                "MigrationCancelled" => {
                    if let Ok(mut s) = handle_state.lock() {
                        "active".clone_into(&mut s);
                    }
                }
                "ContextTombstoned" => {
                    if let Ok(mut s) = handle_state.lock() {
                        "tombstoned".clone_into(&mut s);
                    }
                }
                _ => {}
            }

            Ok(result_str.to_owned())
        })?
    }

    /// Tombstones a migrated context after its grace period has expired (§5.11A.5).
    ///
    /// Transitions the context from `MigratingOut` to `Tombstoned`, emits
    /// the tombstone event, and cleans up timers/broadcast state. The
    /// application layer calls this when it detects the grace period has elapsed.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle (must be in `MigratingOut` state).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not migrating or the grace
    /// period has not expired.
    #[pyo3(signature = (handle,))]
    pub fn tombstone_migrated_context(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let handle_state = handle.state.clone();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::GovernanceCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::TombstoneMigratedContext {
                context_id,
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_governance_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("tombstone shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("tombstone_migrated_context", &e))?;

            // Sync FFI handle state to "tombstoned" (§5.11A.5).
            if let Ok(mut s) = handle_state.lock() {
                "tombstoned".clone_into(&mut s);
            }

            Ok(())
        })?
    }

    /// Returns the migration state for a context, if any (§5.11A).
    ///
    /// Returns a JSON string with the migration state fields, or `None` if
    /// the context is not migrating.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    ///
    /// # Returns
    ///
    /// `Optional[str]` -- JSON string with `{ "destination_context_id": str,
    /// "reason": str, "grace_period_end": int, "auto_invite": bool,
    /// "proposal_id": hex }`, or `None`.
    #[pyo3(signature = (handle,))]
    pub fn migration_state(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Option<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::GovernanceCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::MigrationState {
                context_id,
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_governance_command", &e)
            })?;
            let state = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!("migration_state shim reply dropped: {e}"))
                })?
                .map_err(|e| typed_supervisor_failure("migration_state", &e))?;
            match state {
                Some(ms) => {
                    let json = serde_json::json!({
                        "destination_context_id": ms.destination_context_id,
                        "reason": ms.reason,
                        "grace_period_end": ms.grace_period_end,
                        "auto_invite": ms.auto_invite,
                        "proposal_id": hex::encode(ms.proposal_id),
                    });
                    Ok(Some(json.to_string()))
                }
                None => Ok(None),
            }
        })?
    }

    /// Proposes a governance action for voting.
    ///
    /// Delegates to `ContextManager::propose_governance_action_checked`,
    /// which validates the proposer's `GovernancePropose` capability before
    /// submitting the proposal to the governance engine.
    ///
    /// For `SingleAdmin` contexts, the proposal is auto-approved and executed
    /// immediately. For multi-admin models (Threshold, Majority, Unanimity),
    /// the proposal enters `Pending` status and must accumulate votes.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `identity_did` -- DID of the proposer.
    /// * `action_json` -- A JSON-serialized `GovernanceAction` other than a
    ///   `CreateChildContext`, which
    ///   `scp_ffi_common::proposal_input::parse_proposal_input` reads. A child
    ///   is proposed only through `governance_propose_child` and
    ///   `governance_co_propose_child` (`.docs/standards/sdk-common.md`
    ///   §Child context proposals).
    ///
    /// # Returns
    ///
    /// JSON string with `{ "proposal_id": hex, "status": string,
    /// "execution_result": string | null }`.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` with `SCP-CTX-2040` for an input it refuses,
    /// a top-level `CreateChildContext` included, and the supervisor's typed
    /// error when the proposal fails.
    #[pyo3(signature = (handle, identity_did, action_json))]
    pub fn governance_propose(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        action_json: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        // One parse for every bridge: an action other than a child, whose
        // user-authored strings it checks; a `CreateChildContext` is
        // `SCP-CTX-2040`, because only the two child calls propose one.
        let input = scp_ffi_common::proposal_input::parse_proposal_input(action_json)
            .map_err(|e| propose_input_refused(&e))?;
        let outcome = propose_governance_action(py, bi, handle, identity_did, input)?;
        Ok(
            scp_ffi_common::governance_result::governance_propose_response(
                &outcome.proposal.proposal_id,
                &outcome.status,
                outcome.execution_result.as_ref(),
                outcome.proposal.child_params(),
            ),
        )
    }

    /// Proposes a child context (spec 05 §5.13.3,
    /// `.docs/standards/sdk-common.md` §Child context proposals).
    ///
    /// # Arguments
    ///
    /// * `handle` -- The parent context's handle.
    /// * `identity_did` -- DID of the proposer.
    /// * `proposal` -- A dict of exactly the keys `params` (a dict
    ///   `context_create` accepts, lowered as `context_create` lowers it, for
    ///   `creator`, which draws the child's `context_metadata_key`),
    ///   `creator`, `operator_threshold` (1 to the number of operators; the
    ///   operators number 1 to 16, and `leaf_operator` is one of them),
    ///   `operators` (a list of dicts of exactly `operator` and `role`, in any
    ///   order), `leaf_operator`, and `parents` (a list of context
    ///   identifiers). Identifiers are in their 56-byte text form.
    ///
    /// # Returns
    ///
    /// JSON string with `{ "proposal_id", "status", "execution_result",
    /// "child_params", "match_hash" }`; `child_params` is the lowercase
    /// hexadecimal of the bytes, which hold the child's key, to hand to each
    /// other parent's `governance_co_propose_child`.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` with `SCP-CTX-2040` for a missing, unknown or
    /// mistyped key and an identifier not in its text form, `SCP-CTX-2048`
    /// for operators the core refuses, and the error `context_create` raises
    /// for `params` it refuses; the supervisor's typed error when the
    /// proposal fails.
    #[pyo3(signature = (handle, identity_did, proposal))]
    pub fn governance_propose_child(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        proposal: &Bound<'_, PyDict>,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let input = child_proposal_from_py_dict(proposal)?;
        let outcome = propose_governance_action(py, bi, handle, identity_did, input)?;
        Ok(
            scp_ffi_common::governance_result::governance_propose_response(
                &outcome.proposal.proposal_id,
                &outcome.status,
                outcome.execution_result.as_ref(),
                outcome.proposal.child_params(),
            ),
        )
    }

    /// Proposes, as a co-parent, the child another parent's proposer handed
    /// this one (spec 05 §5.13.3 step 1).
    ///
    /// # Arguments
    ///
    /// * `handle` -- This parent context's handle.
    /// * `identity_did` -- DID of the proposer.
    /// * `child_params_hex` -- The `child_params` of that proposer's
    ///   response, unchanged.
    ///
    /// # Returns
    ///
    /// The same JSON as `governance_propose_child`, whose `match_hash`
    /// equals the first proposer's.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` with `SCP-CTX-2040` for text that is not
    /// lowercase hexadecimal and `SCP-CTX-2048` for bytes §5.9.1 check 3
    /// refuses; the supervisor's typed error when the proposal fails.
    #[pyo3(signature = (handle, identity_did, child_params_hex))]
    pub fn governance_co_propose_child(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        child_params_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let input = scp_ffi_common::proposal_input::co_parent_proposal_input(child_params_hex)
            .map_err(|e| propose_input_refused(&e))?;
        let outcome = propose_governance_action(py, bi, handle, identity_did, input)?;
        Ok(
            scp_ffi_common::governance_result::governance_propose_response(
                &outcome.proposal.proposal_id,
                &outcome.status,
                outcome.execution_result.as_ref(),
                outcome.proposal.child_params(),
            ),
        )
    }

    /// Casts an approval vote on a pending governance proposal.
    ///
    /// Dispatches `GovernanceCommand::ApproveGovernanceProposal`. The voter
    /// needs `GovernanceVote`, except on an `ExtendTtl` or `PromoteContext`,
    /// which any current member approves (spec 05 §5.9.1 check 4). If the
    /// vote completes the approval the action needs, the action executes.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `identity_did` -- DID of the voter.
    /// * `proposal_id_hex` -- Hex-encoded 32-byte proposal ID.
    ///
    /// # Returns
    ///
    /// JSON string with `{ "status": string }` (Pending, Approved, Rejected,
    /// etc.).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2042) if the vote fails.
    #[pyo3(signature = (handle, identity_did, proposal_id_hex))]
    pub fn governance_approve(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        proposal_id_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let signer = resolve_signer(py, bi, identity_did)?;
        let voter_did = scp_did::DID(identity_did.to_owned());
        let proposal_id = parse_proposal_id(proposal_id_hex)?;

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{GovernanceCommand, VoteOnProposalPayload};

            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::ApproveGovernanceProposal {
                payload: Box::new(VoteOnProposalPayload {
                    context_id: context_id.clone(),
                    proposal_id,
                    voter_did,
                    signer,
                }),
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("SCP-CTX-2042: supervisor dispatch_governance_command", &e)
            })?;
            let status = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2042: governance approve shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2042: governance approval", &e))?;

            Ok(scp_ffi_common::governance_result::proposal_status_response(
                &status,
            ))
        })?
    }

    /// Casts a rejection vote on a pending governance proposal.
    ///
    /// Dispatches `GovernanceCommand::RejectGovernanceProposal`. The voter
    /// needs `GovernanceVote`, except on an `ExtendTtl` or `PromoteContext`,
    /// which any current member may reject (spec 05 §5.9.1 check 4); one
    /// rejection ends either of those two (§5.10.1 step 6).
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `identity_did` -- DID of the voter.
    /// * `proposal_id_hex` -- Hex-encoded 32-byte proposal ID.
    ///
    /// # Returns
    ///
    /// JSON string with `{ "status": string }`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2043) if the vote fails.
    #[pyo3(signature = (handle, identity_did, proposal_id_hex))]
    pub fn governance_reject(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        proposal_id_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let signer = resolve_signer(py, bi, identity_did)?;
        let voter_did = scp_did::DID(identity_did.to_owned());
        let proposal_id = parse_proposal_id(proposal_id_hex)?;

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{GovernanceCommand, VoteOnProposalPayload};

            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::RejectGovernanceProposal {
                payload: Box::new(VoteOnProposalPayload {
                    context_id: context_id.clone(),
                    proposal_id,
                    voter_did,
                    signer,
                }),
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("SCP-CTX-2043: supervisor dispatch_governance_command", &e)
            })?;
            let status = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2043: governance reject shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2043: governance rejection", &e))?;

            Ok(scp_ffi_common::governance_result::proposal_status_response(
                &status,
            ))
        })?
    }

    /// Withdraws a previously cast vote on a pending governance proposal.
    ///
    /// Delegates to `ContextManager::withdraw_governance_vote`. No signing
    /// key is required -- withdrawal is the voter's privileged operation on
    /// their own vote.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `identity_did` -- DID of the voter.
    /// * `proposal_id_hex` -- Hex-encoded 32-byte proposal ID.
    ///
    /// # Returns
    ///
    /// JSON string with `{ "status": string }`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2044) if the withdrawal fails.
    #[pyo3(signature = (handle, identity_did, proposal_id_hex))]
    pub fn governance_withdraw(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        identity_did: &str,
        proposal_id_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let voter_did = scp_did::DID(identity_did.to_owned());
        let proposal_id = parse_proposal_id(proposal_id_hex)?;

        crate::actor_wait::block_on_released(py, async move {
            let status = sup
                .withdraw_governance_vote(&context_id, &proposal_id, &voter_did)
                .await
                .map_err(|e| {
                    typed_supervisor_failure("SCP-CTX-2044: governance vote withdrawal", &e)
                })?;

            Ok(scp_ffi_common::governance_result::proposal_status_response(
                &status,
            ))
        })?
    }

    /// Retrieves a single governance proposal by hex-encoded ID.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2045) if the proposal is not found.
    #[pyo3(signature = (handle, proposal_id_hex))]
    pub fn governance_get_proposal(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        proposal_id_hex: String,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let context_id = handle.context_id.clone();
        let proposal_id = parse_proposal_id(&proposal_id_hex)?;

        let sup = crate::runtime::supervisor(bi)
            .map_err(|e| PyRuntimeError::new_err(format!("SCP-CTX-2040: {e}")))?;

        crate::actor_wait::block_on_released(py, async move {
            let proposal = sup
                .get_proposal(&context_id, &proposal_id)
                .await
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2045: get proposal", &e))?;

            serde_json::to_string(&proposal).map_err(|e| {
                PyRuntimeError::new_err(format!("SCP-CTX-2045: serialization failed: {e}"))
            })
        })?
    }

    /// Lists all governance proposals for a context.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2046) if listing fails.
    #[pyo3(signature = (handle,))]
    pub fn governance_list_proposals(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let context_id = handle.context_id.clone();

        let sup = crate::runtime::supervisor(bi)
            .map_err(|e| PyRuntimeError::new_err(format!("SCP-CTX-2040: {e}")))?;

        crate::actor_wait::block_on_released(py, async move {
            let proposals = sup
                .list_proposals(&context_id)
                .await
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2046: list proposals", &e))?;

            serde_json::to_string(&proposals).map_err(|e| {
                PyRuntimeError::new_err(format!("SCP-CTX-2046: serialization failed: {e}"))
            })
        })?
    }

    /// Finalizes the cooperative close flow for a context in `Closing` state.
    ///
    /// Delegates to `ContextManager::finalize_close`, which transitions
    /// the context from `Closing` to `Closed`, destroys keys per memory scope,
    /// and records a `ContextClosed` event.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle (must be in `Closing` state).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2061) if the context is not in
    /// `Closing` state or finalization fails.
    #[pyo3(signature = (handle,))]
    pub fn finalize_close(&self, py: Python<'_>, handle: &PyContextHandle) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{TtlCloseCommand, TtlContextPayload};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = TtlCloseCommand::FinalizeClose {
                payload: Box::new(TtlContextPayload { context_id }),
                reply: tx,
            };
            sup.dispatch_ttl_close_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("SCP-CTX-2061: supervisor dispatch_ttl_close_command", &e)
            })?;
            rx.await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2061: finalize_close shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2061: finalize_close", &e))
        })??;

        // Update FFI handle state to reflect close.
        let mut state = handle
            .state
            .lock()
            .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
        "closed".clone_into(&mut state);

        Ok(())
    }

    /// Creates a governance checkpoint for a context (ADR-031 §9).
    ///
    /// Delegates to `ContextManager::create_governance_checkpoint`.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `checkpoint_seq` -- Sequence number in the event log.
    /// * `merkle_root_hex` -- Hex-encoded 32-byte Merkle root.
    /// * `event_count` -- Number of events included.
    /// * `last_event_hash_hex` -- Hex-encoded 32-byte hash of the last event.
    /// * `state_snapshot_hash_hex` -- Hex-encoded 32-byte state snapshot hash.
    /// * `creator_did` -- DID of the checkpoint creator.
    /// * `creator_signature_hex` -- Hex-encoded Ed25519 signature (64 bytes).
    ///
    /// # Returns
    ///
    /// JSON string with the full `ContextCheckpoint` object.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2062) if checkpoint creation fails.
    #[pyo3(signature = (handle, checkpoint_seq, merkle_root_hex, event_count, last_event_hash_hex, state_snapshot_hash_hex, creator_did, creator_signature_hex))]
    #[allow(clippy::too_many_arguments)]
    pub fn create_governance_checkpoint(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        checkpoint_seq: u64,
        merkle_root_hex: &str,
        event_count: u64,
        last_event_hash_hex: &str,
        state_snapshot_hash_hex: &str,
        creator_did: &str,
        creator_signature_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();

        let merkle_root = parse_hex_32(merkle_root_hex, "merkle_root")?;
        let last_event_hash = parse_hex_32(last_event_hash_hex, "last_event_hash")?;
        let state_snapshot_hash = parse_hex_32(state_snapshot_hash_hex, "state_snapshot_hash")?;
        let creator_signature = hex::decode(creator_signature_hex).map_err(|e| {
            PyValueError::new_err(format!("SCP-CTX-2062: invalid creator_signature hex: {e}"))
        })?;
        let did = scp_did::DID(creator_did.to_owned());

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{
                CreateGovernanceCheckpointPayload, TrustRecoveryCommand,
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = TrustRecoveryCommand::CreateGovernanceCheckpoint {
                payload: Box::new(CreateGovernanceCheckpointPayload {
                    context_id,
                    checkpoint_seq,
                    merkle_root,
                    event_count,
                    last_event_hash,
                    state_snapshot_hash,
                    creator_did: did,
                    creator_signature,
                }),
                reply: tx,
            };
            sup.dispatch_trust_recovery_command(cmd)
                .await
                .map_err(|e| {
                    typed_supervisor_failure(
                        "SCP-CTX-2062: supervisor dispatch_trust_recovery_command",
                        &e,
                    )
                })?;
            let checkpoint = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2062: create_governance_checkpoint shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| {
                    typed_supervisor_failure("SCP-CTX-2062: create_governance_checkpoint", &e)
                })?;

            serde_json::to_string(&checkpoint).map_err(|e| {
                PyRuntimeError::new_err(format!("SCP-CTX-2062: serialization failed: {e}"))
            })
        })?
    }

    /// Adds a cosignature to an existing governance checkpoint (ADR-031 §9).
    ///
    /// Delegates to `ContextManager::add_checkpoint_cosignature`.
    ///
    /// # Arguments
    ///
    /// * `handle` -- The context handle.
    /// * `checkpoint_json` -- JSON-serialized `ContextCheckpoint`.
    /// * `signer_did` -- DID of the cosigner.
    /// * `signature_hex` -- Hex-encoded Ed25519 signature (64 bytes).
    ///
    /// # Returns
    ///
    /// JSON string with `{ "attestation_status": string, "checkpoint": object }`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2063) if cosignature validation fails.
    #[pyo3(signature = (handle, checkpoint_json, signer_did, signature_hex))]
    pub fn add_checkpoint_cosignature(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        checkpoint_json: &str,
        signer_did: &str,
        signature_hex: &str,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();

        let checkpoint: scp_core::context::governance::ContextCheckpoint =
            serde_json::from_str(checkpoint_json).map_err(|e| {
                PyValueError::new_err(format!("SCP-CTX-2063: invalid checkpoint JSON: {e}"))
            })?;

        let signature = hex::decode(signature_hex).map_err(|e| {
            PyValueError::new_err(format!("SCP-CTX-2063: invalid signature hex: {e}"))
        })?;

        let cosignature = scp_core::context::governance::CosignedCheckpoint {
            signer_did: scp_did::DID(signer_did.to_owned()),
            signature,
        };

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::TrustRecoveryCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = TrustRecoveryCommand::AddCheckpointCosignature {
                context_id,
                checkpoint: Box::new(checkpoint),
                cosignature: Box::new(cosignature),
                reply: tx,
            };
            sup.dispatch_trust_recovery_command(cmd)
                .await
                .map_err(|e| {
                    typed_supervisor_failure(
                        "SCP-CTX-2063: supervisor dispatch_trust_recovery_command",
                        &e,
                    )
                })?;
            let (updated_checkpoint, status) = rx
                .await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2063: add_checkpoint_cosignature shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| {
                    typed_supervisor_failure("SCP-CTX-2063: add_checkpoint_cosignature", &e)
                })?;

            scp_ffi_common::governance_result::checkpoint_cosignature_response(
                &updated_checkpoint,
                &status,
            )
            .map_err(|e| {
                PyRuntimeError::new_err(format!(
                    "SCP-CTX-2063: add_checkpoint_cosignature failed to encode checkpoint: {e}"
                ))
            })
        })?
    }

    /// Restores a single persisted context from storage.
    ///
    /// Delegates to `Supervisor::restore_context`. The context must
    /// have been previously persisted and must not already be registered.
    ///
    /// # Arguments
    ///
    /// * `context_id` -- The context ID to restore.
    ///
    /// # Errors
    ///
    /// Returns the typed SDK error with its code for a failure that has a
    /// dedicated code (`scp_ffi_common::context_error_class::has_dedicated_code`:
    /// `SCP-CTX-2138` when the Supervisor refused the restore because shutdown
    /// began, a custody failure's custody code, `SCP-CTX-2137` when nothing is
    /// persisted to restore, ...), and `RuntimeError` naming SCP-CTX-2064 for
    /// every other failure.
    #[pyo3(signature = (context_id,))]
    pub fn restore_context(&self, py: Python<'_>, context_id: &str) -> PyResult<()> {
        let bi = &*self.inner;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id_owned = context_id.to_owned();

        let admitted_at = std::time::Instant::now();
        crate::actor_wait::block_on_released(py, async move {
            // Route through the ADR-049 lifecycle dispatch surface. The
            // restore loads the persisted snapshot and runs under its params.
            use scp_core::context::actor::commands::{LifecycleCommand, RestoreContextPayload};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = LifecycleCommand::RestoreContext {
                payload: Box::new(RestoreContextPayload {
                    context_id: context_id_owned,
                }),
                reply: tx,
            };
            sup.dispatch_lifecycle_command(cmd)
                .await
                .map_err(|e| restore_context_failure("supervisor dispatch_lifecycle_command", e))?;
            rx.await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!(
                        "SCP-CTX-2064: restore_context shim reply dropped: {e}"
                    ))
                })?
                .map_err(|e| restore_context_failure("restore_context", e))
        })??;
        crate::runtime::clear_release_mark_set_by(bi, context_id, admitted_at);
        Ok(())
    }

    /// Restores all persisted contexts from storage.
    ///
    /// Delegates to `Supervisor::restore_on_startup` (ADR-049), which
    /// first restores contexts and then replays any crash-orphaned saga journal
    /// entries in the §17.16.4-required restore-then-replay order. Only contexts
    /// in `Active` state are restored; contexts in `Closing`/`Closed`/`Expired`
    /// states are skipped.
    ///
    /// # Returns
    ///
    /// JSON array of restored context ID strings.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` (SCP-CTX-2065) if restoration fails (e.g., no
    /// persistence provider configured).
    #[pyo3(signature = ())]
    pub fn restore_all_contexts(&self, py: Python<'_>) -> PyResult<String> {
        let bi = &*self.inner;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();

        let admitted_at = std::time::Instant::now();
        crate::actor_wait::block_on_released(py, async move {
            let restored = sup
                .restore_on_startup()
                .await
                .map_err(|e| typed_supervisor_failure("SCP-CTX-2065: restore_all_contexts", &e))?;
            for context_id in &restored {
                crate::runtime::clear_release_mark_set_by(bi, context_id, admitted_at);
            }

            serde_json::to_string(&restored).map_err(|e| {
                PyRuntimeError::new_err(format!("SCP-CTX-2065: serialization failed: {e}"))
            })
        })?
    }

    /// Subscribes a DID to a broadcast context.
    ///
    /// For open broadcast contexts, any DID can subscribe. For gated contexts,
    /// a valid `messages:read` UCAN issued to `subscriber_did` by the context
    /// admin/creator MUST be supplied as `messages_read_ucan_jwt` (spec §5.14.4);
    /// the full UCAN validation pipeline runs on it in the actor (spec §07:70).
    /// Omitting it for a gated context is rejected with `PermissionDenied`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not active, not a broadcast
    /// context, if `messages_read_ucan_jwt` is malformed, or if subscription
    /// fails.
    #[pyo3(signature = (handle, subscriber_did, messages_read_ucan_jwt=None))]
    pub fn broadcast_subscribe(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        subscriber_did: &str,
        messages_read_ucan_jwt: Option<&str>,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(subscriber_did)?;
        // Parse the optional gated-admission `messages:read` UCAN JWT into a
        // UcanToken; the actor runs the full validation pipeline on it.
        let ucan_token = messages_read_ucan_jwt
            .map(|jwt| {
                validate::validate_ucan_token(jwt)?;
                scp_core::crypto::ucan::validate::parse_ucan(jwt).map_err(|e| {
                    PyRuntimeError::new_err(format!("invalid messages:read UCAN: {e}"))
                })
            })
            .transpose()?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let did: scp_did::DID = subscriber_did.to_owned().into();
        let timestamp = scp_clock::Clock::now_secs(&scp_clock::SystemClock);

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{BroadcastCommand, SubscribeBroadcastPayload};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::SubscribeBroadcast {
                payload: Box::new(SubscribeBroadcastPayload {
                    context_id,
                    subscriber_did: did,
                    ucan: ucan_token,
                    timestamp,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("broadcast subscribe", &e))?;
            Ok(())
        })?
    }

    /// Unsubscribes a DID from a broadcast context.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not active or not broadcast.
    #[pyo3(signature = (handle, subscriber_did, rotate_keys=false))]
    pub fn broadcast_unsubscribe(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        subscriber_did: &str,
        rotate_keys: bool,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(subscriber_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let did: scp_did::DID = subscriber_did.to_owned().into();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{
                BroadcastCommand, UnsubscribeBroadcastPayload,
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::UnsubscribeBroadcast {
                payload: Box::new(UnsubscribeBroadcastPayload {
                    context_id,
                    subscriber_did: did,
                    rotate_keys,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("broadcast unsubscribe", &e))?;
            Ok(())
        })?
    }

    /// Publishes a message to a broadcast context.
    ///
    /// The payload is encrypted with the author's broadcast key. The author's
    /// identity must have been previously created via `py_identity_create` so
    /// that the key custody provider and signing key handle are available.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not active, not broadcast,
    /// the sender is not an author, or the identity is not registered.
    #[pyo3(signature = (handle, author_did, payload))]
    pub fn broadcast_publish(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        author_did: &str,
        payload: Vec<u8>,
    ) -> PyResult<()> {
        use scp_core::context::actor::commands::{BroadcastCommand, PublishBroadcastPayload};
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(author_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let author_did_owned = author_did.to_owned();

        // The publish signs inside the actor turn through the author's
        // `#active` signer (ADR-049 Decision 7a).
        let signer = resolve_signer(py, bi, &author_did_owned)?;
        let did: scp_did::DID = author_did_owned.into();

        crate::actor_wait::block_on_released(py, async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::PublishBroadcast {
                payload: Box::new(PublishBroadcastPayload {
                    context_id,
                    author_did: did,
                    payload,
                    signer,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd)
                .await
                .map_err(crate::error::ScpPyError::from)?;
            rx.await
                .map_err(|e| crate::error::ScpPyError::context(format!("shim reply dropped: {e}")))?
                .map_err(crate::error::ScpPyError::from)?;
            Ok(())
        })
        .and_then(std::convert::identity)
        .map_err(PyErr::from)
    }

    /// Publishes a single asset to a broadcast context as structured content (SCP-290).
    ///
    /// Constructs a `BroadcastContent` from the asset entry fields, computes an
    /// `ETag` from the body, serializes with the magic prefix, and publishes via
    /// `ContextManager::publish_broadcast_content`.
    ///
    /// Returns a dict with `blob_id` (hex-encoded SHA-256 of the serialized
    /// envelope) and `etag` (hex-encoded SHA-256 of the body).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not active, not broadcast,
    /// the sender is not an author, or the asset fields are invalid.
    // FFI orchestration: validate + dispatch + map; grew at the origin/main actor merge
    #[allow(clippy::too_many_lines)]
    #[pyo3(signature = (handle, author_did, path, content_type, body, deploy_id = None))]
    pub fn broadcast_publish_asset(
        slf: PyRef<'_, Self>,
        handle: &PyContextHandle,
        author_did: &str,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
        deploy_id: Option<&str>,
    ) -> PyResult<HashMap<String, String>> {
        use scp_core::context::actor::commands::{
            BroadcastCommand, PublishBroadcastContentPayload,
        };
        // `slf` carries the GIL token, which keeps the method at seven
        // parameters.
        let py = slf.py();
        let bi = &*slf.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(author_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let author_did_owned = author_did.to_owned();
        let path_owned = path.to_owned();
        let content_type_owned = content_type.to_owned();
        // Auto-generate deploy_id when None, matching batch behavior.
        let deploy_id_owned = Some(deploy_id.map_or_else(
            || {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(context_id.as_bytes());
                hasher.update(author_did_owned.as_bytes());
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                hasher.update(ts.to_le_bytes());
                hex::encode(&Sha256::digest(hasher.finalize())[..16])
            },
            str::to_owned,
        ));

        // The publish signs inside the actor turn through the author's
        // `#active` signer (ADR-049 Decision 7a).
        let signer = resolve_signer(py, bi, &author_did_owned)?;
        let did: scp_did::DID = author_did_owned.into();

        // Validate and construct BroadcastContent.
        let content_path = scp_core::context::ContentPath::new(path_owned)
            .map_err(|e| crate::error::ScpPyError::context(format!("invalid path: {e}")))?;
        let mime_type = scp_core::context::MimeType::new(content_type_owned)
            .map_err(|e| crate::error::ScpPyError::context(format!("invalid content_type: {e}")))?;
        if let Some(ref did_str) = deploy_id_owned {
            scp_core::context::validate_deploy_id(did_str).map_err(|e| {
                crate::error::ScpPyError::context(format!("invalid deploy_id: {e}"))
            })?;
        }

        let etag = scp_core::context::compute_etag(&body);
        let content = scp_core::context::BroadcastContent {
            version: scp_core::context::BROADCAST_CONTENT_VERSION,
            metadata: scp_core::context::ContentMetadata {
                path: Some(content_path),
                content_type: Some(mime_type),
                deploy_id: deploy_id_owned.clone(),
                etag: Some(etag.clone()),
                immutable: false,
            },
            body,
        };

        crate::actor_wait::block_on_released(py, async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::PublishBroadcastContent {
                payload: Box::new(PublishBroadcastContentPayload {
                    context_id,
                    author_did: did,
                    content,
                    signer,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd)
                .await
                .map_err(crate::error::ScpPyError::from)?;
            let envelope = rx
                .await
                .map_err(|e| crate::error::ScpPyError::context(format!("shim reply dropped: {e}")))?
                .map_err(crate::error::ScpPyError::from)?;

            // Compute blob_id as SHA-256 of the serialized envelope.
            let envelope_bytes = rmp_serde::to_vec_named(&envelope).map_err(|e| {
                crate::error::ScpPyError::context(format!(
                    "failed to serialize envelope for blob_id: {e}"
                ))
            })?;
            let blob_id = {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(&envelope_bytes))
            };

            let mut result = HashMap::new();
            result.insert("blob_id".to_owned(), blob_id);
            result.insert("etag".to_owned(), etag);
            if let Some(ref did) = deploy_id_owned {
                result.insert("deploy_id".to_owned(), did.clone());
            }
            Ok(result)
        })
        .and_then(std::convert::identity)
        .map_err(PyErr::from)
    }

    /// Publishes multiple assets to a broadcast context as structured content (SCP-290).
    ///
    /// Each asset is an `(path, content_type, body)` tuple. All assets are published
    /// with the same `deploy_id` (generated if not provided).
    ///
    /// Returns a dict with `results` (list of dicts, each with `blob_id`, `etag`,
    /// `deploy_id`) and `deploy_id` (shared deploy ID for the batch).
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if any asset fails validation or publish.
    // FFI orchestration: validate + dispatch + map; grew at the origin/main actor merge
    #[allow(clippy::too_many_lines)]
    #[pyo3(signature = (handle, author_did, assets, deploy_id = None))]
    pub fn broadcast_publish_assets(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        author_did: &str,
        assets: Vec<(String, String, Vec<u8>)>,
        deploy_id: Option<&str>,
    ) -> PyResult<PyObject> {
        use scp_core::context::actor::commands::{
            BroadcastCommand, PublishBroadcastContentPayload,
        };
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        const MAX_BATCH_ASSETS: usize = 10_000;
        if assets.len() > MAX_BATCH_ASSETS {
            return Err(PyRuntimeError::new_err(format!(
                "batch too large: {} assets (max {MAX_BATCH_ASSETS})",
                assets.len()
            )));
        }

        validate::validate_did(author_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let author_did_owned = author_did.to_owned();

        // Generate deploy_id if not provided.
        let deploy_id_owned = deploy_id.map_or_else(
            || {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(context_id.as_bytes());
                hasher.update(author_did_owned.as_bytes());
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                hasher.update(ts.to_le_bytes());
                hex::encode(&Sha256::digest(hasher.finalize())[..16])
            },
            str::to_owned,
        );

        if let Err(e) = scp_core::context::validate_deploy_id(&deploy_id_owned) {
            return Err(PyRuntimeError::new_err(format!("invalid deploy_id: {e}")));
        }

        // The publish signs inside the actor turn through the author's
        // `#active` signer (ADR-049 Decision 7a).
        let signer = resolve_signer(py, bi, &author_did_owned)?;
        let did: scp_did::DID = author_did_owned.into();
        let deploy_id_batch = deploy_id_owned.clone();

        crate::actor_wait::block_on_released(py, async move {
            let mut results = Vec::with_capacity(assets.len());
            for (path, content_type, body) in assets {
                let content_path = scp_core::context::ContentPath::new(path)
                    .map_err(|e| crate::error::ScpPyError::context(format!("invalid path: {e}")))?;
                let mime_type = scp_core::context::MimeType::new(content_type).map_err(|e| {
                    crate::error::ScpPyError::context(format!("invalid content_type: {e}"))
                })?;

                let etag = scp_core::context::compute_etag(&body);
                let content = scp_core::context::BroadcastContent {
                    version: scp_core::context::BROADCAST_CONTENT_VERSION,
                    metadata: scp_core::context::ContentMetadata {
                        path: Some(content_path),
                        content_type: Some(mime_type),
                        deploy_id: Some(deploy_id_owned.clone()),
                        etag: Some(etag.clone()),
                        immutable: false,
                    },
                    body,
                };

                let (tx, rx) = tokio::sync::oneshot::channel();
                let cmd = BroadcastCommand::PublishBroadcastContent {
                    payload: Box::new(PublishBroadcastContentPayload {
                        context_id: context_id.clone(),
                        author_did: did.clone(),
                        content,
                        signer: signer.clone(),
                    }),
                    reply: tx,
                };
                sup.dispatch_broadcast_command(cmd)
                    .await
                    .map_err(crate::error::ScpPyError::from)?;
                let envelope = rx
                    .await
                    .map_err(|e| {
                        crate::error::ScpPyError::context(format!("shim reply dropped: {e}"))
                    })?
                    .map_err(crate::error::ScpPyError::from)?;

                let envelope_bytes = rmp_serde::to_vec_named(&envelope).map_err(|e| {
                    crate::error::ScpPyError::context(format!(
                        "failed to serialize envelope for blob_id: {e}"
                    ))
                })?;
                let blob_id = {
                    use sha2::{Digest, Sha256};
                    hex::encode(Sha256::digest(&envelope_bytes))
                };

                let mut result = HashMap::new();
                result.insert("blob_id".to_owned(), blob_id);
                result.insert("etag".to_owned(), etag);
                result.insert("deploy_id".to_owned(), deploy_id_owned.clone());
                results.push(result);
            }
            Ok(results)
        })
        .and_then(std::convert::identity)
        .and_then(|results| {
            // Return {"results": [...], "deploy_id": "..."} matching
            // NAPI/UniFFI. Built after the wait, with the GIL held.
            build_batch_publish_dict(results, &deploy_id_batch)
        })
        .map_err(PyErr::from)
    }

    /// Blocks a subscriber's read access in a broadcast context.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the operation fails.
    #[pyo3(signature = (handle, subscriber_did, blocker_did))]
    pub fn broadcast_block_subscriber(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        subscriber_did: &str,
        blocker_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(subscriber_did)?;
        validate::validate_did(blocker_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let subscriber: scp_did::DID = subscriber_did.to_owned().into();
        let blocker: scp_did::DID = blocker_did.to_owned().into();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{BroadcastBlockPayload, BroadcastCommand};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::BlockBroadcastSubscriber {
                payload: Box::new(BroadcastBlockPayload {
                    context_id,
                    author_did: blocker,
                    subscriber_did: subscriber,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("broadcast block", &e))?;
            Ok(())
        })?
    }

    /// Unblocks a previously blocked subscriber in a broadcast context (§9.16.8).
    ///
    /// Forward-only: the unblocked subscriber can request the current key on
    /// next pull but cannot decrypt content from the block period.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the operation fails.
    #[pyo3(signature = (handle, subscriber_did, unblocker_did))]
    pub fn broadcast_unblock_subscriber(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        subscriber_did: &str,
        unblocker_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(subscriber_did)?;
        validate::validate_did(unblocker_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let subscriber: scp_did::DID = subscriber_did.to_owned().into();
        let unblocker: scp_did::DID = unblocker_did.to_owned().into();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{BroadcastBlockPayload, BroadcastCommand};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::UnblockBroadcastSubscriber {
                payload: Box::new(BroadcastBlockPayload {
                    context_id,
                    author_did: unblocker,
                    subscriber_did: subscriber,
                }),
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("broadcast unblock", &e))?;
            Ok(())
        })?
    }

    /// Handles a broadcast key request from a subscriber, sealing the author's
    /// current broadcast key to the requester's `wrapping_pubkey`, a 65-byte
    /// uncompressed DHKEM(P-256) point (HPKE Base mode, §5.14.2, §9.5). The raw broadcast key never crosses the FFI
    /// boundary — only the sealed material is returned.
    ///
    /// # Returns
    ///
    /// `Some(json)` on grant, where `json` is a serialized
    /// [`SealedBroadcastKey`](scp_core::context::broadcast::SealedBroadcastKey)
    /// (the subscriber opens it via [`Self::broadcast_open_key`]). `None` on
    /// deny — per §5.14.8 the author returns no key material to a denied
    /// (blocked, unregistered, or unauthorized) requester.
    ///
    /// # Errors
    ///
    /// Returns `ValidationError` with `SCP-VALID-7007` if `wrapping_pubkey` is
    /// not a 65-byte uncompressed P-256 point, or `RuntimeError` if the
    /// operation fails.
    #[pyo3(signature = (handle, author_did, requester_did, wrapping_pubkey))]
    pub fn broadcast_handle_key_request(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        author_did: &str,
        requester_did: &str,
        wrapping_pubkey: &[u8],
    ) -> PyResult<Option<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(author_did)?;
        validate::validate_did(requester_did)?;
        let wrapping =
            scp_ffi_common::broadcast::parse_wrapping_pubkey(wrapping_pubkey).map_err(|e| {
                crate::error::ScpPyError::ValidationError {
                    message: e.to_string(),
                    code: e.error_code().to_owned(),
                }
            })?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        let context_id_for_seal = context_id.clone();
        let author_did_owned = author_did.to_owned();
        let author: scp_did::DID = author_did.to_owned().into();
        let requester: scp_did::DID = requester_did.to_owned().into();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::BroadcastCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::HandleBroadcastKeyRequest {
                context_id,
                author_did: author,
                requester_did: requester,
                wrapping_pubkey: wrapping,
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            let decision = rx
                .await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("broadcast key request handling", &e))?;
            // Grant→sealed-JSON / Deny→None via the shared helper (per-SDK error
            // mapping kept here; only the value-shape logic is shared).
            scp_ffi_common::broadcast::seal_decision_to_json(
                decision,
                &author_did_owned,
                &context_id_for_seal,
            )
            .map_err(|e| PyRuntimeError::new_err(format!("serialize sealed broadcast key: {e}")))
        })?
    }

    /// Opens an HPKE-sealed broadcast key (§5.14.2) using a software-held
    /// 32-byte DHKEM(P-256) wrapping scalar, returning the raw 32-byte AES-256
    /// broadcast key.
    ///
    /// Pure crypto — no handle, no `self` state. The `sealed_json` is the
    /// JSON produced by [`Self::broadcast_handle_key_request`] on grant.
    ///
    /// # Errors
    ///
    /// Returns `ValidationError` with `SCP-VALID-7002` if `sealed_json` is
    /// malformed or `SCP-VALID-7007` if `wrapping_secret` is not 32 bytes, or
    /// `ContextError` with `SCP-CTX-2023` if the HPKE open fails.
    #[staticmethod]
    #[pyo3(signature = (sealed_json, wrapping_secret))]
    pub fn broadcast_open_key(sealed_json: &str, wrapping_secret: &[u8]) -> PyResult<Vec<u8>> {
        use scp_ffi_common::broadcast::OpenSealedKeyError;
        scp_ffi_common::broadcast::open_sealed_broadcast_key(sealed_json, wrapping_secret).map_err(
            |e| {
                // Malformed JSON / wrong-length secret are caller-input
                // validation errors; a failed HPKE open is a context error. The
                // code comes from `error_code`, which every bridge shares.
                let message = e.to_string();
                let code = e.error_code().to_owned();
                PyErr::from(match e {
                    OpenSealedKeyError::InvalidJson { .. }
                    | OpenSealedKeyError::InvalidSecretLength { .. } => {
                        crate::error::ScpPyError::ValidationError { message, code }
                    }
                    OpenSealedKeyError::OpenFailed { .. } => {
                        crate::error::ScpPyError::ContextError { message, code }
                    }
                })
            },
        )
    }

    /// Returns the number of broadcast subscribers for a context.
    ///
    /// Returns `None` if the context is not registered or not a broadcast context.
    #[pyo3(signature = (handle,))]
    pub fn broadcast_subscriber_count(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Option<u64>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id = handle.context_id.clone();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::BroadcastCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::BroadcastSubscriberCount {
                context_id,
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))
                .map(|opt| opt.map(|n| n as u64))
        })?
    }

    /// Returns `True` if the given DID is a broadcast subscriber.
    #[pyo3(signature = (handle, did))]
    pub fn broadcast_is_subscriber(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        did: &str,
    ) -> PyResult<bool> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id = handle.context_id.clone();
        let did_owned = did.to_owned();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::BroadcastCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::IsBroadcastSubscriber {
                context_id,
                did: did_owned,
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))
        })?
    }

    /// Returns the broadcast admission policy for a context.
    ///
    /// Returns the policy as a string: `"Open"` or `"Gated"`.
    /// Returns `None` if the context is not a broadcast context.
    #[pyo3(signature = (handle,))]
    pub fn broadcast_admission(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Option<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id = handle.context_id.clone();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::BroadcastCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = BroadcastCommand::BroadcastAdmission {
                context_id,
                reply: tx,
            };
            sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_broadcast_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))
                .map(|opt| {
                    opt.map(|a| scp_ffi_common::broadcast::broadcast_admission_name(a).to_owned())
                })
        })?
    }

    /// Returns the current member count for a context.
    ///
    /// Returns `None` if the context is not registered.
    #[pyo3(signature = (handle,))]
    pub fn context_member_count(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Option<u64>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let context_id = handle.context_id.clone();
        Ok(
            crate::actor_wait::block_on_released(py, sup.member_count(&context_id))?
                .map(|n| n as u64),
        )
    }

    /// Reconnects all of `identity_did`'s contexts after an offline
    /// period, running the ADR-029 six-phase reconnection protocol for
    /// each context flagged `needs_reconnect` (§23.11).
    ///
    /// The driver lives here at the FFI relay-client layer (ADR-029
    /// reconnection-driver addendum): it pulls relay-buffered messages via
    /// the `TransportManager` and reaches actor-owned reconnection state
    /// (MLS epoch, Commit/Welcome processing, checkpoint build/compare,
    /// MLS update) through the `Supervisor`. On success each context's
    /// `needs_reconnect` flag is cleared.
    ///
    /// `context_ids` is the set of contexts to consider; each is driven
    /// through the protocol only if the actor reports it `needs_reconnect`.
    /// Each context's offline tier is classified from its
    /// `last_relay_contact` in the instance's store.
    /// A context whose `last_relay_contact` is absent or cannot be read is
    /// reported `failed` with no tier and its own `failure_code`
    /// (`SCP-TRANS-5102` absent, `SCP-TRANS-5103` unreadable) and keeps
    /// `needs_reconnect` set; the other contexts reconnect.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if no relay is connected, the supervisor is
    /// not initialized, or the signing key cannot be resolved.
    #[pyo3(signature = (identity_did, context_ids))]
    pub fn context_reconnect(
        &self,
        py: Python<'_>,
        identity_did: &str,
        context_ids: Vec<String>,
    ) -> PyResult<PyReconnectReport> {
        let bi = &*self.inner;
        validate::validate_did(identity_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let transport = bi.core.get_transport_arc().ok().flatten().ok_or_else(|| {
            PyRuntimeError::new_err(
                "no relay connection — call transport_connect() before reconnecting",
            )
        })?;

        // Resolve the local member's custody-backed signer (used to sign the
        // Phase-3 consistency checkpoint); the private key stays in custody
        // (ADR-049 Decision 7a).
        let signer = resolve_signer(py, bi, identity_did)?;
        // ADR-029 §2: the reconnection reads and writes each context's
        // `last_relay_contact`, so a bridge without the supervisor's store fails closed.
        let relay_contacts = bi.core.relay_contact_store().ok_or_else(|| {
            crate::error::ScpPyError::ContextError {
                message: "no supervisor on this instance — the last relay \
                              contact cannot be read or recorded"
                    .to_owned(),
                code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
            }
        })?;

        let now = scp_clock::SystemClock.now_secs();

        let report = crate::actor_wait::block_on_released(
            py,
            scp_ffi_common::reconnect::reconnect_contexts_no_drain(
                scp_ffi_common::reconnect::ReconnectRequest {
                    transport: &transport,
                    supervisor: sup,
                    member_did: scp_did::DID(identity_did.to_owned()),
                    signer,
                    relay_contacts: relay_contacts.as_ref(),
                    context_ids,
                    now,
                    policy: scp_core::sync::SyncPolicy::default(),
                },
            ),
        )?;
        Ok(report.into())
    }

    /// Returns what the context committed of its genesis member `node_list`
    /// (spec 05 §5.12.3.5), the governance state's `node_list` in force, and
    /// `params_hash` (`.docs/standards/sdk-common.md` §A node list in the
    /// create params), read through
    /// [`read_context_node_lists`](scp_ffi_common::node_list::read_context_node_lists).
    ///
    /// # Errors
    ///
    /// The typed error of the `ContextError` the read returns: a context
    /// this instance does not serve is `ContextError::ContextNotRegistered`.
    #[pyo3(signature = (handle,))]
    pub fn context_node_list(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<PyContextNodeLists> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let context_id = handle.context_id.clone();
        let read = crate::actor_wait::block_on_released(
            py,
            scp_ffi_common::node_list::read_context_node_lists(sup, &context_id),
        )?
        .map_err(|e| PyErr::from(crate::error::ScpPyError::from(e)))?;
        Ok(read.into())
    }

    /// Returns `True` if the given DID is a member of the context.
    #[pyo3(signature = (handle, did))]
    pub fn context_is_member(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        did: &str,
    ) -> PyResult<bool> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let context_id = handle.context_id.clone();
        Ok(crate::actor_wait::block_on_released(
            py,
            sup.is_member(&context_id, did),
        )?)
    }

    /// Returns all member DIDs for a context.
    #[pyo3(signature = (handle,))]
    pub fn context_member_dids(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Vec<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let context_id = handle.context_id.clone();
        Ok(crate::actor_wait::block_on_released(
            py,
            sup.member_dids(&context_id),
        )?)
    }

    /// Returns a member's assigned role name (`RoleAssignment.role_name`, such
    /// as `"admin"`), matching what napi-rs and `UniFFI` return.
    ///
    /// Returns `None` if the member is not found or the context is not registered.
    #[pyo3(signature = (handle, did))]
    pub fn context_member_role(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
        did: &str,
    ) -> PyResult<Option<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        validate::validate_did(did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let context_id = handle.context_id.clone();
        Ok(
            crate::actor_wait::block_on_released(py, sup.member_role(&context_id, did))?
                .map(|r| r.role_name),
        )
    }

    /// Drains all pending events from the context's receive buffer.
    ///
    /// Returns one [`context_event_wire_string`](scp_ffi_common::context_event::context_event_wire_string)
    /// per event. Returns empty if the context is not registered.
    #[pyo3(signature = (handle,))]
    pub fn context_drain_events(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<Vec<String>> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();
        Ok(
            crate::actor_wait::block_on_released(py, sup.drain_events(&context_id))?
                .into_iter()
                .map(|e| scp_ffi_common::context_event::context_event_wire_string(&e))
                .collect(),
        )
    }

    /// Handles TTL expiry for a context.
    ///
    /// Transitions from `Active` to `Expired`, destroys keys per memory scope.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not active.
    #[pyo3(signature = (handle,))]
    pub fn context_handle_ttl_expiry(
        &self,
        py: Python<'_>,
        handle: &PyContextHandle,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        crate::pyscp_check_handle!(&bi.core, handle);
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = sup.clone();
        let context_id = handle.context_id.clone();

        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::{TtlCloseCommand, TtlContextPayload};
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = TtlCloseCommand::ExecuteTtlClose {
                payload: Box::new(TtlContextPayload { context_id }),
                reply: tx,
            };
            sup.dispatch_ttl_close_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("supervisor dispatch_ttl_close_command", &e)
            })?;
            rx.await
                .map_err(|e| PyRuntimeError::new_err(format!("shim reply dropped: {e}")))?
                .map_err(|e| typed_supervisor_failure("TTL expiry handling", &e))?;
            Ok::<(), PyErr>(())
        })??;

        // Update FFI handle state to reflect expiry.
        let mut state = handle
            .state
            .lock()
            .map_err(|_| PyRuntimeError::new_err("context state lock is poisoned"))?;
        "expired".clone_into(&mut state);

        Ok(())
    }

    /// Evaluates a context invitation through the sequential pipeline.
    ///
    /// Runs the 4-step evaluation pipeline from `scp-core`:
    /// 1. Template validation (rejects template spoofing).
    /// 2. Economic policy check (rejects insufficient spending capability).
    /// 3. Auto-accept evaluation (trust, TTL cap, rate limit).
    /// 4. Falls through to prompt-agent if no auto-accept matches.
    ///
    /// # Arguments
    ///
    /// * `params_json` -- JSON-serialized `ContextParams` from the invitation.
    /// * `inviter_did` -- DID string of the identity sending the invitation.
    /// * `identity_did` -- DID string of the local identity receiving the
    ///   invitation. Used to key the rate limit tracker.
    /// * `policy_json` -- Optional JSON-serialized `AutoAcceptPolicy`. If `None`,
    ///   the pipeline always falls through to prompt-agent.
    /// * `spending_json` -- Optional JSON-serialized `SpendingContext`. Required
    ///   when the context has an economic policy requiring payment.
    ///
    /// The `KnownDid` allowlist (the sole auto-accept trigger) travels inside the
    /// `policy_json`'s `TrustRequirement::KnownDid(dids)` variant; there is no
    /// separate trusted-DID parameter.
    ///
    /// # Returns
    ///
    /// `"auto_accept"` if the pipeline decided to auto-accept, `"prompt_agent"`
    /// if the agent should be prompted for a decision.
    ///
    /// # Errors
    ///
    /// Returns `ScpError` if:
    /// - JSON parsing fails for any input.
    /// - Template validation fails (template spoofing detected).
    /// - Economic policy checks fail (no spending UCAN, no compatible adapter,
    ///   insufficient balance).
    /// - DID validation fails.
    ///
    /// See `.docs/standards/sdk-common.md` "Invitation evaluation" and
    /// `.docs/specs/19-economic-governance.md` sections 19.3, 19.14.
    #[pyo3(
        name = "evaluate_invitation",
        signature = (params_json, inviter_did, identity_did, policy_json=None, spending_json=None)
    )]
    pub fn evaluate_invitation(
        &self,
        params_json: &str,
        inviter_did: &str,
        identity_did: &str,
        policy_json: Option<&str>,
        spending_json: Option<&str>,
    ) -> PyResult<String> {
        let bi = &*self.inner;
        use scp_core::context::invitation::{
            EvaluationDecision, SpendingContext, evaluate_invitation,
        };
        use scp_core::context::policy::AutoAcceptPolicy;

        validate::validate_did(inviter_did)?;
        validate::validate_did(identity_did)?;

        let params: scp_core::context::ContextParams =
            serde_json::from_str(params_json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "failed to parse context params JSON: {e}"
                ))
            })?;

        let policy: Option<AutoAcceptPolicy> = match policy_json {
            Some(json) => Some(serde_json::from_str(json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "failed to parse auto-accept policy JSON: {e}"
                ))
            })?),
            None => None,
        };

        let spending: Option<SpendingContext> = match spending_json {
            Some(json) => Some(serde_json::from_str(json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "failed to parse spending context JSON: {e}"
                ))
            })?),
            None => None,
        };

        let oracle = FfiBridgeTrustOracle;
        let inviter = scp_did::DID::from(inviter_did);

        // Route the rate-limit tracker through this instance's core
        // (PyScp method — #1549 Phase 4 PR 4). Pre-migration this called
        // the module-level `with_rate_limit_tracker` which fell back to
        // the default bridge; routing via `bi.core` keeps the tracker
        // state scoped to the caller's `PyScp`.
        let decision = bi.core.with_rate_limit_tracker(identity_did, |tracker| {
            evaluate_invitation(
                &params,
                &inviter,
                policy.as_ref(),
                spending.as_ref(),
                &oracle,
                tracker,
                &scp_clock::SystemClock,
            )
        });

        match decision {
            Ok(EvaluationDecision::AutoAccept) => Ok("auto_accept".to_owned()),
            Ok(EvaluationDecision::PromptAgent) => Ok("prompt_agent".to_owned()),
            Err(e) => Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                "[SCP-CTX-2060] invitation evaluation failed: {e}"
            ))),
        }
    }

    /// Generates and stores a per-member access key for explicit lifecycle
    /// management.
    ///
    /// Delegates to `ContextManager::generate_context_access_key`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not registered, the member
    /// is not found, or the caller lacks admin capability.
    #[pyo3(name = "access_key_generate", signature = (context_id, member_did, caller_did))]
    pub fn access_key_generate(
        &self,
        py: Python<'_>,
        context_id: &str,
        member_did: &str,
        caller_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_did(member_did)?;
        validate::validate_did(caller_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id_owned = context_id.to_owned();
        let member_did_owned = member_did.to_owned();
        let caller_did_owned = caller_did.to_owned();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::LifecycleCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = LifecycleCommand::GenerateContextAccessKey {
                context_id: context_id_owned,
                member_did: member_did_owned,
                caller_did: caller_did_owned,
                reply: tx,
            };
            sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("[SCP-CTX-2070] supervisor dispatch_lifecycle_command", &e)
            })?;
            rx.await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!("[SCP-CTX-2070] shim reply dropped: {e}"))
                })?
                .map_err(|e| typed_supervisor_failure("[SCP-CTX-2070] access key generation", &e))
        })?
    }

    /// Revokes (removes) a member's access key from the context's access key
    /// store.
    ///
    /// Delegates to `ContextManager::revoke_context_access_key`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not registered, no access
    /// key exists for the member, or the caller lacks admin capability.
    #[pyo3(name = "access_key_revoke", signature = (context_id, member_did, caller_did))]
    pub fn access_key_revoke(
        &self,
        py: Python<'_>,
        context_id: &str,
        member_did: &str,
        caller_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_did(member_did)?;
        validate::validate_did(caller_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id_owned = context_id.to_owned();
        let member_did_owned = member_did.to_owned();
        let caller_did_owned = caller_did.to_owned();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::LifecycleCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = LifecycleCommand::RevokeContextAccessKey {
                context_id: context_id_owned,
                member_did: member_did_owned,
                caller_did: caller_did_owned,
                reply: tx,
            };
            sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("[SCP-CTX-2071] supervisor dispatch_lifecycle_command", &e)
            })?;
            rx.await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!("[SCP-CTX-2071] shim reply dropped: {e}"))
                })?
                .map_err(|e| typed_supervisor_failure("[SCP-CTX-2071] access key revocation", &e))
        })?
    }

    /// Restores a member's access key by generating a new key at the next
    /// epoch.
    ///
    /// Delegates to `Supervisor::restore_context_access_key`.
    ///
    /// # Errors
    ///
    /// Returns `RuntimeError` if the context is not registered, the member
    /// is not found, or the caller lacks admin capability.
    #[pyo3(name = "access_key_restore", signature = (context_id, member_did, caller_did))]
    pub fn access_key_restore(
        &self,
        py: Python<'_>,
        context_id: &str,
        member_did: &str,
        caller_did: &str,
    ) -> PyResult<()> {
        let bi = &*self.inner;
        validate::validate_context_id(context_id)?;
        validate::validate_did(member_did)?;
        validate::validate_did(caller_did)?;
        let sup =
            crate::runtime::supervisor(bi).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let sup = Arc::clone(sup);
        let context_id_owned = context_id.to_owned();
        let member_did_owned = member_did.to_owned();
        let caller_did_owned = caller_did.to_owned();
        crate::actor_wait::block_on_released(py, async move {
            use scp_core::context::actor::commands::LifecycleCommand;
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = LifecycleCommand::RestoreContextAccessKey {
                context_id: context_id_owned,
                member_did: member_did_owned,
                caller_did: caller_did_owned,
                reply: tx,
            };
            sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
                typed_supervisor_failure("[SCP-CTX-2072] supervisor dispatch_lifecycle_command", &e)
            })?;
            rx.await
                .map_err(|e| {
                    PyRuntimeError::new_err(format!("[SCP-CTX-2072] shim reply dropped: {e}"))
                })?
                .map_err(|e| typed_supervisor_failure("[SCP-CTX-2072] access key restoration", &e))
        })?
    }
}

/// Registers all context bridge types and functions with the Python module.
///
/// Called from `lib.rs` during module initialization.
///
/// # Errors
///
/// Returns `PyErr` if any class or function registration fails.
pub fn register_context(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyContextHandle>()?;
    m.add_class::<PyContextParams>()?;
    m.add_class::<PyMessage>()?;
    m.add_class::<PyMessageReceiver>()?;
    // Invitation bundle + invite outcome (ADR-049 Phase 2J; FFI-02 Option A)
    m.add_class::<PySealedInvitation>()?;
    m.add_class::<PyInviteMemberOutcome>()?;
    // The node list a context committed.
    m.add_class::<PyNodeList>()?;
    m.add_class::<PyContextNodeLists>()?;
    // Reconnection report (ADR-029)
    m.add_class::<PyReconnectReport>()?;
    m.add_class::<PyContextReconnectResult>()?;
    // Governance (#369)
    // Governance proposal lifecycle (#621)
    // Ceiling modification, close, checkpoint, restore (#559)
    // Context migration (§5.11A, #580)
    // Broadcast (#369)
    // Membership (#369)
    // Events (#369)
    // TTL (#369)
    // App sandboxing (#595)
    m.add_function(wrap_pyfunction!(py_validate_capability_declaration, m)?)?;
    m.add_function(wrap_pyfunction!(py_check_scoped_capability, m)?)?;
    // Invitation evaluation (#614)
    // MetadataRecord and ContextTemplate inspection (#615)
    m.add_function(wrap_pyfunction!(py_metadata_record_to_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_metadata_record_from_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_template_get_params, m)?)?;
    m.add_function(wrap_pyfunction!(py_validate_against_template, m)?)?;
    m.add_function(wrap_pyfunction!(py_validate_context_params, m)?)?;
    // Access key operations (#1529)
    Ok(())
}

/// The Python exception for a refused `RestoreContext` at `stage`: an error
/// with a dedicated code raises its typed exception with that code
/// ([`typed_supervisor_error`]: `SCP-CTX-2138` when Supervisor shutdown began,
/// a custody failure's custody code, ...); every other failure raises the
/// `RuntimeError` naming SCP-CTX-2064.
pub(crate) fn restore_context_failure(stage: &str, e: scp_core::context::ContextError) -> PyErr {
    typed_supervisor_error(stage, &e).map_or_else(
        || PyRuntimeError::new_err(format!("SCP-CTX-2064: {stage} failed: {e}")),
        PyErr::from,
    )
}

/// Flattens a refused create to a [`scp_core::context::ContextError`]: a
/// wrapped error with a dedicated code stays itself
/// (`scp_ffi_common::context_error_class::coded_creation_failure`), and every
/// other failure becomes `CreationFailed`, which `context_create` raises as
/// its `RuntimeError`.
pub(crate) fn create_context_failure(
    e: scp_core::context::builder::ContextCreationError,
) -> scp_core::context::ContextError {
    scp_ffi_common::context_error_class::coded_creation_failure(e)
        .unwrap_or_else(|other| scp_core::context::ContextError::CreationFailed(other.to_string()))
}

// ---------------------------------------------------------------------------
// Tests (SCP-216)
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::runtime::RECEIVE_BUFFER_CAPACITY;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A create refused because Supervisor shutdown began stays typed and maps
    /// to SCP-CTX-2138; an unrelated create failure is flattened.
    #[test]
    fn create_context_failure_keeps_supervisor_shut_down_typed() {
        use scp_core::context::builder::ContextCreationError;
        let shut_down = create_context_failure(ContextCreationError::StateTransition(
            scp_core::context::ContextError::SupervisorShutDown("create".to_owned()),
        ));
        match crate::error::ScpPyError::from(shut_down) {
            crate::error::ScpPyError::ContextError { code, .. } => {
                assert_eq!(code, scp_ffi_common::error_codes::CTX_2138);
            }
            other => panic!("expected a context error, got {other:?}"),
        }
        let flattened = create_context_failure(ContextCreationError::TransportNotConnected);
        assert!(matches!(
            flattened,
            scp_core::context::ContextError::CreationFailed(_)
        ));
    }

    fn __bi() -> std::sync::Arc<crate::runtime::PyBridgeInstance> {
        std::sync::Arc::new(crate::runtime::PyBridgeInstance::new_py())
    }

    /// Test helper: build a [`PySealedInvitation`] from its four wire fields
    /// (the reshaped `context_join_from_welcome` input, replacing the old loose
    /// `params`/`welcome_bytes` args).
    fn __sealed(
        context_id: &str,
        creator_did: &str,
        enc: Vec<u8>,
        ciphertext: Vec<u8>,
    ) -> PySealedInvitation {
        PySealedInvitation {
            context_id: context_id.to_owned(),
            creator_did: creator_did.to_owned(),
            enc,
            ciphertext,
        }
    }

    /// §9.10.4: an ENCRYPTED `context_create` hard-fails pseudonym derivation.
    ///
    /// The encrypted create branch routes through `derive_member_pseudonym` with
    /// `?`, so a derivation failure (here: no retained key material for the
    /// creator DID — the identity is not in the bridge registry) propagates the
    /// canonical typed identity error (`SCP-IDENT-1054`), never a silent
    /// zero-pseudonym fallback that would leave the context unusable on the
    /// pseudonymous routing axis. Driving the helper directly exercises the
    /// exact seam the create/import/join paths share.
    #[test]
    fn encrypted_create_hard_fails_pseudonym_derivation_with_typed_code() {
        pyo3::Python::with_gil(|py| {
            let bi = __bi();
            let err =
                derive_member_pseudonym(py, &bi, "did:dht:z6MkNoSuchIdentity", "ctx-encrypted")
                    .expect_err("encrypted derivation without key material must hard-fail");
            assert_identity_code(err, codes::IDENT_1054);
        });
    }

    /// Asserts that `err` is an identity error carrying `code`; tests assert
    /// the typed code, never the message text.
    fn assert_identity_code(err: crate::error::ScpPyError, code: &str) {
        match err {
            crate::error::ScpPyError::IdentityError { code: got, .. } => assert_eq!(got, code),
            other => panic!("expected identity error {code}, got {other:?}"),
        }
    }

    /// Drives a custody call to completion with the GIL released, whether or
    /// not the calling thread holds it. A callback custody's host call takes
    /// the GIL on tokio's blocking pool, so a test thread that blocks on one
    /// while holding the GIL deadlocks against it.
    #[cfg(feature = "testing")]
    fn custody_wait<F>(fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        Python::with_gil(|py| crate::actor_wait::block_on_released(py, fut))
            .expect("the shared runtime drives the custody call")
    }

    /// Registers `did` with callback custody over the fake Python provider,
    /// its identity key freshly generated there. Returns the identity key id.
    #[cfg(feature = "testing")]
    fn register_fake_callback_identity(
        bi: &crate::runtime::PyBridgeInstance,
        did: &str,
        fault: Option<&str>,
    ) -> u64 {
        use scp_platform::KeyCustody as _;
        crate::init_runtime().expect("init the SCP tokio runtime");
        let custody = std::sync::Arc::new(crate::custody::FfiKeyCustody::Callback(
            crate::custody::test_fakes::fake_py_custody(fault),
        ));
        let identity_key = custody_wait(custody.generate_identity_keypair()).unwrap();
        crate::runtime::register_identity(
            bi,
            did,
            crate::runtime::IdentityEntry {
                identity: scp_identity::dht::ScpIdentity {
                    did: did.to_owned(),
                    identity_key,
                    active_signing_key: identity_key,
                    agent_signing_key: None,
                    pre_rotation_commitment: [0u8; 32],
                },
                custody,
                document: scp_did::DidDocument {
                    context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                    id: did.to_owned(),
                    verification_method: vec![],
                    authentication: vec![],
                    assertion_method: vec![],
                    also_known_as: vec![],
                    service: vec![],
                },
                identity_link_attestations: Vec::new(),
                pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
                pre_rotation_custody: std::sync::Arc::new(
                    scp_platform::testing::InMemoryPreRotationCustody::new(),
                ),
            },
        );
        identity_key.id()
    }

    /// The bridge helper returns the §9.10.4 routing id of the host's P-256
    /// point, `SHA-256("scp-pseudonym-routing-v1:" || point)`, not the point.
    #[cfg(feature = "testing")]
    #[test]
    fn member_pseudonym_is_the_routing_id_of_the_host_point() {
        pyo3::Python::with_gil(|py| {
            let bi = __bi();
            let did = "did:dht:z6MkPseudonymRoutingValue";
            let key_id = register_fake_callback_identity(&bi, did, None);
            let routing_id = derive_member_pseudonym(py, &bi, did, "ctx-routing").expect("derives");
            let point = crate::custody::test_fakes::fake_pseudonym_point(
                &crate::custody::test_fakes::fake_context_seed(key_id, b"ctx-routing", None),
            );
            assert_eq!(
                routing_id,
                scp_crypto::pseudonym::pseudonym_routing_id(
                    &scp_crypto::p256::P256PublicKey::from_sec1(&point).expect("valid point")
                )
            );
        });
    }

    /// A host still returning a 32-byte (Ed25519-era) pseudonym key fails with
    /// SCP-IDENT-1055, and for that reason: the point length.
    #[cfg(feature = "testing")]
    #[test]
    fn legacy_host_pseudonym_is_ident_1055_on_point_length() {
        pyo3::Python::with_gil(|py| {
            let bi = __bi();
            let did = "did:dht:z6MkPseudonymLegacyHost";
            register_fake_callback_identity(&bi, did, Some("legacy32"));
            match derive_member_pseudonym(py, &bi, did, "ctx")
                .expect_err("legacy host key rejected")
            {
                crate::error::ScpPyError::IdentityError { code, message } => {
                    assert_eq!(code, codes::IDENT_1055);
                    assert!(message.contains("got 32 bytes"), "{message}");
                }
                other => panic!("expected identity error IDENT_1055, got {other:?}"),
            }
        });
    }

    /// §9.10.4.A: a host that reports key-not-found (`SCP-CRYPTO-4006`) while
    /// deriving the creator's pseudonym fails the production `context_create`
    /// with `SCP-CRYPTO-4006`, not a pseudonym-derivation identity code.
    #[cfg(feature = "testing")]
    #[test]
    fn context_create_surfaces_host_key_not_found_as_crypto_4006() {
        use scp_platform::KeyCustody as _;
        crate::init_runtime().ok();
        let bi_arc = __bi();
        let did = "did:dht:z6MkPseudonymHostKeyNotFound";
        let key_id = register_fake_callback_identity(&bi_arc, did, None);
        let custody =
            crate::runtime::with_identity(&bi_arc, did, |entry| Ok(entry.custody.clone()))
                .expect("registered identity");
        custody_wait(custody.destroy_key(&scp_platform::KeyHandle::new(key_id)))
            .expect("host destroys the identity key");
        let scp = crate::scp::PyScp {
            inner: std::sync::Arc::clone(&bi_arc),
        };
        let err = Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("mode", "encrypted").unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            scp.context_create(py, did, &dict)
                .expect_err("derivation under a destroyed key must fail")
                .to_string()
        });
        assert!(
            err.contains("SCP-CRYPTO-4006"),
            "expected key-not-found SCP-CRYPTO-4006, got: {err}"
        );
    }

    /// A custody that no longer holds the exporter's `#active` key fails the
    /// export with `SCP-CRYPTO-4006`: the runtime carries the custody failure
    /// as a typed value, and the bridge maps its kind to the code. Reverting
    /// the runtime to a text error would report a context code instead.
    #[test]
    #[cfg(feature = "testing")]
    fn context_export_with_a_destroyed_signing_key_is_crypto_4006() {
        use scp_platform::KeyCustody as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let creator_identity = scp.identity_create(py, "in_memory", None).unwrap();
            let creator = creator_identity.did().to_owned();
            let ctx_id = format!("export-key-not-found-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(&bi, &ctx_id, &creator, &[]).unwrap();
            let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
            let rt = crate::runtime().unwrap();
            rt.block_on(sup.create_context(
                ctx_id.clone(),
                scp_core::context::ContextParams {
                    ceiling: vec![
                        scp_core::context::params::Capability::new("messages:read")
                            .expect("known capability"),
                    ],
                    ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                        creator.as_str(),
                    ))
                },
                scp_did::DID(creator.clone()),
                None,
                Vec::new(),
            ))
            .unwrap();
            let (custody, key) = crate::runtime::with_identity(&bi, &creator, |entry| {
                Ok((
                    Arc::clone(&entry.custody),
                    entry.identity.active_signing_key,
                ))
            })
            .expect("registered identity");
            rt.block_on(custody.destroy_key(&key))
                .expect("destroy_key should succeed");

            let err = scp
                .context_export(py, &ctx_id)
                .expect_err("export with a destroyed signing key must fail")
                .to_string();
            assert!(
                err.contains("SCP-CRYPTO-4006"),
                "expected key-not-found SCP-CRYPTO-4006, got: {err}"
            );
        });
    }

    /// A broadcast author whose `#active` key the custody no longer holds
    /// fails the publish with `SCP-CRYPTO-4006`: the supervisor carries the
    /// signing failure as `ContextError::Custody`, and the bridge maps its kind.
    #[test]
    #[cfg(feature = "testing")]
    fn broadcast_publish_with_a_destroyed_signing_key_is_crypto_4006() {
        use scp_platform::KeyCustody as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let creator_identity = scp.identity_create(py, "in_memory", None).unwrap();
            let creator = creator_identity.did().to_owned();
            let dict = PyDict::new(py);
            dict.set_item("mode", "broadcast").unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            // Broadcast contexts require MemoryScope::Full (spec §5.14).
            dict.set_item("memory_scope", "full").unwrap();
            let handle = scp
                .context_create(py, &creator, &dict)
                .expect("broadcast context_create should succeed");
            let (custody, key) = crate::runtime::with_identity(&bi, &creator, |entry| {
                Ok((
                    Arc::clone(&entry.custody),
                    entry.identity.active_signing_key,
                ))
            })
            .expect("registered identity");
            crate::runtime()
                .unwrap()
                .block_on(custody.destroy_key(&key))
                .expect("destroy_key should succeed");

            let err = scp
                .broadcast_publish(py, &handle, &creator, b"hi".to_vec())
                .expect_err("broadcast publish with a destroyed signing key must fail")
                .to_string();
            assert!(
                err.contains("SCP-CRYPTO-4006"),
                "expected key-not-found SCP-CRYPTO-4006, got: {err}"
            );
        });
    }

    /// Creates a broadcast context, then destroys its creator's `#active` key
    /// in custody. Returns the bridge, the creator DID and the context id.
    #[cfg(feature = "testing")]
    fn broadcast_context_with_destroyed_active_key(
        py: Python<'_>,
        scp: &crate::scp::PyScp,
    ) -> (Arc<crate::runtime::PyBridgeInstance>, String, String) {
        use scp_platform::KeyCustody as _;
        let bi = Arc::clone(&scp.inner);
        let creator = scp
            .identity_create(py, "in_memory", None)
            .unwrap()
            .did()
            .to_owned();
        let dict = PyDict::new(py);
        dict.set_item("mode", "broadcast").unwrap();
        dict.set_item("memory_scope", "full").unwrap();
        dict.set_item("ceiling", vec!["messages:write"]).unwrap();
        dict.set_item(
            "governance",
            crate::runtime::single_admin_governance_for_test(py),
        )
        .unwrap();
        crate::runtime::set_creation_members_for_test(&dict).unwrap();
        let handle = scp
            .context_create(py, &creator, &dict)
            .expect("broadcast context_create should succeed");
        let (custody, key) = crate::runtime::with_identity(&bi, &creator, |entry| {
            Ok((
                Arc::clone(&entry.custody),
                entry.identity.active_signing_key,
            ))
        })
        .expect("registered identity");
        crate::runtime()
            .unwrap()
            .block_on(custody.destroy_key(&key))
            .expect("destroy_key should succeed");
        (bi, creator, handle.context_id)
    }

    /// A context creator whose `#active` key custody no longer holds fails
    /// `ucan_mint` with `SCP-CRYPTO-4006`: the runtime carries the signing
    /// failure as `UcanError::Custody`, and the bridge maps its kind.
    #[test]
    #[cfg(feature = "testing")]
    fn ucan_mint_with_a_destroyed_signing_key_is_crypto_4006() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let (_bi, _creator, context_id) = broadcast_context_with_destroyed_active_key(py, &scp);
            let err = scp
                .ucan_mint(
                    py,
                    &context_id,
                    "did:dht:z6MkMember",
                    vec!["messages:write".to_owned()],
                    None,
                    None,
                )
                .expect_err("a mint under a destroyed signing key must fail")
                .to_string();
            assert!(
                err.contains("SCP-CRYPTO-4006"),
                "expected key-not-found SCP-CRYPTO-4006, got: {err}"
            );
        });
    }

    /// An identity whose `#active` key custody no longer holds fails
    /// `event_log_checkpoint` with `SCP-CRYPTO-4006`: building the `#active`
    /// signer finds the key gone, and the bridge maps the custody's kind.
    #[test]
    #[cfg(feature = "testing")]
    fn event_log_checkpoint_with_a_destroyed_signing_key_is_crypto_4006() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let (_bi, creator, context_id) = broadcast_context_with_destroyed_active_key(py, &scp);
            let err = scp
                .event_log_checkpoint(py, &context_id, &creator, 0)
                .expect_err("a checkpoint under a destroyed signing key must fail")
                .to_string();
            assert!(
                err.contains("SCP-CRYPTO-4006"),
                "expected key-not-found SCP-CRYPTO-4006, got: {err}"
            );
        });
    }

    /// Builds an active `PyContextHandle` for the given mode, driving the real
    /// `PyContextParams` parse so the handle carries an authoritative
    /// `ContextMode` (the same axis `context_join` branches on at the mode
    /// gate). Used by the encrypted-join hard-fail coverage below.
    ///
    /// It also creates the context in the supervisor with the same parsed
    /// params, mode included, because `context_join` gates on the state that
    /// context's supervisor actor reports and a handle no actor backs never
    /// reaches the mode gate.
    fn active_handle_for_mode(
        bi: &crate::runtime::PyBridgeInstance,
        creator_did: &str,
        mode: &str,
    ) -> PyContextHandle {
        let params = Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("mode", mode).unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            // A broadcast context supports only the `full` memory scope, so the
            // supervisor refuses to create one with the `ephemeral` default.
            if mode == "broadcast" {
                dict.set_item("memory_scope", "full").unwrap();
            }
            PyContextParams::from_py_dict(&dict).unwrap()
        });
        let context_id = "0".repeat(64);
        crate::runtime::init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let core_params =
            super::build_core_context_params(&params, &scp_did::DID::from(creator_did)).unwrap();
        crate::runtime::create_supervisor_context_with_params_for_test(
            bi,
            &context_id,
            creator_did,
            core_params,
        );
        let handle = PyContextHandle::new(bi, context_id, creator_did.to_owned(), params);
        *handle.state.lock().unwrap() = "active".to_owned();
        handle
    }

    /// §9.10.4 (PR-1744 main fix): an ENCRYPTED `context_join` HARD-FAILS
    /// pseudonym derivation when the joiner has no retained key material.
    ///
    /// Drives the REAL `context_join` entry point (not an inline copy of the
    /// gate). The joiner DID is unregistered, so when the encrypted branch at
    /// the mode gate calls `derive_member_pseudonym(bi, joiner, ctx)?`, the
    /// registry miss is remapped to the canonical `SCP-IDENT-1054`. Without
    /// this hard-fail the join would soft-fail to `None`, which the runtime maps
    /// to the reserved `[0u8; 32]` sentinel — peers reject any announce of a
    /// reserved value, leaving the joiner permanently unaddressable with no
    /// error surfaced.
    ///
    /// Not false-green: derivation runs BEFORE any context/MLS lookup, so the
    /// `SCP-IDENT-1054` is raised by the derivation seam itself. If the
    /// production mode gate were inverted (encrypted → `None`, broadcast →
    /// derive), the encrypted join would skip derivation and this assertion
    /// would fail — see the broadcast counterpart below which would then start
    /// raising 1054.
    #[test]
    fn encrypted_join_hard_fails_pseudonym_derivation_with_typed_code() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = __bi();
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi_arc),
            };
            let handle =
                active_handle_for_mode(&bi_arc, "did:dht:z6MkEncryptedJoinCreator", "encrypted");
            let err = scp
                .context_join(py, &handle, "did:dht:z6MkNoSuchJoinerIdentity", None)
                .expect_err("encrypted join without joiner key material must hard-fail");
            let msg = err.to_string();
            assert!(
                msg.contains("SCP-IDENT-1054"),
                "expected encrypted-join missing-key-material code SCP-IDENT-1054, got: {msg}"
            );
        });
    }

    /// §5.14 / §9.10.4: a BROADCAST `context_join` SKIPS pseudonym derivation.
    ///
    /// Drives the REAL `context_join` entry point with the same unregistered
    /// joiner DID as the encrypted test. Broadcast contexts carry no per-member
    /// pseudonym, so the mode gate selects `None` and never calls
    /// `derive_member_pseudonym`. The fixture creates a broadcast context in the
    /// supervisor, so the join passes the lifecycle gate and reaches the mode
    /// gate; whatever the join returns after that, it is NOT the
    /// `SCP-IDENT-1054` derivation hard-fail, and NOT a lifecycle-gate refusal
    /// (`SCP-CTX-2013` or a missing supervisor context), which would mean the
    /// mode gate never ran.
    ///
    /// Not false-green: this is the inverse half of the gate pin. If the
    /// production mode gate were inverted (broadcast → derive), this broadcast
    /// join would call derivation on the unregistered joiner and start raising
    /// `SCP-IDENT-1054`, failing this assertion. Together with the encrypted
    /// test above, the pair fully pins the mode branch at `context.rs:2017`.
    #[test]
    fn broadcast_join_skips_pseudonym_derivation() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = __bi();
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi_arc),
            };
            let handle =
                active_handle_for_mode(&bi_arc, "did:dht:z6MkBroadcastJoinCreator", "broadcast");
            // The join MUST get past the lifecycle gate and MUST NOT fail at the
            // derivation seam.
            let result = scp.context_join(py, &handle, "did:dht:z6MkNoSuchJoinerIdentity", None);
            if let Err(err) = result {
                let msg = err.to_string();
                assert!(
                    !msg.contains("SCP-CTX-2013") && !msg.contains("has no live supervisor state"),
                    "broadcast join must pass the lifecycle gate to reach the mode gate: {msg}"
                );
                assert!(
                    !msg.contains("SCP-IDENT-1054")
                        && !msg.contains("SCP-IDENT-1055")
                        && !msg.contains("SCP-IDENT-1057"),
                    "broadcast join must skip derivation — got a derivation-code error: {msg}"
                );
            }
        });
    }

    /// §5.14 / §9.10.4: the `context_create` MODE GATE at `context.rs:1799`
    /// drives derivation policy — exercised through the REAL `context_create`
    /// entry point, not an inline copy of the branch.
    ///
    /// The two sub-cases make the gate's effect directly observable:
    /// - ENCRYPTED create by an UNREGISTERED creator DID routes through
    ///   `derive_member_pseudonym(...)?`, so the registry miss HARD-FAILS with
    ///   the canonical `SCP-IDENT-1054` — never a silent zero-pseudonym
    ///   fallback that would leave the encrypted context unusable on the
    ///   pseudonymous routing axis.
    /// - BROADCAST create by a creator with a registered host custody selects
    ///   `None` (spec §5.14: no per-member pseudonym), SUCCEEDS into an active
    ///   handle, and the host records no derivation call.
    ///
    /// Not false-green: the previous version of this test copied the production
    /// `if create_is_broadcast { None } else { Some(derive...) }` branch inline
    /// and asserted against its own copy, so inverting the production gate would
    /// not have failed it. This version calls `context_create` itself. If the
    /// production gate at `:1799` were inverted (broadcast → derive, encrypted →
    /// `None`), the host would record a broadcast derivation and the encrypted
    /// create would succeed — both assertions below would flip.
    #[test]
    fn context_create_mode_gate_drives_pseudonym_derivation() {
        crate::init_runtime().ok();
        let bi_arc = __bi();
        let scp = crate::scp::PyScp {
            inner: std::sync::Arc::clone(&bi_arc),
        };

        // ENCRYPTED create with an unregistered creator HARD-FAILS at the
        // derivation seam the gate selects for encrypted contexts.
        let encrypted_err = Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("mode", "encrypted").unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            scp.context_create(py, "did:dht:z6MkNoSuchCreateCreatorEnc", &dict)
                .expect_err("encrypted create without creator key material must hard-fail")
                .to_string()
        });
        assert!(
            encrypted_err.contains("SCP-IDENT-1054"),
            "expected encrypted-create missing-key-material code SCP-IDENT-1054, got: {encrypted_err}"
        );

        // BROADCAST create SUCCEEDS and the gate selects `None`, so the
        // creator's custody sees no derivation call. The creator registers a
        // host custody first, because its wrapping key lives there (spec 09
        // §9.16.1) and a create for a DID with no custody fails closed.
        let bcast_creator = "did:dht:z6MkNoSuchCreateCreatorBcast";
        let host = crate::runtime::register_host_custody_for_test(&bi_arc, bcast_creator)
            .expect("the broadcast creator is not registered yet");
        let handle = Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("mode", "broadcast").unwrap();
            // Broadcast contexts require MemoryScope::Full (spec §5.14).
            dict.set_item("memory_scope", "full").unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            scp.context_create(py, bcast_creator, &dict)
                .expect("broadcast create must succeed without pseudonym derivation")
        });
        let derivations = Python::with_gil(|py| {
            let calls = host
                .bind(py)
                .getattr("calls")
                .expect("the host counts its calls");
            ["derive_pseudonym", "derive_rotatable_pseudonym"]
                .iter()
                .map(|m| {
                    calls
                        .call_method1("get", (*m, 0))
                        .and_then(|n| n.extract::<u64>())
                        .expect("a call count is an int")
                })
                .sum::<u64>()
        });
        assert_eq!(
            derivations, 0,
            "broadcast create must not derive a pseudonym"
        );
        assert_eq!(
            handle.state().unwrap(),
            "active",
            "broadcast create yields an active context handle"
        );
        assert_eq!(handle.mode(), "broadcast", "handle reflects broadcast mode");
    }

    /// ADR-049 Phase 2J: `reserve_key_package` enforces local custody at the
    /// bridge — a non-locally-custodied `owning_did` is rejected BEFORE any
    /// supervisor work (no `KeyPackage` pool is touched).
    ///
    /// Drives the REAL `reserve_key_package` entry point with an unregistered
    /// DID. The bridge's `ensure_local_custody` gate (the same trust model as
    /// `context_create`, which relies on identity-registry membership) fails
    /// closed with the identity-not-found error. This pins the bridge-side
    /// custody enforcement that guards the bare-`DID` join-side bootstrap. The
    /// end-to-end reserve→spawn happy path (which needs wired MLS providers and
    /// a real creator-minted Welcome) is covered at the runtime layer by
    /// `spawn_from_welcome_tests.rs` and by the Python E2E harness.
    #[test]
    fn reserve_key_package_rejects_non_locally_custodied_identity() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = __bi();
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi_arc),
            };
            let err = scp
                .reserve_key_package(py, "did:dht:z6MkNoSuchReserveIdentity")
                .expect_err("reserve for a non-locally-custodied identity must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("not found in registry"),
                "expected local-custody rejection (identity not found in registry), got: {msg}"
            );
        });
    }

    /// ADR-049 Phase 2J: `context_join_from_welcome` enforces local custody of
    /// the JOINER at the bridge — a non-locally-custodied `owning_did`
    /// hard-fails at the pseudonym-derivation seam (the SAME custody gate
    /// `context_create` uses) BEFORE the single-use `KeyPackage` is consumed.
    ///
    /// Drives the REAL `context_join_from_welcome` entry point with an
    /// unregistered joiner. Because the joiner's routing pseudonym is DERIVED
    /// from its locally-custodied identity (never caller-supplied), the registry
    /// miss is remapped to the canonical `SCP-IDENT-1054`, exactly as the
    /// encrypted `context_create` / `context_join` paths do. The `reservation_id`
    /// and `welcome_bytes` are dummies here — derivation runs before either is
    /// touched, so this is not false-green: were the custody gate removed, the
    /// call would proceed past derivation and fail later for an unrelated reason
    /// (a bogus reservation / bundle), not with `SCP-IDENT-1054`.
    #[test]
    fn context_join_from_welcome_rejects_non_locally_custodied_joiner() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = __bi();
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi_arc),
            };
            let err = Python::with_gil(|_py| {
                // A valid 65-byte P-256 `enc`, so the failure isolates the
                // custody gate rather than the runtime's enc validation.
                let sealed = __sealed(
                    &"0".repeat(64),
                    "did:dht:z6MkSomeCreator",
                    scp_crypto::p256::testing::valid_uncompressed_point(1).to_vec(),
                    b"not-a-real-bundle".to_vec(),
                );
                scp.context_join_from_welcome(
                    py,
                    "did:dht:z6MkNoSuchJoinFromWelcomeJoiner".to_owned(),
                    sealed,
                    "not-a-real-reservation".to_owned(),
                )
                .expect_err("join-from-Welcome for a non-locally-custodied joiner must be rejected")
                .to_string()
            });
            assert!(
                err.contains("SCP-IDENT-1054"),
                "expected joiner local-custody hard-fail SCP-IDENT-1054, got: {err}"
            );
        });
    }

    /// Spec 09 §9.16.2 Open step 1: the join validates the HPKE `enc` as a
    /// 65-byte uncompressed P-256 point before any custody call or the
    /// irreversible `KeyPackage` consume. The bridge passes `enc` through
    /// unchanged; the runtime's rejection reaches the caller and the failed
    /// join leaves no FFI state.
    ///
    /// Each §9.5 must-fail form is driven through the real entry point with a
    /// locally-custodied joiner, so the custody gate passes. Were the runtime
    /// check removed, every row would instead fail at the bogus reservation
    /// with a different message, not "invitation enc".
    #[test]
    #[cfg(feature = "testing")]
    fn context_join_from_welcome_rejects_a_malformed_enc() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let joiner_did = joiner.did().to_owned();
            let ctx_id = "c".repeat(64);

            for (name, enc) in scp_crypto::p256::testing::invalid_point_encodings(2) {
                let sealed = __sealed(
                    &ctx_id,
                    "did:dht:z6MkEncLenCreator",
                    enc,
                    b"bogus-ciphertext".to_vec(),
                );
                let err = scp
                    .context_join_from_welcome(
                        py,
                        joiner_did.clone(),
                        sealed,
                        "bogus-reservation-id".to_owned(),
                    )
                    .expect_err("a malformed HPKE enc must be rejected")
                    .to_string();
                assert!(
                    err.contains("SCP-VALID-7005"),
                    "{name}: expected the runtime's enc rejection as SCP-VALID-7005, got: {err}"
                );
                assert!(
                    crate::runtime::with_ffi_state(&bi, &ctx_id, |_| Ok(())).is_err(),
                    "{name}: FFI state must NOT survive a failed join"
                );
            }
        });
    }

    /// ADR-049 Phase 2J (orphaned-success fix): when the runtime join fails,
    /// `context_join_from_welcome` leaves NO FFI state and NO known-context
    /// discovery entry behind, and a release mark the id carried stays set.
    ///
    /// Drives the REAL entry point with a locally-custodied joiner, so the
    /// custody / pseudonym-derivation gate SUCCEEDS and control reaches the
    /// spawn, but with a bogus reservation + Welcome so
    /// `spawn_actor_from_welcome` fails at the runtime layer (the joiner reserved
    /// nothing, so the fused consume finds no matching reservation). The
    /// assertion is on the observable post-condition: after the error, BOTH the
    /// FFI state registry and the known-contexts registry are empty for the
    /// context.
    ///
    /// Custody SUCCEEDS here (real in-memory identity), so the failure is the
    /// runtime join itself. The explicit "no `SCP-IDENT-1054`" check pins that
    /// the spawn was reached (not short-circuited at the upstream custody gate).
    #[test]
    #[cfg(feature = "testing")]
    fn join_from_welcome_leaves_no_ffi_state_and_keeps_the_mark_when_runtime_join_fails() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);

            // Locally-custodied joiner so the pseudonym-derivation custody gate
            // passes and control reaches the spawn.
            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let joiner_did = joiner.did().to_owned();

            let ctx_id = "a".repeat(64);
            crate::runtime::lock_release_marks(&bi).insert(
                ctx_id.clone(),
                crate::runtime::ReleaseMark {
                    at: std::time::Instant::now(),
                    in_flight: false,
                },
            );
            // A valid 65-byte P-256 `enc`, so the failure is the runtime join
            // itself (bogus reservation + ciphertext).
            let sealed = __sealed(
                &ctx_id,
                "did:dht:z6MkRollbackCreator",
                scp_crypto::p256::testing::valid_uncompressed_point(3).to_vec(),
                b"bogus-bundle-ciphertext".to_vec(),
            );

            let err = scp
                .context_join_from_welcome(
                    py,
                    joiner_did,
                    sealed,
                    "bogus-reservation-id".to_owned(),
                )
                .expect_err("join with a bogus sealed bundle must fail at the runtime layer");
            let msg = err.to_string();
            assert!(
                !msg.contains("SCP-IDENT-1054"),
                "custody must have SUCCEEDED so the spawn is reached; \
                 got a derivation error instead: {msg}"
            );
            assert!(
                crate::runtime::lock_release_marks(&bi).contains_key(&ctx_id),
                "a failed join must leave the id's release mark set"
            );

            // Post-condition: no bridge state, and no known-context discovery
            // entry.
            assert!(
                crate::runtime::with_ffi_state(&bi, &ctx_id, |_| Ok(())).is_err(),
                "FFI state must NOT survive a failed join"
            );
            let stats = crate::runtime::registry_stats(&bi);
            assert_eq!(
                stats.contexts, 0,
                "no FFI context state may leak after a failed join"
            );
            assert_eq!(
                stats.known_contexts, 0,
                "no known-context discovery entry may leak after a failed join"
            );
        });
    }

    /// A join whose custody no longer holds the identity's wrapping key fails
    /// at the runtime's custody check of that key (spec 09 §9.16.2 Open step
    /// 2) with a typed custody failure, which the bridge reports as
    /// `SCP-CRYPTO-4006` through `typed_supervisor_failure`, and still rolls
    /// its reversible state back.
    ///
    /// The reservation is real, so the join reaches the custody call; the
    /// wrapping key is destroyed after the reservation loaded it.
    #[test]
    #[cfg(feature = "testing")]
    fn join_from_welcome_with_a_destroyed_wrapping_key_is_crypto_4006() {
        use scp_platform::KeyCustody as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let joiner_did = joiner.did().to_owned();
            let (reservation, _kp) = scp
                .reserve_key_package(py, &joiner_did)
                .expect("the joiner reserves a KeyPackage");
            let custody = crate::runtime::with_identity(&bi, &joiner_did, |entry| {
                Ok(Arc::clone(&entry.custody))
            })
            .expect("registered identity");
            let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
            let owner = scp_did::DID(joiner_did.clone());
            crate::runtime()
                .unwrap()
                .block_on(async {
                    let handle = sup.testing_wrapping_key_handle(&owner).await.unwrap();
                    custody.destroy_key(&handle).await
                })
                .expect("destroy_key should succeed");

            let ctx_id = "b".repeat(64);
            let sealed = __sealed(
                &ctx_id,
                "did:dht:z6MkDestroyedWrappingCreator",
                scp_crypto::p256::testing::valid_uncompressed_point(5).to_vec(),
                b"bogus-bundle-ciphertext".to_vec(),
            );
            let err = scp
                .context_join_from_welcome(py, joiner_did, sealed, reservation)
                .expect_err("a join under a destroyed wrapping key must fail")
                .to_string();
            assert!(
                err.contains("SCP-CRYPTO-4006"),
                "expected key-not-found SCP-CRYPTO-4006, got: {err}"
            );
            assert!(
                crate::runtime::with_ffi_state(&bi, &ctx_id, |_| Ok(())).is_err(),
                "FFI state must NOT survive a failed join"
            );
        });
    }

    /// Bob invites Alice from a second instance and Alice joins (spec 05
    /// §5.12.3.1, spec 09 §9.16.2). Bob's invite verifies Alice's `KeyPackage`
    /// attestation and seals to her 0xFF01 DHKEM(P-256) key, so `enc` is a
    /// 65-byte uncompressed point. Alice's join opens it through `dh_agree` on
    /// her custody wrapping handle and registers the context. With
    /// `alice_host`, Alice's keys live in that Python host, and the host must
    /// have agreed with exactly the sealed `enc`.
    #[cfg(feature = "testing")]
    fn invite_then_join_across_two_instances(alice_host: Option<Py<PyAny>>) {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let bob = crate::scp::PyScp::new_in_memory_for_test();
            let bob_did = bob
                .identity_create(py, "in_memory", None)
                .expect("bob's identity")
                .did()
                .to_owned();
            // A host custody identity needs storage that persists (spec §17.3).
            let alice_storage = tempfile::tempdir().expect("alice's storage directory");
            let alice = crate::scp::PyScp {
                inner: Arc::new(
                    crate::runtime::PyBridgeInstance::sqlite_for_test(alice_storage.path())
                        .expect("alice's SQLCipher storage"),
                ),
            };
            // One DHT for both instances, so each resolves the other's DID.
            crate::runtime::set_resolver_dht_client(
                &alice.inner,
                crate::runtime::resolver_dht_client(&bob.inner).expect("bob's DHT client"),
            );
            let alice_did = alice_host
                .as_ref()
                .map_or_else(
                    || alice.identity_create(py, "in_memory", None),
                    |host| alice.identity_create_with_custody(py, host.clone_ref(py)),
                )
                .expect("alice's identity")
                .did()
                .to_owned();

            let params = PyDict::new(py);
            params.set_item("mode", "encrypted").unwrap();
            params
                .set_item(
                    "ceiling",
                    vec![
                        "messages:read",
                        "messages:write",
                        "role:assign",
                        "member:invite",
                        "governance:propose",
                        "governance:vote",
                    ],
                )
                .unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            let ctx_id = bob
                .context_create(py, &bob_did, &params)
                .expect("bob creates the context")
                .context_id;

            let (reservation, key_package) = alice
                .reserve_key_package(py, &alice_did)
                .expect("alice reserves a KeyPackage");
            let invite = bob
                .invite_member(
                    py,
                    ctx_id.clone(),
                    bob_did.clone(),
                    alice_did.clone(),
                    key_package,
                )
                .expect("bob invites alice");
            assert_eq!(invite.bundle.context_id, ctx_id);
            assert_eq!(invite.bundle.creator_did, bob_did);
            assert_eq!(
                invite.bundle.enc.len(),
                65,
                "a DHKEM(P-256) enc is a 65-byte uncompressed point"
            );
            assert_eq!(invite.bundle.enc[0], 0x04, "uncompressed SEC1 tag");
            let enc = invite.bundle.enc.clone();

            let handle = alice
                .context_join_from_welcome(py, alice_did, invite.bundle, reservation)
                .expect("alice opens the sealed invitation and joins");
            assert_eq!(handle.context_id, ctx_id);
            assert!(
                crate::runtime::with_ffi_state(&alice.inner, &ctx_id, |_| Ok(())).is_ok(),
                "the joined context is registered on alice's instance"
            );
            if let Some(host) = &alice_host {
                let peers: Vec<Vec<u8>> = host
                    .bind(py)
                    .getattr("dh_peers")
                    .and_then(|p| p.extract())
                    .expect("the host records each agreement's peer");
                assert_eq!(
                    peers,
                    vec![enc],
                    "the join agrees once, on the wrapping key, with the sealed enc"
                );
            }
            shut_down_and_drain(py, &alice);
            shut_down_and_drain(py, &bob);
        });
    }

    /// [`invite_then_join_across_two_instances`] with Alice's keys in the
    /// bridge's in-memory custody.
    #[test]
    #[cfg(feature = "testing")]
    fn invite_then_join_across_two_instances_opens_the_p256_sealed_invitation() {
        invite_then_join_across_two_instances(None);
    }

    /// [`invite_then_join_across_two_instances`] with Alice's keys in a
    /// `P256Custody` Python host, which agrees by real P-256 ECDH.
    #[test]
    #[cfg(feature = "testing")]
    fn invite_then_join_across_two_instances_opens_through_a_host_custody() {
        pyo3::prepare_freethreaded_python();
        let (_custody, host) = crate::custody::test_fakes::p256_py_custody_and_host();
        invite_then_join_across_two_instances(Some(host));
    }

    /// ADR-049 Phase 2J (orphaned-success fix): a pre-existing (`Occupied`)
    /// FFI-state entry fails `context_join_from_welcome` at its occupancy check
    /// — which runs BEFORE `spawn_actor_from_welcome` consumes the single-use
    /// `KeyPackage` — and does NOT remove the pre-existing entry (the bridge
    /// must never delete state it did not create).
    ///
    /// Drives the REAL entry with a locally-custodied joiner (custody gate
    /// passes) against a context whose FFI state is already registered. The
    /// collision surfaces as an `already registered` error at the occupancy
    /// check, with the `KeyPackage` untouched; the pre-existing entry SURVIVES
    /// the failed join.
    #[test]
    #[cfg(feature = "testing")]
    fn join_from_welcome_occupied_ffi_state_fails_before_keypackage_consumption() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);

            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let joiner_did = joiner.did().to_owned();

            let ctx_id = "b".repeat(64);
            // Pre-occupy the FFI-state slot for this context id.
            crate::runtime::register_context(&bi, &ctx_id, "did:dht:z6MkOccupiedCreator", &[])
                .unwrap();

            // A valid 65-byte P-256 `enc`, so the only defect is the occupied
            // slot, checked BEFORE the KeyPackage consume.
            let sealed = __sealed(
                &ctx_id,
                "did:dht:z6MkOccupiedCreator",
                scp_crypto::p256::testing::valid_uncompressed_point(4).to_vec(),
                b"bogus-bundle-ciphertext".to_vec(),
            );

            let err = scp
                .context_join_from_welcome(
                    py,
                    joiner_did,
                    sealed,
                    "bogus-reservation-id".to_owned(),
                )
                .expect_err("join into an already-registered context must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("already registered")
                    && msg.contains(scp_ffi_common::error_codes::CTX_2001)
                    && err.is_instance_of::<crate::error::ContextError>(py),
                "expected an SCP-CTX-2001 occupancy-check rejection before KeyPackage consumption, got: {msg}"
            );

            // The PRE-EXISTING entry must SURVIVE — the failing join must not roll
            // back state it did not create.
            assert!(
                crate::runtime::with_ffi_state(&bi, &ctx_id, |_| Ok(())).is_ok(),
                "the pre-existing FFI state must be preserved on an occupancy-check failure"
            );
        });
    }

    /// A `KeyPackage` the inviter rejects (§9.7.1) raises `CryptoError` with
    /// `SCP-CRYPTO-4067`, the code every bridge reports for
    /// `ContextError::InvalidKeyPackage`, never a bare `RuntimeError`. The
    /// context is live and single-admin, so the `KeyPackage` check is the
    /// first step that fails.
    #[test]
    #[cfg(feature = "testing")]
    fn invite_member_rejects_an_invalid_key_package_with_its_code() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let params = PyDict::new(py);
            params.set_item("mode", "encrypted").unwrap();
            params
                .set_item("ceiling", vec!["messages:read", "member:invite"])
                .unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            let handle = scp
                .context_create(py, &creator_did, &params)
                .expect("encrypted single-admin context_create succeeds");

            let err = scp
                .invite_member(
                    py,
                    handle.context_id,
                    creator_did,
                    "did:dht:z6MkInviteeBadKeyPackage".to_owned(),
                    b"bogus-key-package".to_vec(),
                )
                .expect_err("an invalid KeyPackage must be rejected");
            assert!(
                err.is_instance_of::<crate::error::CryptoError>(py),
                "expected CryptoError, got: {err}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains(codes::CRYPTO_4067),
                "expected {}, got: {msg}",
                codes::CRYPTO_4067
            );
        });
    }

    /// ADR-049 Phase 2J / FFI-02 Option A (invite export wiring): the new
    /// `invite_member` bridge export is wired end-to-end — DID validation ->
    /// supervisor resolution -> inviter signing-key resolution -> live-context
    /// lookup -> typed error mapping — and rejects the two reachable failure
    /// modes on the pre-add path.
    ///
    /// The `"sealed"` outcome and the creator-seal to joiner-open round trip
    /// are asserted by `invite_then_join_across_two_instances`. This test pins
    /// the two failures on the pre-add path.
    ///
    /// Not false-green: assertion (a) uses a REAL custodied inviter so
    /// signing-key resolution SUCCEEDS and the error is the live-context lookup
    /// ("no live context"); assertion (b) uses a non-custodied inviter so it
    /// fails EARLIER at signing-key resolution ("not found in registry") — the
    /// two distinct messages prove both seams are exercised, not short-circuited.
    #[test]
    #[cfg(feature = "testing")]
    fn invite_member_rejects_unknown_context_and_non_custodied_inviter() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();

            // A custodied creator + a real context so the supervisor is attached
            // and inviter signing-key resolution can succeed.
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let params = PyDict::new(py);
            params.set_item("mode", "encrypted").unwrap();
            params
                .set_item(
                    "ceiling",
                    vec![
                        "messages:read",
                        "messages:write",
                        "outlet:register",
                        "outlet:query:*",
                        "outlet:call:*",
                        "role:assign",
                        "member:invite",
                        "member:remove",
                        "governance:propose",
                        "governance:vote",
                        "context:close",
                    ],
                )
                .unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            let _handle = scp
                .context_create(py, &creator_did, &params)
                .expect("encrypted single-admin context_create succeeds");

            // (a) A custodied inviter into a NON-EXISTENT context: signing-key
            // resolution succeeds, then the live-context lookup fails.
            let unknown_ctx = "d".repeat(64);
            let err_unknown = scp
                .invite_member(
                    py,
                    unknown_ctx,
                    creator_did,
                    "did:dht:z6MkInviteeUnknownCtx".to_owned(),
                    b"bogus-key-package".to_vec(),
                )
                .expect_err("inviting into an unknown context must be rejected")
                .to_string();
            assert!(
                err_unknown.contains("no live context"),
                "expected a live-context lookup rejection (signing-key resolved first), got: {err_unknown}"
            );

            // (b) A NON-custodied inviter: fails earlier, at signing-key
            // resolution, before any context lookup.
            let err_uncustodied = scp
                .invite_member(
                    py,
                    "e".repeat(64),
                    "did:dht:z6MkNoSuchInviterIdentity".to_owned(),
                    "did:dht:z6MkInviteeUncustodied".to_owned(),
                    b"bogus-key-package".to_vec(),
                )
                .expect_err("a non-locally-custodied inviter must be rejected")
                .to_string();
            assert!(
                err_uncustodied.contains("not found in registry"),
                "expected an inviter signing-key resolution failure, got: {err_uncustodied}"
            );
        });
    }

    /// ADR-049 Phase 2J (plain-join discovery symmetry): a successful plain
    /// `context_join` registers the JOINER's context in the known-contexts
    /// discovery registry, exactly as `context_create` and
    /// `context_join_from_welcome` already do — so a plain-joined node can
    /// surface its own joined context via `py_mcp_load_contexts`. Before the fix
    /// the plain join was the only membership entry point that skipped
    /// registration (a cross-bridge / cross-path asymmetry).
    ///
    /// Drives the REAL public entry points with two locally-custodied identities
    /// so the encrypted create + join both commit; then asserts the joiner's own
    /// entry exists in the registry, keyed to the joined context. Were the
    /// post-commit registration removed, `known_contexts_for_member_on` would
    /// return nothing for the joiner and the assertion would fail.
    #[test]
    #[cfg(feature = "testing")]
    fn plain_join_registers_known_context_for_joiner() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);

            // Two locally-custodied identities: the creator's custody lets the
            // encrypted create derive its §9.10.4 pseudonym; the joiner's lets
            // the plain join derive its own and reach the registration seam.
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let joiner_did = joiner.did().to_owned();

            let params = PyDict::new(py);
            params.set_item("mode", "encrypted").unwrap();
            params
                .set_item(
                    "ceiling",
                    vec![
                        "messages:read",
                        "messages:write",
                        "outlet:register",
                        "outlet:query:*",
                        "outlet:call:*",
                        "role:assign",
                        "member:invite",
                        "member:remove",
                        "governance:propose",
                        "governance:vote",
                        "context:close",
                    ],
                )
                .unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            let handle = scp
                .context_create(py, &creator_did, &params)
                .expect("encrypted context_create with a custodied creator succeeds");
            let ctx_id = handle.context_id.clone();

            scp.context_join(py, &handle, &joiner_did, None)
                .expect("plain encrypted join with a custodied joiner succeeds");

            // The joiner's own known-context discovery entry now exists, keyed to
            // the joined context — the post-commit registration fired.
            let for_joiner = crate::runtime::known_contexts_for_member_on(&bi, &joiner_did);
            assert!(
                for_joiner.iter().any(|(cid, _)| cid == &ctx_id),
                "plain join must register the joiner's known-context entry for discovery"
            );
        });
    }

    /// The `KeyPackage` a plain join mints verifies as an adder verifies it
    /// (§9.7.1): its `0xFF03` attestation verifies against the identity's
    /// resolved `#active` key, and its `0xFF01` is the identity's custody
    /// wrapping key.
    #[test]
    fn self_join_key_package_carries_a_verifying_attestation() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let joiner = scp.identity_create(py, "in_memory", None).unwrap();
            let did = joiner.did().to_owned();
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());

            let kp = super::mint_self_join_key_package(py, &bi, &sup, &did)
                .expect("the self-join mint succeeds");
            let owner = scp_did::DID(did);
            let (verified, custody_wrap) = crate::actor_wait::block_on_released(py, async {
                (
                    sup.verify_key_package_attestation(&owner, &kp).await,
                    sup.wrapping_public_key(&owner).await,
                )
            })
            .unwrap();
            assert_eq!(
                *verified
                    .expect("the attestation verifies against the identity's #active key")
                    .as_bytes(),
                custody_wrap.expect("the identity has a custody wrapping key"),
                "0xFF01 is the identity's custody wrapping key"
            );
        });
    }

    /// Asserts `err` is a `CryptoError` whose message carries the `[code]`
    /// prefix the Python wrapper parses the code from.
    fn assert_crypto_code(py: Python<'_>, err: &PyErr, code: &str) {
        assert!(
            err.is_instance_of::<crate::error::CryptoError>(py),
            "expected CryptoError, got: {err}"
        );
        let message = err.value(py).to_string();
        assert!(message.starts_with(&format!("[{code}] ")), "{message}");
    }

    /// A self-join mint whose registered `#active` handle holds a key other
    /// than the one the identity's DID document resolves as `#active` mints
    /// nothing and raises `SCP-CRYPTO-4066` (§9.7.1).
    #[test]
    fn self_join_mint_refuses_a_handle_that_is_not_the_resolved_active_key() {
        use scp_platform::KeyCustody as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let did = scp
                .identity_create(py, "in_memory", None)
                .unwrap()
                .did()
                .to_owned();
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
            let custody =
                crate::runtime::with_identity(&bi, &did, |e| Ok(Arc::clone(&e.custody))).unwrap();
            let other = crate::actor_wait::block_on_released(
                py,
                custody.generate_keypair(scp_platform::KeyType::Ed25519),
            )
            .unwrap()
            .expect("custody generates a second Ed25519 key");
            crate::runtime::with_identity_mut(&bi, &did, |e| {
                e.identity.active_signing_key = other;
                Ok(())
            })
            .unwrap();

            let err = super::mint_self_join_key_package(py, &bi, &sup, &did)
                .expect_err("a handle that is not the resolved #active mints nothing");
            assert_crypto_code(py, &err, codes::CRYPTO_4066);
        });
    }

    /// A self-join mint for an identity whose DID document does not resolve
    /// mints nothing and raises `SCP-CRYPTO-4065` (§9.7.1). The identity's
    /// custody and keys are real; only the DID it is registered under has no
    /// published document.
    #[test]
    fn self_join_mint_fails_closed_when_the_owner_does_not_resolve() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let did = scp
                .identity_create(py, "in_memory", None)
                .unwrap()
                .did()
                .to_owned();
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
            let unpublished = "did:dht:z6MkSelfJoinOwnerNeverPublished";
            let (_, entry) = crate::runtime::identity_registry(&bi)
                .remove(&did)
                .expect("the identity is registered");
            crate::runtime::register_identity(&bi, unpublished, entry);

            let err = super::mint_self_join_key_package(py, &bi, &sup, unpublished)
                .expect_err("an owner that does not resolve mints nothing");
            assert_crypto_code(py, &err, codes::CRYPTO_4065);
        });
    }

    /// Test helper: execute a governance action through the GENUINE
    /// propose flow on a `SingleAdmin` context.
    ///
    /// For `SingleAdmin` contexts, `propose_governance_action_checked`
    /// auto-approves and auto-executes the action in one step, and (crucially)
    /// the context actor's governance engine RETAINS the resulting approved
    /// proposal. This is the only legitimate way to drive an execution after
    /// the direct-execute quorum-bypass fix: a caller can no longer hand the
    /// runtime a fabricated `Approved` proposal — execution is by-id against
    /// the engine's own tracked, quorum-validated proposal.
    ///
    /// `creator_did` must be a real identity (registered custody + signing key)
    /// because the engine verifies the proposer's vote signature against their
    /// DID-resolved key.
    /// Test helper: dispatch `GovernanceCommand::ExecuteGovernanceAction` by id
    /// through the per-instance supervisor (ADR-049 actor model) and return the
    /// handler's `Result`.
    ///
    /// The payload now carries ONLY the proposal id — never a caller-supplied
    /// proposal/action/status, and never a caller-supplied executor DID. The
    /// runtime resolves the authoritative proposal from the context actor's own
    /// quorum-validated governance engine; a caller therefore cannot fabricate
    /// an `Approved` proposal or substitute an action. This helper exercises
    /// that trust boundary directly.
    fn test_dispatch_execute_by_id(
        bi: &crate::runtime::PyBridgeInstance,
        ctx_id: &str,
        proposal_id: [u8; 32],
    ) -> Result<scp_core::context::state::GovernanceActionResult, scp_core::context::ContextError>
    {
        use scp_core::context::actor::commands::{
            ExecuteGovernanceActionPayload, GovernanceCommand,
        };
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = std::sync::Arc::clone(sup);
        let rt = crate::runtime().unwrap();
        let ctx_id_owned = ctx_id.to_owned();
        rt.block_on(async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cmd = GovernanceCommand::ExecuteGovernanceAction {
                payload: Box::new(ExecuteGovernanceActionPayload {
                    context_id: ctx_id_owned,
                    proposal_id,
                }),
                reply: tx,
            };
            sup.dispatch_governance_command(cmd).await.unwrap();
            rx.await.unwrap()
        })
    }

    /// Test helper: create a fresh `SingleAdmin` context owned by `creator`,
    /// returning `(bridge_instance, context_id)`. Used by the direct-execute
    /// trust-boundary tests, which only need a live context with known
    /// membership (they never drive a genuine proposal, so no real identity /
    /// DID resolver wiring is required).
    fn setup_singleadmin_ctx(
        creator: &str,
        ctx_prefix: &str,
    ) -> (std::sync::Arc<crate::runtime::PyBridgeInstance>, String) {
        let bi = __bi();
        let ctx_id = format!("{ctx_prefix}-{}", uuid::Uuid::new_v4());
        crate::runtime::register_context(&bi, &ctx_id, creator, &[]).unwrap();
        let _host = crate::runtime::register_host_custody_for_test(&bi, creator);
        let sup = crate::runtime::supervisor(&bi).unwrap();
        let sup = Arc::clone(sup);
        let rt = crate::runtime().unwrap();
        let params = scp_core::context::ContextParams {
            ceiling: vec![
                scp_core::context::params::Capability::new("role:assign")
                    .expect("known capability"),
                scp_core::context::params::Capability::new("governance:propose")
                    .expect("known capability"),
                scp_core::context::params::Capability::new("governance:vote")
                    .expect("known capability"),
                scp_core::context::params::Capability::new("member:ban").expect("known capability"),
            ],
            ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        rt.block_on(sup.create_context(
            ctx_id.clone(),
            params,
            scp_did::DID(creator.to_owned()),
            None,
            Vec::new(),
        ))
        .unwrap();
        (bi, ctx_id)
    }

    /// Test helper that invokes `PyScp::evaluate_invitation` on a fresh
    /// SCP instance. Phase 4 PR 4 (#1549) migrated `py_evaluate_invitation`
    /// to a `PyScp` method; Phase D deleted the default-instance factory, so
    /// tests construct a per-call SCP.
    fn eval_invitation(
        params_json: &str,
        inviter_did: &str,
        identity_did: &str,
        policy_json: Option<&str>,
        spending_json: Option<&str>,
    ) -> PyResult<String> {
        let scp = crate::scp::PyScp::new_in_memory_for_test();
        scp.evaluate_invitation(
            params_json,
            inviter_did,
            identity_did,
            policy_json,
            spending_json,
        )
    }

    fn make_test_message(i: usize, context_id: &str) -> PyMessage {
        #[allow(clippy::cast_precision_loss)]
        let ts = i as f64;
        PyMessage::new(
            &__bi(),
            format!("did:test:sender-{i}"),
            format!("payload-{i}").into_bytes(),
            ts,
            context_id.to_owned(),
        )
    }

    #[tokio::test]
    async fn empty_then_message_delivery() {
        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));
        let msg_receiver = PyMessageReceiver::from_shared_rx(&__bi(), Arc::clone(&rx_arc));

        let rx_clone = Arc::clone(&msg_receiver.rx);
        let handle = tokio::spawn(async move {
            let mut guard = rx_clone.lock().await;
            guard.recv().await
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "recv should block on empty channel");

        let msg = make_test_message(1, "ctx-empty-then-msg");
        tx.send(msg).await.unwrap();

        let result = handle.await.unwrap();
        assert!(result.is_some());
        let received = result.unwrap();
        assert_eq!(received.sender_did, "did:test:sender-1");
        assert_eq!(received.payload, b"payload-1");
    }

    #[tokio::test]
    async fn graceful_close_stops_iteration() {
        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        let rx_clone = Arc::clone(&rx_arc);
        let handle = tokio::spawn(async move {
            let mut guard = rx_clone.lock().await;
            guard.recv().await
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(tx);

        let result = handle.await.unwrap();
        assert!(
            result.is_none(),
            "recv should return None when sender is dropped"
        );
    }

    #[tokio::test]
    async fn buffer_overflow_drops_oldest() {
        let capacity = RECEIVE_BUFFER_CAPACITY;
        let (tx, rx) = mpsc::channel::<PyMessage>(capacity);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));
        let context_id = "ctx-overflow-test";

        for i in 0..capacity {
            tx.send(make_test_message(i, context_id)).await.unwrap();
        }

        assert!(
            tx.try_send(make_test_message(capacity, context_id))
                .is_err(),
            "channel should be full at capacity"
        );

        {
            let oldest = rx_arc.lock().await.try_recv();
            assert!(
                oldest.is_ok(),
                "should be able to pop oldest from full buffer"
            );
            let oldest_msg = oldest.unwrap();
            assert_eq!(oldest_msg.sender_did, "did:test:sender-0");
        }

        tx.try_send(make_test_message(capacity, context_id))
            .unwrap();

        let overflow_warning = PyMessage::new(
            &__bi(),
            "scp:system".to_owned(),
            b"BufferOverflow: oldest event dropped due to full receive buffer".to_vec(),
            0.0,
            context_id.to_owned(),
        );
        let _ = tx.try_send(overflow_warning);

        let first = rx_arc.lock().await.try_recv().unwrap();
        assert_eq!(
            first.sender_did, "did:test:sender-1",
            "after oldest-drop of 1, first message should be sender-1"
        );
    }

    #[tokio::test]
    async fn concurrent_receive_each_message_once() {
        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));
        let total_messages = 100;
        let received_count = Arc::new(AtomicUsize::new(0));

        let mut consumers = Vec::new();
        for _ in 0..4 {
            let rx_clone = Arc::clone(&rx_arc);
            let count = Arc::clone(&received_count);
            consumers.push(tokio::spawn(async move {
                loop {
                    let msg = {
                        let mut guard = rx_clone.lock().await;
                        guard.recv().await
                    };
                    match msg {
                        Some(_) => {
                            count.fetch_add(1, Ordering::Relaxed);
                        }
                        None => break,
                    }
                }
            }));
        }

        for i in 0..total_messages {
            tx.send(make_test_message(i, "ctx-concurrent"))
                .await
                .unwrap();
        }
        drop(tx);

        for consumer in consumers {
            consumer.await.unwrap();
        }

        assert_eq!(
            received_count.load(Ordering::Relaxed),
            total_messages,
            "each message should be received exactly once across all consumers"
        );
    }

    // Multi-thread flavor: `register_context` rebuilds the context's durable
    // UCAN state, and that read bridges sync to async through
    // `block_in_place`, which a current-thread runtime cannot host. Production
    // `PyO3` callers arrive from a Python thread with no ambient runtime, so
    // they take the `Handle::block_on` arm instead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deliver_message_via_runtime() {
        let context_id = "ctx-deliver-test";
        let bi = __bi();

        crate::runtime::register_context(&bi, context_id, "did:test:creator", &[]).unwrap();

        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        crate::runtime::with_context(&bi, context_id, |rt| {
            rt.message_tx = Some(tx);
            rt.message_rx = Some(Arc::clone(&rx_arc));
            Ok(())
        })
        .unwrap();

        pyo3::prepare_freethreaded_python();
        let msg = make_test_message(42, context_id);
        Python::with_gil(|py| crate::runtime::deliver_message(py, &bi, context_id, msg)).unwrap();

        let mut guard = rx_arc.lock().await;
        let received = guard.try_recv().unwrap();
        assert_eq!(received.sender_did, "did:test:sender-42");
        drop(guard);

        crate::runtime::close_receive_channel(&bi, context_id).unwrap();

        let result = Python::with_gil(|py| {
            crate::runtime::deliver_message(py, &bi, context_id, make_test_message(43, context_id))
        });
        assert!(result.is_err(), "should fail after channel is closed");

        crate::runtime::remove_context(&bi, context_id);
    }

    /// The oldest-drop overflow runs on a runtime worker thread. Its wait for
    /// the receiver lock goes through the bridge wait, which takes the
    /// multi-thread regime there; the `blocking_lock` it replaced panicked
    /// with "Cannot block the current thread from within a runtime".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deliver_message_overflow_on_a_runtime_worker_drops_the_oldest() {
        let context_id = "ctx-overflow-on-worker";
        let capacity = RECEIVE_BUFFER_CAPACITY;
        let bi = __bi();
        pyo3::prepare_freethreaded_python();

        crate::runtime::register_context(&bi, context_id, "did:test:creator", &[]).unwrap();

        let (tx, rx) = mpsc::channel::<PyMessage>(capacity);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        crate::runtime::with_context(&bi, context_id, |rt| {
            rt.message_tx = Some(tx);
            rt.message_rx = Some(Arc::clone(&rx_arc));
            Ok(())
        })
        .unwrap();

        Python::with_gil(|py| {
            for i in 0..=capacity {
                crate::runtime::deliver_message(
                    py,
                    &bi,
                    context_id,
                    make_test_message(i, context_id),
                )
                .unwrap();
            }
        });

        let mut guard = rx_arc.lock().await;
        let first = guard.try_recv().unwrap();
        assert_eq!(
            first.sender_did, "did:test:sender-1",
            "the oldest message (sender-0) must have been dropped"
        );
        drop(guard);
        crate::runtime::remove_context(&bi, context_id);
    }

    // Multi-thread flavor: `register_context` rebuilds the context's durable
    // UCAN state, and that read bridges sync to async through
    // `block_in_place`, which a current-thread runtime cannot host. Production
    // `PyO3` callers arrive from a Python thread with no ambient runtime, so
    // they take the `Handle::block_on` arm instead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deliver_message_overflow_injects_warning() {
        let context_id = "ctx-overflow-deliver";
        let capacity = RECEIVE_BUFFER_CAPACITY;
        let bi = __bi();

        crate::runtime::register_context(&bi, context_id, "did:test:creator", &[]).unwrap();

        let (tx, rx) = mpsc::channel::<PyMessage>(capacity);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        crate::runtime::with_context(&bi, context_id, |rt| {
            rt.message_tx = Some(tx);
            rt.message_rx = Some(Arc::clone(&rx_arc));
            Ok(())
        })
        .unwrap();

        // Fill the buffer from a blocking thread: deliver_message's
        // oldest-drop waits for the receiver lock through the bridge wait,
        // which must not block this test's runtime thread.
        pyo3::prepare_freethreaded_python();
        let ctx_id = context_id.to_owned();
        let bi_task = Arc::clone(&bi);
        tokio::task::spawn_blocking(move || {
            Python::with_gil(|py| {
                for i in 0..capacity {
                    crate::runtime::deliver_message(
                        py,
                        &bi_task,
                        &ctx_id,
                        make_test_message(i, &ctx_id),
                    )
                    .unwrap();
                }

                crate::runtime::deliver_message(
                    py,
                    &bi_task,
                    &ctx_id,
                    make_test_message(capacity, &ctx_id),
                )
                .unwrap();
            });
        })
        .await
        .unwrap();

        let mut guard = rx_arc.lock().await;
        let first = guard.try_recv().unwrap();
        assert_eq!(
            first.sender_did, "did:test:sender-1",
            "oldest message (sender-0) should have been dropped"
        );

        let mut found_new_msg = false;
        while let Ok(msg) = guard.try_recv() {
            if msg.sender_did == format!("did:test:sender-{capacity}") {
                found_new_msg = true;
            }
        }
        // The BufferOverflow warning is best-effort (try_send): it is only
        // injected when there is spare capacity after the overflow-triggering
        // message is sent.  In this test the buffer is immediately full again
        // after the send, so the warning is expected to be dropped.
        assert!(found_new_msg, "should find the overflow-triggering message");

        drop(guard);
        crate::runtime::remove_context(&bi, context_id);
    }

    #[test]
    fn close_receive_channel_on_leave() {
        crate::init_runtime().ok();
        let context_id = "ctx-leave-close";
        let bi = __bi();

        crate::runtime::register_context(&bi, context_id, "did:test:creator", &[]).unwrap();

        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));

        crate::runtime::with_context(&bi, context_id, |rt| {
            rt.message_tx = Some(tx);
            rt.message_rx = Some(rx_arc);
            Ok(())
        })
        .unwrap();

        crate::runtime::close_receive_channel(&bi, context_id).unwrap();

        pyo3::prepare_freethreaded_python();
        let result = Python::with_gil(|py| {
            crate::runtime::deliver_message(py, &bi, context_id, make_test_message(0, context_id))
        });
        assert!(
            result.is_err(),
            "deliver should fail after close_receive_channel"
        );

        crate::runtime::remove_context(&bi, context_id);
    }

    // -----------------------------------------------------------------------
    // PyContextParams field tests (issue #109)
    // -----------------------------------------------------------------------

    /// Helper to build a `PyContextParams` with all defaults.
    fn default_params() -> PyContextParams {
        PyContextParams {
            ceiling: Vec::new(),
            roles: HashMap::new(),
            outlets: Vec::new(),
            ttl: None,
            memory_scope: "ephemeral".to_owned(),
            governance: scp_ffi_common::context_params::GovernanceInput::SingleAdmin,
            mode: "encrypted".to_owned(),
            ceiling_policy: "immutable".to_owned(),
            promotion_policy: "no_promotion".to_owned(),
            template_id: None,
            economic_policy: None,
            min_protocol_version: None,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            consequence_rules: None,
            allow_automatic_access_revocation: false,
            capability_requirements: None,
            pseudonym_rotation: None,
            epoch_retention: std::num::NonZeroU32::MIN,
            outlet_registration_policy: scp_core::context::outlets::OutletRegistrationPolicy::empty(
            ),
            node_list: None,
        }
    }

    /// A child proposal's `params` holding `template_id`, which the napi and
    /// `UniFFI` child records cannot express, raises `ValidationError` with
    /// `SCP-VALID-7000` naming the key, before any other member is read.
    #[test]
    fn child_proposal_refuses_a_template_id_in_params() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let params = PyDict::new(py);
            params.set_item("template_id", "GroupDiscussion").unwrap();
            let proposal = PyDict::new(py);
            proposal.set_item("creator", "creator").unwrap();
            proposal.set_item("params", params).unwrap();
            let err = super::child_proposal_from_py_dict(&proposal).expect_err("must reject");
            assert!(
                err.is_instance_of::<crate::error::ValidationError>(py),
                "expected ValidationError, got {err}"
            );
            let message = err.value(py).to_string();
            assert!(
                message.starts_with(&format!("[{}]", codes::VALID_7000))
                    && message.contains("params.template_id"),
                "expected {} naming params.template_id, got {message}",
                codes::VALID_7000
            );
        });
    }

    /// Spec 09 §9.10.4.1: a `pseudonym_rotation` dict reaches the core
    /// params and round-trips through `from_core_params`; `None` and an
    /// absent key disable rotation; a malformed or invalid value raises
    /// `ValidationError` (`SCP-VALID-7000`) before any context state exists.
    #[test]
    fn params_pseudonym_rotation_parsed_validated_and_projected() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let parse = |rotation: Option<Bound<'_, PyAny>>| {
                let dict = PyDict::new(py);
                dict.set_item("ceiling", vec!["messages:read"]).unwrap();
                dict.set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
                crate::runtime::set_creation_members_for_test(&dict).unwrap();
                if let Some(r) = rotation {
                    dict.set_item("pseudonym_rotation", r).unwrap();
                }
                PyContextParams::from_py_dict(&dict)
            };
            let policy = |pairs: &[(&str, Bound<'_, PyAny>)]| {
                let d = PyDict::new(py);
                for (k, v) in pairs {
                    d.set_item(*k, v).unwrap();
                }
                Some(d.into_any())
            };
            let int = |n: i64| n.into_pyobject(py).unwrap().into_any();
            let flag = |b: bool| b.into_pyobject(py).unwrap().to_owned().into_any();

            assert_eq!(parse(None).unwrap().pseudonym_rotation, None);
            assert_eq!(
                parse(Some(py.None().into_bound(py)))
                    .unwrap()
                    .pseudonym_rotation,
                None
            );

            let parsed = parse(policy(&[
                ("interval_secs", int(3600)),
                ("on_membership_change", flag(true)),
            ]))
            .unwrap();
            let expected = scp_core::context::PseudonymRotationPolicy {
                interval_secs: Some(3600),
                on_membership_change: true,
            };
            assert_eq!(parsed.pseudonym_rotation, Some(expected));
            let core =
                super::build_core_context_params(&parsed, &scp_did::DID::from("did:dht:creator"))
                    .unwrap();
            assert_eq!(core.pseudonym_rotation, Some(expected));
            assert_eq!(
                PyContextParams::from_core_params(&core).pseudonym_rotation,
                Some(expected)
            );
            let getter = parsed.pseudonym_rotation(py).unwrap().unwrap();
            let interval: Option<u64> = getter
                .get_item("interval_secs")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(interval, Some(3600));

            // Malformed, and well-formed but invalid under §9.10.4.1 (no
            // trigger; interval under 600): each raises ValidationError with
            // SCP-VALID-7000.
            for bad in [
                Some(int(5)),
                policy(&[("interval_secs", int(3600))]),
                policy(&[
                    ("interval_sec", int(3600)),
                    ("on_membership_change", flag(false)),
                ]),
                policy(&[
                    ("interval_secs", int(-1)),
                    ("on_membership_change", flag(true)),
                ]),
                policy(&[("on_membership_change", flag(false))]),
                policy(&[
                    ("interval_secs", int(599)),
                    ("on_membership_change", flag(true)),
                ]),
            ] {
                let err = parse(bad).expect_err("must reject");
                assert!(
                    err.is_instance_of::<crate::error::ValidationError>(py),
                    "expected ValidationError, got {err}"
                );
                let message = err.value(py).to_string();
                assert!(
                    message.starts_with(&format!("[{}]", codes::VALID_7000)),
                    "expected {}, got {message}",
                    codes::VALID_7000
                );
            }
        });
    }

    #[test]
    fn params_defaults_match_spec() {
        let p = default_params();
        assert_eq!(p.mode, "encrypted");
        assert_eq!(p.ceiling_policy, "immutable");
        assert_eq!(p.promotion_policy, "no_promotion");
        assert!(p.template_id.is_none());
        assert!(p.economic_policy.is_none());
    }

    #[test]
    fn params_mode_broadcast() {
        let p = PyContextParams {
            mode: "broadcast".to_owned(),
            ..default_params()
        };
        assert_eq!(p.mode, "broadcast");
    }

    #[test]
    fn params_ceiling_policy_governed() {
        let p = PyContextParams {
            ceiling_policy: "governed".to_owned(),
            ..default_params()
        };
        assert_eq!(p.ceiling_policy, "governed");
    }

    #[test]
    fn params_promotion_policy_promotable() {
        let p = PyContextParams {
            promotion_policy: "promotable".to_owned(),
            ..default_params()
        };
        assert_eq!(p.promotion_policy, "promotable");
    }

    #[test]
    fn params_template_id_present() {
        let p = PyContextParams {
            template_id: Some("PublicBroadcast".to_owned()),
            ..default_params()
        };
        assert_eq!(p.template_id.as_deref(), Some("PublicBroadcast"));
    }

    #[test]
    fn params_economic_policy_present() {
        let json = r#"{"locked":false,"cost_schedule":{}}"#;
        let p = PyContextParams {
            economic_policy: Some(json.to_owned()),
            ..default_params()
        };
        assert_eq!(p.economic_policy.as_deref(), Some(json));
    }

    #[test]
    fn valid_template_ids_constant_covers_all_variants() {
        // Ensure every entry in VALID_TEMPLATE_IDS is non-empty and unique.
        let set: std::collections::HashSet<&str> = VALID_TEMPLATE_IDS.iter().copied().collect();
        assert_eq!(
            set.len(),
            VALID_TEMPLATE_IDS.len(),
            "duplicate template IDs"
        );
        for id in VALID_TEMPLATE_IDS {
            assert!(!id.is_empty(), "empty template ID in VALID_TEMPLATE_IDS");
        }
    }

    #[test]
    fn params_repr_includes_new_fields() {
        let p = PyContextParams {
            mode: "broadcast".to_owned(),
            ceiling_policy: "governed".to_owned(),
            promotion_policy: "promotable".to_owned(),
            template_id: Some("Coordination".to_owned()),
            economic_policy: Some("{}".to_owned()),
            ..default_params()
        };
        let repr = p.__repr__();
        assert!(repr.contains("broadcast"), "repr should include mode");
        assert!(
            repr.contains("governed"),
            "repr should include ceiling_policy"
        );
        assert!(
            repr.contains("promotable"),
            "repr should include promotion_policy"
        );
        assert!(
            repr.contains("Coordination"),
            "repr should include template_id"
        );
    }

    // -----------------------------------------------------------------------
    // PyContextHandle metadata getter tests (spec §5.7, issue #109)
    // -----------------------------------------------------------------------

    #[test]
    fn handle_exposes_mode() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-1".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                mode: "broadcast".to_owned(),
                ..default_params()
            },
        );
        assert_eq!(handle.mode(), "broadcast");
    }

    #[test]
    fn handle_exposes_ceiling_policy() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-2".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                ceiling_policy: "governed".to_owned(),
                ..default_params()
            },
        );
        assert_eq!(handle.ceiling_policy(), "governed");
    }

    #[test]
    fn handle_exposes_promotion_policy() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-3".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                promotion_policy: "promotable".to_owned(),
                ..default_params()
            },
        );
        assert_eq!(handle.promotion_policy(), "promotable");
    }

    #[test]
    fn handle_exposes_template_id_none() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-4".to_owned(),
            "did:test:creator".to_owned(),
            default_params(),
        );
        assert!(handle.template_id().is_none());
    }

    #[test]
    fn handle_exposes_template_id_some() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-5".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                template_id: Some("BilateralEphemeral".to_owned()),
                ..default_params()
            },
        );
        assert_eq!(handle.template_id(), Some("BilateralEphemeral"));
    }

    #[test]
    fn handle_exposes_economic_policy_none() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-6".to_owned(),
            "did:test:creator".to_owned(),
            default_params(),
        );
        assert!(handle.economic_policy().is_none());
    }

    #[test]
    fn handle_exposes_economic_policy_some() {
        let json = r#"{"locked":true}"#;
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-7".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                economic_policy: Some(json.to_owned()),
                ..default_params()
            },
        );
        assert_eq!(handle.economic_policy(), Some(json));
    }

    #[test]
    fn handle_repr_includes_mode() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-repr".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                mode: "broadcast".to_owned(),
                ..default_params()
            },
        );
        let repr = handle.__repr__().unwrap();
        assert!(repr.contains("broadcast"), "repr should include mode");
    }

    #[test]
    fn handle_defaults_encrypted_immutable_no_promotion() {
        let handle = PyContextHandle::new(
            &__bi(),
            "ctx-defaults".to_owned(),
            "did:test:creator".to_owned(),
            default_params(),
        );
        assert_eq!(handle.mode(), "encrypted");
        assert_eq!(handle.ceiling_policy(), "immutable");
        assert_eq!(handle.promotion_policy(), "no_promotion");
        assert!(handle.template_id().is_none());
        assert!(handle.economic_policy().is_none());
    }

    // -----------------------------------------------------------------------
    // Economic policy bridge tests (#334)
    // -----------------------------------------------------------------------

    #[test]
    fn set_economic_policy_always_rejects_requires_governance() {
        // Mint the handle off the instance that refuses the set, so the
        // affinity check passes and the governance refusal is what errors
        // (not `SCP-PERM-3030`).
        let scp = crate::scp::PyScp::new_in_memory_for_test();
        let mut handle = PyContextHandle::new(
            scp.bridge_instance(),
            "ctx-econ-1".to_owned(),
            "did:test:creator".to_owned(),
            default_params(),
        );

        let json = r#"{"locked":false,"cost_schedule":{"currency":"USD","per_message":"1","per_outlet_call":null,"per_join":null,"per_period":null,"per_byte_stored":null},"payment_adapters":[],"pricing_formula":null,"payee":"did:dht:z6MkPayee"}"#;
        let err = scp
            .set_economic_policy(&mut handle, json)
            .expect_err("direct set must be rejected — use governance");
        pyo3::prepare_freethreaded_python();
        pyo3::Python::with_gil(|py| {
            assert!(
                err.is_instance_of::<pyo3::exceptions::PyPermissionError>(py),
                "{err}"
            );
        });
        assert!(
            err.to_string().contains("must go through governance"),
            "{err}"
        );
        assert!(handle.params.economic_policy.is_none());
    }

    #[test]
    fn get_economic_policy_none() {
        // The handle must be stamped with the same bridge instance that
        // services the `get_economic_policy` call; otherwise
        // `pyscp_check_handle!` rejects it with `SCP-PERM-3030`.
        let scp = crate::scp::PyScp::new_in_memory_for_test();
        let handle = PyContextHandle::new(
            &scp.inner,
            "ctx-econ-3".to_owned(),
            "did:test:creator".to_owned(),
            default_params(),
        );
        let result = scp
            .get_economic_policy(&handle)
            .expect("handle is default-instance");
        assert!(result.is_none());
    }

    #[test]
    fn get_economic_policy_some() {
        let json = r#"{"locked":false,"cost_schedule":{"currency":"USD","per_message":"1","per_outlet_call":null,"per_join":null,"per_period":null,"per_byte_stored":null},"payment_adapters":[],"pricing_formula":null,"payee":"did:dht:z6MkPayee"}"#;
        let scp = crate::scp::PyScp::new_in_memory_for_test();
        let handle = PyContextHandle::new(
            &scp.inner,
            "ctx-econ-4".to_owned(),
            "did:test:creator".to_owned(),
            PyContextParams {
                economic_policy: Some(json.to_owned()),
                ..default_params()
            },
        );
        let result = scp
            .get_economic_policy(&handle)
            .expect("handle is default-instance");
        assert_eq!(result.as_deref(), Some(json));
    }

    // -----------------------------------------------------------------------
    // Role state sync after governance (#560)
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // Direct-execute trust boundary (governance quorum-bypass fix)
    //
    // `GovernanceCommand::ExecuteGovernanceAction` carries ONLY a proposal id
    // (never a caller-supplied proposal/action/status/executor). The runtime
    // resolves the authoritative proposal from the context actor's OWN
    // quorum-validated governance engine and stamps the tracked proposer as the
    // executor; a caller cannot fabricate an `Approved` proposal or
    // substitute an action. These tests exercise that boundary directly:
    // executing an id the engine never tracked is rejected, and the rejection
    // leaves context state untouched.
    //
    // The "action substitution" facet is structurally impossible now: the
    // payload has no action/proposal field for a caller to populate.
    // -----------------------------------------------------------------------

    /// Executing an unknown/fabricated proposal id is rejected (the engine
    /// never tracked it) — the forgery path.
    #[test]
    fn direct_execute_rejects_untracked_proposal_id() {
        crate::init_runtime().ok();
        let creator = "did:key:z6MkCreatorForgery1";
        let (bi, ctx_id) = setup_singleadmin_ctx(creator, "exec-forgery");

        // A proposal id that was never proposed/tracked by the engine.
        let fabricated = [0xABu8; 32];
        let result = test_dispatch_execute_by_id(&bi, &ctx_id, fabricated);
        let err = result.expect_err("executing an untracked proposal id must be rejected");
        assert!(
            matches!(err, scp_core::context::ContextError::PermissionDenied(_)),
            "untracked proposal must be PermissionDenied, got: {err:?}"
        );
        let msg = format!("{err}");
        assert!(
            msg.contains("not tracked"),
            "rejection should name the untracked proposal: {msg}"
        );
        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// A rejected direct-execute leaves context membership/role state unchanged
    /// — the forgery cannot apply a phantom action as a side effect.
    #[test]
    fn direct_execute_rejection_does_not_mutate_state() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let creator = "did:key:z6MkCreatorForgery2";
            let victim = "did:key:z6MkVictimNeverAdded";
            let (bi, ctx_id) = setup_singleadmin_ctx(creator, "exec-forgery-state");

            // Snapshot membership before the forged execute.
            assert!(
                !crate::runtime::live_role_state(py, &bi, &ctx_id)
                    .unwrap()
                    .members()
                    .contains(victim),
                "victim must not be a member before the forged execute"
            );

            let fabricated = [0x11u8; 32];
            let result = test_dispatch_execute_by_id(&bi, &ctx_id, fabricated);
            assert!(
                result.is_err(),
                "forged direct-execute must be rejected, got: {result:?}"
            );

            // Membership must be unchanged: no phantom AddMember took effect.
            assert!(
                !crate::runtime::live_role_state(py, &bi, &ctx_id)
                    .unwrap()
                    .members()
                    .contains(victim),
                "rejected forgery must not have added the victim as a member"
            );
            crate::runtime::remove_context(&bi, &ctx_id);
        });
    }

    // -----------------------------------------------------------------------
    // context_close teardown ordering (close auth honored before FFI removal)
    // -----------------------------------------------------------------------

    /// A `context_close` that fails authorization (the initiator lacks the
    /// `ContextClose` capability) MUST return an error AND leave the FFI
    /// bridge state intact, so the context remains usable through this bridge
    /// instance. The `CloseContext` dispatch is performed BEFORE the FFI
    /// state is removed; only a successful (or idempotently already-closed)
    /// close removes the state.
    #[test]
    fn unauthorized_close_leaves_ffi_state_intact() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let ctx_id = format!("close-auth-{}", uuid::Uuid::new_v4());
            let creator = "did:key:z6MkCloseCreator1";
            let intruder = "did:key:z6MkCloseIntruder1";

            // Use the SAME bridge instance for FFI-state registration, actor
            // creation, the handle stamp, and the `context_close` call — the
            // handle-affinity check rejects a mismatched instance.
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = scp.inner.clone();

            crate::runtime::register_context(&bi, &ctx_id, creator, &[]).unwrap();
            let _host = crate::runtime::register_host_custody_for_test(&bi, creator);
            let sup = crate::runtime::supervisor(&bi).unwrap();
            let rt = crate::runtime().unwrap();
            rt.block_on(sup.create_context(
                ctx_id.clone(),
                scp_core::context::ContextParams {
                    ceiling: vec![scp_core::context::roles::Capability::MessagesRead],
                    ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator))
                },
                scp_did::DID(creator.to_owned()),
                None,
                Vec::new(),
            ))
            .unwrap();

            // Mint the handle off the same instance and mark it active so the
            // close passes the bridge-side state gate and reaches the dispatch.
            let handle =
                PyContextHandle::new(&bi, ctx_id.clone(), creator.to_owned(), default_params());
            "active".clone_into(&mut handle.state.lock().unwrap());

            // The intruder is not a member and holds no `ContextClose`
            // capability → the actor close handler rejects with
            // `PermissionDenied`.
            let result = scp.context_close(py, &handle, intruder);
            assert!(
                result.is_err(),
                "unauthorized close must be rejected by the supervisor"
            );

            // The FFI bridge state must still be present — the context is usable
            // through the bridge. `with_context` succeeding proves the state was
            // not torn down by the failed close.
            crate::runtime::with_context(&bi, &ctx_id, |st| {
                assert_eq!(
                    st.event_log.context_id(),
                    ctx_id,
                    "FFI bridge state must survive a failed close"
                );
                Ok(())
            })
            .expect("FFI bridge state must remain registered after a failed close");

            // The bridge handle state must also remain "active" (the failed
            // close returned before the transition to "closed").
            assert_eq!(*handle.state.lock().unwrap(), "active");

            crate::runtime::remove_context(&bi, &ctx_id);
        });
    }

    // -----------------------------------------------------------------------
    // Invitation evaluation (#614)
    // -----------------------------------------------------------------------

    #[test]
    fn evaluate_invitation_rejects_invalid_inviter_did() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            let result = eval_invitation(
                "{}",
                "", // empty DID
                "did:dht:z6MkLocal",
                None,
                None,
            );
            assert!(result.is_err());
        });
    }

    #[test]
    fn evaluate_invitation_rejects_invalid_params_json() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            let result = eval_invitation(
                "not valid json",
                "did:dht:z6MkBob",
                "did:dht:z6MkLocal",
                None,
                None,
            );
            assert!(result.is_err());
        });
    }

    #[test]
    fn evaluate_invitation_prompt_without_policy() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            // Use serde to produce a valid ContextParams JSON.
            let params = scp_core::context::ContextParams::for_test();
            let params_json = serde_json::to_string(&params).unwrap();
            let result = eval_invitation(
                &params_json,
                "did:dht:z6MkBob",
                "did:dht:z6MkLocal",
                None,
                None,
            );
            match &result {
                Ok(v) => assert_eq!(v, "prompt_agent"),
                Err(e) => panic!("expected Ok, got Err: {e}"),
            }
        });
    }

    // -- Governance action string validation (#1601) --

    #[test]
    fn governance_action_script_tag_in_role_name_rejected() {
        let action = scp_core::context::governance::GovernanceAction::AddMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            role: "<script>alert('xss')</script>".to_owned(),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(
            err.to_string().contains("HTML-special character"),
            "expected HTML-special rejection, got: {err}"
        );
    }

    // -------------------------------------------------------------------
    // Consequence event conversion tests (#1531, #1593, #1594)
    // -------------------------------------------------------------------

    #[test]
    fn convert_consequence_triggered_event_format() {
        use scp_core::context::membership::ContextEvent;

        let event = ContextEvent::ConsequenceTriggered {
            context_id: "ctx-test-123".to_owned(),
            member_did: scp_did::DID("did:dht:z6MkBob".to_owned()),
            rule_index: 2,
            trigger_type: "velocity".to_owned(),
            action_type: "mute".to_owned(),
        };

        let (sender, payload, ts) = super::convert_context_event(event);
        assert_eq!(sender, "scp:system");
        assert!(ts > 0.0, "timestamp must be positive");

        let payload_str = String::from_utf8(payload).unwrap();
        assert!(
            payload_str.contains("consequence_triggered:"),
            "payload must contain consequence_triggered prefix"
        );
        assert!(
            payload_str.contains("member=did:dht:z6MkBob"),
            "payload must contain member DID"
        );
        assert!(
            payload_str.contains("rule=2"),
            "payload must contain rule index"
        );
        assert!(
            payload_str.contains("trigger=velocity"),
            "payload must contain trigger type"
        );
        assert!(
            payload_str.contains("action=mute"),
            "payload must contain action type"
        );
        assert!(
            payload_str.contains("context=ctx-test-123"),
            "payload must contain context ID"
        );
    }

    #[test]
    fn governance_action_control_chars_in_reason_rejected() {
        let action = scp_core::context::governance::GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: Some("bad\0actor".to_owned()),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(
            err.to_string().contains("control character"),
            "expected control char rejection, got: {err}"
        );
    }

    #[test]
    fn convert_consequence_enforced_event_format() {
        use scp_core::context::membership::ContextEvent;

        let event = ContextEvent::ConsequenceEnforced {
            context_id: "ctx-test-456".to_owned(),
            member_did: scp_did::DID("did:dht:z6MkAlice".to_owned()),
            action_type: "restrict_write".to_owned(),
            success: true,
        };

        let (sender, payload, _ts) = super::convert_context_event(event);
        assert_eq!(sender, "scp:system");

        let payload_str = String::from_utf8(payload).unwrap();
        assert!(
            payload_str.contains("consequence_enforced:"),
            "payload must contain consequence_enforced prefix"
        );
        assert!(
            payload_str.contains("member=did:dht:z6MkAlice"),
            "payload must contain member DID"
        );
        assert!(
            payload_str.contains("action=restrict_write"),
            "payload must contain action type"
        );
        assert!(
            payload_str.contains("success=true"),
            "payload must contain success flag"
        );
    }

    // -------------------------------------------------------------------
    // Consequence rules in context params tests (#1531, #1593)
    // -------------------------------------------------------------------

    #[test]
    fn consequence_rules_in_context_params_accepted() {
        let consequence_json = r#"[{"trigger":"MessageVelocity","action":{"Enforcement":"SuspendAccess"},"threshold":5,"window":{"secs":3600,"nanos":0}}]"#;
        let p = PyContextParams {
            consequence_rules: Some(consequence_json.to_owned()),
            ..default_params()
        };
        assert_eq!(
            p.consequence_rules.as_deref(),
            Some(consequence_json),
            "consequence_rules should be stored in params"
        );

        // Verify it flows through to core context params.
        let core_params =
            super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator")).unwrap();
        assert!(
            !core_params.consequence_rules.is_empty(),
            "consequence_rules should parse into non-empty vec"
        );
    }

    // -------------------------------------------------------------------
    // Lifecycle gates read the supervisor actor, not the handle string
    // -------------------------------------------------------------------

    /// Builds a bridge instance, a supervisor context, and a handle whose
    /// cached `state` string reads `"active"`.
    ///
    /// A caller reaches every lifecycle-gated entry point through such a
    /// handle, so each case below starts here and then makes the supervisor's
    /// answer differ from that string.
    fn lifecycle_fixture(prefix: &str, creator_did: &str) -> (crate::scp::PyScp, PyContextHandle) {
        crate::init_runtime().ok();
        let bi = __bi();
        let context_id = format!("{prefix}{}", "0".repeat(56));
        crate::runtime::init_context_manager_for_test(&bi)
            .expect("the test supervisor initializes");
        // Both copies carry every capability in `default_ceiling()`; the close
        // fixture needs the creator's `context:close`.
        let ceiling = super::default_ceiling_strings();
        crate::runtime::register_context(&bi, &context_id, creator_did, &ceiling)
            .expect("fixture registration");
        crate::runtime::create_supervisor_context_for_test(&bi, &context_id, creator_did, &ceiling);

        let handle = active_handle_for(&bi, &context_id, creator_did);
        (
            crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            },
            handle,
        )
    }

    /// Builds a handle for `context_id` whose cached `state` string reads
    /// `"active"`.
    fn active_handle_for(
        bi: &crate::runtime::PyBridgeInstance,
        context_id: &str,
        creator_did: &str,
    ) -> PyContextHandle {
        let params = Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("ceiling", super::default_ceiling_strings())
                .unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            PyContextParams::from_py_dict(&dict).unwrap()
        });
        let handle =
            PyContextHandle::new(bi, context_id.to_owned(), creator_did.to_owned(), params);
        *handle.state.lock().unwrap() = "active".to_owned();
        handle
    }

    /// Closes a context through a SECOND handle, leaving the first handle's
    /// cached string reading `"active"`.
    ///
    /// Two handles on one context is what a caller holds in production — one
    /// per `context_create` or `context_join_from_welcome` call — and a close
    /// through either one writes only that handle's string. A TTL expiry a
    /// supervisor applies on its own timer, a migration, and an actor poison
    /// leave every handle's string stale the same way; this fixture reproduces
    /// that divergence with the bridge's own entry point rather than by writing
    /// supervisor state directly.
    fn close_context_behind_the_handle(
        py: Python<'_>,
        scp: &crate::scp::PyScp,
        handle: &PyContextHandle,
        creator_did: &str,
    ) {
        let closer = active_handle_for(&scp.inner, &handle.context_id, creator_did);
        scp.context_close(py, &closer, creator_did)
            .expect("fixture close");
        assert_eq!(
            *handle.state.lock().unwrap(),
            "active",
            "the fixture depends on the first handle's string staying stale"
        );
    }

    /// A failed `CloseContext` dispatch fails the close with the code of the
    /// dispatch error converted through `ScpPyError::from`, and a dropped
    /// reply fails it with `SCP-CTX-2000`.
    #[test]
    fn close_dispatch_that_fails_returns_its_code() {
        use scp_core::context::ContextError as CE;
        for (error, code) in [
            (CE::ContextNotRegistered("ctx".to_owned()), codes::CTX_2001),
            (CE::ContextPoisoned("ctx".to_owned()), codes::CTX_2134),
            (CE::ActorCrashed("ctx".to_owned()), codes::CTX_2135),
            (
                CE::PermissionDenied("no context:close".to_owned()),
                codes::PERM_3001,
            ),
        ] {
            let err = super::check_close_dispatch_outcome(Ok(Err(error)))
                .expect_err("a failed dispatch must fail the close");
            assert!(
                err.to_string().starts_with(&format!("[{code}]")),
                "expected {code}, got: {err}"
            );
        }

        let (tx, rx) =
            tokio::sync::oneshot::channel::<Result<scp_core::context::ttl::CloseResult, CE>>();
        drop(tx);
        let dropped = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(rx);
        let undelivered = super::check_close_dispatch_outcome(dropped)
            .expect_err("a dispatch that lost its reply must fail the close");
        assert!(
            matches!(
                &undelivered,
                crate::error::ScpPyError::ContextError { code, .. } if code == codes::CTX_2000
            ),
            "undelivered dispatch reported: {undelivered}"
        );

        super::check_close_dispatch_outcome(Ok(Ok(scp_core::context::ttl::CloseResult {
            should_generate_summary: false,
            should_schedule_key_destruction: false,
        })))
        .expect("a successful dispatch must go on to the release");
    }

    /// `close_decision` dispatches for `Active`, releases without a dispatch
    /// when no actor serves the context or the supervisor reports `Closed`,
    /// `Expired` or `Tombstoned`, refuses `Poisoned` with `SCP-CTX-2134`, and
    /// refuses every other state by name with `SCP-CTX-2017`.
    ///
    /// The `match` below has no wildcard, so a new `ContextState` variant fails
    /// to compile here until this table states its outcome.
    #[test]
    fn close_decision_answers_every_lifecycle_state() {
        use scp_core::context::ContextState;
        assert_eq!(
            super::close_decision("ctx", None).expect("no actor must not refuse"),
            super::CloseDecision::SkipDispatch,
            "an id no actor serves must skip the dispatch"
        );
        for state in [
            ContextState::Creating,
            ContextState::Active,
            ContextState::Closing,
            ContextState::Closed,
            ContextState::Expired,
            ContextState::MigratingOut,
            ContextState::Tombstoned,
            ContextState::Poisoned,
        ] {
            let outcome = super::close_decision("ctx", Some(&state));
            match state {
                ContextState::Active => assert_eq!(
                    outcome.expect("Active must not refuse"),
                    super::CloseDecision::Dispatch,
                    "Active must dispatch CloseContext"
                ),
                ContextState::Closed | ContextState::Expired | ContextState::Tombstoned => {
                    assert_eq!(
                        outcome.expect("a terminal state must not refuse"),
                        super::CloseDecision::SkipDispatch,
                        "{state:?} must skip the dispatch"
                    );
                }
                ContextState::Creating | ContextState::Closing | ContextState::MigratingOut => {
                    let err = outcome.expect_err("a non-terminal state but Active must refuse");
                    let expected = format!(
                        "[{}] context error: cannot close context in '{}' state",
                        codes::CTX_2017,
                        super::context_state_str(&state)
                    );
                    assert!(
                        err.to_string().starts_with(&expected),
                        "{state:?} reported: {err}"
                    );
                }
                ContextState::Poisoned => {
                    let err = outcome.expect_err("Poisoned must refuse");
                    assert!(
                        err.to_string()
                            .starts_with(&format!("[{}]", codes::CTX_2134)),
                        "Poisoned must refuse with ContextPoisoned: {err}"
                    );
                }
            }
        }
    }

    /// A close of a context the supervisor reports `Closed` succeeds without a
    /// dispatch and releases this bridge's state for the id.
    ///
    /// The caller is an outsider without the `ContextClose` capability, so the
    /// success also shows that no `CloseContext` dispatch ran.
    #[test]
    fn close_releases_a_closed_context_without_a_dispatch() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkClosedReleaseCreator";
            let outsider = "did:dht:z6MkClosedReleaseOutsider";
            let (scp, handle) = lifecycle_fixture("a9", creator);
            close_context_behind_the_handle(py, &scp, &handle, creator);
            scp.finalize_close(py, &handle).expect("finalize_close");
            // The fixture close left a release mark, so the test readmits the id
            // and rebuilds its bridge state in one step.
            crate::runtime::readmit_and_register_ffi_state(&scp.inner, handle.context_id(), &[])
                .expect("re-register the bridge state the fixture close released");
            assert_eq!(
                crate::runtime::read_live_context_state(py, &scp.inner, handle.context_id())
                    .expect("state read"),
                Some(scp_core::context::ContextState::Closed),
                "the fixture must leave the supervisor reporting Closed"
            );

            scp.context_close(py, &handle, outsider)
                .expect("close must release a Closed context");
            assert!(
                !crate::runtime::ffi_state_registry(&scp.inner).contains_key(handle.context_id()),
                "a close of a Closed context must release the bridge state"
            );
            assert_eq!(handle.state().expect("state"), "closed");
        });
    }

    /// A close whose dispatch succeeds finishes, and writes the handle's
    /// cached string, even when that string's lock is poisoned.
    ///
    /// The lock is written after the release, so a close that failed on a
    /// poisoned lock would report an error for a close the supervisor already
    /// ran, and this case would fail.
    #[test]
    fn close_finishes_when_the_handle_state_lock_is_poisoned() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkPoisonedLockCreator";
            let (scp, handle) = lifecycle_fixture("ab", creator);
            let state = Arc::clone(&handle.state);
            std::thread::spawn(move || {
                let _guard = state.lock().unwrap();
                panic!("poison the handle's state lock");
            })
            .join()
            .expect_err("the poisoning thread must panic");
            assert!(
                handle.state.is_poisoned(),
                "the fixture must poison the lock"
            );

            scp.context_close(py, &handle, creator)
                .expect("close must finish on a poisoned state lock");
            assert!(
                !crate::runtime::ffi_state_registry(&scp.inner).contains_key(handle.context_id()),
                "the close must release the bridge state"
            );
            assert_eq!(
                *handle
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                "closed"
            );
        });
    }

    /// A close whose lifecycle read reports `Expired` or `Tombstoned` succeeds
    /// without a dispatch and releases this bridge's state for the id.
    ///
    /// The id has no actor, so a `CloseContext` dispatch would fail with
    /// `SCP-CTX-2001`, and a refusal would fail the call: either change to
    /// `close_decision` fails this case.
    #[test]
    fn close_releases_an_expired_or_tombstoned_context_without_a_dispatch() {
        pyo3::Python::with_gil(|py| {
            for (prefix, state) in [
                ("b1", scp_core::context::ContextState::Expired),
                ("b2", scp_core::context::ContextState::Tombstoned),
            ] {
                crate::init_runtime().ok();
                let bi = __bi();
                let creator = "did:dht:z6MkTerminalReleaseCreator";
                let context_id = format!("{prefix}{}", "0".repeat(56));
                crate::runtime::init_context_manager_for_test(&bi)
                    .expect("the test supervisor initializes");
                crate::runtime::register_context(&bi, &context_id, creator, &[])
                    .expect("fixture registration");
                let handle = active_handle_for(&bi, &context_id, creator);
                let sup =
                    std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));

                super::close_context_on(py, &bi, &handle, creator, &sup, Some(&state))
                    .unwrap_or_else(|e| panic!("close must release a {state:?} context: {e}"));
                assert!(
                    !crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                    "a close of a {state:?} context must release the bridge state"
                );
                assert_eq!(handle.state().expect("state"), "closed");
            }
        });
    }

    /// Every lifecycle-gated entry point refuses once the supervisor reports a
    /// context in its closing window, even though the handle still reads
    /// `"active"`.
    ///
    /// A gate reading `handle.state` passes all five of these calls, so
    /// reverting any one of them to that string fails this case.
    ///
    /// The state each gate reports is `"closing"`, not `"closed"`: a close
    /// enters the cooperative closing window of ADR-008, the context
    /// lifecycle state machine, and the bridge writes `"closed"` into the
    /// closing handle's own cached string. Those two
    /// vocabularies differing is what a live read surfaces and a cached read
    /// hides.
    /// Fails if `context_leave` returns an error, skips the `MemberLeft`
    /// delivery, or leaves the receive channel open when the sender-key
    /// rotation the leave obliges fails: the leave has completed, and the
    /// rotation stays pending in the runtime (spec 09 §9.16.9 "A rotation
    /// that fails").
    #[test]
    fn leave_completes_when_its_rotation_fails() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkLeaveRotationCreator";
            let member = "did:dht:z6MkLeaveRotationMember";
            let (scp, handle) = lifecycle_fixture("a3", creator);
            let sup = Arc::clone(crate::runtime::supervisor(&scp.inner).unwrap());
            let rt = crate::runtime().unwrap();
            rt.block_on(sup.test_insert_member(
                &handle.context_id,
                scp_did::DID(member.to_owned()),
                "member",
            ))
            .expect("record the member");
            let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
            let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));
            crate::runtime::with_context(&scp.inner, &handle.context_id, |ctx| {
                ctx.message_tx = Some(tx);
                ctx.message_rx = Some(Arc::clone(&rx_arc));
                Ok(())
            })
            .unwrap();
            rt.block_on(sup.test_arm_rotation_failure(&handle.context_id))
                .expect("arm the rotation failure");

            scp.context_leave(py, &handle, member)
                .expect("the leave completes although its rotation fails");

            let delivered: Vec<String> = rt.block_on(async {
                let mut rx = rx_arc.lock().await;
                let mut out = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    out.push(String::from_utf8_lossy(&msg.payload).into_owned());
                }
                out
            });
            assert!(
                delivered.iter().any(|p| p.starts_with("member_left")),
                "MemberLeft is delivered: {delivered:?}"
            );
            let closed = crate::runtime::with_context(&scp.inner, &handle.context_id, |ctx| {
                Ok(ctx.message_tx.is_none())
            })
            .unwrap();
            assert!(closed, "the receive channel is closed");
        });
    }

    #[test]
    fn lifecycle_gates_refuse_a_context_the_supervisor_closed() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkLifecycleGateCreator";
            let member = "did:dht:z6MkLifecycleGateMember";

            let (scp, handle) = lifecycle_fixture("a1", creator);
            close_context_behind_the_handle(py, &scp, &handle, creator);

            let join = scp
                .context_join(py, &handle, member, None)
                .expect_err("join must refuse a closed context");
            assert!(
                join.to_string()
                    .contains("cannot join context in 'closing'")
                    && join.to_string().contains(codes::CTX_2013),
                "join reported: {join}"
            );

            let leave = scp
                .context_leave(py, &handle, member)
                .expect_err("leave must refuse a closed context");
            assert!(
                leave
                    .to_string()
                    .contains("cannot leave context in 'closing'")
                    && leave.to_string().contains(codes::CTX_2015),
                "leave reported: {leave}"
            );

            let send = Python::with_gil(|py| {
                let payload = pyo3::types::PyBytes::new(py, b"hello");
                scp.context_send(py, &handle, creator, payload.as_any(), None)
                    .expect_err("send must refuse a closed context")
            });
            assert!(
                send.to_string()
                    .contains("cannot send to context in 'closing'")
                    && send.to_string().contains(codes::CTX_2019),
                "send reported: {send}"
            );

            let receive = scp
                .context_receive(py, &handle)
                .err()
                .expect("receive must refuse a closed context");
            assert!(
                receive
                    .to_string()
                    .contains("cannot receive from context in 'closing'")
                    && receive.to_string().contains(codes::CTX_2021),
                "receive reported: {receive}"
            );

            // Close refuses the closing window too.
            let close = scp
                .context_close(py, &handle, creator)
                .expect_err("close must refuse a context inside its closing window");
            assert!(
                close
                    .to_string()
                    .contains("cannot close context in 'closing'")
                    && close.to_string().contains(codes::CTX_2017),
                "close reported: {close}"
            );
        });
    }

    /// A `CloseContext` dispatch that fails releases none of the context's
    /// bridge state, even when the supervisor no longer reports the context
    /// `Active`.
    ///
    /// The context sits in its closing window, and the close is handed an
    /// `Active` first read, so it dispatches, and the dispatch fails while the
    /// supervisor reports `Closing`. A close that released on a failed
    /// dispatch removes the bridge state here and fails this case.
    #[test]
    fn close_whose_dispatch_fails_keeps_bridge_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkFailedDispatchCreator";
            let (scp, handle) = lifecycle_fixture("c1", creator);
            close_context_behind_the_handle(py, &scp, &handle, creator);
            // The fixture close left a release mark, so the test readmits the id
            // and rebuilds its bridge state in one step.
            crate::runtime::readmit_and_register_ffi_state(&scp.inner, handle.context_id(), &[])
                .expect("re-register the bridge state the fixture close released");
            assert_eq!(
                crate::runtime::read_live_context_state(py, &scp.inner, handle.context_id())
                    .expect("state read"),
                Some(scp_core::context::ContextState::Closing),
                "the fixture must leave the supervisor reporting Closing"
            );
            let sup =
                std::sync::Arc::clone(crate::runtime::supervisor(&scp.inner).expect("supervisor"));

            let err = super::close_context_on(
                py,
                &scp.inner,
                &handle,
                creator,
                &sup,
                Some(&scp_core::context::ContextState::Active),
            )
            .expect_err("a close whose dispatch fails must fail");
            assert!(
                err.to_string().contains(codes::CTX_2001),
                "close reported: {err}"
            );
            assert!(
                crate::runtime::ffi_state_registry(&scp.inner).contains_key(handle.context_id()),
                "a failed dispatch must keep the bridge state"
            );
            assert_eq!(handle.state().expect("state"), "active");
        });
    }

    /// A close that skips its dispatch refuses, and releases nothing, when the
    /// supervisor reports the context `Active` on the read after the skip.
    #[test]
    fn close_keeps_bridge_state_of_a_context_reported_active_after_the_skip() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkReadmittedCloseCreator";
            let (scp, handle) = lifecycle_fixture("c2", creator);
            let sup =
                std::sync::Arc::clone(crate::runtime::supervisor(&scp.inner).expect("supervisor"));

            let err = super::close_context_on(py, &scp.inner, &handle, creator, &sup, None)
                .expect_err("an Active re-read must fail the close");
            assert!(
                err.to_string().contains("returned to Active")
                    && err.to_string().contains(codes::CTX_2017),
                "close reported: {err}"
            );
            assert!(
                crate::runtime::ffi_state_registry(&scp.inner).contains_key(handle.context_id()),
                "an Active re-read must keep the bridge state"
            );
            assert_eq!(handle.state().expect("state"), "active");
        });
    }

    /// `release_context_unless_readmitted` keeps the state of a context the
    /// supervisor reports `Active`, and removes it for a context no actor
    /// serves and for one in its closing window.
    #[test]
    fn release_unless_readmitted_keeps_only_an_active_context() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkReleaseUnlessReadmitted";
            let (scp, active) = lifecycle_fixture("c3", creator);
            let sup =
                std::sync::Arc::clone(crate::runtime::supervisor(&scp.inner).expect("supervisor"));
            let registry = || crate::runtime::ffi_state_registry(&scp.inner);

            assert!(
                !crate::runtime::release_context_unless_readmitted(
                    py,
                    &scp.inner,
                    &sup,
                    active.context_id()
                ),
                "an Active context must not be released"
            );
            assert!(registry().contains_key(active.context_id()));

            let absent = format!("c4{}", "0".repeat(56));
            crate::runtime::register_context(&scp.inner, &absent, creator, &[])
                .expect("fixture registration");
            assert!(
                crate::runtime::release_context_unless_readmitted(py, &scp.inner, &sup, &absent),
                "a context no actor serves must be released"
            );
            assert!(!registry().contains_key(&absent));

            close_context_behind_the_handle(py, &scp, &active, creator);
            // The fixture close left a release mark, so the test readmits the id
            // and rebuilds its bridge state in one step.
            crate::runtime::readmit_and_register_ffi_state(&scp.inner, active.context_id(), &[])
                .expect("re-register the bridge state the fixture close released");
            assert!(
                crate::runtime::release_context_unless_readmitted(
                    py,
                    &scp.inner,
                    &sup,
                    active.context_id()
                ),
                "a Closing context must be released"
            );
            assert!(!registry().contains_key(active.context_id()));
        });
    }

    /// `release_context_unless_readmitted` removes this bridge's state and
    /// returns `true` when the lifecycle re-read fails, here because the
    /// context's actor does not answer (SCP-CTX-2130).
    #[test]
    #[cfg(feature = "testing")]
    fn release_unless_readmitted_releases_on_a_failed_re_read() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkReleaseOnFailedReRead";
            let context_id = format!("c5{}", "0".repeat(56));
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            crate::runtime::register_context(&bi, &context_id, creator, &[])
                .expect("fixture registration");
            crate::runtime::create_supervisor_context_for_test(
                &bi,
                &context_id,
                creator,
                &super::default_ceiling_strings(),
            );
            let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            sup.test_make_actor_unreachable(&context_id);

            let read_err = crate::runtime::read_live_context_state_on(
                py,
                std::sync::Arc::clone(&sup),
                &context_id,
            )
            .expect_err("the re-read of an unreachable actor must fail");
            assert!(
                read_err.to_string().contains("SCP-CTX-2130"),
                "the re-read must fail with the actor-busy code, got: {read_err}"
            );

            assert!(
                crate::runtime::release_context_unless_readmitted(py, &bi, &sup, &context_id),
                "a failed re-read must release"
            );
            assert!(
                !crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                "a failed re-read must remove this bridge's state"
            );
        });
    }

    /// A close refuses a context the supervisor holds in the cooperative
    /// closing window of ADR-008, the context lifecycle state machine, and
    /// releases none of that context's bridge state.
    ///
    /// `ttl::close_context` drives `Active` -> `Closing` and the context stays
    /// there until a separate `FinalizeClose` command runs, so `Closing` is not
    /// terminal. `context_close` refuses it before any capability read, so the refusal does not depend on who calls: the outsider this
    /// test uses and the creator get the same answer, and this test proves the
    /// state refusal, not a capability check.
    #[test]
    fn close_refuses_a_closing_context_and_keeps_its_bridge_state() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkClosingWindowCreator";
            let outsider = "did:dht:z6MkClosingWindowOutsider";

            let (scp, handle) = lifecycle_fixture("a5", creator);
            // A close through a second handle leaves the supervisor in `Closing`
            // and releases the bridge state, so re-register the state: this case
            // asks what a close does to a LIVE entry, not to an absent one.
            close_context_behind_the_handle(py, &scp, &handle, creator);
            // The fixture close left a release mark, so the test readmits the id
            // and rebuilds its bridge state in one step.
            crate::runtime::readmit_and_register_ffi_state(&scp.inner, handle.context_id(), &[])
                .expect("re-register the bridge state the fixture close released");
            assert_eq!(
                crate::runtime::read_live_context_state(py, &scp.inner, handle.context_id())
                    .expect("state read"),
                Some(scp_core::context::ContextState::Closing),
                "the fixture must leave the supervisor inside the cooperative closing window"
            );

            let err = scp
                .context_close(py, &handle, outsider)
                .expect_err("close must refuse a context inside its closing window");
            assert!(
                err.to_string()
                    .contains("cannot close context in 'closing'")
                    && err.to_string().contains(codes::CTX_2017),
                "close reported: {err}"
            );
            assert!(
                crate::runtime::ffi_state_registry(&scp.inner).contains_key(handle.context_id()),
                "a refused close must leave the bridge state registered"
            );
            assert_eq!(
                *handle.state.lock().unwrap(),
                "active",
                "a refused close must not write the handle's cached string"
            );
        });
    }

    /// A close of a context whose actor the supervisor despawned succeeds
    /// idempotently and releases the bridge state for that id.
    ///
    /// A TTL expiry despawns the actor once the expiry is durable, and the
    /// handle's cached string still reads `"active"`. The close already
    /// happened, so `context_close` skips the supervisor dispatch and releases
    /// the `FfiBridgeState`.
    #[test]
    fn close_after_the_supervisor_despawned_the_actor_releases_bridge_state() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkDespawnedCloseCreator";
            let context_id = format!("a3{}", "0".repeat(56));
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            crate::runtime::register_context(&bi, &context_id, creator, &[])
                .expect("fixture registration");
            // No `create_supervisor_context_for_test`: this context has no actor,
            // which is the state a completed TTL expiry leaves behind.
            assert!(crate::runtime::ffi_state_registry(&bi).contains_key(&context_id));

            let handle = active_handle_for(&bi, &context_id, creator);
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };

            scp.context_close(py, &handle, creator)
                .expect("close of a despawned context must succeed idempotently");
            assert!(
                !crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                "close must release the bridge state for a despawned context"
            );
            assert_eq!(handle.state().expect("state"), "closed");

            // A second close stays idempotent: no state to release, no error.
            scp.context_close(py, &handle, creator)
                .expect("a repeated close must stay idempotent");
        });
    }

    /// Persists a supervisor context, despawns its actor, and marks the id
    /// released on this bridge, the state `restore_context` and
    /// `restore_all_contexts` start from in the tests below.
    fn marked_persisted_context(
        py: Python<'_>,
        prefix: &str,
    ) -> (std::sync::Arc<crate::runtime::PyBridgeInstance>, String) {
        crate::init_runtime().ok();
        let bi = __bi();
        let context_id = format!("{prefix}{}", "0".repeat(64 - prefix.len()));
        crate::runtime::init_context_manager_for_test(&bi)
            .expect("the test supervisor initializes");
        // A restore acts as the node identity and loads its wrapping key from
        // its custody (spec 09 §9.16.1), so the node identity keeps a
        // registered custody, as a host's own identity does.
        let _host =
            crate::runtime::register_host_custody_for_test(&bi, "did:test:pyo3-bridge-test");
        crate::runtime::create_supervisor_context_for_test(
            &bi,
            &context_id,
            "did:dht:z6MkRestoreMarkedCreator",
            &["messages:read".to_owned()],
        );
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
        let rt = crate::runtime().expect("runtime");
        assert!(rt.block_on(sup.despawn_actor(&context_id)));
        crate::runtime::release_context_unless_readmitted(py, &bi, &sup, &context_id);
        assert!(crate::runtime::lock_release_marks(&bi).contains_key(&context_id));
        (bi, context_id)
    }

    /// `restore_context` of an id this bridge marked released returns success
    /// and leaves the id unmarked.
    #[test]
    fn restore_of_a_marked_context_succeeds_and_clears_the_mark() {
        pyo3::Python::with_gil(|py| {
            let (bi, context_id) = marked_persisted_context(py, "a4");
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };
            scp.restore_context(py, &context_id)
                .expect("restoring a marked persisted context must succeed");
            assert!(!crate::runtime::lock_release_marks(&bi).contains_key(&context_id));
        });
    }

    /// `restore_all_contexts` lists an id this bridge marked released and
    /// leaves it unmarked.
    #[test]
    fn restore_all_of_a_marked_context_clears_the_mark() {
        pyo3::Python::with_gil(|py| {
            let (bi, context_id) = marked_persisted_context(py, "a5");
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };
            let restored = scp
                .restore_all_contexts(py)
                .expect("restoring persisted contexts must succeed");
            assert!(restored.contains(&context_id), "{restored}");
            assert!(!crate::runtime::lock_release_marks(&bi).contains_key(&context_id));
        });
    }

    /// Shuts `scp` down with the GIL released and asserts that the shutdown
    /// drained every context actor and closed the store before it returned.
    ///
    /// A test whose instance started context actors calls this before it
    /// returns. Dropping the instance only signals cancellation: the actors
    /// then run their final drains on runtime threads after the test has
    /// reported `ok`, and the instance's connection fence fences them at
    /// process exit (spec §17.6, Connections at Process Exit), so a write a
    /// drain had not committed is lost. This helper proves the drain
    /// finished first.
    #[cfg(feature = "testing")]
    fn shut_down_and_drain(py: Python<'_>, scp: &crate::scp::PyScp) {
        use scp_ffi_common::bridge_instance::{BridgeInstanceCore as _, ShutdownOutcome};
        let rt = crate::runtime().expect("runtime");
        let inner = Arc::clone(&scp.inner);
        let outcome =
            py.allow_threads(|| rt.block_on(inner.shutdown(std::time::Duration::from_secs(10))));
        assert!(
            matches!(outcome, Ok(ShutdownOutcome::GracefulWithin { .. })),
            "the shutdown must drain every actor and close the store: {outcome:?}"
        );
    }

    #[cfg(feature = "testing")]
    const SLOW_AGREE_PY: &std::ffi::CStr = c"
import threading
from fake_custody import P256Custody

class SlowAgreeCustody(P256Custody):
    # Signals when an HPKE dh_agree starts, holds it until the test sets
    # release_agree, signals that the hold is over, then answers with the
    # P-256 ECDH of its key. release_agree starts set, so setup agrees
    # without holding; the test clears it before the agree it watches.

    def __init__(self):
        super().__init__()
        self.agree_started = threading.Event()
        self.release_agree = threading.Event()
        self.release_agree.set()
        self.agree_done = threading.Event()

    def dh_agree(self, key_id, peer_public):
        if self._types.get(key_id) == 'hpke-p256':
            self.agree_started.set()
            if not self.release_agree.wait(120.0):
                raise RuntimeError('the test never released the agree')
            self.agree_done.set()
        return super().dh_agree(key_id, peer_public)
";

    /// Alice's side of the two-thread test: her instance, her Python host,
    /// and her DID.
    #[cfg(feature = "testing")]
    struct SlowAgreeAlice {
        scp: crate::scp::PyScp,
        host: Py<PyAny>,
        did: String,
        /// The `SQLCipher` directory `scp` stores in, removed on drop.
        _dir: tempfile::TempDir,
    }

    /// Alice, with every key in a [`SLOW_AGREE_PY`] host.
    #[cfg(feature = "testing")]
    fn slow_agree_alice() -> SlowAgreeAlice {
        // A host custody identity needs storage that persists (spec §17.3).
        let dir = tempfile::tempdir().expect("alice's storage directory");
        let scp = crate::scp::PyScp {
            inner: Arc::new(
                crate::runtime::PyBridgeInstance::sqlite_for_test(dir.path())
                    .expect("alice's SQLCipher storage"),
            ),
        };
        Python::with_gil(|py| {
            crate::custody::test_fakes::fake_custody_module(py);
            let host = PyModule::from_code(py, SLOW_AGREE_PY, c"slow_agree.py", c"slow_agree")
                .expect("slow-agree host compiles")
                .getattr("SlowAgreeCustody")
                .and_then(|cls| cls.call0())
                .expect("slow-agree host")
                .unbind();
            let did = scp
                .identity_create_with_custody(py, host.clone_ref(py))
                .expect("alice's identity over the Python host")
                .did()
                .to_owned();
            SlowAgreeAlice {
                scp,
                host,
                did,
                _dir: dir,
            }
        })
    }

    /// Bob creates X and adds Alice, whose join opens the Welcome through her
    /// host; then Bob sends `hello alice`. Returns X's id, Alice's handle, and
    /// what Bob published after creating X: the add's Commit, his
    /// `KeyResponse` sealed to Alice's wrapping key, and his message.
    #[cfg(feature = "testing")]
    fn bob_adds_alice_and_sends(
        alice: &SlowAgreeAlice,
    ) -> (String, PyContextHandle, Vec<Vec<u8>>, crate::scp::PyScp) {
        let bob = crate::scp::PyScp::new_in_memory_for_test();
        // One DHT for both instances, so each resolves the other's DID.
        crate::runtime::set_resolver_dht_client(
            &bob.inner,
            crate::runtime::resolver_dht_client(&alice.scp.inner).expect("alice's DHT client"),
        );
        let bob_did = Python::with_gil(|py| {
            bob.identity_create(py, "in_memory", None)
                .expect("bob's identity")
                .did()
                .to_owned()
        });
        // Built after Bob's identity, so his supervisor resolves DIDs; it
        // sends into a capture, so the test holds the exact bytes.
        let sent = scp_core::context::supervisor::ContextSendCapture::default();
        crate::runtime::init_context_manager_for_test_with_transport(
            &bob.inner,
            &bob_did,
            sent.transport(),
        )
        .expect("the test supervisor initializes");
        let (ctx_id, alice_handle) = Python::with_gil(|py| {
            let params = PyDict::new(py);
            params.set_item("mode", "encrypted").unwrap();
            let ceiling = [
                "messages:read",
                "messages:write",
                "role:assign",
                "member:invite",
            ];
            let ceiling = [&ceiling[..], &["governance:propose", "governance:vote"]].concat();
            params.set_item("ceiling", ceiling).unwrap();
            params
                .set_item(
                    "governance",
                    crate::runtime::single_admin_governance_for_test(py),
                )
                .unwrap();
            crate::runtime::set_creation_members_for_test(&params).unwrap();
            let bob_handle = bob
                .context_create(py, &bob_did, &params)
                .expect("bob creates X");
            // What Bob published before Alice's epoch never reaches her.
            drop(sent.take());
            let ctx_id = bob_handle.context_id.clone();
            let (reservation, key_package) = alice
                .scp
                .reserve_key_package(py, &alice.did)
                .expect("alice reserves a KeyPackage");
            let invite = bob
                .invite_member(
                    py,
                    ctx_id.clone(),
                    bob_did.clone(),
                    alice.did.clone(),
                    key_package,
                )
                .expect("bob invites alice");
            let alice_handle = alice
                .scp
                .context_join_from_welcome(py, alice.did.clone(), invite.bundle, reservation)
                .expect("alice joins X from the Welcome");
            // No relay carries Alice's routing announcement in this test.
            bob.context_seed_peer_pseudonym(py, &bob_handle, &alice.did, &[0x41; 32])
                .expect("bob learns alice's routing pseudonym");
            let hello = pyo3::types::PyBytes::new(py, b"hello alice");
            bob.context_send(py, &bob_handle, &bob_did, hello.as_any(), None)
                .expect("bob sends");
            (ctx_id, alice_handle)
        });
        let published = sent.take();
        (ctx_id, alice_handle, published, bob)
    }

    /// Alice receives in X as a local member holding her access key, through
    /// `Supervisor::test_admit_joined_member`, which says why no production
    /// path does this yet.
    #[cfg(feature = "testing")]
    fn make_alice_a_receiving_member(
        rt: &tokio::runtime::Runtime,
        alice: &SlowAgreeAlice,
        bob: &crate::scp::PyScp,
        ctx_id: &str,
    ) {
        let alice_sup =
            Arc::clone(crate::runtime::supervisor(&alice.scp.inner).expect("supervisor"));
        let bob_sup = Arc::clone(crate::runtime::supervisor(&bob.inner).expect("supervisor"));
        rt.block_on(alice_sup.test_admit_joined_member(&bob_sup, ctx_id, &alice.did))
            .expect("alice receives as a member of X");
    }

    /// Delivers each payload to the actor for `ctx_id` from a runtime task
    /// through `Supervisor::test_deliver_incoming`, as a relay subscription
    /// would, so no host thread carries the delivery.
    #[cfg(feature = "testing")]
    fn deliver_from_a_runtime_task(
        rt: &'static tokio::runtime::Runtime,
        sup: Arc<scp_core::context::supervisor::Supervisor>,
        ctx_id: String,
        deliveries: Vec<Vec<u8>>,
    ) -> (
        std::thread::JoinHandle<()>,
        std::sync::mpsc::Receiver<
            Vec<
                Result<
                    scp_core::context::actor::commands::DeliverOutcome,
                    scp_core::context::ContextError,
                >,
            >,
        >,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let outcomes = rt.block_on(rt.spawn(async move {
                let mut outcomes = Vec::new();
                for envelope_bytes in deliveries {
                    let outcome = sup
                        .test_deliver_incoming(&ctx_id, envelope_bytes)
                        .await
                        .expect("alice's actor takes the delivery and replies");
                    outcomes.push(outcome);
                }
                outcomes
            }));
            let _ = tx.send(outcomes.expect("delivery task"));
        });
        (thread, rx)
    }

    /// Waits for `who` until `deadline`; the caller holds no GIL meanwhile.
    #[cfg(feature = "testing")]
    fn recv_by<T>(rx: &std::sync::mpsc::Receiver<T>, deadline: std::time::Instant, who: &str) -> T {
        use std::sync::mpsc::RecvTimeoutError;
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(v) => v,
            Err(RecvTimeoutError::Timeout) => panic!("{who} did not finish by the deadline"),
            Err(RecvTimeoutError::Disconnected) => panic!("{who} panicked"),
        }
    }

    /// Waits up to 60 s on the Python `threading.Event` `event` and returns
    /// whether it was set.
    #[cfg(feature = "testing")]
    fn wait_for_event(py: Python<'_>, event: &Py<PyAny>) -> bool {
        event
            .bind(py)
            .call_method1("wait", (60.0,))
            .and_then(|set| set.extract::<bool>())
            .expect("wait on a Python event")
    }

    /// Spec 09 §9.16.1 with a host custody: Alice's wrapping key lives in a
    /// Python callback custody, so the actor turn that opens Bob's sender-key
    /// `KeyResponse` waits on the Python `dh_agree`. While that callback is
    /// held, a second host thread holding the GIL asks the same actor for its
    /// member count. The test releases the callback only once that request
    /// sits in the actor's mailbox behind the agree turn, so the two waits
    /// overlap by construction, with no timed sleep. The count waits with the
    /// GIL released, so the released callback takes the GIL, answers, and the
    /// `KeyResponse` installs Bob's key: Bob's message opens for Alice and the
    /// count answers after the turn. Were the count to wait holding the GIL,
    /// neither the test's release nor the callback could take it, and the
    /// `KeyResponse` would fail after the 30 s custody timeout.
    #[test]
    #[cfg(feature = "testing")]
    fn python_callback_custody_answers_a_key_response_while_another_thread_waits_on_the_actor() {
        use scp_core::context::actor::commands::DeliverOutcome;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        let rt = crate::runtime().expect("runtime");
        let alice = slow_agree_alice();
        let (ctx_id, alice_handle, published, bob) = bob_adds_alice_and_sends(&alice);
        let [commit, key_response, message]: [Vec<u8>; 3] =
            published.try_into().unwrap_or_else(|p: Vec<Vec<u8>>| {
                panic!(
                    "bob publishes a Commit, a KeyResponse and a message: {}",
                    p.len()
                )
            });
        make_alice_a_receiving_member(rt, &alice, &bob, &ctx_id);
        // The join may already have called the host; from here every HPKE
        // agree is held until the test releases it.
        let [agree_started, release_agree, agree_done] =
            ["agree_started", "release_agree", "agree_done"].map(|name| {
                Python::with_gil(|py| {
                    let event = alice.host.bind(py).getattr(name).expect(name);
                    event.call_method0("clear").expect("reset the event");
                    event.unbind()
                })
            });

        // Thread A delivers Bob's three payloads to Alice's actor. It sends
        // each only after the previous one is answered, so while the agree
        // turn runs, A queues nothing behind it.
        let alice_sup =
            Arc::clone(crate::runtime::supervisor(&alice.scp.inner).expect("supervisor"));
        let deliveries = vec![commit, key_response, message];
        let (thread_a, a_rx) =
            deliver_from_a_runtime_task(rt, Arc::clone(&alice_sup), ctx_id.clone(), deliveries);

        // Thread B: once the callback has started, ask the same actor for its
        // member count while holding the GIL.
        let (b_tx, b_rx) = std::sync::mpsc::channel();
        let b_scp = crate::scp::PyScp {
            inner: Arc::clone(&alice.scp.inner),
        };
        let b_agree_started = Python::with_gil(|py| agree_started.clone_ref(py));
        let thread_b = std::thread::spawn(move || {
            let count = Python::with_gil(|py| {
                let started = wait_for_event(py, &b_agree_started);
                assert!(started, "alice's actor calls the Python dh_agree");
                let is_set = |event: &Py<PyAny>| {
                    event
                        .bind(py)
                        .call_method0("is_set")
                        .and_then(|set| set.extract::<bool>())
                        .expect("agree_done.is_set")
                };
                assert!(
                    !is_set(&agree_done),
                    "thread B asks while the agree is held"
                );
                let count = b_scp.context_member_count(py, &alice_handle);
                assert!(is_set(&agree_done), "the count waited for the agree turn");
                count
            });
            let _ = b_tx.send(count.map_err(|e| e.to_string()));
        });

        // Release the agree only once B's request waits in the mailbox. The
        // count is read only after the agree has started: before that, A's
        // own deliveries can sit in the mailbox. From then on the agree turn
        // runs and A queues nothing, so a waiting command is B's, and B waits
        // on the held turn.
        let started = Python::with_gil(|py| wait_for_event(py, &agree_started));
        assert!(started, "alice's actor calls the Python dh_agree");
        let deadline =
            scp_ffi_common::deadline::deadline_after(std::time::Duration::from_secs(120))
                .into_std();
        while alice_sup.test_queued_commands(&ctx_id).unwrap_or(0) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "thread B's member count never reached alice's mailbox"
            );
            std::thread::yield_now();
        }
        Python::with_gil(|py| {
            release_agree
                .bind(py)
                .call_method0("set")
                .expect("release the agree");
        });

        let count = recv_by(&b_rx, deadline, "thread B");
        let outcomes = recv_by(&a_rx, deadline, "thread A");
        thread_a.join().expect("thread A");
        thread_b.join().expect("thread B");

        assert_eq!(count.expect("member count"), Some(2));
        let [commit, key_response, message]: [_; 3] =
            outcomes.try_into().expect("three deliveries");
        // Alice already holds the Commit's epoch through her Welcome.
        assert!(commit.is_err(), "alice rejects the Commit she joined past");
        assert!(
            matches!(key_response, Ok(DeliverOutcome::Handled)),
            "{key_response:?}"
        );
        // Bob's message opens only under his sender key, so it opening shows
        // the KeyResponse installed that key. Alice never saw the message Bob
        // sent when he created X (sequence 1), so this one (sequence 2) may be
        // held in her reorder buffer rather than surfaced; a surfaced message
        // is Bob's. Expect `Application` alone once the issue "A joiner holds
        // the first post-join message from each existing sender as a false
        // sequence gap" is fixed.
        match &message {
            Ok(DeliverOutcome::Handled) => {}
            Ok(DeliverOutcome::Application((plaintext, _sender))) => {
                assert_eq!(plaintext.as_slice(), b"hello alice");
            }
            other => panic!("bob's message opens under his installed sender key: {other:?}"),
        }
        drop(alice_sup);
        Python::with_gil(|py| {
            shut_down_and_drain(py, &alice.scp);
            shut_down_and_drain(py, &bob);
        });
    }

    /// `PyScp::suspend` writes every context's snapshot when the calling
    /// thread runs no tokio runtime, as a Python caller's thread does. The
    /// test deletes the context's stored snapshot first, so only the
    /// suspend's flush can put it back.
    #[test]
    #[cfg(feature = "testing")]
    fn suspend_from_a_thread_with_no_runtime_flushes_every_context() {
        use crate::runtime::{PyBridgeInstance, SqliteKeyMaterial, StorageConfig};
        use scp_ffi_common::bridge_instance::{BridgeInstanceCore as _, ShutdownOutcome};
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "precondition: the test thread runs no tokio runtime"
        );
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().expect("init_runtime");
        let rt = crate::runtime().expect("runtime");
        let tmp = tempfile::tempdir().expect("tempdir");
        let scp = crate::scp::PyScp {
            inner: Arc::new(
                PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
                    path: tmp.path().to_path_buf(),
                    key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x6Cu8; 32])),
                })
                .expect("SQLCipher open must succeed"),
            ),
        };
        let did = Python::with_gil(|py| {
            scp.identity_create(py, "in_memory", None)
                .expect("identity_create")
                .did()
                .to_owned()
        });
        let ctx_id = format!("suspend-flush-{}", uuid::Uuid::new_v4());
        crate::runtime::init_context_manager(&scp.inner, &did)
            .expect("the test supervisor initializes");
        let sup = Arc::clone(crate::runtime::supervisor(&scp.inner).expect("supervisor"));
        rt.block_on(sup.create_context(
            ctx_id.clone(),
            scp_core::context::ContextParams {
                ceiling: vec![scp_core::context::roles::Capability::MessagesRead],
                ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(did.as_str()))
            },
            scp_did::DID(did),
            None,
            Vec::new(),
        ))
        .expect("create_context");
        drop(sup);
        let persistence = scp
            .inner
            .core
            .persistence_arc_clone()
            .expect("a SQLCipher instance carries persistence");
        rt.block_on(persistence.delete_context(&ctx_id))
            .expect("delete_context must succeed");
        assert!(
            rt.block_on(persistence.load_context(&ctx_id))
                .expect("load_context must succeed")
                .is_none(),
            "precondition: the store holds no snapshot of the context"
        );

        Python::with_gil(|py| scp.suspend(py, 10_000)).expect("suspend must flush and succeed");

        assert!(
            rt.block_on(persistence.load_context(&ctx_id))
                .expect("load_context must succeed")
                .is_some(),
            "suspend must write the context's snapshot"
        );
        assert!(scp.inner.core.is_suspended(), "suspend must take effect");
        drop(persistence);
        let outcome =
            rt.block_on(Arc::clone(&scp.inner).shutdown(std::time::Duration::from_secs(10)));
        assert!(
            matches!(outcome, Ok(ShutdownOutcome::GracefulWithin { .. })),
            "the shutdown must drain every actor and close the store: {outcome:?}"
        );
    }

    /// Spec 09 §9.16.1, fail-closed restore order: after a restart, a context
    /// whose owner's identity is not yet loaded does not restore, because the
    /// owner's wrapping key lives in that identity's custody. `restore_context`
    /// refuses with the `WrappingKeyCustodyUnavailable` text and
    /// `restore_all_contexts` leaves the context out; once the identity is
    /// registered again, `restore_all_contexts` restores it.
    #[test]
    #[cfg(feature = "testing")]
    fn restore_all_contexts_before_identity_load_fails_with_wrapping_custody_unavailable() {
        use crate::runtime::{PyBridgeInstance, SqliteKeyMaterial, StorageConfig};
        use scp_ffi_common::bridge_instance::BridgeInstanceCore as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        let rt = crate::runtime().expect("runtime");
        let tmp = tempfile::tempdir().expect("tempdir");
        let open = || {
            Arc::new(
                PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
                    path: tmp.path().to_path_buf(),
                    key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x6Bu8; 32])),
                })
                .expect("SQLCipher open must succeed"),
            )
        };

        let first = crate::scp::PyScp { inner: open() };
        let did = Python::with_gil(|py| {
            first
                .identity_create(py, "in_memory", None)
                .expect("identity_create")
                .did()
                .to_owned()
        });
        let ctx_id = format!("restore-order-{}", uuid::Uuid::new_v4());
        crate::runtime::init_context_manager(&first.inner, &did)
            .expect("the test supervisor initializes");
        let sup = Arc::clone(crate::runtime::supervisor(&first.inner).expect("supervisor"));
        rt.block_on(sup.create_context(
            ctx_id.clone(),
            scp_core::context::ContextParams {
                ceiling: vec![scp_core::context::roles::Capability::MessagesRead],
                ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(did.as_str()))
            },
            scp_did::DID(did.clone()),
            None,
            Vec::new(),
        ))
        .expect("create_context");
        drop(sup);
        // The identity's custody outlives the process, as a platform custody
        // would; the next instance only learns of it when the app loads it.
        let (_, entry) = first
            .inner
            .identity_registry
            .remove(&did)
            .expect("the creator is registered");
        rt.block_on(Arc::clone(&first.inner).shutdown(std::time::Duration::from_secs(10)))
            .expect("shutdown must release the store");
        drop(first);

        let reopened = crate::scp::PyScp { inner: open() };
        crate::runtime::init_context_manager(&reopened.inner, &did)
            .expect("the test supervisor initializes");
        let unavailable =
            scp_core::context::ContextError::WrappingKeyCustodyUnavailable.to_string();
        Python::with_gil(|py| {
            let err = reopened
                .restore_context(py, &ctx_id)
                .expect_err("restore before the owner's identity is loaded fails closed");
            assert!(err.to_string().contains(&unavailable), "{err}");
            let restored = reopened
                .restore_all_contexts(py)
                .expect("restore_all_contexts returns the contexts it restored");
            assert!(!restored.contains(&ctx_id), "{restored}");
            let sup = Arc::clone(crate::runtime::supervisor(&reopened.inner).expect("supervisor"));
            assert_eq!(
                rt.block_on(sup.member_count(&ctx_id)),
                None,
                "no actor runs without the owner's wrapping key"
            );

            crate::runtime::register_identity(&reopened.inner, &did, entry);
            let restored = reopened
                .restore_all_contexts(py)
                .expect("restore_all_contexts after the identity is loaded");
            assert!(restored.contains(&ctx_id), "{restored}");
            drop(sup);
            shut_down_and_drain(py, &reopened);
        });
    }

    /// `context_import` of an id this bridge marked released returns the id
    /// and leaves it unmarked.
    #[test]
    #[cfg(feature = "testing")]
    fn import_of_a_marked_context_succeeds_and_clears_the_mark() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();

        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);
            let creator = scp
                .identity_create(py, "in_memory", None)
                .expect("identity_create")
                .did()
                .to_owned();

            let ctx_id = format!("import-marked-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(&bi, &ctx_id, &creator, &[])
                .expect("fixture registration");
            let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            let rt = crate::runtime().expect("runtime");
            rt.block_on(sup.create_context(
                ctx_id.clone(),
                scp_core::context::ContextParams {
                    ceiling: vec![
                        scp_core::context::params::Capability::new("messages:read")
                            .expect("known capability"),
                    ],
                    ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                        creator.as_str(),
                    ))
                },
                scp_did::DID(creator.clone()),
                None,
                Vec::new(),
            ))
            .expect("create_context");
            let exported = scp.context_export(py, &ctx_id).expect("context_export");

            assert!(rt.block_on(sup.despawn_actor(&ctx_id)));
            assert!(crate::runtime::release_context_unless_readmitted(
                py, &bi, &sup, &ctx_id
            ));
            assert!(crate::runtime::lock_release_marks(&bi).contains_key(&ctx_id));

            let imported = scp
                .context_import(py, &exported, &creator)
                .expect("importing a marked context must succeed");
            assert_eq!(imported, ctx_id);
            assert!(
                !crate::runtime::lock_release_marks(&bi).contains_key(&ctx_id),
                "the import must clear the release mark"
            );
        });
    }

    /// A close refuses a context whose actor the supervisor still holds but
    /// this bridge could not reach, and releases none of that context's bridge
    /// state.
    ///
    /// `Supervisor::read_context_state` answered `None` both for a context the
    /// supervisor holds no actor for and for an actor whose mailbox send
    /// failed or whose reply never arrived, so a close reading that form
    /// treated a saturated or wedged actor as proof that the close already
    /// happened. It then skipped the `CloseContext` dispatch, which carries
    /// the only `ContextClose` capability check on this path, released the
    /// `FfiBridgeState` — the outlet handlers, the receive-channel sender, the
    /// event log, the nonce tracker, the revocation list — for every identity
    /// sharing the bridge instance, and returned success while the supervisor
    /// still served the context as `Active`.
    #[test]
    #[cfg(feature = "testing")]
    fn close_refuses_a_context_whose_actor_this_bridge_cannot_reach() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkUnreachableActorCreator";
            let context_id = format!("a6{}", "0".repeat(56));
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            crate::runtime::register_context(&bi, &context_id, creator, &[])
                .expect("fixture registration");
            crate::runtime::create_supervisor_context_for_test(
                &bi,
                &context_id,
                creator,
                &super::default_ceiling_strings(),
            );

            let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            sup.test_make_actor_unreachable(&context_id);

            let handle = active_handle_for(&bi, &context_id, creator);
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };

            let err = scp
                .context_close(py, &handle, creator)
                .expect_err("a close must refuse a context whose actor did not answer");
            assert!(
                err.to_string().contains("SCP-CTX-2130"),
                "the refusal must report the actor-busy code, got: {err}"
            );
            assert!(
                crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                "a refused close must leave the bridge state registered"
            );
            assert_eq!(
                *handle.state.lock().unwrap(),
                "active",
                "a refused close must not write the handle's cached string"
            );
        });
    }

    /// A close refuses a context whose actor the crash watchdog is respawning,
    /// and a context whose last respawn failed below the poison threshold, and
    /// releases none of either context's bridge state.
    ///
    /// Neither context has a registered actor, and both still exist: the
    /// watchdog re-registers the first when its respawn finishes, and the
    /// supervisor classifies both as crashed (ADR-049 §10). A close that read
    /// the missing actor as proof that the close already happened skipped the
    /// `CloseContext` dispatch, which carries the only `ContextClose`
    /// capability check on this path, and released the bridge state for every
    /// identity sharing the bridge instance.
    #[test]
    #[cfg(feature = "testing")]
    fn close_refuses_a_context_the_crash_watchdog_has_not_recovered() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkCrashedCloseCreator";
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };

            for (prefix, mid_respawn) in [("a7", true), ("a8", false)] {
                let context_id = format!("{prefix}{}", "0".repeat(56));
                crate::runtime::register_context(&bi, &context_id, creator, &[])
                    .expect("fixture registration");
                crate::runtime::create_supervisor_context_for_test(
                    &bi,
                    &context_id,
                    creator,
                    &super::default_ceiling_strings(),
                );
                let tokio_rt = crate::runtime().expect("tokio runtime");
                if mid_respawn {
                    tokio_rt.block_on(sup.test_hold_context_mid_respawn(&context_id));
                } else {
                    tokio_rt.block_on(sup.test_fail_context_respawn(&context_id));
                }

                let handle = active_handle_for(&bi, &context_id, creator);
                let err = scp
                    .context_close(py, &handle, creator)
                    .expect_err("a close must refuse a context the watchdog has not recovered");
                assert!(
                    err.to_string().contains("SCP-CTX-2135"),
                    "the refusal must report the actor-crashed code (mid_respawn={mid_respawn}), \
                 got: {err}"
                );
                assert!(
                    crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                    "a refused close must leave the bridge state registered (mid_respawn={mid_respawn})"
                );
                assert_eq!(
                    *handle.state.lock().unwrap(),
                    "active",
                    "a refused close must not write the handle's cached string"
                );
            }
        });
    }

    /// A close of a poisoned context refuses and keeps the bridge state for
    /// that id.
    ///
    /// The crash watchdog poisons a context once its actor exhausts the
    /// respawn budget (ADR-049 §10) and despawns the actor, so the supervisor
    /// reports `Poisoned` from its sticky poison flag and no actor answers.
    /// `Poisoned` is not terminal: the operator's `clear_poison` respawns the
    /// actor as `Active`. The creator, who holds `context:close`, gets the same
    /// refusal: no capability check can run without an actor.
    #[test]
    #[cfg(feature = "testing")]
    fn close_refuses_a_poisoned_context_and_keeps_its_bridge_state() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkPoisonedCloseCreator";
            let context_id = format!("a4{}", "0".repeat(56));
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            crate::runtime::register_context(&bi, &context_id, creator, &[])
                .expect("fixture registration");
            crate::runtime::create_supervisor_context_for_test(
                &bi,
                &context_id,
                creator,
                &super::default_ceiling_strings(),
            );
            assert!(crate::runtime::ffi_state_registry(&bi).contains_key(&context_id));

            let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            crate::runtime()
                .expect("tokio runtime")
                .block_on(sup.test_poison_context(&context_id));
            assert_eq!(
                crate::runtime::read_live_context_state(py, &bi, &context_id).expect("state read"),
                Some(scp_core::context::ContextState::Poisoned),
                "the fixture must leave the supervisor reporting Poisoned"
            );

            let handle = active_handle_for(&bi, &context_id, creator);
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };

            let err = scp
                .context_close(py, &handle, creator)
                .expect_err("close of a poisoned context must refuse");
            assert!(
                err.to_string().contains(codes::CTX_2134),
                "a poisoned context must refuse with ContextPoisoned: {err}"
            );
            assert!(
                crate::runtime::ffi_state_registry(&bi).contains_key(&context_id),
                "a refused close must keep the bridge state for a poisoned context"
            );
            assert_eq!(
                handle.state().expect("state"),
                "active",
                "a refused close must not write the handle's cached string"
            );
        });
    }

    /// A context no supervisor actor serves fails every lifecycle gate closed.
    ///
    /// A handle can name a context no actor serves, such as one the supervisor
    /// never spawned an actor for (this fixture's case), while the handle's
    /// cached string still reads `"active"`. `Supervisor::read_context_state_checked`
    /// answers `None` only for an id with no actor and no crash-window signal;
    /// a poisoned or mid-respawn actor reads as `SCP-CTX-2134` or
    /// `SCP-CTX-2135` instead and is not this case. No gate infers "active"
    /// from an absent answer.
    #[test]
    fn lifecycle_gates_fail_closed_without_a_supervisor_actor() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = __bi();
            let creator = "did:dht:z6MkNoActorCreator";
            let context_id = format!("a2{}", "0".repeat(56));
            crate::runtime::init_context_manager_for_test(&bi)
                .expect("the test supervisor initializes");
            crate::runtime::register_context(&bi, &context_id, creator, &[])
                .expect("fixture registration");
            // No `create_supervisor_context_for_test`: this context has no actor.

            let handle = active_handle_for(&bi, &context_id, creator);
            let scp = crate::scp::PyScp {
                inner: std::sync::Arc::clone(&bi),
            };

            // Each refusal carries the gate's own code, not the generic
            // `SCP-CTX-2001`, so a caller branching on the per-operation code sees
            // it.
            let member = "did:dht:z6MkNoActorMember";
            let join = scp
                .context_join(py, &handle, member, None)
                .expect_err("join must refuse a context no actor serves");
            let leave = scp
                .context_leave(py, &handle, member)
                .expect_err("leave must refuse a context no actor serves");
            let send = Python::with_gil(|py| {
                let payload = pyo3::types::PyBytes::new(py, b"hello");
                scp.context_send(py, &handle, creator, payload.as_any(), None)
                    .expect_err("send must refuse a context no actor serves")
            });
            let receive = scp
                .context_receive(py, &handle)
                .err()
                .expect("receive must refuse a context no actor serves");
            for (name, err, code) in [
                ("join", join, codes::CTX_2013),
                ("leave", leave, codes::CTX_2015),
                ("send", send, codes::CTX_2019),
                ("receive", receive, codes::CTX_2021),
            ] {
                let text = err.to_string();
                assert!(
                    text.contains("has no live supervisor state")
                        && text.contains(code)
                        && !text.contains(codes::CTX_2001),
                    "{name} reported: {text}"
                );
            }
        });
    }

    /// Every lifecycle gate admits its operation while the supervisor reports
    /// `Active`.
    ///
    /// Without this case the refusal cases would also pass for a gate that
    /// refused every call. Join, leave and send can still fail after their
    /// gate on work this fixture does not set up, so each of those calls is
    /// checked for the absence of every refusal its gate can produce rather
    /// than for success: "context must be 'active'" for a non-`Active` state,
    /// "has no live supervisor state" for an absent actor, and `SCP-CTX-2134`
    /// or `SCP-CTX-2135` for a poisoned or crashed one.
    #[test]
    fn lifecycle_gates_admit_an_active_context() {
        fn assert_admitted<T>(name: &str, result: PyResult<T>) {
            if let Err(err) = result {
                let text = err.to_string();
                assert!(
                    !text.contains("context must be 'active'")
                        && !text.contains("has no live supervisor state")
                        && !text.contains(codes::CTX_2134)
                        && !text.contains(codes::CTX_2135),
                    "{name} was refused by its lifecycle gate: {text}"
                );
            }
        }

        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkActiveGateCreator";
            let member = "did:dht:z6MkActiveGateMember";
            let (scp, handle) = lifecycle_fixture("a3", creator);

            assert_admitted("join", scp.context_join(py, &handle, member, None));
            let send = Python::with_gil(|py| {
                let payload = pyo3::types::PyBytes::new(py, b"hello");
                scp.context_send(py, &handle, creator, payload.as_any(), None)
            });
            assert_admitted("send", send);
            scp.context_receive(py, &handle)
                .expect("receive must pass the gate for an active context");
            assert_admitted("leave", scp.context_leave(py, &handle, member));
        });
    }

    /// Every lifecycle gate refuses a context the crash watchdog poisoned with
    /// `SCP-CTX-2134` `ContextPoisoned`, the code ADR-049 §10 makes the
    /// authoritative poison signal, and not with the gate's own code.
    ///
    /// The handle still reads `"active"`, so a gate reading that string admits
    /// all four calls, and a gate that relabels `Poisoned` with its own code
    /// fails the code assertion. `lifecycle_gates_refuse_a_context_the_supervisor_closed`
    /// is the case that keeps the gate's own code for a non-poisoned state.
    #[cfg(feature = "testing")]
    #[test]
    fn lifecycle_gates_report_a_poisoned_context_as_context_poisoned() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkPoisonGateCreator";
            let member = "did:dht:z6MkPoisonGateMember";
            let (scp, handle) = lifecycle_fixture("a4", creator);
            let sup = std::sync::Arc::clone(crate::runtime::supervisor(&scp.inner).unwrap());
            crate::runtime()
                .unwrap()
                .block_on(sup.test_poison_context(&handle.context_id));

            let join = scp
                .context_join(py, &handle, member, None)
                .expect_err("join must refuse a poisoned context");
            let leave = scp
                .context_leave(py, &handle, member)
                .expect_err("leave must refuse a poisoned context");
            let send = Python::with_gil(|py| {
                let payload = pyo3::types::PyBytes::new(py, b"hello");
                scp.context_send(py, &handle, creator, payload.as_any(), None)
                    .expect_err("send must refuse a poisoned context")
            });
            let receive = scp
                .context_receive(py, &handle)
                .err()
                .expect("receive must refuse a poisoned context");
            for (name, err, gate_code) in [
                ("join", join, codes::CTX_2013),
                ("leave", leave, codes::CTX_2015),
                ("send", send, codes::CTX_2019),
                ("receive", receive, codes::CTX_2021),
            ] {
                let text = err.to_string();
                assert!(
                    text.contains(codes::CTX_2134) && !text.contains(gate_code),
                    "{name} reported: {text}"
                );
            }
        });
    }

    // -------------------------------------------------------------------
    // Ceiling: required and non-empty (construction.md M2)
    // -------------------------------------------------------------------

    /// Build a `PyContextParams` from a Python dict, so a case exercises the
    /// same extraction path `context_create` runs.
    fn params_from_dict(entries: &[(&str, Bound<'_, PyAny>)]) -> PyResult<PyContextParams> {
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            let governance = PyDict::new(py);
            governance.set_item("model", "single_admin")?;
            dict.set_item("governance", governance)?;
            crate::runtime::set_creation_members_for_test(&dict)?;
            for (key, value) in entries {
                dict.set_item(key, value)?;
            }
            PyContextParams::from_py_dict(&dict)
        })
    }

    /// `typed_supervisor_failure` raises `SCP-CTX-2130` for `ContextError::ActorBusy`,
    /// `SCP-CTX-2138` for `ContextError::SupervisorShutDown`, and keeps the
    /// uncoded `RuntimeError` for every variant with no dedicated code, on the
    /// `reserve_key_package`, `context_join_from_welcome` and `invite_member`
    /// failure paths. The custody error table in `error.rs` runs every custody
    /// failure kind through this path.
    #[test]
    fn typed_supervisor_failure_types_busy_and_shutdown() {
        use scp_core::context::ContextError;
        match super::typed_supervisor_error(
            "context_join_from_welcome",
            &ContextError::SupervisorShutDown("spawn context actor".to_owned()),
        ) {
            Some(crate::error::ScpPyError::ContextError { code, .. }) => {
                assert_eq!(code, codes::CTX_2138);
            }
            other => panic!("expected an SCP-CTX-2138 ContextError, got {other:?}"),
        }
        match super::typed_supervisor_error(
            "reserve_key_package",
            &ContextError::ActorBusy("key-package actor".to_owned()),
        ) {
            Some(crate::error::ScpPyError::ContextError { message, code }) => {
                assert_eq!(code, codes::CTX_2130);
                assert!(
                    message.starts_with("reserve_key_package failed: "),
                    "{message}"
                );
            }
            other => panic!("expected an SCP-CTX-2130 ContextError, got {other:?}"),
        }
        assert!(
            super::typed_supervisor_error(
                "context_join_from_welcome",
                &ContextError::MembershipFailed("bad welcome".to_owned()),
            )
            .is_none(),
            "a non-busy failure keeps the uncoded RuntimeError"
        );
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let busy = super::typed_supervisor_failure(
                "invite_member",
                &ContextError::ActorBusy("c".to_owned()),
            );
            assert!(
                busy.is_instance_of::<crate::error::ContextError>(py),
                "ActorBusy raises ContextError, got {busy}"
            );
            assert!(busy.to_string().contains(codes::CTX_2130), "{busy}");
            let other = super::typed_supervisor_failure(
                "invite_member",
                &ContextError::MembershipFailed("x".to_owned()),
            );
            assert!(
                other.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py),
                "a non-busy failure raises RuntimeError, got {other}"
            );
        });
    }

    /// A restore refused because Supervisor shutdown began raises
    /// `ContextError` with `SCP-CTX-2138`, as every error with a dedicated code
    /// raises its typed exception; a failure with no dedicated code raises the
    /// `RuntimeError` naming `SCP-CTX-2064`.
    #[test]
    fn restore_context_failure_keeps_supervisor_shut_down_typed() {
        use scp_core::context::ContextError;
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let shut = super::restore_context_failure(
                "restore_context",
                ContextError::SupervisorShutDown("spawn context actor".to_owned()),
            );
            assert!(
                shut.is_instance_of::<crate::error::ContextError>(py),
                "SupervisorShutDown raises ContextError, got {shut}"
            );
            assert!(shut.to_string().contains(codes::CTX_2138), "{shut}");
            let other = super::restore_context_failure(
                "restore_context",
                ContextError::MembershipFailed("bad snapshot".to_owned()),
            );
            assert!(
                other.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py),
                "a non-shutdown failure raises RuntimeError, got {other}"
            );
            assert!(other.to_string().contains(codes::CTX_2064), "{other}");
        });
    }

    /// `context_create` and `restore_context`, called through the bridge after
    /// the Supervisor's shutdown began, raise `ContextError` with
    /// `SCP-CTX-2138`. A join after shutdown is refused earlier by the
    /// active-context gate (`SCP-CTX-2013`), so its SCP-CTX-2138 path is
    /// reachable only when shutdown begins between that gate and the join.
    #[test]
    fn create_and_restore_after_supervisor_shutdown_raise_ctx_2138() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        let bi_arc = __bi();
        let scp = crate::scp::PyScp {
            inner: std::sync::Arc::clone(&bi_arc),
        };
        crate::runtime::init_context_manager_for_test(&bi_arc)
            .expect("the test supervisor initializes");
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi_arc).unwrap());
        crate::runtime()
            .unwrap()
            .block_on(sup.shutdown_all_contexts());
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("mode", "broadcast").unwrap();
            dict.set_item("memory_scope", "full").unwrap();
            dict.set_item("ceiling", vec!["messages:read"]).unwrap();
            dict.set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
            crate::runtime::set_creation_members_for_test(&dict).unwrap();
            let create = scp
                .context_create(py, "did:dht:z6MkShutDownCreator", &dict)
                .expect_err("a create after shutdown must be refused");
            let restore = scp
                .restore_context(py, &"0".repeat(64))
                .expect_err("a restore after shutdown must be refused");
            for (name, err) in [("restore", restore), ("create", create)] {
                assert!(
                    err.is_instance_of::<crate::error::ContextError>(py),
                    "{name} must raise ContextError, got {err}"
                );
                assert!(err.to_string().contains(codes::CTX_2138), "{name}: {err}");
            }
        });
    }

    /// Asserts `result` is the `ValidationError` carrying `code` and naming
    /// `detail`.
    fn assert_ceiling_required<T>(result: PyResult<T>, code: &str, detail: &str) {
        let Err(err) = result else {
            panic!("expected {code} naming {detail:?}, got Ok");
        };
        Python::with_gil(|py| {
            assert!(
                err.is_instance_of::<crate::error::ValidationError>(py),
                "expected ValidationError, got {err}"
            );
        });
        let text = err.to_string();
        assert!(
            text.contains(code) && text.contains(detail),
            "expected {code} naming {detail:?}, got: {text}"
        );
    }

    /// A dict carrying no `ceiling` key rejects as a missing required field
    /// (`SCP-VALID-7004`): no default is substituted.
    #[test]
    fn absent_ceiling_rejects() {
        pyo3::prepare_freethreaded_python();
        assert_ceiling_required(
            params_from_dict(&[]),
            codes::VALID_7004,
            "no `ceiling` was declared",
        );
    }

    /// A `ceiling` key holding Python `None` rejects as a missing required
    /// field (`SCP-VALID-7004`), exactly as an absent key does.
    #[test]
    fn none_ceiling_rejects() {
        pyo3::prepare_freethreaded_python();
        let result =
            Python::with_gil(|py| params_from_dict(&[("ceiling", py.None().into_bound(py))]));
        assert_ceiling_required(result, codes::VALID_7004, "`ceiling` is null or None");
    }

    /// An empty list rejects as an invalid field value (`SCP-VALID-7005`): it
    /// describes a context no member can use.
    #[test]
    fn empty_ceiling_list_rejects() {
        pyo3::prepare_freethreaded_python();
        let result = Python::with_gil(|py| {
            let empty: Vec<String> = Vec::new();
            params_from_dict(&[("ceiling", empty.into_pyobject(py).unwrap().into_any())])
        });
        assert_ceiling_required(result, codes::VALID_7005, "`ceiling` is an empty list");
    }

    /// A supplied ceiling stands as written: no default is unioned into it.
    #[test]
    fn explicit_ceiling_list_is_not_widened() {
        Python::with_gil(|py| {
            let declared = vec!["messages:read".to_owned()];
            let parsed =
                params_from_dict(&[("ceiling", declared.into_pyobject(py).unwrap().into_any())])
                    .unwrap();

            assert_eq!(parsed.ceiling, vec!["messages:read".to_owned()]);

            let core =
                super::build_core_context_params(&parsed, &scp_did::DID::from("did:dht:creator"))
                    .unwrap();
            assert_eq!(
                core.ceiling.len(),
                1,
                "a one-entry ceiling reaches the supervisor as one entry, got {:?}",
                core.ceiling
            );
        });
    }

    /// `default_ceiling_strings` renders capabilities in the vocabulary the
    /// shared parser accepts, so a fixture that declares every capability in
    /// `default_ceiling()` through it gets exactly those capabilities in
    /// `ContextParams`.
    #[test]
    fn default_ceiling_strings_round_trip_through_the_parser() {
        let strings = super::default_ceiling_strings();
        assert_eq!(strings.len(), 11, "default_ceiling() carries 11 entries");

        let p = PyContextParams {
            ceiling: strings,
            ..default_params()
        };
        let core =
            super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator")).unwrap();
        assert_eq!(
            core.ceiling.len(),
            11,
            "no rendered name is dropped or duplicated"
        );
        assert_eq!(
            core.ceiling
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
            scp_core::context::roles::default_ceiling()
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
            "every rendered name parses back into the built-in capability it names"
        );
    }

    /// `context_create` rejects a dict whose ceiling is absent or `None` with
    /// `SCP-VALID-7004` and one whose ceiling is an empty list with
    /// `SCP-VALID-7005`, and creates a context whose
    /// supervisor-held role state carries a non-empty declared ceiling as
    /// written. The accepted case proves the check does not reject every
    /// create.
    #[test]
    #[cfg(feature = "testing")]
    fn context_create_rejects_an_absent_none_or_empty_ceiling() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let params_with = |ceiling: Option<Bound<'_, PyAny>>| {
                let params = PyDict::new(py);
                params.set_item("mode", "encrypted").unwrap();
                params
                    .set_item(
                        "governance",
                        crate::runtime::single_admin_governance_for_test(py),
                    )
                    .unwrap();
                crate::runtime::set_creation_members_for_test(&params).unwrap();
                if let Some(ceiling) = ceiling {
                    params.set_item("ceiling", ceiling).unwrap();
                }
                params
            };
            let empty: Vec<String> = Vec::new();
            for (ceiling, code, detail) in [
                (None, codes::VALID_7004, "no `ceiling` was declared"),
                (
                    Some(py.None().into_bound(py)),
                    codes::VALID_7004,
                    "`ceiling` is null or None",
                ),
                (
                    Some(empty.into_pyobject(py).unwrap().into_any()),
                    codes::VALID_7005,
                    "`ceiling` is an empty list",
                ),
            ] {
                assert_ceiling_required(
                    scp.context_create(py, &creator_did, &params_with(ceiling)),
                    code,
                    detail,
                );
            }

            let declared = vec!["messages:write".to_owned()];
            let handle = scp
                .context_create(
                    py,
                    &creator_did,
                    &params_with(Some(declared.into_pyobject(py).unwrap().into_any())),
                )
                .expect("a non-empty ceiling creates the context");
            let sup = Arc::clone(crate::runtime::supervisor(&scp.inner).unwrap());
            let role_state = crate::runtime()
                .unwrap()
                .block_on(sup.get_role_state_checked(&handle.context_id))
                .expect("the supervisor answers the role-state read")
                .expect("the supervisor serves the created context");
            assert_eq!(
                role_state.ceiling(),
                &scp_core::context::roles::CapabilityCeiling::new([
                    scp_core::context::roles::Capability::MessagesWrite
                ]),
                "the supervisor holds the declared ceiling as written"
            );
            assert!(
                role_state.member_has_capability(
                    &creator_did,
                    &scp_core::context::roles::Capability::MessagesWrite,
                ),
                "the supervisor grants the creator the declared messages:write"
            );
        });
    }

    /// The create params of every node-list test: an encrypted context with
    /// `node_list` set to `node_list` when given.
    #[cfg(feature = "testing")]
    fn node_list_params<'py>(
        py: Python<'py>,
        node_list: Option<Bound<'py, PyAny>>,
    ) -> Bound<'py, PyDict> {
        let params = PyDict::new(py);
        params.set_item("mode", "encrypted").unwrap();
        params.set_item("ceiling", vec!["messages:read"]).unwrap();
        params
            .set_item(
                "governance",
                crate::runtime::single_admin_governance_for_test(py),
            )
            .unwrap();
        crate::runtime::set_creation_members_for_test(&params).unwrap();
        if let Some(list) = node_list {
            params.set_item("node_list", list).unwrap();
        }
        params
    }

    /// A `node_list` dict of `entries` and `bootstrap`.
    #[cfg(feature = "testing")]
    fn node_list_dict<'py>(
        py: Python<'py>,
        entries: &[&str],
        bootstrap: &[&str],
    ) -> Bound<'py, PyAny> {
        let list = PyDict::new(py);
        list.set_item("entries", entries.to_vec()).unwrap();
        list.set_item("bootstrap", bootstrap.to_vec()).unwrap();
        list.into_any()
    }

    #[cfg(feature = "testing")]
    const NODE_LIST_ENTRIES: [&str; 3] = [
        "wss://node00.example.com/scp/v1",
        "wss://node01.example.com/scp/v1",
        "wss://node02.example.com/scp/v1",
    ];
    #[cfg(feature = "testing")]
    const NODE_LIST_BOOTSTRAP: [&str; 1] = ["ws://8.8.8.1/scp/v1"];

    /// A create that supplies a node list founds a context whose genesis
    /// member, decoded from the stored `c`, and governance-state field hold
    /// the list, and whose `params_hash` is SHA-256 of that `c`; a create
    /// with no list holds `None` in both.
    #[test]
    #[cfg(feature = "testing")]
    fn context_create_commits_a_supplied_node_list() {
        use sha2::Digest as _;
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let supplied = scp_ffi_common::context_params::NodeListInput {
                entries: NODE_LIST_ENTRIES.map(str::to_owned).to_vec(),
                bootstrap: NODE_LIST_BOOTSTRAP.map(str::to_owned).to_vec(),
            };
            let params = node_list_params(
                py,
                Some(node_list_dict(py, &NODE_LIST_ENTRIES, &NODE_LIST_BOOTSTRAP)),
            );
            let handle = scp
                .context_create(py, &creator_did, &params)
                .expect("a valid node list creates the context");
            let read = scp.context_node_list(py, &handle).unwrap();
            let as_input = |list: &PyNodeList| scp_ffi_common::context_params::NodeListInput {
                entries: list.entries(),
                bootstrap: list.bootstrap(),
            };
            assert_eq!(
                read.genesis().as_ref().map(as_input),
                Some(supplied.clone())
            );
            assert_eq!(
                read.in_force().as_ref().map(as_input),
                Some(supplied.clone())
            );

            let sup = Arc::clone(crate::runtime::supervisor(&scp.inner).unwrap());
            let genesis =
                crate::actor_wait::block_on_released(py, sup.genesis_params(&handle.context_id))
                    .unwrap()
                    .expect("the supervisor serves the created context");
            assert_eq!(
                read.params_hash(),
                hex::encode(sha2::Sha256::digest(genesis.c()))
            );
            let from_c = scp_core::context::GenesisParams::from_wire(genesis.c().to_vec()).unwrap();
            assert_eq!(
                from_c
                    .params()
                    .node_list
                    .as_ref()
                    .map(scp_ffi_common::context_params::NodeListInput::from_list),
                Some(supplied)
            );

            let none = scp
                .context_create(py, &creator_did, &node_list_params(py, None))
                .expect("a create with no node list creates the context");
            let read = scp.context_node_list(py, &none).unwrap();
            assert!(read.genesis().is_none() && read.in_force().is_none());
        });
    }

    /// A node list that breaks a rule of spec 09 §9.6.3 is refused with the
    /// rule's code before the create registers any bridge state or spawns an
    /// actor; a value of another shape, a tuple of entries, a `bytes` entry
    /// and an entry holding a lone surrogate among them, is refused with
    /// `SCP-VALID-7000`, and so is a list in a create that names a template.
    #[test]
    #[cfg(feature = "testing")]
    fn context_create_refuses_a_node_list_before_writing_state() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let creator = scp.identity_create(py, "in_memory", None).unwrap();
            let creator_did = creator.did().to_owned();
            let two_entries = node_list_dict(py, &NODE_LIST_ENTRIES[..2], &NODE_LIST_BOOTSTRAP);
            let named_bootstrap =
                node_list_dict(py, &NODE_LIST_ENTRIES, &["wss://boot.example.com/scp/v1"]);
            let a_list = vec!["wss://node00.example.com/scp/v1"]
                .into_pyobject(py)
                .unwrap()
                .into_any();
            let malformed = |entries: &std::ffi::CStr| {
                let list = node_list_dict(py, &NODE_LIST_ENTRIES, &NODE_LIST_BOOTSTRAP);
                list.set_item("entries", py.eval(entries, None, None).unwrap())
                    .unwrap();
                list
            };
            let tuple = malformed(
                c"('wss://node00.example.com/scp/v1', 'wss://node01.example.com/scp/v1', \
                  'wss://node02.example.com/scp/v1')",
            );
            let bytes_entry = malformed(
                c"[b'wss://node00.example.com/scp/v1', 'wss://node01.example.com/scp/v1', \
                  'wss://node02.example.com/scp/v1']",
            );
            let lone_surrogate = malformed(
                c"['wss://node00.example.com/scp/v1\\ud800', 'wss://node01.example.com/scp/v1', \
                  'wss://node02.example.com/scp/v1']",
            );
            for (list, code) in [
                (two_entries, codes::VALID_7160),
                (named_bootstrap, codes::VALID_7165),
                (a_list, codes::VALID_7000),
                (tuple, codes::VALID_7000),
                (bytes_entry, codes::VALID_7000),
                (lone_surrogate, codes::VALID_7000),
            ] {
                let err = scp
                    .context_create(py, &creator_did, &node_list_params(py, Some(list)))
                    .expect_err("the node list must be refused")
                    .to_string();
                assert!(
                    err.contains(&format!("[{code}]")),
                    "expected {code}, got: {err}"
                );
            }
            let template = node_list_params(
                py,
                Some(node_list_dict(py, &NODE_LIST_ENTRIES, &NODE_LIST_BOOTSTRAP)),
            );
            template.set_item("template_id", "GroupDiscussion").unwrap();
            let err = scp
                .context_create(py, &creator_did, &template)
                .expect_err("a template create refuses a node list")
                .to_string();
            assert!(
                err.contains("[SCP-VALID-7000]") && err.contains("node_list"),
                "expected SCP-VALID-7000 naming node_list, got: {err}"
            );
            let stats = crate::runtime::registry_stats(&scp.inner);
            assert_eq!(
                (stats.contexts, stats.known_contexts),
                (0, 0),
                "a refused node list leaves no bridge context state"
            );
            if let Ok(sup) = crate::runtime::supervisor(&scp.inner) {
                assert!(
                    sup.actor_ids_for_test().is_empty(),
                    "a refused node list spawns no actor"
                );
            }
        });
    }

    /// An exit between `register_context` and the supervisor's create leaves
    /// no bridge state: a creator this instance holds no key for fails the
    /// pseudonym derivation, and the create's registered state is removed.
    #[test]
    #[cfg(feature = "testing")]
    fn context_create_leaves_no_state_when_it_fails_after_registering() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();
        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let elsewhere = crate::scp::PyScp::new_in_memory_for_test();
            let stranger = elsewhere.identity_create(py, "in_memory", None).unwrap();
            let err = scp
                .context_create(py, stranger.did(), &node_list_params(py, None))
                .expect_err("a creator with no key on this instance cannot derive a pseudonym")
                .to_string();
            assert!(
                err.contains(codes::IDENT_1054),
                "expected IDENT-1054, got: {err}"
            );
            let stats = crate::runtime::registry_stats(&scp.inner);
            assert_eq!(
                (stats.contexts, stats.known_contexts),
                (0, 0),
                "the failed create leaves no bridge context state"
            );
        });
    }

    #[test]
    fn governance_action_valid_role_accepted() {
        let action = scp_core::context::governance::GovernanceAction::AddMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            role: "moderator".to_owned(),
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn governance_action_html_in_change_role_rejected() {
        let action = scp_core::context::governance::GovernanceAction::ChangeRole {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            new_role: "admin&owner".to_owned(),
        };
        let err = validate_governance_action_strings(&action).unwrap_err();
        assert!(
            err.to_string().contains("HTML-special character"),
            "expected HTML-special rejection, got: {err}"
        );
    }

    #[test]
    fn consequence_rules_none_defaults_to_empty() {
        let p = default_params();
        assert!(p.consequence_rules.is_none());

        let core_params =
            super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator")).unwrap();
        assert!(
            core_params.consequence_rules.is_empty(),
            "None consequence_rules should default to empty vec"
        );
    }

    #[test]
    fn governance_action_none_reason_accepted() {
        let action = scp_core::context::governance::GovernanceAction::RemoveMember {
            did: scp_did::DID("did:dht:z6MkTest".to_owned()),
            reason: None,
        };
        assert!(validate_governance_action_strings(&action).is_ok());
    }

    #[test]
    fn context_description_with_control_chars_rejected() {
        let err =
            scp_ffi_common::validate::validate_context_description("A context\x00with null bytes")
                .unwrap_err();
        assert!(
            err.to_string().contains("control character"),
            "expected control char rejection, got: {err}"
        );
    }

    #[test]
    fn context_name_with_script_tag_rejected() {
        let err = scp_ffi_common::validate::validate_context_name("<script>alert(1)</script>")
            .unwrap_err();
        assert!(
            err.to_string().contains("HTML-special character"),
            "expected HTML-special rejection, got: {err}"
        );
    }

    #[test]
    fn consequence_rules_invalid_json_rejected() {
        let p = PyContextParams {
            consequence_rules: Some("not valid json".to_owned()),
            ..default_params()
        };

        let result = super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator"));
        assert!(
            result.is_err(),
            "invalid consequence_rules JSON should be rejected"
        );
    }

    /// `PyContextParams.allow_automatic_access_revocation` reaches the core
    /// `ContextParams`.
    #[test]
    fn allow_automatic_access_revocation_threaded_into_core_params() {
        let p = PyContextParams {
            allow_automatic_access_revocation: true,
            ..default_params()
        };

        let core_params =
            super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator"))
                .expect("build_core_context_params should accept the flag");

        assert!(core_params.allow_automatic_access_revocation);
    }

    /// C5: a `RevokeAccess` rule must be rejected by
    /// `build_core_context_params` when the per-context config does not
    /// opt in to `allow_automatic_access_revocation`.
    #[test]
    fn consequence_rules_revoke_access_rejected_without_config_opt_in() {
        let bad_rules = r#"[{
            "trigger": "MessageVelocity",
            "action": { "Enforcement": { "RevokeAccess": {
                "did": "did:dht:z6MkSubject",
                "access": "Both"
            } } },
            "threshold": 5,
            "window": { "secs": 60, "nanos": 0 }
        }]"#;
        let p = PyContextParams {
            consequence_rules: Some(bad_rules.to_owned()),
            // allow_automatic_access_revocation false -> RevokeAccess refused.
            ..default_params()
        };

        let result = super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator"));
        assert!(
            result.is_err(),
            "RevokeAccess rule must be rejected when allow_automatic_access_revocation is false"
        );
    }

    /// C5: a `RevokeAccess` rule must be accepted when the per-context
    /// config opts into `allow_automatic_access_revocation`.
    #[test]
    fn consequence_rules_revoke_access_accepted_with_config_opt_in() {
        let rules = r#"[{
            "trigger": "MessageVelocity",
            "action": { "Enforcement": { "RevokeAccess": {
                "did": "did:dht:z6MkSubject",
                "access": "Both"
            } } },
            "threshold": 5,
            "window": { "secs": 3600, "nanos": 0 }
        }]"#;
        let p = PyContextParams {
            consequence_rules: Some(rules.to_owned()),
            allow_automatic_access_revocation: true,
            ..default_params()
        };

        let core_params =
            super::build_core_context_params(&p, &scp_did::DID::from("did:dht:creator"))
                .expect("RevokeAccess rule should be accepted when config opts in");
        assert_eq!(core_params.consequence_rules.len(), 1);
        assert!(core_params.allow_automatic_access_revocation);
    }

    // -------------------------------------------------------------------
    // Spending UCAN parameter acceptance tests (#1537, #1593)
    // -------------------------------------------------------------------

    #[test]
    fn evaluate_invitation_accepts_spending_json() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            let params = scp_core::context::ContextParams::for_test();
            let params_json = serde_json::to_string(&params).unwrap();
            let spending_json = r#"{"has_spending_ucan":true,"configured_adapters":["x402"],"available_balance":10000}"#;

            let result = eval_invitation(
                &params_json,
                "did:dht:z6MkBob",
                "did:dht:z6MkLocal",
                None,
                Some(spending_json),
            );

            // Free contexts do not require spending, so the pipeline should
            // still reach prompt_agent regardless of spending context.
            match &result {
                Ok(v) => assert_eq!(v, "prompt_agent"),
                Err(e) => panic!("expected Ok, got Err: {e}"),
            }
        });
    }

    #[test]
    fn evaluate_invitation_rejects_invalid_spending_json() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            let params = scp_core::context::ContextParams::for_test();
            let params_json = serde_json::to_string(&params).unwrap();

            let result = eval_invitation(
                &params_json,
                "did:dht:z6MkBob",
                "did:dht:z6MkLocal",
                None,
                Some("not valid json"),
            );

            assert!(result.is_err(), "invalid spending JSON should be rejected");
        });
    }

    #[test]
    fn evaluate_invitation_none_spending_accepted() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|_py| {
            let params = scp_core::context::ContextParams::for_test();
            let params_json = serde_json::to_string(&params).unwrap();

            let result = eval_invitation(
                &params_json,
                "did:dht:z6MkBob",
                "did:dht:z6MkLocal",
                None,
                None, // No spending context
            );

            match &result {
                Ok(v) => assert_eq!(v, "prompt_agent"),
                Err(e) => panic!("expected Ok, got Err: {e}"),
            }
        });
    }

    /// Multi-member export round-trip through the real `context_export` /
    /// `context_import` bridge methods.
    ///
    /// Regression guard for the CRITICAL signer-resolution bug: `context_export`
    /// previously picked the exporter DID from `member_dids().next()`
    /// (`HashMap` iteration order) with a `"did:key:unknown-exporter"` fallback.
    /// The importer requires `exporter_did == role_state.creator_did`, so for a
    /// context with more than one member the export non-deterministically
    /// signed as a non-creator DID and failed verification (or was unimportable)
    /// on import. The fix resolves the exporter from the authoritative
    /// `role_state.creator_did`.
    ///
    /// This builds a TWO-member context (creator + added member) so the
    /// membership map has multiple entries with non-deterministic iteration
    /// order, then exports and re-imports. It must round-trip deterministically.
    #[test]
    #[cfg(feature = "testing")]
    fn multi_member_context_export_round_trips_as_creator() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();

        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);

            // Real identity with in-memory custody so `resolve_signer`
            // (creator-side) and `resolve_creator_verifying_key` (import-side)
            // both succeed.
            let creator_identity = scp.identity_create(py, "in_memory", None).unwrap();
            let creator = creator_identity.did().to_owned();

            let ctx_id = format!("export-multi-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(&bi, &ctx_id, &creator, &[]).unwrap();
            let sup = crate::runtime::supervisor(&bi).unwrap();
            let sup = Arc::clone(sup);
            let rt = crate::runtime().unwrap();

            let params = scp_core::context::ContextParams {
                ceiling: vec![
                    scp_core::context::params::Capability::new("role:assign")
                        .expect("known capability"),
                    scp_core::context::params::Capability::new("governance:propose")
                        .expect("known capability"),
                    scp_core::context::params::Capability::new("governance:vote")
                        .expect("known capability"),
                ],
                ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                    creator.as_str(),
                ))
            };
            rt.block_on(sup.create_context(
                ctx_id.clone(),
                params,
                scp_did::DID(creator.clone()),
                None,
                Vec::new(),
            ))
            .unwrap();

            // Add a SECOND member so the membership map holds 2+ DIDs with
            // non-deterministic iteration order — the precondition that made
            // the old `member_dids().next()` exporter selection unsound. The
            // member is recorded directly in role state via the runtime's
            // `testing`-gated `test_insert_member` seam. The genuine governance
            // flow is unavailable here: it would require the bridge governance
            // key resolver to resolve the proposer's `#active` key from a
            // published DID document, and in-memory test identities are never
            // published. The exporter-selection invariant under test reads
            // `role_state.creator_did` (NOT a membership-map iteration), so a
            // membership-only seam is sufficient to recreate the 2+ member
            // precondition the old `.next()` bug depended on.
            let second_member = "did:key:z6MkExportSecondMember";
            rt.block_on(sup.test_insert_member(
                &ctx_id,
                scp_did::DID(second_member.to_owned()),
                "member",
            ))
            .expect("test_insert_member must record the second member");

            // Sanity: the context really has multiple members.
            let members = rt.block_on(sup.member_dids(&ctx_id));
            assert!(
                members.len() >= 2,
                "test precondition: context must have 2+ members, got {members:?}"
            );

            // Export while the context is live and multi-member.
            let exported = scp.context_export(py, &ctx_id).unwrap();

            // The export MUST be signed as the creator. Decode it and assert
            // the §23.16.8 signer binding the bug violated: `exporter_did ==
            // creator_did == <the creator identity>`. Before the fix, the
            // exporter was picked from `member_dids().next()` (HashMap order),
            // so for a 2+ member context it was non-deterministically a
            // non-creator DID (or the `"did:key:unknown-exporter"` fallback).
            let decoded = scp_core::context::export_import::deserialize_export(&exported).unwrap();
            assert_eq!(
                decoded.exporter_did.0, creator,
                "export must be signed by the context creator, not an arbitrary member"
            );
            assert_eq!(
                decoded.snapshot.role_state.creator_did, creator,
                "snapshot creator_did must be the creator identity"
            );

            // End-to-end: the import pipeline verifies the snapshot signature
            // against the creator's resolved key BEFORE the already-exists
            // check. A wrong-signer export (the bug) fails with a signature
            // error (SCP-CTX-2093). The fix makes verification succeed, so the
            // import advances past signature verification to the idempotent
            // already-exists rejection — proving the signer binding is correct.
            let import_err = scp
                .context_import(py, &exported, &creator)
                .expect_err("re-importing a live context must be rejected (already exists)");
            let msg = import_err.to_string();
            assert!(
                !msg.contains("SCP-CTX-2093") && !msg.contains("signature"),
                "import must NOT fail signature verification — exporter signed \
                 as creator_did, got: {msg}"
            );

            crate::runtime::remove_context(&bi, &ctx_id);
        });
    }

    /// Python source for a SIGN-ONLY custody provider: it signs and reports a
    /// public key using a REAL Ed25519 keypair (via the pure-Rust `_scp_core`
    /// test signer exposed below) and holds no private key, modelling a
    /// keychain/HSM-shaped custody. The provider's `sign`/`get_public_key`
    /// delegate to a process-local Rust Ed25519 signer keyed by an opaque id,
    /// so the signatures are cryptographically valid and verifiable. Only
    /// `sign` and `get_public_key` are load-bearing here; the remaining methods
    /// exist solely to satisfy the provider protocol surface
    /// (`PyKeyCustodyProvider::REQUIRED_METHODS`).
    #[cfg(feature = "testing")]
    const SIGN_ONLY_PROVIDER_PY: &std::ffi::CStr = c"
import types

from _scp_core_export_signer import ed25519_sign, ed25519_public_key

class SignOnlyCustody:
    def __init__(self, key_id):
        self._key_id = str(key_id)

    def generate_keypair(self, key_type, role):
        return self._key_id

    def sign(self, key_id, message):
        # Real Ed25519 signature over `message` — produced WITHOUT ever
        # surfacing the private key to Python.
        return ed25519_sign(str(key_id), bytes(message))

    def get_public_key(self, key_id):
        # The provider's single key is the identity the test wires.
        return types.SimpleNamespace(
            key_type='ed25519',
            public_key=ed25519_public_key(str(key_id)),
            role='identity',
        )

    def destroy_key(self, key_id):
        return None

    def dh_agree(self, key_id, peer_public):
        raise RuntimeError('sign-only custody: dh_agree unsupported')

    def decapsulate(self, key_id, enc):
        raise RuntimeError('sign-only custody: decapsulate unsupported')

    def derive_pseudonym(self, key_id, context_id):
        raise RuntimeError('sign-only custody: derive_pseudonym unsupported')

    def derive_rotatable_pseudonym(self, key_id, context_id, pseudonym_epoch):
        raise RuntimeError('sign-only custody: derive_rotatable_pseudonym unsupported')

    def custody_type(self, key_id):
        return 'hardware'
";

    /// Installs a SIGN-ONLY callback custody on the identity `did`, replacing
    /// whatever custody was registered. The custody signs and reports a public
    /// key using a process-local REAL Ed25519 signer (the private key lives only
    /// in Rust, never surfaced to Python — exactly like a keychain). Returns the
    /// signer's verifying key, so the caller can verify the resulting export
    /// signature, and the custody.
    #[cfg(feature = "testing")]
    fn install_sign_only_custody(
        py: Python<'_>,
        bi: &crate::runtime::PyBridgeInstance,
        did: &str,
    ) -> (
        ed25519_dalek::VerifyingKey,
        std::sync::Arc<crate::custody::FfiKeyCustody>,
    ) {
        use pyo3::types::PyModule;

        let signer = std::sync::Arc::new(ed25519_dalek::SigningKey::from_bytes(&rand::random()));
        let signer_pk = signer.verifying_key();

        let signer_for_sign = Arc::clone(&signer);
        let pk_bytes = signer_pk.to_bytes().to_vec();

        // Expose the Rust signer to Python via a tiny module of closures. The
        // private key never crosses into Python — only signatures / public bytes.
        let signer_module = PyModule::new(py, "_scp_core_export_signer").unwrap();
        signer_module
            .add(
                "ed25519_sign",
                pyo3::types::PyCFunction::new_closure(py, None, None, move |args, _kwargs| {
                    use ed25519_dalek::Signer;
                    let _key_id: String = args.get_item(0)?.extract()?;
                    let message: Vec<u8> = args.get_item(1)?.extract()?;
                    Ok::<Vec<u8>, PyErr>(signer_for_sign.sign(&message).to_bytes().to_vec())
                })
                .unwrap(),
            )
            .unwrap();
        signer_module
            .add(
                "ed25519_public_key",
                pyo3::types::PyCFunction::new_closure(py, None, None, move |args, _kwargs| {
                    let _key_id: String = args.get_item(0)?.extract()?;
                    Ok::<Vec<u8>, PyErr>(pk_bytes.clone())
                })
                .unwrap(),
            )
            .unwrap();
        py.import("sys")
            .unwrap()
            .getattr("modules")
            .unwrap()
            .downcast_into::<pyo3::types::PyDict>()
            .unwrap()
            .set_item("_scp_core_export_signer", &signer_module)
            .unwrap();

        let active_handle =
            crate::runtime::with_identity(bi, did, |entry| Ok(entry.identity.active_signing_key))
                .unwrap();
        let active_handle_id = active_handle.id();

        let provider_module = PyModule::from_code(
            py,
            SIGN_ONLY_PROVIDER_PY,
            c"sign_only_custody.py",
            c"sign_only_custody",
        )
        .unwrap();
        let obj = provider_module
            .getattr("SignOnlyCustody")
            .unwrap()
            .call1((active_handle_id,))
            .unwrap();
        let provider = crate::custody::PyKeyCustodyProvider::new(py, obj.unbind()).unwrap();
        // The adapter's records hold the identity's existing active handle
        // as the Ed25519 identity key it is, so the adapter resolves it
        // through the provider's structured `get_public_key` on first use.
        let registry = crate::runtime()
            .unwrap()
            .block_on(
                scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory_holding(
                    &[(
                        active_handle,
                        scp_platform::KeyType::Ed25519,
                        scp_platform::KeyRole::Identity,
                    )],
                ),
            )
            .unwrap();
        let sign_only_custody = Arc::new(crate::custody::FfiKeyCustody::Callback(
            crate::custody::PyCallbackKeyCustody::new(provider, registry),
        ));

        crate::runtime::with_identity_mut(bi, did, |entry| {
            entry.custody = Arc::clone(&sign_only_custody);
            Ok(())
        })
        .unwrap();

        (signer_pk, sign_only_custody)
    }

    /// Context export signs via `KeyCustody::sign`, so a sign-only custody,
    /// which holds no private key, still produces a valid, verifiable export.
    /// The test installs a Rust-backed sign-only callback custody, runs the
    /// real `context_export`, and asserts that the export succeeds and that
    /// its §23.16.8 signature verifies against the public key the same
    /// custody reports.
    #[test]
    #[cfg(feature = "testing")]
    fn context_export_signs_via_sign_only_custody() {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().ok();

        Python::with_gil(|py| {
            let scp = crate::scp::PyScp::new_in_memory_for_test();
            let bi = Arc::clone(&scp.inner);

            // Create a real identity (registers DID document + registry entry +
            // supervisor wiring). Its custody is in-memory; `install_sign_only_custody`
            // overwrites it with a SIGN-ONLY callback custody so the export path
            // is forced through `KeyCustody::sign`.
            let creator_identity = scp.identity_create(py, "in_memory", None).unwrap();
            let creator = creator_identity.did().to_owned();
            let rt = crate::runtime().unwrap();

            // Build the context as the creator before the swap: creation loads
            // the creator's wrapping key from the in-memory custody, which a
            // sign-only custody cannot hold.
            let ctx_id = format!("export-sign-only-{}", uuid::Uuid::new_v4());
            crate::runtime::register_context(&bi, &ctx_id, &creator, &[]).unwrap();
            let sup = crate::runtime::supervisor(&bi).unwrap();
            let sup = Arc::clone(sup);
            rt.block_on(sup.create_context(
                ctx_id.clone(),
                scp_core::context::ContextParams {
                    ceiling: vec![scp_core::context::roles::Capability::MessagesRead],
                    ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                        creator.as_str(),
                    ))
                },
                scp_did::DID(creator.clone()),
                None,
                Vec::new(),
            ))
            .unwrap();

            let (signer_pk, sign_only_custody) = install_sign_only_custody(py, &bi, &creator);

            // Sanity: the swapped custody signs.
            let active_handle_id = crate::runtime::with_identity(&bi, &creator, |entry| {
                Ok(entry.identity.active_signing_key.id())
            })
            .unwrap();
            let handle = scp_platform::KeyHandle::new(active_handle_id);
            assert!(
                custody_wait(sign_only_custody.sign(&handle, b"probe")).is_ok(),
                "sign-only custody must still sign"
            );

            // The export MUST succeed although the custody holds no private
            // key — the signature is produced via `KeyCustody::sign`.
            let exported = scp.context_export(py, &ctx_id).expect(
                "context export must succeed under sign-only custody (signing via \
                 KeyCustody::sign)",
            );

            // The produced §23.16.8 signature must verify against the public key
            // the same sign-only custody reports — end-to-end cryptographic
            // proof that the export was signed correctly by custody.
            let decoded = scp_core::context::export_import::deserialize_export(&exported).unwrap();
            assert_eq!(
                decoded.exporter_did.0, creator,
                "export must be signed as the context creator"
            );
            scp_core::context::export_import::validate_export_for_import(&decoded, &signer_pk)
                .expect(
                    "export signed by sign-only custody must verify against the custody's \
                     reported public key",
                );

            crate::runtime::remove_context(&bi, &ctx_id);
        });
    }

    /// `py_check_scoped_capability` routes through
    /// [`scp_core::context::roles::CapabilityCeiling::contains`], so BOTH
    /// wildcard families are honored symmetrically: `outlet:call:*` implies any
    /// specific `outlet:call:id`, and `outlet:query:*` implies any specific
    /// `outlet:query:id`. The two families stay disjoint and fail-closed — a
    /// call-all grant never satisfies a query, a query-all grant never satisfies
    /// a call, and neither wildcard leaks across (§5.4.2). Malformed input denies.
    #[test]
    fn scoped_capability_check_honors_both_wildcard_families_fail_closed() {
        // Exact grant.
        assert!(py_check_scoped_capability(
            vec!["outlet:call:calc".to_owned()],
            "outlet:call:calc".to_owned()
        ));

        // OutletCallAll ⊇ OutletCall(specific).
        assert!(py_check_scoped_capability(
            vec!["outlet:call:*".to_owned()],
            "outlet:call:calc".to_owned()
        ));

        // OutletQueryAll ⊇ OutletQuery(specific) — the symmetry this fix adds.
        assert!(py_check_scoped_capability(
            vec!["outlet:query:*".to_owned()],
            "outlet:query:calc".to_owned()
        ));

        // Cross-family fail-closed: call-all does NOT satisfy a query.
        assert!(!py_check_scoped_capability(
            vec!["outlet:call:*".to_owned()],
            "outlet:query:calc".to_owned()
        ));
        // Cross-family fail-closed: query-all does NOT satisfy a call.
        assert!(!py_check_scoped_capability(
            vec!["outlet:query:*".to_owned()],
            "outlet:call:calc".to_owned()
        ));

        // No matching grant denies.
        assert!(!py_check_scoped_capability(
            vec!["outlet:query:other".to_owned()],
            "outlet:query:calc".to_owned()
        ));

        // Required capability parses to `Capability::Custom("not-a-capability")`
        // (via the catch-all, so it is `Some`, not malformed). The deny is
        // because the granted set (`outlet:query:*`) does not contain that
        // Custom capability — no matching grant.
        assert!(!py_check_scoped_capability(
            vec!["outlet:query:*".to_owned()],
            "not-a-capability".to_owned()
        ));
    }

    // -----------------------------------------------------------------------
    // ADR-039 Enforcement-Stack Layer 2 — message-send persona-source seam.
    //
    // These exercise the NEW FFI code directly: the per-instance persona-source
    // seam (default `#active`) and `resolve_message_signer`, which binds the VM
    // stamp and the key handle from ONE persona (fail-closed on `#agent` with no
    // agent key). The encrypted-#agent-verifying end-to-end for the exact
    // `MessageSigner` this produces is proven at the runtime layer
    // (`scp_runtime::context::agent_binding_pipeline_tests::live_supervisor_send`,
    // tests (d)) — the two-party MLS decrypt harness it uses is scp-runtime
    // internal and not reachable from this bridge crate.
    // -----------------------------------------------------------------------

    /// Registers a fresh identity in `bi` (optionally carrying an `#agent`
    /// signing key) and returns `(did, active_key, agent_key)`, the two keys'
    /// public keys as custody reports them, so the resolver's output can be
    /// byte-compared against them.
    #[cfg(feature = "testing")]
    fn register_persona_test_identity(
        bi: &crate::runtime::PyBridgeInstance,
        with_agent_key: bool,
    ) -> (String, [u8; 32], Option<[u8; 32]>) {
        crate::init_runtime().ok();
        let rt = crate::runtime().unwrap();
        let custody = std::sync::Arc::new(crate::custody::FfiKeyCustody::InMemory(
            scp_platform::testing::InMemoryKeyCustody::new(),
        ));
        let pre_rotation_custody =
            std::sync::Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
        let (identity, document, pre_rotation_handle) = rt.block_on(async {
            let did_method = scp_identity::DidDht::with_client(std::sync::Arc::new(
                scp_dht::InMemoryDhtClient::new(),
            ));
            if with_agent_key {
                did_method
                    .create_with_agent_key(custody.as_ref(), pre_rotation_custody.as_ref())
                    .await
                    .unwrap()
            } else {
                scp_identity::DidMethod::create(
                    &did_method,
                    custody.as_ref(),
                    pre_rotation_custody.as_ref(),
                )
                .await
                .unwrap()
            }
        });
        let did = identity.did.clone();
        // Read the public keys BEFORE moving `identity` and `custody` into the
        // registry entry (`KeyHandle` is `Copy`).
        let public_key = |handle: &scp_platform::KeyHandle| -> [u8; 32] {
            let key = rt
                .block_on(scp_platform::KeyCustody::public_key(
                    custody.as_ref(),
                    handle,
                ))
                .unwrap();
            <[u8; 32]>::try_from(key.as_bytes()).unwrap()
        };
        let active_key = public_key(&identity.active_signing_key);
        let agent_key = identity.agent_signing_key.map(|h| public_key(&h));
        crate::runtime::register_identity(
            bi,
            &did,
            crate::runtime::IdentityEntry {
                identity,
                custody,
                document,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );
        (did, active_key, agent_key)
    }

    /// The default persona source is `#active` — the permanent conservative
    /// fail-safe (persona-uncertain ⇒ attribute to the human).
    #[test]
    fn persona_source_defaults_to_active() {
        let bi = __bi();
        assert_eq!(
            (bi.core.persona_source())(),
            scp_did::SigningKeyId::Active,
            "the default (no determiner) persona source must be #active"
        );
    }

    /// The test seam installs a non-default source; production has no such
    /// setter (RFC #2242 owns the determiner). Proves the send path actually
    /// *consults* the seam rather than pinning a constant.
    #[cfg(feature = "testing")]
    #[test]
    fn persona_source_test_seam_overrides_default() {
        let bi = __bi();
        bi.core
            .set_persona_source_for_test(std::sync::Arc::new(|| scp_did::SigningKeyId::Agent));
        assert_eq!((bi.core.persona_source())(), scp_did::SigningKeyId::Agent);
    }

    /// `resolve_message_signer` binds the `#agent` VM stamp to the identity's
    /// AGENT key (never the active key), and `#active` to the active key —
    /// atomically. This is the property that makes an `#agent`-stamped-but-
    /// `#active`-signed message unrepresentable at the FFI send boundary.
    #[cfg(feature = "testing")]
    #[test]
    fn resolve_message_signer_binds_stamp_and_key_atomically() {
        pyo3::Python::with_gil(|py| {
            use scp_core::context::supervisor::MessageSigner;
            let bi = __bi();
            let (did, active_key, agent_key) = register_persona_test_identity(&bi, true);
            let agent_key = agent_key.expect("agent-keyed identity has an agent key");
            assert_ne!(
                active_key, agent_key,
                "test identity must have distinct active and agent keys"
            );

            // #agent persona → agent key + #agent stamp.
            let signer =
                resolve_message_signer(py, &bi, &did, scp_did::SigningKeyId::Agent).unwrap();
            assert_eq!(signer.persona(), scp_did::SigningKeyId::Agent);
            assert!(matches!(signer.message_signer(), MessageSigner::Agent(_)));
            assert_eq!(
                signer.message_signer().signing_key_id(),
                scp_did::SigningKeyId::Agent
            );
            assert_eq!(
                signer.message_signer().signer().public_key(),
                agent_key,
                "#agent persona MUST resolve the agent key, never the active key"
            );

            // #active persona → active key + #active stamp (default path unchanged).
            let signer =
                resolve_message_signer(py, &bi, &did, scp_did::SigningKeyId::Active).unwrap();
            assert_eq!(signer.persona(), scp_did::SigningKeyId::Active);
            assert!(matches!(signer.message_signer(), MessageSigner::Active(_)));
            assert_eq!(signer.message_signer().signer().public_key(), active_key);
        });
    }

    /// Fail-closed: `#agent` requested for an identity with NO agent key returns
    /// a typed error (SCP-IDENT-1023) and NEVER falls back to the active key.
    #[cfg(feature = "testing")]
    #[test]
    fn resolve_message_signer_agent_without_agent_key_fails_closed() {
        pyo3::Python::with_gil(|py| {
            let bi = __bi();
            let (did, active_key, agent_key) = register_persona_test_identity(&bi, false);
            assert!(agent_key.is_none(), "active-only identity has no agent key");

            let err = resolve_message_signer(py, &bi, &did, scp_did::SigningKeyId::Agent)
                .expect_err("#agent send without an agent key must fail closed");
            let msg = err.to_string();
            assert!(
                msg.contains("SCP-IDENT-1023"),
                "expected fail-closed no-agent-key code SCP-IDENT-1023, got: {msg}"
            );

            // The active path still resolves — the failure is specific to #agent,
            // not a broken identity.
            let signer =
                resolve_message_signer(py, &bi, &did, scp_did::SigningKeyId::Active).unwrap();
            assert_eq!(signer.message_signer().signer().public_key(), active_key);
        });
    }

    /// Process exit after a shutdown that ran out of time (spec §17.6,
    /// Connections at Process Exit). The test re-runs itself in child
    /// processes of this test binary; a child builds an instance whose context
    /// actors write through its `SQLCipher` store, gives `shutdown` 1 ms, and
    /// returns from its test, so the process exits while they write. The
    /// instance's connection fence must fence every connection before
    /// `SQLCipher`'s and libcrypto's exit teardown, so every child exits 0.
    /// This bridge has no case that drops the instance without `shutdown`:
    /// that case exited 0 in 200 of 200 runs both before this fence existed and
    /// with its exit handler removed, so no edit to the fence could fail it.
    #[cfg(feature = "testing")]
    mod exit_without_shutdown {
        use super::*;
        use scp_ffi_common::bridge_instance::BridgeInstanceCore as _;

        /// Carries the case into a child process.
        const CASE_VAR: &str = "SCP_PYO3_EXIT_CASE";
        /// Carries the parent's temporary directory into a child process.
        const DIR_VAR: &str = "SCP_PYO3_EXIT_DIR";
        /// Child processes per case.
        const RUNS: usize = 200;
        /// Child processes that run at once.
        const PARALLEL: usize = 8;

        /// An instance over a `SQLCipher` store in a fresh directory under
        /// `parent`, with two contexts created, flushed, despawned, and
        /// restored, so their actors run and write through the store.
        fn instance_with_restored_contexts(parent: &std::path::Path) -> crate::scp::PyScp {
            use crate::runtime::{PyBridgeInstance, SqliteKeyMaterial, StorageConfig};
            pyo3::prepare_freethreaded_python();
            crate::init_runtime().ok();
            let rt = crate::runtime().expect("runtime");
            let dir = tempfile::tempdir_in(parent).expect("tempdir");
            let scp = crate::scp::PyScp {
                inner: Arc::new(
                    PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
                        path: dir.keep(),
                        key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x6Du8; 32])),
                    })
                    .expect("SQLCipher open must succeed"),
                ),
            };
            let did = Python::with_gil(|py| {
                scp.identity_create(py, "in_memory", None)
                    .expect("identity_create")
                    .did()
                    .to_owned()
            });
            crate::runtime::init_context_manager(&scp.inner, &did)
                .expect("the test supervisor initializes");
            let sup = Arc::clone(crate::runtime::supervisor(&scp.inner).expect("supervisor"));
            for _ in 0..2 {
                let ctx_id = format!("exit-{}", uuid::Uuid::new_v4());
                rt.block_on(sup.create_context(
                    ctx_id.clone(),
                    scp_core::context::ContextParams {
                        ceiling: vec![scp_core::context::roles::Capability::MessagesRead],
                        ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                            did.as_str(),
                        ))
                    },
                    scp_did::DID(did.clone()),
                    None,
                    Vec::new(),
                ))
                .expect("create_context");
                rt.block_on(sup.flush_all_contexts())
                    .expect("flush_all_contexts must succeed");
                assert!(rt.block_on(sup.despawn_actor(&ctx_id)));
            }
            drop(sup);
            let restored = Python::with_gil(|py| scp.restore_all_contexts(py))
                .expect("restore_all_contexts must succeed");
            assert_ne!(restored, "[]", "the contexts must restore");
            scp
        }

        /// Runs `test_fn` of this module `RUNS` times in child processes with
        /// `CASE_VAR` set to `case`, and asserts that every child ran the one
        /// test, passed it, and exited 0 with no signal.
        fn run_children(test_fn: &str, case: &str) {
            let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
            let name = format!("{module}::{test_fn}");
            let exe = std::env::current_exe().expect("current_exe");
            let dir = tempfile::tempdir().expect("tempdir");
            let mut failures = Vec::new();
            for first in (0..RUNS).step_by(PARALLEL) {
                let mut children = Vec::new();
                for _ in first..(first + PARALLEL).min(RUNS) {
                    children.push(
                        std::process::Command::new(&exe)
                            .args([name.as_str(), "--exact", "--test-threads=1"])
                            .env(CASE_VAR, case)
                            .env(DIR_VAR, dir.path())
                            .stdout(std::process::Stdio::piped())
                            .stderr(std::process::Stdio::piped())
                            .spawn()
                            .expect("spawn the test binary"),
                    );
                }
                for child in children {
                    let out = child.wait_with_output().expect("wait for the child");
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    if !(out.status.success() && stdout.contains("test result: ok. 1 passed;")) {
                        failures.push(format!(
                            "{:?}\n{stdout}\n{}",
                            out.status,
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                }
            }
            assert!(
                failures.is_empty(),
                "{} of {RUNS} children of case {case} failed; the first:\n{}",
                failures.len(),
                failures.first().map_or("", String::as_str)
            );
        }

        /// A child whose `shutdown` runs out of its 1 ms timeout exits 0.
        #[test]
        fn exit_after_a_shutdown_that_ran_out_of_time_exits_cleanly() {
            if std::env::var(CASE_VAR).is_ok() {
                let parent = std::env::var_os(DIR_VAR).expect("the parent's directory");
                let scp = instance_with_restored_contexts(std::path::Path::new(&parent));
                let outcome = crate::runtime()
                    .expect("runtime")
                    .block_on(Arc::clone(&scp.inner).shutdown(std::time::Duration::from_millis(1)));
                drop(outcome);
                return;
            }
            run_children(
                "exit_after_a_shutdown_that_ran_out_of_time_exits_cleanly",
                "shutdown",
            );
        }
    }
}
