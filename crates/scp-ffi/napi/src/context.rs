//! napi-rs bridge for context lifecycle, messaging, governance, broadcast,
//! membership queries, TTL, and events.
//!
//! All operations route through [`crate::runtime::supervisor`] via the
//! ADR-049 dispatch surface (`Supervisor::dispatch_*`). The
//! `NapiContextHandle` is a thin handle carrying context metadata and a
//! reference to the `ContextHandle` from `scp-core`.
//!
//! See issue #388 and ADR-022 in `.docs/adrs/phase-4.md`.

use scp_ffi_common::error_codes as codes;
use std::sync::Arc;

use napi::Error as NapiError;
use napi_derive::napi;
use scp_clock::Clock;
use scp_core::context::governance::ProposalInput;
use scp_core::context::state::GovernanceActionResult;
use scp_core::context::{ContextHandle, ContextState};
use scp_did::DID;
use tokio_util::sync::CancellationToken;

use scp_platform::traits::KeyCustody;

use scp_ffi_common::validate::validate_did;

use crate::error::ScpNapiError;
use crate::identity::NapiIdentity;
use crate::runtime::NapiBridgeInstance;
use crate::{decrement_handle_count, increment_handle_count};

// ---------------------------------------------------------------------------
// NapiContextHandle — opaque JS class for SCP contexts
// ---------------------------------------------------------------------------

/// Opaque handle to an SCP context.
///
/// Stores context metadata and retains a reference to the `scp-core`
/// [`ContextHandle`] for lifecycle operations via the shared
/// `ContextManager`.
///
/// # JS usage
///
/// ```js
/// const ctx = await contextCreate(identity.did, paramsJson);
/// console.log(ctx.contextId);      // 64-char lowercase hex per spec §18.4.1
/// console.log(ctx.state);          // "active"
/// console.log(ctx.creatorDid);     // "did:dht:z..."
/// ```
#[napi]
pub struct NapiContextHandle {
    /// The handle's state, shared with every clone an in-flight async export
    /// owns. An async export clones the handle on the JS thread before it
    /// spawns its future, so the future never reads the JS-owned object, which
    /// the host may finalize while the future runs (persistence spec §17.6).
    inner: Arc<NapiContextHandleInner>,
}

impl Clone for NapiContextHandle {
    /// Shares the state; the handle count and the subscription teardown
    /// belong to [`NapiContextHandleInner`], so they run once, when the last
    /// clone drops.
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl std::ops::Deref for NapiContextHandle {
    type Target = NapiContextHandleInner;

    fn deref(&self) -> &NapiContextHandleInner {
        &self.inner
    }
}

impl NapiContextHandle {
    /// Wraps freshly built handle state.
    pub(crate) fn from_inner(inner: NapiContextHandleInner) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }

    /// The state of a handle no clone shares, for a test that edits a field
    /// after building the handle; `None` once a clone exists.
    #[cfg(all(test, feature = "testing"))]
    pub(crate) fn inner_mut(&mut self) -> Option<&mut NapiContextHandleInner> {
        Arc::get_mut(&mut self.inner)
    }
}

/// The state of a [`NapiContextHandle`].
pub struct NapiContextHandleInner {
    /// Unique identifier for this context.
    context_id: String,
    /// Current lifecycle state (guarded by a Mutex for interior mutability).
    state: std::sync::Mutex<ContextState>,
    /// DID of the context creator.
    creator_did: String,
    /// Context mode — `"Encrypted"` or `"Broadcast"`.
    mode: String,
    /// Capability ceiling: list of UCAN capability strings allowed in this context.
    ceiling: Vec<String>,
    /// Ceiling policy — `"immutable"` or `"governed"`.
    ceiling_policy: String,
    /// Optional TTL in seconds. `None` means the context is persistent.
    ttl_seconds: Option<u64>,
    /// Promotion policy — `"no_promotion"` or `"promotable"`. Only meaningful
    /// when `ttl_seconds` is `Some`.
    promotion_policy: Option<String>,
    /// Governance model string (e.g. `"single_admin"`).
    governance: String,
    /// Optional economic policy string.
    economic_policy: Option<String>,
    /// Retained custody for UCAN signing — shares the creator identity's
    /// `Arc<NapiKeyCustody>` so context-level signing uses the same key
    /// material (and works for callback-backed identities too).
    ///
    /// Available in production (not feature-gated): it carries whichever
    /// custody the creator identity retains — `Callback` for `os_keystore`,
    /// `File` for `encrypted_file` (spec `03-identity.md` §3.2.2). `None` when
    /// the context creator was an externally loaded (DID-string-only)
    /// identity.
    pub(crate) custody: Option<Arc<crate::custody::NapiKeyCustody>>,
    /// Handle to the creator's active signing key for UCAN minting and
    /// context-export signing.
    pub(crate) signing_key: Option<scp_platform::traits::KeyHandle>,
    /// The scp-core `ContextHandle` for this context, used for manager delegation.
    pub(crate) core_handle: Option<ContextHandle>,
    /// Cancellation token for the subscription task spawned by `context_subscribe`.
    /// Cancelled in `context_leave` and `context_close` to stop the background
    /// relay listener, preventing orphaned tasks. Wrapped in a `Mutex` so that
    /// `context_subscribe` can replace a spent token with a fresh one, enabling
    /// re-subscription after relay disconnect or task termination.
    pub(crate) subscription_cancel: std::sync::Mutex<CancellationToken>,
    /// Guard preventing duplicate `context_subscribe` calls. Set to `true` on
    /// the first successful call; reset to `false` when the spawned task exits,
    /// enabling re-subscription after relay disconnect or task termination.
    pub(crate) subscription_active: Arc<std::sync::atomic::AtomicBool>,
    /// The `NapiBridgeInstance` that minted this handle.
    ///
    /// Retained so bridge functions that take the handle can reach the
    /// `ContextManager` without depending on the process-global default
    /// bridge.
    pub(crate) bi: Arc<NapiBridgeInstance>,
    /// Identifier of the `NapiBridgeInstance` that minted this handle.
    /// Checked at every FFI entry point that accepts the handle via the
    /// [`napi_check_handle!`](crate::napi_check_handle) macro. Rejects
    /// cross-instance misuse with `SCP-PERM-3030`.
    pub(crate) instance_id: u64,
}

/// Internal context lifecycle state string helper.
///
/// Delegates to [`crate::runtime::context_state_str`] so the handle's cached
/// string and a lifecycle-gate error name each state the same way.
const fn state_str(state: &ContextState) -> &'static str {
    crate::runtime::context_state_str(state)
}

#[napi]
impl NapiContextHandle {
    /// Returns the context's unique identifier.
    #[napi(getter, js_name = "contextId")]
    #[must_use]
    pub fn context_id(&self) -> String {
        self.context_id.clone()
    }

    /// Returns the lifecycle state this handle cached at the last transition
    /// this bridge observed.
    ///
    /// This is a best-effort snapshot, not a live supervisor read. A TTL
    /// expiry the supervisor applied on its own timer, a close another member
    /// initiated, a migration that tombstoned the context, and an actor the
    /// crash watchdog poisoned all leave it reading `"active"`. Join, leave,
    /// send, and subscribe read the supervisor instead, so each can refuse
    /// while this getter still reads `"active"`.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal state lock is poisoned.
    #[napi(getter)]
    pub fn state(&self) -> napi::Result<String> {
        let guard = self.state.lock().map_err(|_| {
            NapiError::from(ScpNapiError::Context {
                message: "context state lock is poisoned".to_owned(),
                code: codes::CTX_2012.to_owned(),
            })
        })?;
        Ok(state_str(&guard).to_owned())
    }

    /// Returns the DID of the context creator.
    #[napi(getter, js_name = "creatorDid")]
    #[must_use]
    pub fn creator_did(&self) -> String {
        self.creator_did.clone()
    }

    /// Returns the context mode (`"Encrypted"` or `"Broadcast"`).
    #[napi(getter)]
    #[must_use]
    pub fn mode(&self) -> String {
        self.mode.clone()
    }

    /// Returns the capability ceiling this handle recorded when this bridge
    /// built it.
    ///
    /// The list is a snapshot taken at registration, not a supervisor read. On
    /// a context whose `ceilingPolicy` is `"governed"`, a governance
    /// `ModifyCeiling` changes the supervisor's ceiling and leaves this list
    /// unchanged.
    #[napi(getter)]
    #[must_use]
    pub fn ceiling(&self) -> Vec<String> {
        self.ceiling.clone()
    }

    /// Returns the ceiling policy (`"immutable"` or `"governed"`).
    #[napi(getter, js_name = "ceilingPolicy")]
    #[must_use]
    pub fn ceiling_policy(&self) -> String {
        self.ceiling_policy.clone()
    }

    /// Returns the optional TTL in seconds.
    #[napi(getter, js_name = "ttlSeconds")]
    #[must_use]
    #[allow(clippy::missing_const_for_fn)] // napi getter cannot be const
    pub fn ttl_seconds(&self) -> Option<u64> {
        self.ttl_seconds
    }

    /// Returns the optional promotion policy.
    #[napi(getter, js_name = "promotionPolicy")]
    #[must_use]
    pub fn promotion_policy(&self) -> Option<String> {
        self.promotion_policy.clone()
    }

    /// Returns the governance model string.
    #[napi(getter)]
    #[must_use]
    pub fn governance(&self) -> String {
        self.governance.clone()
    }

    /// Returns the optional economic policy string.
    #[napi(getter, js_name = "economicPolicy")]
    #[must_use]
    pub fn economic_policy(&self) -> Option<String> {
        self.economic_policy.clone()
    }
}

impl NapiContextHandle {
    /// Sets the state to Closed.
    pub(crate) fn set_closed(&self) -> Result<(), ScpNapiError> {
        *self.state.lock().map_err(|_| ScpNapiError::Context {
            message: "context state lock is poisoned".to_owned(),
            code: codes::CTX_2012.to_owned(),
        })? = ContextState::Closed;
        Ok(())
    }

    /// Returns the scp-core `ContextHandle`, or an error if not available.
    fn require_core_handle(&self) -> Result<&ContextHandle, ScpNapiError> {
        self.core_handle
            .as_ref()
            .ok_or_else(|| ScpNapiError::Context {
                message: "context does not have a core handle — context was not created via \
                      Supervisor"
                    .to_owned(),
                code: codes::CTX_2024.to_owned(),
            })
    }
}

impl Drop for NapiContextHandleInner {
    fn drop(&mut self) {
        if let Ok(token) = self.subscription_cancel.lock() {
            token.cancel();
        }
        decrement_handle_count();
        crate::runtime::untrack_context_handle(&self.bi, &self.context_id);
    }
}

#[cfg(test)]
impl NapiContextHandle {
    /// Creates a minimal active handle stamped with the given bridge
    /// instance's id. Suitable for testing bridge functions that only need
    /// UCAN state (set up via `ensure_registered`).
    pub(crate) fn test_active_on(
        bi: &Arc<NapiBridgeInstance>,
        context_id: String,
        creator_did: String,
    ) -> Self {
        increment_handle_count();
        let instance_id = bi.instance_id();
        let handle = Self::from_inner(NapiContextHandleInner {
            context_id,
            state: std::sync::Mutex::new(ContextState::Active),
            creator_did,
            mode: "Encrypted".to_owned(),
            ceiling: vec![],
            ceiling_policy: "immutable".to_owned(),
            ttl_seconds: None,
            promotion_policy: None,
            governance: "single_admin".to_owned(),
            economic_policy: None,
            custody: None,
            signing_key: None,
            core_handle: None,
            subscription_cancel: std::sync::Mutex::new(CancellationToken::new()),
            subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bi: Arc::clone(bi),
            instance_id,
        });
        crate::runtime::track_context_handle(&handle.bi, &handle.context_id);
        handle
    }
}

// ---------------------------------------------------------------------------
// NapiMessage — incoming message from an SCP context
// ---------------------------------------------------------------------------

/// A received message from an SCP context.
#[napi(object)]
pub struct NapiMessage {
    /// DID of the message sender.
    pub sender_did: String,
    /// Raw message payload bytes (decrypted application content).
    pub payload: Vec<u8>,
    /// Unix timestamp (seconds since epoch) when the message was created.
    pub timestamp: f64,
    /// Monotonic sequence number within the context event log.
    pub sequence: f64,
    /// Context ID this message belongs to.
    pub context_id: String,
}

// ---------------------------------------------------------------------------
// Helper — pseudonym derivation (SCP-214 criterion 5)
// ---------------------------------------------------------------------------

/// Derives a member's per-context pseudonym routing ID for ENCRYPTED contexts
/// (§9.10.4).
///
/// An encrypted context with no real pseudonym is silently unusable — the
/// member cannot send application data on a pseudonymous routing axis — so
/// derivation failure MUST be a typed error rather than a swallowed `None`.
/// Codes match the `PyO3` reference bridge exactly so the same failure yields the
/// same `.code` across bridges: missing key material → SCP-IDENT-1054, and a
/// custody derivation failure → its custody code ([`pseudonym_derivation_failed`]).
///
/// Un-gated for production: pseudonym derivation runs through retained
/// callback custody (OS-keychain/HSM), exactly like the rest of the signing
/// chain. The fail-closed boundary is the ABSENCE of retained custody
/// (SCP-IDENT-1054), not a build feature.
async fn derive_context_pseudonym_required(
    identity: &NapiIdentity,
    context_id: &str,
) -> napi::Result<[u8; 32]> {
    let (Some(scp_id), Some(custody)) = (
        identity.inner.scp_identity.as_ref(),
        identity.inner.custody.as_ref(),
    ) else {
        return Err(NapiError::from(ScpNapiError::Identity {
            message: "cannot derive pseudonym without retained key material — \
                      encrypted contexts require a real per-member routing ID"
                .to_owned(),
            code: codes::IDENT_1054.to_owned(),
        }));
    };
    derive_pseudonym_bytes(custody, &scp_id.identity_key, context_id)
        .await
        .map_err(NapiError::from)
}

/// The error a failed custody pseudonym derivation surfaces as, coded by
/// [`custody_failure_code`](scp_core::error_codes::custody_failure_code)
/// of its [`CustodyFailure`](scp_crypto::CustodyFailure). A key destroyed
/// mid-derivation fails as key-not-found (§9.10.4.A).
pub(crate) fn pseudonym_derivation_failed(e: &scp_platform::PlatformError) -> ScpNapiError {
    ScpNapiError::custody_failure(
        format!("pseudonym derivation failed: {e}"),
        &scp_crypto::CustodyFailure::from(e),
    )
}

/// Core pseudonym-derivation sequence shared by every NAPI entry point.
///
/// Holds the single authoritative definition of the derivation-failure code
/// contract ([`pseudonym_derivation_failed`]; host-returned pseudonym bytes that are
/// not a valid 33-byte compressed P-256 point → SCP-IDENT-1055). The missing-key-material code (SCP-IDENT-1054) is surfaced
/// by the callers that resolve custody (which know whether the lookup came from
/// a handle or the registry). Centralizing here mirrors the `PyO3` reference
/// bridge so the 1054/1055 contract cannot drift across create / join /
/// import.
pub(crate) async fn derive_pseudonym_bytes(
    custody: &crate::custody::NapiKeyCustody,
    identity_key: &scp_platform::KeyHandle,
    context_id: &str,
) -> Result<[u8; 32], ScpNapiError> {
    let pseudonym = custody
        .derive_pseudonym(identity_key, context_id.as_bytes())
        .await
        .map_err(|e| pseudonym_derivation_failed(&e))?;
    // §9.10.4: the routing axis carries the 32-byte routing id of the 33-byte
    // P-256 pseudonym. `Pseudonym::from_point` already rejected a malformed
    // host-returned point, which surfaced above as SCP-IDENT-1055.
    Ok(*pseudonym.routing_id())
}

/// Resolves a member's per-context pseudonym from the bridge identity registry,
/// hard-failing with the canonical identity codes.
///
/// Mirrors the `PyO3` reference bridge's `derive_member_pseudonym(bi, did,
/// context_id)`: resolves the importer/joiner's custody + identity key from the
/// registry (a miss is missing key material → SCP-IDENT-1054), then routes
/// through [`derive_pseudonym_bytes`] for the 1055 contract. Used by the
/// (encrypted-only) IMPORT path and the encrypted JOIN path so the routing axis
/// is never silently degraded to the reserved `[0u8; 32]` sentinel.
async fn derive_member_pseudonym_required(
    bi: &NapiBridgeInstance,
    did: &str,
    context_id: &str,
) -> napi::Result<[u8; 32]> {
    let custody_and_key = crate::runtime::with_identity(bi, did, |entry| {
        Ok((entry.custody.clone(), entry.identity.identity_key))
    })
    .map_err(|_| {
        NapiError::from(ScpNapiError::Identity {
            message: "cannot derive pseudonym without retained key material — \
                      encrypted contexts require a real per-member routing ID"
                .to_owned(),
            code: codes::IDENT_1054.to_owned(),
        })
    })?;
    let (custody, identity_key) = custody_and_key;
    derive_pseudonym_bytes(&custody, &identity_key, context_id)
        .await
        .map_err(NapiError::from)
}

/// Best-effort §9.10.4 pseudonym announcement (NAPI).
///
/// The caller decides WHETHER to announce — a pseudonym is present on join, or
/// the imported context is non-broadcast — and this helper owns the HOW so the
/// join and import paths cannot drift apart. It runs over the retained callback
/// custody (OS-keychain/HSM, production) exactly like the `PyO3` import reference.
/// Best-effort: a sign-only custody that cannot export raw signing bytes simply
/// skips, and peers recover on the announcer's next explicit announcement. Never
/// panics — a missing key or a dropped reply is swallowed.
async fn announce_pseudonym_best_effort(
    bi: &NapiBridgeInstance,
    sup: &scp_core::context::supervisor::Supervisor,
    did: &str,
    context_id: &str,
) {
    // Best effort by design (see the UniFFI bridge's
    // `announce_pseudonym_best_effort`): peers recover on the next explicit
    // announcement. A failure is logged, never discarded silently. The
    // announcement signs through custody (ADR-049 Decision 7a).
    let signer = match crate::runtime::identity_active_signer(bi, did).await {
        Ok(signer) => signer,
        Err(e) => {
            tracing::warn!(
                context_id,
                error = %e,
                "pseudonym announcement skipped: the active signer cannot be built"
            );
            return;
        }
    };
    use scp_core::context::actor::commands::{MessagingCommand, SendPseudonymAnnouncementPayload};
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = MessagingCommand::SendPseudonymAnnouncement {
        payload: Box::new(SendPseudonymAnnouncementPayload {
            context_id: context_id.to_owned(),
            sender_did: DID(did.to_owned()),
            signer,
        }),
        reply: tx,
    };
    match sup.dispatch_command(context_id, cmd).await {
        Ok(_) => {
            if rx.await.is_err() {
                tracing::warn!(
                    context_id,
                    "pseudonym announcement: the context dropped its reply"
                );
            }
        }
        Err(e) => tracing::warn!(context_id, error = %e, "pseudonym announcement not dispatched"),
    }
}

// ---------------------------------------------------------------------------
// Shared context-params parsing (create + Welcome-join)
// ---------------------------------------------------------------------------

/// Parses the JSON context-parameters surface through the shared
/// [`parse_context_params_json`](scp_ffi_common::context_params_json::parse_context_params_json),
/// which a child creation proposal's `params` also goes through, so the
/// create call, the Welcome join and a child's parameters read one grammar.
///
/// # Errors
///
/// Returns `ScpNapiError::Validation` with the code
/// [`ContextParamsError::code`](scp_ffi_common::context_params::ContextParamsError::code)
/// gives: `SCP-VALID-7004` if `ceiling` is absent or `null`,
/// `SCP-VALID-7005` if it is an empty array, and `SCP-VALID-7000` for a
/// malformed or non-object JSON, an unknown member, a malformed `ceiling`,
/// or parameters the common builder refuses.
fn parse_context_params(
    params_json: &str,
    creator: &DID,
) -> napi::Result<scp_ffi_common::context_params_json::ParsedContextParams> {
    scp_ffi_common::context_params_json::parse_context_params_json(params_json, creator).map_err(
        |e| {
            NapiError::from(ScpNapiError::Validation {
                message: e.to_string(),
                code: e.code().to_owned(),
            })
        },
    )
}

// ---------------------------------------------------------------------------
// Bridge functions — context lifecycle (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of `context_create`.
///
/// Takes an `Arc<NapiBridgeInstance>` so the returned handle can retain a
/// clone for subsequent bridge-scoped operations without depending on the
/// process-global default bridge.
pub(crate) async fn context_create_on(
    bi: &Arc<NapiBridgeInstance>,
    identity: &NapiIdentity,
    params_json: String,
) -> napi::Result<NapiContextHandle> {
    crate::napi_check_handle!(&bi.core, identity);
    validate_did(&identity.inner.did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // Parse the legible params once via the shared helper (also used by the
    // Welcome-join path) so the two entry points cannot drift.
    let parsed = parse_context_params(&params_json, &DID(identity.inner.did.clone()))?;
    let context_params = parsed.core;

    // Extract key custody and signing key from the identity handle.
    let custody = identity.inner.custody.clone();
    let signing_key = identity
        .inner
        .scp_identity
        .as_ref()
        .map(|id| id.active_signing_key);

    // Spec §18.4.1: context IDs MUST be 64-char lowercase hex so they
    // embed in `scp://context/<context_id_hex>` URIs. The shared helper
    // in `scp-ffi-common` is the single source of truth for all three
    // bridges — see ADR-048 §7a.
    let context_id = scp_ffi_common::generate_context_id();
    let creator_did = identity.inner.did.clone();

    // Initialize the Supervisor if not already done (first context_create call).
    // Passes the creator DID to NodeMlsFactory for real MLS encryption (#1294).
    crate::runtime::init_supervisor(bi, &creator_did);

    // Derive the context-scoped pseudonym routing ID (§9.10.4, SCP-214 criterion 5).
    // Derived BEFORE create_context so it can be passed to the ContextManager.
    //
    // ENCRYPTED contexts hard-fail derivation (a zero pseudonym produces a
    // silently unusable context); BROADCAST contexts soft-fail to `None` (no
    // per-member pseudonym, spec §5.14 — the runtime ignores the value). Branch
    // on the authoritative resolved mode.
    let create_is_broadcast = matches!(
        context_params.mode,
        scp_core::context::params::ContextMode::Broadcast
    );
    let local_pseudonym: Option<[u8; 32]> = if create_is_broadcast {
        None
    } else {
        Some(derive_context_pseudonym_required(identity, &context_id).await?)
    };

    // Route through the ADR-049 lifecycle dispatch surface
    // ([`Supervisor::dispatch_lifecycle_command`](scp_core::context::supervisor::Supervisor::dispatch_lifecycle_command))
    // rather than calling a `ContextManager` method directly. The actor
    // mailbox wraps the delegated call in the 30s transport-timeout budget.
    // The bridge's relay set hosts the new context (§5.12.3.1 `relay_urls`,
    // PUSH-025).
    let relay_urls = bi
        .core
        .context_relay_urls()
        .map_err(|e| NapiError::from(crate::transport::map_transport_lock_error(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let core_handle = {
        use scp_core::context::actor::commands::{CreateContextPayload, LifecycleCommand};
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::CreateContext {
            payload: Box::new(CreateContextPayload {
                context_id: context_id.clone(),
                params: context_params,
                creator_did: DID(creator_did.clone()),
                local_pseudonym,
                relay_urls,
            }),
            reply: tx,
        };
        sup.dispatch_lifecycle_command(cmd)
            .await
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        rx.await
            .map_err(|e| {
                NapiError::from(ScpNapiError::Context {
                    message: format!("shim reply dropped: {e}"),
                    code: codes::CTX_2000.to_owned(),
                })
            })?
            .map_err(|e| NapiError::from(create_context_failure(e)))?
    };

    // Register the creator's DID as a local DID for defense-in-depth. Routes
    // through the supervisor's direct method — the local-DID set is
    // supervisor-wide (no per-context command target).
    sup.register_local_did(DID(creator_did.clone())).await;

    // Register the created context in the known-contexts discovery registry so
    // the CREATOR surfaces its own context, closing the last cell of the
    // 3-bridges × 3-ops discovery matrix (PyO3 and UniFFI already register on
    // create; napi already registers on join and join_from_welcome). Reuse the
    // creator's derived §9.10.4 pseudonym as the routing id for encrypted
    // contexts; fall back to broadcast_routing_id (plain SHA-256, matching the
    // send path) for broadcast contexts, which carry no per-member pseudonym.
    // Infallible and idempotent (overwrites), so it is safe after the committed
    // create and needs no rollback.
    let routing_id = local_pseudonym.unwrap_or_else(|| {
        if create_is_broadcast {
            scp_core::context::broadcast_routing_id(&context_id)
        } else {
            scp_core::context::context_routing_id(&context_id)
        }
    });
    bi.core
        .register_known_context_from_runtime(
            &context_id,
            routing_id,
            creator_did.clone(),
            scp_clock::SystemClock.now_secs(),
        )
        .await;

    // §9.10.4: a freshly created context has exactly one member, so the
    // pseudonym routing-ID announcement has no recipients and is a guaranteed
    // no-op on create. The routing ID is already registered with the
    // ContextManager via `local_pseudonym` in the create payload, and is
    // announced on `context_join` where existing members must learn it.
    // Emitting it here would sign an announcement that no member receives.
    // PyO3's `py_context_create` still emits this
    // no-op announcement; not replicating it here is intentional. Converging
    // the reference bridge is tracked separately.

    let handle = NapiContextHandle::from_inner(NapiContextHandleInner {
        context_id,
        state: std::sync::Mutex::new(ContextState::Active),
        creator_did,
        mode: parsed.mode,
        ceiling: parsed
            .ceiling
            .iter()
            .filter_map(|s| {
                scp_core::context::roles::Capability::new(s).map(|c| c.ucan_capability_name())
            })
            .collect(),
        ceiling_policy: parsed.ceiling_policy,
        ttl_seconds: parsed.ttl_seconds,
        promotion_policy: parsed.promotion_policy,
        governance: parsed.governance,
        economic_policy: parsed.economic_policy,
        custody,
        signing_key,
        core_handle: Some(core_handle),
        subscription_cancel: std::sync::Mutex::new(CancellationToken::new()),
        subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        bi: Arc::clone(bi),
        instance_id: bi.instance_id(),
    });
    crate::runtime::track_context_handle(&handle.bi, &handle.context_id);
    increment_handle_count();
    Ok(handle)
}

/// Per-bridge-instance implementation of [`Scp::context_join`](crate::scp::Scp::context_join).
#[allow(clippy::needless_pass_by_value)]
pub(crate) async fn context_join_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    identity_did: String,
    spending_ucan_jwt: Option<String>,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&identity_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // The supervisor actor answers the lifecycle question, never the handle's
    // cached string — see `crate::runtime::require_active_context`.
    crate::runtime::require_active_context(bi, &handle.context_id, "join context", |msg| {
        ScpNapiError::Context {
            message: msg,
            code: codes::CTX_2013.to_owned(),
        }
    })
    .await
    .map_err(NapiError::from)?;

    // Parse the optional spending UCAN JWT once at the bridge boundary so
    // malformed tokens are rejected before any expensive crypto work. Mirrors
    // the PyO3 bridge's parse-and-thread pattern at scp-ffi/src/context.rs.
    let spending_ucan = spending_ucan_jwt
        .as_deref()
        .map(|jwt| {
            scp_core::crypto::ucan::validate::parse_ucan(jwt).map_err(|e| {
                NapiError::from(ScpNapiError::Context {
                    message: format!("invalid spending UCAN: {e}"),
                    code: codes::ECON_12061.to_owned(),
                })
            })
        })
        .transpose()?;

    // No `init_supervisor` call here: the lifecycle gate above already refused
    // with SCP-CTX-2000 unless this instance holds a supervisor and is not
    // suspended, so join is never the operation that attaches one.
    let core_handle = handle.require_core_handle().map_err(NapiError::from)?;

    // §9.10.4: Derive pseudonym for the joining member so it can be stored
    // in PerContextState and announced to other members.
    //
    // ENCRYPTED contexts hard-fail derivation: a soft-failed join into an
    // encrypted context yields `None`, which the runtime maps to the reserved
    // `[0u8; 32]` sentinel — peers reject any announce of a reserved value, so
    // the joiner becomes permanently unaddressable with no error surfaced.
    // Route through `derive_member_pseudonym_required` to propagate the
    // canonical identity codes (1054/1055/1056) at create/import
    // granularity. BROADCAST contexts soft-fail to `None`: they carry no
    // per-member pseudonym (spec §5.14) and the runtime ignores the value.
    let context_id = handle.context_id.clone();
    let join_is_broadcast = matches!(
        core_handle.params().mode,
        scp_core::context::params::ContextMode::Broadcast
    );
    let local_pseudonym: Option<[u8; 32]> = if join_is_broadcast {
        None
    } else {
        Some(derive_member_pseudonym_required(bi, &identity_did, &context_id).await?)
    };

    // Generate a real MLS key package for the joining member (#1294).
    // The key package contains the joiner's SCP credential (DID) and is
    // validated by NodeMlsFactory::validate_key_package before MLS
    // group addition. It runs after derivation, so a joiner with no key
    // material fails with derivation's `SCP-IDENT-1054` first.
    let kp_bytes = mint_self_join_key_package(bi, &identity_did).await?;

    let key_package = scp_core::context::membership::KeyPackage {
        owner_did: DID(identity_did.clone()),
        mls_key_package_bytes: Some(kp_bytes),
    };

    // Route through the ADR-049 lifecycle dispatch surface.
    use scp_core::context::actor::commands::{JoinContextPayload, LifecycleCommand};
    let sup = crate::runtime::supervisor(bi)?;
    let join_ctx_id = context_id.clone();
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::JoinContext {
            payload: Box::new(JoinContextPayload {
                context_id: join_ctx_id,
                key_package,
                spending_ucan,
                local_pseudonym,
            }),
            reply: tx,
        };
        sup.dispatch_lifecycle_command(cmd)
            .await
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        rx.await
            .map_err(|e| {
                NapiError::from(ScpNapiError::Context {
                    message: format!("join_context shim reply dropped: {e}"),
                    code: codes::CTX_2013.to_owned(),
                })
            })?
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    }

    // §9.10.4: Send pseudonym announcement to inform existing members.
    // Best-effort: if the signing key is not available, skip silently.
    if local_pseudonym.is_some() {
        announce_pseudonym_best_effort(bi, sup, &identity_did, &context_id).await;
    }

    // Register the joined context in the known-contexts discovery registry so the
    // JOINER surfaces its own plain-joined context, closing the discovery
    // asymmetry with context_join_from_welcome (which registers post-commit).
    // Reuse the joiner's derived §9.10.4 pseudonym as the routing id for
    // encrypted contexts; fall back to broadcast_routing_id (plain SHA-256,
    // matching the send path) for broadcast contexts, which carry no per-member
    // pseudonym. Infallible and idempotent (overwrites), so it is safe after the
    // committed join and needs no rollback.
    let routing_id = local_pseudonym.unwrap_or_else(|| {
        if join_is_broadcast {
            scp_core::context::broadcast_routing_id(&context_id)
        } else {
            scp_core::context::context_routing_id(&context_id)
        }
    });
    bi.core
        .register_known_context_from_runtime(
            &context_id,
            routing_id,
            identity_did.clone(),
            scp_clock::SystemClock.now_secs(),
        )
        .await;

    Ok(())
}

// ---------------------------------------------------------------------------
// spawn-from-Welcome join (ADR-049 Phase 2J)
// ---------------------------------------------------------------------------

/// The opaque `(reservation_id, key_package_public)` pair returned by
/// [`reserve_key_package_on`].
///
/// The private signer state never leaves the node's `KeyPackage` actor — only
/// PUBLIC bytes cross the FFI boundary. Mirrors the `PyO3` reference bridge's
/// `(str, bytes)` return, surfaced here as a flat named-field object (napi
/// idiom) rather than a positional tuple.
#[napi(object)]
pub struct NapiKeyPackageReservation {
    /// Opaque reservation id — a lookup key, not a capability. Pass back to
    /// [`context_join_from_welcome_on`] for the Welcome this `KeyPackage`
    /// addresses.
    pub reservation_id: String,
    /// The PUBLIC MLS `KeyPackage` bytes to hand (out of band) to the context
    /// creator, who adds them to its MLS group to mint the addressed Welcome.
    pub key_package_public: Vec<u8>,
}

/// A sealed, signed invitation bundle (ADR-049 Phase 2J; FFI-02 Option A).
///
/// The wire artifact produced by [`invite_member_on`] on the creator side and
/// consumed by [`context_join_from_welcome_on`] on the joiner side. Flat
/// named-field object per the agent-first API tenet, mirroring the `PyO3`
/// reference bridge's `PySealedInvitation` and the runtime wire type
/// [`SealedInvitation`](scp_core::context::invitation_helpers::SealedInvitation):
/// `enc` is the RFC 9180 DHKEM(P-256) encapsulated key (65 bytes) and `ciphertext` is
/// the HPKE ciphertext (`ct = ciphertext || tag`) of the serialized, signed
/// `ActorInvitationBundle`. Both are opaque bytes — the joiner does not interpret
/// them; the runtime opens the bundle and authenticates it. `context_id` /
/// `creator_did` are UNTRUSTED binding hints used only to rebuild the HPKE
/// `info`/`aad`; authority derives from the signed bundle after the open.
#[napi(object)]
pub struct NapiSealedInvitation {
    /// Binding hint: the context id the bundle was sealed for.
    pub context_id: String,
    /// Binding hint: the creator DID the bundle was sealed by.
    pub creator_did: String,
    /// RFC 9180 DHKEM(P-256) encapsulated key (`enc`): a 65-byte
    /// uncompressed point. The join validates it before any custody call
    /// (spec 09 §9.16.2, fail-closed).
    pub enc: Vec<u8>,
    /// RFC 9180 HPKE ciphertext (`ct = ciphertext || tag`).
    pub ciphertext: Vec<u8>,
}

/// The outcome of [`invite_member_on`].
///
/// Carries the sealed [`NapiSealedInvitation`] `bundle` (directly usable as the
/// `sealed` argument to `context_join_from_welcome` — no re-boxing) plus
/// `delivered`: `true` if the runtime published the sealed bundle to the
/// invitee's routing id, `false` if the caller (or transport) must deliver
/// `bundle` itself.
///
/// `invite_member` supports only `SingleAdmin` contexts today; a voting-governed
/// context throws an error (governed-context invitations are not yet
/// implemented) rather than surfacing here. This is an extensible object — a
/// future governed-invite outcome is added additively — mirroring the `PyO3`
/// reference bridge's `PyInviteMemberOutcome`.
#[napi(object)]
pub struct NapiInviteMemberOutcome {
    /// The sealed invitation bundle — pass it directly to
    /// `context_join_from_welcome`.
    pub bundle: NapiSealedInvitation,
    /// Whether the runtime published the sealed invitation to the invitee's
    /// routing id (`true`) or the caller must deliver it (`false`).
    pub delivered: bool,
}

impl NapiInviteMemberOutcome {
    /// Maps a runtime
    /// [`InviteMemberOutcome`](scp_core::context::supervisor::InviteMemberOutcome)
    /// to its flat bridge projection. Mirrors the `PyO3` reference bridge's
    /// `PyInviteMemberOutcome::from_outcome` exactly (same `bundle` + `delivered`
    /// shape).
    fn from_outcome(outcome: scp_core::context::supervisor::InviteMemberOutcome) -> Self {
        use scp_core::context::supervisor::InviteMemberOutcome;
        match outcome {
            InviteMemberOutcome::Sealed { bundle, delivered } => Self {
                bundle: NapiSealedInvitation {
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

/// The handle-facing string projections of an AUTHENTICATED
/// [`ContextParams`](scp_core::context::ContextParams), used to rebuild a
/// [`NapiContextHandle`] from the params the creator actually signed (never from
/// caller input). Peer of the `PyO3` reference bridge's
/// `PyContextParams::from_core_params`, restricted to the fields the NAPI handle
/// carries. String forms match this bridge's own conventions (capitalized
/// `mode`, snake-case `governance`/`ceilingPolicy`/`promotionPolicy`) so the
/// Welcome-joined handle is indistinguishable from a created/joined one.
struct CoreParamHandleFields {
    mode: String,
    ceiling: Vec<String>,
    ceiling_policy: String,
    ttl_seconds: Option<u64>,
    promotion_policy: Option<String>,
    governance: String,
    economic_policy: Option<String>,
}

/// Projects an authenticated [`ContextParams`](scp_core::context::ContextParams)
/// into the [`NapiContextHandle`] string fields. Ceiling entries are normalized
/// to their enforced UCAN capability-name form (`{resource}:{action}`), matching
/// the `context_create` / `context_join` handle-build sites.
fn handle_fields_from_core_params(
    params: &scp_core::context::ContextParams,
) -> CoreParamHandleFields {
    use scp_core::context::params::{CeilingPolicy, ContextMode, PromotionPolicy};

    let mode = match params.mode {
        ContextMode::Encrypted => "Encrypted",
        ContextMode::Broadcast => "Broadcast",
    }
    .to_owned();
    let ceiling_policy = match params.ceiling_policy {
        CeilingPolicy::Governed => "governed",
        CeilingPolicy::Immutable => "immutable",
    }
    .to_owned();
    let promotion_policy = Some(
        match params.promotion_policy {
            PromotionPolicy::Promotable => "promotable",
            PromotionPolicy::NoPromotion => "no_promotion",
        }
        .to_owned(),
    );
    let governance =
        scp_ffi_common::context_params::governance_model_name(&params.governance).to_owned();
    let ceiling: Vec<String> = params
        .ceiling
        .iter()
        .map(scp_core::context::roles::Capability::ucan_capability_name)
        .collect();
    let economic_policy = params
        .economic_policy
        .as_ref()
        .and_then(|ep| serde_json::to_string(ep).ok());

    CoreParamHandleFields {
        mode,
        ceiling,
        ceiling_policy,
        ttl_seconds: params.ttl.map(|d| d.as_secs()),
        promotion_policy,
        governance,
        economic_policy,
    }
}

/// Bridge-level local-custody gate for the bare-`DID` join-side bootstraps
/// ([`reserve_key_package_on`] / [`context_join_from_welcome_on`]), mirroring
/// the `PyO3` reference bridge's `ensure_local_custody` and the trust model of
/// `context_create`: a node-level bootstrap only runs on behalf of an identity
/// this bridge locally custodies.
///
/// Presence in the identity registry is exactly the local-custody signal — the
/// Welcome-join path enforces the identical gate implicitly via
/// [`derive_member_pseudonym_required`], but reserve derives no pseudonym, so it
/// needs this explicit up-front check. Fails closed with the identity-not-found
/// error (`SCP-IDENT-1001`) when the DID is not a locally-custodied identity.
fn ensure_local_custody(bi: &NapiBridgeInstance, did: &str) -> napi::Result<()> {
    crate::runtime::with_identity(bi, did, |_| Ok(())).map_err(NapiError::from)
}

/// Mints the `KeyPackage` `identity_did` joins a context with: its leaf carries
/// the identity's wrapping key (`0xFF01`) and a `0xFF03` attestation signed
/// through the identity's `#active` custody key (spec 09 §9.7.1). A mint
/// failure keeps its typed `ContextError` code.
async fn mint_self_join_key_package(
    bi: &NapiBridgeInstance,
    identity_did: &str,
) -> napi::Result<Vec<u8>> {
    let active_signer = crate::runtime::identity_active_signer(bi, identity_did).await?;
    crate::runtime::supervisor(bi)?
        .mint_attested_key_package(&DID(identity_did.to_owned()), &active_signer)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))
}

/// Per-bridge-instance implementation of `reserve_key_package`.
///
/// Reserves one of the owning identity's pooled MLS `KeyPackage`s for a
/// spawn-from-Welcome join. The join-side peer of [`context_create_on`]: a node
/// that intends to JOIN by receiving a Welcome first reserves a single-use
/// `KeyPackage` under its own identity; the returned PUBLIC bytes are handed to
/// the context creator (out of band) and the `reservation_id` is passed back to
/// [`context_join_from_welcome_on`].
///
/// Local-identity custody is enforced at the bridge (the same trust model as
/// `context_create`): `owning_did` MUST be a locally-custodied identity.
pub(crate) async fn reserve_key_package_on(
    bi: &NapiBridgeInstance,
    owning_did: String,
) -> napi::Result<NapiKeyPackageReservation> {
    validate_did(&owning_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    // Local-custody gate — same trust model as context_create.
    ensure_local_custody(bi, &owning_did)?;

    // reserve may be a node's FIRST context op (it joins from a Welcome before
    // it ever creates), so attach the supervisor here. `init_supervisor` is
    // idempotent (OnceLock, first-call-wins); `context_join` never attaches
    // one and refuses with SCP-CTX-2000 until an earlier operation has.
    crate::runtime::init_supervisor(bi, &owning_did);

    // Every pooled KeyPackage carries a `0xFF03` attestation signed through
    // the identity's `#active` custody key (spec 09 §9.7.1).
    let active_signer = crate::runtime::identity_active_signer(bi, &owning_did).await?;
    let sup = crate::runtime::supervisor(bi)?;
    let sup = Arc::clone(sup);
    let (reservation_id, kp_public) = sup
        .reserve_key_package(DID(owning_did), &active_signer)
        .await
        .map_err(|e| {
            NapiError::from(typed_supervisor_failure(
                "reserve_key_package",
                codes::CTX_2000,
                &e,
            ))
        })?;

    Ok(NapiKeyPackageReservation {
        reservation_id: reservation_id.to_string(),
        key_package_public: kp_public,
    })
}

/// Tears down a committed Welcome join whose bridge state a concurrent close
/// removed, and returns the join's `CTX_2040` error, or the teardown's own
/// error when the discard fails (when the actor did not exit in time, the
/// Supervisor deletes the snapshot once it has).
async fn tear_down_vanished_join(
    bi: &crate::runtime::NapiBridgeInstance,
    sup: &Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
) -> ScpNapiError {
    let discarded = sup.discard_joined_context(context_id).await;
    crate::runtime::release_context(bi, context_id);
    if let Err(e) = discarded {
        return ScpNapiError::from(e);
    }
    ScpNapiError::Context {
        message: format!(
            "bridge state for context '{context_id}' vanished between the reversible \
             registration and the committed join; the just-committed actor was torn down so \
             no context stays live without bridge state"
        ),
        code: codes::CTX_2040.to_owned(),
    }
}

/// Per-bridge-instance implementation of `context_join_from_welcome`.
///
/// Completes the reserve → Welcome → join handshake begun by
/// [`reserve_key_package_on`]: given the Welcome the context creator minted for
/// a previously-reserved `KeyPackage`, this installs the joined MLS group,
/// derives the joiner's §9.10.4 routing pseudonym, persists the initial keyed
/// snapshot fail-closed, registers a context actor, and records the joined
/// context in the known-contexts discovery registry. Without it a
/// Welcome-joined node can DECRYPT but cannot SEND (no actor-backed handle).
///
/// Ordering discipline mirrors the `PyO3` reference bridge exactly: validate →
/// derive pseudonym via custody (hard-fail a non-custodied joiner BEFORE any
/// effect; never caller-supplied) → parse the reservation id (transparent serde
/// round-trip, before any registry mutation) → register FFI state REVERSIBLY
/// (Occupied fails closed pre-consume; member-insert failure rolls back) →
/// irreversible `spawn_actor_from_welcome` (on `Err`: `remove_context`
/// rollback) → post-commit infallible known-context discovery registration.
pub(crate) async fn context_join_from_welcome_on(
    bi: &Arc<NapiBridgeInstance>,
    owning_did: String,
    sealed: NapiSealedInvitation,
    reservation_id: String,
) -> napi::Result<NapiContextHandle> {
    validate_did(&owning_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&sealed.creator_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    scp_ffi_common::validate::validate_context_id(&sealed.context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    // NOTE: the joiner no longer supplies `params`/`welcome_bytes`. The
    // authoritative params + Welcome now travel INSIDE the signed, sealed
    // `ActorInvitationBundle` (`sealed.enc`/`sealed.ciphertext`), which the runtime
    // opens and authenticates. The old up-front broadcast-mode check is gone:
    // there are no caller params to inspect, and a broadcast bundle (which
    // carries no MLS Welcome, spec §5.14) is rejected INSIDE the runtime at the
    // fused `ConfirmConsume` — not at this boundary.

    // spawn-from-Welcome always stands up an ENCRYPTED context and may be the
    // joiner's first context op, so attach the node's supervisor here.
    // `init_supervisor` is idempotent (OnceLock, first-call-wins);
    // `context_join` never attaches one.
    crate::runtime::init_supervisor(bi, &owning_did);

    // §9.10.4 + local-custody enforcement: DERIVE the joiner's routing pseudonym
    // from its locally-custodied identity — never caller-supplied. This is the
    // SAME custody gate context_create uses; a non-custodied joiner hard-fails
    // here with SCP-IDENT-1054 BEFORE the single-use KeyPackage is consumed.
    let local_pseudonym =
        derive_member_pseudonym_required(bi, &owning_did, &sealed.context_id).await?;

    // Reconstruct the opaque reservation id via its sanctioned transparent serde
    // form (a bare string). It is a lookup key, not a capability — a bogus id
    // simply fails the fused consume match downstream, it grants nothing. Parsed
    // BEFORE any registry mutation so a malformed id can't leave orphaned state.
    let reservation: scp_core::context::supervisor::ReservationId =
        serde_json::from_value(serde_json::Value::String(reservation_id)).map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("invalid reservation id: {e}"),
                code: codes::CTX_2000.to_owned(),
            })
        })?;

    // Resolve the supervisor handle BEFORE any reversible registration. The
    // lookup needs no registered bridge state and short-circuits on `?` —
    // resolving it AFTER `register_ffi_state` would leak the just-registered
    // (reversible) state with no rollback on its failure, and a later same-id
    // retry would then hard-fail the Occupied check. Order: custody-derive
    // (above) → supervisor-resolve → custody+active-key resolve →
    // register-reversible → spawn → rollback-on-Err → authenticated ceiling
    // re-sync.
    let sup = crate::runtime::supervisor(bi)?;
    let sup = Arc::clone(sup);

    // Resolve the joiner's OWN custody provider + `#active` KeyHandle (the same
    // locally-custodied identity the pseudonym was derived from), retained
    // (custody `Arc` cloned, `KeyHandle` is `Copy`) so the returned handle can
    // sign subsequent ops. The join itself opens the sealed bundle through the
    // supervisor's own wrapping key for this identity (spec 09 §9.16.1); no
    // private key crosses the FFI (ADR-006).
    let (custody, active_handle) = crate::runtime::with_identity(bi, &owning_did, |entry| {
        Ok((entry.custody.clone(), entry.identity.active_signing_key))
    })
    .map_err(NapiError::from)?;

    // Register the bridge-side FFI state (UCAN validation state) as a REVERSIBLE
    // precheck BEFORE the irreversible runtime join. Mirrors the PyO3 reference,
    // which registers FFI state first and rolls it back if the runtime step
    // fails. `register_ffi_state` hard-errors on an already-registered context
    // (Occupied) — that collision fails the join HERE, BEFORE
    // `spawn_actor_from_welcome` consumes the single-use KeyPackage, and leaves
    // any pre-existing entry untouched (never roll back state we did not create).
    //
    // FLAG-1: the caller supplies no ceiling, so register with an empty slice.
    // The Occupied dedup is keyed on `context_id`, so the "detect a duplicate
    // BEFORE consuming the single-use KeyPackage" crash-safety holds whatever
    // the ceiling. The bridge state carries no role state and no membership:
    // `spawn_actor_from_welcome` stores the AUTHENTICATED membership and
    // ceiling in the spawned actor.
    crate::runtime::register_ffi_state(bi, &sealed.context_id, &[]).map_err(NapiError::from)?;

    let req = scp_core::context::supervisor::WelcomeJoinRequest {
        creator_did: DID(sealed.creator_did.clone()),
        context_id: sealed.context_id.clone(),
        sealed_bundle_enc: sealed.enc.clone(),
        sealed_bundle_ct: sealed.ciphertext.clone(),
        reservation_id: reservation,
        local_pseudonym: Some(local_pseudonym),
    };
    // Irreversible: open + authenticate the sealed bundle, consume the
    // KeyPackage, install the joined MLS group, persist the keyed snapshot,
    // register the context actor. On failure, roll the reversible FFI state
    // (and — via `remove_context` → `remove_known_context` — any known-context
    // discovery entry) back so an errored join leaves no orphaned bridge state
    // beside a runtime that never committed.
    let core_handle = match sup
        .spawn_actor_from_welcome(DID(owning_did.clone()), req)
        .await
    {
        Ok(handle) => handle,
        Err(e) => {
            crate::runtime::remove_context(bi, &sealed.context_id);
            // A typed custody failure keeps its custody code (a wrapping key
            // the custody cannot agree with is `SCP-CRYPTO-4006`) through
            // `typed_supervisor_failure`.
            return Err(NapiError::from(typed_supervisor_failure(
                "context_join_from_welcome",
                codes::CTX_2013,
                &e,
            )));
        }
    };

    // The supervisor serves the id again, so a release mark a prior close left
    // no longer applies.
    crate::runtime::readmit_context(bi, &sealed.context_id);

    // BLACK-2JF-01, post-irreversible-commit compensation: the presence probe
    // below misses when the bridge state this join registered is gone.
    // Returning without a teardown would strand a live actor behind a handle
    // with no bridge state. `discard_joined_context` removes the actor handle, destroys
    // the resident MLS group, and deletes the durable snapshot the join
    // persisted; a bare `despawn_actor` would leave the group and the snapshot
    // behind, so a restart would restore the context and a fresh re-join would
    // collide with it.
    if !crate::runtime::ucan_registry(bi).contains_key(&sealed.context_id) {
        return Err(NapiError::from(
            tear_down_vanished_join(bi, &sup, &sealed.context_id).await,
        ));
    }

    // Runtime join committed. Register the context in the known-contexts
    // discovery registry so a Welcome-joined context is surfaced by discovery,
    // exactly as `context_create` peers do post-create. Infallible and
    // idempotent (overwrites), so it is safe after the irreversible commit and
    // needs no rollback. The routing id is the joiner's derived §9.10.4
    // pseudonym (`local_pseudonym` is `Copy`, still valid after the request
    // move); the member is the JOINER, the member `spawn_actor_from_welcome`
    // recorded in the supervisor's role state.
    bi.core
        .register_known_context_from_runtime(
            &sealed.context_id,
            local_pseudonym,
            owning_did.clone(),
            scp_clock::SystemClock.now_secs(),
        )
        .await;

    // Build the returned handle from the AUTHENTICATED params carried by the
    // joined MLS group's signed context binding — NOT from caller input (there is
    // none). The ceiling, mode, governance, and policies reflect what the creator
    // actually signed. The custody + `#active` KeyHandle resolved above are
    // retained so the handle can sign subsequent context ops (send / export).
    let fields = handle_fields_from_core_params(core_handle.params());
    let handle = NapiContextHandle::from_inner(NapiContextHandleInner {
        context_id: sealed.context_id,
        state: std::sync::Mutex::new(ContextState::Active),
        creator_did: sealed.creator_did,
        mode: fields.mode,
        ceiling: fields.ceiling,
        ceiling_policy: fields.ceiling_policy,
        ttl_seconds: fields.ttl_seconds,
        promotion_policy: fields.promotion_policy,
        governance: fields.governance,
        economic_policy: fields.economic_policy,
        custody: Some(custody),
        signing_key: Some(active_handle),
        core_handle: Some(core_handle),
        subscription_cancel: std::sync::Mutex::new(CancellationToken::new()),
        subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        bi: Arc::clone(bi),
        instance_id: bi.instance_id(),
    });
    crate::runtime::track_context_handle(&handle.bi, &handle.context_id);
    increment_handle_count();
    Ok(handle)
}

/// Per-bridge-instance implementation of `invite_member` (ADR-049 Phase 2J;
/// FFI-02 Option A).
///
/// The creator (or admin) seals the context's genesis params + Welcome for the
/// invitee under RFC 9180 HPKE, binding them to the invitee's `KeyPackage`. Only
/// a `SingleAdmin` context is supported today: the invite is unilateral and
/// returns a [`NapiInviteMemberOutcome`] whose `bundle` is the sealed
/// [`NapiSealedInvitation`] — pass it directly to `context_join_from_welcome`. A
/// voting-governed context returns `Err` (governed-context invitations are not
/// yet implemented). Mirrors the `PyO3` reference bridge's `invite_member`
/// exactly.
///
/// The inviter MUST be a locally-custodied identity: the invite is signed under
/// its `#active` key, resolved (and exported for the single runtime driver call)
/// via the identity registry. The raw signing key is wiped the moment the invite
/// is produced (`SigningKey` is `ZeroizeOnDrop`, so the explicit early `drop`
/// triggers the wipe).
///
/// The bundle carries the context's stored relay set (§5.12.3.1
/// `relay_urls`), which the runtime reads; the caller supplies none.
pub(crate) async fn invite_member_on(
    bi: &NapiBridgeInstance,
    context_id: String,
    creator_did: String,
    invitee_did: String,
    invitee_key_package: Vec<u8>,
) -> napi::Result<NapiInviteMemberOutcome> {
    scp_ffi_common::validate::validate_context_id(&context_id)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&creator_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&invitee_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    let sup = crate::runtime::supervisor(bi)?;
    let sup = Arc::clone(sup);

    // Resolve the inviter's retained custody + `#active` KeyHandle from the
    // identity registry (a non-custodied inviter hard-fails here with
    // SCP-IDENT-1001, before any context lookup), then build the custody signer
    // the invite signs through (ADR-049 Decision 7a). The private key stays in
    // custody.
    let signer = crate::runtime::identity_active_signer(bi, &creator_did).await?;

    let outcome = sup
        .invite_member(
            context_id,
            DID(creator_did),
            DID(invitee_did),
            invitee_key_package,
            &signer,
        )
        .await;

    let outcome = outcome.map_err(|e| {
        NapiError::from(typed_supervisor_failure(
            "invite_member",
            codes::CTX_2013,
            &e,
        ))
    })?;
    Ok(NapiInviteMemberOutcome::from_outcome(outcome))
}

/// Per-bridge-instance implementation of [`Scp::context_leave`](crate::scp::Scp::context_leave).
#[allow(clippy::needless_pass_by_value)]
pub(crate) async fn context_leave_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    identity_did: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    crate::runtime::require_active_context(bi, &handle.context_id, "leave context", |msg| {
        ScpNapiError::Context {
            message: msg,
            code: codes::CTX_2015.to_owned(),
        }
    })
    .await
    .map_err(NapiError::from)?;

    // Cancel the subscription task before leaving so the background relay
    // listener stops promptly.
    if let Ok(token) = handle.subscription_cancel.lock() {
        token.cancel();
    }

    let core_handle = handle.require_core_handle().map_err(NapiError::from)?;
    let did = DID(identity_did.clone());

    // Route through the ADR-049 lifecycle dispatch surface.
    use scp_core::context::actor::commands::{LeaveContextPayload, LifecycleCommand};
    let sup = crate::runtime::supervisor(bi)?;
    let leave_ctx_id = core_handle.context_id().to_owned();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = LifecycleCommand::LeaveContext {
        payload: Box::new(LeaveContextPayload {
            context_id: leave_ctx_id,
            caller_did: did.clone(),
            member_did: did,
        }),
        reply: tx,
    };
    sup.dispatch_lifecycle_command(cmd)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("leave_context shim reply dropped: {e}"),
                code: codes::CTX_2015.to_owned(),
            })
        })?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_close`](crate::scp::Scp::context_close).
pub(crate) async fn context_close_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    identity_did: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    // The bridge runs no capability check of its own. On the `Active` path the
    // supervisor's `CloseContext` dispatch below runs `ttl::close_context`,
    // which checks the `ContextClose` capability; the terminal skip runs no
    // capability check (see below).

    // Read the supervisor, not the handle's cached string. An absent actor
    // (a completed TTL expiry) and a terminal state (`Closed`, `Expired`,
    // `Tombstoned`) mean the close already happened: they skip the dispatch
    // and fall through to the release below.
    //
    // The terminal skip runs no `ContextClose` check, because
    // `ttl::close_context` runs inside the dispatch the skip removes, so any
    // holder of the handle can release this bridge's `UcanContextState` once
    // the supervisor reports no actor or a terminal state. The release marks
    // the id, and `crate::runtime::ensure_registered` refuses to rebuild a
    // marked id's revocation list and nonce tracker.
    //
    // `Poisoned` and `MigratingOut` refuse because a release while the
    // context can still return to `Active` would leave the `Active` context
    // with no revocation list on this bridge. `Closing` refuses, and the
    // refusal names `contextFinalizeClose`.
    let close_already_happened =
        match crate::runtime::read_live_context_state(bi, &handle.context_id)
            .await
            .map_err(NapiError::from)?
        {
            // The supervisor holds no actor for the id (a completed TTL
            // expiry), or the actor reports a terminal state (a finalized
            // close, an expiry, a migration tombstone): the close already
            // happened.
            // `read_live_context_state` reports an actor the supervisor still
            // holds but this bridge could not reach as `ActorBusy`, and a
            // context whose actor is mid-respawn or whose last respawn failed
            // as `ActorCrashed`, rather than as `None`, so a saturated, wedged,
            // or crashed context refuses the close instead of taking this arm.
            None
            | Some(
                scp_core::context::ContextState::Closed
                | scp_core::context::ContextState::Expired
                | scp_core::context::ContextState::Tombstoned,
            ) => true,
            Some(scp_core::context::ContextState::Active) => false,
            // `Closing` names its own successor call.
            Some(scp_core::context::ContextState::Closing) => {
                return Err(ScpNapiError::Context {
                    message: "cannot close context in 'closing' state -- the context is inside \
                              its cooperative closing window; call contextFinalizeClose to reach \
                              'closed', then close to release any state this bridge still holds \
                              for the context"
                        .to_owned(),
                    code: codes::CTX_2017.to_owned(),
                }
                .into());
            }
            Some(scp_core::context::ContextState::Poisoned) => {
                return Err(ScpNapiError::Context {
                    message: "cannot close context in 'poisoned' state -- the crash watchdog took \
                              the context out of service and an operator's clear_poison returns \
                              it to 'active'; this bridge keeps its revocation list and nonce \
                              state for the context until a close runs against a live actor"
                        .to_owned(),
                    code: codes::CTX_2017.to_owned(),
                }
                .into());
            }
            Some(other) => {
                return Err(ScpNapiError::Context {
                    message: format!(
                        "cannot close context in '{}' state -- context must be active",
                        crate::runtime::context_state_str(&other)
                    ),
                    code: codes::CTX_2017.to_owned(),
                }
                .into());
            }
        };

    // Route through the ADR-049 lifecycle dispatch surface
    // ([`Supervisor::dispatch_lifecycle_command`](scp_core::context::supervisor::Supervisor::dispatch_lifecycle_command))
    // rather than calling a `ContextManager` method directly. The actor
    // mailbox wraps the delegated call in the 30s transport-timeout budget
    // and preserves byte-identical close semantics.
    //
    // A close that already happened (see the supervisor read above) skips the
    // dispatch: either no actor serves the context, or the resident actor
    // reports `Closed`, `Expired`, or `Tombstoned`, so the bridge only has to
    // release its own state. `require_core_handle` sits inside the branch for the same
    // reason — a despawned context needs no core handle to release bridge state,
    // and demanding one would restore the leak this branch exists to close.
    if !close_already_happened {
        let core_handle = handle.require_core_handle().map_err(NapiError::from)?;
        let did = DID(identity_did.clone());
        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let sup = crate::runtime::supervisor(bi)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id: core_handle.context_id().to_owned(),
                initiator_did: did,
            }),
            reply: tx,
        };
        sup.dispatch_lifecycle_command(cmd)
            .await
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        rx.await
            .map_err(|e| {
                NapiError::from(ScpNapiError::Context {
                    message: format!("shim reply dropped: {e}"),
                    code: codes::CTX_2000.to_owned(),
                })
            })?
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    }

    // Release UCAN state for this context, and mark the id so no later call
    // rebuilds it empty, unless the id returned to `Active` after the
    // lifecycle read above. The teardown (cancelling the handle's
    // subscription, writing the handle `Closed`, and dropping the economy
    // state) runs inside the release, only while the
    // mark this close set or joined still stands, so a close that reports the
    // context stays open, or whose mark a readmit cleared, leaves the handle
    // reading "active" with its subscription running and its state in place.
    let mut set_closed = Ok(());
    let released =
        crate::runtime::release_context_unless_readmitted(bi, &handle.context_id, || {
            // Stop the background relay listener for this handle.
            if let Ok(token) = handle.subscription_cancel.lock() {
                token.cancel();
            }
            set_closed = handle.set_closed();
            // Clean up per-context economy state via the same
            // NapiBridgeInstance's core (not the process-global bridge).
            bi.core.remove_economy_state(&handle.context_id);
        })
        .await;
    if !released {
        return Err(NapiError::from(ScpNapiError::Context {
            message: "the context returned to Active while this close ran; it stays open and keeps its state on this bridge".to_owned(),
            code: codes::CTX_2017.to_owned(),
        }));
    }
    set_closed.map_err(NapiError::from)?;

    Ok(())
}

/// Per-bridge-instance implementation of `context_seed_peer_pseudonym`.
///
/// Test-only: seeds a peer's per-context pseudonym routing ID (§9.10.4) into
/// this bridge's `Supervisor`, simulating a delivered `PseudonymAnnouncement`
/// so multi-member encrypted sends do not fail closed with `SCP-CTX-2095`.
/// Mirrors the runtime `Supervisor::seed_peer_pseudonym` test helper. Gated
/// behind `testing` so it never ships in production builds.
#[cfg(feature = "testing")]
pub(crate) async fn context_seed_peer_pseudonym_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    peer_did: String,
    pseudonym: napi::bindgen_prelude::Buffer,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);

    let pseudonym_bytes: &[u8] = &pseudonym;
    if pseudonym_bytes.len() != 32 {
        return Err(ScpNapiError::Context {
            message: format!(
                "pseudonym must be exactly 32 bytes, got {}",
                pseudonym_bytes.len()
            ),
            code: codes::CTX_2095.to_owned(),
        }
        .into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(pseudonym_bytes);

    let sup = crate::runtime::supervisor(bi)?;
    sup.seed_peer_pseudonym(&handle.context_id, DID::from(peer_did.as_str()), arr)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_send`](crate::scp::Scp::context_send).
pub(crate) async fn context_send_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    identity_did: String,
    payload: Vec<u8>,
    spending_ucan_jwt: Option<String>,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&identity_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    crate::runtime::require_active_context(bi, &handle.context_id, "send to context", |msg| {
        ScpNapiError::Context {
            message: msg,
            code: codes::CTX_2019.to_owned(),
        }
    })
    .await
    .map_err(NapiError::from)?;

    let core_handle = handle.require_core_handle().map_err(NapiError::from)?;
    let did = DID(identity_did.clone());

    // The message's inner envelope is signed through the retained custody in
    // the actor turn (SCP-214 criterion 6; ADR-049 Decision 7a), so no
    // separate custody check signs here: a second sign would prompt a
    // biometric custody twice per send.

    // Parse optional spending UCAN JWT into a UcanToken for AND-composition.
    let spending_ucan = spending_ucan_jwt
        .as_deref()
        .map(scp_core::crypto::ucan::validate::parse_ucan)
        .transpose()
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("invalid spending UCAN: {e}"),
                code: codes::ECON_12061.to_owned(),
            })
        })?;

    // Route through the ADR-049 messaging dispatch surface
    // ([`Supervisor::dispatch_command`](scp_core::context::supervisor::Supervisor::dispatch_command))
    // rather than calling a `ContextManager` method directly. The actor
    // mailbox exercises the RAII [`SequenceReservation`] + 30s transport
    // timeout inside the handler and preserves byte-identical envelope
    // construction.
    use scp_core::context::actor::commands::{MessagingCommand, SendMessagePayload};
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = core_handle.context_id().to_owned();
    // ADR-039 Enforcement-Stack Layer 2: consult the per-instance persona-source
    // seam to choose the send persona (default `#active`; a future determiner —
    // RFC #2242 — overrides it), then resolve BOTH the key handle and the
    // persona from that one value (fail-closed on `#agent` with no agent key).
    // The NAPI path decomposes the signer into `(signer, signing_key_id)` across
    // the actor mailbox, so BOTH fields are taken from the SAME `MessageSigner`
    // (derived from the same persona) — they cannot diverge. The signer signs
    // through custody in the actor turn (ADR-049 Decision 7a).
    let persona = (bi.core.persona_source())();
    let resolved_signer = resolve_napi_message_signer(bi, handle, &identity_did, persona).await?;
    let signer = resolved_signer.message_signer();
    let command_signer = signer.signer().clone();
    let signing_key_id = signer.signing_key_id();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = MessagingCommand::SendMessage {
        payload: Box::new(SendMessagePayload {
            context_id: context_id.clone(),
            sender_did: did,
            payload: payload.clone(),
            signer: command_signer,
            signing_key_id,
            source_provenance: None,
            spending_ucan,
        }),
        reply: tx,
    };
    sup.dispatch_command(&context_id, cmd)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("shim reply dropped: {e}"),
                code: codes::CTX_2001.to_owned(),
            })
        })?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    Ok(())
}

/// Drop-guard for `NapiContextHandle::subscription_active`.
///
/// Ensures the flag returns to `false` on ANY exit path — both synchronous
/// error returns from `context_subscribe` *before* the relay listener task
/// is spawned AND the spawned task's own exit path (normal completion or
/// panic unwind). Without this guard a `?`-early-return between the
/// initial `swap(true)` and the `tokio::spawn` would leave the flag stuck
/// at `true`, rejecting every future `contextSubscribe(...)` call on the
/// handle with `SCP-CTX-2022` "already subscribed" (round 3 bug-catcher
/// finding).
///
/// Invariants:
/// - `Drop` stores `false` iff the guard still holds the flag.
/// - `disarm()` transfers ownership of the flag to the caller and defuses
///   `Drop`, so the outer guard can be handed to the spawned inner guard
///   atomically at the hand-off point (no intermediate "unguarded" state).
/// - Calling `disarm()` twice panics — this is impossible in the
///   `context_subscribe` flow but documented defensively.
///
/// `SeqCst` matches the ordering of the entry-side `swap(true)` guard.
struct ActiveFlagGuard(Option<Arc<std::sync::atomic::AtomicBool>>);

impl Drop for ActiveFlagGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.0.take() {
            flag.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl ActiveFlagGuard {
    /// Transfers the flag out of the guard, disabling the `Drop` reset.
    ///
    /// # Panics
    ///
    /// Panics if called twice on the same guard. In `context_subscribe`
    /// the guard is disarmed exactly once immediately before spawning
    /// the relay listener task, so the double-disarm path is unreachable
    /// in practice.
    fn disarm(mut self) -> Arc<std::sync::atomic::AtomicBool> {
        self.0.take().unwrap_or_else(|| {
            unreachable!(
                "ActiveFlagGuard disarmed twice — every call site must disarm at most once"
            )
        })
    }
}

/// Admits one subscription on `handle` and returns the guard that resets the
/// handle's subscription flag when it drops.
///
/// Refuses a second concurrent subscription with `CTX_2022`. Refuses through
/// [`require_active_context`](crate::runtime::require_active_context) a context
/// the supervisor does not report `Active`: `CTX_2021` for a state other than
/// `Active` or `Poisoned` and for a context no actor serves, `CTX_2134` for a
/// poisoned context, and the supervisor query's own error when the state read
/// fails: `CTX_2130` for a busy actor, `CTX_2135` for a crashed or
/// mid-respawn actor, and `CTX_2000` when this bridge holds no supervisor or is
/// suspended (call `resume()` and retry).
async fn subscribe_admission(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<ActiveFlagGuard> {
    // Guard: prevent duplicate subscriptions. The AtomicBool is swapped to
    // true on the first call; subsequent calls see `true` and bail.
    // The flag is reset to `false` by the spawned task when it exits (via
    // the inner `ActiveFlagGuard`) or by the outer guard below if any
    // fallible step between here and the `spawn()` returns early — so
    // re-subscription works after relay disconnect, sync-error paths, or
    // task termination.
    if handle
        .subscription_active
        .swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return Err(ScpNapiError::Context {
            message: "already subscribed — each context supports a single subscription".to_owned(),
            code: codes::CTX_2022.to_owned(),
        }
        .into());
    }

    // Outer guard — arms immediately after the swap so every `?`
    // early-return path from here to the `tasks.spawn(...)` resets the
    // flag via `Drop`. Ownership is transferred to the spawned task's
    // inner guard via `disarm()` at the hand-off point; no window exists
    // where the flag is held but un-guarded.
    let outer_guard = ActiveFlagGuard(Some(Arc::clone(&handle.subscription_active)));

    // `outer_guard` Drop resets the flag on the error return.
    crate::runtime::require_active_context(bi, &handle.context_id, "subscribe to context", |msg| {
        ScpNapiError::Context {
            message: msg,
            code: codes::CTX_2021.to_owned(),
        }
    })
    .await
    .map_err(NapiError::from)?;
    Ok(outer_guard)
}

/// Per-bridge-instance implementation of [`Scp::context_subscribe`](crate::scp::Scp::context_subscribe).
pub(crate) async fn context_subscribe_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    identity_did: String,
    on_message: napi::threadsafe_function::ThreadsafeFunction<Option<NapiMessage>>,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    let outer_guard = subscribe_admission(bi, handle).await?;

    // `identity_did` is validated at the API boundary and reused below as the
    // heartbeat author DID for the periodic suppression-detection scheduler
    // (§9.9.2).
    validate_did(&identity_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;

    let Some(transport_mgr) = crate::transport::get_transport_manager_on(bi) else {
        // `outer_guard` Drop resets the flag.
        return Err(NapiError::from(ScpNapiError::Transport {
            message: "no relay connection — call transportConnect() before subscribing".to_owned(),
            code: codes::TRANS_5010.to_owned(),
        }));
    };

    // Resolve the bridge instance to own the spawned task. The subscription
    // task MUST be registered against `bi.core.task_handle()` so
    // `shutdown_core_async` drains it under the caller's deadline — the
    // previous implementation spawned through the shared runtime, leaving
    // the task orphaned and making `shutdown_core_async` falsely report
    // `GracefulWithin` while the relay listener continued in the
    // background (Item 2 — review finding).
    //
    // Refuse to subscribe when the bridge is suspended (recoverable via
    // `resume()`); `outer_guard`'s `Drop` resets `subscription_active` so
    // the caller can retry after `resume()` (round 3 bug-catcher finding).
    if bi.core.is_suspended() {
        return Err(napi::Error::from(ScpNapiError::Transport {
            message: "bridge is suspended — call resume() before subscribing".to_owned(),
            code: codes::CTX_2000.to_owned(),
        }));
    }
    // ADR-029 §2: each envelope the actor accepts writes the context's
    // `last_relay_contact`, so a bridge without the supervisor's store fails closed.
    let relay_contacts = bi.core.relay_contact_store().ok_or_else(|| {
        NapiError::from(ScpNapiError::Validation {
            message: "no supervisor on this instance — the last relay contact \
                      cannot be recorded"
                .to_owned(),
            code: codes::STORAGE_8000.to_owned(),
        })
    })?;
    let bi_core: &crate::runtime::CoreFields = &bi.core;
    let bridge_cancel = bi_core.cancel_token();

    let context_id = handle.context_id.clone();
    let is_broadcast = handle.mode() == "Broadcast";
    // §9.10.4 / §5.14: choose the correct shared routing ID based on context
    // mode. Broadcast contexts use `broadcast_routing_id` = SHA-256(context_id)
    // (plain hash, matching the send path in messaging.rs). Encrypted contexts
    // use `context_routing_id` = SHA-256("scp:context-routing:" || context_id)
    // (domain-separated). Using the wrong routing ID means messages never
    // reach subscribers. Bug fix.
    //
    // For encrypted contexts, also subscribe to the member's pseudonym
    // routing ID for pseudonym-routed application messages (§9.10.4).
    //
    // TODO(§9.10.4.A step 4): After all members have exchanged pseudonyms,
    // unsubscribe from the shared routing ID to achieve full pseudonym privacy.
    // Currently the shared subscription is permanent (migration never completes).
    let shared_routing_id_bytes = if is_broadcast {
        scp_core::context::broadcast_routing_id(&context_id)
    } else {
        scp_core::context::context_routing_id(&context_id)
    };
    let shared_routing_id = scp_transport::RoutingId::new(shared_routing_id_bytes);

    // Replace the cancellation token with a fresh one so a previously
    // cancelled token doesn't immediately cancel the new subscription.
    // A poisoned lock returns `?` — `outer_guard` Drop resets the flag.
    let cancel_token = {
        let mut guard = handle.subscription_cancel.lock().map_err(|_| {
            NapiError::from(ScpNapiError::Context {
                message: "subscription cancel lock is poisoned".to_owned(),
                code: codes::CTX_2012.to_owned(),
            })
        })?;
        *guard = CancellationToken::new();
        guard.clone()
    };

    // Spawn a background task that subscribes to the relay and delivers
    // incoming messages through the JS callback. The task terminates when
    // the stream ends OR either cancellation token fires — the
    // per-subscription `cancel_token` (invoked by
    // `context_cancel_subscription`) or the bridge-level token fired by
    // `shutdown_core_async`.
    //
    // Registered in the bridge instance's `JoinSet` (`bi_core.task_handle()`)
    // so `shutdown_core_async` observes and drains this task within the
    // caller's deadline. Spawning through `crate::runtime().spawn` would
    // orphan the task, making shutdown falsely report `GracefulWithin`
    // while the subscription still held onto `transport_mgr`,
    // `ContextManager`, and the cancel_token Arcs.
    // A `Weak` (ADR-049 Decision 16): the subscribe task and the heartbeat
    // scheduler run in the bridge's `JoinSet` and must not keep the Supervisor
    // alive past shutdown. Each use upgrades it; a failed upgrade ends the task.
    let supervisor_for_task = crate::runtime::supervisor(bi).ok().map(Arc::downgrade);

    // §9.9.2 send side: resolve the local member's custody-backed signer now
    // (resolved at this FFI boundary, never inside the actor; ADR-049
    // Decision 7a) so a periodic heartbeat scheduler can be spawned alongside
    // the subscribe loop. The cadence comes from the same per-profile source of
    // truth the receive-side monitor uses (`heartbeat_interval`); `None`
    // (Constrained) or an unavailable signer (externally loaded DID-only
    // identity) means no scheduler is spawned — the subscribe + receive path
    // still runs, and the unavailable signer is logged.
    let heartbeat_profile = scp_transport::profile::TransportProfile::platform_default();
    let heartbeat_interval =
        scp_ffi_common::heartbeat_scheduler::heartbeat_interval(heartbeat_profile);
    let heartbeat_signer = match heartbeat_interval {
        Some(_) => match resolve_napi_signer(handle).await {
            Ok(signer) => Some(signer),
            Err(e) => {
                tracing::warn!(
                    context_id = %context_id,
                    error = %e,
                    "no heartbeat scheduler: the subscriber's signer is unavailable"
                );
                None
            }
        },
        None => None,
    };
    let heartbeat_sender_did: scp_did::DID = identity_did.clone().into();

    // Clones for the heartbeat scheduler task — the main subscribe closure
    // below is `async move` and consumes `context_id` / the cancel tokens /
    // `supervisor_for_task`, so the scheduler captures its own copies.
    let heartbeat_supervisor = supervisor_for_task.clone();
    let heartbeat_context_id = context_id.clone();
    let heartbeat_cancel = cancel_token.clone();
    let heartbeat_bridge_cancel = bridge_cancel.clone();

    let mut tasks = bi_core.task_handle().await;
    // Disarm the outer guard and transfer the flag to the spawned task's
    // inner guard. No intermediate "flag is true but un-guarded" window —
    // `disarm()` and the spawn happen back-to-back without any `?` between.
    let active_flag = outer_guard.disarm();
    tasks.spawn(async move {
        use futures::StreamExt;

        // Inner guard: resets `subscription_active` on ALL exit paths of
        // the spawned task — including panics. Without this a panic inside
        // the subscription body would leave `subscription_active` stuck at
        // `true`, rejecting every future `context_subscribe` call on this
        // handle with `SCP-CTX-2022 "already subscribed"` (round 2
        // bug-catcher finding).
        let _active_flag_guard = ActiveFlagGuard(Some(active_flag));

        // Collect the member's pseudonym via the ADR-049 query shim.
        // Broadcast contexts do not use pseudonyms — skip the lookup.
        let local_pseudonym: Option<[u8; 32]> = if is_broadcast {
            None
        } else {
            use scp_core::context::actor::commands::QueriesCommand;
            match supervisor_for_task
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            {
                Some(sup) => {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let cmd = QueriesCommand::LocalPseudonym {
                        context_id: context_id.clone(),
                        reply: tx,
                    };
                    if sup.dispatch_query(cmd).await.is_ok() {
                        // §9.10.4: the query now returns a typed
                        // `Result<[u8; 32], _>` — `Ok` for encrypted contexts,
                        // `Err(NotPseudonymousContext)` for broadcast. Map a
                        // successful read to `Some`; any error (including the
                        // broadcast case, already excluded above) to `None`.
                        match rx.await {
                            Ok(Ok(p)) => Some(p),
                            _ => None,
                        }
                    } else {
                        None
                    }
                }
                None => None,
            }
        };

        // §9.10.4: dual subscription — always subscribe to the shared routing
        // ID (MLS management messages, backward compat). If the member has a
        // pseudonym, also subscribe to it for pseudonym-routed messages.
        let stream_result = transport_mgr.subscribe(&shared_routing_id, None).await;
        let stream = match stream_result {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(
                    context_id = %context_id,
                    error = %e,
                    "relay subscription failed"
                );
                // Signal completion on error.
                on_message.call(
                    Ok(None),
                    napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
                );
                // `_active_flag_guard` resets the flag on drop.
                return;
            }
        };

        // §9.10.4: if the member has a pseudonym, subscribe to that routing
        // ID too and merge both streams. Best-effort: if the pseudonym
        // subscription fails, we still have the shared subscription.
        let mut stream: std::pin::Pin<
            Box<dyn futures::Stream<Item = scp_transport::TransportEvent> + Send>,
        > = stream;
        if let Some(pseudonym_bytes) = local_pseudonym {
            let pseudonym_rid = scp_transport::RoutingId::new(pseudonym_bytes);
            if let Ok(pseudonym_stream) = transport_mgr.subscribe(&pseudonym_rid, None).await {
                // Merge the pseudonym stream into the main stream using
                // futures::stream::select so events from either routing ID
                // are delivered through the same processing loop.
                stream = Box::pin(futures::stream::select(stream, pseudonym_stream));
            } else {
                tracing::warn!(
                    context_id = %context_id,
                    "pseudonym relay subscription failed — using shared routing ID only"
                );
            }
        }

        // Route decrypt through the ADR-049 messaging dispatch surface
        // ([`Supervisor::dispatch_command`](scp_core::context::supervisor::Supervisor::dispatch_command))
        // rather than calling a `ContextManager` method directly. The
        // actor mailbox wraps the call in a 30s transport timeout and
        // preserves byte-identical crypto / anti-replay / buffered delivery.
        let Some(supervisor) = supervisor_for_task else {
            tracing::error!("Supervisor not initialized");
            on_message.call(
                Ok(None),
                napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
            );
            // `_active_flag_guard` resets the flag on drop.
            return;
        };

        let mut sequence_counter: f64 = 0.0;

        loop {
            // Select between the next stream event, the per-subscription
            // cancel token (`context_cancel_subscription` / re-subscribe),
            // and the bridge-level cancel token
            // (`shutdown_core_async`). Either cancel signal exits cleanly.
            let event = tokio::select! {
                () = cancel_token.cancelled() => {
                    tracing::info!(
                        context_id = %context_id,
                        "subscription cancelled via token"
                    );
                    break;
                }
                () = bridge_cancel.cancelled() => {
                    tracing::info!(
                        context_id = %context_id,
                        "subscription cancelled via bridge shutdown"
                    );
                    break;
                }
                maybe_event = stream.next() => {
                    match maybe_event {
                        Some(e) => e,
                        None => break, // stream exhausted
                    }
                }
            };

            match event {
                scp_transport::TransportEvent::Envelope(envelope) => {
                    // ADR-029 §2: the shared live delivery path dispatches the
                    // encrypted blob to the actor and records an accepted
                    // envelope as a successful relay interaction. A failed
                    // contact write reaches the callback as an error; delivery
                    // continues.
                    let Some(live) = scp_ffi_common::reconnect::deliver_live_envelope(
                        &supervisor,
                        relay_contacts.as_ref(),
                        &context_id,
                        envelope.encrypted_blob.clone(),
                    )
                    .await
                    else {
                        tracing::debug!(
                            context_id = %context_id,
                            "supervisor dropped; subscription ends"
                        );
                        break;
                    };
                    if let Some(e) = live.contact_error {
                        tracing::error!(
                            context_id = %context_id,
                            error = %e,
                            "last_relay_contact write failed on live delivery"
                        );
                        on_message.call(
                            Err(NapiError::from(ScpNapiError::Context {
                                message: format!(
                                    "recording the last relay contact of {context_id} failed: {e}"
                                ),
                                code: codes::CTX_2001.to_owned(),
                            })),
                            napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
                        );
                    }
                    let deliver_result = live.delivered;
                    use scp_core::context::actor::commands::DeliverOutcome;
                    match deliver_result {
                        Ok(DeliverOutcome::Application((plaintext, sender_did))) => {
                            // §9.9.2 defense-in-depth: a delivered application
                            // message is equally strong evidence the relay set
                            // is alive as a dedicated heartbeat. Refresh the
                            // monitor baseline so a quiet-but-active peer's
                            // normal traffic keeps suppression detection fresh
                            // and a busy context never trips a spurious
                            // suspicion just because heartbeats were preempted
                            // by real sends.
                            transport_mgr.record_heartbeat_received().await;
                            sequence_counter += 1.0;
                            #[allow(clippy::cast_precision_loss)]
                            let ts = scp_clock::SystemClock.now_secs() as f64;
                            let msg = NapiMessage {
                                sender_did,
                                payload: plaintext,
                                timestamp: ts,
                                sequence: sequence_counter,
                                context_id: context_id.clone(),
                            };
                            on_message.call(
                                Ok(Some(msg)),
                                napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
                            );
                        }
                        Ok(DeliverOutcome::Heartbeat) => {
                            // §9.9.2 suppression-detection heartbeat from a peer.
                            // Refresh every relay monitor's gap-detection
                            // baseline so suppression is only suspected after a
                            // genuine silence. Not surfaced to the JS caller —
                            // a heartbeat carries no user content.
                            transport_mgr.record_heartbeat_received().await;
                            tracing::trace!(
                                context_id = %context_id,
                                "heartbeat received — refreshed suppression baseline"
                            );
                        }
                        Ok(DeliverOutcome::Handled) => {
                            // MLS Commit/Proposal, checkpoint, or pseudonym
                            // announcement — internal protocol message
                            // processed, no application payload to forward.
                            tracing::debug!(
                                context_id = %context_id,
                                "protocol control message processed — no payload"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                context_id = %context_id,
                                error = %e,
                                "failed to decrypt incoming message — skipping"
                            );
                        }
                    }

                    // Yield to prevent starving other tasks under high message rates.
                    tokio::task::yield_now().await;
                }
                scp_transport::TransportEvent::Terminated { reason } => {
                    tracing::info!(
                        context_id = %context_id,
                        reason = %reason,
                        "relay subscription terminated"
                    );
                    break;
                }
                scp_transport::TransportEvent::Error(e) => {
                    tracing::warn!(
                        context_id = %context_id,
                        error = %e,
                        "transient relay error — continuing"
                    );
                }
                // BackfillComplete, Reconnected, SuppressionDetected — informational.
                _ => {}
            }
        }

        // Tear down the co-scheduled heartbeat scheduler in lockstep with the
        // subscribe loop. Every loop exit path lands here — explicit
        // unsubscribe (`cancel_token` already fired), bridge shutdown
        // (`bridge_cancel` fired), stream exhaustion (`None`), and relay
        // `Terminated`. Only the explicit-unsubscribe path cancelled
        // `cancel_token`; the other three did not, so without this the
        // `run_heartbeat_scheduler` task (which shares this `cancel_token`)
        // would keep firing `Supervisor::send_heartbeat` on a dead
        // subscription — leaking the task and exported signing key, and
        // emitting false liveness. A later
        // re-subscribe overwrites the handle's cancel token without cancelling
        // the old one, so this teardown is the only thing that stops the
        // orphaned scheduler. Cancelling an already-cancelled token (the
        // unsubscribe path) is a harmless idempotent no-op.
        cancel_token.cancel();

        // Signal stream completion.
        on_message.call(
            Ok(None),
            napi::threadsafe_function::ThreadsafeFunctionCallMode::NonBlocking,
        );

        // `_active_flag_guard` resets the flag on drop when this task
        // returns normally (below) or panics (the guard's `Drop` impl
        // fires on unwind).
    });

    // §9.9.2 send side: spawn the periodic heartbeat scheduler alongside the
    // subscribe loop, enrolled in the same `JoinSet` so `shutdown_core_async`
    // drains it too. Only when the profile enables heartbeats AND the signing
    // key resolved (an externally loaded DID-only identity cannot sign, so it
    // sends none — its peers simply observe a quieter stream, which is a valid
    // suppression-detection input, not an error). The scheduler shares the
    // subscription cancel token, so unsubscribe / disconnect / re-subscribe
    // tears it down exactly like the suppression-drain task lifecycle.
    if let (Some(interval), Some(signer), Some(sup)) =
        (heartbeat_interval, heartbeat_signer, heartbeat_supervisor)
    {
        tasks.spawn(
            scp_ffi_common::heartbeat_scheduler::run_heartbeat_scheduler(
                sup,
                heartbeat_context_id,
                heartbeat_sender_did,
                signer,
                interval,
                heartbeat_cancel,
                heartbeat_bridge_cancel,
            ),
        );
    }

    // Drop the JoinSet guard now that spawn is done — shutdown requires
    // exclusive access to drain.
    drop(tasks);

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_cancel_subscription`](crate::scp::Scp::context_cancel_subscription).
pub(crate) fn context_cancel_subscription_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    if let Ok(token) = handle.subscription_cancel.lock() {
        token.cancel();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bridge functions — membership queries (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_member_count`](crate::scp::Scp::context_member_count).
///
/// Routed through the ADR-049 query dispatch surface
/// ([`Supervisor::dispatch_query`](scp_core::context::supervisor::Supervisor::dispatch_query)).
pub(crate) async fn context_member_count_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<u32> {
    use scp_core::context::actor::commands::QueriesCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = QueriesCommand::MemberCount {
        context_id,
        reply: tx,
    };
    supervisor
        .dispatch_query(cmd)
        .await
        .map_err(|e| napi::Error::from_reason(format!("supervisor dispatch_query failed: {e}")))?;
    let count = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))?
        .unwrap_or(0);
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}

/// Per-bridge-instance implementation of [`Scp::context_is_member`](crate::scp::Scp::context_is_member).
///
/// Routed through the ADR-049 query dispatch surface. The handler acquires
/// the same per-context mutex as the legacy `is_member` path.
pub(crate) async fn context_is_member_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    did: String,
) -> napi::Result<bool> {
    use scp_core::context::actor::commands::QueriesCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = QueriesCommand::IsMember {
        context_id,
        did,
        reply: tx,
    };
    supervisor
        .dispatch_query(cmd)
        .await
        .map_err(|e| napi::Error::from_reason(format!("supervisor dispatch_query failed: {e}")))?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

/// Per-bridge-instance implementation of [`Scp::context_member_dids`](crate::scp::Scp::context_member_dids).
///
/// Routed through the ADR-049 query dispatch surface.
pub(crate) async fn context_member_dids_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<String>> {
    use scp_core::context::actor::commands::QueriesCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = QueriesCommand::MemberDids {
        context_id,
        reply: tx,
    };
    supervisor
        .dispatch_query(cmd)
        .await
        .map_err(|e| napi::Error::from_reason(format!("supervisor dispatch_query failed: {e}")))?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

/// A node list: its entries and bootstrap URLs (spec 05 §5.12.3.5). The
/// TypeScript SDK's `NodeList`.
#[napi(object)]
pub struct NapiNodeList {
    /// The entries, node URL strings in ascending byte order.
    pub entries: Vec<String>,
    /// The bootstrap URLs, node URL strings in ascending byte order.
    pub bootstrap: Vec<String>,
}

impl From<scp_ffi_common::context_params::NodeListInput> for NapiNodeList {
    fn from(list: scp_ffi_common::context_params::NodeListInput) -> Self {
        Self {
            entries: list.entries,
            bootstrap: list.bootstrap,
        }
    }
}

/// What `contextNodeList` reads (`.docs/standards/sdk-common.md` §A node
/// list in the create params).
#[napi(object)]
pub struct NapiContextNodeLists {
    /// The genesis member `node_list` decoded from the context's `c`, or
    /// `null` when it is `null`.
    pub genesis: Option<NapiNodeList>,
    /// The governance state's `node_list`, the list in force, or `null`.
    pub in_force: Option<NapiNodeList>,
    /// `params_hash`, SHA-256 of `c`, as lowercase hexadecimal.
    pub params_hash: String,
}

impl From<scp_ffi_common::node_list::ContextNodeLists> for NapiContextNodeLists {
    fn from(read: scp_ffi_common::node_list::ContextNodeLists) -> Self {
        Self {
            params_hash: read.params_hash_hex(),
            genesis: read.genesis.map(NapiNodeList::from),
            in_force: read.in_force.map(NapiNodeList::from),
        }
    }
}

/// Per-bridge-instance implementation of [`Scp::context_node_list`](crate::scp::Scp::context_node_list):
/// the shared read
/// [`read_context_node_lists`](scp_ffi_common::node_list::read_context_node_lists).
///
/// # Errors
///
/// The typed error of the `ContextError` the read returns: a context this
/// instance does not serve is `ContextError::ContextNotRegistered`.
pub(crate) async fn context_node_list_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<NapiContextNodeLists> {
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = crate::runtime::supervisor(bi)?;
    scp_ffi_common::node_list::read_context_node_lists(supervisor, &handle.context_id)
        .await
        .map(NapiContextNodeLists::from)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

/// Per-bridge-instance implementation of [`Scp::context_member_role`](crate::scp::Scp::context_member_role).
///
/// Routed through the ADR-049 query dispatch surface. Returns the role name
/// as a string, or `null` if the member is not found.
pub(crate) async fn context_member_role_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    did: String,
) -> napi::Result<Option<String>> {
    use scp_core::context::actor::commands::QueriesCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let supervisor = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = QueriesCommand::MemberRole {
        context_id,
        did,
        reply: tx,
    };
    supervisor
        .dispatch_query(cmd)
        .await
        .map_err(|e| napi::Error::from_reason(format!("supervisor dispatch_query failed: {e}")))?;
    let assignment = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;
    Ok(assignment.map(|a| a.role_name))
}

// ---------------------------------------------------------------------------
// Bridge functions — events (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_drain_events`](crate::scp::Scp::context_drain_events).
///
/// Routed through the ADR-049 messaging dispatch surface
/// ([`Supervisor::dispatch_command`](scp_core::context::supervisor::Supervisor::dispatch_command)).
/// `drain_events` lives on the messaging enum because the receive buffer
/// is the messaging path's downstream sink (fed by `deliver_incoming`,
/// consumed by FFI receive polling).
pub(crate) async fn context_drain_events_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<String>> {
    use scp_core::context::actor::commands::MessagingCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = MessagingCommand::DrainEvents {
        context_id: context_id.clone(),
        reply: tx,
    };
    sup.dispatch_command(&context_id, cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_command failed: {e}"))
    })?;
    let events = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("drain_events shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(format!("drain_events failed: {e}")))?;
    Ok(events
        .iter()
        .map(scp_ffi_common::context_event::context_event_wire_string)
        .collect())
}

// ---------------------------------------------------------------------------
// Bridge functions — access key lifecycle (#1529, ADR-049 dispatch surface)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::access_key_generate`](crate::scp::Scp::access_key_generate).
///
/// Routed through the ADR-049 lifecycle dispatch surface
/// ([`Supervisor::dispatch_lifecycle_command`](scp_core::context::supervisor::Supervisor::dispatch_lifecycle_command)).
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn access_key_generate_on(
    bi: &NapiBridgeInstance,
    context_id: String,
    member_did: String,
    caller_did: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::LifecycleCommand;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = LifecycleCommand::GenerateContextAccessKey {
        context_id,
        member_did,
        caller_did,
        reply: tx,
    };
    sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!(
            "[SCP-CTX-2070] supervisor dispatch_lifecycle_command failed: {e}"
        ))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2070] shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2070] {e}")))
}

/// Per-bridge-instance implementation of [`Scp::access_key_revoke`](crate::scp::Scp::access_key_revoke).
///
/// Routed through the ADR-049 lifecycle dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn access_key_revoke_on(
    bi: &NapiBridgeInstance,
    context_id: String,
    member_did: String,
    caller_did: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::LifecycleCommand;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = LifecycleCommand::RevokeContextAccessKey {
        context_id,
        member_did,
        caller_did,
        reply: tx,
    };
    sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!(
            "[SCP-CTX-2071] supervisor dispatch_lifecycle_command failed: {e}"
        ))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2071] shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2071] {e}")))
}

/// Per-bridge-instance implementation of [`Scp::access_key_restore`](crate::scp::Scp::access_key_restore).
///
/// Routed through the ADR-049 lifecycle dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn access_key_restore_on(
    bi: &NapiBridgeInstance,
    context_id: String,
    member_did: String,
    caller_did: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::LifecycleCommand;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = LifecycleCommand::RestoreContextAccessKey {
        context_id,
        member_did,
        caller_did,
        reply: tx,
    };
    sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!(
            "[SCP-CTX-2072] supervisor dispatch_lifecycle_command failed: {e}"
        ))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2072] shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(format!("[SCP-CTX-2072] {e}")))
}

// ---------------------------------------------------------------------------
// Bridge functions — broadcast (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_broadcast_subscriber_count`](crate::scp::Scp::context_broadcast_subscriber_count).
///
/// Routed through the ADR-049 broadcast dispatch surface.
pub(crate) async fn context_broadcast_subscriber_count_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Option<u32>> {
    use scp_core::context::actor::commands::BroadcastCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::BroadcastSubscriberCount {
        context_id,
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    let count = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;
    #[allow(clippy::cast_possible_truncation)]
    Ok(count.map(|c| c as u32))
}

/// Per-bridge-instance implementation of [`Scp::context_is_broadcast_subscriber`](crate::scp::Scp::context_is_broadcast_subscriber).
///
/// Routed through the ADR-049 broadcast dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn context_is_broadcast_subscriber_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    did: String,
) -> napi::Result<bool> {
    use scp_core::context::actor::commands::BroadcastCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::IsBroadcastSubscriber {
        context_id,
        did,
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))
}

/// Per-bridge-instance implementation of [`Scp::context_broadcast_admission`](crate::scp::Scp::context_broadcast_admission).
///
/// Routed through the ADR-049 broadcast dispatch surface.
pub(crate) async fn context_broadcast_admission_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Option<String>> {
    use scp_core::context::actor::commands::BroadcastCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::BroadcastAdmission {
        context_id,
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    let admission = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| napi::Error::from_reason(e.to_string()))?;
    Ok(admission
        .map(scp_ffi_common::broadcast::broadcast_admission_name)
        .map(str::to_owned))
}

// ---------------------------------------------------------------------------
// Bridge functions — broadcast mutations (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::broadcast_subscribe`](crate::scp::Scp::broadcast_subscribe).
///
/// Routed through the ADR-049 broadcast dispatch surface. For a GATED broadcast
/// context, `messages_read_ucan_jwt` MUST carry the `messages:read` JWT issued to
/// `subscriber_did` by the context admin/creator (spec §5.14.4); the actor runs
/// the full UCAN validation pipeline on it (spec §07:70). It is unused for an
/// OPEN context.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn broadcast_subscribe_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    subscriber_did: String,
    messages_read_ucan_jwt: Option<String>,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{BroadcastCommand, SubscribeBroadcastPayload};
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&subscriber_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    // Parse the optional gated-admission `messages:read` UCAN JWT once at the
    // bridge boundary so malformed tokens are rejected before dispatch. Mirrors
    // the spending-UCAN parse-and-thread pattern above / the PyO3 bridge.
    let ucan_token = messages_read_ucan_jwt
        .as_deref()
        .map(|jwt| {
            scp_core::crypto::ucan::validate::parse_ucan(jwt)
                .map_err(|e| napi::Error::from_reason(format!("invalid messages:read UCAN: {e}")))
        })
        .transpose()?;
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let did: DID = DID(subscriber_did);
    let timestamp = scp_clock::Clock::now_secs(&scp_clock::SystemClock);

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
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::broadcast_unsubscribe`](crate::scp::Scp::broadcast_unsubscribe).
///
/// When `rotate_keys` is `true`, all authors rotate their broadcast keys
/// for forward secrecy. Routed through the ADR-049 broadcast dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn broadcast_unsubscribe_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    subscriber_did: String,
    rotate_keys: Option<bool>,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{BroadcastCommand, UnsubscribeBroadcastPayload};
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&subscriber_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let did: DID = DID(subscriber_did);

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::UnsubscribeBroadcast {
        payload: Box::new(UnsubscribeBroadcastPayload {
            context_id,
            subscriber_did: did,
            rotate_keys: rotate_keys.unwrap_or(false),
        }),
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::broadcast_publish`](crate::scp::Scp::broadcast_publish).
pub(crate) async fn broadcast_publish_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    author_did: String,
    payload: Vec<u8>,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&author_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let context_id = handle.context_id.clone();
    let author_did = DID(author_did);

    use scp_core::context::actor::commands::{BroadcastCommand, PublishBroadcastPayload};
    let custody = handle.custody.as_ref().ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish requires retained signing custody — this identity has no \
                      retained custody (it was externally loaded)"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;
    let signing_key = handle.signing_key.ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish requires retained signing custody — identity has no \
                      active signing key"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;

    // The publish signs inside the actor turn through this signer (ADR-049
    // Decision 7a); the private key stays in custody.
    let signer = scp_ffi_common::signer::identity_command_signer(Arc::clone(custody), signing_key)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::PublishBroadcast {
        payload: Box::new(PublishBroadcastPayload {
            context_id,
            author_did,
            payload,
            signer,
        }),
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    Ok(())
}

/// An asset to publish to a broadcast context (SCP-290).
///
/// Typed struct to prevent positional transposition of path/`content_type`/body.
#[napi(object)]
pub struct NapiAssetEntry {
    /// Validated URL path (e.g., `/index.html`, `/styles.css`).
    pub path: String,
    /// Validated MIME type (e.g., `text/html`, `text/css`).
    pub content_type: String,
    /// Raw content bytes.
    pub body: Vec<u8>,
}

/// Result of publishing an asset to a broadcast context (SCP-290, SCP-292).
#[napi(object)]
pub struct NapiPublishResult {
    /// Hex-encoded SHA-256 of the serialized broadcast envelope.
    pub blob_id: String,
    /// Hex-encoded SHA-256 of the asset body.
    pub etag: String,
    /// The deploy ID for this asset (auto-generated or caller-provided).
    pub deploy_id: String,
}

/// Result of publishing multiple assets to a broadcast context (SCP-292).
///
/// Groups per-asset results with the shared deploy ID used across the batch.
#[napi(object)]
pub struct NapiBatchPublishResult {
    /// Per-asset publish results.
    pub results: Vec<NapiPublishResult>,
    /// The shared deploy ID for this batch.
    pub deploy_id: String,
}

/// Per-bridge-instance implementation of [`Scp::broadcast_publish_asset`](crate::scp::Scp::broadcast_publish_asset).
pub(crate) async fn broadcast_publish_asset_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    author_did: String,
    asset: NapiAssetEntry,
    deploy_id: Option<String>,
) -> napi::Result<NapiPublishResult> {
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&author_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let context_id = handle.context_id.clone();
    let author_did_val = DID(author_did.clone());

    // Auto-generate deploy_id when None, matching batch behavior.
    let deploy_id = Some(deploy_id.unwrap_or_else(|| {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(context_id.as_bytes());
        hasher.update(author_did.as_bytes());
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        hasher.update(ts.to_le_bytes());
        hex::encode(&Sha256::digest(hasher.finalize())[..16])
    }));

    // Validate fields.
    let content_path = scp_core::context::ContentPath::new(asset.path).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("invalid path: {e}"),
            code: codes::CTX_2040.to_owned(),
        })
    })?;
    let mime_type = scp_core::context::MimeType::new(asset.content_type).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("invalid content_type: {e}"),
            code: codes::CTX_2041.to_owned(),
        })
    })?;
    if let Some(ref did_str) = deploy_id {
        scp_core::context::validate_deploy_id(did_str).map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("invalid deploy_id: {e}"),
                code: codes::CTX_2042.to_owned(),
            })
        })?;
    }

    let etag = scp_core::context::compute_etag(&asset.body);
    // Capture the deploy_id string before moving into BroadcastContent (SCP-292).
    let deploy_id_str = deploy_id.as_ref().map_or_else(String::new, Clone::clone);
    // Clone etag when custody feature is enabled — it's needed again in the
    // return value after `content` consumes the clone.
    let etag_for_metadata = etag.clone();
    let content = scp_core::context::BroadcastContent {
        version: scp_core::context::BROADCAST_CONTENT_VERSION,
        metadata: scp_core::context::ContentMetadata {
            path: Some(content_path),
            content_type: Some(mime_type),
            deploy_id,
            etag: Some(etag_for_metadata),
            immutable: false,
        },
        body: asset.body,
    };

    use scp_core::context::actor::commands::{BroadcastCommand, PublishBroadcastContentPayload};
    let custody = handle.custody.as_ref().ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish asset requires retained signing custody — this identity \
                      has no retained custody (it was externally loaded)"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;
    let signing_key = handle.signing_key.ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish asset requires retained signing custody — identity has \
                      no active signing key"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;

    // The publish signs inside the actor turn through this signer (ADR-049
    // Decision 7a); the private key stays in custody.
    let signer = scp_ffi_common::signer::identity_command_signer(Arc::clone(custody), signing_key)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::PublishBroadcastContent {
        payload: Box::new(PublishBroadcastContentPayload {
            context_id,
            author_did: author_did_val,
            content,
            signer,
        }),
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    let envelope = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    let envelope_bytes = rmp_serde::to_vec_named(&envelope).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("failed to serialize envelope for blob_id: {e}"),
            code: codes::CTX_2043.to_owned(),
        })
    })?;
    let blob_id = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&envelope_bytes))
    };

    Ok(NapiPublishResult {
        blob_id,
        etag,
        deploy_id: deploy_id_str,
    })
}

/// Per-bridge-instance implementation of [`Scp::broadcast_publish_assets`](crate::scp::Scp::broadcast_publish_assets).
pub(crate) async fn broadcast_publish_assets_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    author_did: String,
    assets: Vec<NapiAssetEntry>,
    deploy_id: Option<String>,
) -> napi::Result<NapiBatchPublishResult> {
    crate::napi_check_handle!(&bi.core, handle);
    const MAX_BATCH_ASSETS: usize = 10_000;
    if assets.len() > MAX_BATCH_ASSETS {
        return Err(NapiError::from(ScpNapiError::Context {
            message: format!(
                "batch too large: {} assets (max {MAX_BATCH_ASSETS})",
                assets.len()
            ),
            code: codes::CTX_2074.to_owned(),
        }));
    }

    validate_did(&author_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let context_id = handle.context_id.clone();
    let author_did_val = DID(author_did.clone());

    // Generate deploy_id if not provided.
    let deploy_id_val = deploy_id.unwrap_or_else(|| {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(context_id.as_bytes());
        hasher.update(author_did.as_bytes());
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        hasher.update(ts.to_le_bytes());
        hex::encode(&Sha256::digest(hasher.finalize())[..16])
    });

    scp_core::context::validate_deploy_id(&deploy_id_val).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("invalid deploy_id: {e}"),
            code: codes::CTX_2042.to_owned(),
        })
    })?;

    use scp_core::context::actor::commands::{BroadcastCommand, PublishBroadcastContentPayload};
    let custody = handle.custody.as_ref().ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish assets requires retained signing custody — this identity \
                      has no retained custody (it was externally loaded)"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;
    let signing_key = handle.signing_key.ok_or_else(|| {
        NapiError::from(ScpNapiError::Identity {
            message: "broadcast publish assets requires retained signing custody — identity has \
                      no active signing key"
                .to_owned(),
            code: codes::IDENT_1017.to_owned(),
        })
    })?;

    // The publish signs inside the actor turn through this signer (ADR-049
    // Decision 7a); the private key stays in custody.
    let signer = scp_ffi_common::signer::identity_command_signer(Arc::clone(custody), signing_key)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let mut results = Vec::with_capacity(assets.len());
    for asset in assets {
        let content_path = scp_core::context::ContentPath::new(asset.path).map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("invalid path: {e}"),
                code: codes::CTX_2040.to_owned(),
            })
        })?;
        let mime_type = scp_core::context::MimeType::new(asset.content_type).map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("invalid content_type: {e}"),
                code: codes::CTX_2041.to_owned(),
            })
        })?;

        let etag = scp_core::context::compute_etag(&asset.body);
        let content = scp_core::context::BroadcastContent {
            version: scp_core::context::BROADCAST_CONTENT_VERSION,
            metadata: scp_core::context::ContentMetadata {
                path: Some(content_path),
                content_type: Some(mime_type),
                deploy_id: Some(deploy_id_val.clone()),
                etag: Some(etag.clone()),
                immutable: false,
            },
            body: asset.body,
        };

        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = BroadcastCommand::PublishBroadcastContent {
            payload: Box::new(PublishBroadcastContentPayload {
                context_id: context_id.clone(),
                author_did: author_did_val.clone(),
                content,
                signer: signer.clone(),
            }),
            reply: tx,
        };
        sup.dispatch_broadcast_command(cmd)
            .await
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
        let envelope = rx
            .await
            .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
            .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

        let envelope_bytes = rmp_serde::to_vec_named(&envelope).map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("failed to serialize envelope for blob_id: {e}"),
                code: codes::CTX_2043.to_owned(),
            })
        })?;
        let blob_id = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&envelope_bytes))
        };

        results.push(NapiPublishResult {
            blob_id,
            etag,
            deploy_id: deploy_id_val.clone(),
        });
    }
    Ok(NapiBatchPublishResult {
        results,
        deploy_id: deploy_id_val,
    })
}

/// Per-bridge-instance implementation of [`Scp::broadcast_block_subscriber`](crate::scp::Scp::broadcast_block_subscriber).
///
/// The subscriber is removed from the registry and added to all authors'
/// block lists; all author keys are rotated. Routed through the ADR-049
/// broadcast dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn broadcast_block_subscriber_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    subscriber_did: String,
    blocker_did: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{BroadcastBlockPayload, BroadcastCommand};
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&subscriber_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&blocker_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let subscriber: DID = DID(subscriber_did);
    let blocker: DID = DID(blocker_did);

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
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::broadcast_unblock_subscriber`](crate::scp::Scp::broadcast_unblock_subscriber) (§9.16.8).
///
/// Forward-only: the unblocked subscriber can request the current key on
/// next pull but cannot decrypt content from the block period. Routed through
/// the ADR-049 broadcast dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn broadcast_unblock_subscriber_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    subscriber_did: String,
    unblocker_did: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{BroadcastBlockPayload, BroadcastCommand};
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&subscriber_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&unblocker_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let subscriber: DID = DID(subscriber_did);
    let unblocker: DID = DID(unblocker_did);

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
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    rx.await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::broadcast_handle_key_request`](crate::scp::Scp::broadcast_handle_key_request).
///
/// Validates the author DID is locally controlled, then HPKE-seals the author's
/// current broadcast key to the requester's `wrapping_pubkey`, a 65-byte
/// uncompressed DHKEM(P-256) point (§5.14.2, §9.5). Returns `Some(json)` (a serialized `SealedBroadcastKey`) on
/// grant, or `None` on deny (§5.14.8 — no key material to a denied requester).
/// The raw broadcast key never crosses the FFI boundary.
/// Routed through the ADR-049 broadcast dispatch surface.
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned String
pub(crate) async fn broadcast_handle_key_request_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    author_did: String,
    requester_did: String,
    wrapping_pubkey: Vec<u8>,
) -> napi::Result<Option<String>> {
    use scp_core::context::actor::commands::BroadcastCommand;
    crate::napi_check_handle!(&bi.core, handle);
    validate_did(&author_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    validate_did(&requester_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let wrapping =
        scp_ffi_common::broadcast::parse_wrapping_pubkey(&wrapping_pubkey).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: e.to_string(),
                code: e.error_code().to_owned(),
            })
        })?;
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let context_id_for_seal = context_id.clone();
    let author_did_owned = author_did.clone();
    let author: DID = DID(author_did);
    let requester: DID = DID(requester_did);

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::HandleBroadcastKeyRequest {
        context_id,
        author_did: author,
        requester_did: requester,
        wrapping_pubkey: wrapping,
        reply: tx,
    };
    sup.dispatch_broadcast_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!("supervisor dispatch_broadcast_command failed: {e}"))
    })?;
    let decision = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    // Grant→sealed-JSON / Deny→None via the shared helper (per-SDK error mapping
    // kept here; only the value-shape logic is shared).
    scp_ffi_common::broadcast::seal_decision_to_json(
        decision,
        &author_did_owned,
        &context_id_for_seal,
    )
    .map_err(|e| {
        // Serializing a just-constructed SealedBroadcastKey is an internal
        // failure, not caller-input validation — classify as Context (CTX_2023)
        // to match the UniFFI/PyO3 bridges.
        NapiError::from(ScpNapiError::Context {
            message: format!("serialize sealed broadcast key: {e}"),
            code: codes::CTX_2023.to_owned(),
        })
    })
}

/// Opens an HPKE-sealed broadcast key (§5.14.2) using a software-held 32-byte
/// DHKEM(P-256) wrapping scalar, returning the raw 32-byte AES-256 broadcast key.
///
/// Pure crypto — no bridge-instance state, so it is a module-level free
/// `#[napi]` fn (ADR-048 §1) with no per-instance `_on` variant. `sealed_json`
/// is the JSON returned by `broadcastHandleKeyRequest` on grant.
///
/// # Errors
///
/// Returns a validation error if `sealed_json` is malformed or
/// `wrapping_secret` is not 32 bytes, or a context error if HPKE open fails.
#[napi(js_name = "broadcastOpenKey")]
#[allow(clippy::needless_pass_by_value)] // napi-rs requires owned parameters
pub fn broadcast_open_key(sealed_json: String, wrapping_secret: Vec<u8>) -> napi::Result<Vec<u8>> {
    use scp_ffi_common::broadcast::OpenSealedKeyError;
    scp_ffi_common::broadcast::open_sealed_broadcast_key(&sealed_json, &wrapping_secret).map_err(
        |e| {
            // Malformed JSON / wrong-length secret are caller-input validation
            // errors; a failed HPKE open is a context error. The code comes
            // from `error_code`, which every bridge shares.
            let message = e.to_string();
            let code = e.error_code().to_owned();
            let scp_err = match e {
                OpenSealedKeyError::InvalidJson { .. }
                | OpenSealedKeyError::InvalidSecretLength { .. } => {
                    ScpNapiError::Validation { message, code }
                }
                OpenSealedKeyError::OpenFailed { .. } => ScpNapiError::Context { message, code },
            };
            NapiError::from(scp_err)
        },
    )
}

// ---------------------------------------------------------------------------
// Bridge functions — governance (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of
/// `Scp::context_execute_governance_action`.
///
/// Executes a previously-approved governance proposal BY ID. The runtime
/// resolves the authoritative proposal from the context actor's own
/// quorum-validated governance engine; the bridge never supplies a proposal,
/// action, or status. This closes the direct-execute quorum bypass — the
/// previous implementation minted a fresh random id and fabricated a fully
/// `Approved` proposal from a caller-supplied action, executing it with no
/// engine involvement.
///
/// The surface takes only `(handle, proposal_id_hex)`: the executor (the
/// `GovernanceActionExecuted` leaf `actor_did`) and the consequence subject are
/// both resolved from the tracked proposal's proposer inside the runtime, never
/// from a caller-supplied DID.
pub(crate) async fn context_execute_governance_action_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal_id_hex: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let proposal_id = parse_napi_proposal_id(&proposal_id_hex)?;

    // Route through the ADR-049 governance dispatch surface.
    use scp_core::context::actor::commands::{ExecuteGovernanceActionPayload, GovernanceCommand};
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::ExecuteGovernanceAction {
        payload: Box::new(ExecuteGovernanceActionPayload {
            context_id: context_id.clone(),
            proposal_id,
        }),
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        napi::Error::from_reason(format!(
            "supervisor dispatch_governance_command failed: {e}"
        ))
    })?;
    let result = rx
        .await
        .map_err(|e| napi::Error::from_reason(format!("shim reply dropped: {e}")))?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    // Sync FFI handle state for migration transitions (§5.11A).
    match &result {
        GovernanceActionResult::MigrationProposed(_) => {
            if let Ok(mut s) = handle.state.lock() {
                *s = ContextState::MigratingOut;
            }
        }
        GovernanceActionResult::MigrationCancelled => {
            if let Ok(mut s) = handle.state.lock() {
                *s = ContextState::Active;
            }
        }
        GovernanceActionResult::ContextTombstoned => {
            if let Ok(mut s) = handle.state.lock() {
                *s = ContextState::Tombstoned;
            }
        }
        _ => {}
    }

    Ok(scp_ffi_common::governance_result::governance_action_result_name(&result).to_owned())
}

// ---------------------------------------------------------------------------
// Reconnection (ADR-029)
// ---------------------------------------------------------------------------

/// Per-context reconnection result surfaced to TypeScript.
///
/// Flat mirror of [`scp_ffi_common::reconnect::ContextReconnectResult`].
#[napi(object)]
pub struct NapiContextReconnectResult {
    /// Context that was reconnected.
    pub context_id: String,
    /// Offline tier: `"short"` / `"extended"` / `"long"`; absent when the
    /// context's `last_relay_contact` is absent or unreadable, so no tier was
    /// classified (see `failure_code`).
    pub tier: Option<String>,
    /// Outcome string (`"fully_caught_up"`, `"reset"`, `"failed"`, …).
    pub outcome: String,
    /// MLS epochs caught up.
    pub epochs_caught_up: f64,
    /// Event-log events recovered.
    pub events_recovered: f64,
    /// Whether an MLS Update was issued (§9.12).
    pub mls_update_issued: bool,
    /// Number of equivocation alerts surfaced (§9.9.3).
    pub equivocations_detected: f64,
    /// Whether `needs_reconnect` was cleared on success.
    pub needs_reconnect_cleared: bool,
    /// Envelopes the actor accepted as application messages during this
    /// context's reconnection.
    pub envelopes_delivered: f64,
    /// Why writing the context's `last_relay_contact` failed after
    /// `needs_reconnect` was cleared; absent when the write succeeded or no
    /// write was due.
    pub relay_contact_error: Option<String>,
    /// The code of a failure that ended this context's reconnection before
    /// its tier was classified: `SCP-TRANS-5102` when no `last_relay_contact`
    /// is stored, `SCP-TRANS-5103` when reading it failed. Absent for a
    /// classified context, whose `outcome` carries the result.
    pub failure_code: Option<String>,
    /// Sender-key distributions a relay accepted in the re-send that follows a
    /// terminal-success sync (spec 09 §9.16.9).
    pub sender_keys_sent: f64,
    /// Sender-key distributions whose re-send failed and that stay queued for
    /// the governance timer or the next reconnection.
    pub sender_keys_pending: f64,
    /// Sender-key distributions the re-send dropped undelivered: MLS could not
    /// seal one, or no TTL remained.
    pub sender_keys_dropped: f64,
    /// Why the re-send did not complete (its budget elapsed, or the actor
    /// could not be reached); absent when it completed or did not run. The
    /// sync `outcome` does not depend on it.
    pub sender_key_send_error: Option<String>,
}

/// Aggregate reconnection report surfaced to TypeScript.
///
/// Flat mirror of [`scp_ffi_common::reconnect::ReconnectReport`].
#[napi(object)]
pub struct NapiReconnectReport {
    /// Per-context results.
    pub contexts: Vec<NapiContextReconnectResult>,
    /// Total queued messages drained (Phase 6).
    pub messages_drained: f64,
    /// Total queued messages discarded.
    pub messages_discarded: f64,
    /// Total reconnection duration in milliseconds.
    pub total_duration_ms: f64,
}

impl From<scp_ffi_common::reconnect::ReconnectReport> for NapiReconnectReport {
    // Event/epoch counts and durations are JS `number` (f64) at the napi
    // boundary; the magnitudes here are far below 2^52, so the precision
    // loss is not reachable in practice.
    #[allow(clippy::cast_precision_loss)]
    fn from(report: scp_ffi_common::reconnect::ReconnectReport) -> Self {
        Self {
            contexts: report
                .contexts
                .into_iter()
                .map(|c| NapiContextReconnectResult {
                    context_id: c.context_id,
                    tier: c.tier,
                    outcome: c.outcome,
                    epochs_caught_up: c.epochs_caught_up as f64,
                    events_recovered: c.events_recovered as f64,
                    mls_update_issued: c.mls_update_issued,
                    equivocations_detected: c.equivocations_detected as f64,
                    needs_reconnect_cleared: c.needs_reconnect_cleared,
                    envelopes_delivered: c.envelopes_delivered as f64,
                    relay_contact_error: c.relay_contact_error,
                    failure_code: c.failure_code,
                    sender_keys_sent: c.sender_keys_sent as f64,
                    sender_keys_pending: c.sender_keys_pending as f64,
                    sender_keys_dropped: c.sender_keys_dropped as f64,
                    sender_key_send_error: c.sender_key_send_error,
                })
                .collect(),
            messages_drained: report.messages_drained as f64,
            messages_discarded: report.messages_discarded as f64,
            total_duration_ms: report.total_duration_ms as f64,
        }
    }
}

/// Per-bridge-instance implementation of `context_reconnect`.
///
/// Runs the ADR-029 six-phase reconnection protocol for each of
/// `context_ids` flagged `needs_reconnect` (§23.11). The driver lives at
/// this FFI relay-client layer (ADR-029 reconnection-driver addendum): it
/// pulls relay-buffered messages via the `TransportManager` and reaches
/// actor-owned reconnection state through the `Supervisor`. On success
/// each context's `needs_reconnect` flag is cleared. Each context's
/// `last_relay_contact` is read from the instance's store (ADR-029 §2).
pub(crate) async fn context_reconnect_on(
    bi: &NapiBridgeInstance,
    identity_did: String,
    context_ids: Vec<String>,
) -> napi::Result<NapiReconnectReport> {
    let supervisor = crate::runtime::supervisor(bi)?;
    let transport = crate::transport::get_transport_manager_on(bi).ok_or_else(|| {
        NapiError::from(ScpNapiError::Transport {
            message: "no relay connection — call transportConnect() before reconnecting".to_owned(),
            code: codes::TRANS_5010.to_owned(),
        })
    })?;

    // Resolve the local member's Ed25519 signing key from the identity
    // registry (used to sign the Phase-3 consistency checkpoint). Private
    // key never crosses FFI beyond this in-process driver call.
    // The Phase-3 checkpoint signs through custody (ADR-049 Decision 7a).
    let signer = crate::runtime::identity_active_signer(bi, &identity_did).await?;
    // ADR-029 §2: the reconnection reads and writes each context's
    // `last_relay_contact`, so a bridge without the supervisor's store fails closed.
    let relay_contacts = bi.core.relay_contact_store().ok_or_else(|| {
        NapiError::from(ScpNapiError::Validation {
            message: "no supervisor on this instance — the last relay contact \
                      cannot be read or recorded"
                .to_owned(),
            code: codes::STORAGE_8000.to_owned(),
        })
    })?;

    let now = scp_clock::Clock::now_secs(&scp_clock::SystemClock);

    let report = scp_ffi_common::reconnect::reconnect_contexts_no_drain(
        scp_ffi_common::reconnect::ReconnectRequest {
            transport: &transport,
            supervisor,
            member_did: DID(identity_did),
            signer,
            relay_contacts: relay_contacts.as_ref(),
            context_ids,
            now,
            policy: scp_core::sync::SyncPolicy::default(),
        },
    )
    .await;
    Ok(report.into())
}

// ---------------------------------------------------------------------------
// Bridge functions — governance proposal lifecycle (#621)
// ---------------------------------------------------------------------------

/// Builds the `#active` [`CommandSigner`](scp_core::context::actor::CommandSigner)
/// over the context handle's retained custody (ADR-049 Decision 7a).
///
/// The NAPI handle retains `custody` and `signing_key` (`KeyHandle`)
/// from the creating identity. The private key stays in custody.
///
/// # Errors
///
/// - `SCP-CTX-2040` when the handle carries no custody or no signing key.
/// - The custody's own code through `ScpNapiError::from(PlatformError)` when
///   the signer cannot be built; a destroyed key is `SCP-CRYPTO-4006`.
async fn resolve_napi_signer(
    handle: &NapiContextHandle,
) -> napi::Result<scp_core::context::actor::CommandSigner> {
    let custody = handle.custody.as_ref().ok_or_else(|| {
        NapiError::from(ScpNapiError::Context {
            message: "no custody provider on context handle — signing \
                      requires an identity created with custody"
                .to_owned(),
            code: codes::CTX_2040.to_owned(),
        })
    })?;
    let key_handle = handle.signing_key.ok_or_else(|| {
        NapiError::from(ScpNapiError::Context {
            message: "no signing key on context handle — signing \
                      requires an identity with an active signing key"
                .to_owned(),
            code: codes::CTX_2040.to_owned(),
        })
    })?;
    scp_ffi_common::signer::identity_command_signer(Arc::clone(custody), key_handle)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))
}

/// Resolves the [`ResolvedMessageSigner`](scp_ffi_common::persona::ResolvedMessageSigner)
/// for a **message send** under the requested persona (ADR-039 Enforcement-Stack
/// Layer 2). The signer signs through custody (ADR-049 Decision 7a); no key is
/// exported.
///
/// Selects BOTH the key handle and the persona so the `#active`/`#agent` stamp
/// and the signing key are chosen together and cannot diverge:
/// - [`SigningKeyId::Active`](scp_did::SigningKeyId::Active) → the handle's
///   retained active signing key, through [`resolve_napi_signer`].
/// - [`SigningKeyId::Agent`](scp_did::SigningKeyId::Agent) → the sender
///   identity's agent signing key, resolved together with the sender identity's
///   OWN retained custody from the SAME identity-registry entry. **Fail-closed**
///   with `SCP-IDENT-1023` if the identity has no agent key — NEVER falls back
///   to `#active`.
///
/// Both the `#agent` key handle and the custody that signs with it come from
/// the same registry entry (mirroring the `PyO3` reference `resolve_message_signer`,
/// which reads `entry.custody` + `entry.identity.agent_signing_key` from one
/// lookup). Sourcing the custody from the sender identity — not the context
/// handle — guarantees the signing key belongs to the identity that stamps the
/// `#agent` persona.
///
/// # Errors
///
/// - `SCP-CTX-2040` when the handle carries no custody or no active key
///   (`#active`), and `SCP-IDENT-1023` when the identity has no agent key
///   (`#agent`).
/// - The custody's own code through `ScpNapiError::from(PlatformError)` when
///   the signer cannot be built; a destroyed key is `SCP-CRYPTO-4006`.
async fn resolve_napi_message_signer(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    sender_did: &str,
    persona: scp_did::SigningKeyId,
) -> napi::Result<scp_ffi_common::persona::ResolvedMessageSigner> {
    let signer = match persona {
        scp_did::SigningKeyId::Active => resolve_napi_signer(handle).await?,
        scp_did::SigningKeyId::Agent => {
            // Resolve the agent key handle AND the sender identity's own custody
            // from the SAME registry entry. Clone the custody `Arc` and copy the
            // `KeyHandle` OUT of the `with_identity` closure before the await so
            // no DashMap shard guard is held across it.
            let (custody, agent_handle) = crate::runtime::with_identity(bi, sender_did, |entry| {
                let handle =
                    entry
                        .identity
                        .agent_signing_key
                        .ok_or_else(|| ScpNapiError::Identity {
                            message: format!(
                                "identity '{sender_did}' has no agent signing key — cannot \
                                 send under #agent; add one with identityAddAgentKey first"
                            ),
                            code: codes::IDENT_1023.to_owned(),
                        })?;
                Ok((entry.custody.clone(), handle))
            })
            .map_err(NapiError::from)?;
            scp_ffi_common::signer::identity_command_signer(custody, agent_handle)
                .await
                .map_err(|e| NapiError::from(ScpNapiError::from(e)))?
        }
    };
    Ok(scp_ffi_common::persona::ResolvedMessageSigner::new(
        signer, persona,
    ))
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
///    verifying key is derived directly from its `#active` custody signing key.
///    This works even when the DID document has not been published to the DHT
///    (in-memory identities are not auto-published) — fixing the prior bug
///    where a self-export of an unpublished identity failed because the bridge
///    went straight to the DID resolver.
/// 2. **DID resolver** — otherwise resolve the creator DID's `#active` (then
///    `#agent`, ADR-039 shared-DID model) verification-method key.
///
/// Fails closed: if the creator is neither local nor resolvable, the import is
/// rejected with [`codes::CTX_2093`] rather than proceeding unverified.
///
/// `async` because deriving the verifying key from local custody requires an
/// async `KeyCustody::public_key` call (the shared helper's `local_custody`
/// closure is sync, so the local key is resolved up front and handed to the
/// closure as a pre-computed value).
async fn resolve_napi_creator_verifying_key(
    bi: &NapiBridgeInstance,
    creator_did: &str,
) -> napi::Result<ed25519_dalek::VerifyingKey> {
    let resolver = crate::runtime::did_resolver(bi).map(std::convert::AsRef::as_ref);

    // Pre-resolve the local verifying key (async) so the shared helper's sync
    // `local_custody` closure can return it without blocking. Only the public
    // verifying key is derived — private key material never leaves custody
    // (ADR-006). Returns `None` when the creator DID is not a locally retained
    // identity on this bridge instance, in which case resolution relies on the
    // DID resolver.
    let local_key = resolve_napi_local_verifying_key(bi, creator_did).await;

    scp_ffi_common::export_verify::resolve_export_verifying_key(
        resolver,
        |_did| local_key,
        creator_did,
    )
    .map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("{e}"),
            code: codes::CTX_2093.to_owned(),
        })
    })
}

/// Derives the public Ed25519 verifying key for a DID from local key custody,
/// or `None` when the DID is not a local identity on this bridge instance.
///
/// Uses the creator identity's `#active` signing-key handle
/// ([`scp_identity::dht::ScpIdentity::active_signing_key`]) — the verification
/// method §23.16.8 designates as the export signer — and resolves its public
/// half via [`KeyCustody::public_key`]. Only the public verifying key crosses
/// out of custody; the private signing key is never materialized (ADR-006).
async fn resolve_napi_local_verifying_key(
    bi: &NapiBridgeInstance,
    did: &str,
) -> Option<ed25519_dalek::VerifyingKey> {
    let custody_and_key = crate::runtime::with_identity(bi, did, |e| {
        Ok((e.custody.clone(), e.identity.active_signing_key))
    })
    .ok()?;
    let (custody, key_handle) = custody_and_key;
    // Resolve the public verifying key directly via `KeyCustody::public_key`
    // (ADR-006) — no private-key materialization. The 32-byte length and
    // canonical-point decode are the shared conversion tail in scp-ffi-common.
    let public_key = custody.public_key(&key_handle).await.ok()?;
    scp_ffi_common::export_verify::verifying_key_from_public_key(&public_key)
}

/// Parses a hex-encoded proposal ID into a 32-byte array.
fn parse_napi_proposal_id(hex_str: &str) -> napi::Result<[u8; 32]> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid proposal ID hex: {e}"),
            code: codes::CTX_2040.to_owned(),
        })
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("proposal ID must be 32 bytes, got {}", v.len()),
            code: codes::CTX_2040.to_owned(),
        })
    })?;
    Ok(arr)
}

/// Per-bridge-instance implementation of [`Scp::context_governance_propose`](crate::scp::Scp::context_governance_propose).
pub(crate) async fn context_governance_propose_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    action_json: String,
    proposer_did: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    // One parse for every bridge: an action other than a child, whose
    // user-authored strings it checks; a `CreateChildContext` is
    // `SCP-CTX-2040`, because only the two child calls propose one.
    let input = scp_ffi_common::proposal_input::parse_proposal_input(&action_json)
        .map_err(|e| propose_input_refused(&e))?;
    let outcome = propose_governance_action_on(bi, handle, input, proposer_did).await?;
    Ok(
        scp_ffi_common::governance_result::governance_propose_response(
            &outcome.proposal.proposal_id,
            &outcome.status,
            outcome.execution_result.as_ref(),
            outcome.proposal.child_params(),
        ),
    )
}

/// One operator of a child context (spec 05 §5.12.3), as
/// [`NapiChildContextProposal`] lists it.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NapiChildContextOperator {
    /// The operator's identifier in its 56-byte text form (`03-identity.md`
    /// §3.1).
    pub operator: String,
    /// The operator's role, one the child's params define.
    pub role: String,
}

/// A child context a parent proposes (spec 05 §5.13.3), the input of
/// `contextGovernanceProposeChild` (`.docs/standards/sdk-common.md` §Child
/// context proposals).
///
/// `params_json` is the JSON `contextCreate` takes, parsed by the same
/// function, so a member the create params gain reaches a child with no
/// other edit. No field carries a `context_metadata_key`: the core draws it.
#[napi(object)]
#[derive(Debug, Clone)]
pub struct NapiChildContextProposal {
    /// The child's create params, as the JSON `contextCreate` takes; a
    /// `single_admin` policy names `creator`.
    pub params_json: String,
    /// The child's creator, in its 56-byte text form.
    pub creator: String,
    /// The number of operators that must sign: 1 to the number of
    /// operators. The operators number 1 to 16, and `leaf_operator` is one
    /// of them (§5.12.3); a set outside that rule is `SCP-CTX-2048`. A
    /// JavaScript number that is not an integer from 0 to 2^32 - 1 is
    /// refused with `SCP-VALID-7000`, never truncated or wrapped.
    pub operator_threshold: f64,
    /// The child's operators, in any order; the core sorts them by
    /// identifier bytes, each with its role, and refuses a repeat.
    pub operators: Vec<NapiChildContextOperator>,
    /// The leaf operator, one of `operators`, in its 56-byte text form.
    pub leaf_operator: String,
    /// The parents' context identifiers; each takes the one configuration
    /// §5.12.3.5 admits at creation.
    pub parents: Vec<String>,
}

/// The Validation error with the one code every bridge reports for `e`.
fn propose_input_refused(e: &scp_ffi_common::proposal_input::ProposeInputError) -> NapiError {
    NapiError::from(ScpNapiError::Validation {
        message: e.to_string(),
        code: e.code().to_owned(),
    })
}

/// `value`, the JavaScript number of the record member `field`, as a `u32`.
///
/// Node-API's own `u32` conversion truncates a fraction and keeps the low
/// 32 bits of a larger number, so the bridge takes the number as written
/// and refuses one that is not an integer in range. Rust prints an `f64`
/// in plain decimal, never with an exponent, and with a fraction part only
/// when the number has one, so a `u32` parse of that text accepts the
/// integers 0 to 2^32 - 1 and refuses every other number, `-0` among them.
///
/// # Errors
///
/// `SCP-VALID-7000` naming `field` for a fraction, a negative number, a
/// number past 2^32 - 1, `NaN` or an infinity.
fn integer_member_u32(field: &str, value: f64) -> napi::Result<u32> {
    value.to_string().parse::<u32>().map_err(|_| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("{field}: {value} is not an integer from 0 to 4294967295"),
            code: scp_ffi_common::error_codes::VALID_7000.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::context_governance_propose_child`](crate::scp::Scp::context_governance_propose_child).
///
/// Lowers `proposal.params_json` as `context_create` lowers its params, for
/// `proposal.creator`, which draws the child's `context_metadata_key`, then
/// builds the `child_params` with
/// `scp_ffi_common::proposal_input::child_proposal_input`.
pub(crate) async fn context_governance_propose_child_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal: NapiChildContextProposal,
    proposer_did: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let NapiChildContextProposal {
        params_json,
        creator,
        operator_threshold,
        operators,
        leaf_operator,
        parents,
    } = proposal;
    let operator_threshold = integer_member_u32("operator_threshold", operator_threshold)?;
    let params = parse_context_params(&params_json, &DID(creator.clone()))?.core;
    let input = scp_ffi_common::proposal_input::child_proposal_input(
        scp_ffi_common::proposal_input::ChildProposalFields {
            params,
            creator,
            operator_threshold,
            operators: operators
                .into_iter()
                .map(|NapiChildContextOperator { operator, role }| {
                    scp_ffi_common::proposal_input::ChildOperatorFields { operator, role }
                })
                .collect(),
            leaf_operator,
            parents,
        },
    )
    .map_err(|e| propose_input_refused(&e))?;
    let outcome = propose_governance_action_on(bi, handle, input, proposer_did).await?;
    Ok(
        scp_ffi_common::governance_result::governance_propose_response(
            &outcome.proposal.proposal_id,
            &outcome.status,
            outcome.execution_result.as_ref(),
            outcome.proposal.child_params(),
        ),
    )
}

/// Per-bridge-instance implementation of [`Scp::context_governance_co_propose_child`](crate::scp::Scp::context_governance_co_propose_child):
/// proposes, as a co-parent, the `child_params` another parent's proposer
/// handed this one (spec 05 §5.13.3 step 1), unchanged.
pub(crate) async fn context_governance_co_propose_child_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    child_params_hex: String,
    proposer_did: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let input = scp_ffi_common::proposal_input::co_parent_proposal_input(&child_params_hex)
        .map_err(|e| propose_input_refused(&e))?;
    let outcome = propose_governance_action_on(bi, handle, input, proposer_did).await?;
    Ok(
        scp_ffi_common::governance_result::governance_propose_response(
            &outcome.proposal.proposal_id,
            &outcome.status,
            outcome.execution_result.as_ref(),
            outcome.proposal.child_params(),
        ),
    )
}

/// Proposes an input a propose call built and checked through the
/// supervisor's governance shim; the caller builds its wire string from the
/// outcome.
async fn propose_governance_action_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    input: ProposalInput,
    proposer_did: String,
) -> napi::Result<scp_core::context::state::ProposalOutcome> {
    use scp_core::context::actor::commands::{GovernanceCommand, ProposeGovernanceActionPayload};

    let signer = resolve_napi_signer(handle).await?;

    let did = DID(proposer_did);
    let context_id = handle.context_id.clone();

    // Route through the ADR-049 commit-10 governance shim
    // ([`Supervisor::dispatch_governance_command`](scp_core::context::supervisor::Supervisor::dispatch_governance_command))
    // rather than calling `ContextManager::propose_governance_action_checked`
    // directly.
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::ProposeGovernanceActionChecked {
        payload: Box::new(ProposeGovernanceActionPayload {
            context_id: context_id.clone(),
            proposer_did: did,
            input,
            signer,
            // The generic FFI governance path never carries an invitee
            // KeyPackage (that rides only Supervisor::invite_member).
            key_package: None,
        }),
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2041.to_owned(),
        })
    })?;
    let outcome = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("governance proposal shim reply dropped: {e}"),
                code: codes::CTX_2041.to_owned(),
            })
        })?
        .map_err(|e| {
            // A custody refusal or sign timeout keeps its custody code.
            NapiError::from(typed_supervisor_failure(
                "governance proposal",
                codes::CTX_2041,
                &e,
            ))
        })?;
    Ok(outcome)
}

/// Per-bridge-instance implementation of [`Scp::context_governance_approve`](crate::scp::Scp::context_governance_approve).
pub(crate) async fn context_governance_approve_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal_id_hex: String,
    voter_did: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let proposal_id = parse_napi_proposal_id(&proposal_id_hex)?;

    use scp_core::context::actor::commands::{GovernanceCommand, VoteOnProposalPayload};

    let signer = resolve_napi_signer(handle).await?;

    let did = DID(voter_did);
    let context_id = handle.context_id.clone();

    // Route through the ADR-049 governance dispatch surface.
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::ApproveGovernanceProposal {
        payload: Box::new(VoteOnProposalPayload {
            context_id: context_id.clone(),
            proposal_id,
            voter_did: did,
            signer,
        }),
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2042.to_owned(),
        })
    })?;
    let status = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("governance approval shim reply dropped: {e}"),
                code: codes::CTX_2042.to_owned(),
            })
        })?
        .map_err(|e| {
            // A custody refusal or sign timeout keeps its custody code.
            NapiError::from(typed_supervisor_failure(
                "governance approval",
                codes::CTX_2042,
                &e,
            ))
        })?;

    Ok(scp_ffi_common::governance_result::proposal_status_response(
        &status,
    ))
}

/// Per-bridge-instance implementation of [`Scp::context_governance_reject`](crate::scp::Scp::context_governance_reject).
pub(crate) async fn context_governance_reject_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal_id_hex: String,
    voter_did: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let proposal_id = parse_napi_proposal_id(&proposal_id_hex)?;

    use scp_core::context::actor::commands::{GovernanceCommand, VoteOnProposalPayload};
    let signer = resolve_napi_signer(handle).await?;

    let did = DID(voter_did);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();

    // Route through the ADR-049 governance dispatch surface.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::RejectGovernanceProposal {
        payload: Box::new(VoteOnProposalPayload {
            context_id: context_id.clone(),
            proposal_id,
            voter_did: did,
            signer,
        }),
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2043.to_owned(),
        })
    })?;
    let status = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("governance reject shim reply dropped: {e}"),
                code: codes::CTX_2043.to_owned(),
            })
        })?
        .map_err(|e| {
            // A custody refusal or sign timeout keeps its custody code.
            NapiError::from(typed_supervisor_failure(
                "governance rejection",
                codes::CTX_2043,
                &e,
            ))
        })?;

    Ok(scp_ffi_common::governance_result::proposal_status_response(
        &status,
    ))
}

/// Per-bridge-instance implementation of [`Scp::context_governance_withdraw`](crate::scp::Scp::context_governance_withdraw).
///
/// Routed through the ADR-049 governance dispatch surface. No signing key
/// is required.
#[allow(clippy::needless_pass_by_value)]
pub(crate) async fn context_governance_withdraw_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal_id_hex: String,
    voter_did: String,
) -> napi::Result<String> {
    use scp_core::context::actor::commands::GovernanceCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let proposal_id = parse_napi_proposal_id(&proposal_id_hex)?;
    let did = DID(voter_did);
    let sup = crate::runtime::supervisor(bi)?;
    let context_id = handle.context_id.clone();

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::WithdrawGovernanceVote {
        context_id: context_id.clone(),
        proposal_id,
        voter_did: did,
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2044.to_owned(),
        })
    })?;
    let status = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("governance withdraw shim reply dropped: {e}"),
                code: codes::CTX_2044.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("governance vote withdrawal failed: {e}"),
                code: codes::CTX_2044.to_owned(),
            })
        })?;

    Ok(scp_ffi_common::governance_result::proposal_status_response(
        &status,
    ))
}

// ---------------------------------------------------------------------------
// Bridge functions — governance queries (#621)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_governance_get_proposal`](crate::scp::Scp::context_governance_get_proposal).
///
/// Returns the full proposal as a JSON string, or rejects if not found.
/// Routed through the ADR-049 governance dispatch surface.
#[allow(clippy::needless_pass_by_value)]
pub(crate) async fn context_governance_get_proposal_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    proposal_id_hex: String,
) -> napi::Result<String> {
    use scp_core::context::actor::commands::GovernanceCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();
    let proposal_id = parse_napi_proposal_id(&proposal_id_hex)?;
    let sup = crate::runtime::supervisor(bi)?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::GetProposal {
        context_id,
        proposal_id,
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2045.to_owned(),
        })
    })?;
    let proposal = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("get proposal shim reply dropped: {e}"),
                code: codes::CTX_2045.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("get proposal failed: {e}"),
                code: codes::CTX_2045.to_owned(),
            })
        })?;

    serde_json::to_string(&proposal).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("serialization failed: {e}"),
            code: codes::CTX_2045.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::context_governance_list_proposals`](crate::scp::Scp::context_governance_list_proposals).
///
/// Returns a JSON array of proposals, or an empty array if the context has
/// no pending proposals. Routed through the ADR-049 governance dispatch surface.
pub(crate) async fn context_governance_list_proposals_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<String> {
    use scp_core::context::actor::commands::GovernanceCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();
    let sup = crate::runtime::supervisor(bi)?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::ListProposals {
        context_id,
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2046.to_owned(),
        })
    })?;
    let proposals = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("list proposals shim reply dropped: {e}"),
                code: codes::CTX_2046.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("list proposals failed: {e}"),
                code: codes::CTX_2046.to_owned(),
            })
        })?;

    serde_json::to_string(&proposals).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("serialization failed: {e}"),
            code: codes::CTX_2046.to_owned(),
        })
    })
}

// ---------------------------------------------------------------------------
// Bridge functions — close, checkpoint, restore (#559)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_finalize_close`](crate::scp::Scp::context_finalize_close).
///
/// Transitions the context from `Closing` to `Closed`, destroys keys per
/// memory scope, and records a `ContextClosed` event. Routed through the
/// ADR-049 TTL-close dispatch surface.
pub(crate) async fn context_finalize_close_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{TtlCloseCommand, TtlContextPayload};
    crate::napi_check_handle!(&bi.core, handle);

    // Use the handle's actual core_handle (which carries correct ContextParams
    // including memory_scope) instead of constructing one with default params.
    // memory_scope governs key destruction behavior in finalize_close — using
    // default (Ephemeral) would incorrectly destroy keys for Full-scope contexts.
    let core_handle = handle.require_core_handle().map_err(NapiError::from)?;
    // Ensure the core handle is in Closing state. If close_context already
    // transitioned it, the transition_to call fails harmlessly (self-transition
    // or invalid source state) and we ignore the error.
    let _ = core_handle.transition_to(&ContextState::Closing);

    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = TtlCloseCommand::FinalizeClose {
        payload: Box::new(TtlContextPayload {
            context_id: core_handle.context_id().to_owned(),
        }),
        reply: tx,
    };
    sup.dispatch_ttl_close_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_ttl_close_command failed: {e}"),
            code: codes::CTX_2061.to_owned(),
        })
    })?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("finalize_close shim reply dropped: {e}"),
                code: codes::CTX_2061.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("finalize_close failed: {e}"),
                code: codes::CTX_2061.to_owned(),
            })
        })?;

    // Update FFI handle state to Closed.
    if let Ok(mut s) = handle.state.lock() {
        *s = ContextState::Closed;
    }

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_create_governance_checkpoint`](crate::scp::Scp::context_create_governance_checkpoint).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn context_create_governance_checkpoint_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    checkpoint_seq: f64,
    merkle_root_hex: String,
    event_count: f64,
    last_event_hash_hex: String,
    state_snapshot_hash_hex: String,
    creator_did: String,
    creator_signature_hex: String,
) -> napi::Result<String> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();

    let merkle_root = parse_napi_hex_32(&merkle_root_hex, "merkle_root")?;
    let last_event_hash = parse_napi_hex_32(&last_event_hash_hex, "last_event_hash")?;
    let state_snapshot_hash = parse_napi_hex_32(&state_snapshot_hash_hex, "state_snapshot_hash")?;
    let creator_signature = hex::decode(&creator_signature_hex).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid creator_signature hex: {e}"),
            code: codes::CTX_2062.to_owned(),
        })
    })?;
    let did = DID(creator_did);

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let seq = checkpoint_seq as u64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let count = event_count as u64;

    // Route through the ADR-049 trust-recovery dispatch surface
    // ([`Supervisor::dispatch_trust_recovery_command`](scp_core::context::supervisor::Supervisor::dispatch_trust_recovery_command)).
    use scp_core::context::actor::commands::{
        CreateGovernanceCheckpointPayload, TrustRecoveryCommand,
    };
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = TrustRecoveryCommand::CreateGovernanceCheckpoint {
        payload: Box::new(CreateGovernanceCheckpointPayload {
            context_id,
            checkpoint_seq: seq,
            merkle_root,
            event_count: count,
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
            NapiError::from(ScpNapiError::Context {
                message: format!("supervisor dispatch_trust_recovery_command failed: {e}"),
                code: codes::CTX_2062.to_owned(),
            })
        })?;
    let checkpoint = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("create_governance_checkpoint shim reply dropped: {e}"),
                code: codes::CTX_2062.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("create_governance_checkpoint failed: {e}"),
                code: codes::CTX_2062.to_owned(),
            })
        })?;

    serde_json::to_string(&checkpoint).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("serialization failed: {e}"),
            code: codes::CTX_2062.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::context_add_checkpoint_cosignature`](crate::scp::Scp::context_add_checkpoint_cosignature).
pub(crate) async fn context_add_checkpoint_cosignature_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
    checkpoint_json: String,
    signer_did: String,
    signature_hex: String,
) -> napi::Result<String> {
    use scp_core::context::actor::commands::TrustRecoveryCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();

    let checkpoint: scp_core::context::governance::ContextCheckpoint =
        serde_json::from_str(&checkpoint_json).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("invalid checkpoint JSON: {e}"),
                code: codes::CTX_2063.to_owned(),
            })
        })?;

    let signature = hex::decode(&signature_hex).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid signature hex: {e}"),
            code: codes::CTX_2063.to_owned(),
        })
    })?;

    let cosignature = scp_core::context::governance::CosignedCheckpoint {
        signer_did: DID(signer_did),
        signature,
    };

    // Route through the ADR-049 trust-recovery dispatch surface.
    let sup = crate::runtime::supervisor(bi)?;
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
            NapiError::from(ScpNapiError::Context {
                message: format!("supervisor dispatch_trust_recovery_command failed: {e}"),
                code: codes::CTX_2063.to_owned(),
            })
        })?;
    let (updated_checkpoint, status) = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("add_checkpoint_cosignature shim reply dropped: {e}"),
                code: codes::CTX_2063.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("add_checkpoint_cosignature failed: {e}"),
                code: codes::CTX_2063.to_owned(),
            })
        })?;

    scp_ffi_common::governance_result::checkpoint_cosignature_response(&updated_checkpoint, &status)
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("add_checkpoint_cosignature failed to encode checkpoint: {e}"),
                code: codes::CTX_2063.to_owned(),
            })
        })
}

/// Per-bridge-instance implementation of [`Scp::context_restore`](crate::scp::Scp::context_restore).
///
/// Routed through the ADR-049 lifecycle dispatch surface. The restore
/// loads the persisted snapshot and runs under its params.
#[allow(clippy::needless_pass_by_value)]
pub(crate) async fn context_restore_on(
    bi: &NapiBridgeInstance,
    context_id: String,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{LifecycleCommand, RestoreContextPayload};
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = LifecycleCommand::RestoreContext {
        payload: Box::new(RestoreContextPayload {
            context_id: context_id.clone(),
        }),
        reply: tx,
    };
    sup.dispatch_lifecycle_command(cmd).await.map_err(|e| {
        NapiError::from(typed_supervisor_failure(
            "supervisor dispatch_lifecycle_command",
            codes::CTX_2064,
            &e,
        ))
    })?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("restore_context shim reply dropped: {e}"),
                code: codes::CTX_2064.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(typed_supervisor_failure(
                "restore_context",
                codes::CTX_2064,
                &e,
            ))
        })?;
    crate::runtime::readmit_context(bi, &context_id);
    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_restore_all`](crate::scp::Scp::context_restore_all).
///
/// Returns a JSON array of restored context ID strings. Routes through the
/// supervisor-scope direct method `restore_on_startup` (ADR-049),
/// which restores contexts BEFORE replaying any crash-orphaned saga journal
/// entries in the §17.16.4-required restore-then-replay order; `restore_on_startup`
/// operates on the supervisor-wide context registry and has no per-context
/// command target.
pub(crate) async fn context_restore_all_on(bi: &NapiBridgeInstance) -> napi::Result<String> {
    let sup = crate::runtime::supervisor(bi)?;

    let restored = sup.restore_on_startup().await.map_err(|e| {
        NapiError::from(typed_supervisor_failure(
            "restore_all_contexts",
            codes::CTX_2065,
            &e,
        ))
    })?;
    for context_id in &restored {
        crate::runtime::readmit_context(bi, context_id);
    }

    serde_json::to_string(&restored).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("serialization failed: {e}"),
            code: codes::CTX_2065.to_owned(),
        })
    })
}

/// Parses a hex string into a 32-byte array for NAPI bridge.
fn parse_napi_hex_32(hex_str: &str, field_name: &str) -> napi::Result<[u8; 32]> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid {field_name} hex: {e}"),
            code: codes::CTX_2062.to_owned(),
        })
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("{field_name} must be 32 bytes, got {}", v.len()),
            code: codes::CTX_2062.to_owned(),
        })
    })?;
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Bridge functions — context migration (§5.11A, #580)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_tombstone_migrated`](crate::scp::Scp::context_tombstone_migrated).
pub(crate) async fn context_tombstone_migrated_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();

    // Route through the ADR-049 governance dispatch surface.
    use scp_core::context::actor::commands::GovernanceCommand;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::TombstoneMigratedContext {
        context_id,
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2050.to_owned(),
        })
    })?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("tombstone_migrated_context shim reply dropped: {e}"),
                code: codes::CTX_2050.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("tombstone_migrated_context failed: {e}"),
                code: codes::CTX_2050.to_owned(),
            })
        })?;

    // Sync FFI handle state to Tombstoned (§5.11A.5).
    if let Ok(mut s) = handle.state.lock() {
        *s = ContextState::Tombstoned;
    }

    Ok(())
}

/// Per-bridge-instance implementation of [`Scp::context_migration_state`](crate::scp::Scp::context_migration_state) (§5.11A).
///
/// Returns a JSON string with migration state fields, or `null` if the
/// context is not migrating. Routed through the ADR-049 governance dispatch surface.
pub(crate) async fn context_migration_state_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Option<String>> {
    use scp_core::context::actor::commands::GovernanceCommand;
    crate::napi_check_handle!(&bi.core, handle);
    let context_id = handle.context_id.clone();
    let sup = crate::runtime::supervisor(bi)?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::MigrationState {
        context_id,
        reply: tx,
    };
    sup.dispatch_governance_command(cmd).await.map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("supervisor dispatch_governance_command failed: {e}"),
            code: codes::CTX_2050.to_owned(),
        })
    })?;
    let state = rx
        .await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("migration_state shim reply dropped: {e}"),
                code: codes::CTX_2050.to_owned(),
            })
        })?
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("migration_state failed: {e}"),
                code: codes::CTX_2050.to_owned(),
            })
        })?;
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
}

// ---------------------------------------------------------------------------
// Bridge functions — TTL (delegated to ContextManager)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_handle_ttl_expiry`](crate::scp::Scp::context_handle_ttl_expiry).
///
/// Routed through the ADR-049 TTL-close dispatch surface.
pub(crate) async fn context_handle_ttl_expiry_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<()> {
    use scp_core::context::actor::commands::{TtlCloseCommand, TtlContextPayload};
    crate::napi_check_handle!(&bi.core, handle);
    let core_handle = handle.require_core_handle().map_err(NapiError::from)?;
    let sup = crate::runtime::supervisor(bi)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = TtlCloseCommand::ExecuteTtlClose {
        payload: Box::new(TtlContextPayload {
            context_id: core_handle.context_id().to_owned(),
        }),
        reply: tx,
    };
    sup.dispatch_ttl_close_command(cmd)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    rx.await
        .map_err(|e| {
            NapiError::from(ScpNapiError::Context {
                message: format!("handle_ttl_expiry shim reply dropped: {e}"),
                code: codes::CTX_2038.to_owned(),
            })
        })?
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Context export/import (#363)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_export`](crate::scp::Scp::context_export).
///
/// Returns serialized `StoredValue<ContextExport>` bytes (§17.5) suitable for
/// backup, migration, or transfer to another node.
///
/// The exporter identity's `#active` signer signs the snapshot's §23.16.8
/// canonical digest through custody inside the exporting actor's turn,
/// bounded by `SIGN_TIMEOUT` (ADR-049 Decision 7a). The raw private key never
/// leaves custody, so a keychain/HSM-shaped callback custody exports too.
///
/// # Errors
///
/// - `SCP-CTX-2040` when the handle retains no custody or no signing key
///   (an externally loaded, DID-string-only creator), so no unsigned export
///   is ever emitted.
/// - `SCP-CRYPTO-4062` when custody does not sign within `SIGN_TIMEOUT`, and
///   the custody's own code for any other refusal.
pub(crate) async fn context_export_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Vec<u8>> {
    crate::napi_check_handle!(&bi.core, handle);
    let exporter_did = scp_did::DID::from(handle.creator_did.clone());
    let sup = crate::runtime::supervisor(bi)?;

    let signer = resolve_napi_signer(handle).await?;
    let export = sup
        .export_context(&handle.context_id, exporter_did, &signer)
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    scp_core::context::export_import::serialize_export(&export).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("export serialization failed: {e}"),
            code: codes::CTX_2030.to_owned(),
        })
    })
}

/// Per-bridge-instance implementation of [`Scp::context_import`](crate::scp::Scp::context_import).
///
/// The bytes must be a `StoredValue<ContextExport>` envelope (§17.5), as
/// produced by [`Scp::context_export`](crate::scp::Scp::context_export). Routed through the ADR-049 lifecycle
/// dispatch surface. Returns the context ID of the imported context.
pub(crate) async fn context_import_on(
    bi: &NapiBridgeInstance,
    data: Vec<u8>,
    importer_did: String,
) -> napi::Result<String> {
    let export = scp_core::context::export_import::deserialize_export(&data).map_err(|e| {
        NapiError::from(ScpNapiError::Context {
            message: format!("invalid export data: {e}"),
            code: codes::CTX_2032.to_owned(),
        })
    })?;
    let context_id = export.snapshot.context_id.clone();
    let imported_core_params = export.snapshot.current_params();
    let imported_is_broadcast = matches!(
        imported_core_params.mode,
        scp_core::context::params::ContextMode::Broadcast
    );

    // Resolve the verification-method key for the snapshot's `creator_did`
    // (§23.16.8 step 1, ADR-050) — NOT the unauthenticated envelope
    // `exporter_did`. The runtime separately asserts
    // `exporter_did == creator_did` (§23.16.8 step 2). Fail-closed: if no key
    // resolves, the import is rejected — never imported unverified.
    let creator_did = export.snapshot.role_state.creator_did.clone();
    validate_did(&creator_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    // §9.10.4: the importer DID is DISTINCT from the snapshot creator — it
    // identifies the local member re-homing the context and is the subject of
    // pseudonym derivation. Validate it up front, before any state mutation.
    validate_did(&importer_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let verifying_key = resolve_napi_creator_verifying_key(bi, &creator_did).await?;

    // Verify-before-init: validate the snapshot signature, signer binding,
    // version gate, and Merkle chain BEFORE touching the bridge's Supervisor.
    // `init_supervisor` seeds the MLS provider's credential identity from
    // `creator_did`, and that OnceLock is first-call-wins. Seeding it from an
    // unverified snapshot would let an attacker-crafted `creator_did` set the
    // provider identity on a fresh bridge whose first operation is an import.
    // Running the full verification here means the identity is only seeded from
    // a cryptographically authenticated `creator_did`. `import_context` re-runs
    // the same validation (authoritative path); the duplicate work is
    // acceptable to keep the security ordering correct.
    scp_core::context::export_import::validate_export_for_import(&export, &verifying_key)
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    // §9.10.4 misuse-resistance: the importer MUST be a member of the now-
    // verified snapshot, else its derived pseudonym routes to an ID no peer
    // expects and the member is silently unaddressable. Reject loudly
    // (SCP-CTX-2092). The creator is a member, so a creator re-homing its own
    // context passes.
    scp_core::context::export_import::ensure_importer_is_member(&export.snapshot, &importer_did)
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;

    // Ensure the Supervisor is initialized — context_import is a valid first
    // operation (e.g. a device receiving exported context data).
    // init_supervisor is idempotent (OnceLock — first call wins). Seeding from
    // the now-verified `creator_did` is safe per the verify-before-init step
    // above.
    crate::runtime::init_supervisor(bi, &creator_did);

    // §9.10.4: derive the importer's OWN per-context pseudonym before the
    // runtime import. The runtime import path is encrypted-only (broadcast-mode
    // exports are rejected upstream with SCP-CTX-2092), so a real pseudonym is
    // ALWAYS required — derive it UNCONDITIONALLY, exactly like the PyO3
    // reference bridge. Custody / derivation failure is a hard error carrying
    // granular codes (missing material → 1054, derivation failure → 1055,
    // custody unavailable → 1056), never a silent zero-pseudonym
    // fallback (which would reintroduce the relay-correlation vector) and never
    // a `[0u8; 32]` sentinel for broadcast (which would make the member
    // permanently unaddressable). Resolve the importer's custody+key from the
    // DID registry, mirroring `context_join_on`.
    let local_pseudonym: [u8; 32] =
        derive_member_pseudonym_required(bi, &importer_did, &context_id).await?;

    let sup = crate::runtime::supervisor(bi)?;
    // Dispatch the import carrying BOTH the creator verifying key
    // (verify-before-init, §23.16.8) and the importer's derived pseudonym
    // (§9.10.4). `import_context` re-runs the authoritative verification and
    // surfaces the typed `ContextError` — including
    // `SnapshotSignatureInvalid` (SCP-CTX-2093, signature/version forgery) and
    // the §9.10.4 codes — through ScpNapiError rather than the catch-all
    // SCP-CTX-2001.
    sup.import_context(export, &verifying_key, Some(local_pseudonym))
        .await
        .map_err(|e| NapiError::from(ScpNapiError::from(e)))?;
    // The supervisor serves the id again, so a release mark an earlier close
    // left on this bridge instance no longer applies.
    crate::runtime::readmit_context(bi, &context_id);

    // §9.10.4: emit a PseudonymAnnouncement so existing members learn this
    // importer's per-context routing ID. Encrypted contexts only — broadcast
    // contexts use the shared `broadcast_routing_id` and carry no pseudonym
    // registry. Best-effort: a missing signing key just skips the announcement;
    // without it, peers' pseudonym registries stay stale and app-data fan-out
    // would miss this importer entirely until it re-announces (a plain send does
    // NOT auto-announce — only a `PseudonymAnnouncement` payload reaches the
    // shared routing ID).
    if !imported_is_broadcast {
        // Un-gated for production: runs over retained callback custody
        // (OS-keychain/HSM), matching the NAPI join path and the PyO3 import
        // reference. Without it, a production node that imports a context derives
        // its routing pseudonym but never announces it, so peers' registries
        // stay stale and app-data fan-out silently misses it.
        announce_pseudonym_best_effort(bi, sup, &importer_did, &context_id).await;
    }

    Ok(context_id)
}

// ---------------------------------------------------------------------------
// Economic policy bridge (§19.3, ADR-033)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of [`Scp::context_set_economic_policy`](crate::scp::Scp::context_set_economic_policy).
#[allow(clippy::used_underscore_binding)] // param exists for API surface; body rejects all calls
#[allow(clippy::needless_pass_by_ref_mut)] // matches &mut handle signature of free fn
pub(crate) fn context_set_economic_policy_on(
    bi: &NapiBridgeInstance,
    handle: &mut NapiContextHandle,
    _policy_json: String,
) -> napi::Result<()> {
    crate::napi_check_handle!(&bi.core, handle);
    Err(NapiError::from(ScpNapiError::Permission {
        message: "economic policy changes must go through governance \
                  (propose SetEconomicPolicy action). Direct mutation is \
                  not permitted — see spec §19.3"
            .to_owned(),
        code: codes::CTX_2013.to_owned(),
    }))
}

/// Per-bridge-instance implementation of [`Scp::context_get_economic_policy`](crate::scp::Scp::context_get_economic_policy).
pub(crate) fn context_get_economic_policy_on(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> napi::Result<Option<String>> {
    crate::napi_check_handle!(&bi.core, handle);
    Ok(handle.economic_policy.clone())
}

// ---------------------------------------------------------------------------
// App Sandboxing (#595, spec §8.4.1, §8.4.2)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of `validate_capability_declaration`.
pub(crate) fn validate_capability_declaration_on(
    _bi: &NapiBridgeInstance,
    declaration_json: String,
    ceiling_capabilities: Vec<String>,
    role_capabilities: Vec<String>,
) -> napi::Result<String> {
    use scp_core::context::app_sandbox::{CapabilityDeclaration, check_declaration};
    use scp_core::context::roles::Capability;

    let decl: CapabilityDeclaration = serde_json::from_str(&declaration_json)
        .map_err(|e| NapiError::from_reason(format!("invalid declaration JSON: {e}")))?;

    let ceiling: Vec<Capability> = ceiling_capabilities
        .iter()
        .map(|s| {
            Capability::new(s).ok_or_else(|| {
                NapiError::from_reason(format!(
                    "invalid capability {s:?} in ceiling (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                ))
            })
        })
        .collect::<napi::Result<Vec<_>>>()?;
    let role_caps: Vec<Capability> = role_capabilities
        .iter()
        .map(|s| {
            Capability::new(s).ok_or_else(|| {
                NapiError::from_reason(format!(
                    "invalid capability {s:?} in role (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                ))
            })
        })
        .collect::<napi::Result<Vec<_>>>()?;

    let result_json = match check_declaration(&decl, &ceiling, &role_caps) {
        Ok(granted_set) => {
            let granted: Vec<String> = granted_set
                .iter()
                .map(std::string::ToString::to_string)
                .collect();
            serde_json::json!({
                "valid": true,
                "grantedCapabilities": granted,
                "error": null,
                "appDid": decl.app_id.to_string()
            })
        }
        Err(e) => serde_json::json!({
            "valid": false,
            "grantedCapabilities": [],
            "error": e.to_string(),
            "appDid": decl.app_id.to_string()
        }),
    };

    serde_json::to_string(&result_json)
        .map_err(|e| NapiError::from_reason(format!("serialization failed: {e}")))
}

/// Checks whether a given capability is allowed for an app binding.
#[napi]
#[must_use]
pub fn check_scoped_capability(
    granted_capabilities: Vec<String>,
    required_capability: String,
) -> bool {
    // Pure capability check — no bridge-instance state involved, so it is a
    // module-level free fn (ADR-048 §1), not a method on the `Scp` object, and
    // has no per-instance `_on` variant.
    check_scoped_capability_inner(granted_capabilities, required_capability)
}

/// Shared implementation used by both the free function and the `Scp` method.
pub(crate) fn check_scoped_capability_inner(
    granted_capabilities: Vec<String>,
    required_capability: String,
) -> bool {
    use scp_core::context::roles::{Capability, CapabilityCeiling};
    use std::collections::HashSet;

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

/// Result of invitation evaluation.
#[napi(object)]
pub struct NapiEvaluationResult {
    /// The decision: `"auto_accept"` or `"prompt_agent"`.
    pub decision: String,
}

/// FFI-concrete implementation of `TrustOracle`.
///
/// Trust is allowlist-only (§5.12.2): the allowlist travels inside the policy's
/// `TrustRequirement::KnownDid(dids)` variant, so the oracle carries no external
/// state and checks membership of the inviter in that embedded list.
struct NapiBridgeTrustOracle;

impl scp_core::context::invitation::TrustOracle for NapiBridgeTrustOracle {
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

/// Per-bridge-instance implementation of `evaluate_invitation`.
pub(crate) fn evaluate_invitation_on(
    bi: &NapiBridgeInstance,
    params_json: String,
    inviter_did: String,
    identity_did: String,
    policy_json: Option<String>,
    spending_json: Option<String>,
) -> napi::Result<NapiEvaluationResult> {
    use scp_core::context::invitation::{
        EvaluationDecision, SpendingContext, evaluate_invitation as core_evaluate,
    };
    use scp_core::context::policy::AutoAcceptPolicy;

    validate_did(&inviter_did).map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: e.message,
            code: codes::VALID_7010.to_owned(),
        })
    })?;
    validate_did(&identity_did).map_err(|e| {
        napi::Error::from(ScpNapiError::Validation {
            message: e.message,
            code: codes::VALID_7010.to_owned(),
        })
    })?;

    let params: scp_core::context::ContextParams =
        serde_json::from_str(&params_json).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: format!("failed to parse context params JSON: {e}"),
                code: codes::VALID_7010.to_owned(),
            })
        })?;

    let policy: Option<AutoAcceptPolicy> = match policy_json {
        Some(ref json) => Some(serde_json::from_str(json).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: format!("failed to parse auto-accept policy JSON: {e}"),
                code: codes::VALID_7010.to_owned(),
            })
        })?),
        None => None,
    };

    let spending: Option<SpendingContext> = match spending_json {
        Some(ref json) => Some(serde_json::from_str(json).map_err(|e| {
            napi::Error::from(ScpNapiError::Validation {
                message: format!("failed to parse spending context JSON: {e}"),
                code: codes::VALID_7010.to_owned(),
            })
        })?),
        None => None,
    };

    let oracle = NapiBridgeTrustOracle;
    let inviter = scp_did::DID::from(inviter_did.as_str());

    let decision = bi.core.with_rate_limit_tracker(&identity_did, |tracker| {
        core_evaluate(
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
        Ok(EvaluationDecision::AutoAccept) => Ok(NapiEvaluationResult {
            decision: "auto_accept".to_owned(),
        }),
        Ok(EvaluationDecision::PromptAgent) => Ok(NapiEvaluationResult {
            decision: "prompt_agent".to_owned(),
        }),
        Err(e) => Err(napi::Error::from(ScpNapiError::Context {
            message: format!("invitation evaluation failed: {e}"),
            code: codes::CTX_2060.to_owned(),
        })),
    }
}

// ---------------------------------------------------------------------------
// MetadataRecord inspection (§5.7.2, #615)
// ---------------------------------------------------------------------------

/// Per-bridge-instance implementation of `metadata_record_to_json`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn metadata_record_to_json_on(
    _bi: &NapiBridgeInstance,
    context_id: String,
    sequence: u32,
    signer_did: String,
    timestamp: f64,
    structural_json: String,
    operational_json: String,
    signature_hex: String,
) -> napi::Result<String> {
    use scp_core::context::metadata::{
        ActorStructuralMetadata, MetadataRecord, OperationalMetadata,
    };
    use scp_ffi_common::validate::{validate_context_id, validate_did};

    validate_context_id(&context_id).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: e.to_string(),
            code: codes::VALID_7001.to_owned(),
        })
    })?;
    validate_did(&signer_did).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: e.to_string(),
            code: codes::VALID_7001.to_owned(),
        })
    })?;

    if sequence == 0 {
        return Err(NapiError::from(ScpNapiError::Validation {
            message: "MetadataRecord sequence must start at 1 (per spec §5.7.2)".to_owned(),
            code: codes::VALID_7001.to_owned(),
        }));
    }

    let structural: ActorStructuralMetadata =
        serde_json::from_str(&structural_json).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("invalid structural metadata JSON: {e}"),
                code: codes::VALID_7001.to_owned(),
            })
        })?;

    let operational: OperationalMetadata =
        serde_json::from_str(&operational_json).map_err(|e| {
            NapiError::from(ScpNapiError::Validation {
                message: format!("invalid operational metadata JSON: {e}"),
                code: codes::VALID_7001.to_owned(),
            })
        })?;

    let signature = hex::decode(&signature_hex).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid signature hex: {e}"),
            code: codes::VALID_7001.to_owned(),
        })
    })?;
    if signature.len() != 64 {
        return Err(NapiError::from(ScpNapiError::Validation {
            message: format!("signature must be 64 bytes (got {})", signature.len()),
            code: codes::VALID_7001.to_owned(),
        }));
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let ts = timestamp as u64;
    let record = MetadataRecord {
        context_id,
        sequence: u64::from(sequence),
        signer_did: scp_did::DID::from(signer_did),
        timestamp: ts,
        structural,
        operational,
        signature,
    };

    serde_json::to_string(&record).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("failed to serialize MetadataRecord: {e}"),
            code: codes::VALID_7001.to_owned(),
        })
    })
}

/// Pure protocol helper — parses, validates, and re-serializes a `MetadataRecord` JSON.
///
/// Touches no per-instance state, so it is a top-level free function per ADR-048 §1
/// ("Pure protocol helpers stay free functions at the FFI Rust layer").
#[napi(js_name = "metadataRecordFromJson")]
pub fn metadata_record_from_json(json_str: String) -> napi::Result<String> {
    use scp_core::context::metadata::MetadataRecord;

    let record: MetadataRecord = serde_json::from_str(&json_str).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("invalid MetadataRecord JSON: {e}"),
            code: codes::VALID_7001.to_owned(),
        })
    })?;

    // F6: sequence must be >= 1 (spec §5.7.2)
    if record.sequence == 0 {
        return Err(NapiError::from(ScpNapiError::Validation {
            message: "MetadataRecord sequence must start at 1 (per spec §5.7.2)".to_owned(),
            code: codes::VALID_7001.to_owned(),
        }));
    }

    // F7: signature must be exactly 64 bytes (Ed25519)
    if record.signature.len() != 64 {
        return Err(NapiError::from(ScpNapiError::Validation {
            message: format!(
                "signature must be 64 bytes (got {})",
                record.signature.len()
            ),
            code: codes::VALID_7001.to_owned(),
        }));
    }

    serde_json::to_string(&record).map_err(|e| {
        NapiError::from(ScpNapiError::Validation {
            message: format!("failed to re-serialize MetadataRecord: {e}"),
            code: codes::VALID_7001.to_owned(),
        })
    })
}

// ---------------------------------------------------------------------------
// Context template inspection (§5.14, #615)
// ---------------------------------------------------------------------------

/// Pure protocol helper — looks up the canonical `ContextParams` for a template ID.
///
/// Touches no per-instance state, so it is a top-level free function per ADR-048 §1
/// ("Pure protocol helpers stay free functions at the FFI Rust layer").
///
/// `creator_did` is the creator the params are for: every template governs
/// under `SingleAdmin`, whose admin at creation is the creator (spec 05
/// §5.13.3). `epoch_retention` is the one member a template leaves to the
/// caller (spec 05 §5.12.1); a zero is `SCP-VALID-7000`. The returned record
/// holds no `context_metadata_key`: the creator draws it at creation.
#[napi(js_name = "templateGetParams")]
pub fn template_get_params(
    template_id: String,
    creator_did: String,
    epoch_retention: u32,
) -> napi::Result<String> {
    let tid = parse_template_id_napi(&template_id)?;
    validate_did(&creator_did).map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    let retention =
        scp_ffi_common::context_params::parse_epoch_retention(Some(i64::from(epoch_retention)))
            .map_err(|e| {
                NapiError::from(ScpNapiError::Validation {
                    message: e.to_string(),
                    code: e.code().to_owned(),
                })
            })?;
    scp_ffi_common::context_params::template_record_json(&tid, &DID(creator_did), retention)
        .map_err(|message| {
            NapiError::from(ScpNapiError::Validation {
                message,
                code: codes::VALID_7001.to_owned(),
            })
        })
}

/// Pure protocol helper — validates `ContextParams` JSON against template constraints.
///
/// Touches no per-instance state, so it is a top-level free function per ADR-048 §1
/// ("Pure protocol helpers stay free functions at the FFI Rust layer").
#[napi(js_name = "validateAgainstTemplate")]
pub fn validate_against_template(params_json: String) -> napi::Result<Option<String>> {
    use scp_core::context::templates::validate_against_template;

    let params = scp_ffi_common::context_params::params_from_record_json(&params_json).map_err(
        |message| {
            NapiError::from(ScpNapiError::Validation {
                message,
                code: codes::VALID_7001.to_owned(),
            })
        },
    )?;

    match validate_against_template(&params) {
        Ok(()) => Ok(None),
        Err(e) => Ok(Some(e.to_string())),
    }
}

/// Pure protocol helper — validates `ContextParams` JSON for shape correctness.
///
/// Touches no per-instance state, so it is a top-level free function per ADR-048 §1
/// ("Pure protocol helpers stay free functions at the FFI Rust layer").
#[napi(js_name = "validateContextParams")]
pub fn validate_context_params(params_json: String) -> napi::Result<Option<String>> {
    use scp_core::context::templates::validate_context_params;

    let params = scp_ffi_common::context_params::params_from_record_json(&params_json).map_err(
        |message| {
            NapiError::from(ScpNapiError::Validation {
                message,
                code: codes::VALID_7001.to_owned(),
            })
        },
    )?;

    match validate_context_params(&params) {
        Ok(()) => Ok(None),
        Err(e) => Ok(Some(e.to_string())),
    }
}

/// Parses a template ID string into a `TemplateId` enum value.
fn parse_template_id_napi(
    template_id: &str,
) -> napi::Result<scp_core::context::params::TemplateId> {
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
        _ => Err(NapiError::from(ScpNapiError::Validation {
            message: format!(
                "unknown template ID: {template_id:?} — valid values: BilateralEphemeral, \
                 BilateralPersistent, Coordination, GroupDiscussion, PublicBroadcast, \
                 GatedBroadcast, scp:template/outlet-interface, PaidService, PaidBroadcast, \
                 HandleRegistry, scp:template/handle-registry, DiscoveryContext, \
                 scp:template/discovery-context"
            ),
            code: codes::VALID_7001.to_owned(),
        })),
    }
}

/// Maps a failed supervisor call named `op` to the bridge error.
///
/// Every variant the shared `classify_context_error` gives a dedicated code
/// keeps that code (through `From<ContextError>`): `ActorBusy` reports
/// `SCP-CTX-2130`, `SupervisorShutDown` `SCP-CTX-2138`, `Custody` its custody
/// code, a malformed invitation `enc` `SCP-VALID-7005`, and so on. A variant
/// with no dedicated code reports `code`, the call's fixed fallback.
pub(crate) fn typed_supervisor_failure(
    op: &str,
    code: &str,
    e: &scp_core::context::ContextError,
) -> ScpNapiError {
    let message = format!("{op} failed: {e}");
    if !scp_ffi_common::context_error_class::has_dedicated_code(e) {
        return ScpNapiError::Context {
            message,
            code: code.to_owned(),
        };
    }
    ScpNapiError::from_context_error(message, e)
}

/// Maps a refused `CreateContext` to its SDK error. A wrapped error with a
/// dedicated code keeps it (`scp_ffi_common::context_error_class::
/// coded_creation_failure`): the core's empty-ceiling rejection its validation
/// code (construction.md M2), a create refused because Supervisor shutdown
/// began SCP-CTX-2138, a custody failure its custody code. Every other failure
/// carries SCP-CTX-2000.
pub(crate) fn create_context_failure(
    e: scp_core::context::builder::ContextCreationError,
) -> ScpNapiError {
    scp_ffi_common::context_error_class::coded_creation_failure(e).map_or_else(
        |other| ScpNapiError::Context {
            message: format!("create_context failed: {other}"),
            code: codes::CTX_2000.to_owned(),
        },
        ScpNapiError::from,
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    // Consumed only by `testing`-gated helpers and tests.
    #[cfg(feature = "testing")]
    use scp_core::context::ContextParams;
    // Consumed only by the `testing`-gated membership helper +
    // test; gate the import so the bare/production test target is warning-clean.
    #[cfg(feature = "testing")]
    use scp_core::context::membership::KeyPackage;
    // Consumed only by `testing`-gated tests, like `DID` below.
    #[cfg(feature = "testing")]
    use scp_core::context::params::Capability;
    // The feature-gated economy tests and the ungated
    // `parse_context_params_rejects_a_non_object_params_json` reference
    // `codes::` directly (no `use super::*`), so the alias stays ungated; the
    // ungated export tests reach `codes` through their in-fn `use super::*`
    // glob.
    #[cfg(feature = "testing")]
    use scp_did::DID;
    use scp_ffi_common::error_codes as codes;
    use std::sync::Arc;

    /// A create refused because Supervisor shutdown began keeps SCP-CTX-2138;
    /// an unrelated create failure carries SCP-CTX-2000.
    #[test]
    fn create_context_failure_keeps_supervisor_shut_down_typed() {
        use scp_core::context::builder::ContextCreationError;
        let code_of = |e: ContextCreationError| match super::create_context_failure(e) {
            crate::error::ScpNapiError::Context { code, .. } => code,
            other => panic!("expected a context error, got {other:?}"),
        };
        assert_eq!(
            code_of(ContextCreationError::StateTransition(
                scp_core::context::ContextError::SupervisorShutDown("create".to_owned()),
            )),
            codes::CTX_2138
        );
        assert_eq!(
            code_of(ContextCreationError::TransportNotConnected),
            codes::CTX_2000
        );
    }

    /// Test helper: dispatch `LifecycleCommand::CreateContext` through the
    /// supervisor. Mirrors the production rewire pattern but is callable
    /// from tests with a pre-built `ContextParams`. Gated on `testing` with
    /// its callers: a shipped build has no custody for the creator's
    /// wrapping key.
    #[cfg(feature = "testing")]
    async fn test_dispatch_create_context(
        bi: &crate::runtime::NapiBridgeInstance,
        ctx_id: &str,
        params: ContextParams,
        creator: scp_did::DID,
    ) -> scp_core::context::ContextHandle {
        use scp_core::context::actor::commands::{CreateContextPayload, LifecycleCommand};
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = Arc::clone(sup);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::CreateContext {
            payload: Box::new(CreateContextPayload {
                context_id: ctx_id.to_owned(),
                params,
                creator_did: creator,
                local_pseudonym: None,
                relay_urls: Vec::new(),
            }),
            reply: tx,
        };
        sup.dispatch_lifecycle_command(cmd).await.unwrap();
        rx.await.unwrap().unwrap()
    }

    /// Test helper: dispatch `LifecycleCommand::JoinContext` through the
    /// supervisor. Only the `testing`-gated membership tests
    /// call it, so it is gated to keep the bare test target warning-clean.
    #[cfg(feature = "testing")]
    async fn test_dispatch_join_context(
        bi: &crate::runtime::NapiBridgeInstance,
        handle: &scp_core::context::ContextHandle,
        key_package: KeyPackage,
    ) {
        use scp_core::context::actor::commands::{JoinContextPayload, LifecycleCommand};
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = Arc::clone(sup);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = LifecycleCommand::JoinContext {
            payload: Box::new(JoinContextPayload {
                context_id: handle.context_id().to_owned(),
                key_package,
                spending_ucan: None,
                local_pseudonym: None,
            }),
            reply: tx,
        };
        sup.dispatch_lifecycle_command(cmd).await.unwrap();
        rx.await.unwrap().unwrap();
    }

    /// Test helper: create a REAL in-memory identity and register it in the
    /// bridge's identity registry, returning its DID. Mirrors the
    /// `build_scp_with_identity` pattern in `scp.rs` tests — a joiner whose
    /// locally-custodied identity makes the §9.10.4 pseudonym-derivation custody
    /// gate SUCCEED, so a Welcome-join test reaches the register -> spawn seam.
    #[cfg(feature = "testing")]
    async fn register_in_memory_joiner(bi: &crate::runtime::NapiBridgeInstance) -> String {
        use crate::identity::OpaqueInMemoryKeyCustody;
        use scp_identity::DidMethod;
        use scp_platform::testing::{InMemoryKeyCustody, InMemoryPreRotationCustody};

        let custody = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody = Arc::new(InMemoryPreRotationCustody::new());
        let dht = scp_identity::DidDht::with_client(std::sync::Arc::new(
            scp_dht::InMemoryDhtClient::new(),
        ));
        let (identity, document, pre_rotation_handle) = dht
            .create(&*custody, pre_rotation_custody.as_ref())
            .await
            .expect("in-memory identity creation succeeds");
        let did = identity.did.clone();
        crate::runtime::register_identity(
            bi,
            &did,
            crate::runtime::NapiIdentityEntry {
                identity,
                custody,
                document,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );
        did
    }

    // -----------------------------------------------------------------------
    // ADR-039 Enforcement-Stack Layer 2 — message-send persona-source seam.
    //
    // Mirrors the PyO3 reference persona resolver tests
    // (`resolve_message_signer_binds_stamp_and_key_atomically` +
    // `..._fails_closed`) against the NAPI bridge, whose custody sourcing is
    // materially different (context-handle custody for `#active`; SAME
    // identity-registry entry for `#agent`). These exercise the REAL
    // `resolve_napi_message_signer`, which binds the VM stamp and the key handle
    // from ONE persona (fail-closed on `#agent` with no agent key).
    // -----------------------------------------------------------------------

    /// The 32-byte public key `custody` reports for `handle`.
    #[cfg(feature = "testing")]
    async fn persona_public_key(
        custody: &crate::custody::NapiKeyCustody,
        handle: &scp_platform::KeyHandle,
    ) -> [u8; 32] {
        let key = scp_platform::KeyCustody::public_key(custody, handle)
            .await
            .expect("custody reports the public key");
        <[u8; 32]>::try_from(key.as_bytes()).expect("an Ed25519 public key")
    }

    /// Registers a fresh in-memory identity (optionally carrying an `#agent`
    /// signing key) and returns `(did, active_key, agent_key, handle)` with the
    /// two keys' public keys, as custody reports them, for byte-comparison and
    /// a context handle carrying the identity's custody + active key so the
    /// `#active` resolution path works.
    #[cfg(feature = "testing")]
    async fn register_persona_test_identity(
        bi: &Arc<crate::runtime::NapiBridgeInstance>,
        with_agent_key: bool,
    ) -> (String, [u8; 32], Option<[u8; 32]>, super::NapiContextHandle) {
        use crate::identity::OpaqueInMemoryKeyCustody;
        use scp_identity::{DidDht, DidMethod};
        use scp_platform::testing::{InMemoryKeyCustody, InMemoryPreRotationCustody};

        let custody = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody = Arc::new(InMemoryPreRotationCustody::new());
        let dht = DidDht::with_client(Arc::new(scp_dht::InMemoryDhtClient::new()));
        let (identity, document, pre_rotation_handle) = if with_agent_key {
            dht.create_with_agent_key(custody.as_ref(), pre_rotation_custody.as_ref())
                .await
                .expect("agent-keyed in-memory identity creation succeeds")
        } else {
            DidMethod::create(&dht, custody.as_ref(), pre_rotation_custody.as_ref())
                .await
                .expect("in-memory identity creation succeeds")
        };
        let did = identity.did.clone();
        // `KeyHandle` is `Copy` — read the handles before moving `identity`.
        let active_handle = identity.active_signing_key;
        let active_key = persona_public_key(&custody, &active_handle).await;
        let agent_key = match identity.agent_signing_key {
            Some(h) => Some(persona_public_key(&custody, &h).await),
            None => None,
        };
        crate::runtime::register_identity(
            bi,
            &did,
            crate::runtime::NapiIdentityEntry {
                identity,
                custody: Arc::clone(&custody),
                document,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );
        // Balances the decrement `NapiContextHandle`'s `Drop` runs.
        crate::increment_handle_count();
        let handle = super::NapiContextHandle::from_inner(super::NapiContextHandleInner {
            context_id: format!("persona-test-{}", uuid::Uuid::new_v4()),
            state: std::sync::Mutex::new(super::ContextState::Active),
            creator_did: did.clone(),
            mode: "Encrypted".to_owned(),
            ceiling: vec![],
            ceiling_policy: "immutable".to_owned(),
            ttl_seconds: None,
            promotion_policy: None,
            governance: "single_admin".to_owned(),
            economic_policy: None,
            custody: Some(Arc::clone(&custody)),
            signing_key: Some(active_handle),
            core_handle: None,
            subscription_cancel: std::sync::Mutex::new(super::CancellationToken::new()),
            subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bi: Arc::clone(bi),
            instance_id: bi.instance_id(),
        });
        crate::runtime::track_context_handle(&handle.bi, &handle.context_id);
        (did, active_key, agent_key, handle)
    }

    /// `resolve_napi_message_signer` binds the `#agent` VM stamp to the
    /// identity's AGENT key (never the active key), and `#active` to the active
    /// key — atomically. This is the property that makes an `#agent`-stamped-
    /// but-`#active`-signed message unrepresentable at the FFI send boundary.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_message_signer_binds_stamp_and_key_atomically() {
        use scp_core::context::supervisor::MessageSigner;
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let (did, active_key, agent_key, handle) = register_persona_test_identity(&bi, true).await;
        let agent_key = agent_key.expect("agent-keyed identity has an agent key");
        assert_ne!(
            active_key, agent_key,
            "test identity must have distinct active and agent keys"
        );

        // #agent persona → agent key + #agent stamp.
        let signer =
            super::resolve_napi_message_signer(&bi, &handle, &did, scp_did::SigningKeyId::Agent)
                .await
                .unwrap();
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
            super::resolve_napi_message_signer(&bi, &handle, &did, scp_did::SigningKeyId::Active)
                .await
                .unwrap();
        assert_eq!(signer.persona(), scp_did::SigningKeyId::Active);
        assert!(matches!(signer.message_signer(), MessageSigner::Active(_)));
        assert_eq!(signer.message_signer().signer().public_key(), active_key);
    }

    /// Fail-closed: `#agent` requested for an identity with NO agent key returns
    /// a typed error (SCP-IDENT-1023) and NEVER falls back to the active key.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_message_signer_agent_without_agent_key_fails_closed() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let (did, active_key, agent_key, handle) = register_persona_test_identity(&bi, false).await;
        assert!(agent_key.is_none(), "active-only identity has no agent key");

        let err =
            super::resolve_napi_message_signer(&bi, &handle, &did, scp_did::SigningKeyId::Agent)
                .await
                .expect_err("#agent send without an agent key must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains(codes::IDENT_1023),
            "expected fail-closed no-agent-key code SCP-IDENT-1023, got: {msg}"
        );

        // The active path still resolves — the failure is specific to #agent,
        // not a broken identity.
        let signer =
            super::resolve_napi_message_signer(&bi, &handle, &did, scp_did::SigningKeyId::Active)
                .await
                .unwrap();
        assert_eq!(signer.message_signer().signer().public_key(), active_key);
    }

    /// REGRESSION GUARD (fix 3): the `#agent` arm MUST export the agent key
    /// through the sender identity's OWN custody (the identity-registry entry),
    /// NOT the context handle's custody. This test makes those two custodies
    /// DIFFER — the identity is registered with `custody_a` (which holds the
    /// agent key), while the context handle carries a DIFFERENT, empty
    /// `custody_b` that does NOT hold the agent key handle.
    ///
    /// Under the fixed code the export sources custody from the registry entry
    /// (`custody_a`) and returns the correct agent key. Under a revert to
    /// context-handle custody sourcing, the export would run against `custody_b`
    /// — which has no key at the agent handle's index — and return
    /// `PlatformError::KeyNotFound`, so `resolve_napi_message_signer` would fail
    /// and the `.expect()` below would panic. That is exactly the regression this
    /// guards.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agent_persona_uses_identity_custody_not_handle_custody() {
        use crate::identity::OpaqueInMemoryKeyCustody;
        use scp_identity::DidDht;
        use scp_platform::testing::{InMemoryKeyCustody, InMemoryPreRotationCustody};

        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());

        // custody_A: the sender identity's OWN custody — holds the agent key.
        let custody_a = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        let pre_rotation_custody = Arc::new(InMemoryPreRotationCustody::new());
        let dht = DidDht::with_client(Arc::new(scp_dht::InMemoryDhtClient::new()));
        let (identity, document, pre_rotation_handle) = dht
            .create_with_agent_key(custody_a.as_ref(), pre_rotation_custody.as_ref())
            .await
            .expect("agent-keyed in-memory identity creation succeeds");
        let did = identity.did.clone();
        let active_handle = identity.active_signing_key;
        let agent_handle = identity
            .agent_signing_key
            .expect("agent-keyed identity has an agent key handle");
        let agent_key = persona_public_key(&custody_a, &agent_handle).await;
        crate::runtime::register_identity(
            &bi,
            &did,
            crate::runtime::NapiIdentityEntry {
                identity,
                custody: Arc::clone(&custody_a),
                document,
                identity_link_attestations: Vec::new(),
                pre_rotation_handle,
                pre_rotation_custody,
            },
        );

        // custody_B: a DIFFERENT, empty custody on the context handle. It does
        // NOT hold the agent key handle — so a resolver that (wrongly) sourced
        // #agent custody from the handle would fail against it.
        let custody_b = Arc::new(crate::custody::NapiKeyCustody::InMemory(Box::new(
            OpaqueInMemoryKeyCustody(InMemoryKeyCustody::new()),
        )));
        // Balances the decrement `NapiContextHandle`'s `Drop` runs.
        crate::increment_handle_count();
        let handle = super::NapiContextHandle::from_inner(super::NapiContextHandleInner {
            context_id: format!("persona-regress-{}", uuid::Uuid::new_v4()),
            state: std::sync::Mutex::new(super::ContextState::Active),
            creator_did: did.clone(),
            mode: "Encrypted".to_owned(),
            ceiling: vec![],
            ceiling_policy: "immutable".to_owned(),
            ttl_seconds: None,
            promotion_policy: None,
            governance: "single_admin".to_owned(),
            economic_policy: None,
            custody: Some(Arc::clone(&custody_b)),
            signing_key: Some(active_handle),
            core_handle: None,
            subscription_cancel: std::sync::Mutex::new(super::CancellationToken::new()),
            subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bi: Arc::clone(&bi),
            instance_id: bi.instance_id(),
        });
        crate::runtime::track_context_handle(&handle.bi, &handle.context_id);

        let signer =
            super::resolve_napi_message_signer(&bi, &handle, &did, scp_did::SigningKeyId::Agent)
                .await
                .expect(
                    "#agent must resolve via the sender identity's OWN custody (custody_A); a \
                     resolver sourcing custody from the context handle (custody_B) would fail",
                );
        assert_eq!(
            signer.message_signer().signer().public_key(),
            agent_key,
            "#agent MUST sign with the agent key through the sender identity's own custody \
             (custody_A); sourcing from the context handle's custody_B would sign with the wrong \
             key or fail closed"
        );
    }

    /// ADR-049 Phase 2J: `reserve_key_package` enforces local custody of the
    /// owning identity at the bridge (the same trust model as `context_create`).
    /// A non-locally-custodied `owning_did` fails closed at the
    /// `ensure_local_custody` gate with the identity-not-registered error
    /// (`SCP-IDENT-1001`), BEFORE any supervisor/KeyPackage work.
    ///
    /// The end-to-end reserve -> spawn happy path (which needs wired MLS
    /// providers and a real creator-minted Welcome) is covered at the runtime
    /// layer and by the cross-bridge E2E harness.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reserve_key_package_rejects_non_locally_custodied_identity() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let Err(err) =
            super::reserve_key_package_on(&bi, "did:dht:z6MkNoSuchNapiReserve".to_owned()).await
        else {
            panic!("reserve for a non-locally-custodied identity must be rejected");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(codes::IDENT_1001),
            "expected local-custody rejection {}, got: {msg}",
            codes::IDENT_1001
        );
    }

    /// ADR-049 Phase 2J: `context_join_from_welcome` enforces local custody of
    /// the JOINER at the bridge — a non-locally-custodied `owning_did`
    /// hard-fails at the pseudonym-derivation seam (the SAME custody gate
    /// `context_create` uses) BEFORE the single-use `KeyPackage` is consumed.
    ///
    /// Drives the REAL entry point with an unregistered joiner. Because the
    /// joiner's routing pseudonym is DERIVED from its locally-custodied identity
    /// (never caller-supplied), the registry miss surfaces as the canonical
    /// `SCP-IDENT-1054`. The `reservation_id` and `welcome_bytes` are dummies —
    /// derivation runs before either is touched, so this is not false-green: were
    /// the custody gate removed, the call would proceed past derivation and fail
    /// later for an unrelated reason, not with `SCP-IDENT-1054`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_join_from_welcome_rejects_non_locally_custodied_joiner() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        // A valid 65-byte P-256 `enc`, so the failure isolates the custody
        // gate rather than the runtime's enc validation.
        let sealed = super::NapiSealedInvitation {
            context_id: "0".repeat(64),
            creator_did: "did:dht:z6MkSomeNapiCreator".to_owned(),
            enc: scp_crypto::p256::testing::valid_uncompressed_point(1).to_vec(),
            ciphertext: b"not-a-real-bundle".to_vec(),
        };
        let Err(err) = super::context_join_from_welcome_on(
            &bi,
            "did:dht:z6MkNoSuchNapiJoinFromWelcome".to_owned(),
            sealed,
            "not-a-real-reservation".to_owned(),
        )
        .await
        else {
            panic!("join-from-Welcome for a non-locally-custodied joiner must be rejected");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(codes::IDENT_1054),
            "expected joiner local-custody hard-fail {}, got: {msg}",
            codes::IDENT_1054
        );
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
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_join_from_welcome_rejects_a_malformed_enc() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let joiner_did = register_in_memory_joiner(&bi).await;
        let ctx_id = "c".repeat(64);

        for (name, enc) in scp_crypto::p256::testing::invalid_point_encodings(2) {
            let sealed = super::NapiSealedInvitation {
                context_id: ctx_id.clone(),
                creator_did: "did:dht:z6MkNapiEncLenCreator".to_owned(),
                enc,
                ciphertext: b"bogus-ciphertext".to_vec(),
            };
            let Err(err) = super::context_join_from_welcome_on(
                &bi,
                joiner_did.clone(),
                sealed,
                "bogus-reservation-id".to_owned(),
            )
            .await
            else {
                panic!("{name}: a malformed HPKE enc must be rejected");
            };
            let msg = err.to_string();
            assert!(
                msg.contains(codes::VALID_7005),
                "{name}: expected the runtime's enc rejection as SCP-VALID-7005, got: {msg}"
            );
            assert!(
                crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_err(),
                "{name}: FFI (UCAN) state must NOT survive a failed join"
            );
        }
    }

    /// ADR-049 Phase 2J (orphaned-success fix): `context_join_from_welcome`
    /// registers the bridge-side FFI state as a REVERSIBLE precheck BEFORE the
    /// irreversible runtime join, and ROLLS IT BACK when the runtime join fails —
    /// so a failed join leaves NO FFI state and NO known-context discovery entry.
    ///
    /// Drives the REAL entry point with a locally-custodied joiner, so the
    /// custody / pseudonym-derivation gate SUCCEEDS and control reaches the
    /// register -> spawn seam, but with a bogus reservation + Welcome so
    /// `spawn_actor_from_welcome` fails at the runtime layer (the joiner reserved
    /// nothing). The assertion is on the observable post-condition: after the
    /// error, BOTH the UCAN-state registry and the known-contexts registry are
    /// empty for the context. The explicit "no `SCP-IDENT-1054`" check pins that
    /// the register -> spawn seam was actually exercised (not short-circuited at
    /// the upstream custody gate).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_from_welcome_rolls_back_ffi_state_when_runtime_join_fails() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let joiner_did = register_in_memory_joiner(&bi).await;
        let ctx_id = "a".repeat(64);
        // A close released this id before the join, and a handle from before
        // the close is still alive, so the release mark must survive the
        // failed join.
        let _closed_handle = active_handle_for(&bi, &ctx_id, "did:dht:z6MkNapiRollbackCreator");
        crate::runtime::release_context(&bi, &ctx_id);

        // A valid 65-byte P-256 `enc`, so the failure is the runtime join
        // itself (bogus reservation + ciphertext) — exactly the register ->
        // spawn seam the rollback guards.
        let sealed = super::NapiSealedInvitation {
            context_id: ctx_id.clone(),
            creator_did: "did:dht:z6MkNapiRollbackCreator".to_owned(),
            enc: scp_crypto::p256::testing::valid_uncompressed_point(3).to_vec(),
            ciphertext: b"bogus-bundle-ciphertext".to_vec(),
        };
        let Err(err) = super::context_join_from_welcome_on(
            &bi,
            joiner_did,
            sealed,
            "bogus-reservation-id".to_owned(),
        )
        .await
        else {
            panic!("join with a bogus sealed bundle must fail at the runtime layer");
        };
        let msg = err.to_string();
        assert!(
            !msg.contains(codes::IDENT_1054),
            "custody must have SUCCEEDED so the register -> spawn seam is exercised; \
             got a derivation error instead: {msg}"
        );

        // Post-condition: the reversible FFI state was rolled back — no orphaned
        // UCAN state, and no known-context discovery entry.
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_err(),
            "FFI (UCAN) state must NOT survive a failed join"
        );
        assert!(
            !bi.core.has_known_context(&ctx_id),
            "no known-context discovery entry may leak after a failed join"
        );
        assert!(
            crate::runtime::has_release_mark(&bi, &ctx_id),
            "a failed join must not clear the release mark a close left"
        );
    }

    /// A close's release against an `Active` context clears its own mark and
    /// removes nothing, so the context keeps the revocations it recorded.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_release_clears_its_mark_when_the_supervisor_reports_active() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let active = format!("napi-release-active-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiReleaseActiveCreator";
        crate::runtime::create_supervisor_context_for_test(&bi, &active, creator)
            .await
            .expect("the supervisor creates the context");
        crate::runtime::register_test_context(&bi, &active);
        crate::runtime::with_context(&bi, &active, |rt| {
            rt.core
                .revocation_list
                .revoke("revoked-before-release".to_owned());
            Ok(())
        })
        .expect("the Active context must have UCAN state");

        assert!(
            !crate::runtime::release_context_unless_readmitted(&bi, &active, || {}).await,
            "a release on an Active context must report the readmit"
        );
        assert!(!crate::runtime::has_release_mark(&bi, &active));
        assert!(
            crate::runtime::with_context(&bi, &active, |rt| {
                Ok(rt.core.revocation_list.is_revoked("revoked-before-release"))
            })
            .expect("the release must leave the Active context's UCAN state in place"),
            "a revocation the Active context recorded must survive the release"
        );

        let absent = format!("napi-release-absent-{}", uuid::Uuid::new_v4());
        let _absent_handle = active_handle_for(&bi, &absent, creator);
        assert!(crate::runtime::release_context_unless_readmitted(&bi, &absent, || {}).await);
        assert!(
            crate::runtime::has_release_mark(&bi, &absent),
            "a release on an id no actor serves must keep the mark"
        );
    }

    /// A committed Welcome join whose bridge state a racing close removed
    /// tears the join down and re-marks the id, even though the join's readmit
    /// had cleared the close's mark, so `ensure_registered` builds no state
    /// for an id no actor serves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_vanished_join_teardown_re_marks_the_id_its_readmit_cleared() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-vanished-join-{}", uuid::Uuid::new_v4());
        // A handle from before the close, so the mark has a handle to refuse.
        let handle = active_handle_for(&bi, &ctx_id, "did:key:z6MkNapiVanishedJoinCreator");
        crate::runtime::release_context(&bi, &ctx_id);
        crate::runtime::readmit_context(&bi, &ctx_id);

        let sup =
            Arc::clone(crate::runtime::supervisor(&bi).expect("the supervisor is initialized"));
        let err = super::tear_down_vanished_join(&bi, &sup, &ctx_id).await;
        assert!(
            matches!(err, crate::error::ScpNapiError::Context { ref code, .. } if code == codes::CTX_2040),
            "the teardown must surface CTX_2040, got {err:?}"
        );
        assert!(
            crate::runtime::has_release_mark(&bi, &ctx_id),
            "the teardown must re-mark the id the join's readmit cleared"
        );
        assert!(
            crate::runtime::ensure_registered(&bi, &handle).is_err(),
            "no UCAN state may be rebuilt for a torn-down join"
        );
    }

    /// A readmit that clears the release mark before the close's removal takes
    /// the release-mark lock leaves the readmitted context's state and
    /// known-context entry in place, runs no teardown, and the removal returns
    /// `false`; while the mark stands, the removal takes both, runs the
    /// teardown, and returns `true`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_removal_skips_state_a_readmit_already_claimed() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("napi-release-race-{}", uuid::Uuid::new_v4());
        crate::runtime::register_test_context(&bi, &ctx_id);
        crate::runtime::with_context(&bi, &ctx_id, |rt| {
            rt.core
                .revocation_list
                .revoke("revoked-after-readmit".to_owned());
            Ok(())
        })
        .expect("the registered context must have UCAN state");
        bi.core.register_known_context(
            &ctx_id,
            scp_ffi_common::bridge_instance::KnownContext {
                routing_id: [7; 32],
                relay_url: None,
                member_did: "did:key:z6MkNapiReleaseRace".to_owned(),
                last_seen: 0,
            },
        );

        let ticket = crate::runtime::mark_released(&bi, &ctx_id);
        crate::runtime::readmit_context(&bi, &ctx_id);
        let mut torn_down = false;
        assert!(
            !crate::runtime::remove_context_while_released(&bi, ticket, || torn_down = true),
            "a removal a readmit pre-empted must report that it removed nothing"
        );
        assert!(
            !torn_down,
            "a removal a readmit pre-empted must run no teardown"
        );
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |rt| {
                Ok(rt.core.revocation_list.is_revoked("revoked-after-readmit"))
            })
            .expect("a readmitted context's UCAN state must survive the removal"),
            "the readmitted context's revocation must survive the removal"
        );
        assert!(
            bi.core.has_known_context(&ctx_id),
            "a removal a readmit pre-empted must keep the known-context entry"
        );

        let ticket = crate::runtime::mark_released(&bi, &ctx_id);
        assert!(
            crate::runtime::remove_context_while_released(&bi, ticket, || torn_down = true),
            "a removal while the mark stands must report that it removed"
        );
        assert!(
            torn_down,
            "a removal while the mark stands must run the teardown"
        );
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_err(),
            "the removal must take the state while the mark stands"
        );
        assert!(
            !bi.core.has_known_context(&ctx_id),
            "the removal must take the known-context entry while the mark stands"
        );
    }

    /// A close whose mark a readmit cleared and a later release re-set holds
    /// a ticket for a mark generation that no longer stands, so its removal
    /// removes nothing and runs no teardown: a close tears down only under the
    /// mark it set or joined.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_close_skips_a_mark_set_after_a_readmit() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("napi-stale-close-{}", uuid::Uuid::new_v4());
        let _handle = active_handle_for(&bi, &ctx_id, "did:key:z6MkNapiStaleClose");
        crate::runtime::register_test_context(&bi, &ctx_id);

        let stale = crate::runtime::mark_released(&bi, &ctx_id);
        crate::runtime::readmit_context(&bi, &ctx_id);
        let _later = crate::runtime::mark_released(&bi, &ctx_id);
        let mut torn_down = false;
        assert!(
            !crate::runtime::remove_context_while_released(&bi, stale, || torn_down = true),
            "a close whose mark generation was cleared must remove nothing"
        );
        assert!(!torn_down, "a stale close must run no teardown");
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_ok(),
            "a stale close must leave the context's state in place"
        );
        assert!(crate::runtime::has_release_mark(&bi, &ctx_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_mark_lasts_until_the_last_handle_for_the_id_drops() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("napi-release-prune-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiReleasePrune";
        let first = active_handle_for(&bi, &ctx_id, creator);
        let second = active_handle_for(&bi, &ctx_id, creator);
        crate::runtime::register_test_context(&bi, &ctx_id);
        crate::runtime::release_context(&bi, &ctx_id);
        assert!(
            crate::runtime::has_release_mark(&bi, &ctx_id),
            "a live handle must keep the mark"
        );

        drop(first);
        assert!(
            crate::runtime::ensure_registered(&bi, &second).is_err(),
            "the mark must refuse a rebuild while the second handle lives"
        );

        drop(second);
        assert!(
            !crate::runtime::has_release_mark(&bi, &ctx_id),
            "the last handle's drop must drop the mark"
        );
        assert!(!bi.context_handles.contains_key(&ctx_id));

        let unheld = format!("napi-release-unheld-{}", uuid::Uuid::new_v4());
        crate::runtime::release_context(&bi, &unheld);
        assert!(
            !crate::runtime::has_release_mark(&bi, &unheld),
            "a release with no live handle must leave no mark"
        );

        let unsettled = format!("napi-release-unsettled-{}", uuid::Uuid::new_v4());
        let ticket = crate::runtime::mark_released(&bi, &unsettled);
        crate::runtime::release_context(&bi, &unsettled);
        assert!(
            crate::runtime::has_release_mark(&bi, &unsettled),
            "an unsettled close must keep the mark with no live handle"
        );
        assert!(crate::runtime::remove_context_while_released(
            &bi,
            ticket,
            || {}
        ));
        crate::runtime::release_context(&bi, &unsettled);
        assert!(
            !crate::runtime::has_release_mark(&bi, &unsettled),
            "a mark with no live handle and no unsettled close must not stay"
        );

        let closed = format!("napi-release-closed-{}", uuid::Uuid::new_v4());
        assert!(crate::runtime::release_context_unless_readmitted(&bi, &closed, || {}).await);
        assert!(
            !crate::runtime::has_release_mark(&bi, &closed),
            "a settled close with no live handle must leave no mark"
        );
    }

    /// A join whose custody no longer holds the identity's wrapping key fails
    /// at the runtime's custody check of that key (spec 09 §9.16.2 Open step
    /// 2) with a typed custody failure, which the bridge reports as
    /// `SCP-CRYPTO-4006` through `typed_supervisor_failure`, and still rolls
    /// its reversible state back.
    ///
    /// The reservation is real, so the join reaches the custody call; the
    /// wrapping key is destroyed after the reservation loaded it.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_from_welcome_with_a_destroyed_wrapping_key_is_crypto_4006() {
        use scp_platform::traits::KeyCustody as _;
        // `identity_create` installs the resolver the reservation's
        // attestation signer reads, as production does.
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let joiner_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create succeeds")
            .inner
            .did
            .clone();
        let reservation = super::reserve_key_package_on(&bi, joiner_did.clone())
            .await
            .expect("the joiner reserves a KeyPackage")
            .reservation_id;
        let custody =
            crate::runtime::with_identity(&bi, &joiner_did, |entry| Ok(entry.custody.clone()))
                .expect("the joiner is registered");
        let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
        let handle = sup
            .testing_wrapping_key_handle(&DID(joiner_did.clone()))
            .await
            .expect("the reservation loaded the wrapping key");
        custody
            .destroy_key(&handle)
            .await
            .expect("destroy_key should succeed");

        let ctx_id = "b".repeat(64);
        let sealed = super::NapiSealedInvitation {
            context_id: ctx_id.clone(),
            creator_did: "did:dht:z6MkNapiDestroyedWrappingCreator".to_owned(),
            enc: scp_crypto::p256::testing::valid_uncompressed_point(5).to_vec(),
            ciphertext: b"bogus-bundle-ciphertext".to_vec(),
        };
        let Err(err) =
            super::context_join_from_welcome_on(&bi, joiner_did, sealed, reservation).await
        else {
            panic!("a join under a destroyed wrapping key must fail");
        };
        assert!(
            err.reason.contains(codes::CRYPTO_4006),
            "expected CRYPTO_4006 for a destroyed wrapping key, got: {}",
            err.reason
        );
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_err(),
            "FFI (UCAN) state must NOT survive a failed join"
        );
    }

    /// The `KeyPackage` a plain join mints verifies as an adder verifies it
    /// (§9.7.1): its `0xFF03` attestation verifies against the identity's
    /// resolved `#active` key, and its `0xFF01` is the identity's custody
    /// wrapping key.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_join_key_package_carries_a_verifying_attestation() {
        // `identity_create` publishes the DID document and installs the
        // resolver the supervisor's key resolver reads, as production does.
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create succeeds")
            .inner
            .did
            .clone();
        // A plain join refuses until an earlier operation attached the
        // supervisor, so attach it as that operation would.
        crate::runtime::init_supervisor(&bi, &did);
        let kp = super::mint_self_join_key_package(&bi, &did)
            .await
            .expect("the self-join mint succeeds");
        let sup = Arc::clone(crate::runtime::supervisor(&bi).unwrap());
        let owner = DID(did);
        let wrap = sup
            .verify_key_package_attestation(&owner, &kp)
            .await
            .expect("the attestation verifies against the identity's #active key");
        assert_eq!(
            *wrap.as_bytes(),
            sup.wrapping_public_key(&owner)
                .await
                .expect("the identity has a custody wrapping key"),
            "0xFF01 is the identity's custody wrapping key"
        );
    }

    /// A self-join mint whose registered `#active` handle holds a key other
    /// than the one the identity's DID document resolves as `#active` mints
    /// nothing and fails with `SCP-CRYPTO-4066` (§9.7.1).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_join_mint_refuses_a_handle_that_is_not_the_resolved_active_key() {
        use scp_platform::KeyCustody as _;
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create succeeds")
            .inner
            .did
            .clone();
        crate::runtime::init_supervisor(&bi, &did);
        let custody =
            crate::runtime::with_identity(&bi, &did, |e| Ok(Arc::clone(&e.custody))).unwrap();
        let other = custody
            .generate_keypair(scp_platform::KeyType::Ed25519)
            .await
            .expect("custody generates a second Ed25519 key");
        crate::runtime::with_identity_mut(&bi, &did, |e| {
            e.identity.active_signing_key = other;
            Ok(())
        })
        .unwrap();

        let err = super::mint_self_join_key_package(&bi, &did)
            .await
            .expect_err("a handle that is not the resolved #active mints nothing");
        assert!(
            err.reason
                .starts_with(&format!("[{}] ", codes::CRYPTO_4066)),
            "{}",
            err.reason
        );
    }

    /// A self-join mint for an identity whose DID document does not resolve
    /// mints nothing and fails with `SCP-CRYPTO-4065` (§9.7.1). The identity's
    /// custody and keys are real; only the DID it is registered under has no
    /// published document.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_join_mint_fails_closed_when_the_owner_does_not_resolve() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create succeeds")
            .inner
            .did
            .clone();
        crate::runtime::init_supervisor(&bi, &did);
        let unpublished = "did:dht:z6MkSelfJoinOwnerNeverPublished";
        let (_, entry) = crate::runtime::identity_registry(&bi)
            .remove(&did)
            .expect("the identity is registered");
        crate::runtime::register_identity(&bi, unpublished, entry);

        let err = super::mint_self_join_key_package(&bi, unpublished)
            .await
            .expect_err("an owner that does not resolve mints nothing");
        assert!(
            err.reason
                .starts_with(&format!("[{}] ", codes::CRYPTO_4065)),
            "{}",
            err.reason
        );
    }

    /// ADR-049 Phase 2J (orphaned-success fix): a pre-existing (`Occupied`)
    /// FFI-state entry fails `context_join_from_welcome` at the
    /// `register_ffi_state` precheck — which runs BEFORE `spawn_actor_from_welcome`
    /// consumes the single-use `KeyPackage` — and does NOT roll back the
    /// pre-existing entry (the bridge must never delete state it did not create).
    ///
    /// Drives the REAL entry with a locally-custodied joiner (custody gate
    /// passes) against a context whose FFI state is already registered. The
    /// register-first ordering surfaces the collision as an `already registered`
    /// error at the precheck; the pre-existing entry SURVIVES the failed join.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn join_from_welcome_occupied_ffi_state_fails_before_keypackage_consumption() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let joiner_did = register_in_memory_joiner(&bi).await;
        let ctx_id = "b".repeat(64);

        // Pre-occupy the FFI-state slot for this context id.
        crate::runtime::register_test_context(&bi, &ctx_id);

        // A valid 65-byte P-256 `enc`, so the only defect is the occupied
        // slot, checked by the `register_ffi_state` precheck BEFORE the
        // KeyPackage consume.
        let sealed = super::NapiSealedInvitation {
            context_id: ctx_id.clone(),
            creator_did: "did:dht:z6MkNapiOccupiedCreator".to_owned(),
            enc: scp_crypto::p256::testing::valid_uncompressed_point(4).to_vec(),
            ciphertext: b"bogus-bundle-ciphertext".to_vec(),
        };
        let Err(err) = super::context_join_from_welcome_on(
            &bi,
            joiner_did,
            sealed,
            "bogus-reservation-id".to_owned(),
        )
        .await
        else {
            panic!("join into an already-registered context must be rejected");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("already registered"),
            "expected an Occupied-precheck rejection before KeyPackage consumption, got: {msg}"
        );

        // The PRE-EXISTING entry must SURVIVE — the failing join must not roll
        // back state it did not create.
        assert!(
            crate::runtime::with_context(&bi, &ctx_id, |_| Ok(())).is_ok(),
            "the pre-existing FFI state must be preserved on an Occupied-precheck failure"
        );
    }

    /// A `KeyPackage` the inviter rejects (§9.7.1) reports `SCP-CRYPTO-4067`,
    /// the code every bridge reports for `ContextError::InvalidKeyPackage`,
    /// not the call's `SCP-CTX-2013` fallback. The context is live and
    /// single-admin, so the `KeyPackage` check is the first step that fails.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invite_member_rejects_an_invalid_key_package_with_its_code() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let creator = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let params_json = serde_json::json!({
            "mode": "encrypted",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "member:invite"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &creator, params_json)
            .await
            .expect("context_create should succeed");

        let Err(err) = super::invite_member_on(
            &bi,
            handle.context_id.clone(),
            creator.inner.did.clone(),
            "did:dht:z6MkNapiInviteeBadKeyPackage".to_owned(),
            b"bogus-key-package".to_vec(),
        )
        .await
        else {
            panic!("an invalid KeyPackage must be rejected");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(codes::CRYPTO_4067) && !msg.contains(codes::CTX_2013),
            "expected {}, got: {msg}",
            codes::CRYPTO_4067
        );
    }

    /// ADR-049 Phase 2J / FFI-02 Option A (invite export wiring): the new
    /// `invite_member` bridge export is wired end-to-end — DID validation ->
    /// supervisor resolution -> inviter signing-key resolution/export -> live-
    /// context lookup -> typed error mapping — and rejects the two reachable
    /// failure modes on the pre-add path.
    ///
    /// NOTE ON SCOPE: the sealed happy-path (the full creator-seal ->
    /// joiner-open round-trip) is not re-asserted in THIS Rust unit test by
    /// reference-bridge convention — the runtime already proves it in
    /// `spawn_from_welcome_tests`, and the napi surface is exercised end-to-end
    /// at the real-`.node` TypeScript SDK layer (peer of the Python `pytest`
    /// round-trip). The §5.13.3 `0xFF02` KeyPackage-capabilities path is green
    /// (9fe3b4c9b), so nothing blocks that coverage. This test pins what IS
    /// reachable through the pre-add bridge seams so the export is not merely
    /// compiled-but-dead.
    ///
    /// Not false-green: assertion (a) uses a REAL custodied inviter (+ an attached
    /// supervisor) so signing-key resolution/export SUCCEEDS and the error is the
    /// live-context lookup ("no live context"); assertion (b) uses a non-custodied
    /// inviter so it fails EARLIER at signing-key resolution ("not found in
    /// registry", `SCP-IDENT-1001`) — the two distinct messages prove both seams
    /// are exercised, not short-circuited.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invite_member_rejects_unknown_context_and_non_custodied_inviter() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        // A custodied inviter + an attached supervisor so signing-key resolution
        // and export can succeed and control reaches the runtime live-context
        // lookup. `init_supervisor` is idempotent (OnceLock, first-call-wins).
        let inviter_did = register_in_memory_joiner(&bi).await;
        crate::runtime::init_supervisor(&bi, &inviter_did);

        // (a) A custodied inviter into a NON-EXISTENT context: signing-key
        // resolution/export succeeds, then the runtime live-context lookup fails.
        let err_unknown = {
            let Err(err) = super::invite_member_on(
                &bi,
                "d".repeat(64),
                inviter_did.clone(),
                "did:dht:z6MkNapiInviteeUnknownCtx".to_owned(),
                b"bogus-key-package".to_vec(),
            )
            .await
            else {
                panic!("inviting into an unknown context must be rejected");
            };
            err.to_string()
        };
        assert!(
            err_unknown.contains("no live context"),
            "expected a live-context lookup rejection (signing-key resolved first), got: {err_unknown}"
        );

        // (b) A NON-custodied inviter: fails earlier, at signing-key resolution,
        // before any context lookup.
        let Err(err_uncustodied) = super::invite_member_on(
            &bi,
            "e".repeat(64),
            "did:dht:z6MkNoSuchNapiInviterIdentity".to_owned(),
            "did:dht:z6MkNapiInviteeUncustodied".to_owned(),
            b"bogus-key-package".to_vec(),
        )
        .await
        else {
            panic!("a non-locally-custodied inviter must be rejected");
        };
        let msg_uncustodied = err_uncustodied.to_string();
        assert!(
            msg_uncustodied.contains(codes::IDENT_1001),
            "expected an inviter signing-key resolution failure {}, got: {msg_uncustodied}",
            codes::IDENT_1001
        );
    }

    /// Test helper: dispatch `QueriesCommand::MemberCount` through the
    /// supervisor. Only the `testing`-gated membership test
    /// calls it, so it is gated to keep the bare test target warning-clean.
    #[cfg(feature = "testing")]
    async fn test_dispatch_member_count(
        bi: &crate::runtime::NapiBridgeInstance,
        ctx_id: &str,
    ) -> usize {
        use scp_core::context::actor::commands::QueriesCommand;
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = Arc::clone(sup);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = QueriesCommand::MemberCount {
            context_id: ctx_id.to_owned(),
            reply: tx,
        };
        sup.dispatch_query(cmd).await.unwrap();
        rx.await.unwrap().unwrap().unwrap_or(0)
    }

    /// Test helper: dispatch `GovernanceCommand::ExecuteGovernanceAction` BY ID
    /// through the supervisor and return the handler `Result`.
    ///
    /// The payload carries only the proposal id — never a caller-supplied
    /// proposal/action/status/executor DID (the executor is resolved from the
    /// tracked proposal's proposer). The runtime resolves the authoritative
    /// proposal from the context actor's own quorum-validated engine; a caller
    /// cannot fabricate an `Approved`
    /// proposal or substitute an action. Used by the direct-execute
    /// trust-boundary tests.
    #[cfg(feature = "testing")]
    async fn test_dispatch_execute_by_id(
        bi: &crate::runtime::NapiBridgeInstance,
        ctx_id: &str,
        proposal_id: [u8; 32],
    ) -> Result<scp_core::context::state::GovernanceActionResult, scp_core::context::ContextError>
    {
        use scp_core::context::actor::commands::{
            ExecuteGovernanceActionPayload, GovernanceCommand,
        };
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = Arc::clone(sup);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = GovernanceCommand::ExecuteGovernanceAction {
            payload: Box::new(ExecuteGovernanceActionPayload {
                context_id: ctx_id.to_owned(),
                proposal_id,
            }),
            reply: tx,
        };
        sup.dispatch_governance_command(cmd).await.unwrap();
        rx.await.unwrap()
    }

    /// Test helper: dispatch `QueriesCommand::ContextParams` through the
    /// supervisor.
    #[cfg(feature = "testing")]
    async fn test_dispatch_context_params(
        bi: &crate::runtime::NapiBridgeInstance,
        ctx_id: &str,
    ) -> ContextParams {
        use scp_core::context::actor::commands::QueriesCommand;
        let sup = crate::runtime::supervisor(bi).unwrap();
        let sup = Arc::clone(sup);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let cmd = QueriesCommand::ContextParams {
            context_id: ctx_id.to_owned(),
            reply: tx,
        };
        sup.dispatch_query(cmd).await.unwrap();
        rx.await
            .unwrap()
            .unwrap()
            .expect("stored params should be retrievable")
    }

    /// Verifies that member count queries return the live member
    /// count — not a hardcoded value.  After creation the count is 1 (the
    /// creator); after a join it becomes 2.
    ///
    /// Gated on `testing`: this test wires the supervisor with a
    /// `did:test:` MLS identity (`init_supervisor_for_test_on`) and `did:key:`
    /// member DIDs, which `NodeMlsFactory::validate_creator_identity` only
    /// accepts under `scp-runtime`'s `testing` feature (pulled in transitively
    /// via `testing` → `dep:scp-testing` → `scp-core/testing`).
    /// It is NOT part of the feature-free export surface; the production/bare
    /// test target must not run it.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn member_count_reflects_actual_membership() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("test-member-count-{}", uuid::Uuid::new_v4());
        let creator = DID("did:key:z6MkCreator".to_owned());

        let params = ContextParams {
            ceiling: vec![Capability::new("role:assign").expect("known capability")],
            ..ContextParams::for_test_by(&creator)
        };

        let handle = test_dispatch_create_context(&bi, &ctx_id, params, creator).await;

        let count = test_dispatch_member_count(&bi, &ctx_id).await;
        assert_eq!(
            count, 1,
            "newly created context should have exactly 1 member"
        );

        let kp = KeyPackage::mock(DID("did:key:z6MkJoiner".to_owned()));
        test_dispatch_join_context(&bi, &handle, kp).await;

        let count = test_dispatch_member_count(&bi, &ctx_id).await;
        assert_eq!(count, 2, "after join, context should have 2 members");
    }

    /// The manager-path `event_log_query` projection runs through the shared
    /// `scp_event_log::payload::project_payload` decoder. A non-target event
    /// (the auto-emitted `ContextCreated` leaf) must omit the `target_did` key.
    /// The `Some(target_did)` projection is byte-identical to the PyO3/UniFFI
    /// manager paths (all three call the same decoder) and is asserted with a
    /// real `GovernanceActionExecuted` leaf in those bridges' tests and the
    /// shared decoder unit tests in `scp-event-log`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn event_log_query_manager_path_omits_target_did_for_non_target_event() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-elog-projection-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiProjection";
        let params = ContextParams {
            ceiling: vec![Capability::new("role:assign").expect("known capability")],
            ..ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        test_dispatch_create_context(&bi, &ctx_id, params, DID(creator.to_owned())).await;
        crate::runtime::register_test_context(&bi, &ctx_id);

        let handle =
            super::NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator.to_owned());
        let events = crate::event_log::event_log_query_on(&bi, &handle, None)
            .expect("manager-path query succeeds");
        assert!(
            !events.is_empty(),
            "a created context emits at least one manager-path event"
        );

        // The manager-path payload_json is a JSON object string; the projection
        // ran and correctly omitted target_did for the non-target ContextCreated
        // leaf.
        let payload_json: serde_json::Value = serde_json::from_str(&events[0].payload_json)
            .expect("manager-path payload_json is a JSON object");
        assert!(
            payload_json.get("target_did").is_none(),
            "a non-target event must omit target_did, got: {payload_json}"
        );

        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// The manager-path `event_log_query` projection must surface a
    /// `RoleAssigned` leaf's `subject_did` (the affected member, NOT the
    /// governance actor) via the shared `scp_event_log::payload::project_payload`
    /// decoder, byte-identical to the PyO3/UniFFI manager paths.
    ///
    /// Mechanism: the manager path reads `Supervisor::event_log_entries`. To
    /// seed a `RoleAssigned` leaf into that exact store without driving a full
    /// governance `ChangeRole` round-trip (whose key resolver rejects unpublished
    /// in-memory test identities), this appends the typed leaf through the
    /// `testing`-gated `Supervisor::test_append_event_log`, which delegates to
    /// the supervisor-owned event-log provider's `append_event` — the same
    /// provider `event_log_entries` reads. No production wiring is touched.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn event_log_query_manager_path_projects_role_assigned_subject_did() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-elog-subject-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiSubjectActor";
        let subject_did = "did:key:z6MkNapiSubjectMember";
        let params = ContextParams {
            ceiling: vec![Capability::new("role:assign").expect("known capability")],
            ..ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        test_dispatch_create_context(&bi, &ctx_id, params, DID(creator.to_owned())).await;
        crate::runtime::register_test_context(&bi, &ctx_id);

        // Seed a RoleAssigned leaf carrying the affected member's subject_did
        // into the supervisor-owned event log (the manager-path source).
        let ctx_id_bytes = scp_core::context::state::context_id_to_bytes(&ctx_id);
        let payload =
            scp_event_log::payload::encode_payload(&scp_event_log::payload::RoleAssignedPayload {
                subject_did: subject_did.to_owned(),
                role: "moderator".to_owned(),
            })
            .expect("role payload encodes");
        crate::runtime::supervisor(&bi)
            .expect("supervisor wired")
            .test_append_event_log(
                &ctx_id_bytes,
                scp_event_log::EventType::RoleAssigned,
                creator,
                payload,
                1_700_000_000,
            )
            .await
            .expect("append RoleAssigned leaf to supervisor event log");

        let handle =
            super::NapiContextHandle::test_active_on(&bi, ctx_id.clone(), creator.to_owned());
        let filter = serde_json::json!({ "event_type": "RoleAssigned" }).to_string();
        let events = crate::event_log::event_log_query_on(&bi, &handle, Some(filter))
            .expect("manager-path query succeeds");
        assert_eq!(
            events.len(),
            1,
            "exactly one RoleAssigned leaf was appended, got {} events",
            events.len()
        );

        let payload_json: serde_json::Value = serde_json::from_str(&events[0].payload_json)
            .expect("manager-path payload_json is a JSON object");
        assert_eq!(
            payload_json["subject_did"].as_str(),
            Some(subject_did),
            "RoleAssigned leaf projects its subject_did, got: {payload_json}"
        );
        // A subject-bearing leaf must NOT surface a target_did key.
        assert!(
            payload_json.get("target_did").is_none(),
            "RoleAssigned leaf carries a subject, not a target, got: {payload_json}"
        );

        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// Verifies roundtrip set / get for economic policy on `NapiContextHandle`.
    #[test]
    fn set_get_economic_policy_roundtrip() {
        use super::*;
        use std::sync::Mutex;

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let instance_id = bi.instance_id();

        // Balances the decrement `NapiContextHandle`'s `Drop` runs.
        crate::increment_handle_count();
        let mut handle = NapiContextHandle::from_inner(NapiContextHandleInner {
            context_id: "test-ctx-econ".to_owned(),
            state: Mutex::new(ContextState::Active),
            creator_did: "did:key:z6MkTest".to_owned(),
            mode: "Encrypted".to_owned(),
            ceiling: vec![],
            ceiling_policy: "immutable".to_owned(),
            ttl_seconds: None,
            promotion_policy: None,
            governance: "single_admin".to_owned(),
            economic_policy: None,
            custody: None,
            signing_key: None,
            core_handle: None,
            subscription_cancel: std::sync::Mutex::new(CancellationToken::new()),
            subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bi: std::sync::Arc::clone(&bi),
            instance_id,
        });
        crate::runtime::track_context_handle(&handle.bi, &handle.context_id);

        // Initially None.
        assert!(
            context_get_economic_policy_on(&bi, &handle)
                .expect("handle matches bi")
                .is_none()
        );

        // Direct set always rejects — must use governance (#728).
        let json = r#"{"locked":false,"cost_schedule":{"currency":"USD","per_message":null,"per_outlet_call":"100","per_join":null,"per_period":null,"per_byte_stored":null},"payment_adapters":[],"pricing_formula":null,"payee":"did:dht:z6MkTest"}"#;
        let result = context_set_economic_policy_on(&bi, &mut handle, json.to_owned());
        let message = result
            .expect_err("direct set must be rejected — use governance")
            .to_string();
        assert!(
            message.contains(codes::CTX_2013) && message.contains("must go through governance"),
            "{message}"
        );
        // Policy should remain unchanged.
        assert!(
            context_get_economic_policy_on(&bi, &handle)
                .expect("handle matches bi")
                .is_none()
        );
    }

    // -----------------------------------------------------------------------
    // Direct-execute trust boundary (governance quorum-bypass fix)
    //
    // `GovernanceCommand::ExecuteGovernanceAction` carries ONLY a proposal id
    // (never a caller-supplied proposal/action/status/executor). The runtime
    // resolves the authoritative proposal from the context actor's OWN
    // quorum-validated governance engine and stamps the tracked proposer as the
    // executor; a caller cannot fabricate an `Approved` proposal or
    // substitute an action. The previous NAPI implementation minted a fresh
    // random id and a fully `Approved` proposal from a caller-supplied action
    // — these tests guard the closed boundary.
    //
    // Action substitution is now structurally impossible: the bridge surface
    // and the command payload have no action/proposal field to populate.
    // -----------------------------------------------------------------------

    /// Executing an unknown/fabricated proposal id is rejected (the engine
    /// never tracked it) — the forgery path.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_execute_rejects_untracked_proposal_id() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-exec-forgery-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiForgery1";
        let params = ContextParams {
            ceiling: vec![Capability::new("role:assign").expect("known capability")],
            ..ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        test_dispatch_create_context(&bi, &ctx_id, params, DID(creator.to_owned())).await;
        crate::runtime::register_test_context(&bi, &ctx_id);

        let fabricated = [0xABu8; 32];
        let result = test_dispatch_execute_by_id(&bi, &ctx_id, fabricated).await;
        let err = result.expect_err("executing an untracked proposal id must be rejected");
        assert!(
            matches!(err, scp_core::context::ContextError::PermissionDenied(_)),
            "untracked proposal must be PermissionDenied, got: {err:?}"
        );
        assert!(
            format!("{err}").contains("not tracked"),
            "rejection should name the untracked proposal"
        );
        crate::runtime::remove_context(&bi, &ctx_id);
    }

    /// Builds a handle whose cached string reads `"active"` for a context this
    /// bridge registered, so a test can exercise the gap between that string
    /// and whatever the supervisor reports.
    ///
    /// Builds through `test_active_on`, which increments the process-global
    /// handle count that `NapiContextHandle`'s `Drop` decrements, so the
    /// fixture leaves the count balanced.
    fn active_handle_for(
        bi: &Arc<crate::runtime::NapiBridgeInstance>,
        context_id: &str,
        creator_did: &str,
    ) -> super::NapiContextHandle {
        super::NapiContextHandle::test_active_on(bi, context_id.to_owned(), creator_did.to_owned())
    }

    /// Builds the handle [`active_handle_for`] builds, naming
    /// `crate::runtime::KEYLESS_HANDLE_CREATOR` as its creator, a creator no
    /// supervisor context holds.
    #[cfg(feature = "testing")]
    fn keyless_creator_handle_for(
        bi: &Arc<crate::runtime::NapiBridgeInstance>,
        context_id: &str,
    ) -> super::NapiContextHandle {
        active_handle_for(bi, context_id, crate::runtime::KEYLESS_HANDLE_CREATOR)
    }

    /// Builds a handle for `context_id` whose `ceiling` is the wide default,
    /// while the supervisor actor for that context holds a narrower ceiling.
    ///
    /// NAPI's UCAN mint and delegate sites used to read
    /// `NapiContextHandle::ceiling`. Every capability `default_ceiling()`
    /// carries is in this handle, so a site that reads the handle admits what
    /// the actor withholds.
    #[cfg(feature = "testing")]
    fn wide_ceiling_handle_for(
        bi: &Arc<crate::runtime::NapiBridgeInstance>,
        context_id: &str,
        creator_did: &str,
    ) -> super::NapiContextHandle {
        let mut handle = active_handle_for(bi, context_id, creator_did);
        handle
            .inner_mut()
            .expect("no clone shares a fresh handle")
            .ceiling = scp_core::context::roles::default_ceiling()
            .to_ucan_string_set()
            .into_iter()
            .collect();
        handle
    }

    /// Calls all five UCAN entry points against `handle` and asserts each one
    /// refuses with the withheld pre-authorization refusal: `SCP-CTX-2023`, the
    /// shared withheld text, and neither the context id, the lifecycle state,
    /// nor an actor fault code.
    #[cfg(feature = "testing")]
    async fn assert_every_ucan_entry_point_withholds(
        bi: &Arc<crate::runtime::NapiBridgeInstance>,
        handle: &super::NapiContextHandle,
        token: &str,
        capability: &str,
        holder_did: &str,
        revoker_did: &str,
        label: &str,
    ) {
        let ctx_id = handle.context_id();
        let results: [(&str, Result<(), napi::Error>); 5] = [
            (
                "validate",
                crate::ucan::ucan_validate_on(
                    bi,
                    handle,
                    token.to_owned(),
                    capability.to_owned(),
                    holder_did.to_owned(),
                    None,
                )
                .await,
            ),
            (
                "evaluate",
                crate::ucan::ucan_evaluate_on(
                    bi,
                    handle,
                    token.to_owned(),
                    Some(capability.to_owned()),
                    holder_did.to_owned(),
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "mint",
                crate::ucan::ucan_mint_on(
                    bi,
                    handle,
                    holder_did.to_owned(),
                    vec!["messages:read".to_owned()],
                    None,
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "delegate",
                crate::ucan::ucan_delegate_on(
                    bi,
                    handle,
                    holder_did.to_owned(),
                    "did:dht:z6MkNapiWithheldDelegatee".to_owned(),
                    token.to_owned(),
                    vec![capability.to_owned()],
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "revoke",
                crate::ucan::ucan_revoke_on(bi, handle, token.to_owned(), revoker_did.to_owned())
                    .await,
            ),
        ];
        for (call, result) in results {
            let Err(err) = result else {
                panic!("{call} must refuse ({label})");
            };
            let text = err.to_string();
            assert!(
                text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && text.contains(codes::CTX_2023),
                "{call} must refuse with the withheld text and SCP-CTX-2023 ({label}): {text}"
            );
            for leaked in [
                ctx_id.as_str(),
                codes::CTX_2130,
                codes::CTX_2134,
                codes::CTX_2135,
                "closing",
                "poisoned",
            ] {
                assert!(
                    !text.contains(leaked),
                    "{call} must not disclose {leaked:?} before authorization ({label}): {text}"
                );
            }
        }
    }

    /// Creates an in-memory `Scp`, an owner and a holder identity on it, and an
    /// Active supervisor context the owner created with `ceiling`, then mints a
    /// `messages:write` token from the owner to the holder in that context.
    ///
    /// Returns the bridge instance, the handle [`keyless_creator_handle_for`]
    /// builds, the token, its capability URI, the owner DID, and the holder
    /// DID.
    #[cfg(feature = "testing")]
    async fn active_context_with_token(
        scp: &crate::scp::Scp,
        ceiling: &[&str],
    ) -> (
        Arc<crate::runtime::NapiBridgeInstance>,
        super::NapiContextHandle,
        String,
        String,
        String,
        String,
    ) {
        let bi = Arc::clone(&scp.inner);
        let owner_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let holder_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let ctx_id = format!("napi-ucan-live-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi, &ctx_id, &owner_did, ceiling,
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = keyless_creator_handle_for(&bi, &ctx_id);
        let token = crate::ucan::ucan_mint_on(
            &bi,
            &handle,
            holder_did.clone(),
            vec!["messages:write".to_owned()],
            None,
            None,
        )
        .await
        .expect("a mint inside the supervisor ceiling must succeed")
        .encoded();
        let capability = format!("scp:ctx:{ctx_id}/messages:write");
        (bi, handle, token, capability, owner_did, holder_did)
    }

    /// Every UCAN entry point refuses a context whose actor is resident but
    /// reports `Closing`, and withholds that state from the refusal.
    ///
    /// The actor still answers the role-state read, so an entry point that
    /// dropped its pre-authorization gate would pass here: validate and
    /// evaluate would accept the token, and mint, delegate and revoke would
    /// issue or record against a context the supervisor stopped serving.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_ucan_entry_point_refuses_a_resident_actor_in_closing() {
        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let (bi, handle, token, capability, owner_did, holder_did) =
            active_context_with_token(&scp, &["messages:read", "messages:write", "context:close"])
                .await;
        let ctx_id = handle.context_id();

        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
        let (tx, rx) = tokio::sync::oneshot::channel();
        sup.dispatch_lifecycle_command(LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id: ctx_id.clone(),
                initiator_did: DID(owner_did.clone()),
            }),
            reply: tx,
        })
        .await
        .expect("close dispatch");
        rx.await.expect("close reply").expect("close must succeed");
        assert_eq!(
            crate::runtime::read_live_context_state(&bi, &ctx_id)
                .await
                .expect("the resident actor answers"),
            Some(scp_core::context::ContextState::Closing),
        );
        assert!(
            crate::runtime::live_role_state(&bi, &ctx_id).await.is_ok(),
            "the closing actor still answers the role-state read, so only the gate can refuse"
        );

        assert_every_ucan_entry_point_withholds(
            &bi,
            &handle,
            &token,
            &capability,
            &holder_did,
            &owner_did,
            "closing",
        )
        .await;
    }

    /// Every UCAN entry point refuses a context no actor serves, a poisoned
    /// context, a context mid-respawn or past a failed respawn, and an actor
    /// that does not answer, with the one withheld refusal.
    ///
    /// The supervisor reports the faults as `Some(Poisoned)`, `ActorCrashed`
    /// (`SCP-CTX-2135`) and `ActorBusy` (`SCP-CTX-2130`). Passing either code
    /// through told a caller this call had not yet authorized that the context
    /// exists and is faulted, which the outlet PRD's SCP-OUT-031 PR-2a note
    /// forbids, and the absent-role-state refusal names the context.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_ucan_entry_point_withholds_an_absent_or_faulted_actor() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        // A real token from a healthy context, so each refusal below comes
        // from the gate and not from a malformed input.
        let (bi, _donor, token, capability, owner_did, holder_did) =
            active_context_with_token(&scp, &["messages:read", "messages:write"]).await;
        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));

        for fault in [
            "absent",
            "poisoned",
            "mid_respawn",
            "respawn_failed",
            "unreachable",
        ] {
            let ctx_id = format!("napi-ucan-{fault}-{}", uuid::Uuid::new_v4());
            if fault != "absent" {
                crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, &owner_did)
                    .await
                    .expect("test supervisor context creation must succeed");
            }
            crate::runtime::register_test_context(&bi, &ctx_id);
            match fault {
                "poisoned" => sup.test_poison_context(&ctx_id).await,
                "mid_respawn" => sup.test_hold_context_mid_respawn(&ctx_id).await,
                "respawn_failed" => sup.test_fail_context_respawn(&ctx_id).await,
                "unreachable" => sup.test_make_actor_unreachable(&ctx_id),
                _ => {}
            }
            assert_ne!(
                crate::runtime::read_live_context_state(&bi, &ctx_id)
                    .await
                    .ok(),
                Some(Some(scp_core::context::ContextState::Active)),
                "the fixture must take the context out of Active ({fault})"
            );
            let handle = active_handle_for(&bi, &ctx_id, &owner_did);
            assert_every_ucan_entry_point_withholds(
                &bi,
                &handle,
                &token,
                &capability,
                &holder_did,
                &owner_did,
                fault,
            )
            .await;
        }
    }

    /// `ucan_mint_on` grants no more than the ceiling the supervisor actor
    /// holds, even when the handle's ceiling is wider.
    ///
    /// The handle carries `default_ceiling()`, and an empty handle ceiling used
    /// to widen to `default_ceiling()` too, so a mint that read the handle
    /// would grant `messages:write` here.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_enforces_the_supervisor_ceiling_not_the_handle_ceiling() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let owner_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let ctx_id = format!("napi-mint-live-ceiling-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &ctx_id,
            &owner_did,
            &["messages:read"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = wide_ceiling_handle_for(&bi, &ctx_id, &owner_did);
        assert!(
            handle.ceiling.iter().any(|c| c == "messages:write"),
            "the fixture's handle must carry the capability the actor withholds"
        );

        let Err(err) = crate::ucan::ucan_mint_on(
            &bi,
            &handle,
            "did:dht:z6MkNapiLiveCeilingMember".to_owned(),
            vec!["messages:write".to_owned()],
            None,
            None,
        )
        .await
        else {
            panic!("a mint outside the supervisor's ceiling must fail");
        };
        assert!(
            err.to_string().contains("ceiling"),
            "expected a ceiling refusal, got: {err}"
        );

        // The capability the actor holds still mints, so the refusal above is
        // the ceiling check and not a broken fixture.
        crate::ucan::ucan_mint_on(
            &bi,
            &handle,
            "did:dht:z6MkNapiLiveCeilingMember".to_owned(),
            vec!["messages:read".to_owned()],
            None,
            None,
        )
        .await
        .expect("a mint inside the supervisor's ceiling must succeed");
    }

    /// `ucan_validate_on`, `ucan_evaluate_on`, and `ucan_delegate_on` compare a
    /// token's grants against the ceiling the supervisor holds for the handle's
    /// context, and anchor the chain on the creator the supervisor holds.
    ///
    /// One owner creates two contexts: `wide` holds `messages:write` and
    /// `narrow` omits it. A `messages:write` token minted in `wide` passes each
    /// call there and fails the ceiling check in `narrow`. An edit that hands
    /// the core the handle's empty ceiling widened to the default, or the other
    /// context's ceiling, fails the `narrow` half.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_validate_evaluate_and_delegate_compare_against_the_supervisor_ceiling() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let (bi, wide, token, cap, owner_did, holder_did) =
            active_context_with_token(&scp, &["messages:read", "messages:write"]).await;
        let delegatee = "did:dht:z6MkNapiLiveCeilingDelegatee".to_owned();
        let narrow_id = format!("napi-narrow-live-ceiling-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &narrow_id,
            &owner_did,
            &["messages:read"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &narrow_id);
        let narrow = keyless_creator_handle_for(&bi, &narrow_id);

        for (handle, inside) in [(&wide, true), (&narrow, false)] {
            let evaluation = crate::ucan::ucan_evaluate_on(
                &bi,
                handle,
                token.clone(),
                Some(cap.clone()),
                holder_did.clone(),
                None,
            )
            .await
            .expect("evaluate");
            assert_eq!(
                evaluation.within_ceiling, inside,
                "evaluate must report the supervisor ceiling of the handle's context"
            );
            assert!(
                evaluation.signatures_valid,
                "evaluate must anchor the chain on the supervisor's creator (inside={inside})"
            );

            let delegation = crate::ucan::ucan_delegate_on(
                &bi,
                handle,
                holder_did.clone(),
                delegatee.clone(),
                token.clone(),
                vec![cap.clone()],
                None,
            )
            .await;
            let validation = crate::ucan::ucan_validate_on(
                &bi,
                handle,
                token.clone(),
                cap.clone(),
                holder_did.clone(),
                None,
            )
            .await;
            if inside {
                delegation.expect("a delegation inside the wide ceiling must succeed");
                validation.expect("a validation inside the wide ceiling must succeed");
            } else {
                for (call, err) in [
                    ("delegation", delegation.err()),
                    ("validation", validation.err()),
                ] {
                    let err = err.unwrap_or_else(|| {
                        panic!("the narrow supervisor ceiling must refuse the {call}")
                    });
                    assert!(
                        err.to_string().to_lowercase().contains("ceiling"),
                        "the {call} refusal must be the ceiling check: {err}"
                    );
                }
            }
        }
    }

    /// Re-signs `encoded` as `signer` with its `nb` replaced by `nb` and a
    /// fresh nonce, so a test can present a root token whose signed §7.3.8
    /// caveats the bridge mint does not originate.
    #[cfg(feature = "testing")]
    async fn resign_with_nb(
        bi: &crate::runtime::NapiBridgeInstance,
        signer: &str,
        encoded: &str,
        nb: scp_core::trust::caveats::InvocationCaveats,
    ) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use scp_platform::traits::KeyCustody as _;

        let mut token = scp_core::crypto::ucan::validate::parse_ucan(encoded).unwrap();
        token.payload.nb = Some(nb);
        token.payload.nnc = scp_core::crypto::ucan::nonce::generate_nonce(&scp_clock::SystemClock);
        let header_b64 = encoded.split('.').next().unwrap();
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&token.payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let (custody, key) = crate::runtime::with_identity(bi, signer, |entry| {
            Ok((
                Arc::clone(&entry.custody),
                entry.identity.active_signing_key,
            ))
        })
        .unwrap();
        let sig = custody.sign(&key, signing_input.as_bytes()).await.unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_bytes()))
    }

    /// A context whose ceiling holds `outlet_call:*` and `messages:write`, a
    /// `messages:write` token and its capability, and a root `outlet_call:*`
    /// token minted to the holder with its capability.
    #[cfg(feature = "testing")]
    struct NbFixture {
        bi: Arc<crate::runtime::NapiBridgeInstance>,
        handle: super::NapiContextHandle,
        plain: String,
        plain_cap: String,
        owner_did: String,
        holder_did: String,
        root: String,
        cap: String,
    }

    #[cfg(feature = "testing")]
    async fn nb_fixture(scp: &crate::scp::Scp) -> NbFixture {
        let (bi, handle, plain, plain_cap, owner_did, holder_did) =
            active_context_with_token(scp, &["messages:read", "messages:write", "outlet_call:*"])
                .await;
        let root = crate::ucan::ucan_mint_on(
            &bi,
            &handle,
            holder_did.clone(),
            vec!["outlet_call:*".to_owned()],
            None,
            None,
        )
        .await
        .expect("outlet mint");
        let cap = root.capabilities()[0].clone();
        NbFixture {
            bi,
            handle,
            plain,
            plain_cap,
            owner_did,
            holder_did,
            root: root.encoded(),
            cap,
        }
    }

    #[cfg(feature = "testing")]
    fn valid_until(offset: i64) -> scp_core::trust::caveats::InvocationCaveats {
        let now = scp_clock::Clock::now_secs(&scp_clock::SystemClock);
        scp_core::trust::caveats::InvocationCaveats {
            valid_until: Some(now.saturating_add_signed(offset)),
            ..scp_core::trust::caveats::InvocationCaveats::empty()
        }
    }

    /// §7.3.8 Step 11b: `ucan_validate_on` and `ucan_evaluate_on` refuse a
    /// root `outlet_call:*` token whose signed `nb.valid_until` has passed
    /// although its `exp` has not.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_validate_refuses_a_root_outlet_token_past_its_nb_time_box() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        let lapsed = resign_with_nb(&f.bi, &f.owner_did, &f.root, valid_until(-60)).await;
        let evaluation = crate::ucan::ucan_evaluate_on(
            &f.bi,
            &f.handle,
            lapsed.clone(),
            Some(f.cap.clone()),
            f.holder_did.clone(),
            None,
        )
        .await
        .expect("evaluate");
        assert!(
            evaluation.signatures_valid && !evaluation.time_bounds_valid,
            "evaluate must report only the time-box failure"
        );
        let err =
            crate::ucan::ucan_validate_on(&f.bi, &f.handle, lapsed, f.cap, f.holder_did, None)
                .await
                .expect_err("a root outlet token past nb.valid_until must not validate")
                .to_string();
        assert!(
            err.contains("caveat time-box violation: valid_until"),
            "the refusal must be the Step 11b time-box: {err}"
        );
    }

    /// §7.3.8 Step 7b: a delegated outlet token whose `nb` carries the
    /// materialized `origin_kind` and an unexpired `valid_until` validates.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_validate_admits_a_delegated_outlet_token_inside_its_time_box() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        let delegatee = "did:dht:z6MkNapiNbTimeBoxDelegatee".to_owned();
        let live = resign_with_nb(&f.bi, &f.owner_did, &f.root, valid_until(1800)).await;
        let child = crate::ucan::ucan_delegate_on(
            &f.bi,
            &f.handle,
            f.holder_did.clone(),
            delegatee.clone(),
            live.clone(),
            vec![f.cap.clone()],
            None,
        )
        .await
        .expect("delegate")
        .encoded();
        let evaluation = crate::ucan::ucan_evaluate_on(
            &f.bi,
            &f.handle,
            child.clone(),
            Some(f.cap.clone()),
            delegatee.clone(),
            Some(vec![live.clone()]),
        )
        .await
        .expect("evaluate");
        assert!(
            evaluation.signatures_valid && evaluation.time_bounds_valid,
            "evaluate must admit the delegated outlet token"
        );
        crate::ucan::ucan_validate_on(&f.bi, &f.handle, child, f.cap, delegatee, Some(vec![live]))
            .await
            .expect("a delegated outlet token inside its time-box must validate");
    }

    /// A `messages:write` token carries no `nb`, so the caveat steps leave it
    /// unaffected.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_validate_leaves_a_non_outlet_token_unaffected() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        crate::ucan::ucan_validate_on(&f.bi, &f.handle, f.plain, f.plain_cap, f.holder_did, None)
            .await
            .expect("a messages:write token must validate");
    }

    /// A caveats object with every field absent.
    #[cfg(feature = "testing")]
    fn no_caveats() -> crate::ucan::NapiInvocationCaveats {
        crate::ucan::NapiInvocationCaveats {
            amount_max_per_call: None,
            amount_max_cumulative: None,
            valid_from: None,
            valid_until: None,
            hours_of_day: None,
            days_of_week: None,
            max_calls: None,
            rate_window: None,
            input_schema: None,
            allowed_adapters: None,
            allowed_target_dids: None,
            origin_kind: None,
        }
    }

    /// The `nb` the token's signed JWT payload carries.
    #[cfg(feature = "testing")]
    fn signed_nb(encoded: &str) -> Option<scp_core::trust::caveats::InvocationCaveats> {
        scp_core::crypto::ucan::validate::parse_ucan(encoded)
            .unwrap()
            .payload
            .nb
    }

    /// §7.3.8 "Caller-supplied caveats at mint": `ucan_mint_on` signs every
    /// field of the caveats object into the root's `nb` unchanged, the
    /// `bigint` fields across the whole `u64` range.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_signs_the_caveats_object_into_nb_unchanged() {
        use napi::bindgen_prelude::BigInt;
        use scp_core::trust::caveats::{
            DaysOfWeekMask, HoursOfDayMask, InvocationCaveats, RateWindow,
        };
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        let first = crate::ucan::NapiInvocationCaveats {
            amount_max_per_call: Some(BigInt::from(100_u64)),
            amount_max_cumulative: Some(BigInt::from(u64::MAX)),
            valid_from: Some(BigInt::from(1_000_u64)),
            valid_until: Some(BigInt::from(4_000_000_000_u64)),
            hours_of_day: Some(0x00FF_FFFF),
            days_of_week: Some(0x7F),
            max_calls: Some(BigInt::from(50_u64)),
            rate_window: Some(crate::ucan::NapiRateWindow {
                max: 10,
                window_secs: 60,
            }),
            origin_kind: Some(crate::outlets::NapiOutletKind::Action),
            ..no_caveats()
        };
        let second = crate::ucan::NapiInvocationCaveats {
            input_schema: Some(r#"{"type":"object","maxLength":64}"#.to_owned()),
            allowed_adapters: Some(vec!["x402".to_owned()]),
            allowed_target_dids: Some(vec![f.holder_did.clone()]),
            ..no_caveats()
        };
        let expected = [
            InvocationCaveats {
                amount_max_per_call: Some(scp_core::economy::Amount::new(100)),
                amount_max_cumulative: Some(scp_core::economy::Amount::new(u64::MAX)),
                valid_from: Some(1_000),
                valid_until: Some(4_000_000_000),
                hours_of_day: HoursOfDayMask::from_bits(0x00FF_FFFF),
                days_of_week: DaysOfWeekMask::from_bits(0x7F),
                max_calls: Some(50),
                rate_window: Some(RateWindow {
                    max: 10,
                    window_secs: 60,
                }),
                origin_kind: Some(scp_core::context::outlets::OutletKind::Action),
                ..InvocationCaveats::empty()
            },
            InvocationCaveats {
                input_schema: Some(serde_json::json!({ "type": "object", "maxLength": 64 })),
                allowed_adapters: Some(vec!["x402".to_owned()]),
                allowed_target_dids: Some(vec![scp_did::DID::from(f.holder_did.as_str())]),
                ..InvocationCaveats::empty()
            },
        ];
        for (caveats, expected) in [first, second].into_iter().zip(expected) {
            let token = crate::ucan::ucan_mint_on(
                &f.bi,
                &f.handle,
                f.holder_did.clone(),
                vec!["outlet_call:*".to_owned()],
                None,
                Some(caveats),
            )
            .await
            .expect("caveated mint");
            assert_eq!(signed_nb(&token.encoded()), Some(expected));
        }
    }

    /// §7.3.8 rule 2: `ucan_delegate_on` folds the overlay onto the parent's
    /// set and refuses one that widens a parent bound.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_delegate_narrows_the_parent_caveats_by_the_overlay() {
        use napi::bindgen_prelude::BigInt;
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        let parent = crate::ucan::ucan_mint_on(
            &f.bi,
            &f.handle,
            f.holder_did.clone(),
            vec!["outlet_call:*".to_owned()],
            None,
            Some(crate::ucan::NapiInvocationCaveats {
                max_calls: Some(BigInt::from(10_u64)),
                ..no_caveats()
            }),
        )
        .await
        .expect("parent mint")
        .encoded();
        let delegatee = "did:dht:z6MkNapiCaveatDelegatee".to_owned();
        let delegate = |max_calls: u64| {
            crate::ucan::ucan_delegate_on(
                &f.bi,
                &f.handle,
                f.holder_did.clone(),
                delegatee.clone(),
                parent.clone(),
                vec![f.cap.clone()],
                Some(crate::ucan::NapiInvocationCaveats {
                    max_calls: Some(BigInt::from(max_calls)),
                    ..no_caveats()
                }),
            )
        };
        let child = delegate(4).await.expect("narrowing delegation").encoded();
        assert_eq!(
            signed_nb(&child),
            Some(scp_core::trust::caveats::InvocationCaveats {
                max_calls: Some(4),
                origin_kind: Some(scp_core::context::outlets::OutletKind::Action),
                ..scp_core::trust::caveats::InvocationCaveats::empty()
            })
        );
        let err = delegate(11)
            .await
            .map(drop)
            .expect_err("max_calls 11 widens the parent's 10")
            .to_string();
        assert!(err.contains("caveat narrow violation"), "{err}");
    }

    /// §7.3.8 rules 3 and 4: a mask bit outside its width and too many
    /// populated fields refuse with `SCP-OUTLET-6114`, a negative `bigint`
    /// with `SCP-VALID-7005`, and caveats on a non-outlet token with
    /// `SCP-PERM-3001`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_refuses_caveats_it_cannot_sign_unchanged() {
        use napi::bindgen_prelude::BigInt;
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let f = nb_fixture(&scp).await;
        let one = || Some(BigInt::from(1_u64));
        let cases = [
            (
                "outlet_call:*",
                crate::ucan::NapiInvocationCaveats {
                    days_of_week: Some(0x80),
                    ..no_caveats()
                },
                scp_core::context::outlets::error_codes::CODE_AUTHORIZATION_ATTENUATION,
            ),
            (
                "outlet_call:*",
                crate::ucan::NapiInvocationCaveats {
                    amount_max_per_call: one(),
                    amount_max_cumulative: one(),
                    valid_from: one(),
                    valid_until: Some(BigInt::from(4_000_000_000_u64)),
                    hours_of_day: Some(1),
                    days_of_week: Some(1),
                    max_calls: one(),
                    allowed_adapters: Some(vec!["x402".to_owned()]),
                    allowed_target_dids: Some(vec![f.holder_did.clone()]),
                    ..no_caveats()
                },
                scp_core::context::outlets::error_codes::CODE_AUTHORIZATION_ATTENUATION,
            ),
            (
                "outlet_call:*",
                crate::ucan::NapiInvocationCaveats {
                    max_calls: Some(BigInt::from(-1_i64)),
                    ..no_caveats()
                },
                "SCP-VALID-7005",
            ),
            (
                "messages:write",
                crate::ucan::NapiInvocationCaveats {
                    max_calls: one(),
                    ..no_caveats()
                },
                "SCP-PERM-3001",
            ),
        ];
        for (cap, caveats, code) in cases {
            let err = crate::ucan::ucan_mint_on(
                &f.bi,
                &f.handle,
                f.holder_did.clone(),
                vec![cap.to_owned()],
                None,
                Some(caveats),
            )
            .await
            .map(drop)
            .expect_err("these caveats must refuse")
            .to_string();
            assert!(err.contains(code), "expected {code}: {err}");
        }
    }

    /// `ucan_mint_on` signs with the custody this bridge holds for the
    /// supervisor's creator, not with the custody the handle carries.
    ///
    /// The handle carries an unrelated identity's custody and signing key. A
    /// mint that signed with them would issue a token whose `iss` names the
    /// creator and whose signature belongs to someone else, and the
    /// validation below would reject it at the signature check.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_mint_signs_with_the_live_creators_custody_not_the_handle_custody() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let owner_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let holder_did = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let stranger = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let ctx_id = format!("napi-mint-live-custody-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &ctx_id,
            &owner_did,
            &["messages:read", "messages:write"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &ctx_id);
        let mut handle = active_handle_for(&bi, &ctx_id, &owner_did);
        let fields = handle.inner_mut().expect("no clone shares a fresh handle");
        fields.custody.clone_from(&stranger.inner.custody);
        fields.signing_key = stranger
            .inner
            .scp_identity
            .as_ref()
            .map(|identity| identity.active_signing_key);
        assert!(
            handle.custody.is_some() && handle.signing_key.is_some(),
            "the fixture's handle must carry the stranger's custody"
        );

        let token = crate::ucan::ucan_mint_on(
            &bi,
            &handle,
            holder_did.clone(),
            vec!["messages:write".to_owned()],
            None,
            None,
        )
        .await
        .expect("the creator's custody is on this bridge, so the mint must succeed");
        assert_eq!(
            token.data.issuer, owner_did,
            "the issuer is the supervisor's creator"
        );
        crate::ucan::ucan_validate_on(
            &bi,
            &handle,
            token.encoded(),
            format!("scp:ctx:{ctx_id}/messages:write"),
            holder_did,
            None,
        )
        .await
        .expect("the token must carry the creator's own signature");
    }

    /// A context no supervisor actor serves fails every lifecycle gate closed.
    ///
    /// `register_test_context` registers the bridge's per-context UCAN state
    /// without spawning an actor, which is the state a completed TTL expiry
    /// leaves behind. The handle's cached string still reads `"active"`, so a
    /// gate reading that string would admit join, leave, send, and subscribe
    /// into a context the supervisor stopped serving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_gates_fail_closed_without_a_supervisor_actor() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-no-actor-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiNoActorCreator";
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = active_handle_for(&bi, &ctx_id, creator);
        assert_eq!(handle.state().expect("state"), "active");

        let join = super::context_join_on(&bi, &handle, creator.to_owned(), None)
            .await
            .expect_err("join must refuse a context no actor serves");
        assert!(
            join.to_string().contains("no live supervisor state"),
            "join reported: {join}"
        );

        let leave = super::context_leave_on(&bi, &handle, creator.to_owned())
            .await
            .expect_err("leave must refuse a context no actor serves");
        assert!(
            leave.to_string().contains("no live supervisor state"),
            "leave reported: {leave}"
        );

        let send = super::context_send_on(&bi, &handle, creator.to_owned(), b"hi".to_vec(), None)
            .await
            .expect_err("send must refuse a context no actor serves");
        assert!(
            send.to_string().contains("no live supervisor state"),
            "send reported: {send}"
        );

        let Err(subscribe) = super::subscribe_admission(&bi, &handle).await else {
            panic!("subscribe must refuse a context no actor serves");
        };
        assert!(
            subscribe.to_string().contains("no live supervisor state"),
            "subscribe reported: {subscribe}"
        );
        assert!(
            !handle
                .subscription_active
                .load(std::sync::atomic::Ordering::SeqCst),
            "a refused subscribe must reset the subscription flag"
        );
    }

    /// Join, leave, send, and subscribe refuse a context whose actor is
    /// resident but reports `Closing`, the state a close another member
    /// started leaves while this handle's cached string still reads "active".
    /// A gate weakened to an existence check admits all four here, because the
    /// actor answers the lifecycle read.
    // Gated on `testing`: a shipped build registers no identity (ADR-062
    // §Decision 6), so no custody holds a wrapping key and creating the
    // context this test needs fails closed with
    // `WrappingKeyCustodyUnavailable` (spec 09 §9.16.1).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_gates_refuse_a_resident_actor_in_closing() {
        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-closing-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiClosingCreator";
        // The creator needs `context:close` for the supervisor's close to run.
        let mut params = ContextParams::for_test_by(&scp_did::DID::from(creator));
        params.ceiling.push(
            scp_core::context::roles::Capability::new("context:close")
                .expect("context:close parses"),
        );
        test_dispatch_create_context(&bi, &ctx_id, params, DID(creator.to_owned())).await;
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = active_handle_for(&bi, &ctx_id, creator);

        let admitted = super::subscribe_admission(&bi, &handle)
            .await
            .expect("an Active context admits a subscription");
        drop(admitted);

        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
        let (tx, rx) = tokio::sync::oneshot::channel();
        sup.dispatch_lifecycle_command(LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id: ctx_id.clone(),
                initiator_did: DID(creator.to_owned()),
            }),
            reply: tx,
        })
        .await
        .expect("close dispatch");
        rx.await.expect("close reply").expect("close must succeed");
        assert_eq!(
            crate::runtime::read_live_context_state(&bi, &ctx_id)
                .await
                .expect("the resident actor answers"),
            Some(scp_core::context::ContextState::Closing),
        );
        assert_eq!(handle.state().expect("state"), "active");

        let closing = "'closing' state";
        let join = super::context_join_on(&bi, &handle, creator.to_owned(), None)
            .await
            .expect_err("join must refuse a closing context");
        assert!(join.to_string().contains(closing), "join reported: {join}");
        let leave = super::context_leave_on(&bi, &handle, creator.to_owned())
            .await
            .expect_err("leave must refuse a closing context");
        assert!(
            leave.to_string().contains(closing),
            "leave reported: {leave}"
        );
        let send = super::context_send_on(&bi, &handle, creator.to_owned(), b"hi".to_vec(), None)
            .await
            .expect_err("send must refuse a closing context");
        assert!(send.to_string().contains(closing), "send reported: {send}");
        let Err(subscribe) = super::subscribe_admission(&bi, &handle).await else {
            panic!("subscribe must refuse a closing context");
        };
        assert!(
            subscribe.to_string().contains(closing),
            "subscribe reported: {subscribe}"
        );
    }

    /// Join, leave, send, and subscribe refuse a context the supervisor still
    /// holds while its actor is poisoned, mid-respawn, past a failed respawn,
    /// or not answering, and each refusal carries the supervisor's own answer.
    ///
    /// In every case the handle's cached string reads "active" and the gate
    /// reads the supervisor: a poisoned context reads `Some(Poisoned)` and
    /// refuses with `ContextPoisoned` (`SCP-CTX-2134`), a context mid-respawn or past a
    /// failed respawn reads `ActorCrashed` (`SCP-CTX-2135`), and an actor whose
    /// mailbox does not answer reads `ActorBusy` (`SCP-CTX-2130`). Each row
    /// asserts the bracketed typed code the TypeScript SDK parses, not a
    /// message substring, so a mapping that delivered the `SCP-CTX-2001`
    /// catch-all fails the row. A gate that folded a failed read into `None`
    /// would report "no live supervisor state" for the last three, and a gate
    /// that read the cached string would admit all four.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_gates_refuse_a_poisoned_crashed_or_unreachable_actor() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let creator = "did:key:z6MkNapiGateFaultCreator";
        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));

        for (fault, expected) in [
            ("poisoned", codes::CTX_2134),
            ("mid_respawn", codes::CTX_2135),
            ("respawn_failed", codes::CTX_2135),
            ("unreachable", codes::CTX_2130),
        ] {
            let ctx_id = format!("napi-gate-{fault}-{}", uuid::Uuid::new_v4());
            crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator)
                .await
                .expect("test supervisor context creation must succeed");
            crate::runtime::register_test_context(&bi, &ctx_id);
            let handle = active_handle_for(&bi, &ctx_id, creator);
            match fault {
                "poisoned" => sup.test_poison_context(&ctx_id).await,
                "mid_respawn" => sup.test_hold_context_mid_respawn(&ctx_id).await,
                "respawn_failed" => sup.test_fail_context_respawn(&ctx_id).await,
                _ => sup.test_make_actor_unreachable(&ctx_id),
            }
            assert_eq!(handle.state().expect("state"), "active");

            let join = super::context_join_on(&bi, &handle, creator.to_owned(), None)
                .await
                .expect_err("join must refuse");
            let leave = super::context_leave_on(&bi, &handle, creator.to_owned())
                .await
                .expect_err("leave must refuse");
            let send =
                super::context_send_on(&bi, &handle, creator.to_owned(), b"hi".to_vec(), None)
                    .await
                    .expect_err("send must refuse");
            let Err(subscribe) = super::subscribe_admission(&bi, &handle).await else {
                panic!("subscribe must refuse a {fault} context");
            };
            for (call, err) in [
                ("join", join),
                ("leave", leave),
                ("send", send),
                ("subscribe", subscribe),
            ] {
                assert!(
                    err.reason.starts_with(&format!("[{expected}] ")),
                    "{call} on a {fault} context must carry typed code {expected}, got: {}",
                    err.reason
                );
            }
            assert!(
                !handle
                    .subscription_active
                    .load(std::sync::atomic::Ordering::SeqCst),
                "a refused subscribe must reset the subscription flag ({fault})"
            );
        }
    }

    /// A Welcome join, a key-package reservation or an invite that meets a
    /// busy actor reports `SCP-CTX-2130`, one refused because Supervisor
    /// shutdown began reports `SCP-CTX-2138`, and any other failure reads the
    /// operation's own code. The custody error table in `error.rs` runs every
    /// custody failure kind through this path.
    #[test]
    fn typed_supervisor_failure_keeps_typed_codes() {
        use scp_core::context::ContextError;
        let code_of = |e: crate::error::ScpNapiError| match e {
            crate::error::ScpNapiError::Context { code, .. } => code,
            other => panic!("expected ScpNapiError::Context, got {other:?}"),
        };
        for fallback in [codes::CTX_2013, codes::CTX_2000] {
            assert_eq!(
                code_of(super::typed_supervisor_failure(
                    "reserve_key_package",
                    fallback,
                    &ContextError::ActorBusy("key-package actor".to_owned())
                )),
                codes::CTX_2130
            );
            assert_eq!(
                code_of(super::typed_supervisor_failure(
                    "context_join_from_welcome",
                    fallback,
                    &ContextError::SupervisorShutDown("spawn context actor".to_owned())
                )),
                codes::CTX_2138
            );
            assert_eq!(
                code_of(super::typed_supervisor_failure(
                    "context_join_from_welcome",
                    fallback,
                    &ContextError::MembershipFailed("bad welcome".to_owned())
                )),
                fallback
            );
        }
    }

    /// A single or restore-all restore refused because Supervisor shutdown
    /// began keeps `SCP-CTX-2138`; any other failure reads the site's own
    /// code (`SCP-CTX-2064` for one context, `SCP-CTX-2065` for restore-all).
    #[test]
    fn restore_failures_keep_supervisor_shut_down_typed() {
        use scp_core::context::ContextError;
        let code_of = |e: crate::error::ScpNapiError| match e {
            crate::error::ScpNapiError::Context { code, .. } => code,
            other => panic!("expected ScpNapiError::Context, got {other:?}"),
        };
        for (op, fallback) in [
            ("restore_context", codes::CTX_2064),
            ("restore_all_contexts", codes::CTX_2065),
        ] {
            assert_eq!(
                code_of(super::typed_supervisor_failure(
                    op,
                    fallback,
                    &ContextError::SupervisorShutDown("spawn context actor".to_owned()),
                )),
                codes::CTX_2138
            );
            assert_eq!(
                code_of(super::typed_supervisor_failure(
                    op,
                    fallback,
                    &ContextError::MembershipFailed("bad snapshot".to_owned()),
                )),
                fallback
            );
        }
    }

    /// The TTL expiry operation keeps the typed code of a dispatch error:
    /// after the Supervisor's shutdown no actor holds the context, and expiry
    /// fails with the not-registered code `SCP-CTX-2001`, where the bridge
    /// used to flatten the dispatch error into an uncoded reason.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ttl_operations_keep_the_dispatch_error_code() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let owner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let handle = super::context_create_on(
            &bi,
            &owner,
            r#"{"memoryScope":"ephemeral","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:read"]}"#.to_owned(),
        )
        .await
        .expect("context_create should succeed");
        crate::runtime::supervisor(&bi)
            .expect("supervisor initialized")
            .shutdown_all_contexts()
            .await;

        let err = super::context_handle_ttl_expiry_on(&bi, &handle)
            .await
            .expect_err("expiry after shutdown must fail");
        assert!(
            err.reason.starts_with(&format!("[{}] ", codes::CTX_2001)),
            "expiry keeps the dispatch error's code, got: {}",
            err.reason
        );
    }

    /// `context_create` and `context_restore`, called through the bridge
    /// after the Supervisor's shutdown began, fail with `SCP-CTX-2138`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_and_restore_after_supervisor_shutdown_keep_ctx_2138() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let owner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        crate::runtime::init_supervisor(&bi, &owner.inner.did);
        crate::runtime::supervisor(&bi)
            .expect("supervisor initialized")
            .shutdown_all_contexts()
            .await;
        let restore = super::context_restore_on(&bi, "0".repeat(64))
            .await
            .expect_err("a restore after shutdown must be refused");
        let create = super::context_create_on(
            &bi,
            &owner,
            r#"{"memoryScope":"ephemeral","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:read"]}"#.to_owned(),
        )
        .await
        .err()
        .expect("a create after shutdown must be refused");
        for (name, err) in [("restore", restore), ("create", create)] {
            assert!(
                err.reason.starts_with(&format!("[{}] ", codes::CTX_2138)),
                "{name}: expected {}, got: {}",
                codes::CTX_2138,
                err.reason
            );
        }
    }

    /// `context_create` rejects a params object whose ceiling is absent or
    /// `null` with `SCP-VALID-7004` and one whose ceiling is an empty array
    /// with `SCP-VALID-7005`, and creates a context
    /// whose supervisor-held ceiling and role state carry a non-empty declared
    /// ceiling as written. The accepted case proves the check does not reject
    /// every create.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_create_rejects_an_absent_null_or_empty_ceiling() {
        use scp_core::context::roles::Capability;
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let owner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        for (params_json, code) in [
            (r#"{"memoryScope":"ephemeral"}"#, codes::VALID_7004),
            (
                r#"{"memoryScope":"ephemeral","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":null}"#,
                codes::VALID_7004,
            ),
            (
                r#"{"memoryScope":"ephemeral","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":[]}"#,
                codes::VALID_7005,
            ),
        ] {
            let err = super::context_create_on(&bi, &owner, params_json.to_owned())
                .await
                .err()
                .unwrap_or_else(|| panic!("{params_json}: context_create must reject"));
            assert!(
                err.reason.starts_with(&format!("[{code}] ")),
                "{params_json}: expected {code}, got: {}",
                err.reason
            );
        }

        let handle = super::context_create_on(
            &bi,
            &owner,
            r#"{"memoryScope":"ephemeral","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"]}"#.to_owned(),
        )
        .await
        .expect("a non-empty ceiling creates the context");
        let stored = test_dispatch_context_params(&bi, &handle.context_id).await;
        assert_eq!(
            stored.ceiling,
            vec![Capability::MessagesWrite],
            "the actor holds the declared ceiling as written"
        );
        let sup = std::sync::Arc::clone(
            crate::runtime::supervisor(&bi).expect("context_create attaches a supervisor"),
        );
        let role_state = sup
            .get_role_state(&handle.context_id)
            .await
            .expect("the created context's actor must answer");
        assert!(
            role_state.member_has_capability(&handle.creator_did, &Capability::MessagesWrite),
            "the actor grants the creator the declared messages:write"
        );
    }

    /// The create params of every node-list test, with `nodeList` set to
    /// `node_list`.
    #[cfg(feature = "testing")]
    fn node_list_params(node_list: &serde_json::Value) -> String {
        serde_json::json!({
            "memoryScope": "ephemeral",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "nodeList": node_list,
        })
        .to_string()
    }

    /// A node list three entries and one bootstrap URL long.
    #[cfg(feature = "testing")]
    fn valid_node_list() -> scp_ffi_common::context_params::NodeListInput {
        scp_ffi_common::context_params::NodeListInput {
            entries: vec![
                "wss://node00.example.com/scp/v1".to_owned(),
                "wss://node01.example.com/scp/v1".to_owned(),
                "wss://node02.example.com/scp/v1".to_owned(),
            ],
            bootstrap: vec!["ws://8.8.8.1/scp/v1".to_owned()],
        }
    }

    /// The list a bridge read returned, in the common input form.
    #[cfg(feature = "testing")]
    fn read_back(list: &super::NapiNodeList) -> scp_ffi_common::context_params::NodeListInput {
        scp_ffi_common::context_params::NodeListInput {
            entries: list.entries.clone(),
            bootstrap: list.bootstrap.clone(),
        }
    }

    /// A create that supplies `nodeList` founds a context whose genesis
    /// member, decoded from the stored `c`, and governance-state field hold
    /// the list, and whose `params_hash` is SHA-256 of that `c`; a create
    /// with `nodeList: null` holds `null` in both.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_create_commits_a_supplied_node_list() {
        use sha2::Digest as _;
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let owner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let supplied = valid_node_list();
        let handle = super::context_create_on(&bi, &owner, node_list_params(&supplied.to_json()))
            .await
            .expect("a valid node list creates the context");
        let read = super::context_node_list_on(&bi, &handle)
            .await
            .expect("the created context answers the read");
        assert_eq!(read.genesis.as_ref().map(read_back), Some(supplied.clone()));
        assert_eq!(
            read.in_force.as_ref().map(read_back),
            Some(supplied.clone())
        );
        let sup = std::sync::Arc::clone(crate::runtime::supervisor(&bi).unwrap());
        let genesis = sup
            .genesis_params(&handle.context_id)
            .await
            .expect("the supervisor serves the created context");
        assert_eq!(
            read.params_hash,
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

        let none =
            super::context_create_on(&bi, &owner, node_list_params(&serde_json::Value::Null))
                .await
                .expect("a create with no node list creates the context");
        let read = super::context_node_list_on(&bi, &none).await.unwrap();
        assert!(read.genesis.is_none() && read.in_force.is_none());
    }

    /// A node list that breaks a rule of spec 09 §9.6.3 is refused with the
    /// rule's code before the create attaches a supervisor or spawns an
    /// actor; a value of another shape is refused with `SCP-VALID-7000`.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_create_refuses_a_node_list_before_writing_state() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let owner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let had_supervisor = bi.core.has_supervisor();
        let mut two_entries = valid_node_list();
        two_entries.entries.truncate(2);
        let mut named_bootstrap = valid_node_list();
        named_bootstrap.bootstrap = vec!["wss://boot.example.com/scp/v1".to_owned()];
        for (list, code) in [
            (two_entries.to_json(), codes::VALID_7160),
            (named_bootstrap.to_json(), codes::VALID_7165),
            (
                serde_json::json!(["wss://node00.example.com/scp/v1"]),
                codes::VALID_7000,
            ),
        ] {
            let err = super::context_create_on(&bi, &owner, node_list_params(&list))
                .await
                .err()
                .unwrap_or_else(|| panic!("{list}: the node list must be refused"));
            assert!(
                err.reason.starts_with(&format!("[{code}] ")),
                "{list}: expected {code}, got: {}",
                err.reason
            );
        }
        assert_eq!(
            bi.core.has_supervisor(),
            had_supervisor,
            "a refused node list attaches no supervisor"
        );
        if let Ok(sup) = crate::runtime::supervisor(&bi) {
            assert!(
                sup.actor_ids_for_test().is_empty(),
                "a refused node list spawns no actor"
            );
        }
    }

    // -------------------------------------------------------------------
    // Ceiling: required and non-empty (construction.md M2)
    // -------------------------------------------------------------------

    /// The capability names a parsed ceiling carries.
    fn parsed_ceiling_names(params_json: &str) -> std::collections::HashSet<String> {
        super::parse_context_params(params_json, &scp_did::DID::from("did:dht:creator"))
            .expect("params must parse")
            .core
            .ceiling
            .iter()
            .map(|cap| cap.name().into_owned())
            .collect()
    }

    /// Asserts `params_json` fails to parse with `code` and a message naming
    /// `detail`.
    fn assert_ceiling_required(params_json: &str, code: &str, detail: &str) {
        let err = super::parse_context_params(params_json, &scp_did::DID::from("did:dht:creator"))
            .err()
            .unwrap_or_else(|| panic!("{params_json} must not parse"));
        assert!(
            err.reason.starts_with(&format!("[{code}] ")),
            "{params_json}: expected {code}, got: {}",
            err.reason
        );
        assert!(
            err.reason.contains(detail),
            "{params_json}: expected the message to name {detail:?}, got: {}",
            err.reason
        );
    }

    /// An absent `ceiling` key rejects as a missing required field
    /// (`SCP-VALID-7004`): no default ceiling is substituted.
    #[test]
    fn parse_context_params_rejects_an_absent_ceiling() {
        assert_ceiling_required(
            r#"{"mode":"Encrypted"}"#,
            codes::VALID_7004,
            "no `ceiling` was declared",
        );
        assert_ceiling_required("{}", codes::VALID_7004, "no `ceiling` was declared");
    }

    /// A `ceiling` key holding `null` rejects as a missing required field
    /// (`SCP-VALID-7004`), the same as an absent key.
    #[test]
    fn parse_context_params_rejects_a_null_ceiling() {
        assert_ceiling_required(
            r#"{"mode":"Encrypted","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":null}"#,
            codes::VALID_7004,
            "`ceiling` is null",
        );
    }

    /// An empty `ceiling` array rejects as an invalid field value
    /// (`SCP-VALID-7005`): it describes a context no member can use.
    #[test]
    fn parse_context_params_rejects_an_empty_ceiling() {
        assert_ceiling_required(
            r#"{"mode":"Encrypted","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":[]}"#,
            codes::VALID_7005,
            "`ceiling` is an empty list",
        );
    }

    /// A supplied `ceiling` array stands as written, with no default merged in.
    #[test]
    fn parse_context_params_keeps_a_supplied_ceiling_as_written() {
        let actual = parsed_ceiling_names(
            r#"{"mode":"Encrypted","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"]}"#,
        );
        assert_eq!(
            actual,
            std::iter::once("messages:write".to_owned()).collect::<std::collections::HashSet<_>>()
        );
    }

    /// A `ceiling` value that is neither `null` nor an array is a malformed
    /// declaration, so the parser rejects it with a type error instead of
    /// reading it as absent.
    #[test]
    fn parse_context_params_rejects_a_non_array_ceiling() {
        let err = super::parse_context_params(r#"{"mode":"Encrypted","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":"messages:write"}"#, &scp_did::DID::from("did:dht:creator"))
            .err()
            .expect("a string ceiling must not parse");
        assert!(
            err.to_string().contains("ceiling must be"),
            "parser reported: {err}"
        );
    }

    /// A non-string entry inside the `ceiling` array rejects rather than
    /// dropping out of the parsed ceiling.
    ///
    /// Dropping the entry would build a context whose ceiling is narrower than
    /// the one the caller wrote, and every later mint, delegate, and validate
    /// would refuse the missing capability with no record of the parse. The
    /// `PyO3` bridge rejects the same shape through
    /// `extract::<Vec<String>>()`.
    #[test]
    fn parse_context_params_rejects_a_non_string_ceiling_entry() {
        let err =
            super::parse_context_params(r#"{"mode":"Encrypted","governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write",7]}"#, &scp_did::DID::from("did:dht:creator"))
                .err()
                .expect("a numeric ceiling entry must not parse");
        assert!(
            err.to_string().contains("ceiling entries must be"),
            "parser reported: {err}"
        );
    }

    /// A top-level `params_json` that is not a JSON object rejects with
    /// `SCP-VALID-7000` instead of building a context from every field's
    /// default, while an object that declares a ceiling parses.
    ///
    /// `serde_json`'s index reads `Null` for every key of a non-object value, so
    /// without the object check an array, a double-encoded string, a number, a
    /// bool, or `null` would reach the field parsers as if every field were
    /// undeclared.
    /// A child record's `operator_threshold` reaches the core only as the
    /// integer the caller wrote: a fraction, a negative number, a number
    /// past 2^32 - 1, `NaN` and an infinity are each refused with
    /// `SCP-VALID-7000` naming the member, and the range's ends are read.
    #[test]
    fn integer_member_u32_refuses_every_number_it_would_narrow() {
        for value in [1.9, -1.0, 4_294_967_296.0, 1e300, f64::NAN, f64::INFINITY] {
            let refused = super::integer_member_u32("operator_threshold", value);
            assert_eq!(refused.as_ref().ok(), None, "{value}: accepted");
            if let Err(err) = refused {
                assert!(
                    err.reason.starts_with(&format!("[{}] ", codes::VALID_7000))
                        && err.reason.contains("operator_threshold: "),
                    "{value}: {}",
                    err.reason
                );
            }
        }
        for (value, read) in [(0.0, 0_u32), (2.0, 2), (4_294_967_295.0, u32::MAX)] {
            assert_eq!(
                super::integer_member_u32("operator_threshold", value).ok(),
                Some(read),
                "{value}"
            );
        }
    }

    #[test]
    fn parse_context_params_rejects_a_non_object_params_json() {
        for params_json in [
            "null",
            "42",
            "true",
            r#"["messages:write"]"#,
            r#""{\"ceiling\":[]}""#,
        ] {
            let err =
                super::parse_context_params(params_json, &scp_did::DID::from("did:dht:creator"))
                    .err()
                    .unwrap_or_else(|| panic!("{params_json} must not parse"));
            assert!(
                err.reason.starts_with(&format!("[{}] ", codes::VALID_7000)),
                "{params_json} must reject with {}, got: {}",
                codes::VALID_7000,
                err.reason
            );
            assert!(
                err.reason.contains("must be a JSON object"),
                "{params_json} must be rejected by the object check, got: {}",
                err.reason
            );
        }
        assert_eq!(
            parsed_ceiling_names(
                r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"]}"#
            ),
            std::iter::once("messages:write".to_owned()).collect::<std::collections::HashSet<_>>()
        );
    }

    /// Spec 09 §9.10.4.1: `pseudonymRotation` reaches the core params; an
    /// absent key or `null` disables rotation; a malformed object (wrong type,
    /// unknown key, missing `onMembershipChange`) and a policy failing the
    /// validity criterion both reject with `SCP-VALID-7000`.
    #[test]
    fn parse_context_params_carries_and_validates_pseudonym_rotation() {
        let rotation = |json: &str| {
            super::parse_context_params(json, &scp_did::DID::from("did:dht:creator"))
                .map(|p| p.core.pseudonym_rotation)
                .map_err(|e| e.reason.clone())
        };
        assert_eq!(
            rotation(
                r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"]}"#
            ),
            Ok(None)
        );
        assert_eq!(
            rotation(
                r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":null}"#
            ),
            Ok(None)
        );
        assert_eq!(
            rotation(
                r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"intervalSecs":3600,"onMembershipChange":false}}"#
            ),
            Ok(Some(scp_core::context::PseudonymRotationPolicy {
                interval_secs: Some(3600),
                on_membership_change: false,
            }))
        );
        assert_eq!(
            rotation(
                r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"onMembershipChange":true}}"#
            ),
            Ok(Some(scp_core::context::PseudonymRotationPolicy {
                interval_secs: None,
                on_membership_change: true,
            }))
        );
        for bad in [
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":true}"#,
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"intervalSecs":3600}}"#,
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"intervalSec":3600,"onMembershipChange":false}}"#,
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"intervalSecs":-1,"onMembershipChange":true}}"#,
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"onMembershipChange":false}}"#,
            r#"{"governance":{"model":"single_admin"},"epochRetention":8,"outletRegistrationPolicy":{"rules":[]},"ceiling":["messages:write"],"pseudonymRotation":{"intervalSecs":599,"onMembershipChange":true}}"#,
        ] {
            let reason = rotation(bad).expect_err(bad);
            assert!(
                reason.starts_with(&format!("[{}] ", codes::VALID_7000)),
                "{bad} must reject with {}, got: {reason}",
                codes::VALID_7000
            );
        }
    }

    /// A close of a context whose actor the supervisor despawned succeeds
    /// idempotently and releases the bridge's per-context UCAN state.
    ///
    /// `register_test_context` registers bridge state with no actor, the
    /// state a completed TTL expiry leaves, and the handle's cached string
    /// still reads `"active"`. The close already happened, so
    /// `context_close_on` skips the supervisor dispatch and releases the
    /// state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_after_the_supervisor_despawned_the_actor_releases_bridge_state() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-close-despawned-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiCloseDespawned";
        crate::runtime::register_test_context(&bi, &ctx_id);
        assert!(crate::runtime::ucan_registry(&bi).contains_key(&ctx_id));

        let handle = active_handle_for(&bi, &ctx_id, creator);
        super::context_close_on(&bi, &handle, creator.to_owned())
            .await
            .expect("close of a despawned context must succeed idempotently");
        assert!(
            !crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
            "close must release the bridge state for a despawned context"
        );
        assert_eq!(handle.state().expect("state"), "closed");

        // A second close stays idempotent: no state to release, no error.
        super::context_close_on(&bi, &handle, creator.to_owned())
            .await
            .expect("a repeated close must stay idempotent");
    }

    /// A close refuses a context the supervisor holds in its §5.9 cooperative
    /// closing window and releases none of that context's bridge state.
    ///
    /// The `Closing` arm refuses before any capability read, so the outsider
    /// this test uses gets the refusal the creator would, and the test proves
    /// the state refusal, not a capability check.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_refuses_a_closing_context_and_keeps_its_bridge_state() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write", "context:close"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");
        let ctx_id = handle.context_id.clone();

        // The creator's authorized close drives the supervisor into the
        // cooperative window and releases the bridge state, so re-register the
        // state: this case asks what a close does to a LIVE entry, not to an
        // absent one.
        super::context_close_on(&bi, &handle, identity.inner.did.clone())
            .await
            .expect("the creator's close should succeed");
        crate::runtime::register_test_context(&bi, &ctx_id);
        assert_eq!(
            crate::runtime::read_live_context_state(&bi, &ctx_id)
                .await
                .expect("state read"),
            Some(scp_core::context::ContextState::Closing),
            "the creator's close must leave the supervisor inside the cooperative window"
        );

        let outsider = "did:key:z6MkNapiClosingWindowOutsider".to_owned();
        let err = super::context_close_on(&bi, &handle, outsider)
            .await
            .expect_err("close must refuse a context inside its closing window");
        assert!(
            err.to_string()
                .contains("cannot close context in 'closing'"),
            "close reported: {err}"
        );
        assert!(
            crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
            "a refused close must leave the bridge state registered"
        );
    }

    /// A close refuses a context whose actor the supervisor still holds but
    /// this bridge could not reach, and releases none of that context's bridge
    /// state or the handle's cached string.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_refuses_a_context_whose_actor_this_bridge_cannot_reach() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-close-unreachable-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiCloseUnreachable";
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator)
            .await
            .expect("the supervisor creates the context");
        crate::runtime::register_test_context(&bi, &ctx_id);

        crate::runtime::supervisor(&bi)
            .expect("supervisor")
            .test_make_actor_unreachable(&ctx_id);

        let handle = active_handle_for(&bi, &ctx_id, creator);
        let err = super::context_close_on(&bi, &handle, creator.to_owned())
            .await
            .expect_err("a close must refuse a context whose actor did not answer");
        assert!(
            err.to_string().contains("SCP-CTX-2130"),
            "the refusal must report the actor-busy code, got: {err}"
        );
        assert!(
            crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
            "a refused close must leave the bridge state registered"
        );
        assert_eq!(
            handle.state().expect("state"),
            "active",
            "a refused close must not write the handle's cached string"
        );
    }

    /// A close refuses a context whose actor the crash watchdog is respawning,
    /// and a context whose last respawn failed below the poison threshold, and
    /// releases none of either context's bridge state.
    ///
    /// Neither context has a registered actor, and the supervisor classifies
    /// both as crashed (ADR-049 §10).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_refuses_a_context_the_crash_watchdog_has_not_recovered() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let creator = "did:key:z6MkNapiCloseCrashed";

        for mid_respawn in [true, false] {
            let ctx_id = format!("napi-close-crashed-{}", uuid::Uuid::new_v4());
            crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator)
                .await
                .expect("the supervisor creates the context");
            crate::runtime::register_test_context(&bi, &ctx_id);

            let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
            if mid_respawn {
                sup.test_hold_context_mid_respawn(&ctx_id).await;
            } else {
                sup.test_fail_context_respawn(&ctx_id).await;
            }

            let handle = active_handle_for(&bi, &ctx_id, creator);
            let err = super::context_close_on(&bi, &handle, creator.to_owned())
                .await
                .expect_err("a close must refuse a context the watchdog has not recovered");
            assert!(
                err.to_string().contains("SCP-CTX-2135"),
                "the refusal must report the actor-crashed code (mid_respawn={mid_respawn}), \
                 got: {err}"
            );
            assert!(
                crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
                "a refused close must leave the bridge state registered (mid_respawn={mid_respawn})"
            );
            assert_eq!(
                handle.state().expect("state"),
                "active",
                "a refused close must not write the handle's cached string"
            );
        }
    }

    /// A close of a poisoned context refuses and keeps the bridge state for
    /// that id.
    ///
    /// The crash watchdog poisons a context once its actor exhausts the
    /// respawn budget (ADR-049 §10) and despawns the actor, so the supervisor
    /// reports `Poisoned` and no actor answers. `Poisoned` is not terminal:
    /// `clear_poison` respawns the actor as `Active`, so a revocation list
    /// released here would come back empty. The creator, who holds
    /// `context:close`, gets the refusal.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_refuses_a_poisoned_context_and_keeps_its_bridge_state() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-close-poisoned-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiClosePoisoned";
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator)
            .await
            .expect("the supervisor creates the context");
        crate::runtime::register_test_context(&bi, &ctx_id);
        assert!(crate::runtime::ucan_registry(&bi).contains_key(&ctx_id));

        crate::runtime::supervisor(&bi)
            .expect("supervisor")
            .test_poison_context(&ctx_id)
            .await;
        assert_eq!(
            crate::runtime::read_live_context_state(&bi, &ctx_id)
                .await
                .expect("state read"),
            Some(scp_core::context::ContextState::Poisoned),
            "the fixture must leave the supervisor reporting Poisoned"
        );

        let handle = active_handle_for(&bi, &ctx_id, creator);
        let err = super::context_close_on(&bi, &handle, creator.to_owned())
            .await
            .expect_err("close of a poisoned context must refuse");
        assert!(
            err.to_string()
                .contains("cannot close context in 'poisoned' state"),
            "unexpected refusal: {err}"
        );
        assert!(
            crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
            "a refused close must keep the bridge state for a poisoned context"
        );
        assert_eq!(
            handle.state().expect("state"),
            "active",
            "a refused close must not write the handle's cached string"
        );
    }

    /// A rejected direct-execute leaves context membership/role state unchanged
    /// — the forgery cannot apply a phantom action as a side effect.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_execute_rejection_does_not_mutate_state() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-exec-forgery-state-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiForgery2";
        let victim = "did:key:z6MkNapiVictimNeverAdded";
        let params = ContextParams {
            ceiling: vec![Capability::new("role:assign").expect("known capability")],
            ..ContextParams::for_test_by(&scp_did::DID::from(creator))
        };
        test_dispatch_create_context(&bi, &ctx_id, params, DID(creator.to_owned())).await;
        crate::runtime::register_test_context(&bi, &ctx_id);

        assert!(
            !crate::runtime::live_role_state(&bi, &ctx_id)
                .await
                .expect("live role state")
                .members()
                .contains(victim)
        );

        let fabricated = [0x11u8; 32];
        let result = test_dispatch_execute_by_id(&bi, &ctx_id, fabricated).await;
        assert!(result.is_err(), "forged direct-execute must be rejected");

        assert!(
            !crate::runtime::live_role_state(&bi, &ctx_id)
                .await
                .expect("live role state")
                .members()
                .contains(victim),
            "rejected forgery must not have added the victim as a member"
        );
        crate::runtime::remove_context(&bi, &ctx_id);
    }

    // -------------------------------------------------------------------
    // Consequence rule parameter tests
    // -------------------------------------------------------------------

    /// Verifies that `ContextParams` accepts `consequence_rules` and they
    /// serialize/deserialize correctly for FFI bridge consumption.
    #[test]
    fn consequence_rules_in_context_params() {
        use scp_core::context::ContextParams;

        // Parse a consequence rule from JSON (mirrors what the bridge does).
        let json = r#"[{"trigger":"MessageVelocity","action":{"Enforcement":"SuspendAccess"},"threshold":10,"window":{"secs":3600,"nanos":0}}]"#;
        let rules: Vec<scp_core::trust::ConsequenceRule> = serde_json::from_str(json).unwrap();

        let params = ContextParams {
            consequence_rules: rules,
            ..ContextParams::for_test()
        };

        assert_eq!(
            params.consequence_rules.len(),
            1,
            "consequence_rules should carry 1 rule"
        );
    }

    // -------------------------------------------------------------------
    // Spending UCAN parameter acceptance tests (#1537, #1593)
    // -------------------------------------------------------------------

    #[test]
    fn evaluate_invitation_accepts_spending_json() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let params = scp_core::context::ContextParams::for_test();
        let params_json = serde_json::to_string(&params).unwrap();
        let spending_json =
            r#"{"has_spending_ucan":true,"configured_adapters":["x402"],"available_balance":10000}"#
                .to_owned();

        let result = super::evaluate_invitation_on(
            &bi,
            params_json,
            "did:dht:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBo".to_owned(),
            "did:dht:z6MkLocalLocalLocalLocalLocalLocalLocal".to_owned(),
            None,
            Some(spending_json),
        );

        // Free context: pipeline reaches prompt_agent regardless of spending.
        assert!(result.is_ok(), "spending_json should be accepted");
        assert_eq!(result.unwrap().decision, "prompt_agent");
    }

    #[test]
    fn evaluate_invitation_rejects_invalid_spending_json() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let params = scp_core::context::ContextParams::for_test();
        let params_json = serde_json::to_string(&params).unwrap();

        let result = super::evaluate_invitation_on(
            &bi,
            params_json,
            "did:dht:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBo".to_owned(),
            "did:dht:z6MkLocalLocalLocalLocalLocalLocalLocal".to_owned(),
            None,
            Some("not valid json".to_owned()),
        );

        assert!(result.is_err(), "invalid spending JSON should be rejected");
    }

    #[test]
    fn evaluate_invitation_none_spending_accepted() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let params = scp_core::context::ContextParams::for_test();
        let params_json = serde_json::to_string(&params).unwrap();

        let result = super::evaluate_invitation_on(
            &bi,
            params_json,
            "did:dht:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBo".to_owned(),
            "did:dht:z6MkLocalLocalLocalLocalLocalLocalLocal".to_owned(),
            None,
            None,
        );

        assert!(result.is_ok(), "None spending should be accepted");
        assert_eq!(result.unwrap().decision, "prompt_agent");
    }

    // -------------------------------------------------------------------
    // C5: context_create consequence_rules / allowAutomaticAccessRevocation + parity
    // tests for context_join spending_ucan_jwt threading.
    // -------------------------------------------------------------------

    /// `context_create` refuses params that list a consequence rule, because a
    /// context's genesis `c` holds `[]` for `consequence_rules` (spec 05
    /// §5.12.3.5): one rule is refused with the creation error naming the
    /// count, and the same params with no rule create a context.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_create_refuses_a_consequence_rule_and_accepts_none() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params = |rules: serde_json::Value| {
            serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["messages:read", "messages:write"],
                "ceilingPolicy": "immutable",
                "memoryScope": "ephemeral",
                "allowAutomaticAccessRevocation": true,
                "consequenceRules": rules,
            })
            .to_string()
        };
        let one_rule = serde_json::json!([{
            "trigger": "MessageVelocity",
            "action": { "Enforcement": { "RevokeAccess": {
                "did": "did:dht:z6MkSubject",
                "access": "Both"
            } } },
            "threshold": 5,
            "window": { "secs": 3600, "nanos": 0 }
        }]);

        let Err(refused) = super::context_create_on(&bi, &identity, params(one_rule)).await else {
            panic!("a create that lists a consequence rule must be refused");
        };
        let reason = refused.reason.clone();
        assert!(
            reason.starts_with("[SCP-CTX-2000]")
                && reason
                    .contains("consequence_rules invalid: 1 given; a context is created with none"),
            "refusal names the code and the rule: {reason}"
        );

        let handle = super::context_create_on(&bi, &identity, params(serde_json::json!([])))
            .await
            .expect("the same params with no consequence rule create a context");
        let stored = test_dispatch_context_params(&bi, &handle.context_id).await;
        assert!(stored.consequence_rules.is_empty());
        assert!(stored.allow_automatic_access_revocation);
    }

    /// Verifies that `context_join` parses `spending_ucan_jwt` and rejects
    /// malformed tokens at the bridge boundary with the SCP-ECON-12061 code.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_join_rejects_malformed_spending_ucan_jwt() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");

        let result = super::context_join_on(
            &bi,
            &handle,
            identity.inner.did.clone(),
            Some("not.a.jwt".to_owned()),
        )
        .await;
        assert!(
            result.is_err(),
            "malformed spending UCAN JWT should be rejected"
        );
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(codes::ECON_12061) || msg.contains("invalid spending UCAN"),
            "error should mention SCP-ECON-12061 or invalid spending UCAN, got: {msg}"
        );
    }

    /// Verifies that `context_join` accepts `None` `spending_ucan_jwt` and
    /// reaches the manager (the historical default behaviour stays intact).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_join_accepts_none_spending_ucan_jwt() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");

        // Same identity rejoining is fine for the smoke check — the
        // important assertion is that the bridge reaches the manager
        // instead of erroring on parameter handling.
        let result = super::context_join_on(&bi, &handle, identity.inner.did.clone(), None).await;
        // Manager may or may not error depending on duplicate-member rules.
        // We only verify the bridge accepted the call shape (no
        // SCP-ECON-12061 / SCP-VALID parsing failure).
        if let Err(e) = &result {
            let msg = e.to_string();
            assert!(
                !msg.contains(codes::ECON_12061) && !msg.contains("invalid spending UCAN"),
                "None spending_ucan_jwt must not trigger UCAN parse errors, got: {msg}"
            );
        }
    }

    /// ADR-049 Phase 2J (plain-join discovery symmetry): a successful plain
    /// `context_join` registers the JOINER's context in the known-contexts
    /// discovery registry, closing the asymmetry with `context_join_from_welcome`
    /// (which registers post-commit). A plain-joined node must be able to surface
    /// its own joined context via discovery.
    ///
    /// Drives the REAL entry points: a custodied creator creates an encrypted
    /// context, a DISTINCT custodied joiner plain-joins, and the joiner's own
    /// known-context entry is asserted present. Were the post-commit registration
    /// removed, `known_contexts_for_member` would return nothing for the joiner.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_join_registers_known_context_for_joiner() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let creator = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let joiner = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params_json = serde_json::json!({
            "mode": "encrypted",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &creator, params_json)
            .await
            .expect("context_create should succeed");
        let ctx_id = handle.context_id.clone();

        super::context_join_on(&bi, &handle, joiner.inner.did.clone(), None)
            .await
            .expect("plain encrypted join with a custodied joiner succeeds");

        // The joiner's own known-context discovery entry now exists, keyed to the
        // joined context — the post-commit registration fired.
        let for_joiner = bi.core.known_contexts_for_member(&joiner.inner.did);
        assert!(
            for_joiner.iter().any(|(cid, _)| cid == &ctx_id),
            "plain join must register the joiner's known-context entry for discovery"
        );
    }

    /// ADR-049 Phase 2J (create-path discovery symmetry): a successful
    /// `context_create` registers the CREATOR's context in the known-contexts
    /// discovery registry, closing the last cell of the 3-bridges × 3-ops
    /// discovery matrix (`PyO3` and `UniFFI` already register on create; napi
    /// already registers on join and `join_from_welcome`). A creating node must
    /// be able to surface its own context via discovery.
    ///
    /// Drives the REAL entry point with a custodied creator for BOTH branches:
    /// the encrypted branch (routing id is the creator's derived §9.10.4
    /// pseudonym) and the broadcast branch (routing id falls back to
    /// `broadcast_routing_id` — broadcast contexts carry no per-member
    /// pseudonym).
    /// Asserts the creator's own known-context entry is present for each. Were
    /// the post-commit registration removed, `known_contexts_for_member` would
    /// return nothing for the creator.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_registers_known_context_for_creator() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let creator = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        // Encrypted: routing_id is the creator's derived §9.10.4 pseudonym.
        let enc_params = serde_json::json!({
            "mode": "encrypted",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let enc_handle = super::context_create_on(&bi, &creator, enc_params)
            .await
            .expect("encrypted context_create should succeed");
        let enc_ctx = enc_handle.context_id.clone();

        // Broadcast: routing_id falls back to broadcast_routing_id (no pseudonym).
        // Broadcast contexts require MemoryScope::Full (spec §5.14).
        let bcast_params = serde_json::json!({
            "mode": "broadcast",
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read"],
            "memoryScope": "full",
        })
        .to_string();
        let bcast_handle = super::context_create_on(&bi, &creator, bcast_params)
            .await
            .expect("broadcast context_create should succeed");
        let bcast_ctx = bcast_handle.context_id.clone();

        // Both created contexts now carry the creator's own discovery entry.
        let for_creator = bi.core.known_contexts_for_member(&creator.inner.did);
        assert!(
            for_creator.iter().any(|(cid, _)| cid == &enc_ctx),
            "encrypted create must register the creator's known-context entry"
        );
        assert!(
            for_creator.iter().any(|(cid, _)| cid == &bcast_ctx),
            "broadcast create must register the creator's known-context entry"
        );
    }

    // -----------------------------------------------------------------------
    // Regression: ActiveFlagGuard resets subscription_active on panic
    // (round 2 bug-catcher finding — `context_subscribe` previously had
    // three manual `active_flag.store(false, …)` calls on normal exit
    // paths only; a panic inside the subscription body would leave the
    // flag `true` forever and reject every future subscribe call with
    // `SCP-CTX-2022 "already subscribed"`).
    //
    // Round 3 extension: the flag also had a leak on *synchronous* error
    // paths in `context_subscribe` between `swap(true)` and the
    // `tokio::spawn(...)` — if `validate_did(...)?` or
    // the legacy bridge accessor errored, the flag stayed `true`. The fix is
    // an outer `ActiveFlagGuard` covering the sync critical section,
    // disarmed immediately before spawn so the spawned task's inner
    // guard owns the reset thereafter. These tests exercise the
    // production guard type (module-scope `ActiveFlagGuard`) rather
    // than a local duplicate, so behavioral changes to the guard stay
    // covered.
    // -----------------------------------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_flag_guard_resets_on_panic() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = Arc::new(AtomicBool::new(true));
        let flag_clone = Arc::clone(&flag);

        // Spawn a task that panics while the guard is live.
        let join = tokio::spawn(async move {
            let _guard = super::ActiveFlagGuard(Some(flag_clone));
            panic!("simulated subscription-body panic");
        });

        // The task must return a JoinError (panic propagated).
        let result = join.await;
        assert!(
            result.is_err(),
            "spawned task should surface the panic as a JoinError"
        );

        // And the guard must have reset the flag on unwind.
        assert!(
            !flag.load(Ordering::SeqCst),
            "ActiveFlagGuard::drop must reset subscription_active even when the \
             spawned task panics — otherwise future context_subscribe calls \
             get stuck on SCP-CTX-2022 'already subscribed'"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_flag_guard_resets_on_normal_return() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = Arc::new(AtomicBool::new(true));
        let flag_clone = Arc::clone(&flag);

        let join = tokio::spawn(async move {
            let _guard = super::ActiveFlagGuard(Some(flag_clone));
            // Simulate ordinary exit path (no panic).
        });
        join.await.expect("task should complete without panic");

        assert!(
            !flag.load(Ordering::SeqCst),
            "ActiveFlagGuard::drop must reset the flag on normal task exit too"
        );
    }

    /// Regression (round 5 test-quality): verify `ActiveFlagGuard::drop`
    /// fires during a `std::panic::catch_unwind` unwind so a *synchronous*
    /// panic inside the pre-spawn critical section resets the flag — the
    /// existing `active_flag_guard_resets_on_panic` test covers tokio-
    /// spawned panics, but the outer guard on the sync critical section
    /// also has to survive direct stack unwinds.
    ///
    /// Complements `active_flag_guard_disarm_defuses_drop` (happy-path
    /// transfer-of-ownership) and `active_flag_guard_resets_on_panic`
    /// (panic through tokio spawn).
    ///
    /// Round 5 simplifier review deleted the earlier
    /// `subscription_flag_resets_on_validate_did_error` test — it exercised
    /// a local mock of the critical section, not `context_subscribe`
    /// itself, so any panic or drift inside the real function would have
    /// left the test passing anyway. The combination of this test +
    /// `active_flag_guard_resets_on_panic` + `subscription_flag_resets_on_suspend`
    /// now covers all three exit modes of the production critical section
    /// (disarm on success, sync unwind on panic, async unwind on task panic).
    #[test]
    fn active_flag_guard_resets_on_panic_unwind() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = Arc::new(AtomicBool::new(true));
        let flag_clone = Arc::clone(&flag);
        let result = std::panic::catch_unwind(|| {
            let _guard = super::ActiveFlagGuard(Some(flag_clone));
            panic!("simulated sync panic inside the pre-spawn critical section");
        });
        assert!(
            result.is_err(),
            "catch_unwind must surface the injected panic"
        );
        assert!(
            !flag.load(Ordering::SeqCst),
            "ActiveFlagGuard::drop must reset subscription_active on sync \
             panic unwind too — otherwise a panic inside validate_did or \
             any other pre-spawn step leaks the flag and locks every \
             future context_subscribe call with SCP-CTX-2022"
        );
    }

    /// Regression (round 3 bug-catcher): suspend the bridge, then drive
    /// the pre-spawn section of `context_subscribe`. the legacy bridge accessor
    /// errors on suspend; before the outer-guard fix the flag leaked. The
    /// flag must reset so the caller can `resume()` and retry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn subscription_flag_resets_on_suspend() {
        use std::sync::atomic::Ordering;

        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Mirror the production swap + outer-guard sequence. The
        // suspended-bridge error path is the the legacy bridge accessor call,
        // which we simulate here with an early `?` that triggers after
        // `outer_guard` has been armed.
        let swapped = flag.swap(true, Ordering::SeqCst);
        assert!(!swapped);

        let result: Result<(), &'static str> = (|| {
            let _outer_guard = super::ActiveFlagGuard(Some(std::sync::Arc::clone(&flag)));
            // the legacy bridge accessor returns Err on suspend — represented here.
            Err("bridge is suspended — call resume() before performing operations")?;
            Ok(())
        })();

        assert!(result.is_err(), "suspend path should error");
        assert!(
            !flag.load(Ordering::SeqCst),
            "subscription_active must reset when the bridge suspension \
             check fails — otherwise the caller cannot retry after resume()"
        );
    }

    /// Confirms `ActiveFlagGuard::disarm` transfers ownership of the flag
    /// Arc without invoking the `Drop` reset, so hand-off to the spawned
    /// task is atomic — there is no window where the flag is held but
    /// un-guarded.
    #[test]
    fn active_flag_guard_disarm_defuses_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let flag = Arc::new(AtomicBool::new(true));
        let guard = super::ActiveFlagGuard(Some(Arc::clone(&flag)));
        let transferred = guard.disarm();
        // `guard` consumed by `disarm` — Drop does NOT fire, flag is
        // still `true` and owned by the caller.
        assert!(
            flag.load(Ordering::SeqCst),
            "disarm must NOT reset the flag — ownership transfers to the caller"
        );
        // Caller is responsible for the flag now; install a new guard
        // to confirm reset resumes under the new owner.
        drop(super::ActiveFlagGuard(Some(transferred)));
        assert!(
            !flag.load(Ordering::SeqCst),
            "new guard must reset the flag via Drop once armed again"
        );
    }

    /// Defensive: disarming twice panics. Documented invariant — the
    /// production `context_subscribe` path never disarms twice, but the
    /// panic is a load-bearing safety net if someone edits the code and
    /// accidentally introduces a double-disarm.
    #[test]
    #[should_panic(expected = "ActiveFlagGuard disarmed twice")]
    fn active_flag_guard_double_disarm_panics() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let flag = Arc::new(AtomicBool::new(true));
        let mut guard = super::ActiveFlagGuard(Some(Arc::clone(&flag)));
        // Forcibly clear the inner Option to simulate a double-take.
        let _ = guard.0.take();
        let _ = guard.disarm();
    }

    /// Exercises the full `context_export_on` -> `context_import_on` round-trip
    /// for an identity whose key material is held in custody.
    ///
    /// This is the regression guard for routing export signing through
    /// [`KeyCustody::sign`] (§23.16.8) instead of exporting a raw signing key:
    /// the snapshot signature the closure produces MUST verify on import against
    /// the creator identity's `#active` verifying key, or `import_context`
    /// rejects it with `SnapshotSignatureInvalid` (SCP-CTX-2093). A passing
    /// round-trip proves the custody-`sign` closure emits a spec-valid signature.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_export_signs_via_custody_and_round_trips() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params_json = serde_json::json!({
            // `context:close` is required so the creator can close the context
            // before reimport (import_context needs a terminal state).
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write", "context:close"],
            "memoryScope": "ephemeral",
        })
        .to_string();

        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");
        let original_context_id = handle.context_id.clone();

        // Export: the §23.16.8 snapshot digest is signed by `custody.sign`.
        let data = super::context_export_on(&bi, &handle)
            .await
            .expect("context_export should succeed via custody sign");
        assert!(!data.is_empty(), "export bytes must not be empty");

        // Close so `import_context` sees a terminal state and allows reimport
        // of the same context id (mirrors the addon round-trip test).
        super::context_close_on(&bi, &handle, identity.inner.did.clone())
            .await
            .expect("context_close should succeed");

        // Import verifies the snapshot signature against the creator's `#active`
        // verifying key. Success proves the custody-produced signature is valid.
        // The importer is the same identity (self-import round-trip).
        let imported_context_id = super::context_import_on(&bi, data, identity.inner.did.clone())
            .await
            .expect("context_import should accept the custody-signed snapshot");
        assert_eq!(
            imported_context_id, original_context_id,
            "imported context id must match the exported one"
        );
    }

    /// A custody that no longer holds the exporter's `#active` key fails the
    /// export with `SCP-CRYPTO-4006`: the runtime carries the custody failure
    /// as a typed value, and the bridge maps its kind to the code. Reverting
    /// the runtime to a text error would report a context code instead.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_export_with_a_destroyed_signing_key_is_crypto_4006() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "context:close"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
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

        let err = super::context_export_on(&bi, &handle)
            .await
            .expect_err("export with a destroyed signing key must fail");
        let msg = format!("{err}");
        assert!(
            msg.contains(codes::CRYPTO_4006),
            "expected CRYPTO_4006 for a destroyed export key, got: {msg}"
        );
    }

    /// A proposer whose `#active` key custody no longer holds fails
    /// `context_governance_propose` with `SCP-CRYPTO-4006` when the signer is
    /// built (ADR-049 Decision 7a), before any proposal is recorded.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn governance_propose_with_a_destroyed_signing_key_is_crypto_4006() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);
        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write", "governance:propose", "member:ban"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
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

        let owner = identity.inner.did.clone();
        let action_json = serde_json::json!({
            "SuspendCapability": { "did": owner, "capabilities": ["MessagesWrite"] }
        })
        .to_string();
        let err = super::context_governance_propose_on(&bi, &handle, action_json, owner)
            .await
            .expect_err("a destroyed signing key cannot propose");
        let msg = format!("{err}");
        assert!(
            msg.contains(codes::CRYPTO_4006),
            "expected CRYPTO_4006 for a destroyed proposer key, got: {msg}"
        );
    }

    /// Confirms the export signature is genuinely verified on import: flipping a
    /// byte inside the serialized export (which lands in the signed snapshot
    /// region) MUST cause `context_import_on` to fail. This proves the signature
    /// produced via `custody.sign` is load-bearing, not decorative.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_import_rejects_tampered_custody_signed_export() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = std::sync::Arc::clone(&scp.inner);

        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");

        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "context:close"],
            "memoryScope": "ephemeral",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");

        let mut data = super::context_export_on(&bi, &handle)
            .await
            .expect("context_export should succeed via custody sign");
        super::context_close_on(&bi, &handle, identity.inner.did.clone())
            .await
            .expect("context_close should succeed");

        // Flip a byte near the front of the payload — inside the signed snapshot
        // region — so the recomputed §23.16.8 digest no longer matches the
        // signature. (The byte must be a real content byte, not framing.)
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;

        let result = super::context_import_on(&bi, data, identity.inner.did.clone()).await;
        assert!(
            result.is_err(),
            "import of a tampered custody-signed export must be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // Production callback-custody export sign chain
    //
    // These tests prove the un-gated §23.16.8 export sign/verify chain works
    // for a non-in-memory, callback-shaped signer (the
    // `identityCreateWithCustody` keychain/HSM case) and that the fail-closed
    // boundary is the ABSENCE of retained custody (CTX_2040 from
    // `resolve_napi_signer`), not a build flag. Creating the exported context
    // needs a wrapping-key custody, which only the `testing` seam supplies to
    // an unregistered DID, so both run under `testing`.
    // -----------------------------------------------------------------------

    /// A minimal Rust signer that stands in for a production callback custody
    /// (`identityCreateWithCustody`): it can `sign` the §23.16.8 canonical
    /// digest and expose its public verifying key, but holds NO in-memory
    /// `KeyCustody` backend and intentionally cannot export raw key bytes — the
    /// keychain/HSM shape. It is a plain Rust struct, not a `NapiKeyCustody`, so
    /// it needs no live JS `Env`/`ThreadsafeFunction` and exercises the exact
    /// signer shape `context_export_on` hands to `Supervisor::export_context`.
    #[cfg(feature = "testing")]
    struct FakeExportCustody {
        signing_key: ed25519_dalek::SigningKey,
    }

    #[cfg(feature = "testing")]
    impl FakeExportCustody {
        fn new() -> Self {
            // Deterministic seed for reproducibility; a real callback custody
            // would back this with a keychain/HSM private key.
            Self {
                signing_key: ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]),
            }
        }

        fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
            self.signing_key.verifying_key()
        }
    }

    /// Signs the §23.16.8 digest the way a callback custody's signer does.
    #[cfg(feature = "testing")]
    impl scp_crypto::DynScpSigner for FakeExportCustody {
        fn algorithm(&self) -> scp_crypto::SigAlg {
            scp_crypto::SigAlg::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            self.signing_key.verifying_key().to_bytes().to_vec()
        }

        fn sign_boxed<'a>(&'a self, digest: &'a [u8; 32]) -> scp_crypto::SignFuture<'a> {
            use ed25519_dalek::Signer;
            let signature = self.signing_key.sign(digest).to_bytes();
            Box::pin(async move { Ok(signature) })
        }
    }

    /// Drives the production export sign/verify chain with a non-in-memory
    /// `FakeExportCustody` — the same `Supervisor::export_context` signer +
    /// `serialize_export` / `deserialize_export` + `Supervisor::import_context`
    /// path that `context_export_on` / `context_import_on` delegate to. Proves a
    /// callback-shaped (non-exportable) signer produces a spec-valid §23.16.8
    /// signature that round-trips, and that a tampered snapshot is rejected.
    // Gated on `testing`: a shipped build registers no identity (ADR-062
    // §Decision 6), so no custody holds a wrapping key and creating the
    // context this test needs fails closed with
    // `WrappingKeyCustodyUnavailable` (spec 09 §9.16.1).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn callback_custody_export_round_trips_and_rejects_tamper() {
        use scp_core::context::export_import::{deserialize_export, serialize_export};

        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        // A production-valid `did:dht:z*` MLS identity, the shape a shipped
        // build's `NodeMlsFactory` accepts.
        crate::runtime::init_production_supervisor_for_test_on(&bi);
        let sup = crate::runtime::supervisor(&bi).expect("supervisor initialized above");
        let sup = Arc::clone(sup);

        let custody = Arc::new(FakeExportCustody::new());
        let signer = scp_core::context::actor::CommandSigner::new(Arc::clone(&custody) as _);
        let creator = DID("did:dht:z6MkCallbackExporter".to_owned());
        let ctx_id = format!("callback-export-{}", uuid::Uuid::new_v4());

        // `context:close` is required so the creator can close the context
        // before reimport (import needs a terminal state).
        let params = ContextParams {
            ceiling: vec![Capability::new("context:close").expect("known capability")],
            ..ContextParams::for_test_by(&creator)
        };
        let handle = test_dispatch_create_context(&bi, &ctx_id, params, creator.clone()).await;

        // Export: the callback-shaped signer signs the §23.16.8 digest in the
        // actor turn, as the `#active` signer `context_export_on` resolves.
        let export = sup
            .export_context(&ctx_id, creator.clone(), &signer)
            .await
            .expect("export_context should succeed via the callback-shaped signer");
        let data = serialize_export(&export).expect("serialize_export should succeed");
        assert!(!data.is_empty(), "serialized export must not be empty");

        // `handle` (the source context) is dropped — not needed past export.
        let _ = handle;

        // Import into a FRESH bridge instance (the realistic "transfer to
        // another node" path) so the import does not collide with the live
        // source context slot. The snapshot signature is verified against the
        // creator's verifying key (the callback custody's public key — what
        // `resolve_napi_local_verifying_key` returns for a registered callback
        // identity). Success proves the callback-produced signature is
        // spec-valid (§23.16.8).
        let bi2 = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_production_supervisor_for_test_on(&bi2);
        let sup2 = crate::runtime::supervisor(&bi2).expect("supervisor initialized above");
        let sup2 = Arc::clone(sup2);

        let round_tripped = deserialize_export(&data).expect("deserialize_export should succeed");
        let imported = sup2
            .import_context(round_tripped, &custody.verifying_key(), None)
            .await
            .expect("import_context should accept the callback-signed snapshot");
        assert_eq!(
            imported.context_id(),
            ctx_id,
            "imported context id must match the exported one"
        );

        // Tamper: flip a byte inside the signed snapshot region so the
        // recomputed §23.16.8 digest no longer matches the signature. Import
        // MUST reject — proving the callback signature is load-bearing.
        let mut tampered = data.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xFF;
        let result = match deserialize_export(&tampered) {
            Ok(export) => sup2
                .import_context(export, &custody.verifying_key(), None)
                .await
                .map(|_| ()),
            // A flipped framing byte may fail deserialization outright — also a
            // valid rejection of the tampered payload.
            Err(e) => Err(e),
        };
        assert!(
            result.is_err(),
            "import of a tampered callback-signed export must be rejected"
        );
    }

    /// Proves the fail-closed boundary is the ABSENCE of retained custody, not a
    /// build feature: `context_export_on` on a `NapiContextHandle` whose
    /// `custody` is `None` (e.g. an externally loaded, DID-string-only
    /// creator) is rejected with `CTX_2040` by `resolve_napi_signer` —
    /// never with the old build-gate PERM-3001, and never an unsigned export.
    // Gated on `testing`: a shipped build registers no identity (ADR-062
    // §Decision 6), so no custody holds a wrapping key and creating the
    // context this test needs fails closed with
    // `WrappingKeyCustodyUnavailable` (spec 09 §9.16.1).
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn context_export_fails_closed_without_retained_custody() {
        use super::*;
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        // A production-valid `did:dht:z*` MLS identity, the shape a shipped
        // build's `NodeMlsFactory` accepts.
        crate::runtime::init_production_supervisor_for_test_on(&bi);

        let creator = DID("did:dht:z6MkNoCustodyExporter".to_owned());
        let ctx_id = format!("no-custody-export-{}", uuid::Uuid::new_v4());
        let params = ContextParams {
            ceiling: vec![Capability::new("context:close").expect("known capability")],
            ..ContextParams::for_test_by(&creator)
        };
        let core_handle = test_dispatch_create_context(&bi, &ctx_id, params, creator.clone()).await;

        // Build a handle with NO retained custody — the externally-loaded shape.
        // Balances the decrement `NapiContextHandle`'s `Drop` runs.
        crate::increment_handle_count();
        let handle = NapiContextHandle::from_inner(NapiContextHandleInner {
            context_id: ctx_id.clone(),
            state: std::sync::Mutex::new(ContextState::Active),
            creator_did: creator.0.clone(),
            mode: "Encrypted".to_owned(),
            ceiling: vec![],
            ceiling_policy: "immutable".to_owned(),
            ttl_seconds: None,
            promotion_policy: None,
            governance: "single_admin".to_owned(),
            economic_policy: None,
            custody: None,
            signing_key: None,
            core_handle: Some(core_handle),
            subscription_cancel: std::sync::Mutex::new(CancellationToken::new()),
            subscription_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bi: std::sync::Arc::clone(&bi),
            instance_id: bi.instance_id(),
        });
        crate::runtime::track_context_handle(&handle.bi, &handle.context_id);

        let err = super::context_export_on(&bi, &handle)
            .await
            .expect_err("export with no retained custody must fail closed");
        let msg = format!("{err}");
        assert!(
            msg.contains(codes::CTX_2040),
            "expected CTX_2040 (absent-custody fail-closed), got: {msg}"
        );
        assert!(
            !msg.contains(codes::PERM_3001),
            "must NOT use the removed build-gate PERM-3001 code, got: {msg}"
        );
    }

    /// §9.10.4: NAPI's `derive_member_pseudonym_required` HARD-FAILS a registry
    /// miss with the canonical `SCP-IDENT-1054` (missing key material).
    ///
    /// This helper is the single deduped definition of the encrypted JOIN /
    /// IMPORT derivation contract for the NAPI bridge — the join and import
    /// paths both route through it so the 1054/1055 codes cannot drift
    /// across entry points. A registry miss (no identity registered for the
    /// DID) resolves no custody, so the encrypted routing axis must hard-fail
    /// rather than silently degrade to the reserved `[0u8; 32]` sentinel.
    ///
    /// Not false-green: the assertion drives the real helper against a fresh
    /// bridge with no registered identities. If the helper's registry-miss arm
    /// stopped mapping to `SCP-IDENT-1054` (e.g. reverted to the raw
    /// `with_identity` `SCP-IDENT-1001`, or swallowed the miss to a zero
    /// pseudonym), the `.code` assertion would fail.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn derive_member_pseudonym_required_registry_miss_is_typed_1054() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let err = super::derive_member_pseudonym_required(
            &bi,
            "did:dht:z6MkNoSuchNapiDeriveIdentity",
            "ctx-encrypted-join",
        )
        .await
        .expect_err("registry miss must hard-fail derivation");
        // `napi::Error` renders the `ScpNapiError` Display, which embeds the
        // `[SCP-IDENT-NNNN]` code prefix.
        let msg = err.to_string();
        assert!(
            msg.contains(codes::IDENT_1054),
            "expected missing-key-material code {}, got: {msg}",
            codes::IDENT_1054
        );
    }

    /// §9.10.4: `derive_pseudonym_bytes` returns the routing id of the
    /// custody's P-256 pseudonym, recomputed here from the identity seed with
    /// the scp-crypto recipe and a direct SHA-256 over the routing prefix.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn derive_pseudonym_bytes_is_the_recipe_routing_id() {
        use crate::identity::OpaqueInMemoryKeyCustody;
        use rand::{RngCore as _, SeedableRng as _};
        use scp_platform::KeyCustody as _;
        use scp_platform::testing::InMemoryKeyCustody;
        use sha2::{Digest, Sha256};

        // `from_seed_bytes` mints its first key from the first 32 bytes of
        // `StdRng::from_seed(RNG_SEED)` (ADR-046), so the identity seed is
        // recomputed here and pinned to the public key custody reports.
        const RNG_SEED: [u8; 32] = [0x5a; 32];
        let custody = crate::custody::NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(
            InMemoryKeyCustody::from_seed_bytes(RNG_SEED),
        )));
        let handle = custody
            .generate_identity_keypair()
            .await
            .expect("generate identity key");
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::StdRng::from_seed(RNG_SEED).fill_bytes(seed.as_mut());
        assert_eq!(
            custody
                .public_key(&handle)
                .await
                .expect("public key")
                .as_bytes(),
            ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .as_bytes(),
            "the recomputed seed is the identity key"
        );
        let routing_id = super::derive_pseudonym_bytes(&custody, &handle, "ctx-napi-kat")
            .await
            .expect("derivation succeeds");

        let point = scp_crypto::pseudonym::derive_pseudonym(
            &seed,
            b"ctx-napi-kat",
            scp_crypto::pseudonym::PseudonymVersion::Static,
        )
        .to_compressed();
        let mut hasher = Sha256::new();
        hasher.update(b"scp-pseudonym-routing-v1:");
        hasher.update(point);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(routing_id, expected);
    }

    /// §9.10.4.A: deriving under a key custody does not hold fails as
    /// key-not-found (`SCP-CRYPTO-4006`), never as a zero routing id.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn derive_pseudonym_bytes_unknown_key_is_crypto_4006() {
        use crate::identity::OpaqueInMemoryKeyCustody;
        use scp_platform::testing::InMemoryKeyCustody;

        let custody = crate::custody::NapiKeyCustody::InMemory(Box::new(OpaqueInMemoryKeyCustody(
            InMemoryKeyCustody::new(),
        )));
        let missing = scp_platform::KeyHandle::new(4242);
        let err = super::derive_pseudonym_bytes(&custody, &missing, "ctx-napi-kat")
            .await
            .expect_err("an unknown identity key must fail derivation");
        match err {
            crate::error::ScpNapiError::Crypto { code, .. } => {
                assert_eq!(code, codes::CRYPTO_4006);
            }
            other => panic!("expected CRYPTO_4006, got {other:?}"),
        }
    }

    /// A broadcast author whose `#active` key the custody no longer holds
    /// fails the publish with `SCP-CRYPTO-4006`: the supervisor carries the
    /// signing failure as `ContextError::Custody`, and the bridge maps its kind.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broadcast_publish_with_a_destroyed_signing_key_is_crypto_4006() {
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
            "ceiling": ["messages:read"],
            "memoryScope": "full",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &creator, params)
            .await
            .expect("broadcast context_create should succeed");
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

        let Err(err) =
            super::broadcast_publish_on(&bi, &handle, creator.inner.did.clone(), b"hi".to_vec())
                .await
        else {
            panic!("broadcast publish with a destroyed signing key must fail")
        };
        assert!(
            err.reason.contains(codes::CRYPTO_4006),
            "expected CRYPTO_4006 for a destroyed broadcast key, got: {}",
            err.reason
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broadcast_publish_without_retained_custody_returns_ident_1017() {
        let bi = std::sync::Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        // `test_active_on` leaves `custody`/`signing_key` as `None`
        // (an externally-loaded identity), so broadcast publish trips the
        // missing signing-custody gate before reaching the relay.
        let handle = super::NapiContextHandle::test_active_on(
            &bi,
            "ctx-no-custody-broadcast".to_owned(),
            "did:dht:z6MkCreatorNoCustodyBroadcast".to_owned(),
        );

        let result = super::broadcast_publish_on(
            &bi,
            &handle,
            "did:dht:z6MkAuthor".to_owned(),
            b"hi".to_vec(),
        )
        .await;

        let Err(err) = result else {
            panic!("broadcast publish without retained custody must fail")
        };
        let reason = err.reason.clone();
        assert!(
            reason.contains("SCP-IDENT-1017"),
            "expected SCP-IDENT-1017, got: {reason}"
        );
    }

    /// Outlet registration, exposure, and acceptance each refuse a context no
    /// supervisor actor serves.
    ///
    /// Each entry point runs the lifecycle gate before the role-state read, so
    /// after the despawn the three refusals come from that gate.
    /// `outlet_register_follows_the_supervisor_ceiling_not_the_bridge_copy`
    /// covers the value the read returns for registration.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_authorization_fails_closed_without_a_supervisor_actor() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("napi-outlet-no-actor-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiOutletNoActor";
        // Spawn an actor so the lifecycle gate passes and the role-state read
        // answers, then drop the actor: the lifecycle gate then refuses all
        // three entry points before their role-state read runs.
        crate::runtime::create_supervisor_context_for_test(&bi, &ctx_id, creator)
            .await
            .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = active_handle_for(&bi, &ctx_id, creator);

        let role_state = crate::runtime::live_role_state(&bi, &ctx_id)
            .await
            .expect("a spawned actor answers the role-state read");
        assert_eq!(role_state.creator_did, creator);

        let expose = crate::outlets::outlet_interface_expose_on(
            &bi,
            &handle,
            "outlet-that-does-not-exist".to_owned(),
            format!("napi-outlet-target-{}", uuid::Uuid::new_v4()),
            None,
        )
        .await
        .expect_err("exposing an unregistered outlet must fail");
        assert!(
            expose.to_string().contains("expose_outlet failed"),
            "expose reported: {expose}"
        );

        crate::runtime::supervisor(&bi)
            .expect("supervisor")
            .despawn_actor(&ctx_id)
            .await;

        let register = crate::outlets::outlet_register_on(
            &bi,
            &handle,
            outlet_fixture_definition("napi-no-actor-register-probe", creator),
            scp_ffi_common::outlet_terms::RegistrationChange::Register,
        )
        .await
        .expect_err("registration must refuse a context no actor serves");
        assert!(
            register
                .to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "register reported: {register}"
        );

        // A malformed definition is refused by its input check before the
        // lifecycle gate runs.
        let mut malformed_definition =
            outlet_fixture_definition("napi-no-actor-malformed-probe", creator);
        malformed_definition.input_schema_json = "not valid json{{{".to_owned();
        let malformed = crate::outlets::outlet_register_on(
            &bi,
            &handle,
            malformed_definition,
            scp_ffi_common::outlet_terms::RegistrationChange::Register,
        )
        .await
        .expect_err("a malformed definition must be refused");
        assert!(
            malformed.to_string().contains(codes::VALID_7035)
                && malformed.to_string().contains("invalid input_schema")
                && !malformed
                    .to_string()
                    .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "the input check must answer before the lifecycle gate, got: {malformed}"
        );

        let expose = crate::outlets::outlet_interface_expose_on(
            &bi,
            &handle,
            "outlet-that-does-not-exist".to_owned(),
            format!("napi-outlet-target-{}", uuid::Uuid::new_v4()),
            None,
        )
        .await
        .expect_err("exposure must refuse a context no actor serves");
        assert!(
            expose
                .to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "expose reported: {expose}"
        );

        let accept = crate::outlets::outlet_interface_accept_on(&bi, &handle, "{}".to_owned())
            .await
            .expect_err("acceptance must refuse a context no actor serves");
        assert!(
            accept
                .to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "accept reported: {accept}"
        );
    }

    /// An outlet definition with a valid schema pair, for the outlet tests
    /// below.
    #[cfg(feature = "testing")]
    fn outlet_fixture_definition(
        name: &str,
        operator_did: &str,
    ) -> crate::outlets::NapiOutletDefinition {
        crate::outlets::NapiOutletDefinition {
            reads_context: Vec::new(),
            declared_capabilities: Vec::new(),
            aggregate_schema_json: None,
            message_catalog: Vec::new(),
            name: name.to_owned(),
            description: "an outlet test fixture".to_owned(),
            kind: crate::outlets::NapiOutletKind::Action,
            input_schema_json:
                r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"number"}}}"#
                    .to_owned(),
            output_schema_json: r#"{"type":"object"}"#.to_owned(),
            test_vectors_json: None,
            implementation_hash: vec![0xAB; 32],
            operator_did: operator_did.to_owned(),
            cost: None,
        }
    }

    /// `outlet_stream_open_on` gates on the live lifecycle before the UCAN
    /// pipeline reads the role state, so a context no actor serves refuses with
    /// the withheld text and `SCP-OUTLET-6005`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_open_withholds_an_absent_actor_before_authorization() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-stream-open-no-actor-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiStreamOpenNoActor";
        crate::runtime::register_test_context(&bi, &ctx_id);
        let handle = active_handle_for(&bi, &ctx_id, creator);

        let err = crate::outlet_stream::outlet_stream_open_on(
            &bi,
            &handle,
            "probe-outlet".to_owned(),
            "{}".to_owned(),
            creator.to_owned(),
            "bogus.jwt.token".to_owned(),
            None,
            None,
            None,
            None,
        )
        .await
        .expect_err("no supervisor actor must refuse the stream open");
        let text = err.to_string();
        assert!(
            text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                && text.contains(codes::OUTLET_6005),
            "the refusal must come from the lifecycle gate: {text}"
        );
        assert!(
            !text.contains(&ctx_id) && !text.contains("no live supervisor role state"),
            "the refusal must not report the absent actor or echo the id: {text}"
        );
    }

    /// `outlet_stream_open_on` builds bridge UCAN state only after the
    /// lifecycle gate admits the context: a context no actor serves refuses
    /// and leaves no registry entry, while a live context gets its entry built
    /// before the UCAN pipeline rejects the token.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_open_builds_bridge_state_only_after_the_gate() {
        let creator = "did:key:z6MkNapiStreamOpenStateOrder";
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        crate::runtime::init_supervisor_for_test_on(&bi);
        let open = |ctx_id: String| {
            let bi = Arc::clone(&bi);
            async move {
                let handle = active_handle_for(&bi, &ctx_id, creator);
                crate::outlet_stream::outlet_stream_open_on(
                    &bi,
                    &handle,
                    "probe-outlet".to_owned(),
                    "{}".to_owned(),
                    creator.to_owned(),
                    "bogus.jwt.token".to_owned(),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .expect_err("a bogus token never opens a stream")
            }
        };

        let absent = format!("napi-stream-open-absent-state-{}", uuid::Uuid::new_v4());
        let err = open(absent.clone()).await;
        assert!(
            err.to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "the lifecycle gate must refuse: {err}"
        );
        assert!(
            !crate::runtime::ucan_registry(&bi).contains_key(&absent),
            "a refused stream open must not build bridge state"
        );

        let live = format!("napi-stream-open-live-state-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &live,
            creator,
            &["messages:write"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        let err = open(live.clone()).await;
        assert!(
            !err.to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "a live context must pass the lifecycle gate: {err}"
        );
        assert!(
            crate::runtime::ucan_registry(&bi).contains_key(&live),
            "an admitted stream open must build bridge state"
        );
    }

    /// `outlet_register_on` refuses the creator when the supervisor ceiling
    /// omits `outlet:register`, although the handle's ceiling carries it, and
    /// passes that check once the supervisor ceiling carries it, reaching the
    /// `SCP-OUTLET-6036` refusal that stands until SCP-342.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_register_follows_the_supervisor_ceiling_not_the_bridge_copy() {
        let creator = "did:dht:z6MkNapiRegisterLiveCeiling";
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());

        let narrow = format!("napi-register-narrow-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &narrow,
            creator,
            &["messages:write"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &narrow);
        let err = crate::outlets::outlet_register_on(
            &bi,
            &wide_ceiling_handle_for(&bi, &narrow, creator),
            outlet_fixture_definition("napi-narrow-ceiling-probe", creator),
            scp_ffi_common::outlet_terms::RegistrationChange::Register,
        )
        .await
        .expect_err("a supervisor ceiling without outlet:register must refuse registration");
        assert!(
            err.to_string().contains("OutletRegister")
                && err.to_string().contains(codes::OUTLET_6001),
            "the refusal must name the missing capability: {err}"
        );

        let wide = format!("napi-register-wide-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_with_ceiling_for_test(
            &bi,
            &wide,
            creator,
            &["messages:write", "outlet:register"],
        )
        .await
        .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &wide);
        let err = crate::outlets::outlet_register_on(
            &bi,
            &wide_ceiling_handle_for(&bi, &wide, creator),
            outlet_fixture_definition("napi-wide-ceiling-probe", creator),
            scp_ffi_common::outlet_terms::RegistrationChange::Register,
        )
        .await
        .expect_err("registration refuses until the outlet Commit exists");
        assert!(
            err.to_string().contains(codes::OUTLET_6036)
                && !err.to_string().contains("OutletRegister"),
            "a supervisor ceiling carrying outlet:register must pass the capability check: {err}"
        );
    }

    /// `run_outlet_session_create` takes the TTL as a JS `bigint` over the whole
    /// `u64` range (spec 06 §6.2.1 sets no bound): `u64::MAX` seconds reaches
    /// the stored session unchanged, and a negative value or one past `u64`
    /// refuses with `SCP-VALID-7002` and stores no session.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_session_create_takes_a_bigint_ttl_over_the_whole_u64_range() {
        use napi::bindgen_prelude::BigInt;

        let scp = crate::scp::Scp::new_in_memory_for_test();
        let (bi, handle, _token, _cap, _owner_did, _holder_did) =
            active_context_with_token(&scp, &["messages:write"]).await;
        let context_id = handle.context_id();
        let source_id = format!("napi-session-ttl-source-{}", uuid::Uuid::new_v4());

        let session_id = scp
            .run_outlet_session_create(
                &handle,
                "napi-session-ttl-outlet".to_owned(),
                source_id.clone(),
                Some(BigInt::from(u64::MAX)),
            )
            .await
            .expect("a u64::MAX TTL creates the session");
        let stored_ttl = crate::runtime::with_context(&bi, &context_id, |rt| {
            Ok(rt.session_store.get(&session_id).map(|s| s.ttl))
        })
        .expect("the context is registered");
        assert_eq!(
            stored_ttl,
            Some(Some(std::time::Duration::from_secs(u64::MAX))),
            "the session must hold the full u64 TTL"
        );

        let negative = BigInt::from(-1_i64);
        let past_u64 = BigInt {
            sign_bit: false,
            words: vec![0, 1],
        };
        for (label, ttl) in [("negative", negative), ("past u64", past_u64)] {
            let err = scp
                .run_outlet_session_create(
                    &handle,
                    "napi-session-ttl-outlet".to_owned(),
                    source_id.clone(),
                    Some(ttl),
                )
                .await
                .expect_err("an out-of-range TTL must refuse");
            assert!(
                err.to_string().contains(codes::VALID_7002),
                "a {label} TTL must refuse with SCP-VALID-7002: {err}"
            );
        }
        let stored = crate::runtime::with_context(&bi, &context_id, |rt| {
            Ok(rt.session_store.count_by_source(&source_id))
        })
        .expect("the context is registered");
        assert_eq!(stored, 1, "a refused TTL must store no session");
    }

    /// Outlet invocation, session invocation,
    /// exposure and acceptance pass with the ceiling, roles and creator the
    /// supervisor holds. Both handles name
    /// `crate::runtime::KEYLESS_HANDLE_CREATOR`, so a call that took the
    /// creator from a handle fails.
    #[cfg(all(feature = "testing", feature = "outlet-capability-test-grant"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outlet_authorization_follows_the_supervisor_not_the_bridge_copy() {
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let (bi, target, _token, _cap, owner_did, holder_did) = active_context_with_token(
            &scp,
            &[
                "messages:read",
                "messages:write",
                "outlet:register",
                "outlet:call:*",
                "role:assign",
            ],
        )
        .await;
        let target_id = target.context_id();
        let source_id = format!("napi-outlet-live-source-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_for_test(&bi, &source_id, &owner_did)
            .await
            .expect("test supervisor context creation must succeed");
        crate::runtime::register_test_context(&bi, &source_id);
        let source = keyless_creator_handle_for(&bi, &source_id);

        let outlet_id = crate::outlets::outlet_register_for_test_on(
            &bi,
            &target,
            outlet_fixture_definition("napi-live-authz-probe", &owner_did),
        )
        .await
        .expect("the supervisor ceiling carries outlet:register");
        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
        sup.test_insert_member(&target_id, DID(holder_did.clone()), "member")
            .await
            .expect("test_insert_member seeds the holder as a member");
        sup.test_grant_member_capability(&target_id, DID(holder_did.clone()), "outlet_call:*")
            .await
            .expect("grant OutletCallAll to the member holder");
        let mut tokens = Vec::new();
        for _ in 0..2 {
            tokens.push(
                crate::ucan::ucan_mint_on(
                    &bi,
                    &target,
                    holder_did.clone(),
                    vec!["outlet_call:*".to_owned()],
                    None,
                    None,
                )
                .await
                .expect("the supervisor ceiling carries outlet_call:*")
                .encoded(),
            );
        }
        let session_id = crate::outlets::outlet_session_create_on(
            &bi,
            &target,
            outlet_id.clone(),
            source_id.clone(),
            None,
        )
        .await
        .expect("session creation must succeed");

        let input = r#"{"a":"x","b":1}"#;

        crate::outlets::outlet_invoke_on(
            &bi,
            &target,
            outlet_id.clone(),
            input.to_owned(),
            holder_did.clone(),
            tokens[0].clone(),
            None,
            None,
        )
        .await
        .expect("invocation authorizes against the supervisor ceiling and creator");
        crate::outlets::outlet_session_invoke_on(
            &bi,
            &target,
            session_id,
            input.to_owned(),
            holder_did.clone(),
            tokens[1].clone(),
            None,
        )
        .await
        .expect("session invocation authorizes against the supervisor ceiling and creator");
        let interface =
            crate::outlets::outlet_interface_expose_on(&bi, &target, outlet_id, source_id, None)
                .await
                .expect("the supervisor's creator holds role:assign in the target");
        crate::outlets::outlet_interface_accept_on(&bi, &source, interface)
            .await
            .expect("the supervisor's creator holds role:assign in the source");
    }

    /// Each outlet entry point this test calls refuses a context whose actor is
    /// resident but reports `Closing`, with its own outlet code and the withheld text,
    /// and names neither the lifecycle state nor the context id.
    ///
    /// The actor still answers the role-state read, so an entry point that
    /// dropped its gate would reach its authorization or its registry instead.
    /// Each cross-context entry point is called twice, once with the closing
    /// context as the source and once as the target, so each axis's gate is
    /// exercised alone.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn called_outlet_entry_points_refuse_a_resident_actor_in_closing() {
        use scp_core::context::actor::commands::{CloseContextPayload, LifecycleCommand};
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let (bi, closing, token, _capability, owner_did, _holder_did) = active_context_with_token(
            &scp,
            &[
                "messages:read",
                "messages:write",
                "context:close",
                "outlet:register",
            ],
        )
        .await;
        let closing_id = closing.context_id();
        let active_id = format!("napi-outlet-active-peer-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_for_test(&bi, &active_id, &owner_did)
            .await
            .expect("test supervisor context creation must succeed");
        let active = active_handle_for(&bi, &active_id, &owner_did);

        let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
        let (tx, rx) = tokio::sync::oneshot::channel();
        sup.dispatch_lifecycle_command(LifecycleCommand::CloseContext {
            payload: Box::new(CloseContextPayload {
                context_id: closing_id.clone(),
                initiator_did: DID(owner_did.clone()),
            }),
            reply: tx,
        })
        .await
        .expect("close dispatch");
        rx.await.expect("close reply").expect("close must succeed");
        assert_eq!(
            crate::runtime::read_live_context_state(&bi, &closing_id)
                .await
                .expect("the resident actor answers"),
            Some(scp_core::context::ContextState::Closing),
        );
        assert!(
            crate::runtime::live_role_state(&bi, &closing_id)
                .await
                .is_ok(),
            "the closing actor still answers the role-state read, so only the gate can refuse"
        );

        let outlet_id = scp_ffi_common::outlet_id::generate_outlet_id("napi-closing-probe");
        let input = r#"{"a":"x","b":1}"#;
        let results: Vec<(&str, &str, Result<(), napi::Error>)> = vec![
            (
                "register",
                codes::OUTLET_6003,
                crate::outlets::outlet_register_on(
                    &bi,
                    &closing,
                    outlet_fixture_definition("napi-closing-register-probe", &owner_did),
                    scp_ffi_common::outlet_terms::RegistrationChange::Register,
                )
                .await
                .map(drop),
            ),
            (
                "invoke",
                codes::OUTLET_6005,
                crate::outlets::outlet_invoke_on(
                    &bi,
                    &closing,
                    outlet_id.clone(),
                    input.to_owned(),
                    owner_did.clone(),
                    token.clone(),
                    None,
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "verify",
                codes::OUTLET_6007,
                crate::outlets::outlet_verify_on(&bi, &closing, outlet_id.clone())
                    .await
                    .map(drop),
            ),
            (
                "session_create",
                codes::OUTLET_6014,
                crate::outlets::outlet_session_create_on(
                    &bi,
                    &closing,
                    outlet_id.clone(),
                    active_id.clone(),
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "session_invoke",
                codes::OUTLET_6017,
                crate::outlets::outlet_session_invoke_on(
                    &bi,
                    &closing,
                    "napi-closing-session".to_owned(),
                    input.to_owned(),
                    owner_did.clone(),
                    token.clone(),
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "expose",
                codes::OUTLET_6030,
                crate::outlets::outlet_interface_expose_on(
                    &bi,
                    &closing,
                    outlet_id.clone(),
                    active_id.clone(),
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "accept",
                codes::OUTLET_6032,
                crate::outlets::outlet_interface_accept_on(&bi, &closing, "{}".to_owned())
                    .await
                    .map(drop),
            ),
            (
                "stream_open",
                codes::OUTLET_6005,
                crate::outlet_stream::outlet_stream_open_on(
                    &bi,
                    &closing,
                    outlet_id.clone(),
                    input.to_owned(),
                    owner_did.clone(),
                    token.clone(),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "cross_context_saga caller",
                codes::OUTLET_6010,
                crate::outlets::outlet_invoke_cross_context_saga_on(
                    &bi,
                    &closing,
                    active.context_id(),
                    owner_did.clone(),
                    outlet_id.clone(),
                    input.to_owned(),
                    "0123456789abcdef0123456789abcdef".to_owned(),
                    1,
                    1,
                    None,
                )
                .await
                .map(drop),
            ),
            (
                "cross_context_saga target",
                codes::OUTLET_6011,
                crate::outlets::outlet_invoke_cross_context_saga_on(
                    &bi,
                    &active,
                    closing.context_id(),
                    owner_did.clone(),
                    outlet_id.clone(),
                    input.to_owned(),
                    "0123456789abcdef0123456789abcdef".to_owned(),
                    1,
                    1,
                    None,
                )
                .await
                .map(drop),
            ),
        ];
        for (call, code, result) in results {
            let Err(err) = result else {
                panic!("{call} must refuse a closing context");
            };
            let text = err.to_string();
            assert!(
                text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD) && text.contains(code),
                "{call} must refuse with the withheld text and {code}: {text}"
            );
            assert!(
                !text.to_lowercase().contains("closing") && !text.contains(&closing_id),
                "{call} must name neither the lifecycle state nor the context id: {text}"
            );
        }
    }

    /// Both saga exports take the target as a context id and resolve it on the
    /// instance that holds the source handle: an id only another instance
    /// holds, and an id no instance holds, refuse with a context error
    /// `SCP-OUTLET-6011`, the class and code the `PyO3` and `UniFFI` bridges
    /// raise.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cross_context_sagas_refuse_a_target_id_this_instance_does_not_hold() {
        let creator = "did:dht:z6MkNapiSagaUnheldTarget";
        let scp = crate::scp::Scp::new_in_memory_for_test();
        let bi = Arc::clone(&scp.inner);
        let source_id = format!("napi-saga-source-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_for_test(&bi, &source_id, creator)
            .await
            .expect("test supervisor context creation must succeed");
        let source = active_handle_for(&bi, &source_id, creator);

        let other = crate::scp::Scp::new_in_memory_for_test();
        let other_id = format!("napi-saga-other-instance-{}", uuid::Uuid::new_v4());
        crate::runtime::create_supervisor_context_for_test(&other.inner, &other_id, creator)
            .await
            .expect("test supervisor context creation must succeed");
        let unheld_id = format!("napi-saga-unheld-{}", uuid::Uuid::new_v4());

        let outlet_id = scp_ffi_common::outlet_id::generate_outlet_id("napi-saga-unheld-probe");
        let input = r#"{"a":"x","b":1}"#;
        let nonce = "0123456789abcdef0123456789abcdef";
        for target in [other_id, unheld_id] {
            let unary = crate::outlets::outlet_invoke_cross_context_saga_on(
                &bi,
                &source,
                target.clone(),
                creator.to_owned(),
                outlet_id.clone(),
                input.to_owned(),
                nonce.to_owned(),
                1,
                1,
                None,
            )
            .await
            .map(drop);
            let streaming = Box::pin(crate::outlet_stream::outlet_streaming_saga_open_on(
                &bi,
                &source,
                target.clone(),
                creator.to_owned(),
                outlet_id.clone(),
                input.to_owned(),
                nonce.to_owned(),
                1,
                1,
                "eyJhbGciOiJFZERTQSJ9.eyJ0ZXN0Ijp0cnVlfQ.placeholder-not-validated".to_owned(),
                None,
                None,
                None,
                None,
            ))
            .await
            .map(drop);
            for (call, result) in [("unary saga", unary), ("streaming saga", streaming)] {
                let Err(err) = result else {
                    panic!("the {call} must refuse target '{target}'");
                };
                let text = err.to_string();
                assert!(
                    text.contains(&format!("[{}] context error", codes::OUTLET_6011)),
                    "the {call} must refuse target '{target}' with a context error \
                     SCP-OUTLET-6011: {text}"
                );
            }
        }
        assert!(
            bi.outlet_streaming_saga_registry.is_empty(),
            "a refused open must hand out no receiver"
        );
    }

    /// `outlet_session_close_on` on a context with no `UcanContextState` on this
    /// bridge instance reports `SCP-OUTLET-6021` and builds no registry entry.
    ///
    /// The call carries no lifecycle gate and authorizes nothing; building the
    /// entry would resurrect per-context state `context_close_on` released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_close_without_bridge_state_builds_none() {
        let bi = Arc::new(crate::runtime::NapiBridgeInstance::new_napi());
        let ctx_id = format!("napi-session-close-no-state-{}", uuid::Uuid::new_v4());
        let creator = "did:key:z6MkNapiSessionCloseNoState";
        let handle = active_handle_for(&bi, &ctx_id, creator);
        assert!(!crate::runtime::ucan_registry(&bi).contains_key(&ctx_id));

        let err =
            crate::outlets::outlet_session_close_on(&bi, &handle, "napi-no-session".to_owned())
                .expect_err("a context with no bridge state holds no session");
        assert!(
            err.to_string().contains(codes::OUTLET_6021),
            "session close reported: {err}"
        );
        assert!(
            !crate::runtime::ucan_registry(&bi).contains_key(&ctx_id),
            "session close must not build bridge state"
        );
    }

    /// `Scp::suspend` writes every context's snapshot when the calling thread
    /// runs no tokio runtime. The test drives the async method on the bridge
    /// runtime from a plain test thread, as napi-rs does for a JavaScript
    /// caller, after deleting the context's stored snapshot, so only the
    /// suspend's flush can put it back.
    #[cfg(feature = "testing")]
    #[test]
    fn suspend_from_a_thread_with_no_runtime_flushes_every_context() {
        use crate::runtime::{NapiBridgeInstance, SqliteKeyMaterial, StorageConfig};
        use scp_ffi_common::bridge_instance::{BridgeInstanceCore as _, ShutdownOutcome};
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "precondition: the test thread runs no tokio runtime"
        );
        let rt = crate::runtime();
        let tmp = tempfile::tempdir().expect("tempdir");
        let scp = crate::scp::Scp {
            inner: Arc::new(
                NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
                    path: tmp.path().to_path_buf(),
                    key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x5Bu8; 32])),
                })
                .expect("SQLCipher open must succeed"),
            ),
        };
        let bi = Arc::clone(&scp.inner);
        let identity = rt
            .block_on(scp.run_identity_create("in_memory".to_owned(), None))
            .expect("identity_create should succeed");
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write"],
            "memoryScope": "full",
        })
        .to_string();
        let handle = rt
            .block_on(super::context_create_on(&bi, &identity, params_json))
            .expect("context_create should succeed");
        let ctx_id = handle.context_id.clone();
        drop(handle);
        let persistence = bi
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

        rt.block_on(scp.run_suspend(napi::bindgen_prelude::BigInt::from(10_000_u64)))
            .expect("suspend must flush and succeed");

        assert!(
            rt.block_on(persistence.load_context(&ctx_id))
                .expect("load_context must succeed")
                .is_some(),
            "suspend must write the context's snapshot"
        );
        assert!(bi.core.is_suspended(), "suspend must take effect");
        drop(persistence);
        drop(identity);
        let outcome = rt.block_on(bi.shutdown(std::time::Duration::from_secs(10)));
        assert!(
            matches!(outcome, Ok(ShutdownOutcome::GracefulWithin { .. })),
            "the shutdown must drain every actor and close the store: {outcome:?}"
        );
    }

    /// A context created on a SQLCipher-backed instance survives a reopen of
    /// the store: its snapshot lands in the caller's chosen backend (spec
    /// §17.6, one chosen backend with derived consumers), so a fresh instance
    /// over the same directory restores it. A process-local snapshot store
    /// would lose the snapshot with the first instance and restore nothing.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sqlite_instance_restores_its_context_after_reopen() {
        use crate::runtime::{NapiBridgeInstance, SqliteKeyMaterial, StorageConfig};
        use scp_ffi_common::bridge_instance::BridgeInstanceCore;
        let tmp = tempfile::tempdir().expect("tempdir");
        let open = || {
            NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
                path: tmp.path().to_path_buf(),
                key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x5Au8; 32])),
            })
            .expect("SQLCipher open must succeed")
        };

        let scp = crate::scp::Scp {
            inner: Arc::new(open()),
        };
        let bi = Arc::clone(&scp.inner);
        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let did = identity.inner.did.clone();
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write"],
            "memoryScope": "full",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");
        let ctx_id = handle.context_id.clone();
        drop(handle);
        drop(identity);
        // The identity's custody outlives the instance, as a platform
        // custody would: restore reopens the creator's wrapping key from it.
        let (_, entry) = bi
            .identity_registry
            .remove(&did)
            .expect("the creator is registered");
        std::sync::Arc::clone(&bi)
            .shutdown(std::time::Duration::from_secs(10))
            .await
            .expect("shutdown must release the store");
        drop(bi);
        drop(scp);

        let reopened = open();
        crate::runtime::register_identity(&reopened, &did, entry);
        crate::runtime::init_supervisor(&reopened, &did);
        let restored_json = super::context_restore_all_on(&reopened)
            .await
            .expect("restore_all must succeed on the reopened store");
        let restored: Vec<String> =
            serde_json::from_str(&restored_json).expect("restore_all returns a JSON array");
        assert_eq!(
            restored,
            vec![ctx_id],
            "the reopened SQLCipher instance must restore the context the first instance created"
        );
    }

    /// A UCAN named in the durable revocation record before a restart is
    /// still refused by `ucan_validate` after one, and a nonce `ucan_validate`
    /// accepted before the restart is still refused as a replay after it.
    ///
    /// Instance A creates a context over a `SQLCipher` store, mints three
    /// tokens, writes a durable revocation record naming the first through
    /// `ucan_durable_state::persist_revocation_list` (no bridge call writes
    /// one until SCP-055 builds the revocation Commit), and validates the
    /// second through the real `ucan_validate_on`. Instance B
    /// reopens the same store, restores the context, and drives
    /// `ucan_validate_on` again: the first token must fail at the revocation
    /// step, the second at the nonce step, and the third, which A never
    /// touched, must pass. Removing the nonce write or the hydration at
    /// registration makes B accept a refused token.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ucan_revocation_and_nonce_survive_a_bridge_instance_restart() {
        use crate::runtime::{NapiBridgeInstance, SqliteKeyMaterial, StorageConfig};
        use scp_ffi_common::bridge_instance::BridgeInstanceCore;
        let tmp = tempfile::tempdir().expect("tempdir");
        let open = || {
            NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
                path: tmp.path().to_path_buf(),
                key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x5Au8; 32])),
            })
            .expect("SQLCipher open must succeed")
        };

        let scp = crate::scp::Scp {
            inner: Arc::new(open()),
        };
        let bi = Arc::clone(&scp.inner);
        let identity = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed");
        let did = identity.inner.did.clone();
        let params_json = serde_json::json!({
            "governance": {"model": "single_admin"},
            "epochRetention": 8,
            "outletRegistrationPolicy": {"rules": []},
            "ceiling": ["messages:read", "messages:write"],
            "memoryScope": "full",
        })
        .to_string();
        let handle = super::context_create_on(&bi, &identity, params_json)
            .await
            .expect("context_create should succeed");
        let ctx_id = handle.context_id.clone();
        let member = scp
            .run_identity_create("in_memory".to_owned(), None)
            .await
            .expect("identity_create should succeed")
            .inner
            .did
            .clone();
        let capability = format!("scp:ctx:{ctx_id}/messages:read");

        let mut tokens = Vec::new();
        for _ in 0..3 {
            let token = crate::ucan::ucan_mint_on(
                &bi,
                &handle,
                member.clone(),
                vec!["messages:read".to_owned()],
                None,
                None,
            )
            .await
            .expect("the creator may mint a token in its own context");
            tokens.push(token.encoded());
        }
        let (revoked, used, untouched) = (tokens[0].clone(), tokens[1].clone(), tokens[2].clone());

        // A never presents the revoked token: step 9 records a nonce before
        // step 10 checks revocation, so a presentation here would make B refuse
        // it as a replay and hide whether the revocation survived.
        let mut revocations = scp_core::crypto::ucan::revoke::RevocationList::new(ctx_id.clone());
        revocations.revoke(scp_core::crypto::ucan::revoke::compute_revocation_cid(
            &revoked,
        ));
        let crate::runtime::ProtocolRepoVariant::Sqlite(repo) =
            crate::runtime::protocol_repository(&bi)
        else {
            panic!("instance A opened a SQLCipher store");
        };
        scp_ffi_common::ucan_durable_state::persist_revocation_list(
            repo.storage(),
            &ctx_id,
            &revocations,
        )
        .await
        .expect("the durable revocation record must land");
        crate::ucan::ucan_validate_on(
            &bi,
            &handle,
            used.clone(),
            capability.clone(),
            member.clone(),
            None,
        )
        .await
        .expect("an unrevoked token validates on A");

        drop(handle);
        drop(identity);
        // The identity's custody outlives the instance, as a platform
        // custody would: restore reopens the creator's wrapping key from it.
        let (_, entry) = bi
            .identity_registry
            .remove(&did)
            .expect("the creator is registered");
        std::sync::Arc::clone(&bi)
            .shutdown(std::time::Duration::from_secs(10))
            .await
            .expect("shutdown must release the store");
        drop(bi);
        drop(scp);

        let reopened = Arc::new(open());
        crate::runtime::register_identity(&reopened, &did, entry);
        crate::runtime::init_supervisor(&reopened, &did);
        // A restarted process resolves the issuer's DID document through the
        // resolver an identity call attaches; B makes no identity call.
        crate::identity::ensure_did_resolver_initialized_on(&reopened)
            .expect("resolver initialization must succeed on B");
        let restored_json = super::context_restore_all_on(&reopened)
            .await
            .expect("restore_all must succeed on the reopened store");
        assert!(
            restored_json.contains(&ctx_id),
            "the reopened instance must restore the context: {restored_json}"
        );
        assert!(
            !crate::runtime::ucan_registry(&reopened).contains_key(&ctx_id),
            "instance B starts with no per-context UCAN state"
        );
        let handle_b = active_handle_for(&reopened, &ctx_id, &did);

        let err = crate::ucan::ucan_validate_on(
            &reopened,
            &handle_b,
            revoked,
            capability.clone(),
            member.clone(),
            None,
        )
        .await
        .expect_err("a token revoked before the restart must stay revoked after it");
        assert!(
            err.to_string().contains("token revoked"),
            "B reported: {err}"
        );

        let err = crate::ucan::ucan_validate_on(
            &reopened,
            &handle_b,
            used,
            capability.clone(),
            member.clone(),
            None,
        )
        .await
        .expect_err("a nonce accepted before the restart must stay used after it");
        assert!(
            err.to_string().contains("nonce reused"),
            "B reported: {err}"
        );

        crate::ucan::ucan_validate_on(&reopened, &handle_b, untouched, capability, member, None)
            .await
            .expect("a token nobody revoked or presented still validates after the restart");

        // The restored actor writes through the SQLCipher connection, so B
        // drains it and closes the store before the test returns.
        drop(handle_b);
        reopened
            .shutdown(std::time::Duration::from_secs(10))
            .await
            .expect("B's shutdown must release the store");
    }

    /// Process exit without a completed shutdown (spec §17.6, Connections at
    /// Process Exit). Each test re-runs itself in child processes of this
    /// test binary; a child builds an instance whose context actors write
    /// through its `SQLCipher` store, leaves them running, and returns from its
    /// test, so the process exits while they write. The instance's
    /// connection fence must fence every connection before `SQLCipher`'s and
    /// libcrypto's exit teardown, so every child exits 0.
    #[cfg(feature = "testing")]
    mod exit_without_shutdown {
        use scp_ffi_common::bridge_instance::BridgeInstanceCore as _;
        use std::sync::Arc;

        /// Carries the case into a child process.
        const CASE_VAR: &str = "SCP_NAPI_EXIT_CASE";
        /// Carries the parent's temporary directory into a child process.
        const DIR_VAR: &str = "SCP_NAPI_EXIT_DIR";
        /// Child processes per case.
        const RUNS: usize = 200;
        /// Child processes that run at once.
        const PARALLEL: usize = 8;

        /// An instance over a `SQLCipher` store in a fresh directory under
        /// `parent`, with two contexts created, flushed, despawned, and
        /// restored, so their actors run and write through the store.
        fn instance_with_restored_contexts(
            parent: &std::path::Path,
        ) -> Arc<crate::runtime::NapiBridgeInstance> {
            use crate::runtime::{NapiBridgeInstance, SqliteKeyMaterial, StorageConfig};
            let rt = crate::runtime();
            let dir = tempfile::tempdir_in(parent).expect("tempdir");
            let scp = crate::scp::Scp {
                inner: Arc::new(
                    NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
                        path: dir.keep(),
                        key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x5Cu8; 32])),
                    })
                    .expect("SQLCipher open must succeed"),
                ),
            };
            let bi = Arc::clone(&scp.inner);
            let identity = rt
                .block_on(scp.run_identity_create("in_memory".to_owned(), None))
                .expect("identity_create should succeed");
            let params_json = serde_json::json!({
                "governance": {"model": "single_admin"},
                "epochRetention": 8,
                "outletRegistrationPolicy": {"rules": []},
                "ceiling": ["messages:read", "messages:write"],
                "memoryScope": "full",
            })
            .to_string();
            for _ in 0..2 {
                let handle = rt
                    .block_on(super::super::context_create_on(
                        &bi,
                        &identity,
                        params_json.clone(),
                    ))
                    .expect("context_create should succeed");
                // The instance attaches its supervisor on its first context.
                let sup = Arc::clone(crate::runtime::supervisor(&bi).expect("supervisor"));
                rt.block_on(sup.flush_all_contexts())
                    .expect("flush_all_contexts must succeed");
                rt.block_on(sup.despawn_actor(&handle.context_id));
            }
            let restored = rt
                .block_on(super::super::context_restore_all_on(&bi))
                .expect("restore_all must succeed");
            assert_ne!(restored, "[]", "the contexts must restore");
            drop(identity);
            drop(scp);
            bi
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
                let bi = instance_with_restored_contexts(std::path::Path::new(&parent));
                let outcome =
                    crate::runtime().block_on(bi.shutdown(std::time::Duration::from_millis(1)));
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
