//! Context lifecycle types for SCP.
//!
//! This module implements the context lifecycle as a seven-state finite state
//! machine: `Creating -> Active -> Closing -> Closed`, with `Expired` as a
//! terminal state reachable from `Active` when TTL elapses, and
//! `MigratingOut -> Tombstoned` as the migration path from `Active`.
//! See ADR-008 in `.docs/adrs/phase-2.md` and spec §5.11A.
//!
//! # Types
//!
//! - [`ContextState`] -- The seven lifecycle states.
//! - [`ContextHandle`] -- Thread-safe handle to a context, holding state and
//!   parameters. `Send + Sync` via interior `Arc<ArcSwap<_>>`.
//! - [`ContextError`] -- Error type for context operations.
//! - [`ContextParams`] -- Full context configuration (re-exported from
//!   [`params`]).
//!
//! # State Machine
//!
//! The [`state_machine::transition`](scp_protocol::context::state_machine::transition) function validates state transitions and
//! returns the new state or an error. It is pure -- no side effects. The
//! Context Manager (SCP-019/020) is responsible for executing side effects.
//!
//! # Concurrency
//!
//! All public handle types are `Send + Sync`. The cached lifecycle state is
//! held in a lock-free `arc_swap::ArcSwap<ContextState>`: reads
//! ([`ContextHandle::state`]) are a lock-free atomic load. The cell is shared
//! cross-thread and written by more than one party (the owning per-context
//! actor's command loop and the off-actor FFI finalize path, ADR-049 §10), so
//! writes ([`ContextHandle::transition_to`]) validate then commit through a
//! compare-and-swap retry loop — making read-validate-write atomic under any
//! number of concurrent writers. See `.docs/standards/sdk-common.md`
//! Concurrency Model.

pub mod actor;
pub mod app_sandbox;
pub mod builder;
pub mod domains;
pub mod export_import;
#[cfg(feature = "context-store")]
pub mod host;
pub mod manager_methods;
pub mod params_validation;
pub mod persistence;
pub mod providers;
pub mod push_routes;
pub mod restored_crypto;
pub mod shared;
pub mod snapshot;
pub mod state;
#[cfg(feature = "context-store")]
pub mod store;
pub mod supervisor;
pub mod ttl;

pub mod outlets;

use std::sync::Arc;

use arc_swap::ArcSwap;

use scp_protocol::context::params;
use scp_protocol::context::{ContextError, ContextParams, ContextState, GenesisParams, transition};

// §7.3.8: the caveat/CID coupling type the FFI bridges mint from the validated
// invocation UCAN and thread into `Supervisor::invoke_outlet_with_economy`.
pub use crate::context::outlets::invoke::InvocationCaveatBinding;
// §10.7.1: the per-context reply `PushCommand::Routes` carries. The enclosing
// `push_helpers` module is `pub(crate)`; the public command enum names this type.
pub use crate::context::push_routes::ContextPushRoutes;
// ADR-029 §2 push-wake pull mode: the per-context reply
// `PushCommand::WakeTarget` carries.
pub use crate::context::push_routes::ContextWakeTarget;

// ---------------------------------------------------------------------------
// ContextHandle
// ---------------------------------------------------------------------------

/// Thread-safe handle to an SCP context.
///
/// `ContextHandle` holds the context's identity, lifecycle state, and creation
/// parameters. It is `Send + Sync` -- safe to share across threads and async
/// tasks. The lifecycle state lives in a lock-free
/// `arc_swap::ArcSwap<ContextState>`: reads are atomic loads. The cell is
/// shared cross-thread and written by more than one party — the owning
/// per-context actor's command loop and the off-actor FFI finalize path both
/// call [`transition_to`](ContextHandle::transition_to) on clones that share
/// the same `Arc<ArcSwap<ContextState>>`. Transitions are therefore committed
/// with a compare-and-swap retry loop so read-validate-write is atomic under
/// any number of writers (ADR-049 §10).
///
/// The handle does not own the MLS group, event log, or transport connections.
/// Those are managed by the Context Manager (SCP-019/020).
///
/// # Examples
///
/// ```
/// use scp_runtime_core::context::ContextHandle;
/// use scp_protocol::context::{ContextParams, ContextState, GenesisParams};
///
/// let genesis = GenesisParams::encode(&ContextParams::for_test())?;
/// let handle = ContextHandle::new("ctx-001".to_owned(), genesis);
/// # Ok::<(), scp_protocol::context::ContextParamsWireError>(())
/// ```
#[derive(Debug, Clone)]
pub struct ContextHandle {
    /// Unique identifier for this context.
    context_id: String,
    /// Creation-time parameters with the bytes `c` they were written as or
    /// read from (spec 05 §5.12.3.5). Immutable after creation: an invitation
    /// bundle and a snapshot carry these bytes unchanged. Shared, because a
    /// handle clone never changes them and every clone would otherwise copy
    /// a second `ContextParams`.
    genesis: Arc<GenesisParams>,
    /// The genesis parameters with the members governance changed since
    /// genesis applied ([`GovernedParams`]); every reader of the context's
    /// current parameters reads this value.
    params: ContextParams,
    /// Cached lifecycle state in a lock-free `ArcSwap` for `Send + Sync`
    /// interior mutability. Reads are atomic loads; transitions atomically
    /// store the validated next state. Clone-shared across handle clones so
    /// the FFI mutating path (`transition_to` through `&self`) and the close
    /// path observe the same cell.
    inner: Arc<ArcSwap<ContextState>>,
}

/// The members of a context's parameters that governance changes after
/// genesis.
///
/// §5.10 promotion sets `memory_scope` to `Full` and clears `ttl`, and an
/// executed `ModifyPseudonymRotationPolicy` replaces `pseudonym_rotation`
/// (ADR-031 amendment of 2026-10-12).
///
/// The genesis bytes `c` never change (spec 05 §5.12.3.5), so a snapshot
/// stores these values beside `c` and restore applies them to the parameters
/// `c` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GovernedParams {
    /// The memory scope in effect.
    pub memory_scope: params::MemoryScope,
    /// The TTL in effect; `None` for a context created without one or
    /// promoted.
    pub ttl: Option<std::time::Duration>,
    /// The pseudonym rotation policy in effect.
    pub pseudonym_rotation: Option<params::PseudonymRotationPolicy>,
}

impl GovernedParams {
    /// The governed values of `params`.
    #[must_use]
    pub const fn of(params: &ContextParams) -> Self {
        Self {
            memory_scope: params.memory_scope,
            ttl: params.ttl,
            pseudonym_rotation: params.pseudonym_rotation,
        }
    }

    /// Writes these values into `params`.
    pub const fn apply_to(&self, params: &mut ContextParams) {
        params.memory_scope = self.memory_scope;
        params.ttl = self.ttl;
        params.pseudonym_rotation = self.pseudonym_rotation;
    }
}

impl ContextHandle {
    /// Creates a new context handle in the [`Creating`](ContextState::Creating)
    /// state.
    ///
    /// The context starts in `Creating` and must transition to `Active` after
    /// MLS group formation and parameter validation complete.
    #[must_use]
    pub fn new(context_id: String, genesis: GenesisParams) -> Self {
        let params = genesis.params().clone();
        Self {
            context_id,
            genesis: Arc::new(genesis),
            params,
            inner: Arc::new(ArcSwap::from_pointee(ContextState::Creating)),
        }
    }

    /// Creates a handle for a restored or imported context: its genesis
    /// parameters `c` and the values governance had changed when its
    /// snapshot was taken.
    #[must_use]
    pub fn restored(context_id: String, genesis: GenesisParams, governed: &GovernedParams) -> Self {
        let mut handle = Self::new(context_id, genesis);
        governed.apply_to(&mut handle.params);
        handle
    }

    /// Returns the context's unique identifier.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the context's current parameters: the genesis parameters
    /// with every value governance changed since genesis applied.
    #[must_use]
    pub const fn params(&self) -> &ContextParams {
        &self.params
    }

    /// The values governance changed since genesis, which a snapshot stores
    /// beside the genesis bytes `c`.
    #[must_use]
    pub const fn governed(&self) -> GovernedParams {
        GovernedParams::of(&self.params)
    }

    /// Returns the context's genesis parameters with their bytes `c`, the
    /// value an invitation bundle and a snapshot carry unchanged.
    #[must_use]
    pub fn genesis(&self) -> &GenesisParams {
        &self.genesis
    }

    /// Applies the spec §5.10 promotion mutation to `ContextParams`: memory scope
    /// transitions to `Full` AND the TTL is REMOVED (`ttl = None`). This is the
    /// only spec-authorized mutation of `ContextParams` after creation —
    /// promotion changes the opt-in contract from ephemeral to persistent, and a
    /// promoted context is permanent (no TTL).
    ///
    /// Clearing `ttl` here is the prune-immune promotion authority for the
    /// single-source TTL-deadline invariant (ADR-049 §9): `convergent_ttl_deadline`
    /// reads `params.ttl == None` as "promoted ⇒ no arm", so the promotion signal
    /// lives in the persisted snapshot params, NOT the prunable `ContextPromoted`
    /// event-log leaf (which remains only as the promotion RECORD).
    pub const fn promote_params(&mut self) {
        self.params.memory_scope = params::MemoryScope::Full;
        self.params.ttl = None;
    }

    /// Replaces `ContextParams.pseudonym_rotation` with an executed
    /// `ModifyPseudonymRotationPolicy` value (ADR-031 amendment of 2026-10-12;
    /// spec 09 §9.10.4.1). The caller validates `policy` first; `None`
    /// disables rotation and freezes each member's current routing ID.
    pub const fn set_pseudonym_rotation(
        &mut self,
        policy: Option<params::PseudonymRotationPolicy>,
    ) {
        self.params.pseudonym_rotation = policy;
    }

    /// Returns the context's current lifecycle state.
    ///
    /// A lock-free atomic load of the cached state (ADR-049 §10).
    #[must_use]
    pub fn state(&self) -> ContextState {
        ContextState::clone(&self.inner.load())
    }

    /// Attempts to transition the context to a new state.
    ///
    /// Validates the transition via [`state_machine::transition`](scp_protocol::context::state_machine::transition) and applies
    /// it atomically if valid. Returns the new state on success.
    ///
    /// # Concurrency
    ///
    /// The state cell is shared cross-thread: it is written both by the
    /// owning per-context actor's command loop (e.g. TTL expiry ->
    /// `Expired`, close -> `Closing`) and off-actor through the FFI
    /// finalize path, which persists a clone of this handle and calls
    /// `transition_to(&Closing)` on it (`napi/context.rs`
    /// `context_finalize_close_on`). Because `ContextHandle` is `Clone` and
    /// every clone shares the same `Arc<ArcSwap<ContextState>>`, a naive
    /// load-validate-store would let two writers race: one could validate
    /// against a state the other has already replaced and blindly store an
    /// invalid edge (e.g. `Expired -> Closing`).
    ///
    /// This method therefore uses a compare-and-swap retry loop: it
    /// validates against the *live* loaded state and only commits if the
    /// cell has not moved since the load. If another writer intervened, it
    /// retries against the fresh state. This makes read-validate-write
    /// atomic under any number of concurrent writers — a rejected
    /// transition never lands, and no committed update is ever lost.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::InvalidTransition`] if the transition is not
    /// permitted by the lifecycle state machine.
    pub fn transition_to(&self, target: &ContextState) -> Result<ContextState, ContextError> {
        loop {
            let current = self.inner.load();
            // Validate against the LIVE state; propagate a rejected edge as Err
            // without ever storing.
            let new_state = transition(&current, target)?;
            let previous = self
                .inner
                .compare_and_swap(&current, Arc::new(new_state.clone()));
            // `compare_and_swap` swaps only if the cell still held the pointer we
            // loaded; the returned guard is the value that was in the cell. When
            // it points at the same allocation we validated against, the swap
            // committed. Compare by data-pointer identity (both guards deref into
            // their backing `Arc<ContextState>` allocation).
            if std::ptr::eq(
                std::ptr::from_ref::<ContextState>(&previous),
                std::ptr::from_ref::<ContextState>(&current),
            ) {
                return Ok(new_state);
            }
            // Another writer moved the cell between load and swap; retry so the
            // validation is never stale.
        }
    }
}

// ---------------------------------------------------------------------------
// Compile-time Send + Sync assertions
// ---------------------------------------------------------------------------

/// Compile-time assertion that all public handle types are `Send + Sync`.
///
/// This function is never called at runtime. Its sole purpose is to cause a
/// compilation error if any of the listed types fail to implement `Send + Sync`.
const fn _assert_send_sync() {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ContextHandle>();
    assert_send_sync::<ContextState>();
    assert_send_sync::<ContextParams>();
}

// ---------------------------------------------------------------------------
// Test-only convenience: build a Supervisor with providers + no-op
// persistence (ADR-049 §15).
// ---------------------------------------------------------------------------

/// Constructs a fresh test-only [`supervisor::Supervisor`].
///
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_protocol::context::ContextMode;

    #[tokio::test]
    async fn context_handle_starts_in_creating_state() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        assert_eq!(handle.state(), ContextState::Creating);
    }

    #[tokio::test]
    async fn context_handle_context_id() {
        let handle = ContextHandle::new(
            "ctx-42".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        assert_eq!(handle.context_id(), "ctx-42");
    }

    #[tokio::test]
    async fn context_handle_params() {
        let params = ContextParams {
            mode: ContextMode::Broadcast,
            ..ContextParams::for_test()
        };
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
        );
        assert_eq!(*handle.params(), params);
    }

    #[tokio::test]
    async fn context_handle_transition_creating_to_active() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        let result = handle.transition_to(&ContextState::Active);
        assert_eq!(result.ok(), Some(ContextState::Active));
        assert_eq!(handle.state(), ContextState::Active);
    }

    #[tokio::test]
    async fn context_handle_full_lifecycle() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );

        // Creating -> Active
        let result = handle.transition_to(&ContextState::Active);
        assert!(result.is_ok());
        assert_eq!(handle.state(), ContextState::Active);

        // Active -> Closing
        let result = handle.transition_to(&ContextState::Closing);
        assert!(result.is_ok());
        assert_eq!(handle.state(), ContextState::Closing);

        // Closing -> Closed
        let result = handle.transition_to(&ContextState::Closed);
        assert!(result.is_ok());
        assert_eq!(handle.state(), ContextState::Closed);
    }

    #[tokio::test]
    async fn context_handle_expiry_lifecycle() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );

        // Creating -> Active
        let result = handle.transition_to(&ContextState::Active);
        assert!(result.is_ok());

        // Active -> Expired
        let result = handle.transition_to(&ContextState::Expired);
        assert!(result.is_ok());
        assert_eq!(handle.state(), ContextState::Expired);
    }

    #[tokio::test]
    async fn context_handle_invalid_transition_preserves_state() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );

        // Creating -> Closing is invalid
        let result = handle.transition_to(&ContextState::Closing);
        assert!(result.is_err());

        // State should still be Creating
        assert_eq!(handle.state(), ContextState::Creating);
    }

    #[tokio::test]
    async fn context_handle_closed_is_terminal() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        handle.transition_to(&ContextState::Active).ok();
        handle.transition_to(&ContextState::Closing).ok();
        handle.transition_to(&ContextState::Closed).ok();

        // Closed -> Active is invalid
        let result = handle.transition_to(&ContextState::Active);
        assert!(result.is_err());
        assert_eq!(handle.state(), ContextState::Closed);
    }

    #[tokio::test]
    async fn context_handle_expired_is_terminal() {
        let handle = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        handle.transition_to(&ContextState::Active).ok();
        handle.transition_to(&ContextState::Expired).ok();

        // Expired -> Active is invalid
        let result = handle.transition_to(&ContextState::Active);
        assert!(result.is_err());
        assert_eq!(handle.state(), ContextState::Expired);
    }

    #[tokio::test]
    async fn context_handle_clone_shares_state() {
        let handle1 = ContextHandle::new(
            "ctx-1".to_owned(),
            scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
                .expect("genesis c"),
        );
        let handle2 = handle1.clone();

        // Transition via handle1.
        handle1.transition_to(&ContextState::Active).ok();

        // handle2 should see the new state.
        assert_eq!(handle2.state(), ContextState::Active);
    }

    #[test]
    fn context_state_display() {
        assert_eq!(format!("{}", ContextState::Creating), "Creating");
        assert_eq!(format!("{}", ContextState::Active), "Active");
        assert_eq!(format!("{}", ContextState::Closing), "Closing");
        assert_eq!(format!("{}", ContextState::Closed), "Closed");
        assert_eq!(format!("{}", ContextState::Expired), "Expired");
    }

    #[test]
    fn context_state_serialization_roundtrip() {
        let states = [
            ContextState::Creating,
            ContextState::Active,
            ContextState::Closing,
            ContextState::Closed,
            ContextState::Expired,
        ];
        for state in &states {
            let json = serde_json::to_string(state).ok();
            assert!(json.is_some(), "serialization failed for {state}");
            let deserialized: Result<ContextState, _> =
                serde_json::from_str(json.as_deref().unwrap_or(""));
            assert_eq!(
                deserialized.ok().as_ref(),
                Some(state),
                "roundtrip failed for {state}"
            );
        }
    }

    #[test]
    fn context_error_display_messages() {
        let err = ContextError::InvalidTransition {
            from: ContextState::Closed,
            to: ContextState::Active,
        };
        assert_eq!(
            format!("{err}"),
            "invalid context state transition from Closed to Active"
        );

        let err = ContextError::CeilingImmutable;
        assert_eq!(
            format!("{err}"),
            "capability ceiling is immutable and cannot be modified"
        );

        let err = ContextError::ContextNotActive;
        assert_eq!(format!("{err}"), "context is not in Active state");

        let err = ContextError::ContextClosed;
        assert_eq!(format!("{err}"), "context is closed");

        let err = ContextError::ContextExpired;
        assert_eq!(format!("{err}"), "context has expired");
    }

    /// Compile-time test: `ContextHandle` is `Send + Sync`.
    /// This test does not run any code -- it only needs to compile.
    #[test]
    fn handle_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ContextHandle>();
        assert_send_sync::<ContextState>();
        assert_send_sync::<ContextParams>();
    }
}
