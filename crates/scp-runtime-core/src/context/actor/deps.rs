//! `ActorDeps` — the non-state resources a `ContextActor` holds.
//!
//! # Clippy allows
//!
//! `doc_markdown` / `too_long_first_doc_paragraph` — doc prose cites
//! plan section titles in quoted form.
#![allow(clippy::doc_markdown, clippy::too_long_first_doc_paragraph)]
//!
//! Per ADR-049 §5 and plan §"ActorDeps and SupervisorHandle", `ActorDeps`
//! is capability-reduced: it carries the transport, persistence, event
//! log, MLS/HPKE backends, and a **`SupervisorHandle`** rather than an
//! `Arc<Supervisor>`. Handler code can only reach the supervisor through
//! the handle's narrow API (`start_saga`, read-only accessors); it
//! cannot obtain a sibling actor's handle.
//!
//! This is the mechanical contract that makes "actor A cannot send to
//! actor B directly" a compile-time property. Cross-actor atomicity is
//! saga-only, enforced through the `start_saga` shape.
//!
//! # ADR-049 §15 — collaborator-bundle expansion
//!
//! The ADR-049 actor migration (§15, pre-work for handler body migration)
//! extended the bundle with every cross-cutting collaborator the
//! deleted `ContextManager` handler submodules reached via `self.X`:
//!
//! - `clock` — wall-clock source. Formerly `ContextManager::clock`.
//! - `event_tx` — optional fan-out channel for external `ContextEvent`
//!   subscribers (webhook dispatcher in `scp-node`). Formerly
//!   `ContextManager::event_tx`. `Option` because not every embedder
//!   wires a subscriber; the legacy handler treated `None` as "drop silently."
//! - `key_resolver` — DID → Ed25519 verifying-key map used by UCAN /
//!   governance vote verification. Formerly `ContextManager::key_resolver`.
//! - `payment_adapter` — optional economy adapter for the 9-step paid
//!   action flow (spec §19.2.2). Formerly
//!   `ContextManager::payment_adapter`. `Option` because "free context"
//!   is a valid configuration.
//!
//! # ADR-049 §15 — actor-owned-state expansion
//!
//! The ADR-049 actor migration (§15, actor-owned-state infrastructure) adds one
//! additional cross-cutting collaborator that handler bodies needed once
//! they stopped delegating to the legacy manager:
//!
//! - `local_dids` — `Arc<ArcSwap<HashSet<DID>>>`. Formerly
//!   `ContextManager::local_dids` (`RwLock<HashSet<DID>>`). Rewritten to
//!   `ArcSwap` here because the read path is on the hot path of every
//!   `deliver_incoming` (resolve local member for sender-key layer) —
//!   `ArcSwap::load` is lock-free. Supervisor-scoped on the post-
//!   refactor side; wired at actor-spawn time by the supervisor cloning
//!   its own `Arc`.
//!
//! # `storage` is NOT on the bundle
//!
//! The [`scp_platform::Storage`] trait uses `impl Future` in its
//! associated methods, so it is not dyn-compatible — `Arc<dyn Storage>`
//! fails to compile. Every production carrier of `Storage` is generic
//! over `S: Storage` (see `ProtocolRepositorySagaJournal<S>`,
//! `ProtocolRepository<S>`). Embedding a generic in `ActorDeps` would
//! require parameterizing every handler signature over `S`, which is a
//! non-additive restructure out of scope for the ADR-049 actor migration (§15).
//!
//! Handler bodies that need raw byte-blob storage (saga evidence, KP
//! store blobs) reach it through the specific bridge that already
//! owns a concrete `Arc<S>` — e.g. [`ActorDeps::persistence`] (typed
//! `ContextSnapshot` persistence), or the
//! [`KeyPackageStoreHandle`]
//! inside the bundle. No handler currently needs `dyn Storage`
//! directly; if one ever does, the path is a focused generic
//! parameterization, not a dyn-trait field here.
//!
//! Fields explicitly **not** added here:
//!
//! - `standing_contexts` — supervisor-scoped state reachable through
//!   `SupervisorHandle::standing_peer()` per ADR §2.
//! - `contexts` — cross-actor reads are banned by the
//!   capability contract (ADR §2: "Never ContextActor → ContextActor
//!   directly"). Cross-context work goes through
//!   `SupervisorHandle::start_saga`.
//! - `consequence_rules` — per-context state stored in `PerContextState`,
//!   not a cross-cutting dep.
//!
//! These `ActorDeps` fields are wired on the supervisor side at
//! actor-spawn time and read directly by the handler bodies — e.g.
//! `deps.event_tx` in governance, `deps.payment_adapter` in saga, and
//! `deps.local_dids` in queries. The former `view.manager().foo`
//! indirection and the legacy manager it reached through are gone.

use std::collections::HashSet;
use std::sync::Arc;

use arc_swap::ArcSwap;
use scp_clock::Clock;
use scp_did::DID;
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::context::membership::ContextEvent;

use crate::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use crate::context::persistence::ContextPersistence;
use crate::context::supervisor::handle::SupervisorHandle;
use crate::context::supervisor::identity_capability::OwnedIdentityDid;
use crate::context::supervisor::key_package_actor::KeyPackageStoreHandle;
use crate::crypto::mls::provider::NodeMlsFactory;
use scp_runtime_types::crypto::mls::backend::MlsBackend;
use scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter;
use scp_runtime_types::economy::adapter::PaymentAdapterDyn;

// ---------------------------------------------------------------------------
// ActorDeps
// ---------------------------------------------------------------------------

/// Non-state resources held by a `ContextActor`. Moved into the actor
/// task at spawn time; never re-exposed outside the actor's scope.
///
/// Construction is delegated to `Supervisor::spawn_actor` which assembles
/// a `SupervisorHandle` and KP-store handle scoped to the actor's owning
/// identity before handing the bundle to the actor task.
///
/// **Non-clone.** The bundle is passed by value into `tokio::spawn`; it
/// cannot be cloned because [`KeyPackageStoreHandle`] is clone but the
/// overall ownership discipline treats `ActorDeps` as single-owner. If a
/// handler ever needs to re-dispatch through the handle set it should
/// hold its own clones of the individual handles.
pub struct ActorDeps {
    /// MLS crypto provider — the group **birth/restore seam** (ADR-049 §15).
    ///
    /// Post-PR-7 (SCP-CRYPTOMOVE-001) the steady-state per-context MLS group +
    /// sender-key state is **owned by the actor** — it lives on
    /// [`ContextCryptoState`](crate::context::actor::state::ContextCryptoState)
    /// inside
    /// [`PerContextState`](crate::context::actor::state::PerContextState), and
    /// per-context crypto reads/writes go through the actor's inherent crypto
    /// methods (`seal` / `open` / `rotate_sender_key` / `advance_epoch` /
    /// `add_member`), never back through this provider. The atomic crypto move
    /// `take`s the freshly-built state off this provider onto the actor, after
    /// which a `take` on an already-taken context fails closed ("context state
    /// owned by actor").
    ///
    /// What remains here is the work the actor delegates at spawn/birth time:
    /// group birth/restore at the Create/Join seam (`create_mls_group` /
    /// `add_member`, and `restore_crypto_state` returning owned material — §15
    /// keeps these permitted provider calls after PR-7), plus the
    /// supervisor-owned Class-M epoch/replay floors, which must outlive the
    /// actor-task unwind (ADR-049 Decision 9). Cloned into each actor's
    /// `ActorDeps` at spawn time.
    pub crypto: Arc<NodeMlsFactory>,
    /// Transport provider (relay, subscription, publish).
    pub transport: Arc<dyn ContextTransportProvider>,
    /// Context snapshot persistence backend.
    pub persistence: Arc<dyn ContextPersistence>,
    /// Merkle event log backend.
    pub event_log: Arc<dyn ContextEventLogProvider>,
    /// Capability-reduced supervisor view. No `ContextActorHandle`
    /// accessor — cross-context work goes through
    /// [`SupervisorHandle::start_saga`].
    pub supervisor: SupervisorHandle,
    /// This actor's owning identity's `KeyPackageStoreActor` handle.
    /// `pub` because `handlers/lifecycle.rs` will call its reserve /
    /// confirm API at Welcome-processing time.
    pub key_package_store: KeyPackageStoreHandle,
    /// MLS primitives backend (stateless).
    pub mls: Arc<dyn MlsBackend>,
    /// OpenMLS `StorageProvider` adapter (shared across actors; each
    /// actor's `OpenMlsBackend` is per-actor but reads/writes the same
    /// underlying KV via this adapter).
    pub mls_storage: Arc<dyn OpenMlsStorageAdapter>,
    /// Wall-clock source. Formerly `ContextManager::clock`
    /// (`Arc<dyn scp_clock::Clock>`, default
    /// [`scp_clock::SystemClock`]). Every handler that computes
    /// pricing windows, velocity tracking, TTL comparisons, UCAN expiry
    /// checks, or rate-limit buckets reads the clock — concentrating it
    /// in `ActorDeps` removes the per-handler plumbing required if each
    /// callsite re-derived it from the supervisor.
    pub clock: Arc<dyn Clock>,
    /// The Supervisor's one snapshot writer (ADR-049 §9): every write in
    /// [`crate::context::snapshot`] takes its context's turn through it, so a
    /// write whose caller dropped its future still lands before the next
    /// write of that context, from this actor or a later generation.
    pub snapshot_writer: crate::context::snapshot::SnapshotWriter,
    /// Optional fan-out channel for `(context_id, ContextEvent)` pairs
    /// sent to external subscribers (the webhook dispatcher in
    /// `scp-node`, SDK event streams). Formerly
    /// `ContextManager::event_tx`. `None` in embedders that do not
    /// subscribe to context events — handlers check `Option::is_some`
    /// before sending and drop silently otherwise, matching the legacy behavior.
    ///
    /// Lagging receivers lose events (bounded channel) — delivery is
    /// best-effort.
    pub event_tx: Option<tokio::sync::broadcast::Sender<(String, ContextEvent)>>,
    /// DID → Ed25519 verifying-key resolver used by governance vote
    /// verification (spec §5.9, ADR-031) and UCAN proof validation.
    /// Formerly `ContextManager::key_resolver` (typealias
    /// `Arc<dyn Fn(&DID) -> Option<VerifyingKey> + Send + Sync>`).
    pub key_resolver: KeyResolver,
    /// Optional economy adapter for the 9-step paid action flow
    /// (spec §19.2.2). Formerly `ContextManager::payment_adapter`.
    /// `None` for "free context" configurations — handlers skip the
    /// escrow path and fall through to budget-only enforcement.
    pub payment_adapter: Option<Arc<dyn PaymentAdapterDyn>>,
    /// DIDs controlled by the local node/SDK. `ArcSwap` for lock-free
    /// reads on every `deliver_incoming` (resolve local member).
    /// Sourced from
    /// `crate::context::supervisor::Supervisor::local_dids`: the
    /// actor model hoists this set to the supervisor (it was a
    /// per-manager `RwLock<HashSet<DID>>` before the actor refactor)
    /// so every actor shares the same snapshot without each one
    /// carrying its own lock — the `Arc<ArcSwap<_>>` is clone-cheap
    /// and every actor gets a snapshot reference at spawn time.
    ///
    /// Added in ADR-049 §15. Read by the messaging
    /// handler's `deliver_incoming` body to resolve which local DID
    /// the incoming envelope addresses.
    pub local_dids: Arc<ArcSwap<HashSet<DID>>>,
    /// Unforgeable capability token proving which identity owns this
    /// actor (ADR-049 §5). Minted fresh per-actor at spawn time in
    /// [`Supervisor::build_actor_deps`](crate::context::supervisor::Supervisor::build_actor_deps)
    /// via `OwnedIdentityDid::issue_for_actor(owning_did)`, so each
    /// actor's token is for ITS OWN owning identity — never a shared or
    /// wrong-owner token.
    ///
    /// `pub(in crate::context)` — held here so per-identity
    /// `SupervisorHandle` methods can take `&OwnedIdentityDid` (the only
    /// identity an actor can read is the one that owns it). This is the
    /// NARROWEST visibility that lets the supervisor build site populate
    /// the field and `crate::context` handlers borrow it; it is NOT
    /// `pub`, because `OwnedIdentityDid` itself is `pub(in crate::context)`
    /// and the capability must not escape the `context` module tree.
    pub(in crate::context) owned_identity: OwnedIdentityDid,
    /// The 13 domain handlers (ADR-070 §3), shared with the supervisor's
    /// `domains` field. A handler reaches another domain only through this.
    pub domains: Arc<crate::context::domains::DomainHandlers>,
}

impl ActorDeps {
    /// Build a fresh [`ActorDeps`] bundle by cloning every field of
    /// `self` (ADR-049 Phase 2A finalization bootstrap dual-write).
    ///
    /// The bundle is intentionally not `Clone` (single-owner ownership
    /// discipline — see the type-level doc) but every field is an
    /// `Arc`-like clone-cheap handle. The lifecycle bootstrap calls
    /// this when it needs to keep its own `&ActorDeps` borrow while
    /// also handing an owned `ActorDeps` to the actor task spawned for
    /// the freshly-registered context.
    ///
    /// # Visibility
    ///
    /// `pub`: the lifecycle crate's create, import and restore bootstraps
    /// call it, as do the Supervisor's own spawn paths. It duplicates a
    /// bundle the caller already holds and reissues the token for the same
    /// owning identity, so it mints no capability the caller lacks; only
    /// core constructs an `ActorDeps` from nothing.
    #[must_use]
    pub fn clone_for_spawn(&self) -> Self {
        Self {
            crypto: Arc::clone(&self.crypto),
            transport: Arc::clone(&self.transport),
            persistence: Arc::clone(&self.persistence),
            event_log: Arc::clone(&self.event_log),
            supervisor: self.supervisor.clone(),
            key_package_store: self.key_package_store.clone(),
            mls: Arc::clone(&self.mls),
            mls_storage: Arc::clone(&self.mls_storage),
            clock: Arc::clone(&self.clock),
            snapshot_writer: self.snapshot_writer.clone(),
            event_tx: self.event_tx.clone(),
            key_resolver: Arc::clone(&self.key_resolver),
            payment_adapter: self.payment_adapter.as_ref().map(Arc::clone),
            local_dids: Arc::clone(&self.local_dids),
            // Reissue the capability token for the SAME owning identity.
            // `clone_for_spawn` holds only `&self` — a token already
            // minted by the supervisor for this context's owner — so it
            // cannot (and must not) re-derive from a raw `DID`. `reissue`
            // clones the held DID; it is not a forgery vector because it
            // takes no `DID` parameter and possession of `&self` already
            // proves supervisor attestation. See `OwnedIdentityDid::reissue`.
            owned_identity: self.owned_identity.reissue(),
            domains: Arc::clone(&self.domains),
        }
    }

    /// The owning identity's wrapping key (spec 09 §9.16.1), read through
    /// this actor's capability token so a domain never handles the token.
    ///
    /// # Errors
    ///
    /// The errors of `SupervisorHandle::my_wrapping_key`: the supervisor is
    /// gone, it is shutting down, or no key is loaded for the owner.
    pub fn my_wrapping_key(
        &self,
    ) -> Result<
        Arc<crate::crypto::wrapping::IdentityWrappingKey>,
        scp_protocol::context::ContextError,
    > {
        self.supervisor.my_wrapping_key(&self.owned_identity)
    }

    /// The owning identity's `KeyPackageStoreActor` handle, read through this
    /// actor's capability token; `None` when no KeyPackage actor runs for it.
    /// Compiled only under `testing`: no production path reads it, so no
    /// production or bridge build reaches it (ADR-070 §4).
    ///
    /// # Errors
    ///
    /// [`ContextError::SupervisorShutDown`](scp_protocol::context::ContextError::SupervisorShutDown)
    /// when the supervisor has dropped.
    #[cfg(any(test, feature = "testing"))]
    pub fn my_key_package_store_for_test(
        &self,
    ) -> Result<
        Option<crate::context::supervisor::key_package_actor::KeyPackageStoreHandle>,
        scp_protocol::context::ContextError,
    > {
        self.supervisor.my_key_package_store(&self.owned_identity)
    }

    /// Pushes `event` into `receive_buffer` and fans it out on this context's
    /// event channel.
    ///
    /// Domain crates call it through the `ActorDeps` core lends their trait
    /// method; core calls [`crate::context::state::emit_event_into`] directly
    /// (ADR-070 §4).
    pub fn emit_event_into(
        &self,
        receive_buffer: &mut scp_protocol::context::membership::ReceiveBuffer,
        event: ContextEvent,
        context_id: &str,
    ) {
        crate::context::state::emit_event_into(
            receive_buffer,
            event,
            context_id,
            self.event_tx.as_ref(),
        );
    }

    /// Runs the bounded I/O phase of a TTL expiry over this context's transport
    /// and event log: the relay deletion and the idempotent `ContextExpired`
    /// append (spec §5.4.5).
    ///
    /// Domain crates call it through the `ActorDeps` core lends their trait
    /// method; core calls [`crate::context::ttl::finish_ttl_expiry_io`] directly
    /// (ADR-070 §4).
    pub async fn finish_ttl_expiry_io(
        &self,
        handle: &crate::context::ContextHandle,
        result: crate::context::ttl::TtlExpiryResult,
        expiry_deadline_secs: u64,
    ) -> crate::context::ttl::TtlExpiryResult {
        crate::context::ttl::finish_ttl_expiry_io(
            handle,
            Some(self.transport.as_ref()),
            self.event_log.as_ref(),
            result,
            expiry_deadline_secs,
        )
        .await
    }

    /// Places the escrow hold for an outlet call against this context's payment
    /// adapter. `Ok(None)` means the policy prices the call at zero, so no hold
    /// is placed.
    ///
    /// Domain crates call it through the `ActorDeps` core lends their trait
    /// method (ADR-070 §4).
    ///
    /// # Errors
    ///
    /// [`InvocationError::ExecutionFailed`](crate::context::outlets::invoke::InvocationError::ExecutionFailed)
    /// when this context has no payment adapter, and
    /// [`InvocationError::BudgetExceeded`](crate::context::outlets::invoke::InvocationError::BudgetExceeded)
    /// when the adapter refuses the hold.
    pub async fn authorize_outlet_payment(
        &self,
        policy: &scp_protocol::economy::types::EconomicPolicy,
        context_id: &str,
        invoker_did: &DID,
        metrics: &scp_protocol::economy::policy::ObservableMetrics,
    ) -> Result<
        Option<scp_runtime_types::economy::integration::PreparedAction>,
        crate::context::outlets::invoke::InvocationError,
    > {
        let adapter = self.require_payment_adapter()?;
        crate::context::outlets::invoke::authorize_outlet_payment(
            adapter,
            policy,
            context_id,
            invoker_did,
            metrics,
        )
        .await
    }

    /// Captures an outlet call's escrow hold against this context's payment
    /// adapter and returns the receipt.
    ///
    /// Domain crates call it through the `ActorDeps` core lends their trait
    /// method (ADR-070 §4).
    ///
    /// # Errors
    ///
    /// [`InvocationError::ExecutionFailed`](crate::context::outlets::invoke::InvocationError::ExecutionFailed)
    /// when this context has no payment adapter or the adapter cannot capture.
    pub async fn complete_outlet_payment(
        &self,
        policy: Option<&scp_protocol::economy::types::EconomicPolicy>,
        prepared: &scp_runtime_types::economy::integration::PreparedAction,
        metrics: &scp_protocol::economy::policy::ObservableMetrics,
    ) -> Result<
        Option<scp_runtime_types::economy::adapter::PaymentReceipt>,
        crate::context::outlets::invoke::InvocationError,
    > {
        let adapter = self.require_payment_adapter()?;
        crate::context::outlets::invoke::complete_outlet_payment(adapter, policy, prepared, metrics)
            .await
    }

    /// Creates a context over this bundle's MLS factory, transport and event
    /// log: the atomic multi-phase creation of
    /// [`crate::context::builder::create_context`].
    ///
    /// Domain crates call it through the `ActorDeps` core lends their trait
    /// method, so only the Supervisor's create path, which runs its running-context
    /// and terminal-snapshot refusals and the lifecycle parameter checks first,
    /// reaches the builder (ADR-070 §4).
    ///
    /// # Errors
    ///
    /// The [`ContextCreationError`](crate::context::builder::ContextCreationError) the
    /// builder returns; after an error no group, sender key or event-log state
    /// persists.
    pub async fn create_context(
        &self,
        context_id: String,
        params: scp_protocol::context::ContextParams,
        creator: crate::context::builder::ContextCreator<'_>,
        creation_timestamp_secs: u64,
    ) -> Result<
        (
            crate::context::ContextHandle,
            Option<crate::crypto::mls::provider::OwnedMlsCryptoState>,
        ),
        crate::context::builder::ContextCreationError,
    > {
        crate::context::builder::create_context(
            context_id,
            params,
            self.crypto.as_ref(),
            self.transport.as_ref(),
            self.event_log.as_ref(),
            creator,
            creation_timestamp_secs,
        )
        .await
    }

    /// This context's payment adapter, or the typed error an outlet payment
    /// returns without one.
    fn require_payment_adapter(
        &self,
    ) -> Result<&dyn PaymentAdapterDyn, crate::context::outlets::invoke::InvocationError> {
        self.payment_adapter.as_deref().ok_or_else(|| {
            crate::context::outlets::invoke::InvocationError::ExecutionFailed {
                message: "this context has no payment adapter for an outlet payment".to_owned(),
            }
        })
    }
}

// Compile-time witness that `ActorDeps` is `Send + Sync` — the bundle
// is moved into a `tokio::spawn`'d task.
const fn _assert_send_sync() {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ActorDeps>();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn actor_deps_is_send_sync() {
        // Compile-time only; the const fn above asserts this. Test is
        // kept as a documentation anchor — if this ever fails to
        // compile, `ActorDeps` has gained a non-Send field and the
        // actor-per-context contract is broken.
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ActorDeps>();
    }
}
