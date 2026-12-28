//! SCP protocol + runtime — unified API surface.
//!
//! Merges [`scp_protocol`] and [`scp_protocol_ext`] (pure sync types and logic) and
//! [`scp_runtime`] (async orchestration) into a single namespace. Downstream crates depend on
//! `scp-core` alone.
//!
//! MAINTENANCE: When adding a public module to scp-protocol, scp-protocol-ext or scp-runtime,
//! add the corresponding re-export here. The CI check and structural test
//! in `tests/facade_completeness.rs` will catch omissions.
//!
//! # Runtime seal (ADR-070 §4)
//!
//! A runtime-core item that mutates context or Supervisor state, exposes an
//! actor handle, reads or writes key material, or bypasses a dispatch-time
//! check is callable only inside `scp-runtime-core` and the 13 domain crates
//! core lends a capability to. A crate that depends on `scp-core`, as every FFI
//! bridge does, reaches none of them. Each case below but the `ActorDeps`
//! literal compiled when those items were `pub`; each now fails with a
//! privacy error.
//!
//! The Supervisor's actor lookup:
//!
//! ```compile_fail,E0624
//! use scp_core::context::supervisor::Supervisor;
//! fn lookup(sup: &Supervisor) {
//!     let _ = sup.lookup("context");
//! }
//! ```
//!
//! Minting the capability handle a domain crate receives:
//!
//! ```compile_fail,E0624
//! use std::sync::Arc;
//! use scp_core::context::supervisor::{Supervisor, SupervisorHandle};
//! fn mint(sup: &Arc<Supervisor>) -> SupervisorHandle {
//!     SupervisorHandle::wrap(sup)
//! }
//! ```
//!
//! The Supervisor's write lock:
//!
//! ```compile_fail,E0616
//! use scp_core::context::supervisor::Supervisor;
//! fn hold(sup: &Supervisor) {
//!     let _ = &sup.write_lock;
//! }
//! ```
//!
//! Wrapping per-context state in the cell whose combinators order persistence:
//!
//! ```compile_fail,E0624
//! use scp_core::context::actor::class_s::ClassSCell;
//! use scp_core::context::actor::state::PerContextState;
//! fn cell(state: PerContextState) -> ClassSCell {
//!     ClassSCell::new(state)
//! }
//! ```
//!
//! Building per-context state field by field:
//!
//! ```compile_fail,E0451
//! use scp_core::context::actor::state::PerContextState;
//! fn forge() -> PerContextState {
//!     PerContextState { context_id: [0; 32], ..todo!() }
//! }
//! ```
//!
//! Writing an identity's wrapping-key handle:
//!
//! ```compile_fail,E0603
//! use scp_core::store::wrapping_key::store_wrapping_key_handle;
//! ```
//!
//! Running a cross-context outlet stream outside the streaming saga, through
//! the deleted best-effort bridge or its Supervisor entry:
//!
//! ```compile_fail,E0432
//! use scp_core::context::outlets::invoke::invoke_outlet_cross_context;
//! ```
//!
//! The Supervisor entry has no method of that name, whatever its parameters:
//! the call below resolves to the local trait only while `Supervisor` has no
//! inherent method `open_outlet_stream_cross_context`. An inherent method takes
//! precedence over a trait method, so a returned one with any signature
//! breaks this example. (A `compile_fail` call with no arguments would also
//! fail on a returned method that takes arguments, for the wrong reason.)
//!
//! ```
//! use std::sync::Arc;
//! use scp_core::context::supervisor::Supervisor;
//! trait Deleted {
//!     fn open_outlet_stream_cross_context(&self) -> u8 {
//!         0
//!     }
//! }
//! impl Deleted for Arc<Supervisor> {}
//! fn open(supervisor: &Arc<Supervisor>) -> u8 {
//!     supervisor.open_outlet_stream_cross_context()
//! }
//! ```
//!
//! Running an outlet executor without the invocation guard (the dispatch pump
//! calls it only after the guard admits):
//!
//! ```compile_fail,E0603
//! use scp_core::context::outlets::invoke::invoke_outlet;
//! ```
//!
//! The same module's guarded helpers stay reachable:
//!
//! ```
//! use scp_core::context::outlets::invoke::has_outlet_invocation_capability;
//! ```
//!
//! Authorizing an outlet payment outside the invocation path:
//!
//! ```compile_fail,E0603
//! use scp_core::context::outlets::invoke::authorize_outlet_payment;
//! ```
//!
//! Creating a context without the Supervisor's running-context and
//! terminal-snapshot refusals (a domain crate reaches it only through
//! `ActorDeps::create_context`):
//!
//! ```compile_fail,E0603
//! use scp_core::context::builder::create_context;
//! ```
//!
//! Building the dependency bundle core lends a domain crate. This case never
//! compiled outside core: `owned_identity` was crate-internal before the seal
//! as well.
//!
//! ```compile_fail,E0451
//! use scp_core::context::actor::deps::ActorDeps;
//! fn forge() -> ActorDeps {
//!     ActorDeps { ..todo!() }
//! }
//! ```
//!
//! Clearing every identity's wrapping key:
//!
//! ```compile_fail,E0624
//! use scp_core::context::supervisor::Supervisor;
//! fn clear(sup: &Supervisor) {
//!     sup.clear_wrapping_keys(todo!());
//! }
//! ```
//!
//! Closing the spawn gate:
//!
//! ```compile_fail,E0624
//! use scp_core::context::supervisor::Supervisor;
//! fn close(sup: &Supervisor) {
//!     sup.close_spawn_gate();
//! }
//! ```
//!
//! Stopping every identity's key-package actor:
//!
//! ```compile_fail,E0624
//! use scp_core::context::supervisor::Supervisor;
//! fn stop(sup: &Supervisor) {
//!     let _ = sup.stop_key_package_actors();
//! }
//! ```
//!
//! The local-DID set's backing cell:
//!
//! ```compile_fail,E0624
//! use scp_core::context::supervisor::Supervisor;
//! fn dids(sup: &Supervisor) {
//!     let _ = sup.local_dids_ref();
//! }
//! ```
//!
//! The control: the same paths resolve, and the public items beside the
//! sealed ones compile. It also runs as `tests/runtime_seal.rs`, because
//! `cargo nextest` runs no doctest.
//!
//! ```
//! use std::sync::Arc;
//! use scp_core::context::actor::class_s::ClassSCell;
//! use scp_core::context::actor::deps::ActorDeps;
//! use scp_core::context::actor::state::PerContextState;
//! use scp_core::context::builder::ContextCreator;
//! use scp_core::context::outlets::invoke::InvocationError;
//! use scp_core::context::supervisor::{Supervisor, SupervisorHandle};
//! fn reach(
//!     _sup: &Arc<Supervisor>,
//!     state: &PerContextState,
//!     _cell: Option<&ClassSCell>,
//!     _handle: Option<&SupervisorHandle>,
//!     _err: Option<&InvocationError>,
//!     _deps: Option<&ActorDeps>,
//!     _creator: Option<&ContextCreator<'_>>,
//! ) -> [u8; 32] {
//!     state.context_id
//! }
//! let _ = reach;
//! ```

// --- Modules that exist ONLY in scp-protocol (no conflict) ---
pub use scp_protocol::error_codes;
pub use scp_protocol::jcs;
pub use scp_protocol::serde_util;
pub use scp_protocol::uri;

// --- Modules that exist ONLY in scp-runtime (no conflict) ---
pub use scp_runtime_core::push;
pub use scp_runtime_core::store;
pub use scp_runtime_types::metrics;
pub use scp_runtime_types::well_known;

// --- Modules split across both crates (explicit sub-module merging) ---

pub mod crypto {
    pub use scp_protocol::crypto::anchored_key;
    pub use scp_protocol::crypto::canonical;
    pub use scp_protocol::crypto::class_arm;
    pub use scp_protocol::crypto::envelope_seal;
    pub use scp_protocol::crypto::key_continuity;
    pub use scp_protocol::crypto::tofu;
    /// MLS facade merging `scp-mls` with `scp-runtime`'s storage bridge.
    ///
    /// The wasm-safe synchronous state machine (`scp-mls`, ADR-057) supplies
    /// the sync submodules; `scp-runtime`'s node-only async durable-storage
    /// bridge supplies the tokio-coupled provider/storage/backend submodules.
    pub mod mls {
        // Synchronous MLS state machine (wasm-safe) from scp-mls.
        pub use scp_mls::{
            InMemoryMlsProvider, attested_key_package, credential, encrypt, epoch_grace, error,
            governance_leaf_block, group, key_package, leaf_attestation, leaf_checks,
            leaf_map_store, ratchet, tree_install, wire, wrapping_extension,
        };
        // Node-only async MLS backend (scp-runtime-types) and provider (scp-runtime).
        pub use scp_runtime_core::crypto::mls::{NodeMlsFactory, provider};
        pub use scp_runtime_types::crypto::mls::{backend, production_backend, storage_adapter};
    }
    pub mod sender_keys {
        pub use scp_protocol::crypto::sender_keys::*;
        pub use scp_runtime_types::crypto::sender_keys::key_protocol;
        pub use scp_runtime_types::crypto::sender_keys::key_protocol::{
            handle_sender_key_request, open_sender_key_response, publish_sender_key_epoch_advance,
            request_sender_key, send_block_notification,
        };
    }
    pub mod access_keys {
        pub use scp_protocol::crypto::access_keys::*;
        pub use scp_runtime_types::crypto::access_keys::lifecycle;
        pub use scp_runtime_types::crypto::access_keys::wire;
    }
    pub mod ucan {
        pub use scp_protocol::crypto::ucan::*;
        pub use scp_runtime_types::crypto::ucan::mint;
    }
}

pub mod context {
    // All pure types from scp-protocol::context (includes params, roles, etc.)
    pub use scp_protocol::context::*;
    pub use scp_protocol_ext::context::{close, invitation, promotion};
    // Async modules from scp-runtime
    pub use scp_runtime_core::context::app_sandbox;
    pub use scp_runtime_core::context::builder;
    pub use scp_runtime_core::context::export_import;
    pub use scp_runtime_core::context::providers;
    pub use scp_runtime_core::context::ttl;
    pub use scp_runtime_types::context::invitation_helpers;
    pub use scp_runtime_types::context::policy;
    // Key runtime types re-exported at this level.
    pub use scp_protocol::context::builder::{
        AddMemberOutput, AdvanceEpochOutput, ContextCreationError, MANAGEMENT_MSG_MAGIC,
        MAX_MANAGEMENT_PAYLOAD_SIZE, RemoveMemberOutput,
    };
    /// The 13 domain handlers every `Supervisor` constructor takes last
    /// (ADR-070 §3).
    pub use scp_runtime::domain_handlers;
    /// Test-only helper: builds a fresh [`supervisor::Supervisor`] with
    /// caller-supplied providers and no-op persistence (ADR-049
    /// commit 12, replacing the legacy `attach_test_supervisor`).
    #[cfg(any(test, feature = "testing"))]
    pub use scp_runtime::test_supervisor;
    pub use scp_runtime_core::context::ContextHandle;
    /// ADR-029 §2 push-wake pull mode: one Active context's relay URLs and
    /// routing IDs, which the FFI wake handler pulls.
    pub use scp_runtime_core::context::ContextWakeTarget;
    /// Actor module — re-exported from `scp-runtime` so the FFI bridges
    /// can name the [`QueriesCommand`](actor::commands::QueriesCommand)
    /// variants they dispatch through
    /// [`supervisor::Supervisor::dispatch_query`]. Part of the same
    /// commits-7-to-11 shim surface; deleted in commit 12.
    pub use scp_runtime_core::context::actor;
    pub use scp_runtime_core::context::builder::{
        ContextEventLogProvider, ContextTransportProvider, LocalTransportProvider,
        NotConfiguredTransportProvider,
    };
    // ContextManager type deleted in ADR-049 commit 12; consumers
    // build a `Supervisor` directly via `Supervisor::with_providers`
    // (re-exported through `scp_core::context::supervisor`).
    pub use scp_runtime_core::context::persistence;
    pub use scp_runtime_core::context::persistence::ContextPersistence;
    pub use scp_runtime_core::context::state;
    /// Supervisor module — re-exported from `scp-runtime` so the FFI
    /// bridges (which depend on `scp-core`, not `scp-runtime` directly)
    /// can construct the commits-7-to-11 query shim. Shrinks back to an
    /// internal module in commit 12 when the shim is deleted.
    pub use scp_runtime_core::context::supervisor;
    /// The saga journal types (`SagaId` and the rest) the FFI bridges name
    /// when they drive a streaming saga (ADR-070: they live in
    /// `scp-runtime-types`).
    pub use scp_runtime_types::context::supervisor::saga_journal;
    // Broadcast content types (previously at context level).
    pub use scp_protocol::context::broadcast_content::{
        BROADCAST_CONTENT_MAGIC, BROADCAST_CONTENT_VERSION, BroadcastContent,
        BroadcastContentError, ContentMetadata, ContentPath, MimeType, compute_etag,
        deserialize_broadcast_content, serialize_broadcast_content, validate_deploy_id,
        verify_etag,
    };
    pub mod governance {
        pub use scp_protocol::context::governance::*;
        pub use scp_runtime_types::context::governance::timeout;
    }
    pub mod outlets {
        pub use scp_protocol::context::outlets::*;
        pub use scp_protocol_ext::context::outlets::*;
        pub use scp_runtime_core::context::outlets::invoke;
        pub use scp_runtime_core::context::outlets::invoke::{
            InvocationError, has_outlet_call_capability, has_outlet_invocation_capability,
            has_outlet_query_capability, one_shot_to_stream, validate_outlet_invocation_ucan,
        };
        pub use scp_runtime_core::context::outlets::session;
        pub use scp_runtime_core::context::outlets::session::{
            DEFAULT_SESSION_CAP_PER_CALLER, OutletSession, SessionStore, cleanup_expired,
            create_session, invoke_session,
        };
        // §5.4.5 streaming-native outlet invocation — the runtime control
        // surface the native FFI bridges wrap (SCP-OUT-037). The bridges
        // depend on `scp-core`, not `scp-runtime` directly, so the
        // open-time parameter bundle, the returned session handle, the
        // open-rejection taxonomy, the control-plane identities/errors,
        // the operator chunk signer trait, and the executor trait are
        // surfaced here.
        pub use scp_runtime_core::context::outlets::dispatch::{
            CancelIdentity, OpenStreamParams, OpenStreamRejection, StreamCloseSummary,
            StreamSessionHandle, TerminateError,
        };
        pub use scp_runtime_core::context::outlets::invoke::{
            MutableInvocation, OutletExecutor, OutletExecutorError, ReadOnlyInvocation,
        };
        pub use scp_runtime_types::context::outlets::signer::{
            StreamSigner, StreamSignerCustodyCategory, StreamSignerError,
        };
        pub use scp_runtime_types::context::outlets::stream::{
            AdmissionCaps, CancelError, GrantError, StreamIdentity, cancel_error_to_code,
            grant_error_to_code,
        };
    }
}

pub mod trust {
    pub use scp_protocol::trust::*;
    pub use scp_protocol_ext::trust::*;
    pub use scp_runtime_core::trust::ProtocolRepositoryTrustBridge;
    // Re-export all submodule types at this level for backward compatibility.
    pub use scp_protocol::trust::admission::{
        AdmissionError, CapabilityRequirement, VerificationLevel, check_capability_requirements,
    };
    pub use scp_protocol::trust::attestation::{
        ActiveKeyResolver, Attestation, AttestationEvidence, AttestationRevocationChecker,
        AttestorInfo, FreshnessStatus, RevocationStatus, ThresholdCheckInput, ThresholdRequirement,
        ThresholdResult, canonical_attestation_bytes, check_attestation_freshness,
        check_threshold_attestation, verify_attestation,
    };
    // `NoOpRevocationChecker` reports every attestation as not revoked, so its
    // re-export carries the same `testing` gate as its definition.
    #[cfg(feature = "testing")]
    pub use scp_protocol::trust::attestation::NoOpRevocationChecker;
    // `IdentityDidPublicKeyResolver` reads the key a DID string embeds, which is
    // no identity's `#active` key once it rotates, so its re-export carries the
    // same `testing` gate as its definition.
    #[cfg(feature = "testing")]
    pub use scp_protocol::trust::attestation::IdentityDidPublicKeyResolver;
    pub use scp_protocol::trust::capability_registry::{ChallengeStandard, MinCases};
    pub use scp_protocol::trust::challenge::{
        ChallengeRequest, ChallengeResponse, ChallengeType, ChallengeVerification, ExpectedOutput,
        TestCase, UnsignedChallengeRequest, UnsignedChallengeVerification,
        canonical_challenge_response_bytes, canonical_challenge_verification_bytes,
        challenge_request_signing_digest, challenge_request_unsigned, challenge_suite_digest,
        challenge_verification_id, challenge_verification_signing_digest,
        verify_challenge_verification,
    };
    // The verifier-side helpers that sign with a raw key in-process carry the
    // same `testing` gate as their definitions.
    #[cfg(feature = "testing")]
    pub use scp_protocol::trust::challenge::{ChallengeSigner, issue_challenge};
    pub use scp_protocol::trust::consequence::{
        ConsequenceAction, ConsequenceEvidence, ConsequenceRule, ConsequenceTrigger,
        ConsequenceValidationError, EnforcementSeverity, TriggeredConsequence,
        evaluate_consequence_rules,
    };
    pub use scp_protocol::trust::participation::{
        PARTICIPATION_STATEMENTS_SERVICE_TYPE, ParticipationFact, ParticipationFacts,
        ParticipationProfile, ParticipationRecord, ParticipationThreshold, RequireParticipation,
        compute_participation_record, verify_participation_requirements,
    };
    pub use scp_protocol_ext::trust::sybil::{
        ContextSybilPolicy, EndorsementEvidence, RequiredSignal, SybilResistanceError,
        evaluate_sybil_resistance,
    };
}

pub mod identity {
    pub use scp_protocol::identity::*;
    pub use scp_protocol_ext::identity::*;
    pub use scp_runtime_core::identity::recovery;
    pub use scp_runtime_types::identity::blocking;
    pub use scp_runtime_types::identity::custody_migration;
    pub use scp_runtime_types::identity::scpid;
    pub use scp_runtime_types::identity::scpid::{
        ScpIdChallenge, ScpIdError, ScpIdResponse, scpid_challenge, scpid_sign, scpid_verify,
    };
}

pub mod economy {
    pub use scp_protocol::economy::*;
    pub use scp_protocol_ext::economy::estimate;
    // Re-export all items from each submodule at this level.
    pub use scp_protocol::economy::budget::*;
    pub use scp_protocol::economy::policy::*;
    pub use scp_protocol::economy::types::*;
    pub use scp_protocol_ext::economy::estimate::*;
    // Async modules from scp-runtime.
    pub use scp_runtime_types::economy::adapter;
    pub use scp_runtime_types::economy::adapter::*;
    pub use scp_runtime_types::economy::credentials;
    pub use scp_runtime_types::economy::integration;
    pub use scp_runtime_types::economy::integration::*;
    pub use scp_runtime_types::economy::receipt;
    pub use scp_runtime_types::economy::receipt::verification_results_to_json;
}

pub mod discovery {
    pub use scp_protocol::discovery::*;
    pub use scp_protocol_ext::discovery::*;
    // Re-export all items from each submodule at this level.
    // Note: handles::* and petnames::* items are already re-exported
    // via pub use statements in each crate's discovery/mod.rs.
    pub use scp_protocol::discovery::context::*;
    pub use scp_protocol::discovery::push::*;
    pub use scp_protocol::discovery::scope::*;
    // Async modules from scp-runtime.
    pub use scp_runtime_types::discovery::addressing;
    pub use scp_runtime_types::discovery::addressing::*;
    pub use scp_runtime_types::discovery::bootstrap;
    pub use scp_runtime_types::discovery::bootstrap::*;
    pub use scp_runtime_types::discovery::dht_context;
    pub use scp_runtime_types::discovery::dht_context::*;
    pub use scp_runtime_types::discovery::did_capabilities;
    pub use scp_runtime_types::discovery::search;
}

pub mod envelope {
    pub use scp_protocol::envelope::*;
    pub use scp_protocol_ext::envelope::*;
    pub use scp_runtime_types::envelope::pseudonym;
    pub use scp_runtime_types::envelope::pseudonym::derive_pseudonym;
    pub mod inner {
        pub use scp_protocol::envelope::inner::*;
        pub use scp_runtime_core::envelope::inner::sign;
        pub use scp_runtime_core::envelope::inner::sign::create_inner_envelope;
    }
    pub mod outer {
        pub use scp_protocol::envelope::outer::*;
    }
    pub use scp_runtime_core::envelope::inner::sign::create_inner_envelope;
}

pub mod sync {
    pub use scp_protocol::sync::*;
    pub use scp_protocol_ext::sync::*;
    pub use scp_runtime_core::sync::days_offline;
    pub use scp_runtime_core::sync::hours_offline;
    pub use scp_runtime_types::sync::weeks_offline;
}

pub mod provenance {
    pub use scp_protocol::provenance::*;
    pub use scp_protocol_ext::provenance::*;
}
