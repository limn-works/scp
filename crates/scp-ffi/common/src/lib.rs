//! Shared types for SCP FFI bridges.
//!
//! Three module groups:
//!
//! - **`validate`** — Input validation (always available, no external deps).
//!   Used by all FFI bridges (`PyO3`, napi-rs, `UniFFI`).
//!
//! - **`custody_request`** — The custody request parser of spec 03 §3.2.2
//!   (always available, no external deps).
//!
//! - **`petname_helpers`** (behind `resolvers` feature) — Shared petname/handle/
//!   address-resolution helpers: JSON serialization, `HandleTarget` parsing,
//!   `HandleEntry` conversion, `HandleQuerier` impl, global singletons.
//!
//! - **Resolver adapters** (behind `resolvers` feature) — Bridge `scp-core`'s
//!   validation traits to the FFI runtime. Requires scp-core, scp-identity,
//!   tokio.
//!
//! See §3.10.10, §9.5, §7.4.1, §22.3.1, §22.4, §22.8 in `.docs/specs/`.

// The one module under `crates/scp-ffi/` allowed to block a thread
// (ADR-049 Decision 7a; `scripts/check-bridge-block-on.py`).
#[cfg(feature = "resolvers")]
pub mod bridge_wait;
// The bridges' one conversion of a caveats record to `InvocationCaveats`.
pub mod caveats;
// Overflow-safe deadlines from host-supplied budgets.
pub mod context_error_class;
pub mod custody_request;
#[cfg(feature = "resolvers")]
pub mod deadline;
pub mod error_codes;
pub mod mlkem1024p384_host;
pub mod outlet_id;
pub mod outlet_terms;
pub mod p256_host;
pub mod release_pointer;
pub mod ucan_errors;
pub mod validate;

/// The refusal text a bridge's pre-authorization lifecycle gate reports after
/// `cannot {verb}: `.
///
/// The outlet PRD's SCP-OUT-031 PR-2a note records that the raw lifecycle
/// state never reaches an FFI caller before authorization. A lifecycle gate
/// that runs before a bridge authorizes the caller, as the outlet and UCAN
/// entry points need, therefore reports this one text for every non-`Active`
/// state, for a context no actor serves, and for a state read that failed
/// (`ActorCrashed` for a context mid-respawn or past a failed respawn,
/// `ActorBusy` for an actor that did not answer).
pub const CONTEXT_NOT_ACTIVE_WITHHELD: &str = "context is not active";

/// Renders a lifecycle state as the lowercase name a bridge's lifecycle-gate
/// refusal reports, such as `'closing'` in "cannot send in 'closing' state".
///
/// A bridge renders the state through this function so that an SDK matches
/// one vocabulary whichever bridge it links.
#[must_use]
pub const fn context_state_str(state: &scp_protocol::context::ContextState) -> &'static str {
    use scp_protocol::context::ContextState as S;
    match state {
        S::Creating => "creating",
        S::Active => "active",
        S::Closing => "closing",
        S::Closed => "closed",
        S::Expired => "expired",
        S::MigratingOut => "migrating_out",
        S::Tombstoned => "tombstoned",
        S::Poisoned => "poisoned",
    }
}

// Canonical §18.4.1 context-ID generator — shared across all FFI
// bridges so `Scp::context_create` cannot regress to non-hex shapes
// (see ADR-048 §7a for the UniFFI regression that motivated the
// extraction).
mod context_id;
pub use context_id::generate_context_id;

// Canonical handleless transport-status triple — shared across all
// FFI bridges so the no-handle-supplied `transport_status()` probe
// cannot diverge across `PyO3`, napi-rs, and `UniFFI`
// (see ADR-048 §7a).
mod transport_status;
pub use transport_status::handleless_transport_status;

// ---------------------------------------------------------------------------
// HTML escaping for event output (XSS prevention)
// ---------------------------------------------------------------------------

/// Escapes HTML-special characters in event output strings.
///
/// Prevents XSS when event output (which may contain attacker-controlled
/// strings from consequence rules, capability names, or member DIDs) is
/// inserted into DOM via `innerHTML` or similar mechanisms.
///
/// Replaces:
/// - `&` → `&amp;`
/// - `<` → `&lt;`
/// - `>` → `&gt;`
/// - `"` → `&quot;`
/// - `'` → `&#x27;`
///
/// This function is used by all FFI bridges (`PyO3`, napi-rs, `UniFFI`)
/// to sanitize event strings before returning them to callers.
#[inline]
#[must_use]
pub fn html_escape_event_string(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '"' => result.push_str("&quot;"),
            '\'' => result.push_str("&#x27;"),
            _ => result.push(ch),
        }
    }
    result
}

// Shared callback-custody byte/string parsing helpers (behind the `custody`
// feature). Requires scp-platform for the typed return values. Used by the
// PyO3, napi-rs, and UniFFI CallbackKeyCustody adapters; NOT folded into
// `resolvers` because these are pure byte/string ops far lighter than the
// resolver stack. See ADR-006.
#[cfg(feature = "custody")]
pub mod custody_parse;

// Shared key-type registry and P-256 host-return validation for the three
// callback-custody adapters (behind the `custody` feature, like
// `custody_parse`). See ADR-006.
#[cfg(feature = "custody")]
pub mod callback_custody;

// The store set's platform-account and `largeBlob` members over host
// callbacks (09-security-model.md §9.7.4.2 R10, 17-persistence-and-storage.md
// §17.8; ADR-054 §Assertion-arm and store-set host interfaces).
#[cfg(feature = "custody")]
pub mod callback_store;

// The custody record store over the instance storage and the namespace
// table that admits one live store per namespace within one bridge instance
// (spec §17.3). Each bridge instance holds one table.
#[cfg(feature = "custody")]
pub mod custody_namespace;

// The callback custody identity entry (spec §17.3, SCP-345 decision D1):
// the namespace and identity a host custody provider's identity keeps, and
// the create and load flows every bridge runs over it.
#[cfg(all(feature = "custody", feature = "resolvers"))]
pub mod callback_identity;

// One update at a time per identity on a bridge instance (spec §17.3): the
// per-DID slot every key or document change holds from read to install.
#[cfg(feature = "resolvers")]
pub mod identity_update;

// Resolves `$HOME/.scp/keys.bin` and `SCP_KEY_PASSPHRASE` for
// `"encrypted_file"` custody (spec 03 §3.2.2), rejecting an unset, empty or
// relative HOME and an empty passphrase, then opens the key file. See ADR-006
// and spec §17.8.
#[cfg(feature = "custody")]
pub mod custody_file;

// Shared attestation construction pipeline for all FFI bridges.
// Requires scp-core + scp-identity (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod attestation;

// Self-contained bridge instance replacing process-global OnceLock singletons.
// Requires scp-core (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod bridge_instance;

// Re-export the public bridge-instance surface so callers do not need to
// `use scp_ffi_common::bridge_instance::CoreFields`.
#[cfg(feature = "resolvers")]
pub use bridge_instance::{
    AllowlistGuardError, BridgeInstanceCore, CoreFields, HandleAffinityError, LifecycleError,
    ShutdownError, ShutdownOutcome, TransportLockError, UNSET_INSTANCE_ID,
};

// Shared runtime helpers (key resolver, event log provider backed by the
// durability-only `scp_platform::in_memory::InMemoryStorage`, ADR-062 §0).
// Requires scp-core + scp-platform (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod bridge_runtime;

// Crash-safe per-stream `monotonic_seq` grant counter (SCP-OUT-034 AC31) shared
// by all three bridges. Persists the cursor to durable `Storage` so an SDK
// restart never regresses the §5.4.5 credit-grant sequence. Requires
// scp-platform (behind `resolvers`, which always pulls it in).
#[cfg(feature = "resolvers")]
pub mod outlet_stream_credit;

// Durable per-context UCAN revocation list and nonce tracker (ADR-016 criteria
// 5 and 6) shared by all three bridges. A bridge instance rebuilds its
// revocation and nonce state through this module when it constructs
// per-context UCAN state, so a token revoked before a restart stays revoked
// after one. No bridge writes a revocation yet: `ucan_revoke` refuses until
// SCP-055 builds the revocation Commit. Requires
// scp-platform and scp-core (behind `resolvers`, which always pulls both in).
#[cfg(feature = "resolvers")]
pub mod ucan_durable_state;

// Bridge-agnostic pieces of the §5.4.5 cross-context streaming-saga FFI surface
// (SCP-OUT-047): the per-instance registry value, the chunk serialize/terminal
// step, and the ADR-056-chokepoint key-bearing truncated-close recovery driver.
// Shared so the three bridges' streaming-saga poll/recover wiring cannot drift.
// Requires scp-core (behind `resolvers`, which always pulls it in).
#[cfg(feature = "resolvers")]
pub mod streaming_saga;

// The bridges' one way to build the `CommandSigner` a runtime command carries
// (ADR-049 Decision 7a). Requires scp-core + scp-platform (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod signer;

// The supervisor's wrapping custody source over a bridge's identity registry
// (spec 09 §9.16.1), shared so the refusal of an unregistered identity is
// written once. Requires scp-core + scp-platform (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod wrapping_custody;

// Shared context-parameter builder for all FFI bridges.
// Requires scp-core (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod context_params;

// The JSON form of a create call's context parameters, parsed once for
// napi's create and for a child creation proposal on every bridge.
#[cfg(feature = "resolvers")]
pub mod context_params_json;

// The read every bridge's `context_node_list` export calls (spec 05
// §5.12.3.5, §5.13.3).
#[cfg(feature = "resolvers")]
pub mod node_list;

// The JSON input of a governance proposal, parsed once for every bridge,
// with the one error code each refusal carries.
#[cfg(feature = "resolvers")]
pub mod proposal_input;

// Canonical event-log filter shared across PyO3, napi-rs, and UniFFI.
// Pins `after_sequence` / `before_sequence` / `event_type` / `actor_did` /
// `limit` semantics so the three bridges cannot drift. Requires scp-core
// for `scp_event_log::Event` (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod event_log;

// Trust store shared across PyO3, napi-rs, and UniFFI bridges.
// Requires scp-core (behind `resolvers` feature). The module's own `//!`
// docs describe it: an outer `///` here would merge with them, and rustdoc
// would resolve their intra-doc links from this crate root.
#[cfg(feature = "resolvers")]
pub mod challenge;

#[cfg(feature = "resolvers")]
pub mod trust_store;

// Canonical §6.2.4 SagaError decomposition shared across PyO3, napi-rs, and
// UniFFI. Pins the `RateLimited → Option<u64>` read, the `None`-never-`0` rule,
// and the `SCP-SAGA-{code}` formatting in ONE place so the three bridges'
// `map_saga_error` cannot drift. Requires scp-core for
// `scp_core::context::supervisor::SagaError`, so it sits behind the `resolvers`
// feature alongside the other scp-core-dependent adapters.
#[cfg(feature = "resolvers")]
pub mod saga_errors;

// Shared broadcast key-distribution value-shape helpers (§5.14.2). The
// Grant→sealed-JSON and sealed-JSON→raw-key seams are identical across PyO3,
// napi-rs, and UniFFI; extracted here so the hand-populated author_did/context_id
// echo cannot drift. Requires scp-core (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod broadcast;

// Wire names for protocol enums that bridges hand an SDK (signaling message
// type, provenance source type, memory scope), so no bridge sends a Rust
// `Debug` rendering across its FFI boundary.
pub mod wire_name;

// One string rendering per `ContextEvent`, shared by every bridge's event
// drain and PyO3's receive pipeline in place of `Debug` dumps.
pub mod context_event;

// Wire names for governance outcomes, shared by PyO3, napi-rs, and UniFFI so
// no bridge sends a Rust `Debug` dump across its FFI boundary. Requires
// scp-core (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod governance_result;

// Shared signed-context-export verifying-key resolver (§23.16.8, ADR-050).
// Local-custody-first then DID-resolver (#active/#agent) fallback. Closure-based
// so each bridge keeps its own custody accessor and error type. Requires
// scp-core + ed25519-dalek (behind `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod export_verify;

// Shared message-send persona-source seam (ADR-039 Enforcement-Stack Layer 2).
// The `PersonaSource` callable + `ResolvedMessageSigner` atomic (key, persona)
// pair, injected per bridge instance and consulted at each native bridge's
// send site. Requires scp-core (MessageSigner) + ed25519-dalek (behind
// `resolvers`). There is no `scp-ffi` WASM bridge (`crates/scp-ffi/wasm` does
// not exist); the separate browser WASM client (`scp-client` / `scp-client-wasm`)
// provisions no agent key and does not route sends through scp-core's
// `MessageSigner`/`CoreFields`, so this seam is inapplicable there until
// `scp-client` gains agent-key custody (a real gap to revisit under RFC #2242).
#[cfg(feature = "resolvers")]
pub mod persona;

// All resolver types below require the `resolvers` feature (scp-core, scp-identity, tokio).
#[cfg(feature = "resolvers")]
mod resolvers;

#[cfg(feature = "resolvers")]
pub use resolvers::*;

// Discovery result mapping (ContextDiscoverySource → trust/resolution metadata).
// Requires scp-core types.
#[cfg(feature = "resolvers")]
pub mod discovery;

// Relay-backed reconnection driver (ADR-029 reconnection-driver
// addendum). Implements SyncPhaseDriver (Tier 1) / SnapshotTransport
// (Tier 2) / ResetTransport (Tier 3) over a TransportManager (relay-client
// retrieval) + Supervisor (actor-owned reconnection state). The driver
// lives at the FFI/SDK layer because the actor's ContextTransportProvider
// is send-only; buffered-message retrieval is owned by TransportManager.
// Requires scp-core + scp-transport (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod reconnect;

// Device wake handling (ADR-029 §2 push-wake pull mode; ADR-025 criterion 4,
// ADR-027 criterion 10): the §10.7.1 device receipt rule, then a signer-free
// pull over a transient transport. Requires scp-core + scp-transport (behind
// `resolvers`).
#[cfg(feature = "resolvers")]
pub mod push;

// Shared periodic suppression-detection heartbeat scheduler (§9.9.2). Spawned
// alongside the relay subscribe loop at the FFI/SDK boundary, where the signing
// key lives; routes sends through Supervisor::send_heartbeat. Same layer and
// rationale as the reconnection driver. Requires scp-core + scp-transport +
// ed25519-dalek (behind `resolvers`).
#[cfg(feature = "resolvers")]
pub mod heartbeat_scheduler;

// Shared petname/handle/address-resolution helpers (behind the `resolvers` feature).
#[cfg(feature = "resolvers")]
pub mod petname_helpers;

// Shared test helpers for FFI bridge tests (behind the `testing` feature).
#[cfg(feature = "testing")]
pub mod test_helpers;

// Shared relay/node startup code for FFI bridges that need to spawn servers.
// Requires scp-transport, scp-node, scp-platform, tokio.
#[cfg(feature = "server")]
pub mod server;

// `NodeStartConfig`, the flat config `server::node_start` reads
// (construction.md §"Node start — `NodeStartConfig`").
#[cfg(feature = "server")]
pub mod node_start_config;

// Shared DHT client for all FFI bridges (ADR-062 §Decision 1). `scp-dht` is a
// non-optional dependency compiled with `production-dht`, so the real
// `PkarrDhtClient` — and therefore `FfiDhtClient` — is always available; the
// in-memory nullifier arm is `testing`-gated. Unconditional so every bridge
// shares one DHT type regardless of which feature set it enables.
pub mod dht;

#[cfg(test)]
mod tests {
    use super::{CONTEXT_NOT_ACTIVE_WITHHELD, context_state_str};
    use scp_protocol::context::ContextState as S;

    /// Every lifecycle state, in declaration order, paired with the name an
    /// SDK decodes. `position` matches exhaustively, so adding a variant
    /// stops this module compiling until the table names it.
    const EXPECTED: [(S, &str); 8] = [
        (S::Creating, "creating"),
        (S::Active, "active"),
        (S::Closing, "closing"),
        (S::Closed, "closed"),
        (S::Expired, "expired"),
        (S::MigratingOut, "migrating_out"),
        (S::Tombstoned, "tombstoned"),
        (S::Poisoned, "poisoned"),
    ];

    const fn position(state: &S) -> usize {
        match state {
            S::Creating => 0,
            S::Active => 1,
            S::Closing => 2,
            S::Closed => 3,
            S::Expired => 4,
            S::MigratingOut => 5,
            S::Tombstoned => 6,
            S::Poisoned => 7,
        }
    }

    #[test]
    fn context_state_str_pins_every_variant_name() {
        for (index, (state, name)) in EXPECTED.iter().enumerate() {
            assert_eq!(position(state), index, "table row {index} names {name}");
            assert_eq!(context_state_str(state), *name);
        }
    }

    #[test]
    fn context_not_active_withheld_text_is_pinned() {
        assert_eq!(CONTEXT_NOT_ACTIVE_WITHHELD, "context is not active");
    }
}
