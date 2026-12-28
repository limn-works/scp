//! The transport operations a context calls (`05-contexts.md`, ADR-008).
//!
//! The trait sits in this crate and not beside the builder that calls it, so that
//! `scp-transport`, which implements it, compiles without waiting for `scp-runtime-core`
//! and the crates above it (ADR-070, amendment of 2026-12-28).

use scp_protocol::context::builder::ContextCreationError;
use scp_protocol::context::{ContextError, ContextParams};

/// Provides transport operations needed during context creation.
///
/// Implementors handle relay connectivity checks and context publication /
/// deletion.
///
/// # Async discipline (ADR-049 Decision 7)
///
/// This is a partial-async trait. The transport-I/O methods (`publish_context`,
/// `delete_published`, `send_message`, `send_to_routing_id`,
/// `publish_key_package`) are `async` and `.await` the underlying async
/// transport adapter directly — the `block_in_place` sync→async bridge in
/// `scp-transport`'s `RelayTransportProvider` is deleted. The `is_connected`
/// method stays **sync**: it reads an `AtomicBool` and touches no async I/O.
/// This is the ADR's explicit `is_connected`-stays-sync carve-out.
///
/// Held as `Arc<dyn ContextTransportProvider>` inside `ActorDeps` (moved into
/// `tokio::spawn`), so the async futures must be **Send** — plain
/// `#[async_trait]`, not `?Send`.
#[async_trait::async_trait]
pub trait ContextTransportProvider: Send + Sync {
    /// Returns the provider's connection flag.
    ///
    /// Each implementor states what sets its flag. `RelayTransportProvider` in
    /// `scp-transport` sets it at construction and changes it only through its
    /// `mark_*` methods, which no adapter path calls, so a `true` result does
    /// not mean a relay is reachable now. No production caller reads this
    /// method to decide whether a send can succeed; a send reports its own
    /// failure.
    fn is_connected(&self) -> bool;

    /// Publishes the context announcement to connected relays.
    ///
    /// # Errors
    ///
    /// Returns [`ContextCreationError`] if publication fails.
    async fn publish_context(
        &self,
        context_id: &[u8; 32],
        params: &ContextParams,
    ) -> Result<(), ContextCreationError>;

    /// Best-effort deletion of any published blobs for the context (rollback).
    ///
    /// # Errors
    ///
    /// Returns [`ContextCreationError`] if deletion fails. Callers may
    /// ignore this error during rollback (best-effort).
    async fn delete_published(&self, context_id: &[u8; 32]) -> Result<(), ContextCreationError>;

    // -- Messaging operations (SCP-020) ------------------------------------

    /// Sends an encrypted message via transport, asking the relay to store it
    /// for `ttl`.
    ///
    /// The caller builds `ttl` with the
    /// [`BlobTtl`](scp_protocol::envelope::outer::BlobTtl) constructor for the
    /// kind of message it sends or, for a Commit retry, from the first attempt
    /// ([`BlobTtl::republish_commit`](scp_protocol::envelope::outer::BlobTtl::republish_commit))
    /// (`09-security-model.md` §9.10.2 "Blob TTL by message type" and
    /// "Republish rule"). An implementation frames it unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::TransportFailed`] if sending fails.
    async fn send_message(
        &self,
        context_id: &[u8; 32],
        encrypted_payload: &[u8],
        ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), ContextError>;

    /// Sends a payload to a specific routing ID (e.g., personal invitation routing ID).
    ///
    /// Used for Welcome delivery (spec §5.12.3). The `ttl` is seconds.
    ///
    /// Default: not supported (returns error).
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::TransportFailed`] if sending fails.
    async fn send_to_routing_id(
        &self,
        _routing_id: &[u8; 32],
        _payload: &[u8],
        _ttl: u32,
    ) -> Result<(), ContextError> {
        Err(ContextError::TransportFailed(
            "send_to_routing_id not supported".into(),
        ))
    }

    /// Publishes a public `KeyPackage`'s TLS-serialized bytes so other members
    /// can fetch it for offline member addition (§9.16.1). The
    /// `KeyPackageStoreActor` calls this for each pooled KP not yet published.
    ///
    /// `owner_did` is the DID that owns the `KeyPackage`. The relay routing id
    /// is the canonical `derive_key_package_routing_id(owner_did)`
    /// (`09-security-model.md` §9.7.4 **`KeyPackage` routing ID**) so a peer can
    /// fetch this identity's published `KeyPackage`s with
    /// the SAME id the canonical fetcher computes from the owner's DID. The id
    /// MUST be per-DID: a relay-URL-only id collides every identity onto one
    /// bucket and makes published KPs unfetchable by the canonical path.
    ///
    /// There is no `relay_url` parameter: routing is fully determined by
    /// `owner_did`, and the relay the bytes land on is the adapter's OWN
    /// connection (the production impl publishes through its single configured
    /// adapter). Each `KeyPackage` is therefore published exactly once, not
    /// fanned out per relay URL — a `relay_url` argument would be silently
    /// discarded and imply a fan-out that does not happen.
    ///
    /// Publication is idempotent at the relay: the same `kp_bytes` published
    /// twice resolves to the same content-addressed blob, so a re-publish
    /// (e.g. after an actor respawn) is harmless.
    ///
    /// Default: not supported (returns error). Production transports override.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::TransportFailed`] if publication fails.
    async fn publish_key_package(
        &self,
        _owner_did: &str,
        _kp_bytes: &[u8],
    ) -> Result<(), ContextError> {
        Err(ContextError::TransportFailed(
            "publish_key_package not supported".into(),
        ))
    }
}
