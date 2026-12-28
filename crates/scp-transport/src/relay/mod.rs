//! Relay economic configuration, `.well-known/scp` parsing, STUN service,
//! bridge relay support, and connection URL validation.
//!
//! This module provides types and utilities for relay awareness in the
//! transport layer:
//!
//! - [`config`] -- relay economic config types and helpers for cost
//!   comparison and relay classification.
//! - [`connection`] -- relay URL validation with provenance-based
//!   transport security. Enforces `ws://` vs `wss://` rules per
//!   §10.12.6.
//! - [`wellknown`] -- `.well-known/scp` parsing with economic field
//!   support, bootstrap validation, and relay entry types.
//! - [`stun_service`] -- optional, stateless STUN server for NAT
//!   traversal (spec section 10.12.3). Any SCP relay MAY serve as
//!   a STUN endpoint.
//! - [`bridge`] -- node bridging for symmetric NAT fallback (spec section
//!   10.12.4): `BRIDGE_REGISTER` authentication and the registry of
//!   registered routing IDs.
//! - [`bridge_sessions`] -- the bridge node's session table: the session
//!   frames, their credit, caps and close rules (spec section 10.12.4
//!   **Sessions**).
//! - [`source_prefix`] -- the source prefix per-source limits key on, and
//!   the bridge's `source_tag` (ADR-004 `ipv6_source_prefix`).
//! - [`push`] -- the relay push sender seam ([`push::PushSender`],
//!   [`push::PushSendOutcome`]) that sends the §10.7.1 step 5 wake signal,
//!   with the APNs sender in [`push_apns`] (PUSH-010) and the FCM HTTP v1
//!   sender in [`push_fcm`] (PUSH-011), and the `WebPush` sender in
//!   `push_webpush` (PUSH-022), which only the `webpush` feature compiles.
//! - [`push_endpoint`] -- the ADR-004 `WebPush` endpoint refusal rule
//!   (PUSH-022): the endpoint URL rules, the special-purpose address rule,
//!   and the resolver that applies it to every address a host resolves to.
//! - `push_store` -- the relay's push registration store (spec section
//!   10.7.1 step 4), indexed by registration key, by routing ID and by
//!   token. Behind the `push-store` feature.
//! - [`push_dispatch`] -- the relay's push queue and drain task (spec
//!   section 10.7.1 step 5 and `PushDeregistration`, PUSH-008): one job per
//!   registered token after each stored blob, and removal after three
//!   consecutive delivery failures (an invalid token, or an unreachable
//!   `WebPush` push service).
//! - [`push_gate`] -- the relay's interception of every PUBLISH to its
//!   reserved push routing ID (spec section 10.7.1, PUSH-007): the
//!   [`push_gate::PushRole`] selection and the verify-then-store gate.
//!
//! See spec section 19.8 (relay monetization), section 18.3.3 (relay
//! operator configuration), section 10.12.3 (STUN service on relays),
//! section 10.12.4 (bridge relay), section 10.12.6 (transport security),
//! and ADR-033 acceptance criteria 12, 14.

pub mod bridge;
pub mod bridge_sessions;
pub mod config;
pub mod connection;
#[cfg(test)]
pub(crate) mod log_capture;
pub mod push;
pub mod push_apns;
pub mod push_dispatch;
pub mod push_endpoint;
pub mod push_fcm;
pub mod push_gate;
#[cfg(feature = "push-store")]
pub mod push_store;
#[cfg(test)]
pub(crate) mod push_test_server;
#[cfg(any(test, feature = "webpush"))]
pub mod push_webpush;
pub mod rate_limit;
pub mod source_prefix;
pub mod stun_service;
pub mod subscription;
pub mod wellknown;
