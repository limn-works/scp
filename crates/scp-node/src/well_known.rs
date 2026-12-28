//! `.well-known/scp` route handler.
//!
//! Dynamically generates the `.well-known/scp` JSON document from current
//! node state on each request. The response includes the operator's DID,
//! primary relay URL, and any registered broadcast contexts.
//!
//! See spec section 18.3 for the document format.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use scp_core::well_known::{RelayConfig, WellKnownContext, WellKnownScp};

/// Characters that must be percent-encoded when embedded as a query parameter
/// value.  Preserves URL-safe characters (`:`, `/`, `.`, `?`, `@`) so relay
/// URLs remain human-readable, while encoding delimiters that would break
/// query-string parsing.
const QUERY_VALUE: &AsciiSet = &CONTROLS
    .add(b'%')
    .add(b'&')
    .add(b'=')
    .add(b'#')
    .add(b'+')
    .add(b' ');

use crate::http::NodeState;

/// Returns the list of transports advertised in `.well-known/scp`.
///
/// A transport is named only when this process runs its listener, so the
/// document never advertises a transport nothing serves (spec §10.14.3 item 1):
///
/// - `"websocket"` -> always: the public listener serves it, and the node does
///   not serve without that listener (spec §10.5.1, mandatory baseline).
/// - `"quic"` -> only when the QUIC listener bound and started
///   (`quic_listening == true`). In no-domain (plaintext) mode, or after a
///   failed UDP bind, QUIC is not served and is not advertised.
///
/// The node runs no WebTransport session listener (spec §10.15.2), no UDP/DTLS
/// listener (§10.16) and no CoAP endpoint (§10.16.2), so it never names
/// `"webtransport"`, `"udp-dtls"` or `"coap"`. The node's HTTP/3 listener (the
/// `http3` feature) answers `.well-known/scp` and returns 404 for every other
/// path, so it is not a WebTransport listener. No cargo feature adds a
/// transport here.
///
/// See spec §10.5.1 and §10.14.3.
#[must_use]
fn advertised_transports(quic_listening: bool) -> Vec<String> {
    let mut transports = vec!["websocket".to_owned()];
    // `quic_listening` is only ever `true` when the `quic` feature is enabled
    // (the field that feeds it is gated), so this reflects the running listener.
    if quic_listening {
        transports.push("quic".to_owned());
    }
    transports
}

/// Returns whether this node serves a relay-side QUIC listener.
///
/// `true` only when the `quic` feature is enabled and the QUIC listener
/// actually bound and started (set by [`ApplicationNode::serve`] after a
/// successful UDP bind, not merely when the QUIC server config was built).
/// Always `false` without the feature. Reading the *running* state rather than
/// the config-built state ensures `.well-known/scp` does not advertise `"quic"`
/// when the bind failed and the node degraded to WebSocket-only.
///
/// [`ApplicationNode::serve`]: crate::ApplicationNode::serve
//
// Not `const fn`: with the `quic` feature the body performs an atomic load,
// which is not permitted in a const context. Without the feature the body is
// trivially const-able, so silence the lint on that build only.
#[cfg_attr(not(feature = "quic"), allow(clippy::missing_const_for_fn))]
#[must_use]
fn quic_listening(state: &NodeState) -> bool {
    #[cfg(feature = "quic")]
    {
        state
            .quic_listening
            .load(std::sync::atomic::Ordering::Acquire)
    }
    #[cfg(not(feature = "quic"))]
    {
        let _ = state;
        false
    }
}

/// Builds the complete [`WellKnownScp`] document from node state.
///
/// Shared between the Axum handler (HTTP/1.1 + HTTP/2) and the HTTP/3
/// request handler to guarantee identical responses across transports.
pub async fn build_well_known_scp(state: &NodeState) -> WellKnownScp {
    // Read the node's live slot ONCE for the whole document. Every address in
    // this response — the top-level `relay` field and the `relay=` parameter of
    // every `scp://context/…` invite URI — is then the node's single current
    // address, so a NAT tier change landing mid-build cannot produce a document
    // that advertises two different endpoints. See
    // [`LiveSlot`](crate::LiveSlot).
    let relay_url = state.live_state.get().relay.url().to_owned();

    let contexts = {
        let guard = state.broadcast_contexts.read().await;
        if guard.is_empty() {
            None
        } else {
            Some(
                guard
                    .values()
                    .map(|ctx| {
                        let encoded_relay = utf8_percent_encode(&relay_url, QUERY_VALUE);
                        let name_param = ctx
                            .name
                            .as_ref()
                            .map(|n| {
                                let encoded = utf8_percent_encode(n, QUERY_VALUE);
                                format!("&name={encoded}")
                            })
                            .unwrap_or_default();
                        let uri = format!(
                            "scp://context/{}?relay={encoded_relay}&mode=broadcast{name_param}",
                            ctx.id,
                        );
                        WellKnownContext {
                            id: ctx.id.clone(),
                            name: ctx.name.clone(),
                            mode: Some("broadcast".to_owned()),
                            uri: Some(uri),
                        }
                    })
                    .collect::<Vec<_>>(),
            )
        }
    };

    let rc = &state.relay_config;
    let relay_config = RelayConfig {
        max_blob_size: Some(rc.max_blob_size as u64),
        // Spec §18.3.3: unit is "per minute"; transport field is per-second.
        rate_limit_publish: Some(rc.rate_limit_publishes_per_second.saturating_mul(60)),
        // Spec §18.3.3: "Maximum concurrent subscriptions per connection."
        rate_limit_subscribe: Some(
            u32::try_from(rc.max_subscriptions_per_connection).unwrap_or(u32::MAX),
        ),
        transports: Some(advertised_transports(quic_listening(state))),
        // ADR-004 VAPID key publication: the running sender's key, so the
        // published key and the key that signs every wake are one value.
        webpush_vapid_key: rc
            .push
            .webpush_sender()
            .map(|sender| sender.vapid_k().to_owned()),
        economic: None,
    };

    WellKnownScp {
        version: 1,
        did: state.did.clone(),
        relay: relay_url,
        contexts,
        relay_config: Some(relay_config),
        handles: None,
    }
}

/// Axum handler for `GET /.well-known/scp`.
///
/// Reads the current node state (DID, relay URL, registered broadcast
/// contexts) and constructs a [`WellKnownScp`] response. The document
/// is generated fresh on every request -- never cached (spec section
/// 18.6.4: "dynamically generated from node state").
///
/// Returns `application/json` with the `WellKnownScp` payload.
pub async fn well_known_handler(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let doc = build_well_known_scp(&state).await;
    (StatusCode::OK, Json(doc))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn advertised_transports_without_running_listeners_is_websocket_only() {
        // No QUIC listener runs, and no other listener exists in the node, so
        // the document names only the baseline. A transport added by a cargo
        // feature alone (`http3`, or any other) breaks this equality in the
        // build that enables the feature.
        assert_eq!(
            advertised_transports(false),
            vec!["websocket".to_owned()],
            "a node with no QUIC listener running must advertise websocket alone"
        );
    }

    #[test]
    fn advertised_transports_names_quic_only_while_its_listener_runs() {
        // The running QUIC listener adds exactly `quic`, after the baseline
        // (§10.5.1, §10.14.3 item 1).
        assert_eq!(
            advertised_transports(true),
            vec!["websocket".to_owned(), "quic".to_owned()],
            "a running QUIC listener must add quic and nothing else"
        );
    }
}
