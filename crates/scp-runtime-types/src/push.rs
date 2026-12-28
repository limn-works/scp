//! How a push message reaches a relay (`10-discovery-and-interop.md` §10.7.1).
//!
//! `scp-runtime-core`'s registrar calls the trait and `scp-transport` implements it. It sits
//! in this crate so that `scp-transport` compiles without waiting for `scp-runtime-core` and
//! the crates above it (ADR-070, amendment of 2026-12-28).

use std::future::Future;
use std::pin::Pin;

/// Why a [`PushRelayPublisher`] did not deliver a push message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushPublishError {
    /// The relay answered `ERR` with an ADR-004 code.
    #[error("relay error {code}: {msg}")]
    Rejected {
        /// The relay's code.
        code: u16,
        /// The relay's text.
        msg: String,
    },
    /// The relay is not connected, or the publish failed before an answer.
    #[error("relay unreachable: {reason}")]
    Unreachable {
        /// Why the publish did not reach the relay.
        reason: String,
    },
    /// The publisher has no path that carries a push message, so no later
    /// attempt can succeed.
    #[error("publisher cannot send push messages: {reason}")]
    Unsupported {
        /// Why the publisher cannot send.
        reason: String,
    },
}

/// Publishes one push message to one relay: a PUBLISH of `blob` at
/// `routing_id` on the connection to the relay whose canonical URL is
/// `relay_url`, returning once the relay answers.
pub trait PushRelayPublisher: Send + Sync {
    /// Publishes `blob` at `routing_id` on `relay_url`.
    ///
    /// # Errors
    ///
    /// [`PushPublishError::Rejected`] with the relay's code when the relay
    /// answers `ERR`; [`PushPublishError::Unreachable`] when no connection to
    /// the relay exists or the publish gets no answer;
    /// [`PushPublishError::Unsupported`] when the connection has no path for
    /// a push message.
    fn publish<'a>(
        &'a self,
        relay_url: &'a str,
        routing_id: [u8; 32],
        blob: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), PushPublishError>> + Send + 'a>>;
}
