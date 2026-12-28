//! The ports a [`MemberClient`](crate::MemberClient) is built over
//! (`05-contexts.md` §5.16.7; ADR-071 decision 7; ADR-052, flat-config
//! construction).
//!
//! A member client holds no key and dials no socket itself. Its embedder,
//! a bridge instance on a native SDK or the browser tab, hands it:
//! - a [`MemberSigner`], which signs under the member's identity keys in
//!   their custody;
//! - a [`SigningAnchorSource`], which names the identifier, the
//!   `key_state_head` and the `#active` key a log-anchored signature takes
//!   (`09-security-model.md` §9.7.4.2 R10);
//! - a [`ResolvedStateSource`], which returns the [`ResolvedState`] of an
//!   identifier (`03-identity.md` §3.10.10);
//! - a [`ContextLink`], the byte carrier of the member's context link to
//!   its running context (`05-contexts.md` §5.16.7, "Context link");
//! - a [`MemberStore`](crate::MemberStore), its hold of a store under the
//!   [`Storage`](crate::Storage) port, and a [`scp_clock::Clock`].
//!
//! Every port that may wait on custody, storage or a network returns a
//! [`PortFuture`]. Test ports live in the `testing` module, which a build
//! without the `testing` feature cannot name.

use std::future::Future;
use std::pin::Pin;

use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_crypto::signer::SignError;
use scp_did::{Identifier, NodeUrl};
use scp_kel::{ResolutionVerdict, ResolvedState};
use scp_protocol::crypto::canonical::SignedPreimage;

/// A future a member-client port returns.
///
/// It is `Send` on native targets, where a bridge drives it from any
/// thread, and not on wasm32, where a browser promise is not `Send` and the
/// tab runs one thread.
#[cfg(not(target_arch = "wasm32"))]
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// A future a member-client port returns.
///
/// It is `Send` on native targets, where a bridge drives it from any
/// thread, and not on wasm32, where a browser promise is not `Send` and the
/// tab runs one thread.
#[cfg(target_arch = "wasm32")]
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Signs under the member's `#active` key, which stays in its custody.
///
/// A bridge implements it over its key custody's composite signing, and the
/// browser over `JsKeyCustody`, so no key enters the member client.
pub trait MemberSigner: Send + Sync {
    /// Signs `preimage` whole under the composite key whose public half is
    /// `key`, in the `#active` signature context (`09-security-model.md`
    /// §9.5), and returns the signature field holding it.
    ///
    /// # Errors
    ///
    /// [`SignError::KeyUnavailable`] when the custody holds no such key;
    /// [`SignError::Custody`] or [`SignError::Backend`] when it cannot sign.
    fn sign<'a>(
        &'a self,
        key: &'a CompositePublicKey,
        preimage: &'a SignedPreimage,
    ) -> PortFuture<'a, Result<ScpSignature, SignError>>;
}

/// What a log-anchored signature of the member names
/// (`09-security-model.md` §9.7.4.2 R10, "Every device that signs a
/// log-anchored artifact persists a `HeldHeadMarker`").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningAnchor {
    /// The member's identifier.
    pub identifier: Identifier,
    /// The preimage digest of the latest state-carrying event at or before
    /// the head the member's `HeldHeadMarker` names.
    pub key_state_head: [u8; 32],
    /// The composite key that event's key state lists `Current` in the
    /// `#active` role, the one key the member signs under (§9.5).
    pub signing_key: CompositePublicKey,
}

/// Why a [`SigningAnchorSource`] named no anchor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigningAnchorError {
    /// The member's `HeldHeadMarker` names no head, or its key state lists
    /// no `Current` `#active` key there, so the device signs no
    /// log-anchored artifact (`IdentityError::NoAdoptedHead`,
    /// `03-identity.md` §3.10.10).
    #[error("the member's held-head marker names no adopted head")]
    NoAdoptedHead,
    /// The source could not read the member's marker or its key state.
    #[error("the signing anchor could not be read: {0}")]
    Unavailable(String),
}

/// Names the anchor of the member's next log-anchored signature
/// (`09-security-model.md` §9.7.4.2 R10).
///
/// A bridge implements it over its identity registry's `signing_anchor`,
/// for the one identity the member client acts as.
pub trait SigningAnchorSource: Send + Sync {
    /// The member's identifier, its `key_state_head` and its `#active` key
    /// at that head.
    ///
    /// # Errors
    ///
    /// [`SigningAnchorError::NoAdoptedHead`] where the device signs no
    /// log-anchored artifact, and [`SigningAnchorError::Unavailable`] where
    /// the source cannot read.
    fn signing_anchor(&self) -> PortFuture<'_, Result<SigningAnchor, SigningAnchorError>>;
}

/// Why a [`ResolvedStateSource`] returned no [`ResolvedState`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolvedStateError {
    /// The resolution's verdict carries no accepted key state: every
    /// verdict but `Confirmed` and `Adopted` (`03-identity.md` §3.10.10,
    /// `ResolutionOutcome::key_state`).
    #[error("the resolution accepted no key state: {0:?}")]
    Unresolved(ResolutionVerdict),
    /// The resolution failed locally, as a storage or persistence error.
    #[error("the resolution failed: {0}")]
    Unavailable(String),
}

/// Returns the [`ResolvedState`] of an identifier (`03-identity.md`
/// §3.10.10).
///
/// The member client reads it for each operator, for a member whose head
/// record it checks, and for a subscriber whose item it checks. A bridge
/// implements it over its identity registry's `resolve`.
pub trait ResolvedStateSource: Send + Sync {
    /// The key state a resolution of `identifier` accepted.
    ///
    /// # Errors
    ///
    /// [`ResolvedStateError::Unresolved`] for a verdict that accepted no key
    /// state, and [`ResolvedStateError::Unavailable`] for a local failure.
    fn resolved_state<'a>(
        &'a self,
        identifier: &'a Identifier,
    ) -> PortFuture<'a, Result<ResolvedState, ResolvedStateError>>;
}

/// The byte carrier of a member's context link (`05-contexts.md` §5.16.7,
/// "Context link").
///
/// It carries one connection to the node an address record names, and
/// carries only bytes: the member client writes the route prefix, runs the
/// handshake and seals every frame, so the carrier and the node see only
/// the cleartext `route_id` and ciphertext. Inbound bytes reach the member
/// client from its embedder. A bridge dials through its node client's
/// `link`, the one dial site of `09-security-model.md` §9.13, and the
/// browser through its node sockets.
pub trait ContextLink: Send + Sync {
    /// Opens a connection to `url`, closing any connection it held.
    ///
    /// # Errors
    ///
    /// A carrier-specific error string when the connection cannot open.
    fn open(&self, url: &NodeUrl) -> Result<(), String>;

    /// Writes `bytes` to the open connection.
    ///
    /// # Errors
    ///
    /// A carrier-specific error string when no connection is open or the
    /// write fails.
    fn send(&self, bytes: Vec<u8>) -> Result<(), String>;

    /// Closes the open connection; closing with none open changes nothing.
    fn close(&self);
}
