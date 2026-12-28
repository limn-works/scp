//! The payloads of the UCAN gate a bridge presents a token at (spec 07
//! §7.2.1 and §7.2.4).
//!
//! A context keeps one record of the UCAN nonces it has seen, its actor's
//! [`GovernanceClassS::ucan_nonce_tracker`](crate::context::state::GovernanceClassS).
//! A bridge gate therefore sends the token to the actor, which runs the
//! pipeline against that record, so a token spent at one gate of a context
//! is refused at every other gate of it. The bridge supplies only what it
//! owns: the proof tokens the caller passed, its DID resolver and its
//! revocation list.

use std::collections::HashMap;
use std::sync::Arc;

use scp_protocol::context::ContextError;
use scp_protocol::crypto::ucan::UcanError;
use scp_protocol::crypto::ucan::UcanToken;
use scp_protocol::crypto::ucan::capability::CapabilityUri;
use scp_protocol::crypto::ucan::revoke::RevocationList;
use scp_protocol::crypto::ucan::validate::{CapabilityValidation, DidResolver};
use tokio::sync::oneshot;

/// What a bridge's DID resolver contributes to an actor-side validation: the
/// resolver the bridge validated with before the gate moved into the actor.
pub type GateDidResolver = Arc<dyn DidResolver + Send + Sync>;

/// One token presented at a bridge gate that spends it (spec 07 §7.2.1).
pub struct UcanPresentation {
    /// The context the token is presented in.
    pub context_id: String,
    /// The presented token, parsed.
    pub token: UcanToken,
    /// The capability the gate requires (step 6).
    pub required: CapabilityUri,
    /// The DID presenting the token (step 5).
    pub presenting_agent_did: String,
    /// The caller's proof tokens, by CID (step 3).
    pub proofs: HashMap<String, UcanToken>,
    /// The bridge's DID resolver (steps 2 and 3).
    pub did_resolver: GateDidResolver,
    /// The bridge's revocation list; the actor refuses a CID this list or
    /// the context's own revocation set names (step 10).
    pub revocation_list: RevocationList,
}

/// One token a bridge evaluates without spending it (spec 07 §7.2.4).
pub struct UcanEvaluation {
    /// The context the token is evaluated in.
    pub context_id: String,
    /// The token, parsed.
    pub token: UcanToken,
    /// The capability challenged, or `None` for intrinsic validity.
    pub required: Option<CapabilityUri>,
    /// The DID presenting the token (step 5).
    pub presenting_agent_did: String,
    /// The caller's proof tokens, by CID (step 3).
    pub proofs: HashMap<String, UcanToken>,
    /// The bridge's DID resolver (steps 2 and 3).
    pub did_resolver: GateDidResolver,
    /// The bridge's revocation list (step 10).
    pub revocation_list: RevocationList,
}

/// Why the actor refused a presented token.
#[derive(Debug)]
pub enum UcanGateRefusal {
    /// The token failed a step of the spec 07 §7.2.1 pipeline.
    Ucan(UcanError),
    /// The context refused: it is not `Active`, or the nonce record the
    /// presentation made did not persist (ADR-049 §9 Class S).
    Context(ContextError),
}

impl std::fmt::Display for UcanGateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ucan(e) => e.fmt(f),
            Self::Context(e) => e.fmt(f),
        }
    }
}

/// The reply of [`crate::context::actor::commands::GovernanceCommand::PresentUcan`].
pub type PresentUcanReply = oneshot::Sender<Result<(), UcanGateRefusal>>;

/// The reply of [`crate::context::actor::commands::GovernanceCommand::EvaluateUcan`].
pub type EvaluateUcanReply = oneshot::Sender<Result<CapabilityValidation, ContextError>>;

/// Forwards to a shared [`GateDidResolver`], which `ValidationContext` cannot
/// hold unsized.
pub struct SharedDidResolver<'a>(pub &'a (dyn DidResolver + Send + Sync));

impl DidResolver for SharedDidResolver<'_> {
    fn resolve_public_key(&self, did: &str) -> Result<[u8; 32], UcanError> {
        self.0.resolve_public_key(did)
    }

    fn resolve_public_key_by_kid(
        &self,
        did: &str,
        kid: scp_did::SigningKeyId,
    ) -> Result<[u8; 32], UcanError> {
        self.0.resolve_public_key_by_kid(did, kid)
    }
}
