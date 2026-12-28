#![allow(
    clippy::unused_async,
    clippy::doc_markdown,
    clippy::too_long_first_doc_paragraph
)]
//! Broadcast handlers — see
//! [`BroadcastCommand`]
//! and plan §"Broadcast contexts".
//!
//! # Phase 2A.5 -- actor-shape dispatch
//!
//! The handler's primary entry point `dispatch` takes
//! `(&mut PerContextState, &ActorDeps, BroadcastCommand)` and routes
//! non-publish variants through `crate::helpers`.
//! Every valid context has a registered per-context actor, so a command
//! that finds no actor is replied to with a typed
//! [`ContextError::ContextNotRegistered`]
//! by the supervisor's no-actor fallback.
//!
//! # Publish signing (ADR-049 Decision 7a)
//!
//! [`BroadcastCommand::PublishBroadcast`] and
//! [`BroadcastCommand::PublishBroadcastContent`] carry the author's
//! `CommandSigner`. The handler reserves the author's broadcast sequence,
//! signs the broadcast signing payload through `CommandSigner::sign_bounded_ed25519`, and seals in
//! one actor turn, under [`SIGNING_HANDLER_TIMEOUT`]. A refused or timed-out
//! sign rolls the reservation back in the same turn, and the mailbox
//! serializes publishes, so two publishes never share a sequence. A publish
//! stalls its own context for up to `SIGN_TIMEOUT` while custody answers.

use scp_protocol::context::ContextError;
use scp_protocol::crypto::ucan::replay::ReplayDefense;
use scp_protocol::crypto::ucan::validate::{
    DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, InMemoryProofResolver, NonceTracker, TokenNbCaveatResolver,
    ValidationContext,
};
use tokio::sync::oneshot;

use scp_runtime_core::context::actor::class_s::{BroadcastContextClassCMut, ClassSCell};
use scp_runtime_core::context::actor::commands::{
    BlockBroadcastSubscriberReply, BroadcastAdmissionReply, BroadcastBlockPayload,
    BroadcastCommand, HandleBroadcastKeyRequestReply, PublishBroadcastReply,
    SubscribeBroadcastPayload, SubscribeBroadcastReply, UnsubscribeBroadcastPayload,
    UnsubscribeBroadcastReply,
};
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::actor::outcome::{Outcome, outcome_error_sketch};
use scp_runtime_core::context::actor::signer::{CommandSigner, SIGNING_HANDLER_TIMEOUT};

use scp_runtime_core::context::shared::economy::ContextRevocationChecker;
use scp_runtime_core::context::shared::economy::KeyResolverDidResolver;

use scp_runtime_core::context::actor::handle::HANDLER_TIMEOUT;

/// Dispatch a [`BroadcastCommand`] against actor-owned cell and deps.
///
/// The publish variants sign through the payload's `CommandSigner` inside
/// this turn (ADR-049 Decision 7a); see the module docs.
pub async fn dispatch(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    cmd: BroadcastCommand,
) -> Outcome<()> {
    Box::pin(dispatch_inner(cell, deps, cmd)).await
}

async fn dispatch_inner(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    cmd: BroadcastCommand,
) -> Outcome<()> {
    match cmd {
        BroadcastCommand::SubscribeBroadcast { payload, reply } => {
            handle_subscribe_broadcast(cell, deps, *payload, reply).await
        }
        BroadcastCommand::UnsubscribeBroadcast { payload, reply } => {
            handle_unsubscribe_broadcast(cell, deps, *payload, reply).await
        }
        BroadcastCommand::BlockBroadcastSubscriber { payload, reply } => {
            handle_block_broadcast_subscriber(cell, deps, *payload, reply).await
        }
        BroadcastCommand::UnblockBroadcastSubscriber { payload, reply } => {
            handle_unblock_broadcast_subscriber(cell, deps, *payload, reply).await
        }
        BroadcastCommand::HandleBroadcastKeyRequest {
            context_id,
            author_did,
            requester_did,
            wrapping_pubkey,
            reply,
        } => {
            handle_handle_broadcast_key_request(
                cell,
                deps,
                &context_id,
                &author_did,
                &requester_did,
                wrapping_pubkey,
                reply,
            )
            .await
        }
        BroadcastCommand::BroadcastSubscriberCount { context_id, reply } => {
            handle_broadcast_subscriber_count(cell, &context_id, reply).await
        }
        BroadcastCommand::IsBroadcastSubscriber {
            context_id,
            did,
            reply,
        } => handle_is_broadcast_subscriber(cell, &context_id, &did, reply).await,
        BroadcastCommand::BroadcastAdmission { context_id, reply } => {
            handle_broadcast_admission(cell, &context_id, reply).await
        }
        BroadcastCommand::PublishBroadcast { payload, reply } => {
            let p = *payload;
            let publish = PublishRequest {
                context_id: &p.context_id,
                author_did: &p.author_did,
                payload: Ok(p.payload),
                signer: &p.signer,
            };
            handle_publish_broadcast(cell, deps, publish, reply).await
        }
        BroadcastCommand::PublishBroadcastContent { payload, reply } => {
            let p = *payload;
            let bytes =
                scp_protocol::context::broadcast_content::serialize_broadcast_content(&p.content)
                    .map_err(|e| {
                        ContextError::CryptoFailed(format!("content serialization failed: {e}"))
                    });
            let publish = PublishRequest {
                context_id: &p.context_id,
                author_did: &p.author_did,
                payload: bytes,
                signer: &p.signer,
            };
            handle_publish_broadcast(cell, deps, publish, reply).await
        }
        #[cfg(feature = "testing")]
        BroadcastCommand::SeedBroadcastAuthor {
            author_did, reply, ..
        } => handle_seed_broadcast_author(cell, &author_did, reply),
    }
}

async fn handle_subscribe_broadcast(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    p: SubscribeBroadcastPayload,
    reply: SubscribeBroadcastReply,
) -> Outcome<()> {
    let context_id = p.context_id.clone();

    // Build the real UCAN [`ValidationContext`] the gated-admission arm of
    // [`BroadcastContext::subscribe`] requires (spec §5.14.4: a gated
    // `messages:read` grant MUST be verified with the full validation pipeline,
    // §07:70). This mirrors `saga::validate_ucan_rebind` — the sole other
    // in-actor `ValidationContext` builder — reusing the SAME VM-aware DID→key
    // and per-context revocation adapters so the answer never diverges from the
    // rest of the runtime.
    //
    // Every input is CLONED out of actor-owned state HERE, before the
    // `&mut cell` borrow that `subscribe_broadcast` takes. `ClassSCell` exposes
    // state only through `Deref` to `&PerContextState`; a live shared borrow
    // into `cell` would conflict with the helper's `&mut cell`, so the ceiling /
    // creator / revocation set are all materialised as owned values first.
    let ceiling = cell.role_state.ceiling().to_ucan_string_set();
    let creator_did = cell.role_state.creator_did.clone();
    let revoked = cell.governance().ucan_revocation_set().clone();
    // Proof resolver: EMPTY, by design. Per spec §5.14.4 a gated `messages:read`
    // grant is issued DIRECTLY by the context admin/creator — a ROOT token
    // (`prf = []`) whose root issuer IS `context_creator_did`. Intra-context
    // DELEGATION of `messages:read` is not a supported path (the subscribe API
    // carries a single token, not a proof bundle, so a subscriber cannot even
    // supply parent proofs), and there is NO intra-context `messages:read`
    // delegation proof store — the only runtime proof store, `xctx_ucan_proofs`,
    // is the CROSS-context outlet-invocation saga store (empty outside an active
    // saga) and holds `outlet_invoke` proofs, NOT read grants. So we deliberately
    // do NOT clone `xctx_ucan_proofs` here (that would risk cross-contaminating a
    // read-grant validation with unrelated outlet proofs). `verify_delegation_chain`
    // no-ops on a root token's empty `prf`, so this empty resolver is never
    // consulted on the supported path; an out-of-spec DELEGATED grant instead
    // fails closed (`DelegationChainBroken`) — the correct rejection.
    let proof_resolver = InMemoryProofResolver::new();
    let did_resolver = KeyResolverDidResolver::new(&deps.key_resolver);
    let revocation_checker = ContextRevocationChecker {
        revoked_cids: &revoked,
    };
    // Step 9 runs here (spec 07 §7.2.1, "Broadcast admission"): the grant's
    // nonce is checked for freshness and recorded in the context's UCAN nonce
    // tracker, so a grant is admitted once and a subscriber that subscribes
    // again presents a new grant. The helper hands the tracker in under gated
    // admission and commits the record with the registry add fail-closed.
    // Note: a read-access ban is enforced via the durable `banned_subscribers`
    // record (and, for a still-present read-revoked member,
    // `read_exclusion_list` as defense-in-depth) — NOT via
    // `revoked_spending_ucan_cids`, which drives the separate spending-UCAN
    // revocation path and is inert for read grants.
    let admit = |bc: &mut BroadcastContextClassCMut<'_>,
                 tracker: Option<&mut (dyn NonceTracker + Send)>| {
        let Some(tracker) = tracker else {
            // Open admission validates no token, so no tracker is consulted.
            return bc.subscribe::<KeyResolverDidResolver<'_>, ContextRevocationChecker<'_>, InMemoryProofResolver, std::collections::hash_map::RandomState>(
                p.subscriber_did.as_ref(),
                p.ucan.as_ref(),
                p.timestamp,
                None,
            );
        };
        let mut validation_ctx = ValidationContext {
            did_resolver: &did_resolver,
            replay: ReplayDefense::Tracked(tracker),
            revocation_checker: &revocation_checker,
            proof_resolver: &proof_resolver,
            ceiling: &ceiling,
            context_creator_did: &creator_did,
            // The `messages:read` grant is issued TO the subscriber, so the
            // subscriber's DID is the audience the pipeline's step-5 check
            // binds against.
            presenting_agent_did: p.subscriber_did.as_ref(),
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: deps.clock.as_ref(),
            // §7.3.8: Step 11b reads the presented token's own signed `nb`. A
            // `messages:read` grant is non-outlet and mints with `nb = None`,
            // so the caveat steps admit it unchanged; a token that does carry
            // an `nb` has its time-box enforced rather than ignored.
            caveat_resolver: &TokenNbCaveatResolver,
        };
        bc.subscribe(
            p.subscriber_did.as_ref(),
            p.ucan.as_ref(),
            p.timestamp,
            Some(&mut validation_ctx),
        )
    };

    let subscribe_fut =
        crate::helpers::subscribe_broadcast(cell, deps, &p.context_id, &p.subscriber_did, admit);

    // Bound first, so the timed-out future and its borrow of `cell` are gone
    // before the timeout arm persists.
    let subscribed = tokio::time::timeout(HANDLER_TIMEOUT, subscribe_fut).await;
    let (outcome, reply_result) = match subscribed {
        Ok(Ok(result)) => (Outcome::ok_mutated(()), Ok(result)),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err_mutated(sketch), Err(e))
        }
        Err(_elapsed) => {
            // The timeout dropped a gated admission's persist, and the drop
            // ran its compensation, so memory lists no subscriber. A write the
            // persist started keeps running in the actor's one snapshot writer
            // and lists the subscriber; this write takes the next turn
            // (`ActorDeps::snapshot_writer`) and stores the compensated state, so
            // the stored snapshot a restore reads lists no subscriber. When
            // this write does not land, the refusal says so.
            let compensated = tokio::time::timeout(
                HANDLER_TIMEOUT,
                cell.commit_class_s_keep(deps, &context_id, |_| Ok(())),
            )
            .await;
            let err = match compensated {
                Ok(Ok(())) => ContextError::TransportTimeout(format!(
                    "subscribe_broadcast exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
                )),
                Ok(Err(e)) => e,
                Err(_) => ContextError::PersistenceFailed(format!(
                    "subscribe_broadcast exceeded {HANDLER_TIMEOUT:?} budget for context \
                     {context_id}, and the state without the subscriber was not persisted \
                     within another {HANDLER_TIMEOUT:?}"
                )),
            };
            let sketch = outcome_error_sketch(&err);
            (Outcome::err_mutated(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_unsubscribe_broadcast(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    p: UnsubscribeBroadcastPayload,
    reply: UnsubscribeBroadcastReply,
) -> Outcome<()> {
    let context_id = p.context_id.clone();

    let unsub_fut = async {
        crate::helpers::unsubscribe_broadcast(
            cell,
            deps,
            &p.context_id,
            &p.subscriber_did,
            p.rotate_keys,
        )
        .await
    };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, unsub_fut).await {
        Ok(Ok(result)) => (Outcome::ok_mutated(()), Ok(result)),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err_mutated(sketch), Err(e))
        }
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "unsubscribe_broadcast exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err_mutated(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_block_broadcast_subscriber(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    p: BroadcastBlockPayload,
    reply: BlockBroadcastSubscriberReply,
) -> Outcome<()> {
    let context_id = p.context_id.clone();

    let block_fut = async {
        crate::helpers::block_broadcast_subscriber(
            cell,
            deps,
            &p.context_id,
            &p.author_did,
            &p.subscriber_did,
        )
        .await
    };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, block_fut).await {
        Ok(Ok(result)) => (Outcome::ok_mutated(()), Ok(result)),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err_mutated(sketch), Err(e))
        }
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "block_broadcast_subscriber exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err_mutated(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_unblock_broadcast_subscriber(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    p: BroadcastBlockPayload,
    reply: oneshot::Sender<Result<(), ContextError>>,
) -> Outcome<()> {
    let context_id = p.context_id.clone();

    let unblock_fut = async {
        crate::helpers::unblock_broadcast_subscriber(
            cell,
            deps,
            &p.context_id,
            &p.author_did,
            &p.subscriber_did,
        )
        .await
    };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, unblock_fut).await {
        Ok(Ok(())) => (Outcome::ok_mutated(()), Ok(())),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err_mutated(sketch), Err(e))
        }
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "unblock_broadcast_subscriber exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err_mutated(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_handle_broadcast_key_request(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    author_did: &scp_did::DID,
    requester_did: &scp_did::DID,
    wrapping_pubkey: scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
    reply: HandleBroadcastKeyRequestReply,
) -> Outcome<()> {
    let key_req_fut = async {
        scp_runtime_core::context::shared::broadcast::handle_broadcast_key_request(
            cell,
            deps,
            author_did,
            requester_did,
            &wrapping_pubkey,
        )
    };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, key_req_fut).await {
        Ok(Ok(decision)) => (Outcome::ok(()), Ok(decision)),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err(sketch), Err(e))
        }
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "handle_broadcast_key_request exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_broadcast_subscriber_count(
    cell: &mut ClassSCell,
    context_id: &str,
    reply: oneshot::Sender<Result<Option<usize>, ContextError>>,
) -> Outcome<()> {
    let count_fut = async { crate::helpers::broadcast_subscriber_count(cell) };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, count_fut).await {
        Ok(count) => (Outcome::ok(()), Ok(count)),
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "broadcast_subscriber_count exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_is_broadcast_subscriber(
    cell: &mut ClassSCell,
    context_id: &str,
    did: &str,
    reply: oneshot::Sender<Result<bool, ContextError>>,
) -> Outcome<()> {
    let is_fut = async { crate::helpers::is_broadcast_subscriber(cell, did) };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, is_fut).await {
        Ok(is) => (Outcome::ok(()), Ok(is)),
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "is_broadcast_subscriber exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

async fn handle_broadcast_admission(
    cell: &mut ClassSCell,
    context_id: &str,
    reply: BroadcastAdmissionReply,
) -> Outcome<()> {
    let admission_fut = async { crate::helpers::broadcast_admission(cell) };

    let (outcome, reply_result) = match tokio::time::timeout(HANDLER_TIMEOUT, admission_fut).await {
        Ok(admission) => (Outcome::ok(()), Ok(admission)),
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "broadcast_admission exceeded {HANDLER_TIMEOUT:?} budget for context {context_id}"
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

/// One publish request, as the two publish variants deliver it.
struct PublishRequest<'a> {
    context_id: &'a str,
    author_did: &'a scp_did::DID,
    /// The plaintext, or the error serializing `BroadcastContent` produced.
    payload: Result<Vec<u8>, ContextError>,
    signer: &'a CommandSigner,
}

/// Publishes in one actor turn through
/// [`publish_broadcast_in_turn`](crate::helpers::publish_broadcast_in_turn),
/// under [`SIGNING_HANDLER_TIMEOUT`] so a stalled custody fails with
/// `SCP-CRYPTO-4062` before the turn budget expires. Reports `mutated` on
/// every publish attempt, because a sealed publish consumes the sequence and
/// a failed one has reserved and rolled it back.
async fn handle_publish_broadcast(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    request: PublishRequest<'_>,
    reply: PublishBroadcastReply,
) -> Outcome<()> {
    let payload = match request.payload {
        Ok(bytes) => bytes,
        Err(e) => {
            let sketch = outcome_error_sketch(&e);
            let _ = reply.send(Err(e));
            return Outcome::err(sketch);
        }
    };

    let publish = crate::helpers::publish_broadcast_in_turn(
        cell,
        deps,
        request.context_id,
        request.author_did,
        &payload,
        request.signer,
    );
    let (outcome, reply_result) = match tokio::time::timeout(SIGNING_HANDLER_TIMEOUT, publish).await
    {
        Ok(Ok(env)) => (Outcome::ok_mutated(()), Ok(env)),
        Ok(Err(e)) => {
            let sketch = outcome_error_sketch(&e);
            (Outcome::err_mutated(sketch), Err(e))
        }
        Err(_elapsed) => {
            let err = ContextError::TransportTimeout(format!(
                "publish_broadcast exceeded {SIGNING_HANDLER_TIMEOUT:?} budget for context {}",
                request.context_id
            ));
            let sketch = outcome_error_sketch(&err);
            (Outcome::err_mutated(sketch), Err(err))
        }
    };

    let _ = reply.send(reply_result);
    outcome
}

/// Handle [`BroadcastCommand::SeedBroadcastAuthor`] (actor-shape, test-only).
///
/// Test seam: registers an additional DID as a broadcast author on an existing
/// broadcast context, bypassing the normal governance round-trip. Mirrors
/// `handle_seed_peer_pseudonym`
/// in purpose and gating strategy.
///
/// Gated behind `feature = "testing"` — never compiled into production builds.
#[cfg(feature = "testing")]
fn handle_seed_broadcast_author(
    cell: &mut ClassSCell,
    author_did: &scp_did::DID,
    reply: oneshot::Sender<Result<(), ContextError>>,
) -> Outcome<()> {
    let result = cell.class_c_view().seed_broadcast_author(author_did);
    // An upward/additive mutation (author ADD): Class-C, coalesced persist via
    // the run loop's `mutated` flag — same durability class as subscriber ADD.
    let outcome = match &result {
        Ok(()) => Outcome::ok_mutated(()),
        Err(e) => Outcome::err(outcome_error_sketch(e)),
    };
    let _ = reply.send(result);
    outcome
}

// ---------------------------------------------------------------------------
// Gated broadcast-subscribe validation tests (spec §5.14.4, §07:70).
//
// These drive the REAL actor handler `handle_subscribe_broadcast` against a
// gated broadcast context, exercising `validate_messages_read_ucan` through the
// full runtime UCAN validation pipeline for the first time (previously the
// handler passed `None` for the validation context, so the protocol rejected
// every gated subscribe on the missing-UCAN check before validation ran — the
// capability was unreachable). A valid admin-issued `messages:read` UCAN must
// let the subscribe succeed; an absent, wrong-signer, or wrong-audience token
// must be rejected.
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use scp_protocol::context::governance::GovernanceEngineRawKey as _;
    use scp_protocol::context::governance::every_member::{
        GovernanceEngines, SINGLE_ADMIN_VOTING_WINDOW_SECS,
    };
    use scp_protocol::context::governance::{
        GovernanceEngine, KeyResolver as RoutedKeyResolver, ProposalStatus,
    };

    /// `engine` as a context's governance engine, routed by action the way
    /// `create_governance_engine` builds it under `SingleAdmin`.
    fn routed(
        engine: impl GovernanceEngine + 'static,
        resolver: RoutedKeyResolver,
    ) -> GovernanceEngines {
        GovernanceEngines::new(Box::new(engine), SINGLE_ADMIN_VOTING_WINDOW_SECS, resolver)
    }
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use scp_did::{DID, SigningKeyId};
    use scp_protocol::context::broadcast::{BroadcastAdmission, BroadcastContext};
    use scp_protocol::context::params::ContextMode;
    use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
    use scp_protocol::crypto::ucan::{Attenuation, UcanHeader, UcanPayload, UcanToken};
    use tokio::sync::oneshot;

    use super::*;
    use scp_protocol::context::ContextState;
    use scp_runtime_core::context::actor::commands::SubscribeBroadcastPayload;
    use scp_runtime_core::context::actor::state::PerContextState;

    const CREATOR_DID: &str = "did:example:broadcast-creator";
    const SUBSCRIBER_DID: &str = "did:example:broadcast-subscriber";
    /// A context MEMBER who holds a valid `messages:read` grant but never called
    /// subscribe (e.g. the creator, or a member added via join) — the #2088
    /// Finding-1 target.
    const LURKER_DID: &str = "did:example:broadcast-lurker";

    /// Deterministic creator (context admin / UCAN issuer) signing key.
    fn creator_key() -> SigningKey {
        SigningKey::from_bytes(&[0x11; 32])
    }

    /// A different key an attacker might sign a forged token with.
    fn attacker_key() -> SigningKey {
        SigningKey::from_bytes(&[0x99; 32])
    }

    // Recording event log — counts every appended leaf so a test can assert
    // that a subscribe appends none (spec 05 §5.14.3). Every leaf append routes
    // through the trait default `append_context_event_with_payload` →
    // `append_event`, so counting `append_event` counts every leaf. The other
    // methods just need to succeed; the rest of the trait uses its default impls.
    /// Every appended leaf as `(event type, payload bytes)`, shared between
    /// the [`TestEventLog`] that fills it and the test that reads it back.
    /// `std::sync::RwLock` is the one shared lock the runtime's clippy
    /// `disallowed-types` list admits.
    type RecordedLeaves = Arc<std::sync::RwLock<Vec<(scp_event_log::EventType, Vec<u8>)>>>;

    struct TestEventLog {
        appended: Arc<AtomicUsize>,
        /// Every appended leaf as `(event type, payload bytes)`, so a test can
        /// decode a payload and assert the bytes a member committed.
        recorded: RecordedLeaves,
    }
    #[async_trait::async_trait]
    impl scp_runtime_core::context::builder::ContextEventLogProvider for TestEventLog {
        fn event_log_entries(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError>
        {
            Ok(None)
        }

        fn event_log_numbering(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
            // This log is never pruned, so no prune renumbered it.
            Ok(scp_event_log::LogNumbering::Original)
        }

        async fn init_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
        async fn append_event(
            &self,
            _id: &[u8; 32],
            event: scp_event_log::EventType,
            _actor: &str,
            payload: scp_event_log::EventPayload,
            _timestamp_secs: u64,
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            self.appended.fetch_add(1, Ordering::SeqCst);
            self.recorded
                .write()
                .expect("recorded leaves lock")
                .push((event, payload.data));
            Ok(())
        }
        async fn destroy_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
    }

    /// A context persistence whose writes fail while `fail_writes` is set,
    /// and wait while `hang_writes` is set. While `land_late` is set, the next
    /// write finishes one and a half handler budgets after it starts, as a
    /// backend that took a write before its caller dropped the future; when
    /// `fail_after_late_write` is set, every write after that one fails.
    /// Every write that succeeds lands in `stored`.
    #[derive(Default)]
    struct TestPersistence {
        fail_writes: Arc<std::sync::atomic::AtomicBool>,
        hang_writes: Arc<std::sync::atomic::AtomicBool>,
        land_late: Arc<std::sync::atomic::AtomicBool>,
        fail_after_late_write: Arc<std::sync::atomic::AtomicBool>,
        stored: Arc<std::sync::RwLock<Option<scp_runtime_core::context::state::ContextSnapshot>>>,
    }
    impl TestPersistence {
        fn store(&self, snapshot: &scp_runtime_core::context::state::ContextSnapshot) {
            *self
                .stored
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot.clone());
        }
    }
    #[async_trait::async_trait]
    impl scp_runtime_core::context::persistence::ContextPersistence for TestPersistence {
        async fn persist_context(
            &self,
            _: &str,
            snapshot: &scp_runtime_core::context::state::ContextSnapshot,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            if self.land_late.swap(false, Ordering::SeqCst) {
                tokio::time::sleep(HANDLER_TIMEOUT * 3 / 2).await;
                self.store(snapshot);
                if self.fail_after_late_write.load(Ordering::SeqCst) {
                    self.fail_writes.store(true, Ordering::SeqCst);
                }
                return Ok(());
            }
            while self.hang_writes.load(Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err("injected context persist failure".into());
            }
            self.store(snapshot);
            Ok(())
        }
        async fn load_context(
            &self,
            _: &str,
        ) -> Result<
            Option<scp_runtime_core::context::state::ContextSnapshot>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(None)
        }
        async fn delete_context(
            &self,
            _: &str,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn list_persisted_contexts(
            &self,
        ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(Vec::new())
        }
    }

    /// Build an `ActorDeps` whose `key_resolver` resolves the creator DID's
    /// `#active` verification key — so a UCAN issued by the creator passes
    /// signature + root-issuer verification, and anything else fails. Returns the
    /// deps plus the shared event-log append counter (number of leaves appended),
    /// so a test can assert that a rejected subscribe appends none.
    async fn build_deps() -> (ActorDeps, Arc<AtomicUsize>) {
        let (deps, appended, _recorded) = build_deps_recording().await;
        (deps, appended)
    }

    /// [`build_deps`] plus the recorded `(event type, payload bytes)` of every
    /// appended leaf, for a test that asserts the bytes a leaf carries and not
    /// only how many leaves landed.
    async fn build_deps_recording() -> (ActorDeps, Arc<AtomicUsize>, RecordedLeaves) {
        let (_supervisor, deps, appended, recorded) = build_supervisor_and_deps().await;
        (deps, appended, recorded)
    }

    /// [`build_deps_recording`] plus the supervisor the deps reach, for a test
    /// that registers a second context on it.
    async fn build_supervisor_and_deps() -> (
        Arc<scp_runtime_core::context::supervisor::supervisor::Supervisor>,
        ActorDeps,
        Arc<AtomicUsize>,
        RecordedLeaves,
    ) {
        build_supervisor_and_deps_over(TestPersistence::default()).await
    }

    /// [`build_deps`] over a context persistence whose writes fail while the
    /// returned switch is set.
    async fn build_deps_with_persist_fault() -> (ActorDeps, Arc<std::sync::atomic::AtomicBool>) {
        let persistence = TestPersistence::default();
        let fail_writes = Arc::clone(&persistence.fail_writes);
        let (_supervisor, deps, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        (deps, fail_writes)
    }

    /// Deps whose persistence finishes its next write late, plus the stored
    /// snapshot; with `then_fail`, every write after that one fails.
    async fn build_deps_with_late_landing_write(
        then_fail: bool,
    ) -> (
        ActorDeps,
        Arc<std::sync::RwLock<Option<scp_runtime_core::context::state::ContextSnapshot>>>,
    ) {
        let persistence = TestPersistence::default();
        persistence.land_late.store(true, Ordering::SeqCst);
        persistence
            .fail_after_late_write
            .store(then_fail, Ordering::SeqCst);
        let stored = Arc::clone(&persistence.stored);
        let (_supervisor, deps, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        (deps, stored)
    }

    /// [`build_deps`] over a persistence whose writes wait while the returned
    /// flag is set.
    async fn build_deps_with_persist_hang() -> (ActorDeps, Arc<std::sync::atomic::AtomicBool>) {
        let persistence = TestPersistence::default();
        let hang_writes = Arc::clone(&persistence.hang_writes);
        let (_supervisor, deps, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        (deps, hang_writes)
    }

    async fn build_supervisor_and_deps_over(
        persistence: TestPersistence,
    ) -> (
        Arc<scp_runtime_core::context::supervisor::supervisor::Supervisor>,
        ActorDeps,
        Arc<AtomicUsize>,
        RecordedLeaves,
    ) {
        use scp_platform::in_memory::InMemoryStorage;
        use scp_runtime_core::context::supervisor::supervisor::Supervisor;

        let creator_vk = creator_key().verifying_key();
        let key_resolver: scp_protocol::context::governance::KeyResolver =
            Arc::new(move |did: &DID, kid: SigningKeyId| {
                if did.as_ref() == CREATOR_DID && kid == SigningKeyId::Active {
                    Some(creator_vk)
                } else {
                    None
                }
            });

        let crypto = Arc::new(
            scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                "did:example:broadcast-actor".to_owned(),
                Arc::new(scp_clock::SystemClock),
            ),
        );
        let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
            Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
        let appended = Arc::new(AtomicUsize::new(0));
        let recorded: RecordedLeaves = Arc::new(std::sync::RwLock::new(Vec::new()));
        let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
            Box::new(TestEventLog {
                appended: Arc::clone(&appended),
                recorded: Arc::clone(&recorded),
            });
        let mls_storage: Arc<
            dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
        > = Arc::new(
            scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                Arc::new(InMemoryStorage::new()),
            ),
        );

        let supervisor = Supervisor::with_providers(
            crypto,
            transport,
            event_log,
            key_resolver,
            Some(Box::new(persistence)),
            None,
            None,
            None,
            mls_storage,
            crate::test_support::test_domain_handlers(),
        );
        scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
        let deps = supervisor
            .build_actor_deps_loaded(&DID("did:example:broadcast-actor".to_owned()))
            .await
            .expect("build_actor_deps");
        (supervisor, deps, appended, recorded)
    }

    /// Build an ACTIVE broadcast `ClassSCell` with the given admission policy,
    /// creator [`CREATOR_DID`], and a ceiling admitting `messages:read` +
    /// `member:ban`. Returns the cell and the hex context id (used to scope the
    /// UCAN capability).
    fn build_broadcast_cell(admission: BroadcastAdmission) -> (ClassSCell, String) {
        build_broadcast_cell_with_authors(admission, &[])
    }

    /// Like [`build_broadcast_cell`] but also registers `authors` in the broadcast
    /// context (matching production, where the creator is always an author) — used
    /// by the serve-path BLACK-303 tests.
    fn build_broadcast_cell_with_authors(
        admission: BroadcastAdmission,
        authors: &[&str],
    ) -> (ClassSCell, String) {
        let (state, ctx_hex) = build_broadcast_state_with_authors(admission, authors);
        (ClassSCell::new_for_test(state), ctx_hex)
    }

    /// The [`PerContextState`] behind [`build_broadcast_cell_with_authors`],
    /// handed out BEFORE the [`ClassSCell`] wraps it so a test can seed a field
    /// the cell exposes no `&mut` for — the governance engine, which
    /// `execute_governance_action` reads the authoritative proposal from.
    fn build_broadcast_state_with_authors(
        admission: BroadcastAdmission,
        authors: &[&str],
    ) -> (PerContextState, String) {
        let ctx_bytes = [0x5b; 32];
        let mut state = PerContextState::new_for_test_broadcast(
            ctx_bytes,
            1_700_000_000_000,
            DID(CREATOR_DID.to_owned()),
        );
        let ctx_hex = state.handle.context_id().to_owned();

        // `MemberBan` is in the ceiling so `execute_revoke` (which requires it)
        // can drive the durable-ban attack tests (#2088).
        let ceiling = CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::MemberBan,
        ]);
        state.role_state = ContextRoleState::new(
            ctx_hex.clone(),
            CREATOR_DID,
            ContextMode::Broadcast,
            ceiling,
            vec![],
            &scp_clock::SystemClock,
        )
        .expect("role state");
        let mut bc = BroadcastContext::new(ctx_hex.clone(), &ContextMode::Broadcast, admission)
            .expect("broadcast context");
        for author in authors {
            bc.add_author(author).expect("add_author");
        }
        state.broadcast_context = Some(bc);
        // Seed the admin (creator) as a member so the context does not auto-close
        // when the single test subscriber/member later self-leaves (the last
        // member leaving closes the context — an artifact that would mask the ban
        // gate).
        state
            .membership
            .add_member(DID(CREATOR_DID.to_owned()), "admin".to_owned(), vec![]);
        state
            .handle
            .transition_to(&ContextState::Active)
            .expect("activate");

        (state, ctx_hex)
    }

    /// Convenience: an ACTIVE, GATED broadcast cell.
    fn build_gated_cell() -> (ClassSCell, String) {
        build_broadcast_cell(BroadcastAdmission::Gated)
    }

    /// Mint a `messages:read` UCAN scoped to `ctx_hex`, issued by `issuer_did`
    /// to audience `aud_did`, signed by `signing_key`.
    fn mint_read_ucan(
        ctx_hex: &str,
        issuer_did: &str,
        aud_did: &str,
        signing_key: &SigningKey,
    ) -> UcanToken {
        let now_secs = scp_clock::Clock::now_secs(&scp_clock::SystemClock);
        // A fresh nonce per grant: gated admission records each grant's nonce
        // (spec 07 §7.2.1, "Broadcast admission"), so every admission presents
        // its own grant.
        let nnc = scp_protocol::crypto::ucan::nonce::generate_nonce(&scp_clock::SystemClock);
        mint_read_ucan_with_nonce(ctx_hex, issuer_did, aud_did, signing_key, now_secs, nnc)
    }

    /// [`mint_read_ucan`] with the grant's `nnc` and the clock reading its
    /// `exp` and `nbf` derive from given, for a test that presents a stale or
    /// a repeated nonce.
    fn mint_read_ucan_with_nonce(
        ctx_hex: &str,
        issuer_did: &str,
        aud_did: &str,
        signing_key: &SigningKey,
        now_secs: u64,
        nnc: String,
    ) -> UcanToken {
        let header = UcanHeader::new();
        let payload = UcanPayload {
            iss: issuer_did.to_owned(),
            aud: aud_did.to_owned(),
            exp: now_secs + 3600,
            nbf: Some(now_secs - 60),
            nnc,
            att: vec![Attenuation {
                with: format!("scp:ctx:{ctx_hex}/messages:read"),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = signing_key.sign(signing_input.as_bytes());
        let sig_bytes = signature.to_bytes().to_vec();
        let encoded = format!(
            "{header_b64}.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(&sig_bytes)
        );

        UcanToken {
            header,
            payload,
            signature: sig_bytes,
            encoded,
        }
    }

    async fn dispatch_subscribe(
        cell: &mut ClassSCell,
        deps: &ActorDeps,
        ctx_hex: &str,
        ucan: Option<UcanToken>,
    ) -> Result<(), ContextError> {
        dispatch_subscribe_as(cell, deps, ctx_hex, SUBSCRIBER_DID, ucan).await
    }

    /// Drive `handle_subscribe_broadcast` for an arbitrary subscriber DID.
    async fn dispatch_subscribe_as(
        cell: &mut ClassSCell,
        deps: &ActorDeps,
        ctx_hex: &str,
        subscriber_did: &str,
        ucan: Option<UcanToken>,
    ) -> Result<(), ContextError> {
        let (tx, rx) = oneshot::channel();
        let payload = SubscribeBroadcastPayload {
            context_id: ctx_hex.to_owned(),
            subscriber_did: DID(subscriber_did.to_owned()),
            ucan,
            timestamp: 1_700_000_000,
        };
        let _outcome = handle_subscribe_broadcast(cell, deps, payload, tx).await;
        rx.await.expect("reply delivered").map(|_| ())
    }

    /// Put `did` on the roster as a `member`, for a test whose subscriber is
    /// also a member of the context (a subscription alone adds no roster entry).
    fn add_member(cell: &mut ClassSCell, did: &str) {
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(did.to_owned()),
            "member".to_owned(),
            vec![],
        );
    }

    #[tokio::test]
    async fn gated_subscribe_with_valid_ucan_succeeds() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;

        assert!(
            result.is_ok(),
            "gated subscribe with a valid admin-issued messages:read UCAN must \
             succeed, got: {result:?}"
        );
        assert!(
            crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the subscriber must be registered on the roster after a successful \
             gated subscribe"
        );
    }

    /// The nonces the admission partition of the context's UCAN nonce
    /// tracker holds.
    fn recorded_nonces(cell: &ClassSCell) -> std::collections::HashMap<String, (u64, u64)> {
        cell.governance()
            .class_s
            .ucan_nonce_tracker
            .admission_snapshot_entries()
    }

    /// Gated admission records the grant's nonce in the context's UCAN nonce
    /// tracker (spec 07 §7.2.1, "Broadcast admission").
    #[tokio::test]
    async fn gated_subscribe_records_the_nonce() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();
        assert!(!recorded_nonces(&cell).contains_key(&nnc));

        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan))
            .await
            .expect("gated subscribe with a valid grant");

        assert!(
            recorded_nonces(&cell).contains_key(&nnc),
            "admission records the grant's nonce"
        );
    }

    /// A subscriber that unsubscribes and presents its first grant again is
    /// refused at step 9, and the registry does not list it.
    #[tokio::test]
    async fn gated_resubscribe_with_the_same_token_is_rejected() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan.clone()))
            .await
            .expect("first admission");
        crate::helpers::unsubscribe_broadcast(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(SUBSCRIBER_DID.to_owned()),
            false,
        )
        .await
        .expect("unsubscribe");

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;

        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(m)) if m.contains("nonce reused")),
            "a re-presented grant is refused as a reused nonce, got: {result:?}"
        );
        assert!(!crate::helpers::is_broadcast_subscriber(
            &mut cell,
            SUBSCRIBER_DID
        ));
    }

    /// The presentation a bridge gate sends the context actor for `ucan`,
    /// resolving [`CREATOR_DID`] to [`creator_key`].
    fn bridge_presentation(
        ctx_hex: &str,
        ucan: UcanToken,
    ) -> scp_runtime_core::context::actor::ucan_gate::UcanPresentation {
        let keys = std::collections::HashMap::from([(
            CREATOR_DID.to_owned(),
            creator_key().verifying_key().to_bytes(),
        )]);
        scp_runtime_core::context::actor::ucan_gate::UcanPresentation {
            context_id: ctx_hex.to_owned(),
            token: ucan,
            required: format!("scp:ctx:{ctx_hex}/messages:read")
                .parse()
                .expect("a capability URI"),
            presenting_agent_did: SUBSCRIBER_DID.to_owned(),
            proofs: std::collections::HashMap::new(),
            did_resolver: Arc::new(
                scp_protocol::crypto::ucan::validate::InMemoryDidResolver::from_keys(keys),
            ),
            revocation_list: scp_protocol::crypto::ucan::revoke::RevocationList::new(
                ctx_hex.to_owned(),
            ),
        }
    }

    /// A grant a bridge gate presented to the context's actor is refused at
    /// gated admission: both gates consult and write the context's one UCAN
    /// nonce record (spec 07 §7.2.1).
    #[tokio::test]
    async fn a_grant_presented_at_a_bridge_gate_is_refused_at_admission() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        scp_runtime_governance::testing_access::present_ucan(
            &mut cell,
            &deps,
            bridge_presentation(&ctx_hex, ucan.clone()),
        )
        .await
        .expect("the first presentation of a fresh grant passes");

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;

        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(m)) if m.contains("nonce reused")),
            "admission refuses a grant a bridge gate spent, got: {result:?}"
        );
        assert!(!crate::helpers::is_broadcast_subscriber(
            &mut cell,
            SUBSCRIBER_DID
        ));
    }

    /// A grant gated admission spent is refused at a bridge gate, and a
    /// read-only evaluation reports its nonce spent without recording it.
    #[tokio::test]
    async fn a_grant_spent_at_admission_is_refused_at_a_bridge_gate() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan.clone()))
            .await
            .expect("first admission");

        let p = bridge_presentation(&ctx_hex, ucan.clone());
        let evaluation = scp_runtime_governance::testing_access::evaluate_ucan_in_context(
            &cell,
            &deps,
            scp_runtime_core::context::actor::ucan_gate::UcanEvaluation {
                context_id: p.context_id,
                token: p.token,
                required: Some(p.required),
                presenting_agent_did: p.presenting_agent_did,
                proofs: p.proofs,
                did_resolver: p.did_resolver,
                revocation_list: p.revocation_list,
            },
        )
        .expect("the context is active");
        assert!(
            evaluation.signatures_valid && !evaluation.nonce_valid,
            "the evaluation sees the spent nonce: {evaluation:?}"
        );

        let refused = scp_runtime_governance::testing_access::present_ucan(
            &mut cell,
            &deps,
            bridge_presentation(&ctx_hex, ucan),
        )
        .await;

        assert!(
            matches!(
                &refused,
                Err(
                    scp_runtime_core::context::actor::ucan_gate::UcanGateRefusal::Ucan(
                        scp_protocol::crypto::ucan::UcanError::NonceReused(_)
                    )
                )
            ),
            "a bridge gate refuses a grant admission spent, got: {refused:?}"
        );
    }

    /// A presentation that step 9 records persists the record before the gate
    /// answers, so the stored snapshot already refuses the grant.
    #[tokio::test]
    async fn a_presentation_persists_its_nonce_before_it_answers() {
        let persistence = TestPersistence::default();
        let stored = Arc::clone(&persistence.stored);
        let (_supervisor, deps, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();

        scp_runtime_governance::testing_access::present_ucan(
            &mut cell,
            &deps,
            bridge_presentation(&ctx_hex, ucan),
        )
        .await
        .expect("a fresh grant passes");

        let snapshot = stored
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("the presentation wrote a snapshot");
        assert!(
            snapshot.ucan_nonce_tracker_state.contains_key(&nnc),
            "the stored snapshot holds the presented nonce"
        );
    }

    /// A clock that reads `base` for its first `jump_at` reads and
    /// `base + 400` (past the 300 s nonce freshness window) after.
    struct JumpingClock {
        base: u64,
        reads: AtomicUsize,
        jump_at: AtomicUsize,
    }

    impl scp_clock::Clock for JumpingClock {
        fn now_secs(&self) -> u64 {
            if self.reads.fetch_add(1, Ordering::SeqCst) >= self.jump_at.load(Ordering::SeqCst) {
                self.base + 400
            } else {
                self.base
            }
        }

        fn now_millis(&self) -> u64 {
            self.now_secs() * 1000
        }
    }

    /// A nonce that ages past the freshness window after step 9 recorded it
    /// is still persisted: the gate reads "recorded" from the tracker's own
    /// entry, not from a re-run of the replay check, which would now refuse
    /// the nonce as too old.
    #[tokio::test]
    async fn a_nonce_that_ages_after_its_record_is_still_persisted() {
        let persistence = TestPersistence::default();
        let stored = Arc::clone(&persistence.stored);
        let (_supervisor, deps, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Gated, &[]);
        let clock = Arc::new(JumpingClock {
            base: scp_clock::Clock::now_secs(&scp_clock::SystemClock),
            reads: AtomicUsize::new(0),
            jump_at: AtomicUsize::new(usize::MAX),
        });
        state.governance_mut().class_s.ucan_nonce_tracker =
            scp_protocol::crypto::ucan::nonce::NonceTracker::new(
                ctx_hex.clone(),
                Arc::clone(&clock) as Arc<dyn scp_clock::Clock>,
            );
        let mut cell = ClassSCell::new_for_test(state);
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();
        // Step 9's check-and-record reads the tracker's clock three times
        // (the check, the record's re-check, the record's timestamp); every
        // later read is past the window.
        clock
            .jump_at
            .store(clock.reads.load(Ordering::SeqCst) + 3, Ordering::SeqCst);

        scp_runtime_governance::testing_access::present_ucan(
            &mut cell,
            &deps,
            bridge_presentation(&ctx_hex, ucan),
        )
        .await
        .expect("the grant was fresh when step 9 recorded it");

        let snapshot = stored
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("the presentation wrote a snapshot");
        assert!(
            snapshot.ucan_nonce_tracker_state.contains_key(&nnc),
            "the stored snapshot holds the nonce step 9 recorded"
        );
    }

    /// A write a predecessor actor started cannot land after a write of its
    /// successor for the same context: every actor's deps share the
    /// Supervisor's one snapshot writer, which gives the context one write
    /// turn. The predecessor's write takes 1.5 handler budgets at the backend
    /// and its caller goes away; the successor then records a nonce and
    /// writes at once. Without the shared turn the stale write would land last
    /// and the stored snapshot would lose the nonce.
    #[tokio::test(start_paused = true)]
    async fn a_predecessor_actors_write_lands_before_its_successors_write() {
        let persistence = TestPersistence::default();
        let stored = Arc::clone(&persistence.stored);
        let land_late = Arc::clone(&persistence.land_late);
        let (supervisor, predecessor, _appended, _recorded) =
            build_supervisor_and_deps_over(persistence).await;
        let (mut cell, ctx_hex) = build_gated_cell();

        land_late.store(true, Ordering::SeqCst);
        let held = {
            let deps = predecessor.clone_for_spawn();
            let snapshot =
                Box::new(scp_runtime_core::context::snapshot::build_snapshot_from_state(&cell));
            let ctx_hex = ctx_hex.clone();
            tokio::spawn(async move {
                scp_runtime_core::context::snapshot::SnapshotWriter::write(
                    &deps, &ctx_hex, snapshot,
                )
                .await
            })
        };
        // Let the write take its turn and reach the backend, then end the
        // predecessor: its caller and its deps go away.
        while land_late.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        held.abort();
        drop(predecessor);

        let successor = supervisor
            .build_actor_deps_loaded(&DID("did:example:broadcast-actor".to_owned()))
            .await
            .expect("build_actor_deps");
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();
        scp_runtime_governance::testing_access::present_ucan(
            &mut cell,
            &successor,
            bridge_presentation(&ctx_hex, ucan),
        )
        .await
        .expect("the successor's presentation passes");
        // Outlast the predecessor's write, so that a write outside the shared turn has
        // landed by the time the snapshot is read.
        tokio::time::sleep(HANDLER_TIMEOUT * 2).await;

        let snapshot = stored
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("both writes landed");
        assert!(
            snapshot.ucan_nonce_tracker_state.contains_key(&nnc),
            "the stored snapshot is the successor's, holding its nonce"
        );
        assert_eq!(
            successor.snapshot_writer.contexts_in_turn(),
            0,
            "a drained turn leaves the writer's registry"
        );
    }

    /// A subscriber that unsubscribes and presents a new grant is admitted.
    #[tokio::test]
    async fn gated_resubscribe_with_a_new_token_succeeds() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let first = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(first))
            .await
            .expect("first admission");
        crate::helpers::unsubscribe_broadcast(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(SUBSCRIBER_DID.to_owned()),
            false,
        )
        .await
        .expect("unsubscribe");

        let second = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(second)).await;

        assert!(result.is_ok(), "a new grant is admitted, got: {result:?}");
        assert!(crate::helpers::is_broadcast_subscriber(
            &mut cell,
            SUBSCRIBER_DID
        ));
    }

    /// A grant whose nonce timestamp is older than the 300-second freshness
    /// window is refused, though its `exp` has not passed.
    #[tokio::test]
    async fn gated_subscribe_with_a_stale_nonce_is_rejected() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let now_secs = scp_clock::Clock::now_secs(&scp_clock::SystemClock);
        let stale_ms = (now_secs - 301) * 1000;
        let ucan = mint_read_ucan_with_nonce(
            &ctx_hex,
            CREATOR_DID,
            SUBSCRIBER_DID,
            &creator_key(),
            now_secs,
            format!("{stale_ms}-0123456789abcdef0123456789abcdef"),
        );

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;

        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(m)) if m.contains("nonce too old")),
            "a stale nonce is refused, got: {result:?}"
        );
        assert!(!crate::helpers::is_broadcast_subscriber(
            &mut cell,
            SUBSCRIBER_DID
        ));
    }

    /// A persist failure of the admission refuses it, removes the registry
    /// entry, and keeps the nonce record, so the grant is not admitted after
    /// the store recovers (ADR-049 §9 keep-direction).
    #[tokio::test]
    async fn gated_subscribe_keeps_the_nonce_when_persist_fails() {
        let (deps, fail_writes) = build_deps_with_persist_fault().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();

        fail_writes.store(true, Ordering::SeqCst);
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan.clone())).await;
        assert!(
            matches!(result, Err(ContextError::PersistenceFailed(_))),
            "a persist failure refuses the admission, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the refused admission leaves no registry entry"
        );
        assert!(
            recorded_nonces(&cell).contains_key(&nnc),
            "the nonce record is kept"
        );

        fail_writes.store(false, Ordering::SeqCst);
        let retry = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;
        assert!(
            matches!(&retry, Err(ContextError::PermissionDenied(m)) if m.contains("nonce reused")),
            "the grant of the refused admission is not admitted again, got: {retry:?}"
        );
    }

    /// The admission's write lands after the handler's timeout dropped its
    /// persist and listed the subscriber; the handler waits for that write and
    /// then persists the compensated state, so the stored snapshot a restore
    /// reads lists no subscriber.
    #[tokio::test(start_paused = true)]
    async fn gated_subscribe_timed_out_before_a_late_write_stores_no_subscriber() {
        let (deps, stored) = build_deps_with_late_landing_write(false).await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;
        assert!(
            matches!(result, Err(ContextError::TransportTimeout(_))),
            "a persist past the handler budget answers a timeout, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the timed-out admission leaves no registry entry"
        );
        let stored = stored
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .expect("the late write and the persist after it each stored a snapshot");
        let roster = stored
            .broadcast
            .expect("a broadcast context stores its roster");
        assert!(
            !roster.subscribers.contains_key(SUBSCRIBER_DID),
            "the compensated write lands after the late one, so the stored snapshot \
             lists no subscriber"
        );
    }

    /// When the compensated state cannot be persisted after a timed-out
    /// admission, the handler answers `PersistenceFailed`, not a bare timeout.
    #[tokio::test(start_paused = true)]
    async fn gated_subscribe_timed_out_whose_compensation_fails_to_persist_says_so() {
        let (deps, _stored) = build_deps_with_late_landing_write(true).await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;
        assert!(
            matches!(&result, Err(ContextError::PersistenceFailed(m)) if m.contains("injected")),
            "a failed persist of the compensated state is the answer, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the timed-out admission leaves no registry entry"
        );
    }

    /// A persist that outlasts the handler's timeout, behind which the
    /// compensated state cannot be written either, answers the admission with
    /// `PersistenceFailed`, and the timeout's drop of the persist runs the
    /// compensation: the registry does not list the subscriber, and the nonce
    /// record is kept, so the grant is not admitted again.
    #[tokio::test(start_paused = true)]
    async fn gated_subscribe_timed_out_in_the_persist_leaves_no_subscriber() {
        let (deps, hang_writes) = build_deps_with_persist_hang().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let nnc = ucan.payload.nnc.clone();

        hang_writes.store(true, Ordering::SeqCst);
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan.clone())).await;
        assert!(
            matches!(&result, Err(ContextError::PersistenceFailed(m)) if m.contains("not persisted")),
            "a persist past the handler budget, whose compensation cannot be persisted \
             behind it, says so, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the timed-out admission leaves no registry entry"
        );
        assert!(
            recorded_nonces(&cell).contains_key(&nnc),
            "the nonce record is kept"
        );

        hang_writes.store(false, Ordering::SeqCst);
        let retry = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan)).await;
        assert!(
            matches!(&retry, Err(ContextError::PermissionDenied(m)) if m.contains("nonce reused")),
            "the grant of the timed-out admission is not admitted again, got: {retry:?}"
        );
    }

    /// The admission nonce rides the persisted snapshot in the admission
    /// partition, apart from the spending nonces (spec 07 §7.2.1, "Broadcast
    /// admission"). `gated_subscribe_nonce_survives_snapshot_restore` in the
    /// supervisor tests drives the lifecycle restore of that partition.
    #[tokio::test]
    async fn gated_subscribe_records_the_nonce_in_the_admission_partition() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let ucan = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(ucan.clone()))
            .await
            .expect("admission");

        let snapshot = scp_runtime_core::context::snapshot::build_snapshot_from_state(&cell);
        assert!(
            snapshot
                .ucan_admission_nonce_state
                .contains_key(&ucan.payload.nnc),
            "the snapshot carries the nonce in the admission partition"
        );
        assert!(
            !snapshot
                .ucan_nonce_tracker_state
                .contains_key(&ucan.payload.nnc),
            "the admission nonce is not counted with the spending nonces"
        );
    }

    #[tokio::test]
    async fn gated_subscribe_without_ucan_is_rejected() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, None).await;

        assert!(
            matches!(result, Err(ContextError::PermissionDenied(_))),
            "gated subscribe without a UCAN must be PermissionDenied, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a rejected gated subscribe must NOT register the subscriber"
        );
    }

    #[tokio::test]
    async fn gated_subscribe_with_wrong_signer_is_rejected() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        // Token claims the creator as issuer but is signed by the attacker key;
        // signature verification against the resolved creator key fails.
        let forged = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &attacker_key());

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(forged)).await;

        assert!(
            result.is_err(),
            "a messages:read UCAN not signed by the context creator must be \
             rejected, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a rejected gated subscribe must NOT register the subscriber"
        );
    }

    #[tokio::test]
    async fn gated_subscribe_with_wrong_audience_is_rejected() {
        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        // Validly signed by the creator, but issued to a DIFFERENT audience —
        // the presenting subscriber is not the token's audience, so step-5
        // audience binding rejects it (a confused-deputy defense).
        let misaudienced = mint_read_ucan(
            &ctx_hex,
            CREATOR_DID,
            "did:example:someone-else",
            &creator_key(),
        );

        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(misaudienced)).await;

        assert!(
            result.is_err(),
            "a messages:read UCAN whose audience is not the presenting subscriber \
             must be rejected, got: {result:?}"
        );
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a rejected gated subscribe must NOT register the subscriber"
        );
    }

    /// B2 primary security fix: a governance-banned / read-revoked subscriber
    /// must NOT be able to replay its still-valid `messages:read` grant to
    /// re-appear on the roster (spec §5.14.4). The ban removes the DID from the
    /// subscriber roster and inserts it into `read_exclusion_list` (but does NOT
    /// touch `revoked_spending_ucan_cids`), so without the admission gate the
    /// replay would sail through: the duplicate-subscriber reject can't fire (the
    /// ban removed it) and the UCAN still passes every crypto step. The
    /// `read_exclusion_list` gate in `subscribe_broadcast` closes this.
    #[tokio::test]
    async fn banned_subscriber_cannot_replay_valid_ucan() {
        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();

        // (1) M subscribes with a valid admin-issued grant → succeeds, in the
        //     registry, and no leaf appended (§5.14.3).
        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let first = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(grant)).await;
        assert!(
            first.is_ok(),
            "initial gated subscribe must succeed: {first:?}"
        );
        assert!(
            crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "M must be on the roster after the initial subscribe"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            0,
            "a subscription appends no event-log leaf (§5.14.3)"
        );
        assert!(
            !cell.membership.contains(SUBSCRIBER_DID),
            "a subscriber takes no roster entry (§5.6.1)"
        );

        // (2) Governance bans M's read access: the authoritative effect is
        //     inserting M into `read_exclusion_list` AND removing M from the
        //     roster (so the duplicate-subscriber check can no longer catch a
        //     replay). Reproduce both here.
        let m_did = DID(SUBSCRIBER_DID.to_owned());
        cell.class_c_view()
            .access_mut()
            .read_exclusion_list
            .insert(m_did.clone());
        crate::helpers::unsubscribe_broadcast(&mut cell, &deps, &ctx_hex, &m_did, true)
            .await
            .expect("ban removes M from the roster");
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the ban must remove M from the roster"
        );
        let appends_after_ban = appends.load(Ordering::SeqCst);

        // (3) M replays the SAME still-valid grant → REJECTED at admission with
        //     the uniform reason, NO roster entry, NO new MemberJoined leaf.
        let replay = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(replay)).await;
        match result {
            Err(ContextError::PermissionDenied(msg)) => {
                assert_eq!(
                    msg,
                    scp_protocol::context::broadcast::SUBSCRIBE_DENY_REASON,
                    "the banned-replay rejection must use the uniform deny reason"
                );
            }
            other => panic!("banned replay must be PermissionDenied, got: {other:?}"),
        }
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a banned DID must NOT re-appear on the roster after replaying its grant"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            appends_after_ban,
            "a rejected banned replay must append no leaf"
        );
    }

    /// Uniform deny-reason constant for the ban admission rejection.
    fn subscribe_deny_reason() -> &'static str {
        scp_protocol::context::broadcast::SUBSCRIBE_DENY_REASON
    }

    fn commit_meta(
        pid_byte: u8,
    ) -> scp_runtime_core::context::shared::governance::CommitMeta<'static> {
        scp_runtime_core::context::shared::governance::CommitMeta {
            pid: [pid_byte; 32],
            actor_did: CREATOR_DID,
            timestamp_secs: 1_700_000_000,
        }
    }

    /// #1 EXACT ATTACK (the regression test): a read-banned member cannot launder
    /// the ban by self-leaving (which clears the membership-scoped
    /// `read_exclusion_list`) and replaying a retained `messages:read` UCAN. The
    /// durable `banned_subscribers` record survives the self-leave, so the replay
    /// is rejected at admission — no registry entry, no leaf, and M is not a
    /// member.
    #[tokio::test]
    async fn banned_member_cannot_launder_ban_via_self_leave() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let m = DID(SUBSCRIBER_DID.to_owned());

        // (a) M is a member and also subscribes with a valid admin-issued
        // grant; the subscription adds a registry entry only.
        add_member(&mut cell, SUBSCRIBER_DID);
        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(grant))
            .await
            .expect("initial subscribe must succeed");
        assert!(cell.membership.contains(SUBSCRIBER_DID));

        // (b) Governance RevokeAccess{M, Read}: durably bans M and writes
        // read_exclusion_list.
        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &m,
            AccessScope::Read,
            commit_meta(0x91),
        )
        .await
        .expect("revoke read access");
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "RevokeAccess{{Read}} must record a durable ban"
        );

        // (c) M self-leaves (needs no capability) — clears the membership-scoped
        // read_exclusion_list, the laundering vector.
        let handle = cell.handle.clone();
        scp_runtime_lifecycle::testing_access::leave_context(&mut cell, &deps, &handle, &m, &m)
            .await
            .expect("self-leave");
        assert!(
            !cell.access().read_exclusion_list.contains(&m),
            "self-leave must clear read_exclusion_list (the laundering vector)"
        );
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "the durable ban MUST survive the banned subject's own self-leave"
        );
        assert!(
            !cell.membership.contains(SUBSCRIBER_DID),
            "M is no longer a member after leaving"
        );

        let count_before_replay = crate::helpers::broadcast_subscriber_count(&mut cell);
        let appends_before_replay = appends.load(Ordering::SeqCst);

        // (d) M replays the SAME still-valid grant → REJECTED at admission.
        let replay = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(replay)).await;
        match result {
            Err(ContextError::PermissionDenied(msg)) => {
                assert_eq!(msg, subscribe_deny_reason());
            }
            other => panic!("banned-replay-after-leave must be PermissionDenied, got: {other:?}"),
        }
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a laundered replay must NOT re-add M to the roster"
        );
        assert!(
            !cell.membership.contains(SUBSCRIBER_DID),
            "a laundered replay must NOT re-add M to membership"
        );
        assert_eq!(
            crate::helpers::broadcast_subscriber_count(&mut cell),
            count_before_replay,
            "subscriber_count must be unchanged by the rejected replay"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            appends_before_replay,
            "the rejected replay must append no leaf for M"
        );
    }

    /// `RevokeAccess{Read}` bans a registered subscriber that holds no roster
    /// entry (spec 05 §5.14.3, §5.14.8) and revokes its read through the read
    /// exclusion list. A subscriber is not a role-state member, so no
    /// role-state suspension is written for it: the role state refuses a
    /// suspension of a non-member, which a restore would refuse (spec 05
    /// §5.3.2 step 8).
    #[tokio::test]
    async fn read_revoke_bans_a_registered_subscriber_off_the_roster() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let m = DID(SUBSCRIBER_DID.to_owned());

        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(grant))
            .await
            .expect("subscribe");

        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &m,
            AccessScope::Read,
            commit_meta(0x92),
        )
        .await
        .expect("revoke read access");

        assert!(
            !cell.membership.contains(SUBSCRIBER_DID),
            "a subscriber holds no roster entry, and the ban adds none"
        );
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "the ban is recorded for the registered subscriber"
        );
        assert!(
            cell.access().read_exclusion_list.contains(&m),
            "the read revocation excludes the subscriber from reads"
        );
        assert!(
            !cell.role_state.is_member(SUBSCRIBER_DID)
                && cell.role_state.suspended_for(SUBSCRIBER_DID).is_none(),
            "no role-state suspension is stored for a DID the role state does not hold"
        );
    }

    /// #2 DURABLE BAN IS THE SOLE DEFENSE AFTER TEARDOWN HYGIENE. Both membership
    /// teardown paths — self-leave (`leave_context`, test #1) and admin-remove
    /// (`execute_remove_member`) — clear the membership-scoped `read_exclusion_list`
    /// for §5.6.1/§5.9 hygiene but do NOT touch `banned_subscribers`. This test
    /// ISOLATES the durable ban as the sole remaining defense: it bans M, then
    /// clears `read_exclusion_list` (the exact effect that teardown has on the
    /// ban-relevant state — reproduced directly because `execute_remove_member`
    /// unconditionally does an MLS-group removal that a broadcast context, whose
    /// subscribers are not MLS members, does not support), and asserts the replay
    /// is STILL rejected purely by the durable `banned_subscribers` record (#2088).
    #[tokio::test]
    async fn durable_ban_alone_rejects_replay_after_read_exclusion_cleared() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let m = DID(SUBSCRIBER_DID.to_owned());

        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(grant))
            .await
            .expect("subscribe");

        // Ban via RevokeAccess{Read}.
        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &m,
            AccessScope::Read,
            commit_meta(0x93),
        )
        .await
        .expect("revoke read access");

        // Reproduce the membership-teardown hygiene that BOTH self-leave and
        // admin-remove apply: drop the DID from `read_exclusion_list`. The durable
        // ban is deliberately left untouched (no teardown path clears it).
        cell.class_c_view()
            .access_mut()
            .read_exclusion_list
            .remove(&m);
        assert!(
            !cell.access().read_exclusion_list.contains(&m),
            "the read_exclusion_list defense-in-depth is now cleared"
        );
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "the durable ban MUST survive the teardown that clears read_exclusion_list"
        );

        // Replay with read_exclusion_list cleared → STILL rejected, purely by the
        // durable ban record.
        let replay = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        let result = dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(replay)).await;
        match result {
            Err(ContextError::PermissionDenied(msg)) => {
                assert_eq!(msg, subscribe_deny_reason());
            }
            other => panic!(
                "durable ban alone must reject the replay after read_exclusion_list \
                 is cleared, got: {other:?}"
            ),
        }
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "a banned DID must NOT re-appear on the roster via the durable-ban gate alone"
        );
    }

    /// #2088 Finding 1: a read-revoked MEMBER who never subscribed (holds a valid
    /// retained `messages:read` grant) must ALSO be durably banned — the ban is
    /// recorded by `RevokeAccess{Read}` despite non-subscription, survives the
    /// member's self-leave, and rejects the replay. Without the fix the member
    /// gets only the self-clearable `read_exclusion_list` and launders the ban.
    #[tokio::test]
    async fn member_not_subscriber_cannot_launder_ban() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let lurker = DID(LURKER_DID.to_owned());

        // Lurker is a MEMBER but NOT a broadcast subscriber.
        cell.class_c_view().membership_class_c_mut().add_member(
            lurker.clone(),
            "member".to_owned(),
            vec![],
        );
        assert!(cell.membership.contains(LURKER_DID));
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, LURKER_DID),
            "precondition: lurker never subscribed"
        );

        // RevokeAccess{Read} MUST record the durable ban despite non-subscription.
        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &lurker,
            AccessScope::Read,
            commit_meta(0x95),
        )
        .await
        .expect("revoke read access on a member-not-subscriber");
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(LURKER_DID)),
            "the durable ban MUST be recorded even though the DID was never a subscriber (#2088 Finding 1)"
        );

        // Self-leave clears read_exclusion_list; the durable ban survives.
        let handle = cell.handle.clone();
        scp_runtime_lifecycle::testing_access::leave_context(
            &mut cell, &deps, &handle, &lurker, &lurker,
        )
        .await
        .expect("self-leave");
        assert!(
            !cell.access().read_exclusion_list.contains(&lurker),
            "self-leave clears the membership-scoped read_exclusion_list"
        );
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(LURKER_DID)),
            "the durable ban MUST survive the member's self-leave"
        );

        let appends_before = appends.load(Ordering::SeqCst);

        // Replay the retained grant → REJECTED at admission by the durable ban.
        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, LURKER_DID, &creator_key());
        let result =
            dispatch_subscribe_as(&mut cell, &deps, &ctx_hex, LURKER_DID, Some(grant)).await;
        match result {
            Err(ContextError::PermissionDenied(msg)) => assert_eq!(msg, subscribe_deny_reason()),
            other => panic!(
                "member-not-subscriber replay-after-leave must be PermissionDenied, got: {other:?}"
            ),
        }
        assert!(
            !crate::helpers::is_broadcast_subscriber(&mut cell, LURKER_DID),
            "no roster entry for the rejected replay"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            appends_before,
            "no leaf for the rejected replay"
        );
    }

    /// #2088 Finding 1 (OPEN variant): on an OPEN broadcast no UCAN is required to
    /// subscribe — so the durable ban is the SOLE gate. A read-revoked
    /// member-not-subscriber who self-leaves still cannot subscribe (even with no
    /// UCAN) because the durable ban rejects them.
    #[tokio::test]
    async fn open_broadcast_banned_member_cannot_subscribe_without_ucan() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_broadcast_cell(BroadcastAdmission::Open);
        let lurker = DID(LURKER_DID.to_owned());

        cell.class_c_view().membership_class_c_mut().add_member(
            lurker.clone(),
            "member".to_owned(),
            vec![],
        );

        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &lurker,
            AccessScope::Read,
            commit_meta(0x96),
        )
        .await
        .expect("revoke read access");
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(LURKER_DID))
        );

        let handle = cell.handle.clone();
        scp_runtime_lifecycle::testing_access::leave_context(
            &mut cell, &deps, &handle, &lurker, &lurker,
        )
        .await
        .expect("self-leave");

        // Open broadcast: subscribe with NO UCAN — still rejected because banned.
        let result = dispatch_subscribe_as(&mut cell, &deps, &ctx_hex, LURKER_DID, None).await;
        match result {
            Err(ContextError::PermissionDenied(msg)) => assert_eq!(msg, subscribe_deny_reason()),
            other => {
                panic!("open-broadcast banned subscribe (no UCAN) must be rejected, got: {other:?}")
            }
        }
        assert!(!crate::helpers::is_broadcast_subscriber(
            &mut cell, LURKER_DID
        ));
    }

    /// #2088 Finding 2: the durable ban is truly AUTHORITY-CLEARABLE, not
    /// permanent. After a banned subscriber self-leaves (which wipes both role
    /// suspension AND `read_exclusion_list` — the two signals the restore guard
    /// checked), an authority `RestoreAccess{[MessagesRead]}` MUST still reach
    /// `governance_unban_subscriber`, clear the durable ban, and let the DID
    /// re-subscribe. Without the fix the restore short-circuits `NothingToRestore`
    /// and the ban is permanent with no recovery.
    #[tokio::test]
    async fn authority_restore_access_clears_ban_after_leave() {
        use scp_protocol::context::governance::AccessScope;
        use scp_protocol::context::roles::Capability;

        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) = build_gated_cell();
        let m = DID(SUBSCRIBER_DID.to_owned());

        // M, a member, subscribes → ban → self-leave (durable ban survives,
        // suspension + read_exclusion cleared).
        add_member(&mut cell, SUBSCRIBER_DID);
        let grant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(grant))
            .await
            .expect("subscribe");
        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &m,
            AccessScope::Read,
            commit_meta(0x97),
        )
        .await
        .expect("revoke");
        let handle = cell.handle.clone();
        scp_runtime_lifecycle::testing_access::leave_context(&mut cell, &deps, &handle, &m, &m)
            .await
            .expect("self-leave");
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "the durable ban survives the leave"
        );

        // Authority RestoreAccess{[MessagesRead]} — must NOT short-circuit
        // NothingToRestore, and must clear the durable ban.
        scp_runtime_governance::testing_access::execute_restore_access(
            &mut cell,
            &deps,
            &ctx_hex,
            &m,
            &[Capability::MessagesRead],
            commit_meta(0x98),
        )
        .await
        .expect(
            "RestoreAccess must succeed after a leave (Finding 2) — the ban is authority-clearable",
        );
        assert!(
            !cell
                .broadcast_context
                .as_ref()
                .unwrap()
                .is_banned(SUBSCRIBER_DID),
            "RestoreAccess MUST clear the durable ban (not permanent)"
        );

        // The un-banned DID can re-subscribe with a fresh grant; the
        // registration appends no leaf (§5.14.3).
        let appends_before = appends.load(Ordering::SeqCst);
        let regrant = mint_read_ucan(&ctx_hex, CREATOR_DID, SUBSCRIBER_DID, &creator_key());
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, Some(regrant))
            .await
            .expect("re-subscribe after RestoreAccess must succeed");
        assert!(
            crate::helpers::is_broadcast_subscriber(&mut cell, SUBSCRIBER_DID),
            "the un-banned DID is re-subscribed"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            appends_before,
            "the successful re-subscribe appends no leaf"
        );
    }

    /// PQ-007 criterion 1: a subscriber's key request served through the
    /// handler seals the author's broadcast key to the subscriber's
    /// MLKEM1024-P384 wrapping key (`05-contexts.md` §5.14.2,
    /// `09-security-model.md` §9.5), and the subscriber opens it through one
    /// `KeyCustody::decapsulate` of the grant's 1,665-byte `enc`.
    #[tokio::test]
    async fn broadcast_handler_hpke_round_trips_mlkem1024p384() {
        use scp_platform::traits::{KeyCustody, KeyType};
        use scp_protocol::context::broadcast::KeyRequestDecision;
        use scp_runtime_types::crypto::kem_counting_custody::KemCountingCustody;

        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let creator = DID(CREATOR_DID.to_owned());
        deps.local_dids
            .store(Arc::new(std::collections::HashSet::from([creator.clone()])));
        let expected = cell
            .broadcast_context
            .as_ref()
            .and_then(|bc| bc.get_author(CREATOR_DID))
            .map(|author| (*author.broadcast_key().as_bytes(), author.epoch()))
            .expect("the creator is an author");

        let custody = KemCountingCustody::new();
        let wrapping = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .expect("wrapping key");
        let wrapping_pubkey = scp_crypto::mlkem1024p384::MlKem1024P384PublicKey::from_bytes(
            custody
                .public_key(&wrapping)
                .await
                .expect("wrapping public key")
                .as_bytes(),
        )
        .expect("a 1,665-byte wrapping key");

        let (tx, rx) = oneshot::channel();
        let _outcome = dispatch(
            &mut cell,
            &deps,
            BroadcastCommand::HandleBroadcastKeyRequest {
                context_id: ctx_hex,
                author_did: creator.clone(),
                requester_did: creator,
                wrapping_pubkey,
                reply: tx,
            },
        )
        .await;
        let KeyRequestDecision::Grant { enc, ct, epoch } =
            rx.await.expect("reply delivered").expect("serve decision")
        else {
            panic!("an author is granted its own broadcast key");
        };
        assert_eq!(enc.as_bytes().len(), 1665);
        assert_eq!(epoch, expected.1);

        let shared = custody
            .decapsulate(&wrapping, enc.as_bytes())
            .await
            .expect("custody decapsulates the grant's enc");
        let context_id = cell
            .broadcast_context
            .as_ref()
            .map(|bc| bc.context_id().to_owned())
            .expect("broadcast context");
        let opened = scp_protocol::crypto::sender_keys::open_broadcast_key(
            &ct,
            &shared,
            &context_id,
            CREATOR_DID,
            epoch,
        )
        .expect("the sealed broadcast key opens");
        assert_eq!(opened.as_bytes(), &expected.0);
        assert_eq!(custody.decapsulate_calls(), 1);
    }

    /// BLACK-303 (serve-path laundering): a read-banned AUTHOR (the context
    /// creator is always an author) is not on any block list (a non-subscriber
    /// ban writes none) and, after self-leaving, is no longer in
    /// `read_exclusion_list` — yet remains an author. The broadcast KEY-REQUEST
    /// SERVE path must consult the durable ban and DENY, so the banned author
    /// cannot obtain a broadcast key to decrypt content until authority
    /// `RestoreAccess`.
    #[tokio::test]
    async fn banned_author_cannot_launder_ban_via_serve_path() {
        use scp_protocol::context::broadcast::{KEY_REQUEST_DENY_REASON, KeyRequestDecision};
        use scp_protocol::context::governance::AccessScope;

        let (deps, _appends) = build_deps().await;
        // The creator is registered as an author (production: `add_author(creator)`
        // at creation).
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Gated, &[CREATOR_DID]);
        let creator = DID(CREATOR_DID.to_owned());

        // A keeper member so the context does not empty out when the creator leaves.
        cell.class_c_view().membership_class_c_mut().add_member(
            DID("did:example:keeper".to_owned()),
            "member".to_owned(),
            vec![],
        );
        // The local node controls the creator's author DID (serves its key).
        deps.local_dids
            .store(std::sync::Arc::new(std::collections::HashSet::from([
                creator.clone(),
            ])));

        // Baseline: BEFORE the ban, the creator (an author) IS granted a key —
        // proving the ban is what flips the outcome, not some other check.
        let (pubkey, _secret) = scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .expect("wrapping key pair");
        assert!(
            matches!(
                scp_runtime_core::context::shared::broadcast::handle_broadcast_key_request(
                    &mut cell, &deps, &creator, &creator, &pubkey,
                )
                .expect("serve decision"),
                KeyRequestDecision::Grant { .. }
            ),
            "precondition: an un-banned author is granted a broadcast key"
        );

        // Governance bans the creator (an author, never a subscriber → durable ban
        // recorded, NO block-list entry).
        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &creator,
            AccessScope::Read,
            commit_meta(0x9a),
        )
        .await
        .expect("revoke read access on the creator-author");
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(CREATOR_DID))
        );

        // Creator self-leaves → read_exclusion_list cleared, authorship survives,
        // durable ban survives.
        let handle = cell.handle.clone();
        scp_runtime_lifecycle::testing_access::leave_context(
            &mut cell, &deps, &handle, &creator, &creator,
        )
        .await
        .expect("self-leave");
        assert!(
            !cell.access().read_exclusion_list.contains(&creator),
            "self-leave clears read_exclusion_list (the laundering vector)"
        );
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(CREATOR_DID)),
            "the durable ban survives the self-leave — is_banned throughout"
        );

        // Serve path: the banned author requests a broadcast key → DENIED.
        let decision = scp_runtime_core::context::shared::broadcast::handle_broadcast_key_request(
            &mut cell, &deps, &creator, &creator, &pubkey,
        )
        .expect("serve decision");
        match decision {
            KeyRequestDecision::Deny { reason } => assert_eq!(reason, KEY_REQUEST_DENY_REASON),
            KeyRequestDecision::Grant { .. } => {
                panic!(
                    "a banned author MUST be DENIED a broadcast key via the serve path (BLACK-303)"
                )
            }
        }
        assert!(
            cell.broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(CREATOR_DID)),
            "still banned after the denied request"
        );
    }

    /// #2088 forward secrecy (runtime propagation): `execute_revoke{Read}` on a
    /// NON-subscriber author must rotate every author's broadcast key through the
    /// runtime path (the rotation rides the Class-S fail-closed persist), so a
    /// cached peer key held by the banned author goes stale. Confirms the protocol
    /// rotation is wired through `execute_revoke` for the non-subscriber case.
    #[tokio::test]
    async fn read_revoke_of_nonsubscriber_author_rotates_keys() {
        use scp_protocol::context::governance::AccessScope;

        let (deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Gated, &[CREATOR_DID]);
        let creator = DID(CREATOR_DID.to_owned());

        // Pre-ban: the creator-author is at epoch 0.
        assert_eq!(
            cell.broadcast_context
                .as_ref()
                .and_then(|bc| bc.get_author(CREATOR_DID))
                .map(scp_protocol::context::broadcast::AuthorState::epoch),
            Some(0)
        );

        scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &creator,
            AccessScope::Read,
            commit_meta(0x9b),
        )
        .await
        .expect("revoke read access on the creator-author");

        // Forward secrecy: the runtime read-revoke rotated the author key (0 → 1).
        assert_eq!(
            cell.broadcast_context
                .as_ref()
                .and_then(|bc| bc.get_author(CREATOR_DID))
                .map(scp_protocol::context::broadcast::AuthorState::epoch),
            Some(1),
            "read-revoke of a non-subscriber author MUST rotate keys via execute_revoke \
             (forward secrecy) — a cached peer key must go stale"
        );
    }
    // =======================================================================
    // §9.9.3 checkpoint-leaf accounting + KeyEpochAdvance durability signalling
    //
    // `checkpoint_events_since` must equal the number of leaves that actually
    // became durable. A helper that appends N leaves and bumps once drifts the
    // checkpoint position by N-1 for every invocation.
    // =======================================================================

    /// Event log that fails the `fail_kea_at`-th `KeyEpochAdvance` append
    /// (0-indexed) and succeeds for every other append. This models the exact
    /// partial-progress shape the governance KEA loops must survive: the anchor
    /// leaf lands, one KEA leaf mid-sequence does not, and the leaves after it
    /// still must be attempted.
    struct KeaFailingEventLog {
        appended: Arc<AtomicUsize>,
        /// Appends of `fail_type` seen so far; the `fail_at`-th one fails.
        kea_seen: AtomicUsize,
        fail_kea_at: usize,
        /// The event type whose `fail_at`-th append fails.
        fail_type: scp_event_log::EventType,
    }
    #[async_trait::async_trait]
    impl scp_runtime_core::context::builder::ContextEventLogProvider for KeaFailingEventLog {
        fn event_log_entries(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError>
        {
            Ok(None)
        }

        fn event_log_numbering(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
            // This log is never pruned, so no prune renumbered it.
            Ok(scp_event_log::LogNumbering::Original)
        }

        async fn init_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
        async fn append_event(
            &self,
            _id: &[u8; 32],
            event: scp_event_log::EventType,
            _actor: &str,
            _payload: scp_event_log::EventPayload,
            _timestamp_secs: u64,
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            if event == self.fail_type {
                let seen = self.kea_seen.fetch_add(1, Ordering::SeqCst);
                if seen == self.fail_kea_at {
                    return Err(
                        scp_protocol::context::builder::ContextCreationError::EventLogFailed(
                            format!("fixture: {event:?} append deliberately fails"),
                        ),
                    );
                }
            }
            self.appended.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn destroy_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
    }

    /// Swap `deps.event_log` for a [`KeaFailingEventLog`] and return the shared
    /// success-append counter.
    fn inject_kea_failing_log(deps: &mut ActorDeps, fail_kea_at: usize) -> Arc<AtomicUsize> {
        inject_failing_log(deps, scp_event_log::EventType::KeyEpochAdvance, fail_kea_at)
    }

    /// Replace `deps.event_log` with a log whose `fail_at`-th append of
    /// `fail_type` fails and every other append lands; returns the landed count.
    fn inject_failing_log(
        deps: &mut ActorDeps,
        fail_type: scp_event_log::EventType,
        fail_at: usize,
    ) -> Arc<AtomicUsize> {
        let appended = Arc::new(AtomicUsize::new(0));
        deps.event_log = Arc::new(KeaFailingEventLog {
            appended: Arc::clone(&appended),
            kea_seen: AtomicUsize::new(0),
            fail_kea_at: fail_at,
            fail_type,
        });
        appended
    }

    /// An engine-tracked, `Approved` proposal for `action`, seeded into `state`
    /// so `execute_governance_action` can read it. A `SingleAdminEngine`
    /// approves the admin's own proposal on submission; its resolver returns the
    /// creator's key so the implicit admin vote verifies.
    fn seed_approved_proposal(
        state: &mut PerContextState,
        ctx_hex: &str,
        action: scp_protocol::context::governance::GovernanceAction,
    ) -> scp_protocol::context::governance::ProposalId {
        use scp_protocol::context::governance::{
            GovernanceContext, KeyResolver, SingleAdminEngine,
        };
        let creator_vk = creator_key().verifying_key();
        let resolver: KeyResolver = Arc::new(move |did: &DID, kid: SigningKeyId| {
            if did.as_ref() == CREATOR_DID && kid == SigningKeyId::Active {
                Some(creator_vk)
            } else {
                None
            }
        });
        let mut engine = SingleAdminEngine::new(resolver.clone());
        let (proposal, _events) = engine
            .propose(
                &DID(CREATOR_DID.to_owned()),
                action.try_into().expect("a plain action"),
                &GovernanceContext {
                    quorum: scp_protocol::context::governance::GovernanceRoster::single_admin(DID(
                        CREATOR_DID.to_owned(),
                    )),
                    context_id: ctx_hex.to_owned(),
                    members: vec![(DID(CREATOR_DID.to_owned()), "admin".to_owned())],
                    current_epoch: Some(0),
                    now: 1_700_000_000,
                },
                &creator_key(),
            )
            .expect("single-admin propose approves immediately");
        let proposal_id = proposal.proposal_id;
        state.governance_mut().engine = routed(engine, resolver);
        proposal_id
    }

    /// Seed the conflict-tracking entry `detect_and_handle_conflicts` inserts
    /// for an approved proposal, so a test can assert that execution consumes
    /// it. `seed_approved_proposal` seeds only the engine.
    fn seed_conflict_tracking_entry(
        state: &mut PerContextState,
        proposal_id: &scp_protocol::context::governance::ProposalId,
    ) {
        let tracked = state
            .governance()
            .engine
            .get_proposal(proposal_id)
            .cloned()
            .expect("the seeded proposal is engine-tracked");
        state
            .governance_mut()
            .approved_proposals
            .insert(*proposal_id, (tracked, 0, 1_700_000_000));
    }

    /// Three authors, deliberately not in sorted insertion order.
    const AUTHORS_3: [&str; 3] = [
        "did:example:author-zulu",
        "did:example:author-alpha",
        "did:example:author-mike",
    ];

    /// Zero the leaf counter so an assertion measures ONLY the operation under
    /// test, not the fixture's own setup leaves.
    fn reset_leaf_counter(cell: &mut ClassSCell) {
        *cell.class_c_view().checkpoint_events_since_mut() = 0;
    }

    /// `block_broadcast_subscriber` appends TWO durable leaves — `MemberBlocked`
    /// and `KeyEpochAdvance` — so it must credit TWO.
    #[tokio::test]
    async fn block_broadcast_subscriber_credits_both_durable_leaves() {
        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        appends.store(0, Ordering::SeqCst);
        reset_leaf_counter(&mut cell);

        crate::helpers::block_broadcast_subscriber(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(CREATOR_DID.to_owned()),
            &DID(SUBSCRIBER_DID.to_owned()),
        )
        .await
        .expect("block succeeds");

        assert_eq!(
            appends.load(Ordering::SeqCst),
            2,
            "block appends MemberBlocked + KeyEpochAdvance"
        );
        assert_eq!(
            cell.checkpoint_events_since, 2,
            "checkpoint_events_since must equal the durable-leaf count \
             (MemberBlocked + KeyEpochAdvance); crediting only one drifts the \
             §9.9.3 checkpoint position by one leaf per block"
        );
    }

    /// `unsubscribe_broadcast` with key rotation appends one `KeyEpochAdvance`
    /// per author and no `MemberLeft` (spec 05 §5.14.10), so it must credit N.
    #[tokio::test]
    async fn unsubscribe_broadcast_credits_every_key_epoch_advance_leaf() {
        let (deps, appends) = build_deps().await;
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        appends.store(0, Ordering::SeqCst);
        reset_leaf_counter(&mut cell);

        crate::helpers::unsubscribe_broadcast(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(SUBSCRIBER_DID.to_owned()),
            true,
        )
        .await
        .expect("unsubscribe succeeds");

        let expected = AUTHORS_3.len() as u64;
        assert_eq!(
            appends.load(Ordering::SeqCst) as u64,
            expected,
            "unsubscribe appends one KeyEpochAdvance per author and no MemberLeft"
        );
        assert_eq!(
            cell.checkpoint_events_since, expected,
            "checkpoint_events_since must credit every rotated author's \
             KeyEpochAdvance leaf"
        );
    }

    /// `execute_rotate_content_keys` must RETURN `Ok` when a `KeyEpochAdvance`
    /// append fails, must keep appending the remaining leaves, and must credit
    /// exactly the leaves that landed.
    ///
    /// The rotation and the `ContentKeysRotated` anchor leaf are already durable
    /// when the loop runs, so an `Err` here would not undo them — it would tell
    /// `execute_governance_action` to remove the proposal id from
    /// `executed_proposals`, re-arming replay of an action that advances every
    /// author's epoch again (see
    /// `key_epoch_advance_failure_keeps_executed_proposal_marker`).
    #[tokio::test]
    async fn rotate_content_keys_survives_key_epoch_advance_append_failure() {
        let (mut deps, _appends) = build_deps().await;
        // Anchor leaf + KEA #0 land; KEA #1 (of three) fails; KEA #2 must still
        // be attempted and must land.
        let appends = inject_kea_failing_log(&mut deps, 1);
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        reset_leaf_counter(&mut cell);

        let result = scp_runtime_governance::testing_access::execute_rotate_content_keys(
            &mut cell,
            &deps,
            &ctx_hex,
            None,
            commit_meta(0xc1),
        )
        .await;

        assert!(
            result.is_ok(),
            "a KeyEpochAdvance append failure must NOT become the dispatch's \
             error: `execute_governance_action` rolls back the executed-proposal \
             replay marker on any dispatch error, and the rotation is already \
             durable here; got {result:?}"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            3,
            "ContentKeysRotated + KEA #0 + KEA #2 became durable — the loop must \
             continue past the failed KEA #1 rather than abort on it"
        );
        assert_eq!(
            cell.checkpoint_events_since, 3,
            "the inline per-leaf bump must credit exactly the three leaves that \
             landed and must not credit the failed one"
        );
    }

    /// `execute_revoke`'s governance-ban KeyEpochAdvance loop, same contract.
    #[tokio::test]
    async fn revoke_survives_key_epoch_advance_append_failure() {
        use scp_protocol::context::governance::AccessScope;

        let (mut deps, _appends) = build_deps().await;
        let (mut cell, ctx_hex) =
            build_broadcast_cell_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        // AccessRevoked + KEA #0 land; KEA #1 (of three) fails; KEA #2 must
        // still be attempted and must land.
        let appends = inject_kea_failing_log(&mut deps, 1);
        reset_leaf_counter(&mut cell);

        let result = scp_runtime_governance::testing_access::execute_revoke(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(SUBSCRIBER_DID.to_owned()),
            AccessScope::Read,
            commit_meta(0xc2),
        )
        .await;

        assert!(
            result.is_ok(),
            "a KeyEpochAdvance append failure must NOT become the dispatch's \
             error: the ban and every author-key rotation are already durable \
             here, and `execute_governance_action` rolls back the \
             executed-proposal replay marker on any dispatch error; got {result:?}"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            3,
            "AccessRevoked + KEA #0 + KEA #2 became durable — the loop must \
             continue past the failed KEA #1 rather than abort on it"
        );
        assert_eq!(
            cell.checkpoint_events_since, 3,
            "the inline per-leaf bump must credit exactly the three leaves that \
             landed and must not credit the failed one"
        );
    }

    /// THE REPLAY GATE. A `KeyEpochAdvance` append failure must leave the
    /// proposal id in `executed_proposals`.
    ///
    /// `execute_governance_action` removes that id on ANY dispatch error and
    /// persists the removal fail-closed, so a dispatch error raised after the
    /// ban is durable lets a caller re-send the same proposal id.
    /// `governance_ban_subscriber` has no already-banned early return: the second
    /// run advances every author's epoch a second time and writes a second
    /// `AccessRevoked` leaf, so this member's leaf count and Merkle root diverge
    /// permanently from every member that applied the commit once (§9.9.3).
    ///
    /// This test drives the whole `execute_governance_action` path — engine
    /// proposal, replay marker, dispatch, finalize — because the marker is the
    /// thing under test and the helper-level tests above cannot observe it.
    #[tokio::test]
    async fn key_epoch_advance_failure_keeps_executed_proposal_marker() {
        use scp_protocol::context::governance::{
            AccessScope, GovernanceAction, GovernanceContext, KeyResolver, SingleAdminEngine,
        };

        let (mut deps, _appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);

        // A SingleAdminEngine approves the admin's own proposal on submission,
        // which is the cheapest way to hand `execute_governance_action` an
        // engine-tracked `Approved` proposal. Its resolver must return the
        // creator's key or the implicit admin vote fails verification.
        let creator_vk = creator_key().verifying_key();
        let resolver: KeyResolver = Arc::new(move |did: &DID, kid: SigningKeyId| {
            if did.as_ref() == CREATOR_DID && kid == SigningKeyId::Active {
                Some(creator_vk)
            } else {
                None
            }
        });
        let mut engine = SingleAdminEngine::new(resolver.clone());
        let (proposal, _events) = engine
            .propose(
                &DID(CREATOR_DID.to_owned()),
                GovernanceAction::RevokeAccess {
                    did: DID(SUBSCRIBER_DID.to_owned()),
                    access: AccessScope::Read,
                }
                .try_into()
                .expect("a plain action"),
                &GovernanceContext {
                    quorum: scp_protocol::context::governance::GovernanceRoster::single_admin(DID(
                        CREATOR_DID.to_owned(),
                    )),
                    context_id: ctx_hex.clone(),
                    members: vec![(DID(CREATOR_DID.to_owned()), "admin".to_owned())],
                    current_epoch: Some(0),
                    now: 1_700_000_000,
                },
                &creator_key(),
            )
            .expect("single-admin propose approves immediately");
        let proposal_id = proposal.proposal_id;
        state.governance_mut().engine = routed(engine, resolver);

        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        // KEA #1 of three fails, after the ban and KEA #0 are durable.
        let _appends = inject_kea_failing_log(&mut deps, 1);

        let result = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await;

        assert!(
            result.is_ok(),
            "the revoke's effects all landed, so the action must report success; \
             got {result:?}"
        );
        assert!(
            cell.governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal_id),
            "the executed-proposal replay marker must survive a KeyEpochAdvance \
             append failure — dropping it lets the same proposal id run \
             `governance_ban_subscriber` a second time, advancing every author's \
             epoch again and diverging this member's Merkle root (§9.9.3)"
        );
    }

    /// THE CLASS GATE. The anchor-leaf append that follows a helper's
    /// fail-closed `commit_class_s_keep` fails, so the helper returns `Err`
    /// after the ban and every author-key rotation are durable. The replay
    /// marker must survive that error: `execute_governance_action` reads the
    /// cell's `mutation_epoch` before and after dispatch, the keep-commit
    /// advanced it, and so the error is classified as post-effect. A second
    /// execute of the same proposal id must be refused as already executed and
    /// must append nothing.
    ///
    /// Before the epoch rule, this exact sequence removed the marker and let a
    /// retry run `governance_ban_subscriber` again, which advances every
    /// author's epoch a second time (§9.9.3 divergence). The same shape sits at
    /// the anchor leaf of every other `execute_*` helper in
    /// `governance_helpers.rs`; the rule closes them all at the one caller.
    #[tokio::test]
    async fn anchor_leaf_failure_after_commit_keeps_marker_and_blocks_re_execution() {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (mut deps, _appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Read,
            },
        );
        seed_conflict_tracking_entry(&mut state, &proposal_id);
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        // The first `AccessRevoked` append fails — after `commit_class_s_keep`
        // has persisted the ban and rotated every author.
        let appends = inject_failing_log(&mut deps, scp_event_log::EventType::AccessRevoked, 0);

        let first = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await;

        assert!(
            matches!(first, Err(ContextError::EventLogFailed(_))),
            "the anchor-leaf append failure must reach the caller unchanged; got {first:?}"
        );
        assert!(
            cell.governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal_id),
            "a dispatch error raised AFTER the keep-commit must keep the replay marker"
        );
        assert!(
            !cell
                .governance()
                .approved_proposals
                .contains_key(&proposal_id),
            "a consumed proposal must leave `approved_proposals`: the kept marker \
             blocks its re-execution, so an entry that stayed would make every \
             later conflicting proposal lose to a proposal that can never run"
        );
        let landed_after_first = appends.load(Ordering::SeqCst);
        assert_eq!(
            landed_after_first, 0,
            "`AccessRevoked` is the first append `execute_revoke` makes and it \
             failed, so nothing else may land: a `GovernanceActionExecuted` leaf \
             here would record as completed an action the helper reported as \
             failed, so `execute_governance_action` must not run finalize on a \
             post-effect dispatch error"
        );

        let second = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await;

        assert!(
            matches!(
                &second,
                Err(ContextError::PermissionDenied(msg)) if msg.contains("already been executed")
            ),
            "the same proposal id must be refused as already executed; got {second:?}"
        );
        assert_eq!(
            appends.load(Ordering::SeqCst),
            landed_after_first,
            "the refused replay must append no leaf: a second run would rotate \
             every author again and write a second AccessRevoked leaf"
        );
    }

    /// A later proposal that conflicts with a consumed one (a same-DID
    /// `RevokeAccess`, per `actions_conflict`) must be admitted once the
    /// consumed proposal's post-effect failure has removed it from
    /// `approved_proposals`. Before the fix, `detect_and_handle_conflicts`
    /// found the consumed entry, saw the later proposal's higher sequence,
    /// returned `ConflictResolved` with the later proposal as loser, and never
    /// inserted it, so no conflicting action could be approved again in that
    /// context while the consumed entry itself could never run.
    #[tokio::test]
    async fn consumed_proposal_no_longer_wins_conflicts_against_later_proposals() {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (mut deps, _appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Read,
            },
        );
        seed_conflict_tracking_entry(&mut state, &proposal_id);
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        let _appends = inject_failing_log(&mut deps, scp_event_log::EventType::AccessRevoked, 0);
        let first = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await;
        assert!(
            matches!(first, Err(ContextError::EventLogFailed(_))),
            "the fixture's anchor-leaf failure must be post-effect; got {first:?}"
        );
        assert!(
            cell.governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal_id),
            "the fixture consumes the proposal: the replay marker is kept"
        );

        // The later same-DID `RevokeAccess` carries a different scope, so its
        // deterministic id differs from the consumed proposal's.
        let (mut scratch, _) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let later_id = seed_approved_proposal(
            &mut scratch,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Write,
            },
        );
        let later = scratch
            .governance()
            .engine
            .get_proposal(&later_id)
            .cloned()
            .expect("the later proposal is engine-tracked");
        let events = scp_runtime_governance::testing_access::detect_and_handle_conflicts(
            &mut cell, &deps, &later,
        );
        assert!(
            events.is_empty(),
            "no conflict may be reported against a consumed proposal; got {events:?}"
        );
        assert!(
            cell.governance().approved_proposals.contains_key(&later_id),
            "the later conflicting proposal must be tracked for execution"
        );
    }

    /// Spec 07 §7.3.1.1 step 1.6: an executed proposal's
    /// `GovernanceActionExecuted` leaf carries `[target_did, action_type,
    /// proposal_id, action_bytes]`, where `action_bytes` are the RFC 8785
    /// bytes the proposal id commits to, so a replayer re-derives the whole
    /// action, scope and reason included, from the leaf alone.
    #[tokio::test]
    async fn executed_leaf_carries_the_full_action_bytes_the_proposal_id_commits_to() {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (deps, _appends, recorded) = build_deps_recording().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let action = GovernanceAction::RevokeAccess {
            did: DID(SUBSCRIBER_DID.to_owned()),
            access: AccessScope::Read,
        };
        let proposal_id = seed_approved_proposal(&mut state, &ctx_hex, action.clone());
        let proposal = state
            .governance()
            .engine
            .get_proposal(&proposal_id)
            .cloned()
            .expect("the seeded proposal is engine-tracked");
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        recorded.write().expect("recorded leaves lock").clear();

        scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await
        .expect("the revoke executes");

        let leaves = recorded.read().expect("recorded leaves lock").clone();
        let executed: Vec<&Vec<u8>> = leaves
            .iter()
            .filter(|(t, _)| *t == scp_event_log::EventType::GovernanceActionExecuted)
            .map(|(_, bytes)| bytes)
            .collect();
        assert_eq!(
            executed.len(),
            1,
            "exactly one GovernanceActionExecuted leaf"
        );
        let payload: scp_event_log::payload::GovernanceActionExecutedPayload =
            scp_event_log::payload::decode_payload(&scp_event_log::EventPayload {
                data: executed[0].clone(),
            })
            .expect("the leaf decodes as GovernanceActionExecutedPayload");
        assert_eq!(payload.target_did, SUBSCRIBER_DID);
        assert_eq!(payload.action_type, "RevokeAccess");
        assert_eq!(payload.proposal_id, proposal_id);
        assert_eq!(
            payload.action_bytes,
            scp_protocol::jcs::to_vec(&action, scp_protocol::jcs::IntegerBound::Exact)
                .expect("jcs"),
            "the RFC 8785 bytes of the executed action"
        );
        assert_eq!(
            scp_protocol::context::governance::compute_proposal_id(
                &proposal.context_id,
                &proposal.proposer_did,
                &payload.action_bytes,
                proposal.created_at,
            ),
            proposal_id,
            "the leaf's action bytes are the proposal id's preimage"
        );
        let replayed: GovernanceAction =
            serde_json::from_slice(&payload.action_bytes).expect("the action decodes");
        assert_eq!(
            scp_protocol::jcs::to_vec(&replayed, scp_protocol::jcs::IntegerBound::Exact)
                .expect("jcs"),
            payload.action_bytes,
            "the leaf decodes to the executed action, scope included"
        );
        assert!(matches!(
            replayed,
            GovernanceAction::RevokeAccess {
                access: AccessScope::Read,
                ..
            }
        ));
    }

    /// A proposal whose action does not hash to its own id yields no leaf
    /// payload: `ExecutedProposal::new`, which `execute_governance_action`
    /// calls before the replay marker and the dispatch, returns a typed error, so no effect lands for
    /// an action the leaf could not record.
    #[test]
    fn executed_proposal_refuses_a_proposal_whose_action_does_not_hash_to_its_id() {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Read,
            },
        );
        let mut proposal = state
            .governance()
            .engine
            .get_proposal(&proposal_id)
            .cloned()
            .expect("the seeded proposal is engine-tracked");
        let executor = DID(CREATOR_DID.to_owned());
        assert!(
            scp_runtime_governance::testing_access::ExecutedProposal::new(&proposal, &executor)
                .is_ok(),
            "control: the untampered proposal encodes"
        );
        proposal.replace_input_for_test(
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Write,
            }
            .try_into()
            .expect("a plain action"),
        );
        let result =
            scp_runtime_governance::testing_access::ExecutedProposal::new(&proposal, &executor)
                .map(|_| ());
        assert!(
            matches!(
                &result,
                Err(ContextError::ProposalIdMismatch { id, recomputed })
                    if *id == hex::encode(proposal_id) && recomputed != id
            ),
            "a tampered action must be refused with ProposalIdMismatch; got {result:?}"
        );
    }

    /// A governance engine that hands out `tampered` in place of the tracked
    /// proposal with the same id and delegates everything else to `inner`. It
    /// models a proposal whose stored action no longer hashes to its id, which
    /// no honest engine produces, so the execute entry's own check is the only
    /// thing between that action and its executor.
    struct TamperingEngine {
        inner: Box<dyn scp_protocol::context::governance::GovernanceEngine>,
        tampered: scp_protocol::context::governance::GovernanceProposal,
    }

    impl scp_protocol::context::governance::GovernanceEngine for TamperingEngine {
        fn precheck_propose(
            &self,
            proposer: &DID,
            action: &scp_protocol::context::governance::GovernanceAction,
            context: &scp_protocol::context::governance::GovernanceContext,
        ) -> Result<
            scp_protocol::context::governance::ProposeIntent,
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.precheck_propose(proposer, action, context)
        }

        fn propose_signed(
            &mut self,
            proposer: &DID,
            input: scp_protocol::context::governance::ProposalInput,
            context: &scp_protocol::context::governance::GovernanceContext,
            proposer_vote: Option<scp_protocol::context::governance::SignedVote>,
        ) -> Result<
            (
                scp_protocol::context::governance::GovernanceProposal,
                Vec<scp_protocol::context::governance::GovernanceEvent>,
            ),
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner
                .propose_signed(proposer, input, context, proposer_vote)
        }

        fn check_proposer(
            &self,
            proposer: &DID,
            context: &scp_protocol::context::governance::GovernanceContext,
        ) -> Result<(), scp_protocol::context::governance::GovernanceError> {
            self.inner.check_proposer(proposer, context)
        }

        fn precheck_vote(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            voter: &DID,
            vote: &scp_protocol::context::governance::VoteType,
            context: &scp_protocol::context::governance::GovernanceContext,
        ) -> Result<
            scp_protocol::context::governance::VoteIntent,
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.precheck_vote(proposal_id, voter, vote, context)
        }

        fn approve_signed(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            voter: &DID,
            context: &scp_protocol::context::governance::GovernanceContext,
            vote: scp_protocol::context::governance::SignedVote,
        ) -> Result<
            (
                scp_protocol::context::governance::ProposalStatus,
                Vec<scp_protocol::context::governance::GovernanceEvent>,
            ),
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.approve_signed(proposal_id, voter, context, vote)
        }

        fn reject_signed(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            voter: &DID,
            context: &scp_protocol::context::governance::GovernanceContext,
            vote: scp_protocol::context::governance::SignedVote,
        ) -> Result<
            (
                scp_protocol::context::governance::ProposalStatus,
                Vec<scp_protocol::context::governance::GovernanceEvent>,
            ),
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.reject_signed(proposal_id, voter, context, vote)
        }

        fn approve_verified(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            context: &scp_protocol::context::governance::GovernanceContext,
            vote: scp_protocol::context::governance::in_group::VerifiedVote,
        ) -> Result<
            (
                scp_protocol::context::governance::ProposalStatus,
                Vec<scp_protocol::context::governance::GovernanceEvent>,
            ),
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.approve_verified(proposal_id, context, vote)
        }

        fn reject_verified(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            context: &scp_protocol::context::governance::GovernanceContext,
            vote: scp_protocol::context::governance::in_group::VerifiedVote,
        ) -> Result<
            (
                scp_protocol::context::governance::ProposalStatus,
                Vec<scp_protocol::context::governance::GovernanceEvent>,
            ),
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.reject_verified(proposal_id, context, vote)
        }

        fn boxed_clone(&self) -> Box<dyn scp_protocol::context::governance::GovernanceEngine> {
            Box::new(Self {
                inner: self.inner.boxed_clone(),
                tampered: self.tampered.clone(),
            })
        }

        fn model_config(
            &self,
            quorum: &scp_protocol::context::governance::GovernanceRoster,
        ) -> Option<scp_protocol::context::governance::GovernanceModelConfig> {
            self.inner.model_config(quorum)
        }

        fn discard_votes_of_departed_signer(&mut self, voter: &DID) {
            self.inner.discard_votes_of_departed_signer(voter);
        }

        fn discard_votes_of_departed_member(&mut self, voter: &DID) {
            self.inner.discard_votes_of_departed_member(voter);
        }

        fn eligible_voters(
            &self,
            context: &scp_protocol::context::governance::GovernanceContext,
        ) -> Vec<DID> {
            self.inner.eligible_voters(context)
        }

        fn get_proposal(
            &self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
        ) -> Option<&scp_protocol::context::governance::GovernanceProposal> {
            if *proposal_id == self.tampered.proposal_id {
                Some(&self.tampered)
            } else {
                self.inner.get_proposal(proposal_id)
            }
        }

        fn list_proposals(&self) -> Vec<scp_protocol::context::governance::GovernanceProposal> {
            self.inner.list_proposals()
        }

        fn pending_proposal_ids(&self) -> Vec<scp_protocol::context::governance::ProposalId> {
            self.inner.pending_proposal_ids()
        }

        fn invalidate_proposal(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
            reason: String,
        ) -> Result<
            Vec<scp_protocol::context::governance::GovernanceEvent>,
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.invalidate_proposal(proposal_id, reason)
        }

        fn expire_proposal(
            &mut self,
            proposal_id: &scp_protocol::context::governance::ProposalId,
        ) -> Result<
            Vec<scp_protocol::context::governance::GovernanceEvent>,
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner.expire_proposal(proposal_id)
        }

        fn checkpoint_cosignature_requirements(
            &self,
            quorum: &scp_protocol::context::governance::GovernanceRoster,
        ) -> (Vec<DID>, usize) {
            self.inner.checkpoint_cosignature_requirements(quorum)
        }

        fn validate_checkpoint_cosignatures(
            &self,
            quorum: &scp_protocol::context::governance::GovernanceRoster,
            cosignatures: &[scp_protocol::context::governance::CosignedCheckpoint],
            checkpoint_hash: &[u8; 32],
        ) -> Result<
            scp_protocol::context::governance::CheckpointAttestationStatus,
            scp_protocol::context::governance::GovernanceError,
        > {
            self.inner
                .validate_checkpoint_cosignatures(quorum, cosignatures, checkpoint_hash)
        }
    }

    /// The broadcast context of [`assert_tampered_action_refused_at_entry`]:
    /// an approved `RevokeAccess` of the subscriber (with a conflict-tracking
    /// entry when `tracked`) whose engine-stored action reads `Write` in place
    /// of the `Read` its id was computed over, the subscriber subscribed and a
    /// member, and no leaf recorded yet.
    async fn tampered_revoke_cell(
        tracked: bool,
    ) -> (
        ActorDeps,
        RecordedLeaves,
        ClassSCell,
        String,
        scp_protocol::context::governance::ProposalId,
    ) {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (deps, _appends, recorded) = build_deps_recording().await;

        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Read,
            },
        );
        if tracked {
            seed_conflict_tracking_entry(&mut state, &proposal_id);
        }
        let mut tampered = state
            .governance()
            .engine
            .get_proposal(&proposal_id)
            .cloned()
            .expect("the seeded proposal is engine-tracked");
        tampered.replace_input_for_test(
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Write,
            }
            .try_into()
            .expect("a plain action"),
        );
        let inner = state.governance().engine.boxed_clone();
        state.governance_mut().engine = routed(
            TamperingEngine { inner, tampered },
            Arc::new(|_: &DID, _: SigningKeyId| None),
        );
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        recorded.write().expect("recorded leaves lock").clear();
        (deps, recorded, cell, ctx_hex, proposal_id)
    }

    /// Runs `execute_governance_action` on an approved `RevokeAccess` of the
    /// subscriber whose stored action was changed from `Read` to `Write` after
    /// the proposal id was computed, and asserts the refusal leaves no effect:
    /// the typed `ProposalIdMismatch`, no replay marker, no leaf, the
    /// subscriber still a member and not banned, and the proposal out of
    /// `approved_proposals`. The engine marks the proposal `Invalidated` and
    /// the conflict-tracking entry, when `tracked` seeded one, is removed in the
    /// one fail-closed commit the refusal makes, so `mutation_epoch` advances
    /// by exactly one either way. `executed_leaf_carries_the_full_action_bytes_the_proposal_id_commits_to`
    /// is the positive control: the same proposal untampered executes and
    /// writes its leaf.
    async fn assert_tampered_action_refused_at_entry(tracked: bool) {
        let (deps, recorded, mut cell, ctx_hex, proposal_id) =
            Box::pin(tampered_revoke_cell(tracked)).await;
        let epoch_before = cell.mutation_epoch();

        let result = Box::pin(
            scp_runtime_governance::testing_access::execute_governance_action(
                &mut cell,
                &deps,
                &ctx_hex,
                &proposal_id,
                Some(&DID(CREATOR_DID.to_owned())),
                None,
                None,
            ),
        )
        .await
        .map(|_| ());

        assert!(
            matches!(
                &result,
                Err(ContextError::ProposalIdMismatch { id, recomputed })
                    if *id == hex::encode(proposal_id) && recomputed != id
            ),
            "a tampered action must be refused with ProposalIdMismatch; got {result:?}"
        );
        assert!(
            !cell
                .governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal_id),
            "a refused proposal records no replay marker"
        );
        assert!(
            recorded.read().expect("recorded leaves lock").is_empty(),
            "a refused proposal appends no leaf"
        );
        assert!(
            !cell
                .broadcast_context
                .as_ref()
                .is_some_and(|bc| bc.is_banned(SUBSCRIBER_DID)),
            "the tampered revoke must not ban the subscriber"
        );
        assert!(
            cell.membership
                .member_dids()
                .any(|member| member.as_ref() == SUBSCRIBER_DID),
            "the subscriber stays a member"
        );
        assert!(
            !cell
                .governance()
                .approved_proposals
                .contains_key(&proposal_id),
            "a refused proposal leaves the conflict-tracking set"
        );
        assert!(
            cell.governance()
                .engine
                .list_proposals()
                .iter()
                .any(|p| p.proposal_id == proposal_id
                    && matches!(p.status, ProposalStatus::Invalidated { .. })),
            "the engine marks the refused proposal Invalidated, so no later execute runs it"
        );
        assert_eq!(
            cell.mutation_epoch(),
            epoch_before.wrapping_add(1),
            "the invalidation and the conflict-tracking removal commit once"
        );
    }

    /// Spec 07 §7.3.1.1 "The action, once"; ADR-031 acceptance criterion 7,
    /// as ADR-066 amends it: a proposal with no conflict-tracking entry is
    /// refused at the execute entry with no effect but its invalidation.
    #[tokio::test]
    async fn execute_refuses_a_tampered_action_with_no_effect() {
        assert_tampered_action_refused_at_entry(false).await;
    }

    /// The same refusal removes the proposal's conflict-tracking entry,
    /// fail-closed, so no later conflicting proposal loses to one that can
    /// never run.
    #[tokio::test]
    async fn execute_refusal_of_a_tampered_action_removes_its_conflict_tracking_entry() {
        assert_tampered_action_refused_at_entry(true).await;
    }

    /// A finalize error — the `GovernanceActionExecuted` append fails after the
    /// dispatch applied its effect — keeps the replay marker, so the proposal is
    /// consumed and must leave `approved_proposals` in the same fail-closed
    /// persist. Before the fix `finalize_governance_action` owned the removal
    /// and ran it after that append, so the append failure skipped it and the
    /// entry outlived its marker.
    #[tokio::test]
    async fn finalize_leaf_failure_removes_the_consumed_proposal_from_approved_proposals() {
        use scp_protocol::context::governance::{AccessScope, GovernanceAction};

        let (mut deps, _appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::RevokeAccess {
                did: DID(SUBSCRIBER_DID.to_owned()),
                access: AccessScope::Read,
            },
        );
        seed_conflict_tracking_entry(&mut state, &proposal_id);
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &deps, &ctx_hex, None)
            .await
            .expect("open subscribe");
        cell.class_c_view().membership_class_c_mut().add_member(
            DID(SUBSCRIBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        let appends = inject_failing_log(
            &mut deps,
            scp_event_log::EventType::GovernanceActionExecuted,
            0,
        );

        let result = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposal_id,
            Some(&DID(CREATOR_DID.to_owned())),
            None,
            None,
        )
        .await;

        assert!(
            matches!(result, Err(ContextError::EventLogFailed(_))),
            "the executed-leaf append failure must reach the caller; got {result:?}"
        );
        assert!(
            appends.load(Ordering::SeqCst) >= 1,
            "the dispatch's own leaves landed before finalize failed"
        );
        assert!(
            cell.governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal_id),
            "a finalize error after a landed effect keeps the replay marker"
        );
        assert!(
            !cell
                .governance()
                .approved_proposals
                .contains_key(&proposal_id),
            "the consumed proposal must leave `approved_proposals` even though \
             finalize failed before its own tail ran"
        );
    }

    /// A dispatch error raised BEFORE any effect must drop the replay marker so
    /// the proposal stays retryable. `execute_reset_member` rejects a
    /// non-member through `Deref` reads only, so the cell's `mutation_epoch` is
    /// unchanged across the dispatch and `execute_governance_action` classifies
    /// the error as pre-effect.
    #[tokio::test]
    async fn pre_effect_dispatch_error_drops_marker_so_the_proposal_is_retryable() {
        use scp_protocol::context::governance::GovernanceAction;

        let (deps, appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &AUTHORS_3);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::ResetMember {
                did: DID("did:example:never-a-member".to_owned()),
                reason: "fixture".to_owned(),
            },
        );
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);

        for attempt in 0..2 {
            let result = scp_runtime_governance::testing_access::execute_governance_action(
                &mut cell,
                &deps,
                &ctx_hex,
                &proposal_id,
                Some(&DID(CREATOR_DID.to_owned())),
                None,
                None,
            )
            .await;
            assert!(
                matches!(result, Err(ContextError::MemberNotFound(_))),
                "attempt {attempt}: the helper's own pre-check must surface, not \
                 an already-executed refusal; got {result:?}"
            );
            assert!(
                !cell
                    .governance()
                    .class_s
                    .executed_proposals
                    .contains_key(&proposal_id),
                "attempt {attempt}: a pre-effect error must drop the replay marker"
            );
        }
        assert_eq!(
            appends.load(Ordering::SeqCst),
            0,
            "a rejected reset appends nothing on either attempt"
        );
    }

    /// Destination params whose `min_protocol_version` names a major this SDK
    /// does not speak, so `lifecycle_helpers::create_context` fails at its
    /// version check, before it touches any provider or spawns an actor. The
    /// ceiling is non-empty so the create passes the empty-ceiling check that
    /// runs before the version check.
    fn undeliverable_destination_params() -> scp_protocol::context::params::ContextParams {
        scp_protocol::context::params::ContextParams {
            ceiling: vec![scp_protocol::context::roles::Capability::MessagesRead],
            min_protocol_version: Some((9, 0)),
            ..scp_protocol::context::params::ContextParams::for_test()
        }
    }

    /// Destination params that pass every `params_validation::validate_params`
    /// check, so a proposal carrying them passes the proposal-time check and a
    /// `failing` fixture applied to them fails exactly one check.
    fn destination_params() -> scp_protocol::context::params::ContextParams {
        scp_protocol::context::params::ContextParams {
            ceiling: vec![scp_protocol::context::roles::Capability::MessagesRead],
            ..scp_protocol::context::params::ContextParams::for_test()
        }
    }

    /// The two governance actions whose params a later create consumes.
    #[derive(Clone, Copy, Debug)]
    enum ProposedArm {
        Migration,
        Child,
    }

    /// Proposes `arm` carrying `params` on a fresh context, as the admin, and
    /// returns the outcome with whether a proposal was recorded. A child's
    /// params list the proposing context as their one parent, so the
    /// parent's checks of the child pass and only `params` can refuse it.
    async fn propose_destination(
        arm: ProposedArm,
        params: scp_protocol::context::params::ContextParams,
    ) -> (Result<(), ContextError>, bool) {
        use scp_protocol::context::governance::{GovernanceAction, ProposalInput};

        match arm {
            ProposedArm::Migration => {
                let input = ProposalInput::try_from(GovernanceAction::ProposeContextMigration {
                    new_context_params: Box::new(params),
                    reason: "fixture".to_owned(),
                    grace_period_secs: 60,
                    auto_invite: false,
                })
                .expect("not a CreateChildContext");
                Box::pin(propose_destination_input(|_| input)).await
            }
            // A child's params ride its child_params. The fixtures `c`'s
            // encoder refuses never build an input; scp-protocol's
            // `child_params_refuse_parameters_c_refuses` tests them.
            ProposedArm::Child => {
                Box::pin(propose_destination_input(|ctx_hex| {
                    ProposalInput::create_child_context(
                        scp_protocol::context::ChildParams::for_test_of(
                            &scp_protocol::context::params::ContextParams {
                                parents: vec![scp_protocol::context::params::GenesisParent {
                                    config: scp_protocol::context::nesting::ParentGovernanceConfig::at_creation(),
                                    context_id: ctx_hex.to_owned(),
                                }],
                                ..params
                            },
                        )
                        .expect("the fixture encodes into c_child"),
                    )
                }))
                .await
            }
        }
    }

    /// Proposes the input `input` builds for the context's identifier on a
    /// fresh context whose ceiling also holds `context:child:create`, as the
    /// admin, and returns the outcome with whether a proposal was recorded.
    async fn propose_destination_input(
        input: impl FnOnce(&str) -> scp_protocol::context::governance::ProposalInput,
    ) -> (Result<(), ContextError>, bool) {
        let (deps, _appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        state
            .role_state
            .set_ceiling(CapabilityCeiling::new([
                Capability::ChildContextCreate,
                Capability::MessagesRead,
                Capability::MessagesWrite,
                Capability::MemberBan,
            ]))
            .expect("parent ceiling");
        // A single-admin engine that resolves the creator's key, so a
        // proposal every check admits is recorded and auto-executes.
        let creator_vk = creator_key().verifying_key();
        let resolver: RoutedKeyResolver = Arc::new(move |did: &DID, kid: SigningKeyId| {
            (did.as_ref() == CREATOR_DID && kid == SigningKeyId::Active).then_some(creator_vk)
        });
        state.governance_mut().engine = routed(
            scp_protocol::context::governance::SingleAdminEngine::new(resolver.clone()),
            resolver,
        );
        let input = input(&ctx_hex);
        let mut cell = ClassSCell::new_for_test(state);
        let outcome = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(CREATOR_DID.to_owned()),
            input,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await
        .map(|_| ());
        let recorded = !scp_runtime_governance::testing_access::list_proposals(&cell).is_empty();
        (outcome, recorded)
    }

    /// One test per (arm, check): the proposal carries `destination_params`
    /// with one `params_validation::failing` fixture applied, so it fails
    /// that check alone, and the proposal step must refuse it with `$expect`
    /// and record no proposal.
    macro_rules! proposal_refuses {
        ($name:ident, $arm:expr, $fixture:path, $expect:expr) => {
            #[tokio::test]
            async fn $name() {
                let expect: fn(&ContextError) -> bool = $expect;
                let (outcome, recorded) =
                    propose_destination($arm, $fixture(destination_params())).await;
                assert!(
                    outcome.as_ref().is_err_and(expect),
                    "{:?}: the proposal step must refuse {}; got {outcome:?}",
                    $arm,
                    stringify!($fixture)
                );
                assert!(!recorded, "a refused proposal must record no proposal");
            }
        };
    }

    fn names(field: &'static str) -> impl Fn(&ContextError) -> bool {
        move |e| matches!(e, ContextError::CreationFailed(m) if m.contains(field))
    }

    proposal_refuses!(
        child_refuses_an_empty_ceiling,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::empty_ceiling,
        |e| matches!(
            e,
            ContextError::CeilingRequired(scp_protocol::context::CeilingDeclaration::Empty)
        )
    );
    proposal_refuses!(
        migration_refuses_a_malformed_ceiling_entry,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::malformed_ceiling_entry,
        |e| names("ceiling entry invalid")(e)
    );
    proposal_refuses!(
        migration_refuses_an_unsupported_version,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::unsupported_version,
        |e| matches!(e, ContextError::VersionIncompatible { .. })
    );
    proposal_refuses!(
        child_refuses_an_unsupported_version,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::unsupported_version,
        |e| matches!(e, ContextError::VersionIncompatible { .. })
    );
    proposal_refuses!(
        migration_refuses_repeated_signer_governance,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::repeated_signer_governance,
        |e| names("governance invalid")(e)
    );
    proposal_refuses!(
        migration_refuses_a_consequence_rule,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::consequence_rule,
        |e| names("consequence_rules")(e)
    );
    proposal_refuses!(
        migration_refuses_an_unavailable_pricing_metric,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::unavailable_pricing_metric,
        |e| names("economic_policy")(e)
    );
    proposal_refuses!(
        child_refuses_an_unavailable_pricing_metric,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::unavailable_pricing_metric,
        |e| names("economic_policy")(e)
    );
    proposal_refuses!(
        migration_refuses_a_triggerless_rotation,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::triggerless_rotation,
        |e| names("pseudonym_rotation")(e)
    );
    proposal_refuses!(
        migration_refuses_a_genesis_outlet,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::genesis_outlet,
        |e| matches!(e, ContextError::GenesisOutletsUnsupported { count: 1 })
    );
    proposal_refuses!(
        child_refuses_a_genesis_outlet,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::genesis_outlet,
        |e| matches!(e, ContextError::GenesisOutletsUnsupported { count: 1 })
    );
    proposal_refuses!(
        migration_refuses_an_ephemeral_broadcast,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::ephemeral_broadcast,
        |e| matches!(e, ContextError::InvalidMemoryScopeForBroadcast)
    );
    proposal_refuses!(
        child_refuses_an_ephemeral_broadcast,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::ephemeral_broadcast,
        |e| matches!(e, ContextError::InvalidMemoryScopeForBroadcast)
    );
    proposal_refuses!(
        migration_refuses_a_template_mismatch,
        ProposedArm::Migration,
        scp_runtime_core::context::params_validation::failing::template_mismatch,
        |e| matches!(
            e,
            ContextError::TemplateMismatch(
                scp_protocol::context::templates::TemplateError::Mismatch { .. }
            )
        )
    );
    proposal_refuses!(
        child_refuses_a_template_mismatch,
        ProposedArm::Child,
        scp_runtime_core::context::params_validation::failing::template_mismatch,
        |e| matches!(
            e,
            ContextError::TemplateMismatch(
                scp_protocol::context::templates::TemplateError::Mismatch { .. }
            )
        )
    );

    /// The control for every `proposal_refuses!` test: `destination_params`
    /// itself passes the proposal-time check on both arms. The child is
    /// recorded; the migration passes every params check.
    #[tokio::test]
    async fn valid_destination_params_pass_the_proposal_check() {
        let (outcome, _recorded) = Box::pin(propose_destination(
            ProposedArm::Migration,
            destination_params(),
        ))
        .await;
        assert!(
            !matches!(
                outcome,
                Err(ContextError::CeilingRequired(_)
                    | ContextError::VersionIncompatible { .. }
                    | ContextError::InvalidMemoryScopeForBroadcast
                    | ContextError::TemplateMismatch(_))
            ) && !matches!(&outcome, Err(ContextError::CreationFailed(m)) if m.contains("invalid")),
            "Migration: valid destination params must pass the proposal check; got {outcome:?}"
        );
        let (outcome, recorded) = Box::pin(propose_destination(
            ProposedArm::Child,
            destination_params(),
        ))
        .await;
        assert!(
            outcome.is_ok(),
            "Child: a child within the parent's ceiling that lists it proposes; got {outcome:?}"
        );
        assert!(recorded, "Child: the proposal is recorded");
    }

    /// A `ProposeContextMigration` whose destination ceiling is empty would
    /// fail its destination create after the vote, so the proposal step
    /// refuses it with the typed `CeilingRequired(Empty)` and records no
    /// proposal. The same proposal with a non-empty ceiling passes that check.
    #[tokio::test]
    async fn migration_proposal_with_an_empty_destination_ceiling_is_refused() {
        use scp_protocol::context::governance::GovernanceAction;
        use scp_protocol::context::roles::Capability;

        let (deps, _appends) = build_deps().await;
        let (state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let mut cell = ClassSCell::new_for_test(state);
        let proposer = DID(CREATOR_DID.to_owned());
        let migrate = |ceiling: Vec<Capability>| GovernanceAction::ProposeContextMigration {
            new_context_params: Box::new(scp_protocol::context::params::ContextParams {
                ceiling,
                ..undeliverable_destination_params()
            }),
            reason: "fixture".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        };

        // Authorization comes first: a proposer without `governance:propose`
        // learns `PermissionDenied`, not how the payload would be validated.
        let unauthorized = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(LURKER_DID.to_owned()),
            scp_protocol::context::governance::ProposalInput::try_from(migrate(Vec::new()))
                .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            true,
            None,
        )
        .await;
        assert!(
            matches!(unauthorized, Err(ContextError::PermissionDenied(_))),
            "an unauthorized empty-ceiling proposal must be refused for permission; \
             got {unauthorized:?}"
        );

        let refused = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposer,
            scp_protocol::context::governance::ProposalInput::try_from(migrate(Vec::new()))
                .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(ContextError::CeilingRequired(
                    scp_protocol::context::CeilingDeclaration::Empty
                ))
            ),
            "an empty destination ceiling must be refused at proposal time; got {refused:?}"
        );
        assert!(
            scp_runtime_governance::testing_access::list_proposals(&cell).is_empty(),
            "a refused migration proposal must record no proposal"
        );

        let admitted = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposer,
            scp_protocol::context::governance::ProposalInput::try_from(migrate(vec![
                Capability::MessagesRead,
            ]))
            .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await;
        assert!(
            !matches!(admitted, Err(ContextError::CeilingRequired(_))),
            "a non-empty destination ceiling must pass the proposal-time check; got {admitted:?}"
        );
    }

    /// On the unchecked proposal path (`check_propose_capability = false`, the
    /// actor twin of `Supervisor::propose_governance_action`), the
    /// proposer-eligibility gate still runs before the empty-ceiling check: a
    /// proposer with a pending ejection who proposes an empty-ceiling migration
    /// gets `PermissionDenied`, not `CeilingRequired`, and no proposal is
    /// recorded. `migration_proposal_with_an_empty_destination_ceiling_is_refused`
    /// is the partner: the same proposer without the pending ejection gets
    /// `CeilingRequired(Empty)`.
    #[tokio::test]
    async fn unchecked_migration_proposal_checks_eligibility_before_the_ceiling() {
        use scp_protocol::context::governance::{
            GovernanceAction, GovernanceProposal, ProposalStatus,
        };

        let (deps, _appends) = build_deps().await;
        let (state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let mut cell = ClassSCell::new_for_test(state);
        let proposer = DID(CREATOR_DID.to_owned());

        // An approved, not-yet-executed ejection of the proposer.
        let ejection = GovernanceProposal::new(
            scp_protocol::context::governance::GovernanceProposalConfig {
                proposal_id: [7u8; 32],
                context_id: ctx_hex.clone(),
                proposer_did: proposer.clone(),
                input: (GovernanceAction::RemoveMember {
                    did: proposer.clone(),
                    reason: None,
                })
                .try_into()
                .expect("a plain action"),
                status: ProposalStatus::Approved,
                created_at: 0,
                voting_deadline: 0,
                approvals: Vec::new(),
                rejections: Vec::new(),
                created_at_epoch: None,
            },
        );
        cell.class_c_view()
            .governance_class_c_mut()
            .approved_proposals_mut()
            .insert(ejection.proposal_id, (ejection, 0, 0));

        let result = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &proposer,
            scp_protocol::context::governance::ProposalInput::try_from(
                GovernanceAction::ProposeContextMigration {
                    new_context_params: Box::new(scp_protocol::context::params::ContextParams {
                        ceiling: Vec::new(),
                        ..undeliverable_destination_params()
                    }),
                    reason: "fixture".to_owned(),
                    grace_period_secs: 60,
                    auto_invite: false,
                },
            )
            .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await;
        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(msg)) if msg.contains("pending ejection")),
            "an ineligible proposer on the unchecked path must be refused for eligibility \
             before the ceiling is validated; got {result:?}"
        );
        assert!(
            scp_runtime_governance::testing_access::list_proposals(&cell).is_empty(),
            "a refused migration proposal must record no proposal"
        );
    }

    /// The freeze gate and the governance engine's proposer check both run
    /// before the empty-ceiling check, so a refused proposer of an
    /// empty-ceiling migration learns why it is refused, not how the payload
    /// would be validated. On the unchecked path a member the `SingleAdmin`
    /// engine refuses (not the admin) gets `GovernanceFailed`; in a frozen
    /// context the admin gets the freeze refusal. Neither records a proposal.
    /// `migration_proposal_with_an_empty_destination_ceiling_is_refused` is the
    /// partner: the admin of an unfrozen context gets `CeilingRequired(Empty)`.
    #[tokio::test]
    async fn migration_proposal_checks_engine_and_freeze_before_the_ceiling() {
        use scp_protocol::context::governance::GovernanceAction;

        let (deps, _appends) = build_deps().await;
        let (state, ctx_hex) = build_broadcast_state_with_authors(
            BroadcastAdmission::Open,
            &[CREATOR_DID, LURKER_DID],
        );
        let mut cell = ClassSCell::new_for_test(state);
        let empty_migration = || GovernanceAction::ProposeContextMigration {
            new_context_params: Box::new(scp_protocol::context::params::ContextParams {
                ceiling: Vec::new(),
                ..undeliverable_destination_params()
            }),
            reason: "fixture".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        };

        let non_admin = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(LURKER_DID.to_owned()),
            scp_protocol::context::governance::ProposalInput::try_from(empty_migration())
                .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await;
        assert!(
            matches!(&non_admin, Err(ContextError::GovernanceFailed(msg)) if !msg.contains("frozen")),
            "a proposer the engine refuses must get the engine's refusal before the ceiling \
             is validated; got {non_admin:?}"
        );

        *cell.class_c_view().governance_class_c_mut().freeze_mut() =
            Some(([1u8; 32], [2u8; 32], deps.clock.now_secs()));
        let frozen = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &DID(CREATOR_DID.to_owned()),
            scp_protocol::context::governance::ProposalInput::try_from(empty_migration())
                .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key().clone()),
            false,
            None,
        )
        .await;
        assert!(
            matches!(&frozen, Err(ContextError::GovernanceFailed(msg)) if msg.contains("frozen")),
            "a frozen context must report its freeze before the ceiling is validated; \
             got {frozen:?}"
        );
        assert!(
            scp_runtime_governance::testing_access::list_proposals(&cell).is_empty(),
            "a refused migration proposal must record no proposal"
        );
    }

    /// `execute_propose_context_migration` applies nothing to the source
    /// context when the destination creation fails: the handle returns to
    /// `Active`, `migration_state` stays `None`, the receive buffer keeps its
    /// length, and no leaf is appended. The cell's `mutation_epoch` must not
    /// move across that failure, because `execute_governance_action` reads an
    /// advanced epoch as "an effect landed" and keeps the replay marker. Before
    /// the fix, the helper staged `migration_state` and two buffered events
    /// through `class_c_view()` before the fallible `create_context` await and
    /// undid them through a second `class_c_view()` on failure, so the epoch
    /// advanced by two with nothing landed.
    #[tokio::test]
    async fn rolled_back_migration_leaves_the_mutation_epoch_unchanged() {
        let (deps, appends) = build_deps().await;
        let (state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);
        let epoch_before = cell.mutation_epoch();
        let buffered_before = cell.receive_buffer.len();

        let result = scp_runtime_governance::testing_access::execute_propose_context_migration(
            &mut cell,
            &deps,
            &ctx_hex,
            &undeliverable_destination_params(),
            "fixture",
            60,
            false,
            scp_runtime_core::context::shared::governance::CommitMeta {
                pid: [0x77; 32],
                actor_did: CREATOR_DID,
                timestamp_secs: 1_700_000_000,
            },
            scp_runtime_core::context::shared::governance::MigrationBootstrap::reserve(
                &deps,
                &ctx_hex,
                &[0x77; 32],
            )
            .expect("reserve the migration's bootstrap"),
        )
        .await;

        assert!(
            matches!(
                &result,
                Err(ContextError::PermissionDenied(msg))
                    if msg.starts_with("failed to create destination context")
                        && msg.contains("protocol version incompatible")
            ),
            "the helper must reach and report the destination's version-check \
             failure, not an earlier pre-check; got {result:?}"
        );
        assert_eq!(
            cell.mutation_epoch(),
            epoch_before,
            "a rolled-back migration must hand out no view, so the epoch holds"
        );
        assert_eq!(cell.handle.state(), ContextState::Active);
        assert!(cell.migration_state.is_none());
        assert_eq!(cell.receive_buffer.len(), buffered_before);
        assert_eq!(
            appends.load(Ordering::SeqCst),
            0,
            "a rolled-back migration appends nothing"
        );
    }

    /// A migration whose destination id names a running context fails with
    /// `CreationFailed` before it leaves `Active` or writes anything for the
    /// destination, so the running context keeps its contact and its actor.
    #[tokio::test]
    async fn migration_onto_a_running_destination_is_refused_before_any_write() {
        let (supervisor, deps, appends, _recorded) = build_supervisor_and_deps().await;
        let (state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);
        let pid = [0x78; 32];
        let destination = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"SCP-MIGRATION-DEST:");
            hasher.update(ctx_hex.as_bytes());
            hasher.update(pid);
            hex::encode(hasher.finalize())
        };
        let mut destination_bytes = [0u8; 32];
        destination_bytes.copy_from_slice(&hex::decode(&destination).expect("hex id"));
        let running = PerContextState::new_for_test_encrypted(
            destination_bytes,
            1_700_000_000,
            DID("did:example:broadcast-actor".to_owned()),
        );
        let _running_handle = supervisor
            .spawn_actor_with_state_for_test(running, deps.clone_for_spawn(), None)
            .await
            .expect("spawn the destination's actor");
        let contacts = supervisor.relay_contact_store();
        contacts
            .store_last_relay_contact(&destination, 42)
            .await
            .expect("store a later contact");

        let result = scp_runtime_governance::testing_access::execute_propose_context_migration(
            &mut cell,
            &deps,
            &ctx_hex,
            &undeliverable_destination_params(),
            "fixture",
            60,
            false,
            scp_runtime_core::context::shared::governance::CommitMeta {
                pid,
                actor_did: CREATOR_DID,
                timestamp_secs: 1_700_000_000,
            },
            scp_runtime_core::context::shared::governance::MigrationBootstrap::reserve(
                &deps, &ctx_hex, &pid,
            )
            .expect("reserve the migration's bootstrap"),
        )
        .await;

        assert!(
            matches!(&result, Err(ContextError::CreationFailed(msg)) if msg.contains("is running")),
            "{result:?}"
        );
        assert_eq!(cell.handle.state(), ContextState::Active);
        assert!(cell.migration_state.is_none());
        assert!(
            supervisor.lookup_for_test(&destination).is_some(),
            "the destination still runs"
        );
        assert_eq!(
            contacts
                .load_last_relay_contact(&destination)
                .await
                .unwrap(),
            Some(42),
            "the destination's contact is kept"
        );
    }

    /// A migration's bootstrap reserved while another bootstrap holds
    /// `bootstrap_spawn_lock`, or while another operation's first state of
    /// the destination is unsettled, fails at once with a retryable
    /// `ActorBusy` and leaves neither the lock nor the claim held: the
    /// reservation runs in the source context's actor turn, and the lock's
    /// holders wait on actor mailboxes, so it must not wait for the lock.
    /// The migration itself takes the reservation as an argument, so it
    /// cannot run without the lock.
    #[tokio::test]
    async fn a_busy_migration_bootstrap_fails_at_once_and_holds_nothing() {
        use scp_runtime_core::context::shared::governance::MigrationBootstrap;

        let (supervisor, deps, _appends, _recorded) = build_supervisor_and_deps().await;
        let ctx_hex = "ab".repeat(32);
        let pid = [0x79; 32];
        let destination =
            scp_runtime_core::context::shared::governance::migration_destination_id(&ctx_hex, &pid);
        // Whether some operation holds the first-state claim of `destination`.
        let claimed = |deps: &ActorDeps| {
            let free = deps.supervisor.claim_first_state(&destination).is_ok();
            if free {
                deps.supervisor.release_first_state_for_test(&destination);
            }
            !free
        };
        let held = supervisor.lock_bootstrap_spawn_for_test().await;
        let busy = MigrationBootstrap::reserve(&deps, &ctx_hex, &pid).map(|_| ());
        assert!(
            matches!(&busy, Err(ContextError::ActorBusy(msg)) if msg.contains("retry")),
            "{busy:?}"
        );
        assert!(!claimed(&deps), "a busy lock claims no destination");
        drop(held);

        let reserved = MigrationBootstrap::reserve(&deps, &ctx_hex, &pid)
            .expect("the reservation succeeds once the lock is free");
        let second = MigrationBootstrap::reserve(&deps, &ctx_hex, &[0x7a; 32]).map(|_| ());
        assert!(
            matches!(&second, Err(ContextError::ActorBusy(msg)) if msg.contains("retry")),
            "a held reservation keeps the lock: {second:?}"
        );
        assert!(claimed(&deps), "a reservation claims its destination");
        drop(reserved);
        assert!(!claimed(&deps), "a dropped reservation releases its claim");

        deps.supervisor
            .claim_first_state(&destination)
            .expect("another operation claims the destination");
        let unsettled = MigrationBootstrap::reserve(&deps, &ctx_hex, &pid).map(|_| ());
        assert!(
            matches!(&unsettled, Err(ContextError::ActorBusy(msg)) if msg.contains("retry")),
            "{unsettled:?}"
        );
        assert!(
            supervisor.bootstrap_spawn_lock_is_free_for_test(),
            "a refused claim releases the lock it took"
        );
        deps.supervisor.release_first_state_for_test(&destination);
    }

    /// A single-admin migration proposal made while another bootstrap holds
    /// `bootstrap_spawn_lock` fails with a retryable `ActorBusy` before the
    /// proposal is recorded, so the same proposal made again once the lock is
    /// free reaches the migration instead of a duplicate-proposal refusal.
    #[tokio::test]
    async fn a_busy_migration_proposal_records_nothing_and_its_retry_runs() {
        use scp_protocol::context::governance::GovernanceAction;

        let (supervisor, deps, appends, _recorded) = build_supervisor_and_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let creator_vk = creator_key().verifying_key();
        let resolver: RoutedKeyResolver = Arc::new(move |did: &DID, kid: SigningKeyId| {
            (did.as_ref() == CREATOR_DID && kid == SigningKeyId::Active).then_some(creator_vk)
        });
        state.governance_mut().engine = routed(
            scp_protocol::context::governance::SingleAdminEngine::new(resolver.clone()),
            resolver,
        );
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);
        let creator = DID(CREATOR_DID.to_owned());
        let signer = scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key());
        let migrate = || GovernanceAction::ProposeContextMigration {
            new_context_params: Box::new(destination_params()),
            reason: "fixture".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        };

        let held = supervisor.lock_bootstrap_spawn_for_test().await;
        let busy = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            scp_runtime_governance::testing_access::propose_governance_action_inner(
                &mut cell,
                &deps,
                &ctx_hex,
                &creator,
                scp_protocol::context::governance::ProposalInput::try_from(migrate())
                    .expect("not a CreateChildContext"),
                &signer,
                false,
                None,
            ),
        )
        .await
        .expect("the propose turn must not wait for the bootstrap lock");
        assert!(
            matches!(&busy, Err(ContextError::ActorBusy(msg)) if msg.contains("retry")),
            "{busy:?}"
        );
        assert!(
            scp_runtime_governance::testing_access::list_proposals(&cell).is_empty(),
            "a busy migration proposal must record no proposal"
        );
        assert!(
            cell.governance().proposal_timestamps.is_empty(),
            "a busy migration proposal must spend no rate-limit slot"
        );
        assert_eq!(appends.load(Ordering::SeqCst), 0, "no event was appended");
        drop(held);

        let retried = scp_runtime_governance::testing_access::propose_governance_action_inner(
            &mut cell,
            &deps,
            &ctx_hex,
            &creator,
            scp_protocol::context::governance::ProposalInput::try_from(migrate())
                .expect("not a CreateChildContext"),
            &signer,
            false,
            None,
        )
        .await;
        assert!(
            matches!(
                &retried,
                Err(ContextError::PermissionDenied(msg))
                    if msg.starts_with("failed to create destination context")
            ),
            "the retry must reach the migration's destination create; got {retried:?}"
        );
    }

    /// The same failure through `execute_governance_action`: the epoch is
    /// unchanged across the dispatch, so the caller classifies the error as
    /// pre-effect, drops the replay marker, and a second execution of the same
    /// proposal id reaches the helper again and reports the same
    /// destination-creation failure, not an already-executed refusal.
    #[tokio::test]
    async fn rolled_back_migration_drops_marker_so_the_proposal_is_retryable() {
        use scp_protocol::context::governance::GovernanceAction;

        let (deps, appends) = build_deps().await;
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        let proposal_id = seed_approved_proposal(
            &mut state,
            &ctx_hex,
            GovernanceAction::ProposeContextMigration {
                new_context_params: Box::new(undeliverable_destination_params()),
                reason: "fixture".to_owned(),
                grace_period_secs: 60,
                auto_invite: false,
            },
        );
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);

        for attempt in 0..2 {
            let result = scp_runtime_governance::testing_access::execute_governance_action(
                &mut cell,
                &deps,
                &ctx_hex,
                &proposal_id,
                Some(&DID(CREATOR_DID.to_owned())),
                None,
                None,
            )
            .await;
            assert!(
                matches!(
                    &result,
                    Err(ContextError::PermissionDenied(msg))
                        if msg.starts_with("failed to create destination context")
                            && msg.contains("protocol version incompatible")
                ),
                "attempt {attempt}: the destination's version-check failure must surface, \
                 not an already-executed refusal; got {result:?}"
            );
            assert!(
                !cell
                    .governance()
                    .class_s
                    .executed_proposals
                    .contains_key(&proposal_id),
                "attempt {attempt}: a rolled-back migration must drop the replay marker"
            );
            assert_eq!(cell.handle.state(), ContextState::Active);
            assert!(cell.migration_state.is_none());
        }
        assert_eq!(
            appends.load(Ordering::SeqCst),
            0,
            "a rolled-back migration appends nothing on either attempt"
        );
    }

    /// The second member of the two-member TTL fixture below.
    const SECOND_MEMBER_DID: &str = SUBSCRIBER_DID;

    /// The second member's signing key, which the unanimity engine below
    /// resolves for `SECOND_MEMBER_DID`.
    fn second_member_key() -> SigningKey {
        SigningKey::from_bytes(&[0x22; 32])
    }

    /// The TTL the two-member fixture gives its context, and the extension
    /// the tests below propose.
    const FIXTURE_TTL_SECS: u64 = 3_600;
    const EXTENSION_SECS: u64 = 1_800;

    /// An active two-member context (the creator and `SECOND_MEMBER_DID`) with
    /// a TTL of `FIXTURE_TTL_SECS`, whose recorded deadline is the convergent
    /// create base `creation + ttl` that `StartTtlTimer` arms at creation.
    fn two_member_ttl_state() -> (PerContextState, String) {
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        state.handle = scp_runtime_core::context::ContextHandle::new(
            ctx_hex.clone(),
            scp_protocol::context::GenesisParams::encode(&scp_protocol::context::ContextParams {
                ttl: Some(std::time::Duration::from_secs(FIXTURE_TTL_SECS)),
                ..scp_protocol::context::ContextParams::for_test()
            })
            .expect("genesis c"),
        );
        state
            .handle
            .transition_to(&ContextState::Active)
            .expect("activate");
        state.ttl_mut().timer.deadline_unix_secs =
            Some(state.creation_timestamp_secs + FIXTURE_TTL_SECS);
        state.membership.add_member(
            DID(SECOND_MEMBER_DID.to_owned()),
            "member".to_owned(),
            vec![],
        );
        (state, ctx_hex)
    }

    /// A resolver for the creator's and the second member's `#active` keys.
    fn two_member_resolver() -> scp_protocol::context::governance::KeyResolver {
        let creator_vk = creator_key().verifying_key();
        let member_vk = second_member_key().verifying_key();
        Arc::new(
            move |did: &DID, kid: SigningKeyId| match (did.as_ref(), kid) {
                (CREATOR_DID, SigningKeyId::Active) => Some(creator_vk),
                (SECOND_MEMBER_DID, SigningKeyId::Active) => Some(member_vk),
                _ => None,
            },
        )
    }

    /// [`two_member_ttl_state`] governed by the `SingleAdmin` engine
    /// `create_governance_engine` builds, which routes an `ExtendTtl` to the
    /// every-member rule.
    fn two_member_governed_state() -> (PerContextState, String) {
        let (mut state, ctx_hex) = two_member_ttl_state();
        state.governance_mut().engine = scp_runtime_core::context::state::create_governance_engine(
            &state.handle.params().governance,
            two_member_resolver(),
        )
        .expect("single-admin engine");
        (state, ctx_hex)
    }

    /// An event-log store whose unit writes fail while `fail_writes` is set.
    struct FaultyLogStore {
        fail_writes: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl scp_runtime_core::context::providers::event_log::EventLogPersistence for FaultyLogStore {
        async fn persist_unit(
            &self,
            _context_id: &str,
            _base_seq: u64,
            _entries: &[scp_event_log::Event],
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err("injected unit write failure".into());
            }
            Ok(())
        }
        async fn replace(
            &self,
            _context_id: &str,
            _entries: &[scp_event_log::Event],
            _numbering: scp_event_log::LogNumbering,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn load_entries(
            &self,
            _context_id: &str,
        ) -> Result<
            Option<scp_runtime_core::context::providers::event_log::StoredEventLog>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(None)
        }
        async fn delete_entries(
            &self,
            _context_id: &str,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
    }

    /// The production `MerkleEventLogProvider`, whose reads fail while
    /// `fail_reads` is set and report no loaded log while `absent_reads` is
    /// set; appends reach the inner log in both cases.
    struct FaultyReadLog {
        inner: Arc<scp_runtime_core::context::providers::event_log::MerkleEventLogProvider>,
        fail_reads: Arc<std::sync::atomic::AtomicBool>,
        absent_reads: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl scp_runtime_core::context::builder::ContextEventLogProvider for FaultyReadLog {
        async fn init_event_log(
            &self,
            id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            self.inner.init_event_log(id).await
        }
        async fn append_event(
            &self,
            id: &[u8; 32],
            event: scp_event_log::EventType,
            actor: &str,
            payload: scp_event_log::EventPayload,
            timestamp_secs: u64,
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            self.inner
                .append_event(id, event, actor, payload, timestamp_secs)
                .await
        }
        async fn append_event_after_side_effect(
            &self,
            id: &[u8; 32],
            event: scp_event_log::EventType,
            actor: &str,
            payload: scp_event_log::EventPayload,
            timestamp_secs: u64,
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            self.inner
                .append_event_after_side_effect(id, event, actor, payload, timestamp_secs)
                .await
        }
        async fn destroy_event_log(
            &self,
            id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            self.inner.destroy_event_log(id).await
        }
        fn release_event_log(&self, id: &[u8; 32]) {
            self.inner.release_event_log(id);
        }
        fn event_log_entries(
            &self,
            id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, ContextError> {
            if self.fail_reads.load(Ordering::SeqCst) {
                return Err(ContextError::EventLogFailed(
                    "injected event log read failure".to_owned(),
                ));
            }
            if self.absent_reads.load(Ordering::SeqCst) {
                return Ok(None);
            }
            self.inner.event_log_entries(id)
        }

        fn event_log_numbering(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<scp_event_log::LogNumbering, ContextError> {
            // This log is never pruned, so no prune renumbered it.
            Ok(scp_event_log::LogNumbering::Original)
        }
    }

    /// Deps over a `MerkleEventLogProvider` initialised for one context, with
    /// read and write faults a test switches on, and the test clock the deps
    /// read.
    struct MerkleFixture {
        deps: ActorDeps,
        log: Arc<scp_runtime_core::context::providers::event_log::MerkleEventLogProvider>,
        ctx: [u8; 32],
        fail_reads: Arc<std::sync::atomic::AtomicBool>,
        absent_reads: Arc<std::sync::atomic::AtomicBool>,
        fail_writes: Arc<std::sync::atomic::AtomicBool>,
        clock: Arc<scp_clock::TestClock>,
    }

    impl MerkleFixture {
        /// The event types of the context's log, in order.
        fn event_types(&self) -> Vec<scp_event_log::EventType> {
            self.entries().iter().map(|e| e.event_type).collect()
        }

        fn entries(&self) -> Vec<scp_event_log::Event> {
            use scp_runtime_core::context::builder::ContextEventLogProvider as _;
            self.log
                .event_log_entries(&self.ctx)
                .expect("read the log")
                .expect("the log is loaded")
        }

        /// The decoded `TtlExtended` payloads in the log, in order.
        fn ttl_extended(&self) -> Vec<(scp_event_log::payload::TtlExtendedPayload, u64)> {
            self.entries()
                .iter()
                .filter(|e| e.event_type == scp_event_log::EventType::TtlExtended)
                .map(|e| {
                    (
                        scp_event_log::payload::decode_payload(&e.payload)
                            .expect("TtlExtended payload"),
                        e.timestamp,
                    )
                })
                .collect()
        }
    }

    async fn merkle_fixture(ctx_hex: &str) -> MerkleFixture {
        use scp_platform::in_memory::InMemoryStorage;
        use scp_runtime_core::context::builder::ContextEventLogProvider as _;
        use scp_runtime_core::context::supervisor::supervisor::Supervisor;

        let fail_reads = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let absent_reads = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_writes = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let log = Arc::new(
            scp_runtime_core::context::providers::event_log::MerkleEventLogProvider::with_persistence(
                Arc::new(FaultyLogStore {
                    fail_writes: Arc::clone(&fail_writes),
                }),
            ),
        );
        let ctx: [u8; 32] = hex::decode(ctx_hex)
            .expect("hex context id")
            .try_into()
            .expect("32-byte context id");
        log.init_event_log(&ctx).await.expect("init the log");
        let clock = Arc::new(scp_clock::TestClock::new(1_700_000_000));
        let supervisor = Supervisor::with_providers(
            Arc::new(
                scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                    "did:example:broadcast-actor".to_owned(),
                    Arc::new(scp_clock::SystemClock),
                ),
            ),
            Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider),
            Box::new(FaultyReadLog {
                inner: Arc::clone(&log),
                fail_reads: Arc::clone(&fail_reads),
                absent_reads: Arc::clone(&absent_reads),
            }),
            two_member_resolver(),
            Some(Box::new(TestPersistence::default())),
            None,
            None,
            Some(Arc::clone(&clock) as Arc<dyn scp_clock::Clock>),
            Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(InMemoryStorage::new()),
                ),
            ),
            crate::test_support::test_domain_handlers(),
        );
        scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
        let deps = supervisor
            .build_actor_deps_loaded(&DID("did:example:broadcast-actor".to_owned()))
            .await
            .expect("build_actor_deps");
        MerkleFixture {
            deps,
            log,
            ctx,
            fail_reads,
            absent_reads,
            fail_writes,
            clock,
        }
    }

    /// The creator proposes an `ExtendTtl` of `additional_secs` through the
    /// production propose path. Returns the proposal.
    async fn propose_extension(
        cell: &mut ClassSCell,
        deps: &ActorDeps,
        ctx_hex: &str,
        additional_secs: u64,
    ) -> scp_protocol::context::governance::GovernanceProposal {
        let (proposal, _events, executed) =
            scp_runtime_governance::testing_access::propose_governance_action_inner(
                cell,
                deps,
                ctx_hex,
                &DID(CREATOR_DID.to_owned()),
                scp_protocol::context::governance::ProposalInput::try_from(
                    scp_protocol::context::governance::GovernanceAction::ExtendTtl {
                        additional_secs,
                    },
                )
                .expect("not a CreateChildContext"),
                &scp_runtime_core::context::actor::CommandSigner::local_ed25519(creator_key()),
                false,
                None,
            )
            .await
            .expect("the creator proposes the extension");
        assert!(executed.is_none(), "one approval of two executes nothing");
        proposal
    }

    /// Sets a governance freeze, which holds every approved proposal back
    /// from execution (ADR-031 §7), or lifts it with `None`.
    fn set_freeze(cell: &mut ClassSCell, freeze: Option<([u8; 32], [u8; 32], u64)>) {
        *cell.class_c_view().governance_class_c_mut().freeze_mut() = freeze;
    }

    /// The creator proposes an `ExtendTtl` and, under a freeze, the second
    /// member completes its approval set: the proposal is `Approved`, has not
    /// executed, and holds both approvals. The freeze is lifted on return.
    async fn approved_unexecuted_extension(
        cell: &mut ClassSCell,
        fixture: &MerkleFixture,
        ctx_hex: &str,
    ) -> scp_protocol::context::governance::ProposalId {
        let id = propose_extension(cell, &fixture.deps, ctx_hex, EXTENSION_SECS)
            .await
            .proposal_id;
        set_freeze(cell, Some(([0xF1; 32], [0xF2; 32], u64::MAX)));
        assert_eq!(
            second_member_approves(cell, &fixture.deps, ctx_hex, &id)
                .await
                .ok(),
            Some(ProposalStatus::Approved)
        );
        set_freeze(cell, None);
        assert!(fixture.ttl_extended().is_empty(), "the freeze held it back");
        assert_eq!(approvers(cell, &id).len(), 2);
        id
    }

    /// The DIDs whose approvals `proposal_id` holds.
    fn approvers(
        cell: &ClassSCell,
        proposal_id: &scp_protocol::context::governance::ProposalId,
    ) -> Vec<String> {
        cell.governance()
            .engine
            .get_proposal(proposal_id)
            .map_or_default(|p| p.approvals.iter().map(|v| v.voter_did.0.clone()).collect())
    }

    /// A governance freeze holds back an extension its last vote approves
    /// (ADR-031 §7): the vote leaves it `Approved` with no leaf and the
    /// deadline unmoved, and once the freeze lifts a direct execute extends
    /// the deadline.
    #[tokio::test]
    async fn a_freeze_holds_back_an_extension_its_last_vote_approves() {
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let deadline_before = state.ttl().timer.deadline_unix_secs;
        let mut cell = ClassSCell::new_for_test(state);
        let id = approved_unexecuted_extension(&mut cell, &fixture, &ctx_hex).await;
        assert_eq!(cell.ttl().timer.deadline_unix_secs, deadline_before);

        scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &id,
            None,
            None,
            None,
        )
        .await
        .expect("the direct execute runs it");
        assert_eq!(fixture.ttl_extended().len(), 1);
        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            deadline_before.map(|d| d + EXTENSION_SECS)
        );
    }

    /// A governance freeze holds back an extension the tick approves: the
    /// second member leaves the roster while the creator's approval stands,
    /// and the tick that resolves the proposal `Approved` under a freeze
    /// executes nothing, so it stays `Approved` with no leaf until a direct
    /// execute after the freeze lifts.
    #[tokio::test]
    async fn a_freeze_holds_back_an_extension_the_tick_approves() {
        use scp_protocol::context::governance::GovernanceEngine as _;
        use scp_runtime_governance::testing_access::evaluate_governance_timeouts;
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let deadline_before = state.ttl().timer.deadline_unix_secs;
        let mut cell = ClassSCell::new_for_test(state);
        let id = propose_extension(&mut cell, &fixture.deps, &ctx_hex, EXTENSION_SECS)
            .await
            .proposal_id;
        // A first tick records both members.
        let _ = evaluate_governance_timeouts(&mut cell, &fixture.deps).await;
        let handle = cell.handle.clone();
        let second = DID(SECOND_MEMBER_DID.to_owned());
        scp_runtime_lifecycle::testing_access::leave_context(
            &mut cell,
            &fixture.deps,
            &handle,
            &second,
            &second,
        )
        .await
        .expect("the second member leaves");
        let now = fixture.deps.clock.now_secs();
        set_freeze(&mut cell, Some(([0xF1; 32], [0xF2; 32], now)));

        let _ = evaluate_governance_timeouts(&mut cell, &fixture.deps).await;
        assert_eq!(
            cell.governance()
                .engine
                .get_proposal(&id)
                .map(|p| p.status.clone()),
            Some(ProposalStatus::Approved),
            "the tick approved it"
        );
        assert!(fixture.ttl_extended().is_empty(), "the freeze held it back");
        assert_eq!(cell.ttl().timer.deadline_unix_secs, deadline_before);

        set_freeze(&mut cell, None);
        scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &id,
            None,
            None,
            None,
        )
        .await
        .expect("the direct execute runs it");
        assert_eq!(fixture.ttl_extended().len(), 1);
    }

    /// A member whose epoch is reset loses its approval of an `Approved`
    /// extension that has not executed (ADR-031 §5): the tick that drains
    /// the reset drops it, and the execute then refuses because one of the
    /// two members has not approved.
    #[tokio::test]
    async fn an_epoch_reset_drops_an_approval_from_an_approved_unexecuted_extension() {
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let deadline_before = state.ttl().timer.deadline_unix_secs;
        let mut cell = ClassSCell::new_for_test(state);
        let id = approved_unexecuted_extension(&mut cell, &fixture, &ctx_hex).await;

        // The queue `execute_reset_member` fills once the reset Commit lands.
        cell.class_c_view()
            .governance_class_c_mut()
            .pending_epoch_resets_mut()
            .push(DID(SECOND_MEMBER_DID.to_owned()));
        let _ = scp_runtime_governance::testing_access::evaluate_governance_timeouts(
            &mut cell,
            &fixture.deps,
        )
        .await;

        assert_eq!(approvers(&cell, &id), vec![CREATOR_DID.to_owned()]);
        let refused = scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &id,
            None,
            None,
            None,
        )
        .await;
        assert!(
            matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("1 of 2 members")),
            "{refused:?}"
        );
        assert!(fixture.ttl_extended().is_empty(), "nothing extended");
        assert_eq!(cell.ttl().timer.deadline_unix_secs, deadline_before);
    }

    /// A broadcast unsubscribe changes only the author's subscriber registry
    /// (spec 05 §5.14.3, §5.6.1): a member who also subscribed keeps the
    /// roster entry and the approval it gave an `Approved` extension that has
    /// not executed, because a subscription is not membership.
    #[tokio::test]
    async fn an_unsubscribe_leaves_a_members_roster_entry_and_approval() {
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let mut cell = ClassSCell::new_for_test(state);
        dispatch_subscribe(&mut cell, &fixture.deps, &ctx_hex, None)
            .await
            .expect("the second member subscribes");
        let id = approved_unexecuted_extension(&mut cell, &fixture, &ctx_hex).await;
        let approvers_before = approvers(&cell, &id);
        assert_eq!(approvers_before.len(), 2, "{approvers_before:?}");

        crate::helpers::unsubscribe_broadcast(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &DID(SECOND_MEMBER_DID.to_owned()),
            false,
        )
        .await
        .expect("unsubscribe");

        assert_eq!(approvers(&cell, &id), approvers_before);
        assert!(cell.membership.contains(SECOND_MEMBER_DID));
        assert!(
            !cell
                .broadcast_context
                .as_ref()
                .expect("broadcast context")
                .is_subscriber(SECOND_MEMBER_DID)
        );
    }

    /// The second member approves `proposal_id` through the production vote
    /// path, which executes the proposal once every member has approved.
    async fn second_member_approves(
        cell: &mut ClassSCell,
        deps: &ActorDeps,
        ctx_hex: &str,
        proposal_id: &scp_protocol::context::governance::ProposalId,
    ) -> Result<scp_protocol::context::governance::ProposalStatus, ContextError> {
        scp_runtime_governance::testing_access::approve_governance_proposal(
            cell,
            deps,
            ctx_hex,
            proposal_id,
            &DID(SECOND_MEMBER_DID.to_owned()),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(second_member_key()),
        )
        .await
    }

    /// The deadline the log holds once an earlier extension raised the create
    /// base by 100 seconds: `B + 100`.
    async fn seed_earlier_extension(fixture: &MerkleFixture, base: u64) {
        use scp_runtime_core::context::builder::{AppendMode, ContextEventLogProvider as _};
        let payload =
            scp_event_log::payload::encode_payload(&scp_event_log::payload::TtlExtendedPayload {
                old_deadline_unix: base,
                new_deadline_unix: base + 100,
                proposal_id: [0x5E; 32],
                consenting_members: vec![CREATOR_DID.to_owned(), SECOND_MEMBER_DID.to_owned()],
            })
            .expect("encode");
        fixture
            .log
            .append_context_event_with_payload(
                AppendMode::FailClosed,
                &fixture.ctx,
                scp_event_log::EventType::TtlExtended,
                CREATOR_DID,
                payload,
                1_699_999_000,
            )
            .await
            .expect("append the earlier extension");
    }

    /// Spec 05 §5.10.1: a two-member context extends its TTL once both members
    /// have approved. The creator proposes through the production propose path
    /// and the proposal waits; the second member's approval through the
    /// production vote path executes it. The deadline rises by
    /// `additional_secs` from the convergent create base, exactly one
    /// `TtlExtended` leaf lands, its `consenting_members` lists both
    /// identifiers sorted, and its timestamp is the proposal's `created_at`,
    /// not the executing member's clock (§7.3.1.1, ADR-049 §9).
    #[tokio::test]
    async fn two_member_extend_ttl_with_both_approvals_appends_one_ttl_extended_leaf() {
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let base = state
            .ttl()
            .timer
            .deadline_unix_secs
            .expect("the fixture arms the create base");
        let mut cell = ClassSCell::new_for_test(state);

        let proposal = propose_extension(&mut cell, &fixture.deps, &ctx_hex, EXTENSION_SECS).await;
        assert_eq!(proposal.status, ProposalStatus::Pending);
        fixture.clock.advance(7);
        let status =
            second_member_approves(&mut cell, &fixture.deps, &ctx_hex, &proposal.proposal_id)
                .await
                .expect("the second approval executes the extension");
        assert_eq!(status, ProposalStatus::Approved);

        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            Some(base + EXTENSION_SECS),
            "the deadline rises by additional_secs"
        );
        let leaves = fixture.ttl_extended();
        assert_eq!(leaves.len(), 1, "exactly one TtlExtended leaf lands");
        let (payload, timestamp) = &leaves[0];
        assert_eq!(payload.old_deadline_unix, base);
        assert_eq!(payload.new_deadline_unix, base + EXTENSION_SECS);
        assert_eq!(payload.proposal_id, proposal.proposal_id);
        assert_eq!(
            payload.consenting_members,
            vec![
                "did:example:broadcast-creator".to_owned(),
                "did:example:broadcast-subscriber".to_owned(),
            ],
            "consenting_members lists both members, sorted"
        );
        assert_eq!(proposal.created_at, 1_700_000_000);
        assert_eq!(
            *timestamp, 1_700_000_000,
            "the leaf carries the proposal's created_at, not the clock at execution (1_700_000_007)"
        );
    }

    /// Spec 05 §5.10.1 step 6: an extension short of a member's approval never
    /// executes and nothing records it. After the creator's proposal alone the
    /// proposal is `Pending`: nothing executed, the deadline is unchanged,
    /// nothing is credited, no leaf landed, and neither the replay marker nor
    /// `approved_proposals` holds it. The second member's approval then
    /// executes the same proposal id and lands one `TtlExtended` leaf.
    #[tokio::test]
    async fn extend_ttl_short_of_an_approval_changes_nothing() {
        let (state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let deadline_before = state.ttl().timer.deadline_unix_secs;
        let mut cell = ClassSCell::new_for_test(state);
        reset_leaf_counter(&mut cell);
        let types_before = fixture.event_types();

        let proposal = propose_extension(&mut cell, &fixture.deps, &ctx_hex, EXTENSION_SECS).await;

        assert_eq!(proposal.status, ProposalStatus::Pending);
        assert_eq!(cell.ttl().timer.deadline_unix_secs, deadline_before);
        assert_eq!(cell.checkpoint_events_since, 0, "nothing is credited");
        assert_eq!(fixture.event_types(), types_before, "no leaf lands");
        assert!(
            !cell
                .governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal.proposal_id),
            "no replay marker"
        );
        assert!(
            !cell
                .governance()
                .approved_proposals
                .contains_key(&proposal.proposal_id),
            "no approved_proposals entry"
        );

        second_member_approves(&mut cell, &fixture.deps, &ctx_hex, &proposal.proposal_id)
            .await
            .expect("the second approval executes the same proposal");

        assert_eq!(
            fixture.ttl_extended().len(),
            1,
            "one TtlExtended leaf lands"
        );
        assert_eq!(
            fixture.ttl_extended()[0].0.proposal_id,
            proposal.proposal_id
        );
        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            deadline_before.map(|d| d + EXTENSION_SECS),
            "the same proposal extends the deadline"
        );
    }

    /// A member whose log read fails, or reports no loaded log, extends
    /// nothing (spec 05 §5.10.1 step 5; spec 17 §17.3). The log holds an
    /// earlier extension to `B + 100`; with the read fault on, the approval
    /// that executes the `ExtendTtl` of 50 returns `EventLogFailed`, the
    /// deadline stays `B + 100`, no `TtlExtended` and no
    /// `GovernanceActionExecuted` leaf lands, the replay marker is dropped and
    /// the proposal stays `Approved`. With reads restored, an execute of the
    /// same id extends `B + 100` to `B + 150`. Appends still reach the log
    /// under both faults, so only the read refuses the extension.
    #[tokio::test]
    async fn an_unreadable_log_leaves_the_extension_retryable() {
        Box::pin(assert_unreadable_log_leaves_the_extension_retryable(
            false, "injected",
        ))
        .await;
    }

    /// The same, when the read reports that no log is loaded.
    #[tokio::test]
    async fn an_absent_log_read_leaves_the_extension_retryable() {
        Box::pin(assert_unreadable_log_leaves_the_extension_retryable(
            true,
            "not loaded",
        ))
        .await;
    }

    async fn assert_unreadable_log_leaves_the_extension_retryable(absent: bool, says: &str) {
        let (mut state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let base = state.ttl().timer.deadline_unix_secs.expect("base");
        seed_earlier_extension(&fixture, base).await;
        state.ttl_mut().timer.deadline_unix_secs = Some(base + 100);
        let mut cell = ClassSCell::new_for_test(state);
        reset_leaf_counter(&mut cell);

        let proposal = propose_extension(&mut cell, &fixture.deps, &ctx_hex, 50).await;
        let types_before = fixture.event_types();
        let fault = if absent {
            &fixture.absent_reads
        } else {
            &fixture.fail_reads
        };
        fault.store(true, Ordering::SeqCst);
        let refused =
            second_member_approves(&mut cell, &fixture.deps, &ctx_hex, &proposal.proposal_id).await;
        fault.store(false, Ordering::SeqCst);

        assert!(
            matches!(&refused, Err(ContextError::EventLogFailed(m)) if m.contains(says)),
            "the read failure is returned, got {refused:?}"
        );
        assert_eq!(cell.ttl().timer.deadline_unix_secs, Some(base + 100));
        assert_eq!(cell.checkpoint_events_since, 0);
        assert_eq!(
            fixture.event_types(),
            types_before,
            "neither a TtlExtended nor a GovernanceActionExecuted leaf lands"
        );
        assert!(
            !cell
                .governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal.proposal_id),
            "the replay marker is dropped"
        );
        assert_eq!(
            cell.governance()
                .engine
                .get_proposal(&proposal.proposal_id)
                .map(|p| p.status.clone()),
            Some(ProposalStatus::Approved),
            "the proposal stays approved"
        );

        scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &proposal.proposal_id,
            None,
            None,
            None,
        )
        .await
        .expect("the retry executes");
        assert_eq!(cell.ttl().timer.deadline_unix_secs, Some(base + 150));
        let leaves = fixture.ttl_extended();
        assert_eq!(leaves.len(), 2, "the earlier extension and the retry's");
        assert_eq!(leaves[1].0.old_deadline_unix, base + 100);
        assert_eq!(leaves[1].0.new_deadline_unix, base + 150);
    }

    /// A failed persist of the `TtlExtended` leaf extends nothing: the append
    /// is fail-closed, so the in-memory log takes no leaf, the timer does not
    /// move, nothing is credited and the replay marker is dropped. With writes
    /// restored, an execute of the same id lands one leaf `B + 100 → B + 150`.
    #[tokio::test]
    async fn a_failed_leaf_persist_leaves_the_extension_retryable() {
        let (mut state, ctx_hex) = two_member_governed_state();
        let fixture = merkle_fixture(&ctx_hex).await;
        let base = state.ttl().timer.deadline_unix_secs.expect("base");
        seed_earlier_extension(&fixture, base).await;
        state.ttl_mut().timer.deadline_unix_secs = Some(base + 100);
        let mut cell = ClassSCell::new_for_test(state);
        reset_leaf_counter(&mut cell);

        let proposal = propose_extension(&mut cell, &fixture.deps, &ctx_hex, 50).await;
        let types_before = fixture.event_types();
        fixture.fail_writes.store(true, Ordering::SeqCst);
        let refused =
            second_member_approves(&mut cell, &fixture.deps, &ctx_hex, &proposal.proposal_id).await;
        fixture.fail_writes.store(false, Ordering::SeqCst);

        assert!(
            matches!(&refused, Err(ContextError::EventLogFailed(_))),
            "the failed append is returned, got {refused:?}"
        );
        assert_eq!(fixture.event_types(), types_before, "no leaf lands");
        assert_eq!(cell.ttl().timer.deadline_unix_secs, Some(base + 100));
        assert_eq!(cell.checkpoint_events_since, 0, "nothing is credited");
        assert!(
            !cell
                .governance()
                .class_s
                .executed_proposals
                .contains_key(&proposal.proposal_id),
            "the replay marker is dropped"
        );

        scp_runtime_governance::testing_access::execute_governance_action(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            &proposal.proposal_id,
            None,
            None,
            None,
        )
        .await
        .expect("the retry executes");
        let leaves = fixture.ttl_extended();
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[1].0.old_deadline_unix, base + 100);
        assert_eq!(leaves[1].0.new_deadline_unix, base + 150);
        assert_eq!(cell.ttl().timer.deadline_unix_secs, Some(base + 150));
    }

    /// The every-member rule counts each member once and only members: in a
    /// two-member context, an `ExtendTtl` whose approvals are the creator's
    /// twice, or the creator's and a non-member's, stays `Pending` through the
    /// timeout tick, a direct execute is refused, no leaf lands and the
    /// deadline is unchanged.
    #[tokio::test]
    async fn repeated_or_non_member_approvals_never_complete_an_extension() {
        use scp_protocol::context::governance::{GovernanceAction, VoteType, signed_vote};
        let cases = [
            ("the creator twice", [CREATOR_DID, CREATOR_DID]),
            ("the creator and a non-member", [CREATOR_DID, LURKER_DID]),
        ];
        for (case, approvers) in cases {
            let (mut state, ctx_hex) = two_member_governed_state();
            let fixture = merkle_fixture(&ctx_hex).await;
            let deadline_before = state.ttl().timer.deadline_unix_secs;
            let proposal_id = [0x44; 32];
            state.governance_mut().engine.seed_every_member_proposal(
                scp_protocol::context::governance::GovernanceProposal::new(
                    scp_protocol::context::governance::GovernanceProposalConfig {
                        proposal_id,
                        context_id: ctx_hex.clone(),
                        proposer_did: DID(CREATOR_DID.to_owned()),
                        input: (GovernanceAction::ExtendTtl {
                            additional_secs: EXTENSION_SECS,
                        })
                        .try_into()
                        .expect("a plain action"),
                        status: ProposalStatus::Pending,
                        created_at: 1_700_000_000,
                        voting_deadline: 1_700_000_000 + SINGLE_ADMIN_VOTING_WINDOW_SECS,
                        approvals: approvers
                            .iter()
                            .map(|did| {
                                signed_vote(
                                    &VoteType::Approve,
                                    &DID((*did).to_owned()),
                                    1_700_000_000,
                                    [0; 64],
                                )
                            })
                            .collect(),
                        rejections: Vec::new(),
                        created_at_epoch: Some(0),
                    },
                ),
            );
            let mut cell = ClassSCell::new_for_test(state);
            let types_before = fixture.event_types();

            let _ = scp_runtime_governance::testing_access::evaluate_governance_timeouts(
                &mut cell,
                &fixture.deps,
            )
            .await;
            assert_eq!(
                cell.governance()
                    .engine
                    .get_proposal(&proposal_id)
                    .map(|p| p.status.clone()),
                Some(ProposalStatus::Pending),
                "{case}: the proposal stays pending"
            );
            let refused = scp_runtime_governance::testing_access::execute_governance_action(
                &mut cell,
                &fixture.deps,
                &ctx_hex,
                &proposal_id,
                None,
                None,
                None,
            )
            .await;
            assert!(
                matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("status: Pending")),
                "{case}: got {refused:?}"
            );
            assert_eq!(fixture.event_types(), types_before, "{case}: no leaf lands");
            assert_eq!(
                cell.ttl().timer.deadline_unix_secs,
                deadline_before,
                "{case}: the deadline is unchanged"
            );
        }
    }

    /// `execute_extend_ttl` must credit `checkpoint_events_since` only when
    /// the `TtlExtended` leaf landed. A broadcast fixture has
    /// `params.ttl == None`, so `extend_ttl_deadline_and_record` derives no
    /// convergent deadline, appends no leaf, and the helper must credit zero;
    /// before the fix the helper credited one unconditionally.
    #[tokio::test]
    async fn extend_ttl_credits_nothing_when_no_leaf_lands() {
        let (deps, appends) = build_deps().await;
        let (state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        assert_eq!(state.handle.params().ttl, None, "the fixture has no TTL");
        assert_eq!(state.ttl().timer.deadline_unix_secs, None);
        let mut cell = ClassSCell::new_for_test(state);
        appends.store(0, Ordering::SeqCst);
        reset_leaf_counter(&mut cell);

        scp_runtime_governance::testing_access::execute_extend_ttl(
            &mut cell,
            &deps,
            &ctx_hex,
            3_600,
            &[],
            commit_meta(0xc3),
        )
        .await
        .expect("a no-TTL context extends as a no-op");

        assert_eq!(appends.load(Ordering::SeqCst), 0, "no leaf landed");
        assert_eq!(
            cell.ttl().timer.deadline_unix_secs,
            None,
            "a context with no TTL arms no deadline"
        );
        assert_eq!(
            cell.checkpoint_events_since, 0,
            "no leaf landed, so nothing is credited: an unconditional credit would \
             mint the §9.9.3 checkpoint one position early"
        );
    }

    /// Four members in deliberately unsorted insertion order, so a list that
    /// copies a `HashSet`'s iteration order is sorted by accident with
    /// probability 1 in 24 per process.
    const UNSORTED_MEMBERS_4: [&str; 4] = [
        "did:example:member-zulu",
        "did:example:member-alpha",
        "did:example:member-mike",
        "did:example:member-echo",
    ];

    /// Add [`UNSORTED_MEMBERS_4`] to the cell's roster in the listed order and
    /// return the same four DIDs sorted, which is the order a convergent leaf
    /// field must carry.
    fn add_unsorted_members(cell: &mut ClassSCell) -> Vec<String> {
        for did in UNSORTED_MEMBERS_4 {
            cell.class_c_view().membership_class_c_mut().add_member(
                DID(did.to_owned()),
                "member".to_owned(),
                vec![],
            );
        }
        let mut sorted: Vec<String> = UNSORTED_MEMBERS_4.iter().map(|d| (*d).to_owned()).collect();
        sorted.sort_unstable();
        sorted
    }

    /// An approval whose signature `execute_extend_ttl` never reads: the
    /// helper tallies `voter_did` only, because the engine verified every
    /// vote when it approved the proposal.
    fn unverified_approval(did: &str) -> scp_protocol::context::governance::SignedVote {
        scp_protocol::context::governance::SignedVote {
            voter_did: DID(did.to_owned()),
            vote: scp_protocol::context::governance::VoteType::Approve,
            timestamp: 1_700_000_000,
            signature: vec![0; 64],
            rule: scp_protocol::context::governance::VoteRule::Ed25519,
        }
    }

    /// `consenting_members` in the `TtlExtended` leaf is a canonical leaf
    /// field, and it came from the approval `HashSet`'s iteration order before
    /// the fix. With unanimous approval on a context that has a TTL, the one
    /// `TtlExtended` leaf must list all five consenting members sorted.
    #[tokio::test]
    async fn unanimous_extend_ttl_leaf_lists_consenting_members_sorted() {
        let (mut state, ctx_hex) =
            build_broadcast_state_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
        // A TTL, so `extend_ttl_deadline_and_record` derives a convergent
        // deadline and appends the leaf.
        state.handle = scp_runtime_core::context::ContextHandle::new(
            ctx_hex.clone(),
            scp_protocol::context::GenesisParams::encode(&scp_protocol::context::ContextParams {
                ttl: Some(std::time::Duration::from_secs(3_600)),
                ..scp_protocol::context::ContextParams::for_test()
            })
            .expect("genesis c"),
        );
        state
            .handle
            .transition_to(&ContextState::Active)
            .expect("activate");
        let fixture = merkle_fixture(&ctx_hex).await;
        let mut cell = ClassSCell::new_for_test(state);
        let mut expected_sorted = add_unsorted_members(&mut cell);
        expected_sorted.push(CREATOR_DID.to_owned());
        expected_sorted.sort_unstable();
        // Approvals in the unsorted roster order, creator last.
        let approvals: Vec<scp_protocol::context::governance::SignedVote> = UNSORTED_MEMBERS_4
            .iter()
            .chain(std::iter::once(&CREATOR_DID))
            .map(|did| unverified_approval(did))
            .collect();
        let types_before = fixture.event_types();
        reset_leaf_counter(&mut cell);

        scp_runtime_governance::testing_access::execute_extend_ttl(
            &mut cell,
            &fixture.deps,
            &ctx_hex,
            3_600,
            &approvals,
            commit_meta(0xc5),
        )
        .await
        .expect("unanimous consent extends the TTL");

        let mut types = types_before;
        types.push(scp_event_log::EventType::TtlExtended);
        assert_eq!(
            fixture.event_types(),
            types,
            "exactly the TtlExtended leaf lands"
        );
        let payload = fixture.ttl_extended().remove(0).0;
        assert_eq!(payload.proposal_id, [0xc5; 32]);
        assert_eq!(
            payload.consenting_members, expected_sorted,
            "consenting_members must be sorted so every honest member appends the same bytes"
        );
        assert_eq!(
            cell.checkpoint_events_since, 1,
            "the landed leaf is credited once"
        );
    }

    // -- Publish in one actor turn (ADR-049 Decision 7a) -----------------------

    mod publish_in_turn {
        use super::*;
        use scp_crypto::{CustodyFailure, CustodyFailureKind, DynScpSigner, SigAlg, SignFuture};
        use scp_runtime_core::context::actor::commands::PublishBroadcastPayload;
        use scp_runtime_core::context::actor::signer::SIGN_TIMEOUT;

        /// A signer that answers every sign with a fixed outcome: a custody
        /// refusal of `refusal`, or never when `refusal` is `None`.
        struct ScriptedSigner {
            alg: SigAlg,
            refusal: Option<CustodyFailureKind>,
            calls: Arc<AtomicUsize>,
        }

        impl DynScpSigner for ScriptedSigner {
            fn algorithm(&self) -> SigAlg {
                self.alg
            }

            fn public_key(&self) -> Vec<u8> {
                vec![0; 32]
            }

            fn sign_boxed<'a>(&'a self, _digest: &'a [u8; 32]) -> SignFuture<'a> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.refusal {
                    Some(kind) => Box::pin(async move {
                        Err(scp_crypto::SignError::Custody(CustodyFailure {
                            kind,
                            detail: "refused".to_owned(),
                        }))
                    }),
                    None => Box::pin(std::future::pending()),
                }
            }
        }

        fn scripted(
            alg: SigAlg,
            refusal: Option<CustodyFailureKind>,
        ) -> (CommandSigner, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let signer = CommandSigner::new(Arc::new(ScriptedSigner {
                alg,
                refusal,
                calls: Arc::clone(&calls),
            }));
            (signer, calls)
        }

        /// Deps whose transport accepts every send, so a sealed publish
        /// completes.
        async fn publishing_deps() -> ActorDeps {
            let (mut deps, _appends) = build_deps().await;
            deps.transport = Arc::new(scp_runtime_core::context::builder::LocalTransportProvider);
            deps
        }

        fn next_sequence(cell: &ClassSCell, author: &str) -> u64 {
            cell.broadcast_context
                .as_ref()
                .expect("broadcast context")
                .publish_metadata(author)
                .expect("author metadata")
                .next_sequence
        }

        async fn publish(
            cell: &mut ClassSCell,
            deps: &ActorDeps,
            ctx_hex: &str,
            author: &str,
            signer: &CommandSigner,
        ) -> Result<scp_protocol::crypto::sender_keys::BroadcastEnvelope, ContextError> {
            let (tx, rx) = oneshot::channel();
            let cmd = BroadcastCommand::PublishBroadcast {
                payload: Box::new(PublishBroadcastPayload {
                    context_id: ctx_hex.to_owned(),
                    author_did: DID(author.to_owned()),
                    payload: b"hello".to_vec(),
                    signer: signer.clone(),
                }),
                reply: tx,
            };
            let _outcome = dispatch(cell, deps, cmd).await;
            rx.await.expect("reply delivered")
        }

        #[tokio::test]
        async fn publish_signs_in_turn_and_envelope_verifies() {
            let deps = publishing_deps().await;
            let (mut cell, ctx_hex) =
                build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
            let signer = CommandSigner::local_ed25519(creator_key());
            let before = next_sequence(&cell, CREATOR_DID);

            let envelope = publish(&mut cell, &deps, &ctx_hex, CREATOR_DID, &signer)
                .await
                .expect("publish succeeds");

            assert_eq!(
                envelope.sequence, before,
                "the envelope carries the reserved sequence"
            );
            assert_eq!(next_sequence(&cell, CREATOR_DID), before + 1);
            crate::helpers::check_envelope_signed_by(&envelope, &creator_key().verifying_key())
                .expect("the envelope verifies under the creator's key");
        }

        #[tokio::test]
        async fn publish_custody_refusal_rolls_back_sequence() {
            let deps = publishing_deps().await;
            let (mut cell, ctx_hex) =
                build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
            let (signer, calls) = scripted(SigAlg::Ed25519, Some(CustodyFailureKind::KeyNotFound));
            let before = next_sequence(&cell, CREATOR_DID);

            let err = publish(&mut cell, &deps, &ctx_hex, CREATOR_DID, &signer)
                .await
                .expect_err("a refused sign fails the publish");

            assert!(
                matches!(
                    err,
                    ContextError::Custody(CustodyFailure {
                        kind: CustodyFailureKind::KeyNotFound,
                        ..
                    })
                ),
                "custody's own kind reaches the caller, got {err:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                next_sequence(&cell, CREATOR_DID),
                before,
                "the reserved sequence is rolled back"
            );

            // The rolled-back sequence is reused by the next publish.
            let envelope = publish(
                &mut cell,
                &deps,
                &ctx_hex,
                CREATOR_DID,
                &CommandSigner::local_ed25519(creator_key()),
            )
            .await
            .expect("publish after the refusal succeeds");
            assert_eq!(envelope.sequence, before, "no sequence gap after a refusal");
        }

        #[tokio::test(start_paused = true)]
        async fn publish_sign_timeout_rolls_back_sequence() {
            let deps = publishing_deps().await;
            let (mut cell, ctx_hex) =
                build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
            let (signer, calls) = scripted(SigAlg::Ed25519, None);
            let before = next_sequence(&cell, CREATOR_DID);

            let started = tokio::time::Instant::now();
            let err = publish(&mut cell, &deps, &ctx_hex, CREATOR_DID, &signer)
                .await
                .expect_err("a stalled sign fails the publish");

            assert!(
                matches!(
                    err,
                    ContextError::Custody(CustodyFailure {
                        kind: CustodyFailureKind::TimedOut,
                        ..
                    })
                ),
                "a stalled custody fails with SCP-CRYPTO-4062, got {err:?}"
            );
            assert!(started.elapsed() >= SIGN_TIMEOUT);
            assert!(started.elapsed() < SIGNING_HANDLER_TIMEOUT);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                next_sequence(&cell, CREATOR_DID),
                before,
                "the reserved sequence is rolled back"
            );
        }

        #[tokio::test]
        async fn publish_by_non_author_fails_without_signing() {
            let deps = publishing_deps().await;
            let (mut cell, ctx_hex) =
                build_broadcast_cell_with_authors(BroadcastAdmission::Open, &[CREATOR_DID]);
            let (signer, calls) = scripted(SigAlg::Ed25519, None);

            let err = publish(&mut cell, &deps, &ctx_hex, SUBSCRIBER_DID, &signer)
                .await
                .expect_err("a non-author cannot publish");

            assert!(
                !matches!(err, ContextError::Custody(_)),
                "the author check runs before the sign, got {err:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0, "custody is never asked");
        }
    }
}
