//! Messaging helpers — actor-shape signatures
//! (ADR-049 Phase 2A.7, `messaging` domain migration).
//!
//! # Purpose
//!
//! This module hosts messaging-domain helpers that operate on actor-owned
//! [`PerContextState`](scp_runtime_core::context::actor::state::PerContextState) and
//! capability-reduced [`ActorDeps`].
//! The pre-migration `&Supervisor` lock-and-call bodies have been removed
//! (Phase 2A finalization); this module is the sole home for these helpers.
//!
//! # Pipeline shape
//!
//! Actor-owned state collapses the legacy send path's three-phase
//! lock dance (under-lock → off-lock → relock) into a single linear
//! flow: the actor's mailbox already serializes per-context commands,
//! so encryption and transport fan-out happen with `state` still
//! borrowed. No relock / generation-token confused-deputy dance is
//! needed because each actor is its own generation.
//!
//! # Helpers
//!
//! 1. [`build_inner_wire`](scp_runtime_core::context::shared::messaging::build_inner_wire) (pure: access-key wrap + inner-envelope
//!    sign+pad) feeding [`ActorDeps::build_encrypted_envelope`] — the
//!    ADR-049 PR-7 actor seal (sender-key + MLS + outer-envelope)
//!    against an actor-owned `ContextCryptoState`.
//! 2. [`enforce_send_economy`] — unified economy enforcement against
//!    actor-owned governance state.
//! 3. [`build_broadcast_envelope`] — broadcast-mode publish (pure).
//! 4. [`verify_and_unwrap`] — pure: inner-signature verify, padding
//!    strip, content integrity, access-key unwrap (or Recovery gate).
//! 5. [`deliver_plaintext_or_announcement`] — buffered/drained
//!    delivery (announcement vs regular).
//! 6. [`run_buffered_post_delivery`] — post-delivery governance
//!    (velocity, event-log, consequence eval, checkpoint) for
//!    buffered messages.
//! 7. [`send_message`] — top-level send path (actor-shape).
//! 8. [`deliver_incoming`] — top-level receive path (actor-shape).
//! 9. [`encrypt_and_send`] — Phase 2 encrypt + transport fan-out.
//! 10. [`authorize_send_payment_prepare`] — Phase 1.5 escrow auth.
//! 11. [`capture_send_payment`] — Phase 3 escrow capture.
//! 12. [`finalize_send`] — event-log append + consequence eval +
//!     checkpoint + persistence.
//! 13. [`decrypt_and_dispatch`] — open + management-message handling.
//! 14. [`validate_and_drain_timeouts`] — timestamp + sequence
//!     validate + reorder-buffer timeout drain.
//! 15. [`buffer_ahead_message`] — buffer out-of-order, force-deliver
//!     on overflow.
//! 16. [`deliver_message_and_drain_buffered`] — in-order delivery +
//!     drain consecutive buffered.
//! 17. [`send_pseudonym_announcement`] — announcement, v1 or v2.
//! 18. [`rotate_pseudonym`] — fail-closed pseudonym rotation, then announce.

use scp_runtime_core::context::actor::commands::DeliverOutcome;
use scp_runtime_core::context::shared::messaging::{
    Dispatched, EncryptedEnvelopeRequest, commit_send_nonce_token_on_abort,
};
use scp_runtime_core::context::snapshot::persist_state_best_effort;

use sha2::Digest;
use subtle::ConstantTimeEq;

use scp_clock::Clock;
use scp_did::{DID, SigningKeyId};
use scp_protocol::context::ContextError;
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::context::membership::ContextEvent;
use scp_protocol::context::pseudonym::{
    self, PSEUDONYM_ANNOUNCEMENT_TAG, PseudonymAnnouncement, PseudonymAnnouncementDecision,
    classify_pseudonym_announcement, is_pseudonym_announcement_payload,
};
use scp_protocol::context::roles::Capability;
use scp_protocol::crypto::access_keys::{AccessKey, WrappedContent};
use scp_protocol::crypto::sender_keys::broadcast::BroadcastEnvelope;
use scp_protocol::crypto::ucan::UcanToken;
use scp_protocol::envelope::inner::{InnerEnvelope, MessageType};
use scp_protocol::envelope::validation::SequenceCheck;
use scp_protocol::provenance::attach::SourceContextInfo;
use scp_protocol::trust::consequence::{ConsequenceRule, evaluate_consequence_rules};

use scp_runtime_core::context::actor::class_s::{
    BroadcastContextClassCMut, ClassCMut, ClassSCell, ClassSCommitToken,
};
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::state::{self, CHECKPOINT_PAYLOAD_TAG, CheckpointMessage};
use scp_runtime_core::context::supervisor::MessageSigner;

/// Alias for the broadcast channel used to fan out [`ContextEvent`]s to
/// external subscribers (webhook dispatcher, SDK event streams).
pub type ContextEventSender = tokio::sync::broadcast::Sender<(String, ContextEvent)>;

// ---------------------------------------------------------------------------
// 1. build_inner_wire (shared inner-envelope construction)
// ---------------------------------------------------------------------------
//
// ADR-049 PR-7 (SCP-CRYPTOMOVE-001, C8): the `#[cfg(test)]` provider seal twin
// `build_encrypted_envelope` is DELETED — its last callers (the send-path unit /
// pipeline / agent-binding fixtures) now drive the production actor seal
// `build_encrypted_envelope_actor` (through its `testing` twin) directly against
// an actor-owned `ContextCryptoState`. The shared inner-envelope construction below
// (`build_inner_wire`) is retained; the actor path bottoms out in it, so the
// sealed wire stays byte-identical across the flip.

// ---------------------------------------------------------------------------
// 2. enforce_send_economy
// ---------------------------------------------------------------------------

/// Enforces economic policy for message sends (#1537, #1593).
///
/// Actor-shape variant: takes the [`ClassSCell`]
/// and routes the spending-nonce consume through
/// [`begin_class_s_conditional`](ClassSCell::begin_class_s_conditional)
/// so the consume is DEFERRED-persisted (ADR-049 §9, keep-direction). The
/// returned [`ClassSCommitToken`]
/// is `Some` ONLY on the PAID branch (a non-zero cost was charged AND a spending
/// UCAN was presented — i.e. `enforce_economy` actually burned a nonce); the
/// free / best-effort branch returns `None` so the caller's existing best-effort
/// persist is kept. `send_message` threads the token down to `finalize_send`,
/// which discharges it (or each early-abort path commits it before its
/// Class-C reversal).
pub fn enforce_send_economy(
    cell: &mut ClassSCell,
    sender_did: &DID,
    now: u64,
    spending_ucan: Option<&UcanToken>,
    context_id: &str,
    deps: &scp_runtime_core::context::actor::deps::ActorDeps,
) -> Result<
    (
        Option<scp_protocol::economy::types::Amount>,
        Option<ClassSCommitToken>,
    ),
    ContextError,
> {
    cell.begin_class_s_conditional(context_id, |mut view| {
        let state = view.rest_mut();
        let pricing_default =
            scp_protocol::economy::antispam::ContextMessagePricingConfig::spec_default();
        let member_count = state.membership.count();
        let governance = state.governance_mut();
        let pricing = governance
            .message_pricing
            .as_ref()
            .unwrap_or(&pricing_default);
        let cost = deps.domains.economy.enforce_economy(
            scp_runtime_core::context::shared::economy::EnforceEconomyRequest {
                economic_policy: governance.economic_policy.as_ref(),
                budget_tracker: &mut governance.budget_tracker,
                velocity_tracker: &governance.velocity_tracker,
                member_count,
                action_type: scp_protocol::economy::types::PaidActionType::MessageSend,
                actor_did: sender_did,
                now,
                spending_ucan,
                action_label: "messages:write",
                context_id,
                clock: &*deps.clock,
                pricing,
                nonce_tracker: &mut governance.class_s.spending_nonce_tracker,
                revoked_spending_ucan_cids: &governance.revoked_spending_ucan_cids,
                key_resolver: &deps.key_resolver,
            },
        )?;
        // A spending-UCAN nonce is burned (Class-S consume) iff `enforce_economy`
        // charged a non-zero cost AND a spending UCAN was presented — the same
        // gating the deferred fail-closed persist uses. The free / zero-cost
        // branch burns no nonce, so it issues no token.
        let did_consume_nonce = cost.is_some() && spending_ucan.is_some();
        Ok((cost, did_consume_nonce))
    })
}

// ---------------------------------------------------------------------------
// 3. build_broadcast_envelope
// ---------------------------------------------------------------------------

/// Builds a broadcast envelope for the send path.
///
/// The §5.14 signing payload is signed through `signer` within the custody
/// budget (ADR-049 Decision 7a) before `publish` mutates any state, so a
/// refused or timed-out sign leaves the broadcast state untouched.
///
/// # Errors
///
/// - [`ContextError::Custody`] when custody refuses the sign or does not
///   answer within the budget (`TimedOut`, `SCP-CRYPTO-4062`).
/// - [`ContextError::CryptoFailed`] when the signing payload cannot be built.
/// - Any error `publish_metadata` or `publish` returns.
pub async fn build_broadcast_envelope(
    clock: &dyn Clock,
    bc: &mut BroadcastContextClassCMut<'_>,
    sender_did: &DID,
    payload: &[u8],
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
) -> Result<BroadcastEnvelope, ContextError> {
    let timestamp = clock.now_millis();
    let meta = bc.publish_metadata(sender_did)?;
    let nonce = scp_protocol::crypto::sender_keys::generate_broadcast_nonce();
    let encrypted_content = bc.encrypt_publish(sender_did, payload, &nonce, meta.next_sequence)?;
    let signing_payload = scp_protocol::crypto::sender_keys::build_broadcast_signing_payload(
        &scp_protocol::crypto::sender_keys::SigningPayloadFields {
            version: scp_protocol::envelope::SCP_PROTOCOL_VERSION,
            context_id: meta.context_id,
            author_did: meta.author_did,
            sequence: meta.next_sequence,
            key_epoch: meta.key_epoch,
            timestamp,
            nonce: &nonce,
            encrypted_content: &encrypted_content,
            provenance: None,
        },
    )
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature =
        ed25519_dalek::Signature::from_bytes(&signer.sign_bounded_ed25519(&signing_payload).await?);
    bc.publish(
        sender_did,
        encrypted_content,
        timestamp,
        signature,
        &nonce,
        None,
    )
}

// ---------------------------------------------------------------------------
// Receive route
// ---------------------------------------------------------------------------

/// How [`verify_and_unwrap`] verified and unwrapped an inner envelope.
///
/// [`verify_and_unwrap`] derives it from the envelope's own [`MessageType`]
/// and returns it with the plaintext; no caller supplies one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveRoute {
    /// `Content`, `Signaling`, `KeyDistribution`, `ConsistencyCheckpoint` or
    /// `Heartbeat`: the plaintext is access-key unwrapped. `deliver_incoming`
    /// then hands a checkpoint (§9.9.3) or a heartbeat (§9.9.2) to its own
    /// handler and everything else to the anti-replay and reorder machinery.
    Application,
    /// `Recovery`: the plaintext has no access-key layer, and the sender
    /// holds `ContextClose`.
    Recovery,
}

/// Chooses how `message_type` is verified and unwrapped, and refuses the
/// types no receive path takes. The match names every [`MessageType`], so a
/// new type fails to compile here until it has a route.
///
/// # Errors
///
/// [`ContextError::GovernanceFailed`] for `GovernanceProposal` (0x06) and
/// `GovernanceVote` (0x07): `05-contexts.md` §5.9.1 "Receive path" hands
/// them to the governance engine, which no receive path reaches yet, so the
/// receiver refuses them before verifying or delivering anything.
fn receive_route(message_type: MessageType) -> Result<ReceiveRoute, ContextError> {
    match message_type {
        MessageType::Content
        | MessageType::Signaling
        | MessageType::KeyDistribution
        | MessageType::ConsistencyCheckpoint
        | MessageType::Heartbeat => Ok(ReceiveRoute::Application),
        MessageType::Recovery => Ok(ReceiveRoute::Recovery),
        // Stub — see SCP-332
        MessageType::GovernanceProposal | MessageType::GovernanceVote => {
            Err(ContextError::GovernanceFailed(format!(
                "no governance intake receives message type {:#04x}",
                message_type.as_discriminator_byte()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// 4. verify_and_unwrap
// ---------------------------------------------------------------------------

/// Routes the inner envelope by its own message type, binds the inner
/// sender to the MLS sender, verifies the inner signature, and unwraps the
/// access-key content layer. Pure helper.
///
/// `mls_sender_did` is the DID in the MLS sender's leaf credential, the only
/// sender identity the receive path authenticates. `sender_is_admin` answers
/// whether that sender holds `ContextClose`; it is called only for a
/// `Recovery` envelope. Returns the route with the plaintext.
///
/// # Errors
///
/// - [`ContextError::GovernanceFailed`] for a `GovernanceProposal` or
///   `GovernanceVote` envelope, before anything else is checked.
/// - [`ContextError::SenderMismatch`] when `inner.sender_did` differs from
///   `mls_sender_did`, before any key is resolved (§9.8.1).
/// - [`ContextError::CryptoFailed`] when the key does not resolve, the
///   signature or the payload hash does not verify, or the content does not
///   unwrap.
/// - [`ContextError::PermissionDenied`] for a Recovery message from a
///   non-admin.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_unwrap(
    key_resolver: &KeyResolver,
    inner: &InnerEnvelope,
    mls_sender_did: &str,
    context_id: &str,
    local_member_did: &str,
    access_key: &AccessKey,
    sender_is_admin: impl FnOnce() -> bool,
) -> Result<(ReceiveRoute, Vec<u8>), ContextError> {
    let route = receive_route(inner.message_type)?;
    // §9.8.1: the MLS leaf credential authenticates the sender. An inner
    // envelope that names anyone else is rejected before any key lookup, so a
    // member holding another member's sender key cannot replay that member's
    // signed envelope from its own leaf.
    if inner.sender_did != mls_sender_did {
        return Err(ContextError::SenderMismatch {
            mls_sender: mls_sender_did.to_owned(),
        });
    }
    // Resolve the key the inner envelope declares for its own sender
    // (`09-security-model.md` §9.7.4.2). The resolver returns `None` when that
    // role is absent from the sender's key state.
    let sender_did = inner.sender_did.as_str();
    let signing_key_id = inner.signing_key_id;
    let public_key = (key_resolver)(&DID(sender_did.to_owned()), signing_key_id).ok_or_else(|| {
        ContextError::CryptoFailed(format!(
            "cannot resolve public key for sender {sender_did} verification method {signing_key_id}"
        ))
    })?;
    let valid = scp_protocol::envelope::inner::verify_inner_signature(inner, public_key.as_bytes())
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    if !valid {
        return Err(ContextError::CryptoFailed(
            "inner envelope signature verification failed".into(),
        ));
    }

    let stripped = scp_protocol::envelope::padding::strip_padding(&inner.payload)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;

    let computed_hash: [u8; 32] = sha2::Sha256::digest(&stripped).into();
    if !bool::from(computed_hash[..].ct_eq(&inner.payload_hash[..])) {
        return Err(ContextError::CryptoFailed(
            "content integrity check failed".into(),
        ));
    }

    if route == ReceiveRoute::Recovery {
        if !sender_is_admin() {
            return Err(ContextError::PermissionDenied(
                "only admins can send Recovery-type messages".into(),
            ));
        }
        return Ok((route, stripped));
    }

    let wrapped: WrappedContent = rmp_serde::from_slice(&stripped)
        .map_err(|e| ContextError::CryptoFailed(format!("wrapped content: {e}")))?;

    scp_protocol::crypto::access_keys::wrapping::unwrap_content(
        &wrapped,
        local_member_did,
        access_key,
        context_id,
        sender_did,
        0,
        0,
    )
    .map(|plaintext| (route, plaintext))
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))
}

// ---------------------------------------------------------------------------
// 5. deliver_plaintext_or_announcement
// ---------------------------------------------------------------------------

/// Delivers a single plaintext to the receive buffer, checking if it is a
/// pseudonym announcement first.
///
/// The return is an optional [`scp_event_log::EventType`] — the event to
/// durably append for the delivered message — but ALL received traffic is
/// buffer-only, so this currently always returns `None`: ordinary application
/// messages, pseudonym announcements (a §9.10.4 routing-bootstrap signal handled
/// via the in-memory peer registry + `ContextEvent::PseudonymAnnounced` buffer
/// emit), and silently-dropped rejections alike. A receiver-minted Merkle leaf
/// is not sender-authenticated and would diverge honest receivers' roots
/// (§9.9.3). The `Some` channel is retained so a future sender-authenticated
/// received event can opt into a durable append without re-plumbing the
/// buffered-drain call sites.
pub fn deliver_plaintext_or_announcement(
    view: &mut ClassCMut,
    sender_did: &str,
    plaintext: &[u8],
    context_id: &str,
    event_tx: Option<&ContextEventSender>,
) -> Option<scp_event_log::EventType> {
    // §9.10.4: run the shared announcement-ingest validator. The buffered path
    // maps a rejection to `None` (silent drop) — the message has already been
    // buffered/reordered, so there is no caller to return a typed error to.
    match ingest_pseudonym_announcement(view, sender_did, plaintext, context_id, event_tx) {
        AnnouncementOutcome::Recorded => {
            tracing::debug!(
                context_id,
                sender_did,
                "processed buffered pseudonym announcement"
            );
            // A received pseudonym announcement is a §9.10.4 routing-bootstrap
            // signal, NOT a durable Merkle event. `ingest_pseudonym_announcement`
            // already inserted the peer's routing ID into the in-memory registry
            // and — when the value was new or changed (emit-on-change) — emitted
            // `ContextEvent::PseudonymAnnounced` to the receive buffer (the
            // announcement's entire function). Returning `None`
            // suppresses any durable append, exactly as for received application
            // messages (`NotAnnouncement` below): a per-receiver, per-arrival-order
            // append cannot converge across honest members (late joiners miss
            // earlier announcements; honest members never append on receive),
            // which would false-positive §9.9.3 equivocation detection.
            None
        }
        AnnouncementOutcome::Rejected(_reason) => None,
        AnnouncementOutcome::NotAnnouncement => {
            // Received application messages are pushed to the in-memory
            // receive buffer for SDK observation, but NOT appended to the
            // durable Merkle event log: a receiver-minted MessageReceived leaf
            // is not authenticated by the sender, so logging it would let two
            // honest receivers compute divergent Merkle roots for the same
            // context and trip §9.9.3 equivocation detection. Returning `None`
            // suppresses the append while preserving the buffer push.
            let event = ContextEvent::MessageReceived {
                sender_did: DID(sender_did.to_owned()),
                payload: plaintext.to_vec(),
            };
            view.emit_event(event, context_id, event_tx);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// §9.10.4 announcement / routing helpers
// ---------------------------------------------------------------------------

/// Outcome of running the shared §9.10.4 pseudonym-announcement ingest
/// validator over a single inbound plaintext.
///
/// Each call site maps this to its OWN return convention: the buffered path
/// drops a `Rejected` to `None`, the direct path maps it to
/// `Err(PermissionDenied)`. `NotAnnouncement` means the plaintext is ordinary
/// application data (not a tagged announcement) and should be delivered as a
/// normal message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncementOutcome {
    /// The plaintext was a well-formed announcement that passed every check,
    /// and the caller consumes it. An accepted announcement replaces the
    /// announcer's record; a `PseudonymAnnounced` event is emitted only when the
    /// recorded routing ID was NEW or CHANGED (emit-on-change). A v2
    /// re-announcement of the recorded epoch and routing ID (the classifier's
    /// `Unchanged`, spec 09 §9.10.4.1) leaves the registry as it is and emits
    /// nothing.
    Recorded,
    /// The plaintext is not a tagged `PseudonymAnnouncement` — deliver it as a
    /// normal application message.
    NotAnnouncement,
    /// The plaintext was a tagged announcement that FAILED a security check.
    /// The metric/warn have already fired inside the validator; the carried
    /// reason is a stable `&'static str` for the caller's error/diagnostic.
    Rejected(&'static str),
}

/// Shared §9.10.4 pseudonym-announcement ingest validator — the single
/// security boundary for both ingest sites (`deliver_plaintext_or_announcement`
/// for buffered/reordered messages, `deliver_message_and_drain_buffered` for
/// in-order messages).
///
/// Runs the four-step validation core ONCE so the two sites cannot drift:
/// 1. tag-decode (`NotAnnouncement` if the plaintext is not a tagged
///    announcement),
/// 2. `member_did == sender_did` (forged-announcement guard),
/// 3. reserved-value rejection (`is_reserved_pseudonym`),
/// 4. broadcast-context reject + collision with another DID's record or with
///    this member's own routing ID,
/// 5. the §9.10.4.1 epoch ordering against the announcer's record, then
///    registry insert + event emit.
///
/// On any rejection the rejection metric is recorded and a warning is logged
/// HERE, so neither call site has to. The validator STOPS at "record + emit":
/// the direct site's follow-up (sequence-tracker advance, reorder-buffer drain,
/// velocity, event-log append, consequence evaluation) stays at that call site
/// and is NOT part of this shared core.
fn ingest_pseudonym_announcement(
    view: &mut ClassCMut,
    sender_did: &str,
    plaintext: &[u8],
    context_id: &str,
    event_tx: Option<&ContextEventSender>,
) -> AnnouncementOutcome {
    // Run the shared, wasm-safe §9.10.4 decision core over the immutable peer
    // registry (`None` for a broadcast context). The classifier owns the
    // four-step validation; the native side effects — the rejection metric, the
    // per-branch `tracing` warn, the registry insert, and the `PseudonymAnnounced`
    // buffer emit — stay HERE and are byte-and-trace-identical to the previous
    // inline implementation.
    // S1 own-pseudonym guard (centralized in the shared classifier — ADR-057): pass
    // this member's OWN pseudonym so a forged `attacker_did → our_pseudonym`
    // announcement is rejected as a collision. `local_pseudonym()` and
    // `peer_registry()` both read the routing state; capture the local pseudonym
    // first so the two borrows do not overlap.
    //
    // §9.10.4.1 "Receipt ordering" also names every routing ID on this member's
    // query-only list, which its reconnect catch-up still reads. An entry whose
    // expiry passed stays until the next rotation prunes it, and is compared
    // too: no live blob can sit on it, so rejecting it costs nothing.
    let query_only: Vec<[u8; 32]> = view
        .class_s()
        .pseudonym_rotation
        .query_only
        .iter()
        .map(|entry| entry.routing_id)
        .collect();
    let own_routing_ids: Vec<[u8; 32]> = view
        .routing_mut()
        .local_pseudonym()
        .into_iter()
        .chain(query_only)
        .collect();
    match classify_pseudonym_announcement(
        plaintext,
        sender_did,
        context_id,
        view.routing_mut().peer_registry(),
        &own_routing_ids,
    ) {
        PseudonymAnnouncementDecision::NotAnnouncement => AnnouncementOutcome::NotAnnouncement,
        PseudonymAnnouncementDecision::Unchanged => AnnouncementOutcome::Recorded,
        PseudonymAnnouncementDecision::Rejected {
            reason,
            claimed_did,
        } => {
            scp_runtime_types::metrics::record_pseudonym_announcement_rejected();
            // Reproduce the exact warn that fired before for each rejection
            // branch. The sender-mismatch branch is the ONLY one carrying a
            // `claimed_did`, and it logs it as a field (`%claimed_did` renders
            // the raw DID string, identical to the prior `%announcement.member_did`);
            // the other three branches are disambiguated by their stable reason.
            if let Some(claimed_did) = claimed_did {
                tracing::warn!(
                    context_id,
                    sender_did,
                    claimed_did = %claimed_did,
                    "pseudonym announcement sender mismatch — rejecting forged announcement"
                );
            } else if reason == pseudonym::REJECT_RESERVED {
                tracing::warn!(
                    context_id,
                    sender_did,
                    "pseudonym announcement uses a reserved routing ID — rejecting"
                );
            } else if reason == pseudonym::REJECT_BROADCAST {
                tracing::warn!(
                    context_id,
                    sender_did,
                    "pseudonym announcement received on broadcast context — rejecting"
                );
            } else if reason == pseudonym::REJECT_EPOCH || reason == pseudonym::REJECT_V1_AFTER_V2 {
                tracing::warn!(
                    context_id,
                    sender_did,
                    reason,
                    "pseudonym announcement fails the epoch ordering — rejecting"
                );
            } else {
                tracing::warn!(
                    context_id,
                    sender_did,
                    "pseudonym announcement collides with another member's routing ID — rejecting"
                );
            }
            AnnouncementOutcome::Rejected(reason)
        }
        PseudonymAnnouncementDecision::Accept { member_did, record } => {
            // The classifier only returns `Accept` for an encrypted context whose
            // peer registry is present and non-colliding; re-borrow it mutably to
            // insert. The `if let` (rather than a workspace-denied `expect`) is a
            // total match over that proven invariant — the registry presence
            // cannot change between the classify read and this insert (no mutation
            // occurs in between). `HashMap::insert` returns the PRIOR value, which
            // drives the emit-on-change predicate below.
            let previous = view
                .routing_mut()
                .peer_registry_mut()
                .and_then(|registry| registry.insert(member_did.clone(), record));
            // Record + emit-ON-CHANGE. Emit the `PseudonymAnnounced` observability
            // event only when the recorded pseudonym is NEW **or CHANGED** — a
            // first-contact peer, or a KNOWN peer that rotated its pseudonym and
            // re-announced a different value (surfacing the routing change to a
            // stream watcher). An IDENTICAL re-announce leaves the registry value
            // unchanged and emits nothing, deduping the mesh's reciprocal-cascade
            // re-sends. This mirrors the browser client's ingest predicate
            // (`scp-client` `ingest_application_plaintext`) so accept/emit cannot
            // drift across targets (share-don't-fork). The `routing_mut()` borrow
            // above has ended (NLL) before this disjoint `receive_buffer` emit.
            // The emit compares routing IDs only: a v1 → v2 upgrade or an epoch
            // advance that keeps the routing ID changes no routing.
            if previous.map(|r| r.routing_id) != Some(record.routing_id) {
                let event = ContextEvent::PseudonymAnnounced {
                    member_did,
                    pseudonym: record.routing_id,
                };
                view.emit_event(event, context_id, event_tx);
            }
            AnnouncementOutcome::Recorded
        }
    }
}

// ---------------------------------------------------------------------------
// 6. run_buffered_post_delivery
// ---------------------------------------------------------------------------

/// Runs post-delivery governance logic for a single buffered/drained
/// message.
///
/// Governance — velocity tracking, consequence evaluation/enforcement, and the
/// `checkpoint_events_since` increment — runs UNCONDITIONALLY for every
/// delivered buffered message, mirroring the in-order delivery path
/// (`deliver_message_and_drain_buffered`). Two regressions this function is the
/// fix for: (1) buffered messages historically skipped governance entirely; (2)
/// the durable Merkle append is now decoupled — `event_name` is `Some` only for
/// a sender-authenticated received event. No current received-traffic class
/// qualifies: ordinary application messages (`MessageReceived`) and pseudonym
/// announcements (`PseudonymAnnounced`) are both receive-buffer/`ContextEvent`
/// signals, not durable events, so `deliver_plaintext_or_announcement` returns
/// `None` for all received traffic (§9.9.3: a receiver-minted leaf is not
/// sender-authenticated, so appending it — per receiver, in per-receiver arrival
/// order — would let honest receivers compute divergent roots and false-positive
/// equivocation detection). Such messages MUST still record velocity, run
/// consequence eval, and increment the checkpoint counter, only skipping the
/// append. The `Some` branch remains so a future sender-authenticated received
/// event can opt into a durable append without re-plumbing this helper.
///
/// Arms `obligation` (the caller's `&mut Option<ClassSCommitToken>` sink) iff
/// consequence enforcement performed a downward-authorization mutation (a
/// `suspended_capabilities` GROW or an `AssignRole` role-assignment
/// replacement) — the GROW methods do the arming, so it cannot be forgotten
/// (ADR-049 §9, RED-CS3, GAP-A). The cell holder discharges the populated sink
/// fail-closed after the borrowing view drops; evaluation otherwise stays
/// best-effort / coalesced. The returned `bool` mirrors whether the sink was
/// armed (retained as the RED-CS3b engine signal for callers that observe it).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub async fn run_buffered_post_delivery(
    view: &mut ClassCMut<'_>,
    obligation: &mut Option<ClassSCommitToken>,
    context_id: &str,
    context_id_bytes: &[u8; 32],
    sender_did: &str,
    event_name: Option<scp_event_log::EventType>,
    // Committer-assigned leaf timestamp copied from the inbound message
    // envelope's `created_at` (seconds), for the sender-authenticated received
    // event the `Some(event_name)` branch would append. It would be convergent
    // by copy — never a per-member local `now()` (§7.3.1, §9.9.3).
    //
    // DORMANT: every current caller passes `event_name = None`, so this
    // timestamp is not yet consumed — the receive-side append branch that
    // would replicate a committer's leaf onto a receiving member's log is not
    // wired. Until that lands (the cross-member leaf-replication forward step
    // under ADR-051), membership/governance leaves remain committer-appended
    // only and do NOT converge cross-member. Do not assume this value is live.
    event_timestamp_secs: u64,
    clock: &dyn Clock,
    event_log: &dyn scp_runtime_core::context::builder::ContextEventLogProvider,
    event_tx: Option<&ContextEventSender>,
    domains: &scp_runtime_core::context::domains::DomainHandlers,
) -> bool {
    let now = clock.now_secs();

    // Velocity tracking — always record for buffered messages.
    view.governance_class_c_mut()
        .velocity_tracker_mut()
        .record_message(&DID(sender_did.to_owned()), now);

    // Durable Merkle append ONLY for sender-authenticated events. Application
    // messages (`None`) skip the append but still run governance below.
    if let Some(event_name) = event_name
        && let Err(e) = event_log
            .append_context_event(
                scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                context_id_bytes,
                event_name,
                sender_did,
                event_timestamp_secs,
            )
            .await
    {
        tracing::warn!(
            context_id,
            sender_did,
            event_name = ?event_name,
            "failed to append buffered event to event log: {e}"
        );
    }

    let consequence_rules: Vec<ConsequenceRule> = view
        .governance_class_c_mut()
        .consequence_rules_mut()
        .clone();
    // ADR-049 §9 (RED-CS3): `true` iff consequence enforcement performed a
    // downward-authorization mutation on this delivery (a capability suspension
    // or an `AssignRole` demotion) — propagated to the cell-holding caller so the
    // mutation persists fail-closed (keep-direction).
    let downward_auth_applied = if consequence_rules.is_empty() {
        false
    } else {
        let (events, convergent_now) = domains
            .governance
            .event_log_entries_for_consequences_after_side_effect(
                view.receive_buffer_mut(),
                context_id,
                now,
                event_log,
            );
        let triggered = evaluate_consequence_rules(
            &consequence_rules,
            &events,
            sender_did,
            now,
            convergent_now,
        );
        let member_did = DID(sender_did.to_owned());
        // The `receive_buffer` read above has ended (NLL) before `consequence_split`
        // reborrows the disjoint consequence fields (incl. the GROW role view).
        let mut split = view.consequence_split();
        domains
            .governance
            .enforce_triggered_consequences(
                &mut split,
                &scp_runtime_core::context::shared::governance::EnforceConsequencesCtx {
                    context_id,
                    member_did: &member_did,
                    now,
                    triggered: &triggered,
                    rules: &consequence_rules,
                    clock,
                    event_log,
                    event_tx,
                },
                obligation,
            )
            .await
    };

    *view.checkpoint_events_since_mut() += 1;
    downward_auth_applied
}

// ---------------------------------------------------------------------------
// 7. send_message (top-level, actor-shape)
// ---------------------------------------------------------------------------

/// Discharges a [`send_message`] Phase-1 routing/envelope ABORT (ADR-049 §9,
/// keep-direction): persists the burned spending-nonce token FAIL-CLOSED (a
/// Class-S obligation owed on every terminal path, via a SHARED
/// `&PerContextState` auto-derefed from `cell`) BEFORE reversing the Class-C
/// economy ticket through a fresh `ClassCMut` governance view, then returns the
/// (possibly persist-promoted) error.
///
/// Each call site has ALREADY reversed its own sequence reservation (or reserved
/// none) inside the view before invoking this — so this helper never touches the
/// per-sender sequence. Returns the original `abort_err` when the token persists
/// cleanly (or no token was burned), or the [`ContextError::PersistenceFailed`]
/// when the fail-closed persist of the burned nonce itself fails.
async fn discharge_send_abort(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    token: Option<ClassSCommitToken>,
    ticket: scp_runtime_core::context::shared::economy::EconomyTicket,
    abort_err: ContextError,
) -> Result<(), ContextError> {
    let err = commit_send_nonce_token_on_abort(token, cell, deps, context_id, abort_err).await;
    scp_runtime_core::context::shared::economy::rollback_economy_ticket_inline_view(
        cell.class_c_view().governance_class_c_mut(),
        ticket,
    );
    Err(err)
}

/// Sends a message within a context (actor-shape).
///
/// Actor-owned state collapses the legacy three-phase lock dance into a
/// single linear pipeline. The actor's mailbox already serializes
/// per-context commands, so encryption + transport happen with `state`
/// borrowed throughout.
///
/// 1. Capability + commit-fault gate, hard-rate-limit consume, velocity
///    record, economy enforcement, broadcast-envelope build (broadcast)
///    OR sequence assignment + routing-ID list (encrypted) — produces
///    an [`EconomyTicket`](scp_runtime_core::context::shared::economy::EconomyTicket).
/// 2. Payment authorization (escrow hold).
/// 3. Encrypt + transport fan-out.
/// 4. On failure: void escrow, drain ticket, rollback sequence.
/// 5. On success: commit ticket, capture payment, [`finalize_send`].
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub async fn send_message(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    sender_did: &DID,
    payload: &[u8],
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
    signing_key_id: SigningKeyId,
    source_provenance: Option<&SourceContextInfo>,
    spending_ucan: Option<&UcanToken>,
) -> Result<(), ContextError> {
    let context_id = context_id.to_owned();
    // ADR-056: canonical digest, not a re-hash of the hex id.
    let context_id_bytes = state::context_id_to_bytes(&context_id);

    // Pre-economy active + commit-fault gates run FIRST (matching the legacy
    // ordering: `require_active` → `check_commit_fault_marker` → signer-`None` →
    // capability → rate-limit), so the surfaced error precedence on a
    // multiply-invalid call is unchanged. Both reads run through a short-lived
    // non-persisting Class-C view whose `&mut` borrow ends (NLL) before the
    // signer match below.
    {
        let mut view = cell.class_c_view();
        state::require_active(view.handle_mut())?;
        // Fail-close on commit fault.
        scp_runtime_core::context::shared::governance::check_commit_fault_marker(
            view.commit_fault_mut().as_ref(),
        )?;
    }

    // ADR-039: pair the signer with its persona into a single
    // `MessageSigner` up front — both the broadcast envelope build and the
    // encrypted stamp+sign site below read the signer and the stamped
    // verification method from this one value, so they cannot disagree. The
    // signer is a required parameter (ADR-049 Decision 7a), so no send path
    // reaches here without one.
    let signer = match signing_key_id {
        SigningKeyId::Active => MessageSigner::Active(signer),
        SigningKeyId::Agent => MessageSigner::Agent(signer),
    };

    // ADR-049 §9 Class-S cell seam: the pre-economy gate runs through the
    // non-persisting Class-C view (the `&mut view` borrow ends — NLL — before
    // the cell-taking `enforce_send_economy` leaf). Each gate/mutation is
    // Class-C / structural (capability read, hard-rate-limit consume, velocity
    // record); the spending-nonce consume itself is the only Class-S mutation
    // and lives in `enforce_send_economy`.
    let now_secs = deps.clock.now_secs();
    let velocity_token = {
        let mut view = cell.class_c_view();
        // H7: capability check BEFORE budget deduction.
        if view.broadcast_class_c_mut().is_none() {
            let role = view.role_state_class_c_mut();
            if !role.member_has_capability(sender_did.as_ref(), &Capability::MessagesWrite) {
                let is_suspended = role
                    .suspended_capabilities()
                    .get(sender_did.as_ref())
                    .is_some_and(|s| s.contains(&Capability::MessagesWrite));
                let msg = if is_suspended {
                    format!("member {sender_did} write access has been revoked")
                } else {
                    format!("member {sender_did} does not have messages:write capability")
                };
                return Err(ContextError::PermissionDenied(msg));
            }
        }
        // Hard rate limit consume — defense-in-depth.
        if !view
            .governance_class_c_mut()
            .hard_rate_limit_mut()
            .try_consume(sender_did, now_secs)
        {
            return Err(ContextError::RateLimited {
                resource: "send".to_owned(),
                message: "hard rate limit exceeded for sender".to_owned(),
                // Token-bucket hard limit: no exact refill instant to surface.
                retry_after_ms: None,
            });
        }
        // M4: record velocity BEFORE economy enforcement.
        view.governance_class_c_mut()
            .velocity_tracker_mut()
            .record_message(sender_did, now_secs)
    };

    // `enforce_send_economy` is the spending-nonce-bearing leaf and takes the
    // cell; the view borrow above has ended (NLL) so `cell` is free here.
    // `enforce_send_economy` routes the spending-nonce consume through the
    // DEFERRED-persist combinator (ADR-049 §9): it returns the cost plus an
    // `Option<ClassSCommitToken>` that is `Some` only on the PAID (nonce-burning)
    // branch. That token's fail-closed persist is owed on EVERY terminal path
    // below (keep-direction) — the Err arm here issues NO token (nothing was
    // consumed), so it is unchanged.
    let (deducted_cost, mut spending_nonce_token) =
        match enforce_send_economy(cell, sender_did, now_secs, spending_ucan, &context_id, deps) {
            Ok(cost_and_token) => cost_and_token,
            Err(e) => {
                // Roll back velocity + hard-rate-limit. No EconomyTicket exists yet;
                // rollback inline through the non-persisting Class-C governance view.
                // No token was issued (the consume did not happen), so nothing to
                // commit.
                let mut view = cell.class_c_view();
                let gov = view.governance_class_c_mut();
                gov.velocity_tracker_mut()
                    .rollback(sender_did, velocity_token);
                gov.hard_rate_limit_mut().refund(sender_did);
                return Err(e);
            }
        };
    // F4: wrap Phase 1 economy state in an EconomyTicket.
    let ticket = scp_runtime_core::context::shared::economy::EconomyTicket::new(
        sender_did.clone(),
        deducted_cost,
        velocity_token,
        true,
    );

    // Phase 1 routing/envelope build runs through the non-persisting Class-C
    // view. An abort here owes the keep-direction nonce-token persist (Class-S,
    // FAIL-CLOSED via `&*cell`) BEFORE its Class-C reversal — but the token
    // commit needs a SHARED `&PerContextState` that cannot overlap the `&mut
    // view`. So the view block computes the routing tuple OR a typed
    // [`SendAbort`] carrying the error and whether the sequence was reserved; the
    // abort is then discharged AFTER the view borrow ends (NLL), committing the
    // token through `&*cell` and reversing the economy ticket / sequence through
    // a fresh view.
    // The view block computes the routing tuple OR returns a typed `Err` carrying
    // the abort error. Each abort variant fully reverses its OWN Class-C side
    // effects inside the view (the `PseudonymRegistryEmpty` arm rolls the reserved
    // sequence; the others reserved none). The abort is discharged AFTER the view
    // borrow ends (NLL): the keep-direction nonce-token persist needs a SHARED
    // `&PerContextState` (auto-derefed from `cell`) that cannot overlap the
    // `&mut view`, and the economy-ticket reversal takes a fresh view.
    #[allow(clippy::type_complexity)]
    let routing: Result<
        (
            Option<BroadcastEnvelope>,
            std::collections::HashMap<String, AccessKey>,
            u64,
            bool,
            Vec<[u8; 32]>,
        ),
        ContextError,
    > = {
        let mut view = cell.class_c_view();
        if let Some(mut bc) = view.broadcast_class_c_mut() {
            // The broadcast envelope is signed through the same signer the
            // encrypted path would stamp, sourced from the one `MessageSigner`.
            build_broadcast_envelope(&*deps.clock, &mut bc, sender_did, payload, signer.signer())
                .await
                .map(|env| {
                    // Broadcast: SHA-256(context_id) per spec §5.14.
                    let broadcast_rid = scp_protocol::context::broadcast_routing_id(&context_id);
                    (
                        Some(env),
                        std::collections::HashMap::new(),
                        0,
                        true,
                        vec![broadcast_rid],
                    )
                })
        } else {
            // Encrypted: assign sequence under actor-owned tracker.
            let Some(seq) = view
                .membership_class_c_mut()
                .next_sequence_number(sender_did)
            else {
                return discharge_send_abort(
                    cell,
                    deps,
                    &context_id,
                    spending_nonce_token.take(),
                    ticket,
                    ContextError::MemberNotFound(format!(
                        "cannot assign sequence: {sender_did} is not a member"
                    )),
                )
                .await;
            };
            // §9.10.4: encrypted contexts fan out to each member's pseudonym
            // routing ID. App data embeds NO correlating routing value: the outer
            // envelope's cleartext `routing_id` is the all-zero sentinel (set in
            // `build_encrypted_envelope`), and the transport address is the
            // per-member pseudonym. The shared `context_routing_id` — which a relay
            // can derive from the public context ID — appears in neither the
            // envelope field nor the transport address for application data, so a
            // relay cannot read a shared correlator off app-data blobs.
            //
            // KNOWN LIMITATION (§9.10.4): the ONE remaining residual is that
            // fan-out sends the SAME MLS ciphertext to all per-member pseudonym
            // addresses. A relay can still correlate pseudonyms by blob-matching
            // (observing identical encrypted blobs across addresses). This is not
            // full unlinkability. Per-recipient re-encryption would fix it but
            // increases bandwidth by O(N); deferred to relay-blinding, which
            // §9.10.4 already documents.
            //
            // Announcement bootstrap channel: `PseudonymAnnouncement` payloads are
            // the ONLY messages permitted to use the shared routing ID, and they go
            // there EXCLUSIVELY — never unioned with peer pseudonyms. Every member
            // subscribes to the shared RID for MLS management traffic, so a single
            // publish reaches every current subscriber regardless of whether we
            // have learned their pseudonym yet. App data continues to fan out to
            // known peer pseudonyms only.
            //
            // Invariant: this branch is the `else` of `broadcast_context.is_some()`,
            // so routing must be pseudonymous.
            let routing_is_broadcast = view.routing_mut().is_broadcast();
            debug_assert!(
                !routing_is_broadcast,
                "send fan-out reached the pseudonymous branch with broadcast routing"
            );
            let is_announcement = is_pseudonym_announcement_payload(payload);
            let member_count = view.membership_class_c_mut().count();
            if is_announcement {
                // Bootstrap path: address the shared RID ONLY.
                let routing_ids = vec![scp_protocol::context::context_routing_id(&context_id)];
                let recipients = view.access_mut().access_key_store.get_all(&context_id);
                Ok((None, recipients, seq, false, routing_ids))
            } else {
                let peer_pseudonyms: Vec<[u8; 32]> = view
                    .routing_mut()
                    .peer_registry()
                    .map(|reg| reg.values().map(|r| r.routing_id).collect())
                    .unwrap_or_default();
                if member_count > 1 && peer_pseudonyms.is_empty() {
                    // App-data send into an encrypted multi-member context with an
                    // empty pseudonym registry would produce zero sends and silently
                    // drop the payload — masking a bidirectional bootstrap deadlock.
                    // Raise a typed error so callers can distinguish "peers have not
                    // announced yet; retry later" from a transport failure, and roll
                    // back the economy ticket + sequence reservation. The sequence
                    // reservation IS rolled back here (it was taken above), so the
                    // discharge must NOT roll it again — hence the explicit reversal
                    // here rather than relying on the (sequence-agnostic) discharge.
                    //
                    // Ordering note: the rollback runs HERE (inside the `&mut view`)
                    // BEFORE the keep-direction nonce persist in `discharge_send_abort`
                    // (which needs a non-overlapping `&*cell` shared borrow), so the
                    // persisted snapshot reflects the rolled-BACK (reusable) sequence.
                    // This is safe: the message was never transmitted, and the
                    // per-sender outbound counter only needs monotonicity for sequences
                    // actually sent — persisting the reusable value cannot reorder or
                    // replay a delivered message.
                    view.membership_class_c_mut()
                        .rollback_sequence_number(sender_did);
                    let err = ContextError::PseudonymRegistryEmpty {
                        context_id: context_id.clone(),
                        member_count,
                    };
                    // `view`'s last use is the sequence rollback above; its borrow
                    // ends here (NLL) so `cell` is free for the discharge below.
                    return discharge_send_abort(
                        cell,
                        deps,
                        &context_id,
                        spending_nonce_token.take(),
                        ticket,
                        err,
                    )
                    .await;
                }
                let recipients = view.access_mut().access_key_store.get_all(&context_id);
                Ok((None, recipients, seq, false, peer_pseudonyms))
            }
        }
    };
    let (broadcast_envelope, recipients_data, sequence, is_broadcast, send_routing_ids) =
        match routing {
            Ok(tuple) => tuple,
            Err(err) => {
                return discharge_send_abort(
                    cell,
                    deps,
                    &context_id,
                    spending_nonce_token.take(),
                    ticket,
                    err,
                )
                .await;
            }
        };

    // §9.10.4 lone-member no-op: a single-member encrypted context produces an
    // EMPTY app-data routing-ID set (no peers to address; the `member_count > 1`
    // `PseudonymRegistryEmpty` guard above does not fire for a lone member). With
    // no recipients, `encrypt_and_send` makes no transport call and returns
    // `Ok(())` — so committing the economy ticket and emitting `MessageSent`
    // would charge the sender for a message delivered to nobody. Treat this as a
    // true no-op: roll the economy ticket back (mirroring the empty-registry
    // path) and the sequence reservation, and return without a charge or event.
    //
    // This guard fires ONLY for the genuine 0-recipient encrypted app-data case:
    // broadcast sends always carry the shared `broadcast_routing_id`, and
    // `PseudonymAnnouncement` payloads always carry the shared
    // `context_routing_id`, so both are non-empty and unaffected. The
    // multi-member empty-registry case hard-fails above with
    // `PseudonymRegistryEmpty` before reaching here.
    if !is_broadcast && send_routing_ids.is_empty() {
        // Keep-direction (ADR-049 §9): even on this no-charge no-op exit, a
        // spending-UCAN nonce burned in Phase 1 MUST persist fail-closed — a
        // crash in the coalesce window must not un-burn it and re-open replay.
        // Commit the token first; if its persist fails, surface that error
        // (fail-closed) instead of the no-op `Ok(())`. The Class-C reversal
        // (ticket + sequence) runs regardless.
        // The token's `commit` takes a SHARED `&PerContextState` (via `&*cell`).
        let nonce_persist = match spending_nonce_token.take() {
            Some(t) => t.commit(cell, deps, &context_id).await,
            None => Ok(()),
        };
        scp_runtime_core::context::shared::economy::rollback_economy_ticket_inline_view(
            cell.class_c_view().governance_class_c_mut(),
            ticket,
        );
        cell.class_c_view()
            .membership_class_c_mut()
            .rollback_sequence_number(sender_did);
        return nonce_persist;
    }

    // Payment flow: authorize (hold) before action. The sync PREPARE reads the
    // SHARED `&PerContextState` (via `&*cell`) and its borrow drops at the call
    // boundary (the result is owned); the async HOLD then awaits with NO cell
    // borrow held — so the actor future stays `Send` (`ClassSCell` is not `Sync`,
    // so a `&ClassSCell` held across the await would poison it).
    let auth = match authorize_send_payment_prepare(&*cell, deps, sender_did) {
        None => None,
        Some(inputs) => match deps
            .domains
            .economy
            .authorize_paid_action_hold(inputs, sender_did, &context_id)
            .await
        {
            Ok(auth) => auth,
            Err(e) => {
                // Keep-direction (ADR-049 §9): persist the burned nonce fail-closed
                // (via `&*cell`) before the existing Class-C reversal.
                let err = commit_send_nonce_token_on_abort(
                    spending_nonce_token.take(),
                    cell,
                    deps,
                    &context_id,
                    e,
                )
                .await;
                scp_runtime_core::context::shared::economy::rollback_economy_ticket_inline_view(
                    cell.class_c_view().governance_class_c_mut(),
                    ticket,
                );
                if !is_broadcast {
                    cell.class_c_view()
                        .membership_class_c_mut()
                        .rollback_sequence_number(sender_did);
                }
                return Err(err);
            }
        },
    };

    // Phase 2: encrypt + send.
    //
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): seal through the actor's field-granular
    // Class-C `&mut ContextCryptoState` (reached via `mode_mut().crypto_mut()`).
    // Broadcast contexts have no crypto sub-state, so `crypto_mut()` is `None` and
    // the broadcast branch of `encrypt_and_send` builds the wire without it. The
    // `&mut` view is scoped to just this call so `cell` is free for the abort /
    // finalize arms below (NLL). Holding a `&mut ContextCryptoState` across the
    // fan-out await is `Send` (mirrors `handle_deliver_incoming`'s `class_c_view`
    // held across its timeout await).
    let phase2_result = {
        let mut view = cell.class_c_view();
        let crypto_state = view.mode_mut().crypto_mut();
        encrypt_and_send(
            deps,
            crypto_state,
            broadcast_envelope,
            signer,
            &context_id,
            sender_did,
            payload,
            &recipients_data,
            sequence,
            source_provenance,
            &send_routing_ids,
            MessageType::Content,
        )
        .await
    };
    if let Err(e) = phase2_result {
        // Keep-direction (ADR-049 §9): persist the burned nonce fail-closed
        // (via `&*cell`) BEFORE the existing escrow-void + ticket rollback. If the
        // persist fails, surface that error (fail-closed); the Class-C reversal
        // runs either way.
        let err = commit_send_nonce_token_on_abort(
            spending_nonce_token.take(),
            cell,
            deps,
            &context_id,
            e,
        )
        .await;
        // Void escrow + roll back ticket on send failure.
        if let Some(a) = auth {
            scp_runtime_core::context::shared::economy::void_paid_action(deps, a, &context_id)
                .await;
        }
        scp_runtime_core::context::shared::economy::rollback_economy_ticket_inline_view(
            cell.class_c_view().governance_class_c_mut(),
            ticket,
        );
        if !is_broadcast {
            cell.class_c_view()
                .membership_class_c_mut()
                .rollback_sequence_number(sender_did);
        }
        return Err(err);
    }

    // Phase 3: finalize, then capture escrow + commit ticket.
    //
    // ADR-049 §9 Class S (BLACK-001): the spending-nonce consume that
    // `enforce_send_economy` performed in Phase 1 mutated the actor-owned
    // `spending_nonce_tracker` — security-critical monotonic state that does
    // NOT survive an actor crash. It MUST be durably persisted (fail-closed)
    // BEFORE this paid send is acknowledged to the caller, exactly as the
    // structurally-identical OUTLET-INVOKE path does in `reserve_outlet_economy`.
    // A best-effort (coalesced) persist would let an actor crash in the ≤50ms
    // coalesce window roll the consume back, freshening the spending UCAN's
    // nonce after the caller already saw the send succeed — a replay /
    // double-spend window. `finalize_send` therefore persists fail-closed when
    // a spending nonce was committed for THIS send (mirroring the exact gating
    // `reserve_outlet_economy` uses: `deducted_cost.is_some() &&
    // spending_ucan.is_some()`); on persist failure it returns an error and we
    // REVERSE the economy reservation (budget / velocity / rate-limit) and void
    // the escrow hold below — leaving the consumed nonce CONSUMED (the
    // fail-closed direction; un-consuming would re-open the replay window) and
    // surfacing the error so the caller does not observe a phantom success.
    // Non-spending / free sends keep the best-effort persist inside
    // `finalize_send` (the common path is not regressed). The deferred
    // [`ClassSCommitToken`] carries the fail-closed-persist obligation: it is
    // `Some` exactly on the paid (nonce-burning) branch, so the assertion below
    // pins the token's presence to the legacy `deducted_cost.is_some() &&
    // spending_ucan.is_some()` gating.
    debug_assert_eq!(
        spending_nonce_token.is_some(),
        deducted_cost.is_some() && spending_ucan.is_some(),
        "spending-nonce token must be Some iff a paid send burned a nonce",
    );
    if let Err(e) = finalize_send(
        cell,
        deps,
        &context_id,
        &context_id_bytes,
        sender_did,
        sequence,
        payload,
        // The persona travels with the key: `finalize_send` builds a due
        // periodic checkpoint only under `MessageSigner::Active`.
        signer,
        spending_nonce_token.take(),
        is_broadcast,
    )
    .await
    {
        // Fail-closed persist of the Class-S nonce consume failed. Reverse the
        // economy reservation (the ticket is still alive — it is NOT committed
        // until finalize succeeds) and void the escrow hold. The sequence
        // rollback is INTENTIONALLY NOT performed here: `finalize_send` owns the
        // sequence rollback on all of its error exits (ADR-049 §9 round-5
        // regression fix). Rolling it back here too would revert the reserved
        // sequence twice (a +1 undone by −2 via `saturating_sub`), leaving the
        // counter one below correct. The consumed nonce is intentionally left
        // consumed (the fail-closed direction).
        if let Some(a) = auth {
            scp_runtime_core::context::shared::economy::void_paid_action(deps, a, &context_id)
                .await;
        }
        scp_runtime_core::context::shared::economy::rollback_economy_ticket_inline_view(
            cell.class_c_view().governance_class_c_mut(),
            ticket,
        );
        return Err(e);
    }

    let deducted_cost = scp_runtime_core::context::shared::economy::commit_economy_ticket(ticket);
    capture_send_payment(cell, deps, auth, sender_did, &context_id, deducted_cost).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. deliver_incoming (top-level, actor-shape)
// ---------------------------------------------------------------------------

/// Delivers an incoming encrypted message from the relay to a context
/// (actor-shape). Returns a [`DeliverOutcome`] classifying the message:
/// [`DeliverOutcome::Application`] for user content, [`DeliverOutcome::Heartbeat`]
/// for a §9.9.2 heartbeat, or [`DeliverOutcome::Handled`] for management
/// messages and buffered out-of-order arrivals.
///
/// Sync — no await points in the actor body. The handler wraps the
/// call in `async {...}` so the per-call transport-timeout budget
/// still applies.
///
/// `downward_auth_sink` (ADR-049 §9, RED-CS3): a `&mut Option<ClassSCommitToken>`
/// the receive cascade (in-order delivery, force-drained gaps, or timed-out-gap
/// drains) POPULATES with a fail-closed-persist obligation if consequence
/// enforcement performs a downward-authorization mutation (a capability suspension
/// or an `AssignRole` demotion). The cell-holding handler
/// ([`crate::handler`]) owns the `Option`, mints it
/// `None`, and — when populated — `commit`s the token (a fail-closed,
/// keep-direction persist) before acking; evaluation otherwise stays best-effort /
/// coalesced. The token carrier (vs. the prior `bool`) makes a populated-but-
/// undischarged obligation a Drop-guard PANIC in debug/CI rather than a silently
/// dropped flag.
///
/// `commit_sink` (spec 09 §9.10.4.1): when the envelope is a Commit another
/// member committed, this function classifies its membership changes by DID
/// with [`classify_commit_membership`](scp_protocol::context::pseudonym::classify_commit_membership)
/// and stores the result here. The receive view cannot reach Class-S state, so
/// the cell-holding handler applies it with
/// [`note_processed_commit`](scp_runtime_core::context::actor::pseudonym_rotation::note_processed_commit)
/// inside a fail-closed, keep-direction Class-S commit: it deletes each removed
/// DID's registry record and records the rotation trigger.
#[allow(clippy::too_many_lines)]
pub async fn deliver_incoming(
    view: &mut ClassCMut<'_>,
    deps: &ActorDeps,
    context_id: &str,
    encrypted_blob: &[u8],
    downward_auth_sink: &mut Option<ClassSCommitToken>,
    commit_sink: &mut Option<scp_runtime_core::context::actor::pseudonym_rotation::ProcessedCommit>,
) -> Result<DeliverOutcome, ContextError> {
    // ADR-056: canonical digest (matches the MLS group / sender keys), not a
    // re-hash of the hex id.
    let context_id_bytes = state::context_id_to_bytes(context_id);

    state::require_active(view.handle_mut())?;

    // Phase 1: read local member DID + access key (lock-free local_dids).
    let local_dids = deps.local_dids.load_full();
    let local_member_did = view
        .membership_class_c_mut()
        .member_dids()
        .find(|d| local_dids.contains(*d))
        .map(std::string::ToString::to_string)
        .ok_or_else(|| {
            ContextError::CryptoFailed("no local member found in this context".into())
        })?;
    let access_key = view
        .access_mut()
        .access_key_store
        .get(context_id, &local_member_did)
        .cloned();
    // A read-revoked identity's `SenderKeyRequest` is denied (spec 09
    // §9.16.10), read from the governance state.
    let read_excluded: std::collections::HashSet<String> = view
        .access_mut()
        .read_exclusion_list
        .iter()
        .map(|did| did.0.clone())
        .collect();
    drop(local_dids);

    // Phase 2: open envelope (MLS + sender key + deserialize + integrity).
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): open through the actor's field-granular
    // Class-C `&mut ContextCryptoState` (`mode_mut().crypto_mut()`). Broadcast
    // contexts carry no crypto sub-state (`None`), matching the retained provider
    // fallback; the `&mut` view is released when the awaited call returns, so
    // `view` is free for the dispatch cascade below.
    let opened_envelope = match decrypt_and_dispatch(
        deps,
        view.mode_mut().crypto_mut(),
        context_id,
        &context_id_bytes,
        encrypted_blob,
        &read_excluded,
    )
    .await?
    {
        Dispatched::Envelope(env) => *env,
        Dispatched::Commit {
            committer_did,
            leaf_dids,
        } => {
            // §9.10.4.1 "Membership-change criterion": count the merged
            // Commit's changes by DID. The handler applies them fail-closed.
            *commit_sink = Some(
                scp_runtime_core::context::actor::pseudonym_rotation::ProcessedCommit {
                    committer_did,
                    change: scp_protocol::context::pseudonym::classify_commit_membership(
                        &leaf_dids,
                    ),
                },
            );
            return Ok(DeliverOutcome::Handled);
        }
        // An MLS Proposal or a management message, processed by the crypto
        // layer; no inner envelope to classify.
        Dispatched::Handled => return Ok(DeliverOutcome::Handled),
    };

    let inner = opened_envelope.inner;
    let sender_did = opened_envelope.sender_did;
    let receive_floor = opened_envelope.receive_floor;

    // Cross-context injection defense.
    if inner.context_id != context_id {
        return Err(ContextError::CryptoFailed(format!(
            "inner envelope context_id mismatch: expected {context_id}, got {}",
            inner.context_id
        )));
    }

    let ak = access_key.ok_or_else(|| {
        ContextError::CryptoFailed(format!(
            "no access key for {local_member_did} in context {context_id}"
        ))
    })?;
    // `verify_and_unwrap` refuses the governance types and reads the Recovery
    // admin gate only for a Recovery message.
    let (_, plaintext) = verify_and_unwrap(
        &deps.key_resolver,
        &inner,
        &sender_did,
        context_id,
        &local_member_did,
        &ak,
        || {
            view.role_state_class_c_mut()
                .member_has_capability(&sender_did, &Capability::ContextClose)
        },
    )?;

    // Anti-replay floor (§9.8.2): advance the per-sender `(epoch, sequence)`
    // floor only after the sender binding, signature and payload hash verified.
    // An envelope that fails verification leaves the floor where it was, so a
    // forged envelope cannot burn the slot of a genuine one. Checkpoints and
    // heartbeats pass through the floor like any application envelope.
    deps.supervisor.check_and_advance_recv_sequence(
        &context_id_bytes,
        &sender_did,
        receive_floor,
        scp_protocol::crypto::sender_keys::MAX_EPOCH_ADVANCE,
    )?;

    // Consistency-checkpoint dispatch (§9.9.3, §23.7). A checkpoint message is
    // NOT application content: it is processed for equivocation detection and
    // MUST NOT advance the per-sender application sequence, so it is handled
    // here — after signature/integrity verification, before the anti-replay /
    // reorder sequence machinery — and returns `Handled`.
    if inner.message_type == MessageType::ConsistencyCheckpoint {
        return deliver_checkpoint_message(view, deps, context_id, &sender_did, &plaintext);
    }

    // Heartbeat dispatch (§9.9.2). A heartbeat is NOT application content: it
    // carries an empty payload and exists only as a liveness beacon for
    // suppression detection. Like a checkpoint, it is classified here — after
    // signature/integrity verification, before the anti-replay / reorder
    // sequence machinery — so it never advances the per-sender application
    // sequence. The bridge maps `Heartbeat` to a `record_heartbeat_received`
    // call against the transport-layer monitor so the gap-detection baseline
    // stays fresh. The verified plaintext is intentionally discarded.
    if inner.message_type == MessageType::Heartbeat {
        return Ok(DeliverOutcome::Heartbeat);
    }

    // Anti-replay + reorder buffer (§9.8.2, §9.8.5).
    let now_ms = deps.clock.now_millis();
    let sequence_check =
        validate_and_drain_timeouts(view, deps, context_id, &inner, now_ms, downward_auth_sink)
            .await?;

    let is_local_sender = sender_did == local_member_did;

    match sequence_check {
        SequenceCheck::Expected => {
            let consumed_as_announcement = deliver_message_and_drain_buffered(
                view,
                deps,
                context_id,
                &context_id_bytes,
                &sender_did,
                &inner,
                &plaintext,
                is_local_sender,
                downward_auth_sink,
            )
            .await?;
            if consumed_as_announcement {
                Ok(DeliverOutcome::Handled)
            } else {
                Ok(DeliverOutcome::Application((plaintext, sender_did)))
            }
        }
        SequenceCheck::Ahead { expected: _ } => {
            buffer_ahead_message(
                view,
                deps,
                context_id,
                &inner,
                &sender_did,
                &plaintext,
                now_ms,
                downward_auth_sink,
            )
            .await;
            Ok(DeliverOutcome::Handled)
        }
    }
}

/// Processes a received consistency-checkpoint message (§9.9.3, §23.7).
///
/// Deserializes the tagged [`CheckpointMessage`] from the verified plaintext,
/// confirms it carries the [`CHECKPOINT_PAYLOAD_TAG`] and that its embedded
/// `sender_did` matches the MLS-authenticated sender (a checkpoint claiming a
/// different author is a spoof), then hands it to
/// `compare_remote_checkpoint`,
/// which verifies the checkpoint's own Ed25519 signature, compares Merkle roots
/// at equal event counts, and surfaces a
/// [`ContextEvent::EquivocationDetected`] when divergent.
///
/// Always returns [`DeliverOutcome::Handled`]: a checkpoint is never delivered
/// as application content and never advances the per-sender application
/// sequence.
///
/// # Errors
///
/// Returns [`ContextError::CryptoFailed`] if the payload is not a well-formed
/// tagged checkpoint or the embedded sender does not match, and propagates the
/// error from `compare_remote_checkpoint` (member-not-found or signature
/// failure).
fn deliver_checkpoint_message(
    view: &mut ClassCMut,
    deps: &ActorDeps,
    context_id: &str,
    sender_did: &str,
    plaintext: &[u8],
) -> Result<DeliverOutcome, ContextError> {
    let message: CheckpointMessage = rmp_serde::from_slice(plaintext).map_err(|e| {
        ContextError::CryptoFailed(format!("checkpoint message deserialization failed: {e}"))
    })?;
    if message.tag != CHECKPOINT_PAYLOAD_TAG {
        return Err(ContextError::CryptoFailed(
            "checkpoint message missing expected tag".into(),
        ));
    }
    // Bind the checkpoint author to the MLS-authenticated envelope sender: a
    // member may only publish checkpoints for their own DID. compare_remote_
    // checkpoint additionally verifies the checkpoint's own signature against
    // the resolved key for this DID, so a forged author cannot pass both gates.
    if message.checkpoint.sender_did.as_ref() != sender_did {
        return Err(ContextError::CryptoFailed(format!(
            "checkpoint sender_did {} does not match envelope sender {sender_did}",
            message.checkpoint.sender_did
        )));
    }

    // Equivocation detection (§9.9.3): verifies the checkpoint signature,
    // compares Merkle roots, and emits ContextEvent::EquivocationDetected into
    // the receive buffer when divergent (tier (a) of §23.7). The receive path
    // now threads a `ClassCMut` view (from `deliver_incoming`), so it uses the
    // view entry rather than the bare-state sibling.
    deps.domains
        .queries
        .compare_remote_checkpoint(view, deps, context_id, &message.checkpoint)?;

    Ok(DeliverOutcome::Handled)
}

// ---------------------------------------------------------------------------
// 9. encrypt_and_send
// ---------------------------------------------------------------------------

/// Encrypts the payload and sends it via transport (Phase 2 of
/// [`send_message`]).
#[allow(clippy::too_many_arguments)]
pub async fn encrypt_and_send(
    deps: &ActorDeps,
    crypto_state: Option<&mut scp_runtime_core::context::actor::state::ContextCryptoState>,
    broadcast_envelope: Option<BroadcastEnvelope>,
    signer: MessageSigner<'_>,
    context_id: &str,
    sender_did: &DID,
    payload: &[u8],
    recipients_data: &std::collections::HashMap<String, AccessKey>,
    sequence: u64,
    source_provenance: Option<&SourceContextInfo>,
    routing_ids: &[[u8; 32]],
    message_type: MessageType,
) -> Result<(), ContextError> {
    let encrypted = if let Some(envelope) = broadcast_envelope {
        // Broadcast: the envelope was already built and signed by
        // `build_broadcast_envelope` (through `signer.signer()`); the persona is
        // not part of the broadcast wire shape, so the signer is unused here.
        rmp_serde::to_vec_named(&envelope)
            .map_err(|e| ContextError::CryptoFailed(format!("envelope serialization: {e}")))?
    } else {
        let encrypt_start = std::time::Instant::now();
        // The key and stamped persona travel together in the one `MessageSigner`
        // straight into the single stamp+sign site, so they cannot diverge.
        //
        // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): seal through the actor's OWNED
        // field-granular Class-C `&mut ContextCryptoState`
        // ([`ActorDeps::build_encrypted_envelope`]) — every non-broadcast send seam
        // (`send_message` / `send_checkpoint` / `send_heartbeat`) now supplies it.
        // The provider `build_encrypted_envelope` twin is deleted. This else-branch
        // is only reached for a non-broadcast encrypted send (a broadcast send took
        // the pre-built-envelope branch above), so a `None` crypto state means a
        // non-broadcast context with no MLS group — fail closed.
        let cs = crypto_state.ok_or_else(|| {
            ContextError::CryptoFailed(
                "no MLS crypto state for encrypted send (non-broadcast context has no group)"
                    .to_string(),
            )
        })?;
        let result = deps
            .build_encrypted_envelope(
                cs,
                EncryptedEnvelopeRequest {
                    context_id,
                    sender_did,
                    payload,
                    signer,
                    recipients_data,
                    aad_sequence: sequence,
                    source_provenance,
                    message_type,
                },
            )
            .await?;
        scp_runtime_types::metrics::record_encrypt_duration(encrypt_start.elapsed());
        result
    };
    // §9.10.4: fan-out — seal once, send to all routing IDs.
    //
    // Empty `routing_ids` is a valid no-op (e.g. a 1-member encrypted context
    // with no peer to fan out to). The send path raises
    // `PseudonymRegistryEmpty` for the suspicious "members > 1 but registry
    // empty" case before reaching here; an empty slice at this point means
    // there is legitimately nobody to address, so return success without
    // driving a transport failure.
    if routing_ids.is_empty() {
        return Ok(());
    }
    // A context message's relay TTL comes from its type (spec 09 §9.10.2
    // "Blob TTL by message type"); every other blob kind takes its own
    // `BlobTtl` constructor at its send site.
    let ttl = scp_protocol::envelope::outer::BlobTtl::for_message_type(message_type);
    let mut last_err = None;
    let mut any_success = false;
    for rid in routing_ids {
        match deps.transport.send_message(rid, &encrypted, ttl).await {
            Ok(()) => {
                any_success = true;
                scp_runtime_types::metrics::record_message_sent();
            }
            Err(e) => {
                tracing::warn!(routing_id = ?rid, error = %e, "fan-out send failed");
                last_err = Some(e);
            }
        }
    }
    if !any_success {
        return Err(last_err
            .unwrap_or_else(|| ContextError::TransportFailed("all fan-out sends failed".into())));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 9b. send_checkpoint (§9.9.3, §23.7)
// ---------------------------------------------------------------------------

/// Broadcasts a signed [`ConsistencyCheckpoint`](scp_event_log::checkpoint::ConsistencyCheckpoint) to context peers so they can
/// compare Merkle roots at equal event counts and detect relay equivocation
/// (§9.9.3, §23.7).
///
/// The checkpoint is wrapped behind the [`CHECKPOINT_PAYLOAD_TAG`] magic tag,
/// `MessagePack`-encoded, and routed through the regular
/// [`encrypt_and_send`] envelope machinery with
/// [`MessageType::ConsistencyCheckpoint`]. The checkpoint already carries its
/// own `SCP-CHECKPOINT-V1:` signature; the outer envelope adds the usual
/// MLS + Ed25519 layers. This send is independent of the application content
/// sequence — it uses sequence `0`, and the receive path returns `Ok(None)`
/// before the content sequence tracker so a checkpoint never advances the
/// per-sender application sequence.
///
/// Routing mirrors the application-data send path:
/// - **Encrypted contexts** fan out to each known peer pseudonym routing ID.
///   With no peers yet known (lone member or pre-bootstrap), there is nobody
///   to inform and the call is a successful no-op.
/// - **Broadcast contexts** publish to the derivable broadcast routing ID
///   (`SHA-256(context_id)`); the checkpoint's `epoch` is `None` for broadcast
///   contexts per §23.16.1 (set by the caller via `build_checkpoint`).
///
/// # Errors
///
/// Returns [`ContextError::CryptoFailed`] if the checkpoint cannot be
/// serialized, or the underlying transport error from [`encrypt_and_send`] if
/// every fan-out send fails. Callers that publish checkpoints opportunistically
/// (the periodic-broadcast path in [`finalize_send`]) treat any error as
/// best-effort and MUST NOT roll back the originating send.
// ADR-049 PR-7 (inquisitor item 8): narrowed `pub` → `pub(crate)`. The only
// callers of this FREE function are in-crate actor handlers (the reconnection
// driver in `handlers/messaging.rs` and `finalize_send` here); cross-crate code
// reaches checkpoint sending through the distinct `Supervisor::send_*` methods,
// never this helper. `pub(crate)` is the minimal correct visibility, and it keeps
// this internal seam out of the source-text `check-cross-layer` gate at the root
// (no FFI/SDK surface, no bridge-export obligation) with no PR-body exemption.
// `redundant_pub_crate` is a false positive: the enclosing `messaging_helpers`
// module is already `pub(crate)`, but this item is genuinely reached crate-wide
// (the same rationale core gives for `build_encrypted_envelope_actor`).
#[allow(clippy::redundant_pub_crate)]
pub(crate) async fn send_checkpoint(
    deps: &ActorDeps,
    cell: &mut ClassSCell,
    context_id: &str,
    sender_did: &DID,
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
    checkpoint: &scp_event_log::checkpoint::ConsistencyCheckpoint,
) -> Result<(), ContextError> {
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): this is now a plain `async fn` taking
    // `&mut ClassSCell` — `&mut PerContextState` is `Send`, so the crypto view can
    // be held across the fan-out await and the former sync-prelude gymnastics (a
    // `&PerContextState`-shared prelude producing owned routing data because
    // `&PerContextState` is `!Send`) are gone.
    //
    // Routing (shared reads via `cell` `Deref`) into OWNED data, parallel to the
    // application-data send path (§9.10.4): broadcast contexts address the
    // derivable broadcast RID; encrypted contexts fan out to each known peer
    // pseudonym. An empty encrypted routing set is a legitimate no-op.
    let (recipients_data, routing_ids) = if cell.broadcast_context.is_some() {
        (
            std::collections::HashMap::new(),
            vec![scp_protocol::context::broadcast_routing_id(context_id)],
        )
    } else {
        let peer_pseudonyms: Vec<[u8; 32]> = cell
            .routing
            .peer_registry()
            .map(|reg| reg.values().map(|r| r.routing_id).collect())
            .unwrap_or_default();
        (
            cell.access().access_key_store.get_all(context_id),
            peer_pseudonyms,
        )
    };

    let message = CheckpointMessage {
        tag: CHECKPOINT_PAYLOAD_TAG.to_owned(),
        checkpoint: checkpoint.clone(),
    };
    let payload = rmp_serde::to_vec_named(&message).map_err(|e| {
        ContextError::CryptoFailed(format!("checkpoint message serialization: {e}"))
    })?;

    // Seal through the actor's field-granular Class-C `&mut ContextCryptoState`.
    let mut view = cell.class_c_view();
    let Some(crypto_state) = view.mode_mut().crypto_mut() else {
        // Broadcast context: no MLS `ContextCryptoState` to seal with. This is
        // DELIVERY-IDENTICAL to the pre-PR-7 provider path (which errored "no MLS
        // group" and was swallowed best-effort → nothing delivered); we simply
        // drop the spurious warn. Whether broadcast-context checkpoints SHOULD
        // deliver via MLS is a pre-existing gap — broadcast checkpoint
        // MLS-delivery: tracked as a separate §9.9.3 finding (a broadcast-native
        // redesign, outside this ownership move).
        return Ok(());
    };
    encrypt_and_send(
        deps,
        Some(crypto_state),
        None,
        // Consistency checkpoints are device/human-originated signals, not
        // agent-autonomous messages — sign under `#active` (ADR-039).
        MessageSigner::Active(signer),
        context_id,
        sender_did,
        &payload,
        &recipients_data,
        // Checkpoints do not consume the application content sequence; the
        // receive path dispatches them before the sequence tracker.
        0,
        None,
        &routing_ids,
        MessageType::ConsistencyCheckpoint,
    )
    .await
}

// ---------------------------------------------------------------------------
// 9c. send_heartbeat (§9.9.2)
// ---------------------------------------------------------------------------

/// Sends a suppression-detection heartbeat envelope to context peers (§9.9.2).
///
/// A heartbeat is a minimal MLS application message with an EMPTY payload and
/// [`MessageType::Heartbeat`], routed through the regular [`encrypt_and_send`]
/// envelope machinery (MLS + sender-key + Ed25519 layers). It carries no user
/// content; its only purpose is to give peers a periodic liveness signal so the
/// transport-layer `HeartbeatMonitor` can detect relay suppression — if
/// heartbeats stop arriving from a recently-active participant, suppression is
/// suspected.
///
/// Like [`send_checkpoint`], the send is independent of the application content
/// sequence: it uses sequence `0`, and the receive path classifies it before
/// the content sequence tracker so a heartbeat never advances the per-sender
/// application sequence.
///
/// Routing mirrors the application-data send path (§9.10.4):
/// - **Encrypted contexts** fan out to each known peer pseudonym routing ID.
///   With no peers yet known (lone member or pre-bootstrap), there is nobody
///   to inform and the call is a successful no-op.
/// - **Broadcast contexts** publish to the derivable broadcast routing ID
///   (`SHA-256(context_id)`).
///
/// # Errors
///
/// Returns the underlying transport error from [`encrypt_and_send`] if every
/// fan-out send fails. The periodic bridge scheduler that drives this treats
/// any error as best-effort (a failed heartbeat is itself a suppression
/// signal, surfaced separately by the receiver's gap detection) and MUST NOT
/// tear down the subscription on a single failure.
// ADR-049 PR-7 (inquisitor item 8): narrowed `pub` → `pub(crate)`. Same rationale
// as `send_checkpoint` above — the only callers of this FREE function are in-crate
// actor handlers (`handle_send_heartbeat`); cross-crate code reaches heartbeat
// sending through the distinct `Supervisor::send_heartbeat` method. `pub(crate)`
// is the minimal correct visibility and keeps the seam out of the source-text
// `check-cross-layer` gate with no PR-body exemption. `redundant_pub_crate` is a
// false positive (the enclosing module is already `pub(crate)`, the item is
// reached crate-wide).
#[allow(clippy::redundant_pub_crate)]
pub(crate) async fn send_heartbeat(
    deps: &ActorDeps,
    cell: &mut ClassSCell,
    context_id: &str,
    sender_did: &DID,
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
) -> Result<(), ContextError> {
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): plain `async fn` taking `&mut ClassSCell`
    // (Send), so the seal runs on the actor's crypto view held across the fan-out
    // await — the former sync-prelude (needed only because `&PerContextState` is
    // `!Send`) is gone.
    //
    // Send-authorization gates, mirroring `send_message` (§9.9.2 routes a
    // heartbeat through the same write path, so it must clear the same write
    // gates). Without these a member whose `MessagesWrite` capability was
    // suspended or revoked could keep asserting liveness on the write path, and a
    // heartbeat racing a context close could slip through after the context is no
    // longer active. Shared reads via `cell` `Deref`.
    state::require_active(&cell.handle)?;
    if cell.broadcast_context.is_none()
        && !cell
            .role_state
            .member_has_capability(sender_did.as_ref(), &Capability::MessagesWrite)
    {
        let is_suspended = cell
            .role_state
            .suspended_for(sender_did.as_ref())
            .is_some_and(|s| s.contains(&Capability::MessagesWrite));
        let msg = if is_suspended {
            format!("member {sender_did} write access has been revoked")
        } else {
            format!("member {sender_did} does not have messages:write capability")
        };
        return Err(ContextError::PermissionDenied(msg));
    }

    // Routing parallels the application-data and checkpoint send paths (§9.10.4):
    // broadcast contexts address the derivable broadcast RID; encrypted contexts
    // fan out to each known peer pseudonym. An empty encrypted routing set is a
    // legitimate no-op.
    let (recipients_data, routing_ids) = if cell.broadcast_context.is_some() {
        (
            std::collections::HashMap::new(),
            vec![scp_protocol::context::broadcast_routing_id(context_id)],
        )
    } else {
        let peer_pseudonyms: Vec<[u8; 32]> = cell
            .routing
            .peer_registry()
            .map(|reg| reg.values().map(|r| r.routing_id).collect())
            .unwrap_or_default();
        (
            cell.access().access_key_store.get_all(context_id),
            peer_pseudonyms,
        )
    };

    // Seal through the actor's field-granular Class-C `&mut ContextCryptoState`.
    let mut view = cell.class_c_view();
    let Some(crypto_state) = view.mode_mut().crypto_mut() else {
        // Broadcast context: no MLS `ContextCryptoState`. Delivery-identical no-op
        // (see `send_checkpoint`). Broadcast checkpoint MLS-delivery: tracked as a
        // separate §9.9.3 finding.
        return Ok(());
    };
    encrypt_and_send(
        deps,
        Some(crypto_state),
        None,
        // Heartbeats are device/human-originated liveness beacons, not
        // agent-autonomous messages — sign under `#active` (ADR-039).
        MessageSigner::Active(signer),
        context_id,
        sender_did,
        // Heartbeats carry NO user content — the empty payload is the whole point:
        // a minimal liveness beacon, padded by the envelope machinery.
        &[],
        &recipients_data,
        // Heartbeats do not consume the application content sequence; the receive
        // path classifies them before the sequence tracker.
        0,
        None,
        &routing_ids,
        MessageType::Heartbeat,
    )
    .await
}

// ---------------------------------------------------------------------------
// 10. authorize_send_payment_prepare
// ---------------------------------------------------------------------------

/// Authorizes escrow for send payment (Phase 1.5 of [`send_message`]).
/// Sync PREPARE half of the send-path payment authorization (ADR-049 §9): reads
/// the SHARED `&PerContextState` (via `&*cell`) to evaluate whether a non-zero
/// cost applies and, if so, returns the OWNED, `Send` inputs the async escrow
/// hold needs. Returns `None` when no adapter / no policy / zero cost
/// short-circuits authorization.
///
/// The split exists so the cell borrow drops at the call boundary (the result is
/// owned), leaving the cell free for the `send_message` body's subsequent
/// `.await` of [`EconomyDomain::authorize_paid_action_hold`](scp_runtime_core::context::domains::EconomyDomain::authorize_paid_action_hold) —
/// a `&ClassSCell` held ACROSS that await would make the actor future non-`Send`
/// (`ClassSCell` is not `Sync`).
pub fn authorize_send_payment_prepare(
    cell: &ClassSCell,
    deps: &ActorDeps,
    sender_did: &DID,
) -> Option<scp_runtime_core::context::shared::economy::OwnedAuthInputs> {
    deps.domains.economy.authorize_paid_action_prepare(
        cell,
        deps,
        scp_protocol::economy::types::PaidActionType::MessageSend,
        sender_did,
    )
}

// ---------------------------------------------------------------------------
// 11. capture_send_payment
// ---------------------------------------------------------------------------

/// Captures the escrow hold after a successful send (Phase 3 of
/// [`send_message`]). Best-effort: capture failure is logged + audited
/// but does NOT roll back budget (H8). On failure a
/// `PaymentCaptureFailed` event is appended (H19).
pub async fn capture_send_payment(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    auth: Option<scp_runtime_core::context::shared::economy::PaidActionAuthorization>,
    sender_did: &DID,
    context_id: &str,
    deducted_cost: Option<scp_protocol::economy::types::Amount>,
) {
    let Some(a) = auth else {
        return;
    };
    // Capture splits the provider-driven async half (`capture_and_verify_paid_action`,
    // NO state borrow — awaited with the cell free) from the field-narrowed sync
    // surfacing (`surface_paid_action_receipt`, supplied the two Class-C fields
    // from a non-persisting `ClassCMut` view). The coalesced persist is driven by
    // the actor run loop on `Outcome::ok_mutated`.
    match deps.domains.economy.capture_and_verify_paid_action(a).await {
        Ok(Some(receipt)) => {
            let mut view = cell.class_c_view();
            // The two disjoint Class-C `&mut` fields are taken SEQUENTIALLY through
            // the view inside `surface_paid_action_receipt`'s own field-narrowed
            // sub-calls; pass them one at a time so no two view accessors overlap.
            deps.domains.economy.emit_payment_received_event(
                view.receive_buffer_mut(),
                deps,
                &receipt,
                context_id,
            );
            scp_runtime_core::context::shared::economy::record_payment_receipt(
                view.payment_receipts_mut(),
                &receipt,
            );
        }
        Ok(None) => {}
        Err(e) => {
            // H8: do NOT rollback budget — service was delivered.
            tracing::warn!(
                context_id,
                "payment capture failed after successful send: {e}"
            );
            // H19: surface the capture failure as a local `ContextEvent` (no durable
            // Merkle leaf — per-payee, non-convergent; ADR-051 §6 / phase-2.md §2).
            record_payment_capture_failure(
                cell.class_c_view().receive_buffer_mut(),
                deps,
                context_id,
                "send_message",
                sender_did,
                &e.to_string(),
                deducted_cost,
            );
        }
    }
}

/// Surface a `PaymentCaptureFailed` as a local `ContextEvent` (receive-buffer
/// push + `event_tx` notification). Actor-shape inline replacement for
/// `manager_methods::record_payment_capture_failure`.
///
/// Per ADR-051 §6 / the phase-2.md ADR-011 amendment exclusion taxonomy §2, the
/// payment receipts (`PaymentReceived` / `PaymentCaptureFailed`) are per-payee,
/// non-convergent events appended by their payee alone — they are excluded from
/// the canonical Merkle log so two honest members derive the same
/// `event_log_merkle_root` (§9.9.3). The former durable
/// `EventType::PaymentCaptureFailed` append (and its `checkpoint_events_since`
/// increment) is removed; the `ContextEvent::PaymentCaptureFailed` emission
/// below is the sole surfacing of a capture failure.
#[allow(clippy::too_many_arguments)]
fn record_payment_capture_failure(
    receive_buffer: &mut scp_protocol::context::membership::ReceiveBuffer,
    deps: &ActorDeps,
    context_id: &str,
    action: &str,
    actor_did: &DID,
    error_msg: &str,
    cost: Option<scp_protocol::economy::types::Amount>,
) {
    let event = ContextEvent::PaymentCaptureFailed {
        action: action.to_owned(),
        actor_did: actor_did.clone(),
        error: error_msg.to_owned(),
        cost: cost.map(scp_protocol::economy::types::Amount::value),
    };
    deps.emit_event_into(receive_buffer, event, context_id);
}

// ---------------------------------------------------------------------------
// 12. finalize_send
// ---------------------------------------------------------------------------

/// Computes and caches the sender's participation record after a send.
/// Factored out of [`finalize_send`] to keep that function within the line
/// budget; pure bookkeeping with no error path (a missing Merkle root or a
/// zero-count record is simply not cached).
fn record_send_participation(
    view: &mut ClassCMut,
    deps: &ActorDeps,
    context_id: &str,
    context_id_bytes: &[u8; 32],
    sender_did: &DID,
    send_events: &[scp_event_log::Event],
    now: u64,
) {
    let send_merkle = deps
        .event_log
        .event_log_merkle_root(context_id_bytes)
        .unwrap_or([0u8; 32]);
    if !send_events.is_empty()
        && let Ok(record) = scp_protocol::trust::participation::compute_participation_record(
            send_events,
            sender_did.as_ref(),
            context_id,
            send_merkle,
            now,
            // attestation_count is a credential-layer, verifier-relative fact
            // (§7.3.2); this messaging path gates only on participation_count and
            // has no attestation-cache access, so it passes an empty accessible-
            // attestation set (count 0) by design — NOT a stub.
            &[],
        )
        && record.participation_count > 0
    {
        view.governance_class_c_mut()
            .participation_cache_mut()
            .insert(sender_did.to_string(), record);
    }
}

/// Pushes a `MessageSent` event, appends to the event log, runs
/// consequence enforcement, and persists. Actor-shape: no relock
/// dance — `state` is borrowed throughout.
///
/// Sync — no await points in the actor body. The caller (`send_message`)
/// stays `async` because it threads through escrow / transport awaits
/// before `finalize_send`.
///
/// `token` carries the ADR-049 §9 deferred-persist obligation for this send
/// (BLACK-001): it is `Some` when a paid send burned a spending-UCAN nonce in
/// Phase 1 (`enforce_send_economy` mutated the actor-owned
/// `spending_nonce_tracker`, Class S monotonic state that does NOT survive an
/// actor crash), and `None` for a free / non-spending send. When `Some`, the
/// final persist is the token's FAIL-CLOSED `commit`: a persist failure returns
/// [`ContextError::PersistenceFailed`] so the paid send is NOT acknowledged
/// while its nonce-consume is unpersisted, exactly mirroring the outlet-invoke
/// path in `reserve_outlet_economy`. When `None`, the persist stays best-effort
/// (Class C) — the common path is not regressed. The token is consumed on EVERY
/// path `finalize_send` can take (the TTL-expiry arm commits it too — a late TTL
/// expiry must still persist the burned nonce, keep-direction).
///
/// # Sequence-rollback ownership (ADR-049 §9, round-9 leak fix)
///
/// `finalize_send` OWNS the per-sender sequence rollback on ALL of its error
/// exits — the TTL early-return below and the final persist failure (in
/// `persist_finalized_send`). (The former FIRST `MessageSent` durable-append
/// rollback site is gone: per ADR-051 §6 / the phase-2.md ADR-011 amendment
/// exclusion taxonomy §2, `MessageSent` is a per-author, non-convergent event
/// excluded from the canonical Merkle log — there is no durable append to fail,
/// so the local `ContextEvent::MessageSent` emission below is now the sole
/// surfacing of a send.) The
/// `send_message` caller deliberately does NOT roll the sequence back when
/// `finalize_send` returns `Err`: doing so would double-revert, a `+1`
/// reservation undone by a `−2` via `saturating_sub`, leaving a per-sender gap
/// that a receiver reads as a `SequenceGapForceClose`. A broadcast publish
/// reserves NO per-sender sequence (`sequence` is 0 and `next_sequence_number`
/// was never called), so rolling back would spuriously decrement the
/// publisher's counter — every rollback is therefore gated on `!is_broadcast`.
/// The escrow hold + economy ticket are voided by the caller (they are still
/// alive — finalize did not commit them); only the sequence is the caller's
/// deferred responsibility, discharged here.
///
/// # Errors
///
/// The [`ContextError`] of the TTL check or of the final persist, after the
/// per-sender sequence is rolled back.
#[allow(clippy::too_many_arguments)]
pub async fn finalize_send(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    context_id_bytes: &[u8; 32],
    sender_did: &DID,
    sequence: u64,
    payload: &[u8],
    signer: MessageSigner<'_>,
    token: Option<ClassSCommitToken>,
    is_broadcast: bool,
) -> Result<(), ContextError> {
    // M12: `MessageSent` is no longer a durable Merkle leaf — per ADR-051 §6 /
    // the phase-2.md ADR-011 amendment exclusion taxonomy §2 it is a per-author,
    // non-convergent event surfaced only as the local `ContextEvent::MessageSent`
    // emitted below. The former pre-consequence durable append (and its
    // sequence-rollback-on-append-failure) is removed so two honest members
    // derive the same `event_log_merkle_root` (§9.9.3).

    // Phase 3 reacquire-and-mutate is unnecessary in the actor model;
    // the actor owns state for the duration of the command. We DO
    // re-check the lifecycle state — a TTL expiry could land between
    // Phase 1 and finalize within the same command if the actor's TTL
    // arm fires (Phase 2A.9 wires this). For Phase 2A.7 this matches
    // the legacy contract: rollback the sequence number and exit. The
    // handle read goes through the Class-C view (its borrow ends before the
    // shared-`&` token commit below).
    if state::require_active(cell.class_c_view().handle_mut()).is_err() {
        // Only encrypted sends reserved a sequence (broadcast publishes carry 0
        // and never call `next_sequence_number`) — broadcast must not roll back.
        if !is_broadcast {
            cell.class_c_view()
                .membership_class_c_mut()
                .rollback_sequence_number(sender_did);
        }
        // A spending-UCAN nonce burned in Phase 1 stays CONSUMED (a late TTL
        // expiry must not freshen it); commit its deferred token so it persists
        // fail-closed — a crash before coalesce cannot roll the consume back
        // (ADR-049 §9 Class S, keep-direction). A free send carries no token. The
        // token's `commit` takes a SHARED `&PerContextState` (via `&*cell`).
        if let Some(t) = token {
            t.commit(cell, deps, context_id).await?;
        }
        return Ok(());
    }

    let now = deps.clock.now_secs();
    // ADR-049 §9 (RED-CS3): `true` when consequence enforcement performs a
    // downward-authorization mutation (a capability suspension or an `AssignRole`
    // demotion), so the final persist is upgraded to fail-closed (keep-direction)
    // — a coalesce-window crash must not lose the mutation. Bound from the view
    // block below so the value is set exactly once, then folded into a token
    // obligation (free branch only) at the persist site.
    // The GROW methods arm this sink directly when a downward-auth mutation is
    // applied (GAP-A: arming is coupled to the mutation, not a separate call). It
    // is owned here at the cell boundary and reconciled with the send's nonce
    // `token` below.
    let mut downward_auth_sink: Option<ClassSCommitToken> = None;
    // Class-C field mutations run through the non-persisting view (coalesced —
    // the run loop persists on `mutated`); the view borrow ends (NLL) before the
    // cell-taking checkpoint-broadcast + fail-closed persist below.
    {
        let mut view = cell.class_c_view();
        let sent_event = ContextEvent::MessageSent {
            sender_did: sender_did.clone(),
            sequence_number: sequence,
            payload: payload.to_vec(),
        };
        deps.emit_event_into(view.receive_buffer_mut(), sent_event, context_id);

        // Consequence enforcement.
        let (send_events, convergent_now) = deps
            .domains
            .governance
            .event_log_entries_for_consequences_after_side_effect(
                view.receive_buffer_mut(),
                context_id,
                now,
                &*deps.event_log,
            );
        let consequence_rules: Vec<ConsequenceRule> = view
            .governance_class_c_mut()
            .consequence_rules_mut()
            .clone();
        let send_triggered = evaluate_consequence_rules(
            &consequence_rules,
            &send_events,
            sender_did.as_ref(),
            now,
            convergent_now,
        );
        {
            let mut split = view.consequence_split();
            // ADR-049 §9 (RED-CS3): a downward-auth mutation (a
            // `suspended_capabilities` GROW or an `AssignRole` role-assignment
            // replacement) ARMS `downward_auth_sink` via the GROW method itself.
            // When armed, the final persist below is upgraded to fail-closed so the
            // mutation is durable before this send acks.
            let _ = deps
                .domains
                .governance
                .enforce_triggered_consequences(
                    &mut split,
                    &scp_runtime_core::context::shared::governance::EnforceConsequencesCtx {
                        context_id,
                        member_did: sender_did,
                        now,
                        triggered: &send_triggered,
                        rules: &consequence_rules,
                        clock: &*deps.clock,
                        event_log: &*deps.event_log,
                        event_tx: deps.event_tx.as_ref(),
                    },
                    &mut downward_auth_sink,
                )
                .await;
        }

        // Participation record (#1530).
        record_send_participation(
            &mut view,
            deps,
            context_id,
            context_id_bytes,
            sender_did,
            &send_events,
            now,
        );

        // Checkpoint tracking (§9.9.3).
        *view.checkpoint_events_since_mut() += 1;
    }
    create_and_broadcast_checkpoint_if_due(cell, deps, context_id, sender_did, signer, now).await;

    // Reconcile the GROW-armed `downward_auth_sink` with the send's nonce `token`
    // so EXACTLY ONE fail-closed persist is owed on every branch (ADR-049 §9,
    // RED-CS3):
    // - FREE branch (`token.is_none()`): the armed sink token IS the obligation —
    //   pass it straight through.
    // - PAID branch (`token.is_some()`): the nonce `token` already owes a
    //   fail-closed `commit` that covers the same GROW (one persist makes the whole
    //   in-memory state durable). An armed sink token here is genuinely REDUNDANT;
    //   it is subsumed by the nonce token (consuming it without a second persist).
    let downward_auth_obligation = match (downward_auth_sink, token.is_some()) {
        (Some(sink_token), false) => Some(sink_token),
        (Some(sink_token), true) => {
            // The nonce token's commit covers this GROW — subsume the redundant one.
            sink_token.subsume(context_id);
            None
        }
        (None, _) => None,
    };

    persist_finalized_send(
        cell,
        deps,
        context_id,
        sender_did,
        token,
        is_broadcast,
        downward_auth_obligation,
    )
    .await
}

/// Creates a consistency checkpoint when due (§9.9.3 thresholds) and, when one
/// is produced, broadcasts it to peers via [`send_checkpoint`] so they can
/// detect relay equivocation (§23.7).
///
/// Factored out of [`finalize_send`] to keep that function within the clippy
/// line budget. The local retention (pushing into the view's `checkpoints`)
/// happens inside `create_checkpoint_if_due_view`; the broadcast is
/// **best-effort** — a
/// transport failure is logged but never rolls back the just-completed
/// application send, because the checkpoint is an independent
/// consistency-monitoring artifact, not part of the message's delivery
/// guarantee. An agent-persona send builds no checkpoint, because a
/// checkpoint is stamped `#active` and only the `#active` key may sign it.
/// A refused or timed-out checkpoint sign is logged the same way
/// and leaves the §9.9.3 thresholds armed, so the next send retries it; the
/// checkpoint fields change only after the signature exists.
async fn create_and_broadcast_checkpoint_if_due(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    sender_did: &DID,
    signer: MessageSigner<'_>,
    now: u64,
) {
    // A checkpoint is stamped `#active` (ADR-039), so only the `#active` key may
    // sign it: the key comes out of the same variant as the stamp. After an
    // agent-persona send the §9.9.3 thresholds stay armed, and the next
    // `#active` operation builds the due checkpoint.
    let MessageSigner::Active(signer) = signer else {
        return;
    };
    // Build + retain the checkpoint through the non-persisting Class-C view
    // (coalesced — the run loop persists on `mutated`). The `&mut view` borrow
    // ends before the shared-`&` `send_checkpoint` read below (NLL).
    let due_checkpoint = {
        let mut view = cell.class_c_view();
        let broadcast_context_is_none = view.broadcast_class_c_mut().is_none();
        let mls_epoch = view.epoch_mut().mls_epoch;
        scp_runtime_core::context::shared::queries::create_checkpoint_if_due_view(
            &mut view,
            context_id,
            broadcast_context_is_none,
            mls_epoch,
            sender_did,
            signer,
            now,
            &*deps.event_log,
        )
        .await
    };
    let due_checkpoint = match due_checkpoint {
        Ok(cp) => cp,
        Err(e) => {
            tracing::warn!(
                context_id,
                error = %e,
                "consistency checkpoint not created: signing failed (best-effort; \
                 send not rolled back; retried on the next send) (§9.9.3)"
            );
            return;
        }
    };
    // ADR-049 PR-7: `send_checkpoint` now takes `&mut ClassSCell` (Send) and seals
    // on the actor crypto view; `cell` is free here (the `due_checkpoint` view
    // borrow above ended) and this is its last use.
    if let Some(checkpoint) = due_checkpoint
        && let Err(e) =
            send_checkpoint(deps, cell, context_id, sender_did, signer, &checkpoint).await
    {
        tracing::warn!(
            context_id,
            error = %e,
            "failed to broadcast consistency checkpoint to peers (best-effort; \
             send not rolled back) (§9.9.3)"
        );
    }
}

/// Final persist step of [`finalize_send`], factored out so the success body
/// stays within the line budget. ADR-049 §9 Class S vs Class C: a paid send
/// that committed a spending-UCAN nonce MUST persist fail-closed (a best-effort
/// persist would let a crash in the ≤50ms coalesce window roll the consume back
/// after the caller saw success — replay / double-spend); the free path keeps
/// best-effort (not regressed).
///
/// This is the LAST of [`finalize_send`]'s rollback sites (the persist-failure
/// path); it shares the single sequence-rollback ownership invariant documented
/// on [`finalize_send`] (gated `!is_broadcast`, no caller double-revert).
///
/// `downward_auth_obligation` (ADR-049 §9, RED-CS3): a fail-closed-persist token
/// minted ONLY on the FREE-send branch when this send's consequence enforcement
/// performed a downward-authorization mutation (a `suspended_capabilities` GROW or
/// an `AssignRole` role-assignment replacement). On the PAID branch the
/// downward-auth mutation rides the nonce `token`'s own fail-closed `commit` (one
/// persist covers all in-memory state), so `finalize_send` mints no separate
/// obligation there and this is `None`. The free path commits this token to upgrade
/// from best-effort to fail-closed so a coalesce-window crash cannot silently
/// re-grant removed authority. The token carrier (vs. the prior `bool`) makes a
/// populated-but-undischarged obligation a Drop-guard PANIC in debug/CI.
async fn persist_finalized_send(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    sender_did: &DID,
    token: Option<ClassSCommitToken>,
    is_broadcast: bool,
    downward_auth_obligation: Option<ClassSCommitToken>,
) -> Result<(), ContextError> {
    match token {
        // Paid send: commit the deferred nonce token — its `commit` performs the
        // fail-closed persist (ADR-049 §9 Class S, keep-direction) of ALL in-memory
        // state, so a downward-auth mutation applied on this send is already covered
        // (no separate obligation is minted on this branch, so
        // `downward_auth_obligation` is `None` here). The token's `commit` takes a
        // SHARED `&PerContextState` (via `&*cell`). On failure roll the reserved
        // sequence back through the Class-C view (this fn owns that rollback; the
        // caller does not double-revert) and surface the error.
        Some(t) => {
            debug_assert!(
                downward_auth_obligation.is_none(),
                "paid send mints no separate downward-auth obligation — the nonce \
                 token's commit covers the GROW",
            );
            if let Err(e) = t.commit(cell, deps, context_id).await {
                if !is_broadcast {
                    cell.class_c_view()
                        .membership_class_c_mut()
                        .rollback_sequence_number(sender_did);
                }
                return Err(e);
            }
        }
        // Free / non-spending send: best-effort persist (Class C — not regressed)
        // UNLESS this send applied a downward-auth mutation (a capability
        // suspension or an `AssignRole` demotion), in which case the downward-auth
        // obligation's token commits fail-closed (ADR-049 §9, keep-direction).
        None => {
            if let Some(obligation) = downward_auth_obligation {
                obligation.commit(cell, deps, context_id).await?;
            } else {
                persist_state_best_effort(cell, deps, context_id).await;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 13. decrypt_and_dispatch
// ---------------------------------------------------------------------------

/// Decrypts an incoming envelope and dispatches management/control
/// messages.
///
/// It does not advance the anti-replay floor. The only caller,
/// [`deliver_incoming`], advances it after the inner envelope verifies.
/// A `SenderKeyRequest` from an identity in `denied` gets no answer (spec 09
/// §9.16.10: the read-revoked identities).
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the context has no MLS group, the
/// envelope fails to open, the application message's MLS sender is the local
/// DID, or a sender-key management message fails to decode, bind, answer or
/// open.
/// Errors from the sender's epoch floor and the identity wrapping key pass
/// through unchanged.
pub async fn decrypt_and_dispatch<S: std::hash::BuildHasher + Sync>(
    deps: &ActorDeps,
    crypto_state: Option<&mut scp_runtime_core::context::actor::state::ContextCryptoState>,
    context_id: &str,
    context_id_bytes: &[u8; 32],
    encrypted_blob: &[u8],
    denied: &std::collections::HashSet<String, S>,
) -> Result<Dispatched, ContextError> {
    let decrypt_start = std::time::Instant::now();
    // ADR-049 PR-7 (SCP-CRYPTOMOVE-001): open through the actor's OWNED
    // field-granular Class-C `&mut ContextCryptoState` (driven from
    // `deliver_incoming`'s `ClassCMut` view) — byte-identical to the deleted
    // provider `open` twin (the 16 golden tests hold). A KeyResponse opens
    // through `NodeMlsFactory::open_incoming_sender_key` (public sender and
    // epoch checks, then the owning identity's wrapping key in custody); the
    // sender-key INSTALL,
    // however, now writes to the ACTOR-owned `cs.sender_key_store.set_unchecked`
    // (the provider store is empty on a taken context — see the KeyResponse arm
    // below), and `local_did` is likewise retained. A `None` crypto
    // state means a context with no MLS group (a broadcast context, which never
    // reaches this MLS-decrypt path — its receive path is author-signed) — fail
    // closed, matching the deleted provider `open`'s "no MLS group" error.
    let cs = crypto_state.ok_or_else(|| {
        ContextError::CryptoFailed(
            "no MLS crypto state for decrypt (context has no group)".to_string(),
        )
    })?;
    let open_result = cs.open(context_id_bytes, context_id, encrypted_blob)?;
    scp_runtime_types::metrics::record_decrypt_duration(decrypt_start.elapsed());

    match open_result {
        scp_protocol::context::builder::OpenResult::Application(env) => {
            // `open()` decrypts and surfaces `env.receive_floor`; the caller
            // advances the Supervisor-owned anti-replay floor only after the
            // inner envelope verifies (`deliver_incoming`).
            //
            // The receive-side overshoot ceiling reads `sender_epochs[sender]`,
            // which also holds the local scalar keyed by `local_did`. An
            // application message whose MLS sender is the local DID would read
            // and advance that local entry, so it is rejected. This also rejects
            // a second device of the same identity; multi-device receive needs
            // the map split first.
            if env.sender_did.as_str() == deps.crypto.local_did() {
                return Err(ContextError::CryptoFailed(
                    "application message from own DID".to_owned(),
                ));
            }
            Ok(Dispatched::Envelope(env))
        }
        scp_protocol::context::builder::OpenResult::Commit {
            committer_did,
            leaf_dids,
        } => Ok(Dispatched::Commit {
            committer_did,
            leaf_dids,
        }),
        scp_protocol::context::builder::OpenResult::Control => Ok(Dispatched::Handled),
        scp_protocol::context::builder::OpenResult::Management {
            sender_did,
            payload,
        } => {
            tracing::debug!(sender_did = %sender_did, context_id = %context_id, "received MLS-wrapped management message");
            // ADR-049 PR-7 (SCP-CRYPTOMOVE-001) §9.16.2: a management payload is a
            // `SenderKeyDistributionMessage`. Branch on its variant — a PULL
            // REQUEST is ANSWERED on the actor's OWNED crypto state (the answer
            // HPKE-seals to the requester's EPHEMERAL wrapping key, so no signing
            // key is needed — a clean receive-side answer); a RESPONSE is the
            // push-distribution install path.
            let dist = scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::from_bytes(
                &payload,
            )
            .map_err(|e| ContextError::CryptoFailed(format!("distribution message decode: {e}")))?;
            match dist {
                scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::KeyRequest(
                    request,
                ) => {
                    let (request_bytes, requester_pk) =
                        bind_sender_key_request(deps, &request, &sender_did)?;
                    // `denied` holds the read-revoked identities (§9.16.10); the
                    // §9.16.6 Mitigation-1 membership gate on the MLS group tree
                    // is the Sybil defense.
                    let now_secs = deps.clock.now_secs();
                    if let Some(sealed) = cs.handle_sender_key_request(
                        context_id_bytes,
                        deps.crypto.local_did(),
                        now_secs,
                        &request_bytes,
                        requester_pk.as_bytes(),
                        denied,
                    )? {
                        // Queue the answer, sealed to the request's ephemeral
                        // wrapping key, for MLS-wrap + transmit by
                        // `drain_and_deliver_sender_keys` after the Class-C view
                        // drops (in `handle_deliver_incoming`). It replaces every
                        // answer queued to the requester at this or an earlier
                        // epoch, so a request flood keeps one (spec 09 §9.16.9).
                        // A blocked requester returns `None` (§9.16.2 silent
                        // drop) — nothing queued.
                        let epoch = cs.sender_key_epoch;
                        scp_runtime_core::context::actor::state::ContextCryptoState::enqueue_answer(
                            &mut cs.pending_distributions,
                            sender_did.clone(),
                            request.wrapping_pubkey.as_bytes().to_vec(),
                            epoch,
                            sealed,
                        );
                    }
                    Ok(Dispatched::Handled)
                }
                scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::KeyResponse(
                    response,
                ) => {
                    // ADR-049 PR-6 GATE-BEFORE-INSTALL + PR-7 install-onto-ACTOR
                    // fix. `open_incoming_sender_key` checks the response's
                    // public sender and epoch (against the floor read here)
                    // before any custody call, then the owning identity's
                    // wrapping key agrees in custody (spec 09 §9.16.1; with no
                    // key loaded it fails closed, and a custody failure or
                    // timeout surfaces as `ContextError::Custody`) and HPKE opens
                    // the authenticated `(key, epoch)`. The authoritative Class-M
                    // registry then advances the floor FAIL-CLOSED (re-checking
                    // monotonicity + the poisoning ceiling under its entry
                    // guard) BEFORE install; the install writes to the ACTOR's
                    // OWNED `cs.sender_key_store`. The provider store is EMPTY on
                    // a taken (actor-owned) context, so the former
                    // `deps.crypto.set_sender_key_unchecked` was a silent no-op —
                    // the latent bug this fixes (D1 close, fail-safe ordering
                    // preserved).
                    //
                    // A response at the floor itself can be a duplicate: the
                    // sender removes a distribution from its queue only after a
                    // relay accepts it, so a crash between the accept and the
                    // removal publishes it again (spec 09 §9.16.9). It is opened
                    // against the window one below the floor and handled with
                    // no change when its key is the key installed at the floor;
                    // with another key it stays refused.
                    let (sender_key, epoch, at_floor) =
                        open_key_response(deps, context_id_bytes, &sender_did, &response).await?;
                    // An epoch at the floor does not advance it; every other
                    // epoch passes the registry gate before the store is read
                    // or written.
                    if !at_floor {
                        deps.supervisor.check_and_advance_sender_epoch(
                            context_id_bytes,
                            &sender_did,
                            epoch,
                            scp_protocol::crypto::sender_keys::MAX_EPOCH_ADVANCE,
                        )?;
                    }
                    let ctx_id_hex = hex::encode(context_id_bytes);
                    if at_floor {
                        return at_floor_disposition(
                            cs.sender_key_store.get(&ctx_id_hex, &sender_did),
                            &sender_key,
                            epoch,
                            &sender_did,
                        );
                    }
                    cs.sender_key_store
                        .set_unchecked(&ctx_id_hex, &sender_did, sender_key);
                    Ok(Dispatched::Handled)
                }
                other => Err(ContextError::CryptoFailed(format!(
                    "unexpected sender-key distribution variant on the receive path: {other:?}"
                ))),
            }
        }
    }
}

/// Opens a received `KeyResponse` against the sender's epoch floor and
/// returns the key, its epoch, and whether that epoch equals the floor. A
/// response at the floor is opened against the window one below it, so a
/// re-delivered distribution opens (spec 09 §9.16.9); the caller decides its
/// disposition. The wrapping key is dropped before return.
///
/// # Errors
///
/// [`ContextError`] from the floor read, the custody wrapping key, or
/// `open_incoming_sender_key`.
async fn open_key_response(
    deps: &ActorDeps,
    context_id_bytes: &[u8; 32],
    sender_did: &str,
    response: &scp_protocol::crypto::sender_keys::SenderKeyResponse,
) -> Result<(scp_protocol::crypto::sender_keys::SenderKey, u64, bool), ContextError> {
    let floor = deps
        .supervisor
        .sender_epoch_floor(context_id_bytes, sender_did)?;
    let at_floor = floor > 0 && response.epoch == floor;
    let wrapping = deps.my_wrapping_key()?;
    let (sender_key, epoch) =
        scp_runtime_core::crypto::mls::provider::NodeMlsFactory::open_incoming_sender_key(
            &wrapping,
            context_id_bytes,
            sender_did,
            response,
            if at_floor { floor - 1 } else { floor },
        )
        .await?;
    drop(wrapping);
    Ok((sender_key, epoch, at_floor))
}

/// The disposition of a `KeyResponse` whose epoch equals the floor: a
/// re-delivered distribution of the installed key is handled with no change,
/// and any other key at the floor is refused (spec 09 §9.16.9).
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when no key is installed for the sender or
/// the installed key differs from `received`.
fn at_floor_disposition(
    installed: Option<&scp_protocol::crypto::sender_keys::SenderKey>,
    received: &scp_protocol::crypto::sender_keys::SenderKey,
    epoch: u64,
    sender_did: &str,
) -> Result<Dispatched, ContextError> {
    let same_key = installed.is_some_and(|installed| {
        bool::from(subtle::ConstantTimeEq::ct_eq(
            installed.as_bytes().as_slice(),
            received.as_bytes().as_slice(),
        ))
    });
    if same_key {
        Ok(Dispatched::Handled)
    } else {
        Err(ContextError::CryptoFailed(format!(
            "sender key distribution: epoch {epoch} from {sender_did} \
             equals the floor with another key"
        )))
    }
}

/// Binds a received §9.16.2 sender-key PULL request to its MLS-authenticated
/// sender for [`decrypt_and_dispatch`], and returns the request's bytes and
/// the requester's `#active` verification key for the actor answer.
///
/// BLACK-P7-1 (identity binding): the actor answer gates BOTH membership
/// (§9.16.6 Mitigation-1) and the block list on `request.requester_did`, a
/// PAYLOAD field. It MUST equal the MLS-authenticated `sender_did`, or a
/// member could request under a DIFFERENT member's identity: e.g. a BLOCKED
/// member naming an unblocked one to pass the membership + block gates, then
/// receiving the sender key sealed to their OWN ephemeral wrapping key. The
/// requester public key the request signature is verified against is ALSO
/// resolved from `sender_did`, so the gated DID, the authenticated DID, and the
/// signing key are one and the same.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when `requester_did` differs from
/// `sender_did`, when the requester's `#active` key does not resolve, or when
/// the request does not re-serialize.
fn bind_sender_key_request(
    deps: &ActorDeps,
    request: &scp_protocol::crypto::sender_keys::SenderKeyRequest,
    sender_did: &str,
) -> Result<(Vec<u8>, ed25519_dalek::VerifyingKey), ContextError> {
    if request.requester_did != sender_did {
        return Err(ContextError::CryptoFailed(
            "sender-key request requester_did does not match the MLS-authenticated sender"
                .to_string(),
        ));
    }
    // The request's Ed25519 signature is by the requester (== MLS-authenticated
    // `sender_did`) over its ephemeral wrapping key. MLS already authenticated
    // `sender_did`; the request signature additionally binds the ephemeral key,
    // so resolve the requester's Active verification key to check it.
    let requester_pk = (deps.key_resolver)(&DID(sender_did.to_owned()), SigningKeyId::Active)
        .ok_or_else(|| {
            ContextError::CryptoFailed(format!(
                "cannot resolve requester public key for {sender_did}"
            ))
        })?;
    // The actor answer takes the request as bytes (byte-identical to the
    // retained oracle); re-serialize the parsed request.
    let request_bytes = rmp_serde::to_vec_named(request)
        .map_err(|e| ContextError::CryptoFailed(format!("request re-serialization: {e}")))?;
    Ok((request_bytes, requester_pk))
}

// ---------------------------------------------------------------------------
// 14. validate_and_drain_timeouts
// ---------------------------------------------------------------------------

/// Validates timestamp and sequence, then drains timed-out gaps.
///
/// `downward_auth_sink` (ADR-049 §9, RED-CS3): a `&mut Option<ClassSCommitToken>`
/// POPULATED with a fail-closed-persist obligation if draining a timed-out gap
/// runs consequence enforcement that performs a downward-authorization mutation (a
/// capability suspension or an `AssignRole` demotion), so the cell-holding caller
/// commits it fail-closed.
pub async fn validate_and_drain_timeouts(
    view: &mut ClassCMut<'_>,
    deps: &ActorDeps,
    context_id: &str,
    inner: &scp_protocol::envelope::inner::InnerEnvelope,
    now_ms: u64,
    downward_auth_sink: &mut Option<ClassSCommitToken>,
) -> Result<SequenceCheck, ContextError> {
    // Timestamp validation first.
    let tv = scp_protocol::envelope::validation::TimestampValidator::default();
    tv.validate(inner, now_ms)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;

    // Sequence check: replay detection + gap detection (§9.8.5).
    let check = view
        .sequence_tracker_mut()
        .validate(inner)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;

    // Drain timed-out gaps. `drain_timed_out_gaps` bundles the simultaneous
    // `&mut reorder_buffer` + `&sequence_tracker` borrow internally.
    // ADR-056: canonical digest, not a re-hash of the hex id.
    let context_id_bytes = state::context_id_to_bytes(context_id);
    let timed_out = view.drain_timed_out_gaps(now_ms);
    for (gap_info, messages) in timed_out {
        let gap_event = ContextEvent::SequenceGapDetected {
            sender_did: DID(gap_info.sender_did.clone()),
            expected_sequence: gap_info.expected_sequence,
            first_delivered_sequence: gap_info.first_buffered_sequence,
            reason: format!("{:?}", gap_info.reason),
        };
        deps.emit_event_into(view.receive_buffer_mut(), gap_event, context_id);
        for msg in &messages {
            // Re-check membership and capability.
            if !view.membership_class_c_mut().contains(&msg.sender_did)
                || !view
                    .role_state_class_c_mut()
                    .member_has_capability(&msg.sender_did, &Capability::MessagesWrite)
            {
                continue;
            }
            view.sequence_tracker_mut().advance(
                &msg.inner.context_id,
                &msg.sender_did,
                msg.inner.sequence,
                msg.inner.timestamp,
            );
            let event_name = deliver_plaintext_or_announcement(
                view,
                &msg.sender_did,
                &msg.plaintext,
                context_id,
                deps.event_tx.as_ref(),
            );
            // The GROW arms `downward_auth_sink` directly (no separate
            // `note_downward_auth` call to forget — GAP-A closed).
            let _ = run_buffered_post_delivery(
                view,
                downward_auth_sink,
                context_id,
                &context_id_bytes,
                &msg.sender_did,
                event_name,
                // Dormant: `event_name` here is always `None`
                // (`deliver_plaintext_or_announcement` never appends on
                // receive), so this committer-copied timestamp is not yet
                // consumed. Live only once cross-member leaf replication lands
                // (ADR-051). See `run_buffered_post_delivery`'s param doc.
                msg.inner.timestamp / 1000,
                &*deps.clock,
                &*deps.event_log,
                deps.event_tx.as_ref(),
                &deps.domains,
            )
            .await;
        }
    }

    Ok(check)
}

// ---------------------------------------------------------------------------
// 15. buffer_ahead_message
// ---------------------------------------------------------------------------

/// Buffers an out-of-order message that arrived ahead of expected
/// sequence. Force-delivers oldest gap on overflow.
///
/// `downward_auth_sink` (ADR-049 §9, RED-CS3): a `&mut Option<ClassSCommitToken>`
/// POPULATED with a fail-closed-persist obligation if a force-drained gap message
/// runs consequence enforcement that performs a downward-authorization mutation (a
/// capability suspension or an `AssignRole` demotion), so the cell-holding caller
/// commits it fail-closed.
#[allow(clippy::too_many_arguments)]
pub async fn buffer_ahead_message(
    view: &mut ClassCMut<'_>,
    deps: &ActorDeps,
    context_id: &str,
    inner: &scp_protocol::envelope::inner::InnerEnvelope,
    sender_did: &str,
    plaintext: &[u8],
    now_ms: u64,
    downward_auth_sink: &mut Option<ClassSCommitToken>,
) {
    let buffered_msg = scp_protocol::envelope::validation::BufferedMessage {
        inner: inner.clone(),
        sender_did: sender_did.to_owned(),
        plaintext: plaintext.to_vec(),
        received_at: now_ms,
    };

    if let Some((mut gap_info, messages)) = view.reorder_buffer_mut().buffer(buffered_msg) {
        // ADR-056: canonical digest, not a re-hash of the hex id.
        let context_id_bytes = state::context_id_to_bytes(context_id);
        let expected = view
            .sequence_tracker_mut()
            .expected_sequence(context_id, sender_did)
            .unwrap_or(1);
        gap_info.expected_sequence = expected;

        let gap_event = ContextEvent::SequenceGapDetected {
            sender_did: DID(gap_info.sender_did.clone()),
            expected_sequence: gap_info.expected_sequence,
            first_delivered_sequence: gap_info.first_buffered_sequence,
            reason: format!("{:?}", gap_info.reason),
        };
        deps.emit_event_into(view.receive_buffer_mut(), gap_event, context_id);

        for msg in &messages {
            if !view.membership_class_c_mut().contains(&msg.sender_did)
                || !view
                    .role_state_class_c_mut()
                    .member_has_capability(&msg.sender_did, &Capability::MessagesWrite)
            {
                continue;
            }
            view.sequence_tracker_mut().advance(
                &msg.inner.context_id,
                &msg.sender_did,
                msg.inner.sequence,
                msg.inner.timestamp,
            );
            let event_name = deliver_plaintext_or_announcement(
                view,
                &msg.sender_did,
                &msg.plaintext,
                context_id,
                deps.event_tx.as_ref(),
            );
            // The GROW arms `downward_auth_sink` directly (no separate
            // `note_downward_auth` call to forget — GAP-A closed).
            let _ = run_buffered_post_delivery(
                view,
                downward_auth_sink,
                context_id,
                &context_id_bytes,
                &msg.sender_did,
                event_name,
                // Dormant: `event_name` here is always `None`
                // (`deliver_plaintext_or_announcement` never appends on
                // receive), so this committer-copied timestamp is not yet
                // consumed. Live only once cross-member leaf replication lands
                // (ADR-051). See `run_buffered_post_delivery`'s param doc.
                msg.inner.timestamp / 1000,
                &*deps.clock,
                &*deps.event_log,
                deps.event_tx.as_ref(),
                &deps.domains,
            )
            .await;
        }
    }
}

// ---------------------------------------------------------------------------
// 16. deliver_message_and_drain_buffered
// ---------------------------------------------------------------------------

/// Delivers an in-order message and drains the consecutive buffered messages.
///
/// It advances the tracker and pushes the event for each message.
/// Returns `true` when the message was consumed as a pseudonym
/// announcement (internal protocol message).
///
/// `downward_auth_sink` (ADR-049 §9, RED-CS3): a `&mut Option<ClassSCommitToken>`
/// POPULATED with a fail-closed-persist obligation if this delivery (or any
/// consecutively-drained buffered message) runs consequence enforcement that
/// performs a downward-authorization mutation (a capability suspension or an
/// `AssignRole` demotion), so the cell-holding caller commits the mutated state
/// fail-closed (keep-direction).
///
/// # Errors
///
/// [`ContextError::MemberNotFound`] or [`ContextError::PermissionDenied`] when
/// the sender may not deliver, and the error of a failed delivery step.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub async fn deliver_message_and_drain_buffered(
    view: &mut ClassCMut<'_>,
    deps: &ActorDeps,
    context_id: &str,
    context_id_bytes: &[u8; 32],
    sender_did: &str,
    inner: &scp_protocol::envelope::inner::InnerEnvelope,
    plaintext: &[u8],
    skip_velocity: bool,
    downward_auth_sink: &mut Option<ClassSCommitToken>,
) -> Result<bool, ContextError> {
    let sender_did_obj = DID(sender_did.to_owned());

    state::require_active(view.handle_mut())?;

    if !view.membership_class_c_mut().contains(sender_did) {
        return Err(ContextError::MemberNotFound(format!(
            "sender {sender_did} is not a member of this context"
        )));
    }
    {
        let role = view.role_state_class_c_mut();
        if !role.member_has_capability(sender_did, &Capability::MessagesWrite) {
            let is_suspended = role
                .suspended_capabilities()
                .get(sender_did)
                .is_some_and(|s| s.contains(&Capability::MessagesWrite));
            let msg = if is_suspended {
                format!("member {sender_did} write access has been revoked")
            } else {
                format!("member {sender_did} does not have messages:write capability")
            };
            return Err(ContextError::PermissionDenied(msg));
        }
    }

    // §9.10.4: run the shared announcement-ingest validator. The direct path
    // maps a rejection to a typed `Err(PermissionDenied)` (there IS a caller to
    // surface it to), and on success runs the in-order follow-up below.
    match ingest_pseudonym_announcement(
        view,
        sender_did,
        plaintext,
        context_id,
        deps.event_tx.as_ref(),
    ) {
        AnnouncementOutcome::Rejected(reason) => {
            return Err(ContextError::PermissionDenied(reason.to_owned()));
        }
        AnnouncementOutcome::NotAnnouncement => {
            // Fall through to the normal-message delivery path below.
        }
        AnnouncementOutcome::Recorded => {
            // Recorded by the shared validator (registry insert + a
            // `ContextEvent::PseudonymAnnounced` buffer signal emitted
            // on-change). The remaining
            // follow-up — sequence-tracker advance, reorder-buffer drain,
            // velocity, and consequence evaluation — is specific to the in-order
            // direct path and runs here only. There is NO durable Merkle append:
            // a received announcement is a §9.10.4 routing-bootstrap signal, not a
            // convergent event (per-receiver arrival order; honest members never
            // append on receive), so appending it would false-positive §9.9.3 equivocation
            // detection — the same reason received application messages are
            // buffer-only.
            view.sequence_tracker_mut().advance(
                context_id,
                sender_did,
                inner.sequence,
                inner.timestamp,
            );
            let next_expected = inner.sequence.saturating_add(1);
            let consecutive =
                view.reorder_buffer_mut()
                    .drain_consecutive(context_id, sender_did, next_expected);
            for msg in &consecutive {
                if !view.membership_class_c_mut().contains(&msg.sender_did)
                    || !view
                        .role_state_class_c_mut()
                        .member_has_capability(&msg.sender_did, &Capability::MessagesWrite)
                {
                    continue;
                }
                view.sequence_tracker_mut().advance(
                    &msg.inner.context_id,
                    &msg.sender_did,
                    msg.inner.sequence,
                    msg.inner.timestamp,
                );
                let event_name = deliver_plaintext_or_announcement(
                    view,
                    &msg.sender_did,
                    &msg.plaintext,
                    context_id,
                    deps.event_tx.as_ref(),
                );
                // The GROW arms `downward_auth_sink` directly (no separate
                // `note_downward_auth` call to forget — GAP-A closed).
                let _ = run_buffered_post_delivery(
                    view,
                    downward_auth_sink,
                    context_id,
                    context_id_bytes,
                    &msg.sender_did,
                    event_name,
                    // Dormant: `event_name` here is always `None`
                    // (`deliver_plaintext_or_announcement` never appends on
                    // receive), so this committer-copied timestamp is not yet
                    // consumed. Live only once cross-member leaf replication
                    // lands (ADR-051). See `run_buffered_post_delivery`'s param
                    // doc.
                    msg.inner.timestamp / 1000,
                    &*deps.clock,
                    &*deps.event_log,
                    deps.event_tx.as_ref(),
                    &deps.domains,
                )
                .await;
            }

            let now = deps.clock.now_secs();
            if !skip_velocity {
                view.governance_class_c_mut()
                    .velocity_tracker_mut()
                    .record_message(&DID(sender_did.to_owned()), now);
            }
            let consequence_rules: Vec<ConsequenceRule> = view
                .governance_class_c_mut()
                .consequence_rules_mut()
                .clone();
            if !consequence_rules.is_empty() {
                let (recv_events, convergent_now) = deps
                    .domains
                    .governance
                    .event_log_entries_for_consequences_after_side_effect(
                        view.receive_buffer_mut(),
                        context_id,
                        now,
                        &*deps.event_log,
                    );
                let recv_triggered = evaluate_consequence_rules(
                    &consequence_rules,
                    &recv_events,
                    sender_did,
                    now,
                    convergent_now,
                );
                let recv_member_did = DID(sender_did.to_owned());
                let mut split = view.consequence_split();
                // The GROW arms `downward_auth_sink` directly (GAP-A closed).
                let _ = deps
                    .domains
                    .governance
                    .enforce_triggered_consequences(
                        &mut split,
                        &scp_runtime_core::context::shared::governance::EnforceConsequencesCtx {
                            context_id,
                            member_did: &recv_member_did,
                            now,
                            triggered: &recv_triggered,
                            rules: &consequence_rules,
                            clock: &*deps.clock,
                            event_log: &*deps.event_log,
                            event_tx: deps.event_tx.as_ref(),
                        },
                        downward_auth_sink,
                    )
                    .await;
            }
            *view.checkpoint_events_since_mut() += 1;

            return Ok(true);
        }
    }

    // Normal message: advance tracker + deliver.
    view.sequence_tracker_mut()
        .advance(context_id, sender_did, inner.sequence, inner.timestamp);
    let recv_event = ContextEvent::MessageReceived {
        sender_did: sender_did_obj,
        payload: plaintext.to_vec(),
    };
    deps.emit_event_into(view.receive_buffer_mut(), recv_event, context_id);

    // Drain consecutive buffered (§9.8.5).
    let next_expected = inner.sequence.saturating_add(1);
    let consecutive =
        view.reorder_buffer_mut()
            .drain_consecutive(context_id, sender_did, next_expected);
    for msg in &consecutive {
        if !view.membership_class_c_mut().contains(&msg.sender_did)
            || !view
                .role_state_class_c_mut()
                .member_has_capability(&msg.sender_did, &Capability::MessagesWrite)
        {
            continue;
        }
        view.sequence_tracker_mut().advance(
            &msg.inner.context_id,
            &msg.sender_did,
            msg.inner.sequence,
            msg.inner.timestamp,
        );
        let event_name = deliver_plaintext_or_announcement(
            view,
            &msg.sender_did,
            &msg.plaintext,
            context_id,
            deps.event_tx.as_ref(),
        );
        // The GROW arms `downward_auth_sink` directly (GAP-A closed).
        let _ = run_buffered_post_delivery(
            view,
            downward_auth_sink,
            context_id,
            context_id_bytes,
            &msg.sender_did,
            event_name,
            // Dormant: `event_name` here is always `None`
            // (`deliver_plaintext_or_announcement` never appends on receive),
            // so this committer-copied timestamp is not yet consumed. Live only
            // once cross-member leaf replication lands (ADR-051). See
            // `run_buffered_post_delivery`'s param doc.
            msg.inner.timestamp / 1000,
            &*deps.clock,
            &*deps.event_log,
            deps.event_tx.as_ref(),
            &deps.domains,
        )
        .await;
    }

    // §9.9.3: received application messages are NOT appended to the durable
    // Merkle event log. A MessageReceived leaf is minted by the receiver and
    // is not authenticated by the sender, so two honest receivers would
    // compute divergent roots for the same context and false-positive
    // equivocation detection. The receive buffer (in-memory, SDK-observable)
    // still records the message; consequence evaluation reads it from there.

    // H16: defense-in-depth velocity + consequence eval on receive.
    let now = deps.clock.now_secs();
    if !skip_velocity {
        view.governance_class_c_mut()
            .velocity_tracker_mut()
            .record_message(&DID(sender_did.to_owned()), now);
    }
    let consequence_rules: Vec<ConsequenceRule> = view
        .governance_class_c_mut()
        .consequence_rules_mut()
        .clone();
    if !consequence_rules.is_empty() {
        let (recv_events, convergent_now) = deps
            .domains
            .governance
            .event_log_entries_for_consequences_after_side_effect(
                view.receive_buffer_mut(),
                context_id,
                now,
                &*deps.event_log,
            );
        let recv_triggered = evaluate_consequence_rules(
            &consequence_rules,
            &recv_events,
            sender_did,
            now,
            convergent_now,
        );
        let recv_member_did = DID(sender_did.to_owned());
        let mut split = view.consequence_split();
        // The GROW arms `downward_auth_sink` directly (GAP-A closed).
        let _ = deps
            .domains
            .governance
            .enforce_triggered_consequences(
                &mut split,
                &scp_runtime_core::context::shared::governance::EnforceConsequencesCtx {
                    context_id,
                    member_did: &recv_member_did,
                    now,
                    triggered: &recv_triggered,
                    rules: &consequence_rules,
                    clock: &*deps.clock,
                    event_log: &*deps.event_log,
                    event_tx: deps.event_tx.as_ref(),
                },
                downward_auth_sink,
            )
            .await;
    }

    *view.checkpoint_events_since_mut() += 1;
    scp_runtime_types::metrics::record_message_received();

    Ok(false)
}

// ---------------------------------------------------------------------------
// 17. send_pseudonym_announcement
// ---------------------------------------------------------------------------

/// Sends the local member's pseudonym announcement as an MLS application
/// message, so other members map its DID to its current routing ID (spec 09
/// §9.10.4; §9.10.4.1 "Transition protocol: query-only until expiry").
///
/// A member with a v2 rotation epoch sends the v2 form
/// ([`PseudonymAnnouncementV2`](scp_protocol::context::pseudonym::PseudonymAnnouncementV2))
/// carrying that epoch; a member that still holds its v1 routing ID sends the
/// v1 form. Both travel only to the shared `context_routing_id` (the §9.10.4
/// bootstrap rule, applied by `send_message`). When a persisted rotation waits
/// for this announcement (`announce_pending`), a successful send clears the
/// flag with a fail-closed persist, the last step of the §9.10.4.1 rotation
/// order.
///
/// # Errors
///
/// - [`ContextError::NotPseudonymousContext`] for a broadcast context, which
///   has no local routing ID.
/// - [`ContextError::InvalidState`] when the announcement fails to serialize.
/// - The `send_message` error (inactive context, commit fault, capability,
///   transport); `announce_pending` then stays set.
/// - The persist error of clearing `announce_pending`; the flag then stays
///   set, and the next announcement repeats the same `(epoch, routing ID)`,
///   which receivers accept as an idempotent no-op.
pub async fn send_pseudonym_announcement(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    context_id: &str,
    sender_did: &DID,
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
) -> Result<(), ContextError> {
    let context_id = context_id.to_owned();
    // Read the routing pseudonym and rotation state via Deref; the borrow ends
    // before the cell-taking `send_message` call below.
    let Some(routing_id) = cell.routing.local_pseudonym() else {
        return Err(ContextError::NotPseudonymousContext { context_id });
    };
    let rotation = cell.class_s().pseudonym_rotation.clone();
    let payload = encode_local_announcement(sender_did.as_ref(), routing_id, rotation.epoch())?;
    send_message(
        cell,
        deps,
        &context_id,
        sender_did,
        &payload,
        signer,
        // Pseudonym announcements are protocol-level membership signals from
        // the local member, signed under `#active` (ADR-039).
        SigningKeyId::Active,
        None,
        None,
    )
    .await
    .inspect_err(|e| {
        tracing::warn!(
            context_id = %context_id,
            error = %e,
            "failed to send pseudonym announcement — peers cannot address this member until it re-announces (no shared-RID fallback for application data)"
        );
    })?;

    // §9.10.4.1 step 5: clear `announce_pending` only for the announcement
    // just sent. A rotation that committed after this announcement was built
    // carries a different epoch, and its own announcement clears its flag.
    if rotation.announce_pending() {
        cell.commit_class_s_restore(deps, &context_id, |mut view| {
            let current = &mut view.rest_mut().class_s_mut().pseudonym_rotation;
            if current.epoch() == rotation.epoch() {
                current.announce_pending = false;
            }
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The plaintext of the local member's pseudonym announcement: the v2
/// `PseudonymAnnouncementV2` carrying `pseudonym_epoch` when the member holds a
/// v2 epoch (spec 09 §9.10.4.1 "Announcement wire format (v2)", §25.19
/// Vector 58), else the v1 `PseudonymAnnouncement` (§9.10.4, Vector 36). Both
/// are name-keyed `MessagePack` maps from `rmp_serde::to_vec_named`.
///
/// # Errors
///
/// [`ContextError::InvalidState`] when the announcement fails to serialize.
pub fn encode_local_announcement(
    member_did: &str,
    routing_id: [u8; 32],
    pseudonym_epoch: Option<u64>,
) -> Result<Vec<u8>, ContextError> {
    let encoded = pseudonym_epoch.map_or_else(
        || {
            rmp_serde::to_vec_named(&PseudonymAnnouncement {
                tag: PSEUDONYM_ANNOUNCEMENT_TAG.to_owned(),
                member_did: member_did.to_owned(),
                pseudonym: routing_id,
            })
        },
        |pseudonym_epoch| {
            rmp_serde::to_vec_named(&scp_protocol::context::pseudonym::PseudonymAnnouncementV2 {
                tag: scp_protocol::context::pseudonym::PSEUDONYM_ANNOUNCEMENT_V2_TAG.to_owned(),
                member_did: member_did.to_owned(),
                pseudonym_epoch,
                routing_id,
            })
        },
    );
    encoded.map_err(|e| {
        ContextError::InvalidState(format!("pseudonym announcement failed to serialize: {e}"))
    })
}

// ---------------------------------------------------------------------------
// 18. rotate_pseudonym
// ---------------------------------------------------------------------------

/// Rotates the local member's pseudonym to `new_routing_id` at `new_epoch`
/// (spec 09 §9.10.4.1 "Rotation order and crash recovery", steps 2 and 4).
///
/// The bridge driver derives `new_routing_id` with
/// `KeyCustody::derive_rotatable_pseudonym` at the epoch
/// [`LocalRoutingIds::next_pseudonym_epoch`](scp_runtime_core::context::actor::pseudonym_rotation::LocalRoutingIds)
/// names, subscribes to it, and dispatches it here. This helper validates the
/// pair, persists the rotation fail-closed (new epoch, new routing ID, the
/// previous routing ID on the query-only list, and `announce_pending`), emits
/// [`ContextEvent::LocalPseudonymRotated`], then sends the announcement and
/// clears `announce_pending`.
///
/// # Errors
///
/// - [`ContextError::ContextNotActive`] when the context is not active.
/// - [`ContextError::NotPseudonymousContext`] for a broadcast context.
/// - [`ContextError::PermissionDenied`] when `sender_did` is not the local
///   member's DID.
/// - [`ContextError::InvalidState`] when no rotation is due (no rotation
///   policy, no boundary, membership change or join derivation pending since
///   the last rotation, the previous rotation's announcement still pending, no
///   creation timestamp under an interval policy, or an exhausted epoch), when
///   `new_epoch` is not the
///   due epoch, when `new_routing_id` is a
///   reserved value, the current routing ID, a routing ID on the query-only
///   list, or a peer's routing ID, or when the query-only expiry overflows.
///   Nothing changes on any of these.
/// - The persist error of the rotation; the epoch, routing ID and query-only
///   list are restored and nothing is sent.
/// - The [`send_pseudonym_announcement`] error; the rotation stays committed
///   with `announce_pending` set, and the rotation arm keeps signalling
///   [`ContextEvent::PseudonymAnnouncementPending`] until an announcement
///   succeeds.
pub async fn rotate_pseudonym(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    sender_did: &DID,
    signer: &scp_runtime_core::context::actor::signer::CommandSigner,
    new_epoch: u64,
    new_routing_id: [u8; 32],
) -> Result<(), ContextError> {
    let handle = cell.handle.clone();
    let context_id = handle.context_id().to_owned();
    state::require_active(&handle)?;
    let Some(old_routing_id) = cell.routing.local_pseudonym() else {
        return Err(ContextError::NotPseudonymousContext { context_id });
    };
    if sender_did.as_ref() != deps.crypto.local_did() {
        return Err(ContextError::PermissionDenied(
            "a member rotates only its own pseudonym (spec 09 §9.10.4.1)".into(),
        ));
    }

    let now_secs = deps.clock.now_secs();
    let policy = handle.params().pseudonym_rotation;
    let mut rotation = cell.class_s().pseudonym_rotation.clone();
    let Some(expected_epoch) = rotation.due_epoch(policy.as_ref(), now_secs) else {
        return Err(ContextError::InvalidState(
            "no pseudonym rotation is due: the context has no rotation policy, no trigger has \
             fired since the last rotation, the previous rotation's announcement is pending, \
             the member holds no creation timestamp for an interval schedule, or the epoch has \
             no successor (spec 09 §9.10.4.1)"
                .into(),
        ));
    };
    if new_epoch != expected_epoch {
        return Err(ContextError::InvalidState(format!(
            "pseudonym rotation epoch {new_epoch} is not the due epoch {expected_epoch} \
             (spec 09 §9.10.4.1 epoch schedule)"
        )));
    }
    let collides_with_peer = cell
        .routing
        .peer_registry()
        .is_some_and(|reg| reg.values().any(|r| r.routing_id == new_routing_id));
    if pseudonym::is_reserved_pseudonym(&new_routing_id, &context_id)
        || new_routing_id == old_routing_id
        || rotation
            .query_only
            .iter()
            .any(|entry| entry.routing_id == new_routing_id)
        || collides_with_peer
    {
        return Err(ContextError::InvalidState(
            "rotated routing ID is reserved, already held by this member, or a peer's routing \
             ID (spec 09 §9.10.4)"
                .into(),
        ));
    }
    rotation
        .record_rotation(new_epoch, old_routing_id, policy.as_ref(), now_secs)
        .ok_or_else(|| {
            ContextError::InvalidState("pseudonym query-only expiry overflows u64".into())
        })?;

    // §9.10.4.1 step 2: the fail-closed persist. On failure the combinator
    // restores the Class-S rotation state and the compensation restores the
    // routing ID, so the member keeps its old pseudonym and sends nothing.
    cell.commit_class_s_compensating(
        deps,
        &context_id,
        |mut view| {
            let state = view.rest_mut();
            state.routing.set_local_pseudonym(new_routing_id);
            state.class_s_mut().pseudonym_rotation = rotation;
            Ok(((), old_routing_id))
        },
        async |old, mut view, _deps| {
            view.routing_mut().set_local_pseudonym(old);
        },
    )
    .await?;
    // The event carries no routing ID: the supervisor channel also feeds
    // webhooks.
    cell.class_c_view().emit_event(
        ContextEvent::LocalPseudonymRotated {
            pseudonym_epoch: new_epoch,
        },
        &context_id,
        deps.event_tx.as_ref(),
    );

    // §9.10.4.1 steps 4 and 5: announce, then clear `announce_pending`.
    send_pseudonym_announcement(cell, deps, &context_id, sender_did, signer).await
}

#[cfg(test)]
mod announcement_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod pseudonym_routing_tests {
    use scp_did::DID;
    use scp_protocol::context::pseudonym::{PSEUDONYM_ANNOUNCEMENT_TAG, PseudonymAnnouncement};

    fn announcement_bytes(member_did: &str, pseudonym: [u8; 32]) -> Vec<u8> {
        let ann = PseudonymAnnouncement {
            tag: PSEUDONYM_ANNOUNCEMENT_TAG.to_owned(),
            member_did: member_did.to_owned(),
            pseudonym,
        };
        rmp_serde::to_vec_named(&ann).expect("serialize announcement")
    }

    // The pure §9.10.4 predicate + classifier unit tests
    // (`is_reserved_pseudonym`, `pseudonym_collides_with_other_did`,
    // `is_pseudonym_announcement_payload`, `classify_pseudonym_announcement`)
    // moved to `scp_protocol::context::pseudonym` alongside the logic they
    // exercise (ADR-057 T-1). The behavioral ingest tests below STAY here: they
    // drive the native `&mut ClassCMut` wrapper (`ingest_pseudonym_announcement`)
    // against a real `PerContextState`, proving the wrapper's collapse onto the
    // shared classifier is behavior-identical.

    // -----------------------------------------------------------------------
    // Behavioral ingest-hardening tests — buffered site + shared validator.
    //
    // These drive a REAL `PseudonymAnnouncement` through the buffered ingest
    // entry point `deliver_plaintext_or_announcement` (which delegates the
    // full four-step validation to the shared `ingest_pseudonym_announcement`)
    // against a real `PerContextState`, and assert the registry state and
    // shared-validator outcome after each case. The direct ingest site
    // (`deliver_message_and_drain_buffered`) is exercised behaviorally in
    // `scp_runtime_core::context::actor` tests, where a real `ActorDeps` is available.
    // -----------------------------------------------------------------------

    use super::{
        AnnouncementOutcome, deliver_plaintext_or_announcement, ingest_pseudonym_announcement,
    };
    use scp_runtime_core::context::actor::class_s::ClassCMut;
    use scp_runtime_core::context::actor::state::PerContextState;

    const ALICE: &str = "did:dht:z6MkAliceIngest";
    const BOB: &str = "did:dht:z6MkBobIngest";

    fn encrypted_state() -> PerContextState {
        // Use a context-id whose hex string is what the ingest path passes as
        // `context_id`. `new_for_test_encrypted` derives the hex id internally.
        PerContextState::new_for_test_encrypted([0x11u8; 32], 1_700_000_000, DID(ALICE.to_owned()))
    }

    fn broadcast_state() -> PerContextState {
        PerContextState::new_for_test_broadcast([0x22u8; 32], 1_700_000_000, DID(BOB.to_owned()))
    }

    /// Returns the lowercase-hex context-id the test-state delivery path uses.
    fn ctx_hex(byte: u8) -> String {
        let mut s = String::with_capacity(64);
        for _ in 0..32 {
            use std::fmt::Write;
            let _ = write!(s, "{byte:02x}");
        }
        s
    }

    #[test]
    fn buffered_legitimate_announcement_is_recorded_and_updates_registry() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let alice_pseudonym = [0x42u8; 32];
        let bytes = announcement_bytes(ALICE, alice_pseudonym);

        let result = deliver_plaintext_or_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &bytes,
            &ctx,
            None,
        );
        // A recorded announcement is a buffer-only routing signal — NO durable
        // Merkle leaf is minted on receive (§9.9.3), so the typed-append channel
        // is `None`. The registry update is the observable effect.
        assert_eq!(result, None);
        // Registry now maps Alice's DID to her announced routing ID.
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert_eq!(
            reg.get(&DID(ALICE.to_owned())).map(|r| &r.routing_id),
            Some(&alice_pseudonym)
        );
    }

    #[test]
    fn buffered_forged_own_pseudonym_announcement_is_rejected() {
        // S1 (centralized in the shared classifier — ADR-057): BOB forges
        // `BOB → victim_pseudonym`, where `victim_pseudonym` is THIS receiver's own
        // pseudonym. The sender-mismatch guard passes (BOB announces for BOB) and
        // the value is not in the peer registry (which excludes self), but the
        // classifier — given the receiver's own pseudonym via `local_pseudonym()` —
        // rejects it as a collision, so native does NOT record `BOB → our address`.
        // Mirrors the browser `classify_rejects_announcement_of_the_receivers_own_pseudonym`.
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let victim_pseudonym = [0x77u8; 32];
        ClassCMut::from_state_for_test(&mut state)
            .routing_mut()
            .set_local_pseudonym(victim_pseudonym);

        let result = deliver_plaintext_or_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            BOB,
            &announcement_bytes(BOB, victim_pseudonym),
            &ctx,
            None,
        );
        // Rejected → no typed-append and (crucially) no registry insert.
        assert_eq!(result, None);
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert!(
            reg.get(&DID(BOB.to_owned())).is_none(),
            "a forged own-pseudonym announcement must NOT be recorded (S1)"
        );
    }

    #[test]
    fn buffered_same_did_reannounce_succeeds_and_updates_registry() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let first = [0x42u8; 32];
        let rotated = [0x43u8; 32];

        // First announcement. Recorded announcements are buffer-only (no durable
        // Merkle leaf on receive, §9.9.3), so the typed-append channel is `None`;
        // the registry update below is the observable effect.
        assert_eq!(
            deliver_plaintext_or_announcement(
                &mut ClassCMut::from_state_for_test(&mut state),
                ALICE,
                &announcement_bytes(ALICE, first),
                &ctx,
                None
            ),
            None
        );
        // Same DID re-announces a rotated routing ID — legitimate key rotation.
        assert_eq!(
            deliver_plaintext_or_announcement(
                &mut ClassCMut::from_state_for_test(&mut state),
                ALICE,
                &announcement_bytes(ALICE, rotated),
                &ctx,
                None
            ),
            None
        );
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert_eq!(
            reg.get(&DID(ALICE.to_owned())).map(|r| &r.routing_id),
            Some(&rotated),
            "a same-DID re-announce must update (not reject) the registry"
        );
    }

    /// Emit-on-CHANGE: the receive buffer surfaces a `PseudonymAnnounced` event
    /// on a NEW peer and on a CHANGED (rotated) pseudonym, but NOT on an
    /// identical re-announce (the reciprocal cascade re-sends the same value
    /// idempotently). Mirrors the browser client's `ingest_application_plaintext`
    /// predicate so the emit decision cannot drift across targets
    /// (share-don't-fork — ADR-057). Guards the silent-rotation gap: a known
    /// peer that rotates its routing ID MUST surface the change to a stream
    /// watcher, not update the registry silently.
    #[test]
    fn ingest_emits_pseudonym_announced_on_change_only() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let first = [0x42u8; 32];
        let rotated = [0x43u8; 32];

        let count_events = |s: &PerContextState| {
            s.receive_buffer
                .event_log_entries()
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        scp_protocol::context::membership::ContextEvent::PseudonymAnnounced { .. }
                    )
                })
                .count()
        };

        // (1) First contact — a NEW peer: emits.
        ingest_pseudonym_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &announcement_bytes(ALICE, first),
            &ctx,
            None,
        );
        assert_eq!(
            count_events(&state),
            1,
            "a first-contact announcement must emit a PseudonymAnnounced event"
        );

        // (2) Identical re-announce — SAME value: registry value is unchanged,
        // so NO new event fires (the reciprocal-cascade dedup).
        ingest_pseudonym_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &announcement_bytes(ALICE, first),
            &ctx,
            None,
        );
        assert_eq!(
            count_events(&state),
            1,
            "an identical re-announce must NOT emit a duplicate PseudonymAnnounced event"
        );

        // (3) Rotation — CHANGED value: emits again, surfacing the address change.
        ingest_pseudonym_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &announcement_bytes(ALICE, rotated),
            &ctx,
            None,
        );
        assert_eq!(
            count_events(&state),
            2,
            "a rotated (changed) pseudonym re-announce must emit a fresh PseudonymAnnounced event"
        );
    }

    fn announcement_v2_bytes(
        member_did: &str,
        pseudonym_epoch: u64,
        routing_id: [u8; 32],
    ) -> Vec<u8> {
        rmp_serde::to_vec_named(&scp_protocol::context::pseudonym::PseudonymAnnouncementV2 {
            tag: scp_protocol::context::pseudonym::PSEUDONYM_ANNOUNCEMENT_V2_TAG.to_owned(),
            member_did: member_did.to_owned(),
            pseudonym_epoch,
            routing_id,
        })
        .expect("serialize v2 announcement")
    }

    /// Spec 09 §9.10.4.1 receipt ordering through the native ingest wrapper:
    ///
    /// - a v2 over a v1 record with the SAME routing ID is accepted, records
    ///   the epoch, and emits nothing (no routing change);
    /// - a same-epoch, same-ID re-announcement is `Recorded` with nothing
    ///   changed;
    /// - a lower epoch, an equal epoch with another ID, a v1 after v2, and a
    ///   v2 whose routing ID equals the receiver's own each reject with their
    ///   reason, leave the record as it was, and emit nothing;
    /// - a higher epoch replaces the record and emits.
    #[test]
    fn ingest_applies_v2_epoch_ordering() {
        use scp_protocol::context::pseudonym::{
            PseudonymRecord, REJECT_COLLISION, REJECT_EPOCH, REJECT_V1_AFTER_V2,
        };

        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let own = [0x77u8; 32];
        state.routing.set_local_pseudonym(own);
        let v1_id = [0x42u8; 32];
        let e2 = [0x52u8; 32];
        let count_events = |s: &PerContextState| {
            s.receive_buffer
                .event_log_entries()
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        scp_protocol::context::membership::ContextEvent::PseudonymAnnounced { .. }
                    )
                })
                .count()
        };
        let record = |s: &PerContextState| {
            s.routing
                .peer_registry()
                .expect("encrypted ⇒ registry")
                .get(&DID(ALICE.to_owned()))
                .copied()
        };
        let ingest = |s: &mut PerContextState, bytes: Vec<u8>| {
            ingest_pseudonym_announcement(
                &mut ClassCMut::from_state_for_test(s),
                ALICE,
                &bytes,
                &ctx,
                None,
            )
        };

        assert_eq!(
            ingest(&mut state, announcement_bytes(ALICE, v1_id)),
            AnnouncementOutcome::Recorded
        );
        assert_eq!(count_events(&state), 1);

        // v1 → v2 upgrade keeping the routing ID: epoch recorded, no emit.
        assert_eq!(
            ingest(&mut state, announcement_v2_bytes(ALICE, 1, v1_id)),
            AnnouncementOutcome::Recorded
        );
        assert_eq!(
            record(&state),
            Some(PseudonymRecord {
                routing_id: v1_id,
                epoch: Some(1),
            })
        );
        assert_eq!(
            count_events(&state),
            1,
            "same routing ID ⇒ no routing change to emit"
        );

        // Same epoch, same ID: `Unchanged`, surfaced as `Recorded`.
        assert_eq!(
            ingest(&mut state, announcement_v2_bytes(ALICE, 1, v1_id)),
            AnnouncementOutcome::Recorded
        );
        assert_eq!(count_events(&state), 1);

        let before = record(&state);
        for (bytes, reason) in [
            (announcement_v2_bytes(ALICE, 0, e2), REJECT_EPOCH),
            (announcement_v2_bytes(ALICE, 1, e2), REJECT_EPOCH),
            (announcement_bytes(ALICE, e2), REJECT_V1_AFTER_V2),
            (announcement_v2_bytes(ALICE, 2, own), REJECT_COLLISION),
        ] {
            assert_eq!(
                ingest(&mut state, bytes),
                AnnouncementOutcome::Rejected(reason)
            );
            assert_eq!(record(&state), before, "{reason}: the record is unchanged");
            assert_eq!(count_events(&state), 1, "{reason}: nothing emitted");
        }

        // Higher epoch, new routing ID: replaces the record and emits.
        assert_eq!(
            ingest(&mut state, announcement_v2_bytes(ALICE, 2, e2)),
            AnnouncementOutcome::Recorded
        );
        assert_eq!(
            record(&state),
            Some(PseudonymRecord {
                routing_id: e2,
                epoch: Some(2),
            })
        );
        assert_eq!(count_events(&state), 2);
    }

    /// Spec 09 §9.10.4.1 "Receipt ordering": an announcement claiming a
    /// routing ID on the receiver's query-only list is a collision.
    #[test]
    fn ingest_rejects_an_announcement_of_a_query_only_routing_id() {
        use scp_protocol::context::pseudonym::REJECT_COLLISION;

        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let old = [0x76u8; 32];
        state.routing.set_local_pseudonym([0x77u8; 32]);
        state
            .class_s_mut()
            .pseudonym_rotation
            .record_rotation(1, old, None, 1_000)
            .expect("the rotation records");

        let outcome = ingest_pseudonym_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &announcement_v2_bytes(ALICE, 1, old),
            &ctx,
            None,
        );
        assert_eq!(outcome, AnnouncementOutcome::Rejected(REJECT_COLLISION));
        assert!(
            state
                .routing
                .peer_registry()
                .expect("encrypted ⇒ registry")
                .is_empty(),
            "a rejected announcement leaves the registry unchanged"
        );
    }

    #[test]
    fn buffered_sender_did_mismatch_is_dropped_and_leaves_registry_unchanged() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        // The announcement claims BOB but the authenticated sender is ALICE.
        let forged = announcement_bytes(BOB, [0x42u8; 32]);

        let result = deliver_plaintext_or_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            &forged,
            &ctx,
            None,
        );
        assert_eq!(result, None, "a forged-DID announcement must be dropped");
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert!(
            reg.is_empty(),
            "a rejected announcement must not touch the registry"
        );
    }

    #[test]
    fn buffered_reserved_values_are_dropped() {
        let ctx = ctx_hex(0x11);
        for reserved in [
            [0u8; 32],
            scp_protocol::context::context_routing_id(&ctx),
            scp_protocol::context::broadcast_routing_id(&ctx),
        ] {
            let mut state = encrypted_state();
            let bytes = announcement_bytes(ALICE, reserved);
            assert_eq!(
                deliver_plaintext_or_announcement(
                    &mut ClassCMut::from_state_for_test(&mut state),
                    ALICE,
                    &bytes,
                    &ctx,
                    None
                ),
                None,
                "a reserved pseudonym value must be dropped"
            );
            assert!(
                state
                    .routing
                    .peer_registry()
                    .expect("encrypted ⇒ registry")
                    .is_empty(),
                "a reserved-value announcement must not touch the registry"
            );
        }
    }

    #[test]
    fn buffered_cross_did_collision_is_dropped() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let shared_rid = [0x55u8; 32];

        // Alice legitimately claims `shared_rid` first. Recorded ⇒ buffer-only
        // (no durable Merkle leaf on receive, §9.9.3) ⇒ `None`; the registry
        // assertions below distinguish Recorded (inserted) from Rejected.
        assert_eq!(
            deliver_plaintext_or_announcement(
                &mut ClassCMut::from_state_for_test(&mut state),
                ALICE,
                &announcement_bytes(ALICE, shared_rid),
                &ctx,
                None
            ),
            None
        );
        // Bob tries to claim Alice's already-registered routing ID → collision.
        assert_eq!(
            deliver_plaintext_or_announcement(
                &mut ClassCMut::from_state_for_test(&mut state),
                BOB,
                &announcement_bytes(BOB, shared_rid),
                &ctx,
                None
            ),
            None,
            "a cross-DID routing-ID collision must be dropped"
        );
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert_eq!(
            reg.get(&DID(ALICE.to_owned())).map(|r| &r.routing_id),
            Some(&shared_rid)
        );
        assert!(
            !reg.contains_key(&DID(BOB.to_owned())),
            "the colliding announcer must not be inserted"
        );
    }

    #[test]
    fn buffered_announcement_on_broadcast_context_is_dropped() {
        let mut state = broadcast_state();
        let ctx = ctx_hex(0x22);
        let bytes = announcement_bytes(BOB, [0x42u8; 32]);
        assert_eq!(
            deliver_plaintext_or_announcement(
                &mut ClassCMut::from_state_for_test(&mut state),
                BOB,
                &bytes,
                &ctx,
                None
            ),
            None,
            "an announcement on a broadcast context (no peer registry) must be dropped"
        );
        assert!(
            state.routing.peer_registry().is_none(),
            "broadcast contexts carry no peer registry"
        );
    }

    #[test]
    fn buffered_non_announcement_is_delivered_as_normal_message() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        let buffered_before = state.receive_buffer.event_log_entries().len();
        let result = deliver_plaintext_or_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            b"hello world",
            &ctx,
            None,
        );
        // A non-announcement application message is pushed to the in-memory
        // receive buffer but NOT minted as a durable Merkle leaf (a
        // receiver-minted MessageReceived leaf is not sender-authenticated and
        // would let honest receivers diverge their roots, §9.9.3), so the
        // function returns None.
        assert_eq!(result, None);
        assert_eq!(
            state.receive_buffer.event_log_entries().len(),
            buffered_before + 1,
            "the received message must still be buffered for SDK observation"
        );
    }

    /// The shared validator returns the EXACT outcome each call site maps:
    /// buffered → `None` on `Rejected`, direct → `Err(PermissionDenied)`. This
    /// proves the two sites cannot diverge — they share one boundary.
    #[test]
    fn shared_validator_outcomes_match_each_sites_contract() {
        let ctx = ctx_hex(0x11);

        // NotAnnouncement: ordinary app data.
        let mut s = encrypted_state();
        assert!(matches!(
            ingest_pseudonym_announcement(
                &mut ClassCMut::from_state_for_test(&mut s),
                ALICE,
                b"plain",
                &ctx,
                None
            ),
            AnnouncementOutcome::NotAnnouncement
        ));

        // Recorded: legitimate announcement.
        let mut s = encrypted_state();
        assert!(matches!(
            ingest_pseudonym_announcement(
                &mut ClassCMut::from_state_for_test(&mut s),
                ALICE,
                &announcement_bytes(ALICE, [9u8; 32]),
                &ctx,
                None
            ),
            AnnouncementOutcome::Recorded
        ));

        // Rejected: forged DID — carries a stable reason the direct site maps
        // verbatim into `PermissionDenied`.
        let mut s = encrypted_state();
        assert!(matches!(
            ingest_pseudonym_announcement(
                &mut ClassCMut::from_state_for_test(&mut s),
                ALICE,
                &announcement_bytes(BOB, [9u8; 32]),
                &ctx,
                None
            ),
            AnnouncementOutcome::Rejected(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Regression: buffered-drain post-delivery governance MUST run for
    // application messages even though they produce no Merkle append.
    //
    // The Merkle-append suppression for received application messages (§9.9.3 —
    // a receiver-minted `MessageReceived` leaf is not sender-authenticated, so
    // appending it would let honest receivers diverge their roots) made
    // `deliver_plaintext_or_announcement` return `None` for app data. The four
    // buffered-drain call sites previously gated ALL of
    // `run_buffered_post_delivery` on that `Some`, which silently dropped
    // velocity tracking, consequence evaluation/enforcement, and the
    // `checkpoint_events_since` increment for every buffered application
    // message — only announcements (still `Some`) stayed covered. The in-order
    // path always ran these unconditionally, so the buffered path had drifted.
    //
    // This test drives the post-delivery helper with `event_name == None` (the
    // application-message case) and asserts all three governance side effects
    // still fire. It FAILS against the gated implementation (the helper was
    // never called) and PASSES once the append is decoupled from governance.
    // -----------------------------------------------------------------------

    use scp_clock::TestClock;
    use scp_runtime_core::context::actor::state::PerContextState as RegressionState;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    /// Event-log provider that flags which `EventType`s were appended so the
    /// test can prove (a) a non-convergent (velocity-triggered) consequence
    /// appends NO durable `ConsequenceTriggered` Merkle leaf (ADR-051 §6) and
    /// (b) the application message itself appends NO `MessageSent` Merkle leaf
    /// for a `None` event type (§9.9.3). Uses atomics only (no `Mutex`) per
    /// ADR-049's runtime-state model.
    #[derive(Default)]
    struct RecordingEventLog {
        saw_consequence_triggered: AtomicBool,
        saw_message_sent: AtomicBool,
    }

    #[async_trait::async_trait]
    impl scp_runtime_core::context::builder::ContextEventLogProvider for RecordingEventLog {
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
            match event {
                scp_event_log::EventType::ConsequenceTriggered => {
                    self.saw_consequence_triggered
                        .store(true, AtomicOrdering::SeqCst);
                }
                scp_event_log::EventType::MessageSent => {
                    self.saw_message_sent.store(true, AtomicOrdering::SeqCst);
                }
                _ => {}
            }
            Ok(())
        }

        async fn destroy_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn buffered_application_message_runs_velocity_consequence_and_checkpoint() {
        use crate::helpers::{deliver_plaintext_or_announcement, run_buffered_post_delivery};
        use scp_protocol::trust::consequence::{
            ConsequenceAction, ConsequenceRule, ConsequenceTrigger, EnforcementSeverity,
        };

        let ctx = ctx_hex(0x11);
        // `ctx` is a real 64-hex id; key it through the ADR-056 chokepoint for
        // fidelity with production keying (decodes the digest, never re-hashes).
        let ctx_bytes = scp_runtime_core::context::state::context_id_to_bytes(&ctx);
        let mut state: RegressionState = encrypted_state();

        // Install a MessageVelocity rule that triggers on the FIRST message from
        // a sender. Received application messages are projected to
        // `EventType::MessageSent` for consequence purposes
        // (`event_log_entries_for_consequences`), so one buffered app message is
        // enough to trip threshold 1. The triggered consequence carries non-empty
        // evidence, so `ConsequenceTriggered` is emitted even though the sender is
        // not in the test fixture's (empty) membership set.
        state
            .governance_mut()
            .consequence_rules
            .push(ConsequenceRule {
                trigger: ConsequenceTrigger::MessageVelocity,
                action: ConsequenceAction::Enforcement(EnforcementSeverity::SuspendAccess),
                threshold: 1,
                window: std::time::Duration::from_hours(1),
            });

        let clock = TestClock::new(1_700_000_100);
        let event_log = RecordingEventLog::default();

        let checkpoint_before = state.checkpoint_events_since;

        // Deliver an ordinary application message via the buffered ingest entry
        // point. It is pushed to the receive buffer but returns `None` (no
        // sender-authenticated Merkle leaf — §9.9.3).
        let event_name = deliver_plaintext_or_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            ALICE,
            b"hello world",
            &ctx,
            None,
        );
        assert_eq!(
            event_name, None,
            "a received application message must not mint a durable Merkle leaf"
        );

        // Post-delivery governance MUST run unconditionally, mirroring the
        // in-order path — this is exactly the call shape the four buffered-drain
        // sites now use.
        let mut obligation = None;
        let _suspended = run_buffered_post_delivery(
            &mut ClassCMut::from_state_for_test(&mut state),
            &mut obligation,
            &ctx,
            &ctx_bytes,
            ALICE,
            event_name,
            1_700_000_000,
            &clock,
            &event_log,
            None,
            &crate::test_support::test_domain_handlers(),
        )
        .await;
        // No GROW occurs on this velocity-trigger path, so no obligation is armed.
        assert!(
            obligation.is_none(),
            "a non-GROW post-delivery must not arm a fail-closed obligation"
        );

        // (a) Velocity was recorded for the sender.
        let velocity = state.governance().velocity_tracker.snapshot_entries();
        assert!(
            velocity.get(ALICE).is_some_and(|ts| !ts.is_empty()),
            "buffered application message must record sender velocity (was skipped by the gated bug)"
        );

        // (b) Consequence evaluation + enforcement ran, but a MessageVelocity
        // trigger is NON-CONVERGENT (ADR-051 §6 / phase-2.md ADR-011 amendment):
        // it must NOT mint a durable `ConsequenceTriggered` Merkle leaf (a
        // per-receiver, velocity-derived leaf cannot converge across honest
        // members — §9.9.3), and the application message itself appends no
        // `MessageSent` leaf. That governance DID run is proven by the recorded
        // velocity (a) above and the buffered `ContextEvent::ConsequenceTriggered`
        // surfaced below — local enforcement is unchanged; only the durable leaf
        // is suppressed.
        assert!(
            !event_log
                .saw_consequence_triggered
                .load(AtomicOrdering::SeqCst),
            "a MessageVelocity-triggered consequence is non-convergent and MUST NOT \
             append a durable ConsequenceTriggered Merkle leaf (ADR-051 §6)"
        );
        assert!(
            !event_log.saw_message_sent.load(AtomicOrdering::SeqCst),
            "a received application message must NOT append a MessageSent Merkle leaf (§9.9.3)"
        );
        // The non-durable consequence is still surfaced as a local `ContextEvent`
        // in the receive buffer (the sole surfacing for velocity triggers).
        let saw_triggered_ctx_event = state.receive_buffer.event_log_entries().iter().any(|e| {
            matches!(
                e,
                scp_protocol::context::membership::ContextEvent::ConsequenceTriggered { .. }
            )
        });
        assert!(
            saw_triggered_ctx_event,
            "the non-durable velocity consequence must still emit a \
             ContextEvent::ConsequenceTriggered into the receive buffer"
        );

        // (c) The checkpoint counter advanced for the delivered application
        // message: `run_buffered_post_delivery` increments it once unconditionally
        // for the buffered delivery itself. The velocity consequence adds NO
        // durable leaf and so does NOT additionally advance it (the counter now
        // tracks the true durable-leaf count). The pre-change gated bug left it
        // UNCHANGED entirely.
        assert!(
            state.checkpoint_events_since > checkpoint_before,
            "buffered application message must advance checkpoint_events_since once \
             for the delivery (was skipped by the gated bug): \
             before={checkpoint_before}, after={}",
            state.checkpoint_events_since
        );
    }

    // -----------------------------------------------------------------------
    // STRONGER regression: drive a buffered APPLICATION message END-TO-END
    // through a REAL buffered-drain call site so a re-introduced
    // `if let Some(event_name) { run_buffered_post_delivery(...).await }` gate is
    // caught.
    //
    // The helper-contract test above calls `run_buffered_post_delivery`
    // DIRECTLY, so it proves the helper does the right thing GIVEN it is
    // called — but it cannot observe the four call sites that decide WHETHER
    // to call it. The actual bug lived at those call sites (the
    // `deliver_plaintext_or_announcement` result was gated through
    // `if let Some(...)`, which is `None` for application data, so governance
    // was skipped). This test exercises `validate_and_drain_timeouts` — one of
    // the four real drain paths — with a buffered-ahead application message
    // that times out, forcing the call site to run
    // `deliver_plaintext_or_announcement` (→ `None`) followed by
    // `run_buffered_post_delivery`. It asserts the governance side effects fire
    // (velocity recorded + a buffered `ContextEvent::ConsequenceTriggered` +
    // the delivery checkpoint increment) WITHOUT any durable leaf — neither a
    // `MessageSent` leaf nor (for the non-convergent velocity trigger) a durable
    // `ConsequenceTriggered` leaf (ADR-051 §6). Re-adding an `if let Some` gate
    // around the call site makes this test FAIL (governance is skipped for the
    // `None`-typed application message), which the helper-contract test would not
    // catch.
    // -----------------------------------------------------------------------

    /// Event-log provider that records appended `EventType`s through shared
    /// `Arc<AtomicBool>` handles, so the test can read them AFTER the provider
    /// has been moved into the supervisor / `ActorDeps`. Atomics only (no
    /// `Mutex`) per ADR-049's runtime-state model.
    struct DrainRecordingEventLog {
        consequence_triggered: std::sync::Arc<std::sync::atomic::AtomicBool>,
        message_sent: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// `PseudonymAnnounced` was REMOVED from `EventType`
        /// (it is a `ContextEvent`-only routing signal, not a durable event). A
        /// recorder cannot match a non-existent variant, so a received
        /// announcement is proven buffer-only by the ABSENCE of any append at
        /// all (`any_append == false`) after the announcement-drain path.
        any_append: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl scp_runtime_core::context::builder::ContextEventLogProvider for DrainRecordingEventLog {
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
            self.any_append
                .store(true, std::sync::atomic::Ordering::SeqCst);
            match event {
                scp_event_log::EventType::ConsequenceTriggered => {
                    self.consequence_triggered
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                scp_event_log::EventType::MessageSent => {
                    self.message_sent
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
                _ => {}
            }
            Ok(())
        }

        async fn destroy_event_log(
            &self,
            _id: &[u8; 32],
        ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
            Ok(())
        }
    }

    /// Minimal application-message `InnerEnvelope` for the drain test. The
    /// drain path reads only `sequence`/`timestamp`/`context_id`/`sender_did`;
    /// the body is the separate `plaintext` argument.
    fn drain_test_inner(ctx: &str, sequence: u64) -> scp_protocol::envelope::inner::InnerEnvelope {
        scp_protocol::envelope::inner::InnerEnvelope {
            version: scp_protocol::envelope::inner::SCP_INNER_ENVELOPE_VERSION,
            context_id: ctx.to_owned(),
            sender_did: ALICE.to_owned(),
            epoch: 0,
            generation: 0,
            sequence,
            timestamp: 1_700_000_000,
            message_type: scp_protocol::envelope::inner::MessageType::Content,
            payload_hash: [0u8; 32],
            payload: Vec::new(),
            provenance: None,
            provenance_hash: [0u8; 32],
            signing_key_id: scp_did::SigningKeyId::Active,
            signature: [0u8; 64],
            extensions: std::collections::HashMap::new(),
        }
    }

    /// Assemble a supervisor-backed `ActorDeps` carrying `event_log` and a
    /// `TestClock`. Extracted so the drain test stays under `too_many_lines`.
    async fn build_drain_test_deps(
        event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider>,
    ) -> scp_runtime_core::context::actor::deps::ActorDeps {
        use scp_platform::in_memory::InMemoryStorage;
        use scp_runtime_core::context::supervisor::supervisor::Supervisor;
        use std::sync::Arc;

        let crypto = Arc::new(
            scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
                ALICE.to_owned(),
                std::sync::Arc::new(scp_clock::SystemClock),
            ),
        );
        let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
            Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
        let key_resolver: scp_protocol::context::governance::KeyResolver = Arc::new(|_, _| None);
        let mls_storage: Arc<
            dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
        > = Arc::new(
            scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                Arc::new(InMemoryStorage::new()),
            ),
        );
        let clock: Arc<dyn scp_clock::Clock> = Arc::new(scp_clock::TestClock::new(1_700_000_000));
        let supervisor = Supervisor::with_providers(
            crypto,
            transport,
            event_log,
            key_resolver,
            None,
            None,
            None,
            Some(clock),
            mls_storage,
            crate::test_support::test_domain_handlers(),
        );
        scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
        supervisor
            .build_actor_deps_loaded(&DID(ALICE.to_owned()))
            .await
            .expect("build_actor_deps")
    }

    /// Admits `did` as a member whose fixture grant holds `messages:write`,
    /// widening the ceiling in effect to contain it: the drain loop re-checks
    /// membership and `MessagesWrite` before delivering a buffered message.
    fn admit_writer(state: &mut PerContextState, did: &str) {
        use scp_protocol::context::roles::{Capability, CapabilityCeiling};
        state
            .membership
            .add_member(DID(did.to_owned()), "member".to_owned(), Vec::new());
        state.members.insert(DID(did.to_owned()));
        state.role_state.insert_member_for_test(did.to_owned());
        let widened = CapabilityCeiling::new(
            state
                .role_state
                .ceiling()
                .iter()
                .cloned()
                .chain([Capability::MessagesWrite]),
        );
        state
            .role_state
            .set_ceiling(widened)
            .expect("well-formed ceiling");
        state
            .role_state
            .assign_fixture_capabilities(did, &[Capability::MessagesWrite], &scp_clock::SystemClock)
            .expect("an in-ceiling fixture grant to a member");
    }

    #[tokio::test]
    async fn buffered_drain_call_site_runs_governance_for_application_message() {
        use crate::helpers::validate_and_drain_timeouts;
        use scp_protocol::envelope::validation::{BufferedMessage, DEFAULT_GAP_TIMEOUT_MS};
        use scp_protocol::trust::consequence::{
            ConsequenceAction, ConsequenceRule, ConsequenceTrigger, EnforcementSeverity,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let ctx = ctx_hex(0x11);
        let mut state: PerContextState = encrypted_state();

        // ALICE must be a writable member: the drain loop re-checks membership +
        // `MessagesWrite` before delivering each buffered message.
        admit_writer(&mut state, ALICE);

        // A MessageVelocity rule that trips on the first message. Received
        // application messages project to `EventType::MessageSent` for
        // consequence purposes, so one buffered app message trips threshold 1
        // and emits `ConsequenceTriggered` (non-empty evidence).
        state
            .governance_mut()
            .consequence_rules
            .push(ConsequenceRule {
                trigger: ConsequenceTrigger::MessageVelocity,
                action: ConsequenceAction::Enforcement(EnforcementSeverity::SuspendAccess),
                threshold: 1,
                window: std::time::Duration::from_hours(1),
            });

        // Pre-buffer an out-of-order APPLICATION message (sequence 2, expected
        // 1) with `received_at = 0` so it is past the gap timeout once we pass a
        // large `now_ms`. This is a plain application payload (not a pseudonym
        // announcement), so on drain `deliver_plaintext_or_announcement` returns
        // `None` — exactly the case the gated bug dropped.
        let buffered = state.reorder_buffer.buffer(BufferedMessage {
            inner: drain_test_inner(&ctx, 2),
            sender_did: ALICE.to_owned(),
            plaintext: b"buffered application payload".to_vec(),
            received_at: 0,
        });
        assert!(
            buffered.is_none(),
            "single buffered message must not overflow the reorder buffer"
        );

        // Shared recording handles survive the move into the supervisor.
        let saw_consequence_triggered = Arc::new(AtomicBool::new(false));
        let saw_message_sent = Arc::new(AtomicBool::new(false));
        let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
            Box::new(DrainRecordingEventLog {
                consequence_triggered: Arc::clone(&saw_consequence_triggered),
                message_sent: Arc::clone(&saw_message_sent),
                any_append: Arc::new(AtomicBool::new(false)),
            });
        let deps = build_drain_test_deps(event_log).await;

        let checkpoint_before = state.checkpoint_events_since;

        // Drive the REAL drain call site: the incoming in-order message (seq 1)
        // is validated, and `now_ms` is past the gap timeout, so the buffered
        // seq-2 application message force-drains through
        // `validate_and_drain_timeouts`' loop — which calls
        // `deliver_plaintext_or_announcement` (→ `None`) then
        // `run_buffered_post_delivery`. A re-added `if let Some` gate here would
        // skip governance for the `None`-typed application message.
        let incoming = drain_test_inner(&ctx, 1);
        let now_ms = 1_700_000_000 + DEFAULT_GAP_TIMEOUT_MS + 10;
        let mut downward_auth_applied: Option<
            scp_runtime_core::context::actor::class_s::ClassSCommitToken,
        > = None;
        validate_and_drain_timeouts(
            &mut ClassCMut::from_state_for_test(&mut state),
            &deps,
            &ctx,
            &incoming,
            now_ms,
            &mut downward_auth_applied,
        )
        .await
        .expect("validate_and_drain_timeouts");
        // The `SuspendAccess` action is a downward-auth GROW, so the drain
        // populated the sink; discharge it (commit performs the fail-closed persist)
        // so the token's Drop guard is satisfied.
        if let Some(token) = downward_auth_applied.take() {
            let _ = token.commit(&state, &deps, &ctx).await;
        }

        // (a) Velocity recorded for the buffered sender via the drain path.
        let velocity = state.governance().velocity_tracker.snapshot_entries();
        assert!(
            velocity.get(ALICE).is_some_and(|ts| !ts.is_empty()),
            "buffered-drain call site must record sender velocity (a re-added `if let Some` gate skips it)"
        );

        // (b) Consequence evaluation/enforcement ran, but a MessageVelocity
        // trigger is NON-CONVERGENT (ADR-051 §6 / phase-2.md ADR-011 amendment):
        // it must NOT append a durable `ConsequenceTriggered` Merkle leaf, and the
        // application message itself appends no `MessageSent` leaf (§9.9.3). That
        // governance DID run is proven by the recorded velocity (a) above and the
        // buffered `ContextEvent::ConsequenceTriggered` (below) — a re-added
        // `if let Some` gate around the call site would skip BOTH.
        assert!(
            !saw_consequence_triggered.load(AtomicOrdering::SeqCst),
            "a MessageVelocity-triggered consequence is non-convergent and MUST NOT \
             append a durable ConsequenceTriggered Merkle leaf (ADR-051 §6)"
        );
        assert!(
            !saw_message_sent.load(AtomicOrdering::SeqCst),
            "a received application message must NOT append a MessageSent Merkle leaf (§9.9.3)"
        );
        // Governance still surfaced the consequence as a local `ContextEvent`,
        // proving the buffered-drain call site DID run enforcement (a re-added
        // `if let Some` gate would leave the buffer without it).
        let saw_triggered_ctx_event = state.receive_buffer.event_log_entries().iter().any(|e| {
            matches!(
                e,
                scp_protocol::context::membership::ContextEvent::ConsequenceTriggered { .. }
            )
        });
        assert!(
            saw_triggered_ctx_event,
            "the buffered-drain call site must surface a ContextEvent::ConsequenceTriggered \
             for the velocity consequence (a re-added `if let Some` gate skips governance)"
        );

        // (c) The checkpoint counter advanced for the drained application
        // message: the buffered-delivery path increments it once unconditionally.
        // The non-durable velocity consequence adds no leaf and so does not
        // additionally advance it. The gated bug left it unchanged entirely.
        assert!(
            state.checkpoint_events_since > checkpoint_before,
            "buffered-drain call site must advance checkpoint_events_since once for the \
             delivery (a re-added `if let Some` gate skips it): \
             before={checkpoint_before}, after={}",
            state.checkpoint_events_since
        );
    }

    // -----------------------------------------------------------------------
    // Regression: a RECEIVED pseudonym announcement must NOT mint a durable
    // Merkle leaf.
    //
    // PseudonymAnnounced is a §9.10.4 routing-bootstrap `ContextEvent` signal,
    // not a durable event (it was removed from the closed `EventType` taxonomy).
    // A received announcement updates the in-memory peer registry and emits a
    // `ContextEvent::PseudonymAnnounced` buffer notification, but a per-receiver,
    // per-arrival-order Merkle append cannot converge across honest members and
    // would false-positive §9.9.3 equivocation detection. This test drives a
    // legitimate in-order announcement through the REAL direct delivery path
    // (`deliver_message_and_drain_buffered`) and asserts (a) the registry was
    // updated (the announcement WAS processed) and (b) NO event was appended to
    // the durable log at all. A re-introduced receive-path append would set
    // `saw_any_append` and fail this test.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn received_announcement_updates_registry_without_durable_append() {
        use crate::helpers::deliver_message_and_drain_buffered;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let ctx = ctx_hex(0x11);
        // `ctx` is a real 64-hex id; key it through the ADR-056 chokepoint for
        // fidelity with production keying (decodes the digest, never re-hashes).
        let ctx_bytes = scp_runtime_core::context::state::context_id_to_bytes(&ctx);
        let mut state: PerContextState = encrypted_state();

        // The direct delivery path requires an Active context handle.
        state
            .handle
            .transition_to(&scp_protocol::context::ContextState::Active)
            .expect("transition to Active");

        // ALICE must be a writable member: the direct path checks membership +
        // `MessagesWrite` before delivering.
        admit_writer(&mut state, ALICE);

        let saw_any_append = Arc::new(AtomicBool::new(false));
        let event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider> =
            Box::new(DrainRecordingEventLog {
                consequence_triggered: Arc::new(AtomicBool::new(false)),
                message_sent: Arc::new(AtomicBool::new(false)),
                any_append: Arc::clone(&saw_any_append),
            });
        let deps = build_drain_test_deps(event_log).await;

        // A legitimate in-order pseudonym announcement (ALICE announces her own
        // routing ID). The drain path reads sequence/timestamp/context/sender
        // from the inner envelope; the announcement payload is the `plaintext`.
        let alice_pseudonym = [0x42u8; 32];
        let announcement = PseudonymAnnouncement {
            tag: PSEUDONYM_ANNOUNCEMENT_TAG.to_owned(),
            member_did: ALICE.to_owned(),
            pseudonym: alice_pseudonym,
        };
        let plaintext = rmp_serde::to_vec_named(&announcement).expect("serialize announcement");
        let inner = drain_test_inner(&ctx, 1);

        let mut downward_auth_applied: Option<
            scp_runtime_core::context::actor::class_s::ClassSCommitToken,
        > = None;
        let consumed = deliver_message_and_drain_buffered(
            &mut ClassCMut::from_state_for_test(&mut state),
            &deps,
            &ctx,
            &ctx_bytes,
            ALICE,
            &inner,
            &plaintext,
            false,
            &mut downward_auth_applied,
        )
        .await
        .expect("deliver_message_and_drain_buffered");
        // No consequence rules are installed here, so the sink stays `None`; the
        // `take()` is a no-op that satisfies the token's Drop guard either way.
        if let Some(token) = downward_auth_applied.take() {
            let _ = token.commit(&state, &deps, &ctx).await;
        }

        // The announcement WAS recognized + processed (consumed as an internal
        // protocol message) and inserted into the in-memory peer registry.
        assert!(
            consumed,
            "a tagged pseudonym announcement must be consumed as an internal protocol message"
        );
        let reg = state.routing.peer_registry().expect("encrypted ⇒ registry");
        assert_eq!(
            reg.get(&DID(ALICE.to_owned())).map(|r| &r.routing_id),
            Some(&alice_pseudonym),
            "a processed announcement must update the in-memory peer registry (its entire function)"
        );

        // But NO durable Merkle leaf was appended on the receive path: a received
        // announcement is buffer-only (§9.9.3 non-convergence). There are no
        // consequence rules installed, so the ONLY append a regression could add
        // is the removed receive-path PseudonymAnnounced leaf.
        assert!(
            !saw_any_append.load(AtomicOrdering::SeqCst),
            "a received pseudonym announcement must NOT mint any durable Merkle leaf (§9.9.3)"
        );
    }

    // -----------------------------------------------------------------------
    // NATIVE-PARITY FOLLOW-UP (#2179): reciprocal-announce mesh completion.
    //
    // The browser client (`scp-client`) completes the §9.10.4 pseudonym mesh over
    // a real relay via RECIPROCAL-ANNOUNCE: when a member records a NEW peer's
    // pseudonym (a DID not previously in its registry) it re-announces its OWN
    // pseudonym, guarded first-time-per-peer so the cascade converges
    // (joiner-announce seed → existing members reciprocate → joiner reciprocates →
    // quiescent). Native `ingest_pseudonym_announcement` records + emits but does
    // NOT reciprocate.
    //
    // This is a GENUINE external constraint, not a deferral dressed as a decision:
    // the native runtime wires no live relay-receive PUMP today, so a native
    // reciprocal has nothing to drive against and is presently untestable
    // end-to-end. Native must adopt reciprocal-announce in
    // `ingest_pseudonym_announcement` WHEN it wires that live receive pump (#2179),
    // so the trigger lands together with the loop that exercises it.
    //
    // This scaffold exercises the trigger CONDITION today (a first-time new-peer
    // recording — the exact event the reciprocal keys on) against the real native
    // ingest and pins the expected contract. It is #[ignore]d until #2179 wires the
    // receive pump, at which point it is extended to assert the outbound reciprocal
    // announcement (this member's own pseudonym, first-time-per-peer guarded) and
    // un-ignored.
    // -----------------------------------------------------------------------

    #[test]
    #[ignore = "native reciprocal-announce follow-up — see #2179"]
    fn native_reciprocal_announce_on_new_peer_is_a_follow_up() {
        let mut state = encrypted_state();
        let ctx = ctx_hex(0x11);
        // ALICE (this member) holds her own local pseudonym; BOB is a brand-new
        // peer whose announcement ALICE is about to ingest for the first time.
        let alice_pseudonym = [0xA1u8; 32];
        ClassCMut::from_state_for_test(&mut state)
            .routing_mut()
            .set_local_pseudonym(alice_pseudonym);

        // Precondition: BOB is NOT yet known — recording him is a FIRST-TIME new
        // peer, the exact event reciprocal-announce keys on.
        assert!(
            state
                .routing
                .peer_registry()
                .expect("encrypted ⇒ registry")
                .get(&DID(BOB.to_owned()))
                .is_none(),
            "BOB must be unknown before the ingest so this is a first-time new-peer recording"
        );

        let bob_pseudonym = [0xB0u8; 32];
        let outcome = ingest_pseudonym_announcement(
            &mut ClassCMut::from_state_for_test(&mut state),
            BOB,
            &announcement_bytes(BOB, bob_pseudonym),
            &ctx,
            None,
        );
        assert!(
            matches!(outcome, AnnouncementOutcome::Recorded),
            "a legitimate new-peer announcement is recorded"
        );
        assert_eq!(
            state
                .routing
                .peer_registry()
                .expect("encrypted ⇒ registry")
                .get(&DID(BOB.to_owned()))
                .map(|r| &r.routing_id),
            Some(&bob_pseudonym),
            "BOB's pseudonym is now recorded (the first-time trigger fired)"
        );

        // EXPECTED (unmet today — #2179): recording BOB as a NEW peer must drive a
        // RECIPROCAL announcement of ALICE's own pseudonym so BOB learns ALICE — the
        // mesh-completion half of §9.10.4. Native produces no reciprocal here because
        // there is no live receive pump to carry it; when #2179 wires that pump this
        // test asserts the outbound reciprocal announcement is produced, then is
        // un-ignored. Fail loudly if run so the gap is never mistaken for closed.
        panic!(
            "native reciprocal-announce is not implemented — recording a new peer must \
             trigger a reciprocal announcement of this member's own pseudonym (#2179)"
        );
    }

    // -----------------------------------------------------------------------
    // Consistency-checkpoint wire message (§9.9.3, §23.7)
    // -----------------------------------------------------------------------

    use scp_runtime_core::context::state::{CHECKPOINT_PAYLOAD_TAG, CheckpointMessage};

    fn sample_checkpoint(sender: &str) -> scp_event_log::checkpoint::ConsistencyCheckpoint {
        scp_event_log::checkpoint::ConsistencyCheckpoint {
            context_id: "ctx-1".to_owned(),
            sender_did: DID(sender.to_owned()),
            event_count: 42,
            merkle_root: [7u8; 32],
            epoch: Some(3),
            timestamp: 1_700_000_000,
            signature: vec![0xAB; 64],
        }
    }

    /// The on-the-wire checkpoint message round-trips through `MessagePack`
    /// (the format `send_checkpoint` produces and `deliver_checkpoint_message`
    /// consumes).
    #[test]
    fn checkpoint_message_roundtrips_over_messagepack() {
        let msg = CheckpointMessage {
            tag: CHECKPOINT_PAYLOAD_TAG.to_owned(),
            checkpoint: sample_checkpoint(ALICE),
        };
        let bytes = rmp_serde::to_vec_named(&msg).expect("serialize checkpoint message");
        let decoded: CheckpointMessage =
            rmp_serde::from_slice(&bytes).expect("deserialize checkpoint message");
        assert_eq!(decoded.tag, CHECKPOINT_PAYLOAD_TAG);
        assert_eq!(decoded.checkpoint, msg.checkpoint);
    }

    /// The checkpoint tag is `\0`-prefixed so ordinary UTF-8 application
    /// content can never be mistaken for a checkpoint message, mirroring the
    /// pseudonym-announcement tag invariant.
    #[test]
    fn checkpoint_tag_is_null_prefixed() {
        assert!(
            CHECKPOINT_PAYLOAD_TAG.starts_with('\0'),
            "checkpoint tag must be null-prefixed to avoid UTF-8 content collision"
        );
        assert_ne!(
            CHECKPOINT_PAYLOAD_TAG, PSEUDONYM_ANNOUNCEMENT_TAG,
            "checkpoint and announcement tags must be distinct"
        );
    }
}

/// Tests for the persist paths after the Supervisor has dropped (ADR-049
/// Decision 16): no floor export exists, so nothing is persisted and the caller
/// gets [`ContextError::SupervisorShutDown`]. The fixture lives in
/// `scp_runtime_core::context::supervisor::test_support::dropped_supervisor`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod dropped_supervisor_tests {
    use std::sync::atomic::Ordering;

    use scp_runtime_core::context::supervisor::test_support::dropped_supervisor::{
        Fixture, assert_shut_down, ctx_hex, state,
    };

    #[tokio::test]
    async fn persist_paths_write_with_live_supervisor() {
        let f = Fixture::new(crate::test_support::test_domain_handlers())
            .await
            .expect("dropped-supervisor fixture");
        let st = state();
        assert!(
            scp_runtime_core::context::snapshot::build_snapshot_for_persist(
                &st,
                &f.deps,
                &ctx_hex()
            )
            .is_ok()
        );
        scp_runtime_core::context::snapshot::persist_state_best_effort(&st, &f.deps, &ctx_hex())
            .await;
        assert_eq!(f.persists.load(Ordering::SeqCst), 1);
        scp_runtime_core::context::snapshot::persist_state_fail_closed(&st, &f.deps, &ctx_hex())
            .await
            .expect("fail-closed persist with a live supervisor");
        assert_eq!(f.persists.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn persist_paths_write_nothing_after_supervisor_drops() {
        let f = Fixture::new(crate::test_support::test_domain_handlers())
            .await
            .expect("dropped-supervisor fixture")
            .drop_supervisor();
        let st = state();
        assert_shut_down(
            &scp_runtime_core::context::snapshot::build_snapshot_for_persist(
                &st,
                &f.deps,
                &ctx_hex(),
            ),
        );
        scp_runtime_core::context::snapshot::persist_state_best_effort(&st, &f.deps, &ctx_hex())
            .await;
        assert_shut_down(
            &scp_runtime_core::context::snapshot::persist_state_fail_closed(
                &st,
                &f.deps,
                &ctx_hex(),
            )
            .await,
        );
        assert_eq!(
            f.persists.load(Ordering::SeqCst),
            0,
            "no snapshot with empty floors may be persisted"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod receive_route_tests {
    use scp_protocol::context::ContextError;
    use scp_protocol::envelope::inner::MessageType;
    use scp_runtime_core::crypto::mls::two_party_test_support::{
        alice_signing_key, pair_resolver_for_test,
    };

    use super::{ReceiveRoute, verify_and_unwrap};

    const ALICE: &str = "did:dht:z6MkReceiveRouteAliceReceiveRouteAliceRecv1";
    const BOB: &str = "did:dht:z6MkReceiveRouteBobReceiveRouteBobReceiveRo1";
    const CTX: &str = "receive-route-ctx";

    /// Alice's correctly signed inner envelope of `message_type`.
    fn alice_inner(message_type: MessageType) -> scp_runtime_core::envelope::inner::InnerEnvelope {
        let params = scp_runtime_core::envelope::inner::InnerEnvelopeParams {
            version: scp_protocol::envelope::SCP_PROTOCOL_VERSION,
            context_id: CTX,
            sender_did: ALICE,
            epoch: 0,
            generation: 0,
            sequence: 0,
            timestamp: 1_700_000_000,
            message_type,
            payload: b"recovery notification",
            provenance: None,
            signing_key_id: scp_did::SigningKeyId::Active,
        };
        scp_runtime_core::envelope::inner::sign::create_inner_envelope_raw(
            &params,
            &alice_signing_key(),
        )
        .expect("alice signs the inner envelope")
    }

    fn verify(
        message_type: MessageType,
        sender_is_admin: bool,
    ) -> Result<(ReceiveRoute, Vec<u8>), ContextError> {
        let access_key = scp_protocol::crypto::access_keys::generate_access_key(CTX, BOB);
        verify_and_unwrap(
            &pair_resolver_for_test(ALICE, BOB),
            &alice_inner(message_type),
            ALICE,
            CTX,
            BOB,
            &access_key,
            || sender_is_admin,
        )
    }

    /// The route comes from the envelope: a Recovery envelope from a sender
    /// the predicate says holds no `ContextClose` is refused, and the same
    /// envelope from an admin is delivered on the Recovery route.
    #[test]
    fn recovery_from_a_non_admin_is_refused() {
        assert!(
            matches!(
                verify(MessageType::Recovery, false),
                Err(ContextError::PermissionDenied(_))
            ),
            "a non-admin's Recovery envelope must be refused"
        );
        let (route, plaintext) = verify(MessageType::Recovery, true).unwrap();
        assert_eq!(route, ReceiveRoute::Recovery);
        assert_eq!(plaintext, b"recovery notification");
    }

    /// A `GovernanceProposal` (0x06) or `GovernanceVote` (0x07) envelope is
    /// refused by the public function itself, whatever the predicate says.
    #[test]
    fn governance_types_are_refused() {
        for (message_type, byte) in [
            (MessageType::GovernanceProposal, "0x06"),
            (MessageType::GovernanceVote, "0x07"),
        ] {
            let result = verify(message_type, true);
            assert!(
                matches!(&result, Err(ContextError::GovernanceFailed(m)) if m.ends_with(byte)),
                "{byte}: {result:?}"
            );
        }
    }
}
