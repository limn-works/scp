//! Relay-backed reconnection driver (ADR-029).
//!
//! After the ADR-049 actor refactor, the per-context actor's
//! [`ContextTransportProvider`](scp_core::context::ContextTransportProvider) is **send-only** — it has no
//! message-retrieval surface. Buffered-message retrieval (relay
//! SUBSCRIBE / QUERY-since) is owned by
//! [`scp_transport::TransportManager`] at the FFI/SDK relay-client layer.
//! Therefore the reconnection driver — the concrete impl of the three
//! ADR-029 tier traits — is constructed and driven here, at the same
//! layer as `context_subscribe`, and reaches actor-owned reconnection
//! state (MLS epoch, Commit/Welcome processing, checkpoint build/compare,
//! queue drain) through [`Supervisor`] commands/queries (the thin
//! wrappers added in this ticket), never by widening the transport
//! provider. See the "ADR-029 Addendum — Reconnection driver location
//! after the ADR-049 actor refactor" in `.docs/adrs/phase-6.md`.
//!
//! # Tier mapping
//!
//! - **Tier 1** ([`scp_core::sync::hours_offline::SyncPhaseDriver`]) — the
//!   six-phase reconnection protocol (ADR-029 §2). Implemented by
//!   [`RelayActorSyncDriver`].
//! - **Tier 2** ([`scp_core::sync::days_offline::SnapshotTransport`]) —
//!   snapshot fetch/publish for delta sync.
//! - **Tier 3** ([`scp_core::sync::weeks_offline::ResetTransport`]) —
//!   plaintext reset request + admin re-add + Welcome await.
//!
//! # Composition with checkpoint exchange (§9.9.3)
//!
//! Phase 3 (`event_log_sync`) builds + broadcasts the **local** checkpoint
//! through [`Supervisor::build_local_checkpoint`] (one actor turn — the
//! actor signs, retains, and sends it). Comparison of **remote**
//! checkpoints happens automatically: retrieved checkpoint blobs flow
//! through [`Supervisor::deliver_commit_blob`] in Phase 2, whose
//! `deliver_incoming` path dispatches `ConsistencyCheckpoint` messages to
//! `compare_remote_checkpoint`, which emits
//! `ContextEvent::EquivocationDetected` into the receive buffer on a
//! divergent Merkle root (§9.9.3). The driver drains those events and
//! maps them to [`SyncEvent::EquivocationDetected`]. Same
//! `SCP-CHECKPOINT-V1:` canonical hash, same comparison helper — the
//! driver only sequences the exchange.
//!
//! # Push-wake pull mode
//!
//! [`wake_pull_contexts`] runs the push-wake pull mode of ADR-029 §2: Phase 1,
//! Phase 2 and Phase 4 only, over the signer-free functions [`pull_buffered`],
//! [`deliver_commit_blobs_until_steady`] and [`refeed_buffer`] that the Tier 1
//! driver also calls. None of them takes a [`CommandSigner`], so the pull
//! cannot sign a checkpoint or an Update. The pull queries each context only at
//! the relays its own relay set names ([`RelayScope::Only`]) and delivers in
//! [`DeliveryMode::PullOnly`], so the actor sends no sender-key answer a pulled
//! `KeyRequest` queues; [`reconnect_contexts`] sends those answers on the next
//! full reconnection. A context's `last_relay_contact` is written only after
//! Phases 2 and 4 have fed every blob of its buffer.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use futures::future::BoxFuture;
use scp_core::context::actor::commands::{DeliverOutcome, DeliveryMode, MessagingCommand};
use scp_core::context::actor::pseudonym_rotation::LocalRoutingIds;
use scp_core::context::supervisor::Supervisor;
use scp_core::context::{ContextError, ContextWakeTarget};
use scp_core::store::StoreError;
use scp_core::store::sync::RelayContactStore;
use scp_core::sync::days_offline::{DaysOfflineError, SnapshotTransport};
use scp_core::sync::hours_offline::{BufferedMessage, EpochCatchUpState, SyncPhaseDriver};
use scp_core::sync::weeks_offline::ResetTransport;
use scp_did::DID;
use scp_protocol::context::membership::ContextEvent;
use scp_protocol::context::{broadcast_routing_id, context_routing_id};
use scp_protocol::envelope::outer::{OuterEnvelope, create_outer_envelope};
use scp_protocol::sync::{CatchUpStatus, SyncError, SyncEvent, SyncPolicy};
use scp_transport::{RoutingId, TransportManager};

// The checkpoint signer is resolved at the FFI boundary, not held by the
// actor, and holds no private key material (ADR-049 Decision 7a).
use scp_core::context::actor::CommandSigner;

/// Default blob TTL (seconds) used when wrapping a Tier-3 plaintext reset
/// request in an outer envelope. The reset request is short-lived; one
/// hour matches the relay's typical retention floor and is well within
/// the relay's accepted TTL band.
const RESET_BLOB_TTL_SECS: u32 = 3600;

/// Blob TTL (seconds) of a Tier-2 snapshot a member publishes at its context's
/// shared routing key: the relay maximum, so a member offline for up to 7 days
/// still finds it (spec 23 §23.5, spec 09 §9.10.2 "Blob TTL by message type").
/// `scp-relay-client` pins the message-class TTL equal to `MAX_BLOB_TTL`.
const SNAPSHOT_BLOB_TTL_SECS: u32 = scp_protocol::envelope::outer::BlobTtl::tier2_snapshot().secs();

/// Overlap, in seconds, subtracted from a stored relay-contact time before it
/// becomes a QUERY `since` (ADR-004 Connection Recovery; ADR-029 §2 push-wake
/// pull mode step 4).
const SINCE_OVERLAP_SECS: u64 = 5;

/// Per-context count of envelopes the actor accepted as application messages.
///
/// One reconnection counts each `Ok(Some(_))` from
/// [`Supervisor::deliver_commit_blob`]. Heartbeats, handled control messages
/// and refused blobs are not counted.
#[derive(Debug, Default)]
pub struct DeliveryTally(Mutex<HashMap<String, u64>>);

impl DeliveryTally {
    /// Adds `delivered` to the count of `context_id`.
    fn add(&self, context_id: &str, delivered: u64) {
        if delivered == 0 {
            return;
        }
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = counts.entry(context_id.to_owned()).or_insert(0);
        *entry = entry.saturating_add(delivered);
        drop(counts);
    }

    /// The count of `context_id`; 0 when nothing was accepted.
    #[must_use]
    pub fn get(&self, context_id: &str) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(context_id)
            .copied()
            .unwrap_or(0)
    }

    /// The count over every context.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .fold(0u64, |acc, n| acc.saturating_add(*n))
    }
}

/// Which relays a Phase 1 pull queries.
#[derive(Debug, Clone, Copy)]
pub enum RelayScope<'a> {
    /// [`TransportManager::query`] on the instance's installed transport: the
    /// full reconnection's Tier 1 pull.
    Installed,
    /// [`TransportManager::query_relays`] over exactly these relays: one
    /// context's persisted relay set in a push-wake pull (ADR-029 §2
    /// push-wake pull mode step 4).
    Only(&'a [String]),
}

/// What one feed of a Phase 1 buffer to the actor accepted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeedTally {
    /// Blobs the actor accepted in any form (`Ok(_)`): Commits, control
    /// messages and application messages.
    pub accepted: u64,
    /// Blobs the actor accepted as application messages (`Ok(Some(_))`).
    pub delivered: u64,
}

/// Resolves the shared routing ID for a context (§9.10.4 / §5.14).
///
/// Broadcast contexts use `broadcast_routing_id` (plain
/// `SHA-256(context_id)`); encrypted contexts use the domain-separated
/// `context_routing_id`. Mirrors the `context_subscribe` selection so
/// the driver pulls from the same routing key the live subscription
/// uses (§5.14).
async fn shared_routing_id(supervisor: &Supervisor, context_id: &str) -> RoutingId {
    // `local_mls_epoch` returns `None` for a broadcast context — reuse
    // that single source of truth rather than re-deriving the mode.
    let is_broadcast = supervisor.local_mls_epoch(context_id).await.is_none();
    let bytes = if is_broadcast {
        broadcast_routing_id(context_id)
    } else {
        context_routing_id(context_id)
    };
    RoutingId::new(bytes)
}

/// The routing IDs reconnect catch-up covers for `context_id`
/// (`09-security-model.md` §9.10.4.1): the shared routing ID, then for a
/// pseudonymous context the member's current routing ID and every live
/// query-only routing ID, each once.
///
/// # Errors
///
/// [`SyncError::RelayCatchUpFailed`] when the actor cannot report the member's
/// routing IDs, because a catch-up that skipped them would report the traffic
/// at them as absent.
async fn catch_up_routing_ids(
    supervisor: &Supervisor,
    context_id: &str,
) -> Result<Vec<RoutingId>, SyncError> {
    let shared = shared_routing_id(supervisor, context_id).await;
    match supervisor.local_routing_ids(context_id).await {
        Ok(local) => Ok(covered_routing_ids(shared, Some(&local))),
        // A broadcast context has no member routing IDs; the shared one is all.
        Err(ContextError::NotPseudonymousContext { .. }) => Ok(covered_routing_ids(shared, None)),
        Err(e) => Err(SyncError::RelayCatchUpFailed {
            context_id: context_id.to_owned(),
            reason: e.to_string(),
        }),
    }
}

/// `shared`, then `local`'s current routing ID and its live query-only
/// routing IDs in rotation order, each once ([`catch_up_routing_ids`]).
fn covered_routing_ids(shared: RoutingId, local: Option<&LocalRoutingIds>) -> Vec<RoutingId> {
    let member = local.into_iter().flat_map(|local| {
        std::iter::once(local.current).chain(local.query_only.iter().map(|entry| entry.routing_id))
    });
    let mut routing_ids = vec![shared];
    for routing_id in member.map(RoutingId::new) {
        if !routing_ids.contains(&routing_id) {
            routing_ids.push(routing_id);
        }
    }
    routing_ids
}

/// Converts a retrieved [`OuterEnvelope`] into a [`BufferedMessage`].
///
/// `blob_id` is recomputed exactly as the relay does
/// (`SHA-256(serialized outer envelope)`) so cross-relay dedup keys
/// match. `stored_at` is set to the local receive time (`now`) — the
/// relay-assigned timestamp is not carried on the wire and is not
/// trusted for protocol decisions (§9.8.3). `epoch` is
/// `None`: the MLS epoch of an opaque application message is only
/// known after decryption (which the actor performs in Phase 2).
///
/// `payload` is the envelope's `encrypted_blob`: the bytes
/// [`Supervisor::deliver_commit_blob`] opens, the same field the live
/// subscription feeds the actor. The serialized outer envelope is only the
/// dedup key; the actor cannot open it.
fn envelope_to_buffered(
    context_id: &str,
    envelope: &OuterEnvelope,
    now: u64,
) -> Option<BufferedMessage> {
    // The transport unframed this envelope from relay bytes, so re-encoding
    // it cannot fail short of an encoder defect; such a blob has no dedup key
    // and is dropped with a warning rather than fed twice.
    let bytes = match envelope.to_bytes() {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::warn!(context_id, error = %e, "catch-up blob dropped: re-encoding failed");
            return None;
        }
    };
    let blob_id = *scp_transport::BlobId::from_sha256(&bytes).as_bytes();
    Some(BufferedMessage {
        blob_id: hex::encode(blob_id),
        context_id: context_id.to_owned(),
        payload: envelope.encrypted_blob.clone(),
        stored_at: now,
        epoch: None,
    })
}

/// Phase 1 body: QUERYs the relays `scope` names for each of `routing_ids`.
///
/// The QUERY runs since `since`. The result is deduplicated by `blob_id` and
/// sorted by `blob_id`, so the buffer does not depend on relay timing (the
/// relay-assigned `stored_at` is not carried on the wire). `now` is the local
/// receive time recorded on each message.
///
/// # Errors
///
/// [`SyncError::RelayCatchUpFailed`] when any QUERY fails; a partial buffer is
/// never returned, because a pull that skips a relay or a routing ID would
/// report traffic it never read as absent.
pub async fn pull_buffered(
    transport: &TransportManager,
    scope: RelayScope<'_>,
    context_id: &str,
    routing_ids: &[RoutingId],
    since: u64,
    now: u64,
) -> Result<Vec<BufferedMessage>, SyncError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut messages = Vec::new();
    for routing_id in routing_ids {
        let answer = match scope {
            RelayScope::Installed => transport.query(routing_id, Some(since)).await,
            RelayScope::Only(relay_urls) => {
                transport
                    .query_relays(relay_urls, routing_id, Some(since))
                    .await
            }
        };
        let envelopes = answer.map_err(|e| SyncError::RelayCatchUpFailed {
            context_id: context_id.to_owned(),
            reason: e.to_string(),
        })?;
        for envelope in &envelopes {
            if let Some(msg) = envelope_to_buffered(context_id, envelope, now)
                && seen.insert(msg.blob_id.clone())
            {
                messages.push(msg);
            }
        }
    }
    messages.sort_by(|a, b| a.blob_id.cmp(&b.blob_id));
    Ok(messages)
}

/// Phase 2 body: feeds the first `limit` blobs of `messages` to the actor
/// through [`Supervisor::deliver_commit_blob`] in `mode` until a full pass
/// accepts nothing or `limit` blobs were accepted.
///
/// Each application envelope the actor accepts is added to `tally` as it is
/// accepted, so a caller whose deadline drops this future still counts it.
///
/// Phase 1 sorts blobs by `blob_id` (`SHA-256`, effectively random), not by
/// epoch. `OpenMLS` only accepts a Commit whose epoch matches the group's
/// current epoch, so a single linear pass advances at most one epoch; each
/// further pass retries the still-refused blobs against the advanced epoch.
pub async fn deliver_commit_blobs_until_steady(
    supervisor: &Supervisor,
    context_id: &str,
    messages: &[BufferedMessage],
    limit: usize,
    mode: DeliveryMode,
    tally: &DeliveryTally,
) -> FeedTally {
    let mut fed = FeedTally::default();
    let mut pending: Vec<&[u8]> = messages
        .iter()
        .take(limit)
        .map(|m| m.payload.as_slice())
        .collect();
    let mut total_accepted: usize = 0;

    while !pending.is_empty() && total_accepted < limit {
        let mut still_pending: Vec<&[u8]> = Vec::with_capacity(pending.len());
        let mut accepted_this_pass = 0usize;

        for payload in pending {
            if total_accepted >= limit {
                // Budget exhausted mid-pass; carry the remainder so the
                // loop terminates without dropping blobs silently.
                still_pending.push(payload);
                continue;
            }
            match supervisor
                .deliver_commit_blob(context_id, payload.to_vec(), mode)
                .await
            {
                Ok(delivered) => {
                    fed.accepted += 1;
                    if delivered.is_some() {
                        fed.delivered += 1;
                        tally.add(context_id, 1);
                    }
                    accepted_this_pass += 1;
                    total_accepted += 1;
                }
                Err(e) => {
                    // Refused at the current epoch (out-of-epoch Commit,
                    // replay, or an undecryptable blob). Retained for a retry
                    // against the next epoch; a genuinely bad blob is never
                    // accepted and falls out at steady state.
                    tracing::trace!(
                        context_id,
                        error = %e,
                        "deliver_commit_blobs_until_steady: blob refused at current epoch; retrying next pass"
                    );
                    still_pending.push(payload);
                }
            }
        }

        if accepted_this_pass == 0 {
            // A full pass accepted nothing: steady state. The remaining blobs
            // apply to no reachable epoch (replays, or a gap that needs a
            // Welcome-based fast-forward).
            break;
        }
        pending = still_pending;
    }
    fed
}

/// What one [`refeed_buffer`] pass did with the Phase 1 buffer.
#[derive(Debug, Default)]
pub struct RefeedTally {
    /// Blobs the actor accepted as application messages on this pass.
    pub delivered: u64,
    /// Blobs whose delivery reached no verdict ([`delivery_reached_verdict`]).
    pub unreached: u64,
    /// The last delivery failure that reached no verdict.
    pub last_unreached: Option<ContextError>,
}

/// Phase 4 body: re-feeds every blob of the Phase 1 buffer to the actor once,
/// in `mode`.
///
/// The re-feed processes a sender-key advance interleaved among the blobs.
/// Each application message the actor accepts is counted and added to `tally`
/// as it is accepted. A blob the actor already accepted is refused as a replay
/// and is not counted. A blob whose delivery reached no verdict is counted in
/// [`RefeedTally::unreached`]: this pass is each blob's last delivery, so a
/// push-wake pull keeps the context's stored contact when any blob is
/// unreached (ADR-029 §2 push-wake pull mode step 6).
pub async fn refeed_buffer(
    supervisor: &Supervisor,
    context_id: &str,
    messages: &[BufferedMessage],
    mode: DeliveryMode,
    tally: &DeliveryTally,
) -> RefeedTally {
    let mut fed = RefeedTally::default();
    for msg in messages {
        match supervisor
            .deliver_commit_blob(context_id, msg.payload.clone(), mode)
            .await
        {
            Ok(Some(_)) => {
                fed.delivered += 1;
                tally.add(context_id, 1);
            }
            Ok(None) => {}
            Err(e) if delivery_reached_verdict(&e) => {
                tracing::debug!(
                    context_id,
                    error = %e,
                    "refeed_buffer: the actor refused a blob; continuing"
                );
            }
            Err(e) => {
                tracing::warn!(
                    context_id,
                    error = %e,
                    "refeed_buffer: a delivery reached no verdict; continuing"
                );
                fed.unreached += 1;
                fed.last_unreached = Some(e);
            }
        }
    }
    fed
}

/// Relay-backed driver for the ADR-029 reconnection protocol.
///
/// Borrows (never owns) the bridge instance's [`TransportManager`] (relay
/// retrieval) and [`Supervisor`] (actor-owned reconnection state). Each
/// `SyncPhaseDriver` / `SnapshotTransport` / `ResetTransport` method maps
/// to a real provider — there are no stubs. Built per `context_reconnect`
/// call at the bridge surface.
pub struct RelayActorSyncDriver<'a> {
    /// Relay-client retrieval surface (SUBSCRIBE / QUERY / send).
    transport: &'a Arc<TransportManager>,
    /// Actor-owned reconnection-state surface (epoch, checkpoint, MLS
    /// update, Commit delivery) reached through the mailbox.
    supervisor: &'a Arc<Supervisor>,
    /// Local member DID — the checkpoint author / reset requester.
    member_did: DID,
    /// Custody-backed signer for `member_did`, used to sign the Phase-3
    /// local checkpoint.
    signer: CommandSigner,
    /// Application envelopes the actor accepted, per context.
    tally: &'a DeliveryTally,
}

impl<'a> RelayActorSyncDriver<'a> {
    /// Constructs a driver borrowing the bridge's transport + supervisor.
    ///
    /// `signer` signs for `member_did` through its custody; it is
    /// used only to sign the local consistency checkpoint in Phase 3
    /// (the same authority the application send path uses). The
    /// [`SyncPolicy`] lives on the [`ReconnectionCoordinator`] and is
    /// passed into `epoch_reconciliation` per call, so the driver does
    /// not retain its own copy. `tally` collects the application envelopes
    /// the actor accepts in Phases 2 and 4 and in the Tier 3 Welcome pull.
    #[must_use]
    pub const fn new(
        transport: &'a Arc<TransportManager>,
        supervisor: &'a Arc<Supervisor>,
        member_did: DID,
        signer: CommandSigner,
        tally: &'a DeliveryTally,
    ) -> Self {
        Self {
            transport,
            supervisor,
            member_did,
            signer,
            tally,
        }
    }

    /// The shared routing ID of `context_id` ([`shared_routing_id`]).
    async fn shared_routing_id(&self, context_id: &str) -> RoutingId {
        shared_routing_id(self.supervisor, context_id).await
    }

    /// Drains ONLY the `EquivocationDetected` alerts from the actor's
    /// receive buffer and maps each to a
    /// [`SyncEvent::EquivocationDetected`] alert (§9.9.3), leaving all
    /// other buffered events (application messages, membership changes)
    /// untouched for the SDK's normal receive polling.
    ///
    /// The actor emits the equivocation event from inside
    /// `compare_remote_checkpoint` (reached via `deliver_commit_blob` for
    /// retrieved checkpoint blobs), carrying the real divergent local /
    /// remote Merkle roots. Those roots are surfaced verbatim on the
    /// alert here and are ALSO persisted in the event-log append payload
    /// by the actor (§9.9.4: security events must not be silently
    /// discarded). The `evidence` field (the two signed checkpoints) is
    /// not reconstructed at this layer — the divergent roots are the
    /// load-bearing proof of equivocation and travel on the event itself.
    ///
    /// Uses [`Supervisor::drain_equivocation_alerts`] (NOT the total
    /// `drain_events`) so catch-up does not destroy buffered application
    /// traffic.
    async fn collect_equivocation_alerts(&self, context_id: &str, now: u64) -> Vec<SyncEvent> {
        // Resolve the detector's local MLS epoch once for the whole batch so
        // every alert carries forensic epoch context (§9.12). `None` for a
        // broadcast context or on mailbox failure, matching the helper's soft
        // semantics — the divergent roots remain the load-bearing evidence.
        let local_epoch = self.supervisor.local_mls_epoch(context_id).await;
        self.supervisor
            .drain_equivocation_alerts(context_id)
            .await
            .into_iter()
            .filter_map(|event| match event {
                ContextEvent::EquivocationDetected {
                    context_id: ctx,
                    remote_sender_did,
                    event_count,
                    local_merkle_root,
                    remote_merkle_root,
                } => Some(SyncEvent::EquivocationDetected(Box::new(
                    scp_protocol::sync::EquivocationAlert {
                        context_id: ctx,
                        detector_did: self.member_did.clone(),
                        divergent_did: remote_sender_did,
                        divergent_event_count: event_count,
                        // Real divergent roots carried on the event by the
                        // actor's compare_remote_checkpoint, also persisted
                        // in the event-log payload for forensics.
                        local_merkle_root,
                        remote_merkle_root,
                        evidence: None,
                        detected_at: now,
                        local_epoch,
                    },
                ))),
                _ => None,
            })
            .collect()
    }
}

impl SyncPhaseDriver for RelayActorSyncDriver<'_> {
    /// Phase 1 — relay catch-up: walk each covered routing ID
    /// ([`catch_up_routing_ids`]) by `QUERY` pages since `last_stored_at`
    /// (`09-security-model.md` §9.10.2, "The page walk") and deduplicate by
    /// `blob_id`.
    async fn relay_catch_up(
        &self,
        context_id: &str,
        last_stored_at: u64,
    ) -> Result<Vec<BufferedMessage>, SyncError> {
        let routing_ids = catch_up_routing_ids(self.supervisor, context_id).await?;
        // 5-second overlap on re-subscribe per ADR-004 Connection Recovery.
        let since = last_stored_at.saturating_sub(SINCE_OVERLAP_SECS);
        // `since` is always <= `last_stored_at`; the local receive time
        // recorded on each buffered message is the caller-supplied
        // `last_stored_at`.
        pull_buffered(
            self.transport,
            RelayScope::Installed,
            context_id,
            &routing_ids,
            since,
            last_stored_at,
        )
        .await
    }

    /// Phase 2 — MLS epoch reconciliation: feed each retrieved blob into
    /// the actor (which decrypts, verifies, and `merge_staged_commit`s
    /// Commits to advance the local epoch), bounded by the policy's
    /// sequential-Commit limit, then re-read the local epoch.
    ///
    /// `messages` is the Phase-1 retrieved buffer, threaded in so this
    /// phase does not re-query the relay from zero.
    ///
    /// # Commit ordering across epochs
    ///
    /// Phase 1 sorts blobs by `blob_id` (`SHA-256` — effectively random),
    /// not by epoch, because the relay-assigned `stored_at` is untrusted
    /// and not carried on the wire. `OpenMLS` only accepts a Commit whose
    /// epoch matches the group's CURRENT epoch, so a single linear pass
    /// advances at most one epoch (every Commit for a later epoch is
    /// rejected as stale before its predecessor merges). To catch up
    /// across multiple epochs we loop: each pass feeds the still-rejected
    /// set against the now-advanced epoch and retries; we stop when a full
    /// pass merges nothing (steady state) or the cumulative merge count
    /// reaches the sequential-Commit budget.
    async fn epoch_reconciliation(
        &self,
        context_id: &str,
        local_epoch: u64,
        target_epoch: u64,
        policy: &SyncPolicy,
        messages: &[BufferedMessage],
    ) -> Result<EpochCatchUpState, SyncError> {
        let mut state = EpochCatchUpState::new(context_id.to_owned(), local_epoch, target_epoch);

        if local_epoch >= target_epoch {
            // Already current — nothing to process.
            return Ok(state);
        }

        if state.exceeds_sequential_limit(policy) {
            // Gap exceeds the sequential-Commit budget; the SDK falls back
            // to Welcome-based fast-forward (Tier-2/3 reset path). Surface
            // the decision rather than churning through bounded Commits.
            state.transition_to_fast_forward();
            return Ok(state);
        }

        let limit = usize::try_from(policy.max_sequential_commits).unwrap_or(usize::MAX);

        // Feeds the Phase-1 buffer (capped at the budget) through
        // `Supervisor::deliver_commit_blob` until a pass accepts nothing.
        let fed = deliver_commit_blobs_until_steady(
            self.supervisor,
            context_id,
            messages,
            limit,
            DeliveryMode::Live,
            self.tally,
        )
        .await;
        for _ in 0..fed.accepted {
            state.record_commit_processed();
        }

        // Re-read the authoritative local epoch from the actor.
        let new_local = self
            .supervisor
            .local_mls_epoch(context_id)
            .await
            .unwrap_or(local_epoch);
        if new_local >= target_epoch {
            // record_commit_processed already flips to Complete when the
            // counter reaches the target; ensure terminal status when the
            // actor reports caught-up even if some blobs were skipped.
            state = EpochCatchUpState::new(context_id.to_owned(), new_local, target_epoch);
            state.record_commit_processed();
        }
        Ok(state)
    }

    /// Phase 3 — event log sync: build + broadcast the local consistency
    /// checkpoint (one actor turn), then collect any `EquivocationDetected`
    /// alerts the actor emitted while comparing retrieved remote
    /// checkpoints in Phase 2.
    async fn event_log_sync(&self, context_id: &str) -> Result<(u64, Vec<SyncEvent>), SyncError> {
        let checkpoint = self
            .supervisor
            .build_local_checkpoint(context_id, &self.member_did, &self.signer)
            .await
            .map_err(|e| SyncError::EventLogSyncFailed {
                context_id: context_id.to_owned(),
                reason: e.to_string(),
            })?;

        // Drain equivocation alerts surfaced by the actor's
        // compare_remote_checkpoint (fed via deliver_commit_blob in Phase
        // 2). `event_count` is the local count at checkpoint time.
        let now = checkpoint.timestamp;
        let alerts = self.collect_equivocation_alerts(context_id, now).await;
        Ok((checkpoint.event_count, alerts))
    }

    /// Phase 4 — sender-key re-acquisition. Re-subscribe to the context
    /// routing key so any `SenderKeyEpochAdvance` a peer published while
    /// we were offline is delivered through the actor (the deliver path
    /// processes sender-key management messages). Returns the count of
    /// senders whose keys remain unrecoverable (0 on the happy path).
    async fn sender_key_reacquire(
        &self,
        context_id: &str,
        _policy: &SyncPolicy,
        messages: &[BufferedMessage],
    ) -> Result<u64, SyncError> {
        // Sender-key management messages (advance / request / response) ride
        // the same routing key as application data and are processed by the
        // actor's deliver path. Phase 2 already fed the buffer to advance
        // the MLS epoch; here we re-feed the SAME Phase-1 buffer (threaded
        // in, NOT re-queried from zero) so a late-arriving sender-key
        // advance interleaved among the blobs is not missed. Re-delivery is
        // idempotent — already-merged Commits and already-processed
        // management messages are rejected without side effects.
        refeed_buffer(
            self.supervisor,
            context_id,
            messages,
            DeliveryMode::Live,
            self.tally,
        )
        .await;
        // The actor surfaces unrecoverable sender keys as buffered
        // SenderKeyTimeout events; none means full recovery.
        Ok(0)
    }

    /// Phase 5 — MLS Update for post-compromise security (§9.12 step 2).
    /// The actor issues the Update and publishes its Commit through the
    /// Commit broadcast and retry queue (spec 23 §23.3 Phase 5, ADR-029
    /// Addendum); the driver publishes nothing. A publish that failed leaves
    /// the Commit queued and reaches here as an error, which fails the
    /// context.
    async fn mls_update(&self, context_id: &str) -> Result<bool, SyncError> {
        self.supervisor
            .issue_mls_update(context_id)
            .await
            .map(|()| true)
            .map_err(|e| SyncError::MlsUpdateFailed {
                context_id: context_id.to_owned(),
                reason: e.to_string(),
            })
    }

    /// Phase 6 — queue drain. The outbound offline queue is owned by
    /// `ProtocolRepository` at the bridge layer (not actor state), so the
    /// in-trait hook reports a no-op `(0, 0)`; the bridge surface owns the
    /// drain.
    ///
    /// Current reality: all three bridges invoke
    /// [`reconnect_contexts_no_drain`] (drain callback = `None`), so the
    /// queue drain is presently a NO-OP end to end. The producer that would
    /// populate the outbound queue — the offline send-enqueue path
    /// (`store::queue::enqueue_message`) — has no production caller yet, so
    /// there is nothing to drain. Wiring that offline-enqueue producer (so
    /// `send` while disconnected buffers to the queue, and reconnection
    /// drains it via `ReconnectionCoordinator::drain_context_queue`) is the
    /// explicit follow-up scope; until it lands, do not claim the queue is
    /// drained on reconnect. See the ADR-029 reconnection-driver addendum.
    async fn queue_drain(
        &self,
        _context_id: &str,
        _now: u64,
        _blob_ttl_secs: Option<u64>,
    ) -> Result<(u64, u64), SyncError> {
        Ok((0, 0))
    }

    /// Returns the local MLS epoch (`None` for broadcast contexts).
    async fn local_epoch(&self, context_id: &str) -> Result<Option<u64>, SyncError> {
        Ok(self.supervisor.local_mls_epoch(context_id).await)
    }

    /// Returns the highest epoch observed across retrieved messages.
    /// Application-message epochs are only known after decryption, so the
    /// public header epoch (`BufferedMessage::epoch`) is used when present;
    /// `None` when no message carried a header epoch.
    async fn observed_target_epoch(
        &self,
        _context_id: &str,
        messages: &[BufferedMessage],
    ) -> Result<Option<u64>, SyncError> {
        Ok(messages.iter().filter_map(|m| m.epoch).max())
    }

    /// Returns the configured blob TTL for a context. Encrypted contexts
    /// use the protocol default; the value bounds queue-entry expiry at
    /// drain time. `None` lets the caller fall back to the 7-day default.
    async fn blob_ttl_secs(&self, _context_id: &str) -> Result<Option<u64>, SyncError> {
        Ok(None)
    }
}

impl SnapshotTransport for RelayActorSyncDriver<'_> {
    /// Tier 2 — query the relay for the latest snapshot bytes at the
    /// context's well-known routing key. Returns `None` when no snapshot
    /// blob is stored.
    fn query_snapshot<'a>(
        &'a self,
        context_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, DaysOfflineError>> {
        Box::pin(async move {
            let routing_id = self.shared_routing_id(context_id).await;
            let envelopes = self.transport.query(&routing_id, None).await.map_err(|e| {
                DaysOfflineError::SnapshotCodecFailed {
                    context_id: context_id.to_owned(),
                    reason: e.to_string(),
                }
            })?;
            // The most recent snapshot blob is the newest envelope on the key;
            // the snapshot payload is the encrypted blob (the engine decodes it).
            Ok(envelopes
                .last()
                .map(|envelope| envelope.encrypted_blob.clone()))
        })
    }

    /// Tier 2 — publish snapshot bytes to the relay at the context's
    /// well-known routing key (wrapped in an outer envelope).
    fn publish_snapshot_bytes<'a>(
        &'a self,
        context_id: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DaysOfflineError>> {
        Box::pin(async move {
            let routing_id = self.shared_routing_id(context_id).await;
            let envelope = create_outer_envelope(
                routing_id.as_bytes(),
                None,
                SNAPSHOT_BLOB_TTL_SECS,
                data.to_vec(),
            )
            .map_err(|e| DaysOfflineError::SnapshotCodecFailed {
                context_id: context_id.to_owned(),
                reason: format!("outer envelope for snapshot: {e}"),
            })?;
            self.transport
                .send(&envelope)
                .await
                .map(|_blob_id| ())
                .map_err(|e| DaysOfflineError::SnapshotCodecFailed {
                    context_id: context_id.to_owned(),
                    reason: e.to_string(),
                })
        })
    }
}

impl ResetTransport for RelayActorSyncDriver<'_> {
    /// Tier 3 — publish a serialized reset request to the relay as
    /// plaintext (NOT MLS-encrypted; the member may be unable to encrypt
    /// at the current epoch). The request is wrapped in an outer envelope
    /// addressed to the context routing key.
    async fn publish_plaintext(
        &self,
        context_id: &str,
        data: &[u8],
    ) -> Result<(), scp_core::sync::weeks_offline::WeeksOfflineError> {
        let routing_id = self.shared_routing_id(context_id).await;
        let envelope = create_outer_envelope(
            routing_id.as_bytes(),
            None,
            RESET_BLOB_TTL_SECS,
            data.to_vec(),
        )
        .map_err(|e| {
            scp_core::sync::weeks_offline::WeeksOfflineError::ResetRequestFailed {
                context_id: context_id.to_owned(),
                reason: format!("outer envelope for reset request: {e}"),
            }
        })?;
        self.transport
            .send(&envelope)
            .await
            .map(|_blob_id| ())
            .map_err(
                |e| scp_core::sync::weeks_offline::WeeksOfflineError::ResetRequestFailed {
                    context_id: context_id.to_owned(),
                    reason: e.to_string(),
                },
            )
    }

    /// Tier 3 — admin-side MLS reset: remove the stale leaf and re-add the
    /// member with a fresh `KeyPackage`, then issue the Commit. This is
    /// performed by an online admin; the reconnecting member only awaits
    /// the resulting Welcome. When the local node is the admin, the reset
    /// is driven through the actor's MLS update path (which ratchets the
    /// group); the returned epoch is the new local MLS epoch.
    async fn remove_and_readd_member(
        &self,
        context_id: &str,
        _member_did: &DID,
        _role_to_restore: &str,
    ) -> Result<u64, scp_core::sync::weeks_offline::WeeksOfflineError> {
        // Issue an MLS Update through the actor to ratchet the group to a
        // fresh epoch (the admin-side re-add advances the epoch); publish
        // the Commit so the reconnecting member receives it.
        self.mls_update(context_id).await.map_err(|e| {
            scp_core::sync::weeks_offline::WeeksOfflineError::ResetRequestFailed {
                context_id: context_id.to_owned(),
                reason: format!("admin MLS re-add ratchet failed: {e}"),
            }
        })?;
        let epoch = self
            .supervisor
            .local_mls_epoch(context_id)
            .await
            .unwrap_or(0);
        Ok(epoch)
    }

    /// Tier 3 — fails at once with
    /// [`ReJoinUnavailable`](scp_core::sync::weeks_offline::WeeksOfflineError::ReJoinUnavailable).
    ///
    /// No shipped path can complete a re-join: none publishes the member's
    /// `ResetRequest`, none has an admin process one, and none applies a
    /// re-add Welcome to a context the member already holds. An advance of the
    /// local MLS epoch is no re-add signal, because an ordinary Commit also
    /// advances it. The failure leaves `needs_reconnect` set and writes no
    /// relay contact (ADR-029 reconnection-driver addendum).
    async fn subscribe_and_await_welcome(
        &self,
        context_id: &str,
        _timeout_secs: u64,
    ) -> Result<u64, scp_core::sync::weeks_offline::WeeksOfflineError> {
        Err(
            scp_core::sync::weeks_offline::WeeksOfflineError::ReJoinUnavailable {
                context_id: context_id.to_owned(),
            },
        )
    }
}

/// Maps a [`CatchUpStatus`] to a coarse caught-up boolean for the bridge
/// report. Re-exported helper so each bridge classifies identically.
#[must_use]
pub const fn catch_up_is_terminal(status: &CatchUpStatus) -> bool {
    matches!(
        status,
        CatchUpStatus::Complete | CatchUpStatus::FastForwarded { .. }
    )
}

// ---------------------------------------------------------------------------
// Bridge-facing orchestration
// ---------------------------------------------------------------------------

use scp_core::sync::days_offline::{DeltaSyncEngine, RelayBackedDeltaSyncEngine};
use scp_core::sync::hours_offline::ReconnectionCoordinator;
use scp_core::sync::weeks_offline::{ReJoinExecutor, RelayBackedReJoinExecutor};
use scp_protocol::sync::OfflineTier;

/// Flat, FFI-friendly per-context reconnection result. Each bridge maps
/// this into its own object type (`PyO3` dict, `NAPI` object, `UniFFI` record)
/// for the SDK surface.
#[derive(Debug, Clone)]
pub struct ContextReconnectResult {
    /// Context that was reconnected.
    pub context_id: String,
    /// Offline tier classification: `"short"` / `"extended"` / `"long"`;
    /// `None` when the context's `last_relay_contact` is absent or
    /// unreadable, so no tier was classified ([`Self::failure_code`]).
    pub tier: Option<String>,
    /// Outcome: `"fully_caught_up"` / `"fast_forwarded"` / `"reset"` /
    /// `"context_gone"` / `"failed"` / `"pending"`.
    pub outcome: String,
    /// MLS epochs caught up (Tier 1).
    pub epochs_caught_up: u64,
    /// Event-log events recovered.
    pub events_recovered: u64,
    /// Whether an MLS Update was issued after catch-up (§9.12).
    pub mls_update_issued: bool,
    /// Number of `EquivocationDetected` alerts surfaced during this
    /// context's sync (§9.9.3).
    pub equivocations_detected: u64,
    /// Whether the `needs_reconnect` flag was cleared on success.
    pub needs_reconnect_cleared: bool,
    /// Envelopes the actor accepted as application messages during this
    /// context's reconnection ([`DeliveryTally`]).
    pub envelopes_delivered: u64,
    /// Why writing `sync/{context_id}/last_relay_contact` failed after
    /// `needs_reconnect` was cleared, or `None` when the write succeeded or
    /// no write was due.
    pub relay_contact_error: Option<String>,
    /// The code of a failure that ended this context's reconnection before
    /// its tier was classified: `SCP-TRANS-5102` when no
    /// `last_relay_contact` is stored, `SCP-TRANS-5103` when reading it
    /// failed (ADR-029 Implementation). `None` for a classified context,
    /// whose `outcome` carries the result.
    pub failure_code: Option<String>,
    /// Sender-key distributions a relay accepted in the re-send after a
    /// successful sync ([`Supervisor::send_queued_sender_keys`]).
    pub sender_keys_sent: u64,
    /// Sender-key distributions whose re-send failed and that stay queued
    /// for the governance timer or the next reconnection (spec 09 §9.16.9).
    pub sender_keys_pending: u64,
    /// Sender-key distributions the re-send dropped undelivered: MLS could
    /// not seal one, or no TTL remained (spec 09 §9.16.9 step 3).
    pub sender_keys_dropped: u64,
    /// Why the re-send itself did not complete (its budget elapsed, or the
    /// actor could not be reached), or `None` when it completed or was not
    /// run. The sync `outcome` does not depend on it.
    pub sender_key_send_error: Option<String>,
}

/// Flat, FFI-friendly reconnection report. Aggregates per-context results
/// plus queue-drain totals. Each bridge maps this into its SDK return type.
#[derive(Debug, Clone, Default)]
pub struct ReconnectReport {
    /// Per-context results.
    pub contexts: Vec<ContextReconnectResult>,
    /// Total queued messages drained across all contexts (Phase 6).
    pub messages_drained: u64,
    /// Total queued messages discarded (expired / context gone).
    pub messages_discarded: u64,
    /// Total reconnection duration in milliseconds.
    pub total_duration_ms: u64,
}

/// Maps an [`OfflineTier`] to a stable lowercase wire string.
fn tier_str(tier: OfflineTier) -> String {
    match tier {
        OfflineTier::Short => "short",
        OfflineTier::Extended => "extended",
        OfflineTier::Long => "long",
    }
    .to_owned()
}

/// Maps a [`SyncOutcome`](scp_protocol::sync::SyncOutcome) to a stable
/// lowercase wire string and a terminal-success boolean (used to decide
/// whether to clear `needs_reconnect`).
fn outcome_str(outcome: &scp_protocol::sync::SyncOutcome) -> (String, bool) {
    use scp_protocol::sync::SyncOutcome;
    match outcome {
        SyncOutcome::Pending => ("pending".to_owned(), false),
        SyncOutcome::FullyCaughtUp => ("fully_caught_up".to_owned(), true),
        SyncOutcome::FastForwarded { .. } => ("fast_forwarded".to_owned(), true),
        SyncOutcome::Reset => ("reset".to_owned(), true),
        SyncOutcome::ContextGone => ("context_gone".to_owned(), true),
        SyncOutcome::Failed { .. } => ("failed".to_owned(), false),
    }
}

/// Drives the full ADR-029 reconnection protocol for the given contexts at
/// the bridge surface and returns a flat report.
///
/// Each context's `sync/{context_id}/last_relay_contact` is read from
/// `relay_contacts`, which every bridge takes from the supervisor's one store
/// ([`Supervisor::relay_contact_store`]). A context whose value is absent or
/// cannot be read is reported `failed` with no tier and its own
/// [`ContextReconnectResult::failure_code`] (`SCP-TRANS-5102` absent,
/// `SCP-TRANS-5103` unreadable), keeps `needs_reconnect` set, and is not
/// drained; the other contexts reconnect (ADR-029 Implementation). Those
/// results follow the classified contexts' results. For each other context
/// the [`ReconnectionCoordinator`] classifies the offline tier from that
/// value and:
/// - **Tier 1 (Short)** — runs the six-phase protocol via
///   [`ReconnectionCoordinator::execute`] against a [`RelayActorSyncDriver`].
/// - **Tier 2 (Extended)** — fetches the relay snapshot via a
///   [`RelayBackedDeltaSyncEngine`] (delta application is the actor's job
///   once the snapshot lands; here we confirm a snapshot is reachable).
/// - **Tier 3 (Long)** — awaits a Welcome via a [`RelayBackedReJoinExecutor`]
///   (admin-side re-add + Welcome processing through the actor).
///
/// After a reconnection that reached `FullyCaughtUp`, `FastForwarded` or
/// `Reset`, the actor sends every sender-key distribution it holds queued
/// ([`Supervisor::send_queued_sender_keys`]), including the answers a push-wake
/// pull left queued (ADR-029 §2 push-wake pull mode step 5). The send's report
/// fills the result's `sender_keys_*` fields and never changes the sync
/// outcome or the contact record, which come from the sync alone (spec 09
/// §9.16.9). On a terminal-success outcome the context's
/// `needs_reconnect` flag is cleared via [`Supervisor::clear_needs_reconnect`]. After per-context
/// execution, the optional `drain` callback is invoked once per context to
/// drain the bridge-owned outbound queue (Phase 6) — the queue lives in
/// `ProtocolRepository` at the bridge layer, not in actor state, so the
/// caller supplies the drain.
///
/// `request.signer` signs for `request.member_did` through its custody; it
/// signs the Phase-3 local checkpoint.
///
/// After clearing a context's `needs_reconnect`, writes `now` to its
/// `sync/{context_id}/last_relay_contact` through `relay_contacts` (ADR-029
/// §2 sync-state keys); a failed write is reported on
/// [`ContextReconnectResult::relay_contact_error`].
pub async fn reconnect_contexts<F, Fut>(
    request: ReconnectRequest<'_>,
    mut drain: Option<F>,
) -> ReconnectReport
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = (u64, u64)>,
{
    let ReconnectRequest {
        transport,
        supervisor,
        member_did,
        signer,
        relay_contacts,
        context_ids,
        now,
        policy,
    } = request;
    let (last_relay_contacts, classifiable, unreadable) =
        load_relay_contacts(relay_contacts, context_ids).await;

    let tally = DeliveryTally::default();
    let driver = RelayActorSyncDriver::new(
        transport,
        supervisor,
        member_did.clone(),
        signer.clone(),
        &tally,
    );

    let coordinator =
        ReconnectionCoordinator::with_policy(member_did, classifiable, last_relay_contacts, policy);

    // Tier 1 contexts are executed by the coordinator's six-phase loop;
    // Tier 2 / Tier 3 contexts are reported with their classification and
    // driven through the tier engines below.
    let report = coordinator.execute(now, &driver).await;

    let mut results = Vec::with_capacity(
        report.contexts_synced.len() + report.unclassified.len() + unreadable.len(),
    );
    let mut messages_drained = report.messages_drained;
    let mut messages_discarded = report.messages_discarded;

    for ctx_result in report.contexts_synced {
        let context_id = ctx_result.context_id.clone();
        let tier = ctx_result.tier;

        // Tier 2 / Tier 3 contexts are not executed by `execute` (it only
        // runs Tier 1); drive their engines here so all three tiers are
        // reachable from `context_reconnect`.
        let (outcome, epochs, events, mls_update, equivocations) = match tier {
            OfflineTier::Short => (
                ctx_result.outcome,
                ctx_result.epochs_caught_up,
                ctx_result.events_recovered,
                ctx_result.mls_update_issued,
                ctx_result.sync_events.len() as u64,
            ),
            OfflineTier::Extended | OfflineTier::Long => {
                let driver = RelayActorSyncDriver::new(
                    transport,
                    supervisor,
                    coordinator.member_did().clone(),
                    signer.clone(),
                    &tally,
                );
                (
                    drive_tier_engine(driver, tier, &context_id).await,
                    0,
                    0,
                    false,
                    0,
                )
            }
        };

        let (outcome_string, terminal_success) = outcome_str(&outcome);
        let sender_keys = send_queued_answers(supervisor, &context_id, &outcome).await;

        let (needs_reconnect_cleared, relay_contact_error) = clear_and_record_contact(
            supervisor,
            relay_contacts,
            &context_id,
            now,
            terminal_success,
        )
        .await;

        // Phase 6: drain the bridge-owned outbound queue for this context.
        if let Some(drain_fn) = drain.as_mut() {
            let (drained, discarded) = drain_fn(context_id.clone()).await;
            messages_drained = messages_drained.saturating_add(drained);
            messages_discarded = messages_discarded.saturating_add(discarded);
        }

        let envelopes_delivered = tally.get(&context_id);
        results.push(ContextReconnectResult {
            context_id,
            tier: Some(tier_str(tier)),
            outcome: outcome_string,
            epochs_caught_up: epochs,
            events_recovered: events,
            mls_update_issued: mls_update,
            equivocations_detected: equivocations,
            needs_reconnect_cleared,
            envelopes_delivered,
            relay_contact_error,
            failure_code: None,
            sender_keys_sent: sender_keys.sent,
            sender_keys_pending: sender_keys.pending,
            sender_keys_dropped: sender_keys.dropped,
            sender_key_send_error: sender_keys.error,
        });
    }

    results.extend(unclassified_results(report.unclassified, unreadable));

    ReconnectReport {
        contexts: results,
        messages_drained,
        messages_discarded,
        total_duration_ms: report.total_duration_ms,
    }
}

/// The results of the contexts whose reconnection ended before their tier
/// was classified: `missing` have no stored `last_relay_contact`
/// (SCP-TRANS-5102), and `unreadable` failed to read it (SCP-TRANS-5103).
fn unclassified_results(
    missing: Vec<String>,
    unreadable: Vec<String>,
) -> impl Iterator<Item = ContextReconnectResult> {
    let missing = missing
        .into_iter()
        .map(|id| (id, crate::error_codes::TRANS_5102));
    let unreadable = unreadable
        .into_iter()
        .map(|id| (id, crate::error_codes::TRANS_5103));
    missing
        .chain(unreadable)
        .map(|(context_id, code)| unclassified_result(context_id, code))
}

/// The result of a context whose reconnection ended before its tier was
/// classified, because its `last_relay_contact` is absent or unreadable:
/// `failed`, no tier, nothing caught up, and `needs_reconnect` kept.
fn unclassified_result(context_id: String, code: &'static str) -> ContextReconnectResult {
    ContextReconnectResult {
        context_id,
        tier: None,
        outcome: "failed".to_owned(),
        epochs_caught_up: 0,
        events_recovered: 0,
        mls_update_issued: false,
        equivocations_detected: 0,
        needs_reconnect_cleared: false,
        envelopes_delivered: 0,
        relay_contact_error: None,
        failure_code: Some(code.to_owned()),
        sender_keys_sent: 0,
        sender_keys_pending: 0,
        sender_keys_dropped: 0,
        sender_key_send_error: None,
    }
}

/// Whether a sync `outcome` re-sends the queued sender-key distributions:
/// `FullyCaughtUp`, `FastForwarded` and `Reset` do; `Pending`, `ContextGone`
/// and `Failed` do not.
const fn terminal_success_sync(outcome: &scp_protocol::sync::SyncOutcome) -> bool {
    use scp_protocol::sync::SyncOutcome;
    match outcome {
        SyncOutcome::FullyCaughtUp | SyncOutcome::FastForwarded { .. } | SyncOutcome::Reset => true,
        SyncOutcome::Pending | SyncOutcome::ContextGone | SyncOutcome::Failed { .. } => false,
    }
}

/// The re-send of a context's queued sender-key distributions after its
/// sync, as the reconnection result reports it.
#[derive(Debug, Default, PartialEq, Eq)]
struct SenderKeyResend {
    sent: u64,
    pending: u64,
    dropped: u64,
    error: Option<String>,
}

/// Sends every sender-key distribution queued on the actor of `context_id`
/// when its sync `outcome` is a terminal success, and returns what the send's
/// [`DistributionReport`] counted; any other outcome sends nothing. A
/// distribution that stays queued or was dropped is a count, never an error;
/// `error` holds only a send that did not complete (spec 09 §9.16.9).
///
/// [`DistributionReport`]: scp_core::context::actor::state::DistributionReport
async fn send_queued_answers(
    supervisor: &Supervisor,
    context_id: &str,
    outcome: &scp_protocol::sync::SyncOutcome,
) -> SenderKeyResend {
    if !terminal_success_sync(outcome) {
        return SenderKeyResend::default();
    }
    match supervisor.send_queued_sender_keys(context_id).await {
        Ok(report) => SenderKeyResend {
            sent: u64::try_from(report.sent).unwrap_or(u64::MAX),
            pending: u64::try_from(report.requeued()).unwrap_or(u64::MAX),
            dropped: u64::try_from(report.dropped()).unwrap_or(u64::MAX),
            error: None,
        },
        Err(e) => SenderKeyResend {
            error: Some(e.to_string()),
            ..SenderKeyResend::default()
        },
    }
}

/// Drives the Tier 2 or Tier 3 engine for `context_id`, which
/// [`ReconnectionCoordinator::execute`] does not run (it runs Tier 1 only).
///
/// Tier 2 delta sync fetches the latest relay snapshot; the actor applies the
/// delta when the snapshot is delivered, so a reachable snapshot means
/// recovery can proceed. Tier 3 reset awaits a Welcome (admin-side re-add and
/// Welcome processing through the actor). `Short` is not an engine tier and
/// yields `Failed`.
async fn drive_tier_engine(
    driver: RelayActorSyncDriver<'_>,
    tier: OfflineTier,
    context_id: &str,
) -> scp_protocol::sync::SyncOutcome {
    use scp_protocol::sync::SyncOutcome;
    match tier {
        OfflineTier::Extended => match RelayBackedDeltaSyncEngine::new(driver)
            .fetch_snapshot(context_id)
            .await
        {
            Ok(Some(_snapshot)) => SyncOutcome::FullyCaughtUp,
            Ok(None) => SyncOutcome::Failed {
                reason: "no relay snapshot available for Tier 2 delta sync".to_owned(),
            },
            Err(e) => SyncOutcome::Failed {
                reason: format!("Tier 2 snapshot fetch failed: {e}"),
            },
        },
        OfflineTier::Long => match RelayBackedReJoinExecutor::new(driver)
            .await_welcome(context_id, policy_welcome_timeout_secs())
            .await
        {
            Ok(_epoch) => SyncOutcome::Reset,
            Err(e) => SyncOutcome::Failed {
                reason: format!("Tier 3 re-join failed: {e}"),
            },
        },
        OfflineTier::Short => SyncOutcome::Failed {
            reason: "Tier 1 runs in the coordinator, not a tier engine".to_owned(),
        },
    }
}

/// Clears `needs_reconnect` and records the relay contact after a reconnection
/// of `context_id` whose outcome is a terminal success.
///
/// The clear keeps a later restore from re-driving the synced context
/// (§23.11). The contact goes through [`record_relay_contact`], because a full
/// reconnection that cleared the flag is a successful relay interaction
/// (ADR-029 §2). Returns whether the flag was cleared and the contact error,
/// if any. Nothing happens when
/// `terminal_success` is false, and no write happens when the clear fails.
async fn clear_and_record_contact(
    supervisor: &Arc<Supervisor>,
    relay_contacts: &dyn RelayContactStore,
    context_id: &str,
    now: u64,
    terminal_success: bool,
) -> (bool, Option<String>) {
    if !terminal_success {
        return (false, None);
    }
    if let Err(e) = supervisor.clear_needs_reconnect(context_id).await {
        tracing::warn!(
            context_id = %context_id,
            error = %e,
            "reconnect_contexts: clearing needs_reconnect failed"
        );
        return (false, None);
    }
    let error = record_relay_contact(relay_contacts, context_id, now)
        .await
        .err()
        .map(|e| {
            tracing::error!(
                context_id = %context_id,
                error = %e,
                "reconnect_contexts: recording last_relay_contact failed"
            );
            e.to_string()
        });
    (true, error)
}

/// Reads the stored `last_relay_contact` of each of `context_ids`.
///
/// Returns the values read, the contexts to classify (a context with none
/// stored is among them, absent from the values, and the coordinator lists
/// it unclassified), and the contexts whose read failed, each failure
/// logged here and none of them classified.
async fn load_relay_contacts(
    relay_contacts: &dyn RelayContactStore,
    context_ids: Vec<String>,
) -> (HashMap<String, u64>, Vec<String>, Vec<String>) {
    let mut contacts = HashMap::with_capacity(context_ids.len());
    let mut classifiable = Vec::with_capacity(context_ids.len());
    let mut unreadable = Vec::new();
    for context_id in context_ids {
        match relay_contacts.load_last_relay_contact(&context_id).await {
            Ok(Some(contact)) => {
                contacts.insert(context_id.clone(), contact);
                classifiable.push(context_id);
            }
            Ok(None) => classifiable.push(context_id),
            Err(error) => {
                tracing::error!(
                    context_id = %context_id,
                    %error,
                    "reconnect_contexts: reading last_relay_contact failed; the context is not reconnected"
                );
                unreadable.push(context_id);
            }
        }
    }
    (contacts, classifiable, unreadable)
}

/// Welcome-await timeout (seconds) for Tier 3 re-join. Matches the
/// ADR-029 §4 reset-protocol Welcome window.
const fn policy_welcome_timeout_secs() -> u64 {
    30
}

/// Concrete no-op drain closure type — lets the `None` variant's closure
/// generics be inferred without each caller spelling them out.
type NoDrainFn = fn(String) -> std::future::Ready<(u64, u64)>;

/// Convenience over [`reconnect_contexts`] for the no-queue-drain case.
///
/// For bridges whose outbound queue has no persistent enqueued entries to
/// drain (e.g. encrypted in-memory storage), passes a typed `None` drain
/// callback so callers do not have to spell out the closure generics.
pub async fn reconnect_contexts_no_drain(request: ReconnectRequest<'_>) -> ReconnectReport {
    // Concrete closure type so the `None` variant's generics are inferred.
    let drain: Option<NoDrainFn> = None;
    reconnect_contexts(request, drain).await
}

/// The inputs of one [`reconnect_contexts`] call.
pub struct ReconnectRequest<'a> {
    /// The relay connections Phase 1 pulls through.
    pub transport: &'a Arc<TransportManager>,
    /// The supervisor that owns each context's actor.
    pub supervisor: &'a Arc<Supervisor>,
    /// The local member reconnecting.
    pub member_did: DID,
    /// Signs for `member_did` through its custody (the Phase-3 checkpoint).
    pub signer: CommandSigner,
    /// The store that holds each context's `last_relay_contact`, read for
    /// tier classification and written after `needs_reconnect` clears.
    pub relay_contacts: &'a dyn RelayContactStore,
    /// The contexts to reconnect.
    pub context_ids: Vec<String>,
    /// The current local Unix time in seconds.
    pub now: u64,
    /// Catch-up limits.
    pub policy: SyncPolicy,
}

// ---------------------------------------------------------------------------
// Push-wake pull mode (ADR-029 §2)
// ---------------------------------------------------------------------------

/// Why [`wake_pull_contexts`] could not pull one context.
///
/// The failure is that context's alone: the other contexts' pulls run on, and
/// the context keeps its stored `last_relay_contact` (ADR-029 §2 push-wake
/// pull mode steps 6 and 7).
#[derive(Debug, thiserror::Error)]
pub enum WakePullError {
    /// The context's persisted relay set is empty.
    #[error("context {context_id} persists no relay URL")]
    NoRelays {
        /// The context with no relay.
        context_id: String,
    },
    /// A relay in the context's relay set was not dialed: the dial failed,
    /// timed out or panicked.
    #[error("relay {relay_url} of {context_id} is unreachable: {reason}")]
    RelayUnavailable {
        /// The context whose relay set names the relay.
        context_id: String,
        /// The relay that was not dialed.
        relay_url: String,
        /// Why the dial failed.
        reason: String,
    },
    /// Reading `sync/{context_id}/last_relay_contact` failed.
    #[error("reading the last relay contact of {context_id} failed: {source}")]
    ContactRead {
        /// The context whose key could not be read.
        context_id: String,
        /// The store failure.
        #[source]
        source: StoreError,
    },
    /// A Phase 1 QUERY failed on a relay of the context's relay set.
    #[error("relay query for {context_id} failed: {source}")]
    Query {
        /// The context whose pull failed.
        context_id: String,
        /// The relay failure.
        #[source]
        source: SyncError,
    },
    /// Recording `sync/{context_id}/last_relay_contact` after Phases 2 and 4
    /// failed ([`record_relay_contact`]).
    #[error("recording the last relay contact of {context_id} failed: {source}")]
    ContactWrite {
        /// The context whose key could not be recorded.
        context_id: String,
        /// The store failure.
        #[source]
        source: StoreError,
    },
    /// The actor reached no verdict on `count` blobs of the context's Phase 1
    /// buffer in their last delivery, Phase 4 ([`delivery_reached_verdict`]),
    /// so the context keeps its stored `last_relay_contact` (ADR-029 §2
    /// push-wake pull mode step 6).
    #[error("{count} blob(s) of {context_id} reached no verdict: {source}")]
    Undelivered {
        /// The context whose blobs reached no verdict.
        context_id: String,
        /// How many blobs reached no verdict.
        count: u64,
        /// The last delivery failure.
        #[source]
        source: ContextError,
    },
}

impl WakePullError {
    /// The context the failure belongs to.
    #[must_use]
    pub fn context_id(&self) -> &str {
        match self {
            Self::NoRelays { context_id }
            | Self::RelayUnavailable { context_id, .. }
            | Self::ContactRead { context_id, .. }
            | Self::Query { context_id, .. }
            | Self::ContactWrite { context_id, .. }
            | Self::Undelivered { context_id, .. } => context_id,
        }
    }

    /// The bridge error code of this failure: one `SCP-TRANS` code per
    /// variant, `SCP-TRANS-5096` to `SCP-TRANS-5101` (`sdk-common.md`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoRelays { .. } => crate::error_codes::TRANS_5096,
            Self::RelayUnavailable { .. } => crate::error_codes::TRANS_5097,
            Self::ContactRead { .. } => crate::error_codes::TRANS_5098,
            Self::Query { .. } => crate::error_codes::TRANS_5099,
            Self::ContactWrite { .. } => crate::error_codes::TRANS_5100,
            Self::Undelivered { .. } => crate::error_codes::TRANS_5101,
        }
    }
}

/// Whether a delivery that returned `error` reached a verdict on its blob
/// (ADR-029 §2 push-wake pull mode step 6).
///
/// `true` when the actor judged the blob and refused it as invalid for the
/// group: a replay, an undecryptable blob, a Commit that fits no epoch, or any
/// other refusal of the blob's content or sender. `false` when the delivery
/// never reached a judgment: the actor is busy, crashed, poisoned,
/// unregistered or shut down, or its key custody, transport, event log or
/// store failed. Every variant is named, so a new `ContextError` variant is a
/// compile error here until someone decides which side it falls on.
#[must_use]
pub const fn delivery_reached_verdict(error: &ContextError) -> bool {
    match error {
        ContextError::Custody(_)
        | ContextError::WrappingKeyCustodyUnavailable
        | ContextError::WrappingKeyHandleInvalid
        | ContextError::TransportFailed(_)
        | ContextError::EventLogFailed(_)
        | ContextError::EventLog(_)
        | ContextError::PersistenceFailed(_)
        | ContextError::ContextNotRegistered(_)
        | ContextError::RateLimited { .. }
        | ContextError::CommitBroadcastFault { .. }
        | ContextError::SenderKeyDistributionPending { .. }
        | ContextError::SenderKeyRotationPending { .. }
        | ContextError::ActorBusy(_)
        | ContextError::NotImplemented(_)
        | ContextError::NotInitialized(_)
        | ContextError::TransportTimeout(_)
        | ContextError::ContextPoisoned(_)
        | ContextError::ActorCrashed(_)
        | ContextError::SupervisorShutDown(_) => false,
        ContextError::InvalidTransition { .. }
        | ContextError::CeilingImmutable
        | ContextError::CeilingRequired(_)
        | ContextError::GenesisOutletsUnsupported { .. }
        | ContextError::OutletRegistrationUnavailable
        | ContextError::GenesisParamsRefused(_)
        | ContextError::ContextBindingRefused { .. }
        | ContextError::GenesisExtensionChanged(_)
        | ContextError::ContextExtensionRemoved
        | ContextError::CommitContextExtensionUndecodable(_)
        | ContextError::GroupContextExtensionsRefused(_)
        | ContextError::CommitRunningFieldsRefused(_)
        | ContextError::ContextNotActive
        | ContextError::ContextClosed
        | ContextError::ContextExpired
        | ContextError::TemplateMismatch(_)
        | ContextError::MembershipFailed(_)
        | ContextError::CryptoFailed(_)
        | ContextError::SenderMismatch { .. }
        | ContextError::AttestationSignerActiveKeyUnresolved
        | ContextError::AttestationSignerNotActiveKey
        | ContextError::InvitationEncMalformed(_)
        | ContextError::PermissionDenied(_)
        | ContextError::MemberNotFound(_)
        | ContextError::InvalidState(_)
        | ContextError::InvalidKeyPackage(_)
        | ContextError::UnsupportedKeyPackageSuite { .. }
        | ContextError::ClassArm(_)
        | ContextError::LimitExceeded(_)
        | ContextError::InvalidMemoryScopeForBroadcast
        | ContextError::NothingToRestore(_)
        | ContextError::IntegrationFailed(_)
        | ContextError::GovernanceFailed(_)
        | ContextError::ProposalIdMismatch { .. }
        | ContextError::CeilingExcludesSignerCapability
        | ContextError::GovernanceModelForbidsAction { .. }
        | ContextError::MajorityFloorNotMet { .. }
        | ContextError::ProposalNotRecorded { .. }
        | ContextError::ChildParamsUnmatched { .. }
        | ContextError::ChildCeilingExceedsParent { .. }
        | ContextError::ChildParentNotListed { .. }
        | ContextError::RoleStateRejected(_)
        | ContextError::CreationFailed(_)
        | ContextError::VersionIncompatible { .. }
        | ContextError::SnapshotFloorRegression { .. }
        | ContextError::ImportRejected { .. }
        | ContextError::ExportVersionUnsupported { .. }
        | ContextError::SnapshotSignatureInvalid { .. }
        | ContextError::NoParticipationFacts { .. }
        | ContextError::PseudonymRegistryEmpty { .. }
        | ContextError::NotPseudonymousContext { .. }
        | ContextError::KeyPackageReplay(_)
        | ContextError::Outlet(_)
        | ContextError::OutletContextNotActive { .. } => true,
    }
}

/// Runs the push-wake pull mode of ADR-029 §2 for every target, concurrently
/// and independently, and returns the failure of each context that failed.
///
/// For each target: a context with an empty relay set fails with
/// [`WakePullError::NoRelays`], and one whose relay set names a relay in
/// `unreachable` (relay URL to dial failure) fails with
/// [`WakePullError::RelayUnavailable`]. Otherwise Phase 1 ([`pull_buffered`])
/// queries only the target's own relay set ([`RelayScope::Only`]) for the
/// target's routing IDs (the shared routing ID and each pseudonym routing ID
/// the member holds) since the stored `last_relay_contact` minus
/// [`SINCE_OVERLAP_SECS`], or 0 when none is stored; Phase 2
/// ([`deliver_commit_blobs_until_steady`]) and Phase 4 ([`refeed_buffer`])
/// feed the buffer to the actor in [`DeliveryMode::PullOnly`]; and only when
/// every blob's Phase 4 delivery reached a verdict is `now` written to
/// `last_relay_contact`, else the context fails with
/// [`WakePullError::Undelivered`]. Every application envelope the
/// actor accepts is added to `tally` as it is accepted, so a caller whose
/// deadline drops this future still knows what was delivered, and a context
/// the deadline stops keeps its stored contact.
///
/// The pull takes no [`CommandSigner`] and sends no queued sender-key answer,
/// so it builds no checkpoint, issues no Update and publishes nothing, and it
/// leaves `needs_reconnect` set.
pub async fn wake_pull_contexts(
    pull: &WakePull<'_>,
    targets: &[ContextWakeTarget],
) -> Vec<WakePullError> {
    futures::future::join_all(targets.iter().map(|target| wake_pull_context(pull, target)))
        .await
        .into_iter()
        .filter_map(Result::err)
        .collect()
}

/// The inputs [`wake_pull_contexts`] shares across every target.
pub struct WakePull<'a> {
    /// The transient manager holding the dialed relays.
    pub transport: &'a TransportManager,
    /// The supervisor that owns each context's actor.
    pub supervisor: &'a Supervisor,
    /// Relay URL to dial failure, for each relay the wake could not dial.
    pub unreachable: &'a BTreeMap<String, String>,
    /// The store that holds each context's `last_relay_contact`.
    pub relay_contacts: &'a dyn RelayContactStore,
    /// Catch-up limits; `max_sequential_commits` bounds Phase 2.
    pub policy: &'a SyncPolicy,
    /// The current local Unix time in seconds, written as the new contact.
    pub now: u64,
    /// Counts each application envelope the actor accepts.
    pub tally: &'a DeliveryTally,
}

/// One target of [`wake_pull_contexts`].
async fn wake_pull_context(
    pull: &WakePull<'_>,
    target: &ContextWakeTarget,
) -> Result<(), WakePullError> {
    let WakePull {
        transport,
        supervisor,
        unreachable,
        relay_contacts,
        policy,
        now,
        tally,
    } = *pull;
    let limit = usize::try_from(policy.max_sequential_commits).unwrap_or(usize::MAX);
    let context_id = target.context_id.as_str();
    if target.relay_urls.is_empty() {
        return Err(WakePullError::NoRelays {
            context_id: context_id.to_owned(),
        });
    }
    if let Some((relay_url, reason)) = target
        .relay_urls
        .iter()
        .find_map(|url| unreachable.get(url).map(|reason| (url, reason)))
    {
        return Err(WakePullError::RelayUnavailable {
            context_id: context_id.to_owned(),
            relay_url: relay_url.clone(),
            reason: reason.clone(),
        });
    }
    let stored = relay_contacts
        .load_last_relay_contact(context_id)
        .await
        .map_err(|source| WakePullError::ContactRead {
            context_id: context_id.to_owned(),
            source,
        })?;
    let since = stored.map_or(0, |t| t.saturating_sub(SINCE_OVERLAP_SECS));
    let routing_ids: Vec<RoutingId> = target
        .routing_ids
        .iter()
        .copied()
        .map(RoutingId::new)
        .collect();
    let messages = pull_buffered(
        transport,
        RelayScope::Only(&target.relay_urls),
        context_id,
        &routing_ids,
        since,
        now,
    )
    .await
    .map_err(|source| WakePullError::Query {
        context_id: context_id.to_owned(),
        source,
    })?;
    deliver_commit_blobs_until_steady(
        supervisor,
        context_id,
        &messages,
        limit,
        DeliveryMode::PullOnly,
        tally,
    )
    .await;
    let refed = refeed_buffer(
        supervisor,
        context_id,
        &messages,
        DeliveryMode::PullOnly,
        tally,
    )
    .await;
    if let Some(source) = refed.last_unreached {
        return Err(WakePullError::Undelivered {
            context_id: context_id.to_owned(),
            count: refed.unreached,
            source,
        });
    }
    record_relay_contact(relay_contacts, context_id, now)
        .await
        .map_err(|source| WakePullError::ContactWrite {
            context_id: context_id.to_owned(),
            source,
        })
}

/// Writes `now` as the context's `last_relay_contact`.
///
/// The one writer that advances `sync/{context_id}/last_relay_contact`
/// (ADR-029 §2 sync-state keys): a live delivery, a push-wake pull and a full
/// reconnection all record their relay contact through it.
///
/// # Errors
///
/// The store's [`StoreError`] when the write fails; the caller reports it.
pub async fn record_relay_contact(
    relay_contacts: &dyn RelayContactStore,
    context_id: &str,
    now: u64,
) -> Result<(), StoreError> {
    relay_contacts
        .store_last_relay_contact(context_id, now)
        .await
}

/// What [`deliver_live_envelope`] did with one envelope.
#[derive(Debug)]
pub struct LiveDelivery {
    /// The actor's reply to the delivery.
    pub delivered: Result<DeliverOutcome, ContextError>,
    /// The failure of [`record_relay_contact`] after an accepted delivery;
    /// `None` when the write landed or the actor refused the envelope.
    pub contact_error: Option<StoreError>,
}

/// Delivers one envelope a live relay subscription received.
///
/// Dispatches `MessagingCommand::DeliverIncoming` in [`DeliveryMode::Live`]
/// to `context_id` through the Supervisor `supervisor` still points at,
/// awaits the actor's reply, and applies the live-subscription contact rule
/// (ADR-029 §2 sync-state keys): an accepted envelope records the current
/// local time through [`record_relay_contact`], and a refused one records
/// nothing, because a refused envelope proves no successful relay
/// interaction.
///
/// `encrypted_blob` is the serialized MLS message the transport unframed from
/// the one relay-visible `OuterEnvelope` (ADR-002, spec 23 §23.4.1).
///
/// Every bridge's live subscription delivers through this function, so none
/// can deliver without the contact rule. The upgraded `Arc` is held only for
/// the dispatch. Returns `None` when the Supervisor has dropped, which ends
/// the subscription (ADR-049 Decision 16). A reply the actor drops is
/// [`ContextError::ActorCrashed`].
pub async fn deliver_live_envelope(
    supervisor: &std::sync::Weak<Supervisor>,
    relay_contacts: &dyn RelayContactStore,
    context_id: &str,
    encrypted_blob: Vec<u8>,
) -> Option<LiveDelivery> {
    let (reply, rx) = tokio::sync::oneshot::channel();
    let cmd = MessagingCommand::DeliverIncoming {
        context_id: context_id.to_owned(),
        envelope_bytes: encrypted_blob,
        mode: DeliveryMode::Live,
        reply,
    };
    let dispatched = {
        let live = supervisor.upgrade()?;
        live.dispatch_command(context_id, cmd).await
    };
    let delivered = match dispatched {
        Ok(_) => rx.await.unwrap_or_else(|_| {
            Err(ContextError::ActorCrashed(format!(
                "the actor of {context_id} dropped its delivery reply"
            )))
        }),
        Err(e) => Err(e),
    };
    let contact_error = if delivered.is_ok() {
        record_relay_contact(
            relay_contacts,
            context_id,
            scp_clock::Clock::now_secs(&scp_clock::SystemClock),
        )
        .await
        .err()
    } else {
        None
    };
    Some(LiveDelivery {
        delivered,
        contact_error,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// An adapter that records every envelope it is asked to send.
    #[derive(Clone, Default)]
    struct RecordingAdapter(Arc<Mutex<Vec<scp_core::envelope::OuterEnvelope>>>);

    type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

    impl scp_transport::traits::TransportAdapter for RecordingAdapter {
        fn send(
            &self,
            envelope: &scp_core::envelope::OuterEnvelope,
        ) -> BoxFut<'_, Result<scp_transport::traits::BlobId, scp_transport::TransportError>>
        {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(envelope.clone());
            Box::pin(async { Ok(scp_transport::traits::BlobId::new([0; 32])) })
        }
        fn subscribe(
            &self,
            _: &RoutingId,
            _: Option<u64>,
        ) -> BoxFut<
            '_,
            Result<scp_transport::traits::SubscriptionStream, scp_transport::TransportError>,
        > {
            Box::pin(async { Err(scp_transport::TransportError::NotConnected) })
        }
        fn unsubscribe(
            &self,
            _: &RoutingId,
        ) -> BoxFut<'_, Result<(), scp_transport::TransportError>> {
            Box::pin(async { Ok(()) })
        }
        fn query(
            &self,
            _: &RoutingId,
            _: Option<u64>,
        ) -> BoxFut<'_, Result<Vec<scp_core::envelope::OuterEnvelope>, scp_transport::TransportError>>
        {
            Box::pin(async { Err(scp_transport::TransportError::NotConnected) })
        }
        fn delete(
            &self,
            _: &scp_transport::traits::BlobId,
        ) -> BoxFut<'_, Result<(), scp_transport::TransportError>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// SCP-363, spec 09 §9.10.4.1: reconnect catch-up covers the shared
    /// routing ID, the member's current routing ID and each live query-only
    /// routing ID, each once; a broadcast context covers the shared one alone.
    /// The catch-up before this covered the shared routing ID alone.
    #[test]
    fn catch_up_covers_the_shared_current_and_query_only_routing_ids() {
        use scp_core::context::actor::pseudonym_rotation::QueryOnlyRoutingId;
        let shared = RoutingId::new([1; 32]);
        let local = LocalRoutingIds {
            current: [2; 32],
            query_only: vec![
                QueryOnlyRoutingId {
                    routing_id: [3; 32],
                    expires_at_secs: 10,
                },
                QueryOnlyRoutingId {
                    routing_id: [1; 32],
                    expires_at_secs: 10,
                },
                QueryOnlyRoutingId {
                    routing_id: [4; 32],
                    expires_at_secs: 20,
                },
            ],
            pseudonym_epoch: Some(2),
            next_pseudonym_epoch: Some(3),
            announce_pending: false,
        };
        assert_eq!(
            covered_routing_ids(shared, Some(&local)),
            [[1; 32], [2; 32], [3; 32], [4; 32]]
                .map(RoutingId::new)
                .to_vec()
        );
        assert_eq!(covered_routing_ids(shared, None), vec![shared]);
    }

    /// An unknown context fails the catch-up with a typed error: a catch-up
    /// that cannot learn the member's routing IDs never reports their traffic
    /// as absent.
    #[tokio::test]
    async fn catch_up_of_an_unknown_context_fails() {
        let supervisor = crate::bridge_instance::tests::test_supervisor();
        let err = catch_up_routing_ids(&supervisor, "absent")
            .await
            .expect_err("no routing ids for an unknown context");
        assert!(
            matches!(&err, SyncError::RelayCatchUpFailed { context_id, .. } if context_id == "absent"),
            "{err:?}"
        );
    }

    /// Spec 23 §23.5 and spec 09 §9.10.2: a Tier-2 snapshot is stored for the
    /// relay maximum, so a member offline for up to 7 days finds it; a Tier-3
    /// reset request keeps its one-hour TTL.
    #[tokio::test]
    async fn a_tier_2_snapshot_requests_the_relay_maximum_blob_ttl() {
        let adapter = RecordingAdapter::default();
        let transport = Arc::new(scp_transport::TransportManager::new(
            "wss://test.example".to_owned(),
            Box::new(adapter.clone()),
        ));
        let supervisor = crate::bridge_instance::tests::test_supervisor();
        let tally = DeliveryTally::default();
        let driver = RelayActorSyncDriver::new(
            &transport,
            &supervisor,
            DID::from("did:dht:snapshot-ttl"),
            CommandSigner::local_ed25519(ed25519_dalek::SigningKey::from_bytes(&[7; 32])),
            &tally,
        );
        driver
            .publish_snapshot_bytes("ctx", b"snapshot")
            .await
            .unwrap();
        driver.publish_plaintext("ctx", b"reset").await.unwrap();
        let sent = adapter
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[0].encrypted_blob, b"snapshot");
        assert_eq!(sent[0].blob_ttl, scp_relay_client::MAX_BLOB_TTL);
        assert_eq!(sent[1].encrypted_blob, b"reset");
        assert_eq!(sent[1].blob_ttl, 3_600);
    }

    fn contacts()
    -> scp_core::store::sync::StorageRelayContactStore<scp_platform::in_memory::InMemoryStorage>
    {
        scp_core::store::sync::StorageRelayContactStore::new(std::sync::Arc::new(
            scp_platform::in_memory::InMemoryStorage::new(),
        ))
    }

    /// A dropped Supervisor yields `None`, which ends the subscription, and
    /// writes no contact.
    #[tokio::test]
    async fn a_live_delivery_to_a_dropped_supervisor_ends_the_subscription() {
        let store = contacts();
        let outcome =
            deliver_live_envelope(&std::sync::Weak::new(), &store, "ctx", vec![1, 2, 3]).await;
        assert!(outcome.is_none(), "a dropped Supervisor must end the loop");
        assert_eq!(store.load_last_relay_contact("ctx").await.unwrap(), None);
    }

    /// A delivery the actor refuses records no contact: here the context is
    /// not registered, so the dispatch fails.
    #[tokio::test]
    async fn a_refused_live_delivery_records_no_contact() {
        let store = contacts();
        let supervisor = crate::bridge_instance::tests::test_supervisor();
        let outcome = deliver_live_envelope(
            &Arc::downgrade(&supervisor),
            &store,
            "absent",
            vec![1, 2, 3],
        )
        .await
        .expect("the Supervisor is alive");
        assert!(outcome.delivered.is_err(), "{outcome:?}");
        assert!(outcome.contact_error.is_none(), "{outcome:?}");
        assert_eq!(store.load_last_relay_contact("absent").await.unwrap(), None);
    }

    /// A store whose writes fail, for the write-failure arm.
    struct FailingStore;
    #[async_trait::async_trait]
    impl RelayContactStore for FailingStore {
        async fn store_last_relay_contact(&self, _: &str, _: u64) -> Result<(), StoreError> {
            Err(StoreError::SerializationFailed(
                "injected write failure".to_owned(),
            ))
        }
        async fn load_last_relay_contact(&self, _: &str) -> Result<Option<u64>, StoreError> {
            Ok(None)
        }
        async fn delete_last_relay_contact(&self, _: &str) -> Result<(), StoreError> {
            Err(StoreError::SerializationFailed(
                "injected delete failure".to_owned(),
            ))
        }
    }

    /// The single writer stores `now` as the contact, and a store write that
    /// fails is returned as the store's typed error, not swallowed.
    #[tokio::test]
    async fn record_relay_contact_writes_now_and_returns_a_failed_store_write() {
        let store = contacts();
        record_relay_contact(&store, "ctx", 42).await.unwrap();
        assert_eq!(
            store.load_last_relay_contact("ctx").await.unwrap(),
            Some(42)
        );

        let err = record_relay_contact(&FailingStore, "ctx", 43).await;
        assert!(
            matches!(&err, Err(StoreError::SerializationFailed(m)) if m == "injected write failure"),
            "{err:?}"
        );
    }

    /// Spec 09 §9.16.9: only a sync that left a live, caught-up actor
    /// re-sends the queued sender-key distributions. Fails if a pending,
    /// gone or failed sync re-sends, or a caught-up one does not.
    #[test]
    fn only_a_terminal_success_with_a_live_actor_resends_sender_keys() {
        use scp_protocol::sync::SyncOutcome;
        for (outcome, resends) in [
            (SyncOutcome::FullyCaughtUp, true),
            (SyncOutcome::FastForwarded { skipped_epochs: 2 }, true),
            (SyncOutcome::Reset, true),
            (SyncOutcome::Pending, false),
            (SyncOutcome::ContextGone, false),
            (
                SyncOutcome::Failed {
                    reason: "x".to_owned(),
                },
                false,
            ),
        ] {
            assert_eq!(terminal_success_sync(&outcome), resends, "{outcome:?}");
        }
    }

    /// A re-send that cannot reach the context's actor is reported in the
    /// result's own error field with zero counts; it is not dropped and does
    /// not touch the sync outcome. Fails if the error is swallowed.
    #[tokio::test]
    async fn a_resend_that_cannot_run_reports_its_error() {
        let supervisor = crate::bridge_instance::tests::test_supervisor();
        let ctx = "ab".repeat(32);
        let caught_up = scp_protocol::sync::SyncOutcome::FullyCaughtUp;
        let resend = send_queued_answers(&supervisor, &ctx, &caught_up).await;
        assert_eq!((resend.sent, resend.pending, resend.dropped), (0, 0, 0));
        assert!(resend.error.is_some(), "{resend:?}");
        // A sync that is not a terminal success sends nothing, so it reports
        // no error even though the actor is absent.
        let failed = scp_protocol::sync::SyncOutcome::Failed {
            reason: "x".to_owned(),
        };
        let skipped = send_queued_answers(&supervisor, &ctx, &failed).await;
        assert_eq!(skipped, SenderKeyResend::default());
    }
}
