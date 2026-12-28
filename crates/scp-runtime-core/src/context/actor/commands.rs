//! Command types accepted by `ContextActor`. See plan §"ContextActor" and
//! ADR-049 §1.
//!
//! # Clippy allows, scoped per-file
//!
//! - `doc_markdown` / `too_long_first_doc_paragraph`: the module docs
//!   reference plan-section titles like `§"ContextActor"` and
//!   `§"Cross-context saga protocol"` that cannot be trivially rewritten
//!   to satisfy the lint without losing traceability to the plan.
//!   Inline backticks break the readable prose; wrapping every section
//!   reference is churn for no reader benefit.
#![allow(clippy::doc_markdown, clippy::too_long_first_doc_paragraph)]
//!
//! # Shape
//!
//! The outer [`ContextCommand`] enum is a discriminated union over 12
//! domain-grouped sub-enums, one per domain crate's `src/handler.rs`
//! (`scp_runtime_<domain>::handler`, ADR-070). Each sub-enum carries the
//! command-specific payload plus a `tokio::sync::oneshot::Sender` for the
//! reply — the actor processes a command to completion and sends the
//! typed result; the caller's oneshot receiver is the cancellation
//! vector (drop-the-receiver = discard the outcome without rolling back
//! committed state — see plan §"Cancel-safety check").
//!
//! # Variant surface
//!
//! Each sub-enum carries its real, domain-specific command variants;
//! there are no placeholder variants. The actor mailbox has no
//! `NotImplemented` scaffolding on the live dispatch path — the
//! state-owning [`ContextActor`](crate::context::actor::ContextActor)
//! routes every command through `dispatch_state` to its real handler.
//!
//! # Naming
//!
//! Sub-enum names follow the handler file name (`MessagingCommand` ↔
//! `handlers/messaging.rs`). This keeps the routing trivially
//! grep-findable: `ContextCommand::Messaging(MessagingCommand::Send { .. })`
//! ↔ `handlers::messaging::dispatch`.

use tokio::sync::oneshot;

use scp_protocol::context::ContextError;

/// Reply-channel type alias for
/// [`QueriesCommand::GetBroadcastKeyForLocalAuthor`]. The reply carries
/// the locally-controlled author's broadcast key (32 bytes, wrapped in
/// [`Zeroizing`](zeroize::Zeroizing) so the secret is zeroed on drop)
/// plus the author's current broadcast epoch. Factored out to satisfy
/// `clippy::type_complexity`.
type BroadcastKeyReply = oneshot::Sender<Result<(zeroize::Zeroizing<[u8; 32]>, u64), ContextError>>;

/// Whether handling a delivered envelope may send (ADR-029 §2, push-wake pull
/// mode, step 4).
///
/// Every [`MessagingCommand::DeliverIncoming`] names one; there is no default,
/// so a caller cannot reach the sending path by omission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    /// A live subscription or a full reconnection: after the envelope is
    /// handled, the actor MLS-encrypts and sends every queued sender-key
    /// answer (§9.16.2).
    Live,
    /// A push-wake pull: the actor applies the envelope's receive-side effects
    /// and sends nothing. A sender-key answer the envelope queues stays queued
    /// until [`MessagingCommand::SendQueuedSenderKeys`] sends it on the next
    /// full reconnection.
    PullOnly,
}

/// Reply-channel type alias for
/// [`MessagingCommand::DeliverIncoming`]. The reply carries a
/// [`DeliverOutcome`] classifying the message: [`DeliverOutcome::Application`]
/// `(plaintext, sender_did)` for user content, [`DeliverOutcome::Heartbeat`]
/// for a §9.9.2 suppression-detection heartbeat (the bridge records it against
/// the transport monitor), or [`DeliverOutcome::Handled`] for MLS control /
/// management messages processed internally. Factored out to satisfy
/// `clippy::type_complexity`.
pub type DeliverIncomingReply = oneshot::Sender<Result<DeliverOutcome, ContextError>>;

/// Reply-channel type alias for [`MessagingCommand::DrainEvents`]. The
/// reply carries the drained `ContextEvent` vector — empty iff the
/// context is unknown (matches the legacy
/// [`Supervisor::drain_events`](crate::context::supervisor::Supervisor::drain_events)
/// "soft-default on unknown context" contract). Factored out to satisfy
/// `clippy::type_complexity`.
pub type DrainEventsReply =
    oneshot::Sender<Result<Vec<scp_protocol::context::membership::ContextEvent>, ContextError>>;

// ---------------------------------------------------------------------------
// Outer enum
// ---------------------------------------------------------------------------

/// Every command the `ContextActor` accepts. Routed by the actor's
/// dispatch loop to the matching handler module.
///
/// Variants correspond one-to-one with the domain crates' `src/handler.rs`
/// files (`scp_runtime_<domain>::handler`). The dispatch loop in
/// [`crate::context::actor::ContextActor::run`] matches on this enum.
pub enum ContextCommand {
    /// Messaging — send, deliver, decrypt (spec §9.8).
    Messaging(MessagingCommand),
    /// Lifecycle — create, join, leave, close (spec §5.3).
    Lifecycle(LifecycleCommand),
    /// Governance — the 28 actions enumerated in ADR-031.
    Governance(GovernanceCommand),
    /// Broadcast — per-author key rotation, subscriber admission,
    /// broadcast publish/subscribe.
    Broadcast(BroadcastCommand),
    /// Economy — velocity trackers, escalations, payments (spec §19).
    Economy(EconomyCommand),
    /// Trust recovery — epoch floor reconciliation, recovery proofs
    /// (spec §23.17).
    TrustRecovery(TrustRecoveryCommand),
    /// Standing — standing-pair get-or-create (single-context async
    /// creation, NOT a saga; spec §5.15.8).
    Standing(StandingCommand),
    /// TTL close — timer-driven close path (spec §5.8).
    TtlClose(TtlCloseCommand),
    /// Outlets — hard-rate-limit consume / refund plus outlet-economy
    /// reserve / settle helpers that FFI bridges call from their
    /// outlet-dispatch paths (spec §19, rate limits §6.2.0.2). NOT a saga
    /// initiator — the cross-context outlet-invocation saga runs
    /// supervisor-side, not over this mailbox.
    Outlets(OutletsCommand),
    /// Push: the routing IDs this device registers for push wakes (§10.7.1).
    /// Read-only, like `Queries`.
    Push(PushCommand),
    /// Read-only queries. Handlers MUST NOT mutate state; the actor
    /// takes `&self.state` when dispatching this variant.
    Queries(QueriesCommand),
    /// Saga phase messages — supervisor-driven Prepare / Commit / Abort
    /// arriving at this actor as a saga participant.
    SagaPhase(SagaPhaseMessage),
    /// Supervisor-originated lifecycle control (Pause, Resume, Shutdown,
    /// PersistSync). See plan §"BridgeInstance actor integration" — the
    /// bridge's suspend/resume default trait methods send these.
    LifecycleControl(LifecycleControlCommand),
}

// ---------------------------------------------------------------------------
// Command sub-enums
// ---------------------------------------------------------------------------

/// Payload for [`MessagingCommand::SendMessage`]. Boxed inside the
/// variant so the enum's variant sizes stay uniform despite
/// [`ContextParams`](scp_protocol::context::params::ContextParams)
/// being ~1KB.
///
/// Every field is owned (`Vec<u8>`, `String`, `DID`, `ContextParams`)
/// rather than borrowed so the command can cross the actor mailbox
/// without lifetime juggling. It carries no params: the handler acts under
/// the actor's own handle.
pub struct SendMessagePayload {
    /// Context identifier (plain string, matches the legacy API).
    pub context_id: String,
    /// Sender DID.
    pub sender_did: scp_did::DID,
    /// Plaintext payload to encrypt and send.
    pub payload: Vec<u8>,
    /// The sender's signer (ADR-049 Decision 7a). The handler signs the
    /// inner envelope (or the broadcast envelope) through it in the send
    /// turn; the key stays in custody.
    pub signer: crate::context::actor::signer::CommandSigner,
    /// Which verification method this message is signed under
    /// (`#active`). Stamped into the inner
    /// envelope's `signing_key_id` so the recipient resolves the
    /// matching public key from the sender's DID document. Set together
    /// with `signer` from one [`MessageSigner`](crate::context::supervisor::MessageSigner).
    pub signing_key_id: scp_did::SigningKeyId,
    /// Optional cross-context provenance metadata — attaches a
    /// signed `DataProvenance` envelope to the inner message.
    pub source_provenance: Option<scp_protocol::provenance::attach::SourceContextInfo>,
    /// Optional `Spend` UCAN for the economy layer's AND-composition
    /// check (spec §19.5). Parsed form; the FFI bridges parse the
    /// JWT once before dispatch.
    pub spending_ucan: Option<scp_protocol::crypto::ucan::UcanToken>,
}

/// See [`ContextCommand::Messaging`]. Real variants land in commit 8 of
/// the ADR-049 commit ladder (see `handlers/messaging.rs`). Variants
/// cover the hot-path send + deliver operations; sender-key rotation,
/// distribute/remove, sender-key request handling, and sender-key
/// management messages are served directly by the crypto provider —
/// `crypto/mls/provider.rs` methods (invoked internally by the runtime's
/// lifecycle/governance/blocking helpers) plus
/// `crypto/sender_keys/key_protocol.rs` free functions (additionally
/// re-exported to the FFI boundary via `scp-core`), not command variants
/// traversing the command-dispatch shim — until they migrate to
/// `MessagingCommand` variants in commits 10-11 per the plan row-6 scope.
pub enum MessagingCommand {
    /// Encrypts and transmits a message within an active context.
    ///
    /// Mirrors the legacy
    /// [`Supervisor::send_message`](crate::context::supervisor::Supervisor::send_message)
    /// signature exactly: the handler delegates to that method for
    /// byte-identical envelope construction, inner-signature signing,
    /// sender-key sealing, MLS encryption, and transport fan-out.
    ///
    /// # Owned payload fields
    ///
    /// Every field is owned (`Vec<u8>`, `String`, `DID`,
    /// `ContextParams`) rather than borrowed so the command can cross
    /// the actor mailbox without lifetime juggling. The handler
    /// reconstructs an ephemeral [`ContextHandle`](crate::context::ContextHandle) on the receive side
    /// to match the legacy method's signature.
    ///
    /// # Reply
    ///
    /// The reply channel carries the legacy method's `Result<(),
    /// ContextError>` outcome. Drop the receiver to cancel — the actor
    /// processes the send to completion (message flies on the wire)
    /// but the outcome is discarded.
    SendMessage {
        /// Boxed send-message payload — factored into a separate heap
        /// allocation so [`MessagingCommand`] / [`ContextCommand`]
        /// variant sizes stay uniform (ContextParams is ~1KB).
        /// Satisfies `clippy::large_enum_variant`.
        payload: Box<SendMessagePayload>,
        /// Oneshot reply channel. Kept outside the boxed payload so the
        /// actor's dispatch loop can consume `reply` by pattern-match
        /// without an additional heap dereference for the hot reply
        /// path.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Decrypts an incoming envelope from the relay and classifies it as
    /// application content, a §9.9.2 heartbeat, or an internally-handled
    /// management message.
    ///
    /// Mirrors the legacy
    /// `messaging_helpers::deliver_incoming`
    /// signature. Used by the relay subscription loop; the return type
    /// matches the bridge's per-event dispatch pattern.
    ///
    /// # Reply
    ///
    /// `Ok(DeliverOutcome::Application((plaintext, sender_did)))` — application
    /// message; caller should forward to the language binding's receive channel.
    /// `Ok(DeliverOutcome::Heartbeat)` — §9.9.2 suppression-detection
    /// heartbeat; caller records it against the transport-layer monitor
    /// (`record_heartbeat_received`) and surfaces nothing to the application.
    /// `Ok(DeliverOutcome::Handled)` — MLS Commit / Proposal / checkpoint /
    /// announcement / buffered out-of-order message; processed internally, no
    /// plaintext to surface.
    /// `Err(..)` — decryption, signature verification, anti-replay, or
    /// access-key unwrap failure.
    DeliverIncoming {
        /// Context identifier.
        context_id: String,
        /// The serialized MLS message: the `encrypted_blob` of the one
        /// `OuterEnvelope` the transport unframed (ADR-002, spec 23
        /// §23.4.1).
        envelope_bytes: Vec<u8>,
        /// Whether handling this envelope may send queued sender-key
        /// answers.
        mode: DeliveryMode,
        /// Oneshot reply channel. See [`DeliverIncomingReply`].
        reply: DeliverIncomingReply,
    },

    /// MLS-encrypts and sends every sender-key answer queued on the actor
    /// (§9.16.2). A full reconnection sends it for each context, because a
    /// push-wake pull delivers in [`DeliveryMode::PullOnly`] and leaves its
    /// answers queued (ADR-029 §2, push-wake pull mode, step 5).
    SendQueuedSenderKeys {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel: the report of the publish pass, whose
        /// faults name each distribution that stays queued or was dropped
        /// (spec 09 §9.16.9 "A distribution whose publish fails"). An error
        /// only when the pass exceeds its budget.
        reply:
            oneshot::Sender<Result<crate::context::actor::state::DistributionReport, ContextError>>,
    },

    /// The number of sender-key answers queued on the actor (testing).
    #[cfg(feature = "testing")]
    QueuedSenderKeyCount {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<usize, ContextError>>,
    },

    /// MLS-encrypts `message` as a §9.16.2 management message through the
    /// actor's group, without sending it (testing). The harness posts the
    /// sealed bytes to a relay itself, as a peer's `SenderKeyRequest` would
    /// arrive.
    #[cfg(feature = "testing")]
    TestSealManagement {
        /// Context identifier.
        context_id: String,
        /// The serialized `SenderKeyDistributionMessage`.
        message: Vec<u8>,
        /// Oneshot reply channel carrying the sealed outer-envelope bytes.
        reply: oneshot::Sender<Result<Vec<u8>, ContextError>>,
    },

    /// Drain the per-context receive buffer.
    ///
    /// Mirrors the legacy
    /// [`Supervisor::drain_events`](crate::context::supervisor::Supervisor::drain_events)
    /// signature: empties the receive buffer and returns the drained
    /// events. The legacy method returns an empty `Vec` on unknown
    /// context; the dispatch shim preserves that contract by surfacing
    /// `Ok(Vec::new())` rather than `Err(ContextNotRegistered)`.
    ///
    /// # Mutation classification
    ///
    /// `drain_events` mutates the per-context state by emptying the
    /// receive buffer; it lives on the `MessagingCommand` enum because
    /// the receive buffer is the messaging path's downstream sink (the
    /// per-context buffer is fed by `deliver_incoming` and consumed by
    /// FFI receive polling). Routing it through the messaging dispatch
    /// keeps the receive-side state machine in one place.
    DrainEvents {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel. See [`DrainEventsReply`].
        reply: DrainEventsReply,
    },

    /// Drain ONLY the [`ContextEvent::EquivocationDetected`](scp_protocol::context::membership::ContextEvent::EquivocationDetected)
    /// alerts from the per-context receive buffer, leaving every other
    /// buffered event in place and in order.
    ///
    /// The reconnection driver (FFI/SDK layer) needs the equivocation
    /// alerts surfaced during catch-up to populate its report, but the
    /// receive buffer is ALSO the SDK's only application-delivery queue.
    /// Using the total [`DrainEvents`](Self::DrainEvents) for that purpose
    /// would silently discard every message / `MemberJoined` / etc. that
    /// arrived during catch-up. This command partitions the buffer in the
    /// actor turn and returns only the alerts, preserving the application
    /// stream for the SDK's normal receive polling.
    ///
    /// # Mutation classification
    ///
    /// Mutating — like [`DrainEvents`](Self::DrainEvents) it edits the
    /// receive buffer (removes the alert subset). Routed through the
    /// messaging dispatch alongside the other receive-buffer mutations.
    DrainEquivocationAlerts {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel. See [`DrainEventsReply`] — same type
        /// (a vector of `ContextEvent`), but the returned events are all
        /// `EquivocationDetected`.
        reply: DrainEventsReply,
    },

    /// Send the local member's pseudonym announcement (§9.10.4) to the
    /// other members of a context.
    ///
    /// The handler delegates to
    /// `messaging_helpers::send_pseudonym_announcement`, which sends the v2
    /// form for a member with a rotation epoch and the v1 form otherwise
    /// (spec 09 §9.10.4.1), routes it through `send_message`, and clears a
    /// pending rotation announcement on success. This is also the re-publish
    /// path for a rotation whose announcement failed or was interrupted.
    SendPseudonymAnnouncement {
        /// Boxed owned payload — see [`SendPseudonymAnnouncementPayload`].
        payload: Box<SendPseudonymAnnouncementPayload>,
        /// Oneshot reply channel: `Ok(())` once the announcement is sent and
        /// any pending flag cleared, else the typed error of
        /// `send_pseudonym_announcement`.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Rotate the local member's pseudonym (spec 09 §9.10.4.1 "Rotation
    /// order and crash recovery").
    ///
    /// The bridge driver derives `new_routing_id` with
    /// `KeyCustody::derive_rotatable_pseudonym` at `new_epoch` and subscribes
    /// to it before dispatching; the handler delegates to
    /// `messaging_helpers::rotate_pseudonym`, which persists the rotation
    /// fail-closed, emits `ContextEvent::LocalPseudonymRotated`, and sends the
    /// announcement. The signer is per-call because the actor holds no
    /// signing key.
    RotatePseudonym {
        /// Context identifier.
        context_id: String,
        /// The epoch the new routing ID was derived at; must equal the
        /// epoch `LocalRoutingIds::next_pseudonym_epoch` names.
        new_epoch: u64,
        /// The routing ID derived at `new_epoch`.
        new_routing_id: [u8; 32],
        /// The local member's DID, which signs the announcement.
        sender_did: scp_did::DID,
        /// The member's signer; the announcement is signed through it in the
        /// handler's turn.
        signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel: `Ok(())` once the rotation is persisted and
        /// announced, else the typed error of `rotate_pseudonym`.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Test-only: directly seed a peer's per-context pseudonym routing ID
    /// (§9.10.4) into the routing registry, bypassing the
    /// `PseudonymAnnouncement` MLS round-trip.
    ///
    /// Single-node integration tests host exactly one member's view of a
    /// context, so a peer added via governance never gets an opportunity to
    /// announce its pseudonym (there is no peer node to send the
    /// announcement). This command lets such tests populate the registry the
    /// same way a delivered announcement would, so multi-member encrypted
    /// `send_message` calls can exercise their real fan-out instead of failing
    /// closed with [`ContextError::PseudonymRegistryEmpty`].
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    SeedPeerPseudonym {
        /// Context identifier.
        context_id: String,
        /// The peer member whose routing ID is being recorded.
        member_did: scp_did::DID,
        /// The peer's per-context pseudonym routing ID.
        pseudonym: [u8; 32],
        /// Oneshot reply channel. Replies `Ok(())` once the registry is
        /// updated, or `Err` if the context is broadcast-routed.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Arms the one-shot rotation fault seam: the next local sender-key
    /// rotation in this context fails before it mutates anything.
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    TestArmRotationFailure {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel, `Ok(())` once armed.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Insert a member directly into the context's role state (`members` +
    /// role `assignments`), bypassing the MLS Welcome / governance round-trip.
    ///
    /// Single-node tests that need a multi-member context — e.g. to exercise
    /// exporter selection over a context whose membership map holds 2+ DIDs —
    /// cannot drive a genuine join: the bridge governance/key resolver only
    /// resolves DID-document-published identities, and in-memory test
    /// identities are never published. This seam records membership the same
    /// way an executed `AddMember` would for the two role-state fields export
    /// reads, without requiring a resolvable key or an MLS group operation.
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    TestInsertMember {
        /// Context identifier.
        context_id: String,
        /// The member DID to insert.
        member_did: scp_did::DID,
        /// The role name to assign (e.g. `"member"`).
        role: String,
        /// Oneshot reply channel. Replies `Ok(())` once role state is updated,
        /// or `Err` if the context is unknown / inactive.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Install an outlet into the context's registered outlets through
    /// [`install_registered_outlet_for_test`](crate::context::state::install_registered_outlet_for_test),
    /// the one installer tests use while no production path adds a registered
    /// outlet (SCP-342).
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    TestInstallOutlet {
        /// Context identifier.
        context_id: String,
        /// The registration to install.
        registration: Box<scp_protocol::context::outlets::OutletRegistrationTerms>,
        /// Oneshot reply channel. Replies `Ok(())` once the outlet is
        /// installed, or `Err` if the context is inactive or the enlarged set
        /// fails a registry check.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Replace the list in force, the `node_list` of the context's current
    /// parameters, through
    /// [`ContextHandle::set_node_list_for_test`](crate::context::ContextHandle::set_node_list_for_test),
    /// leaving the genesis `c` unchanged, while no production path executes
    /// `SetNodeList`.
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    TestSetNodeList {
        /// Context identifier.
        context_id: String,
        /// The list the current parameters hold afterward.
        node_list: Option<Box<scp_protocol::node::governed_list::NodeList>>,
        /// Oneshot reply channel. Replies `Ok(())` once the list is replaced,
        /// or `Err` if the context is inactive.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Grant a member a capability its context's ceiling contains, through the
    /// ceiling-checked signer-grant writer, bypassing the governance
    /// round-trip — test-only.
    ///
    /// The runtime's outlet-invocation gate
    /// ([`has_outlet_invocation_capability`](crate::context::outlets::invoke::has_outlet_invocation_capability))
    /// requires the invoker to hold `OutletCall(outlet_id)` / `OutletCallAll`
    /// (or the Query stem) in role state as defense-in-depth alongside the
    /// primary UCAN gate. The default `admin` / `member` roles grant only
    /// `messages:*`, so a single-node test cannot drive a real outlet
    /// invocation without granting the capability — and the genuine grant path
    /// is a governance role-definition change requiring DID-document-published
    /// identities (which in-memory test identities are not). This seam inserts
    /// the capability the same way an executed role assignment would populate
    /// the Tier-2 cache.
    ///
    /// Gated behind the dedicated `outlet-capability-test-grant` feature —
    /// NOT `testing`. The `testing` feature leaks into every bridge test build
    /// (`scp-ffi/testing → dep:scp-testing → scp-core/testing →
    /// scp-runtime/testing`), which would compile this authority-escalation
    /// primitive into a test-harness build; the dedicated feature is
    /// enabled ONLY by the outlet-stream live-flow test. It has ZERO FFI/SDK
    /// exports (only that test calls it), but the dedicated gate keeps the
    /// primitive out of every non-test binary.
    #[cfg(feature = "outlet-capability-test-grant")]
    TestGrantMemberCapability {
        /// Context identifier.
        context_id: String,
        /// The member DID to grant the capability to.
        member_did: scp_did::DID,
        /// The capability stem (e.g. `"outlet_call:*"`), parsed via
        /// [`Capability::new`](scp_protocol::context::roles::Capability::new).
        capability: String,
        /// Oneshot reply channel. Replies `Ok(())` once the capability is
        /// cached, or `Err` if the context is unknown / inactive / the stem is
        /// unrecognized.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Install a specific member's access key directly into the context's
    /// access key store (§9.17), bypassing the pull-based distribution protocol.
    ///
    /// The §9.17 access-key PULL protocol (`crypto::access_keys::wire`) lets a
    /// member acquire another member's access key via a signed HPKE request the
    /// key holder answers. A Welcome-joiner's actor spawns with an EMPTY access
    /// key store (its own random key is minted by the creator and delivered
    /// out-of-band; incumbents' keys likewise). The PRODUCTION wiring that runs
    /// that pull in the actor loop and distributes keys on join is deferred and
    /// tracked (§9.16 actor-loop pull = #2049; §9.17 production distribution =
    /// #2050; spec↔ADR reconciliation = #2051). This seam lets the full-stack
    /// test harness land an access key it obtained through the REAL pull
    /// (`request_access_key` → `handle_access_key_request` → `open_access_key_response`
    /// over the harness's simulated transport) into the joiner's actor store, so
    /// the joiner can wrap content CEKs for its peers on send exactly as the
    /// deferred production distribution eventually will.
    ///
    /// Gated behind the `testing` feature — never compiled into production
    /// builds, never reachable from any FFI bridge.
    ///
    /// # Expiry
    ///
    /// EXPIRES with #2050. When production §9.17 distribution lands, DELETE this
    /// variant, its handler
    /// `handle_test_install_access_key` (`scp_runtime_messaging::handler`),
    /// the [`Supervisor::test_install_access_key`](crate::context::supervisor::Supervisor::test_install_access_key)
    /// mailbox entrypoint, and the harness
    /// `FullStackNode::pull_access_keys_from_creator` driver — then confirm the
    /// Python/TS bidirectional tripwires still pass on the *production*
    /// distribution path. Safe to carry until then: `testing`-gated, no FFI
    /// wrapper, reachable only by in-process `Arc<Supervisor>` callers (the
    /// full-stack harness), even in the `testing` build the
    /// tripwires use.
    #[cfg(feature = "testing")]
    TestInstallAccessKey {
        /// Context identifier (the raw string id the access-key store is keyed by).
        context_id: String,
        /// The member whose access key this is (the key's owner).
        member_did: String,
        /// The access key, recovered from a real §9.17 pull response.
        key: scp_protocol::crypto::access_keys::AccessKey,
        /// Oneshot reply channel. Replies `Ok(())` once the key is stored.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Answer a §9.16.2 sender-key PULL request on the actor's OWNED crypto
    /// state (ADR-049 PR-7 / SCP-CRYPTOMOVE-001). The steady-state ANSWER half
    /// moved off the provider onto
    /// `ContextCryptoState::handle_sender_key_request`;
    /// a taken (actor-owned) context can no longer answer through the emptied
    /// provider, so this mailbox entry lets the full-stack harness reach the
    /// actor answer by `context_id` (the requester side is driven externally with
    /// the harness's own custody — actor-loop request INITIATION is deferred
    /// #2049). Mirrors [`BroadcastCommand::HandleBroadcastKeyRequest`].
    ///
    /// The answer HPKE-seals to the EPHEMERAL wrapping key carried in the
    /// request, so it needs NO signing key — a clean receive-side answer. Only
    /// mutates the Class-C crypto replay cache (`nonce_dedup`), so the handler
    /// reports `ok_mutated`.
    ///
    /// Gated behind the `testing` feature — never compiled into production,
    /// never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    HandleSenderKeyRequest {
        /// Context identifier string.
        context_id: String,
        /// The serialized [`SenderKeyRequest`](scp_protocol::crypto::sender_keys::SenderKeyRequest).
        request_bytes: Vec<u8>,
        /// The requester's Ed25519 verification key (the responder verifies the
        /// request signature against it). Exactly 32 bytes — an Ed25519 public key
        /// — encoded in the type so a mis-sized key cannot cross the mailbox.
        requester_public_key: [u8; 32],
        /// Oneshot reply channel. `Ok(Some(sealed_response))` for a member
        /// requester, `Ok(None)` when the requester is blocked.
        reply: oneshot::Sender<Result<Option<Vec<u8>>, ContextError>>,
    },

    /// Land a §9.16.2 pull-response sender key onto the actor's OWNED sender-key
    /// store (ADR-049 PR-7 / SCP-CRYPTOMOVE-001). The requester (harness)
    /// already HPKE-opened the ephemeral-sealed response with its own wrapping
    /// secret; this mailbox entry GATES the authenticated `(sender_did, epoch)`
    /// against the authoritative Class-M floor registry
    /// (`check_and_advance_sender_epoch`, FAIL-CLOSED) and then installs the key
    /// onto `cs.sender_key_store` — gate-before-install. The provider store is
    /// empty on a taken context, so the install MUST land on the actor.
    ///
    /// Gated behind the `testing` feature — never compiled into production,
    /// never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    LandSenderKeyResponse {
        /// Context identifier string.
        context_id: String,
        /// The sender whose key this is (the key's owner / responder).
        sender_did: String,
        /// The authenticated sender key recovered by the requester.
        sender_key: scp_protocol::crypto::sender_keys::SenderKey,
        /// The key's epoch (gated for monotonicity + the poisoning ceiling).
        epoch: u64,
        /// Oneshot reply channel. `Ok(())` once gated + installed.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// READ-ONLY inner-envelope inspection: decrypt a received outer-envelope
    /// blob on the actor's OWNED crypto state and return the raw decrypted
    /// [`InnerEnvelope`](scp_protocol::envelope::inner::InnerEnvelope)
    /// (`message_type` / `sequence` / `payload`) WITHOUT unwrapping the §9.17
    /// access-key content layer — test-only (ADR-049 PR-7 / SCP-CRYPTOMOVE-001).
    ///
    /// This is the actor twin of the deleted provider `open` inspection twin: it
    /// lets the full-stack harness assert on the wire-level inner header (e.g. a
    /// sent heartbeat is tagged `MessageType::Heartbeat` and carries sequence
    /// `0`, and that a heartbeat does NOT advance the per-sender application
    /// sequence — §9.9.2).
    ///
    /// # Non-mutating receive-state invariant (§9)
    ///
    /// The handler drives ONLY
    /// `ContextCryptoState::open`,
    /// which performs a PURE decrypt + surfaces `env.receive_floor` — it does
    /// NOT run the authoritative anti-replay gate
    /// (`check_and_advance_recv_sequence`), touch the Class-M floor registry,
    /// mutate `nonce_dedup`, or change the epoch. Those live at the messaging
    /// seam (`messaging_helpers::deliver_incoming`),
    /// which this inspection deliberately skips. The sole state change is the
    /// unavoidable MLS decryption-ratchet advance inherent to any decrypt (the
    /// deleted provider inspection twin was likewise non-mutating in exactly this
    /// sense); the handler reports `ok_mutated` so that ratchet advance persists.
    ///
    /// Gated behind the `testing` feature — never compiled into production,
    /// never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    InspectIncomingInner {
        /// Context identifier string.
        context_id: String,
        /// The serialized [`OuterEnvelope`](scp_protocol::envelope::outer::OuterEnvelope)
        /// (captured ciphertext) to decrypt for inspection.
        envelope_bytes: Vec<u8>,
        /// Oneshot reply channel carrying the raw decrypted inner envelope. Errors
        /// if the blob decodes to a Control / Management result rather than an
        /// application envelope, or on any MLS / sender-key / decode failure.
        reply: oneshot::Sender<Result<scp_protocol::envelope::inner::InnerEnvelope, ContextError>>,
    },

    /// Record that a received envelope triggered degraded-mode (spec
    /// §13.6) for a context. Emits a `DegradedMode` event into the
    /// per-context receive buffer (and the supervisor's optional event
    /// broadcast channel).
    ///
    /// Mirrors the legacy
    /// [`Supervisor::report_degraded_mode`](crate::context::supervisor::Supervisor::report_degraded_mode)
    /// signature: a fire-and-forget side-effect on the messaging path's
    /// receive-buffer state. The reply channel carries `Ok(())` once the
    /// emit completes (or no-ops on `Match` / `IncompatibleMajor`
    /// envelopes); the handler never errors.
    ///
    /// Routing it through the messaging dispatch keeps every receive-
    /// buffer mutation in one place alongside `DeliverIncoming` and
    /// `DrainEvents`.
    ReportDegradedMode {
        /// Context identifier.
        context_id: String,
        /// Envelope-level version compatibility classification carried by
        /// the inbound message (spec §13.6). Only the
        /// [`VersionCompatibility::DegradedMode`](scp_protocol::envelope::VersionCompatibility)
        /// case triggers an event — the others are silent no-ops.
        compat: scp_protocol::envelope::VersionCompatibility,
        /// Sender-advertised feature flags the local peer cannot
        /// interpret. Surfaced verbatim on the emitted `DegradedMode`
        /// event so the application layer can decide whether to warn /
        /// abort.
        unsupported_features: Vec<String>,
        /// Oneshot reply channel. Always replies `Ok(())` — the legacy
        /// method has no error path.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Build (force) a signed local consistency checkpoint from the
    /// current event-log state (§9.9.3). Mutating — resets the
    /// checkpoint-events-since counter and pushes the checkpoint onto the
    /// retained checkpoint ring.
    ///
    /// Delegates to
    /// `force_create_checkpoint_fields`.
    /// Used by the reconnection driver's Phase 3 (`event_log_sync`) at the
    /// FFI/SDK layer: the driver builds its local checkpoint, sends it to
    /// peers via the send path, and compares peer checkpoints against local
    /// state. The caller supplies `sender_did` + `signer` exactly as the
    /// application send path does (the actor holds no key material, ADR-049
    /// Decision 7a).
    BuildLocalCheckpoint {
        /// Context identifier.
        context_id: String,
        /// Checkpoint author DID (a locally-controlled member).
        sender_did: scp_did::DID,
        /// The author's signer; the checkpoint is signed through it in the
        /// handler's turn.
        signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel carrying the freshly-built signed
        /// checkpoint.
        reply: BuildLocalCheckpointReply,
    },

    /// Compare a remote consistency checkpoint against local event-log
    /// state for equivocation detection (§9.9.3, ADR-011 AC-8). Mutating
    /// — surfaces a divergence by minting an `EquivocationDetected` record
    /// into the receive buffer (and broadcasting it) when the comparison is
    /// `Divergent`. The record is NOT appended to the durable Merkle log: it
    /// is a receiver-local mint outside the sender-authenticated leaf
    /// sequence, so persisting it would let two honest receivers compute
    /// divergent roots and false-positive the very §9.9.3 detection it
    /// records (deduped per distinct divergent checkpoint per sender).
    ///
    /// Delegates to
    /// `compare_remote_checkpoint`.
    /// The reply carries the typed
    /// [`CheckpointComparison`](scp_event_log::checkpoint::CheckpointComparison)
    /// (`Consistent` / `Behind` / `Ahead` / `Divergent`). The `Behind`
    /// arm is the post-offline catch-up seam — the consistency-proof
    /// catch-up integration point, specified separately. Used by the
    /// reconnection driver's Phase 3.
    CompareRemoteCheckpoint {
        /// Context identifier.
        context_id: String,
        /// The remote checkpoint to compare (boxed to keep the enum
        /// variant size uniform under `clippy::large_enum_variant`).
        remote: Box<scp_event_log::checkpoint::ConsistencyCheckpoint>,
        /// Oneshot reply channel carrying the comparison result.
        reply: CompareRemoteCheckpointReply,
    },

    /// Send a suppression-detection heartbeat (§9.9.2) to context peers.
    ///
    /// Delegates to
    /// `send_heartbeat`,
    /// which routes an EMPTY-payload [`MessageType::Heartbeat`](scp_protocol::envelope::inner::MessageType::Heartbeat)
    /// envelope through the regular encrypt-and-send path. Driven by the
    /// bridge/SDK subscribe-path scheduler (the §9.9.2 "the SDK sends
    /// heartbeats" boundary): the caller supplies `sender_did` + `signer`
    /// per-call exactly like [`SendMessage`](Self::SendMessage) and
    /// [`BuildLocalCheckpoint`](Self::BuildLocalCheckpoint), because the
    /// actor holds no key material (ADR-049 Decision 7a).
    /// Routing the send through the actor serializes it with the context's
    /// other sends.
    ///
    /// Best-effort: replies `Ok(())` on success or the transport error if every
    /// fan-out send fails. The bridge scheduler logs failures but never tears
    /// down the subscription (a missed heartbeat is itself a suppression
    /// signal, surfaced by the receiver's gap detection).
    SendHeartbeat {
        /// Context identifier.
        context_id: String,
        /// Heartbeat author DID (a locally-controlled member).
        sender_did: scp_did::DID,
        /// The author's signer; the heartbeat envelope is signed through it
        /// in the handler's turn.
        signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel. `Ok(())` on success; transport error if
        /// every fan-out send fails.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// Reply-channel type alias for
/// [`MessagingCommand::BuildLocalCheckpoint`]. Carries the freshly-built
/// signed checkpoint. Factored out to satisfy `clippy::type_complexity`.
pub type BuildLocalCheckpointReply =
    oneshot::Sender<Result<scp_event_log::checkpoint::ConsistencyCheckpoint, ContextError>>;

/// Reply-channel type alias for
/// [`MessagingCommand::CompareRemoteCheckpoint`]. Carries the typed
/// [`CheckpointComparison`](scp_event_log::checkpoint::CheckpointComparison).
/// Factored out to satisfy `clippy::type_complexity`.
pub type CompareRemoteCheckpointReply =
    oneshot::Sender<Result<scp_event_log::checkpoint::CheckpointComparison, ContextError>>;

/// Payload for [`MessagingCommand::SendPseudonymAnnouncement`]. Boxed
/// inside the variant so the enum's variant sizes stay uniform under
/// `clippy::large_enum_variant` despite carrying a zeroizing signing key.
pub struct SendPseudonymAnnouncementPayload {
    /// Context identifier (plain string, matches the legacy API).
    pub context_id: String,
    /// Sender DID (the announcing member).
    pub sender_did: scp_did::DID,
    /// The sender's signer; the announcement is signed through it in the
    /// handler's turn.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// Reply-channel type alias for [`LifecycleCommand::CreateContext`]. The
/// reply carries the [`ContextHandle`](crate::context::ContextHandle) of
/// the freshly-created context. Factored out to satisfy
/// `clippy::type_complexity` given the crate-path-heavy return type.
pub type CreateContextReply = oneshot::Sender<
    Result<crate::context::ContextHandle, scp_protocol::context::builder::ContextCreationError>,
>;

/// Reply-channel type alias for [`LifecycleCommand::CloseContext`]. The
/// reply carries a [`CloseResult`](crate::context::ttl::CloseResult) so
/// the caller can observe summary-generation / key-destruction flags.
pub type CloseContextReply =
    oneshot::Sender<Result<crate::context::ttl::CloseResult, ContextError>>;

/// Reply-channel type alias for [`LifecycleCommand::ExportContext`]. The
/// reply carries the signed
/// [`ContextExport`](crate::context::export_import::ContextExport): the actor
/// builds the snapshot and event-log blocks and signs the canonical snapshot
/// digest with the command's signer in the same turn (§23.16.8, ADR-049
/// Decision 7a).
pub type ExportContextReply =
    oneshot::Sender<Result<crate::context::export_import::ContextExport, ContextError>>;

/// Reply-channel type alias for [`LifecycleCommand::ImportContext`]. The
/// reply carries the restored context's
/// [`ContextHandle`](crate::context::ContextHandle).
pub type ImportContextReply = oneshot::Sender<Result<crate::context::ContextHandle, ContextError>>;

/// Payload for [`LifecycleCommand::CreateContext`]. Boxed inside the
/// variant so the enum's variant sizes stay uniform despite
/// [`ContextParams`](scp_protocol::context::params::ContextParams)
/// being ~1KB.
pub struct CreateContextPayload {
    /// Context identifier (plain string; the `Supervisor::create_context`
    /// entry point derives the 32-byte hash internally).
    pub context_id: String,
    /// Creation-time parameters — governance model, ceiling, TTL,
    /// economic policy, etc.
    pub params: scp_protocol::context::params::ContextParams,
    /// Creator's DID. Becomes the sole `admin` assignment in the
    /// initial `ContextRoleState`.
    pub creator_did: scp_did::DID,
    /// Optional §9.10.4 pseudonym routing ID for the creator's
    /// local member. `None` on broadcast contexts (ignored).
    pub local_pseudonym: Option<[u8; 32]>,
    /// The relays that host the new context (§5.12.3.1 `relay_urls`): the
    /// creator's relays. Stored on `PerContextState::relay_urls` (PUSH-025).
    pub relay_urls: Vec<String>,
}

/// Payload for [`LifecycleCommand::JoinContext`]. Boxed inside the
/// variant for the same reason as [`CreateContextPayload`].
pub struct JoinContextPayload {
    /// Context identifier string (matches the legacy API).
    pub context_id: String,
    /// MLS key package identifying the joining member. Carries the
    /// member DID + TLS-serialized key-package bytes.
    pub key_package: scp_protocol::context::membership::KeyPackage,
    /// Optional spending UCAN for the join (§19.5).
    pub spending_ucan: Option<scp_protocol::crypto::ucan::UcanToken>,
    /// Optional §9.10.4 pseudonym routing ID for the joining
    /// member.
    pub local_pseudonym: Option<[u8; 32]>,
}

/// Payload for [`LifecycleCommand::LeaveContext`]. Boxed inside the
/// variant for the same reason as [`CreateContextPayload`].
pub struct LeaveContextPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Caller DID (the initiator of the leave operation).
    pub caller_did: scp_did::DID,
    /// Target DID (the member to remove; may equal `caller_did`).
    pub member_did: scp_did::DID,
}

/// Payload for [`LifecycleCommand::CloseContext`]. Boxed inside the
/// variant for the same reason as [`CreateContextPayload`].
pub struct CloseContextPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Initiator DID. Requires the `ContextClose` capability under
    /// `SingleAdmin` governance.
    pub initiator_did: scp_did::DID,
}

/// Payload for [`LifecycleCommand::RestoreContext`]. Boxed inside the
/// variant for the same reason as [`CreateContextPayload`].
///
/// It carries no params: the restore reads them from the persisted snapshot,
/// the one authoritative copy, so no caller can restore a context under
/// params other than its own.
pub struct RestoreContextPayload {
    /// Context identifier string.
    pub context_id: String,
}

/// See [`ContextCommand::Lifecycle`]. Real variants land in commit 9 of
/// the ADR-049 commit ladder (see `handlers/lifecycle.rs`). Variants
/// mirror the legacy
/// [`Supervisor`](crate::context::supervisor::Supervisor) lifecycle
/// surface one-to-one: the handler shim delegates to the legacy method
/// under the hood while the command shape fixes the post-refactor
/// dispatch envelope. ADR-049 §15 deletes the shim; the handler bodies
/// keep their current shape (input types + reply channels) but route
/// state mutations to the actor's owned
/// [`PerContextState`](crate::context::actor::state::PerContextState).
///
/// **Create / join.** `CreateContext` / `JoinContext` route directly through
/// [`Supervisor::create_context`](crate::context::supervisor::Supervisor::create_context)
/// / [`Supervisor::join_context`](crate::context::supervisor::Supervisor::join_context).
/// Neither is a saga entry point: standing-pair creation is single-context
/// async creation (not a 2-phase saga; spec §5.15.8), and cross-identity
/// context migration was withdrawn (ADR-049 §4). The sole cross-context saga
/// is outlet invocation (§6.2.4), driven from the supervisor, not this enum.
pub enum LifecycleCommand {
    /// Creates a new MLS-backed (or broadcast-mode) context. Mirrors
    /// [`Supervisor::create_context`](crate::context::supervisor::Supervisor::create_context).
    ///
    /// Standing-pair creation also routes through `create_context` — it is
    /// single-context async creation (not a saga-prepare flow; spec §5.15.8),
    /// so the handler goes straight through the method.
    ///
    /// Boxed payload — [`ContextParams`](scp_protocol::context::params::ContextParams)
    /// is ~1KB, which would blow up every sibling variant under
    /// `clippy::large_enum_variant`. The handler unboxes on receipt.
    CreateContext {
        /// Boxed owned payload.
        payload: Box<CreateContextPayload>,
        /// Oneshot reply channel. See [`CreateContextReply`].
        reply: CreateContextReply,
    },

    /// Joins an existing context. Mirrors
    /// [`Supervisor::join_context`](crate::context::supervisor::Supervisor::join_context).
    ///
    /// The caller is the MLS `KeyPackage` owner (`key_package.owner_did`).
    /// `spending_ucan` is the optional UCAN for the economy layer's
    /// AND-composition check (spec §19.5); parsed by the FFI bridges
    /// before dispatch.
    ///
    /// Boxed for the same reason as [`Self::CreateContext`].
    JoinContext {
        /// Boxed owned payload.
        payload: Box<JoinContextPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Removes a member from an active context. Mirrors
    /// [`Supervisor::leave_context`](crate::context::supervisor::Supervisor::leave_context).
    ///
    /// Self-removal (`caller_did == member_did`) is always permitted;
    /// removing another member requires the `MemberRemove` capability
    /// on the caller.
    LeaveContext {
        /// Boxed owned payload.
        payload: Box<LeaveContextPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Initiates cooperative context closure. Mirrors
    /// `lifecycle_helpers::close_context`
    /// (not `close_context_with_key` — the latter is an internal
    /// optimization for checkpoint generation; commit 9 exposes the
    /// public surface through the command enum).
    ///
    /// Only valid on `SingleAdmin` governance contexts; multi-admin
    /// contexts must route through the governance path
    /// (`GovernanceAction::CloseContext`).
    CloseContext {
        /// Boxed owned payload.
        payload: Box<CloseContextPayload>,
        /// Oneshot reply channel. See [`CloseContextReply`].
        reply: CloseContextReply,
    },

    /// Exports a snapshot of the context for cross-instance transfer.
    /// The actor captures the snapshot and event-log blocks via
    /// `lifecycle_helpers::export_context_blocks` and signs the canonical
    /// snapshot digest through `signer` in the same turn (ADR-049
    /// Decision 7a).
    ExportContext {
        /// Context identifier string.
        context_id: String,
        /// Exporter DID — signs the export header.
        exporter_did: scp_did::DID,
        /// The exporter's signer; its key must be the snapshot creator's.
        signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel. See [`ExportContextReply`].
        reply: ExportContextReply,
    },

    /// Imports a previously exported context. Mirrors
    /// [`Supervisor::import_context`](crate::context::supervisor::Supervisor::import_context).
    ///
    /// The per-instance authorization-state wipe policy (C3) is enforced
    /// by the legacy method; the command carries the raw export and
    /// expects the handler to pass it through verbatim.
    ImportContext {
        /// Fully-parsed context export — envelope has already been
        /// deserialized by the FFI bridge.
        export: Box<crate::context::export_import::ContextExport>,
        /// Ed25519 verification-method key for the snapshot's `creator_did`
        /// (§23.16.8 step 1, ADR-050). Resolved by the FFI bridge from the
        /// snapshot `creator_did` — NEVER the unauthenticated envelope
        /// `exporter_did`. The import path verifies the snapshot signature
        /// against this key before restoring any state (verify-before-init).
        verifying_key: Box<ed25519_dalek::VerifyingKey>,
        /// The importing member's derived per-context pseudonym routing ID
        /// (§9.10.4). Import is encrypted-only, so a real pseudonym is required
        /// for a usable import.
        ///
        /// Hard-failing on a missing pseudonym is the FFI boundary's
        /// responsibility: every native bridge derives this via
        /// `KeyCustody::derive_pseudonym` and returns an error rather than
        /// passing `None`. The runtime itself does NOT hard-fail on `None` — it
        /// maps `None` to the reserved zero sentinel (`[0u8; 32]`) through
        /// `build_routing`, a degraded-but-safe state (the sentinel is a
        /// reserved routing value the member cannot announce until a real
        /// pseudonym is set, and the send path never unions the shared routing
        /// ID into fan-out). A `None` therefore only arises from a non-FFI
        /// caller (e.g. a test fixture) and yields a routable-but-not-yet-
        /// announced member, not a silent shared-RID fallback.
        local_pseudonym: Option<[u8; 32]>,
        /// Oneshot reply channel. See [`ImportContextReply`].
        reply: ImportContextReply,
    },

    /// Restore a single previously-persisted context from storage.
    /// Mirrors
    /// [`Supervisor::restore_context`](crate::context::supervisor::Supervisor::restore_context).
    ///
    /// The legacy method loads a snapshot from the configured
    /// [`ContextPersistence`](crate::context::persistence::ContextPersistence)
    /// provider, validates / sanitizes consequence rules + cooldown
    /// state, restores the MLS crypto state, and reconstructs the
    /// per-context governance / membership / broadcast structures.
    /// Boxed payload — see [`RestoreContextPayload`].
    RestoreContext {
        /// Boxed owned payload.
        payload: Box<RestoreContextPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Generate and store a per-member access key for explicit
    /// lifecycle management (§9.17.2 step 1). Mirrors
    /// `crate::context::shared::queries::generate_context_access_key`.
    ///
    /// Requires `ContextClose` capability on the caller. Overwrites any
    /// existing key for the same `(context_id, member_did)` pair.
    GenerateContextAccessKey {
        /// Context identifier string.
        context_id: String,
        /// Member DID receiving the key.
        member_did: String,
        /// Caller DID — must hold `ContextClose` capability.
        caller_did: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Revoke (remove) a member's access key from the context's
    /// access key store (§9.17.2 step 3, ADR-038). Mirrors
    /// `crate::context::shared::queries::revoke_context_access_key`.
    ///
    /// Requires `ContextClose` capability on the caller.
    RevokeContextAccessKey {
        /// Context identifier string.
        context_id: String,
        /// Member DID losing the key.
        member_did: String,
        /// Caller DID — must hold `ContextClose` capability.
        caller_did: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Restore a member's access key by generating a fresh key at
    /// epoch 0 (§9.17.2 step 5, ADR-038 forward-only restoration).
    /// Mirrors
    /// `restore_context_access_key`.
    ///
    /// Requires `ContextClose` capability on the caller. Historical
    /// content from the revocation period remains permanently
    /// inaccessible (the old key was destroyed and is never
    /// re-distributed).
    RestoreContextAccessKey {
        /// Context identifier string.
        context_id: String,
        /// Member DID receiving the restored key.
        member_did: String,
        /// Caller DID — must hold `ContextClose` capability.
        caller_did: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Sweep: flush of THIS actor's snapshot to the configured persistence
    /// provider. The reply carries the write's error when it did not land
    /// (ADR-049 Decision 9).
    ///
    /// Dispatched per-actor by the supervisor's iterating sweep entry
    /// point
    /// `crate::context::shared::lifecycle::flush_all_contexts`
    /// (and its sync wrapper). The supervisor iterates
    /// `supervisor.actors` and sends one of these commands per actor;
    /// each actor flushes its own state with no cross-actor lock.
    ///
    /// Mirrors the per-context body of the legacy
    /// `flush_all_contexts_legacy` (which iterated the supervisor's
    /// `contexts` DashMap and took a per-context lock with the
    /// since-deleted `FLUSH_LOCK_BUDGET`).
    /// The actor path needs no separate lock budget — the actor's own
    /// dispatch loop serializes by construction, so the command sits in
    /// the mailbox until the actor is idle. The handler builds a snapshot
    /// from `&state` (and any broadcast context) and calls the
    /// persistence provider directly.
    ///
    /// Reply replies `Ok(())` regardless of per-context persist outcome;
    /// persist failures log via `tracing::warn!` inside the handler and
    /// increment `scp_runtime_types::metrics::record_persistence_failure()` so the
    /// legacy `_legacy` body's observable side effects are preserved.
    FlushSnapshot {
        /// Oneshot reply channel. Always replies `Ok(())` — best-effort
        /// flush contract.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Sweep: shut down THIS actor's per-context resources (best-effort
    /// local cleanup only).
    ///
    /// Dispatched per-actor by the supervisor's iterating sweep entry
    /// points
    /// `lifecycle_helpers::shutdown_all_contexts`
    /// (and its sync wrapper). The supervisor iterates
    /// `supervisor.actors` and sends one of these commands per actor.
    ///
    /// Mirrors the per-context body of the legacy
    /// `shutdown_all_contexts_legacy`. Destroys per-context sender keys,
    /// MLS groups, and event logs in that order (release secrets before
    /// tearing down structure; `SenderKey`s and the MLS Ed25519 signer
    /// zeroize on drop, and the MLS provider-storage values zeroize on
    /// drop). Does NOT send leave messages or notify remote peers — used
    /// by `scp_ffi_common::BridgeInstance::shutdown` for process exit /
    /// test teardown.
    ///
    /// The handler operates on the actor's owned `&mut state` so the
    /// secrets are zeroed in place. Supervisor-level state (standing
    /// contexts, local DIDs, wrapping keys, task set) is cleared by the
    /// supervisor's iterating entry point AFTER the per-actor commands
    /// complete — that supervisor-scope cleanup is shared across
    /// contexts and lives outside any single actor's responsibility.
    ///
    /// Reply replies `Ok(())` regardless of per-resource destroy
    /// outcome; failures log via `tracing::debug!` (the resource may
    /// already be gone) inside the handler.
    ShutdownSelf {
        /// Oneshot reply channel. Always replies `Ok(())` — best-effort
        /// shutdown contract.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Sweep: report THIS actor's receive-buffer occupancy.
    ///
    /// Dispatched per-actor by the supervisor's gauge sweep
    /// `update_context_gauges`.
    /// The supervisor iterates `actor_ids`
    /// and sends one of these commands per actor, summing the replies to
    /// produce the `buffer_occupancy` gauge.
    ///
    /// Replaces the legacy gauge path that iterated the `contexts`
    /// DashMap and `try_lock`ed each `Arc<per-context-state Mutex>` to read
    /// `receive_buffer.len()` (ADR-049 Phase 2A finalization — DashMap
    /// removal). The actor owns its state, so the handler reads
    /// `state.receive_buffer.len()` directly with no cross-actor lock.
    ///
    /// Read-only: the handler returns an
    /// [`Outcome`](crate::context::actor::Outcome) with `mutated =
    /// false`.
    ReportBufferLen {
        /// Oneshot reply channel carrying this actor's receive-buffer
        /// length.
        reply: oneshot::Sender<usize>,
    },

    /// Clear the context's `EpochState.needs_reconnect` flag (spec
    /// §23.11). Mutating. Called by the reconnection driver at the
    /// FFI/SDK layer after a context completes the six-phase protocol
    /// successfully, so a subsequent restore does not re-drive the
    /// already-synced context. Always replies `Ok(())`.
    ClearNeedsReconnect {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Issue an MLS Update proposal + self-Commit for post-compromise
    /// security (§9.12 step 2). Mutating — ratchets the group to a new
    /// epoch with fresh key material via
    /// `PerContextState::advance_epoch`
    /// (which calls `ratchet::propose_update_with_wrapping_key`,
    /// preserving the `scp_wrapping_key` leaf extension per §9.16.1).
    ///
    /// The actor publishes the Update Commit through its Commit broadcast
    /// and retry queue (spec 23 §23.3 Phase 5). The reply is `Ok(())` once
    /// the Commit reached the transport, and an error when the Update
    /// failed or its publish failed and the Commit sits queued for retry.
    /// Used by the reconnection driver's Phase 5 (`mls_update`).
    IssueMlsUpdate {
        /// Context identifier.
        context_id: String,
        /// Oneshot reply channel: `Ok(())` when the Update Commit was
        /// published, otherwise the failure.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// Reply-channel type alias for
/// [`GovernanceCommand::ProposeGovernanceAction`]. The reply carries the
/// created proposal, the emitted engine events, and the optional
/// auto-execution result (present for `SingleAdmin` governance).
/// Factored out to satisfy `clippy::type_complexity`.
pub type ProposeGovernanceActionReply = oneshot::Sender<
    Result<
        (
            scp_protocol::context::governance::GovernanceProposal,
            Vec<scp_protocol::context::governance::GovernanceEvent>,
            Option<crate::context::state::GovernanceActionResult>,
        ),
        ContextError,
    >,
>;

/// Reply-channel type alias for
/// [`GovernanceCommand::ProposeGovernanceActionChecked`]. The reply
/// carries a full [`ProposalOutcome`](crate::context::state::ProposalOutcome) — proposal, status, optional
/// execution result. Factored out for the same reason as
/// [`ProposeGovernanceActionReply`].
pub type ProposeGovernanceActionCheckedReply =
    oneshot::Sender<Result<crate::context::state::ProposalOutcome, ContextError>>;

/// Reply-channel type alias for [`GovernanceCommand::VoteOnProposal`].
/// Mirrors the legacy method: `(ProposalStatus, Vec<GovernanceEvent>)`.
pub type VoteOnProposalReply = oneshot::Sender<
    Result<
        (
            scp_protocol::context::governance::ProposalStatus,
            Vec<scp_protocol::context::governance::GovernanceEvent>,
        ),
        ContextError,
    >,
>;

/// Payload for [`GovernanceCommand::ProposeGovernanceAction`] and
/// [`GovernanceCommand::ProposeGovernanceActionChecked`]. Boxed inside
/// each variant so the enum's variant sizes stay uniform under
/// `clippy::large_enum_variant` (GovernanceAction may embed large
/// sub-structs like outlet interfaces or ceiling modifications).
pub struct ProposeGovernanceActionPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Proposer DID.
    pub proposer_did: scp_did::DID,
    /// The proposed action and, for a `CreateChildContext`, the
    /// `child_params` its `match_hash` hashes (`05-contexts.md` §5.9.1
    /// item 7).
    pub input: scp_protocol::context::governance::ProposalInput,
    /// The proposer's signer (ADR-049 Decision 7a). The handler signs the
    /// proposer's approval digest through it once the prechecks pass; the
    /// command carries no key material.
    pub signer: crate::context::actor::signer::CommandSigner,
    /// The invitee's TLS-serialized MLS `KeyPackage` for an `AddMember`
    /// auto-execute. Carried here — on the in-process actor command envelope,
    /// NOT on the signed/logged
    /// [`GovernanceAction`](scp_protocol::context::governance::GovernanceAction)
    /// wire type — by [`Supervisor::invite_member`](crate::context::supervisor::Supervisor::invite_member),
    /// which threads it to `execute_add_member` so the governance add performs a
    /// REAL MLS add (§5.12.3). `None` for every other proposal (the generic FFI
    /// governance path). The `KeyPackage` is the invitee's PUBLIC credential (no
    /// private key material).
    pub key_package: Option<Vec<u8>>,
}

/// Payload for [`GovernanceCommand::VoteOnProposal`],
/// [`GovernanceCommand::ApproveGovernanceProposal`], and
/// [`GovernanceCommand::RejectGovernanceProposal`]. Boxed so the outer
/// enum's variant sizes stay uniform — the proposal-ID, DID, context-id and
/// signer fields combine to ~150 bytes; boxing keeps the variant payload size
/// constant.
pub struct VoteOnProposalPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Target proposal ID (32 bytes).
    pub proposal_id: scp_protocol::context::governance::ProposalId,
    /// Voter DID.
    pub voter_did: scp_did::DID,
    /// The voter's signer (ADR-049 Decision 7a). The handler signs the vote
    /// digest through it only when the precheck asks for a signature.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// Payload for [`GovernanceCommand::ExecuteGovernanceAction`].
///
/// Carries only the *identifier* of an already-tracked proposal — never a
/// caller-supplied proposal, action, status, or executor DID (the executor is
/// resolved from the tracked proposal's `proposer_did`). The handler resolves
/// the authoritative proposal from the context
/// actor's own governance engine via `engine.get_proposal(proposal_id)` and
/// rejects anything that is not present and `Approved`. This closes the
/// direct-execute quorum-bypass: a caller cannot fabricate an `Approved`
/// proposal or substitute an action, because the runtime trusts only what its
/// own quorum-validated engine retained.
pub struct ExecuteGovernanceActionPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Identifier of the proposal to execute. Looked up in the context
    /// actor's governance engine; must be tracked and `Approved`. The executor
    /// attribution for the `GovernanceActionExecuted` leaf is resolved from the
    /// tracked proposal's `proposer_did` (the direct-execute committing member),
    /// never from a caller-supplied DID — ADR-031 §8 / spec §7.3.1.
    pub proposal_id: scp_protocol::context::governance::ProposalId,
}

/// See [`ContextCommand::Governance`]. Real variants land in a later slice of
/// the ADR-049 actor migration (ADR-049 §15; see `handlers/governance.rs`).
/// Variants mirror the public surface of
/// `crate::context::governance_helpers` one-to-one: propose, vote,
/// approve/reject/withdraw, execute, read proposals, apply pending
/// ceiling / economic-policy changes, tombstone migrations, acknowledge
/// commit faults. ADR-031 defines 28 governance actions; those are the
/// payload discriminants of the single
/// [`GovernanceAction`](scp_protocol::context::governance::GovernanceAction)
/// enum carried by the propose variants — the command surface here
/// mirrors the manager methods that accept them, not the actions
/// themselves.
pub enum GovernanceCommand {
    /// Submits a governance proposal — unchecked variant. Mirrors
    /// `Supervisor::propose_governance_action` (a `testing`-gated convenience
    /// wrapper over the checked path).
    /// Accepts the proposer DID + action + signing key without a
    /// capability pre-check (the governance engine enforces eligibility
    /// internally). For `SingleAdmin` contexts the proposal is auto-
    /// approved and executed; for multi-admin models it enters
    /// `Pending`.
    ProposeGovernanceAction {
        /// Boxed owned payload.
        payload: Box<ProposeGovernanceActionPayload>,
        /// Oneshot reply channel. See
        /// [`ProposeGovernanceActionReply`].
        reply: ProposeGovernanceActionReply,
    },

    /// Submits a governance proposal — checked variant. Mirrors
    /// [`Supervisor::propose_governance_action_checked`](crate::context::supervisor::Supervisor::propose_governance_action_checked).
    /// Validates the proposer's `GovernancePropose` capability inside
    /// the same lock as the proposal submission (no TOCTOU).
    ProposeGovernanceActionChecked {
        /// Boxed owned payload (same shape as the unchecked variant).
        payload: Box<ProposeGovernanceActionPayload>,
        /// Oneshot reply channel. See
        /// [`ProposeGovernanceActionCheckedReply`].
        reply: ProposeGovernanceActionCheckedReply,
    },

    /// Casts a vote on a pending proposal. Mirrors
    /// `Supervisor::vote_on_proposal` (a `testing`-gated helper).
    /// `approve == true` is an approval vote; `false` is rejection.
    VoteOnProposal {
        /// Boxed owned payload.
        payload: Box<VoteOnProposalPayload>,
        /// `true` for an approval vote, `false` for rejection. Kept
        /// outside the boxed payload for legibility at the dispatch
        /// site.
        approve: bool,
        /// Oneshot reply channel. See [`VoteOnProposalReply`].
        reply: VoteOnProposalReply,
    },

    /// Casts an approval vote with explicit capability pre-check.
    /// Mirrors `governance_helpers::approve_governance_proposal`.
    /// The reply carries only the resulting status (the legacy method
    /// discards the event list by convention — see its implementation).
    ApproveGovernanceProposal {
        /// Boxed owned payload.
        payload: Box<VoteOnProposalPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<scp_protocol::context::governance::ProposalStatus, ContextError>,
        >,
    },

    /// Casts a rejection vote with explicit capability pre-check.
    /// Mirrors `governance_helpers::reject_governance_proposal`.
    RejectGovernanceProposal {
        /// Boxed owned payload.
        payload: Box<VoteOnProposalPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<scp_protocol::context::governance::ProposalStatus, ContextError>,
        >,
    },

    /// Runs the spec 07 §7.2.1 pipeline on a token a bridge gate presents,
    /// against the context's one UCAN nonce tracker, and persists the nonce
    /// record fail-closed. See [`super::ucan_gate`].
    PresentUcan {
        /// Boxed owned payload.
        payload: Box<super::ucan_gate::UcanPresentation>,
        /// Oneshot reply channel.
        reply: super::ucan_gate::PresentUcanReply,
    },

    /// Evaluates a token read-only (spec 07 §7.2.4) against the context's
    /// UCAN nonce tracker; records nothing. See [`super::ucan_gate`].
    EvaluateUcan {
        /// Boxed owned payload.
        payload: Box<super::ucan_gate::UcanEvaluation>,
        /// Oneshot reply channel.
        reply: super::ucan_gate::EvaluateUcanReply,
    },

    /// Withdraws a previously cast vote. Mirrors
    /// [`Supervisor::withdraw_governance_vote`](crate::context::supervisor::Supervisor::withdraw_governance_vote).
    /// No signing key — withdrawal is the voter's privileged operation
    /// on their own vote per the governance engine's trait contract.
    WithdrawGovernanceVote {
        /// Context identifier string.
        context_id: String,
        /// Target proposal ID (32 bytes).
        proposal_id: scp_protocol::context::governance::ProposalId,
        /// Voter DID.
        voter_did: scp_did::DID,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<scp_protocol::context::governance::ProposalStatus, ContextError>,
        >,
    },

    /// Executes an already-approved governance proposal. Mirrors
    /// `governance_helpers::execute_governance_action`.
    /// Caller MUST pass a proposal whose status is
    /// [`ProposalStatus::Approved`](scp_protocol::context::governance::ProposalStatus);
    /// the legacy method enforces the gate.
    ExecuteGovernanceAction {
        /// Boxed owned payload (GovernanceProposal is ~several hundred
        /// bytes depending on the inner action).
        payload: Box<ExecuteGovernanceActionPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<crate::context::state::GovernanceActionResult, ContextError>>,
    },

    /// Reads a single proposal by ID. Mirrors
    /// [`Supervisor::get_proposal`](crate::context::supervisor::Supervisor::get_proposal).
    GetProposal {
        /// Context identifier string.
        context_id: String,
        /// Target proposal ID.
        proposal_id: scp_protocol::context::governance::ProposalId,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<scp_protocol::context::governance::GovernanceProposal, ContextError>,
        >,
    },

    /// Lists all proposals for a context. Mirrors
    /// [`Supervisor::list_proposals`](crate::context::supervisor::Supervisor::list_proposals).
    ListProposals {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<Vec<scp_protocol::context::governance::GovernanceProposal>, ContextError>,
        >,
    },

    /// Tombstones a migrated context after the grace period expires.
    /// Mirrors
    /// `governance_helpers::tombstone_migrated_context`.
    TombstoneMigratedContext {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Returns the migration state for a context if one exists. Mirrors
    /// `governance_helpers::migration_state`.
    ///
    /// This is read-only; the handler returns
    /// [`Outcome::ok`](crate::context::actor::Outcome::ok) and reports
    /// `mutated: false`.
    MigrationState {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown
        /// or not migrating (matches the legacy contract).
        reply: oneshot::Sender<Result<Option<crate::context::state::MigrationState>, ContextError>>,
    },

    /// Acknowledges and clears a commit-fault marker for a context
    /// (PR #1606 C6). Mirrors
    /// `governance_helpers::acknowledge_commit_fault`.
    AcknowledgeCommitFault {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. Carries the cleared fault marker.
        reply: oneshot::Sender<Result<crate::context::state::CommitFaultMarker, ContextError>>,
    },
    // NOTE (ADR-049 Decision-1 / finding A3): the former `EvaluateTimeouts`
    // and `StartTimeoutTask` variants were retired. The governance-timeout
    // sweep is now ACTOR-OWNED — `ContextActor`'s `governance_timeout`
    // interval arm calls `handlers::governance::evaluate_governance_timeouts`
    // directly, with no supervisor-driven `task_set` spawn or mailbox hop.
}

/// Reply-channel type alias for [`BroadcastCommand::SubscribeBroadcast`].
/// Factored out to satisfy `clippy::type_complexity`.
pub type SubscribeBroadcastReply =
    oneshot::Sender<Result<scp_protocol::context::broadcast::SubscriptionResult, ContextError>>;

/// Reply-channel type alias for
/// [`BroadcastCommand::UnsubscribeBroadcast`]. Factored out to satisfy
/// `clippy::type_complexity`.
pub type UnsubscribeBroadcastReply =
    oneshot::Sender<Result<scp_protocol::context::broadcast::UnsubscribeResult, ContextError>>;

/// Reply-channel type alias for [`BroadcastCommand::PublishBroadcast`] and
/// [`BroadcastCommand::PublishBroadcastContent`]. Factored out to satisfy
/// `clippy::type_complexity`.
pub type PublishBroadcastReply =
    oneshot::Sender<Result<scp_protocol::crypto::sender_keys::BroadcastEnvelope, ContextError>>;

/// Reply-channel type alias for
/// [`BroadcastCommand::BlockBroadcastSubscriber`]. Factored out to satisfy
/// `clippy::type_complexity`.
pub type BlockBroadcastSubscriberReply =
    oneshot::Sender<Result<scp_protocol::context::broadcast::BlockResult, ContextError>>;

/// Reply-channel type alias for
/// [`BroadcastCommand::HandleBroadcastKeyRequest`]. Factored out to
/// satisfy `clippy::type_complexity`.
pub type HandleBroadcastKeyRequestReply =
    oneshot::Sender<Result<scp_protocol::context::broadcast::KeyRequestDecision, ContextError>>;

/// Reply-channel type alias for
/// [`BroadcastCommand::BroadcastAdmission`]. Factored out to satisfy
/// `clippy::type_complexity`.
pub type BroadcastAdmissionReply = oneshot::Sender<
    Result<Option<scp_protocol::context::broadcast::BroadcastAdmission>, ContextError>,
>;

/// Payload for [`BroadcastCommand::SubscribeBroadcast`]. Boxed inside the
/// variant so the enum's variant sizes stay uniform despite carrying an
/// optional [`UcanToken`](scp_protocol::crypto::ucan::UcanToken) plus
/// context / DID strings.
pub struct SubscribeBroadcastPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Subscriber DID.
    pub subscriber_did: scp_did::DID,
    /// Optional UCAN token — required for gated broadcast contexts.
    pub ucan: Option<scp_protocol::crypto::ucan::UcanToken>,
    /// Timestamp (seconds) at the point of subscription. The caller
    /// supplies this to keep the handler deterministic w.r.t. clock
    /// source (economy / nonce tracking reuse the timestamp).
    pub timestamp: u64,
}

/// Payload for [`BroadcastCommand::UnsubscribeBroadcast`]. Boxed for
/// variant-size uniformity.
pub struct UnsubscribeBroadcastPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Subscriber DID.
    pub subscriber_did: scp_did::DID,
    /// Rotate per-author keys on unsubscribe so the departed subscriber
    /// cannot decrypt future broadcasts (forward secrecy). `false` is
    /// valid when the subscriber left voluntarily and re-subscribes
    /// immediately (key churn avoidance).
    pub rotate_keys: bool,
}

/// Payload for [`BroadcastCommand::PublishBroadcast`]. Boxed for
/// variant-size uniformity — payload `Vec<u8>` may be large.
///
/// The payload carries the author's `CommandSigner` (ADR-049 Decision 7a).
/// The handler reserves the author's broadcast sequence, signs the 32-byte
/// broadcast signing payload through `CommandSigner::sign_bounded_ed25519`, and seals in one actor
/// turn. A failed sign rolls the reservation back in the same turn.
pub struct PublishBroadcastPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Author DID (registered in the broadcast context).
    pub author_did: scp_did::DID,
    /// Plaintext payload bytes.
    pub payload: Vec<u8>,
    /// The author's signer, an Ed25519 signer over the author's custody key.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// Payload for [`BroadcastCommand::PublishBroadcastContent`]. Signs and
/// seals in one actor turn, as [`PublishBroadcastPayload`] does.
pub struct PublishBroadcastContentPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Author DID.
    pub author_did: scp_did::DID,
    /// Structured broadcast content.
    pub content: scp_protocol::context::BroadcastContent,
    /// The author's signer, an Ed25519 signer over the author's custody key.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// Payload for
/// [`BroadcastCommand::BlockBroadcastSubscriber`] and
/// [`BroadcastCommand::UnblockBroadcastSubscriber`]. Boxed for
/// variant-size uniformity.
pub struct BroadcastBlockPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Author DID executing the block/unblock.
    pub author_did: scp_did::DID,
    /// Subscriber DID being blocked/unblocked.
    pub subscriber_did: scp_did::DID,
}

/// See [`ContextCommand::Broadcast`]. Real variants cover every public
/// method on `crate::context::broadcast_helpers`.
///
/// # Publish signing
///
/// `PublishBroadcast` / `PublishBroadcastContent` carry the author's
/// `CommandSigner` (ADR-049 Decision 7a) and ride the per-context actor
/// mailbox like every other variant. The handler reserves the sequence,
/// signs through `CommandSigner::sign_bounded_ed25519`, and seals in one actor turn, rolling the
/// reservation back when the sign or the seal fails.
pub enum BroadcastCommand {
    /// Subscribe a DID to a broadcast context. Mirrors
    /// `broadcast_helpers::subscribe_broadcast`.
    ///
    /// The validation-context-generic form of that helper carries a
    /// `ValidationContext<'_, D, R, P, S>` parameter. The
    /// `handle_subscribe_broadcast` handler builds a REAL `ValidationContext`
    /// from actor-owned state (`KeyResolverDidResolver`,
    /// `ContextRevocationChecker`, an owned snapshot of the per-context proof
    /// store, the context ceiling, and creator DID) and passes `Some(&mut ctx)`,
    /// so a gated context runs the full UCAN validation pipeline on the
    /// presented `messages:read` token (spec §5.14.4, §07:70). The payload's
    /// `ucan` field carries that token — `None` is valid only for an OPEN
    /// context, which the pipeline never invokes.
    SubscribeBroadcast {
        /// Boxed owned payload.
        payload: Box<SubscribeBroadcastPayload>,
        /// Oneshot reply channel. See [`SubscribeBroadcastReply`].
        reply: SubscribeBroadcastReply,
    },

    /// Unsubscribe a DID from a broadcast context. Mirrors
    /// `broadcast_helpers::unsubscribe_broadcast`.
    UnsubscribeBroadcast {
        /// Boxed owned payload.
        payload: Box<UnsubscribeBroadcastPayload>,
        /// Oneshot reply channel. See [`UnsubscribeBroadcastReply`].
        reply: UnsubscribeBroadcastReply,
    },

    /// Publish raw bytes to a broadcast context. Reserves, signs through
    /// the payload's `CommandSigner`, and seals in one actor turn via
    /// `broadcast_helpers::publish_broadcast_in_turn`.
    PublishBroadcast {
        /// Boxed owned payload.
        payload: Box<PublishBroadcastPayload>,
        /// Oneshot reply channel. See [`PublishBroadcastReply`].
        reply: PublishBroadcastReply,
    },

    /// Publish structured [`BroadcastContent`](scp_protocol::context::broadcast_content::BroadcastContent)
    /// to a broadcast context. Serializes the content, then publishes it in
    /// one actor turn as [`Self::PublishBroadcast`] does.
    PublishBroadcastContent {
        /// Boxed owned payload.
        payload: Box<PublishBroadcastContentPayload>,
        /// Oneshot reply channel. See [`PublishBroadcastReply`].
        reply: PublishBroadcastReply,
    },

    /// Block a subscriber from receiving future broadcasts from a
    /// specific author. Mirrors
    /// `broadcast_helpers::block_broadcast_subscriber`.
    BlockBroadcastSubscriber {
        /// Boxed owned payload.
        payload: Box<BroadcastBlockPayload>,
        /// Oneshot reply channel. See [`BlockBroadcastSubscriberReply`].
        reply: BlockBroadcastSubscriberReply,
    },

    /// Unblock a previously blocked subscriber. Mirrors
    /// `broadcast_helpers::unblock_broadcast_subscriber`.
    UnblockBroadcastSubscriber {
        /// Boxed owned payload.
        payload: Box<BroadcastBlockPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Evaluate a subscriber's broadcast-key request. Mirrors
    /// `crate::context::shared::broadcast::handle_broadcast_key_request`.
    ///
    /// Read-mostly (no per-context mutation) — handler reports
    /// `mutated: false`.
    HandleBroadcastKeyRequest {
        /// Context identifier string.
        context_id: String,
        /// Author DID (locally controlled) whose key is being requested.
        author_did: scp_did::DID,
        /// Requester DID.
        requester_did: scp_did::DID,
        /// Requester's DHKEM(P-256) wrapping public key, a validated
        /// uncompressed point (§9.5). The broadcast key is HPKE-sealed to this
        /// key inside the protocol handler (§5.14.2); the raw key never leaves
        /// the protocol layer.
        wrapping_pubkey: scp_protocol::crypto::hpke::p256::P256Point,
        /// Oneshot reply channel. See
        /// [`HandleBroadcastKeyRequestReply`].
        reply: HandleBroadcastKeyRequestReply,
    },

    /// Return the subscriber count for a broadcast context. Mirrors
    /// `broadcast_helpers::broadcast_subscriber_count`.
    /// Read-only. `Ok(None)` iff the context is unknown or not broadcast.
    BroadcastSubscriberCount {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<Option<usize>, ContextError>>,
    },

    /// Membership predicate — `true` iff `did` is a subscriber. Mirrors
    /// `broadcast_helpers::is_broadcast_subscriber`.
    /// Read-only.
    IsBroadcastSubscriber {
        /// Context identifier string.
        context_id: String,
        /// Candidate subscriber DID.
        did: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },

    /// Return the broadcast context's admission policy. Mirrors
    /// `broadcast_helpers::broadcast_admission`.
    /// Read-only. `Ok(None)` iff the context is unknown or not broadcast.
    BroadcastAdmission {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. See [`BroadcastAdmissionReply`].
        reply: BroadcastAdmissionReply,
    },

    /// Register a DID as a broadcast author on an existing broadcast context,
    /// bypassing the normal governance round-trip.
    ///
    /// Single-node integration tests that need a multi-author broadcast context
    /// cannot drive genuine governance (the bridge key-resolver only sees one
    /// actor's custody). This command lets such tests populate the author
    /// registry mirroring the author-publish/add path, so multi-author counter
    /// and KEA-leaf tests can exercise their real fan-out instead of being
    /// limited to the creator-only case.
    ///
    /// Mirrors [`MessagingCommand::SeedPeerPseudonym`] — same rationale, same
    /// gating. Gated behind the `testing` feature — never compiled into
    /// production builds, never reachable from any FFI bridge.
    #[cfg(feature = "testing")]
    SeedBroadcastAuthor {
        /// Context identifier string.
        context_id: String,
        /// The DID to register as an additional broadcast author.
        author_did: scp_did::DID,
        /// Oneshot reply channel. Replies `Ok(())` once the author is
        /// registered, or `Err` if the context is unknown or not broadcast.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// Reply-channel type alias for
/// [`EconomyCommand::VerifyPaymentReceipts`]. Factored out to satisfy
/// `clippy::type_complexity` given the deep crate-path return type.
pub type VerifyPaymentReceiptsReply = oneshot::Sender<
    Vec<
        Result<
            scp_runtime_types::economy::receipt::ReceiptVerification,
            scp_runtime_types::economy::receipt::ReceiptVerificationError,
        >,
    >,
>;

/// See [`ContextCommand::Economy`]. Real variants land in a later slice of
/// the ADR-049 actor migration (ADR-049 §15; see `handlers/economy.rs`). The public
/// surface of `crate::context::economy_helpers` currently consists
/// of a single method, `verify_payment_receipts`;
/// all other economy methods (`authorize_paid_action`,
/// `complete_paid_action`, `void_paid_action`,
/// `rollback_economy_ticket_inline_view`)
/// are `pub(super)` helpers invoked by the messaging path. ADR-049 §15
/// rewires the sender-side pipeline to construct economy commands
/// internally rather than calling the helpers directly; ADR-049 §15
/// lands only the public surface.
pub enum EconomyCommand {
    /// Verifies a batch of payment receipts against the configured
    /// payment adapter. Mirrors
    /// `economy_helpers::verify_payment_receipts`.
    ///
    /// Read-only — the handler returns
    /// [`Outcome::ok`](crate::context::actor::Outcome::ok) and reports
    /// `mutated: false`. Verification results come back vector-indexed
    /// with the input receipts; each entry is either a
    /// [`ReceiptVerification`](scp_runtime_types::economy::receipt::ReceiptVerification)
    /// or a
    /// [`ReceiptVerificationError`](scp_runtime_types::economy::receipt::ReceiptVerificationError).
    VerifyPaymentReceipts {
        /// Receipts to verify. Boxed vector so the variant payload stays
        /// pointer-sized.
        receipts: Box<Vec<scp_runtime_types::economy::adapter::PaymentReceipt>>,
        /// Oneshot reply channel. See [`VerifyPaymentReceiptsReply`].
        reply: VerifyPaymentReceiptsReply,
    },
}

/// Payload for [`TrustRecoveryCommand::CreateGovernanceCheckpoint`].
/// Boxed so the variant payload stays pointer-sized — the two 32-byte
/// Merkle/state hashes plus the creator signature push the total over
/// the `large_enum_variant` threshold.
pub struct CreateGovernanceCheckpointPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Checkpoint sequence number (monotonic per context).
    pub checkpoint_seq: u64,
    /// Merkle root of the context event log at checkpoint time.
    pub merkle_root: [u8; 32],
    /// Total event count at checkpoint time.
    pub event_count: u64,
    /// Hash of the last event included in the checkpoint.
    pub last_event_hash: [u8; 32],
    /// Hash of the state snapshot accompanying the checkpoint.
    pub state_snapshot_hash: [u8; 32],
    /// Creator DID.
    pub creator_did: scp_did::DID,
    /// Creator's Ed25519 signature over the canonical checkpoint
    /// bytes (computed outside the handler — passed through verbatim).
    pub creator_signature: Vec<u8>,
}

/// Payload for [`TrustRecoveryCommand::RecoverySendNotification`].
/// Boxed so the outer variant payload stays pointer-sized. Owns the
/// payload bytes and the signer so the command can cross the
/// actor mailbox without lifetime juggling.
pub struct RecoverySendNotificationPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Sender DID.
    pub sender_did: String,
    /// Opaque recovery-notification payload bytes.
    pub payload: Vec<u8>,
    /// Recovery-step sequence number (0 = MLS epoch advance, 1 = UCAN
    /// revocation, 2 = key-package rotation, 3 = PSK rotation, 4 =
    /// contact notification — see spec §9.12).
    pub sequence: u64,
    /// The sender's signer; the notification envelope is signed through it
    /// in the handler's turn.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// Payload for [`TrustRecoveryCommand::RecoveryNotifyContact`]. Boxed
/// for the same reason as [`RecoverySendNotificationPayload`].
pub struct RecoveryNotifyContactPayload {
    /// Recovering DID (the party running the recovery protocol).
    pub recovering_did: String,
    /// Contact DID (the party to notify through a shared context).
    pub contact_did: String,
    /// Opaque recovery-notification payload bytes.
    pub payload: Vec<u8>,
    /// The recovering DID's signer; the notification is signed through it
    /// in the handler's turn.
    pub signer: crate::context::actor::signer::CommandSigner,
}

/// See [`ContextCommand::TrustRecovery`]. Real variants land in commit
/// 10 of the ADR-049 commit ladder (see `handlers/trust_recovery.rs`).
/// Variants mirror the public surface of
/// `crate::context::trust_recovery_helpers` one-to-one: attestation
/// verification, challenge issuance + verification, governance
/// checkpoints + cosignatures, compromise-recovery epoch advance, and
/// recovery notifications (spec §9.12).
pub enum TrustRecoveryCommand {
    /// Creates a governance-aware checkpoint for a context. Mirrors
    /// `crate::context::shared::trust_recovery::create_governance_checkpoint`.
    CreateGovernanceCheckpoint {
        /// Boxed owned payload.
        payload: Box<CreateGovernanceCheckpointPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<scp_protocol::context::governance::ContextCheckpoint, ContextError>,
        >,
    },

    /// Adds a cosignature to an existing checkpoint and re-evaluates
    /// attestation status. Mirrors
    /// `trust_recovery_helpers::add_checkpoint_cosignature`.
    ///
    /// The caller supplies a mutable checkpoint (by owned value) and
    /// the cosignature; the handler applies the cosignature on success
    /// and returns both the attestation status and the updated
    /// checkpoint via the reply.
    AddCheckpointCosignature {
        /// Context identifier string.
        context_id: String,
        /// Target checkpoint (boxed — carries the full cosignature
        /// vector plus the Merkle/state hashes).
        checkpoint: Box<scp_protocol::context::governance::ContextCheckpoint>,
        /// Cosignature to add (boxed — wraps an Ed25519 signature +
        /// signer DID).
        cosignature: Box<scp_protocol::context::governance::CosignedCheckpoint>,
        /// Oneshot reply channel. Carries the updated checkpoint and
        /// its new attestation status.
        reply: oneshot::Sender<
            Result<
                (
                    scp_protocol::context::governance::ContextCheckpoint,
                    scp_protocol::context::governance::CheckpointAttestationStatus,
                ),
                ContextError,
            >,
        >,
    },

    /// Advances the MLS epoch for a context as part of compromise
    /// recovery (spec §9.12 step 2). Mirrors
    /// `trust_recovery_helpers::recovery_advance_epoch`.
    RecoveryAdvanceEpoch {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. Carries the new epoch number.
        reply: oneshot::Sender<Result<u64, ContextError>>,
    },

    /// Sends a recovery notification directly through a named context
    /// (spec §9.12 step 5 — context already known). Mirrors
    /// `trust_recovery_helpers::recovery_send_notification`.
    RecoverySendNotification {
        /// Boxed owned payload (carries the signing key bytes).
        payload: Box<RecoverySendNotificationPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Sends a recovery notification to a contact DID by finding a
    /// shared context. Mirrors
    /// `trust_recovery_helpers::recovery_notify_contact`.
    RecoveryNotifyContact {
        /// Boxed owned payload (carries the signing key bytes).
        payload: Box<RecoveryNotifyContactPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// See [`ContextCommand::Standing`]. Real variants cover the public
/// methods on `crate::context::standing_helpers`.
pub enum StandingCommand {
    /// Get-or-create a standing bilateral context between two identities
    /// (spec §5.12.6 — contact graph). Mirrors the supervisor's
    /// `Supervisor::standing_context` get-or-create method.
    ///
    /// Idempotent at the underlying-method level — a concurrent call
    /// returning `Active` or `Creating` surfaces the same context ID
    /// without error.
    ///
    /// # Not a saga
    ///
    /// The method internally calls
    /// [`Supervisor::create_context`](crate::context::supervisor::Supervisor::create_context).
    /// Standing-pair creation is single-context async creation (create +
    /// add_member + Welcome + consent-on-receipt; spec §5.15.8) routed
    /// directly through that path — NOT a 2-phase-commit saga FSM.
    StandingContext {
        /// Local identity DID.
        local_did: scp_did::DID,
        /// Remote peer DID.
        peer_did: scp_did::DID,
        /// The relays that host the standing context when this call creates
        /// it (§5.12.3.1 `relay_urls`, PUSH-025): the local identity's relays.
        /// Unused when the context already exists.
        relay_urls: Vec<String>,
        /// Oneshot reply channel. `Ok(String)` carries the
        /// deterministic standing context ID; the underlying method
        /// returns the same ID whether the context already existed or
        /// was freshly created.
        reply: oneshot::Sender<Result<String, ContextError>>,
    },

    /// Returns the number of tracked standing contexts. Mirrors
    /// `standing_helpers::standing_context_count`.
    /// Read-only.
    StandingContextCount {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<usize, ContextError>>,
    },

    /// Returns `true` iff a standing context exists for the given peer.
    /// Mirrors
    /// `standing_helpers::has_standing_context`.
    /// Read-only.
    HasStandingContext {
        /// Candidate peer DID.
        peer_did: scp_did::DID,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },

    /// Registers an existing context as a standing context. Mirrors
    /// `standing_helpers::register_standing_context`.
    /// Called during SDK init to restore the contact-graph index from a
    /// persisted snapshot.
    RegisterStandingContext {
        /// Peer DID whose context to register.
        peer_did: scp_did::DID,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Reconnects transport for every standing context. Mirrors
    /// `standing_helpers::reconnect_all_standing`.
    /// Returns the number of contexts that were successfully
    /// reconnected.
    ReconnectAllStanding {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<usize, ContextError>>,
    },
}

/// Payload for [`TtlCloseCommand::ExecuteTtlClose`] and
/// [`TtlCloseCommand::FinalizeClose`]. Each handler acts on the actor's own
/// handle, so the payload carries no params.
pub struct TtlContextPayload {
    /// Context identifier string.
    pub context_id: String,
}

/// Payload for [`TtlCloseCommand::StartTtlTimer`]: the context's params and
/// an optional absolute deadline. Boxed inside the variant so the enum's
/// variant sizes stay uniform under `clippy::large_enum_variant`.
pub struct TtlTimerPayload {
    /// Context identifier string.
    pub context_id: String,
    /// Context params — for `StartTtlTimer` the TTL duration (`params.ttl`)
    /// supplies the convergent `creation + ttl` expiry deadline the handler
    /// falls back to when no explicit `deadline_override` is given.
    pub params: scp_protocol::context::params::ContextParams,
    /// Absolute convergent expiry deadline to record for `StartTtlTimer`, as a
    /// `ConvergentDeadline`
    /// — the transient arming-seam newtype, carried in-process across this
    /// (never-serialized) mailbox command, NEVER persisted (B2). `Some(d)`
    /// installs `d` verbatim — the restore/import paths pass the deadline derived
    /// from the SINGLE authoritative source (the event log) via
    /// `convergent_ttl_deadline`, so a prior extension survives and a
    /// `None`-remaining Active snapshot still re-arms (D1/D2). `None` (the
    /// initial-create / spawn-from-Welcome path) defers to the handler's
    /// create-base derivation. Every member computes the identical absolute
    /// deadline, so the `ContextExpired`/`ContextClosed` leaf timestamp is
    /// convergent-by-construction (§7.3.1, §9.9.3).
    pub deadline_override: Option<crate::context::supervisor::handle::ConvergentDeadline>,
}

/// See [`ContextCommand::TtlClose`]. Real variants land in commit 9 of
/// the ADR-049 commit ladder (see `handlers/ttl_close.rs`). Variants
/// mirror the legacy
/// [`Supervisor`](crate::context::supervisor::Supervisor) TTL
/// surface one-to-one. The handler shim delegates to the legacy method
/// under the hood.
///
/// **TTL timer specifics (ADR-049 finding A3).** The TTL timer is an
/// ACTOR-OWNED `select!` arm in
/// [`ContextActor::run`](crate::context::actor::ContextActor): the arming
/// variant here (`StartTtlTimer`) and an executed `ExtendTtl` governance action
/// record the convergent `state.ttl.timer.deadline_unix_secs`, and the actor's
/// `reconcile_timers` derives a one-shot `sleep` from it and runs the expiry
/// pipeline on wake — no supervisor-spawned timer task.
pub enum TtlCloseCommand {
    // NOTE (ADR-049 Decision-1 / finding A3): the former `FireTimer`
    // variant was retired. TTL expiry is now driven by an ACTOR-OWNED
    // one-shot timer arm — `ContextActor::reconcile_timers` arms a `sleep`
    // against `state.ttl.timer.deadline_unix_secs` and `on_ttl_tick` runs
    // `ttl_close_helpers::handle_ttl_expiry` directly, with no
    // supervisor-driven `task_set` spawn or mailbox tick. The arming
    // variant below (`StartTtlTimer`) still records the deadline the actor
    // arm reconciles against.
    /// Records the TTL expiry deadline for the given context on actor-owned
    /// state via `ttl_close_helpers::start_ttl_timer` at `create_context` /
    /// `restore_context` time. The actor's `reconcile_timers` re-derives the
    /// one-shot expiry sleep from it.
    ///
    /// `Ok(())` once the deadline has been recorded.
    StartTtlTimer {
        /// Boxed owned payload — see [`TtlTimerPayload`].
        payload: Box<TtlTimerPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Executes a caller-initiated TTL expiry. Mirrors
    /// `handle_ttl_expiry`.
    ///
    /// This is the EXPLICIT-expiry entry point (an FFI
    /// `context_handle_ttl_expiry` request); the AUTOMATIC path is driven
    /// off the actor-owned TTL timer arm in `ContextActor::run()`
    /// (`on_ttl_tick`), which reconciles a one-shot sleep against the
    /// deadline `StartTtlTimer` records — no supervisor-spawned timer task.
    /// Both paths run the same actor-owned expiry pipeline against the
    /// actor's real state.
    ExecuteTtlClose {
        /// Boxed owned payload — see [`TtlContextPayload`].
        payload: Box<TtlContextPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Completes context closure after all members have processed the
    /// `ContextClosing` notification. Mirrors
    /// `finalize_close`.
    FinalizeClose {
        /// Boxed owned payload — see [`TtlContextPayload`].
        payload: Box<TtlContextPayload>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// See [`ContextCommand::Push`]. Read-only: the actor answers from its owned
/// state through `crate::context::push_helpers`.
pub enum PushCommand {
    /// This context's push routes (§10.7.1): its relay set and the routing IDs
    /// on those relays at which a blob for this device arrives. `None` for a
    /// `Closed`, `Expired` or `Tombstoned` context.
    Routes {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Option<crate::context::push_routes::ContextPushRoutes>>,
    },
    /// This context's push-wake pull target (ADR-029 §2, push-wake pull
    /// mode): its ID, relay set, and the shared and current pseudonym routing
    /// IDs. A routing ID on the query-only list is left to reconnect catch-up.
    /// `None` unless the context is `Active`.
    WakeTarget {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Option<crate::context::push_routes::ContextWakeTarget>>,
    },
}

/// See [`ContextCommand::Outlets`]. Real variants cover every public
/// method on `crate::context::outlets_helpers` EXCEPT
/// [`Supervisor::invoke_outlet_with_economy`](crate::context::supervisor::Supervisor::invoke_outlet_with_economy)
/// — that method is the cross-context outlet-invocation entry and carries
/// a generic executor closure `F: FnOnce(Value) -> Fut` which cannot
/// cross the actor mailbox. The cross-context saga itself is wired (§6.2.4,
/// reached via
/// [`Supervisor::start_cross_context_outlet_invocation_saga`](crate::context::supervisor::Supervisor::start_cross_context_outlet_invocation_saga), whose
/// generic executor closure keeps it off the `'static` mailbox); what remains
/// deferred is its FFI export, pending per-participant-set saga gating
/// (ADR-049 §3a).
///
/// The migrated variants are the hard-rate-limit consume / refund
/// helpers (async + sync + runtime-agnostic) that FFI bridges call from
/// their own outlet-dispatch paths. All 6 methods on
/// `crate::context::outlets_helpers` migrate here because they are the
/// supervisor-observable outlet surface.
pub enum OutletsCommand {
    /// Try to consume one hard-rate-limit token for the given
    /// `(context_id, did)` pair (async variant). Mirrors
    /// `outlets_helpers::try_consume_hard_rate_limit`.
    ///
    /// Reply carries `Ok(true)` iff a token was consumed or the context
    /// is unknown (pass-through contract on unknown contexts — matches
    /// the legacy method).
    TryConsumeHardRateLimit {
        /// Context identifier string.
        context_id: String,
        /// Sender DID.
        did: scp_did::DID,
        /// Current Unix time in seconds — caller supplies to keep the
        /// handler pure / deterministic.
        now_secs: u64,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },

    /// Refund one hard-rate-limit token (async variant). Mirrors
    /// `outlets_helpers::refund_hard_rate_limit`.
    /// No-op on unknown context.
    RefundHardRateLimit {
        /// Context identifier string.
        context_id: String,
        /// Sender DID.
        did: scp_did::DID,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Phase 1 of the outlet economy pipeline — economy reserve on
    /// actor-owned state. Mirrors the first lock phase of the legacy
    /// `invoke_outlet_with_economy`: consume the hard rate limit, record
    /// the velocity entry, run the economy pre-check, deduct budget,
    /// authorize the payment escrow. Replies with a `Send`
    /// `OutletEconomyReservation`
    /// that the supervisor carries across the non-`Send` executor.
    ///
    /// See `crate::context::outlets_helpers::reserve_outlet_economy`.
    ReserveOutletEconomy {
        /// Context identifier string.
        context_id: String,
        /// Invoker DID.
        invoker_did: scp_did::DID,
        /// Optional spending UCAN for paid actions (§19.5). Boxed so the
        /// variant payload stays pointer-sized.
        spending_ucan: Option<Box<scp_protocol::crypto::ucan::UcanToken>>,
        /// §7.3.8 validated-narrowed effective invocation caveats bundled with
        /// the revocation CID (the owned Class-S counter key) of the delegation
        /// that carried them, resolved by the FFI bridge (via
        /// `TokenNbCaveatResolver` + `compute_revocation_cid`) from the ONE
        /// VALIDATED INVOCATION UCAN — the token granting the `outlet_call:*` /
        /// `outlet_query:*` capability, captured at the bridge's
        /// `validate_outlet_invocation_ucan` site. NOT sourced from
        /// `spending_ucan` (a separate §19.5 economy token whose `nb` carries
        /// no invocation caveats). `narrow()` folds every parent's value-caveats
        /// into the leaf, so the leaf `nb` IS the effective narrowed set. The
        /// caveats and CID are bundled into one
        /// [`InvocationCaveatBinding`](scp_protocol::trust::caveats::InvocationCaveatBinding)
        /// so "caveats present ⟹ cid present" holds by construction — a
        /// counter-bearing caveat can never reach the gate without its counter
        /// key. The bundle is an internal runtime-API param: the SDK-facing FFI
        /// export signature is unchanged, so an external caller cannot widen the
        /// caveat set without forging the invocation UCAN. `None` when the
        /// invocation UCAN carried no caveats. Boxed to keep the variant payload
        /// pointer-sized.
        caveat_binding: Option<Box<scp_protocol::trust::caveats::InvocationCaveatBinding>>,
        /// The invocation input, checked against the caveat's `input_schema`
        /// by the §7.3.8 synchronous local gate. Boxed to keep the variant
        /// payload pointer-sized.
        input: Box<serde_json::Value>,
        /// Current Unix time in seconds — caller supplies to keep the
        /// handler deterministic.
        now_secs: u64,
        /// Oneshot reply channel carrying the Phase-1 reservation.
        reply: oneshot::Sender<
            Result<Box<crate::context::shared::outlets::OutletEconomyReservation>, ContextError>,
        >,
    },

    /// Phase 3 of the outlet economy pipeline — settle on actor-owned
    /// state. On executor success runs post-invocation bookkeeping +
    /// consequence enforcement + payment capture; on executor failure
    /// voids the escrow and reverses budget / velocity / rate-limit.
    ///
    /// See `crate::context::outlets_helpers::settle_outlet_economy_capture`
    /// and `crate::context::shared::outlets::rollback_outlet_economy`.
    SettleOutletEconomy {
        /// Context identifier string.
        context_id: String,
        /// Invoker DID.
        invoker_did: scp_did::DID,
        /// Capture-or-rollback request carrying the in-flight ticket.
        /// Boxed so the variant payload stays pointer-sized.
        request: Box<crate::context::shared::outlets::OutletSettleRequest>,
        /// Oneshot reply channel carrying the Phase-3 settle outcome
        /// (consequences + receipt + committed cost).
        reply: oneshot::Sender<
            Result<crate::context::shared::outlets::OutletSettleOutcome, ContextError>,
        >,
    },

    /// Streaming open-time economy reserve on actor-owned state — the
    /// streaming-native counterpart of [`Self::ReserveOutletEconomy`].
    /// Consumes the hard rate limit, records the velocity entry, snapshots the
    /// economic policy, gates on membership, and DEBITS the §5.4.5 open-time
    /// escrow hold (`cost_per_chunk × estimated_chunk_count`) under a
    /// fail-closed persist. This reserve carries no send-sequence; A's re-seal
    /// draws A's own persistent per-sender counter at the §9.16/§5.15.7 encrypt
    /// seam (SCP-OUT-047) — no bridge-local counter is minted.
    /// Replies with a `Send`
    /// `StreamEconomyReservation`
    /// the supervisor carries across the off-mailbox stream pump.
    ///
    /// See `crate::context::outlets_helpers::reserve_outlet_stream_economy`.
    ReserveOutletStreamEconomy {
        /// Context identifier string.
        context_id: String,
        /// Invoker DID.
        invoker_did: scp_did::DID,
        /// Per-Data-chunk cost. `Amount::new(0)` for Query / zero-cost outlets
        /// (short-circuits the escrow debit to a zero hold).
        cost_per_chunk: scp_protocol::economy::types::Amount,
        /// Declared estimated Data-chunk count — the escrow hold multiplier.
        estimated_chunk_count: u32,
        /// Optional §19.5 per-action ceiling AND-folded into the effective
        /// spendable balance when a spending UCAN caps per-action spend.
        max_per_action: Option<scp_protocol::economy::types::Amount>,
        /// Current Unix time in seconds — caller supplies to keep the handler
        /// deterministic.
        now_secs: u64,
        /// Oneshot reply channel carrying the streaming open reservation.
        reply: oneshot::Sender<
            Result<Box<crate::context::shared::outlets::StreamEconomyReservation>, ContextError>,
        >,
    },

    /// Streaming GRANT-time escrow top-up reserve on actor-owned state — the
    /// mid-stream counterpart of [`Self::ReserveOutletStreamEconomy`] for a
    /// §5.4.5 credit grant. DEBITS `cost_per_chunk × grant` from the invoker's
    /// `MemberBudgetTracker` under a fail-closed persist so the operator can
    /// bill the newly-granted billable chunks against a real held escrow —
    /// closing the budget-cap under-enforcement where a grant extended the
    /// credit window with NO corresponding debit (§5.4.5 "Credit-grant escrow
    /// top-up"). Unlike the open reserve it runs NO hard-rate / velocity /
    /// membership gate (those are admission-time concerns already paid at open);
    /// it is purely the incremental escrow debit, paired ATOMICALLY with a bump
    /// of the durable crash-recovery record (keyed by `request_id`) so a hard
    /// crash after a grant refunds `open + Σgrants`, not just the open hold.
    /// Replies with the reserved `Amount` the FFI bridge threads into
    /// [`StreamSessionHandle::apply_credit_grant`](crate::context::outlets::dispatch::StreamSessionHandle::apply_credit_grant)
    /// as `reserved_top_up`, and reverses via [`Self::ReverseStreamGrantEscrow`]
    /// if the grant apply then rejects (signature / replay / stream-closed).
    ///
    /// See `crate::context::outlets_helpers::reserve_stream_grant_escrow`.
    ReserveStreamGrantEscrow {
        /// Context identifier string.
        context_id: String,
        /// The invoker (== the pinned stream invoker) whose budget is debited.
        member_did: scp_did::DID,
        /// The stream's `request_id` — keys the durable crash-recovery record
        /// whose `reserved_escrow` is bumped atomically with the debit.
        request_id: scp_protocol::context::outlets::stream::RequestId,
        /// Per-Data-chunk cost. `Amount::new(0)` (Query / zero-cost) short-
        /// circuits to a zero hold with no balance consultation (spec: "For
        /// Query outlets and zero-cost outlets no top-up is performed").
        cost_per_chunk: scp_protocol::economy::types::Amount,
        /// Number of additional billable chunks the grant authorizes — the
        /// escrow-hold multiplier.
        grant: u32,
        /// Oneshot reply carrying the reserved (DEBITED) hold amount, or a
        /// `SCP-OUTLET-6120`/`6089`-class escrow rejection
        /// (`EscrowOverflow` / `InsufficientFunds`).
        reply: oneshot::Sender<Result<scp_protocol::economy::types::Amount, ContextError>>,
    },

    /// Reverse of [`Self::ReserveStreamGrantEscrow`] — CREDIT the grant hold back
    /// AND un-bump the durable crash-recovery record, atomically, when a grant
    /// apply is rejected after the reserve debited. Both legs move together so a
    /// crash between them cannot make `crate::context::outlets_helpers::reconcile_stream_reservations`
    /// double-refund the reversed hold. Both operations are saturating, so a
    /// double-reverse is a safe no-op.
    ///
    /// See `crate::context::outlets_helpers::reverse_stream_grant_escrow`.
    ReverseStreamGrantEscrow {
        /// Context identifier string.
        context_id: String,
        /// The invoker whose budget hold is being credited back.
        member_did: scp_did::DID,
        /// The stream's `request_id` — keys the durable crash-recovery record
        /// whose `reserved_escrow` is un-bumped atomically with the credit.
        request_id: scp_protocol::context::outlets::stream::RequestId,
        /// The grant hold amount to return (saturating at `0`).
        amount: scp_protocol::economy::types::Amount,
        /// Oneshot reply carrying the persist / transport infra outcome.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Off-mailbox streaming §7.3.8 value-caveat counter reservation on
    /// actor-owned Class-S state — the streaming-pump counterpart of the
    /// unary reserve's counter verdict. The stream pump runs supervisor-side
    /// (it holds no `&mut` to actor-owned state) and routes its open-time
    /// `reserve_chain` back through this command
    /// via `crate::context::outlets::stream_counter_adapter::ActorClassSCaveatCounterAdapter`.
    ///
    /// The handler runs [`scp_protocol::context::outlets::guard::CounterVerdict::reserve_at_stream_open`] against
    /// the owned `ClassSState.caveat_counters` records of the token and of
    /// every capped ancestor (spec 07 §7.3.8 "Caveat counters"). An ADMITTED
    /// reservation rides a fail-closed `commit_class_s_keep` (durable via the
    /// ADR-049 §9 snapshot); an EXHAUSTED one at any level mutates nothing at
    /// any level and does NOT persist. The reply's outer `Result` carries the persist / transport
    /// infrastructure outcome; the inner `Result` carries the structured
    /// [`scp_protocol::trust::caveat_counters::CounterExhausted`] so the pump maps the precise §7.3.8
    /// slug (`maxCalls` / `amountMaxCumulative` / `rateWindow`).
    ReserveStreamCaveatCounter {
        /// Context identifier string.
        context_id: String,
        /// The invocation token's caveats, its CID keying its counter
        /// record, and the ancestors in its chain that carry a
        /// counter-bearing cap, as
        /// [`InvocationCaveatBinding::of_token`](scp_protocol::trust::caveats::InvocationCaveatBinding::of_token)
        /// derived them from the token.
        binding: scp_protocol::trust::caveats::InvocationCaveatBinding,
        /// The cumulative reserve charged against each `amount_max_cumulative`.
        amount: u64,
        /// Current Unix time in seconds — the supervisor-side adapter sources
        /// this from the injected clock, keeping the handler deterministic.
        now_secs: u64,
        /// Oneshot reply: outer `Result` = persist/transport infra outcome;
        /// inner `Result` = the structured admission decision.
        reply: oneshot::Sender<
            Result<
                Result<(), scp_protocol::trust::caveat_counters::CounterExhausted>,
                ContextError,
            >,
        >,
    },

    /// Off-mailbox streaming §7.3.8 value-caveat counter RELEASE on actor-owned
    /// Class-S state — returns the unspent portion of a stream's open-time
    /// reservation to the counters it charged at close-time settlement (SCP R4
    /// HIGH-1).
    ///
    /// The handler runs [`scp_protocol::trust::caveat_counters::CaveatCounterLedger::release_chain`] (infallible /
    /// saturating at `0`) against the owned record keyed by `ucan_cid` and the
    /// record of every ancestor its reservation charged, under a fail-closed
    /// `commit_class_s_keep`. The reply carries only the persist /
    /// transport infrastructure outcome — release itself never rejects.
    ReleaseStreamCaveatCounter {
        /// Context identifier string.
        context_id: String,
        /// The delegation CID keying the per-UCAN counter record.
        ucan_cid: String,
        /// Which §7.3.8 counter kind to release.
        kind: scp_protocol::trust::CaveatKind,
        /// Amount to return to the counter (saturating at `0`).
        amount: u64,
        /// Oneshot reply carrying the persist / transport infra outcome.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Off-mailbox streaming §5.4.5 open-time escrow REVERSAL on actor-owned
    /// state — the actor-mailbox port of the reference
    /// `ContextManager::outlet_stream_reverse_spend`. Fired by
    /// `crate::context::outlets::stream_settlement_adapter::ActorEscrowRefundSink`
    /// from the [`StreamEscrowTicket`](crate::context::outlets::dispatch::StreamEscrowTicket)
    /// Drop-guard when an open-time escrow HOLD was debited against the
    /// invoker's `MemberBudgetTracker` but the pump never spawned (an
    /// early-return between the reserve debit and the spawn).
    ///
    /// The handler runs
    /// [`MemberBudgetTracker::reverse_spend`](scp_protocol::economy::budget::MemberBudgetTracker::reverse_spend)
    /// (infallible / saturating at `0`, so a double-refund — a Drop after an
    /// explicit settlement — is a safe no-op) against the owned budget tracker
    /// under a fail-closed `commit_class_s_keep`. The reply carries only the
    /// persist / transport infrastructure outcome; the refund itself never
    /// rejects.
    ReverseStreamEscrow {
        /// Context identifier string.
        context_id: String,
        /// The invoker whose budget hold is being refunded.
        member_did: scp_did::DID,
        /// The debited hold amount to return (saturating at `0`).
        amount: scp_protocol::economy::types::Amount,
        /// Oneshot reply carrying the persist / transport infra outcome.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Off-mailbox streaming §5.4.5 close-time economic SETTLEMENT on
    /// actor-owned state — the actor-mailbox port of the reference
    /// `ContextManager::outlet_stream_settle`. Fired by
    /// `crate::context::outlets::stream_settlement_adapter::ActorStreamSettlementSink`
    /// at stream close (terminal chunk delivered).
    ///
    /// The handler is generation-guarded (confused-deputy protection): if the
    /// reservation's `generation` no longer matches the live actor's
    /// `PerContextState::generation` — the original instance was despawned and a
    /// new one respawned for the same `context_id` between reserve and settle —
    /// it DROPS the settlement silently (touching no state; there is no external
    /// payment escrow to void, unlike the unary settle). On a match it (1)
    /// RELEASES the unspent R4 HIGH-1 cumulative-counter reserve, (2) REFUNDS
    /// the unspent escrow to the invoker's budget tracker, both under one
    /// fail-closed `commit_class_s_keep`, then (3) captures the §19.15.5
    /// `PaymentReceipt` for the exact billed amount off-persist. The no-actor
    /// fallback (context torn down mid-stream) is handled supervisor-side in
    /// `Supervisor::settle_outlet_stream_via_actor`
    /// BEFORE this command is dispatched.
    SettleOutletStream {
        /// The close-time settlement inputs (boxed — the largest
        /// [`OutletsCommand`] payload).
        settlement: Box<crate::context::outlets::invoke::StreamSettlement>,
        /// Spawn-generation the reservation was made against. Compared to the
        /// live actor's `PerContextState::generation`; a mismatch DROPS.
        generation: u64,
        /// SCP-OUT-046 CRITICAL — the streaming-saga witness key. `Some` for the
        /// cross-context streaming saga (the seal task + crash recovery): on a
        /// clean matching-instance settle the handler READS
        /// `xctx_committed_stream_outputs[saga_id].settled` FIRST (in the
        /// commit closure, actor-serialized ⇒ authoritative) and skips the whole
        /// money move if already `true`; otherwise it moves the money AND flips the
        /// flag `= true` in the SAME Class-S persist, making money+flag atomic. The
        /// flag is thus the authoritative double-refund guard closing the
        /// concurrent-double-settle race (the xctx path has no `stream_reservations`
        /// reconcile net). `None` for the same-context streaming pump (whose double
        /// -release guard is the `stream_reservations` record).
        witness_saga_id: Option<scp_runtime_types::context::supervisor::saga_journal::SagaId>,
        /// Oneshot reply carrying the captured receipt (`None` when nothing was
        /// billed / no adapter / capture failed / deferred on generation mismatch)
        /// plus `applied` — whether the owned-state settlement (refund + release +
        /// witness-settled flag) actually landed on the matching live instance, or
        /// was DEFERRED (gen-mismatch / no-actor) for crash recovery to complete.
        reply: oneshot::Sender<Result<StreamSettleApplication, ContextError>>,
    },

    /// Fix-D — durably persist the streaming crash-recovery
    /// [`StreamReservationRecord`](crate::context::outlets::invoke::StreamReservationRecord)
    /// on actor-owned Class-S state at pump open, AFTER both open-time
    /// reservations (the §5.4.5 escrow hold + the §7.3.8 cumulative counter
    /// reserve) are durable. Fired by
    /// `ActorStreamSettlementSink::persist_reservation`
    /// from the off-mailbox open path.
    ///
    /// The handler inserts the record (keyed by the hex `request_id`) into
    /// `ClassSState.stream_reservations` under a fail-closed `commit_class_s_keep`
    /// (durable via the ADR-049 §9 snapshot), stamping the record's `generation`
    /// with the live cell generation. The reply carries only the persist /
    /// transport infrastructure outcome.
    PersistStreamReservation {
        /// Context identifier string.
        context_id: String,
        /// The stream `request_id` — the recovery record's key.
        request_id: scp_protocol::context::outlets::stream::RequestId,
        /// The crash-recovery record (boxed — a large economy payload).
        record: Box<crate::context::outlets::invoke::StreamReservationRecord>,
        /// Oneshot reply carrying the persist / transport infra outcome.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },

    /// Fix-D — restore-time crash-recovery sweep: reconcile every unresolved
    /// streaming reservation recovery record on actor-owned Class-S state. Fired
    /// once per context from the restore path
    /// (`restore_context`) after the actor
    /// is respawned, mirroring the §6.2.4 saga-recovery reconciliation but
    /// scoped to the SAME restored context (streaming has no cross-context saga
    /// journal — the reservation is this context's own owned state).
    ///
    /// The handler drains `ClassSState.stream_reservations` under ONE fail-closed
    /// `commit_class_s_keep`, and for each record REFUNDS the full `reserved_escrow`
    /// to the invoker's budget tracker + RELEASES the full `amount_cumulative_reserved`
    /// back to the §7.3.8 `AmountCumulative` counter (the billed count is unknown
    /// once the pump is gone — full release is conservative, never over-charging),
    /// then clears the map. Runs REGARDLESS of generation (a restore overwrites
    /// `PerContextState::generation` with a fresh spawn generation; the reserves
    /// are this restored context's OWN state). The reply carries the number of
    /// records reconciled, or the persist / transport infra error.
    ReconcileStreamReservations {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply carrying the reconciled-record count, or the infra error.
        reply: oneshot::Sender<Result<usize, ContextError>>,
    },
}

/// See [`ContextCommand::Queries`]. Pure-read variants — handlers MUST
/// NOT mutate `PerContextState` or any observable state reachable through
/// the view / deps. Each variant carries a typed oneshot reply channel;
/// the dispatch function sends the reply and returns
/// `Outcome { mutated: false }`.
///
/// Commit 7 lands the real read variants. The query handler takes the
/// `&PerContextState` + shared event-log provider directly, with no
/// intervening borrow adapter. Variants that mutate state (`drain_events`, access-key
/// management, `compare_remote_checkpoint`, etc.) are NOT migrated here —
/// they are carried by their own command families
/// (`MessagingCommand::DrainEvents` / `::CompareRemoteCheckpoint`, the
/// `LifecycleCommand` access-key variants) and reach the runtime through
/// the command-dispatch shim. Read-only Merkle proofs (`prove_event_*`)
/// are NOT commands at all: they are served directly by free functions in
/// `queries_helpers` (provider-backed), with no command variant.
pub enum QueriesCommand {
    /// Current lifecycle [`ContextState`](scp_protocol::context::ContextState)
    /// for this actor's context. Read-only — the handler reads the
    /// owned `state.handle` lifecycle field and replies without mutating
    /// any per-context state.
    ///
    /// Used by the standing get-or-create path
    /// ([`Supervisor::read_context_state`](crate::context::supervisor::supervisor::Supervisor))
    /// to distinguish a live (`Active` / `Creating`) context from a
    /// terminal one (`Closed` / `Expired` / …) when deciding whether to
    /// reuse the deterministic standing context id or create a fresh
    /// context. Close does NOT despawn the per-context actor, so
    /// `Supervisor::lookup(id).is_some()` proves only that an actor
    /// EXISTS — this query is the only way to observe the live-vs-terminal
    /// lifecycle distinction without a `per-context-state Mutex`. A TTL
    /// expiry despawns the actor once its cleanup completes and `Expired` is
    /// durable, so a context whose expiry completed never answers this
    /// command and reads as absent. While an incomplete expiry is retrying,
    /// the actor stays registered and answers `Expired`.
    ///
    /// `Ok(state)` always — the actor only receives this command when it
    /// owns the named context, so the reply is unconditional. Unknown
    /// contexts never reach the actor: the supervisor helper resolves the
    /// no-actor case to `None` before dispatch (no actor → no mailbox →
    /// no reply).
    ReadContextState {
        /// Context identifier string (matches the routing shape of the
        /// other read variants; the actor owns exactly one context so the
        /// id is carried only for routing symmetry).
        context_id: String,
        /// Oneshot reply channel carrying the current lifecycle state.
        reply: oneshot::Sender<Result<scp_protocol::context::ContextState, ContextError>>,
    },
    /// Pseudonym routing ID for the local member (§9.10.4). Read-only.
    /// `Err(NotPseudonymousContext)` for a broadcast context, which carries
    /// no per-member pseudonym.
    LocalPseudonym {
        /// Context identifier string (matches the legacy API).
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<[u8; 32], ContextError>>,
    },
    /// The local member's routing IDs and rotation state (spec 09
    /// §9.10.4.1): the current routing ID, the live query-only routing IDs,
    /// the epoch, the epoch the next rotation must carry, and whether
    /// an announcement is pending. Read-only. `Err(NotPseudonymousContext)`
    /// for a broadcast context.
    LocalRoutingIds {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<crate::context::actor::pseudonym_rotation::LocalRoutingIds, ContextError>,
        >,
    },
    /// Broadcast key + epoch for a locally-controlled author in a
    /// broadcast context. Read-only.
    GetBroadcastKeyForLocalAuthor {
        /// Context identifier string.
        context_id: String,
        /// Author DID to look up.
        author_did: String,
        /// Oneshot reply channel — `Zeroizing<[u8; 32]>` key + epoch.
        /// See `BroadcastKeyReply` for the typed alias.
        reply: BroadcastKeyReply,
    },
    /// Current member count for the context.
    MemberCount {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown
        /// (matches the `Supervisor::member_count` contract).
        reply: oneshot::Sender<Result<Option<usize>, ContextError>>,
    },
    /// Membership predicate — `true` iff `did` is currently a member.
    IsMember {
        /// Context identifier string.
        context_id: String,
        /// Candidate member DID.
        did: String,
        /// Oneshot reply channel. `Ok(false)` iff the context is
        /// unknown (matches the legacy contract).
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },
    /// All member DIDs for the context.
    MemberDids {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. Empty vec iff the context is unknown
        /// (matches the legacy contract).
        reply: oneshot::Sender<Result<Vec<String>, ContextError>>,
    },
    /// Role assignment for a specific member.
    MemberRole {
        /// Context identifier string.
        context_id: String,
        /// Member DID.
        did: String,
        /// Oneshot reply channel. `Ok(None)` if the context is unknown
        /// or the member has no assignment.
        reply: oneshot::Sender<
            Result<Option<scp_protocol::context::roles::RoleAssignment>, ContextError>,
        >,
    },
    /// The context's genesis parameters with their bytes `c` (spec 05
    /// §5.12.3.5), which an invitation bundle carries unchanged.
    GenesisParams {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown.
        reply: oneshot::Sender<Result<Option<scp_protocol::context::GenesisParams>, ContextError>>,
    },
    /// Configured `ContextParams`.
    ContextParams {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown.
        reply: oneshot::Sender<
            Result<Option<scp_protocol::context::params::ContextParams>, ContextError>,
        >,
    },
    /// The context's live capability requirements (spec §8.10), the list
    /// the genesis `c` carries (spec 07 §7.3.4.4).
    /// Hard-error on an unknown context: an admission check that read an
    /// empty list for a context it could not reach would admit everyone.
    GetCapabilityRequirements {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<scp_protocol::trust::CapabilityRequirements, ContextError>>,
    },
    /// The outlets the context holds: its commit-ordered
    /// `GovernanceState::registered_outlets` (spec 05 §5.4 "Registration and
    /// its policy"). Hard-error on an unknown context: an empty list for a
    /// context this read could not reach would claim it holds no outlet.
    RegisteredOutlets {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<Vec<scp_protocol::context::outlets::OutletRegistrationTerms>, ContextError>,
        >,
    },
    /// The cross-context outlet interfaces the context holds (spec 06
    /// §6.2.0.1), its `GovernanceState::outlet_interfaces`. Hard-error on an
    /// unknown context, for the reason [`Self::RegisteredOutlets`] gives.
    OutletInterfaces {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<Vec<scp_protocol::context::outlets::interface::OutletInterface>, ContextError>,
        >,
    },
    /// The context's stored relay set (§5.12.3.1 `relay_urls`,
    /// `PerContextState::relay_urls`).
    RelayUrls {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown.
        reply: oneshot::Sender<Result<Option<Vec<String>>, ContextError>>,
    },
    /// Role state snapshot (cloned).
    GetRoleState {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff the context is unknown.
        reply: oneshot::Sender<
            Result<Option<scp_protocol::context::roles::ContextRoleState>, ContextError>,
        >,
    },
    /// Established-interface predicate (spec §6.2.0.1 / §6.2.4 target-side
    /// authorize-before-reserve). `true` iff this actor's context holds a
    /// bidirectionally-approved [`OutletInterface`](scp_protocol::context::outlets::interface::OutletInterface)
    /// whose `source_context` equals `source_context_hex`, `target_context`
    /// equals `target_context_hex`, and `outlet_id` equals `outlet_registration_id`.
    ///
    /// The supervisor consults the CALLER context's actor BEFORE reserving the
    /// `{caller, target}` participant-context set, so a caller cannot name a
    /// victim `target_context_id` it has no established interface with and
    /// thereby wedge the victim's saga slot (spec §6.2.4 "Target-context
    /// binding" rides the §6.2.0.1 standing consent — it does NOT create it).
    HasEstablishedOutletInterface {
        /// Context identifier string (routing; the actor owns exactly one
        /// context).
        context_id: String,
        /// Source (caller) context id, lowercase 64-hex of the raw 32-byte
        /// digest.
        source_context_hex: String,
        /// Target context id, lowercase 64-hex of the raw 32-byte digest.
        target_context_hex: String,
        /// Context-local outlet registration id (indexes the source registry).
        outlet_registration_id: String,
        /// Oneshot reply channel. `Ok(false)` iff the context is unknown or no
        /// matching both-approved interface exists.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },
    /// Pending MLS Commit retry queue (PR #1606 C6). Cloned vec.
    PendingCommits {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. Empty vec iff the context is unknown.
        reply: oneshot::Sender<Result<Vec<crate::context::state::PendingCommit>, ContextError>>,
    },
    /// Active commit-fault marker. `Some` iff the context is in
    /// fail-close state (PR #1606 C6).
    CommitFault {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(None)` iff no fault or unknown.
        reply:
            oneshot::Sender<Result<Option<crate::context::state::CommitFaultMarker>, ContextError>>,
    },
    /// Merkle event-log entries for a context (ADR-011). Delegates to
    /// the shared `ContextEventLogProvider` — read-only.
    EventLogEntries {
        /// Canonical 32-byte context ID hash.
        context_id_bytes: [u8; 32],
        /// Oneshot reply channel. `Ok(None)` iff no log exists for the
        /// context.
        reply: oneshot::Sender<Result<Option<Vec<scp_event_log::Event>>, ContextError>>,
    },

    /// Local MLS epoch for the context (§9.12). Read-only.
    ///
    /// `Ok(Some(epoch))` for an encrypted (MLS) context; `Ok(None)` for a
    /// broadcast context, which carries no MLS epoch. Consumed by the
    /// reconnection driver's Phase 2 (`local_epoch`) at the FFI/SDK
    /// relay-client layer (ADR-029 reconnection-driver addendum) — the
    /// driver compares this against the target epoch observed from relay
    /// messages.
    LocalMlsEpoch {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel. `Ok(Some(epoch))` for MLS contexts,
        /// `Ok(None)` for broadcast contexts.
        reply: oneshot::Sender<Result<Option<u64>, ContextError>>,
    },

    /// Whether the context's `EpochState` is flagged `needs_reconnect`
    /// (spec §23.11). Read-only.
    ///
    /// The flag is set when a context's crypto state could not be restored
    /// on respawn (`broadcast_helpers`/`trust_recovery_helpers`). The
    /// reconnection driver consumes it at the FFI/SDK layer to decide which
    /// contexts to drive through the six-phase protocol, and clears it on
    /// success via [`LifecycleCommand::ClearNeedsReconnect`].
    NeedsReconnect {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },
    /// Payment receipts captured in this context (spec §19.11). Read-only.
    ///
    /// Reads the actor-owned `state.payment_receipts` local buffer (NOT the
    /// durable Merkle log — `PaymentReceived` is per-payee, excluded from the
    /// canonical log per ADR-011 amendment exclusion taxonomy §2), applies the
    /// optional [`ReceiptFilter`](scp_runtime_types::economy::receipt::ReceiptFilter), and
    /// replies with the matching receipts. Empty `Vec` iff the context is
    /// unknown (soft default, matching the other read variants).
    PaymentHistory {
        /// Context identifier string.
        context_id: String,
        /// Optional filter (payer / payee / time range). `None` returns all.
        filter: Option<scp_runtime_types::economy::receipt::ReceiptFilter>,
        /// Oneshot reply channel carrying the matching receipts.
        reply: oneshot::Sender<
            Result<Vec<scp_runtime_types::economy::adapter::PaymentReceipt>, ContextError>,
        >,
    },
    /// The budget `did` has left in this context's governance budget tracker
    /// (spec §19.5): what executed `ApproveSpend` actions granted it, less what
    /// its paid actions reserved. Read-only.
    ///
    /// The handler answers only while the context is `Active`, and only for a
    /// `did` that is a member of the context, both checked in the turn that
    /// reads the tracker. It replies `Err(ContextNotActive)` for a context
    /// that is not `Active` and `Err(PermissionDenied)` for a `did` that is
    /// not a member. A context with no actor replies
    /// `Err(ContextNotRegistered)`.
    BudgetRemaining {
        /// Context identifier string.
        context_id: String,
        /// The member whose remaining budget is read.
        did: scp_did::DID,
        /// Oneshot reply channel carrying the remaining amount.
        reply: oneshot::Sender<Result<scp_protocol::economy::types::Amount, ContextError>>,
    },

    // -------------------------------------------------------------------
    // `#[cfg(feature = "testing")]` accessors. Pure reads.
    // -------------------------------------------------------------------
    /// Per-member access key (testing). `Ok(None)` iff the context is
    /// unknown or no key has been issued for the member.
    #[cfg(feature = "testing")]
    GetAccessKey {
        /// Context identifier string.
        context_id: String,
        /// Member DID.
        member_did: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<Option<scp_protocol::crypto::access_keys::AccessKey>, ContextError>,
        >,
    },
    /// All access keys for a context (testing). Empty map iff the
    /// context is unknown.
    #[cfg(feature = "testing")]
    GetAllAccessKeys {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<
            Result<
                std::collections::HashMap<String, scp_protocol::crypto::access_keys::AccessKey>,
                ContextError,
            >,
        >,
    },
    /// Remaining budget for a member (testing). Returns zero iff the
    /// context is unknown.
    #[cfg(feature = "testing")]
    RemainingBudgetForTest {
        /// Context identifier string.
        context_id: String,
        /// Member DID.
        member_did: scp_did::DID,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<scp_protocol::economy::types::Amount, ContextError>>,
    },
    /// Velocity count for a member in the antispam window (testing).
    /// Returns zero iff the context is unknown.
    #[cfg(feature = "testing")]
    VelocityForTest {
        /// Context identifier string.
        context_id: String,
        /// Member DID.
        member_did: scp_did::DID,
        /// Current Unix time (seconds) — caller supplies to keep the
        /// handler pure / deterministic.
        now_secs: u64,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<u64, ContextError>>,
    },
    /// The context's `checkpoint_events_since` counter (testing).
    ///
    /// §9.9.3 of the security-model spec compares members' Merkle roots at an
    /// equal event count, so every durable leaf a helper appends must credit
    /// this counter exactly once. Integration tests read the counter through
    /// this variant and compare its delta against the event-log delta; a
    /// leaf-count assertion alone cannot detect a missed or doubled credit.
    /// Replies `Err(ContextNotRegistered)` when the context has no actor.
    #[cfg(feature = "testing")]
    CheckpointEventsSince {
        /// Context identifier string.
        context_id: String,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<u64, ContextError>>,
    },
}

// ---------------------------------------------------------------------------
// Saga-phase carrier types (spec §6.2.4)
// ---------------------------------------------------------------------------

/// Output of the Prepare-A handler (spec §6.2.4 "Prepare", caller side).
///
/// Carries the `Send` reservation handles the caller-context actor staged but
/// did NOT apply: the escrow + outbound rate-limit reservation rolled into the
/// existing `OutletEconomyReservation`.
/// The supervisor FSM (slice 5) holds this across the saga; the
/// `OutletEconomyReservation`'s
/// `#[must_use]` drop guard releases the held escrow/rate-limit on every
/// terminal non-commit path (abort, timeout, panic — spec §6.2.4 "Reservation
/// release on every terminal path"). On Commit-A the FSM settles it.
///
/// **Not `Clone` / not `Serialize`.** The reservation is a single-owner RAII
/// carrier — duplicating it would double-release the held ticket.
#[must_use = "a PreparedAFields carries a OutletEconomyReservation that must be settled or released"]
pub struct PreparedAFields {
    /// The staged escrow + outbound rate-limit reservation (RAII release on
    /// not-commit). Produced via the existing
    /// `reserve_outlet_economy`
    /// mechanism so Prepare-A reuses the single-context reserve/settle split.
    pub reservation: crate::context::shared::outlets::OutletEconomyReservation,
    /// The caller interface's `OutboundPolicy.require_provenance` (spec
    /// §6.2.0.1), carried to Commit-B so the target refuses a response whose
    /// receipt does not verify. `true` when the interface sets no policy (the
    /// `OutboundPolicy` default).
    pub require_provenance: bool,
}

impl std::fmt::Debug for PreparedAFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedAFields")
            .field("reservation", &self.reservation)
            .field("require_provenance", &self.require_provenance)
            .finish()
    }
}

/// Output of the Prepare-B handler (spec §6.2.4 "Prepare", target side).
///
/// Confirms that the target-context actor staged the eight-field
/// [`CrossContextOutletInvocationPrepared`](crate::context::supervisor::saga_prepared_state::CrossContextOutletInvocationPrepared)
/// into `saga_pending` (with B-recorded `recorded_timestamp_ms` /
/// `recorded_nonce` / `recorded_chain_depth`) and reserved the outlet session,
/// and surfaces the B-captured provenance values the supervisor needs to drive
/// the Commit phase (slice 4) — so the FSM does not have to re-read B's staged
/// slot to learn what B recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedBFields {
    /// B's own wall-clock value captured once at Prepare-B (spec §6.2.4
    /// "Recorded timestamp"). NOT the caller-asserted envelope `timestamp_ms`.
    pub recorded_timestamp_ms: u64,
    /// B's staged copy of the 16-byte wire nonce (spec §6.2.4 "Staged nonce").
    pub recorded_nonce: [u8; 16],
    /// B's re-derived inbound depth = `incoming chain_depth + 1` (spec §6.2.4
    /// "Chain-depth enforcement"). NOT the caller-asserted advisory depth.
    pub recorded_chain_depth: u8,
    /// The target interface's `InboundPolicy` at Prepare-B, if it sets one.
    /// The streaming seal task bounds the stream's data chunks by its
    /// `max_response_bytes` (spec 06 §6.2.0.1); the unary Commit-B reads the
    /// policy again on the target actor.
    pub inbound_policy: Option<scp_protocol::context::outlets::interface::InboundPolicy>,
    /// The invocation token the target resolved from its own store by
    /// `ucan_proof_id` and validated: its caveats and CID. `None` for an
    /// ungated outlet. The streaming open builds its §7.3.8 check and counter
    /// reservation from it (spec 06 §6.2.0.1, the streaming paragraph).
    pub caveat_binding: Option<scp_protocol::trust::caveats::InvocationCaveatBinding>,
    /// The caller's stems, `outlet_query:{id}` and `outlet_call:{id}`, on the
    /// target outlet as Prepare-B established them. The caller's wrap of an
    /// outlet error the target returns reads them for the query-oracle
    /// collapse (spec 05 §5.4.4 "Cross-context wrapping").
    pub stem_holding: scp_protocol::context::outlets::errors::OutletStemHolding,
}

/// Carrier for a §6.2.4 saga POLICY rejection that rides the Prepare-phase
/// SUCCESS channel as typed data.
///
/// The §6.2.4 saga FSM produces canonical `SCP-SAGA-13xxx` reject discriminants.
/// 17 of the 20 Prepare-axis reject sites are raised inside a participant actor
/// and must cross the mailbox; the mailbox `send` reply channel hardcodes
/// `Result<T, ContextError>`, and the boundary lift cannot recover a numeric
/// code from a bare `ContextError` without parsing its message string. To carry
/// the code STRUCTURALLY (the agent-first API tenet — no string parse), a saga
/// POLICY reject is replied as `Ok(PrepareAOutcome::Rejected(SagaReject))` (NOT
/// `Err`), with the canonical discriminant on [`Self::code`].
///
/// The `Err(ContextError)` channel is reserved for codeless mailbox / transport
/// / Class-S-persist failures (a dropped receiver, a Prepare timeout, a journal
/// I/O fault). Those lift to the generic saga-abort code `13067`. Construct a
/// `SagaReject` via the
/// `saga_reject!` macro so the
/// structural `code` and the `SCP-SAGA-{code}:` message prefix derive from ONE
/// code literal and cannot diverge.
#[derive(Debug)]
pub struct SagaReject {
    /// The canonical `SCP-SAGA-13xxx` discriminant of this reject, set
    /// STRUCTURALLY at the reject site (never parsed from the message). `None`
    /// for a reject that carries no saga code — it lifts to the generic
    /// saga-abort code `13067`.
    pub code: Option<u16>,
    /// The typed [`ContextError`] the reject carries (its `Display` still bears
    /// the canonical `SCP-SAGA-{code}:` prefix so existing message assertions
    /// and flattened log lines continue to disambiguate the terminal).
    pub error: ContextError,
}

/// A bare [`ContextError`] reaching the [`SagaReject`] boundary (a mailbox /
/// commit / journal `?`) carries NO saga code — it is a codeless infrastructure
/// failure, not a §6.2.4 policy reject. It lifts to the generic saga-abort code
/// `13067`. ONLY the `?`-propagated infrastructure paths route through this
/// conversion; every Prepare-axis POLICY reject is built via the
/// `saga_reject!` macro with an
/// explicit `code`, so a real discriminant is never silently dropped to `None`.
impl From<ContextError> for SagaReject {
    fn from(error: ContextError) -> Self {
        Self { code: None, error }
    }
}

/// Outcome of the Prepare-A handler ([`SagaPhaseMessage::PrepareA`]). Carried on
/// the mailbox SUCCESS channel so a §6.2.4 saga POLICY reject can ride a typed
/// [`SagaReject`] (with its structural `SCP-SAGA-13xxx` code) rather than a bare
/// `Err(ContextError)` whose code would be recoverable only by parsing the
/// message. The `Err(ContextError)` channel carries ONLY codeless mailbox /
/// transport / Class-S-persist failures.
///
/// **Not `Clone`.** [`Self::Prepared`] carries the `#[must_use]`
/// [`PreparedAFields`] RAII reservation carrier.
///
/// The `Prepared` variant is large (it embeds the `OutletEconomyReservation`
/// carrier) while `Rejected` is small — but boxing `Prepared` is the WRONG
/// trade here: the value is created, sent over a `oneshot`, and immediately
/// destructured by the FSM (never stored in a collection or moved in bulk), so
/// the size asymmetry never materializes as a real cost; boxing would instead
/// add a pointless heap allocation + indirection on the hot success path and
/// complicate the `#[must_use]` carrier's move-by-value recovery destructure
/// (the lost-receiver balance path in `prepare_a`). The carrier MUST move by
/// value end-to-end to preserve its single-owner RAII drop-guard contract.
///
/// This is the MAILBOX REPLY PAYLOAD for the Prepare-A handler — distinct from
/// [`outcome::Outcome`](super::outcome::Outcome), the handler's Class-S
/// persistence accounting. Do not conflate the two.
#[allow(clippy::large_enum_variant)]
#[must_use = "a PrepareAOutcome::Prepared carries a OutletEconomyReservation that must be settled or released"]
#[derive(Debug)]
pub enum PrepareAOutcome {
    /// Prepare-A passed: the staged outbound reservation handles.
    Prepared(PreparedAFields),
    /// Prepare-A rejected by a §6.2.4 policy gate (capability, outbound caller,
    /// outbound §6.2.0.2 rate). Carries the structural `SCP-SAGA-13xxx` code.
    Rejected(SagaReject),
}

/// Outcome of the Prepare-B handler ([`SagaPhaseMessage::PrepareB`]). The target
/// side of [`PrepareAOutcome`]: a §6.2.4 policy reject rides a typed
/// [`SagaReject`] on the SUCCESS channel; the `Err(ContextError)` channel
/// carries only codeless mailbox / Class-S-persist failures.
///
/// Like [`PrepareAOutcome`], this is a MAILBOX REPLY PAYLOAD — not
/// [`outcome::Outcome`](super::outcome::Outcome), the handler's Class-S
/// persistence accounting.
#[derive(Debug)]
pub enum PrepareBOutcome {
    /// Prepare-B passed: B's captured provenance the FSM drives Commit with.
    Prepared(Box<PreparedBFields>),
    /// Prepare-B rejected by a §6.2.4 policy gate (confused-deputy, inbound
    /// policy, schema, freshness, chain-depth, inbound rate, target binding).
    /// Carries the structural `SCP-SAGA-13xxx` code.
    Rejected(SagaReject),
}

/// Build a [`SagaReject`] for a §6.2.4 Prepare-axis policy rejection from ONE
/// numeric `SCP-SAGA-13xxx` code literal.
///
/// The macro synthesizes BOTH the structural `code: Some($code)` field AND the
/// `SCP-SAGA-{code}: ` message prefix from the SAME `$code`, so a reject site
/// names its discriminant EXACTLY ONCE and the typed field and the formatted
/// string cannot drift apart. The chosen [`ContextError`] variant (per the
/// §6.2.4 reject inventory) is named explicitly so existing message-substring
/// and variant assertions still hold.
///
/// Forms (`$arg`s are positional `{}` substitutions in `$fmt`, exactly as the
/// original `format!` used):
/// - single-`String` tuple variant — the `$variant:ident` arm, used for any
///   `ContextError` variant whose payload is one `String` (`PermissionDenied`,
///   `InvalidState`, `ContextNotRegistered`, …):
///   `saga_reject!(13010, PermissionDenied, "… {}", arg)`
/// - `RateLimited` struct variant (distinct shape — its own arm):
///   `saga_reject!(13023, RateLimited { resource: r, retry_after_ms: ms }, "… {}", arg)`
#[macro_export]
macro_rules! saga_reject {
    ($code:literal, $variant:ident, $fmt:literal $(, $arg:expr)* $(,)?) => {
        $crate::context::actor::commands::SagaReject {
            code: ::core::option::Option::Some($code),
            error: ::scp_protocol::context::ContextError::$variant(
                ::std::format!(::core::concat!("SCP-SAGA-{}: ", $fmt), $code $(, $arg)*),
            ),
        }
    };
    ($code:literal, RateLimited { resource: $res:expr, retry_after_ms: $rms:expr }, $fmt:literal $(, $arg:expr)* $(,)?) => {
        $crate::context::actor::commands::SagaReject {
            code: ::core::option::Option::Some($code),
            error: ::scp_protocol::context::ContextError::RateLimited {
                resource: $res,
                message: ::std::format!(::core::concat!("SCP-SAGA-{}: ", $fmt), $code $(, $arg)*),
                retry_after_ms: $rms,
            },
        }
    };
}
pub use crate::saga_reject;

/// Reply payload for [`SagaPhaseMessage::CommitBReserve`] (spec §6.2.4
/// "Commit", split-execution model). The Commit-B phase is two actor
/// round-trips with the non-`Send` outlet executor running supervisor-side in
/// between (the executor cannot cross the mailbox per ADR-049 §3). This is the
/// first round-trip's reply: it tells the supervisor FSM whether to run the
/// executor or short-circuit to the stored output.
///
/// **Not `Serialize` / `Clone`.** The `AlreadyCommitted` payload carries the
/// captured output bytes + the signed receipt; it is consumed once by the FSM.
#[derive(Debug)]
pub enum CommitBReserveOutcome {
    /// The staged prepared + session reservation are present and this
    /// `SagaId`'s `OutletInvoked` has NOT yet been appended. The FSM MUST now run
    /// the outlet executor supervisor-side, capture the output, and call
    /// [`SagaPhaseMessage::CommitBSettle`].
    ReadyToExecute,
    /// Idempotent replay (spec §6.2.4 "Crash recovery §17.16.4"): this
    /// `SagaId`'s `OutletInvoked` was already appended on a prior Commit-B. The
    /// outlet MUST NOT be re-invoked — the stored output + the original signed
    /// receipt are re-emitted verbatim. The FSM skips the executor and treats
    /// this as a Commit-B success.
    AlreadyCommitted {
        /// The original signed receipt bytes (JCS of
        /// [`CrossContextOutletReceipt`](scp_protocol::context::outlets::CrossContextOutletReceipt)).
        receipt: Vec<u8>,
        /// The captured outlet output bytes (the receipt's `output_jcs`).
        output_bytes: Vec<u8>,
        /// The `SagaId`-stable `OutletInvoked` event-log entry id.
        outlet_invoked_event_id: String,
    },
}

/// Reply payload for [`SagaPhaseMessage::CommitBSettle`] (spec §6.2.4
/// "Commit", target side). The second Commit-B round-trip's reply: the signed
/// receipt + the captured output the FSM forwards to Commit-A.
///
/// On a replayed `CommitBSettle` (output already captured for this `SagaId`)
/// the SAME stored bytes are returned — byte-for-byte identical receipt and
/// `outlet_invoked_event_id` — and the outlet is NOT re-invoked.
#[derive(Debug)]
pub struct CommitBSettleOutcome {
    /// The target's signed receipt bytes (JCS of
    /// [`CrossContextOutletReceipt`](scp_protocol::context::outlets::CrossContextOutletReceipt)).
    pub receipt: Vec<u8>,
    /// The captured outlet output bytes the FSM forwards to Commit-A.
    pub output_bytes: Vec<u8>,
    /// The `SagaId`-stable `OutletInvoked` event-log entry id.
    pub outlet_invoked_event_id: String,
}

/// Reply-channel type alias for [`SagaPhaseMessage::CommitBReserve`].
pub type CommitBReserveReply = oneshot::Sender<Result<CommitBReserveOutcome, ContextError>>;

/// The result of a [`SagaPhaseMessage::CommitBSettle`]: the settled receipt
/// and output, or the target's refusal of the response (spec §6.2.0.1 "Size
/// and provenance checks": `SCP-SAGA-13071` for a response over
/// `max_response_bytes`, `SCP-SAGA-13072` for a receipt that does not verify
/// when `require_provenance` is set). A refusal captures and appends nothing;
/// the FSM ends the saga `Aborted` without retrying.
#[derive(Debug)]
pub enum CommitBSettleResult {
    /// The response passed the response layers and Commit-B landed.
    Settled(CommitBSettleOutcome),
    /// The target refused the response.
    Refused(SagaReject),
}

/// Reply-channel type alias for [`SagaPhaseMessage::CommitBSettle`].
pub type CommitBSettleReply = oneshot::Sender<Result<CommitBSettleResult, ContextError>>;

/// Reply payload for [`SagaPhaseMessage::CommitBStreamSettle`] (ADR-061 seal
/// phase; spec §6.2.5 streaming saga). The seal-close over the durable
/// `SagaId`-keyed Merkle frontier: the signed streaming receipt + the sealed
/// manifest root + the billing/chunk counters + the escrow settlement (billed +
/// refund from the durable ledger) + the `OutletInvoked` event id the FSM's
/// off-mailbox seal task forwards to Commit-A.
///
/// On a replayed `CommitBStreamSettle` (this `SagaId` already sealed) the SAME
/// stored bytes are returned — byte-for-byte identical receipt, root, settlement,
/// and `outlet_invoked_event_id` — and the outlet is NOT re-invoked (the manifest
/// re-derives from the durable frontier prefix, never from re-execution).
#[derive(Debug)]
pub struct CommitBStreamSettleOutcome {
    /// The target's signed streaming receipt bytes (JCS of
    /// [`CrossContextOutletStreamReceipt`](scp_protocol::context::outlets::cross_context_saga::CrossContextOutletStreamReceipt)).
    pub receipt: Vec<u8>,
    /// The sealed RFC-6962 Merkle root (`frontier.root()`) — the
    /// `stream_manifest_hash` (`[0u8; 32]` for an honest empty/zero-chunk prefix).
    pub stream_manifest_hash: [u8; 32],
    /// Credit billed at seal-close, settled from the DURABLE ledger
    /// (`cost_per_chunk × billed_count` via `StreamEscrow::settle_at_close`) —
    /// ADR-061 seal step 3, NOT the in-memory `PumpEscrowGuard`. The FSM applies
    /// the refund against the invoker's escrow reservation.
    pub billed: scp_protocol::economy::types::Amount,
    /// Escrow refund at seal-close = `reserved − billed` (`settle_at_close`).
    /// Decoupled-release semantics (ADR-049 §3a(b)): the concurrency slot
    /// released at the Commit-transition; the escrow settles here.
    pub refund: scp_protocol::economy::types::Amount,
    /// The §5.4.5 billable-`Data`-chunk count sealed at close.
    pub billed_count: u32,
    /// Total chunks in the sealed manifest (`frontier.leaf_count()`).
    pub stream_chunk_count: u64,
    /// The `SagaId`-stable `OutletInvoked` event-log entry id.
    pub outlet_invoked_event_id: String,
    /// The complete close-time [`StreamSettlement`](crate::context::outlets::invoke::StreamSettlement)
    /// built by the handler from the DURABLE ledger (SCP-OUT-046): the escrow
    /// refund + billed capture + §7.3.8 cumulative-counter release. `Some` on the
    /// FIRST seal — the off-mailbox seal task applies it via
    /// `Supervisor::settle_outlet_stream_via_actor`
    /// (the actor handler CANNOT dispatch to its own mailbox — re-entrant
    /// deadlock — so the money movement runs off-mailbox). `None` on a REPLAY
    /// (the money already moved on the first settle; the seal task must NOT
    /// re-apply it). Boxed to keep the outcome small.
    pub settlement: Option<Box<crate::context::outlets::invoke::StreamSettlement>>,
    /// B's CURRENT spawn-generation at seal time (SCP-OUT-046). BOTH the normal
    /// seal task AND crash recovery settle against THIS seal-time generation (not
    /// the reserve-time generation): the seal just ran on this instance, so its
    /// generation is the one the off-mailbox settle must target to APPLY against
    /// the live hold. Using the reserve-time generation instead would falsely
    /// mismatch after a mid-stream respawn and strand the refund + counter release
    /// (the confused-deputy guard would drop a settlement meant for THIS instance).
    pub generation: u64,
}

/// Reply-channel type alias for [`SagaPhaseMessage::CommitBStreamSettle`].
pub type CommitBStreamSettleReply =
    oneshot::Sender<Result<CommitBStreamSettleOutcome, ContextError>>;

/// Reply payload for [`OutletsCommand::SettleOutletStream`] (SCP-OUT-046
/// CRITICAL settlement-atomicity). Carries the captured `PaymentReceipt` (if
/// any) plus whether the owned-state settlement actually LANDED.
#[derive(Debug)]
pub struct StreamSettleApplication {
    /// The §19.15.5 `PaymentReceipt` captured for the billed amount, or `None`
    /// (nothing billed / no adapter / capture failed / deferred).
    pub receipt: Option<scp_runtime_types::economy::adapter::PaymentReceipt>,
    /// `true` iff the matching-live-instance settlement applied — the escrow
    /// refund + §7.3.8 counter release landed AND (for a witness-bearing xctx
    /// settlement) `xctx_committed_stream_outputs[saga_id].settled` was flipped to
    /// `true` in the same Class-S persist. `false` means the settle was DEFERRED
    /// (generation mismatch / no resident actor): no owned state was touched and,
    /// for a witness-bearing settlement, NO capture ran either — the durable
    /// witness stays unsettled for crash recovery to complete exactly once.
    pub applied: bool,
}

/// Reply payload for [`SagaPhaseMessage::StreamSettleCheckWitness`] (SCP-OUT-046
/// CRITICAL; §17.16.4 crash recovery). READ-ONLY snapshot of the durable
/// streaming seal witness the keyless recovery sweep needs to decide how to
/// resolve a `Committing` streaming saga.
///
/// Modeled as an ENUM so illegal states are unrepresentable: only the
/// [`Unsettled`](Self::Unsettled) case carries the money settlement + generation +
/// A-leaf (they are meaningless when the witness is absent or already settled), so
/// there is no "present-but-no-generation" or "settled-with-a-pending-settlement"
/// combination to guard against, and no synthetic sentinel `generation: 0` on the
/// absent path.
#[derive(Debug)]
pub enum StreamWitnessRecoveryStatus {
    /// The `SagaId` is NOT durably captured in `xctx_committed_stream_outputs` —
    /// the seal-close never landed, OR the witness could not be read (send failure
    /// / non-resident target). Recovery treats this as unsealed → `NeedsRepair`
    /// with the escrow HELD for the key-bearing truncated close.
    Absent,
    /// The witness is durably captured AND its `settled` flag is set — the money
    /// move (escrow refund + §7.3.8 counter release) already landed on the first
    /// settle. Recovery resolves the journal `Committed` idempotently, moving no
    /// money.
    Settled,
    /// The witness is durably captured but NOT settled — B sealed, then crashed /
    /// was evicted in the seal→settle window, so the money move never ran.
    /// Recovery completes it KEYLESSLY (money ops need no signing key).
    Unsettled {
        /// B's CURRENT spawn-generation — the generation the recovery settlement
        /// must target so the confused-deputy guard admits it against the restored
        /// hold.
        generation: u64,
        /// The close-time [`StreamSettlement`](crate::context::outlets::invoke::StreamSettlement)
        /// rebuilt from the witness's durable fields — the money to move.
        settlement: Box<crate::context::outlets::invoke::StreamSettlement>,
        /// The A-side dual-log leaf reconstruction inputs (JCS receipt bytes +
        /// sealed root + counts + event id) — `Some` iff the stored receipt parses.
        /// Recovery records the `CrossContextOutletInvoked` leaf from this so the
        /// dual-log is completed even if the seal task crashed before recording it
        /// (SCP-OUT-046 #135; best-effort, convergent leaf).
        a_event: Option<Box<CommitBStreamSettleOutcome>>,
    },
}

/// Boxed field set for [`SagaPhaseMessage::PrepareBStreaming`] (ADR-061 seal
/// phase; spec §6.2.5). The unary §6.2.4 Prepare-B field set + the streaming
/// escrow-ledger inputs (`reserved` / `cost_per_chunk`), boxed into the message
/// variant so `ContextCommand` / the actor dispatch future stay under the
/// `clippy::large_enum_variant` / `clippy::large_futures` thresholds. The handler
/// destructures this to build a `PrepareBRequest` and stage the streaming slot.
#[derive(Debug)]
pub struct PrepareBStreamingFields {
    /// Caller context id (raw 32-byte digest).
    pub caller_context_id: [u8; 32],
    /// Target context id (raw 32-byte digest) — MUST equal B's own context.
    pub target_context_id: [u8; 32],
    /// Channel-authenticated caller DID (the confused-deputy re-bind audience).
    pub caller_did: scp_did::DID,
    /// Context-local outlet registration id (indexes B's own registry).
    pub outlet_registration_id: String,
    /// UCAN proof reference — an INDEX into B's own UCAN store, never the proof
    /// bytes. `None` for an ungated outlet.
    pub ucan_proof_id: Option<String>,
    /// The invocation input — validated against the outlet's registered schema
    /// specificity floor (spec §9.2.1); never journaled.
    pub input: serde_json::Value,
    /// Caller-asserted chain depth — advisory; the `+1` base for B's re-derived
    /// `recorded_chain_depth`.
    pub asserted_chain_depth: u8,
    /// Caller-asserted 16-byte envelope nonce — checked against B's TTL dedup
    /// cache, then staged on accept.
    pub asserted_nonce: [u8; 16],
    /// Caller-asserted send-time (ms) — used ONLY for the §9.14 skew check.
    pub asserted_timestamp_ms: u64,
    /// The channel-authenticated caller's ROLE in the caller context, resolved
    /// supervisor-side at initiation (NOT envelope-asserted).
    pub caller_source_role: Option<String>,
    /// Total escrow reserved at the Commit-transition (the debited hold cap);
    /// staged onto the durable ledger so the seal settles `reserved − billed`.
    pub reserved: scp_protocol::economy::types::Amount,
    /// The per-billable-`Data`-chunk price pinned at reservation; staged so the
    /// seal reconstructs the escrow from `(cost_per_chunk, reserved)`.
    pub cost_per_chunk: scp_protocol::economy::types::Amount,
    /// The stream `request_id` (SCP-OUT-046 settlement ledger) — staged so the
    /// seal's [`StreamSettlement`](crate::context::outlets::invoke::StreamSettlement)
    /// receipt + event provenance anchor to the id the pump billed.
    pub request_id: [u8; 16],
    /// The acceptance-time economic policy (raw, `Serialize`; the
    /// `EconomicPolicySnapshot` wrapper is not) — `None` for zero-cost / Query
    /// streams. Staged so the seal captures the billed `PaymentReceipt` for
    /// service rendered even if B is torn down mid-stream (SCP-OUT-046).
    pub economic_policy: Option<scp_protocol::economy::types::EconomicPolicy>,
}

/// The fields of [`SagaPhaseMessage::PrepareAStreaming`].
#[derive(Debug, Clone)]
pub struct PrepareAStreamingFields {
    /// Durable saga identifier, for the refusal's diagnostics.
    pub saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
    /// Caller DID — the channel-authenticated initiator.
    pub caller_did: scp_did::DID,
    /// Context-local outlet registration id being invoked at the target.
    pub outlet_registration_id: String,
    /// The invocation UCAN's proof id in the caller's store, if the
    /// invocation presents one.
    pub ucan_proof_id: Option<String>,
    /// The stream's open input, checked against the value caveats and
    /// `max_payload_bytes`.
    pub input: serde_json::Value,
}

/// Outcome of [`SagaPhaseMessage::PrepareAStreaming`].
#[derive(Debug)]
pub enum PrepareAStreamingOutcome {
    /// Every request layer admitted and the two outbound windows were
    /// consumed. `require_provenance` is the caller's
    /// `OutboundPolicy.require_provenance` (`true` when no policy is set).
    Admitted {
        /// Whether the seal task refuses a chunk whose signature does not
        /// verify with `SCP-SAGA-13072`.
        require_provenance: bool,
    },
    /// A request layer refused; carries the structural `SCP-SAGA-13xxx` code.
    Rejected(SagaReject),
}

/// See [`ContextCommand::SagaPhase`]. The per-phase messages the supervisor
/// FSM dispatches to a participant actor for a cross-context outlet-invocation
/// saga (spec §6.2.4). Each variant carries a typed `oneshot` reply.
///
/// Every arm has a real handler body AND is driven end-to-end by the supervisor
/// FSM: Prepare-A / Prepare-B, the split Commit
/// ([`Self::CommitBReserve`] / [`Self::CommitBSettle`] / [`Self::CommitA`]),
/// [`Self::Abort`], and [`Self::EmitDivergenceMarker`] are all dispatched by
/// `start_cross_context_outlet_invocation_saga`'s FSM over the two co-resident
/// participant actors. The dispatch `match` stays exhaustive so adding a phase
/// is a compile error.
pub enum SagaPhaseMessage {
    /// Prepare-A — runs on the LOCAL caller-context actor. Validates the
    /// caller holds `outlet:interface` and is in `OutboundPolicy.allowed_callers`,
    /// stages (not applies) the outbound rate-limit decrement + escrow
    /// reservation of the outlet's REGISTERED per-invocation cost (resolved from
    /// the caller's economy policy / outlet registry by
    /// `reserve_outlet_economy`,
    /// NOT any caller-asserted value), persists Class-S fail-closed, and replies
    /// the `Send` reservation handles.
    PrepareA {
        /// Durable saga identifier (the `xctx_caller_reservations` key). The
        /// caller-side Prepare-A stages a durable reversal record under this id
        /// so a `PreparingB`-window crash recovery (`Abort { None }`, keyed by
        /// the same `SagaId`) can reverse the reservation without the in-memory
        /// carrier (spec §6.2.4 "Reservation release on every terminal path").
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// Caller context id (raw 32-byte digest) — the actor's own context.
        caller_context_id: [u8; 32],
        /// Caller DID — the channel-authenticated initiator (spec §6.2.4
        /// "Caller authentication"; the supervisor binds this, not the
        /// envelope).
        caller_did: scp_did::DID,
        /// Context-local outlet registration id being invoked at the target.
        outlet_registration_id: String,
        /// The invocation UCAN's proof id in the caller's store, if the
        /// invocation presents one. Prepare-A checks the attenuation of every
        /// edge of its chain and reads its `nb` caveats for the invocation
        /// guard (spec §6.2.4 "Prepare").
        ucan_proof_id: Option<String>,
        /// The invocation input the guard checks (value caveats and
        /// `max_payload_bytes`).
        input: serde_json::Value,
        /// Oneshot reply channel. A §6.2.4 policy reject rides
        /// `Ok(PrepareAOutcome::Rejected(SagaReject))` (carrying the structural
        /// `SCP-SAGA-13xxx` code); the `Err(ContextError)` channel carries only
        /// codeless mailbox / Class-S-persist failures.
        reply: oneshot::Sender<Result<PrepareAOutcome, ContextError>>,
    },
    /// Prepare-A of the streaming saga — runs on the LOCAL caller-context
    /// actor before the target reserves the stream escrow (spec 06 §6.2.0.1
    /// "Size and provenance checks", the streaming paragraph). Checks that the
    /// caller holds `outlet:interface`, runs the invocation guard's request
    /// layers (the presenting token's caveat time-box and value checks, the
    /// `OutboundPolicy`: `allowed_callers`, both §6.2.0.2 windows and
    /// `max_payload_bytes`), consumes the two windows only once the guard
    /// admits, and replies the caller's `require_provenance` for the seal
    /// task. It reserves no escrow: the stream escrow and the caveat counters
    /// are reserved by the target at open.
    PrepareAStreaming {
        /// The caller-side request fields, boxed to keep this variant small.
        fields: Box<PrepareAStreamingFields>,
        /// Oneshot reply channel. A policy refusal rides
        /// `Ok(PrepareAStreamingOutcome::Rejected(SagaReject))`; the
        /// `Err(ContextError)` channel carries only mailbox and persist
        /// failures.
        reply: oneshot::Sender<Result<PrepareAStreamingOutcome, ContextError>>,
    },
    /// Prepare-B — runs on the LOCAL target-context actor. Resolves the UCAN
    /// proof and re-runs §7 validation re-bound to `caller_did` +
    /// `outlet_registration_id` (confused-deputy defense), validates inbound
    /// policy / schema-specificity floor / target-context binding / freshness /
    /// chain-depth, captures B-controlled provenance, stages the eight-field
    /// prepared into `saga_pending`, persists Class-S fail-closed, and replies.
    PrepareB {
        /// Durable saga identifier (the `saga_pending` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// Caller context id (raw 32-byte digest).
        caller_context_id: [u8; 32],
        /// Target context id (raw 32-byte digest) — MUST equal B's own context
        /// (spec §6.2.4 "Target-context binding").
        target_context_id: [u8; 32],
        /// Channel-authenticated caller DID (spec §6.2.4 "Caller
        /// authentication"). The confused-deputy re-bind audience.
        caller_did: scp_did::DID,
        /// Context-local outlet registration id (indexes B's own registry).
        outlet_registration_id: String,
        /// UCAN proof reference — an INDEX into B's own UCAN store, never the
        /// proof bytes (spec §6.2.4 normative (1)). `None` for an ungated outlet.
        ucan_proof_id: Option<String>,
        /// The invocation input — validated against the outlet's registered
        /// schema specificity floor (spec §9.2.1); never journaled.
        input: serde_json::Value,
        /// Caller-asserted chain depth — advisory/untrusted; used only for the
        /// `>= max_chain_depth` reject and as the `+1` base for B's re-derived
        /// `recorded_chain_depth` (spec §6.2.4 "Chain-depth enforcement").
        asserted_chain_depth: u8,
        /// Caller-asserted 16-byte envelope nonce — checked against B's TTL
        /// dedup cache, then staged on accept (spec §6.2.4 "Freshness").
        asserted_nonce: [u8; 16],
        /// Caller-asserted send-time (ms) — used ONLY for the §9.14 skew
        /// freshness check, never recorded (spec §6.2.4 "Recorded timestamp").
        asserted_timestamp_ms: u64,
        /// The channel-authenticated caller's ROLE in the caller context,
        /// resolved supervisor-side at initiation (NOT envelope-asserted). B
        /// enforces `InboundPolicy.allowed_source_roles` against this real role
        /// (spec §6.2.4 "Caller authentication" + InboundPolicy "source role").
        /// `None` ⇒ no explicit role assignment.
        caller_source_role: Option<String>,
        /// Oneshot reply channel. A §6.2.4 policy reject rides
        /// `Ok(PrepareBOutcome::Rejected(SagaReject))` (carrying the structural
        /// `SCP-SAGA-13xxx` code); the `Err(ContextError)` channel carries only
        /// codeless mailbox / Class-S-persist failures.
        reply: oneshot::Sender<Result<PrepareBOutcome, ContextError>>,
    },
    /// Commit-B (reserve half) — runs on the LOCAL target-context actor. The
    /// FIRST of the two Commit-B round-trips (spec §6.2.4 "Commit", split per
    /// ADR-049 §3: the non-`Send` executor cannot cross the mailbox, so it runs
    /// supervisor-side BETWEEN this reserve and the [`Self::CommitBSettle`]).
    ///
    /// Confirms the staged prepared + session reservation are present for this
    /// `SagaId`. Idempotency (§6.2.4 / §17.16.4): if this `SagaId`'s output was
    /// already captured (a replayed Commit), it replies
    /// [`CommitBReserveOutcome::AlreadyCommitted`] with the STORED output +
    /// receipt + event id and the FSM skips the executor — the outlet is NEVER
    /// re-invoked. Otherwise it replies [`CommitBReserveOutcome::ReadyToExecute`]
    /// and the FSM runs the executor, then calls [`Self::CommitBSettle`].
    ///
    /// Read-only — performs no mutation, so no Class-S persist here.
    CommitBReserve {
        /// Durable saga identifier (the `saga_pending` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// Oneshot reply channel. See [`CommitBReserveReply`].
        reply: CommitBReserveReply,
    },
    /// Commit-B (settle half) — runs on the LOCAL target-context actor. The
    /// SECOND of the two Commit-B round-trips (spec §6.2.4 "Commit", target
    /// side), called by the FSM with the executor's captured output.
    ///
    /// Durably captures the output keyed by `SagaId` (so a later replay
    /// re-emits it), `SagaId`-idempotently appends `OutletInvoked` → a stable
    /// `outlet_invoked_event_id`, signs the
    /// [`CrossContextOutletReceipt`](scp_protocol::context::outlets::CrossContextOutletReceipt)
    /// over the
    /// staged `recorded_nonce` / `recorded_chain_depth` / `recorded_timestamp_ms`
    /// plus `output_hash` plus the event id through `target_signer`, Class-S
    /// sync-persists fail-closed, and replies the receipt + output bytes. A
    /// replayed `CommitBSettle` (output already captured) re-emits the stored
    /// bytes verbatim and does NOT re-append or re-sign.
    CommitBSettle {
        /// Durable saga identifier.
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The outlet executor's captured output bytes (the FSM ran the executor
        /// supervisor-side between reserve and settle). Hashed into the
        /// receipt's `output_hash` and carried as the receipt's JCS output.
        output_bytes: Vec<u8>,
        /// The signer for the target context's Active Signing Key (§6.2.4
        /// receipt signing). The actor holds no key (ADR-049): the FSM passes
        /// the signer authorized for `target_context_id` per call, and the
        /// receipt is signed through it inside the turn (Decision 7a).
        target_signer: crate::context::actor::signer::CommandSigner,
        /// The caller interface's `OutboundPolicy.require_provenance`, from
        /// Prepare-A: when set, the target verifies the receipt it signed
        /// before it captures or appends anything.
        require_provenance: bool,
        /// Oneshot reply channel. See [`CommitBSettleReply`].
        reply: CommitBSettleReply,
    },
    /// Commit-A — runs on the LOCAL caller-context actor. Settles the escrow
    /// reservation (§19.2.2), applies the staged outbound rate-limit decrement,
    /// and records `CrossContextOutletInvoked` referencing the target ctx id + the
    /// same `nonce` (spec §6.2.4 "Commit", caller side / "Dual event-log
    /// recording"). Class-S sync-persists fail-closed. Idempotent by `SagaId`:
    /// a replay re-acks without re-settling or re-appending.
    CommitA {
        /// Durable saga identifier.
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The caller-side escrow + outbound-rate-limit reservation staged at
        /// Prepare-A and held by the FSM across the saga. Commit-A settles
        /// (captures) it. Boxed to keep the variant size uniform under
        /// `clippy::large_enum_variant`. The `#[must_use]` carrier's drop guard
        /// releases on every terminal non-commit path; Commit-A consumes it.
        reservation: Box<PreparedAFields>,
        /// Caller context id (raw 32-byte digest) — the actor's own context;
        /// the `CrossContextOutletInvoked` actor field.
        caller_context_id: [u8; 32],
        /// Caller DID — the channel-authenticated initiator (the event actor).
        caller_did: scp_did::DID,
        /// Target context id (raw 32-byte digest) — referenced by the
        /// `CrossContextOutletInvoked` record so an auditor can join it to B's log.
        target_context_id: [u8; 32],
        /// The 16-byte correlation nonce — the SAME nonce B staged into
        /// `OutletInvoked`; the join key between the two records (§6.2.4 "Dual
        /// event-log recording").
        nonce: [u8; 16],
        /// The target's signed receipt bytes captured at Commit-B.
        receipt: Vec<u8>,
        /// The target's captured outlet output bytes.
        output_bytes: Vec<u8>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Commit-A witness check — runs on the LOCAL caller-context actor. READ-ONLY
    /// (no mutation, no Class-S persist): reports whether this `SagaId` is already
    /// recorded in `xctx_committed_invocations` (the durable Commit-A idempotency
    /// witness). The FSM uses it to re-drive a Commit-A whose reply was lost AFTER
    /// the handler durably committed: the held Prepare-A reservation is gone (the
    /// command was delivered, the actor consumed the ticket), so a retry cannot
    /// re-send `CommitA` — but the witness lets the FSM resolve the saga to
    /// `Committed` instead of a spurious `NeedsRepair` (spec §17.16.4 "A re-acks
    /// its `CrossContextOutletInvoked` … as a no-op"; the witness IS that re-ack).
    CommitACheckWitness {
        /// Durable saga identifier (the `xctx_committed_invocations` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// Oneshot reply: `true` iff Commit-A is durably recorded for this saga.
        reply: oneshot::Sender<Result<bool, ContextError>>,
    },
    /// Abort — runs on EITHER side's local actor. RAII-releases the staged
    /// reservations (escrow / outbound-RL on A — carried back via
    /// `reservation`; outlet-session on B — the staged `saga_pending` slot), clears
    /// the saga slot, Class-S sync-persists fail-closed, and acks. Idempotent
    /// no-op if the saga is already terminal (slot absent and no reservation).
    Abort {
        /// Durable saga identifier.
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// On the CALLER (A) side, the staged escrow + outbound-RL reservation
        /// the FSM holds, handed back so Abort can RAII-release it (rollback
        /// path). `None` on the TARGET (B) side, whose staged reservation lives
        /// in `saga_pending` (the outlet-session reservation is released by
        /// clearing the slot — B stages no `OutletEconomyTicket` at Prepare-B).
        /// Boxed under `clippy::large_enum_variant`.
        reservation: Option<Box<PreparedAFields>>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Emit a signed `CrossContextDivergenceMarker` on a `NeedsRepair`
    /// outcome (spec §6.2.4 "Dual event-log recording") into the LOCAL event
    /// log. Used by the FSM (slice 6) when the two sides diverge. The actor
    /// holds no key, so the emitting side's Active Signing Key is passed
    /// per-call.
    EmitDivergenceMarker {
        /// Durable saga identifier.
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The 16-byte correlation nonce joining the two event-log records.
        nonce: [u8; 16],
        /// Which side committed (caller or target).
        committed_side: scp_protocol::context::outlets::cross_context_saga::CommittedSide,
        /// The committed-side event id.
        committed_event_id: String,
        /// CONVERGENT committer-assigned leaf timestamp (seconds) for the
        /// divergence-marker leaf: B's staged `recorded_timestamp_ms / 1000` —
        /// the same convergent instant the committed-side `OutletInvoked` leaf
        /// carries (spec §6.2.4 *Recorded timestamp*). Passed per-call so the
        /// marker leaf is byte-identical across honest members (§9.9.3), never a
        /// per-member actor-local clock read.
        committed_timestamp_secs: u64,
        /// The signer for the local (emitting) side's Active Signing Key. The
        /// actor holds no key (ADR-049); the FSM passes the signer authorized
        /// for this context per call (Decision 7a).
        signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Append one emitted stream chunk to the durable `SagaId`-keyed Merkle
    /// frontier (ADR-061 seal phase; spec §6.2.5 streaming saga). Runs on the
    /// LOCAL target (B) actor. Sent by the FSM's off-mailbox seal task per
    /// forwarded chunk (coalesced batching permitted) so the durable capture is
    /// a **replay snapshot** the seal at stream-close reads to finalize
    /// `stream_manifest_hash` — an O(log n) frontier, NEVER the payload set.
    ///
    /// Folds `chunk` into the staged
    /// [`CrossContextStreamingOutletInvocationPrepared`](crate::context::supervisor::saga_prepared_state::CrossContextStreamingOutletInvocationPrepared)
    /// `frontier` and advances the billable-chunk counter + durable credit
    /// ledger, then Class-S sync-persists **KEEP** (ADR-061: the per-chunk credit
    /// is Class-S monotonic — a durably-recorded chunk must never un-record on a
    /// coalesce crash). It NEVER two-phase-commits (AC8): no Prepare/Commit per
    /// chunk. Idempotent no-op if the saga already sealed (its slot is gone and
    /// the committed witness is present) or was aborted (slot absent).
    StreamCaptureAppend {
        /// Durable saga identifier (the `saga_pending` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The emitted operator-signed chunk to fold into the durable frontier.
        /// The seal task pushes exactly what B's pump emitted (already dropping
        /// above-cancel-ack `Data` chunks), so the unbounded-ceiling frontier
        /// yields the correct §5.4.5 billable count. BOXED to keep this variant
        /// small (`OutletStreamChunk` embeds a `serde_json::Value` payload) so
        /// `ContextCommand` / the actor dispatch future stay under the
        /// `clippy::large_enum_variant` / `large_futures` thresholds.
        chunk: Box<scp_protocol::context::outlets::stream::OutletStreamChunk>,
        /// Oneshot reply channel — `Ok(())` once the chunk is durably folded (or
        /// on the idempotent no-op paths).
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Seal the streaming saga at stream-close (ADR-061 seal phase; spec §6.2.5
    /// streaming saga). Runs on the LOCAL target (B) actor. Sent ONCE by the
    /// FSM's off-mailbox seal task at the terminal chunk.
    ///
    /// Finalizes `stream_manifest_hash = frontier.root()` (the REAL 32-byte root,
    /// never `[0u8; 32]`) from the durable `SagaId`-keyed frontier, settles the
    /// escrow from the durable ledger (`settle_at_close` → refund = reserved −
    /// billed), signs the
    /// [`CrossContextOutletStreamReceipt`](scp_protocol::context::outlets::cross_context_saga::CrossContextOutletStreamReceipt)
    /// (`SCP-XCTX-STREAM-RECEIPT-V1`, SCP-OUT-043) over the staged
    /// `recorded_nonce` / `recorded_chain_depth` / `recorded_timestamp_ms` + the
    /// root + the `SagaId`-stable event id, appends the B-side `OutletInvoked`
    /// (real root, `chunks_billed = frontier.billed_count()`,
    /// `stream_chunk_count = frontier.leaf_count()`), durably captures the
    /// [`CommittedStreamingOutletInvocation`](crate::context::supervisor::saga_prepared_state::CommittedStreamingOutletInvocation)
    /// witness keyed by `SagaId` (AC7 replay witness), clears the staged slot, and
    /// Class-S sync-persists fail-closed. A replay (this `SagaId` already sealed)
    /// re-emits the stored receipt + root + settlement verbatim and does NOT
    /// re-append or re-sign. This is the ONLY commit — commit ONCE over the
    /// bounded root (AC8).
    CommitBStreamSettle {
        /// Durable saga identifier.
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The stream's §5.4.5 terminal status, recorded into the B-side
        /// `OutletInvoked` event (Ok / Error / Cancelled).
        terminal_status: scp_protocol::context::outlets::stream::StreamTerminalStatus,
        /// The pinned cancel-ack sequence if an `OutletCancel` closed the stream,
        /// else `None`. Recorded for audit; the durable frontier already reflects
        /// the cancel-ack billing boundary because the seal task never pushes an
        /// above-ceiling chunk (the pump drops them before emission).
        cancel_ack_seq: Option<u64>,
        /// The signer for the target context's Active Signing Key (§6.2.5
        /// receipt signing). The actor holds no key (ADR-049): the FSM passes
        /// the signer authorized for `target_context_id` per call (Decision 7a).
        target_signer: crate::context::actor::signer::CommandSigner,
        /// Oneshot reply channel. See [`CommitBStreamSettleReply`].
        reply: CommitBStreamSettleReply,
    },
    /// Prepare-B (streaming) — the streaming-saga sibling of [`Self::PrepareB`]
    /// (ADR-061 seal phase; spec §6.2.5 streaming saga). Runs on the LOCAL
    /// target (B) actor. Re-runs the IDENTICAL §6.2.4 Prepare-B validation gate
    /// (`run_prepare_b_checks` + the inbound §6.2.0.2 rate consume), captures the
    /// same B-controlled provenance (`recorded_timestamp_ms` / `recorded_nonce` /
    /// `recorded_chain_depth`), but STAGES a
    /// [`SagaPreparedState::CrossContextStreamingOutletInvocation`](crate::context::supervisor::saga_prepared_state::SagaPreparedState::CrossContextStreamingOutletInvocation)
    /// slot (empty `MerkleFrontier::new()` + the pinned escrow ledger
    /// `reserved`/`cost_per_chunk`, zeroed `billed`/`billed_count`, unbounded
    /// cancel-ack ceiling) instead of the unary eight-field projection. Persists
    /// Class-S fail-closed via the SAME keep-nonce/restore-slot split as
    /// [`Self::PrepareB`] and replies [`PrepareBOutcome`]. The staged frontier is
    /// the durable, `SagaId`-keyed capture the off-mailbox seal task folds chunks
    /// into ([`Self::StreamCaptureAppend`]) and seals at close
    /// ([`Self::CommitBStreamSettle`]).
    PrepareBStreaming {
        /// Durable saga identifier (the `saga_pending` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The boxed §6.2.4 Prepare-B field set + the streaming escrow ledger
        /// inputs. BOXED to keep this variant small so `ContextCommand` and the
        /// actor dispatch future stay under the `clippy::large_enum_variant` /
        /// `clippy::large_futures` thresholds (same discipline as the other large
        /// saga payloads in this enum).
        fields: Box<PrepareBStreamingFields>,
        /// Oneshot reply channel. A §6.2.4 policy reject rides
        /// `Ok(PrepareBOutcome::Rejected(SagaReject))`; the `Err(ContextError)`
        /// channel carries only codeless mailbox / Class-S-persist failures.
        reply: oneshot::Sender<Result<PrepareBOutcome, ContextError>>,
    },
    /// Streaming-saga seal witness check (ADR-061 seal phase; §17.16.4 crash
    /// recovery). Runs on the LOCAL target (B) actor. READ-ONLY (no mutation, no
    /// Class-S persist): reports whether this `SagaId` is already recorded in
    /// `xctx_committed_stream_outputs` (the durable seal-close idempotency
    /// witness). The streaming sibling of [`Self::CommitACheckWitness`]: the
    /// autonomous, key-less crash-recovery sweep
    /// ([`Supervisor::recover_committing_entry`](crate::context::supervisor::Supervisor))
    /// uses it to distinguish an already-sealed streaming saga (witness present ⇒
    /// resolve `Committed` without a signing key) from one that only has a
    /// durable prefix (witness absent ⇒ the truncated close needs the target's
    /// Active Signing Key, supplied at the key-bearing recovery surface).
    StreamSettleCheckWitness {
        /// Durable saga identifier (the `xctx_committed_stream_outputs` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// Oneshot reply: the durable witness recovery status (present / settled /
        /// rebuilt settlement / A-side leaf inputs), READ-ONLY.
        reply: oneshot::Sender<Result<StreamWitnessRecoveryStatus, ContextError>>,
    },
    /// Stage the §7.3.8 cumulative-counter reserve into the durable streaming
    /// prepared slot (ADR-061 seal phase; SCP-OUT-046). Runs on the LOCAL target
    /// (B) actor. Sent by the streaming-saga driver at the Commit-transition,
    /// AFTER `open_stream_session` commits the counter CAS (the reserved amount is
    /// computed inside the open's final gate, so it is not known at Prepare-B).
    ///
    /// Folds `amount_cumulative_reserved` / `reserved_chunks` / `ucan_cid` into
    /// the staged
    /// [`CrossContextStreamingOutletInvocationPrepared`](crate::context::supervisor::saga_prepared_state::CrossContextStreamingOutletInvocationPrepared)
    /// slot, then Class-S sync-persists **KEEP** (the counter release is a
    /// durable settlement input the seal + crash recovery read). Idempotent no-op
    /// if the saga already sealed / aborted (slot gone).
    StreamStageCounterReserve {
        /// Durable saga identifier (the `saga_pending` key).
        saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId,
        /// The §7.3.8 worst-case cumulative amount reserved at open.
        amount_cumulative_reserved: u64,
        /// The invoker-declared `estimated_chunk_count` (diagnostics only).
        reserved_chunks: u32,
        /// The opening UCAN CID — the cumulative counter's key.
        ucan_cid: String,
        /// Oneshot reply — `Ok(())` once durably folded (or on the idempotent
        /// no-op path).
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

/// See [`ContextCommand::LifecycleControl`]. The supervisor's suspend /
/// resume / shutdown path sends these; real variants land with the
/// BridgeInstance integration in ADR-049 §15. Commit 6 only carries the
/// two Pause / PersistSync variants that the
/// `BridgeInstanceCore` (in `scp_ffi_common::bridge_instance`)'s
/// default `suspend()` body calls, plus the terminal `Shutdown`.
pub enum LifecycleControlCommand {
    /// Supervisor asks the actor to quiesce: refuse new external
    /// commands but continue processing the current dispatch and any
    /// in-flight persists. The actor replies once the current dispatch
    /// finishes.
    Pause {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Supervisor asks the actor to synchronously flush its coalesced
    /// persist buffer. The actor replies once the snapshot write has
    /// durably completed.
    PersistSync {
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Terminal command — the actor's dispatch loop exits after
    /// processing. `biased;` ordering in the `select!` guarantees this
    /// variant is dispatched before any timer or persistence arm fires
    /// on the same poll.
    Shutdown {
        /// Oneshot reply channel. The handler sends `Ok(())` during
        /// dispatch, before the run loop's post-loop drain persists dirty
        /// state, so the ack does not mean the final write landed; a caller
        /// that needs that order uses `ContextActorHandle::shutdown_and_await_exit`.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
    /// Test-only fault-injection seam (ADR-049 §10 watchdog tests). The
    /// actor's dispatch loop turns this into a `panic!(sentinel)` so the
    /// supervisor watchdog's crash/poison/respawn + payload-redaction paths
    /// can be exercised deterministically. Gated behind the `testing`
    /// feature so it never exists in a production build, and handled in the
    /// actor's `dispatch_state` (in `actor/mod.rs`) — NOT in any
    /// `handlers/*.rs` module, so the handler panic-ban gate stays green.
    #[cfg(feature = "testing")]
    TestInducePanic {
        /// Sentinel string interpolated into the induced panic message. A
        /// security test asserts this sentinel NEVER appears in the
        /// watchdog's log output (the payload is intentionally discarded).
        sentinel: String,
    },
    /// Terminal command — the supervisor asks this actor to make way for
    /// an imported context with the same id. Running on its own owned
    /// `PerContextState`, the actor checks it is replaceable (lifecycle
    /// state `Closing | Closed | Expired | Tombstoned` — NEVER overwrite
    /// a live context), then validate/merges the incoming export's
    /// verified per-sender MLS floors (§23.17 Inv 3/4) into the
    /// Supervisor-owned registry. On success it transitions
    /// its own lifecycle to a terminal claim and the dispatch loop exits,
    /// so the supervisor can despawn it and spawn the imported state.
    /// Because each actor processes one command at a time, this is the
    /// serialization point the legacy `write_lock`-guarded import gate
    /// provided.
    PrepareForReplace {
        /// The incoming export's Class-M floors, taken from the
        /// `VerifiedRestoredCrypto` import built after verifying the group's
        /// `0xFF02` binding (spec 05 §5.13.3). Only that verified value
        /// yields a `VerifiedFloors`, so this gate cannot run on an
        /// unverified group. Empty for a keyless export.
        floors: crate::context::restored_crypto::VerifiedFloors,
        /// `Ok(())` iff the context was replaceable AND crypto teardown +
        /// epoch-floor validate/merge succeeded. On failure the actor stays
        /// live (no terminal claim) and surfaces the reason: `MembershipFailed`
        /// (live / already-claimed by a prior `PrepareForReplace`),
        /// `SnapshotFloorRegression` (the §23.17 replay-guard rejection — a
        /// per-sender epoch floor regressed; the import caller MUST propagate
        /// it, never route it to a recovery/re-restore path), or
        /// `CryptoFailed` (the floor merge overshot). The
        /// supervisor-side `dispatch_prepare_for_replace` additionally maps a
        /// dropped reply / unreachable actor to `ContextNotRegistered` — the
        /// ONLY error the import caller treats as a stale-handle retry.
        reply: oneshot::Sender<Result<(), ContextError>>,
    },
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

impl ContextCommand {
    /// Internal: whether this variant is the terminal
    /// [`LifecycleControlCommand::Shutdown`]. Used by the actor's
    /// dispatch loop to decide when to exit after dispatching.
    #[must_use]
    pub const fn is_shutdown(&self) -> bool {
        matches!(
            self,
            Self::LifecycleControl(LifecycleControlCommand::Shutdown { .. })
        )
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Classified result of delivering one incoming envelope (§9.9.2).
///
/// Replaces the prior `Option<(Vec<u8>, String)>` return so the receive path
/// can distinguish three outcomes that callers must treat differently:
///
/// - [`DeliverOutcome::Application`] — a decrypted user message; the bridge
///   forwards `(plaintext, sender_did)` to the language binding's receive
///   channel.
/// - [`DeliverOutcome::Heartbeat`] — a suppression-detection heartbeat
///   (§9.9.2); processed internally, never surfaced as content, and the
///   bridge records it against the transport-layer `HeartbeatMonitor` to keep
///   the gap-detection baseline fresh. Distinct from `Handled` precisely so
///   the bridge knows to call `record_heartbeat_received`.
/// - [`DeliverOutcome::Handled`] — any other internally-processed message
///   (MLS Commit/Proposal, consistency checkpoint, pseudonym announcement, or
///   an out-of-order arrival buffered for later); no plaintext to surface and
///   nothing for the bridge to do.
#[derive(Debug)]
pub enum DeliverOutcome {
    /// Decrypted application message: `(plaintext, sender_did)`.
    Application((Vec<u8>, String)),
    /// A suppression-detection heartbeat was received and processed (§9.9.2).
    Heartbeat,
    /// An internal protocol message was processed; nothing to surface.
    Handled,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn shutdown_variant_is_shutdown() {
        let (tx, _rx) = oneshot::channel();
        let cmd = ContextCommand::LifecycleControl(LifecycleControlCommand::Shutdown { reply: tx });
        assert!(cmd.is_shutdown());
    }

    #[test]
    fn non_shutdown_variants_are_not_shutdown() {
        let (tx, _rx) = oneshot::channel();
        let cmd = ContextCommand::LifecycleControl(LifecycleControlCommand::Pause { reply: tx });
        assert!(!cmd.is_shutdown());

        let (tx, _rx) = oneshot::channel();
        let cmd = ContextCommand::Queries(QueriesCommand::MemberCount {
            context_id: "ctx".to_owned(),
            reply: tx,
        });
        assert!(!cmd.is_shutdown());
    }
}
