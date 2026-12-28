//! The single-threaded SCP participant driver.
//!
//! [`ScpClient`] is the in-tab participant: a per-context state map accessed
//! synchronously, with op methods that sequence the shared `scp-mls` /
//! `scp-protocol` / `scp-event-log` logic. It restores the deleted WASM
//! bridge's proven *shape* (a per-context state map, op methods named
//! `create_context` / `generate_key_package_for_join` / `add_member` /
//! `join_context_encrypted` / `send_message` / `receive_message` /
//! `drain_events` / `close_context`, and a pull-based event model) while
//! calling shared protocol code for every body.
//!
//! Single-threaded throughout: no tokio, no actors. The driver owns its
//! participant state by `&mut self`. One task runs beside it: the node-list
//! refresh cadence (`09-security-model.md` §9.6.3 "The fetch"), which the
//! injected [`crate::NodeListTimer`] spawns on the embedder's task queue,
//! which touches only the node-list reader and the node inbox, and which
//! ends when the client is dropped. A browser runs one of these per tab.
//!
//! # Scope fence (ADR-057)
//!
//! Participant message path ONLY: create / generate-key-package / add-member /
//! join / send / receive-decrypt / process-commit / close, plus the event-log
//! leaves for those events. No economy, governance voting, broadcast hosting,
//! cross-context saga coordination, outlets, discovery, or UCAN minting — those
//! require always-on hosts and live node-side. The fence is enforced
//! mechanically by the crate's dependency set (no `scp-runtime` /
//! `scp-identity` / `tokio`).

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use openmls::prelude::KeyPackageBundle;
use scp_clock::Clock;
use scp_event_log::{Event, EventType};
use scp_mls::group::{
    add_member_with_convergent_timestamp, create_group, destroy_group, generate_key_package,
    join_group_from_bytes,
};
use scp_mls::{
    InMemoryMlsProvider, LeafSigner, MlsError, ScpCredential, restore_pending_join,
    serialize_pending_join,
};
use scp_protocol::context::context_routing_id;
use scp_protocol::context::membership::ContextEvent;
use scp_protocol::context::pseudonym::{
    PSEUDONYM_ANNOUNCEMENT_TAG, PseudonymAnnouncement, PseudonymAnnouncementDecision,
    classify_pseudonym_announcement, is_pseudonym_announcement_payload,
};
use scp_protocol::crypto::sender_keys::generate_wrapping_keypair;
use scp_protocol::envelope::outer::{BlobTtl, OuterEnvelope};
#[cfg(any(test, feature = "testing"))]
use scp_protocol::node::NodeListPointer;
use scp_protocol::node::{AcceptedNodeList, Refresh};
use scp_relay_client::{ClientMessage, NodeEvent, RelayMessage};
use serde::{Deserialize, Serialize};
use tls_codec::Serialize as TlsSerialize;
use zeroize::Zeroizing;

use crate::catch_up::{CatchUp, OWED_WALK_RETRY, PageAnswer, hex_routing_id};
use crate::context::PerContextState;
use crate::crypto_state::{ContextCryptoState, Inbound, RecvChannel, SenderKeyDistribution};
use crate::error::ClientError;
use crate::node_list::{
    NodeInbox, NodeListReader, NodeListReaderConfig, NodeListReading, NodeListTimer, NodePageError,
    NodeSocketId, NodeSocketPort, NodeSocketSource, NodeSocketSourceConfig, cadence,
};
use crate::relay_sink::RelaySink;
use crate::signer::Signer;
use crate::snapshot::ContextSnapshot;
use crate::storage::{Claim, PutIf, Storage, revision};
use scp_relay_client::relay_error_text;

/// Pending join material a prospective member retains between generating its
/// `KeyPackage` and processing the resulting Welcome.
///
/// `generate_key_package` produces a `(bundle, signer, provider)` triple; the
/// public `KeyPackage` (serialized) is handed to the adder, but the matching
/// private `signer` + `provider` MUST be retained by the joiner to process the
/// Welcome. This struct holds that retained half, keyed by context id on the
/// client.
struct PendingJoin {
    signer: LeafSigner,
    provider: InMemoryMlsProvider,
    /// The stable wrapping public key embedded in this join's published
    /// `KeyPackage` leaf (§9.16.1). Adopted into the joined context's crypto state
    /// so the key peers HPKE-seal sender keys to matches the one this member can
    /// HPKE-open with. A 65-byte uncompressed DHKEM(P-256) point (§9.5).
    wrapping_public: scp_protocol::crypto::hpke::p256::P256Point,
    /// The matching wrapping secret. Zeroized on drop.
    wrapping_secret: Zeroizing<[u8; 32]>,
}

/// The persisted form of a pending join: the `scp-mls` pending-join blob plus the
/// stable wrapping keypair this member published in its `KeyPackage` leaf.
///
/// The wrapping keypair MUST survive a tab-reopen-mid-join, or the completed join
/// would install a *different* wrapping key than the one peers already HPKE-seal
/// to (from the published `KeyPackage`), and the joiner could never open their
/// distributions. The `scp-mls` pending blob (its own `MessagePack`) is embedded
/// verbatim so no `scp-mls` API change is needed.
#[derive(Serialize, Deserialize)]
struct PersistedPendingJoin {
    /// The `scp-mls` `serialize_pending_join` blob (provider + signer + bindings).
    /// Held in [`Zeroizing`] because it carries the signer's private key and the
    /// `KeyPackage`'s private init and encryption keys: it is wiped when the
    /// record drops (security model spec §9.15 step 2). zeroize's `serde`
    /// feature encodes it as the plain byte sequence a `Vec<u8>` field encodes as.
    mls_blob: Zeroizing<Vec<u8>>,
    /// The published wrapping public key: a 65-byte uncompressed DHKEM(P-256)
    /// point (§9.5). Decoding rejects any other length; restore checks it
    /// against the secret.
    wrapping_public: scp_protocol::crypto::hpke::p256::P256Point,
    /// The matching 32-byte P-256 wrapping scalar, wiped when the record drops;
    /// it encodes as the plain array a `[u8; 32]` field encodes as.
    wrapping_secret: Zeroizing<[u8; 32]>,
}

impl Drop for PersistedPendingJoin {
    fn drop(&mut self) {
        // Exists only as a move guard: `wrapping_secret` is inline, so restore must
        // `mem::take` it, which zeroes its slot, and a partial move out is a
        // compile error (E0509). Every field wipes itself through its type.
    }
}

#[expect(drop_bounds, reason = "asserts the E0509 move guard")]
const _: fn() = || {
    const fn guard<T: Drop>() {}
    guard::<PersistedPendingJoin>();
};

// Security-model spec §9.18.7: the adder's minimum remaining KeyPackage
// lifetime covers the relay maximum blob TTL plus the lifetime margin, so an
// add-Commit that the adder publishes when it checks the KeyPackage, and that
// a receiver processes when an SCP relay delivers it within its retention,
// carries no KeyPackage expired under that receiver's clock while the
// receiver's clock runs at most one hour ahead of the adder's. §9.7.1 states
// every condition under which openmls's receive-side wall-clock `Lifetime`
// check still refuses the Commit, including delays that add up. This crate
// sees both scp-mls and scp-relay-client. `u64::from` is not const, so the widening is `as`.
const _: () = assert!(
    scp_mls::KEY_PACKAGE_MIN_REMAINING_LIFETIME_SECS
        >= scp_relay_client::MAX_BLOB_TTL as u64 + scp_mls::KEY_PACKAGE_LIFETIME_MARGIN_SECS
);

/// The result of adding a member: the wire bytes the driver must distribute.
///
/// `commit` goes to all *existing* members. They apply it via
/// [`ScpClient::receive_message`], which classifies it as a membership-changing
/// Commit, advances their MLS epoch, and appends the identical `MemberJoined`
/// leaf so their event log and membership set converge with the committer's and
/// the joiner's. The convergent committer timestamp each existing member stamps
/// on that leaf is **bound into the Commit's authenticated MLS AAD** (ADR-057
///) — covered by the committer's leaf signature and the `PrivateMessage`
/// AEAD tag — so a receiver recovers it from the *verified* frame rather than a
/// loose transported `u64` a relay could forge. It is therefore no longer
/// carried as a separate field here.
///
/// `welcome` goes to the *new* member, who applies it via
/// [`ScpClient::join_context_encrypted`] and replays `event_log` (which already
/// contains the committer-stamped `MemberJoined` leaf), so the joiner's log is
/// byte-identical to the committer's.
#[derive(Debug, Clone)]
pub struct AddMemberOutput {
    /// TLS-serialized MLS Commit for existing members. Its authenticated AAD
    /// carries the convergent committer timestamp (ADR-057).
    pub commit: Vec<u8>,
    /// TLS-serialized MLS Welcome for the new member.
    pub welcome: Vec<u8>,
    /// The adder's full event-log stream AFTER the add (the prior context
    /// history plus the new `MemberJoined` leaf). The joiner replays this
    /// verbatim to reconstruct a byte-identical log and converge to the same
    /// Merkle root (§7.3.1 context-state import, §9.9.3 convergence).
    pub event_log: Vec<Event>,
    /// The adder's member-wrapping-key **directory** after the add — every member
    /// (existing + self + the new joiner) as `(did, scp_wrapping_key)`. The joiner
    /// adopts it as its own directory (the authoritative member set, ADR-057
    /// sender-key distribution INVARIANT 1) so it can HPKE-seal its sender key to
    /// every existing member. This replaces a bare member-DID list: the DIDs are
    /// the directory keys, so there is no parallel collection to drift.
    pub wrapping_keys: Vec<(String, scp_protocol::crypto::hpke::p256::P256Point)>,
    /// The adder's own §9.16 sender key, HPKE-sealed to the new joiner (one
    /// distribution). The adder is the committer, so no bystander mirrors this add
    /// for it — the adder must seal to the joiner itself, or the joiner would never
    /// receive the adder's key. Delivered to the joiner via
    /// [`ScpClient::receive_message`].
    pub sender_key_distributions: Vec<SenderKeyDistribution>,
}

/// The outcome of [`ScpClient::receive_message`]: whether an application message
/// was produced, plus any sender-key distributions the receive triggered.
///
/// A **bystander** processing an add-Commit HPKE-seals its own sender key to each
/// newly-added member (ADR-057 sender-key distribution INVARIANT 2) and surfaces
/// those here; the driver's caller delivers them to their targets. Application
/// messages, sender-key installs, no-add Commits, and proposals produce no
/// distributions.
#[derive(Debug, Clone, Default)]
pub struct ReceiveOutput {
    /// `true` if an application message was decrypted and buffered as a
    /// `MessageReceived` event for [`ScpClient::drain_events`]; `false` for a
    /// Commit, a sender-key install, or a bare proposal.
    pub application: bool,
    /// Sender-key distributions this receive triggered (the bystander
    /// re-distribution trigger — empty except when processing an add-Commit as an
    /// existing member).
    pub sender_key_distributions: Vec<SenderKeyDistribution>,
}

/// The lifecycle status of a context id, as reported by
/// [`ScpClient::context_status`].
///
/// This is the **non-throwing predicate form** of the poison guard. The mutating
/// ops and the `Result`-returning queries raise [`ClientError::ContextPoisoned`]
/// on a diverged context, and the `Option`-returning observers report a poisoned
/// context as `None` (indistinguishable from absent); this enum instead lets a
/// caller distinguish all three states — usable, needs-reconstruction, and
/// unknown — and pick the right terminal path for a poisoned context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextStatus {
    /// The context is held and its durable and in-memory state agree: every op is
    /// available.
    Live,
    /// The context is held but **poisoned** — a persist failed after its in-memory
    /// state advanced irreversibly, so durable and live state diverged. Every
    /// mutating op (and every `Result`-returning query) refuses it with
    /// [`ClientError::ContextPoisoned`]. Two mutually-exclusive terminal paths:
    /// **RECOVER** (discard this client and rebuild via [`ScpClient::new`] from the
    /// last durable snapshot) or **ABANDON** ([`ScpClient::close_context`], which
    /// deletes the durable snapshot and permanently forfeits recovery). See
    /// [`ClientError::ContextPoisoned`].
    Poisoned,
    /// No context with this id is held by this client — it was never created or
    /// joined, or it was closed.
    Absent,
}

/// A client's hold of its store (`17-persistence-and-storage.md` §17.6,
/// "Browser Clients Run Storage In-Process"): taken with [`Storage::claim`]
/// when the client is built, and given back when the client closes or
/// drops. Every storage access of the client goes through [`Self::held`],
/// so a closed client reads and writes nothing.
struct StoreHold {
    storage: Arc<dyn Storage>,
    /// Whether this client still holds the store.
    held: AtomicBool,
}

impl StoreHold {
    /// Takes `storage` for one client.
    ///
    /// # Errors
    ///
    /// [`ClientError::StoreHeld`] when another holder holds it, and
    /// [`ClientError::StorageBackend`] when the store cannot be reached.
    fn take(storage: Arc<dyn Storage>) -> Result<Self, ClientError> {
        match storage
            .claim()
            .map_err(|e| ClientError::StorageBackend(format!("claiming the store: {e}")))?
        {
            Claim::Taken => Ok(Self {
                storage,
                held: AtomicBool::new(true),
            }),
            Claim::Held => Err(ClientError::StoreHeld),
        }
    }

    /// The store, while this client holds it.
    ///
    /// # Errors
    ///
    /// [`ClientError::ClientClosed`] once the client gave the store back.
    fn held(&self) -> Result<&dyn Storage, ClientError> {
        if self.held.load(Ordering::Acquire) {
            Ok(self.storage.as_ref())
        } else {
            Err(ClientError::ClientClosed)
        }
    }

    /// Gives the store back; the first call releases it, later ones change
    /// nothing.
    fn release(&self) {
        if self.held.swap(false, Ordering::AcqRel) {
            self.storage.release();
        }
    }
}

impl Drop for StoreHold {
    fn drop(&mut self) {
        self.release();
    }
}

/// Hands `query` to `sink`, and returns whether the sink took it.
fn send_query(sink: &dyn RelaySink, query: &ClientMessage) -> bool {
    query.to_bytes().is_ok_and(|frame| sink.send(frame).is_ok())
}

/// What [`ScpClient::new`] takes.
pub struct ScpClientConfig {
    /// This participant's on-device DID identity.
    pub signer: Arc<dyn Signer>,
    /// Out-of-band snapshot storage, which also holds the node list.
    pub storage: Arc<dyn Storage>,
    /// Hardened time source.
    pub clock: Arc<dyn Clock>,
    /// The outbound relay port to the participant's node.
    pub relay_sink: Arc<dyn RelaySink>,
    /// The embedder's port to the browser's node sockets, which the
    /// node-list refresh opens (`09-security-model.md` §9.6.3).
    pub node_sockets: Arc<dyn NodeSocketPort>,
    /// The embedder's timer, which paces the node-list refresh and times
    /// each node page against its deadlines.
    pub timer: Arc<dyn NodeListTimer>,
}

/// The single-threaded SCP participant driver.
pub struct ScpClient {
    /// This participant's on-device DID identity.
    signer: Arc<dyn Signer>,
    /// Out-of-band snapshot storage (`IndexedDB`/OPFS in a browser; in-memory
    /// here). The driver writes one participant snapshot (and one pending-join
    /// blob) per context here after each state-mutating op, and restores them all
    /// by key-prefix enumeration in [`Self::new`] when a tab reopens (ADR-057 T2).
    /// The client holds the store alone from build to close
    /// (`17-persistence-and-storage.md` §17.6).
    storage: StoreHold,
    /// Hardened time source. Used for committer-assigned event-log leaf
    /// timestamps; in a browser this is the hardened clock (ADR-057
    /// Prerequisite 1), never an un-captured `Date.now()`.
    clock: Arc<dyn Clock>,
    /// The injected **outbound** relay port (ADR-057 transport slice). The driver
    /// hands it serialized relay `ClientMessage` frames (`SUBSCRIBE` on context
    /// entry, `PUBLISH` on every send/announce); it never reads back through this
    /// — inbound frames arrive via [`Self::handle_relay_frame`]. In a browser this
    /// is a `wasm-bindgen` `JsSocket` over the tab's WebSocket.
    relay_sink: Arc<dyn RelaySink>,
    /// Per-context participant state, keyed by context id.
    contexts: HashMap<String, PerContextState>,
    /// Retained join material per context id, between key-package generation
    /// and Welcome processing.
    pending_joins: HashMap<String, PendingJoin>,
    /// Relay `routing_id → context_id` index for the inbound pump. Holds, for
    /// every live context, BOTH this member's local pseudonym (its app-data
    /// routing id) and the shared `context_routing_id` (the §9.10.4 announcement
    /// channel), so [`Self::handle_relay_frame`] can resolve an inbound `BLOB`'s
    /// routing id back to the context that owns it. Rebuilt on restore.
    ///
    /// INVARIANT: entries are added on create / join / restore
    /// (`install_local_routing`) and there is **no eviction path** —
    /// [`Self::close_context`] intentionally leaves stale entries. They are benign:
    /// a `BLOB` on a closed context's routing id resolves to an absent context and
    /// `receive_message` returns `UnknownContext`, which `handle_relay_frame` drops.
    routing_index: HashMap<[u8; 32], String>,
    /// Observability counter: inbound frames dropped as **self-echoes** — this
    /// member's own publish delivered back by the relay (which has no publisher
    /// exclusion), which openmls returns as `OwnPrivateMessage` and scp-mls
    /// rejects as `MlsError::CannotDecryptOwnMessage`. In-memory
    /// only; read via [`Self::dropped_frame_counts`]. Expected to be non-zero in
    /// normal operation (every announcement self-echoes once).
    dropped_self_echo: u64,
    /// Observability counter: inbound frames on a KNOWN routing id that could not
    /// be decrypted/applied and were **benign-dropped** rather than thrown — an
    /// out-of-order or too-early announcement (before its sender key / at the wrong
    /// epoch), a replay, a content/channel mismatch, or relay-injected junk that
    /// MLS-decrypts to garbage. A persistent rise signals a hostile/broken relay
    /// (error-spam). In-memory only; read via [`Self::dropped_frame_counts`].
    dropped_undecryptable: u64,
    /// The inbound half of the browser's node socket: the node-list QUERY
    /// page in flight, which takes the frames that answer it before the
    /// participant path sees them (`09-security-model.md` §9.6.3, "The
    /// fetch"). It holds no page until a [`crate::NodeSocketSource`] built
    /// over [`Self::node_inbox`] sends one.
    node_inbox: NodeInbox,
    /// The node list under the build's pointer, or the absent state of a
    /// build that carries none (`09-security-model.md` §9.6.4).
    node_list: NodeListReading,
    /// The embedder's timer, which times each node-list page and paces the
    /// cadence.
    timer: Arc<dyn NodeListTimer>,
    /// The reconnect catch-up: the read mark per routing ID and the page
    /// walks in flight (`09-security-model.md` §9.10.2, "The page walk").
    /// The marks persist per context under [`Self::CATCH_UP_KEY_PREFIX`].
    /// Shared with the timer task that walks an owed routing ID again
    /// ([`Self::schedule_owed_walk`]).
    catch_up: Arc<Mutex<CatchUp>>,
    /// The revision ([`revision`]) of the bytes this client last read or
    /// wrote under each key it writes only conditionally: a context's
    /// snapshot, its read marks and its pending join. A key with no entry is
    /// one the client read absent. Every such write lands only over the named revision, so
    /// a client that read an older snapshot or older marks never replaces a
    /// newer one another holder of the store wrote
    /// (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
    /// In-Process").
    revisions: HashMap<String, [u8; 32]>,
}

impl ScpClient {
    /// Constructs a participant driver, restoring any persisted state.
    ///
    /// Takes the on-device identity, storage backend, and hardened clock, and
    /// **restores** any contexts and pending joins the backend holds for this
    /// identity (ADR-057 T2).
    ///
    /// This is the single canonical constructor and the ONLY restore path: a
    /// browser tab reopening reconstructs its live state here, from the durable
    /// snapshots the driver wrote after each mutating op. An empty store yields a
    /// fresh client — there is no separate "load" call and no boolean to check.
    ///
    /// Restore is **atomic and fails closed**: every persisted context and pending
    /// join is reconstructed and checkpoint/owner-verified before any is installed;
    /// a single corrupt or foreign snapshot fails the whole construction, so a
    /// caller never observes a half-restored client.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::StorageBackend`] if the backend enumeration/read
    /// fails, [`ClientError::StorageCorrupt`] if a persisted snapshot is corrupt,
    /// truncated, an unknown version, or fails its §9.9.3 checkpoint,
    /// [`ClientError::StorageIdentityMismatch`] if a snapshot belongs to a
    /// different identity, or [`ClientError::Mls`] / [`ClientError::EventLog`] if
    /// the crypto/event-log state cannot be reconstructed.
    ///
    /// It also builds the node list under the build's pointer
    /// ([`NodeListReader::from_release`]) and, where the build carries one, spawns
    /// the refresh cadence through `config.timer`: one refresh at once, then
    /// one per `SELF_OBSERVATION_INTERVAL` (`09-security-model.md` §9.6.3
    /// "The fetch"). A build with no pointer spawns nothing and opens no
    /// node socket. [`ClientError::ReleasePointerRefused`] when the build's
    /// pointer breaks a bootstrap rule, never read as absence (§9.6.4).
    pub fn new(config: ScpClientConfig) -> Result<Self, ClientError> {
        Self::build(config, NodeListReader::from_release)
    }

    /// A client whose node list accepts lists under `pointer`, as
    /// [`Self::new`] builds one for a pointer a test chooses.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    #[cfg(any(test, feature = "testing"))]
    pub fn with_node_list_pointer(
        config: ScpClientConfig,
        pointer: NodeListPointer,
    ) -> Result<Self, ClientError> {
        Self::build(config, |reader| {
            NodeListReading::under(reader, Some(pointer))
        })
    }

    /// The client over `config`, its node list built by `reading`; the
    /// cadence starts only once every restore has succeeded.
    fn build(
        config: ScpClientConfig,
        reading: impl FnOnce(NodeListReaderConfig) -> Result<NodeListReading, crate::NodeListReadError>,
    ) -> Result<Self, ClientError> {
        // The store is taken before anything reads it, so a second holder
        // reads nothing and builds no client (§17.6).
        let storage = StoreHold::take(config.storage)?;
        let node_inbox = NodeInbox::new();
        let node_list = reading(NodeListReaderConfig {
            storage: Arc::clone(&storage.storage),
            clock: Arc::clone(&config.clock),
            source: NodeSocketSource::new(NodeSocketSourceConfig {
                inbox: node_inbox.clone(),
                sockets: config.node_sockets,
                // A browser deployer configures no node URL: every URL a
                // pointer or a list names meets the dial-time address rule.
                configured: Vec::new(),
            }),
        })?;
        let mut client = Self {
            signer: config.signer,
            storage,
            clock: config.clock,
            relay_sink: config.relay_sink,
            contexts: HashMap::new(),
            pending_joins: HashMap::new(),
            routing_index: HashMap::new(),
            dropped_self_echo: 0,
            dropped_undecryptable: 0,
            node_inbox,
            node_list,
            timer: config.timer,
            catch_up: Arc::new(Mutex::new(CatchUp::default())),
            revisions: HashMap::new(),
        };
        client.restore_from_storage()?;
        if let NodeListReading::Pointer(reader) = &client.node_list {
            client
                .timer
                .spawn(cadence(Arc::downgrade(reader), Arc::clone(&client.timer)));
        }
        Ok(client)
    }

    /// Closes the client's node-list reading (`09-security-model.md`
    /// §9.6.3 "The fetch"): a refresh in flight fails with
    /// [`ClientError::ClientClosed`], every node socket open is closed
    /// through the [`crate::NodeSocketPort`], the cadence ends before its
    /// next refresh, and every later refresh fails with
    /// [`ClientError::ClientClosed`]. A client whose build carries no
    /// pointer holds no socket and runs no cadence; its later refreshes
    /// fail with [`ClientError::ClientClosed`] too. The close gives the
    /// client's store back ([`Storage::release`]), so another client can
    /// take it, and every later operation that reads or writes the store
    /// fails with [`ClientError::ClientClosed`]. Calling it again changes
    /// nothing.
    ///
    /// A close on one thread and a refresh on another do not interleave:
    /// the close waits for a page that is starting to send its QUERY, so
    /// once it returns no QUERY starts and no node socket of this client
    /// stays open.
    pub fn close(&self) {
        match &self.node_list {
            NodeListReading::Pointer(reader) => reader.source().shut(),
            // No reader opened a socket on this inbox, so none is returned.
            NodeListReading::Absent(_) => drop(self.node_inbox.close()),
        }
        self.storage.release();
    }

    /// The node list this client holds, or `None` where it holds none or
    /// the build carries no pointer (`09-security-model.md` §9.6.4).
    #[must_use]
    pub fn node_list(&self) -> Option<AcceptedNodeList> {
        self.node_list.node_list()
    }

    /// Runs one node-list refresh now, beside the cadence
    /// (`09-security-model.md` §9.6.3 "The fetch"). The future holds the
    /// reader, not the client, so it outlives a borrow of the client. It
    /// resolves to `None` in a build that carries no pointer, which
    /// fetches nothing.
    ///
    /// # Errors
    ///
    /// [`ClientError::NodeListRefreshInFlight`] while another refresh runs,
    /// [`ClientError::ClientClosed`] once [`Self::close`] ran, and
    /// [`ClientError::StorageBackend`] when the state cannot be written;
    /// the client then keeps the list it held.
    pub fn refresh_node_list(
        &self,
    ) -> impl Future<Output = Result<Option<Refresh<NodePageError>>, ClientError>> + 'static {
        let reader = match &self.node_list {
            NodeListReading::Pointer(reader) => Some(Arc::clone(reader)),
            NodeListReading::Absent(_) => None,
        };
        let timer = Arc::clone(&self.timer);
        let closed = self.node_inbox.is_closed();
        async move {
            if closed {
                return Err(ClientError::ClientClosed);
            }
            match reader {
                Some(reader) => Ok(Some(reader.refresh_node_list(&*timer).await?)),
                None => Ok(None),
            }
        }
    }

    /// Observability counts of inbound relay frames the pump **benign-dropped**:
    /// `(self_echo, undecryptable)`.
    ///
    /// - `self_echo` — this member's own publish echoed back by the relay (no
    ///   publisher exclusion); expected non-zero (each announcement self-echoes).
    /// - `undecryptable` — a frame on a KNOWN routing id that could not be
    ///   decrypted/applied (out-of-order/too-early announcement, replay,
    ///   content/channel mismatch, relay-injected junk). A rising count signals a
    ///   hostile or broken relay. See [`Self::handle_relay_frame`].
    #[must_use]
    pub const fn dropped_frame_counts(&self) -> (u64, u64) {
        (self.dropped_self_echo, self.dropped_undecryptable)
    }

    /// A handle to this client's node inbox, for the
    /// [`crate::NodeSocketSource`] that reads the node list over the
    /// browser's node sockets: the frames the embedder hands to
    /// [`Self::handle_node_frame`] reach the page that source has in flight.
    #[must_use]
    pub fn node_inbox(&self) -> NodeInbox {
        self.node_inbox.clone()
    }

    /// Hands the client one frame the node socket opened under `socket`
    /// received (`09-security-model.md` §9.6.3, "The fetch"). The node-list
    /// page in flight takes it only when the page was sent on that socket
    /// and the frame answers it; every other frame is dropped, since a
    /// node-list source is not the participant's node and its frames never
    /// reach the participant path. The embedder calls it for every binary
    /// frame a socket that [`crate::NodeSocketPort::open`] opened receives,
    /// with the id it opened the socket under, and never hands such a frame
    /// to [`Self::handle_relay_frame`].
    ///
    /// # Errors
    ///
    /// [`ClientError::Codec`] when the frame is not a node frame.
    pub fn handle_node_frame(&self, socket: NodeSocketId, frame: &[u8]) -> Result<(), ClientError> {
        let message = RelayMessage::from_bytes(frame)
            .map_err(|_| ClientError::Codec("a node frame did not decode".to_owned()))?;
        // An untaken frame is dropped here, never passed on.
        self.node_inbox.take(socket, message);
        Ok(())
    }

    /// Reports that the node socket opened under `socket` ended: the
    /// node-list page in flight on it fails with
    /// [`crate::NodePageError::Closed`], and the next page to its URL opens
    /// a socket again. The embedder calls it when the socket closes or
    /// fails; the client owns each page's deadline, so the embedder reports
    /// no timeout. An end for a socket the client already closed matches
    /// nothing.
    pub fn node_socket_ended(&self, socket: NodeSocketId) {
        self.node_inbox.socket_ended(socket);
    }

    /// This participant's DID.
    #[must_use]
    pub fn did(&self) -> &str {
        self.signer.did()
    }

    /// Builds an [`ScpCredential`] for this participant's identity.
    fn credential(&self) -> Result<ScpCredential, ClientError> {
        Ok(ScpCredential::new(
            self.signer.did().to_owned(),
            None,
            self.signer.signing_key_id(),
        )?)
    }

    /// Returns the per-context state for a *live* (non-poisoned) context, or an
    /// error.
    ///
    /// This is the accessor every state-mutating op routes through, so the poison
    /// guard is enforced in exactly one place: a context whose durable state
    /// diverged from its in-memory state (a persist failed after the ratchet
    /// advanced) is refused with [`ClientError::ContextPoisoned`] rather than
    /// advanced or exposed further. Returns [`ClientError::UnknownContext`] if the
    /// context is not held. ([`Self::close_context`] deliberately does NOT go
    /// through here — closing a poisoned context is the safe escape hatch.)
    fn context_mut(&mut self, context_id: &str) -> Result<&mut PerContextState, ClientError> {
        let state = self
            .contexts
            .get_mut(context_id)
            .ok_or_else(|| ClientError::UnknownContext(context_id.to_owned()))?;
        if state.poisoned {
            return Err(ClientError::ContextPoisoned {
                context_id: context_id.to_owned(),
            });
        }
        Ok(state)
    }

    /// Returns a shared reference to a *live* (non-poisoned) context, or an error.
    ///
    /// The read-path twin of [`Self::context_mut`]: [`ClientError::UnknownContext`]
    /// if the context is not held, [`ClientError::ContextPoisoned`] if it diverged.
    /// Used by the `Result`-returning queries so a poisoned context surfaces the
    /// loud diagnostic.
    fn context_ref(&self, context_id: &str) -> Result<&PerContextState, ClientError> {
        let state = self
            .contexts
            .get(context_id)
            .ok_or_else(|| ClientError::UnknownContext(context_id.to_owned()))?;
        if state.poisoned {
            return Err(ClientError::ContextPoisoned {
                context_id: context_id.to_owned(),
            });
        }
        Ok(state)
    }

    /// Returns a *live* context for an `Option`-returning pure observer: `None`
    /// for both "not held" and "poisoned".
    ///
    /// A poisoned context has no trustworthy state to report to a pure observer —
    /// its in-memory root / members / counts reflect an advance that never reached
    /// durable storage — so it reports as absent here rather than handing back
    /// misleading state. The loud [`ClientError::ContextPoisoned`] diagnostic is
    /// delivered by every `Result`-returning op (mutating ops, [`Self::mls_epoch`],
    /// [`Self::rotate_sender_key`]) instead.
    fn live_context_ref(&self, context_id: &str) -> Option<&PerContextState> {
        self.contexts.get(context_id).filter(|s| !s.poisoned)
    }

    // ----------------------------------------------------------------------
    // Lifecycle
    // ----------------------------------------------------------------------

    /// Creates a new encrypted context with this participant as sole member.
    ///
    /// Builds the MLS group (creator-only), seeds the §9.16 crypto state, and
    /// appends the first event-log leaf (`ContextCreated`) stamped with the
    /// creator's convergent creation timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::ContextAlreadyExists`] if the id is already held,
    /// or an [`ClientError::Mls`] / [`ClientError::EventLog`] if group creation
    /// or the leaf append fails. A [`ClientError::StorageBackend`] from the
    /// initial persist **poisons** the freshly-created context (its in-memory
    /// state exists but was never durably recorded); reconstruct via [`Self::new`].
    /// A post-persist [`ClientError::Mls`] / [`ClientError::Codec`] from local
    /// routing install (pseudonym derivation over the just-built MLS key) returns
    /// `Err` with the context **already created AND persisted** — routing install
    /// runs through the shared `install_local_routing` helper, which
    /// requires the context to be resident, so it necessarily follows the insert.
    /// The context is live and durable; the caller may retry entry-time routing by
    /// reopening (restore re-runs `install_local_routing`), not by re-creating
    /// (which would hit `ContextAlreadyExists`).
    pub fn create_context(&mut self, context_id: &str) -> Result<(), ClientError> {
        if self.contexts.contains_key(context_id) {
            return Err(ClientError::ContextAlreadyExists(context_id.to_owned()));
        }
        let credential = self.credential()?;
        // ADR-057 §9.16.1: generate this context's stable wrapping keypair once,
        // publish the public key in the creator's own MLS leaf `scp_wrapping_key`
        // extension, and seed the crypto state with the matching secret so peers
        // can HPKE-seal sender keys to it. ADR-057 §Prereq-1: the creator's own MLS
        // leaf `Lifetime` is stamped from the hardened driver clock.
        // The secret arrives in `Zeroizing` and moves into the crypto state.
        let (wrapping_public, wrapping_secret) = generate_wrapping_keypair();
        let mls_group = create_group(&credential, wrapping_public.as_bytes(), self.clock.as_ref())?;
        let crypto = ContextCryptoState::from_group_with_wrapping(
            context_id,
            mls_group,
            wrapping_public,
            wrapping_secret,
        );
        let creator_did = self.signer.did().to_owned();
        let mut state = PerContextState::new(context_id, &creator_did, crypto);

        // Convergent creation timestamp: the creator stamps it once; peers copy
        // it when they import context state (a later slice). Here the creator is
        // the only member, so it is simply this client's clock reading.
        let created_at = self.clock.now_secs();
        state.append_log_event(
            EventType::ContextCreated,
            &creator_did,
            Vec::new(),
            created_at,
        )?;

        self.contexts.insert(context_id.to_owned(), state);
        self.persist_context(context_id)?;
        // Derive this member's per-context pseudonym over the just-built MLS key,
        // register it + the shared announcement channel in the routing index, and
        // subscribe to both (ADR-057 transport slice). No announcement is sent at
        // creation: a lone creator has no peers, and a §9.16 frame sealed at the
        // creator's epoch could not be decrypted by a member who later joins at a
        // higher epoch (MLS forward secrecy) — so the creator (re-)announces at the
        // membership-change point instead ([`Self::add_member`]).
        self.install_local_routing(context_id)?;
        Ok(())
    }

    /// Generates a single-use `KeyPackage` so this participant can be added to
    /// `context_id` by an existing member.
    ///
    /// Returns the TLS-serialized public `KeyPackage` bytes to hand to the
    /// adder. The matching private join material (signer + provider) is retained
    /// internally, keyed by `context_id`, and consumed by
    /// [`Self::join_context_encrypted`] when the Welcome arrives. Calling this
    /// again for the same context replaces the prior pending material.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Mls`] if key-package generation or pending-material
    /// serialization fails, [`ClientError::Codec`] if the public key package
    /// cannot be serialized, or [`ClientError::StorageBackend`] if persisting the
    /// pending-join blob fails.
    pub fn generate_key_package_for_join(
        &mut self,
        context_id: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let credential = self.credential()?;
        // ADR-057 §9.16.1: generate this join's stable wrapping keypair and publish
        // the public key in the KeyPackage leaf `scp_wrapping_key` extension, so
        // the adder and every bystander can HPKE-seal their sender keys to it. The
        // secret is retained (and persisted below) so the joined context opens with
        // the SAME key. ADR-057 §Prereq-1: the KeyPackage `Lifetime` is stamped
        // from the hardened driver clock.
        // The secret arrives in `Zeroizing`; the persisted blob copies it (and
        // zeroizes on drop) and the retained `PendingJoin` takes it.
        let (wrapping_public, wrapping_secret) = generate_wrapping_keypair();
        let (bundle, signer, provider): (KeyPackageBundle, _, InMemoryMlsProvider) =
            generate_key_package(&credential, wrapping_public.as_bytes(), self.clock.as_ref())?;

        let kp_bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| ClientError::Codec(format!("serializing key package: {e}")))?;

        // Persist the pending-join material (the private KeyPackage half PLUS the
        // wrapping keypair) BEFORE returning the public key package, so a crash
        // after handing the KP to the adder but before persistence cannot orphan
        // the join — a reopened tab restores this pending material and can still
        // complete the join with the SAME wrapping key it published.
        //
        // The blob is bound to BOTH this client's DID and the context id, so a
        // swapped pending blob cannot silently drive this identity into a group
        // under another leaf, nor bind this key package to the wrong context. The
        // bindings are verified on restore ([`Self::restore_from_storage`]).
        // The blob's wiping buffer moves (no copy) into
        // `PersistedPendingJoin::mls_blob`, which is `Zeroizing` too.
        let mls_blob = serialize_pending_join(&provider, &signer, self.signer.did(), context_id)?;
        // The encoding holds the signer and the wrapping secret, so it is
        // wiped on drop (security model spec §9.15 step 2 and freed heap memory).
        let mut pending_blob = rmp_serde::to_vec_named(&PersistedPendingJoin {
            mls_blob,
            wrapping_public,
            wrapping_secret: wrapping_secret.clone(),
        })
        .map(Zeroizing::new)
        .map_err(|e| ClientError::StorageCorrupt(format!("serializing pending join: {e}")))?;
        // The write lands only over the pending join this client last read or
        // wrote, so no holder replaces another's key material; a refusal
        // returns no KeyPackage.
        self.put_superseding(
            Self::pending_key(context_id),
            Some(std::mem::take(&mut *pending_blob)),
            &format!("pending join for context '{context_id}'"),
        )?;

        self.pending_joins.insert(
            context_id.to_owned(),
            PendingJoin {
                signer,
                provider,
                wrapping_public,
                wrapping_secret,
            },
        );

        Ok(kp_bytes)
    }

    /// Adds a member to `context_id` from their serialized `KeyPackage`.
    ///
    /// Produces the MLS Commit (for existing members) and Welcome (for the new
    /// member), records the new member in the membership set, and appends a
    /// `MemberJoined` event-log leaf. The new member's DID is recovered from the
    /// key package's embedded SCP credential, so the caller does not supply it
    /// separately.
    ///
    /// The returned [`AddMemberOutput`] carries the adder's full event-log
    /// stream and membership snapshot so the joiner can replay them and converge
    /// to the same Merkle root (§7.3.1 context-state import).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context has been poisoned by a
    /// prior failed persist, [`ClientError::Codec`] if the key package cannot be
    /// deserialized, or [`ClientError::Mls`] / [`ClientError::EventLog`] on MLS or
    /// leaf failure. A [`ClientError::StorageBackend`] from the post-add persist
    /// **poisons** the context.
    pub fn add_member(
        &mut self,
        context_id: &str,
        key_package_bytes: &[u8],
    ) -> Result<AddMemberOutput, ClientError> {
        // ADR-057 §Prereq-1: `scp-mls` admission validates the joiner's
        // KeyPackage `Lifetime` against the hardened driver clock. Captured as
        // an `Arc` clone before the
        // `state` mutable borrow below, so the clock reference and the mutable
        // context borrow do not alias `self` simultaneously.
        let clock = Arc::clone(&self.clock);
        let timestamp = self.clock.now_secs();
        let committer_did = self.signer.did().to_owned();

        let key_package_in = scp_mls::wire::parse_key_package_in(key_package_bytes)
            .map_err(|e| ClientError::Codec(format!("deserializing key package: {e}")))?;

        let state = self.context_mut(context_id)?;

        // ADR-057: bind the convergent committer timestamp into the
        // Commit's authenticated MLS AAD, so existing members recover the SAME
        // value from the verified frame and stamp a byte-identical `MemberJoined`
        // leaf — rather than trusting a loose transported `u64` a relay could
        // forge. The identical `timestamp` is stamped on the committer's own leaf
        // just below.
        let result = add_member_with_convergent_timestamp(
            &mut state.crypto.mls_group,
            key_package_in,
            clock.as_ref(),
            timestamp,
        )?;
        // `scp-mls` serialized both messages before the merge.
        let commit = result.commit_bytes;
        let welcome = result.welcome_bytes;

        // The joiner's DID and wrapping key come from the leaf `scp-mls`
        // admitted (spec 09 §9.16.1): its credential and a present, valid
        // `0xFF01` that matches the key every other leaf of the DID publishes
        // in the tree after the Commit. The directory follows that tree; this
        // step cannot fail.
        let new_member_did = result.admitted_did;
        let new_member_wrapping_key = result.admitted_wrapping_key;
        state.follow_tree(&result.members, &[new_member_did.as_str()]);
        state.append_log_event(
            EventType::MemberJoined,
            &committer_did,
            Vec::new(),
            timestamp,
        )?;

        // ADR-057 sender-key distribution: the adder is the committer, so no
        // bystander mirrors this add for it — it must HPKE-seal its OWN sender key
        // to the new joiner here, or the joiner would never receive the adder's
        // key. (Existing members seal their keys to the joiner as bystanders when
        // they process this Commit; the joiner seals its key to everyone on join.)
        let sender_key_distributions = vec![state.crypto.seal_sender_key_distribution(
            &committer_did,
            &new_member_did,
            &new_member_wrapping_key,
        )?];

        let output = AddMemberOutput {
            commit,
            welcome,
            event_log: state.events(),
            wrapping_keys: state.crypto.wrapping_keys_snapshot(),
            sender_key_distributions,
        };
        // The `state` borrow ends above (the output owns clones), so the snapshot
        // write can re-borrow `self`. Persist the post-add state (new MLS epoch,
        // membership, MemberJoined leaf, advanced send ratchet from the seal)
        // before returning.
        self.persist_context(context_id)?;

        // No pseudonym announcement is emitted here. The just-added member learns
        // this member's pseudonym via the RECIPROCAL mesh: the joiner announces on
        // its own join (the seed), this member records it as a NEW peer in
        // `receive_message`, and reciprocates then. Announcing at add time would
        // seal at an epoch the joiner has already ratcheted past by the time it
        // processes the frame (MLS forward secrecy) — a dead frame (§9.10.4 mesh).
        Ok(output)
    }

    /// Joins `context_id` from a Welcome message, becoming an active member.
    ///
    /// Consumes the pending join material retained by a prior
    /// [`Self::generate_key_package_for_join`] for this context, processes the
    /// Welcome into an [`scp_mls::ScpMlsGroup`], builds the §9.16 crypto state,
    /// and **replays the adder's event-log stream verbatim** so the joiner's log
    /// is byte-identical to the adder's and converges to the same Merkle root
    /// (§7.3.1, §9.9.3). The joiner does not synthesize its own join leaf — it
    /// adopts the adder's, which already records the join.
    ///
    /// `prior_event_log` is [`AddMemberOutput::event_log`] from the adder;
    /// `wrapping_keys` is [`AddMemberOutput::wrapping_keys`] (the adder's
    /// member-wrapping-key directory). Both travel alongside the Welcome.
    ///
    /// Returns the joiner's own sender-key distributions: the joiner HPKE-seals
    /// its §9.16 sender key to every existing member (adopted from `wrapping_keys`)
    /// so they can decrypt its messages. The caller delivers each to its
    /// `target_did` via [`Self::receive_message`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NoPendingJoinMaterial`] if there is no pending join
    /// material for the context (never generated, or consumed by a prior attempt —
    /// single-use per attempt; see the in-body contract note),
    /// [`ClientError::ContextAlreadyExists`] if already joined,
    /// [`ClientError::Mls`] / [`ClientError::EventLog`] on Welcome processing,
    /// replay failure (a replay stream that does not chain cleanly is rejected),
    /// or a sender-key seal failure. Returns [`ClientError::Mls`] carrying
    /// [`MlsError::KeyPackageLifetimeInvalid`] when this member's own `KeyPackage`
    /// is not current under the injected clock; the durable pending blob stays,
    /// as on every failed join. Returns [`ClientError::StorageBackend`] if
    /// persisting the joined context or deleting the consumed pending blob fails. A
    /// persist failure **poisons** the freshly-joined context (its state advanced
    /// in memory but was not durably recorded); reconstruct via [`Self::new`],
    /// which restores the still-present pending material and lets the join be
    /// retried. A post-persist [`ClientError::Mls`] / [`ClientError::Codec`] from
    /// local routing install (pseudonym derivation over the joined MLS key) returns
    /// `Err` with the context **already joined AND persisted** — routing install
    /// runs through the shared `install_local_routing` helper, which
    /// requires the context to be resident, so it necessarily follows the insert.
    /// The context is live and durable; reopening (restore re-runs
    /// `install_local_routing`) re-drives entry-time routing.
    pub fn join_context_encrypted(
        &mut self,
        context_id: &str,
        welcome_bytes: &[u8],
        prior_event_log: &[Event],
        wrapping_keys: &[(String, scp_protocol::crypto::hpke::p256::P256Point)],
    ) -> Result<Vec<SenderKeyDistribution>, ClientError> {
        if self.contexts.contains_key(context_id) {
            return Err(ClientError::ContextAlreadyExists(context_id.to_owned()));
        }
        // §9.5: every directory key is a `P256Point`, validated where the
        // untrusted directory was decoded, so a bad key never reaches this point
        // and the pending material below is consumed only for valid input.
        // CONTRACT — pending join material is single-use PER ATTEMPT (consume, not
        // preserve-on-failure). The in-memory pending is removed HERE, *before* the
        // fallible `join_group_from_bytes` below, so a failed join on a bad/rejected
        // Welcome burns the live in-memory material — a second in-tab attempt gets
        // `NoPendingJoinMaterial`, NOT a silent retry. This is deliberate and
        // fail-closed, for two compounding reasons:
        //   1. `join_group_from_bytes` takes `provider` + `signer` BY VALUE
        //      (`scp-mls` `group.rs`), so a rejected join drops them; and openmls may
        //      have partially mutated the provider's key store before failing, so the
        //      live provider is in an INDETERMINATE state after any attempt and is
        //      unsafe to reuse in-memory (a KeyPackage init key is single-use by MLS
        //      design — RFC 9420).
        //   2. The safe retry source is the PRISTINE durable pending blob, which is
        //      deleted only AFTER a successful join (below). A failed join leaves it
        //      intact, so reconstructing the client via `ScpClient::new` over the same
        //      storage restores fresh pending material and lets the join be retried
        //      (ADR-057 T2 recovery model; Snapshot v3 "a join interrupted by a tab
        //      close resumes with the SAME key"). Reusing the half-consumed live
        //      provider instead would risk retrying against a corrupted key store.
        let pending = self.pending_joins.remove(context_id).ok_or_else(|| {
            ClientError::NoPendingJoinMaterial {
                context_id: context_id.to_owned(),
            }
        })?;

        // Adopt the wrapping keypair this join published in its KeyPackage leaf, so
        // the joined context HPKE-opens distributions with the SAME key peers
        // sealed to (read before `pending`'s MLS material is moved into the join).
        // Held in `Zeroizing` and moved into the crypto state.
        let wrapping_public = pending.wrapping_public;
        let wrapping_secret = Zeroizing::new(*pending.wrapping_secret);

        // `join_group_from_bytes` is the wire-path variant: it deserializes the
        // Welcome (as `MlsMessageIn`) internally, so the driver never has to
        // name the inbound MLS message type.
        //
        // ADR-057 §Prereq-1: the injected clock reaches only this member's OWN
        // leaf; other members' tree leaves keep only the range bound. The own
        // KeyPackage must be current under the injected clock, and
        // `join_group_from_bytes` checks that before it returns a group. On a
        // rejection the joined group is dropped unadopted and the durable
        // pending blob stays, as on every failed join, whether the KeyPackage
        // reads as expired or as not yet valid: the injected clock can be wrong
        // in either direction (the browser `WasmClock` reads the wall clock,
        // which can move backwards), so a reconstruct through `Self::new` under
        // a correct clock can still complete the join.
        let mls_group = join_group_from_bytes(
            welcome_bytes,
            pending.provider,
            pending.signer,
            self.clock.as_ref(),
        )?;
        let crypto = ContextCryptoState::from_group_with_wrapping(
            context_id,
            mls_group,
            wrapping_public,
            wrapping_secret,
        );
        let self_did = self.signer.did().to_owned();

        // Start from an EMPTY log and replay the adder's stream verbatim, so the
        // joiner reconstructs a byte-identical log (identical leaves, identical
        // root) rather than synthesizing fresh leaves at the wrong positions.
        let mut state = PerContextState::new_empty(context_id, crypto);
        for event in prior_event_log {
            state.replay_event(event)?;
        }

        // Adopt the adder's wrapping-key directory (existing members incl. the
        // adder), then add self with its own published wrapping key. This IS the
        // membership set (ADR-057 INVARIANT 1).
        //
        // SECURITY (ADR-057 T4 residual — "self-certifying directory"): these
        // existing-member wrapping keys arrive in the adder's transported
        // `wrapping_keys` snapshot, which — like the replayed event-log stream and
        // the Welcome itself — is trusted from the adder, NOT independently
        // authenticated against each member's signed leaf. A malicious adder could
        // substitute member M's wrapping key so the joiner seals its sender key to a
        // key M cannot open (M never decrypts the joiner → targeted within-group
        // downgrade). The blast radius is bounded: the adder is already the trusted
        // bootstrap source, and a substituted-key holder still cannot strip the
        // outer MLS layer.
        //
        // This transported directory is likewise NOT cross-validated against the
        // replayed event log's `MemberJoined` set — the directory membership and
        // the log both originate from the same adder, so a cross-check would only
        // compare the adder against itself. It is deliberately advisory: MLS group
        // membership is authoritative, and by INVARIANT 1 the directory IS the
        // single member set (there is no parallel derived membership view to
        // reconcile it against — re-deriving one from the log would reintroduce the
        // drift-prone parallel set INVARIANT 1 exists to avoid). Independent
        // validation lands with the same §23.13 slice below.
        //
        // The authenticated source is each member's signed
        // `scp_wrapping_key` leaf extension in the (now Welcome-embedded) ratchet
        // tree, but [`scp_mls::extract_member_wrapping_key`] returns only the
        // local member's key; its rustdoc says why.
        // Triggers 1 (adder→joiner) and 3
        // (bystander→joiner) do NOT share this gap: they read the wrapping key from
        // a validated KeyPackage / Add proposal.
        for (member_did, member_wrapping_key) in wrapping_keys {
            state.admit_member_record(member_did, *member_wrapping_key)?;
        }
        state.admit_member_record(&self_did, wrapping_public)?;

        // ADR-057 sender-key distribution: the joiner HPKE-seals its own sender key
        // to every existing member (the directory minus self), so they can decrypt
        // the joiner's messages. Returned for the caller to deliver.
        let recipients = state.crypto.wrapping_keys_snapshot();
        let distributions = state
            .crypto
            .distribute_local_key_to(&self_did, &recipients)?;

        self.contexts.insert(context_id.to_owned(), state);
        // Persist the joined context FIRST, then delete the now-consumed pending
        // material. Ordering matters: a crash between the two leaves a durable
        // context plus a stale pending blob (harmless — the context already exists,
        // so restore skips the stale blob and `close_context` clears it), never a
        // consumed KeyPackage with no context to show for it.
        self.persist_context(context_id)?;
        self.put_superseding(
            Self::pending_key(context_id),
            None,
            &format!("consumed pending join for context '{context_id}'"),
        )?;

        // Derive this joiner's per-context pseudonym, register + subscribe to its
        // routing id and the shared announcement channel, then announce it so every
        // existing member learns the joiner's routing id (§9.10.4, ADR-057 transport
        // slice). The joiner is at the current epoch and existing members already
        // hold the joiner's sender key (from its join distributions above), so the
        // announcement is decryptable by its intended audience.
        self.install_local_routing(context_id)?;
        self.announce_pseudonym(context_id)?;
        Ok(distributions)
    }

    // ----------------------------------------------------------------------
    // Message path
    // ----------------------------------------------------------------------

    /// Encrypts an application message in `context_id` and **fans it out** over
    /// the injected [`RelaySink`](crate::RelaySink) to every announced peer pseudonym
    /// (§9.10.4, ADR-057 transport slice).
    ///
    /// Runs the full §9.16 double-encryption pipeline, increments this sender's
    /// sequence, wraps the ciphertext in an [`OuterEnvelope`] whose cleartext
    /// `routing_id` is **zeroed** (the per-peer routing id rides on the relay
    /// `PUBLISH`, not the envelope — mirroring the native seal step), publishes one
    /// `PUBLISH` frame per peer pseudonym, and records the sent message as **local
    /// history** (a `MessageSent` [`ContextEvent`] buffered for
    /// [`Self::drain_events`], matching the native `finalize_send`).
    ///
    /// Inbound delivery is the reverse: the embedder pumps relay `BLOB` frames into
    /// [`Self::handle_relay_frame`], which unwraps the envelope and drives
    /// [`Self::receive_message`]. There is no return value — the ciphertext leaves
    /// via the socket, not back to the caller.
    ///
    /// # Addressing
    ///
    /// - **Multi-member context, peers announced** → one `PUBLISH` per announced
    ///   peer pseudonym, identical blob.
    /// - **Multi-member context, no peer announced yet** →
    ///   [`ClientError::PseudonymRegistryEmpty`] (retryable — pump peers'
    ///   announcements in first). Raised *before* the MLS ratchet advances, so a
    ///   retry is clean.
    /// - **Lone member (no peers)** → `Ok(())` no-op: nothing is encrypted, sent,
    ///   or buffered (mirrors the native lone-member no-op).
    ///
    /// # `MessageSent` is not a convergent event-log leaf
    ///
    /// Per ADR-011 exclusion taxonomy §2, an application message is per-author with
    /// no total delivery order, so it is **excluded** from the §9.9.3 Merkle log:
    /// it is local `ContextEvent` history only. This method appends **no** leaf and
    /// binds **no** convergent-timestamp AAD; the event log / Merkle root is
    /// unchanged by a send.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context has been poisoned,
    /// [`ClientError::PseudonymRegistryEmpty`] if peers have not announced,
    /// [`ClientError::Mls`] / [`ClientError::SenderKey`] on a crypto-layer failure,
    /// or [`ClientError::Transport`] if the socket rejects a frame. A
    /// [`ClientError::StorageBackend`] from the pre-publish persist **poisons** the
    /// context: the message's state advanced in memory but was not durably
    /// recorded.
    ///
    /// A [`ClientError::Transport`] is **not safely retryable** by re-calling this
    /// method. Encryption advances the MLS ratchet **once**, before the fan-out; a
    /// transport error is raised mid-/post-fan-out, so a frame may already have
    /// reached some peers (a partial send) while the ratchet has moved on. Calling
    /// `send_message` again encrypts a *new* message at the advanced ratchet — it
    /// does not re-deliver the same ciphertext, and peers who received the first
    /// frame keep it. Recovery is at the transport layer (reconnect + the
    /// application re-sends new content), not a same-call retry of this frame.
    pub fn send_message(&mut self, context_id: &str, plaintext: &[u8]) -> Result<(), ClientError> {
        self.encrypt_and_fanout(context_id, plaintext, true)
    }

    // ----------------------------------------------------------------------
    // Transport / routing (ADR-057 transport slice — §9.10.4 pseudonym fan-out)
    // ----------------------------------------------------------------------

    /// Derives this member's per-context pseudonym over the wasm-held MLS key,
    /// records it (and the shared announcement channel) in the routing index, and
    /// subscribes to both routing IDs over the socket. Does **not** announce —
    /// callers that should announce ([`Self::join_context_encrypted`],
    /// [`Self::add_member`]) call [`Self::announce_pseudonym`] separately.
    ///
    /// Shared by context entry (`create_context` / `join_context_encrypted`) and
    /// restore (which re-derives the same pseudonym from the restored MLS key and
    /// re-subscribes, but never re-announces — peers re-announce to it).
    fn install_local_routing(&mut self, context_id: &str) -> Result<(), ClientError> {
        let pseudonym = {
            let state = self.context_mut(context_id)?;
            let pseudonym = state
                .crypto
                .mls_group
                .derive_pseudonym(context_id.as_bytes())?;
            state.set_local_pseudonym(pseudonym);
            pseudonym
        };
        // INVARIANT: every `routing_index` key belongs to a context currently held
        // in `self.contexts`. Entries are added here (on create/join/restore) and
        // there is no eviction path yet — `close_context` leaves stale entries,
        // which the inbound pump tolerates (a `BLOB` on a closed context's routing
        // id resolves to an absent context and `receive_message` returns
        // `UnknownContext`, which `handle_relay_frame` drops as benign).
        let announce_rid = context_routing_id(context_id);
        self.routing_index.insert(pseudonym, context_id.to_owned());
        self.routing_index
            .insert(announce_rid, context_id.to_owned());
        // Best-effort (never fails entry — see `subscribe`).
        self.subscribe(pseudonym);
        self.subscribe(announce_rid);
        Ok(())
    }

    /// Sends a `SUBSCRIBE` for `routing_id` over the relay sink so the relay pushes
    /// this member every `BLOB` published to it. **Best-effort**: a send failure
    /// (the sink is not yet open, the WebSocket is closed) is swallowed, NOT
    /// propagated — context entry and client construction must not fail because a
    /// SUBSCRIBE could not be enqueued (ADR-057, api-design F-API1/R1). The context
    /// is already durably created; the subscription is re-driven on the embedder's
    /// reconnect via [`Self::resubscribe_all`]. Serialization of a fixed-shape
    /// SUBSCRIBE cannot fail, so nothing is lost silently.
    fn subscribe(&self, routing_id: [u8; 32]) {
        if let Ok(frame) = (ClientMessage::Subscribe {
            ref_id: None,
            routing_id,
            since: None,
        })
        .to_bytes()
        {
            let _ = self.relay_sink.send(frame);
        }
    }

    /// Re-drives a `SUBSCRIBE` for every routing id this client tracks — its local
    /// pseudonym and each context's shared announcement channel — and starts the
    /// reconnect catch-up walk of each (`09-security-model.md` §9.10.2, "The page
    /// walk").
    ///
    /// The embedder MUST call this after the relay sink reconnects/resumes: because
    /// entry-time [`Self::subscribe`] is best-effort (it never fails context entry),
    /// a subscription enqueued while the sink was closed was silently dropped, and
    /// this is how the client re-establishes delivery. The walk of a routing ID
    /// sends `QUERY` pages of 1,000 from its persisted read mark less 5 seconds, or
    /// from the first stored blob when it holds none, and
    /// [`Self::handle_relay_frame`] drives each later page; a walk already in
    /// flight restarts. Idempotent and best-effort — safe to call any time the sink
    /// is (re)opened.
    pub fn resubscribe_all(&mut self) {
        let routing_ids: Vec<[u8; 32]> = self.routing_index.keys().copied().collect();
        for routing_id in routing_ids {
            self.subscribe(routing_id);
            let query = self.catch_up().start(routing_id);
            if !self.send_query(&query) {
                self.catch_up().abandon(&routing_id);
                self.schedule_owed_walk(routing_id);
            }
        }
    }

    /// Sends a catch-up `QUERY`, and returns whether the sink took it.
    fn send_query(&self, query: &ClientMessage) -> bool {
        send_query(self.relay_sink.as_ref(), query)
    }

    /// The catch-up state, locked.
    fn catch_up(&self) -> MutexGuard<'_, CatchUp> {
        // A poisoned lock cannot tear the marks: every update is one insert.
        self.catch_up.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Walks `routing_id` again [`OWED_WALK_RETRY`] from now when it is owed
    /// and no walk of it is in flight or scheduled (`09-security-model.md`
    /// §9.10.2, "The point it last read"). The timer task sends the walk's
    /// first `QUERY` unless a reconnect walked the routing ID meanwhile;
    /// when the sink refuses it the connection is down, and the next
    /// reconnect's [`Self::resubscribe_all`] walks it.
    fn schedule_owed_walk(&self, routing_id: [u8; 32]) {
        if !self.catch_up().schedule(routing_id) {
            return;
        }
        let catch_up = Arc::downgrade(&self.catch_up);
        let sink = Arc::clone(&self.relay_sink);
        let wait = self.timer.sleep(OWED_WALK_RETRY);
        self.timer.spawn(Box::pin(async move {
            wait.await;
            let Some(catch_up) = catch_up.upgrade() else {
                return;
            };
            // The lock spans the start and the send, so no reconnect's walk
            // starts between them.
            let mut held = catch_up.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(query) = held.retry(routing_id)
                && !send_query(sink.as_ref(), &query)
            {
                held.abandon(&routing_id);
            }
            drop(held);
        }));
    }

    /// The routing IDs the index holds for `context_id`.
    fn context_routing_ids(&self, context_id: &str) -> Vec<[u8; 32]> {
        self.routing_index
            .iter()
            .filter(|(_, owner)| owner.as_str() == context_id)
            .map(|(routing_id, _)| *routing_id)
            .collect()
    }

    /// Writes the read marks of `context_id`'s routing IDs to storage, over
    /// the record this client last read or wrote there.
    ///
    /// # Errors
    ///
    /// [`ClientError::StorageBackend`] when the write fails. The live marks
    /// stay raised; the stored ones stay lower, so a walk after a restart
    /// re-reads blobs and skips none. [`ClientError::StorageSuperseded`] when
    /// another holder of the store wrote the record after this client read
    /// it: that holder reads the context too, so the store keeps its marks,
    /// and the context is poisoned, as its snapshot write would be.
    fn persist_read_marks(&mut self, context_id: &str) -> Result<(), ClientError> {
        if !self.contexts.contains_key(context_id) {
            return Ok(());
        }
        let routing_ids = self.context_routing_ids(context_id);
        let record = self.catch_up().encode(&routing_ids);
        let outcome = self.put_superseding(
            Self::catch_up_key(context_id),
            Some(record),
            &format!("read marks for context '{context_id}'"),
        );
        if matches!(outcome, Err(ClientError::StorageSuperseded { .. }))
            && let Some(state) = self.contexts.get_mut(context_id)
        {
            state.poisoned = true;
        }
        outcome
    }

    /// Writes `value` under `key`, or deletes the key where `value` is
    /// `None`, only over the bytes this client last read or wrote there
    /// ([`Storage::put_if`]), and records the new revision when it lands.
    /// `what` names the record in a backend error.
    ///
    /// # Errors
    ///
    /// [`ClientError::StorageBackend`] when the backend fails,
    /// [`ClientError::ClientClosed`] once the client gave its store back, and
    /// [`ClientError::StorageSuperseded`] when another holder of the store
    /// wrote `key` after this client read it; the store then keeps that
    /// holder's value.
    fn put_superseding(
        &mut self,
        key: String,
        value: Option<Vec<u8>>,
        what: &str,
    ) -> Result<(), ClientError> {
        let written = value.as_deref().map(revision);
        match self
            .storage
            .held()?
            .put_if(&key, self.revisions.get(&key), value)
            .map_err(|e| ClientError::StorageBackend(format!("persisting {what}: {e}")))?
        {
            PutIf::Written => {
                match written {
                    Some(written) => self.revisions.insert(key, written),
                    None => self.revisions.remove(&key),
                };
                Ok(())
            }
            PutIf::Refused { stored } => {
                // A stored snapshot holds key material; wipe this copy.
                drop(stored.map(Zeroizing::new));
                Err(ClientError::StorageSuperseded { key })
            }
        }
    }

    /// Applies a terminal answer to a catch-up page at `routing_id`: sends the
    /// next page and persists the mark the completed page raised, or ends the
    /// walk and persists the raised mark.
    ///
    /// # Errors
    ///
    /// [`ClientError::CatchUpPageFailed`] when the page failed, and the
    /// errors of [`Self::persist_read_marks`] when the raised mark cannot be
    /// written.
    fn apply_page_answer(
        &mut self,
        routing_id: [u8; 32],
        answer: PageAnswer,
    ) -> Result<(), ClientError> {
        match answer {
            PageAnswer::Next { query, raised } => {
                if !self.send_query(&query) {
                    self.catch_up().abandon(&routing_id);
                    self.schedule_owed_walk(routing_id);
                }
                match self.routing_index.get(&routing_id).cloned() {
                    Some(context_id) if raised => self.persist_read_marks(&context_id),
                    _ => Ok(()),
                }
            }
            PageAnswer::Done { high } => {
                let raised = high.is_some_and(|high| self.catch_up().raise(routing_id, high));
                // A walk that read a blob it failed to process stays owed.
                self.schedule_owed_walk(routing_id);
                match self.routing_index.get(&routing_id).cloned() {
                    Some(context_id) if raised => self.persist_read_marks(&context_id),
                    _ => Ok(()),
                }
            }
            PageAnswer::Failed { page, reason } => {
                self.schedule_owed_walk(routing_id);
                Err(ClientError::CatchUpPageFailed {
                    routing_id: hex_routing_id(&routing_id),
                    page,
                    reason,
                })
            }
        }
    }

    /// Builds and publishes this member's `PseudonymAnnouncement` (§9.10.4) so
    /// peers learn its per-context routing id.
    ///
    /// The announcement is a §9.16 double-encrypted management-adjacent payload
    /// (tagged with [`PSEUDONYM_ANNOUNCEMENT_TAG`]) routed EXCLUSIVELY to the
    /// shared `context_routing_id` — the one channel every member subscribes to for
    /// bootstrap — never to peer pseudonyms. It buffers **no** `MessageSent` (an
    /// announcement is protocol bootstrap, not user history). A no-op (`Ok(())`) if
    /// the local pseudonym has not been derived yet.
    fn announce_pseudonym(&mut self, context_id: &str) -> Result<(), ClientError> {
        let Some(pseudonym) = self.context_ref(context_id)?.local_pseudonym() else {
            return Ok(());
        };
        let announcement = PseudonymAnnouncement {
            tag: PSEUDONYM_ANNOUNCEMENT_TAG.to_owned(),
            member_did: self.signer.did().to_owned(),
            pseudonym,
        };
        let payload = rmp_serde::to_vec_named(&announcement)
            .map_err(|e| ClientError::Codec(format!("serializing pseudonym announcement: {e}")))?;
        // Best-effort delivery (ADR-057, api-design F-API1): a pure TRANSPORT
        // failure to publish the announcement must NOT fail context entry or the
        // triggering receive — the peer will (re-)learn this member's pseudonym via
        // the reciprocal-announce mesh on a later announcement. A crypto/codec error
        // is a real bug and still propagates.
        match self.encrypt_and_fanout(context_id, &payload, false) {
            Err(ClientError::Transport(_)) => Ok(()),
            other => other,
        }
    }

    /// The shared §9.16-encrypt → outer-wrap → relay-fan-out core behind both
    /// [`Self::send_message`] (`record_sent = true`) and
    /// [`Self::announce_pseudonym`] (`record_sent = false`).
    ///
    /// Mirrors the native `messaging_helpers` send fan-out:
    /// 1. Classify the payload (announcement → the shared `context_routing_id`
    ///    ONLY; app data → the announced peer pseudonyms).
    /// 2. For app data, guard the empty registry: `member_count > 1` with no
    ///    announced peer is a retryable [`ClientError::PseudonymRegistryEmpty`]
    ///    (raised BEFORE any crypto advance); a lone member with no peers is a
    ///    silent `Ok(())` no-op (zero frames, zero state advance).
    /// 3. §9.16 double-encrypt, wrap in an [`OuterEnvelope`] with a **zeroed**
    ///    cleartext `routing_id` (the routing id rides the `PUBLISH`, not the
    ///    envelope), and publish one identical `PUBLISH` per routing id.
    ///
    /// The advanced MLS ratchet is persisted BEFORE the frames are published, so a
    /// crash after publish cannot leave durable state behind a frame peers already
    /// received (the same poison-on-persist-failure contract as every mutating op).
    fn encrypt_and_fanout(
        &mut self,
        context_id: &str,
        plaintext: &[u8],
        record_sent: bool,
    ) -> Result<(), ClientError> {
        let sender_did = self.signer.did().to_owned();
        let relay_sink = Arc::clone(&self.relay_sink);
        let is_announcement = is_pseudonym_announcement_payload(plaintext);

        // Phase 1: routing decision + empty-registry guard, read BEFORE advancing
        // any crypto state so a registry-empty failure consumes no ratchet.
        let state = self.context_mut(context_id)?;
        let routing_ids: Vec<[u8; 32]> = if is_announcement {
            // Bootstrap channel: announcements go to the shared RID ONLY, never
            // unioned with peer pseudonyms.
            vec![context_routing_id(context_id)]
        } else {
            let addrs = state.peer_pseudonym_values();
            let member_count = state.crypto.member_wrapping_keys.len();
            if member_count > 1 && addrs.is_empty() {
                return Err(ClientError::PseudonymRegistryEmpty {
                    context_id: context_id.to_owned(),
                    member_count,
                });
            }
            addrs
        };

        // Lone/empty app-data: nobody to address. A true no-op — no encrypt, no
        // send, no ratchet advance, no MessageSent (mirrors the native lone-member
        // no-op). Announcements always carry the shared RID, so this only fires for
        // app data with zero announced peers.
        if routing_ids.is_empty() {
            return Ok(());
        }

        // Phase 2: advance crypto (sender-key + MLS double-encrypt), and — for app
        // data — buffer the local `MessageSent` history in the SAME borrow so it is
        // persisted atomically with the ratchet advance below.
        let sequence = state.next_sequence(&sender_did)?;
        let ciphertext = state
            .crypto
            .encrypt_message(plaintext, &sender_did, sequence)?;
        if record_sent {
            state.push_event(ContextEvent::MessageSent {
                sender_did: sender_did.clone().into(),
                sequence_number: sequence,
                payload: plaintext.to_vec(),
            });
        }

        // `state` borrow ends (ciphertext + routing_ids are owned). Frame the MLS
        // message in the one relay-visible OuterEnvelope (ADR-002, spec 23
        // §23.4.1), the codec every native publish uses, with a ZEROED cleartext
        // routing_id (§9.10.4 privacy: the relay-visible routing id is the
        // per-peer PUBLISH address below, not the envelope; a curious relay
        // reads nothing linkable off the envelope).
        // Every frame this client publishes is a Content message: an
        // application message, or a pseudonym announcement, which the native
        // runtime also sends as Content. Its TTL comes from the same mapping the
        // native runtime uses (spec 09 §9.10.2 "Blob TTL by message type").
        let ttl = BlobTtl::for_message_type(scp_protocol::envelope::inner::MessageType::Content);
        let blob = OuterEnvelope::frame_mls_message(&[0u8; 32], None, ttl, ciphertext)
            .map_err(|e| ClientError::Codec(format!("framing the MLS message: {e}")))?
            .to_bytes()
            .map_err(|e| ClientError::Codec(format!("serializing outer envelope: {e}")))?;

        // Persist the advanced ratchet (+ buffered MessageSent) BEFORE publishing.
        self.persist_context(context_id)?;

        // Fan out: one PUBLISH per routing id, identical blob. App data is NEVER
        // published to the shared `context_routing_id` (only announcements are —
        // enforced by the classification above).
        //
        // ATOMICITY (api-design M1): the ratchet already advanced and persisted ONCE
        // above, so this send must NOT prompt a caller retry that would re-fan the
        // message with a NEW sequence (duplicate delivery). Mirroring the native
        // `messaging_helpers` fan-out, a per-peer send failure is collected and the
        // loop CONTINUES; the call returns `Ok` if AT LEAST ONE send succeeded
        // (partial delivery is not retried — peers who missed it re-sync via later
        // traffic), and only a TOTAL failure surfaces `Transport` (a retry then
        // re-fans a NEW message, producing a tolerable sequence GAP, never a
        // duplicate).
        let publish_ttl = scp_relay_client::PublishTtl::new(ttl.secs())
            .map_err(|e| ClientError::Codec(format!("PUBLISH blob_ttl: {e}")))?;
        let mut any_success = false;
        let mut last_transport_err: Option<String> = None;
        for routing_id in routing_ids {
            let frame = ClientMessage::Publish {
                ref_id: None,
                routing_id,
                recipient_hint: None,
                lifetime: scp_relay_client::BlobLifetime::Ttl(publish_ttl),
                // Every TTL PUBLISH carries a claim (ADR-004 operation 1). This
                // client sends no DELETE, so it draws a fresh token for each
                // PUBLISH and discards it, and the row stays until its TTL.
                delete_token_hash: Some(scp_protocol::node::delete_claim::discarded_claim(&blob)),
                blob: blob.clone(),
                write_key: None,
            }
            .to_bytes()
            .map_err(|e| ClientError::Codec(format!("serializing PUBLISH: {e}")))?;
            match relay_sink.send(frame) {
                Ok(()) => any_success = true,
                Err(e) => last_transport_err = Some(e),
            }
        }
        if any_success {
            Ok(())
        } else {
            // No addressee received the frame. (`routing_ids` was non-empty — the
            // lone/empty no-op returned earlier — so a `None` here is unreachable,
            // but map it to a typed transport error rather than a silent success.)
            Err(ClientError::Transport(
                last_transport_err.unwrap_or_else(|| "all fan-out sends failed".to_owned()),
            ))
        }
    }

    /// The synchronous **inbound pump**: feeds one relay frame the embedder
    /// received into the driver (ADR-057 transport slice).
    ///
    /// A browser's WebSocket `onmessage` handler calls this for every binary frame
    /// the relay pushes. A [`RelayMessage::Blob`] is resolved through the
    /// [`Self::routing_index`] to the owning context, its [`OuterEnvelope`] is
    /// unwrapped, and the inner MLS ciphertext is driven through
    /// [`Self::receive_message`] — which decrypts, classifies a pseudonym
    /// announcement (recording the peer's routing id) or an application message
    /// (buffering it for [`Self::drain_events`]), or applies a membership Commit.
    ///
    /// A `BLOB` on an **unknown** routing id (not in the index — e.g. a late frame
    /// for a closed context) is dropped, not an error: the relay is an untrusted
    /// pipe and may deliver frames this client no longer tracks.
    ///
    /// The `query_complete` `EVENT` of a catch-up page drives that routing id's
    /// walk ([`Self::resubscribe_all`]): it sends the next page, or ends the walk
    /// and persists the routing id's raised read mark. A `BLOB` read while no walk
    /// of its routing id is owed raises that mark (`09-security-model.md` §9.10.2,
    /// "The point it last read"): a walk is owed from its start until it ends at
    /// a short page, so a walk that failed keeps the mark at its last completed
    /// page until a later reconnect walks the routing id again. Other non-`BLOB`
    /// node frames (`OK` / `EVENT` / `PONG`) are control acknowledgements with no
    /// driver state to advance and are ignored; any other relay [`RelayMessage::Err`] is surfaced as a
    /// [`ClientError::Transport`] diagnostic so the embedder can log it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Codec`] if the frame or the wrapped envelope cannot
    /// be deserialized, [`ClientError::CatchUpPageFailed`] if a catch-up page
    /// failed, [`ClientError::StorageBackend`] if a raised read mark cannot be
    /// written, [`ClientError::Transport`] if the node reported another error,
    /// or any error [`Self::receive_message`] raises for a resolved blob (a decrypt
    /// / membership / persist failure). A frame for an unknown routing id is NOT an
    /// error.
    pub fn handle_relay_frame(&mut self, frame: &[u8]) -> Result<(), ClientError> {
        let message = RelayMessage::from_bytes(frame)
            .map_err(|_| ClientError::Codec("a relay frame did not decode".to_owned()))?;
        match message {
            RelayMessage::Blob {
                routing_id,
                blob_id,
                stored_at,
                blob,
                ..
            } => {
                // Resolve the routing id to the owning context. Unknown → drop.
                let Some(context_id) = self.routing_index.get(&routing_id).cloned() else {
                    return Ok(());
                };
                // A walk in flight here reads its cursor from every BLOB, a
                // repeated one included. A read BLOB raises the routing id's
                // read mark only while no walk of it is owed, so a walk that
                // failed or never sent its QUERY keeps the mark below the
                // blobs it did not read, and a BLOB this client fails to
                // process holds the mark below it until a walk reads it
                // again (§9.10.2, "The point it last read").
                self.catch_up().observe(&routing_id, (stored_at, blob_id));
                if let Err(e) = self.receive_stored_blob(&context_id, routing_id, &blob) {
                    self.catch_up().hold(routing_id, stored_at);
                    self.schedule_owed_walk(routing_id);
                    return Err(e);
                }
                let raised = self.catch_up().raise_live(routing_id, stored_at);
                if raised {
                    self.persist_read_marks(&context_id)?;
                }
                Ok(())
            }
            // The terminal answer to a catch-up page's QUERY.
            RelayMessage::Event {
                ref_id: Some(ref_id),
                event: NodeEvent::QueryComplete { count },
            } => {
                // Bound first: the lock must not span the answer's handling.
                let completed = self.catch_up().complete(&ref_id, count);
                match completed {
                    Some((routing_id, answer)) => self.apply_page_answer(routing_id, answer),
                    None => Ok(()),
                }
            }
            RelayMessage::Err { ref_id, code, msg } => {
                let reason = relay_error_text(code, &msg);
                let failed =
                    ref_id.and_then(|ref_id| self.catch_up().fail(&ref_id, reason.clone()));
                match failed {
                    Some((routing_id, answer)) => self.apply_page_answer(routing_id, answer),
                    None => Err(ClientError::Transport(reason)),
                }
            }
            // OK / EVENT / PONG and the bridge session frames: no driver
            // state to advance in the participant message path.
            RelayMessage::Ok { .. }
            | RelayMessage::Event { .. }
            | RelayMessage::Pong { .. }
            | RelayMessage::BridgeSessionOpen { .. }
            | RelayMessage::BridgeData { .. }
            | RelayMessage::BridgeSessionCredit { .. }
            | RelayMessage::BridgeSessionClose { .. } => Ok(()),
        }
    }

    /// Drives one stored blob a node delivered at `routing_id` of `context_id`
    /// through [`Self::receive_on_channel`], benign-dropping what a node may
    /// legitimately deliver and this client cannot process.
    ///
    /// # Errors
    ///
    /// As [`Self::handle_relay_frame`] for a resolved blob.
    fn receive_stored_blob(
        &mut self,
        context_id: &str,
        routing_id: [u8; 32],
        blob: &[u8],
    ) -> Result<(), ClientError> {
        // The channel is the routing id it arrived on: the shared
        // `context_routing_id` carries pseudonym ANNOUNCEMENTS; this
        // member's own pseudonym carries APP data. This selects the
        // per-channel replay floor (§9.10.4 reorder — see `RecvChannel`).
        let channel = if routing_id == context_routing_id(context_id) {
            RecvChannel::Announcement
        } else {
            RecvChannel::App
        };
        // The one ADR-002 envelope; its `encrypted_blob` is the MLS
        // message (spec 23 §23.4.1). A malformed frame is refused here,
        // before any MLS work.
        let envelope = OuterEnvelope::unframe_mls_message(blob)
            .map_err(|e| ClientError::Codec(format!("unframing relay blob: {e}")))?;
        // The relay is an untrusted pipe: it may deliver a frame this client
        // cannot process (a self-echo of its own publish; an out-of-order or
        // too-early announcement before its sender key / at the wrong epoch;
        // a replay; a content/channel mismatch; relay-injected junk that
        // MLS-decrypts to garbage) or a stale frame for a closed context.
        // Propagating those as `Err` would THROW into the tab's `onmessage`
        // (a relay error-spam vector — M-C). Categorize instead:
        match self.receive_on_channel(context_id, &envelope.encrypted_blob, channel) {
            Ok(_) => Ok(()),
            // Stale routing_index entry for a closed context — benign. Kept a
            // SEPARATE arm from the `Ok` success case (identical body, distinct
            // meaning): merging an `Ok(_)` success with an `Err(UnknownContext)`
            // benign-drop into one pattern would mix the two categories and lose
            // this per-case rationale.
            #[allow(clippy::match_same_arms)]
            Err(ClientError::UnknownContext(_)) => Ok(()),
            // This member's own publish echoed back (relay has no publisher
            // exclusion) — expected, counted separately.
            Err(ClientError::Mls(MlsError::CannotDecryptOwnMessage)) => {
                self.dropped_self_echo += 1;
                Ok(())
            }
            // Any other DECRYPT-PATH failure on this KNOWN routing id (a junk
            // blob that MLS-decrypts to garbage → `Mls`/`Codec`; a
            // misdirected sender-key seal → `SenderKey`; a too-early/replayed
            // frame or content/channel mismatch → `Driver`/`ChannelContentMismatch`):
            // a benign DROP, counted for observability. Excluded (and thus
            // still propagated): a persist failure (`StorageBackend` / poison
            // / corrupt) is a REAL error, and an `UnsupportedMembershipChange`
            // (a Remove-bearing Commit) is a legitimate protocol event, not
            // decrypt junk — both must surface, not be silently swallowed.
            Err(
                ClientError::Mls(_)
                | ClientError::SenderKey(_)
                | ClientError::Codec(_)
                | ClientError::ChannelContentMismatch
                | ClientError::Driver(_),
            ) => {
                self.dropped_undecryptable += 1;
                Ok(())
            }
            // Persist/poison/storage failures + membership events surface.
            Err(e) => Err(e),
        }
    }

    /// Receives an inbound MLS message in `context_id`: decrypts an application
    /// message, or applies a membership-changing Commit, converging the event
    /// log either way.
    ///
    /// A **membership** leaf (`MemberJoined`) is stamped with the convergent
    /// committer timestamp recovered from the Commit's own **authenticated** MLS
    /// AAD (ADR-057), not supplied by the caller — so this method takes only the
    /// ciphertext. Application messages are not convergent leaves (ADR-011), so a
    /// received message stamps no leaf.
    ///
    /// - **Application message** → produces a `MessageReceived` event (buffered
    ///   for [`Self::drain_events`]) and appends **no** event-log leaf (ADR-011
    ///   excludes `MessageSent` from the convergent Merkle log). Returns `true`.
    /// - **Membership-changing Commit (add)** → advances the MLS epoch and, for
    ///   each member the Commit adds, appends the SAME convergent `MemberJoined`
    ///   leaf the committer appended — committer DID + the authenticated timestamp
    ///   recovered from the Commit AAD and adopted **verbatim** — and records the
    ///   added member. This is what makes an EXISTING member's log and membership
    ///   set converge with the committer's and the new joiner's in a multi-party
    ///   context (§9.9.3). Returns `false` (no application payload was produced).
    /// - **No-add Commit** (e.g. a self-update) → advances the MLS epoch, stamps
    ///   no leaf, records no member. Returns `false`.
    /// - **Bare proposal** → not stored; no leaf, returns `false`.
    ///
    /// # Convergent-timestamp authentication (ADR-057)
    ///
    /// The timestamp stamped on each `MemberJoined` leaf is bound into the
    /// Commit's `FramedContent.authenticated_data` at commit time by the
    /// committer, and is covered by the committer's MLS leaf signature and — under
    /// the `PURE_CIPHERTEXT` policy — the `PrivateMessage` AEAD tag. `scp-mls`
    /// recovers it from openmls's *verified* `ProcessedMessage::aad()` (after
    /// signature + AEAD verification) and every receiver adopts it **verbatim** —
    /// there is no receiver-side plausibility window (a per-receiver clock verdict
    /// would itself be a §9.9.3 violation: honest members whose clocks straddled
    /// the value would diverge). So the value is authenticated, not trusted on the
    /// wire: a hostile relay that alters it breaks the AEAD tag and the frame is
    /// rejected at decrypt, and no member other than the committer can author a
    /// frame carrying it. There is no loose transported `u64` left for an in-path
    /// attacker to forge.
    ///
    /// Two residuals remain, each out of this slice's scope:
    /// - **Joiner-trusts-adder replay.** A *new* joiner adopts the adder's
    ///   replayed event-log stream verbatim (via [`Self::join_context_encrypted`]);
    ///   independently re-verifying each historical leaf against a per-leaf
    ///   committer signature is the leaf-signing / custody slice, not this one.
    /// - **Authenticated committer lie.** The AAD binding proves *who* authored
    ///   the timestamp, but a malicious *committer* can still bind a false value.
    ///   That is the pre-existing MLS insider-equivocation class (a malicious
    ///   committer can already fork receivers by sending different commits to
    ///   different members); it is bounded once per-leaf committer signatures land
    ///   (ADR-057 §23.13), not by re-adjudicating the value on receive.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context has been poisoned by a
    /// prior failed persist,
    /// [`ClientError::UnsupportedMembershipChange`] if the Commit removes a
    /// member (Slice 2 has no convergent removal-leaf transport). In that case
    /// `scp-mls` rejected the Commit *before* merging, so the context's MLS
    /// epoch, SCP membership, and event log are left mutually consistent
    /// (pre-remove) and the context stays usable — the driver surfaces the gap
    /// rather than half-applying it. Returns [`ClientError::Mls`] wrapping a
    /// convergent-timestamp failure (missing / malformed AAD — ADR-057) if an
    /// add-Commit carries no authenticated timestamp or a malformed one; this is
    /// raised *pre-merge*, so the epoch is unchanged. Otherwise returns a
    /// crypto/leaf error on failure. A [`ClientError::StorageBackend`] from the
    /// post-receive persist **poisons** the context (the decrypt already advanced
    /// the durable ratchet's in-memory counterpart, so the diverged state cannot
    /// be safely reused).
    pub fn receive_message(
        &mut self,
        context_id: &str,
        ciphertext: &[u8],
    ) -> Result<ReceiveOutput, ClientError> {
        // Direct delivery (sender-key distributions, the test dumb-pipe) uses the
        // APP replay channel. Relay-pumped frames select their channel by routing
        // id in [`Self::handle_relay_frame`].
        self.receive_on_channel(context_id, ciphertext, RecvChannel::App)
    }

    /// [`Self::receive_message`] with an explicit [`RecvChannel`] (the relay
    /// routing id it arrived on — see [`Self::handle_relay_frame`]).
    ///
    /// The channel selects the per-sender replay floor (§9.10.4 announcement
    /// reorder). A **self-echo** — this member's own frame delivered back by the
    /// untrusted relay (which has no publisher exclusion) — surfaces as
    /// [`MlsError::CannotDecryptOwnMessage`] and is DROPPED benignly (no state
    /// change, no persist), symmetric with the unknown-routing_id drop.
    fn receive_on_channel(
        &mut self,
        context_id: &str,
        ciphertext: &[u8],
        channel: RecvChannel,
    ) -> Result<ReceiveOutput, ClientError> {
        // This member's own DID — needed for the self-collision check in the
        // §9.10.4 ingest, and as the `local_did` when it seals its own sender key to
        // a member a bystander add introduces (INVARIANT 2).
        let self_did = self.signer.did().to_owned();
        let state = self.context_mut(context_id)?;
        // Any successful `decrypt_message` mutates persistent MLS state — it
        // ratchets forward (application), merges a staged commit (add Commit),
        // installs an incoming sender key (management distribution), or ratchets
        // past a proposal. So every non-error outcome is persisted
        // after the `state` borrow ends. Only the rejected Remove-bearing Commit
        // (which `scp-mls` dropped BEFORE merging, leaving MLS + SCP state
        // unchanged) returns without a write.
        // Set when this receive recorded a NEW peer pseudonym (a DID not previously
        // in the registry). Drives a post-persist RECIPROCAL announcement so that
        // peer learns THIS member's pseudonym — the mesh-completion half of the
        // §9.10.4 announce mesh (the joiner announces on join as the seed; every
        // member reciprocates on learning a new peer, guarded per-DID so the cascade
        // converges — see the module docs).
        let mut learned_new_peer = false;
        // Decrypt-path failures (self-echo `CannotDecryptOwnMessage`, replay,
        // out-of-order/too-early announcement, content/channel mismatch) propagate;
        // `handle_relay_frame` categorizes them into benign drops + counters, and a
        // direct caller of `receive_message` sees them.
        let decrypted = state.crypto.decrypt_message(ciphertext, channel)?;
        let outcome = match decrypted {
            Inbound::Application {
                sender_did,
                plaintext,
            } => {
                // §9.10.4 ingest: an inbound application plaintext may be a peer's
                // `PseudonymAnnouncement` rather than user data. Delegated to
                // `ingest_application_plaintext`, which runs the shared, wasm-safe
                // decision core (with this member's OWN pseudonym included in the
                // collision check — S1) and maps its verdict; it reports whether a
                // NEW peer was recorded, to drive the reciprocal announce below.
                let (out, new_peer) =
                    ingest_application_plaintext(state, context_id, sender_did, plaintext);
                learned_new_peer = new_peer;
                out
            }
            Inbound::SenderKeyInstalled { .. } => {
                // A peer's sender key was HPKE-opened and installed into the store
                // by `decrypt_message` (§9.16.1/§9.16.2). No application payload, no
                // leaf, no ContextEvent — just persist the updated store below so a
                // reopened tab keeps the key.
                ReceiveOutput {
                    application: false,
                    sender_key_distributions: Vec::new(),
                }
            }
            Inbound::UnsupportedMembershipChange {
                sender_did: _committer_did,
                removed_dids,
            } => {
                // Slice 2 is the participant add path. A Commit that EVICTS a
                // member has no convergent removal-leaf transport yet (there is
                // no committer-side op that stamps a `MemberLeft` leaf with a
                // convergent timestamp to transport, the way `add_member`
                // transports one for adds). Merging it while dropping the
                // membership leaf would silently diverge this member's log from
                // the committer's — exactly the bug this method fixes for adds.
                //
                // FAIL-CLOSED WITHOUT SKEW: `scp-mls` already REJECTED this
                // Commit *before* merging (it inspected the staged commit's
                // Remove proposals and dropped the StagedCommit), so the MLS
                // group is still on its pre-Commit epoch and this context's MLS
                // state, SCP membership set, and event log all remain mutually
                // consistent (pre-remove). The context is left fully usable; we
                // simply surface the gap to the caller rather than silently
                // diverging. The caller may keep using the context on the old
                // epoch. No state changed, so no snapshot is written.
                return Err(ClientError::UnsupportedMembershipChange(format!(
                    "received a Commit removing {} member(s) ({}); convergent \
                     removal is out of ADR-057 Slice 2 scope",
                    removed_dids.len(),
                    removed_dids.join(", ")
                )));
            }
            Inbound::Commit {
                sender_did: committer_did,
                added_dids,
                added_wrapping_keys,
                members,
                committer_timestamp_secs,
            } => {
                // `scp-mls` admitted the Commit on its post-commit tree and
                // merged it; the directory follows that tree (a rotated key
                // replaces the recorded one, added members enter). Infallible,
                // so the directory cannot fall behind the merged epoch.
                let added: Vec<&str> = added_dids.iter().map(String::as_str).collect();
                state.follow_tree(&members, &added);
                // A no-add Commit (e.g. a self-update) has `committer_timestamp_secs
                // == None` and empty `added_dids` by construction: it advanced the
                // MLS epoch inside `scp-mls` but stamps no membership leaf and
                // records no member. An add-Commit carries `Some(timestamp)`.
                let mut sender_key_distributions = Vec::new();
                if let Some(timestamp) = committer_timestamp_secs {
                    // For each added member, append the identical convergent
                    // `MemberJoined` leaf the committer appended: actor = committer
                    // DID, timestamp = the authenticated convergent value `scp-mls`
                    // recovered from the Commit's verified AAD and adopted verbatim
                    // (ADR-057), empty payload. The sequence + prev_hash are
                    // recomputed from this member's current log, which (by the
                    // convergence invariant) is at the same state the committer's
                    // was before the add — so the leaf is byte-identical. Then
                    // record the member in the wrapping-key directory (with the
                    // wrapping key `scp-mls` recovered from the Add proposal, 1:1
                    // with `added_dids`).
                    //
                    // ADR-057 sender-key distribution INVARIANT 2 (bystander
                    // re-distribution): this existing member also HPKE-seals its OWN
                    // sender key to each newly-added member, so the new member can
                    // decrypt this member's messages. Without this, push
                    // distribution is incomplete — the joiner only learns the
                    // adder's key (from the add) and its own, never the bystanders'.
                    for (added_did, added_wrapping_key) in
                        added_dids.iter().zip(added_wrapping_keys.iter())
                    {
                        state.append_log_event(
                            EventType::MemberJoined,
                            &committer_did,
                            Vec::new(),
                            timestamp,
                        )?;
                        sender_key_distributions.push(state.crypto.seal_sender_key_distribution(
                            &self_did,
                            added_did,
                            added_wrapping_key,
                        )?);
                    }
                    // No pseudonym re-announcement is triggered here: the newcomer
                    // learns this member's pseudonym via the RECIPROCAL mesh — when
                    // the newcomer announces (on its own join) and this member
                    // records it as a new peer, this member reciprocates. Announcing
                    // at add/bystander-Commit time instead would seal at an epoch the
                    // newcomer has already ratcheted past by the time it processes
                    // the frame (MLS forward secrecy), producing a dead frame.
                }
                ReceiveOutput {
                    application: false,
                    sender_key_distributions,
                }
            }
            Inbound::Proposal { .. } => ReceiveOutput::default(),
        };
        // `state` borrow ends above. Persist the mutated MLS/log/membership state
        // (including any send-ratchet advance from a bystander re-distribution).
        self.persist_context(context_id)?;
        // RECIPROCAL pseudonym announcement (§9.10.4 mesh completion): if this
        // receive recorded a NEW peer, re-announce this member's own pseudonym so
        // that peer learns it. The guard (`ingest` reports `new_peer` only the first
        // time a DID is recorded) makes the cascade converge — a re-announce of an
        // already-known peer never fires. `announce_pseudonym` is best-effort on the
        // transport, so a publish failure does not fail this receive.
        if learned_new_peer {
            self.announce_pseudonym(context_id)?;
        }
        Ok(outcome)
    }

    /// Drains all buffered receive events for `context_id` in FIFO order,
    /// persisting the now-emptied buffer.
    ///
    /// The receive buffer round-trips through the snapshot, so draining mutates
    /// persisted state: the emptied buffer is persisted before the events are
    /// returned, so a restore does not re-deliver already-drained messages. An
    /// empty drain changes nothing and skips the write.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context has been poisoned by a
    /// prior failed persist, or [`ClientError::StorageBackend`] /
    /// [`ClientError::Mls`] if persisting the emptied buffer fails (which also
    /// **poisons** the context — the buffer was emptied in memory but the emptied
    /// state was not durably recorded, so a restore would re-deliver the drained
    /// messages).
    pub fn drain_events(&mut self, context_id: &str) -> Result<Vec<ContextEvent>, ClientError> {
        let events = self.context_mut(context_id)?.drain_events();
        if !events.is_empty() {
            self.persist_context(context_id)?;
        }
        Ok(events)
    }

    /// Buffers `events` as if this client had received them, so a test reaches a
    /// full receive buffer without a message for every event in it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] when this client holds no context
    /// `context_id`.
    #[cfg(any(test, feature = "testing"))]
    pub fn buffer_events_for_testing(
        &mut self,
        context_id: &str,
        events: impl IntoIterator<Item = ContextEvent>,
    ) -> Result<(), ClientError> {
        let context = self.context_mut(context_id)?;
        for event in events {
            context.push_event(event);
        }
        Ok(())
    }

    /// Closes and removes `context_id`, destroying its crypto state.
    ///
    /// Destroying the MLS group releases the group key schedule, after which no
    /// further message in this context can be decrypted by this participant
    /// (forward secrecy — ADR-057 lose-device-lose-history).
    ///
    /// # Close is ABANDON, not RECOVER
    ///
    /// For a **poisoned** context (see [`ClientError::ContextPoisoned`]) there are
    /// two mutually-exclusive terminal paths, and this method is the abandoning one:
    /// - **RECOVER** — discard this client and rebuild via [`ScpClient::new`] over
    ///   the same storage; restore rebuilds the context from its last *durable*
    ///   snapshot, unpoisoned by construction. The durable snapshot is preserved.
    /// - **ABANDON** — this method. It deletes the durable snapshot, so closing a
    ///   poisoned context **permanently forfeits recovery**: once closed there is
    ///   no last-durable state left to reconstruct from. Use it to deliberately
    ///   discard a diverged (or any) context.
    ///
    /// Closing is the safe escape hatch for a poisoned context: unlike every other
    /// op it does not go through the poison guard, so a diverged context can always
    /// be discarded and closed cleanly (the durable deletes are safe and idempotent
    /// regardless of poison).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held, or
    /// [`ClientError::StorageBackend`] if deleting the pending-join blob or the
    /// persisted snapshot fails. On such a failure the in-memory context is left
    /// intact — still held, and still whatever it already was (live or poisoned) —
    /// and no crypto state is torn down, so the close can be retried. The delete
    /// ordering below ensures a partial failure preserves, rather than strands, the
    /// recoverable snapshot.
    pub fn close_context(&mut self, context_id: &str) -> Result<(), ClientError> {
        if !self.contexts.contains_key(context_id) {
            return Err(ClientError::UnknownContext(context_id.to_owned()));
        }
        // Delete the DURABLE state before touching in-memory state — a
        // forward-secrecy invariant: were the order reversed, a delete that failed
        // after the in-memory teardown would leave a context in-memory-gone but
        // still durably present, and a reopened tab would restore a "closed"
        // context. There is no manifest to update: restore enumerates by prefix, so
        // a deleted blob is simply never listed, and `delete` is idempotent, so a
        // retry after a partial failure is safe.
        //
        // Delete the pending-join blob FIRST and the context snapshot LAST. The
        // context snapshot is the recoverable state — the one [`Self::new`] restores
        // from — whereas the pending blob only matters for an unfinished join. If
        // the two deletes are not atomic and the first succeeds but the second
        // fails, this ordering leaves the *context snapshot* present, so a healthy
        // context stays recoverable and the caller can retry the close — rather than
        // deleting the recoverable snapshot first and then stranding the pending
        // blob with no snapshot. (A healthy context usually has no pending blob at
        // all, so its delete is a harmless idempotent no-op.)
        //
        // The non-resurrection guarantee is stated against the SYNCHRONOUS store
        // the driver sees. Under the browser write-behind model (see the
        // `scp-client-wasm` storage module docs) that store is an in-memory mirror
        // whose deletes are flushed to durable `IndexedDB` asynchronously; the
        // guarantee holds against the durable store ONLY if the embedder keeps that
        // store a strict PREFIX of the issued mutations — which requires BOTH FIFO
        // ordering AND failing closed stickily on any durable-write fault (halting
        // the chain so a later op never lands after an earlier one faulted; FIFO
        // alone leaves a non-uniform fault as a gap). Both are the embedder's
        // obligation, not something this crate can enforce — see the
        // `scp-client-wasm` storage module docs.
        //
        // Each delete lands only over the record this client last read or
        // wrote ([`Self::put_superseding`]), so a close never removes a
        // record another holder advanced; a refusal poisons the context.
        for (key, what) in [
            (Self::catch_up_key(context_id), "read marks"),
            (Self::pending_key(context_id), "pending join"),
            (Self::ctx_key(context_id), "snapshot"),
        ] {
            let outcome =
                self.put_superseding(key, None, &format!("{what} for context '{context_id}'"));
            if matches!(outcome, Err(ClientError::StorageSuperseded { .. }))
                && let Some(state) = self.contexts.get_mut(context_id)
            {
                state.poisoned = true;
            }
            outcome?;
        }
        // Durable state is gone; tear down in-memory state. Destroying the MLS
        // group releases the group key schedule, after which no further message in
        // this context can be decrypted by this participant (forward secrecy —
        // ADR-057 lose-device-lose-history).
        self.pending_joins.remove(context_id);
        let routing_ids = self.context_routing_ids(context_id);
        self.catch_up().forget(&routing_ids);
        if let Some(mut state) = self.contexts.remove(context_id) {
            destroy_group(&mut state.crypto.mls_group)?;
        }
        Ok(())
    }

    // ----------------------------------------------------------------------
    // Sender-key rotation (§9.16.5)
    // ----------------------------------------------------------------------

    /// Rotates this participant's §9.16 sender key and re-distributes it to every
    /// member (§9.16.5), returning the distributions to deliver.
    ///
    /// Generates a fresh sender key, increments the monotonic sender-key epoch,
    /// and HPKE-seals the new key to every other member's stable wrapping key. The
    /// caller delivers each returned [`SenderKeyDistribution`] to its `target_did`
    /// via [`Self::receive_message`]; recipients accept the higher epoch under
    /// `set_checked` monotonicity and reject any stale earlier-epoch key.
    ///
    /// Note: an in-tab MVP has no signed `SenderKeyEpochAdvance` notification and
    /// no pull path — rotation is an unsigned push over the same
    /// management-message channel as the join/add distributions. Peers that are
    /// offline during the push do not receive the new key until a future push
    /// (the offline-re-drive gap is a documented residual pending the pull path).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context diverged,
    /// [`ClientError::Driver`] on sender-key-epoch overflow, or a seal/frame error.
    /// A [`ClientError::StorageBackend`] from the post-rotation persist **poisons**
    /// the context (the new key advanced in memory but was not durably recorded).
    pub fn rotate_sender_key(
        &mut self,
        context_id: &str,
    ) -> Result<Vec<SenderKeyDistribution>, ClientError> {
        let self_did = self.signer.did().to_owned();
        let state = self.context_mut(context_id)?;
        let distributions = state.crypto.rotate_sender_key(&self_did)?;
        // `state` borrow ends; persist the rotated key + advanced send ratchet.
        self.persist_context(context_id)?;
        Ok(distributions)
    }

    // ----------------------------------------------------------------------
    // Queries
    // ----------------------------------------------------------------------

    /// Returns the ids of every context this client holds (live and poisoned
    /// alike), sorted.
    ///
    /// A reopened tab uses this to list the conversations restore reconstructed
    /// from storage — without it, a fresh client would hold its restored contexts
    /// but expose no way to enumerate them. Poisoned contexts ARE listed (they are
    /// still held; the caller may need to see them to know a reconstruction is due),
    /// so this is the one query that does not filter poison.
    #[must_use]
    pub fn context_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.contexts.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Reports whether `context_id` is [`Live`](ContextStatus::Live),
    /// [`Poisoned`](ContextStatus::Poisoned), or [`Absent`](ContextStatus::Absent)
    /// — the non-throwing predicate form of the poison guard.
    ///
    /// Unlike the mutating ops and `Result`-returning queries (which raise
    /// [`ClientError::ContextPoisoned`] on a diverged context) and the `Option`
    /// observers (which collapse "poisoned" into `None`, indistinguishable from
    /// "absent"), this lets a caller cleanly branch on all three states — for
    /// example, to decide between RECOVER and ABANDON for a poisoned context (see
    /// [`ContextStatus`]) without provoking the error.
    #[must_use]
    pub fn context_status(&self, context_id: &str) -> ContextStatus {
        match self.contexts.get(context_id) {
            None => ContextStatus::Absent,
            Some(state) if state.poisoned => ContextStatus::Poisoned,
            Some(_) => ContextStatus::Live,
        }
    }

    /// Returns the member DIDs of `context_id`, or `None` if not held (or
    /// poisoned — see [`Self::live_context_ref`]).
    #[must_use]
    pub fn member_dids(&self, context_id: &str) -> Option<Vec<String>> {
        self.live_context_ref(context_id)
            .map(PerContextState::member_dids)
    }

    /// Returns the event-log Merkle root for `context_id`, or `None` if not held
    /// (or poisoned — see [`Self::live_context_ref`]).
    #[must_use]
    pub fn event_log_root(&self, context_id: &str) -> Option<[u8; 32]> {
        self.live_context_ref(context_id)
            .map(PerContextState::event_log_root)
    }

    /// Returns the event-log leaf count for `context_id`, or `None` if not held
    /// (or poisoned — see [`Self::live_context_ref`]).
    #[must_use]
    pub fn event_log_leaf_count(&self, context_id: &str) -> Option<u64> {
        self.live_context_ref(context_id)
            .map(PerContextState::event_log_leaf_count)
    }

    /// Returns the event-log leaf hashes (sequence order) for `context_id`, or
    /// `None` if not held (or poisoned — see [`Self::live_context_ref`]).
    ///
    /// Used to assert the §9.9.3 per-leaf convergence property: two members'
    /// leaves for the same logical event are byte-identical.
    #[must_use]
    pub fn event_log_leaf_hashes(&self, context_id: &str) -> Option<Vec<[u8; 32]>> {
        self.live_context_ref(context_id)
            .map(PerContextState::event_log_leaf_hashes)
    }

    /// Returns the MLS group epoch for `context_id`.
    ///
    /// The MLS epoch advances on every applied Commit. It is exposed so callers
    /// (and convergence/consistency tests) can observe that the MLS layer and the
    /// SCP layer stay in step — e.g. that a rejected (Remove-bearing) Commit did
    /// NOT half-advance the epoch while leaving membership/log behind.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::ContextPoisoned`] if the context diverged, or
    /// [`ClientError::Mls`] if the MLS group has been destroyed.
    pub fn mls_epoch(&self, context_id: &str) -> Result<u64, ClientError> {
        let state = self.context_ref(context_id)?;
        Ok(state.crypto.mls_group.epoch()?)
    }

    // ----------------------------------------------------------------------
    // Persistence (ADR-057 T2 — snapshot/restore through the Storage backend)
    // ----------------------------------------------------------------------

    /// Key prefix for a context's participant snapshot blob. One blob per context
    /// is the atomicity unit (a single `put`); contexts are enumerated by this
    /// prefix on restore — there is no separate manifest to keep consistent.
    const CTX_KEY_PREFIX: &'static str = "scp-client/ctx/";

    /// Key prefix for a context's pending-join material blob (the private half of
    /// an unconsumed `KeyPackage`), retained between
    /// [`Self::generate_key_package_for_join`] and
    /// [`Self::join_context_encrypted`].
    const PENDING_KEY_PREFIX: &'static str = "scp-client/pending/";

    /// Key prefix for a context's read marks: the highest `stored_at` read per
    /// routing ID of the context (`09-security-model.md` §9.10.2, "The point it
    /// last read").
    const CATCH_UP_KEY_PREFIX: &'static str = "scp-client/catch-up/";

    /// The storage key holding `context_id`'s participant snapshot.
    fn ctx_key(context_id: &str) -> String {
        format!("{}{context_id}", Self::CTX_KEY_PREFIX)
    }

    /// The storage key holding `context_id`'s pending-join material.
    fn pending_key(context_id: &str) -> String {
        format!("{}{context_id}", Self::PENDING_KEY_PREFIX)
    }

    /// The storage key holding `context_id`'s read marks.
    fn catch_up_key(context_id: &str) -> String {
        format!("{}{context_id}", Self::CATCH_UP_KEY_PREFIX)
    }

    /// Writes `context_id`'s current state to storage as a single snapshot blob,
    /// **poisoning the context** if the write fails.
    ///
    /// Called at the end of every state-mutating op — *after* the in-memory state
    /// has already advanced irreversibly (the MLS ratchet cannot be un-advanced,
    /// and the op has already appended its event-log leaf). The blob is one atomic
    /// `put`, so a crash leaves either the last committed snapshot or the prior one
    /// — never a torn intra-context state (ADR-057 crash-consistency). There is no
    /// manifest to keep in step: restore enumerates by key prefix.
    ///
    /// If persistence fails on ANY step (serialization or the backend write), the
    /// durable snapshot is now strictly older than the live in-memory state: the
    /// two have diverged. This method sets the context's poison flag before
    /// propagating the error, so every subsequent op refuses the diverged context
    /// with [`ClientError::ContextPoisoned`] rather than handing out ciphertext /
    /// leaves no peer or reopened tab will ever see. The caller recovers by
    /// reconstructing via [`Self::new`] from the last durable snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::UnknownContext`] if the context is not held,
    /// [`ClientError::Mls`] if the MLS state cannot be serialized,
    /// [`ClientError::StorageCorrupt`] if the snapshot cannot be serialized, or
    /// [`ClientError::StorageBackend`] if the backend write fails, or
    /// [`ClientError::StorageSuperseded`] if another holder of the store wrote
    /// the snapshot after this client read it. Every failure but
    /// `UnknownContext` poisons the context.
    fn persist_context(&mut self, context_id: &str) -> Result<(), ClientError> {
        let outcome = self.build_and_put(context_id);
        if outcome.is_err() {
            // The persist failed AFTER the in-memory ratchet/leaf advanced.
            // Durable and live state have diverged — poison the context so no
            // further op can advance or expose the fork. (`UnknownContext` cannot
            // reach here for a real context, but the guard is harmless if it did.)
            if let Some(state) = self.contexts.get_mut(context_id) {
                state.poisoned = true;
            }
        }
        outcome
    }

    /// Serializes `context_id`'s current state and writes the single snapshot
    /// blob. The build/serialize happens inside a scope so the structured snapshot
    /// (with its key material) is zeroized on drop before the blob leaves for
    /// storage. Pure "do the write" half of [`Self::persist_context`]; the poison
    /// bookkeeping lives in the caller.
    ///
    /// The write lands only over the snapshot this client last read or wrote
    /// ([`Self::put_superseding`]), so a client holding an older snapshot of
    /// the context never rolls the stored one back to an older state.
    fn build_and_put(&mut self, context_id: &str) -> Result<(), ClientError> {
        let mut blob = {
            let state = self
                .contexts
                .get(context_id)
                .ok_or_else(|| ClientError::UnknownContext(context_id.to_owned()))?;
            ContextSnapshot::capture(context_id, self.signer.did(), state)?.to_bytes()?
        };
        self.put_superseding(
            Self::ctx_key(context_id),
            Some(std::mem::take(&mut *blob)),
            &format!("context '{context_id}'"),
        )
    }

    /// Reconstructs every persisted context and pending join for this identity
    /// into the freshly-constructed client. See [`Self::new`] for the atomicity
    /// and fail-closed contract; this is its implementation.
    ///
    /// Contexts and pending joins are each enumerated by key prefix, reconstructed
    /// and (for contexts) checkpoint/owner-verified into staging vectors; only
    /// after ALL succeed are they installed. A single `?` on a corrupt/foreign
    /// snapshot returns before any install, so the half-built client is dropped and
    /// construction fails closed.
    fn restore_from_storage(&mut self) -> Result<(), ClientError> {
        // --- Contexts: enumerate by prefix, reconstruct + verify, stage. ---
        let ctx_keys = self
            .storage
            .held()?
            .list_keys(Self::CTX_KEY_PREFIX)
            .map_err(|e| ClientError::StorageBackend(format!("listing persisted contexts: {e}")))?;
        let mut staged_contexts: Vec<(String, PerContextState)> =
            Vec::with_capacity(ctx_keys.len());
        let mut staged_marks: Vec<Vec<u8>> = Vec::new();
        let mut staged_revisions: Vec<(String, [u8; 32])> = Vec::new();
        for key in ctx_keys {
            let context_id = key
                .strip_prefix(Self::CTX_KEY_PREFIX)
                .unwrap_or(&key)
                .to_owned();
            let blob = self.read_listed_key(&key)?;
            staged_revisions.push((key.clone(), revision(&blob)));
            let snapshot = ContextSnapshot::from_bytes(&blob)?;
            // The blob is keyed by context id; its embedded id must match, or the
            // backend returned the wrong blob (key collision / backend bug).
            if snapshot.context_id() != context_id {
                return Err(ClientError::StorageCorrupt(format!(
                    "snapshot under key '{key}' carries a different context id '{}'",
                    snapshot.context_id()
                )));
            }
            // Owner binding is verified inside `restore` against this client's DID.
            let state = snapshot.restore(self.signer.did())?;
            if let Some(marks) = self.read_marks(&context_id)? {
                staged_revisions.push((Self::catch_up_key(&context_id), revision(&marks)));
                staged_marks.push(marks);
            }
            staged_contexts.push((context_id, state));
        }

        // --- Pending joins: enumerate by prefix, reconstruct, stage. ---
        // A pending blob whose context was already restored is stale (the join
        // completed and the delete was lost to a crash); skip it rather than
        // resurrect a consumed KeyPackage.
        let restored_ids: std::collections::HashSet<&str> =
            staged_contexts.iter().map(|(id, _)| id.as_str()).collect();
        let pending_keys = self
            .storage
            .held()?
            .list_keys(Self::PENDING_KEY_PREFIX)
            .map_err(|e| ClientError::StorageBackend(format!("listing pending joins: {e}")))?;
        let mut staged_pending: Vec<(String, PendingJoin)> = Vec::with_capacity(pending_keys.len());
        for key in pending_keys {
            let context_id = key
                .strip_prefix(Self::PENDING_KEY_PREFIX)
                .unwrap_or(&key)
                .to_owned();
            let blob = self.read_listed_key(&key)?;
            // Every listed record's revision is staged, a stale one's too,
            // so a later conditional delete of it lands.
            staged_revisions.push((key.clone(), revision(&blob)));
            if restored_ids.contains(context_id.as_str()) {
                continue;
            }
            let pending = self.restore_pending_blob(&key, &context_id, &blob)?;
            staged_pending.push((context_id, pending));
        }

        // Decode every read-mark record before installing anything.
        let catch_up = CatchUp::restore(&staged_marks)
            .map_err(|e| ClientError::StorageCorrupt(format!("restoring read marks: {e}")))?;

        // All snapshots reconstructed + verified cleanly — commit atomically.
        *self.catch_up() = catch_up;
        self.revisions.extend(staged_revisions);
        for (id, state) in staged_contexts {
            self.contexts.insert(id, state);
        }
        for (id, pending) in staged_pending {
            self.pending_joins.insert(id, pending);
        }

        // Rebuild the transport routing state for every restored context (ADR-057
        // transport slice): re-derive the local pseudonym from the restored,
        // deterministic MLS key (it is NOT persisted — it is a pure function of the
        // MLS key, which the snapshot carries), rebuild the routing index, and
        // re-subscribe over the socket. Peers' announced pseudonyms WERE persisted
        // (in the snapshot), so no re-announcement is emitted here — a restored
        // member re-announces only when it next takes part in a membership change,
        // and peers likewise re-announce to it (matching the native restore model).
        let restored_ids: Vec<String> = self.contexts.keys().cloned().collect();
        for context_id in restored_ids {
            self.install_local_routing(&context_id)?;
        }
        Ok(())
    }

    /// Decodes and verifies the pending join `blob` read under `key` for
    /// `context_id`: bound to this client's identity and to `context_id`, with
    /// a wrapping keypair that matches.
    ///
    /// # Errors
    ///
    /// [`ClientError::StorageCorrupt`] for a blob that does not decode, names
    /// another context or carries a bad keypair, and
    /// [`ClientError::StorageIdentityMismatch`] for one bound to another
    /// identity.
    fn restore_pending_blob(
        &self,
        key: &str,
        context_id: &str,
        blob: &[u8],
    ) -> Result<PendingJoin, ClientError> {
        // Unwrap the scp-client pending envelope (the scp-mls blob + the
        // published wrapping keypair). The wrapping secret moves out below,
        // leaving zeros in `persisted`'s slot; `persisted` wipes the blob
        // when this function returns.
        let mut persisted: PersistedPendingJoin = rmp_serde::from_slice(blob).map_err(|e| {
            ClientError::StorageCorrupt(format!(
                "deserializing pending join under key '{key}': {e}"
            ))
        })?;
        // `restore_pending_join` returns the identity + context the blob was
        // bound to at capture; verify BOTH here, fail closed. A swapped blob
        // that belongs to another identity is an identity confusion
        // (StorageIdentityMismatch); one whose embedded context id disagrees
        // with its storage key is a corrupt/mislabeled blob (StorageCorrupt).
        let (provider, signer, bound_owner_did, bound_context_id) =
            restore_pending_join(&persisted.mls_blob)?;
        if bound_owner_did != self.signer.did() {
            return Err(ClientError::StorageIdentityMismatch(format!(
                "pending join under key '{key}' is bound to identity \
                 '{bound_owner_did}', not this client '{}'",
                self.signer.did()
            )));
        }
        if bound_context_id != context_id {
            return Err(ClientError::StorageCorrupt(format!(
                "pending join under key '{key}' carries a different context id \
                 '{bound_context_id}'"
            )));
        }
        // §9.5: the persisted wrapping secret must be a valid P-256 scalar whose
        // public key is exactly the persisted point, or the completed join would
        // open with a key no peer seals to. Fail closed.
        scp_crypto::p256::check_keypair(
            &persisted.wrapping_secret,
            persisted.wrapping_public.as_bytes(),
        )
        .map_err(|e| {
            ClientError::StorageCorrupt(format!(
                "pending join under key '{key}' carries an invalid wrapping keypair: {e}"
            ))
        })?;
        Ok(PendingJoin {
            signer,
            provider,
            wrapping_public: persisted.wrapping_public,
            wrapping_secret: std::mem::take(&mut persisted.wrapping_secret),
        })
    }

    /// Reads `context_id`'s read-mark record, absent until a read raised a mark.
    ///
    /// # Errors
    ///
    /// [`ClientError::StorageBackend`] when the read fails.
    fn read_marks(&self, context_id: &str) -> Result<Option<Vec<u8>>, ClientError> {
        let key = Self::catch_up_key(context_id);
        self.storage
            .held()?
            .get(&key)
            .map_err(|e| ClientError::StorageBackend(format!("reading '{key}': {e}")))
    }

    /// Reads a key that `list_keys` just reported. A `None` here means the key
    /// vanished between the enumeration and the read (a concurrent delete or a
    /// backend inconsistency), which fails closed rather than being treated as a
    /// benign absence — restore is all-or-nothing.
    fn read_listed_key(&self, key: &str) -> Result<Vec<u8>, ClientError> {
        self.storage
            .held()?
            .get(key)
            .map_err(|e| ClientError::StorageBackend(format!("reading '{key}': {e}")))?
            .ok_or_else(|| {
                ClientError::StorageBackend(format!(
                    "listed key '{key}' vanished before it could be read"
                ))
            })
    }
}

/// Ingests a decrypted application plaintext (§9.10.4): a peer's pseudonym
/// announcement, ordinary user data, or a rejected announcement.
///
/// Runs the shared, wasm-safe [`classify_pseudonym_announcement`] decision core
/// (identical to the native runtime's, so accept/reject cannot drift) over this
/// member's peer registry and maps the verdict:
/// - **Accept** → record the peer's routing id; buffer a `PseudonymAnnounced`
///   event when the recorded pseudonym is new **or changed** (an identical
///   re-announce is deduped and emits nothing); NOT an application message
///   (`application: false`).
/// - **`NotAnnouncement`** → buffer the `MessageReceived` local history. Per
///   ADR-011 exclusion taxonomy §2 a received application message is NOT a
///   convergent Merkle leaf, so NO event-log leaf is appended (the event log /
///   Merkle root is unchanged); `application: true`.
/// - **Rejected** → a tagged announcement that failed a §9.10.4 security check
///   (forged `member_did`, reserved/colliding routing id) is dropped without
///   recording anything or surfacing a payload.
///
/// Returns `(ReceiveOutput, learned_new_peer)`. `learned_new_peer` is `true` only
/// when an announcement was **accepted for a DID not previously in the registry**,
/// so the caller can reciprocal-announce exactly once per new peer (§9.10.4 mesh
/// completion, converges).
///
/// # Own-pseudonym collision guard (S1)
///
/// The shared classifier is passed this member's own `local_pseudonym`, so a
/// forged `attacker_did → victim_pseudonym` announcement is rejected as a collision
/// (the classifier owns the S1 guard centrally — see
/// [`classify_pseudonym_announcement`]; native passes its own local pseudonym the
/// same way). No per-frame registry clone is needed.
fn ingest_application_plaintext(
    state: &mut PerContextState,
    context_id: &str,
    sender_did: String,
    plaintext: Vec<u8>,
) -> (ReceiveOutput, bool) {
    match classify_pseudonym_announcement(
        &plaintext,
        &sender_did,
        context_id,
        Some(&state.peer_pseudonyms),
        // A browser member does not rotate (§9.10.4.A browser interim), so it
        // holds no previous routing ID: its current one is the whole own set.
        &state.local_pseudonym().into_iter().collect::<Vec<_>>(),
    ) {
        PseudonymAnnouncementDecision::Accept { member_did, record } => {
            let previous = state.peer_pseudonyms.get(&member_did).map(|r| r.routing_id);
            let learned_new_peer = previous.is_none();
            state.record_peer_pseudonym(member_did.clone(), record);
            let pseudonym = record.routing_id;
            // Emit the `PseudonymAnnounced` observability event when the recorded
            // pseudonym is NEW **or CHANGED** — i.e. a first-contact peer, or a
            // KNOWN peer that rotated its pseudonym and re-announced a different
            // value. Emitting on change (not merely first-contact) surfaces the
            // address rotation to a stream watcher; recording it silently would
            // hide a live routing change. An IDENTICAL re-announce (the reciprocal
            // cascade re-sends the same value idempotently) does NOT change the
            // recorded pseudonym, so no event fires — that dedup keeps an N-party
            // mesh from emitting N noisy duplicates per peer. NOTE: this is a
            // strictly wider predicate than `learned_new_peer` (which drives the
            // reciprocal-announce and must stay first-time-per-peer so the mesh
            // converges); a rotation emits an event without re-triggering the
            // cascade.
            if previous != Some(pseudonym) {
                state.push_event(ContextEvent::PseudonymAnnounced {
                    member_did,
                    pseudonym,
                });
            }
            (
                ReceiveOutput {
                    application: false,
                    sender_key_distributions: Vec::new(),
                },
                learned_new_peer,
            )
        }
        PseudonymAnnouncementDecision::NotAnnouncement => {
            state.push_event(ContextEvent::MessageReceived {
                sender_did: sender_did.into(),
                payload: plaintext,
            });
            (
                ReceiveOutput {
                    application: true,
                    sender_key_distributions: Vec::new(),
                },
                false,
            )
        }
        // §9.10.4.1: a v2 re-announcement of the recorded epoch and routing ID
        // (`Unchanged`) is consumed and changes nothing, like a rejected
        // announcement; neither is application data nor teaches a new peer.
        PseudonymAnnouncementDecision::Unchanged
        | PseudonymAnnouncementDecision::Rejected { .. } => (
            ReceiveOutput {
                application: false,
                sender_key_distributions: Vec::new(),
            },
            false,
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pending_join_encoding_tests {
    use super::*;

    fn record() -> PersistedPendingJoin {
        PersistedPendingJoin {
            mls_blob: Zeroizing::new(vec![0xA5; 300]),
            wrapping_public: scp_protocol::crypto::hpke::p256::P256Point::try_from(
                scp_crypto::p256::testing::valid_uncompressed_point(0x11),
            )
            .unwrap(),
            wrapping_secret: Zeroizing::new([0x5A; 32]),
        }
    }

    /// The `Zeroizing` blob and wrapping secret encode as the `MessagePack` a
    /// plain `Vec<u8>` and `[u8; 32]` field encode as, and decode back to the
    /// same bytes.
    #[test]
    fn mls_blob_encodes_like_a_plain_byte_vector() {
        #[derive(Serialize)]
        struct Plain {
            mls_blob: Vec<u8>,
            wrapping_public: scp_protocol::crypto::hpke::p256::P256Point,
            wrapping_secret: [u8; 32],
        }
        let persisted = record();
        let plain = Plain {
            mls_blob: persisted.mls_blob.to_vec(),
            wrapping_public: persisted.wrapping_public,
            wrapping_secret: *persisted.wrapping_secret,
        };
        let bytes = rmp_serde::to_vec_named(&persisted).unwrap();
        assert_eq!(bytes, rmp_serde::to_vec_named(&plain).unwrap());
        let back: PersistedPendingJoin = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(*back.mls_blob, *persisted.mls_blob);
        assert_eq!(*back.wrapping_secret, *persisted.wrapping_secret);
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod ingest_emit_tests {
    use super::*;
    use scp_clock::SystemClock;
    use scp_did::{DID, SigningKeyId};
    use scp_mls::group::create_group;
    use scp_protocol::context::membership::ContextEvent;
    use scp_protocol::context::pseudonym::{
        PSEUDONYM_ANNOUNCEMENT_TAG, PSEUDONYM_ANNOUNCEMENT_V2_TAG, PseudonymAnnouncement,
        PseudonymAnnouncementV2, PseudonymRecord, REJECT_COLLISION, REJECT_EPOCH,
        REJECT_V1_AFTER_V2,
    };

    const CTX: &str = "ctx-client-ingest-emit-unit";
    const ALICE: &str = "did:key:z6MkAliceClientIngestEmitFixtureAAAAAAAAA";
    const BOB: &str = "did:key:z6MkBobClientIngestEmitFixtureBBBBBBBBBBBB";

    fn credential(did: &str) -> ScpCredential {
        ScpCredential::new(did.to_owned(), None, SigningKeyId::Active).unwrap()
    }

    /// A single-member encrypted context for ALICE with a distinct local
    /// pseudonym (so a peer announcement never collides with ALICE's own).
    fn alice_state() -> PerContextState {
        let crypto = crate::crypto_state::ContextCryptoState::from_group(
            CTX,
            create_group(
                &credential(ALICE),
                &scp_crypto::p256::testing::uncompressed_point_for(ALICE),
                &SystemClock,
            )
            .unwrap(),
        );
        let mut state = PerContextState::new(CTX, ALICE, crypto);
        state.set_local_pseudonym([0x01u8; 32]);
        state
    }

    /// BOB's authenticated pseudonym announcement wire bytes (sender == claimed).
    fn bob_announcement(pseudonym: [u8; 32]) -> Vec<u8> {
        let announcement = PseudonymAnnouncement {
            tag: PSEUDONYM_ANNOUNCEMENT_TAG.to_owned(),
            member_did: BOB.to_owned(),
            pseudonym,
        };
        rmp_serde::to_vec_named(&announcement).unwrap()
    }

    fn announced_events(state: &PerContextState) -> usize {
        state
            .event_buffer
            .iter()
            .filter(|e| matches!(e, ContextEvent::PseudonymAnnounced { .. }))
            .count()
    }

    /// Emit-on-CHANGE: a first-contact announcement and a CHANGED (rotated)
    /// pseudonym each emit a `PseudonymAnnounced` event, but an IDENTICAL
    /// re-announce (the reciprocal cascade re-sends the same value) emits
    /// nothing. Guards the silent-rotation gap: a known peer that rotates its
    /// routing ID must surface the change to a stream watcher, not update the
    /// registry silently. Mirrors the native `ingest_pseudonym_announcement`
    /// predicate (share-don't-fork — ADR-057).
    #[test]
    fn ingest_emits_pseudonym_announced_on_change_only() {
        let mut state = alice_state();
        let first = [0x42u8; 32];
        let rotated = [0x43u8; 32];

        // (1) First contact — a NEW peer: emits, and records the routing id.
        let (_, learned) =
            ingest_application_plaintext(&mut state, CTX, BOB.to_owned(), bob_announcement(first));
        assert!(
            learned,
            "a first-contact announcement is a newly-learned peer"
        );
        assert_eq!(
            announced_events(&state),
            1,
            "a first-contact announcement must emit a PseudonymAnnounced event"
        );
        assert_eq!(
            state
                .peer_pseudonyms
                .get(&DID(BOB.to_owned()))
                .map(|r| r.routing_id),
            Some(first),
            "the peer registry records BOB's first pseudonym"
        );

        // (2) Identical re-announce — SAME value: no new event, not a new peer.
        let (_, learned) =
            ingest_application_plaintext(&mut state, CTX, BOB.to_owned(), bob_announcement(first));
        assert!(
            !learned,
            "an identical re-announce is not a newly-learned peer"
        );
        assert_eq!(
            announced_events(&state),
            1,
            "an identical re-announce must NOT emit a duplicate PseudonymAnnounced event"
        );

        // (3) Rotation — CHANGED value: emits again (surfaces the address change),
        // but does NOT re-trigger the first-time-per-peer reciprocal cascade.
        let (_, learned) = ingest_application_plaintext(
            &mut state,
            CTX,
            BOB.to_owned(),
            bob_announcement(rotated),
        );
        assert!(
            !learned,
            "a rotation of a KNOWN peer must not re-arm the reciprocal cascade"
        );
        assert_eq!(
            announced_events(&state),
            2,
            "a rotated (changed) pseudonym re-announce must emit a fresh PseudonymAnnounced event"
        );
        assert_eq!(
            state
                .peer_pseudonyms
                .get(&DID(BOB.to_owned()))
                .map(|r| r.routing_id),
            Some(rotated),
            "the peer registry now holds BOB's rotated pseudonym"
        );
    }

    /// BOB's authenticated v2 announcement wire bytes (§9.10.4.1).
    fn bob_announcement_v2(pseudonym_epoch: u64, routing_id: [u8; 32]) -> Vec<u8> {
        rmp_serde::to_vec_named(&PseudonymAnnouncementV2 {
            tag: PSEUDONYM_ANNOUNCEMENT_V2_TAG.to_owned(),
            member_did: BOB.to_owned(),
            pseudonym_epoch,
            routing_id,
        })
        .unwrap()
    }

    fn bob_record(state: &PerContextState) -> Option<PseudonymRecord> {
        state.peer_pseudonyms.get(&DID(BOB.to_owned())).copied()
    }

    /// Spec 09 §9.10.4.1 receipt ordering in the browser client: the record
    /// holds the announced epoch, a same-epoch re-announcement is consumed and
    /// changes nothing, and a lower epoch, an equal epoch with another routing
    /// ID, a v1 announcement after v2, and a routing ID equal to the receiver's
    /// own are each rejected with the registry left as it was.
    #[test]
    fn ingest_applies_v2_epoch_ordering() {
        let mut state = alice_state();
        let v1_id = [0x42u8; 32];
        let e1 = [0x51u8; 32];
        let e2 = [0x52u8; 32];

        // v1, then v2 over the v1 record: accepted, epoch recorded.
        ingest_application_plaintext(&mut state, CTX, BOB.to_owned(), bob_announcement(v1_id));
        let (out, learned) = ingest_application_plaintext(
            &mut state,
            CTX,
            BOB.to_owned(),
            bob_announcement_v2(1, e1),
        );
        assert!(!out.application && !learned);
        assert_eq!(
            bob_record(&state),
            Some(PseudonymRecord {
                routing_id: e1,
                epoch: Some(1),
            })
        );
        assert_eq!(
            announced_events(&state),
            2,
            "v1 then a changed v2 routing ID"
        );

        // Same epoch, same routing ID: consumed, nothing changes, no event.
        let (out, learned) = ingest_application_plaintext(
            &mut state,
            CTX,
            BOB.to_owned(),
            bob_announcement_v2(1, e1),
        );
        assert!(!out.application && !learned);
        assert_eq!(announced_events(&state), 2);

        // Each rejected announcement leaves BOB's record unchanged and is not
        // delivered as application data. The own routing ID is ALICE's
        // `[0x01; 32]` from `alice_state`.
        let before = bob_record(&state);
        for (bytes, reason) in [
            (bob_announcement_v2(0, e2), REJECT_EPOCH),
            (bob_announcement_v2(1, e2), REJECT_EPOCH),
            (bob_announcement(e2), REJECT_V1_AFTER_V2),
            (bob_announcement_v2(2, [0x01u8; 32]), REJECT_COLLISION),
        ] {
            assert_eq!(
                classify_pseudonym_announcement(
                    &bytes,
                    BOB,
                    CTX,
                    Some(&state.peer_pseudonyms),
                    &[[0x01u8; 32]],
                ),
                PseudonymAnnouncementDecision::Rejected {
                    reason,
                    claimed_did: None,
                }
            );
            let (out, learned) =
                ingest_application_plaintext(&mut state, CTX, BOB.to_owned(), bytes);
            assert!(!out.application && !learned, "{reason}");
            assert_eq!(bob_record(&state), before, "{reason}");
        }
        assert_eq!(announced_events(&state), 2);

        // A higher epoch replaces the record and emits.
        ingest_application_plaintext(&mut state, CTX, BOB.to_owned(), bob_announcement_v2(2, e2));
        assert_eq!(
            bob_record(&state),
            Some(PseudonymRecord {
                routing_id: e2,
                epoch: Some(2),
            })
        );
        assert_eq!(announced_events(&state), 3);
        assert_eq!(state.peer_pseudonym_values(), vec![e2]);
    }
}

/// The driver's receive path for a bare Add proposal (security-model spec
/// §9.7.1, the receiver: range only, no clock). It lives inside the crate
/// because no public driver API sends a bare proposal: the test reaches
/// Alice's group to propose, and Bob receives through
/// [`ScpClient::receive_message`].
#[cfg(test)]
#[allow(clippy::expect_used)]
mod received_proposal_tests {
    use std::sync::Arc;

    use scp_clock::{Clock, SystemClock, TestClock};
    use scp_did::SigningKeyId;
    use scp_mls::ScpCredential;
    use scp_mls::group::{generate_key_package_with_context_params, propose_add_member_bare};

    use super::{ScpClient, ScpClientConfig};
    use crate::testing::{ClosedNodeSockets, ManualTimer};
    use crate::{LocalSigner, MemoryStorage, RelaySink};

    const CTX: &str = "ctx-client-received-proposal-unit";
    const ALICE: &str = "did:key:z6MkAliceClientProposalFixtureAAAAAAAAAAA";
    const BOB: &str = "did:key:z6MkBobClientProposalFixtureBBBBBBBBBBBBBB";
    const CAROL: &str = "did:key:z6MkCarolClientProposalFixtureCCCCCCCCCCC";

    /// Accepts and drops every frame; this test delivers directly.
    struct DroppingSink;

    impl RelaySink for DroppingSink {
        fn send(&self, _frame: Vec<u8>) -> Result<(), String> {
            Ok(())
        }
    }

    fn client(did: &str, clock: Arc<dyn Clock>) -> ScpClient {
        ScpClient::new(ScpClientConfig {
            signer: Arc::new(LocalSigner::active(did)),
            storage: Arc::new(MemoryStorage::new()),
            clock,
            relay_sink: Arc::new(DroppingSink),
            node_sockets: Arc::new(ClosedNodeSockets::default()),
            timer: Arc::new(ManualTimer::default()),
        })
        .expect("construct client")
    }

    /// Bob's injected clock stands past Carol's `not_after` while the wall
    /// clock stays inside her `Lifetime`. Bob receives Alice's bare Add
    /// proposal of Carol without error, and nothing about his membership
    /// changes, because a proposal changes no membership until a Commit.
    #[test]
    fn add_proposal_expired_under_receiver_clock_is_received() {
        let real_now = SystemClock.now_secs();
        let mut alice = client(ALICE, Arc::new(TestClock::new(real_now)));
        alice.create_context(CTX).expect("Alice creates");
        let bob_clock = Arc::new(TestClock::new(real_now));
        let mut bob = client(BOB, Arc::clone(&bob_clock) as Arc<dyn Clock>);
        let bob_kp = bob
            .generate_key_package_for_join(CTX)
            .expect("Bob key package");
        let add_bob = alice.add_member(CTX, &bob_kp).expect("Alice adds Bob");
        bob.join_context_encrypted(
            CTX,
            &add_bob.welcome,
            &add_bob.event_log,
            &add_bob.wrapping_keys,
        )
        .expect("Bob joins");

        // Carol's KeyPackage is minted under the wall clock.
        let carol_credential = ScpCredential::new(CAROL.to_owned(), None, SigningKeyId::Active)
            .expect("Carol's credential");
        let (carol_bundle, _carol_signer, _carol_provider) =
            generate_key_package_with_context_params(
                &carol_credential,
                &scp_crypto::p256::testing::uncompressed_point_for(CAROL),
                &SystemClock,
            )
            .expect("Carol's KeyPackage");
        let carol_not_after = carol_bundle.key_package().life_time().not_after();
        let proposal = propose_add_member_bare(
            &mut alice
                .contexts
                .get_mut(CTX)
                .expect("Alice's context")
                .crypto
                .mls_group,
            carol_bundle.key_package(),
        )
        .expect("Alice proposes adding Carol");

        // Bob's injected clock passes Carol's `not_after`; the wall clock
        // does not.
        bob_clock.set(carol_not_after + 1);
        assert!(SystemClock.now_secs() < carol_not_after);
        let epoch_before = bob.mls_epoch(CTX).expect("Bob's epoch");
        let members_before = bob.member_dids(CTX).expect("Bob's members");

        let output = bob
            .receive_message(CTX, &proposal)
            .expect("Bob receives the Add proposal");
        assert!(!output.application, "a proposal is not application data");
        assert!(
            output.sender_key_distributions.is_empty(),
            "a proposal produces no sender-key distribution"
        );
        assert_eq!(
            bob.mls_epoch(CTX).expect("Bob's epoch"),
            epoch_before,
            "a proposal leaves Bob's epoch unchanged"
        );
        assert_eq!(
            bob.member_dids(CTX).expect("Bob's members"),
            members_before,
            "a proposal leaves Bob's member set unchanged"
        );
    }
}
