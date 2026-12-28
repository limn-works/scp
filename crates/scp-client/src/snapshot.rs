//! Serializable per-context participant snapshot (ADR-057 T2, §17.9.1).
//!
//! [`ContextSnapshot`] captures everything the driver needs to resume a single
//! context after the tab is closed and reopened: the MLS crypto state (via the
//! shared [`ScpMlsGroup::serialize_state`](scp_mls::ScpMlsGroup::serialize_state)
//! primitive), the §9.16 sender-key state (local key, per-sender key store,
//! epoch high-water floors, receive-replay tracker), the canonical event-log
//! event stream, the membership set with per-member outgoing sequence counters,
//! and a §9.9.3 checkpoint (the event-log Merkle root). It is the read/write unit
//! the driver persists through the injected [`Storage`](crate::Storage) backend
//! — an in-memory backend (a valid production choice for ephemeral, no-persist
//! clients; also convenient in tests) or `IndexedDB`/OPFS in a browser (ADR-057
//! component 3).
//!
//! # Crash / consistency (ADR-057)
//!
//! A single-tab driver has no actor to serialize per-context writes; instead the
//! driver writes ONE snapshot blob per context via a single `Storage::put` after
//! each state-mutating op completes. A `put` is the atomic unit, so a crash
//! leaves either the last fully-committed snapshot or the prior one — never a
//! torn intra-context state.
//!
//! **What the checkpoint covers.** On restore the `event_log_root` checkpoint
//! is recomputed from the replayed event stream and compared to the recorded
//! root; a mismatch fails the restore closed. This is a **torn-write /
//! corruption / truncation** consistency guard on the *event log* — the recorded
//! root lives inside the same blob, so it is NOT a tamper-resistance mechanism
//! (a party who can rewrite the blob recomputes the root to match). The MLS
//! state, sender keys, and the anti-replay floors (`recv_sequence_tracker`,
//! `sender_key_epochs`) are outside the checkpoint; their integrity — and thus
//! resistance to a blob-rollback that re-opens the §9.16 replay window — rests
//! entirely on the `Storage` backend providing **authenticated** encryption at
//! rest (see the security note below), exactly the ADR-057 tab-custody boundary.
//! The `§9.9.3` recompute is sync-available, as the ADR notes.
//!
//! # The receive buffer IS persisted (and why)
//!
//! The pull-based receive buffer ([`PerContextState::event_buffer`]) — local
//! message history awaiting `drain_events` — round-trips in this snapshot (as
//! `buffered_events`, a variant-aware [`BufferedEvent`] list holding a sender's
//! own `MessageSent` and a receiver's `MessageReceived`), so a message sent or
//! decrypted before a crash-before-drain is delivered exactly once after restore
//! rather than lost. A received message cannot be recovered by relay re-delivery:
//! decrypting it already advanced the MLS ratchet, and that advance is persisted
//! in `mls_state`, so on restore openmls rejects the re-delivered ciphertext with
//! *"the requested secret was deleted to preserve forward secrecy."* Persisting
//! the buffer keeps the persisted `recv_sequence_tracker` floor consistent with
//! the persisted MLS ratchet — both advance together on decrypt and are captured
//! together. This is decrypted plaintext, so it relies on the backend's
//! encryption at rest (below). (`snapshot_restore.rs` pins both the
//! deliver-exactly-once and the FS-rejection properties.)
//!
//! # What this snapshot does NOT carry
//!
//! - **The injected dependencies** — the [`Signer`](crate::Signer),
//!   [`Storage`](crate::Storage), and [`Clock`](scp_clock::Clock) are supplied at
//!   [`ScpClient::new`](crate::ScpClient::new); they are not snapshot state.
//! - **Pending-join material** — the private half of an unconsumed `KeyPackage`
//!   is persisted **separately**, as its own `scp-client/pending/{id}` blob by the
//!   driver (not inside this per-context snapshot), and restored the same way, so
//!   an interrupted join resumes on reopen.
//!
//! # Security — this blob carries raw private key material
//!
//! The MLS state (signer + epoch/HPKE secrets) and the sender keys are private.
//! The blob is NOT self-encrypting and NOT self-authenticating: the `Storage`
//! backend MUST provide **authenticated** encryption at rest (an AEAD-backed
//! store, not merely a confidential one). Confidentiality keeps the keys secret;
//! authentication is what actually prevents a blob-rollback from lowering an
//! anti-replay floor on restore (the checkpoint above does not cover those
//! fields). This is §17.5 and the ADR-057 tab custody/plaintext boundary. Every
//! field holding key material or decrypted plaintext has a type that wipes on
//! drop (`Zeroizing`, or `SenderKey`'s `ZeroizeOnDrop`), so a snapshot wipes
//! those fields when it drops. Buffers that serde and `rmp_serde` allocate and
//! free while decoding a snapshot are wiped as they are freed by the wiping
//! global allocator every shipped artifact installs (security model spec §9.15,
//! freed heap memory), and by nothing in an application that links this crate
//! without `scp-alloc`.

use std::collections::{HashMap, VecDeque};

use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_event_log::tree::{append_unsigned_event, root};
use scp_event_log::{Event, EventLog};
use scp_mls::ScpMlsGroup;
use scp_protocol::context::membership::ContextEvent;
use scp_protocol::crypto::sender_keys::{SenderKey, SenderKeyStore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::context::PerContextState;
use crate::crypto_state::{ContextCryptoState, wrapping_key_from_seed};
use crate::error::ClientError;

/// The on-disk format version of a [`ContextSnapshot`].
///
/// Written into every snapshot and checked on read. A blob whose version this
/// build does not understand is rejected (fail closed) rather than
/// mis-deserialized. Bump this when the snapshot shape changes; SCP is
/// pre-release, so there is no legacy-format migration path — an unknown version
/// is a hard error.
///
/// **v2** widened the persisted receive buffer from `MessageReceived`-only pairs
/// to a variant-aware [`BufferedEvent`] (the driver now also buffers a sender's
/// own `MessageSent` local history — ADR-011 / ADR-057 T3). Pre-release: no
/// migration, a v1 blob is rejected as an unknown version.
///
/// **v3** persists the §9.16.1 stable wrapping key (its 32-byte seed,
/// `wrapping_seed`, §9.5) and the member-wrapping-key **directory**
/// (`member_wrapping_keys`, which replaced the bare `members` DID list — ADR-057
/// sender-key distribution INVARIANT 1/5). Without the persisted seed a
/// reopened tab could not HPKE-open the next distribution; without the directory
/// it could not seal on the next add/rotate. Pre-release: no migration, a v2 blob
/// is rejected as an unknown version.
///
/// **v4** persists the §9.10.4 **peer-pseudonym registry** (`peer_pseudonyms`, the
/// `peer_did → routing_id` address book the app-data fan-out publishes to — ADR-057
/// transport slice). Without it a reopened tab would forget every peer's routing id
/// and could not send app data until peers re-announced. The member's OWN pseudonym
/// (`local_pseudonym`) is deliberately NOT persisted: it is a pure, deterministic
/// function of the MLS signing key (which IS persisted, in `mls_state`), so restore
/// re-derives it — persisting it would be redundant state that could drift.
/// Pre-release: no migration, a v3 blob is rejected as an unknown version.
pub const SNAPSHOT_FORMAT_VERSION: u16 = 4;

/// A buffered, decrypted-but-undrained context event, in serializable form.
///
/// The participant driver buffers three variants of local history for
/// [`crate::ScpClient::drain_events`]: a sender's own `MessageSent` (recorded on
/// [`crate::ScpClient::send_message`]), a receiver's `MessageReceived`
/// (recorded on [`crate::ScpClient::receive_message`]), and a peer's
/// `PseudonymAnnounced`. None is a convergent event-log leaf (ADR-011 exclusion
/// taxonomy §2), so all three live only in this buffer; persisting them keeps
/// the persisted `recv_sequence_tracker` / MLS ratchet consistent with what the
/// tab had decrypted/sent before a crash-before-drain. The two message variants
/// carry decrypted plaintext, so they depend on the backend's encryption at
/// rest (see the module security note); all three are wiped on drop.
#[derive(Serialize, Deserialize, Zeroize)]
enum BufferedEvent {
    /// A message this participant sent (its own local `MessageSent` history).
    Sent {
        /// The sender's DID (this participant).
        sender_did: String,
        /// The per-sender sequence number stamped on the send.
        sequence_number: u64,
        /// The (plaintext) payload that was sent.
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// A message this participant received and decrypted (`MessageReceived`).
    Received {
        /// The sender's DID (a peer).
        sender_did: String,
        /// The decrypted plaintext payload.
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// A peer's pseudonym announcement this participant ingested
    /// (`PseudonymAnnounced` — §9.10.4, ADR-057 transport slice). Carries no
    /// secret material (a DID + a public routing id), but is buffered like the
    /// message variants so `drain_events` delivers it exactly once across a restore.
    /// The durable routing state is the persisted `peer_pseudonyms` registry; this
    /// is the (re-learnable) UI notification.
    Announced {
        /// The announcing peer's DID.
        member_did: String,
        /// The 32-byte routing id the peer announced.
        pseudonym: [u8; 32],
    },
}

impl BufferedEvent {
    /// The [`ContextEvent`] this buffered event restores to, moving its
    /// payload without a copy. A method rather than inline in
    /// [`ContextSnapshot::restore`], which would exceed clippy's
    /// `too_many_lines` limit.
    fn into_context_event(self) -> ContextEvent {
        match self {
            Self::Sent {
                sender_did,
                sequence_number,
                payload,
            } => ContextEvent::MessageSent {
                sender_did: sender_did.into(),
                sequence_number,
                payload,
            },
            Self::Received {
                sender_did,
                payload,
            } => ContextEvent::MessageReceived {
                sender_did: sender_did.into(),
                payload,
            },
            Self::Announced {
                member_did,
                pseudonym,
            } => ContextEvent::PseudonymAnnounced {
                member_did: member_did.into(),
                pseudonym,
            },
        }
    }
}

/// A serializable snapshot of one context's participant state.
///
/// Round-trips through [`Self::capture`] / [`Self::restore`] and
/// [`Self::to_bytes`] / [`Self::from_bytes`]. See the module docs for the
/// security contract and the crash/consistency model.
#[derive(Serialize, Deserialize)]
pub struct ContextSnapshot {
    /// Format version (see [`SNAPSHOT_FORMAT_VERSION`]).
    format_version: u16,
    /// The context id this snapshot belongs to.
    context_id: String,
    /// The DID of the identity that owns this snapshot (the client's DID at
    /// capture time). Restore rejects a snapshot whose owner does not match the
    /// restoring client's DID — a snapshot's MLS/sender-key state belongs to one
    /// identity and must not be adopted under another.
    owner_did: String,
    /// The MLS crypto state, serialized by
    /// [`ScpMlsGroup::serialize_state`](scp_mls::ScpMlsGroup::serialize_state),
    /// in the wiping buffer that call returns. It encodes as one `bin`, and an
    /// array of integers, which earlier builds wrote, still decodes.
    #[serde(with = "scp_mls::snapshot::stored_bytes::secret")]
    mls_state: Zeroizing<Vec<u8>>,
    /// This participant's own §9.16 sender key.
    local_sender_key: SenderKey,
    /// This participant's monotonic sender-key epoch (§9.16.5).
    sender_key_epoch: u64,
    /// Other members' sender keys for this context: `(sender_did, key)` pairs.
    /// The `Zeroizing` vector wipes its whole buffer on drop, including the
    /// slots restore drains keys out of.
    sender_key_entries: Zeroizing<Vec<(String, SenderKey)>>,
    /// Per-sender epoch high-water floors for this context: `(sender_did, epoch)`
    /// pairs. Persisted so the sender-key rollback-protection floor survives a
    /// restart (mirrors the native runtime crypto snapshot, §17.9.1).
    sender_key_epochs: Vec<(String, u64)>,
    /// Receive-replay tracker: `(sender_did, last_epoch, last_sequence)`.
    /// Persisted so a replay/reorder window is not re-opened across a restart.
    recv_sequence_tracker: Vec<(String, u64, u64)>,
    /// The full ordered event-log stream. Replayed on restore to reconstruct a
    /// byte-identical [`EventLog`] (same leaves, same root — §9.9.3).
    events: Vec<Event>,
    /// The pull-based receive buffer — decrypted-but-undrained local message
    /// history as variant-aware [`BufferedEvent`]s, in FIFO order. Persisted so a
    /// message sent or decrypted before a crash-before-drain is NOT lost: it
    /// survives in the encrypted-at-rest snapshot and is returned by
    /// `drain_events` after restore (a received message cannot be recovered by
    /// relay re-delivery — decrypting it already advanced and persisted the MLS
    /// forward-secrecy ratchet). This is decrypted plaintext, so it depends on the
    /// backend's encryption at rest (see the module security note). The driver
    /// buffers `MessageSent` (a sender's own history), `MessageReceived`, and
    /// `PseudonymAnnounced`, so [`BufferedEvent`]'s three variants are its
    /// complete representation.
    /// Wiped on drop, payloads included.
    buffered_events: Zeroizing<Vec<BufferedEvent>>,
    /// This participant's §9.16.1 stable wrapping key as its 32-byte
    /// MLKEM1024-P384 seed, the form §9.5 gives a private key. [`Self::restore`]
    /// expands it, so the public key a reopened tab publishes and the key it
    /// opens with come from one value and cannot disagree. Wiped on drop.
    /// Depends on the backend's authenticated encryption at rest (see the
    /// module security note).
    wrapping_seed: Zeroizing<[u8; 32]>,
    /// The member-wrapping-key **directory**: `(did, scp_wrapping_key)` pairs. This
    /// IS the membership set (ADR-057 sender-key distribution INVARIANT 1) — it
    /// replaced the bare `members` DID list — so a reopened tab can seal sender
    /// keys to every member on the next add/rotate. Each key is a 1,665-byte
    /// MLKEM1024-P384 public key, validated (§9.5) when the snapshot decodes.
    #[serde(with = "crate::crypto_state::serde_wrapping_directory")]
    member_wrapping_keys: Vec<(String, MlKem1024P384PublicKey)>,
    /// Per-member next-outgoing message sequence numbers: `(did, sequence)`.
    member_sequence_numbers: Vec<(String, u64)>,
    /// The §9.10.4 peer-pseudonym registry: `(peer_did, record)` pairs — every
    /// peer's announced per-context relay routing id and, for a v2 announcement,
    /// its epoch (§9.10.4.1 receipt ordering; `epoch` is `#[serde(default)]`, so a
    /// record without it decodes as v1). ADR-057 transport slice.
    /// Persisted so a reopened tab can immediately fan app data out to known peers
    /// without waiting for them to re-announce. Excludes this member's own
    /// pseudonym (re-derived from the MLS key on restore, not persisted).
    peer_pseudonyms: Vec<(String, scp_protocol::context::pseudonym::PseudonymRecord)>,
    /// The §9.9.3 checkpoint: the event-log Merkle root at snapshot time. On
    /// restore, the root recomputed from `events` MUST equal this, or the blob is
    /// rejected as a torn/corrupt/truncated event stream. This binds the event
    /// log only (the root is stored in-blob, so it is not tamper-resistant — see
    /// the module security note); it is a consistency guard, not authentication.
    event_log_root: [u8; 32],
}

impl Drop for ContextSnapshot {
    fn drop(&mut self) {
        // Exists only as a move guard: `local_sender_key` is inline, so restore
        // must take it with `mem::replace`, which zeroes its slot, and a
        // partial move out is a
        // compile error (E0509). Every field wipes itself through its type.
    }
}

#[expect(drop_bounds, reason = "asserts the E0509 move guard")]
const _: fn() = || {
    const fn guard<T: Drop>() {}
    guard::<ContextSnapshot>();
};

// SECURITY: manual `Debug` redacts key material and the (potentially sensitive)
// event payloads. `Clone` is intentionally NOT derived — the snapshot holds raw
// sender keys and the MLS signer/epoch secrets and must not be freely
// duplicated.
impl std::fmt::Debug for ContextSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextSnapshot")
            .field("format_version", &self.format_version)
            .field("context_id", &self.context_id)
            .field("owner_did", &self.owner_did)
            .field(
                "mls_state",
                &format_args!("[{} bytes, REDACTED]", self.mls_state.len()),
            )
            .field("local_sender_key", &"[REDACTED]")
            .field("sender_key_epoch", &self.sender_key_epoch)
            .field(
                "sender_key_entries",
                &format_args!("[{} entries, REDACTED]", self.sender_key_entries.len()),
            )
            .field("sender_key_epochs", &self.sender_key_epochs)
            .field("recv_sequence_tracker", &self.recv_sequence_tracker)
            .field("events", &format_args!("[{} events]", self.events.len()))
            .field(
                "buffered_events",
                &format_args!("[{} events, REDACTED]", self.buffered_events.len()),
            )
            .field("wrapping_seed", &"[REDACTED]")
            .field(
                "member_wrapping_keys",
                &format_args!("[{} members]", self.member_wrapping_keys.len()),
            )
            .field("member_sequence_numbers", &self.member_sequence_numbers)
            .field(
                "peer_pseudonyms",
                &format_args!("[{} peers]", self.peer_pseudonyms.len()),
            )
            .field("event_log_root", &hex_root(&self.event_log_root))
            .finish()
    }
}

impl ContextSnapshot {
    /// Captures the current state of `state` (belonging to `context_id`, owned by
    /// `owner_did`) into a serializable snapshot.
    ///
    /// `owner_did` is the capturing client's DID; [`Self::restore`] rejects a
    /// snapshot whose `owner_did` does not match the restoring client, so one
    /// identity's MLS/sender-key state can never be adopted under another.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Mls`] if the MLS group state cannot be serialized
    /// (destroyed group, poisoned provider lock), or [`ClientError::Driver`] if
    /// the receive buffer holds an event other than `MessageSent`,
    /// `MessageReceived`, or `PseudonymAnnounced` (an internal invariant
    /// violation — the driver only ever buffers those three variants).
    pub fn capture(
        context_id: &str,
        owner_did: &str,
        state: &PerContextState,
    ) -> Result<Self, ClientError> {
        let crypto: &ContextCryptoState = &state.crypto;
        // Stays in its wiping buffer, which moves (no copy) into `Self`.
        let mls_state = crypto.mls_group.serialize_state()?;

        let sender_key_entries: Zeroizing<Vec<(String, SenderKey)>> = Zeroizing::new(
            crypto
                .sender_key_store
                .get_all(&crypto.context_id)
                .into_iter()
                .collect(),
        );
        let sender_key_epochs = crypto
            .sender_key_store
            .epochs_for_context(&crypto.context_id);
        let recv_sequence_tracker: Vec<(String, u64, u64)> = crypto
            .recv_sequence_tracker
            .iter()
            .map(|(did, (epoch, seq))| (did.clone(), *epoch, *seq))
            .collect();

        let member_sequence_numbers: Vec<(String, u64)> = state
            .member_sequence_numbers
            .iter()
            .map(|(did, seq)| (did.clone(), *seq))
            .collect();

        // §9.10.4 peer-pseudonym registry (ADR-057 transport slice). The own
        // pseudonym is not captured — it is re-derived from the MLS key on restore.
        let peer_pseudonyms: Vec<(String, scp_protocol::context::pseudonym::PseudonymRecord)> =
            state
                .peer_pseudonyms
                .iter()
                .map(|(did, record)| (did.0.clone(), *record))
                .collect();

        // Convert the receive buffer (decrypted-but-undrained local history) into
        // the persisted variant-aware form. The driver buffers `MessageSent` (a
        // sender's own history) and `MessageReceived`; any other variant is an
        // internal invariant violation and fails closed rather than being silently
        // dropped (the payload is never logged).
        let mut buffered_events = Zeroizing::new(Vec::with_capacity(state.event_buffer.len()));
        for event in &state.event_buffer {
            match event {
                ContextEvent::MessageSent {
                    sender_did,
                    sequence_number,
                    payload,
                } => buffered_events.push(BufferedEvent::Sent {
                    sender_did: sender_did.0.clone(),
                    sequence_number: *sequence_number,
                    payload: payload.clone(),
                }),
                ContextEvent::MessageReceived {
                    sender_did,
                    payload,
                } => buffered_events.push(BufferedEvent::Received {
                    sender_did: sender_did.0.clone(),
                    payload: payload.clone(),
                }),
                ContextEvent::PseudonymAnnounced {
                    member_did,
                    pseudonym,
                } => buffered_events.push(BufferedEvent::Announced {
                    member_did: member_did.0.clone(),
                    pseudonym: *pseudonym,
                }),
                _ => {
                    return Err(ClientError::Driver(
                        "receive buffer holds an event that is not MessageSent, MessageReceived, \
                         or PseudonymAnnounced; only those are buffered by the participant driver"
                            .to_owned(),
                    ));
                }
            }
        }

        Ok(Self {
            format_version: SNAPSHOT_FORMAT_VERSION,
            context_id: context_id.to_owned(),
            owner_did: owner_did.to_owned(),
            mls_state,
            local_sender_key: crypto.local_sender_key.clone(),
            sender_key_epoch: crypto.sender_key_epoch,
            sender_key_entries,
            sender_key_epochs,
            recv_sequence_tracker,
            events: state.events(),
            buffered_events,
            wrapping_seed: Zeroizing::new(*crypto.wrapping_key.seed()),
            member_wrapping_keys: crypto.wrapping_keys_snapshot(),
            member_sequence_numbers,
            peer_pseudonyms,
            event_log_root: state.event_log_root(),
        })
    }

    /// Reconstructs a live [`PerContextState`] from this snapshot, verifying the
    /// `owner_did` binding and the §9.9.3 checkpoint.
    ///
    /// First rejects a snapshot whose `owner_did` does not equal
    /// `expected_owner_did` (the restoring client's DID) — adopting another
    /// identity's MLS/sender-key state would be an identity confusion. Then
    /// rebuilds the crypto state (MLS group + sender keys), the receive buffer,
    /// replays the event stream into a fresh [`EventLog`], restores membership and
    /// sequence counters, and — crucially — recomputes the event-log Merkle root
    /// and compares it to the recorded checkpoint. A mismatch means the persisted
    /// event stream and its recorded root disagree (a torn/corrupt/truncated
    /// blob), so restore fails closed. (This binds the event log only; whole-blob
    /// authenticity rests on the backend's authenticated encryption at rest — see
    /// the module security note.)
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::StorageIdentityMismatch`] if the snapshot belongs to
    /// a different identity, [`ClientError::Mls`] if the MLS state cannot be
    /// reconstructed, [`ClientError::EventLog`] if the persisted event stream does
    /// not chain cleanly on replay, or [`ClientError::StorageCorrupt`] if the
    /// recomputed checkpoint does not match the recorded root.
    pub fn restore(mut self, expected_owner_did: &str) -> Result<PerContextState, ClientError> {
        // Identity binding: reject another identity's snapshot before touching any
        // crypto state (cheapest fail-closed check).
        if self.owner_did != expected_owner_did {
            return Err(ClientError::StorageIdentityMismatch(format!(
                "snapshot for context '{}' is owned by '{}', not this client '{expected_owner_did}'",
                self.context_id, self.owner_did,
            )));
        }

        // §9.5: the stored seed expands to the wrapping key; a seed that names
        // no key, or the all-zero seed of a wiped slot, fails closed rather
        // than installing a key no peer seals to.
        let wrapping_key = wrapping_key_from_seed(&self.wrapping_seed).map_err(|reason| {
            ClientError::StorageCorrupt(format!(
                "snapshot for context '{}' carries an invalid wrapping key: {reason}",
                self.context_id
            ))
        })?;

        // Reconstruct crypto state. `deserialize_state` fails closed on a group
        // that is not on the SCP ciphersuite or whose leaf signer is not a
        // valid key pair.
        let mls_group = ScpMlsGroup::deserialize_state(&self.mls_state)?;

        let mut sender_key_store = SenderKeyStore::new();
        // Restore epoch high-water floors FIRST (authoritative marks), then the
        // key material. The two maps are independent (`restore_epoch_high_water`
        // touches only epochs, `set_unchecked` only keys), so no floor is lost.
        for (did, epoch) in std::mem::take(&mut self.sender_key_epochs) {
            sender_key_store.restore_epoch_high_water(&self.context_id, &did, epoch);
        }
        for (did, key) in self.sender_key_entries.drain(..) {
            sender_key_store.set_unchecked(&self.context_id, &did, key);
        }

        let recv_sequence_tracker: HashMap<String, (u64, u64)> =
            std::mem::take(&mut self.recv_sequence_tracker)
                .into_iter()
                .map(|(did, epoch, seq)| (did, (epoch, seq)))
                .collect();

        // Move the local sender key out, leaving a zeroed placeholder that is
        // wiped when the snapshot drops. Stack copies the move makes are not
        // wiped.
        let local_sender_key =
            std::mem::replace(&mut self.local_sender_key, SenderKey::from_bytes([0u8; 32]));

        // Rebuild the member-wrapping-key directory (the authoritative member set).
        let member_wrapping_keys: HashMap<String, MlKem1024P384PublicKey> =
            std::mem::take(&mut self.member_wrapping_keys)
                .into_iter()
                .collect();

        let crypto = ContextCryptoState {
            mls_group,
            local_sender_key,
            context_id: self.context_id.clone(),
            sender_key_epoch: self.sender_key_epoch,
            sender_key_store,
            recv_sequence_tracker,
            // In-memory only (idempotent announcements; not snapshotted). A restored
            // context starts with an empty announcement floor — see `RecvChannel`.
            recv_announcement_tracker: HashMap::new(),
            wrapping_key,
            member_wrapping_keys,
        };

        // Rebuild the event log by replaying the persisted stream through the
        // canonical append path (validates chaining), then verify the checkpoint.
        let mut event_log = EventLog::new(self.context_id.clone());
        for event in &self.events {
            append_unsigned_event(&mut event_log, event)?;
        }
        let recomputed = root(&event_log);
        if recomputed != self.event_log_root {
            // The key material is wiped as `crypto` and `self` drop.
            return Err(ClientError::StorageCorrupt(format!(
                "checkpoint mismatch for context '{}': recomputed event-log root {} \
                 does not match the recorded root {} (torn/corrupt/truncated snapshot)",
                self.context_id,
                hex_root(&recomputed),
                hex_root(&self.event_log_root),
            )));
        }

        let member_sequence_numbers: HashMap<String, u64> =
            std::mem::take(&mut self.member_sequence_numbers)
                .into_iter()
                .collect();

        // §9.10.4 peer-pseudonym registry (ADR-057 transport slice). The own
        // pseudonym is re-derived from the MLS key by the driver after restore
        // (`ScpClient::install_local_routing`), so `local_pseudonym` starts `None`.
        let peer_pseudonyms: HashMap<
            scp_did::DID,
            scp_protocol::context::pseudonym::PseudonymRecord,
        > = std::mem::take(&mut self.peer_pseudonyms)
            .into_iter()
            .map(|(did, record)| (scp_did::DID::from(did), record))
            .collect();

        // Rebuild the receive buffer (decrypted-but-undrained local history) in
        // FIFO order, so a message sent or decrypted before the tab closed is
        // delivered exactly once after restore (a received message cannot be
        // recovered by relay re-delivery — the MLS ratchet that decrypted it is
        // persisted and advanced). The drained `Zeroizing` vector wipes its
        // buffer when the snapshot drops.
        let event_buffer: VecDeque<ContextEvent> = self
            .buffered_events
            .drain(..)
            .map(BufferedEvent::into_context_event)
            .collect();

        let state = PerContextState {
            crypto,
            event_log,
            member_sequence_numbers,
            event_buffer,
            peer_pseudonyms,
            // Re-derived from the restored MLS key by the driver after restore.
            local_pseudonym: None,
            // A restored context IS the last durable state — nothing has diverged,
            // so it is unpoisoned by construction (the poison flag is in-memory
            // session state, never serialized).
            poisoned: false,
        };

        Ok(state)
    }

    /// Serializes this snapshot to a `MessagePack` blob for storage.
    ///
    /// The blob carries the MLS signer and group secrets, so it is returned in
    /// a buffer wiped on drop (security model spec §9.15 step 2).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::StorageCorrupt`] if the snapshot cannot be
    /// serialized into a durable blob (unreachable for a well-formed snapshot).
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        rmp_serde::to_vec_named(self)
            .map(Zeroizing::new)
            .map_err(|e| ClientError::StorageCorrupt(format!("serializing context snapshot: {e}")))
    }

    /// Deserializes a snapshot from a `MessagePack` blob, rejecting an unknown
    /// format version.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::StorageCorrupt`] if the blob cannot be deserialized
    /// or carries a format version this build does not understand.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, ClientError> {
        let snapshot: Self = rmp_serde::from_slice(blob).map_err(|e| {
            ClientError::StorageCorrupt(format!("deserializing context snapshot: {e}"))
        })?;
        if snapshot.format_version != SNAPSHOT_FORMAT_VERSION {
            return Err(ClientError::StorageCorrupt(format!(
                "unsupported context snapshot format version {} (this build understands {})",
                snapshot.format_version, SNAPSHOT_FORMAT_VERSION
            )));
        }
        Ok(snapshot)
    }

    /// The context id this snapshot belongs to.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }
}

/// Renders public bytes (the Merkle root) as a hex
/// string for diagnostics. Never pass secret material.
fn hex_root(root: &[u8]) -> String {
    let mut s = String::with_capacity(root.len() * 2);
    for byte in root {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::crypto_state::ContextCryptoState;
    use scp_clock::SystemClock;
    use scp_crypto::mlkem1024p384 as kem;
    use scp_did::SigningKeyId;
    use scp_event_log::EventType;
    use scp_mls::ScpCredential;
    use scp_mls::group::create_group;
    use scp_protocol::crypto::sender_keys::{
        generate_sender_key, generate_wrapping_keypair, hpke_open_sender_key, hpke_seal_sender_key,
    };

    const CTX: &str = "ctx-snapshot-unit";
    const CREATOR: &str = "did:key:z6MkSnapshotUnitCreatorFixtureAAAAAAAAAAAAA";

    /// Builds a fresh single-member context state (creator only, one leaf).
    fn fresh_state() -> PerContextState {
        let credential =
            ScpCredential::new(CREATOR.to_owned(), None, SigningKeyId::Active).unwrap();
        let (wrapping_public, wrapping_key) = generate_wrapping_keypair().unwrap();
        let crypto = ContextCryptoState::from_group_with_wrapping(
            CTX,
            create_group(&credential, &wrapping_public, &SystemClock).unwrap(),
            wrapping_key,
        );
        let mut state = PerContextState::new(CTX, CREATOR, crypto);
        state
            .append_log_event(EventType::ContextCreated, CREATOR, Vec::new(), 1_000)
            .unwrap();
        state
    }

    #[test]
    fn round_trip_through_bytes_reconstructs_the_log() {
        let state = fresh_state();
        let original_root = state.event_log_root();
        let original_count = state.event_log_leaf_count();

        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)
            .unwrap()
            .to_bytes()
            .unwrap();
        let restored = ContextSnapshot::from_bytes(&blob)
            .unwrap()
            .restore(CREATOR)
            .unwrap();

        assert_eq!(restored.event_log_root(), original_root);
        assert_eq!(restored.event_log_leaf_count(), original_count);
        assert_eq!(restored.member_dids(), vec![CREATOR.to_owned()]);
    }

    /// Spec 09 §9.10.4.1: the peer registry's per-DID `(epoch, routing_id)`
    /// survives a snapshot, so a reopened tab still rejects a replayed
    /// lower-epoch announcement; a v1 record keeps `epoch: None`.
    #[test]
    fn peer_pseudonym_epochs_round_trip() {
        use scp_protocol::context::pseudonym::PseudonymRecord;
        let mut state = fresh_state();
        let v2 = PseudonymRecord {
            routing_id: [0x61u8; 32],
            epoch: Some(7),
        };
        let v1 = PseudonymRecord {
            routing_id: [0x62u8; 32],
            epoch: None,
        };
        state.record_peer_pseudonym(scp_did::DID::from("did:key:z6MkV2Peer".to_owned()), v2);
        state.record_peer_pseudonym(scp_did::DID::from("did:key:z6MkV1Peer".to_owned()), v1);

        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)
            .unwrap()
            .to_bytes()
            .unwrap();
        let restored = ContextSnapshot::from_bytes(&blob)
            .unwrap()
            .restore(CREATOR)
            .unwrap();
        assert_eq!(restored.peer_pseudonyms, state.peer_pseudonyms);
        assert_eq!(restored.peer_pseudonyms.len(), 2);
    }

    #[test]
    fn buffered_messages_round_trip() {
        // Both buffered variants — a sender's own MessageSent and a receiver's
        // MessageReceived — survive capture/restore in FIFO order and are
        // delivered exactly once after restore.
        let mut state = fresh_state();
        state.push_event(ContextEvent::MessageSent {
            sender_did: CREATOR.to_owned().into(),
            sequence_number: 7,
            payload: b"my own send".to_vec(),
        });
        state.push_event(ContextEvent::MessageReceived {
            sender_did: "did:key:zPeer".to_owned().into(),
            payload: b"undrained".to_vec(),
        });

        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)
            .unwrap()
            .to_bytes()
            .unwrap();
        let mut restored = ContextSnapshot::from_bytes(&blob)
            .unwrap()
            .restore(CREATOR)
            .unwrap();

        let drained = restored.drain_events();
        assert_eq!(drained.len(), 2, "both buffered events survive");
        match &drained[0] {
            ContextEvent::MessageSent {
                sender_did,
                sequence_number,
                payload,
            } => {
                assert_eq!(sender_did.0, CREATOR);
                assert_eq!(*sequence_number, 7);
                assert_eq!(payload.as_slice(), b"my own send");
            }
            other => panic!("expected the buffered MessageSent first, got {other:?}"),
        }
        match &drained[1] {
            ContextEvent::MessageReceived {
                sender_did,
                payload,
            } => {
                assert_eq!(sender_did.0, "did:key:zPeer");
                assert_eq!(payload.as_slice(), b"undrained");
            }
            other => panic!("expected the buffered MessageReceived second, got {other:?}"),
        }
        assert!(
            restored.drain_events().is_empty(),
            "the buffered messages are delivered exactly once"
        );
    }

    #[test]
    fn owner_mismatch_fails_closed() {
        let state = fresh_state();
        let snapshot = ContextSnapshot::capture(CTX, CREATOR, &state).unwrap();
        // A different client attempts to restore CREATOR's snapshot.
        match snapshot.restore("did:key:zSomeoneElse") {
            Err(ClientError::StorageIdentityMismatch(msg)) => {
                assert!(msg.contains(CREATOR), "got: {msg}");
            }
            Err(other) => panic!("expected StorageIdentityMismatch, got {other:?}"),
            Ok(_) => panic!("expected a foreign-owner snapshot to be rejected"),
        }
    }

    #[test]
    fn checkpoint_mismatch_fails_closed() {
        let state = fresh_state();
        let mut snapshot = ContextSnapshot::capture(CTX, CREATOR, &state).unwrap();
        // Corrupt the recorded checkpoint so it no longer matches the event
        // stream the snapshot carries — simulating a torn/corrupt blob.
        snapshot.event_log_root[0] ^= 0xFF;

        match snapshot.restore(CREATOR) {
            Err(ClientError::StorageCorrupt(msg)) => {
                assert!(msg.contains("checkpoint mismatch"), "got: {msg}");
            }
            Err(other) => panic!("expected a StorageCorrupt checkpoint error, got {other:?}"),
            Ok(_) => panic!("expected the corrupted checkpoint to be rejected"),
        }
    }

    /// A snapshot decodes from its byte buffers written whole and from the arrays
    /// of integers earlier builds wrote: the blob decodes into the earlier layout
    /// with the same values, and that layout's bytes decode back into the wiping
    /// type and restore.
    #[test]
    fn context_snapshot_reads_both_byte_forms() {
        #[derive(Serialize, Deserialize)]
        enum IntegerArrayEvent {
            Received {
                sender_did: String,
                payload: Vec<u8>,
            },
        }
        #[derive(Serialize, Deserialize)]
        struct Plain {
            format_version: u16,
            context_id: String,
            owner_did: String,
            #[serde(deserialize_with = "serde_bytes::deserialize")]
            mls_state: Vec<u8>,
            local_sender_key: SenderKey,
            sender_key_epoch: u64,
            sender_key_entries: Vec<(String, SenderKey)>,
            sender_key_epochs: Vec<(String, u64)>,
            recv_sequence_tracker: Vec<(String, u64, u64)>,
            events: Vec<Event>,
            #[serde(deserialize_with = "events_as_arrays")]
            buffered_events: Vec<IntegerArrayEvent>,
            wrapping_seed: [u8; 32],
            #[serde(with = "crate::crypto_state::serde_wrapping_directory")]
            member_wrapping_keys: Vec<(String, MlKem1024P384PublicKey)>,
            member_sequence_numbers: Vec<(String, u64)>,
            peer_pseudonyms: Vec<(String, scp_protocol::context::pseudonym::PseudonymRecord)>,
            event_log_root: [u8; 32],
        }
        fn events_as_arrays<'de, D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<IntegerArrayEvent>, D::Error> {
            let events = Vec::<BufferedEvent>::deserialize(deserializer)?;
            events
                .into_iter()
                .map(|event| match event {
                    BufferedEvent::Received {
                        sender_did,
                        payload,
                    } => Ok(IntegerArrayEvent::Received {
                        sender_did,
                        payload,
                    }),
                    _ => Err(serde::de::Error::custom("not a received message")),
                })
                .collect()
        }
        let mut state = fresh_state();
        state.event_buffer.push_back(ContextEvent::MessageReceived {
            sender_did: "did:dht:z6MkPeer".into(),
            payload: vec![0x42; 24],
        });
        let snapshot = ContextSnapshot::capture(CTX, CREATOR, &state).unwrap();
        let blob = snapshot.to_bytes().unwrap();

        let plain: Plain = rmp_serde::from_slice(&blob).unwrap();
        assert_ne!(plain.mls_state, [] as [u8; 0]);
        assert_eq!(plain.buffered_events.len(), 1);
        assert_eq!(&plain.wrapping_seed, state.crypto.wrapping_key.seed());
        assert_eq!(
            plain.local_sender_key.as_bytes(),
            state.crypto.local_sender_key.as_bytes()
        );
        let plain_bytes = rmp_serde::to_vec_named(&plain).unwrap();
        assert!(plain_bytes.len() > blob.len(), "the arrays are longer");

        let restored = ContextSnapshot::from_bytes(&plain_bytes)
            .unwrap()
            .restore(CREATOR)
            .unwrap();
        assert_eq!(
            restored.crypto.wrapping_key.seed(),
            state.crypto.wrapping_key.seed()
        );
        assert_eq!(
            restored.crypto.local_sender_key.as_bytes(),
            state.crypto.local_sender_key.as_bytes()
        );
        assert!(matches!(
            restored.event_buffer.front(),
            Some(ContextEvent::MessageReceived { payload, .. }) if payload.as_slice() == [0x42; 24]
        ));
        assert_eq!(restored.event_buffer.len(), 1);
    }

    #[test]
    fn unknown_format_version_is_rejected() {
        let state = fresh_state();
        let mut snapshot = ContextSnapshot::capture(CTX, CREATOR, &state).unwrap();
        snapshot.format_version = SNAPSHOT_FORMAT_VERSION + 1;
        let blob = snapshot.to_bytes().unwrap();

        let err = ContextSnapshot::from_bytes(&blob).unwrap_err();
        match err {
            ClientError::StorageCorrupt(msg) => {
                assert!(
                    msg.contains("unsupported context snapshot format version"),
                    "got: {msg}"
                );
            }
            other => panic!("expected a StorageCorrupt version error, got {other:?}"),
        }
    }

    #[test]
    fn garbage_blob_is_rejected() {
        let err = ContextSnapshot::from_bytes(b"not a snapshot").unwrap_err();
        assert!(matches!(err, ClientError::StorageCorrupt(_)));
    }

    /// Re-encodes `blob` with the named top-level field replaced by `value`.
    fn rewrite_field(blob: &[u8], field: &str, value: rmpv::Value) -> Vec<u8> {
        let mut decoded: rmpv::Value = rmp_serde::from_slice(blob).unwrap();
        let rmpv::Value::Map(entries) = &mut decoded else {
            panic!("a snapshot encodes as a named map");
        };
        let slot = entries
            .iter_mut()
            .find(|(k, _)| k.as_str() == Some(field))
            .unwrap_or_else(|| panic!("snapshot has no field {field}"));
        slot.1 = value;
        rmp_serde::to_vec_named(&decoded).unwrap()
    }

    /// PQ-007 criterion 4 (§9.5 "HPKE", §9.16.1): a sender key sealed to the
    /// generated wrapping key of a captured state opens under the key the
    /// snapshot's production path (`capture`, `to_bytes`, `from_bytes`,
    /// `restore`) rebuilds from the persisted seed.
    #[test]
    fn client_snapshot_hpke_round_trips_mlkem1024p384() -> Result<(), Box<dyn std::error::Error>> {
        let state = fresh_state();
        let published = state.crypto.wrapping_public();
        let sender_key = generate_sender_key();
        let (sealed, enc) =
            hpke_seal_sender_key(sender_key.as_bytes(), &published, CTX, CREATOR, 1)?;

        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)?.to_bytes()?;
        let restored = ContextSnapshot::from_bytes(&blob)?.restore(CREATOR)?;
        assert_eq!(restored.crypto.wrapping_public(), published);
        let opened = hpke_open_sender_key(
            &sealed,
            &kem::decapsulate(&restored.crypto.wrapping_key, &enc),
            CTX,
            CREATOR,
            1,
        )?;
        assert_eq!(opened.as_bytes(), sender_key.as_bytes());
        Ok(())
    }

    #[test]
    fn wrapping_seed_of_other_than_32_bytes_is_rejected_at_decode() {
        // §9.5: the stored wrapping key is its 32-byte seed. A blob carrying 31
        // bytes fails decode with a typed error; it is never padded into a seed.
        let state = fresh_state();
        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)
            .unwrap()
            .to_bytes()
            .unwrap();
        let seed = |bytes: &[u8]| {
            rmpv::Value::Array(bytes.iter().map(|b| rmpv::Value::from(*b)).collect())
        };

        // Positive control: the stored seed re-encoded through the same path
        // decodes.
        let control = rewrite_field(
            &blob,
            "wrapping_seed",
            seed(state.crypto.wrapping_key.seed()),
        );
        assert!(
            ContextSnapshot::from_bytes(&control).is_ok(),
            "the re-encoded valid blob decodes"
        );

        let short = rewrite_field(&blob, "wrapping_seed", seed(&[0x42; 31]));
        match ContextSnapshot::from_bytes(&short) {
            Err(ClientError::StorageCorrupt(msg)) => {
                assert!(msg.contains("deserializing context snapshot"), "got: {msg}");
            }
            Err(other) => panic!("expected a StorageCorrupt decode error, got {other:?}"),
            Ok(_) => panic!("a 31-byte wrapping seed must not decode"),
        }
    }

    #[test]
    fn all_zero_wrapping_seed_fails_closed() {
        // A restore refuses the all-zero seed, the value a wiped slot holds,
        // rather than expanding it into a key no peer seals to.
        let state = fresh_state();
        let mut snapshot = ContextSnapshot::capture(CTX, CREATOR, &state).unwrap();
        snapshot.wrapping_seed = Zeroizing::new([0u8; 32]);

        match snapshot.restore(CREATOR) {
            Err(ClientError::StorageCorrupt(msg)) => {
                assert!(msg.contains("invalid wrapping key"), "got: {msg}");
                assert!(msg.contains("all zero"), "got: {msg}");
            }
            Err(other) => panic!("expected StorageCorrupt, got {other:?}"),
            Ok(_) => panic!("an all-zero wrapping seed must not restore"),
        }
    }

    #[test]
    fn invalid_directory_wrapping_key_fails_at_decode() {
        // §9.5: every directory key is a validated MLKEM1024-P384 public key,
        // so a stored key of another length or with an invalid P-384 part
        // fails the snapshot decode and never reaches a later sender-key seal.
        const PEER: &str = "did:key:zSnapshotPeer";
        let state = fresh_state();
        let blob = ContextSnapshot::capture(CTX, CREATOR, &state)
            .unwrap()
            .to_bytes()
            .unwrap();
        let directory = |key: Vec<u8>| {
            rmpv::Value::Array(vec![rmpv::Value::Array(vec![
                rmpv::Value::String(PEER.into()),
                rmpv::Value::Binary(key),
            ])])
        };

        // Positive control: a valid directory key decodes, restores, and is kept.
        let (peer_public, _peer_secret) = generate_wrapping_keypair().unwrap();
        let valid = rewrite_field(
            &blob,
            "member_wrapping_keys",
            directory(peer_public.as_bytes().to_vec()),
        );
        let restored = ContextSnapshot::from_bytes(&valid)
            .unwrap()
            .restore(CREATOR)
            .unwrap_or_else(|e| panic!("a valid directory key restores: {e:?}"));
        assert_eq!(
            restored.crypto.member_wrapping_keys.get(PEER),
            Some(&peer_public)
        );

        // A valid ML-KEM-1024 part followed by the uncompressed tag with the
        // P-384 point (0, 0), which is not on the curve, and a key one byte
        // short.
        let mut off_curve = peer_public.as_bytes().to_vec();
        off_curve[kem::MLKEM1024_ENCAPSULATION_KEY_LEN..].fill(0);
        off_curve[kem::MLKEM1024_ENCAPSULATION_KEY_LEN] = 0x04;
        for bad in [
            off_curve,
            peer_public.as_bytes()[..kem::PUBLIC_KEY_LEN - 1].to_vec(),
        ] {
            let len = bad.len();
            match ContextSnapshot::from_bytes(&rewrite_field(
                &blob,
                "member_wrapping_keys",
                directory(bad),
            )) {
                Err(ClientError::StorageCorrupt(msg)) => {
                    assert!(msg.contains("deserializing context snapshot"), "got: {msg}");
                    assert!(msg.contains("MLKEM1024-P384 public key"), "got: {msg}");
                }
                Err(other) => panic!("expected a StorageCorrupt decode error, got {other:?}"),
                Ok(_) => panic!("an invalid {len}-byte directory key must not decode"),
            }
        }
    }
}
