//! Bridge registration for symmetric NAT fallback (spec section 10.12.4).
//!
//! When a self-hosted node is behind symmetric NAT, neither `UPnP` nor STUN
//! hole punching can establish direct reachability. A willing node acts as
//! a bridge: the self-hosted node keeps one outbound connection to it, and
//! the bridge carries per-peer sessions over that connection
//! ([`super::bridge_sessions`]).
//!
//! # Architecture
//!
//! ```text
//!  Peer ──wss──▶ Bridge node ◀──outbound── Self-hosted node (behind NAT)
//!                    │                              ▲
//!                    │  BRIDGE_REGISTER              │
//!                    │  (routing_id registration)    │
//!                    └──────────────────────────────►┘
//! ```
//!
//! 1. The self-hosted node connects **outbound** to the bridge node
//!    (outbound connections are not blocked by NAT).
//! 2. The self-hosted node registers its `routing_id` via `BRIDGE_REGISTER`;
//!    this module's [`BridgeRegistry`] maps the routing ID to that
//!    connection.
//! 3. A peer opens a session to the routing ID with `BRIDGE_SESSION_OPEN`,
//!    and the bridge carries that session's `BRIDGE_DATA` frames both ways,
//!    unread.
//!
//! # Authentication (SCP-247, §10.12.4)
//!
//! `BRIDGE_REGISTER` requires an Ed25519 signature proving the sender owns
//! the DID that maps to the claimed `routing_id`. The signature covers a
//! domain-separated payload: `"SCP-BRIDGE-REGISTER-V1:" || routing_id || timestamp`.
//! The bridge verifies:
//!
//! 1. The Ed25519 signature is valid for the provided `public_key`.
//! 2. The DID derived from `public_key` maps to the claimed `routing_id`
//!    via `SHA-256("scp:did:" || did_string)` (§3.10.2).
//! 3. The `timestamp` is within 60 seconds of the server's current time
//!    (replay window).
//!
//! # Properties
//!
//! - **Transparent.** The bridge does not inspect, modify, decrypt, or cache
//!   session payloads. It sees the same metadata as any node (section 9.9.1).
//! - **Substitutable.** If a bridge fails, the self-hosted node discovers
//!   another and re-registers. Peers re-resolve the DID document.
//! - **Multiple bridges.** A self-hosted node MAY register with multiple
//!   bridge nodes simultaneously for availability.
//!
//! # Service-record entry (section 18.2.1)
//!
//! A tier 3 node publishes one `SCPRelay` entry for its bridge:
//! `serviceEndpoint` is this bridge's URL (`wss://bridge.example.com/scp/v1`,
//! no query), and `bridgeTarget` names the registered routing ID in 64
//! lowercase hex characters (section 10.12.7).
//!
//! See ADR-004 and spec section 10.12.4 for the full specification.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use scp_protocol::crypto::anchored_key::{AnchoredKeyError, FreshState, current_active};

use super::push_gate::LiveRelayUrl;
use crate::error::TransportError;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Error message string used by [`BridgeRegistry::register`] when
/// authentication fails (SCP-247). Exported so callers can match on it
/// without fragile `contains()` checks.
pub const BRIDGE_AUTH_FAILED_MSG: &str = "BRIDGE_AUTH_FAILED";

/// Maximum number of simultaneous bridge registrations per connection.
/// Prevents a single connection from consuming excessive registry space.
const MAX_REGISTRATIONS_PER_CONNECTION: usize = 64;

/// Maximum allowed timestamp skew in seconds between the `BRIDGE_REGISTER`
/// timestamp and the server's current time. Prevents replay attacks while
/// allowing reasonable clock drift between peers (SCP-247).
const BRIDGE_REGISTER_REPLAY_WINDOW_SECS: u64 = 60;

// Identity functions imported from scp-identity to avoid cross-crate duplication.
use scp_identity::did_key_routing_id;

// ---------------------------------------------------------------------------
// BridgeRegistration — self-hosted relay registers with a bridge
// ---------------------------------------------------------------------------

/// Registration message sent by a self-hosted relay to a bridge relay.
///
/// The self-hosted relay connects outbound to the bridge and registers
/// its `routing_id` so the bridge knows to forward traffic for that ID
/// over this connection.
///
/// # Authentication (SCP-247)
///
/// The registration MUST include an Ed25519 signature proving the sender
/// owns the DID that maps to the claimed `routing_id`. The signature
/// covers `"SCP-BRIDGE-REGISTER-V1:" || routing_id || timestamp`
/// (domain-separated payload, 23 + 32 + 8 = 63 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRegistration {
    /// The routing ID this self-hosted relay is responsible for.
    pub routing_id: [u8; 32],

    /// Ed25519 public key of the DID owner (32 bytes). The bridge derives
    /// the DID string from this key and verifies that
    /// `SHA-256("scp:did:" || did_string) == routing_id`.
    pub public_key: [u8; 32],

    /// Ed25519 signature over `"SCP-BRIDGE-REGISTER-V1:" || routing_id || timestamp`
    /// (64 bytes). Proves the sender holds the private key corresponding to
    /// `public_key`. The domain separator prevents cross-protocol signature confusion.
    pub signature: [u8; 64],

    /// Unix timestamp (seconds since epoch) included in the signed payload.
    /// Must be within `BRIDGE_REGISTER_REPLAY_WINDOW_SECS` of the server's
    /// current time to prevent replay attacks.
    pub timestamp: u64,
}

// ---------------------------------------------------------------------------
// Authentication helpers (SCP-247)
// ---------------------------------------------------------------------------

/// Domain separator prefix for `BRIDGE_REGISTER` signable payloads.
///
/// Prevents cross-protocol signature confusion by binding signatures to
/// this specific operation.
const BRIDGE_REGISTER_SIGN_PREFIX: &[u8] = b"SCP-BRIDGE-REGISTER-V1:";

/// Constructs the signable payload for a `BRIDGE_REGISTER` operation.
///
/// The payload is `"SCP-BRIDGE-REGISTER-V1:" || routing_id || big-endian-u64(timestamp)`.
/// The domain separator prevents cross-protocol signature confusion.
#[must_use]
pub fn bridge_register_signable(routing_id: &[u8; 32], timestamp: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(BRIDGE_REGISTER_SIGN_PREFIX.len() + 32 + 8);
    buf.extend_from_slice(BRIDGE_REGISTER_SIGN_PREFIX);
    buf.extend_from_slice(routing_id);
    buf.extend_from_slice(&timestamp.to_be_bytes());
    buf
}

/// Reason a `BRIDGE_REGISTER` authentication check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeAuthError {
    /// The Ed25519 signature is invalid or the public key is malformed.
    InvalidSignature(String),
    /// The DID derived from the public key does not produce the claimed
    /// `routing_id` via `SHA-256("scp:did:" || did_string)`.
    RoutingIdMismatch {
        /// The routing ID claimed in the registration.
        claimed: [u8; 32],
        /// The routing ID derived from the public key's DID.
        derived: [u8; 32],
    },
    /// The timestamp is outside the replay window.
    TimestampExpired {
        /// The timestamp in the registration message.
        registration_ts: u64,
        /// The server's current time.
        server_ts: u64,
    },
    /// A composite registrant's key state could not supply its key: the
    /// resolution is not fresh at the verifier's clock, it is another
    /// identity's, or it lists no single composite `Current` `#active` key
    /// (§10.12.4 step 1).
    KeyState(AnchoredKeyError),
    /// The verifier's clock reads a time before the Unix epoch, so no
    /// timestamp can be within the replay window of it.
    ClockBeforeEpoch,
}

impl std::fmt::Display for BridgeAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignature(msg) => write!(f, "invalid signature: {msg}"),
            Self::RoutingIdMismatch { claimed, derived } => {
                write!(
                    f,
                    "routing ID mismatch: claimed {}, derived {}",
                    hex::encode(claimed),
                    hex::encode(derived)
                )
            }
            Self::TimestampExpired {
                registration_ts,
                server_ts,
            } => {
                write!(
                    f,
                    "timestamp expired: registration_ts={registration_ts}, \
                     server_ts={server_ts}, window={BRIDGE_REGISTER_REPLAY_WINDOW_SECS}s"
                )
            }
            Self::KeyState(e) => write!(f, "registrant key state: {e}"),
            Self::ClockBeforeEpoch => write!(f, "the verifier's clock precedes the Unix epoch"),
        }
    }
}

impl std::error::Error for BridgeAuthError {}

/// Verifies a `BRIDGE_REGISTER` authentication proof (SCP-247).
///
/// Checks:
/// 1. The Ed25519 signature over the domain-separated payload is valid.
/// 2. The DID derived from `public_key` produces the claimed `routing_id`
///    via `SHA-256("scp:did:" || did_string)`.
/// 3. The `timestamp` is within `BRIDGE_REGISTER_REPLAY_WINDOW_SECS` of
///    `server_time_secs`.
///
/// # Errors
///
/// Returns [`BridgeAuthError`] describing the specific authentication failure.
pub fn verify_bridge_registration(
    registration: &BridgeRegistration,
    server_time_secs: u64,
) -> Result<(), BridgeAuthError> {
    // Step 1: Verify timestamp is within replay window.
    let diff = server_time_secs.abs_diff(registration.timestamp);
    if diff > BRIDGE_REGISTER_REPLAY_WINDOW_SECS {
        return Err(BridgeAuthError::TimestampExpired {
            registration_ts: registration.timestamp,
            server_ts: server_time_secs,
        });
    }

    // Step 2: Verify Ed25519 signature over routing_id || timestamp.
    let verifying_key = VerifyingKey::from_bytes(&registration.public_key)
        .map_err(|e| BridgeAuthError::InvalidSignature(format!("malformed public key: {e}")))?;

    let signable = bridge_register_signable(&registration.routing_id, registration.timestamp);
    let signature = ed25519_dalek::Signature::from_bytes(&registration.signature);
    verifying_key
        .verify_strict(&signable, &signature)
        .map_err(|e| {
            BridgeAuthError::InvalidSignature(format!("signature verification failed: {e}"))
        })?;

    // Step 3: Verify the claimed routing_id is the one this key binds to.
    // Derived through the ONE shared key→routing_id function (§3.10.2), never
    // re-inlined here: a bridge admitted at a routing_id the relay's DID-record
    // gates compute differently would be a registration for an address nobody
    // else agrees is this DID's.
    let derived_routing_id = did_key_routing_id(&registration.public_key);
    if derived_routing_id != registration.routing_id {
        return Err(BridgeAuthError::RoutingIdMismatch {
            claimed: registration.routing_id,
            derived: derived_routing_id,
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Composite BRIDGE_REGISTER (§10.12.4), beside the Ed25519 registration
// ---------------------------------------------------------------------------
//
// The registration the production path signs and verifies is the Ed25519
// `BridgeRegistration` above. `CompositeBridgeRegistration` is the §10.12.4
// structure, with its composite signer and verifier and no production caller;
// SCP-406 moves the `BRIDGE_REGISTER` frame onto it.

/// Length of the composite `BRIDGE_REGISTER` preimage (§10.12.4: 95 bytes).
///
/// The 23-byte prefix, the 32-byte identifier, the 32-byte routing id and the
/// 8-byte timestamp.
pub const COMPOSITE_BRIDGE_REGISTER_PREIMAGE_LEN: usize =
    BRIDGE_REGISTER_SIGN_PREFIX.len() + 32 + 32 + 8;

const _: () = assert!(COMPOSITE_BRIDGE_REGISTER_PREIMAGE_LEN == 95);

/// The signed fields of a `BRIDGE_REGISTER` under §10.12.4.
///
/// The registrant's identifier and a 4,732-byte signature field over
/// [`composite_bridge_register_preimage`] under `SCP-ACTIVE-SIGNATURE-V1`
/// (`09-security-model.md` §9.5). It carries no public key: the verifier
/// reads the key the identifier's resolved key state lists `Current` in the
/// `#active` role (§10.12.4 step 1).
///
/// Its `MessagePack` form names the fields as the frame does. Decoding refuses
/// a `signature` that is not a §9.5 signature field.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompositeBridgeRegistration {
    /// The routing ID to register.
    #[serde(with = "serde_bytes")]
    pub routing_id: [u8; 32],

    /// The registrant's 32-byte inception-derived identifier (§9.7.4.2 R13).
    #[serde(with = "serde_bytes")]
    pub identifier: [u8; 32],

    /// The signature field over the preimage.
    #[serde(with = "scp_protocol::crypto::signature_serde::bytes")]
    pub signature: scp_crypto::signature_field::ScpSignature,

    /// Unix timestamp (seconds) inside the preimage; within 60 seconds of
    /// the verifier's clock.
    pub timestamp: u64,
}

impl CompositeBridgeRegistration {
    /// The `MessagePack` map of the registration's fields.
    ///
    /// # Errors
    ///
    /// The encoder's.
    pub fn to_msgpack(&self) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(self)
    }

    /// Decodes the `MessagePack` map, refusing a signature field of another
    /// length or form.
    ///
    /// # Errors
    ///
    /// The decoder's, for a malformed map or signature field.
    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, rmp_serde::decode::Error> {
        rmp_serde::from_slice(bytes)
    }
}

/// The composite `BRIDGE_REGISTER` preimage, 95 bytes (§10.12.4).
///
/// `"SCP-BRIDGE-REGISTER-V1:" || identifier || routing_id || BE64(timestamp)`
/// (§10.12.4 "Authentication"). A signer signs these bytes, never a digest of
/// them.
#[must_use]
pub fn composite_bridge_register_preimage(
    identifier: &[u8; 32],
    routing_id: &[u8; 32],
    timestamp: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(COMPOSITE_BRIDGE_REGISTER_PREIMAGE_LEN);
    buf.extend_from_slice(BRIDGE_REGISTER_SIGN_PREFIX);
    buf.extend_from_slice(identifier);
    buf.extend_from_slice(routing_id);
    buf.extend_from_slice(&timestamp.to_be_bytes());
    buf
}

/// The identity routing id of `identifier`, `SHA-256("scp:did:" ||
/// identifier)` (§10.12.4.1, §9.7.4.2 R13).
#[must_use]
pub fn identity_routing_id(identifier: &[u8; 32]) -> [u8; 32] {
    scp_kel::routing_id(
        scp_kel::RoutingKind::KeyEvents,
        &scp_did::Identifier::from_bytes(*identifier),
    )
}

/// Seconds since the Unix epoch at `now`, or `None` for a clock before it.
fn unix_secs(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// The composite key `registrant` lists `Current` in the `#active` role at
/// its head, when `registrant` is `identifier`'s and fresh at `now`
/// (§10.12.4 step 1; `09-security-model.md` §9.7.1 attestation class): the one
/// key read of the composite signer and verifier.
fn registrant_active_key(
    registrant: &scp_kel::ResolvedState,
    identifier: &[u8; 32],
    now: SystemTime,
) -> Result<scp_crypto::composite::CompositePublicKey, AnchoredKeyError> {
    let fresh = FreshState::check(registrant, now)?;
    current_active(&fresh, &scp_did::Identifier::from_bytes(*identifier))
}

/// Why a composite registration was not signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompositeBridgeSignError {
    /// The registrant's key state is not fresh at `now` or lists no single
    /// composite `Current` `#active` key.
    #[error("registrant key state: {0}")]
    KeyState(AnchoredKeyError),
    /// The signer's key is not the key the registrant's key state lists
    /// `Current` in the `#active` role, so no verifier would accept the
    /// registration.
    #[error("the signer's key is not the registrant's Current #active key")]
    NotCurrentActive,
    /// The clock reads a time before the Unix epoch.
    #[error("the clock precedes the Unix epoch")]
    ClockBeforeEpoch,
    /// The signer's own failure.
    #[error(transparent)]
    Sign(#[from] scp_crypto::SignError),
}

/// Signs a composite registration of `registrant`'s identifier at `now`.
///
/// The registration names the identity routing id of the identifier, and
/// `signer` must hold the key `registrant` lists `Current` in the `#active`
/// role (a custody signs through `scp_platform::CompositeCustodySigner`).
///
/// # Errors
///
/// [`CompositeBridgeSignError::KeyState`] for a stale state or one with no
/// single composite `#active` key, [`CompositeBridgeSignError::NotCurrentActive`]
/// for a signer holding another key, before any signing, and the signer's
/// [`SignError`](scp_crypto::SignError).
pub async fn sign_composite_bridge_registration<S: scp_crypto::CompositeSigner + ?Sized>(
    signer: &S,
    registrant: &scp_kel::ResolvedState,
    now: SystemTime,
) -> Result<CompositeBridgeRegistration, CompositeBridgeSignError> {
    let identifier = *registrant.identifier().as_bytes();
    let active = registrant_active_key(registrant, &identifier, now)
        .map_err(CompositeBridgeSignError::KeyState)?;
    if active != *signer.public_key() {
        return Err(CompositeBridgeSignError::NotCurrentActive);
    }
    let timestamp = unix_secs(now).ok_or(CompositeBridgeSignError::ClockBeforeEpoch)?;
    let routing_id = identity_routing_id(&identifier);
    let preimage = composite_bridge_register_preimage(&identifier, &routing_id, timestamp);
    let signature = signer
        .sign(&preimage, scp_crypto::SignatureContext::Active)
        .await?;
    Ok(CompositeBridgeRegistration {
        routing_id,
        identifier,
        signature,
        timestamp,
    })
}

/// Verifies a composite registration (§10.12.4) against `registrant`, the
/// key state the verifier resolved for the registration's identifier, at
/// `now`, the verifier's clock.
///
/// In order: the timestamp is within `BRIDGE_REGISTER_REPLAY_WINDOW_SECS` of
/// `now`; the identifier derives the claimed `routing_id`; `registrant` is
/// fresh at `now`, is the identifier's, and lists one composite `Current`
/// `#active` key; and the composite signature verifies over
/// [`composite_bridge_register_preimage`] under that key and
/// `SCP-ACTIVE-SIGNATURE-V1`. The key comes from the state alone, so a
/// signature under any other key, a retired or never-listed one included,
/// fails.
///
/// # Errors
///
/// [`BridgeAuthError::ClockBeforeEpoch`], [`BridgeAuthError::TimestampExpired`],
/// [`BridgeAuthError::RoutingIdMismatch`], [`BridgeAuthError::KeyState`]
/// (`StaleKeyState`, `IdentityMismatch` or `ActiveKey`) and
/// [`BridgeAuthError::InvalidSignature`], the first that applies.
pub fn verify_composite_bridge_registration(
    registration: &CompositeBridgeRegistration,
    registrant: &scp_kel::ResolvedState,
    now: SystemTime,
) -> Result<(), BridgeAuthError> {
    let server_ts = unix_secs(now).ok_or(BridgeAuthError::ClockBeforeEpoch)?;
    if server_ts.abs_diff(registration.timestamp) > BRIDGE_REGISTER_REPLAY_WINDOW_SECS {
        return Err(BridgeAuthError::TimestampExpired {
            registration_ts: registration.timestamp,
            server_ts,
        });
    }
    let derived = identity_routing_id(&registration.identifier);
    if derived != registration.routing_id {
        return Err(BridgeAuthError::RoutingIdMismatch {
            claimed: registration.routing_id,
            derived,
        });
    }
    let key = registrant_active_key(registrant, &registration.identifier, now)
        .map_err(BridgeAuthError::KeyState)?;
    let preimage = composite_bridge_register_preimage(
        &registration.identifier,
        &registration.routing_id,
        registration.timestamp,
    );
    scp_crypto::composite::verify(
        &key,
        &preimage,
        scp_crypto::SignatureContext::Active,
        registration.signature.signature(),
    )
    .map_err(|e| BridgeAuthError::InvalidSignature(format!("signature verification failed: {e}")))
}

// ---------------------------------------------------------------------------
// BridgeRegistry — server-side state tracking registered bridges
// ---------------------------------------------------------------------------

/// Entry in the bridge registry for a single registered routing ID.
#[derive(Debug)]
struct BridgeRegistryEntry {
    /// Connection ID of the self-hosted node's outbound connection, the leg
    /// every session to the routing ID opens on
    /// (`10-infrastructure-and-self-hosting.md` §10.12.4 **Sessions**).
    connection_id: u64,
}

/// The held-target index, in its own module so that only its methods reach
/// its map.
mod held {
    use std::collections::HashMap;

    use super::BridgeRegistryEntry;
    use crate::relay::push_gate::LiveRelayUrl;

    /// The targets a bridge node holds registrations for, and the node's
    /// shared URL handle, which keeps the tier 3 push routing ID of each held
    /// target behind each own URL (`10-infrastructure-and-self-hosting.md`
    /// §10.7.1 **Misdirected registrations**). Every listener's write and
    /// read gates read that handle.
    ///
    /// [`insert`](Self::insert) and [`remove`](Self::remove) are the only
    /// functions that change `entries`, and each tells the handle in the same
    /// call, so no path registers or deregisters a target without changing the
    /// IDs every listener refuses. Dropping the registry releases every target
    /// it still holds.
    #[derive(Debug)]
    pub(super) struct HeldTargets {
        /// Map from routing ID to the registered self-hosted node's forwarding channel.
        entries: HashMap<[u8; 32], BridgeRegistryEntry>,
        /// The node's URL handle, shared with every listener.
        own: LiveRelayUrl,
    }

    impl HeldTargets {
        pub(super) fn new(own: LiveRelayUrl) -> Self {
            Self {
                entries: HashMap::new(),
                own,
            }
        }

        pub(super) fn get(&self, target: &[u8; 32]) -> Option<&BridgeRegistryEntry> {
            self.entries.get(target)
        }

        pub(super) fn contains_key(&self, target: &[u8; 32]) -> bool {
            self.entries.contains_key(target)
        }

        pub(super) fn len(&self) -> usize {
            self.entries.len()
        }

        /// Holds `entry` for `target`, replacing any earlier entry. A target
        /// held for the first time is held in the URL handle too; a
        /// replacement keeps the one hold it already has.
        pub(super) fn insert(
            &mut self,
            target: [u8; 32],
            entry: BridgeRegistryEntry,
        ) -> Option<BridgeRegistryEntry> {
            let replaced = self.entries.insert(target, entry);
            if replaced.is_none() {
                self.own.hold_target(target);
            }
            replaced
        }

        /// Stops holding `target`, in the URL handle too.
        pub(super) fn remove(&mut self, target: &[u8; 32]) -> Option<BridgeRegistryEntry> {
            let removed = self.entries.remove(target)?;
            self.own.release_target(target);
            Some(removed)
        }

        /// The held targets registered on `connection_id`.
        pub(super) fn targets_of(&self, connection_id: u64) -> Vec<[u8; 32]> {
            self.entries
                .iter()
                .filter(|(_, e)| e.connection_id == connection_id)
                .map(|(id, _)| *id)
                .collect()
        }
    }

    impl Drop for HeldTargets {
        fn drop(&mut self) {
            for target in self.entries.keys() {
                self.own.release_target(target);
            }
        }
    }
}

use held::HeldTargets;

/// Server-side registry tracking which routing IDs are bridged to which
/// self-hosted relay connections.
///
/// Thread-safe via `RwLock` — reads (proxy lookups) are frequent and
/// concurrent, writes (registrations/deregistrations) are infrequent.
#[derive(Debug)]
pub struct BridgeRegistry {
    /// The held targets and their tier 3 push routing IDs.
    entries: RwLock<HeldTargets>,

    /// Track how many registrations each connection has (for limits).
    connection_counts: RwLock<HashMap<u64, usize>>,

    /// Maximum number of total registrations across all connections.
    max_registrations: usize,
}

impl BridgeRegistry {
    /// Creates a new, empty bridge registry with a default limit of 1000
    /// registrations, which holds its targets in `own`, the node's URL handle
    /// every listener reads.
    #[must_use]
    pub fn new(own: LiveRelayUrl) -> Self {
        Self {
            entries: RwLock::new(HeldTargets::new(own)),
            connection_counts: RwLock::new(HashMap::new()),
            max_registrations: 1000,
        }
    }

    /// Creates a new bridge registry with the given maximum registration
    /// limit, which holds its targets in `own`.
    #[must_use]
    pub fn with_max_registrations(own: LiveRelayUrl, max_registrations: usize) -> Self {
        Self {
            entries: RwLock::new(HeldTargets::new(own)),
            connection_counts: RwLock::new(HashMap::new()),
            max_registrations,
        }
    }

    /// Registers a routing ID as bridged to a self-hosted relay connection.
    ///
    /// Verifies the Ed25519 ownership proof before accepting the registration
    /// (SCP-247). The signature must cover the domain-separated payload, the
    /// public key must derive to the claimed routing ID, and the timestamp
    /// must be within 60 seconds of the server's current time.
    ///
    /// If the routing ID is already registered, the old registration is
    /// replaced (the self-hosted relay re-registered, possibly after
    /// reconnect).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ProtocolError`] if:
    /// - The authentication proof is missing or invalid (SCP-247).
    /// - The connection has exceeded `MAX_REGISTRATIONS_PER_CONNECTION`.
    /// - The global `max_registrations` limit has been reached.
    pub async fn register(
        &self,
        registration: &BridgeRegistration,
        connection_id: u64,
    ) -> Result<(), TransportError> {
        // Step 1: Authenticate the registration (SCP-247).
        let server_time_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| TransportError::ProtocolError("system clock error".into()))?;

        verify_bridge_registration(registration, server_time_secs).map_err(|e| {
            warn!(
                routing_id = hex::encode(registration.routing_id),
                error = %e,
                "bridge registration authentication failed"
            );
            TransportError::ProtocolError(BRIDGE_AUTH_FAILED_MSG.to_string())
        })?;

        // Step 2: Check limits and register (same logic as before).
        let routing_id = registration.routing_id;

        // Acquire BOTH write locks up front to prevent TOCTOU races:
        // a concurrent register() between our read-check and write-insert
        // could violate limits.
        let mut entries = self.entries.write().await;
        let mut counts = self.connection_counts.write().await;

        // Check global registration limit (replacements don't increase count).
        let is_replacement = entries.contains_key(&routing_id);
        if !is_replacement && entries.len() >= self.max_registrations {
            return Err(TransportError::ProtocolError(
                "bridge registration limit exceeded".into(),
            ));
        }

        // Check per-connection limit. For replacements where the old entry
        // belongs to a *different* connection, the new connection still needs
        // a slot — enforce the limit to prevent bypass via re-registration.
        let conn_count = counts.get(&connection_id).copied().unwrap_or(0);
        let needs_new_slot = !is_replacement
            || entries
                .get(&routing_id)
                .is_some_and(|e| e.connection_id != connection_id);
        if needs_new_slot && conn_count >= MAX_REGISTRATIONS_PER_CONNECTION {
            return Err(TransportError::ProtocolError(
                "bridge registration limit exceeded".into(),
            ));
        }

        // Insert (or replace) the entry.
        let old_entry = entries.insert(routing_id, BridgeRegistryEntry { connection_id });

        // Update connection counts.
        if let Some(old) = &old_entry {
            // Decrement old connection's count if it was a different connection.
            if old.connection_id != connection_id
                && let Some(c) = counts.get_mut(&old.connection_id)
            {
                *c = c.saturating_sub(1);
            }
        }
        if old_entry
            .as_ref()
            .is_none_or(|e| e.connection_id != connection_id)
        {
            *counts.entry(connection_id).or_insert(0) += 1;
        }

        let replaced = old_entry.is_some();
        drop(counts);
        drop(entries);

        info!(
            routing_id = hex::encode(routing_id),
            connection_id, replaced, "bridge registration"
        );

        Ok(())
    }

    /// Removes a specific routing ID registration.
    ///
    /// Only succeeds if the routing ID is currently registered by the given
    /// `connection_id`. Returns `true` if the entry was removed. Callers
    /// that operate on behalf of a connection must provide their connection ID
    /// to prevent unauthorized deregistration of another connection's entries.
    pub async fn deregister(&self, routing_id: &[u8; 32], connection_id: u64) -> bool {
        let mut entries = self.entries.write().await;
        let Some(entry) = entries.get(routing_id) else {
            return false;
        };
        if entry.connection_id != connection_id {
            warn!(
                routing_id = hex::encode(routing_id),
                claimed_connection = connection_id,
                actual_connection = entry.connection_id,
                "bridge deregistration rejected: connection mismatch"
            );
            return false;
        }
        // Safe: we just confirmed the key exists via get() above.
        let Some(entry) = entries.remove(routing_id) else {
            return false;
        };
        let mut counts = self.connection_counts.write().await;
        if let Some(c) = counts.get_mut(&entry.connection_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                counts.remove(&entry.connection_id);
            }
        }
        drop(counts);
        drop(entries);
        debug!(
            routing_id = hex::encode(routing_id),
            connection_id = entry.connection_id,
            "bridge deregistration"
        );
        true
    }

    /// Removes all registrations for a given connection (on disconnect).
    pub async fn deregister_connection(&self, connection_id: u64) {
        // Acquire BOTH write locks up front to match the lock ordering in
        // register() and deregister(), preventing TOCTOU races where a
        // concurrent register() could see stale counts between the two
        // lock regions.
        let mut entries = self.entries.write().await;
        let mut counts = self.connection_counts.write().await;

        let routing_ids = entries.targets_of(connection_id);

        for id in &routing_ids {
            entries.remove(id);
        }
        counts.remove(&connection_id);

        drop(counts);
        drop(entries);

        if !routing_ids.is_empty() {
            debug!(
                connection_id,
                count = routing_ids.len(),
                "bridge deregistration (connection closed)"
            );
        }
    }

    /// The connection registered for a bridged routing ID, or `None` when no
    /// connection holds it.
    pub async fn lookup(&self, routing_id: &[u8; 32]) -> Option<u64> {
        let entries = self.entries.read().await;
        entries.get(routing_id).map(|e| e.connection_id)
    }

    /// Returns the number of currently registered bridge entries.
    pub async fn len(&self) -> usize {
        self.entries.read().await.len()
    }

    /// Returns `true` if the registry has no entries.
    pub async fn is_empty(&self) -> bool {
        self.entries.read().await.len() == 0
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    // Independent oracle for the routing-ID derivation: recomposed here from
    // the raw key rather than calling the shared `did_key_routing_id`, so a bug
    // in that helper cannot make production and assertion vacuously agree.
    use scp_identity::{did_from_ed25519_public_key, did_routing_id};

    use super::*;

    // -- Test helpers --

    /// Creates a valid `BridgeRegistration` for the given signing key at the
    /// given timestamp.
    fn make_registration(signing_key: &SigningKey, timestamp: u64) -> BridgeRegistration {
        let public_key = signing_key.verifying_key().to_bytes();
        let did_string = did_from_ed25519_public_key(&public_key);
        let routing_id = did_routing_id(&did_string);
        let signable = bridge_register_signable(&routing_id, timestamp);
        let signature = signing_key.sign(&signable);
        BridgeRegistration {
            routing_id,
            public_key,
            signature: signature.to_bytes(),
            timestamp,
        }
    }

    /// `SHA-256("scp-push-bridge:" || canonical url || target)`, recomposed
    /// from the §9.18.2 preimage rather than through the derivation the
    /// registry calls.
    fn tier3_id(url: &str, target: [u8; 32]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let canonical = crate::relay::push_gate::PushReservation::new(url).unwrap();
        Sha256::new()
            .chain_update(b"scp-push-bridge:")
            .chain_update(canonical.canonical().as_bytes())
            .chain_update(target)
            .finalize()
            .into()
    }

    /// The node URL every registry test holds its targets behind.
    const OWN: &str = "wss://bridge.push.test";

    /// A URL handle that reserves [`OWN`] alone.
    fn own() -> crate::relay::push_gate::LiveRelayUrl {
        crate::relay::push_gate::LiveRelayUrl::new(
            crate::relay::push_gate::PushReservation::new(OWN).unwrap(),
        )
    }

    /// Whether every listener holding `live` refuses a PUBLISH at the tier 3
    /// push routing ID of `target` behind `url`: the write gate answers `4060`
    /// with push disabled, which it answers there for no other reason.
    async fn refused(
        live: &crate::relay::push_gate::LiveRelayUrl,
        url: &str,
        target: [u8; 32],
    ) -> bool {
        use crate::relay::push_gate::{PushPublishGate, PushRole, gate_publish};
        let id = tier3_id(url, target);
        match gate_publish(live, &PushRole::Disabled, &id, b"x", 0).await {
            PushPublishGate::Rejected { code, .. } => {
                assert_eq!(code, scp_relay_client::code::PUSH_REGISTRATION_REJECTED);
                assert!(
                    live.withholds(&id),
                    "the read gate withholds what the write gate refuses"
                );
                true
            }
            PushPublishGate::NotPush => {
                assert!(!live.withholds(&id));
                false
            }
            PushPublishGate::Accepted => panic!("a push-disabled gate accepted a PUBLISH"),
        }
    }

    /// Every path that ends a registration drops the target's tier 3 push
    /// routing ID from the shared handle with it: a per-ID deregistration, a
    /// connection close, and dropping the registry. A URL change derives the
    /// IDs again from the held targets, and the IDs behind a URL the handle
    /// released stay refused while the handle still reserves that URL.
    #[tokio::test]
    async fn the_brokered_push_ids_follow_every_register_and_deregister_path() {
        use crate::relay::push_gate::PushReservation;
        const MOVED: &str = "wss://moved.push.test";
        let live = own();
        let registry = BridgeRegistry::new(live.clone());
        let a = make_registration(&SigningKey::from_bytes(&[1; 32]), current_timestamp());
        let b = make_registration(&SigningKey::from_bytes(&[2; 32]), current_timestamp());

        assert!(!refused(&live, OWN, a.routing_id).await);
        registry.register(&a, 1).await.unwrap();
        registry.register(&b, 2).await.unwrap();
        assert!(refused(&live, OWN, a.routing_id).await);
        assert!(refused(&live, OWN, b.routing_id).await);
        assert!(!refused(&live, "wss://other.push.test", a.routing_id).await);

        assert!(registry.deregister(&a.routing_id, 1).await);
        assert!(!refused(&live, OWN, a.routing_id).await);
        assert!(refused(&live, OWN, b.routing_id).await);

        live.set(PushReservation::new(MOVED).unwrap());
        assert!(refused(&live, MOVED, b.routing_id).await);
        assert!(
            refused(&live, OWN, b.routing_id).await,
            "the handle still reserves the released URL, so its tier 3 ID stays refused"
        );

        registry.deregister_connection(2).await;
        assert!(!refused(&live, MOVED, b.routing_id).await);
        assert!(!refused(&live, OWN, b.routing_id).await);

        registry.register(&b, 3).await.unwrap();
        assert!(refused(&live, MOVED, b.routing_id).await);
        drop(registry);
        assert!(
            !refused(&live, MOVED, b.routing_id).await,
            "a dropped registry holds nothing"
        );
    }

    /// A released URL's tier 3 IDs stop being refused when the handle forgets
    /// the URL, after the bound on released URLs.
    #[tokio::test]
    async fn a_released_url_stops_brokering_once_the_handle_forgets_it() {
        use crate::relay::push_gate::{MAX_RETIRED_PUSH_ROUTING_IDS, PushReservation};
        let live = own();
        let registry = BridgeRegistry::new(live.clone());
        let a = make_registration(&SigningKey::from_bytes(&[1; 32]), current_timestamp());
        registry.register(&a, 1).await.unwrap();
        let url = |n: usize| format!("ws://198.51.100.7:{}/scp/v1", 1000 + n);
        for n in 1..=MAX_RETIRED_PUSH_ROUTING_IDS {
            live.set(PushReservation::new(&url(n)).unwrap());
        }
        assert!(
            refused(&live, OWN, a.routing_id).await,
            "the oldest released URL"
        );
        live.set(PushReservation::new(&url(MAX_RETIRED_PUSH_ROUTING_IDS + 1)).unwrap());
        assert!(!refused(&live, OWN, a.routing_id).await, "a forgotten URL");
        assert!(refused(&live, &url(1), a.routing_id).await);
    }

    /// A target that a second connection registers again stays held when the
    /// first connection closes, because the registry's replacement rule moves
    /// the entry to the second connection, and is released when the second
    /// connection closes.
    #[tokio::test]
    async fn a_target_registered_again_stays_refused_until_its_last_holder_closes() {
        let live = own();
        let registry = BridgeRegistry::new(live.clone());
        let key = SigningKey::from_bytes(&[1; 32]);
        let first = make_registration(&key, current_timestamp());
        registry.register(&first, 1).await.unwrap();
        let again = make_registration(&key, current_timestamp());
        registry.register(&again, 2).await.unwrap();
        assert!(refused(&live, OWN, first.routing_id).await);

        registry.deregister_connection(1).await;
        assert!(
            refused(&live, OWN, first.routing_id).await,
            "connection 2 still holds the target"
        );
        assert!(registry.lookup(&first.routing_id).await.is_some());

        registry.deregister_connection(2).await;
        assert!(!refused(&live, OWN, first.routing_id).await);
    }

    /// Two registries over one handle each hold the target; it stays refused
    /// until both release it.
    #[tokio::test]
    async fn a_target_two_registries_hold_stays_refused_until_both_release_it() {
        let live = own();
        let one = BridgeRegistry::new(live.clone());
        let two = BridgeRegistry::new(live.clone());
        let a = make_registration(&SigningKey::from_bytes(&[1; 32]), current_timestamp());
        one.register(&a, 1).await.unwrap();
        two.register(&a, 1).await.unwrap();
        one.deregister_connection(1).await;
        assert!(refused(&live, OWN, a.routing_id).await);
        two.deregister_connection(1).await;
        assert!(!refused(&live, OWN, a.routing_id).await);
    }

    /// Returns the current unix timestamp in seconds.
    fn current_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX epoch")
            .as_secs()
    }

    // -- BridgeRegistration --

    #[test]
    fn bridge_registration_construction() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg = make_registration(&signing_key, 1_700_000_000);
        assert_eq!(reg.public_key, signing_key.verifying_key().to_bytes());
        assert_eq!(reg.timestamp, 1_700_000_000);
    }

    // -- Authentication verification (SCP-247) --

    #[test]
    fn verify_valid_registration_succeeds() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = 1_700_000_000_u64;
        let reg = make_registration(&signing_key, now);
        assert!(verify_bridge_registration(&reg, now).is_ok());
    }

    #[test]
    fn verify_valid_registration_within_window() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg_ts = 1_700_000_000_u64;
        let reg = make_registration(&signing_key, reg_ts);

        // Server time is 59 seconds after registration — within 60s window.
        assert!(verify_bridge_registration(&reg, reg_ts + 59).is_ok());

        // Server time is 59 seconds before registration — within 60s window.
        assert!(verify_bridge_registration(&reg, reg_ts - 59).is_ok());

        // Exactly at the boundary (60 seconds).
        assert!(verify_bridge_registration(&reg, reg_ts + 60).is_ok());
    }

    #[test]
    fn verify_expired_timestamp_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg_ts = 1_700_000_000_u64;
        let reg = make_registration(&signing_key, reg_ts);

        // Server time is 61 seconds after — outside the 60s window.
        let result = verify_bridge_registration(&reg, reg_ts + 61);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, BridgeAuthError::TimestampExpired { .. }),
            "expected TimestampExpired, got: {err:?}"
        );
    }

    #[test]
    fn verify_future_timestamp_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg_ts = 1_700_000_100_u64;
        let reg = make_registration(&signing_key, reg_ts);

        // Server time is 61 seconds before the registration timestamp.
        let result = verify_bridge_registration(&reg, reg_ts - 61);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            BridgeAuthError::TimestampExpired { .. }
        ));
    }

    #[test]
    fn verify_invalid_signature_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = 1_700_000_000_u64;
        let mut reg = make_registration(&signing_key, now);

        // Corrupt the signature.
        reg.signature[0] ^= 0xFF;

        let result = verify_bridge_registration(&reg, now);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, BridgeAuthError::InvalidSignature(_)),
            "expected InvalidSignature, got: {err:?}"
        );
    }

    #[test]
    fn verify_wrong_key_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let other_key = SigningKey::from_bytes(&[99u8; 32]);
        let now = 1_700_000_000_u64;
        let mut reg = make_registration(&signing_key, now);

        // Replace the public key with a different key (signature won't match).
        reg.public_key = other_key.verifying_key().to_bytes();

        let result = verify_bridge_registration(&reg, now);
        assert!(result.is_err());
        // Could be InvalidSignature or RoutingIdMismatch depending on order.
        // Since we verify signature before routing ID, it should be InvalidSignature.
        let err = result.unwrap_err();
        assert!(
            matches!(err, BridgeAuthError::InvalidSignature(_)),
            "expected InvalidSignature, got: {err:?}"
        );
    }

    #[test]
    fn verify_routing_id_mismatch_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = 1_700_000_000_u64;
        let mut reg = make_registration(&signing_key, now);

        // Tamper with the routing_id (but re-sign with the correct key so
        // the signature over the tampered routing_id is valid).
        let fake_routing_id = [0xFFu8; 32];
        let signable = bridge_register_signable(&fake_routing_id, now);
        let sig = signing_key.sign(&signable);
        reg.routing_id = fake_routing_id;
        reg.signature = sig.to_bytes();

        let result = verify_bridge_registration(&reg, now);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, BridgeAuthError::RoutingIdMismatch { .. }),
            "expected RoutingIdMismatch, got: {err:?}"
        );
    }

    #[test]
    fn verify_malformed_public_key_rejected() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = 1_700_000_000_u64;
        let mut reg = make_registration(&signing_key, now);

        // Set public key to all zeros (not a valid Ed25519 point).
        reg.public_key = [0u8; 32];

        let result = verify_bridge_registration(&reg, now);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, BridgeAuthError::InvalidSignature(_)),
            "expected InvalidSignature, got: {err:?}"
        );
    }

    #[test]
    fn bridge_register_signable_format() {
        let routing_id = [0xAA; 32];
        let timestamp = 0x0102_0304_0506_0708_u64;
        let signable = bridge_register_signable(&routing_id, timestamp);

        let prefix = BRIDGE_REGISTER_SIGN_PREFIX;
        let prefix_len = prefix.len(); // 23 bytes: "SCP-BRIDGE-REGISTER-V1:"
        assert_eq!(signable.len(), prefix_len + 32 + 8);
        assert_eq!(&signable[..prefix_len], prefix);
        assert_eq!(&signable[prefix_len..prefix_len + 32], &routing_id);
        assert_eq!(
            &signable[prefix_len + 32..],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }

    #[test]
    fn did_from_public_key_format() {
        let key = [42u8; 32];
        let did = did_from_ed25519_public_key(&key);
        assert!(did.starts_with("did:dht:z"));
    }

    #[test]
    fn did_routing_id_matches_identity_crate() {
        // Verify our local computation matches the canonical derivation.
        let did = "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let expected: [u8; 32] = [
            0xad, 0xb8, 0x0e, 0x64, 0xa5, 0x91, 0xa0, 0x4b, 0x2e, 0xbd, 0x6b, 0x8d, 0xcb, 0x71,
            0xd8, 0xdf, 0x2b, 0x55, 0x38, 0x10, 0x92, 0xf6, 0x23, 0x96, 0xdb, 0x81, 0x1e, 0xd5,
            0xe2, 0x5f, 0xf7, 0x1b,
        ];
        assert_eq!(did_routing_id(did), expected);
    }

    // -- BridgeRegistry with authentication --

    #[tokio::test]
    async fn registry_register_valid_signature_succeeds() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg = make_registration(&signing_key, current_timestamp());

        let result = registry.register(&reg, 1).await;
        assert!(result.is_ok());

        assert_eq!(registry.lookup(&reg.routing_id).await, Some(1));
    }

    #[tokio::test]
    async fn registry_register_invalid_signature_fails() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let mut reg = make_registration(&signing_key, current_timestamp());

        // Corrupt signature.
        reg.signature[0] ^= 0xFF;

        let result = registry.register(&reg, 1).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("BRIDGE_AUTH_FAILED"),
            "expected BRIDGE_AUTH_FAILED, got: {err_msg}"
        );

        // Registry should be empty.
        assert!(registry.is_empty().await);
    }

    #[tokio::test]
    async fn registry_register_expired_timestamp_fails() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);

        // Use a timestamp far in the past.
        let old_timestamp = current_timestamp().saturating_sub(120);
        let reg = make_registration(&signing_key, old_timestamp);

        let result = registry.register(&reg, 1).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("BRIDGE_AUTH_FAILED"),
            "expected BRIDGE_AUTH_FAILED, got: {err_msg}"
        );

        assert!(registry.is_empty().await);
    }

    #[tokio::test]
    async fn registry_register_routing_id_mismatch_fails() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = current_timestamp();

        // Create a registration with a fake routing_id (re-signed).
        let fake_routing_id = [0xFFu8; 32];
        let signable = bridge_register_signable(&fake_routing_id, now);
        let sig = signing_key.sign(&signable);
        let reg = BridgeRegistration {
            routing_id: fake_routing_id,
            public_key: signing_key.verifying_key().to_bytes(),
            signature: sig.to_bytes(),
            timestamp: now,
        };

        let result = registry.register(&reg, 1).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("BRIDGE_AUTH_FAILED"),
            "expected BRIDGE_AUTH_FAILED, got: {err_msg}"
        );

        assert!(registry.is_empty().await);
    }

    #[tokio::test]
    async fn registry_lookup_unregistered_returns_none() {
        let registry = BridgeRegistry::new(own());
        let result = registry.lookup(&[0xFF; 32]).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn registry_deregister_removes_entry() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let reg = make_registration(&signing_key, current_timestamp());
        let routing_id = reg.routing_id;

        registry.register(&reg, 1).await.unwrap();
        assert!(!registry.is_empty().await);

        assert!(registry.deregister(&routing_id, 1).await);
        assert!(registry.is_empty().await);
        assert!(registry.lookup(&routing_id).await.is_none());
    }

    #[tokio::test]
    async fn registry_deregister_connection_removes_all() {
        let registry = BridgeRegistry::new(own());
        let conn_id = 42;

        let key1 = SigningKey::from_bytes(&[1u8; 32]);
        let key2 = SigningKey::from_bytes(&[2u8; 32]);
        let key3 = SigningKey::from_bytes(&[3u8; 32]);
        let now = current_timestamp();

        let reg1 = make_registration(&key1, now);
        let reg2 = make_registration(&key2, now);
        let reg3 = make_registration(&key3, now);

        let rid1 = reg1.routing_id;
        let rid2 = reg2.routing_id;
        let rid3 = reg3.routing_id;

        registry.register(&reg1, conn_id).await.unwrap();
        registry.register(&reg2, conn_id).await.unwrap();
        registry.register(&reg3, 99).await.unwrap();

        assert_eq!(registry.len().await, 3);

        registry.deregister_connection(conn_id).await;

        assert_eq!(registry.len().await, 1);
        assert!(registry.lookup(&rid1).await.is_none());
        assert!(registry.lookup(&rid2).await.is_none());
        assert!(registry.lookup(&rid3).await.is_some());
    }

    #[tokio::test]
    async fn registry_re_register_replaces_entry() {
        let registry = BridgeRegistry::new(own());
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let now = current_timestamp();

        let reg1 = make_registration(&signing_key, now);
        let routing_id = reg1.routing_id;

        registry.register(&reg1, 1).await.unwrap();

        // Re-register with a different connection (new timestamp to get fresh signature).
        let reg2 = make_registration(&signing_key, now);
        registry.register(&reg2, 2).await.unwrap();

        // Should still have exactly one entry.
        assert_eq!(registry.len().await, 1);

        // The lookup names the new connection.
        assert_eq!(registry.lookup(&routing_id).await, Some(2));
    }

    #[tokio::test]
    async fn registry_per_connection_limit() {
        let registry = BridgeRegistry::new(own());
        let conn_id = 1;
        let now = current_timestamp();

        // Register up to the limit.
        for i in 0..MAX_REGISTRATIONS_PER_CONNECTION {
            #[allow(clippy::cast_possible_truncation)]
            let key_bytes = {
                let mut b = [0u8; 32];
                b[0] = (i & 0xFF) as u8;
                b[1] = ((i >> 8) & 0xFF) as u8;
                // Ensure different keys produce valid Ed25519 points.
                b[31] = 0x01;
                b
            };
            let signing_key = SigningKey::from_bytes(&key_bytes);
            let reg = make_registration(&signing_key, now);
            registry.register(&reg, conn_id).await.unwrap();
        }

        // One more should fail.
        let extra_key = SigningKey::from_bytes(&[0xFFu8; 32]);
        let extra_reg = make_registration(&extra_key, now);
        let result = registry.register(&extra_reg, conn_id).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn registry_global_limit_enforced() {
        let registry = BridgeRegistry::with_max_registrations(own(), 2);

        let key1 = SigningKey::from_bytes(&[1u8; 32]);
        let key2 = SigningKey::from_bytes(&[2u8; 32]);
        let key3 = SigningKey::from_bytes(&[3u8; 32]);
        let now = current_timestamp();

        let reg1 = make_registration(&key1, now);
        let reg2 = make_registration(&key2, now);
        let reg3 = make_registration(&key3, now);

        // Two registrations from different connections — both succeed.
        registry.register(&reg1, 1).await.unwrap();
        registry.register(&reg2, 2).await.unwrap();

        // Third registration from yet another connection — must fail.
        let result = registry.register(&reg3, 3).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("registration limit exceeded"),
            "expected limit error, got: {err_msg}"
        );
    }

    #[tokio::test]
    async fn registry_per_connection_limit_atomic() {
        let registry = BridgeRegistry::new(own());
        let conn_id = 1;
        let now = current_timestamp();

        // Register up to the per-connection limit.
        for i in 0..MAX_REGISTRATIONS_PER_CONNECTION {
            #[allow(clippy::cast_possible_truncation)]
            let key_bytes = {
                let mut b = [0u8; 32];
                b[0] = (i & 0xFF) as u8;
                b[1] = ((i >> 8) & 0xFF) as u8;
                b[31] = 0x01;
                b
            };
            let signing_key = SigningKey::from_bytes(&key_bytes);
            let reg = make_registration(&signing_key, now);
            registry.register(&reg, conn_id).await.unwrap();
        }

        // One more on the same connection should fail (per-connection limit).
        let extra_key = SigningKey::from_bytes(&[0xFFu8; 32]);
        let extra_reg = make_registration(&extra_key, now);
        let result = registry.register(&extra_reg, conn_id).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("registration limit exceeded"),
            "expected limit error, got: {err_msg}"
        );

        // A different connection should still succeed (global limit is 1000).
        let other_key = SigningKey::from_bytes(&[0xFEu8; 32]);
        let other_reg = make_registration(&other_key, now);
        let result2 = registry.register(&other_reg, 2).await;
        assert!(result2.is_ok());
    }
}

#[cfg(test)]
mod composite_tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use scp_crypto::SignatureContext;
    use scp_crypto::composite::{CompositeSignature, CompositeSigningKey, MLDSA87_SIGNATURE_LEN};
    use scp_crypto::signature_field::ScpSignature;
    use scp_kel::ResolvedState;
    use scp_protocol::test_kel::{Identity, freshness_edges, incept, key};
    use sha2::{Digest, Sha256};

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// The seed of the registrant's `Current` `#active` key.
    const ACTIVE: u8 = 2;

    /// The registrant: root seed 1, `#active` seed [`ACTIVE`], next seed 3.
    fn registrant() -> TestResult<Identity> {
        incept(1, ACTIVE, 3)
    }

    fn secs(at: SystemTime) -> TestResult<u64> {
        Ok(at.duration_since(UNIX_EPOCH)?.as_secs())
    }

    /// `SHA-256("scp:did:" || identifier)`, recomposed from §10.12.4.1.
    fn oracle_routing_id(identifier: &[u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"scp:did:")
            .chain_update(identifier)
            .finalize()
            .into()
    }

    /// A registration of `identity` timestamped `timestamp`, whose signature
    /// field is `sign`'s output under the key of `seed` over its preimage.
    fn registration_with(
        identity: &Identity,
        seed: u8,
        timestamp: u64,
        sign: impl FnOnce(&CompositeSigningKey, &[u8]) -> TestResult<CompositeSignature>,
    ) -> TestResult<CompositeBridgeRegistration> {
        let identifier = *identity.identifier.as_bytes();
        let routing_id = oracle_routing_id(&identifier);
        let preimage = composite_bridge_register_preimage(&identifier, &routing_id, timestamp);
        Ok(CompositeBridgeRegistration {
            routing_id,
            identifier,
            signature: ScpSignature::from_composite(&sign(&key(seed)?, &preimage)?)?,
            timestamp,
        })
    }

    /// A registration of `identity` at `now` whose signature is the key of
    /// `seed`'s, over the whole preimage under `SCP-ACTIVE-SIGNATURE-V1`.
    fn signed_by(
        identity: &Identity,
        seed: u8,
        now: SystemTime,
    ) -> TestResult<CompositeBridgeRegistration> {
        registration_with(identity, seed, secs(now)?, |key, m| {
            Ok(key.sign(m, SignatureContext::Active)?)
        })
    }

    /// The registrant's state resolved at `now`, and `now`.
    fn resolved(identity: &Identity) -> TestResult<(ResolvedState, SystemTime)> {
        let now = SystemTime::now();
        Ok((identity.resolved_at(now)?, now))
    }

    /// The preimage is 95 bytes and equals the bytes its definition names.
    #[test]
    fn composite_bridge_register_preimage_is_95_bytes_built_from_its_definition() {
        let preimage =
            composite_bridge_register_preimage(&[0x42; 32], &[0xAA; 32], 0x0102_0304_0506_0708);
        let mut expected = b"SCP-BRIDGE-REGISTER-V1:".to_vec();
        expected.extend_from_slice(&[0x42; 32]);
        expected.extend_from_slice(&[0xAA; 32]);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(preimage.len(), 95);
        assert_eq!(preimage, expected);
    }

    /// A registration signed through the `CompositeSigner` trait by the key
    /// the registrant's state lists `Current` `#active` verifies against that
    /// state, at the oracle's routing id; its `MessagePack` map names no
    /// public key, and the decoded registration verifies 60 seconds later.
    #[tokio::test]
    async fn composite_registration_signed_by_the_current_active_key_is_accepted() -> TestResult {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let reg = sign_composite_bridge_registration(&key(ACTIVE)?, &state, now).await?;
        assert_eq!(reg.identifier, *identity.identifier.as_bytes());
        assert_eq!(reg.routing_id, oracle_routing_id(&reg.identifier));
        assert_eq!(reg.timestamp, secs(now)?);
        assert_eq!(reg.signature.as_bytes().len(), 4732);
        verify_composite_bridge_registration(&reg, &state, now)?;

        let wire = reg.to_msgpack()?;
        let rmpv::Value::Map(fields) = rmpv::decode::read_value(&mut wire.as_slice())? else {
            return Err("the registration encodes as a map".into());
        };
        let names: Vec<_> = fields.iter().filter_map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            ["routing_id", "identifier", "signature", "timestamp"]
        );

        let decoded = CompositeBridgeRegistration::from_msgpack(&wire)?;
        assert_eq!(decoded, reg);
        verify_composite_bridge_registration(&decoded, &state, now + Duration::from_secs(60))?;
        Ok(())
    }

    /// A registration signed by a key the state does not list `Current` in
    /// the `#active` role is refused: a key it never listed, its root key,
    /// and its `#active` key before a rotation retired it. The signer refuses
    /// each before signing.
    #[tokio::test]
    async fn composite_registration_refuses_a_key_that_is_not_the_current_active_key() -> TestResult
    {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let rotated = registrant()?.rotate(4)?;
        // Resolved at the same `now`: a state resolved after the verifier's
        // clock reads as stale (`FreshState::check`).
        let rotated_state = rotated.resolved_at(now)?;
        for (who, state, seed) in [
            (&identity, &state, 9),
            (&identity, &state, 1),
            (&rotated, &rotated_state, ACTIVE),
        ] {
            let verdict =
                verify_composite_bridge_registration(&signed_by(who, seed, now)?, state, now);
            assert!(
                matches!(verdict, Err(BridgeAuthError::InvalidSignature(_))),
                "seed {seed}: {verdict:?}"
            );
            assert_eq!(
                sign_composite_bridge_registration(&key(seed)?, state, now).await,
                Err(CompositeBridgeSignError::NotCurrentActive)
            );
        }
        verify_composite_bridge_registration(&signed_by(&rotated, 4, now)?, &rotated_state, now)?;
        Ok(())
    }

    /// A state resolved the freshness bound before the verifier's clock is
    /// refused before any signature work, and one a nanosecond younger is
    /// accepted; the signer refuses the stale state too.
    #[tokio::test]
    async fn composite_registration_refuses_a_stale_key_state() -> TestResult {
        let identity = registrant()?;
        let at = SystemTime::now();
        let state = identity.resolved_at(at)?;
        let (last_fresh, first_stale) = freshness_edges(at);
        verify_composite_bridge_registration(
            &signed_by(&identity, ACTIVE, last_fresh)?,
            &state,
            last_fresh,
        )?;
        assert_eq!(
            verify_composite_bridge_registration(
                &signed_by(&identity, ACTIVE, first_stale)?,
                &state,
                first_stale
            ),
            Err(BridgeAuthError::KeyState(AnchoredKeyError::StaleKeyState))
        );
        assert_eq!(
            sign_composite_bridge_registration(&key(ACTIVE)?, &state, first_stale).await,
            Err(CompositeBridgeSignError::KeyState(
                AnchoredKeyError::StaleKeyState
            ))
        );
        Ok(())
    }

    /// A registration naming one identity, checked against another
    /// identity's key state that lists the signing key `Current` `#active`,
    /// is refused as another identity's.
    #[test]
    fn composite_registration_refuses_another_identitys_key_state() -> TestResult {
        let identity = registrant()?;
        let other = incept(5, ACTIVE, 6)?;
        assert_ne!(other.identifier, identity.identifier);
        let (other_state, now) = resolved(&other)?;
        assert_eq!(
            verify_composite_bridge_registration(
                &signed_by(&identity, ACTIVE, now)?,
                &other_state,
                now
            ),
            Err(BridgeAuthError::KeyState(
                AnchoredKeyError::IdentityMismatch
            ))
        );
        Ok(())
    }

    #[test]
    fn composite_registration_refuses_a_signature_over_the_preimage_digest() -> TestResult {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let reg = registration_with(&identity, ACTIVE, secs(now)?, |key, m| {
            Ok(key.sign(&Sha256::digest(m), SignatureContext::Active)?)
        })?;
        assert!(matches!(
            verify_composite_bridge_registration(&reg, &state, now),
            Err(BridgeAuthError::InvalidSignature(_))
        ));
        Ok(())
    }

    #[test]
    fn composite_registration_refuses_a_signature_under_another_context() -> TestResult {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let reg = registration_with(&identity, ACTIVE, secs(now)?, |key, m| {
            Ok(key.sign(m, SignatureContext::Host)?)
        })?;
        assert!(matches!(
            verify_composite_bridge_registration(&reg, &state, now),
            Err(BridgeAuthError::InvalidSignature(_))
        ));
        Ok(())
    }

    /// The ML-DSA-87 part of a signature over another message and the P-384
    /// part of one over this preimage: the P-384 part alone verifies.
    #[test]
    fn composite_registration_refuses_a_signature_whose_p384_part_alone_verifies() -> TestResult {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let reg = registration_with(&identity, ACTIVE, secs(now)?, |key, m| {
            let genuine = key.sign(m, SignatureContext::Active)?;
            let other = key.sign(b"another message", SignatureContext::Active)?;
            let mut spliced = other.as_bytes()[..MLDSA87_SIGNATURE_LEN].to_vec();
            spliced.extend_from_slice(&genuine.as_bytes()[MLDSA87_SIGNATURE_LEN..]);
            Ok(CompositeSignature::from_published_bytes(spliced))
        })?;
        assert!(matches!(
            verify_composite_bridge_registration(&reg, &state, now),
            Err(BridgeAuthError::InvalidSignature(_))
        ));
        Ok(())
    }

    #[test]
    fn composite_registration_refuses_another_routing_id_and_a_stale_timestamp() -> TestResult {
        let identity = registrant()?;
        let (state, now) = resolved(&identity)?;
        let mut reg = signed_by(&identity, ACTIVE, now)?;
        assert!(matches!(
            verify_composite_bridge_registration(&reg, &state, now + Duration::from_secs(61)),
            Err(BridgeAuthError::TimestampExpired { .. })
        ));
        reg.routing_id = [0xFF; 32];
        assert!(matches!(
            verify_composite_bridge_registration(&reg, &state, now),
            Err(BridgeAuthError::RoutingIdMismatch { .. })
        ));
        Ok(())
    }

    /// The registration's `MessagePack` map with the signature field given
    /// as raw bytes.
    fn raw(identifier: [u8; 32], signature: Vec<u8>, timestamp: u64) -> TestResult<Vec<u8>> {
        #[derive(serde::Serialize)]
        struct Raw {
            #[serde(with = "serde_bytes")]
            routing_id: [u8; 32],
            #[serde(with = "serde_bytes")]
            identifier: [u8; 32],
            #[serde(with = "serde_bytes")]
            signature: Vec<u8>,
            timestamp: u64,
        }
        Ok(rmp_serde::to_vec_named(&Raw {
            routing_id: oracle_routing_id(&identifier),
            identifier,
            signature,
            timestamp,
        })?)
    }

    /// Decoding refuses a signature field with a nonzero fill byte, a `len`
    /// above 4,730, or 4,731 bytes.
    #[test]
    fn composite_registration_refuses_a_malformed_signature_field_at_decode() -> TestResult {
        let identity = registrant()?;
        let reg = signed_by(&identity, ACTIVE, SystemTime::now())?;
        let field = reg.signature.as_bytes().to_vec();
        assert_eq!(
            CompositeBridgeRegistration::from_msgpack(&raw(
                reg.identifier,
                field.clone(),
                reg.timestamp
            )?)?,
            reg
        );
        // A `len` shorter than the signature leaves nonzero signature bytes
        // in the fill.
        let mut nonzero_fill = field.clone();
        nonzero_fill[..2].copy_from_slice(&4000u16.to_be_bytes());
        let mut long_len = field.clone();
        long_len[..2].copy_from_slice(&4731u16.to_be_bytes());
        let short = field
            .get(..4731)
            .ok_or("field shorter than 4,731 bytes")?
            .to_vec();
        for bad in [nonzero_fill, long_len, short] {
            assert!(
                CompositeBridgeRegistration::from_msgpack(&raw(
                    reg.identifier,
                    bad,
                    reg.timestamp
                )?)
                .is_err()
            );
        }
        Ok(())
    }
}
