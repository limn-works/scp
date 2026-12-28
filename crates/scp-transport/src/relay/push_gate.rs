//! Relay interception of push registration and deregistration (spec §10.7.1,
//! ADR-004 "Push registration interception", PUSH-007).
//!
//! Every PUBLISH whose `routing_id` is one of the relay's reserved push
//! routing IDs, `SHA-256("scp-push-registration" || canonical relay_url)` or,
//! for each tier 3 entry the node publishes, `SHA-256("scp-push-bridge:" ||
//! canonical bridge_url || bridge_target)` (§9.18.2), goes
//! through [`gate_publish`] and never reaches blob storage or a subscriber,
//! whatever the result (§10.7.1 "No blob storage"):
//!
//! - [`PushRole::Disabled`] answers `4063` `PUSH_NOT_SUPPORTED`.
//! - `PushRole::Enabled` (built with the `push-store` feature) answers
//!   `4060` at a current tier 3 ID: §10.7.1 "Tier 3 relays" has the relay
//!   open a Tier 3 envelope before any other rule, and this relay has no
//!   opener until PUSH-033, so it rejects every message there unread. It
//!   also answers `4060` at a retired ID. At a current direct ID it decodes
//!   the blob as a `PushRegistration` or a `PushDeregistration` (§22.11.4),
//!   refuses a platform with no configured sender (`4061`), refuses a
//!   `WebPush` token that does not decode or whose endpoint breaks the URL
//!   rules (`4060`, PUSH-022), applies the §10.7.1 freshness checks
//!   (`4062`), verifies the signature through the injected
//!   [`PushSignatureVerifier`](scp_identity::push_verify::PushSignatureVerifier)
//!   with that entry's canonical URL (`4060`, `5003`, `5004`), refuses a
//!   `WebPush` registration whose endpoint address the ADR-004 rule refuses
//!   (`4060`), and only then changes the registration store. Any rejection
//!   leaves the store unchanged.
//!
//! The `WebPush` checks are ordered by cost: the token decode and the URL
//! rules need no I/O and run before freshness, and the address check, which
//! resolves the endpoint's host, runs only after the signature verifies, so
//! an unsigned message never makes the relay look a name up. A
//! deregistration removes a token, so it skips the address check.
//!
//! A PUBLISH to any other routing ID passes through as
//! [`PushPublishGate::NotPush`]. No response message and no log line carries a
//! push token.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
#[cfg(feature = "push-store")]
use std::time::Duration;

use tokio::sync::watch;

use scp_did::BridgeTarget;
#[cfg(feature = "push-store")]
use scp_identity::push_verify::{PushMessage, PushSignatureVerifier};
#[cfg(feature = "push-store")]
use scp_protocol::discovery::push::{
    PUSH_TIMESTAMP_SKEW_SECS, PushDeregistration, PushPlatform, PushRegistration,
    WebPushSubscription,
};
use scp_protocol::discovery::push::{PushMessageError, PushRelay};
use scp_relay_client::{RelayMessage, code};

#[cfg(feature = "push-store")]
use super::push::PushSender;
#[cfg(feature = "push-store")]
use super::push_dispatch::PushService;
#[cfg(all(feature = "push-store", any(test, feature = "webpush")))]
use super::push_endpoint::EndpointError;
#[cfg(feature = "push-store")]
use super::push_endpoint::parse_endpoint;
#[cfg(feature = "push-store")]
use super::push_store::{PushRegistrationKey, PushRegistrationRecord, PushRegistrationStore};

/// How long the relay waits for one verifier call before answering `5004`
/// `PUSH_KEY_STATE_UNAVAILABLE` (ADR-004; indicator: 10 s).
#[cfg(feature = "push-store")]
pub const PUSH_VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// One push routing ID the node reserves (§10.7.1 step 2), with the
/// [`PushRelay`] it was derived from: the node's URL in §9.18.2 canonical form
/// and the tier 3 `bridge_target` it is reached with.
///
/// [`PushReservation::new`] builds the relay with [`PushRelay::direct`], which holds
/// no target, so the ID is the `"scp-push-registration"` form. The conversion
/// from an `SCPRelay` entry goes through `PushRelay::from`, which keeps the
/// entry's target, so the ID is the tier 3 form when a target is present.
/// No conversion drops the target, so a tier 3 entry always yields its tier 3
/// ID, which a push-enabled relay answers with `4060` until PUSH-033 builds
/// the Tier 3 envelope opener. At a direct entry's ID the relay hands the
/// verifier that entry's [`PushRelay`] (§10.7.1 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReservation {
    relay: PushRelay,
    push_routing_id: [u8; 32],
}

impl PushReservation {
    /// Canonicalizes `url` and derives the relay's reserved push routing ID,
    /// the `"scp-push-registration"` form, for a relay reached with no tier 3
    /// target.
    ///
    /// # Errors
    ///
    /// [`PushMessageError::InvalidNodeUrl`] when `url` has no §9.18.2
    /// canonical form.
    pub fn new(url: &str) -> Result<Self, PushMessageError> {
        Ok(Self::from(PushRelay::direct(url)?))
    }

    /// The relay entry the reserved routing ID was derived from, which the
    /// relay passes to the verifier (§10.7.1 step 3).
    #[must_use]
    pub const fn push_relay(&self) -> &PushRelay {
        &self.relay
    }

    /// The §9.18.2 canonical URL.
    #[must_use]
    pub fn canonical(&self) -> &str {
        self.relay.canonical_url()
    }

    /// The tier 3 `bridge_target` the reserved routing ID was derived with,
    /// or `None` for the `"scp-push-registration"` form.
    #[must_use]
    pub const fn bridge_target(&self) -> Option<BridgeTarget> {
        self.relay.bridge_target()
    }

    /// The reserved push routing ID: `SHA-256("scp-push-bridge:" ||
    /// canonical URL || bridge_target)` with a target, otherwise
    /// `SHA-256("scp-push-registration" || canonical URL)`.
    #[must_use]
    pub const fn push_routing_id(&self) -> [u8; 32] {
        self.push_routing_id
    }
}

impl From<PushRelay> for PushReservation {
    /// Holds `relay` and derives its reserved push routing ID once.
    fn from(relay: PushRelay) -> Self {
        let push_routing_id = relay.push_routing_id();
        Self {
            relay,
            push_routing_id,
        }
    }
}

impl From<&scp_did::RelayService> for PushReservation {
    /// The relay URL of an `SCPRelay` entry, with the entry's `bridgeTarget`.
    /// The entry holds its §9.18.2 canonical URL by construction, so the
    /// conversion cannot fail.
    fn from(relay: &scp_did::RelayService) -> Self {
        Self::from(PushRelay::from(relay))
    }
}

/// The push routing IDs a node currently reserves, one [`PushReservation`]
/// each.
///
/// The set holds one URL per entry the node publishes (§10.7.1 "Tier 3
/// relays": a node MAY publish one tier 3 entry per bridge relay, and its
/// relay reserves each entry's ID). It is never empty, because every
/// constructor takes a first URL, and it holds each push routing ID once: a
/// URL whose routing ID an earlier URL already holds is dropped. Two sets are
/// equal when they hold the same URLs, whatever their order.
#[derive(Debug, Clone)]
pub struct PushReservations(Vec<PushReservation>);

impl PushReservations {
    /// The set of `first` and `rest`, keeping the first URL for each push
    /// routing ID. Taking `first` apart from `rest` makes an empty set
    /// unrepresentable, so building a set cannot fail.
    #[must_use]
    pub fn new(first: PushReservation, rest: impl IntoIterator<Item = PushReservation>) -> Self {
        let mut held = vec![first];
        for url in rest {
            if !held
                .iter()
                .any(|h| h.push_routing_id == url.push_routing_id)
            {
                held.push(url);
            }
        }
        Self(held)
    }

    /// The URLs, in the order they were given, one per push routing ID.
    #[must_use]
    pub fn as_slice(&self) -> &[PushReservation] {
        &self.0
    }

    /// The URL whose reserved push routing ID is `routing_id`, if any.
    #[must_use]
    pub fn get(&self, routing_id: &[u8; 32]) -> Option<&PushReservation> {
        self.0.iter().find(|u| u.push_routing_id == *routing_id)
    }

    /// Whether the set reserves `routing_id`.
    #[must_use]
    pub fn contains(&self, routing_id: &[u8; 32]) -> bool {
        self.get(routing_id).is_some()
    }
}

impl From<PushReservation> for PushReservations {
    /// The set holding `url` alone.
    fn from(url: PushReservation) -> Self {
        Self(vec![url])
    }
}

impl PartialEq for PushReservations {
    /// Set equality: both hold the same URLs. Each set holds a routing ID
    /// once, so equal lengths and inclusion one way decide it.
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && self.0.iter().all(|u| other.0.contains(u))
    }
}

impl Eq for PushReservations {}

/// Whether a relay offers push (§10.7.1).
///
/// The default is [`PushRole::Disabled`], the fail-safe value in the same way
/// as `BridgeRole::Disabled` (ADR-052, construction standard M2 and M4): a
/// relay stores no push token until push is explicitly enabled.
#[derive(Debug, Clone, Default)]
pub enum PushRole {
    /// The relay offers no push and rejects every PUBLISH to its reserved push
    /// routing ID with `4063` `PUSH_NOT_SUPPORTED`.
    #[default]
    Disabled,
    /// The relay verifies and stores push registrations and wakes the
    /// registered devices through its running push service (PUSH-008).
    /// Compiled only with the `push-store` feature, which carries the
    /// registration store.
    ///
    /// The payload's type is crate-internal, so code outside this crate can
    /// match this variant but cannot build one: [`PushRole::start`] is the
    /// only public route to an enabled role, and it always wires
    /// `KelPushVerifier`.
    #[cfg(feature = "push-store")]
    Enabled(PushService),
}

impl PushRole {
    /// How many of the push service's lookup and drain tasks have not yet
    /// returned: zero for [`PushRole::Disabled`] and for a service that has
    /// stopped, which it does when its relay shuts down.
    #[cfg(feature = "push-store")]
    #[must_use]
    pub fn tasks_running(&self) -> usize {
        match self {
            Self::Disabled => 0,
            Self::Enabled(service) => service.tasks_running(),
        }
    }

    /// How many of the push service's lookup and drain tasks have not yet
    /// returned. Without the `push-store` feature the only role is
    /// [`PushRole::Disabled`], which runs none.
    #[cfg(not(feature = "push-store"))]
    #[must_use]
    pub const fn tasks_running(&self) -> usize {
        match self {
            Self::Disabled => 0,
        }
    }
}

/// What a push-enabled relay runs on: the store, the verifier, and the
/// senders.
///
/// Every field is required and none has a default (ADR-062, capability
/// injection). It holds no runtime state: the push service takes it and
/// starts the queues and tasks that wake devices (ADR-052, configuration in,
/// runtime object out). It is crate-internal because it carries the
/// verifier: the public route, [`PushRole::start`], takes [`PushProviders`]
/// and wires `KelPushVerifier` itself, so no caller outside this crate can
/// start a relay on a verifier that accepts everything.
#[cfg(feature = "push-store")]
#[derive(Debug, Clone)]
pub(crate) struct PushServiceConfig {
    /// The registration store (PUSH-006).
    pub store: PushRegistrationStore,
    /// The signature verifier (PUSH-005). Production startup wires
    /// `KelPushVerifier`.
    pub verifier: Arc<dyn PushSignatureVerifier>,
    /// One sender per platform the relay wakes (PUSH-010, PUSH-011). A
    /// message for a platform with no sender here is refused with `4061`.
    pub senders: Arc<[PushSender]>,
}

#[cfg(feature = "push-store")]
impl PushServiceConfig {
    /// The configured sender for `platform`, if any.
    #[must_use]
    pub(crate) fn sender_for(&self, platform: PushPlatform) -> Option<&PushSender> {
        self.senders.iter().find(|s| s.platform() == platform)
    }
}

/// The push senders a relay wakes devices through, one field per platform,
/// so two senders for one platform are unrepresentable.
///
/// Both fields may be `None`; [`PushRole::start`] refuses that with
/// [`PushRoleError::NoSender`]. `Debug` prints no credential: each sender's
/// own `Debug` omits its key, its JWT or access token, and every device token.
///
/// No field holds a `WebPush` sender: only a relay that publishes the
/// sender's VAPID key in a `.well-known/scp` document may wake browsers
/// (ADR-004 **VAPID key publication**), so a `WebPush` sender reaches a role
/// only through `PushRole::start_with_webpush`, which the full node's
/// domain build calls. That function and the sender compile only under this
/// crate's `webpush` feature, which `scp-node` enables and `scp-relay` does
/// not.
#[cfg(feature = "push-store")]
#[derive(Debug)]
pub struct PushSenders {
    /// The APNs sender (PUSH-010), or `None` when the relay does not wake APNs
    /// devices.
    pub apns: Option<super::push_apns::ApnsSender>,
    /// The FCM sender (PUSH-011), or `None` when the relay does not wake FCM
    /// devices.
    pub fcm: Option<super::push_fcm::FcmSender>,
}

/// What a caller provides to enable push on a relay (PUSH-012): the
/// registration store it opened and the senders it built from the credentials
/// it loaded.
///
/// The caller owns every choice here: the store's location and the credential
/// sources. The verifier is not a field: [`PushRole::start`] always wires the
/// shipped `KelPushVerifier` (spec §17.17.5), and it is the only public route
/// to an enabled role, so no caller can hand a relay a verifier that accepts
/// everything.
#[cfg(feature = "push-store")]
#[derive(Debug)]
pub struct PushProviders {
    /// The registration store (PUSH-006).
    pub store: PushRegistrationStore,
    /// The senders, one field per platform.
    pub senders: PushSenders,
}

/// Why [`PushRole::start`] could not enable push.
#[cfg(feature = "push-store")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PushRoleError {
    /// The providers hold no sender: a relay that enabled push and wakes no
    /// platform would accept registrations it can never serve.
    #[error("push is enabled with no push sender configured")]
    NoSender,
    /// The call ran outside a tokio runtime, so the service had nowhere to
    /// run its lookup and drains.
    #[error("the push service must start inside a tokio runtime")]
    NoRuntime,
}

#[cfg(feature = "push-store")]
impl PushRole {
    /// Starts the push service on `providers` and returns the enabled role.
    ///
    /// # Errors
    ///
    /// - [`PushRoleError::NoSender`] when `providers` holds no sender.
    /// - [`PushRoleError::NoRuntime`] outside a tokio runtime.
    pub fn start(providers: PushProviders) -> Result<Self, PushRoleError> {
        Self::start_senders(providers, None)
    }

    /// Starts the push service on `providers` and `webpush`, for a relay
    /// that publishes `webpush`'s VAPID public key in its `.well-known/scp`
    /// document (ADR-004 **VAPID key publication**). The full node's domain
    /// build is its only production caller.
    ///
    /// # Errors
    ///
    /// [`PushRoleError::NoRuntime`] outside a tokio runtime.
    #[cfg(any(test, feature = "webpush"))]
    pub fn start_with_webpush(
        providers: PushProviders,
        webpush: super::push_webpush::WebPushSender,
    ) -> Result<Self, PushRoleError> {
        Self::start_senders(providers, Some(PushSender::WebPush(webpush)))
    }

    /// Starts the service on `senders` with a verifier the caller chose, for the
    /// registrar tests in `scp-testing`. `scripts/check-shipped-feature-graph.sh` fails a
    /// shipped build that resolves this crate's `testing` feature.
    ///
    /// # Errors
    ///
    /// [`PushRoleError::NoRuntime`] outside a tokio runtime.
    #[cfg(feature = "testing")]
    pub fn start_with_verifier_for_testing(
        store: PushRegistrationStore,
        verifier: Arc<dyn PushSignatureVerifier>,
        senders: Vec<PushSender>,
    ) -> Result<Self, PushRoleError> {
        PushService::start(PushServiceConfig {
            store,
            verifier,
            senders: Arc::from(senders),
        })
        .map(Self::Enabled)
        .map_err(|_| PushRoleError::NoRuntime)
    }

    /// Starts the service on the APNs and FCM senders of `providers` and on
    /// `webpush`, the `WebPush` sender when
    /// `start_with_webpush` calls it and `None` otherwise.
    fn start_senders(
        providers: PushProviders,
        webpush: Option<PushSender>,
    ) -> Result<Self, PushRoleError> {
        let PushProviders {
            store,
            senders: PushSenders { apns, fcm },
        } = providers;
        let senders: Vec<PushSender> = apns
            .map(PushSender::Apns)
            .into_iter()
            .chain(fcm.map(PushSender::Fcm))
            .chain(webpush)
            .collect();
        if senders.is_empty() {
            return Err(PushRoleError::NoSender);
        }
        // One field per platform: the senders cannot name a platform twice,
        // so the only failure left is the runtime.
        let service = PushService::start(PushServiceConfig {
            store,
            verifier: Arc::new(scp_identity::push_verify::KelPushVerifier),
            senders: Arc::from(senders),
        })
        .map_err(|_| PushRoleError::NoRuntime)?;
        Ok(Self::Enabled(service))
    }

    /// The running `WebPush` sender, whose VAPID public key the relay
    /// publishes (ADR-004 **VAPID key publication**), or `None` when the role
    /// wakes no browser.
    #[must_use]
    #[cfg(any(test, feature = "webpush"))]
    pub fn webpush_sender(&self) -> Option<&super::push_webpush::WebPushSender> {
        match self {
            Self::Disabled => None,
            Self::Enabled(service) => match service.config().sender_for(PushPlatform::WebPush)? {
                PushSender::WebPush(sender) => Some(sender),
                _ => None,
            },
        }
    }
}

/// What [`gate_publish`] decided for one PUBLISH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushPublishGate {
    /// The PUBLISH is not addressed to the reserved push routing ID; the relay
    /// handles it as an ordinary blob.
    NotPush,
    /// The relay accepted the registration or deregistration. It answers `OK`
    /// with no `blob_id`, because it stored no blob (ADR-004).
    Accepted,
    /// The relay rejected the message with `code` and changed nothing.
    Rejected {
        /// The ADR-004 wire code.
        code: u16,
        /// A message for the client. It never carries a token.
        msg: String,
    },
}

impl PushPublishGate {
    fn rejected(code: u16, msg: impl Into<String>) -> Self {
        Self::Rejected {
            code,
            msg: msg.into(),
        }
    }

    /// The relay's answer to the PUBLISH, or `None` for
    /// [`PushPublishGate::NotPush`], which the caller handles as an ordinary
    /// blob. An accepted message gets `OK` with no `blob_id`, because the relay
    /// stored no blob (ADR-004).
    #[must_use]
    pub fn reply(self, ref_id: Option<&str>) -> Option<RelayMessage> {
        let ref_id = ref_id.map(str::to_owned);
        match self {
            Self::NotPush => None,
            Self::Accepted => Some(RelayMessage::Ok {
                ref_id,
                blob_id: None,
            }),
            Self::Rejected { code, msg } => Some(RelayMessage::Err { ref_id, code, msg }),
        }
    }
}

/// The most previous reserved push routing IDs a [`LiveRelayUrl`] remembers.
///
/// A relay whose reserved URLs change keeps refusing a PUBLISH to the routing
/// ID of each of its last 64 released URLs. A routing ID older than that is
/// forgotten, and a PUBLISH to it is stored as an ordinary blob. The bound
/// keeps an unbounded run of URL changes from growing the list.
pub const MAX_RETIRED_PUSH_ROUTING_IDS: usize = 64;

#[derive(Debug)]
struct UrlState {
    current: PushReservations,
    /// Released entries, oldest first, never a current one.
    retired: VecDeque<PushReservation>,
    /// Each target a bridge registry holding this handle holds a
    /// `BRIDGE_REGISTER` registration for, with the number of registries
    /// that hold it.
    held: HashMap<[u8; 32], usize>,
    /// The tier 3 push routing ID of each held target behind each own URL,
    /// mapped to that target (§10.7.1 "Misdirected registrations").
    /// [`UrlState::brokered_ids`] derives it from `held` and the own URLs, and
    /// every change to either rebuilds or extends it in the same call.
    brokered: HashMap<[u8; 32], [u8; 32]>,
}

impl UrlState {
    /// The node's own URLs: each current or retired entry with no
    /// `bridgeTarget`, the set whose `"scp-push-registration"` routing ID the
    /// gate reserves for the node itself.
    fn own_urls(&self) -> Vec<PushRelay> {
        self.current
            .as_slice()
            .iter()
            .chain(self.retired.iter())
            .filter(|entry| entry.bridge_target().is_none())
            .map(|entry| entry.push_relay().clone())
            .collect()
    }

    /// The tier 3 push routing IDs of `target` behind each URL of `own`. A
    /// routing ID equal to the absent sentinel names no `bridgeTarget`, so it
    /// has no tier 3 ID (§9.18.2).
    fn brokered_ids(own: &[PushRelay], target: &[u8; 32]) -> Vec<[u8; 32]> {
        BridgeTarget::new(*target).map_or_else(
            |_| Vec::new(),
            |t| {
                own.iter()
                    .map(|url| url.brokered_push_routing_id(t))
                    .collect()
            },
        )
    }

    /// Derives `brokered` again from `held` and the current own URLs.
    fn rebuild_brokered(&mut self) {
        let own = self.own_urls();
        self.brokered = self
            .held
            .keys()
            .flat_map(|target| {
                Self::brokered_ids(&own, target)
                    .into_iter()
                    .map(move |id| (id, *target))
            })
            .collect();
    }
}

/// The relay's current reserved entries, shared by every transport listener
/// and updated in place when they change (§10.7.1 step 2, "Tier 3 relays").
///
/// The handle holds a [`PushReservations`]: one [`PushReservation`] for a relay
/// reached at its own URL, and one per tier 3 entry for a node that publishes
/// several. Every listener of one relay (WebSocket, QUIC, UDP/DTLS,
/// WebTransport) holds a clone of the same handle and reads it on each
/// PUBLISH, so a [`set`](Self::set) moves every listener's reserved push
/// routing IDs, and the entry each rebuilds the signature preimage with
/// (§10.7.1 step 3), at once. The handle is built from a [`PushReservation`], so a
/// relay always reserves at least one URL and no listener runs push
/// interception without one.
///
/// **A PUBLISH during a switch.** The gate reads the set once per PUBLISH, so
/// one PUBLISH sees either the old set or the new one, never a mix. After a
/// switch, a PUBLISH to the routing ID of one of the last
/// [`MAX_RETIRED_PUSH_ROUTING_IDS`] released URLs is still intercepted and is
/// not stored as a blob: a relay without push answers `4063`, and a relay
/// with push answers `4060`, because the relay no longer holds the entry the
/// message was signed for, and the client re-registers against a current one.
/// Stored registrations are keyed by (identity, platform, token) and list
/// context routing IDs, so a URL change leaves every one in place.
#[derive(Debug, Clone)]
pub struct LiveRelayUrl(Arc<watch::Sender<UrlState>>);

/// A watcher of one [`LiveRelayUrl`]'s current set, from
/// [`LiveRelayUrl::subscribe`].
pub(crate) struct RelayUrlChanges(watch::Receiver<UrlState>);

impl RelayUrlChanges {
    /// The current set, which [`changed`](Self::changed) then counts as seen.
    pub(crate) fn current(&mut self) -> PushReservations {
        self.0.borrow_and_update().current.clone()
    }

    /// Completes when the current set changes after the last
    /// [`current`](Self::current) read, with `true`, or with `false` once
    /// every [`LiveRelayUrl`] clone is gone.
    pub(crate) async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }

    /// Runs `install` only while the set read by the last
    /// [`current`](Self::current) is still current, and holds the set
    /// unchanged until `install` returns, so a [`LiveRelayUrl::set`] waits
    /// for it. `None`, without running `install`, once the set changed or
    /// every [`LiveRelayUrl`] clone is gone.
    pub(crate) fn while_current<R>(&self, install: impl FnOnce() -> R) -> Option<R> {
        let _held = self.0.borrow();
        matches!(self.0.has_changed(), Ok(false)).then(install)
    }
}

/// Where a PUBLISH routing ID falls against the relay's URL history.
enum Reservation {
    /// The reserved routing ID of a current entry with no `bridgeTarget`,
    /// with that entry's URL, from which the relay rebuilds the message's
    /// preimage (§10.7.1 step 3). Only this variant reaches [`handle`].
    #[cfg(feature = "push-store")]
    Direct(PushReservation),
    /// The tier 3 push routing ID of a current entry that carries a
    /// `bridgeTarget`. §10.7.1 "Tier 3 relays" has the relay open the
    /// PUBLISH payload as a Tier 3 envelope before any other rule, so this
    /// variant carries no URL to verify an unopened message with.
    #[cfg(feature = "push-store")]
    Tier3,
    /// A current entry's reserved routing ID. A build without push rebuilds
    /// no preimage, so it carries no URL.
    #[cfg(not(feature = "push-store"))]
    Current,
    /// A released URL's reserved routing ID.
    Retired,
    /// The tier 3 push routing ID of a target a bridge registry holding the
    /// handle holds, behind one of the node's own URLs (§10.7.1 "Misdirected
    /// registrations"). It wins over every other variant.
    Brokered,
    /// Any other routing ID.
    Other,
}

impl LiveRelayUrl {
    /// A handle whose current set holds `url` alone, with no released URLs.
    #[must_use]
    pub fn new(url: PushReservation) -> Self {
        Self(Arc::new(watch::Sender::new(UrlState {
            current: PushReservations::from(url),
            retired: VecDeque::new(),
            held: HashMap::new(),
            brokered: HashMap::new(),
        })))
    }

    /// The current reserved URLs.
    #[must_use]
    pub fn current(&self) -> PushReservations {
        self.0.borrow().current.clone()
    }

    /// A watcher that sees each later [`set`](Self::set) that changed the
    /// current set. It does not keep the handle's set alive: once every
    /// handle clone is gone, [`RelayUrlChanges::changed`] returns `false`.
    pub(crate) fn subscribe(&self) -> RelayUrlChanges {
        RelayUrlChanges(self.0.subscribe())
    }

    /// Whether `routing_id` is the push routing ID of a current entry or of
    /// one of the last [`MAX_RETIRED_PUSH_ROUTING_IDS`] released entries.
    ///
    /// §10.7.1 "No blob storage": the relay never delivers a message published
    /// to its reserved push routing ID to a subscriber or in a QUERY response,
    /// so every QUERY and SUBSCRIBE backfill reads this before storage. A
    /// blob stored at an ID before the relay reserved it, such as at an ID that
    /// left the retired list and later became current again, stays unread.
    #[must_use]
    pub fn reserves(&self, routing_id: &[u8; 32]) -> bool {
        let state = self.0.borrow();
        state.current.contains(routing_id)
            || state
                .retired
                .iter()
                .any(|entry| entry.push_routing_id == *routing_id)
    }

    /// Whether a QUERY or a SUBSCRIBE backfill at `routing_id` returns no
    /// blob: the ID is one the handle [`reserves`](Self::reserves)
    /// (§10.7.1 "No blob storage"), or the tier 3 push routing ID of a target
    /// a bridge registry holding this handle holds behind one of the node's
    /// own URLs (§10.7.1 "Misdirected registrations"). Every transport's read
    /// path calls it through `public_records::query_blobs`.
    #[must_use]
    pub(crate) fn withholds(&self, routing_id: &[u8; 32]) -> bool {
        self.reserves(routing_id) || self.0.borrow().brokered.contains_key(routing_id)
    }

    /// Records that a bridge registry holds a registration for `target`, so
    /// every listener refuses a PUBLISH at, and returns no blob from, the
    /// target's tier 3 push routing ID behind each own URL. The current set
    /// does not change, so no [`RelayUrlChanges`] watcher wakes.
    pub(crate) fn hold_target(&self, target: [u8; 32]) {
        self.0.send_if_modified(|state| {
            let count = state.held.entry(target).or_insert(0);
            *count += 1;
            if *count == 1 {
                let own = state.own_urls();
                for id in UrlState::brokered_ids(&own, &target) {
                    state.brokered.insert(id, target);
                }
            }
            false
        });
    }

    /// Undoes one [`hold_target`](Self::hold_target) of `target`. Once no
    /// registry holds the target, its tier 3 push routing IDs are ordinary
    /// routing IDs again.
    pub(crate) fn release_target(&self, target: &[u8; 32]) {
        self.0.send_if_modified(|state| {
            let Some(count) = state.held.get_mut(target) else {
                return false;
            };
            *count -= 1;
            if *count == 0 {
                state.held.remove(target);
                state.brokered.retain(|_, held| held != target);
            }
            false
        });
    }

    /// Makes `urls` the current reserved set of every listener holding this
    /// handle.
    ///
    /// The routing ID of each current URL absent from `urls` joins the retired
    /// list, and each routing ID in `urls` leaves it, so a URL that comes back
    /// is current again. Setting the current set changes nothing.
    pub fn set(&self, urls: impl Into<PushReservations>) {
        let urls = urls.into();
        self.0.send_if_modified(|state| {
            if state.current == urls {
                return false;
            }
            let old = std::mem::replace(&mut state.current, urls);
            let current = &state.current;
            state
                .retired
                .retain(|entry| !current.contains(&entry.push_routing_id));
            for released in old.as_slice() {
                if !current.contains(&released.push_routing_id) {
                    state.retired.push_back(released.clone());
                }
            }
            while state.retired.len() > MAX_RETIRED_PUSH_ROUTING_IDS {
                state.retired.pop_front();
            }
            state.rebuild_brokered();
            true
        });
    }

    fn reservation(&self, routing_id: &[u8; 32]) -> Reservation {
        let state = self.0.borrow();
        if state.brokered.contains_key(routing_id) {
            return Reservation::Brokered;
        }
        // The entry whose ID matched, never the first entry: the gate rebuilds
        // the preimage with that entry's URL (§10.7.1 step 3). A tier 3 entry
        // classifies as `Tier3`, which carries no URL, so no path verifies an
        // unopened message at a tier 3 ID.
        #[cfg(feature = "push-store")]
        if let Some(entry) = state.current.get(routing_id) {
            return if entry.bridge_target().is_some() {
                Reservation::Tier3
            } else {
                Reservation::Direct(entry.clone())
            };
        }
        #[cfg(not(feature = "push-store"))]
        if state.current.contains(routing_id) {
            return Reservation::Current;
        }
        if state
            .retired
            .iter()
            .any(|entry| entry.push_routing_id == *routing_id)
        {
            Reservation::Retired
        } else {
            Reservation::Other
        }
    }
}

/// The answer of a bridge node, whatever its push role, to a PUBLISH a client
/// sent it directly at the tier 3 push routing ID of a target it holds a
/// `BRIDGE_REGISTER` registration for (§10.7.1 "Misdirected registrations").
/// The answer compares routing IDs and verifies nothing.
fn misdirected_registration() -> PushPublishGate {
    PushPublishGate::rejected(
        code::PUSH_REGISTRATION_REJECTED,
        "push message at the tier 3 push routing ID of a node this node brokers \
         must travel inside BRIDGE_DATA",
    )
}

/// The answer of a relay that offers no push service (§10.7.1, ADR-004).
fn not_supported() -> PushPublishGate {
    PushPublishGate::rejected(
        code::PUSH_NOT_SUPPORTED,
        "this relay offers no push service",
    )
}

/// The answer of a push-enabled relay to a routing ID it reserved before and
/// no longer reserves.
#[cfg(feature = "push-store")]
fn retired_url() -> PushPublishGate {
    PushPublishGate::rejected(
        code::PUSH_REGISTRATION_REJECTED,
        "push message is addressed to a push routing ID this relay no longer reserves",
    )
}

/// The answer of a push-enabled relay to a PUBLISH at a current tier 3 push
/// routing ID. §10.7.1 "Tier 3 relays" has the relay open the payload as a
/// Tier 3 envelope before any other rule, and this relay holds no envelope
/// opener, so it verifies nothing and stores nothing.
// Stub — see PUSH-033
#[cfg(feature = "push-store")]
fn tier3_envelope_unopened() -> PushPublishGate {
    PushPublishGate::rejected(
        code::PUSH_REGISTRATION_REJECTED,
        "push message at a tier 3 push routing ID must arrive in a Tier 3 envelope, \
         which this relay cannot open",
    )
}

/// Decides a PUBLISH of `blob` to `routing_id` (§10.7.1, ADR-004).
///
/// `relay_url` is the relay's live set of reserved entries, read once for this
/// PUBLISH. `now` is the relay's clock in Unix seconds. The tier 3 push
/// routing ID of a target the node brokers gets `4060` whatever the push
/// role (§10.7.1 "Misdirected registrations"). A routing ID the relay
/// reserved before and no longer reserves is refused as [`LiveRelayUrl`]
/// describes. A push-enabled relay answers `4060` to every PUBLISH at a
/// current tier 3 entry's ID, because it cannot open the Tier 3 envelope
/// §10.7.1 "Tier 3 relays" requires there; only a current entry with no
/// `bridgeTarget` reaches verification.
///
/// The caller runs it after the rate-limit, size and TTL checks and before any
/// blob store, and stores nothing and delivers nothing unless it returns
/// [`PushPublishGate::NotPush`].
#[cfg(feature = "push-store")]
pub async fn gate_publish(
    relay_url: &LiveRelayUrl,
    push: &PushRole,
    routing_id: &[u8; 32],
    blob: &[u8],
    now: u64,
) -> PushPublishGate {
    match (push, relay_url.reservation(routing_id)) {
        (_, Reservation::Brokered) => misdirected_registration(),
        (_, Reservation::Other) => PushPublishGate::NotPush,
        (PushRole::Disabled, _) => not_supported(),
        (PushRole::Enabled(_), Reservation::Retired) => retired_url(),
        (PushRole::Enabled(_), Reservation::Tier3) => tier3_envelope_unopened(),
        (PushRole::Enabled(service), Reservation::Direct(url)) => {
            match handle(service.config(), &url, blob, now).await {
                Ok(()) => PushPublishGate::Accepted,
                Err(rejection) => rejection,
            }
        }
    }
}

/// Decides a PUBLISH to `routing_id` (§10.7.1, ADR-004).
///
/// A build without the `push-store` feature offers no push service: its only
/// [`PushRole`] is `Disabled`, so the decision needs no I/O and the returned
/// future is already complete. Every routing ID the handle reserves now or
/// reserved before, tier 3 IDs among them, gets `4063`, and every other
/// routing ID is [`PushPublishGate::NotPush`]. The signature
/// matches the `push-store` build so every transport calls it the same way.
///
/// The caller runs it after the rate-limit, size and TTL checks and before any
/// blob store, and stores nothing and delivers nothing unless it returns
/// [`PushPublishGate::NotPush`].
#[cfg(not(feature = "push-store"))]
pub fn gate_publish(
    relay_url: &LiveRelayUrl,
    push: &PushRole,
    routing_id: &[u8; 32],
    _blob: &[u8],
    _now: u64,
) -> std::future::Ready<PushPublishGate> {
    std::future::ready(match (push, relay_url.reservation(routing_id)) {
        (_, Reservation::Brokered) => misdirected_registration(),
        (_, Reservation::Other) => PushPublishGate::NotPush,
        (PushRole::Disabled, Reservation::Current | Reservation::Retired) => not_supported(),
    })
}

/// A decoded push message, owned.
#[cfg(feature = "push-store")]
enum Decoded {
    Registration(PushRegistration),
    Deregistration(PushDeregistration),
}

#[cfg(feature = "push-store")]
impl Decoded {
    /// Decodes `blob` as a `PushRegistration`, or else as a
    /// `PushDeregistration` (§22.11.4).
    ///
    /// The two messages share every field but `routing_ids`, which only a
    /// registration carries, so a blob that decodes as a registration is one.
    /// A registration that decodes but breaks a field rule (an empty
    /// `routing_ids` list) is rejected, never re-read as a deregistration.
    fn from_msgpack(blob: &[u8]) -> Result<Self, PushMessageError> {
        match PushRegistration::from_msgpack(blob) {
            Ok(r) => Ok(Self::Registration(r)),
            Err(PushMessageError::Decode(_)) => {
                PushDeregistration::from_msgpack(blob).map(Self::Deregistration)
            }
            Err(e) => Err(e),
        }
    }

    const fn message(&self) -> PushMessage<'_> {
        match self {
            Self::Registration(m) => PushMessage::Registration(m),
            Self::Deregistration(m) => PushMessage::Deregistration(m),
        }
    }

    const fn platform(&self) -> PushPlatform {
        match self {
            Self::Registration(m) => m.platform,
            Self::Deregistration(m) => m.platform,
        }
    }

    const fn timestamp(&self) -> u64 {
        match self {
            Self::Registration(m) => m.timestamp,
            Self::Deregistration(m) => m.timestamp,
        }
    }

    fn token(&self) -> &[u8] {
        match self {
            Self::Registration(m) => &m.token,
            Self::Deregistration(m) => &m.token,
        }
    }

    fn key(&self) -> PushRegistrationKey {
        let (registrant, platform, token) = match self {
            Self::Registration(m) => (&m.registrant, m.platform, &m.token),
            Self::Deregistration(m) => (&m.registrant, m.platform, &m.token),
        };
        PushRegistrationKey {
            registrant: registrant.0.clone(),
            platform,
            token: token.clone(),
        }
    }
}

/// The enabled arm of [`gate_publish`]: decode, platform, freshness, verify,
/// then the one store write.
///
/// `relay_url` is the entry whose push routing ID the PUBLISH arrived at, and
/// the preimage is rebuilt with its URL and target (§10.7.1 step 3). The gate
/// passes only an entry with no `bridgeTarget`, because a message at a tier 3
/// ID arrives in a Tier 3 envelope it cannot yet open (PUSH-033).
#[cfg(feature = "push-store")]
async fn handle(
    service: &PushServiceConfig,
    relay_url: &PushReservation,
    blob: &[u8],
    now: u64,
) -> Result<(), PushPublishGate> {
    let decoded = Decoded::from_msgpack(blob).map_err(|_| {
        PushPublishGate::rejected(
            code::PUSH_REGISTRATION_REJECTED,
            "push message does not decode or breaks a field rule",
        )
    })?;

    let platform = decoded.platform();
    if service.sender_for(platform).is_none() {
        return Err(PushPublishGate::rejected(
            code::PUSH_PLATFORM_UNAVAILABLE,
            format!("this relay has no {platform} sender"),
        ));
    }

    // The WebPush byte and URL rules need no I/O, so they run first (PUSH-022).
    // A build without `webpush` holds no WebPush sender whose address check
    // would read the endpoint, so it only applies the rules.
    #[cfg(any(test, feature = "webpush"))]
    let webpush = if platform == PushPlatform::WebPush {
        Some(webpush_endpoint(decoded.token())?)
    } else {
        None
    };
    #[cfg(not(any(test, feature = "webpush")))]
    if platform == PushPlatform::WebPush {
        webpush_endpoint(decoded.token())?;
    }

    // Freshness runs before verification (§10.7.1 "Freshness").
    let timestamp = decoded.timestamp();
    if now.abs_diff(timestamp) > PUSH_TIMESTAMP_SKEW_SECS {
        return Err(PushPublishGate::rejected(
            code::PUSH_REGISTRATION_STALE,
            "push message timestamp is outside the skew window",
        ));
    }
    let key = decoded.key();
    let last_accepted = service
        .store
        .accepted_timestamp(&key)
        .await
        .map_err(|e| PushPublishGate::rejected(e.wire_code(), e.to_string()))?;
    if last_accepted.is_some_and(|last| timestamp <= last) {
        return Err(PushPublishGate::rejected(
            code::PUSH_REGISTRATION_STALE,
            "push message timestamp is not newer than the last accepted one",
        ));
    }

    // Verification with the relay's own canonical URL, the one its reserved
    // routing ID came from, never a client-supplied URL (§10.7.1 step 3).
    let verified = tokio::time::timeout(
        PUSH_VERIFY_TIMEOUT,
        service
            .verifier
            .verify(decoded.message(), relay_url.push_relay()),
    )
    .await
    .map_err(|_| {
        PushPublishGate::rejected(
            code::PUSH_KEY_STATE_UNAVAILABLE,
            "push signature verification timed out",
        )
    })?
    .map_err(|e| PushPublishGate::rejected(e.wire_code(), e.to_string()))?;
    if verified.0 != key.registrant {
        return Err(PushPublishGate::rejected(
            code::PUSH_REGISTRATION_REJECTED,
            "push verifier returned another identifier",
        ));
    }

    // The ADR-004 address check resolves the endpoint's host, so it runs only
    // for a verified registration; a deregistration only removes a token.
    #[cfg(any(test, feature = "webpush"))]
    if let (Some(endpoint), Decoded::Registration(_)) = (&webpush, &decoded) {
        check_webpush_addresses(service, endpoint).await?;
    }

    let written = match decoded {
        Decoded::Registration(m) => service
            .store
            .upsert(PushRegistrationRecord {
                registrant: key.registrant,
                platform: m.platform,
                token: m.token,
                routing_ids: m.routing_ids,
                timestamp: m.timestamp,
            })
            .await
            .map(|_| ()),
        Decoded::Deregistration(m) => service
            .store
            .deregister(&key, m.timestamp)
            .await
            .map(|_| ()),
    };
    written.map_err(|e| PushPublishGate::rejected(e.wire_code(), e.to_string()))
}

/// The endpoint of a `WebPush` token that decodes under §22.11.4 and whose
/// endpoint passes the ADR-004 URL rules, or `4060`.
#[cfg(feature = "push-store")]
fn webpush_endpoint(token: &[u8]) -> Result<String, PushPublishGate> {
    let subscription = WebPushSubscription::decode(token).map_err(|e| {
        PushPublishGate::rejected(
            code::PUSH_REGISTRATION_REJECTED,
            format!("WebPush token is malformed: {e}"),
        )
    })?;
    parse_endpoint(subscription.endpoint()).map_err(|e| {
        PushPublishGate::rejected(
            code::PUSH_REGISTRATION_REJECTED,
            format!("WebPush endpoint refused: {e}"),
        )
    })?;
    Ok(subscription.endpoint().to_owned())
}

/// The registration-time ADR-004 address check of `endpoint`, through the
/// configured `WebPush` sender's resolver: `4060` when an address is refused
/// or the lookup fails, and `5000` when the relay's own lookup pool is full
/// or its own addresses are unresolved, neither of which says anything about
/// the endpoint and both of which the registrant retries (ADR-004, every
/// `5xxx` code).
#[cfg(all(feature = "push-store", any(test, feature = "webpush")))]
async fn check_webpush_addresses(
    service: &PushServiceConfig,
    endpoint: &str,
) -> Result<(), PushPublishGate> {
    match service.sender_for(PushPlatform::WebPush) {
        Some(PushSender::WebPush(sender)) => sender
            .check_registration_endpoint(endpoint)
            .await
            .map_err(|e: EndpointError| {
                if e.says_nothing_about_endpoint().is_some() {
                    PushPublishGate::rejected(code::INTERNAL_ERROR, e.to_string())
                } else {
                    PushPublishGate::rejected(
                        code::PUSH_REGISTRATION_REJECTED,
                        format!("WebPush endpoint refused: {e}"),
                    )
                }
            }),
        // The recording sender sends nothing, so it reaches no address.
        #[cfg(feature = "testing")]
        Some(PushSender::Recording(_)) => Ok(()),
        // `handle` refused a platform with no sender before this point, and
        // `sender_for` matches by platform, so neither arm is reached; both
        // fail closed.
        Some(PushSender::Apns(_) | PushSender::Fcm(_)) | None => Err(PushPublishGate::rejected(
            code::PUSH_PLATFORM_UNAVAILABLE,
            "this relay has no WebPush sender",
        )),
    }
}

/// A running push service with a SQLite store under `dir`, the production
/// `KelPushVerifier`, and no senders, for transport tests that need a valid
/// `PushRole::Enabled`. Call it inside a tokio runtime.
#[cfg(all(test, feature = "push-store"))]
#[allow(clippy::unwrap_used)]
pub(crate) async fn kel_service_for_tests(dir: &std::path::Path) -> PushService {
    PushService::start(PushServiceConfig {
        store: PushRegistrationStore::open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new().unwrap(),
            &dir.join("push.db"),
            scp_sqlite_pools::AtRest::Unkeyed,
        )
        .await
        .unwrap(),
        verifier: Arc::new(scp_identity::push_verify::KelPushVerifier),
        senders: Arc::from(Vec::new()),
    })
    .unwrap()
}

/// A live handle on `ws://127.0.0.1:9000/scp/v1`, the URL of the default bind
/// address, for transport tests that do not exercise push.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn test_relay_url() -> LiveRelayUrl {
    LiveRelayUrl::new(PushReservation::new("ws://127.0.0.1:9000/scp/v1").unwrap())
}

/// Two tier 3 bridge entries a node relay reserves, for the listener tests of
/// §10.7.1 "Tier 3 relays".
#[cfg(test)]
pub(crate) struct Tier3Fixture {
    /// The handle, reserving `entry_a` and `entry_b` and nothing else.
    pub live: LiveRelayUrl,
    /// The `09-security-model.md` §9.18.2 test vector: bridge URL
    /// `wss://bridge.example.com/scp/v1`, target `f8affd47…a4eb`.
    pub entry_a: PushReservation,
    /// A second bridge relay's entry for the same target.
    pub entry_b: PushReservation,
    /// The bridge relay's own `"scp-push-registration"` ID, which belongs to
    /// the bridge relay; a node relay stores a PUBLISH there as a blob.
    pub bridge_own_id: [u8; 32],
}

/// Builds the [`Tier3Fixture`] and checks it against the §9.18.2 values that
/// `25-test-vectors.md` §25.28 Vector 70 prints.
///
/// # Errors
///
/// Any decode or construction error, or a vector mismatch.
#[cfg(test)]
pub(crate) fn tier3_fixture() -> Result<Tier3Fixture, Box<dyn std::error::Error>> {
    const BRIDGE_URL: &str = "wss://bridge.example.com/scp/v1";
    let mut target = [0u8; 32];
    hex::decode_to_slice(
        "12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a",
        &mut target,
    )?;
    let target = scp_did::BridgeTarget::new(target)?;
    let entry = |url: &str| -> Result<PushReservation, Box<dyn std::error::Error>> {
        Ok(PushReservation::from(&scp_did::RelayService::bridge(
            scp_did::BridgeEndpoint::new(url)?,
            target,
        )))
    };
    let entry_a = entry(BRIDGE_URL)?;
    let entry_b = entry("wss://bridge-two.example.net/scp/v1")?;
    let bridge_own_id = PushReservation::new(BRIDGE_URL)?.push_routing_id();
    if hex::encode(entry_a.push_routing_id())
        != "fea8408fb738327d468c006f78bb6d181c2fb6bca05a4bc6acc8caf1ed295394"
        || hex::encode(bridge_own_id)
            != "e47cce36c946ac50a2ee3dbc40f0416d7012bf82344c8f24a756c0f62242eea1"
    {
        return Err("tier 3 fixture diverges from 25-test-vectors.md §25.28 Vector 70".into());
    }
    let live = LiveRelayUrl::new(PushReservation::new("ws://198.51.100.7:32891/scp/v1")?);
    live.set(PushReservations::new(entry_a.clone(), [entry_b.clone()]));
    Ok(Tier3Fixture {
        live,
        entry_a,
        entry_b,
        bridge_own_id,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use scp_protocol::discovery::push::push_registration_routing_id;

    use super::*;

    /// An APNs sender over a fresh P-256 key. Building it makes no request.
    #[cfg(feature = "push-store")]
    fn apns_sender() -> crate::relay::push::ApnsSender {
        use crate::relay::push::{ApnsConfig, ApnsEnvironment, ApnsSender};
        ApnsSender::new(ApnsConfig {
            signing_key: scp_crypto::p256::P256SecretKey::random(&mut rand::rngs::OsRng),
            key_id: "ABC123DEFG".to_owned(),
            team_id: "DEF123GHIJ".to_owned(),
            topic: "org.example.app".to_owned(),
            environment: ApnsEnvironment::Sandbox,
        })
        .unwrap()
    }

    /// PUSH-012: `PushRole::start` refuses providers with no sender, and
    /// otherwise starts an enabled role over the providers' store and senders
    /// with the shipped `KelPushVerifier`.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn push_role_start_needs_a_sender_and_wires_the_kel_verifier() {
        use crate::relay::push_store::PushRegistrationStore;

        let dir = tempfile::tempdir().unwrap();
        let store = PushRegistrationStore::open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir.path().join("push.sqlite"),
            scp_sqlite_pools::AtRest::Unkeyed,
        )
        .await
        .unwrap();
        let refused = PushRole::start(PushProviders {
            store: store.clone(),
            senders: PushSenders {
                apns: None,
                fcm: None,
            },
        });
        assert!(
            matches!(refused, Err(PushRoleError::NoSender)),
            "{refused:?}"
        );

        let role = PushRole::start(PushProviders {
            store,
            senders: PushSenders {
                apns: Some(apns_sender()),
                fcm: None,
            },
        })
        .unwrap();
        let PushRole::Enabled(service) = &role else {
            unreachable!("PushRole::start returned {role:?}");
        };
        let config = service.config();
        assert!(
            format!("{:?}", config.verifier).contains("KelPushVerifier"),
            "{:?}",
            config.verifier
        );
        let platforms: Vec<PushPlatform> =
            config.senders.iter().map(PushSender::platform).collect();
        assert_eq!(platforms, vec![PushPlatform::Apns]);
    }

    /// `PushRole::start_with_webpush` is the one route a `WebPush` sender
    /// takes into a role: with no other sender it starts, wires the KEL
    /// verifier, and its role names the sender whose key the node publishes.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn push_role_start_with_webpush_runs_the_sender() {
        use crate::relay::push_store::PushRegistrationStore;

        let dir = tempfile::tempdir().unwrap();
        let sender = super::super::push_webpush::WebPushSender::new(
            super::super::push_webpush::tests::config().unwrap(),
        )
        .unwrap();
        let k = sender.vapid_k().to_owned();
        let role = PushRole::start_with_webpush(
            PushProviders {
                store: PushRegistrationStore::open_sqlite(
                    &scp_sqlite_pools::ConnectionFence::new()
                        .expect("the connection fence should construct"),
                    &dir.path().join("push.sqlite"),
                    scp_sqlite_pools::AtRest::Unkeyed,
                )
                .await
                .unwrap(),
                senders: PushSenders {
                    apns: None,
                    fcm: None,
                },
            },
            sender,
        )
        .unwrap();
        assert_eq!(
            role.webpush_sender().map(|s| s.vapid_k().to_owned()),
            Some(k)
        );
        let PushRole::Enabled(service) = &role else {
            unreachable!("PushRole::start_with_webpush returned {role:?}");
        };
        assert!(format!("{:?}", service.config().verifier).contains("KelPushVerifier"));
    }

    /// Outside a tokio runtime `PushRole::start` returns `NoRuntime`.
    #[cfg(feature = "push-store")]
    #[test]
    fn push_role_start_outside_a_runtime_is_typed() {
        use crate::relay::push_store::PushRegistrationStore;

        let dir = tempfile::tempdir().unwrap();
        let store = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.sqlite"),
                scp_sqlite_pools::AtRest::Unkeyed,
            ))
            .unwrap();
        let result = PushRole::start(PushProviders {
            store,
            senders: PushSenders {
                apns: Some(apns_sender()),
                fcm: None,
            },
        });
        assert!(
            matches!(result, Err(PushRoleError::NoRuntime)),
            "{result:?}"
        );
    }

    #[test]
    fn relay_url_from_relay_service_matches_relay_url_new() {
        let service = scp_did::RelayService::direct(
            scp_did::NodeUrl::new("WSS://Relay.Example:443/scp/v1").unwrap(),
        );
        assert_eq!(
            PushReservation::from(&service),
            PushReservation::new("wss://relay.example/scp/v1").unwrap()
        );
    }

    const BRIDGE_URL: &str = "wss://bridge.example.com/scp/v1";

    fn bridge_entry(target: [u8; 32]) -> scp_did::RelayService {
        scp_did::RelayService::bridge(
            scp_did::BridgeEndpoint::new(BRIDGE_URL).unwrap(),
            BridgeTarget::new(target).unwrap(),
        )
    }

    /// A bridge entry keeps its canonical URL and its target, and reserves
    /// the tier 3 ID; a direct entry and `PushReservation::new` hold no target and
    /// reserve the `"scp-push-registration"` ID (§9.18.2).
    #[test]
    fn relay_url_from_a_bridge_entry_keeps_the_target_and_the_tier3_id() {
        let entry = bridge_entry([0xA1; 32]);
        let url = PushReservation::from(&entry);
        assert_eq!(url.canonical(), BRIDGE_URL);
        assert_eq!(
            url.bridge_target(),
            Some(BridgeTarget::new([0xA1; 32]).unwrap())
        );
        assert_eq!(
            url.push_routing_id(),
            scp_protocol::discovery::push::tier3_push_routing_id(
                entry.endpoint(),
                BridgeTarget::new([0xA1; 32]).unwrap()
            )
        );
        assert_ne!(
            url.push_routing_id(),
            push_registration_routing_id(BRIDGE_URL).unwrap()
        );

        let direct = PushReservation::from(&scp_did::RelayService::direct(
            scp_did::NodeUrl::new(BRIDGE_URL).unwrap(),
        ));
        assert_eq!(direct.bridge_target(), None);
        assert_eq!(direct, PushReservation::new(BRIDGE_URL).unwrap());
        assert_eq!(
            direct.push_routing_id(),
            push_registration_routing_id(BRIDGE_URL).unwrap()
        );
        assert_ne!(url, direct);

        // The handle yields the one `PushRelay` the ID was derived from.
        assert_eq!(url.push_relay(), &PushRelay::from(&entry));
        assert_eq!(url.push_relay().push_routing_id(), url.push_routing_id());
        assert_eq!(direct.push_relay().bridge_target(), None);
    }

    /// Two entries behind one bridge URL are different relay URLs: setting
    /// one after the other moves the reservation and retires the first ID.
    #[test]
    fn set_keeps_the_target_when_only_the_target_changes() {
        let a = PushReservation::from(&bridge_entry([0xA1; 32]));
        let b = PushReservation::from(&bridge_entry([0xB2; 32]));
        let live = LiveRelayUrl::new(a.clone());
        live.set(b.clone());
        assert_eq!(live.current(), PushReservations::from(b.clone()));
        assert_eq!(
            live.current().as_slice()[0].bridge_target(),
            b.bridge_target()
        );
        assert!(matches!(
            live.reservation(&a.push_routing_id()),
            Reservation::Retired
        ));
    }

    #[test]
    fn relay_url_canonicalizes_and_derives_the_reserved_routing_id() {
        let a = PushReservation::new("WSS://Relay.Example:443/").unwrap();
        let b = PushReservation::new("wss://relay.example").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.canonical(), "wss://relay.example");
        assert_eq!(
            a.push_routing_id(),
            push_registration_routing_id("wss://relay.example").unwrap()
        );
        assert!(matches!(
            PushReservation::new("https://relay.example"),
            Err(PushMessageError::InvalidNodeUrl(_))
        ));
    }

    #[tokio::test]
    async fn other_routing_ids_pass_through() {
        let url = LiveRelayUrl::new(PushReservation::new("wss://relay.example").unwrap());
        assert_eq!(
            gate_publish(&url, &PushRole::Disabled, &[0xAA; 32], b"x", 0).await,
            PushPublishGate::NotPush
        );
    }

    #[tokio::test]
    async fn disabled_rejects_the_reserved_routing_id_with_4063() {
        let url = PushReservation::new("wss://relay.example").unwrap();
        let live = LiveRelayUrl::new(url.clone());
        let gate = gate_publish(
            &live,
            &PushRole::Disabled,
            &url.push_routing_id(),
            b"anything",
            0,
        )
        .await;
        assert!(matches!(gate, PushPublishGate::Rejected { code: 4063, .. }));
        assert!(matches!(PushRole::default(), PushRole::Disabled));
    }

    #[tokio::test]
    async fn set_moves_the_reserved_routing_id_and_keeps_refusing_the_old_one() {
        let old = PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap();
        let new = PushReservation::new("ws://203.0.113.42:8443/scp/v1").unwrap();
        let live = LiveRelayUrl::new(old.clone());
        let reader = live.clone();
        live.set(new.clone());
        assert_eq!(reader.current(), PushReservations::from(new.clone()));
        for id in [new.push_routing_id(), old.push_routing_id()] {
            let gate = gate_publish(&reader, &PushRole::Disabled, &id, b"x", 0).await;
            assert!(matches!(gate, PushPublishGate::Rejected { code: 4063, .. }));
        }
        // The old URL coming back makes it current and retires the new one.
        live.set(old.clone());
        assert_eq!(reader.current(), PushReservations::from(old.clone()));
        assert!(!matches!(
            reader.reservation(&old.push_routing_id()),
            Reservation::Retired | Reservation::Other
        ));
        assert!(matches!(
            reader.reservation(&new.push_routing_id()),
            Reservation::Retired
        ));
    }

    #[test]
    fn retired_routing_ids_are_bounded() {
        let url = |n: usize| {
            PushReservation::new(&format!("ws://198.51.100.7:{}/scp/v1", 1000 + n)).unwrap()
        };
        let live = LiveRelayUrl::new(url(0));
        for n in 1..=MAX_RETIRED_PUSH_ROUTING_IDS + 1 {
            live.set(url(n));
        }
        assert_eq!(live.0.borrow().retired.len(), MAX_RETIRED_PUSH_ROUTING_IDS);
        assert!(matches!(
            live.reservation(&url(0).push_routing_id()),
            Reservation::Other
        ));
        assert!(matches!(
            live.reservation(&url(1).push_routing_id()),
            Reservation::Retired
        ));
    }

    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn enabled_rejects_a_retired_routing_id_with_4060() {
        let dir = tempfile::tempdir().unwrap();
        let service = kel_service_for_tests(dir.path()).await;
        let old = PushReservation::new("wss://old.relay.example").unwrap();
        let live = LiveRelayUrl::new(old.clone());
        live.set(PushReservation::new("wss://new.relay.example").unwrap());
        let gate = gate_publish(
            &live,
            &PushRole::Enabled(service),
            &old.push_routing_id(),
            b"anything",
            0,
        )
        .await;
        assert!(matches!(gate, PushPublishGate::Rejected { code: 4060, .. }));
    }

    /// A push-enabled service with an APNs sender, a SQLite store under
    /// `dir`, and a `TestPushVerifier` holding `key`'s public key for
    /// `registrant`.
    #[cfg(feature = "push-store")]
    async fn test_service(
        dir: &std::path::Path,
        registrant: &str,
        key: &scp_crypto::composite::CompositeSigningKey,
    ) -> PushServiceConfig {
        use crate::relay::push::{ApnsConfig, ApnsEnvironment, ApnsSender};
        let sender = ApnsSender::new(ApnsConfig {
            signing_key: scp_crypto::p256::P256SecretKey::from_scalar_bytes(&[3; 32]).unwrap(),
            key_id: "ABC123DEFG".to_owned(),
            team_id: "TEAM456XYZ".to_owned(),
            topic: "works.limn.app".to_owned(),
            environment: ApnsEnvironment::Sandbox,
        })
        .unwrap();
        PushServiceConfig {
            store: PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap(),
            verifier: Arc::new(scp_identity::push_verify::TestPushVerifier::new([(
                scp_did::DID::from(registrant),
                key.public_key(),
            )])),
            senders: Arc::from(vec![PushSender::Apns(sender)]),
        }
    }

    #[cfg(feature = "push-store")]
    const GATE_REGISTRANT: &str = "did:dht:push-registrant";
    #[cfg(feature = "push-store")]
    const GATE_NOW: u64 = 1_700_000_000;

    /// The composite `#active` key whose seed is `[seed; 32]`.
    #[cfg(feature = "push-store")]
    fn composite_key(seed: u8) -> scp_crypto::composite::CompositeSigningKey {
        scp_crypto::seed::CompositeSeed::from_bytes(&zeroize::Zeroizing::new([seed; 32]))
            .unwrap()
            .signing_key()
            .unwrap()
    }

    /// The registrant's composite `#active` key.
    #[cfg(feature = "push-store")]
    fn gate_key() -> scp_crypto::composite::CompositeSigningKey {
        composite_key(7)
    }

    /// An empty signature field, which a message holds until it is signed.
    #[cfg(feature = "push-store")]
    fn unsigned() -> scp_crypto::signature_field::ScpSignature {
        scp_crypto::signature_field::ScpSignature::decode(
            &[0; scp_crypto::signature_field::SCP_SIGNATURE_BYTES],
        )
        .unwrap()
    }

    /// `key`'s `#active` signature over the whole `preimage` (§9.5.2).
    #[cfg(feature = "push-store")]
    fn active_signature(
        key: &scp_crypto::composite::CompositeSigningKey,
        preimage: &[u8],
    ) -> Result<scp_crypto::signature_field::ScpSignature, Box<dyn std::error::Error>> {
        Ok(scp_crypto::signature_field::ScpSignature::from_composite(
            &key.sign(preimage, scp_crypto::SignatureContext::Active)?,
        )?)
    }

    /// A registration (`deregister` false) or deregistration for the APNs
    /// token `tok`, signed by `gate_key()` for `relay`, at `GATE_NOW`.
    #[cfg(feature = "push-store")]
    fn signed_for(deregister: bool, relay: &PushRelay) -> Vec<u8> {
        signed_at(deregister, relay, GATE_NOW)
    }

    /// As [`signed_for`], with the message timestamp `timestamp`.
    #[cfg(feature = "push-store")]
    fn signed_at(deregister: bool, relay: &PushRelay, timestamp: u64) -> Vec<u8> {
        use scp_protocol::discovery::push::{
            push_deregistration_signing_bytes, push_registration_signing_bytes,
        };
        let sign = |preimage: Vec<u8>| active_signature(&gate_key(), &preimage).unwrap();
        if deregister {
            let mut msg = PushDeregistration {
                registrant: scp_did::DID::from(GATE_REGISTRANT),
                platform: PushPlatform::Apns,
                token: b"tok".to_vec(),
                timestamp,
                signature: unsigned(),
            };
            msg.signature = sign(push_deregistration_signing_bytes(&msg, relay).unwrap());
            rmp_serde::to_vec_named(&msg).unwrap()
        } else {
            let mut msg = PushRegistration {
                registrant: scp_did::DID::from(GATE_REGISTRANT),
                platform: PushPlatform::Apns,
                token: b"tok".to_vec(),
                routing_ids: vec![[0x11; 32]],
                timestamp,
                signature: unsigned(),
            };
            msg.signature = sign(push_registration_signing_bytes(&msg, relay).unwrap());
            rmp_serde::to_vec_named(&msg).unwrap()
        }
    }

    /// Runs the push handler of a fresh push-enabled relay whose handle holds
    /// `held` on `blob`, with the entry the handle holds for `held`'s routing
    /// ID, and returns its answer and the timestamp the store then holds for
    /// the token (`None` when the store is unchanged). It calls the handler,
    /// not [`gate_publish`], because the gate rejects every message at a tier
    /// 3 ID until it can open the Tier 3 envelope (PUSH-033).
    #[cfg(feature = "push-store")]
    async fn present(held: &PushReservation, blob: &[u8]) -> (PushPublishGate, Option<u64>) {
        let dir = tempfile::tempdir().unwrap();
        let config = test_service(dir.path(), GATE_REGISTRANT, &gate_key()).await;
        let store = config.store.clone();
        let service = PushService::start(config).unwrap();
        let live = LiveRelayUrl::new(held.clone());
        let entry = live
            .current()
            .get(&held.push_routing_id())
            .cloned()
            .unwrap();
        let gate = match handle(service.config(), &entry, blob, GATE_NOW).await {
            Ok(()) => PushPublishGate::Accepted,
            Err(rejection) => rejection,
        };
        let key = PushRegistrationKey {
            registrant: GATE_REGISTRANT.to_owned(),
            platform: PushPlatform::Apns,
            token: b"tok".to_vec(),
        };
        (gate, store.accepted_timestamp(&key).await.unwrap())
    }

    /// §10.7.1 step 3: the push handler rebuilds the preimage with the target
    /// of the entry the handle holds, never one the client chose. A message
    /// signed for (bridge URL, target A) is accepted given that entry, and
    /// rejected with `4060`, storing nothing, given (bridge URL, target B) and
    /// given the bridge URL with no target. A message
    /// signed with the absent sentinel is rejected with `4060` at the relay
    /// holding (bridge URL, target A). Each holds for a registration and a
    /// deregistration.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn enabled_rejects_a_message_signed_for_another_bridge_target_with_4060() {
        let held_a = PushReservation::from(&bridge_entry([0xA1; 32]));
        let held_b = PushReservation::from(&bridge_entry([0xB2; 32]));
        let held_none = PushReservation::new(BRIDGE_URL).unwrap();
        for deregister in [false, true] {
            let for_a = signed_for(deregister, held_a.push_relay());
            let sentinel = signed_for(deregister, held_none.push_relay());

            let (gate, stored) = present(&held_a, &for_a).await;
            assert_eq!(gate, PushPublishGate::Accepted, "deregister {deregister}");
            assert_eq!(stored, Some(GATE_NOW), "deregister {deregister}");

            for (label, held, blob) in [
                ("A-signed at B", &held_b, &for_a),
                ("A-signed at no target", &held_none, &for_a),
                ("sentinel-signed at A", &held_a, &sentinel),
            ] {
                let (gate, stored) = present(held, blob).await;
                assert!(
                    matches!(gate, PushPublishGate::Rejected { code: 4060, .. }),
                    "{label}, deregister {deregister}: {gate:?}"
                );
                assert_eq!(stored, None, "{label}, deregister {deregister}");
            }
        }
    }

    /// Two bridge entries with different URLs and the same target, as a node
    /// publishing one tier 3 entry per bridge relay holds them (§10.7.1
    /// "Tier 3 relays").
    fn two_bridge_entries() -> (PushReservation, PushReservation) {
        let target = BridgeTarget::new([0xA1; 32]).unwrap();
        let entry = |url: &str| {
            PushReservation::from(&scp_did::RelayService::bridge(
                scp_did::BridgeEndpoint::new(url).unwrap(),
                target,
            ))
        };
        (
            entry(BRIDGE_URL),
            entry("wss://bridge-two.example.net/scp/v1"),
        )
    }

    /// The set holds each routing ID once, keeps the first URL first, and
    /// compares as a set. It has no empty value, because `new` takes a first
    /// URL.
    #[test]
    fn push_reservations_drop_duplicate_ids() {
        let (a, b) = two_bridge_entries();
        let set = PushReservations::new(a.clone(), [b.clone(), a.clone(), b.clone()]);
        assert_eq!(set.as_slice(), &[a.clone(), b.clone()]);
        assert_eq!(set, PushReservations::new(b.clone(), [a.clone()]));
        assert_ne!(set, PushReservations::from(a.clone()));
        assert_eq!(set.get(&b.push_routing_id()), Some(&b));
        assert_eq!(
            PushReservations::new(a.clone(), std::iter::empty()),
            PushReservations::from(a)
        );
    }

    /// A handle holding two entries reserves both IDs, each with its own
    /// entry; a later set of one entry alone releases the other entry's ID
    /// into the retired list, and setting both again makes it current.
    #[test]
    fn set_of_two_entries_reserves_both_and_a_single_entry_releases_the_other() {
        let old = PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap();
        let (a, b) = two_bridge_entries();
        let live = LiveRelayUrl::new(old.clone());
        live.set(PushReservations::new(a.clone(), [b.clone()]));
        for entry in [&a, &b] {
            assert!(
                !matches!(
                    live.reservation(&entry.push_routing_id()),
                    Reservation::Retired | Reservation::Other
                ),
                "{} is reserved",
                entry.canonical()
            );
        }
        assert!(matches!(
            live.reservation(&old.push_routing_id()),
            Reservation::Retired
        ));

        live.set(a.clone());
        assert_eq!(live.current(), PushReservations::from(a.clone()));
        assert!(matches!(
            live.reservation(&b.push_routing_id()),
            Reservation::Retired
        ));
        assert_eq!(
            live.0.borrow().retired,
            VecDeque::from([old.clone(), b.clone()])
        );

        live.set(PushReservations::new(a, [b]));
        assert_eq!(
            live.0.borrow().retired,
            VecDeque::from([old]),
            "an entry that comes back leaves the retired list"
        );
    }

    /// The retired list keeps its bound when each set releases several IDs.
    #[test]
    fn retired_routing_ids_stay_bounded_when_sets_release_several_ids() {
        let url = |n: usize| {
            PushReservation::new(&format!("ws://198.51.100.7:{}/scp/v1", 1000 + n)).unwrap()
        };
        let live = LiveRelayUrl::new(url(0));
        for n in 1..=MAX_RETIRED_PUSH_ROUTING_IDS {
            live.set(PushReservations::new(url(2 * n), [url(2 * n + 1)]));
        }
        assert_eq!(live.0.borrow().retired.len(), MAX_RETIRED_PUSH_ROUTING_IDS);
    }

    /// §10.7.1 "Tier 3 relays": the relay opens a PUBLISH at a reserved tier
    /// 3 ID as a Tier 3 envelope before any other rule, and it has no opener
    /// yet (PUSH-033), so a push-enabled relay answers `4060` to a correctly
    /// signed but unsealed registration or deregistration at either entry's
    /// ID and stores nothing. The same holds for a handle that held a direct
    /// entry when the relay started and gains the tier 3 entries at runtime,
    /// the path a node's tier change takes, and for an entry's ID after the
    /// handle releases it.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn enabled_rejects_an_unsealed_message_at_each_reserved_tier3_id_with_4060() {
        let (a, b) = two_bridge_entries();
        let direct = PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap();
        let key = PushRegistrationKey {
            registrant: GATE_REGISTRANT.to_owned(),
            platform: PushPlatform::Apns,
            token: b"tok".to_vec(),
        };
        for deregister in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = test_service(dir.path(), GATE_REGISTRANT, &gate_key()).await;
            let store = config.store.clone();
            let push = PushRole::Enabled(PushService::start(config).unwrap());
            let live = LiveRelayUrl::new(direct.clone());

            // Positive control: the direct entry the relay started with
            // reaches verification and stores the registration.
            let blob = signed_at(deregister, direct.push_relay(), GATE_NOW);
            let gate = gate_publish(&live, &push, &direct.push_routing_id(), &blob, GATE_NOW).await;
            assert_eq!(
                gate,
                PushPublishGate::Accepted,
                "direct, deregister {deregister}"
            );
            let stored = store.accepted_timestamp(&key).await.unwrap();
            assert_eq!(stored, Some(GATE_NOW));

            // The runtime change a tier change makes.
            live.set(PushReservations::new(a.clone(), [b.clone()]));
            for (label, signed, at, timestamp) in [
                ("A-signed at A", &a, &a, GATE_NOW + 1),
                ("B-signed at B", &b, &b, GATE_NOW + 2),
                ("A-signed at B", &a, &b, GATE_NOW + 3),
            ] {
                let blob = signed_at(deregister, signed.push_relay(), timestamp);
                let gate = gate_publish(&live, &push, &at.push_routing_id(), &blob, GATE_NOW).await;
                assert!(
                    matches!(
                        &gate,
                        PushPublishGate::Rejected { code: 4060, msg } if msg.contains("Tier 3 envelope")
                    ),
                    "{label}, deregister {deregister}: {gate:?}"
                );
                assert_eq!(
                    store.accepted_timestamp(&key).await.unwrap(),
                    stored,
                    "{label}, deregister {deregister}"
                );
            }

            // A reservation of A alone releases B's ID, which the relay
            // refuses as a released ID.
            live.set(a.clone());
            let blob = signed_at(deregister, b.push_relay(), GATE_NOW + 4);
            let gate = gate_publish(&live, &push, &b.push_routing_id(), &blob, GATE_NOW).await;
            assert!(
                matches!(
                    &gate,
                    PushPublishGate::Rejected { code: 4060, msg } if msg.contains("no longer reserves")
                ),
                "B-signed at released B, deregister {deregister}: {gate:?}"
            );
            assert_eq!(store.accepted_timestamp(&key).await.unwrap(), stored);
        }
    }

    /// §10.7.1 step 3 per entry: given the entry a handle holding two bridge
    /// entries holds for an ID, the push handler verifies with that entry's
    /// URL and target. A message signed for A is accepted given A's entry and
    /// rejected with `4060` given B's; one signed for B is accepted given B's.
    /// Once the handle holds A alone it holds no entry for B's ID. Each holds
    /// for a registration and a deregistration, and every rejection leaves
    /// the store unchanged.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn handler_verifies_each_reserved_bridge_entry_with_its_own_url_and_target() {
        let (a, b) = two_bridge_entries();
        let key = PushRegistrationKey {
            registrant: GATE_REGISTRANT.to_owned(),
            platform: PushPlatform::Apns,
            token: b"tok".to_vec(),
        };
        for deregister in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = test_service(dir.path(), GATE_REGISTRANT, &gate_key()).await;
            let store = config.store.clone();
            let service = PushService::start(config).unwrap();
            let live =
                LiveRelayUrl::new(PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap());
            live.set(PushReservations::new(a.clone(), [b.clone()]));

            // Each step: (label, signed for, presented at, timestamp, accepted).
            let steps = [
                ("A-signed at A", &a, &a, GATE_NOW, true),
                ("A-signed at B", &a, &b, GATE_NOW + 1, false),
                ("B-signed at B", &b, &b, GATE_NOW + 2, true),
            ];
            let mut stored = None;
            for (label, signed, at, timestamp, accepted) in steps {
                let blob = signed_at(deregister, signed.push_relay(), timestamp);
                let entry = live.current().get(&at.push_routing_id()).cloned().unwrap();
                assert_eq!(&entry, at, "{label}: the matched entry, never the first");
                let answer = handle(service.config(), &entry, &blob, GATE_NOW).await;
                if accepted {
                    assert_eq!(answer, Ok(()), "{label}, deregister {deregister}");
                    stored = Some(timestamp);
                } else {
                    assert!(
                        matches!(answer, Err(PushPublishGate::Rejected { code: 4060, .. })),
                        "{label}, deregister {deregister}: {answer:?}"
                    );
                }
                assert_eq!(
                    store.accepted_timestamp(&key).await.unwrap(),
                    stored,
                    "{label}, deregister {deregister}"
                );
            }

            live.set(a.clone());
            assert_eq!(live.current().get(&b.push_routing_id()), None);
        }
    }

    #[test]
    fn reply_answers_every_push_decision_and_none_for_other_blobs() {
        assert_eq!(PushPublishGate::NotPush.reply(Some("r")), None);
        assert_eq!(
            PushPublishGate::Accepted.reply(Some("r")),
            Some(RelayMessage::Ok {
                ref_id: Some("r".to_owned()),
                blob_id: None,
            })
        );
        assert_eq!(
            PushPublishGate::rejected(4062, "stale").reply(None),
            Some(RelayMessage::Err {
                ref_id: None,
                code: 4062,
                msg: "stale".to_owned(),
            })
        );
    }

    /// The PUSH-022 `WebPush` registration checks in the push handler.
    #[cfg(feature = "push-store")]
    mod webpush {
        use std::sync::Arc;

        use super::super::super::push::PushSender;
        use super::super::super::push_dispatch::PushService;
        use super::super::super::push_store::{PushRegistrationKey, PushRegistrationStore};
        use super::super::super::push_test_server::TlsTestServer;
        use super::super::super::push_webpush::tests::{TestResult, sender_for, subscribe};
        use super::super::{
            LiveRelayUrl, PushPublishGate, PushReservation, PushServiceConfig, handle,
        };
        use super::{
            GATE_NOW, GATE_REGISTRANT, active_signature, composite_key, gate_key, unsigned,
        };
        use scp_protocol::discovery::push::{
            PushDeregistration, PushPlatform, PushRegistration, push_deregistration_signing_bytes,
            push_registration_signing_bytes,
        };

        const RELAY: &str = "wss://relay.example/scp/v1";

        /// A push-enabled relay whose only sender is a `WebPush` sender,
        /// resolving the test host names to loopback, which it lets through
        /// only when `allow_loopback`.
        async fn relay(
            dir: &std::path::Path,
            allow_loopback: bool,
        ) -> TestResult<(PushService, TlsTestServer)> {
            let server = TlsTestServer::start_routed(vec![]).await;
            let sender = sender_for(&server, allow_loopback, Arc::new(scp_clock::SystemClock))?;
            let config = PushServiceConfig {
                store: PushRegistrationStore::open_sqlite(
                    &scp_sqlite_pools::ConnectionFence::new()
                        .expect("the connection fence should construct"),
                    &dir.join("push.db"),
                    scp_sqlite_pools::AtRest::Unkeyed,
                )
                .await?,
                verifier: Arc::new(scp_identity::push_verify::TestPushVerifier::new([(
                    scp_did::DID::from(GATE_REGISTRANT),
                    gate_key().public_key(),
                )])),
                senders: Arc::from(vec![PushSender::WebPush(sender)]),
            };
            Ok((PushService::start(config)?, server))
        }

        /// A `WebPush` registration or deregistration of `token`, signed by
        /// `gate_key()` (or by another key when `forged`) at `timestamp`.
        fn signed(
            deregister: bool,
            token: &[u8],
            timestamp: u64,
            forged: bool,
        ) -> TestResult<Vec<u8>> {
            let relay = PushReservation::new(RELAY)?;
            let key = if forged { composite_key(9) } else { gate_key() };
            let sign = |preimage: Vec<u8>| active_signature(&key, &preimage);
            let registrant = scp_did::DID::from(GATE_REGISTRANT);
            Ok(if deregister {
                let mut msg = PushDeregistration {
                    registrant,
                    platform: PushPlatform::WebPush,
                    token: token.to_vec(),
                    timestamp,
                    signature: unsigned(),
                };
                msg.signature = sign(push_deregistration_signing_bytes(&msg, relay.push_relay())?)?;
                rmp_serde::to_vec_named(&msg)?
            } else {
                let mut msg = PushRegistration {
                    registrant,
                    platform: PushPlatform::WebPush,
                    token: token.to_vec(),
                    routing_ids: vec![[0x11; 32]],
                    timestamp,
                    signature: unsigned(),
                };
                msg.signature = sign(push_registration_signing_bytes(&msg, relay.push_relay())?)?;
                rmp_serde::to_vec_named(&msg)?
            })
        }

        /// Runs the push handler on `blob`; returns its answer and the
        /// timestamp the store then holds for `token`.
        async fn present(
            service: &PushService,
            blob: &[u8],
            token: &[u8],
        ) -> TestResult<(PushPublishGate, Option<u64>)> {
            let held = PushReservation::new(RELAY)?;
            let live = LiveRelayUrl::new(held.clone());
            let entry = live
                .current()
                .get(&held.push_routing_id())
                .cloned()
                .ok_or("no entry")?;
            let gate = match handle(service.config(), &entry, blob, GATE_NOW).await {
                Ok(()) => PushPublishGate::Accepted,
                Err(rejection) => rejection,
            };
            let key = PushRegistrationKey {
                registrant: GATE_REGISTRANT.to_owned(),
                platform: PushPlatform::WebPush,
                token: token.to_vec(),
            };
            Ok((gate, service.config().store.accepted_timestamp(&key).await?))
        }

        fn is_4060(gate: &PushPublishGate) -> bool {
            matches!(gate, PushPublishGate::Rejected { code: 4060, .. })
        }

        /// A token that does not decode, or whose endpoint breaks a URL
        /// rule, is `4060` before the freshness checks: a stale timestamp
        /// would otherwise answer `4062`.
        #[tokio::test]
        async fn malformed_token_is_4060_before_freshness() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (service, server) = relay(dir.path(), true).await?;
            let (_, good) = subscribe(server.endpoint("push.example.net", "/s/1"))?;
            let encoded = good.encode();
            let p256dh = good.p256dh().to_uncompressed();
            // A §22.11.4 token whose endpoint passes the byte rules but not
            // the WHATWG canonical form.
            let uncanonical = {
                let endpoint = b"https://PUSH.example.net/s/1";
                let len = u32::try_from(endpoint.len())?;
                [&len.to_be_bytes()[..], endpoint, &p256dh, &[7; 16]].concat()
            };
            for token in [
                vec![0],
                b"not a webpush token".to_vec(),
                encoded[..encoded.len() - 1].to_vec(),
                uncanonical,
            ] {
                for stale in [false, true] {
                    let timestamp = if stale { GATE_NOW - 3600 } else { GATE_NOW };
                    let blob = signed(false, &token, timestamp, false)?;
                    let (gate, stored) = present(&service, &blob, &token).await?;
                    assert!(is_4060(&gate), "{gate:?}");
                    assert_eq!(stored, None);
                }
            }
            Ok(())
        }

        /// A registration whose endpoint lookup finds the relay's own lookup
        /// pool full is `5000`, which the registrant retries, not the `4060`
        /// refusal of its endpoint, and nothing is stored; once a permit
        /// frees, the same registration is accepted.
        #[tokio::test]
        async fn a_full_lookup_pool_is_5000_not_a_refusal() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (service, server) = relay(dir.path(), true).await?;
            let (_, good) = subscribe(server.endpoint("push.example.net", "/s/1"))?;
            let token = good.encode();
            let blob = signed(false, &token, GATE_NOW, false)?;
            let Some(PushSender::WebPush(sender)) = service.config().senders.first() else {
                return Err("the service has no WebPush sender".into());
            };
            let held = sender.exhaust_lookup_permits()?;
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert!(
                matches!(gate, PushPublishGate::Rejected { code: 5000, .. }),
                "{gate:?}"
            );
            assert_eq!(stored, None);
            drop(held);
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert!(matches!(gate, PushPublishGate::Accepted), "{gate:?}");
            assert_eq!(stored, Some(GATE_NOW));
            Ok(())
        }

        /// PUSH-023 criterion 5: a relay started without `webpush`, here one
        /// whose only sender is APNs, answers a well-formed, correctly
        /// signed `WebPush` registration with `4061` and stores nothing, and
        /// its role names no `WebPush` sender whose key could be published.
        #[tokio::test]
        async fn relay_without_webpush_answers_4061() -> TestResult {
            use super::super::{PushProviders, PushRole, PushSenders};

            let dir = tempfile::tempdir()?;
            let role = PushRole::start(PushProviders {
                store: PushRegistrationStore::open_sqlite(
                    &scp_sqlite_pools::ConnectionFence::new()
                        .expect("the connection fence should construct"),
                    &dir.path().join("push.db"),
                    scp_sqlite_pools::AtRest::Unkeyed,
                )
                .await?,
                senders: PushSenders {
                    apns: Some(super::apns_sender()),
                    fcm: None,
                },
            })?;
            assert!(role.webpush_sender().is_none());
            let PushRole::Enabled(service) = &role else {
                return Err("the role is disabled".into());
            };
            let (_, subscription) = subscribe("https://push.example.net/s/1".to_owned())?;
            let token = subscription.encode();
            let blob = signed(false, &token, GATE_NOW, false)?;
            let (gate, stored) = present(service, &blob, &token).await?;
            assert!(
                matches!(gate, PushPublishGate::Rejected { code: 4061, .. }),
                "{gate:?}"
            );
            assert_eq!(stored, None);
            Ok(())
        }

        /// A registration that arrives while the relay's own addresses are
        /// unresolved is `5000`, not the `4060` refusal of its endpoint, and
        /// nothing is stored; once the set resolves, the same registration is
        /// accepted.
        #[tokio::test]
        async fn unresolved_own_addresses_are_5000_not_a_refusal() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (service, server) = relay(dir.path(), true).await?;
            let (_, good) = subscribe(server.endpoint("push.example.net", "/s/1"))?;
            let token = good.encode();
            let blob = signed(false, &token, GATE_NOW, false)?;
            let Some(PushSender::WebPush(sender)) = service.config().senders.first() else {
                return Err("the service has no WebPush sender".into());
            };
            let own = sender.own_addresses();
            own.replace(None);
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert!(
                matches!(gate, PushPublishGate::Rejected { code: 5000, .. }),
                "{gate:?}"
            );
            assert_eq!(stored, None);
            own.replace(Some(crate::relay::push_endpoint::OwnAddressSet::new([])));
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert!(matches!(gate, PushPublishGate::Accepted), "{gate:?}");
            assert_eq!(stored, Some(GATE_NOW));
            Ok(())
        }

        /// A verified registration whose endpoint address the ADR-004 rule
        /// refuses is `4060`, and nothing is stored; one whose address passes
        /// is accepted.
        #[tokio::test]
        async fn refused_endpoint_address_is_4060_and_stores_nothing() -> TestResult {
            let dir = tempfile::tempdir()?;
            // The production rule: the test host names resolve to loopback,
            // which it refuses.
            let (service, server) = relay(dir.path(), false).await?;
            for (i, endpoint) in [
                server.endpoint("push.example.net", "/s/1"),
                "https://10.0.0.1/s/1".to_owned(),
                "https://[fd00::1]/s/1".to_owned(),
                "https://unknown.example.net/s/1".to_owned(),
            ]
            .into_iter()
            .enumerate()
            {
                let (_, subscription) = subscribe(endpoint)?;
                let token = subscription.encode();
                let blob = signed(false, &token, GATE_NOW, false)?;
                let (gate, stored) = present(&service, &blob, &token).await?;
                assert!(is_4060(&gate), "endpoint #{i}: {gate:?}");
                assert_eq!(stored, None, "endpoint #{i}");
            }

            let dir = tempfile::tempdir()?;
            let (service, server) = relay(dir.path(), true).await?;
            let (_, subscription) = subscribe(server.endpoint("push.example.net", "/s/1"))?;
            let token = subscription.encode();
            let blob = signed(false, &token, GATE_NOW, false)?;
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert_eq!(gate, PushPublishGate::Accepted);
            assert_eq!(stored, Some(GATE_NOW));
            Ok(())
        }

        /// The address check runs only after the signature verifies: a
        /// forged registration for a name that does not resolve is refused
        /// by verification, so the lookup's `4060` never decides it.
        #[tokio::test]
        async fn unsigned_input_never_reaches_the_address_check() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (service, _server) = relay(dir.path(), true).await?;
            let (_, subscription) = subscribe("https://unknown.example.net/s/1".to_owned())?;
            let token = subscription.encode();
            let forged = signed(false, &token, GATE_NOW, true)?;
            let (gate, stored) = present(&service, &forged, &token).await?;
            let PushPublishGate::Rejected { msg, .. } = &gate else {
                return Err(format!("forged message answered {gate:?}").into());
            };
            assert!(
                !msg.contains("WebPush endpoint"),
                "the refusal names the endpoint check"
            );
            assert_eq!(stored, None);
            Ok(())
        }

        /// A deregistration only removes a token, so it skips the address
        /// check: a token whose endpoint the rule now refuses still
        /// deregisters.
        #[tokio::test]
        async fn deregistration_skips_the_address_check() -> TestResult {
            let dir = tempfile::tempdir()?;
            let (service, server) = relay(dir.path(), false).await?;
            let (_, subscription) = subscribe(server.endpoint("push.example.net", "/s/1"))?;
            let token = subscription.encode();
            let blob = signed(true, &token, GATE_NOW, false)?;
            let (gate, stored) = present(&service, &blob, &token).await?;
            assert_eq!(gate, PushPublishGate::Accepted);
            assert_eq!(stored, Some(GATE_NOW));
            Ok(())
        }
    }
}
