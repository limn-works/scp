//! Push notification registration types for SCP.
//!
//! `22-human-readable-addressing.md` §22.11.4 defines the `PushRegistration`
//! and `PushDeregistration` wire tables, and the two push tables of
//! `09-security-model.md` §9.5.2 define their signature preimages.
//! `10-infrastructure-and-self-hosting.md` §10.7.1 states how a relay verifies
//! and stores them.
//!
//! This module owns the only code that builds a push preimage:
//! [`push_registration_signing_bytes`] and
//! [`push_deregistration_signing_bytes`]. The signer and the relay's
//! verifier both call them with a [`PushRelay`], which holds the relay URL's
//! §9.18.2 canonical form and the tier 3 `bridge_target` that ends the
//! preimage as one value, so a signature binds to one relay entry and no
//! caller can pair a bridge URL with a missing target.
//!
//! It also owns the two push routing ID derivations of §9.18.2: the
//! `"scp-push-registration"` form of a relay URL
//! ([`push_registration_routing_id`]) and the `"scp-push-bridge:"` form of a
//! tier 3 relay entry ([`tier3_push_routing_id`]).
//! [`relay_service_push_routing_id`] picks the form an `SCPRelay` entry takes.
//!
//! Push payloads are fully opaque: the relay sends each platform the wake
//! signal that the wake-signal table of spec §10.7.1 step 5 gives, and no
//! context ID, sender, `registrant` (the identity that signed the
//! registration) or message preview. Apple/Google learn only that
//! the device received a notification at a specific time.

use std::str::FromStr;
use std::time::SystemTime;

use scp_crypto::signature_field::ScpSignature;
use scp_kel::ResolvedState;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use scp_did::{
    ABSENT_BRIDGE_TARGET, BridgeTarget, DID, Identifier, NodeUrl, NodeUrlError, RelayService,
    canonical_node_url,
};

use crate::crypto::canonical::{
    CanonicalError, CanonicalField, SignedPreimage, canonical_hash_bytes,
};
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};
use crate::serde_util::serde_bounded_bytes;

// ---------------------------------------------------------------------------
// Domain separators (§9.18.2)
// ---------------------------------------------------------------------------

/// Signature-preimage separator of `PushRegistration` (§9.5.2).
pub const PUSH_REGISTER_DOMAIN: &str = "SCP-PUSH-REGISTER-V1:";

/// Signature-preimage separator of `PushDeregistration` (§9.5.2).
pub const PUSH_DEREGISTER_DOMAIN: &str = "SCP-PUSH-DEREGISTER-V1:";

/// Routing-derivation prefix of a relay's reserved push routing ID (§9.18.2).
///
/// A routing-derivation prefix, not a §9.5.1 signature-preimage separator:
/// the derivation is `SHA-256(prefix || canonical relay_url)` with no length
/// prefix and no separator byte.
pub const PUSH_ROUTING_PREFIX: &str = "scp-push-registration";

/// Routing-derivation prefix of a tier 3 relay entry's push routing ID
/// (§9.18.2 **Tier 3 push routing ID**).
///
/// The derivation is `SHA-256(prefix || canonical bridge_url ||
/// bridge_target)`, with no length prefix on the URL. The prefix differs from
/// [`PUSH_ROUTING_PREFIX`] at its tenth byte (`b` against `r`), so no tier 3 ID
/// equals any `"scp-push-registration"` ID whatever URL and target follow.
pub const PUSH_BRIDGE_ROUTING_PREFIX: &str = "scp-push-bridge:";

/// The push timestamp skew window, in seconds (§9.18.13, §10.7.1
/// **Freshness**): a relay rejects a push message whose `timestamp` differs
/// from its clock by more than this.
pub const PUSH_TIMESTAMP_SKEW_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A push message that cannot be decoded, encoded, or signed.
///
/// A relay that offers push answers every variant that a received message
/// causes with `4060` `PUSH_REGISTRATION_REJECTED` (ADR-004: "the message does
/// not decode, or a registration's `routing_ids` list is empty").
/// [`PushMessageError::InvalidNodeUrl`] names a relay URL the caller
/// supplied, never a field of the message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushMessageError {
    /// The bytes are not a `MessagePack` encoding of the message.
    #[error("push message does not decode: {0}")]
    Decode(String),
    /// The message decoded but bytes followed it.
    #[error("push message is followed by {count} trailing bytes")]
    TrailingBytes {
        /// Number of bytes after the encoded message.
        count: usize,
    },
    /// The message could not be `MessagePack`-encoded.
    #[error("push message does not encode: {0}")]
    Encode(String),
    /// A `PushRegistration` lists no routing ID (§22.11.4: an empty list is
    /// invalid).
    #[error("push registration lists no routing ID")]
    EmptyRoutingIds,
    /// A `PushRegistration` lists more routing IDs than a 4-byte element count
    /// encodes.
    #[error("push registration lists {count} routing IDs, more than a BE32 count encodes")]
    TooManyRoutingIds {
        /// Number of routing IDs listed.
        count: usize,
    },
    /// The `registrant` field is empty.
    #[error("push message registrant is empty")]
    EmptyRegistrant,
    /// The `token` field is empty, so the message names no device.
    #[error("push message token is empty")]
    EmptyToken,
    /// The relay URL has no §9.18.2 canonical form.
    #[error("invalid node URL: {0}")]
    InvalidNodeUrl(#[from] NodeUrlError),
    /// A length-prefixed field exceeded the 4-byte length prefix (§9.5.1).
    #[error("push preimage field too large: {0}")]
    FieldTooLarge(#[from] CanonicalError),
}

// ---------------------------------------------------------------------------
// PushPlatform
// ---------------------------------------------------------------------------

/// Push notification service platform.
///
/// Maps to the `platform` field of both push messages (§22.11.4). The 1-byte
/// tag values are used in the §9.5.2 signature preimages:
/// `0x01` = APNS, `0x02` = FCM, `0x03` = `WebPush`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PushPlatform {
    /// Apple Push Notification service (iOS, macOS).
    Apns,
    /// Firebase Cloud Messaging (Android).
    Fcm,
    /// Web Push API (browsers).
    WebPush,
}

impl PushPlatform {
    /// Returns the 1-byte tag used in the canonical signed structure.
    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Apns => 0x01,
            Self::Fcm => 0x02,
            Self::WebPush => 0x03,
        }
    }
}

impl std::fmt::Display for PushPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Apns => write!(f, "APNS"),
            Self::Fcm => write!(f, "FCM"),
            Self::WebPush => write!(f, "WebPush"),
        }
    }
}

// ---------------------------------------------------------------------------
// PushRegistration (§22.11.4)
// ---------------------------------------------------------------------------

/// Push notification registration message (§22.11.4).
///
/// A client publishes it to a relay's reserved push routing ID
/// ([`push_registration_routing_id`]). The relay stores it under the
/// registration key (`registrant`, `platform`, `token`) and wakes `token`
/// when a blob arrives at any listed routing ID (§10.7.1).
///
/// The signature covers [`push_registration_signing_bytes`], which reads every
/// field except `signature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegistration {
    /// The registering identity's identifier, the only identity field.
    ///
    /// §22.11.4 types this field as the `Identifier` SCP-308 defines, and
    /// §9.5.2 encodes it as the 56-byte `scp:` text form. Until SCP-315, the
    /// slice S12 cut-over of every identity path to the key-event log,
    /// retypes it, the field holds today's `did:dht` string, so the code lags
    /// the spec here. The retype changes the bytes inside the field's 4-byte
    /// length prefix and leaves the `SCP-PUSH-REGISTER-V1:` separator unchanged.
    pub registrant: DID,
    /// Push service platform (APNS, FCM, or `WebPush`).
    pub platform: PushPlatform,
    /// Platform-specific device token.
    #[serde(with = "serde_bounded_bytes")]
    pub token: Vec<u8>,
    /// The relay routing IDs to wake this device for: each context's
    /// `context_routing_id` and the device's own `pseudonym_routing_id`
    /// (§9.10.4). Never empty.
    #[serde(with = "serde_routing_ids")]
    pub routing_ids: Vec<[u8; 32]>,
    /// Registration timestamp (Unix seconds).
    pub timestamp: u64,
    /// The registrant's `Current` `#active` key's composite signature over
    /// the whole [`push_registration_signing_bytes`], under
    /// `SCP-ACTIVE-SIGNATURE-V1`, in the 4,732-byte field (§9.5); on the
    /// wire its 6,310-character text form.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub signature: ScpSignature,
}

impl PushRegistration {
    /// Checks the §22.11.4 field rules a decoded or outgoing registration
    /// must meet. It does not check the signature.
    ///
    /// # Errors
    ///
    /// Returns [`PushMessageError::EmptyRegistrant`],
    /// [`PushMessageError::EmptyToken`], [`PushMessageError::EmptyRoutingIds`]
    /// or [`PushMessageError::TooManyRoutingIds`].
    pub fn validate(&self) -> Result<(), PushMessageError> {
        validate_common(&self.registrant, &self.token)?;
        routing_id_count(&self.routing_ids).map(|_| ())
    }

    /// Decodes a registration from its `MessagePack` wire bytes and validates it.
    ///
    /// # Errors
    ///
    /// Returns [`PushMessageError::Decode`] or
    /// [`PushMessageError::TrailingBytes`] for bytes that are not exactly one
    /// encoded registration, and any error of [`Self::validate`].
    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, PushMessageError> {
        let msg: Self = decode_exact(bytes)?;
        msg.validate()?;
        Ok(msg)
    }

    /// Validates the registration and encodes it as `MessagePack` with named
    /// fields.
    ///
    /// # Errors
    ///
    /// Returns any error of [`Self::validate`], or
    /// [`PushMessageError::Encode`].
    pub fn to_msgpack(&self) -> Result<Vec<u8>, PushMessageError> {
        self.validate()?;
        rmp_serde::to_vec_named(self).map_err(|e| PushMessageError::Encode(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// PushDeregistration (§22.11.4)
// ---------------------------------------------------------------------------

/// Push notification deregistration message (§22.11.4).
///
/// Removes the one registration whose key is (`registrant`, `platform`,
/// `token`), so deregistering one device leaves the identity's other devices
/// registered (§10.7.1).
///
/// The signature covers [`push_deregistration_signing_bytes`], which reads
/// every field except `signature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDeregistration {
    /// The deregistering identity's identifier, the only identity field.
    ///
    /// §22.11.4 types this field as the `Identifier` SCP-308 defines, and
    /// §9.5.2 encodes it as the 56-byte `scp:` text form. Until SCP-315, the
    /// slice S12 cut-over of every identity path to the key-event log,
    /// retypes it, the field holds today's `did:dht` string, so the code lags
    /// the spec here. The retype changes the bytes inside the field's 4-byte
    /// length prefix and leaves the `SCP-PUSH-DEREGISTER-V1:` separator unchanged.
    pub registrant: DID,
    /// Push service platform to deregister from.
    pub platform: PushPlatform,
    /// The device token whose registration is removed.
    #[serde(with = "serde_bounded_bytes")]
    pub token: Vec<u8>,
    /// Deregistration timestamp (Unix seconds).
    pub timestamp: u64,
    /// The registrant's `Current` `#active` key's composite signature over
    /// the whole [`push_deregistration_signing_bytes`], under
    /// `SCP-ACTIVE-SIGNATURE-V1`, in the 4,732-byte field (§9.5); on the
    /// wire its 6,310-character text form.
    #[serde(with = "crate::crypto::signature_serde::text")]
    pub signature: ScpSignature,
}

impl PushDeregistration {
    /// Checks the §22.11.4 field rules a decoded or outgoing deregistration
    /// must meet. It does not check the signature.
    ///
    /// # Errors
    ///
    /// Returns [`PushMessageError::EmptyRegistrant`] or
    /// [`PushMessageError::EmptyToken`].
    pub fn validate(&self) -> Result<(), PushMessageError> {
        validate_common(&self.registrant, &self.token)
    }

    /// Decodes a deregistration from its `MessagePack` wire bytes and validates
    /// it.
    ///
    /// # Errors
    ///
    /// Returns [`PushMessageError::Decode`] or
    /// [`PushMessageError::TrailingBytes`] for bytes that are not exactly one
    /// encoded deregistration, and any error of [`Self::validate`].
    pub fn from_msgpack(bytes: &[u8]) -> Result<Self, PushMessageError> {
        let msg: Self = decode_exact(bytes)?;
        msg.validate()?;
        Ok(msg)
    }

    /// Validates the deregistration and encodes it as `MessagePack` with named
    /// fields.
    ///
    /// # Errors
    ///
    /// Returns any error of [`Self::validate`], or
    /// [`PushMessageError::Encode`].
    pub fn to_msgpack(&self) -> Result<Vec<u8>, PushMessageError> {
        self.validate()?;
        rmp_serde::to_vec_named(self).map_err(|e| PushMessageError::Encode(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// PushRelay: the relay entry a push message is signed for
// ---------------------------------------------------------------------------

/// The relay entry a push message is signed for and verified at: the relay
/// URL in its §9.18.2 canonical form and the entry's tier 3 `bridgeTarget`,
/// held together (§9.5.2, §10.7.1 step 3).
///
/// A tier 3 entry's URL is the bridge relay's own URL, which every node
/// behind that bridge shares, so a preimage that carried the URL without the
/// target would verify at each of those nodes. The two constructors are the
/// only way to build the value: [`PushRelay::direct`] takes a URL and holds
/// no target, and the conversion from an `SCPRelay` entry
/// ([`RelayService`]) keeps the entry's target. No constructor takes a URL
/// and a target as separate arguments, so a bridge entry's URL never reaches
/// a preimage without its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRelay {
    canonical: String,
    bridge_target: Option<BridgeTarget>,
}

impl PushRelay {
    /// A relay reached at its `"scp-push-registration"` push routing ID,
    /// with no tier 3 target. `url` is canonicalized with
    /// [`canonical_node_url`], so every spelling of one relay URL yields one
    /// value.
    ///
    /// # Errors
    ///
    /// [`PushMessageError::InvalidNodeUrl`] when `url` has no §9.18.2
    /// canonical form.
    pub fn direct(url: &str) -> Result<Self, PushMessageError> {
        Ok(Self {
            canonical: canonical_node_url(url)?,
            bridge_target: None,
        })
    }

    /// The §9.18.2 canonical relay URL.
    #[must_use]
    pub fn canonical_url(&self) -> &str {
        &self.canonical
    }

    /// The tier 3 `bridgeTarget`, or `None` for a relay reached at its
    /// `"scp-push-registration"` ID.
    #[must_use]
    pub const fn bridge_target(&self) -> Option<BridgeTarget> {
        self.bridge_target
    }

    /// The push routing ID this relay entry reserves (§9.18.2): the tier 3
    /// form with a target, otherwise the `"scp-push-registration"` form.
    #[must_use]
    pub fn push_routing_id(&self) -> [u8; 32] {
        self.bridge_target.map_or_else(
            || routing_id_of_canonical(&self.canonical),
            |target| tier3_routing_id_of_canonical(&self.canonical, target),
        )
    }

    /// The tier 3 push routing ID of `target` behind this URL (§9.18.2
    /// **Tier 3 push routing ID**), `SHA-256("scp-push-bridge:" || canonical
    /// URL || target)`, whatever target this value itself holds.
    ///
    /// A bridge node calls it on each of its own URLs for each target it
    /// holds a `BRIDGE_REGISTER` registration for, so it can refuse a PUBLISH
    /// a client sent it directly at that ID (`10-infrastructure-and-self-hosting.md`
    /// §10.7.1 **Misdirected registrations**).
    #[must_use]
    pub fn brokered_push_routing_id(&self, target: BridgeTarget) -> [u8; 32] {
        tier3_routing_id_of_canonical(&self.canonical, target)
    }

    /// The 32 `bridge_target` bytes that end a push preimage: the target, or
    /// [`ABSENT_BRIDGE_TARGET`] when there is none (§9.5.2). A
    /// [`BridgeTarget`] never holds those bytes, so only a value with no
    /// target signs them.
    fn preimage_target(&self) -> [u8; 32] {
        self.bridge_target
            .map_or(ABSENT_BRIDGE_TARGET, BridgeTarget::to_bytes)
    }
}

impl From<&RelayService> for PushRelay {
    /// The relay entry an `SCPRelay` entry names, with its `bridgeTarget`.
    /// The entry holds its §9.18.2 canonical URL by construction, so the
    /// conversion cannot fail.
    fn from(relay: &RelayService) -> Self {
        Self {
            canonical: relay.url().to_owned(),
            bridge_target: relay.bridge_target(),
        }
    }
}

// ---------------------------------------------------------------------------
// Canonical signing bytes (§9.5.2)
// ---------------------------------------------------------------------------

/// Builds the §9.5.2 `PushRegistration` signature preimage for `relay`.
///
/// The bytes are `"SCP-PUSH-REGISTER-V1:" || BE32(len) || registrant ||
/// platform_tag || BE32(len) || token || BE32(count) || routing_ids ||
/// BE64(timestamp) || BE32(len) || canonical relay_url || bridge_target`.
/// `signature` is not read. The signer signs, and the verifier checks, these
/// bytes whole, with no SHA-256 step (§9.5). `relay` already holds the canonical URL, so every
/// spelling of one relay URL yields one preimage.
///
/// `bridge_target` is the target of the tier 3 entry whose push routing ID
/// the message is published to; a relay with no target writes the 32 bytes
/// [`ABSENT_BRIDGE_TARGET`] (§9.5.2 field 7).
///
/// This function and [`push_deregistration_signing_bytes`] are the only code
/// that builds a push preimage.
///
/// # Errors
///
/// Returns any error of [`PushRegistration::validate`], or
/// [`PushMessageError::FieldTooLarge`].
pub fn push_registration_signing_bytes(
    registration: &PushRegistration,
    relay: &PushRelay,
) -> Result<Vec<u8>, PushMessageError> {
    validate_common(&registration.registrant, &registration.token)?;
    let count = routing_id_count(&registration.routing_ids)?;
    let url = relay.canonical_url();
    let target = relay.preimage_target();

    let mut fields = Vec::with_capacity(7 + registration.routing_ids.len());
    fields.push(CanonicalField::VarBytes(registration.registrant.as_bytes()));
    fields.push(CanonicalField::U8(registration.platform.tag_byte()));
    fields.push(CanonicalField::VarBytes(&registration.token));
    fields.push(CanonicalField::U32(count));
    fields.extend(registration.routing_ids.iter().map(CanonicalField::Fixed32));
    fields.push(CanonicalField::U64(registration.timestamp));
    fields.push(CanonicalField::VarBytes(url.as_bytes()));
    fields.push(CanonicalField::Fixed32(&target));

    Ok(canonical_hash_bytes(
        PUSH_REGISTER_DOMAIN.as_bytes(),
        &fields,
    )?)
}

/// Builds the §9.5.2 `PushDeregistration` signature preimage for `relay`.
///
/// The bytes are `"SCP-PUSH-DEREGISTER-V1:" || BE32(len) || registrant ||
/// platform_tag || BE32(len) || token || BE64(timestamp) || BE32(len) ||
/// canonical relay_url || bridge_target`. `signature` is not read.
/// `bridge_target` takes the values [`push_registration_signing_bytes`]
/// states (§9.5.2 field 6).
///
/// # Errors
///
/// Returns any error of [`PushDeregistration::validate`], or
/// [`PushMessageError::FieldTooLarge`].
pub fn push_deregistration_signing_bytes(
    deregistration: &PushDeregistration,
    relay: &PushRelay,
) -> Result<Vec<u8>, PushMessageError> {
    deregistration.validate()?;
    let url = relay.canonical_url();
    let target = relay.preimage_target();

    Ok(canonical_hash_bytes(
        PUSH_DEREGISTER_DOMAIN.as_bytes(),
        &[
            CanonicalField::VarBytes(deregistration.registrant.as_bytes()),
            CanonicalField::U8(deregistration.platform.tag_byte()),
            CanonicalField::VarBytes(&deregistration.token),
            CanonicalField::U64(deregistration.timestamp),
            CanonicalField::VarBytes(url.as_bytes()),
            CanonicalField::Fixed32(&target),
        ],
    )?)
}

// ---------------------------------------------------------------------------
// Signature verification (§9.5.2, §9.7.1 attestation class)
// ---------------------------------------------------------------------------

/// Why a push message's signature does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushSignatureError {
    /// The message breaks a §22.11.4 field rule, so no preimage exists.
    #[error("push message is malformed: {0}")]
    Malformed(#[from] PushMessageError),
    /// `registrant` is not an identifier's `scp:` text form
    /// (`03-identity.md` §3.1), so no key state names its key.
    #[error("push registrant is not an identifier")]
    RegistrantNotIdentifier,
    /// The attestation arm refused: `state` is another identity's or not
    /// fresh, or the signature does not verify under the `Current` `#active`
    /// key.
    #[error("push message signature: {0}")]
    Signature(#[from] ClassArmError),
}

/// The registrant's identifier, read from its text form.
fn registrant_identifier(registrant: &DID) -> Result<Identifier, PushSignatureError> {
    Identifier::from_str(&registrant.0).map_err(|_| PushSignatureError::RegistrantNotIdentifier)
}

/// Verifies a registration's signature for `relay`, the relay entry whose
/// push routing ID the message arrived at.
///
/// It reads `state`, the registrant's resolved key state, fresh at `now`
/// (§9.5.2: "The registrant signs both preimages with the key its key state
/// lists `Current` in the `#active` role, under the attestation class of
/// §9.7.1").
///
/// # Errors
///
/// [`PushSignatureError`].
pub fn verify_push_registration(
    registration: &PushRegistration,
    relay: &PushRelay,
    state: &ResolvedState,
    now: SystemTime,
) -> Result<(), PushSignatureError> {
    let signer = registrant_identifier(&registration.registrant)?;
    let preimage =
        SignedPreimage::from_preimage_bytes(push_registration_signing_bytes(registration, relay)?);
    Ok(verify_attestation_arm(
        &signer,
        state,
        now,
        &preimage,
        &registration.signature,
    )?)
}

/// [`verify_push_registration`] for a deregistration.
///
/// # Errors
///
/// [`PushSignatureError`].
pub fn verify_push_deregistration(
    deregistration: &PushDeregistration,
    relay: &PushRelay,
    state: &ResolvedState,
    now: SystemTime,
) -> Result<(), PushSignatureError> {
    let signer = registrant_identifier(&deregistration.registrant)?;
    let preimage = SignedPreimage::from_preimage_bytes(push_deregistration_signing_bytes(
        deregistration,
        relay,
    )?);
    Ok(verify_attestation_arm(
        &signer,
        state,
        now,
        &preimage,
        &deregistration.signature,
    )?)
}

// ---------------------------------------------------------------------------
// Push routing IDs (§9.18.2)
// ---------------------------------------------------------------------------

/// Derives the relay's reserved push routing ID,
/// `SHA-256("scp-push-registration" || canonical relay_url)` (§9.18.2).
///
/// # Errors
///
/// Returns [`PushMessageError::InvalidNodeUrl`] when `relay_url` has no
/// canonical form.
pub fn push_registration_routing_id(relay_url: &str) -> Result<[u8; 32], PushMessageError> {
    Ok(routing_id_of_canonical(&canonical_node_url(relay_url)?))
}

/// [`push_registration_routing_id`] for a [`NodeUrl`], which already
/// holds the §9.18.2 canonical form, so the derivation cannot fail.
#[must_use]
pub fn node_url_push_routing_id(endpoint: &NodeUrl) -> [u8; 32] {
    routing_id_of_canonical(endpoint.as_str())
}

/// Derives the push routing ID of a tier 3 relay entry,
/// `SHA-256("scp-push-bridge:" || canonical bridge_url || bridge_target)`
/// (§9.18.2 **Tier 3 push routing ID**).
///
/// `endpoint` is the entry's URL, the bridge relay's own, which a
/// [`NodeUrl`] already holds in canonical form, and `target` is the
/// entry's `bridgeTarget`. The result never equals the bridge relay's own
/// `"scp-push-registration"` ID ([`node_url_push_routing_id`]).
#[must_use]
pub fn tier3_push_routing_id(endpoint: &NodeUrl, target: BridgeTarget) -> [u8; 32] {
    tier3_routing_id_of_canonical(endpoint.as_str(), target)
}

/// The push routing ID of an `SCPRelay` entry (§9.18.2).
///
/// An entry that carries a `bridgeTarget` takes the tier 3 form
/// ([`tier3_push_routing_id`]), and one that does not takes the
/// `"scp-push-registration"` form ([`node_url_push_routing_id`]).
#[must_use]
pub fn relay_service_push_routing_id(relay: &RelayService) -> [u8; 32] {
    relay.bridge_target().map_or_else(
        || node_url_push_routing_id(relay.endpoint()),
        |target| tier3_push_routing_id(relay.endpoint(), target),
    )
}

/// `SHA-256("scp-push-registration" || canonical)` over a URL already in its
/// §9.18.2 canonical form.
fn routing_id_of_canonical(canonical: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PUSH_ROUTING_PREFIX.as_bytes());
    hasher.update(canonical.as_bytes());
    hasher.finalize().into()
}

/// `SHA-256("scp-push-bridge:" || canonical || target)` over a bridge URL
/// already in its §9.18.2 canonical form.
fn tier3_routing_id_of_canonical(canonical: &str, target: BridgeTarget) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PUSH_BRIDGE_ROUTING_PREFIX.as_bytes());
    hasher.update(canonical.as_bytes());
    hasher.update(target.to_bytes());
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// WebPush token (§22.11.4 **WebPush token encoding**)
// ---------------------------------------------------------------------------

/// The longest endpoint a `WebPush` token carries, 2,048 bytes
/// (`09-security-model.md` §9.18.13).
pub const WEBPUSH_ENDPOINT_MAX_LEN: usize = 2048;

/// The length of a subscription's `auth` secret (RFC 8291 §3.2).
pub const WEBPUSH_AUTH_LEN: usize = 16;

/// The longest `WebPush` token: `4 + 2,048 + 65 + 16` = 2,133 bytes.
pub const WEBPUSH_TOKEN_MAX_LEN: usize =
    4 + WEBPUSH_ENDPOINT_MAX_LEN + scp_crypto::p256::UNCOMPRESSED_POINT_LEN + WEBPUSH_AUTH_LEN;

/// The scheme and authority separator every `WebPush` endpoint starts with.
const WEBPUSH_ENDPOINT_PREFIX: &str = "https://";

/// A `WebPush` token that breaks a §22.11.4 encoding rule. A relay answers every
/// variant with `4060` `PUSH_REGISTRATION_REJECTED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WebPushTokenError {
    /// The token ends before the field its length or encoding needs.
    #[error("WebPush token is shorter than its encoding")]
    Truncated,
    /// The endpoint is empty.
    #[error("WebPush endpoint is empty")]
    EmptyEndpoint,
    /// The length prefix exceeds 2,048 bytes.
    #[error("WebPush endpoint length {len} exceeds {WEBPUSH_ENDPOINT_MAX_LEN} bytes")]
    EndpointTooLong {
        /// The declared endpoint length.
        len: usize,
    },
    /// An endpoint byte lies outside printable ASCII `0x21`–`0x7E`.
    #[error("WebPush endpoint holds a byte outside 0x21-0x7E")]
    EndpointNotPrintableAscii,
    /// The endpoint does not start with `https://`.
    #[error("WebPush endpoint scheme is not https")]
    EndpointNotHttps,
    /// The endpoint's authority carries userinfo (`user@host`).
    #[error("WebPush endpoint carries userinfo")]
    EndpointHasUserinfo,
    /// The endpoint carries a fragment (`#…`).
    #[error("WebPush endpoint carries a fragment")]
    EndpointHasFragment,
    /// `p256dh` is not a 65-byte uncompressed point on P-256 (RFC 8291 §7).
    #[error("WebPush p256dh is not an uncompressed P-256 point: {0}")]
    InvalidP256dh(scp_crypto::p256::P256Error),
    /// Bytes follow `auth`.
    #[error("WebPush token is followed by {count} trailing bytes")]
    TrailingBytes {
        /// Number of bytes after `auth`.
        count: usize,
    },
}

/// A browser `PushSubscription` in the one canonical `WebPush` token encoding,
/// `BE32(len(endpoint)) || endpoint || p256dh || auth` (§22.11.4).
///
/// Only [`WebPushSubscription::decode`] and [`WebPushSubscription::new`] build
/// one, and both apply every encoding rule, so a value always encodes to a
/// token a relay accepts at the decode step. The relay's endpoint refusal rule
/// (ADR-004) and the WHATWG canonical-serialization rule need a URL parser and
/// the network, so the relay applies them after decoding.
///
/// `Debug` prints the endpoint's length only: the endpoint is a per-device
/// capability URL, and `auth` is a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WebPushSubscription {
    endpoint: String,
    p256dh: scp_crypto::p256::P256PublicKey,
    auth: zeroize::Zeroizing<[u8; WEBPUSH_AUTH_LEN]>,
}

impl std::fmt::Debug for WebPushSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebPushSubscription")
            .field("endpoint_len", &self.endpoint.len())
            .finish_non_exhaustive()
    }
}

impl WebPushSubscription {
    /// Builds a subscription from its three parts.
    ///
    /// # Errors
    ///
    /// The endpoint variants of [`WebPushTokenError`] for an endpoint that
    /// breaks a §22.11.4 rule.
    pub fn new(
        endpoint: String,
        p256dh: scp_crypto::p256::P256PublicKey,
        auth: [u8; WEBPUSH_AUTH_LEN],
    ) -> Result<Self, WebPushTokenError> {
        check_webpush_endpoint(endpoint.as_bytes())?;
        Ok(Self {
            endpoint,
            p256dh,
            auth: zeroize::Zeroizing::new(auth),
        })
    }

    /// Decodes a `WebPush` token, applying every §22.11.4 encoding rule.
    ///
    /// # Errors
    ///
    /// A [`WebPushTokenError`] naming the first rule the token breaks.
    pub fn decode(token: &[u8]) -> Result<Self, WebPushTokenError> {
        let (len, rest) = token
            .split_first_chunk::<4>()
            .ok_or(WebPushTokenError::Truncated)?;
        let len = usize::try_from(u32::from_be_bytes(*len))
            .map_err(|_| WebPushTokenError::EndpointTooLong { len: usize::MAX })?;
        if len > WEBPUSH_ENDPOINT_MAX_LEN {
            return Err(WebPushTokenError::EndpointTooLong { len });
        }
        if len > rest.len() {
            return Err(WebPushTokenError::Truncated);
        }
        let (endpoint, rest) = rest.split_at(len);
        check_webpush_endpoint(endpoint)?;
        let (p256dh, rest) = rest
            .split_first_chunk::<{ scp_crypto::p256::UNCOMPRESSED_POINT_LEN }>()
            .ok_or(WebPushTokenError::Truncated)?;
        let p256dh = scp_crypto::p256::P256PublicKey::from_uncompressed(p256dh)
            .map_err(WebPushTokenError::InvalidP256dh)?;
        let (auth, rest) = rest
            .split_first_chunk::<WEBPUSH_AUTH_LEN>()
            .ok_or(WebPushTokenError::Truncated)?;
        if !rest.is_empty() {
            return Err(WebPushTokenError::TrailingBytes { count: rest.len() });
        }
        // `check_webpush_endpoint` accepted only bytes 0x21-0x7E, which are
        // UTF-8.
        let endpoint = std::str::from_utf8(endpoint)
            .map_err(|_| WebPushTokenError::EndpointNotPrintableAscii)?
            .to_owned();
        Ok(Self {
            endpoint,
            p256dh,
            auth: zeroize::Zeroizing::new(*auth),
        })
    }

    /// The canonical token bytes, `BE32(len(endpoint)) || endpoint || p256dh
    /// || auth`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.endpoint.len() + 65 + WEBPUSH_AUTH_LEN);
        // `new` and `decode` admit at most 2,048 endpoint bytes, which a u32
        // holds; the fallback is never taken.
        let len = u32::try_from(self.endpoint.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(self.endpoint.as_bytes());
        out.extend_from_slice(&self.p256dh.to_uncompressed());
        out.extend_from_slice(self.auth.as_ref());
        out
    }

    /// The push resource URL, used byte for byte as the request target
    /// (§10.7.1 step 5).
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The subscription's P-256 ECDH public key.
    #[must_use]
    pub const fn p256dh(&self) -> &scp_crypto::p256::P256PublicKey {
        &self.p256dh
    }

    /// The subscription's 16-byte authentication secret.
    #[must_use]
    pub fn auth(&self) -> &[u8; WEBPUSH_AUTH_LEN] {
        &self.auth
    }
}

/// The §22.11.4 endpoint rules a byte check decides: 1 to 2,048 bytes of
/// printable ASCII, the `https://` prefix, no userinfo and no fragment.
fn check_webpush_endpoint(endpoint: &[u8]) -> Result<(), WebPushTokenError> {
    if endpoint.is_empty() {
        return Err(WebPushTokenError::EmptyEndpoint);
    }
    if endpoint.len() > WEBPUSH_ENDPOINT_MAX_LEN {
        return Err(WebPushTokenError::EndpointTooLong {
            len: endpoint.len(),
        });
    }
    if !endpoint.iter().all(|b| (0x21..=0x7E).contains(b)) {
        return Err(WebPushTokenError::EndpointNotPrintableAscii);
    }
    let Some(after_scheme) = endpoint.strip_prefix(WEBPUSH_ENDPOINT_PREFIX.as_bytes()) else {
        return Err(WebPushTokenError::EndpointNotHttps);
    };
    if endpoint.contains(&b'#') {
        return Err(WebPushTokenError::EndpointHasFragment);
    }
    // The authority ends at the first `/`, `?` or `#` (RFC 3986 §3.2), and a
    // `@` inside it separates userinfo from the host. A `\` ends it too under
    // the WHATWG parser for special schemes.
    let authority_end = after_scheme
        .iter()
        .position(|b| matches!(b, b'/' | b'?' | b'#' | b'\\'))
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_end].contains(&b'@') {
        return Err(WebPushTokenError::EndpointHasUserinfo);
    }
    Ok(())
}

#[cfg(test)]
mod webpush_token_tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// `25-test-vectors.md` §25.30 Vector 59.
    const VECTOR_59_ENDPOINT: &str = "https://push.example.net/p/LBhhw0OohO-Wl4Oi971UGsB7sdQGUibx";
    const VECTOR_59_P256DH: &str = "042571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a5333917\
         3168ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b0e";
    const VECTOR_59_AUTH: &str = "05305932a1c7eabe13b6cec9fda48882";
    const VECTOR_59_TOKEN: &str = "0000003b68747470733a2f2f707573682e6578616d706c652e6e65742f702f4c\
         42686877304f6f684f2d576c344f693937315547734237736451475569627804\
         2571b2becdfde360551aaf1ed0f4cd366c11cebe555f89bcb7b186a533391731\
         68ece2ebe018597bd30479b86e3c8f8eced577ca59187e9246990db682008b0e\
         05305932a1c7eabe13b6cec9fda48882";

    fn vector_59() -> Result<WebPushSubscription, Box<dyn std::error::Error>> {
        let p256dh =
            scp_crypto::p256::P256PublicKey::from_uncompressed(&hex::decode(VECTOR_59_P256DH)?)?;
        let auth = <[u8; 16]>::try_from(hex::decode(VECTOR_59_AUTH)?.as_slice())?;
        Ok(WebPushSubscription::new(
            VECTOR_59_ENDPOINT.to_owned(),
            p256dh,
            auth,
        )?)
    }

    fn token_with_endpoint(endpoint: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut token = u32::try_from(endpoint.len())?.to_be_bytes().to_vec();
        token.extend_from_slice(endpoint);
        token.extend_from_slice(&hex::decode(VECTOR_59_P256DH)?);
        token.extend_from_slice(&hex::decode(VECTOR_59_AUTH)?);
        Ok(token)
    }

    #[test]
    fn encode_reproduces_vector_59_and_decode_round_trips() -> TestResult {
        let sub = vector_59()?;
        let token = sub.encode();
        assert_eq!(hex::encode(&token), VECTOR_59_TOKEN);
        assert_eq!(token.len(), 144);
        let decoded = WebPushSubscription::decode(&token)?;
        assert_eq!(decoded, sub);
        assert_eq!(decoded.endpoint(), VECTOR_59_ENDPOINT);
        assert_eq!(hex::encode(decoded.auth()), VECTOR_59_AUTH);
        Ok(())
    }

    #[test]
    fn decode_accepts_the_longest_token_of_2133_bytes() -> TestResult {
        let mut endpoint = b"https://push.example.net/".to_vec();
        endpoint.resize(WEBPUSH_ENDPOINT_MAX_LEN, b'a');
        let token = token_with_endpoint(&endpoint)?;
        assert_eq!(token.len(), 2133);
        assert_eq!(WEBPUSH_TOKEN_MAX_LEN, 2133);
        assert_eq!(WebPushSubscription::decode(&token)?.encode(), token);

        endpoint.push(b'a');
        assert_eq!(
            WebPushSubscription::decode(&token_with_endpoint(&endpoint)?),
            Err(WebPushTokenError::EndpointTooLong { len: 2049 })
        );
        Ok(())
    }

    #[test]
    fn decode_rejects_each_endpoint_rule() -> TestResult {
        let cases: [(&[u8], WebPushTokenError); 7] = [
            (b"", WebPushTokenError::EmptyEndpoint),
            (
                b"http://push.example.net/p",
                WebPushTokenError::EndpointNotHttps,
            ),
            (
                b"HTTPS://push.example.net/p",
                WebPushTokenError::EndpointNotHttps,
            ),
            (
                b"https://push.example.net/p q",
                WebPushTokenError::EndpointNotPrintableAscii,
            ),
            (
                b"https://push.example.net/p\x7f",
                WebPushTokenError::EndpointNotPrintableAscii,
            ),
            (
                b"https://user@push.example.net/p",
                WebPushTokenError::EndpointHasUserinfo,
            ),
            (
                b"https://push.example.net/p#frag",
                WebPushTokenError::EndpointHasFragment,
            ),
        ];
        for (i, (endpoint, want)) in cases.into_iter().enumerate() {
            assert_eq!(
                WebPushSubscription::decode(&token_with_endpoint(endpoint)?),
                Err(want),
                "endpoint #{i}"
            );
        }
        // An `@` after the authority is a path byte, not userinfo.
        WebPushSubscription::decode(&token_with_endpoint(b"https://push.example.net/p@q")?)?;
        // A `\` ends the authority for the WHATWG parser, so an `@` after it
        // is not userinfo.
        WebPushSubscription::decode(&token_with_endpoint(b"https://push.example.net\\@q")?)?;
        Ok(())
    }

    #[test]
    fn decode_rejects_bad_lengths_points_and_trailing_bytes() -> TestResult {
        let good = hex::decode(VECTOR_59_TOKEN)?;
        assert_eq!(
            WebPushSubscription::decode(&good[..3]),
            Err(WebPushTokenError::Truncated)
        );
        // The prefix claims more bytes than follow it.
        let mut long_prefix = good.clone();
        long_prefix[..4].copy_from_slice(&0x0000_0800u32.to_be_bytes());
        assert_eq!(
            WebPushSubscription::decode(&long_prefix),
            Err(WebPushTokenError::Truncated)
        );
        let mut huge_prefix = good.clone();
        huge_prefix[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            WebPushSubscription::decode(&huge_prefix),
            Err(WebPushTokenError::EndpointTooLong { .. })
        ));
        // One byte short of `auth`.
        assert_eq!(
            WebPushSubscription::decode(&good[..good.len() - 1]),
            Err(WebPushTokenError::Truncated)
        );
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            WebPushSubscription::decode(&trailing),
            Err(WebPushTokenError::TrailingBytes { count: 1 })
        );
        // A compressed-point prefix, and a point off the curve.
        let p256dh_at = 4 + VECTOR_59_ENDPOINT.len();
        let mut compressed = good.clone();
        compressed[p256dh_at] = 0x02;
        assert!(matches!(
            WebPushSubscription::decode(&compressed),
            Err(WebPushTokenError::InvalidP256dh(_))
        ));
        let mut off_curve = good;
        off_curve[p256dh_at + 64] ^= 1;
        assert!(matches!(
            WebPushSubscription::decode(&off_curve),
            Err(WebPushTokenError::InvalidP256dh(_))
        ));
        Ok(())
    }

    #[test]
    fn debug_prints_no_endpoint_and_no_auth() -> TestResult {
        let sub = vector_59()?;
        let shown = format!("{sub:?}");
        assert!(!shown.contains("push.example.net"), "Debug shows the host");
        assert!(!shown.contains("LBhhw0"), "Debug shows the endpoint path");
        assert!(
            !shown.contains(VECTOR_59_AUTH),
            "Debug shows the auth secret"
        );
        assert!(!shown.contains("5, 48, 89"), "Debug shows the auth bytes");
        assert!(
            shown.contains("endpoint_len: 59"),
            "Debug omits the endpoint length"
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validate_common(registrant: &DID, token: &[u8]) -> Result<(), PushMessageError> {
    if registrant.is_empty() {
        return Err(PushMessageError::EmptyRegistrant);
    }
    if token.is_empty() {
        return Err(PushMessageError::EmptyToken);
    }
    Ok(())
}

/// Returns the §9.5.1 element count of a non-empty routing-ID list.
fn routing_id_count(routing_ids: &[[u8; 32]]) -> Result<u32, PushMessageError> {
    if routing_ids.is_empty() {
        return Err(PushMessageError::EmptyRoutingIds);
    }
    u32::try_from(routing_ids.len()).map_err(|_| PushMessageError::TooManyRoutingIds {
        count: routing_ids.len(),
    })
}

/// Decodes exactly one `MessagePack` value of type `T`, rejecting trailing bytes
/// so that unsigned bytes never ride along with a signed message.
fn decode_exact<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, PushMessageError> {
    let mut reader = bytes;
    let mut de = rmp_serde::Deserializer::new(&mut reader);
    let msg = T::deserialize(&mut de).map_err(|e| PushMessageError::Decode(e.to_string()))?;
    if !reader.is_empty() {
        return Err(PushMessageError::TrailingBytes {
            count: reader.len(),
        });
    }
    Ok(msg)
}

/// Serde for `Vec<[u8; 32]>`: a sequence of 32-byte `MessagePack` `bin`
/// values, each length-checked on decode.
mod serde_routing_ids {
    use serde::de::{SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::serde_util::{BOUNDED_BYTES_MAX, serde_hash_32};

    /// Most routing IDs a decoder accepts: one 32-byte ID per byte the
    /// bounded-bytes cap admits, so the list never outgrows a relay blob.
    const MAX_ROUTING_IDS: usize = BOUNDED_BYTES_MAX / 32;

    struct Ref<'a>(&'a [u8; 32]);

    impl Serialize for Ref<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serde_hash_32::serialize(self.0, s)
        }
    }

    #[derive(Deserialize)]
    struct Owned(#[serde(with = "serde_hash_32")] [u8; 32]);

    pub fn serialize<S: Serializer>(ids: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(ids.len()))?;
        for id in ids {
            seq.serialize_element(&Ref(id))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        struct IdsVisitor;

        impl<'de> Visitor<'de> for IdsVisitor {
            type Value = Vec<[u8; 32]>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a list of at most {MAX_ROUTING_IDS} 32-byte routing IDs")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let hint = seq.size_hint().unwrap_or(0);
                if hint > MAX_ROUTING_IDS {
                    return Err(serde::de::Error::custom(format!(
                        "routing ID list declares {hint} entries, limit is {MAX_ROUTING_IDS}"
                    )));
                }
                let mut out = Vec::with_capacity(hint);
                while let Some(Owned(id)) = seq.next_element()? {
                    if out.len() >= MAX_ROUTING_IDS {
                        return Err(serde::de::Error::custom(format!(
                            "routing ID list exceeds {MAX_ROUTING_IDS} entries"
                        )));
                    }
                    out.push(id);
                }
                Ok(out)
            }
        }

        d.deserialize_seq(IdsVisitor)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;
    use scp_crypto::SignatureContext;

    use super::*;
    use crate::crypto::forgeries::{Forgery, sign_active};
    use crate::test_kel::{Identity, incept, key};

    const REGISTRANT: &str = "did:dht:z6Mkp5HpCyHSafDFTtqRzbKWJsxVLaGz1sQojsLVQfHQ9u8m";

    /// A signature field no check in these decode tests reads.
    fn filler() -> ScpSignature {
        sign_active(&key(9).unwrap(), b"filler").unwrap()
    }

    fn registration(routing_ids: Vec<[u8; 32]>) -> PushRegistration {
        PushRegistration {
            registrant: DID::from(REGISTRANT),
            platform: PushPlatform::Apns,
            token: vec![0xA1, 0xB2, 0xC3],
            routing_ids,
            timestamp: 1_700_000_000,
            signature: filler(),
        }
    }

    /// The [`PushRelay`] of a relay reached at its `"scp-push-registration"` ID.
    fn relay(url: &str) -> PushRelay {
        PushRelay::direct(url).unwrap()
    }

    fn deregistration() -> PushDeregistration {
        PushDeregistration {
            registrant: DID::from(REGISTRANT),
            platform: PushPlatform::Fcm,
            token: vec![0xD4, 0xE5],
            timestamp: 1_700_000_100,
            signature: filler(),
        }
    }

    #[test]
    fn push_platform_tag_bytes() {
        assert_eq!(PushPlatform::Apns.tag_byte(), 0x01);
        assert_eq!(PushPlatform::Fcm.tag_byte(), 0x02);
        assert_eq!(PushPlatform::WebPush.tag_byte(), 0x03);
    }

    #[test]
    fn push_platform_display() {
        assert_eq!(PushPlatform::Apns.to_string(), "APNS");
        assert_eq!(PushPlatform::Fcm.to_string(), "FCM");
        assert_eq!(PushPlatform::WebPush.to_string(), "WebPush");
    }

    #[test]
    fn registration_msgpack_roundtrip_preserves_every_field() {
        let reg = registration(vec![[1; 32], [2; 32]]);
        let decoded = PushRegistration::from_msgpack(&reg.to_msgpack().unwrap()).unwrap();
        assert_eq!(decoded, reg);
    }

    #[test]
    fn deregistration_msgpack_roundtrip_preserves_every_field() {
        let dereg = deregistration();
        let decoded = PushDeregistration::from_msgpack(&dereg.to_msgpack().unwrap()).unwrap();
        assert_eq!(decoded, dereg);
    }

    #[test]
    fn decode_registration_with_zero_routing_ids_returns_typed_error() {
        // Encode around `to_msgpack`, which refuses an empty list itself.
        let bytes = rmp_serde::to_vec_named(&registration(Vec::new())).unwrap();
        assert_eq!(
            PushRegistration::from_msgpack(&bytes),
            Err(PushMessageError::EmptyRoutingIds)
        );
    }

    #[test]
    fn encode_registration_with_zero_routing_ids_is_refused() {
        assert_eq!(
            registration(Vec::new()).to_msgpack(),
            Err(PushMessageError::EmptyRoutingIds)
        );
    }

    #[test]
    fn decode_rejects_empty_token_and_empty_registrant() {
        let mut reg = registration(vec![[1; 32]]);
        reg.token.clear();
        let bytes = rmp_serde::to_vec_named(&reg).unwrap();
        assert_eq!(
            PushRegistration::from_msgpack(&bytes),
            Err(PushMessageError::EmptyToken)
        );

        let mut dereg = deregistration();
        dereg.registrant = DID::from("");
        let bytes = rmp_serde::to_vec_named(&dereg).unwrap();
        assert_eq!(
            PushDeregistration::from_msgpack(&bytes),
            Err(PushMessageError::EmptyRegistrant)
        );
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = registration(vec![[1; 32]]).to_msgpack().unwrap();
        bytes.push(0xC0);
        assert_eq!(
            PushRegistration::from_msgpack(&bytes),
            Err(PushMessageError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn decode_rejects_garbage_and_wrong_length_fields() {
        // A field-by-field registration whose byte fields take any length.
        #[derive(Serialize)]
        struct Raw<'a> {
            registrant: &'a str,
            platform: PushPlatform,
            #[serde(with = "serde_bytes")]
            token: &'a [u8],
            routing_ids: Vec<serde_bytes::ByteBuf>,
            timestamp: u64,
            signature: &'a str,
        }
        let text = filler().to_text();

        assert!(matches!(
            PushRegistration::from_msgpack(&[0xFF, 0x00]),
            Err(PushMessageError::Decode(_))
        ));
        assert!(matches!(
            PushDeregistration::from_msgpack(&[]),
            Err(PushMessageError::Decode(_))
        ));

        // A 31-byte routing ID and a signature text one character short both
        // fail to decode.
        let short_id = Raw {
            registrant: REGISTRANT,
            platform: PushPlatform::Apns,
            token: &[1],
            routing_ids: vec![serde_bytes::ByteBuf::from(vec![0u8; 31])],
            timestamp: 1,
            signature: &text,
        };
        let bytes = rmp_serde::to_vec_named(&short_id).unwrap();
        assert!(matches!(
            PushRegistration::from_msgpack(&bytes),
            Err(PushMessageError::Decode(_))
        ));
        let short_sig = Raw {
            routing_ids: vec![serde_bytes::ByteBuf::from(vec![0u8; 32])],
            signature: &text[1..],
            ..short_id
        };
        let bytes = rmp_serde::to_vec_named(&short_sig).unwrap();
        assert!(matches!(
            PushRegistration::from_msgpack(&bytes),
            Err(PushMessageError::Decode(_))
        ));
        // Control: the same encoding with correct lengths decodes.
        let correct = Raw {
            signature: &text,
            ..short_sig
        };
        let bytes = rmp_serde::to_vec_named(&correct).unwrap();
        assert!(PushRegistration::from_msgpack(&bytes).is_ok());
    }

    #[test]
    fn signing_bytes_refuse_invalid_messages() {
        assert_eq!(
            push_registration_signing_bytes(&registration(Vec::new()), &relay("wss://r.example")),
            Err(PushMessageError::EmptyRoutingIds)
        );
        let mut dereg = deregistration();
        dereg.token.clear();
        assert_eq!(
            push_deregistration_signing_bytes(&dereg, &relay("wss://r.example")),
            Err(PushMessageError::EmptyToken)
        );
    }

    /// A URL with no §9.18.2 canonical form never becomes a [`PushRelay`],
    /// so no preimage exists for it.
    #[test]
    fn push_relay_direct_refuses_a_url_with_no_canonical_form() {
        assert_eq!(
            PushRelay::direct("https://r.example"),
            Err(PushMessageError::InvalidNodeUrl(
                NodeUrlError::UnsupportedScheme
            ))
        );
    }

    /// Every spelling of one relay URL yields one value and one preimage, and
    /// a direct relay holds no target and the `"scp-push-registration"` ID.
    #[test]
    fn push_relay_direct_canonicalizes_and_holds_no_target() {
        let a = relay("WSS://R.Example:443/");
        let b = relay("wss://r.example");
        assert_eq!(a, b);
        assert_eq!(a.canonical_url(), "wss://r.example");
        assert_eq!(a.bridge_target(), None);
        assert_eq!(
            a.push_routing_id(),
            push_registration_routing_id("wss://r.example").unwrap()
        );
        let reg = registration(vec![[1; 32]]);
        assert_eq!(
            push_registration_signing_bytes(&reg, &a).unwrap(),
            push_registration_signing_bytes(&reg, &b).unwrap()
        );
    }

    /// The conversion from an `SCPRelay` entry keeps the target of a bridge
    /// entry and the routing ID of each form, so no conversion drops it.
    #[test]
    fn push_relay_from_relay_service_keeps_the_target_and_the_routing_id() {
        let entry = bridge_entry(BRIDGE_URL, vector_target());
        let held = PushRelay::from(&entry);
        assert_eq!(held.canonical_url(), BRIDGE_URL);
        assert_eq!(held.bridge_target(), Some(vector_target()));
        assert_eq!(
            held.push_routing_id(),
            relay_service_push_routing_id(&entry)
        );

        let direct = direct_entry(BRIDGE_URL);
        assert_eq!(PushRelay::from(&direct), relay(BRIDGE_URL));
        assert_eq!(
            PushRelay::from(&direct).push_routing_id(),
            relay_service_push_routing_id(&direct)
        );
    }

    #[test]
    fn signing_bytes_ignore_the_signature_field() {
        let a = registration(vec![[1; 32]]);
        let mut b = a.clone();
        b.signature = sign_active(&key(8).unwrap(), b"other").unwrap();
        assert_eq!(
            push_registration_signing_bytes(&a, &relay("wss://r.example")).unwrap(),
            push_registration_signing_bytes(&b, &relay("wss://r.example")).unwrap()
        );
    }

    /// Two registrations hold the same routing-ID bytes, split as two
    /// elements in one and as one element in the other, with the second
    /// element's leading bytes moved into the following timestamp. The
    /// §9.5.1 element count keeps their preimages apart.
    #[test]
    fn routing_id_lists_that_split_differently_produce_different_preimages() {
        let r1 = [0x11; 32];
        let mut r2 = [0x22; 32];
        r2[..8].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        let two = registration(vec![r1, r2]);
        let mut one = registration(vec![r1]);
        one.timestamp = u64::from_be_bytes(r2[..8].try_into().unwrap());

        let a = push_registration_signing_bytes(&two, &relay("wss://r.example")).unwrap();
        let b = push_registration_signing_bytes(&one, &relay("wss://r.example")).unwrap();
        assert_ne!(a, b);

        // The list starts after the separator, the registrant, the platform
        // tag and the token, and opens with its BE32 element count.
        let at = PUSH_REGISTER_DOMAIN.len() + 4 + REGISTRANT.len() + 1 + 4 + 3;
        assert_eq!(a[at..at + 4], 2u32.to_be_bytes());
        assert_eq!(b[at..at + 4], 1u32.to_be_bytes());
        // Without the count both would continue with the same 40 bytes.
        assert_eq!(a[at + 4..at + 44], b[at + 4..at + 44]);
    }

    #[test]
    fn registration_and_deregistration_preimages_never_coincide() {
        let reg = registration(vec![[1; 32]]);
        let dereg = PushDeregistration {
            registrant: reg.registrant.clone(),
            platform: reg.platform,
            token: reg.token.clone(),
            timestamp: reg.timestamp,
            signature: reg.signature.clone(),
        };
        assert_ne!(
            push_registration_signing_bytes(&reg, &relay("wss://r.example")).unwrap(),
            push_deregistration_signing_bytes(&dereg, &relay("wss://r.example")).unwrap()
        );
    }

    #[test]
    fn routing_id_is_equal_across_spellings_and_distinct_across_relays() {
        let a = push_registration_routing_id("WSS://Relay.Example:443/").unwrap();
        let b = push_registration_routing_id("wss://relay.example").unwrap();
        let c = push_registration_routing_id("wss://relay.example/scp/v1").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        let want: [u8; 32] = Sha256::digest(b"scp-push-registrationwss://relay.example").into();
        assert_eq!(a, want);
        assert_eq!(
            push_registration_routing_id("ftp://relay.example"),
            Err(PushMessageError::InvalidNodeUrl(
                NodeUrlError::UnsupportedScheme
            ))
        );
    }

    #[test]
    fn node_url_push_routing_id_matches_the_string_derivation() {
        let endpoint = NodeUrl::new("WSS://Relay.Example:443/scp/v1/").unwrap();
        assert_eq!(
            node_url_push_routing_id(&endpoint),
            push_registration_routing_id("wss://relay.example/scp/v1").unwrap()
        );
    }

    const BRIDGE_URL: &str = "wss://bridge.example.com/scp/v1";
    /// Vector 70c's `bridge_target` in `25-test-vectors.md` §25.28.
    const BRIDGE_TARGET_HEX: &str =
        "12de2f623eb40ac3fd26c36710f3c8ba5d46229168d408749004bdba50dadc2a";

    fn target(bytes: [u8; 32]) -> BridgeTarget {
        BridgeTarget::new(bytes).unwrap()
    }

    fn vector_target() -> BridgeTarget {
        target(hex::decode(BRIDGE_TARGET_HEX).unwrap().try_into().unwrap())
    }

    fn bridge_entry(url: &str, t: BridgeTarget) -> RelayService {
        RelayService::bridge(scp_did::BridgeEndpoint::new(url).unwrap(), t)
    }

    fn direct_entry(url: &str) -> RelayService {
        RelayService::direct(NodeUrl::new(url).unwrap())
    }

    /// The [`PushRelay`] of the tier 3 entry at `url` with target `t`.
    fn bridge(url: &str, t: BridgeTarget) -> PushRelay {
        PushRelay::from(&bridge_entry(url, t))
    }

    /// §9.18.2 **Tier 3 push routing ID** prints both IDs.
    #[test]
    fn relay_service_push_routing_id_matches_the_spec_vector_for_each_form() {
        let bridge = bridge_entry(BRIDGE_URL, vector_target());
        assert_eq!(
            hex::encode(relay_service_push_routing_id(&bridge)),
            "fea8408fb738327d468c006f78bb6d181c2fb6bca05a4bc6acc8caf1ed295394"
        );
        assert_eq!(
            relay_service_push_routing_id(&bridge),
            tier3_push_routing_id(bridge.endpoint(), vector_target())
        );
        let direct = direct_entry(BRIDGE_URL);
        assert_eq!(
            hex::encode(relay_service_push_routing_id(&direct)),
            "e47cce36c946ac50a2ee3dbc40f0416d7012bf82344c8f24a756c0f62242eea1"
        );
        assert_eq!(
            relay_service_push_routing_id(&direct),
            push_registration_routing_id(BRIDGE_URL).unwrap()
        );
    }

    /// A bridge node's own direct URL and a target it brokers yield the tier 3
    /// ID that the entry naming that URL and target reserves, the §9.18.2
    /// vector, and the target a bridge entry holds itself plays no part.
    #[test]
    fn brokered_push_routing_id_of_the_bridge_url_is_the_tier3_vector() {
        let own = PushRelay::direct(BRIDGE_URL).unwrap();
        assert_eq!(
            hex::encode(own.brokered_push_routing_id(vector_target())),
            "fea8408fb738327d468c006f78bb6d181c2fb6bca05a4bc6acc8caf1ed295394"
        );
        let other_target = BridgeTarget::new([0x11; 32]).unwrap();
        assert_eq!(
            bridge(BRIDGE_URL, other_target).brokered_push_routing_id(vector_target()),
            own.brokered_push_routing_id(vector_target())
        );
        assert_ne!(
            own.brokered_push_routing_id(other_target),
            own.brokered_push_routing_id(vector_target())
        );
    }

    #[test]
    fn tier3_push_routing_id_hashes_the_79_byte_preimage() {
        let preimage = [
            PUSH_BRIDGE_ROUTING_PREFIX.as_bytes(),
            BRIDGE_URL.as_bytes(),
            &vector_target().to_bytes(),
        ]
        .concat();
        assert_eq!(preimage.len(), 79);
        let want: [u8; 32] = Sha256::digest(&preimage).into();
        assert_eq!(
            tier3_push_routing_id(&NodeUrl::new(BRIDGE_URL).unwrap(), vector_target()),
            want
        );
    }

    /// §9.18.2 "Why no tier 3 ID equals another push routing ID": a target of
    /// 32 printable ASCII bytes would extend the bridge URL into another URL
    /// if the target were appended to the `"scp-push-registration"` form.
    #[test]
    fn tier3_id_differs_from_the_registration_id_of_the_url_extended_by_a_printable_target() {
        let printable = *b"abcdefghijklmnopqrstuvwxyz012345";
        let extended = format!("{BRIDGE_URL}{}", std::str::from_utf8(&printable).unwrap());
        // The extended string is a relay URL with a canonical form of its own.
        assert_eq!(canonical_node_url(&extended).unwrap(), extended);
        let registration_id = push_registration_routing_id(&extended).unwrap();
        // Control: appending the target to the "scp-push-registration" form
        // would collide with that URL's own ID.
        let appended: [u8; 32] = Sha256::digest(
            [
                PUSH_ROUTING_PREFIX.as_bytes(),
                BRIDGE_URL.as_bytes(),
                &printable,
            ]
            .concat(),
        )
        .into();
        assert_eq!(appended, registration_id);
        // The tier 3 prefix keeps them apart.
        let tier3 = relay_service_push_routing_id(&bridge_entry(BRIDGE_URL, target(printable)));
        assert_ne!(tier3, registration_id);
    }

    #[test]
    fn tier3_ids_differ_when_only_the_target_or_only_the_url_differs() {
        let a = relay_service_push_routing_id(&bridge_entry(BRIDGE_URL, target([0xA1; 32])));
        let b = relay_service_push_routing_id(&bridge_entry(BRIDGE_URL, target([0xB2; 32])));
        let c = relay_service_push_routing_id(&bridge_entry(
            "wss://bridge2.example.com/scp/v1",
            target([0xA1; 32]),
        ));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn signing_bytes_end_with_the_sentinel_for_none_and_the_target_for_some() {
        let reg = registration(vec![[1; 32]]);
        let dereg = deregistration();
        let t = vector_target();
        let reg_none = push_registration_signing_bytes(&reg, &relay(BRIDGE_URL)).unwrap();
        let reg_some = push_registration_signing_bytes(&reg, &bridge(BRIDGE_URL, t)).unwrap();
        let dereg_none = push_deregistration_signing_bytes(&dereg, &relay(BRIDGE_URL)).unwrap();
        let dereg_some = push_deregistration_signing_bytes(&dereg, &bridge(BRIDGE_URL, t)).unwrap();
        for (none, some) in [(&reg_none, &reg_some), (&dereg_none, &dereg_some)] {
            assert_eq!(none.len(), some.len());
            assert_eq!(none[none.len() - 32..], ABSENT_BRIDGE_TARGET);
            assert_eq!(some[some.len() - 32..], t.to_bytes());
            // Everything before the target is the same bytes.
            assert_eq!(none[..none.len() - 32], some[..some.len() - 32]);
        }
        // The canonical URL sits right before the target.
        let url_at = reg_none.len() - 32 - BRIDGE_URL.len();
        assert_eq!(
            &reg_none[url_at..reg_none.len() - 32],
            BRIDGE_URL.as_bytes()
        );
        assert_ne!(
            push_registration_signing_bytes(&reg, &bridge(BRIDGE_URL, target([0xA1; 32]))).unwrap(),
            push_registration_signing_bytes(&reg, &bridge(BRIDGE_URL, target([0xB2; 32]))).unwrap()
        );
    }

    #[test]
    fn a_bridge_target_cannot_hold_the_absent_sentinel() {
        assert!(BridgeTarget::new(ABSENT_BRIDGE_TARGET).is_err());
        let want: [u8; 32] = Sha256::digest([0x00]).into();
        assert_eq!(ABSENT_BRIDGE_TARGET, want);
    }

    /// An identity whose `#active` key is `key(2)`, and a registration and a
    /// deregistration it names as registrant.
    fn signed_messages(
        identity: &Identity,
    ) -> Result<(PushRegistration, PushDeregistration), Box<dyn std::error::Error>> {
        let mut reg = registration(vec![[1; 32]]);
        reg.registrant = DID::from(identity.identifier.to_string().as_str());
        let mut dereg = deregistration();
        dereg.registrant = reg.registrant.clone();
        reg.signature = sign_active(
            &key(2)?,
            &push_registration_signing_bytes(&reg, &relay("wss://r.example"))?,
        )?;
        dereg.signature = sign_active(
            &key(2)?,
            &push_deregistration_signing_bytes(&dereg, &relay("wss://r.example"))?,
        )?;
        Ok((reg, dereg))
    }

    /// §9.5.2, attestation class: each message verifies under the
    /// registrant's `Current` `#active` key at the relay it was signed for,
    /// and at no other relay.
    #[test]
    fn push_messages_verify_under_the_current_active_key_at_their_relay()
    -> Result<(), Box<dyn std::error::Error>> {
        let identity = incept(1, 2, 3)?;
        let state = identity.resolved()?;
        // Read before `now`: a state read after it is not fresh at `now`.
        let rotated = identity.clone().rotate(4)?.resolved()?;
        let now = SystemTime::now();
        let (reg, dereg) = signed_messages(&identity)?;
        let here = relay("wss://r.example");
        let elsewhere = relay("wss://s.example");
        verify_push_registration(&reg, &here, &state, now)?;
        verify_push_deregistration(&dereg, &here, &state, now)?;
        let refused = Err(PushSignatureError::Signature(
            ClassArmError::SignatureInvalid,
        ));
        assert_eq!(
            verify_push_registration(&reg, &elsewhere, &state, now),
            refused
        );
        assert_eq!(
            verify_push_deregistration(&dereg, &elsewhere, &state, now),
            refused
        );
        assert_eq!(
            verify_push_registration(&reg, &here, &rotated, now),
            refused
        );
        Ok(())
    }

    /// PQ-014 criterion 1: each push message's verifier refuses `#active`'s
    /// signature over the preimage's SHA-256.
    #[test]
    fn push_verifiers_refuse_a_signature_over_the_digest() -> Result<(), Box<dyn std::error::Error>>
    {
        refuse_forgery(Forgery::OverDigest)
    }

    /// PQ-014 criterion 1: each push message's verifier refuses `#active`'s
    /// signature under another context string.
    #[test]
    fn push_verifiers_refuse_another_context() -> Result<(), Box<dyn std::error::Error>> {
        refuse_forgery(Forgery::OtherContext)
    }

    /// PQ-014 criterion 1: each push message's verifier refuses a signature
    /// whose P-384 part alone verifies.
    #[test]
    fn push_verifiers_refuse_a_p384_only_signature() -> Result<(), Box<dyn std::error::Error>> {
        refuse_forgery(Forgery::P384Only)
    }

    fn refuse_forgery(forgery: Forgery) -> Result<(), Box<dyn std::error::Error>> {
        let identity = incept(1, 2, 3)?;
        let state = identity.resolved()?;
        let now = SystemTime::now();
        let here = relay("wss://r.example");
        let (mut reg, mut dereg) = signed_messages(&identity)?;
        reg.signature = forgery.sign(
            &key(2)?,
            &push_registration_signing_bytes(&reg, &here)?,
            SignatureContext::Active,
        )?;
        dereg.signature = forgery.sign(
            &key(2)?,
            &push_deregistration_signing_bytes(&dereg, &here)?,
            SignatureContext::Active,
        )?;
        let refused = Err(PushSignatureError::Signature(
            ClassArmError::SignatureInvalid,
        ));
        assert_eq!(verify_push_registration(&reg, &here, &state, now), refused);
        assert_eq!(
            verify_push_deregistration(&dereg, &here, &state, now),
            refused
        );
        Ok(())
    }

    /// A registrant that is not an identifier's text form names no key.
    #[test]
    fn a_registrant_that_is_no_identifier_is_refused() -> Result<(), Box<dyn std::error::Error>> {
        let identity = incept(1, 2, 3)?;
        assert_eq!(
            verify_push_registration(
                &registration(vec![[1; 32]]),
                &relay("wss://r.example"),
                &identity.resolved()?,
                SystemTime::now(),
            ),
            Err(PushSignatureError::RegistrantNotIdentifier)
        );
        Ok(())
    }

    proptest! {
        #[test]
        fn registration_roundtrips_through_msgpack(
            token in proptest::collection::vec(any::<u8>(), 1..64),
            ids in proptest::collection::vec(any::<[u8; 32]>(), 1..8),
            timestamp in any::<u64>(),
            platform in prop_oneof![
                Just(PushPlatform::Apns),
                Just(PushPlatform::Fcm),
                Just(PushPlatform::WebPush)
            ],
        ) {
            let reg = PushRegistration {
                registrant: DID::from(REGISTRANT),
                platform,
                token,
                routing_ids: ids,
                timestamp,
                signature: filler(),
            };
            let bytes = reg.to_msgpack().unwrap();
            prop_assert_eq!(PushRegistration::from_msgpack(&bytes).unwrap(), reg);
        }

        #[test]
        fn decoding_arbitrary_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = PushRegistration::from_msgpack(&bytes);
            let _ = PushDeregistration::from_msgpack(&bytes);
        }
    }
}
