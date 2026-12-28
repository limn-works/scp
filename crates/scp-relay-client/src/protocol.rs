//! Relay wire protocol message types and `MessagePack` wire format (shared by
//! the native relay and the in-browser client).
//!
//! Defines [`ClientMessage`] (client-to-relay) and [`RelayMessage`]
//! (relay-to-client) enums with `serde` support for `MessagePack`
//! serialization via `rmp-serde`. Every message is a `MessagePack` map with a
//! required `op` field (string) plus operation-specific fields.
//!
//! # Wire format
//!
//! Messages are serialized as `MessagePack` maps over WebSocket binary frames.
//! All binary fields (`routing_id`, `blob_id`, `recipient_hint`, `blob`) use
//! `MessagePack`'s native `bin` type -- no Base64 or hex encoding.
//!
//! Unknown fields are ignored on deserialization for forward compatibility.
//!
//! # Constraints
//!
//! - `blob_ttl`: 1--604800 (7 days)
//! - `blob`: 1--262144 bytes (256 KB)
//! - `ref_id`: max 64 bytes when present
//! - `routing_id`, `recipient_hint`, `blob_id`: exactly 32 bytes
//! - `limit` (QUERY): default 100, max 1000
//!
//! Use [`ClientMessage::validate`] to check constraints before sending.
//!
//! See ADR-004 in `.docs/adrs/phase-1.md` for the full wire format specification.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::error::{RelayProtocolError, code};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum blob size in bytes (256 KB).
pub const MAX_BLOB_SIZE: usize = 262_144;

/// Minimum blob TTL in seconds (1 second).
pub const MIN_BLOB_TTL: u32 = 1;

/// Maximum blob TTL in seconds (7 days).
pub const MAX_BLOB_TTL: u32 = 604_800;

// A member requests the relay maximum for every MLS message it publishes other
// than a heartbeat or a checkpoint, whose shorter TTLs a relay must also accept
// (`09-security-model.md` §9.10.2 "Blob TTL by message type"). The values live
// in `scp-protocol`, which cannot depend on this crate, so the relations are
// pinned here: changing a constant alone fails the build.
const _: () = assert!(
    scp_protocol::envelope::outer::DEFAULT_APP_DATA_BLOB_TTL_SECS == MAX_BLOB_TTL,
    "DEFAULT_APP_DATA_BLOB_TTL_SECS must equal MAX_BLOB_TTL (spec 09 §9.10.2)"
);
const _: () = assert!(
    scp_protocol::envelope::outer::HEARTBEAT_BLOB_TTL_SECS >= MIN_BLOB_TTL
        && scp_protocol::envelope::outer::HEARTBEAT_BLOB_TTL_SECS <= MAX_BLOB_TTL,
    "HEARTBEAT_BLOB_TTL_SECS must lie in [MIN_BLOB_TTL, MAX_BLOB_TTL] (spec 09 §9.10.2)"
);
const _: () = assert!(
    scp_protocol::envelope::outer::CHECKPOINT_BLOB_TTL_SECS >= MIN_BLOB_TTL
        && scp_protocol::envelope::outer::CHECKPOINT_BLOB_TTL_SECS <= MAX_BLOB_TTL,
    "CHECKPOINT_BLOB_TTL_SECS must lie in [MIN_BLOB_TTL, MAX_BLOB_TTL] (spec 09 §9.10.2)"
);

/// Maximum `ref_id` length in bytes.
pub const MAX_REF_ID_LEN: usize = 64;

/// Default QUERY limit when not specified.
pub const DEFAULT_QUERY_LIMIT: u32 = 100;

/// Maximum QUERY limit.
pub const MAX_QUERY_LIMIT: u32 = 1000;

/// Maximum size of a `ClientMessage` or `RelayMessage` in bytes (1 MiB).
///
/// Pre-deserialization guard against allocation bombs from malformed
/// `MessagePack` input.
pub const MAX_MESSAGE_SIZE: usize = 1_048_576;

// ---------------------------------------------------------------------------
// PUBLISH lifetime
// ---------------------------------------------------------------------------

/// A PUBLISH `blob_ttl` in seconds, always within
/// `MIN_BLOB_TTL..=MAX_BLOB_TTL` (`09-security-model.md` §9.10.12, ADR-004
/// operation 1).
///
/// The field is private. [`new`](Self::new) refuses a value outside the range
/// with [`LifetimeError::TtlOutOfRange`] (`4011`), and decoding goes through
/// it, so no `PublishTtl` holds an out-of-range value and no seam checks one
/// again. [`of`](Self::of) builds a literal with the range checked at compile
/// time:
///
/// ```
/// use scp_relay_client::{MAX_BLOB_TTL, PublishTtl};
/// assert_eq!(PublishTtl::of::<3600>().secs(), 3600);
/// assert_eq!(PublishTtl::new(MAX_BLOB_TTL).map(PublishTtl::secs), Ok(MAX_BLOB_TTL));
/// ```
///
/// A literal outside the range does not build:
///
/// ```compile_fail,E0080
/// let _ = scp_relay_client::PublishTtl::of::<0>();
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct PublishTtl(u32);

impl PublishTtl {
    /// The shortest TTL, [`MIN_BLOB_TTL`].
    pub const MIN: Self = Self::of::<MIN_BLOB_TTL>();

    /// The longest TTL, [`MAX_BLOB_TTL`].
    pub const MAX: Self = Self::of::<MAX_BLOB_TTL>();

    /// The TTL of `secs` seconds.
    ///
    /// # Errors
    ///
    /// [`LifetimeError::TtlOutOfRange`] for `secs` outside
    /// `MIN_BLOB_TTL..=MAX_BLOB_TTL`.
    pub const fn new(secs: u32) -> Result<Self, LifetimeError> {
        if secs < MIN_BLOB_TTL || secs > MAX_BLOB_TTL {
            return Err(LifetimeError::TtlOutOfRange(secs));
        }
        Ok(Self(secs))
    }

    /// The TTL of the literal `SECS` seconds; an out-of-range `SECS` fails
    /// the build.
    #[must_use]
    pub const fn of<const SECS: u32>() -> Self {
        const {
            assert!(
                SECS >= MIN_BLOB_TTL && SECS <= MAX_BLOB_TTL,
                "a PUBLISH blob_ttl lies in MIN_BLOB_TTL..=MAX_BLOB_TTL"
            );
        }
        Self(SECS)
    }

    /// The TTL in seconds.
    #[must_use]
    pub const fn secs(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for PublishTtl {
    type Error = LifetimeError;

    fn try_from(secs: u32) -> Result<Self, LifetimeError> {
        Self::new(secs)
    }
}

impl From<PublishTtl> for u32 {
    fn from(ttl: PublishTtl) -> Self {
        ttl.0
    }
}

/// How long a node keeps a published blob, the one choice a PUBLISH makes
/// between the shared TTL and retention (`09-security-model.md` §9.10.12,
/// ADR-004 operation 1).
///
/// On the wire it is the two §9.10.12 keys: `blob_ttl: <seconds>` for
/// [`Ttl`](Self::Ttl), `retain: true` for [`Retained`](Self::Retained). A
/// decoder refuses a PUBLISH that carries both keys, neither key,
/// `retain: false`, or a `blob_ttl` outside `MIN_BLOB_TTL..=MAX_BLOB_TTL`
/// ([`LifetimeError`]), so no decoded PUBLISH holds a combination §9.10.12
/// forbids. A `Ttl` holds a [`PublishTtl`], so a raw integer does not build
/// one:
///
/// ```compile_fail,E0308
/// let _ = scp_relay_client::BlobLifetime::Ttl(0);
/// ```
///
/// ```
/// use scp_relay_client::{BlobLifetime, PublishTtl};
/// let _ = BlobLifetime::Ttl(PublishTtl::of::<60>());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "LifetimeFields", into = "LifetimeFields")]
pub enum BlobLifetime {
    /// Stored under the shared TTL.
    Ttl(PublishTtl),
    /// A record of a retained kind (`scp:did:`, `scp:svc:`, `scp:nls:`),
    /// kept with no TTL. A node refuses every `scp:nls:` record at admission,
    /// so it keeps `scp:did:` and `scp:svc:` records only.
    Retained,
}

impl BlobLifetime {
    /// The lifetime a PUBLISH's `retain` and `blob_ttl` keys declare.
    ///
    /// # Errors
    ///
    /// [`LifetimeError`] for both keys, neither key, `retain: false`, or a
    /// `blob_ttl` outside `MIN_BLOB_TTL..=MAX_BLOB_TTL`.
    pub const fn from_fields(
        retain: Option<bool>,
        blob_ttl: Option<u32>,
    ) -> Result<Self, LifetimeError> {
        match (retain, blob_ttl) {
            (Some(true), None) => Ok(Self::Retained),
            (Some(true), Some(_)) => Err(LifetimeError::Both),
            (Some(false), _) => Err(LifetimeError::RetainFalse),
            (None, None) => Err(LifetimeError::Neither),
            (None, Some(secs)) => match PublishTtl::new(secs) {
                Ok(ttl) => Ok(Self::Ttl(ttl)),
                Err(error) => Err(error),
            },
        }
    }

    /// The TTL; `None` for a retained record.
    #[must_use]
    pub const fn ttl(self) -> Option<PublishTtl> {
        match self {
            Self::Ttl(ttl) => Some(ttl),
            Self::Retained => None,
        }
    }
}

/// Why a PUBLISH's lifetime keys name no [`BlobLifetime`]
/// (`09-security-model.md` §9.10.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LifetimeError {
    /// `retain` and `blob_ttl` both present.
    #[error("a PUBLISH carries retain or blob_ttl, never both")]
    Both,
    /// Neither `retain` nor `blob_ttl` present.
    #[error("a PUBLISH carries retain or blob_ttl")]
    Neither,
    /// `retain: false`; the key is present only as `true`.
    #[error("retain is true or absent")]
    RetainFalse,
    /// A `blob_ttl` outside `MIN_BLOB_TTL..=MAX_BLOB_TTL`.
    #[error("blob_ttl must be {MIN_BLOB_TTL}-{MAX_BLOB_TTL}, got {0}")]
    TtlOutOfRange(u32),
}

impl LifetimeError {
    /// The ADR-004 error code a relay answers with: `4003` for both keys or
    /// `retain: false`, `4002` for neither, `4011` for an out-of-range TTL.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Both | Self::RetainFalse => code::INVALID_FIELD,
            Self::Neither => code::MISSING_FIELD,
            Self::TtlOutOfRange(_) => code::TTL_TOO_LONG,
        }
    }
}

/// The two wire keys [`BlobLifetime`] maps to; never a public value.
#[derive(Serialize, Deserialize)]
struct LifetimeFields {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blob_ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retain: Option<bool>,
}

impl TryFrom<LifetimeFields> for BlobLifetime {
    type Error = LifetimeError;

    fn try_from(fields: LifetimeFields) -> Result<Self, LifetimeError> {
        Self::from_fields(fields.retain, fields.blob_ttl)
    }
}

impl From<BlobLifetime> for LifetimeFields {
    fn from(lifetime: BlobLifetime) -> Self {
        match lifetime {
            BlobLifetime::Ttl(ttl) => Self {
                blob_ttl: Some(ttl.secs()),
                retain: None,
            },
            BlobLifetime::Retained => Self {
                blob_ttl: None,
                retain: Some(true),
            },
        }
    }
}

/// The lifetime refusal a PUBLISH that failed to decode carries, if that is
/// why it failed: the frame decodes as a map with `op: "PUBLISH"` whose
/// lifetime keys name no [`BlobLifetime`].
fn lifetime_refusal(bytes: &[u8]) -> Option<RelayProtocolError> {
    #[derive(Deserialize)]
    struct Probe {
        op: String,
        #[serde(rename = "ref", default)]
        ref_id: Option<String>,
        #[serde(default)]
        retain: Option<bool>,
        #[serde(default)]
        blob_ttl: Option<u32>,
    }
    let probe: Probe = rmp_serde::from_slice(bytes).ok()?;
    if probe.op != "PUBLISH" {
        return None;
    }
    let error = BlobLifetime::from_fields(probe.retain, probe.blob_ttl).err()?;
    Some(RelayProtocolError::Lifetime {
        // An over-long `ref` is not echoed; the reply carries none.
        ref_id: probe.ref_id.filter(|id| id.len() <= MAX_REF_ID_LEN),
        error,
    })
}

// ---------------------------------------------------------------------------
// Serde helper for Option<[u8; 32]> as MessagePack binary
// ---------------------------------------------------------------------------

/// Serde helper module for `Option<[u8; 32]>` fields that must be encoded as
/// `MessagePack` binary (not arrays of integers).
///
/// Uses `serde_bytes` internally for the `Some` case and handles `None`
/// transparently.
mod byte_array_32_opt {
    use serde::de::Error;
    use serde::{Deserializer, Serializer};

    // serde Serialize signature requires &Option<T>.
    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(arr) => serializer.serialize_bytes(arr),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = serde::Deserialize::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let bytes: [u8; 32] = buf.into_vec().try_into().map_err(|v: Vec<u8>| {
                    D::Error::custom(format!("expected 32 bytes, got {}", v.len()))
                })?;
                Ok(Some(bytes))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// DELETE proof
// ---------------------------------------------------------------------------

/// The one proof a `DELETE` carries (ADR-004 operation 5).
///
/// On the wire it is four optional fields: `blob_id` and `delete_token` for
/// [`Token`](Self::Token), `routing_id` and `write_key` for
/// [`WriteKey`](Self::WriteKey). A decoder refuses a `DELETE` carrying
/// neither pair whole ([`DeleteProofError::Incomplete`], `4002`) and one
/// carrying fields of both pairs ([`DeleteProofError::BothPairs`], `4003`),
/// so no decoded `DELETE` holds a half pair or two proofs.
///
/// `Debug` prints the public half of each pair and `<redacted>` for the
/// `delete_token` or `write_key`. It derives no equality or hash: its
/// `PartialEq` compares the secret half in constant time
/// ([`DeleteToken::same`](scp_protocol::node::delete_claim::DeleteToken::same)),
/// and it has no `Hash`.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "DeleteFields", into = "DeleteFields")]
pub enum DeleteProof {
    /// The token whose hash a PUBLISH of `blob_id` carried as
    /// `delete_token_hash`.
    Token {
        /// The blob to delete.
        blob_id: [u8; 32],
        /// The token the publisher drew for that PUBLISH.
        delete_token: [u8; 32],
    },
    /// The write key of the guarded `routing_id`, which deletes every blob
    /// stored there.
    WriteKey {
        /// The guarded routing id.
        routing_id: [u8; 32],
        /// The key whose hash is the routing id's guard.
        write_key: [u8; 32],
    },
}

/// What `Debug` prints in place of a secret: a `delete_token` or a
/// `write_key`.
const REDACTED: &str = "<redacted>";

/// The `Debug` stand-in for a secret field.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl PartialEq for DeleteProof {
    fn eq(&self, other: &Self) -> bool {
        use scp_protocol::node::delete_claim::DeleteToken;
        // Each secret half is a 32-byte deletion secret, compared through
        // `DeleteToken::same` in constant time; the copies wipe on drop.
        let same_secret = |a: &[u8; 32], b: &[u8; 32]| {
            DeleteToken::from_bytes(*a).same(&DeleteToken::from_bytes(*b))
        };
        match (self, other) {
            (
                Self::Token {
                    blob_id,
                    delete_token,
                },
                Self::Token {
                    blob_id: other_blob,
                    delete_token: other_token,
                },
            ) => same_secret(delete_token, other_token) && blob_id == other_blob,
            (
                Self::WriteKey {
                    routing_id,
                    write_key,
                },
                Self::WriteKey {
                    routing_id: other_routing,
                    write_key: other_key,
                },
            ) => same_secret(write_key, other_key) && routing_id == other_routing,
            _ => false,
        }
    }
}

impl Eq for DeleteProof {}

impl fmt::Debug for DeleteProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token { blob_id, .. } => f
                .debug_struct("Token")
                .field("blob_id", blob_id)
                .field("delete_token", &Redacted)
                .finish(),
            Self::WriteKey { routing_id, .. } => f
                .debug_struct("WriteKey")
                .field("routing_id", routing_id)
                .field("write_key", &Redacted)
                .finish(),
        }
    }
}

impl fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Publish {
                ref_id,
                routing_id,
                recipient_hint,
                lifetime,
                delete_token_hash,
                write_key,
                blob,
            } => {
                let mut s = f.debug_struct("Publish");
                s.field("ref_id", ref_id).field("routing_id", routing_id);
                s.field("recipient_hint", recipient_hint)
                    .field("lifetime", lifetime);
                s.field("delete_token_hash", delete_token_hash);
                s.field("write_key", &write_key.as_ref().map(|_| Redacted));
                s.field("blob", blob).finish()
            }
            Self::Subscribe {
                ref_id,
                routing_id,
                since,
            } => f
                .debug_struct("Subscribe")
                .field("ref_id", ref_id)
                .field("routing_id", routing_id)
                .field("since", since)
                .finish(),
            Self::Unsubscribe { ref_id, routing_id } => f
                .debug_struct("Unsubscribe")
                .field("ref_id", ref_id)
                .field("routing_id", routing_id)
                .finish(),
            Self::Query {
                ref_id,
                routing_id,
                since,
                after_blob,
                limit,
            } => f
                .debug_struct("Query")
                .field("ref_id", ref_id)
                .field("routing_id", routing_id)
                .field("since", since)
                .field("after_blob", after_blob)
                .field("limit", limit)
                .finish(),
            Self::Delete { ref_id, proof } => f
                .debug_struct("Delete")
                .field("ref_id", ref_id)
                .field("proof", proof)
                .finish(),
            Self::Ack { blob_id } => f.debug_struct("Ack").field("blob_id", blob_id).finish(),
            Self::Ping { ts } => f.debug_struct("Ping").field("ts", ts).finish(),
            Self::BridgeRegister {
                ref_id,
                routing_id,
                public_key,
                signature,
                timestamp,
                target_node_hint,
            } => f
                .debug_struct("BridgeRegister")
                .field("ref_id", ref_id)
                .field("routing_id", routing_id)
                .field("public_key", public_key)
                .field("signature", signature)
                .field("timestamp", timestamp)
                .field("target_node_hint", target_node_hint)
                .finish(),
            Self::BridgeSessionOpen {
                ref_id,
                session_id,
                target_routing_id,
            } => session_frame(f, "BridgeSessionOpen", ref_id.as_ref(), *session_id)
                .field("target_routing_id", target_routing_id)
                .finish(),
            // The payload is the peer's; only its length is printed.
            Self::BridgeData {
                ref_id,
                session_id,
                payload,
            } => session_frame(f, "BridgeData", ref_id.as_ref(), *session_id)
                .field("payload_len", &payload.len())
                .finish(),
            Self::BridgeSessionCredit {
                ref_id,
                session_id,
                bytes,
            } => session_frame(f, "BridgeSessionCredit", ref_id.as_ref(), *session_id)
                .field("bytes", bytes)
                .finish(),
            Self::BridgeSessionClose {
                ref_id,
                session_id,
                code,
            } => session_frame(f, "BridgeSessionClose", ref_id.as_ref(), *session_id)
                .field("code", code)
                .finish(),
        }
    }
}

/// A session frame's `Debug` struct, with its `ref` and session ID set.
fn session_frame<'a, 'b>(
    f: &'a mut fmt::Formatter<'b>,
    name: &str,
    ref_id: Option<&String>,
    session_id: u64,
) -> fmt::DebugStruct<'a, 'b> {
    let mut s = f.debug_struct(name);
    s.field("ref_id", &ref_id).field("session_id", &session_id);
    s
}

/// Why a `DELETE`'s four fields name no [`DeleteProof`] (ADR-004 operation
/// 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeleteProofError {
    /// Neither the token pair nor the write-key pair is whole, and no field
    /// of the other pair is present.
    #[error("a DELETE carries blob_id with delete_token, or routing_id with write_key")]
    Incomplete,
    /// Fields of both pairs are present.
    #[error("a DELETE carries fields of one proof only")]
    BothPairs,
}

impl DeleteProofError {
    /// The ADR-004 code a node answers with: `4002` for
    /// [`Incomplete`](Self::Incomplete), `4003` for
    /// [`BothPairs`](Self::BothPairs).
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Incomplete => code::MISSING_FIELD,
            Self::BothPairs => code::INVALID_FIELD,
        }
    }
}

impl DeleteProof {
    /// The proof the four wire fields name.
    ///
    /// # Errors
    ///
    /// [`DeleteProofError::BothPairs`] when fields of both pairs are
    /// present, and [`DeleteProofError::Incomplete`] when neither pair is
    /// whole.
    pub const fn from_fields(
        blob_id: Option<[u8; 32]>,
        delete_token: Option<[u8; 32]>,
        routing_id: Option<[u8; 32]>,
        write_key: Option<[u8; 32]>,
    ) -> Result<Self, DeleteProofError> {
        let token_side = blob_id.is_some() || delete_token.is_some();
        let key_side = routing_id.is_some() || write_key.is_some();
        if token_side && key_side {
            return Err(DeleteProofError::BothPairs);
        }
        match (blob_id, delete_token, routing_id, write_key) {
            (Some(blob_id), Some(delete_token), None, None) => Ok(Self::Token {
                blob_id,
                delete_token,
            }),
            (None, None, Some(routing_id), Some(write_key)) => Ok(Self::WriteKey {
                routing_id,
                write_key,
            }),
            _ => Err(DeleteProofError::Incomplete),
        }
    }
}

/// The four wire fields [`DeleteProof`] maps to; never a public value.
#[derive(Serialize, Deserialize)]
struct DeleteFields {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "byte_array_32_opt"
    )]
    blob_id: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "byte_array_32_opt"
    )]
    delete_token: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "byte_array_32_opt"
    )]
    routing_id: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "byte_array_32_opt"
    )]
    write_key: Option<[u8; 32]>,
}

impl TryFrom<DeleteFields> for DeleteProof {
    type Error = DeleteProofError;

    fn try_from(fields: DeleteFields) -> Result<Self, DeleteProofError> {
        Self::from_fields(
            fields.blob_id,
            fields.delete_token,
            fields.routing_id,
            fields.write_key,
        )
    }
}

impl From<DeleteProof> for DeleteFields {
    fn from(proof: DeleteProof) -> Self {
        match proof {
            DeleteProof::Token {
                blob_id,
                delete_token,
            } => Self {
                blob_id: Some(blob_id),
                delete_token: Some(delete_token),
                routing_id: None,
                write_key: None,
            },
            DeleteProof::WriteKey {
                routing_id,
                write_key,
            } => Self {
                blob_id: None,
                delete_token: None,
                routing_id: Some(routing_id),
                write_key: Some(write_key),
            },
        }
    }
}

/// The proof refusal a `DELETE` that failed to decode carries, if that is
/// why it failed: the frame decodes as a map with `op: "DELETE"` whose four
/// proof fields name no [`DeleteProof`].
fn delete_refusal(bytes: &[u8]) -> Option<RelayProtocolError> {
    #[derive(Deserialize)]
    struct Probe {
        op: String,
        #[serde(rename = "ref", default)]
        ref_id: Option<String>,
        #[serde(flatten)]
        fields: DeleteFields,
    }
    let probe: Probe = rmp_serde::from_slice(bytes).ok()?;
    if probe.op != "DELETE" {
        return None;
    }
    let error = DeleteProof::try_from(probe.fields).err()?;
    Some(RelayProtocolError::DeleteProof {
        // An over-long `ref` is not echoed; the reply carries none.
        ref_id: probe.ref_id.filter(|id| id.len() <= MAX_REF_ID_LEN),
        error,
    })
}

// ---------------------------------------------------------------------------
// EVENT
// ---------------------------------------------------------------------------

/// The two events a node sends (ADR-004 relay-to-client `EVENT`).
///
/// On the wire each is the `type` key and the one field that type carries.
/// A decoder refuses an `EVENT` of another type, and one that lacks its
/// type's field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "EventFields", into = "EventFields")]
pub enum NodeEvent {
    /// `query_complete`: the node sent every BLOB of the QUERY page.
    QueryComplete {
        /// How many BLOBs the node sent for the page.
        count: u32,
    },
    /// `backfill_complete`: the node sent every stored blob a SUBSCRIBE
    /// with `since` asked for.
    BackfillComplete {
        /// The routing id of that subscription.
        routing_id: [u8; 32],
    },
}

/// The wire `type` of [`NodeEvent::QueryComplete`].
const QUERY_COMPLETE: &str = "query_complete";
/// The wire `type` of [`NodeEvent::BackfillComplete`].
const BACKFILL_COMPLETE: &str = "backfill_complete";

/// Why an `EVENT`'s fields name no [`NodeEvent`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum EventError {
    /// The `type` is neither ADR-004 event.
    #[error("unknown EVENT type")]
    UnknownType,
    /// The type's field is absent.
    #[error("the EVENT lacks the field its type carries")]
    MissingField,
}

/// The wire fields [`NodeEvent`] maps to; never a public value.
#[derive(Serialize, Deserialize)]
struct EventFields {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    count: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "byte_array_32_opt"
    )]
    routing_id: Option<[u8; 32]>,
}

impl TryFrom<EventFields> for NodeEvent {
    type Error = EventError;

    fn try_from(fields: EventFields) -> Result<Self, EventError> {
        match fields.event_type.as_str() {
            QUERY_COMPLETE => fields
                .count
                .map(|count| Self::QueryComplete { count })
                .ok_or(EventError::MissingField),
            BACKFILL_COMPLETE => fields
                .routing_id
                .map(|routing_id| Self::BackfillComplete { routing_id })
                .ok_or(EventError::MissingField),
            _ => Err(EventError::UnknownType),
        }
    }
}

impl From<NodeEvent> for EventFields {
    fn from(event: NodeEvent) -> Self {
        match event {
            NodeEvent::QueryComplete { count } => Self {
                event_type: QUERY_COMPLETE.to_owned(),
                count: Some(count),
                routing_id: None,
            },
            NodeEvent::BackfillComplete { routing_id } => Self {
                event_type: BACKFILL_COMPLETE.to_owned(),
                count: None,
                routing_id: Some(routing_id),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// ClientMessage
// ---------------------------------------------------------------------------

/// Client-to-relay operations sent over WebSocket binary frames.
///
/// Each variant maps to a wire-format `MessagePack` map with an `op` field
/// identifying the operation. Serialize with [`ClientMessage::to_bytes`] and
/// deserialize with [`ClientMessage::from_bytes`].
///
/// # Variants
///
/// | Variant | Op | Description |
/// |---------|------|-------------|
/// | [`Publish`](ClientMessage::Publish) | `PUBLISH` | Store a blob for subscribers |
/// | [`Subscribe`](ClientMessage::Subscribe) | `SUBSCRIBE` | Subscribe to a routing ID |
/// | [`Unsubscribe`](ClientMessage::Unsubscribe) | `UNSUBSCRIBE` | Stop receiving blobs |
/// | [`Query`](ClientMessage::Query) | `QUERY` | One-shot query for stored blobs |
/// | [`Delete`](ClientMessage::Delete) | `DELETE` | Request blob deletion |
/// | [`Ack`](ClientMessage::Ack) | `ACK` | Delivery receipt |
/// | [`Ping`](ClientMessage::Ping) | `PING` | Keepalive |
/// | [`BridgeRegister`](ClientMessage::BridgeRegister) | `BRIDGE_REGISTER` | Register a routing ID with a bridge node (section 10.12.4) |
/// | [`BridgeSessionOpen`](ClientMessage::BridgeSessionOpen) | `BRIDGE_SESSION_OPEN` | Open a session to a registered node (section 10.12.4) |
/// | [`BridgeData`](ClientMessage::BridgeData) | `BRIDGE_DATA` | One frame on a session (section 10.12.4) |
/// | [`BridgeSessionCredit`](ClientMessage::BridgeSessionCredit) | `BRIDGE_SESSION_CREDIT` | Grant the bridge payload bytes on a session (section 10.12.4) |
/// | [`BridgeSessionClose`](ClientMessage::BridgeSessionClose) | `BRIDGE_SESSION_CLOSE` | Close a session (section 10.12.4) |
///
/// See ADR-004 in `.docs/adrs/phase-1.md` for the full specification.
///
/// `Debug` prints neither a PUBLISH's `write_key` nor a DELETE's proof
/// secret: each shows as `<redacted>` when present.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum ClientMessage {
    /// Publish a blob to subscribers of a routing ID.
    ///
    /// The relay stores the blob for `blob_ttl` seconds and delivers it to
    /// active subscribers. Returns an `Ok` response with the `blob_id`
    /// (SHA-256 hash of the blob).
    #[serde(rename = "PUBLISH")]
    Publish {
        /// Client-assigned request ID, echoed in the relay response.
        /// Maximum 64 bytes.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Per-context pseudonym for routing (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],

        /// Optional recipient pseudonym for directed delivery (32 bytes).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        recipient_hint: Option<[u8; 32]>,

        /// The shared TTL or retention, on the wire as `blob_ttl` or
        /// `retain: true` (`09-security-model.md` §9.10.12).
        #[serde(flatten)]
        lifetime: BlobLifetime,

        /// `SHA-256("scp-relay-delete-v1:" || blob_id || delete_token)`, the
        /// delete claim the publisher holds the token of (ADR-004 operation
        /// 1, `10-infrastructure-and-self-hosting.md` §10.4 **Deletion is
        /// bound to the publisher**).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        delete_token_hash: Option<[u8; 32]>,

        /// The write key of a guarded routing id (ADR-004 operation 1,
        /// `10-infrastructure-and-self-hosting.md` §10.4 **Identity private
        /// state**).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        write_key: Option<[u8; 32]>,

        /// The opaque blob content. 1--262144 bytes (256 KB).
        /// Bounded to 512 KiB on deserialization to prevent OOM (#347).
        #[serde(with = "scp_protocol::serde_util::serde_bounded_bytes")]
        blob: Vec<u8>,
    },

    /// Subscribe to blobs for a routing ID.
    ///
    /// The relay pushes new blobs via `BLOB` messages. If `since` is provided,
    /// stored blobs newer than that timestamp are backfilled first (oldest-first),
    /// followed by an `EVENT { type: "backfill_complete" }`.
    #[serde(rename = "SUBSCRIBE")]
    Subscribe {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Per-context pseudonym to subscribe to (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],

        /// Optional unix timestamp; backfill stored blobs newer than this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<u64>,
    },

    /// Stop receiving blobs for a routing ID.
    #[serde(rename = "UNSUBSCRIBE")]
    Unsubscribe {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Per-context pseudonym to unsubscribe from (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],
    },

    /// One-shot query for stored blobs matching a routing ID.
    ///
    /// Returns matching blobs as `BLOB` messages, followed by an
    /// `EVENT { type: "query_complete" }`. Does not create a subscription.
    #[serde(rename = "QUERY")]
    Query {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Per-context pseudonym to query (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],

        /// Optional unix timestamp; return only blobs newer than this.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<u64>,

        /// The page-walk cursor: with it, the node returns only the blobs
        /// whose pair (`stored_at`, `blob_id`) sorts strictly after the pair
        /// (`since`, `after_blob`). It requires `since` (ADR-004 operation 4;
        /// `09-security-model.md` §9.7.4.2 R9).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        after_blob: Option<[u8; 32]>,

        /// Maximum number of blobs to return. Default 100, max 1000.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },

    /// Request deletion under one [`DeleteProof`] (ADR-004 operation 5).
    ///
    /// Best-effort: the relay is untrusted and may not comply.
    #[serde(rename = "DELETE")]
    Delete {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The token pair or the write-key pair, on the wire as the four
        /// optional ADR-004 fields.
        #[serde(flatten)]
        proof: DeleteProof,
    },

    /// Delivery acknowledgement (fire-and-forget, no relay response).
    ///
    /// The relay MAY use ACKs from all known subscribers to garbage-collect
    /// blobs before TTL expiry.
    #[serde(rename = "ACK")]
    Ack {
        /// SHA-256 hash identifying the acknowledged blob (32 bytes).
        #[serde(with = "serde_bytes")]
        blob_id: [u8; 32],
    },

    /// Keepalive ping. Client MUST send every 30 seconds.
    ///
    /// The relay responds with `PONG` echoing the timestamp.
    #[serde(rename = "PING")]
    Ping {
        /// Client-chosen timestamp (typically current unix epoch seconds).
        ts: u64,
    },

    /// Register a routing ID for bridge proxying (spec section 10.12.4).
    ///
    /// Sent by a self-hosted relay behind symmetric NAT to a bridge relay.
    /// The self-hosted relay connects outbound to the bridge and registers
    /// its routing ID so the bridge can forward traffic for that ID over
    /// this connection.
    ///
    /// # Authentication (SCP-247)
    ///
    /// The message MUST include an Ed25519 signature proving the sender
    /// owns the DID that maps to the claimed `routing_id`. The signature
    /// covers `"SCP-BRIDGE-REGISTER-V1:" || routing_id || timestamp`
    /// (domain-separated payload: 23-byte prefix + 32-byte routing ID +
    /// 8-byte big-endian timestamp = 63 bytes). The relay responds with
    /// `OK` on success, `ERR` with code `BRIDGE_AUTH_FAILED` (4034) if
    /// authentication fails, or `ERR` with `BRIDGE_NOT_SUPPORTED` (4030)
    /// if bridging is not enabled.
    #[serde(rename = "BRIDGE_REGISTER")]
    BridgeRegister {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The routing ID to register for bridge proxying (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],

        /// Ed25519 public key of the DID owner (32 bytes). The relay derives
        /// the DID string from this key and verifies that
        /// `SHA-256("scp:did:" || did_string) == routing_id` (SCP-247).
        #[serde(with = "serde_bytes")]
        public_key: [u8; 32],

        /// Ed25519 signature over `"SCP-BRIDGE-REGISTER-V1:" || routing_id || timestamp`
        /// (64 bytes). Proves the sender holds the private key for `public_key` (SCP-247).
        #[serde(with = "serde_bytes")]
        signature: [u8; 64],

        /// Unix timestamp (seconds since epoch) included in the signed payload.
        /// Must be within 60 seconds of the server's current time (SCP-247).
        timestamp: u64,

        /// URL hint for reaching this self-hosted node directly
        /// (`10-infrastructure-and-self-hosting.md` §10.12.4).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_node_hint: Option<String>,
    },

    /// A peer opens a session to the self-hosted node registered for
    /// `target_routing_id` (`10-infrastructure-and-self-hosting.md`
    /// §10.12.4 **Opening**).
    ///
    /// The bridge answers `OK` echoing `ref`, or `ERR` `4030`, `4031`,
    /// `4032` or `4003`; it answers `4000` when a registered connection sends
    /// it.
    #[serde(rename = "BRIDGE_SESSION_OPEN")]
    BridgeSessionOpen {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The peer's ID for the session, greater than every session ID it
        /// used on this connection.
        session_id: u64,

        /// The registered routing ID of the self-hosted node.
        #[serde(with = "serde_bytes")]
        target_routing_id: [u8; 32],
    },

    /// One ADR-004 frame on a session, from a peer or from a registered
    /// self-hosted node (§10.12.4 **Data**). The bridge copies `payload`
    /// unchanged to the session's other leg and parses none of it.
    #[serde(rename = "BRIDGE_DATA")]
    BridgeData {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// One ADR-004 frame as one WebSocket message carries it. Bounded to
        /// 512 KiB on deserialization.
        #[serde(with = "scp_protocol::serde_util::serde_bounded_bytes")]
        payload: Vec<u8>,
    },

    /// Grants the bridge `bytes` more payload bytes on a session
    /// (§10.12.4 **Backpressure**).
    #[serde(rename = "BRIDGE_SESSION_CREDIT")]
    BridgeSessionCredit {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// Further payload bytes the bridge may send on the session.
        bytes: u32,
    },

    /// Closes a session with `0` or an ADR-004 error code (§10.12.4
    /// **Closing**).
    #[serde(rename = "BRIDGE_SESSION_CLOSE")]
    BridgeSessionClose {
        /// Client-assigned request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// `0` for an ordinary close, otherwise an ADR-004 error code.
        code: u16,
    },
}

impl ClientMessage {
    /// Serializes this message to `MessagePack` binary format.
    ///
    /// Uses named map representation so that the `op` tag and all field names
    /// are preserved in the wire format.
    ///
    /// # Errors
    ///
    /// Returns [`RelayProtocolError::SerializationFailed`] if serialization
    /// fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RelayProtocolError> {
        rmp_serde::to_vec_named(self)
            .map_err(|e| RelayProtocolError::SerializationFailed(e.to_string()))
    }

    /// Deserializes a `ClientMessage` from `MessagePack` binary format.
    ///
    /// Unknown fields are silently ignored for forward compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`RelayProtocolError::MessageTooLarge`] if `bytes.len()` exceeds
    /// [`MAX_MESSAGE_SIZE`].
    /// Returns [`RelayProtocolError::DeserializationFailed`] if the bytes are
    /// not a valid `MessagePack`-encoded `ClientMessage`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RelayProtocolError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(RelayProtocolError::MessageTooLarge {
                size: bytes.len(),
                max: MAX_MESSAGE_SIZE,
            });
        }
        rmp_serde::from_slice(bytes).map_err(|_| {
            lifetime_refusal(bytes)
                .or_else(|| delete_refusal(bytes))
                .unwrap_or(RelayProtocolError::DeserializationFailed)
        })
    }

    /// Validates this message against protocol constraints.
    ///
    /// Checks:
    /// - `ref_id` length (max 64 bytes)
    /// - `blob` size (1--262144 bytes)
    /// - `limit` range (1--1000)
    ///
    /// A PUBLISH `blob_ttl` needs no check: [`PublishTtl`] holds only an
    /// in-range value.
    ///
    /// # Errors
    ///
    /// Returns [`RelayProtocolError::ValidationFailed`] describing the first
    /// constraint violation found.
    pub fn validate(&self) -> Result<(), RelayProtocolError> {
        match self {
            Self::Publish { ref_id, blob, .. } => {
                validate_ref_id(ref_id)?;
                validate_blob(blob)?;
            }
            Self::Subscribe { ref_id, .. }
            | Self::Unsubscribe { ref_id, .. }
            | Self::Delete { ref_id, .. }
            | Self::BridgeRegister { ref_id, .. }
            | Self::BridgeSessionOpen { ref_id, .. }
            | Self::BridgeSessionCredit { ref_id, .. }
            | Self::BridgeSessionClose { ref_id, .. }
            | Self::BridgeData { ref_id, .. } => {
                validate_ref_id(ref_id)?;
            }
            Self::Query {
                ref_id,
                limit,
                since,
                after_blob,
                ..
            } => {
                validate_ref_id(ref_id)?;
                if after_blob.is_some() && since.is_none() {
                    return Err(RelayProtocolError::ValidationFailed(
                        "after_blob requires since".into(),
                    ));
                }
                if let Some(l) = limit
                    && (*l == 0 || *l > MAX_QUERY_LIMIT)
                {
                    return Err(RelayProtocolError::ValidationFailed(format!(
                        "limit must be 1-{MAX_QUERY_LIMIT}, got {l}"
                    )));
                }
            }
            Self::Ack { .. } | Self::Ping { .. } => {}
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RelayMessage
// ---------------------------------------------------------------------------

/// Relay-to-client operations received over WebSocket binary frames.
///
/// Each variant maps to a wire-format `MessagePack` map with an `op` field
/// identifying the operation. Serialize with [`RelayMessage::to_bytes`] and
/// deserialize with [`RelayMessage::from_bytes`].
///
/// # Variants
///
/// | Variant | Op | Description |
/// |---------|------|-------------|
/// | [`Ok`](RelayMessage::Ok) | `OK` | Success response |
/// | [`Err`](RelayMessage::Err) | `ERR` | Error response with code |
/// | [`Blob`](RelayMessage::Blob) | `BLOB` | Blob delivery |
/// | [`Event`](RelayMessage::Event) | `EVENT` | Protocol event |
/// | [`Pong`](RelayMessage::Pong) | `PONG` | Keepalive response |
/// | [`BridgeSessionOpen`](RelayMessage::BridgeSessionOpen) | `BRIDGE_SESSION_OPEN` | A peer opened a session to a registered node (section 10.12.4) |
/// | [`BridgeData`](RelayMessage::BridgeData) | `BRIDGE_DATA` | One frame on a session (section 10.12.4) |
/// | [`BridgeSessionCredit`](RelayMessage::BridgeSessionCredit) | `BRIDGE_SESSION_CREDIT` | The bridge grants payload bytes on a session (section 10.12.4) |
/// | [`BridgeSessionClose`](RelayMessage::BridgeSessionClose) | `BRIDGE_SESSION_CLOSE` | A session closed (section 10.12.4) |
///
/// See ADR-004 in `.docs/adrs/phase-1.md` for the full specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum RelayMessage {
    /// Success response.
    ///
    /// `blob_id` is present only in response to `PUBLISH` (the SHA-256 hash
    /// of the stored blob).
    #[serde(rename = "OK")]
    Ok {
        /// Echoed client request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Blob identifier (present only for PUBLISH responses).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        blob_id: Option<[u8; 32]>,
    },

    /// Error response with a numeric code and human-readable message.
    ///
    /// The `msg` field is for logging only -- clients MUST NOT parse it.
    /// Use [`code::is_client_error`](crate::code::is_client_error) and
    /// [`code::is_server_error`](crate::code::is_server_error) to
    /// determine retry strategy.
    #[serde(rename = "ERR")]
    Err {
        /// Echoed client request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// Numeric error code (4xxx = client, 5xxx = server).
        code: u16,

        /// Human-readable error description (for logging, not parsing).
        msg: String,
    },

    /// Blob delivery from a subscription, backfill, or query.
    ///
    /// `blob_id` is the SHA-256 hash of `blob` -- clients SHOULD verify.
    #[serde(rename = "BLOB")]
    Blob {
        /// Per-context pseudonym this blob was published to (32 bytes).
        #[serde(with = "serde_bytes")]
        routing_id: [u8; 32],

        /// SHA-256 hash identifying the blob (32 bytes).
        #[serde(with = "serde_bytes")]
        blob_id: [u8; 32],

        /// Optional recipient pseudonym (32 bytes).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "byte_array_32_opt"
        )]
        recipient_hint: Option<[u8; 32]>,

        /// TTL at time of storage (seconds); absent on a retained record,
        /// which carries none (ADR-004, `09-security-model.md` §9.10.12).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob_ttl: Option<u32>,

        /// Unix timestamp when the relay stored the blob.
        stored_at: u64,

        /// The opaque blob content.
        /// Bounded to 512 KiB on deserialization to prevent OOM (#347).
        #[serde(with = "scp_protocol::serde_util::serde_bounded_bytes")]
        blob: Vec<u8>,
    },

    /// Protocol event notification: one of the two ADR-004 events,
    /// [`NodeEvent`].
    #[serde(rename = "EVENT")]
    Event {
        /// Echoed client request ID.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The event, on the wire as its `type` and the field that type
        /// carries.
        #[serde(flatten)]
        event: NodeEvent,
    },

    /// Keepalive response echoing the client's timestamp.
    #[serde(rename = "PONG")]
    Pong {
        /// The timestamp from the client's `PING`.
        ts: u64,
    },

    /// To a registered self-hosted node: a peer opened a session to
    /// `target_routing_id` (`10-infrastructure-and-self-hosting.md`
    /// §10.12.4 **Opening**, **Caps**).
    #[serde(rename = "BRIDGE_SESSION_OPEN")]
    BridgeSessionOpen {
        /// Request ID; the bridge sets none.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The bridge's ID for the session on this connection, greater than
        /// every session ID it used on this connection.
        session_id: u64,

        /// The registered routing ID the peer named.
        #[serde(with = "serde_bytes")]
        target_routing_id: [u8; 32],

        /// Equal for the sessions of one source prefix on this connection
        /// (§10.12.4 **Source tag**).
        #[serde(with = "serde_bytes")]
        source_tag: [u8; 16],
    },

    /// One ADR-004 frame the session's other end sent, unchanged
    /// (§10.12.4 **Data**).
    #[serde(rename = "BRIDGE_DATA")]
    BridgeData {
        /// Request ID; the bridge sets none.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// The frame the other end sent. Bounded to 512 KiB on
        /// deserialization.
        #[serde(with = "scp_protocol::serde_util::serde_bounded_bytes")]
        payload: Vec<u8>,
    },

    /// The bridge grants `bytes` more payload bytes on a session
    /// (§10.12.4 **Backpressure**).
    #[serde(rename = "BRIDGE_SESSION_CREDIT")]
    BridgeSessionCredit {
        /// Request ID; the bridge sets none.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// Further payload bytes the receiver of this frame may send.
        bytes: u32,
    },

    /// The session closed: the code the other end sent, `0` on the peer's
    /// disconnect, `4032` when the registered connection closed, or `4010`
    /// or `4035` when the bridge closed it (§10.12.4 **Closing**).
    #[serde(rename = "BRIDGE_SESSION_CLOSE")]
    BridgeSessionClose {
        /// Request ID; the bridge sets none.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        ref_id: Option<String>,

        /// The session on this connection.
        session_id: u64,

        /// `0` or an ADR-004 error code.
        code: u16,
    },
}

impl RelayMessage {
    /// Serializes this message to `MessagePack` binary format.
    ///
    /// Uses named map representation so that the `op` tag and all field names
    /// are preserved in the wire format.
    ///
    /// # Errors
    ///
    /// Returns [`RelayProtocolError::SerializationFailed`] if serialization
    /// fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RelayProtocolError> {
        rmp_serde::to_vec_named(self)
            .map_err(|e| RelayProtocolError::SerializationFailed(e.to_string()))
    }

    /// Deserializes a `RelayMessage` from `MessagePack` binary format.
    ///
    /// Unknown fields are silently ignored for forward compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`RelayProtocolError::MessageTooLarge`] if `bytes.len()` exceeds
    /// [`MAX_MESSAGE_SIZE`].
    /// Returns [`RelayProtocolError::DeserializationFailed`] if the bytes are
    /// not a valid `MessagePack`-encoded `RelayMessage`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RelayProtocolError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(RelayProtocolError::MessageTooLarge {
                size: bytes.len(),
                max: MAX_MESSAGE_SIZE,
            });
        }
        rmp_serde::from_slice(bytes).map_err(|_| RelayProtocolError::DeserializationFailed)
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validates a `ref_id` value against the maximum length constraint.
#[allow(clippy::ref_option)]
fn validate_ref_id(ref_id: &Option<String>) -> Result<(), RelayProtocolError> {
    if let Some(id) = ref_id
        && id.len() > MAX_REF_ID_LEN
    {
        return Err(RelayProtocolError::ValidationFailed(format!(
            "ref_id must be at most {MAX_REF_ID_LEN} bytes, got {}",
            id.len()
        )));
    }
    Ok(())
}

/// Validates a blob payload against the allowed size range.
fn validate_blob(blob: &[u8]) -> Result<(), RelayProtocolError> {
    if blob.is_empty() || blob.len() > MAX_BLOB_SIZE {
        return Err(RelayProtocolError::ValidationFailed(format!(
            "blob must be 1-{MAX_BLOB_SIZE} bytes, got {}",
            blob.len()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A member's MLS-message TTL is the relay maximum
    /// (`09-security-model.md` §9.10.2 "Blob TTL by message type"), and a
    /// PUBLISH carrying it passes the decode-side TTL bound.
    #[test]
    fn app_data_blob_ttl_is_the_relay_maximum_and_decodes() {
        let ttl = scp_protocol::envelope::outer::DEFAULT_APP_DATA_BLOB_TTL_SECS;
        assert_eq!(ttl, MAX_BLOB_TTL);
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0xAA; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::new(ttl).unwrap()),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        let decoded = ClientMessage::from_bytes(&msg.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded, msg);
    }

    // -----------------------------------------------------------------------
    // ClientMessage roundtrip tests
    // -----------------------------------------------------------------------

    #[test]
    fn publish_roundtrip() {
        let msg = ClientMessage::Publish {
            ref_id: Some("req-1".to_string()),
            routing_id: [0xAA; 32],
            recipient_hint: Some([0xBB; 32]),
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<3600>()),
            blob: vec![0x01, 0x02, 0x03],
            delete_token_hash: None,
            write_key: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn publish_no_optional_fields_roundtrip() {
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0xCC; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<1>()),
            blob: vec![0xFF],
            delete_token_hash: None,
            write_key: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn subscribe_roundtrip() {
        let msg = ClientMessage::Subscribe {
            ref_id: Some("sub-1".to_string()),
            routing_id: [0x11; 32],
            since: Some(1_700_000_000),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn subscribe_no_since_roundtrip() {
        let msg = ClientMessage::Subscribe {
            ref_id: None,
            routing_id: [0x22; 32],
            since: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn unsubscribe_roundtrip() {
        let msg = ClientMessage::Unsubscribe {
            ref_id: Some("unsub-1".to_string()),
            routing_id: [0x33; 32],
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn query_roundtrip() {
        let msg = ClientMessage::Query {
            ref_id: Some("q-1".to_string()),
            routing_id: [0x44; 32],
            since: Some(1_000_000),
            after_blob: None,
            limit: Some(500),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn query_no_optional_fields_roundtrip() {
        let msg = ClientMessage::Query {
            ref_id: None,
            routing_id: [0x55; 32],
            since: None,
            after_blob: None,
            limit: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn delete_roundtrip() {
        let msg = ClientMessage::Delete {
            ref_id: Some("del-1".to_string()),
            proof: DeleteProof::Token {
                blob_id: [0x66; 32],
                delete_token: [0x67; 32],
            },
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn ack_roundtrip() {
        let msg = ClientMessage::Ack {
            blob_id: [0x77; 32],
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn ping_roundtrip() {
        let msg = ClientMessage::Ping { ts: 1_700_000_000 };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn bridge_register_roundtrip() {
        let msg = ClientMessage::BridgeRegister {
            ref_id: Some("br-1".to_string()),
            routing_id: [0xBB; 32],
            public_key: [0xAA; 32],
            signature: [0xCC; 64],
            timestamp: 1_700_000_000,
            target_node_hint: Some("ws://192.168.1.1:9000/scp/v1".to_string()),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn bridge_register_no_optional_fields_roundtrip() {
        let msg = ClientMessage::BridgeRegister {
            ref_id: None,
            routing_id: [0xCC; 32],
            public_key: [0xDD; 32],
            signature: [0xEE; 64],
            timestamp: 1_700_000_000,
            target_node_hint: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    /// The wire map of `bytes`, keyed by field name.
    fn wire_map(bytes: &[u8]) -> std::collections::BTreeMap<String, rmpv::Value> {
        rmp_serde::from_slice(bytes).unwrap()
    }

    /// The field names of `map`, sorted.
    fn field_names(map: &std::collections::BTreeMap<String, rmpv::Value>) -> Vec<&str> {
        map.keys().map(String::as_str).collect()
    }

    /// Each session frame a peer or a registered node sends round-trips, and
    /// its wire map carries exactly the §10.12.4 field names, with
    /// `session_id`, `bytes` and `code` as integers, `target_routing_id` as
    /// `bin32` and `payload` as `bin` (`10-infrastructure-and-self-hosting.md`
    /// §10.12.4 **Sessions**, ADR-004 client frame table).
    #[test]
    fn client_session_frames_pin_their_field_names_and_types() {
        let open = ClientMessage::BridgeSessionOpen {
            ref_id: Some("o".into()),
            session_id: 7,
            target_routing_id: [0xDD; 32],
        };
        let data = ClientMessage::BridgeData {
            ref_id: Some("d".into()),
            session_id: 7,
            payload: vec![0xDE, 0xAD],
        };
        let credit = ClientMessage::BridgeSessionCredit {
            ref_id: Some("c".into()),
            session_id: 7,
            bytes: 263_168,
        };
        let close = ClientMessage::BridgeSessionClose {
            ref_id: Some("x".into()),
            session_id: 7,
            code: 4035,
        };
        for (msg, op, fields) in [
            (
                &open,
                "BRIDGE_SESSION_OPEN",
                vec!["op", "ref", "session_id", "target_routing_id"],
            ),
            (
                &data,
                "BRIDGE_DATA",
                vec!["op", "payload", "ref", "session_id"],
            ),
            (
                &credit,
                "BRIDGE_SESSION_CREDIT",
                vec!["bytes", "op", "ref", "session_id"],
            ),
            (
                &close,
                "BRIDGE_SESSION_CLOSE",
                vec!["code", "op", "ref", "session_id"],
            ),
        ] {
            let bytes = msg.to_bytes().unwrap();
            assert_eq!(&ClientMessage::from_bytes(&bytes).unwrap(), msg);
            let map = wire_map(&bytes);
            assert_eq!(field_names(&map), fields, "{op}");
            assert_eq!(map["op"].as_str(), Some(op));
            assert_eq!(map["session_id"].as_u64(), Some(7), "{op}");
        }
        let map = wire_map(&open.to_bytes().unwrap());
        assert_eq!(map["target_routing_id"].as_slice(), Some(&[0xDD; 32][..]));
        let map = wire_map(&data.to_bytes().unwrap());
        assert_eq!(map["payload"].as_slice(), Some(&[0xDE, 0xAD][..]));
        let map = wire_map(&credit.to_bytes().unwrap());
        assert_eq!(map["bytes"].as_u64(), Some(263_168));
        let map = wire_map(&close.to_bytes().unwrap());
        assert_eq!(map["code"].as_u64(), Some(4035));
    }

    /// A session frame without `ref` carries no `ref` key, and decodes.
    #[test]
    fn session_frames_carry_ref_only_when_set() {
        let msg = ClientMessage::BridgeSessionCredit {
            ref_id: None,
            session_id: 1,
            bytes: 1,
        };
        let bytes = msg.to_bytes().unwrap();
        assert!(!wire_map(&bytes).contains_key("ref"));
        assert_eq!(ClientMessage::from_bytes(&bytes).unwrap(), msg);
    }

    // -----------------------------------------------------------------------
    // RelayMessage roundtrip tests
    // -----------------------------------------------------------------------

    #[test]
    fn ok_with_blob_id_roundtrip() {
        let msg = RelayMessage::Ok {
            ref_id: Some("req-1".to_string()),
            blob_id: Some([0xAA; 32]),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn ok_without_blob_id_roundtrip() {
        let msg = RelayMessage::Ok {
            ref_id: Some("sub-1".to_string()),
            blob_id: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn ok_no_optional_fields_roundtrip() {
        let msg = RelayMessage::Ok {
            ref_id: None,
            blob_id: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn err_roundtrip() {
        let msg = RelayMessage::Err {
            ref_id: Some("req-2".to_string()),
            code: 4010,
            msg: "blob exceeds maximum size".to_string(),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn err_no_ref_roundtrip() {
        let msg = RelayMessage::Err {
            ref_id: None,
            code: 5000,
            msg: "internal error".to_string(),
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn blob_roundtrip() {
        let msg = RelayMessage::Blob {
            routing_id: [0x11; 32],
            blob_id: [0x22; 32],
            recipient_hint: Some([0x33; 32]),
            blob_ttl: Some(7200),
            stored_at: 1_700_000_000,
            blob: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn blob_no_recipient_hint_roundtrip() {
        let msg = RelayMessage::Blob {
            routing_id: [0x44; 32],
            blob_id: [0x55; 32],
            recipient_hint: None,
            blob_ttl: Some(60),
            stored_at: 1_700_000_001,
            blob: vec![0x01],
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn event_roundtrip() {
        let msg = RelayMessage::Event {
            ref_id: Some("sub-1".to_string()),
            event: NodeEvent::BackfillComplete {
                routing_id: [0x11; 32],
            },
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn event_query_complete_roundtrip() {
        let msg = RelayMessage::Event {
            ref_id: Some("q-1".to_string()),
            event: NodeEvent::QueryComplete { count: 7 },
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    #[test]
    fn pong_roundtrip() {
        let msg = RelayMessage::Pong { ts: 1_700_000_000 };

        let bytes = msg.to_bytes().unwrap();
        let restored = RelayMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    /// Each session frame the bridge sends round-trips, and its wire map
    /// carries exactly the §10.12.4 field names; the bridge's
    /// `BRIDGE_SESSION_OPEN` carries `source_tag` as `bin16`.
    #[test]
    fn bridge_session_frames_pin_their_field_names_and_types() {
        let open = RelayMessage::BridgeSessionOpen {
            ref_id: Some("o".into()),
            session_id: 9,
            target_routing_id: [0xEE; 32],
            source_tag: [0x5A; 16],
        };
        let data = RelayMessage::BridgeData {
            ref_id: Some("d".into()),
            session_id: 9,
            payload: vec![0x01, 0x02, 0x03, 0x04],
        };
        let credit = RelayMessage::BridgeSessionCredit {
            ref_id: Some("c".into()),
            session_id: 9,
            bytes: 5,
        };
        let close = RelayMessage::BridgeSessionClose {
            ref_id: Some("x".into()),
            session_id: 9,
            code: 4032,
        };
        for (msg, op, fields) in [
            (
                &open,
                "BRIDGE_SESSION_OPEN",
                vec!["op", "ref", "session_id", "source_tag", "target_routing_id"],
            ),
            (
                &data,
                "BRIDGE_DATA",
                vec!["op", "payload", "ref", "session_id"],
            ),
            (
                &credit,
                "BRIDGE_SESSION_CREDIT",
                vec!["bytes", "op", "ref", "session_id"],
            ),
            (
                &close,
                "BRIDGE_SESSION_CLOSE",
                vec!["code", "op", "ref", "session_id"],
            ),
        ] {
            let bytes = msg.to_bytes().unwrap();
            assert_eq!(&RelayMessage::from_bytes(&bytes).unwrap(), msg);
            let map = wire_map(&bytes);
            assert_eq!(field_names(&map), fields, "{op}");
            assert_eq!(map["op"].as_str(), Some(op));
            assert_eq!(map["session_id"].as_u64(), Some(9), "{op}");
        }
        let map = wire_map(&open.to_bytes().unwrap());
        assert_eq!(map["source_tag"].as_slice(), Some(&[0x5A; 16][..]));
        assert_eq!(map["target_routing_id"].as_slice(), Some(&[0xEE; 32][..]));
        let map = wire_map(&data.to_bytes().unwrap());
        assert_eq!(map["payload"].as_slice(), Some(&[1, 2, 3, 4][..]));
        let map = wire_map(&credit.to_bytes().unwrap());
        assert_eq!(map["bytes"].as_u64(), Some(5));
        let map = wire_map(&close.to_bytes().unwrap());
        assert_eq!(map["code"].as_u64(), Some(4032));
    }

    /// A `source_tag` of another length does not decode.
    #[test]
    fn a_source_tag_of_another_length_does_not_decode() {
        let mut map = wire_map(
            &RelayMessage::BridgeSessionOpen {
                ref_id: None,
                session_id: 1,
                target_routing_id: [0; 32],
                source_tag: [0; 16],
            }
            .to_bytes()
            .unwrap(),
        );
        map.insert("source_tag".into(), rmpv::Value::Binary(vec![0; 15]));
        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        assert!(RelayMessage::from_bytes(&bytes).is_err());
    }

    // -----------------------------------------------------------------------
    // Binary encoding verification
    // -----------------------------------------------------------------------

    #[test]
    fn routing_id_serialized_as_binary_not_array() {
        // When serialized via serde_bytes, [u8; 32] should produce a
        // MessagePack bin header, not an array of 32 integers.
        // Test with Subscribe which has a routing_id field.
        let msg = ClientMessage::Subscribe {
            ref_id: None,
            routing_id: [0xAA; 32],
            since: None,
        };
        let bytes = msg.to_bytes().unwrap();

        // The serialized bytes should contain the raw 0xAA bytes as a binary
        // blob. MessagePack bin32 header is 0xC6, bin8 is 0xC4. For 32 bytes,
        // rmp-serde uses bin8 (0xC4, length=0x20).
        // Verify the 32-byte sequence exists contiguously in the output.
        let needle = [0xAA; 32];
        let found = bytes.windows(32).any(|window| window == needle);
        assert!(
            found,
            "routing_id bytes should appear contiguously as binary"
        );

        // Also verify that the deserialized message matches.
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
    }

    // -----------------------------------------------------------------------
    // Forward compatibility (unknown fields ignored)
    // -----------------------------------------------------------------------

    #[test]
    fn unknown_fields_ignored_on_deserialization() {
        // Serialize a PING message, then manually inject an unknown field
        // and verify deserialization still succeeds.
        // Build a MessagePack map with op=PING, ts=42, and unknown="ignored".
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("PING".into()));
        map.insert("ts".to_string(), rmpv::Value::Integer(42.into()));
        map.insert(
            "unknown_field".to_string(),
            rmpv::Value::String("should be ignored".into()),
        );

        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        let msg = ClientMessage::from_bytes(&bytes).unwrap();

        assert_eq!(msg, ClientMessage::Ping { ts: 42 });
    }

    #[test]
    fn unknown_fields_ignored_on_relay_message() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("PONG".into()));
        map.insert("ts".to_string(), rmpv::Value::Integer(99.into()));
        map.insert("extra".to_string(), rmpv::Value::Boolean(true));

        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        let msg = RelayMessage::from_bytes(&bytes).unwrap();

        assert_eq!(msg, RelayMessage::Pong { ts: 99 });
    }

    // -----------------------------------------------------------------------
    // PUBLISH lifetime (09-security-model.md §9.10.12)
    // -----------------------------------------------------------------------

    /// A PUBLISH map with the given lifetime keys, as a peer would send it.
    fn raw_publish(retain: Option<rmpv::Value>, blob_ttl: Option<u32>) -> Vec<u8> {
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("PUBLISH".into()));
        map.insert("ref".to_string(), rmpv::Value::String("life-1".into()));
        map.insert("routing_id".to_string(), rmpv::Value::Binary(vec![7; 32]));
        map.insert("blob".to_string(), rmpv::Value::Binary(vec![1, 2, 3]));
        if let Some(retain) = retain {
            map.insert("retain".to_string(), retain);
        }
        if let Some(ttl) = blob_ttl {
            map.insert("blob_ttl".to_string(), rmpv::Value::Integer(ttl.into()));
        }
        rmp_serde::to_vec_named(&map).unwrap()
    }

    /// The keys an encoded message carries.
    fn keys(bytes: &[u8]) -> Vec<String> {
        let value: rmpv::Value = rmp_serde::from_slice(bytes).unwrap();
        let mut keys: Vec<String> = value
            .as_map()
            .unwrap()
            .iter()
            .map(|(key, _)| key.as_str().unwrap().to_owned())
            .collect();
        keys.sort();
        keys
    }

    fn publish(lifetime: BlobLifetime) -> ClientMessage {
        ClientMessage::Publish {
            ref_id: None,
            routing_id: [7; 32],
            recipient_hint: None,
            lifetime,
            blob: vec![1, 2, 3],
            delete_token_hash: None,
            write_key: None,
        }
    }

    #[test]
    fn each_lifetime_encodes_as_its_one_section_9_10_12_key() {
        let retained = publish(BlobLifetime::Retained).to_bytes().unwrap();
        let keys_retained = keys(&retained);
        assert!(keys_retained.contains(&"retain".to_string()));
        assert!(!keys_retained.contains(&"blob_ttl".to_string()));
        assert_eq!(
            ClientMessage::from_bytes(&retained).unwrap(),
            publish(BlobLifetime::Retained)
        );

        let ttl = publish(BlobLifetime::Ttl(PublishTtl::of::<60>()))
            .to_bytes()
            .unwrap();
        let keys_ttl = keys(&ttl);
        assert!(keys_ttl.contains(&"blob_ttl".to_string()));
        assert!(!keys_ttl.contains(&"retain".to_string()));
        assert_eq!(
            ClientMessage::from_bytes(&ttl).unwrap(),
            publish(BlobLifetime::Ttl(PublishTtl::of::<60>()))
        );
    }

    #[test]
    fn decoding_refuses_every_lifetime_combination_section_9_10_12_forbids() {
        let cases = [
            (
                raw_publish(Some(rmpv::Value::Boolean(true)), Some(60)),
                LifetimeError::Both,
                code::INVALID_FIELD,
            ),
            (
                raw_publish(None, None),
                LifetimeError::Neither,
                code::MISSING_FIELD,
            ),
            (
                raw_publish(Some(rmpv::Value::Boolean(false)), None),
                LifetimeError::RetainFalse,
                code::INVALID_FIELD,
            ),
            (
                raw_publish(Some(rmpv::Value::Boolean(false)), Some(60)),
                LifetimeError::RetainFalse,
                code::INVALID_FIELD,
            ),
            (
                raw_publish(None, Some(MAX_BLOB_TTL + 1)),
                LifetimeError::TtlOutOfRange(MAX_BLOB_TTL + 1),
                code::TTL_TOO_LONG,
            ),
            (
                raw_publish(None, Some(0)),
                LifetimeError::TtlOutOfRange(0),
                code::TTL_TOO_LONG,
            ),
        ];
        for (bytes, expected, expected_code) in cases {
            let err = ClientMessage::from_bytes(&bytes).unwrap_err();
            let RelayProtocolError::Lifetime { ref_id, error } = &err else {
                panic!("expected a lifetime refusal, got {err:?}");
            };
            assert_eq!(*error, expected);
            assert_eq!(ref_id.as_deref(), Some("life-1"));
            assert_eq!(err.code(), expected_code);
        }
    }

    #[test]
    fn decoding_accepts_each_lifetime_section_9_10_12_allows() {
        let retained = raw_publish(Some(rmpv::Value::Boolean(true)), None);
        assert!(matches!(
            ClientMessage::from_bytes(&retained).unwrap(),
            ClientMessage::Publish {
                lifetime: BlobLifetime::Retained,
                ..
            }
        ));
        for ttl in [MIN_BLOB_TTL, MAX_BLOB_TTL] {
            assert!(matches!(
                ClientMessage::from_bytes(&raw_publish(None, Some(ttl))).unwrap(),
                ClientMessage::Publish {
                    lifetime: BlobLifetime::Ttl(t),
                    ..
                } if t.secs() == ttl
            ));
        }
    }

    /// A decode failure carries no text from the frame: an unknown tag that
    /// holds a newline and a terminal escape reaches no error text, from
    /// either decoder.
    #[test]
    fn a_decode_failure_quotes_no_byte_of_the_frame() {
        let tag = "EVIL\nLINE\u{1b}[31m";
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String(tag.into()));
        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        for text in [
            RelayMessage::from_bytes(&bytes).unwrap_err().to_string(),
            ClientMessage::from_bytes(&bytes).unwrap_err().to_string(),
            format!("{:?}", RelayMessage::from_bytes(&bytes).unwrap_err()),
        ] {
            assert!(!text.contains("EVIL"), "{text}");
            assert!(!text.contains('\n'), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
    }

    #[test]
    fn a_malformed_frame_of_any_other_cause_stays_invalid_message() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("PUBLISH".into()));
        map.insert("blob_ttl".to_string(), rmpv::Value::Integer(60.into()));
        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        let err = ClientMessage::from_bytes(&bytes).unwrap_err();
        assert!(matches!(err, RelayProtocolError::DeserializationFailed));
        assert_eq!(err.code(), code::INVALID_MESSAGE);
        assert_eq!(err.ref_id(), None);
    }

    #[test]
    fn an_over_long_ref_is_not_echoed_on_a_lifetime_refusal() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("PUBLISH".into()));
        map.insert(
            "ref".to_string(),
            rmpv::Value::String("r".repeat(MAX_REF_ID_LEN + 1).into()),
        );
        map.insert("routing_id".to_string(), rmpv::Value::Binary(vec![7; 32]));
        map.insert("blob".to_string(), rmpv::Value::Binary(vec![1]));
        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        let err = ClientMessage::from_bytes(&bytes).unwrap_err();
        assert!(matches!(
            err,
            RelayProtocolError::Lifetime {
                ref_id: None,
                error: LifetimeError::Neither
            }
        ));
    }

    // -----------------------------------------------------------------------
    // Validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn validate_publish_valid() {
        let msg = ClientMessage::Publish {
            ref_id: Some("ok".to_string()),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<3600>()),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_publish_blob_too_large() {
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![0x00; MAX_BLOB_SIZE + 1],
            delete_token_hash: None,
            write_key: None,
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("blob must be"));
    }

    #[test]
    fn validate_publish_blob_empty() {
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![],
            delete_token_hash: None,
            write_key: None,
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("blob must be"));
    }

    /// The one fallible constructor refuses each value just outside the
    /// §9.10.12 range with `4011`, accepts both bounds, and is the path
    /// `TryFrom` and decoding take.
    #[test]
    fn publish_ttl_refuses_each_side_of_the_range_and_accepts_both_bounds() {
        for secs in [0, MAX_BLOB_TTL + 1] {
            let err = PublishTtl::new(secs).unwrap_err();
            assert_eq!(err, LifetimeError::TtlOutOfRange(secs));
            assert_eq!(err.code(), code::TTL_TOO_LONG);
            assert_eq!(PublishTtl::try_from(secs), Err(err));
            let wire = rmp_serde::to_vec(&secs).unwrap();
            assert!(
                rmp_serde::from_slice::<PublishTtl>(&wire).is_err(),
                "{secs}"
            );
        }
        for secs in [MIN_BLOB_TTL, MAX_BLOB_TTL] {
            assert_eq!(PublishTtl::new(secs).map(PublishTtl::secs), Ok(secs));
            let wire = rmp_serde::to_vec(&secs).unwrap();
            assert_eq!(
                rmp_serde::from_slice::<PublishTtl>(&wire).unwrap().secs(),
                secs
            );
        }
        assert_eq!(PublishTtl::MIN.secs(), MIN_BLOB_TTL);
        assert_eq!(PublishTtl::MAX.secs(), MAX_BLOB_TTL);
    }

    #[test]
    fn validate_publish_ttl_boundary_values() {
        // Minimum valid TTL
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::MIN),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        assert!(msg.validate().is_ok());

        // Maximum valid TTL
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::MAX),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_publish_ref_id_too_long() {
        let msg = ClientMessage::Publish {
            ref_id: Some("x".repeat(MAX_REF_ID_LEN + 1)),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("ref_id"));
    }

    #[test]
    fn validate_publish_ref_id_at_max_length() {
        let msg = ClientMessage::Publish {
            ref_id: Some("x".repeat(MAX_REF_ID_LEN)),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_query_limit_too_high() {
        let msg = ClientMessage::Query {
            ref_id: None,
            routing_id: [0x00; 32],
            since: None,
            after_blob: None,
            limit: Some(MAX_QUERY_LIMIT + 1),
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("limit"));
    }

    #[test]
    fn validate_query_limit_zero() {
        let msg = ClientMessage::Query {
            ref_id: None,
            routing_id: [0x00; 32],
            since: None,
            after_blob: None,
            limit: Some(0),
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("limit"));
    }

    #[test]
    fn validate_query_limit_at_max() {
        let msg = ClientMessage::Query {
            ref_id: None,
            routing_id: [0x00; 32],
            since: None,
            after_blob: None,
            limit: Some(MAX_QUERY_LIMIT),
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_query_limit_none_is_valid() {
        let msg = ClientMessage::Query {
            ref_id: None,
            routing_id: [0x00; 32],
            since: None,
            after_blob: None,
            limit: None,
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_subscribe_ref_id_too_long() {
        let msg = ClientMessage::Subscribe {
            ref_id: Some("x".repeat(MAX_REF_ID_LEN + 1)),
            routing_id: [0x00; 32],
            since: None,
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("ref_id"));
    }

    #[test]
    fn validate_ack_always_valid() {
        let msg = ClientMessage::Ack {
            blob_id: [0x00; 32],
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_ping_always_valid() {
        let msg = ClientMessage::Ping { ts: 0 };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_bridge_register_valid() {
        let msg = ClientMessage::BridgeRegister {
            ref_id: Some("br-1".to_string()),
            routing_id: [0x00; 32],
            public_key: [0xAA; 32],
            signature: [0xBB; 64],
            timestamp: 1_700_000_000,
            target_node_hint: Some("ws://192.168.1.1:9000/scp/v1".to_string()),
        };
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn validate_bridge_register_ref_id_too_long() {
        let msg = ClientMessage::BridgeRegister {
            ref_id: Some("x".repeat(MAX_REF_ID_LEN + 1)),
            routing_id: [0x00; 32],
            public_key: [0xAA; 32],
            signature: [0xBB; 64],
            timestamp: 1_700_000_000,
            target_node_hint: None,
        };
        let err = msg.validate().unwrap_err();
        assert!(err.to_string().contains("ref_id"));
    }

    /// The bridge, not the decoder, bounds a payload: `validate` admits a
    /// payload past `MAX_BLOB_SIZE`, which the bridge answers by closing the
    /// session with `4010` (§10.12.4 **Data**).
    #[test]
    fn validate_leaves_the_payload_bound_to_the_bridge() {
        let msg = ClientMessage::BridgeData {
            ref_id: None,
            session_id: 0,
            payload: vec![0x00; MAX_BLOB_SIZE + 1],
        };
        assert!(msg.validate().is_ok());
    }

    // -----------------------------------------------------------------------
    // Op field serialization
    // -----------------------------------------------------------------------

    #[test]
    fn client_message_op_field_is_string() {
        // Verify the "op" field appears in the serialized bytes as a
        // MessagePack string, not an integer.
        let msg = ClientMessage::Ping { ts: 1 };
        let bytes = msg.to_bytes().unwrap();

        // Deserialize to a generic map and check the op field.
        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();
        let op = map.get("op").unwrap();
        assert_eq!(op.as_str(), Some("PING"));
    }

    #[test]
    fn relay_message_op_field_is_string() {
        let msg = RelayMessage::Pong { ts: 1 };
        let bytes = msg.to_bytes().unwrap();

        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();
        let op = map.get("op").unwrap();
        assert_eq!(op.as_str(), Some("PONG"));
    }

    #[test]
    fn all_client_ops_have_correct_names() {
        let cases: Vec<(ClientMessage, &str)> = vec![
            (
                ClientMessage::Publish {
                    ref_id: None,
                    routing_id: [0; 32],
                    recipient_hint: None,
                    lifetime: BlobLifetime::Ttl(PublishTtl::of::<1>()),
                    blob: vec![0x01],
                    delete_token_hash: None,
                    write_key: None,
                },
                "PUBLISH",
            ),
            (
                ClientMessage::Subscribe {
                    ref_id: None,
                    routing_id: [0; 32],
                    since: None,
                },
                "SUBSCRIBE",
            ),
            (
                ClientMessage::Unsubscribe {
                    ref_id: None,
                    routing_id: [0; 32],
                },
                "UNSUBSCRIBE",
            ),
            (
                ClientMessage::Query {
                    ref_id: None,
                    routing_id: [0; 32],
                    since: None,
                    after_blob: None,
                    limit: None,
                },
                "QUERY",
            ),
            (
                ClientMessage::Delete {
                    ref_id: None,
                    proof: DeleteProof::Token {
                        blob_id: [0; 32],
                        delete_token: [0; 32],
                    },
                },
                "DELETE",
            ),
            (ClientMessage::Ack { blob_id: [0; 32] }, "ACK"),
            (ClientMessage::Ping { ts: 0 }, "PING"),
            (
                ClientMessage::BridgeRegister {
                    ref_id: None,
                    routing_id: [0; 32],
                    public_key: [0; 32],
                    signature: [0; 64],
                    timestamp: 0,
                    target_node_hint: None,
                },
                "BRIDGE_REGISTER",
            ),
            (
                ClientMessage::BridgeSessionOpen {
                    ref_id: None,
                    session_id: 0,
                    target_routing_id: [0; 32],
                },
                "BRIDGE_SESSION_OPEN",
            ),
            (
                ClientMessage::BridgeData {
                    ref_id: None,
                    session_id: 0,
                    payload: vec![0x01],
                },
                "BRIDGE_DATA",
            ),
            (
                ClientMessage::BridgeSessionCredit {
                    ref_id: None,
                    session_id: 0,
                    bytes: 1,
                },
                "BRIDGE_SESSION_CREDIT",
            ),
            (
                ClientMessage::BridgeSessionClose {
                    ref_id: None,
                    session_id: 0,
                    code: 0,
                },
                "BRIDGE_SESSION_CLOSE",
            ),
        ];
        assert_client_ops(cases);
    }

    /// Each message's wire map names its op as `expected_op`.
    fn assert_client_ops(cases: Vec<(ClientMessage, &str)>) {
        for (msg, expected_op) in cases {
            let bytes = msg.to_bytes().unwrap();
            let map = wire_map(&bytes);
            let op = map.get("op").unwrap().as_str().unwrap();
            assert_eq!(op, expected_op, "wrong op for {msg:?}");
        }
    }

    #[test]
    fn all_relay_ops_have_correct_names() {
        let cases: Vec<(RelayMessage, &str)> = vec![
            (
                RelayMessage::Ok {
                    ref_id: None,
                    blob_id: None,
                },
                "OK",
            ),
            (
                RelayMessage::Err {
                    ref_id: None,
                    code: 4000,
                    msg: "test".to_string(),
                },
                "ERR",
            ),
            (
                RelayMessage::Blob {
                    routing_id: [0; 32],
                    blob_id: [0; 32],
                    recipient_hint: None,
                    blob_ttl: Some(1),
                    stored_at: 0,
                    blob: vec![0x01],
                },
                "BLOB",
            ),
            (
                RelayMessage::Event {
                    ref_id: None,
                    event: NodeEvent::QueryComplete { count: 0 },
                },
                "EVENT",
            ),
            (RelayMessage::Pong { ts: 0 }, "PONG"),
            (
                RelayMessage::BridgeSessionOpen {
                    ref_id: None,
                    session_id: 0,
                    target_routing_id: [0; 32],
                    source_tag: [0; 16],
                },
                "BRIDGE_SESSION_OPEN",
            ),
            (
                RelayMessage::BridgeData {
                    ref_id: None,
                    session_id: 0,
                    payload: vec![0x01],
                },
                "BRIDGE_DATA",
            ),
            (
                RelayMessage::BridgeSessionCredit {
                    ref_id: None,
                    session_id: 0,
                    bytes: 1,
                },
                "BRIDGE_SESSION_CREDIT",
            ),
            (
                RelayMessage::BridgeSessionClose {
                    ref_id: None,
                    session_id: 0,
                    code: 0,
                },
                "BRIDGE_SESSION_CLOSE",
            ),
        ];

        for (msg, expected_op) in cases {
            let bytes = msg.to_bytes().unwrap();
            let map: std::collections::BTreeMap<String, rmpv::Value> =
                rmp_serde::from_slice(&bytes).unwrap();
            let op = map.get("op").unwrap().as_str().unwrap();
            assert_eq!(op, expected_op, "wrong op for {msg:?}");
        }
    }

    // -----------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------

    #[test]
    fn constants_match_specification() {
        assert_eq!(MAX_BLOB_SIZE, 262_144);
        assert_eq!(MIN_BLOB_TTL, 1);
        assert_eq!(MAX_BLOB_TTL, 604_800);
        assert_eq!(MAX_REF_ID_LEN, 64);
        assert_eq!(DEFAULT_QUERY_LIMIT, 100);
        assert_eq!(MAX_QUERY_LIMIT, 1000);
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn publish_max_blob_size_roundtrip() {
        let msg = ClientMessage::Publish {
            ref_id: None,
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![0xAB; MAX_BLOB_SIZE],
            delete_token_hash: None,
            write_key: None,
        };

        let bytes = msg.to_bytes().unwrap();
        let restored = ClientMessage::from_bytes(&bytes).unwrap();
        assert_eq!(msg, restored);
        assert!(msg.validate().is_ok());
    }

    #[test]
    fn deserialize_invalid_bytes_returns_error() {
        let garbage = vec![0xFF, 0xFE, 0xFD];
        let result = ClientMessage::from_bytes(&garbage);
        assert!(result.is_err());

        let result = RelayMessage::from_bytes(&garbage);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_empty_bytes_returns_error() {
        let result = ClientMessage::from_bytes(&[]);
        assert!(result.is_err());

        let result = RelayMessage::from_bytes(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn client_message_from_bytes_rejects_oversize() {
        let oversized = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let result = ClientMessage::from_bytes(&oversized);
        assert!(
            matches!(
                result,
                Err(RelayProtocolError::MessageTooLarge { size, max })
                    if size == MAX_MESSAGE_SIZE + 1 && max == MAX_MESSAGE_SIZE
            ),
            "expected MessageTooLarge, got: {result:?}"
        );
    }

    #[test]
    fn relay_message_from_bytes_rejects_oversize() {
        let oversized = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let result = RelayMessage::from_bytes(&oversized);
        assert!(
            matches!(
                result,
                Err(RelayProtocolError::MessageTooLarge { size, max })
                    if size == MAX_MESSAGE_SIZE + 1 && max == MAX_MESSAGE_SIZE
            ),
            "expected MessageTooLarge, got: {result:?}"
        );
    }

    #[test]
    fn client_message_from_bytes_accepts_at_max_size() {
        // A buffer exactly at the limit is accepted (rejected only if strictly greater).
        // The payload is not valid MessagePack so we get DeserializationFailed, not
        // MessageTooLarge -- this confirms the size gate did NOT trigger.
        let at_limit = vec![0xFFu8; MAX_MESSAGE_SIZE];
        let result = ClientMessage::from_bytes(&at_limit);
        assert!(
            matches!(result, Err(RelayProtocolError::DeserializationFailed)),
            "expected DeserializationFailed at limit (not MessageTooLarge), got: {result:?}"
        );
    }

    #[test]
    fn relay_message_from_bytes_accepts_at_max_size() {
        let at_limit = vec![0xFFu8; MAX_MESSAGE_SIZE];
        let result = RelayMessage::from_bytes(&at_limit);
        assert!(
            matches!(result, Err(RelayProtocolError::DeserializationFailed)),
            "expected DeserializationFailed at limit (not MessageTooLarge), got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Wire format field name compliance (ADR-004)
    // -----------------------------------------------------------------------

    #[test]
    fn client_publish_wire_field_ref_not_ref_id() {
        // ADR-004 specifies the wire field name is "ref", not "ref_id".
        let msg = ClientMessage::Publish {
            ref_id: Some("test-ref".to_string()),
            routing_id: [0xAA; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
            blob: vec![0x01],
            delete_token_hash: None,
            write_key: None,
        };
        let bytes = msg.to_bytes().unwrap();
        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();

        assert!(
            map.contains_key("ref"),
            "wire format must use 'ref', not 'ref_id'"
        );
        assert!(
            !map.contains_key("ref_id"),
            "wire format must not contain 'ref_id'"
        );
        assert_eq!(map["ref"].as_str(), Some("test-ref"));
    }

    #[test]
    fn relay_event_wire_field_type_not_event_type() {
        // ADR-004 specifies the wire field name is "type", not "event_type".
        let msg = RelayMessage::Event {
            ref_id: Some("evt-1".to_string()),
            event: NodeEvent::BackfillComplete {
                routing_id: [0x22; 32],
            },
        };
        let bytes = msg.to_bytes().unwrap();
        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();

        assert!(
            map.contains_key("type"),
            "wire format must use 'type', not 'event_type'"
        );
        assert!(
            !map.contains_key("event_type"),
            "wire format must not contain 'event_type'"
        );
        assert_eq!(map["type"].as_str(), Some("backfill_complete"));

        // Also verify ref field name.
        assert!(
            map.contains_key("ref"),
            "wire format must use 'ref', not 'ref_id'"
        );
        assert!(
            !map.contains_key("ref_id"),
            "wire format must not contain 'ref_id'"
        );
    }

    #[test]
    fn relay_ok_wire_field_ref_not_ref_id() {
        let msg = RelayMessage::Ok {
            ref_id: Some("ok-ref".to_string()),
            blob_id: None,
        };
        let bytes = msg.to_bytes().unwrap();
        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();

        assert!(
            map.contains_key("ref"),
            "wire format must use 'ref', not 'ref_id'"
        );
        assert!(
            !map.contains_key("ref_id"),
            "wire format must not contain 'ref_id'"
        );
    }

    #[test]
    fn relay_err_wire_field_ref_not_ref_id() {
        let msg = RelayMessage::Err {
            ref_id: Some("err-ref".to_string()),
            code: 4000,
            msg: "test".to_string(),
        };
        let bytes = msg.to_bytes().unwrap();
        let map: std::collections::BTreeMap<String, rmpv::Value> =
            rmp_serde::from_slice(&bytes).unwrap();

        assert!(
            map.contains_key("ref"),
            "wire format must use 'ref', not 'ref_id'"
        );
        assert!(
            !map.contains_key("ref_id"),
            "wire format must not contain 'ref_id'"
        );
    }

    #[test]
    fn all_client_variants_use_ref_wire_name() {
        // Verify every ClientMessage variant with a ref_id field
        // serializes it as "ref" on the wire.
        let variants: Vec<ClientMessage> = vec![
            ClientMessage::Publish {
                ref_id: Some("r".into()),
                routing_id: [0; 32],
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(PublishTtl::of::<1>()),
                blob: vec![0x01],
                delete_token_hash: None,
                write_key: None,
            },
            ClientMessage::Subscribe {
                ref_id: Some("r".into()),
                routing_id: [0; 32],
                since: None,
            },
            ClientMessage::Unsubscribe {
                ref_id: Some("r".into()),
                routing_id: [0; 32],
            },
            ClientMessage::Query {
                ref_id: Some("r".into()),
                routing_id: [0; 32],
                since: None,
                after_blob: None,
                limit: None,
            },
            ClientMessage::Delete {
                ref_id: Some("r".into()),
                proof: DeleteProof::Token {
                    blob_id: [0; 32],
                    delete_token: [0; 32],
                },
            },
            ClientMessage::BridgeRegister {
                ref_id: Some("r".into()),
                routing_id: [0; 32],
                public_key: [0; 32],
                signature: [0; 64],
                timestamp: 0,
                target_node_hint: None,
            },
            ClientMessage::BridgeSessionOpen {
                ref_id: Some("r".into()),
                session_id: 0,
                target_routing_id: [0; 32],
            },
            ClientMessage::BridgeData {
                ref_id: Some("r".into()),
                session_id: 0,
                payload: vec![0x01],
            },
            ClientMessage::BridgeSessionCredit {
                ref_id: Some("r".into()),
                session_id: 0,
                bytes: 1,
            },
            ClientMessage::BridgeSessionClose {
                ref_id: Some("r".into()),
                session_id: 0,
                code: 0,
            },
        ];

        for msg in variants {
            let bytes = msg.to_bytes().unwrap();
            let map: std::collections::BTreeMap<String, rmpv::Value> =
                rmp_serde::from_slice(&bytes).unwrap();
            assert!(
                map.contains_key("ref"),
                "{msg:?}: wire format must use 'ref'"
            );
            assert!(
                !map.contains_key("ref_id"),
                "{msg:?}: wire format must not contain 'ref_id'"
            );
        }
    }

    #[test]
    fn wire_format_deserializes_from_spec_field_names() {
        // Verify that messages using spec-compliant field names ("ref", "type")
        // deserialize correctly — simulates receiving from a conformant peer.
        let mut map = std::collections::BTreeMap::new();
        map.insert("op".to_string(), rmpv::Value::String("EVENT".into()));
        map.insert("ref".to_string(), rmpv::Value::String("evt-deser".into()));
        map.insert(
            "type".to_string(),
            rmpv::Value::String("query_complete".into()),
        );
        map.insert("count".to_string(), rmpv::Value::from(3_u32));

        let bytes = rmp_serde::to_vec_named(&map).unwrap();
        let msg = RelayMessage::from_bytes(&bytes).unwrap();

        assert_eq!(
            msg,
            RelayMessage::Event {
                ref_id: Some("evt-deser".to_string()),
                event: NodeEvent::QueryComplete { count: 3 },
            }
        );
    }

    // -----------------------------------------------------------------------
    // Wire fields of every frame the node client sends and reads
    // (`10-infrastructure-and-self-hosting.md` §10.4.1, ADR-004 tables)
    // -----------------------------------------------------------------------

    fn bin(byte: u8) -> rmpv::Value {
        rmpv::Value::Binary(vec![byte; 32])
    }

    /// A frame encoded from ADR-004's field names, independently of the
    /// serde derives under test.
    fn spec_frame(op: &str, fields: &[(&str, rmpv::Value)]) -> Vec<u8> {
        let mut entries = vec![(rmpv::Value::from("op"), rmpv::Value::from(op))];
        for (key, value) in fields {
            entries.push((rmpv::Value::from(*key), value.clone()));
        }
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &rmpv::Value::Map(entries)).unwrap();
        bytes
    }

    fn as_map(bytes: &[u8]) -> std::collections::BTreeMap<String, rmpv::Value> {
        rmp_serde::from_slice(bytes).unwrap()
    }

    /// The spec frame decodes to `expected`, and `expected` encodes to
    /// exactly the spec frame's keys and values.
    fn check_client(op: &str, fields: &[(&str, rmpv::Value)], expected: &ClientMessage) {
        let frame = spec_frame(op, fields);
        assert_eq!(&ClientMessage::from_bytes(&frame).unwrap(), expected);
        assert_eq!(as_map(&expected.to_bytes().unwrap()), as_map(&frame));
    }

    fn check_relay(op: &str, fields: &[(&str, rmpv::Value)], expected: &RelayMessage) {
        let frame = spec_frame(op, fields);
        assert_eq!(&RelayMessage::from_bytes(&frame).unwrap(), expected);
        assert_eq!(as_map(&expected.to_bytes().unwrap()), as_map(&frame));
    }

    #[test]
    fn wire_round_trip_publish() {
        check_client(
            "PUBLISH",
            &[
                ("ref", rmpv::Value::from("p")),
                ("routing_id", bin(1)),
                ("recipient_hint", bin(2)),
                ("retain", rmpv::Value::from(true)),
                ("delete_token_hash", bin(3)),
                ("write_key", bin(4)),
                ("blob", rmpv::Value::Binary(vec![9, 8])),
            ],
            &ClientMessage::Publish {
                ref_id: Some("p".into()),
                routing_id: [1; 32],
                recipient_hint: Some([2; 32]),
                lifetime: BlobLifetime::Retained,
                delete_token_hash: Some([3; 32]),
                write_key: Some([4; 32]),
                blob: vec![9, 8],
            },
        );
    }

    #[test]
    fn wire_round_trip_query() {
        check_client(
            "QUERY",
            &[
                ("routing_id", bin(1)),
                ("since", rmpv::Value::from(17_u64)),
                ("after_blob", bin(5)),
                ("limit", rmpv::Value::from(250_u32)),
            ],
            &ClientMessage::Query {
                ref_id: None,
                routing_id: [1; 32],
                since: Some(17),
                after_blob: Some([5; 32]),
                limit: Some(250),
            },
        );
    }

    #[test]
    fn wire_round_trip_subscribe() {
        check_client(
            "SUBSCRIBE",
            &[("routing_id", bin(6)), ("since", rmpv::Value::from(40_u64))],
            &ClientMessage::Subscribe {
                ref_id: None,
                routing_id: [6; 32],
                since: Some(40),
            },
        );
    }

    #[test]
    fn wire_round_trip_unsubscribe() {
        check_client(
            "UNSUBSCRIBE",
            &[("ref", rmpv::Value::from("u")), ("routing_id", bin(7))],
            &ClientMessage::Unsubscribe {
                ref_id: Some("u".into()),
                routing_id: [7; 32],
            },
        );
    }

    #[test]
    fn wire_round_trip_delete_token() {
        check_client(
            "DELETE",
            &[("blob_id", bin(8)), ("delete_token", bin(9))],
            &ClientMessage::Delete {
                ref_id: None,
                proof: DeleteProof::Token {
                    blob_id: [8; 32],
                    delete_token: [9; 32],
                },
            },
        );
    }

    #[test]
    fn wire_round_trip_delete_write_key() {
        check_client(
            "DELETE",
            &[("routing_id", bin(10)), ("write_key", bin(11))],
            &ClientMessage::Delete {
                ref_id: None,
                proof: DeleteProof::WriteKey {
                    routing_id: [10; 32],
                    write_key: [11; 32],
                },
            },
        );
    }

    #[test]
    fn wire_round_trip_ack() {
        check_client(
            "ACK",
            &[("blob_id", bin(12))],
            &ClientMessage::Ack { blob_id: [12; 32] },
        );
    }

    #[test]
    fn wire_round_trip_ping() {
        check_client(
            "PING",
            &[("ts", rmpv::Value::from(99_u64))],
            &ClientMessage::Ping { ts: 99 },
        );
    }

    #[test]
    fn wire_round_trip_ok() {
        check_relay(
            "OK",
            &[("ref", rmpv::Value::from("o")), ("blob_id", bin(13))],
            &RelayMessage::Ok {
                ref_id: Some("o".into()),
                blob_id: Some([13; 32]),
            },
        );
    }

    #[test]
    fn wire_round_trip_err() {
        check_relay(
            "ERR",
            &[
                ("code", rmpv::Value::from(4043_u16)),
                ("msg", rmpv::Value::from("no")),
            ],
            &RelayMessage::Err {
                ref_id: None,
                code: code::DELETE_UNAUTHORIZED,
                msg: "no".into(),
            },
        );
    }

    #[test]
    fn wire_round_trip_blob() {
        check_relay(
            "BLOB",
            &[
                ("routing_id", bin(14)),
                ("blob_id", bin(15)),
                ("recipient_hint", bin(16)),
                ("blob_ttl", rmpv::Value::from(60_u32)),
                ("stored_at", rmpv::Value::from(1_000_u64)),
                ("blob", rmpv::Value::Binary(vec![1])),
            ],
            &RelayMessage::Blob {
                routing_id: [14; 32],
                blob_id: [15; 32],
                recipient_hint: Some([16; 32]),
                blob_ttl: Some(60),
                stored_at: 1_000,
                blob: vec![1],
            },
        );
    }

    #[test]
    fn wire_round_trip_query_complete() {
        check_relay(
            "EVENT",
            &[
                ("ref", rmpv::Value::from("q")),
                ("type", rmpv::Value::from("query_complete")),
                ("count", rmpv::Value::from(3_u32)),
            ],
            &RelayMessage::Event {
                ref_id: Some("q".into()),
                event: NodeEvent::QueryComplete { count: 3 },
            },
        );
    }

    #[test]
    fn wire_round_trip_backfill_complete() {
        check_relay(
            "EVENT",
            &[
                ("type", rmpv::Value::from("backfill_complete")),
                ("routing_id", bin(17)),
            ],
            &RelayMessage::Event {
                ref_id: None,
                event: NodeEvent::BackfillComplete {
                    routing_id: [17; 32],
                },
            },
        );
    }

    #[test]
    fn wire_round_trip_pong() {
        check_relay(
            "PONG",
            &[("ts", rmpv::Value::from(5_u64))],
            &RelayMessage::Pong { ts: 5 },
        );
    }

    /// ADR-004 operation 5: a `DELETE` with neither pair whole is `4002`,
    /// one field of each side included in no case.
    #[test]
    fn delete_proof_neither_pair_4002() {
        for fields in [
            vec![],
            vec![("blob_id", bin(1))],
            vec![("delete_token", bin(2))],
            vec![("routing_id", bin(3))],
            vec![("write_key", bin(4))],
        ] {
            let mut with_ref = vec![("ref", rmpv::Value::from("d"))];
            with_ref.extend(fields);
            let error = ClientMessage::from_bytes(&spec_frame("DELETE", &with_ref)).unwrap_err();
            assert_eq!(error.code(), code::MISSING_FIELD);
            assert_eq!(error.ref_id().as_deref(), Some("d"));
        }
    }

    /// ADR-004 operation 5: a `DELETE` carrying fields of both pairs is
    /// `4003`, whole pairs included.
    #[test]
    fn delete_proof_both_pairs_4003() {
        for fields in [
            vec![("blob_id", bin(1)), ("write_key", bin(4))],
            vec![("delete_token", bin(2)), ("routing_id", bin(3))],
            vec![
                ("blob_id", bin(1)),
                ("delete_token", bin(2)),
                ("routing_id", bin(3)),
                ("write_key", bin(4)),
            ],
        ] {
            let error = ClientMessage::from_bytes(&spec_frame("DELETE", &fields)).unwrap_err();
            assert_eq!(error.code(), code::INVALID_FIELD);
        }
    }

    /// An `EVENT` of a type ADR-004 does not define, and one lacking its
    /// type's field, decode to no message.
    #[test]
    fn event_of_unknown_type_or_missing_field_is_refused() {
        for fields in [
            vec![("type", rmpv::Value::from("other"))],
            vec![("type", rmpv::Value::from("query_complete"))],
            vec![("type", rmpv::Value::from("backfill_complete"))],
            vec![
                ("type", rmpv::Value::from("query_complete")),
                ("routing_id", bin(1)),
            ],
        ] {
            assert!(matches!(
                RelayMessage::from_bytes(&spec_frame("EVENT", &fields)),
                Err(RelayProtocolError::DeserializationFailed)
            ));
        }
    }

    /// `Debug` of a PUBLISH and of each DELETE proof shows no secret byte.
    #[test]
    fn debug_redacts_write_key_and_delete_token() {
        let secret = [0xA5_u8; 32];
        let secret_text = format!("{secret:?}");
        for msg in [
            ClientMessage::Publish {
                ref_id: None,
                routing_id: [1; 32],
                recipient_hint: None,
                lifetime: BlobLifetime::Retained,
                delete_token_hash: None,
                write_key: Some(secret),
                blob: vec![1],
            },
            ClientMessage::Delete {
                ref_id: None,
                proof: DeleteProof::Token {
                    blob_id: [1; 32],
                    delete_token: secret,
                },
            },
            ClientMessage::Delete {
                ref_id: None,
                proof: DeleteProof::WriteKey {
                    routing_id: [1; 32],
                    write_key: secret,
                },
            },
        ] {
            let text = format!("{msg:?}");
            assert!(!text.contains(&secret_text), "a secret reached Debug");
            assert!(text.contains(REDACTED));
        }
    }
}
