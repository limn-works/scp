//! The node public-record seam (`09-security-model.md` §9.10.12,
//! `10-infrastructure-and-self-hosting.md` §10.4 "Every conforming node
//! validates public records").
//!
//! Every transport a node runs (WebSocket, QUIC, UDP/DTLS, WebTransport)
//! reaches storage through the operations here, so no transport can store a
//! public record the node did not admit or delete one it retains. The
//! PUBLISH's lifetime arrives as a decoded [`BlobLifetime`], whose decoder
//! already refused both keys, neither key and `retain: false`.
//!
//! - [`admit_publish`] classifies the blob by version byte and routing
//!   derivation, makes the kind refusals of §9.10.12, and hands a retained
//!   record to the node's [`PublicRecordStore`] and every other blob to its
//!   TTL path.
//! - [`query_blobs`] and [`delete_blob`] serve QUERY and DELETE. A token
//!   DELETE removes the delete claim its token proves and deletes the blob
//!   with its last claim; a DELETE of a retained record gets `4041`, and a
//!   DELETE at a `KeyPackage` routing ID, a write-key DELETE (the node installs
//!   no write-key guard) and a token that proves no claim get `4043`
//!   (ADR-004 operation 5).
//!
//! A server built with [`PublicRecords::Refused`] stores no retained record:
//! every PUBLISH that sets `retain` is refused with `4040`. That is the
//! fail-closed value [`RelayConfig::defaults`] takes; a node sets
//! [`PublicRecords::Store`].
//!
//! [`RelayConfig::defaults`]: super::server::RelayConfig::defaults

use std::fmt;
use std::sync::Arc;

use scp_protocol::node::{NodeRecordKind, classify_node_record};
use scp_relay_client::{
    BlobLifetime, DeleteProof, NodeEvent, RelayMessage, RelayProtocolError, code,
};

use super::storage::{
    BlobStorage, ClaimRedemption, ClaimedStore, LifetimeFilter, QueryCursor, StorageError,
    StoredBlob,
};
use crate::relay::push_gate::LiveRelayUrl;
use crate::relay::rate_limit::{PublishRateLimiter, RateRefusal, RateSource};
use scp_protocol::node::delete_claim::delete_token_hash;

/// Why a node refused a PUBLISH, QUERY or DELETE: the ADR-004 code the
/// `ERR` carries and its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRecordRefusal {
    code: u16,
    msg: String,
}

impl PublicRecordRefusal {
    /// A refusal answered with `code`, for a refusal the request caused:
    /// `msg` reaches the client. A node-side failure goes through
    /// [`Self::internal`] or [`Self::storage`], which keep its detail off the
    /// wire.
    #[must_use]
    pub fn new(code: u16, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
        }
    }

    /// The ADR-004 error code.
    #[must_use]
    pub const fn code(&self) -> u16 {
        self.code
    }

    /// The message the `ERR` carries.
    #[must_use]
    pub fn msg(&self) -> &str {
        &self.msg
    }

    /// The code and message, for an `ERR` frame.
    #[must_use]
    pub fn into_parts(self) -> (u16, String) {
        (self.code, self.msg)
    }

    /// The `5000` refusal for a node-side failure while doing `operation`.
    ///
    /// The `ERR` carries the code and `operation` only; `detail` (a backend
    /// message, a decode error, a log refusal) is logged here and never
    /// reaches the client, since it can name node internals.
    #[must_use]
    pub fn internal(operation: &str, detail: &dyn fmt::Display) -> Self {
        Self::failed(code::INTERNAL_ERROR, operation, detail)
    }

    /// The refusal for a failed storage `operation`: `5001` when the backend
    /// is full, `5000` for every other failure, a closed store included. Like [`Self::internal`], the
    /// `ERR` carries the code and `operation` only, and the backend's message
    /// is logged.
    #[must_use]
    pub fn storage(operation: &str, err: &StorageError) -> Self {
        let code = match err {
            StorageError::StorageFull => code::STORAGE_FULL,
            StorageError::Internal(_) | StorageError::Closed => code::INTERNAL_ERROR,
        };
        Self::failed(code, operation, err)
    }

    /// Logs `detail` and builds the refusal that carries `operation` alone.
    fn failed(code: u16, operation: &str, detail: &dyn fmt::Display) -> Self {
        tracing::warn!(code, operation, %detail, "public-record operation failed on the node");
        Self::new(code, operation)
    }
}

impl fmt::Display for PublicRecordRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code, self.msg)
    }
}

impl std::error::Error for PublicRecordRefusal {}

/// A PUBLISH that set `retain`, of a retained kind whose routing derivation
/// over the frame yields `routing_id` (§9.10.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedPublish {
    /// The kind [`classify_node_record`] read.
    pub kind: NodeRecordKind,
    /// The routing id the PUBLISH named.
    pub routing_id: [u8; 32],
    /// The PUBLISH's `recipient_hint`.
    pub recipient_hint: Option<[u8; 32]>,
    /// `SHA-256(blob)`.
    pub blob_id: [u8; 32],
    /// The frame bytes.
    pub blob: Vec<u8>,
}

/// A PUBLISH under the shared TTL whose blob is of no retained kind at its
/// routing id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtlPublish {
    /// The routing id the PUBLISH named.
    pub routing_id: [u8; 32],
    /// The PUBLISH's `recipient_hint`.
    pub recipient_hint: Option<[u8; 32]>,
    /// `SHA-256(blob)`.
    pub blob_id: [u8; 32],
    /// The PUBLISH's `blob_ttl`, inside `MIN_BLOB_TTL..=MAX_BLOB_TTL`.
    pub ttl: u32,
    /// The blob bytes.
    pub blob: Vec<u8>,
    /// The PUBLISH's `delete_token_hash`, which the row carries as a delete
    /// claim (ADR-004 operation 1).
    pub claim: [u8; 32],
}

/// The node's public-record store: admission, selection and quota per kind
/// (§9.10.12).
///
/// Both methods write through `storage`, the blob store every transport of
/// the node shares, so the store holds no copy of a record.
#[async_trait::async_trait]
pub trait PublicRecordStore: Send + Sync {
    /// Admits a retained record under its kind's admission rule, stores it
    /// with [`StoredLifetime::Retained`](super::storage::StoredLifetime::Retained), and drops what its kind's selection
    /// no longer keeps.
    ///
    /// # Errors
    ///
    /// The refusal the §9.10.12 table names for the kind (`4040`, `4044`,
    /// `4042`), `5001` when the retained-record quota cannot hold the
    /// selection, or `5000` on a storage failure.
    async fn admit(
        &self,
        storage: &dyn BlobStorage,
        publish: RetainedPublish,
    ) -> Result<StoredBlob, PublicRecordRefusal>;

    /// Stores a TTL row with its delete claim, or adds the claim to the
    /// live row at the same routing id and `blob_id`, through
    /// [`BlobStorage::store_claimed`], after charging the TTL-bearing quota
    /// class at its routing id for a new row.
    ///
    /// # Errors
    ///
    /// `4040` when the `blob_id` names a retained record, `5001` past the
    /// TTL-bearing quota or when the backend is full, or `5000` when the
    /// quota cannot be counted or the write fails otherwise.
    async fn store_ttl(
        &self,
        storage: &dyn BlobStorage,
        publish: TtlPublish,
    ) -> Result<ClaimedStore, PublicRecordRefusal>;
}

/// Whether a server stores public records, and through which store.
///
/// An enum, not an `Option`, per `construction.md` M1: the absent store is
/// a named, fail-closed choice.
#[derive(Clone, Default)]
pub enum PublicRecords {
    /// The node's store admits, selects and charges every retained record.
    Store(Arc<dyn PublicRecordStore>),
    /// The server stores no retained record and answers every `retain`
    /// PUBLISH with `4040`. The fail-closed default.
    #[default]
    Refused,
}

impl fmt::Debug for PublicRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(_) => f.write_str("PublicRecords::Store(..)"),
            Self::Refused => f.write_str("PublicRecords::Refused"),
        }
    }
}

/// What a PUBLISH says about who may delete it (ADR-004 operation 1).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct DeletionKeys {
    /// The PUBLISH's `write_key`.
    pub write_key: Option<[u8; 32]>,
    /// The PUBLISH's `delete_token_hash`: the delete claim its publisher
    /// holds the token of.
    pub delete_token_hash: Option<[u8; 32]>,
}

// The write key deletes every blob at its routing id, so no log prints it.
impl fmt::Debug for DeletionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeletionKeys")
            .field("write_key", &self.write_key.map(|_| "<redacted>"))
            .field("delete_token_hash", &self.delete_token_hash)
            .finish()
    }
}

impl DeletionKeys {
    /// A PUBLISH that carries neither key.
    pub const NONE: Self = Self {
        write_key: None,
        delete_token_hash: None,
    };
}

/// Admits and stores one PUBLISH (§9.10.12).
///
/// The blob's kind is the kind whose version byte opens it and whose routing
/// derivation yields `routing_id` ([`classify_node_record`]):
///
/// - with `retain`, a retained kind goes to the store's
///   [`PublicRecordStore::admit`]; any other blob is refused with `4003`;
/// - without it, a retained kind is refused with `4003`, a `KeyPackage` set
///   with `4042`, a blob whose `blob_id` names a retained record with
///   `4040`, and every other blob goes to the TTL path.
///
/// A PUBLISH carrying `write_key` is refused with `4043` before any of
/// those, because the node installs no write-key guard (ADR-004 operation
/// 1). On the TTL path a PUBLISH without `delete_token_hash` is refused
/// with `4002` and stores nothing, so every TTL row holds its publisher's
/// claim; the hash is stored with the row at (`routing_id`, `blob_id`), or
/// added to the claims of the live row there, up to
/// [`MAX_DELETE_CLAIMS`](super::storage::MAX_DELETE_CLAIMS), changing
/// nothing else, in one storage step ([`BlobStorage::store_claimed`]). A
/// PUBLISH at one routing id reads and changes no row at another. The
/// answer is the row held at `routing_id`. A retained write stores no
/// claim, so no DELETE removes it.
///
/// # Errors
///
/// The [`PublicRecordRefusal`] whose code the `ERR` carries.
pub async fn admit_publish<S: BlobStorage>(
    records: &PublicRecords,
    storage: &S,
    routing_id: [u8; 32],
    recipient_hint: Option<[u8; 32]>,
    lifetime: BlobLifetime,
    keys: DeletionKeys,
    blob: &[u8],
) -> Result<StoredBlob, PublicRecordRefusal> {
    if keys.write_key.is_some() {
        // Stub — see SCP-373
        return Err(PublicRecordRefusal::new(
            code::DELETE_UNAUTHORIZED,
            "this node installs no write-key guard",
        ));
    }
    let blob_id = *crate::traits::BlobId::from_sha256(blob).as_bytes();
    let kind = classify_node_record(&routing_id, blob);
    match lifetime {
        BlobLifetime::Retained => {
            let Some(kind) = kind.filter(|kind| kind.is_retained()) else {
                return Err(PublicRecordRefusal::new(
                    code::INVALID_FIELD,
                    "retain is set on a blob of no retained kind at this routing id",
                ));
            };
            let PublicRecords::Store(store) = records else {
                return Err(PublicRecordRefusal::new(
                    code::DID_RECORD_REJECTED,
                    "this server stores no public records",
                ));
            };
            store
                .admit(
                    storage,
                    RetainedPublish {
                        kind,
                        routing_id,
                        recipient_hint,
                        blob_id,
                        blob: blob.to_vec(),
                    },
                )
                .await
        }
        BlobLifetime::Ttl(ttl) => {
            match kind {
                Some(NodeRecordKind::KeyPackageSet) => {
                    // Stub — see SCP-374
                    return Err(PublicRecordRefusal::new(
                        code::KEY_PACKAGE_REJECTED,
                        "this node admits no KeyPackage set",
                    ));
                }
                Some(_) => {
                    return Err(PublicRecordRefusal::new(
                        code::INVALID_FIELD,
                        "a record of a retained kind requires retain",
                    ));
                }
                None => {}
            }
            let Some(claim) = keys.delete_token_hash else {
                return Err(PublicRecordRefusal::new(
                    code::MISSING_FIELD,
                    "a PUBLISH with a TTL carries delete_token_hash",
                ));
            };
            let publish = TtlPublish {
                routing_id,
                recipient_hint,
                blob_id,
                ttl: ttl.secs(),
                blob: blob.to_vec(),
                claim,
            };
            let claimed = match records {
                PublicRecords::Store(store) => store.store_ttl(storage, publish).await?,
                PublicRecords::Refused => {
                    refuse_retained_copy(storage, &publish.blob_id).await?;
                    storage
                        .store_claimed(
                            publish.routing_id,
                            publish.blob_id,
                            publish.recipient_hint,
                            publish.ttl,
                            publish.blob,
                            publish.claim,
                        )
                        .await
                        .map_err(|e| PublicRecordRefusal::storage("storing the blob", &e))?
                }
            };
            Ok(claimed.into_row())
        }
    }
}

/// The `ERR` every transport answers a client frame with when the frame did
/// not decode (ADR-004 error codes, `09-security-model.md` §9.10.12).
///
/// A PUBLISH whose lifetime keys name no [`BlobLifetime`] gets its
/// [`LifetimeError`](scp_relay_client::LifetimeError) code (`4002`, `4003`
/// or `4011`) and its `ref`; any other frame gets `4000`. The `ERR` carries
/// the code and the operation only, and the detail goes to the log. The log
/// takes the error's `Debug` form, which escapes the control characters the
/// text can quote from the attacker's bytes.
#[must_use]
pub fn decode_refusal(error: &RelayProtocolError) -> RelayMessage {
    let code = error.code();
    tracing::debug!(code, error = ?error, "client message did not decode");
    let msg = match error {
        RelayProtocolError::Lifetime { .. } => "PUBLISH",
        RelayProtocolError::DeleteProof { .. } => "DELETE",
        RelayProtocolError::SerializationFailed(_)
        | RelayProtocolError::DeserializationFailed
        | RelayProtocolError::ValidationFailed(_)
        | RelayProtocolError::MessageTooLarge { .. } => "malformed request",
    };
    RelayMessage::Err {
        ref_id: error.ref_id(),
        code,
        msg: msg.to_owned(),
    }
}

/// Refuses a TTL publish whose `blob_id` names a retained record.
///
/// `blob_id` is the blob's content address across every routing id, so a TTL copy of a
/// retained record's bytes would overwrite the retained row. A
/// [`PublicRecordStore`] calls it under the lock that serializes its writes,
/// so no admission lands between the check and the TTL store.
///
/// # Errors
///
/// `4040` when `blob_id` names a retained record, or `5000` when the store
/// cannot be read.
pub async fn refuse_retained_copy<S: BlobStorage + ?Sized>(
    storage: &S,
    blob_id: &[u8; 32],
) -> Result<(), PublicRecordRefusal> {
    let held = storage
        .get(blob_id)
        .await
        .map_err(|e| PublicRecordRefusal::storage("reading the blob", &e))?;
    if held.is_some_and(|held| held.lifetime.is_retained()) {
        return Err(PublicRecordRefusal::new(
            code::DID_RECORD_REJECTED,
            "the blob is a retained record",
        ));
    }
    Ok(())
}

/// The `BLOB` message that carries a stored blob to a QUERY, a SUBSCRIBE
/// backfill or a subscriber.
#[must_use]
pub fn blob_message(stored: StoredBlob) -> RelayMessage {
    RelayMessage::Blob {
        routing_id: stored.routing_id,
        blob_id: stored.blob_id,
        recipient_hint: stored.recipient_hint,
        blob_ttl: stored.lifetime.ttl(),
        stored_at: stored.stored_at,
        blob: stored.blob,
    }
}

/// The `query_complete` EVENT that closes a QUERY page whose `served`
/// BLOBs the node sent (ADR-004 relay-to-client `EVENT`).
#[must_use]
pub fn query_complete(ref_id: Option<String>, served: usize) -> RelayMessage {
    RelayMessage::Event {
        ref_id,
        event: NodeEvent::QueryComplete {
            // `query_blobs` returns at most its `limit: u32` blobs.
            count: u32::try_from(served).unwrap_or(u32::MAX),
        },
    }
}

/// The blobs a QUERY or a SUBSCRIBE backfill returns.
///
/// None at a reserved push routing id (§10.7.1 "No blob storage") or at the
/// tier 3 push routing ID of a target the node brokers (§10.7.1 "Misdirected
/// registrations"), otherwise the live blobs after `cursor` in ascending
/// (`stored_at`, `blob_id`) order. Every transport's QUERY and backfill call
/// it, so each inherits both rules.
///
/// # Errors
///
/// The [`StorageError`] the query hit.
pub async fn query_blobs<S: BlobStorage + ?Sized>(
    reserved: &LiveRelayUrl,
    storage: &S,
    routing_id: [u8; 32],
    cursor: QueryCursor,
    limit: u32,
) -> Result<Vec<StoredBlob>, StorageError> {
    if reserved.withholds(&routing_id) {
        return Ok(Vec::new());
    }
    storage
        .query(&routing_id, cursor, LifetimeFilter::Any, limit)
        .await
}

/// Serves one DELETE under its [`DeleteProof`] (ADR-004 operation 5).
///
/// It checks the publish budget of `source`'s source prefix, or of its
/// bridge session's source tag, first, then the proof. Every transport's
/// DELETE handler calls it, and no handler deletes a blob otherwise.
///
/// A token DELETE computes `SHA-256("scp-relay-delete-v1:" || blob_id ||
/// delete_token)` and removes the matching delete claim, and the blob goes
/// with its last claim. It gets `4041` for a retained record, and `4043`,
/// changing nothing, for a blob the node does not store, a blob at a
/// `KeyPackage` routing ID (§10.7.1 **No DELETE at that routing ID**: the
/// stored blob is a `KeyPackage` set whose subject derives its routing ID),
/// or a token that proves no claim. A write-key DELETE gets `4043`, because
/// the node installs no write-key guard.
///
/// # Errors
///
/// `4020` over budget, `4041` for a retained record, `4043` for every
/// other refusal, or `5000` when storage fails.
pub async fn delete_blob<S: BlobStorage>(
    storage: &S,
    proof: &DeleteProof,
    rate_limiter: &PublishRateLimiter,
    source: impl Into<RateSource>,
) -> Result<(), PublicRecordRefusal> {
    match rate_limiter.admit(source).await {
        Ok(()) => {}
        Err(RateRefusal::Exceeded) => {
            return Err(PublicRecordRefusal::new(
                code::RATE_LIMITED,
                "delete rate limit exceeded",
            ));
        }
        Err(RateRefusal::SourceTagsExhausted) => {
            return Err(PublicRecordRefusal::new(
                code::LIMIT_EXCEEDED,
                "the bridge connection holds the most source tags a node keeps",
            ));
        }
    }
    match proof {
        DeleteProof::WriteKey { .. } => {
            // Stub — see SCP-373
            Err(PublicRecordRefusal::new(
                code::DELETE_UNAUTHORIZED,
                "the routing id carries no write-key guard",
            ))
        }
        DeleteProof::Token {
            blob_id,
            delete_token,
        } => {
            let unauthorized = || {
                PublicRecordRefusal::new(
                    code::DELETE_UNAUTHORIZED,
                    "no delete claim of a stored blob matches the token",
                )
            };
            let held = storage
                .get(blob_id)
                .await
                .map_err(|e| PublicRecordRefusal::storage("reading the blob", &e))?;
            let Some(held) = held else {
                return Err(unauthorized());
            };
            if held.lifetime.is_retained() {
                return Err(PublicRecordRefusal::new(
                    code::RETAINED_RECORD,
                    "the blob is a retained record",
                ));
            }
            if classify_node_record(&held.routing_id, &held.blob)
                == Some(NodeRecordKind::KeyPackageSet)
            {
                // The same text as every other 4043, so only a holder of a
                // matching token learns that the node stores the blob.
                return Err(unauthorized());
            }
            let claim = delete_token_hash(blob_id, delete_token);
            match storage
                .redeem_delete_claim(blob_id, &claim)
                .await
                .map_err(|e| PublicRecordRefusal::storage("redeeming the delete claim", &e))?
            {
                ClaimRedemption::NoMatch => Err(unauthorized()),
                ClaimRedemption::Removed | ClaimRedemption::Deleted => Ok(()),
            }
        }
    }
}

/// The DELETE cases of story SCP-343 criteria 3 to 5, which each transport's
/// tests drive through that transport's own wire handler over the storage
/// its listener serves.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod delete_cases {
    use scp_relay_client::{ClientMessage, DeleteProof, PublishTtl, RelayMessage, code};
    use sha2::{Digest, Sha256};

    use super::super::storage::{BlobStorage, StoredLifetime};
    use super::{NodeRecordKind, QueryCursor, query_blobs};
    use scp_protocol::node::delete_claim::delete_token_hash;

    /// One transport's client: sends a PUBLISH or DELETE and returns the
    /// node's answer to it.
    #[async_trait::async_trait]
    pub trait Wire: Send {
        async fn send(&mut self, msg: ClientMessage) -> RelayMessage;
    }

    const ROUTING_ID: [u8; 32] = [0x5A; 32];

    const OTHER_ROUTING_ID: [u8; 32] = [0x5B; 32];

    fn publish(blob: &[u8], token: Option<[u8; 32]>) -> ClientMessage {
        publish_at(ROUTING_ID, blob, token)
    }

    fn publish_at(routing_id: [u8; 32], blob: &[u8], token: Option<[u8; 32]>) -> ClientMessage {
        let blob_id = *crate::traits::BlobId::from_sha256(blob).as_bytes();
        ClientMessage::Publish {
            ref_id: Some("p".into()),
            routing_id,
            recipient_hint: None,
            lifetime: scp_relay_client::BlobLifetime::Ttl(PublishTtl::of::<3600>()),
            delete_token_hash: token.map(|t| delete_token_hash(&blob_id, &t)),
            write_key: None,
            blob: blob.to_vec(),
        }
    }

    fn delete(blob_id: [u8; 32], delete_token: [u8; 32]) -> ClientMessage {
        ClientMessage::Delete {
            ref_id: Some("d".into()),
            proof: DeleteProof::Token {
                blob_id,
                delete_token,
            },
        }
    }

    async fn published(wire: &mut dyn Wire, blob: &[u8], token: Option<[u8; 32]>) -> [u8; 32] {
        published_at(wire, ROUTING_ID, blob, token).await
    }

    async fn published_at(
        wire: &mut dyn Wire,
        routing_id: [u8; 32],
        blob: &[u8],
        token: Option<[u8; 32]>,
    ) -> [u8; 32] {
        match wire.send(publish_at(routing_id, blob, token)).await {
            RelayMessage::Ok {
                blob_id: Some(id), ..
            } => id,
            other => panic!("expected OK with blob_id, got {other:?}"),
        }
    }

    async fn deleted(wire: &mut dyn Wire, blob_id: [u8; 32], token: [u8; 32]) -> Option<u16> {
        match wire.send(delete(blob_id, token)).await {
            RelayMessage::Ok { .. } => None,
            RelayMessage::Err { code, ref_id, .. } => {
                assert_eq!(ref_id.as_deref(), Some("d"));
                Some(code)
            }
            other => panic!("expected OK or ERR, got {other:?}"),
        }
    }

    /// The blob ids a QUERY of `routing_id` serves, through the function
    /// every transport's QUERY calls.
    async fn queried<S: BlobStorage>(storage: &S, routing_id: [u8; 32]) -> Vec<[u8; 32]> {
        let reserved = crate::relay::push_gate::test_relay_url();
        query_blobs(&reserved, storage, routing_id, QueryCursor::All, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|b| b.blob_id)
            .collect()
    }

    /// Criteria 3 to 5 through `wire`, over the `storage` the node behind
    /// it serves. Each step fails if the node stored a TTL PUBLISH without a
    /// claim, deleted without a matching claim, refused a matching one, let
    /// a PUBLISH at one routing id change what another serves, kept a claim
    /// past its cap, or let a DELETE reach a retained record or a
    /// `KeyPackage` routing id.
    /// The H1 and M1 review sequences: a claimless TTL PUBLISH is refused,
    /// and a PUBLISH at one routing id leaves another's row and claims as
    /// they were.
    async fn claims_per_routing_id<S: BlobStorage>(storage: &S, wire: &mut dyn Wire) {
        // A TTL PUBLISH without a claim is refused and stores nothing, so a
        // party that reads the publisher's blob and publishes it again with
        // its own claim, here or at another routing id, deletes only its own
        // claim's row: the publisher's blob stays served (review sequence H1).
        match wire.send(publish(b"no-claim", None)).await {
            RelayMessage::Err { code, .. } => assert_eq!(code, code::MISSING_FIELD),
            other => panic!("expected ERR 4002, got {other:?}"),
        }
        let copied = *crate::traits::BlobId::from_sha256(b"no-claim").as_bytes();
        assert!(!queried(storage, ROUTING_ID).await.contains(&copied));
        let (publisher, reader, elsewhere) = ([0x0A; 32], [0x0B; 32], [0x0C; 32]);
        assert_eq!(published(wire, b"no-claim", Some(publisher)).await, copied);
        assert_eq!(published(wire, b"no-claim", Some(reader)).await, copied);
        assert_eq!(deleted(wire, copied, reader).await, None);
        assert!(queried(storage, ROUTING_ID).await.contains(&copied));
        assert_eq!(
            published_at(wire, OTHER_ROUTING_ID, b"no-claim", Some(elsewhere)).await,
            copied
        );
        assert_eq!(deleted(wire, copied, elsewhere).await, None);
        assert!(queried(storage, ROUTING_ID).await.contains(&copied));
        assert!(!queried(storage, OTHER_ROUTING_ID).await.contains(&copied));
        assert_eq!(deleted(wire, copied, publisher).await, None);
        assert!(!queried(storage, ROUTING_ID).await.contains(&copied));

        // A PUBLISH at another routing id first leaves the publisher's own
        // PUBLISH a row of its own (review sequence M1).
        let (theirs, own) = ([0x0D; 32], [0x0E; 32]);
        let raced = published_at(wire, OTHER_ROUTING_ID, b"raced", Some(theirs)).await;
        assert_eq!(published(wire, b"raced", Some(own)).await, raced);
        assert!(queried(storage, ROUTING_ID).await.contains(&raced));
        assert_eq!(
            storage
                .delete_claims(&ROUTING_ID, &raced)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(deleted(wire, raced, theirs).await, None);
        assert!(queried(storage, ROUTING_ID).await.contains(&raced));
        assert_eq!(deleted(wire, raced, own).await, None);
        assert!(!queried(storage, ROUTING_ID).await.contains(&raced));
    }

    pub async fn run<S: BlobStorage>(storage: &S, wire: &mut dyn Wire) {
        let (t1, t2) = ([0x01; 32], [0x02; 32]);

        // Criterion 3: the claim is SHA-256 of the prefix, blob id and token.
        let claim_a = published(wire, b"claim-a", Some(t1)).await;
        let mut input = b"scp-relay-delete-v1:".to_vec();
        input.extend_from_slice(&claim_a);
        input.extend_from_slice(&t1);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(
            storage.delete_claims(&ROUTING_ID, &claim_a).await.unwrap(),
            vec![expected]
        );
        assert_eq!(deleted(wire, claim_a, t1).await, None);
        assert!(queried(storage, ROUTING_ID).await.is_empty());

        // Another token, a never-stored blob, and no claim at all: 4043.
        let claim_a = published(wire, b"claim-a", Some(t1)).await;
        assert_eq!(
            deleted(wire, claim_a, [0x77; 32]).await,
            Some(code::DELETE_UNAUTHORIZED)
        );
        assert_eq!(
            deleted(wire, [0xEE; 32], t1).await,
            Some(code::DELETE_UNAUTHORIZED)
        );

        claims_per_routing_id(storage, wire).await;

        // Criterion 4: a copy adds a claim; the blob goes with the last.
        assert_eq!(published(wire, b"claim-a", Some(t2)).await, claim_a);
        assert_eq!(deleted(wire, claim_a, t2).await, None);
        assert!(queried(storage, ROUTING_ID).await.contains(&claim_a));
        assert_eq!(deleted(wire, claim_a, t1).await, None);
        assert!(!queried(storage, ROUTING_ID).await.contains(&claim_a));

        // A 17th copy is answered OK and adds no claim.
        let tokens: Vec<[u8; 32]> = (0..17u8).map(|i| [0x80 | i; 32]).collect();
        let capped = published(wire, b"capped", Some(tokens[0])).await;
        for token in &tokens[1..] {
            assert_eq!(published(wire, b"capped", Some(*token)).await, capped);
        }
        assert_eq!(
            storage
                .delete_claims(&ROUTING_ID, &capped)
                .await
                .unwrap()
                .len(),
            16
        );
        assert_eq!(
            deleted(wire, capped, tokens[16]).await,
            Some(code::DELETE_UNAUTHORIZED)
        );

        // Criterion 5: a retained record is 4041 whatever the token.
        let retained = [0xD0; 32];
        storage
            .store(
                [0xD1; 32],
                retained,
                None,
                StoredLifetime::Retained {
                    admission: 0,
                    branches: 0,
                },
                b"retained".to_vec(),
            )
            .await
            .unwrap();
        assert_eq!(
            deleted(wire, retained, t1).await,
            Some(code::RETAINED_RECORD)
        );

        // A blob at a KeyPackage routing id keeps its claim's own token out.
        let subject = [9; 32];
        let kind = NodeRecordKind::KeyPackageSet;
        let kp_routing_id = kind.routing_id_for(&subject);
        let tk = [0x4B; 32];
        for (routing_id, value, refused) in [
            (kp_routing_id, b"value-1", true),
            ([0x4C; 32], b"value-2", false),
        ] {
            let frame = scp_protocol::node::join_frame(kind.version(), &subject, value);
            let kp = *crate::traits::BlobId::from_sha256(&frame).as_bytes();
            storage
                .store_claimed(
                    routing_id,
                    kp,
                    None,
                    3600,
                    frame.clone(),
                    delete_token_hash(&kp, &tk),
                )
                .await
                .unwrap();
            if refused {
                assert_eq!(deleted(wire, kp, tk).await, Some(code::DELETE_UNAUTHORIZED));
                assert!(queried(storage, routing_id).await.contains(&kp));
            } else {
                assert_eq!(deleted(wire, kp, tk).await, None);
                assert!(queried(storage, routing_id).await.is_empty());
            }
        }
    }
}

/// A PUBLISH frame whose `blob_ttl` is the raw wire value `blob_ttl`, in or
/// out of range: a [`PublishTtl`](scp_relay_client::PublishTtl) holds no
/// out-of-range value, so a test of a transport's refusal sends these bytes.
#[cfg(test)]
pub(crate) fn publish_frame_with_ttl(
    ref_id: &str,
    routing_id: [u8; 32],
    blob_ttl: u32,
    blob: &[u8],
) -> std::io::Result<Vec<u8>> {
    use rmpv::Value;
    let frame = Value::Map(vec![
        (Value::from("op"), Value::from("PUBLISH")),
        (Value::from("ref"), Value::from(ref_id)),
        (
            Value::from("routing_id"),
            Value::Binary(routing_id.to_vec()),
        ),
        (Value::from("blob_ttl"), Value::from(blob_ttl)),
        (Value::from("blob"), Value::Binary(blob.to_vec())),
    ]);
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &frame).map_err(std::io::Error::other)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use scp_did::Identifier;

    use std::net::IpAddr;

    use super::super::storage::InMemoryBlobStorage;
    use super::*;
    use crate::native::storage::StoredLifetime;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SUBJECT: Identifier = Identifier::from_bytes([9; 32]);

    /// A frame of `kind` and the routing id its derivation yields.
    fn record(kind: NodeRecordKind) -> ([u8; 32], Vec<u8>) {
        (
            kind.routing_id_for(SUBJECT.as_bytes()),
            scp_protocol::node::join_frame(kind.version(), SUBJECT.as_bytes(), b"value"),
        )
    }

    fn code_of(result: Result<StoredBlob, PublicRecordRefusal>) -> Option<u16> {
        result.err().map(|refusal| refusal.code())
    }

    #[tokio::test]
    async fn a_server_without_a_store_refuses_every_retained_record_with_4040() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let (routing_id, blob) = record(NodeRecordKind::KeyEvents);
        let result = admit_publish(
            &PublicRecords::Refused,
            &storage,
            routing_id,
            None,
            BlobLifetime::Retained,
            DeletionKeys::NONE,
            &blob,
        )
        .await;
        assert_eq!(code_of(result), Some(code::DID_RECORD_REJECTED));
        assert!(
            storage
                .query(
                    &routing_id,
                    QueryCursor::All,
                    crate::native::storage::LifetimeFilter::Any,
                    10
                )
                .await?
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn retain_on_a_blob_of_no_retained_kind_is_refused_with_4003() {
        let storage = InMemoryBlobStorage::new();
        let result = admit_publish(
            &PublicRecords::Refused,
            &storage,
            [1; 32],
            None,
            BlobLifetime::Retained,
            DeletionKeys::NONE,
            b"opaque",
        )
        .await;
        assert_eq!(code_of(result), Some(code::INVALID_FIELD));
    }

    #[tokio::test]
    async fn a_ttl_publish_of_a_retained_kind_or_a_key_package_set_is_refused() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        for (kind, expected) in [
            (NodeRecordKind::KeyEvents, code::INVALID_FIELD),
            (NodeRecordKind::ServiceRecord, code::INVALID_FIELD),
            (NodeRecordKind::NodeList, code::INVALID_FIELD),
            (NodeRecordKind::KeyPackageSet, code::KEY_PACKAGE_REJECTED),
        ] {
            let (routing_id, blob) = record(kind);
            let result = admit_publish(
                &PublicRecords::Refused,
                &storage,
                routing_id,
                None,
                BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
                DeletionKeys::NONE,
                &blob,
            )
            .await;
            assert_eq!(code_of(result), Some(expected), "{kind:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_ttl_copy_of_a_retained_record_is_refused_and_the_record_kept() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let (routing_id, blob) = record(NodeRecordKind::KeyEvents);
        let blob_id = *crate::traits::BlobId::from_sha256(&blob).as_bytes();
        storage
            .store(
                routing_id,
                blob_id,
                None,
                StoredLifetime::Retained {
                    admission: 0,
                    branches: 0,
                },
                blob.clone(),
            )
            .await?;

        assert_eq!(
            refuse_retained_copy(&storage, &blob_id)
                .await
                .err()
                .map(|r| r.code()),
            Some(code::DID_RECORD_REJECTED)
        );
        // The same bytes at an unclassified routing id reach the TTL path.
        let result = admit_publish(
            &PublicRecords::Refused,
            &storage,
            [2; 32],
            None,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            claimed(&blob),
            &blob,
        )
        .await;
        assert_eq!(code_of(result), Some(code::DID_RECORD_REJECTED));
        let held = storage.get(&blob_id).await?.ok_or("the record is gone")?;
        assert_eq!(
            held.lifetime,
            StoredLifetime::Retained {
                admission: 0,
                branches: 0
            }
        );
        assert_eq!(held.routing_id, routing_id);
        Ok(())
    }

    /// The keys of a TTL PUBLISH of `blob` that carries a claim.
    fn claimed(blob: &[u8]) -> DeletionKeys {
        DeletionKeys {
            write_key: None,
            delete_token_hash: Some(scp_protocol::node::delete_claim::discarded_claim(blob)),
        }
    }

    /// Criterion 3: a TTL PUBLISH without `delete_token_hash` is `4002` and
    /// stores nothing, with no record store and with one. Fails if a
    /// claimless TTL row could be stored.
    #[tokio::test]
    async fn a_ttl_publish_without_a_claim_is_4002_and_stores_nothing() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        for records in [
            PublicRecords::Refused,
            PublicRecords::Store(Arc::new(AdmitAll)),
        ] {
            let refusal = admit_publish(
                &records,
                &storage,
                [3; 32],
                None,
                BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
                DeletionKeys::NONE,
                b"claimless",
            )
            .await;
            assert_eq!(refusal.err().map(|r| r.code()), Some(code::MISSING_FIELD));
        }
        assert_eq!(storage.count().await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn an_ordinary_ttl_blob_is_stored_and_passes_the_retained_check() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let stored = admit_publish(
            &PublicRecords::Refused,
            &storage,
            [3; 32],
            None,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            claimed(b"ciphertext"),
            b"ciphertext",
        )
        .await?;
        assert_eq!(stored.lifetime, StoredLifetime::Ttl(60));
        assert_eq!(
            refuse_retained_copy(&storage, &stored.blob_id).await,
            Ok(())
        );
        Ok(())
    }

    /// The seam takes a decoded lifetime, so an out-of-range TTL stops at the
    /// decode every transport runs first: a frame whose `blob_ttl` lies
    /// outside `MIN_BLOB_TTL..=MAX_BLOB_TTL` gets `4011` with its `ref` from
    /// [`decode_refusal`], and a frame at each bound decodes and is stored
    /// under that TTL.
    #[tokio::test]
    async fn an_out_of_range_ttl_frame_is_refused_with_4011_before_the_seam() -> TestResult {
        use scp_relay_client::{ClientMessage, MAX_BLOB_TTL, MIN_BLOB_TTL};

        for ttl in [0, MAX_BLOB_TTL + 1] {
            let frame = publish_frame_with_ttl("ttl", [4; 32], ttl, b"blob")?;
            let Err(error) = ClientMessage::from_bytes(&frame) else {
                return Err(format!("blob_ttl {ttl} decoded").into());
            };
            let RelayMessage::Err { ref_id, code, .. } = decode_refusal(&error) else {
                return Err(format!("blob_ttl {ttl}: the refusal is no ERR").into());
            };
            assert_eq!(code, code::TTL_TOO_LONG, "ttl {ttl}");
            assert_eq!(ref_id.as_deref(), Some("ttl"), "ttl {ttl}");
        }
        let storage = InMemoryBlobStorage::new();
        for ttl in [MIN_BLOB_TTL, MAX_BLOB_TTL] {
            let frame = publish_frame_with_ttl("ttl", [4; 32], ttl, &ttl.to_be_bytes())?;
            let ClientMessage::Publish {
                routing_id,
                recipient_hint,
                lifetime,
                blob,
                ..
            } = ClientMessage::from_bytes(&frame)?
            else {
                return Err("a PUBLISH frame decoded as another operation".into());
            };
            let stored = admit_publish(
                &PublicRecords::Refused,
                &storage,
                routing_id,
                recipient_hint,
                lifetime,
                claimed(&blob),
                &blob,
            )
            .await?;
            assert_eq!(stored.lifetime, StoredLifetime::Ttl(ttl));
        }
        Ok(())
    }

    #[test]
    fn a_full_backend_is_5001_and_every_other_storage_failure_5000() {
        assert_eq!(
            PublicRecordRefusal::storage("storing", &StorageError::StorageFull).code(),
            code::STORAGE_FULL
        );
        assert_eq!(
            PublicRecordRefusal::storage("storing", &StorageError::Internal("io".into())).code(),
            code::INTERNAL_ERROR
        );
    }

    /// A node-side failure's `ERR` names the operation and nothing of the
    /// detail behind it.
    #[test]
    fn a_node_side_refusal_carries_the_operation_only() {
        let detail = "postgres://node:secret@db/blobs refused the write";
        for refusal in [
            PublicRecordRefusal::storage(
                "storing the blob",
                &StorageError::Internal(detail.into()),
            ),
            PublicRecordRefusal::internal("storing the blob", &detail),
        ] {
            assert_eq!(
                refusal.into_parts(),
                (code::INTERNAL_ERROR, "storing the blob".to_owned())
            );
        }
        assert_eq!(
            PublicRecordRefusal::storage("storing the blob", &StorageError::StorageFull)
                .into_parts(),
            (code::STORAGE_FULL, "storing the blob".to_owned()),
        );
    }

    /// ADR-004 operation 5 with no claim stored: a token DELETE of a
    /// retained record is `4041`, of a TTL blob that holds no claim or of a
    /// blob the node never stored `4043`, a write-key DELETE `4043` (no
    /// write-key guard), and the node deletes nothing.
    #[tokio::test]
    async fn delete_refuses_every_proof_and_deletes_nothing() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let limiter =
            PublishRateLimiter::new(100, crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT);
        let ip = IpAddr::from([127, 0, 0, 1]);
        storage
            .store(
                [4; 32],
                [5; 32],
                None,
                StoredLifetime::Retained {
                    admission: 0,
                    branches: 0,
                },
                b"r".to_vec(),
            )
            .await?;
        storage
            .store(
                [4; 32],
                [6; 32],
                None,
                StoredLifetime::Ttl(60),
                b"t".to_vec(),
            )
            .await?;
        let token = |blob_id| DeleteProof::Token {
            blob_id,
            delete_token: [9; 32],
        };
        for (proof, expected) in [
            (token([5; 32]), code::RETAINED_RECORD),
            (token([6; 32]), code::DELETE_UNAUTHORIZED),
            (token([7; 32]), code::DELETE_UNAUTHORIZED),
            (
                DeleteProof::WriteKey {
                    routing_id: [4; 32],
                    write_key: [9; 32],
                },
                code::DELETE_UNAUTHORIZED,
            ),
        ] {
            assert_eq!(
                delete_blob(&storage, &proof, &limiter, ip)
                    .await
                    .err()
                    .map(|r| r.code()),
                Some(expected),
                "{proof:?}"
            );
        }
        assert!(storage.get(&[5; 32]).await?.is_some());
        assert!(storage.get(&[6; 32]).await?.is_some());
        Ok(())
    }

    /// The shared DELETE function as every transport calls it, publishing
    /// through [`admit_publish`]: the story SCP-343 cases.
    struct Direct {
        storage: InMemoryBlobStorage,
        limiter: PublishRateLimiter,
    }

    #[async_trait::async_trait]
    impl delete_cases::Wire for Direct {
        async fn send(&mut self, msg: scp_relay_client::ClientMessage) -> RelayMessage {
            let ip = IpAddr::from([127, 0, 0, 1]);
            let (ref_id, result) = match msg {
                scp_relay_client::ClientMessage::Publish {
                    ref_id,
                    routing_id,
                    recipient_hint,
                    lifetime,
                    delete_token_hash,
                    write_key,
                    blob,
                } => {
                    let keys = DeletionKeys {
                        write_key,
                        delete_token_hash,
                    };
                    let stored = admit_publish(
                        &PublicRecords::Refused,
                        &self.storage,
                        routing_id,
                        recipient_hint,
                        lifetime,
                        keys,
                        &blob,
                    )
                    .await;
                    (ref_id, stored.map(|stored| Some(stored.blob_id)))
                }
                scp_relay_client::ClientMessage::Delete { ref_id, proof } => {
                    let done = delete_blob(&self.storage, &proof, &self.limiter, ip).await;
                    (ref_id, done.map(|()| None))
                }
                // The cases send PUBLISH and DELETE only.
                _ => (
                    None,
                    Err(PublicRecordRefusal::new(
                        code::INVALID_MESSAGE,
                        "not a case frame",
                    )),
                ),
            };
            match result {
                Ok(blob_id) => RelayMessage::Ok { ref_id, blob_id },
                Err(refusal) => {
                    let (code, msg) = refusal.into_parts();
                    RelayMessage::Err { ref_id, code, msg }
                }
            }
        }
    }

    #[tokio::test]
    async fn the_shared_delete_function_meets_every_claim_case() {
        let storage = InMemoryBlobStorage::new();
        let mut wire = Direct {
            storage: storage.clone(),
            limiter: PublishRateLimiter::new(
                100,
                crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
        };
        delete_cases::run(&storage, &mut wire).await;
    }

    /// A store that admits every retained record as is.
    struct AdmitAll;

    #[async_trait::async_trait]
    impl PublicRecordStore for AdmitAll {
        async fn admit(
            &self,
            storage: &dyn BlobStorage,
            publish: RetainedPublish,
        ) -> Result<StoredBlob, PublicRecordRefusal> {
            storage
                .store(
                    publish.routing_id,
                    publish.blob_id,
                    publish.recipient_hint,
                    StoredLifetime::Retained {
                        admission: 0,
                        branches: 0,
                    },
                    publish.blob,
                )
                .await
                .map_err(|e| PublicRecordRefusal::storage("storing", &e))
        }

        async fn store_ttl(
            &self,
            storage: &dyn BlobStorage,
            publish: TtlPublish,
        ) -> Result<ClaimedStore, PublicRecordRefusal> {
            storage
                .store_claimed(
                    publish.routing_id,
                    publish.blob_id,
                    publish.recipient_hint,
                    publish.ttl,
                    publish.blob,
                    publish.claim,
                )
                .await
                .map_err(|e| PublicRecordRefusal::storage("storing", &e))
        }
    }

    /// Criterion 5: a `retain` write that carries `delete_token_hash`
    /// stores no claim, and its own token's DELETE is `4041`. Fails if the
    /// retained path kept the hash.
    #[tokio::test]
    async fn a_retained_write_stores_no_claim() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let (routing_id, blob) = record(NodeRecordKind::KeyEvents);
        let blob_id = *crate::traits::BlobId::from_sha256(&blob).as_bytes();
        let token = [0x31; 32];
        let stored = admit_publish(
            &PublicRecords::Store(Arc::new(AdmitAll)),
            &storage,
            routing_id,
            None,
            BlobLifetime::Retained,
            DeletionKeys {
                write_key: None,
                delete_token_hash: Some(delete_token_hash(&blob_id, &token)),
            },
            &blob,
        )
        .await?;
        assert!(stored.lifetime.is_retained());
        assert!(
            storage
                .delete_claims(&routing_id, &blob_id)
                .await?
                .is_empty()
        );
        let proof = DeleteProof::Token {
            blob_id,
            delete_token: token,
        };
        let limiter =
            PublishRateLimiter::new(100, crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT);
        let refusal = delete_blob(&storage, &proof, &limiter, IpAddr::from([127, 0, 0, 1])).await;
        assert_eq!(refusal.err().map(|r| r.code()), Some(code::RETAINED_RECORD));
        Ok(())
    }

    /// Criterion 5: the rate gate runs before the token check, so a DELETE
    /// over budget is `4020` even with the matching token, and the blob and
    /// its claim stay. Fails if the claim were redeemed before the gate.
    #[tokio::test]
    async fn the_rate_gate_runs_before_the_token_check() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let token = [0x41; 32];
        let blob = b"gated".to_vec();
        let blob_id = *crate::traits::BlobId::from_sha256(&blob).as_bytes();
        admit_publish(
            &PublicRecords::Refused,
            &storage,
            [0x42; 32],
            None,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            DeletionKeys {
                write_key: None,
                delete_token_hash: Some(delete_token_hash(&blob_id, &token)),
            },
            &blob,
        )
        .await?;
        let limiter =
            PublishRateLimiter::new(1, crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT);
        let ip = IpAddr::from([127, 0, 0, 1]);
        let wrong = DeleteProof::Token {
            blob_id,
            delete_token: [0; 32],
        };
        let right = DeleteProof::Token {
            blob_id,
            delete_token: token,
        };
        let first = delete_blob(&storage, &wrong, &limiter, ip).await;
        assert_eq!(
            first.err().map(|r| r.code()),
            Some(code::DELETE_UNAUTHORIZED)
        );
        let second = delete_blob(&storage, &right, &limiter, ip).await;
        assert_eq!(second.err().map(|r| r.code()), Some(code::RATE_LIMITED));
        assert!(storage.get(&blob_id).await?.is_some());
        assert_eq!(storage.delete_claims(&[0x42; 32], &blob_id).await?.len(), 1);
        Ok(())
    }

    /// ADR-004 operation 1 on a node that installs no write-key guard: a
    /// PUBLISH carrying `write_key` is `4043` and stores nothing.
    #[tokio::test]
    async fn a_publish_carrying_a_write_key_is_4043_and_stores_nothing() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let refusal = admit_publish(
            &PublicRecords::Refused,
            &storage,
            [4; 32],
            None,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            DeletionKeys {
                write_key: Some([9; 32]),
                delete_token_hash: None,
            },
            b"t",
        )
        .await
        .err()
        .map(|r| r.code());
        assert_eq!(refusal, Some(code::DELETE_UNAUTHORIZED));
        let blob_id = *crate::traits::BlobId::from_sha256(b"t").as_bytes();
        assert!(storage.get(&blob_id).await?.is_none());
        Ok(())
    }
}
