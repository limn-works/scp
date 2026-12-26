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
//! - [`query_blobs`] and [`delete_blob`] serve QUERY and DELETE, refusing a
//!   DELETE of a retained record with `4041` and every other DELETE with
//!   `4043`, because the node stores no delete claim and no write-key guard
//!   (ADR-004 operation 5).
//!
//! A server built with [`PublicRecords::Refused`] stores no retained record:
//! every PUBLISH that sets `retain` is refused with `4040`. That is the
//! fail-closed value [`RelayConfig::defaults`] takes; a node sets
//! [`PublicRecords::Store`].
//!
//! [`RelayConfig::defaults`]: super::server::RelayConfig::defaults

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use scp_protocol::node::{NodeRecordKind, classify_node_record};
use scp_relay_client::{
    BlobLifetime, DeleteProof, NodeEvent, RelayMessage, RelayProtocolError, code,
};

use super::storage::{
    BlobStorage, LifetimeFilter, QueryCursor, StorageError, StoredBlob, StoredLifetime,
};
use crate::relay::push_gate::LiveRelayUrl;
use crate::relay::rate_limit::PublishRateLimiter;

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
}

/// The node's public-record store: admission, selection and quota per kind
/// (§9.10.12).
///
/// Both methods write through `storage`, the blob store every transport of
/// the node shares, so the store holds no copy of a record.
#[async_trait::async_trait]
pub trait PublicRecordStore: Send + Sync {
    /// Admits a retained record under its kind's admission rule, stores it
    /// with [`StoredLifetime::Retained`], and drops what its kind's selection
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

    /// Stores a blob under the shared TTL after charging the TTL-bearing
    /// quota class at its routing id.
    ///
    /// # Errors
    ///
    /// `5001` past the TTL-bearing quota or when the backend is full, or
    /// `5000` when the quota cannot be counted or the write fails otherwise.
    async fn store_ttl(
        &self,
        storage: &dyn BlobStorage,
        publish: TtlPublish,
    ) -> Result<StoredBlob, PublicRecordRefusal>;

    /// Deletes `blob_id` unless it is a retained record (`4041`, §9.10.12).
    /// The store runs it under the lock its admission takes for `blob_id`,
    /// so no admission replaces a TTL copy with the retained record between
    /// the check and the delete.
    ///
    /// [`delete_blob`] does not call it: ADR-004 operation 5 deletes a blob
    /// only once a DELETE presents its last delete claim, and the node
    /// stores no claim yet (SCP-343).
    ///
    /// # Errors
    ///
    /// `4041` for a retained record, or `5000` when storage fails.
    async fn delete(
        &self,
        storage: &dyn BlobStorage,
        blob_id: &[u8; 32],
    ) -> Result<(), PublicRecordRefusal>;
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
/// 1). The node stores no delete claim for a `delete_token_hash`, so the
/// blob stays until its TTL ends (ADR-004 operation 5); the caller passes
/// no hash here.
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
    write_key: Option<&[u8; 32]>,
    blob: &[u8],
) -> Result<StoredBlob, PublicRecordRefusal> {
    if write_key.is_some() {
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
            let publish = TtlPublish {
                routing_id,
                recipient_hint,
                blob_id,
                ttl: ttl.secs(),
                blob: blob.to_vec(),
            };
            match records {
                PublicRecords::Store(store) => store.store_ttl(storage, publish).await,
                PublicRecords::Refused => {
                    refuse_retained_copy(storage, &publish.blob_id).await?;
                    storage
                        .store(
                            publish.routing_id,
                            publish.blob_id,
                            publish.recipient_hint,
                            StoredLifetime::Ttl(publish.ttl),
                            publish.blob,
                        )
                        .await
                        .map_err(|e| PublicRecordRefusal::storage("storing the blob", &e))
                }
            }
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
        | RelayProtocolError::DeserializationFailed(_)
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

/// The blobs a QUERY or a SUBSCRIBE backfill returns: none at a reserved
/// push routing id (§10.7.1 "No blob storage"), otherwise the live blobs
/// after `cursor` in ascending (`stored_at`, `blob_id`) order.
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
    if reserved.reserves(&routing_id) {
        return Ok(Vec::new());
    }
    storage
        .query(&routing_id, cursor, LifetimeFilter::Any, limit)
        .await
}

/// Serves one DELETE under its [`DeleteProof`] (ADR-004 operation 5): the
/// per-IP publish budget first, then the proof.
///
/// The node stores no delete claim and no write-key guard, so no proof
/// matches one and the node deletes nothing: a write-key DELETE gets
/// `4043`; a token DELETE gets `4041` for a retained record and `4043`
/// otherwise, a blob the node does not store included.
///
/// # Errors
///
/// `4020` over budget, `4041` for a retained record, `4043` for every other
/// DELETE, or `5000` when storage fails while reading the blob.
pub async fn delete_blob<S: BlobStorage>(
    storage: &S,
    proof: &DeleteProof,
    rate_limiter: &PublishRateLimiter,
    ip: IpAddr,
) -> Result<(), PublicRecordRefusal> {
    if !rate_limiter.check(ip).await {
        return Err(PublicRecordRefusal::new(
            code::RATE_LIMITED,
            "delete rate limit exceeded",
        ));
    }
    match proof {
        DeleteProof::WriteKey { .. } => {
            // Stub — see SCP-373
            Err(PublicRecordRefusal::new(
                code::DELETE_UNAUTHORIZED,
                "the routing id carries no write-key guard",
            ))
        }
        DeleteProof::Token { blob_id, .. } => {
            let held = storage
                .get(blob_id)
                .await
                .map_err(|e| PublicRecordRefusal::storage("reading the blob", &e))?;
            if held.is_some_and(|held| held.lifetime.is_retained()) {
                return Err(PublicRecordRefusal::new(
                    code::RETAINED_RECORD,
                    "the blob is a retained record",
                ));
            }
            // Stub — see SCP-343
            Err(PublicRecordRefusal::new(
                code::DELETE_UNAUTHORIZED,
                "no delete claim of a stored blob matches the token",
            ))
        }
    }
}

/// Deletes `blob_id` unless it is a retained record, which it refuses with
/// `4041` (§9.10.12). A [`PublicRecordStore`] calls it under the lock its
/// admission takes for `blob_id`.
///
/// # Errors
///
/// `4041` for a retained record, or `5000` when storage fails.
pub async fn delete_unretained<S: BlobStorage + ?Sized>(
    storage: &S,
    blob_id: &[u8; 32],
) -> Result<(), PublicRecordRefusal> {
    let held = storage
        .get(blob_id)
        .await
        .map_err(|e| PublicRecordRefusal::storage("reading the blob", &e))?;
    if held.is_some_and(|held| held.lifetime.is_retained()) {
        return Err(PublicRecordRefusal::new(
            code::RETAINED_RECORD,
            "the blob is a retained record",
        ));
    }
    storage
        .delete(blob_id)
        .await
        .map(|_| ())
        .map_err(|e| PublicRecordRefusal::storage("deleting the blob", &e))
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

    use super::super::storage::InMemoryBlobStorage;
    use super::*;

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
            None,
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
            None,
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
                None,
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
            None,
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

    #[tokio::test]
    async fn an_ordinary_ttl_blob_is_stored_and_passes_the_retained_check() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let stored = admit_publish(
            &PublicRecords::Refused,
            &storage,
            [3; 32],
            None,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            None,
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
                None,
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

    /// ADR-004 operation 5 on a node that stores no delete claim and no
    /// write-key guard: a token DELETE of a retained record is `4041`, of a
    /// TTL blob or of a blob the node never stored `4043`, a write-key
    /// DELETE `4043`, and the node deletes nothing.
    #[tokio::test]
    async fn delete_refuses_every_proof_and_deletes_nothing() -> TestResult {
        let storage = InMemoryBlobStorage::new();
        let limiter = PublishRateLimiter::new(100);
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
            Some(&[9; 32]),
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
