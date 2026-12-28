//! Delete tokens and the delete claims they prove (ADR-004 operations 1 and
//! 5, `10-infrastructure-and-self-hosting.md` §10.4 **Deletion is bound to
//! the publisher**).
//!
//! A publisher draws a fresh 32-byte [`DeleteToken`] for each PUBLISH and
//! sends only its claim
//! ([`delete_token_hash`](scp_protocol::node::delete_claim::delete_token_hash));
//! the node keeps the hash as one of the row's delete claims, and a later
//! `DELETE` presents the token.
//!
//! The publishing side keeps each token in a [`DeleteTokenStore`] until the
//! blob's TTL ends. [`DeleteTokens`] is the one path every adapter that sends
//! ADR-004's `DELETE` draws, keeps and presents tokens through.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use scp_protocol::node::delete_claim::DeleteToken;
use scp_relay_client::{DeleteProof, code, sanitize_relay_text};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::TransportError;

/// Where a publisher keeps the `delete_token` of each PUBLISH it sent, by the
/// node it sent it to and the blob's `blob_id`, until the blob's TTL ends
/// (ADR-004 operations 1 and 5).
///
/// `node` names the node the token's claim lives at, so a blob published to
/// two nodes holds two tokens, one at each. A store holds at most
/// [`MAX_HELD_TOKENS`] tokens for one `node`, `routing_id` and `blob_id`,
/// because a node keeps no more claims than that for the row it stores at
/// one routing id; one blob published at many routing ids holds a token for
/// each.
///
/// Its production implementation persists in the instance's storage
/// ([`StorageDeleteTokenStore`]). The
/// adapter that publishes receives the store through its initializer.
#[async_trait::async_trait]
pub trait DeleteTokenStore: Send + Sync + fmt::Debug {
    /// Keeps `token` for `blob_id` published at `routing_id` on `node` for
    /// `ttl_secs` seconds from now.
    ///
    /// # Errors
    ///
    /// [`TransportError::delete_tokens_full`] when the store already holds
    /// [`MAX_HELD_TOKENS`] live tokens for that `node`, `routing_id` and
    /// `blob_id`, keeping none, so no PUBLISH carries a claim whose token was
    /// discarded; [`TransportError::DeleteTokenStore`] when the backing
    /// storage fails.
    async fn keep(
        &self,
        node: &str,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
        token: &DeleteToken,
        ttl_secs: u32,
    ) -> Result<(), TransportError>;

    /// The tokens held for `blob_id` at `node`, at every routing id, whose
    /// TTL has not ended, in the order they were kept; empty when it holds
    /// none.
    ///
    /// # Errors
    ///
    /// [`TransportError::DeleteTokenStore`] when the backing storage fails.
    async fn held(
        &self,
        node: &str,
        blob_id: &[u8; 32],
    ) -> Result<Vec<DeleteToken>, TransportError>;

    /// Drops `token` for `blob_id` at `node`; a token it does not hold is a
    /// no-op.
    ///
    /// # Errors
    ///
    /// [`TransportError::DeleteTokenStore`] when the backing storage fails.
    async fn release(
        &self,
        node: &str,
        blob_id: &[u8; 32],
        token: &DeleteToken,
    ) -> Result<(), TransportError>;
}

/// The most tokens a [`DeleteTokenStore`] holds for one node, routing id and
/// blob: the most delete claims a node keeps for the row of one blob at one
/// routing id (ADR-004 operation 1).
pub const MAX_HELD_TOKENS: usize = crate::native::storage::MAX_DELETE_CLAIMS;

/// The token one PUBLISH drew, kept before the PUBLISH is sent.
#[derive(Debug)]
pub struct DrawnToken {
    blob_id: [u8; 32],
    token: DeleteToken,
    hash: [u8; 32],
}

impl DrawnToken {
    /// `SHA-256(blob)`, the `blob_id` every node assigns the blob.
    #[must_use]
    pub const fn blob_id(&self) -> &[u8; 32] {
        &self.blob_id
    }

    /// The PUBLISH's `delete_token_hash`.
    #[must_use]
    pub const fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

/// A node's answer to one `DELETE`, in the shape each binding decodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteAnswer {
    /// `OK`: the node removed the claim the token proves.
    Ok,
    /// `ERR` with its ADR-004 code and the node's text.
    Err {
        /// The ADR-004 error code.
        code: u16,
        /// The node's text, unsanitized.
        msg: String,
    },
    /// Any other frame.
    Unexpected,
}

/// One adapter's delete tokens: the store it was built with and the node it
/// publishes to. Every adapter that sends ADR-004's `DELETE` draws, keeps and
/// presents tokens through it.
#[derive(Debug, Clone)]
pub struct DeleteTokens {
    store: Arc<dyn DeleteTokenStore>,
    node: String,
}

impl DeleteTokens {
    /// Tokens for the adapter that publishes to `node`, kept in `store`.
    #[must_use]
    pub fn new(store: Arc<dyn DeleteTokenStore>, node: impl Into<String>) -> Self {
        Self {
            store,
            node: node.into(),
        }
    }

    /// The node these tokens' claims live at.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.node
    }

    /// Draws a fresh token for a PUBLISH of `blob` at `routing_id` with a
    /// `ttl_secs` TTL and keeps it, before the PUBLISH is sent, so no claim
    /// reaches a node without its token held.
    ///
    /// # Errors
    ///
    /// [`TransportError::delete_tokens_full`] when the store holds the most
    /// tokens one blob takes at this routing id on this node, and
    /// [`TransportError::DeleteTokenStore`] when the store fails; the caller
    /// then sends no PUBLISH.
    pub async fn draw(
        &self,
        routing_id: &[u8; 32],
        blob: &[u8],
        ttl_secs: u32,
    ) -> Result<DrawnToken, TransportError> {
        let blob_id: [u8; 32] = Sha256::digest(blob).into();
        let token = DeleteToken::draw();
        let hash = token.claim(&blob_id);
        self.store
            .keep(&self.node, routing_id, &blob_id, &token, ttl_secs)
            .await?;
        Ok(DrawnToken {
            blob_id,
            token,
            hash,
        })
    }

    /// Drops the token of a PUBLISH the node refused, so the store holds no
    /// token whose claim no node keeps. A store failure is logged, not
    /// returned: the PUBLISH's own refusal is the caller's answer, and the
    /// token's TTL ends it anyway.
    pub async fn refused(&self, drawn: &DrawnToken) {
        if let Err(e) = self
            .store
            .release(&self.node, &drawn.blob_id, &drawn.token)
            .await
        {
            tracing::warn!(error = %e, "could not drop the token of a refused PUBLISH");
        }
    }

    /// Deletes `blob_id` at this node (ADR-004 operation 5): presents each
    /// held token in a `DELETE` through `send`, dropping each token the node
    /// answers `OK`, or `4043` because it keeps no claim the token proves.
    ///
    /// Sends nothing for a `blob_id` it holds no token for. A transport
    /// failure or any other `ERR` stops the run and keeps the tokens not yet
    /// answered.
    ///
    /// # Errors
    ///
    /// [`TransportError::no_delete_token`] when no token is held;
    /// [`TransportError::RelayRejected`] with the first `ERR` the node
    /// answered; [`TransportError::ProtocolError`] for any other frame; the
    /// transport's own error; or [`TransportError::DeleteTokenStore`].
    pub async fn delete<F, Fut>(
        &self,
        blob_id: &[u8; 32],
        mut send: F,
    ) -> Result<(), TransportError>
    where
        F: FnMut(DeleteProof) -> Fut + Send,
        Fut: Future<Output = Result<DeleteAnswer, TransportError>> + Send,
    {
        let held = self.store.held(&self.node, blob_id).await?;
        if held.is_empty() {
            return Err(TransportError::no_delete_token());
        }
        let mut first_refusal: Option<TransportError> = None;
        for token in held {
            let proof = DeleteProof::Token {
                blob_id: *blob_id,
                delete_token: *token.expose(),
            };
            match send(proof).await? {
                DeleteAnswer::Ok => {
                    self.store.release(&self.node, blob_id, &token).await?;
                }
                DeleteAnswer::Err { code, msg } => {
                    let refusal = TransportError::RelayRejected {
                        code,
                        msg: sanitize_relay_text(&msg),
                    };
                    if code != code::DELETE_UNAUTHORIZED {
                        return Err(first_refusal.unwrap_or(refusal));
                    }
                    // The node keeps no claim this token proves, so no later
                    // DELETE can use it.
                    self.store.release(&self.node, blob_id, &token).await?;
                    first_refusal.get_or_insert(refusal);
                }
                DeleteAnswer::Unexpected => {
                    return Err(first_refusal.unwrap_or_else(|| {
                        TransportError::ProtocolError("unexpected response to DELETE".to_owned())
                    }));
                }
            }
        }
        first_refusal.map_or(Ok(()), Err)
    }
}

// ---------------------------------------------------------------------------
// StorageDeleteTokenStore — the production store over the instance's Storage
// ---------------------------------------------------------------------------

/// Key prefix of the held delete tokens.
const DELETE_TOKEN_PREFIX: &str = "transport/delete_token/";

/// How often [`StorageDeleteTokenStore::keep`] sweeps every record for
/// tokens whose TTL ended.
const SWEEP_INTERVAL_SECS: u64 = 3600;

/// One held token's stored bytes: the routing id it was published at, the
/// token, then its expiry in Unix seconds big-endian.
const ENTRY_LEN: usize = 72;

/// One held token: the routing id its PUBLISH named, the token and its
/// expiry in Unix seconds.
type Entry = ([u8; 32], DeleteToken, u64);

/// The [`DeleteTokenStore`] that persists in the instance's
/// [`Storage`](scp_platform::Storage): the production store.
///
/// One record per node and blob, at
/// `transport/delete_token/{hex(SHA-256(node))}/{hex(blob_id)}`, holding
/// entries of the routing id, the token and its expiry in Unix seconds, at
/// most [`MAX_HELD_TOKENS`] of them per routing id. A token past its expiry is never handed back; `keep` drops a
/// record's expired entries when it rewrites it, and sweeps every record once
/// an hour.
pub struct StorageDeleteTokenStore<S> {
    storage: Arc<S>,
    clock: Arc<dyn scp_clock::Clock>,
    /// Serializes each read-modify-write of a record, and holds the Unix
    /// second of the next sweep.
    next_sweep: tokio::sync::Mutex<u64>,
}

impl<S> fmt::Debug for StorageDeleteTokenStore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageDeleteTokenStore")
            .field("storage", &"<Storage>")
            .finish_non_exhaustive()
    }
}

impl<S: scp_platform::Storage + 'static> StorageDeleteTokenStore<S> {
    /// A store over `storage`, reading expiry against `clock`.
    #[must_use]
    pub fn new(storage: Arc<S>, clock: Arc<dyn scp_clock::Clock>) -> Self {
        Self {
            storage,
            clock,
            next_sweep: tokio::sync::Mutex::new(0),
        }
    }

    fn key(node: &str, blob_id: &[u8; 32]) -> String {
        let node_hash: [u8; 32] = Sha256::digest(node.as_bytes()).into();
        format!(
            "{DELETE_TOKEN_PREFIX}{}/{}",
            hex::encode(node_hash),
            hex::encode(blob_id)
        )
    }

    /// The live entries of the record at `key`.
    async fn read(&self, key: &str, now: u64) -> Result<Vec<Entry>, TransportError> {
        let bytes = Zeroizing::new(
            self.storage
                .retrieve(key)
                .await
                .map_err(|e| store_error(&e))?
                .unwrap_or_default(),
        );
        let (chunks, rest) = bytes.as_chunks::<ENTRY_LEN>();
        if !rest.is_empty() {
            return Err(TransportError::DeleteTokenStore(
                "a held delete token record is malformed".to_owned(),
            ));
        }
        let mut entries = Vec::with_capacity(chunks.len());
        for entry in chunks {
            let (routing, rest) = entry.split_at(32);
            let (token, expiry) = rest.split_at(32);
            let mut routing_id = [0u8; 32];
            routing_id.copy_from_slice(routing);
            let mut token_bytes = [0u8; 32];
            token_bytes.copy_from_slice(token);
            let token = DeleteToken::from_bytes(token_bytes);
            token_bytes.zeroize();
            let mut expiry_bytes = [0u8; 8];
            expiry_bytes.copy_from_slice(expiry);
            let expires_at = u64::from_be_bytes(expiry_bytes);
            if expires_at > now {
                entries.push((routing_id, token, expires_at));
            }
        }
        Ok(entries)
    }

    /// Writes `entries` at `key`, or deletes the record when none is left.
    async fn write(&self, key: &str, entries: &[Entry]) -> Result<(), TransportError> {
        if entries.is_empty() {
            return self.storage.delete(key).await.map_err(|e| store_error(&e));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(entries.len() * ENTRY_LEN));
        for (routing_id, token, expires_at) in entries {
            bytes.extend_from_slice(routing_id);
            bytes.extend_from_slice(token.expose());
            bytes.extend_from_slice(&expires_at.to_be_bytes());
        }
        self.storage
            .store(key, &bytes)
            .await
            .map_err(|e| store_error(&e))
    }

    /// Rewrites every record without its expired entries.
    async fn sweep(&self, now: u64) -> Result<(), TransportError> {
        let keys = self
            .storage
            .list_keys(DELETE_TOKEN_PREFIX)
            .await
            .map_err(|e| store_error(&e))?;
        for key in keys {
            let live = self.read(&key, now).await?;
            self.write(&key, &live).await?;
        }
        Ok(())
    }
}

fn store_error(e: &scp_platform::PlatformError) -> TransportError {
    TransportError::DeleteTokenStore(e.to_string())
}

#[async_trait::async_trait]
impl<S: scp_platform::Storage + 'static> DeleteTokenStore for StorageDeleteTokenStore<S> {
    async fn keep(
        &self,
        node: &str,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
        token: &DeleteToken,
        ttl_secs: u32,
    ) -> Result<(), TransportError> {
        let mut next_sweep = self.next_sweep.lock().await;
        let now = self.clock.now_secs();
        if now >= *next_sweep {
            self.sweep(now).await?;
            *next_sweep = now.saturating_add(SWEEP_INTERVAL_SECS);
        }
        let key = Self::key(node, blob_id);
        let mut entries = self.read(&key, now).await?;
        let at_routing_id = entries.iter().filter(|(at, ..)| at == routing_id).count();
        if at_routing_id >= MAX_HELD_TOKENS {
            drop(next_sweep);
            return Err(TransportError::delete_tokens_full());
        }
        entries.push((
            *routing_id,
            token.clone(),
            now.saturating_add(u64::from(ttl_secs)),
        ));
        let written = self.write(&key, &entries).await;
        drop(next_sweep);
        written
    }

    async fn held(
        &self,
        node: &str,
        blob_id: &[u8; 32],
    ) -> Result<Vec<DeleteToken>, TransportError> {
        let now = self.clock.now_secs();
        let entries = self.read(&Self::key(node, blob_id), now).await?;
        Ok(entries.into_iter().map(|(_, token, _)| token).collect())
    }

    async fn release(
        &self,
        node: &str,
        blob_id: &[u8; 32],
        token: &DeleteToken,
    ) -> Result<(), TransportError> {
        let guard = self.next_sweep.lock().await;
        let now = self.clock.now_secs();
        let key = Self::key(node, blob_id);
        let mut entries = self.read(&key, now).await?;
        entries.retain(|(_, held, _)| !held.same(token));
        let written = self.write(&key, &entries).await;
        drop(guard);
        written
    }
}

/// The store of an instance that holds no storage: every call fails closed
/// with [`TransportError::DeleteTokenStore`].
///
/// A PUBLISH through it fails before it is sent, because the adapter cannot
/// keep the token that DELETE needs (ADR-004 operations 1 and 5), and a
/// DELETE through it fails without sending. An instance with storage passes a
/// [`StorageDeleteTokenStore`] over that storage instead.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableDeleteTokenStore;

impl UnavailableDeleteTokenStore {
    fn refusal() -> TransportError {
        TransportError::DeleteTokenStore(
            "this instance holds no storage to keep delete tokens in".to_owned(),
        )
    }
}

#[async_trait::async_trait]
impl DeleteTokenStore for UnavailableDeleteTokenStore {
    async fn keep(
        &self,
        _node: &str,
        _routing_id: &[u8; 32],
        _blob_id: &[u8; 32],
        _token: &DeleteToken,
        _ttl_secs: u32,
    ) -> Result<(), TransportError> {
        Err(Self::refusal())
    }

    async fn held(
        &self,
        _node: &str,
        _blob_id: &[u8; 32],
    ) -> Result<Vec<DeleteToken>, TransportError> {
        Err(Self::refusal())
    }

    async fn release(
        &self,
        _node: &str,
        _blob_id: &[u8; 32],
        _token: &DeleteToken,
    ) -> Result<(), TransportError> {
        Err(Self::refusal())
    }
}

/// The tokens a [`TestDeleteTokenStore`] holds, by node and `blob_id`, each
/// with the routing id its PUBLISH named.
#[cfg(test)]
type HeldTokens = std::collections::HashMap<(String, [u8; 32]), Vec<([u8; 32], DeleteToken)>>;

/// A [`DeleteTokenStore`] in process memory for this crate's unit tests.
///
/// It loses every token when the process exits; tests in other crates use
/// `scp_testing::delete_tokens::MemoryDeleteTokenStore`.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct TestDeleteTokenStore {
    held: std::sync::Mutex<HeldTokens>,
}

#[cfg(test)]
impl TestDeleteTokenStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every token held for `blob_id` at `node`, without the async trait.
    #[must_use]
    pub fn tokens(&self, node: &str, blob_id: &[u8; 32]) -> Vec<DeleteToken> {
        self.with_held(|held| {
            held.get(&(node.to_owned(), *blob_id))
                .map(|tokens| tokens.iter().map(|(_, token)| token.clone()).collect())
                .unwrap_or_default()
        })
    }

    fn with_held<T>(&self, f: impl FnOnce(&mut HeldTokens) -> T) -> T {
        f(&mut self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl DeleteTokenStore for TestDeleteTokenStore {
    async fn keep(
        &self,
        node: &str,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
        token: &DeleteToken,
        _ttl_secs: u32,
    ) -> Result<(), TransportError> {
        self.with_held(|held| {
            let tokens = held.entry((node.to_owned(), *blob_id)).or_default();
            if tokens.iter().filter(|(at, _)| at == routing_id).count() >= MAX_HELD_TOKENS {
                return Err(TransportError::delete_tokens_full());
            }
            tokens.push((*routing_id, token.clone()));
            Ok(())
        })
    }

    async fn held(
        &self,
        node: &str,
        blob_id: &[u8; 32],
    ) -> Result<Vec<DeleteToken>, TransportError> {
        Ok(self.tokens(node, blob_id))
    }

    async fn release(
        &self,
        node: &str,
        blob_id: &[u8; 32],
        token: &DeleteToken,
    ) -> Result<(), TransportError> {
        self.with_held(|held| {
            let key = (node.to_owned(), *blob_id);
            if let Some(tokens) = held.get_mut(&key) {
                tokens.retain(|(_, t)| !t.same(token));
                if tokens.is_empty() {
                    held.remove(&key);
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_protocol::node::delete_claim::delete_token_hash;

    const ROUTING_ID: [u8; 32] = [0x2A; 32];

    fn tokens(store: &Arc<TestDeleteTokenStore>, node: &str) -> DeleteTokens {
        DeleteTokens::new(Arc::clone(store) as Arc<dyn DeleteTokenStore>, node)
    }

    /// `delete` of a blob with no held token calls `send` zero times and
    /// returns the typed error. Fails if it sent a DELETE anyway.
    #[tokio::test]
    async fn delete_without_a_token_sends_nothing() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let mut sent = 0;
        let err = tokens(&store, "n")
            .delete(&[7; 32], |_| {
                sent += 1;
                async { Ok(DeleteAnswer::Ok) }
            })
            .await
            .unwrap_err();
        assert_eq!(sent, 0);
        assert_eq!(
            err.to_string(),
            TransportError::no_delete_token().to_string()
        );
    }

    /// An instance with no storage fails a PUBLISH before it is sent and a
    /// DELETE without sending: `draw` and `delete` both return the store's
    /// typed error. Fails if either succeeded or `delete` sent a DELETE.
    #[tokio::test]
    async fn an_instance_without_storage_fails_closed() {
        let t = DeleteTokens::new(Arc::new(UnavailableDeleteTokenStore), "n");
        assert!(matches!(
            t.draw(&ROUTING_ID, b"blob", 60).await,
            Err(TransportError::DeleteTokenStore(_))
        ));
        let mut sent = 0;
        let err = t
            .delete(&[7; 32], |_| {
                sent += 1;
                async { Ok(DeleteAnswer::Ok) }
            })
            .await
            .unwrap_err();
        assert_eq!(sent, 0);
        assert!(matches!(err, TransportError::DeleteTokenStore(_)));
    }

    /// A drawn token is kept under SHA-256 of the blob, its hash is the
    /// claim of that token, and `delete` presents it and drops it on `OK`.
    /// Fails if the token were not kept, the hash bound another blob id, or
    /// the token survived its `OK`.
    #[tokio::test]
    async fn publish_then_delete_presents_and_drops_the_token() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let t = tokens(&store, "n");
        let drawn = t.draw(&ROUTING_ID, b"blob", 60).await.unwrap();
        let blob_id: [u8; 32] = Sha256::digest(b"blob").into();
        assert_eq!(drawn.blob_id(), &blob_id);
        let held = store.tokens("n", &blob_id);
        assert_eq!(held.len(), 1);
        assert_eq!(drawn.hash(), delete_token_hash(&blob_id, held[0].expose()));

        let mut presented = Vec::new();
        t.delete(&blob_id, |proof| {
            presented.push(proof);
            async { Ok(DeleteAnswer::Ok) }
        })
        .await
        .unwrap();
        assert_eq!(presented.len(), 1);
        assert!(matches!(
            presented[0],
            DeleteProof::Token { blob_id: id, delete_token }
                if id == blob_id && held[0].same(&DeleteToken::from_bytes(delete_token))
        ));
        assert!(store.tokens("n", &blob_id).is_empty());
    }

    /// A `4043` drops the token and is returned; a `4020` keeps it. Fails if
    /// a refusal were reported as `Ok` or a retryable refusal lost the token.
    #[tokio::test]
    async fn refusals_map_to_the_typed_error() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let t = tokens(&store, "n");
        let drawn = t.draw(&ROUTING_ID, b"blob", 60).await.unwrap();
        let blob_id = *drawn.blob_id();

        let err = t
            .delete(&blob_id, |_| async {
                Ok(DeleteAnswer::Err {
                    code: code::RATE_LIMITED,
                    msg: "slow".to_owned(),
                })
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransportError::RelayRejected { code, .. } if code == code::RATE_LIMITED)
        );
        assert_eq!(store.tokens("n", &blob_id).len(), 1);

        let err = t
            .delete(&blob_id, |_| async {
                Ok(DeleteAnswer::Err {
                    code: code::DELETE_UNAUTHORIZED,
                    msg: "no".to_owned(),
                })
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransportError::RelayRejected { code, .. } if code == code::DELETE_UNAUTHORIZED)
        );
        assert!(store.tokens("n", &blob_id).is_empty());
    }

    /// A refused PUBLISH drops its token. Fails if `refused` kept it.
    #[tokio::test]
    async fn a_refused_publish_drops_its_token() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let t = tokens(&store, "n");
        let drawn = t.draw(&ROUTING_ID, b"blob", 60).await.unwrap();
        t.refused(&drawn).await;
        assert!(store.tokens("n", drawn.blob_id()).is_empty());
    }

    /// The bytes of `tokens`, for an assertion (a token has no `==`).
    fn exposed(tokens: &[DeleteToken]) -> Vec<[u8; 32]> {
        tokens.iter().map(|token| *token.expose()).collect()
    }

    /// At the token cap, `draw` returns the typed error and no hash, so the
    /// adapter sends no PUBLISH whose claim's token it discarded, and the
    /// store still holds 16 tokens. Fails if `draw` returned a hash past the
    /// cap.
    #[tokio::test]
    async fn a_draw_past_the_cap_returns_no_hash() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let t = tokens(&store, "n");
        for _ in 0..MAX_HELD_TOKENS {
            t.draw(&ROUTING_ID, b"blob", 60).await.unwrap();
        }
        let refused = t.draw(&ROUTING_ID, b"blob", 60).await.unwrap_err();
        assert_eq!(
            refused.to_string(),
            TransportError::delete_tokens_full().to_string()
        );
        let blob_id: [u8; 32] = Sha256::digest(b"blob").into();
        assert_eq!(store.tokens("n", &blob_id).len(), MAX_HELD_TOKENS);
    }

    /// One blob published at 17 routing ids on one node draws 17 tokens,
    /// because the node keeps a row, and its claims, per routing id; and
    /// `delete` presents every one. Fails if the cap counted the blob across
    /// routing ids, which would drop the 17th recipient's PUBLISH.
    #[tokio::test]
    async fn one_blob_at_seventeen_routing_ids_draws_seventeen_tokens() {
        let store = Arc::new(TestDeleteTokenStore::new());
        let t = tokens(&store, "n");
        for i in 0..=MAX_HELD_TOKENS {
            let routing_id = [u8::try_from(i).unwrap(); 32];
            t.draw(&routing_id, b"fanned", 60).await.unwrap();
        }
        let blob_id: [u8; 32] = Sha256::digest(b"fanned").into();
        let mut presented = 0;
        t.delete(&blob_id, |_| {
            presented += 1;
            async { Ok(DeleteAnswer::Ok) }
        })
        .await
        .unwrap();
        assert_eq!(presented, MAX_HELD_TOKENS + 1);
        assert!(store.tokens("n", &blob_id).is_empty());
    }

    mod storage_store {
        use super::*;
        use scp_clock::TestClock;
        use scp_platform::Storage;

        fn store() -> (
            StorageDeleteTokenStore<scp_platform::in_memory::InMemoryStorage>,
            Arc<scp_platform::in_memory::InMemoryStorage>,
            Arc<TestClock>,
        ) {
            let storage = Arc::new(scp_platform::in_memory::InMemoryStorage::new());
            let clock = Arc::new(TestClock::new(1_000));
            (
                StorageDeleteTokenStore::new(Arc::clone(&storage), Arc::clone(&clock) as _),
                storage,
                clock,
            )
        }

        /// Tokens persist per node and blob, come back in order, a 17th at
        /// one routing id is refused with the typed error and kept nowhere
        /// while another routing id takes it, and a released token is gone.
        /// Fails if two nodes shared a record, the cap were not applied per
        /// routing id, the 17th were accepted silently, or `release` dropped
        /// the wrong token.
        #[tokio::test]
        async fn keeps_per_node_refuses_a_seventeenth_and_releases() {
            let (store, storage, _) = store();
            let tokens: Vec<DeleteToken> = (0..17u8)
                .map(|i| DeleteToken::from_bytes([i; 32]))
                .collect();
            for token in &tokens[..16] {
                store
                    .keep("a", &ROUTING_ID, &[1; 32], token, 60)
                    .await
                    .unwrap();
            }
            let full = store
                .keep("a", &ROUTING_ID, &[1; 32], &tokens[16], 60)
                .await
                .unwrap_err();
            assert_eq!(
                full.to_string(),
                TransportError::delete_tokens_full().to_string()
            );
            store
                .keep("b", &ROUTING_ID, &[1; 32], &tokens[0], 60)
                .await
                .unwrap();
            // Another routing id of the same blob has a cap of its own.
            store
                .keep("a", &[0x2B; 32], &[1; 32], &tokens[16], 60)
                .await
                .unwrap();
            assert_eq!(
                exposed(&store.held("a", &[1; 32]).await.unwrap()),
                exposed(&tokens)
            );
            assert_eq!(
                exposed(&store.held("b", &[1; 32]).await.unwrap()),
                exposed(&tokens[..1])
            );

            store.release("a", &[1; 32], &tokens[0]).await.unwrap();
            assert_eq!(
                exposed(&store.held("a", &[1; 32]).await.unwrap()),
                exposed(&tokens[1..])
            );
            assert_eq!(store.held("b", &[1; 32]).await.unwrap().len(), 1);
            assert_eq!(
                storage.list_keys(DELETE_TOKEN_PREFIX).await.unwrap().len(),
                2
            );
        }

        /// A token past its TTL is not handed back, and the hourly sweep
        /// removes its record. Fails if an expired token were presented or
        /// expired records grew without bound.
        #[tokio::test]
        async fn expired_tokens_are_dropped() {
            let (store, storage, clock) = store();
            store
                .keep(
                    "a",
                    &ROUTING_ID,
                    &[1; 32],
                    &DeleteToken::from_bytes([9; 32]),
                    60,
                )
                .await
                .unwrap();
            clock.advance(60);
            assert!(store.held("a", &[1; 32]).await.unwrap().is_empty());

            clock.advance(SWEEP_INTERVAL_SECS);
            store
                .keep(
                    "a",
                    &ROUTING_ID,
                    &[2; 32],
                    &DeleteToken::from_bytes([8; 32]),
                    60,
                )
                .await
                .unwrap();
            let keys = storage.list_keys(DELETE_TOKEN_PREFIX).await.unwrap();
            assert_eq!(
                keys,
                vec![StorageDeleteTokenStore::<
                    scp_platform::in_memory::InMemoryStorage,
                >::key("a", &[2; 32])]
            );
        }
    }
}
