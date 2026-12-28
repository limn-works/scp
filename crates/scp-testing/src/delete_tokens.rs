//! A delete token store in process memory for tests (ADR-004 operations 1
//! and 5): what an adapter's initializer takes when a test has no instance
//! storage to persist tokens in.

use std::sync::{Arc, Mutex};

use scp_transport::error::TransportError;

/// The tokens a [`MemoryDeleteTokenStore`] holds, by node and `blob_id`,
/// each with the routing id its PUBLISH named.
type HeldTokens = std::collections::HashMap<
    (String, [u8; 32]),
    Vec<([u8; 32], scp_protocol::node::delete_claim::DeleteToken)>,
>;

/// A delete token store in process memory, for tests.
///
/// It implements [`DeleteTokenStore`](scp_transport::delete_token::DeleteTokenStore)
/// with the production store's cap per routing id and refusal, compares tokens in
/// constant time as the production store does, ignores TTLs, and loses
/// every token when
/// the process exits. Production adapters persist tokens through
/// `scp_transport::delete_token::StorageDeleteTokenStore`.
#[derive(Debug, Default)]
pub struct MemoryDeleteTokenStore {
    held: Mutex<HeldTokens>,
}

impl MemoryDeleteTokenStore {
    /// An empty store behind the trait object an adapter's initializer takes.
    #[must_use]
    pub fn shared() -> Arc<dyn scp_transport::delete_token::DeleteTokenStore> {
        Arc::new(Self::default())
    }

    /// Every token held for `blob_id` at `node`.
    #[must_use]
    pub fn tokens(
        &self,
        node: &str,
        blob_id: &[u8; 32],
    ) -> Vec<scp_protocol::node::delete_claim::DeleteToken> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(node.to_owned(), *blob_id))
            .map(|tokens| tokens.iter().map(|(_, token)| token.clone()).collect())
            .unwrap_or_default()
    }

    fn with_held<T>(&self, f: impl FnOnce(&mut HeldTokens) -> T) -> T {
        f(&mut self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

#[async_trait::async_trait]
impl scp_transport::delete_token::DeleteTokenStore for MemoryDeleteTokenStore {
    async fn keep(
        &self,
        node: &str,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
        token: &scp_protocol::node::delete_claim::DeleteToken,
        _ttl_secs: u32,
    ) -> Result<(), TransportError> {
        self.with_held(|held| {
            let tokens = held.entry((node.to_owned(), *blob_id)).or_default();
            let at_routing_id = tokens.iter().filter(|(at, _)| at == routing_id).count();
            if at_routing_id >= scp_transport::delete_token::MAX_HELD_TOKENS {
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
    ) -> Result<Vec<scp_protocol::node::delete_claim::DeleteToken>, TransportError> {
        Ok(self.tokens(node, blob_id))
    }

    async fn release(
        &self,
        node: &str,
        blob_id: &[u8; 32],
        token: &scp_protocol::node::delete_claim::DeleteToken,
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
