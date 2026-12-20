//! A host custody and its sealed stores, for tests of the context host
//! (`testing` only; no production build compiles this module).
//!
//! It creates and opens stores through [`crate::context::store`], the path a
//! running context's store takes, over an in-memory custody that holds one
//! host wrapping key, under the one connection fence its caller passes in.

use std::path::Path;
use std::sync::Arc;

use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};
use scp_sqlite_pools::ConnectionFence;

use super::{
    ContextSealedStorage, ContextStoreConfig, ContextStoreError, HostWrapping,
    create_context_store, open_context_store,
};
use crate::crypto::wrapping::ErasedCustody;

/// An in-memory host custody holding one host wrapping key, and the
/// connection fence every store it creates or opens is tracked by.
pub struct TestStoreHost {
    custody: ErasedCustody<InMemoryKeyCustody>,
    handle: KeyHandle,
    fence: ConnectionFence,
}

impl std::fmt::Debug for TestStoreHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStoreHost").finish_non_exhaustive()
    }
}

impl TestStoreHost {
    /// A custody with one new host wrapping key, whose stores open under
    /// `fence`.
    ///
    /// # Errors
    ///
    /// The custody's error when the key does not generate.
    pub async fn new(
        fence: ConnectionFence,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::HpkeP256).await?;
        Ok(Self {
            custody: ErasedCustody(custody),
            handle,
            fence,
        })
    }

    fn config(&self, path: &Path, genesis_hash: [u8; 32]) -> ContextStoreConfig {
        ContextStoreConfig {
            path: path.to_path_buf(),
            genesis_hash,
            fence: self.fence.clone(),
        }
    }

    /// Creates the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`HostWrapping::new`] and [`create_context_store`].
    pub async fn create(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, ContextStoreError> {
        let host = HostWrapping::new(&self.custody, &self.handle).await?;
        create_context_store(&host, self.config(path, genesis_hash)).await
    }

    /// Opens the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`HostWrapping::new`] and [`open_context_store`].
    pub async fn open(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, ContextStoreError> {
        let host = HostWrapping::new(&self.custody, &self.handle).await?;
        open_context_store(&host, self.config(path, genesis_hash)).await
    }
}
