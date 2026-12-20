//! A host custody and its sealed stores, for tests of the context host
//! (`testing` only; no production build compiles this module).
//!
//! It creates and opens stores through [`crate::context::store`], the path a
//! running context's store takes, over an in-memory custody that holds one
//! host wrapping key.

use std::path::Path;
use std::sync::Arc;

use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};
use scp_protocol::crypto::hpke::p256::P256Point;

use super::ContextSealedStorage;
use crate::context::store::{
    HostWrapping, StorageKeyError, create_context_store, open_context_store,
};
use crate::crypto::wrapping::ErasedCustody;

/// An in-memory host custody holding one host wrapping key.
pub struct TestStoreHost {
    custody: ErasedCustody<InMemoryKeyCustody>,
    handle: KeyHandle,
    host_wrap_key: P256Point,
}

impl std::fmt::Debug for TestStoreHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestStoreHost").finish_non_exhaustive()
    }
}

impl TestStoreHost {
    /// A custody with one new host wrapping key.
    ///
    /// # Errors
    ///
    /// The custody's error, or the point's, when the key does not generate.
    pub async fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let custody = Arc::new(InMemoryKeyCustody::new());
        let handle = custody.generate_keypair(KeyType::HpkeP256).await?;
        let public = custody.public_key(&handle).await?;
        let host_wrap_key = P256Point::try_from(public.as_bytes())?;
        Ok(Self {
            custody: ErasedCustody(custody),
            handle,
            host_wrap_key,
        })
    }

    fn wrapping(&self) -> HostWrapping<'_> {
        HostWrapping {
            custody: &self.custody,
            handle: &self.handle,
            host_wrap_key: &self.host_wrap_key,
        }
    }

    /// Creates the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`create_context_store`].
    pub async fn create(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, StorageKeyError> {
        create_context_store(self.wrapping(), path, genesis_hash).await
    }

    /// Opens the store of `genesis_hash` at `path`.
    ///
    /// # Errors
    ///
    /// The errors of [`open_context_store`].
    pub async fn open(
        &self,
        path: &Path,
        genesis_hash: [u8; 32],
    ) -> Result<ContextSealedStorage, StorageKeyError> {
        open_context_store(self.wrapping(), path, genesis_hash).await
    }
}
