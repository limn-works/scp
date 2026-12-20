//! Positive controls for the `compile_fail` doctests in
//! `scp_runtime_core::context::store`'s module documentation, and the one
//! public path through the store, run from outside the crate.
//!
//! `cargo nextest` runs no doctest, so each control that pairs with a
//! `compile_fail` doctest also runs here: if a control stops compiling, the
//! doctest's failure no longer proves the property it names.

#![cfg(all(feature = "context-store", feature = "testing"))]

use std::sync::Arc;

use scp_platform::traits::{KeyCustody, KeyType};
use scp_runtime_core::context::store::{
    ContextSealedStorage, ContextStoreConfig, ContextStoreError, FreshStorageKey, HostWrapping,
    ObjectKind, create_context_store, open_context_store, rotate_context_store,
};
use scp_runtime_core::crypto::wrapping::ErasedCustody;
use scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The public path: `HostWrapping::new` (the control for the `HostWrapping`
/// literal's E0451), `create_context_store` (the control for the private
/// `create`'s E0624), and `rotate_context_store`, whose `FreshStorageKey`
/// names the new `state_key_seq` (the control for the `FreshStorageKey`
/// literal's E0451).
#[tokio::test]
async fn store_path_runs_from_outside_the_crate() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(DhCountingCustody::new());
    let handle = custody.generate_keypair(KeyType::HpkeP256).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let host = HostWrapping::new(&erased, &handle).await?;
    let config = ContextStoreConfig {
        path: dir.path().join("context.db"),
        genesis_hash: [0x47; 32],
    };

    let mut store = create_context_store(&host, config.clone()).await?;
    store.put(ObjectKind::Chain, "entry/0", b"zero")?;
    let fresh: FreshStorageKey = rotate_context_store(&mut store, &host).await?;
    assert_eq!(fresh.state_key_seq(), 1);
    drop(store);

    let store = open_context_store(&host, config).await?;
    // A public method resolves as a path from outside the crate, so the
    // private `create` and `rotate` paths fail with E0624 for their privacy,
    // not for a wrong path.
    let state_key_seq: fn(&ContextSealedStorage) -> u64 = ContextSealedStorage::state_key_seq;
    assert_eq!(state_key_seq(&store), 1);
    assert_eq!(
        store.get(ObjectKind::Chain, "entry/0")?.map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// The store's public error type imports from the path the private
/// `StorageKey` does not, so that import fails for the key's privacy.
#[test]
fn public_store_items_resolve() {
    let error = ContextStoreError::NoStorageKeyWrap;
    assert!(error.to_string().contains("no storage key wrap"));
}
