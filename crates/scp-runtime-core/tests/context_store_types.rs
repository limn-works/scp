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
use scp_runtime_core::context::actor::composite_signer::CompositeCommandSigner;
use scp_runtime_core::context::store::{
    ContextSealedStorage, ContextStoreConfig, ContextStoreError, FreshStorageKey, HostWrapping,
    ObjectKind, create_context_store, open_context_store, rotate_context_store,
};
use scp_runtime_core::crypto::wrapping::ErasedCustody;
use scp_runtime_types::crypto::kem_counting_custody::KemCountingCustody;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Compiles only for a `Send` value.
const fn sends<T: Send>(value: T) -> T {
    value
}

/// The public path: `HostWrapping::new` (the control for the `HostWrapping`
/// literal's E0451), `create_context_store`, an awaited `put` (the control
/// for the unawaited `put`'s E0308), and `rotate_context_store`, whose
/// `FreshStorageKey` names the new `state_key_seq` (the control for the
/// `FreshStorageKey` literal's E0451).
#[tokio::test]
async fn store_path_runs_from_outside_the_crate() -> TestResult {
    let dir = tempfile::tempdir()?;
    let custody = Arc::new(KemCountingCustody::new());
    let handle = custody.generate_keypair(KeyType::HpkeMlKem1024P384).await?;
    let erased = ErasedCustody(Arc::clone(&custody));
    let host_key = CompositeCommandSigner::new(Arc::new(
        scp_runtime_types::crypto::forgeries::seeded_key(0x48).map_err(|e| e.to_string())?,
    ));
    let host = HostWrapping::new(&erased, &handle, &host_key).await?;
    let config = ContextStoreConfig {
        path: dir.path().join("context.db"),
        genesis_hash: [0x47; 32],
        fence: scp_sqlite_pools::ConnectionFence::new()?,
    };

    // An actor's handler runs on a spawned task, so the store moves between
    // threads and its operations' futures do too.
    let mut store = sends(create_context_store(&host, config.clone()).await?);
    sends(store.put(ObjectKind::Chain, "entry/0", b"zero")).await?;
    let fresh: FreshStorageKey = rotate_context_store(&mut store, &host).await?;
    assert_eq!(fresh.state_key_seq(), 1);
    store.close().await?;

    let mut store: ContextSealedStorage = open_context_store(&host, config).await?;
    assert_eq!(store.state_key_seq(), 1);
    assert_eq!(
        store
            .get(ObjectKind::Chain, "entry/0")
            .await?
            .map(|v| v.to_vec()),
        Some(b"zero".to_vec())
    );
    Ok(())
}

/// The store's public error type imports from the path the private
/// `StorageKey` and `SealedStore` do not, so those imports fail (E0603) for
/// their privacy, not for a wrong path.
#[test]
fn public_store_items_resolve() {
    let error = ContextStoreError::NoStorageKeyWrap;
    assert!(error.to_string().contains("no storage key wrap"));
}
