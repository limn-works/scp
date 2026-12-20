//! Positive controls for the `compile_fail` doctests on
//! `scp_runtime_core::context::store`'s key types.
//!
//! `cargo nextest` runs no doctest, so each control that pairs with a
//! `compile_fail` doctest also runs here: if a control stops compiling, the
//! doctest's failure no longer proves the property it names.

#![cfg(feature = "context-store")]

use scp_runtime_core::context::store::{
    ContextSealedStorage, CreateStoreConfig, RotationInput, StorageKey, StoredWrap,
};
use zeroize::Zeroizing;

/// A `StorageKey` moves, and its `Debug` prints no key byte; its `clone`
/// doctest fails with E0599 for want of `Clone`, not for another reason.
#[test]
fn storage_key_moves_and_redacts() {
    let key = StorageKey::from_bytes(Zeroizing::new([7u8; 32]));
    let moved = key;
    assert_eq!(format!("{moved:?}"), "StorageKey(..)");
    assert_eq!(moved.as_bytes(), &[7u8; 32]);
}

/// The `FreshStorageKey` a rotation returns names the store's new
/// `state_key_seq`; its struct-literal doctest fails with E0451 for its
/// private field, not for another reason.
#[test]
fn fresh_storage_key_comes_from_rotate() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("context.db");
    let wrap = |b: u8| StoredWrap {
        enc: [b; 65],
        ct: [b; 48],
    };
    let mut store = ContextSealedStorage::create(CreateStoreConfig {
        path: &path,
        genesis_hash: [1; 32],
        storage_key: StorageKey::from_bytes(Zeroizing::new([2; 32])),
        wrap: wrap(3),
    })?;
    let fresh = store.rotate(RotationInput {
        new_key: StorageKey::from_bytes(Zeroizing::new([4; 32])),
        new_seq: 1,
        new_wrap: wrap(5),
    })?;
    assert_eq!(fresh.state_key_seq(), 1);
    assert_eq!(store.state_key_seq(), 1);
    Ok(())
}
