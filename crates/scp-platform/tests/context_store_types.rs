//! Positive controls for the `compile_fail` doctests on
//! `scp_platform::context_store`'s key types.
//!
//! `cargo nextest` runs no doctest, so each control that pairs with a
//! `compile_fail` doctest also runs here: if a control stops compiling, the
//! doctest's failure no longer proves the property it names.

#![cfg(feature = "sqlite")]

use scp_platform::context_store::StorageKey;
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
