//! Conformance tests for `RedbBlobStore`.
//!
//! Applies the [`blob_store_conformance`] macro to validate the redb-backed
//! blob storage against spec section 17.7.
#![cfg(feature = "redb-blob")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use scp_transport::native::redb_blob::RedbBlobStore;
use scp_transport::native::storage::ClockFn;

fn make_redb_blob_store() -> (RedbBlobStore, Arc<AtomicU64>) {
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let clock_fn: ClockFn = {
        let c = clock.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let store = RedbBlobStore::temporary_with_clock(clock_fn).expect("redb should open");
    (store, clock)
}

// The blob store conformance suite (spec section 17.11).
scp_testing::blob_store_conformance!(make_redb_blob_store());

/// ADR-004 operation 1: delete claims survive closing and reopening the
/// store over the same database file.
#[tokio::test]
async fn delete_claims_survive_a_reopen() {
    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let path = dir.path().join("blobs.redb");
    let (clock_fn, _clock) = scp_testing::conformance::blob_store::test_helpers::make_test_clock();
    let store = RedbBlobStore::open_with_clock(&path, clock_fn.clone()).expect("redb should open");
    scp_testing::conformance::blob_store::assert_claims_survive_reopen(store, |store| {
        // redb locks its file, so the old store closes before the new opens.
        drop(store);
        let reopened =
            RedbBlobStore::open_with_clock(&path, clock_fn.clone()).expect("redb should reopen");
        async move { reopened }
    })
    .await
    .expect("delete claims survive a reopen");
}
