//! Conformance tests for `SqliteBlobStore`.
//!
//! Applies the [`blob_store_conformance`] macro to validate the SQLite-backed
//! blob storage against spec section 17.7.
#![cfg(feature = "sqlite-blob")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use scp_transport::native::sqlite_blob::SqliteBlobStore;
use scp_transport::native::storage::ClockFn;

fn make_sqlite_blob_store() -> (SqliteBlobStore, Arc<AtomicU64>) {
    let clock = Arc::new(AtomicU64::new(1_000_000));
    let clock_fn: ClockFn = {
        let c = clock.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let store = SqliteBlobStore::in_memory_with_clock(
        &scp_sqlite_pools::ConnectionFence::new().expect("the connection fence should construct"),
        clock_fn,
    )
    .expect("sqlite should open");
    (store, clock)
}

// The blob store conformance suite (spec section 17.11).
scp_testing::blob_store_conformance!(make_sqlite_blob_store());

/// ADR-004 operation 1: delete claims survive closing and reopening the
/// store over the same database file.
#[tokio::test]
async fn delete_claims_survive_a_reopen() {
    let dir = tempfile::tempdir().expect("tempdir should succeed");
    let path = dir.path().join("blobs.db");
    let (clock_fn, _clock) = scp_testing::conformance::blob_store::test_helpers::make_test_clock();
    let open = |clock_fn: ClockFn| {
        SqliteBlobStore::open_with_clock(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &path,
            clock_fn,
        )
        .expect("sqlite should open")
    };
    let store = open(clock_fn.clone());
    scp_testing::conformance::blob_store::assert_claims_survive_reopen(store, |store| {
        drop(store);
        let reopened = open(clock_fn.clone());
        async move { reopened }
    })
    .await
    .expect("delete claims survive a reopen");
}
