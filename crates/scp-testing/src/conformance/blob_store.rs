//! Blob store conformance test macro.
//!
//! The `blob_store_conformance` macro generates 19 test cases that validate
//! any `BlobStorage`
//! implementation against the spec (section 17.11, "Extension Points"):
//!
//! 1. `roundtrip` — store/get roundtrip preserves all fields
//! 2. `missing_returns_none` — get for nonexistent `blob_id` returns None
//! 3. `ttl_expiry` — expired blob not returned by get
//! 4. `query_routing_order` — query by `routing_id` returns results in `stored_at` order
//! 5. `query_since` — query with since filter excludes older blobs
//! 6. `query_limit` — query respects limit parameter
//! 7. `delete` — delete removes blob, returns true; second delete returns false
//! 8. `store_returns_blob_id` — returned `StoredBlob.blob_id` matches SHA-256 of content
//! 9. `concurrent_store_purge` — concurrent store + `purge_expired` is safe
//! 10. `purge_expired_only` — `purge_expired` removes only expired blobs
//! 11. `query_empty_returns_empty` — query for unknown `routing_id` returns empty Vec
//! 12. `store_streaming_roundtrip` — store via stream, verify via get
//! 13. `get_streaming_roundtrip` — store via regular store, retrieve via `get_streaming`
//! 14. `store_streaming_get_streaming_roundtrip` — full streaming roundtrip
//! 15. `store_streaming_empty_body` — streaming store with empty body
//! 16. `store_streaming_content_length_hint` — `content_length` hint is advisory
//! 17. `get_streaming_nonexistent` — `get_streaming` for missing blob returns None
//! 18. `store_streaming_query_interop` — streaming-stored blob findable via query
//! 19. `get_streaming_expired` — `get_streaming` returns None for expired blobs
//!
//! Beside those 19 it checks the retained record and the query of §17.7: a
//! retained record survives every purge and keeps its admission counter,
//! `after_blob` cursors at tied seconds, out-of-order stores served in query
//! order, the lifetime filter applied before the limit, an overwrite that
//! leaves no index entry of the blob it replaces, and a branch mark that
//! round-trips and that `set_branches` rewrites.
//!
//! It checks the delete claims of ADR-004 operations 1 and 5: claims list
//! in the order added; a duplicate, a 17th claim, and a claim on an absent,
//! expired or retained blob are refused; a redemption removes one claim and
//! deletes the blob with its last; two concurrent redemptions of one claim
//! remove it once; and a store, a delete or a purge leaves the row it writes
//! or drops with no claim. [`assert_claims_survive_reopen`] checks that a
//! persistent backend keeps claims across closing and reopening its store;
//! each persistent backend's conformance file calls it.
//!
//! See spec section 17.11 "Extension Points", subsection "Custom `BlobStore`
//! Adapters", which lists the same tests.

/// Generates the conformance tests for a `BlobStorage` implementation.
///
/// # Arguments
///
/// The macro takes a single expression that evaluates to a tuple of
/// `(impl BlobStorage, Arc<AtomicU64>)`. The first element is the storage
/// backend to test. The second element is a controllable clock backed by an
/// `AtomicU64` — the storage implementation must use this clock for all
/// timestamp operations so that TTL and purge tests are deterministic.
///
/// The expression is called once per test to create a fresh storage instance.
///
/// # Example
///
/// ```ignore
/// use scp_testing::blob_store_conformance;
/// use std::sync::Arc;
/// use std::sync::atomic::AtomicU64;
///
/// blob_store_conformance!({
///     let clock = Arc::new(AtomicU64::new(1_000_000));
///     let clock_fn = {
///         let c = clock.clone();
///         Arc::new(move || c.load(std::sync::atomic::Ordering::Relaxed))
///     };
///     let store = InMemoryBlobStorage::with_clock(clock_fn);
///     (store, clock)
/// });
/// ```
///
/// See spec section 17.11.
#[macro_export]
macro_rules! blob_store_conformance {
    ($factory:expr) => {
        #[allow(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            unused_imports
        )]
        mod blob_store_conformance {
            use super::*;

            use std::sync::Arc;
            use std::sync::atomic::{AtomicU64, Ordering};

            use bytes::Bytes;
            use futures::StreamExt;
            use futures::stream;
            use scp_transport::native::storage::{BlobBodyStream, BlobMetadata, BlobStorage};
            use sha2::{Digest, Sha256};

            /// Compute SHA-256 `blob_id` from content bytes.
            fn sha256_blob_id(data: &[u8]) -> [u8; 32] {
                let hash = Sha256::digest(data);
                let mut out = [0u8; 32];
                out.copy_from_slice(&hash);
                out
            }

            #[tokio::test]
            async fn roundtrip() {
                let (store, clock) = $factory;
                let _ = &clock; // ensure clock is available even if unused
                let routing_id = [0xAA; 32];
                let blob_data = vec![1, 2, 3, 4, 5];
                let blob_id = sha256_blob_id(&blob_data);
                let hint = [0xBB; 32];

                let stored = store
                    .store(
                        routing_id,
                        blob_id,
                        Some(hint),
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        blob_data.clone(),
                    )
                    .await
                    .expect("store should succeed");

                assert_eq!(stored.blob_id, blob_id, "blob_id mismatch");
                assert_eq!(stored.routing_id, routing_id, "routing_id mismatch");
                assert_eq!(stored.blob, blob_data, "blob content mismatch");
                assert_eq!(
                    stored.lifetime,
                    scp_transport::native::storage::StoredLifetime::Ttl(3600),
                    "blob_ttl mismatch"
                );
                assert_eq!(stored.recipient_hint, Some(hint), "recipient_hint mismatch");
                assert!(stored.stored_at > 0, "stored_at should be positive");

                let retrieved = store
                    .get(&blob_id)
                    .await
                    .expect("get should succeed")
                    .expect("blob should exist");

                assert_eq!(retrieved.blob, blob_data, "retrieved blob content mismatch");
                assert_eq!(retrieved.blob_id, blob_id, "retrieved blob_id mismatch");
                assert_eq!(
                    retrieved.routing_id, routing_id,
                    "retrieved routing_id mismatch"
                );
                assert_eq!(
                    retrieved.recipient_hint,
                    Some(hint),
                    "retrieved recipient_hint mismatch"
                );
                assert_eq!(
                    retrieved.lifetime,
                    scp_transport::native::storage::StoredLifetime::Ttl(3600),
                    "retrieved blob_ttl mismatch"
                );
                assert_eq!(
                    retrieved.stored_at, stored.stored_at,
                    "stored_at should match"
                );
            }

            #[tokio::test]
            async fn missing_returns_none() {
                let (store, _clock) = $factory;
                let blob_id = [0xFF; 32];
                let result = store.get(&blob_id).await.expect("get should succeed");
                assert!(result.is_none(), "missing blob should return None");
            }

            #[tokio::test]
            async fn ttl_expiry() {
                let (store, clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![10, 20, 30];
                let blob_id = sha256_blob_id(&blob_data);

                // Store with TTL of 60 seconds.
                store
                    .store(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(60),
                        blob_data,
                    )
                    .await
                    .expect("store should succeed");

                // Blob should be retrievable before TTL expires.
                let before = store.get(&blob_id).await.expect("get should succeed");
                assert!(before.is_some(), "blob should exist before TTL expiry");

                // Advance clock past TTL expiry.
                let current = clock.load(Ordering::Relaxed);
                clock.store(current + 61, Ordering::Relaxed);

                // Blob should no longer be returned after TTL expires.
                let after = store.get(&blob_id).await.expect("get should succeed");
                assert!(after.is_none(), "expired blob should return None");
            }

            #[tokio::test]
            async fn query_routing_order() {
                let (store, clock) = $factory;
                let routing_id = [0xCC; 32];

                // Store 3 blobs at different timestamps.
                for i in 0u8..3 {
                    let data = vec![i; 10];
                    let blob_id = sha256_blob_id(&data);
                    store
                        .store(
                            routing_id,
                            blob_id,
                            None,
                            scp_transport::native::storage::StoredLifetime::Ttl(3600),
                            data,
                        )
                        .await
                        .expect("store should succeed");

                    // Advance clock by 1 second between stores to ensure
                    // distinct timestamps.
                    let current = clock.load(Ordering::Relaxed);
                    clock.store(current + 1, Ordering::Relaxed);
                }

                let results = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed");

                assert_eq!(results.len(), 3, "should return 3 blobs");

                // Results must be sorted by stored_at ascending.
                for window in results.windows(2) {
                    assert!(
                        window[0].stored_at <= window[1].stored_at,
                        "results must be ordered by stored_at ascending: {} > {}",
                        window[0].stored_at,
                        window[1].stored_at
                    );
                }
            }

            #[tokio::test]
            async fn query_since() {
                let (store, clock) = $factory;
                let routing_id = [0xDD; 32];

                // Store 3 blobs with 1-second gaps.
                let mut timestamps = Vec::new();
                for i in 0u8..3 {
                    let data = vec![i + 100; 10];
                    let blob_id = sha256_blob_id(&data);
                    let stored = store
                        .store(
                            routing_id,
                            blob_id,
                            None,
                            scp_transport::native::storage::StoredLifetime::Ttl(3600),
                            data,
                        )
                        .await
                        .expect("store should succeed");
                    timestamps.push(stored.stored_at);

                    let current = clock.load(Ordering::Relaxed);
                    clock.store(current + 1, Ordering::Relaxed);
                }

                // Query with since = first blob's stored_at. Should exclude
                // the first blob (since filter is exclusive: stored_at > since).
                let results = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::Since(timestamps[0]),
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed");

                assert_eq!(results.len(), 2, "since filter should exclude first blob");
                for result in &results {
                    assert!(
                        result.stored_at > timestamps[0],
                        "all results should be after the since timestamp"
                    );
                }
            }

            #[tokio::test]
            async fn query_limit() {
                let (store, clock) = $factory;
                let routing_id = [0xEE; 32];

                // Store 5 blobs.
                for i in 0u8..5 {
                    let data = vec![i + 200; 10];
                    let blob_id = sha256_blob_id(&data);
                    store
                        .store(
                            routing_id,
                            blob_id,
                            None,
                            scp_transport::native::storage::StoredLifetime::Ttl(3600),
                            data,
                        )
                        .await
                        .expect("store should succeed");

                    let current = clock.load(Ordering::Relaxed);
                    clock.store(current + 1, Ordering::Relaxed);
                }

                let results = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        2,
                    )
                    .await
                    .expect("query should succeed");

                assert_eq!(results.len(), 2, "limit should cap results at 2");
            }

            #[tokio::test]
            async fn delete() {
                let (store, _clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![50, 60, 70];
                let blob_id = sha256_blob_id(&blob_data);

                store
                    .store(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        blob_data,
                    )
                    .await
                    .expect("store should succeed");

                // First delete should return true.
                let deleted = store.delete(&blob_id).await.expect("delete should succeed");
                assert!(deleted, "delete of existing blob should return true");

                // Blob should no longer exist.
                let result = store.get(&blob_id).await.expect("get should succeed");
                assert!(result.is_none(), "deleted blob should return None");

                // Second delete should return false.
                let deleted_again = store.delete(&blob_id).await.expect("delete should succeed");
                assert!(
                    !deleted_again,
                    "delete of already-deleted blob should return false"
                );

                // Query should also not return the deleted blob.
                let query_results = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed");
                assert!(
                    query_results.is_empty(),
                    "query after delete should return empty"
                );
            }

            #[tokio::test]
            async fn store_returns_blob_id() {
                let (store, _clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![11, 22, 33, 44, 55];
                let expected_id = sha256_blob_id(&blob_data);

                let stored = store
                    .store(
                        routing_id,
                        expected_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        blob_data,
                    )
                    .await
                    .expect("store should succeed");

                assert_eq!(
                    stored.blob_id, expected_id,
                    "store should return the correct SHA-256 blob_id"
                );
            }

            #[tokio::test]
            async fn concurrent_store_purge() {
                let (store, clock) = $factory;
                let routing_id = [0xAA; 32];

                // Store some blobs with short TTL.
                for i in 0u8..5 {
                    let data = vec![i; 10];
                    let blob_id = sha256_blob_id(&data);
                    store
                        .store(
                            routing_id,
                            blob_id,
                            None,
                            scp_transport::native::storage::StoredLifetime::Ttl(10),
                            data,
                        )
                        .await
                        .expect("store should succeed");
                }

                // Advance clock past TTL.
                let current = clock.load(Ordering::Relaxed);
                clock.store(current + 11, Ordering::Relaxed);

                // Run purge and store concurrently — both must succeed without
                // panics or data corruption.
                let store_clone = store.clone();
                let purge_handle = tokio::spawn(async move { store_clone.purge_expired().await });

                // Store new blobs while purge runs.
                for i in 10u8..15 {
                    let data = vec![i; 10];
                    let blob_id = sha256_blob_id(&data);
                    store
                        .store(
                            routing_id,
                            blob_id,
                            None,
                            scp_transport::native::storage::StoredLifetime::Ttl(3600),
                            data,
                        )
                        .await
                        .expect("concurrent store should succeed");
                }

                let purge_result = purge_handle.await.expect("purge task should not panic");
                assert!(
                    purge_result.is_ok(),
                    "purge_expired should succeed during concurrent stores"
                );

                // Verify that the newly stored blobs (stored after clock
                // advance, with long TTL) are still retrievable — purge must
                // not have corrupted them.
                for i in 10u8..15 {
                    let data = vec![i; 10];
                    let blob_id = sha256_blob_id(&data);
                    let result = store
                        .get(&blob_id)
                        .await
                        .expect("get should succeed after concurrent purge");
                    assert!(
                        result.is_some(),
                        "newly stored blob {i} should survive concurrent purge"
                    );
                    assert_eq!(
                        result.unwrap().blob,
                        data,
                        "blob {i} content should be intact after concurrent purge"
                    );
                }
            }

            #[tokio::test]
            async fn purge_expired_only() {
                let (store, clock) = $factory;
                let routing_id = [0xAA; 32];

                // Store a short-lived blob (TTL 10s).
                let short_data = vec![1, 2, 3];
                let short_id = sha256_blob_id(&short_data);
                store
                    .store(
                        routing_id,
                        short_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(10),
                        short_data,
                    )
                    .await
                    .expect("store should succeed");

                // Store a long-lived blob (TTL 3600s).
                let long_data = vec![4, 5, 6];
                let long_id = sha256_blob_id(&long_data);
                store
                    .store(
                        routing_id,
                        long_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        long_data.clone(),
                    )
                    .await
                    .expect("store should succeed");

                // Advance clock past short TTL but not long TTL.
                let current = clock.load(Ordering::Relaxed);
                clock.store(current + 11, Ordering::Relaxed);

                let purged = store.purge_expired().await.expect("purge should succeed");
                assert_eq!(purged, 1, "only the short-lived blob should be purged");

                // Short-lived blob should be gone.
                let short_result = store.get(&short_id).await.expect("get should succeed");
                assert!(short_result.is_none(), "short-lived blob should be purged");

                // Long-lived blob should still exist.
                let long_result = store
                    .get(&long_id)
                    .await
                    .expect("get should succeed")
                    .expect("long-lived blob should still exist");
                assert_eq!(long_result.blob, long_data);
            }

            #[tokio::test]
            async fn query_empty_returns_empty() {
                let (store, _clock) = $factory;
                let unknown_routing_id = [0xFF; 32];

                let results = store
                    .query(
                        &unknown_routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed");

                assert!(
                    results.is_empty(),
                    "query for unknown routing_id should return empty Vec"
                );
            }

            // ── Streaming API conformance tests ─────────────────────────────

            #[tokio::test]
            async fn store_streaming_roundtrip() {
                let (store, _clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![1, 2, 3, 4, 5];
                let blob_id = sha256_blob_id(&blob_data);

                let body: BlobBodyStream =
                    Box::pin(stream::once(async { Ok(Bytes::from(vec![1, 2, 3, 4, 5])) }));

                let meta = store
                    .store_streaming(
                        routing_id,
                        blob_id,
                        Some([0xBB; 32]),
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        Some(5),
                        body,
                    )
                    .await
                    .expect("store_streaming should succeed");

                assert_eq!(meta.blob_id, blob_id, "blob_id mismatch");
                assert_eq!(meta.routing_id, routing_id, "routing_id mismatch");
                assert_eq!(
                    meta.lifetime,
                    scp_transport::native::storage::StoredLifetime::Ttl(3600),
                    "blob_ttl mismatch"
                );
                assert_eq!(
                    meta.recipient_hint,
                    Some([0xBB; 32]),
                    "recipient_hint mismatch"
                );
                assert_eq!(meta.content_length, Some(5), "content_length mismatch");
                assert!(meta.stored_at > 0, "stored_at should be positive");

                // Verify via regular get.
                let stored = store
                    .get(&blob_id)
                    .await
                    .expect("get should succeed")
                    .expect("blob should exist");
                assert_eq!(stored.blob, blob_data, "blob content mismatch");
            }

            #[tokio::test]
            async fn get_streaming_roundtrip() {
                let (store, _clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![10, 20, 30, 40, 50];
                let blob_id = sha256_blob_id(&blob_data);

                // Store via regular store.
                store
                    .store(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        blob_data.clone(),
                    )
                    .await
                    .expect("store should succeed");

                // Retrieve via get_streaming.
                let (meta, body) = store
                    .get_streaming(&blob_id)
                    .await
                    .expect("get_streaming should succeed")
                    .expect("blob should exist");

                assert_eq!(meta.blob_id, blob_id, "blob_id mismatch");
                assert_eq!(meta.routing_id, routing_id, "routing_id mismatch");
                assert_eq!(
                    meta.lifetime,
                    scp_transport::native::storage::StoredLifetime::Ttl(3600),
                    "blob_ttl mismatch"
                );
                assert_eq!(meta.content_length, Some(5), "content_length mismatch");

                // Collect the body stream.
                let collected =
                    $crate::conformance::blob_store::test_helpers::collect_body(body).await;
                assert_eq!(collected, blob_data, "streamed body mismatch");
            }

            #[tokio::test]
            async fn store_streaming_get_streaming_roundtrip() {
                let (store, _clock) = $factory;
                let routing_id = [0xCC; 32];
                let blob_data = vec![99, 88, 77, 66, 55];
                let blob_id = sha256_blob_id(&blob_data);

                // Store via streaming.
                let body: BlobBodyStream = Box::pin(stream::once(async {
                    Ok(Bytes::from(vec![99, 88, 77, 66, 55]))
                }));
                store
                    .store_streaming(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        Some(5),
                        body,
                    )
                    .await
                    .expect("store_streaming should succeed");

                // Retrieve via streaming.
                let (meta, body) = store
                    .get_streaming(&blob_id)
                    .await
                    .expect("get_streaming should succeed")
                    .expect("blob should exist");

                assert_eq!(meta.blob_id, blob_id);
                assert_eq!(meta.routing_id, routing_id);

                let collected =
                    $crate::conformance::blob_store::test_helpers::collect_body(body).await;
                assert_eq!(collected, blob_data);
            }

            #[tokio::test]
            async fn store_streaming_empty_body() {
                let (store, _clock) = $factory;
                let routing_id = [0xDD; 32];
                let blob_data: Vec<u8> = vec![];
                let blob_id = sha256_blob_id(&blob_data);

                let body: BlobBodyStream = Box::pin(stream::empty());

                let meta = store
                    .store_streaming(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        Some(0),
                        body,
                    )
                    .await
                    .expect("store_streaming with empty body should succeed");

                assert_eq!(meta.blob_id, blob_id);

                let stored = store
                    .get(&blob_id)
                    .await
                    .expect("get should succeed")
                    .expect("empty blob should exist");
                assert!(
                    stored.blob.is_empty(),
                    "empty blob should have empty content"
                );
            }

            #[tokio::test]
            async fn store_streaming_content_length_hint() {
                let (store, _clock) = $factory;
                let routing_id = [0xEE; 32];
                let blob_data = vec![1, 2, 3];
                let blob_id = sha256_blob_id(&blob_data);

                // Provide a content_length hint that differs from actual length.
                // The hint is advisory — actual streamed length governs.
                let body: BlobBodyStream =
                    Box::pin(stream::once(async { Ok(Bytes::from(vec![1, 2, 3])) }));

                let meta = store
                    .store_streaming(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        Some(100),
                        body,
                    )
                    .await
                    .expect("store_streaming should accept mismatched content_length hint");

                assert_eq!(meta.blob_id, blob_id);

                let stored = store
                    .get(&blob_id)
                    .await
                    .expect("get should succeed")
                    .expect("blob should exist");
                assert_eq!(stored.blob, blob_data);
            }

            #[tokio::test]
            async fn get_streaming_nonexistent() {
                let (store, _clock) = $factory;
                let blob_id = [0xFF; 32];

                let result = store
                    .get_streaming(&blob_id)
                    .await
                    .expect("get_streaming should succeed");

                assert!(result.is_none(), "nonexistent blob should return None");
            }

            #[tokio::test]
            async fn store_streaming_query_interop() {
                let (store, _clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![11, 22, 33];
                let blob_id = sha256_blob_id(&blob_data);

                // Store via streaming.
                let body: BlobBodyStream =
                    Box::pin(stream::once(async { Ok(Bytes::from(vec![11, 22, 33])) }));
                store
                    .store_streaming(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        Some(3),
                        body,
                    )
                    .await
                    .expect("store_streaming should succeed");

                // Query via regular query — should find the blob.
                let results = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed");

                assert_eq!(results.len(), 1, "query should find streaming-stored blob");
                assert_eq!(
                    results[0].blob, blob_data,
                    "query should return correct content"
                );
                assert_eq!(results[0].blob_id, blob_id);
            }

            #[tokio::test]
            async fn get_streaming_expired() {
                let (store, clock) = $factory;
                let routing_id = [0xAA; 32];
                let blob_data = vec![44, 55, 66];
                let blob_id = sha256_blob_id(&blob_data);

                // Store with short TTL.
                store
                    .store(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(60),
                        blob_data,
                    )
                    .await
                    .expect("store should succeed");

                // Advance clock past TTL.
                let current = clock.load(Ordering::Relaxed);
                clock.store(current + 61, Ordering::Relaxed);

                // get_streaming should return None for expired blobs.
                let result = store
                    .get_streaming(&blob_id)
                    .await
                    .expect("get_streaming should succeed");

                assert!(
                    result.is_none(),
                    "expired blob should return None from get_streaming"
                );
            }

            /// Stores `data` at `routing_id` with the clock at `at`.
            async fn store_at<B: BlobStorage>(
                store: &B,
                clock: &AtomicU64,
                at: u64,
                routing_id: [u8; 32],
                data: Vec<u8>,
            ) -> [u8; 32] {
                clock.store(at, Ordering::Relaxed);
                let blob_id = sha256_blob_id(&data);
                store
                    .store(
                        routing_id,
                        blob_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(3600),
                        data,
                    )
                    .await
                    .expect("store should succeed");
                blob_id
            }

            /// The `blob_id`s a query answers, in the order it answers them.
            async fn queried<B: BlobStorage>(
                store: &B,
                routing_id: &[u8; 32],
                cursor: scp_transport::native::storage::QueryCursor,
            ) -> Vec<[u8; 32]> {
                store
                    .query(
                        routing_id,
                        cursor,
                        scp_transport::native::storage::LifetimeFilter::Any,
                        100,
                    )
                    .await
                    .expect("query should succeed")
                    .into_iter()
                    .map(|blob| blob.blob_id)
                    .collect()
            }

            /// `09-security-model.md` §9.10.12: a retained record carries no
            /// TTL, so no purge removes it while a TTL blob beside it expires.
            #[tokio::test]
            async fn retained_record_survives_every_purge() {
                let (store, clock) = $factory;
                let routing_id = [0xAD; 32];
                let retained = vec![0x52; 16];
                let retained_id = sha256_blob_id(&retained);
                let stored = store
                    .store(
                        routing_id,
                        retained_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Retained {
                            admission: 7,
                            branches: 0,
                        },
                        retained.clone(),
                    )
                    .await
                    .expect("retained store should succeed");
                assert_eq!(
                    stored.lifetime,
                    scp_transport::native::storage::StoredLifetime::Retained {
                        admission: 7,
                        branches: 0
                    }
                );
                let ttl_data = vec![0x54; 16];
                let ttl_id = sha256_blob_id(&ttl_data);
                store
                    .store(
                        routing_id,
                        ttl_id,
                        None,
                        scp_transport::native::storage::StoredLifetime::Ttl(10),
                        ttl_data,
                    )
                    .await
                    .expect("ttl store should succeed");

                // Past the longest TTL a blob may carry, twice.
                for _ in 0..2 {
                    let current = clock.load(Ordering::Relaxed);
                    clock.store(
                        current + u64::from(scp_relay_client::MAX_BLOB_TTL) + 1,
                        Ordering::Relaxed,
                    );
                    store.purge_expired().await.expect("purge should succeed");
                }

                let held = store
                    .get(&retained_id)
                    .await
                    .expect("get should succeed")
                    .expect("the retained record survives every purge");
                assert_eq!(held.blob, retained);
                assert_eq!(
                    held.lifetime,
                    scp_transport::native::storage::StoredLifetime::Retained {
                        admission: 7,
                        branches: 0
                    }
                );
                assert!(
                    store
                        .get(&ttl_id)
                        .await
                        .expect("get should succeed")
                        .is_none()
                );
                assert_eq!(
                    queried(
                        &store,
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All
                    )
                    .await,
                    vec![retained_id],
                );
            }

            /// One blob a second before `at`, three at `at`, one a second
            /// after: the `blob_id`s in ascending (`stored_at`, `blob_id`)
            /// order.
            async fn cursor_fixture<B: BlobStorage>(
                store: &B,
                clock: &AtomicU64,
                routing_id: [u8; 32],
            ) -> (u64, Vec<[u8; 32]>) {
                let at = clock.load(Ordering::Relaxed) + 100;
                let before = store_at(store, clock, at - 1, routing_id, vec![0xB0]).await;
                let mut tied = vec![
                    store_at(store, clock, at, routing_id, vec![0xC1]).await,
                    store_at(store, clock, at, routing_id, vec![0xC2]).await,
                    store_at(store, clock, at, routing_id, vec![0xC3]).await,
                ];
                tied.sort_unstable();
                let after = store_at(store, clock, at + 1, routing_id, vec![0xD0]).await;
                let mut order = vec![before];
                order.extend(tied);
                order.push(after);
                (at, order)
            }

            /// `after_blob` at the lowest tied `blob_id`: the two higher tied
            /// blobs and the later one, never the cursor's own blob.
            #[tokio::test]
            async fn after_cursor_skips_the_tied_blob_it_names() {
                let (store, clock) = $factory;
                let routing_id = [0xC0; 32];
                let (at, order) = cursor_fixture(&store, &clock, routing_id).await;
                let cursor = scp_transport::native::storage::QueryCursor::After {
                    since: at,
                    blob_id: order[1],
                };
                assert_eq!(
                    queried(&store, &routing_id, cursor).await,
                    order[2..].to_vec()
                );
            }

            /// `after_blob` at the highest tied `blob_id`: only the later blob.
            #[tokio::test]
            async fn after_cursor_at_the_last_tied_blob_returns_only_later_seconds() {
                let (store, clock) = $factory;
                let routing_id = [0xC1; 32];
                let (at, order) = cursor_fixture(&store, &clock, routing_id).await;
                let cursor = scp_transport::native::storage::QueryCursor::After {
                    since: at,
                    blob_id: order[3],
                };
                assert_eq!(queried(&store, &routing_id, cursor).await, vec![order[4]]);
            }

            /// `after_blob` below every tied `blob_id`: every tied blob and the
            /// later one, and never the blob of the earlier second.
            #[tokio::test]
            async fn after_cursor_below_every_tied_blob_returns_the_whole_second() {
                let (store, clock) = $factory;
                let routing_id = [0xC2; 32];
                let (at, order) = cursor_fixture(&store, &clock, routing_id).await;
                let cursor = scp_transport::native::storage::QueryCursor::After {
                    since: at,
                    blob_id: [0x00; 32],
                };
                assert_eq!(
                    queried(&store, &routing_id, cursor).await,
                    order[1..].to_vec()
                );
            }

            /// `after_blob` above every tied `blob_id`: only the later blob.
            #[tokio::test]
            async fn after_cursor_above_every_tied_blob_returns_only_later_seconds() {
                let (store, clock) = $factory;
                let routing_id = [0xC3; 32];
                let (at, order) = cursor_fixture(&store, &clock, routing_id).await;
                let cursor = scp_transport::native::storage::QueryCursor::After {
                    since: at,
                    blob_id: [0xFF; 32],
                };
                assert_eq!(queried(&store, &routing_id, cursor).await, vec![order[4]]);
            }

            /// Blobs stored with descending clocks come back in ascending
            /// (`stored_at`, `blob_id`) order, from `All` and from `Since`.
            #[tokio::test]
            async fn query_serves_blobs_stored_out_of_order_ascending() {
                let (store, clock) = $factory;
                let routing_id = [0xC4; 32];
                let base = clock.load(Ordering::Relaxed) + 1_000;
                let mut stored = Vec::new();
                for (offset, byte) in [(30u64, 0x01u8), (20, 0x02), (20, 0x03), (10, 0x04)] {
                    let id = store_at(&store, &clock, base + offset, routing_id, vec![byte]).await;
                    stored.push((base + offset, id));
                }
                stored.sort_unstable();
                let expected: Vec<[u8; 32]> = stored.iter().map(|(_, id)| *id).collect();
                assert_eq!(
                    queried(
                        &store,
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All
                    )
                    .await,
                    expected,
                );
                assert_eq!(
                    queried(
                        &store,
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::Since(base + 10)
                    )
                    .await,
                    expected[1..].to_vec(),
                );
            }

            /// Stores `data` at `routing_id` with `lifetime` and the clock at
            /// `at`.
            async fn store_lifetime<B: BlobStorage>(
                store: &B,
                clock: &AtomicU64,
                at: u64,
                routing_id: [u8; 32],
                lifetime: scp_transport::native::storage::StoredLifetime,
                data: Vec<u8>,
            ) -> [u8; 32] {
                clock.store(at, Ordering::Relaxed);
                let blob_id = sha256_blob_id(&data);
                store
                    .store(routing_id, blob_id, None, lifetime, data)
                    .await
                    .expect("store should succeed");
                blob_id
            }

            /// The `blob_id`s a query under `filter` answers, at most `limit`.
            async fn filtered<B: BlobStorage>(
                store: &B,
                routing_id: &[u8; 32],
                filter: scp_transport::native::storage::LifetimeFilter,
                limit: u32,
            ) -> Vec<[u8; 32]> {
                store
                    .query(
                        routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        filter,
                        limit,
                    )
                    .await
                    .expect("query should succeed")
                    .into_iter()
                    .map(|blob| blob.blob_id)
                    .collect()
            }

            /// §9.10.12 "Held earliest is admission order": the backend
            /// persists a retained record's admission counter, and `get` and
            /// `query` read back the counter it was stored with, the full
            /// `u63` range included.
            #[tokio::test]
            async fn admission_counter_round_trips() {
                use scp_transport::native::storage::{LifetimeFilter, StoredLifetime};
                let (store, clock) = $factory;
                let routing_id = [0xE0; 32];
                let base = clock.load(Ordering::Relaxed);
                let counters = [0u64, 41, i64::MAX as u64];
                let mut ids = Vec::new();
                for (offset, admission) in (0u8..).zip(counters) {
                    ids.push(
                        store_lifetime(
                            &store,
                            &clock,
                            base + u64::from(offset),
                            routing_id,
                            StoredLifetime::Retained {
                                admission,
                                branches: 0,
                            },
                            vec![0xE0, offset],
                        )
                        .await,
                    );
                }
                for (id, admission) in ids.iter().zip(counters) {
                    let held = store
                        .get(id)
                        .await
                        .expect("get should succeed")
                        .expect("the retained record is held");
                    assert_eq!(
                        held.lifetime,
                        StoredLifetime::Retained {
                            admission,
                            branches: 0
                        }
                    );
                }
                let queried = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        LifetimeFilter::Retained,
                        100,
                    )
                    .await
                    .expect("query should succeed");
                assert_eq!(
                    queried.iter().map(|blob| blob.lifetime).collect::<Vec<_>>(),
                    counters
                        .iter()
                        .map(|admission| StoredLifetime::Retained {
                            admission: *admission,
                            branches: 0,
                        })
                        .collect::<Vec<_>>(),
                );
            }

            /// §17.7 "Retained records and the lifetime filter": TTL blobs
            /// stored ahead of two retained records at one routing id, and a
            /// filtered query returns its class alone, with the limit applied
            /// after the filter.
            #[tokio::test]
            async fn lifetime_filter_applies_before_the_limit() {
                use scp_transport::native::storage::{LifetimeFilter, StoredLifetime};
                let (store, clock) = $factory;
                let routing_id = [0xE1; 32];
                let base = clock.load(Ordering::Relaxed);
                let mut ttl = Vec::new();
                for byte in 0u8..3 {
                    ttl.push(
                        store_lifetime(
                            &store,
                            &clock,
                            base + u64::from(byte),
                            routing_id,
                            StoredLifetime::Ttl(3600),
                            vec![0xE1, byte],
                        )
                        .await,
                    );
                }
                let mut retained = Vec::new();
                for byte in 0u8..2 {
                    retained.push(
                        store_lifetime(
                            &store,
                            &clock,
                            base + 10 + u64::from(byte),
                            routing_id,
                            StoredLifetime::Retained {
                                admission: u64::from(byte),
                                branches: 0,
                            },
                            vec![0xE2, byte],
                        )
                        .await,
                    );
                }
                assert_eq!(
                    filtered(&store, &routing_id, LifetimeFilter::Retained, 100).await,
                    retained
                );
                assert_eq!(
                    filtered(&store, &routing_id, LifetimeFilter::Retained, 1).await,
                    retained[..1].to_vec()
                );
                assert_eq!(
                    filtered(&store, &routing_id, LifetimeFilter::Ttl, 100).await,
                    ttl
                );
                let mut every = ttl.clone();
                every.extend(retained.iter().copied());
                assert_eq!(
                    filtered(&store, &routing_id, LifetimeFilter::Any, 100).await,
                    every
                );
            }

            /// §17.7: an overwrite of a `blob_id` leaves no index entry of
            /// the blob it replaces. A TTL blob overwritten at another routing
            /// id as a retained record answers no query at the first routing
            /// id, and a purge past the first blob's expiry keeps the record
            /// and counts nothing.
            #[tokio::test]
            async fn overwrite_leaves_no_index_of_the_replaced_blob() {
                use scp_transport::native::storage::{LifetimeFilter, StoredLifetime};
                let (store, clock) = $factory;
                let first = [0xE3; 32];
                let second = [0xE4; 32];
                let base = clock.load(Ordering::Relaxed);
                let data = vec![0xE3; 8];
                let id = store_lifetime(
                    &store,
                    &clock,
                    base,
                    first,
                    StoredLifetime::Ttl(10),
                    data.clone(),
                )
                .await;
                store_lifetime(
                    &store,
                    &clock,
                    base + 1,
                    second,
                    StoredLifetime::Retained {
                        admission: 3,
                        branches: 0,
                    },
                    data.clone(),
                )
                .await;
                assert!(
                    filtered(&store, &first, LifetimeFilter::Any, 100)
                        .await
                        .is_empty()
                );
                assert_eq!(
                    filtered(&store, &second, LifetimeFilter::Retained, 100).await,
                    vec![id]
                );
                clock.store(base + 100, Ordering::Relaxed);
                assert_eq!(
                    store.purge_expired().await.expect("purge should succeed"),
                    0
                );
                let held = store
                    .get(&id)
                    .await
                    .expect("get should succeed")
                    .expect("the retained overwrite survives the purge");
                assert_eq!(held.routing_id, second);
                assert_eq!(
                    held.lifetime,
                    StoredLifetime::Retained {
                        admission: 3,
                        branches: 0
                    }
                );
                assert_eq!(held.blob, data);
            }

            /// §17.7 "Retained records and the lifetime filter": a retained
            /// record's branch mark round-trips through `get` and `query`,
            /// and `set_branches` rewrites it and nothing else: not the body,
            /// the routing id, `stored_at` or the admission counter. It
            /// rewrites no TTL blob and no absent one.
            #[tokio::test]
            async fn branch_mark_round_trips_and_rewrites() {
                use scp_transport::native::storage::{LifetimeFilter, StoredLifetime};
                let (store, clock) = $factory;
                let routing_id = [0xE5; 32];
                let base = clock.load(Ordering::Relaxed);
                let data = vec![0xE5; 8];
                let id = store_lifetime(
                    &store,
                    &clock,
                    base,
                    routing_id,
                    StoredLifetime::Retained {
                        admission: 9,
                        branches: 0b1000_0000_0000_0101,
                    },
                    data.clone(),
                )
                .await;
                let ttl = store_lifetime(
                    &store,
                    &clock,
                    base + 1,
                    routing_id,
                    StoredLifetime::Ttl(3600),
                    vec![0xE6; 8],
                )
                .await;
                let read = |blob: &scp_transport::native::storage::StoredBlob| {
                    (
                        blob.routing_id,
                        blob.stored_at,
                        blob.lifetime,
                        blob.blob.clone(),
                    )
                };
                let held = store.get(&id).await.expect("get").expect("held");
                assert_eq!(
                    read(&held),
                    (
                        routing_id,
                        base,
                        StoredLifetime::Retained {
                            admission: 9,
                            branches: 0b1000_0000_0000_0101,
                        },
                        data.clone(),
                    )
                );
                assert!(
                    store
                        .set_branches(&id, 0b0100)
                        .await
                        .expect("set_branches should succeed")
                );
                let rewritten = (
                    routing_id,
                    base,
                    StoredLifetime::Retained {
                        admission: 9,
                        branches: 0b0100,
                    },
                    data,
                );
                let held = store.get(&id).await.expect("get").expect("held");
                assert_eq!(read(&held), rewritten);
                let queried = store
                    .query(
                        &routing_id,
                        scp_transport::native::storage::QueryCursor::All,
                        LifetimeFilter::Retained,
                        100,
                    )
                    .await
                    .expect("query should succeed");
                assert_eq!(
                    queried.iter().map(read).collect::<Vec<_>>(),
                    vec![rewritten]
                );
                assert!(
                    !store
                        .set_branches(&ttl, 1)
                        .await
                        .expect("set_branches should succeed"),
                    "a TTL blob carries no branch mark"
                );
                let ttl_blob = store.get(&ttl).await.expect("get").expect("held");
                assert_eq!(ttl_blob.lifetime, StoredLifetime::Ttl(3600));
                assert!(
                    !store
                        .set_branches(&[0xEE; 32], 1)
                        .await
                        .expect("set_branches should succeed"),
                    "no record has that blob_id"
                );
            }

            /// The delete claims `store` lists for `blob_id`.
            async fn claims_of<B: BlobStorage>(store: &B, blob_id: &[u8; 32]) -> Vec<[u8; 32]> {
                store
                    .delete_claims(blob_id)
                    .await
                    .expect("delete_claims should succeed")
            }

            /// Adds `claim` to `blob_id`; whether the store added it.
            async fn add_claim<B: BlobStorage>(
                store: &B,
                blob_id: &[u8; 32],
                claim: [u8; 32],
            ) -> bool {
                store
                    .add_delete_claim(blob_id, claim)
                    .await
                    .expect("add_delete_claim should succeed")
            }

            /// Redeems `claim` against `blob_id`.
            async fn redeem<B: BlobStorage>(
                store: &B,
                blob_id: &[u8; 32],
                claim: &[u8; 32],
            ) -> scp_transport::native::storage::ClaimRedemption {
                store
                    .redeem_delete_claim(blob_id, claim)
                    .await
                    .expect("redeem_delete_claim should succeed")
            }

            /// ADR-004 operation 1: claims list in the order they were added,
            /// a claim the blob already holds is refused, and a blob holding
            /// `MAX_DELETE_CLAIMS` (16) refuses a 17th; no refusal changes the
            /// list.
            #[tokio::test]
            async fn claims_list_in_order_and_refuse_a_duplicate_and_a_seventeenth() {
                use scp_transport::native::storage::MAX_DELETE_CLAIMS;
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let id = store_at(&store, &clock, base, [0xC1; 32], vec![0xC1; 8]).await;
                // Descending bytes, so a backend that sorts its claims fails.
                let claims: Vec<[u8; 32]> = (1..=16_u8).rev().map(|n| [n; 32]).collect();
                assert_eq!(claims.len(), MAX_DELETE_CLAIMS);
                assert!(add_claim(&store, &id, claims[0]).await);
                assert!(add_claim(&store, &id, claims[1]).await);
                assert!(
                    !add_claim(&store, &id, claims[0]).await,
                    "a held claim is refused"
                );
                assert_eq!(claims_of(&store, &id).await, claims[..2].to_vec());
                for claim in &claims[2..] {
                    assert!(add_claim(&store, &id, *claim).await);
                }
                assert_eq!(claims_of(&store, &id).await, claims);
                assert!(
                    !add_claim(&store, &id, [0xFF; 32]).await,
                    "a blob holding 16 claims adds none"
                );
                assert_eq!(claims_of(&store, &id).await, claims);
            }

            /// ADR-004 operation 5: a claim the blob does not hold matches
            /// nothing and changes nothing; redeeming one of two claims
            /// removes it and keeps the blob; redeeming the last deletes the
            /// blob, after which the claim matches nothing.
            #[tokio::test]
            async fn redemption_removes_one_claim_and_deletes_with_the_last() {
                use scp_transport::native::storage::ClaimRedemption;
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let id = store_at(&store, &clock, base, [0xC2; 32], vec![0xC2; 8]).await;
                let (first, second) = ([0x11; 32], [0x22; 32]);
                assert!(add_claim(&store, &id, first).await);
                assert!(add_claim(&store, &id, second).await);
                assert_eq!(
                    redeem(&store, &id, &[0x33; 32]).await,
                    ClaimRedemption::NoMatch
                );
                assert_eq!(claims_of(&store, &id).await, vec![first, second]);
                assert_eq!(redeem(&store, &id, &first).await, ClaimRedemption::Removed);
                assert!(
                    store.get(&id).await.expect("get should succeed").is_some(),
                    "a claim remains, so the blob stays"
                );
                assert_eq!(claims_of(&store, &id).await, vec![second]);
                assert_eq!(redeem(&store, &id, &second).await, ClaimRedemption::Deleted);
                assert!(
                    store.get(&id).await.expect("get should succeed").is_none(),
                    "the last claim deletes the blob"
                );
                assert!(
                    queried(
                        &store,
                        &[0xC2; 32],
                        scp_transport::native::storage::QueryCursor::All
                    )
                    .await
                    .is_empty(),
                    "the deleted blob leaves no index entry"
                );
                assert!(claims_of(&store, &id).await.is_empty());
                assert_eq!(redeem(&store, &id, &second).await, ClaimRedemption::NoMatch);
            }

            /// ADR-004 operation 5, "two `DELETE`s that present the same
            /// token remove one claim": of two concurrent redemptions of one
            /// claim, one removes it and the other matches nothing.
            #[tokio::test]
            async fn concurrent_redemptions_of_one_claim_remove_it_once() {
                use scp_transport::native::storage::ClaimRedemption;
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let id = store_at(&store, &clock, base, [0xC3; 32], vec![0xC3; 8]).await;
                let (raced, kept) = ([0x44; 32], [0x55; 32]);
                assert!(add_claim(&store, &id, raced).await);
                assert!(add_claim(&store, &id, kept).await);
                let mut outcomes: [ClaimRedemption; 2] =
                    tokio::join!(redeem(&store, &id, &raced), redeem(&store, &id, &raced)).into();
                outcomes.sort_by_key(|outcome| *outcome == ClaimRedemption::Removed);
                assert_eq!(
                    outcomes,
                    [ClaimRedemption::NoMatch, ClaimRedemption::Removed]
                );
                assert_eq!(claims_of(&store, &id).await, vec![kept]);
            }

            /// ADR-004 operation 1: a `retain` write leaves no claim, so a
            /// retained record accepts none and no redemption deletes it;
            /// an absent blob accepts none and matches nothing.
            #[tokio::test]
            async fn retained_and_absent_rows_hold_no_claim() {
                use scp_transport::native::storage::{ClaimRedemption, StoredLifetime};
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let retained = store_lifetime(
                    &store,
                    &clock,
                    base,
                    [0xC4; 32],
                    StoredLifetime::Retained {
                        admission: 1,
                        branches: 0,
                    },
                    vec![0xC4; 8],
                )
                .await;
                let absent = [0xC5; 32];
                for id in [retained, absent] {
                    assert!(!add_claim(&store, &id, [0x66; 32]).await);
                    assert!(claims_of(&store, &id).await.is_empty());
                    assert_eq!(
                        redeem(&store, &id, &[0x66; 32]).await,
                        ClaimRedemption::NoMatch
                    );
                }
                assert!(
                    store
                        .get(&retained)
                        .await
                        .expect("get should succeed")
                        .is_some(),
                    "no redemption deletes a retained record"
                );
                assert!(
                    store
                        .get(&absent)
                        .await
                        .expect("get should succeed")
                        .is_none(),
                    "a refused claim stores no blob"
                );
            }

            /// A claim belongs to the row it was added to: a store over the
            /// row writes it with no claim, so the old claim matches
            /// nothing and the new row stays.
            #[tokio::test]
            async fn store_over_a_row_clears_its_claims() {
                use scp_transport::native::storage::ClaimRedemption;
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let id = store_at(&store, &clock, base, [0xC6; 32], vec![0xC6; 8]).await;
                assert!(add_claim(&store, &id, [0x77; 32]).await);
                store_at(&store, &clock, base + 1, [0xC6; 32], vec![0xC6; 8]).await;
                assert!(claims_of(&store, &id).await.is_empty());
                assert_eq!(
                    redeem(&store, &id, &[0x77; 32]).await,
                    ClaimRedemption::NoMatch
                );
                assert!(store.get(&id).await.expect("get should succeed").is_some());
            }

            /// An expired blob accepts no claim and matches none, and a
            /// purge drops its claims with it: the same `blob_id` stored
            /// again lists none, and the old claim matches nothing.
            #[tokio::test]
            async fn purge_of_an_expired_row_drops_its_claims() {
                use scp_transport::native::storage::ClaimRedemption;
                let (store, clock) = $factory;
                let base = clock.load(Ordering::Relaxed);
                let id = store_at(&store, &clock, base, [0xC7; 32], vec![0xC7; 8]).await;
                assert!(add_claim(&store, &id, [0x88; 32]).await);
                clock.store(base + 3600, Ordering::Relaxed);
                assert!(
                    !add_claim(&store, &id, [0x99; 32]).await,
                    "an expired blob accepts no claim"
                );
                assert!(claims_of(&store, &id).await.is_empty());
                assert_eq!(
                    redeem(&store, &id, &[0x88; 32]).await,
                    ClaimRedemption::NoMatch
                );
                assert!(
                    store.purge_expired().await.expect("purge should succeed") >= 1,
                    "the purge drops the expired blob"
                );
                store_at(&store, &clock, base + 3601, [0xC7; 32], vec![0xC7; 8]).await;
                assert!(claims_of(&store, &id).await.is_empty());
                assert_eq!(
                    redeem(&store, &id, &[0x88; 32]).await,
                    ClaimRedemption::NoMatch
                );
            }
        }
    };
}

/// Checks that a persistent backend keeps delete claims across closing and
/// reopening its store (ADR-004 operation 1, story SCP-343 criterion 4).
///
/// `store` gets a TTL blob with two claims, `reopen` drops it and opens the
/// store again over the same file, database or bucket, and the reopened
/// store lists both claims in order, redeems the first keeping the blob,
/// and, reopened once more, redeems the second deleting it.
///
/// # Panics
///
/// Panics when an operation fails or the reopened store answers otherwise.
#[allow(clippy::expect_used, clippy::panic)]
pub async fn assert_claims_survive_reopen<B, F, Fut>(store: B, mut reopen: F)
where
    B: scp_transport::native::storage::BlobStorage,
    F: FnMut(B) -> Fut,
    Fut: std::future::Future<Output = B>,
{
    use scp_transport::native::storage::{ClaimRedemption, StoredLifetime};
    use sha2::{Digest, Sha256};

    let data = b"claims survive a reopen".to_vec();
    let blob_id: [u8; 32] = Sha256::digest(&data).into();
    let (first, second) = ([0x5A; 32], [0x3C; 32]);
    store
        .store([0xC8; 32], blob_id, None, StoredLifetime::Ttl(3600), data)
        .await
        .expect("store should succeed");
    for claim in [first, second] {
        assert!(
            store
                .add_delete_claim(&blob_id, claim)
                .await
                .expect("add_delete_claim should succeed")
        );
    }
    let store = reopen(store).await;
    assert_eq!(
        store
            .delete_claims(&blob_id)
            .await
            .expect("delete_claims should succeed"),
        vec![first, second],
        "the reopened store lists the claims in order"
    );
    assert_eq!(
        store
            .redeem_delete_claim(&blob_id, &first)
            .await
            .expect("redeem_delete_claim should succeed"),
        ClaimRedemption::Removed
    );
    assert!(
        store
            .get(&blob_id)
            .await
            .expect("get should succeed")
            .is_some()
    );
    let store = reopen(store).await;
    assert_eq!(
        store
            .delete_claims(&blob_id)
            .await
            .expect("delete_claims should succeed"),
        vec![second],
        "the redemption persisted"
    );
    assert_eq!(
        store
            .redeem_delete_claim(&blob_id, &second)
            .await
            .expect("redeem_delete_claim should succeed"),
        ClaimRedemption::Deleted
    );
    assert!(
        store
            .get(&blob_id)
            .await
            .expect("get should succeed")
            .is_none(),
        "the last claim deleted the blob"
    );
}

/// Helper functions used by the conformance test macro.
///
/// These are public so the macro-generated tests can reference them, but
/// they are implementation details of the conformance suite.
pub mod test_helpers {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use futures::StreamExt;
    use scp_transport::native::storage::{BlobBodyStream, ClockFn, StorageError};

    /// Collects a [`BlobBodyStream`] into a single `Vec<u8>`.
    ///
    /// # Panics
    ///
    /// Panics if any chunk in the stream is an `Err`.
    #[allow(clippy::expect_used)]
    pub async fn collect_body(body: BlobBodyStream) -> Vec<u8> {
        let chunks: Vec<Result<bytes::Bytes, StorageError>> = body.collect().await;
        let mut buf = Vec::new();
        for chunk in chunks {
            buf.extend_from_slice(&chunk.expect("chunk should be Ok"));
        }
        buf
    }

    /// Default starting timestamp for conformance test clocks.
    ///
    /// Set to a reasonable value (well past Unix epoch) to avoid edge cases
    /// with timestamp 0.
    pub const DEFAULT_START_TIME: u64 = 1_000_000;

    /// Creates a controllable clock for conformance testing.
    ///
    /// Returns `(ClockFn, Arc<AtomicU64>)` — the clock function to pass to the
    /// storage constructor and the underlying atomic value for manual time
    /// control.
    #[must_use]
    pub fn make_test_clock() -> (ClockFn, Arc<AtomicU64>) {
        let value = Arc::new(AtomicU64::new(DEFAULT_START_TIME));
        let v = value.clone();
        let clock: ClockFn = Arc::new(move || v.load(Ordering::Relaxed));
        (clock, value)
    }
}
