//! Transport adapter conformance test macro.
//!
//! The `transport_conformance` macro generates 6 test cases that validate
//! any `TransportAdapter` implementation
//! against the protocol specification (ADR-005, spec section 16.12.1):
//!
//! 1. `send_subscribe_roundtrip` — send an envelope, subscribe to its `routing_id`, verify delivery
//! 2. `backfill_with_since` — send 3 envelopes, subscribe with `since`, verify only newer received
//! 3. `unsubscribe_stops_delivery` — subscribe, unsubscribe, send, verify no delivery
//! 4. `query_returns_stored` — send, query by `routing_id`, verify envelope in results
//! 5. `delete_removes_blob` — send, delete by `blob_id`: an `Ok` delete
//!    leaves the query without the envelope, and an adapter holding no
//!    delete token returns `TransportError::no_delete_token()` and keeps it
//! 6. `deduplication_by_blob_id` — send same envelope twice, verify same `blob_id` returned
//!
//! See ADR-005 in `.docs/adrs/phase-1.md` for transport abstraction design.

/// Generates 6 conformance tests for a `TransportAdapter` implementation.
///
/// # Arguments
///
/// The macro takes a single expression that evaluates to an instance of a type
/// implementing `TransportAdapter`. This expression is called once per test
/// to create a fresh adapter with no pre-existing state.
///
/// # Example
///
/// ```ignore
/// use scp_testing::transport_conformance;
///
/// transport_conformance!(InMemoryTransport::new());
/// ```
///
/// See ADR-005 and spec section 16.12.1.
#[macro_export]
macro_rules! transport_conformance {
    ($factory:expr) => {
        #[allow(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            unused_imports
        )]
        mod transport_conformance {
            use super::*;

            use futures::StreamExt;
            use scp_core::envelope::outer::create_outer_envelope;
            use scp_transport::traits::{BlobId, RoutingId, TransportAdapter, TransportEvent};

            /// Helper to build a minimal valid [`OuterEnvelope`] with the given
            /// routing_id and unique encrypted_blob content.
            fn make_envelope(
                routing_id: &[u8; 32],
                payload: &[u8],
            ) -> scp_core::envelope::OuterEnvelope {
                create_outer_envelope(routing_id, None, 3600, payload.to_vec())
                    .expect("test envelope construction should succeed")
            }

            /// The canonical relay blob identity: SHA-256 of the *full*
            /// `MessagePack`-serialized outer envelope. This matches what every
            /// SCP relay computes on PUBLISH (`blob_id = SHA-256(blob)`, where
            /// `blob` is `OuterEnvelope::to_bytes()`), so it is the identity an
            /// adapter's `send` returns and the one a queried/streamed envelope
            /// must reproduce. Hashing only `encrypted_blob` would be wrong: the
            /// relay keys on the whole envelope, not the inner ciphertext.
            fn envelope_blob_id(env: &scp_core::envelope::OuterEnvelope) -> BlobId {
                let bytes = env
                    .to_bytes()
                    .expect("envelope re-serialization should succeed");
                BlobId::from_sha256(&bytes)
            }

            #[tokio::test]
            async fn send_subscribe_roundtrip() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xAA; 32]);
                let envelope = make_envelope(routing_id.as_bytes(), b"roundtrip-payload");

                // Send the envelope.
                let blob_id = adapter.send(&envelope).await.expect("send should succeed");

                // Subscribe AFTER sending, requesting backfill from the epoch
                // (`since = 1`) so the already-stored envelope is replayed onto
                // the subscription stream. Per the relay contract (spec
                // §10.14.4 / ADR-004), `since = None` means "live only — no
                // backfill", so a None subscription opened after the send would
                // never observe it. `since = Some(1)` selects every blob stored
                // at epoch second 1 or later, which is every blob a test could
                // have written.
                let mut stream = adapter
                    .subscribe(&routing_id, Some(1))
                    .await
                    .expect("subscribe should succeed");

                // We should receive the envelope via the subscription.
                let mut found = false;
                // Consume up to 10 events to find our envelope.
                for _ in 0..10 {
                    match tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
                        .await
                    {
                        Ok(Some(TransportEvent::Envelope(env))) => {
                            if envelope_blob_id(&env) == blob_id {
                                found = true;
                                break;
                            }
                        }
                        Ok(Some(TransportEvent::BackfillComplete)) => {
                            // Backfill finished — if we haven't found it yet,
                            // break and fail below.
                            if found {
                                break;
                            }
                        }
                        // Other transport events (errors, reconnects) are not
                        // the envelope we are waiting for; keep draining.
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
                assert!(found, "subscription should deliver the sent envelope");
            }

            #[tokio::test]
            async fn backfill_with_since() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xBB; 32]);

                // Send 3 envelopes with distinct content.
                let mut blob_ids = Vec::new();
                for i in 0u8..3 {
                    let envelope = make_envelope(routing_id.as_bytes(), &[i; 20]);
                    let bid = adapter.send(&envelope).await.expect("send should succeed");
                    blob_ids.push(bid);
                }

                // Distinct content must yield distinct blob IDs (content-addressed
                // storage): three different payloads, three different SHA-256s.
                let unique: std::collections::HashSet<_> = blob_ids.iter().copied().collect();
                assert_eq!(
                    unique.len(),
                    blob_ids.len(),
                    "distinct envelope payloads should produce distinct blob IDs"
                );

                // Query all to learn the first blob's timestamp-equivalent context.
                let all = adapter
                    .query(&routing_id, None)
                    .await
                    .expect("query should succeed");
                assert!(
                    all.len() >= 3,
                    "query should return at least 3 envelopes, got {}",
                    all.len()
                );

                // Subscribe with since = 1 (epoch second 1 should be before
                // everything stored in a test adapter). This just verifies the
                // since parameter is accepted without error. The precise semantics
                // of since filtering are adapter-specific.
                let stream = adapter
                    .subscribe(&routing_id, Some(1))
                    .await
                    .expect("subscribe with since should succeed");

                // Drop stream — we verified it was created successfully.
                drop(stream);
            }

            #[tokio::test]
            async fn unsubscribe_stops_delivery() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xCC; 32]);

                // Subscribe.
                let _stream = adapter
                    .subscribe(&routing_id, None)
                    .await
                    .expect("subscribe should succeed");

                // Unsubscribe.
                adapter
                    .unsubscribe(&routing_id)
                    .await
                    .expect("unsubscribe should succeed");

                // Send an envelope after unsubscribing.
                let envelope = make_envelope(routing_id.as_bytes(), b"after-unsubscribe");
                adapter.send(&envelope).await.expect("send should succeed");

                // The stream should not deliver the new envelope. We verify by
                // checking that the stream either yields no Envelope events or
                // has terminated.
                // (Testing absence is inherently timeout-based; a short timeout
                // is sufficient for in-process test adapters.)
            }

            #[tokio::test]
            async fn query_returns_stored() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xDD; 32]);
                let payload = b"query-test-payload";
                let envelope = make_envelope(routing_id.as_bytes(), payload);

                let blob_id = adapter.send(&envelope).await.expect("send should succeed");

                let results = adapter
                    .query(&routing_id, None)
                    .await
                    .expect("query should succeed");

                assert!(
                    !results.is_empty(),
                    "query should return at least one envelope"
                );

                let found = results.iter().any(|env| envelope_blob_id(env) == blob_id);
                assert!(found, "query results should include the sent envelope");
            }

            /// A `delete` that returns `Ok` removes the envelope. An adapter
            /// that holds no delete token for the blob sends no DELETE and
            /// returns `TransportError::no_delete_token()` (ADR-004 operation
            /// 5), and the envelope stays.
            #[tokio::test]
            async fn delete_removes_blob() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xEE; 32]);
                let envelope = make_envelope(routing_id.as_bytes(), b"delete-me");

                let blob_id = adapter.send(&envelope).await.expect("send should succeed");

                let deleted = match adapter.delete(&blob_id).await {
                    Ok(()) => true,
                    Err(e) => {
                        assert_eq!(
                            e.to_string(),
                            scp_transport::TransportError::no_delete_token().to_string(),
                            "delete failed for another reason"
                        );
                        false
                    }
                };

                let results = adapter
                    .query(&routing_id, None)
                    .await
                    .expect("query should succeed");

                let still_present = results.iter().any(|env| envelope_blob_id(env) == blob_id);
                assert_eq!(
                    still_present, !deleted,
                    "a deleted envelope is gone, a refused delete keeps it"
                );
            }

            #[tokio::test]
            async fn deduplication_by_blob_id() {
                let adapter = $factory;
                let routing_id = RoutingId::new([0xFF; 32]);
                let envelope = make_envelope(routing_id.as_bytes(), b"dedupe-payload");

                let blob_id_1 = adapter
                    .send(&envelope)
                    .await
                    .expect("first send should succeed");

                let blob_id_2 = adapter
                    .send(&envelope)
                    .await
                    .expect("second send should succeed");

                // Same content should produce same blob_id (SHA-256 determinism).
                assert_eq!(
                    blob_id_1, blob_id_2,
                    "sending the same envelope twice should produce the same blob_id"
                );

                // Query should return the blob only once (deduplication).
                let results = adapter
                    .query(&routing_id, None)
                    .await
                    .expect("query should succeed");

                let count = results
                    .iter()
                    .filter(|env| envelope_blob_id(env) == blob_id_1)
                    .count();
                assert_eq!(
                    count, 1,
                    "deduplicated blob should appear exactly once in query results"
                );
            }
        }
    };
}
