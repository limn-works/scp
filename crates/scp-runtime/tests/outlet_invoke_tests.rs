//! Tests moved out of `scp-runtime-core` `context::outlets::invoke` (ADR-070 §6.2): they drive
//! the streaming saga's seal task, which needs the domain handlers only `scp-runtime` assembles.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scp_did::DID;
use scp_protocol::context::outlets::error_codes::{CODE_OUTPUT_VIOLATION, CODE_TRANSPORT_FAULT};
use scp_protocol::context::outlets::stream::{ChunkPayload, OutletStreamChunk, RequestId};
use tokio::sync::mpsc;

use scp_runtime_core::context::outlets::invoke::*;

// =====================================================================
// SCP-OUT-036 — the streaming saga's seal task: crossing gates, schema
// validation, forwarding and the terminal guarantee
// =====================================================================
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod cross_context_036 {
    use scp_runtime_core::context::outlets::invoke::CrossContextVerificationDescriptor;
    use scp_runtime_core::context::outlets::invoke::StreamingOutletEventForTest;
    use scp_runtime_core::context::outlets::invoke::StreamingSagaSealTaskForTest;
    use scp_runtime_core::context::outlets::invoke::{
        STREAM_CODE_PROVENANCE_MISSING, STREAM_CODE_RESPONSE_TOO_LARGE, StreamResponseLayers,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;
    use scp_protocol::context::outlets::stream::compute_chunk_sig_preimage;
    use scp_runtime_core::context::builder::ContextEventLogProvider;
    use scp_runtime_core::context::providers::event_log::MerkleEventLogProvider;
    use scp_runtime_core::context::state::context_id_to_bytes;

    const B_CTX: &str = "ctx-b-036";
    const A_CTX: &str = "ctx-a-036";
    const OUTLET: &str = "calculator";
    const CB: [u8; 32] = [0x11; 32];
    const RID: RequestId = [0xAB; 16];
    const INVOKER: &str = "did:dht:z6MkXctxInvoker036";

    /// The operator's deterministic Ed25519 signing key (B-side operator).
    fn operator_key() -> SigningKey {
        SigningKey::from_bytes(&[0x5c; 32])
    }

    /// Signs one chunk under the §5.4.5 `SCP-OUTLET-CHUNK-SIG-V1:` preimage
    /// with the given operator key and pinned `(context_id, outlet_id,
    /// caveats_binding)` — the exact operator-authored shape B produces.
    fn sign_chunk(
        operator: &SigningKey,
        context_id: &str,
        outlet_id: &str,
        caveats_binding: &[u8; 32],
        sequence: u64,
        payload: ChunkPayload,
    ) -> OutletStreamChunk {
        let preimage = compute_chunk_sig_preimage(
            context_id,
            outlet_id,
            &RID,
            sequence,
            caveats_binding,
            &payload,
        )
        .expect("chunk preimage");
        let sig = operator.sign(&preimage).to_bytes();
        OutletStreamChunk {
            request_id: RID,
            sequence,
            payload,
            sig,
        }
    }

    /// The pinned verification descriptor for B's operator over `B_CTX`.
    fn pinned_descriptor(operator: &SigningKey) -> CrossContextVerificationDescriptor {
        CrossContextVerificationDescriptor::new_for_test(
            operator.verifying_key(),
            B_CTX.to_owned(),
            OUTLET.to_owned(),
            CB,
            RID,
        )
    }

    /// The empty JSON Schema — accepts ANY instance (object, array, scalar,
    /// null). Used where the test is not exercising a schema violation, so
    /// the operator's default `End.aggregate` (whatever its shape) passes.
    fn permissive_schema() -> serde_json::Value {
        serde_json::json!({})
    }

    /// An output schema that REQUIRES a numeric `result` and forbids extra
    /// keys — a value lacking a numeric `result` violates it.
    fn strict_output_schema() -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": { "result": { "type": "number" } },
            "required": ["result"],
            "additionalProperties": false
        })
    }

    /// An aggregate schema that REQUIRES a string `summary` and forbids
    /// extra keys — disjoint from [`strict_output_schema`].
    fn aggregate_schema() -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": { "summary": { "type": "string" } },
            "required": ["summary"],
            "additionalProperties": false
        })
    }

    fn end_payload(aggregate: serde_json::Value) -> ChunkPayload {
        ChunkPayload::End {
            aggregate,
            provenance: scp_protocol::provenance::DataProvenance {
                source_context: B_CTX.to_owned(),
                source_type: scp_protocol::provenance::SourceType::Persistent,
                counterparties: Vec::new(),
                purpose: None,
                discovery_method: scp_protocol::provenance::DiscoveryMethod::OutOfBand,
                age: std::time::Duration::from_secs(0),
                memory_scope: scp_protocol::context::params::MemoryScope::Full,
                chain_depth: 0,
                chain_path: None,
                payment_amount: None,
                payment_adapter: None,
                payment_receipt_id: None,
            },
            execution_time_ms: 5,
        }
    }

    /// Initializes a fresh receiving-context (A) event log.
    async fn fresh_a_log() -> (Arc<MerkleEventLogProvider>, [u8; 32]) {
        let provider = Arc::new(MerkleEventLogProvider::new());
        let a_bytes = context_id_to_bytes(A_CTX);
        provider.init_event_log(&a_bytes).await.expect("init A log");
        (provider, a_bytes)
    }

    fn assert_terminal_error(chunk: &OutletStreamChunk, expected_code: &str) {
        match &chunk.payload {
            ChunkPayload::Error { code, terminal, .. } => {
                assert_eq!(code, expected_code, "terminal error code");
                assert!(*terminal, "must be terminal");
            }
            other => panic!("expected terminal Error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ac7_reject_chunks_billed_mismatch_refused_at_append() {
        let (a_log, a_bytes) = fresh_a_log().await;
        let op = operator_key();
        let chunks = vec![
            sign_chunk(
                &op,
                A_CTX,
                OUTLET,
                &CB,
                0,
                ChunkPayload::Data {
                    value: serde_json::json!({ "result": 1 }),
                },
            ),
            sign_chunk(
                &op,
                A_CTX,
                OUTLET,
                &CB,
                1,
                end_payload(serde_json::json!({ "result": 1 })),
            ),
        ];
        // A well-formed manifest over these chunks has chunks_billed == 1.
        // Record an event that LIES (chunks_billed == 5) and assert the
        // verified-append boundary refuses it (§5.4.5:566 wire-rejection).
        let manifest =
            scp_protocol::context::outlets::stream::compute_chunk_manifest_root(&chunks).unwrap();
        let mut terminal = StreamTerminalSummary::default();
        for c in &chunks {
            terminal.observe(&c.payload);
        }
        let bad_event =
            StreamingOutletEventForTest { request_id: RID, outlet_id: &OUTLET.to_owned(), invoker_did: &DID::from(INVOKER), input_hash: "input-hash".to_owned(), execution_time_ms: 5, stream_chunk_count: u32::try_from(chunks.len()).unwrap(), chunks_billed: 5, stream_manifest_hash: // WRONG: real billable count is 1.
            manifest, terminal: &terminal, audit_anomaly: None, cancel_ack_seq: None }
            .build();
        let err = a_log
            .append_outlet_invoked_verified(
                scp_runtime_core::context::builder::AppendMode::AfterSideEffect,
                &a_bytes,
                &bad_event,
                &chunks,
                INVOKER,
                0,
            )
            .await
            .expect_err("mismatched chunks_billed must be refused at log-insert");
        assert!(
            err.to_string().contains("ChunksBilled") || err.to_string().contains("chunks_billed"),
            "refusal must surface ChunksBilledMismatch, got: {err}"
        );
    }

    /// Runs the seal task over `chunks` with `layers` and a dropped
    /// Supervisor, and returns what it forwarded to the caller.
    async fn seal_forwarded(
        chunks: Vec<OutletStreamChunk>,
        layers: StreamResponseLayers,
    ) -> Vec<OutletStreamChunk> {
        let (a_log, _) = fresh_a_log().await;
        let ticket = scp_runtime_core::context::outlets::dispatch::StreamEscrowTicket::new(
            Arc::new(RecordingRefundSink::default())
                as Arc<dyn scp_runtime_core::context::outlets::dispatch::StreamEscrowRefundSink>,
            B_CTX.to_owned(),
            DID(INVOKER.to_owned()),
            scp_protocol::economy::types::Amount::new(0),
        );
        let (inner_tx, inner_rx) = mpsc::channel::<OutletStreamChunk>(chunks.len().max(1));
        for chunk in chunks {
            inner_tx.send(chunk).await.expect("queue chunk");
        }
        drop(inner_tx);
        let (outer_tx, mut outer_rx) = mpsc::channel::<OutletStreamChunk>(8);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            StreamingSagaSealTaskForTest {
                supervisor: std::sync::Weak::new(),
                target_context_hex: B_CTX.to_owned(),
                saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId(
                    "saga-response-layers".to_owned(),
                ),
                target_signer:
                    scp_runtime_core::context::actor::signer::CommandSigner::local_ed25519(
                        operator_key(),
                    ),
                inner_rx,
                outer_tx,
                escrow_ticket: ticket,
                descriptor: pinned_descriptor(&operator_key()),
                output_schema: permissive_schema(),
                aggregate_schema: None,
                a_event_log: a_log as Arc<dyn ContextEventLogProvider>,
                layers,
            }
            .run(),
        )
        .await
        .expect("the seal task returns");
        let mut forwarded = Vec::new();
        while let Ok(chunk) = outer_rx.try_recv() {
            forwarded.push(chunk);
        }
        forwarded
    }

    fn error_code(chunk: &OutletStreamChunk) -> &str {
        match &chunk.payload {
            ChunkPayload::Error { code, .. } => code,
            other => panic!("expected an Error terminal, got {other:?}"),
        }
    }

    /// A chunk signed by a key other than the pinned operator's ends the stream
    /// with `SCP-SAGA-13072` when `require_provenance` is set, and as an
    /// Authorization-class terminal when it is not; it is never forwarded.
    #[tokio::test]
    async fn seal_task_refuses_an_unprovenanced_chunk_when_required() {
        let impostor = SigningKey::from_bytes(&[0x77; 32]);
        let forged = || {
            vec![sign_chunk(
                &impostor,
                B_CTX,
                OUTLET,
                &CB,
                0,
                ChunkPayload::Data {
                    value: serde_json::json!({ "result": 1 }),
                },
            )]
        };
        let forwarded = seal_forwarded(
            forged(),
            StreamResponseLayers {
                inbound_policy: None,
                require_provenance: true,
            },
        )
        .await;
        assert_eq!(forwarded.len(), 1, "only the refusal terminal is forwarded");
        assert_eq!(error_code(&forwarded[0]), STREAM_CODE_PROVENANCE_MISSING);

        let forwarded = seal_forwarded(
            forged(),
            StreamResponseLayers {
                inbound_policy: None,
                require_provenance: false,
            },
        )
        .await;
        assert_eq!(forwarded.len(), 1);
        assert_ne!(
            error_code(&forwarded[0]),
            STREAM_CODE_PROVENANCE_MISSING,
            "without require_provenance the forged chunk is an authorization refusal"
        );
    }

    /// A data chunk whose whole payload's canonical bytes exceed
    /// `max_response_bytes` is refused with `SCP-SAGA-13071` in its place; one
    /// at the limit is forwarded. `{"@type":"data","value":{"result":1}}` is 37
    /// canonical bytes.
    #[tokio::test]
    async fn seal_task_refuses_a_data_chunk_over_max_response_bytes() {
        let op = operator_key();
        let chunk = || {
            vec![sign_chunk(
                &op,
                B_CTX,
                OUTLET,
                &CB,
                0,
                ChunkPayload::Data {
                    value: serde_json::json!({ "result": 1 }),
                },
            )]
        };
        let limit = |max_response_bytes| StreamResponseLayers {
            inbound_policy: Some(scp_protocol::context::outlets::interface::InboundPolicy {
                max_response_bytes,
                ..Default::default()
            }),
            require_provenance: true,
        };
        let forwarded = seal_forwarded(chunk(), limit(36)).await;
        assert_eq!(forwarded.len(), 1, "only the refusal terminal is forwarded");
        assert_eq!(error_code(&forwarded[0]), STREAM_CODE_RESPONSE_TOO_LARGE);

        let forwarded = seal_forwarded(chunk(), limit(37)).await;
        assert!(
            matches!(forwarded[0].payload, ChunkPayload::Data { .. }),
            "a 37-byte chunk fits a 37-byte limit"
        );
    }

    /// Counts the refunds the escrow ticket's `Drop` requests for `B_CTX`.
    #[derive(Default)]
    struct RecordingRefundSink {
        calls: AtomicU64,
        amount: AtomicU64,
    }

    impl scp_runtime_core::context::outlets::dispatch::StreamEscrowRefundSink for RecordingRefundSink {
        fn refund(
            &self,
            context_id: &str,
            _member_did: &DID,
            amount: scp_protocol::economy::types::Amount,
        ) {
            assert_eq!(context_id, B_CTX, "the refund targets the ticket's context");
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.amount.fetch_add(amount.value(), Ordering::SeqCst);
        }
    }

    /// ADR-049 Decision 16: a streaming-saga seal task whose Supervisor has
    /// dropped sends no `CommitBStreamSettle`, drops the escrow ticket
    /// (whose `Drop` asks its sink for the refund), and returns.
    #[tokio::test]
    async fn seal_task_with_dropped_supervisor_drops_the_ticket_and_returns() {
        let (a_log, _) = fresh_a_log().await;
        let sink = Arc::new(RecordingRefundSink::default());
        let ticket = scp_runtime_core::context::outlets::dispatch::StreamEscrowTicket::new(
            Arc::clone(&sink)
                as Arc<dyn scp_runtime_core::context::outlets::dispatch::StreamEscrowRefundSink>,
            B_CTX.to_owned(),
            DID(INVOKER.to_owned()),
            scp_protocol::economy::types::Amount::new(40),
        );
        let (inner_tx, inner_rx) = mpsc::channel::<OutletStreamChunk>(1);
        drop(inner_tx);
        let (outer_tx, mut outer_rx) = mpsc::channel::<OutletStreamChunk>(4);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            StreamingSagaSealTaskForTest {
                supervisor: std::sync::Weak::new(),
                target_context_hex: B_CTX.to_owned(),
                saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId(
                    "saga-dropped-sup".to_owned(),
                ),
                target_signer:
                    scp_runtime_core::context::actor::signer::CommandSigner::local_ed25519(
                        operator_key(),
                    ),
                inner_rx,
                outer_tx,
                escrow_ticket: ticket,
                descriptor: pinned_descriptor(&operator_key()),
                output_schema: permissive_schema(),
                aggregate_schema: None,
                a_event_log: a_log as Arc<dyn ContextEventLogProvider>,
                layers: StreamResponseLayers {
                    inbound_policy: None,
                    require_provenance: true,
                },
            }
            .run(),
        )
        .await
        .expect("the seal task returns when the Supervisor has dropped");
        assert_eq!(
            (
                sink.calls.load(Ordering::SeqCst),
                sink.amount.load(Ordering::SeqCst)
            ),
            (1, 40),
            "the unsealed ticket is dropped unconsumed, so its sink is asked once"
        );
        while outer_rx.recv().await.is_some() {}
    }

    /// The seal task with a dropped Supervisor over the chunks `inner_rx`
    /// yields, forwarding to `outer_tx` under `output_schema` and
    /// `aggregate_schema`.
    fn seal_task(
        inner_rx: mpsc::Receiver<OutletStreamChunk>,
        outer_tx: mpsc::Sender<OutletStreamChunk>,
        output_schema: serde_json::Value,
        aggregate_schema: Option<serde_json::Value>,
        a_log: Arc<MerkleEventLogProvider>,
    ) -> StreamingSagaSealTaskForTest {
        StreamingSagaSealTaskForTest {
            supervisor: std::sync::Weak::new(),
            target_context_hex: B_CTX.to_owned(),
            saga_id: scp_runtime_types::context::supervisor::saga_journal::SagaId(
                "saga-seal-036".to_owned(),
            ),
            target_signer: scp_runtime_core::context::actor::signer::CommandSigner::local_ed25519(
                operator_key(),
            ),
            inner_rx,
            outer_tx,
            escrow_ticket: scp_runtime_core::context::outlets::dispatch::StreamEscrowTicket::new(
                Arc::new(RecordingRefundSink::default())
                    as Arc<
                        dyn scp_runtime_core::context::outlets::dispatch::StreamEscrowRefundSink,
                    >,
                B_CTX.to_owned(),
                DID(INVOKER.to_owned()),
                scp_protocol::economy::types::Amount::new(0),
            ),
            descriptor: pinned_descriptor(&operator_key()),
            output_schema,
            aggregate_schema,
            a_event_log: a_log as Arc<dyn ContextEventLogProvider>,
            layers: StreamResponseLayers {
                inbound_policy: None,
                require_provenance: true,
            },
        }
    }

    /// Runs the seal task over `chunks` under the two schemas and returns
    /// what it forwarded to the caller.
    async fn seal_forwarded_under(
        chunks: Vec<OutletStreamChunk>,
        output_schema: serde_json::Value,
        aggregate_schema: Option<serde_json::Value>,
    ) -> Vec<OutletStreamChunk> {
        let (a_log, _) = fresh_a_log().await;
        let (inner_tx, inner_rx) = mpsc::channel::<OutletStreamChunk>(chunks.len().max(1));
        for chunk in chunks {
            inner_tx.send(chunk).await.expect("queue chunk");
        }
        drop(inner_tx);
        let (outer_tx, mut outer_rx) = mpsc::channel::<OutletStreamChunk>(8);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            seal_task(inner_rx, outer_tx, output_schema, aggregate_schema, a_log).run(),
        )
        .await
        .expect("the seal task returns");
        let mut forwarded = Vec::new();
        while let Ok(chunk) = outer_rx.try_recv() {
            forwarded.push(chunk);
        }
        forwarded
    }

    /// The seal task forwards each chunk as it is produced: chunk 0 reaches
    /// the caller, verbatim, while the source has not yet produced chunk 1
    /// and its sender is still open.
    #[tokio::test]
    async fn seal_task_forwards_a_chunk_before_the_next_is_produced() {
        let op = operator_key();
        let first = sign_chunk(
            &op,
            B_CTX,
            OUTLET,
            &CB,
            0,
            ChunkPayload::Data {
                value: serde_json::json!({ "result": 1 }),
            },
        );
        let (a_log, _) = fresh_a_log().await;
        let (inner_tx, inner_rx) = mpsc::channel::<OutletStreamChunk>(1);
        let (outer_tx, mut outer_rx) = mpsc::channel::<OutletStreamChunk>(1);
        let task =
            tokio::spawn(seal_task(inner_rx, outer_tx, permissive_schema(), None, a_log).run());
        inner_tx.send(first.clone()).await.expect("produce chunk 0");
        let received = tokio::time::timeout(std::time::Duration::from_secs(5), outer_rx.recv())
            .await
            .expect("chunk 0 is forwarded before chunk 1 exists")
            .expect("the outer channel is open");
        assert_eq!(received, first, "the chunk is forwarded verbatim");
        drop(inner_tx);
        while outer_rx.recv().await.is_some() {}
        task.await.expect("the seal task returns");
    }

    /// A `Data` chunk whose value violates `output_schema` is replaced by an
    /// `SCP-OUTLET-6140` terminal and never forwarded.
    #[tokio::test]
    async fn seal_task_ends_a_data_chunk_violating_output_schema_in_6140() {
        let chunk = sign_chunk(
            &operator_key(),
            B_CTX,
            OUTLET,
            &CB,
            0,
            ChunkPayload::Data {
                value: serde_json::json!({ "result": "not-a-number" }),
            },
        );
        let forwarded = seal_forwarded_under(vec![chunk], strict_output_schema(), None).await;
        assert_eq!(forwarded.len(), 1, "only the refusal terminal is forwarded");
        assert_terminal_error(&forwarded[0], CODE_OUTPUT_VIOLATION);
    }

    /// An `End.aggregate` that satisfies `aggregate_schema` but violates
    /// `output_schema` is forwarded: the aggregate is validated against
    /// `aggregate_schema` when the registration has one.
    #[tokio::test]
    async fn seal_task_accepts_an_end_aggregate_under_aggregate_schema() {
        let chunk = sign_chunk(
            &operator_key(),
            B_CTX,
            OUTLET,
            &CB,
            0,
            end_payload(serde_json::json!({ "summary": "done" })),
        );
        let forwarded = seal_forwarded_under(
            vec![chunk.clone()],
            strict_output_schema(),
            Some(aggregate_schema()),
        )
        .await;
        assert_eq!(
            forwarded.first(),
            Some(&chunk),
            "the End chunk is forwarded verbatim"
        );
    }

    /// An `End.aggregate` that violates `aggregate_schema` is replaced by an
    /// `SCP-OUTLET-6140` terminal.
    #[tokio::test]
    async fn seal_task_ends_an_end_aggregate_violating_aggregate_schema_in_6140() {
        let chunk = sign_chunk(
            &operator_key(),
            B_CTX,
            OUTLET,
            &CB,
            0,
            end_payload(serde_json::json!({ "result": 1 })),
        );
        let forwarded = seal_forwarded_under(
            vec![chunk],
            strict_output_schema(),
            Some(aggregate_schema()),
        )
        .await;
        assert_eq!(forwarded.len(), 1, "only the refusal terminal is forwarded");
        assert_terminal_error(&forwarded[0], CODE_OUTPUT_VIOLATION);
    }

    /// A stream whose source closes without a terminal chunk ends in a
    /// synthesized `SCP-OUTLET-6160` terminal.
    #[tokio::test]
    async fn seal_task_synthesizes_a_transport_terminal_when_the_stream_ends_without_one() {
        let forwarded = seal_forwarded_under(Vec::new(), permissive_schema(), None).await;
        assert_eq!(
            forwarded.len(),
            1,
            "only the synthesized terminal is forwarded"
        );
        assert_terminal_error(&forwarded[0], CODE_TRANSPORT_FAULT);
    }
}

// =====================================================================
// SCP-OUT-036 AC10 — seal one chunk for A over the EXISTING MLS transport
// =====================================================================
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod cross_context_036_seal {
    use ed25519_dalek::{Signer as _, SigningKey};

    use scp_protocol::context::outlets::stream::{
        ChunkPayload, OutletStreamChunk, compute_chunk_sig_preimage, verify_chunk_signature,
    };

    const B_CTX: &str = "ctx-b-036-seal";
    const OUTLET: &str = "calculator";
    const CB: [u8; 32] = [0x11; 32];
    const RID: [u8; 16] = [0xAB; 16];

    fn operator_signed_chunk() -> OutletStreamChunk {
        let operator = SigningKey::from_bytes(&[0x5c; 32]);
        let payload = ChunkPayload::Data {
            value: serde_json::json!({ "result": 7 }),
        };
        let preimage = compute_chunk_sig_preimage(B_CTX, OUTLET, &RID, 0, &CB, &payload).unwrap();
        let sig = operator.sign(&preimage).to_bytes();
        OutletStreamChunk {
            request_id: RID,
            sequence: 0,
            payload,
            sig,
        }
    }

    /// AC10 — seal ONE operator-signed chunk as an A-context MLS application
    /// message via the EXISTING `NodeMlsFactory::seal`/`open` (no invented
    /// envelope): (a) a non-A-member cannot decrypt it, (b) an A member
    /// recovers the chunk with B's operator signature INTACT and verifying
    /// against B's pinned `context_id` — never re-signed by the bridge.
    #[test]
    fn ac10_seal_for_a_preserves_operator_sig() {
        use scp_did::DID;
        use scp_protocol::context::builder::OpenResult;
        use scp_runtime_core::context::actor::state::PerContextState;
        use scp_runtime_core::crypto::mls::two_party_test_support::{
            TwoPartyPair, stand_up_two_party,
        };
        use scp_runtime_core::envelope::inner::sign::create_inner_envelope_raw;
        use scp_runtime_core::envelope::inner::{
            InnerEnvelopeParams, MessageType, SCP_INNER_ENVELOPE_VERSION,
        };

        let a_ctx_str = "a-ctx-036-seal";
        let alice_did = "did:dht:z6MkAliceAliceAliceAliceAliceAliceAliceAl";
        let bob_did = "did:dht:z6MkBobBobBobBobBobBobBobBobBobBobBobBobBo";
        // Alice (sealer, A member) + Bob (opener, A member) share a real MLS
        // group for the receiving context A, born DIRECTLY onto actor-owned
        // state via the #2148 owned-return constructors (no provider
        // `take_crypto_state` round-trip) — the actor seal/open seam every
        // other two-party crypto test now drives.
        let TwoPartyPair {
            alice_state: mut alice_a,
            bob_state: mut bob_a,
            ctx_bytes: a_ctx_bytes,
            ..
        } = stand_up_two_party(
            a_ctx_str,
            alice_did,
            bob_did,
            scp_runtime::domain_handlers(),
        );

        let chunk = operator_signed_chunk();
        let operator_pk = SigningKey::from_bytes(&[0x5c; 32]).verifying_key();
        // The chunk bytes are the InnerEnvelope payload — the bridge wraps
        // the still-operator-signed chunk; it does NOT invent a new envelope.
        let chunk_bytes = serde_json::to_vec(&chunk).unwrap();

        // The forwarding member (Alice) signs the OUTER inner-envelope with
        // her own key; the CHUNK inside keeps B's operator signature.
        let sender_key = SigningKey::from_bytes(&[0x24; 32]);
        let build_inner = |seq: u64| {
            let params = InnerEnvelopeParams {
                version: SCP_INNER_ENVELOPE_VERSION,
                context_id: a_ctx_str,
                sender_did: alice_did,
                epoch: 0,
                generation: 0,
                sequence: seq,
                timestamp: 1_700_000_000,
                message_type: MessageType::Content,
                payload: &chunk_bytes,
                provenance: None,
                signing_key_id: scp_did::SigningKeyId::Active,
            };
            create_inner_envelope_raw(&params, &sender_key).unwrap()
        };

        // Two independently-sealed copies (MLS forward secrecy consumes the
        // per-message secret on first open of a given ciphertext). Each actor
        // `seal` advances the send tracker exactly as the provider's
        // `send_sequence` did (AAD sequence 0 then 1).
        let sealed_for_outsider = alice_a.seal(alice_did, &build_inner(0)).unwrap();
        let sealed_for_member = alice_a.seal(alice_did, &build_inner(1)).unwrap();

        // (a) A non-A-member (fresh actor, no A group key) CANNOT decrypt:
        // an empty encrypted-mode `PerContextState` holds no MLS group, so
        // `open` fails closed with "no MLS group for this context".
        let mut outsider_a = PerContextState::new_for_test_encrypted(
            a_ctx_bytes,
            0,
            DID::from("did:dht:z6MkOutsiderOutsiderOutsiderOutsiderOut".to_owned()),
        );
        assert!(
            outsider_a.open(a_ctx_str, &sealed_for_outsider).is_err(),
            "a non-A-member holding no A group key must not decrypt the sealed chunk"
        );

        // (b) An A member decrypts and recovers the chunk with B's operator
        // signature intact and verifying against B's PINNED context_id.
        let opened = bob_a.open(a_ctx_str, &sealed_for_member).unwrap();
        let recovered_bytes = match opened {
            OpenResult::Application(env) => env.inner.payload,
            other => panic!("expected Application, got {other:?}"),
        };
        // The inner-envelope payload is length-padded for traffic-analysis
        // resistance, so stream-deserialize the FIRST JSON value and ignore
        // trailing padding bytes.
        let recovered: OutletStreamChunk = {
            use serde::Deserialize as _;
            let mut de = serde_json::Deserializer::from_slice(&recovered_bytes);
            OutletStreamChunk::deserialize(&mut de).unwrap()
        };
        assert_eq!(
            recovered, chunk,
            "A member recovers the exact operator chunk"
        );
        assert!(
            verify_chunk_signature(&recovered, &operator_pk, B_CTX, OUTLET, &CB),
            "B's operator SCP-OUTLET-CHUNK-SIG-V1 signature is preserved end-to-end \
                 (never re-signed by the bridge) and verifies against B's pinned context_id"
        );
    }
}
