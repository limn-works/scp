//! Outlet registration conformance vectors (SCP-OUT-009).
//!
//! Generates and validates the canonical V2 test vectors at
//! `tests/conformance/vectors/outlet_registration_v2.json`.
//!
//! The file documents 12 known-input / known-output cases for the
//! `SCP-OUTLET-REGISTRATION-V2:` canonical hash construction (spec §5.4.1,
//! §25 test vectors, ADR-049). Each entry is sign-verifiable against the
//! reference Ed25519 keypair (RFC 8032 §7.1 Test Vector 1).
//!
//! This suite validates the vectors via the Rust core only, using
//! `compute_outlet_registration_canonical_bytes`,
//! `verify_outlet_registration_signature`, and direct Ed25519 verification.
//! It does NOT exercise the FFI bridges: the live per-bridge
//! registration-signature scheme is unwired — `register_outlet`
//! (registry.rs) does not compute or verify a signature, and the PyO3 /
//! NAPI / UniFFI bridges build `OutletRegistrationTerms { signature: vec![] }`.
//! Wiring the §5.4.1 registration signature through production
//! `register_outlet` and each bridge is tracked in #2229. (The WASM bridge
//! is genuinely N/A per ADR-057.)
//!
//! # Preimage layout (§5.4.1, current)
//!
//! The vectors are generated and validated against the *current* canonical
//! preimage — every §5.4.1 term is real, none are placeholders:
//!
//! ```text
//! "SCP-OUTLET-REGISTRATION-V2:"
//!   || BE32(len(outlet_id)) || outlet_id
//!   || kind_byte                 // 0x00 Query, 0x01 Action (kind.canonical_byte())
//!   || BE32(len(name)) || name
//!   || description_hash          // SHA-256(description utf8), 32 bytes
//!   || BE32(len(operator_did)) || operator_did
//!   || schema_hash              // SHA-256(MessagePack(OutletSchema)), 32 bytes
//!   || implementation_hash      // 32 bytes
//!   || test_vectors_hash        // SHA-256(MessagePack(Vec<OutletTestVector>)), 32 bytes
//!   || cost_hash                // SHA-256(MessagePack(Some(cost))) or SHA-256(0x00), 32 bytes
//!   || catalog_hash             // SHA-256(MessagePack(message_catalog)); empty => SHA-256(0x90)
//!   || registered_at (BE64)
//! ```
//!
//! # Negative test
//!
//! A negative-corpus entry confirms the pre-rename `SCP-TOOL-REGISTRATION-V1:`
//! preimage does NOT match the current code-path output. Pre-migration
//! signatures are explicitly invalid post-rename per ADR-049's hard-break
//! policy.
//!
//! # Generation
//!
//! Run `cargo test -p scp-testing --test conformance \
//!   conf_outlet_registration_v2_regen -- --ignored --nocapture` to regenerate
//! the JSON file (writes to disk). The default `cargo test` run only validates
//! the existing JSON against the Rust core.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::missing_panics_doc
)]

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use scp_core::context::outlets::{
    OutletCost, OutletRegistrationTerms, OutletSchema, OutletTestVector,
    compute_outlet_registration_canonical_bytes,
};
use scp_protocol::context::outlets::message_catalog::MessageTemplate;
use scp_protocol::context::outlets::{
    OutletKind, catalog_hash, cost_hash, description_hash, schema_hash, test_vectors_hash,
};
use scp_protocol::economy::types::{Amount, CurrencyCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// RFC 8032 §7.1 Test Vector 1 seed — primary signing key.
pub const REF_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// Operator DID used across every vector (§25.2 test-key DID convention).
pub const REF_OPERATOR_DID: &str = "did:dht:z6MkOperator";

/// Reference timestamp pinned across vectors for determinism (§25 convention).
pub const REF_TIMESTAMP: u64 = 1_700_000_000;

/// On-disk JSON schema for a single conformance entry.
///
/// The wire shape matches the AC contract on SCP-OUT-009: `name`, `input`,
/// `expected_preimage` (raw byte sequence pre-SHA-256, hex), `expected_signature`
/// (Ed25519 signature, hex), `operator_did`, `operator_public_key` (hex). We add
/// `expected_canonical_hash` (the output of
/// `compute_outlet_registration_canonical_bytes`, equal to SHA-256(preimage))
/// and a free-text `notes` field for spec cross-references.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutletRegistrationVector {
    pub name: String,
    pub notes: String,
    pub input: Value,
    pub expected_preimage: String,
    pub expected_canonical_hash: String,
    pub expected_signature: String,
    pub operator_did: String,
    pub operator_public_key: String,
}

/// On-disk JSON schema for a V1-rejection corpus entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V1RejectionEntry {
    pub name: String,
    pub notes: String,
    pub v1_preimage: String,
    pub v1_canonical_hash: String,
    pub v2_canonical_hash: String,
}

/// Top-level on-disk JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutletRegistrationVectorFile {
    pub version: String,
    pub spec_section: String,
    pub adr: String,
    pub story: String,
    pub domain_separator: String,
    pub rejected_predecessor_separator: String,
    pub vectors: Vec<OutletRegistrationVector>,
    pub v1_rejection_corpus: Vec<V1RejectionEntry>,
}

/// The repository root, two levels above this crate's manifest. A path outside
/// this crate is formed only as `workspace_root().join` of a literal, the form
/// scripts/tests/ci-gate/ci_gate_selftest.py reads to route a change to it to
/// the tests that read it.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("scp-testing sits at crates/scp-testing")
        .to_path_buf()
}

/// Workspace-root path to the canonical V2 vectors JSON.
#[must_use]
pub fn vectors_path() -> PathBuf {
    workspace_root().join("tests/conformance/vectors/outlet_registration_v2.json")
}

/// Returns the reference signing key (RFC 8032 §7.1 Test Vector 1).
#[must_use]
pub fn reference_signing_key() -> SigningKey {
    SigningKey::from_bytes(&REF_SEED)
}

/// Build the 12 reference registrations.
///
/// Each registration exercises a distinct shape per SCP-OUT-009 ACs:
/// 1. minimal-Query (no cost),
/// 2. minimal-Action (no cost),
/// 3. Query-cost-none,
/// 4. Query-cost-zero,
/// 5. Action-cost-positive,
/// 6. registration-with-aggregate-output-schema,
/// 7. registration-with-max-size-schema (~64 KiB serialized),
/// 8. registration-with-100-test-vectors,
/// 9. registration-with-llm-backed-impl-hash,
/// 10. registration-with-remote-service-impl-hash,
/// 11. registration-targeting-multi-caveat-ucan-invocation,
/// 12. registration-targeting-cross-context-invocation.
///
/// Every field is real against the current §5.4.1 struct: `kind` is set to
/// `OutletKind::Query` for the Query-class vectors and `OutletKind::Action`
/// (the fail-safe default) elsewhere, `schema.aggregate_schema` is populated
/// only for the streaming `with-aggregate-schema` vector, and
/// `message_catalog` is empty across all 12 (no vector exercises the §5.4.4
/// catalog channel — that is covered by the `message_catalog` unit tests in
/// `scp-protocol`). The canonical preimage produced by
/// `compute_outlet_registration_canonical_bytes` commits every one of these
/// fields, so independent implementers regenerate against the in-tree preimage
/// byte-for-byte.
#[must_use]
pub fn reference_registrations() -> Vec<(String, String, OutletRegistrationTerms)> {
    let mut out = Vec::with_capacity(12);

    // 1. Minimal Query — read-only outlet, no cost.
    out.push((
        "minimal-query".to_owned(),
        "Read-only outlet (Query semantics). cost = None. Smallest valid registration.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "minimal-query-outlet".to_owned(),
            kind: OutletKind::Query,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Minimal Query".to_owned(),
            description: "Smallest valid Query outlet — no cost, two-field schema.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}),
                json!({"type": "object", "properties": {"r": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"minimal-query-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 2. Minimal Action — mutating outlet, no cost.
    out.push((
        "minimal-action".to_owned(),
        "Mutating outlet (Action semantics, the fail-safe default). cost = None.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "minimal-action-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Minimal Action".to_owned(),
            description: "Smallest valid Action outlet — no cost, two-field schema.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}),
                json!({"type": "object", "properties": {"r": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"minimal-action-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 3. Query with cost = None.
    out.push((
        "query-cost-none".to_owned(),
        "Query outlet with explicit cost=None — exercises the absent-cost preimage branch (0x00 sentinel).".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "query-cost-none-outlet".to_owned(),
            kind: OutletKind::Query,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Query Without Cost".to_owned(),
            description: "Query outlet, cost field omitted (None). Free read-only access.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"q": {"type": "string"}, "k": {"type": "string"}}}),
                json!({"type": "object", "properties": {"v": {"type": "string"}, "meta": {"type": "object"}}}),
            ),
            implementation_hash: sha256_label(b"query-cost-none-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 4. Query with cost.amount = 0.
    out.push((
        "query-cost-zero".to_owned(),
        "Query outlet with explicit OutletCost { amount: 0 } — cost present but zero. §5.4.2 Query structural floor.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "query-cost-zero-outlet".to_owned(),
            kind: OutletKind::Query,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Query With Zero Cost".to_owned(),
            description: "Query outlet, cost present with amount=0. Demonstrates the cost-present-but-zero preimage path.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"key": {"type": "string"}, "tier": {"type": "string"}}}),
                json!({"type": "object", "properties": {"value": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"query-cost-zero-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: Some(OutletCost {
                amount: Amount(0),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: REF_OPERATOR_DID.into(),
                cost_formula: None,
            }),
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 5. Action with cost > 0.
    out.push((
        "action-cost-positive".to_owned(),
        "Action outlet with cost.amount > 0. Exercises the cost-present-positive preimage path including currency + payee fields.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "action-cost-positive-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Action With Positive Cost".to_owned(),
            description: "Paid Action outlet — cost amount=12345 USD, payee = operator DID.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"target": {"type": "string"}, "amount": {"type": "integer"}}}),
                json!({"type": "object", "properties": {"receipt": {"type": "string"}, "ts": {"type": "integer"}}}),
            ),
            implementation_hash: sha256_label(b"action-cost-positive-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: Some(OutletCost {
                amount: Amount(12_345),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: REF_OPERATOR_DID.into(),
                cost_formula: None,
            }),
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 6. Registration with a dedicated streaming aggregate schema (§5.4.5).
    //    The `aggregate_schema` field describes the shape of the terminal
    //    `End.aggregate` value; it is committed to the preimage via
    //    `schema_hash` alongside `input_schema` and `output_schema`.
    out.push((
        "with-aggregate-schema".to_owned(),
        "Registration whose schema declares a dedicated `aggregate_schema` describing the streamed-aggregate shape (§5.4.5). Exercises the three-field OutletSchema MessagePack encoding under `schema_hash`.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "aggregate-schema-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Outlet With Aggregate Output Schema".to_owned(),
            description: "Outlet that streams chunks plus an aggregate value. The aggregate_schema describes the terminal End.aggregate shape.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"prompt": {"type": "string"}, "model": {"type": "string"}}}),
                json!({"type": "object", "properties": {"chunk": {"type": "object", "properties": {"text": {"type": "string"}}}}}),
            )
            .with_aggregate_schema(json!({
                "type": "object",
                "properties": {"full_text": {"type": "string"}, "tokens": {"type": "integer"}}
            })),
            implementation_hash: sha256_label(b"aggregate-schema-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 7. Registration with max-size schema (~64 KiB serialized).
    //    Spec §5.4.1 caps each schema at 64 KiB serialized. We build a schema
    //    that comes close to the boundary using a long property whose
    //    `description` field repeats a fixed string.
    let big_description: String = "a".repeat(60_000);
    out.push((
        "max-size-schema".to_owned(),
        "Registration with input schema that approaches the 64 KiB serialized cap (§5.4.1). Stress-tests preimage byte concatenation across large variable-length fields.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "max-size-schema-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Outlet With Maximum-Size Schema".to_owned(),
            description: "Stress vector for large schemas approaching the 64 KiB serialized boundary.".to_owned(),
            schema: OutletSchema::new(
                json!({
                    "type": "object",
                    "properties": {
                        "field_a": {"type": "string", "description": big_description},
                        "field_b": {"type": "string"}
                    }
                }),
                json!({"type": "object", "properties": {"r": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"max-size-schema-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 8. Registration with 100 test vectors — exercises the test-vector
    //    iteration path in the canonical preimage construction.
    let mut hundred_vectors = Vec::with_capacity(100);
    for i in 0..100u32 {
        hundred_vectors.push(OutletTestVector {
            input: json!({"n": i}),
            expected_output: json!({"square": i * i}),
            description: format!("test vector {i}: square of {i}"),
        });
    }
    out.push((
        "with-100-test-vectors".to_owned(),
        "Registration carrying the §5.4.1 maximum-supported test vector count (100 entries). Exercises the test-vector iteration path in the canonical preimage construction.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "hundred-vectors-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Outlet With 100 Test Vectors".to_owned(),
            description: "Outlet carrying the maximum-supported number of registration test vectors.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"n": {"type": "integer"}, "tag": {"type": "string"}}}),
                json!({"type": "object", "properties": {"square": {"type": "integer"}}}),
            ),
            implementation_hash: sha256_label(b"hundred-vectors-implementation"),
            test_vectors: hundred_vectors,
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 9. LLM-backed impl hash — implementation_hash =
    //    SHA-256(model_id || ":" || system_prompt) per §5.4.1.
    let llm_impl_hash = {
        let mut h = Sha256::new();
        h.update(b"openai/gpt-4-turbo:");
        h.update(b"You are a helpful assistant.");
        h.finalize().into()
    };
    out.push((
        "llm-backed-impl-hash".to_owned(),
        "Registration whose implementation_hash is computed per §5.4.1 LLM-backed rule (SHA-256(model_id || \":\" || system_prompt_utf8)).".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "llm-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "LLM-Backed Outlet".to_owned(),
            description: "Outlet backed by a hosted LLM (model gpt-4-turbo, fixed system prompt).".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"prompt": {"type": "string"}, "max_tokens": {"type": "integer"}}}),
                json!({"type": "object", "properties": {"completion": {"type": "string"}}}),
            ),
            implementation_hash: llm_impl_hash,
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: Some(OutletCost {
                amount: Amount(100),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: REF_OPERATOR_DID.into(),
                cost_formula: Some("per_token_v1".to_owned()),
            }),
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 10. Remote-service impl hash — SHA-256 of OpenAPI spec (RFC 8785 JCS).
    let remote_impl_hash = sha256_label(b"openapi-spec-canonical-jcs-bytes");
    out.push((
        "remote-service-impl-hash".to_owned(),
        "Registration whose implementation_hash is computed per §5.4.1 remote-service rule (SHA-256(canonical_jcs(openapi_spec))). Includes a cost_formula for dynamic pricing (§19.4).".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "remote-service-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Remote-Service Outlet".to_owned(),
            description: "Outlet backed by an external HTTP API; impl hash covers the canonical OpenAPI spec.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"endpoint": {"type": "string"}, "params": {"type": "object"}}}),
                json!({"type": "object", "properties": {"status": {"type": "integer"}, "body": {"type": "object"}}}),
            ),
            implementation_hash: remote_impl_hash,
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: Some(OutletCost {
                amount: Amount(50),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: REF_OPERATOR_DID.into(),
                cost_formula: Some("per_call_dynamic_v1".to_owned()),
            }),
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 11. Multi-caveat UCAN invocation target — registration whose declared
    //     UCAN-shape supports multi-caveat invocation (encoded in description).
    out.push((
        "multi-caveat-invocation-target".to_owned(),
        "Registration intended for invocation under a UCAN with multiple caveats (§7.3.8 InvocationCaveats — amount_max_per_call, valid_until, allowed_adapters, etc.). The vector exercises a representative paid-Action shape against which a multi-caveat token would be minted.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "multi-caveat-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Multi-Caveat-Compatible Action".to_owned(),
            description: "Action outlet whose registered shape is compatible with multi-caveat UCAN invocation (amount_max_per_call + valid_until + allowed_adapters).".to_owned(),
            schema: OutletSchema::new(
                json!({
                    "type": "object",
                    "properties": {
                        "recipient": {"type": "string"},
                        "amount": {"type": "integer"},
                        "memo": {"type": "string"}
                    },
                    "required": ["recipient", "amount"]
                }),
                json!({"type": "object", "properties": {"tx_id": {"type": "string"}, "confirmed": {"type": "boolean"}}}),
            ),
            implementation_hash: sha256_label(b"multi-caveat-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: Some(OutletCost {
                amount: Amount(250),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: REF_OPERATOR_DID.into(),
                cost_formula: None,
            }),
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    // 12. Cross-context invocation target — registration intended to be
    //     reached via a cross-context interface (§6.2.0.1).
    out.push((
        "cross-context-invocation-target".to_owned(),
        "Registration intended for cross-context invocation through a §6.2.0.1 InterfaceOffer. Description signals the cross-context nature; preimage shape is the same as any Action outlet.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "cross-context-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
            declared_capabilities: Vec::new(),
            name: "Cross-Context Action".to_owned(),
            description: "Action outlet exposed via cross-context interface (§6.2.0.1). Operator DID accountable across the bridged peer context.".to_owned(),
            schema: OutletSchema::new(
                json!({
                    "type": "object",
                    "properties": {
                        "source_context": {"type": "string"},
                        "target_resource": {"type": "string"},
                        "payload": {"type": "object"}
                    },
                    "required": ["source_context", "target_resource"]
                }),
                json!({"type": "object", "properties": {"acknowledged": {"type": "boolean"}, "echo_id": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"cross-context-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    debug_assert_eq!(out.len(), 12, "must produce exactly 12 vectors");
    out
}

/// Reconstruct the V2 canonical preimage byte sequence.
///
/// This is an INDEPENDENT, spec-driven mirror of the §5.4.1 preimage: it lays
/// out the domain separator, the BE32 length-prefixed variable fields, the
/// `kind_byte`, and every 32-byte hash term by hand, reusing only the pinned
/// hash primitives (`description_hash`, `schema_hash`, `test_vectors_hash`,
/// `cost_hash`, `catalog_hash`) so the exact hashing rules do not fork.
/// `build_vector_file` asserts this reconstruction equals the in-tree
/// `compute_outlet_registration_canonical_bytes` byte-for-byte — that assertion
/// is the real conformance check, so the reconstruction must track §5.4.1
/// exactly. Independent implementers regenerate this layout and check equality.
#[must_use]
pub fn compute_v2_preimage(reg: &OutletRegistrationTerms) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"SCP-OUTLET-REGISTRATION-V2:");

    let length_prefix = |buf: &mut Vec<u8>, bytes: &[u8]| {
        let n = u32::try_from(bytes.len()).expect("variable field exceeds u32");
        buf.extend_from_slice(&n.to_be_bytes());
        buf.extend_from_slice(bytes);
    };

    length_prefix(&mut buf, reg.outlet_id.as_bytes());
    buf.push(reg.kind.canonical_byte());
    length_prefix(&mut buf, reg.name.as_bytes());
    buf.extend_from_slice(&description_hash(&reg.description));
    length_prefix(&mut buf, reg.operator_did.as_bytes());
    buf.extend_from_slice(&schema_hash(&reg.schema));
    buf.extend_from_slice(&reg.implementation_hash);
    buf.extend_from_slice(&test_vectors_hash(&reg.test_vectors));
    buf.extend_from_slice(&cost_hash(reg.cost.as_ref()));
    buf.extend_from_slice(&catalog_hash(&reg.message_catalog));
    buf.extend_from_slice(&reg.registered_at.to_be_bytes());
    buf
}

/// Reconstruct the rejected V1 canonical preimage for the same logical input.
///
/// The V1 layout is the pre-rename construction (no
/// `SCP-OUTLET-REGISTRATION-V2:` separator, no `kind_byte`, no length
/// prefixes on every variable field — see ADR-049 §5.4.1 for the exact
/// pre-rename shape). Used to demonstrate that the V1 hash differs from the
/// V2 hash for the same input.
#[must_use]
pub fn compute_v1_rejected_preimage(reg: &OutletRegistrationTerms) -> Vec<u8> {
    let mut buf = Vec::new();
    // Pre-rename domain separator (deleted post-merge, preserved here only
    // so independent implementers can confirm it does NOT match the V2 hash).
    buf.extend_from_slice(b"SCP-TOOL-REGISTRATION-V1:");

    // Pre-rename construction lacked length prefixes on variable fields
    // (ADR-049 §5.4.1: "the unprefixed pre-rename concatenation" closed by
    // the V2 mandatory length-prefix rule).
    buf.extend_from_slice(reg.outlet_id.as_bytes());
    buf.extend_from_slice(reg.name.as_bytes());
    buf.extend_from_slice(reg.description.as_bytes());

    let input_json = scp_protocol::jcs::to_vec(
        &reg.schema.input_schema,
        scp_protocol::jcs::IntegerBound::Exact,
    )
    .unwrap_or_default();
    buf.extend_from_slice(&input_json);
    let output_json = scp_protocol::jcs::to_vec(
        &reg.schema.output_schema,
        scp_protocol::jcs::IntegerBound::Exact,
    )
    .unwrap_or_default();
    buf.extend_from_slice(&output_json);

    buf.extend_from_slice(&reg.implementation_hash);

    // No 4-byte test_vector count under V1; bare iteration.
    for tv in &reg.test_vectors {
        let input_bytes =
            scp_protocol::jcs::to_vec(&tv.input, scp_protocol::jcs::IntegerBound::Exact)
                .unwrap_or_default();
        buf.extend_from_slice(&input_bytes);
        let output_bytes =
            scp_protocol::jcs::to_vec(&tv.expected_output, scp_protocol::jcs::IntegerBound::Exact)
                .unwrap_or_default();
        buf.extend_from_slice(&output_bytes);
        buf.extend_from_slice(tv.description.as_bytes());
    }

    buf.extend_from_slice(reg.operator_did.as_bytes());
    buf.extend_from_slice(&reg.registered_at.to_be_bytes());

    if let Some(tc) = &reg.cost {
        buf.extend_from_slice(&tc.amount.0.to_be_bytes());
        buf.extend_from_slice(tc.currency.as_str().as_bytes());
        if let Some(f) = &tc.cost_formula {
            buf.extend_from_slice(f.as_bytes());
        }
        buf.extend_from_slice(tc.payee.as_bytes());
    }

    buf
}

/// Build the on-disk JSON file content from the reference registrations.
#[must_use]
pub fn build_vector_file() -> OutletRegistrationVectorFile {
    let signing_key = reference_signing_key();
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let mut entries = Vec::with_capacity(12);
    let mut v1_corpus = Vec::with_capacity(12);

    for (name, notes, reg) in reference_registrations() {
        // Step 1: compute manual preimage AND check it matches the in-tree hasher.
        let manual_preimage = compute_v2_preimage(&reg);
        let manual_hash: [u8; 32] = Sha256::digest(&manual_preimage).into();
        let core_hash = compute_outlet_registration_canonical_bytes(&reg);
        assert_eq!(
            core_hash.as_slice(),
            manual_hash,
            "manual preimage construction must equal in-tree compute_outlet_registration_canonical_bytes for vector '{name}'"
        );

        // Step 2: sign the canonical hash with the reference key.
        let signature = signing_key.sign(&manual_hash);

        // Step 3: round-trip verify the signature over the canonical hash.
        signing_key
            .verifying_key()
            .verify_strict(&manual_hash, &signature)
            .unwrap_or_else(|e| panic!("vector '{name}' must round-trip verify: {e:?}"));

        // V1-rejection corpus entry: same logical input, V1 preimage, V1 hash.
        let v1_preimage = compute_v1_rejected_preimage(&reg);
        let v1_hash: [u8; 32] = Sha256::digest(&v1_preimage).into();
        v1_corpus.push(V1RejectionEntry {
            name: name.clone(),
            notes: format!(
                "V1 preimage for the same logical input as vector '{name}'. SHA-256 of this byte sequence MUST NOT equal the V2 canonical hash. Pre-rename domain — explicitly rejected post-ADR-049."
            ),
            v1_preimage: hex::encode(&v1_preimage),
            v1_canonical_hash: hex::encode(v1_hash),
            v2_canonical_hash: hex::encode(manual_hash),
        });

        // Build input payload as serde_json::Value (excluding signature, since
        // that's the output not the input).
        let input_payload = serialize_registration_for_json(&reg);

        entries.push(OutletRegistrationVector {
            name,
            notes,
            input: input_payload,
            expected_preimage: hex::encode(&manual_preimage),
            expected_canonical_hash: hex::encode(manual_hash),
            expected_signature: hex::encode(signature.to_bytes()),
            operator_did: REF_OPERATOR_DID.into(),
            operator_public_key: public_key_hex.clone(),
        });
    }

    OutletRegistrationVectorFile {
        version: "v2".to_owned(),
        spec_section: ".docs/specs/05-contexts.md §5.4.1; .docs/specs/25-test-vectors.md §25.24"
            .to_owned(),
        adr: ".docs/adrs/ADR-049-actor-per-context.md".to_owned(),
        story: "SCP-OUT-009".to_owned(),
        domain_separator: "SCP-OUTLET-REGISTRATION-V2:".to_owned(),
        rejected_predecessor_separator: "SCP-TOOL-REGISTRATION-V1:".to_owned(),
        vectors: entries,
        v1_rejection_corpus: v1_corpus,
    }
}

/// Serialize an `OutletRegistrationTerms` into a JSON object that captures every
/// preimage-relevant field except the trailing `signature` (which is the
/// vector's expected output, not its input).
fn serialize_registration_for_json(reg: &OutletRegistrationTerms) -> Value {
    let cost_value = reg.cost.as_ref().map(|c| {
        let mut m = serde_json::Map::new();
        m.insert("amount".to_owned(), Value::from(c.amount.0));
        m.insert("currency".to_owned(), Value::from(c.currency.as_str()));
        m.insert("payee".to_owned(), Value::from(c.payee.0.clone()));
        if let Some(f) = &c.cost_formula {
            m.insert("cost_formula".to_owned(), Value::from(f.clone()));
        } else {
            m.insert("cost_formula".to_owned(), Value::Null);
        }
        Value::Object(m)
    });

    let test_vectors_value: Vec<Value> = reg
        .test_vectors
        .iter()
        .map(|tv| {
            let mut m = serde_json::Map::new();
            m.insert("input".to_owned(), tv.input.clone());
            m.insert("expected_output".to_owned(), tv.expected_output.clone());
            m.insert(
                "description".to_owned(),
                Value::from(tv.description.clone()),
            );
            Value::Object(m)
        })
        .collect();

    let catalog_value: Vec<Value> = reg
        .message_catalog
        .iter()
        .map(|t| {
            let mut cm = serde_json::Map::new();
            cm.insert("key".to_owned(), Value::from(t.key.clone()));
            cm.insert("template".to_owned(), Value::from(t.template.clone()));
            Value::Object(cm)
        })
        .collect();

    let mut m = serde_json::Map::new();
    m.insert("outlet_id".to_owned(), Value::from(reg.outlet_id.clone()));
    m.insert(
        "kind".to_owned(),
        serde_json::to_value(reg.kind).expect("OutletKind serializes to a JSON string"),
    );
    m.insert("name".to_owned(), Value::from(reg.name.clone()));
    m.insert(
        "description".to_owned(),
        Value::from(reg.description.clone()),
    );
    let mut schema_m = serde_json::Map::new();
    schema_m.insert("input_schema".to_owned(), reg.schema.input_schema.clone());
    schema_m.insert("output_schema".to_owned(), reg.schema.output_schema.clone());
    if let Some(agg) = &reg.schema.aggregate_schema {
        schema_m.insert("aggregate_schema".to_owned(), agg.clone());
    }
    m.insert("schema".to_owned(), Value::Object(schema_m));
    m.insert(
        "implementation_hash".to_owned(),
        Value::from(hex::encode(reg.implementation_hash)),
    );
    m.insert("test_vectors".to_owned(), Value::Array(test_vectors_value));
    m.insert(
        "operator_did".to_owned(),
        Value::from(reg.operator_did.0.clone()),
    );
    m.insert("cost".to_owned(), cost_value.unwrap_or(Value::Null));
    m.insert("message_catalog".to_owned(), Value::Array(catalog_value));
    m.insert("registered_at".to_owned(), Value::from(reg.registered_at));
    Value::Object(m)
}

/// Reconstruct an `OutletRegistrationTerms` from the JSON `input` payload (so we
/// can re-run the verifier against the on-disk fixture without trusting the
/// in-memory generator).
///
/// # Errors
///
/// Returns an error string describing the first malformed field encountered.
pub fn registration_from_json_input(input: &Value) -> Result<OutletRegistrationTerms, String> {
    let obj = input
        .as_object()
        .ok_or_else(|| "input not an object".to_owned())?;
    let outlet_id = obj
        .get("outlet_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing outlet_id".to_owned())?
        .to_owned();
    let kind = match obj.get("kind").and_then(Value::as_str) {
        Some("query") => OutletKind::Query,
        // Absent kind defaults to Action (fail-safe per §5.4.2).
        Some("action") | None => OutletKind::Action,
        Some(other) => return Err(format!("unknown outlet kind {other:?}")),
    };
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing name".to_owned())?
        .to_owned();
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing description".to_owned())?
        .to_owned();
    let schema_obj = obj
        .get("schema")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing schema".to_owned())?;
    let input_schema = schema_obj
        .get("input_schema")
        .ok_or_else(|| "missing input_schema".to_owned())?
        .clone();
    let output_schema = schema_obj
        .get("output_schema")
        .ok_or_else(|| "missing output_schema".to_owned())?
        .clone();
    // aggregate_schema is emitted only when Some; absence => None.
    let aggregate_schema = schema_obj.get("aggregate_schema").cloned();
    let impl_hash_hex = obj
        .get("implementation_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing implementation_hash".to_owned())?;
    let impl_hash_bytes =
        hex::decode(impl_hash_hex).map_err(|e| format!("bad impl_hash hex: {e}"))?;
    let implementation_hash: [u8; 32] = impl_hash_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "implementation_hash must be 32 bytes".to_owned())?;
    let test_vectors_raw = obj
        .get("test_vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing test_vectors".to_owned())?;
    let mut test_vectors = Vec::with_capacity(test_vectors_raw.len());
    for tv in test_vectors_raw {
        let tvm = tv
            .as_object()
            .ok_or_else(|| "test_vector not object".to_owned())?;
        let tv_input = tvm
            .get("input")
            .ok_or_else(|| "missing test_vector.input".to_owned())?
            .clone();
        let expected_output = tvm
            .get("expected_output")
            .ok_or_else(|| "missing test_vector.expected_output".to_owned())?
            .clone();
        let tv_description = tvm
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing test_vector.description".to_owned())?
            .to_owned();
        test_vectors.push(OutletTestVector {
            input: tv_input,
            expected_output,
            description: tv_description,
        });
    }
    let operator_did = obj
        .get("operator_did")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing operator_did".to_owned())?
        .to_owned();
    let cost = match obj.get("cost") {
        None | Some(Value::Null) => None,
        Some(Value::Object(cm)) => {
            let amount = cm
                .get("amount")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing cost.amount".to_owned())?;
            let currency = cm
                .get("currency")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing cost.currency".to_owned())
                .and_then(|code| CurrencyCode::from_code(code).map_err(|e| e.to_string()))?;
            let payee = cm
                .get("payee")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing cost.payee".to_owned())?
                .to_owned();
            let cost_formula = match cm.get("cost_formula") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(other) => {
                    return Err(format!("cost_formula must be string or null, got {other}"));
                }
            };
            Some(OutletCost {
                amount: Amount(amount),
                currency,
                payee: payee.into(),
                cost_formula,
            })
        }
        Some(other) => return Err(format!("cost must be object or null, got {other}")),
    };
    let message_catalog = match obj.get("message_catalog") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut catalog = Vec::with_capacity(arr.len());
            for entry in arr {
                let em = entry
                    .as_object()
                    .ok_or_else(|| "message_catalog entry not object".to_owned())?;
                let key = em
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing message_catalog.key".to_owned())?
                    .to_owned();
                let template = em
                    .get("template")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing message_catalog.template".to_owned())?
                    .to_owned();
                // Direct field construction: the on-disk fixture is already
                // covered by the operator signature, so we reconstruct the
                // exact bytes rather than re-running MessageTemplate::try_new.
                catalog.push(MessageTemplate { key, template });
            }
            catalog
        }
        Some(other) => {
            return Err(format!(
                "message_catalog must be array or null, got {other}"
            ));
        }
    };
    let registered_at = obj
        .get("registered_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing registered_at".to_owned())?;

    let schema = match aggregate_schema {
        Some(agg) => OutletSchema::new(input_schema, output_schema).with_aggregate_schema(agg),
        None => OutletSchema::new(input_schema, output_schema),
    };

    Ok(OutletRegistrationTerms {
        outlet_id,
        kind,
        reads_context: scp_core::context::outlets::ContextReadAreas::ALL,
        declared_capabilities: Vec::new(),
        name,
        description,
        schema,
        implementation_hash,
        test_vectors,
        operator_did: operator_did.into(),
        cost,
        message_catalog,
        registered_at,
    })
}

/// Helper: SHA-256 over a label, returning a fixed [u8; 32].
fn sha256_label(label: &[u8]) -> [u8; 32] {
    Sha256::digest(label).into()
}
