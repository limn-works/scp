//! Outlet registration conformance vectors (SCP-OUT-040, spec 25 §25.24).
//!
//! Generates the V3 fixture at
//! `tests/conformance/vectors/outlet_registration_v3.json`: 18 known-input /
//! known-output cases for the `SCP-OUTLET-REGISTRATION-V3:` preimage of spec
//! 05 §5.4.1, each signed with the composite of `09-security-model.md` §9.5
//! over the whole preimage, under `SCP-ACTIVE-SIGNATURE-V1`, by the composite
//! key of the §25.2 reference seed, as Vector 111's admin operator at its
//! genesis head for one context after genesis (the file's `context_term`),
//! with its digest under another context's term (`other_context_term`), the
//! registration header each vector's terms and signature give, and a
//! rejection corpus of each case's V1 and V2 preimages.
//!
//! The composite's ML-DSA-87 part is randomized (§9.5), so each generation
//! writes another `expected_signature`, and `expected_header`, whose last
//! element is the signature field's SHA-256, changes with it. Every other
//! value is a known answer: [`signature_free`] is the part of the file a
//! regeneration reproduces byte for byte.
//!
//! The generator computes every byte without the Rust core's outlet hashing:
//! each hashed term is an `rmpv` value tree built here from §5.4.1's "The
//! MessagePack form of each hashed term", and the preimage and header are
//! concatenated here from §5.4.1's lists. The conformance tests then check the
//! core's V3 preimage, header encoder and decoder against these bytes, so the
//! fixture is a second derivation and not a copy of the core's output. The
//! JSON numbers of these registrations are all integers; the generator refuses
//! any other number, whose rule the core's own literal tests cover.
//!
//! # Preimage layout (§5.4.1)
//!
//! ```text
//! "SCP-OUTLET-REGISTRATION-V3:"
//!   || context_term (32 bytes)
//!   || BE32(len(outlet_id)) || outlet_id
//!   || kind_byte || reads_context_byte || capabilities_hash
//!   || BE32(len(name)) || name || description_hash
//!   || BE32(len(operator_did)) || operator_did
//!   || schema_hash || implementation_hash || test_vectors_hash
//!   || cost_hash || catalog_hash || registered_at (BE64) || key_state_head
//! ```
//!
//! # Rejection corpus (§25.24.2)
//!
//! For each vector the corpus carries the preimage under the deleted
//! `SCP-TOOL-REGISTRATION-V1:` domain and under the superseded
//! `SCP-OUTLET-REGISTRATION-V2:` domain, the V3 preimage without
//! `reads_context_byte`, `capabilities_hash` and `key_state_head`.
//!
//! # Generation
//!
//! `cargo test -p scp-testing --test conformance \
//!   conf_outlet_registration_v3_regen -- --ignored --nocapture` writes the
//! file. The default run only checks the file against the Rust core.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::missing_panics_doc
)]

use std::path::{Path, PathBuf};

use rmpv::Value as Mp;
use scp_core::context::outlets::{
    ContextReadAreas, OutletCost, OutletRegistrationTerms, OutletSchema, OutletTestVector,
};
use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey, verify};
use scp_crypto::seed::CompositeSeed;
use scp_crypto::signature_field::ScpSignature;
use scp_protocol::context::outlets::OutletKind;
use scp_protocol::context::outlets::message_catalog::MessageTemplate;
use scp_protocol::economy::types::{Amount, CurrencyCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The §25.2 reference seed, whose composite key (§9.5 "Keys from seeds")
/// signs every vector.
pub const REF_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// Vector 111's admin operator, whose `#active` key is the §25.2 reference
/// key, in its `scp:` text form (§9.5.2).
pub const REF_OPERATOR_DID: &str = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq";

/// Vector 111's admin operator's genesis key-state head (spec 25, Vector
/// 111).
pub const REF_KEY_STATE_HEAD: &str =
    "9ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1";

/// The label whose SHA-256 is the file's `context_term`, the `genesis_hash`
/// of the context every vector registers into (§25.24).
pub const CONTEXT_TERM_LABEL: &str = "SCP test vector outlet registration context";

/// The label whose SHA-256 is the file's `other_context_term`, another
/// context's `genesis_hash` (§25.24).
pub const OTHER_CONTEXT_TERM_LABEL: &str = "SCP test vector outlet registration other context";

/// The file's `context_term`.
#[must_use]
pub fn context_term() -> [u8; 32] {
    sha256_label(CONTEXT_TERM_LABEL.as_bytes())
}

/// The file's `other_context_term`.
#[must_use]
pub fn other_context_term() -> [u8; 32] {
    sha256_label(OTHER_CONTEXT_TERM_LABEL.as_bytes())
}

/// Reference timestamp pinned across vectors for determinism (§25 convention).
pub const REF_TIMESTAMP: u64 = 1_700_000_000;

/// One conformance entry (§25.24).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutletRegistrationVector {
    pub name: String,
    pub notes: String,
    pub input: Value,
    pub key_state_head: String,
    pub expected_preimage: String,
    pub expected_canonical_hash: String,
    pub expected_signature: String,
    pub expected_header: String,
    pub operator_did: String,
    pub operator_public_key: String,
    pub other_context_canonical_hash: String,
}

/// One rejection-corpus entry (§25.24.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectionEntry {
    pub name: String,
    pub notes: String,
    pub v1_preimage: String,
    pub v1_canonical_hash: String,
    pub v2_preimage: String,
    pub v2_canonical_hash: String,
    pub v3_canonical_hash: String,
}

/// The fixture file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutletRegistrationVectorFile {
    pub version: String,
    pub spec_section: String,
    pub story: String,
    pub domain_separator: String,
    pub context_term: String,
    pub other_context_term: String,
    pub rejected_separators: Vec<String>,
    pub vectors: Vec<OutletRegistrationVector>,
    pub rejection_corpus: Vec<RejectionEntry>,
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

/// Workspace-root path to the V3 fixture.
#[must_use]
pub fn vectors_path() -> PathBuf {
    workspace_root().join("tests/conformance/vectors/outlet_registration_v3.json")
}

/// The composite key of the §25.2 reference seed (§9.5 "Keys from seeds").
#[must_use]
pub fn reference_signing_key() -> CompositeSigningKey {
    CompositeSeed::from_bytes(&zeroize::Zeroizing::new(REF_SEED))
        .expect("the §25.2 reference seed is not all zero")
        .signing_key()
        .expect("the §25.2 reference seed derives a composite key")
}

/// Whether `signature` verifies over `preimage` under `key` in the `#active`
/// role (§9.5), the check a member runs on a registration body (§5.4.1).
#[must_use]
pub fn verifies_as_operator(
    key: &CompositePublicKey,
    preimage: &[u8],
    signature: &ScpSignature,
) -> bool {
    verify(
        key,
        preimage,
        SignatureContext::Active,
        signature.signature(),
    )
    .is_ok()
}

/// Vector 111's admin operator's genesis key-state head.
#[must_use]
pub fn reference_key_state_head() -> [u8; 32] {
    hex::decode(REF_KEY_STATE_HEAD)
        .expect("REF_KEY_STATE_HEAD is hex")
        .try_into()
        .expect("REF_KEY_STATE_HEAD is 32 bytes")
}

/// The 18 reference registrations of §25.24.1, in its order. Vectors 1 to
/// 12 read no area and declare no capability.
#[must_use]
pub fn reference_registrations() -> Vec<(String, String, OutletRegistrationTerms)> {
    let mut out = Vec::with_capacity(18);

    // 1. Minimal Query — read-only outlet, no cost.
    out.push((
        "minimal-query".to_owned(),
        "Read-only outlet (Query semantics). cost = None. Smallest valid registration.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "minimal-query-outlet".to_owned(),
            kind: OutletKind::Query,
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
        "Action outlet with cost.amount > 0 and a two-entry message catalog. Exercises the cost-present-positive preimage path, `currency` as bin 8 of length 4, and a non-empty `catalog_hash`.".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "action-cost-positive-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::NONE,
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
            message_catalog: vec![
                MessageTemplate::try_new("receipt.issued", "Your receipt is ready.").unwrap(),
                MessageTemplate::try_new("receipt.failed", "The payment did not complete.").unwrap(),
            ],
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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
            reads_context: ContextReadAreas::NONE,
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

    // 13 to 17. Each read area alone, then all four (§5.4.1 `reads_context`).
    for (name, bits, label) in [
        (
            "reads-messages",
            ContextReadAreas::MESSAGES,
            "the context's messages",
        ),
        (
            "reads-event-log",
            ContextReadAreas::EVENT_LOG,
            "the context's event log",
        ),
        (
            "reads-membership",
            ContextReadAreas::MEMBERSHIP,
            "the context's membership and roles",
        ),
        (
            "reads-outlet-registry",
            ContextReadAreas::OUTLET_REGISTRY,
            "the context's outlet registry",
        ),
        (
            "reads-all-four",
            ContextReadAreas::ALL,
            "every area of context content",
        ),
    ] {
        out.push((
            name.to_owned(),
            format!("reads_context = 0x{:02x}: the executor reads {label} (§5.4.1).", bits.bits()),
            OutletRegistrationTerms {
                outlet_id: format!("{name}-outlet"),
                kind: OutletKind::Query,
                reads_context: bits,
                declared_capabilities: Vec::new(),
                name: format!("Outlet {name}"),
                description: format!("Query outlet whose executor reads {label}."),
                schema: OutletSchema::new(
                    json!({"type": "object", "properties": {"q": {"type": "string"}, "limit": {"type": "integer"}}}),
                    json!({"type": "object", "properties": {"items": {"type": "array"}}}),
                ),
                implementation_hash: sha256_label(format!("{name}-implementation").as_bytes()),
                test_vectors: Vec::new(),
                operator_did: REF_OPERATOR_DID.into(),
                cost: None,
                message_catalog: Vec::new(),
                registered_at: REF_TIMESTAMP,
            },
        ));
    }

    // 18. Two declared capabilities, ascending by UTF-8 bytes.
    out.push((
        "two-declared-capabilities".to_owned(),
        "declared_capabilities = [\"messages:read\", \"outlet:call:*\"], ascending by UTF-8 bytes (§5.4.1).".to_owned(),
        OutletRegistrationTerms {
            outlet_id: "two-capabilities-outlet".to_owned(),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES,
            declared_capabilities: vec!["messages:read".to_owned(), "outlet:call:*".to_owned()],
            name: "Outlet With Two Capabilities".to_owned(),
            description: "Action outlet whose executor reads messages and calls other outlets through the invoker's handle.".to_owned(),
            schema: OutletSchema::new(
                json!({"type": "object", "properties": {"thread": {"type": "string"}, "depth": {"type": "integer"}}}),
                json!({"type": "object", "properties": {"summary": {"type": "string"}}}),
            ),
            implementation_hash: sha256_label(b"two-capabilities-implementation"),
            test_vectors: Vec::new(),
            operator_did: REF_OPERATOR_DID.into(),
            cost: None,
            message_catalog: Vec::new(),
            registered_at: REF_TIMESTAMP,
        },
    ));

    assert_eq!(out.len(), 18, "§25.24.1 lists 18 vectors");
    out
}

/// A JSON value as §5.4.1 encodes it inside `schema` and `test_vectors`:
/// object keys in ascending order of their UTF-8 bytes, an integer as an
/// integer. The reference registrations hold no other number.
fn json_mp(value: &Value) -> Mp {
    match value {
        Value::Null => Mp::Nil,
        Value::Bool(b) => Mp::Boolean(*b),
        Value::String(text) => Mp::from(text.as_str()),
        Value::Array(items) => Mp::Array(items.iter().map(json_mp).collect()),
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            Mp::Map(
                sorted
                    .into_iter()
                    .map(|(key, member)| (Mp::from(key.as_str()), json_mp(member)))
                    .collect(),
            )
        }
        Value::Number(number) => number
            .as_u64()
            .map(Mp::from)
            .or_else(|| number.as_i64().map(Mp::from))
            .unwrap_or_else(|| panic!("the reference registrations hold integers only: {number}")),
    }
}

fn mp_bytes(value: &Mp) -> Vec<u8> {
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, value).expect("a Vec takes every write");
    out
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `MessagePack(declared_capabilities)`: an array of strings.
fn capabilities_mp(reg: &OutletRegistrationTerms) -> Vec<u8> {
    mp_bytes(&Mp::Array(
        reg.declared_capabilities
            .iter()
            .map(|capability| Mp::from(capability.as_str()))
            .collect(),
    ))
}

/// `MessagePack(schema)`: `[input, output, aggregate]`, an absent aggregate
/// nil.
fn schema_mp(reg: &OutletRegistrationTerms) -> Vec<u8> {
    mp_bytes(&Mp::Array(vec![
        json_mp(&reg.schema.input_schema),
        json_mp(&reg.schema.output_schema),
        reg.schema
            .aggregate_schema
            .as_ref()
            .map_or(Mp::Nil, json_mp),
    ]))
}

/// `MessagePack(test_vectors)`: `[input, expected_output, description]` each.
fn test_vectors_mp(reg: &OutletRegistrationTerms) -> Vec<u8> {
    mp_bytes(&Mp::Array(
        reg.test_vectors
            .iter()
            .map(|vector| {
                Mp::Array(vec![
                    json_mp(&vector.input),
                    json_mp(&vector.expected_output),
                    Mp::from(vector.description.as_str()),
                ])
            })
            .collect(),
    ))
}

/// `MessagePack(cost)`: `[amount, currency, payee, cost_formula]`, the
/// currency as `bin 8` of its code NUL-padded to 4 bytes.
fn cost_mp(cost: &OutletCost) -> Vec<u8> {
    let mut code = cost.currency.as_str().as_bytes().to_vec();
    code.resize(4, 0);
    mp_bytes(&Mp::Array(vec![
        Mp::from(cost.amount.0),
        Mp::Binary(code),
        Mp::from(cost.payee.0.as_str()),
        cost.cost_formula.as_deref().map_or(Mp::Nil, Mp::from),
    ]))
}

/// `MessagePack(message_catalog)`: `[key, template]` each, in order.
fn catalog_mp(reg: &OutletRegistrationTerms) -> Vec<u8> {
    mp_bytes(&Mp::Array(
        reg.message_catalog
            .iter()
            .map(|entry| {
                Mp::Array(vec![
                    Mp::from(entry.key.as_str()),
                    Mp::from(entry.template.as_str()),
                ])
            })
            .collect(),
    ))
}

fn cost_hash_of(reg: &OutletRegistrationTerms) -> [u8; 32] {
    reg.cost
        .as_ref()
        .map_or_else(|| sha(&[0x00]), |cost| sha(&cost_mp(cost)))
}

fn push_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("variable field exceeds u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// The V3 preimage under `context_term`, concatenated from §5.4.1's list.
#[must_use]
pub fn compute_v3_preimage(
    reg: &OutletRegistrationTerms,
    context_term: &[u8; 32],
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    let mut buf = b"SCP-OUTLET-REGISTRATION-V3:".to_vec();
    buf.extend_from_slice(context_term);
    push_prefixed(&mut buf, reg.outlet_id.as_bytes());
    buf.push(match reg.kind {
        OutletKind::Query => 0x00,
        OutletKind::Action => 0x01,
    });
    buf.push(reg.reads_context.bits());
    buf.extend_from_slice(&sha(&capabilities_mp(reg)));
    push_prefixed(&mut buf, reg.name.as_bytes());
    buf.extend_from_slice(&sha(reg.description.as_bytes()));
    push_prefixed(&mut buf, reg.operator_did.0.as_bytes());
    buf.extend_from_slice(&sha(&schema_mp(reg)));
    buf.extend_from_slice(&reg.implementation_hash);
    buf.extend_from_slice(&sha(&test_vectors_mp(reg)));
    buf.extend_from_slice(&cost_hash_of(reg));
    buf.extend_from_slice(&sha(&catalog_mp(reg)));
    buf.extend_from_slice(&reg.registered_at.to_be_bytes());
    buf.extend_from_slice(key_state_head);
    buf
}

/// The superseded V2 preimage of the same terms (§25.24.2): the V3 preimage
/// under the V2 domain without `reads_context_byte`, `capabilities_hash` and
/// `key_state_head`.
#[must_use]
pub fn compute_v2_preimage(reg: &OutletRegistrationTerms) -> Vec<u8> {
    let mut buf = b"SCP-OUTLET-REGISTRATION-V2:".to_vec();
    push_prefixed(&mut buf, reg.outlet_id.as_bytes());
    buf.push(match reg.kind {
        OutletKind::Query => 0x00,
        OutletKind::Action => 0x01,
    });
    push_prefixed(&mut buf, reg.name.as_bytes());
    buf.extend_from_slice(&sha(reg.description.as_bytes()));
    push_prefixed(&mut buf, reg.operator_did.0.as_bytes());
    buf.extend_from_slice(&sha(&schema_mp(reg)));
    buf.extend_from_slice(&reg.implementation_hash);
    buf.extend_from_slice(&sha(&test_vectors_mp(reg)));
    buf.extend_from_slice(&cost_hash_of(reg));
    buf.extend_from_slice(&sha(&catalog_mp(reg)));
    buf.extend_from_slice(&reg.registered_at.to_be_bytes());
    buf
}

/// The registration header's bytes (§5.4.1 "Header and V3"): the 15-element
/// array, `cost` as the bytes `cost_hash` hashes, and last the SHA-256 of
/// the body's 4,732-byte signature field.
#[must_use]
pub fn compute_header(
    reg: &OutletRegistrationTerms,
    key_state_head: &[u8; 32],
    signature: &ScpSignature,
) -> Vec<u8> {
    mp_bytes(&Mp::Array(vec![
        Mp::from(reg.outlet_id.as_str()),
        Mp::from(match reg.kind {
            OutletKind::Query => 0_u64,
            OutletKind::Action => 1_u64,
        }),
        Mp::from(u64::from(reg.reads_context.bits())),
        Mp::Array(
            reg.declared_capabilities
                .iter()
                .map(|capability| Mp::from(capability.as_str()))
                .collect(),
        ),
        Mp::from(reg.name.as_str()),
        Mp::Binary(sha(reg.description.as_bytes()).to_vec()),
        Mp::from(reg.operator_did.0.as_str()),
        Mp::Binary(sha(&schema_mp(reg)).to_vec()),
        Mp::Binary(reg.implementation_hash.to_vec()),
        Mp::Binary(sha(&test_vectors_mp(reg)).to_vec()),
        reg.cost
            .as_ref()
            .map_or(Mp::Nil, |cost| Mp::Binary(cost_mp(cost))),
        Mp::Binary(sha(&catalog_mp(reg)).to_vec()),
        Mp::from(reg.registered_at),
        Mp::Binary(key_state_head.to_vec()),
        Mp::Binary(sha(signature.as_bytes()).to_vec()),
    ]))
}

/// Reconstruct the rejected V1 canonical preimage for the same logical input.
///
/// The V1 layout is the pre-rename construction: no `kind_byte` and no
/// length prefixes on the variable fields (ADR-049 §5.4.1). The corpus shows
/// that its hash differs from the V3 digest of the same input.
#[must_use]
pub fn compute_v1_rejected_preimage(reg: &OutletRegistrationTerms) -> Vec<u8> {
    let mut buf = Vec::new();
    // The deleted pre-rename domain, kept so implementers confirm its hash
    // matches no V3 digest.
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

    buf.extend_from_slice(reg.operator_did.0.as_bytes());
    buf.extend_from_slice(&reg.registered_at.to_be_bytes());

    if let Some(tc) = &reg.cost {
        buf.extend_from_slice(&tc.amount.0.to_be_bytes());
        buf.extend_from_slice(tc.currency.as_str().as_bytes());
        if let Some(f) = &tc.cost_formula {
            buf.extend_from_slice(f.as_bytes());
        }
        buf.extend_from_slice(tc.payee.0.as_bytes());
    }

    buf
}

/// Build the fixture from the reference registrations.
#[must_use]
pub fn build_vector_file() -> OutletRegistrationVectorFile {
    let signing_key = reference_signing_key();
    let public_key = signing_key.public_key();
    let public_key_hex = hex::encode(public_key.as_bytes());
    let head = reference_key_state_head();
    let term = context_term();
    let other_term = other_context_term();

    let mut entries = Vec::with_capacity(18);
    let mut corpus = Vec::with_capacity(18);

    for (name, notes, reg) in reference_registrations() {
        let preimage = compute_v3_preimage(&reg, &term, &head);
        let digest = sha(&preimage);
        let signature = signing_key
            .sign(&preimage, SignatureContext::Active)
            .map_err(|e| e.to_string())
            .and_then(|signature| {
                ScpSignature::from_composite(&signature).map_err(|e| e.to_string())
            })
            .unwrap_or_else(|e| panic!("vector '{name}' must sign: {e}"));
        assert!(
            verifies_as_operator(&public_key, &preimage, &signature),
            "vector '{name}' must verify"
        );
        let other_preimage = compute_v3_preimage(&reg, &other_term, &head);
        let other_digest = sha(&other_preimage);
        assert!(
            !verifies_as_operator(&public_key, &other_preimage, &signature),
            "vector '{name}' verifies under another context's term"
        );

        let v1_preimage = compute_v1_rejected_preimage(&reg);
        let v2_preimage = compute_v2_preimage(&reg);
        corpus.push(RejectionEntry {
            name: name.clone(),
            notes: format!(
                "V1 and V2 preimages of vector '{name}'. Neither hash equals the V3 digest, so no signature over either verifies under V3."
            ),
            v1_preimage: hex::encode(&v1_preimage),
            v1_canonical_hash: hex::encode(sha(&v1_preimage)),
            v2_preimage: hex::encode(&v2_preimage),
            v2_canonical_hash: hex::encode(sha(&v2_preimage)),
            v3_canonical_hash: hex::encode(digest),
        });

        entries.push(OutletRegistrationVector {
            name,
            notes,
            input: serialize_registration_for_json(&reg),
            key_state_head: REF_KEY_STATE_HEAD.to_owned(),
            expected_preimage: hex::encode(&preimage),
            expected_canonical_hash: hex::encode(digest),
            expected_signature: hex::encode(signature.as_bytes()),
            expected_header: hex::encode(compute_header(&reg, &head, &signature)),
            operator_did: REF_OPERATOR_DID.to_owned(),
            operator_public_key: public_key_hex.clone(),
            other_context_canonical_hash: hex::encode(other_digest),
        });
    }

    OutletRegistrationVectorFile {
        version: "v3".to_owned(),
        spec_section: ".docs/specs/05-contexts.md §5.4.1; .docs/specs/25-test-vectors.md §25.24"
            .to_owned(),
        story: "SCP-OUT-040".to_owned(),
        domain_separator: "SCP-OUTLET-REGISTRATION-V3:".to_owned(),
        context_term: hex::encode(term),
        other_context_term: hex::encode(other_term),
        rejected_separators: vec![
            "SCP-OUTLET-REGISTRATION-V2:".to_owned(),
            "SCP-TOOL-REGISTRATION-V1:".to_owned(),
        ],
        vectors: entries,
        rejection_corpus: corpus,
    }
}

/// `file` with each vector's `expected_signature` and `expected_header`
/// emptied.
///
/// What is left is what a regeneration reproduces byte for byte, since only
/// those two fields carry the randomized signature (see the module
/// documentation).
#[must_use]
pub fn signature_free(mut file: OutletRegistrationVectorFile) -> OutletRegistrationVectorFile {
    for vector in &mut file.vectors {
        vector.expected_signature.clear();
        vector.expected_header.clear();
    }
    file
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
    m.insert(
        "reads_context".to_owned(),
        Value::from(reg.reads_context.bits()),
    );
    m.insert(
        "declared_capabilities".to_owned(),
        Value::from(reg.declared_capabilities.clone()),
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
    // `kind` is required and takes the one string form §5.4.1 states.
    let kind: OutletKind = obj
        .get("kind")
        .ok_or_else(|| "missing kind".to_owned())
        .and_then(|kind| {
            serde_json::from_value(kind.clone()).map_err(|e| format!("kind {kind}: {e}"))
        })?;
    let reads_context = obj
        .get("reads_context")
        .and_then(Value::as_u64)
        .and_then(|bits| u8::try_from(bits).ok())
        .ok_or_else(|| "missing reads_context".to_owned())
        .and_then(|bits| ContextReadAreas::from_bits(bits).map_err(|e| e.to_string()))?;
    let declared_capabilities = obj
        .get("declared_capabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing declared_capabilities".to_owned())?
        .iter()
        .map(|capability| {
            capability
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "declared_capabilities holds a non-string".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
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
        reads_context,
        declared_capabilities,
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
