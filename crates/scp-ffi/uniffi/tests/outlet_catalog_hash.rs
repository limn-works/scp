//! The catalog and schema hash fixture of spec 25 §25.24.5 through the
//! `UniFFI` bridge: each case is registered through `outlet_register` as
//! JSON text, and the terms the bridge stored hash to the fixture's `hash`.
//!
//! Run:
//! ```bash
//! cargo test -p scp-ffi-uniffi --features testing --test outlet_catalog_hash
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scp_core::context::outlets::{catalog_hash, schema_hash};
use scp_ffi_uniffi::bridge::OutletMessageTemplate;
use scp_ffi_uniffi::{
    CeilingPolicy, ContextMode, ContextParams, GovernanceModel, MemoryScope, OutletDefinition,
    OutletKind, Scp,
};
use serde_json::Value;

/// The repository root, three levels above this crate's manifest.
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("scp-ffi-uniffi sits at crates/scp-ffi/uniffi")
        .to_path_buf()
}

fn params() -> ContextParams {
    ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec!["messages:read".to_owned(), "outlet:register".to_owned()],
        ceiling_policy: CeilingPolicy::Immutable,
        governance: GovernanceModel::SingleAdmin,
        memory_scope: MemoryScope::Ephemeral,
        ttl_seconds: 3600,
        promotable: false,
        min_protocol_version: 0,
        max_chain_depth: None,
        max_nesting_depth: None,
        session_cap: None,
        economic_policy: None,
        consequence_rules_json: None,
        consequence_config_json: None,
        capability_requirements_json: None,
        pseudonym_rotation: None,
    }
}

#[tokio::test]
async fn outlet_catalog_hash_fixture_crosses_the_uniffi_bridge() {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(
            workspace_root().join("tests/conformance/vectors/outlet_catalog_hash.json"),
        )
        .expect("read fixture"),
    )
    .expect("fixture JSON");

    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp.context_create(alice.clone(), params()).await.unwrap();

    let mut registered = 0;
    for (index, case) in fixture["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .enumerate()
    {
        let name = case["name"].as_str().expect("name");
        let input: Value =
            serde_json::from_str(case["input"].as_str().expect("input")).expect("input JSON");
        let is_catalog = case["term"] == "catalog";
        let (input_schema_json, output_schema_json, aggregate_schema_json, message_catalog) =
            if is_catalog {
                (
                    r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}"#
                        .to_owned(),
                    r#"{"type":"object"}"#.to_owned(),
                    None,
                    input
                        .as_array()
                        .expect("catalog array")
                        .iter()
                        .map(|entry| OutletMessageTemplate {
                            key: entry["key"].as_str().expect("key").to_owned(),
                            template: entry["template"].as_str().expect("template").to_owned(),
                        })
                        .collect(),
                )
            } else {
                (
                    input["input"].to_string(),
                    input["output"].to_string(),
                    input.get("aggregate").map(ToString::to_string),
                    Vec::new(),
                )
            };
        let definition = OutletDefinition {
            reads_context: Vec::new(),
            declared_capabilities: Vec::new(),
            aggregate_schema_json,
            message_catalog,
            name: format!("fixture-case-{index}"),
            description: "catalog and schema hash fixture".to_owned(),
            kind: OutletKind::Action,
            input_schema_json,
            output_schema_json,
            operator_did: alice.did(),
            test_vectors_json: None,
            implementation_hash: vec![0xAB; 32],
            cost: None,
        };
        let outlet_id = scp
            .outlet_register(handle.clone(), definition)
            .await
            .unwrap_or_else(|e| panic!("case {name} must register: {e:?}"));
        let terms = handle
            .registered_outlet_terms_for_test(&outlet_id)
            .expect("stored");
        let hash = if is_catalog {
            catalog_hash(&terms.message_catalog)
        } else {
            schema_hash(&terms.schema)
        };
        assert_eq!(
            hex::encode(hash),
            case["hash"].as_str().expect("hash"),
            "case {name}"
        );
        registered += 1;
    }
    assert_eq!(
        registered, 13,
        "three catalogs, the non-trivial schema and nine number cases"
    );
}
