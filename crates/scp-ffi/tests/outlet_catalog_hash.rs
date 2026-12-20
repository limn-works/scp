//! The catalog and schema hash fixture of spec 25 §25.24.5 through the `PyO3`
//! bridge: each case is registered through `outlet_register` as a Python
//! caller passes it (the JSON text read by Python's `json`), and the terms
//! the bridge stored hash to the fixture's `hash`.
//!
//! Run:
//! ```sh
//! DYLD_LIBRARY_PATH=$(python3.12 -c "import sysconfig; print(sysconfig.get_config_var('LIBDIR'))") \
//!   cargo test -p scp-ffi --features testing --test outlet_catalog_hash
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde_json::Value;

use _scp_core::custody::FfiKeyCustody;
use _scp_core::runtime::{self, IdentityEntry, PyBridgeInstance};
use scp_core::context::outlets::{catalog_hash, schema_hash};

/// The repository root, two levels above this crate's manifest.
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("scp-ffi sits at crates/scp-ffi")
        .to_path_buf()
}

fn fixture_cases() -> Vec<Value> {
    let path = workspace_root().join("tests/conformance/vectors/outlet_catalog_hash.json");
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read fixture"))
            .expect("fixture JSON");
    fixture["cases"].as_array().expect("cases").clone()
}

fn runtime_for_test() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    })
}

fn create_identity(bi: &PyBridgeInstance) -> String {
    let custody = Arc::new(FfiKeyCustody::InMemory(
        scp_platform::testing::InMemoryKeyCustody::new(),
    ));
    let pre_rotation_custody = Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new());
    let (identity, document, pre_rotation_handle) = runtime_for_test().block_on(async {
        let did_method =
            scp_identity::DidDht::with_client(Arc::new(scp_dht::InMemoryDhtClient::new()));
        scp_identity::DidMethod::create(
            &did_method,
            custody.as_ref(),
            pre_rotation_custody.as_ref(),
        )
        .await
        .unwrap()
    });
    let did = identity.did.clone();
    runtime::register_identity(
        bi,
        &did,
        IdentityEntry {
            identity,
            custody,
            document,
            identity_link_attestations: Vec::new(),
            pre_rotation_handle,
            pre_rotation_custody,
        },
    );
    did
}

fn create_context(bi: &PyBridgeInstance, creator_did: &str) -> String {
    let context_id = hex::encode(rand::random::<[u8; 16]>());
    runtime::register_context(bi, &context_id, creator_did, &[]).unwrap();
    let supervisor = runtime::supervisor(bi).unwrap().clone();
    let creator = scp_did::DID(creator_did.to_owned());
    let ctx_id = context_id.clone();
    runtime_for_test().block_on(async move {
        let params = scp_core::context::ContextParams {
            ceiling: scp_core::context::roles::default_ceiling()
                .iter()
                .cloned()
                .collect(),
            ..scp_core::context::ContextParams::default()
        };
        supervisor
            .create_context(ctx_id, params, creator.clone(), None, Vec::new())
            .await
            .unwrap();
        supervisor.register_local_did(creator).await;
    });
    context_id
}

/// The registration dict for `case`: its catalog or its schema, and fixed
/// values for every other field.
fn registration<'py>(
    py: Python<'py>,
    index: usize,
    case: &Value,
    operator_did: &str,
) -> Bound<'py, PyDict> {
    let loads = |text: &str| -> Bound<'py, PyAny> {
        py.import("json")
            .unwrap()
            .call_method1("loads", (text,))
            .unwrap()
    };
    let reg = PyDict::new(py);
    reg.set_item("name", format!("fixture_case_{index}"))
        .unwrap();
    reg.set_item("description", "catalog and schema hash fixture")
        .unwrap();
    reg.set_item("operator_did", operator_did).unwrap();
    reg.set_item("implementation_hash", "ab".repeat(32))
        .unwrap();
    reg.set_item("reads_context", PyList::empty(py)).unwrap();
    reg.set_item("declared_capabilities", PyList::empty(py))
        .unwrap();
    reg.set_item("test_vectors", PyList::empty(py)).unwrap();
    let input = case["input"].as_str().expect("input");
    let schema = PyDict::new(py);
    if case["term"] == "catalog" {
        reg.set_item("message_catalog", loads(input)).unwrap();
        schema
            .set_item(
                "input_schema",
                loads(r#"{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}}}"#),
            )
            .unwrap();
        schema
            .set_item("output_schema", loads(r#"{"type":"object"}"#))
            .unwrap();
    } else {
        reg.set_item("message_catalog", PyList::empty(py)).unwrap();
        let parts = loads(input);
        schema
            .set_item("input_schema", parts.get_item("input").unwrap())
            .unwrap();
        schema
            .set_item("output_schema", parts.get_item("output").unwrap())
            .unwrap();
        if let Ok(aggregate) = parts.get_item("aggregate") {
            schema.set_item("aggregate_schema", aggregate).unwrap();
        }
    }
    reg.set_item("schema", schema).unwrap();
    reg
}

#[test]
fn outlet_catalog_hash_fixture_crosses_the_pyo3_bridge() {
    pyo3::prepare_freethreaded_python();
    _scp_core::init_runtime().unwrap();
    let cases = fixture_cases();
    Python::with_gil(|py| {
        let scp = _scp_core::scp::PyScp::new_in_memory_for_test();
        runtime::init_context_manager_for_test(scp.bridge_instance())
            .expect("the test supervisor initializes");
        let did = create_identity(scp.bridge_instance());
        let ctx_id = create_context(scp.bridge_instance(), &did);

        let mut registered = 0;
        for (index, case) in cases.iter().enumerate() {
            let reg = registration(py, index, case, &did);
            let outlet_id = scp
                .outlet_register(py, &ctx_id, &reg.as_borrowed())
                .unwrap_or_else(|e| panic!("case {} must register: {e}", case["name"]));
            let terms = runtime::with_context(scp.bridge_instance(), &ctx_id, |rt| {
                Ok(rt.outlet_registry.get(&outlet_id).expect("stored").clone())
            })
            .unwrap();
            let hash = if case["term"] == "catalog" {
                catalog_hash(&terms.message_catalog)
            } else {
                schema_hash(&terms.schema)
            };
            assert_eq!(
                hex::encode(hash),
                case["hash"].as_str().expect("hash"),
                "case {}",
                case["name"]
            );
            registered += 1;
        }
        assert_eq!(
            registered, 13,
            "three catalogs, the non-trivial schema and nine number cases"
        );
    });
}
