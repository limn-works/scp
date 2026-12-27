//! The catalog and schema hash fixture of spec 25 §25.24.5 through the `PyO3`
//! bridge: each case is converted by the conversion `outlet_register` runs on
//! a dict as a Python caller passes it (the JSON text read by Python's
//! `json`) and installed through the test-harness `outlet_register_for_test`,
//! since `outlet_register` refuses until SCP-342; the terms the bridge stored
//! hash to the fixture's `hash`. A second test registers a
//! dict with every term set and compares the whole stored terms.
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
use scp_ffi_common::test_helpers::{
    OUTLET_HASH_FIXTURE_INPUT_SCHEMA, OUTLET_HASH_FIXTURE_OUTPUT_SCHEMA, OutletHashFixtureCase,
    OutletHashFixtureTerm, outlet_hash_fixture_cases, outlet_hash_fixture_stored_hash,
};

use _scp_core::custody::FfiKeyCustody;
use _scp_core::runtime::{self, IdentityEntry, PyBridgeInstance};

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
            ..scp_core::context::ContextParams::for_test_by(&creator)
        };
        supervisor
            .create_context(ctx_id, params, creator.clone(), None, Vec::new())
            .await
            .unwrap();
        supervisor.register_local_did(creator).await;
    });
    context_id
}

/// `json.loads(text)`, the value a Python caller passes.
fn loads<'py>(py: Python<'py>, text: &str) -> Bound<'py, PyAny> {
    py.import("json")
        .unwrap()
        .call_method1("loads", (text,))
        .unwrap()
}

/// The registration dict for `case`: its catalog or its schema, and fixed
/// values for every other field.
fn registration<'py>(
    py: Python<'py>,
    index: usize,
    case: &OutletHashFixtureCase,
    operator_did: &str,
) -> Bound<'py, PyDict> {
    let reg = PyDict::new(py);
    reg.set_item("name", format!("fixture_case_{index}"))
        .unwrap();
    reg.set_item("kind", "Action").unwrap();
    reg.set_item("description", "catalog and schema hash fixture")
        .unwrap();
    reg.set_item("operator_did", operator_did).unwrap();
    reg.set_item("implementation_hash", "ab".repeat(32))
        .unwrap();
    reg.set_item("reads_context", PyList::empty(py)).unwrap();
    reg.set_item("declared_capabilities", PyList::empty(py))
        .unwrap();
    reg.set_item("test_vectors", PyList::empty(py)).unwrap();
    let schema = PyDict::new(py);
    match &case.term {
        OutletHashFixtureTerm::Catalog(entries) => {
            let catalog = PyList::empty(py);
            for (key, template) in entries {
                let entry = PyDict::new(py);
                entry.set_item("key", key).unwrap();
                entry.set_item("template", template).unwrap();
                catalog.append(entry).unwrap();
            }
            reg.set_item("message_catalog", catalog).unwrap();
            schema
                .set_item("input_schema", loads(py, OUTLET_HASH_FIXTURE_INPUT_SCHEMA))
                .unwrap();
            schema
                .set_item(
                    "output_schema",
                    loads(py, OUTLET_HASH_FIXTURE_OUTPUT_SCHEMA),
                )
                .unwrap();
        }
        OutletHashFixtureTerm::Schema {
            input_schema,
            output_schema,
            aggregate_schema,
        } => {
            reg.set_item("message_catalog", PyList::empty(py)).unwrap();
            schema
                .set_item("input_schema", loads(py, input_schema))
                .unwrap();
            schema
                .set_item("output_schema", loads(py, output_schema))
                .unwrap();
            if let Some(aggregate) = aggregate_schema {
                schema
                    .set_item("aggregate_schema", loads(py, aggregate))
                    .unwrap();
            }
        }
    }
    reg.set_item("schema", schema).unwrap();
    reg
}

#[test]
fn outlet_catalog_hash_fixture_crosses_the_pyo3_bridge() {
    pyo3::prepare_freethreaded_python();
    _scp_core::init_runtime().unwrap();
    let cases = outlet_hash_fixture_cases().unwrap();
    Python::with_gil(|py| {
        let scp = _scp_core::scp::PyScp::new_in_memory_for_test();
        runtime::init_context_manager_for_test(scp.bridge_instance())
            .expect("the test supervisor initializes");
        let did = create_identity(scp.bridge_instance());
        let ctx_id = create_context(scp.bridge_instance(), &did);

        for (index, case) in cases.iter().enumerate() {
            let reg = registration(py, index, case, &did);
            let outlet_id = _scp_core::outlets::outlet_register_for_test(
                py,
                scp.bridge_instance(),
                &ctx_id,
                &reg.as_borrowed(),
            )
            .unwrap_or_else(|e| panic!("case {} must register: {e}", case.name));
            let terms = runtime::with_context(scp.bridge_instance(), &ctx_id, |rt| {
                Ok(rt.outlet_registry.get(&outlet_id).expect("stored").clone())
            })
            .unwrap();
            assert_eq!(
                outlet_hash_fixture_stored_hash(case, &terms),
                case.hash,
                "case {}",
                case.name
            );
        }
    });
}

/// The whole-terms test's rows: a Query, whose cost the §5.4.2 floor holds
/// at zero with no formula, and an Action whose amount is above 2^53, so it
/// crosses as a Python int with no rounding, and which has a formula.
const TERMS_ROWS: [(
    &str,
    scp_core::context::outlets::OutletKind,
    u64,
    Option<&str>,
); 2] = [
    (
        "pyo3_terms_probe",
        scp_core::context::outlets::OutletKind::Query,
        0,
        None,
    ),
    (
        "pyo3_terms_action",
        scp_core::context::outlets::OutletKind::Action,
        9_007_199_254_740_993,
        Some("per_call"),
    ),
];

/// Every term of a registration dict whose fields all differ from their
/// defaults reaches the stored `OutletRegistrationTerms` unchanged, but for
/// the outlet id the name derives, the capabilities sorted, and the clock
/// reading.
#[test]
fn outlet_register_stores_every_term_of_the_dict() {
    use scp_core::context::outlets::{
        ContextReadAreas, MessageTemplate, OutletCost, OutletRegistrationTerms, OutletSchema,
        OutletTestVector,
    };
    pyo3::prepare_freethreaded_python();
    _scp_core::init_runtime().unwrap();
    Python::with_gil(|py| {
        let scp = _scp_core::scp::PyScp::new_in_memory_for_test();
        runtime::init_context_manager_for_test(scp.bridge_instance())
            .expect("the test supervisor initializes");
        let did = create_identity(scp.bridge_instance());
        let ctx_id = create_context(scp.bridge_instance(), &did);

        for (name, kind, amount, cost_formula) in TERMS_ROWS {
            let cost = serde_json::json!({
                "amount": amount, "currency": "EUR", "payee": "did:dht:z6MkPyPayee",
                "cost_formula": cost_formula,
            })
            .to_string();
            // Every field but the operator, from one JSON text.
            let reg = loads(
            py,
            &r#"{
                "name": "NAME",
                "kind": "KIND",
                "description": "probes every stored term",
                "implementation_hash": "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
                "reads_context": ["event_log", "outlet_registry"],
                "declared_capabilities": ["outlet:register", "messages:read"],
                "test_vectors": [{"input": {"a": "x"}, "expected_output": {"n": 1}, "description": "one"}],
                "message_catalog": [
                    {"key": "rate.limited", "template": "Slow down"},
                    {"key": "busy", "template": "Try later"}
                ],
                "cost": COST,
                "schema": {
                    "input_schema": {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "number"}}},
                    "output_schema": {"type": "object", "title": "out"},
                    "aggregate_schema": {"type": "object", "title": "agg"}
                }
            }"#
            .replace("NAME", name)
            .replace("KIND", &format!("{kind:?}"))
            .replace("COST", &cost),
        )
        .downcast_into::<PyDict>()
        .unwrap();
            reg.set_item("operator_did", &did).unwrap();

            let outlet_id = _scp_core::outlets::outlet_register_for_test(
                py,
                scp.bridge_instance(),
                &ctx_id,
                &reg.as_borrowed(),
            )
            .expect("the test-harness registration should succeed");
            let stored = runtime::with_context(scp.bridge_instance(), &ctx_id, |rt| {
                Ok(rt.outlet_registry.get(&outlet_id).expect("stored").clone())
            })
            .unwrap();
            let expected = OutletRegistrationTerms {
                outlet_id: format!("outlet-{name}"),
                kind,
                reads_context: ContextReadAreas::EVENT_LOG.union(ContextReadAreas::OUTLET_REGISTRY),
                declared_capabilities: vec![
                    "messages:read".to_owned(),
                    "outlet:register".to_owned(),
                ],
                name: name.to_owned(),
                description: "probes every stored term".to_owned(),
                schema: OutletSchema {
                    input_schema: serde_json::json!({
                        "type": "object",
                        "properties": {"a": {"type": "string"}, "b": {"type": "number"}}
                    }),
                    output_schema: serde_json::json!({"type": "object", "title": "out"}),
                    aggregate_schema: Some(serde_json::json!({"type": "object", "title": "agg"})),
                },
                implementation_hash: [0x5a; 32],
                test_vectors: vec![OutletTestVector {
                    input: serde_json::json!({"a": "x"}),
                    expected_output: serde_json::json!({"n": 1}),
                    description: "one".to_owned(),
                }],
                operator_did: did.as_str().into(),
                cost: Some(OutletCost {
                    amount: scp_core::economy::Amount(amount),
                    currency: scp_core::economy::CurrencyCode::from_code("EUR").unwrap(),
                    payee: "did:dht:z6MkPyPayee".into(),
                    cost_formula: cost_formula.map(str::to_owned),
                }),
                message_catalog: vec![
                    MessageTemplate::try_new("rate.limited", "Slow down").unwrap(),
                    MessageTemplate::try_new("busy", "Try later").unwrap(),
                ],
                registered_at: stored.registered_at,
            };
            assert_eq!(stored, expected, "{name}");
        }
    });
}
