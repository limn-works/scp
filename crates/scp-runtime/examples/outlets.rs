//! Outlet registration and invocation within a context.
//!
//! Demonstrates registering a outlet with a JSON schema, checking
//! capabilities, and invoking the outlet with input validation.
//!
//! Usage:
//!   `cargo run -p scp-runtime --example outlets`

use scp_did::DID;
use scp_protocol::context::outlets::lifecycle::OutletStatus;
use scp_protocol::context::outlets::{
    OutletRegistrationTerms, OutletRegistry, OutletSchema, register_outlet,
};
use scp_protocol::context::params::ContextMetadataKey;
use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
use scp_protocol::context::{ContextMode, ContextState, TemplateId, template_params};
use scp_runtime_core::context::ContextHandle;
use scp_runtime_core::context::outlets::invoke::invoke_outlet_aggregating;

/// The role state of an encrypted context whose ceiling holds the outlet
/// capabilities, with `creator` as its admin.
fn outlet_role_state(creator: &str) -> Result<ContextRoleState, String> {
    let ceiling = CapabilityCeiling::new([
        Capability::OutletRegister,
        Capability::OutletCallAll,
        Capability::MessagesRead,
        Capability::MessagesWrite,
    ]);
    ContextRoleState::new(
        "outlet-demo",
        creator,
        ContextMode::Encrypted,
        ceiling,
        vec![],
        &scp_clock::SystemClock,
    )
    .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let creator: DID = "did:dht:z6MkCreator".into();

    // 1. Set up a context handle in Active state, from the coordination
    //    template's parameters with a metadata key from the OS random source.
    let params = template_params(
        &TemplateId::Coordination,
        &creator,
        std::num::NonZeroU32::MIN.saturating_add(7),
        ContextMetadataKey::random(),
    );
    let genesis = scp_protocol::context::GenesisParams::encode(&params)?;
    let handle = ContextHandle::new("outlet-demo".to_owned(), genesis);
    handle.transition_to(&ContextState::Active)?;

    // 2. Build role state with outlet capabilities in the ceiling.
    let role_state = outlet_role_state(&creator)?;

    // 3. Create a outlet registry and register a calculator outlet.
    let mut registry = OutletRegistry::new();
    let registration = OutletRegistrationTerms {
        outlet_id: "calculator".to_owned(),
        kind: scp_protocol::context::outlets::OutletKind::default(),
        reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
        declared_capabilities: Vec::new(),
        name: "Calculator".to_owned(),
        description: "A simple arithmetic calculator".to_owned(),
        schema: OutletSchema {
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "a": {"type": "number"},
                    "b": {"type": "number"},
                    "op": {"type": "string", "enum": ["add", "sub", "mul"]}
                },
                "required": ["a", "b", "op"]
            }),
            output_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "result": {"type": "number"}
                },
                "required": ["result"]
            }),
            aggregate_schema: None,
        },
        implementation_hash: [0xAA; 32],
        test_vectors: vec![],
        operator_did: creator.clone(),
        cost: None,
        message_catalog: Vec::new(),
        registered_at: 0,
    };

    // `register_outlet` is a test-harness installer (it compiles only under
    // the `testing` feature): it installs terms no operator signature covers.
    // The SDK's `outlet_register` returns SCP-OUTLET-6036 today, until SCP-342
    // builds the outlet Commit.
    let (outlet_id, event) = register_outlet(&mut registry, &role_state, registration, &creator)
        .map_err(|e| e.to_string())?;
    println!("Registered outlet: {outlet_id}");
    println!("  Event: {}", event.outlet_id);

    // 4. List registered outlets.
    let outlets: Vec<_> = registry.registrations().collect();
    println!("  Outlets in registry: {}", outlets.len());
    for outlet in &outlets {
        println!("    - {} ({})", outlet.name, outlet.outlet_id);
    }

    // 5. Define an executor function.
    let executor = |input: serde_json::Value| async move {
        let a = input["a"]
            .as_f64()
            .ok_or_else(|| "missing 'a'".to_owned())?;
        let b = input["b"]
            .as_f64()
            .ok_or_else(|| "missing 'b'".to_owned())?;
        let op = input["op"]
            .as_str()
            .ok_or_else(|| "missing 'op'".to_owned())?;
        let result = match op {
            "add" => a + b,
            "sub" => a - b,
            "mul" => a * b,
            _ => return Err(format!("unknown op: {op}")),
        };
        Ok(serde_json::json!({"result": result}))
    };

    // 6. Invoke the outlet.
    let input = serde_json::json!({"a": 7, "b": 3, "op": "mul"});
    println!("\nInvoking calculator with: {input}");

    let (output, invoke_event, _consequences, _receipt) = invoke_outlet_aggregating(
        &handle,
        &registry,
        &role_state,
        &"calculator".to_owned(),
        input,
        &creator,
        None, // default timeout
        executor,
        None::<&mut scp_runtime_core::context::outlets::invoke::OutletEconomyContext<'_>>,
        None,
    )
    .await
    .map_err(|e| e.to_string())?;

    println!("  Result: {output}");
    println!("  Status: {:?}", invoke_event.status);
    assert_eq!(invoke_event.status, OutletStatus::Success);
    assert_eq!(output["result"], 21.0);
    println!("\nOutlet invocation complete.");

    Ok(())
}
