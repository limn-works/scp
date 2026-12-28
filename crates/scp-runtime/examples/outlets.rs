//! Outlet registration within a context.
//!
//! Demonstrates registering an outlet with a JSON schema and listing the
//! registry. An outlet is invoked only through the supervisor's guarded path
//! (`Supervisor::invoke_outlet_with_economy`, spec 07 §7.3.8).
//!
//! Usage:
//!   `cargo run -p scp-runtime --example outlets`

use scp_did::DID;
use scp_protocol::context::outlets::{
    OutletRegistrationTerms, OutletRegistry, OutletSchema, register_outlet,
};
use scp_protocol::context::params::ContextMetadataKey;
use scp_protocol::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
use scp_protocol::context::{ContextMode, ContextState, TemplateId, template_params};
use scp_runtime_core::context::ContextHandle;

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

    // 5. Invocation runs only through the supervisor's guarded path,
    //    `Supervisor::invoke_outlet_with_economy`, whose reserve runs the spec
    //    07 §7.3.8 invocation guard, so this example stops at registration.
    println!("\nOutlet registration complete.");

    Ok(())
}
