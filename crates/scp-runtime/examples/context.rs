//! Context creation and lifecycle management.
//!
//! Demonstrates creating a context with governance parameters,
//! inspecting its state, and sending a message.
//!
//! Uses mock providers — see `scp-testing` for full-stack examples
//! with real MLS encryption.
//!
//! Usage:
//!   `cargo run -p scp-runtime --example context`

use std::sync::Arc;

use scp_did::DID;
use scp_platform::testing::InMemoryKeyCustody;
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::context::params::ContextMetadataKey;
use scp_protocol::context::{
    Capability, ContextMode, ContextParams, ContextState, TemplateId, template_params,
};
use scp_runtime_core::context::supervisor::{MessageSigner, Supervisor, single_custody_source};

mod support;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Build a Supervisor with mock providers.
    //    In production, these would be real MLS crypto, relay transport,
    //    and Merkle event log implementations.
    let key_resolver: KeyResolver = Arc::new(|_did: &DID, _kid: scp_did::SigningKeyId| None);
    let (durable, persistence) = support::example_storage_providers();
    let manager = Supervisor::with_providers_and_journal(
        support::example_crypto("did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
        Box::new(support::MockTransport),
        Box::new(support::MockEventLog),
        key_resolver,
        persistence,
        None,
        None,
        None,
        durable,
        // Each identity's wrapping key lives in its key custody; a host passes
        // its own custody here.
        single_custody_source(Arc::new(InMemoryKeyCustody::new())),
        scp_runtime::domain_handlers(),
    );

    // 2. Register our DID so the manager recognizes us as a local participant.
    let alice: DID = "did:dht:z6MkAlice".into();
    manager.register_local_did(alice.clone()).await;

    // 3. Define context parameters: the group-discussion template, which
    //    names alice its single admin, with this example's ceiling, a
    //    retention of 8 epochs and a metadata key from the OS random source.
    //    The ceiling departs from the template's, so the context names no
    //    template.
    let params = ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::OutletRegister,
            Capability::OutletCallAll,
        ],
        template_id: None,
        ..template_params(
            &TemplateId::GroupDiscussion,
            &alice,
            std::num::NonZeroU32::MIN.saturating_add(7),
            ContextMetadataKey::random(),
        )
    };

    println!(
        "Creating context with {} capabilities...",
        params.ceiling.len()
    );
    println!("  Mode: {:?}", params.mode);
    println!("  Governance: {:?}", params.governance);

    // 4. Create the context — returns a handle for all subsequent operations.
    //    The example runs in process with no relay, so no relay hosts it.
    let handle = manager
        .create_context(
            "demo-context".to_owned(),
            params,
            alice.clone(),
            None,
            Vec::new(),
        )
        .await?;

    println!();
    println!("Context created:");
    println!("  ID: {}", handle.context_id());
    println!("  State: {:?}", handle.state());
    assert_eq!(handle.state(), ContextState::Active);

    // 5. Send a message (mock transport captures it).
    let alice_signer = support::command_signer_for(&alice).await?;
    manager
        .send_message(
            handle.context_id(),
            &alice,
            b"Hello, context!",
            MessageSigner::Active(&alice_signer),
            None,
            None,
        )
        .await?;
    println!("  Message sent successfully.");

    // 6. Drain events to see what happened.
    let events = manager.drain_events("demo-context").await;
    println!("  Events generated: {}", events.len());

    println!();
    println!("Context lifecycle complete.");

    Ok(())
}
