//! Cross-context tool bridge between two SCP contexts (spec section 6.2).
//!
//! The bridge operator is a participant in both contexts, so the bridge first
//! obtains the operator's identity. No build can create an identity today:
//! creation needs a pre-rotation custody on a substrate that satisfies
//! `09-security-model.md` §9.7.4.1 item 3a, and none ships, so
//! [`create_operator_identity`] fails closed with `SCP-IDENT-1100`
//! (`03-identity.md` §3.10.10) and the bridge exits 1.
//!
//! [`run_bridge`] is the bidirectional consent protocol for cross-context tool
//! interfaces, run as that operator:
//!
//!   1. Create two contexts with the operator's role state in each.
//!   2. Register a tool in Context A (the provider).
//!   3. Context A exposes the tool to Context B via `expose_outlet`.
//!   4. Publish an `InterfaceOffer` (governance approval step).
//!   5. Context B accepts the offer via `accept_outlet_interface`.
//!   6. A participant in Context B invokes the tool across contexts via
//!      `invoke_cross_context` — the bridge routes the call to Context A,
//!      executes, and returns the result with provenance events for both
//!      event logs.
//!
//! Usage:
//!   `cargo run`

mod translator;

use std::fmt;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scp_core::context::outlets::interface::{
    accept_outlet_interface, create_interface_offer, expose_outlet, invoke_cross_context,
    InboundPolicy, OutboundPolicy, RateLimit,
};
use scp_core::context::outlets::{
    register_outlet, OutletKind, OutletRegistration, OutletRegistry, OutletSchema,
};
use scp_core::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
use scp_core::context::{ContextHandle, ContextParams, ContextState, MemoryScope};
use scp_core::provenance::attach::SourceContextInfo;
use scp_core::provenance::{CounterpartyPolicy, DiscoveryMethod, SourceType};
use scp_did::DID;
use scp_identity::dht::ScpIdentity;
use scp_identity::IdentityError;
use sha2::{Digest, Sha256};

/// The source of the outlet's implementation, which `implementation_hash`
/// covers.
const TRANSLATOR_SOURCE: &[u8] = include_bytes!("translator.rs");

/// Why the bridge stopped.
#[derive(Debug)]
enum BridgeError {
    /// No operator identity could be obtained.
    Identity(IdentityError),
    /// A protocol step refused; the message names the step and the reason.
    Step { step: &'static str, reason: String },
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(e) => write!(f, "{}: {e}", e.code()),
            Self::Step { step, reason } => write!(f, "{step}: {reason}"),
        }
    }
}

impl std::error::Error for BridgeError {}

fn step<E: fmt::Display>(step: &'static str) -> impl FnOnce(E) -> BridgeError {
    move |e| BridgeError::Step {
        step,
        reason: e.to_string(),
    }
}

/// Creates the bridge operator's identity.
///
/// No production path exists: creation needs a pre-rotation custody on an
/// independent substrate (`09-security-model.md` §9.7.4.1 item 3a), and none
/// ships, so this fails closed.
///
/// # Errors
///
/// [`IdentityError::NoIndependentSubstrate`] (`SCP-IDENT-1100`) on every
/// build.
fn create_operator_identity() -> Result<ScpIdentity, IdentityError> {
    // Stub — see SCP-311
    Err(IdentityError::NoIndependentSubstrate)
}

/// Builds a capability ceiling with admin and tool capabilities.
fn admin_ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletRegister,
        Capability::OutletCallAll,
        Capability::RoleAssign,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::GovernancePropose,
        Capability::GovernanceVote,
        Capability::ContextClose,
        Capability::OutletInterface,
    ])
}

/// Sets up a context handle in the Active state.
fn create_active_context(context_id: &str) -> Result<ContextHandle, BridgeError> {
    // Stub — see SCP-342
    // A running context comes from `Supervisor::create_context`, and the
    // interface and the invocation then run as that context's governance
    // actions and saga on an outlet every member holds. Registering an outlet
    // at every member, by Commit, is SCP-342, so until it lands the steps below
    // act on handles and role states built here.
    let handle = ContextHandle::new(context_id.to_owned(), ContextParams::default());
    handle
        .transition_to(&ContextState::Active)
        .map_err(step("activating the context"))?;
    Ok(handle)
}

/// The translator outlet's registration, operated by `operator_did`.
fn translator_registration(operator_did: &DID, registered_at: u64) -> OutletRegistration {
    OutletRegistration {
        outlet_id: "translator".to_owned(),
        kind: OutletKind::Action,
        name: "Translator".to_owned(),
        description: "Translates text between languages".to_owned(),
        schema: OutletSchema::new(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "target_language": { "type": "string" }
                },
                "required": ["text", "target_language"]
            }),
            serde_json::json!({
                "type": "object",
                "properties": {
                    "translated": { "type": "string" },
                    "source_language": { "type": "string" }
                },
                "required": ["translated", "source_language"]
            }),
        ),
        // The operator chooses the artifact the hash covers (§5.4); this
        // template hashes the source of its executor.
        implementation_hash: Sha256::digest(TRANSLATOR_SOURCE).into(),
        test_vectors: vec![],
        operator_did: operator_did.clone(),
        cost: None,
        message_catalog: vec![],
        registered_at,
        // Stub — see SCP-342
        // The operator's signature under `SCP-OUTLET-REGISTRATION-V3:`
        // (`05-contexts.md` §5.4.1) is made when the registration is sent
        // beside its Commit, which SCP-342 builds.
        signature: Vec::new(),
    }
}

fn now_ms() -> Result<u64, BridgeError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(step("reading the clock"))?;
    u64::try_from(elapsed.as_millis()).map_err(step("reading the clock"))
}

/// The two events one cross-context call appended, and the call's output.
struct Invocation {
    output: serde_json::Value,
    source_request_id: String,
    target_request_id: String,
    invoker_did: String,
    chain_depth_9_refused: bool,
}

/// Runs the bridge as `operator`: two contexts, a tool registered in Context
/// A, the interface exposed and accepted, and one call across it.
///
/// # Errors
///
/// [`BridgeError::Step`] naming the protocol step that refused.
fn run_bridge(operator: &ScpIdentity) -> Result<Invocation, BridgeError> {
    let operator_did = DID::from(operator.did.as_str());
    println!("Bridge operator: {operator_did}");

    let ctx_a = create_active_context("context-a-provider")?;
    let ctx_b = create_active_context("context-b-consumer")?;
    println!("Context A (provider): {}", ctx_a.context_id());
    println!("Context B (consumer): {}", ctx_b.context_id());

    // Role states: the operator is admin in both contexts.
    let role_state_a = ContextRoleState::new(
        ctx_a.context_id(),
        &*operator_did,
        admin_ceiling(),
        vec![],
        &scp_clock::SystemClock,
    )
    .map_err(step("building Context A's role state"))?;
    let role_state_b = ContextRoleState::new(
        ctx_b.context_id(),
        &*operator_did,
        admin_ceiling(),
        vec![],
        &scp_clock::SystemClock,
    )
    .map_err(step("building Context B's role state"))?;

    // Register the tool in Context A.
    let mut registry_a = OutletRegistry::new();
    let (outlet_id, _event) = register_outlet(
        &mut registry_a,
        &role_state_a,
        translator_registration(&operator_did, now_ms()?),
        &operator_did,
    )
    .map_err(step("registering the outlet in Context A"))?;
    println!("\nRegistered outlet in Context A: {outlet_id}");

    // Context A exposes the tool to Context B (section 6.2.0.1 steps 1-2).
    let outbound_policy = OutboundPolicy {
        allowed_callers: vec![], // any member with OutletInterface capability
        max_calls_per_minute: 60,
        max_payload_bytes: 65_536,
        require_provenance: true,
    };
    let rate_limit = RateLimit::new(60, Duration::from_secs(60), &scp_clock::SystemClock);
    let mut interface = expose_outlet(
        ctx_a.context_id(),
        &outlet_id,
        &ctx_b.context_id().to_owned(),
        &role_state_a,
        &operator_did,
        &registry_a,
        Some(rate_limit),
        Some(outbound_policy),
    )
    .map_err(step("exposing the outlet"))?;
    println!(
        "Context A exposed '{}' to Context B (approved_by_source: {})",
        interface.outlet_id, interface.approved_by_source,
    );

    // Create and publish the InterfaceOffer (section 6.2.0.1 step 3).
    let outlet_reg = registry_a
        .get(&outlet_id)
        .ok_or_else(|| BridgeError::Step {
            step: "reading the registered outlet",
            reason: "the outlet is not in Context A's registry".to_owned(),
        })?;
    let offer = create_interface_offer(&interface, outlet_reg, now_ms()?);
    println!(
        "Published InterfaceOffer (expires in 7 days, offer_id: {:02x}{:02x}...)",
        offer.offer_id[0], offer.offer_id[1],
    );

    // Context B accepts the interface (section 6.2.0.1 step 4).
    let inbound_policy = InboundPolicy {
        allowed_source_roles: vec![], // any role
        max_calls_per_minute: 60,
        max_response_bytes: 65_536,
        require_spending_ucan: false,
    };
    accept_outlet_interface(
        ctx_b.context_id(),
        &mut interface,
        &role_state_b,
        &operator_did,
        Some(inbound_policy),
    )
    .map_err(step("accepting the interface"))?;
    println!(
        "Context B accepted interface (approved_by_target: {})",
        interface.approved_by_target,
    );

    // The target context holds the tool in its registry too, so
    // `invoke_cross_context` can check the tool exists on the target side; the
    // offer carries the schema the target registers on acceptance.
    let mut registry_b = OutletRegistry::new();
    register_outlet(
        &mut registry_b,
        &role_state_b,
        translator_registration(&operator_did, now_ms()?),
        &operator_did,
    )
    .map_err(step("registering the outlet in Context B"))?;

    // Invoke the tool across contexts (section 6.2).
    let input = serde_json::json!({
        "text": "Hello, world!",
        "target_language": "es"
    });
    println!("\nInvoking cross-context tool with: {input}");

    // Provenance metadata for the source context (section 24), attached to
    // every cross-context invocation so the target can evaluate source quality.
    let source_context_info = SourceContextInfo {
        context_id: ctx_a.context_id().to_owned(),
        source_type: SourceType::Persistent,
        memory_scope: MemoryScope::Full,
        members: vec![operator_did.clone()],
        discovery_method: DiscoveryMethod::OutOfBand,
        data_age: Duration::from_secs(0),
        purpose: Some("cross-context translation".to_owned()),
        counterparty_policy: CounterpartyPolicy::Full,
    };

    let (output, source_event, target_event) = invoke_cross_context(
        ctx_a.context_id(),
        None, // source_max_chain_depth: use protocol default (ADR-043)
        &mut interface,
        &input,
        &operator_did,
        &role_state_a,
        &registry_b,
        0, // chain_depth: first hop
        translator::translate,
        &scp_clock::SystemClock,
        &source_context_info,
    )
    .map_err(step("invoking the outlet across contexts"))?;
    println!(
        "  Source event (Context A): request_id={}, status={:?}",
        source_event.request_id, source_event.status,
    );
    println!(
        "  Target event (Context B): request_id={}, status={:?}",
        target_event.request_id, target_event.status,
    );

    // Chain depth enforcement (section 6.2, section 24.4): the default maximum
    // is 8 (ADR-043), so a call at depth 9 is refused.
    let deep = invoke_cross_context(
        ctx_a.context_id(),
        None,
        &mut interface,
        &input,
        &operator_did,
        &role_state_a,
        &registry_b,
        9,
        translator::translate,
        &scp_clock::SystemClock,
        &source_context_info,
    );
    match &deep {
        Err(e) => println!("  Chain depth 9 refused: {e}"),
        Ok(_) => println!("  Chain depth 9 accepted"),
    }

    Ok(Invocation {
        output,
        source_request_id: source_event.request_id.to_string(),
        target_request_id: target_event.request_id.to_string(),
        invoker_did: source_event.invoker_did.to_string(),
        chain_depth_9_refused: deep.is_err(),
    })
}

fn main() -> ExitCode {
    let result = create_operator_identity()
        .map_err(BridgeError::Identity)
        .and_then(|operator| run_bridge(&operator));
    match result {
        Ok(invocation) => {
            println!("  Result: {}", invocation.output);
            println!("  Invoked by: {}", invocation.invoker_did);
            println!(
                "  Both events share one request_id: {}",
                invocation.source_request_id == invocation.target_request_id
            );
            println!(
                "  Chain depth 9 refused: {}",
                invocation.chain_depth_9_refused
            );
            println!("\nCross-context bridge complete.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{create_operator_identity, run_bridge, translator_registration, TRANSLATOR_SOURCE};
    use scp_identity::dht::ScpIdentity;
    use scp_identity::IdentityError;
    use scp_platform::KeyHandle;
    use sha2::{Digest, Sha256};

    #[test]
    fn operator_identity_creation_fails_closed() {
        assert_eq!(
            create_operator_identity().map(|_| ()),
            Err(IdentityError::NoIndependentSubstrate)
        );
    }

    /// An operator identity this test builds by value; the bridge reads only
    /// its DID.
    fn operator() -> ScpIdentity {
        ScpIdentity {
            identity_key: KeyHandle::new(1),
            active_signing_key: KeyHandle::new(2),
            agent_signing_key: None,
            pre_rotation_commitment: [0; 32],
            did: "did:dht:zbridgeoperatortest".to_owned(),
        }
    }

    #[test]
    fn the_registration_names_the_operator_the_time_and_the_executor_source() {
        let registration =
            translator_registration(&operator().did.as_str().into(), 1_700_000_000_000);
        assert_eq!(
            registration.operator_did.to_string(),
            "did:dht:zbridgeoperatortest"
        );
        assert_eq!(registration.registered_at, 1_700_000_000_000);
        let expected: [u8; 32] = Sha256::digest(TRANSLATOR_SOURCE).into();
        assert_eq!(registration.implementation_hash, expected);
    }

    #[test]
    fn the_bridge_runs_one_call_across_the_accepted_interface() {
        let invocation = run_bridge(&operator()).expect("the bridge runs");
        assert_eq!(
            invocation.output["translated"],
            "Hola, mundo! (translated from: Hello, world!)"
        );
        assert_eq!(invocation.source_request_id, invocation.target_request_id);
        assert_eq!(invocation.invoker_did, "did:dht:zbridgeoperatortest");
        assert!(invocation.chain_depth_9_refused);
    }
}
