//! Phase D3 — `UniFFI` Bridge E2E Tests
//!
//! Tests the `UniFFI` bridge functions directly from Rust, validating the
//! bridge code path without requiring Swift/Kotlin runtimes. All tests use
//! the `testing` feature for in-memory key custody.
//!
//! Covers: identity lifecycle, context lifecycle, governance, broadcast,
//! outlets, UCAN, event log, discovery, sync classification, provenance,
//! and shutdown ordering.
//!
//! Run:
//! ```bash
//! cargo test -p scp-ffi-uniffi --test e2e_bridge --features testing
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::items_after_statements
)]

use std::sync::Arc;

use scp_ffi_uniffi::{
    // Types
    CeilingPolicy,
    ContextMode,
    ContextParams,
    GovernancePolicy,
    MemoryScope,
    OutletDefinition,
    OutletKind,
    Scp,
    ScpError,
    // Free functions — discovery
    discovery_create_query,
    discovery_normalize_address,
    discovery_parse_address,
    // Free functions — provenance
    evaluate_provenance_quality,
    provenance_check_chain_depth,
    // Free functions — sync
    sync_classify_offline,
    sync_classify_offline_custom,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Full capability set including context:close and role:assign for lifecycle tests.
fn full_capability_params() -> ContextParams {
    ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            "messages:read".to_owned(),
            "messages:write".to_owned(),
            "outlet:call:*".to_owned(),
            "context:close".to_owned(),
            "member:invite".to_owned(),
            "member:remove".to_owned(),
            "role:assign".to_owned(),
        ],
        ceiling_policy: CeilingPolicy::Immutable,
        governance: GovernancePolicy::SingleAdmin,
        memory_scope: MemoryScope::Ephemeral,
        ttl_seconds: 3600,
        promotable: false,
        min_protocol_version: 0,
        max_chain_depth: None,
        max_nesting_depth: None,
        session_cap: None,
        economic_policy: None,
        consequence_rules_json: None,
        allow_automatic_access_revocation: false,
        capability_requirements_json: None,
        pseudonym_rotation: None,
        epoch_retention: 1,
        outlet_registration_policy: scp_ffi_uniffi::OutletRegistrationPolicy { rules: Vec::new() },
        node_list_json: None,
    }
}

fn default_encrypted_params() -> ContextParams {
    ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            "messages:read".to_owned(),
            "messages:write".to_owned(),
            "outlet:call:*".to_owned(),
        ],
        ceiling_policy: CeilingPolicy::Immutable,
        governance: GovernancePolicy::SingleAdmin,
        memory_scope: MemoryScope::Ephemeral,
        ttl_seconds: 3600,
        promotable: false,
        min_protocol_version: 0,
        max_chain_depth: None,
        max_nesting_depth: None,
        session_cap: None,
        economic_policy: None,
        consequence_rules_json: None,
        allow_automatic_access_revocation: false,
        capability_requirements_json: None,
        pseudonym_rotation: None,
        epoch_retention: 1,
        outlet_registration_policy: scp_ffi_uniffi::OutletRegistrationPolicy { rules: Vec::new() },
        node_list_json: None,
    }
}

// ---------------------------------------------------------------------------
// Identity — creation, rotation, agent keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn identity_create_in_memory_produces_valid_did() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let did = identity.did();
    assert!(
        did.starts_with("did:dht:"),
        "DID should start with did:dht:, got: {did}"
    );
    assert!(did.len() > 20, "DID should be non-trivial length");
    assert_eq!(identity.custody_type(), "in_memory");
}

#[tokio::test]
async fn identity_create_rejects_unknown_custody() {
    let scp = Scp::new_in_memory_for_test();
    let result = scp.identity_create("magic".to_owned(), None).await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("magic") || msg.contains("unknown"),
        "Error should mention custody type: {msg}"
    );
}

#[tokio::test]
async fn identity_rotate_key() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let original_did = identity.did();

    // rotate_key may fail with InMemoryDhtClient since each DidDht instance
    // has its own isolated DHT. This is a known limitation of the in-memory
    // test environment — the test validates the API path exists and handles
    // both success and expected failure gracefully.
    match identity.rotate_key().await {
        Ok(rotated) => {
            assert_eq!(
                rotated.did(),
                original_did,
                "Key rotation should not change DID"
            );
            assert_eq!(rotated.custody_type(), "in_memory");
        }
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("DHT") || msg.contains("resolve") || msg.contains("rotation"),
                "Rotation failure should be DHT-related: {msg}"
            );
        }
    }
}

#[tokio::test]
async fn identity_agent_key_lifecycle() {
    let scp = Scp::new_in_memory_for_test();
    // Create without agent key
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    assert!(
        !identity.has_agent_key(),
        "New identity should not have agent key by default"
    );
    assert!(identity.get_agent_public_key().is_none());

    // Add agent key
    let with_agent = identity.add_agent_key().await.unwrap();
    assert!(
        with_agent.has_agent_key(),
        "Should have agent key after add"
    );
    let agent_pk = with_agent.get_agent_public_key();
    assert!(agent_pk.is_some(), "Agent public key should be accessible");

    // Rotate agent key
    let rotated = with_agent.rotate_agent_key().await.unwrap();
    assert!(
        rotated.has_agent_key(),
        "Should still have agent key after rotation"
    );
    let new_pk = rotated.get_agent_public_key().unwrap();
    assert_ne!(new_pk, agent_pk.unwrap(), "Rotated agent key should differ");

    // Remove agent key
    let without_agent = rotated.remove_agent_key().await.unwrap();
    assert!(
        !without_agent.has_agent_key(),
        "Should not have agent key after removal"
    );
}

#[tokio::test]
async fn identity_migrate_preserves_attestations() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let original_did = identity.did();

    // Create an attestation on the original DID.
    let proof_json = r#"{"type":"signed_post_verified","post_url":"https://x.com/alice/status/123","nonce":"abc123","posted_at":1700000200}"#;
    let result = scp
        .identity_create_link_attestation(
            identity.clone(),
            "x.com".to_owned(),
            "@alice".to_owned(),
            proof_json.to_owned(),
            "signed_post".to_owned(),
            None,
        )
        .await;

    // The attestation should be created successfully.
    let result: Result<String, _> = result;
    assert!(
        result.is_ok(),
        "Attestation creation should succeed: {result:?}"
    );

    // Verify the attestation is listed under the original DID.
    let before = scp
        .identity_link_attestations(original_did.clone())
        .unwrap();
    let before_vec: Vec<serde_json::Value> = serde_json::from_str(&before).unwrap();
    assert_eq!(
        before_vec.len(),
        1,
        "Should have 1 attestation before migration"
    );

    // Migrate the identity to a new DID.
    // Like rotate_key, migration may fail with InMemoryDhtClient due to
    // isolated DHT instances. Handle both outcomes.
    let migrate_result: Result<std::sync::Arc<scp_ffi_uniffi::Identity>, _> =
        scp.identity_migrate(identity).await;
    match migrate_result {
        Ok(migrated) => {
            let new_did: String = migrated.did();
            assert_ne!(new_did, original_did, "Migration should produce a new DID");

            // Attestations should have migrated to the new DID.
            let after = scp.identity_link_attestations(new_did).unwrap();
            let after_vec: Vec<serde_json::Value> = serde_json::from_str(&after).unwrap();
            assert_eq!(
                after_vec.len(),
                1,
                "Attestation should be migrated to new DID"
            );

            // Old DID should have no attestations.
            let old = scp.identity_link_attestations(original_did).unwrap();
            let old_vec: Vec<serde_json::Value> = serde_json::from_str(&old).unwrap();
            assert!(
                old_vec.is_empty(),
                "Old DID should have no attestations after migration"
            );
        }
        Err(e) => {
            let msg: String = e.to_string();
            assert!(
                msg.contains("DHT") || msg.contains("resolve") || msg.contains("migration"),
                "Migration failure should be DHT-related: {msg}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Context — lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_create_returns_active_context() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(identity.clone(), default_encrypted_params())
        .await
        .unwrap();

    assert!(
        !handle.context_id().is_empty(),
        "Context ID should be non-empty"
    );
    // Per commit 509fd2fed, all three FFI bridges now emit spec-compliant
    // 64-char lowercase hex context IDs (spec §18.4.1), replacing the
    // old `ctx-<random>` format. Pin the new format so regressions are
    // caught.
    let cid = handle.context_id();
    assert_eq!(
        cid.len(),
        64,
        "Context ID should be 64 lowercase hex chars per §18.4.1, got {cid:?}"
    );
    assert!(
        cid.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "Context ID should be lowercase hex per §18.4.1, got {cid:?}"
    );
    assert_eq!(handle.state().unwrap(), "active");
    assert_eq!(handle.creator_did(), identity.did());
}

#[tokio::test]
async fn context_join_and_leave() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    // Use full capabilities so Alice can assign roles
    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .unwrap();

    // Bob joins
    scp.context_join(handle.clone(), bob.clone(), None)
        .await
        .unwrap();

    // Check membership
    let count = scp.context_member_count(handle.clone()).await;
    assert_eq!(count, Some(2), "Should have 2 members after join");
    assert!(scp.context_is_member(handle.clone(), bob.did()).await);

    let dids = scp.context_member_dids(handle.clone()).await;
    assert!(dids.contains(&bob.did()), "Member list should contain Bob");
    assert!(
        dids.contains(&alice.did()),
        "Member list should contain Alice"
    );

    // Bob leaves
    scp.context_leave(handle.clone(), bob.clone())
        .await
        .unwrap();
    let count_after = scp.context_member_count(handle.clone()).await;
    assert_eq!(count_after, Some(1), "Should have 1 member after leave");
    assert!(!scp.context_is_member(handle.clone(), bob.did()).await);
}

/// C5 parity: `context_join` must accept the optional `spending_ucan_jwt`
/// parameter and reject malformed JWTs at the bridge boundary with the
/// SCP-ECON-12061 code (mirrors PyO3/NAPI bridges).
#[tokio::test]
async fn context_join_rejects_malformed_spending_ucan_jwt() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .unwrap();

    let result = scp
        .context_join(handle, bob, Some("not.a.jwt".to_owned()))
        .await;
    assert!(
        result.is_err(),
        "malformed spending UCAN JWT must be rejected at the bridge boundary"
    );
    let err = result.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("SCP-ECON-12061") || msg.contains("invalid spending UCAN"),
        "error should reference SCP-ECON-12061 / invalid spending UCAN, got: {msg}"
    );
}

/// C5 parity: `context_join` must accept the optional `spending_ucan_jwt`
/// as `None` (the historical default) and continue to delegate to the
/// manager.
#[tokio::test]
async fn context_join_accepts_none_spending_ucan_jwt() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .unwrap();

    // None must reach the manager — assert by joining successfully and
    // observing membership growth from 1 to 2.
    scp.context_join(handle.clone(), bob.clone(), None)
        .await
        .unwrap();
    let count = scp.context_member_count(handle).await;
    assert_eq!(count, Some(2), "join with None spending UCAN must succeed");
}

/// `context_create` refuses params that list a consequence rule, because a
/// context's genesis `c` holds `[]` for `consequence_rules` (spec 05
/// §5.12.3.5): one rule is refused with the creation error naming the count,
/// and the same params with no rule create a context.
#[tokio::test]
async fn context_create_refuses_a_consequence_rule_and_accepts_none() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    let revoke = serde_json::json!([{
        "trigger": "MessageVelocity",
        "action": { "Enforcement": { "RevokeAccess": {
            "did": "did:dht:z6MkSubject",
            "access": "Both"
        } } },
        "threshold": 5,
        "window": { "secs": 3600, "nanos": 0 }
    }]);
    let suspend = serde_json::json!([{
        "trigger": "MessageVelocity",
        "action": { "Enforcement": "SuspendAccess" },
        "threshold": 5,
        "window": { "secs": 3600, "nanos": 0 }
    }]);
    // A RevokeAccess rule with its opt-in, and a SuspendAccess rule, which
    // needs none: creation refuses each.
    for (rules, opt_in) in [(revoke, true), (suspend, false)] {
        let mut params = full_capability_params();
        params.consequence_rules_json = Some(rules.to_string());
        params.allow_automatic_access_revocation = opt_in;
        let err = scp
            .context_create(alice.clone(), params)
            .await
            .expect_err("a create that lists a consequence rule must be refused");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("SCP-CTX-2002")
                && msg
                    .contains("consequence_rules invalid: 1 given; a context is created with none"),
            "refusal names the code and the rule ({rules}): {msg}"
        );
    }

    let mut params = full_capability_params();
    params.allow_automatic_access_revocation = true;
    let handle = scp
        .context_create(alice, params)
        .await
        .expect("the same params with no consequence rule create a context");
    assert_eq!(handle.state().unwrap(), "active");
}

#[tokio::test]
async fn context_send_message() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice.clone(), default_encrypted_params())
        .await
        .unwrap();

    // Alice is a member of her own context and holds its group key, so this
    // send must succeed. An earlier version bound that result to `_`, which
    // passed whether this bridge encrypted her payload or returned an
    // error.
    scp.context_send(handle, alice, b"Hello, world!".to_vec(), None)
        .await
        .expect("context_send should succeed for a context creator");
}

/// `invite_member` seals a real bundle for an invitee this same `Scp` minted.
///
/// The Kotlin suite asserts the same outcome through the generated bindings
/// (`bindings/kotlin/scp-kt/src/test/kotlin/works/limn/scp/JoinFromWelcomeTest.kt`),
/// and `cargo nextest run --workspace` runs no Kotlin. This test therefore
/// carries the claim: sealing verifies the invitee `KeyPackage`'s attestation
/// against the invitee's `#active` key, resolved from a DID document, and seals
/// to the attested `0xFF01` wrapping key (spec 05 §5.12.3.1). `identity_create`
/// publishes that document into the same DHT client the per-instance resolver
/// reads. Were that publish to stop happening, the invite would fail at the
/// `#active`-key resolution seam and this test would report it, rather than a
/// Kotlin job that CI does not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_member_seals_for_a_locally_minted_invitee() {
    use scp_ffi_uniffi::bridge::InviteMemberOutcome;

    let scp = Scp::new_in_memory_for_test();
    let creator = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let invitee = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let creator_did = creator.did();

    // The invite routes through the actor's governance gate, which enforces
    // the proposer's `governance:propose` capability and nothing else, so the
    // ceiling must carry it. This is the ceiling the Kotlin suite's
    // `makeInviteParams()` builds.
    let mut params = full_capability_params();
    params.ceiling.push("governance:propose".to_owned());
    params.ceiling.push("governance:vote".to_owned());
    let handle = scp
        .context_create(Arc::clone(&creator), params)
        .await
        .unwrap();
    let context_id = handle.context_id();

    let reservation = scp
        .reserve_key_package(Arc::clone(&invitee))
        .await
        .expect("reserve_key_package should mint a single-use KeyPackage");

    let outcome = scp
        .invite_member(
            creator,
            context_id.clone(),
            invitee.did(),
            reservation.key_package_public,
        )
        .await
        .expect("invite_member should seal for an invitee this instance minted");

    let InviteMemberOutcome::Sealed { bundle, delivered } = outcome;
    assert_eq!(
        bundle.context_id, context_id,
        "the sealed bundle names the context the creator invited into"
    );
    assert_eq!(
        bundle.creator_did, creator_did,
        "the sealed bundle names the creator who signed it"
    );
    assert_eq!(
        bundle.enc.len(),
        65,
        "DHKEM(P-256) encapsulates a 65-byte uncompressed point (spec 05 §5.12.3.1)"
    );
    assert_eq!(
        bundle.enc[0], 0x04,
        "the encapsulated key is an uncompressed SEC1 point"
    );
    assert!(
        !bundle.ciphertext.is_empty(),
        "HPKE sealing produces a ciphertext"
    );
    assert!(
        !delivered,
        "no relay URL was supplied, so the caller delivers the bundle itself"
    );
}

#[tokio::test]
async fn context_close_lifecycle() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    // Must include context:close capability
    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .unwrap();
    assert_eq!(handle.state().unwrap(), "active");

    scp.context_close(handle.clone(), alice).await.unwrap();
    // After close, state should be closed
    let state = handle.state().unwrap();
    assert!(
        state == "closed" || state == "closing",
        "State after close should be closed or closing, got: {state}"
    );
}

#[tokio::test]
async fn context_drain_events_returns_the_join_events() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob_did = bob.did();
    let handle = scp
        .context_create(alice, full_capability_params())
        .await
        .unwrap();
    scp.context_join(Arc::clone(&handle), bob, None)
        .await
        .expect("context_join should succeed");

    let events = scp.context_drain_events(Arc::clone(&handle)).await;

    // Admitting a member buffers `MemberJoined` and `WelcomeGenerated`, each
    // rendered as a `<name>:` record and never as a `Debug` dump such as
    // `MemberJoined { member_did: .. }`.
    let joined = format!("member_joined:{bob_did}:");
    assert!(
        events.iter().any(|e| e.starts_with(&joined)),
        "drained events must carry {joined}<role>, got: {events:?}"
    );
    assert!(
        events
            .iter()
            .all(|e| !e.contains(" {") && !e.contains("DID(")),
        "no drained event may be a Debug dump, got: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e.starts_with("welcome_generated:") && e.contains("welcome_bytes_len=")),
        "a Welcome renders as byte counts only, got: {events:?}"
    );

    // Draining removes what it returned, so a second call over one buffer
    // returns nothing.
    let second = scp.context_drain_events(handle).await;
    assert!(
        second.is_empty(),
        "a second drain must return nothing, got: {second:?}"
    );
}

// ---------------------------------------------------------------------------
// Membership roles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_member_role_returns_role_for_creator() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice.clone(), default_encrypted_params())
        .await
        .unwrap();

    // `context_member_role` returns `RoleAssignment.role_name`, which every
    // SDK's `MemberRole` parser reads. A `Debug` dump of `RoleAssignment`
    // also contains "admin", so only equality proves a bare name crossed.
    let role = scp.context_member_role(handle, alice.did()).await;
    assert_eq!(role.as_deref(), Some("admin"));
}

// ---------------------------------------------------------------------------
// TTL management
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_ttl_operations() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice, default_encrypted_params())
        .await
        .unwrap();

    scp.context_handle_ttl_expiry(handle)
        .await
        .expect("handling expiry on a live context must succeed");
}

// ---------------------------------------------------------------------------
// Governance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn governance_execute_rejects_untracked_proposal() {
    // Direct-execute by id: the runtime resolves the authoritative proposal
    // from the context actor's own quorum-validated governance engine. A
    // proposal id the engine never tracked (a forgery) MUST be rejected — a
    // caller can no longer hand the bridge an action to run. The bridge surface
    // takes only `(handle, proposal_id_hex)`; there is no action parameter (so
    // action substitution is structurally impossible) and no caller identity —
    // the executor and consequence subject are resolved from the tracked
    // proposal's proposer.
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice, full_capability_params())
        .await
        .unwrap();

    // A 32-byte proposal id that was never proposed/tracked by the engine.
    let fabricated = hex::encode([0xABu8; 32]);
    let result = scp.governance_execute(handle, fabricated).await;
    let err = result.expect_err("executing an untracked proposal id must be rejected");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("not tracked"),
        "rejection should name the untracked proposal, got: {msg}"
    );
}

/// A `single_admin` context auto-approves and auto-executes a proposal, so
/// `governance_propose`'s `execution_result` field names which action ran.
/// `SuspendCapability` yields `GovernanceActionResult::MemberSuspended`, whose
/// `SuspendMemberResult` payload made `format!("{r:?}")` send
/// `MemberSuspended(SuspendMemberResult { .. })`; `execution_result` must
/// equal `governance_action_result_name`'s bare name.
#[tokio::test]
async fn governance_propose_execution_result_is_a_wire_name() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let alice_did = alice.did();
    let mut params = full_capability_params();
    params.ceiling = vec![
        "governance:propose".to_owned(),
        "member:ban".to_owned(),
        "messages:read".to_owned(),
        "messages:write".to_owned(),
    ];
    let handle = scp.context_create(alice, params).await.unwrap();

    let action_json = serde_json::json!({
        "SuspendCapability": { "did": alice_did, "capabilities": ["MessagesWrite"] }
    })
    .to_string();
    let response = scp
        .governance_propose(handle, alice_did, action_json)
        .await
        .expect("SuspendCapability must auto-execute under single_admin");
    let parsed: serde_json::Value =
        serde_json::from_str(&response).expect("governance_propose must return JSON");
    assert_eq!(
        parsed["status"].as_str(),
        Some("Approved"),
        "got {response}"
    );
    assert_eq!(
        parsed["execution_result"].as_str(),
        Some("MemberSuspended"),
        "execution_result must be a bare outcome name; got {response}"
    );
}

// ---------------------------------------------------------------------------
// Broadcast
// ---------------------------------------------------------------------------

#[tokio::test]
async fn broadcast_lifecycle() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice, default_encrypted_params())
        .await
        .unwrap();

    // This context was created without broadcast, so it carries no broadcast
    // state: both queries answer `None` rather than a fabricated default. An
    // earlier version bound both to `_`, which passed for every value.
    assert_eq!(
        scp.broadcast_admission(handle.clone()).await,
        None,
        "a context created without broadcast has no admission mode"
    );
    assert_eq!(
        scp.broadcast_subscriber_count(handle.clone()).await,
        None,
        "a context created without broadcast has no subscriber count"
    );

    // Check is_subscriber
    let is_sub = scp
        .broadcast_is_subscriber(handle.clone(), "did:dht:zFake".to_owned())
        .await;
    assert!(!is_sub, "Non-existent DID should not be subscriber");
}

// ---------------------------------------------------------------------------
// Outlets
// ---------------------------------------------------------------------------

#[tokio::test]
async fn outlet_register_refuses_and_installs_nothing() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    // `outlet_register` reads the ceiling off the context's supervisor actor,
    // so the context has to declare `outlet:register` for Alice to register
    // one. `default_encrypted_params` omits it.
    let mut params = default_encrypted_params();
    params.ceiling.push("outlet:register".to_owned());
    let handle = scp.context_create(alice.clone(), params).await.unwrap();

    let definition = OutletDefinition {
        reads_context: Vec::new(),
        declared_capabilities: Vec::new(),
        aggregate_schema_json: None,
        message_catalog: Vec::new(),
        name: "calculator".to_owned(),
        description: "A simple calculator outlet".to_owned(),
        kind: OutletKind::Action,
        input_schema_json:
            r#"{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}}}"#
                .to_owned(),
        output_schema_json: r#"{"type":"object","properties":{"result":{"type":"number"}}}"#
            .to_owned(),
        operator_did: alice.did(),
        test_vectors_json: None,
        implementation_hash: vec![0xAB; 32],
        cost: None,
    };

    // No code builds the outlet Commit yet (SCP-342), so a valid
    // registration refuses with SCP-OUTLET-6036 and installs nothing.
    let err = scp
        .outlet_register(handle.clone(), definition)
        .await
        .expect_err("outlet_register must refuse until SCP-342");
    assert!(
        matches!(&err, ScpError::Outlet { code, .. } if code == "SCP-OUTLET-6036"),
        "the refusal must be ScpError::Outlet SCP-OUTLET-6036, got: {err:?}"
    );
    let absent = scp
        .outlet_verify(handle, "outlet-calculator".to_owned())
        .await
        .expect_err("a refused registration leaves no outlet to verify");
    assert!(
        matches!(&absent, ScpError::Outlet { code, .. } if code == "SCP-OUTLET-6002"),
        "verify must refuse the unregistered id with SCP-OUTLET-6002, got: {absent:?}"
    );
}

// ---------------------------------------------------------------------------
// UCAN
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ucan_mint_then_revoke_refuses() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(alice.clone(), default_encrypted_params())
        .await
        .unwrap();

    // Capabilities must be in "resource:action" format
    let token = scp
        .ucan_mint(
            handle.clone(),
            bob.did(),
            vec!["messages:read".to_owned(), "messages:write".to_owned()],
            None,
            None,
        )
        .await
        .unwrap();

    let token_id = token.token_id();
    assert!(!token_id.is_empty(), "Token ID should be non-empty");
    assert_eq!(token.issuer(), alice.did());
    assert_eq!(token.audience(), bob.did());

    let caps = token.capabilities();
    assert!(!caps.is_empty(), "Capabilities should be non-empty");

    // No revocation Commit can be built until SCP-055, so the revoke refuses
    // with `SCP-PERM-3031` even for the token's issuer and context creator.
    let err = scp
        .ucan_revoke(handle, token.encoded(), alice.did())
        .await
        .expect_err("ucan_revoke must refuse while no revocation Commit can be built");
    assert!(
        matches!(&err, ScpError::Permission { code, .. } if code == "SCP-PERM-3031"),
        "the refusal must be Permission SCP-PERM-3031, got: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Event Log
// ---------------------------------------------------------------------------

#[tokio::test]
async fn event_log_query_returns_events() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let alice_did = alice.did();
    let handle = scp
        .context_create(alice, default_encrypted_params())
        .await
        .unwrap();

    let events = scp.event_log_query(handle, None).await.unwrap();

    // `create_context` appends `ContextCreated` at step 7, so a freshly
    // created context already holds one event. An earlier assertion here read
    // `events.is_empty() || !events.is_empty()`, which every value satisfies.
    let created = events
        .iter()
        .find(|event| event.event_type == "ContextCreated")
        .unwrap_or_else(|| {
            panic!(
                "event_log_query must return a ContextCreated event, got: {:?}",
                events
                    .iter()
                    .map(|e| e.event_type.clone())
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(
        created.actor_did, alice_did,
        "ContextCreated must name whichever identity created this context as actor"
    );
}

/// Each `event_log_query` filter field narrows the supervisor's log the way
/// its name states. The expected list for each filter is computed here from
/// the unfiltered query, so a field the bridge drops or misreads changes the
/// result. The Kotlin SDK's cold event-log flow pages by `after_sequence`
/// and `limit`, so a bridge that ignored either would never end that flow.
#[tokio::test]
async fn event_log_query_applies_each_filter_field() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let bob = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let alice_did = alice.did();
    let handle = scp
        .context_create(alice, full_capability_params())
        .await
        .unwrap();
    scp.context_join(Arc::clone(&handle), bob, None)
        .await
        .expect("context_join should succeed");

    let keys = |events: &[scp_ffi_uniffi::Event]| {
        events
            .iter()
            .map(|e| (e.sequence, e.event_type.clone(), e.actor_did.clone()))
            .collect::<Vec<_>>()
    };
    let all = keys(
        &scp.event_log_query(Arc::clone(&handle), None)
            .await
            .unwrap(),
    );
    assert!(
        all.len() >= 2,
        "a create and a join must leave at least two events, got {all:?}"
    );
    let query = |filter: String| {
        let scp = &scp;
        let handle = Arc::clone(&handle);
        async move { keys(&scp.event_log_query(handle, Some(filter)).await.unwrap()) }
    };

    let first = all[0].0;
    let last = all[all.len() - 1].0;
    assert_eq!(query(r#"{"limit":1}"#.to_owned()).await, all[..1].to_vec());
    assert_eq!(
        query(format!(r#"{{"after_sequence":{first}}}"#)).await,
        all[1..].to_vec()
    );
    assert_eq!(
        query(format!(r#"{{"after_sequence":{last}}}"#)).await,
        Vec::new(),
        "nothing follows the last event"
    );
    assert_eq!(
        query(format!(r#"{{"before_sequence":{last}}}"#)).await,
        all[..all.len() - 1].to_vec()
    );
    assert_eq!(
        query(format!(r#"{{"after_sequence":{first},"limit":1}}"#)).await,
        all[1..2].to_vec(),
        "after_sequence and limit together return the next page"
    );
    let created: Vec<_> = all
        .iter()
        .filter(|(_, event_type, _)| event_type == "ContextCreated")
        .cloned()
        .collect();
    assert_eq!(created.len(), 1, "one ContextCreated event, got {all:?}");
    assert_eq!(
        query(r#"{"event_type":"ContextCreated"}"#.to_owned()).await,
        created
    );
    let by_alice: Vec<_> = all
        .iter()
        .filter(|(_, _, actor)| *actor == alice_did)
        .cloned()
        .collect();
    assert_eq!(
        query(format!(r#"{{"actor_did":"{alice_did}"}}"#)).await,
        by_alice
    );
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discovery_parse_various_address_types() {
    let _scp = Scp::new_in_memory_for_test();
    // Unscoped name (petname)
    let result = discovery_parse_address("alice".to_owned()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert!(
        parsed["type"].as_str().is_some(),
        "Should have a type field: {result}"
    );

    // Discovery handle — name@scope (no TLD dot)
    let result = discovery_parse_address("alice@discovery-ctx".to_owned()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    let addr_type = parsed["type"].as_str().unwrap();
    assert!(
        addr_type == "DiscoveryHandle" || addr_type == "DomainHandle",
        "Handle should parse as discovery or domain: {result}"
    );

    // Domain handle — name@domain.tld
    let result = discovery_parse_address("alice@example.com".to_owned()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert!(
        parsed["type"].as_str().is_some(),
        "Domain should have type: {result}"
    );

    // Direct DID — ParsedAddress has no DirectDid variant; bare strings (including
    // DIDs) parse as Unscoped since the address grammar doesn't special-case them.
    let result = discovery_parse_address("did:dht:z6MkTest".to_owned()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    let addr_type = parsed["type"].as_str().unwrap();
    assert!(
        addr_type == "Unscoped" || addr_type == "DirectDid",
        "DID address should parse as Unscoped or DirectDid: {result}"
    );
}

#[tokio::test]
async fn discovery_normalize_trims_whitespace() {
    let _scp = Scp::new_in_memory_for_test();
    let result = discovery_normalize_address("  alice  ".to_owned());
    assert!(!result.starts_with(' '), "Should trim leading whitespace");
    assert!(!result.ends_with(' '), "Should trim trailing whitespace");
}

#[tokio::test]
async fn discovery_create_query_produces_json() {
    let _scp = Scp::new_in_memory_for_test();
    let result = discovery_create_query(
        Some(vec!["outlet:search".to_owned()]),
        Some(vec!["rust".to_owned()]),
        None,
    )
    .unwrap();
    assert!(!result.is_empty(), "Query JSON should be non-empty");
    // Should be valid JSON
    let _: serde_json::Value = serde_json::from_str(&result).unwrap();
}

// ---------------------------------------------------------------------------
// Sync classification — TIER_1 = 14,400s (4h), TIER_2 = 604,800s (7d)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sync_classify_offline_tiers() {
    let _scp = Scp::new_in_memory_for_test();
    let now = 1_700_000_000u64;

    // Short offline (< TIER_1 = 14,400s)
    let short = sync_classify_offline(now - 60, now);
    assert_eq!(short, "short", "60s offline should be 'short'");

    // Extended offline (between TIER_1 and TIER_2)
    let extended = sync_classify_offline(now - 100_000, now);
    assert_eq!(extended, "extended", "~27h offline should be 'extended'");

    // Long offline (> TIER_2 = 604,800s)
    let long = sync_classify_offline(now - 700_000, now);
    assert_eq!(long, "long", ">7d offline should be 'long'");
}

#[tokio::test]
async fn sync_classify_offline_custom_thresholds() {
    let _scp = Scp::new_in_memory_for_test();
    let now = 1_700_000_000u64;

    // Custom thresholds: tier1 = 120s, tier2 = 600s
    let result = sync_classify_offline_custom(now - 60, now, 120, 600);
    assert_eq!(result, "short", "60s with 120s threshold should be 'short'");

    let result = sync_classify_offline_custom(now - 300, now, 120, 600);
    assert_eq!(
        result, "extended",
        "300s with 120s/600s thresholds should be 'extended'"
    );

    let result = sync_classify_offline_custom(now - 1000, now, 120, 600);
    assert_eq!(result, "long", "1000s with 600s tier2 should be 'long'");
}

// ---------------------------------------------------------------------------
// Provenance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provenance_attach_produces_json() {
    let scp = Scp::new_in_memory_for_test();
    let result = scp
        .provenance_attach(
            "ctx-source".to_owned(),
            "persistent".to_owned(),
            "full".to_owned(),
            vec!["did:dht:z6MkAlice".to_owned(), "did:dht:z6MkBob".to_owned()],
            "ctx-target".to_owned(),
            "did:dht:z6MkActor".to_owned(),
            None,
        )
        .unwrap();

    assert!(!result.is_empty(), "Provenance JSON should be non-empty");
    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert!(parsed.is_object(), "Should be a JSON object");
}

#[tokio::test]
async fn provenance_attach_increments_chain_depth() {
    let scp = Scp::new_in_memory_for_test();
    let result = scp
        .provenance_attach(
            "ctx-source".to_owned(),
            "persistent".to_owned(),
            "full".to_owned(),
            vec!["did:dht:z6MkAlice".to_owned()],
            "ctx-target".to_owned(),
            "did:dht:z6MkActor".to_owned(),
            Some(2),
        )
        .unwrap();

    let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
    let depth = parsed["chain_depth"].as_u64().unwrap();
    assert_eq!(depth, 3, "Chain depth should increment from 2 to 3");
}

#[tokio::test]
async fn provenance_check_chain_depth_within_limit() {
    let _scp = Scp::new_in_memory_for_test();
    assert!(
        provenance_check_chain_depth(0, None),
        "Depth 0 should be within default limit"
    );
    assert!(
        provenance_check_chain_depth(3, None),
        "Depth 3 should be within default limit"
    );
    assert!(
        provenance_check_chain_depth(2, Some(5)),
        "Depth 2 should be within limit 5"
    );
    // At or beyond limit should fail
    assert!(
        !provenance_check_chain_depth(10, Some(3)),
        "Depth 10 should exceed limit 3"
    );
}

#[tokio::test]
async fn evaluate_provenance_quality_returns_score() {
    let _scp = Scp::new_in_memory_for_test();
    let score = evaluate_provenance_quality(
        Some("ctx-001".to_owned()),
        "persistent".to_owned(),
        "active".to_owned(),
        vec!["did:dht:z6MkAlice".to_owned()],
    )
    .unwrap();

    // Score should be a reasonable value (0-100 or similar range)
    assert!(
        score > 0,
        "Quality score should be positive for persistent context"
    );
}

#[tokio::test]
async fn evaluate_provenance_quality_rejects_invalid_source_type() {
    let _scp = Scp::new_in_memory_for_test();
    let result =
        evaluate_provenance_quality(None, "invalid_type".to_owned(), "active".to_owned(), vec![]);
    assert!(result.is_err(), "Invalid source type should be rejected");
}

// ---------------------------------------------------------------------------
// Local DID management
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_and_check_local_did() {
    let scp = Scp::new_in_memory_for_test();
    let did = "did:dht:z6MkLocalTest123".to_owned();
    scp.register_local_did(did.clone())
        .await
        .expect("register_local_did must succeed for a valid DID");
    assert!(
        scp.is_local_did(did).await,
        "Registered DID should be local"
    );
    assert!(
        !scp.is_local_did("did:dht:z6MkNonExistent".to_owned()).await,
        "Unregistered DID should not be local"
    );
}

// ---------------------------------------------------------------------------
// Shutdown ordering
// ---------------------------------------------------------------------------

// Phase D (#1695): `scp_shutdown` free function deleted. Per-instance
// shutdown now goes through `SCP.shutdown(timeout_millis)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scp_shutdown_zero_timeout_returns_immediately() {
    let scp = scp_ffi_uniffi::Scp::new_in_memory_for_test();
    scp.shutdown(0).await.expect("shutdown(0) must succeed");
}

// ---------------------------------------------------------------------------
// Multiple identities in same process
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multiple_identities_produce_distinct_dids() {
    let scp = Scp::new_in_memory_for_test();
    let id1 = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let id2 = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let id3 = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    assert_ne!(id1.did(), id2.did());
    assert_ne!(id2.did(), id3.did());
    assert_ne!(id1.did(), id3.did());
}

// ---------------------------------------------------------------------------
// Context with different governance models
// ---------------------------------------------------------------------------

/// Each of the four governance policies creates a context (spec 05
/// §5.13.3), and a `Threshold` policy with no signer is refused with a
/// validation error, never replaced by `SingleAdmin`.
#[tokio::test]
async fn context_create_with_all_governance_models() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let params = |governance: GovernancePolicy| ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec!["messages:read".to_owned(), "governance:vote".to_owned()],
        ceiling_policy: CeilingPolicy::Immutable,
        governance,
        memory_scope: MemoryScope::Ephemeral,
        ttl_seconds: 3600,
        promotable: false,
        min_protocol_version: 0,
        max_chain_depth: None,
        max_nesting_depth: None,
        session_cap: None,
        economic_policy: None,
        consequence_rules_json: None,
        allow_automatic_access_revocation: false,
        capability_requirements_json: None,
        pseudonym_rotation: None,
        epoch_retention: 1,
        outlet_registration_policy: scp_ffi_uniffi::OutletRegistrationPolicy { rules: Vec::new() },
        node_list_json: None,
    };

    for policy in [
        GovernancePolicy::SingleAdmin,
        GovernancePolicy::Threshold {
            signers: vec![identity.did()],
            threshold: 1,
            voting_window_secs: 86_400,
        },
        GovernancePolicy::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        GovernancePolicy::Unanimity {
            voting_window_secs: 172_800,
        },
    ] {
        let name = format!("{policy:?}");
        let created = scp
            .context_create(identity.clone(), params(policy))
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(created.state().unwrap(), "active", "{name}");
    }

    let refused = scp
        .context_create(
            identity.clone(),
            params(GovernancePolicy::Threshold {
                signers: Vec::new(),
                threshold: 1,
                voting_window_secs: 86_400,
            }),
        )
        .await;
    match refused {
        Err(ScpError::Validation { code, .. }) => assert_eq!(code, "SCP-VALID-7000"),
        Err(other) => panic!("expected a validation error, got {other:?}"),
        Ok(_) => panic!("a threshold policy with no signer was created"),
    }
}

#[tokio::test]
async fn context_create_with_all_memory_scopes() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();

    for scope in [
        MemoryScope::Ephemeral,
        MemoryScope::Summary,
        MemoryScope::Full,
    ] {
        let params = ContextParams {
            mode: ContextMode::Encrypted,
            ceiling: vec!["messages:read".to_owned()],
            ceiling_policy: CeilingPolicy::Immutable,
            governance: GovernancePolicy::SingleAdmin,
            memory_scope: scope,
            ttl_seconds: 3600,
            promotable: false,
            min_protocol_version: 0,
            max_chain_depth: None,
            max_nesting_depth: None,
            session_cap: None,
            economic_policy: None,
            consequence_rules_json: None,
            allow_automatic_access_revocation: false,
            capability_requirements_json: None,
            pseudonym_rotation: None,
            epoch_retention: 1,
            outlet_registration_policy: scp_ffi_uniffi::OutletRegistrationPolicy {
                rules: Vec::new(),
            },
            node_list_json: None,
        };
        let handle = scp.context_create(identity.clone(), params).await.unwrap();
        assert_eq!(handle.state().unwrap(), "active");
    }
}

// ---------------------------------------------------------------------------
// Error propagation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invalid_did_rejected_at_bridge_boundary() {
    let scp = Scp::new_in_memory_for_test();
    let identity = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(identity, default_encrypted_params())
        .await
        .unwrap();

    // An empty DID names no member, so this membership query answers
    // `false`. An earlier version bound that result to `_`, which passed even
    // when this bridge answered `true` for an empty DID.
    assert!(
        !scp.context_is_member(handle, String::new()).await,
        "an empty DID must never be reported as a member"
    );
}

// ---------------------------------------------------------------------------
// Transport operations (#620)
//
// `transport_disconnect` and `transport_status` require a live
// `TransportManager` returned from a successful `transport_connect`,
// which in turn requires a real relay endpoint. They are tested via
// the URL validation and error propagation paths below, plus the
// `TransportManager::status()` / `is_connected()` methods which are
// tested in the unit tests.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn transport_connect_rejects_plaintext_ws() {
    let scp = Scp::new_in_memory_for_test();
    // ws:// is not permitted from explicit source — only wss://
    let result = scp
        .transport_connect("ws://relay.example.com/scp/v1".to_owned())
        .await;
    assert!(
        result.is_err(),
        "ws:// should be rejected for explicit connections"
    );
}

#[tokio::test]
async fn transport_connect_rejects_invalid_url() {
    let scp = Scp::new_in_memory_for_test();
    // Empty URL should fail validation
    let result = scp.transport_connect(String::new()).await;
    assert!(result.is_err(), "Empty URL should be rejected");
}

#[tokio::test]
async fn transport_connect_returns_error_on_unreachable_relay() {
    let scp = Scp::new_in_memory_for_test();
    // Before #620, transport_connect returned connected=true without
    // establishing any WebSocket connection. Now it calls
    // NativeRelayAdapter::connect_sourced() and propagates connection
    // failures as ScpError::Transport.
    let result = scp
        .transport_connect("wss://127.0.0.1:1/nonexistent-scp-relay".to_owned())
        .await;
    assert!(
        result.is_err(),
        "Connecting to an unreachable relay must return an error, not a fictional success"
    );
}

// ---------------------------------------------------------------------------
// Signed context export — round-trip + tamper rejection (§23.16.8, ADR-050)
// ---------------------------------------------------------------------------

/// Self-export → close → self-import round-trip on the same instance.
///
/// This is the case the previous resolver-only verifying-key path could NOT
/// satisfy: an in-memory identity is never auto-published to the DHT, so the
/// `IdentityBackedDidResolver` cannot resolve its `creator_did`, and import
/// verification failed before the new local-custody-first path (§23.16.8
/// step 1) derived the verifying key directly from the creator's retained
/// `#active` custody key. The absence of this test is what hid the bug.
///
/// The load-bearing assertion: a *valid* export NEVER fails with the
/// signature-failure code `SCP-CTX-2093`. The verifying key resolves via local
/// custody (the creator is a local in-memory identity on this instance) before
/// any DID resolver is configured, so verification passes. Any *other*
/// lifecycle outcome on import (e.g. the "already exists" guard, since the
/// bridge close transitions an ephemeral handle rather than the manager's
/// stored handle) is acceptable — what matters is that signature verification
/// is reached and succeeds. Mirrors the `PyO3` reference round-trip test.
#[tokio::test]
async fn context_export_self_import_round_trip_succeeds() {
    let scp = Scp::new_in_memory_for_test();
    // In-memory identity — deliberately NOT published to any DID resolver, so
    // verification can ONLY succeed via the local-custody-first leg.
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .expect("identity_create");

    // full_capability_params() includes `context:close`, exercised by the
    // close step below.
    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .expect("context_create");
    let context_id = handle.context_id();

    // Export BEFORE close — export needs the live signing key on the handle.
    let exported = scp
        .context_export(handle.clone())
        .await
        .expect("context_export");

    scp.context_close(handle.clone(), alice.clone())
        .await
        .expect("context_close");

    // Self-import on the SAME instance. The creator's custody is in this
    // instance's registry, so the verifying key resolves via local custody
    // even though the DID was never published — exercising §23.16.8 step 1.
    // A valid signature MUST pass verification (no SCP-CTX-2093); a residual
    // lifecycle rejection is acceptable, a signature rejection is NOT.
    match scp.context_import(exported, alice).await {
        Ok(imported_id) => assert_eq!(
            imported_id, context_id,
            "imported context id must match the exported context id"
        ),
        Err(scp_ffi_uniffi::ScpError::Context { code, msg }) => assert_ne!(
            code, "SCP-CTX-2093",
            "valid export must not fail signature verification \
             (local-custody-first did not resolve the creator key): {msg}"
        ),
        Err(other) => panic!("unexpected non-context error on self-import: {other:?}"),
    }
}

/// A tampered export (signature corrupted after signing) MUST be rejected on
/// import with the dedicated `SCP-CTX-2093` code, NOT a generic context error
/// (§23.16.8 step 3). Run on the same instance so the creator key resolves and
/// verification actually executes — the rejection is a genuine signature
/// failure, not an unresolvable-key failure.
#[tokio::test]
async fn context_import_rejects_tampered_signature_with_2093() {
    let scp = Scp::new_in_memory_for_test();
    let alice = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .expect("identity_create");
    let handle = scp
        .context_create(alice.clone(), full_capability_params())
        .await
        .expect("context_create");

    let exported = scp
        .context_export(handle.clone())
        .await
        .expect("context_export");

    // Close so the slot is replaceable — otherwise import would short-circuit
    // on "already exists" AFTER the signature check, but we want the signature
    // check itself to be the rejection cause. (Signature verification runs
    // first in import_context, so this ordering is robust either way.)
    scp.context_close(handle.clone(), alice.clone())
        .await
        .expect("context_close");

    // Tamper: flip one bit of the Ed25519 snapshot signature. The snapshot
    // digest stays valid, so deserialization succeeds and the failure is a
    // genuine signature mismatch (SnapshotSignatureInvalid → SCP-CTX-2093),
    // not a structural/version error.
    let mut export = scp_core::context::export_import::deserialize_export(&exported)
        .expect("valid export must deserialize");
    export.snapshot_signature[0] ^= 0x01;
    let tampered = scp_core::context::export_import::serialize_export(&export)
        .expect("re-serialize tampered export");

    let err = scp
        .context_import(tampered, alice)
        .await
        .expect_err("tampered signature must be rejected");

    match err {
        scp_ffi_uniffi::ScpError::Context { ref code, .. } => assert_eq!(
            code, "SCP-CTX-2093",
            "tampered export must surface the dedicated signature-failure code"
        ),
        other => panic!("expected ScpError::Context with SCP-CTX-2093, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Broadcast key distribution — the requester's wrapping key (§5.14.2, §9.5)
// ---------------------------------------------------------------------------

fn broadcast_params() -> ContextParams {
    ContextParams {
        mode: ContextMode::Broadcast,
        ceiling: vec!["messages:read".to_owned()],
        memory_scope: MemoryScope::Full,
        ..default_encrypted_params()
    }
}

#[tokio::test]
async fn broadcast_key_request_requires_a_65_byte_p256_wrapping_key() {
    let scp = Scp::new_in_memory_for_test();
    let author = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let subscriber = scp
        .identity_create("in_memory".to_owned(), None)
        .await
        .unwrap();
    let handle = scp
        .context_create(author.clone(), broadcast_params())
        .await
        .unwrap();
    scp.broadcast_subscribe(Arc::clone(&handle), subscriber.did(), None)
        .await
        .unwrap();

    // A 32-byte key (the retired X25519 width), a 64-byte key (the point
    // without its 0x04 tag) and a 65-byte value off the curve are each a
    // validation error with SCP-VALID-7007.
    let mut off_curve = vec![0u8; 65];
    off_curve[0] = 0x04;
    for (case, key) in [
        ("32 bytes", vec![0x42; 32]),
        ("64 bytes", vec![0x42; 64]),
        ("off curve", off_curve),
    ] {
        match scp
            .broadcast_handle_key_request(Arc::clone(&handle), author.did(), subscriber.did(), key)
            .await
        {
            Err(ScpError::Validation { msg, code }) => {
                assert_eq!(code, "SCP-VALID-7007", "{case}");
                assert!(
                    msg.contains("must be a 65-byte uncompressed P-256 point"),
                    "{case}: {msg}"
                );
            }
            other => panic!("{case}: expected a validation error, got {other:?}"),
        }
    }

    // A valid point is accepted, and its secret opens the sealed key.
    let (public, secret) = scp_core::crypto::sender_keys::generate_wrapping_keypair();
    let sealed_json = scp
        .broadcast_handle_key_request(
            Arc::clone(&handle),
            author.did(),
            subscriber.did(),
            public.as_bytes().to_vec(),
        )
        .await
        .unwrap()
        .expect("a registered subscriber is granted the key");
    let key = scp_ffi_uniffi::bridge::broadcast_open_key(sealed_json, secret.to_vec()).unwrap();
    assert_eq!(key.len(), 32);
}
