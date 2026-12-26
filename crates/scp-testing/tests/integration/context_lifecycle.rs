#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! B4: Context lifecycle integration tests.
//!
//! Exercises `ContextHandle`, `ContextState` transitions, `ContextParams` defaults
//! and serialization, `TemplateId`/`template_params`, `MembershipState`,
//! `CapabilityCeiling`, builtin roles, TTL checking, nesting depth validation,
//! and ceiling intersection.

use std::collections::HashSet;
use std::time::Duration;

use scp_core::context::governance::GovernanceModelConfig;
use scp_core::context::nesting::ParentRef;
use scp_core::context::params::{CeilingPolicy, MemoryScope, PromotionPolicy};
use scp_core::context::{
    Capability, CapabilityCeiling, ContextError, ContextHandle, ContextMode, ContextParams,
    ContextState, MembershipState, TemplateId, builtin_admin, builtin_author, builtin_member,
    builtin_observer, builtin_subscriber, compute_ceiling_intersection, template_params,
    validate_child_ttl, validate_nesting_depth,
};

// ---------------------------------------------------------------------------
// 1. context_handle_creation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_handle_creation() {
    let params = ContextParams::for_test();
    let handle = ContextHandle::new(
        "ctx-b4-001".to_owned(),
        scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
    );

    assert_eq!(handle.context_id(), "ctx-b4-001");
    assert_eq!(handle.state(), ContextState::Creating);
    assert_eq!(handle.params().mode, ContextMode::Encrypted);
}

// ---------------------------------------------------------------------------
// 2. state_transitions_happy_path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_transitions_happy_path() {
    let handle = ContextHandle::new(
        "ctx-b4-002".to_owned(),
        scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
            .expect("genesis c"),
    );

    // Creating -> Active
    let new = handle.transition_to(&ContextState::Active).unwrap();
    assert_eq!(new, ContextState::Active);
    assert_eq!(handle.state(), ContextState::Active);

    // Active -> Closing
    let new = handle.transition_to(&ContextState::Closing).unwrap();
    assert_eq!(new, ContextState::Closing);
    assert_eq!(handle.state(), ContextState::Closing);

    // Closing -> Closed
    let new = handle.transition_to(&ContextState::Closed).unwrap();
    assert_eq!(new, ContextState::Closed);
    assert_eq!(handle.state(), ContextState::Closed);
}

// ---------------------------------------------------------------------------
// 3. state_transition_active_to_expired
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_transition_active_to_expired() {
    let handle = ContextHandle::new(
        "ctx-b4-003".to_owned(),
        scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
            .expect("genesis c"),
    );
    handle.transition_to(&ContextState::Active).unwrap();

    let new = handle.transition_to(&ContextState::Expired).unwrap();
    assert_eq!(new, ContextState::Expired);
    assert_eq!(handle.state(), ContextState::Expired);
}

// ---------------------------------------------------------------------------
// 4. invalid_state_transitions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invalid_state_transitions() {
    // Closed -> Active
    let handle = ContextHandle::new(
        "ctx-b4-004a".to_owned(),
        scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
            .expect("genesis c"),
    );
    handle.transition_to(&ContextState::Active).unwrap();
    handle.transition_to(&ContextState::Closing).unwrap();
    handle.transition_to(&ContextState::Closed).unwrap();

    let result = handle.transition_to(&ContextState::Active);
    assert!(result.is_err());
    assert!(
        matches!(
            result.unwrap_err(),
            ContextError::InvalidTransition {
                from: ContextState::Closed,
                to: ContextState::Active,
            }
        ),
        "Closed -> Active should return InvalidTransition"
    );
    assert_eq!(handle.state(), ContextState::Closed);

    // Expired -> Active
    let handle2 = ContextHandle::new(
        "ctx-b4-004b".to_owned(),
        scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
            .expect("genesis c"),
    );
    handle2.transition_to(&ContextState::Active).unwrap();
    handle2.transition_to(&ContextState::Expired).unwrap();

    let result2 = handle2.transition_to(&ContextState::Active);
    assert!(result2.is_err());
    assert!(
        matches!(
            result2.unwrap_err(),
            ContextError::InvalidTransition {
                from: ContextState::Expired,
                to: ContextState::Active,
            }
        ),
        "Expired -> Active should return InvalidTransition"
    );
    assert_eq!(handle2.state(), ContextState::Expired);
}

// ---------------------------------------------------------------------------
// 5. context_params_defaults
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_params_defaults() {
    let params = ContextParams::for_test();

    assert_eq!(params.mode, ContextMode::Encrypted);
    assert!(params.ceiling.is_empty());
    assert_eq!(params.ceiling_policy, CeilingPolicy::Immutable);
    assert_eq!(params.promotion_policy, PromotionPolicy::NoPromotion);
    assert!(params.roles.is_empty());
    assert!(params.outlets.is_empty());
    assert!(params.ttl.is_none());
    assert_eq!(params.memory_scope, MemoryScope::Ephemeral);
    assert_eq!(
        params.governance,
        GovernanceModelConfig::SingleAdmin {
            admin_did: scp_did::DID::from(ContextParams::TEST_ADMIN)
        }
    );
    assert!(params.template_id.is_none());
    assert!(params.economic_policy.is_none());
    assert!(params.projection_policy.is_none());
    assert!(!params.allow_automatic_access_revocation);
    assert!(params.max_chain_depth.is_none());
    assert!(params.participation_requirements.is_empty());
}

// ---------------------------------------------------------------------------
// 6. context_params_all_fields
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_params_all_fields() {
    let params = ContextParams {
        mode: ContextMode::Broadcast,
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCallAll,
            Capability::OutletRegister,
        ],
        ceiling_policy: CeilingPolicy::Governed,
        promotion_policy: PromotionPolicy::Promotable,
        roles: Vec::new(),
        outlets: Vec::new(),
        ttl: Some(Duration::from_hours(1)),
        memory_scope: MemoryScope::Full,
        governance: GovernanceModelConfig::SingleAdmin {
            admin_did: scp_did::DID::from("did:dht:z6MkCreator"),
        },
        template_id: Some(TemplateId::PublicBroadcast),
        economic_policy: None,
        metadata_visibility: scp_core::context::params::MetadataVisibilityPolicy::default(),
        projection_policy: None,
        max_chain_depth: Some(3),
        max_nesting_depth: None,
        session_cap: None,
        counterparty_policy: scp_core::provenance::CounterpartyPolicy::default(),
        participation_requirements: Vec::new(),
        capability_requirements: scp_core::trust::CapabilityRequirements::default(),
        min_protocol_version: None,
        consequence_rules: Vec::new(),
        allow_automatic_access_revocation: true,
        ..ContextParams::for_test()
    };

    assert_eq!(params.mode, ContextMode::Broadcast);
    assert_eq!(params.ceiling.len(), 4);
    assert_eq!(params.ceiling_policy, CeilingPolicy::Governed);
    assert_eq!(params.promotion_policy, PromotionPolicy::Promotable);
    assert_eq!(params.ttl, Some(Duration::from_hours(1)));
    assert_eq!(params.memory_scope, MemoryScope::Full);
    assert_eq!(params.template_id, Some(TemplateId::PublicBroadcast));
    assert!(params.allow_automatic_access_revocation);
    assert_eq!(params.max_chain_depth, Some(3));
}

// ---------------------------------------------------------------------------
// 7. context_params_backward_compat
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_params_backward_compat() {
    // JSON with only the required fields — new fields should deserialize to defaults
    let json = r#"{
        "mode": "Encrypted",
        "ceiling": [],
        "ceiling_policy": "Immutable",
        "promotion_policy": "NoPromotion",
        "roles": [],
        "outlets": [],
        "ttl": null,
        "memory_scope": "Ephemeral",
        "governance": {"SingleAdmin": {"admin_did": "did:dht:z6MkContextParamsCompat"}},
        "outlet_registration_policy": {"rules": []},
        "extensions": [],
        "stream_seal_idle_secs": 45,
        "stream_max_duration_secs": 900,
        "epoch_retention": 8,
        "context_metadata_key": "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
        "predecessor_root": null,
        "parents": [],
        "template_id": null
    }"#;

    let params: ContextParams = serde_json::from_str(json).unwrap();
    assert_eq!(params.mode, ContextMode::Encrypted);
    assert!(params.economic_policy.is_none());
    assert!(params.projection_policy.is_none());
    assert!(!params.allow_automatic_access_revocation);
    assert!(params.max_chain_depth.is_none());
    assert!(params.participation_requirements.is_empty());
}

// ---------------------------------------------------------------------------
// 8. all_template_ids
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_template_ids() {
    let templates = [
        TemplateId::BilateralEphemeral,
        TemplateId::BilateralPersistent,
        TemplateId::Coordination,
        TemplateId::GroupDiscussion,
        TemplateId::PublicBroadcast,
        TemplateId::GatedBroadcast,
        TemplateId::OutletInterfaceTemplate,
        TemplateId::PaidService,
        TemplateId::PaidBroadcast,
        TemplateId::HandleRegistry,
    ];

    for template in &templates {
        let params = template_params(
            template,
            &scp_did::DID::from("did:dht:z6MkCreator"),
            scp_protocol::context::ContextParams::TEST_EPOCH_RETENTION,
            scp_protocol::context::ContextParams::TEST_METADATA_KEY,
        );
        // template_id in the returned params should match the input
        assert_eq!(
            params.template_id.as_ref(),
            Some(template),
            "template_params should set template_id for {template:?}"
        );
        // ceiling should be non-empty (every template defines capabilities)
        assert!(
            !params.ceiling.is_empty(),
            "template {template:?} should have a non-empty ceiling"
        );
    }
}

// ---------------------------------------------------------------------------
// 9. membership_state_add_remove
// ---------------------------------------------------------------------------

#[tokio::test]
async fn membership_state_add_remove() {
    let mut state = MembershipState::new();
    assert_eq!(state.count(), 0);

    state.add_member("did:key:alice".into(), "admin".into(), vec![]);
    state.add_member("did:key:bob".into(), "member".into(), vec![]);
    assert_eq!(state.count(), 2);
    assert!(state.contains("did:key:alice"));
    assert!(state.contains("did:key:bob"));
    assert!(!state.contains("did:key:carol"));

    let mut engine =
        scp_protocol::context::governance::SingleAdminEngine::new(std::sync::Arc::new(|_, _| None));
    assert!(state.remove_member(&"did:key:alice".into(), &mut engine));
    assert_eq!(state.count(), 1);
    assert!(!state.contains("did:key:alice"));
    assert!(state.contains("did:key:bob"));

    // Removing non-existent returns false
    assert!(!state.remove_member(&"did:key:carol".into(), &mut engine));
}

// ---------------------------------------------------------------------------
// 10. membership_member_info
// ---------------------------------------------------------------------------

#[tokio::test]
async fn membership_member_info() {
    let mut state = MembershipState::new();
    state.add_member("did:key:alice".into(), "moderator".into(), vec![]);

    let info = state.get("did:key:alice").unwrap();
    assert_eq!(info.did, "did:key:alice");
    assert_eq!(info.role_name, "moderator");
    assert_eq!(info.sequence_number, 0);

    // Sequence number increments
    assert_eq!(state.next_sequence_number("did:key:alice"), Some(1));
    assert_eq!(state.next_sequence_number("did:key:alice"), Some(2));

    let info_after = state.get("did:key:alice").unwrap();
    assert_eq!(info_after.sequence_number, 2);
}

// ---------------------------------------------------------------------------
// 11. capability_ceiling_contains
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capability_ceiling_contains() {
    let ceiling = CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletCallAll,
    ]);

    assert!(ceiling.contains(&Capability::MessagesRead));
    assert!(ceiling.contains(&Capability::MessagesWrite));
    assert!(ceiling.contains(&Capability::OutletCallAll));

    // OutletCall("foo") is implicitly contained when OutletCallAll is present
    assert!(ceiling.contains(&Capability::OutletCall("foo".to_owned())));

    // Not in ceiling
    assert!(!ceiling.contains(&Capability::MemberInvite));
    assert!(!ceiling.contains(&Capability::ContextClose));
    assert!(!ceiling.contains(&Capability::GovernanceVote));
}

// ---------------------------------------------------------------------------
// 12. all_capability_variants
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_capability_variants() {
    let capabilities = vec![
        (Capability::MessagesRead, "messages:read"),
        (Capability::MessagesWrite, "messages:write"),
        (Capability::OutletCallAll, "outlet:call:*"),
        (Capability::OutletRegister, "outlet:register"),
        (Capability::MemberInvite, "member:invite"),
        (Capability::MemberRemove, "member:remove"),
        (Capability::RoleAssign, "role:assign"),
        (Capability::GovernancePropose, "governance:propose"),
        (Capability::GovernanceVote, "governance:vote"),
        (Capability::ContextClose, "context:close"),
        (Capability::ChildContextCreate, "context:child:create"),
        (Capability::OutletInterface, "outlet:interface"),
        (Capability::MediaVoice, "media:voice"),
        (Capability::MediaVideo, "media:video"),
        (Capability::MediaScreenShare, "media:screen_share"),
        (Capability::MemberBan, "member:ban"),
        (
            Capability::OutletCall("my-outlet".to_owned()),
            "outlet:call:my-outlet",
        ),
        (Capability::Custom("special".to_owned()), "special"),
    ];

    for (cap, expected_name) in &capabilities {
        assert_eq!(
            cap.name(),
            *expected_name,
            "Capability::name() mismatch for {cap:?}"
        );
    }

    // Verify Capability::new round-trips for well-known names
    assert_eq!(
        Capability::new("messages:read").expect("known capability"),
        Capability::MessagesRead
    );
    assert_eq!(
        Capability::new("context:close").expect("known capability"),
        Capability::ContextClose
    );
    assert_eq!(
        Capability::new("outlet:call:my-outlet").expect("known capability"),
        Capability::OutletCall("my-outlet".to_owned())
    );
    assert_eq!(
        Capability::new("unknown-cap").expect("known capability"),
        Capability::Custom("unknown-cap".to_owned())
    );
}

// ---------------------------------------------------------------------------
// 13. builtin_roles_capabilities
// ---------------------------------------------------------------------------

#[tokio::test]
async fn builtin_roles_capabilities() {
    let ceiling = CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::OutletCallAll,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::RoleAssign,
        Capability::GovernancePropose,
        Capability::GovernanceVote,
        Capability::ContextClose,
    ]);

    // Admin gets all ceiling capabilities
    let admin = builtin_admin(&ceiling);
    assert_eq!(admin.name, "admin");
    assert_eq!(
        admin.capabilities,
        ceiling
            .iter()
            .cloned()
            .collect::<std::collections::HashSet<_>>()
    );

    // Observer gets only MessagesRead
    let observer = builtin_observer(&ceiling);
    assert_eq!(observer.name, "observer");
    assert!(observer.capabilities.contains(&Capability::MessagesRead));
    assert!(!observer.capabilities.contains(&Capability::MessagesWrite));
    assert_eq!(observer.capabilities.len(), 1);

    // Member gets MessagesRead, MessagesWrite, OutletInvokeAll
    let member = builtin_member(&ceiling);
    assert_eq!(member.name, "member");
    assert!(member.capabilities.contains(&Capability::MessagesRead));
    assert!(member.capabilities.contains(&Capability::MessagesWrite));
    assert!(member.capabilities.contains(&Capability::OutletCallAll));
    assert_eq!(member.capabilities.len(), 3);

    // Broadcast roles
    let author = builtin_author(&ceiling);
    assert_eq!(author.name, "author");
    assert!(author.capabilities.contains(&Capability::MessagesWrite));
    assert!(author.capabilities.contains(&Capability::MessagesRead));

    let subscriber = builtin_subscriber(&ceiling);
    assert_eq!(subscriber.name, "subscriber");
    assert!(subscriber.capabilities.contains(&Capability::MessagesRead));
    assert!(!subscriber.capabilities.contains(&Capability::MessagesWrite));
}

// ---------------------------------------------------------------------------
// 16. nesting_depth_validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nesting_depth_validation() {
    // Unbounded by default (ADR-043) — any depth is valid with no limit.
    for depth in [0, 1, 3, 10, 100, u32::MAX] {
        assert!(
            validate_nesting_depth(depth, None).is_ok(),
            "depth {depth} should be valid when unbounded"
        );
    }

    // Context-configurable limit enforced.
    assert!(validate_nesting_depth(5, Some(5)).is_ok());
    let result = validate_nesting_depth(6, Some(5));
    assert!(result.is_err());

    // Depth 0 with Some(0) should fail (depth > max).
    // Actually 0 == 0, so depth 0 with max 0 is ok.
    assert!(validate_nesting_depth(0, Some(0)).is_ok());
    let result = validate_nesting_depth(1, Some(0));
    assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// 17. ceiling_intersection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ceiling_intersection() {
    use std::collections::BTreeSet;

    use scp_core::context::nesting::OnSeverPolicy;

    let parent_a = ParentRef {
        context_id: "parent-a".to_owned(),
        ceiling: CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletCallAll,
            Capability::ChildContextCreate,
        ]),
        governance_config: scp_core::context::nesting::ParentGovernanceConfig {
            can_close_child: true,
            can_evict_members: false,
            can_restrict_ceiling: false,
            requires_approval_for: BTreeSet::default(),
            on_sever: OnSeverPolicy::EvictUniqueMembers,
        },
        members: HashSet::from(["did:key:alice".into()]),
    };

    let parent_b = ParentRef {
        context_id: "parent-b".to_owned(),
        ceiling: CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::OutletCallAll,
            Capability::MemberInvite,
            Capability::ChildContextCreate,
        ]),
        governance_config: scp_core::context::nesting::ParentGovernanceConfig {
            can_close_child: false,
            can_evict_members: false,
            can_restrict_ceiling: false,
            requires_approval_for: BTreeSet::default(),
            on_sever: OnSeverPolicy::PreserveMembership,
        },
        members: HashSet::from(["did:key:alice".into()]),
    };

    let intersection = compute_ceiling_intersection(&[parent_a, parent_b]);

    // Only MessagesRead, OutletInvokeAll, and ChildContextCreate are in both
    assert!(intersection.contains(&Capability::MessagesRead));
    assert!(intersection.contains(&Capability::OutletCallAll));
    assert!(intersection.contains(&Capability::ChildContextCreate));

    // MessagesWrite is only in parent A, MemberInvite only in parent B
    assert!(!intersection.contains(&Capability::MessagesWrite));
    assert!(!intersection.contains(&Capability::MemberInvite));
}

// ---------------------------------------------------------------------------
// 18. child_ttl_validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn child_ttl_validation() {
    // Child TTL <= parent TTL: ok
    let result = validate_child_ttl(
        Some(Duration::from_hours(1)),
        &[Some(Duration::from_hours(2))],
    );
    assert!(result.is_ok());

    // Child TTL == parent TTL: ok
    let result = validate_child_ttl(
        Some(Duration::from_hours(1)),
        &[Some(Duration::from_hours(1))],
    );
    assert!(result.is_ok());

    // Child TTL > parent TTL: error
    let result = validate_child_ttl(
        Some(Duration::from_hours(2)),
        &[Some(Duration::from_hours(1))],
    );
    assert!(result.is_err());

    // Multiple parents: child must not exceed the minimum
    let result = validate_child_ttl(
        Some(Duration::from_secs(5000)),
        &[Some(Duration::from_hours(2)), Some(Duration::from_hours(1))],
    );
    assert!(result.is_err()); // 5000 > min(7200, 3600) = 3600

    // No parent has TTL: child with no TTL is ok
    let result = validate_child_ttl(None, &[None, None]);
    assert!(result.is_ok());
}

// ---------------------------------------------------------------------------
// 19. context_close_lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn context_close_lifecycle() {
    let handle = ContextHandle::new(
        "ctx-b4-019".to_owned(),
        scp_protocol::context::GenesisParams::encode(&ContextParams::for_test())
            .expect("genesis c"),
    );

    // Creating -> Active
    handle.transition_to(&ContextState::Active).unwrap();
    assert_eq!(handle.state(), ContextState::Active);

    // Active -> Closing
    handle.transition_to(&ContextState::Closing).unwrap();
    assert_eq!(handle.state(), ContextState::Closing);

    // Closing -> Closed
    handle.transition_to(&ContextState::Closed).unwrap();
    assert_eq!(handle.state(), ContextState::Closed);

    // Verify terminal: cannot go back to Active or Closing
    assert!(handle.transition_to(&ContextState::Active).is_err());
    assert!(handle.transition_to(&ContextState::Closing).is_err());
    assert!(handle.transition_to(&ContextState::Creating).is_err());
    assert_eq!(handle.state(), ContextState::Closed);
}
