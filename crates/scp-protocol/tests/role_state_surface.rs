//! Positive control for the `compile_fail` doctests on `ContextRoleState` and
//! `ContextRoleClassCParts` (`roles.rs`): code outside `scp-protocol` reads
//! roles, assignments, and signer grants through methods and writes them only
//! through the checked writers. `cargo nextest` does not run doctests, so this
//! integration test keeps the control in the default test run.

use scp_protocol::context::roles::{
    Capability, CapabilityCeiling, ContextRoleState, SIGNER_CAPABILITIES,
};

#[test]
fn outside_code_reads_and_writes_role_state_through_methods()
-> Result<(), Box<dyn std::error::Error>> {
    let clock = scp_clock::SystemClock;
    let mut state = ContextRoleState::new(
        "ctx-surface",
        "did:dht:creator",
        CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::GovernanceVote,
        ]),
        vec![],
        &clock,
    )?;
    state.members.insert("did:dht:alice".to_owned());
    state.system_assign_role("did:dht:alice", "member", &clock)?;
    state.grant_signer("did:dht:alice", &clock)?;

    assert!(state.role_definitions().any(|r| r.name == "member"));
    assert_eq!(
        state
            .assignment("did:dht:alice")
            .map(|a| a.role_name.as_str()),
        Some("member")
    );
    assert!(state.assignments().count() >= 2);
    assert!(
        state
            .signer_grant("did:dht:alice")
            .is_some_and(|g| g.contains(&Capability::GovernanceVote))
    );

    let parts = state.class_c_parts();
    assert!(parts.assignment("did:dht:alice").is_some());
    assert!(parts.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
    parts.members.insert("did:dht:bob".to_owned());

    state.revoke_signer_capabilities("did:dht:alice", &SIGNER_CAPABILITIES);
    assert!(!state.member_has_capability("did:dht:alice", &Capability::GovernanceVote));
    Ok(())
}
