#![allow(
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // ADR-049 commit 12c.2: lifecycle hoist inflates some test-path
    // futures past clippy's 16 KB stack budget.
    clippy::large_futures
)]
//! SCP-274: Full governance lifecycle integration test.
//!
//! Exercises the governance lifecycle through `ContextManager` for all four
//! governance models: `SingleAdmin`, Threshold, Majority, Unanimity.
//!
//! Covers all 15 acceptance criteria:
//! 1.  Context creation with each governance model
//! 2.  `SingleAdmin` auto-approve + auto-execute
//! 3.  Threshold: propose -> collect M approvals -> execute
//! 4.  Majority: propose -> collect majority votes -> execute
//! 5.  Unanimity: propose -> all approve -> execute
//! 6.  Rejected proposals do not execute
//! 7.  Expired proposals do not execute
//! 8.  All 8 governance event types
//! 9.  Governance bypass prevention
//! 10. 7+ `GovernanceAction` variants exercised
//! 11. `ExtendTtl` unanimity override in Threshold context
//! 12. `PromoteContext` unanimity override in Majority context
//! 13. Conflict detection and resolution
//! 14. Deadlock detection for Threshold model
//! 15. Checkpoint cosignature quorum for Threshold model

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ed25519_dalek::Signer;

use scp_did::DID;
use scp_protocol::context::builder::ContextCreationError;
use scp_protocol::context::governance::GovernanceEngineRawKey as _;
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::majority::MajorityVoteEngine;
use scp_protocol::context::governance::multisig::ThresholdEngine;
use scp_protocol::context::governance::unanimity::UnanimityEngine;
use scp_protocol::context::governance::{
    AccessScope, CheckpointAttestationStatus, CosignedCheckpoint, GovernanceAction,
    GovernanceContext, GovernanceEngine, GovernanceEvent, KeyResolver, ProposalStatus,
    SingleAdminEngine, VoteType, actions_conflict, sign_vote,
};
use scp_protocol::context::params::{Capability, ContextMode, ContextParams, MemoryScope};
use scp_protocol::context::{ContextError, ContextState};
use scp_runtime_core::context::actor::commands::{
    BroadcastBlockPayload, BroadcastCommand, SubscribeBroadcastPayload, UnsubscribeBroadcastPayload,
};
use scp_runtime_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_runtime_core::context::state::{GovernanceActionResult, ProposalOutcome};
use scp_runtime_core::context::supervisor::Supervisor;
use scp_runtime_core::crypto::mls::provider::NodeMlsFactory;
use scp_runtime_types::context::governance::timeout::{DeadlockCondition, DeadlockDetectionState};

// ---------------------------------------------------------------------------
// Mock providers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockTransport {
    connected: AtomicBool,
}

impl MockTransport {
    const fn connected() -> Self {
        Self {
            connected: AtomicBool::new(true),
        }
    }
}

#[async_trait::async_trait]
impl ContextTransportProvider for MockTransport {
    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }
    async fn publish_context(
        &self,
        _id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn delete_published(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn send_message(
        &self,
        _id: &[u8; 32],
        _encrypted_payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), ContextError> {
        Ok(())
    }
}

#[derive(Default)]
struct MockEventLog;

#[async_trait::async_trait]
impl ContextEventLogProvider for MockEventLog {
    fn event_log_entries(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError> {
        Ok(None)
    }

    async fn init_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn append_event(
        &self,
        _id: &[u8; 32],
        _event: scp_event_log::EventType,
        _actor_did: &str,
        _payload: scp_event_log::EventPayload,
        _timestamp_secs: u64,
    ) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn destroy_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Key helpers
// ---------------------------------------------------------------------------

fn did_to_seed(did: &DID) -> [u8; 32] {
    let mut s = [0u8; 32];
    let bytes = did.as_ref().as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        s[i % 32] ^= *b;
    }
    s
}

fn mock_key_resolver() -> KeyResolver {
    Arc::new(|did, _kid: scp_did::SigningKeyId| {
        let seed = did_to_seed(did);
        Some(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key())
    })
}

fn signing_key_for_did(did: &DID) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&did_to_seed(did))
}

// ---------------------------------------------------------------------------
// DID factories
// ---------------------------------------------------------------------------

fn alice() -> DID {
    DID::from("did:dht:z6MkAlice")
}
fn bob() -> DID {
    DID::from("did:dht:z6MkBob")
}
fn carol() -> DID {
    DID::from("did:dht:z6MkCarol")
}
fn dave() -> DID {
    DID::from("did:dht:z6MkDave")
}
fn eve() -> DID {
    DID::from("did:dht:z6MkEve")
}

// ---------------------------------------------------------------------------
// Manager factory
// ---------------------------------------------------------------------------

fn new_manager() -> std::sync::Arc<Supervisor> {
    // ADR-049 commit 12 — `ContextManager` is gone; tests construct a
    // `Supervisor` directly via `test_supervisor` and call the
    // passthrough methods (`is_member`, `list_proposals`, etc.) that
    // forward to the per-domain `*_helpers`.
    scp_runtime::test_supervisor(
        Arc::new(NodeMlsFactory::new(
            "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        Box::new(MockTransport::connected()),
        Box::new(MockEventLog),
        mock_key_resolver(),
    )
}

/// Standard ceiling that includes all governance-relevant capabilities.
fn governance_ceiling() -> Vec<Capability> {
    vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("messages:write").expect("known capability"),
        Capability::new("role:assign").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::new("governance:vote").expect("known capability"),
        Capability::new("context:close").expect("known capability"),
        Capability::MemberBan,
    ]
}

/// A custom role holding `governance:vote`: the voters of a `Majority` or
/// `Unanimity` context are the members holding that capability (spec 05
/// §5.13.3), so a test names its voters by giving them this role.
fn voter_role() -> scp_protocol::context::roles::RoleDefinition {
    let ceiling = scp_protocol::context::roles::CapabilityCeiling::new(governance_ceiling());
    scp_protocol::context::roles::RoleDefinition::new(
        "voter",
        std::collections::HashSet::from([
            Capability::new("messages:read").expect("known capability"),
            Capability::new("governance:vote").expect("known capability"),
        ]),
        &ceiling,
    )
    .expect("the voter role fits the governance ceiling")
}

/// Makes each of `voters` a member holding the [`voter_role`], so it votes.
async fn insert_voters(sup: &Supervisor, ctx_id: &str, voters: &[DID]) {
    for voter in voters {
        sup.test_insert_member(ctx_id, voter.clone(), "voter")
            .await
            .expect("insert a voter");
    }
}

// =========================================================================
// AC-1: Context creation with each governance model
// =========================================================================

#[tokio::test]
async fn ac1_create_single_admin_context() {
    let manager = new_manager();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context("ctx-single-admin".into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
}

#[tokio::test]
async fn ac1_create_threshold_context() {
    let manager = new_manager();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context("ctx-threshold".into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
}

#[tokio::test]
async fn ac1_create_majority_context() {
    let manager = new_manager();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context("ctx-majority".into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
}

#[tokio::test]
async fn ac1_create_unanimity_context() {
    let manager = new_manager();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Unanimity {
            voting_window_secs: 172_800,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context("ctx-unanimity".into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
}

// =========================================================================
// AC-2: SingleAdmin propose auto-approves and auto-executes
// =========================================================================

#[tokio::test]
async fn ac2_single_admin_auto_approve_and_execute() {
    let manager = new_manager();
    let ctx_id = "ctx-sa-auto";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk = signing_key_for_did(&alice());
    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "admin".into(),
    };

    let (proposal, events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk.clone()),
        )
        .await
        .unwrap();

    // SingleAdmin auto-approves.
    assert_eq!(proposal.status, ProposalStatus::Approved);

    // Events include ProposalCreated, VoteCast, and ProposalResolved.
    assert!(
        events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::ProposalCreated { .. })),
        "expected ProposalCreated event"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        )),
        "expected ProposalResolved(Approved) event"
    );
}

#[tokio::test]
async fn ac2_single_admin_checked_returns_execution_result() {
    let manager = new_manager();
    let ctx_id = "ctx-sa-checked";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk = signing_key_for_did(&alice());
    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "admin".into(),
    };

    let outcome: ProposalOutcome = manager
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            scp_protocol::context::governance::ProposalInput::try_from(action)
                .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk.clone()),
        )
        .await
        .unwrap();

    assert_eq!(outcome.status, ProposalStatus::Approved);
    assert!(
        outcome.execution_result.is_some(),
        "SingleAdmin should auto-execute"
    );
    assert!(matches!(
        outcome.execution_result.unwrap(),
        GovernanceActionResult::RoleChanged
    ));
}

// =========================================================================
// AC-3: Threshold — propose -> collect M approvals -> execute
// =========================================================================

#[tokio::test]
async fn ac3_threshold_propose_approve_execute() {
    let manager = new_manager();
    let ctx_id = "ctx-thresh-vote";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "member".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    // Alice proposes (auto-approves as first signer = 1/2 threshold).
    let (proposal, events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::ProposalCreated { .. })),
        "expected ProposalCreated"
    );

    // Bob approves -> threshold met (2/2), auto-executes.
    let sk_bob = signing_key_for_did(&bob());
    let (status, vote_events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
    assert!(
        vote_events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::VoteCast { .. })),
        "expected VoteCast event"
    );
    assert!(
        vote_events.iter().any(|e| matches!(
            e,
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        )),
        "expected ProposalResolved(Approved)"
    );
}

// =========================================================================
// AC-4: Majority — propose -> collect majority votes -> execute
// =========================================================================

#[tokio::test]
async fn ac4_majority_propose_approve_execute() {
    let manager = new_manager();
    let ctx_id = "ctx-majority-vote";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    // Alice proposes. In Majority model, proposing does NOT auto-approve.
    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Alice explicitly approves.
    let (status_after_alice, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &alice(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status_after_alice, ProposalStatus::Pending);

    // Bob approves -> 2/3 majority, should auto-execute.
    let sk_bob = signing_key_for_did(&bob());
    let (status, _events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
}

// =========================================================================
// §9.9.3 convergence: GovernanceActionExecuted leaf actor_did is
// the EXECUTOR (the quorum-crossing committing member), NOT the proposer.
//
// ADR-031 §8 ("executor DID") / §7.3.1 ("committing member") / ADR-051 §6.
// Every honest member stamps `initiator_did` (the committing voter) on its
// `GovernanceActionExecuted` leaf, so the same logical commit yields a
// byte-identical leaf actor_did — and therefore the same leaf hash and Merkle
// root — across all honest members. This drives the REAL native
// quorum-approval path through the `Supervisor` with a REAL
// `MerkleEventLogProvider`, then reads the landed leaf back out.
// =========================================================================

/// Like [`new_manager`] but wires a REAL `MerkleEventLogProvider` so the
/// durable `GovernanceActionExecuted` leaf is actually recorded and can be
/// queried via `Supervisor::event_log_entries`.
fn new_manager_with_real_event_log() -> std::sync::Arc<Supervisor> {
    use scp_runtime_core::context::providers::MerkleEventLogProvider;
    scp_runtime::test_supervisor(
        Arc::new(NodeMlsFactory::new(
            "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        Box::new(MockTransport::connected()),
        Box::new(MerkleEventLogProvider::new()),
        mock_key_resolver(),
    )
}

#[tokio::test]
async fn governance_action_executed_leaf_stamps_executor_not_proposer() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-majority-executor-leaf";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    // The action target is irrelevant to the leaf actor_did, which is the
    // EXECUTOR. `alice` is the sole member at this point (eligible_voters is
    // governance config, not membership), so target her role. The leaf actor
    // must still be the quorum-crossing voter `bob`, not `alice`.
    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Alice's own approval is #1 of quorum 2 — still Pending.
    let (status_after_alice, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &alice(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status_after_alice, ProposalStatus::Pending);

    // Bob's approval is #2 — crosses majority quorum and COMMITS the action.
    // Bob is therefore the executor (committing member), not alice.
    let sk_bob = signing_key_for_did(&bob());
    let (status, _events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);

    // Read the landed durable leaf back out of the real event log.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for an active context");
    let executed_leaf = entries
        .iter()
        .find(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted)
        .expect("GovernanceActionExecuted leaf must be present after quorum-crossing approval");

    assert_eq!(
        executed_leaf.actor_did.as_ref(),
        bob().as_ref(),
        "the GovernanceActionExecuted leaf actor_did MUST be the quorum-crossing executor (bob), \
         NOT the proposer (alice) — ADR-031 §8 executor DID; §9.9.3 convergence"
    );
    // Non-vacuity: alice (proposer) != bob (executor), so a proposer stamp
    // would be a distinct, divergent leaf actor_did.
    assert_ne!(
        executed_leaf.actor_did.as_ref(),
        alice().as_ref(),
        "stamping the proposer would diverge from the committing voter that every honest member stamps"
    );
}

// =========================================================================
// §9.9.3 ACCEPT-decision behavior: a quorum-crossing eligible voter
// who is NOT the proposer and holds no per-action capability still causes the
// action to execute and mint EXACTLY ONE GovernanceActionExecuted leaf.
//
// `execute_governance_action` performs NO per-member action-capability
// check (only status / context-id / replay / commit-fault). Gating on
// `member_has_capability(voter, action_cap)` at execute would make a
// vote-eligible-but-action-less voter mint 0 where the correct behavior is
// to mint 1. This test pins the mint-exactly-one behavior; the §9.9.3
// convergence requirement is that all honest members mint the identical leaf.
// =========================================================================
#[tokio::test]
async fn governance_quorum_voter_without_action_capability_mints_one_leaf() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-majority-voter-no-action-cap";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    // ChangeRole has NO native per-action ceiling gate; `role:assign` is in the
    // ceiling. `bob` is an eligible voter who is NOT a member and holds no
    // per-action capability of his own — yet his quorum-crossing vote commits
    // the action, because native does not check the committing member's
    // action capability at execute.
    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Alice's approval is #1 of quorum 2 — still Pending.
    let (status_after_alice, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &alice(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status_after_alice, ProposalStatus::Pending);

    // Bob's approval is #2 — crosses majority quorum and COMMITS the action.
    let sk_bob = signing_key_for_did(&bob());
    let (status, _events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);

    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for an active context");
    let executed = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted)
        .count();
    assert_eq!(
        executed, 1,
        "native MUST mint EXACTLY ONE GovernanceActionExecuted leaf for a quorum-crossing voter \
         lacking the action capability — the convergent target all honest members must produce (§9.9.3)"
    );
}

// =========================================================================
// §9.9.3 REJECT-decision behavior: an action whose required
// capability is NOT in the context ceiling is rejected, minting no
// GovernanceActionExecuted leaf. `RevokeAccess` is gated on `member:ban` in
// `execute_revoke`. With `member:ban` absent from the ceiling, the action
// is rejected — the convergent reject all honest members must produce (§9.9.3).
// =========================================================================
#[tokio::test]
async fn governance_out_of_ceiling_action_rejected_native() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-single-admin-out-of-ceiling";
    // Ceiling deliberately EXCLUDES `member:ban` (MemberBan).
    let ceiling = vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("messages:write").expect("known capability"),
        Capability::new("role:assign").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::new("governance:vote").expect("known capability"),
        Capability::new("context:close").expect("known capability"),
    ];
    let params = ContextParams {
        ceiling,
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // SingleAdmin auto-executes on propose, so the per-action ceiling gate is
    // reached synchronously and the propose call surfaces the rejection.
    let action = GovernanceAction::RevokeAccess {
        did: bob(),
        access: AccessScope::Both,
    };
    let sk_alice = signing_key_for_did(&alice());
    let result = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await;
    assert!(
        result.is_err(),
        "an out-of-ceiling RevokeAccess (member:ban not in ceiling) MUST be rejected by native — \
         the convergent reject decision all honest members must produce (§9.9.3; ADR-031 §8)"
    );

    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for an active context");
    let executed = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted)
        .count();
    assert_eq!(
        executed, 0,
        "a rejected out-of-ceiling action MUST mint ZERO GovernanceActionExecuted leaves on native"
    );
}

// =========================================================================
// §9.9.3 REJECT-decision behavior for `CreateChildContext`.
// Gated on `Capability::ChildContextCreate` in
// `execute_create_child_context` (`governance_helpers.rs`). With the capability
// absent from the ceiling, the action is rejected and mints ZERO leaves —
// pinning the convergent reject all honest members must produce. Executing this
// action ungated would be a §9.9.3 divergence and security gap.
// =========================================================================
#[tokio::test]
async fn governance_out_of_ceiling_create_child_context_rejected_native() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-single-admin-child-out-of-ceiling";
    // Ceiling deliberately EXCLUDES ChildContextCreate (context:child:create).
    let ceiling = vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("messages:write").expect("known capability"),
        Capability::new("role:assign").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::new("governance:vote").expect("known capability"),
        Capability::new("context:close").expect("known capability"),
    ];
    let params = ContextParams {
        ceiling,
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // The child lists this context and passes the propose-time params check,
    // so only the `ChildContextCreate` ceiling gate refuses it.
    let child = scp_protocol::context::ChildParams::for_test_child_of(
        ctx_id,
        vec![Capability::new("messages:read").expect("known capability")],
    )
    .expect("child params");
    let sk_alice = signing_key_for_did(&alice());
    let result = manager
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            scp_protocol::context::governance::ProposalInput::create_child_context(child),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await;
    assert!(
        matches!(
            result,
            Err(scp_protocol::context::ContextError::PermissionDenied(_))
        ),
        "{result:?}: an out-of-ceiling CreateChildContext (context:child:create not in ceiling) MUST be \
         rejected by native — the convergent reject all honest members must produce (§9.9.3; ADR-031 §8)"
    );

    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for an active context");
    let executed = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted)
        .count();
    assert_eq!(
        executed, 0,
        "a rejected out-of-ceiling CreateChildContext MUST mint ZERO GovernanceActionExecuted \
         leaves on native"
    );
}

// =========================================================================
// Spec 05 §5.13.2 item 2 (a): a checked propose of a child creation input
// reaches `execute_create_child_context` through the governance handler and
// the top-level dispatcher, which hands it the proposal's `child_params`.
// =========================================================================
#[tokio::test]
async fn create_child_context_executes_through_the_supervisor() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-single-admin-child-executes";
    let ceiling = vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::new("governance:vote").expect("known capability"),
        Capability::ChildContextCreate,
    ];
    let params = ContextParams {
        ceiling,
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    let child = scp_protocol::context::ChildParams::for_test_child_of(
        ctx_id,
        vec![Capability::new("messages:read").expect("known capability")],
    )
    .expect("child params");
    let outcome = manager
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            scp_protocol::context::governance::ProposalInput::create_child_context(child.clone()),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(signing_key_for_did(
                &alice(),
            )),
        )
        .await
        .expect("the child creation executes");
    assert_eq!(outcome.proposal.child_params(), Some(&child));
    assert!(
        matches!(
            outcome.execution_result,
            Some(scp_runtime_core::context::state::GovernanceActionResult::ChildContextCreated)
        ),
        "{:?}",
        outcome.execution_result
    );
    let entries = manager
        .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
        .unwrap()
        .expect("event log must exist for an active context");
    let created = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ChildContextCreated)
        .count();
    assert_eq!(created, 1, "one ChildContextCreated leaf");
}

// =========================================================================
// A parent's `governance:*` grants a child no `governance:vote`. The parent
// cannot hold the entry: creation validates its ceiling (spec 05 §5.3.1.1
// "No built-in-resource wildcard shadow"). A parent without
// `governance:vote` refuses, through `propose`, a child that asks for it.
// =========================================================================
#[tokio::test]
async fn create_child_context_parent_governance_wildcard_admits_no_vote() {
    let manager = new_manager_with_real_event_log();
    let base = vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::ChildContextCreate,
    ];
    let wildcard_id = "ctx-single-admin-governance-wildcard";
    let mut wildcard = base.clone();
    wildcard.push(Capability::Custom("governance:*".to_owned()));
    let refused = manager
        .create_context(
            wildcard_id.into(),
            ContextParams {
                ceiling: wildcard,
                governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
                ..ContextParams::for_test_by(&alice())
            },
            alice(),
            None,
            Vec::new(),
        )
        .await;
    assert!(
        refused.is_err(),
        "a parent ceiling holding governance:* is refused at creation: {refused:?}"
    );

    let ctx_id = "ctx-single-admin-child-asks-vote";
    manager
        .create_context(
            ctx_id.into(),
            ContextParams {
                ceiling: base,
                governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
                ..ContextParams::for_test_by(&alice())
            },
            alice(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();
    let child = scp_protocol::context::ChildParams::for_test_child_of(
        ctx_id,
        vec![Capability::GovernanceVote],
    )
    .expect("child params");
    let result = manager
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            scp_protocol::context::governance::ProposalInput::create_child_context(child),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(signing_key_for_did(
                &alice(),
            )),
        )
        .await;
    assert!(
        matches!(
            &result,
            Err(scp_protocol::context::ContextError::ChildCeilingExceedsParent { capabilities })
                if *capabilities == ["governance:vote"]
        ),
        "{result:?}"
    );
    assert!(
        manager.list_proposals(ctx_id).await.unwrap().is_empty(),
        "the parent refuses the child when it would record it, so no member votes on it"
    );
    let created = manager
        .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
        .unwrap()
        .expect("event log must exist for an active context")
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ChildContextCreated)
        .count();
    assert_eq!(
        created, 0,
        "a refused child writes no ChildContextCreated leaf"
    );
}

// =========================================================================
// Spec 05 §5.13.2 item 2 (a), §5.2.1 "Child context creation failure": a
// child proposal that passes the parent's checks when it is recorded and
// fails them when it would execute, because a `ModifyCeiling` narrowed the
// parent's ceiling meanwhile, is marked expired and leaves the approved set,
// and no leaf records it.
// =========================================================================
#[tokio::test]
async fn create_child_context_refused_at_execution_expires() {
    use scp_protocol::context::governance::ProposalInput;
    let h = EveryMember::new();
    let ctx_id = "ctx-threshold-child-expires";
    let mut ceiling = governance_ceiling();
    ceiling.push(Capability::ChildContextCreate);
    h.sup
        .create_context(
            ctx_id.into(),
            ContextParams {
                ceiling: ceiling.clone(),
                ceiling_policy: scp_protocol::context::params::CeilingPolicy::Governed,
                governance: GovernanceModelConfig::Threshold {
                    threshold: 2,
                    signers: vec![alice(), bob()],
                    voting_window_secs: 86_400,
                },
                ..ContextParams::for_test_by(&alice())
            },
            alice(),
            None,
            Vec::new(),
        )
        .await
        .expect("create the context");
    h.sup
        .test_insert_member(ctx_id, bob(), "member")
        .await
        .expect("insert Bob");
    let write = Capability::new("messages:write").expect("known capability");
    let child = scp_protocol::context::ChildParams::for_test_child_of(ctx_id, vec![write.clone()])
        .expect("child params");
    let child_id = h
        .sup
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            ProposalInput::create_child_context(child),
            &signer(&alice()),
        )
        .await
        .expect("the child is within the ceiling when it is recorded")
        .proposal
        .proposal_id;
    assert_eq!(h.status(ctx_id, &child_id).await, ProposalStatus::Pending);

    let narrowed: Vec<Capability> = ceiling.into_iter().filter(|c| *c != write).collect();
    let narrow_id = h
        .sup
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            ProposalInput::try_from(GovernanceAction::ModifyCeiling {
                new_ceiling: narrowed,
            })
            .expect("a plain action"),
            &signer(&alice()),
        )
        .await
        .expect("propose the narrowed ceiling")
        .proposal
        .proposal_id;
    assert_eq!(
        h.approve(ctx_id, &narrow_id, &bob()).await.ok(),
        Some(ProposalStatus::Approved),
        "the narrowed ceiling executes"
    );

    let refused = h.approve(ctx_id, &child_id, &bob()).await;
    assert!(
        matches!(
            &refused,
            Err(ContextError::ChildCeilingExceedsParent { capabilities })
                if *capabilities == [write.to_string()]
        ),
        "{refused:?}"
    );
    assert_eq!(h.status(ctx_id, &child_id).await, ProposalStatus::Expired);
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        !snapshot.approved_proposals.contains_key(&child_id),
        "the expired proposal leaves the approved set"
    );
    assert!(
        !snapshot.executed_proposals.contains(&child_id),
        "no replay marker"
    );
    let created = h
        .sup
        .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
        .expect("read the log")
        .expect("the log is loaded")
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ChildContextCreated)
        .count();
    assert_eq!(
        created, 0,
        "an expired child writes no ChildContextCreated leaf"
    );
    let again = h.execute(ctx_id, &child_id).await;
    assert!(
        matches!(&again, Err(ContextError::PermissionDenied(m)) if m.contains("status: Expired")),
        "{again:?}"
    );
}

// =========================================================================
// §9.9.3 REJECT-decision behavior for `EstablishOutletInterface`.
// Gated on `Capability::OutletInterface` in
// `execute_establish_outlet_interface` (`governance_helpers.rs`). With the
// capability absent from the ceiling, the action is rejected and mints ZERO
// leaves — pinning the convergent reject all honest members must produce.
// =========================================================================
#[tokio::test]
async fn governance_out_of_ceiling_establish_outlet_interface_rejected_native() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-single-admin-iface-out-of-ceiling";
    // Ceiling deliberately EXCLUDES OutletInterface (outlet:interface).
    let ceiling = vec![
        Capability::new("messages:read").expect("known capability"),
        Capability::new("messages:write").expect("known capability"),
        Capability::new("role:assign").expect("known capability"),
        Capability::new("governance:propose").expect("known capability"),
        Capability::new("governance:vote").expect("known capability"),
        Capability::new("context:close").expect("known capability"),
    ];
    let params = ContextParams {
        ceiling,
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let action: GovernanceAction = serde_json::from_value(serde_json::json!({
        "EstablishOutletInterface": {"interface": {
            "source_context": "ctx-src", "target_context": "ctx-tgt",
            "outlet_id": "outlet-1", "rate_limit": null, "per_caller_rate_limit": null,
            "approved_by_source": false, "approved_by_target": false,
            "outbound_policy": null, "inbound_policy": null
        }}
    }))
    .expect("EstablishOutletInterface action deserializes");

    let sk_alice = signing_key_for_did(&alice());
    let result = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await;
    assert!(
        result.is_err(),
        "an out-of-ceiling EstablishOutletInterface (outlet:interface not in ceiling) MUST be \
         rejected by native — the convergent reject all honest members must produce (§9.9.3; ADR-031 §8)"
    );

    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for an active context");
    let executed = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted)
        .count();
    assert_eq!(
        executed, 0,
        "a rejected out-of-ceiling EstablishOutletInterface MUST mint ZERO GovernanceActionExecuted \
         leaves on native"
    );
}

// =========================================================================
// AC-5: Unanimity — all members approve -> execute
// =========================================================================

#[tokio::test]
async fn ac5_unanimity_all_approve_execute() {
    let manager = new_manager();
    let ctx_id = "ctx-unanimity-vote";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Unanimity {
            voting_window_secs: 172_800,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    let action = GovernanceAction::CloseContext {
        reason: Some("test".into()),
    };
    let sk_alice = signing_key_for_did(&alice());

    // Alice proposes (counts as one approval).
    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Bob approves -> 2/3.
    let sk_bob = signing_key_for_did(&bob());
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Pending);

    // Carol approves -> 3/3, unanimity reached.
    let sk_carol = signing_key_for_did(&carol());
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &carol(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_carol.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
}

// =========================================================================
// AC-6: Rejected proposals do not execute
// =========================================================================

#[tokio::test]
async fn ac6_rejected_proposal_not_executed_unanimity() {
    let manager = new_manager();
    let ctx_id = "ctx-unanimity-reject";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Unanimity {
            voting_window_secs: 172_800,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // Bob rejects — unanimity broken, proposal rejected immediately.
    let sk_bob = signing_key_for_did(&bob());
    let (status, events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            false,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();

    assert!(matches!(status, ProposalStatus::Rejected { .. }));
    // Verify the rejection event is present.
    assert!(
        events.iter().any(|e| matches!(
            e,
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Rejected { .. },
                ..
            }
        )),
        "expected ProposalResolved(Rejected) event"
    );

    // Verify the proposal is in rejected state via get_proposal.
    let fetched = manager
        .get_proposal(ctx_id, &proposal.proposal_id)
        .await
        .unwrap();
    assert!(matches!(fetched.status, ProposalStatus::Rejected { .. }));
}

#[tokio::test]
async fn ac6_rejected_threshold_proposal() {
    let manager = new_manager();
    let ctx_id = "ctx-thresh-reject";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let sk_alice = signing_key_for_did(&alice());

    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // Bob and Carol reject -> 2 rejections, only 3 signers, threshold 2 impossible.
    let sk_bob = signing_key_for_did(&bob());
    let (status_bob, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            false,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();

    let sk_carol = signing_key_for_did(&carol());
    let (status_carol, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &carol(),
            false,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_carol.clone()),
        )
        .await
        .unwrap();

    // At least one of the rejections should trigger Rejected status.
    let final_status = if status_carol.is_terminal() {
        status_carol
    } else {
        status_bob
    };
    assert!(
        matches!(final_status, ProposalStatus::Rejected { .. }),
        "expected Rejected, got {final_status:?}"
    );
}

// =========================================================================
// AC-7: Expired proposals do not execute
// =========================================================================

#[tokio::test]
async fn ac7_expired_proposal_does_not_execute() {
    // Test expiry by directly using the engine with a GovernanceContext whose
    // `now` is past the voting deadline.
    let signers = vec![alice(), bob(), carol()];
    let mut engine = ThresholdEngine::new(300, mock_key_resolver()).unwrap();

    let now = 1_000_000;
    let ctx = GovernanceContext {
        quorum: scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
        context_id: "ctx-expire-test".into(),
        members: vec![
            (alice(), "admin".into()),
            (bob(), "admin".into()),
            (carol(), "admin".into()),
        ],
        current_epoch: Some(1),
        now,
    };

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _) = engine
        .propose(
            &alice(),
            GovernanceAction::ChangeRole {
                did: alice(),
                new_role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &ctx,
            &sk_alice,
        )
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Advance time past the 300-second voting deadline.
    let expired_ctx = GovernanceContext {
        now: now + 301,
        ..ctx.clone()
    };
    let (status, events) = engine.resolve(&proposal.proposal_id, &expired_ctx).unwrap();
    assert_eq!(status, ProposalStatus::Expired);
    assert!(
        events.iter().any(|e| matches!(
            e,
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Expired,
                ..
            }
        )),
        "expected ProposalResolved(Expired) event"
    );
}

// =========================================================================
// AC-8: All 8 governance event types appear
// =========================================================================

#[tokio::test]
async fn ac8_all_governance_event_types() {
    // 1. ProposalCreated — from any propose
    // 2. VoteCast — from any vote
    // 3. VoteWithdrawn — from withdraw
    // 4. ProposalResolved — from approval/rejection/expiry
    // 5. DeadlockRecovery — from ReconfigureGovernance
    // 6. ConflictDetected — from conflict detection
    // 7. ConflictResolved — from conflict resolution
    // These are tested individually below; here we verify the enum variants
    // can be constructed and pattern-matched.

    // ProposalCreated
    let event = GovernanceEvent::ProposalCreated {
        proposal_id: [0u8; 32],
        proposer_did: alice(),
        action: Box::new(GovernanceAction::CloseContext { reason: None }),
        voting_deadline: 1_000_300,
    };
    assert!(matches!(event, GovernanceEvent::ProposalCreated { .. }));

    // VoteCast
    let event = GovernanceEvent::VoteCast {
        proposal_id: [0u8; 32],
        voter_did: bob(),
        vote: VoteType::Approve,
    };
    assert!(matches!(event, GovernanceEvent::VoteCast { .. }));

    // VoteWithdrawn
    let event = GovernanceEvent::VoteWithdrawn {
        proposal_id: [0u8; 32],
        voter_did: bob(),
    };
    assert!(matches!(event, GovernanceEvent::VoteWithdrawn { .. }));

    // ProposalResolved
    let event = GovernanceEvent::ProposalResolved {
        proposal_id: [0u8; 32],
        status: ProposalStatus::Approved,
    };
    assert!(matches!(event, GovernanceEvent::ProposalResolved { .. }));

    // DeadlockRecovery
    use scp_protocol::context::governance::{DeadlockJustification, GovernanceReconfigAction};
    let event = GovernanceEvent::DeadlockRecovery {
        justification: DeadlockJustification {
            unavailable_dids: vec![carol()],
            missed_windows: vec![],
            detected_at: 1_000_000,
        },
        changes: vec![GovernanceReconfigAction::RemoveInactiveSigner { did: carol() }],
    };
    assert!(matches!(event, GovernanceEvent::DeadlockRecovery { .. }));

    // ConflictDetected
    let event = GovernanceEvent::ConflictDetected {
        proposal_a: [1u8; 32],
        proposal_b: [2u8; 32],
    };
    assert!(matches!(event, GovernanceEvent::ConflictDetected { .. }));

    // ConflictResolved
    let event = GovernanceEvent::ConflictResolved {
        winner_id: [1u8; 32],
        loser_id: [2u8; 32],
    };
    assert!(matches!(event, GovernanceEvent::ConflictResolved { .. }));
}

/// Verify that `VoteWithdrawn` events are produced by the manager's withdraw method.
#[tokio::test]
async fn ac8_vote_withdrawn_event_via_manager() {
    let manager = new_manager();
    let ctx_id = "ctx-withdraw-test";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: alice(),
                new_role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // Alice withdraws her own vote (auto-approval from propose).
    let status = manager
        .withdraw_governance_vote(ctx_id, &proposal.proposal_id, &alice())
        .await
        .unwrap();
    // After withdrawal, the proposal should still be pending (no approvals).
    assert!(status.is_pending());
}

// =========================================================================
// AC-9: Governance bypass prevention
// =========================================================================

#[tokio::test]
async fn ac9_non_admin_cannot_propose_in_single_admin() {
    let manager = new_manager();
    let ctx_id = "ctx-bypass-test";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Bob is not the admin; attempting to propose should fail.
    let sk_bob = signing_key_for_did(&bob());
    let result = manager
        .propose_governance_action(
            ctx_id,
            &bob(),
            GovernanceAction::CloseContext { reason: None }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await;
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        ContextError::GovernanceFailed(_)
    ));
}

#[tokio::test]
async fn ac9_checked_propose_requires_capability() {
    let manager = new_manager();
    let ctx_id = "ctx-bypass-checked";
    let params = ContextParams {
        // Deliberately omit governance:propose from ceiling to test permission denial.
        ceiling: vec![
            Capability::new("messages:read").expect("known capability"),
            Capability::new("messages:write").expect("known capability"),
        ],
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let result = manager
        .propose_governance_action_checked(
            ctx_id,
            &alice(),
            scp_protocol::context::governance::ProposalInput::try_from(
                GovernanceAction::CloseContext { reason: None },
            )
            .expect("not a CreateChildContext"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await;
    assert!(result.is_err());
    assert!(matches!(
        result.unwrap_err(),
        ContextError::PermissionDenied(_)
    ));
}

// =========================================================================
// AC-10: 7+ GovernanceAction variants exercised
// Variants: RemoveMember, ChangeRole, CloseContext, AddSigner,
//           ExtendTtl, Revoke, RestoreAccess
// =========================================================================

#[tokio::test]
async fn ac10_remove_member_action() {
    let manager = new_manager();
    let ctx_id = "ctx-remove-member";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // First add Bob so we can remove him.
    let sk_alice = signing_key_for_did(&alice());
    let (add_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add_proposal.status, ProposalStatus::Approved);

    // Now remove Bob.
    let (remove_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: Some("test removal".into()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(remove_proposal.status, ProposalStatus::Approved);
}

// -------------------------------------------------------------------------
// Member-removal clean teardown (spec §5.6.1): removing a member clears the
// removed DID's suspended_capabilities and read_exclusion_list, and a
// re-admitted same-DID member inherits no phantom suspension/exclusion.
// -------------------------------------------------------------------------

/// Helper: create a `SingleAdmin` context with alice as admin and add bob as a
/// member. Returns the supervisor and context id.
async fn ctx_with_alice_admin_bob_member(ctx_id: &str) -> std::sync::Arc<Supervisor> {
    // A real Merkle log: export signs the log's root, and a provider without
    // export support fails the export.
    ctx_with_alice_admin_bob_member_on(new_manager_with_real_event_log(), ctx_id).await
}

/// [`ctx_with_alice_admin_bob_member`] on a caller-chosen supervisor.
async fn ctx_with_alice_admin_bob_member_on(
    manager: std::sync::Arc<Supervisor>,
    ctx_id: &str,
) -> std::sync::Arc<Supervisor> {
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (add_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add_proposal.status, ProposalStatus::Approved);
    manager
}

#[tokio::test]
async fn execute_remove_member_clears_suspension() {
    let ctx_id = "ctx-remove-clears-suspension";
    let manager = ctx_with_alice_admin_bob_member(ctx_id).await;
    let sk_alice = signing_key_for_did(&alice());

    // Suspend a capability bob's `member` role grants.
    let (susp, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::SuspendCapability {
                did: bob(),
                capabilities: vec![Capability::new("messages:write").expect("known capability")],
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(susp.status, ProposalStatus::Approved);

    // Precondition: the suspension is present in role state.
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(
        rs.suspended_for(bob().as_ref()).is_some(),
        "bob should have a suspended_capabilities entry before removal"
    );

    // Remove bob.
    let (rm, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: Some("test".into()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(rm.status, ProposalStatus::Approved);

    // Postcondition: the suspension entry is gone (spec §5.6.1).
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(
        rs.suspended_for(bob().as_ref()).is_none(),
        "execute_remove_member MUST clear the removed member's suspended_capabilities (spec §5.6.1)"
    );
    assert!(!rs.members().contains(bob().as_ref()));
    assert!(rs.assignment(bob().as_ref()).is_none());
    assert!(rs.effective_capabilities(bob().as_ref()).is_empty());
}

#[tokio::test]
async fn execute_remove_member_clears_read_exclusion() {
    let ctx_id = "ctx-remove-clears-read-exclusion";
    let manager = ctx_with_alice_admin_bob_member(ctx_id).await;
    let sk_alice = signing_key_for_did(&alice());

    // Revoke bob's read access -> populates read_exclusion_list.
    let (rev, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: bob(),
                access: AccessScope::Read,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(rev.status, ProposalStatus::Approved);

    // Precondition: bob is in the read_exclusion_list (observed via export).
    let export = manager
        .export_context(
            ctx_id,
            alice(),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert!(
        export.snapshot.read_exclusion_list.contains(&bob()),
        "bob should be read-excluded before removal"
    );

    // Remove bob.
    let (rm, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: Some("test".into()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(rm.status, ProposalStatus::Approved);

    // Postcondition: bob's read-exclusion entry is gone (spec §5.6.1).
    let export = manager
        .export_context(
            ctx_id,
            alice(),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert!(
        !export.snapshot.read_exclusion_list.contains(&bob()),
        "execute_remove_member MUST drop the removed member's read_exclusion_list entry (spec §5.6.1)"
    );
}

#[tokio::test]
async fn execute_remove_then_readmit_regression() {
    // Core regression (spec §5.6.1): suspend a granted cap, remove, re-add the
    // SAME DID, and the re-admitted member must hold the capability their role
    // grants (no phantom suspension).
    let ctx_id = "ctx-remove-readmit-regression";
    let manager = ctx_with_alice_admin_bob_member(ctx_id).await;
    let sk_alice = signing_key_for_did(&alice());

    manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::SuspendCapability {
                did: bob(),
                capabilities: vec![Capability::new("messages:write").expect("known capability")],
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // During suspension bob is denied messages:write.
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(!rs.member_has_capability(
        bob().as_ref(),
        &Capability::new("messages:write").expect("known capability")
    ));

    // Remove.
    manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: Some("test".into()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // Re-add the SAME DID with the SAME role. The proposal ID is derived in part
    // from a seconds-granularity timestamp (compute_proposal_id), so advance the
    // wall clock past the original AddMember's second to avoid a benign
    // duplicate-proposal rejection (§5.9 replay protection) — this is a
    // test-harness clock artifact, not part of the behavior under test.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (re_add, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(re_add.status, ProposalStatus::Approved);

    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(
        rs.member_has_capability(
            bob().as_ref(),
            &Capability::new("messages:write").expect("known capability")
        ),
        "re-admitted same-DID member MUST hold the capability their role grants (spec §5.6.1)"
    );
}

#[tokio::test]
async fn leave_context_clears_suspension() {
    // Spec §5.6.1: a self-leave is also a clean teardown — a suspended member who
    // leaves must not leave a dangling suspended_capabilities entry behind.
    let ctx_id = "ctx-leave-clears-suspension";
    let manager = new_manager();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (add, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add.status, ProposalStatus::Approved);

    // Suspend a granted capability for bob.
    let (susp, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::SuspendCapability {
                did: bob(),
                capabilities: vec![Capability::new("messages:write").expect("known capability")],
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(susp.status, ProposalStatus::Approved);

    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(rs.suspended_for(bob().as_ref()).is_some());

    // Bob self-leaves.
    manager
        .leave_context(handle.context_id(), &bob(), &bob())
        .await
        .unwrap();

    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(
        rs.suspended_for(bob().as_ref()).is_none(),
        "leave_context MUST clear the departing member's suspended_capabilities (spec §5.6.1)"
    );
    assert!(!rs.members().contains(bob().as_ref()));
    assert!(rs.assignment(bob().as_ref()).is_none());
    assert!(rs.effective_capabilities(bob().as_ref()).is_empty());
}

#[tokio::test]
async fn ac10_change_role_action() {
    let manager = new_manager();
    let ctx_id = "ctx-change-role";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: alice(),
                new_role: "admin".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
}

#[tokio::test]
async fn ac10_close_context_action() {
    let manager = new_manager();
    let ctx_id = "ctx-close";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::CloseContext {
                reason: Some("done".into()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
}

#[tokio::test]
async fn ac10_add_signer_action() {
    let manager = new_manager();
    let ctx_id = "ctx-add-signer";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let sk_alice = signing_key_for_did(&alice());

    // Dave must be a member before being added as a signer.
    let (add_member_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: dave(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    // Threshold: Alice's proposal auto-counts as 1 approval. Need Bob for 2/2.
    let sk_bob = signing_key_for_did(&bob());
    let (add_status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &add_member_proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add_status, ProposalStatus::Approved);

    // Now add Dave as a signer.
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddSigner { did: dave() }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    // Threshold model: needs 2 approvals, Alice has 1.
    assert_eq!(proposal.status, ProposalStatus::Pending);

    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);

    // ADR-031 §6: Dave was admitted as a plain member and AddSigner put him
    // in the signer set, so he holds both signer capabilities, which the
    // ceiling contains.
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    let vote = Capability::new("governance:vote").expect("known capability");
    let propose = Capability::new("governance:propose").expect("known capability");
    assert!(rs.is_signer(dave().as_ref()));
    assert!(rs.member_has_capability(dave().as_ref(), &vote));
    assert!(rs.member_has_capability(dave().as_ref(), &propose));
}

/// ADR-031 §6: creation seeds the signer set from the genesis Threshold
/// model, so a creator it names is a signer from creation and a creator it
/// does not name is not.
#[tokio::test]
async fn threshold_creator_named_as_signer_is_in_signer_set_at_creation() {
    for (ctx_id, signers, expect_signer) in [
        ("ctx-creator-signer", vec![alice(), bob()], true),
        ("ctx-creator-not-signer", vec![bob(), carol()], false),
    ] {
        let manager = new_manager();
        let params = ContextParams {
            ceiling: governance_ceiling(),
            governance: GovernanceModelConfig::Threshold {
                threshold: 1,
                signers,
                voting_window_secs: 86_400,
            },
            ..ContextParams::for_test_by(&alice())
        };
        manager
            .create_context(ctx_id.into(), params, alice(), None, Vec::new())
            .await
            .unwrap();
        let rs = manager.get_role_state(ctx_id).await.unwrap();
        assert_eq!(rs.is_signer(alice().as_ref()), expect_signer, "{ctx_id}");
        assert!(
            rs.is_signer(bob().as_ref()),
            "{ctx_id}: bob is a genesis signer"
        );
    }
}

/// Spec 05 §5.3.2 step 8: creation builds the role state from the genesis
/// params, so a custom role the params define is defined in the created
/// context with exactly its capabilities, the signer set is the genesis
/// signer list, and the persisted record restores against the same params.
#[tokio::test]
async fn created_context_holds_genesis_custom_roles() {
    use scp_protocol::context::roles::{CapabilityCeiling, ContextRoleState, RoleDefinition};

    let manager = new_manager();
    let ctx_id = "ctx-genesis-custom-roles";
    let ceiling = governance_ceiling();
    let reviewer = RoleDefinition::new(
        "reviewer",
        [Capability::MessagesRead].into(),
        &CapabilityCeiling::new(ceiling.iter().cloned()),
    )
    .expect("the reviewer role is inside the ceiling");
    let params = ContextParams {
        ceiling,
        roles: vec![reviewer],
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice(), bob()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params.clone(), alice(), None, Vec::new())
        .await
        .unwrap();
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert_eq!(
        rs.role_definition("reviewer").map(|r| &r.capabilities),
        Some(&[Capability::MessagesRead].into()),
        "the genesis custom role is defined with exactly its capabilities"
    );
    assert_eq!(
        rs.signers().cloned().collect::<Vec<_>>(),
        vec![alice().0, bob().0],
        "the signer set is the genesis signer list"
    );
    let restored = ContextRoleState::from_record(rs.to_record(), ctx_id, 1, &params)
        .expect("the created role state restores against its genesis params");
    assert!(restored.role_definition("reviewer").is_some());
}

/// ADR-031 §6: a genesis Threshold signer who joins after creation through
/// `AddMember` holds the signer capabilities from admission; a plain member
/// does not.
#[tokio::test]
async fn threshold_signer_admitted_by_add_member_holds_signer_capabilities() {
    let manager = new_manager();
    let ctx_id = "ctx-admit-signer";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice(), bob()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    let sk_alice = signing_key_for_did(&alice());
    for did in [bob(), carol()] {
        let (proposal, _, _) = manager
            .propose_governance_action(
                ctx_id,
                &alice(),
                GovernanceAction::AddMember {
                    did,
                    role: "observer".into(),
                }
                .try_into()
                .expect("a plain action"),
                &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
            )
            .await
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Approved);
    }
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    let vote = Capability::new("governance:vote").expect("known capability");
    assert!(
        rs.member_has_capability(bob().as_ref(), &vote),
        "the observer role gives no vote; bob's place in the signer set does"
    );
    assert!(!rs.member_has_capability(carol().as_ref(), &vote));
    assert!(!rs.is_signer(carol().as_ref()));
}

/// Spec 05 §5.3.2 step 8: a Threshold model whose ceiling lacks
/// `governance:vote` names signers that could never vote, so creation is
/// refused with the signer-ceiling error.
#[tokio::test]
async fn threshold_creation_rejected_when_ceiling_lacks_governance_vote() {
    let manager = new_manager();
    let ceiling: Vec<Capability> = governance_ceiling()
        .into_iter()
        .filter(|c| *c != Capability::new("governance:vote").expect("known capability"))
        .collect();
    let params = ContextParams {
        ceiling,
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let err = manager
        .create_context("ctx-voteless".into(), params, alice(), None, Vec::new())
        .await
        .expect_err("a voteless Threshold context is refused");
    assert!(
        format!("{err:?}").contains("CeilingExcludesSignerCapability"),
        "{err:?}"
    );
    assert!(manager.get_role_state("ctx-voteless").await.is_none());
}

/// The TTL the every-member tests below give their contexts.
const TTL_SECS: u64 = 86_400;

/// The `TtlExtended` payloads in `ctx_id`'s event log.
fn ttl_extended_payloads(
    manager: &Supervisor,
    ctx_id: &str,
) -> Vec<scp_event_log::payload::TtlExtendedPayload> {
    manager
        .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
        .unwrap()
        .expect("an active context has an event log")
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::TtlExtended)
        .map(|e| scp_event_log::payload::decode_payload(&e.payload).expect("TtlExtended payload"))
        .collect()
}

#[tokio::test]
async fn ac10_extend_ttl_action() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-extend-ttl";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ttl: Some(std::time::Duration::from_secs(TTL_SECS)),
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ExtendTtl {
                additional_secs: 3600,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    // The only member's approval is every member's approval.
    assert_eq!(proposal.status, ProposalStatus::Approved);
    let extended = ttl_extended_payloads(&manager, ctx_id);
    assert_eq!(extended.len(), 1);
    assert_eq!(
        extended[0].new_deadline_unix - extended[0].old_deadline_unix,
        3600
    );
}

#[tokio::test]
async fn ac10_revoke_write_access_action() {
    let manager = new_manager();
    let ctx_id = "ctx-revoke-write";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Add Bob first.
    let sk_alice = signing_key_for_did(&alice());
    let _ = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    // Revoke Bob's write access.
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: bob(),
                access: AccessScope::Write,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
}

#[tokio::test]
async fn ac10_restore_write_access_action() {
    let manager = new_manager();
    let ctx_id = "ctx-restore-write";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Add Bob, revoke write, then restore write.
    let sk_alice = signing_key_for_did(&alice());
    let _ = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    let _ = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: bob(),
                access: AccessScope::Write,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RestoreAccess {
                did: bob(),
                capabilities: vec![Capability::MessagesWrite],
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
}

// =========================================================================
// AC-11: ExtendTtl unanimity override in Threshold context
// =========================================================================

#[tokio::test]
async fn ac11_extend_ttl_requires_unanimity_in_threshold() {
    // ExtendTtl executes only with every current member's approval, in every
    // model, Threshold included (spec 05 §5.10.1 step 2; spec 07 §7.3.1.1,
    // the approvals table): the model threshold of 2 does not execute it.
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-ttl-unanimity";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ttl: Some(std::time::Duration::from_secs(TTL_SECS)),
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ExtendTtl {
                additional_secs: 7200,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Bob's approval reaches the model threshold of 2; the proposal still
    // waits for Carol, a member, and nothing executes.
    let sk_bob = signing_key_for_did(&bob());
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Pending);
    assert!(ttl_extended_payloads(&manager, ctx_id).is_empty());

    // Carol's approval is accepted, and the extension executes.
    let sk_carol = signing_key_for_did(&carol());
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &carol(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_carol.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
    let extended = ttl_extended_payloads(&manager, ctx_id);
    assert_eq!(extended.len(), 1);
    assert_eq!(
        extended[0].new_deadline_unix - extended[0].old_deadline_unix,
        7200
    );
    assert_eq!(extended[0].proposal_id, proposal.proposal_id);
    let mut every_member = vec![alice().to_string(), bob().to_string(), carol().to_string()];
    every_member.sort_unstable();
    assert_eq!(extended[0].consenting_members, every_member);
}

// =========================================================================
// AC-12: PromoteContext unanimity override in Majority context
// =========================================================================

#[tokio::test]
async fn ac12_promote_context_requires_unanimity_in_majority() {
    use scp_protocol::context::params::PromotionPolicy;
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-promote-unanimity";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        promotion_policy: PromotionPolicy::Promotable,
        ttl: Some(std::time::Duration::from_secs(TTL_SECS)),
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    // Alice, Bob and Carol hold governance:vote, so they are the voters
    // (spec 05 §5.13.3) and every member.
    let sk_alice = signing_key_for_did(&alice());
    let sk_bob = signing_key_for_did(&bob());

    // Now propose PromoteContext: it waits for every member, the model's
    // majority of 2 included.
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::PromoteContext
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);

    // Bob's approval makes 2 of 3, a majority; the proposal still waits.
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Pending);
    let params = manager.context_params(ctx_id).await.expect("params");
    assert_eq!(params.ttl, Some(std::time::Duration::from_secs(TTL_SECS)));

    // Carol's approval completes every member's, and the promotion executes.
    let sk_carol = signing_key_for_did(&carol());
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &carol(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_carol.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
    let params = manager.context_params(ctx_id).await.expect("params");
    assert_eq!(params.ttl, None, "promotion clears the TTL");
    assert_eq!(
        params.memory_scope,
        scp_protocol::context::params::MemoryScope::Full
    );
}

// =========================================================================
// AC-13: Conflict detection and resolution
// =========================================================================

#[test]
fn ac13_actions_conflict_same_did_different_roles() {
    // Two ChangeRole proposals for the same DID with different roles should conflict.
    let action_a = GovernanceAction::ChangeRole {
        did: bob(),
        new_role: "admin".into(),
    };
    let action_b = GovernanceAction::ChangeRole {
        did: bob(),
        new_role: "member".into(),
    };
    assert!(
        actions_conflict(&action_a, &alice(), &action_b, &carol()),
        "competing ChangeRole for same DID should conflict"
    );
}

#[test]
fn ac13_actions_no_conflict_different_dids() {
    let action_a = GovernanceAction::ChangeRole {
        did: bob(),
        new_role: "admin".into(),
    };
    let action_b = GovernanceAction::ChangeRole {
        did: carol(),
        new_role: "member".into(),
    };
    assert!(
        !actions_conflict(&action_a, &alice(), &action_b, &alice()),
        "ChangeRole for different DIDs should not conflict"
    );
}

#[test]
fn ac13_actions_conflict_revoke_vs_restore_write() {
    let action_a = GovernanceAction::RevokeAccess {
        did: bob(),
        access: AccessScope::Both,
    };
    let action_b = GovernanceAction::RestoreAccess {
        did: bob(),
        capabilities: vec![Capability::MessagesWrite],
    };
    assert!(
        actions_conflict(&action_a, &alice(), &action_b, &carol()),
        "Revoke (write) vs RestoreAccess (write) for same DID should conflict"
    );
}

#[test]
fn ac13_actions_conflict_revoke_vs_restore_read() {
    let action_a = GovernanceAction::RevokeAccess {
        did: bob(),
        access: AccessScope::Write,
    };
    let action_b = GovernanceAction::RestoreAccess {
        did: bob(),
        capabilities: vec![Capability::MessagesRead],
    };
    assert!(
        actions_conflict(&action_a, &alice(), &action_b, &carol()),
        "Revoke (read) vs RestoreAccess (read) for same DID should conflict"
    );
}

#[test]
fn ac13_actions_conflict_remove_member_vs_change_role() {
    let action_a = GovernanceAction::RemoveMember {
        did: bob(),
        reason: None,
    };
    let action_b = GovernanceAction::ChangeRole {
        did: bob(),
        new_role: "admin".into(),
    };
    assert!(
        actions_conflict(&action_a, &alice(), &action_b, &carol()),
        "RemoveMember + ChangeRole for same DID should conflict"
    );
}

#[test]
fn ac13_actions_conflict_mutual_removal() {
    // Alice proposes removing Bob, Bob proposes removing Alice.
    let action_a = GovernanceAction::RemoveMember {
        did: bob(),
        reason: None,
    };
    let action_b = GovernanceAction::RemoveMember {
        did: alice(),
        reason: None,
    };
    assert!(
        actions_conflict(&action_a, &alice(), &action_b, &bob()),
        "mutual RemoveMember should conflict"
    );
}

// =========================================================================
// AC-14: Deadlock detection for Threshold model
// =========================================================================

#[test]
fn ac14_threshold_deadlock_insufficient_active_signers() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(300, mock_key_resolver()).unwrap();

    let now = 1_000_000;
    // Only Alice is an active member (bob and carol departed).
    let ctx = GovernanceContext {
        // Bob and Carol stay in the signer set but are no longer members.
        quorum: scp_protocol::context::governance::GovernanceRoster {
            signers,
            voting: vec![alice()],
            threshold: 2,
            ..scp_protocol::context::governance::GovernanceRoster::default()
        },
        context_id: "ctx-deadlock".into(),
        members: vec![(alice(), "admin".into())],
        current_epoch: Some(1),
        now,
    };

    let detection_state = DeadlockDetectionState::default();
    let conditions = detect_deadlock(&engine, &ctx, &detection_state);

    assert_eq!(conditions.len(), 1);
    match &conditions[0] {
        DeadlockCondition::ThresholdInsufficient {
            threshold,
            active_signers,
            unavailable,
        } => {
            assert_eq!(*threshold, 2);
            assert_eq!(*active_signers, 1);
            assert_eq!(unavailable.len(), 2);
            assert!(unavailable.contains(&bob()));
            assert!(unavailable.contains(&carol()));
        }
        other => panic!("expected ThresholdInsufficient, got {other:?}"),
    }
}

#[test]
fn ac14_no_deadlock_when_sufficient_signers() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(300, mock_key_resolver()).unwrap();

    let ctx = GovernanceContext {
        quorum: scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
        context_id: "ctx-no-deadlock".into(),
        members: vec![
            (alice(), "admin".into()),
            (bob(), "admin".into()),
            (carol(), "admin".into()),
        ],
        current_epoch: Some(1),
        now: 1_000_000,
    };

    let detection_state = DeadlockDetectionState::default();
    let conditions = detect_deadlock(&engine, &ctx, &detection_state);
    assert!(conditions.is_empty());
}

#[test]
fn ac14_majority_deadlock_unresponsive_voters() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let voters = vec![alice(), bob(), carol(), dave()];
    let engine = MajorityVoteEngine::new(300, 7500, mock_key_resolver()).unwrap();

    let now = 1_000_000;
    let ctx = GovernanceContext {
        quorum: scp_protocol::context::governance::GovernanceRoster::vote_holders(&voters),
        context_id: "ctx-majority-deadlock".into(),
        members: vec![
            (alice(), "member".into()),
            (bob(), "member".into()),
            (carol(), "member".into()),
            (dave(), "member".into()),
        ],
        current_epoch: Some(1),
        now,
    };

    let mut detection_state = DeadlockDetectionState::default();
    // Bob, Carol, and Dave all missed 3+ consecutive windows.
    detection_state.consecutive_missed_windows.insert(bob(), 3);
    detection_state
        .consecutive_missed_windows
        .insert(carol(), 4);
    detection_state.consecutive_missed_windows.insert(dave(), 5);

    let conditions = detect_deadlock(&engine, &ctx, &detection_state);
    assert_eq!(conditions.len(), 1);
    assert!(matches!(
        &conditions[0],
        DeadlockCondition::MajorityUnresponsive { .. }
    ));
}

#[test]
fn ac14_unanimity_deadlock_voter_offline_7_days() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let voters = vec![alice(), bob(), carol()];
    let engine = UnanimityEngine::new(300, mock_key_resolver()).unwrap();

    let now = 1_000_000;
    let ctx = GovernanceContext {
        quorum: scp_protocol::context::governance::GovernanceRoster::vote_holders(&voters),
        context_id: "ctx-unanimity-deadlock".into(),
        members: vec![
            (alice(), "member".into()),
            (bob(), "member".into()),
            (carol(), "member".into()),
        ],
        current_epoch: Some(1),
        now,
    };

    let mut detection_state = DeadlockDetectionState::default();
    detection_state.last_seen_active.insert(alice(), now);
    detection_state.last_seen_active.insert(carol(), now);
    // Bob offline for 8 days.
    detection_state
        .last_seen_active
        .insert(bob(), now - 8 * 24 * 60 * 60);

    let conditions = detect_deadlock(&engine, &ctx, &detection_state);
    assert_eq!(conditions.len(), 1);
    match &conditions[0] {
        DeadlockCondition::UnanimityOffline {
            offline_did,
            offline_duration_secs,
        } => {
            assert_eq!(*offline_did, bob());
            assert!(*offline_duration_secs >= 7 * 24 * 60 * 60);
        }
        other => panic!("expected UnanimityOffline, got {other:?}"),
    }
}

#[test]
fn ac14_single_admin_never_deadlocks() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let engine = SingleAdminEngine::new(mock_key_resolver());
    let ctx = GovernanceContext {
        quorum: scp_protocol::context::governance::GovernanceRoster::single_admin(alice()),
        context_id: "ctx-sa-deadlock".into(),
        members: vec![(alice(), "admin".into())],
        current_epoch: Some(1),
        now: 1_000_000,
    };
    let state = DeadlockDetectionState::default();
    let conditions = detect_deadlock(&engine, &ctx, &state);
    assert!(conditions.is_empty());
}

// =========================================================================
// AC-15: Checkpoint cosignature quorum for Threshold model
// =========================================================================

/// Helper: sign data with a DID-derived signing key.
fn sign_checkpoint(did: &DID, data: &[u8]) -> Vec<u8> {
    let sk = signing_key_for_did(did);
    sk.sign(data).to_bytes().to_vec()
}

#[test]
fn ac15_threshold_checkpoint_requirements() {
    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(86_400, mock_key_resolver()).unwrap();

    let (required, minimum) = engine.checkpoint_cosignature_requirements(
        &scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
    );
    assert_eq!(required, signers);
    assert_eq!(minimum, 2);
}

#[test]
fn ac15_threshold_checkpoint_fully_attested() {
    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(86_400, mock_key_resolver()).unwrap();

    let checkpoint_hash = [42u8; 32];
    let cosignatures = vec![
        CosignedCheckpoint {
            signer_did: alice(),
            signature: sign_checkpoint(&alice(), &checkpoint_hash),
        },
        CosignedCheckpoint {
            signer_did: bob(),
            signature: sign_checkpoint(&bob(), &checkpoint_hash),
        },
    ];

    let status = engine
        .validate_checkpoint_cosignatures(
            &scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
            &cosignatures,
            &checkpoint_hash,
        )
        .unwrap();
    assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
}

#[test]
fn ac15_threshold_checkpoint_partially_attested() {
    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(86_400, mock_key_resolver()).unwrap();

    let checkpoint_hash = [42u8; 32];
    // Only one cosignature when threshold is 2.
    let cosignatures = vec![CosignedCheckpoint {
        signer_did: alice(),
        signature: sign_checkpoint(&alice(), &checkpoint_hash),
    }];

    let status = engine
        .validate_checkpoint_cosignatures(
            &scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
            &cosignatures,
            &checkpoint_hash,
        )
        .unwrap();
    assert_eq!(status, CheckpointAttestationStatus::PartiallyAttested);
}

#[test]
fn ac15_threshold_checkpoint_invalid_signer_rejected() {
    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(86_400, mock_key_resolver()).unwrap();

    let checkpoint_hash = [42u8; 32];
    // Dave is not a signer.
    let cosignatures = vec![
        CosignedCheckpoint {
            signer_did: alice(),
            signature: sign_checkpoint(&alice(), &checkpoint_hash),
        },
        CosignedCheckpoint {
            signer_did: dave(),
            signature: sign_checkpoint(&dave(), &checkpoint_hash),
        },
    ];

    let result = engine.validate_checkpoint_cosignatures(
        &scp_protocol::context::governance::GovernanceRoster::all_members(&signers, 2),
        &cosignatures,
        &checkpoint_hash,
    );
    assert!(result.is_err());
}

#[test]
fn ac15_single_admin_no_cosignatures_needed() {
    let engine = SingleAdminEngine::new(mock_key_resolver());

    let (required, minimum) = engine.checkpoint_cosignature_requirements(
        &scp_protocol::context::governance::GovernanceRoster::default(),
    );
    assert!(required.is_empty());
    assert_eq!(minimum, 0);

    // Empty cosignatures should be FullyAttested.
    let checkpoint_hash = [42u8; 32];
    let status = engine
        .validate_checkpoint_cosignatures(
            &scp_protocol::context::governance::GovernanceRoster::default(),
            &[],
            &checkpoint_hash,
        )
        .unwrap();
    assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
}

#[test]
fn ac15_majority_checkpoint_requirements() {
    let voters = vec![alice(), bob(), carol(), dave(), eve()];
    let engine = MajorityVoteEngine::new(86_400, 5000, mock_key_resolver()).unwrap();

    let (required, minimum) = engine.checkpoint_cosignature_requirements(
        &scp_protocol::context::governance::GovernanceRoster::vote_holders(&voters),
    );
    assert_eq!(required, voters);
    // ceil(5/2) + 1 = 3 + 1 = 4? Let's verify: (5/2)+1 = 3
    // The existing unit tests say minimum_count == 3 for 5 voters.
    assert_eq!(minimum, 3);
}

#[test]
fn ac15_unanimity_checkpoint_requirements() {
    let voters = vec![alice(), bob(), carol()];
    let engine = UnanimityEngine::new(86_400, mock_key_resolver()).unwrap();

    let (required, minimum) = engine.checkpoint_cosignature_requirements(
        &scp_protocol::context::governance::GovernanceRoster::vote_holders(&voters),
    );
    assert_eq!(required, voters);
    assert_eq!(minimum, 3); // All voters required.
}

// =========================================================================
// Additional lifecycle tests: list_proposals, get_proposal
// =========================================================================

#[tokio::test]
async fn list_proposals_returns_all_proposals() {
    let manager = new_manager();
    let ctx_id = "ctx-list-proposals";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let sk_alice = signing_key_for_did(&alice());

    // Create two proposals.
    let (p1, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: alice(),
                new_role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    let (p2, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::CloseContext { reason: None }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();

    let proposals = manager.list_proposals(ctx_id).await.unwrap();
    assert!(proposals.len() >= 2);

    // Both proposal IDs should be retrievable.
    let fetched1 = manager.get_proposal(ctx_id, &p1.proposal_id).await.unwrap();
    assert_eq!(fetched1.proposal_id, p1.proposal_id);
    let fetched2 = manager.get_proposal(ctx_id, &p2.proposal_id).await.unwrap();
    assert_eq!(fetched2.proposal_id, p2.proposal_id);
}

// =========================================================================
// Full lifecycle: threshold propose -> vote -> execute -> verify
// =========================================================================

#[tokio::test]
async fn full_threshold_lifecycle_add_signer_then_change_role() {
    let manager = new_manager();
    let ctx_id = "ctx-full-lifecycle";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let sk_alice = signing_key_for_did(&alice());
    let sk_bob = signing_key_for_did(&bob());

    // Step 1: Add Dave as a member first.
    let (add_member_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: dave(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add_member_proposal.status, ProposalStatus::Pending);
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &add_member_proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);

    // Step 2: Add Dave as a signer.
    let (add_signer_proposal, events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddSigner { did: dave() }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(add_signer_proposal.status, ProposalStatus::Pending);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::ProposalCreated { .. }))
    );

    let (status, vote_events) = manager
        .vote_on_proposal(
            ctx_id,
            &add_signer_proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);
    assert!(
        vote_events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::VoteCast { .. }))
    );

    // Step 3: Change Alice's role.
    let (role_proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: alice(),
                new_role: "observer".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(role_proposal.status, ProposalStatus::Pending);

    let (final_status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &role_proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(final_status, ProposalStatus::Approved);
}

// =========================================================================
// Engine-level: sign_vote verification round-trip
// =========================================================================

#[test]
fn sign_vote_round_trip_verification() {
    let proposal_id = [99u8; 32];
    let sk = signing_key_for_did(&alice());
    let vote = sign_vote(
        &proposal_id,
        &VoteType::Approve,
        alice().as_ref(),
        1_000_000,
        &sk,
    )
    .unwrap();

    assert_eq!(vote.voter_did, alice());
    assert_eq!(vote.vote, VoteType::Approve);
    assert_eq!(vote.timestamp, 1_000_000);
    assert_eq!(vote.signature.len(), 64);

    // Verify with the matching verifying key.
    let vk = sk.verifying_key();
    scp_protocol::context::governance::verify_vote(&proposal_id, &vote, &vk).unwrap();
}

// =========================================================================
// Conflict detection via direct engine
// =========================================================================

#[test]
fn ac13_conflict_detection_via_engine_competing_change_role() {
    // Create two competing ChangeRole proposals and verify conflict detection
    // using the actions_conflict function.
    let target = bob();

    let action_admin = GovernanceAction::ChangeRole {
        did: target.clone(),
        new_role: "admin".into(),
    };
    let action_member = GovernanceAction::ChangeRole {
        did: target,
        new_role: "member".into(),
    };

    assert!(actions_conflict(
        &action_admin,
        &alice(),
        &action_member,
        &carol()
    ));
}

#[test]
fn ac13_no_conflict_unrelated_actions() {
    let action_a = GovernanceAction::ExtendTtl {
        additional_secs: 100,
    };
    let action_b = GovernanceAction::CloseContext { reason: None };
    assert!(!actions_conflict(&action_a, &alice(), &action_b, &bob()));
}

// =========================================================================
// Deadlock justification building
// =========================================================================

#[test]
fn ac14_deadlock_justification_from_conditions() {
    use scp_runtime_types::context::governance::timeout::detect_deadlock;

    let signers = vec![alice(), bob(), carol()];
    let engine = ThresholdEngine::new(300, mock_key_resolver()).unwrap();

    let ctx = GovernanceContext {
        // Bob and Carol stay in the signer set but are no longer members.
        quorum: scp_protocol::context::governance::GovernanceRoster {
            signers,
            voting: vec![alice()],
            threshold: 2,
            ..scp_protocol::context::governance::GovernanceRoster::default()
        },
        context_id: "ctx-justify".into(),
        members: vec![(alice(), "admin".into())],
        current_epoch: Some(1),
        now: 1_000_000,
    };

    let detection_state = DeadlockDetectionState::default();
    let conditions = detect_deadlock(&engine, &ctx, &detection_state);
    assert!(!conditions.is_empty());

    // Build justification from the conditions.
    let justification = scp_runtime_types::context::governance::timeout::build_justification(
        &conditions,
        1_000_000,
    );
    assert!(justification.unavailable_dids.contains(&bob()));
    assert!(justification.unavailable_dids.contains(&carol()));
    assert_eq!(justification.detected_at, 1_000_000);
}

// =========================================================================
// Multi-party governance lifecycle (F4 — PR #788)
//
// Demonstrates the full propose → vote → execute cycle with 3 members
// in a Threshold(2-of-3) context. Verifies:
//   1. Context creation with 3 signers
//   2. Alice proposes an AddMember action (auto-votes, 1/2 threshold)
//   3. Bob approves → threshold met, proposal auto-executes
//   4. The proposal is retrievable via `get_proposal` with Approved status
//   5. All proposals are listed via `list_proposals`
//   6. The added member appears in the membership list
// =========================================================================

#[tokio::test]
async fn multi_party_threshold_propose_approve_verify() {
    let manager = new_manager();
    let ctx_id = "ctx-multi-party-f4";

    // Create a Threshold(2-of-3) context with Alice, Bob, Carol as signers.
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    let _handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    // The genesis signers are members, so each can vote (ADR-031 §6).
    for signer in [bob(), carol()] {
        manager
            .test_insert_member(ctx_id, signer, "member")
            .await
            .unwrap();
    }

    let sk_alice = signing_key_for_did(&alice());
    let sk_bob = signing_key_for_did(&bob());

    // Step 1: Alice proposes adding Dave as a member.
    // In Threshold(2), the proposer auto-votes → 1/2 threshold, stays Pending.
    let (proposal, creation_events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: dave(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);
    assert!(
        creation_events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::ProposalCreated { .. })),
        "expected ProposalCreated event from proposal submission"
    );

    // Step 2: Bob approves → 2/2 threshold met, auto-executes.
    let (final_status, vote_events) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(final_status, ProposalStatus::Approved);
    assert!(
        vote_events
            .iter()
            .any(|e| matches!(e, GovernanceEvent::VoteCast { .. })),
        "expected VoteCast event from Bob's approval"
    );
    assert!(
        vote_events.iter().any(|e| matches!(
            e,
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        )),
        "expected ProposalResolved(Approved) after quorum"
    );

    // Step 3: Verify the proposal is retrievable and marked Approved.
    let fetched = manager
        .get_proposal(ctx_id, &proposal.proposal_id)
        .await
        .unwrap();
    assert_eq!(fetched.status, ProposalStatus::Approved);

    // Step 4: Verify list_proposals returns at least our proposal.
    let all_proposals = manager.list_proposals(ctx_id).await.unwrap();
    assert!(
        all_proposals
            .iter()
            .any(|p| p.proposal_id == proposal.proposal_id),
        "expected the proposal to appear in list_proposals"
    );

    // Step 5: Verify Dave was actually added as a member.
    assert!(
        manager.is_member(ctx_id, dave().as_ref()).await,
        "expected Dave to be a member after AddMember execution"
    );
}

// =========================================================================
// Direct-execute trust boundary (governance quorum-bypass fix)
//
// `GovernanceCommand::ExecuteGovernanceAction` carries ONLY a proposal id
// (plus an optional executor DID on the internal callers). The runtime
// resolves the authoritative proposal from the context actor's OWN
// quorum-validated governance engine via `engine.get_proposal(id)`; a caller
// cannot fabricate an `Approved` proposal or substitute an action. These KATs
// pin both halves of the boundary on the native runtime:
//   - FORGERY: an untracked id is rejected and applies no state change.
//   - GENUINE: a real quorum-approved action takes effect exactly once, and a
//     subsequent execute-by-id of the same id is replay-rejected.
// =========================================================================

/// Dispatch a direct execute-by-id through the actor mailbox, returning the
/// handler `Result`. Mirrors the FFI bridges' `ExecuteGovernanceAction`
/// dispatch (proposal id only — no caller-supplied proposal/action/status).
async fn dispatch_execute_by_id(
    manager: &std::sync::Arc<Supervisor>,
    ctx_id: &str,
    proposal_id: scp_protocol::context::governance::ProposalId,
) -> Result<GovernanceActionResult, ContextError> {
    use scp_runtime_core::context::actor::commands::{
        ExecuteGovernanceActionPayload, GovernanceCommand,
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = GovernanceCommand::ExecuteGovernanceAction {
        payload: Box::new(ExecuteGovernanceActionPayload {
            context_id: ctx_id.to_owned(),
            proposal_id,
        }),
        reply: tx,
    };
    manager.dispatch_governance_command(cmd).await.unwrap();
    rx.await.unwrap()
}

#[tokio::test]
async fn direct_execute_rejects_untracked_proposal_id() {
    let manager = new_manager();
    let ctx_id = "ctx-direct-forgery";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // A proposal id the engine never tracked.
    let fabricated = [0xABu8; 32];
    let err = dispatch_execute_by_id(&manager, ctx_id, fabricated)
        .await
        .expect_err("executing an untracked proposal id must be rejected");
    assert!(
        matches!(err, ContextError::PermissionDenied(_)),
        "untracked proposal must be PermissionDenied, got: {err:?}"
    );
    assert!(
        format!("{err}").contains("not tracked"),
        "rejection should name the untracked proposal: {err}"
    );
}

#[tokio::test]
async fn direct_execute_forgery_applies_no_state_change() {
    let manager = new_manager();
    let ctx_id = "ctx-direct-forgery-state";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let victim = DID("did:dht:z6MkForgeryVictimNeverAdded".to_owned());
    assert!(
        !manager.is_member(ctx_id, victim.as_ref()).await,
        "victim must not be a member before the forged execute"
    );

    // A fabricated id that, if the bridge trusted caller data, would have
    // carried an AddMember{victim}. The runtime has no caller action to apply.
    let fabricated = [0x11u8; 32];
    assert!(
        dispatch_execute_by_id(&manager, ctx_id, fabricated)
            .await
            .is_err(),
        "forged direct-execute must be rejected"
    );

    assert!(
        !manager.is_member(ctx_id, victim.as_ref()).await,
        "rejected forgery must not have added the victim as a member"
    );
}

#[tokio::test]
async fn direct_execute_of_genuine_proposal_runs_once_then_replay_rejected() {
    // A genuinely quorum-approved action takes effect exactly once. After the
    // quorum-crossing vote auto-executes it, a direct execute-by-id of the SAME
    // tracked proposal is replay-rejected — proving the by-id path resolves the
    // engine's real proposal and honours the `executed_proposals` replay guard.
    let manager = new_manager();
    let ctx_id = "ctx-direct-genuine";
    let params = ContextParams {
        roles: vec![voter_role()],
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    insert_voters(&manager, ctx_id, &[bob(), carol()]).await;

    let sk_alice = signing_key_for_did(&alice());
    let sk_bob = signing_key_for_did(&bob());

    // ChangeRole on the creator (a member) — reaches quorum at 2/3 and
    // auto-executes inline.
    let action = GovernanceAction::ChangeRole {
        did: alice(),
        new_role: "observer".into(),
    };
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &alice(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_bob.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        status,
        ProposalStatus::Approved,
        "genuine quorum must approve the proposal"
    );

    // The engine retains the approved proposal: by-id resolution finds it.
    let tracked = manager
        .get_proposal(ctx_id, &proposal.proposal_id)
        .await
        .expect("engine must retain the approved proposal");
    assert_eq!(tracked.status, ProposalStatus::Approved);

    // The action took effect exactly once (executed inline at quorum). A direct
    // execute-by-id of the same id is replay-rejected.
    let replay = dispatch_execute_by_id(&manager, ctx_id, proposal.proposal_id).await;
    let err = replay.expect_err("re-executing an already-executed proposal must be rejected");
    assert!(
        matches!(err, ContextError::PermissionDenied(_)),
        "replay must be PermissionDenied, got: {err:?}"
    );
    assert!(
        format!("{err}").contains("already been executed"),
        "replay rejection should name the executed proposal: {err}"
    );
}

// =========================================================================
// Issue #1847: GovernanceDeadlockRecovery event log append
//
// After a successful ReconfigureGovernance action the event log MUST contain
// BOTH a GovernanceReconfigured leaf (configuration change) AND a
// GovernanceDeadlockRecovery leaf (structured justification payload).
// The payload fields must match the DeadlockJustification supplied.
// =========================================================================

#[tokio::test]
async fn governance_deadlock_recovery_appends_both_event_leaves() {
    use scp_protocol::context::governance::{DeadlockJustification, GovernanceReconfigAction};

    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-deadlock-recovery-1847";

    // Threshold(1-of-2): alice's auto-vote on propose immediately crosses the
    // threshold so ReconfigureGovernance executes inline without a second voter.
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice(), bob()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    let justification = DeadlockJustification {
        unavailable_dids: vec![bob()],
        missed_windows: vec![(bob(), 5)],
        detected_at: 1_700_000_000,
    };
    let action = GovernanceAction::ReconfigureGovernance {
        changes: vec![GovernanceReconfigAction::RemoveInactiveSigner { did: bob() }],
        justification: justification.clone(),
    };
    let sk_alice = signing_key_for_did(&alice());

    // Proposal auto-executes (threshold=1, alice auto-votes).
    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        proposal.status,
        ProposalStatus::Approved,
        "threshold=1: proposer auto-vote must immediately approve and execute"
    );

    // Query the durable event log.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist for the active context");

    // --- Assert GovernanceReconfigured leaf is present ---
    assert!(
        entries
            .iter()
            .any(|e| e.event_type == scp_event_log::EventType::GovernanceReconfigured),
        "event log must contain a GovernanceReconfigured leaf after ReconfigureGovernance"
    );

    // --- Assert GovernanceDeadlockRecovery leaf is present ---
    let recovery_entry = entries
        .iter()
        .find(|e| e.event_type == scp_event_log::EventType::GovernanceDeadlockRecovery)
        .expect("event log must contain a GovernanceDeadlockRecovery leaf (issue #1847)");

    // --- Decode and verify the payload fields ---
    let payload: scp_event_log::payload::GovernanceDeadlockRecoveryPayload =
        scp_event_log::payload::decode_payload(&recovery_entry.payload)
            .expect("GovernanceDeadlockRecovery payload must decode successfully");

    let expected_unavailable: Vec<String> = justification
        .unavailable_dids
        .iter()
        .map(|d| d.0.clone())
        .collect();
    assert_eq!(
        payload.unavailable_dids, expected_unavailable,
        "payload.unavailable_dids must match justification.unavailable_dids"
    );
    let expected_missed_windows: Vec<(String, u32)> = justification
        .missed_windows
        .iter()
        .map(|(d, n)| (d.0.clone(), *n))
        .collect();
    assert_eq!(
        payload.missed_windows, expected_missed_windows,
        "payload.missed_windows must carry the full per-DID evidence from the justification"
    );
    assert_eq!(
        payload.detected_at, justification.detected_at,
        "payload.detected_at must match justification.detected_at"
    );

    // GovernanceReconfigured and GovernanceDeadlockRecovery must appear
    // sequentially: the recovery leaf must come after the reconfigured leaf.
    let reconfigured_seq = entries
        .iter()
        .find(|e| e.event_type == scp_event_log::EventType::GovernanceReconfigured)
        .map(|e| e.sequence)
        .unwrap();
    assert!(
        recovery_entry.sequence > reconfigured_seq,
        "GovernanceDeadlockRecovery (seq {}) must follow GovernanceReconfigured (seq {})",
        recovery_entry.sequence,
        reconfigured_seq
    );
}

// =========================================================================
// governance_logic.rs:156 / §9.9.3: execute_reconfigure_governance must
// emit EXACTLY 2 action-specific leaves (GovernanceReconfigured +
// GovernanceDeadlockRecovery), and checkpoint_events_since must advance by
// exactly one per durable leaf. The test reads the counter through the
// testing-gated `Supervisor::checkpoint_events_since` and compares its delta
// against the event-log delta (the proposal lifecycle emits one additional
// leaf, bringing the total delta to 3).
// =========================================================================

#[tokio::test]
async fn reconfigure_governance_bumps_checkpoint_counter_by_exactly_two() {
    use scp_protocol::context::governance::{DeadlockJustification, GovernanceReconfigAction};

    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-reconfig-counter-1847";

    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice(), bob()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Baseline: count leaves present before the ReconfigureGovernance execute.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let baseline_count = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    let justification = DeadlockJustification {
        unavailable_dids: vec![bob()],
        missed_windows: vec![(bob(), 3)],
        detected_at: 1_700_000_001,
    };
    let action = GovernanceAction::ReconfigureGovernance {
        changes: vec![GovernanceReconfigAction::RemoveInactiveSigner { did: bob() }],
        justification: justification.clone(),
    };
    let sk_alice = signing_key_for_did(&alice());

    // Proposal auto-executes (threshold=1, alice auto-votes).
    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        proposal.status,
        ProposalStatus::Approved,
        "threshold=1: proposer auto-vote must immediately approve and execute"
    );

    // Assert that EXACTLY ONE GovernanceReconfigured and ONE
    // GovernanceDeadlockRecovery leaf were emitted by execute_reconfigure_governance.
    // These are the two leaves that bump checkpoint_events_since by 2 (§9.9.3).
    // (The proposal lifecycle itself emits an additional leaf — that is expected
    // and verified by the total delta, NOT by this counter-specific assertion.)
    let after_entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after reconfigure");

    let reconfigured_count = after_entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceReconfigured)
        .count();
    let recovery_count = after_entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::GovernanceDeadlockRecovery)
        .count();

    assert_eq!(
        reconfigured_count, 1,
        "execute_reconfigure_governance must emit exactly 1 GovernanceReconfigured leaf \
         (checkpoint_events_since += 1 for this leaf, §9.9.3)"
    );
    assert_eq!(
        recovery_count, 1,
        "execute_reconfigure_governance must emit exactly 1 GovernanceDeadlockRecovery leaf \
         (checkpoint_events_since += 1 for this leaf, §9.9.3; total bump = 2)"
    );

    // Total delta = 3: GovernanceProposed (proposal lifecycle) +
    // GovernanceReconfigured + GovernanceDeadlockRecovery (action-specific).
    // This verifies no extra leaves sneak in from the execution path.
    assert_eq!(
        after_entries.len() - baseline_count,
        3,
        "total delta must be exactly 3 (1 proposal lifecycle leaf + 2 action-specific leaves)"
    );

    // §9.9.3: the counter must advance by exactly one per durable leaf. Before
    // the inline credit, execute_reconfigure_governance credited 1 for its 2
    // leaves; this read catches that under-count directly.
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (after_entries.len() - baseline_count) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

// =========================================================================
// §5.14.8 / §5.14.10: RotateContentKeys on a broadcast context must emit
// one ContentKeysRotated leaf AND one KeyEpochAdvance leaf per broadcast
// author.  Verifies the checkpoint counter fix (Bug 2 fast-follow #2218):
// each durable leaf bumps the counter once — a crash after the first but
// before the second append must not leave the counter under-counted.
// =========================================================================

#[tokio::test]
async fn rotate_content_keys_broadcast_kea_governance_integration() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-broadcast-rotate-kea";
    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: governance_ceiling(),
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Execute RotateContentKeys as SingleAdmin (auto-approve + auto-execute).
    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _events, result) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RotateContentKeys { reason: None }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    let _ = proposal;
    assert!(
        result.is_some(),
        "SingleAdmin must auto-execute RotateContentKeys"
    );

    // Verify event log: 1 ContentKeysRotated + 1 KeyEpochAdvance (alice is the sole author).
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist");

    let rotated_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ContentKeysRotated)
        .count();
    let kea_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();

    assert_eq!(
        rotated_count, 1,
        "exactly 1 ContentKeysRotated leaf must be emitted"
    );
    assert_eq!(
        kea_count, 1,
        "exactly 1 KeyEpochAdvance leaf per broadcast author (alice is sole author)"
    );
}

/// Verify that `execute_rotate_content_keys` emits one `KeyEpochAdvance` leaf
/// per registered broadcast author and that `checkpoint_events_since` accounts
/// for all of them.
///
/// This test extends the single-author variant above with a second author (bob)
/// seeded via `Supervisor::seed_broadcast_author`, then checks that
/// `RotateContentKeys` produces:
/// - exactly 1 `ContentKeysRotated` leaf, and
/// - exactly 2 `KeyEpochAdvance` leaves (one per author).
///
/// The total action-specific leaf delta (after subtracting `GovernanceProposed`)
/// must equal 1 + `num_authors` = 3, which is what `checkpoint_events_since`
/// should be incremented by.
#[tokio::test]
async fn rotate_content_keys_counter_multi_author() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-broadcast-rotate-counter-multi-author";
    let num_authors: usize = 2;
    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: governance_ceiling(),
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Add bob as a second broadcast author via the test-only seam.  This
    // mirrors the state that a real `RotateContentKeys` with a pre-existing
    // second author would produce.
    manager.seed_broadcast_author(ctx_id, bob()).await.unwrap();

    // Record the baseline event-log length before RotateContentKeys.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    // Execute RotateContentKeys as SingleAdmin (auto-approve + auto-execute).
    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _events, result) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RotateContentKeys { reason: None }
                .try_into()
                .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    let _ = proposal;
    assert!(
        result.is_some(),
        "SingleAdmin must auto-execute RotateContentKeys"
    );

    // Verify event-log leaf counts.
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist");

    let ckr_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ContentKeysRotated)
        .count();
    let kea_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();

    assert_eq!(ckr_count, 1, "exactly 1 ContentKeysRotated leaf");
    assert_eq!(
        kea_count, num_authors,
        "exactly 1 KeyEpochAdvance per broadcast author ({num_authors} authors)"
    );

    // Total action-specific leaves = 1 (ContentKeysRotated) + num_authors (KEA).
    // Subtract GovernanceProposed (always 1) from the delta to isolate execute
    // leaves — this mirrors the checkpoint_events_since increment.
    let total_delta = entries.len() - baseline;
    let governance_proposed = 1_usize;
    let action_specific_delta = total_delta - governance_proposed;
    assert_eq!(
        action_specific_delta,
        1 + num_authors,
        "checkpoint_events_since delta must be 1 + num_authors (ContentKeysRotated + KEA per author)"
    );

    // §9.9.3: the counter must advance by exactly one per durable leaf.
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

// =========================================================================
// §5.14.8 / §9.9.3: governance ban (execute_revoke) must bump
// checkpoint_events_since by 1 (AccessRevoked) + N (one KeyEpochAdvance per
// rotated broadcast author).  Two authors (alice + seeded bob); subscriber
// carol is banned; expected delta = 1 + 2 = 3.
// =========================================================================

/// Verify that `execute_revoke` on a broadcast context with N registered
/// authors bumps `checkpoint_events_since` by exactly 1 (for `AccessRevoked`)
/// + N (one `KeyEpochAdvance` per rotated author).
///
/// Two authors are registered: alice (auto-registered at context creation) and
/// bob (seeded via `Supervisor::seed_broadcast_author`). Carol is subscribed so
/// there is a subscriber to ban. Banning carol triggers `governance_ban_subscriber`,
/// which rotates BOTH authors' broadcast keys and emits 2 `KeyEpochAdvance`
/// leaves. The total action-specific leaf delta must
/// therefore be 1 + 2 = 3.
#[tokio::test]
async fn governance_ban_subscriber_bumps_counter_per_kea() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-ban-counter-per-kea";
    let num_authors: usize = 2;

    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Seed bob as a second broadcast author.
    manager.seed_broadcast_author(ctx_id, bob()).await.unwrap();

    // Subscribe carol so there is a subscriber to ban.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::SubscribeBroadcast {
        payload: Box::new(SubscribeBroadcastPayload {
            context_id: ctx_id.to_owned(),
            subscriber_did: carol(),
            ucan: None,
            timestamp: 1_700_000_000,
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch SubscribeBroadcast for carol");
    rx.await
        .expect("subscribe carol reply")
        .expect("subscribe carol succeeds");

    // Baseline: count leaves present before the ban.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    // Alice (SingleAdmin) bans carol with AccessScope::Both.  This auto-executes
    // execute_revoke, which calls governance_ban_subscriber and emits:
    //   - 1 AccessRevoked leaf (fail-closed)
    //   - N KeyEpochAdvance leaves, one per rotated author
    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _events, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: carol(),
                access: AccessScope::Both,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        proposal.status,
        ProposalStatus::Approved,
        "SingleAdmin RevokeAccess must auto-execute"
    );

    // Verify event-log leaf counts.
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after ban");

    let access_revoked_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::AccessRevoked)
        .count();
    let kea_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();

    assert_eq!(
        access_revoked_count, 1,
        "execute_revoke must emit exactly 1 AccessRevoked leaf"
    );
    assert_eq!(
        kea_count, num_authors,
        "execute_revoke must emit exactly 1 KeyEpochAdvance per rotated author ({num_authors} authors)"
    );

    // Total action-specific leaves = 1 (AccessRevoked) + num_authors (KEA).
    // Subtract GovernanceProposed (always 1) from the delta to isolate execute
    // leaves — this mirrors the checkpoint_events_since increment.
    let total_delta = entries.len() - baseline;
    let governance_proposed = 1_usize;
    let action_specific_delta = total_delta - governance_proposed;
    assert_eq!(
        action_specific_delta,
        1 + num_authors,
        "checkpoint_events_since delta must be 1 + num_authors (AccessRevoked + KEA per author)"
    );

    // §9.9.3: the counter must advance by exactly one per durable leaf.
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

// =========================================================================
// §5.14.8 / §9.9.3: block_broadcast_subscriber must bump
// checkpoint_events_since by exactly 2: 1 for the fail-closed MemberBlocked
// leaf + 1 for the best-effort KeyEpochAdvance leaf (always succeeds on the
// in-memory event log used in tests).
// =========================================================================

/// Verify that `block_broadcast_subscriber` bumps `checkpoint_events_since`
/// by exactly 2 (1 for `MemberBlocked` + 1 for `KeyEpochAdvance`) when the
/// in-memory event log always succeeds.
///
/// Alice (the author) blocks bob (the subscriber).  Both the fail-closed
/// `MemberBlocked` leaf and the best-effort `KeyEpochAdvance` leaf are
/// appended on every run (the in-memory log never fails), so the total leaf
/// delta must be exactly 2.
#[tokio::test]
async fn block_broadcast_subscriber_counter() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-block-counter-two";

    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Subscribe bob so there is a registered subscriber to block.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::SubscribeBroadcast {
        payload: Box::new(SubscribeBroadcastPayload {
            context_id: ctx_id.to_owned(),
            subscriber_did: bob(),
            ucan: None,
            timestamp: 1_700_000_000,
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch SubscribeBroadcast for bob");
    rx.await
        .expect("subscribe bob reply")
        .expect("subscribe bob succeeds");

    // Baseline: count leaves present before the block.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    // Alice blocks bob.  The handler appends MemberBlocked (fail-closed) then
    // KeyEpochAdvance (best-effort — always succeeds on in-memory log).
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::BlockBroadcastSubscriber {
        payload: Box::new(BroadcastBlockPayload {
            context_id: ctx_id.to_owned(),
            author_did: alice(),
            subscriber_did: bob(),
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch BlockBroadcastSubscriber");
    rx.await.expect("block reply").expect("block bob succeeds");

    // Verify event-log leaf counts — each leaf corresponds to one
    // checkpoint_events_since increment.
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after block");

    let total_delta = entries.len() - baseline;
    assert_eq!(
        total_delta, 2,
        "checkpoint_events_since delta must be exactly 2 \
         (1 MemberBlocked + 1 KeyEpochAdvance) after block_broadcast_subscriber"
    );

    // Verify the individual leaf types for clarity.
    let member_blocked_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::MemberBlocked)
        .count();
    let kea_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();
    assert_eq!(member_blocked_count, 1, "exactly 1 MemberBlocked leaf");
    assert_eq!(
        kea_count, 1,
        "exactly 1 KeyEpochAdvance leaf (best-effort KEA, in-memory log always succeeds)"
    );

    // §9.9.3: the counter must advance by exactly one per durable leaf.
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

// =========================================================================
// §5.14.10 / §9.9.3: unsubscribe_broadcast with rotate_keys=true must bump
// checkpoint_events_since by 1 (MemberLeft) + N (one KeyEpochAdvance per
// rotated broadcast author).  Two authors (alice + seeded bob); subscriber
// carol unsubscribes; expected delta = 1 + 2 = 3.
// =========================================================================

/// Verify that `unsubscribe_broadcast` with `rotate_keys = true` on a
/// broadcast context with N registered authors bumps
/// `checkpoint_events_since` by exactly 1 (for `MemberLeft`) + N (one
/// `KeyEpochAdvance` per rotated author).
///
/// Two authors are registered: alice (auto-registered at context creation)
/// and bob (seeded via `Supervisor::seed_broadcast_author`). Carol is
/// subscribed so there is a subscriber to unsubscribe. Carol's voluntary
/// unsubscribe with `rotate_keys = true` triggers key rotation for BOTH
/// authors, emitting 2 `KeyEpochAdvance` leaves plus 1 `MemberLeft` leaf.
/// The total leaf delta must therefore be 1 + 2 = 3.
#[tokio::test]
async fn unsubscribe_broadcast_counter_with_kea() {
    let manager = new_manager_with_real_event_log();
    let ctx_id = "ctx-unsub-counter-kea";
    let num_authors: usize = 2;

    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    // Seed bob as a second broadcast author.
    manager.seed_broadcast_author(ctx_id, bob()).await.unwrap();

    // Subscribe carol so there is a subscriber to unsubscribe.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::SubscribeBroadcast {
        payload: Box::new(SubscribeBroadcastPayload {
            context_id: ctx_id.to_owned(),
            subscriber_did: carol(),
            ucan: None,
            timestamp: 1_700_000_000,
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch SubscribeBroadcast for carol");
    rx.await
        .expect("subscribe carol reply")
        .expect("subscribe carol succeeds");

    // Baseline: count leaves present before the unsubscribe.
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_id);
    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    // Carol unsubscribes with rotate_keys=true.  The handler appends:
    //   - 1 MemberLeft leaf (fail-closed)
    //   - N KeyEpochAdvance leaves, one per rotated author (best-effort)
    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::UnsubscribeBroadcast {
        payload: Box::new(UnsubscribeBroadcastPayload {
            context_id: ctx_id.to_owned(),
            subscriber_did: carol(),
            rotate_keys: true,
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch UnsubscribeBroadcast for carol");
    rx.await
        .expect("unsubscribe carol reply")
        .expect("unsubscribe carol succeeds");

    // Verify event-log leaf counts — each leaf corresponds to one
    // checkpoint_events_since increment.
    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after unsubscribe");

    let member_left_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::MemberLeft)
        .count();
    let kea_count = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();

    assert_eq!(
        member_left_count, 1,
        "unsubscribe_broadcast must emit exactly 1 MemberLeft leaf"
    );
    assert_eq!(
        kea_count, num_authors,
        "unsubscribe_broadcast must emit exactly 1 KeyEpochAdvance per rotated author \
         ({num_authors} authors)"
    );

    // Total leaf delta = 1 (MemberLeft) + num_authors (KEA).
    // This mirrors the checkpoint_events_since increment.
    let total_delta = entries.len() - baseline;
    assert_eq!(
        total_delta,
        1 + num_authors,
        "checkpoint_events_since delta must be 1 + num_authors \
         (MemberLeft + KEA per author)"
    );

    // §9.9.3: the counter must advance by exactly one per durable leaf.
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

// =========================================================================
// KeyEpochAdvance append failure after a durable epoch advance.
//
// `execute_revoke` and `execute_rotate_content_keys` append their per-author
// `KeyEpochAdvance` leaves AFTER `commit_class_s_keep` has durably persisted
// the ban / every author's epoch advance and after the `AccessRevoked` /
// `ContentKeysRotated` leaf is durable. `execute_governance_action` removes
// the proposal's `executed_proposals` replay marker on every dispatch `Err`,
// and neither `governance_ban_subscriber` nor `rotate_all_author_keys` has
// an already-applied early return, so an `Err` from the KEA loop would let a
// retry of the same proposal advance every author's epoch a second time and
// append a second anchor leaf (§9.9.3 reads the log divergence as
// equivocation). The loop therefore logs the miss and continues.
//
// These tests inject a failure on the second `KeyEpochAdvance` append and
// assert: the proposal executes (`Ok`, `Approved`), exactly one anchor leaf
// lands, the author whose append succeeded has its leaf, and the checkpoint
// counter equals the durable-leaf delta (the failed leaf is not credited).
// On a `?`-propagating loop, `propose_governance_action` returns
// `Err(EventLogFailed)` and the first assertion fails.
// =========================================================================

/// A `ContextEventLogProvider` that delegates to a real
/// `MerkleEventLogProvider` and fails the `fail_on_nth` (1-based)
/// `KeyEpochAdvance` append it sees. Every other event type appends normally.
struct FailNthKeaEventLog {
    inner: scp_runtime_core::context::providers::MerkleEventLogProvider,
    kea_appends_seen: AtomicUsize,
    fail_on_nth: usize,
}

#[async_trait::async_trait]
impl ContextEventLogProvider for FailNthKeaEventLog {
    async fn init_event_log(&self, id: &[u8; 32]) -> Result<(), ContextCreationError> {
        self.inner.init_event_log(id).await
    }
    async fn append_event(
        &self,
        id: &[u8; 32],
        event_type: scp_event_log::EventType,
        actor_did: &str,
        payload: scp_event_log::EventPayload,
        timestamp_secs: u64,
    ) -> Result<(), ContextCreationError> {
        if event_type == scp_event_log::EventType::KeyEpochAdvance {
            let n = self.kea_appends_seen.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.fail_on_nth {
                return Err(ContextCreationError::EventLogFailed(format!(
                    "injected failure on KeyEpochAdvance append #{n}"
                )));
            }
        }
        self.inner
            .append_event(id, event_type, actor_did, payload, timestamp_secs)
            .await
    }
    async fn destroy_event_log(&self, id: &[u8; 32]) -> Result<(), ContextCreationError> {
        self.inner.destroy_event_log(id).await
    }
    fn event_log_entries(
        &self,
        id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, ContextError> {
        self.inner.event_log_entries(id)
    }
}

/// Like [`new_manager_with_real_event_log`] but the event log fails the
/// `fail_on_nth` `KeyEpochAdvance` append.
fn new_manager_with_failing_kea_event_log(fail_on_nth: usize) -> std::sync::Arc<Supervisor> {
    use scp_runtime_core::context::providers::MerkleEventLogProvider;
    scp_runtime::test_supervisor(
        Arc::new(NodeMlsFactory::new(
            "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        Box::new(MockTransport::connected()),
        Box::new(FailNthKeaEventLog {
            inner: MerkleEventLogProvider::new(),
            kea_appends_seen: AtomicUsize::new(0),
            fail_on_nth,
        }),
        mock_key_resolver(),
    )
}

/// Creates a two-author broadcast context (alice + seeded bob) with carol
/// subscribed, and returns the context id bytes.
async fn two_author_broadcast_with_subscriber(manager: &Arc<Supervisor>, ctx_id: &str) -> [u8; 32] {
    let params = ContextParams {
        mode: ContextMode::Broadcast,
        memory_scope: MemoryScope::Full,
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    manager.seed_broadcast_author(ctx_id, bob()).await.unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();
    let cmd = BroadcastCommand::SubscribeBroadcast {
        payload: Box::new(SubscribeBroadcastPayload {
            context_id: ctx_id.to_owned(),
            subscriber_did: carol(),
            ucan: None,
            timestamp: 1_700_000_000,
        }),
        reply: tx,
    };
    manager
        .dispatch_broadcast_command(cmd)
        .await
        .expect("dispatch SubscribeBroadcast for carol");
    rx.await
        .expect("subscribe carol reply")
        .expect("subscribe carol succeeds");
    scp_protocol::context::context_id_bytes(ctx_id)
}

#[tokio::test]
async fn revoke_kea_append_failure_after_durable_ban_does_not_fail_the_proposal() {
    let manager = new_manager_with_failing_kea_event_log(2);
    let ctx_id = "ctx-ban-kea-append-failure";
    let ctx_bytes = two_author_broadcast_with_subscriber(&manager, ctx_id).await;

    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _events, result) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: carol(),
                access: AccessScope::Both,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .expect(
            "a KeyEpochAdvance append failure after the durable ban must not fail the proposal",
        );
    assert_eq!(proposal.status, ProposalStatus::Approved);
    assert!(
        result.is_some(),
        "SingleAdmin RevokeAccess must auto-execute"
    );

    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after ban");
    let access_revoked = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::AccessRevoked)
        .count();
    let kea = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();
    assert_eq!(access_revoked, 1, "the ban executed exactly once");
    assert_eq!(
        kea, 1,
        "the first author's KeyEpochAdvance landed; the injected failure dropped the second"
    );
    // GovernanceProposed + AccessRevoked + 1 KeyEpochAdvance.
    assert_eq!(entries.len() - baseline, 3);

    // The failed leaf was never durable, so it is not credited (§9.9.3).
    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

#[tokio::test]
async fn rotate_content_keys_kea_append_failure_after_durable_advance_does_not_fail_the_proposal() {
    let manager = new_manager_with_failing_kea_event_log(2);
    let ctx_id = "ctx-rotate-kea-append-failure";
    let ctx_bytes = two_author_broadcast_with_subscriber(&manager, ctx_id).await;

    let baseline = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist")
        .len();
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    let sk_alice = signing_key_for_did(&alice());
    let (proposal, _events, result) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RotateContentKeys { reason: None }.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .expect(
            "a KeyEpochAdvance append failure after the durable rotation must not fail the proposal",
        );
    assert_eq!(proposal.status, ProposalStatus::Approved);
    assert!(
        result.is_some(),
        "SingleAdmin RotateContentKeys must auto-execute"
    );

    let entries = manager
        .event_log_entries(&ctx_bytes)
        .unwrap()
        .expect("event log must exist after rotation");
    let rotated = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::ContentKeysRotated)
        .count();
    let kea = entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();
    assert_eq!(rotated, 1, "the rotation executed exactly once");
    assert_eq!(
        kea, 1,
        "the first author's KeyEpochAdvance landed; the injected failure dropped the second"
    );
    // GovernanceProposed + ContentKeysRotated + 1 KeyEpochAdvance.
    assert_eq!(entries.len() - baseline, 3);

    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        (entries.len() - baseline) as u64,
        "checkpoint_events_since delta must equal the durable-leaf delta"
    );
}

/// §5.14.8 *Event-log leaf append failure*: the member MUST NOT append a
/// dropped `KeyEpochAdvance` leaf at a later position. Drives one fully
/// successful `RotateContentKeys` after the operation whose second author's
/// leaf was dropped, then asserts that the second operation appended exactly
/// one `KeyEpochAdvance` leaf per author and nothing else: the dropped author
/// holds one leaf in the whole log (the second operation's), the other author
/// holds two, and both new leaves follow the second operation's
/// `ContentKeysRotated` anchor. A later-position re-append of the dropped leaf
/// (in the failing operation, on the next mutation, or on the next rotation)
/// raises the total to four and turns the per-author split into `[2, 2]`.
async fn assert_dropped_kea_leaf_is_never_reappended(
    manager: &Arc<Supervisor>,
    ctx_id: &str,
    ctx_bytes: &[u8; 32],
) {
    let entries_before = manager
        .event_log_entries(ctx_bytes)
        .unwrap()
        .expect("event log must exist before the follow-up rotation");
    let kea_before = entries_before
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .count();
    assert_eq!(
        kea_before, 1,
        "precondition: exactly one leaf survived the failing operation"
    );
    let counter_before = manager.checkpoint_events_since(ctx_id).await.unwrap();

    let sk_alice = signing_key_for_did(&alice());
    // `compute_proposal_id` hashes (context id, proposer DID, JCS(action),
    // `context.now` in whole seconds). A caller whose failing operation was
    // `RotateContentKeys { reason: None }` from alice on this context would
    // collide with a second identical proposal inside the same second and
    // `propose` would reject it as `DuplicateProposal`, so the follow-up
    // rotation carries a distinct `reason` and its proposal id differs from
    // every caller's first proposal regardless of the wall clock.
    let (proposal, _events, result) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RotateContentKeys {
                reason: Some("follow-up rotation after a dropped KeyEpochAdvance leaf".to_string()),
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .expect("the follow-up rotation runs against a healthy event log");
    assert_eq!(proposal.status, ProposalStatus::Approved);
    assert!(
        result.is_some(),
        "SingleAdmin RotateContentKeys must auto-execute"
    );

    let entries = manager
        .event_log_entries(ctx_bytes)
        .unwrap()
        .expect("event log must exist after the follow-up rotation");
    let kea_positions: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        kea_positions.len(),
        kea_before + 2,
        "the follow-up rotation appends exactly one KeyEpochAdvance per author; \
         a later-position re-append of the dropped leaf would make this four"
    );
    // GovernanceProposed + ContentKeysRotated + 2 KeyEpochAdvance, and nothing else.
    assert_eq!(
        entries.len() - entries_before.len(),
        4,
        "the follow-up rotation appends four leaves and no repair leaf"
    );

    let mut per_author: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for e in entries
        .iter()
        .filter(|e| e.event_type == scp_event_log::EventType::KeyEpochAdvance)
    {
        *per_author.entry(e.actor_did.as_ref()).or_insert(0) += 1;
    }
    let mut counts: Vec<usize> = per_author.values().copied().collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        [1, 2],
        "the author whose leaf was dropped holds one KeyEpochAdvance leaf (the follow-up \
         rotation's); the other author holds two; a re-append would read [2, 2]"
    );

    let last_anchor = entries
        .iter()
        .rposition(|e| e.event_type == scp_event_log::EventType::ContentKeysRotated)
        .expect("the follow-up rotation appended its ContentKeysRotated anchor");
    let new_kea = &kea_positions[kea_before..];
    assert!(
        new_kea.iter().all(|&pos| pos > last_anchor),
        "both follow-up KeyEpochAdvance leaves follow the follow-up ContentKeysRotated anchor \
         (anchor at {last_anchor}, KEA at {new_kea:?})"
    );

    let counter_after = manager.checkpoint_events_since(ctx_id).await.unwrap();
    assert_eq!(
        counter_after - counter_before,
        4,
        "checkpoint_events_since credits the four landed leaves and no repair leaf"
    );
}

#[tokio::test]
async fn revoke_dropped_kea_leaf_is_never_reappended_by_a_later_rotation() {
    let manager = new_manager_with_failing_kea_event_log(2);
    let ctx_id = "ctx-ban-kea-no-reappend";
    let ctx_bytes = two_author_broadcast_with_subscriber(&manager, ctx_id).await;

    let sk_alice = signing_key_for_did(&alice());
    manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RevokeAccess {
                did: carol(),
                access: AccessScope::Both,
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .expect(
            "a KeyEpochAdvance append failure after the durable ban must not fail the proposal",
        );

    assert_dropped_kea_leaf_is_never_reappended(&manager, ctx_id, &ctx_bytes).await;
}

#[tokio::test]
async fn rotate_content_keys_dropped_kea_leaf_is_never_reappended_by_a_later_rotation() {
    let manager = new_manager_with_failing_kea_event_log(2);
    let ctx_id = "ctx-rotate-kea-no-reappend";
    let ctx_bytes = two_author_broadcast_with_subscriber(&manager, ctx_id).await;

    let sk_alice = signing_key_for_did(&alice());
    manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RotateContentKeys { reason: None }.try_into().expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .expect(
            "a KeyEpochAdvance append failure after the durable rotation must not fail the proposal",
        );

    assert_dropped_kea_leaf_is_never_reappended(&manager, ctx_id, &ctx_bytes).await;
}

/// A custody that never answers fails the export with kind `TimedOut`
/// (`SCP-CRYPTO-4062`) once `SIGN_TIMEOUT` elapses, because the export signs
/// inside the actor turn through the bounded sign (ADR-049 Decision 7a).
#[tokio::test(start_paused = true)]
async fn export_with_stalled_custody_fails_with_custody_timeout() {
    use scp_crypto::{CustodyFailure, CustodyFailureKind, DynScpSigner, SigAlg, SignFuture};
    use scp_runtime_core::context::actor::{CommandSigner, SIGN_TIMEOUT};

    /// A signer whose sign never completes, standing in for an unanswered
    /// biometric prompt.
    struct StalledSigner(Vec<u8>);

    impl DynScpSigner for StalledSigner {
        fn algorithm(&self) -> SigAlg {
            SigAlg::Ed25519
        }

        fn public_key(&self) -> Vec<u8> {
            self.0.clone()
        }

        fn sign_boxed<'a>(&'a self, _digest: &'a [u8; 32]) -> SignFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    let ctx_id = "ctx-export-stalled-custody";
    let manager = ctx_with_alice_admin_bob_member(ctx_id).await;
    let public_key = signing_key_for_did(&alice())
        .verifying_key()
        .to_bytes()
        .to_vec();
    let signer = CommandSigner::new(Arc::new(StalledSigner(public_key)));

    let started = tokio::time::Instant::now();
    let result = manager.export_context(ctx_id, alice(), &signer).await;
    assert!(
        matches!(
            result,
            Err(ContextError::Custody(CustodyFailure {
                kind: CustodyFailureKind::TimedOut,
                ..
            }))
        ),
        "a stalled custody must surface as TimedOut (SCP-CRYPTO-4062), got {result:?}"
    );
    assert!(started.elapsed() >= SIGN_TIMEOUT);
    assert!(started.elapsed() < SIGN_TIMEOUT + std::time::Duration::from_secs(1));
}

/// An event-log provider that cannot export its log fails the export with its
/// error, instead of signing an export that carries an empty log.
#[tokio::test]
async fn export_fails_when_the_event_log_cannot_export() {
    let ctx_id = "ctx-export-event-log-unsupported";
    // `MockEventLog` keeps the provider's default `export_event_log_data`,
    // which refuses.
    let manager = ctx_with_alice_admin_bob_member_on(new_manager(), ctx_id).await;
    let signer = scp_runtime_core::context::actor::CommandSigner::local_ed25519(
        signing_key_for_did(&alice()),
    );
    let result = manager.export_context(ctx_id, alice(), &signer).await;
    assert!(
        matches!(result, Err(ContextError::EventLogFailed(_))),
        "an unreadable event log must fail the export, got {result:?}"
    );
}

/// A migration creates its destination inside the source actor's turn,
/// under `bootstrap_spawn_lock`, while a create of another context runs
/// alongside it. The actor turn never waits for that lock: while the create
/// holds it the migration returns a retryable `ActorBusy` and changes
/// nothing, so the caller retries. No bootstrap waits on a mailbox under the
/// lock, and the destination's gauge refresh runs as a task nobody awaits,
/// so neither the source's turn nor the create waits on the source's
/// mailbox; both finish well before the 30 s handler and lifecycle timeouts
/// that would otherwise end the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migration_alongside_a_create_finishes_without_waiting_on_its_own_turn() {
    let manager = new_manager();
    let params = || ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        ..ContextParams::for_test_by(&alice())
    };
    let source = "ctx-migration-source";
    manager
        .create_context(source.into(), params(), alice(), None, Vec::new())
        .await
        .unwrap();
    let signer = scp_runtime_core::context::actor::CommandSigner::local_ed25519(
        signing_key_for_did(&alice()),
    );
    let migrate = GovernanceAction::ProposeContextMigration {
        new_context_params: Box::new(params()),
        reason: "move to a new context".to_owned(),
        grace_period_secs: 60,
        auto_invite: false,
    };

    let admin = alice();
    let started = std::time::Instant::now();
    let (migrated, created) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            async {
                loop {
                    match manager
                        .propose_governance_action(
                            source,
                            &admin,
                            migrate.clone().try_into().expect("a plain action"),
                            &signer,
                        )
                        .await
                    {
                        Err(ContextError::ActorBusy(reason)) => {
                            assert!(reason.contains("retry"), "{reason}");
                            tokio::task::yield_now().await;
                        }
                        other => break other,
                    }
                }
            },
            manager.create_context(
                "ctx-created-alongside".into(),
                params(),
                alice(),
                None,
                Vec::new()
            ),
        )
    })
    .await
    .expect("the migration and the create must not wait on each other");

    let (_proposal, _events, result) = migrated.unwrap();
    let Some(GovernanceActionResult::MigrationProposed(proposed)) = result else {
        panic!("the migration must execute: {result:?}");
    };
    assert_eq!(
        manager
            .read_context_state_checked(&proposed.destination_context_id)
            .await
            .unwrap(),
        Some(ContextState::Active),
        "the destination runs"
    );
    assert_eq!(created.unwrap().state(), ContextState::Active);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "both finished in {:?}",
        started.elapsed()
    );
}

/// Spec 07 §7.2.2: the test-only capability seam writes through the
/// ceiling-checked fixture writer, so it refuses a capability the ceiling in
/// effect does not contain and a non-member, and grants an in-ceiling
/// capability.
#[cfg(feature = "outlet-capability-test-grant")]
#[tokio::test]
async fn test_grant_seam_refuses_capability_outside_ceiling() {
    let ctx_id = "ctx-seam-ceiling";
    let manager = ctx_with_alice_admin_bob_member_on(new_manager(), ctx_id).await;

    let outside = manager
        .test_grant_member_capability(ctx_id, bob(), "outlet_call:*")
        .await;
    assert!(
        matches!(outside, Err(ContextError::PermissionDenied(_))),
        "{outside:?}"
    );
    let stranger = manager
        .test_grant_member_capability(ctx_id, dave(), "messages:read")
        .await;
    assert!(
        matches!(stranger, Err(ContextError::MemberNotFound(_))),
        "{stranger:?}"
    );
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(!rs.member_has_capability(bob().as_ref(), &Capability::OutletCallAll));
    assert!(!rs.member_has_capability(bob().as_ref(), &Capability::ContextClose));
    assert!(!rs.members().contains(dave().as_ref()));

    manager
        .test_grant_member_capability(ctx_id, bob(), "context:close")
        .await
        .expect("an in-ceiling capability is granted");
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(rs.member_has_capability(bob().as_ref(), &Capability::ContextClose));
    assert!(
        rs.member_has_capability(bob().as_ref(), &Capability::MessagesWrite),
        "bob keeps what his role gave"
    );
}

/// ADR-031 §6: one table names the models each governance action is valid
/// under, checked before the action runs. Under `SingleAdmin`, the four
/// signer-set and threshold actions are refused with the typed model error and
/// change no state.
#[tokio::test]
async fn model_table_refuses_threshold_actions_outside_threshold() {
    use scp_protocol::context::governance::{DeadlockJustification, GovernanceReconfigAction};

    let ctx_id = "ctx-model-table";
    let manager = ctx_with_alice_admin_bob_member_on(new_manager(), ctx_id).await;
    let sk_alice = signing_key_for_did(&alice());
    let vote = Capability::new("governance:vote").expect("known capability");
    for action in [
        GovernanceAction::ModifyThreshold { new_threshold: 1 },
        GovernanceAction::AddSigner { did: bob() },
        GovernanceAction::RemoveSigner { did: alice() },
        GovernanceAction::ReconfigureGovernance {
            changes: vec![GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 }],
            justification: DeadlockJustification {
                unavailable_dids: vec![bob()],
                missed_windows: vec![(bob(), 3)],
                detected_at: 1_700_000_000,
            },
        },
    ] {
        let name = action.variant_name();
        let result = manager
            .propose_governance_action(
                ctx_id,
                &alice(),
                action.try_into().expect("a plain action"),
                &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
            )
            .await;
        assert!(
            matches!(
                result,
                Err(ContextError::GovernanceModelForbidsAction {
                    action,
                    model: "SingleAdmin",
                }) if action == name
            ),
            "{name}: {result:?}"
        );
        let rs = manager.get_role_state(ctx_id).await.unwrap();
        assert_eq!(rs.signers().len(), 0, "{name} wrote no signer");
        assert!(!rs.member_has_capability(bob().as_ref(), &vote), "{name}");
    }
}

/// Spec 07 §7.2.2: `SuspendAccess` blocks the member, and the block is checked
/// first, so a later `AddSigner` and a promotion to `admin` give it nothing;
/// a `RestoreAccess` lifts the block for exactly the capabilities it names.
#[tokio::test]
async fn suspend_access_then_add_signer_and_promotion_stay_denied() {
    let manager = new_manager();
    let ctx_id = "ctx-block-later-rights";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![alice()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    let sk_alice = signing_key_for_did(&alice());
    for action in [
        GovernanceAction::AddMember {
            did: bob(),
            role: "member".into(),
        },
        GovernanceAction::SuspendAccess { did: bob() },
        GovernanceAction::AddSigner { did: bob() },
        GovernanceAction::ChangeRole {
            did: bob(),
            new_role: "admin".into(),
        },
    ] {
        let name = action.variant_name();
        let (proposal, _, _) = manager
            .propose_governance_action(
                ctx_id,
                &alice(),
                action.try_into().expect("a plain action"),
                &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(proposal.status, ProposalStatus::Approved, "{name}");
    }
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert!(rs.is_signer(bob().as_ref()));
    assert_eq!(
        rs.assignment(bob().as_ref()).map(|a| a.role_name.as_str()),
        Some("admin")
    );
    assert!(
        rs.effective_capabilities(bob().as_ref()).is_empty(),
        "neither the signer set nor the admin role escapes the block"
    );

    let read = Capability::new("messages:read").expect("known capability");
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RestoreAccess {
                did: bob(),
                capabilities: vec![read.clone()],
            }
            .try_into()
            .expect("a plain action"),
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(sk_alice.clone()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Approved);
    let rs = manager.get_role_state(ctx_id).await.unwrap();
    assert_eq!(
        rs.effective_capabilities(bob().as_ref()),
        std::collections::HashSet::from([read])
    );
}

// =========================================================================
// One stored signer set and one stored threshold (ADR-031 §6)
//
// The Threshold engine reads the signer set and the threshold from the role
// state and the stored threshold on every decision, so a governance change
// to either takes effect on the next vote, and still does after an
// export→import and after a restore.
// =========================================================================

/// Persistence backed by a map, so a respawn reads the snapshot the actor
/// last persisted.
#[derive(Clone, Default)]
struct MapPersistence {
    contexts: Arc<dashmap::DashMap<String, scp_runtime_core::context::state::ContextSnapshot>>,
}

#[async_trait::async_trait]
impl scp_runtime_core::context::persistence::ContextPersistence for MapPersistence {
    async fn persist_context(
        &self,
        id: &str,
        snap: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.contexts.insert(id.to_owned(), snap.clone());
        Ok(())
    }
    async fn load_context(
        &self,
        id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(self.contexts.get(id).map(|entry| entry.value().clone()))
    }
    async fn delete_context(
        &self,
        id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.contexts.remove(id);
        Ok(())
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self
            .contexts
            .iter()
            .map(|entry| entry.key().clone())
            .collect())
    }
}

/// A supervisor whose snapshots a respawn can read back.
fn new_manager_with_persistence() -> Arc<Supervisor> {
    new_manager_with(Box::new(MapPersistence::default()))
}

/// A supervisor over `persistence`, with a real Merkle event log.
fn new_manager_with(
    persistence: Box<dyn scp_runtime_core::context::persistence::ContextPersistence>,
) -> Arc<Supervisor> {
    let mls_storage: Arc<
        dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
    > = Arc::new(
        scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
            Arc::new(scp_platform::in_memory::InMemoryStorage::new()),
        ),
    );
    Supervisor::with_providers(
        Arc::new(NodeMlsFactory::new(
            "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
            Arc::new(scp_clock::SystemClock),
        )),
        Box::new(MockTransport::connected()),
        // A real Merkle log: export signs the log's root.
        Box::new(scp_runtime_core::context::providers::MerkleEventLogProvider::new()),
        mock_key_resolver(),
        Some(persistence),
        None,
        None,
        Some(Arc::new(scp_clock::SystemClock)),
        mls_storage,
        scp_runtime::domain_handlers(),
    )
}

/// [`MapPersistence`] whose writes fail while `failing` is set.
#[derive(Clone, Default)]
struct SwitchedPersistence {
    inner: MapPersistence,
    failing: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl scp_runtime_core::context::persistence::ContextPersistence for SwitchedPersistence {
    async fn persist_context(
        &self,
        id: &str,
        snap: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("persistence switched off".into());
        }
        self.inner.persist_context(id, snap).await
    }
    async fn load_context(
        &self,
        id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        self.inner.load_context(id).await
    }
    async fn delete_context(
        &self,
        id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.inner.delete_context(id).await
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.list_persisted_contexts().await
    }
}

/// An `AddMember` whose fail-closed persist fails leaves the role state and
/// the membership list agreeing on the invitee: the role-state admission and
/// the membership-list add run in one Class-S step (ADR-031 §6), so a
/// failed persist cannot leave the role state holding a member the
/// membership list lacks.
#[tokio::test]
async fn add_member_persist_failure_keeps_role_state_and_membership_together() {
    let ctx_id = "ctx-add-member-persist-failure";
    let persistence = SwitchedPersistence::default();
    let manager = new_manager_with(Box::new(persistence.clone()));
    let params = ContextParams {
        ceiling: governance_ceiling(),
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    persistence
        .failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddMember {
                did: dave(),
                role: "member".into(),
            }
            .try_into()
            .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await;
    assert!(
        refused.is_err(),
        "a failed fail-closed persist surfaces as an error, got {refused:?}"
    );
    persistence
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let in_role_state = manager
        .get_role_state(ctx_id)
        .await
        .unwrap()
        .is_member(dave().as_ref());
    let in_membership = manager.is_member(ctx_id, dave().as_ref()).await;
    assert_eq!(
        in_role_state, in_membership,
        "the role state and the membership list agree on Dave after the failed persist \
         (role state: {in_role_state}, membership: {in_membership})"
    );
}

/// A self-service join whose fail-closed persist fails leaves the role state
/// and the membership list agreeing on the joiner: the join's role-state
/// admission and membership-list add run in the Class-S step that carries the
/// MLS add (ADR-031 §6), as `AddMember`'s do.
#[tokio::test]
async fn join_persist_failure_keeps_role_state_and_membership_together() {
    let ctx_id = "ctx-join-persist-failure";
    let persistence = SwitchedPersistence::default();
    let manager = new_manager_with(Box::new(persistence.clone()));
    let params = ContextParams {
        ceiling: governance_ceiling(),
        ..ContextParams::for_test_by(&alice())
    };
    let handle = manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();

    persistence
        .failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = manager
        .join_context(
            handle.context_id(),
            scp_protocol::context::membership::KeyPackage::mock(dave()),
            None,
            None,
        )
        .await;
    assert!(
        refused.is_err(),
        "a failed fail-closed persist surfaces as an error, got {refused:?}"
    );
    persistence
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let in_role_state = manager
        .get_role_state(ctx_id)
        .await
        .unwrap()
        .is_member(dave().as_ref());
    let in_membership = manager.is_member(ctx_id, dave().as_ref()).await;
    assert_eq!(
        in_role_state, in_membership,
        "the role state and the membership list agree on Dave after the failed join persist \
         (role state: {in_role_state}, membership: {in_membership})"
    );
}

/// Under `SingleAdmin` the admin is the role state's admin, which
/// `TransferAdmin` rewrites (ADR-031 §6): after Alice transfers the admin to
/// Bob, Bob proposes and his proposal executes, Alice's proposal is refused,
/// and both stay true after the context restores from its persisted snapshot.
#[tokio::test]
async fn transfer_admin_moves_single_admin_authority_live_and_after_restore() {
    let ctx_id = "ctx-transfer-admin-authority";
    let manager = new_manager_with_persistence();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    manager
        .test_insert_member(ctx_id, bob(), "member")
        .await
        .unwrap();
    let (transfer, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::TransferAdmin { new_admin: bob() }
                .try_into()
                .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .unwrap();
    assert_eq!(transfer.status, ProposalStatus::Approved);
    assert_eq!(
        manager.get_role_state(ctx_id).await.unwrap().admin(),
        bob().as_ref(),
        "the role state names Bob as admin"
    );

    for (round, newcomer) in [(0, carol()), (1, dave())] {
        if round == 1 {
            manager
                .respawn_from_snapshot_for_test(ctx_id, &alice())
                .await
                .expect("the context restores from its persisted snapshot");
        }
        let refused = manager
            .propose_governance_action(
                ctx_id,
                &alice(),
                GovernanceAction::AddMember {
                    did: newcomer.clone(),
                    role: "member".into(),
                }
                .try_into()
                .expect("a plain action"),
                &local_signer(&alice()),
            )
            .await;
        assert!(
            refused.is_err(),
            "round {round}: the former admin cannot propose, got {refused:?}"
        );
        let (added, _, _) = manager
            .propose_governance_action(
                ctx_id,
                &bob(),
                GovernanceAction::AddMember {
                    did: newcomer.clone(),
                    role: "member".into(),
                }
                .try_into()
                .expect("a plain action"),
                &local_signer(&bob()),
            )
            .await
            .unwrap_or_else(|e| panic!("round {round}: the new admin proposes: {e:?}"));
        assert_eq!(
            added.status,
            ProposalStatus::Approved,
            "round {round}: the new admin's proposal executes"
        );
        assert!(
            manager.is_member(ctx_id, newcomer.as_ref()).await,
            "round {round}: the new admin's AddMember took effect"
        );
    }
}

/// A Threshold 2-of-{Alice, Bob, Carol} context under a governed ceiling,
/// with Bob, Carol and Dave admitted.
async fn threshold_abc(ctx_id: &str) -> Arc<Supervisor> {
    let manager = new_manager_with_persistence();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        ceiling_policy: scp_protocol::context::params::CeilingPolicy::Governed,
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    for member in [bob(), carol(), dave()] {
        manager
            .test_insert_member(ctx_id, member, "member")
            .await
            .unwrap();
    }
    manager
}

/// Alice proposes `action` and `approver` approves it; the action executes.
async fn execute_with(
    manager: &Arc<Supervisor>,
    ctx_id: &str,
    action: GovernanceAction,
    approver: &DID,
) {
    let name = action.variant_name();
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            action.try_into().expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            approver,
            true,
            &local_signer(approver),
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!(status, ProposalStatus::Approved, "{name} executes");
}

/// Spec 07 §7.3.1.1: under `Threshold` an approval counts only from a signer
/// holding `GovernanceVote`. Alice approves a proposal by proposing it, then a
/// `SuspendCapability` takes her `GovernanceVote`: her earlier approval no
/// longer counts, so Bob's approval leaves the proposal pending and Carol's
/// approves it.
#[tokio::test]
async fn threshold_suspended_signer_approval_does_not_count() {
    let ctx_id = "ctx-suspended-signer-vote";
    let manager = threshold_abc(ctx_id).await;
    let proposal_id = alice_proposes(&manager, ctx_id).await;

    let (suspension, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &bob(),
            GovernanceAction::SuspendCapability {
                did: alice(),
                capabilities: vec![Capability::GovernanceVote],
            }
            .try_into()
            .expect("a plain action"),
            &local_signer(&bob()),
        )
        .await
        .unwrap();
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &suspension.proposal_id,
            &carol(),
            true,
            &local_signer(&carol()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved, "the suspension executes");

    let (status, _) = manager
        .vote_on_proposal(ctx_id, &proposal_id, &bob(), true, &local_signer(&bob()))
        .await
        .unwrap();
    assert_eq!(
        status,
        ProposalStatus::Pending,
        "the suspended signer's earlier approval does not count beside Bob's"
    );
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal_id,
            &carol(),
            true,
            &local_signer(&carol()),
        )
        .await
        .unwrap();
    assert_eq!(
        status,
        ProposalStatus::Approved,
        "Carol's approval is the second that counts"
    );
}

/// Spec 07 §7.3.1.1: a blocked signer holds no `GovernanceVote`, so its
/// checkpoint cosignature is refused: Alice's and Carol's cosignatures do not
/// attest a checkpoint once Carol is blocked, and Alice's and Bob's do.
#[tokio::test]
async fn threshold_blocked_signer_cosignature_refused() {
    let ctx_id = "ctx-blocked-signer-cosign";
    let manager = threshold_abc(ctx_id).await;
    execute_with(
        &manager,
        ctx_id,
        GovernanceAction::SuspendAccess { did: carol() },
        &bob(),
    )
    .await;

    let roster = manager
        .get_role_state(ctx_id)
        .await
        .unwrap()
        .governance_roster(2);
    let engine = ThresholdEngine::new(86_400, mock_key_resolver()).unwrap();
    let checkpoint_hash = [7u8; 32];
    let cosign = |did: &DID| CosignedCheckpoint {
        signer_did: did.clone(),
        signature: sign_checkpoint(did, &checkpoint_hash),
    };
    let with_carol = engine.validate_checkpoint_cosignatures(
        &roster,
        &[cosign(&alice()), cosign(&carol())],
        &checkpoint_hash,
    );
    assert!(
        !matches!(with_carol, Ok(CheckpointAttestationStatus::FullyAttested)),
        "a blocked signer's cosignature must not attest, got {with_carol:?}"
    );
    assert_eq!(
        engine
            .validate_checkpoint_cosignatures(
                &roster,
                &[cosign(&alice()), cosign(&bob())],
                &checkpoint_hash
            )
            .unwrap(),
        CheckpointAttestationStatus::FullyAttested
    );
}

/// ADR-031 §6: under `Threshold` a `ModifyCeiling` that drops
/// `governance:vote` is refused when proposed, with the error creation
/// returns, because no signer could vote again; one that keeps it is
/// accepted.
#[tokio::test]
async fn threshold_modify_ceiling_without_governance_vote_refused() {
    let ctx_id = "ctx-threshold-voteless-ceiling";
    let manager = threshold_abc(ctx_id).await;
    let lowered: Vec<Capability> = governance_ceiling()
        .into_iter()
        .filter(|c| *c != Capability::GovernanceVote)
        .collect();
    let refused = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ModifyCeiling {
                new_ceiling: lowered,
            }
            .try_into()
            .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await;
    assert!(
        matches!(refused, Err(ContextError::CeilingExcludesSignerCapability)),
        "got {refused:?}"
    );
    assert!(
        manager.list_proposals(ctx_id).await.unwrap().is_empty(),
        "the refused proposal is not recorded"
    );

    let kept: Vec<Capability> = governance_ceiling()
        .into_iter()
        .filter(|c| *c != Capability::MemberBan)
        .collect();
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ModifyCeiling { new_ceiling: kept }
                .try_into()
                .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .expect("a ceiling that keeps governance:vote is proposed");
    assert_eq!(proposal.status, ProposalStatus::Pending);
}

fn local_signer(did: &DID) -> scp_runtime_core::context::actor::CommandSigner {
    scp_runtime_core::context::actor::CommandSigner::local_ed25519(signing_key_for_did(did))
}

/// Where the context runs when its signer set or threshold is checked: the
/// actor that executed the change, the same context after a respawn from its
/// persisted snapshot, or a second node that imported its export.
#[derive(Clone, Copy, Debug)]
enum SignerCheckSite {
    Live,
    Restored,
    Imported,
}

const SIGNER_CHECK_SITES: [SignerCheckSite; 3] = [
    SignerCheckSite::Live,
    SignerCheckSite::Restored,
    SignerCheckSite::Imported,
];

/// Creates a Threshold 2-of-{Alice, Bob, Carol} context whose members are
/// Alice, Bob, Carol and Dave, executes `change` (Alice proposes, Bob
/// approves), and returns the supervisor that runs the context at `site`.
async fn threshold_context_after(
    ctx_id: &str,
    change: GovernanceAction,
    site: SignerCheckSite,
) -> Arc<Supervisor> {
    let manager = new_manager_with_persistence();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    for member in [bob(), carol(), dave()] {
        manager
            .test_insert_member(ctx_id, member, "member")
            .await
            .unwrap();
    }
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            change.try_into().expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .unwrap();
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &proposal.proposal_id,
            &bob(),
            true,
            &local_signer(&bob()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved, "the change executes");
    match site {
        SignerCheckSite::Live => manager,
        SignerCheckSite::Restored => {
            manager
                .respawn_from_snapshot_for_test(ctx_id, &alice())
                .await
                .expect("the context restores from its persisted snapshot");
            manager
        }
        SignerCheckSite::Imported => {
            let export = manager
                .export_context(ctx_id, alice(), &local_signer(&alice()))
                .await
                .unwrap();
            let importer = new_manager_with_real_event_log();
            importer
                .import_context(export, &signing_key_for_did(&alice()).verifying_key(), None)
                .await
                .expect("the export imports");
            importer
        }
    }
}

/// A fresh pending proposal by Alice, who counts as its first approval.
async fn alice_proposes(manager: &Arc<Supervisor>, ctx_id: &str) -> [u8; 32] {
    let (proposal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: dave(),
                new_role: "observer".into(),
            }
            .try_into()
            .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .unwrap();
    assert_eq!(proposal.status, ProposalStatus::Pending);
    proposal.proposal_id
}

/// After `RemoveSigner` Carol, Carol's vote on the actor path does not count:
/// it is refused and the proposal stays pending; Bob's then approves it.
#[tokio::test]
async fn removed_signer_vote_does_not_count() {
    for site in SIGNER_CHECK_SITES {
        let ctx_id = format!("ctx-removed-signer-{site:?}");
        let manager = threshold_context_after(
            &ctx_id,
            GovernanceAction::RemoveSigner { did: carol() },
            site,
        )
        .await;
        let pid = alice_proposes(&manager, &ctx_id).await;
        let carol_vote = manager
            .vote_on_proposal(&ctx_id, &pid, &carol(), true, &local_signer(&carol()))
            .await;
        assert!(
            !matches!(carol_vote, Ok((ProposalStatus::Approved, _))),
            "{site:?}: a removed signer's vote approved: {carol_vote:?}"
        );
        assert_eq!(
            manager.get_proposal(&ctx_id, &pid).await.unwrap().status,
            ProposalStatus::Pending,
            "{site:?}"
        );
        let (status, _) = manager
            .vote_on_proposal(&ctx_id, &pid, &bob(), true, &local_signer(&bob()))
            .await
            .unwrap();
        assert_eq!(status, ProposalStatus::Approved, "{site:?}");
    }
}

/// After `AddSigner` Dave, Dave's vote counts: with Alice's it approves.
#[tokio::test]
async fn added_signer_vote_counts() {
    for site in SIGNER_CHECK_SITES {
        let ctx_id = format!("ctx-added-signer-{site:?}");
        let manager =
            threshold_context_after(&ctx_id, GovernanceAction::AddSigner { did: dave() }, site)
                .await;
        let pid = alice_proposes(&manager, &ctx_id).await;
        let (status, _) = manager
            .vote_on_proposal(&ctx_id, &pid, &dave(), true, &local_signer(&dave()))
            .await
            .unwrap_or_else(|e| panic!("{site:?}: the added signer's vote is refused: {e:?}"));
        assert_eq!(status, ProposalStatus::Approved, "{site:?}");
    }
}

/// After `ModifyThreshold` 2→3, two approvals leave a proposal pending and a
/// third approves it.
#[tokio::test]
async fn raised_threshold_needs_three_approvals() {
    for site in SIGNER_CHECK_SITES {
        let ctx_id = format!("ctx-raised-threshold-{site:?}");
        let manager = threshold_context_after(
            &ctx_id,
            GovernanceAction::ModifyThreshold { new_threshold: 3 },
            site,
        )
        .await;
        let pid = alice_proposes(&manager, &ctx_id).await;
        let (status, _) = manager
            .vote_on_proposal(&ctx_id, &pid, &bob(), true, &local_signer(&bob()))
            .await
            .unwrap();
        assert_eq!(status, ProposalStatus::Pending, "{site:?}: 2 of 3 approved");
        let (status, _) = manager
            .vote_on_proposal(&ctx_id, &pid, &carol(), true, &local_signer(&carol()))
            .await
            .unwrap();
        assert_eq!(status, ProposalStatus::Approved, "{site:?}");
    }
}

/// `RemoveSigner` drops the removed signer's votes from pending proposals: a
/// rejection Carol cast before her removal is gone from the proposal after it.
#[tokio::test]
async fn remove_signer_drops_the_removed_signers_pending_votes() {
    let ctx_id = "ctx-remove-signer-drops-votes";
    let manager = new_manager_with_persistence();
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    for member in [bob(), carol(), dave()] {
        manager
            .test_insert_member(ctx_id, member, "member")
            .await
            .unwrap();
    }
    let pending = alice_proposes(&manager, ctx_id).await;
    let (status, _) = manager
        .vote_on_proposal(ctx_id, &pending, &carol(), false, &local_signer(&carol()))
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Pending);
    assert!(
        manager
            .get_proposal(ctx_id, &pending)
            .await
            .unwrap()
            .rejections
            .iter()
            .any(|v| v.voter_did == carol()),
        "Carol's rejection is recorded while she is a signer"
    );

    let (removal, _, _) = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveSigner { did: carol() }
                .try_into()
                .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await
        .unwrap();
    let (status, _) = manager
        .vote_on_proposal(
            ctx_id,
            &removal.proposal_id,
            &bob(),
            true,
            &local_signer(&bob()),
        )
        .await
        .unwrap();
    assert_eq!(status, ProposalStatus::Approved);

    let after = manager.get_proposal(ctx_id, &pending).await.unwrap();
    assert_eq!(after.status, ProposalStatus::Pending);
    assert!(
        after
            .rejections
            .iter()
            .chain(&after.approvals)
            .all(|v| v.voter_did != carol()),
        "the removed signer's vote is dropped from the pending proposal"
    );
}

/// The model table runs when a proposal is created: under Majority, which
/// keeps no signer set, an `AddSigner` proposal is refused at creation, before
/// any vote, and no proposal is stored.
#[tokio::test]
async fn threshold_only_action_refused_at_proposal_under_majority() {
    let manager = new_manager();
    let ctx_id = "ctx-model-table-at-proposal";
    let params = ContextParams {
        ceiling: governance_ceiling(),
        governance: GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        ..ContextParams::for_test_by(&alice())
    };
    manager
        .create_context(ctx_id.into(), params, alice(), None, Vec::new())
        .await
        .unwrap();
    let refused = manager
        .propose_governance_action(
            ctx_id,
            &alice(),
            GovernanceAction::AddSigner { did: bob() }
                .try_into()
                .expect("a plain action"),
            &local_signer(&alice()),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(ContextError::GovernanceModelForbidsAction { .. })
        ),
        "{refused:?}"
    );
    assert!(manager.list_proposals(ctx_id).await.unwrap().is_empty());
}

/// Creation refuses the signer sets a restore refuses: a repeated signer,
/// even under a threshold the distinct signers meet, with an error naming the
/// repeated signer, and 65 signers (ADR-031 §6).
#[tokio::test]
async fn threshold_creation_refuses_a_repeated_signer_and_65_signers() {
    let manager = new_manager();
    let many: Vec<DID> = (0..=64)
        .map(|i| DID::from(format!("did:dht:z6MkSigner{i}")))
        .collect();
    for (ctx_id, threshold, signers, named) in [
        (
            "ctx-repeated-signer",
            1,
            vec![alice(), alice(), bob()],
            Some(alice()),
        ),
        ("ctx-65-signers", 1, many, None),
    ] {
        let params = ContextParams {
            ceiling: governance_ceiling(),
            governance: GovernanceModelConfig::Threshold {
                threshold,
                signers,
                voting_window_secs: 86_400,
            },
            ..ContextParams::for_test_by(&alice())
        };
        let refused = manager
            .create_context(ctx_id.into(), params, alice(), None, Vec::new())
            .await
            .expect_err(ctx_id);
        if let Some(repeated) = named {
            assert!(
                refused.to_string().contains(repeated.as_ref()),
                "{ctx_id}: the error names the repeated signer, got {refused}"
            );
        }
        assert!(
            !manager.is_member(ctx_id, alice().as_ref()).await,
            "{ctx_id}"
        );
    }
}

// =========================================================================
// The every-member rule (spec 05 §5.10.1 step 2; spec 07 §7.3.1.1, the
// approvals table; ADR-066 decision 15): an `ExtendTtl` or `PromoteContext`
// executes once every current member has approved, in every governance
// model. Each test proposes through `Supervisor::propose_governance_action_checked`
// and approves through `GovernanceCommand::ApproveGovernanceProposal`, over
// the engine `create_context` installs, the production Merkle event log and
// a persistence backend whose snapshots the test reads.
// =========================================================================

/// The clock every every-member context starts at.
const EM_T0: u64 = 1_700_000_000;
/// The TTL of every every-member context: long enough that no test reaches it.
const EM_TTL_SECS: u64 = 30 * 86_400;
/// The extension every `ExtendTtl` below asks for.
const EM_EXTENSION_SECS: u64 = 3_600;

/// A `ContextPersistence` that keeps each flushed snapshot for the test to
/// read.
#[derive(Clone, Default)]
struct SnapshotStore {
    snapshots: Arc<dashmap::DashMap<String, scp_runtime_core::context::state::ContextSnapshot>>,
}

#[async_trait::async_trait]
impl scp_runtime_core::context::persistence::ContextPersistence for SnapshotStore {
    async fn persist_context(
        &self,
        id: &str,
        snap: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.snapshots.insert(id.to_owned(), snap.clone());
        Ok(())
    }
    async fn load_context(
        &self,
        id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(self.snapshots.get(id).map(|s| s.value().clone()))
    }
    async fn delete_context(
        &self,
        _: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.snapshots.iter().map(|e| e.key().clone()).collect())
    }
}

/// The state a proposal starts from: the flushed snapshot and the number of
/// decision leaves already in the log.
struct Before {
    snapshot: scp_runtime_core::context::state::ContextSnapshot,
    leaves: usize,
}

/// A Supervisor over the production Merkle event log, a test clock and a
/// snapshot store.
struct EveryMember {
    sup: Arc<Supervisor>,
    clock: Arc<scp_clock::TestClock>,
    store: SnapshotStore,
    /// While set, every event-log read fails, so an execute stops before its
    /// first effect and leaves the proposal `Approved` (spec 17 §17.3).
    fail_reads: Arc<std::sync::atomic::AtomicBool>,
}

/// The production `MerkleEventLogProvider`, whose reads fail while
/// `fail_reads` is set; appends always reach it.
struct ReadFaultLog {
    inner: scp_runtime_core::context::providers::MerkleEventLogProvider,
    fail_reads: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl scp_runtime_core::context::builder::ContextEventLogProvider for ReadFaultLog {
    async fn init_event_log(
        &self,
        id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        self.inner.init_event_log(id).await
    }
    async fn append_event(
        &self,
        id: &[u8; 32],
        event: scp_event_log::EventType,
        actor: &str,
        payload: scp_event_log::EventPayload,
        timestamp_secs: u64,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        self.inner
            .append_event(id, event, actor, payload, timestamp_secs)
            .await
    }
    async fn append_event_after_side_effect(
        &self,
        id: &[u8; 32],
        event: scp_event_log::EventType,
        actor: &str,
        payload: scp_event_log::EventPayload,
        timestamp_secs: u64,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        self.inner
            .append_event_after_side_effect(id, event, actor, payload, timestamp_secs)
            .await
    }
    async fn destroy_event_log(
        &self,
        id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        self.inner.destroy_event_log(id).await
    }
    fn release_event_log(&self, id: &[u8; 32]) {
        self.inner.release_event_log(id);
    }
    fn event_log_entries(
        &self,
        id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, ContextError> {
        if self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ContextError::EventLogFailed(
                "injected event log read failure".to_owned(),
            ));
        }
        self.inner.event_log_entries(id)
    }
}

/// The action under test.
#[derive(Clone, Copy, Debug)]
enum Subject {
    ExtendTtl,
    PromoteContext,
}

impl Subject {
    const fn action(self) -> GovernanceAction {
        match self {
            Self::ExtendTtl => GovernanceAction::ExtendTtl {
                additional_secs: EM_EXTENSION_SECS,
            },
            Self::PromoteContext => GovernanceAction::PromoteContext,
        }
    }
}

fn signer(did: &DID) -> scp_runtime_core::context::actor::CommandSigner {
    scp_runtime_core::context::actor::CommandSigner::local_ed25519(signing_key_for_did(did))
}

impl EveryMember {
    fn new() -> Self {
        use scp_runtime_core::context::providers::MerkleEventLogProvider;
        let clock = Arc::new(scp_clock::TestClock::new(EM_T0));
        let store = SnapshotStore::default();
        let fail_reads = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sup = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                "did:dht:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_owned(),
                Arc::new(scp_clock::SystemClock),
            )),
            Box::new(MockTransport::connected()),
            Box::new(ReadFaultLog {
                inner: MerkleEventLogProvider::new(),
                fail_reads: Arc::clone(&fail_reads),
            }),
            mock_key_resolver(),
            Some(Box::new(store.clone())),
            None,
            None,
            Some(Arc::clone(&clock) as Arc<dyn scp_clock::Clock>),
            Arc::new(
                scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
                    Arc::new(scp_platform::in_memory::InMemoryStorage::new()),
                ),
            ),
            scp_runtime::domain_handlers(),
        );
        Self {
            sup,
            clock,
            store,
            fail_reads,
        }
    }

    /// Creates `ctx_id` with Alice as creator, a TTL unless `ttl` is false,
    /// and the promotion policy `promotion`; inserts each of `others` with
    /// its role.
    async fn create(
        &self,
        ctx_id: &str,
        governance: GovernanceModelConfig,
        ttl: bool,
        promotion: scp_protocol::context::params::PromotionPolicy,
        others: &[(DID, &str)],
    ) -> scp_runtime_core::context::ContextHandle {
        let handle = self
            .sup
            .create_context(
                ctx_id.into(),
                ContextParams {
                    ceiling: governance_ceiling(),
                    governance,
                    promotion_policy: promotion,
                    ttl: ttl.then(|| std::time::Duration::from_secs(EM_TTL_SECS)),
                    ..ContextParams::for_test_by(&alice())
                },
                alice(),
                None,
                Vec::new(),
            )
            .await
            .expect("create the context");
        for (did, role) in others {
            self.sup
                .test_insert_member(ctx_id, did.clone(), role)
                .await
                .expect("insert a member");
        }
        handle
    }

    async fn propose(
        &self,
        ctx_id: &str,
        proposer: &DID,
        action: GovernanceAction,
    ) -> Result<scp_protocol::context::governance::GovernanceProposal, ContextError> {
        self.sup
            .propose_governance_action_checked(
                ctx_id,
                proposer,
                scp_protocol::context::governance::ProposalInput::try_from(action)
                    .expect("not a CreateChildContext"),
                &signer(proposer),
            )
            .await
            .map(|outcome| outcome.proposal)
    }

    async fn approve(
        &self,
        ctx_id: &str,
        proposal_id: &[u8; 32],
        voter: &DID,
    ) -> Result<ProposalStatus, ContextError> {
        self.vote(ctx_id, proposal_id, voter, true).await
    }

    async fn reject(
        &self,
        ctx_id: &str,
        proposal_id: &[u8; 32],
        voter: &DID,
    ) -> Result<ProposalStatus, ContextError> {
        self.vote(ctx_id, proposal_id, voter, false).await
    }

    async fn vote(
        &self,
        ctx_id: &str,
        proposal_id: &[u8; 32],
        voter: &DID,
        approve: bool,
    ) -> Result<ProposalStatus, ContextError> {
        use scp_runtime_core::context::actor::commands::{
            GovernanceCommand, VoteOnProposalPayload,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let payload = Box::new(VoteOnProposalPayload {
            context_id: ctx_id.to_owned(),
            proposal_id: *proposal_id,
            voter_did: voter.clone(),
            signer: signer(voter),
        });
        let cmd = if approve {
            GovernanceCommand::ApproveGovernanceProposal { payload, reply: tx }
        } else {
            GovernanceCommand::RejectGovernanceProposal { payload, reply: tx }
        };
        self.sup
            .dispatch_governance_command(cmd)
            .await
            .expect("dispatch the vote");
        rx.await.expect("the actor replies")
    }

    async fn execute(
        &self,
        ctx_id: &str,
        proposal_id: &[u8; 32],
    ) -> Result<GovernanceActionResult, ContextError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sup
            .dispatch_governance_command(
                scp_runtime_core::context::actor::commands::GovernanceCommand::ExecuteGovernanceAction {
                    payload: Box::new(
                        scp_runtime_core::context::actor::commands::ExecuteGovernanceActionPayload {
                            context_id: ctx_id.to_owned(),
                            proposal_id: *proposal_id,
                        },
                    ),
                    reply: tx,
                },
            )
            .await
            .expect("dispatch the execute");
        rx.await.expect("the actor replies")
    }

    async fn status(&self, ctx_id: &str, proposal_id: &[u8; 32]) -> ProposalStatus {
        self.sup
            .get_proposal(ctx_id, proposal_id)
            .await
            .expect("the proposal is tracked")
            .status
    }

    /// The context's snapshot after a flush.
    async fn snapshot(&self, ctx_id: &str) -> scp_runtime_core::context::state::ContextSnapshot {
        self.sup.flush_all_contexts().await.expect("flush");
        self.store
            .snapshots
            .get(ctx_id)
            .expect("the context persisted")
            .value()
            .clone()
    }

    async fn before(&self, ctx_id: &str) -> Before {
        Before {
            snapshot: self.snapshot(ctx_id).await,
            leaves: self.decision_leaves(ctx_id).len(),
        }
    }

    /// The `TtlExtended`, `TtlExtensionRejected` and `GovernanceActionExecuted`
    /// leaves in the context's log.
    fn decision_leaves(&self, ctx_id: &str) -> Vec<scp_event_log::Event> {
        self.sup
            .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
            .expect("read the log")
            .expect("the log is loaded")
            .into_iter()
            .filter(|e| {
                matches!(
                    e.event_type,
                    scp_event_log::EventType::TtlExtended
                        | scp_event_log::EventType::TtlExtensionRejected
                        | scp_event_log::EventType::GovernanceActionExecuted
                )
            })
            .collect()
    }

    /// The decision leaves that landed after `before`.
    fn new_leaves(&self, ctx_id: &str, before: &Before) -> Vec<scp_event_log::Event> {
        self.decision_leaves(ctx_id).split_off(before.leaves)
    }

    fn ttl_extended(&self, ctx_id: &str) -> Vec<scp_event_log::payload::TtlExtendedPayload> {
        self.decision_leaves(ctx_id)
            .iter()
            .filter(|e| e.event_type == scp_event_log::EventType::TtlExtended)
            .map(|e| scp_event_log::payload::decode_payload(&e.payload).expect("TtlExtended"))
            .collect()
    }

    /// Asserts that `proposal_id` is waiting and nothing was decided:
    /// `Pending`, no decision leaf, the deadline and scope as `before`, and a
    /// direct execute refused.
    async fn assert_waiting(
        &self,
        ctx_id: &str,
        proposal_id: &[u8; 32],
        before: &Before,
        case: &str,
    ) {
        assert_eq!(
            self.status(ctx_id, proposal_id).await,
            ProposalStatus::Pending,
            "{case}"
        );
        assert!(
            self.new_leaves(ctx_id, before).is_empty(),
            "{case}: no leaf"
        );
        let now = self.snapshot(ctx_id).await;
        assert_eq!(
            now.ttl_deadline_secs, before.snapshot.ttl_deadline_secs,
            "{case}"
        );
        assert_eq!(
            now.governed_params.memory_scope, before.snapshot.governed_params.memory_scope,
            "{case}"
        );
        let refused = self.execute(ctx_id, proposal_id).await;
        assert!(
            matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("not approved (status: Pending)")),
            "{case}: a direct execute is refused, got {refused:?}"
        );
    }

    /// Asserts that `subject` executed over `members`.
    async fn assert_executed(
        &self,
        ctx_id: &str,
        subject: Subject,
        members: &[DID],
        before: &Before,
        case: &str,
    ) {
        let now = self.snapshot(ctx_id).await;
        match subject {
            Subject::ExtendTtl => {
                let base = before.snapshot.ttl_deadline_secs.expect("a TTL deadline");
                assert_eq!(
                    now.ttl_deadline_secs,
                    Some(base + EM_EXTENSION_SECS),
                    "{case}: the deadline rises by additional_secs"
                );
                let leaves = self.ttl_extended(ctx_id);
                assert_eq!(leaves.len(), 1, "{case}: one TtlExtended leaf");
                assert_eq!(
                    self.new_leaves(ctx_id, before)
                        .iter()
                        .map(|e| e.event_type)
                        .collect::<Vec<_>>(),
                    vec![
                        scp_event_log::EventType::TtlExtended,
                        scp_event_log::EventType::GovernanceActionExecuted
                    ],
                    "{case}"
                );
                let mut sorted: Vec<String> = members.iter().map(ToString::to_string).collect();
                sorted.sort_unstable();
                assert_eq!(leaves[0].consenting_members, sorted, "{case}");
                assert_eq!(leaves[0].old_deadline_unix, base, "{case}");
            }
            Subject::PromoteContext => {
                assert_eq!(now.ttl_deadline_secs, None, "{case}: no deadline");
                assert_eq!(now.governed_params.ttl, None, "{case}: no TTL");
                assert_eq!(
                    now.governed_params.memory_scope,
                    MemoryScope::Full,
                    "{case}"
                );
            }
        }
    }
}

/// One row of the per-model table: a governance model, the members beyond
/// Alice with their roles, and a setup step that runs before the proposal.
struct Row {
    name: &'static str,
    governance: GovernanceModelConfig,
    others: Vec<(DID, &'static str)>,
    suspend_carol_vote: bool,
}

fn every_member_rows() -> Vec<Row> {
    vec![
        Row {
            name: "SingleAdmin A, B",
            governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            others: vec![(bob(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "SingleAdmin A, B, C",
            governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            others: vec![(bob(), "member"), (carol(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "Threshold 2 of A, B, C",
            governance: GovernanceModelConfig::Threshold {
                threshold: 2,
                signers: vec![alice(), bob(), carol()],
                voting_window_secs: 86_400,
            },
            others: vec![(bob(), "member"), (carol(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "Majority A, B, C",
            governance: GovernanceModelConfig::Majority {
                voting_window_secs: 86_400,
                min_participation_bps: 5_000,
            },
            others: vec![(bob(), "member"), (carol(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "Unanimity A, B, C",
            governance: GovernanceModelConfig::Unanimity {
                voting_window_secs: 172_800,
            },
            others: vec![(bob(), "member"), (carol(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "Majority A, B; C without GovernanceVote",
            governance: GovernanceModelConfig::Majority {
                voting_window_secs: 86_400,
                min_participation_bps: 5_000,
            },
            others: vec![(bob(), "member"), (carol(), "member")],
            suspend_carol_vote: false,
        },
        Row {
            name: "Unanimity A, B; C's GovernanceVote suspended",
            governance: GovernanceModelConfig::Unanimity {
                voting_window_secs: 172_800,
            },
            // Bob approves the suspension through the checked vote path,
            // which needs his GovernanceVote; an admin holds it.
            others: vec![(bob(), "admin"), (carol(), "admin")],
            suspend_carol_vote: true,
        },
        Row {
            name: "SingleAdmin, one member",
            governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            others: vec![],
            suspend_carol_vote: false,
        },
        Row {
            name: "Unanimity, one member",
            governance: GovernanceModelConfig::Unanimity {
                voting_window_secs: 172_800,
            },
            others: vec![],
            suspend_carol_vote: false,
        },
    ]
}

/// Runs every row of the per-model table for `subject`: members approve in
/// order, Alice (the proposer) first; below the last member's approval the
/// proposal waits and nothing is decided; the last approval executes it.
async fn run_every_member_table(subject: Subject) {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    for (i, row) in every_member_rows().into_iter().enumerate() {
        let ctx_id = format!("ctx-every-member-{subject:?}-{i}");
        let case = format!("{subject:?}, {}", row.name);
        h.create(
            &ctx_id,
            row.governance.clone(),
            true,
            PromotionPolicy::Promotable,
            &row.others,
        )
        .await;
        if row.suspend_carol_vote {
            let (suspend, _, _) = h
                .sup
                .propose_governance_action(
                    &ctx_id,
                    &alice(),
                    GovernanceAction::SuspendCapability {
                        did: carol(),
                        capabilities: vec![Capability::GovernanceVote],
                    }
                    .try_into()
                    .expect("a plain action"),
                    &signer(&alice()),
                )
                .await
                .expect("propose the suspension");
            // The voters are the members holding GovernanceVote (spec 05
            // §5.13.3), Carol among them until the suspension executes, so
            // under Unanimity her approval is needed too.
            assert_eq!(
                h.approve(&ctx_id, &suspend.proposal_id, &bob()).await.ok(),
                Some(ProposalStatus::Pending),
                "{case}: Bob's approval leaves Carol's outstanding"
            );
            let suspended = h.approve(&ctx_id, &suspend.proposal_id, &carol()).await;
            assert!(
                matches!(suspended, Ok(ProposalStatus::Approved)),
                "{case}: the suspension executes, got {suspended:?}"
            );
            let roles = h.sup.get_role_state(&ctx_id).await.expect("role state");
            assert!(
                roles.denies(carol().as_ref(), &Capability::GovernanceVote),
                "{case}: Carol's GovernanceVote is suspended"
            );
        }
        if row.name.contains("without GovernanceVote") {
            let roles = h.sup.get_role_state(&ctx_id).await.expect("role state");
            assert!(
                !roles
                    .effective_capabilities(carol().as_ref())
                    .contains(&Capability::GovernanceVote),
                "{case}: Carol holds no GovernanceVote"
            );
        }
        let mut members = vec![alice()];
        members.extend(row.others.iter().map(|(did, _)| did.clone()));
        let before = h.before(&ctx_id).await;

        let proposal = h
            .propose(&ctx_id, &alice(), subject.action())
            .await
            .unwrap_or_else(|e| panic!("{case}: propose: {e:?}"));
        let id = proposal.proposal_id;
        if members.len() == 1 {
            assert_eq!(proposal.status, ProposalStatus::Approved, "{case}");
            h.assert_executed(&ctx_id, subject, &members, &before, &case)
                .await;
            continue;
        }
        h.assert_waiting(&ctx_id, &id, &before, &format!("{case} at 1"))
            .await;
        for (count, voter) in members.iter().enumerate().skip(1) {
            let status = h
                .approve(&ctx_id, &id, voter)
                .await
                .unwrap_or_else(|e| panic!("{case}: {voter}'s approval is accepted: {e:?}"));
            if count + 1 < members.len() {
                assert_eq!(status, ProposalStatus::Pending, "{case} at {}", count + 1);
                h.assert_waiting(&ctx_id, &id, &before, &format!("{case} at {}", count + 1))
                    .await;
            } else {
                assert_eq!(status, ProposalStatus::Approved, "{case}");
                h.assert_executed(&ctx_id, subject, &members, &before, &case)
                    .await;
            }
        }
        // Carol's approval counted above only because the action is one every
        // member approves: her vote on any other action is still refused.
        if row.suspend_carol_vote || row.name.contains("without GovernanceVote") {
            let change_role = h
                .propose(
                    &ctx_id,
                    &alice(),
                    GovernanceAction::ChangeRole {
                        did: bob(),
                        new_role: "moderator".into(),
                    },
                )
                .await
                .unwrap_or_else(|e| panic!("{case}: propose ChangeRole: {e:?}"));
            let refused = h.approve(&ctx_id, &change_role.proposal_id, &carol()).await;
            assert!(
                matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("governance:vote")),
                "{case}: Carol's vote on a ChangeRole is refused, got {refused:?}"
            );
        }
    }
}

/// A `Reject` from any member ends an `ExtendTtl` as rejected (spec 05
/// §5.10.1 step 6): Bob's rejection makes the proposal `Rejected` naming him,
/// no leaf lands, the deadline is unchanged, and a direct execute is refused.
#[tokio::test]
async fn a_rejection_from_any_member_ends_the_extension() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-rejected";
    let (_handle, id, before) = three_member_extension(&h, ctx_id, &[]).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.sup
        .dispatch_governance_command(
            scp_runtime_core::context::actor::commands::GovernanceCommand::RejectGovernanceProposal {
                payload: Box::new(
                    scp_runtime_core::context::actor::commands::VoteOnProposalPayload {
                        context_id: ctx_id.to_owned(),
                        proposal_id: id,
                        voter_did: bob(),
                        signer: signer(&bob()),
                    },
                ),
                reply: tx,
            },
        )
        .await
        .expect("dispatch the rejection");
    let status = rx
        .await
        .expect("the actor replies")
        .expect("Bob's rejection is accepted");
    assert_eq!(
        status,
        ProposalStatus::Rejected {
            reason: scp_protocol::context::governance::RejectionReason::UnanimityBroken {
                rejector: bob()
            }
        }
    );
    assert!(h.new_leaves(ctx_id, &before).is_empty(), "no leaf");
    assert_eq!(
        h.snapshot(ctx_id).await.ttl_deadline_secs,
        before.snapshot.ttl_deadline_secs
    );
    let refused = h.execute(ctx_id, &id).await;
    assert!(
        matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("not approved (status: Rejected")),
        "got {refused:?}"
    );
}

#[tokio::test]
async fn extend_ttl_waits_for_every_member_in_every_model() {
    run_every_member_table(Subject::ExtendTtl).await;
}

#[tokio::test]
async fn promote_context_waits_for_every_member_in_every_model() {
    run_every_member_table(Subject::PromoteContext).await;
}

/// A `SingleAdmin` context of Alice, Bob and Carol with an `ExtendTtl`
/// Alice proposed and `approvers` approved after her.
async fn three_member_extension(
    h: &EveryMember,
    ctx_id: &str,
    approvers: &[DID],
) -> (scp_runtime_core::context::ContextHandle, [u8; 32], Before) {
    use scp_protocol::context::params::PromotionPolicy;
    let handle = h
        .create(
            ctx_id,
            GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            true,
            PromotionPolicy::NoPromotion,
            &[(bob(), "member"), (carol(), "member")],
        )
        .await;
    let before = h.before(ctx_id).await;
    let proposal = h
        .propose(ctx_id, &alice(), Subject::ExtendTtl.action())
        .await
        .expect("propose");
    for voter in approvers {
        assert_eq!(
            h.approve(ctx_id, &proposal.proposal_id, voter).await.ok(),
            Some(ProposalStatus::Pending)
        );
    }
    (handle, proposal.proposal_id, before)
}

/// Fires the actor's governance timeout tick once: advances paused tokio
/// time past the 60-second interval, then yields until the actor has run.
async fn fire_governance_tick() {
    tokio::time::advance(std::time::Duration::from_secs(61)).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// A member added while a proposal waits must approve it too: the rule reads
/// the members at each evaluation, not at proposal time.
#[tokio::test]
async fn a_member_added_while_pending_must_approve_too() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-added";
    h.create(
        ctx_id,
        GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        true,
        PromotionPolicy::NoPromotion,
        &[(bob(), "member")],
    )
    .await;
    let before = h.before(ctx_id).await;
    let id = h
        .propose(ctx_id, &alice(), Subject::ExtendTtl.action())
        .await
        .expect("propose")
        .proposal_id;
    h.sup
        .test_insert_member(ctx_id, carol(), "member")
        .await
        .expect("insert Carol");

    assert_eq!(
        h.approve(ctx_id, &id, &bob()).await.ok(),
        Some(ProposalStatus::Pending)
    );
    h.assert_waiting(ctx_id, &id, &before, "after Bob, with Carol added")
        .await;
    assert_eq!(
        h.approve(ctx_id, &id, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob(), carol()],
        &before,
        "after Carol",
    )
    .await;
}

/// A member who leaves while a proposal waits no longer counts: once Alice
/// and Bob approved and Carol left, the next governance tick approves the
/// proposal and executes it over Alice and Bob, and a direct execute after
/// that is answered as already executed.
#[tokio::test(start_paused = true)]
async fn a_member_who_leaves_while_pending_no_longer_counts() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-removed";
    let (handle, id, before) = three_member_extension(&h, ctx_id, &[bob()]).await;
    h.sup
        .leave_context(handle.context_id(), &carol(), &carol())
        .await
        .expect("Carol leaves");
    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Pending);

    fire_governance_tick().await;
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob()],
        &before,
        "after Carol left and the tick",
    )
    .await;
    let again = h.execute(ctx_id, &id).await;
    assert!(
        matches!(&again, Err(ContextError::PermissionDenied(m)) if m.contains("already been executed")),
        "got {again:?}"
    );
}

/// A governed `RemoveMember` of the one member who had not approved lets the
/// next governance tick execute the extension: the tick approves it and runs
/// the execute the vote path runs, so the deadline rises by
/// `additional_secs` with one `TtlExtended` leaf over Alice and Bob.
#[tokio::test(start_paused = true)]
async fn removing_the_last_holdout_lets_the_tick_execute_the_extension() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-remove-holdout";
    let (_handle, id, _) = three_member_extension(&h, ctx_id, &[bob()]).await;
    let removal = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: carol(),
                reason: None,
            },
        )
        .await
        .expect("propose the removal");
    assert_eq!(
        removal.status,
        ProposalStatus::Approved,
        "the admin's removal executes when proposed"
    );
    let before = h.before(ctx_id).await;
    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Pending);
    assert_eq!(before.snapshot.ttl_deadline_secs, Some(EM_T0 + EM_TTL_SECS));

    fire_governance_tick().await;
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob()],
        &before,
        "after the removal and one tick",
    )
    .await;
}

/// A member who leaves and is admitted again carries no earlier approval
/// back: Carol's approval before she left does not count, so Bob's approval
/// leaves the proposal waiting until Carol approves again.
#[tokio::test]
async fn a_member_removed_and_readmitted_approves_again() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-readmitted";
    let (handle, id, before) = three_member_extension(&h, ctx_id, &[carol()]).await;
    h.sup
        .leave_context(handle.context_id(), &carol(), &carol())
        .await
        .expect("Carol leaves");
    h.sup
        .test_insert_member(ctx_id, carol(), "member")
        .await
        .expect("Carol is admitted again");

    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Pending);
    assert_eq!(
        h.approve(ctx_id, &id, &bob()).await.ok(),
        Some(ProposalStatus::Pending)
    );
    h.assert_waiting(ctx_id, &id, &before, "Carol's earlier approval dropped")
        .await;
    assert_eq!(
        h.approve(ctx_id, &id, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob(), carol()],
        &before,
        "after Carol approves again",
    )
    .await;
}

/// A proposal still missing an approval when its voting window ends expires:
/// the tick marks it `Expired`, a later approval and a direct execute are
/// refused, and the deadline never moves.
#[tokio::test(start_paused = true)]
async fn an_extension_short_of_an_approval_expires_with_its_window() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-expired";
    let (_handle, id, before) = three_member_extension(&h, ctx_id, &[bob()]).await;

    h.clock
        .advance(scp_protocol::context::governance::every_member::SINGLE_ADMIN_VOTING_WINDOW_SECS);
    fire_governance_tick().await;
    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Expired);
    let late = h.approve(ctx_id, &id, &carol()).await;
    assert!(
        late.is_err(),
        "an approval after expiry is refused, got {late:?}"
    );
    let refused = h.execute(ctx_id, &id).await;
    assert!(
        matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("not approved (status: Expired")),
        "got {refused:?}"
    );
    assert!(h.new_leaves(ctx_id, &before).is_empty());
    assert_eq!(
        h.snapshot(ctx_id).await.ttl_deadline_secs,
        before.snapshot.ttl_deadline_secs
    );
}

/// A departed member's approval leaves an `Approved` proposal that has not
/// executed, and the executor re-checks the rule before the replay marker and
/// invalidates a proposal that fails it, so it never executes later. Every
/// member approved, but the execute Carol's approval started failed on an
/// event-log read before any effect, so the proposal waits `Approved` and
/// tracked for conflicts. Carol leaves and is admitted again: her approval left
/// with her, so the direct execute is refused naming one missing approval of
/// three; the proposal is `Invalidated`; the snapshot holds no replay marker
/// and no conflict-tracking entry for it. After Carol leaves again a direct
/// execute is still refused, and the deadline never moved.
#[tokio::test(start_paused = true)]
async fn a_refused_extension_never_executes_later() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-invalidated";
    let (handle, id, before) = three_member_extension(&h, ctx_id, &[bob()]).await;
    h.fail_reads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = h.approve(ctx_id, &id, &carol()).await;
    h.fail_reads
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        matches!(&failed, Err(ContextError::EventLogFailed(_))),
        "the execute Carol's approval starts fails, got {failed:?}"
    );
    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Approved);
    assert!(
        h.snapshot(ctx_id)
            .await
            .approved_proposals
            .contains_key(&id),
        "the approved proposal is tracked for conflicts"
    );
    assert!(h.new_leaves(ctx_id, &before).is_empty());
    h.sup
        .leave_context(handle.context_id(), &carol(), &carol())
        .await
        .expect("Carol leaves");
    h.sup
        .test_insert_member(ctx_id, carol(), "member")
        .await
        .expect("Carol is admitted again");

    let refused = h.execute(ctx_id, &id).await;
    assert!(
        matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("1 of 3 members")),
        "got {refused:?}"
    );
    assert!(
        matches!(
            h.status(ctx_id, &id).await,
            ProposalStatus::Invalidated { .. }
        ),
        "the refused proposal is invalidated"
    );
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        !snapshot.executed_proposals.contains(&id),
        "no replay marker"
    );
    assert!(
        !snapshot.approved_proposals.contains_key(&id),
        "no conflict-tracking entry"
    );

    h.sup
        .leave_context(handle.context_id(), &carol(), &carol())
        .await
        .expect("Carol leaves again");
    let again = h.execute(ctx_id, &id).await;
    assert!(
        matches!(&again, Err(ContextError::PermissionDenied(m)) if m.contains("not approved (status: Invalidated")),
        "got {again:?}"
    );
    assert!(h.new_leaves(ctx_id, &before).is_empty());
    assert_eq!(
        h.snapshot(ctx_id).await.ttl_deadline_secs,
        before.snapshot.ttl_deadline_secs
    );
}

/// An `ExtendTtl` in a context with no TTL, and a `PromoteContext` in a
/// context that cannot be promoted, are refused when proposed: no proposal
/// is recorded and no leaf lands (spec 07 §7.3.1.1 step 1.6).
#[tokio::test]
async fn an_action_the_context_can_never_execute_is_refused_at_proposal() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let cases = [
        (
            "ExtendTtl without a TTL",
            false,
            PromotionPolicy::Promotable,
            Subject::ExtendTtl,
            "has none",
        ),
        (
            "PromoteContext in a NoPromotion context",
            true,
            PromotionPolicy::NoPromotion,
            Subject::PromoteContext,
            "promotion",
        ),
        (
            "PromoteContext without a TTL",
            false,
            PromotionPolicy::Promotable,
            Subject::PromoteContext,
            "has none",
        ),
    ];
    for (i, (case, ttl, promotion, subject, says)) in cases.into_iter().enumerate() {
        let ctx_id = format!("ctx-every-member-refused-{i}");
        h.create(
            &ctx_id,
            GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            ttl,
            promotion,
            &[],
        )
        .await;
        let deadline = h.snapshot(&ctx_id).await.ttl_deadline_secs;
        let refused = h.propose(&ctx_id, &alice(), subject.action()).await;
        assert!(
            matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains(says)),
            "{case}: got {refused:?}"
        );
        assert!(
            h.sup
                .list_proposals(&ctx_id)
                .await
                .expect("list")
                .is_empty(),
            "{case}: no proposal is recorded"
        );
        assert!(h.decision_leaves(&ctx_id).is_empty(), "{case}: no leaf");
        let snapshot = h.snapshot(&ctx_id).await;
        assert_eq!(snapshot.governed_params.ttl.is_some(), ttl, "{case}");
        assert_eq!(snapshot.ttl_deadline_secs, deadline, "{case}: deadline");
        assert_eq!(
            snapshot.ttl_deadline_secs.is_some(),
            ttl,
            "{case}: a context keeps a deadline exactly when it has a TTL"
        );
    }
}

/// A vote cast at or after the voting deadline is refused before any tick
/// marks the proposal `Expired`: Carol's approval, which would complete the
/// set, and Bob's withdrawal both fail, the proposal stays `Pending`, and no
/// leaf lands.
#[tokio::test]
async fn a_vote_at_the_deadline_is_refused_without_a_tick() {
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-late-vote";
    let (_handle, id, before) = three_member_extension(&h, ctx_id, &[bob()]).await;
    h.clock
        .advance(scp_protocol::context::governance::every_member::SINGLE_ADMIN_VOTING_WINDOW_SECS);

    let approval = h.approve(ctx_id, &id, &carol()).await;
    assert!(
        approval.is_err(),
        "a late approval is refused, got {approval:?}"
    );
    let withdrawal = h.sup.withdraw_governance_vote(ctx_id, &id, &bob()).await;
    assert!(
        withdrawal.is_err(),
        "a late withdrawal is refused, got {withdrawal:?}"
    );
    let proposal = h
        .sup
        .get_proposal(ctx_id, &id)
        .await
        .expect("the proposal is tracked");
    assert_eq!(proposal.status, ProposalStatus::Pending);
    assert_eq!(
        proposal.approvals.len(),
        2,
        "Alice's and Bob's approvals stay"
    );
    assert!(h.new_leaves(ctx_id, &before).is_empty());
    assert_eq!(
        h.snapshot(ctx_id).await.ttl_deadline_secs,
        before.snapshot.ttl_deadline_secs
    );
}

/// The model still decides who may propose either action. Under
/// `SingleAdmin`, Bob holds the `admin` role but is not the context's admin;
/// under `Threshold`, Carol holds the `admin` role but is not a signer. Each
/// holds `governance:propose`, and each is refused for both actions, with no
/// proposal recorded and no leaf.
#[tokio::test]
async fn a_member_the_model_does_not_admit_cannot_propose_either_action() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let cases = [
        (
            "SingleAdmin, Bob not the admin",
            GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            vec![(bob(), "admin")],
            bob(),
            "not the admin",
        ),
        (
            "Threshold, Carol not a signer",
            GovernanceModelConfig::Threshold {
                threshold: 2,
                signers: vec![alice(), bob()],
                voting_window_secs: 86_400,
            },
            vec![(bob(), "member"), (carol(), "admin")],
            carol(),
            "signer",
        ),
    ];
    for (i, (case, governance, others, proposer, says)) in cases.into_iter().enumerate() {
        let ctx_id = format!("ctx-every-member-proposer-{i}");
        h.create(
            &ctx_id,
            governance,
            true,
            PromotionPolicy::Promotable,
            &others,
        )
        .await;
        for subject in [Subject::ExtendTtl, Subject::PromoteContext] {
            let refused = h.propose(&ctx_id, &proposer, subject.action()).await;
            assert!(
                matches!(&refused, Err(ContextError::GovernanceFailed(m)) if m.contains(says)),
                "{case}, {subject:?}: got {refused:?}"
            );
        }
        assert!(
            h.sup
                .list_proposals(&ctx_id)
                .await
                .expect("list")
                .is_empty(),
            "{case}: no proposal is recorded"
        );
        assert!(h.decision_leaves(&ctx_id).is_empty(), "{case}: no leaf");
    }
}

/// A signer who leaves the signer set stays a member, so its approval of an
/// `ExtendTtl` stays. `Threshold` 2 of Alice, Bob and Carol: Alice proposes an
/// extension and Bob approves; a `RemoveSigner` of Bob, approved by Carol,
/// executes; Carol's approval of the extension then executes it over all
/// three, Bob included.
#[tokio::test]
async fn a_signer_removed_from_the_signer_set_keeps_its_extension_approval() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-remove-signer";
    h.create(
        ctx_id,
        GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice(), bob(), carol()],
            voting_window_secs: 86_400,
        },
        true,
        PromotionPolicy::NoPromotion,
        &[(bob(), "member"), (carol(), "member")],
    )
    .await;
    let extension = h
        .propose(ctx_id, &alice(), Subject::ExtendTtl.action())
        .await
        .expect("propose the extension")
        .proposal_id;
    assert_eq!(
        h.approve(ctx_id, &extension, &bob()).await.ok(),
        Some(ProposalStatus::Pending)
    );
    let removal = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveSigner { did: bob() },
        )
        .await
        .expect("propose the RemoveSigner")
        .proposal_id;
    assert_eq!(
        h.approve(ctx_id, &removal, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    let before = h.before(ctx_id).await;
    let role_state = &before.snapshot.role_state;
    assert!(
        !role_state.signers.contains(bob().as_ref()),
        "Bob left the signer set"
    );
    assert!(
        role_state.members.contains(bob().as_ref()),
        "Bob stays a member"
    );
    assert_eq!(h.status(ctx_id, &extension).await, ProposalStatus::Pending);

    assert_eq!(
        h.approve(ctx_id, &extension, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob(), carol()],
        &before,
        "after Carol, with Bob's approval kept",
    )
    .await;
}

/// An executed proposal is answered as already executed before any check
/// that writes. Alice alone extends the TTL of her one-member context; Bob
/// joins; a direct execute of the same proposal is refused as already
/// executed, the proposal stays `Approved`, not `Invalidated`, and no second
/// leaf lands.
#[tokio::test]
async fn an_executed_extension_stays_executed_when_a_member_joins() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let ctx_id = "ctx-every-member-replay";
    h.create(
        ctx_id,
        GovernanceModelConfig::SingleAdmin { admin_did: alice() },
        true,
        PromotionPolicy::NoPromotion,
        &[],
    )
    .await;
    let before = h.before(ctx_id).await;
    let proposal = h
        .propose(ctx_id, &alice(), Subject::ExtendTtl.action())
        .await
        .expect("propose");
    assert_eq!(proposal.status, ProposalStatus::Approved);
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice()],
        &before,
        "Alice alone",
    )
    .await;
    let executed = h.before(ctx_id).await;
    h.sup
        .test_insert_member(ctx_id, bob(), "member")
        .await
        .expect("Bob joins");

    let again = h.execute(ctx_id, &proposal.proposal_id).await;
    assert!(
        matches!(&again, Err(ContextError::PermissionDenied(m)) if m.contains("already been executed")),
        "got {again:?}"
    );
    assert_eq!(
        h.status(ctx_id, &proposal.proposal_id).await,
        ProposalStatus::Approved
    );
    assert!(h.new_leaves(ctx_id, &executed).is_empty(), "no second leaf");
    assert_eq!(
        h.snapshot(ctx_id).await.ttl_deadline_secs,
        executed.snapshot.ttl_deadline_secs
    );
}

/// The `Majority` voting window of a context the Supervisor creates.
const EM_MAJORITY_WINDOW_SECS: u64 = 86_400;

/// A `Majority` context of Alice and `others`, each holding `GovernanceVote`
/// through the `admin` role, so every one is a voter (spec 05 §5.13.3).
async fn majority_context(
    h: &EveryMember,
    ctx_id: &str,
    others: &[DID],
) -> scp_runtime_core::context::ContextHandle {
    use scp_protocol::context::params::PromotionPolicy;
    let roles: Vec<(DID, &str)> = others.iter().map(|d| (d.clone(), "admin")).collect();
    h.create(
        ctx_id,
        GovernanceModelConfig::Majority {
            voting_window_secs: 86_400,
            min_participation_bps: 5_000,
        },
        false,
        PromotionPolicy::NoPromotion,
        &roles,
    )
    .await
}

/// A `Majority` proposal the deadline arm of ADR-031 §4c approves below
/// `floor(eligible / 2) + 1` approvals never executes (spec 07 §7.3.1.1).
/// For five and for four eligible voters, Alice and Bob approve and Carol
/// rejects, so approvals exceed rejections at the participation minimum; the
/// voting window ends and one tick resolves the proposal `Approved`. The tick's
/// execute is refused: no leaf lands and Eve stays a member. A direct execute
/// returns `MajorityFloorNotMet` naming two approvals of the floor, and the
/// proposal stays `Approved`, as the engine resolved it, with no replay marker.
#[tokio::test(start_paused = true)]
async fn a_majority_proposal_below_the_floor_never_executes() {
    for (eligible, others, required) in [
        (5, vec![bob(), carol(), dave(), eve()], 3),
        (4, vec![bob(), carol(), eve()], 3),
    ] {
        let h = EveryMember::new();
        let ctx_id = format!("ctx-majority-floor-{eligible}");
        let _handle = majority_context(&h, &ctx_id, &others).await;
        let id = h
            .propose(
                &ctx_id,
                &alice(),
                GovernanceAction::RemoveMember {
                    did: eve(),
                    reason: None,
                },
            )
            .await
            .expect("propose")
            .proposal_id;
        for voter in [alice(), bob()] {
            assert_eq!(
                h.approve(&ctx_id, &id, &voter).await.ok(),
                Some(ProposalStatus::Pending),
                "{eligible}"
            );
        }
        assert_eq!(
            h.reject(&ctx_id, &id, &carol()).await.ok(),
            Some(ProposalStatus::Pending),
            "{eligible}"
        );
        let before = h.before(&ctx_id).await;

        h.clock.advance(EM_MAJORITY_WINDOW_SECS);
        fire_governance_tick().await;
        assert_eq!(
            h.status(&ctx_id, &id).await,
            ProposalStatus::Approved,
            "{eligible}"
        );
        assert!(
            h.new_leaves(&ctx_id, &before).is_empty(),
            "{eligible}: no leaf"
        );
        assert!(
            h.snapshot(&ctx_id)
                .await
                .role_state
                .members
                .contains(eve().as_ref()),
            "{eligible}: Eve stays a member"
        );

        let refused = h.execute(&ctx_id, &id).await;
        assert!(
            matches!(
                refused,
                Err(ContextError::MajorityFloorNotMet { approvals: 2, required: r, eligible: e })
                    if r == required && e == eligible
            ),
            "{eligible}: got {refused:?}"
        );
        assert_eq!(
            h.status(&ctx_id, &id).await,
            ProposalStatus::Approved,
            "{eligible}"
        );
        let snapshot = h.snapshot(&ctx_id).await;
        assert!(
            !snapshot.executed_proposals.contains(&id),
            "{eligible}: no marker"
        );
        assert!(
            snapshot.role_state.members.contains(eve().as_ref()),
            "{eligible}"
        );
        assert!(
            h.new_leaves(&ctx_id, &before).is_empty(),
            "{eligible}: no leaf"
        );
    }
}

/// The same proposal with a third approval reaches the floor of five
/// eligible voters and executes: Dave's approval, after Alice's and Bob's and
/// Carol's rejection, removes Eve and lands the action's leaf.
#[tokio::test]
async fn a_majority_proposal_at_the_floor_executes() {
    let h = EveryMember::new();
    let ctx_id = "ctx-majority-floor-met";
    let _handle = majority_context(&h, ctx_id, &[bob(), carol(), dave(), eve()]).await;
    let id = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::RemoveMember {
                did: eve(),
                reason: None,
            },
        )
        .await
        .expect("propose")
        .proposal_id;
    h.approve(ctx_id, &id, &alice()).await.expect("Alice");
    h.approve(ctx_id, &id, &bob()).await.expect("Bob");
    h.reject(ctx_id, &id, &carol()).await.expect("Carol");
    let before = h.before(ctx_id).await;
    assert_eq!(
        h.approve(ctx_id, &id, &dave()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    let snapshot = h.snapshot(ctx_id).await;
    assert!(snapshot.executed_proposals.contains(&id));
    assert!(
        !snapshot.role_state.members.contains(eve().as_ref()),
        "Eve is removed"
    );
    assert_eq!(
        h.new_leaves(ctx_id, &before)
            .iter()
            .map(|e| e.event_type)
            .collect::<Vec<_>>(),
        vec![scp_event_log::EventType::GovernanceActionExecuted]
    );
}

/// A voter that departs without approving lowers `eligible`, and the floor
/// with it: of Alice, Bob, Carol and Dave, Alice and Bob approve (two of the
/// floor three); a tick records the four members; Dave leaves, and the next
/// tick approves the proposal and executes it, two of the floor two.
#[tokio::test(start_paused = true)]
async fn a_departure_that_brings_a_majority_proposal_to_the_floor_executes_on_the_tick() {
    let h = EveryMember::new();
    let ctx_id = "ctx-majority-floor-departure";
    let handle = majority_context(&h, ctx_id, &[bob(), carol(), dave()]).await;
    let id = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: carol(),
                new_role: "observer".into(),
            },
        )
        .await
        .expect("propose")
        .proposal_id;
    h.approve(ctx_id, &id, &alice()).await.expect("Alice");
    assert_eq!(
        h.approve(ctx_id, &id, &bob()).await.ok(),
        Some(ProposalStatus::Pending),
        "two of four is below the floor"
    );
    // A first tick records the members, so the next one sees Dave's departure.
    fire_governance_tick().await;
    assert_eq!(h.status(ctx_id, &id).await, ProposalStatus::Pending);
    h.sup
        .leave_context(handle.context_id(), &dave(), &dave())
        .await
        .expect("Dave leaves");
    let before = h.before(ctx_id).await;

    fire_governance_tick().await;
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        snapshot.executed_proposals.contains(&id),
        "the tick executed it"
    );
    assert_eq!(
        h.new_leaves(ctx_id, &before)
            .iter()
            .map(|e| e.event_type)
            .collect::<Vec<_>>(),
        vec![scp_event_log::EventType::GovernanceActionExecuted]
    );
}

/// `ExtendTtl` keeps its own row under `Majority`: Alice is the one member
/// holding `governance:vote`, so her approval is a majority of the voters
/// (spec 05 §5.13.3), and the extension still waits for Bob, a member
/// without the vote, then executes on every member's approval.
#[tokio::test]
async fn an_extension_under_majority_waits_for_every_member_past_a_voter_majority() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let ctx_id = "ctx-majority-extension";
    let handle = h
        .sup
        .create_context(
            ctx_id.into(),
            ContextParams {
                ceiling: governance_ceiling(),
                governance: GovernanceModelConfig::Majority {
                    voting_window_secs: 86_400,
                    min_participation_bps: 5_000,
                },
                promotion_policy: PromotionPolicy::NoPromotion,
                ttl: Some(std::time::Duration::from_secs(EM_TTL_SECS)),
                ..ContextParams::for_test_by(&alice())
            },
            alice(),
            None,
            Vec::new(),
        )
        .await
        .expect("create the context");
    drop(handle);
    h.sup
        .test_insert_member(ctx_id, bob(), "member")
        .await
        .expect("insert Bob");
    let roles = h.sup.get_role_state(ctx_id).await.expect("role state");
    assert!(
        !roles
            .effective_capabilities(bob().as_ref())
            .contains(&Capability::GovernanceVote),
        "Bob holds no governance:vote"
    );
    let before = h.before(ctx_id).await;
    let id = h
        .propose(ctx_id, &alice(), Subject::ExtendTtl.action())
        .await
        .expect("propose")
        .proposal_id;
    h.assert_waiting(ctx_id, &id, &before, "before Bob").await;
    assert_eq!(
        h.approve(ctx_id, &id, &bob()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    h.assert_executed(
        ctx_id,
        Subject::ExtendTtl,
        &[alice(), bob()],
        &before,
        "every member approved",
    )
    .await;
}

/// The tick resolves a `Majority` action at its deadline, and the floor of
/// spec 07 §7.3.1.1 holds it back (ADR-031 §4c and §5). The voters are the
/// four members holding `governance:vote` (spec 05 §5.13.3), so the floor
/// needs three. Alice and Bob approve: two of four is not a majority, so no
/// vote resolves the proposal. At the deadline, participation is half and
/// approvals exceed rejections, so the tick resolves it `Approved`; two
/// approvals are below the floor, so nothing executes: Carol stays an admin
/// and no `GovernanceActionExecuted` leaf lands.
#[tokio::test(start_paused = true)]
async fn the_tick_resolves_a_majority_deadline_approval_and_the_floor_holds_it() {
    use scp_protocol::context::params::PromotionPolicy;
    let h = EveryMember::new();
    let ctx_id = "ctx-majority-deadline-tick";
    let _handle = h
        .create(
            ctx_id,
            GovernanceModelConfig::Majority {
                voting_window_secs: 86_400,
                min_participation_bps: 5_000,
            },
            false,
            PromotionPolicy::NoPromotion,
            &[(bob(), "admin"), (carol(), "admin"), (dave(), "admin")],
        )
        .await;
    let id = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: carol(),
                new_role: "observer".into(),
            },
        )
        .await
        .expect("propose")
        .proposal_id;
    for voter in [alice(), bob()] {
        assert_eq!(
            h.approve(ctx_id, &id, &voter).await.ok(),
            Some(ProposalStatus::Pending),
            "no vote resolves two of four"
        );
    }
    let before = h.before(ctx_id).await;

    h.clock.advance(EM_MAJORITY_WINDOW_SECS);
    fire_governance_tick().await;
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        !snapshot.executed_proposals.contains(&id),
        "the floor holds the action back"
    );
    assert!(
        !h.new_leaves(ctx_id, &before)
            .iter()
            .any(|e| e.event_type == scp_event_log::EventType::GovernanceActionExecuted),
        "no GovernanceActionExecuted leaf lands"
    );
    let status = h
        .sup
        .get_proposal(ctx_id, &id)
        .await
        .expect("the proposal")
        .status;
    assert_eq!(status, ProposalStatus::Approved, "the tick resolved it");
    let carol_role = h
        .sup
        .get_role_state(ctx_id)
        .await
        .expect("role state")
        .assignment(carol().as_ref())
        .map(|a| a.role_name.clone());
    assert_eq!(carol_role.as_deref(), Some("admin"));
}

/// A member removed and admitted again carries no earlier vote on a
/// model-engine proposal back (ADR-031 §5 "Voter departure"): Bob approves a
/// `Majority` `ChangeRole`, leaves, and is admitted again with no tick
/// between, and the proposal holds Alice's approval alone.
#[tokio::test]
async fn a_member_removed_and_readmitted_votes_again_on_a_majority_action() {
    let h = EveryMember::new();
    let ctx_id = "ctx-majority-readmitted";
    let handle = majority_context(&h, ctx_id, &[bob(), carol(), dave()]).await;
    let id = h
        .propose(
            ctx_id,
            &alice(),
            GovernanceAction::ChangeRole {
                did: carol(),
                new_role: "observer".into(),
            },
        )
        .await
        .expect("propose")
        .proposal_id;
    for voter in [alice(), bob()] {
        assert_eq!(
            h.approve(ctx_id, &id, &voter).await.ok(),
            Some(ProposalStatus::Pending)
        );
    }
    h.sup
        .leave_context(handle.context_id(), &bob(), &bob())
        .await
        .expect("Bob leaves");
    h.sup
        .test_insert_member(ctx_id, bob(), "admin")
        .await
        .expect("Bob is admitted again");

    let proposal = h.sup.get_proposal(ctx_id, &id).await.expect("the proposal");
    assert_eq!(proposal.status, ProposalStatus::Pending);
    assert_eq!(
        proposal
            .approvals
            .iter()
            .map(|v| v.voter_did.clone())
            .collect::<Vec<_>>(),
        vec![alice()],
        "Bob's approval left with him"
    );
}

/// The role `did` holds in `ctx_id`.
async fn role_of(h: &EveryMember, ctx_id: &str, did: &DID) -> Option<String> {
    h.sup
        .get_role_state(ctx_id)
        .await
        .and_then(|r| r.assignment(did.as_ref()).map(|a| a.role_name.clone()))
}

/// `ChangeRole` of Eve to `role`.
fn eve_to(role: &str) -> GovernanceAction {
    GovernanceAction::ChangeRole {
        did: eve(),
        new_role: role.into(),
    }
}

/// The governance-decision leaf types of `ctx_id`, in log order: conflict
/// detection and resolution, and executed actions.
fn gov_leaves(h: &EveryMember, ctx_id: &str) -> Vec<scp_event_log::EventType> {
    h.sup
        .event_log_entries(&scp_protocol::context::context_id_bytes(ctx_id))
        .expect("read the log")
        .expect("the log is loaded")
        .into_iter()
        .map(|e| e.event_type)
        .filter(|t| {
            matches!(
                t,
                scp_event_log::EventType::GovernanceConflictDetected
                    | scp_event_log::EventType::GovernanceConflictResolved
                    | scp_event_log::EventType::GovernanceActionExecuted
            )
        })
        .collect()
}

/// The governance-decision leaf types `ctx_id` appended after the first
/// `before` of them.
fn leaf_types(h: &EveryMember, ctx_id: &str, before: usize) -> Vec<scp_event_log::EventType> {
    gov_leaves(h, ctx_id).split_off(before)
}

/// In a five-voter `Majority` context, Alice and Bob approve P1 (Eve to
/// observer) and Carol rejects it, and the voting window ends: P1 holds two
/// of the floor three.
async fn below_floor_p1(
    h: &EveryMember,
    ctx_id: &str,
) -> scp_protocol::context::governance::ProposalId {
    let id = h
        .propose(ctx_id, &alice(), eve_to("observer"))
        .await
        .expect("propose P1")
        .proposal_id;
    h.approve(ctx_id, &id, &alice()).await.expect("Alice");
    h.approve(ctx_id, &id, &bob()).await.expect("Bob");
    h.reject(ctx_id, &id, &carol()).await.expect("Carol");
    h.clock.advance(EM_MAJORITY_WINDOW_SECS);
    id
}

/// A `Majority` proposal the tick approves below the floor never enters
/// conflict tracking, so a conflicting proposal that meets the floor executes
/// on its last vote. P1 (Eve to observer) resolves `Approved` on the tick at
/// two of three and is held back and absent from `approved_proposals`; P2
/// (Eve to member) takes three approvals and executes, with no conflict leaf.
#[tokio::test(start_paused = true)]
async fn a_proposal_below_the_floor_never_blocks_a_conflicting_vote() {
    let h = EveryMember::new();
    let ctx_id = "ctx-floor-no-conflict-vote";
    let _handle = majority_context(&h, ctx_id, &[bob(), carol(), dave(), eve()]).await;
    let p1 = below_floor_p1(&h, ctx_id).await;
    fire_governance_tick().await;
    assert_eq!(h.status(ctx_id, &p1).await, ProposalStatus::Approved);
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        !snapshot.approved_proposals.contains_key(&p1),
        "P1 is never tracked"
    );
    assert!(!snapshot.executed_proposals.contains(&p1));

    let p2 = h
        .propose(ctx_id, &alice(), eve_to("member"))
        .await
        .expect("propose P2")
        .proposal_id;
    h.approve(ctx_id, &p2, &alice()).await.expect("Alice");
    h.approve(ctx_id, &p2, &bob()).await.expect("Bob");
    let before = gov_leaves(&h, ctx_id).len();
    assert_eq!(
        h.approve(ctx_id, &p2, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    assert!(h.snapshot(ctx_id).await.executed_proposals.contains(&p2));
    assert_eq!(role_of(&h, ctx_id, &eve()).await.as_deref(), Some("member"));
    assert_eq!(
        leaf_types(&h, ctx_id, before),
        vec![scp_event_log::EventType::GovernanceActionExecuted]
    );
}

/// A late approval that resolves a `Majority` proposal below the floor
/// returns `Ok(Approved)`, as a freeze hold does, and the late vote is not
/// recorded under either hold: the engine resolves a vote cast after the
/// deadline without recording it. Dave's approval after P1's window resolves
/// it at two of three; P1 is held, untracked and unexecuted. P2 (Eve to
/// member), approved by Alice and Bob, then resolves `Approved` on the tick
/// once Carol and Dave leave (two of three, the floor two of Alice, Bob and
/// Eve) and executes despite the conflicting P1.
#[tokio::test(start_paused = true)]
async fn a_late_vote_below_the_floor_returns_approved_and_never_blocks_the_tick() {
    let h = EveryMember::new();
    let ctx_id = "ctx-floor-late-vote";
    let handle = majority_context(&h, ctx_id, &[bob(), carol(), dave(), eve()]).await;
    let p1 = below_floor_p1(&h, ctx_id).await;
    assert_eq!(
        h.approve(ctx_id, &p1, &dave()).await.ok(),
        Some(ProposalStatus::Approved),
        "a counted vote the floor holds back returns Approved"
    );
    let proposal = h.sup.get_proposal(ctx_id, &p1).await.expect("P1");
    assert!(
        proposal.approvals.iter().all(|v| v.voter_did != dave()),
        "the late vote is not recorded"
    );
    let snapshot = h.snapshot(ctx_id).await;
    assert!(!snapshot.approved_proposals.contains_key(&p1));
    assert!(!snapshot.executed_proposals.contains(&p1));
    assert_eq!(role_of(&h, ctx_id, &eve()).await.as_deref(), Some("admin"));

    let p2 = h
        .propose(ctx_id, &alice(), eve_to("member"))
        .await
        .expect("propose P2")
        .proposal_id;
    h.approve(ctx_id, &p2, &alice()).await.expect("Alice");
    h.approve(ctx_id, &p2, &bob()).await.expect("Bob");
    // A first tick records the members, so the next one sees the departures.
    fire_governance_tick().await;
    for leaver in [carol(), dave()] {
        h.sup
            .leave_context(handle.context_id(), &leaver, &leaver)
            .await
            .expect("leave");
    }
    let before = gov_leaves(&h, ctx_id).len();
    fire_governance_tick().await;
    assert!(h.snapshot(ctx_id).await.executed_proposals.contains(&p2));
    assert_eq!(role_of(&h, ctx_id, &eve()).await.as_deref(), Some("member"));
    assert_eq!(
        leaf_types(&h, ctx_id, before),
        vec![scp_event_log::EventType::GovernanceActionExecuted]
    );
}

/// P1, Eve to the undefined role `ghost`, reaches `Approved` on Alice's,
/// Bob's and Carol's approvals; conflict detection tracks it and its execute
/// fails, so it stays in `approved_proposals`.
async fn tracked_unexecuted_p1(
    h: &EveryMember,
    ctx_id: &str,
) -> scp_protocol::context::governance::ProposalId {
    let id = h
        .propose(ctx_id, &alice(), eve_to("ghost"))
        .await
        .expect("propose P1")
        .proposal_id;
    h.approve(ctx_id, &id, &alice()).await.expect("Alice");
    h.approve(ctx_id, &id, &bob()).await.expect("Bob");
    assert!(
        h.approve(ctx_id, &id, &carol()).await.is_err(),
        "the execute of an undefined role fails"
    );
    let snapshot = h.snapshot(ctx_id).await;
    assert!(
        snapshot.approved_proposals.contains_key(&id),
        "P1 stays tracked"
    );
    assert!(!snapshot.executed_proposals.contains(&id));
    id
}

/// A later conflicting proposal that a vote approves loses conflict
/// detection to the tracked P1 (ADR-031 §7): P2 (Eve to observer) takes three
/// approvals, the vote returns `Approved`, its action does not run, one
/// `GovernanceConflictResolved` leaf lands and no executed leaf, and P2 is
/// absent from `approved_proposals`.
#[tokio::test]
async fn a_conflict_loser_its_last_vote_approves_does_not_execute() {
    let h = EveryMember::new();
    let ctx_id = "ctx-conflict-loser-vote";
    let _handle = majority_context(&h, ctx_id, &[bob(), carol(), dave(), eve()]).await;
    let _p1 = tracked_unexecuted_p1(&h, ctx_id).await;
    let p2 = h
        .propose(ctx_id, &alice(), eve_to("observer"))
        .await
        .expect("propose P2")
        .proposal_id;
    h.approve(ctx_id, &p2, &alice()).await.expect("Alice");
    h.approve(ctx_id, &p2, &bob()).await.expect("Bob");
    let before = gov_leaves(&h, ctx_id).len();
    assert_eq!(
        h.approve(ctx_id, &p2, &carol()).await.ok(),
        Some(ProposalStatus::Approved)
    );
    let snapshot = h.snapshot(ctx_id).await;
    assert!(!snapshot.executed_proposals.contains(&p2));
    assert!(!snapshot.approved_proposals.contains_key(&p2));
    assert_eq!(role_of(&h, ctx_id, &eve()).await.as_deref(), Some("admin"));
    assert_eq!(
        leaf_types(&h, ctx_id, before),
        vec![scp_event_log::EventType::GovernanceConflictResolved]
    );
}

/// The same loss when the tick approves the later proposal: P2 (Eve to
/// observer), approved by Alice and Bob, resolves `Approved` on the tick once
/// Carol and Dave leave, loses to the tracked P1, and does not run.
#[tokio::test(start_paused = true)]
async fn a_conflict_loser_the_tick_approves_does_not_execute() {
    let h = EveryMember::new();
    let ctx_id = "ctx-conflict-loser-tick";
    let handle = majority_context(&h, ctx_id, &[bob(), carol(), dave(), eve()]).await;
    let _p1 = tracked_unexecuted_p1(&h, ctx_id).await;
    let p2 = h
        .propose(ctx_id, &alice(), eve_to("observer"))
        .await
        .expect("propose P2")
        .proposal_id;
    h.approve(ctx_id, &p2, &alice()).await.expect("Alice");
    h.approve(ctx_id, &p2, &bob()).await.expect("Bob");
    fire_governance_tick().await;
    for leaver in [carol(), dave()] {
        h.sup
            .leave_context(handle.context_id(), &leaver, &leaver)
            .await
            .expect("leave");
    }
    let before = gov_leaves(&h, ctx_id).len();
    fire_governance_tick().await;
    assert_eq!(h.status(ctx_id, &p2).await, ProposalStatus::Approved);
    let snapshot = h.snapshot(ctx_id).await;
    assert!(!snapshot.executed_proposals.contains(&p2));
    assert!(!snapshot.approved_proposals.contains_key(&p2));
    assert_eq!(role_of(&h, ctx_id, &eve()).await.as_deref(), Some("admin"));
    assert_eq!(
        leaf_types(&h, ctx_id, before),
        vec![scp_event_log::EventType::GovernanceConflictResolved]
    );
}
