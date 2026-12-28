//! Tests of the governance domain moved from `scp-runtime-core`
//! `context::actor::class_s` (ADR-070 §6.1): they call a function private to this domain.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use scp_did::DID;
use scp_protocol::context::ContextError;
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::actor::state::PerContextState;

use scp_platform::in_memory::InMemoryStorage;
use scp_runtime_core::context::actor::class_s::*;
use scp_runtime_core::context::persistence::ContextPersistence;
use std::sync::Arc;

/// Minimal event log provider — accepts every call (the combinator paths do
/// not touch the event log).
struct TestEventLog;
#[async_trait::async_trait]
impl scp_runtime_core::context::builder::ContextEventLogProvider for TestEventLog {
    fn event_log_entries(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError> {
        Ok(None)
    }

    fn event_log_numbering(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
        // This log is never pruned, so no prune renumbered it.
        Ok(scp_event_log::LogNumbering::Original)
    }

    async fn init_event_log(
        &self,
        _id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }
    async fn append_event(
        &self,
        _id: &[u8; 32],
        _event_type: scp_event_log::EventType,
        _actor: &str,
        _payload: scp_event_log::EventPayload,
        _timestamp_secs: u64,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }
    async fn destroy_event_log(
        &self,
        _id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }
}

/// Persistence that accepts every write (success path).
struct OkPersistence;
/// Assemble an `ActorDeps` with the supplied persistence backend (and the
/// minimal `TestEventLog`, whose entry reads are empty).
async fn build_deps(persistence: Box<dyn ContextPersistence>) -> ActorDeps {
    build_deps_with_event_log(persistence, Box::new(TestEventLog)).await
}

/// Assemble an `ActorDeps` with the supplied persistence backend AND a custom
/// event-log provider — used by the paid-send-with-suspension test, which seeds
/// a `GovernanceAction` into a real [`MerkleEventLogProvider`] so the
/// consequence engine reads convergent `WarningCount` evidence (Source 1 of
/// `event_log_entries_for_consequences`; the receive buffer never sources
/// governance events).
async fn build_deps_with_event_log(
    persistence: Box<dyn ContextPersistence>,
    event_log: Box<dyn scp_runtime_core::context::builder::ContextEventLogProvider>,
) -> ActorDeps {
    use scp_runtime_core::context::supervisor::supervisor::Supervisor;

    let crypto = Arc::new(
        scp_runtime_core::crypto::mls::provider::NodeMlsFactory::new(
            "did:dht:z6MktestClassSCell".to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        ),
    );
    let transport: Box<dyn scp_runtime_core::context::builder::ContextTransportProvider> =
        Box::new(scp_runtime_core::context::builder::NotConfiguredTransportProvider);
    let key_resolver: scp_protocol::context::governance::KeyResolver = Arc::new(|_, _| None);
    let mls_storage: Arc<
        dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
    > = Arc::new(
        scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
            Arc::new(InMemoryStorage::new()),
        ),
    );
    let supervisor = Supervisor::with_providers(
        crypto,
        transport,
        event_log,
        key_resolver,
        Some(persistence),
        None,
        None,
        None,
        mls_storage,
        crate::test_support::test_domain_handlers(),
    );
    scp_runtime_core::context::supervisor::supervisor::leak_for_test(&supervisor);
    supervisor
        .build_actor_deps_loaded(&DID("did:example:class-s-cell-test".to_owned()))
        .await
        .expect("build_actor_deps")
}

/// A fresh encrypted test state.
fn fresh_state(ctx_byte: u8) -> PerContextState {
    PerContextState::new_for_test_encrypted(
        [ctx_byte; 32],
        1_700_000_000,
        DID("did:example:admin".to_owned()),
    )
}

fn ctx_hex(byte: u8) -> String {
    let mut s = String::with_capacity(64);
    for _ in 0..32 {
        use std::fmt::Write;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

// ------------------------------------------------------------------
// execute_modify_ceiling and execute_set_economic_policy — the
// `ProposalNotRecorded` refusal (spec 05 §5.3.2 item 4, spec 19 §19.3).
// No code records a proposal yet (stub, SCP-329), so each executor runs
// its own checks and then refuses, changing no state.
// ------------------------------------------------------------------

/// Build a state whose genesis declares `ceiling_policy`, in the state a new
/// handle starts in (not yet active).
fn inactive_state(
    ctx_byte: u8,
    ceiling_policy: scp_protocol::context::params::CeilingPolicy,
) -> PerContextState {
    let mut state = fresh_state(ctx_byte);
    let params = scp_protocol::context::params::ContextParams {
        ceiling_policy,
        ..scp_protocol::context::params::ContextParams::for_test()
    };
    state.handle = scp_runtime_core::context::ContextHandle::new(
        ctx_hex(ctx_byte),
        scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
    );
    state
}

/// Build an ACTIVE state whose genesis declares `ceiling_policy`.
fn active_state(
    ctx_byte: u8,
    ceiling_policy: scp_protocol::context::params::CeilingPolicy,
) -> PerContextState {
    let state = inactive_state(ctx_byte, ceiling_policy);
    state
        .handle
        .transition_to(&scp_protocol::context::ContextState::Active)
        .expect("transition to Active");
    state
}

/// Build an ACTIVE cell whose genesis declares `ceiling_policy`.
fn active_cell(
    ctx_byte: u8,
    ceiling_policy: scp_protocol::context::params::CeilingPolicy,
) -> ClassSCell {
    ClassSCell::new_for_test(active_state(ctx_byte, ceiling_policy))
}

fn ceiling_commit_meta() -> scp_runtime_core::context::shared::governance::CommitMeta<'static> {
    scp_runtime_core::context::shared::governance::CommitMeta {
        pid: [7u8; 32],
        actor_did: "did:example:admin",
        timestamp_secs: 1_700_000_000,
    }
}

/// An event-log provider that counts every append it receives.
struct CountingEventLog(Arc<std::sync::atomic::AtomicUsize>);
#[async_trait::async_trait]
impl scp_runtime_core::context::builder::ContextEventLogProvider for CountingEventLog {
    fn event_log_entries(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, ContextError> {
        Ok(None)
    }

    fn event_log_numbering(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<scp_event_log::LogNumbering, ContextError> {
        // This log is never pruned, so no prune renumbered it.
        Ok(scp_event_log::LogNumbering::Original)
    }

    async fn init_event_log(
        &self,
        _id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }
    async fn append_event(
        &self,
        _id: &[u8; 32],
        _event_type: scp_event_log::EventType,
        _actor: &str,
        _payload: scp_event_log::EventPayload,
        _timestamp_secs: u64,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn destroy_event_log(
        &self,
        _id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }
}

/// Deps whose event log counts appends, with the counter.
async fn counting_deps() -> (ActorDeps, Arc<std::sync::atomic::AtomicUsize>) {
    let appends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let deps = build_deps_with_event_log(
        Box::new(OkPersistence),
        Box::new(CountingEventLog(Arc::clone(&appends))),
    )
    .await;
    (deps, appends)
}

/// Dispatch an approved `action` through the production executor path, as
/// `every_governance_action_leaves_the_three_fields_unchanged` does.
async fn dispatch_approved(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    ctx_byte: u8,
    action: scp_protocol::context::governance::GovernanceAction,
) -> Result<scp_runtime_core::context::state::GovernanceActionResult, ContextError> {
    use scp_protocol::context::governance::{GovernanceProposal, ProposalStatus};
    let context_id = ctx_hex(ctx_byte);
    let proposer = DID("did:example:admin".to_owned());
    let created_at = 1_700_000_000;
    let action_bytes = scp_protocol::jcs::to_vec(&action, scp_protocol::jcs::IntegerBound::Exact)
        .expect("action encodes");
    let proposal = GovernanceProposal::new(
        scp_protocol::context::governance::GovernanceProposalConfig {
            proposal_id: scp_protocol::context::governance::compute_proposal_id(
                &context_id,
                &proposer,
                &action_bytes,
                created_at,
            ),
            context_id: context_id.clone(),
            proposer_did: proposer.clone(),
            input: action.try_into().expect("a plain action"),
            status: ProposalStatus::Approved,
            created_at,
            voting_deadline: created_at + 3_600,
            approvals: Vec::new(),
            rejections: Vec::new(),
            created_at_epoch: None,
        },
    );
    let executed = crate::helpers::ExecutedProposal::new(&proposal, &proposer)
        .expect("the action hashes to its proposal id");
    crate::helpers::dispatch_governance_action(cell, deps, &context_id, &executed, None, None).await
}

/// What a refused execution must leave unchanged: the ceiling and the
/// economic policy in effect, the appends, and the mutation epoch.
fn observed(
    cell: &ClassSCell,
    appends: &std::sync::atomic::AtomicUsize,
) -> (
    scp_protocol::context::roles::CapabilityCeiling,
    Option<scp_protocol::economy::types::EconomicPolicy>,
    usize,
    u64,
) {
    (
        cell.role_state.ceiling().clone(),
        cell.governance().economic_policy.clone(),
        appends.load(std::sync::atomic::Ordering::SeqCst),
        cell.mutation_epoch(),
    )
}

/// A policy that reads only observable metrics, `locked` as given.
fn economic_policy(locked: bool) -> scp_protocol::economy::types::EconomicPolicy {
    use scp_protocol::economy::types::{Amount, CostSchedule, CurrencyCode, EconomicPolicy};
    EconomicPolicy {
        locked,
        cost_schedule: CostSchedule {
            currency: CurrencyCode::from_code("USD").expect("USD is a currency code"),
            per_message: Some(Amount::new(3)),
            per_outlet_call: None,
            per_join: None,
            per_period: None,
            per_byte_stored: None,
        },
        payment_adapters: Vec::new(),
        pricing_formula: None,
        payee: DID("did:example:admin".to_owned()),
    }
}

/// Spec 05 §5.3.2 item 4: a well-formed `ModifyCeiling` under a `Governed`
/// ceiling policy whose proposal no Commit recorded is refused with
/// `ProposalNotRecorded`, and the ceiling, the event log and the mutation
/// epoch are as they were.
#[tokio::test]
async fn modify_ceiling_without_a_recorded_proposal_is_refused_and_changes_nothing() {
    use scp_protocol::context::governance::GovernanceAction;
    use scp_protocol::context::roles::Capability;

    let (deps, appends) = counting_deps().await;
    let mut cell = active_cell(0xC2, scp_protocol::context::params::CeilingPolicy::Governed);
    let new_ceiling = vec![
        Capability::MessagesRead,
        Capability::Custom("payments:approve".to_owned()),
        Capability::Custom("billing:*".to_owned()),
    ];
    assert_ne!(
        cell.role_state.ceiling(),
        &scp_protocol::context::roles::CapabilityCeiling::new(new_ceiling.clone()),
        "non-vacuity: the proposed ceiling differs from the one in effect"
    );
    let before = observed(&cell, &appends);
    let res = dispatch_approved(
        &mut cell,
        &deps,
        0xC2,
        GovernanceAction::ModifyCeiling {
            new_ceiling: new_ceiling.clone(),
        },
    )
    .await;
    assert!(
        matches!(&res, Err(ContextError::ProposalNotRecorded { proposal_id }) if proposal_id.len() == 64),
        "{res:?}"
    );
    assert_eq!(observed(&cell, &appends), before);
}

/// A malformed proposed ceiling entry keeps its `InvalidState` refusal, which
/// comes before the `ProposalNotRecorded` refusal and before the
/// `Governed` check.
#[tokio::test]
async fn modify_ceiling_with_a_malformed_entry_is_refused_before_the_unrecorded_check() {
    use scp_protocol::context::params::CeilingPolicy;
    use scp_protocol::context::roles::Capability;

    for policy in [CeilingPolicy::Governed, CeilingPolicy::Immutable] {
        for malformed in [
            Capability::Custom("payments".to_owned()), // no colon
            Capability::Custom("*:*".to_owned()),      // stray wildcard resource
            Capability::Custom("a:b:c".to_owned()),    // multi-colon (3 segments)
        ] {
            let cell = active_cell(0xC1, policy);
            let res = crate::helpers::execute_modify_ceiling(
                &cell,
                &[Capability::MessagesRead, malformed.clone()],
                &ceiling_commit_meta().pid,
            );
            assert!(
                matches!(&res, Err(ContextError::InvalidState(m)) if m.contains("malformed")),
                "{malformed:?} under {policy:?}: {res:?}"
            );
        }
    }
}

/// A well-formed `ModifyCeiling` under a ceiling policy that is not
/// `Governed` keeps its `PermissionDenied` refusal, which comes before the
/// `ProposalNotRecorded` refusal.
#[tokio::test]
async fn modify_ceiling_under_an_immutable_policy_is_refused_before_the_unrecorded_check() {
    use scp_protocol::context::roles::Capability;

    let cell = active_cell(
        0xC3,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    );
    let res = crate::helpers::execute_modify_ceiling(
        &cell,
        &[Capability::MessagesRead],
        &ceiling_commit_meta().pid,
    );
    assert!(
        matches!(&res, Err(ContextError::PermissionDenied(m)) if m == "ceiling_policy is not Governed"),
        "{res:?}"
    );
}

/// Spec 19 §19.3: a `SetEconomicPolicy` whose proposal no Commit recorded is
/// refused with `ProposalNotRecorded`, and the policy in effect, the event
/// log and the mutation epoch are as they were.
#[tokio::test]
async fn set_economic_policy_without_a_recorded_proposal_is_refused_and_changes_nothing() {
    use scp_protocol::context::governance::GovernanceAction;

    let (deps, appends) = counting_deps().await;
    let mut cell = active_cell(
        0xC4,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    );
    let before = observed(&cell, &appends);
    assert_eq!(before.1, None, "non-vacuity: no policy is in effect yet");
    let res = dispatch_approved(
        &mut cell,
        &deps,
        0xC4,
        GovernanceAction::SetEconomicPolicy {
            policy: economic_policy(false),
        },
    )
    .await;
    assert!(
        matches!(&res, Err(ContextError::ProposalNotRecorded { proposal_id }) if proposal_id.len() == 64),
        "{res:?}"
    );
    assert_eq!(observed(&cell, &appends), before);
}

/// A policy whose formula reads a metric no member can observe keeps its
/// policy-metrics refusal, which comes before the `ProposalNotRecorded`
/// refusal and before the lock check.
#[tokio::test]
async fn set_economic_policy_reading_an_unavailable_metric_is_refused_before_the_unrecorded_check()
{
    use scp_protocol::economy::types::{
        Amount, Coefficient, PricingFormula, PricingMetric, PricingVariable,
    };
    let mut proposed = economic_policy(false);
    proposed.pricing_formula = Some(PricingFormula {
        base_cost: Amount::new(10),
        variables: vec![PricingVariable::Linear {
            metric: PricingMetric::RelayQueueDepth,
            coefficient: Coefficient(500_000),
        }],
        cap: None,
        floor: None,
    });
    for locked_in_effect in [None, Some(economic_policy(true))] {
        let mut state = active_state(
            0xC7,
            scp_protocol::context::params::CeilingPolicy::Immutable,
        );
        state.governance_mut().economic_policy = locked_in_effect.clone();
        let cell = ClassSCell::new_for_test(state);
        let res = crate::helpers::execute_set_economic_policy(
            &cell,
            &proposed,
            &ceiling_commit_meta().pid,
        );
        assert!(
            matches!(&res, Err(ContextError::PermissionDenied(m)) if m.starts_with("invalid economic policy: ")),
            "policy in effect {locked_in_effect:?}: {res:?}"
        );
    }
}

/// A `SetEconomicPolicy` sent to a context that is not active keeps its
/// `ContextNotActive` refusal, which comes before the `ProposalNotRecorded`
/// refusal.
#[tokio::test]
async fn set_economic_policy_in_an_inactive_context_is_refused_before_the_unrecorded_check() {
    let cell = ClassSCell::new_for_test(inactive_state(
        0xC8,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    ));
    assert_ne!(
        cell.handle.state(),
        scp_protocol::context::ContextState::Active,
        "non-vacuity: the context is not active"
    );
    let res = crate::helpers::execute_set_economic_policy(
        &cell,
        &economic_policy(false),
        &ceiling_commit_meta().pid,
    );
    assert!(
        matches!(&res, Err(ContextError::ContextNotActive)),
        "{res:?}"
    );
}

/// A well-formed `ModifyCeiling` under a `Governed` policy sent to a context
/// that is not active keeps its `ContextNotActive` refusal, which comes
/// before the `ProposalNotRecorded` refusal.
#[tokio::test]
async fn modify_ceiling_in_an_inactive_context_is_refused_before_the_unrecorded_check() {
    use scp_protocol::context::roles::Capability;

    let cell = ClassSCell::new_for_test(inactive_state(
        0xC9,
        scp_protocol::context::params::CeilingPolicy::Governed,
    ));
    assert_ne!(
        cell.handle.state(),
        scp_protocol::context::ContextState::Active,
        "non-vacuity: the context is not active"
    );
    let res = crate::helpers::execute_modify_ceiling(
        &cell,
        &[Capability::MessagesRead],
        &ceiling_commit_meta().pid,
    );
    assert!(
        matches!(&res, Err(ContextError::ContextNotActive)),
        "{res:?}"
    );
}

/// A locked policy in effect keeps its `PermissionDenied` refusal, which
/// comes before the `ProposalNotRecorded` refusal.
#[tokio::test]
async fn set_economic_policy_over_a_locked_policy_is_refused_before_the_unrecorded_check() {
    let mut state = active_state(
        0xC6,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    );
    state.governance_mut().economic_policy = Some(economic_policy(true));
    let cell = ClassSCell::new_for_test(state);
    let res = crate::helpers::execute_set_economic_policy(
        &cell,
        &economic_policy(false),
        &ceiling_commit_meta().pid,
    );
    assert!(
        matches!(&res, Err(ContextError::PermissionDenied(m)) if m == "economic policy is locked and cannot be changed"),
        "{res:?}"
    );
}

/// A suspension of a DID in the membership but not in the role state (a
/// broadcast subscriber) is refused with `MemberNotFound` before any write, so
/// no suspension is stored that a restore refuses (spec 05 §5.3.2 step 8). A
/// role-state member's suspension applies.
#[tokio::test]
async fn suspending_a_membership_only_did_is_refused() {
    use scp_protocol::context::roles::{Capability, CapabilityCeiling};

    let deps = build_deps(Box::new(OkPersistence)).await;
    let ctx_id = ctx_hex(0xC5);
    let outsider = DID("did:example:membership-only".to_owned());
    let member = DID("did:example:role-member".to_owned());
    let mut state = fresh_state(0xC5);
    state.handle = scp_runtime_core::context::ContextHandle::new(
        ctx_id.clone(),
        scp_protocol::context::GenesisParams::encode(
            &scp_protocol::context::params::ContextParams::for_test(),
        )
        .expect("genesis c"),
    );
    state
        .handle
        .transition_to(&scp_protocol::context::ContextState::Active)
        .expect("transition to Active");
    for did in [&outsider, &member] {
        state
            .membership
            .add_member(did.clone(), "member".to_owned(), Vec::new());
    }
    state
        .role_state
        .set_ceiling(CapabilityCeiling::new([
            Capability::MemberBan,
            Capability::MessagesRead,
        ]))
        .expect("well-formed ceiling");
    state.role_state.insert_member_for_test(member.as_ref());
    let mut cell = ClassSCell::new_for_test(state);

    let refused = crate::helpers::execute_suspend_member(
        &mut cell,
        &deps,
        &ctx_id,
        &outsider,
        &[Capability::MessagesRead],
        ceiling_commit_meta(),
    )
    .await;
    assert!(
        matches!(&refused, Err(ContextError::MemberNotFound(d)) if d == outsider.as_ref()),
        "{refused:?}"
    );
    assert!(cell.role_state.suspended_for(outsider.as_ref()).is_none());

    crate::helpers::execute_suspend_member(
        &mut cell,
        &deps,
        &ctx_id,
        &member,
        &[Capability::MessagesRead],
        ceiling_commit_meta(),
    )
    .await
    .expect("a role-state member's suspension applies");
    assert!(
        cell.role_state
            .suspended_for(member.as_ref())
            .is_some_and(|s| s.contains(&Capability::MessagesRead))
    );
}

macro_rules! impl_persistence {
    ($ty:ty, $persist_result:expr) => {
        #[async_trait::async_trait]
        impl ContextPersistence for $ty {
            async fn persist_context(
                &self,
                _: &str,
                _: &scp_runtime_core::context::state::ContextSnapshot,
            ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                $persist_result
            }
            async fn load_context(
                &self,
                _: &str,
            ) -> Result<
                Option<scp_runtime_core::context::state::ContextSnapshot>,
                Box<dyn std::error::Error + Send + Sync>,
            > {
                Ok(None)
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
                Ok(Vec::new())
            }
        }
    };
}

impl_persistence!(OkPersistence, Ok(()));

// ------------------------------------------------------------------
// No GovernanceAction changes `capability_requirements`,
// `metadata_visibility` or `projection_policy` (RCTX-003 criterion 6;
// spec 07 §7.3.4.4 and `00-open-questions.md` "Governance actions for
// capability requirements, metadata visibility and projection policy").
// ------------------------------------------------------------------

/// The position of `action`'s variant in [`one_action_per_variant`]. The
/// match names every variant and has no `_` arm, so a variant added to
/// `GovernanceAction` does not compile until it is given a position here
/// and an action below.
const fn variant_position(action: &scp_protocol::context::governance::GovernanceAction) -> usize {
    use scp_protocol::context::governance::GovernanceAction as A;
    match action {
        A::AddMember { .. } => 0,
        A::RemoveMember { .. } => 1,
        A::ChangeRole { .. } => 2,
        A::RegisterOutlet { .. } => 3,
        A::RemoveOutlet { .. } => 4,
        A::ModifyCeiling { .. } => 5,
        A::ExtendTtl { .. } => 6,
        A::CloseContext { .. } => 7,
        A::TransferAdmin { .. } => 8,
        A::CreateChildContext { .. } => 9,
        A::SuspendCapability { .. } => 10,
        A::SuspendAccess { .. } => 11,
        A::RevokeAccess { .. } => 12,
        A::RestoreAccess { .. } => 13,
        A::ModifyPruningPolicy { .. } => 14,
        A::AddSigner { .. } => 15,
        A::RemoveSigner { .. } => 16,
        A::ModifyThreshold { .. } => 17,
        A::EstablishOutletInterface { .. } => 18,
        A::ResetMember { .. } => 19,
        A::ResolveConflict { .. } => 20,
        A::PromoteContext => 21,
        A::RotateContentKeys { .. } => 22,
        A::ReconfigureGovernance { .. } => 23,
        A::SetEconomicPolicy { .. } => 24,
        A::ApproveSpend { .. } => 25,
        A::LockEconomicPolicy => 26,
        A::ProposeContextMigration { .. } => 27,
        A::CancelContextMigration => 28,
        A::ModifyHardRateLimit { .. } => 29,
        A::ModifyPseudonymRotationPolicy { .. } => 30,
    }
}

/// One action of each `GovernanceAction` variant, each well formed, aimed at
/// the members of [`three_field_cell`].
fn one_action_per_variant() -> Vec<scp_protocol::context::governance::GovernanceAction> {
    let mut actions = membership_and_role_actions();
    actions.extend(context_wide_actions());
    actions
}

/// The variants from `AddMember` to `ModifyThreshold`.
fn membership_and_role_actions() -> Vec<scp_protocol::context::governance::GovernanceAction> {
    use scp_protocol::context::governance::{AccessScope, GovernanceAction as A, PruningPolicy};
    use scp_protocol::context::outlets::{
        ContextReadAreas, OutletKind, OutletRegistrationTerms, OutletSchema,
    };
    use scp_protocol::context::roles::Capability;

    let member = DID(THREE_FIELD_MEMBER.to_owned());
    let admin = DID("did:example:admin".to_owned());
    vec![
        A::AddMember {
            did: DID("did:example:invitee".to_owned()),
            role: "member".to_owned(),
        },
        A::RemoveMember {
            did: member.clone(),
            reason: None,
        },
        A::ChangeRole {
            did: member.clone(),
            new_role: "observer".to_owned(),
        },
        A::RegisterOutlet {
            registration: Box::new(OutletRegistrationTerms {
                outlet_id: "search".into(),
                kind: OutletKind::Action,
                reads_context: ContextReadAreas::NONE,
                declared_capabilities: Vec::new(),
                name: "search".to_owned(),
                description: "Search outlet".to_owned(),
                schema: OutletSchema::new(
                    serde_json::json!({
                        "type": "object",
                        "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}
                    }),
                    serde_json::json!({
                        "type": "object",
                        "properties": {"hits": {"type": "array"}, "total": {"type": "integer"}}
                    }),
                ),
                implementation_hash: [0; 32],
                test_vectors: Vec::new(),
                message_catalog: Vec::new(),
                operator_did: admin,
                cost: None,
                registered_at: 0,
            }),
        },
        A::RemoveOutlet {
            outlet_id: "search".to_owned(),
        },
        A::ModifyCeiling {
            new_ceiling: vec![Capability::MessagesRead],
        },
        A::ExtendTtl {
            additional_secs: 60,
        },
        A::CloseContext { reason: None },
        A::TransferAdmin {
            new_admin: member.clone(),
        },
        // The loop replaces it with one whose child lists its context.
        A::CreateChildContext {
            match_hash: [0; 32],
        },
        A::SuspendCapability {
            did: member.clone(),
            capabilities: vec![Capability::MessagesRead],
        },
        A::SuspendAccess {
            did: member.clone(),
        },
        A::RevokeAccess {
            did: member.clone(),
            access: AccessScope::Write,
        },
        A::RestoreAccess {
            did: member.clone(),
            capabilities: vec![Capability::MessagesRead],
        },
        A::ModifyPruningPolicy {
            new_policy: PruningPolicy::default(),
        },
        A::AddSigner {
            did: member.clone(),
        },
        A::RemoveSigner { did: member },
        A::ModifyThreshold { new_threshold: 1 },
    ]
}

/// The variants from `EstablishOutletInterface` to
/// `ModifyPseudonymRotationPolicy`.
fn context_wide_actions() -> Vec<scp_protocol::context::governance::GovernanceAction> {
    use scp_protocol::context::governance::{
        ConflictResolution, DeadlockJustification, GovernanceAction as A, GovernanceReconfigAction,
    };
    use scp_protocol::context::outlets::interface::OutletInterface;
    use scp_protocol::context::params::{ContextParams, PseudonymRotationPolicy};
    use scp_protocol::economy::antispam::HardRateLimitConfig;
    use scp_protocol::economy::types::{Amount, CostSchedule, CurrencyCode, EconomicPolicy};

    let member = DID(THREE_FIELD_MEMBER.to_owned());
    let admin = DID("did:example:admin".to_owned());
    let usd = CurrencyCode::from_code("USD").expect("USD is a currency code");
    vec![
        A::EstablishOutletInterface {
            interface: OutletInterface {
                source_context: "ctx-src".to_owned(),
                target_context: "ctx-tgt".to_owned(),
                outlet_id: "outlet-1".to_owned(),
                rate_limit: None,
                inbound_rate_limit: None,
                per_caller_rate_limit: None,
                approved_by_source: true,
                approved_by_target: false,
                outbound_policy: None,
                inbound_policy: None,
            },
        },
        A::ResetMember {
            did: member.clone(),
            reason: "Corrupted".to_owned(),
        },
        A::ResolveConflict {
            proposal_a: [1; 32],
            proposal_b: [2; 32],
            resolution: ConflictResolution::InvalidateBoth,
        },
        A::PromoteContext,
        A::RotateContentKeys { reason: None },
        A::ReconfigureGovernance {
            changes: vec![GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 }],
            justification: DeadlockJustification {
                unavailable_dids: vec![member.clone()],
                missed_windows: vec![(member.clone(), 5)],
                detected_at: 1_700_000_000,
            },
        },
        A::SetEconomicPolicy {
            policy: EconomicPolicy {
                locked: false,
                cost_schedule: CostSchedule {
                    currency: usd,
                    per_message: Some(Amount::new(3)),
                    per_outlet_call: None,
                    per_join: None,
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: Vec::new(),
                pricing_formula: None,
                payee: admin.clone(),
            },
        },
        A::ApproveSpend {
            spender: member,
            amount: Amount::new(5),
            purpose: "hosting".to_owned(),
        },
        A::LockEconomicPolicy,
        A::ProposeContextMigration {
            new_context_params: Box::new(ContextParams {
                ceiling: vec![scp_protocol::context::roles::Capability::MessagesRead],
                ..ContextParams::for_test_by(&admin)
            }),
            reason: "move".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        },
        A::CancelContextMigration,
        A::ModifyHardRateLimit {
            new_config: HardRateLimitConfig::default(),
        },
        A::ModifyPseudonymRotationPolicy {
            new_policy: Some(PseudonymRotationPolicy {
                interval_secs: None,
                on_membership_change: true,
            }),
        },
    ]
}

/// The fixture's member. A `did:test:` DID, which an MLS credential accepts
/// under `testing`, so the reset fixture can give it a leaf.
const THREE_FIELD_MEMBER: &str = "did:test:three-field-member";

/// The fixture's admin, the proposer and executor of every action.
const THREE_FIELD_ADMIN: &str = "did:example:admin";

/// The three fields criterion 6 names, as the context holds them.
fn three_fields(
    cell: &ClassSCell,
) -> (
    scp_protocol::trust::CapabilityRequirements,
    scp_protocol::context::params::MetadataVisibilityPolicy,
    Option<scp_protocol::context::params::ProjectionPolicy>,
) {
    let params = cell.handle.params();
    (
        params.capability_requirements.clone(),
        params.metadata_visibility.clone(),
        params.projection_policy.clone(),
    )
}

/// A TLS-serialized MLS `KeyPackage` whose credential names `did`.
fn three_field_key_package(did: &str) -> Vec<u8> {
    use openmls::prelude::tls_codec::Serialize as _;
    let credential = scp_mls::credential::ScpCredential::new(
        did.to_owned(),
        None,
        scp_did::SigningKeyId::Active,
    )
    .expect("credential");
    let (bundle, _signer, _provider) = scp_mls::group::generate_key_package_with_context_params(
        &credential,
        &scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .expect("an MLKEM1024-P384 key pair generates")
            .0,
        &scp_clock::SystemClock,
    )
    .expect("key package");
    bundle
        .key_package()
        .tls_serialize_detached()
        .expect("key package bytes")
}

/// The governance model the fixture of `action` runs under: the signer and
/// threshold actions need a `Threshold` model with the member as a second
/// signer, every other action the single-admin model.
fn three_field_governance(
    action: &scp_protocol::context::governance::GovernanceAction,
) -> scp_protocol::context::governance::GovernanceModelConfig {
    use scp_protocol::context::governance::{GovernanceAction as A, GovernanceModelConfig};
    match action {
        A::AddSigner { .. } => GovernanceModelConfig::Threshold {
            threshold: 1,
            signers: vec![DID(THREE_FIELD_ADMIN.to_owned())],
            voting_window_secs: 86_400,
        },
        A::RemoveSigner { .. } | A::ModifyThreshold { .. } | A::ReconfigureGovernance { .. } => {
            GovernanceModelConfig::Threshold {
                threshold: 1,
                signers: vec![
                    DID(THREE_FIELD_ADMIN.to_owned()),
                    DID(THREE_FIELD_MEMBER.to_owned()),
                ],
                voting_window_secs: 86_400,
            }
        }
        _ => GovernanceModelConfig::SingleAdmin {
            admin_did: DID(THREE_FIELD_ADMIN.to_owned()),
        },
    }
}

/// The state `action`'s executor acts on, beyond the fixture every action
/// shares: a suspension to restore, a leaf to reset, a set economic policy
/// to lock, a freeze over two conflicting approved proposals to resolve, a
/// migration in flight to cancel.
fn three_field_action_state(
    state: &mut PerContextState,
    byte: u8,
    action: &scp_protocol::context::governance::GovernanceAction,
) {
    use scp_protocol::context::governance::GovernanceAction as A;
    let clock = scp_clock::SystemClock;
    match action {
        A::LockEconomicPolicy => {
            let policy = context_wide_actions()
                .into_iter()
                .find_map(|a| match a {
                    A::SetEconomicPolicy { policy } => Some(policy),
                    _ => None,
                })
                .expect("the list holds a SetEconomicPolicy");
            state.governance_mut().economic_policy = Some(policy);
        }
        A::ResolveConflict {
            proposal_a,
            proposal_b,
            ..
        } => {
            state.governance_mut().freeze = Some((*proposal_a, *proposal_b, 1_700_000_000));
            // Two approved proposals that conflict: one member given two
            // different roles.
            for (id, role) in [(*proposal_a, "observer"), (*proposal_b, "admin")] {
                let proposal = scp_protocol::context::governance::GovernanceProposal::new(
                    scp_protocol::context::governance::GovernanceProposalConfig {
                        proposal_id: id,
                        context_id: ctx_hex(byte),
                        proposer_did: DID(THREE_FIELD_ADMIN.to_owned()),
                        input: (A::ChangeRole {
                            did: DID(THREE_FIELD_MEMBER.to_owned()),
                            new_role: role.to_owned(),
                        })
                        .try_into()
                        .expect("a plain action"),
                        status: scp_protocol::context::governance::ProposalStatus::Approved,
                        created_at: 1_700_000_000,
                        voting_deadline: 1_700_003_600,
                        approvals: Vec::new(),
                        rejections: Vec::new(),
                        created_at_epoch: None,
                    },
                );
                state
                    .governance_mut()
                    .approved_proposals
                    .insert(id, (proposal, 1_700_000_000, 1_700_000_000));
            }
        }
        A::RestoreAccess { did, capabilities } => {
            state
                .role_state
                .suspend_capabilities(did.as_ref(), capabilities.iter().cloned())
                .expect("suspend the capabilities the action restores");
        }
        A::ResetMember { did, .. } => {
            state
                .add_member_for_test(
                    did.as_ref(),
                    Some(&three_field_key_package(did.as_ref())),
                    &clock,
                )
                .expect("the member gets the leaf a reset replaces");
        }
        A::CancelContextMigration => {
            state
                .handle
                .transition_to(&scp_protocol::context::ContextState::MigratingOut)
                .expect("Active to MigratingOut");
            state.migration_state = Some(scp_runtime_core::context::state::MigrationState {
                destination_context_id: ctx_hex(byte.wrapping_add(0x80)),
                reason: "move".to_owned(),
                grace_period_end: 1_700_003_600,
                auto_invite: false,
                proposal_id: [7; 32],
            });
        }
        _ => {}
    }
}

/// An active context created through the builder, so it holds a real MLS
/// group, whose three fields all hold values other than their defaults (an
/// action that reset one to its default would show), whose ceiling holds
/// every capability an executor checks under a governed ceiling policy, and
/// whose roster holds [`THREE_FIELD_ADMIN`] as admin and
/// [`THREE_FIELD_MEMBER`] as member. `action` picks the governance model and
/// the state its executor requires to run: a set economic policy for
/// `LockEconomicPolicy`, a freeze over its two proposals for
/// `ResolveConflict`, a migration in flight for `CancelContextMigration`.
/// The fixture's genesis parameters: every capability an executor checks
/// in the ceiling under a governed policy, `action`'s governance model, and
/// the three fields at values other than their defaults.
fn three_field_params(
    action: &scp_protocol::context::governance::GovernanceAction,
) -> scp_protocol::context::params::ContextParams {
    use scp_protocol::context::params::{
        CeilingPolicy, ContextParams, FieldVisibility, MetadataVisibilityPolicy, ProjectionPolicy,
        ProjectionRule,
    };
    use scp_protocol::context::roles::Capability;

    let requirements: scp_protocol::trust::CapabilityRequirements = vec![
        scp_protocol::trust::RawCapabilityRequirement {
            capability: "scp:capability:schema-validation/v1"
                .parse()
                .expect("capability URI"),
            verification_level: scp_protocol::trust::VerificationLevel::SelfAttested,
            trusted_verifiers: Vec::new(),
            retry_cap: None,
        }
        .try_into()
        .expect("valid requirement"),
    ]
    .try_into()
    .expect("valid list");
    ContextParams {
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::OutletQueryAll,
            Capability::OutletCallAll,
            Capability::OutletRegister,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
            Capability::ChildContextCreate,
            Capability::OutletInterface,
            Capability::MemberBan,
            Capability::MetadataEdit,
        ],
        ceiling_policy: CeilingPolicy::Governed,
        governance: three_field_governance(action),
        capability_requirements: requirements,
        metadata_visibility: MetadataVisibilityPolicy {
            member_count: FieldVisibility::MemberOnly,
            ..MetadataVisibilityPolicy::default()
        },
        projection_policy: Some(ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: Vec::new(),
        }),
        ..ContextParams::for_test()
    }
}

async fn three_field_cell(
    byte: u8,
    deps: &ActorDeps,
    action: &scp_protocol::context::governance::GovernanceAction,
) -> ClassSCell {
    use scp_protocol::context::params::ContextParams;
    use scp_protocol::context::roles::ContextRoleState;

    let params = three_field_params(action);
    // The builder refuses a projection policy outside a broadcast context,
    // and only an encrypted context has the MLS group the membership and key
    // executors need, so the builder creates the group under the params
    // without the policy, and the handle then holds the params with it.
    let wrapping = scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
        .expect("an MLKEM1024-P384 key pair generates")
        .0;
    let (_, owned) = deps
        .create_context(
            ctx_hex(byte),
            ContextParams {
                projection_policy: None,
                ..params.clone()
            },
            scp_runtime_core::context::builder::ContextCreator {
                did: THREE_FIELD_ADMIN,
                wrapping_public_key: &wrapping,
            },
            1_700_000_000,
        )
        .await
        .expect("the builder creates the context");
    let mut state = fresh_state(byte);
    state.handle = scp_runtime_core::context::ContextHandle::new(
        ctx_hex(byte),
        scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
    );
    state
        .handle
        .transition_to(&scp_protocol::context::ContextState::Active)
        .expect("transition to Active");
    state.seed_encrypted_crypto_from_owned(owned.expect("an encrypted context holds a group"));

    let clock = scp_clock::SystemClock;
    let mut role_state = ContextRoleState::from_genesis(
        ctx_hex(byte),
        THREE_FIELD_ADMIN,
        state.handle.params(),
        &clock,
    )
    .expect("genesis role state");
    role_state.insert_member_for_test(THREE_FIELD_MEMBER.to_owned());
    let tokens = role_state
        .system_assign_role(THREE_FIELD_MEMBER, "member", &clock)
        .expect("member role");
    state.role_state = role_state;
    state.membership.add_member(
        DID(THREE_FIELD_ADMIN.to_owned()),
        "admin".to_owned(),
        Vec::new(),
    );
    state.membership.add_member(
        DID(THREE_FIELD_MEMBER.to_owned()),
        "member".to_owned(),
        tokens,
    );
    if let scp_protocol::context::governance::GovernanceModelConfig::Threshold {
        threshold, ..
    } = state.handle.params().governance
    {
        state.governance_mut().class_s.threshold_value = threshold;
    }

    three_field_action_state(&mut state, byte, action);
    ClassSCell::new_for_test(state)
}

/// The input of `action`: a `CreateChildContext` gets a child whose parents
/// list `context_id`, and its `match_hash`; every other action is plain.
fn input_of(
    action: scp_protocol::context::governance::GovernanceAction,
    context_id: &str,
) -> scp_protocol::context::governance::ProposalInput {
    use scp_protocol::context::governance::{GovernanceAction, ProposalInput};
    match action {
        GovernanceAction::CreateChildContext { .. } => ProposalInput::create_child_context(
            scp_protocol::context::ChildParams::for_test_child_of(context_id, Vec::new())
                .expect("child params"),
        ),
        other => ProposalInput::try_from(other).expect("a plain action"),
    }
}

/// Every `GovernanceAction` variant, dispatched through the executor on a
/// context whose persistence accepts every write, leaves
/// `capability_requirements`, `metadata_visibility` and `projection_policy`
/// as they were. Each action gets the fixture its executor needs (the
/// ceiling, the roster, the MLS group, the governance model and the state it
/// acts on, see [`three_field_cell`]), so each of the 31 but three runs its
/// executor to success. `ModifyCeiling` and `SetEconomicPolicy` run their
/// executor to the `ProposalNotRecorded` refusal, because no code records a
/// proposal yet (stub, SCP-329), and `RegisterOutlet` runs its executor to the
/// `OutletRegistrationUnavailable` refusal, because no code verifies an
/// operator signature yet (stub, SCP-342).
/// The `Approved` proposal of `input` that `proposer` made in `context_id`,
/// with the identifier its action hashes to.
fn approved_proposal(
    context_id: &str,
    proposer: &DID,
    input: scp_protocol::context::governance::ProposalInput,
) -> scp_protocol::context::governance::GovernanceProposal {
    let created_at = 1_700_000_000;
    let action_bytes =
        scp_protocol::jcs::to_vec(input.action(), scp_protocol::jcs::IntegerBound::Exact)
            .expect("action encodes");
    scp_protocol::context::governance::GovernanceProposal::new(
        scp_protocol::context::governance::GovernanceProposalConfig {
            proposal_id: scp_protocol::context::governance::compute_proposal_id(
                context_id,
                proposer,
                &action_bytes,
                created_at,
            ),
            context_id: context_id.to_owned(),
            proposer_did: proposer.clone(),
            input,
            status: scp_protocol::context::governance::ProposalStatus::Approved,
            created_at,
            voting_deadline: created_at + 3_600,
            approvals: Vec::new(),
            rejections: Vec::new(),
            created_at_epoch: None,
        },
    )
}

#[tokio::test]
async fn every_governance_action_leaves_the_three_fields_unchanged() {
    use scp_protocol::context::governance::GovernanceAction;

    let actions = one_action_per_variant();
    let mut seen = [false; 31];
    for action in &actions {
        seen[variant_position(action)] = true;
    }
    assert!(seen.iter().all(|s| *s), "one action per variant: {seen:?}");
    assert_eq!(actions.len(), seen.len());
    let actions_count = actions.len();

    let deps = build_deps(Box::new(OkPersistence)).await;
    let proposer = DID("did:example:admin".to_owned());
    let mut applied = std::collections::BTreeSet::new();
    let mut unrecorded = std::collections::BTreeSet::new();
    let mut unavailable = std::collections::BTreeSet::new();
    for (byte, action) in (0x40_u8..).zip(actions) {
        let name = action.variant_name();
        let mut cell = three_field_cell(byte, &deps, &action).await;
        let before = three_fields(&cell);
        assert!(
            !before.0.is_empty()
                && before.1 != scp_protocol::context::params::MetadataVisibilityPolicy::default()
                && before.2.is_some(),
            "non-vacuity: every field holds a value other than its default"
        );
        let context_id = ctx_hex(byte);
        let input = input_of(action, &context_id);
        let proposal = approved_proposal(&context_id, &proposer, input);
        let executed = crate::helpers::ExecutedProposal::new(&proposal, &proposer)
            .expect("the action hashes to its proposal id");
        // The reset executor takes the new leaf's key package, and the
        // migration executor the bootstrap its caller reserved.
        let key_package = matches!(proposal.action(), GovernanceAction::ResetMember { .. })
            .then(|| three_field_key_package(THREE_FIELD_MEMBER));
        let outcome = crate::helpers::dispatch_governance_action(
            &mut cell,
            &deps,
            &context_id,
            &executed,
            key_package.as_deref(),
            matches!(
                proposal.action(),
                GovernanceAction::ProposeContextMigration { .. }
            )
            .then(|| {
                scp_runtime_core::context::shared::governance::MigrationBootstrap::reserve(
                    &deps,
                    &context_id,
                    &proposal.proposal_id,
                )
                .expect("reserve the migration bootstrap")
            }),
        )
        .await;
        match outcome {
            Ok(_) => {
                applied.insert(name);
            }
            Err(ContextError::ProposalNotRecorded { .. }) => {
                unrecorded.insert(name);
            }
            Err(ContextError::OutletRegistrationUnavailable) => {
                unavailable.insert(name);
            }
            Err(_) => {}
        }
        assert_eq!(three_fields(&cell), before, "{name} changed a field");
    }
    // Non-vacuity: every variant reached its executor, and every one but the
    // three the stubs refuse applied, so the comparison saw each executor's
    // writes.
    assert_eq!(
        unrecorded,
        std::collections::BTreeSet::from(["ModifyCeiling", "SetEconomicPolicy"]),
        "only the two actions SCP-329 records are refused as unrecorded"
    );
    assert_eq!(
        unavailable,
        std::collections::BTreeSet::from(["RegisterOutlet"]),
        "only RegisterOutlet is refused until SCP-342"
    );
    assert_eq!(
        applied.len(),
        actions_count - unrecorded.len() - unavailable.len(),
        "every other variant applied; the ones that did: {applied:?}"
    );
}

/// An approved `RegisterOutlet` dispatched to its executor, on a context whose
/// ceiling holds `outlet:register` and whose persistence accepts every write,
/// is refused with `OutletRegistrationUnavailable` (`SCP-OUTLET-6036`) and
/// leaves `registered_outlets` empty (`05-contexts.md` §5.4 "Registration and
/// its policy", stub SCP-342).
#[tokio::test]
async fn register_outlet_execution_refuses_and_installs_nothing() {
    use scp_protocol::context::governance::{GovernanceAction, GovernanceProposal, ProposalStatus};

    let action = membership_and_role_actions()
        .into_iter()
        .find(|a| matches!(a, GovernanceAction::RegisterOutlet { .. }))
        .expect("the fixture list holds a RegisterOutlet");
    let deps = build_deps(Box::new(OkPersistence)).await;
    let proposer = DID("did:example:admin".to_owned());
    let byte = 0x7e;
    let mut cell = three_field_cell(byte, &deps, &action).await;
    assert!(
        cell.role_state
            .ceiling()
            .contains(&scp_protocol::context::roles::Capability::OutletRegister),
        "non-vacuity: the ceiling admits the registration, so the refusal is the stub's"
    );
    let context_id = ctx_hex(byte);
    let created_at = 1_700_000_000;
    let action_bytes = scp_protocol::jcs::to_vec(&action, scp_protocol::jcs::IntegerBound::Exact)
        .expect("action encodes");
    let proposal = GovernanceProposal::new(
        scp_protocol::context::governance::GovernanceProposalConfig {
            proposal_id: scp_protocol::context::governance::compute_proposal_id(
                &context_id,
                &proposer,
                &action_bytes,
                created_at,
            ),
            context_id: context_id.clone(),
            proposer_did: proposer.clone(),
            input: action.try_into().expect("a plain action"),
            status: ProposalStatus::Approved,
            created_at,
            voting_deadline: created_at + 3_600,
            approvals: Vec::new(),
            rejections: Vec::new(),
            created_at_epoch: None,
        },
    );
    let executed = crate::helpers::ExecutedProposal::new(&proposal, &proposer)
        .expect("the action hashes to its proposal id");

    let err = crate::helpers::dispatch_governance_action(
        &mut cell,
        &deps,
        &context_id,
        &executed,
        None,
        None,
    )
    .await
    .expect_err("an approved RegisterOutlet is refused");

    assert!(
        matches!(err, ContextError::OutletRegistrationUnavailable),
        "{err:?}"
    );
    assert_eq!(
        cell.governance().registered_outlets,
        [] as [scp_protocol::OutletRegistrationTerms; 0]
    );
}

// ------------------------------------------------------------------
// check_child_executable and execute_create_child_context — the parent's
// checks of the child its proposal carries (spec 05 §5.9.1 item 7, §5.13.2
// item 2 (a)).
// ------------------------------------------------------------------

/// An active cell whose ceiling is `ceiling`.
fn parent_cell(ctx_byte: u8, ceiling: Vec<scp_protocol::context::roles::Capability>) -> ClassSCell {
    let mut state = active_state(
        ctx_byte,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    );
    state
        .role_state
        .set_ceiling(scp_protocol::context::roles::CapabilityCeiling::new(
            ceiling,
        ))
        .expect("parent ceiling");
    ClassSCell::new_for_test(state)
}

/// Dispatches an approved `CreateChildContext` carrying `child` through the
/// production executor path.
async fn dispatch_child(
    cell: &mut ClassSCell,
    deps: &ActorDeps,
    ctx_byte: u8,
    child: scp_protocol::context::ChildParams,
) -> Result<scp_runtime_core::context::state::GovernanceActionResult, ContextError> {
    use scp_protocol::context::governance::{
        GovernanceProposal, GovernanceProposalConfig, ProposalInput, ProposalStatus,
    };
    let context_id = ctx_hex(ctx_byte);
    let proposer = DID("did:example:admin".to_owned());
    let created_at = 1_700_000_000;
    let input = ProposalInput::create_child_context(child);
    let action_bytes =
        scp_protocol::jcs::to_vec(input.action(), scp_protocol::jcs::IntegerBound::Exact)
            .expect("action encodes");
    let proposal = GovernanceProposal::new(GovernanceProposalConfig {
        proposal_id: scp_protocol::context::governance::compute_proposal_id(
            &context_id,
            &proposer,
            &action_bytes,
            created_at,
        ),
        context_id: context_id.clone(),
        proposer_did: proposer.clone(),
        input,
        status: ProposalStatus::Approved,
        created_at,
        voting_deadline: created_at + 3_600,
        approvals: Vec::new(),
        rejections: Vec::new(),
        created_at_epoch: None,
    });
    let executed = crate::helpers::ExecutedProposal::new(&proposal, &proposer)
        .expect("the action hashes to its proposal id");
    crate::helpers::dispatch_governance_action(cell, deps, &context_id, &executed, None, None).await
}

/// A child of the context `ctx_byte` names, with `ceiling`.
fn child_of(
    ctx_byte: u8,
    ceiling: Vec<scp_protocol::context::roles::Capability>,
) -> scp_protocol::context::ChildParams {
    scp_protocol::context::ChildParams::for_test_child_of(&ctx_hex(ctx_byte), ceiling)
        .expect("child params")
}

/// `check_child_executable` on the cell's ceiling for `child`.
fn check_child(
    cell: &ClassSCell,
    ctx_byte: u8,
    child: scp_protocol::context::ChildParams,
) -> Result<(), ContextError> {
    crate::helpers::check_child_executable(
        cell.role_state.ceiling(),
        &ctx_hex(ctx_byte),
        &[0x5A; 32],
        &scp_protocol::context::governance::ProposalInput::create_child_context(child),
    )
}

/// A child within the parent's ceiling passes the checks, and its dispatch
/// appends one leaf.
#[tokio::test]
async fn create_child_context_executes_a_child_within_the_ceiling() {
    use scp_protocol::context::roles::Capability;
    let (deps, appends) = counting_deps().await;
    let mut cell = parent_cell(
        0xD0,
        vec![Capability::ChildContextCreate, Capability::MessagesRead],
    );
    let child = child_of(0xD0, vec![Capability::MessagesRead]);
    let checked = check_child(&cell, 0xD0, child.clone());
    assert!(checked.is_ok(), "{checked:?}");
    let res = dispatch_child(&mut cell, &deps, 0xD0, child).await;
    assert!(
        matches!(
            res,
            Ok(scp_runtime_core::context::state::GovernanceActionResult::ChildContextCreated)
        ),
        "{res:?}"
    );
    assert_eq!(appends.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A child ceiling capability the parent's ceiling does not cover is named
/// in the refusal.
#[test]
fn check_child_refuses_child_ceiling_outside_parent() {
    use scp_protocol::context::roles::Capability;
    let cell = parent_cell(
        0xD1,
        vec![Capability::ChildContextCreate, Capability::MessagesRead],
    );
    let child = child_of(
        0xD1,
        vec![Capability::MessagesRead, Capability::MessagesWrite],
    );
    let refused = check_child(&cell, 0xD1, child);
    assert!(
        matches!(
            &refused,
            Err(ContextError::ChildCeilingExceedsParent { capabilities })
                if *capabilities == [Capability::MessagesWrite.to_string()]
        ),
        "{refused:?}"
    );
}

/// A parent's `outlet:call:*` covers a child's `outlet:call:x`, and its
/// `payments:*` a child's `payments:refund` (§5.3.1); the second is admitted
/// only by wildcard coverage, not by the ceiling's own `contains`.
#[tokio::test]
async fn create_child_context_accepts_ceiling_covered_by_wildcard() {
    use scp_protocol::context::roles::Capability;
    let (deps, appends) = counting_deps().await;
    let cap = |name: &str| Capability::new(name).expect("capability");
    let mut cell = parent_cell(
        0xD2,
        vec![
            Capability::ChildContextCreate,
            cap("outlet:call:*"),
            cap("payments:*"),
        ],
    );
    assert!(
        !cell.role_state.ceiling().contains(&cap("payments:refund")),
        "non-vacuity: only wildcard coverage admits payments:refund"
    );
    let child = child_of(0xD2, vec![cap("outlet:call:x"), cap("payments:refund")]);
    let checked = check_child(&cell, 0xD2, child.clone());
    assert!(checked.is_ok(), "{checked:?}");
    let res = dispatch_child(&mut cell, &deps, 0xD2, child).await;
    assert!(
        matches!(
            res,
            Ok(scp_runtime_core::context::state::GovernanceActionResult::ChildContextCreated)
        ),
        "{res:?}"
    );
    assert_eq!(appends.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A child whose `parents` list another context, or none (a root context's
/// parameters), is refused with `ChildParentNotListed`, before the ceiling
/// check: the first child's ceiling also exceeds the parent's.
#[test]
fn check_child_refuses_child_that_does_not_list_it() {
    use scp_protocol::context::params::ContextParams;
    use scp_protocol::context::roles::Capability;
    let cell = parent_cell(
        0xD5,
        vec![Capability::ChildContextCreate, Capability::MessagesRead],
    );
    let other = child_of(
        0xD6,
        vec![Capability::MessagesRead, Capability::MessagesWrite],
    );
    let root = scp_protocol::context::ChildParams::for_test_of(&ContextParams::for_test())
        .expect("root params");
    assert_eq!(
        root.c_child().params().parents,
        [] as [scp_protocol::context::params::GenesisParent; 0]
    );
    for (child, case) in [(other, "another parent"), (root, "no parent")] {
        let refused = check_child(&cell, 0xD5, child);
        assert!(
            matches!(&refused, Err(ContextError::ChildParentNotListed { context_id }) if *context_id == ctx_hex(0xD5)),
            "{case}: {refused:?}"
        );
    }
}

/// Every action but `CreateChildContext` passes the child checks, whatever
/// the ceiling.
#[test]
fn check_child_passes_every_other_action() {
    let cell = parent_cell(0xD7, Vec::new());
    for action in membership_and_role_actions().into_iter().filter(|a| {
        !matches!(
            a,
            scp_protocol::context::governance::GovernanceAction::CreateChildContext { .. }
        )
    }) {
        let input = scp_protocol::context::governance::ProposalInput::try_from(action)
            .expect("a plain action");
        let checked = crate::helpers::check_child_executable(
            cell.role_state.ceiling(),
            &ctx_hex(0xD7),
            &[0x5B; 32],
            &input,
        );
        assert!(checked.is_ok(), "{:?}: {checked:?}", input.action());
    }
}

/// A parent whose ceiling lacks `ChildContextCreate` refuses every child,
/// before the parents and the child's ceiling are read: the child lists the
/// parent and asks only for a capability the parent's ceiling holds.
#[test]
fn check_child_refuses_a_parent_without_child_context_create() {
    use scp_protocol::context::roles::Capability;
    let cell = parent_cell(0xD9, vec![Capability::MessagesRead]);
    let child = child_of(0xD9, vec![Capability::MessagesRead]);
    let refused = check_child(&cell, 0xD9, child.clone());
    assert!(
        matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("child context creation")),
        "{refused:?}"
    );
    let granted = parent_cell(
        0xD9,
        vec![Capability::ChildContextCreate, Capability::MessagesRead],
    );
    let checked = check_child(&granted, 0xD9, child);
    assert!(checked.is_ok(), "the capability alone decides: {checked:?}");
}

/// A single-admin parent `byte` names, with the ceiling
/// `[ChildContextCreate, MessagesRead, MessagesWrite]`, holding one approved
/// `CreateChildContext` for a child whose ceiling is `[MessagesWrite]`,
/// recorded as the propose path records it: the child checks pass at
/// record, and the engine approves on the admin's signed vote.
fn state_with_an_approved_child(
    byte: u8,
) -> Result<
    (
        PerContextState,
        scp_protocol::context::governance::ProposalId,
    ),
    String,
> {
    use ed25519_dalek::Signer as _;
    use scp_protocol::context::governance::every_member::{
        GovernanceEngines, SINGLE_ADMIN_VOTING_WINDOW_SECS,
    };
    use scp_protocol::context::governance::{
        GovernanceEngine as _, KeyResolver, ProposalInput, ProposalStatus, ProposeIntent,
        SingleAdminEngine, VoteType, signed_vote,
    };
    use scp_protocol::context::roles::{Capability, CapabilityCeiling};

    let admin = DID("did:example:admin".to_owned());
    let admin_key = ed25519_dalek::SigningKey::from_bytes(&[0x2A; 32]);
    let admin_public = admin_key.verifying_key();
    let resolver: KeyResolver =
        Arc::new(move |did: &DID, _| (did.as_ref() == "did:example:admin").then_some(admin_public));

    let mut state = active_state(
        byte,
        scp_protocol::context::params::CeilingPolicy::Immutable,
    );
    state
        .role_state
        .set_ceiling(CapabilityCeiling::new(vec![
            Capability::ChildContextCreate,
            Capability::MessagesRead,
            Capability::MessagesWrite,
        ]))
        .expect("parent ceiling");
    state.governance_mut().engine = GovernanceEngines::new(
        Box::new(SingleAdminEngine::new(Arc::clone(&resolver))),
        SINGLE_ADMIN_VOTING_WINDOW_SECS,
        resolver,
    );

    let input =
        ProposalInput::create_child_context(child_of(byte, vec![Capability::MessagesWrite]));
    let gov_ctx = crate::helpers::build_governance_context(&state, &scp_clock::SystemClock);
    let intent = state
        .governance()
        .engine
        .precheck_propose(&admin, input.action(), &gov_ctx)
        .expect("the admin may propose");
    let at_record = crate::helpers::check_child_executable(
        state.role_state.ceiling(),
        &ctx_hex(byte),
        &intent.proposal_id(),
        &input,
    );
    assert!(
        at_record.is_ok(),
        "the child is within the ceiling when it is recorded: {at_record:?}"
    );
    let ProposeIntent::SignApproval {
        timestamp, digest, ..
    } = intent
    else {
        return Err("a single-admin proposal carries the admin's signed approval".to_owned());
    };
    let vote = signed_vote(
        &VoteType::Approve,
        &admin,
        timestamp,
        admin_key.sign(&digest).to_bytes(),
    );
    let (proposal, _) = state
        .governance_mut()
        .engine
        .propose_signed(&admin, input, &gov_ctx, Some(vote))
        .expect("the engine records the child");
    assert_eq!(proposal.status, ProposalStatus::Approved);
    let id = proposal.proposal_id;
    state
        .governance_mut()
        .approved_proposals
        .insert(id, (proposal, gov_ctx.now, gov_ctx.now));
    Ok((state, id))
}

/// An approved child proposal whose parent's ceiling narrowed after it was
/// recorded is refused when it would execute: the engine marks it `Expired`,
/// it leaves `approved_proposals`, no replay marker is written, nothing is
/// appended, and a second execute is refused because it is expired
/// (`05-contexts.md` §5.2.1 "Child context creation failure", §5.13.2 item 2
/// (a)).
#[tokio::test]
async fn an_approved_child_refused_at_execution_expires() -> Result<(), String> {
    use scp_protocol::context::governance::{GovernanceEngine as _, ProposalStatus};
    use scp_protocol::context::roles::{Capability, CapabilityCeiling};

    const BYTE: u8 = 0xDA;
    let (deps, appends) = counting_deps().await;
    let (mut state, id) = state_with_an_approved_child(BYTE)?;

    // Narrow the ceiling directly: no executor narrows one yet (stub, SCP-329).
    state
        .role_state
        .set_ceiling(CapabilityCeiling::new(vec![
            Capability::ChildContextCreate,
            Capability::MessagesRead,
        ]))
        .expect("narrowed ceiling");
    let mut cell = ClassSCell::new_for_test(state);

    let refused = crate::helpers::execute_governance_action(
        &mut cell,
        &deps,
        &ctx_hex(BYTE),
        &id,
        None,
        None,
        None,
    )
    .await;
    assert!(
        matches!(
            &refused,
            Err(ContextError::ChildCeilingExceedsParent { capabilities })
                if *capabilities == [Capability::MessagesWrite.to_string()]
        ),
        "{refused:?}"
    );
    assert_eq!(
        cell.governance()
            .engine
            .get_proposal(&id)
            .map(|p| p.status.clone()),
        Some(ProposalStatus::Expired)
    );
    assert!(
        !cell.governance().approved_proposals.contains_key(&id),
        "the expired proposal leaves the approved set"
    );
    assert!(
        !cell
            .governance()
            .class_s
            .executed_proposals
            .contains_key(&id),
        "no replay marker"
    );
    assert_eq!(appends.load(std::sync::atomic::Ordering::SeqCst), 0);

    let again = crate::helpers::execute_governance_action(
        &mut cell,
        &deps,
        &ctx_hex(BYTE),
        &id,
        None,
        None,
        None,
    )
    .await;
    assert!(
        matches!(&again, Err(ContextError::PermissionDenied(m)) if m.contains("status: Expired")),
        "{again:?}"
    );
    Ok(())
}
