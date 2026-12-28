//! The one validator of every check that reads only [`ContextParams`].
//!
//! Every entry point that admits a `ContextParams` calls [`validate_params`]:
//! context creation (`lifecycle_helpers::create_context` and the Phase 1 of
//! `builder::create_context`), import and restore
//! (`lifecycle_logic::validate_context_params_for_import`), the Welcome join's
//! Precheck C (`Supervisor::spawn_actor_from_welcome`, before the `KeyPackage`
//! consume), and the migration and child-context proposals
//! (`governance_helpers::propose_governance_action_inner`). Each entry point
//! maps the typed [`ParamsRejection`] to its own error surface.
//!
//! A check that needs input beyond the params stays at its site, and the doc
//! comment there names that input: the snapshot's live consequence rules and
//! its role-state ceiling at import and restore, and the registered outlet set
//! at import.

use scp_protocol::context::builder::ContextCreationError;
use scp_protocol::context::nesting::OnSeverPolicy;
use scp_protocol::context::roles::{
    CapabilityCeiling, CeilingEntryError, ContextRoleState, RoleError, RoleStateError,
};
use scp_protocol::context::templates::{
    TemplateError, validate_against_template, validate_context_params,
};
use scp_protocol::context::{
    CeilingDeclaration, ContextError, ContextParams, PseudonymRotationPolicyError,
};
use scp_protocol::economy::policy::UnavailableMetricError;

/// Where the params being validated come from, which decides whether the
/// template check runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamsOrigin {
    /// Params for a context about to be created: a create call, a migration's
    /// destination, or a child context. Every check runs, the template check
    /// included.
    Creation,
    /// Params of a context that already exists: an import, a restore, or the
    /// inviter's params a Welcome joiner receives. The template check does not
    /// run, because §5.10 promotion (`ContextHandle::promote_params`) sets
    /// `memory_scope` to `Full` and clears `ttl` after creation, so a promoted
    /// context's params legitimately differ from its template. Whether a
    /// context was promoted is input beyond the params.
    Existing,
}

/// Why [`validate_params`] refused a `ContextParams`. Each variant keeps the
/// error of the check that refused, and its `Display` names the field.
#[derive(Debug, thiserror::Error)]
pub enum ParamsRejection {
    /// `ceiling` is empty (construction.md M2).
    #[error("ceiling is empty: a context with no capabilities is unusable")]
    CeilingEmpty,
    /// A `ceiling` entry breaks the §5.3.1.1 ceiling-entry grammar.
    #[error("ceiling entry invalid: {0}")]
    CeilingEntry(#[source] CeilingEntryError),
    /// A genesis `roles` entry breaks the rules context creation applies to
    /// it (§5.3.1.1): a capability outside the ceiling, or a reserved or
    /// malformed name. The check is [`ContextRoleState::check_genesis_roles`],
    /// the one creation runs.
    #[error("roles invalid: {0}")]
    GenesisRoles(#[source] RoleError),
    /// The running SDK does not satisfy `min_protocol_version`.
    #[error("min_protocol_version unsatisfied: {0}")]
    Version(#[source] ContextError),
    /// `governance` breaks the signer rules creation, import and restore
    /// share ([`ContextRoleState::check_genesis_signers`]): a repeated or
    /// unsorted signer, no signer or more than
    /// [`MAX_SIGNERS`](scp_protocol::context::roles::MAX_SIGNERS), or a
    /// threshold outside `1..=` the signer count (`05-contexts.md` §5.13.3,
    /// §5.9 invariant 4).
    #[error("governance invalid: {0}")]
    GovernanceModel(#[source] RoleStateError),
    /// `governance` is `Threshold` but `ceiling` lacks `governance:vote`, so no
    /// signer could vote (ADR-031 §6 amendment).
    #[error("governance invalid: a Threshold model needs governance:vote in the ceiling")]
    SignerCeiling,
    /// `consequence_rules` is not empty. A context's genesis `c` holds `[]`
    /// for it (spec 05 §5.12.3.5), so no context is created with a
    /// consequence rule.
    #[error("consequence_rules invalid: {count} given; a context is created with none")]
    ConsequenceRules {
        /// How many consequence rules the params listed.
        count: usize,
    },
    /// A `parents` entry grants its parent a power or severs membership: `c`
    /// admits only a configuration with `can_close_child`,
    /// `can_evict_members` and `can_restrict_ceiling` false,
    /// `requires_approval_for` empty, and `on_sever` `PreserveMembership`
    /// (spec 05 §5.12.3.5, §5.13.4).
    #[error("parents invalid: parent {context_id} sets {field}; context creation accepts none")]
    ParentConfig {
        /// The parent whose configuration is refused.
        context_id: String,
        /// The first refused field of that configuration.
        field: &'static str,
    },
    /// `economic_policy`'s pricing formula reads a metric the runtime does not
    /// populate.
    #[error("economic_policy invalid: {0}")]
    EconomicPolicy(#[source] UnavailableMetricError),
    /// `pseudonym_rotation` fails the §9.10.4.1 validity criterion.
    #[error("pseudonym_rotation invalid: {0}")]
    PseudonymRotation(#[source] PseudonymRotationPolicyError),
    /// Params about to be created list genesis outlets. A header carries no
    /// body to seed a registry from, so creation refuses any.
    // Stub — see SCP-342: creation accepts genesis headers once a verified
    // body seeds the registry.
    #[error("outlets invalid: {count} genesis outlets given; creation takes none")]
    GenesisOutlets {
        /// How many genesis outlets the params listed.
        count: usize,
    },
    /// `memory_scope` is not `Full` on a Broadcast context (§5.11).
    #[error("memory_scope invalid: {0}")]
    MemoryScope(#[source] ContextError),
    /// `projection_policy` fails [`validate_context_params`] (§18.11.2.1).
    #[error(transparent)]
    Params(TemplateError),
    /// The params differ from the template `template_id` names.
    #[error("template_id mismatch: {0}")]
    Template(#[source] TemplateError),
}

/// Runs every check that reads only `params`, in a fixed order, and returns
/// the first refusal.
///
/// # Errors
///
/// The [`ParamsRejection`] variant of the first check `params` fails.
pub fn validate_params(
    params: &ContextParams,
    origin: ParamsOrigin,
) -> Result<(), ParamsRejection> {
    if params.ceiling.is_empty() {
        return Err(ParamsRejection::CeilingEmpty);
    }
    let ceiling = CapabilityCeiling::new(params.ceiling.iter().cloned());
    ceiling
        .validate_entries()
        .map_err(ParamsRejection::CeilingEntry)?;
    ContextRoleState::check_genesis_roles(params).map_err(ParamsRejection::GenesisRoles)?;
    params
        .check_version_compatibility(scp_protocol::envelope::SCP_PROTOCOL_VERSION)
        .map_err(ParamsRejection::Version)?;
    ContextRoleState::check_genesis_signers(&params.governance)
        .map_err(ParamsRejection::GovernanceModel)?;
    ContextRoleState::check_signer_ceiling(
        ContextRoleState::model_names_signers(&params.governance),
        &ceiling,
    )
    .map_err(|_| ParamsRejection::SignerCeiling)?;
    if !params.consequence_rules.is_empty() {
        return Err(ParamsRejection::ConsequenceRules {
            count: params.consequence_rules.len(),
        });
    }
    check_parents(params)?;
    scp_protocol::economy::policy::validate_economic_policy_metrics(
        params.economic_policy.as_ref(),
    )
    .map_err(ParamsRejection::EconomicPolicy)?;
    if let Some(policy) = &params.pseudonym_rotation {
        policy
            .validate()
            .map_err(ParamsRejection::PseudonymRotation)?;
    }
    // A context that exists keeps whatever valid list its `c` carries
    // (spec 05 §5.12.3.5); only creation refuses one.
    if origin == ParamsOrigin::Creation && !params.outlets.is_empty() {
        return Err(ParamsRejection::GenesisOutlets {
            count: params.outlets.len(),
        });
    }
    scp_protocol::context::memory_scope::validate_memory_scope_for_broadcast(
        params.mode,
        params.memory_scope,
    )
    .map_err(ParamsRejection::MemoryScope)?;
    validate_context_params(params).map_err(ParamsRejection::Params)?;
    if origin == ParamsOrigin::Creation && params.template_id.is_some() {
        validate_against_template(params).map_err(ParamsRejection::Template)?;
    }
    Ok(())
}

/// Refuses the first `parents` entry whose configuration `c` does not admit
/// (spec 05 §5.12.3.5 `parents` row).
fn check_parents(params: &ContextParams) -> Result<(), ParamsRejection> {
    for parent in &params.parents {
        let config = &parent.config;
        let field = if config.can_close_child {
            "can_close_child"
        } else if config.can_evict_members {
            "can_evict_members"
        } else if config.can_restrict_ceiling {
            "can_restrict_ceiling"
        } else if !config.requires_approval_for.is_empty() {
            "requires_approval_for"
        } else if config.on_sever != OnSeverPolicy::PreserveMembership {
            "on_sever"
        } else {
            continue;
        };
        return Err(ParamsRejection::ParentConfig {
            context_id: parent.context_id.clone(),
            field,
        });
    }
    Ok(())
}

impl ParamsRejection {
    /// The governance proposal-time refusal for a migration's destination or
    /// a child context whose params fail [`validate_params`]: the typed
    /// `ContextError` where one exists, `CreationFailed` naming the field
    /// otherwise.
    #[must_use]
    pub fn into_proposal_error(self) -> ContextError {
        match self {
            Self::CeilingEmpty => ContextError::CeilingRequired(CeilingDeclaration::Empty),
            Self::Version(e) | Self::MemoryScope(e) => e,
            Self::SignerCeiling => ContextError::CeilingExcludesSignerCapability,
            Self::GenesisOutlets { count } => ContextError::GenesisOutletsUnsupported { count },
            Self::Params(e) | Self::Template(e) => ContextError::TemplateMismatch(e),
            other => ContextError::CreationFailed(other.to_string()),
        }
    }
}

impl From<ParamsRejection> for ContextCreationError {
    fn from(rejection: ParamsRejection) -> Self {
        match rejection {
            ParamsRejection::CeilingEmpty => {
                Self::StateTransition(ContextError::CeilingRequired(CeilingDeclaration::Empty))
            }
            ParamsRejection::CeilingEntry(e) => Self::InvalidCeilingCategory(e),
            ParamsRejection::GenesisRoles(RoleError::InvalidCeilingCategory(e)) => {
                Self::InvalidCeilingCategory(e)
            }
            ParamsRejection::GenesisRoles(e) => Self::CreationFailed(e.to_string()),
            ParamsRejection::Version(e) => Self::StateTransition(e),
            ParamsRejection::SignerCeiling => {
                Self::StateTransition(ContextError::CeilingExcludesSignerCapability)
            }
            ParamsRejection::PseudonymRotation(e) => Self::InvalidPseudonymRotationPolicy(e),
            ParamsRejection::Params(e) | ParamsRejection::Template(e) => {
                Self::TemplateValidationFailed(e.to_string())
            }
            ParamsRejection::GovernanceModel(e) => Self::CreationFailed(e.to_string()),
            ParamsRejection::GenesisOutlets { count } => {
                Self::StateTransition(ContextError::GenesisOutletsUnsupported { count })
            }
            ParamsRejection::ConsequenceRules { .. } | ParamsRejection::ParentConfig { .. } => {
                Self::CreationFailed(rejection.to_string())
            }
            ParamsRejection::EconomicPolicy(e) => Self::CreationFailed(e.to_string()),
            ParamsRejection::MemoryScope(e) => Self::CreationFailed(e.to_string()),
        }
    }
}

/// Inputs that each fail exactly one [`validate_params`] check.
///
/// Each function takes params that pass every check and changes the one field its check reads, so a
/// test that feeds the result to an entry point proves that entry point runs that check.
/// `tests::each_fixture_fails_its_check_alone` pins each fixture to its variant.
#[cfg(any(test, feature = "testing"))]
pub mod failing {
    use scp_did::DID;
    use scp_protocol::context::nesting::{OnSeverPolicy, ParentGovernanceConfig};
    use scp_protocol::context::outlets::{OutletKind, OutletRegistrationTerms, OutletSchema};
    use scp_protocol::context::params::{GenesisParent, TemplateId};
    use scp_protocol::context::roles::{Capability, RoleDefinition};
    use scp_protocol::context::{
        ContextMode, ContextParams, GovernanceModelConfig, MemoryScope, PseudonymRotationPolicy,
    };
    use scp_protocol::economy::{
        Amount, Coefficient, CostSchedule, CurrencyCode, CurrencyCodeError, EconomicPolicy,
        PricingFormula, PricingMetric, PricingVariable,
    };
    use scp_protocol::trust::consequence::{
        ConsequenceAction, ConsequenceRule, ConsequenceTrigger, EnforcementSeverity,
    };

    /// `USD`, checked when this crate compiles: [`CurrencyCode::from_code`] is
    /// `const`, so a code §19.15.1 refuses fails the build.
    const USD: CurrencyCode = match CurrencyCode::from_code("USD") {
        Ok(code) => code,
        Err(CurrencyCodeError::Length(_) | CurrencyCodeError::Character) => unreachable!(),
    };

    scp_runtime_types::pub_under_testing! {
        /// Fails `CeilingEmpty`.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn empty_ceiling(base: ContextParams) -> ContextParams {
            ContextParams {
                ceiling: Vec::new(),
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `CeilingEntry`: a custom entry that spells the `messages:read`
        /// built-in (§5.3.1.1 no privileged-built-in collision).
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn malformed_ceiling_entry(base: ContextParams) -> ContextParams {
            let mut ceiling = base.ceiling.clone();
            ceiling.push(Capability::Custom("messages:read".to_owned()));
            ContextParams { ceiling, ..base }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `GenesisRoles`: a custom role granting `outlet:register`,
        /// which the base ceiling does not contain.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn role_outside_ceiling(base: ContextParams) -> ContextParams {
            let mut roles = base.roles.clone();
            roles.push(RoleDefinition {
                name: "steward".to_owned(),
                capabilities: std::iter::once(Capability::OutletRegister).collect(),
            });
            ContextParams { roles, ..base }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `Version`: a protocol major this SDK does not speak.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn unsupported_version(base: ContextParams) -> ContextParams {
            ContextParams {
                min_protocol_version: Some((9, 0)),
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `GovernanceModel`: a `Threshold` policy that names one
        /// signer twice (spec 05 §5.13.3).
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn repeated_signer_governance(base: ContextParams) -> ContextParams {
            ContextParams {
                governance: GovernanceModelConfig::Threshold {
                    signers: vec![DID::from("did:dht:signer"), DID::from("did:dht:signer")],
                    threshold: 1,
                    voting_window_secs: 86_400,
                },
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `SignerCeiling`: a `Threshold` model whose ceiling lacks
        /// `governance:vote`.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn voteless_threshold(base: ContextParams) -> ContextParams {
            ContextParams {
                governance: GovernanceModelConfig::Threshold {
                    signers: vec![DID::from("did:dht:signer")],
                    threshold: 1,
                    voting_window_secs: 86_400,
                },
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `ConsequenceRules`: one consequence rule, which `c` cannot
        /// carry.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn consequence_rule(base: ContextParams) -> ContextParams {
            ContextParams {
                consequence_rules: vec![ConsequenceRule {
                    trigger: ConsequenceTrigger::WarningCount,
                    action: ConsequenceAction::Enforcement(EnforcementSeverity::SuspendCapability {
                        capabilities: Vec::new(),
                    }),
                    threshold: 1,
                    window: std::time::Duration::from_hours(1),
                }],
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `EconomicPolicy`: a pricing formula over `StorageUsage`, which
        /// the runtime does not populate.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn unavailable_pricing_metric(base: ContextParams) -> ContextParams {
            ContextParams {
                economic_policy: Some(EconomicPolicy {
                    locked: false,
                    cost_schedule: CostSchedule {
                        currency: USD,
                        per_message: None,
                        per_outlet_call: None,
                        per_join: None,
                        per_period: None,
                        per_byte_stored: None,
                    },
                    payment_adapters: Vec::new(),
                    pricing_formula: Some(PricingFormula {
                        base_cost: Amount(1),
                        variables: vec![PricingVariable::Linear {
                            metric: PricingMetric::StorageUsage,
                            coefficient: Coefficient(1),
                        }],
                        cap: None,
                        floor: None,
                    }),
                    payee: DID::from("did:dht:z6MkPayee"),
                }),
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `PseudonymRotation`: a policy that sets no trigger (§9.10.4.1).
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn triggerless_rotation(base: ContextParams) -> ContextParams {
            ContextParams {
                pseudonym_rotation: Some(PseudonymRotationPolicy {
                    interval_secs: None,
                    on_membership_change: false,
                }),
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `GenesisOutlets` at creation: one genesis outlet header.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn genesis_outlet(base: ContextParams) -> ContextParams {
            ContextParams {
                outlets: vec![
                    OutletRegistrationTerms {
                        outlet_id: "weather".to_owned(),
                        kind: OutletKind::Action,
                        reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
                        declared_capabilities: Vec::new(),
                        name: "weather".to_owned(),
                        description: "genesis outlet fixture".to_owned(),
                        schema: OutletSchema {
                            input_schema: serde_json::Value::Object(serde_json::Map::default()),
                            output_schema: serde_json::Value::Object(serde_json::Map::default()),
                            aggregate_schema: None,
                        },
                        implementation_hash: [7u8; 32],
                        test_vectors: Vec::new(),
                        message_catalog: Vec::new(),
                        operator_did: "did:dht:z6MkOperator".into(),
                        cost: None,
                        registered_at: 0,
                    }
                    .header_for_test(),
                ],
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// One parent whose configuration `edit` changes from the one `c`
        /// admits; fails `ParentConfig` naming the field `edit` sets.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn parent_with(
            base: ContextParams,
            edit: impl FnOnce(&mut ParentGovernanceConfig),
        ) -> ContextParams {
            let mut config = ParentGovernanceConfig {
                can_close_child: false,
                can_evict_members: false,
                can_restrict_ceiling: false,
                requires_approval_for: std::collections::BTreeSet::new(),
                on_sever: OnSeverPolicy::PreserveMembership,
            };
            edit(&mut config);
            ContextParams {
                parents: vec![GenesisParent {
                    config,
                    context_id: "a".repeat(64),
                }],
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `MemoryScope`: a Broadcast context whose memory is not `Full`
        /// (§5.11).
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn ephemeral_broadcast(base: ContextParams) -> ContextParams {
            ContextParams {
                mode: ContextMode::Broadcast,
                memory_scope: MemoryScope::Ephemeral,
                ..base
            }
        }
    }

    scp_runtime_types::pub_under_testing! {
        /// Fails `Template`: names `BilateralPersistent`, whose ceiling the base
        /// params do not match.
        ///
        /// Core-internal; `pub` under `testing` for the runtime crates' tests (ADR-070 §5).
        #[must_use]
        pub(crate) fn template_mismatch(base: ContextParams) -> ContextParams {
            ContextParams {
                template_id: Some(TemplateId::BilateralPersistent),
                ..base
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::failing;
    use super::{ParamsOrigin, ParamsRejection, validate_params};
    use scp_protocol::context::builder::ContextCreationError;
    use scp_protocol::context::nesting::{ApprovalRequirement, OnSeverPolicy};
    use scp_protocol::context::roles::{Capability, RoleError};
    use scp_protocol::context::{ContextError, ContextParams};

    type Fixture = fn(ContextParams) -> ContextParams;
    type Expect = fn(&ParamsRejection) -> bool;

    fn base() -> ContextParams {
        ContextParams {
            ceiling: vec![Capability::MessagesRead],
            ..ContextParams::for_test()
        }
    }

    /// Each `failing` fixture, applied to params that pass every check, is
    /// refused by exactly the check it names, at both origins. The base
    /// passes at both.
    #[test]
    fn each_fixture_fails_its_check_alone() {
        let cases: [(&str, Fixture, Expect); 10] = [
            ("empty ceiling", failing::empty_ceiling, |r| {
                matches!(r, ParamsRejection::CeilingEmpty)
            }),
            ("ceiling entry", failing::malformed_ceiling_entry, |r| {
                matches!(r, ParamsRejection::CeilingEntry(_))
            }),
            ("genesis roles", failing::role_outside_ceiling, |r| {
                matches!(
                    r,
                    ParamsRejection::GenesisRoles(RoleError::CapabilityOutsideCeiling { .. })
                )
            }),
            ("version", failing::unsupported_version, |r| {
                matches!(r, ParamsRejection::Version(_))
            }),
            ("governance", failing::repeated_signer_governance, |r| {
                matches!(r, ParamsRejection::GovernanceModel(_))
            }),
            ("signer ceiling", failing::voteless_threshold, |r| {
                matches!(r, ParamsRejection::SignerCeiling)
            }),
            ("consequence rule", failing::consequence_rule, |r| {
                matches!(r, ParamsRejection::ConsequenceRules { count: 1 })
            }),
            (
                "economic policy",
                failing::unavailable_pricing_metric,
                |r| matches!(r, ParamsRejection::EconomicPolicy(_)),
            ),
            ("rotation", failing::triggerless_rotation, |r| {
                matches!(r, ParamsRejection::PseudonymRotation(_))
            }),
            ("memory scope", failing::ephemeral_broadcast, |r| {
                matches!(r, ParamsRejection::MemoryScope(_))
            }),
        ];
        for origin in [ParamsOrigin::Creation, ParamsOrigin::Existing] {
            assert!(
                validate_params(&base(), origin).is_ok(),
                "the base passes every check at {origin:?}"
            );
            for (label, fixture, expect) in cases {
                let refused = validate_params(&fixture(base()), origin);
                assert!(
                    refused.as_ref().is_err_and(expect),
                    "{label} at {origin:?}: got {refused:?}"
                );
            }
        }
    }

    /// Creation counts the one bound of `05-contexts.md` §5.9 invariant 4 it
    /// can reach, the `Threshold` signer cap (SCP-332 criterion 8): 64
    /// signers pass, and 65 are refused with the typed signer-cap error.
    #[test]
    fn creation_accepts_64_signers_and_refuses_65() {
        use scp_did::DID;
        use scp_protocol::context::governance::GovernanceModelConfig;
        use scp_protocol::context::roles::{MAX_SIGNERS, RoleStateError};
        let with_signers = |count: usize| ContextParams {
            ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
            governance: GovernanceModelConfig::Threshold {
                signers: (0..count)
                    .map(|i| DID::from(format!("did:dht:signer-{i:03}")))
                    .collect(),
                threshold: 1,
                voting_window_secs: 86_400,
            },
            ..base()
        };
        assert_eq!(MAX_SIGNERS, 64);
        assert!(validate_params(&with_signers(64), ParamsOrigin::Creation).is_ok());
        let refused = validate_params(&with_signers(65), ParamsOrigin::Creation);
        assert!(
            matches!(
                refused,
                Err(ParamsRejection::GovernanceModel(
                    RoleStateError::SignerCountOutOfRange { count: 65 }
                ))
            ),
            "got {refused:?}"
        );
    }

    /// A `Threshold` model whose ceiling lacks `governance:vote` is refused
    /// with `CeilingExcludesSignerCapability` on every path, and passes once
    /// the ceiling contains it.
    #[test]
    fn voteless_threshold_maps_to_ceiling_excludes_signer_capability() {
        let refused =
            || validate_params(&failing::voteless_threshold(base()), ParamsOrigin::Creation);
        assert!(matches!(
            refused().map_err(ParamsRejection::into_proposal_error),
            Err(ContextError::CeilingExcludesSignerCapability)
        ));
        assert!(matches!(
            refused().map_err(ContextCreationError::from),
            Err(ContextCreationError::StateTransition(
                ContextError::CeilingExcludesSignerCapability
            ))
        ));
        let mut with_vote = failing::voteless_threshold(base());
        with_vote.ceiling.push(Capability::GovernanceVote);
        assert!(validate_params(&with_vote, ParamsOrigin::Creation).is_ok());
    }

    /// Creation refuses genesis outlets with `GenesisOutletsUnsupported` on
    /// the create and proposal surfaces; params of an existing context keep
    /// any valid list their `c` carries (spec 05 §5.12.3.5).
    #[test]
    fn genesis_outlets_are_refused_only_at_creation() {
        let params = failing::genesis_outlet(base());
        let refused = || validate_params(&params, ParamsOrigin::Creation);
        assert!(
            matches!(refused(), Err(ParamsRejection::GenesisOutlets { count: 1 })),
            "got {:?}",
            refused()
        );
        assert!(matches!(
            refused().map_err(ParamsRejection::into_proposal_error),
            Err(ContextError::GenesisOutletsUnsupported { count: 1 })
        ));
        assert!(matches!(
            refused().map_err(ContextCreationError::from),
            Err(ContextCreationError::StateTransition(
                ContextError::GenesisOutletsUnsupported { count: 1 }
            ))
        ));
        assert!(validate_params(&params, ParamsOrigin::Existing).is_ok());
    }

    /// Asserts that creation refuses `params` with `ParentConfig` naming
    /// `field`, and that the refusal reaches the create surface as
    /// `CreationFailed` naming the field.
    fn assert_creation_refuses_parent(params: &ContextParams, field: &str) {
        let refused = validate_params(params, ParamsOrigin::Creation);
        assert!(
            matches!(&refused, Err(ParamsRejection::ParentConfig { field: f, .. }) if *f == field),
            "got {refused:?}"
        );
        assert!(matches!(
            refused.map_err(ContextCreationError::from),
            Err(ContextCreationError::CreationFailed(reason)) if reason.contains(field)
        ));
    }

    /// Creation refuses params with a consequence rule (spec 05 §5.12.3.5:
    /// `c` holds `consequence_rules` `[]`).
    #[test]
    fn create_rejects_consequence_rule() {
        let refused = validate_params(&failing::consequence_rule(base()), ParamsOrigin::Creation);
        assert!(
            matches!(refused, Err(ParamsRejection::ConsequenceRules { count: 1 })),
            "got {refused:?}"
        );
        assert!(matches!(
            refused.map_err(ContextCreationError::from),
            Err(ContextCreationError::CreationFailed(reason)) if reason.contains("consequence_rules")
        ));
    }

    /// Creation refuses a parent whose `on_sever` is not
    /// `PreserveMembership`, for each other policy.
    #[test]
    fn create_rejects_on_sever_other_than_preserve_membership() {
        for policy in [
            OnSeverPolicy::EvictUniqueMembers,
            OnSeverPolicy::CascadeClose,
        ] {
            let params = failing::parent_with(base(), |c| c.on_sever = policy);
            assert_creation_refuses_parent(&params, "on_sever");
        }
        let admitted = failing::parent_with(base(), |_| {});
        assert!(validate_params(&admitted, ParamsOrigin::Creation).is_ok());
    }

    /// Creation refuses a parent that may close the child.
    #[test]
    fn create_rejects_can_close_child() {
        let params = failing::parent_with(base(), |c| c.can_close_child = true);
        assert_creation_refuses_parent(&params, "can_close_child");
    }

    /// Creation refuses a parent that may evict the child's members.
    #[test]
    fn create_rejects_can_evict_members() {
        let params = failing::parent_with(base(), |c| c.can_evict_members = true);
        assert_creation_refuses_parent(&params, "can_evict_members");
    }

    /// Creation refuses a parent that may restrict the child's ceiling.
    #[test]
    fn create_rejects_can_restrict_ceiling() {
        let params = failing::parent_with(base(), |c| c.can_restrict_ceiling = true);
        assert_creation_refuses_parent(&params, "can_restrict_ceiling");
    }

    /// Creation refuses a parent whose approval a child operation needs.
    #[test]
    fn create_rejects_requires_approval_for() {
        let params = failing::parent_with(base(), |c| {
            c.requires_approval_for
                .insert(ApprovalRequirement::MembershipChange);
        });
        assert_creation_refuses_parent(&params, "requires_approval_for");
    }

    /// The template check runs for params about to be created and not for
    /// params of an existing, possibly §5.10-promoted context.
    #[test]
    fn template_check_runs_only_at_creation() {
        let params = failing::template_mismatch(base());
        let refused = validate_params(&params, ParamsOrigin::Creation);
        assert!(
            matches!(refused, Err(ParamsRejection::Template(_))),
            "got {refused:?}"
        );
        assert!(validate_params(&params, ParamsOrigin::Existing).is_ok());
    }
}
