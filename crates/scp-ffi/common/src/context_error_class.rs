//! The one classification of [`ContextError`] every bridge maps from.
//!
//! [`classify_context_error`] names, for each `ContextError` variant, the
//! error class and the code from [`crate::error_codes`] the variant carries in
//! every binding. Its match is exhaustive with no wildcard arm, so a new
//! variant does not compile until it is given a class and a code here, and the
//! `PyO3`, napi and `UniFFI` mappers cannot drift apart on it. Each bridge
//! turns a class into its own error type; only the routing of a
//! [`ContextErrorClass::PermissionDenied`] message by its embedded code prefix
//! is bridge-specific, because the bridges' exception hierarchies differ.
//!
//! [`has_dedicated_code`] and [`coded_creation_failure`] are the one rule for
//! a `ContextError` a bridge would otherwise flatten to its call's fallback
//! code (a create, restore or join): an error with a dedicated code keeps it,
//! so a custody failure keeps its custody code however the call wraps it
//! (ADR-006 2026-09-29 amendment).

use scp_crypto::CustodyFailure;
use scp_protocol::context::builder::ContextCreationError;
#[cfg(feature = "resolvers")]
use scp_protocol::context::outlets::errors::DetailBody;
use scp_protocol::context::{CeilingDeclaration, ContextError};

use crate::error_codes as codes;

/// The error class and code of one [`ContextError`] value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextErrorClass<'a> {
    /// A key custody failure; the bridge's `custody_failure` constructor picks
    /// its code ([`custody_failure_code`](scp_protocol::error_codes::custody_failure_code)).
    Custody(&'a CustodyFailure),
    /// A context error with a dedicated code.
    Context(&'static str),
    /// A context error with no dedicated code: `SCP-CTX-2001`, which a bridge
    /// reports with a hint to check context state, membership and permissions.
    Generic,
    /// A rejected input value.
    Validation(&'static str),
    /// A cryptographic or key-custody precondition that failed.
    Crypto(&'static str),
    /// `ContextError::PermissionDenied`, whose message may embed an
    /// `SCP-PERM-`, `SCP-OUTLET-`, `SCP-ECON-` or `SCP-STORAGE-` code the
    /// bridge recovers and routes.
    PermissionDenied(&'a str),
    /// An outlet invocation error carrying its §5.4.4 code.
    Outlet(&'a str),
}

/// Classifies `e` (module doc).
#[must_use]
pub fn classify_context_error(e: &ContextError) -> ContextErrorClass<'_> {
    use ContextErrorClass as K;
    match e {
        ContextError::Custody(failure) => K::Custody(failure),
        ContextError::RateLimited { .. } => K::Context(codes::ECON_12090),
        ContextError::SnapshotFloorRegression { .. } => K::Context(codes::CTX_2091),
        ContextError::ImportRejected { .. } => K::Context(codes::CTX_2092),
        ContextError::SnapshotSignatureInvalid { .. } => K::Context(codes::CTX_2093),
        ContextError::ExportVersionUnsupported { .. } => K::Context(codes::CTX_2094),
        ContextError::PseudonymRegistryEmpty { .. } => K::Context(codes::CTX_2095),
        ContextError::NotPseudonymousContext { .. } => K::Context(codes::CTX_2096),
        // construction.md M2: no ceiling, or a null one, omits a required
        // field; an empty one is an invalid field value.
        ContextError::CeilingRequired(CeilingDeclaration::Absent | CeilingDeclaration::Null) => {
            K::Validation(codes::VALID_7004)
        }
        ContextError::CeilingRequired(CeilingDeclaration::Empty) => {
            K::Validation(codes::VALID_7005)
        }
        // §9.16.2 Open step 1: an invitation `enc` that is not a valid
        // 1,665-byte MLKEM1024-P384 encapsulation is an invalid field value.
        ContextError::InvitationEncMalformed(_) => K::Validation(codes::VALID_7005),
        ContextError::WrappingKeyCustodyUnavailable => K::Crypto(codes::CRYPTO_4063),
        ContextError::WrappingKeyHandleInvalid => K::Crypto(codes::CRYPTO_4064),
        ContextError::AttestationSignerActiveKeyUnresolved => K::Crypto(codes::CRYPTO_4065),
        ContextError::AttestationSignerNotActiveKey => K::Crypto(codes::CRYPTO_4066),
        // §9.7.1: a KeyPackage that fails validation or attestation, whatever
        // the reason, is one code in every binding.
        ContextError::InvalidKeyPackage(_) | ContextError::UnsupportedKeyPackageSuite { .. } => {
            K::Crypto(codes::CRYPTO_4067)
        }
        ContextError::ClassArm(error) => {
            K::Crypto(scp_protocol::error_codes::class_arm_error_code(error))
        }
        ContextError::ActorBusy(_) => K::Context(codes::CTX_2130),
        ContextError::ContextPoisoned(_) => K::Context(codes::CTX_2134),
        ContextError::ActorCrashed(_) => K::Context(codes::CTX_2135),
        ContextError::KeyPackageReplay(_) => K::Context(codes::CTX_2136),
        ContextError::NothingToRestore(_) => K::Context(codes::CTX_2137),
        ContextError::SupervisorShutDown(_) => K::Context(codes::CTX_2138),
        ContextError::SenderKeyDistributionPending { .. } => K::Context(codes::CTX_2140),
        ContextError::SenderKeyRotationPending { .. } => K::Context(codes::CTX_2141),
        ContextError::ProposalIdMismatch { .. } => K::Context(codes::CTX_2142),
        ContextError::CeilingExcludesSignerCapability => K::Context(codes::CTX_2143),
        ContextError::GovernanceModelForbidsAction { .. } => K::Context(codes::CTX_2144),
        ContextError::RoleStateRejected(_) => K::Context(codes::CTX_2145),
        ContextError::MajorityFloorNotMet { .. } => K::Context(codes::CTX_2146),
        ContextError::ProposalNotRecorded { .. } => K::Context(codes::CTX_2009),
        ContextError::ChildParamsUnmatched { .. } => K::Context(codes::CTX_2010),
        ContextError::ChildCeilingExceedsParent { .. } => K::Context(codes::CTX_2029),
        ContextError::ChildParentNotListed { .. } => K::Context(codes::CTX_2047),
        ContextError::GenesisOutletsUnsupported { .. } => K::Context(codes::CTX_2148),
        ContextError::OutletRegistrationUnavailable => K::Outlet(codes::OUTLET_6036),
        ContextError::GenesisParamsRefused(_) => K::Context(codes::CTX_2149),
        ContextError::ContextBindingRefused { .. } => K::Context(codes::CTX_2152),
        ContextError::GenesisExtensionChanged(_) => K::Context(codes::CTX_2153),
        ContextError::ContextExtensionRemoved => K::Context(codes::CTX_2154),
        ContextError::CommitContextExtensionUndecodable(_) => K::Context(codes::CTX_2155),
        ContextError::GroupContextExtensionsRefused(_) => K::Context(codes::CTX_2156),
        ContextError::CommitRunningFieldsRefused(_) => K::Context(codes::CTX_2157),
        ContextError::EventLog(error) => {
            match scp_protocol::error_codes::classify_event_log_error(error) {
                scp_protocol::error_codes::EventLogErrorClass::Custody(failure) => {
                    K::Custody(failure)
                }
                scp_protocol::error_codes::EventLogErrorClass::Context(code) => K::Context(code),
                scp_protocol::error_codes::EventLogErrorClass::Validation(code) => {
                    K::Validation(code)
                }
            }
        }
        ContextError::PermissionDenied(msg) => K::PermissionDenied(msg),
        ContextError::Outlet(surface) => K::Outlet(&surface.code),
        // The reserve-gate carrier renders no lifecycle state (it runs before
        // authorization), so it carries only the session code.
        ContextError::OutletContextNotActive { .. } => {
            K::Outlet(scp_protocol::context::outlets::error_codes::CODE_PROTOCOL_SESSION)
        }
        ContextError::InvalidTransition { .. }
        | ContextError::CeilingImmutable
        | ContextError::ContextNotActive
        | ContextError::ContextClosed
        | ContextError::ContextExpired
        | ContextError::TemplateMismatch(_)
        | ContextError::MembershipFailed(_)
        | ContextError::CryptoFailed(_)
        | ContextError::SenderMismatch { .. }
        | ContextError::TransportFailed(_)
        | ContextError::EventLogFailed(_)
        | ContextError::MemberNotFound(_)
        | ContextError::InvalidState(_)
        | ContextError::LimitExceeded(_)
        | ContextError::InvalidMemoryScopeForBroadcast
        | ContextError::IntegrationFailed(_)
        | ContextError::PersistenceFailed(_)
        | ContextError::GovernanceFailed(_)
        | ContextError::CreationFailed(_)
        | ContextError::ContextNotRegistered(_)
        | ContextError::VersionIncompatible { .. }
        | ContextError::CommitBroadcastFault { .. }
        | ContextError::NotImplemented(_)
        | ContextError::NotInitialized(_)
        | ContextError::NoParticipationFacts { .. }
        | ContextError::TransportTimeout(_) => K::Generic,
    }
}

/// Whether `e` carries a code of its own: every class except
/// [`ContextErrorClass::Generic`]. A bridge reports such an error with that
/// code, and reports any other error with its call's fallback code.
#[must_use]
pub fn has_dedicated_code(e: &ContextError) -> bool {
    !matches!(classify_context_error(e), ContextErrorClass::Generic)
}

/// The coded `ContextError` a refused create reports, if it has one.
///
/// `Ok` holds the error a `StateTransition` wraps when it has a dedicated code
/// ([`has_dedicated_code`]); `Err` returns `e` unchanged, which the bridge
/// reports with its create fallback code. Only `StateTransition` wraps a
/// `ContextError` directly; a `RollbackFailed` reports what its `cause` would,
/// so a coded creation failure keeps its code when the rollback after it also
/// failed (the runtime logs the rollback error when it builds the variant).
/// The match names every variant so a new wrapping variant needs a decision
/// here.
///
/// # Errors
///
/// `Err(e)` when `e` wraps no `ContextError` with a dedicated code.
pub fn coded_creation_failure(
    e: ContextCreationError,
) -> Result<ContextError, ContextCreationError> {
    match e {
        ContextCreationError::StateTransition(inner) if has_dedicated_code(&inner) => Ok(inner),
        ContextCreationError::RollbackFailed { cause, rollback } => coded_creation_failure(*cause)
            .map_err(|cause| ContextCreationError::RollbackFailed {
                cause: Box::new(cause),
                rollback,
            }),
        ContextCreationError::StateTransition(_)
        | ContextCreationError::TransportNotConnected
        | ContextCreationError::IdentityValidationFailed(_)
        | ContextCreationError::CryptoFailed(_)
        | ContextCreationError::TransportFailed(_)
        | ContextCreationError::EventLogFailed(_)
        | ContextCreationError::TemplateValidationFailed(_)
        | ContextCreationError::BilateralPeerNotSupported
        | ContextCreationError::InvalidCeilingCategory(_)
        | ContextCreationError::InvalidPseudonymRotationPolicy(_)
        | ContextCreationError::CreationFailed(_) => Err(e),
    }
}

/// The error an MCP tool call returns when the guarded invocation of
/// `outlet_name` fails with `err`.
///
/// A reserve that finds the context not `Active` refuses the call as the
/// Invoke check's lifecycle gate does: a [`scp_mcp::server::AccessRefusal`]
/// whose text withholds the state ([`crate::CONTEXT_NOT_ACTIVE_WITHHELD`]).
/// The reserve runs before the Invoke check, so this refusal answers before
/// the caller is authorized and must not say whether the context closed.
/// Every other failure is an
/// [`scp_mcp::server::OutletInvokeError::Failed`]; a timeout's message names
/// the configured duration.
#[cfg(feature = "resolvers")]
#[must_use]
pub fn outlet_invocation_error(
    outlet_name: &str,
    err: &ContextError,
) -> scp_mcp::server::OutletInvokeError {
    match err {
        ContextError::OutletContextNotActive { .. }
        | ContextError::ContextNotActive
        | ContextError::ContextClosed
        | ContextError::ContextExpired => scp_mcp::server::OutletInvokeError::Refused(
            scp_mcp::server::AccessRefusal::Denied(format!(
                "cannot invoke outlet '{outlet_name}': {}",
                crate::CONTEXT_NOT_ACTIVE_WITHHELD
            )),
        ),
        _ => {
            scp_mcp::server::OutletInvokeError::Failed(outlet_invocation_failure(outlet_name, err))
        }
    }
}

/// The message of a failed guarded invocation of `outlet_name`.
///
/// An execution timeout names the duration the supervisor bounded the handler
/// by (the `elapsed_ms` of its §5.4.4
/// `ExecutionTimeout` detail), so the caller sees the configured limit; every
/// other failure keeps its `[<code>] <class>: <slug>` rendering.
#[cfg(feature = "resolvers")]
fn outlet_invocation_failure(outlet_name: &str, err: &ContextError) -> String {
    if let ContextError::Outlet(surface) = err
        && let Some(DetailBody::ExecutionTimeout { elapsed_ms }) = &surface.detail
    {
        return format!("outlet handler for '{outlet_name}' timed out after {elapsed_ms}ms: {err}");
    }
    format!("outlet '{outlet_name}' invocation failed: {err}")
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "resolvers")]
    use super::outlet_invocation_failure;
    use super::{
        ContextErrorClass, classify_context_error, coded_creation_failure, has_dedicated_code,
    };
    use crate::error_codes as codes;
    use scp_protocol::context::ContextError;
    use scp_protocol::context::builder::ContextCreationError;

    /// A send refused while a sender-key distribution is pending carries its
    /// own code (spec 09 §9.16.9 step 5), never a call's fallback.
    #[test]
    fn a_pending_distribution_refusal_carries_ctx_2140() {
        let refused = ContextError::SenderKeyDistributionPending {
            target_did: "did:dht:bob".to_owned(),
            epoch: 2,
        };
        assert!(matches!(
            classify_context_error(&refused),
            ContextErrorClass::Context(code) if code == codes::CTX_2140
        ));
        assert!(has_dedicated_code(&refused));
    }

    /// A send refused while an owed sender-key rotation has not landed
    /// carries its own code (spec 09 §9.16.9), never a call's fallback.
    #[test]
    fn a_pending_rotation_refusal_carries_ctx_2141() {
        let refused = ContextError::SenderKeyRotationPending { epoch: 3 };
        assert!(matches!(
            classify_context_error(&refused),
            ContextErrorClass::Context(code) if code == codes::CTX_2141
        ));
        assert!(has_dedicated_code(&refused));
    }

    /// An approved proposal whose action does not hash to its identifier is
    /// refused with its own code, never a call's fallback.
    #[test]
    fn a_proposal_id_mismatch_carries_ctx_2142() {
        let refused = ContextError::ProposalIdMismatch {
            id: "aa".to_owned(),
            recomputed: "bb".to_owned(),
        };
        assert!(matches!(
            classify_context_error(&refused),
            ContextErrorClass::Context(code) if code == codes::CTX_2142
        ));
        assert!(has_dedicated_code(&refused));
    }

    /// Each refusal of the ADR-031 §6 amendment, and a rejected role state,
    /// carries its own code.
    /// The `0xFF02` binding refusal and the two rule 11 refusals of spec 05
    /// §5.13.3 carry their own codes.
    #[test]
    fn context_extension_refusals_carry_their_codes() {
        for (binding, expected) in [
            (
                ContextError::ContextBindingRefused {
                    site: "spawn-from-Welcome",
                    reason: scp_protocol::context::ScpContextBindingError::TtlMismatch {
                        extension: Some(3_600),
                        params: Some(7_200),
                    },
                },
                codes::CTX_2152,
            ),
            (
                ContextError::GenesisExtensionChanged(
                    scp_protocol::context::ScpContextBindingError::GenesisFieldChanged {
                        field: "ttl_secs",
                    },
                ),
                codes::CTX_2153,
            ),
            (ContextError::ContextExtensionRemoved, codes::CTX_2154),
            (
                ContextError::CommitContextExtensionUndecodable(
                    scp_protocol::context::ScpContextBindingError::DeserializationFailed(
                        "not canonical json".to_owned(),
                    ),
                ),
                codes::CTX_2155,
            ),
            (
                ContextError::GroupContextExtensionsRefused(
                    scp_protocol::context::GroupContextRefusal::RequiredCapabilitiesChanged,
                ),
                codes::CTX_2156,
            ),
            (
                ContextError::GroupContextExtensionsRefused(
                    scp_protocol::context::GroupContextRefusal::NoKnownRuleSet,
                ),
                codes::CTX_2156,
            ),
            (
                ContextError::CommitRunningFieldsRefused(
                    scp_protocol::context::RunningFieldError {
                        field: scp_protocol::context::RunningField::OperatorSetHash,
                    },
                ),
                codes::CTX_2157,
            ),
        ] {
            assert!(
                matches!(
                    classify_context_error(&binding),
                    ContextErrorClass::Context(code) if code == expected
                ),
                "{binding:?}"
            );
            assert!(has_dedicated_code(&binding), "{binding:?}");
        }
    }

    #[test]
    fn signer_model_and_role_state_refusals_carry_their_codes() {
        let ceiling = ContextError::CeilingExcludesSignerCapability;
        assert!(matches!(
            classify_context_error(&ceiling),
            ContextErrorClass::Context(code) if code == codes::CTX_2143
        ));
        assert!(has_dedicated_code(&ceiling));
        let floor = ContextError::MajorityFloorNotMet {
            approvals: 2,
            required: 3,
            eligible: 5,
        };
        assert!(matches!(
            classify_context_error(&floor),
            ContextErrorClass::Context(code) if code == codes::CTX_2146
        ));
        assert!(has_dedicated_code(&floor));
        let unrecorded = ContextError::ProposalNotRecorded {
            proposal_id: "07".repeat(32),
        };
        assert!(matches!(
            classify_context_error(&unrecorded),
            ContextErrorClass::Context(code) if code == codes::CTX_2009
        ));
        assert!(has_dedicated_code(&unrecorded));
        let unavailable = ContextError::OutletRegistrationUnavailable;
        assert!(matches!(
            classify_context_error(&unavailable),
            ContextErrorClass::Outlet(code) if code == codes::OUTLET_6036
        ));
        for (child, expected) in [
            (
                ContextError::ChildParamsUnmatched {
                    proposal_id: "07".repeat(32),
                },
                codes::CTX_2010,
            ),
            (
                ContextError::ChildCeilingExceedsParent {
                    capabilities: vec!["messages:write".to_owned()],
                },
                codes::CTX_2029,
            ),
            (
                ContextError::ChildParentNotListed {
                    context_id: "ctx-parent".to_owned(),
                },
                codes::CTX_2047,
            ),
        ] {
            assert!(matches!(
                classify_context_error(&child),
                ContextErrorClass::Context(code) if code == expected
            ));
            assert!(has_dedicated_code(&child));
        }
        let outlets = ContextError::GenesisOutletsUnsupported { count: 1 };
        assert!(matches!(
            classify_context_error(&outlets),
            ContextErrorClass::Context(code) if code == codes::CTX_2148
        ));
        let refused = ContextError::GenesisParamsRefused(
            scp_protocol::context::ContextParamsWireError::TooDeep,
        );
        assert!(matches!(
            classify_context_error(&refused),
            ContextErrorClass::Context(code) if code == codes::CTX_2149
        ));
        assert!(has_dedicated_code(&outlets));
        let model = ContextError::GovernanceModelForbidsAction {
            action: "ModifyThreshold",
            model: "Majority",
        };
        assert!(matches!(
            classify_context_error(&model),
            ContextErrorClass::Context(code) if code == codes::CTX_2144
        ));
        assert!(has_dedicated_code(&model));
        let role_state = ContextError::RoleStateRejected(
            scp_protocol::context::roles::RoleStateError::AssignmentRoleUndefined {
                member_did: "did:dht:alice".to_owned(),
                role_name: "ghost".to_owned(),
            },
        );
        assert!(matches!(
            classify_context_error(&role_state),
            ContextErrorClass::Context(code) if code == codes::CTX_2145
        ));
        assert!(has_dedicated_code(&role_state));
    }

    /// A create refused with a coded `ContextError` (a custody failure, a
    /// shutdown, a ceiling rejection) yields that error; a generic wrapped
    /// error and every other creation failure keep the create's fallback.
    #[test]
    fn a_refused_create_keeps_exactly_the_coded_context_errors() {
        let custody = ContextError::Custody(scp_crypto::CustodyFailure {
            kind: scp_crypto::CustodyFailureKind::TimedOut,
            detail: "sign".to_owned(),
        });
        for kept in [
            custody,
            ContextError::SupervisorShutDown("create".to_owned()),
            ContextError::WrappingKeyCustodyUnavailable,
        ] {
            let expected = format!("{kept:?}");
            let inner = coded_creation_failure(ContextCreationError::StateTransition(kept))
                .ok()
                .map(|inner| format!("{inner:?}"));
            assert_eq!(inner, Some(expected));
        }
        for flattened in [
            ContextCreationError::StateTransition(ContextError::MemberNotFound("x".to_owned())),
            ContextCreationError::TransportNotConnected,
        ] {
            assert!(coded_creation_failure(flattened).is_err());
        }
    }

    /// A create whose rollback also failed reports what its cause reports: a
    /// coded cause keeps its code, and an uncoded one comes back as the same
    /// `RollbackFailed`, both errors intact.
    #[test]
    fn a_failed_rollback_reports_the_code_of_its_cause() {
        let rollback = || Box::new(ContextCreationError::EventLogFailed("delete".to_owned()));
        let coded = ContextCreationError::RollbackFailed {
            cause: Box::new(ContextCreationError::StateTransition(
                ContextError::SupervisorShutDown("create".to_owned()),
            )),
            rollback: rollback(),
        };
        assert!(matches!(
            coded_creation_failure(coded),
            Ok(ContextError::SupervisorShutDown(_))
        ));
        let uncoded = ContextCreationError::RollbackFailed {
            cause: Box::new(ContextCreationError::EventLogFailed("append".to_owned())),
            rollback: rollback(),
        };
        let kept = coded_creation_failure(uncoded);
        assert!(
            matches!(
                &kept,
                Err(ContextCreationError::RollbackFailed { cause, rollback })
                    if cause.to_string() == "event log operation failed: append"
                        && rollback.to_string() == "event log operation failed: delete"
            ),
            "an uncoded cause keeps the RollbackFailed with both errors: {kept:?}"
        );
    }

    #[test]
    fn the_wrapping_key_and_attestation_signer_failures_carry_their_own_crypto_codes() {
        let cases = [
            (
                ContextError::WrappingKeyCustodyUnavailable,
                codes::CRYPTO_4063,
            ),
            (ContextError::WrappingKeyHandleInvalid, codes::CRYPTO_4064),
            (
                ContextError::AttestationSignerActiveKeyUnresolved,
                codes::CRYPTO_4065,
            ),
            (
                ContextError::AttestationSignerNotActiveKey,
                codes::CRYPTO_4066,
            ),
        ];
        for (e, code) in &cases {
            assert_eq!(
                classify_context_error(e),
                ContextErrorClass::Crypto(code),
                "{e}"
            );
        }
    }

    /// A class-arm rejection a real verifier returns keeps `SCP-CRYPTO-4074`
    /// once it is a `ContextError`.
    #[test]
    fn a_class_arm_rejection_carries_crypto_4074() -> Result<(), Box<dyn std::error::Error>> {
        use scp_protocol::trust::participation_composite::{
            ParticipationProfileFields, sign_participation_profile, verify_participation_profile,
        };
        use scp_protocol::trust::participation_seed::ParticipationSeed;
        let signed = sign_participation_profile(
            ParticipationProfileFields {
                subject_did: "scp:subject".into(),
                participation_duration_secs: 0,
                governance_actions_against: 0,
                governance_actions_by: 0,
                outlet_invocation_count: 0,
                context_creation_count: 0,
                role_progression_count: 0,
                attestation_count: 0,
                updated_at: 0,
                event_log_root: [0; 32],
            },
            &ParticipationSeed::generate("ctx:a")?,
        )?;
        // The verifier holds another context's participation key.
        let other = ParticipationSeed::generate("ctx:b")?;
        let rejected = verify_participation_profile(&signed, &other.signer().public_key());
        let carried = rejected.map_err(ContextError::from);
        assert_eq!(
            carried.as_ref().map_err(classify_context_error),
            Err(ContextErrorClass::Crypto(codes::CRYPTO_4074))
        );
        Ok(())
    }

    #[test]
    fn a_malformed_invitation_enc_is_an_invalid_field_value() {
        assert_eq!(
            classify_context_error(&ContextError::InvitationEncMalformed("33 bytes".into())),
            ContextErrorClass::Validation(codes::VALID_7005)
        );
    }

    #[test]
    fn a_rejected_key_package_carries_its_own_crypto_code() {
        assert_eq!(
            classify_context_error(&ContextError::InvalidKeyPackage("x".into())),
            ContextErrorClass::Crypto(codes::CRYPTO_4067)
        );
        assert_eq!(
            classify_context_error(&ContextError::UnsupportedKeyPackageSuite {
                expected: 0xF014,
                got: 0x0002,
            }),
            ContextErrorClass::Crypto(codes::CRYPTO_4067)
        );
    }

    #[test]
    fn a_variant_without_a_dedicated_code_is_generic() {
        assert_eq!(
            classify_context_error(&ContextError::MemberNotFound("x".into())),
            ContextErrorClass::Generic
        );
    }

    /// A timed-out invocation names the duration its handler was bounded by;
    /// another outlet failure keeps the surface's code and slug.
    #[cfg(feature = "resolvers")]
    #[test]
    fn an_outlet_timeout_names_its_configured_duration() {
        use scp_protocol::context::outlets::error_codes::{
            CODE_EXECUTION_FAULT, SLUG_EXECUTION_HANDLER_PANIC, SLUG_EXECUTION_TIMEOUT,
        };
        use scp_protocol::context::outlets::errors::{DetailBody, OutletErrorSurface};
        let timeout = ContextError::Outlet(Box::new(OutletErrorSurface::from_code(
            CODE_EXECUTION_FAULT,
            SLUG_EXECUTION_TIMEOUT,
            Some(DetailBody::ExecutionTimeout { elapsed_ms: 50 }),
        )));
        let message = outlet_invocation_failure("calc", &timeout);
        assert!(
            message.contains("timed out after 50ms"),
            "the message names the duration: {message}"
        );
        assert!(message.contains(SLUG_EXECUTION_TIMEOUT), "{message}");

        let fault = ContextError::Outlet(Box::new(OutletErrorSurface::from_code(
            CODE_EXECUTION_FAULT,
            SLUG_EXECUTION_HANDLER_PANIC,
            None,
        )));
        let message = outlet_invocation_failure("calc", &fault);
        assert!(!message.contains("timed out"), "{message}");
        assert!(message.contains(CODE_EXECUTION_FAULT), "{message}");
    }

    /// A reserve that finds the context not `Active` is an Invoke-gate
    /// refusal whose text withholds the state; an outlet failure stays a
    /// failure that keeps its code.
    #[cfg(feature = "resolvers")]
    #[test]
    fn a_context_that_is_not_active_refuses_the_tool_call_without_its_state() {
        use super::outlet_invocation_error;
        use scp_mcp::server::{AccessRefusal, OutletInvokeError};
        use scp_protocol::context::ContextState;
        use scp_protocol::context::outlets::error_codes::{
            CODE_EXECUTION_FAULT, SLUG_EXECUTION_HANDLER_PANIC,
        };
        use scp_protocol::context::outlets::errors::OutletErrorSurface;

        for err in [
            ContextError::OutletContextNotActive {
                current_state: ContextState::Closing,
            },
            ContextError::ContextNotActive,
            ContextError::ContextClosed,
            ContextError::ContextExpired,
        ] {
            let refused = outlet_invocation_error("calc", &err);
            let message = match &refused {
                OutletInvokeError::Refused(AccessRefusal::Denied(message)) => message.clone(),
                other => format!("not a refusal: {other:?}"),
            };
            assert!(
                matches!(
                    &refused,
                    OutletInvokeError::Refused(AccessRefusal::Denied(_))
                ),
                "{err:?} must refuse the call: {message}"
            );
            assert!(
                message.contains(crate::CONTEXT_NOT_ACTIVE_WITHHELD),
                "{err:?}: {message}"
            );
            for state in ["closing", "closed", "expired", "active state"] {
                assert!(
                    !message.to_lowercase().contains(state),
                    "{err:?} must withhold the state: {message}"
                );
            }
        }

        let fault = ContextError::Outlet(Box::new(OutletErrorSurface::from_code(
            CODE_EXECUTION_FAULT,
            SLUG_EXECUTION_HANDLER_PANIC,
            None,
        )));
        let failed = outlet_invocation_error("calc", &fault);
        assert!(
            matches!(&failed, OutletInvokeError::Failed(message) if message.contains(CODE_EXECUTION_FAULT)),
            "an outlet failure stays a failure: {failed:?}"
        );
    }
}
