#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! ADR-052 Phase B-P3d — `Supervisor::create(ContextConfig)` integration.
//!
//! Verifies the flat-config front-end produces an `Active` context handle
//! equivalent to calling the existing `Supervisor::create_context` engine with
//! the lowered `ContextParams`. This proves the options-object entry is a true
//! front-end over the unchanged creation engine, not a parallel path.
//!
//! See `.docs/standards/construction.md` (§"Context — `ContextConfig`") and
//! `.docs/standards/sdk-common.md` (§"Context Creation").

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scp_did::DID;
use scp_protocol::context::builder::ContextCreationError;
use scp_protocol::context::governance::{GovernanceModelConfig, KeyResolver};
use scp_protocol::context::params::{Capability, ContextParams, MemoryScope, TemplateId};
use scp_protocol::context::{CeilingDeclaration, ContextError, ContextState};
use scp_runtime_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_runtime_core::context::supervisor::Supervisor;
use scp_runtime_core::crypto::mls::provider::NodeMlsFactory;
use scp_runtime_types::context::config::{ContextConfig, ContextCreation};

// ---------------------------------------------------------------------------
// Mock providers (mirrors governance_integration.rs)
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

    fn event_log_numbering(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
        // This log is never pruned, so no prune renumbered it.
        Ok(scp_event_log::LogNumbering::Original)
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

fn alice() -> DID {
    DID::from("did:dht:z6MkAlice")
}

fn new_manager() -> Arc<Supervisor> {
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `Supervisor::create` with a Template config returns an `Active` handle,
/// equivalent to the engine entry called with the lowered template params.
#[tokio::test]
async fn create_with_template_config_returns_active_handle() {
    let manager = new_manager();

    let config = ContextConfig {
        ttl: Some(Duration::from_mins(5)),
        ..ContextConfig::defaults(
            ContextCreation::Template {
                template: TemplateId::BilateralEphemeral,
                peer: None,
            },
            ContextParams::TEST_EPOCH_RETENTION,
        )
    };

    let handle = manager
        .create(
            "ctx-config-template".into(),
            config,
            alice(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();

    assert_eq!(handle.state(), ContextState::Active);

    // The handle's params must match the equivalent `from_template` path with
    // the TTL applied — proving `create` is a front-end over the same engine.
    let mut expected = ContextParams::from_template(
        TemplateId::BilateralEphemeral,
        &alice(),
        ContextParams::TEST_EPOCH_RETENTION,
        handle.params().context_metadata_key.clone(),
    );
    expected.ttl = Some(Duration::from_mins(5));
    // The handle holds the value its `c` parses to, whose lists are in `c`'s
    // order, so the two are compared in that form.
    let expected = scp_protocol::context::GenesisParams::encode(&expected).unwrap();
    assert_eq!(handle.genesis().c(), expected.c());
    assert_eq!(handle.params(), expected.params());
}

/// `Supervisor::create` (template config) and `Supervisor::create_context`
/// (lowered params) produce handles in the same state with the same params.
#[tokio::test]
async fn create_matches_create_context_for_equivalent_inputs() {
    let manager = new_manager();

    let config = ContextConfig {
        ttl: Some(Duration::from_mins(5)),
        ..ContextConfig::defaults(
            ContextCreation::Template {
                template: TemplateId::BilateralEphemeral,
                peer: None,
            },
            ContextParams::TEST_EPOCH_RETENTION,
        )
    };
    let (lowered_params, _peer) = config.clone().into_params(&alice());

    let via_create = manager
        .create("ctx-via-create".into(), config, alice(), None, Vec::new())
        .await
        .unwrap();

    let via_engine = manager
        .create_context(
            "ctx-via-engine".into(),
            lowered_params,
            alice(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();

    assert_eq!(via_create.state(), ContextState::Active);
    assert_eq!(via_engine.state(), ContextState::Active);
    // Each lowering draws its own `context_metadata_key` (spec 05
    // §5.12.3.5), so the two handles agree on every other member.
    let mut via_create_params = via_create.params().clone();
    via_create_params.context_metadata_key = via_engine.params().context_metadata_key.clone();
    assert_eq!(&via_create_params, via_engine.params());
}

/// A bilateral `peer` cannot be invited at this engine layer (invitation /
/// Welcome-delivery is a higher SDK layer not yet wired). `Supervisor::create`
/// must therefore **fail loud** rather than silently drop the peer: a config
/// carrying `ContextCreation::Template { peer: Some(_), .. }` returns
/// `ContextCreationError::BilateralPeerNotSupported` and creates no context.
#[tokio::test]
async fn create_with_template_peer_fails_loud_not_silent() {
    let manager = new_manager();

    let bob = DID::from("did:dht:z6MkBob");
    let config = ContextConfig::defaults(
        ContextCreation::Template {
            template: TemplateId::BilateralEphemeral,
            peer: Some(bob),
        },
        ContextParams::TEST_EPOCH_RETENTION,
    );

    let result = manager
        .create("ctx-with-peer".into(), config, alice(), None, Vec::new())
        .await;

    assert!(
        matches!(result, Err(ContextCreationError::BilateralPeerNotSupported)),
        "supplying a bilateral peer must be a loud BilateralPeerNotSupported error, \
         never a silently-dropped field; got {result:?}"
    );

    // No context was created: the deterministic id is unknown to the manager.
    assert!(
        matches!(
            manager.read_context_state_checked("ctx-with-peer").await,
            Ok(None)
        ),
        "a rejected peer create must not leave a partially-created context behind"
    );
}

/// The fail-loud guard is specific to a *present* peer: an explicit-config
/// create (which carries no peer) and a template create with `peer: None` both
/// succeed. This pins that the guard rejects only `Some(peer)`, not all
/// template creation.
#[tokio::test]
async fn create_without_peer_succeeds() {
    let manager = new_manager();

    // BilateralPersistent forbids a TTL, so `peer: None` + no TTL is the valid
    // minimal form — isolating that the guard rejects only `Some(peer)`.
    let config = ContextConfig::defaults(
        ContextCreation::Template {
            template: TemplateId::BilateralPersistent,
            peer: None,
        },
        ContextParams::TEST_EPOCH_RETENTION,
    );

    let handle = manager
        .create("ctx-no-peer".into(), config, alice(), None, Vec::new())
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
}

fn explicit_config(ceiling: Vec<Capability>) -> ContextConfig {
    ContextConfig::defaults(
        ContextCreation::Explicit {
            ceiling,
            roles: Vec::new(),
            governance: GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            memory_scope: MemoryScope::Ephemeral,
            outlet_registration_policy:
                scp_protocol::context::outlets::OutletRegistrationPolicy::empty(),
        },
        ContextParams::TEST_EPOCH_RETENTION,
    )
}

/// An `Explicit` config with an empty ceiling describes a context no member
/// can use (construction.md M2), so `Supervisor::create` rejects it with
/// `ContextError::CeilingRequired(CeilingDeclaration::Empty)` and creates no
/// context.
#[tokio::test]
async fn create_with_empty_explicit_ceiling_is_rejected() {
    let manager = new_manager();

    let result = manager
        .create(
            "ctx-empty-ceiling".into(),
            explicit_config(Vec::new()),
            alice(),
            None,
            Vec::new(),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(ContextCreationError::StateTransition(
                ContextError::CeilingRequired(CeilingDeclaration::Empty)
            ))
        ),
        "an empty Explicit ceiling must be rejected with CeilingRequired(Empty); got {result:?}"
    );
    assert!(
        matches!(
            manager
                .read_context_state_checked("ctx-empty-ceiling")
                .await,
            Ok(None)
        ),
        "a rejected empty-ceiling create must not leave a context behind"
    );
}

/// The empty-ceiling guard rejects only an empty ceiling: an `Explicit`
/// config naming a non-empty ceiling creates an `Active` context carrying
/// exactly that ceiling.
#[tokio::test]
async fn create_with_non_empty_explicit_ceiling_succeeds() {
    let manager = new_manager();
    let ceiling = vec![Capability::MessagesRead, Capability::MessagesWrite];

    let handle = manager
        .create(
            "ctx-explicit-ceiling".into(),
            explicit_config(ceiling.clone()),
            alice(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();

    assert_eq!(handle.state(), ContextState::Active);
    assert_eq!(handle.params().ceiling, ceiling);
    // The read the rejection tests use to prove absence sees this id.
    assert!(
        matches!(
            manager
                .read_context_state_checked("ctx-explicit-ceiling")
                .await,
            Ok(Some(ContextState::Active))
        ),
        "a created context must read back as Active"
    );
}

fn params_with_ceiling(ceiling: Vec<Capability>) -> ContextParams {
    ContextParams {
        ceiling,
        ..ContextParams::for_test_by(&alice())
    }
}

/// The empty-ceiling rejection sits in `lifecycle_helpers::create_context`,
/// which every create path reaches: `Supervisor::create_context` and the
/// `CreateContext` lifecycle command it dispatches, the standing-pair
/// recreate, and the governance migration. This test covers the
/// `Supervisor::create_context` path: an empty ceiling fails with
/// `ContextError::CeilingRequired(CeilingDeclaration::Empty)` and creates no
/// context. `builder::create_context` repeats the check, so this test alone
/// stays green without the lifecycle check;
/// `create_context_rejects_empty_ceiling_before_version_check` pins the
/// lifecycle check itself.
#[tokio::test]
async fn create_context_with_empty_ceiling_is_rejected() {
    let manager = new_manager();

    let result = manager
        .create_context(
            "ctx-params-empty-ceiling".into(),
            params_with_ceiling(Vec::new()),
            alice(),
            None,
            Vec::new(),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(ContextCreationError::StateTransition(
                ContextError::CeilingRequired(CeilingDeclaration::Empty)
            ))
        ),
        "create_context must reject an empty ceiling with CeilingRequired(Empty); got {result:?}"
    );
    assert!(
        matches!(
            manager
                .read_context_state_checked("ctx-params-empty-ceiling")
                .await,
            Ok(None)
        ),
        "a rejected empty-ceiling create_context must not leave a context behind"
    );
}

/// The `create_context` guard rejects only an empty ceiling: a non-empty one
/// creates an `Active` context carrying exactly that ceiling.
#[tokio::test]
async fn create_context_with_non_empty_ceiling_succeeds() {
    let manager = new_manager();
    let ceiling = vec![Capability::MessagesRead, Capability::MessagesWrite];

    let handle = manager
        .create_context(
            "ctx-params-ceiling".into(),
            params_with_ceiling(ceiling.clone()),
            alice(),
            None,
            Vec::new(),
        )
        .await
        .unwrap();

    assert_eq!(handle.state(), ContextState::Active);
    assert_eq!(handle.params().ceiling, ceiling);
    // The read the rejection tests use to prove absence sees this id.
    assert!(
        matches!(
            manager
                .read_context_state_checked("ctx-params-ceiling")
                .await,
            Ok(Some(ContextState::Active))
        ),
        "a created context must read back as Active"
    );
}

/// A minimum protocol version no SDK of the current major satisfies.
const UNSATISFIABLE_MIN_VERSION: Option<(u8, u8)> = Some((9, 0));

/// `lifecycle_helpers::create_context` rejects an empty ceiling before it runs
/// `check_version_compatibility`, so a create with both an empty ceiling and
/// an unsatisfiable `min_protocol_version` fails with `CeilingRequired(Empty)`.
/// Without that check the version check fails first and returns
/// `VersionIncompatible`, so this test fails if the lifecycle check is removed
/// or moved below the version check.
#[tokio::test]
async fn create_context_rejects_empty_ceiling_before_version_check() {
    let manager = new_manager();

    let result = manager
        .create_context(
            "ctx-params-empty-ceiling-bad-version".into(),
            ContextParams {
                min_protocol_version: UNSATISFIABLE_MIN_VERSION,
                ..params_with_ceiling(Vec::new())
            },
            alice(),
            None,
            Vec::new(),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(ContextCreationError::StateTransition(
                ContextError::CeilingRequired(CeilingDeclaration::Empty)
            ))
        ),
        "the empty-ceiling check must run before the version check; got {result:?}"
    );
}

/// The partner of `create_context_rejects_empty_ceiling_before_version_check`:
/// with a non-empty ceiling the same unsatisfiable `min_protocol_version`
/// fails the version check, so the order that test pins is between two live
/// checks.
#[tokio::test]
async fn create_context_rejects_unsatisfiable_version_with_non_empty_ceiling() {
    let manager = new_manager();

    let result = manager
        .create_context(
            "ctx-params-bad-version".into(),
            ContextParams {
                min_protocol_version: UNSATISFIABLE_MIN_VERSION,
                ..params_with_ceiling(vec![Capability::MessagesRead])
            },
            alice(),
            None,
            Vec::new(),
        )
        .await;

    assert!(
        matches!(
            result,
            Err(ContextCreationError::StateTransition(
                ContextError::VersionIncompatible { .. }
            ))
        ),
        "an unsatisfiable min_protocol_version must fail the version check; got {result:?}"
    );
}

/// Creation sorts a `Threshold` policy's signers and refuses a repeated one
/// (spec 05 §5.13.3), creating no context; the same signers listed out of
/// order and without the repeat create a context whose stored policy holds
/// them sorted.
#[tokio::test]
async fn create_rejects_threshold_with_repeated_signer() {
    let manager = new_manager();
    let threshold = |signers: Vec<DID>| ContextParams {
        governance: GovernanceModelConfig::Threshold {
            signers,
            threshold: 1,
            voting_window_secs: 86_400,
        },
        ..params_with_ceiling(vec![
            Capability::MessagesRead,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
        ])
    };
    let bob = DID::from("did:dht:z6MkBob");

    let repeated = manager
        .create_context(
            "ctx-repeated-signer".into(),
            threshold(vec![bob.clone(), alice(), bob.clone()]),
            alice(),
            None,
            Vec::new(),
        )
        .await;
    let err = repeated.expect_err("a repeated signer must be refused");
    assert!(err.to_string().contains("more than once"), "{err}");
    assert!(matches!(
        manager
            .read_context_state_checked("ctx-repeated-signer")
            .await,
        Ok(None)
    ));

    let handle = manager
        .create_context(
            "ctx-sorted-signers".into(),
            threshold(vec![bob.clone(), alice()]),
            alice(),
            None,
            Vec::new(),
        )
        .await
        .expect("distinct signers create");
    assert_eq!(
        handle.params().governance.signers(),
        [alice(), bob].as_slice()
    );
}
