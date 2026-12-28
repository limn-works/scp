//! Flat-config front-end for context creation (ADR-052 / construction.md).
//!
//! This module is the **options-object** entry that lowers into the existing
//! protocol [`ContextParams`] and calls the existing creation engine
//! (`Supervisor::create_context`).
//! It closes the documented Rust-SDK divergence: Python/TypeScript/Swift
//! already pass an options object, while the Rust SDK previously exposed only
//! the raw `ContextParams` entry. See `.docs/standards/construction.md`
//! (§"Context — `ContextConfig`") and `.docs/standards/sdk-common.md`
//! (§"Context Creation").
//!
//! The shape follows the construction standard's five mechanical rules:
//!
//! - **M2 (security-critical choice is required, per-variant):** the
//!   template-vs-explicit selection is the security-critical choice, modeled as
//!   the required [`ContextCreation`] enum with no `Default`. Within
//!   [`ContextCreation::Explicit`] the permission `ceiling` is a required field
//!   (no over-broad default ceiling); [`ContextCreation::Template`] resolves
//!   only to the named template's fail-safe parameters.
//! - **M4 (no whole-struct `Default`):** [`ContextConfig`] does **not**
//!   implement `Default`, because `creation` is a required security-critical
//!   choice with no safe default. The [`ContextConfig::defaults`] factory takes
//!   the irreducible required field and fills the rest with fail-safe defaults,
//!   enabling the spread idiom
//!   `ContextConfig { ttl, ..ContextConfig::defaults(creation, epoch_retention) }`.

use std::num::NonZeroU32;
use std::time::Duration;

use scp_did::DID;
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::outlets::{OutletRegistrationHeader, OutletRegistrationPolicy};
use scp_protocol::context::params::{
    Capability, ContextMetadataKey, ContextParams, MemoryScope, RoleDefinition, TemplateId,
};

// ---------------------------------------------------------------------------
// ContextCreation
// ---------------------------------------------------------------------------

/// The required template-vs-explicit choice for context creation (M2).
///
/// This is the security-critical selection for a context: a required enum with
/// **no** `Default`. `Template` resolves to a named, fail-safe template's
/// parameters; `Explicit` requires the caller to name the permission `ceiling`
/// directly (no over-broad default).
///
/// `TemplateId` is reused directly as the template selector — it *is* the
/// protocol's template enum (`scp_protocol::context::params::TemplateId`).
#[derive(Debug, Clone)]
pub enum ContextCreation {
    /// Create the context from a well-known protocol template.
    ///
    /// The template resolves the full parameter set; the caller supplies only
    /// what varies. The optional `peer` is the bilateral counterparty DID,
    /// carried for the invitation step. The creation engine itself does not
    /// consume it (see [`ContextConfig::into_params`], which returns it
    /// alongside the lowered params). The engine entry
    /// `Supervisor::create`
    /// does **not** silently drop it: until the invitation/Welcome-delivery
    /// path is wired, supplying `peer: Some(_)` is a loud
    /// [`ContextCreationError::BilateralPeerNotSupported`](scp_protocol::context::builder::ContextCreationError::BilateralPeerNotSupported),
    /// not an ignored field.
    Template {
        /// The well-known template to resolve parameters from.
        template: TemplateId,
        /// Optional bilateral peer DID, used by the invitation flow. Carried
        /// through [`ContextConfig::into_params`]; rejected loud (never
        /// dropped) by the engine entry until invitation delivery is wired.
        peer: Option<DID>,
    },
    /// Create the context from explicit parameters (advanced path).
    ///
    /// No template ID is attached. The caller specifies every governance-
    /// relevant parameter directly. `ceiling` is required and non-empty (M2
    /// per-variant): there is no over-broad default capability ceiling, and
    /// `Supervisor::create`
    /// rejects an empty one with
    /// [`ContextError::CeilingRequired`](scp_protocol::context::ContextError::CeilingRequired),
    /// as does every other create path. The check sits in the crate-private
    /// `lifecycle_helpers::create_context`, which every create path reaches,
    /// and again in the Phase 1 validation of the crate-private step that
    /// builds the MLS group.
    Explicit {
        /// Capability ceiling — the maximum set of capabilities any participant
        /// can hold. Required and non-empty (M2): no over-broad default.
        ceiling: Vec<Capability>,
        /// Role definitions, each a subset of the ceiling.
        roles: Vec<RoleDefinition>,
        /// Governance policy (spec 05 §5.13.3). A `SingleAdmin` policy names
        /// the creator as `admin_did`; creation refuses any other admin.
        governance: GovernanceModelConfig,
        /// Memory scope controlling data retention after close.
        memory_scope: MemoryScope,
        /// Which outlet changes need a vote (spec 05 §5.4). Required, with
        /// no default: a template fixes its own, an explicit creation names
        /// one.
        outlet_registration_policy: OutletRegistrationPolicy,
    },
}

// ---------------------------------------------------------------------------
// ContextConfig
// ---------------------------------------------------------------------------

// M4: intentionally NO `impl Default for ContextConfig` — `creation` is a
// required security-critical choice with no safe default. Use
// `ContextConfig::defaults(creation, epoch_retention)` for the spread idiom.

/// Flat options-object for context creation (ADR-052 / construction.md).
///
/// Carries the required [`ContextCreation`] choice plus the shared optional
/// fields (`ttl`, `outlets`). Lower it into protocol [`ContextParams`] with
/// [`ContextConfig::into_params`], or pass it directly to
/// `Supervisor::create`.
///
/// Per M4, this struct does **not** implement a whole-struct `Default`: the
/// `creation` field is a required security-critical choice. Use
/// [`ContextConfig::defaults`] to obtain a base for the spread idiom:
///
/// ```
/// use scp_runtime_types::context::config::{ContextConfig, ContextCreation};
/// use scp_protocol::context::params::TemplateId;
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// let config = ContextConfig {
///     ttl: Some(Duration::from_secs(300)),
///     ..ContextConfig::defaults(
///         ContextCreation::Template {
///             template: TemplateId::BilateralEphemeral,
///             peer: None,
///         },
///         NonZeroU32::MIN.saturating_add(7),
///     )
/// };
/// assert_eq!(config.epoch_retention.get(), 8);
/// ```
#[derive(Debug, Clone)]
pub struct ContextConfig {
    /// The required template-vs-explicit creation choice (M2).
    pub creation: ContextCreation,
    /// How many epochs the context and its members keep (spec 05 §5.16.2
    /// item 11). Required, with no default; a template does not fix it.
    pub epoch_retention: NonZeroU32,
    /// Optional time-to-live. When set, the context auto-expires after this
    /// duration. Templates that require a TTL reject `None`; templates that
    /// forbid a TTL reject `Some(_)` at creation (fail-loud).
    pub ttl: Option<Duration>,
    /// The genesis outlets' registration headers (spec 05 §5.12.3.5). For
    /// the template path, supplied outlets override the template's own only
    /// when non-empty (see [`ContextConfig::into_params`]). Creation refuses
    /// a non-empty list until SCP-342 seeds the registry from verified
    /// bodies.
    pub outlets: Vec<OutletRegistrationHeader>,
}

impl ContextConfig {
    /// Returns a [`ContextConfig`] with the required `creation` choice and
    /// `epoch_retention`, and fail-safe defaults for the remaining fields
    /// (`ttl: None`, no outlets).
    ///
    /// This is the M4 `defaults(required…)` factory: it takes the irreducible
    /// required fields so the spread idiom
    /// `ContextConfig { ttl, ..ContextConfig::defaults(creation, epoch_retention) }`
    /// compiles.
    #[must_use]
    pub const fn defaults(creation: ContextCreation, epoch_retention: NonZeroU32) -> Self {
        Self {
            creation,
            epoch_retention,
            ttl: None,
            outlets: Vec::new(),
        }
    }

    /// Lowers this flat config into the protocol [`ContextParams`] consumed by
    /// the existing creation engine, plus the optional bilateral peer DID
    /// (carried for the invitation step; the engine itself does not take it).
    ///
    /// Lowering per variant:
    ///
    /// - **`Template`** — starts from [`ContextParams::from_template`] for
    ///   `creator`, whom the template's `SingleAdmin` policy names as admin
    ///   (the canonical template resolution; templates return `ttl: None`), applies
    ///   the config `ttl` override, and overrides `outlets` **only when the caller
    ///   supplied outlets**. Empty `outlets` leaves the template's own outlets intact,
    ///   so a template that disallows outlets is not corrupted into a mismatch;
    ///   the protocol's `validate_against_template` then fails loud if supplied
    ///   outlets do not match a template that defines its own. The template's
    ///   `template_id` is preserved. The bilateral `peer` is returned to the
    ///   caller.
    /// - **`Explicit`** — fills the four explicit fields and leaves
    ///   `template_id = None` (no template attached); every other member takes
    ///   its absent or protocol-default value. No peer is carried (`None`).
    #[must_use]
    pub fn into_params(self, creator: &DID) -> (ContextParams, Option<DID>) {
        let Self {
            creation,
            epoch_retention,
            ttl,
            outlets,
        } = self;
        // The creator draws the key (spec 05 §5.12.3); it never comes from a
        // caller.
        let context_metadata_key = ContextMetadataKey::random();
        match creation {
            ContextCreation::Template { template, peer } => {
                let mut params = ContextParams::from_template(
                    template,
                    creator,
                    epoch_retention,
                    context_metadata_key,
                );
                params.ttl = ttl;
                if !outlets.is_empty() {
                    params.outlets = outlets;
                }
                (params, peer)
            }
            ContextCreation::Explicit {
                ceiling,
                roles,
                governance,
                memory_scope,
                outlet_registration_policy,
            } => {
                let params = ContextParams {
                    ceiling,
                    roles,
                    governance,
                    memory_scope,
                    outlets,
                    ttl,
                    template_id: None,
                    mode: scp_protocol::context::params::ContextMode::Encrypted,
                    ceiling_policy: scp_protocol::context::params::CeilingPolicy::Immutable,
                    promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
                    economic_policy: None,
                    metadata_visibility: scp_protocol::context::params::MetadataVisibilityPolicy::default(),
                    projection_policy: None,
                    max_chain_depth: None,
                    max_nesting_depth: None,
                    session_cap: None,
                    counterparty_policy: scp_protocol::provenance::CounterpartyPolicy::default(),
                    participation_requirements: Vec::new(),
                    capability_requirements: scp_protocol::trust::CapabilityRequirements::default(),
                    min_protocol_version: None,
                    consequence_rules: Vec::new(),
                    allow_automatic_access_revocation: false,
                    stream_window_default: scp_protocol::context::params::default_stream_window_default(),
                    stream_credit_stall_secs: scp_protocol::context::params::default_stream_credit_stall_secs(),
                    stream_cancel_ack_secs: scp_protocol::context::params::default_stream_cancel_ack_secs(),
                    stream_ucan_recheck_secs: scp_protocol::context::params::default_stream_ucan_recheck_secs(),
                    max_concurrent_inbound_streams_per_invoker: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_invoker(),
                    max_concurrent_inbound_streams_per_origin_invoker: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_origin_invoker(),
                    max_concurrent_inbound_streams_per_outlet: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_outlet(),
                    pseudonym_rotation: None,
                    outlet_registration_policy,
                    extensions: Vec::new(),
                    stream_seal_idle_secs: scp_protocol::context::params::default_stream_seal_idle_secs(),
                    stream_max_duration_secs: scp_protocol::context::params::default_stream_max_duration_secs(),
                    epoch_retention,
                    context_metadata_key,
                    predecessor_root: None,
                    node_list: None,
                    parents: Vec::new(),
                };
                (params, None)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// The `epoch_retention` every config names.
    const RETENTION: NonZeroU32 = NonZeroU32::MIN;

    /// Two lowerings draw two metadata keys: the key comes from the
    /// operating system's random source, never from a caller.
    #[test]
    fn each_lowering_draws_a_fresh_metadata_key() {
        let config = || {
            ContextConfig::defaults(
                ContextCreation::Template {
                    template: TemplateId::BilateralPersistent,
                    peer: None,
                },
                RETENTION,
            )
        };
        let (first, _) = config().into_params(&creator());
        let (second, _) = config().into_params(&creator());
        assert_ne!(first.context_metadata_key, second.context_metadata_key);
        assert_eq!(first.epoch_retention, RETENTION);
    }

    /// The creator every lowering names.
    fn creator() -> DID {
        DID::from("did:dht:z6MkConfigCreator")
    }

    // -----------------------------------------------------------------------
    // Template lowering equivalence
    // -----------------------------------------------------------------------

    #[test]
    fn template_no_ttl_no_outlets_lowers_to_from_template() {
        // BilateralPersistent forbids a TTL, so `ttl: None` is the valid form.
        // The lowered params must equal the equivalent
        // `ContextParams::from_template` path — proving the front-end produces
        // the same context the raw `ContextParams` path would.
        let config = ContextConfig::defaults(
            ContextCreation::Template {
                template: TemplateId::BilateralPersistent,
                peer: None,
            },
            RETENTION,
        );
        let (params, peer) = config.into_params(&creator());
        let expected = ContextParams::from_template(
            TemplateId::BilateralPersistent,
            &creator(),
            RETENTION,
            params.context_metadata_key.clone(),
        );
        assert_eq!(params, expected);
        assert_eq!(peer, None);
    }

    #[test]
    fn template_ttl_override_is_only_delta_from_from_template() {
        // BilateralEphemeral requires a TTL. The only delta between the lowered
        // params and `from_template` must be the `ttl` field.
        let ttl = Duration::from_mins(5);
        let config = ContextConfig {
            ttl: Some(ttl),
            ..ContextConfig::defaults(
                ContextCreation::Template {
                    template: TemplateId::BilateralEphemeral,
                    peer: None,
                },
                RETENTION,
            )
        };
        let (params, _peer) = config.into_params(&creator());

        let mut expected = ContextParams::from_template(
            TemplateId::BilateralEphemeral,
            &creator(),
            RETENTION,
            params.context_metadata_key.clone(),
        );
        assert_eq!(expected.ttl, None, "template returns ttl: None");
        expected.ttl = Some(ttl);

        assert_eq!(params, expected);
        assert_eq!(params.ttl, Some(ttl));
    }

    // -----------------------------------------------------------------------
    // Explicit lowering
    // -----------------------------------------------------------------------

    #[test]
    fn explicit_lowers_with_ceiling_and_no_template_id() {
        let config = ContextConfig::defaults(
            ContextCreation::Explicit {
                ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
                roles: vec![],
                governance: GovernanceModelConfig::SingleAdmin {
                    admin_did: creator(),
                },
                memory_scope: MemoryScope::Summary,
                outlet_registration_policy: OutletRegistrationPolicy::empty(),
            },
            RETENTION,
        );
        let (params, peer) = config.into_params(&creator());

        assert_eq!(
            params.ceiling,
            vec![Capability::MessagesRead, Capability::MessagesWrite]
        );
        assert_eq!(params.template_id, None);
        assert_eq!(
            params.governance,
            GovernanceModelConfig::SingleAdmin {
                admin_did: creator()
            }
        );
        assert_eq!(params.memory_scope, MemoryScope::Summary);
        assert_eq!(peer, None);
    }

    #[test]
    fn explicit_carries_ttl_and_outlets() {
        let ttl = Duration::from_hours(1);
        let config = ContextConfig {
            ttl: Some(ttl),
            outlets: Vec::new(),
            epoch_retention: RETENTION,
            creation: ContextCreation::Explicit {
                ceiling: vec![Capability::MessagesRead],
                roles: vec![],
                governance: GovernanceModelConfig::SingleAdmin {
                    admin_did: creator(),
                },
                memory_scope: MemoryScope::Full,
                outlet_registration_policy: OutletRegistrationPolicy::empty(),
            },
        };
        let (params, _peer) = config.into_params(&creator());
        assert_eq!(params.ttl, Some(ttl));
        assert_eq!(params.memory_scope, MemoryScope::Full);
    }

    // -----------------------------------------------------------------------
    // Peer preservation
    // -----------------------------------------------------------------------

    #[test]
    fn template_peer_is_preserved_through_lowering() {
        let bob = DID::from("did:example:bob");
        let config = ContextConfig::defaults(
            ContextCreation::Template {
                template: TemplateId::BilateralPersistent,
                peer: Some(bob.clone()),
            },
            RETENTION,
        );
        let (_params, peer) = config.into_params(&creator());
        assert_eq!(peer, Some(bob));
    }

    #[test]
    fn explicit_carries_no_peer() {
        let config = ContextConfig::defaults(
            ContextCreation::Explicit {
                ceiling: vec![Capability::MessagesRead],
                roles: vec![],
                governance: GovernanceModelConfig::SingleAdmin {
                    admin_did: creator(),
                },
                memory_scope: MemoryScope::Summary,
                outlet_registration_policy: OutletRegistrationPolicy::empty(),
            },
            RETENTION,
        );
        let (_params, peer) = config.into_params(&creator());
        assert_eq!(peer, None);
    }

    // -----------------------------------------------------------------------
    // M4: defaults factory requires the `creation` arg
    // -----------------------------------------------------------------------

    #[test]
    fn defaults_factory_requires_creation_and_fills_fail_safe_rest() {
        // The `defaults` factory takes the irreducible required `creation`
        // field (M4) and fills the rest with fail-safe defaults. There is no
        // whole-struct `Default` for `ContextConfig` — `creation` has no safe
        // default — so this factory is the only base for the spread idiom.
        let config = ContextConfig::defaults(
            ContextCreation::Template {
                template: TemplateId::Coordination,
                peer: None,
            },
            RETENTION,
        );
        assert_eq!(config.ttl, None);
        assert_eq!(config.outlets, [] as [OutletRegistrationHeader; 0]);
        match config.creation {
            ContextCreation::Template { template, peer } => {
                assert_eq!(template, TemplateId::Coordination);
                assert_eq!(peer, None);
            }
            ContextCreation::Explicit { .. } => panic!("expected Template variant"),
        }
    }
}
