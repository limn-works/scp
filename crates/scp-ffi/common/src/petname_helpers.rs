//! Shared petname/handle/address-resolution helpers for the FFI bridges.
//!
//! Extracts duplicated logic from `PyO3`, napi-rs, and `UniFFI` bridges:
//!
//! - JSON serialization of `AddressResolution`, `TrustLevel`, `ResolutionPath`
//! - `HandleTarget` JSON parsing
//! - `HandleEntry` → `AddressResolution` conversion
//! - `HandleQuerier` implementation for in-memory handle registries
//!
//! The backing state for petname maps, handle registries, and scope registries
//! is owned by [`crate::CoreFields`] — each bridge instance has its own
//! per-identity petname map and per-context handle/scope registries. Callers
//! pass a `&CoreFields` (via `bi.core`) into these helpers rather than
//! reaching through a process-global singleton.
//!
//! These helpers are gated behind the `resolvers` feature.
//!
//! See spec §22.3.1, §22.4, §22.8 and ADR-020.

use std::collections::HashMap;
use std::sync::Mutex;

use scp_clock::Clock;
use scp_core::discovery::addressing::{
    AddressResolution, AddressResolutionOutcome, AddressType, AddressingError, HandleQuerier,
    HandleTarget, LayerUnavailable, ResolutionLayer, ResolutionPath, TrustLevel,
};
use scp_core::discovery::handles::{
    HandleEntry, HandleLookupParams, HandleRegistry, HandleTypeFilter,
};

use crate::CoreFields;

// ---------------------------------------------------------------------------
// Test-only reset helpers — operate on per-instance state in CoreFields
// ---------------------------------------------------------------------------

/// Removes a specific owner's petname map from the supplied `CoreFields`
/// instance. Test-only — ensures each test starts with clean state even if a
/// previous test panicked before manual cleanup.
#[cfg(any(test, feature = "testing"))]
pub fn reset_petname_map_for(core: &CoreFields, owner_did: &str) {
    if let Ok(mut guard) = core.petname_maps().lock() {
        guard.remove(owner_did);
    }
}

/// Removes a specific context's handle registry from the supplied `CoreFields`
/// instance. Test-only — ensures each test starts with clean state even if a
/// previous test panicked before manual cleanup.
#[cfg(any(test, feature = "testing"))]
pub fn reset_handle_registry_for(core: &CoreFields, context_id: &str) {
    if let Ok(mut guard) = core.handle_registries().lock() {
        guard.remove(context_id);
    }
}

/// Removes a specific context's scope registry from the supplied `CoreFields`
/// instance. Test-only — ensures each test starts with clean state even if a
/// previous test panicked before manual cleanup.
#[cfg(any(test, feature = "testing"))]
pub fn reset_scope_registry_for(core: &CoreFields, context_id: &str) {
    if let Ok(mut guard) = core.scope_registries().lock() {
        guard.remove(context_id);
    }
}

/// Collects scope name -> context ID mappings from all scope registries owned
/// by the supplied `CoreFields` instance.
///
/// Iterates all scope registries in this bridge instance, collecting
/// `entry.name -> entry.target.context_id` for every scope entry. Used by
/// `address_resolve` to merge scope registry output into `known_contexts` for
/// two-hop resolution (§22.3.5).
///
/// **Cross-context note:** This merges all scope registries for this bridge
/// instance, matching how handle registries are merged in `address_resolve`.
/// Both approaches expose entries from all contexts the caller has interacted
/// with (registered in). A future refinement could scope to a caller-provided
/// list of trusted registry context IDs for stricter context isolation.
#[must_use]
pub fn known_contexts_from_scope_registries(core: &CoreFields) -> HashMap<String, String> {
    let mut result = HashMap::new();
    if let Ok(guard) = core.scope_registries().lock() {
        for registry in guard.values() {
            for entry in registry.entries() {
                result
                    .entry(entry.name.clone())
                    .or_insert_with(|| entry.target.context_id.clone());
            }
        }
    }
    result
}

// ---------------------------------------------------------------------------
// JSON serialization helpers
// ---------------------------------------------------------------------------

/// Converts an [`AddressResolution`] into a JSON value.
#[must_use]
pub fn address_resolution_to_json(resolution: &AddressResolution) -> serde_json::Value {
    match resolution {
        AddressResolution::Identity {
            did,
            trust_level,
            resolution_path,
        } => serde_json::json!({
            "type": "Identity",
            "did": did.to_string(),
            "trust_level": trust_level_to_json(trust_level),
            "resolution_path": resolution_path_to_json(resolution_path),
        }),
        AddressResolution::Context {
            context_id,
            relay_urls,
            mode,
            trust_level,
            resolution_path,
        } => serde_json::json!({
            "type": "Context",
            "context_id": context_id,
            "relay_urls": relay_urls,
            "mode": mode,
            "trust_level": trust_level_to_json(trust_level),
            "resolution_path": resolution_path_to_json(resolution_path),
        }),
    }
}

/// Converts one [`LayerUnavailable`] into a JSON value.
#[must_use]
pub fn layer_unavailable_to_json(unavailable: &LayerUnavailable) -> serde_json::Value {
    serde_json::json!({
        "layer": resolution_layer_name(&unavailable.layer),
        "reason": unavailable.reason,
    })
}

/// Converts an [`AddressResolutionOutcome`] into the JSON object every bridge
/// returns from `address_resolve`.
///
/// The object holds `resolutions` and `unavailable_layers`. A caller reads
/// `unavailable_layers` to learn which layers this deployment never queried,
/// which §22.8.2 of `.docs/specs/22-human-readable-addressing.md` makes
/// load-bearing: results rank by trust level, so an unqueried higher-trust
/// layer may hold a binding that outranks every binding in `resolutions`.
#[must_use]
pub fn address_resolution_outcome_to_json(outcome: &AddressResolutionOutcome) -> serde_json::Value {
    serde_json::json!({
        "resolutions": outcome
            .resolutions
            .iter()
            .map(address_resolution_to_json)
            .collect::<Vec<_>>(),
        "unavailable_layers": outcome
            .unavailable_layers
            .iter()
            .map(layer_unavailable_to_json)
            .collect::<Vec<_>>(),
    })
}

/// Converts a [`TrustLevel`] into a JSON value.
#[must_use]
pub fn trust_level_to_json(trust_level: &TrustLevel) -> serde_json::Value {
    match trust_level {
        TrustLevel::DirectExchange => serde_json::json!({"kind": "DirectExchange"}),
        TrustLevel::LocalPetname => serde_json::json!({"kind": "LocalPetname"}),
        TrustLevel::MultiLayerCorroborated { sources } => serde_json::json!({
            "kind": "MultiLayerCorroborated",
            "sources": sources.iter().map(resolution_path_to_json).collect::<Vec<_>>(),
        }),
        TrustLevel::DomainVerified => serde_json::json!({"kind": "DomainVerified"}),
        TrustLevel::AttestationVerified => serde_json::json!({"kind": "AttestationVerified"}),
        TrustLevel::HandleRegistryVerified => {
            serde_json::json!({"kind": "HandleRegistryVerified"})
        }
    }
}

/// Names a [`ResolutionLayer`] for JSON, so a resolution path and an
/// unavailable layer spell one layer the same way.
#[must_use]
pub const fn resolution_layer_name(layer: &ResolutionLayer) -> &'static str {
    match layer {
        ResolutionLayer::Petname => "Petname",
        ResolutionLayer::HandleRegistry => "HandleRegistry",
        ResolutionLayer::Attestation => "Attestation",
        ResolutionLayer::Domain => "Domain",
        ResolutionLayer::MultiLayerCorroborated => "MultiLayerCorroborated",
    }
}

/// Converts a [`ResolutionPath`] into a JSON value.
#[must_use]
pub fn resolution_path_to_json(path: &ResolutionPath) -> serde_json::Value {
    let layer = resolution_layer_name(&path.layer);
    serde_json::json!({
        "layer": layer,
        "source": path.source,
        "source_id": path.source_id,
        "resolved_at": path.resolved_at,
    })
}

// ---------------------------------------------------------------------------
// HandleTarget JSON parsing
// ---------------------------------------------------------------------------

/// Parses a [`HandleTarget`] from a JSON string.
///
/// Accepts `{"type": "identity", "did": "..."}` or
/// `{"type": "context", "context_id": "...", "relay_urls": [...]}`.
///
/// Returns `Ok(target)` on success or `Err(HandleTargetError)` on failure.
/// The caller wraps the error into bridge-specific error types (`PyO3`, NAPI, `UniFFI`).
///
/// # Errors
///
/// Returns [`HandleTargetError`] if the JSON is malformed, the `type` field is missing
/// or invalid, or required fields (`did`, `context_id`) are absent.
pub fn parse_handle_target(json: &str) -> Result<HandleTarget, HandleTargetError> {
    let val: serde_json::Value = serde_json::from_str(json).map_err(|e| HandleTargetError {
        message: format!("invalid target_json: {e}"),
    })?;

    let target_type = val["type"].as_str().ok_or_else(|| HandleTargetError {
        message: "target_json must have a 'type' field ('identity' or 'context')".to_owned(),
    })?;

    match target_type {
        "identity" => {
            let did = val["did"].as_str().ok_or_else(|| HandleTargetError {
                message: "identity target must have a 'did' field".to_owned(),
            })?;
            Ok(HandleTarget::Identity {
                did: scp_did::DID::from(did),
            })
        }
        "context" => {
            let context_id = val["context_id"]
                .as_str()
                .ok_or_else(|| HandleTargetError {
                    message: "context target must have a 'context_id' field".to_owned(),
                })?;
            let relay_urls = val["relay_urls"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            Ok(HandleTarget::Context {
                context_id: context_id.to_owned(),
                relay_urls,
            })
        }
        other => Err(HandleTargetError {
            message: format!("invalid target type '{other}': expected 'identity' or 'context'"),
        }),
    }
}

/// Error from [`parse_handle_target`]. Callers wrap into bridge-specific error types.
/// Error code is always `SCP-VALID-7126`.
#[derive(Debug)]
pub struct HandleTargetError {
    pub message: String,
}

impl std::fmt::Display for HandleTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HandleTargetError {}

// ---------------------------------------------------------------------------
// HandleEntry → AddressResolution conversion
// ---------------------------------------------------------------------------

/// Converts a [`HandleEntry`] into an [`AddressResolution`].
#[must_use]
pub fn handle_entry_to_resolution(
    entry: &HandleEntry,
    context_id: &str,
    now: u64,
) -> AddressResolution {
    let resolution_path = ResolutionPath {
        layer: ResolutionLayer::HandleRegistry,
        source: "local_registry".to_owned(),
        source_id: Some(context_id.to_owned()),
        resolved_at: now,
    };
    let trust_level = TrustLevel::HandleRegistryVerified;

    match &entry.target {
        HandleTarget::Identity { did } => AddressResolution::Identity {
            did: did.clone(),
            trust_level,
            resolution_path,
        },
        HandleTarget::Context {
            context_id: ctx_id,
            relay_urls,
        } => AddressResolution::Context {
            context_id: ctx_id.clone(),
            relay_urls: relay_urls.clone(),
            mode: None,
            trust_level,
            resolution_path,
        },
    }
}

// ---------------------------------------------------------------------------
// Address-resolution error mapping
// ---------------------------------------------------------------------------

/// Maps an address-resolution failure onto one FFI error code, shared by all
/// three bridges so that no bridge reports a different code for one failure.
///
/// [`AddressingError::LayersUnavailable`] carries its own code, because a
/// caller acts differently on "this build queries no attestation index" than
/// on "no DID registered that handle".
///
/// The match names every variant and uses no wildcard arm, so adding a variant
/// to [`AddressingError`] stops this crate compiling until somebody assigns
/// that variant a code. A wildcard arm would instead hand a new "capability
/// absent" variant the "binding absent" code and report nothing.
#[must_use]
pub const fn address_resolution_error_code(error: &AddressingError) -> &'static str {
    match error {
        AddressingError::LayersUnavailable { .. } => crate::error_codes::VALID_7136,
        AddressingError::EmptyAddress
        | AddressingError::LocalPartTooLong
        | AddressingError::InvalidLocalPartCharacters
        | AddressingError::InvalidLocalPartBoundary
        | AddressingError::ConsecutivePeriods
        | AddressingError::NotFound(_)
        | AddressingError::ResolutionFailed { .. } => crate::error_codes::VALID_7091,
    }
}

// ---------------------------------------------------------------------------
// HandleQuerier implementation
// ---------------------------------------------------------------------------

/// A [`HandleQuerier`] implementation that queries the per-bridge-instance
/// handle registries owned by [`CoreFields`].
///
/// Constructed with a reference into the bridge instance (`&CoreFields`) so
/// lookups see the registries scoped to that instance. Used by
/// `address_resolve` for the context handle lookup layer.
pub struct LocalHandleQuerier<'a> {
    registries: &'a Mutex<HashMap<String, HandleRegistry>>,
}

impl<'a> LocalHandleQuerier<'a> {
    /// Constructs a querier backed by the registries owned by `core`.
    #[must_use]
    pub const fn new(core: &'a CoreFields) -> Self {
        Self {
            registries: core.handle_registries(),
        }
    }
}

impl HandleQuerier for LocalHandleQuerier<'_> {
    async fn lookup_handle(
        &self,
        context_id: &String,
        handle: &str,
        type_filter: Option<AddressType>,
    ) -> Result<Vec<AddressResolution>, LayerUnavailable> {
        let Ok(guard) = self.registries.lock() else {
            return Err(LayerUnavailable {
                layer: ResolutionLayer::HandleRegistry,
                reason: "handle registry mutex is poisoned on this bridge instance".to_owned(),
            });
        };
        let Some(registry) = guard.get(context_id.as_str()) else {
            // This bridge holds no registry for that context, and it invokes
            // no remote `handle_lookup` outlet, so nobody looked. An empty
            // result vector would instead claim that somebody looked and
            // found no registration.
            return Err(LayerUnavailable {
                layer: ResolutionLayer::HandleRegistry,
                reason: format!(
                    "no local handle registry for context {context_id}, and this bridge invokes no remote handle_lookup outlet"
                ),
            });
        };

        let filter = type_filter.map(|tf| match tf {
            AddressType::Identity => HandleTypeFilter::Identity,
            AddressType::Context => HandleTypeFilter::Context,
        });

        let result = registry.lookup(&HandleLookupParams {
            handle: handle.to_owned(),
            type_filter: filter,
        });

        let now = scp_clock::SystemClock.now_secs();

        Ok(result
            .results
            .into_iter()
            .map(|entry| handle_entry_to_resolution(&entry, context_id, now))
            .collect())
    }

    async fn lookup_domain_handle(
        &self,
        _domain: &str,
        _handle: &str,
    ) -> Result<Vec<AddressResolution>, LayerUnavailable> {
        // Domain handle resolution fetches `.well-known/scp` over HTTP, and
        // this bridge performs no HTTP I/O. Reporting an empty result vector
        // would tell a caller that a domain published no such handle.
        Err(LayerUnavailable {
            layer: ResolutionLayer::Domain,
            reason:
                "this bridge performs no .well-known/scp fetch, so no domain handle map was read"
                    .to_owned(),
        })
    }

    async fn lookup_attestation_handle(
        &self,
        _handle: &str,
        _platform: Option<&str>,
    ) -> Result<Vec<AddressResolution>, LayerUnavailable> {
        // §22.5.1 places attestation reverse-lookup behind an
        // `attestation_lookup` outlet in a context with discovery outlets.
        // This bridge invokes no outlet against a remote context, so it
        // queries no attestation index. Reporting an empty result vector
        // would tell a caller that no DID claims that platform handle.
        Err(LayerUnavailable {
            layer: ResolutionLayer::Attestation,
            reason:
                "this bridge invokes no attestation_lookup outlet, so no attestation index was queried"
                    .to_owned(),
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::significant_drop_tightening
)]
mod tests {
    use super::*;
    use scp_core::discovery::PetnameStore;
    use scp_core::discovery::handles::{HandleMetadata, HandleRegisterParams};

    // -----------------------------------------------------------------------
    // F3: HandleTargetError Display/Error
    // -----------------------------------------------------------------------

    #[test]
    fn handle_target_error_display() {
        let err = HandleTargetError {
            message: "something went wrong".to_owned(),
        };
        assert_eq!(err.to_string(), "something went wrong");
    }

    #[test]
    fn handle_target_error_is_std_error() {
        let err = HandleTargetError {
            message: "test".to_owned(),
        };
        // Verify it can be used as a trait object (implements std::error::Error).
        let _: &dyn std::error::Error = &err;
    }

    // -----------------------------------------------------------------------
    // JSON serialization: address_resolution_to_json
    // -----------------------------------------------------------------------

    #[test]
    fn address_resolution_to_json_identity() {
        let resolution = AddressResolution::Identity {
            did: scp_did::DID::from("did:dht:alice"),
            trust_level: TrustLevel::LocalPetname,
            resolution_path: ResolutionPath {
                layer: ResolutionLayer::Petname,
                source: "local".to_owned(),
                source_id: None,
                resolved_at: 1_000_000,
            },
        };
        let json = address_resolution_to_json(&resolution);
        assert_eq!(json["type"], "Identity");
        assert_eq!(json["did"], "did:dht:alice");
        assert_eq!(json["trust_level"]["kind"], "LocalPetname");
        assert_eq!(json["resolution_path"]["layer"], "Petname");
        assert_eq!(json["resolution_path"]["source"], "local");
        assert!(json["resolution_path"]["source_id"].is_null());
        assert_eq!(json["resolution_path"]["resolved_at"], 1_000_000);
    }

    #[test]
    fn address_resolution_to_json_context() {
        let resolution = AddressResolution::Context {
            context_id: "ctx-abc".to_owned(),
            relay_urls: vec!["wss://relay.example.com".to_owned()],
            mode: Some("open".to_owned()),
            trust_level: TrustLevel::HandleRegistryVerified,
            resolution_path: ResolutionPath {
                layer: ResolutionLayer::HandleRegistry,
                source: "handle_registry".to_owned(),
                source_id: Some("ctx-abc".to_owned()),
                resolved_at: 2_000_000,
            },
        };
        let json = address_resolution_to_json(&resolution);
        assert_eq!(json["type"], "Context");
        assert_eq!(json["context_id"], "ctx-abc");
        assert_eq!(json["relay_urls"][0], "wss://relay.example.com");
        assert_eq!(json["mode"], "open");
        assert_eq!(json["trust_level"]["kind"], "HandleRegistryVerified");
        assert_eq!(json["resolution_path"]["layer"], "HandleRegistry");
        assert_eq!(json["resolution_path"]["source_id"], "ctx-abc");
    }

    // -----------------------------------------------------------------------
    // JSON serialization: trust_level_to_json (all 6 variants)
    // -----------------------------------------------------------------------

    #[test]
    fn trust_level_to_json_all_variants() {
        assert_eq!(
            trust_level_to_json(&TrustLevel::DirectExchange)["kind"],
            "DirectExchange"
        );
        assert_eq!(
            trust_level_to_json(&TrustLevel::LocalPetname)["kind"],
            "LocalPetname"
        );
        assert_eq!(
            trust_level_to_json(&TrustLevel::DomainVerified)["kind"],
            "DomainVerified"
        );
        assert_eq!(
            trust_level_to_json(&TrustLevel::AttestationVerified)["kind"],
            "AttestationVerified"
        );
        assert_eq!(
            trust_level_to_json(&TrustLevel::HandleRegistryVerified)["kind"],
            "HandleRegistryVerified"
        );
    }

    #[test]
    fn trust_level_to_json_multi_layer_corroborated() {
        let sources = vec![
            ResolutionPath {
                layer: ResolutionLayer::Petname,
                source: "local".to_owned(),
                source_id: None,
                resolved_at: 100,
            },
            ResolutionPath {
                layer: ResolutionLayer::Domain,
                source: "example.com".to_owned(),
                source_id: None,
                resolved_at: 200,
            },
        ];
        let json = trust_level_to_json(&TrustLevel::MultiLayerCorroborated { sources });
        assert_eq!(json["kind"], "MultiLayerCorroborated");
        let arr = json["sources"].as_array().expect("sources should be array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["layer"], "Petname");
        assert_eq!(arr[1]["layer"], "Domain");
    }

    // -----------------------------------------------------------------------
    // JSON serialization: resolution_path_to_json (all ResolutionLayer variants)
    // -----------------------------------------------------------------------

    #[test]
    fn resolution_path_to_json_all_layers() {
        let layers = [
            (ResolutionLayer::Petname, "Petname"),
            (ResolutionLayer::HandleRegistry, "HandleRegistry"),
            (ResolutionLayer::Attestation, "Attestation"),
            (ResolutionLayer::Domain, "Domain"),
            (
                ResolutionLayer::MultiLayerCorroborated,
                "MultiLayerCorroborated",
            ),
        ];
        for (layer, expected_str) in layers {
            let path = ResolutionPath {
                layer,
                source: "src".to_owned(),
                source_id: Some("id".to_owned()),
                resolved_at: 42,
            };
            let json = resolution_path_to_json(&path);
            assert_eq!(json["layer"], expected_str);
            assert_eq!(json["source"], "src");
            assert_eq!(json["source_id"], "id");
            assert_eq!(json["resolved_at"], 42);
        }
    }

    // -----------------------------------------------------------------------
    // JSON serialization: address_resolution_outcome_to_json
    // -----------------------------------------------------------------------

    /// Every bridge returns this object from `address_resolve`, so a caller in
    /// Python, TypeScript, Swift or Kotlin can separate "the attestation layer
    /// held no binding" from "nobody queried the attestation layer".
    #[test]
    fn address_resolution_outcome_to_json_carries_both_keys() {
        let outcome = AddressResolutionOutcome {
            resolutions: vec![AddressResolution::Identity {
                did: scp_did::DID::from("did:dht:zAlice"),
                trust_level: TrustLevel::HandleRegistryVerified,
                resolution_path: ResolutionPath {
                    layer: ResolutionLayer::HandleRegistry,
                    source: "cooking-community".to_owned(),
                    source_id: Some("ctx-cooking".to_owned()),
                    resolved_at: 1_700_000_000,
                },
            }],
            unavailable_layers: vec![
                LayerUnavailable {
                    layer: ResolutionLayer::Attestation,
                    reason: "this bridge invokes no attestation_lookup outlet".to_owned(),
                },
                LayerUnavailable {
                    layer: ResolutionLayer::Domain,
                    reason: "this bridge performs no .well-known/scp fetch".to_owned(),
                },
            ],
        };

        let json = address_resolution_outcome_to_json(&outcome);

        let resolutions = json["resolutions"]
            .as_array()
            .expect("resolutions must serialize as an array");
        assert_eq!(resolutions.len(), 1);
        assert_eq!(resolutions[0]["did"], "did:dht:zAlice");

        let unavailable = json["unavailable_layers"]
            .as_array()
            .expect("unavailable_layers must serialize as an array");
        assert_eq!(unavailable.len(), 2);
        assert_eq!(unavailable[0]["layer"], "Attestation");
        assert_eq!(
            unavailable[0]["reason"],
            "this bridge invokes no attestation_lookup outlet"
        );
        assert_eq!(unavailable[1]["layer"], "Domain");
        assert_eq!(
            unavailable[1]["reason"],
            "this bridge performs no .well-known/scp fetch"
        );
    }

    /// A resolution that queried every layer still carries the key, holding an
    /// empty array, so a caller reads one shape whatever happened.
    #[test]
    fn address_resolution_outcome_to_json_keeps_the_key_when_every_layer_answered() {
        let outcome = AddressResolutionOutcome {
            resolutions: Vec::new(),
            unavailable_layers: Vec::new(),
        };

        let json = address_resolution_outcome_to_json(&outcome);

        assert!(
            json["unavailable_layers"].is_array(),
            "unavailable_layers must be present even when empty"
        );
        assert_eq!(
            json["unavailable_layers"]
                .as_array()
                .expect("checked above")
                .len(),
            0
        );
    }

    /// One layer spells the same in a resolution path and in an unavailable
    /// layer, so a caller matches one set of names.
    #[test]
    fn layer_unavailable_to_json_uses_the_resolution_path_layer_names() {
        for layer in [
            ResolutionLayer::Petname,
            ResolutionLayer::HandleRegistry,
            ResolutionLayer::Attestation,
            ResolutionLayer::Domain,
            ResolutionLayer::MultiLayerCorroborated,
        ] {
            let path = ResolutionPath {
                layer: layer.clone(),
                source: "src".to_owned(),
                source_id: None,
                resolved_at: 42,
            };
            let unavailable = LayerUnavailable {
                layer,
                reason: "nobody queried it".to_owned(),
            };
            assert_eq!(
                resolution_path_to_json(&path)["layer"],
                layer_unavailable_to_json(&unavailable)["layer"]
            );
        }
    }

    // -----------------------------------------------------------------------
    // address_resolution_error_code
    // -----------------------------------------------------------------------

    /// A caller distinguishes "a capability is absent" from "a binding is
    /// absent" by the code alone, so the two failures never share one code.
    #[test]
    fn layers_unavailable_and_not_found_carry_different_codes() {
        let unavailable = AddressingError::LayersUnavailable {
            address: "alice".to_owned(),
            layers: vec![LayerUnavailable {
                layer: ResolutionLayer::Attestation,
                reason: "no attestation_lookup outlet".to_owned(),
            }],
        };
        let not_found = AddressingError::NotFound("alice".to_owned());

        assert_eq!(
            address_resolution_error_code(&unavailable),
            crate::error_codes::VALID_7136
        );
        assert_eq!(
            address_resolution_error_code(&not_found),
            crate::error_codes::VALID_7091
        );
        assert_ne!(
            address_resolution_error_code(&unavailable),
            address_resolution_error_code(&not_found)
        );
    }

    /// Every parse failure keeps the address-resolution code the three bridges
    /// reported before `LayersUnavailable` existed.
    #[test]
    fn parse_failures_keep_the_address_resolution_code() {
        for error in [
            AddressingError::EmptyAddress,
            AddressingError::LocalPartTooLong,
            AddressingError::InvalidLocalPartCharacters,
            AddressingError::InvalidLocalPartBoundary,
            AddressingError::ConsecutivePeriods,
            AddressingError::ResolutionFailed {
                layer: "Domain".to_owned(),
                message: "fetch failed".to_owned(),
            },
        ] {
            assert_eq!(
                address_resolution_error_code(&error),
                crate::error_codes::VALID_7091,
                "unexpected code for {error:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // parse_handle_target
    // -----------------------------------------------------------------------

    #[test]
    fn parse_handle_target_identity_valid() {
        let json = r#"{"type": "identity", "did": "did:dht:ztest123"}"#;
        let target = parse_handle_target(json).expect("should parse");
        match target {
            HandleTarget::Identity { did } => {
                assert_eq!(did.to_string(), "did:dht:ztest123");
            }
            HandleTarget::Context { .. } => panic!("expected Identity variant"),
        }
    }

    #[test]
    fn parse_handle_target_context_with_relay_urls() {
        let json =
            r#"{"type": "context", "context_id": "ctx-1", "relay_urls": ["wss://r1", "wss://r2"]}"#;
        let target = parse_handle_target(json).expect("should parse");
        match target {
            HandleTarget::Context {
                context_id,
                relay_urls,
            } => {
                assert_eq!(context_id, "ctx-1");
                assert_eq!(relay_urls, vec!["wss://r1", "wss://r2"]);
            }
            HandleTarget::Identity { .. } => panic!("expected Context variant"),
        }
    }

    #[test]
    fn parse_handle_target_context_without_relay_urls() {
        let json = r#"{"type": "context", "context_id": "ctx-2"}"#;
        let target = parse_handle_target(json).expect("should parse");
        match target {
            HandleTarget::Context {
                context_id,
                relay_urls,
            } => {
                assert_eq!(context_id, "ctx-2");
                assert!(relay_urls.is_empty());
            }
            HandleTarget::Identity { .. } => panic!("expected Context variant"),
        }
    }

    #[test]
    fn parse_handle_target_invalid_json() {
        let result = parse_handle_target("not json at all");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.message.contains("invalid target_json"),
            "error message should mention invalid JSON: {}",
            err.message
        );
    }

    #[test]
    fn parse_handle_target_missing_type() {
        let result = parse_handle_target(r#"{"did": "did:dht:z1"}"#);
        assert!(result.is_err());
        assert!(result.unwrap_err().message.contains("'type' field"));
    }

    #[test]
    fn parse_handle_target_invalid_type() {
        let result = parse_handle_target(r#"{"type": "unknown"}"#);
        assert!(result.is_err());
        let msg = result.unwrap_err().message;
        assert!(msg.contains("invalid target type 'unknown'"), "{msg}");
    }

    #[test]
    fn parse_handle_target_identity_missing_did() {
        let result = parse_handle_target(r#"{"type": "identity"}"#);
        assert!(result.is_err());
        assert!(result.unwrap_err().message.contains("'did' field"));
    }

    #[test]
    fn parse_handle_target_context_missing_context_id() {
        let result = parse_handle_target(r#"{"type": "context"}"#);
        assert!(result.is_err());
        assert!(result.unwrap_err().message.contains("'context_id' field"));
    }

    // -----------------------------------------------------------------------
    // handle_entry_to_resolution
    // -----------------------------------------------------------------------

    #[test]
    fn handle_entry_to_resolution_identity() {
        let entry = HandleEntry {
            handle: "alice".to_owned(),
            target: HandleTarget::Identity {
                did: scp_did::DID::from("did:dht:zalice"),
            },
            owner_did: scp_did::DID::from("did:dht:zalice"),
            registered_at: 100,
            metadata: HandleMetadata::default(),
            entry_id: "entry-1".to_owned(),
        };
        let resolution = handle_entry_to_resolution(&entry, "ctx-test", 999);
        match resolution {
            AddressResolution::Identity {
                did,
                trust_level,
                resolution_path,
            } => {
                assert_eq!(did.to_string(), "did:dht:zalice");
                assert!(matches!(trust_level, TrustLevel::HandleRegistryVerified));
                assert!(matches!(
                    resolution_path.layer,
                    ResolutionLayer::HandleRegistry
                ));
                assert_eq!(resolution_path.source, "local_registry");
                assert_eq!(resolution_path.source_id.as_deref(), Some("ctx-test"));
                assert_eq!(resolution_path.resolved_at, 999);
            }
            AddressResolution::Context { .. } => panic!("expected Identity"),
        }
    }

    #[test]
    fn handle_entry_to_resolution_context() {
        let entry = HandleEntry {
            handle: "general".to_owned(),
            target: HandleTarget::Context {
                context_id: "ctx-target".to_owned(),
                relay_urls: vec!["wss://relay.example.com".to_owned()],
            },
            owner_did: scp_did::DID::from("did:dht:zowner"),
            registered_at: 200,
            metadata: HandleMetadata::default(),
            entry_id: "entry-2".to_owned(),
        };
        let resolution = handle_entry_to_resolution(&entry, "ctx-src", 1234);
        match resolution {
            AddressResolution::Context {
                context_id,
                relay_urls,
                mode,
                trust_level,
                resolution_path,
            } => {
                assert_eq!(context_id, "ctx-target");
                assert_eq!(relay_urls, vec!["wss://relay.example.com"]);
                assert!(mode.is_none());
                assert!(matches!(trust_level, TrustLevel::HandleRegistryVerified));
                assert_eq!(resolution_path.source_id.as_deref(), Some("ctx-src"));
                assert_eq!(resolution_path.resolved_at, 1234);
            }
            AddressResolution::Identity { .. } => panic!("expected Context"),
        }
    }

    // -----------------------------------------------------------------------
    // Per-instance registries: petname_maps / handle_registries
    // -----------------------------------------------------------------------

    #[test]
    fn petname_map_insert_retrieve_reset() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let owner = "did:dht:zsingleton-pm-test";

        // Insert a petname map entry.
        {
            let mut guard = core.petname_maps().lock().expect("lock");
            let pm = guard.entry(owner.to_owned()).or_default();
            pm.set_petname(scp_did::DID::from("did:dht:zbob"), "bob".to_owned());
        }

        // Retrieve and verify.
        {
            let guard = core.petname_maps().lock().expect("lock");
            let pm = guard.get(owner).expect("should exist");
            let resolved = pm.resolve_petname("bob", &scp_clock::SystemClock);
            assert!(!resolved.is_empty());
        }

        // Reset and verify it's gone.
        reset_petname_map_for(&core, owner);
        {
            let guard = core.petname_maps().lock().expect("lock");
            assert!(guard.get(owner).is_none());
        }
    }

    #[test]
    fn handle_registry_insert_retrieve_reset() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let ctx = "singleton-hr-test-ctx";

        // Insert a handle.
        {
            let mut guard = core.handle_registries().lock().expect("lock");
            let registry = guard
                .entry(ctx.to_owned())
                .or_insert_with(|| HandleRegistry::new(ctx.to_owned()));
            let did = scp_did::DID::from("did:dht:zcharlie");
            let params = HandleRegisterParams {
                handle: "charlie".to_owned(),
                target: HandleTarget::Identity { did: did.clone() },
                metadata: None,
            };
            let result = registry.register(&params, &did, &scp_clock::SystemClock);
            assert_eq!(
                result.status,
                scp_core::discovery::handles::HandleRegisterStatus::Registered
            );
        }

        // Lookup.
        {
            let guard = core.handle_registries().lock().expect("lock");
            let registry = guard.get(ctx).expect("should exist");
            let result = registry.lookup(&HandleLookupParams {
                handle: "charlie".to_owned(),
                type_filter: None,
            });
            assert_eq!(result.results.len(), 1);
            assert_eq!(result.results[0].handle, "charlie");
        }

        // Reset and verify it's gone.
        reset_handle_registry_for(&core, ctx);
        {
            let guard = core.handle_registries().lock().expect("lock");
            assert!(guard.get(ctx).is_none());
        }
    }

    // -----------------------------------------------------------------------
    // LocalHandleQuerier
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn local_handle_querier_lookup_returns_results() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let ctx = "lhq-test-ctx-returns";

        // Register a handle.
        {
            let mut guard = core.handle_registries().lock().expect("lock");
            let registry = guard
                .entry(ctx.to_owned())
                .or_insert_with(|| HandleRegistry::new(ctx.to_owned()));
            let did = scp_did::DID::from("did:dht:zdave");
            let params = HandleRegisterParams {
                handle: "dave".to_owned(),
                target: HandleTarget::Identity { did: did.clone() },
                metadata: None,
            };
            registry.register(&params, &did, &scp_clock::SystemClock);
        }

        let querier = LocalHandleQuerier::new(&core);
        let results = querier
            .lookup_handle(&ctx.to_owned(), "dave", None)
            .await
            .expect("registry exists for this context");
        assert_eq!(results.len(), 1);
        match &results[0] {
            AddressResolution::Identity { did, .. } => {
                assert_eq!(did.to_string(), "did:dht:zdave");
            }
            AddressResolution::Context { .. } => panic!("expected Identity"),
        }
    }

    /// A context this bridge holds no registry for produces
    /// [`LayerUnavailable`], because this bridge queries no remote
    /// `handle_lookup` outlet. An empty result vector would instead assert
    /// that a registry answered and held no entry.
    #[tokio::test]
    async fn local_handle_querier_reports_unavailable_when_context_not_found() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let querier = LocalHandleQuerier::new(&core);
        let error = querier
            .lookup_handle(&"nonexistent-ctx-xyz".to_owned(), "anyone", None)
            .await
            .expect_err("no registry exists for that context");
        assert_eq!(error.layer, ResolutionLayer::HandleRegistry);
        assert!(
            error.reason.contains("nonexistent-ctx-xyz"),
            "reason names that context: {}",
            error.reason
        );
    }

    #[tokio::test]
    async fn local_handle_querier_type_filter() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let ctx = "lhq-filter-test-ctx";

        // Register an identity handle.
        {
            let mut guard = core.handle_registries().lock().expect("lock");
            let registry = guard
                .entry(ctx.to_owned())
                .or_insert_with(|| HandleRegistry::new(ctx.to_owned()));
            let did = scp_did::DID::from("did:dht:zeve");
            let params = HandleRegisterParams {
                handle: "eve".to_owned(),
                target: HandleTarget::Identity { did: did.clone() },
                metadata: None,
            };
            registry.register(&params, &did, &scp_clock::SystemClock);
        }

        let querier = LocalHandleQuerier::new(&core);

        // Filter for Identity — should find the entry.
        let identity_results = querier
            .lookup_handle(&ctx.to_owned(), "eve", Some(AddressType::Identity))
            .await
            .expect("registry exists for this context");
        assert_eq!(identity_results.len(), 1);

        // Filter for Context — a registry answered and held no context entry,
        // so an empty result vector answers honestly here.
        let context_results = querier
            .lookup_handle(&ctx.to_owned(), "eve", Some(AddressType::Context))
            .await
            .expect("registry exists for this context");
        assert!(context_results.is_empty());
    }

    /// §22.11.7 names `attestation_lookup` as a normative outlet, and this
    /// bridge invokes no outlet against a remote context. Both layers
    /// therefore report [`LayerUnavailable`], which a caller distinguishes
    /// from an empty result vector meaning "nobody registered that handle".
    #[tokio::test]
    async fn local_handle_querier_domain_and_attestation_report_unavailable() {
        let core = CoreFields::new(crate::bridge_instance::tests::test_delete_tokens());
        let querier = LocalHandleQuerier::new(&core);

        let domain_error = querier
            .lookup_domain_handle("example.com", "alice")
            .await
            .expect_err("this bridge fetches no .well-known/scp document");
        assert_eq!(domain_error.layer, ResolutionLayer::Domain);
        assert!(
            domain_error.reason.contains(".well-known/scp"),
            "reason names what is missing: {}",
            domain_error.reason
        );

        let attestation_error = querier
            .lookup_attestation_handle("alice", Some("github"))
            .await
            .expect_err("this bridge invokes no attestation_lookup outlet");
        assert_eq!(attestation_error.layer, ResolutionLayer::Attestation);
        assert!(
            attestation_error.reason.contains("attestation_lookup"),
            "reason names what is missing: {}",
            attestation_error.reason
        );
    }
}
