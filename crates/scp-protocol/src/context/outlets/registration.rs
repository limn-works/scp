//! Outlet registration terms, their validation, and the signed registration
//! (SCP-OUT-040, spec §5.4.1).
//!
//! [`OutletRegistrationTerms`] holds every §5.4.1 field of a registration
//! except the operator's `key_state_head` and `signature`. A caller builds
//! terms; the operator signs them. [`OutletRegistrationTerms::check`] holds
//! every bound §5.4.1 sets on the terms, and both [`OutletRegistrationTerms::try_new`]
//! and [`OutletRegistrationTerms::validate`] run it, so a struct literal that
//! reaches `register_outlet` meets the same bounds as one built through
//! `try_new`.
//!
//! [`OutletRegistration`] is the signed registration §5.4.1 defines: the
//! terms, the operator's `key_state_head`, and its P-256 signature over the
//! V3 digest. [`OutletRegistration::sign`] and the decoder build it, and
//! [`verify_outlet_registration_signature`] checks the signature as
//! log-anchored evidence (§9.7.1).

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use scp_crypto::p256::{
    P256Error, P256SecretKey, SIGNATURE_LEN, sign_prehash_rfc6979, verify_prehash_strict,
};
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;

use super::hash::outlet_registration_v3_digest;
use crate::crypto::anchored_key::{AnchoredKeyError, active_at};

use super::message_catalog::{
    CATALOG_MAX_ENTRIES, MessageTemplate, MessageTemplateError, validate_key, validate_template,
};
use super::registry::{OutletCost, OutletSchema, OutletTestVector};
use super::{
    MAX_OUTLET_CAPABILITIES_BYTES, MAX_OUTLET_COST_BYTES, OutletError, OutletId, OutletKind,
};
use crate::context::roles::Capability;

/// The areas of context content an outlet's executor reads (§5.4.1
/// `ContextReadAreas`): a bit set over [`Self::MESSAGES`],
/// [`Self::EVENT_LOG`], [`Self::MEMBERSHIP`] and [`Self::OUTLET_REGISTRY`].
///
/// [`Self::from_bits`] and the decoder are the only constructors besides the
/// constants, and both refuse a value with a bit above `0x08` set, so every
/// value is one §5.4.1 admits. It encodes as one unsigned integer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContextReadAreas(u8);

impl ContextReadAreas {
    /// No area.
    pub const NONE: Self = Self(0x00);
    /// The context's messages.
    pub const MESSAGES: Self = Self(0x01);
    /// The context's event log.
    pub const EVENT_LOG: Self = Self(0x02);
    /// The context's membership and roles.
    pub const MEMBERSHIP: Self = Self(0x04);
    /// The context's outlet registry.
    pub const OUTLET_REGISTRY: Self = Self(0x08);
    /// Every area, the value §5.4.1 gives an absent `reads_context`.
    pub const ALL: Self = Self(0x0F);

    /// The set `bits` names.
    ///
    /// # Errors
    ///
    /// [`RegistrationError::ReadAreas`] when a bit above `0x08` is set.
    pub const fn from_bits(bits: u8) -> Result<Self, RegistrationError> {
        if bits & !Self::ALL.0 != 0 {
            return Err(RegistrationError::ReadAreas { bits });
        }
        Ok(Self(bits))
    }

    /// The bit set as one byte, the preimage's `reads_context_byte`.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The union of two sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the two sets share an area.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// The default of an absent `reads_context` (§5.4.1): every area.
    const fn absent() -> Self {
        Self::ALL
    }
}

impl Serialize for ContextReadAreas {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.0)
    }
}

impl<'de> Deserialize<'de> for ContextReadAreas {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bits = u8::deserialize(deserializer)?;
        Self::from_bits(bits).map_err(serde::de::Error::custom)
    }
}

/// Why outlet registration terms break a bound of §5.4.1 or §5.4.2.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    /// The `message_catalog` exceeds [`CATALOG_MAX_ENTRIES`] (256).
    #[error(
        "message_catalog has {actual} entries (max {max} per §5.4.1)",
        max = CATALOG_MAX_ENTRIES,
    )]
    CatalogTooLarge {
        /// The catalog's entry count.
        actual: usize,
    },

    /// Two entries of `message_catalog` share a key (§5.4.1).
    #[error("message_catalog contains duplicate key {key:?}")]
    DuplicateCatalogKey {
        /// The first repeated key.
        key: String,
    },

    /// A [`MessageTemplate`] breaks its key grammar or template length.
    #[error("invalid message_catalog entry: {0}")]
    InvalidCatalogEntry(#[from] MessageTemplateError),

    /// The §5.4.2 Query structural cost floor is broken.
    #[error("Query outlet cost violation: {reason}")]
    QueryCostViolation {
        /// Which sub-rule was broken.
        reason: String,
    },

    /// A `reads_context` value sets a bit above `0x08` (§5.4.1).
    #[error("reads_context {bits:#04x} sets a bit outside ContextReadAreas")]
    ReadAreas {
        /// The refused bits.
        bits: u8,
    },

    /// A `declared_capabilities` entry is not the canonical name of a §5.3.1
    /// capability.
    #[error("declared capability {name:?} is not a canonical §5.3.1 capability name")]
    CapabilityName {
        /// The refused entry.
        name: String,
    },

    /// `declared_capabilities` is not in ascending order of UTF-8 bytes, or
    /// repeats an entry (§5.4.1).
    #[error("declared capability {name:?} breaks ascending byte order or repeats")]
    CapabilitiesOrder {
        /// The first entry out of order.
        name: String,
    },

    /// The `MessagePack` form of `declared_capabilities` exceeds
    /// [`MAX_OUTLET_CAPABILITIES_BYTES`].
    #[error(
        "declared_capabilities encode to {actual} bytes (max {max})",
        max = MAX_OUTLET_CAPABILITIES_BYTES,
    )]
    CapabilitiesTooLarge {
        /// The encoded length.
        actual: usize,
    },

    /// The `MessagePack` form of `cost` exceeds [`MAX_OUTLET_COST_BYTES`], so
    /// no registration header can carry it (§5.4.1, §9.18.A).
    #[error("cost encodes to {actual} bytes (max {max})", max = MAX_OUTLET_COST_BYTES)]
    CostTooLarge {
        /// The encoded length.
        actual: usize,
    },
}

impl From<RegistrationError> for OutletError {
    /// The Query cost floor keeps its own variant; every other bound reaches a
    /// caller as [`OutletError::InputValidationFailed`] with the bound named.
    fn from(err: RegistrationError) -> Self {
        match err {
            RegistrationError::QueryCostViolation { reason } => Self::QueryCostViolation { reason },
            other => Self::InputValidationFailed {
                message: other.to_string(),
            },
        }
    }
}

/// The terms of an outlet registration: every field of §5.4.1's
/// `OutletRegistration` except the operator's `key_state_head` and
/// `signature`, in §5.4.1's order.
///
/// A caller builds terms and the operator signs them. A struct literal skips
/// no bound that matters: [`Self::validate`] runs [`Self::check`], and every
/// path that installs terms calls it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutletRegistrationTerms {
    /// Unique within the context (§5.4.1).
    pub outlet_id: OutletId,
    /// Query or Action (§5.4.2). Absent decodes as `Action`, the fail-safe.
    #[serde(default)]
    pub kind: OutletKind,
    /// The areas of context content the executor reads. Absent decodes as
    /// every area, the fail-safe (§5.4.1).
    #[serde(default = "ContextReadAreas::absent")]
    pub reads_context: ContextReadAreas,
    /// §5.3.1 capability names the executor exercises through the invoker's
    /// handle, ascending by UTF-8 bytes, no repeats, at most
    /// [`MAX_OUTLET_CAPABILITIES_BYTES`] in `MessagePack`.
    pub declared_capabilities: Vec<String>,
    /// Human-readable name.
    pub name: String,
    /// Operator-authored description, committed by `description_hash`.
    pub description: String,
    /// The identity accountable for the outlet.
    pub operator_did: DID,
    /// The input, output and aggregate JSON Schemas.
    pub schema: OutletSchema,
    /// SHA-256 of the outlet's implementation artifact.
    pub implementation_hash: [u8; 32],
    /// Known input-output pairs.
    pub test_vectors: Vec<OutletTestVector>,
    /// Per-invocation cost, absent for a free outlet.
    pub cost: Option<OutletCost>,
    /// The wire-time message catalog (§5.4.1, §5.4.4).
    pub message_catalog: Vec<MessageTemplate>,
    /// Unix seconds of registration, operator-declared.
    pub registered_at: u64,
}

impl OutletRegistrationTerms {
    /// `terms` after [`Self::check`].
    ///
    /// # Errors
    ///
    /// The [`RegistrationError`] of the first bound `terms` breaks.
    pub fn try_new(terms: Self) -> Result<Self, RegistrationError> {
        terms.check()?;
        Ok(terms)
    }

    /// Every bound §5.4.1 and §5.4.2 set on the terms, in this order:
    ///
    /// 1. each catalog entry's key grammar and template length;
    /// 2. at most [`CATALOG_MAX_ENTRIES`] entries;
    /// 3. unique catalog keys;
    /// 4. each declared capability a canonical §5.3.1 name, the list strictly
    ///    ascending by UTF-8 bytes, and its `MessagePack` form at most
    ///    [`MAX_OUTLET_CAPABILITIES_BYTES`];
    /// 5. the cost's `MessagePack` form at most [`MAX_OUTLET_COST_BYTES`];
    /// 6. the §5.4.2 Query cost floor.
    ///
    /// `reads_context` needs no check here: [`ContextReadAreas`] admits no
    /// other value.
    ///
    /// # Errors
    ///
    /// The [`RegistrationError`] of the first bound broken.
    pub fn check(&self) -> Result<(), RegistrationError> {
        for entry in &self.message_catalog {
            validate_key(&entry.key)?;
            validate_template(&entry.template)?;
        }
        if self.message_catalog.len() > CATALOG_MAX_ENTRIES {
            return Err(RegistrationError::CatalogTooLarge {
                actual: self.message_catalog.len(),
            });
        }
        let mut seen = HashSet::with_capacity(self.message_catalog.len());
        for entry in &self.message_catalog {
            if !seen.insert(entry.key.as_str()) {
                return Err(RegistrationError::DuplicateCatalogKey {
                    key: entry.key.clone(),
                });
            }
        }
        check_capabilities(&self.declared_capabilities)?;
        if let Some(cost) = &self.cost {
            let actual = super::hash::cost_messagepack(cost).len();
            if actual > MAX_OUTLET_COST_BYTES {
                return Err(RegistrationError::CostTooLarge { actual });
            }
        }
        self.check_query_cost_floor()
    }

    /// [`Self::check`], as the [`OutletError`] the registry reports.
    ///
    /// # Errors
    ///
    /// [`OutletError::QueryCostViolation`] for the §5.4.2 floor, and
    /// [`OutletError::InputValidationFailed`] naming any other bound.
    pub fn validate(&self) -> Result<(), OutletError> {
        self.check().map_err(OutletError::from)
    }

    fn check_query_cost_floor(&self) -> Result<(), RegistrationError> {
        if matches!(self.kind, OutletKind::Query)
            && let Some(cost) = self.cost.as_ref()
        {
            if cost.amount.0 > 0 {
                return Err(RegistrationError::QueryCostViolation {
                    reason: format!(
                        "Query outlet \"{}\" declares positive cost.amount = {} \
                         (§5.4.2 requires cost == None || cost.amount == 0)",
                        self.outlet_id, cost.amount
                    ),
                });
            }
            if cost.cost_formula.is_some() {
                return Err(RegistrationError::QueryCostViolation {
                    reason: format!(
                        "Query outlet \"{}\" declares cost.cost_formula \
                         (§5.4.2 forbids dynamic pricing on Query outlets)",
                        self.outlet_id
                    ),
                });
            }
        }
        Ok(())
    }
}

/// §5.4.1's bounds on `declared_capabilities`.
pub(super) fn check_capabilities(capabilities: &[String]) -> Result<(), RegistrationError> {
    let mut previous: Option<&str> = None;
    for name in capabilities {
        let canonical = Capability::new(name).map(|capability| capability.to_string());
        if canonical.as_deref() != Some(name.as_str()) {
            return Err(RegistrationError::CapabilityName { name: name.clone() });
        }
        if previous.is_some_and(|before| before.as_bytes() >= name.as_bytes()) {
            return Err(RegistrationError::CapabilitiesOrder { name: name.clone() });
        }
        previous = Some(name);
    }
    let actual = super::hash::capabilities_messagepack(capabilities).len();
    if actual > MAX_OUTLET_CAPABILITIES_BYTES {
        return Err(RegistrationError::CapabilitiesTooLarge { actual });
    }
    Ok(())
}

/// Why signing outlet registration terms failed.
#[derive(Debug, thiserror::Error)]
pub enum OutletSigningError {
    /// The terms break a bound of §5.4.1 or §5.4.2; no operator signs them.
    #[error("the registration terms are invalid: {0}")]
    Terms(#[from] RegistrationError),
    /// The P-256 signer failed.
    #[error("the operator's P-256 signature failed: {0}")]
    Sign(#[from] P256Error),
}

/// Why an outlet registration's operator signature does not verify (§5.4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutletSignatureError {
    /// `operator_did` is not the text form of an SCP identifier (§9.5.2), so
    /// no key state names its key.
    #[error("operator_did {operator:?} is not an SCP identifier")]
    OperatorIdentifier {
        /// The refused `operator_did`.
        operator: String,
    },
    /// The operator's key state names no `#active` key at the registration's
    /// `key_state_head`, or is another identity's (§9.7.1).
    #[error("the operator's key at key_state_head: {0}")]
    OperatorKey(#[from] AnchoredKeyError),
    /// `signature` does not verify over the V3 digest under that key.
    #[error("the operator signature does not verify over the V3 digest: {0}")]
    Signature(#[from] P256Error),
}

/// A signed outlet registration (§5.4.1): the terms, the operator's
/// `key_state_head` and its P-256 `signature` over the V3 digest.
///
/// [`Self::sign`] and the decoder are the only constructors, so every value
/// carries a 64-byte signature and a 32-byte head, and the decoder refuses
/// terms that break a bound of §5.4.1. The decoder takes the signature as
/// stored: [`verify_outlet_registration_signature`] decides whether it holds.
/// The wire form is flat, as §5.4.1 lists the fields.
///
/// No code outside this module writes the fields, so no caller pairs terms
/// with a signature it did not obtain from a signer or a decoder:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::outlets::{OutletRegistration, OutletRegistrationTerms};
/// fn forge(terms: OutletRegistrationTerms) -> OutletRegistration {
///     OutletRegistration { terms, key_state_head: [0; 32], signature: [0; 64] }
/// }
/// ```
///
/// The positive control reads them:
///
/// ```
/// use scp_protocol::context::outlets::{OutletRegistration, OutletRegistrationTerms};
/// fn read(registration: &OutletRegistration) -> (&OutletRegistrationTerms, &[u8; 64]) {
///     (registration.terms(), registration.signature())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "SignedRegistrationWire", try_from = "SignedRegistrationWire")]
pub struct OutletRegistration {
    terms: OutletRegistrationTerms,
    key_state_head: [u8; 32],
    signature: [u8; SIGNATURE_LEN],
}

impl OutletRegistration {
    /// Signs `terms` as the operator at `key_state_head`, the operator's
    /// key-state position (§9.7.1): `key`, the operator's `#active` P-256 key
    /// there, signs the SHA-256 of
    /// [`outlet_registration_v3_preimage`](super::hash::outlet_registration_v3_preimage)
    /// as a prehash with an RFC 6979 nonce.
    ///
    /// The signing is synchronous, as all of `scp-protocol` is: a key held in
    /// custody signs [`super::hash::outlet_registration_v3_digest`] where it
    /// lives, and the registration reaches this crate through the decoder.
    ///
    /// # Errors
    ///
    /// [`OutletSigningError::Terms`] when the terms break a bound and
    /// [`OutletSigningError::Sign`] when signing fails.
    pub fn sign(
        terms: OutletRegistrationTerms,
        key_state_head: [u8; 32],
        key: &P256SecretKey,
    ) -> Result<Self, OutletSigningError> {
        terms.check()?;
        let digest = outlet_registration_v3_digest(&terms, &key_state_head);
        let signature = sign_prehash_rfc6979(key, &digest)?;
        Ok(Self {
            terms,
            key_state_head,
            signature,
        })
    }

    /// The signed terms.
    #[must_use]
    pub const fn terms(&self) -> &OutletRegistrationTerms {
        &self.terms
    }

    /// The signed terms, consuming the registration.
    #[must_use]
    pub fn into_terms(self) -> OutletRegistrationTerms {
        self.terms
    }

    /// The operator's key-state position when it signed (§9.7.1).
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// The operator's P-256 signature over [`Self::digest`].
    #[must_use]
    pub const fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    /// The V3 digest the operator signed: SHA-256 of
    /// [`outlet_registration_v3_preimage`](super::hash::outlet_registration_v3_preimage) over the terms and
    /// `key_state_head`.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        outlet_registration_v3_digest(&self.terms, &self.key_state_head)
    }
}

/// Verifies `registration`'s operator signature as log-anchored evidence
/// (§5.4, §9.7.1).
///
/// The key is the `#active` key `Current` in `operator`, the operator's
/// resolved key state, at the registration's `key_state_head`.
///
/// A key the operator's state now lists `Superseded` or `Retired` keeps the
/// signature valid, because the key is read at `key_state_head`. §9.7.1's
/// first-seen rule for a later `Compromised` marking stays the caller's.
///
/// # Errors
///
/// [`OutletSignatureError`] names the first check that failed, in the order
/// operator identifier, operator key, signature.
pub fn verify_outlet_registration_signature(
    registration: &OutletRegistration,
    operator: &ResolvedState,
) -> Result<(), OutletSignatureError> {
    let operator_did = registration.terms.operator_did.0.as_str();
    let identifier: Identifier =
        operator_did
            .parse()
            .map_err(|_| OutletSignatureError::OperatorIdentifier {
                operator: operator_did.to_owned(),
            })?;
    let key = active_at(operator, &identifier, &registration.key_state_head)?;
    verify_prehash_strict(&key, &registration.digest(), &registration.signature)?;
    Ok(())
}

/// The flat wire form of [`OutletRegistration`], §5.4.1's field order.
#[derive(Serialize, Deserialize)]
struct SignedRegistrationWire {
    outlet_id: OutletId,
    #[serde(default)]
    kind: OutletKind,
    #[serde(default = "ContextReadAreas::absent")]
    reads_context: ContextReadAreas,
    declared_capabilities: Vec<String>,
    name: String,
    description: String,
    operator_did: DID,
    schema: OutletSchema,
    implementation_hash: [u8; 32],
    test_vectors: Vec<OutletTestVector>,
    cost: Option<OutletCost>,
    message_catalog: Vec<MessageTemplate>,
    registered_at: u64,
    key_state_head: [u8; 32],
    #[serde(with = "crate::serde_util::serde_signature_64")]
    signature: [u8; SIGNATURE_LEN],
}

impl From<OutletRegistration> for SignedRegistrationWire {
    fn from(registration: OutletRegistration) -> Self {
        let OutletRegistration {
            terms,
            key_state_head,
            signature,
        } = registration;
        Self {
            outlet_id: terms.outlet_id,
            kind: terms.kind,
            reads_context: terms.reads_context,
            declared_capabilities: terms.declared_capabilities,
            name: terms.name,
            description: terms.description,
            operator_did: terms.operator_did,
            schema: terms.schema,
            implementation_hash: terms.implementation_hash,
            test_vectors: terms.test_vectors,
            cost: terms.cost,
            message_catalog: terms.message_catalog,
            registered_at: terms.registered_at,
            key_state_head,
            signature,
        }
    }
}

impl TryFrom<SignedRegistrationWire> for OutletRegistration {
    type Error = RegistrationError;

    fn try_from(wire: SignedRegistrationWire) -> Result<Self, RegistrationError> {
        let terms = OutletRegistrationTerms::try_new(OutletRegistrationTerms {
            outlet_id: wire.outlet_id,
            kind: wire.kind,
            reads_context: wire.reads_context,
            declared_capabilities: wire.declared_capabilities,
            name: wire.name,
            description: wire.description,
            operator_did: wire.operator_did,
            schema: wire.schema,
            implementation_hash: wire.implementation_hash,
            test_vectors: wire.test_vectors,
            cost: wire.cost,
            message_catalog: wire.message_catalog,
            registered_at: wire.registered_at,
        })?;
        Ok(Self {
            terms,
            key_state_head: wire.key_state_head,
            signature: wire.signature,
        })
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use crate::context::outlets::OutletRegistry;
    use crate::context::outlets::registry::register_outlet;
    use crate::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
    use crate::economy::types::{Amount, CurrencyCode};

    fn schema() -> OutletSchema {
        OutletSchema::new(
            serde_json::json!({"type": "object"}),
            serde_json::json!({"type": "object"}),
        )
    }

    fn terms(message_catalog: Vec<MessageTemplate>) -> OutletRegistrationTerms {
        OutletRegistrationTerms {
            outlet_id: OutletId::from("search"),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES,
            declared_capabilities: vec!["messages:read".to_owned()],
            name: "Search".to_owned(),
            description: "Searches the web.".to_owned(),
            operator_did: DID::from("did:dht:operator"),
            schema: schema(),
            implementation_hash: [7; 32],
            test_vectors: Vec::new(),
            cost: None,
            message_catalog,
            registered_at: 1_700_000_000,
        }
    }

    fn catalog(len: usize) -> Vec<MessageTemplate> {
        (0..len)
            .map(|i| MessageTemplate::try_new(format!("k{i:04}"), "t").unwrap())
            .collect()
    }

    /// The role state of a context whose creator, `did:dht:admin`, holds
    /// `outlet:register`.
    fn admin_roles() -> (ContextRoleState, &'static str) {
        let admin = "did:dht:admin";
        let roles = ContextRoleState::new(
            "ctx-test",
            admin,
            CapabilityCeiling::new([Capability::OutletRegister, Capability::MessagesRead]),
            vec![],
            &scp_clock::SystemClock,
        )
        .unwrap();
        (roles, admin)
    }

    /// `try_new`, and `register_outlet` on a struct literal, both refuse
    /// `terms` with `expected`.
    fn refused_both_ways(terms: OutletRegistrationTerms, expected: &RegistrationError) {
        assert_eq!(
            OutletRegistrationTerms::try_new(terms.clone()).unwrap_err(),
            *expected
        );
        let (roles, admin) = admin_roles();
        let mut registry = OutletRegistry::new();
        let err = register_outlet(&mut registry, &roles, terms, admin).unwrap_err();
        assert_eq!(
            err.to_string(),
            OutletError::from(expected.clone()).to_string()
        );
        assert!(registry.is_empty());
    }

    #[test]
    fn try_new_accepts_the_full_256_entry_catalog() {
        let accepted = OutletRegistrationTerms::try_new(terms(catalog(256))).unwrap();
        assert_eq!(accepted.message_catalog.len(), 256);
    }

    #[test]
    fn a_257_entry_catalog_is_refused_through_try_new_and_register_outlet() {
        refused_both_ways(
            terms(catalog(257)),
            &RegistrationError::CatalogTooLarge { actual: 257 },
        );
    }

    #[test]
    fn a_repeated_catalog_key_is_refused_through_try_new_and_register_outlet() {
        let repeated = vec![
            MessageTemplate::try_new("dup", "first").unwrap(),
            MessageTemplate::try_new("dup", "second").unwrap(),
        ];
        refused_both_ways(
            terms(repeated),
            &RegistrationError::DuplicateCatalogKey {
                key: "dup".to_owned(),
            },
        );
    }

    #[test]
    fn a_malformed_catalog_key_is_refused_through_register_outlet() {
        let malformed = vec![MessageTemplate {
            key: "Bad Key".to_owned(),
            template: "t".to_owned(),
        }];
        let RegistrationError::InvalidCatalogEntry(_) =
            OutletRegistrationTerms::try_new(terms(malformed.clone())).unwrap_err()
        else {
            panic!("a malformed key must surface as InvalidCatalogEntry");
        };
        let (roles, admin) = admin_roles();
        let mut registry = OutletRegistry::new();
        let err = register_outlet(&mut registry, &roles, terms(malformed), admin).unwrap_err();
        assert!(matches!(err, OutletError::InputValidationFailed { .. }));
    }

    #[test]
    fn read_areas_take_each_bit_and_refuse_every_bit_above_0x08() {
        for (bits, area) in [
            (0x01, ContextReadAreas::MESSAGES),
            (0x02, ContextReadAreas::EVENT_LOG),
            (0x04, ContextReadAreas::MEMBERSHIP),
            (0x08, ContextReadAreas::OUTLET_REGISTRY),
            (0x0F, ContextReadAreas::ALL),
            (0x00, ContextReadAreas::NONE),
        ] {
            assert_eq!(ContextReadAreas::from_bits(bits).unwrap(), area);
            assert_eq!(area.bits(), bits);
        }
        for bits in [0x10_u8, 0x20, 0x40, 0x80, 0x1F, 0xFF] {
            assert_eq!(
                ContextReadAreas::from_bits(bits).unwrap_err(),
                RegistrationError::ReadAreas { bits }
            );
        }
    }

    #[test]
    fn read_areas_encode_as_one_unsigned_integer_and_decode_only_a_valid_one() {
        let both = ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP);
        assert_eq!(rmp_serde::to_vec(&both).unwrap(), vec![0x05]);
        assert_eq!(serde_json::to_string(&both).unwrap(), "5");
        assert_eq!(
            rmp_serde::from_slice::<ContextReadAreas>(&[0x0F]).unwrap(),
            ContextReadAreas::ALL
        );
        assert!(rmp_serde::from_slice::<ContextReadAreas>(&[0x10]).is_err());
        assert!(serde_json::from_str::<ContextReadAreas>("16").is_err());
    }

    #[test]
    fn an_absent_reads_context_decodes_as_every_area_and_an_absent_kind_as_action() {
        let mut value = serde_json::to_value(terms(Vec::new())).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("reads_context");
        object.remove("kind");
        let decoded: OutletRegistrationTerms = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.reads_context, ContextReadAreas::ALL);
        assert_eq!(decoded.kind, OutletKind::Action);
    }

    /// `cost` is absent from this list: an absent `Option` decodes as `None`,
    /// the free outlet §5.4.1 allows.
    #[test]
    fn every_other_absent_field_is_refused_on_decode() {
        for field in [
            "outlet_id",
            "declared_capabilities",
            "name",
            "description",
            "operator_did",
            "schema",
            "implementation_hash",
            "test_vectors",
            "message_catalog",
            "registered_at",
        ] {
            let mut value = serde_json::to_value(terms(Vec::new())).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<OutletRegistrationTerms>(value).is_err(),
                "{field} absent must not decode"
            );
        }
    }

    #[test]
    fn declared_capabilities_accept_ascending_canonical_names() {
        let mut ascending = terms(Vec::new());
        ascending.declared_capabilities =
            vec!["messages:read".to_owned(), "outlet:call:*".to_owned()];
        OutletRegistrationTerms::try_new(ascending).unwrap();
        let mut empty = terms(Vec::new());
        empty.declared_capabilities = Vec::new();
        OutletRegistrationTerms::try_new(empty).unwrap();
    }

    #[test]
    fn declared_capabilities_out_of_byte_order_are_refused() {
        let mut descending = terms(Vec::new());
        descending.declared_capabilities =
            vec!["outlet:call:*".to_owned(), "messages:read".to_owned()];
        refused_both_ways(
            descending,
            &RegistrationError::CapabilitiesOrder {
                name: "messages:read".to_owned(),
            },
        );
    }

    #[test]
    fn a_repeated_declared_capability_is_refused() {
        let mut repeated = terms(Vec::new());
        repeated.declared_capabilities =
            vec!["messages:read".to_owned(), "messages:read".to_owned()];
        refused_both_ways(
            repeated,
            &RegistrationError::CapabilitiesOrder {
                name: "messages:read".to_owned(),
            },
        );
    }

    #[test]
    fn a_declared_capability_that_is_no_canonical_name_is_refused() {
        for name in ["", "outlet:invoke:search", "tool:register", "messages_read"] {
            let mut unknown = terms(Vec::new());
            unknown.declared_capabilities = vec![name.to_owned()];
            refused_both_ways(
                unknown,
                &RegistrationError::CapabilityName {
                    name: name.to_owned(),
                },
            );
        }
    }

    #[test]
    fn declared_capabilities_over_2048_bytes_are_refused_and_2048_accepted() {
        // Each `custom:<8 digits>` name is 15 bytes, 16 with its fixstr
        // header; 16 or more entries take the 3-byte array 16 header.
        let names = |count: usize, last_len: usize| -> Vec<String> {
            let mut names: Vec<String> = (0..count - 1).map(|i| format!("custom:{i:08}")).collect();
            names.push(format!("custom:{}", "z".repeat(last_len - 7)));
            names
        };
        // 3 + 127 * 16 = 2035; the last entry, 12 bytes with its header, ends at 2047.
        let mut at_bound = terms(Vec::new());
        at_bound.declared_capabilities = names(128, 12);
        assert_eq!(
            super::super::hash::capabilities_messagepack(&at_bound.declared_capabilities).len(),
            2048
        );
        OutletRegistrationTerms::try_new(at_bound).unwrap();

        let mut over = terms(Vec::new());
        over.declared_capabilities = names(128, 13);
        refused_both_ways(
            over,
            &RegistrationError::CapabilitiesTooLarge { actual: 2049 },
        );
    }

    #[test]
    fn a_query_with_a_positive_cost_is_refused_through_try_new_and_register_outlet() {
        let mut priced = terms(Vec::new());
        priced.kind = OutletKind::Query;
        priced.cost = Some(OutletCost {
            amount: Amount(1),
            currency: CurrencyCode::from_code("USD").unwrap(),
            payee: DID::from("did:dht:payee"),
            cost_formula: None,
        });
        let err = OutletRegistrationTerms::try_new(priced.clone()).unwrap_err();
        assert!(matches!(err, RegistrationError::QueryCostViolation { .. }));
        let (roles, admin) = admin_roles();
        let mut registry = OutletRegistry::new();
        let err = register_outlet(&mut registry, &roles, priced, admin).unwrap_err();
        assert!(matches!(err, OutletError::QueryCostViolation { .. }));
    }

    #[test]
    fn a_query_with_a_cost_formula_is_refused() {
        let mut dynamic = terms(Vec::new());
        dynamic.kind = OutletKind::Query;
        dynamic.cost = Some(OutletCost {
            amount: Amount(0),
            currency: CurrencyCode::from_code("USD").unwrap(),
            payee: DID::from("did:dht:payee"),
            cost_formula: Some("per_token".to_owned()),
        });
        assert!(matches!(
            OutletRegistrationTerms::try_new(dynamic).unwrap_err(),
            RegistrationError::QueryCostViolation { .. }
        ));
    }
}

/// The signed registration: the V3 preimage built by hand from §5.4.1's list,
/// what one changed byte does to the preimage and the signature, the
/// encodings, and every verdict of
/// [`verify_outlet_registration_signature`].
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
mod signed_tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::context::outlets::OutletRegistry;
    use crate::context::outlets::hash::{
        capabilities_hash, catalog_hash, cost_messagepack, description_hash,
        outlet_registration_v3_preimage, schema_hash,
    };
    use crate::context::outlets::registry::register_outlet;
    use crate::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
    use crate::economy::types::{Amount, CurrencyCode};
    use crate::test_kel::{Identity, TestResult, incept, key};

    /// The operator of these tests: root `key(0x31)`, `#active` `key(1)`.
    fn operator() -> TestResult<Identity> {
        incept(0x31, 1, 0x33)
    }

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    /// Terms operated by `operator`, with one catalog entry `["k","t"]`, a
    /// priced cost and one declared capability.
    fn terms(operator: &Identity) -> OutletRegistrationTerms {
        OutletRegistrationTerms {
            outlet_id: OutletId::from("search"),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES,
            declared_capabilities: vec!["messages:read".to_owned()],
            name: "Search".to_owned(),
            description: "Searches the web.".to_owned(),
            operator_did: DID::from(operator.identifier.to_string()),
            schema: OutletSchema::new(
                serde_json::json!({"type": "object"}),
                serde_json::json!({"type": "object"}),
            ),
            implementation_hash: [7; 32],
            test_vectors: Vec::new(),
            cost: Some(OutletCost {
                amount: Amount(1500),
                currency: CurrencyCode::from_code("USD").unwrap(),
                payee: DID::from("did:dht:p"),
                cost_formula: None,
            }),
            message_catalog: vec![MessageTemplate::try_new("k", "t").unwrap()],
            registered_at: 1_700_000_000,
        }
    }

    fn sign(terms: OutletRegistrationTerms, operator: &Identity) -> OutletRegistration {
        OutletRegistration::sign(terms, operator.head, &key(1)).unwrap()
    }

    /// `registration` with its terms swapped for `terms`, keeping the
    /// signature: what an attacker who edits a stored registration holds.
    fn with_terms(
        registration: &OutletRegistration,
        terms: OutletRegistrationTerms,
    ) -> OutletRegistration {
        OutletRegistration {
            terms,
            key_state_head: registration.key_state_head,
            signature: registration.signature,
        }
    }

    fn push_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    /// The `MessagePack` bytes §5.4.1 gives `["messages:read"]`.
    fn capabilities_bytes() -> Vec<u8> {
        let mut bytes = vec![0x91, 0xad];
        bytes.extend_from_slice(b"messages:read");
        bytes
    }

    /// The `MessagePack` bytes §5.4.1 gives `[{"type":"object"},
    /// {"type":"object"}, nil]`.
    fn schema_bytes() -> Vec<u8> {
        let mut object = vec![0x81, 0xa4];
        object.extend_from_slice(b"type");
        object.push(0xa6);
        object.extend_from_slice(b"object");
        let mut bytes = vec![0x93];
        bytes.extend_from_slice(&object);
        bytes.extend_from_slice(&object);
        bytes.push(0xc0);
        bytes
    }

    /// The `MessagePack` bytes §5.4.1 gives the cost `[1500, "USD", "did:dht:p",
    /// nil]`, the currency as `bin 8` of four bytes.
    fn cost_bytes() -> Vec<u8> {
        let mut bytes = vec![
            0x94, 0xcd, 0x05, 0xdc, 0xc4, 0x04, b'U', b'S', b'D', 0x00, 0xa9,
        ];
        bytes.extend_from_slice(b"did:dht:p");
        bytes.push(0xc0);
        bytes
    }

    /// §5.4.1's preimage, concatenated here term by term from the spec's list
    /// with each hashed term's bytes written out above.
    fn hand_preimage(terms: &OutletRegistrationTerms, head: &[u8; 32]) -> Vec<u8> {
        let mut buf = b"SCP-OUTLET-REGISTRATION-V3:".to_vec();
        push_prefixed(&mut buf, b"search");
        buf.push(0x01);
        buf.push(0x01);
        buf.extend_from_slice(&sha(&capabilities_bytes()));
        push_prefixed(&mut buf, b"Search");
        buf.extend_from_slice(&sha(b"Searches the web."));
        push_prefixed(&mut buf, terms.operator_did.0.as_bytes());
        buf.extend_from_slice(&sha(&schema_bytes()));
        buf.extend_from_slice(&[7; 32]);
        buf.extend_from_slice(&sha(&[0x90]));
        buf.extend_from_slice(&sha(&cost_bytes()));
        buf.extend_from_slice(&sha(&[0x91, 0x92, 0xa1, b'k', 0xa1, b't']));
        buf.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
        buf.extend_from_slice(head);
        buf
    }

    fn signature_refused(registration: &OutletRegistration, operator: &Identity) {
        assert_eq!(
            verify_outlet_registration_signature(registration, &operator.resolved().unwrap()),
            Err(OutletSignatureError::Signature(
                P256Error::VerificationFailed
            ))
        );
    }

    #[test]
    fn the_v3_preimage_is_section_5_4_1s_concatenation() -> TestResult {
        let op = operator()?;
        let terms = terms(&op);
        let want = hand_preimage(&terms, &op.head);
        assert_eq!(outlet_registration_v3_preimage(&terms, &op.head), want);
        assert_eq!(outlet_registration_v3_digest(&terms, &op.head), sha(&want));
        let registration = sign(terms, &op);
        assert_eq!(registration.digest(), sha(&want));
        Ok(())
    }

    #[test]
    fn a_signed_registration_verifies_under_the_operators_key_at_its_head() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        assert_eq!(registration.key_state_head(), &op.head);
        verify_outlet_registration_signature(&registration, &op.resolved()?)?;
        let signed = scp_crypto::p256::verify_prehash_strict(
            &key(1).public_key(),
            &sha(&hand_preimage(registration.terms(), &op.head)),
            registration.signature(),
        );
        assert_eq!(signed, Ok(()));
        Ok(())
    }

    #[test]
    fn one_template_byte_changes_the_catalog_hash_and_preimage_and_fails_the_signature()
    -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut edited = registration.terms().clone();
        edited.message_catalog = vec![MessageTemplate::try_new("k", "u")?];
        assert_ne!(
            catalog_hash(&edited.message_catalog),
            sha(&[0x91, 0x92, 0xa1, b'k', 0xa1, b't'])
        );
        assert_ne!(
            outlet_registration_v3_preimage(&edited, &op.head),
            hand_preimage(registration.terms(), &op.head)
        );
        signature_refused(&with_terms(&registration, edited), &op);
        Ok(())
    }

    #[test]
    fn one_description_byte_changes_the_description_hash_and_preimage_and_fails_the_signature()
    -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut edited = registration.terms().clone();
        edited.description = "Searches the web!".to_owned();
        assert_ne!(
            description_hash(&edited.description),
            sha(b"Searches the web.")
        );
        assert_ne!(
            outlet_registration_v3_preimage(&edited, &op.head),
            hand_preimage(registration.terms(), &op.head)
        );
        signature_refused(&with_terms(&registration, edited), &op);
        Ok(())
    }

    #[test]
    fn the_schema_hash_does_not_cover_the_catalog() -> TestResult {
        let op = operator()?;
        let base = terms(&op);
        let mut edited = base.clone();
        edited.message_catalog = vec![MessageTemplate::try_new("other", "x")?];
        assert_eq!(schema_hash(&edited.schema), sha(&schema_bytes()));
        assert_eq!(schema_hash(&base.schema), schema_hash(&edited.schema));
        assert_ne!(
            outlet_registration_v3_preimage(&base, &op.head),
            outlet_registration_v3_preimage(&edited, &op.head)
        );
        Ok(())
    }

    #[test]
    fn a_flipped_read_bit_changes_the_preimage_and_fails_the_signature() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut edited = registration.terms().clone();
        edited.reads_context = ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP);
        let preimage = outlet_registration_v3_preimage(&edited, &op.head);
        let offset = b"SCP-OUTLET-REGISTRATION-V3:".len() + 4 + b"search".len() + 1;
        assert_eq!(preimage[offset], 0x05);
        assert_eq!(hand_preimage(registration.terms(), &op.head)[offset], 0x01);
        signature_refused(&with_terms(&registration, edited), &op);
        Ok(())
    }

    #[test]
    fn an_added_capability_changes_the_preimage_and_fails_the_signature() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut edited = registration.terms().clone();
        edited
            .declared_capabilities
            .push("outlet:register".to_owned());
        edited.declared_capabilities.sort();
        assert_ne!(
            capabilities_hash(&edited.declared_capabilities),
            sha(&capabilities_bytes())
        );
        assert_ne!(
            outlet_registration_v3_preimage(&edited, &op.head),
            hand_preimage(registration.terms(), &op.head)
        );
        signature_refused(&with_terms(&registration, edited), &op);
        Ok(())
    }

    /// The operator's own `#active` key signs main's V2 preimage of the same
    /// terms: the right key over the wrong preimage, so only the domain and
    /// layout can make it fail under V3.
    #[test]
    fn a_v2_signature_fails_under_v3() -> TestResult {
        let op = operator()?;
        let terms = terms(&op);
        let mut v2 = b"SCP-OUTLET-REGISTRATION-V2:".to_vec();
        push_prefixed(&mut v2, b"search");
        v2.push(0x01);
        push_prefixed(&mut v2, b"Search");
        v2.extend_from_slice(&sha(b"Searches the web."));
        push_prefixed(&mut v2, terms.operator_did.0.as_bytes());
        v2.extend_from_slice(&sha(&schema_bytes()));
        v2.extend_from_slice(&[7; 32]);
        v2.extend_from_slice(&sha(&[0x90]));
        v2.extend_from_slice(&sha(&cost_bytes()));
        v2.extend_from_slice(&sha(&[0x91, 0x92, 0xa1, b'k', 0xa1, b't']));
        v2.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
        let v2_signature = scp_crypto::p256::sign_prehash_rfc6979(&key(1), &sha(&v2))?;
        let registration = OutletRegistration {
            terms,
            key_state_head: op.head,
            signature: v2_signature,
        };
        signature_refused(&registration, &op);
        Ok(())
    }

    #[test]
    fn terms_round_trip_through_messagepack_with_every_field_set() -> TestResult {
        let op = operator()?;
        let mut full = terms(&op);
        full.kind = OutletKind::Action;
        full.reads_context = ContextReadAreas::ALL;
        full.declared_capabilities = vec!["messages:read".to_owned(), "outlet:register".to_owned()];
        full.schema = full
            .schema
            .with_aggregate_schema(serde_json::json!({"type": "object"}));
        full.test_vectors = vec![OutletTestVector {
            input: serde_json::json!({"q": "rust"}),
            expected_output: serde_json::json!({"hits": 3}),
            description: "one query".to_owned(),
        }];
        full.cost = Some(OutletCost {
            amount: Amount(1500),
            currency: CurrencyCode::from_code("USD")?,
            payee: DID::from("did:dht:p"),
            cost_formula: Some("per_call".to_owned()),
        });
        full.message_catalog = (0..10)
            .map(|i| MessageTemplate::try_new(format!("k{i}"), format!("template {i}")))
            .collect::<Result<_, _>>()?;
        let full = OutletRegistrationTerms::try_new(full)?;
        let bytes = rmp_serde::to_vec(&full)?;
        let decoded: OutletRegistrationTerms = rmp_serde::from_slice(&bytes)?;
        assert_eq!(decoded, full);
        assert_eq!(
            outlet_registration_v3_preimage(&decoded, &op.head),
            outlet_registration_v3_preimage(&full, &op.head)
        );
        Ok(())
    }

    #[test]
    fn a_signed_registration_round_trips_through_jcs_with_a_stable_preimage() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let jcs = crate::jcs::to_vec(&registration)?;
        let decoded: OutletRegistration = serde_json::from_slice(&jcs)?;
        assert_eq!(decoded, registration);
        assert_eq!(crate::jcs::to_vec(&decoded)?, jcs);
        assert_eq!(
            decoded.digest(),
            sha(&hand_preimage(registration.terms(), &op.head))
        );
        verify_outlet_registration_signature(&decoded, &op.resolved()?)?;
        let value: serde_json::Value = serde_json::from_slice(&jcs)?;
        assert_eq!(value["signature"].as_array().map(Vec::len), Some(64));
        assert_eq!(value["key_state_head"].as_array().map(Vec::len), Some(32));
        Ok(())
    }

    #[test]
    fn the_decoder_refuses_terms_that_break_a_bound() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut value = serde_json::to_value(&registration)?;
        value["message_catalog"] = serde_json::json!([
            {"key": "k", "template": "t"},
            {"key": "k", "template": "u"}
        ]);
        let err = serde_json::from_value::<OutletRegistration>(value)
            .unwrap_err()
            .to_string();
        let expected = RegistrationError::DuplicateCatalogKey {
            key: "k".to_owned(),
        }
        .to_string();
        assert!(err.contains(&expected), "{err}");
        Ok(())
    }

    #[test]
    fn the_decoder_refuses_a_missing_or_short_signature_and_head() -> TestResult {
        let op = operator()?;
        let value = serde_json::to_value(sign(terms(&op), &op))?;
        for field in ["signature", "key_state_head"] {
            let mut missing = value.clone();
            missing.as_object_mut().map(|object| object.remove(field));
            assert!(
                serde_json::from_value::<OutletRegistration>(missing).is_err(),
                "{field}"
            );
        }
        let mut short = value.clone();
        short["signature"] = serde_json::json!(vec![0_u8; 63]);
        assert!(serde_json::from_value::<OutletRegistration>(short).is_err());
        let mut short = value;
        short["key_state_head"] = serde_json::json!(vec![0_u8; 31]);
        assert!(serde_json::from_value::<OutletRegistration>(short).is_err());
        Ok(())
    }

    #[test]
    fn a_rotation_after_signing_leaves_the_signature_valid() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let rotated = op.rotate(4)?;
        verify_outlet_registration_signature(&registration, &rotated.resolved()?)?;
        Ok(())
    }

    #[test]
    fn a_signature_by_another_key_is_refused() -> TestResult {
        let op = operator()?;
        let registration = OutletRegistration::sign(terms(&op), op.head, &key(9)).unwrap();
        signature_refused(&registration, &op);
        Ok(())
    }

    #[test]
    fn an_operator_did_that_is_no_scp_identifier_is_refused() -> TestResult {
        let op = operator()?;
        let mut terms = terms(&op);
        terms.operator_did = DID::from("did:dht:operator");
        let registration = sign(terms, &op);
        assert_eq!(
            verify_outlet_registration_signature(&registration, &op.resolved()?),
            Err(OutletSignatureError::OperatorIdentifier {
                operator: "did:dht:operator".to_owned()
            })
        );
        Ok(())
    }

    #[test]
    fn another_identitys_key_state_is_refused() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let other = incept(0x41, 1, 0x43)?;
        assert_eq!(
            verify_outlet_registration_signature(&registration, &other.resolved()?),
            Err(OutletSignatureError::OperatorKey(
                AnchoredKeyError::IdentityMismatch
            ))
        );
        Ok(())
    }

    #[test]
    fn a_head_off_the_operators_chain_is_refused() -> TestResult {
        let op = operator()?;
        let registration = OutletRegistration::sign(terms(&op), [0x55; 32], &key(1)).unwrap();
        assert_eq!(
            verify_outlet_registration_signature(&registration, &op.resolved()?),
            Err(OutletSignatureError::OperatorKey(
                AnchoredKeyError::HeadNotOnChain
            ))
        );
        Ok(())
    }

    #[test]
    fn sign_refuses_terms_that_break_a_bound() -> TestResult {
        let op = operator()?;
        let mut terms = terms(&op);
        terms.kind = OutletKind::Query;
        let result = OutletRegistration::sign(terms, op.head, &key(1));
        assert!(matches!(
            result,
            Err(OutletSigningError::Terms(
                RegistrationError::QueryCostViolation { .. }
            ))
        ));
        Ok(())
    }

    /// The cost `[1, "USD", payee, nil]` with a `payee` of `len` bytes, a
    /// string 16 header from 256 bytes: `1 + 1 + 6 + 3 + len + 1` bytes.
    fn cost_of_payee(len: usize) -> OutletCost {
        OutletCost {
            amount: Amount(1),
            currency: CurrencyCode::from_code("USD").unwrap(),
            payee: DID::from("p".repeat(len)),
            cost_formula: None,
        }
    }

    #[test]
    fn a_cost_of_512_bytes_is_accepted_and_513_refused_through_both_paths() -> TestResult {
        let op = operator()?;
        let mut at_bound = terms(&op);
        at_bound.cost = Some(cost_of_payee(500));
        assert_eq!(cost_messagepack(at_bound.cost.as_ref().unwrap()).len(), 512);
        OutletRegistrationTerms::try_new(at_bound.clone())?;

        let mut over = at_bound;
        over.cost = Some(cost_of_payee(501));
        let expected = RegistrationError::CostTooLarge { actual: 513 };
        assert_eq!(
            OutletRegistrationTerms::try_new(over.clone()).unwrap_err(),
            expected
        );
        let admin = "did:dht:admin";
        let roles = ContextRoleState::new(
            "ctx-test",
            admin,
            CapabilityCeiling::new([Capability::OutletRegister, Capability::MessagesRead]),
            vec![],
            &scp_clock::SystemClock,
        )?;
        let mut registry = OutletRegistry::new();
        let err = register_outlet(&mut registry, &roles, over, admin).unwrap_err();
        assert_eq!(err.to_string(), OutletError::from(expected).to_string());
        assert!(registry.is_empty());
        Ok(())
    }
}
