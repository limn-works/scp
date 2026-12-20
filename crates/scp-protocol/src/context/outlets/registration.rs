//! The terms of an outlet registration and their validation (SCP-OUT-040,
//! spec §5.4.1).
//!
//! [`OutletRegistrationTerms`] holds every §5.4.1 field of a registration
//! except the operator's `key_state_head` and `signature`. A caller builds
//! terms; the operator signs them. [`OutletRegistrationTerms::check`] holds
//! every bound §5.4.1 sets on the terms, and both [`OutletRegistrationTerms::try_new`]
//! and [`OutletRegistrationTerms::validate`] run it, so a struct literal that
//! reaches `register_outlet` meets the same bounds as one built through
//! `try_new`.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use scp_did::DID;

use super::message_catalog::{
    CATALOG_MAX_ENTRIES, MessageTemplate, MessageTemplateError, validate_key, validate_template,
};
use super::registry::{OutletCost, OutletSchema, OutletTestVector};
use super::{MAX_OUTLET_CAPABILITIES_BYTES, OutletError, OutletId, OutletKind};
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
    /// 5. the §5.4.2 Query cost floor.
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
fn check_capabilities(capabilities: &[String]) -> Result<(), RegistrationError> {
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
    let actual = capabilities_messagepack_len(capabilities);
    if actual > MAX_OUTLET_CAPABILITIES_BYTES {
        return Err(RegistrationError::CapabilitiesTooLarge { actual });
    }
    Ok(())
}

/// The length of the `MessagePack` form of `declared_capabilities`: the
/// shortest array header and, per entry, the shortest string header and the
/// bytes (§5.4.1).
fn capabilities_messagepack_len(capabilities: &[String]) -> usize {
    let header = match capabilities.len() {
        0..=15 => 1,
        16..=0xffff => 3,
        _ => 5,
    };
    capabilities.iter().fold(header, |total, name| {
        let len = name.len();
        let prefix = match len {
            0..=31 => 1,
            32..=0xff => 2,
            0x100..=0xffff => 3,
            _ => 5,
        };
        total.saturating_add(prefix).saturating_add(len)
    })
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
            crate::context::ContextMode::Encrypted,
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
            capabilities_messagepack_len(&at_bound.declared_capabilities),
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
