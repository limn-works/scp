//! Outlet registration terms, their validation, and the signed registration
//! (SCP-OUT-040, spec §5.4.1).
//!
//! [`OutletRegistrationTerms`] holds every §5.4.1 field of a registration
//! except the operator's `key_state_head` and `signature`. A caller builds
//! terms; the operator signs them. [`OutletRegistrationTerms::check`] holds
//! every bound §5.4.1 and §5.4.2 set on the terms, and the constructors, the
//! registration decoder and the registry all run it. The bounds a header
//! carries the fields of are one function, `check_carried`, which the header
//! decoder runs too, so a header and a body never disagree on a bound.
//!
//! Constructors canonicalize and decoders refuse:
//! [`OutletRegistrationTerms::try_new`] sorts `declared_capabilities` and
//! refuses only a repeat, while the decoders refuse bytes out of order.
//!
//! [`OutletRegistration`] is the signed registration §5.4.1 defines: the
//! terms, the operator's `key_state_head`, and its composite `#active`
//! signature (`09-security-model.md` §9.5) over the whole V3 preimage, which
//! covers the term of the context the operator signed for
//! ([`OutletContext`]); the registration does not carry the term, and a
//! verifier supplies its own context's. An [`UnsignedOutletRegistration`] holds checked terms and the
//! head; the operator's key signs its preimage, in memory through
//! [`UnsignedOutletRegistration::sign`] or where custody holds it, and
//! [`UnsignedOutletRegistration::with_signature`] attaches that signature.
//! [`verify_outlet_registration_signature`] checks the signature as
//! log-anchored evidence (§9.7.1), with §9.7.1's first-seen test for a key
//! the operator's chain lists `Compromised`, and returns a
//! [`VerifiedOutletRegistration`], the only proof that it holds.

use std::time::SystemTime;

use std::collections::HashSet;
use std::io;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositeSigningKey;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;

use super::hash::{OutletContext, outlet_registration_v3_digest, outlet_registration_v3_preimage};
use crate::context::submission::FirstSeen;
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, FreshState, active_at};
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::verifies;

use super::message_catalog::{
    CATALOG_MAX_ENTRIES, MessageTemplate, MessageTemplateError, validate_key, validate_template,
};
use super::registry::{OutletCost, OutletSchema, OutletTestVector};
use super::{
    MAX_OUTLET_CAPABILITIES_BYTES, MAX_OUTLET_COST_BYTES, MAX_OUTLET_DESCRIPTION_BYTES,
    MAX_OUTLET_NAME_BYTES, MAX_OUTLET_SCHEMA_BYTES, MAX_OUTLET_TEST_VECTOR_VALUE_BYTES,
    MAX_OUTLET_TEST_VECTORS, OutletError, OutletId, OutletKind, RESERVED_OUTLET_IDS,
};
use crate::context::roles::{Capability, canonical_capability, is_outlet_id};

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

/// One of the three schemas §5.4.1 bounds in size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletSchemaPart {
    /// `schema.input`.
    Input,
    /// `schema.output`.
    Output,
    /// A present `schema.aggregate`.
    Aggregate,
}

/// One of the two values of a test vector §5.4.1 bounds in size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletTestVectorPart {
    /// `input`.
    Input,
    /// `expected_output`.
    ExpectedOutput,
}

/// Why outlet registration terms break a bound of §5.4.1 or §5.4.2.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    /// `outlet_id` does not match `^[a-z0-9_-]{1,128}$` (§5.4.1).
    #[error("outlet_id {outlet_id:?} is not 1 to 128 characters of [a-z0-9_-]")]
    OutletId {
        /// The refused `outlet_id`.
        outlet_id: String,
    },

    /// `outlet_id` is one of [`RESERVED_OUTLET_IDS`], the built-in MCP tool
    /// names (§5.4.1, reserved outlet ids).
    #[error("outlet_id {outlet_id:?} is reserved for a built-in tool")]
    ReservedOutletId {
        /// The refused `outlet_id`.
        outlet_id: String,
    },

    /// `name` exceeds [`MAX_OUTLET_NAME_BYTES`] UTF-8 bytes (§5.4.1).
    #[error("name is {actual} bytes (max {max})", max = MAX_OUTLET_NAME_BYTES)]
    NameTooLong {
        /// The name's length in bytes.
        actual: usize,
    },

    /// `description` exceeds [`MAX_OUTLET_DESCRIPTION_BYTES`] UTF-8 bytes
    /// (§5.4.1).
    #[error("description is {actual} bytes (max {max})", max = MAX_OUTLET_DESCRIPTION_BYTES)]
    DescriptionTooLong {
        /// The description's length in bytes.
        actual: usize,
    },

    /// A schema's JSON text exceeds [`MAX_OUTLET_SCHEMA_BYTES`] (§5.4.1).
    #[error("schema {part:?} serializes to more than {max} bytes", max = MAX_OUTLET_SCHEMA_BYTES)]
    SchemaTooLarge {
        /// The schema.
        part: OutletSchemaPart,
    },

    /// A present `schema.aggregate` is not a JSON object, the form every
    /// JSON Schema takes (§5.4.1, §5.4.5).
    #[error("schema.aggregate is present and not a JSON object")]
    AggregateSchema,

    /// `test_vectors` holds more than [`MAX_OUTLET_TEST_VECTORS`] entries
    /// (§5.4.1).
    #[error("test_vectors has {actual} entries (max {max})", max = MAX_OUTLET_TEST_VECTORS)]
    TooManyTestVectors {
        /// The entry count.
        actual: usize,
    },

    /// A test vector's `description` exceeds [`MAX_OUTLET_DESCRIPTION_BYTES`]
    /// UTF-8 bytes (§5.4.1).
    #[error(
        "test vector {index}'s description is {actual} bytes (max {max})",
        max = MAX_OUTLET_DESCRIPTION_BYTES,
    )]
    TestVectorDescriptionTooLong {
        /// The vector's position in `test_vectors`.
        index: usize,
        /// The description's length in bytes.
        actual: usize,
    },

    /// A test vector's `input` or `expected_output` has JSON text longer than
    /// [`MAX_OUTLET_TEST_VECTOR_VALUE_BYTES`] (§5.4.1).
    #[error(
        "test vector {index}'s {part:?} serializes to more than {max} bytes",
        max = MAX_OUTLET_TEST_VECTOR_VALUE_BYTES,
    )]
    TestVectorValueTooLarge {
        /// The vector's position in `test_vectors`.
        index: usize,
        /// The value.
        part: OutletTestVectorPart,
    },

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
#[serde(deny_unknown_fields)]
pub struct OutletRegistrationTerms {
    /// Unique within the context; 1 to 128 characters of `[a-z0-9_-]`
    /// (§5.4.1).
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
    /// Human-readable name, at most [`MAX_OUTLET_NAME_BYTES`] UTF-8 bytes.
    pub name: String,
    /// Operator-authored description, committed by `description_hash`; at
    /// most [`MAX_OUTLET_DESCRIPTION_BYTES`] UTF-8 bytes.
    pub description: String,
    /// The identity accountable for the outlet.
    pub operator_did: DID,
    /// The input, output and aggregate JSON Schemas.
    pub schema: OutletSchema,
    /// SHA-256 of the outlet's implementation artifact.
    pub implementation_hash: [u8; 32],
    /// Known input-output pairs, at most [`MAX_OUTLET_TEST_VECTORS`].
    pub test_vectors: Vec<OutletTestVector>,
    /// Per-invocation cost, absent for a free outlet.
    pub cost: Option<OutletCost>,
    /// The wire-time message catalog (§5.4.1, §5.4.4).
    pub message_catalog: Vec<MessageTemplate>,
    /// Unix seconds of registration, operator-declared.
    pub registered_at: u64,
}

impl OutletRegistrationTerms {
    /// `terms` with `declared_capabilities` sorted into §5.4.1's order, after
    /// [`Self::check`]. A caller lists the capabilities in any order; a
    /// repeated entry is refused, not dropped.
    ///
    /// # Errors
    ///
    /// The [`RegistrationError`] of the first bound `terms` breaks, and
    /// [`RegistrationError::CapabilitiesOrder`] naming a repeated capability.
    pub fn try_new(mut terms: Self) -> Result<Self, RegistrationError> {
        terms
            .declared_capabilities
            .sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        terms.check()?;
        Ok(terms)
    }

    /// Every bound §5.4.1 and §5.4.2 set on the terms, in this order:
    ///
    /// 1. the bounds a header carries the fields of, `check_carried`:
    ///    `outlet_id`'s grammar, `name`'s length, the declared capabilities,
    ///    the cost's size and the §5.4.2 Query cost floor;
    /// 2. `description` at most [`MAX_OUTLET_DESCRIPTION_BYTES`];
    /// 3. the input and output schemas each at most
    ///    [`MAX_OUTLET_SCHEMA_BYTES`] of JSON text, and a present aggregate
    ///    schema a JSON object of at most as many;
    /// 4. at most [`MAX_OUTLET_TEST_VECTORS`] test vectors, each description
    ///    at most [`MAX_OUTLET_DESCRIPTION_BYTES`], and its `input` and its
    ///    `expected_output` each at most
    ///    [`MAX_OUTLET_TEST_VECTOR_VALUE_BYTES`] of JSON text;
    /// 5. each catalog entry's key length and grammar and template length, at
    ///    most [`CATALOG_MAX_ENTRIES`] entries, and unique keys.
    ///
    /// `reads_context` needs no check here: [`ContextReadAreas`] admits no
    /// other value. `operator_did` and a cost's `payee` are not checked as
    /// identifiers here.
    ///
    /// # Errors
    ///
    /// The [`RegistrationError`] of the first bound broken.
    pub fn check(&self) -> Result<(), RegistrationError> {
        check_carried(
            &self.outlet_id,
            self.kind,
            &self.declared_capabilities,
            &self.name,
            self.cost.as_ref(),
        )?;
        if self.description.len() > MAX_OUTLET_DESCRIPTION_BYTES {
            return Err(RegistrationError::DescriptionTooLong {
                actual: self.description.len(),
            });
        }
        check_schema_size(OutletSchemaPart::Input, &self.schema.input_schema)?;
        check_schema_size(OutletSchemaPart::Output, &self.schema.output_schema)?;
        if let Some(aggregate) = &self.schema.aggregate_schema {
            if !aggregate.is_object() {
                return Err(RegistrationError::AggregateSchema);
            }
            check_schema_size(OutletSchemaPart::Aggregate, aggregate)?;
        }
        if self.test_vectors.len() > MAX_OUTLET_TEST_VECTORS {
            return Err(RegistrationError::TooManyTestVectors {
                actual: self.test_vectors.len(),
            });
        }
        for (index, vector) in self.test_vectors.iter().enumerate() {
            if vector.description.len() > MAX_OUTLET_DESCRIPTION_BYTES {
                return Err(RegistrationError::TestVectorDescriptionTooLong {
                    index,
                    actual: vector.description.len(),
                });
            }
            for (part, value) in [
                (OutletTestVectorPart::Input, &vector.input),
                (
                    OutletTestVectorPart::ExpectedOutput,
                    &vector.expected_output,
                ),
            ] {
                if !json_text_within(value, MAX_OUTLET_TEST_VECTOR_VALUE_BYTES) {
                    return Err(RegistrationError::TestVectorValueTooLarge { index, part });
                }
            }
        }
        check_catalog(&self.message_catalog)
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
}

/// The §5.4.1 and §5.4.2 bounds on the fields a registration header carries
/// whole: `outlet_id` matches `^[a-z0-9_-]{1,128}$`, `name` is at most
/// [`MAX_OUTLET_NAME_BYTES`], `declared_capabilities` meets
/// [`check_capabilities`], `cost`'s `MessagePack` form is at most
/// [`MAX_OUTLET_COST_BYTES`], and a Query's cost is absent or zero with no
/// `cost_formula`. The terms check and the header decoder both run it.
pub(super) fn check_carried(
    outlet_id: &str,
    kind: OutletKind,
    declared_capabilities: &[String],
    name: &str,
    cost: Option<&OutletCost>,
) -> Result<(), RegistrationError> {
    if !is_outlet_id(outlet_id) {
        return Err(RegistrationError::OutletId {
            outlet_id: outlet_id.to_owned(),
        });
    }
    if RESERVED_OUTLET_IDS.contains(&outlet_id) {
        return Err(RegistrationError::ReservedOutletId {
            outlet_id: outlet_id.to_owned(),
        });
    }
    if name.len() > MAX_OUTLET_NAME_BYTES {
        return Err(RegistrationError::NameTooLong { actual: name.len() });
    }
    check_capabilities(declared_capabilities)?;
    if let Some(cost) = cost {
        let actual = super::hash::cost_messagepack(cost).len();
        if actual > MAX_OUTLET_COST_BYTES {
            return Err(RegistrationError::CostTooLarge { actual });
        }
    }
    check_query_cost_floor(outlet_id, kind, cost)
}

/// The §5.4.2 Query cost floor: a Query outlet's cost is absent, or has a
/// zero amount and no `cost_formula`.
fn check_query_cost_floor(
    outlet_id: &str,
    kind: OutletKind,
    cost: Option<&OutletCost>,
) -> Result<(), RegistrationError> {
    let Some(cost) = cost.filter(|_| kind == OutletKind::Query) else {
        return Ok(());
    };
    if cost.amount.0 > 0 {
        return Err(RegistrationError::QueryCostViolation {
            reason: format!(
                "Query outlet \"{outlet_id}\" declares positive cost.amount = {} \
                 (§5.4.2 requires cost == None || cost.amount == 0)",
                cost.amount
            ),
        });
    }
    if cost.cost_formula.is_some() {
        return Err(RegistrationError::QueryCostViolation {
            reason: format!(
                "Query outlet \"{outlet_id}\" declares cost.cost_formula \
                 (§5.4.2 forbids dynamic pricing on Query outlets)"
            ),
        });
    }
    Ok(())
}

/// `schema`'s JSON text is at most [`MAX_OUTLET_SCHEMA_BYTES`].
fn check_schema_size(
    part: OutletSchemaPart,
    schema: &serde_json::Value,
) -> Result<(), RegistrationError> {
    if json_text_within(schema, MAX_OUTLET_SCHEMA_BYTES) {
        Ok(())
    } else {
        Err(RegistrationError::SchemaTooLarge { part })
    }
}

/// Whether `value`'s JSON text is at most `limit` bytes. The count stops at
/// the first byte past `limit`, so a large value costs no more than the
/// bound to refuse.
fn json_text_within(value: &serde_json::Value, limit: usize) -> bool {
    // Writing a `Value` fails only when the writer refuses a byte: `Value`
    // holds only string keys and finite numbers, so `serde_json` has no other
    // error to report, and the counter refuses only past the bound.
    serde_json::to_writer(&mut BoundedCount { count: 0, limit }, value).is_ok()
}

/// A writer that counts bytes and refuses the first past `limit`.
struct BoundedCount {
    count: usize,
    limit: usize,
}

impl io::Write for BoundedCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.count = self.count.saturating_add(bytes.len());
        if self.count > self.limit {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// §5.4.1's bounds on `message_catalog`: each entry's key grammar and
/// template length, at most [`CATALOG_MAX_ENTRIES`] entries, unique keys.
fn check_catalog(catalog: &[MessageTemplate]) -> Result<(), RegistrationError> {
    if catalog.len() > CATALOG_MAX_ENTRIES {
        return Err(RegistrationError::CatalogTooLarge {
            actual: catalog.len(),
        });
    }
    let mut seen = HashSet::with_capacity(catalog.len());
    for entry in catalog {
        validate_key(&entry.key)?;
        validate_template(&entry.template)?;
        if !seen.insert(entry.key.as_str()) {
            return Err(RegistrationError::DuplicateCatalogKey {
                key: entry.key.clone(),
            });
        }
    }
    Ok(())
}

/// §5.4.1's bounds on `declared_capabilities`: each a canonical §5.3.1 name,
/// strictly ascending by UTF-8 bytes, and the `MessagePack` form at most
/// [`MAX_OUTLET_CAPABILITIES_BYTES`].
pub(super) fn check_capabilities(capabilities: &[String]) -> Result<(), RegistrationError> {
    let mut previous: Option<&str> = None;
    for name in capabilities {
        if canonical_capability(name).is_none() {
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

/// Whether a policy's `capabilities_any` condition (§5.4) holds.
///
/// It holds when some capability in `listed` and some in `declared` are
/// equal or one covers the other under the ceiling's relation
/// ([`Capability::covers`], §5.3.1). An entry that names no capability matches nothing; every constructor of a
/// policy and of the terms refuses such an entry before it reaches here.
#[must_use]
pub(crate) fn capability_lists_overlap(listed: &[String], declared: &[String]) -> bool {
    let declared: Vec<Capability> = declared.iter().filter_map(Capability::new).collect();
    listed.iter().filter_map(Capability::new).any(|listed| {
        declared
            .iter()
            .any(|declared| listed.covers(declared) || declared.covers(&listed))
    })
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
    /// The operator's chain lists the signing key `Compromised{from}` and
    /// the caller holds no first-seen record for the registration, so
    /// §9.7.1's log-anchored row gives no guarantee and the verifier refuses.
    #[error(
        "the operator's chain lists the signing key Compromised from position {from}, and no first-seen record admits it"
    )]
    CompromisedUnrecorded {
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// `signature` is not that key's composite signature over the V3
    /// preimage under `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
    #[error("the operator signature does not verify over the V3 preimage")]
    Signature,
    /// The operator's signature could not be made.
    #[error("the operator signature could not be made: {0}")]
    Signing(String),
}

/// Checked terms, the context they are offered in and the operator's
/// `key_state_head`, waiting for the operator's signature over
/// [`Self::preimage`] (§5.4.1).
///
/// [`Self::new`] runs [`OutletRegistrationTerms::try_new`], so no operator
/// signs terms a decoder would refuse. The operator's `#active` composite key
/// signs [`Self::preimage`] whole under `SCP-ACTIVE-SIGNATURE-V1`
/// (`09-security-model.md` §9.5): [`Self::sign`] does it with a key in
/// memory, and a key held in custody signs the preimage where it lives, after
/// which [`Self::with_signature`] attaches the signature. `scp-protocol` is
/// synchronous and custody signs asynchronously, so the two steps are
/// separate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedOutletRegistration {
    terms: OutletRegistrationTerms,
    context_term: [u8; 32],
    key_state_head: [u8; 32],
}

#[cfg(any(test, feature = "testing"))]
impl OutletRegistrationTerms {
    /// The header of these terms at a zero `key_state_head` with an all-zero
    /// `signature_digest`, for a fixture that needs header bytes and verifies
    /// no signature. Compiled only under `test` or the `testing` feature.
    #[must_use]
    pub fn header_for_test(&self) -> super::header::OutletRegistrationHeader {
        super::header::OutletRegistrationHeader::of_terms(self, [0; 32], [0; 32])
    }
}

impl UnsignedOutletRegistration {
    /// `terms` canonicalized and checked, to be signed for `context` at
    /// `key_state_head`, the operator's key-state position (§5.4.1, §9.7.1).
    ///
    /// # Errors
    ///
    /// The [`RegistrationError`] [`OutletRegistrationTerms::try_new`]
    /// returns.
    pub fn new(
        terms: OutletRegistrationTerms,
        context: &OutletContext,
        key_state_head: [u8; 32],
    ) -> Result<Self, RegistrationError> {
        Ok(Self {
            terms: OutletRegistrationTerms::try_new(terms)?,
            context_term: context.term(),
            key_state_head,
        })
    }

    /// The canonicalized terms.
    #[must_use]
    pub const fn terms(&self) -> &OutletRegistrationTerms {
        &self.terms
    }

    /// The V3 preimage (§5.4.1), the message the operator's `#active` key
    /// signs whole (`09-security-model.md` §9.5).
    #[must_use]
    pub fn preimage(&self) -> Vec<u8> {
        outlet_registration_v3_preimage(&self.terms, &self.context_term, &self.key_state_head)
    }

    /// The V3 digest, SHA-256 of [`Self::preimage`]: the name of the signed
    /// structure, not the signed message (§9.5).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        outlet_registration_v3_digest(&self.terms, &self.context_term, &self.key_state_head)
    }

    /// Signs [`Self::preimage`] with `key`, the operator's `#active` key at
    /// `key_state_head`, under `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
    ///
    /// # Errors
    ///
    /// [`OutletSignatureError::Signing`] when signing fails.
    pub fn sign(
        self,
        key: &CompositeSigningKey,
    ) -> Result<OutletRegistration, OutletSignatureError> {
        let signature = key
            .sign(&self.preimage(), SignatureContext::Active)
            .map_err(|e| OutletSignatureError::Signing(e.to_string()))
            .and_then(|signature| {
                ScpSignature::from_composite(&signature)
                    .map_err(|e| OutletSignatureError::Signing(e.to_string()))
            })?;
        Ok(self.with_signature(signature))
    }

    /// The registration with `signature`, the operator's signature over
    /// [`Self::preimage`] made where its key lives. Whether it holds is
    /// [`verify_outlet_registration_signature`]'s to decide, as for a decoded
    /// registration.
    #[must_use]
    pub fn with_signature(self, signature: ScpSignature) -> OutletRegistration {
        OutletRegistration {
            terms: self.terms,
            key_state_head: self.key_state_head,
            signature,
        }
    }
}

/// A signed outlet registration (§5.4.1): the terms, the operator's
/// `key_state_head` and its composite `signature` over the V3 preimage.
///
/// [`UnsignedOutletRegistration`] and the decoder are the only constructors,
/// so every value's terms meet every bound of §5.4.1 and carry a 4,732-byte
/// signature field and a 32-byte head. Neither proves the signature: a decoded
/// signature is as stored and an attached one as the signer returned it, and
/// [`verify_outlet_registration_signature`] decides whether it holds. The
/// wire form is flat, as §5.4.1 lists the fields.
///
/// No code outside this module writes the fields, so no caller pairs terms
/// that skipped the checks with a signature:
///
/// ```compile_fail,E0451
/// use scp_crypto::signature_field::ScpSignature;
/// use scp_protocol::context::outlets::{OutletRegistration, OutletRegistrationTerms};
/// fn forge(terms: OutletRegistrationTerms, signature: ScpSignature) -> OutletRegistration {
///     OutletRegistration { terms, key_state_head: [0; 32], signature }
/// }
/// ```
///
/// The positive control reads them:
///
/// ```
/// use scp_crypto::signature_field::ScpSignature;
/// use scp_protocol::context::outlets::{OutletRegistration, OutletRegistrationTerms};
/// fn read(registration: &OutletRegistration) -> (&OutletRegistrationTerms, &ScpSignature) {
///     (registration.terms(), registration.signature())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "SignedRegistrationWire", try_from = "SignedRegistrationWire")]
pub struct OutletRegistration {
    terms: OutletRegistrationTerms,
    key_state_head: [u8; 32],
    signature: ScpSignature,
}

impl OutletRegistration {
    /// The signed terms.
    #[must_use]
    pub const fn terms(&self) -> &OutletRegistrationTerms {
        &self.terms
    }

    /// The operator's key-state position when it signed (§9.7.1).
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// The operator's composite signature over [`Self::preimage`].
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
        &self.signature
    }

    /// The V3 preimage the operator signed if it signed for `context`: the
    /// terms under `context`'s term at `key_state_head` (§5.4.1).
    #[must_use]
    pub fn preimage(&self, context: &OutletContext) -> Vec<u8> {
        outlet_registration_v3_preimage(&self.terms, &context.term(), &self.key_state_head)
    }

    /// The V3 digest, SHA-256 of [`Self::preimage`] (§5.4.1).
    #[must_use]
    pub fn digest(&self, context: &OutletContext) -> [u8; 32] {
        outlet_registration_v3_digest(&self.terms, &context.term(), &self.key_state_head)
    }
}

/// A registration whose operator signature
/// [`verify_outlet_registration_signature`] verified as log-anchored evidence
/// (§5.4, §9.7.1).
///
/// That function is its only constructor and it derives no `Deserialize`, so
/// a decoded or attached registration cannot stand in for a verified one:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::outlets::{OutletRegistration, VerifiedOutletRegistration};
/// fn forge(registration: OutletRegistration) -> VerifiedOutletRegistration {
///     VerifiedOutletRegistration { registration, context_term: [0; 32] }
/// }
/// ```
///
/// The positive control reads it:
///
/// ```
/// use scp_protocol::context::outlets::{OutletRegistration, VerifiedOutletRegistration};
/// fn read(verified: &VerifiedOutletRegistration) -> &OutletRegistration {
///     verified.registration()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOutletRegistration {
    registration: OutletRegistration,
    context_term: [u8; 32],
}

impl VerifiedOutletRegistration {
    /// The verified registration.
    #[must_use]
    pub const fn registration(&self) -> &OutletRegistration {
        &self.registration
    }

    /// The verified registration, by value.
    #[must_use]
    pub fn into_registration(self) -> OutletRegistration {
        self.registration
    }

    /// The term of the context the signature verified for
    /// ([`OutletContext::term`]). A context installs the registration only
    /// when this equals its own context's term (§5.4.1, "Signature scope").
    #[must_use]
    pub const fn context_term(&self) -> &[u8; 32] {
        &self.context_term
    }
}

/// Verifies `registration`'s operator signature as log-anchored evidence
/// (§5.4, §9.7.1) for `context`, the verifier's own context, and returns it
/// as a [`VerifiedOutletRegistration`].
///
/// The preimage covers `context`'s term, so a registration signed for another
/// context fails with [`OutletSignatureError::Signature`]. The key is the `#active` key `Current` in `operator`, the operator's
/// resolved key state, at the registration's `key_state_head`. A key the
/// operator's chain now lists `Superseded` or `Retired` keeps the signature
/// valid, because the key is read at `key_state_head`. A key the chain lists
/// `Compromised` verifies only when `first_seen` is [`FirstSeen::Recorded`],
/// §9.7.1's sole acceptance condition for such a key.
///
/// # Errors
///
/// [`OutletSignatureError`] names the first check that failed, in the order
/// operator identifier, operator key, first-seen, signature.
pub fn verify_outlet_registration_signature(
    registration: OutletRegistration,
    context: &OutletContext,
    operator: &ResolvedState,
    now: SystemTime,
    first_seen: FirstSeen,
) -> Result<VerifiedOutletRegistration, OutletSignatureError> {
    let operator_did = registration.terms.operator_did.0.as_str();
    let identifier: Identifier =
        operator_did
            .parse()
            .map_err(|_| OutletSignatureError::OperatorIdentifier {
                operator: operator_did.to_owned(),
            })?;
    let key = match (
        FreshState::check(operator, now)
            .and_then(|fresh| active_at(&fresh, &identifier, &registration.key_state_head))?,
        first_seen,
    ) {
        (
            AnchoredKey::Uncompromised(key) | AnchoredKey::Compromised { key, .. },
            FirstSeen::Recorded,
        )
        | (AnchoredKey::Uncompromised(key), FirstSeen::Unrecorded) => key,
        (AnchoredKey::Compromised { from, .. }, FirstSeen::Unrecorded) => {
            return Err(OutletSignatureError::CompromisedUnrecorded { from });
        }
    };
    let context_term = context.term();
    let preimage = SignedPreimage::from_preimage_bytes(outlet_registration_v3_preimage(
        &registration.terms,
        &context_term,
        &registration.key_state_head,
    ));
    if !verifies(&key, &preimage, &registration.signature) {
        return Err(OutletSignatureError::Signature);
    }
    Ok(VerifiedOutletRegistration {
        registration,
        context_term,
    })
}

/// The flat wire form of [`OutletRegistration`], §5.4.1's field order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    signature: ScpSignature,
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

    /// The decoder runs [`OutletRegistrationTerms::check`], not `try_new`:
    /// signed bytes are refused when out of order, never reordered.
    fn try_from(wire: SignedRegistrationWire) -> Result<Self, RegistrationError> {
        let terms = OutletRegistrationTerms {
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
        };
        terms.check()?;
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
            crate::context::params::ContextMode::Encrypted,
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

    /// `try_new` sorts the capabilities a caller lists in any order; a
    /// struct literal that reaches `register_outlet` unsorted is refused, as
    /// a decoder refuses unsorted bytes.
    #[test]
    fn declared_capabilities_out_of_order_are_sorted_by_try_new_and_refused_by_register_outlet() {
        let mut descending = terms(Vec::new());
        descending.declared_capabilities =
            vec!["outlet:call:*".to_owned(), "messages:read".to_owned()];
        assert_eq!(
            OutletRegistrationTerms::try_new(descending.clone())
                .unwrap()
                .declared_capabilities,
            vec!["messages:read".to_owned(), "outlet:call:*".to_owned()]
        );
        assert_eq!(
            descending.check(),
            Err(RegistrationError::CapabilitiesOrder {
                name: "messages:read".to_owned(),
            })
        );
        let (roles, admin) = admin_roles();
        let mut registry = OutletRegistry::new();
        let err = register_outlet(&mut registry, &roles, descending, admin).unwrap_err();
        assert_eq!(
            err.to_string(),
            OutletError::from(RegistrationError::CapabilitiesOrder {
                name: "messages:read".to_owned(),
            })
            .to_string()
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

    /// A custom capability is declared in its §5.3.1.1 colon form, the form
    /// `Capability::name` writes.
    #[test]
    fn a_custom_declared_capability_in_its_colon_form_is_accepted() {
        let mut custom = terms(Vec::new());
        custom.declared_capabilities = vec!["payments:read".to_owned()];
        assert_eq!(
            OutletRegistrationTerms::try_new(custom)
                .unwrap()
                .declared_capabilities,
            ["payments:read".to_owned()]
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

    /// A name a ceiling refuses is no declared capability (§5.3.1.1): the
    /// log form `custom:{name}` of a custom capability, including ones that
    /// spell the built-in `outlet:call:*` or `messages:read`, and a custom
    /// name holding a control or HTML-special character.
    #[test]
    fn a_declared_capability_a_ceiling_refuses_is_refused() {
        for name in [
            "custom:payments:read",
            "custom:outlet_call:*",
            "custom:messages:read",
            "pay\nments:read",
            "pay<b>:read",
        ] {
            let mut refused = terms(Vec::new());
            refused.declared_capabilities = vec![name.to_owned()];
            refused_both_ways(
                refused,
                &RegistrationError::CapabilityName {
                    name: name.to_owned(),
                },
            );
        }
    }

    #[test]
    fn declared_capabilities_over_2048_bytes_are_refused_and_2048_accepted() {
        // Each `p:<6 digits>` name is 8 bytes, 9 with its fixstr header; 16
        // or more entries take the 3-byte array 16 header.
        let names = |count: usize, last_len: usize| -> Vec<String> {
            let mut names: Vec<String> = (0..count - 1).map(|i| format!("p:{i:06}")).collect();
            names.push(format!("p:{}", "z".repeat(last_len - 2)));
            names
        };
        // 3 + 226 * 9 = 2037; the last entry, 11 bytes with its header, ends at 2048.
        let mut at_bound = terms(Vec::new());
        at_bound.declared_capabilities = names(227, 10);
        assert_eq!(
            super::super::hash::capabilities_messagepack(&at_bound.declared_capabilities).len(),
            2048
        );
        OutletRegistrationTerms::try_new(at_bound).unwrap();

        let mut over = terms(Vec::new());
        over.declared_capabilities = names(227, 11);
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
    use crate::context::outlets::HeldGenesisOutletTerm;
    use crate::context::outlets::OutletRegistrationHeader;
    use crate::context::outlets::OutletRegistry;
    use crate::context::outlets::hash::{
        capabilities_hash, catalog_hash, cost_messagepack, description_hash,
        outlet_registration_v3_preimage, schema_hash,
    };
    use crate::context::outlets::registry::register_outlet;
    use crate::context::roles::{Capability, CapabilityCeiling, ContextRoleState};
    use crate::context::submission::HeldGenesis;
    use crate::crypto::forgeries::{Forgery, sign_active};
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

    /// The term of the context these tests' registrations are signed for.
    const TERM: [u8; 32] = [0x42; 32];

    /// The context after genesis whose `genesis_hash` is [`TERM`].
    const CONTEXT: OutletContext = OutletContext::Committed(HeldGenesis::for_testing(TERM));

    fn sign(terms: OutletRegistrationTerms, operator: &Identity) -> OutletRegistration {
        UnsignedOutletRegistration::new(terms, &CONTEXT, operator.head)
            .unwrap()
            .sign(&key(1).unwrap())
            .unwrap()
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
            signature: registration.signature.clone(),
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
        buf.extend_from_slice(&TERM);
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

    /// [`verify_outlet_registration_signature`] for a caller with no
    /// first-seen record, as a member checking a registration live is.
    fn verify(
        registration: &OutletRegistration,
        operator: &Identity,
    ) -> Result<VerifiedOutletRegistration, OutletSignatureError> {
        verify_outlet_registration_signature(
            registration.clone(),
            &CONTEXT,
            &operator.resolved().unwrap(),
            SystemTime::now(),
            FirstSeen::Unrecorded,
        )
    }

    fn signature_refused(registration: &OutletRegistration, operator: &Identity) {
        assert_eq!(
            verify(registration, operator),
            Err(OutletSignatureError::Signature)
        );
    }

    #[test]
    fn the_v3_preimage_is_section_5_4_1s_concatenation() -> TestResult {
        let op = operator()?;
        let terms = terms(&op);
        let want = hand_preimage(&terms, &op.head);
        assert_eq!(
            outlet_registration_v3_preimage(&terms, &TERM, &op.head),
            want
        );
        assert_eq!(
            outlet_registration_v3_digest(&terms, &TERM, &op.head),
            sha(&want)
        );
        let registration = sign(terms, &op);
        assert_eq!(registration.digest(&CONTEXT), sha(&want));
        Ok(())
    }

    #[test]
    fn a_signed_registration_verifies_under_the_operators_key_at_its_head() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        assert_eq!(registration.key_state_head(), &op.head);
        verify(&registration, &op)?;
        scp_crypto::composite::verify(
            &key(1)?.public_key(),
            &hand_preimage(registration.terms(), &op.head),
            scp_crypto::SignatureContext::Active,
            registration.signature().signature(),
        )?;
        Ok(())
    }

    /// PQ-014 criterion 1: the operator's signature over the V3 digest, the
    /// preimage's SHA-256, is refused (`09-security-model.md` §9.5).
    #[test]
    fn a_registration_signed_over_the_digest_is_refused() -> TestResult {
        forgery_refused(Forgery::OverDigest)
    }

    /// The operator's signature under `SCP-HOST-SIGNATURE-V1` is refused.
    #[test]
    fn a_registration_signed_under_another_context_is_refused() -> TestResult {
        forgery_refused(Forgery::OtherContext)
    }

    /// A signature whose P-384 part alone verifies is refused.
    #[test]
    fn a_registration_whose_p384_part_alone_verifies_is_refused() -> TestResult {
        forgery_refused(Forgery::P384Only)
    }

    /// The operator's `forgery` over the V3 preimage is refused, where its
    /// genuine signature verifies.
    fn forgery_refused(forgery: Forgery) -> TestResult {
        let op = operator()?;
        let unsigned = UnsignedOutletRegistration::new(terms(&op), &CONTEXT, op.head)?;
        let preimage = unsigned.preimage();
        let genuine = unsigned
            .clone()
            .with_signature(sign_active(&key(1)?, &preimage)?);
        verify(&genuine, &op)?;
        let forged = unsigned.with_signature(forgery.sign(
            &key(1)?,
            &preimage,
            scp_crypto::SignatureContext::Active,
        )?);
        signature_refused(&forged, &op);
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
            outlet_registration_v3_preimage(&edited, &TERM, &op.head),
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
            outlet_registration_v3_preimage(&edited, &TERM, &op.head),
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
            outlet_registration_v3_preimage(&base, &TERM, &op.head),
            outlet_registration_v3_preimage(&edited, &TERM, &op.head)
        );
        Ok(())
    }

    #[test]
    fn a_flipped_read_bit_changes_the_preimage_and_fails_the_signature() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let mut edited = registration.terms().clone();
        edited.reads_context = ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP);
        let preimage = outlet_registration_v3_preimage(&edited, &TERM, &op.head);
        let offset = b"SCP-OUTLET-REGISTRATION-V3:".len() + 32 + 4 + b"search".len() + 1;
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
            outlet_registration_v3_preimage(&edited, &TERM, &op.head),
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
        let v2_signature = sign_active(&key(1)?, &v2)?;
        let registration = OutletRegistration {
            terms,
            key_state_head: op.head,
            signature: v2_signature,
        };
        signature_refused(&registration, &op);
        Ok(())
    }

    /// Terms operated by `operator` with every optional field set and every
    /// list holding more than one entry.
    fn full_terms(op: &Identity) -> TestResult<OutletRegistrationTerms> {
        let mut full = terms(op);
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
        Ok(OutletRegistrationTerms::try_new(full)?)
    }

    #[test]
    fn terms_round_trip_through_messagepack_with_every_field_set() -> TestResult {
        let op = operator()?;
        let full = full_terms(&op)?;
        let bytes = rmp_serde::to_vec(&full)?;
        let decoded: OutletRegistrationTerms = rmp_serde::from_slice(&bytes)?;
        assert_eq!(decoded, full);
        assert_eq!(
            outlet_registration_v3_preimage(&decoded, &TERM, &op.head),
            outlet_registration_v3_preimage(&full, &TERM, &op.head)
        );
        Ok(())
    }

    #[test]
    fn a_signed_registration_round_trips_through_jcs_with_a_stable_preimage() -> TestResult {
        let op = operator()?;
        let full = full_terms(&op)?;
        assert_ne!(full.test_vectors, [] as [OutletTestVector; 0]);
        assert!(full.schema.aggregate_schema.is_some());
        assert!(
            full.cost
                .as_ref()
                .is_some_and(|cost| cost.cost_formula.is_some())
        );
        let registration = sign(full, &op);
        let jcs = crate::jcs::to_vec(&registration, crate::jcs::IntegerBound::Exact)?;
        let decoded: OutletRegistration = serde_json::from_slice(&jcs)?;
        assert_eq!(decoded, registration);
        assert_eq!(
            crate::jcs::to_vec(&decoded, crate::jcs::IntegerBound::Exact)?,
            jcs
        );
        assert_eq!(
            decoded.digest(&CONTEXT),
            sha(&outlet_registration_v3_preimage(
                registration.terms(),
                &TERM,
                &op.head
            ))
        );
        verify(&decoded, &op)?;
        let plain = sign(terms(&op), &op);
        assert_eq!(
            plain.digest(&CONTEXT),
            sha(&hand_preimage(plain.terms(), &op.head))
        );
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
        verify(&registration, &rotated)?;
        Ok(())
    }

    /// §9.7.1's first-seen test: a key the operator's chain lists
    /// `Compromised` after the operator signed verifies the registration only
    /// for a caller that recorded first-seen for it, and the signature is
    /// still checked for that caller.
    #[test]
    fn a_later_compromised_key_needs_a_first_seen_record() -> TestResult {
        let op = operator()?;
        let (terms, head) = (terms(&op), op.head);
        let registration = sign(terms.clone(), &op);
        let state = op
            .rotate_dropping(4, scp_did::KeyCondition::Compromised)?
            .rotate(5)?
            .resolved()?;
        assert_eq!(
            verify_outlet_registration_signature(
                registration.clone(),
                &CONTEXT,
                &state,
                SystemTime::now(),
                FirstSeen::Unrecorded,
            ),
            Err(OutletSignatureError::CompromisedUnrecorded { from: 1 })
        );
        let verified = verify_outlet_registration_signature(
            registration.clone(),
            &CONTEXT,
            &state,
            SystemTime::now(),
            FirstSeen::Recorded,
        )?;
        assert_eq!(verified.registration(), &registration);
        assert_eq!(verified.into_registration(), registration);
        let forged = UnsignedOutletRegistration::new(terms, &CONTEXT, head)?.sign(&key(9)?)?;
        assert_eq!(
            verify_outlet_registration_signature(
                forged,
                &CONTEXT,
                &state,
                SystemTime::now(),
                FirstSeen::Recorded
            ),
            Err(OutletSignatureError::Signature)
        );
        Ok(())
    }

    /// The receiver supplies its own context's term, so a registration
    /// signed for one context fails the signature check in every other,
    /// after genesis and as a genesis outlet alike (§5.4.1, ADR-066 decision
    /// 42).
    #[test]
    fn a_registration_signed_for_another_context_is_refused() -> TestResult {
        let op = operator()?;
        let registration = sign(terms(&op), &op);
        let state = op.resolved()?;
        for other in [
            OutletContext::Committed(HeldGenesis::for_testing([0x43; 32])),
            OutletContext::Genesis(HeldGenesisOutletTerm::for_testing([0x01; 32], [0x02; 32])),
        ] {
            assert_ne!(registration.digest(&other), registration.digest(&CONTEXT));
            assert_eq!(
                verify_outlet_registration_signature(
                    registration.clone(),
                    &other,
                    &state,
                    SystemTime::now(),
                    FirstSeen::Unrecorded,
                ),
                Err(OutletSignatureError::Signature)
            );
        }
        verify(&registration, &op)?;
        Ok(())
    }

    /// A verified registration reports the term of the context it verified
    /// for, after genesis and as a genesis outlet, so an installer can refuse
    /// one verified for another context.
    #[test]
    fn a_verified_registration_reports_the_term_it_verified_for() -> TestResult {
        let op = operator()?;
        let state = op.resolved()?;
        let committed = verify(&sign(terms(&op), &op), &op)?;
        assert_eq!(committed.context_term(), &TERM);
        let genesis =
            OutletContext::Genesis(HeldGenesisOutletTerm::for_testing([0x01; 32], [0x02; 32]));
        let registration =
            UnsignedOutletRegistration::new(terms(&op), &genesis, op.head)?.sign(&key(1)?)?;
        let verified = verify_outlet_registration_signature(
            registration,
            &genesis,
            &state,
            SystemTime::now(),
            FirstSeen::Unrecorded,
        )?;
        assert_eq!(verified.context_term(), &genesis.term());
        assert_ne!(verified.context_term(), &TERM);
        Ok(())
    }

    /// The context term sits directly after the separator, 32 bytes wide.
    #[test]
    fn the_context_term_follows_the_separator() -> TestResult {
        let op = operator()?;
        let preimage = outlet_registration_v3_preimage(&terms(&op), &TERM, &op.head);
        let separator = b"SCP-OUTLET-REGISTRATION-V3:".len();
        assert_eq!(preimage[separator..separator + 32], TERM);
        let other = outlet_registration_v3_preimage(&terms(&op), &[0x43; 32], &op.head);
        assert_eq!(preimage.len(), other.len());
        assert_eq!(preimage[..separator], other[..separator]);
        assert_eq!(preimage[separator + 32..], other[separator + 32..]);
        Ok(())
    }

    #[test]
    fn a_signature_by_another_key_is_refused() -> TestResult {
        let op = operator()?;
        let registration =
            UnsignedOutletRegistration::new(terms(&op), &CONTEXT, op.head)?.sign(&key(9)?)?;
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
            verify(&registration, &op),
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
            verify(&registration, &other),
            Err(OutletSignatureError::OperatorKey(
                AnchoredKeyError::IdentityMismatch
            ))
        );
        Ok(())
    }

    #[test]
    fn a_head_off_the_operators_chain_is_refused() -> TestResult {
        let op = operator()?;
        let registration =
            UnsignedOutletRegistration::new(terms(&op), &CONTEXT, [0x55; 32])?.sign(&key(1)?)?;
        assert_eq!(
            verify(&registration, &op),
            Err(OutletSignatureError::OperatorKey(
                AnchoredKeyError::HeadNotOnChain
            ))
        );
        Ok(())
    }

    #[test]
    fn no_operator_is_asked_to_sign_terms_that_break_a_bound() -> TestResult {
        let op = operator()?;
        let mut terms = terms(&op);
        terms.kind = OutletKind::Query;
        assert!(matches!(
            UnsignedOutletRegistration::new(terms, &CONTEXT, op.head),
            Err(RegistrationError::QueryCostViolation { .. })
        ));
        Ok(())
    }

    /// A key in custody signs the preimage where it lives and the signature
    /// is attached: the registration carries the in-memory signer's terms and
    /// head, and it verifies. The unsigned registration's digest is the
    /// SHA-256 of its preimage, the bytes §5.4.1 lists.
    #[test]
    fn a_signature_made_elsewhere_over_the_preimage_attaches_and_verifies() -> TestResult {
        let op = operator()?;
        let unsigned = UnsignedOutletRegistration::new(terms(&op), &CONTEXT, op.head)?;
        assert_eq!(
            unsigned.preimage(),
            hand_preimage(unsigned.terms(), &op.head)
        );
        assert_eq!(unsigned.digest(), sha(&unsigned.preimage()));
        let signature = sign_active(&key(1)?, &unsigned.preimage())?;
        let attached = unsigned.clone().with_signature(signature);
        let in_memory = unsigned.sign(&key(1)?)?;
        assert_eq!(attached.terms(), in_memory.terms());
        assert_eq!(attached.key_state_head(), in_memory.key_state_head());
        verify(&attached, &op)?;
        verify(&in_memory, &op)?;
        Ok(())
    }

    #[test]
    fn the_unsigned_registration_sorts_the_capabilities_it_is_given() -> TestResult {
        let op = operator()?;
        let mut unsorted = terms(&op);
        unsorted.declared_capabilities =
            vec!["outlet:register".to_owned(), "messages:read".to_owned()];
        let unsigned = UnsignedOutletRegistration::new(unsorted, &CONTEXT, op.head)?;
        assert_eq!(
            unsigned.terms().declared_capabilities,
            vec!["messages:read".to_owned(), "outlet:register".to_owned()]
        );
        Ok(())
    }

    /// The verdicts of the three callers of the bounds on `terms`: the terms
    /// constructor, the signed-registration decoder, and the header decoder.
    fn bound_verdicts(terms: &OutletRegistrationTerms, op: &Identity) -> [Result<(), String>; 3] {
        let constructed = OutletRegistrationTerms::try_new(terms.clone())
            .map(|_| ())
            .map_err(|err| err.to_string());
        let registration = with_terms(&sign(self::terms(op), op), terms.clone());
        let json = serde_json::to_string(&registration).unwrap();
        let decoded = serde_json::from_str::<OutletRegistration>(&json)
            .map(|_| ())
            .map_err(|err| err.to_string());
        let header = OutletRegistrationHeader::decode(&registration.header().encode())
            .map(|_| ())
            .map_err(|err| err.to_string());
        [constructed, decoded, header]
    }

    /// A string of `len` bytes.
    fn text(len: usize) -> String {
        "a".repeat(len)
    }

    /// A schema whose JSON text is `len` bytes: `{"description":"…","type":
    /// "object"}`, 34 bytes around the description.
    fn schema_of(len: usize) -> serde_json::Value {
        serde_json::json!({"type": "object", "description": text(len - 34)})
    }

    /// `count` test vectors, the first with a description of `len` bytes.
    fn vectors(count: usize, len: usize) -> Vec<OutletTestVector> {
        (0..count)
            .map(|i| OutletTestVector {
                input: serde_json::json!({}),
                expected_output: serde_json::json!({}),
                description: if i == 0 { text(len) } else { "d".to_owned() },
            })
            .collect()
    }

    /// A test vector holding `input` and `expected_output`.
    fn vector_of(input: serde_json::Value, expected_output: serde_json::Value) -> OutletTestVector {
        OutletTestVector {
            input,
            expected_output,
            description: "d".to_owned(),
        }
    }

    /// A catalog key of `len` bytes, at least 196: three 64-byte segments
    /// and a fourth of the rest, the grammar's longest segment being 64.
    fn key_of(len: usize) -> String {
        let segment = text(64);
        format!("{segment}.{segment}.{segment}.{}", "b".repeat(len - 195))
    }

    /// A catalog entry keyed `key`.
    fn entry_keyed(key: String) -> MessageTemplate {
        MessageTemplate {
            key,
            template: "x".to_owned(),
        }
    }

    /// Every §5.4.1 bound the terms check holds, at the bound and one past
    /// it, through each caller: the constructor, the signed-registration
    /// decoder, and the header decoder. The header decoder refuses only the
    /// bounds on fields it carries whole.
    #[test]
    fn each_bound_admits_its_limit_and_refuses_one_past_it_through_every_caller() -> TestResult {
        type Edit = fn(&mut OutletRegistrationTerms);
        let query: Edit = |t| t.kind = OutletKind::Query;
        let rows: [(&str, Edit, Edit, RegistrationError, bool); 14] = [
            (
                "outlet_id length",
                |t| t.outlet_id = text(128),
                |t| t.outlet_id = text(129),
                RegistrationError::OutletId {
                    outlet_id: text(129),
                },
                true,
            ),
            (
                "outlet_id grammar",
                |t| t.outlet_id = "a-b_9".to_owned(),
                |t| t.outlet_id = "a.b".to_owned(),
                RegistrationError::OutletId {
                    outlet_id: "a.b".to_owned(),
                },
                true,
            ),
            (
                "reserved outlet_id",
                |t| t.outlet_id = "send_messages".to_owned(),
                |t| t.outlet_id = "send_message".to_owned(),
                RegistrationError::ReservedOutletId {
                    outlet_id: "send_message".to_owned(),
                },
                true,
            ),
            (
                "name",
                |t| t.name = text(256),
                |t| t.name = text(257),
                RegistrationError::NameTooLong { actual: 257 },
                true,
            ),
            (
                "description",
                |t| t.description = text(4096),
                |t| t.description = text(4097),
                RegistrationError::DescriptionTooLong { actual: 4097 },
                false,
            ),
            (
                "input schema",
                |t| t.schema.input_schema = schema_of(65_536),
                |t| t.schema.input_schema = schema_of(65_537),
                RegistrationError::SchemaTooLarge {
                    part: OutletSchemaPart::Input,
                },
                false,
            ),
            (
                "output schema",
                |t| t.schema.output_schema = schema_of(65_536),
                |t| t.schema.output_schema = schema_of(65_537),
                RegistrationError::SchemaTooLarge {
                    part: OutletSchemaPart::Output,
                },
                false,
            ),
            (
                "aggregate schema",
                |t| t.schema.aggregate_schema = Some(schema_of(65_536)),
                |t| t.schema.aggregate_schema = Some(schema_of(65_537)),
                RegistrationError::SchemaTooLarge {
                    part: OutletSchemaPart::Aggregate,
                },
                false,
            ),
            (
                "test vector input",
                |t| t.test_vectors = vec![vector_of(schema_of(65_536), serde_json::json!({}))],
                |t| t.test_vectors = vec![vector_of(schema_of(65_537), serde_json::json!({}))],
                RegistrationError::TestVectorValueTooLarge {
                    index: 0,
                    part: OutletTestVectorPart::Input,
                },
                false,
            ),
            (
                "test vector expected_output",
                |t| t.test_vectors = vec![vector_of(serde_json::json!({}), schema_of(65_536))],
                |t| t.test_vectors = vec![vector_of(serde_json::json!({}), schema_of(65_537))],
                RegistrationError::TestVectorValueTooLarge {
                    index: 0,
                    part: OutletTestVectorPart::ExpectedOutput,
                },
                false,
            ),
            (
                "catalog key length",
                |t| t.message_catalog = vec![entry_keyed(key_of(256))],
                |t| t.message_catalog = vec![entry_keyed(key_of(257))],
                RegistrationError::InvalidCatalogEntry(MessageTemplateError::KeyTooLong {
                    actual: 257,
                }),
                false,
            ),
            (
                "test vector count",
                |t| t.test_vectors = vectors(100, 1),
                |t| t.test_vectors = vectors(101, 1),
                RegistrationError::TooManyTestVectors { actual: 101 },
                false,
            ),
            (
                "test vector description",
                |t| t.test_vectors = vectors(1, 4096),
                |t| t.test_vectors = vectors(1, 4097),
                RegistrationError::TestVectorDescriptionTooLong {
                    index: 0,
                    actual: 4097,
                },
                false,
            ),
            (
                "Query cost floor",
                |t| t.cost = None,
                |t| t.cost.iter_mut().for_each(|cost| cost.amount = Amount(1)),
                RegistrationError::QueryCostViolation {
                    reason: "Query outlet \"search\" declares positive cost.amount = 1 \
                             (§5.4.2 requires cost == None || cost.amount == 0)"
                        .to_owned(),
                },
                true,
            ),
        ];
        let op = operator()?;
        for (name, at_bound, past_bound, expected, carried) in rows {
            let mut admitted = terms(&op);
            let mut refused = terms(&op);
            if name == "Query cost floor" {
                query(&mut admitted);
                query(&mut refused);
            }
            at_bound(&mut admitted);
            past_bound(&mut refused);
            for verdict in bound_verdicts(&admitted, &op) {
                assert_eq!(verdict, Ok(()), "{name} at its bound");
            }
            let [constructed, decoded, header] = bound_verdicts(&refused, &op);
            let expected = expected.to_string();
            assert_eq!(constructed, Err(expected.clone()), "{name} through try_new");
            assert!(
                decoded.as_ref().is_err_and(|err| err.contains(&expected)),
                "{name} through the decoder: {decoded:?}"
            );
            if carried {
                assert!(
                    header.as_ref().is_err_and(|err| err.contains(&expected)),
                    "{name} through the header decoder: {header:?}"
                );
            } else {
                assert_eq!(header, Ok(()), "{name}: the header carries a hash");
            }
        }
        Ok(())
    }

    /// A present aggregate schema is a JSON object; `null` and every other
    /// JSON value is refused, so `Some(null)` and `None` never share a
    /// `schema_hash`.
    #[test]
    fn an_aggregate_schema_that_is_no_object_is_refused() -> TestResult {
        let op = operator()?;
        for aggregate in [
            serde_json::Value::Null,
            serde_json::json!(1),
            serde_json::json!("object"),
            serde_json::json!([]),
        ] {
            let mut refused = terms(&op);
            refused.schema.aggregate_schema = Some(aggregate.clone());
            let [constructed, decoded, header] = bound_verdicts(&refused, &op);
            let expected = RegistrationError::AggregateSchema.to_string();
            assert_eq!(constructed, Err(expected.clone()), "{aggregate}");
            // JSON `null` decodes as an absent aggregate, so the decoder
            // never builds `Some(null)`.
            if !aggregate.is_null() {
                assert!(
                    decoded.as_ref().is_err_and(|err| err.contains(&expected)),
                    "{aggregate}: {decoded:?}"
                );
            }
            assert_eq!(header, Ok(()), "{aggregate}");
        }
        let mut admitted = terms(&op);
        admitted.schema.aggregate_schema = Some(serde_json::json!({}));
        assert_eq!(bound_verdicts(&admitted, &op), [Ok(()), Ok(()), Ok(())]);
        Ok(())
    }

    /// Every decoded type a signed registration carries refuses a field it
    /// does not define, so two byte strings never decode to one value.
    #[test]
    fn every_signed_type_refuses_an_unknown_field() -> TestResult {
        let op = operator()?;
        let mut full = terms(&op);
        full.schema = full.schema.with_aggregate_schema(serde_json::json!({}));
        full.test_vectors = vectors(1, 1);
        let registration = with_terms(&sign(terms(&op), &op), full);
        let value = serde_json::to_value(&registration)?;
        let paths: [&[&str]; 5] = [
            &[],
            &["schema"],
            &["cost"],
            &["message_catalog", "0"],
            &["test_vectors", "0"],
        ];
        for path in paths {
            let mut extended = value.clone();
            let mut node = &mut extended;
            for step in path {
                node = match step.parse::<usize>() {
                    Ok(index) => &mut node[index],
                    Err(_) => &mut node[*step],
                };
            }
            node["extra"] = serde_json::json!(0);
            assert!(
                serde_json::from_value::<OutletRegistration>(extended).is_err(),
                "{path:?}"
            );
        }
        assert!(serde_json::from_value::<OutletRegistration>(value).is_ok());
        let mut terms_value = serde_json::to_value(terms(&op))?;
        terms_value["extra"] = serde_json::json!(0);
        assert!(serde_json::from_value::<OutletRegistrationTerms>(terms_value).is_err());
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
            crate::context::params::ContextMode::Encrypted,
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
