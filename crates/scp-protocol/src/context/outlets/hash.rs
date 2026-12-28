//! The `SCP-OUTLET-REGISTRATION-V3:` preimage and the `MessagePack` form of
//! every term it hashes (SCP-OUT-040, spec §5.4.1).
//!
//! # Preimage layout (§5.4.1)
//!
//! ```text
//! SHA-256(
//!   "SCP-OUTLET-REGISTRATION-V3:"
//!   || context_term                    // 32 bytes, the receiver's (OutletContext)
//!   || BE32(len(outlet_id)) || outlet_id
//!   || kind_byte                       // 0x00 Query, 0x01 Action
//!   || reads_context_byte              // ContextReadAreas, 0x00..=0x0F
//!   || capabilities_hash               // SHA-256(MessagePack(declared_capabilities))
//!   || BE32(len(name)) || name
//!   || description_hash                // SHA-256(description_utf8_bytes)
//!   || BE32(len(operator_did)) || operator_did
//!   || schema_hash                     // SHA-256(MessagePack(schema))
//!   || implementation_hash             // 32 bytes
//!   || test_vectors_hash               // SHA-256(MessagePack(test_vectors))
//!   || cost_hash                       // SHA-256(MessagePack(cost)) or SHA-256(0x00)
//!   || catalog_hash                    // SHA-256(MessagePack(message_catalog))
//!   || registered_at_be                // BE64
//!   || key_state_head                  // 32 bytes, the operator's (§9.7.1)
//! )
//! ```
//!
//! # `MessagePack` form (§5.4.1, "The `MessagePack` form of each hashed term")
//!
//! This module writes every hashed term itself, so no hash depends on a
//! serializer's choices: each struct is an array of its fields in §5.4.1's
//! order (`MessageTemplate` `[key, template]`, `TestVector` `[input,
//! expected_output, description]`, `OutletCost` `[amount, currency, payee,
//! cost_formula]`, `schema` `[input, output, aggregate]`), an absent field is
//! nil, each header, integer and string takes its shortest form, `currency`
//! is `bin 8` of length 4, and a JSON value follows
//! [`json_value_messagepack`]. Every writer appends to a `Vec<u8>` and cannot
//! fail, so no hash has an error path to swallow.

use std::convert::Infallible;

use rmp::encode::{self, ByteBuf, ValueWriteError};
use sha2::{Digest, Sha256};

use super::message_catalog::{MessageTemplate, canonical_catalog_messagepack};
use super::registration::OutletRegistrationTerms;
use super::registry::{OutletCost, OutletSchema, OutletTestVector};
use crate::context::genesis::VerifiedGenesis;
use crate::context::submission::HeldGenesis;

/// The §9.18.2 separator of the V3 outlet-registration preimage (§5.4.1).
pub const OUTLET_REGISTRATION_V3_DOMAIN: &[u8] = b"SCP-OUTLET-REGISTRATION-V3:";

/// The §9.18.2 separator of a genesis outlet's context term (§5.4.1,
/// "Signature scope"): a hash domain, not a signature separator.
pub const OUTLET_GENESIS_CONTEXT_DOMAIN: &[u8] = b"SCP-OUTLET-GENESIS-CONTEXT-V1:";

/// The context an outlet registration is signed for, whose 32-byte term the
/// V3 preimage carries directly after its separator (§5.4.1, "Signature
/// scope"; ADR-066 decision 42).
///
/// The header does not carry the term: a receiver supplies its own
/// context's, so a header signed for another context fails the signature
/// check. A receiver chooses the variant by where the header's bytes came
/// from: [`Self::Genesis`] for bytes equal to an entry of the genesis
/// `ContextParams` `outlets`, and [`Self::Committed`] for every other header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletContext {
    /// A header a Commit after genesis carries: the term is the context's
    /// `genesis_hash` (§5.16.6).
    Committed(HeldGenesis),
    /// A genesis outlet, whose own signature `genesis_hash` commits: the term
    /// is [`HeldGenesisOutletTerm::term`].
    Genesis(HeldGenesisOutletTerm),
}

impl OutletContext {
    /// The 32-byte context term the V3 preimage carries.
    #[must_use]
    pub fn term(&self) -> [u8; 32] {
        match self {
            Self::Committed(genesis) => *genesis.genesis_hash(),
            Self::Genesis(genesis) => genesis.term(),
        }
    }
}

/// The two digests of a context's verified genesis record that a genesis
/// outlet's context term hashes (§5.4.1, "Signature scope"; ADR-066 decision
/// 42).
///
/// - `set_digest` is the genesis record's `set_digest` (§5.16.6).
/// - `rest_digest_0` is the genesis record's `rest_digest` computed with
///   `params_hash` replaced by SHA-256(`c_0`). `c_0` is the RFC 8785 form of
///   the genesis `ContextParams` with each `outlets` entry's
///   `signature_digest` replaced by 32 zero bytes
///   ([`super::OutletRegistrationHeader::encode_with_zeroed_signature_digest`]).
///
/// Its fields are private and its one production constructor is
/// [`HeldGenesisOutletTerm::from_verified`], which computes both digests
/// from a [`VerifiedGenesis`]'s own bytes, as [`HeldGenesis::from_verified`]
/// is [`HeldGenesis`]'s. A receiver therefore cannot take the two digests
/// from a peer or from the item that carried the header. Code outside this
/// crate cannot build the genesis variant from two byte arrays:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::outlets::{HeldGenesisOutletTerm, OutletContext};
/// fn forge(set_digest: [u8; 32], rest_digest_0: [u8; 32]) -> OutletContext {
///     OutletContext::Genesis(HeldGenesisOutletTerm { set_digest, rest_digest_0 })
/// }
/// ```
///
/// The positive control wraps a held value:
///
/// ```
/// use scp_protocol::context::outlets::{HeldGenesisOutletTerm, OutletContext};
/// fn wrap(held: HeldGenesisOutletTerm) -> OutletContext {
///     OutletContext::Genesis(held)
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeldGenesisOutletTerm {
    set_digest: [u8; 32],
    rest_digest_0: [u8; 32],
}

impl HeldGenesisOutletTerm {
    /// The genesis outlet term of a verified genesis record: its
    /// `set_digest`, and its `rest_digest` with `params_hash` replaced by
    /// `params_hash_0`, SHA-256(`c_0`) of the record's own `c` (§5.4.1
    /// "Signature scope").
    #[must_use]
    pub fn from_verified(genesis: &VerifiedGenesis) -> Self {
        let record = genesis.record();
        Self {
            set_digest: *record.set_digest().as_bytes(),
            rest_digest_0: record.rest_digest_with(&genesis.params().params_hash_0()),
        }
    }

    /// A held genesis outlet term for tests and fuzz targets.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn for_testing(set_digest: [u8; 32], rest_digest_0: [u8; 32]) -> Self {
        Self {
            set_digest,
            rest_digest_0,
        }
    }

    /// `SHA-256("SCP-OUTLET-GENESIS-CONTEXT-V1:" || set_digest ||
    /// rest_digest_0)`.
    #[must_use]
    pub fn term(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(OUTLET_GENESIS_CONTEXT_DOMAIN)
            .chain_update(self.set_digest)
            .chain_update(self.rest_digest_0)
            .finalize()
            .into()
    }
}

/// The 1-byte value whose SHA-256 is `cost_hash` when `cost` is absent.
const COST_ABSENT_SENTINEL: u8 = 0x00;

/// The V3 preimage of `terms` signed for the context whose term is
/// `context_term`, at the operator's `key_state_head` (§5.4.1): the bytes
/// whose SHA-256 the operator signs.
///
/// A variable-length field longer than `u32::MAX` bytes saturates its length
/// prefix (see `push_length_prefixed`); no such preimage matches a
/// signature, and the bounds of §5.4.1 keep every field far shorter.
#[must_use]
pub(crate) fn outlet_registration_v3_preimage(
    terms: &OutletRegistrationTerms,
    context_term: &[u8; 32],
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    v3_preimage_from_hashes(&V3Terms {
        context_term: *context_term,
        outlet_id: terms.outlet_id.as_bytes(),
        kind_byte: terms.kind.canonical_byte(),
        reads_context_byte: terms.reads_context.bits(),
        capabilities_hash: capabilities_hash(&terms.declared_capabilities),
        name: terms.name.as_bytes(),
        description_hash: description_hash(&terms.description),
        operator_did: terms.operator_did.as_bytes(),
        schema_hash: schema_hash(&terms.schema),
        implementation_hash: terms.implementation_hash,
        test_vectors_hash: test_vectors_hash(&terms.test_vectors),
        cost_hash: cost_hash(terms.cost.as_ref()),
        catalog_hash: catalog_hash(&terms.message_catalog),
        registered_at: terms.registered_at,
        key_state_head: *key_state_head,
    })
}

/// SHA-256 of [`outlet_registration_v3_preimage`], the V3 digest.
#[must_use]
pub(crate) fn outlet_registration_v3_digest(
    terms: &OutletRegistrationTerms,
    context_term: &[u8; 32],
    key_state_head: &[u8; 32],
) -> [u8; 32] {
    Sha256::digest(outlet_registration_v3_preimage(
        terms,
        context_term,
        key_state_head,
    ))
    .into()
}

/// Every term of the V3 preimage with each hash computed, the form a
/// registration header carries (§5.4.1 "Header and V3").
pub(crate) struct V3Terms<'a> {
    pub(crate) context_term: [u8; 32],
    pub(crate) outlet_id: &'a [u8],
    pub(crate) kind_byte: u8,
    pub(crate) reads_context_byte: u8,
    pub(crate) capabilities_hash: [u8; 32],
    pub(crate) name: &'a [u8],
    pub(crate) description_hash: [u8; 32],
    pub(crate) operator_did: &'a [u8],
    pub(crate) schema_hash: [u8; 32],
    pub(crate) implementation_hash: [u8; 32],
    pub(crate) test_vectors_hash: [u8; 32],
    pub(crate) cost_hash: [u8; 32],
    pub(crate) catalog_hash: [u8; 32],
    pub(crate) registered_at: u64,
    pub(crate) key_state_head: [u8; 32],
}

/// The V3 preimage from its terms, each hash already computed. The full
/// registration and the header both reach the digest through here.
pub(crate) fn v3_preimage_from_hashes(terms: &V3Terms<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        OUTLET_REGISTRATION_V3_DOMAIN.len()
            + 32
            + 12
            + terms.outlet_id.len()
            + terms.name.len()
            + terms.operator_did.len()
            + 2
            + 7 * 32
            + 8
            + 32,
    );
    buf.extend_from_slice(OUTLET_REGISTRATION_V3_DOMAIN);
    buf.extend_from_slice(&terms.context_term);
    push_length_prefixed(&mut buf, terms.outlet_id);
    buf.push(terms.kind_byte);
    buf.push(terms.reads_context_byte);
    buf.extend_from_slice(&terms.capabilities_hash);
    push_length_prefixed(&mut buf, terms.name);
    buf.extend_from_slice(&terms.description_hash);
    push_length_prefixed(&mut buf, terms.operator_did);
    buf.extend_from_slice(&terms.schema_hash);
    buf.extend_from_slice(&terms.implementation_hash);
    buf.extend_from_slice(&terms.test_vectors_hash);
    buf.extend_from_slice(&terms.cost_hash);
    buf.extend_from_slice(&terms.catalog_hash);
    buf.extend_from_slice(&terms.registered_at.to_be_bytes());
    buf.extend_from_slice(&terms.key_state_head);
    buf
}

/// `description_hash = SHA-256(description_utf8_bytes)` (§5.4.1).
#[must_use]
pub fn description_hash(description: &str) -> [u8; 32] {
    Sha256::digest(description.as_bytes()).into()
}

/// `capabilities_hash = SHA-256(MessagePack(declared_capabilities))`
/// (§5.4.1); an empty list hashes `0x90`.
#[must_use]
pub(crate) fn capabilities_hash(capabilities: &[String]) -> [u8; 32] {
    Sha256::digest(capabilities_messagepack(capabilities)).into()
}

/// The `MessagePack` form of `declared_capabilities`: an array of strings.
#[must_use]
pub(crate) fn capabilities_messagepack(capabilities: &[String]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_array_len(&mut buf, capabilities.len());
    for name in capabilities {
        write_str(&mut buf, name);
    }
    buf
}

/// `schema_hash = SHA-256(MessagePack(schema))` (§5.4.1).
#[must_use]
pub fn schema_hash(schema: &OutletSchema) -> [u8; 32] {
    Sha256::digest(schema_messagepack(schema)).into()
}

/// The `MessagePack` form of `schema`: `[input, output, aggregate]`, with
/// an absent `aggregate` as nil.
#[must_use]
pub(crate) fn schema_messagepack(schema: &OutletSchema) -> Vec<u8> {
    let mut buf = Vec::new();
    write_array_len(&mut buf, 3);
    write_json_value(&mut buf, &schema.input_schema);
    write_json_value(&mut buf, &schema.output_schema);
    match &schema.aggregate_schema {
        Some(aggregate) => write_json_value(&mut buf, aggregate),
        None => write_nil(&mut buf),
    }
    buf
}

/// `test_vectors_hash = SHA-256(MessagePack(test_vectors))` (§5.4.1).
#[must_use]
pub fn test_vectors_hash(test_vectors: &[OutletTestVector]) -> [u8; 32] {
    Sha256::digest(test_vectors_messagepack(test_vectors)).into()
}

/// The `MessagePack` form of `test_vectors`: an array of
/// `[input, expected_output, description]`.
#[must_use]
pub(crate) fn test_vectors_messagepack(test_vectors: &[OutletTestVector]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_array_len(&mut buf, test_vectors.len());
    for vector in test_vectors {
        write_array_len(&mut buf, 3);
        write_json_value(&mut buf, &vector.input);
        write_json_value(&mut buf, &vector.expected_output);
        write_str(&mut buf, &vector.description);
    }
    buf
}

/// `cost_hash = SHA-256(MessagePack(cost))`, or `SHA-256(0x00)` when `cost`
/// is absent (§5.4.1).
#[must_use]
pub fn cost_hash(cost: Option<&OutletCost>) -> [u8; 32] {
    cost.map_or_else(
        || Sha256::digest([COST_ABSENT_SENTINEL]).into(),
        |cost| Sha256::digest(cost_messagepack(cost)).into(),
    )
}

/// The `MessagePack` form of a cost, the bytes a header's `cost` carries.
///
/// The form is `[amount, currency, payee, cost_formula]`: `amount` the
/// shortest unsigned integer, `currency` `bin 8` of length 4, and an absent
/// `cost_formula` nil.
#[must_use]
pub(crate) fn cost_messagepack(cost: &OutletCost) -> Vec<u8> {
    let mut buf = Vec::new();
    write_array_len(&mut buf, 4);
    write_uint(&mut buf, cost.amount.0);
    // `currency` is `bin 8` of length 4 (§19.15.1).
    write_bin(&mut buf, cost.currency.as_bytes());
    write_str(&mut buf, &cost.payee.0);
    match &cost.cost_formula {
        Some(formula) => write_str(&mut buf, formula),
        None => write_nil(&mut buf),
    }
    buf
}

/// `catalog_hash = SHA-256(MessagePack(message_catalog))` (§5.4.1); an empty
/// catalog hashes `0x90`. The bytes are
/// [`canonical_catalog_messagepack`]'s.
#[must_use]
pub fn catalog_hash(catalog: &[MessageTemplate]) -> [u8; 32] {
    Sha256::digest(canonical_catalog_messagepack(catalog)).into()
}

/// The `MessagePack` form of a JSON value under §5.4.1's rule.
///
/// An object is a map whose keys are in ascending order of their UTF-8 bytes,
/// an array an array, a string a string, and `true`, `false` and `null` the
/// bytes `0xc3`, `0xc2` and `0xc0`. A number whose value is an integer in
/// −2^63 to 2^64 − 1 is the shortest `MessagePack` integer, `-0` included as
/// `0`, and every other number is float 64, never float 32.
///
/// The number is read as `as_u64`, then `as_i64`, then `as_f64`. With
/// `serde_json`'s `arbitrary_precision` feature off, as the workspace builds
/// it, `Number` holds the parsed `u64`, `i64` or `f64` and one of the three
/// reads it. With the feature on, `Number` holds the literal's text and the
/// three parse it to the same values, except a literal whose magnitude
/// exceeds every finite double: `as_f64` then reads nothing, and the IEEE 754
/// double nearest to that literal is infinity with the literal's sign, which
/// is what is written. A `Value` parsed from JSON text reaches §5.4.1's "IEEE
/// 754 double nearest" only under `serde_json`'s `float_roundtrip` feature,
/// which the workspace enables (root `Cargo.toml`); without it `serde_json`
/// parses some fraction literals one unit in the last place away.
#[must_use]
pub fn json_value_messagepack(value: &serde_json::Value) -> Vec<u8> {
    let mut buf = Vec::new();
    write_json_value(&mut buf, value);
    buf
}

/// Appends `value` under §5.4.1's rule; see [`json_value_messagepack`].
fn write_json_value(buf: &mut Vec<u8>, value: &serde_json::Value) {
    match value {
        serde_json::Value::Null => write_nil(buf),
        serde_json::Value::Bool(value) => write_bool(buf, *value),
        serde_json::Value::Number(number) => write_json_number(buf, number),
        serde_json::Value::String(text) => write_str(buf, text),
        serde_json::Value::Array(items) => {
            write_array_len(buf, items.len());
            for item in items {
                write_json_value(buf, item);
            }
        }
        serde_json::Value::Object(members) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = members.iter().collect();
            sorted.sort_unstable_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));
            write_map_len(buf, sorted.len());
            for (key, item) in sorted {
                write_str(buf, key);
                write_json_value(buf, item);
            }
        }
    }
}

/// Appends a JSON number: an integer in range as the shortest integer, any
/// other value as float 64; see [`json_value_messagepack`].
fn write_json_number(buf: &mut Vec<u8>, number: &serde_json::Number) {
    write_number_readings(
        buf,
        NumberReadings {
            unsigned: number.as_u64(),
            signed: number.as_i64(),
            double: number.as_f64(),
            negative: number.to_string().starts_with('-'),
        },
    );
}

/// The readings of one JSON number that [`write_number_readings`] chooses
/// among, and the sign of its literal.
#[derive(Clone, Copy)]
struct NumberReadings {
    unsigned: Option<u64>,
    signed: Option<i64>,
    double: Option<f64>,
    negative: bool,
}

/// Appends the first reading that holds: the unsigned integer, the signed
/// integer, the double, and otherwise float 64 infinity with the literal's
/// sign. Every number has a written form, so no number writes nothing.
fn write_number_readings(buf: &mut Vec<u8>, readings: NumberReadings) {
    if let Some(unsigned) = readings.unsigned {
        write_uint(buf, unsigned);
    } else if let Some(signed) = readings.signed {
        write_int(buf, signed);
    } else if let Some(double) = readings.double {
        write_double(buf, double);
    } else if readings.negative {
        write_f64(buf, f64::NEG_INFINITY);
    } else {
        write_f64(buf, f64::INFINITY);
    }
}

/// Appends a double: as an integer when it is one in −2^63 to 2^64 − 1
/// (`-0.0` as `0`), and as float 64 otherwise.
fn write_double(buf: &mut Vec<u8>, double: f64) {
    match (whole_magnitude(double), double.is_sign_negative()) {
        (Some(magnitude), false) => return write_uint(buf, magnitude),
        (Some(magnitude), true) if magnitude == 1 << 63 => return write_int(buf, i64::MIN),
        (Some(magnitude), true) => {
            if let Ok(signed) = i64::try_from(magnitude) {
                return write_int(buf, -signed);
            }
        }
        (None, _) => {}
    }
    write_f64(buf, double);
}

/// IEEE 754 binary64: 52 fraction bits, and an exponent bias that puts the
/// unit of the lowest mantissa bit at 2^(exponent − 1075).
const FRACTION_BITS: u32 = 52;
const UNIT_EXPONENT_BIAS: i64 = 1075;
const FRACTION_MASK: u64 = (1 << FRACTION_BITS) - 1;

/// The magnitude of `double` when it is a whole number below 2^64, read from
/// its bits so no cast and no float comparison decides it.
fn whole_magnitude(double: f64) -> Option<u64> {
    let bits = double.to_bits() & !(1 << 63);
    if bits == 0 {
        return Some(0);
    }
    // A nonzero subnormal (exponent field 0) needs a right shift of 1075 and
    // an infinity or a NaN (exponent field 0x7ff) a left shift of 972; both
    // fall outside the bounds below, so neither reads as an integer.
    let exponent_field = bits >> FRACTION_BITS;
    let mantissa = (bits & FRACTION_MASK) | (1 << FRACTION_BITS);
    let shift = i64::try_from(exponent_field).ok()? - UNIT_EXPONENT_BIAS;
    if shift >= 0 {
        // A 53-bit mantissa stays below 2^64 for a left shift of at most 11.
        let left = u32::try_from(shift).ok().filter(|left| *left <= 11)?;
        return Some(mantissa << left);
    }
    let right = u32::try_from(-shift)
        .ok()
        .filter(|right| *right <= FRACTION_BITS)?;
    if mantissa & ((1 << right) - 1) != 0 {
        return None;
    }
    Some(mantissa >> right)
}

/// Every writer below appends to `buf` through `rmp::encode`, whose writers
/// pick the shortest form §5.4.1 requires. They write into an
/// `rmp::encode::ByteBuf`, whose write cannot fail: its error type is
/// uninhabited, so the match below has no error arm to reach.
fn append<T>(
    buf: &mut Vec<u8>,
    write: impl FnOnce(&mut ByteBuf) -> Result<T, ValueWriteError<Infallible>>,
) {
    let mut out = ByteBuf::from_vec(std::mem::take(buf));
    let result = write(&mut out);
    *buf = out.into_vec();
    match result {
        Ok(_) => {}
        Err(
            ValueWriteError::InvalidMarkerWrite(never) | ValueWriteError::InvalidDataWrite(never),
        ) => match never {},
    }
}

/// A container or string length as `MessagePack`'s 32-bit length field. No
/// term §5.4.1 hashes holds four billion entries or bytes, and a length past
/// `u32::MAX` saturates rather than wrapping.
fn len32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Appends `nil`.
pub(crate) fn write_nil(buf: &mut Vec<u8>) {
    append(buf, |out| {
        encode::write_nil(out).map_err(ValueWriteError::InvalidMarkerWrite)
    });
}

/// Appends `true` or `false`.
fn write_bool(buf: &mut Vec<u8>, value: bool) {
    append(buf, |out| {
        encode::write_bool(out, value).map_err(ValueWriteError::InvalidMarkerWrite)
    });
}

/// Appends an array header in its shortest form.
pub(crate) fn write_array_len(buf: &mut Vec<u8>, len: usize) {
    append(buf, |out| encode::write_array_len(out, len32(len)));
}

/// Appends a map header in its shortest form.
fn write_map_len(buf: &mut Vec<u8>, len: usize) {
    append(buf, |out| encode::write_map_len(out, len32(len)));
}

/// Appends a string in its shortest form: fixstr, str 8, str 16 or str 32.
pub(crate) fn write_str(buf: &mut Vec<u8>, text: &str) {
    append(buf, |out| encode::write_str(out, text));
}

/// Appends a binary in its shortest form: bin 8, bin 16 or bin 32.
pub(crate) fn write_bin(buf: &mut Vec<u8>, bytes: &[u8]) {
    append(buf, |out| encode::write_bin(out, bytes));
}

/// Appends an unsigned integer in its shortest form: positive fixint, uint 8,
/// uint 16, uint 32 or uint 64.
pub(crate) fn write_uint(buf: &mut Vec<u8>, value: u64) {
    append(buf, |out| encode::write_uint(out, value));
}

/// Appends an integer: a non-negative one as [`write_uint`] does, a negative
/// one in the shortest of negative fixint, int 8, int 16, int 32 and int 64.
fn write_int(buf: &mut Vec<u8>, value: i64) {
    append(buf, |out| encode::write_sint(out, value));
}

/// Appends `float 64`.
fn write_f64(buf: &mut Vec<u8>, value: f64) {
    append(buf, |out| encode::write_f64(out, value));
}

/// Pushes `BE32(len(bytes)) || bytes`, saturating the length at `u32::MAX`.
fn push_length_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    //! Every expected byte string below is written from §5.4.1's "The
    //! `MessagePack` form of each hashed term", never produced by this module.

    use super::*;
    use crate::context::outlets::OutletTestVector;
    use crate::economy::types::{Amount, CurrencyCode};
    use scp_did::DID;

    /// The bytes §5.4.1 gives the JSON number `literal`, read from JSON text
    /// as a registration's schema is.
    fn number(literal: &str) -> Vec<u8> {
        let value: serde_json::Value =
            serde_json::from_str(&format!("{{\"x\":{literal}}}")).unwrap();
        json_value_messagepack(&value["x"])
    }

    #[test]
    fn number_1_is_the_fixint_01() {
        assert_eq!(number("1"), [0x01]);
    }

    #[test]
    fn number_1_0_has_no_fraction_so_is_the_fixint_01() {
        assert_eq!(number("1.0"), [0x01]);
    }

    #[test]
    fn number_1e2_has_no_fraction_so_is_the_fixint_64() {
        assert_eq!(number("1e2"), [0x64]);
    }

    #[test]
    fn number_negative_zero_is_the_fixint_00() {
        assert_eq!(number("-0"), [0x00]);
        assert_eq!(number("-0.0"), [0x00]);
    }

    #[test]
    fn number_0_5_is_float_64() {
        assert_eq!(number("0.5"), [0xcb, 0x3f, 0xe0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn number_2_pow_64_minus_1_is_uint_64() {
        assert_eq!(
            number("18446744073709551615"),
            [0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn number_minus_2_pow_63_is_int_64() {
        assert_eq!(
            number("-9223372036854775808"),
            [0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn number_2_pow_64_lies_above_the_integer_range_so_is_float_64() {
        assert_eq!(
            number("18446744073709551616"),
            [0xcb, 0x43, 0xf0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn number_9007199254740993_5_rounds_to_the_nearest_double_an_integer() {
        // The nearest double is 2^53 + 2, an integer, so uint 64.
        assert_eq!(
            number("9007199254740993.5"),
            [0xcf, 0x00, 0x20, 0, 0, 0, 0, 0, 0x02]
        );
    }

    #[test]
    fn a_negative_integer_no_double_holds_keeps_every_bit() {
        // −(2^53 + 1) has no double, so only the i64 reading keeps it.
        assert_eq!(
            number("-9007199254740993"),
            [0xd3, 0xff, 0xdf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn minus_2_pow_63_written_as_a_double_is_int_64() {
        assert_eq!(
            number("-9.223372036854775808e18"),
            [0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn integers_take_their_shortest_form_at_every_boundary() {
        for (literal, bytes) in [
            ("127", &[0x7f][..]),
            ("128", &[0xcc, 0x80][..]),
            ("255", &[0xcc, 0xff][..]),
            ("256", &[0xcd, 0x01, 0x00][..]),
            ("65535", &[0xcd, 0xff, 0xff][..]),
            ("65536", &[0xce, 0x00, 0x01, 0x00, 0x00][..]),
            ("4294967296", &[0xcf, 0, 0, 0, 0x01, 0, 0, 0, 0][..]),
            ("-1", &[0xff][..]),
            ("-32", &[0xe0][..]),
            ("-33", &[0xd0, 0xdf][..]),
            ("-128", &[0xd0, 0x80][..]),
            ("-129", &[0xd1, 0xff, 0x7f][..]),
            ("-32769", &[0xd2, 0xff, 0xff, 0x7f, 0xff][..]),
            (
                "-2147483649",
                &[0xd3, 0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff][..],
            ),
            ("-2.0", &[0xfe][..]),
        ] {
            assert_eq!(number(literal), bytes, "{literal}");
        }
    }

    #[test]
    fn non_finite_and_fractional_doubles_stay_float_64() {
        let mut out = Vec::new();
        write_double(&mut out, f64::INFINITY);
        assert_eq!(out, [0xcb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(number("-1.5"), [0xcb, 0xbf, 0xf8, 0, 0, 0, 0, 0, 0]);
        assert_eq!(number("5e-324"), [0xcb, 0, 0, 0, 0, 0, 0, 0, 0x01]);
    }

    /// A number no reading holds, an out-of-range literal under
    /// `arbitrary_precision`, writes float 64 infinity with the literal's
    /// sign, never nothing; each reading that holds is written first.
    #[test]
    fn a_number_no_reading_holds_writes_infinity_with_its_sign() {
        let written = |unsigned, signed, double, negative| {
            let mut out = Vec::new();
            write_number_readings(
                &mut out,
                NumberReadings {
                    unsigned,
                    signed,
                    double,
                    negative,
                },
            );
            out
        };
        assert_eq!(
            written(None, None, None, false),
            [0xcb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            written(None, None, None, true),
            [0xcb, 0xff, 0xf0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(written(Some(1), Some(2), Some(3.5), true), [0x01]);
        assert_eq!(written(None, Some(-2), Some(3.5), true), [0xfe]);
        assert_eq!(
            written(None, None, Some(1.5), true),
            [0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn object_keys_are_in_byte_order_and_values_take_their_forms() {
        let value: serde_json::Value =
            serde_json::from_str(r#"{"b":1,"a":[true,false,null],"B":"x"}"#).unwrap();
        assert_eq!(
            json_value_messagepack(&value),
            [
                0x83, 0xa1, b'B', 0xa1, b'x', 0xa1, b'a', 0x93, 0xc3, 0xc2, 0xc0, 0xa1, b'b', 0x01,
            ]
        );
    }

    #[test]
    fn strings_take_their_shortest_header() {
        for (len, header) in [
            (31, &[0xbf][..]),
            (32, &[0xd9, 32][..]),
            (255, &[0xd9, 0xff][..]),
            (256, &[0xda, 0x01, 0x00][..]),
        ] {
            let text = "a".repeat(len);
            let bytes = json_value_messagepack(&serde_json::Value::String(text));
            assert_eq!(&bytes[..header.len()], header, "{len}");
            assert_eq!(bytes.len(), header.len() + len);
        }
    }

    #[test]
    fn a_cost_is_the_four_element_array_with_currency_as_bin_4() {
        let cost = OutletCost {
            amount: Amount(1500),
            currency: CurrencyCode::from_code("USD").unwrap(),
            payee: DID::from("did:dht:p"),
            cost_formula: None,
        };
        let mut want = vec![
            0x94, 0xcd, 0x05, 0xdc, 0xc4, 0x04, b'U', b'S', b'D', 0x00, 0xa9,
        ];
        want.extend_from_slice(b"did:dht:p");
        want.push(0xc0);
        assert_eq!(cost_messagepack(&cost), want);

        let priced = OutletCost {
            cost_formula: Some("f".to_owned()),
            ..cost
        };
        let mut want = vec![
            0x94, 0xcd, 0x05, 0xdc, 0xc4, 0x04, b'U', b'S', b'D', 0x00, 0xa9,
        ];
        want.extend_from_slice(b"did:dht:p");
        want.extend_from_slice(&[0xa1, b'f']);
        assert_eq!(cost_messagepack(&priced), want);
    }

    #[test]
    fn an_absent_cost_hashes_the_one_byte_sentinel() {
        assert_eq!(cost_hash(None), <[u8; 32]>::from(Sha256::digest([0x00])));
    }

    #[test]
    fn a_schema_is_input_output_aggregate_with_an_absent_aggregate_nil() {
        let schema =
            OutletSchema::new(serde_json::json!({"type": "object"}), serde_json::json!({}));
        let mut want = vec![0x93, 0x81, 0xa4];
        want.extend_from_slice(b"type");
        want.push(0xa6);
        want.extend_from_slice(b"object");
        want.extend_from_slice(&[0x80, 0xc0]);
        assert_eq!(schema_messagepack(&schema), want);

        let streamed = schema.with_aggregate_schema(serde_json::json!({}));
        want.pop();
        want.push(0x80);
        assert_eq!(schema_messagepack(&streamed), want);
    }

    #[test]
    fn a_test_vector_is_input_expected_output_description() {
        let vectors = vec![OutletTestVector {
            input: serde_json::json!({"q": 1}),
            expected_output: serde_json::json!([]),
            description: "d".to_owned(),
        }];
        assert_eq!(
            test_vectors_messagepack(&vectors),
            [0x91, 0x93, 0x81, 0xa1, b'q', 0x01, 0x90, 0xa1, b'd']
        );
        assert_eq!(test_vectors_messagepack(&[]), [0x90]);
    }

    #[test]
    fn declared_capabilities_are_an_array_of_strings() {
        let mut want = vec![0x91, 0xad];
        want.extend_from_slice(b"messages:read");
        assert_eq!(
            capabilities_messagepack(&["messages:read".to_owned()]),
            want
        );
        assert_eq!(capabilities_messagepack(&[]), [0x90]);
        assert_eq!(
            capabilities_hash(&[]),
            <[u8; 32]>::from(Sha256::digest([0x90]))
        );
    }

    #[test]
    fn a_catalog_entry_is_the_two_element_array_key_template() {
        let catalog = vec![MessageTemplate::try_new("k", "t").unwrap()];
        assert_eq!(
            canonical_catalog_messagepack(&catalog),
            [0x91, 0x92, 0xa1, b'k', 0xa1, b't']
        );
        assert_eq!(
            catalog_hash(&catalog),
            <[u8; 32]>::from(Sha256::digest([0x91, 0x92, 0xa1, b'k', 0xa1, b't']))
        );
    }

    #[test]
    fn container_headers_take_their_shortest_form() {
        let mut out = Vec::new();
        write_array_len(&mut out, 15);
        write_array_len(&mut out, 16);
        write_map_len(&mut out, 15);
        write_map_len(&mut out, 65_536);
        assert_eq!(
            out,
            [0x9f, 0xdc, 0x00, 0x10, 0x8f, 0xdf, 0x00, 0x01, 0x00, 0x00]
        );
    }
}
